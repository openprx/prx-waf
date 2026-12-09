use std::sync::LazyLock;

use regex::RegexSet;
use waf_common::{DetectionResult, Phase, RequestCtx};

use super::lane1_match::{self, Lane1Regex, SQLI_002_GAPS, Sqli002Gaps};
use super::{Check, Lane1BodyBudget, Lane1Detector};

/// Pattern descriptions aligned by index with `SQLI_SET` patterns.
static SQLI_DESCS: &[&str] = &[
    "UNION SELECT injection",
    "comment-based injection (-- / #)",
    "stacked query injection (;DROP/DELETE/...)",
    "time-based blind injection (SLEEP/BENCHMARK/WAITFOR)",
    "xp_cmdshell execution",
    "INFORMATION_SCHEMA enumeration",
    "OR/AND always-true tautology",
    "LOAD_FILE() read",
    "INTO OUTFILE/DUMPFILE write",
    "hex-encoded string injection (0x...)",
    "quoted string escape (')",
    "MySQL/MSSQL system table enumeration",
];

/// Fail-closed compile result (Low-1): `Some(set)` on success, `None` if the
/// literal pattern set failed to compile. All patterns above are compile-time
/// string literals, so `None` should never happen in practice — but if it
/// ever did, silently falling back to `RegexSet::empty()` would make this
/// checker match nothing and fail *open* (block none, allow everything). The
/// constructor for this checker is infallible (`Check::new() -> Self`, wired
/// into `engine.rs` as `Box<dyn Check>`), so a compile failure cannot be
/// propagated as a startup error without threading `Result` through the
/// engine's checker construction — out of scope here. Instead `check()`
/// below treats a `None` set as an unconditional match, i.e. fail-closed
/// (block/alert on every request) rather than fail-open.
static SQLI_SET: LazyLock<Option<RegexSet>> = LazyLock::new(|| SQLI_SET_REGEX.build_set());

/// [`SQLI_SET`] as declared: its patterns and its lazy DFA cache capacity.
const SQLI_SET_REGEX: Lane1Regex = Lane1Regex {
    name: "SQLi set",
    patterns: SQLI_PATTERNS,
    set: true,
    finds: false,
    dfa_size_limit: SQLI_SET_DFA_SIZE_LIMIT,
};

/// [`SQLI_SET`]'s lazy DFA cache capacity, per thread. The meta engine runs a
/// set on its lazy DFA only if the reverse DFA builds too, and that needs a
/// cache of at least 5.75 MiB here; below it every search runs on the
/// `PikeVM`. The forward DFA fills 2.7 MiB over the DFA stability corpus.
const SQLI_SET_DFA_SIZE_LIMIT: usize = 8 << 20;

/// The rule (SQLI-001 is 0) each [`SQLI_SET`] pattern reports, by set index.
const SQLI_RULE_OF_SET: [usize; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];

/// SQLI-002's rule index, reported by its set member and by
/// [`SQLI_002_GAPS`], its two comment-split alternatives.
const SQLI_002_RULE: usize = 1;

const SQLI_PATTERNS: &[&str] = &[
    // ── SQLI-001 — UNION … SELECT ────────────────────────────────────────
    // Between the two keywords: whitespace, inline comments, an opening
    // parenthesis (`union(select …)`) and the `ALL` modifier
    // (`UNION ALL SELECT`), the two shapes that used to walk past. Both
    // keywords still have to be whole words, so prose that merely holds
    // the two words (`the union all but selected`, `union members select
    // a plan`) stays clean.
    //
    // Was `\bunion\b(?:[\s/*(]|all\b)+select\b` (WB-5, see `lane1_match`):
    // no boundary lies between `union` and `all`, nor between `all` and
    // `select` or a second `all`, so the old run always opened and closed
    // with a separator and put one after every `all`. That language is
    // exactly the one below; the outer boundaries are WB-1 and WB-2.
    r"(?i)(?:^|\W)union[\s/*(]+(?:all[\s/*(]+)*select(?:$|\W)",
    // ── SQLI-002 — comment-based injection ───────────────────────────────
    //
    // The original `(--|#|/*…*/)\s*?(select|union|drop|…)` blocked every
    // markdown heading that happens to start with a DML verb — `# Update
    // the billing schema`, `## Delete stale rows` — i.e. a 403 on any
    // docs / issue / comment API. That branch also had close to zero
    // detection value: text *after* a `--` or `#` comment marker is inert,
    // so `-- select` is not an injection at all. What is worth matching is
    // the comment used as a *query terminator* right behind an injected
    // quote (`admin'--`, `admin'#`), and inline `/*…*/` comments used to
    // split a keyword (`/*!50000union*/select`). The `'#` form additionally
    // requires the value to end there, because `'#…'` is also how every
    // jQuery/CSS id selector is written (`$('#app')`).
    //
    // The two inline-comment alternatives,
    // `/\*[\s\S]{0,64}?\*/\s*(?:select|union|drop|insert|update|delete|exec|xp_)`
    // and `(?:select|union|drop|insert|update|delete)\s*/\*[\s\S]{0,64}?\*/`,
    // are matched in code by [`SQLI_002_GAPS`]: their bounded gap multiplies
    // the states of the set's lazy DFA.
    r#"(?i)(?:'\s{0,4}--|'\s{0,4}#[ \t]{0,4}(?:$|[&"'\]}]))"#,
    // ── SQLI-003 — stacked query ─────────────────────────────────────────
    // The quoted form (`'; DROP …`) plus the unquoted structural forms: a
    // numeric injection point (`?id=1; DROP TABLE users--`) never carries a
    // quote and was previously missed entirely. Each unquoted alternative
    // requires the full statement shape (`DROP TABLE`, `DELETE FROM`,
    // `INSERT INTO`, `UPDATE … SET`), so ordinary prose with a semicolon
    // ("update shipped; delete request pending") does not match.
    // Each trailing boundary is WB-2 (see `lane1_match`).
    concat!(
        r"(?i)(?:'[\s]*;[\s]*(?:drop|delete|insert|update|exec|select|truncate)(?:$|\W)",
        r"|;\s*(?:drop|truncate)\s+(?:table|database)(?:$|\W)",
        r"|;\s*delete\s+from(?:$|\W)",
        r"|;\s*insert\s+into(?:$|\W)",
        r"|;\s*update\s+\w{1,64}\s+set(?:$|\W)",
        r"|;\s*exec(?:ute)?\s)",
    ),
    // Time-based blind (WB-1)
    r"(?i)(?:^|\W)(sleep|benchmark|waitfor[\s]+delay|pg_sleep)\s*\(",
    // xp_cmdshell (WB-1, WB-2)
    r"(?i)(?:^|\W)xp_cmdshell(?:$|\W)",
    // INFORMATION_SCHEMA / sys.tables / sysobjects. `information_schema`
    // requires the structural `.<identifier>` form so a bare field named
    // `information_schema` (e.g. `?column=information_schema`) no longer
    // fires, while ANY catalog view/table selected off it (`.triggers`,
    // `.views`, `.statistics`, `.key_column_usage`, … not just the original
    // five) is caught — mirrors the narrowed content-security detector.
    // WB-1, WB-2: every alternative starts and ends with a word char.
    r"(?i)(?:^|\W)(information_schema\s*\.\s*\w+|sys\.(tables|columns|databases)|sysobjects|sysusers)(?:$|\W)",
    // ── SQLI-007 — OR/AND always-true tautology ──────────────────────────
    // Two scoped shapes:
    //  * quote context: `or '1'='1'`, now also with no space after the
    //    keyword (`x' or'1'='1`) and with the closing quote left for the
    //    application's own query to supply, so the pattern ends at the
    //    quote that opens the right operand. The left operand must be a
    //    quoted string, which prose with `or` in it does not produce;
    //  * numeric context: `1 or 1=1`, a number that opens the value (start
    //    of input, `=`, a quote or a bracket) followed by `or`/`and` and a
    //    number-to-number comparison. Prose puts a word, not a value
    //    boundary, in front of the number (`pick 1 or 2`, `4 or 5 stars`).
    // WB-1 before the keyword; the boundary after it sits between its last
    // letter and `\s` or `'`, so it always held (WB-3) and is gone.
    concat!(
        r"(?i)(?:(?:^|\W)(?:or|and)\s*'[^']*'\s*=\s*'",
        r#"|(?:^|[=(,'"\[{:])\s*-?[0-9]+\s+(?:or|and)\s+[0-9]+\s*(?:=|<>|!=|<=?|>=?)\s*[0-9])"#,
    ),
    // LOAD_FILE() (WB-1)
    r"(?i)(?:^|\W)load_file\s*\(",
    // INTO OUTFILE / DUMPFILE (WB-1, WB-2)
    r"(?i)(?:^|\W)into[\s]+(outfile|dumpfile)(?:$|\W)",
    // Hex literals 0x41… in an SQL syntactic position (right of an operator
    // / delimiter). A bare long hex run in free text (colour codes, hashes)
    // no longer fires — only hex used as an SQL operand does. WB-2.
    r"(?i)[=(,<>]\s*0x[0-9a-f]{4,}(?:$|\W)",
    // ── SQLI-011 — quote followed by an SQL keyword ──────────────────────
    // `'\s*(or|and|union|…)` fires on any language that writes an elided
    // article: `l'union fait la force`, `l'and…`, `d'insert…`. The keyword
    // alone is not the signal — the *statement shape* behind it is, so each
    // alternative now demands the syntax that actually makes it SQL.
    // Each trailing boundary is WB-2.
    concat!(
        r"(?i)(?:'\s*(?:or|and)\s+[^']{0,32}[=<>]",
        r"|'\s*union\s+(?:all\s+)?select(?:$|\W)",
        r"|'\s*(?:drop|truncate)\s+(?:table|database)(?:$|\W)",
        r"|'\s*insert\s+into(?:$|\W)",
        r"|'\s*update\s+\w{1,64}\s+set(?:$|\W)",
        r"|'\s*delete\s+from(?:$|\W)",
        r"|'\s*exec(?:ute)?(?:$|\W)",
        r"|'\s*select\s+[\w*])",
    ),
    // MySQL/MSSQL catalog tables (WB-1, WB-2)
    r"(?i)(?:^|\W)(mysql\.(user|db)|master\.\.(sysdatabases|sysobjects))(?:$|\W)",
];

/// SQL injection detection checker.
pub struct SqlInjectionCheck {
    /// How much request body this detector will read. See [`Lane1BodyBudget`].
    body_budget: Lane1BodyBudget,
}

impl SqlInjectionCheck {
    /// The detector with **no** body budget — the pre-budget behaviour.
    ///
    /// Not the shipping construction: the engine builds all four detectors
    /// through [`Self::with_body_budget`] with the compiled
    /// `[content_security.lane1]` budget, which defaults to 64 KiB. This
    /// constructor exists for callers that thread no operator config at all —
    /// the G1 parity suite and unit tests — where an unbounded body is what the
    /// frozen comparison needs.
    pub const fn new() -> Self {
        Self {
            body_budget: Lane1BodyBudget::UNLIMITED,
        }
    }

    /// The same detector under an operator-configured Lane 1 body budget.
    #[must_use]
    pub const fn with_body_budget(body_budget: Lane1BodyBudget) -> Self {
        Self { body_budget }
    }
}

impl Default for SqlInjectionCheck {
    fn default() -> Self {
        Self::new()
    }
}

impl SqlInjectionCheck {
    /// Every rule that matches `value`, ascending (SQLI-001 is 0); empty when
    /// the pattern set failed to compile. The exactness test compares it with
    /// the patterns as they were before the linear-time rewrite.
    #[doc(hidden)]
    pub fn matched_rules(&self, value: &str) -> Vec<usize> {
        let (Some(set), Some(gaps)) = (SQLI_SET.as_ref(), SQLI_002_GAPS.as_ref()) else {
            return Vec::new();
        };
        let mut rules: Vec<usize> = set
            .matches(value)
            .iter()
            .filter_map(|i| SQLI_RULE_OF_SET.get(i).copied())
            .collect();
        if gaps.is_match(value) {
            rules.push(SQLI_002_RULE);
        }
        rules.sort_unstable();
        rules.dedup();
        rules
    }

    /// Every regex this detector runs, as the DFA stability test rebuilds them.
    #[doc(hidden)]
    pub fn lane1_regexes() -> Vec<Lane1Regex> {
        let mut regexes = vec![SQLI_SET_REGEX];
        regexes.extend(Sqli002Gaps::REGEXES);
        regexes
    }
}

/// The verdict for `rule` (SQLI-001 is 0) found in `location`.
fn detection(rule: usize, location: &str) -> DetectionResult {
    let desc = SQLI_DESCS.get(rule).copied().unwrap_or("SQL Injection pattern");
    DetectionResult {
        rule_id: Some(format!("SQLI-{:03}", rule + 1)),
        rule_name: "SQL Injection".to_string(),
        phase: Phase::SqlInjection,
        detail: format!("{desc} detected in {location}"),
    }
}

impl Lane1Detector for SqlInjectionCheck {
    fn enabled(&self, ctx: &RequestCtx) -> bool {
        ctx.host_config.defense_config.sqli
    }

    fn fail_closed(&self) -> Option<DetectionResult> {
        // Fail-closed: the pattern set failed to compile at startup.
        (SQLI_SET.is_none() || SQLI_002_GAPS.is_none()).then(|| DetectionResult {
            rule_id: Some("SQLI-000".to_string()),
            rule_name: "SQL Injection".to_string(),
            phase: Phase::SqlInjection,
            detail: "fail-closed: SQL injection pattern set failed to compile at startup".to_string(),
        })
    }

    fn scan_target(&self, location: &str, value: &str) -> Option<DetectionResult> {
        let (set, gaps) = (SQLI_SET.as_ref()?, SQLI_002_GAPS.as_ref()?);
        let first = set
            .matches(value)
            .iter()
            .next()
            .and_then(|i| SQLI_RULE_OF_SET.get(i).copied());
        // The comment-split matcher runs only when no lower rule has matched,
        // so the lowest rule still wins.
        let rule = match first {
            Some(rule) if rule <= SQLI_002_RULE => rule,
            _ if gaps.is_match(value) => SQLI_002_RULE,
            _ => first?,
        };
        Some(detection(rule, location))
    }
}

impl Check for SqlInjectionCheck {
    fn check(&self, ctx: &RequestCtx) -> Option<DetectionResult> {
        lane1_match::check_request(self, ctx, self.body_budget)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use std::collections::HashMap;
    use std::net::IpAddr;
    use std::sync::Arc;
    use waf_common::{DefenseConfig, HostConfig};

    fn make_ctx(query: &str, body: &str) -> RequestCtx {
        RequestCtx {
            req_id: "test".to_string(),
            client_ip: "127.0.0.1".parse::<IpAddr>().unwrap(),
            client_port: 12345,
            method: "GET".to_string(),
            host: "example.com".to_string(),
            port: 80,
            path: "/".to_string(),
            query: query.to_string(),
            headers: HashMap::new(),
            body_preview: Bytes::from(body.to_string()),
            content_length: body.len() as u64,
            is_tls: false,
            host_config: Arc::new(HostConfig {
                defense_config: DefenseConfig {
                    sqli: true,
                    ..DefenseConfig::default()
                },
                ..HostConfig::default()
            }),
            geo: None,
        }
    }

    #[test]
    fn detects_union_select() {
        let checker = SqlInjectionCheck::new();
        let ctx = make_ctx("id=1 UNION SELECT 1,2,3--", "");
        assert!(checker.check(&ctx).is_some(), "Should detect UNION SELECT");
    }

    #[test]
    fn detects_sleep() {
        let checker = SqlInjectionCheck::new();
        let ctx = make_ctx("id=1 AND SLEEP(5)--", "");
        assert!(checker.check(&ctx).is_some(), "Should detect SLEEP()");
    }

    #[test]
    fn detects_tautology() {
        let checker = SqlInjectionCheck::new();
        // Both sides properly quoted: ' OR '1'='1' (trailing quote required by pattern)
        let ctx = make_ctx("", "username=admin' OR '1'='1' --");
        assert!(checker.check(&ctx).is_some(), "Should detect OR tautology");
    }

    #[test]
    fn allows_clean_request() {
        let checker = SqlInjectionCheck::new();
        let ctx = make_ctx("name=alice&page=2", "");
        assert!(checker.check(&ctx).is_none(), "Should allow clean request");
    }

    #[test]
    fn information_schema_bare_field_name_is_allowed() {
        // A plain field named `information_schema` (no `.tables`/`.columns`) must
        // not fire after the structural-context narrowing.
        let checker = SqlInjectionCheck::new();
        let ctx = make_ctx("column=information_schema&sort=asc", "");
        assert!(
            checker.check(&ctx).is_none(),
            "bare information_schema field must not fire"
        );
    }

    #[test]
    fn information_schema_structural_still_detected() {
        let checker = SqlInjectionCheck::new();
        let ctx = make_ctx("id=1 UNION SELECT table_name FROM information_schema.tables", "");
        assert!(
            checker.check(&ctx).is_some(),
            "information_schema.tables enumeration must still fire"
        );
    }

    #[test]
    fn information_schema_non_listed_views_now_detected() {
        // F-B: the original narrowing only accepted five catalog tables
        // (tables/columns/schemata/routines/databases), silently missing every
        // other injectable catalog view. `information_schema\.\w+` now catches
        // the blind-injection favourites `.triggers`, `.views`, `.statistics`,
        // `.key_column_usage` with no `union`/comment needed.
        let checker = SqlInjectionCheck::new();
        for view in ["triggers", "views", "statistics", "key_column_usage"] {
            let payload = format!("id=1 and (select count(*) from information_schema.{view})>0");
            let ctx = make_ctx(&payload, "");
            assert!(
                checker.check(&ctx).is_some(),
                "information_schema.{view} enumeration must fire"
            );
        }
    }

    #[test]
    fn bare_long_hex_in_free_text_is_allowed() {
        // A long hex run that is not operator-adjacent (e.g. a commit hash / hash
        // fragment sitting in free text) must not trip the hex-literal rule; the
        // original bare `0x[0-9a-f]{4,}` matched it anywhere.
        let checker = SqlInjectionCheck::new();
        let ctx = make_ctx("note=commit 0xdeadbeefcafe1234 reverted", "");
        assert!(checker.check(&ctx).is_none(), "free-text hex must not fire");
    }

    #[test]
    fn hex_literal_as_sql_operand_still_detected() {
        // Hex directly adjacent to an SQL operator / delimiter (function arg here)
        // is a genuine operand and must still fire.
        let checker = SqlInjectionCheck::new();
        let ctx = make_ctx("q=cast(0x41414141 as char)", "");
        assert!(
            checker.check(&ctx).is_some(),
            "hex literal used as an SQL operand must still fire"
        );
    }

    /// Markdown headings, elided articles and jQuery selectors are ordinary
    /// content, not SQL.
    #[test]
    fn benign_text_with_sql_shaped_tokens_is_allowed() {
        let checker = SqlInjectionCheck::new();
        for body in [
            "# Update the billing schema\n\n## Delete stale rows before insert\n",
            r##"{"md":"# Update\n## Delete rows"}"##,
            r#"{"fr":"l'union fait la force"}"#,
            r#"{"note":"user's order and admin's report"}"#,
            r#"{"jq":"$(document).ready(function(){ $('#a').val(1); });"}"#,
            r#"{"desc":"Order #1234 update shipped; delete request pending"}"#,
            r#"{"body":"Please run the migration; then verify the report"}"#,
            r#"{"query":"SELECT name FROM users WHERE id = $1"}"#,
        ] {
            let ctx = make_ctx("", body);
            assert!(checker.check(&ctx).is_none(), "benign text must not fire: {body}");
        }
    }

    /// The injection shapes those narrowings must keep — plus the unquoted
    /// stacked query that Lane1 used to miss entirely.
    #[test]
    fn narrowed_rules_still_detect_injection() {
        let checker = SqlInjectionCheck::new();
        for (query, body) in [
            // unquoted stacked query — previously undetected
            ("id=1; DROP TABLE users--", ""),
            ("id=1; DELETE FROM users", ""),
            // quoted stacked query
            ("", r#"{"x":"';drop table users--"}"#),
            // comment used as a query terminator
            ("u=admin'--", ""),
            ("", r#"{"u":"admin'#"}"#),
            // inline comment keyword splitting
            ("", r#"{"x":"1/*!50000union*/select 1"}"#),
            // quote + statement shape
            ("", r#"{"x":"' union all select password from users"}"#),
            ("", r#"{"x":"' or 1=1"}"#),
            ("", r#"{"x":"admin';exec xp_cmdshell 'dir'"}"#),
        ] {
            let ctx = make_ctx(query, body);
            assert!(
                checker.check(&ctx).is_some(),
                "sql injection must still fire: {query:?} {body:?}"
            );
        }
    }

    /// 1 MiB of filler with the injection at the very end — the payload position
    /// that only a genuinely unbounded scan can reach.
    fn one_mib_body_with_trailing_sqli() -> String {
        let mut body = "a".repeat(1024 * 1024);
        body.push_str("&q=1' UNION SELECT password FROM users--");
        body
    }

    /// Default posture: no budget, so the tail of a 1 MiB body is still scanned.
    /// This is the zero-behaviour-change guarantee at the detector level.
    #[test]
    fn default_detector_has_no_body_budget() {
        let checker = SqlInjectionCheck::new();
        let ctx = make_ctx("", &one_mib_body_with_trailing_sqli());
        assert!(
            checker.check(&ctx).is_some(),
            "with no budget configured, a 1 MiB body must be scanned to its end"
        );
    }

    /// With a budget, the same request is no longer detected — the honest cost of
    /// turning the knob on, asserted rather than described.
    #[test]
    fn body_budget_stops_an_over_cap_body_being_seen() {
        let checker = SqlInjectionCheck::with_body_budget(Lane1BodyBudget::from_bytes(64 * 1024));
        let ctx = make_ctx("", &one_mib_body_with_trailing_sqli());
        assert!(
            checker.check(&ctx).is_none(),
            "an over-budget body must not be inspected by the SQLi detector"
        );
    }

    /// …while a body inside the budget is inspected exactly as before.
    #[test]
    fn body_budget_still_inspects_bodies_under_the_cap() {
        let checker = SqlInjectionCheck::with_body_budget(Lane1BodyBudget::from_bytes(64 * 1024));
        let ctx = make_ctx("", "username=admin' OR '1'='1' --");
        assert!(
            checker.check(&ctx).is_some(),
            "a body inside the budget must still be inspected"
        );
    }

    /// The budget is a *body* budget: the query string of the same oversized
    /// request is still scanned.
    #[test]
    fn body_budget_does_not_touch_the_query_string() {
        let checker = SqlInjectionCheck::with_body_budget(Lane1BodyBudget::from_bytes(64 * 1024));
        let ctx = make_ctx("id=1 UNION SELECT 1,2,3--", &one_mib_body_with_trailing_sqli());
        let hit = checker.check(&ctx).expect("query-string injection must still fire");
        assert!(
            hit.detail.contains("query"),
            "the surviving detection must come from the query, got: {}",
            hit.detail
        );
    }

    #[test]
    fn skips_when_disabled() {
        let checker = SqlInjectionCheck::new();
        let mut ctx = make_ctx("id=1 UNION SELECT 1,2,3--", "");
        Arc::make_mut(&mut ctx.host_config).defense_config.sqli = false;
        assert!(checker.check(&ctx).is_none(), "Should skip when disabled");
    }

    /// `UNION ALL SELECT` and `union(select …)` are the two UNION shapes that
    /// used to walk past SQLI-001.
    #[test]
    fn union_all_and_parenthesised_union_are_detected() {
        for payload in [
            "-1 UNION ALL SELECT username,password FROM users",
            "-1 union(select password from users)",
            "1 union all(select 1)",
            "1/**/UNION/**/ALL/**/SELECT 1",
        ] {
            let hit = SqlInjectionCheck::new().check(&make_ctx("", payload));
            assert_eq!(
                hit.and_then(|r| r.rule_id).as_deref(),
                Some("SQLI-001"),
                "UNION shape must fire: {payload}"
            );
        }
    }

    /// Quote-context and numeric tautologies.
    #[test]
    fn tautologies_without_spacing_or_quotes_are_detected() {
        for payload in [
            "x' or'1'='1",
            "x'or'a'='a",
            "1 or 1=1",
            "id=1 and 2>1",
            r#"{"id":"1 or 1=1"}"#,
            "-1 OR 2 <> 3",
        ] {
            let hit = SqlInjectionCheck::new().check(&make_ctx("", payload));
            assert_eq!(
                hit.and_then(|r| r.rule_id).as_deref(),
                Some("SQLI-007"),
                "tautology must fire: {payload}"
            );
        }
    }

    /// Prose around the widened patterns.
    #[test]
    fn prose_with_union_or_and_numbers_is_allowed() {
        for body in [
            "The European Union all but selected a new trade policy this week.",
            "Union members can select a plan at the front desk.",
            "Pick 1 or 2 options from the list.",
            "Rating: 4 or 5 stars, where 5 = excellent.",
            "Tom's car or Anne's bike, whichever is closer.",
            "Choose tea or coffee; both are free.",
            "If x or y = 0 the loop stops.",
        ] {
            assert!(
                SqlInjectionCheck::new().check(&make_ctx("", body)).is_none(),
                "prose must not fire: {body}"
            );
        }
    }

    /// The comment-split matcher runs outside the set, yet reports SQLI-002
    /// ahead of every higher rule and behind SQLI-001, as the set did.
    #[test]
    fn comment_split_keeps_its_place_in_the_rule_order() {
        let check = SqlInjectionCheck::new();
        let rule = |value: &str| check.scan_target("body", value).and_then(|d| d.rule_id);
        assert_eq!(rule("/**/select 1 and sleep(5)").as_deref(), Some("SQLI-002"));
        assert_eq!(rule("x union/**/select y").as_deref(), Some("SQLI-001"));
        assert_eq!(rule("1 and sleep(5)").as_deref(), Some("SQLI-004"));
        assert_eq!(check.matched_rules("x union/**/select y"), [0, 1]);
        assert_eq!(check.matched_rules("/**/select 1 and sleep(5)"), [1, 3]);
    }
}
