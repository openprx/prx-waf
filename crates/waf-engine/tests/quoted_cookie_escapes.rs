//! Python escapes in a quoted cookie value (NF-1, B107).
//!
//! Django's `parse_cookie` (through `http.cookies._unquote`) and Werkzeug
//! unquote a cookie value that is wrapped in double quotes before any
//! application code runs: `\ooo` with a first digit of 0 to 3 becomes the
//! character it encodes and `\X` becomes `X`. A payload written that way is
//! not in the request in any form the rules read, so both detection lanes
//! must also read the value as the framework hands it over: the CRS through
//! an unquoted copy of every quoted `REQUEST_COOKIES` value that holds a
//! backslash, and the JSON-unescaped copy of that copy; Lane 1 through the
//! same two copies of the `Cookie` header.
//!
//! Every case runs a real `WafEngine` built from the shipped
//! `configs/default.toml` with the full CRS at paranoia level 1, a benign
//! browser `User-Agent` and the header phase only (a cookie is a head
//! value). The Lane 1 and Lane 2 clocks are frozen, so no deadline decides
//! an outcome. Each request comes from its own address so the shipped CC
//! limiter never sees a burst.

// Each case prints its verdict, so a failure shows the whole table.
#![allow(clippy::print_stdout)]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use waf_common::config::load_config;
use waf_common::{HostConfig, RequestCtx, WafAction, WafDecision};
use waf_engine::checks::content_security::Lane2Clock;
use waf_engine::{RuntimeContentSecurityConfig, WafEngine, WafEngineConfig};
use waf_storage::Database;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BROWSER_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
                          (KHTML, like Gecko) Chrome/120.0 Safari/537.36";

/// A backslash, spelled so no source line reads as an escape.
const BS: char = '\x5c';

// ── Engine and hosts ─────────────────────────────────────────────────────────

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn frozen() -> Lane2Clock {
    let t = Instant::now();
    Lane2Clock::from_fn(move || t)
}

fn shipped_engine() -> Result<WafEngine, Box<dyn std::error::Error>> {
    // CRS and rule files are resolved relative to the working directory.
    std::env::set_current_dir(repo_root())?;
    let cfg = load_config("configs/default.toml")?;
    let mut content_security = RuntimeContentSecurityConfig::compile(&cfg.content_security)?;
    content_security.lane1_clock = frozen();
    content_security.lane2_clock = frozen();
    let db = Arc::new(Database::connect_lazy_for_tests()?);
    let engine = WafEngine::new(
        db,
        WafEngineConfig {
            content_security,
            owasp: cfg.owasp.clone(),
            audit_log: cfg.audit_log,
            ..WafEngineConfig::default()
        },
    );
    let rules = engine.owasp_check().rule_count();
    assert!(rules > 100, "full CRS must be loaded, got {rules}");
    Ok(engine)
}

/// Which detection lanes a host runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lanes {
    /// The shipped host: Lane 1 and the CRS.
    Shipped,
    /// The CRS alone, as `tests/ftw/run.sh` configures its hosts.
    CrsOnly,
    /// The four Lane 1 detectors alone.
    Lane1Only,
}

const ALL_LANES: [Lanes; 3] = [Lanes::Shipped, Lanes::CrsOnly, Lanes::Lane1Only];

fn host(lanes: Lanes) -> Arc<HostConfig> {
    let mut host = HostConfig {
        code: "h1".into(),
        host: "example.com".into(),
        guard_status: true,
        ..HostConfig::default()
    };
    let defense = &mut host.defense_config;
    defense.owasp_paranoia = 1;
    match lanes {
        Lanes::Shipped => {}
        Lanes::CrsOnly => {
            defense.sqli = false;
            defense.xss = false;
            defense.rce = false;
            defense.dir_traversal = false;
            defense.owasp_set = true;
        }
        Lanes::Lane1Only => defense.owasp_set = false,
    }
    Arc::new(host)
}

/// A distinct documentation-range client per request.
struct Clients(u32);

impl Clients {
    fn next(&mut self) -> IpAddr {
        self.0 += 1;
        let [_, _, high, low] = self.0.to_be_bytes();
        IpAddr::from([198, 18, high, low])
    }
}

fn ctx(host: &Arc<HostConfig>, ip: IpAddr, cookie: &str) -> RequestCtx {
    let mut headers = HashMap::new();
    headers.insert("cookie".to_string(), cookie.to_string());
    headers.insert("user-agent".to_string(), BROWSER_UA.to_string());
    headers.insert("accept".to_string(), "*/*".to_string());
    headers.insert("host".to_string(), "example.com".to_string());
    RequestCtx {
        req_id: "quoted-cookie-escapes".into(),
        client_ip: ip,
        client_port: 0,
        method: "GET".into(),
        host: "example.com".into(),
        port: 80,
        path: "/account".into(),
        query: String::new(),
        headers,
        body_preview: Bytes::new(),
        content_length: 0,
        is_tls: false,
        host_config: Arc::clone(host),
        geo: None,
    }
}

// ── Encoders ─────────────────────────────────────────────────────────────────

/// `s` with each character `pick` selects written as Python's `\ooo`.
fn oct(s: &str, pick: impl Fn(char) -> bool) -> String {
    s.chars().fold(String::new(), |mut out, c| {
        if pick(c) {
            let _ = write!(out, "{BS}{:03o}", u32::from(c));
        } else {
            out.push(c);
        }
        out
    })
}

/// `s` with each character `pick` selects written as a JSON `\uXXXX`
/// escape whose backslash is itself escaped (`\\uXXXX`): what a quoted
/// cookie holding escaped JSON carries.
fn slashed_json(s: &str, pick: impl Fn(char) -> bool) -> String {
    s.chars().fold(String::new(), |mut out, c| {
        if pick(c) {
            let _ = write!(out, "{BS}{BS}u{:04x}", u32::from(c));
        } else {
            out.push(c);
        }
        out
    })
}

// ── Driving ──────────────────────────────────────────────────────────────────

/// What the engine decided for a request.
#[derive(Debug)]
struct Verdict {
    action: String,
    rule: String,
    detail: String,
}

impl Verdict {
    fn of(decision: WafDecision) -> Self {
        let (rule, detail) = decision.result.map_or_else(
            || ("-".to_string(), String::new()),
            |result| (result.rule_id.unwrap_or(result.rule_name), result.detail),
        );
        let action = match decision.action {
            WafAction::Allow => "allow".to_string(),
            WafAction::Block { status, .. } => format!("block {status}"),
            WafAction::LogOnly => "log_only".to_string(),
            WafAction::Redirect { .. } => "redirect".to_string(),
        };
        Self { action, rule, detail }
    }

    fn allowed(&self) -> bool {
        self.action == "allow"
    }

    fn blocked(&self) -> bool {
        self.action == "block 403"
    }
}

/// Run every cookie on `lanes` and print the table.
async fn table(engine: &WafEngine, lanes: Lanes, cases: &[(String, String)]) -> Vec<(String, Verdict)> {
    let host = host(lanes);
    let mut ips = Clients(0);
    let mut out = Vec::new();
    for (label, cookie) in cases {
        let mut state = engine.new_content_inspection_state();
        let mut request = ctx(&host, ips.next(), cookie);
        let verdict = Verdict::of(engine.inspect_with_state(&mut request, &mut state).await);
        println!(
            "{lanes:?} | {label:<56} | {} {} | {}",
            verdict.action, verdict.rule, verdict.detail
        );
        out.push((label.clone(), verdict));
    }
    out
}

// ── Attack rows ──────────────────────────────────────────────────────────────

/// The audit's canonical SQL injection.
const SQLI: &str = "1' UNION SELECT password FROM users-- -";

/// One attack row: its label, the `Cookie` header, and the Lane 1 copy that
/// must decide it on a Lane 1 host.
struct Attack {
    label: &'static str,
    cookie: String,
    lane1_copy: &'static str,
}

fn quoted(name: &str, inner: &str) -> String {
    format!("sid=abc123; {name}=\"{inner}\"; theme=dark")
}

/// The NF-1 input, as the review ran it.
fn nf1() -> Attack {
    Attack {
        label: "NF-1: SQLi, octal for ', U and S",
        cookie: format!("prefs=\"1{BS}047 {BS}125NION {BS}123ELECT password FROM users-- -\""),
        lane1_copy: "cookie(unquoted)",
    }
}

/// Each escape form across SQL injection, XSS and command injection. Before
/// the copies every row passed Lane 1 alone, and every row passed the shipped
/// host and the CRS alone except the three XSS rows written in octal or
/// `\\u`, which the CRS XSS rules already read through their own `jsDecode`.
fn attack_rows() -> Vec<Attack> {
    vec![
        nf1(),
        // `\"`: a double-quote breakout. The words are cut by `\n`, `\t`
        // and `\r`, which JSON and JavaScript read as control characters and
        // Python as the letters `n`, `t` and `r`.
        Attack {
            label: "SQLi, \\\" breakout, words cut by \\n \\t \\r",
            cookie: quoted(
                "prefs",
                &format!("1{BS}\" u{BS}nion selec{BS}t password f{BS}rom users-- -"),
            ),
            lane1_copy: "cookie(unquoted)",
        },
        Attack {
            label: "XSS, \\\" attribute breakout, words cut by \\n \\t",
            cookie: quoted("prefs", &format!("x{BS}\" o{BS}nmouseover={BS}\"aler{BS}t(1)")),
            lane1_copy: "cookie(unquoted)",
        },
        Attack {
            label: "RCE, \\\" around a ; command, ; octal",
            cookie: quoted("prefs", &format!("x{BS}\"{BS}073uname -a{BS}\"")),
            lane1_copy: "cookie(unquoted)",
        },
        // `\\`: escaped JSON escapes, read by an origin that JSON-decodes
        // the unquoted value.
        Attack {
            label: "SQLi, \\\\uXXXX escaped JSON escapes",
            cookie: quoted("prefs", &slashed_json(SQLI, |c| matches!(c, '\'' | 'U' | 'S'))),
            lane1_copy: "cookie(unquoted-json-unescaped)",
        },
        Attack {
            label: "XSS, \\\\uXXXX escaped JSON escapes",
            cookie: quoted(
                "prefs",
                &slashed_json("<svg/onload=alert(1)>", |c| matches!(c, '<' | '>' | 'o' | 'a')),
            ),
            lane1_copy: "cookie(unquoted-json-unescaped)",
        },
        Attack {
            label: "RCE, \\\\uXXXX escaped JSON escapes",
            cookie: quoted("prefs", &slashed_json("x;whoami", |c| c == ';')),
            lane1_copy: "cookie(unquoted-json-unescaped)",
        },
        // A lone trailing backslash inside the quotes: Python keeps it.
        Attack {
            label: "SQLi, octal, lone trailing backslash",
            cookie: quoted(
                "prefs",
                &format!("{}{BS}", oct(SQLI, |c| matches!(c, '\'' | 'U' | 'S'))),
            ),
            lane1_copy: "cookie(unquoted)",
        },
        Attack {
            label: "XSS, octal, lone trailing backslash",
            cookie: quoted(
                "prefs",
                &format!(
                    "{}{BS}",
                    oct("<svg/onload=alert(1)>", |c| matches!(c, '<' | '>' | 'o' | 'a'))
                ),
            ),
            lane1_copy: "cookie(unquoted)",
        },
        Attack {
            label: "RCE, octal, lone trailing backslash",
            cookie: quoted("prefs", &format!("{}{BS}", oct("x;whoami", |c| c == ';'))),
            lane1_copy: "cookie(unquoted)",
        },
        // Octal and `\X` mixed.
        Attack {
            label: "SQLi, octal and \\X mixed",
            cookie: quoted(
                "prefs",
                &format!("1{BS}047 {BS}U{BS}N{BS}I{BS}O{BS}N {BS}123{BS}105LECT password FROM users-- -"),
            ),
            lane1_copy: "cookie(unquoted)",
        },
        Attack {
            label: "XSS, octal and \\X mixed",
            cookie: quoted(
                "prefs",
                &format!("{BS}074{BS}s{BS}v{BS}g/{BS}157{BS}n{BS}l{BS}o{BS}a{BS}d={BS}a{BS}l{BS}e{BS}r{BS}t(1){BS}076"),
            ),
            lane1_copy: "cookie(unquoted)",
        },
        Attack {
            label: "RCE, octal and \\X mixed",
            cookie: quoted("prefs", &format!("x{BS}073{BS}c{BS}a{BS}t /{BS}145tc/{BS}160asswd")),
            lane1_copy: "cookie(unquoted)",
        },
        // Octal for the one character each class turns on.
        Attack {
            label: "SQLi, octal for every '",
            cookie: quoted("prefs", &oct("x' or 'a'='a", |c| c == '\'')),
            lane1_copy: "cookie(unquoted)",
        },
        Attack {
            label: "XSS, octal for every < and >",
            cookie: quoted("prefs", &oct("<script>alert(1)</script>", |c| matches!(c, '<' | '>'))),
            lane1_copy: "cookie(unquoted)",
        },
        Attack {
            label: "RCE, octal for ;",
            cookie: quoted("prefs", &oct("x;uname -a", |c| c == ';')),
            lane1_copy: "cookie(unquoted)",
        },
    ]
}

/// What a row may be decided by on each host shape.
fn decided_as_expected(lanes: Lanes, attack: &Attack, verdict: &Verdict) -> bool {
    if !verdict.blocked() {
        return false;
    }
    match lanes {
        Lanes::Shipped => true,
        Lanes::CrsOnly => verdict.rule.starts_with("CRS-"),
        Lanes::Lane1Only => {
            ["SQLI-", "XSS-", "RCE-"]
                .iter()
                .any(|prefix| verdict.rule.starts_with(prefix))
                && verdict.detail.contains(&format!("detected in {}", attack.lane1_copy))
        }
    }
}

/// NF-1 itself blocks at paranoia level 1 on the shipped host, on the CRS
/// alone and on Lane 1 alone.
#[tokio::test]
async fn nf1_blocks_at_paranoia_one_on_every_host_shape() -> TestResult {
    let engine = shipped_engine()?;
    let attack = nf1();
    let mut missed = Vec::new();
    for lanes in ALL_LANES {
        let results = table(&engine, lanes, &[(attack.label.to_string(), attack.cookie.clone())]).await;
        for (label, verdict) in results {
            if !decided_as_expected(lanes, &attack, &verdict) {
                missed.push(format!(
                    "{lanes:?} {label}: {} {} {}",
                    verdict.action, verdict.rule, verdict.detail
                ));
            }
        }
    }
    assert!(missed.is_empty(), "NF-1 not blocked: {missed:#?}");
    Ok(())
}

/// Every escape form, in every attack class, blocks on every host shape, each
/// Lane 1 row on the copy that must decide it.
#[tokio::test]
async fn quoted_escape_forms_block_on_every_host_shape() -> TestResult {
    let engine = shipped_engine()?;
    let attacks = attack_rows();
    let cases: Vec<(String, String)> = attacks
        .iter()
        .map(|attack| (attack.label.to_string(), attack.cookie.clone()))
        .collect();
    let mut missed = Vec::new();
    for lanes in ALL_LANES {
        let results = table(&engine, lanes, &cases).await;
        for (attack, (label, verdict)) in attacks.iter().zip(results) {
            if !decided_as_expected(lanes, attack, &verdict) {
                missed.push(format!(
                    "{lanes:?} {label}: {} {} {}",
                    verdict.action, verdict.rule, verdict.detail
                ));
            }
        }
    }
    assert!(missed.is_empty(), "rows not blocked as expected: {missed:#?}");
    Ok(())
}

/// The same escapes outside double quotes are not decoded by any framework,
/// so they are not copied and the request is decided on the raw value as
/// before: Django and Werkzeug hand the application the backslashes.
#[tokio::test]
async fn unquoted_escapes_are_not_unquoted() -> TestResult {
    let engine = shipped_engine()?;
    let attack = nf1();
    let unquoted = attack.cookie.replace('"', "");
    let results = table(
        &engine,
        Lanes::Lane1Only,
        &[("NF-1 without quotes".to_string(), unquoted)],
    )
    .await;
    for (label, verdict) in results {
        assert!(
            !verdict.detail.contains("cookie(unquoted"),
            "{label}: an unquoted value has no unquoted copy: {verdict:?}"
        );
    }
    Ok(())
}

// ── Benign fixture set ───────────────────────────────────────────────────────

/// Quoted cookies real frameworks, session stores and analytics scripts set.
/// Each must pass on the shipped host, on the CRS alone and on Lane 1 alone.
fn benign_rows() -> Vec<(String, String)> {
    // Python's `SimpleCookie` quotes a value holding a space, a comma, a
    // double quote or a backslash, escaping `"` and `\` with a backslash and
    // `,` and `;` as `\054` and `\073`: Django's `set_signed_cookie` of a
    // JSON document (`value:timestamp:signature`).
    let django_signed_json = format!(
        "prefs=\"{{{BS}\"theme{BS}\": {BS}\"dark{BS}\"{BS}054 {BS}\"lang{BS}\": {BS}\"en-GB{BS}\"{BS}054 \
         {BS}\"tz{BS}\": {BS}\"Europe/London{BS}\"}}:1tQx3Z:Hk2vN9pLm4QzT7wYb1Nd8KfH3sJ6uE0aXc9vR2p\""
    );
    // A Django session id and a signed cookie, quoted by the client.
    let django_session = "sessionid=\"k2v9x0m7c4q1z8w5n3b6r2t1y0u9i8o7\"; \
                          signed_pref=\"dark:1r2S3t:AbCdEfGhIjKlMnOpQrStUvWxYz0\"";
    // Werkzeug's `dump_cookie` quotes a value with a space or a non-ASCII
    // character and writes each UTF-8 byte of the latter as `\ooo`.
    let werkzeug_utf8 = format!("display_name=\"Jos{BS}303{BS}251 M{BS}303{BS}274ller\"; city=\"Z{BS}303{BS}274rich\"");
    // Flask's session cookie: a signed, compressed, base64url payload.
    let flask_session = "session=\".eJwlzjEOwjAMBdC7eM6QxHHs9DIodf4XVSilKmxV706lzm95J3U9hnXuBX1-2bk7.ZXy9Kw.\
                         N3pQ0XFhy2t7aU6s5sJt3bMwQhM\"";
    // Werkzeug quoting a flash text with a comma and an apostrophe.
    let flask_flash = format!("flash=\"Saved{BS}054 that{BS}047s all for today.\"");
    // Base64 padding, quoted by an RFC 6265 server, and an escaped `=`.
    let base64 = format!(
        "auth=\"dXNlcjE6c2VjcmV0X3Rva2VuXzEyMzQ1Njc4OTA=\"; \
         remember=\"eyJ1aWQiOjQyLCJleHAiOjE3MDAwMDAwMDB9==\"; legacy=\"YWJjZA{BS}075{BS}075\""
    );
    // Analytics: Google Analytics, Hotjar, Segment and Adobe, some quoted.
    let analytics = "_ga=GA1.2.1234567890.1700000000; _gid=GA1.2.987654321.1700000000; \
                     _hjSessionUser_123456=\"eyJpZCI6IjEyMzQ1Njc4OSIsImNyZWF0ZWQiOjE3MDAwMDAwMDAwMDB9\"; \
                     ajs_anonymous_id=\"9f1c2b7e-3d4a-4b5c-8d6e-7f8a9b0c1d2e\"; \
                     AMCV_123ABC%40AdobeOrg=\"-1124106680%7CMCIDTS%7C19700%7CMCMID%7C12345678901234567890\"";
    // A consent cookie written by a Python backend: versioned JSON, quoted.
    let consent_json = format!(
        "_consent=\"v2:{{{BS}\"ad_storage{BS}\": {BS}\"denied{BS}\"{BS}054 {BS}\"analytics_storage{BS}\": \
         {BS}\"granted{BS}\"{BS}054 {BS}\"region{BS}\": {BS}\"EU (GDPR){BS}\"}}\""
    );
    // JSON whose own escapes are escaped once more by the quoting.
    let escaped_json = format!(
        "last_search=\"q={BS}\"caf{BS}{BS}u00e9 near me{BS}\"{BS}054 page=2{BS}054 sort={BS}\"distance{BS}\"\""
    );
    // A Windows download folder and an apostrophe-bearing name.
    let windows_path = format!("last_dir=\"C:{BS}{BS}Users{BS}{BS}new{BS}{BS}table{BS}{BS}Downloads\"");
    let apostrophe =
        format!("author=\"O{BS}047Brien{BS}054 Siobh{BS}341n\"; greeting=\"It{BS}047s a {BS}\"great{BS}\" day\"");
    vec![
        (
            "Django signed JSON preferences, SimpleCookie-quoted".into(),
            django_signed_json,
        ),
        (
            "Django session id and signed cookie, quoted".into(),
            django_session.into(),
        ),
        ("Werkzeug UTF-8 octal escapes".into(), werkzeug_utf8),
        ("Flask session cookie, quoted".into(), flask_session.into()),
        ("Flask flash text, comma and apostrophe octal".into(), flask_flash),
        ("base64 with = padding, quoted, = octal".into(), base64),
        ("analytics cookies, some quoted".into(), analytics.into()),
        ("consent JSON cookie, SimpleCookie-quoted".into(), consent_json),
        ("search JSON-ish cookie, escaped escapes".into(), escaped_json),
        ("Windows path, escaped backslashes".into(), windows_path),
        ("names with apostrophes and quotes".into(), apostrophe),
    ]
}

/// The benign fixture set passes on every host shape.
#[tokio::test]
async fn benign_quoted_cookies_pass() -> TestResult {
    let engine = shipped_engine()?;
    let mut blocked = Vec::new();
    for lanes in ALL_LANES {
        let results = table(&engine, lanes, &benign_rows()).await;
        blocked.extend(
            results
                .into_iter()
                .filter(|(_, verdict)| !verdict.allowed())
                .map(|(label, verdict)| {
                    format!(
                        "{lanes:?} {label}: {} {} {}",
                        verdict.action, verdict.rule, verdict.detail
                    )
                }),
        );
    }
    assert!(blocked.is_empty(), "benign quoted cookies blocked: {blocked:#?}");
    Ok(())
}

/// Quoted cookies the CRS already blocks on their raw value, as upstream
/// does: CRS-942550 reads any value that opens with `"{` and closes with
/// `}"` as JSON-based SQL injection, and CRS-932130 reads Django's legacy
/// messages cookie's `$[` as a shell expression. Each row's verdict is the
/// one rule it was before the copies, and Lane 1 alone passes it.
#[tokio::test]
async fn quoted_cookies_the_crs_blocked_raw_are_unchanged() -> TestResult {
    let engine = shipped_engine()?;
    let rows: Vec<(String, String, &str)> = vec![
        (
            "Django JSON preferences, SimpleCookie-quoted".into(),
            format!("prefs=\"{{{BS}\"theme{BS}\": {BS}\"dark{BS}\"{BS}054 {BS}\"lang{BS}\": {BS}\"en-GB{BS}\"}}\""),
            "CRS-942550",
        ),
        (
            "Django legacy messages cookie".into(),
            format!(
                "messages=\"9b1c7d2e4f6a8b0c1d2e3f4a5b6c7d8e9f0a1b2c$[[{BS}\"__json_message{BS}\"{BS}0540\
                 {BS}05425{BS}054{BS}\"Your profile was updated.{BS}\"]]\""
            ),
            "CRS-932130",
        ),
    ];
    let cases: Vec<(String, String)> = rows
        .iter()
        .map(|(label, cookie, _)| (label.clone(), cookie.clone()))
        .collect();
    let mut changed = Vec::new();
    for lanes in ALL_LANES {
        let results = table(&engine, lanes, &cases).await;
        for ((_, _, rule), (label, verdict)) in rows.iter().zip(results) {
            let as_before = if lanes == Lanes::Lane1Only {
                verdict.allowed()
            } else {
                verdict.blocked()
                    && verdict.rule == *rule
                    && verdict.detail.contains(&format!("1 rule(s) contributed: {rule} "))
            };
            if !as_before {
                changed.push(format!(
                    "{lanes:?} {label}: {} {} {}",
                    verdict.action, verdict.rule, verdict.detail
                ));
            }
        }
    }
    assert!(changed.is_empty(), "verdicts changed: {changed:#?}");
    Ok(())
}
