//! JSON escapes in carriers that are not a JSON body (RA-01, B60).
//!
//! An origin that JSON-decodes a query parameter (GraphQL over GET), a form
//! field, a cookie or a multipart part reads `\u0027` as `'`. Both detection
//! lanes must read that value too: the CRS through one JSON-unescaped copy of
//! every `ARGS` and `REQUEST_COOKIES` value that holds an escape, Lane 1
//! through a JSON-unescaped copy of the once-decoded path, query, cookie and
//! body copy.
//!
//! Every case runs a real `WafEngine` built from the shipped
//! `configs/default.toml` with the full CRS, a benign browser `User-Agent`,
//! the header phase first and then the body in the gateway's 64 KiB windows
//! with a 4 KiB overlap and their true offsets, one shared
//! `ContentInspectionState`. The Lane 1 and Lane 2 clocks are frozen, so no
//! deadline decides an outcome. Each request comes from its own address so the
//! shipped CC limiter never sees a burst.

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
use waf_engine::engine::BodyWindow;
use waf_engine::{RuntimeContentSecurityConfig, WafEngine, WafEngineConfig};
use waf_storage::Database;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BROWSER_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
                          (KHTML, like Gecko) Chrome/120.0 Safari/537.36";

/// The audit's canonical SQL injection (`SQLI-001`, `CRS-942100`).
const SQLI: &str = "1' UNION SELECT password FROM users-- -";

/// The gateway's inspection window and overlap.
const WINDOW: usize = 64 * 1024;
const OVERLAP: usize = 4 * 1024;

/// A backslash, spelled so no source line reads as an escape.
const BS: char = '\x5c';

const BOUNDARY: &str = "----WebKitFormBoundaryB60jsonEsc4pes";

/// The rules a blocked RA-01 row may be decided by.
const EXPECTED_RULES: [&str; 2] = ["SQLI-001", "CRS-942100"];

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

fn host(lanes: Lanes) -> Arc<HostConfig> {
    let mut host = HostConfig {
        code: "h1".into(),
        host: "example.com".into(),
        guard_status: true,
        ..HostConfig::default()
    };
    let defense = &mut host.defense_config;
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

// ── Requests ─────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct Req {
    method: &'static str,
    path: &'static str,
    query: String,
    content_type: Option<String>,
    cookie: Option<String>,
    body: Vec<u8>,
}

impl Req {
    fn ctx(&self, host: &Arc<HostConfig>, ip: IpAddr, window: &[u8]) -> RequestCtx {
        let mut headers = HashMap::new();
        if let Some(ct) = &self.content_type {
            headers.insert("content-type".to_string(), ct.clone());
        }
        if !self.body.is_empty() {
            headers.insert("content-length".to_string(), self.body.len().to_string());
        }
        if let Some(cookie) = &self.cookie {
            headers.insert("cookie".to_string(), cookie.clone());
        }
        headers.insert("user-agent".to_string(), BROWSER_UA.to_string());
        headers.insert("accept".to_string(), "*/*".to_string());
        headers.insert("host".to_string(), "example.com".to_string());
        RequestCtx {
            req_id: "json-escape-carriers".into(),
            client_ip: ip,
            client_port: 0,
            method: self.method.into(),
            host: "example.com".into(),
            port: 80,
            path: self.path.into(),
            query: self.query.clone(),
            headers,
            body_preview: Bytes::copy_from_slice(window),
            content_length: self.body.len() as u64,
            is_tls: false,
            host_config: Arc::clone(host),
            geo: None,
        }
    }
}

const fn get(query: String) -> Req {
    Req {
        method: "GET",
        path: "/graphql",
        query,
        content_type: None,
        cookie: None,
        body: Vec::new(),
    }
}

fn with_cookie(cookie: String) -> Req {
    Req {
        cookie: Some(cookie),
        ..get(String::new())
    }
}

fn post(content_type: &str, body: Vec<u8>) -> Req {
    Req {
        method: "POST",
        path: "/api/v1/items",
        query: String::new(),
        content_type: Some(content_type.to_string()),
        cookie: None,
        body,
    }
}

fn form(body: String) -> Req {
    post("application/x-www-form-urlencoded", body.into_bytes())
}

fn json(body: String) -> Req {
    post("application/json", body.into_bytes())
}

/// A multipart body of `(name, part content type, value)` field parts.
fn multipart(parts: &[(&str, Option<&str>, &str)]) -> Req {
    let mut out = String::new();
    for (name, ct, value) in parts {
        let _ = write!(
            out,
            "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n"
        );
        if let Some(ct) = ct {
            let _ = write!(out, "Content-Type: {ct}\r\n");
        }
        let _ = write!(out, "\r\n{value}\r\n");
    }
    let _ = write!(out, "--{BOUNDARY}--\r\n");
    post(&format!("multipart/form-data; boundary={BOUNDARY}"), out.into_bytes())
}

// ── Encoders ─────────────────────────────────────────────────────────────────

/// `s` with each character `pick` selects written as a JSON `\uXXXX` escape.
fn jesc(s: &str, pick: impl Fn(char) -> bool) -> String {
    s.chars().fold(String::new(), |mut out, c| {
        if pick(c) {
            let _ = write!(out, "{BS}u{:04x}", u32::from(c));
        } else {
            out.push(c);
        }
        out
    })
}

/// The MF-02 escape set: the quote and the first letters of both keywords.
fn escaped_sqli() -> String {
    jesc(SQLI, |c| matches!(c, '\'' | 'U' | 'S'))
}

/// `s` as the body of a JSON string literal (quotes and backslashes escaped).
fn json_string(s: &str) -> String {
    s.chars().fold(String::new(), |mut out, c| {
        if c == '"' || c == BS {
            out.push(BS);
        }
        out.push(c);
        out
    })
}

/// Form encoding: everything but the unreserved characters percent-encoded.
fn pct(s: &str) -> String {
    s.bytes().fold(String::new(), |mut out, b| {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
        out
    })
}

// ── Driving ──────────────────────────────────────────────────────────────────

/// The gateway's cut: 64 KiB windows, each replaying the last 4 KiB.
fn windows(body: &[u8]) -> Vec<(usize, &[u8])> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() {
        let start = pos.saturating_sub(OVERLAP);
        let end = (pos + WINDOW).min(body.len());
        out.push((start, body.get(start..end).unwrap_or_default()));
        pos = end;
    }
    out
}

/// What the engine decided for a whole request.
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
            WafAction::Respond { status, .. } => format!("respond {status}"),
        };
        Self { action, rule, detail }
    }

    fn allowed(&self) -> bool {
        self.action == "allow"
    }

    fn blocked_by(&self, rules: &[&str]) -> bool {
        self.action == "block 403" && rules.contains(&self.rule.as_str())
    }
}

/// Header phase, then every body window; the first non-Allow decision wins.
async fn drive(engine: &WafEngine, host: &Arc<HostConfig>, ip: IpAddr, req: &Req) -> Verdict {
    let mut state = engine.new_content_inspection_state();
    let mut head = req.ctx(host, ip, &[]);
    let decision = engine.inspect_with_state(&mut head, &mut state).await;
    if !matches!(decision.action, WafAction::Allow) {
        return Verdict::of(decision);
    }
    for (offset, window) in windows(&req.body) {
        let mut ctx = req.ctx(host, ip, window);
        let decision = engine
            .inspect_body_window(&mut ctx, &mut state, BodyWindow { offset: offset as u64 })
            .await;
        if !matches!(decision.action, WafAction::Allow) {
            return Verdict::of(decision);
        }
    }
    Verdict::of(WafDecision::allow())
}

/// Run every case on `lanes` and print the table.
async fn table(engine: &WafEngine, lanes: Lanes, cases: Vec<(String, Req)>) -> Vec<(String, Verdict)> {
    let host = host(lanes);
    let mut ips = Clients(0);
    let mut out = Vec::new();
    for (label, req) in cases {
        let verdict = drive(engine, &host, ips.next(), &req).await;
        println!(
            "{lanes:?} | {label:<62} | {} {} | {}",
            verdict.action, verdict.rule, verdict.detail
        );
        out.push((label, verdict));
    }
    out
}

// ── RA-01 rows ───────────────────────────────────────────────────────────────

/// The nine `ra01` probe rows: four raw controls (labelled `control`) and
/// five JSON-escaped rows the base let through, plus the small multipart row
/// Lane 1 already blocked from the raw body.
fn ra01_rows() -> Vec<(String, Req)> {
    let raw = format!(r#"{{"id":"{SQLI}"}}"#);
    let esc = format!(r#"{{"id":"{}"}}"#, escaped_sqli());
    let pad = "A".repeat(70_000);
    vec![
        (
            "query variables= raw JSON (control)".into(),
            get(format!("query=q&variables={}", pct(&raw))),
        ),
        (
            "query variables= JSON-escaped".into(),
            get(format!("query=q&variables={}", pct(&esc))),
        ),
        (
            "urlencoded variables= raw JSON, small (control)".into(),
            form(format!("variables={}", pct(&raw))),
        ),
        (
            "urlencoded variables= JSON-escaped, small".into(),
            form(format!("variables={}", pct(&esc))),
        ),
        (
            "urlencoded pad 70 KB + variables= JSON-escaped".into(),
            form(format!("pad={pad}&variables={}", pct(&esc))),
        ),
        (
            "multipart pad 70 KB + json part raw (control)".into(),
            multipart(&[("pad", None, &pad), ("meta", Some("application/json"), &raw)]),
        ),
        (
            "multipart pad 70 KB + json part JSON-escaped".into(),
            multipart(&[("pad", None, &pad), ("meta", Some("application/json"), &esc)]),
        ),
        (
            "multipart small json part JSON-escaped".into(),
            multipart(&[("meta", Some("application/json"), &esc)]),
        ),
        (
            "cookie prefs= JSON-escaped".into(),
            with_cookie(format!("prefs={}", pct(&esc))),
        ),
    ]
}

/// A JSON body whose string member holds escaped JSON carrying the escaped
/// payload: one JSON decode (the body processor's) leaves `\u0027` in the
/// member, a second (the origin's, on the member) yields `'`.
fn double_encoded_row() -> (String, Req) {
    let inner = format!(r#"{{"id":"{}"}}"#, escaped_sqli());
    let body = format!(r#"{{"query":"q","variables":"{}"}}"#, json_string(&inner));
    (
        "json body, member holds escaped JSON (double-encoded)".into(),
        json(body),
    )
}

/// RA-01 on the shipped host: every row blocks, the five rows that passed at
/// the base included.
#[tokio::test]
async fn ra01_rows_block_on_the_shipped_host() -> TestResult {
    let engine = shipped_engine()?;
    let mut rows = ra01_rows();
    rows.push(double_encoded_row());
    let results = table(&engine, Lanes::Shipped, rows).await;
    let passed: Vec<_> = results
        .iter()
        .filter(|(_, verdict)| !verdict.blocked_by(&EXPECTED_RULES))
        .map(|(label, verdict)| format!("{label}: {} {}", verdict.action, verdict.rule))
        .collect();
    assert!(
        passed.is_empty(),
        "RA-01 rows not blocked by {EXPECTED_RULES:?}: {passed:#?}"
    );
    Ok(())
}

/// The CRS alone reads the JSON-unescaped `ARGS_GET`, `ARGS_POST` and
/// `REQUEST_COOKIES` copies: every row, the double-encoded JSON member
/// included, blocks on `CRS-942100` with Lane 1 off.
#[tokio::test]
async fn ra01_rows_block_with_the_crs_alone() -> TestResult {
    let engine = shipped_engine()?;
    let mut rows = ra01_rows();
    rows.push(double_encoded_row());
    let results = table(&engine, Lanes::CrsOnly, rows).await;
    let passed: Vec<_> = results
        .iter()
        .filter(|(_, verdict)| !verdict.blocked_by(&["CRS-942100"]))
        .map(|(label, verdict)| format!("{label}: {} {}", verdict.action, verdict.rule))
        .collect();
    assert!(passed.is_empty(), "RA-01 rows the CRS alone did not block: {passed:#?}");
    Ok(())
}

/// Lane 1 alone reads the JSON-unescaped query, cookie and decoded-body
/// copies. The 70 KB rows are outside Lane 1's body budget until B58, so only
/// the rows within it are pinned, each to the copy that must decide it.
#[tokio::test]
async fn ra01_rows_block_with_lane1_alone() -> TestResult {
    let engine = shipped_engine()?;
    let esc = format!(r#"{{"id":"{}"}}"#, escaped_sqli());
    let rows: Vec<(&str, Req)> = vec![
        ("query(json-unescaped)", get(format!("query=q&variables={}", pct(&esc)))),
        ("body(decoded-json-unescaped)", form(format!("variables={}", pct(&esc)))),
        ("cookie(json-unescaped)", with_cookie(format!("prefs={}", pct(&esc)))),
        // A percent-encoded escape in the path itself.
        (
            "path(json-unescaped)",
            Req {
                path: "/graphql/1%5Cu0027%20%5Cu0055NION%20%5Cu0053ELECT%20password%20FROM%20users--%20-",
                ..get(String::new())
            },
        ),
        // Already covered at the base by the raw body's unescaped copy.
        (
            "body(json-unescaped)",
            multipart(&[("meta", Some("application/json"), &esc)]),
        ),
    ];
    let cases = rows
        .iter()
        .map(|(label, req)| ((*label).to_string(), req.clone()))
        .collect();
    let results = table(&engine, Lanes::Lane1Only, cases).await;
    for (label, verdict) in &results {
        assert!(verdict.blocked_by(&["SQLI-001"]), "{label}: {verdict:?}");
        assert!(
            verdict.detail.contains(&format!("detected in {label}")),
            "{label} must be decided by that copy: {verdict:?}"
        );
    }
    Ok(())
}

// ── Benign fixture set (false-positive gate, design §6.4) ────────────────────

/// Benign values that hold backslash escapes in every carrier the copies
/// read: what JSON clients, GraphQL clients, Windows file pickers, regex
/// fields and `addslashes` output really send. Each must pass on the shipped
/// host, on the CRS alone and on Lane 1 alone.
fn benign_rows() -> Vec<(String, Req)> {
    let graphql_vars = format!(r#"{{"q":"caf{BS}u00e9 {BS}"best{BS}" brunch{BS}nnear me","limit":10}}"#);
    // No `$first`: CRS-942290 reads that variable name as MongoDB's
    // `$first` operator whatever the escapes, at the base too.
    let graphql_query = "query Search($q: String!) { search(q: $q) { id name } }";
    let windows_path = format!("C:{BS}Users{BS}new{BS}table");
    let prefs = format!(
        r#"{{"name":"Jos{BS}u00e9 Mu{BS}u00f1oz","city":"M{BS}u00fcnchen","lang":"{BS}u65e5{BS}u672c{BS}u8a9e","theme":"dark"}}"#
    );
    // System.Text.Json's default encoder escapes the apostrophe, `<`, `>`,
    // `&`, `+` and every non-ASCII character.
    let dotnet =
        format!(r#"{{"name":"O{BS}u0027Brien","note":"Tom {BS}u0026 Jerry {BS}u002B 1","city":"Z{BS}u00fcrich"}}"#);
    let html_in_json = format!(
        r#"{{"html":"{BS}u003cb{BS}u003ebold{BS}u003c/b{BS}u003e and {BS}u003ci{BS}u003eitalic{BS}u003c/i{BS}u003e"}}"#
    );
    let emoji = format!(r#"{{"msg":"see you soon {BS}ud83d{BS}ude00","tags":["a{BS}/b","c{BS}td"]}}"#);
    let regex = format!("^{BS}d{{3}}-{BS}d{{4}}${BS}.{BS}s*");
    // Code in JSON: a `+` next to an escaped line break. Read with the `+`
    // as a space, the line would open with a command name.
    let code = format!(r#"{{"code":"int a=1;{BS}nid++;{BS}nfor (i=0;i<n;i++) {{{BS}n  total += x[i];{BS}n}}"}}"#);
    let escaped_json_member = format!(
        r#"{{"payload":"{}"}}"#,
        json_string(&format!(r#"{{"name":"Jos{BS}u00e9","note":"line one{BS}nline two"}}"#))
    );
    vec![
        (
            "graphql GET variables with \\u00e9, \\\" and \\n".into(),
            get(format!("query={}&variables={}", pct(graphql_query), pct(&graphql_vars))),
        ),
        (
            "windows path in a query value, encoded".into(),
            get(format!("path={}", pct(&windows_path))),
        ),
        (
            "windows path in a query value, raw".into(),
            get(format!("path={windows_path}")),
        ),
        (
            "regex text in a query value".into(),
            get(format!("pattern={}", pct(&regex))),
        ),
        (
            ".NET-escaped JSON in a query value".into(),
            get(format!("filter={}", pct(&dotnet))),
        ),
        (
            "HTML escaped in JSON in a query value".into(),
            get(format!("doc={}", pct(&html_in_json))),
        ),
        (
            "surrogate pair and \\/ in a query value".into(),
            get(format!("m={}", pct(&emoji))),
        ),
        (
            "JSON preferences cookie, \\u escapes".into(),
            with_cookie(format!("prefs={}; sid=abc123", pct(&prefs))),
        ),
        (
            "JSON preferences cookie, raw backslashes".into(),
            with_cookie(format!("prefs={prefs}; sid=abc123")),
        ),
        (
            "O\\'Reilly in a form".into(),
            form(format!("author=O{}%27Reilly&title=Learning+Perl", pct(&BS.to_string()))),
        ),
        (
            "windows path in a form".into(),
            form(format!("file={}&kind=doc", pct(&windows_path))),
        ),
        (
            ".NET-escaped JSON in a form".into(),
            form(format!("filter={}", pct(&dotnet))),
        ),
        (
            "JSON body member holding escaped JSON".into(),
            json(escaped_json_member),
        ),
        (
            "JSON body, windows path member".into(),
            json(format!(r#"{{"file":"{}"}}"#, json_string(&windows_path))),
        ),
        (
            "multipart JSON part with escapes".into(),
            multipart(&[("meta", Some("application/json"), &prefs), ("note", None, "hello")]),
        ),
        (
            "multipart text field, windows path".into(),
            multipart(&[("file", None, &windows_path), ("kind", None, "doc")]),
        ),
        ("code with ++ and \\n, JSON body".into(), json(code.clone())),
        (
            "code with ++ and \\n, text/plain body".into(),
            post("text/plain", code.clone().into_bytes()),
        ),
        (
            "code with ++ and \\n, untyped body".into(),
            Req {
                content_type: None,
                ..json(code.clone())
            },
        ),
        (
            "code with ++ and \\n, form field".into(),
            form(format!("snippet={}", pct(&code))),
        ),
        (
            "code with ++ and \\n, query value".into(),
            get(format!("snippet={}", pct(&code))),
        ),
        (
            "code with ++ and \\n, multipart JSON part".into(),
            multipart(&[("meta", Some("application/json"), &code)]),
        ),
    ]
}

/// The benign fixture set passes on every host shape.
#[tokio::test]
async fn benign_json_escaped_values_pass() -> TestResult {
    let engine = shipped_engine()?;
    let mut blocked = Vec::new();
    for lanes in [Lanes::Shipped, Lanes::CrsOnly, Lanes::Lane1Only] {
        let results = table(&engine, lanes, benign_rows()).await;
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
    assert!(blocked.is_empty(), "benign values blocked: {blocked:#?}");
    Ok(())
}
