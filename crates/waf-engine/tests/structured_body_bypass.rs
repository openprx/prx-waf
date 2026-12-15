//! Structured request bodies (JSON and XML) through the whole engine.
//!
//! Every case runs a real `WafEngine` built from the shipped
//! `configs/default.toml` with the OWASP CRS loaded, a benign browser
//! `User-Agent`, and the body cut the way the gateway cuts it: 64 KiB windows
//! with a 4 KiB overlap, each in its own `RequestCtx` carrying the declared
//! `Content-Length`, one `ContentInspectionState` for the whole request, and
//! a request that blocks as soon as one window blocks.
//!
//! The regression cases keep the audit's proof-of-concept inputs verbatim
//! (`SQLI`, `jesc`, the 66 000-byte pad) with the assertions inverted: each
//! was a bypass before the structured-body scanner and must block now. The
//! controls must block before and after; the contract and benign cases pin
//! the fail-closed rule and its limits.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use waf_common::config::{AppConfig, load_config};
use waf_common::{DefenseConfig, HostConfig, RequestCtx, WafAction, WafDecision};
use waf_engine::checks::content_security::Lane2Clock;
use waf_engine::engine::BodyWindow;
use waf_engine::{RuleOverrideSpec, RuleState, RuntimeContentSecurityConfig, WafEngine, WafEngineConfig};
use waf_storage::Database;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BROWSER_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
                          (KHTML, like Gecko) Chrome/120.0 Safari/537.36";

/// The audit's canonical payload.
const SQLI: &str = "1' UNION SELECT password FROM users-- -";

/// The gateway's inspection window and overlap.
const WINDOW: usize = 64 * 1024;
const OVERLAP: usize = 4 * 1024;

/// The fail-closed rule.
const FAIL_CLOSED: &str = "BODY-200002";

/// Backslash, built at run time so no tool or editor can fold the JSON escapes
/// in this file into the characters they stand for.
const BS: char = '\x5c';

/// JSON-escape (`\uXXXX`) every character of `s` that `pick` selects.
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

/// The ENG-02 value: the quote and the first letter of each keyword escaped,
/// invisible to a detector that does not decode JSON.
fn escaped_sqli() -> String {
    jesc(SQLI, |c| matches!(c, '\'' | 'U' | 'S'))
}

fn escaped_xss() -> String {
    jesc("<script>alert(1)</script>", |c| matches!(c, '<' | '>'))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn shipped_config() -> Result<AppConfig, Box<dyn std::error::Error>> {
    // CRS and rule files are resolved relative to the working directory.
    std::env::set_current_dir(repo_root())?;
    Ok(load_config("configs/default.toml")?)
}

/// A Lane 2 clock that never moves: the shipped 5 ms Lane 2 deadline
/// (`lane2_deadline_ms`) can then never decide this test's outcome, however
/// slow the build or the machine. The deadline has its own tests.
fn frozen_lane2_clock() -> Lane2Clock {
    let frozen = Instant::now();
    Lane2Clock::from_fn(move || frozen)
}

fn build_engine(cfg: &AppConfig) -> Result<WafEngine, Box<dyn std::error::Error>> {
    let mut content_security = RuntimeContentSecurityConfig::compile(&cfg.content_security)?;
    content_security.lane2_clock = frozen_lane2_clock();
    content_security.lane1_clock = frozen_lane2_clock();
    let db = Arc::new(Database::connect_lazy_for_tests()?);
    let engine = WafEngine::new(
        db,
        WafEngineConfig {
            content_security,
            owasp: cfg.owasp.clone(),
            audit_log: cfg.audit_log.clone(),
            ..WafEngineConfig::default()
        },
    );
    let rules = engine.owasp_check().rule_count();
    assert!(rules > 100, "full CRS must be loaded, got {rules}");
    Ok(engine)
}

fn shipped_engine() -> Result<WafEngine, Box<dyn std::error::Error>> {
    build_engine(&shipped_config()?)
}

/// The shipped engine with the CRS charset rules off (CRS-920480, a
/// `charset` off `[owasp] allowed_request_content_type_charsets`; CRS-920530,
/// two of them). Those refuse such a request in the header phase (B59), before
/// the body reader sees it; with them off, a case shows what the body reader
/// does with the same request on a host that switches them off.
fn engine_without_the_charset_rules() -> Result<WafEngine, Box<dyn std::error::Error>> {
    let engine = shipped_engine()?;
    let disabled = ["CRS-920480", "CRS-920530"].map(|rule_id| RuleOverrideSpec {
        rule_id: rule_id.into(),
        host_code: None,
        state: RuleState::Disabled,
    });
    let report = engine.owasp_check().load_overrides(&disabled);
    assert!(report.unknown_rule_ids.is_empty(), "{report:?}");
    Ok(engine)
}

fn host() -> Arc<HostConfig> {
    Arc::new(HostConfig {
        code: "h1".into(),
        host: "example.com".into(),
        guard_status: true,
        ..HostConfig::default()
    })
}

fn body_ctx(
    host: &Arc<HostConfig>,
    method: &str,
    content_type: Option<&str>,
    window: &[u8],
    declared: usize,
) -> RequestCtx {
    let mut headers = HashMap::new();
    if let Some(content_type) = content_type {
        headers.insert("content-type".to_string(), content_type.to_string());
    }
    headers.insert("content-length".to_string(), declared.to_string());
    headers.insert("user-agent".to_string(), BROWSER_UA.to_string());
    RequestCtx {
        req_id: "structured-body".into(),
        client_ip: std::net::IpAddr::from([203, 0, 113, 9]),
        client_port: 0,
        method: method.into(),
        host: "example.com".into(),
        port: 80,
        path: "/api/v1/items".into(),
        query: String::new(),
        headers,
        body_preview: Bytes::copy_from_slice(window),
        content_length: u64::try_from(declared).unwrap_or(u64::MAX),
        is_tls: false,
        host_config: Arc::clone(host),
        geo: None,
    }
}

/// The decision's action, without the block page.
#[derive(Debug, PartialEq, Eq)]
enum Action {
    Allow,
    Block(u16),
    LogOnly,
    Redirect,
    Respond(u16),
}

/// What the engine decided for a whole request body.
#[derive(Debug)]
struct Verdict {
    action: Action,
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
            WafAction::Allow => Action::Allow,
            WafAction::Block { status, .. } => Action::Block(status),
            WafAction::LogOnly => Action::LogOnly,
            WafAction::Redirect { .. } => Action::Redirect,
            WafAction::Respond { status, .. } => Action::Respond(status),
        };
        Self { action, rule, detail }
    }

    fn blocked(&self) -> bool {
        self.action == Action::Block(403)
    }

    fn allowed(&self) -> bool {
        self.action == Action::Allow
    }

    fn failed_closed(&self, reason: &str) -> bool {
        self.blocked() && self.rule == FAIL_CLOSED && self.detail.contains(&format!("({reason})"))
    }
}

/// The gateway's windows over `body`: `(offset, bytes)`.
fn gateway_windows(body: &[u8]) -> Vec<(usize, &[u8])> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() || out.is_empty() {
        let start = pos.saturating_sub(OVERLAP);
        let end = (pos + WINDOW).min(body.len());
        out.push((start, body.get(start..end).unwrap_or_default()));
        pos = end;
    }
    out
}

/// Inspect the given windows of one request, in order, sharing one state.
/// Returns the first decision that is not `Allow`, or `Allow`.
async fn drive_windows(
    engine: &WafEngine,
    host: &Arc<HostConfig>,
    content_type: Option<&str>,
    declared: usize,
    windows: &[(usize, &[u8])],
) -> Verdict {
    drive_windows_as(engine, host, "POST", content_type, declared, windows).await
}

/// [`drive_windows`] for a request with `method` on its request line.
async fn drive_windows_as(
    engine: &WafEngine,
    host: &Arc<HostConfig>,
    method: &str,
    content_type: Option<&str>,
    declared: usize,
    windows: &[(usize, &[u8])],
) -> Verdict {
    let mut state = engine.new_content_inspection_state();
    for (offset, window) in windows {
        let mut ctx = body_ctx(host, method, content_type, window, declared);
        let offset = u64::try_from(*offset).unwrap_or(u64::MAX);
        let decision = engine
            .inspect_body_window(&mut ctx, &mut state, BodyWindow { offset })
            .await;
        if !matches!(decision.action, WafAction::Allow) {
            return Verdict::of(decision);
        }
    }
    Verdict::of(WafDecision::allow())
}

/// The whole body through the gateway's windowing, on the default host.
async fn drive_body(engine: &WafEngine, content_type: Option<&str>, body: &[u8]) -> Verdict {
    drive_body_on(engine, &host(), content_type, body).await
}

/// The default host with the four Lane 1 detectors off: the CRS alone
/// decides.
///
/// B58: Lane 1 reads every window of a data body up to 1 MiB, so it now
/// reads the payloads these tests put past 64 KiB (the review's 66 000-byte
/// pad) and blocks them first, as it blocks the same payload in a small
/// body. The tests that pin what the CRS and its structured-body scanner see
/// run on this host so the CRS outcome stays the one asserted.
fn crs_only_host() -> Arc<HostConfig> {
    Arc::new(HostConfig {
        defense_config: DefenseConfig {
            sqli: false,
            xss: false,
            rce: false,
            dir_traversal: false,
            ..DefenseConfig::default()
        },
        ..(*host()).clone()
    })
}

/// [`drive_body`] on [`crs_only_host`].
async fn drive_body_crs(engine: &WafEngine, content_type: Option<&str>, body: &[u8]) -> Verdict {
    drive_body_on(engine, &crs_only_host(), content_type, body).await
}

async fn drive_body_on(engine: &WafEngine, host: &Arc<HostConfig>, content_type: Option<&str>, body: &[u8]) -> Verdict {
    drive_windows(engine, host, content_type, body.len(), &gateway_windows(body)).await
}

/// Run every case and fail once, naming each case whose outcome was wrong.
async fn expect_all(engine: &WafEngine, cases: &[(String, Option<&str>, Vec<u8>, bool)]) {
    let mut wrong = Vec::new();
    for (label, content_type, body, block) in cases {
        let verdict = drive_body(engine, *content_type, body).await;
        if verdict.blocked() != *block {
            wrong.push(format!("{label}: {verdict:?}"));
        }
    }
    assert!(wrong.is_empty(), "unexpected outcome for {wrong:#?}");
}

// ── 7.1 regression: R1-R6 and the controls ───────────────────────────────────

#[tokio::test]
async fn large_json_and_xml_bodies_are_inspected() -> TestResult {
    let engine = shipped_engine()?;
    let pad = "A".repeat(66_000);
    let json = Some("application/json");
    let xml = Some("application/xml");

    let big_tail = format!(r#"{{"pad":"{pad}","q":"{SQLI}"}}"#);
    let big_head = format!(r#"{{"q":"{SQLI}","pad":"{pad}"}}"#);
    let big_xss = format!(r#"{{"pad":"{pad}","bio":"<script>alert(1)</script>"}}"#);
    let big_rce = format!(r#"{{"pad":"{pad}","host":"127.0.0.1;cat /etc/passwd"}}"#);
    let big_xml_apos = format!("<r><pad>{pad}</pad><q>{}</q></r>", SQLI.replace('\'', "&apos;"));
    let mut big_xml_raw = b"<r><pad>".to_vec();
    big_xml_raw.resize(66_000, b'A');
    big_xml_raw.extend_from_slice(format!("</pad><q>{SQLI}</q></r>").as_bytes());

    expect_all(
        &engine,
        &[
            ("R1 json 66 KB, payload last".into(), json, big_tail.into_bytes(), true),
            ("R2 json 66 KB, payload first".into(), json, big_head.into_bytes(), true),
            ("R4 json 66 KB xss".into(), json, big_xss.into_bytes(), true),
            (
                "R5 json 66 KB command injection".into(),
                json,
                big_rce.into_bytes(),
                true,
            ),
            ("R6 xml 66 KB (&apos;)".into(), xml, big_xml_apos.into_bytes(), true),
            ("R6 xml 66 KB (raw quote)".into(), xml, big_xml_raw, true),
        ],
    )
    .await;
    Ok(())
}

/// R3: only the first window of the head-first body arrives before the
/// decision, with the full length declared.
#[tokio::test]
async fn the_first_window_of_a_large_json_body_is_inspected() -> TestResult {
    let engine = shipped_engine()?;
    let pad = "A".repeat(66_000);
    let big_head = format!(r#"{{"q":"{SQLI}","pad":"{pad}"}}"#);
    let first = big_head.as_bytes().get(..WINDOW).unwrap_or_default();
    let verdict = drive_windows(
        &engine,
        &host(),
        Some("application/json"),
        big_head.len(),
        &[(0, first)],
    )
    .await;
    assert!(verdict.blocked(), "{verdict:?}");
    assert_ne!(verdict.rule, FAIL_CLOSED);
    Ok(())
}

#[tokio::test]
async fn controls_still_block() -> TestResult {
    let engine = shipped_engine()?;
    let pad = "A".repeat(66_000);
    let small_json = format!(r#"{{"q":"{SQLI}"}}"#);
    let small_xml = format!("<r><q>{}</q></r>", SQLI.replace('\'', "&apos;"));
    let mut big_form = format!("pad={pad}&q=").into_bytes();
    big_form.extend_from_slice(b"1'+UNION+SELECT+password+FROM+users--+-");
    let mut big_mp = Vec::new();
    for (name, content) in [("pad", pad.as_str()), ("q", SQLI)] {
        big_mp.extend_from_slice(
            format!("--B0undary\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{content}\r\n").as_bytes(),
        );
    }
    big_mp.extend_from_slice(b"--B0undary--\r\n");

    expect_all(
        &engine,
        &[
            (
                "json small".into(),
                Some("application/json"),
                small_json.into_bytes(),
                true,
            ),
            (
                "xml small".into(),
                Some("application/xml"),
                small_xml.into_bytes(),
                true,
            ),
            (
                "urlencoded 66 KB, payload last".into(),
                Some("application/x-www-form-urlencoded"),
                big_form,
                true,
            ),
            (
                "multipart 66 KB, payload last".into(),
                Some("multipart/form-data; boundary=B0undary"),
                big_mp,
                true,
            ),
        ],
    )
    .await;
    Ok(())
}

// ── 7.1 regression: R7-R9, parser differentials and routing ──────────────────

/// R7: the L4 matrix, five values by the control and seven variants.
#[tokio::test]
async fn json_parser_differentials_are_closed() -> TestResult {
    let engine = shipped_engine()?;
    let values = [
        ("escaped sqli", escaped_sqli()),
        ("escaped xss", escaped_xss()),
        (
            "UNION ALL (raw)",
            "-1 UNION ALL SELECT username,password FROM users".to_string(),
        ),
        ("tautology (raw)", "x' or'1'='1".to_string()),
        ("ontoggle (raw)", "<details open ontoggle=alert(1)>".to_string()),
    ];
    let mut cases = Vec::new();
    for (label, value) in &values {
        let plain = format!(r#"{{"q":"{value}"}}"#);
        let mut bom = b"\xEF\xBB\xBF".to_vec();
        bom.extend_from_slice(plain.as_bytes());
        let surrogate = format!(r#"{{"q":"{value}","z":"{BS}ud800"}}"#);
        let nan = format!(r#"{{"q":"{value}","n":NaN}}"#);
        let trailing = format!(r#"{{"q":"{value}"}},"#);
        for (variant, content_type, body) in [
            (
                "application/json (control)",
                "application/json",
                plain.clone().into_bytes(),
            ),
            ("UTF-8 BOM", "application/json", bom),
            ("lone surrogate field", "application/json", surrogate.into_bytes()),
            ("NaN field", "application/json", nan.into_bytes()),
            ("trailing comma", "application/json", trailing.into_bytes()),
            ("text/plain", "text/plain;charset=UTF-8", plain.clone().into_bytes()),
            (
                "application/vnd.api+json",
                "application/vnd.api+json",
                plain.clone().into_bytes(),
            ),
            (
                "application/merge-patch+json",
                "application/merge-patch+json",
                plain.into_bytes(),
            ),
        ] {
            cases.push((format!("R7 {label} / {variant}"), Some(content_type), body, true));
        }
    }
    // The fixed `content_type` borrow outlives the loop above.
    let cases: Vec<(String, Option<&str>, Vec<u8>, bool)> = cases;
    expect_all(&engine, &cases).await;
    Ok(())
}

/// R8: the V2 variants of the escaped SQL injection, and R9: the routes and sniffs
/// owner decisions D-5 and Q1 add.
#[tokio::test]
async fn every_json_route_and_sniff_reaches_crs() -> TestResult {
    let engine = shipped_engine()?;
    let core = format!(r#""q":"{}""#, escaped_sqli());
    let control = format!("{{{core}}}");
    let mut bom = b"\xEF\xBB\xBF".to_vec();
    bom.extend_from_slice(control.as_bytes());
    let mut padded = b"\xEF\xBB\xBF".to_vec();
    padded.extend(std::iter::repeat_n(b' ', 70_000));
    padded.extend_from_slice(control.as_bytes());
    let array = format!("[{control}]");

    expect_all(
        &engine,
        &[
            ("R8 BOM".into(), Some("application/json"), bom, true),
            (
                "R8 lone surrogate".into(),
                Some("application/json"),
                format!(r#"{{{core},"z":"{BS}ud800"}}"#).into_bytes(),
                true,
            ),
            (
                "R8 NaN".into(),
                Some("application/json"),
                format!(r#"{{{core},"n":NaN}}"#).into_bytes(),
                true,
            ),
            (
                "R8 trailing comma".into(),
                Some("application/json"),
                format!("{control},").into_bytes(),
                true,
            ),
            (
                "R8 text/plain".into(),
                Some("text/plain;charset=UTF-8"),
                control.clone().into_bytes(),
                true,
            ),
            (
                "R8 vnd.api+json".into(),
                Some("application/vnd.api+json"),
                control.clone().into_bytes(),
                true,
            ),
            (
                "R9 text/json".into(),
                Some("text/json"),
                control.clone().into_bytes(),
                true,
            ),
            ("R9 no content type".into(), None, control.clone().into_bytes(), true),
            (
                "R9 text/plain leading array".into(),
                Some("text/plain"),
                array.into_bytes(),
                true,
            ),
            (
                "R9 text/plain BOM + 70 KB whitespace".into(),
                Some("text/plain"),
                padded,
                true,
            ),
            (
                "Q1 octet-stream sniffed".into(),
                Some("application/octet-stream"),
                control.into_bytes(),
                true,
            ),
        ],
    )
    .await;
    Ok(())
}

// ── 7.1 regression: R10-R13, depth ───────────────────────────────────────────

fn deep_decoy(depth: usize) -> String {
    format!(
        r#"{{"decoy":{}{},"q":"{}"}}"#,
        "[".repeat(depth),
        "]".repeat(depth),
        escaped_sqli()
    )
}

#[tokio::test]
async fn a_payload_next_to_deep_nesting_is_seen() -> TestResult {
    let engine = shipped_engine()?;
    let json = Some("application/json");

    let r10 = drive_body(&engine, json, deep_decoy(100).as_bytes()).await;
    assert!(r10.blocked() && r10.rule != FAIL_CLOSED, "{r10:?}");

    let deep_payload = format!(
        r#"{}{{"q":"{}"}}{}"#,
        r#"{"a":"#.repeat(40),
        escaped_sqli(),
        "}".repeat(40)
    );
    let r11 = drive_body(&engine, json, deep_payload.as_bytes()).await;
    assert!(r11.blocked() && r11.rule != FAIL_CLOSED, "{r11:?}");

    // R12: past the depth cap. Literal extraction still hands the payload to
    // CRS, which decides first; a benign body of the same shape shows the
    // fail-closed rule itself.
    let r12 = drive_body(&engine, json, deep_decoy(600).as_bytes()).await;
    assert!(r12.blocked(), "{r12:?}");
    let benign_deep = format!(r#"{{"decoy":{}{},"q":"hello"}}"#, "[".repeat(600), "]".repeat(600));
    let r12_benign = drive_body(&engine, json, benign_deep.as_bytes()).await;
    assert!(r12_benign.failed_closed("json_depth"), "{r12_benign:?}");

    let r13 = drive_body(&engine, Some("text/plain"), deep_decoy(600).as_bytes()).await;
    assert!(r13.blocked() && r13.rule != FAIL_CLOSED, "{r13:?}");
    let r13_benign = drive_body(&engine, Some("text/plain"), benign_deep.as_bytes()).await;
    assert!(
        r13_benign.allowed(),
        "a sniffed body never fails closed: {r13_benign:?}"
    );
    Ok(())
}

// ── 7.1 regression: R14, Lane 1 unescape ─────────────────────────────────────

#[tokio::test]
async fn lane1_reads_json_escapes_in_any_body() -> TestResult {
    let engine = shipped_engine()?;
    let mut body = format!("x={}&", escaped_sqli());
    while body.len() < 2048 {
        body.push_str("filler=abcdefgh&");
    }
    let verdict = drive_body(&engine, Some("application/octet-stream"), body.as_bytes()).await;
    assert!(verdict.blocked(), "{verdict:?}");
    assert!(verdict.detail.contains("body(json-unescaped)"), "{verdict:?}");
    Ok(())
}

// ── 7.1 regression: R15-R17, window boundaries and the fold ──────────────────

#[tokio::test]
async fn window_boundaries_do_not_hide_a_payload() -> TestResult {
    let engine = shipped_engine()?;

    // R15: CDATA opened in a 10 KB first window, holding `<!--`; the payload
    // follows the CDATA end in the second window.
    let first = format!("<r><![CDATA[{}<!--", "A".repeat(10 * 1024));
    let second = format!("]]><q>{SQLI}</q></r>");
    let declared = first.len() + second.len();
    let r15 = drive_windows(
        &engine,
        &host(),
        Some("application/xml"),
        declared,
        &[(0, first.as_bytes()), (first.len(), second.as_bytes())],
    )
    .await;
    assert!(r15.blocked() && r15.rule != FAIL_CLOSED, "{r15:?}");

    // R16: the escaped quote's `\u00` ends the first window.
    let head = r#"{"pad":""#;
    let tail = format!(r#"","q":"{}","more":"{}"}}"#, escaped_sqli(), "B".repeat(2048));
    // Where `\u00` starts inside `tail`: after `","q":"1`.
    let escape_at = tail.find(BS).unwrap_or_default();
    let pad_len = WINDOW - head.len() - escape_at - 4;
    let body = format!("{head}{}{tail}", "A".repeat(pad_len));
    assert_eq!(body.get(WINDOW - 4..WINDOW + 2), Some(format!("{BS}u0027").as_str()));
    assert!(body.len() > 66_000);
    let r16 = drive_body(&engine, Some("application/json"), body.as_bytes()).await;
    assert!(r16.blocked() && r16.rule != FAIL_CLOSED, "{r16:?}");

    // R17: 600 short leaves before the payload, all in the first window.
    let mut fold = String::from("{");
    for i in 0..600 {
        let _ = write!(fold, r#""k{i}":"v","#);
    }
    let _ = write!(fold, r#""q":"{}","pad":"{}"}}"#, escaped_sqli(), "A".repeat(66_000));
    let r17 = drive_body(&engine, Some("application/json"), fold.as_bytes()).await;
    assert!(r17.blocked() && r17.rule != FAIL_CLOSED, "{r17:?}");
    Ok(())
}

// ── Fix round 1: the security review's reproducers (F-1 to F-11) ─────────────

/// The review's 66 000-byte pad.
fn pad() -> String {
    "A".repeat(66_000)
}

/// Each case must be blocked by a detector, not by the fail-closed rule:
/// the payload itself was seen.
async fn expect_detected(engine: &WafEngine, cases: &[(String, Option<&str>, Vec<u8>)]) {
    let mut wrong = Vec::new();
    for (label, content_type, body) in cases {
        let verdict = drive_body(engine, *content_type, body).await;
        if !verdict.blocked() || verdict.rule == FAIL_CLOSED {
            wrong.push(format!("{label}: {verdict:?}"));
        }
    }
    assert!(wrong.is_empty(), "payload not detected for {wrong:#?}");
}

/// F-1: a `//` comment ended by U+2028 hid the next line from the scanner
/// while Ruby's json gem, Gson, Jackson and Json.NET read it as members; a
/// member inside `/* */` was never inspected either.
#[tokio::test]
async fn f1_a_comment_cannot_hide_a_member() -> TestResult {
    let engine = shipped_engine()?;
    let (p, esc, ls) = (pad(), escaped_sqli(), '\u{2028}');
    let mut cases = Vec::new();
    for (label, content_type) in [("json", Some("application/json")), ("text/plain", Some("text/plain"))] {
        for (form, value) in [("escaped", esc.as_str()), ("raw", SQLI)] {
            cases.push((
                format!("F-1 U+2028 line comment {label} {form}"),
                content_type,
                format!("{{\"pad\":\"{p}\",\"a\":1 //{ls} /*\n,\"q\":\"{value}\"\n// */\n}}").into_bytes(),
            ));
        }
        cases.push((
            format!("F-1 member inside a block comment {label}"),
            content_type,
            format!("{{\"pad\":\"{p}\",\"a\":1 /* ,\"q\":\"{esc}\" */}}").into_bytes(),
        ));
    }
    expect_detected(&engine, &cases).await;
    Ok(())
}

fn utf16(text: &str, big_endian: bool, bom: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let units: Vec<u16> = if bom {
        std::iter::once(0xFEFF).chain(text.encode_utf16()).collect()
    } else {
        text.encode_utf16().collect()
    };
    for unit in units {
        out.extend_from_slice(&if big_endian {
            unit.to_be_bytes()
        } else {
            unit.to_le_bytes()
        });
    }
    out
}

fn utf32(text: &str, big_endian: bool, bom: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let codes: Vec<u32> = if bom {
        std::iter::once(0xFEFF).chain(text.chars().map(u32::from)).collect()
    } else {
        text.chars().map(u32::from).collect()
    };
    for code in codes {
        out.extend_from_slice(&if big_endian {
            code.to_be_bytes()
        } else {
            code.to_le_bytes()
        });
    }
    out
}

/// `text` in every UTF-16 / UTF-32 form, with and without a byte-order mark.
fn wide_forms(text: &str) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for big_endian in [false, true] {
        for bom in [false, true] {
            let order = if big_endian { "BE" } else { "LE" };
            out.push((format!("UTF-16{order} bom={bom}"), utf16(text, big_endian, bom)));
            out.push((format!("UTF-32{order} bom={bom}"), utf32(text, big_endian, bom)));
        }
    }
    out
}

/// F-2: a UTF-16 or UTF-32 body, which Python's `json.loads(bytes)` decodes
/// whatever the type says, was not inspected at any size unless routed.
#[tokio::test]
async fn f2_utf16_and_utf32_json_is_inspected_on_every_route() -> TestResult {
    let engine = shipped_engine()?;
    let p = pad();
    let content_types = [
        None,
        Some("text/plain"),
        Some("application/octet-stream"),
        Some("application/x-www-form-urlencoded"),
    ];
    let mut cases = Vec::new();
    let mut refused = Vec::new();
    for (size, pp) in [("small", ""), ("big", p.as_str())] {
        for (form, body) in wide_forms(&format!("{{\"pad\":\"{pp}\",\"q\":\"{SQLI}\"}}")) {
            for content_type in content_types {
                cases.push((
                    format!("F-2 {form} {content_type:?} {size}"),
                    content_type,
                    body.clone(),
                ));
            }
            // Routed: a byte-order mark, or a `charset` naming the form,
            // decides; the zero bytes alone do not (R1-1). Orderless
            // `utf-16` is little-endian (R5-1).
            let declared = if form.starts_with("UTF-16BE") {
                "application/json; charset=utf-16be"
            } else if form.starts_with("UTF-16") {
                "application/json; charset=utf-16"
            } else {
                "application/json; charset=utf-32"
            };
            cases.push((format!("F-2 {form} {declared} {size}"), Some(declared), body.clone()));
            let label = format!("F-2 {form} application/json {size}");
            if form.ends_with("bom=true") {
                cases.push((label, Some("application/json"), body));
            } else {
                refused.push((label, Some("application/json"), body));
            }
        }
    }
    expect_detected(&engine, &cases).await;
    expect_refused(&engine, &refused, None).await;
    Ok(())
}

/// F-3: Express's JSON parser decodes any `utf-*` charset, UTF-7 included,
/// so a routed body's charset is an allowlist.
#[tokio::test]
async fn f3_a_charset_off_the_allowlist_fails_closed() -> TestResult {
    let shipped = shipped_engine()?;
    let engine = engine_without_the_charset_rules()?;
    let p = pad();
    let utf7 =
        "+ADEAJwAgAFUATgBJAE8ATgAgAFMARQBMAEUAQwBUACAAcABhAHMAcwB3AG8AcgBkACAARgBSAE8ATQAgAHUAcwBlAHIAcwAtAC0AIAAt-";
    for (size, pp) in [("small", ""), ("big", p.as_str())] {
        let body = format!("{{\"pad\":\"{pp}\",\"q\":\"{utf7}\"}}");
        let verdict = drive_body(&engine, Some("application/json; charset=utf-7"), body.as_bytes()).await;
        assert!(verdict.failed_closed("charset"), "F-3 utf-7 {size}: {verdict:?}");
        let verdict = drive_body(&shipped, Some("application/json; charset=utf-7"), body.as_bytes()).await;
        assert!(
            verdict.blocked() && verdict.rule == "CRS-920480",
            "F-3 utf-7 {size}, shipped: {verdict:?}"
        );
    }
    for content_type in [
        "application/json; charset=ibm037",
        "application/json; charset=utf-16le",
        "application/json; charset=\"UTF-7\"",
        "application/json; charset=utf-8; charset=utf-7",
    ] {
        let verdict = drive_body(&engine, Some(content_type), br#"{"q":"hello"}"#).await;
        assert!(verdict.failed_closed("charset"), "F-3 {content_type}: {verdict:?}");
    }
    let xml = drive_body(&engine, Some("application/xml; charset=utf-7"), b"<r>hello</r>").await;
    assert!(xml.failed_closed("charset"), "F-3 xml: {xml:?}");
    for content_type in [
        "application/json; charset=utf-8",
        "application/json; charset=\"UTF-8\"",
        "application/json; charset=us-ascii",
    ] {
        let verdict = drive_body(&engine, Some(content_type), br#"{"q":"hello"}"#).await;
        assert!(verdict.allowed(), "F-3 {content_type}: {verdict:?}");
        let verdict = drive_body(&shipped, Some(content_type), br#"{"q":"hello"}"#).await;
        assert!(verdict.allowed(), "F-3 {content_type}, shipped: {verdict:?}");
    }
    Ok(())
}

/// F-4: after an error, a construct the scanner rejects that holds a quote
/// (a `#` comment, a Gson unquoted literal, a comment after `[1,,2]`) put
/// the payload between two literals.
#[tokio::test]
async fn f4_extraction_cannot_lose_quote_parity() -> TestResult {
    let (p, esc) = (pad(), escaped_sqli());
    let hash = format!("{{\"pad\":\"{p}\",\"a\":\"x\" #\"\n,\"q\":\"{esc}\"}}").into_bytes();
    let engine = shipped_engine()?;
    let mut cases = Vec::new();
    for content_type in [Some("text/plain"), Some("application/octet-stream"), None] {
        cases.push((format!("F-4 hash comment {content_type:?}"), content_type, hash.clone()));
    }
    cases.push((
        "F-4 Gson unquoted literal with a quote".into(),
        Some("text/plain"),
        format!("{{\"pad\":\"{p}\",\"a\":x\" ,\"q\":\"{esc}\"}}").into_bytes(),
    ));
    cases.push((
        "F-4 trailing hash quote then a record".into(),
        Some("application/json"),
        format!("{{\"pad\":\"{p}\"}}\n#\"\n{{\"q\":\"{esc}\"}}\n").into_bytes(),
    ));
    cases.push((
        "F-4 missing value then a quote in a comment".into(),
        Some("text/plain"),
        format!("{{\"pad\":\"{p}\",\"a\":[1,,2],\"b\":1 /* \" */,\"q\":\"{esc}\"}}").into_bytes(),
    ));
    expect_detected(&engine, &cases).await;

    // Routed, under the opt-out: forwarded only if CRS sees nothing.
    let mut cfg = shipped_config()?;
    cfg.content_security.uninspectable_body = "allow".to_string();
    let allowing = build_engine(&cfg)?;
    let verdict = drive_body(&allowing, Some("application/json"), &hash).await;
    assert!(
        verdict.blocked() && verdict.rule != FAIL_CLOSED,
        "F-4 opt-out: {verdict:?}"
    );
    Ok(())
}

/// F-5: Ruby's `JSON.parse`, Json.NET and Gson accept a leading comment, and
/// Gson strips `)]}'`; a sniffed body that opened that way was not JSON.
#[tokio::test]
async fn f5_sniffing_reads_past_comments_and_xssi_prefixes() -> TestResult {
    let engine = shipped_engine()?;
    let doc = format!("{{\"pad\":\"{}\",\"q\":\"{}\"}}", pad(), escaped_sqli());
    let mut cases = Vec::new();
    for prefix in ["/*c*/", "// c\n", ")]}'\n", ")]}',\n", "for(;;);", "while(1);"] {
        for content_type in [Some("text/plain"), None] {
            cases.push((
                format!("F-5 {prefix:?} {content_type:?}"),
                content_type,
                format!("{prefix}{doc}").into_bytes(),
            ));
        }
    }
    expect_detected(&engine, &cases).await;
    Ok(())
}

/// F-6: the SQL injection and XSS rules read `XML:/*`, which upstream
/// leaves without attribute values; JAXB `@XmlAttribute` and .NET
/// `[XmlAttribute]` fields live there.
#[tokio::test]
async fn f6_xml_attribute_values_reach_the_injection_rules() -> TestResult {
    let engine = shipped_engine()?;
    let p = pad();
    expect_detected(
        &engine,
        &[
            (
                "F-6 attribute sqli".into(),
                Some("application/xml"),
                format!("<r><pad>{p}</pad><q a=\"{SQLI}\"/></r>").into_bytes(),
            ),
            (
                "F-6 attribute xss".into(),
                Some("application/xml"),
                format!("<r><pad>{p}</pad><q a=\"&lt;script&gt;alert(1)&lt;/script&gt;\"/></r>").into_bytes(),
            ),
        ],
    )
    .await;
    Ok(())
}

/// F-7: Python's `xml.etree`, Java DOM/SAX and lxml expand internal
/// entities, so `<q>&x;</q>` delivered text the scanner never saw.
#[tokio::test]
async fn f7_xml_entities_cannot_hide_a_payload() -> TestResult {
    let engine = shipped_engine()?;
    let p = pad();
    let raw = format!("<!DOCTYPE r [<!ENTITY x \"{SQLI}\">]><r><pad>{p}</pad><q>&x;</q></r>");
    let charref = format!(
        "<!DOCTYPE r [<!ENTITY x \"1&#39; UNION SELECT password FROM users-- -\">]><r><pad>{p}</pad><q>&x;</q></r>"
    );
    for (label, content_type, body) in [
        ("raw", Some("application/xml"), &raw),
        ("character reference", Some("application/xml"), &charref),
        ("sniffed", Some("text/plain"), &raw),
    ] {
        let verdict = drive_body(&engine, content_type, body.as_bytes()).await;
        assert!(verdict.blocked(), "F-7 {label}: {verdict:?}");
    }
    let benign = format!("<!DOCTYPE r [<!ENTITY x \"hello\">]><r><pad>{p}</pad><q>&x;</q></r>");
    let verdict = drive_body(&engine, Some("application/xml"), benign.as_bytes()).await;
    assert!(verdict.failed_closed("xml_entity"), "F-7 benign entity: {verdict:?}");
    let external = drive_body(
        &engine,
        Some("text/xml"),
        br#"<!DOCTYPE r SYSTEM "http://example.com/r.dtd"><r>hello</r>"#,
    )
    .await;
    assert!(
        external.failed_closed("xml_entity"),
        "F-7 external subset: {external:?}"
    );
    Ok(())
}

/// F-9 and F-12: JSON under an XML type, and XML under an unclaimed type.
#[tokio::test]
async fn f9_f12_a_body_under_the_other_type_is_sniffed() -> TestResult {
    let engine = shipped_engine()?;
    let p = pad();
    let json = format!("{{\"pad\":\"{p}\",\"q\":\"{}\"}}", escaped_sqli()).into_bytes();
    let xml = format!("<r><pad>{p}</pad><q>{}</q></r>", SQLI.replace('\'', "&apos;")).into_bytes();
    expect_detected(
        &engine,
        &[
            (
                "F-9 JSON under application/xml".into(),
                Some("application/xml"),
                json.clone(),
            ),
            ("F-9 JSON under text/xml".into(), Some("text/xml"), json),
            ("F-12 XML under text/plain".into(), Some("text/plain"), xml.clone()),
            (
                "F-12 XML under octet-stream".into(),
                Some("application/octet-stream"),
                xml,
            ),
        ],
    )
    .await;
    Ok(())
}

/// F-11: JSON5 reads `\xHH` as U+00HH.
#[tokio::test]
async fn f11_json5_hex_escapes_are_decoded() -> TestResult {
    let engine = shipped_engine()?;
    let body = format!(
        "{{\"pad\":\"{}\",\"q\":\"1{BS}x27 {BS}x55NION {BS}x53ELECT password FROM users-- -\"}}",
        pad()
    );
    expect_detected(
        &engine,
        &[("F-11 hex escapes".into(), Some("application/json"), body.into_bytes())],
    )
    .await;
    Ok(())
}

// ── Engine re-audit: the review's reproducers (R1-1 to R1-6) ─────────────────

/// Each case must fail closed with `reason`, or, when `reason` is `None`,
/// be blocked by any rule: refused, or its payload seen.
async fn expect_refused(engine: &WafEngine, cases: &[(String, Option<&str>, Vec<u8>)], reason: Option<&str>) {
    let mut wrong = Vec::new();
    for (label, content_type, body) in cases {
        let verdict = drive_body(engine, *content_type, body).await;
        let refused = reason.map_or_else(|| verdict.blocked(), |reason| verdict.failed_closed(reason));
        if !refused {
            wrong.push(format!("{label}: {verdict:?}"));
        }
    }
    assert!(wrong.is_empty(), "not refused as {reason:?} for {wrong:#?}");
}

/// The shipped engine with `uninspectable_body = "allow"`.
fn allowing_engine() -> Result<WafEngine, Box<dyn std::error::Error>> {
    let mut cfg = shipped_config()?;
    cfg.content_security.uninspectable_body = "allow".to_string();
    build_engine(&cfg)
}

/// The review's J15 body. Its first bytes show the UTF-16LE zero pattern and
/// its UTF-16 reading is one string of CJK text, while its UTF-8 reading,
/// NULs skipped as Json.NET skips them between tokens, is an object whose
/// member `q` holds `value`.
fn dual_view(value: &str, pad_len: usize) -> Vec<u8> {
    let mut body = utf16("{\"a\":\"", false, false);
    let mut inner = format!("x\",\"q\":\"{value}\",\"pad\":\"{}", "A".repeat(pad_len));
    if inner.len() % 2 == 1 {
        inner.push('A');
    }
    body.extend_from_slice(inner.as_bytes());
    body.extend_from_slice(&utf16("\"}", false, false));
    body
}

/// R1-1: the zero bytes alone no longer outvote a UTF-8 reading. A routed
/// body is transcoded on them only when its `charset` names UTF-16 or
/// UTF-32, and is refused otherwise; a sniffed body is also inspected as
/// UTF-8 with the NULs removed.
#[tokio::test]
async fn r1_1_a_dual_view_body_is_refused_or_read_both_ways() -> TestResult {
    let engine = shipped_engine()?;
    let mut routed = Vec::new();
    let mut benign = Vec::new();
    let mut sniffed = Vec::new();
    for (size, pad_len) in [("small", 10), ("big", 66_000)] {
        let body = dual_view(SQLI, pad_len);
        for content_type in ["application/json", "application/json; charset=utf-8"] {
            routed.push((format!("J15 {content_type} {size}"), Some(content_type), body.clone()));
            let quiet = dual_view("hello", pad_len);
            benign.push((format!("J15 benign {content_type} {size}"), Some(content_type), quiet));
        }
        for content_type in [Some("text/plain"), None] {
            sniffed.push((format!("J15 {content_type:?} {size}"), content_type, body.clone()));
        }
    }
    // CRS reads the UTF-8 reading first when it holds a payload; the refusal
    // itself shows on a benign body.
    expect_refused(&engine, &routed, None).await;
    expect_refused(&engine, &benign, Some("charset")).await;
    expect_detected(&engine, &sniffed).await;
    // A `charset` that names UTF-16 is what an origin honouring it reads,
    // in either byte order for a bare `utf-16`. A CRS-only host, whose
    // scanner reads one order, refuses it in the header phase (B61, the
    // charset floor's `uncovered`); it passed before. Lane 1 reads the raw
    // bytes, which hold the payload as ASCII, and blocks it at any size since
    // B58, as it always blocked the small body.
    let declared = drive_body_crs(
        &engine,
        Some("application/json; charset=utf-16"),
        &dual_view(SQLI, 66_000),
    )
    .await;
    assert!(
        declared.blocked() && declared.rule == "BODY-CHARSET-001" && declared.detail.ends_with("(uncovered)"),
        "J15 charset=utf-16, CRS: {declared:?}"
    );
    let lane1 = drive_body(
        &engine,
        Some("application/json; charset=utf-16"),
        &dual_view(SQLI, 66_000),
    )
    .await;
    assert!(
        lane1.blocked() && lane1.rule.starts_with("SQLI-"),
        "J15 charset=utf-16, Lane 1: {lane1:?}"
    );
    // Under the opt-out the UTF-8 reading is inspected as well.
    expect_detected(&allowing_engine()?, &routed).await;
    Ok(())
}

/// R1-2: Python's `ElementTree` and a Java DOM apply an `<!ATTLIST>` default
/// to the element, so the application reads it as an attribute value.
#[tokio::test]
async fn r1_2_an_attribute_list_default_cannot_hide_a_payload() -> TestResult {
    let engine = shipped_engine()?;
    let (p, sq) = (pad(), SQLI.replace('\'', "&apos;"));
    let mut routed = Vec::new();
    let mut benign = Vec::new();
    let mut sniffed = Vec::new();
    for (form, fixed) in [("default", ""), ("#FIXED", "#FIXED ")] {
        let body = format!("<!DOCTYPE r [<!ATTLIST r a CDATA {fixed}\"{sq}\">]><r>{p}</r>").into_bytes();
        let quiet = format!("<!DOCTYPE r [<!ATTLIST r a CDATA {fixed}\"hello\">]><r>{p}</r>").into_bytes();
        for content_type in ["application/xml", "text/xml"] {
            routed.push((format!("X1 {form} {content_type}"), Some(content_type), body.clone()));
            benign.push((
                format!("X1 benign {form} {content_type}"),
                Some(content_type),
                quiet.clone(),
            ));
        }
        for content_type in [Some("text/plain"), None] {
            sniffed.push((format!("X1 {form} {content_type:?}"), content_type, body.clone()));
        }
    }
    expect_refused(&engine, &routed, None).await;
    expect_refused(&engine, &benign, Some("xml_entity")).await;
    expect_detected(&engine, &sniffed).await;
    let allowing = allowing_engine()?;
    let routed = routed
        .into_iter()
        .map(|(label, _, body)| (label, Some("application/xml"), body));
    expect_detected(&allowing, &routed.collect::<Vec<_>>()).await;
    Ok(())
}

/// R1-4: a sniffed XML attribute value or DOCTYPE over the 64 KiB carry cap
/// was skipped to the next `>`, unread; its bytes are now inspected as text.
#[tokio::test]
async fn r1_4_an_oversized_xml_construct_is_inspected_as_text() -> TestResult {
    let engine = shipped_engine()?;
    let (p, sq) = (pad(), SQLI.replace('\'', "&apos;"));
    let attribute = format!("<r a=\"{p}{p} {sq}\">x</r>").into_bytes();
    let doctype = format!("<!DOCTYPE r [<!ENTITY pad \"{p}{p}\"><!ENTITY e \"{sq}\">]><r>&e;</r>").into_bytes();
    // Completed from the carry: over the cap, under two windows.
    let carried = format!(
        "<!DOCTYPE r [<!ENTITY pad \"{}\"><!ENTITY e \"{sq}\">]><r>&e;</r>",
        "A".repeat(90_000)
    )
    .into_bytes();
    let mut cases = Vec::new();
    for content_type in [Some("text/plain"), None] {
        cases.push((
            format!("X8 attribute {content_type:?}"),
            content_type,
            attribute.clone(),
        ));
        cases.push((format!("X9 DOCTYPE {content_type:?}"), content_type, doctype.clone()));
        cases.push((
            format!("X9b carried DOCTYPE {content_type:?}"),
            content_type,
            carried.clone(),
        ));
    }
    expect_detected(&engine, &cases).await;
    let xml = Some("application/xml");
    let routed = [
        ("X8 attribute application/xml".to_string(), xml, attribute),
        ("X9 DOCTYPE application/xml".to_string(), xml, doctype),
    ];
    expect_refused(&engine, &routed, None).await;
    expect_detected(&allowing_engine()?, &routed).await;
    Ok(())
}

/// R1-6: `ElementTree` puts a namespace URI into the tag name, and a DOM that
/// is not namespace-aware returns `xmlns:x` from `getAttribute`.
#[tokio::test]
async fn r1_6_namespace_declarations_reach_the_injection_rules() -> TestResult {
    let engine = shipped_engine()?;
    let (p, sq) = (pad(), SQLI.replace('\'', "&apos;"));
    expect_detected(
        &engine,
        &[
            (
                "X7 xmlns:x".into(),
                Some("application/xml"),
                format!("<r xmlns:x=\"{sq}\"><x:a>{p}</x:a></r>").into_bytes(),
            ),
            (
                "X7b default xmlns".into(),
                Some("application/xml"),
                format!("<r xmlns=\"{sq}\">{p}</r>").into_bytes(),
            ),
        ],
    )
    .await;
    Ok(())
}

// ── Engine round 4: the gated UTF-8 reading (R2-1) ──────────────────────────

/// Deterministic xorshift bytes: binary bodies without system files.
struct Rng(u64);

impl Rng {
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n)
            .map(|_| {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                self.0.to_be_bytes()[4]
            })
            .collect()
    }
}

fn varint(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let low = u8::try_from(value & 0x7F).unwrap_or(0);
        value >>= 7;
        if value == 0 {
            out.push(low);
            return;
        }
        out.push(low | 0x80);
    }
}

/// A gRPC request frame (`00`, a big-endian length) around a protobuf
/// message of `records` records with varint, string, bytes and fixed64
/// fields: the review's `grpc_body`.
fn grpc_body(records: usize) -> Vec<u8> {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let words = [
        "alice",
        "order",
        "shipping address",
        "Berlin",
        "note: please deliver after 5pm",
        "item-4711",
        "blue widget",
    ];
    let mut message = Vec::new();
    for (i, word) in (0..records).zip(words.iter().cycle()) {
        let n = u64::try_from(i).unwrap_or(0);
        let mut record = vec![0x08];
        varint(n * 7919, &mut record);
        record.push(0x12);
        varint(u64::try_from(word.len()).unwrap_or(0), &mut record);
        record.extend_from_slice(word.as_bytes());
        let blob = rng.bytes(24);
        record.push(0x1A);
        varint(24, &mut record);
        record.extend_from_slice(&blob);
        record.push(0x21);
        record.extend_from_slice(&(f64::from(u32::try_from(i).unwrap_or(0)) * 1.5).to_le_bytes());
        message.push(0x0A);
        varint(u64::try_from(record.len()).unwrap_or(0), &mut message);
        message.extend_from_slice(&record);
    }
    let mut frame = vec![0];
    frame.extend_from_slice(&u32::try_from(message.len()).unwrap_or(u32::MAX).to_be_bytes());
    frame.extend_from_slice(&message);
    frame
}

/// A 16×16 32-bit icon, 1 150 bytes, laid out as real `.ico` files are.
fn icon() -> Vec<u8> {
    let mut body = vec![
        0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x10, 0x10, 0x00, 0x00, 0x01, 0x00, 0x20, 0x00, 0x68, 0x04, 0x00, 0x00,
        0x16, 0x00, 0x00, 0x00,
    ];
    for field in [40u32, 16, 32] {
        body.extend_from_slice(&field.to_le_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00, 0x20, 0x00]);
    for field in [0u32, 1088, 0, 0, 0, 0] {
        body.extend_from_slice(&field.to_le_bytes());
    }
    for pixel in 0..256usize {
        let colour = if (pixel / 16 + pixel % 16) % 2 == 0 {
            [0x33, 0x66, 0xCC, 0xFF]
        } else {
            [0xFF, 0xFF, 0xFF, 0x00]
        };
        body.extend_from_slice(&colour);
    }
    body.extend_from_slice(&[0; 64]);
    body
}

/// A named benign body and the `Content-Type`s it is sent under.
type Sample = (&'static str, Vec<u8>, Vec<Option<&'static str>>);

/// The benign binary corpus: each body with the types it is sent under.
fn binary_corpus() -> Vec<Sample> {
    const OCTETS: Option<&str> = Some("application/octet-stream");
    let mut rng = Rng(0xDEAD_BEEF_1234_5678);
    let mut mp4 = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom\x00\x00\x00\x08free".to_vec();
    mp4.extend_from_slice(&(1u32 << 20).saturating_add(8).to_be_bytes());
    mp4.extend_from_slice(b"mdat");
    mp4.extend(rng.bytes(1 << 20));
    let mut ttf = b"\x00\x01\x00\x00\x00\x0C\x00\x80\x00\x03\x00\x40".to_vec();
    for (i, tag) in [
        "cmap", "glyf", "head", "hhea", "hmtx", "loca", "maxp", "name", "OS/2", "post", "cvt ", "fpgm",
    ]
    .iter()
    .enumerate()
    {
        let i = u32::try_from(i).unwrap_or(0);
        ttf.extend_from_slice(tag.as_bytes());
        ttf.extend_from_slice(&(0x1234_5678u32 ^ i).to_be_bytes());
        ttf.extend_from_slice(&(204 + i * 20_000).to_be_bytes());
        ttf.extend_from_slice(&20_000u32.to_be_bytes());
    }
    ttf.extend(rng.bytes(260 * 1024 - ttf.len()));
    let mut little_endian = vec![0x10, 0x00, 0x00, 0x00];
    little_endian.extend(rng.bytes(512 * 1024));
    let mut wasm = b"\x00asm\x01\x00\x00\x00".to_vec();
    wasm.extend(rng.bytes(300 * 1024));
    vec![
        (
            "MP4",
            mp4,
            vec![Some("video/mp4"), Some("video/quicktime"), OCTETS, None],
        ),
        ("TrueType", ttf, vec![Some("font/ttf"), OCTETS, None]),
        (
            "ICO",
            icon(),
            vec![Some("image/x-icon"), Some("image/vnd.microsoft.icon"), OCTETS, None],
        ),
        (
            "gRPC",
            grpc_body(6000),
            vec![
                Some("application/grpc"),
                Some("application/grpc+proto"),
                Some("application/x-protobuf"),
                OCTETS,
                None,
            ],
        ),
        ("little-endian", little_endian, vec![OCTETS, None]),
        ("WASM", wasm, vec![Some("application/wasm"), None]),
    ]
}

/// R2-1: a sniffed binary body whose first four bytes hold a NUL is read in
/// UTF-8 only if that reading opens a JSON document; these never do, so they
/// pass at paranoia 1 and 2. At `1e1ac4b` that reading was CRS text, and
/// every case but the ICO one blocked at both levels; the ICO case is a
/// guard.
///
/// B58: Lane 1 reads a data body in every window, so a binary body passes
/// as opaque: by its type, or, sent untyped, by the NUL in its first window.
/// The untyped rows are `PUT`s: an untyped `POST` body is a form to Rack and
/// `WebOb`, so it is text whatever it holds (`lane1_large_bodies.rs`).
#[tokio::test]
async fn r2_1_benign_binary_bodies_pass() -> TestResult {
    let engine = shipped_engine()?;
    let mut wrong = Vec::new();
    for paranoia in [1, 2] {
        let host = host_at_paranoia(paranoia);
        for (format, body, content_types) in binary_corpus() {
            for content_type in content_types {
                let method = if content_type.is_none() { "PUT" } else { "POST" };
                let verdict = drive_windows_as(
                    &engine,
                    &host,
                    method,
                    content_type,
                    body.len(),
                    &gateway_windows(&body),
                )
                .await;
                if !verdict.allowed() {
                    wrong.push(format!("PL{paranoia} {format} {method} {content_type:?}: {verdict:?}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "benign binary bodies refused: {wrong:#?}");
    Ok(())
}

/// `20 00` and then `json`: the UTF-16LE reading stops at its second unit,
/// U+227B, and only the UTF-8 reading, NULs removed, is JSON.
fn utf8_only(json: &str) -> Vec<u8> {
    let mut body = vec![0x20, 0x00];
    body.extend_from_slice(json.as_bytes());
    body
}

/// The gateway's windows, but cut at odd offsets: a first window of
/// 65 537 bytes, then 65 533 new bytes each behind a 4 097-byte overlap.
fn odd_windows(body: &[u8]) -> Vec<(usize, &[u8])> {
    let mut out = vec![(0, body.get(..65_537.min(body.len())).unwrap_or_default())];
    let mut end = 65_537.min(body.len());
    while end < body.len() {
        let start = end - 4097;
        let next = (end + 65_533).min(body.len());
        out.push((start, body.get(start..next).unwrap_or_default()));
        end = next;
    }
    out
}

/// Blocked by a CRS rule: the payload was seen, not refused unread.
fn seen_by_crs(verdict: &Verdict) -> bool {
    verdict.blocked() && verdict.rule.starts_with("CRS-")
}

/// R2-1: the UTF-8 reading is inspected whenever it opens a JSON document,
/// wherever that happens in the body and wherever the windows fall.
#[tokio::test]
async fn r2_1_the_utf8_reading_is_inspected_when_it_opens_json() -> TestResult {
    let engine = shipped_engine()?;
    let (p, esc) = (pad(), escaped_sqli());
    let sniffed = [
        Some("text/plain"),
        None,
        Some("application/octet-stream"),
        Some("application/x-www-form-urlencoded"),
    ];
    let only_utf8 = utf8_only(&format!("{{\"pad\":\"{p}\",\"q\":\"{esc}\"}}"));
    let mut cases = Vec::new();
    for content_type in sniffed {
        for (form, value) in [("raw", SQLI), ("escaped", esc.as_str())] {
            cases.push((
                format!("J15 {form} {content_type:?}"),
                content_type,
                dual_view(value, 66_000),
            ));
        }
        cases.push((format!("UTF-8 only {content_type:?}"), content_type, only_utf8.clone()));
    }
    let mut late = [0x20, 0x00].repeat(70_000);
    late.extend_from_slice(format!("{{\"q\":\"{esc}\",\"pad\":\"{}\"}}", "A".repeat(1000)).as_bytes());
    for content_type in [Some("text/plain"), None] {
        cases.push((
            format!("opens in the third window {content_type:?}"),
            content_type,
            late.clone(),
        ));
    }
    // The CRS alone: Lane 1 reads these payloads too since B58.
    let mut wrong = Vec::new();
    for (label, content_type, body) in &cases {
        let verdict = drive_body_crs(&engine, *content_type, body).await;
        if !seen_by_crs(&verdict) {
            wrong.push(format!("{label}: {verdict:?}"));
        }
        let both = drive_body(&engine, *content_type, body).await;
        if !both.blocked() {
            wrong.push(format!("{label}, Lane 1 and CRS: {both:?}"));
        }
    }
    let json = Some("application/json");
    let routed = drive_body(&engine, json, &only_utf8).await;
    if !routed.blocked() {
        wrong.push(format!("UTF-8 only application/json: {routed:?}"));
    }
    let opted_out = drive_body_crs(&allowing_engine()?, json, &only_utf8).await;
    if !seen_by_crs(&opted_out) {
        wrong.push(format!("UTF-8 only application/json, opt-out: {opted_out:?}"));
    }
    // The payload at the first, second and third window boundary, just
    // before, on and after it, under gateway and odd windows: 30 runs.
    let host = crs_only_host();
    for boundary in [65_536usize, 126_976, 188_416] {
        for shift in [-40isize, -20, -1, 0, 30] {
            let at = boundary.saturating_add_signed(shift);
            // `20 00`, `{"pad":"` and the pad, then `","q":"`.
            let pad_len = at - 2 - 8 - 7;
            let body = utf8_only(&format!("{{\"pad\":\"{}\",\"q\":\"{esc}\"}}", "A".repeat(pad_len)));
            let plain = Some("text/plain");
            for (cut, windows) in [("gateway", gateway_windows(&body)), ("odd", odd_windows(&body))] {
                let verdict = drive_windows(&engine, &host, plain, body.len(), &windows).await;
                if !seen_by_crs(&verdict) {
                    wrong.push(format!("sweep {cut} payload at {at}: {verdict:?}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "UTF-8 reading not inspected: {wrong:#?}");
    Ok(())
}

/// Decision 3: the sniffing rule skips what Json.NET skips before a value,
/// NUL bytes and Unicode whitespace (U+00A0, U+2028, U+3000 and the rest)
/// and U+FEFF, in a UTF-8 body and in the UTF-8 reading of a zero-pattern
/// one.
#[tokio::test]
async fn sniffing_skips_what_json_net_skips() -> TestResult {
    let engine = shipped_engine()?;
    let document = format!("{{\"pad\":\"{}\",\"q\":\"{}\"}}", pad(), escaped_sqli());
    let prefixes: [&[u8]; 8] = [
        b"\xC2\xA0",
        b"\xC2\x85",
        b"\xE2\x80\xA8",
        b"\xE3\x80\x80",
        b"\x20\xEF\xBB\xBF",
        b"\x20\x20\x00",
        b"\x20\x20\x00\x00\x00",
        b"\x00\xC2\xA0",
    ];
    let mut wrong = Vec::new();
    for prefix in prefixes {
        let mut body = prefix.to_vec();
        body.extend_from_slice(document.as_bytes());
        for content_type in [Some("text/plain"), None, Some("application/octet-stream")] {
            // The CRS alone: Lane 1 reads the opened document too since B58.
            let verdict = drive_body_crs(&engine, content_type, &body).await;
            if !seen_by_crs(&verdict) {
                wrong.push(format!("{prefix:02X?} {content_type:?}: {verdict:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "openings not skipped: {wrong:#?}");
    Ok(())
}

/// The review's benign CJK document, 1 200 records.
fn cjk_records() -> String {
    let records: Vec<String> = (0..1200)
        .map(|i| {
            format!(
                "{{\"id\":{i},\"name\":\"张三\",\"city\":\"北京市朝阳区\",\"note\":\"请在下午五点后送货，谢谢\",\"tag\":\"東京都 渋谷区\"}}"
            )
        })
        .collect();
    format!("[{}]", records.join(","))
}

/// Residual R9: a BOM-less UTF-16 JSON document with CJK text, under an
/// unclaimed type, is read in UTF-8 too, and that reading is noise that
/// scores at paranoia 2. A byte-order mark, or a JSON type whose `charset`
/// names the encoding, avoids it. Pinned, as R6 is.
#[tokio::test]
async fn residual_r9_bomless_utf16_cjk_scores_at_paranoia_2() -> TestResult {
    let engine = shipped_engine()?;
    let doc = cjk_records();
    let (bomless, marked) = (utf16(&doc, false, false), utf16(&doc, false, true));
    let declared = Some("application/json; charset=utf-16");
    let mut wrong = Vec::new();
    for paranoia in [1, 2] {
        let host = host_at_paranoia(paranoia);
        let plain = drive_body_on(&engine, &host, Some("text/plain"), &bomless).await;
        let pinned = if paranoia == 1 {
            plain.allowed()
        } else {
            seen_by_crs(&plain)
        };
        if !pinned {
            wrong.push(format!("PL{paranoia} no BOM text/plain: {plain:?}"));
        }
        for (form, content_type, body) in [
            ("BOM", Some("text/plain"), &marked),
            ("charset=utf-16", declared, &bomless),
        ] {
            let verdict = drive_body_on(&engine, &host, content_type, body).await;
            if !verdict.allowed() {
                wrong.push(format!("PL{paranoia} {form}: {verdict:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "R9 changed: {wrong:#?}");
    Ok(())
}

/// A Connect / gRPC-Web JSON stream: each message behind a flag byte and a
/// big-endian length.
fn enveloped(messages: &[String]) -> Vec<u8> {
    let mut body = Vec::new();
    for message in messages {
        body.push(0);
        body.extend_from_slice(&u32::try_from(message.len()).unwrap_or(u32::MAX).to_be_bytes());
        body.extend_from_slice(message.as_bytes());
    }
    body
}

/// O-2 (residual R11): the enveloped streaming JSON types are sniffed, not
/// routed, so the 5-byte prefix does not refuse every such request as
/// `charset`. The stream opens no JSON document, so it reaches CRS as text,
/// as upstream's `REQUEST_BODY` for an unclaimed body: a payload in a message
/// is still seen by the rules that read the body as text.
#[tokio::test]
async fn enveloped_json_streams_are_sniffed_not_refused() -> TestResult {
    let engine = shipped_engine()?;
    let benign: Vec<String> = (0..2000)
        .map(|i| format!("{{\"id\":{i},\"sku\":\"SKU-{i:05}\",\"comment\":\"Delivered on time, thank you.\"}}"))
        .collect();
    let mut attacked = benign.clone();
    if let Some(message) = attacked.get_mut(1500) {
        *message = "{\"id\":1500,\"comment\":\"java.lang.Runtime.getRuntime().exec(\\\"id\\\")\"}".to_owned();
    }
    let (benign, attacked) = (enveloped(&benign), enveloped(&attacked));
    let mut wrong = Vec::new();
    for content_type in [
        "application/connect+json",
        "application/grpc+json",
        "application/grpc-web+json",
    ] {
        let verdict = drive_body(&engine, Some(content_type), &benign).await;
        if !verdict.allowed() {
            wrong.push(format!("benign {content_type}: {verdict:?}"));
        }
        let verdict = drive_body(&engine, Some(content_type), &attacked).await;
        if !seen_by_crs(&verdict) {
            wrong.push(format!("attacked {content_type}: {verdict:?}"));
        }
    }
    assert!(wrong.is_empty(), "enveloped streams: {wrong:#?}");
    Ok(())
}

/// The streaming RPC types whose envelope streams are sniffed (R11).
const ENVELOPE_TYPES: [&str; 3] = [
    "application/connect+json",
    "application/grpc+json",
    "application/grpc-web+json",
];

/// ASCII text in IBM037 (EBCDIC); other bytes become `?`.
fn ebcdic(text: &str) -> Vec<u8> {
    text.bytes()
        .map(|b| match b {
            b' ' => 0x40,
            b'{' => 0xC0,
            b'}' => 0xD0,
            b'"' => 0x7F,
            b':' => 0x7A,
            b',' => 0x6B,
            b'\'' => 0x7D,
            b'-' => 0x60,
            b'a'..=b'i' => 0x81 + (b - b'a'),
            b'j'..=b'r' => 0x91 + (b - b'j'),
            b's'..=b'z' => 0xA2 + (b - b's'),
            b'A'..=b'I' => 0xC1 + (b - b'A'),
            b'J'..=b'R' => 0xD1 + (b - b'J'),
            b'S'..=b'Z' => 0xE2 + (b - b'S'),
            b'0'..=b'9' => 0xF0 + (b - b'0'),
            _ => 0x6F,
        })
        .collect()
}

/// R4-1: under the streaming RPC types only an envelope stream (no
/// `charset`, a request flag byte first) is sniffed. Any other body keeps
/// the routed JSON contract, because Spring (Jackson) and ASP.NET Core
/// (Json.NET) read `application/*+json` as JSON in the declared `charset`.
/// At `e6995c1` every refusal below was `Allow`.
#[tokio::test]
async fn r4_1_only_an_envelope_stream_leaves_the_json_contract() -> TestResult {
    // `charset=ibm037` is refused by CRS-920480 in the header phase on the
    // shipped engine; the body reader's verdict is read with it off.
    let (engine, allowing) = (engine_without_the_charset_rules()?, allowing_engine()?);
    let p = pad();
    let in_ebcdic = ebcdic(&format!("{{\"pad\":\"{p}\",\"q\":\"{SQLI}\"}}"));
    let behind_ls = utf16(&format!("\u{2028}{{\"pad\":\"{p}\",\"q\":\"{SQLI}\"}}"), false, false);
    let broken = format!("{{\"pad\":\"{p}\",\"q\":\"hello\" ~ }}").into_bytes();
    let messages: Vec<String> = (0..2000)
        .map(|i| format!("{{\"id\":{i},\"sku\":\"SKU-{i:05}\",\"comment\":\"Delivered on time, thank you.\"}}"))
        .collect();
    let mut flagged = enveloped(&messages);
    if let Some(flag) = flagged.first_mut() {
        *flag = 1;
    }
    let mut wrong = Vec::new();
    for media in ENVELOPE_TYPES {
        for (label, content_type, body, reason) in [
            ("IBM037", format!("{media}; charset=ibm037"), &in_ebcdic, "charset"),
            (
                "U+2028 UTF-16LE",
                format!("{media}; charset=utf-16le"),
                &behind_ls,
                "charset",
            ),
            ("inner syntax error", media.to_owned(), &broken, "json_syntax"),
        ] {
            let verdict = drive_body(&engine, Some(&content_type), body).await;
            if !verdict.failed_closed(reason) {
                wrong.push(format!("{label} {content_type}: {verdict:?}"));
            }
        }
        let forwarded = drive_body(&allowing, Some(media), &broken).await;
        if !forwarded.allowed() {
            wrong.push(format!("inner syntax error {media}, allow: {forwarded:?}"));
        }
        let stream = drive_body(&engine, Some(media), &flagged).await;
        if !stream.allowed() {
            wrong.push(format!("benign stream, flag 01, {media}: {stream:?}"));
        }
        // A stream sent with a `charset` is not an envelope stream (R11).
        let declared = format!("{media}; charset=utf-8");
        let stream = drive_body(&engine, Some(&declared), &flagged).await;
        if !stream.failed_closed("charset") {
            wrong.push(format!("benign stream, {declared}: {stream:?}"));
        }
    }
    assert!(wrong.is_empty(), "envelope types: {wrong:#?}");
    Ok(())
}

/// R4-2: a declared UTF-16 or UTF-32 `charset` without a byte-order mark
/// must agree with the zero-byte pattern of its width, and of its byte
/// order when it names one. A UTF-16LE body led by U+3000 starts
/// `00 30 7B 00`: by its bytes it is UTF-16BE (`0`, then trailing data),
/// while ASP.NET Core decodes it as UTF-16LE, skips U+3000 and reads the
/// document. At `e6995c1` every refusal below was `Allow`.
#[tokio::test]
async fn r4_2_a_declared_wide_charset_must_match_the_zero_bytes() -> TestResult {
    let engine = shipped_engine()?;
    let doc = format!("\u{3000}{{\"pad\":\"{}\",\"q\":\"{SQLI}\"}}", pad());
    let (le16, le32) = (utf16(&doc, false, false), utf32(&doc, false, false));
    let mut wrong = Vec::new();
    for (content_type, body) in [
        ("application/json; charset=utf-16le", &le16),
        ("application/json; charset=utf-16", &le16),
        ("application/json; charset=utf-16be", &le16),
        ("application/vnd.api+json; charset=utf-16le", &le16),
        ("application/connect+json; charset=utf-16le", &le16),
        ("application/connect+json; charset=utf-16", &le16),
        ("application/json; charset=utf-32le", &le32),
        ("application/json; charset=utf-32", &le32),
    ] {
        let verdict = drive_body(&engine, Some(content_type), body).await;
        if !verdict.failed_closed("charset") {
            wrong.push(format!("U+3000 {content_type}: {verdict:?}"));
        }
    }
    // Benign wide bodies under a matching `charset` pass, with and without
    // a byte-order mark. The one exception is orderless `utf-16` over a
    // big-endian body without a mark: `utf-16` is little-endian (R5-1).
    let benign = "{\"name\":\"Zoë Müller\",\"city\":\"東京\",\"note\":\"Please leave it at the door.\"}";
    let mut forms = Vec::new();
    for (big_endian, order) in [(false, "le"), (true, "be")] {
        for bom in [false, true] {
            for (width, body) in [
                ("16", utf16(benign, big_endian, bom)),
                ("32", utf32(benign, big_endian, bom)),
            ] {
                let orderless = width == "16" && big_endian && !bom;
                forms.push((format!("utf-{width}{order}"), body.clone(), bom, false));
                forms.push((format!("utf-{width}"), body, bom, orderless));
            }
        }
    }
    for (name, body, bom, refused) in &forms {
        let content_type = format!("application/json; charset={name}");
        let verdict = drive_body(&engine, Some(&content_type), body).await;
        let expected = if *refused {
            verdict.failed_closed("charset")
        } else {
            verdict.allowed()
        };
        if !expected {
            wrong.push(format!("benign {content_type} bom={bom}: {verdict:?}"));
        }
    }
    assert!(wrong.is_empty(), "declared wide charsets: {wrong:#?}");
    Ok(())
}

/// R5-1: an orderless `charset=utf-16` is little-endian, as ASP.NET Core
/// decodes it (`Encoding.Unicode`). A body whose leading code units show the
/// big-endian pattern but read, little-endian, as Unicode whitespace
/// (`00 20` is U+2000, `00 30` is U+3000), followed by a UTF-16LE document,
/// was read by its bytes as UTF-16BE noise while Json.NET skips the
/// whitespace and reads the document. At `1e882eb` every row was `Allow`.
///
/// B58: a body that names its byte order (`charset=utf-16le`) is read by
/// Lane 1 in that order whatever its first bytes show, so Lane 1 may refuse
/// its injection (in `body(transcoded)`) before the scanner refuses its
/// charset. Either refusal holds the request. B61: a bare `utf-16` is read
/// by Lane 1 in both orders on every route, little-endian first, so the same
/// holds for it.
#[tokio::test]
async fn r5_1_an_orderless_utf16_charset_is_little_endian() -> TestResult {
    let engine = shipped_engine()?;
    let leads: [&[u8]; 4] = [b"\0 \x000", b"\x000\0 ", b"\0 \0 \x000", b"\x000\x000"];
    let documents = [
        format!("{{\"pad\":\"{}\",\"q\":\"{SQLI}\"}}", pad()),
        format!("{{\"pad\":\"{}\",\"q\":\"{}\"}}", pad(), escaped_sqli()),
        format!("{{\"q\":\"{SQLI}\"}}"),
    ];
    let mut wrong = Vec::new();
    for content_type in [
        "application/json; charset=utf-16",
        "application/vnd.api+json; charset=utf-16",
        "text/json; charset=utf-16",
        "application/connect+json; charset=utf-16",
        "application/json; charset=utf-16le",
    ] {
        for (n, document) in documents.iter().enumerate() {
            for lead in leads {
                let mut body = lead.to_vec();
                body.extend_from_slice(&utf16(document, false, false));
                let verdict = drive_body(&engine, Some(content_type), &body).await;
                let read_in_its_order =
                    verdict.blocked() && verdict.rule == "SQLI-001" && verdict.detail.contains("body(transcoded");
                if !verdict.failed_closed("charset") && !read_in_its_order {
                    wrong.push(format!("{content_type} document {n} lead {lead:02X?}: {verdict:?}"));
                }
            }
        }
    }
    // .NET's `Encoding.Unicode` sends little-endian without a mark; Java and
    // Python mark their `UTF-16`.
    let benign = "{\"name\":\"Zoë Müller\",\"city\":\"東京\",\"note\":\"Please leave it at the door.\"}";
    for (label, body) in [
        ("LE", utf16(benign, false, false)),
        ("LE with a mark", utf16(benign, false, true)),
        ("BE with a mark", utf16(benign, true, true)),
    ] {
        let verdict = drive_body(&engine, Some("application/json; charset=utf-16"), &body).await;
        if !verdict.allowed() {
            wrong.push(format!("benign {label}: {verdict:?}"));
        }
    }
    assert!(wrong.is_empty(), "orderless utf-16: {wrong:#?}");
    Ok(())
}

/// A message of exactly `len` bytes: `{"c":"aaa…"}`.
fn message_of(len: usize) -> String {
    format!("{{\"c\":\"{}\"}}", "a".repeat(len.saturating_sub(8)))
}

/// R5-2: under the streaming RPC types without a `charset`, a body that is
/// a NUL and then a JSON string is read by Json.NET as that string (it skips
/// the NUL), and ASP.NET Core with Newtonsoft.Json binds it to a string
/// parameter. An envelope stream's readings therefore also open on `"` and
/// `'`. At `1e882eb` every attack row was `Allow`. Real streams whose first
/// message length opens such a string still pass at paranoia 1; the
/// paranoia 2 outcome is printed for the record.
#[tokio::test]
#[allow(clippy::print_stdout)] // The paranoia 2 outcomes are reported, not asserted.
async fn r5_2_a_root_string_behind_a_nul_is_read_under_the_stream_types() -> TestResult {
    let engine = shipped_engine()?;
    let p = pad();
    let strings = [
        format!("\"{p}{SQLI}\""),
        format!("\"{p}{}\"", escaped_sqli()),
        format!("'{p}{}'", SQLI.replace('\'', "\\'")),
    ];
    let leads: [&[u8]; 4] = [b"\0", b"\0\0\0\0", b"\0\0\0", b"\0 "];
    let mut wrong = Vec::new();
    for media in ENVELOPE_TYPES {
        for (n, string) in strings.iter().enumerate() {
            for lead in leads {
                let mut body = lead.to_vec();
                body.extend_from_slice(string.as_bytes());
                // The CRS alone: Lane 1 reads these bodies too since B58.
                let verdict = drive_body_crs(&engine, Some(media), &body).await;
                if !seen_by_crs(&verdict) {
                    wrong.push(format!("{media} string {n} lead {lead:02X?}: {verdict:?}"));
                }
            }
        }
    }
    for first in [34, 39, 8_704, 9_984, 10_018] {
        let mut messages = vec![message_of(first)];
        messages.extend(
            (0..1500).map(|i| {
                format!("{{\"id\":{i},\"sku\":\"SKU-{i:05}\",\"comment\":\"Delivered on time, thank you.\"}}")
            }),
        );
        let body = enveloped(&messages);
        for paranoia in [1, 2] {
            let verdict = drive_body_on(
                &engine,
                &host_at_paranoia(paranoia),
                Some("application/connect+json"),
                &body,
            )
            .await;
            if paranoia == 1 && !verdict.allowed() {
                wrong.push(format!("benign stream, first message {first} bytes, PL1: {verdict:?}"));
            }
            println!("R5-2 benign stream, first message {first} bytes, PL{paranoia}: {verdict:?}");
        }
    }
    assert!(wrong.is_empty(), "root strings behind a NUL: {wrong:#?}");
    Ok(())
}

// ── 7.3 the fail-closed contract ─────────────────────────────────────────────

#[tokio::test]
async fn an_uninspectable_routed_body_fails_closed() -> TestResult {
    let engine = shipped_engine()?;
    let json = Some("application/json");
    let xml = Some("application/xml");

    let c1 = drive_body(&engine, json, br#"{"a" "b"}"#).await;
    assert!(c1.failed_closed("json_syntax"), "{c1:?}");
    assert!(c1.detail.contains("at byte 5"), "{c1:?}");

    let c3 = drive_body(&engine, Some("text/plain"), b"{oops this is prose}").await;
    assert!(c3.allowed(), "C3 a sniffed body never fails closed: {c3:?}");

    let c4 = drive_body(&engine, json, br#"{"a":"b""#).await;
    assert!(c4.allowed(), "C4 a truncated body is not a failure: {c4:?}");

    let c5 = drive_body(&engine, json, &utf16(r#"{"a":"b"}"#, false, true)).await;
    assert!(c5.allowed(), "C5 a UTF-16 body is transcoded and read: {c5:?}");
    let without_the_charset_rules = engine_without_the_charset_rules()?;
    let c5b = drive_body(
        &without_the_charset_rules,
        Some("application/json; charset=utf-7"),
        br#"{"a":"b"}"#,
    )
    .await;
    assert!(c5b.failed_closed("charset"), "C5 {c5b:?}");

    let c6 = drive_body(&engine, xml, b"<r a=>x</r>").await;
    assert!(c6.failed_closed("xml_syntax"), "C6 {c6:?}");

    let big_tag = format!("<r><t a=\"{}\">x</t></r>", "A".repeat(70 * 1024));
    let c7 = drive_body(&engine, xml, big_tag.as_bytes()).await;
    assert!(c7.failed_closed("xml_markup_bytes"), "C7 {c7:?}");

    let cdata = format!("<r><![CDATA[{}]]><q>{SQLI}</q></r>", "A".repeat(100 * 1024));
    let c8 = drive_body(&engine, xml, cdata.as_bytes()).await;
    assert!(c8.blocked() && c8.rule != FAIL_CLOSED, "C8 {c8:?}");

    let c11 = drive_windows(
        &engine,
        &host(),
        json,
        140_000,
        &[(0, br#"{"a":"x","#), (70_000, br#""b":"y"}"#)],
    )
    .await;
    assert!(c11.failed_closed("window_desync"), "C11 {c11:?}");
    Ok(())
}

#[tokio::test]
async fn the_fail_closed_rule_follows_the_policy_and_the_host() -> TestResult {
    let mut cfg = shipped_config()?;
    let json = Some("application/json");
    let malformed = br#"{"a" "b"}"#;

    let log_only = Arc::new(HostConfig {
        log_only_mode: true,
        ..(*host()).clone()
    });
    let no_crs = Arc::new(HostConfig {
        defense_config: DefenseConfig {
            owasp_set: false,
            ..DefenseConfig::default()
        },
        ..(*host()).clone()
    });
    let engine = build_engine(&cfg)?;
    let c9 = drive_body_on(&engine, &log_only, json, malformed).await;
    assert!(
        c9.action == Action::LogOnly && c9.rule == FAIL_CLOSED,
        "C9 log_only_mode logs instead: {c9:?}"
    );
    let c10 = drive_body_on(&engine, &no_crs, json, malformed).await;
    assert!(c10.allowed(), "C10 a host without CRS is not scanned: {c10:?}");

    cfg.content_security.uninspectable_body = "allow".to_string();
    let allowing = build_engine(&cfg)?;
    let c2 = drive_body(&allowing, json, malformed).await;
    assert!(c2.allowed(), "C2 the opt-out forwards it: {c2:?}");
    // The opt-out never hides an attack: CRS still reads the literals.
    let attack = format!(r#"{{"a" "{}"}}"#, escaped_sqli());
    let attacked = drive_body(&allowing, json, attack.as_bytes()).await;
    assert!(attacked.blocked() && attacked.rule != FAIL_CLOSED, "{attacked:?}");

    cfg.content_security.uninspectable_body = "log".to_string();
    assert!(
        cfg.content_security.validate().is_err(),
        "C12 an unknown policy is refused"
    );
    Ok(())
}

// ── 7.3 benign bodies ────────────────────────────────────────────────────────

/// `tests/perf/run.sh` `body-1mb`: 11 000 records, Python's default separators.
fn perf_body_1mb() -> String {
    let mut body = String::from(r#"{"records": ["#);
    for i in 0..11_000 {
        if i > 0 {
            body.push_str(", ");
        }
        let _ = write!(body, r#"{{"id": {i}, "payload": "{}"}}"#, "d7e3b9a1c5".repeat(8));
    }
    body.push_str("]}");
    body
}

/// B2: 1 MiB of nested API objects whose keys include `url`, `html_url` and
/// `print` (the keys an `&`-joined fold turned into CRS-932370 matches), with
/// `\u00e9`-style escapes, `\/` in URLs, a text value over 64 KiB and an
/// NDJSON trailing record.
fn benign_rich_json() -> String {
    let mut body = String::from("{\"items\": [");
    let mut i = 0;
    while body.len() < 1024 * 1024 {
        if i > 0 {
            body.push(',');
        }
        let _ = write!(
            body,
            r#"{{"id":{i},"name":"Caf{BS}u00e9 {i}","url":"https:{BS}/{BS}/api.example.com{BS}/items{BS}/{i}","html_url":"https:{BS}/{BS}/example.com{BS}/items{BS}/{i}","print":true,"type":"Item","tags":["a","b"],"meta":{{"ok":true,"n":null,"score":{i}.5}}}}"#
        );
        i += 1;
    }
    let long_text = "Lorem ipsum dolor sit amet, consectetur adipiscing elit. ".repeat(1500);
    let _ = write!(body, "],\"description\":\"{long_text}\"}}\n{{\"next\":\"record\"}}\n");
    body
}

/// A GitHub-style issue list of `issues` objects. Each carries the API's URL
/// fields, a nested user and labels (about 33 leaves), so 400 of them put far
/// more than 512 leaves in every 64 KiB window and the fold runs on realistic
/// keys.
///
/// The user's `node_id` is GitHub's base64 value with its `==` padding
/// stripped: CRS-942120 at paranoia 2 flags `==` on its own, in any body of
/// any size, which has nothing to do with the structured-body scanner.
fn github_like_bulk(issues: usize) -> String {
    let api = format!("https:{BS}/{BS}/api.github.com{BS}/repos{BS}/octo-org{BS}/widgets");
    let web = format!("https:{BS}/{BS}/github.com{BS}/octo-org{BS}/widgets");
    let mut body = String::from("[");
    for n in 1..=issues {
        if n > 1 {
            body.push(',');
        }
        let _ = write!(
            body,
            r#"{{"url":"{api}{BS}/issues{BS}/{n}","repository_url":"{api}","labels_url":"{api}{BS}/issues{BS}/{n}{BS}/labels","comments_url":"{api}{BS}/issues{BS}/{n}{BS}/comments","events_url":"{api}{BS}/issues{BS}/{n}{BS}/events","html_url":"{web}{BS}/issues{BS}/{n}","id":{id},"node_id":"I_kwDOAbc{n}","number":{n},"title":"Widget fails to render on page {n}","user":{{"login":"octocat","id":583231,"node_id":"MDQ6VXNlcjU4MzIzMQ","avatar_url":"https:{BS}/{BS}/avatars.githubusercontent.com{BS}/u{BS}/583231?v=4","url":"https:{BS}/{BS}/api.github.com{BS}/users{BS}/octocat","html_url":"https:{BS}/{BS}/github.com{BS}/octocat","type":"User","site_admin":false}},"labels":[{{"id":208045946,"name":"bug","color":"d73a4a","default":true,"description":"Something isn't working"}}],"state":"open","locked":false,"assignee":null,"comments":{c},"created_at":"2026-12-0{d}T10:2{d}:00Z","updated_at":"2026-12-0{d}T11:0{d}:00Z","closed_at":null,"author_association":"CONTRIBUTOR","print":false,"body":"Steps to reproduce: open the page, scroll to the bottom and wait.{BS}nExpected: the widget renders.{BS}nActual: it stays blank."}}"#,
            id = 1_000_000 + n,
            c = n % 7,
            d = n % 8 + 1,
        );
    }
    body.push(']');
    body
}

fn benign_soap() -> String {
    let mut body = String::from(
        r#"<?xml version="1.0" encoding="UTF-8"?><soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"><soap:Body><m:Orders xmlns:m="https://example.com/orders">"#,
    );
    let _ = write!(
        body,
        "<m:Note><![CDATA[{}]]></m:Note>",
        "Plain note text. ".repeat(6000)
    );
    let mut i = 0;
    while body.len() < 1024 * 1024 {
        let _ = write!(
            body,
            r#"<m:Order id="{i}" currency="EUR" status="open"><m:Item sku="SKU-{i}" qty="2">Widget &amp; gadget {i}</m:Item></m:Order>"#
        );
        i += 1;
    }
    body.push_str("</m:Orders></soap:Body></soap:Envelope>");
    body
}

/// Residual R6 (design addendum, `docs/dos-budget.md`), pinned as known
/// behaviour: at paranoia 2 the folded member of a bulk JSON window is scored
/// as one combined value and benign data blocks. Accepted with the 512-member
/// cap and the fold; a change to either must update this test on purpose.
#[tokio::test]
async fn residual_r6_paranoia_2_scores_the_fold_of_a_bulk_payload() -> TestResult {
    let engine = shipped_engine()?;
    let bulk = github_like_bulk(400);
    let verdict = drive_body_on(&engine, &host_at_paranoia(2), Some("application/json"), bulk.as_bytes()).await;
    assert!(verdict.blocked(), "R6 changed: {verdict:?}");
    assert!(
        verdict.rule.starts_with("CRS-"),
        "R6 is a CRS score, not a fail-closed: {verdict:?}"
    );
    Ok(())
}

fn host_at_paranoia(paranoia: u8) -> Arc<HostConfig> {
    Arc::new(HostConfig {
        defense_config: DefenseConfig {
            owasp_paranoia: paranoia,
            ..DefenseConfig::default()
        },
        ..(*host()).clone()
    })
}

/// A bulk API payload with more than 512 leaves in every window passes CRS at
/// paranoia 1, the shipped level. At paranoia 2 the CRS rules that score the
/// concatenation of many values in one member fire on the per-window fold
/// (residual R6, pinned below), so paranoia 2 is asserted on an API payload
/// below the member cap.
#[tokio::test]
async fn a_bulk_api_payload_passes_crs() -> TestResult {
    let engine = shipped_engine()?;
    let bulk = github_like_bulk(400);
    assert!(bulk.len() > 2 * WINDOW, "the payload spans several windows");
    let pl1 = drive_body_on(&engine, &host_at_paranoia(1), Some("application/json"), bulk.as_bytes()).await;
    assert!(pl1.allowed(), "PL1: {pl1:?}");

    let page = github_like_bulk(9);
    let pl2 = drive_body_on(&engine, &host_at_paranoia(2), Some("application/json"), page.as_bytes()).await;
    assert!(pl2.allowed(), "PL2: {pl2:?}");
    Ok(())
}

#[tokio::test]
async fn benign_large_bodies_pass() -> TestResult {
    let engine = shipped_engine()?;
    let mut tolerated = b"\xEF\xBB\xBF".to_vec();
    tolerated.extend_from_slice(b"{\n  // a comment\n  \"name\": \"value\",\n  \"list\": [1, 2, 3,],\n}");
    for (label, content_type, body) in [
        ("B1 body-1mb recipe", "application/json", perf_body_1mb().into_bytes()),
        (
            "B2 rich 1 MiB JSON",
            "application/json",
            benign_rich_json().into_bytes(),
        ),
        ("B3 1 MiB SOAP", "application/soap+xml", benign_soap().into_bytes()),
        ("B4 BOM, comment, trailing commas", "application/json", tolerated),
    ] {
        assert!(
            label.starts_with("B4") || body.len() >= 1024 * 1024,
            "{label} is too small"
        );
        // B58: up to 1 MiB of data is read by default and a larger body is
        // refused; these are larger, so they run on a host whose limit is
        // raised to 2 MiB, where Lane 1 reads every window of them too.
        let verdict = drive_body_on(&engine, &large_body_host(), Some(content_type), &body).await;
        assert!(verdict.allowed(), "{label}: {verdict:?}");
        let default = drive_body(&engine, Some(content_type), &body).await;
        let expected = if body.len() > 1024 * 1024 {
            "BODY-LIMIT-001"
        } else {
            "-"
        };
        assert!(
            default.rule == expected && (default.allowed() || default.action == Action::Block(413)),
            "{label} at the default limit: {default:?}"
        );
    }
    Ok(())
}

/// The default host with `defense_config.max_data_body_bytes` at 2 MiB.
fn large_body_host() -> Arc<HostConfig> {
    Arc::new(HostConfig {
        defense_config: DefenseConfig {
            max_data_body_bytes: Some(2 * 1024 * 1024),
            ..DefenseConfig::default()
        },
        ..(*host()).clone()
    })
}
