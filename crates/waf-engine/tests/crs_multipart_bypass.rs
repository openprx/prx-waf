//! Multipart request bodies through the whole engine.
//!
//! Every case runs a real `WafEngine` built from the shipped
//! `configs/default.toml` with the OWASP CRS loaded, a benign browser
//! `User-Agent`, the prx-waf-native Lane 1 detectors off for the host (as the
//! ftw harness isolates CRS, `tests/ftw/run.sh`: these cases pin the strict
//! multipart refusal and the CRS verdict, which a Lane 1 rule reading the
//! same payload first would otherwise decide; one case keeps Lane 1 on), and
//! the request driven the way the gateway drives it: the
//! header phase through `inspect_with_state`, then the body cut into 64 KiB
//! windows with a 4 KiB overlap, each in its own `RequestCtx` carrying the
//! declared `Content-Length` (or none, for a chunked body), one
//! `ContentInspectionState` for the whole request, and a request that blocks
//! as soon as one phase or window blocks.
//!
//! The regression cases keep the audit's proof-of-concept inputs verbatim
//! (the `REAL` / `zz` boundaries, the `ontoggle` payload, the `A\xff.TXT`
//! decoy and the `s\xff.php` upload) with the assertions inverted: each was a
//! bypass and must block now. The controls must block before and after; the
//! benign cases pin what the strict multipart rule must not refuse.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use waf_common::config::load_config;
use waf_common::{HostConfig, RequestCtx, WafAction, WafDecision};
use waf_engine::checks::content_security::Lane2Clock;
use waf_engine::engine::BodyWindow;
use waf_engine::{
    CommunityClient, CommunityReporter, ContentInspectionState, RuleOverrideSpec, RuleState,
    RuntimeContentSecurityConfig, WafEngine, WafEngineConfig,
};
use waf_storage::Database;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BROWSER_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
                          (KHTML, like Gecko) Chrome/120.0 Safari/537.36";

/// The gateway's inspection window and overlap.
const WINDOW: usize = 64 * 1024;
const OVERLAP: usize = 4 * 1024;

/// The strict multipart refusal.
const STRICT: &str = "BODY-200003";

/// The audit's XSS payload: an event handler CRS catches as a form field.
const XSS: &str = "<details open ontoggle=alert(1)>";

/// The audit's web shell, uploaded under the `.php` name.
const SHELL: &[u8] = b"<?=`$_GET[0]`?>";

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// A clock that never moves, for the Lane 1 deadline (`LANE1-002`, B53 D5):
/// the verdicts below must not depend on how loaded the test host is.
fn frozen_lane1_clock() -> Lane2Clock {
    let frozen = Instant::now();
    Lane2Clock::from_fn(move || frozen)
}

fn shipped_engine() -> Result<WafEngine, Box<dyn std::error::Error>> {
    // CRS and rule files are resolved relative to the working directory.
    std::env::set_current_dir(repo_root())?;
    let cfg = load_config("configs/default.toml")?;
    let mut content_security = RuntimeContentSecurityConfig::compile(&cfg.content_security)?;
    content_security.lane1_clock = frozen_lane1_clock();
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

/// The shipped engine with CRS-920480 off, for the cases whose `charset`
/// parameter holds something that is not a charset name, such as
/// `charset="boundary=zz"`. CRS-920480 refuses those in the header phase
/// (B59), before the multipart reader sees the body; with it off, these cases
/// show the reader refusing the same headers on a host that switches the
/// charset rule off.
fn engine_without_the_charset_rule() -> Result<WafEngine, Box<dyn std::error::Error>> {
    let engine = shipped_engine()?;
    let report = engine.owasp_check().load_overrides(&[RuleOverrideSpec {
        rule_id: "CRS-920480".into(),
        host_code: None,
        state: RuleState::Disabled,
    }]);
    assert!(report.unknown_rule_ids.is_empty(), "{report:?}");
    Ok(engine)
}

/// The host as the shipped configuration sets it up, Lane 1 included.
fn shipped_host() -> HostConfig {
    HostConfig {
        code: "h1".into(),
        host: "example.com".into(),
        guard_status: true,
        ..HostConfig::default()
    }
}

/// The host every case but one runs under: the shipped one with the
/// prx-waf-native Lane 1 detectors off, as `tests/ftw/run.sh` configures its
/// hosts, so the strict multipart refusal and CRS decide.
fn host() -> Arc<HostConfig> {
    let mut host = shipped_host();
    let defense = &mut host.defense_config;
    defense.bot = false;
    defense.sqli = false;
    defense.xss = false;
    defense.scan = false;
    defense.rce = false;
    defense.sensitive = false;
    defense.dir_traversal = false;
    defense.owasp_set = true;
    Arc::new(host)
}

/// A distinct documentation-range client per request, so the shipped CC
/// limiter never sees a burst from one address when a case is repeated.
fn client(n: usize) -> IpAddr {
    let [_, _, high, low] = u32::try_from(n).unwrap_or(u32::MAX).to_be_bytes();
    IpAddr::from([198, 18, high, low])
}

/// How a request frames its body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    /// `Content-Length` of the whole body.
    Declared,
    /// `Transfer-Encoding: chunked`: the gateway knows no length (`0`).
    Chunked,
}

fn ctx(host: &Arc<HostConfig>, ip: IpAddr, content_type: &str, window: &[u8], declared: Option<usize>) -> RequestCtx {
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), content_type.to_string());
    match declared {
        Some(length) => headers.insert("content-length".to_string(), length.to_string()),
        None => headers.insert("transfer-encoding".to_string(), "chunked".to_string()),
    };
    headers.insert("user-agent".to_string(), BROWSER_UA.to_string());
    RequestCtx {
        req_id: "crs-multipart".into(),
        client_ip: ip,
        client_port: 0,
        method: "POST".into(),
        host: "example.com".into(),
        port: 80,
        path: "/profile".into(),
        query: String::new(),
        headers,
        body_preview: Bytes::copy_from_slice(window),
        content_length: declared.map_or(0, |length| u64::try_from(length).unwrap_or(u64::MAX)),
        is_tls: false,
        host_config: Arc::clone(host),
        geo: None,
    }
}

/// What the engine decided for a whole request, or for one window.
#[derive(Debug, PartialEq, Eq)]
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

    fn blocked(&self) -> bool {
        self.action == "block 403"
    }

    fn allowed(&self) -> bool {
        self.action == "allow"
    }

    /// Refused by the strict multipart rule, for `reason`.
    fn strict(&self, reason: &str) -> bool {
        self.blocked() && self.rule == STRICT && self.detail.contains(&format!("({reason})"))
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

/// One request, as the gateway runs it: the header phase with no body, then
/// every body window in order with one shared state. Returns the first
/// decision that is not `Allow`, or `Allow`.
async fn drive_framed(engine: &WafEngine, ip: IpAddr, content_type: &str, body: &[u8], framing: Framing) -> Verdict {
    drive_framed_on(engine, &host(), ip, content_type, body, framing).await
}

/// [`drive_framed`] under `host`.
async fn drive_framed_on(
    engine: &WafEngine,
    host: &Arc<HostConfig>,
    ip: IpAddr,
    content_type: &str,
    body: &[u8],
    framing: Framing,
) -> Verdict {
    let declared = (framing == Framing::Declared).then_some(body.len());
    let mut state = engine.new_content_inspection_state();
    let mut header = ctx(host, ip, content_type, &[], declared);
    let decision = engine.inspect_with_state(&mut header, &mut state).await;
    if !matches!(decision.action, WafAction::Allow) {
        return Verdict::of(decision);
    }
    for (offset, window) in gateway_windows(body) {
        let mut window_ctx = ctx(host, ip, content_type, window, declared);
        let offset = u64::try_from(offset).unwrap_or(u64::MAX);
        let decision = engine
            .inspect_body_window(&mut window_ctx, &mut state, BodyWindow { offset })
            .await;
        if !matches!(decision.action, WafAction::Allow) {
            return Verdict::of(decision);
        }
    }
    Verdict::of(WafDecision::allow())
}

async fn drive_from(engine: &WafEngine, ip: IpAddr, content_type: &str, body: &[u8]) -> Verdict {
    drive_framed(engine, ip, content_type, body, Framing::Declared).await
}

async fn drive(engine: &WafEngine, content_type: &str, body: &[u8]) -> Verdict {
    drive_from(engine, client(0), content_type, body).await
}

// ── Envelope builders (the audit harness's, verbatim) ────────────────────────

fn mp_field(boundary: &str, name: &str, value: &str) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    v.extend_from_slice(format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes());
    v.extend_from_slice(value.as_bytes());
    v.extend_from_slice(b"\r\n");
    v
}

fn mp_file_raw(boundary: &str, name: &str, filename: &[u8], content: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    v.extend_from_slice(b"Content-Disposition: form-data; name=\"");
    v.extend_from_slice(name.as_bytes());
    v.extend_from_slice(b"\"; filename=\"");
    v.extend_from_slice(filename);
    v.extend_from_slice(b"\"\r\nContent-Type: application/octet-stream\r\n\r\n");
    v.extend_from_slice(content);
    v.extend_from_slice(b"\r\n");
    v
}

fn mp_close(boundary: &str) -> Vec<u8> {
    format!("--{boundary}--\r\n").into_bytes()
}

/// The ENG-03 envelope: one `bio` field carrying `value`, delimited by
/// `boundary`, after an optional `pad` field that pushes it past the first
/// inspection window.
fn bio_envelope(boundary: &str, pad: usize, value: &str) -> Vec<u8> {
    let mut body = Vec::new();
    if pad > 0 {
        body.extend_from_slice(&mp_field(boundary, "pad", &"A".repeat(pad)));
    }
    body.extend_from_slice(&mp_field(boundary, "bio", value));
    body.extend_from_slice(&mp_close(boundary));
    body
}

/// The ENG-04 envelope: the `A\xff.TXT` decoy, then the `s\xff.php` upload.
/// Both names are eight bytes once decoded lossily.
fn decoy_then_php(boundary: &str) -> Vec<u8> {
    let mut body = mp_file_raw(boundary, "avatar", b"A\xff.TXT", b"hello");
    body.extend_from_slice(&mp_file_raw(boundary, "doc", b"s\xff.php", SHELL));
    body.extend_from_slice(&mp_close(boundary));
    body
}

// ── MF-09: boundary confusion ────────────────────────────────────────────────

/// The honest boundary is the control: CRS reads the `bio` field and blocks.
/// Each confusion made CRS parse with another boundary than the origin, so it
/// saw no part at all; each must block now, small and past the first window.
#[tokio::test]
async fn boundary_confusions_block() -> TestResult {
    let engine = shipped_engine()?;
    let honest = "multipart/form-data; boundary=REAL";
    let confusions = [
        "multipart/form-data; charset=\"boundary=zz\"; boundary=REAL",
        "multipart/form-data; type=\"boundary=zz\"; boundary=REAL",
        "multipart/form-data; boundary=zz; boundary=REAL",
    ];

    let mut wrong = Vec::new();
    for pad in [0usize, 66_000] {
        let body = bio_envelope("REAL", pad, XSS);
        let control = drive(&engine, honest, &body).await;
        let expected = if pad == 0 { "CRS-941100" } else { control.rule.as_str() };
        if !control.blocked() || control.rule != expected {
            wrong.push(format!("control, pad {pad}: {control:?}"));
        }
        for content_type in confusions {
            let verdict = drive(&engine, content_type, &body).await;
            if !verdict.blocked() {
                wrong.push(format!("{content_type}, pad {pad}: {verdict:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "unexpected outcome for {wrong:#?}");
    Ok(())
}

/// The same header read the other way round: PHP takes the first `boundary`
/// substring, so for `charset="boundary=zz"; boundary=REAL` it parses the
/// `zz"` envelope. A body whose payload sits in `zz"` parts and whose `REAL`
/// parts are harmless must not pass on the strength of the `REAL` reading;
/// nor must the last-substring reading of a `boundary=` placed after the
/// parameter.
#[tokio::test]
async fn a_substring_boundary_reading_is_not_left_uninspected() -> TestResult {
    let shipped = shipped_engine()?;
    let engine = engine_without_the_charset_rule()?;
    let mut php_body = bio_envelope("zz\"", 0, XSS);
    php_body.extend_from_slice(&bio_envelope("REAL", 0, "hello"));
    let mut last_body = bio_envelope("zz", 0, XSS);
    last_body.extend_from_slice(&bio_envelope("REAL", 0, "hello"));

    let mut wrong = Vec::new();
    for (content_type, body) in [
        ("multipart/form-data; charset=\"boundary=zz\"; boundary=REAL", &php_body),
        (
            "multipart/form-data; boundary=REAL; charset=\"boundary=zz\"",
            &last_body,
        ),
    ] {
        let verdict = drive(&engine, content_type, body).await;
        if !verdict.strict("ambiguous_boundary") {
            wrong.push(format!("{content_type}: {verdict:?}"));
        }
        let verdict = drive(&shipped, content_type, body).await;
        if !(verdict.blocked() && verdict.rule == "CRS-920480") {
            wrong.push(format!("{content_type} (shipped): {verdict:?}"));
        }
    }
    assert!(wrong.is_empty(), "unexpected outcome for {wrong:#?}");
    Ok(())
}

/// The strict multipart errors refuse even a harmless body: no boundary, two
/// of them, a boundary no conforming client sends, and a non-empty body that
/// yields no part.
#[tokio::test]
async fn strict_multipart_errors_block() -> TestResult {
    // One case quotes `x; boundary=REAL` as its charset (see
    // `engine_without_the_charset_rule`).
    let engine = engine_without_the_charset_rule()?;
    let benign = bio_envelope("REAL", 0, "hello");
    let long = "x".repeat(71);
    let long_body = bio_envelope(&long, 0, "hello");
    let long_type = format!("multipart/form-data; boundary={long}");
    let semicolon_body = browser_form("AaB03x;type=part");
    let comma_body = browser_form("AaB03x,part");
    let cases: [(&str, &str, &[u8]); 10] = [
        ("multipart/form-data", "missing_boundary", &benign),
        ("multipart/form-data; charset=utf-8", "missing_boundary", &benign),
        // The only `boundary=` is inside a quoted value: a parameter parser
        // sees none, a substring parser sees `REAL`.
        (
            "multipart/form-data; charset=\"x; boundary=REAL\"",
            "missing_boundary",
            &benign,
        ),
        (
            "multipart/form-data; boundary=REAL; boundary=REAL",
            "duplicate_boundary",
            &benign,
        ),
        (
            "multipart/form-data; boundary=zz; Boundary=REAL",
            "duplicate_boundary",
            &benign,
        ),
        ("multipart/form-data; boundary=\"REAL", "invalid_boundary", &benign),
        (&long_type, "invalid_boundary", &long_body),
        // A regex reader such as Rack's cuts a quoted boundary at `;` or `,`,
        // and so parses another envelope than this one.
        (
            "multipart/form-data; boundary=\"AaB03x;type=part\"",
            "invalid_boundary",
            &semicolon_body,
        ),
        (
            "multipart/form-data; boundary=\"AaB03x,part\"",
            "invalid_boundary",
            &comma_body,
        ),
        ("multipart/form-data; boundary=REAL", "no_parts", b"hello world"),
    ];

    let mut wrong = Vec::new();
    for (content_type, reason, body) in cases {
        let verdict = drive(&engine, content_type, body).await;
        if !verdict.strict(reason) {
            wrong.push(format!("{content_type} ({reason}): {verdict:?}"));
        }
    }
    assert!(wrong.is_empty(), "unexpected outcome for {wrong:#?}");
    Ok(())
}

/// A strict error decided by the header refuses every window, not just the
/// first: a large body cannot outrun it.
#[tokio::test]
async fn a_header_level_strict_error_holds_past_the_first_window() -> TestResult {
    let engine = shipped_engine()?;
    let body = bio_envelope("REAL", 200_000, "hello");
    let host = host();
    let mut wrong = Vec::new();
    for content_type in ["multipart/form-data", "multipart/form-data; boundary=zz; boundary=REAL"] {
        for (offset, window) in gateway_windows(&body) {
            let mut state = engine.new_content_inspection_state();
            let mut window_ctx = ctx(&host, client(1), content_type, window, Some(body.len()));
            let offset = u64::try_from(offset).unwrap_or(u64::MAX);
            let verdict = Verdict::of(
                engine
                    .inspect_body_window(&mut window_ctx, &mut state, BodyWindow { offset })
                    .await,
            );
            if !(verdict.blocked() && verdict.rule == STRICT) {
                wrong.push(format!("{content_type} @ {offset}: {verdict:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "unexpected outcome for {wrong:#?}");
    Ok(())
}

// ── Benign uploads ───────────────────────────────────────────────────────────

/// A browser-shaped form: two text fields and three files.
fn browser_form(boundary: &str) -> Vec<u8> {
    let mut body = mp_field(boundary, "title", "Quarterly report");
    body.extend_from_slice(&mp_file_raw(boundary, "doc1", b"q1.pdf", b"%PDF-1.7 first"));
    body.extend_from_slice(&mp_file_raw(boundary, "doc2", b"q2 (final).xlsx", b"PK\x03\x04 sheet"));
    body.extend_from_slice(&mp_file_raw(
        boundary,
        "photo",
        b"IMG_0001.jpg",
        b"\xff\xd8\xff\xe0 JFIF",
    ));
    body.extend_from_slice(&mp_field(boundary, "submit", "Save"));
    body.extend_from_slice(&mp_close(boundary));
    body
}

/// What the strict rule must not refuse: the boundaries real clients send,
/// quoted or not, several files, an empty form, and an upload large enough
/// that most windows hold no delimiter at all, with a declared length and
/// chunked.
#[tokio::test]
async fn benign_multipart_uploads_pass() -> TestResult {
    let engine = shipped_engine()?;
    let mut big_upload = mp_field("----WebKitFormBoundary7MA4YWxkTrZu0gW", "title", "Holiday video");
    let video: Vec<u8> = (0..300_000u32)
        .map(|i| u8::try_from(i % 26).unwrap_or(0) + b'a')
        .collect();
    big_upload.extend_from_slice(&mp_file_raw(
        "----WebKitFormBoundary7MA4YWxkTrZu0gW",
        "video",
        b"holiday.mp4",
        &video,
    ));
    big_upload.extend_from_slice(&mp_close("----WebKitFormBoundary7MA4YWxkTrZu0gW"));

    let cases: [(&str, Vec<u8>); 6] = [
        (
            "multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW",
            browser_form("----WebKitFormBoundary7MA4YWxkTrZu0gW"),
        ),
        (
            "multipart/form-data; boundary=----geckoformboundary3c8b1f0e9d2a4b6c",
            browser_form("----geckoformboundary3c8b1f0e9d2a4b6c"),
        ),
        (
            "multipart/form-data; boundary=\"----WebKitFormBoundary7MA4YWxkTrZu0gW\"",
            browser_form("----WebKitFormBoundary7MA4YWxkTrZu0gW"),
        ),
        (
            "multipart/form-data; boundary=--------------------------123456789012345678901234",
            browser_form("--------------------------123456789012345678901234"),
        ),
        // `new FormData()` with nothing in it: the closing delimiter alone.
        (
            "multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW",
            mp_close("----WebKitFormBoundary7MA4YWxkTrZu0gW"),
        ),
        (
            "multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW",
            big_upload,
        ),
    ];

    let mut wrong = Vec::new();
    for (index, (content_type, body)) in cases.iter().enumerate() {
        for (n, framing) in [Framing::Declared, Framing::Chunked].into_iter().enumerate() {
            let verdict = drive_framed(&engine, client(index * 2 + n), content_type, body, framing).await;
            if !verdict.allowed() {
                wrong.push(format!(
                    "{content_type} ({} bytes, {framing:?}): {verdict:?}",
                    body.len()
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "benign upload refused: {wrong:#?}");
    Ok(())
}

// ── The envelope ends at its close, and starts the body ──────────────────────

/// A part after the closing delimiter: RFC 2046 makes it an epilogue to
/// ignore, which is all this engine used to read, while PHP parses it. The
/// payload was never inspected; the delimiter line after the close is now a
/// strict error, in the first window and past it, with either framing.
#[tokio::test]
async fn a_part_after_the_closing_delimiter_blocks() -> TestResult {
    let engine = shipped_engine()?;
    let content_type = "multipart/form-data; boundary=REAL";
    let mut wrong = Vec::new();
    for (index, pad) in [0usize, 66_000].into_iter().enumerate() {
        let mut body = bio_envelope("REAL", pad, "hello");
        body.extend_from_slice(&mp_field("REAL", "bio", XSS));
        body.extend_from_slice(&mp_close("REAL"));
        for (n, framing) in [Framing::Declared, Framing::Chunked].into_iter().enumerate() {
            let verdict = drive_framed(&engine, client(100 + index * 2 + n), content_type, &body, framing).await;
            if !verdict.strict("delimiter_after_close") {
                wrong.push(format!("pad {pad}, {framing:?}: {verdict:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "unexpected outcome for {wrong:#?}");
    Ok(())
}

/// A body that yields no part in the window that starts it is refused
/// whatever length it declares: the whole body, the first window of a larger
/// one, and a chunked body of unknown length alike. A conforming client opens
/// its body with the first delimiter line.
#[tokio::test]
async fn a_body_that_starts_without_a_part_blocks_whatever_its_length() -> TestResult {
    let engine = shipped_engine()?;
    let content_type = "multipart/form-data; boundary=REAL";
    let mut late = vec![b'A'; 70_000];
    late.extend_from_slice(&bio_envelope("REAL", 0, "hello"));
    let filler = vec![b'A'; 70_000];
    let cases: [(&str, &[u8]); 3] = [
        ("one window", b"hello world"),
        ("no delimiter in the first window", &late),
        ("no delimiter at all, past the first window", &filler),
    ];
    let mut wrong = Vec::new();
    for (index, (case, body)) in cases.into_iter().enumerate() {
        for (n, framing) in [Framing::Declared, Framing::Chunked].into_iter().enumerate() {
            let verdict = drive_framed(&engine, client(200 + index * 2 + n), content_type, body, framing).await;
            if !verdict.strict("no_parts") {
                wrong.push(format!("{case}, {framing:?}: {verdict:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "unexpected outcome for {wrong:#?}");
    Ok(())
}

// ── Parser differentials with PHP ────────────────────────────────────────────

/// What the engine must decide for one review probe.
#[derive(Debug, Clone, Copy)]
enum Expect {
    /// The strict multipart refusal, for this reason.
    Strict(&'static str),
    /// A block attributed to this CRS rule.
    Rule(&'static str),
    /// A block by any rule but the strict multipart refusal: the payload was
    /// read.
    Read,
    Allow,
}

/// One request from the security review, kept byte for byte: each was
/// replayed against PHP 8.4's `rfc1867.c`, which parsed a different envelope
/// than the engine inspected.
#[derive(Debug, Clone, Copy)]
struct Probe {
    name: &'static str,
    content_type: &'static str,
    body: &'static [u8],
    expect: Expect,
}

impl Probe {
    fn holds(self, verdict: &Verdict) -> bool {
        match self.expect {
            Expect::Strict(reason) => verdict.strict(reason),
            Expect::Rule(rule) => verdict.blocked() && verdict.rule == rule,
            Expect::Read => verdict.blocked() && verdict.rule != STRICT,
            Expect::Allow => verdict.allowed(),
        }
    }
}

/// The review's probes. Every one was allowed while PHP parsed its payload
/// as a form field or its file as `shell.php`. The last two are variants
/// derived from PHP's `rfc1867.c` source, each caught by one rule only.
const DIFFERENTIALS: [Probe; 14] = [
    // PHP: `bio` holds the XSS.
    Probe {
        name: "A1-boundary-leading-space",
        content_type: "multipart/form-data; boundary= REAL",
        body: b"--REAL\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"notes.txt\"\r\nContent-Type: text/plain\r\n\r\n-- REAL\r\nContent-Disposition: form-data; name=\"bio\"\r\n\r\n<details open ontoggle=alert(1)>\r\n-- REAL--\r\n\r\n--REAL--\r\n",
        expect: Expect::Strict("invalid_boundary"),
    },
    // PHP: `bio` holds the XSS after a prefix.
    Probe {
        name: "A2-boundary-trailing-space",
        content_type: "multipart/form-data; boundary=REAL ; charset=utf-8",
        body: b"--REAL \r\nContent-Disposition: form-data; name=\"bio\"\r\n\r\nhello\r\n--REAL\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"notes.txt\"\r\n\r\n<details open ontoggle=alert(1)>\r\n--REAL --\r\n--REAL--\r\n",
        expect: Expect::Strict("invalid_boundary"),
    },
    // PHP: `bio` holds the XSS.
    Probe {
        name: "B1-nul-delimiter-in-preamble",
        content_type: "multipart/form-data; boundary=REAL",
        body: b"--REAL\x00\r\nContent-Disposition: form-data; name=\"bio\"\r\n\r\n<details open ontoggle=alert(1)>\r\n--REAL\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n--REAL--\r\n",
        expect: Expect::Strict("invalid_delimiter"),
    },
    // PHP: `bio` holds the XSS.
    Probe {
        name: "B2-nul-delimiter-in-file-part",
        content_type: "multipart/form-data; boundary=REAL",
        body: b"--REAL\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"a.txt\"\r\n\r\nhello\r\n--REAL\x00\r\nContent-Disposition: form-data; name=\"bio\"\r\n\r\n<details open ontoggle=alert(1)>\r\n--REAL--\r\n",
        expect: Expect::Strict("invalid_delimiter"),
    },
    // PHP: `$_FILES` holds `shell.php`.
    Probe {
        name: "D1-duplicate-filename",
        content_type: "multipart/form-data; boundary=REAL",
        body: b"--REAL\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"a.txt\"; filename=\"shell.php\"\r\nContent-Type: application/octet-stream\r\n\r\n<?=`$_GET[0]`?>\r\n--REAL--\r\n",
        expect: Expect::Strict("invalid_disposition"),
    },
    // PHP: `bio` holds the XSS.
    Probe {
        name: "D2-single-quote-hides-filename-from-php",
        content_type: "multipart/form-data; boundary=REAL",
        body: b"--REAL\r\nContent-Disposition: form-data; name=\"bio\"; x='; filename=\"a.txt\"'\r\n\r\n<details open ontoggle=alert(1)>\r\n--REAL--\r\n",
        expect: Expect::Strict("invalid_disposition"),
    },
    // PHP: `bio` holds the XSS.
    Probe {
        name: "D3-backslash-quote-hides-filename-from-php",
        content_type: "multipart/form-data; boundary=REAL",
        body: b"--REAL\r\nContent-Disposition: form-data; name=\"bio\"; x=\"\\\"; filename=\"a.txt\"; y=\\\"\"\r\n\r\n<details open ontoggle=alert(1)>\r\n--REAL--\r\n",
        expect: Expect::Strict("invalid_disposition"),
    },
    // PHP: `$_FILES` holds `shell.php`.
    Probe {
        name: "D4-unquoted-filename",
        content_type: "multipart/form-data; boundary=REAL",
        body: b"--REAL\r\nContent-Disposition: form-data; name=\"doc\"; filename=shell.php\r\n\r\nhello\r\n--REAL--\r\n",
        expect: Expect::Rule("CRS-933110"),
    },
    // PHP: `$_FILES` holds `shell.php`.
    Probe {
        name: "D4b-unquoted-filename-shell-content",
        content_type: "multipart/form-data; boundary=REAL",
        body: b"--REAL\r\nContent-Disposition: form-data; name=\"doc\"; filename=shell.php\r\n\r\n<?=`$_GET[0]`?>\r\n--REAL--\r\n",
        expect: Expect::Rule("CRS-933110"),
    },
    // PHP: `$_FILES` holds `shell.php`.
    Probe {
        name: "D5-folded-disposition-filename",
        content_type: "multipart/form-data; boundary=REAL",
        body: b"--REAL\r\nContent-Disposition: form-data; name=\"doc\"\r\n\t; filename=\"shell.php\"\r\n\r\nhello\r\n--REAL--\r\n",
        expect: Expect::Strict("invalid_part_header"),
    },
    // PHP: `$_FILES` holds `shell.php`.
    Probe {
        name: "D5b-folded-disposition-shell-content",
        content_type: "multipart/form-data; boundary=REAL",
        body: b"--REAL\r\nContent-Disposition: form-data; name=\"doc\"\r\n\t; filename=\"shell.php\"\r\n\r\n<?=`$_GET[0]`?>\r\n--REAL--\r\n",
        expect: Expect::Strict("invalid_part_header"),
    },
    // PHP: `a.txt`; RFC 5987 readers: `shell.php`. The one `filename*` form
    // .NET writes is accepted, and both names reach `FILES`.
    Probe {
        name: "D6-filename-star-after-decoy",
        content_type: "multipart/form-data; boundary=REAL",
        body: b"--REAL\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"a.txt\"; filename*=UTF-8''shell.php\r\n\r\n<?=`$_GET[0]`?>\r\n--REAL--\r\n",
        expect: Expect::Rule("CRS-933110"),
    },
    // Variant of D3. `php_ap_getword` skips `\"` but not `\\`, so to PHP
    // `x`'s value runs on over `filename=` and `bio` holds the XSS; to an
    // RFC reader `x` is `a\` and the part is a file.
    Probe {
        name: "D3b-escaped-backslash-hides-filename-from-php",
        content_type: "multipart/form-data; boundary=REAL",
        body: b"--REAL\r\nContent-Disposition: form-data; name=\"bio\"; x=\"a\\\\\"; filename=\"a.txt\"\r\n\r\n<details open ontoggle=alert(1)>\r\n--REAL--\r\n",
        expect: Expect::Strict("invalid_disposition"),
    },
    // Variant of D6. PHP ignores the RFC 2231 continuation; a reader that
    // joins continuations takes `shell.php`.
    Probe {
        name: "D6b-filename-continuation-after-decoy",
        content_type: "multipart/form-data; boundary=REAL",
        body: b"--REAL\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"a.txt\"; filename*0=\"shell.php\"\r\n\r\n<?=`$_GET[0]`?>\r\n--REAL--\r\n",
        expect: Expect::Strict("invalid_disposition"),
    },
];

/// The review's controls: the payload in an honest field and the web shell
/// under an honest name. The third was a control until PHP showed that it
/// skips lines past a padded delimiter line (see
/// [`php_line_buffer_differentials_block`]): padding is now refused, as
/// `ModSecurity` refuses it.
const CONTROLS: [Probe; 3] = [
    Probe {
        name: "C0-control-field",
        content_type: "multipart/form-data; boundary=REAL",
        body: b"--REAL\r\nContent-Disposition: form-data; name=\"bio\"\r\n\r\n<details open ontoggle=alert(1)>\r\n--REAL--\r\n",
        expect: Expect::Rule("CRS-941100"),
    },
    Probe {
        name: "C0-control-php-upload",
        content_type: "multipart/form-data; boundary=REAL",
        body: b"--REAL\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"shell.php\"\r\nContent-Type: application/octet-stream\r\n\r\n<?=`$_GET[0]`?>\r\n--REAL--\r\n",
        expect: Expect::Rule("CRS-933110"),
    },
    Probe {
        name: "E2-padding-delimiter-control",
        content_type: "multipart/form-data; boundary=REAL",
        body: b"--REAL\r\nContent-Disposition: form-data; name=\"bio\"\r\n\r\nhello\r\n--REAL \r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\n<details open ontoggle=alert(1)>\r\n--REAL--\r\n",
        expect: Expect::Strict("invalid_delimiter"),
    },
];

/// Each probe is decided as expected with a declared length and chunked, and
/// so is every part-level one past the first inspection window, behind a
/// field that fills it.
#[tokio::test]
async fn php_parser_differentials_block() -> TestResult {
    let engine = shipped_engine()?;
    let mut wrong = Vec::new();
    let mut ip = 500usize;
    for probe in DIFFERENTIALS.iter().chain(CONTROLS.iter()) {
        let mut padded = mp_field("REAL", "pad", &"A".repeat(66_000));
        padded.extend_from_slice(probe.body);
        let header_level = probe.content_type != "multipart/form-data; boundary=REAL";
        let bodies: Vec<(&str, &[u8])> = if header_level {
            vec![("as sent", probe.body)]
        } else {
            vec![("as sent", probe.body), ("past the first window", &padded)]
        };
        for (placement, body) in bodies {
            for framing in [Framing::Declared, Framing::Chunked] {
                ip += 1;
                let verdict = drive_framed(&engine, client(ip), probe.content_type, body, framing).await;
                if !probe.holds(&verdict) {
                    wrong.push(format!(
                        "{} ({placement}, {framing:?}): expected {:?}, got {verdict:?}",
                        probe.name, probe.expect
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "unexpected outcome for {wrong:#?}");
    Ok(())
}

/// The cases above run with Lane 1 off so that the strict refusal and CRS
/// decide them. With the shipped host, Lane 1 on, every probe the review
/// found must still be blocked, by whichever rule reads it first.
#[tokio::test]
async fn the_shipped_host_blocks_the_probe_bodies() -> TestResult {
    let engine = shipped_engine()?;
    let shipped = Arc::new(shipped_host());
    assert!(
        shipped.defense_config.xss && shipped.defense_config.sqli,
        "Lane 1 is on by default"
    );
    let mut wrong = Vec::new();
    let mut ip = 800usize;
    for probe in DIFFERENTIALS
        .iter()
        .filter(|probe| !matches!(probe.expect, Expect::Allow))
    {
        for framing in [Framing::Declared, Framing::Chunked] {
            ip += 1;
            let verdict = drive_framed_on(&engine, &shipped, client(ip), probe.content_type, probe.body, framing).await;
            if !verdict.blocked() {
                wrong.push(format!("{} ({framing:?}): got {verdict:?}", probe.name));
            }
        }
    }
    assert!(wrong.is_empty(), "not blocked with Lane 1 on: {wrong:#?}");
    Ok(())
}

/// What the stricter reading must still accept: the boundaries browsers
/// send, a quoted boundary and whitespace after its closing quote, LF-only
/// lines, an unquoted field name, an empty file input, a close with no line
/// break after it, and a `multipart/related` attachment. Each with a declared
/// length and chunked. Transport padding after a delimiter is not among
/// them: no client writes it, and `ModSecurity` refuses it.
#[tokio::test]
async fn benign_shapes_the_strict_reading_accepts() -> TestResult {
    let engine = shipped_engine()?;
    let cases: [(&str, Vec<u8>); 9] = [
        (
            "multipart/form-data; boundary=----WebKitFormBoundaryX",
            browser_form("----WebKitFormBoundaryX"),
        ),
        // A boundary that needs quoting, as JavaMail writes it. One holding a
        // space reads the same here, but the shipped CRS-920470 refuses any
        // space in a `Content-Type` parameter, before this change and after.
        (
            "multipart/form-data; boundary=\"----=_Part_0_1234.5678\"",
            browser_form("----=_Part_0_1234.5678"),
        ),
        (
            "multipart/form-data; boundary=\"AaB03x\" ; charset=utf-8",
            browser_form("AaB03x"),
        ),
        (
            "multipart/form-data; boundary=AaB03x",
            b"--AaB03x\nContent-Disposition: form-data; name=\"title\"\n\nhello\n--AaB03x--\n".to_vec(),
        ),
        (
            "multipart/form-data; boundary=AaB03x",
            b"--AaB03x\r\nContent-Disposition: form-data; name=title\r\n\r\nhello\r\n--AaB03x--\r\n".to_vec(),
        ),
        (
            "multipart/form-data; boundary=AaB03x",
            b"--AaB03x\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n\
              --AaB03x\r\nContent-Disposition: form-data; name=\"attachment\"; filename=\"\"\r\n\
              Content-Type: application/octet-stream\r\n\r\n\r\n--AaB03x--\r\n"
                .to_vec(),
        ),
        (
            "multipart/form-data; boundary=AaB03x",
            b"--AaB03x\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n--AaB03x--".to_vec(),
        ),
        (
            "multipart/form-data; boundary=AaB03x",
            b"--AaB03x\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n\
              --AaB03x\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"notes.txt\"\r\n\
              Content-Type: text/plain\r\n\r\nplain notes\r\n--AaB03x--\r\n"
                .to_vec(),
        ),
        (
            "multipart/related; boundary=AaB03x",
            b"--AaB03x\r\nContent-Disposition: attachment; filename=\"report.txt\"\r\n\
              Content-Type: text/plain\r\n\r\nquarterly figures\r\n--AaB03x--\r\n"
                .to_vec(),
        ),
    ];
    let mut wrong = Vec::new();
    for (index, (content_type, body)) in cases.iter().enumerate() {
        for (n, framing) in [Framing::Declared, Framing::Chunked].into_iter().enumerate() {
            let verdict = drive_framed(&engine, client(700 + index * 2 + n), content_type, body, framing).await;
            if !verdict.allowed() {
                wrong.push(format!(
                    "{content_type} ({framing:?}) {:?}: {verdict:?}",
                    String::from_utf8_lossy(body)
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "benign upload refused: {wrong:#?}");
    Ok(())
}

/// The review's round-3 probes, built byte for byte. PHP reads delimiter
/// lines through a 5 KiB line buffer, so a `--REAL` right after 5120 (or
/// 10240) bytes of one line is a delimiter line to it. A padded delimiter
/// line is none to PHP, which then skips lines up to such a split one, inside
/// what the engine read as file content (S1, S6). A header block a delimiter
/// cuts short is read on across the delimiter by PHP, which files the next
/// payload under the cut block's name (S4, S5). Each made PHP parse the XSS
/// as a form field while the engine allowed the request. S2 was the control,
/// without the padding: PHP and the engine both read a file. Its delimiter
/// stands in the middle of the file's line, where Django splits the part, so
/// it is refused now too (R6-1).
#[tokio::test]
async fn php_line_buffer_differentials_block() -> TestResult {
    let engine = shipped_engine()?;
    let title = "--REAL\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n";
    let file = "Content-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\n";
    let bio = format!("--REAL\r\nContent-Disposition: form-data; name=\"bio\"\r\n\r\n{XSS}\r\n");
    let split = |pad: &str, filler: &str| format!("{title}--REAL{pad}\r\n{file}{filler}{bio}--REAL--\r\n");
    let cases: [(&str, String, Expect, bool); 7] = [
        (
            "R3-S1-padding-then-5120-line-split",
            split(" ", &"A".repeat(5120)),
            Expect::Strict("invalid_delimiter"),
            true,
        ),
        (
            "R3-S6-tab-padding-then-10240-line-split",
            split("\t", &"B".repeat(10_240)),
            Expect::Strict("invalid_delimiter"),
            true,
        ),
        (
            "S7-close-padding-then-epilogue-split",
            format!("{title}--REAL-- \r\n{}{bio}", "x".repeat(5120)),
            Expect::Strict("invalid_delimiter"),
            true,
        ),
        (
            "R3-S4-header-block-interrupted-by-delimiter",
            format!(
                "--REAL\r\nContent-Disposition: form-data; name=\"a\"\r\n\
                 --REAL\r\nContent-Disposition: form-data; name=\"b\"; filename=\"x.txt\"\r\n\r\n{XSS}\r\n--REAL--\r\n"
            ),
            Expect::Strict("invalid_part_header"),
            true,
        ),
        (
            "R3-S5-header-block-interrupted-then-field",
            format!(
                "{title}--REAL\r\nContent-Disposition: form-data; name=\"a\"\r\n\
                 --REAL\r\nContent-Type: text/plain\r\n\r\n{XSS}\r\n--REAL--\r\n"
            ),
            Expect::Strict("invalid_part_header"),
            true,
        ),
        (
            "R3-S3-preamble-5120-line-split",
            format!(
                "{}{bio}--REAL\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n--REAL--\r\n",
                "A".repeat(5120)
            ),
            Expect::Strict("embedded_delimiter"),
            false,
        ),
        (
            "R3-S2-5120-line-split-no-padding",
            split("", &"A".repeat(5120)),
            Expect::Strict("embedded_delimiter"),
            true,
        ),
    ];
    let content_type = "multipart/form-data; boundary=REAL";
    let mut wrong = Vec::new();
    let mut ip = 900usize;
    for (name, body, expect, movable) in &cases {
        let probe = Probe {
            name,
            content_type,
            body: &[],
            expect: *expect,
        };
        let mut padded = mp_field("REAL", "pad", &"A".repeat(66_000));
        padded.extend_from_slice(body.as_bytes());
        let mut bodies: Vec<(&str, &[u8])> = vec![("as sent", body.as_bytes())];
        if *movable {
            bodies.push(("past the first window", &padded));
        }
        for (placement, body) in bodies {
            for framing in [Framing::Declared, Framing::Chunked] {
                ip += 1;
                let verdict = drive_framed(&engine, client(ip), content_type, body, framing).await;
                if !probe.holds(&verdict) {
                    wrong.push(format!(
                        "{name} ({placement}, {framing:?}): expected {expect:?}, got {verdict:?}"
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "unexpected outcome for {wrong:#?}");
    Ok(())
}

/// The upload `MultipartFormDataContent.Add(content, name, fileName)` sends:
/// a quoted GUID boundary, `Content-Type` before `Content-Disposition`,
/// unquoted tokens, and `filename*` beside `filename` (`disposition` is the
/// file part's `Content-Disposition` value).
fn dotnet_upload(disposition: &str) -> Vec<u8> {
    let b = "3c2d1e0f-1111-2222-3333-444455556666";
    format!(
        "--{b}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Disposition: form-data; name=title\r\n\r\n\
         Quarterly report\r\n--{b}\r\nContent-Type: application/pdf\r\nContent-Disposition: {disposition}\r\n\r\n\
         %PDF-1.7 hello\r\n--{b}--\r\n"
    )
    .into_bytes()
}

/// .NET's uploads pass: `filename*=utf-8''<percent-encoded>` beside a
/// `filename` is accepted once, and both names reach `FILES`, so a `.php` in
/// either is the CRS file-name rule's to block. A non-ASCII name, which .NET
/// writes as an RFC 2047 encoded-word in `filename`, meets `CRS-920120` as it
/// did before the strict reading. Every other `*` parameter, and a
/// `filename*` in any other form, is refused.
#[tokio::test]
async fn dotnet_uploads_pass_and_both_file_names_are_inspected() -> TestResult {
    let engine = shipped_engine()?;
    let dotnet = "multipart/form-data; boundary=\"3c2d1e0f-1111-2222-3333-444455556666\"";
    let cases: [(&str, &str, Expect); 16] = [
        (
            "N1-dotnet-httpclient-ascii",
            "form-data; name=file; filename=report.pdf; filename*=utf-8''report.pdf",
            Expect::Allow,
        ),
        (
            "N3-dotnet-httpclient-space",
            "form-data; name=file; filename=\"my report.pdf\"; filename*=utf-8''my%20report.pdf",
            Expect::Allow,
        ),
        (
            "N2-dotnet-httpclient-non-ascii",
            "form-data; name=file; filename=\"=?utf-8?B?w6l0w6kucGRm?=\"; filename*=utf-8''%C3%A9t%C3%A9.pdf",
            Expect::Rule("CRS-920120"),
        ),
        (
            "the star name before the plain one",
            "form-data; name=file; filename*=UTF-8''report.pdf; filename=\"report.pdf\"",
            Expect::Allow,
        ),
        (
            "a .php star name behind a decoy",
            "form-data; name=file; filename=\"a.txt\"; filename*=UTF-8''shell.php",
            Expect::Rule("CRS-933110"),
        ),
        (
            "a .php star name, percent-encoded",
            "form-data; name=file; filename=\"a.txt\"; filename*=utf-8''shell%2Ephp",
            Expect::Rule("CRS-933110"),
        ),
        (
            "N13-filename-star-only",
            "form-data; name=\"file\"; filename*=UTF-8''%C3%A9t%C3%A9.pdf",
            Expect::Strict("invalid_disposition"),
        ),
        (
            "N12-aiohttp-non-ascii-field-name",
            "form-data; name*=utf-8''%C3%A9t%C3%A9; filename=\"a.pdf\"",
            Expect::Strict("invalid_disposition"),
        ),
        (
            "two star names",
            "form-data; name=file; filename=a.pdf; filename*=UTF-8''a.pdf; filename*=UTF-8''b.php",
            Expect::Strict("invalid_disposition"),
        ),
        (
            "a continuation",
            "form-data; name=file; filename=a.pdf; filename*0*=UTF-8''shell; filename*1=.php",
            Expect::Strict("invalid_disposition"),
        ),
        (
            "another charset",
            "form-data; name=file; filename=a.pdf; filename*=iso-8859-1''a.pdf",
            Expect::Strict("invalid_disposition"),
        ),
        (
            "a language tag",
            "form-data; name=file; filename=a.pdf; filename*=UTF-8'en'a.pdf",
            Expect::Strict("invalid_disposition"),
        ),
        (
            "a quoted star value",
            "form-data; name=file; filename=a.pdf; filename*=\"UTF-8''a.pdf\"",
            Expect::Strict("invalid_disposition"),
        ),
        (
            "a broken percent-encoding",
            "form-data; name=file; filename=a.pdf; filename*=UTF-8''a%2.pdf",
            Expect::Strict("invalid_disposition"),
        ),
        (
            "a star name that is not UTF-8",
            "form-data; name=file; filename=a.pdf; filename*=UTF-8''shell.p%FFhp",
            Expect::Strict("invalid_disposition"),
        ),
        (
            "a control byte in the star name",
            "form-data; name=file; filename=a.pdf; filename*=UTF-8''shell.php%01.pdf",
            Expect::Strict("invalid_disposition"),
        ),
    ];
    let mut wrong = Vec::new();
    let mut ip = 1_300usize;
    for (name, disposition, expect) in cases {
        let probe = Probe {
            name,
            content_type: dotnet,
            body: &[],
            expect,
        };
        let body = dotnet_upload(disposition);
        let mut padded = mp_field("3c2d1e0f-1111-2222-3333-444455556666", "pad", &"A".repeat(66_000));
        padded.extend_from_slice(&body);
        for (placement, body) in [("as sent", &body), ("past the first window", &padded)] {
            for framing in [Framing::Declared, Framing::Chunked] {
                ip += 1;
                let verdict = drive_framed(&engine, client(ip), dotnet, body, framing).await;
                if !probe.holds(&verdict) {
                    wrong.push(format!(
                        "{name} ({placement}, {framing:?}): expected {expect:?}, got {verdict:?}"
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "unexpected outcome for {wrong:#?}");
    Ok(())
}

/// The round-4 origin shape: a `title` field, then one part with the
/// `Content-Disposition` value `disposition`, the part `Content-Type` if any,
/// and `content`, delimited by `REAL`.
fn origin_part(disposition: &str, content_type: Option<&str>, content: &str) -> Vec<u8> {
    let content_type = content_type.map_or_else(String::new, |value| format!("Content-Type: {value}\r\n"));
    format!(
        "--REAL\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n\
         --REAL\r\nContent-Disposition: {disposition}\r\n{content_type}\r\n{content}\r\n--REAL--\r\n"
    )
    .into_bytes()
}

/// Run each case declared and chunked, as sent and behind a field that fills
/// the first inspection window, and list every verdict that is not the
/// expected one.
async fn decide_origin_cases(
    engine: &WafEngine,
    cases: &[(&'static str, Vec<u8>, Expect)],
    first_ip: usize,
) -> Vec<String> {
    let content_type = "multipart/form-data; boundary=REAL";
    let mut wrong = Vec::new();
    let mut ip = first_ip;
    for (name, body, expect) in cases {
        let probe = Probe {
            name,
            content_type,
            body: &[],
            expect: *expect,
        };
        let mut padded = mp_field("REAL", "pad", &"A".repeat(66_000));
        padded.extend_from_slice(body);
        for (placement, body) in [("as sent", body), ("past the first window", &padded)] {
            for framing in [Framing::Declared, Framing::Chunked] {
                ip += 1;
                let verdict = drive_framed(engine, client(ip), content_type, body, framing).await;
                if !probe.holds(&verdict) {
                    wrong.push(format!(
                        "{name} ({placement}, {framing:?}): expected {expect:?}, got {verdict:?}"
                    ));
                }
            }
        }
    }
    wrong
}

/// A part with an empty `filename` is a field to busboy (multer,
/// `@fastify/multipart`) and, without a part `Content-Type`, to formidable:
/// its content is read as one (R4-1, the review's O1, O2 and O15). A browser
/// sends an untouched file input with no content, which still passes, as
/// does an empty-named part holding plain text.
#[tokio::test]
async fn an_empty_file_name_does_not_hide_a_field() -> TestResult {
    let engine = shipped_engine()?;
    let cases = [
        (
            "O1-empty-filename-text-plain",
            origin_part("form-data; name=\"bio\"; filename=\"\"", Some("text/plain"), XSS),
            Expect::Read,
        ),
        (
            "O2-empty-filename-no-type",
            origin_part("form-data; name=\"bio\"; filename=\"\"", None, XSS),
            Expect::Read,
        ),
        (
            "O15-empty-filename-sqli",
            origin_part(
                "form-data; name=\"id\"; filename=\"\"",
                Some("text/plain"),
                "1' UNION SELECT password FROM users-- -",
            ),
            Expect::Read,
        ),
        (
            "an untouched file input",
            origin_part(
                "form-data; name=\"attachment\"; filename=\"\"",
                Some("application/octet-stream"),
                "",
            ),
            Expect::Allow,
        ),
        (
            "plain text under an empty file name",
            origin_part(
                "form-data; name=\"bio\"; filename=\"\"",
                Some("text/plain"),
                "hello world",
            ),
            Expect::Allow,
        ),
    ];
    let wrong = decide_origin_cases(&engine, &cases, 1_500).await;
    assert!(wrong.is_empty(), "unexpected outcome for {wrong:#?}");
    Ok(())
}

/// `filename*=UTF-8''` is read differently by every RFC reader (Werkzeug
/// keeps `UTF-8''`, busboy drops the part, PHP reads the plain name), and no
/// client writes it: it is refused (R4-3, the review's O7 and O16).
#[tokio::test]
async fn an_empty_filename_star_is_refused() -> TestResult {
    let engine = shipped_engine()?;
    let octet = Some("application/octet-stream");
    let cases = [
        (
            "an empty star name beside a plain one",
            origin_part(
                "form-data; name=\"doc\"; filename=\"a.txt\"; filename*=UTF-8''",
                octet,
                "hello",
            ),
            Expect::Strict("invalid_disposition"),
        ),
        (
            "O7-star-empty-plain-shell",
            origin_part(
                "form-data; name=\"doc\"; filename=\"shell.php\"; filename*=UTF-8''",
                octet,
                "<?=`$_GET[0]`?>",
            ),
            Expect::Strict("invalid_disposition"),
        ),
        (
            "O16-empty-filename-and-star",
            origin_part(
                "form-data; name=\"bio\"; filename=\"\"; filename*=UTF-8''",
                Some("text/plain"),
                XSS,
            ),
            Expect::Strict("invalid_disposition"),
        ),
        (
            "a star name beside a plain one",
            origin_part(
                "form-data; name=\"doc\"; filename=\"a.txt\"; filename*=UTF-8''a.txt",
                octet,
                "hello",
            ),
            Expect::Allow,
        ),
    ];
    let wrong = decide_origin_cases(&engine, &cases, 1_700).await;
    assert!(wrong.is_empty(), "unexpected outcome for {wrong:#?}");
    Ok(())
}

/// formidable takes `filename` and `name` with `/\bfilename=…/i` and
/// `/\bname=…/i` over the whole `Content-Disposition` value, so a decoy key
/// or a decoy inside another quoted value names the part for it (R4-2, the
/// review's O5 and O14). A value holding more `filename=`, `filename*=` or
/// `name=` than the parser read is refused, and so is a quoted file name
/// formidable reads on past its closing quote (R5-1, V1, V2 and V7). Field
/// and file names that only contain the words, and RFC 2183 parameters,
/// pass, as do the parts browsers, Go, curl, Python `requests` and .NET send.
#[tokio::test]
async fn a_decoy_file_or_field_name_is_refused() -> TestResult {
    let engine = shipped_engine()?;
    let octet = Some("application/octet-stream");
    let strict = Expect::Strict("invalid_disposition");
    let cases = [
        (
            "O5-x-filename-decoy",
            origin_part(
                "form-data; name=\"doc\"; x-filename=\"shell.php\"; filename=\"a.txt\"",
                octet,
                "<?=`$_GET[0]`?>",
            ),
            strict,
        ),
        (
            "O14-quoted-param-decoy",
            origin_part(
                "form-data; name=\"doc\"; x=\"a; filename=shell.php; b\"; filename=\"a.txt\"",
                octet,
                "<?=`$_GET[0]`?>",
            ),
            strict,
        ),
        (
            "a case variant of the decoy key",
            origin_part(
                "form-data; name=\"doc\"; X-FileName=\"shell.php\"; filename=\"a.txt\"",
                octet,
                "hello",
            ),
            strict,
        ),
        (
            "a decoy in a field's name",
            origin_part(
                "form-data; name=\"x; filename=shell.php; \"",
                Some("text/plain"),
                "hello",
            ),
            strict,
        ),
        (
            "a decoy in a file part's name",
            origin_part(
                "form-data; name=\"d; filename=s.php\"; filename=\"a.txt\"",
                octet,
                "hello",
            ),
            strict,
        ),
        (
            "a decoy after the real file name",
            origin_part(
                "form-data; name=\"doc\"; filename=\"a.txt\"; x=\"filename=s.php\"",
                octet,
                "hello",
            ),
            strict,
        ),
        (
            "a decoy field name",
            origin_part("form-data; x-name=\"bio\"; name=\"safe\"", None, "hello"),
            strict,
        ),
        (
            "a decoy star name",
            origin_part(
                "form-data; name=\"doc\"; x=\"y; filename*=UTF-8''shell.php\"; filename=\"a.txt\"",
                octet,
                "hello",
            ),
            strict,
        ),
        (
            "V1: no space after the file name's closing quote",
            origin_part(
                "form-data; name=\"doc\"; filename=\"a.txt\";x=\".php\"",
                octet,
                "<?=`$_GET[0]`?>",
            ),
            strict,
        ),
        (
            "V2: whitespace before the semicolon after the file name",
            origin_part(
                "form-data; name=\"doc\"; filename=\"a.txt\" ; x=\".php\"",
                octet,
                "<?=`$_GET[0]`?>",
            ),
            strict,
        ),
        (
            "V7: an empty file name with no space after its closing quote",
            origin_part(
                "form-data; name=\"doc\"; filename=\"\";x=\".php\"",
                octet,
                "<?=`$_GET[0]`?>",
            ),
            strict,
        ),
        (
            "no space after the file name's closing quote, and no quote after it",
            origin_part("form-data; name=\"doc\"; filename=\"a.txt\";size=1", octet, "hello"),
            Expect::Allow,
        ),
        (
            "an RFC 2183 size after the file name",
            origin_part("form-data; name=\"doc\"; filename=\"a.txt\"; size=1", octet, "hello"),
            Expect::Allow,
        ),
        (
            "a field named filename",
            origin_part("form-data; name=\"filename\"", None, "hello"),
            Expect::Allow,
        ),
        (
            "a field named upload_filename",
            origin_part("form-data; name=\"upload_filename\"", None, "hello"),
            Expect::Allow,
        ),
        (
            "a file named filename.txt",
            origin_part(
                "form-data; name=\"doc\"; filename=\"filename.txt\"",
                Some("text/plain"),
                "hello",
            ),
            Expect::Allow,
        ),
        (
            "both words in the names",
            origin_part(
                "form-data; name=\"username\"; filename=\"my filename (1).txt\"",
                Some("text/plain"),
                "hello",
            ),
            Expect::Allow,
        ),
        (
            "a browser upload",
            origin_part(
                "form-data; name=\"file\"; filename=\"report.pdf\"",
                Some("application/pdf"),
                "%PDF-1.7",
            ),
            Expect::Allow,
        ),
        (
            "a Go or curl upload",
            origin_part("form-data; name=\"file\"; filename=\"notes.txt\"", octet, "plain notes"),
            Expect::Allow,
        ),
        (
            "a Python requests upload",
            origin_part("form-data; name=\"file\"; filename=\"notes.txt\"", None, "plain notes"),
            Expect::Allow,
        ),
        (
            "a .NET upload",
            origin_part(
                "form-data; name=file; filename=report.pdf; filename*=utf-8''report.pdf",
                Some("application/pdf"),
                "%PDF-1.7",
            ),
            Expect::Allow,
        ),
        (
            "RFC 2183 parameters",
            origin_part(
                "form-data; name=\"f\"; filename=\"a.txt\"; size=1234; x-unknown=\"kept\"",
                Some("text/plain"),
                "hello",
            ),
            Expect::Allow,
        ),
        (
            // Accepted by the guard; the time's `:` after a space is what
            // CRS-922130 reads as a header name in the part headers.
            "an RFC 2183 date",
            origin_part(
                "form-data; name=\"f\"; filename=\"a.txt\"; creation-date=\"Wed, 12 Feb 1997 16:29:51 -0500\"",
                Some("text/plain"),
                "hello",
            ),
            Expect::Rule("CRS-922130"),
        ),
        (
            "an empty file name",
            origin_part("form-data; name=\"attachment\"; filename=\"\"", octet, ""),
            Expect::Allow,
        ),
    ];
    let wrong = decide_origin_cases(&engine, &cases, 1_900).await;
    assert!(wrong.is_empty(), "unexpected outcome for {wrong:#?}");
    Ok(())
}

// ── R6-1: one line-break style, the delimiter nowhere else ───────────────────

/// An R6-1 body: the review's replay bodies (`L*`, and the clients `C*`) and
/// the ruling's (`CR*`, `MID1`, `MID2`, `HCR`, `OK1`, `OK4`) byte for byte,
/// and inert shapes for the ruling's other cases (`MID3`, `ST*`, `OK2`–`OK6`).
macro_rules! line_break_fixture {
    ($name:literal) => {
        include_str!(concat!("fixtures/multipart-line-breaks/", $name, ".body")).as_bytes()
    };
}

/// The `Content-Type` of the R6-1 bodies.
const REAL_TYPE: &str = "multipart/form-data; boundary=REAL";

/// The first offset of `needle` in `body`, plus `plus`; past the body when
/// it is absent, so a wrong needle fails its case.
fn offset_of(body: &[u8], needle: &[u8], plus: usize) -> usize {
    body.windows(needle.len())
        .position(|window| window == needle)
        .map_or(usize::MAX, |at| at.saturating_add(plus))
}

/// The bodies the ruling refuses, the reason, and a byte of the line that
/// decides it: a delimiter line in the other style, the delimiter anywhere
/// but at a line start, and a part header line or empty line in the other
/// style, or with a bare CR inside it.
fn refused_line_break_bodies() -> Vec<(&'static str, &'static [u8], &'static str, usize)> {
    let (delimiter, embedded, header) = ("invalid_delimiter", "embedded_delimiter", "invalid_part_header");
    let block = |body: &[u8]| offset_of(body, b"\r\n--REAL\r\n", 10);
    let (l9, l6, l7) = (
        line_break_fixture!("L9"),
        line_break_fixture!("L6"),
        line_break_fixture!("L7"),
    );
    let (l1, l3, l4) = (
        line_break_fixture!("L1"),
        line_break_fixture!("L3"),
        line_break_fixture!("L4"),
    );
    let (cr1, cr2, cr3) = (
        line_break_fixture!("CR1"),
        line_break_fixture!("CR2"),
        line_break_fixture!("CR3"),
    );
    let (mid1, mid2, mid3) = (
        line_break_fixture!("MID1"),
        line_break_fixture!("MID2"),
        line_break_fixture!("MID3"),
    );
    let (st1, st2, st3) = (
        line_break_fixture!("ST1"),
        line_break_fixture!("ST2"),
        line_break_fixture!("ST3"),
    );
    let (st4, st5, st6) = (
        line_break_fixture!("ST4"),
        line_break_fixture!("ST5"),
        line_break_fixture!("ST6"),
    );
    vec![
        ("L9", l9, delimiter, offset_of(l9, b"hello\n--REAL", 6)),
        ("L6", l6, delimiter, offset_of(l6, b"hello\r\n--REAL", 7)),
        ("L7", l7, delimiter, offset_of(l7, b"hello\r\n--REAL", 7)),
        ("L1", l1, header, block(l1)),
        ("L3", l3, header, block(l3)),
        ("L4", l4, header, block(l4)),
        ("CR1", cr1, embedded, offset_of(cr1, b"\r--REAL", 1)),
        ("CR2", cr2, embedded, offset_of(cr2, b"\r--REAL", 1)),
        ("CR3", cr3, embedded, offset_of(cr3, b"\r--REAL", 1)),
        ("MID1", mid1, embedded, offset_of(mid1, b"abc--REAL", 3)),
        ("MID2", mid2, embedded, offset_of(mid2, b"abc--REAL", 3)),
        ("MID3", mid3, embedded, offset_of(mid3, b"a--REAL", 1)),
        ("ST1", st1, delimiter, offset_of(st1, b"id\n--REAL", 3)),
        ("ST2", st2, header, 7),
        ("ST3", st3, delimiter, offset_of(st3, b"id\r\n--REAL--", 4)),
        ("ST4", st4, delimiter, offset_of(st4, b"id\n--REAL--", 3)),
        ("ST5", st5, delimiter, offset_of(st5, b"id\r\n--REAL", 4)),
        ("ST6", st6, header, offset_of(st6, b"\"a\"\r\n\n", 5)),
        ("HCR", line_break_fixture!("HCR"), header, 8),
    ]
}

/// The bodies the ruling accepts: one style throughout (`OK1` and the
/// clients), a bare LF or CR inside content (`OK2`, `OK3`), a preamble in the
/// other style (`OK4`), the close ending the body (`OK5`), and near misses
/// of the delimiter (`OK6`).
fn accepted_line_break_bodies() -> Vec<(&'static str, &'static [u8])> {
    vec![
        ("OK1", line_break_fixture!("OK1")),
        ("C1", line_break_fixture!("C1")),
        ("C2", line_break_fixture!("C2")),
        ("C3", line_break_fixture!("C3")),
        ("C4", line_break_fixture!("C4")),
        ("C5", line_break_fixture!("C5")),
        ("C6", line_break_fixture!("C6")),
        ("C7", line_break_fixture!("C7")),
        ("C8", line_break_fixture!("C8")),
        ("OK2", line_break_fixture!("OK2")),
        ("OK3", line_break_fixture!("OK3")),
        ("OK4", line_break_fixture!("OK4")),
        ("OK4-LF", line_break_fixture!("OK4-LF")),
        ("OK5", line_break_fixture!("OK5")),
        ("OK5-LF", line_break_fixture!("OK5-LF")),
        ("OK6", line_break_fixture!("OK6")),
        ("OK6-LF", line_break_fixture!("OK6-LF")),
    ]
}

/// A `pad` field `len` bytes long, in the line-break style `brk`.
fn pad_to(len: usize, brk: &str) -> Vec<u8> {
    let mut pad = format!("--REAL{brk}Content-Disposition: form-data; name=\"pad\"{brk}{brk}").into_bytes();
    let fill = len.saturating_sub(pad.len() + brk.len());
    pad.resize(pad.len() + fill, b'A');
    pad.extend_from_slice(brk.as_bytes());
    pad
}

/// The line break of the first delimiter line of `body`.
fn first_break(body: &[u8]) -> &'static str {
    let after = offset_of(body, b"--REAL", 6);
    if body.get(after..).is_some_and(|rest| rest.starts_with(b"\r\n")) {
        "\r\n"
    } else {
        "\n"
    }
}

/// `body` with a pad field in its own line-break style after its preamble,
/// so the first inspection window holds the preamble and the pad alone.
fn past_the_first_window(body: &[u8]) -> Vec<u8> {
    let first = offset_of(body, b"--REAL", 0).min(body.len());
    let (preamble, envelope) = body.split_at(first);
    let mut padded = preamble.to_vec();
    padded.extend_from_slice(&pad_to(66_100, first_break(body)));
    padded.extend_from_slice(envelope);
    padded
}

/// A first attempt that stopped after `first` windows, then the retry from
/// byte 0 on the same request state: the retry's verdict, or the first
/// attempt's when that blocked.
async fn drive_retried(engine: &WafEngine, ip: IpAddr, body: &[u8], first: usize) -> Verdict {
    let host = host();
    let mut state = engine.new_content_inspection_state();
    let mut header = ctx(&host, ip, REAL_TYPE, &[], Some(body.len()));
    let decision = engine.inspect_with_state(&mut header, &mut state).await;
    if !matches!(decision.action, WafAction::Allow) {
        return Verdict::of(decision);
    }
    let windows = gateway_windows(body);
    let attempts = windows.iter().take(first).chain(windows.iter());
    for (offset, window) in attempts {
        let mut window_ctx = ctx(&host, ip, REAL_TYPE, window, Some(body.len()));
        let offset = u64::try_from(*offset).unwrap_or(u64::MAX);
        let decision = engine
            .inspect_body_window(&mut window_ctx, &mut state, BodyWindow { offset })
            .await;
        if !matches!(decision.action, WafAction::Allow) {
            return Verdict::of(decision);
        }
    }
    Verdict::of(WafDecision::allow())
}

/// The five deliveries of `body`: declared and chunked, as sent and past the
/// first inspection window, and a retry past it after one window.
async fn five_deliveries(engine: &WafEngine, ip: &mut usize, body: &[u8]) -> Vec<(&'static str, Verdict)> {
    let padded = past_the_first_window(body);
    let mut verdicts = Vec::new();
    for (delivery, body, framing) in [
        ("declared", body, Framing::Declared),
        ("chunked", body, Framing::Chunked),
        ("declared past 64 KiB", &padded, Framing::Declared),
        ("chunked past 64 KiB", &padded, Framing::Chunked),
    ] {
        *ip += 1;
        verdicts.push((
            delivery,
            drive_framed(engine, client(*ip), REAL_TYPE, body, framing).await,
        ));
    }
    *ip += 1;
    verdicts.push((
        "retry past 64 KiB",
        drive_retried(engine, client(*ip), &padded, 1).await,
    ));
    verdicts
}

/// R6-1: the first delimiter line fixes the body's line-break style, CRLF or
/// LF. A delimiter line, part header line or empty line in the other style is
/// refused, and so is the delimiter anywhere but at a line start: busboy,
/// formidable and multiparty need CRLF throughout, PHP, Werkzeug and Django
/// split at a bare LF, Werkzeug and Django after a bare CR, and Django
/// anywhere, so each split hides a field or a file name from one family.
/// Every shape is refused for its reason in all five deliveries.
#[tokio::test]
async fn a_mixed_line_break_or_an_embedded_delimiter_is_refused() -> TestResult {
    let engine = shipped_engine()?;
    let mut ip = 2_100;
    let mut wrong = Vec::new();
    for (label, body, reason, _) in refused_line_break_bodies() {
        for (delivery, verdict) in five_deliveries(&engine, &mut ip, body).await {
            if !verdict.strict(reason) {
                wrong.push(format!("{label} ({delivery}): expected {reason}, got {verdict:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "unexpected outcome for {wrong:#?}");
    Ok(())
}

/// What the ruling keeps: one style throughout, the clients' own bodies, a
/// bare LF or CR inside content, a preamble in the other style, a close that
/// ends the body, and near misses of the delimiter, all allowed in all five
/// deliveries.
#[tokio::test]
async fn one_line_break_style_and_content_line_breaks_pass() -> TestResult {
    let engine = shipped_engine()?;
    let mut ip = 2_300;
    let mut wrong = Vec::new();
    for (label, body) in accepted_line_break_bodies() {
        for (delivery, verdict) in five_deliveries(&engine, &mut ip, body).await {
            if !verdict.allowed() {
                wrong.push(format!("{label} ({delivery}): got {verdict:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "unexpected outcome for {wrong:#?}");
    Ok(())
}

/// The 64 KiB window edge at every byte from the line break before each
/// refused shape's decisive line to that line's end: the shape sits behind a
/// pad field in its own style, so the second window's first new byte is the
/// shape's byte `d`.
#[tokio::test]
async fn a_mixed_line_break_is_refused_at_every_window_edge() -> TestResult {
    let engine = shipped_engine()?;
    let mut ip = 10_000;
    let mut wrong = Vec::new();
    for (label, body, reason, decisive) in refused_line_break_bodies() {
        let line_start = body
            .get(..decisive)
            .and_then(|head| head.iter().rposition(|&b| b == b'\n'))
            .map_or(0, |at| at + 1);
        let line_end = body
            .get(decisive..)
            .and_then(|tail| tail.iter().position(|&b| b == b'\n'))
            .map_or(body.len(), |at| decisive + at + 1);
        for d in line_start.saturating_sub(2)..=line_end {
            let mut edged = pad_to(WINDOW - d, first_break(body));
            edged.extend_from_slice(body);
            ip += 1;
            let verdict = drive_framed(&engine, client(ip), REAL_TYPE, &edged, Framing::Declared).await;
            if !verdict.strict(reason) {
                wrong.push(format!("{label} edge at byte {d}: expected {reason}, got {verdict:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "unexpected outcome for {wrong:#?}");
    Ok(())
}

// ── Community feed ───────────────────────────────────────────────────────────

/// A strict multipart refusal blocks but is not a community signal, since a
/// broken client trips it as readily as an evasion does. An ordinary CRS
/// block made after it is reported, so the reporter did run, and with a batch
/// of one in order, the refusal would have been sent first.
#[tokio::test]
async fn a_strict_multipart_refusal_is_not_reported_to_the_community_feed() -> TestResult {
    // reqwest is built without a crypto provider; production installs one.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let engine = shipped_engine()?;
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let sink = std::thread::spawn(move || capture_posts(&listener, &tx, "CRS-941100"));
    let community = Arc::new(CommunityClient::new(&format!("http://{addr}"))?);
    let reporter = Arc::new(CommunityReporter::new(community, "test-key".to_string(), 1, 1));
    engine.set_community_reporter(Arc::clone(&reporter));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let flush = tokio::spawn(Arc::clone(&reporter).run_flush_task(shutdown_rx));

    let content_type = "multipart/form-data; boundary=REAL";
    let refusal = drive_from(&engine, client(300), content_type, b"hello world").await;
    assert!(refusal.strict("no_parts"), "{refusal:?}");
    let control = drive_from(&engine, client(301), content_type, &bio_envelope("REAL", 0, XSS)).await;
    assert!(control.blocked() && control.rule == "CRS-941100", "{control:?}");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut posts = Vec::new();
    while !posts.iter().any(|post: &String| post.contains("CRS-941100")) {
        match rx.try_recv() {
            Ok(post) => posts.push(post),
            Err(std::sync::mpsc::TryRecvError::Empty) if std::time::Instant::now() < deadline => {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            Err(error) => panic!("the control block was not reported ({error}); posts: {posts:#?}"),
        }
    }
    shutdown_tx.send(true)?;
    flush.await?;
    sink.join().unwrap_or_else(|_| panic!("the sink thread panicked"));
    let leaked: Vec<&String> = posts.iter().filter(|post| post.contains(STRICT)).collect();
    assert!(leaked.is_empty(), "strict refusal reported: {leaked:#?}");
    Ok(())
}

/// A minimal HTTP sink for the community reporter: answers every request
/// `200` and passes it on, until one contains `last` or ten seconds pass.
fn capture_posts(listener: &std::net::TcpListener, tx: &std::sync::mpsc::Sender<String>, last: &str) {
    use std::io::{Read, Write};

    if listener.set_nonblocking(true).is_err() {
        return;
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        let Ok((mut stream, _)) = listener.accept() else {
            std::thread::sleep(std::time::Duration::from_millis(10));
            continue;
        };
        if stream.set_nonblocking(false).is_err()
            || stream
                .set_read_timeout(Some(std::time::Duration::from_millis(300)))
                .is_err()
        {
            continue;
        }
        let mut request = Vec::new();
        let mut chunk = [0u8; 4096];
        while let Ok(n) = stream.read(&mut chunk) {
            match chunk.get(..n) {
                Some(bytes) if n > 0 => request.extend_from_slice(bytes),
                _ => break,
            }
        }
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let request = String::from_utf8_lossy(&request).into_owned();
        let done = request.contains(last);
        if tx.send(request).is_err() || done {
            return;
        }
    }
}

// ── Upstream retry ───────────────────────────────────────────────────────────

/// Every window of `body` from byte 0, each decided on its own and none
/// stopping the walk, with the request's `state`: what one attempt of a
/// request shows the engine when its decisions are logged rather than
/// enforced.
async fn attempt(
    engine: &WafEngine,
    ip: IpAddr,
    content_type: &str,
    body: &[u8],
    windows: usize,
    state: &mut ContentInspectionState,
) -> Vec<Verdict> {
    let host = host();
    let mut verdicts = Vec::new();
    for (offset, window) in gateway_windows(body).into_iter().take(windows) {
        let mut window_ctx = ctx(&host, ip, content_type, window, Some(body.len()));
        let offset = u64::try_from(offset).unwrap_or(u64::MAX);
        verdicts.push(Verdict::of(
            engine
                .inspect_body_window(&mut window_ctx, state, BodyWindow { offset })
                .await,
        ));
    }
    verdicts
}

/// When Pingora retries upstream, the gateway restarts body inspection and
/// replays the body from byte 0 to the same request state. The replay must be
/// decided exactly as a fresh request is, window by window: nothing the first
/// attempt saw (a part, the close, a strict error, a block) may carry over,
/// whether the first attempt stopped after one window or ran to the end.
#[tokio::test]
async fn a_retried_request_is_inspected_afresh_from_byte_zero() -> TestResult {
    let engine = shipped_engine()?;
    let boundary = "----WebKitFormBoundary7MA4YWxkTrZu0gW";
    let content_type = format!("multipart/form-data; boundary={boundary}");
    let mut upload = mp_field(boundary, "title", "Holiday video");
    upload.extend_from_slice(&mp_file_raw(boundary, "video", b"holiday.mp4", &vec![b'v'; 150_000]));
    upload.extend_from_slice(&mp_close(boundary));
    let mut after_close = bio_envelope(boundary, 66_000, "hello");
    after_close.extend_from_slice(&mp_field(boundary, "bio", XSS));
    let mut late = vec![b'A'; 70_000];
    late.extend_from_slice(&bio_envelope(boundary, 0, "hello"));
    let cases: [(&str, Vec<u8>); 5] = [
        ("benign upload", upload),
        ("field past the first window", bio_envelope(boundary, 66_000, XSS)),
        ("part after the close", after_close),
        ("no part in the first window", late),
        ("one-window envelope", bio_envelope(boundary, 0, XSS)),
    ];

    let mut wrong = Vec::new();
    for (index, (case, body)) in cases.iter().enumerate() {
        let windows = gateway_windows(body).len();
        let ip = client(400 + index);
        let fresh = attempt(
            &engine,
            ip,
            &content_type,
            body,
            windows,
            &mut engine.new_content_inspection_state(),
        )
        .await;
        for first_attempt in [1, windows] {
            let mut state = engine.new_content_inspection_state();
            let mut header = ctx(&host(), ip, &content_type, &[], Some(body.len()));
            let _ = engine.inspect_with_state(&mut header, &mut state).await;
            let first = attempt(&engine, ip, &content_type, body, first_attempt, &mut state).await;
            let replay = attempt(&engine, ip, &content_type, body, windows, &mut state).await;
            if fresh.get(..first.len()) != Some(first.as_slice()) || replay != fresh {
                wrong.push(format!(
                    "{case}, retried after {first_attempt} window(s):\n fresh {fresh:?}\n first {first:?}\n replay {replay:?}"
                ));
            }
        }
        // The cases are chosen so the replay has something to get right.
        if fresh.iter().all(Verdict::allowed) && index != 0 {
            wrong.push(format!("{case}: nothing to decide: {fresh:?}"));
        }
    }
    assert!(wrong.is_empty(), "a retry was not inspected afresh: {wrong:#?}");
    Ok(())
}

// ── MF-10: transform-memo address reuse ──────────────────────────────────────

const UPLOAD_TYPE: &str = "multipart/form-data; boundary=B0undary";

/// The lone invalid-UTF-8 `.php` upload is the control; the decoy in front of
/// it used to hide it from CRS-933110 on every run, because the decoy's freed
/// name handed its address and its memo entry to the real one.
#[tokio::test]
async fn a_decoy_file_name_does_not_hide_a_php_upload() -> TestResult {
    let engine = shipped_engine()?;
    let mut lone = mp_file_raw("B0undary", "doc", b"s\xff.php", SHELL);
    lone.extend_from_slice(&mp_close("B0undary"));
    let control = drive(&engine, UPLOAD_TYPE, &lone).await;
    assert!(
        control.blocked() && control.rule == "CRS-933110",
        "control: {control:?}"
    );

    let attack = decoy_then_php("B0undary");
    let mut missed = Vec::new();
    for run in 0..200usize {
        let verdict = drive_from(&engine, client(run), UPLOAD_TYPE, &attack).await;
        if !(verdict.blocked() && verdict.rule == "CRS-933110") {
            missed.push(format!("run {run}: {verdict:?}"));
        }
    }
    assert!(missed.is_empty(), "{} of 200 runs missed: {missed:#?}", missed.len());
    Ok(())
}

/// The same attack from four threads at once, 100 requests each, so every
/// thread's allocator cache is exercised against the same engine.
#[test]
fn a_decoy_file_name_does_not_hide_a_php_upload_across_threads() -> TestResult {
    let engine = runtime()?.block_on(async { shipped_engine() })?;
    let attack = decoy_then_php("B0undary");
    let missed: Vec<String> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..4usize)
            .map(|thread| {
                let engine = &engine;
                let attack = &attack;
                scope.spawn(move || -> Vec<String> {
                    let Ok(rt) = runtime() else {
                        return vec![format!("thread {thread}: no runtime")];
                    };
                    let mut missed = Vec::new();
                    for run in 0..100usize {
                        let ip = client(1_000 + thread * 100 + run);
                        let verdict = rt.block_on(drive_from(engine, ip, UPLOAD_TYPE, attack));
                        if !(verdict.blocked() && verdict.rule == "CRS-933110") {
                            missed.push(format!("thread {thread} run {run}: {verdict:?}"));
                        }
                    }
                    missed
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|worker| {
                worker
                    .join()
                    .unwrap_or_else(|_| vec!["a worker thread panicked".to_string()])
            })
            .collect()
    });
    assert!(missed.is_empty(), "{} of 400 runs missed: {missed:#?}", missed.len());
    Ok(())
}

fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread().enable_all().build()
}
