//! Multipart request bodies through the whole engine.
//!
//! Every case runs a real `WafEngine` built from the shipped
//! `configs/default.toml` with the OWASP CRS loaded, a benign browser
//! `User-Agent`, and the request driven the way the gateway drives it: the
//! header phase through `inspect_with_state`, then the body cut into 64 KiB
//! windows with a 4 KiB overlap, each in its own `RequestCtx` carrying the
//! declared `Content-Length`, one `ContentInspectionState` for the whole
//! request, and a request that blocks as soon as one phase or window blocks.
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

use bytes::Bytes;
use waf_common::config::load_config;
use waf_common::{HostConfig, RequestCtx, WafAction, WafDecision};
use waf_engine::engine::BodyWindow;
use waf_engine::{RuntimeContentSecurityConfig, WafEngine, WafEngineConfig};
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

fn shipped_engine() -> Result<WafEngine, Box<dyn std::error::Error>> {
    // CRS and rule files are resolved relative to the working directory.
    std::env::set_current_dir(repo_root())?;
    let cfg = load_config("configs/default.toml")?;
    let content_security = RuntimeContentSecurityConfig::compile(&cfg.content_security)?;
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

fn host() -> Arc<HostConfig> {
    Arc::new(HostConfig {
        code: "h1".into(),
        host: "example.com".into(),
        guard_status: true,
        ..HostConfig::default()
    })
}

/// A distinct documentation-range client per request, so the shipped CC
/// limiter never sees a burst from one address when a case is repeated.
fn client(n: usize) -> IpAddr {
    let [_, _, high, low] = u32::try_from(n).unwrap_or(u32::MAX).to_be_bytes();
    IpAddr::from([198, 18, high, low])
}

fn ctx(host: &Arc<HostConfig>, ip: IpAddr, content_type: &str, window: &[u8], declared: usize) -> RequestCtx {
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), content_type.to_string());
    headers.insert("content-length".to_string(), declared.to_string());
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
        content_length: u64::try_from(declared).unwrap_or(u64::MAX),
        is_tls: false,
        host_config: Arc::clone(host),
        geo: None,
    }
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
async fn drive_from(engine: &WafEngine, ip: IpAddr, content_type: &str, body: &[u8]) -> Verdict {
    let host = host();
    let mut state = engine.new_content_inspection_state();
    let mut header = ctx(&host, ip, content_type, &[], body.len());
    let decision = engine.inspect_with_state(&mut header, &mut state).await;
    if !matches!(decision.action, WafAction::Allow) {
        return Verdict::of(decision);
    }
    for (offset, window) in gateway_windows(body) {
        let mut window_ctx = ctx(&host, ip, content_type, window, body.len());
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
    let engine = shipped_engine()?;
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
    }
    assert!(wrong.is_empty(), "unexpected outcome for {wrong:#?}");
    Ok(())
}

/// The strict multipart errors refuse even a harmless body: no boundary, two
/// of them, a boundary no conforming client sends, and a non-empty body that
/// yields no part.
#[tokio::test]
async fn strict_multipart_errors_block() -> TestResult {
    let engine = shipped_engine()?;
    let benign = bio_envelope("REAL", 0, "hello");
    let long = "x".repeat(71);
    let long_body = bio_envelope(&long, 0, "hello");
    let long_type = format!("multipart/form-data; boundary={long}");
    let cases: [(&str, &str, &[u8]); 8] = [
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
            let mut window_ctx = ctx(&host, client(1), content_type, window, body.len());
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
/// quoted or not, a quoted boundary that carries a `;`, several files, an
/// empty form, and an upload large enough that most windows hold no
/// delimiter at all.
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

    let cases: [(&str, Vec<u8>); 7] = [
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
        // A quoted boundary holding a `;`: the `;` is data, not the end of
        // the parameter. What follows it reads as an allowed parameter, so
        // CRS-920470's own header check (unchanged) accepts the header.
        (
            "multipart/form-data; boundary=\"AaB03x;type=part\"",
            browser_form("AaB03x;type=part"),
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
        let verdict = drive_from(&engine, client(index), content_type, body).await;
        if !verdict.allowed() {
            wrong.push(format!("{content_type} ({} bytes): {verdict:?}", body.len()));
        }
    }
    assert!(wrong.is_empty(), "benign upload refused: {wrong:#?}");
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
