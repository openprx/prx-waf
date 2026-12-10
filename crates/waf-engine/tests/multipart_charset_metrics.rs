//! The `multipart` / `part_charset` counter, through the whole engine.
//!
//! One test, alone in its binary: `waf_common::metrics` is a process-global
//! registry, so a second test recording into it at the same time would change
//! the count this one asserts. Each step runs one request, header phase then
//! body windows, and checks the cumulative count: a refusal is counted once
//! per request, in whichever window finds it, and a part the scanner reads
//! (ASCII-compatible or transcoded) is not counted. A request `charset` the
//! scanner refuses is refused in the header phase on a blocking host and
//! logged once, with the first window, on a `log_only` one.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use waf_common::config::load_config;
use waf_common::metrics::{self, MetricsConfig};
use waf_common::{HostConfig, RequestCtx, WafAction, WafDecision};
use waf_engine::checks::content_security::Lane2Clock;
use waf_engine::engine::BodyWindow;
use waf_engine::{RuntimeContentSecurityConfig, WafEngine, WafEngineConfig};
use waf_storage::Database;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BOUNDARY: &str = "----WebKitFormBoundaryB61metrics";
const WINDOW: usize = 64 * 1024;
const OVERLAP: usize = 4 * 1024;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn frozen() -> Lane2Clock {
    let t = Instant::now();
    Lane2Clock::from_fn(move || t)
}

fn engine() -> Result<WafEngine, Box<dyn std::error::Error>> {
    std::env::set_current_dir(repo_root())?;
    let cfg = load_config("configs/default.toml")?;
    let mut content_security = RuntimeContentSecurityConfig::compile(&cfg.content_security)?;
    content_security.lane1_clock = frozen();
    content_security.lane2_clock = frozen();
    let db = Arc::new(Database::connect_lazy_for_tests()?);
    Ok(WafEngine::new(
        db,
        WafEngineConfig {
            content_security,
            owasp: cfg.owasp.clone(),
            audit_log: cfg.audit_log,
            ..WafEngineConfig::default()
        },
    ))
}

fn ctx(host: &Arc<HostConfig>, n: u8, content_type: &str, window: &[u8], declared: usize) -> RequestCtx {
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), content_type.to_string());
    headers.insert("content-length".to_string(), declared.to_string());
    headers.insert(
        "user-agent".to_string(),
        "Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0".to_string(),
    );
    RequestCtx {
        req_id: "multipart-charset-metrics".into(),
        client_ip: std::net::IpAddr::from([198, 18, 7, n]),
        client_port: 0,
        method: "POST".into(),
        host: "example.com".into(),
        port: 80,
        path: "/form".into(),
        query: String::new(),
        headers,
        body_preview: Bytes::copy_from_slice(window),
        content_length: u64::try_from(declared).unwrap_or(u64::MAX),
        is_tls: false,
        host_config: Arc::clone(host),
        geo: None,
    }
}

fn host(log_only: bool) -> Arc<HostConfig> {
    Arc::new(HostConfig {
        code: "h1".into(),
        host: "example.com".into(),
        guard_status: true,
        log_only_mode: log_only,
        ..HostConfig::default()
    })
}

/// A `log_only` host with the CRS alone, so the CRS answers every window.
fn crs_only_log_host() -> Arc<HostConfig> {
    let mut host = (*host(true)).clone();
    let defense = &mut host.defense_config;
    defense.bot = false;
    defense.sqli = false;
    defense.xss = false;
    defense.scan = false;
    defense.rce = false;
    defense.sensitive = false;
    defense.dir_traversal = false;
    Arc::new(host)
}

/// The request `Content-Type` without a `charset`.
fn form_data() -> String {
    format!("multipart/form-data; boundary={BOUNDARY}")
}

/// One request, as the gateway runs it: the header phase, then 64 KiB
/// windows replaying 4 KiB.
async fn drive(engine: &WafEngine, n: u8, body: &[u8]) -> WafDecision {
    let decisions = drive_on(engine, &host(false), n, &form_data(), body).await;
    decisions.into_iter().last().unwrap_or_else(WafDecision::allow)
}

/// [`drive`] on `host` under the request `Content-Type` `content_type`: the
/// decision of every phase, up to a block. A `log_only` decision goes on,
/// as the gateway goes on.
async fn drive_on(
    engine: &WafEngine,
    host: &Arc<HostConfig>,
    n: u8,
    content_type: &str,
    body: &[u8],
) -> Vec<WafDecision> {
    let mut state = engine.new_content_inspection_state();
    let mut header = ctx(host, n, content_type, &[], body.len());
    let mut decisions = vec![engine.inspect_with_state(&mut header, &mut state).await];
    let mut pos = 0usize;
    while pos < body.len() && !decisions.iter().any(|d| matches!(d.action, WafAction::Block { .. })) {
        let start = pos.saturating_sub(OVERLAP);
        let end = (pos + WINDOW).min(body.len());
        let mut window = ctx(
            host,
            n,
            content_type,
            body.get(start..end).unwrap_or_default(),
            body.len(),
        );
        let at = u64::try_from(start).unwrap_or(u64::MAX);
        decisions.push(
            engine
                .inspect_body_window(&mut window, &mut state, BodyWindow { offset: at })
                .await,
        );
        pos = end;
    }
    decisions
}

fn body(pad: usize, content_type: &str, value: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"pad\"\r\n\r\n{}\r\n\
         --{BOUNDARY}\r\nContent-Disposition: form-data; name=\"q\"\r\nContent-Type: {content_type}\r\n\r\n",
        "A".repeat(pad)
    )
    .into_bytes();
    out.extend_from_slice(value);
    out.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());
    out
}

/// The `multipart` / `part_charset` count, read back from the exposition.
fn part_charset_count() -> Result<u64, Box<dyn std::error::Error>> {
    let text = metrics::encode().ok_or("metrics are not initialised")??;
    let series = r#"prxwaf_budget_events_total{subsystem="multipart",limit="part_charset"} "#;
    let value = text
        .lines()
        .find_map(|line| line.strip_prefix(series))
        .ok_or("the part_charset series is not exported")?;
    Ok(value.trim().parse()?)
}

fn refused_for_part_charset(decision: &WafDecision) -> bool {
    matches!(decision.action, WafAction::Block { status: 403, .. }) && part_charset_result(decision)
}

/// The decision's result is the `part_charset` refusal, blocking or logged.
fn part_charset_result(decision: &WafDecision) -> bool {
    decision.result.as_ref().is_some_and(|result| {
        result.rule_id.as_deref() == Some("BODY-200003") && result.detail.contains("(part_charset)")
    })
}

#[tokio::test]
async fn part_charset_refusals_are_counted_once_per_request() -> TestResult {
    assert!(
        metrics::init(&MetricsConfig::default()),
        "no other test in this binary may initialise the global registry"
    );
    let engine = engine()?;
    assert_eq!(part_charset_count()?, 0, "start");

    let utf7 = drive(&engine, 1, &body(10, "text/plain; charset=utf-7", b"hello")).await;
    assert!(refused_for_part_charset(&utf7), "utf-7: {utf7:?}");
    assert_eq!(part_charset_count()?, 1, "utf-7, one window");

    let utf7_late = drive(&engine, 2, &body(70_000, "text/plain; charset=utf-7", b"hello")).await;
    assert!(refused_for_part_charset(&utf7_late), "utf-7 in window 2: {utf7_late:?}");
    assert_eq!(part_charset_count()?, 2, "utf-7 in the second window");

    let odd = drive(&engine, 3, &body(70_000, "text/plain; charset=utf-16le", b"abc")).await;
    assert!(refused_for_part_charset(&odd), "odd UTF-16 byte count: {odd:?}");
    assert_eq!(part_charset_count()?, 3, "UTF-16 cut short");

    let wide: Vec<u8> = "hello".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let benign = drive(&engine, 4, &body(70_000, "text/plain; charset=utf-16le", &wide)).await;
    assert!(matches!(benign.action, WafAction::Allow), "benign UTF-16: {benign:?}");
    let latin = drive(&engine, 5, &body(10, "text/plain; charset=iso-8859-1", b"caf\xe9")).await;
    assert!(matches!(latin.action, WafAction::Allow), "benign Latin-1: {latin:?}");
    assert_eq!(part_charset_count()?, 3, "parts the scanner reads are not counted");

    // A request `charset` the scanner refuses, with an SQL injection field.
    let request_utf7 = format!("{}; charset=utf-7", form_data());
    let sqli = body(10, "text/plain", b"1' UNION SELECT password FROM users-- -");
    let blocking = drive_on(&engine, &host(false), 6, &request_utf7, &sqli).await;
    assert_eq!(blocking.len(), 1, "refused in the header phase: {blocking:?}");
    assert!(
        blocking.first().is_some_and(refused_for_part_charset),
        "blocking: {blocking:?}"
    );
    assert_eq!(part_charset_count()?, 4, "request charset, blocking host");

    let logged = drive_on(&engine, &crs_only_log_host(), 7, &request_utf7, &sqli).await;
    let refusals = logged.iter().filter(|d| part_charset_result(d)).count();
    assert_eq!(refusals, 1, "one BODY-200003 result per request: {logged:?}");
    assert!(
        logged
            .get(1)
            .is_some_and(|d| matches!(d.action, WafAction::LogOnly) && part_charset_result(d)),
        "logged with the first window: {logged:?}"
    );
    assert_eq!(part_charset_count()?, 5, "request charset, log_only host");
    Ok(())
}
