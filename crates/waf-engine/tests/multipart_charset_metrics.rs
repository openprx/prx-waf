//! The `multipart` / `part_charset` counter, through the whole engine.
//!
//! One test, alone in its binary: `waf_common::metrics` is a process-global
//! registry, so a second test recording into it at the same time would change
//! the count this one asserts. Each step runs one request, header phase then
//! body windows, and checks the cumulative count: a refusal is counted once
//! per request, in whichever window finds it, and a part the scanner reads
//! (ASCII-compatible or transcoded) is not counted.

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

fn ctx(host: &Arc<HostConfig>, n: u8, window: &[u8], declared: usize) -> RequestCtx {
    let mut headers = HashMap::new();
    headers.insert(
        "content-type".to_string(),
        format!("multipart/form-data; boundary={BOUNDARY}"),
    );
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

/// One request, as the gateway runs it: the header phase, then 64 KiB
/// windows replaying 4 KiB.
async fn drive(engine: &WafEngine, n: u8, body: &[u8]) -> WafDecision {
    let host = Arc::new(HostConfig {
        code: "h1".into(),
        host: "example.com".into(),
        guard_status: true,
        ..HostConfig::default()
    });
    let mut state = engine.new_content_inspection_state();
    let mut header = ctx(&host, n, &[], body.len());
    let decision = engine.inspect_with_state(&mut header, &mut state).await;
    if !matches!(decision.action, WafAction::Allow) {
        return decision;
    }
    let mut pos = 0usize;
    while pos < body.len() {
        let start = pos.saturating_sub(OVERLAP);
        let end = (pos + WINDOW).min(body.len());
        let mut window = ctx(&host, n, body.get(start..end).unwrap_or_default(), body.len());
        let at = u64::try_from(start).unwrap_or(u64::MAX);
        let decision = engine
            .inspect_body_window(&mut window, &mut state, BodyWindow { offset: at })
            .await;
        if !matches!(decision.action, WafAction::Allow) {
            return decision;
        }
        pos = end;
    }
    WafDecision::allow()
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
    matches!(decision.action, WafAction::Block { status: 403, .. })
        && decision.result.as_ref().is_some_and(|result| {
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
    Ok(())
}
