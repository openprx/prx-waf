//! B10 review F2: the Lane 2 deadline's two expiries, each read back from its
//! own budget-event counter, through the whole engine.
//!
//! One test, alone in its binary: `waf_common::metrics` is a process-global
//! registry, so a second test recording into it at the same time would change
//! the counts this one asserts. The engine is built from the shipped
//! `configs/default.toml` with the OWASP CRS loaded, the request is an
//! ordinary browser request, and the Lane 2 clock is injected: it moves one
//! millisecond on every read, so the expiries are the same on any machine.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use waf_common::config::{AppConfig, load_config};
use waf_common::metrics::{self, MetricsConfig};
use waf_common::{HostConfig, RequestCtx, WafAction};
use waf_engine::checks::content_security::Lane2Clock;
use waf_engine::engine::BodyWindow;
use waf_engine::{RuntimeContentSecurityConfig, WafEngine, WafEngineConfig};
use waf_storage::Database;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BROWSER_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
                          (KHTML, like Gecko) Chrome/120.0 Safari/537.36";

fn shipped_config() -> Result<AppConfig, Box<dyn std::error::Error>> {
    // CRS and rule files are resolved relative to the working directory.
    std::env::set_current_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."))?;
    Ok(load_config("configs/default.toml")?)
}

/// A clock that reads one millisecond later on every call.
fn stepping_clock() -> Lane2Clock {
    let base = Instant::now();
    let reads = Arc::new(AtomicU64::new(0));
    Lane2Clock::from_fn(move || base + Duration::from_millis(reads.fetch_add(1, Ordering::SeqCst)))
}

fn build_engine(cfg: &AppConfig, mode: &str) -> Result<WafEngine, Box<dyn std::error::Error>> {
    let mut source = cfg.content_security.clone();
    source.enforcement_mode = mode.to_string();
    source.rollout_bps = 10_000;
    let mut content_security = RuntimeContentSecurityConfig::compile(&source)?;
    content_security.lane2_clock = stepping_clock();
    let frozen = Instant::now();
    content_security.lane1_clock = Lane2Clock::from_fn(move || frozen);
    let db = Arc::new(Database::connect_lazy_for_tests()?);
    Ok(WafEngine::new(
        db,
        WafEngineConfig {
            content_security,
            owasp: cfg.owasp.clone(),
            audit_log: cfg.audit_log.clone(),
            ..WafEngineConfig::default()
        },
    ))
}

/// An ordinary browser search request with a small JSON body.
fn request() -> RequestCtx {
    let body = br#"{"query":"running shoes","filters":{"size":42,"colour":"blue"},"page":2}"#;
    let headers = HashMap::from([
        ("user-agent".to_string(), BROWSER_UA.to_string()),
        ("cookie".to_string(), "sid=7f3a9c2b1e; theme=dark; cart=3".to_string()),
        (
            "referer".to_string(),
            "https://shop.example/category/shoes?page=1".to_string(),
        ),
        ("content-type".to_string(), "application/json".to_string()),
        ("content-length".to_string(), body.len().to_string()),
    ]);
    RequestCtx {
        req_id: "lane2-deadline-metrics".into(),
        client_ip: std::net::IpAddr::from([203, 0, 113, 9]),
        client_port: 0,
        method: "POST".into(),
        host: "shop.example".into(),
        port: 80,
        path: "/api/search".into(),
        query: "q=running+shoes&page=2".into(),
        headers,
        body_preview: Bytes::from_static(body),
        content_length: u64::try_from(body.len()).unwrap_or(u64::MAX),
        is_tls: false,
        host_config: Arc::new(HostConfig {
            code: "h1".into(),
            host: "shop.example".into(),
            guard_status: true,
            ..HostConfig::default()
        }),
        geo: None,
    }
}

/// `prxwaf_budget_events_total{subsystem, limit}`, read back from the
/// exposition.
fn budget_event(subsystem: &str, limit: &str) -> Result<u64, Box<dyn std::error::Error>> {
    let text = metrics::encode().ok_or("metrics are not initialised")??;
    let series = format!(r#"prxwaf_budget_events_total{{subsystem="{subsystem}",limit="{limit}"}} "#);
    let line = text
        .lines()
        .find_map(|line| line.strip_prefix(series.as_str()))
        .ok_or_else(|| format!("no series {series}"))?;
    Ok(line.trim().parse()?)
}

/// `(header_deadline_ms, deadline_ms)` expiries counted so far.
fn expiries() -> Result<(u64, u64), Box<dyn std::error::Error>> {
    Ok((
        budget_event("lane2_budget", "header_deadline_ms")?,
        budget_event("lane2_budget", "deadline_ms")?,
    ))
}

/// The header phase spends its 2 ms slice and stops, counted once as
/// `header_deadline_ms`; the body phase spends the rest of the 5 ms and
/// stops, counted once as `deadline_ms`. The request is degraded and allowed
/// in both modes: an expiry is never a refusal by itself.
#[tokio::test]
async fn each_deadline_expiry_has_its_own_budget_event() -> TestResult {
    assert!(
        metrics::init(&MetricsConfig::default()),
        "no other test in this binary may initialise the global registry"
    );
    let cfg = shipped_config()?;
    assert_eq!(cfg.content_security.budget.lane2_deadline_ms, 5, "the shipped deadline");
    assert_eq!(
        cfg.content_security.budget.lane2_header_deadline_ms, 2,
        "the shipped header slice"
    );
    for mode in ["log_only", "enforce"] {
        let engine = build_engine(&cfg, mode)?;
        let mut ctx = request();
        let mut state = engine.new_content_inspection_state();

        let before = expiries()?;
        let header = engine.inspect_with_state(&mut ctx, &mut state).await;
        assert!(matches!(header.action, WafAction::Allow), "{mode}: {header:?}");
        assert!(state.lane2_header_deadline_expired(), "{mode}: the slice passed");
        assert!(!state.lane2_deadline_expired(), "{mode}: the deadline did not");
        assert!(state.is_degraded(), "{mode}: degraded");
        let after_header = expiries()?;
        assert_eq!(
            (after_header.0 - before.0, after_header.1 - before.1),
            (1, 0),
            "{mode}: one header-slice expiry"
        );

        let body = engine
            .inspect_body_window(&mut ctx, &mut state, BodyWindow { offset: 0 })
            .await;
        assert!(matches!(body.action, WafAction::Allow), "{mode}: {body:?}");
        assert!(
            state.lane2_deadline_expired(),
            "{mode}: the deadline passed in the body"
        );
        let after_body = expiries()?;
        assert_eq!(
            (after_body.0 - after_header.0, after_body.1 - after_header.1),
            (0, 1),
            "{mode}: one request-wide expiry"
        );
    }
    Ok(())
}
