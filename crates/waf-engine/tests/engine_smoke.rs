//! Engine smoke test through the shipped default configuration.
//!
//! Component-level tests miss default-config interplay (for example the
//! empty-`User-Agent` bot rule). This test builds a real `WafEngine` from
//! `configs/default.toml` with the OWASP CRS loaded, on a lazy database that
//! never connects, and sends a plain SQL injection through
//! `inspect_with_state` with a normal browser `User-Agent`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use waf_common::config::load_config;
use waf_common::{HostConfig, RequestCtx, WafAction};
use waf_engine::checks::content_security::Lane2Clock;
use waf_engine::{RuntimeContentSecurityConfig, WafEngine, WafEngineConfig};
use waf_storage::Database;

const BROWSER_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
                          (KHTML, like Gecko) Chrome/120.0 Safari/537.36";

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn get_ctx(query: &str) -> RequestCtx {
    let mut headers = HashMap::new();
    headers.insert("user-agent".to_string(), BROWSER_UA.to_string());
    RequestCtx {
        req_id: "smoke".into(),
        client_ip: std::net::IpAddr::from([203, 0, 113, 9]),
        client_port: 0,
        method: "GET".into(),
        host: "example.com".into(),
        port: 80,
        path: "/ping".into(),
        query: query.into(),
        headers,
        body_preview: Bytes::new(),
        content_length: 0,
        is_tls: false,
        host_config: Arc::new(HostConfig {
            code: "h1".into(),
            host: "example.com".into(),
            guard_status: true,
            ..HostConfig::default()
        }),
        geo: None,
    }
}

/// A Lane 2 clock that never moves: the shipped 5 ms Lane 2 deadline
/// (`lane2_deadline_ms`) can then never decide this test's outcome, however
/// slow the build or the machine. The deadline has its own tests.
fn frozen_lane2_clock() -> Lane2Clock {
    let frozen = Instant::now();
    Lane2Clock::from_fn(move || frozen)
}

#[tokio::test]
async fn default_config_engine_loads_crs_and_blocks_plain_sqli() -> Result<(), Box<dyn std::error::Error>> {
    // CRS and rule files are resolved relative to the working directory.
    std::env::set_current_dir(repo_root())?;
    let cfg = load_config("configs/default.toml")?;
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
    assert!(
        rules > 100,
        "full CRS must be loaded from the default config, got {rules}"
    );

    let mut benign = get_ctx("q=hello");
    let mut state = engine.new_content_inspection_state();
    let decision = engine.inspect_with_state(&mut benign, &mut state).await;
    assert!(
        !matches!(decision.action, WafAction::Block { .. }),
        "a benign request with a browser User-Agent must pass"
    );

    let mut attack =
        get_ctx("id=1%27%20OR%20%271%27%3D%271%27%20UNION%20SELECT%20username%2Cpassword%20FROM%20users--");
    let mut state = engine.new_content_inspection_state();
    let decision = engine.inspect_with_state(&mut attack, &mut state).await;
    assert!(
        matches!(decision.action, WafAction::Block { .. } | WafAction::Redirect { .. }),
        "plain SQLi must be blocked by the default configuration, got {:?}",
        decision.action
    );
    Ok(())
}
