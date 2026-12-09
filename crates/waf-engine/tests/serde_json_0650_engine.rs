//! Engine-level regression test for RUSTSEC-2026-0650 (`serde_json` before
//! 1.0.157): a ~54 KiB JSON body of nested `$serde_json::private::RawValue`
//! objects passes the body size cap and the string-aware depth pre-scan, and on
//! a vulnerable `serde_json` the parse overflows the stack and aborts the
//! process. The request goes through `WafEngine::inspect_body_with_state` with
//! the shipped `configs/default.toml`, CRS loaded and a browser `User-Agent`,
//! on a thread with a 2 MiB stack (the tokio worker size). The assertion is
//! only that the request is handled and the process survives.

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

fn raw_value_payload(layers: usize, per: usize) -> Vec<u8> {
    let mut nested = "1".to_string();
    for _ in 0..layers {
        let text = format!("{}{nested}{}", "[".repeat(per), "]".repeat(per))
            .replace('\\', "\\u005c")
            .replace('"', "\\u0022");
        nested = format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#);
    }
    nested.into_bytes()
}

fn body_ctx(body: &[u8]) -> RequestCtx {
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    headers.insert("content-length".to_string(), body.len().to_string());
    headers.insert("user-agent".to_string(), BROWSER_UA.to_string());
    RequestCtx {
        req_id: "sj0650".into(),
        client_ip: std::net::IpAddr::from([203, 0, 113, 9]),
        client_port: 0,
        method: "POST".into(),
        host: "example.com".into(),
        port: 80,
        path: "/api/v1/items".into(),
        query: String::new(),
        headers,
        body_preview: Bytes::copy_from_slice(body),
        content_length: body.len() as u64,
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

/// A clock that never moves, for the Lane 1 deadline (`LANE1-002`, B53 D5):
/// the verdicts below must not depend on how loaded the test host is.
fn frozen_lane1_clock() -> Lane2Clock {
    let frozen = Instant::now();
    Lane2Clock::from_fn(move || frozen)
}

fn build_engine() -> Result<Arc<WafEngine>, Box<dyn std::error::Error>> {
    std::env::set_current_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."))?;
    let cfg = load_config("configs/default.toml")?;
    let mut content_security = RuntimeContentSecurityConfig::compile(&cfg.content_security)?;
    content_security.lane1_clock = frozen_lane1_clock();
    let engine = Arc::new(WafEngine::new(
        Arc::new(Database::connect_lazy_for_tests()?),
        WafEngineConfig {
            content_security,
            owasp: cfg.owasp.clone(),
            audit_log: cfg.audit_log,
            ..WafEngineConfig::default()
        },
    ));
    assert!(engine.owasp_check().rule_count() > 100, "CRS must be loaded");
    Ok(engine)
}

/// Run one body-phase inspection on a thread with the tokio worker stack size.
fn inspect_on_worker_stack(engine: &Arc<WafEngine>, body: Vec<u8>) -> Result<bool, Box<dyn std::error::Error>> {
    let engine = Arc::clone(engine);
    let handle = std::thread::Builder::new().stack_size(2 * 1024 * 1024).spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        rt.block_on(async {
            let mut ctx = body_ctx(&body);
            let mut state = engine.new_content_inspection_state();
            let decision = engine.inspect_body_with_state(&mut ctx, &mut state).await;
            Ok::<bool, std::io::Error>(matches!(
                decision.action,
                WafAction::Block { .. } | WafAction::Redirect { .. }
            ))
        })
    })?;
    Ok(handle.join().map_err(|_| "worker thread panicked")??)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nested_raw_value_body_does_not_abort_the_engine() -> Result<(), Box<dyn std::error::Error>> {
    let engine = build_engine()?;
    for layers in [61_usize, 68] {
        let body = raw_value_payload(layers, 126);
        assert!(body.len() <= 64 * 1024, "payload must stay under the body cap");
        inspect_on_worker_stack(&engine, body)?;
    }
    Ok(())
}

/// Positive control: the same engine, thread and content type must still block
/// a plain SQL injection carried in a JSON string, which proves the JSON body
/// path is live and that the test above is not passing because the body never
/// reaches the parsers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn json_body_sqli_is_blocked_on_the_same_path() -> Result<(), Box<dyn std::error::Error>> {
    let engine = build_engine()?;
    let body = br#"{"q":"1' OR '1'='1' UNION SELECT username,password FROM users--"}"#.to_vec();
    assert!(
        inspect_on_worker_stack(&engine, body)?,
        "JSON-borne SQLi must be blocked"
    );
    Ok(())
}
