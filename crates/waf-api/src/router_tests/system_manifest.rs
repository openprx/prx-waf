//! A01: `GET /api/system/manifest` is the capability manifest of the running
//! process: the same document as `docs/capabilities.json`, plus the commit and
//! the live Lane 2 posture. Admin only. Needs no database.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64};

use crate::AppState;
use crate::auth::generate_access_token;
use crate::server::build_router;
use crate::sites::SiteRuntime;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use gateway::{HostRouter, ResponseCache, TunnelRegistry};
use serde_json::Value;
use tower::ServiceExt;
use waf_common::OwaspConfig;
use waf_engine::{PluginManager, WafEngine, WafEngineConfig};
use waf_storage::Database;

type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

const SECRET: &str = "a-manifest-test-secret-that-is-long-enough-0123456789";

fn state() -> Fallible<Arc<AppState>> {
    let db = Arc::new(Database::connect_lazy_for_tests()?);
    let engine = Arc::new(WafEngine::new(
        Arc::clone(&db),
        WafEngineConfig {
            owasp: OwaspConfig {
                rules_dir: Some(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/owasp-crs")),
                ..OwaspConfig::default()
            },
            ..WafEngineConfig::default()
        },
    ));
    let sites = Arc::new(SiteRuntime::new(Arc::new(HostRouter::new())));
    Ok(Arc::new(AppState {
        db,
        engine,
        router: Arc::clone(sites.router()),
        sites,
        request_counter: Arc::new(AtomicU64::new(0)),
        blocked_counter: Arc::new(AtomicU64::new(0)),
        ws_connections: Arc::new(AtomicU32::new(0)),
        jwt_secret: SECRET.to_owned(),
        notif_rate_limiter: crate::notifications::new_rate_limiter(),
        cache: ResponseCache::new(0, 60, 3600),
        plugin_manager: Arc::new(PluginManager::new()),
        tunnel_registry: TunnelRegistry::new(),
        crowdsec_cache: None,
        crowdsec_client: None,
        crowdsec_lapi_url: None,
        community_reporter: None,
        cluster_state: None,
        cors_origins: Vec::new(),
        security_config: waf_common::config::SecurityConfig::default(),
        rate_limiter: None,
        login_rate_limiter: None,
        certs: None,
        governance: Arc::default(),
    }))
}

async fn get(state: Arc<AppState>, role: &str) -> Fallible<(StatusCode, Value)> {
    let token = generate_access_token(super::grant(state.as_ref(), role), "tester", role, SECRET)?;
    let mut request = Request::builder()
        .uri("/api/system/manifest")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())?;
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40_000))));
    let response = build_router(state).oneshot(request).await?;
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 256 * 1024).await?;
    Ok((status, serde_json::from_slice(&bytes).unwrap_or(Value::Null)))
}

#[tokio::test]
async fn the_manifest_matches_the_committed_one_for_the_build() -> Fallible<()> {
    let (status, body) = get(state()?, "admin").await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let live = &body["data"];
    let committed: Value = serde_json::from_str(&std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/capabilities.json"),
    )?)?;

    assert_eq!(live["version"], committed["version"]);
    assert_eq!(live["version"], crate::build_info::VERSION);
    assert_eq!(live["git_sha"].as_str(), crate::build_info::git_sha());
    assert_eq!(live["config_source"], "running");
    // The same pack, so the same counts; the same rule inventory and features.
    assert_eq!(live["crs"], committed["crs"]);
    assert_eq!(live["features"], committed["features"]);
    for key in ["rule_keys", "default_on", "default_off", "families", "compiled_default"] {
        assert_eq!(live["lane2"][key], committed["lane2"][key], "lane2.{key}");
    }
    // This engine runs the compiled default (no [content_security]).
    assert_eq!(live["lane2"]["configured"], committed["lane2"]["compiled_default"]);
    Ok(())
}

#[tokio::test]
async fn the_manifest_is_admin_only() -> Fallible<()> {
    let (status, _) = get(state()?, "viewer").await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    Ok(())
}
