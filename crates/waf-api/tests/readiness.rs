//! A10: `GET /ready` is the deployment readiness probe.
//!
//! It answers 200 `{"status":"ready"}` only when the database answers and the
//! CRS rule pack is complete (or the minimal pack was selected explicitly, or
//! a degraded pack is accepted with `[owasp] ready_when_degraded = true`), and
//! 503 `{"status":"not_ready"}` otherwise. It is unauthenticated, so it says
//! nothing else; the reasons are on the admin-only `/api/system/readiness`.
//!
//! The tests without a database use a pool that never connects, so they prove
//! the not-ready side. The `#[ignore]`d ones need a live Postgres:
//!
//! ```text
//! DATABASE_URL=postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf \
//!   cargo test -p waf-api --test readiness -- --ignored
//! ```

#![allow(clippy::indexing_slicing)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64};

use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{Request, StatusCode};
use gateway::{HostRouter, ResponseCache, TunnelRegistry};
use serde_json::{Value, json};
use tower::ServiceExt;
use waf_api::AppState;
use waf_api::health::readiness_detail;
use waf_api::server::build_router;
use waf_api::sites::SiteRuntime;
use waf_common::{OwaspConfig, RulePack};
use waf_engine::{PluginManager, WafEngine, WafEngineConfig};
use waf_storage::Database;

type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| "postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf".to_owned())
}

fn shipped_pack() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/owasp-crs")
}

fn state(db: Arc<Database>, owasp: OwaspConfig) -> Arc<AppState> {
    let engine = Arc::new(WafEngine::new(
        Arc::clone(&db),
        WafEngineConfig {
            owasp,
            ..WafEngineConfig::default()
        },
    ));
    let sites = Arc::new(SiteRuntime::new(Arc::new(HostRouter::new())));
    Arc::new(AppState {
        db,
        engine,
        router: Arc::clone(sites.router()),
        sites,
        request_counter: Arc::new(AtomicU64::new(0)),
        blocked_counter: Arc::new(AtomicU64::new(0)),
        ws_connections: Arc::new(AtomicU32::new(0)),
        jwt_secret: "a-readiness-test-secret-that-is-long-enough-0123456789".to_owned(),
        notif_rate_limiter: waf_api::notifications::new_rate_limiter(),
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
    })
}

/// GET `path` through the full admin router, unauthenticated.
async fn get(state: Arc<AppState>, path: &str) -> Fallible<(StatusCode, Value)> {
    let mut request = Request::builder().uri(path).body(Body::empty())?;
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40_000))));
    let response = build_router(state).oneshot(request).await?;
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024).await?;
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)?
    };
    Ok((status, body))
}

fn crs(dir: PathBuf) -> OwaspConfig {
    OwaspConfig {
        rules_dir: Some(dir),
        ..OwaspConfig::default()
    }
}

/// A missing pack is not ready, and the unauthenticated answer is the bare
/// verdict: no path, no digest, no component names.
#[tokio::test]
async fn ready_is_503_without_details_when_the_pack_is_missing() -> Fallible<()> {
    let missing = Path::new(env!("CARGO_MANIFEST_DIR")).join("no-such-rule-pack");
    let state = state(Arc::new(Database::connect_lazy_for_tests()?), crs(missing));
    let (status, body) = get(state, "/ready").await?;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, json!({ "status": "not_ready" }), "nothing but the verdict");
    Ok(())
}

/// The full pack alone is not enough: a database that does not answer is
/// not ready either.
#[tokio::test]
async fn ready_is_503_when_the_database_does_not_answer() -> Fallible<()> {
    let state = state(Arc::new(Database::connect_lazy_for_tests()?), crs(shipped_pack()));
    assert!(state.engine.rule_pack_ready(), "the shipped pack is complete");
    let (status, body) = get(state, "/ready").await?;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, json!({ "status": "not_ready" }));
    Ok(())
}

/// The reasons are admin-only: without a token the detail route refuses.
#[tokio::test]
async fn readiness_details_need_authentication() -> Fallible<()> {
    let state = state(Arc::new(Database::connect_lazy_for_tests()?), crs(shipped_pack()));
    let (status, _) = get(state, "/api/system/readiness").await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    Ok(())
}

/// Liveness is unchanged: `/health` does not look at the rule pack.
#[tokio::test]
async fn health_stays_liveness() -> Fallible<()> {
    let missing = Path::new(env!("CARGO_MANIFEST_DIR")).join("no-such-rule-pack");
    let state = state(Arc::new(Database::connect_lazy_for_tests()?), crs(missing));
    let (_, body) = get(state, "/health").await?;
    assert_eq!(body["components"]["waf_engine"], "ok");
    Ok(())
}

#[tokio::test]
#[ignore = "requires live Postgres; run with --ignored"]
async fn ready_with_a_live_database_follows_the_pack() -> Fallible<()> {
    let db = Arc::new(Database::connect(&database_url(), 2).await?);

    let (status, body) = get(state(Arc::clone(&db), crs(shipped_pack())), "/ready").await?;
    assert_eq!(
        (status, body),
        (StatusCode::OK, json!({ "status": "ready" })),
        "complete pack"
    );

    let minimal = OwaspConfig {
        rule_pack: RulePack::Minimal,
        ..OwaspConfig::default()
    };
    let (status, _) = get(state(Arc::clone(&db), minimal), "/ready").await?;
    assert_eq!(status, StatusCode::OK, "an explicitly selected minimal pack is ready");

    let missing = Path::new(env!("CARGO_MANIFEST_DIR")).join("no-such-rule-pack");
    let tolerant = OwaspConfig {
        ready_when_degraded: true,
        ..crs(missing.clone())
    };
    let (status, _) = get(state(Arc::clone(&db), tolerant), "/ready").await?;
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "a missing pack is never ready, whatever ready_when_degraded says"
    );

    // A pack directory without its manifest is degraded: not ready by
    // default, ready when the operator accepts a degraded pack.
    let partial = std::env::temp_dir().join(format!("prx-waf-ready-partial-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&partial);
    std::fs::create_dir_all(&partial)?;
    std::fs::copy(shipped_pack().join("sqli.yaml"), partial.join("sqli.yaml"))?;
    let (strict, _) = get(state(Arc::clone(&db), crs(partial.clone())), "/ready").await?;
    let lenient_cfg = OwaspConfig {
        ready_when_degraded: true,
        ..crs(partial.clone())
    };
    let (lenient, _) = get(state(Arc::clone(&db), lenient_cfg), "/ready").await?;
    let _ = std::fs::remove_dir_all(&partial);
    assert_eq!(
        strict,
        StatusCode::SERVICE_UNAVAILABLE,
        "degraded is not ready by default"
    );
    assert_eq!(lenient, StatusCode::OK, "ready_when_degraded = true accepts it");

    // The admin detail names the path tried and the reason.
    let Ok(axum::Json(detail)) = readiness_detail(State(state(Arc::clone(&db), crs(missing.clone())))).await else {
        return Err("readiness_detail failed".into());
    };
    let pack = &detail["data"]["components"]["rule_pack"];
    assert_eq!(detail["data"]["status"], "not_ready");
    assert_eq!(detail["data"]["components"]["database"], "ok");
    assert_eq!(pack["status"], "missing");
    assert_eq!(pack["path"], missing.display().to_string());
    assert!(
        pack["problems"].to_string().contains(&missing.display().to_string()),
        "{pack}"
    );
    Ok(())
}
