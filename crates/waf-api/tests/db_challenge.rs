//! B07: `PUT/GET /api/challenge/{host_code}` against a real Postgres.
//!
//! A write is validated, stored (no document for the defaults), and the
//! live site gets the settings at once; unknown fields and out-of-bounds
//! values are refused.
//!
//! ```text
//! DATABASE_URL=postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf \
//!   cargo test -p waf-api --test db_challenge -- --ignored
//! ```

#![allow(clippy::indexing_slicing)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64};

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use gateway::{HostRouter, ResponseCache, TunnelRegistry};
use serde_json::{Value, json};
use waf_api::AppState;
use waf_api::challenge::{get_challenge, put_challenge};
use waf_api::sites::SiteRuntime;
use waf_common::challenge::{IpBinding, NonInteractivePolicy};
use waf_engine::{PluginManager, WafEngine, WafEngineConfig};
use waf_storage::Database;
use waf_storage::models::CreateHost;

type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| "postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf".to_owned())
}

async fn state() -> Fallible<Arc<AppState>> {
    let db = Arc::new(Database::connect(&database_url(), 4).await?);
    db.migrate().await?;
    let engine = Arc::new(WafEngine::new(Arc::clone(&db), WafEngineConfig::default()));
    let sites = Arc::new(SiteRuntime::new(Arc::new(HostRouter::new())));
    Ok(Arc::new(AppState {
        db,
        engine,
        router: Arc::clone(sites.router()),
        sites,
        request_counter: Arc::new(AtomicU64::new(0)),
        blocked_counter: Arc::new(AtomicU64::new(0)),
        ws_connections: Arc::new(AtomicU32::new(0)),
        jwt_secret: String::new(),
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
    }))
}

async fn answer(result: impl IntoResponse) -> Fallible<(StatusCode, Value)> {
    let response = result.into_response();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024).await?;
    Ok((status, serde_json::from_slice(&bytes)?))
}

async fn put(state: &Arc<AppState>, code: &str, body: Value) -> Fallible<(StatusCode, Value)> {
    answer(put_challenge(State(Arc::clone(state)), Path(code.to_owned()), Json(body)).await).await
}

#[tokio::test]
#[ignore = "needs Postgres: DATABASE_URL"]
async fn challenge_settings_are_validated_stored_and_applied() -> Fallible<()> {
    let state = state().await?;
    let name = format!("ch-{}.test", uuid::Uuid::new_v4().simple());
    let host = state
        .db
        .create_host(CreateHost {
            host: name.clone(),
            port: 80,
            ssl: false,
            guard_status: true,
            remote_host: "127.0.0.1".to_owned(),
            remote_port: 9,
            remote_ip: None,
            cert_file: None,
            key_file: None,
            remarks: None,
            start_status: true,
            log_only_mode: false,
            defense_config: None,
            load_balance_strategy: None,
            tenant_id: None,
        })
        .await?;
    let code = host.code.clone();
    state.sites.apply_db_site(&state.db, &code).await?;

    // Defaults before anything is written.
    let (status, body) = answer(get_challenge(State(Arc::clone(&state)), Path(code.clone())).await).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["challenge"]["difficulty"], 16);
    assert_eq!(
        body["data"]["secret_configured"], false,
        "the test engine has a random key"
    );

    let (status, body) = put(
        &state,
        &code,
        json!({"difficulty": 12, "ip_binding": "ip", "non_interactive": "too_many_requests",
               "api_path_prefixes": ["/api/"]}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["runtime"]["applied"], true, "{body}");
    let live = state
        .sites
        .router()
        .resolve(&format!("{name}:80"))
        .ok_or("not routed")?;
    assert_eq!(live.challenge.difficulty, 12);
    assert_eq!(live.challenge.ip_binding, IpBinding::Ip);
    assert_eq!(live.challenge.non_interactive, NonInteractivePolicy::TooManyRequests);
    assert_eq!(live.challenge.api_path_prefixes, vec!["/api/".to_owned()]);
    let (_, body) = answer(get_challenge(State(Arc::clone(&state)), Path(code.clone())).await).await?;
    assert_eq!(body["data"]["challenge"]["non_interactive"], "too_many_requests");

    // Refusals: out of bounds, a misspelt field, an unknown site.
    let (status, body) = put(&state, &code, json!({"difficulty": 30})).await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    let (status, body) = put(&state, &code, json!({"api_path_prefixes": ["api"]})).await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    let (status, body) = put(&state, &code, json!({"dificulty": 12})).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, _) = put(&state, "no-such-site", json!({})).await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let live = state
        .sites
        .router()
        .resolve(&format!("{name}:80"))
        .ok_or("not routed")?;
    assert_eq!(live.challenge.difficulty, 12, "a refused write changes nothing");

    // The defaults are stored as no document.
    let (status, _) = put(&state, &code, json!({})).await?;
    assert_eq!(status, StatusCode::OK);
    let stored = state.db.get_host_by_code(&code).await?.ok_or("host vanished")?;
    assert!(stored.challenge_json.is_none());
    let live = state
        .sites
        .router()
        .resolve(&format!("{name}:80"))
        .ok_or("not routed")?;
    assert_eq!(live.challenge.difficulty, 16);

    state.db.delete_host(host.id).await?;
    Ok(())
}
