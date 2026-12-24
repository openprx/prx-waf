//! B06: `PUT/GET /api/rate-limits/{host_code}` against a real Postgres.
//!
//! A write is validated, stores API keys as digests and never answers a
//! secret, a masked secret sent back keeps the stored one, the live site gets
//! the policies at once, and the host listing does not carry them. A site
//! defined in the config file is shown read-only and a write to it is
//! refused with `409`.
//!
//! ```text
//! DATABASE_URL=postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf \
//!   cargo test -p waf-api --test db_rate_limits -- --ignored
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
use waf_api::handlers::list_hosts;
use waf_api::rate_limits::{get_rate_limits, list_rate_limit_sites, put_rate_limits};
use waf_api::sites::SiteRuntime;
use waf_common::HostConfig;
use waf_common::rate_limit::{RateLimitConfig, SECRET_MASK, api_key_digest};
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
    answer(put_rate_limits(State(Arc::clone(state)), Path(code.to_owned()), Json(body)).await).await
}

/// What the authorizer hands a handler for a global administrator.
fn admin_access() -> waf_api::authz::Access {
    waf_api::authz::Access {
        grants: Arc::new(waf_api::authz::Grants {
            user_id: uuid::Uuid::new_v4(),
            username: "admin".to_owned(),
            global: Some(waf_api::authz::Role::Admin),
            sites: std::collections::BTreeMap::new(),
        }),
        permission: waf_api::authz::Permission::SiteRead,
    }
}

#[tokio::test]
#[ignore = "needs Postgres: DATABASE_URL"]
async fn rate_limits_are_stored_masked_and_applied() -> Fallible<()> {
    let state = state().await?;
    let name = format!("rl-{}.test", uuid::Uuid::new_v4().simple());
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

    let config = json!({
        "policies": [
            {"name": "login", "path": "/login", "methods": ["post"], "requests": 5, "window_secs": 60},
            {"name": "api", "path": "/api/*", "key": "identity", "requests": 100, "action": "log"}
        ],
        "identity": {
            "api_key_header": "x-api-key",
            "api_keys": [{"id": "partner", "key": "plain-key-1"}],
            "api_key_hmac_secret": "hmac-secret-0123456789"
        }
    });
    let (status, body) = put(&state, &code, config.clone()).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let text = body.to_string();
    assert!(!text.contains("plain-key-1") && !text.contains("hmac-secret"), "{text}");
    assert_eq!(
        body["data"]["rate_limit"]["identity"]["api_key_hmac_secret"],
        SECRET_MASK
    );
    assert_eq!(
        body["data"]["rate_limit"]["identity"]["api_keys"][0]["sha256"],
        api_key_digest("plain-key-1")
    );

    // Stored as a digest; the live site has the policies.
    let stored = state.db.get_host_by_code(&code).await?.ok_or("host vanished")?;
    let stored_text = stored
        .rate_limit_json
        .as_ref()
        .map(Value::to_string)
        .unwrap_or_default();
    assert!(!stored_text.contains("plain-key-1"), "a plaintext key is never stored");
    assert!(
        stored_text.contains("hmac-secret-0123456789"),
        "the secret itself is stored"
    );
    let live = state
        .sites
        .router()
        .resolve(&format!("{name}:80"))
        .ok_or("not routed")?;
    assert_eq!(live.rate_limit.policies.len(), 2);

    // GET masks; sending the masked document back keeps the secret.
    let (status, body) = answer(get_rate_limits(State(Arc::clone(&state)), Path(code.clone())).await).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!body.to_string().contains("hmac-secret"));
    let (status, _) = put(&state, &code, body["data"]["rate_limit"].clone()).await?;
    assert_eq!(status, StatusCode::OK);
    let again = state.db.get_host_by_code(&code).await?.ok_or("host vanished")?;
    assert!(
        again
            .rate_limit_json
            .as_ref()
            .map(Value::to_string)
            .unwrap_or_default()
            .contains("hmac-secret-0123456789")
    );

    // The host listing does not carry the column.
    let (_, hosts) = answer(list_hosts(State(Arc::clone(&state)), axum::Extension(admin_access())).await).await?;
    assert!(!hosts.to_string().contains("hmac-secret") && !hosts.to_string().contains("rate_limit_json"));

    // Refusals: an invalid template, an identity policy without a source, a
    // misspelt field.
    let (status, body) = put(
        &state,
        &code,
        json!({"policies": [{"name": "x", "path": "x", "requests": 1}]}),
    )
    .await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    let (status, body) = put(
        &state,
        &code,
        json!({"policies": [{"name": "x", "path": "/x", "requests": 1, "key": "identity"}]}),
    )
    .await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    let (status, body) = put(
        &state,
        &code,
        json!({"policies": [{"name": "x", "path": "/x", "request": 1}]}),
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, _) = put(&state, "no-such-site", json!({})).await?;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // An empty document clears the policies.
    let (status, _) = put(&state, &code, json!({})).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(
        state
            .db
            .get_host_by_code(&code)
            .await?
            .ok_or("host vanished")?
            .rate_limit_json
            .is_none()
    );
    let live = state
        .sites
        .router()
        .resolve(&format!("{name}:80"))
        .ok_or("not routed")?;
    assert_eq!(live.rate_limit.policies.len(), 0);

    state.db.delete_host(host.id).await?;
    Ok(())
}

fn new_host(name: &str) -> CreateHost {
    CreateHost {
        host: name.to_owned(),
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
    }
}

/// Red before the follow-up: `GET /api/rate-limits/{code}` of a site defined
/// in the config file answered `404`, so the CC Protection page could not
/// show its policies. They are now answered from the running site, marked
/// `"source": "config_file"` and read-only, with secrets masked; a write is
/// refused with `409` and changes nothing; the site list carries both
/// sources.
#[tokio::test]
#[ignore = "needs Postgres: DATABASE_URL"]
async fn config_file_sites_are_shown_read_only_and_writes_are_refused() -> Fallible<()> {
    let state = state().await?;
    let unique = uuid::Uuid::new_v4().simple().to_string();
    let db_name = format!("rl-db-{unique}.test");
    let db_host = state.db.create_host(new_host(&db_name)).await?;

    let rate_limit: RateLimitConfig = serde_json::from_value(json!({
        "policies": [{"name": "login", "path": "/login", "methods": ["POST"], "requests": 5}],
        "identity": {"api_key_hmac_secret": "cfg-hmac-secret-0123456789"}
    }))?;
    let cfg_code = format!("cfg-{}", unique.get(..8).unwrap_or(&unique));
    let cfg_name = format!("rl-cfg-{unique}.test");
    let config_site = HostConfig {
        code: cfg_code.clone(),
        host: cfg_name.clone(),
        port: 80,
        remote_host: "127.0.0.1".to_owned(),
        remote_port: 9,
        rate_limit,
        ..HostConfig::default()
    };
    state.sites.load(&state.db, vec![config_site]).await?;

    let (status, body) = answer(get_rate_limits(State(Arc::clone(&state)), Path(cfg_code.clone())).await).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["source"], "config_file", "{body}");
    assert_eq!(body["data"]["read_only"], true, "{body}");
    assert_eq!(body["data"]["rate_limit"]["policies"][0]["name"], "login", "{body}");
    assert_eq!(
        body["data"]["rate_limit"]["identity"]["api_key_hmac_secret"],
        SECRET_MASK
    );
    assert!(!body.to_string().contains("cfg-hmac-secret"), "{body}");

    let (status, body) = put(&state, &cfg_code, json!({})).await?;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|e| e.contains("defined in the config file")),
        "{body}"
    );
    let live = state
        .sites
        .router()
        .resolve(&format!("{cfg_name}:80"))
        .ok_or("not routed")?;
    assert_eq!(live.rate_limit.policies.len(), 1, "the refused write changed nothing");

    let (status, body) = answer(get_rate_limits(State(Arc::clone(&state)), Path(db_host.code.clone())).await).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["source"], "database");
    assert_eq!(body["data"]["read_only"], false);

    let (status, list) =
        answer(list_rate_limit_sites(State(Arc::clone(&state)), axum::Extension(admin_access())).await).await?;
    assert_eq!(status, StatusCode::OK, "{list}");
    let find = |code: &str| {
        list["data"]
            .as_array()
            .and_then(|rows| rows.iter().find(|r| r["host_code"] == code))
            .cloned()
            .unwrap_or(Value::Null)
    };
    let cfg_row = find(&cfg_code);
    assert_eq!(
        (cfg_row["source"].clone(), cfg_row["read_only"].clone()),
        (json!("config_file"), json!(true))
    );
    assert_eq!(cfg_row["host"], cfg_name.as_str());
    let db_row = find(&db_host.code);
    assert_eq!(
        (db_row["source"].clone(), db_row["read_only"].clone()),
        (json!("database"), json!(false))
    );

    let (status, _) = answer(get_rate_limits(State(Arc::clone(&state)), Path("cfg-unknown".to_owned())).await).await?;
    assert_eq!(status, StatusCode::NOT_FOUND);

    state.db.delete_host(db_host.id).await?;
    Ok(())
}
