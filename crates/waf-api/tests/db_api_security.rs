//! C02: the API contract routes against a real Postgres.
//!
//! An OpenAPI document is imported (what is not enforced is reported), the
//! policy goes from observe to enforce route by route (enforce only through
//! the approval-gated route), a second document version is imported and
//! activated, and a rollback with a reason restores the earlier version and
//! its document. Every change is applied to the engine at once, survives a
//! reload from the database, is encoded for the cluster, and leaves an
//! `audit_log` row. The inventory written from the engine is shown against
//! the document.
//!
//! ```text
//! DATABASE_URL=postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf \
//!   cargo test -p waf-api --test db_api_security -- --ignored
//! ```

#![allow(clippy::indexing_slicing)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64};

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::{Extension, Json};
use gateway::{HostRouter, ResponseCache, TunnelRegistry};
use serde_json::{Value, json};
use waf_api::AppState;
use waf_api::api_security::{
    ActivateRequest, ImportRequest, InventoryQuery, LimitQuery, ModesRequest, RollbackRequest, activate, enforce,
    get_site, import_spec, inventory, list_specs, list_versions, rollback, set_modes, validate_spec,
};
use waf_api::auth::Claims;
use waf_api::sites::SiteRuntime;
use waf_common::api_security::{RouteMode, SchemaMode};
use waf_engine::{PluginManager, PolicyKind, WafEngine, WafEngineConfig};
use waf_storage::Database;
use waf_storage::models::{AuditLogQuery, CreateHost};

type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

const V1: &str = r"openapi: 3.0.3
info: { title: shop, version: '1' }
paths:
  /v1/users:
    post:
      parameters:
        - { name: session, in: cookie, schema: { type: string } }
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [name]
              additionalProperties: false
              properties:
                name: { type: string }
  /v1/users/{id}:
    get:
      parameters:
        - { name: id, in: path, required: true, schema: { type: integer } }
";

const V2: &str = r#"{"openapi":"3.1.0","info":{"title":"shop","version":"2"},
  "paths":{"/v1/users":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object"}}}}}},
           "/v1/orders":{"get":{}}}}"#;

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
    let bytes = axum::body::to_bytes(response.into_body(), 4 * 1024 * 1024).await?;
    Ok((status, serde_json::from_slice(&bytes)?))
}

fn admin(name: &str) -> Claims {
    Claims {
        sub: uuid::Uuid::new_v4().to_string(),
        username: name.to_owned(),
        role: "admin".to_owned(),
        exp: i64::MAX,
        pwh: None,
    }
}

async fn site(state: &AppState) -> Fallible<String> {
    let host = state
        .db
        .create_host(CreateHost {
            host: format!("api-{}.test", uuid::Uuid::new_v4().simple()),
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
    state.sites.apply_db_site(&state.db, &host.code).await?;
    Ok(host.code)
}

fn import(document: &str, activate: bool) -> ImportRequest {
    ImportRequest {
        document: document.to_owned(),
        format: None,
        base_path: None,
        note: "from the repository".to_owned(),
        activate,
        reason: String::new(),
        expected_version: None,
        strict: false,
    }
}

fn modes(routes: Vec<RouteMode>, unknown_endpoint: Option<SchemaMode>, reason: &str) -> ModesRequest {
    ModesRequest {
        default_mode: None,
        unknown_endpoint,
        unknown_fields: None,
        inventory: None,
        routes,
        reason: reason.to_owned(),
        expected_version: None,
        strict: false,
    }
}

fn route(method: &str, path: &str, mode: SchemaMode) -> RouteMode {
    RouteMode {
        method: method.to_owned(),
        path: path.to_owned(),
        mode,
    }
}

/// The policy version the engine runs for `code`, and its spec id.
fn in_engine(state: &AppState, code: &str) -> Option<(i64, Option<i64>)> {
    state
        .engine
        .api_runtime()
        .site(code)
        .map(|s| (s.version, s.policy.spec_id))
}

#[tokio::test]
#[ignore = "needs Postgres: DATABASE_URL"]
async fn a_contract_is_imported_enforced_versioned_and_rolled_back() -> Fallible<()> {
    let state = state().await?;
    let code = site(&state).await?;
    let user = format!("api-{}", uuid::Uuid::new_v4().simple());
    let claims = admin(&user);

    // A document that is not OpenAPI 3 is refused, and nothing is stored.
    let (status, body) = answer(
        validate_spec(
            State(Arc::clone(&state)),
            Path(code.clone()),
            Json(import(r#"{"swagger":"2.0","paths":{}}"#, false)),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");

    // Import v1: the cookie parameter is reported as not enforced.
    let (status, body) = answer(
        import_spec(
            State(Arc::clone(&state)),
            Extension(claims.clone()),
            Path(code.clone()),
            Json(import(V1, true)),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let spec1 = body["data"]["spec"]["id"].as_i64().ok_or("spec id")?;
    assert_eq!(body["data"]["spec"]["version"], 1);
    assert_eq!(body["data"]["spec"]["source_format"], "yaml");
    assert_eq!(body["data"]["report"]["operations"].as_array().map(Vec::len), Some(2));
    let unsupported = body["data"]["report"]["unsupported"].to_string();
    assert!(
        !unsupported.contains("cookie"),
        "cookie parameters are enforced: {unsupported}"
    );
    assert!(unsupported.contains("responses"), "{unsupported}");
    let first = body["data"]["policy_version"]["id"].as_i64().ok_or("version id")?;
    assert_eq!(in_engine(&state, &code), Some((first, Some(spec1))), "applied at once");

    // The modes route refuses enforce; observe on a route that is not
    // documented is refused too.
    let (status, body) = answer(
        set_modes(
            State(Arc::clone(&state)),
            Extension(claims.clone()),
            Path(code.clone()),
            Json(modes(vec![route("POST", "/v1/users", SchemaMode::Enforce)], None, "")),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    let (status, _) = answer(
        set_modes(
            State(Arc::clone(&state)),
            Extension(claims.clone()),
            Path(code.clone()),
            Json(modes(vec![route("GET", "/v1/nowhere", SchemaMode::Off)], None, "")),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, body) = answer(
        set_modes(
            State(Arc::clone(&state)),
            Extension(claims.clone()),
            Path(code.clone()),
            Json(modes(
                vec![route("GET", "/v1/users/{id}", SchemaMode::Off)],
                Some(SchemaMode::Observe),
                "noisy client ids",
            )),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Enforce one route through the approval-gated route.
    let (status, body) = answer(
        enforce(
            State(Arc::clone(&state)),
            Extension(claims.clone()),
            Path(code.clone()),
            Json(modes(
                vec![route("POST", "/v1/users", SchemaMode::Enforce)],
                None,
                "clean in observe for 7 days",
            )),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let enforced = body["data"]["id"].as_i64().ok_or("version id")?;
    let live = state.engine.api_runtime().site(&code).ok_or("site")?;
    assert_eq!(live.policy.mode_of("POST", "/v1/users"), SchemaMode::Enforce);
    assert_eq!(live.policy.mode_of("GET", "/v1/users/{id}"), SchemaMode::Off);

    // The view lists every documented route with its mode.
    let (status, body) = answer(get_site(State(Arc::clone(&state)), Path(code.clone())).await).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["applied_version"], enforced);
    let ops = body["data"]["operations"].as_array().ok_or("operations")?;
    assert!(
        ops.iter()
            .any(|o| o["operation"]["path"] == "/v1/users" && o["mode"] == "enforce"),
        "{body}"
    );

    // Import v2 without activating it, then activate it with a reason.
    let (status, body) = answer(
        import_spec(
            State(Arc::clone(&state)),
            Extension(claims.clone()),
            Path(code.clone()),
            Json(import(V2, false)),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["data"]["policy_version"].is_null());
    let spec2 = body["data"]["spec"]["id"].as_i64().ok_or("spec id")?;
    assert_eq!(body["data"]["spec"]["version"], 2);
    assert_eq!(in_engine(&state, &code), Some((enforced, Some(spec1))), "not activated");
    let (status, _) = answer(
        activate(
            State(Arc::clone(&state)),
            Extension(claims.clone()),
            Path(code.clone()),
            Json(ActivateRequest {
                spec_id: spec2,
                reason: "  ".to_owned(),
                expected_version: None,
                strict: false,
            }),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "a reason is required");
    let (status, body) = answer(
        activate(
            State(Arc::clone(&state)),
            Extension(claims.clone()),
            Path(code.clone()),
            Json(ActivateRequest {
                spec_id: spec2,
                reason: "release 2".to_owned(),
                expected_version: None,
                strict: false,
            }),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let activated = body["data"]["id"].as_i64().ok_or("version id")?;
    assert_eq!(in_engine(&state, &code).map(|v| v.1), Some(Some(spec2)));

    // Roll back to the enforced version: the document comes back with it.
    let (status, _) = answer(
        rollback(
            State(Arc::clone(&state)),
            Extension(claims.clone()),
            Path(code.clone()),
            Json(RollbackRequest {
                to_version: Some(enforced),
                reason: String::new(),
            }),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "a rollback needs a reason");
    let (status, body) = answer(
        rollback(
            State(Arc::clone(&state)),
            Extension(claims.clone()),
            Path(code.clone()),
            Json(RollbackRequest {
                to_version: Some(enforced),
                reason: "release 2 broke the mobile client".to_owned(),
            }),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["rolled_back_to"], enforced);
    assert_eq!(body["data"]["parent_id"], activated);
    let restored = body["data"]["id"].as_i64().ok_or("version id")?;
    assert_eq!(in_engine(&state, &code), Some((restored, Some(spec1))));

    // A change made from a version that is no longer the newest conflicts.
    let from_old_version = state
        .db
        .insert_api_policy_version(&waf_storage::NewApiPolicyVersion {
            host_code: &code,
            parent_id: enforced,
            spec_id: Some(spec1),
            policy: &json!({ "spec_id": spec1 }),
            action: "modes",
            reason: "",
            created_by: &user,
            rolled_back_to: None,
        })
        .await;
    assert!(
        matches!(from_old_version, Err(waf_storage::StorageError::Conflict(_))),
        "{from_old_version:?}"
    );

    // History, documents, a fresh engine and the cluster all see the same.
    let (_, body) = answer(
        list_versions(
            State(Arc::clone(&state)),
            Path(code.clone()),
            Query(LimitQuery { limit: None }),
        )
        .await,
    )
    .await?;
    let actions: Vec<&str> = body["data"]
        .as_array()
        .ok_or("versions")?
        .iter()
        .filter_map(|v| v["action"].as_str())
        .collect();
    assert_eq!(actions, ["rollback", "activate", "enforce", "modes", "import"]);
    let (_, body) = answer(
        list_specs(
            State(Arc::clone(&state)),
            Path(code.clone()),
            Query(LimitQuery { limit: None }),
        )
        .await,
    )
    .await?;
    assert_eq!(body["data"].as_array().map(Vec::len), Some(2));

    let fresh = WafEngine::new(Arc::clone(&state.db), WafEngineConfig::default());
    fresh.reload_api_policies().await?;
    let reloaded = fresh.api_runtime().site(&code).ok_or("reloaded site")?;
    assert_eq!((reloaded.version, reloaded.policy.spec_id), (restored, Some(spec1)));
    assert_eq!(reloaded.policy.mode_of("POST", "/v1/users"), SchemaMode::Enforce);

    let rules = waf_api::cluster_policy::encode_kind(&state.db, PolicyKind::ApiPolicy).await?;
    assert!(
        rules.iter().any(|r| r.id.contains(&code)),
        "the site's policy is published to the cluster"
    );

    let (rows, _) = state
        .db
        .list_audit_log(&AuditLogQuery {
            admin_username: Some(user.clone()),
            action: None,
            page: Some(1),
            page_size: Some(200),
            host_codes: None,
        })
        .await?;
    for action in [
        "api_security.import",
        "api_security.modes",
        "api_security.enforce",
        "api_security.activate",
        "api_security.rollback",
    ] {
        assert!(
            rows.iter()
                .any(|r| r.action == action && r.host_code.as_deref() == Some(code.as_str())),
            "audit row {action}"
        );
    }
    Ok(())
}

#[tokio::test]
#[ignore = "needs Postgres: DATABASE_URL"]
async fn the_inventory_is_written_from_traffic_and_shown_against_the_document() -> Fallible<()> {
    let state = state().await?;
    let code = site(&state).await?;
    let (status, body) = answer(
        import_spec(
            State(Arc::clone(&state)),
            Extension(admin("inventory")),
            Path(code.clone()),
            Json(import(V1, true)),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");

    let now = chrono::Utc::now().timestamp();
    let inventory_counts = state.engine.api_runtime().inventory();
    for _ in 0..3 {
        inventory_counts.record(&code, "GET", "/v1/users/{id}", true, false, now);
    }
    inventory_counts.record(&code, "GET", "/v1/legacy/{int}", false, true, now);
    assert_eq!(state.engine.flush_api_inventory().await?, 2);
    // A second flush adds to the stored counters.
    inventory_counts.record(&code, "GET", "/v1/users/{id}", true, false, now + 5);
    assert_eq!(state.engine.flush_api_inventory().await?, 1);

    let (status, body) = answer(
        inventory(
            State(Arc::clone(&state)),
            Path(code.clone()),
            Query(InventoryQuery {
                hours: None,
                limit: None,
            }),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let routes = body["data"]["routes"].as_array().ok_or("routes")?;
    let users = routes
        .iter()
        .find(|r| r["route"] == "/v1/users/{id}")
        .ok_or("documented route")?;
    assert_eq!(
        (users["hits"].as_i64(), users["documented"].as_bool()),
        (Some(4), Some(true))
    );
    let legacy = routes
        .iter()
        .find(|r| r["route"] == "/v1/legacy/{int}")
        .ok_or("undocumented route")?;
    assert_eq!(
        (legacy["violations"].as_i64(), legacy["documented"].as_bool()),
        (Some(1), Some(false))
    );
    assert_eq!(body["data"]["undocumented"], 1);
    assert_eq!(
        body["data"]["documented_unseen"],
        json!([{ "method": "POST", "route": "/v1/users" }])
    );

    // Pruning keeps what was seen within the window.
    state.db.prune_api_inventory(30).await?;
    let kept = state
        .db
        .list_api_inventory(&code, chrono::Utc::now() - chrono::TimeDelta::hours(1), 100)
        .await?;
    assert_eq!(kept.len(), 2);
    Ok(())
}
