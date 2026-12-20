//! A06: the API states what unfinished features really do, refuses writes
//! that would store something that never acts on traffic, and keeps data an
//! earlier release stored working.
//!
//! The refusals and the status list need no database. The tests marked
//! `#[ignore]` need a live Postgres:
//!
//! ```text
//! DATABASE_URL=postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf \
//!   cargo test -p waf-api --test unfinished_features -- --ignored
//! ```

#![allow(clippy::indexing_slicing)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64};

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use gateway::{HostRouter, ResponseCache, TunnelRegistry, hash_token};
use serde_json::{Value, json};
use waf_api::AppState;
use waf_api::feature_status::list_features;
use waf_api::handlers::{CustomRuleDryRun, create_custom_rule, dry_run_custom_rule_with_engine};
use waf_api::plugins::{delete_plugin, disable_plugin, enable_plugin, list_plugins, upload_plugin};
use waf_api::sites::SiteRuntime;
use waf_api::tunnels::{create_tunnel, delete_tunnel, list_tunnels};
use waf_common::features::{TUNNELS, WASM_PLUGINS};
use waf_engine::{PluginManager, WafEngine, WafEngineConfig};
use waf_storage::Database;
use waf_storage::models::{CreateCustomRule, CreateTunnel, CreateWasmPlugin};

type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

async fn answer(result: impl IntoResponse) -> Fallible<(StatusCode, Value)> {
    let response = result.into_response();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024).await?;
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)?
    };
    Ok((status, body))
}

#[tokio::test]
async fn the_status_list_names_every_unfinished_feature() -> Fallible<()> {
    let (status, body) = answer(list_features().await).await?;
    assert_eq!(status, StatusCode::OK);
    let rows = body["data"].as_array().ok_or("data is a list")?;
    let state_of = |key: &str| {
        rows.iter()
            .find(|row| row["key"] == key)
            .map(|row| (row["state"].clone(), row["applied_to_traffic"].clone()))
    };
    // B07: the challenge action is implemented and left the list.
    assert_eq!(state_of("challenge_action"), None);
    assert_eq!(state_of(WASM_PLUGINS), Some((json!("experimental"), json!(false))));
    assert_eq!(state_of(TUNNELS), Some((json!("experimental"), json!(false))));
    // B03: signed rule packs and approved sources replaced the refusals.
    assert_eq!(state_of("rule_sources"), None);
    for row in rows {
        assert!(row["summary"].as_str().is_some_and(|s| !s.is_empty()), "{row}");
        assert!(row["next_step"].as_str().is_some_and(|s| !s.is_empty()), "{row}");
    }
    Ok(())
}

#[tokio::test]
async fn plugin_upload_and_enable_are_refused_before_anything_is_stored() -> Fallible<()> {
    // Neither handler takes state: nothing can be written.
    let (status, body) = answer(upload_plugin().await).await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let error = body["error"].as_str().ok_or("error text")?;
    assert!(error.contains("nothing was stored"), "{error}");
    assert!(error.contains("never calls them"), "{error}");
    assert_eq!(body["feature"]["key"], WASM_PLUGINS);

    let (status, body) = answer(enable_plugin().await).await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["feature"]["applied_to_traffic"], false);
    Ok(())
}

#[tokio::test]
async fn tunnel_creation_is_refused_before_anything_is_stored() -> Fallible<()> {
    let (status, body) = answer(create_tunnel().await).await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let error = body["error"].as_str().ok_or("error text")?;
    assert!(error.contains("no proxied request is forwarded"), "{error}");
    assert_eq!(body["feature"]["key"], TUNNELS);
    Ok(())
}

#[tokio::test]
async fn a_challenge_rule_is_tested_with_a_note_on_who_gets_the_page() -> Fallible<()> {
    let request: CustomRuleDryRun = serde_json::from_value(json!({
        "rule": {
            "host_code": "*",
            "name": "challenge",
            "conditions": [{"field": "path", "operator": "starts_with", "value": "/login"}],
            "action": "challenge",
        },
        "request": {"path": "/login"},
    }))?;
    let engine = waf_engine::CustomRulesEngine::new();
    let (status, body) = answer(dry_run_custom_rule_with_engine(&engine, request)).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["matched"], true);
    let warning = body["data"]["warnings"][0].as_str().ok_or("one warning")?;
    assert!(warning.contains("proof-of-work page"), "{warning}");
    assert!(warning.contains("non-interactive policy"), "{warning}");

    let block: CustomRuleDryRun = serde_json::from_value(json!({
        "rule": {"host_code": "*", "name": "block", "conditions": [], "action": "block",
                 "script": "true"},
        "request": {},
    }))?;
    let (_, body) = answer(dry_run_custom_rule_with_engine(&engine, block)).await?;
    assert_eq!(body["data"]["warnings"], json!([]));
    Ok(())
}

// ── DB-gated: stored data keeps working ──────────────────────────────────────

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

fn unique(prefix: &str) -> String {
    let id = uuid::Uuid::new_v4().simple().to_string();
    format!("{prefix}-{}", id.get(..12).unwrap_or(&id))
}

#[tokio::test]
#[ignore = "requires live Postgres; run with --ignored"]
async fn a_stored_plugin_is_listed_as_not_applied_and_can_be_disabled_and_deleted() -> Fallible<()> {
    let state = state().await?;
    let name = unique("a06-plugin");
    let row = state
        .db
        .create_wasm_plugin(CreateWasmPlugin {
            name: name.clone(),
            version: None,
            description: None,
            author: None,
            wasm_binary: b"\0asm\x01\0\0\0".to_vec(),
            enabled: Some(true),
            config_json: None,
        })
        .await?;

    let (status, body) = answer(list_plugins(State(Arc::clone(&state))).await).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["applied_to_traffic"], false);
    assert_eq!(body["feature"]["key"], WASM_PLUGINS);
    let listed = body["plugins"]
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["name"] == name.as_str()))
        .ok_or("the stored plugin is listed")?;
    assert_eq!(listed["enabled"], true);
    assert_eq!(listed["applied_to_traffic"], false);

    let (status, body) = answer(disable_plugin(State(Arc::clone(&state)), Path(row.id)).await).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["enabled"], false);
    let (status, _) = answer(delete_plugin(State(Arc::clone(&state)), Path(row.id)).await).await?;
    assert_eq!(status, StatusCode::NO_CONTENT);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live Postgres; run with --ignored"]
async fn a_stored_tunnel_is_listed_as_not_forwarding_and_can_be_deleted() -> Fallible<()> {
    let state = state().await?;
    let name = unique("a06-tunnel");
    let token = unique("token");
    let row = state
        .db
        .create_tunnel(
            &CreateTunnel {
                name: name.clone(),
                token: token.clone(),
                target_host: "127.0.0.1".to_owned(),
                target_port: 8080,
                enabled: Some(true),
            },
            &hash_token(&token),
        )
        .await?;

    let (status, body) = answer(list_tunnels(State(Arc::clone(&state))).await).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["applied_to_traffic"], false);
    assert_eq!(body["feature"]["key"], TUNNELS);
    let listed = body["tunnels"]
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["name"] == name.as_str()))
        .ok_or("the stored tunnel is listed")?;
    assert_eq!(listed["forwards_traffic"], false);

    let (status, _) = answer(delete_tunnel(State(Arc::clone(&state)), Path(row.id)).await).await?;
    assert_eq!(status, StatusCode::NO_CONTENT);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live Postgres; run with --ignored"]
async fn a_challenge_rule_is_still_saved_and_answered_with_a_warning() -> Fallible<()> {
    let state = state().await?;
    let rule: CreateCustomRule = serde_json::from_value(json!({
        "host_code": unique("a06-host"),
        "name": "challenge",
        "conditions": [{"field": "path", "operator": "eq", "value": "/login"}],
        "action": "challenge",
    }))?;
    let (status, body) = answer(create_custom_rule(State(Arc::clone(&state)), Json(rule)).await).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["action"], "challenge");
    let warning = body["data"]["warnings"][0].as_str().ok_or("one warning")?;
    assert!(warning.contains("non-interactive policy"), "{warning}");
    let id: uuid::Uuid = serde_json::from_value(body["data"]["id"].clone())?;
    state.db.delete_custom_rule(id).await?;
    Ok(())
}
