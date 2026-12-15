//! B08: `POST /api/cluster/policy/{kind}/rollback` on the cluster Main
//! restores the previous generation of custom rules and of rule overrides in
//! the Main's database, publishes the restored rows as a new generation, and
//! refuses kinds it cannot restore and a kind with no earlier generation.
//!
//! The handlers run against a real Postgres. The test makes the
//! `custom_rules` and `rule_overrides` tables exactly what it writes, so run
//! it against a throwaway database:
//!
//! ```text
//! DATABASE_URL=postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf \
//!   cargo test -p waf-api --test db_cluster_policy_rollback -- --ignored
//! ```

#![allow(clippy::indexing_slicing)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64};

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use gateway::{HostRouter, ResponseCache, TunnelRegistry};
use serde_json::Value;
use waf_api::AppState;
use waf_api::cluster_policy::{DbPolicySource, policy_status, publish_kind, rollback_policy};
use waf_api::sites::SiteRuntime;
use waf_cluster::{ClusterConfig, NodeState, StorageMode};
use waf_engine::cluster_policy::rules_of_kind;
use waf_engine::{PluginManager, PolicyKind, WafEngine, WafEngineConfig};
use waf_storage::Database;
use waf_storage::models::{CreateCustomRule, CreateRuleOverride};

type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| "postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf".to_owned())
}

async fn state() -> Fallible<Arc<AppState>> {
    let db = Arc::new(Database::connect(&database_url(), 4).await?);
    db.migrate().await?;
    db.restore_custom_rules(&[]).await?;
    db.replace_rule_overrides(&[]).await?;

    // A configured Main that never dials anyone: publishing only touches its
    // registry and ledger.
    let mut cfg = ClusterConfig {
        enabled: true,
        node_id: "main-1".to_owned(),
        role: "main".to_owned(),
        listen_addr: "127.0.0.1:0".to_owned(),
        ..ClusterConfig::default()
    };
    cfg.crypto.auto_generate = false;
    let node = Arc::new(NodeState::new(cfg, StorageMode::Full)?);
    node.attach_policy_source(Arc::new(DbPolicySource::new(Arc::clone(&db))));
    node.begin_policy_tenure().await;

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
        cluster_state: Some(node),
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

async fn rollback(state: &Arc<AppState>, kind: &str) -> Fallible<(StatusCode, Value)> {
    answer(rollback_policy(State(Arc::clone(state)), Path(kind.to_owned())).await).await
}

fn custom_rule(name: &str) -> CreateCustomRule {
    CreateCustomRule {
        host_code: "*".to_owned(),
        name: name.to_owned(),
        description: None,
        priority: None,
        enabled: Some(true),
        condition_op: None,
        conditions: serde_json::json!([{"field": "path", "operator": "contains", "value": format!("/{name}")}]),
        action: Some("block".to_owned()),
        action_status: None,
        action_msg: None,
        script: None,
    }
}

fn names_in_registry(state: &AppState) -> Vec<String> {
    let Some(node) = state.cluster_state.as_ref() else {
        return Vec::new();
    };
    let rules = rules_of_kind(&node.rule_registry.read(), PolicyKind::CustomRules.as_str());
    let mut names: Vec<String> = rules.into_iter().map(|r| r.name).collect();
    names.sort();
    names
}

#[tokio::test]
#[ignore = "needs Postgres: DATABASE_URL (rewrites custom_rules and rule_overrides)"]
async fn rollback_restores_the_previous_generation() -> Fallible<()> {
    let state = state().await?;
    let node = state.cluster_state.as_ref().map(Arc::clone).ok_or("no cluster state")?;

    // ── Custom rules: two changes, then one step back. ────────────────────
    state.db.create_custom_rule(custom_rule("first")).await?;
    publish_kind(&state, PolicyKind::CustomRules).await;
    let after_first = node.policy_generation(PolicyKind::CustomRules);
    state.db.create_custom_rule(custom_rule("second")).await?;
    publish_kind(&state, PolicyKind::CustomRules).await;
    let after_second = node.policy_generation(PolicyKind::CustomRules);
    assert!(after_second > after_first, "each published change is a new generation");
    assert_eq!(names_in_registry(&state), ["first", "second"]);

    let (status, body) = rollback(&state, "custom_rules").await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["restored_generation"], after_first, "{body}");
    let generation = body["data"]["generation"].as_u64().ok_or("no generation")?;
    assert!(
        generation > after_second,
        "a rollback is distributed as a new generation: {body}"
    );
    let rows = state.db.list_custom_rules(None).await?;
    assert_eq!(rows.len(), 1, "the database holds the earlier generation");
    assert_eq!(rows[0].name, "first");
    assert_eq!(names_in_registry(&state), ["first"], "the registry holds it too");

    // ── Rule overrides: disable, then soften to log; roll back twice. ─────
    let disable = CreateRuleOverride {
        rule_id: "CRS-942100".to_owned(),
        host_code: None,
        enabled: Some(false),
        action_override: None,
        note: Some("false positive".to_owned()),
    };
    state.db.upsert_rule_override(&disable).await?;
    publish_kind(&state, PolicyKind::RuleOverrides).await;
    let soften = CreateRuleOverride {
        enabled: None,
        action_override: Some("log".to_owned()),
        ..disable.clone()
    };
    state.db.upsert_rule_override(&soften).await?;
    publish_kind(&state, PolicyKind::RuleOverrides).await;

    let (status, body) = rollback(&state, "rule_overrides").await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows = state.db.list_rule_overrides().await?;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].enabled, Some(false), "the disable is back");
    assert_eq!(rows[0].action_override, None);

    let (status, body) = rollback(&state, "rule_overrides").await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(state.db.list_rule_overrides().await?.is_empty(), "back to no overrides");
    // The serial moved past the restored ids: a new override still inserts.
    state.db.upsert_rule_override(&disable).await?;

    let (status, body) = rollback(&state, "rule_overrides").await?;
    assert_eq!(status, StatusCode::CONFLICT, "no earlier generation is kept: {body}");

    // ── Refusals. ─────────────────────────────────────────────────────────
    let (status, body) = rollback(&state, "ip_lists").await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    let (status, body) = rollback(&state, "no_such_kind").await?;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    // The status view reports this Main's generations.
    let response = policy_status(State(Arc::clone(&state))).await?;
    assert!(response.0.is_main);
    let kinds = serde_json::to_value(&response.0)?;
    let custom = kinds["kinds"]
        .as_array()
        .and_then(|k| k.iter().find(|k| k["kind"] == "custom_rules"))
        .ok_or("custom_rules missing from the status")?;
    assert_eq!(custom["generation"], generation);

    state.db.restore_custom_rules(&[]).await?;
    state.db.replace_rule_overrides(&[]).await?;
    Ok(())
}
