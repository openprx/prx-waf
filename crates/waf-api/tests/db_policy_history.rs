//! B03: the rollback history of custom rules and rule overrides is kept in
//! the `policy_history` table, so a rollback still reaches back after the
//! Main restarts (or a failover hands the role to a node sharing the
//! database).
//!
//! The test runs a Main, publishes two generations of custom rules, drops
//! the node, starts a new one on the same database and rolls back there. It
//! makes `custom_rules`, `rule_overrides` and `policy_history` exactly what it
//! writes, so run it against a throwaway database:
//!
//! ```text
//! DATABASE_URL=postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf \
//!   cargo test -p waf-api --test db_policy_history -- --ignored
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
use waf_api::cluster_policy::{DbPolicyHistory, DbPolicySource, publish_kind, rollback_policy};
use waf_api::sites::SiteRuntime;
use waf_cluster::{ClusterConfig, NodeState, StorageMode};
use waf_engine::{PluginManager, PolicyKind, WafEngine, WafEngineConfig};
use waf_storage::Database;
use waf_storage::models::CreateCustomRule;

type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| "postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf".to_owned())
}

/// A configured Main on `db` that never dials anyone, its history kept in
/// the database, its tenure begun (which reads the kept history).
async fn main_on(db: &Arc<Database>) -> Fallible<Arc<AppState>> {
    let mut cfg = ClusterConfig {
        enabled: true,
        node_id: "main-1".to_owned(),
        role: "main".to_owned(),
        listen_addr: "127.0.0.1:0".to_owned(),
        ..ClusterConfig::default()
    };
    cfg.crypto.auto_generate = false;
    let node = Arc::new(NodeState::new(cfg, StorageMode::Full)?);
    node.attach_policy_source(Arc::new(DbPolicySource::new(Arc::clone(db))));
    node.attach_policy_history(Arc::new(DbPolicyHistory::new(Arc::clone(db))));
    node.begin_policy_tenure().await;

    let engine = Arc::new(WafEngine::new(Arc::clone(db), WafEngineConfig::default()));
    let sites = Arc::new(SiteRuntime::new(Arc::new(HostRouter::new())));
    Ok(Arc::new(AppState {
        db: Arc::clone(db),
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

async fn rollback(state: &Arc<AppState>, kind: &str) -> Fallible<(StatusCode, Value)> {
    let response = rollback_policy(State(Arc::clone(state)), Path(kind.to_owned()))
        .await
        .into_response();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024).await?;
    Ok((status, serde_json::from_slice(&bytes)?))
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

#[tokio::test]
#[ignore = "needs Postgres: DATABASE_URL (rewrites custom_rules, rule_overrides and policy_history)"]
async fn the_rollback_history_survives_a_restart_of_the_main() -> Fallible<()> {
    let db = Arc::new(Database::connect(&database_url(), 4).await?);
    db.migrate().await?;
    db.restore_custom_rules(&[]).await?;
    db.replace_rule_overrides(&[]).await?;
    for kind in [PolicyKind::CustomRules, PolicyKind::RuleOverrides] {
        while db.pop_policy_history(kind.as_str()).await? {}
    }

    // First process: two published changes keep two earlier generations.
    let first = main_on(&db).await?;
    first.db.create_custom_rule(custom_rule("one")).await?;
    publish_kind(&first, PolicyKind::CustomRules).await;
    first.db.create_custom_rule(custom_rule("two")).await?;
    publish_kind(&first, PolicyKind::CustomRules).await;
    let issued = first
        .cluster_state
        .as_ref()
        .ok_or("no cluster state")?
        .policy_generation(PolicyKind::CustomRules);
    let kept = db.list_policy_history("custom_rules").await?;
    assert_eq!(kept.len(), 2, "both earlier generations are in the database");
    assert_eq!(kept[0].rules, serde_json::json!([]), "oldest first: no rule");
    drop(first);

    // Second process on the same database: the history is still there.
    // It continues past every generation the first one issued, before any
    // worker has reported what it holds.
    let second = main_on(&db).await?;
    let (status, body) = rollback(&second, "custom_rules").await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let generation = body["data"]["generation"].as_u64().ok_or("no generation")?;
    assert!(
        generation > issued,
        "the rollback after the restart ({generation}) is newer than the first process's {issued}"
    );
    let rows = second.db.list_custom_rules(None).await?;
    assert_eq!(rows.len(), 1, "back to the first change: {body}");
    assert_eq!(rows[0].name, "one");
    assert_eq!(
        db.list_policy_history("custom_rules").await?.len(),
        1,
        "the restored generation left the kept history"
    );

    // And a third process can still go back to no rule at all.
    drop(second);
    let third = main_on(&db).await?;
    let (status, body) = rollback(&third, "custom_rules").await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(third.db.list_custom_rules(None).await?.is_empty());
    let (status, body) = rollback(&third, "custom_rules").await?;
    assert_eq!(status, StatusCode::CONFLICT, "nothing earlier is kept: {body}");
    Ok(())
}

#[tokio::test]
#[ignore = "needs Postgres: DATABASE_URL (rewrites policy_history)"]
async fn the_kept_history_is_bounded_per_kind() -> Fallible<()> {
    let db = Arc::new(Database::connect(&database_url(), 4).await?);
    db.migrate().await?;
    let kind = "rule_overrides";
    while db.pop_policy_history(kind).await? {}
    for generation in 0..12i64 {
        db.push_policy_history(kind, generation, &serde_json::json!([]), 8)
            .await?;
    }
    let kept = db.list_policy_history(kind).await?;
    assert_eq!(kept.len(), 8);
    assert_eq!(kept[0].generation, 4, "the oldest are dropped");
    assert_eq!(kept[7].generation, 11);
    while db.pop_policy_history(kind).await? {}
    Ok(())
}

#[tokio::test]
#[ignore = "needs Postgres: DATABASE_URL (writes policy_generations)"]
async fn the_issued_generations_only_rise() -> Fallible<()> {
    let db = Arc::new(Database::connect(&database_url(), 4).await?);
    db.migrate().await?;
    let kind = "test_issued_generations";
    let kept = |rows: Vec<(String, i64)>| rows.into_iter().find(|(k, _)| k == kind).map(|(_, g)| g);
    let start = kept(db.list_policy_generations().await?).unwrap_or(0);
    db.raise_policy_generations(&[(kind.to_owned(), start + 5)]).await?;
    assert_eq!(kept(db.list_policy_generations().await?), Some(start + 5));
    db.raise_policy_generations(&[(kind.to_owned(), start + 2)]).await?;
    assert_eq!(
        kept(db.list_policy_generations().await?),
        Some(start + 5),
        "a lower value never lowers the kept one"
    );
    Ok(())
}
