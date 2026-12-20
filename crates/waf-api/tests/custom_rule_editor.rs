//! A03: what the custom rule editor needs from the API.
//!
//! - `POST /api/custom-rules/dry-run` validates a rule as create does and
//!   evaluates it alone against a sample request, storing nothing. These
//!   tests need no database.
//! - `PUT /api/custom-rules/{id}` with the definition exactly as listed is a
//!   no-op: no write, no new version (`"changed": false`). Those tests need a
//!   live Postgres, like the other DB-gated suites:
//!
//! ```text
//! DATABASE_URL=postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf \
//!   cargo test -p waf-api --test custom_rule_editor -- --ignored
//! ```

#![allow(clippy::indexing_slicing)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64};

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use gateway::{HostRouter, ResponseCache, TunnelRegistry};
use serde_json::{Value, json};
use waf_api::AppState;
use waf_api::handlers::{
    CustomRuleDryRun, HostCodeFilter, create_custom_rule, dry_run_custom_rule_with_engine, list_custom_rules,
    update_custom_rule,
};
use waf_api::sites::SiteRuntime;
use waf_engine::{PluginManager, WafEngine, WafEngineConfig};
use waf_storage::Database;
use waf_storage::models::{CreateCustomRule, UpdateCustomRule};

type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

async fn answer(result: impl IntoResponse) -> Fallible<(StatusCode, Value)> {
    let response = result.into_response();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024).await?;
    Ok((status, serde_json::from_slice(&bytes)?))
}

/// Dry-run `rule` against `request`.
async fn dry_run(rule: Value, request: Value) -> Fallible<(StatusCode, Value)> {
    let body: CustomRuleDryRun = serde_json::from_value(json!({ "rule": rule, "request": request }))?;
    let engine = waf_engine::CustomRulesEngine::new();
    answer(dry_run_custom_rule_with_engine(&engine, body)).await
}

fn rule(conditions: Value) -> Value {
    let mut rule = json!({
        "host_code": "*",
        "name": "editor",
        "condition_op": "and",
        "action": "block",
    });
    rule["conditions"] = conditions;
    rule
}

#[tokio::test]
async fn a_dry_run_evaluates_conditions_against_the_sample() -> Fallible<()> {
    let conditions = json!([
        { "field": "path", "operator": "starts_with", "value": "/admin" },
        { "field": { "header": "x-api-key" }, "operator": "not_in_list", "value": ["k1", "k2"] },
        { "field": "method", "operator": "eq", "value": "post" },
    ]);
    let (status, body) = dry_run(
        rule(conditions.clone()),
        json!({
            "method": "POST",
            "path": "/admin/users?page=1",
            "headers": { "X-Api-Key": "stolen" },
        }),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["matched"], json!(true), "{body}");
    assert_eq!(body["data"]["outcome"], json!("match"));
    assert_eq!(body["data"]["evaluated"], json!("conditions"));
    assert_eq!(body["data"]["action"], json!("block"));

    let (status, body) = dry_run(
        rule(conditions),
        json!({ "method": "POST", "path": "/admin/users", "headers": { "x-api-key": "k2" } }),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["matched"], json!(false), "{body}");
    assert_eq!(body["data"]["outcome"], json!("no_match"));
    Ok(())
}

#[tokio::test]
async fn a_dry_run_reads_query_body_and_numbers() -> Fallible<()> {
    let conditions = json!([
        { "field": "query", "operator": "contains", "value": "debug=1" },
        { "field": "body", "operator": "regex", "value": "(?i)drop\\s+table" },
        { "field": "content_length", "operator": "gt", "value": 10 },
    ]);
    let (status, body) = dry_run(
        rule(conditions),
        json!({ "method": "POST", "path": "/x", "query": "debug=1", "body": "please DROP  TABLE users" }),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["matched"], json!(true), "{body}");
    Ok(())
}

#[tokio::test]
async fn a_dry_run_runs_the_script() -> Fallible<()> {
    let mut script_rule = rule(Value::Null);
    script_rule["script"] = json!("path.starts_with(\"/internal\") && method == \"GET\"");
    let (status, body) = dry_run(script_rule.clone(), json!({ "path": "/internal/metrics" })).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["matched"], json!(true), "{body}");
    assert_eq!(body["data"]["evaluated"], json!("script"));

    let (_, body) = dry_run(script_rule, json!({ "path": "/public" })).await?;
    assert_eq!(body["data"]["matched"], json!(false), "{body}");

    // A failure that only the sample's data causes: a detecting rule fails
    // closed, and the dry run says so.
    let mut failing = rule(Value::Null);
    failing["script"] = json!("query == \"\" || query.parse_int() > 5");
    let (status, body) = dry_run(failing, json!({ "path": "/", "query": "abc" })).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["matched"], json!(true), "{body}");
    assert_eq!(body["data"]["outcome"], json!("script_failed_closed"));
    assert!(body["data"]["detail"].as_str().is_some_and(|d| !d.is_empty()), "{body}");
    Ok(())
}

#[tokio::test]
async fn a_dry_run_refuses_what_create_refuses_and_stores_nothing() -> Fallible<()> {
    let (status, body) = dry_run(
        rule(json!([{ "field": "path", "operator": "regex", "value": "([" }])),
        json!({ "path": "/" }),
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|e| e.contains("condition 0") && e.contains("regex")),
        "the validator's message names the condition: {body}"
    );

    let (status, body) = dry_run(
        rule(json!([{ "field": "content_length", "operator": "gt", "value": "10" }])),
        json!({ "path": "/" }),
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    let (status, _) = dry_run(rule(json!([])), json!({ "path": "/" })).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "an empty rule is refused");
    Ok(())
}

#[tokio::test]
async fn an_allow_rule_never_matches_an_ambiguous_path() -> Fallible<()> {
    let mut allow = rule(json!([{ "field": "path", "operator": "starts_with", "value": "/public" }]));
    allow["action"] = json!("allow");
    let (_, body) = dry_run(allow.clone(), json!({ "path": "/public/a" })).await?;
    assert_eq!(body["data"]["matched"], json!(true), "{body}");
    let (_, body) = dry_run(allow, json!({ "path": "/public/..%2fadmin" })).await?;
    assert_eq!(body["data"]["matched"], json!(false), "{body}");
    assert_eq!(body["data"]["outcome"], json!("ambiguous_path"), "{body}");
    Ok(())
}

// ── DB-gated: save unchanged is a no-op ──────────────────────────────────────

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

fn host_code() -> String {
    let unique = uuid::Uuid::new_v4().simple().to_string();
    format!("a03-{}", unique.get(..12).unwrap_or(&unique))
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

/// The listed row of `host`, as the editor loads it.
async fn listed(state: &Arc<AppState>, host: &str) -> Fallible<Value> {
    let (_, body) = answer(
        list_custom_rules(
            State(Arc::clone(state)),
            axum::Extension(admin_access()),
            Query(HostCodeFilter {
                host_code: Some(host.to_owned()),
            }),
        )
        .await,
    )
    .await?;
    Ok(body["data"][0].clone())
}

/// The definition fields of a listed row, sent back as they were loaded.
fn definition_of(row: &Value) -> Fallible<CreateCustomRule> {
    Ok(serde_json::from_value(json!({
        "host_code": row["host_code"],
        "name": row["name"],
        "description": row["description"],
        "priority": row["priority"],
        "enabled": row["enabled"],
        "condition_op": row["condition_op"],
        "conditions": row["conditions"],
        "action": row["action"],
        "action_status": row["action_status"],
        "action_msg": row["action_msg"],
        "script": row["script"],
    }))?)
}

#[tokio::test]
#[ignore = "requires live Postgres; run with --ignored"]
async fn saving_a_rule_unchanged_writes_nothing() -> Fallible<()> {
    let state = state().await?;
    let host = host_code();
    let create: CreateCustomRule = serde_json::from_value(json!({
        "host_code": host,
        "name": "round trip",
        "description": "kept as written",
        "priority": 7,
        "enabled": true,
        "condition_op": "or",
        "conditions": [
            { "field": { "header": "x-tenant" }, "operator": "in_list_ci", "value": ["a", "B"] },
            { "field": "content_length", "operator": "gte", "value": 4096 },
            { "field": "geo_iso", "operator": "eq", "value": "ZZ" },
        ],
        "action": "log",
        "action_status": 403,
        "action_msg": null,
        "script": null,
    }))?;
    let (status, _) = answer(create_custom_rule(State(Arc::clone(&state)), Json(create)).await).await?;
    assert_eq!(status, StatusCode::OK);
    let loaded = listed(&state, &host).await?;
    let id: uuid::Uuid = serde_json::from_value(loaded["id"].clone())?;
    assert_eq!(loaded["version"], json!(1));

    // Load, save unchanged: no write.
    let update = UpdateCustomRule {
        rule: definition_of(&loaded)?,
        expected_version: Some(1),
    };
    let (status, body) = answer(update_custom_rule(State(Arc::clone(&state)), Path(id), Json(update)).await).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["changed"], json!(false), "{body}");
    let again = listed(&state, &host).await?;
    assert_eq!(again["version"], json!(1));
    assert_eq!(again["updated_at"], loaded["updated_at"], "nothing was written");
    assert_eq!(again["conditions"], loaded["conditions"], "conditions round-trip");

    // One real change is a write and a new version.
    let mut changed = definition_of(&loaded)?;
    changed.priority = Some(8);
    let update = UpdateCustomRule {
        rule: changed,
        expected_version: Some(1),
    };
    let (status, body) = answer(update_custom_rule(State(Arc::clone(&state)), Path(id), Json(update)).await).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["changed"], json!(true), "{body}");
    assert_eq!(body["data"]["version"], json!(2));

    // A stale editor is still refused, even when its copy is unchanged.
    let update = UpdateCustomRule {
        rule: definition_of(&loaded)?,
        expected_version: Some(1),
    };
    let (status, _) = answer(update_custom_rule(State(Arc::clone(&state)), Path(id), Json(update)).await).await?;
    assert_eq!(status, StatusCode::CONFLICT);

    // A script-only rule round-trips too.
    let row = listed(&state, &host).await?;
    let mut scripted = definition_of(&row)?;
    scripted.conditions = Value::Null;
    scripted.script = Some("path == \"/x\"".to_owned());
    let update = UpdateCustomRule {
        rule: scripted,
        expected_version: Some(2),
    };
    let (status, body) = answer(update_custom_rule(State(Arc::clone(&state)), Path(id), Json(update)).await).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let row = listed(&state, &host).await?;
    let update = UpdateCustomRule {
        rule: definition_of(&row)?,
        expected_version: Some(3),
    };
    let (status, body) = answer(update_custom_rule(State(Arc::clone(&state)), Path(id), Json(update)).await).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["changed"], json!(false), "{body}");
    state.db.delete_custom_rule(id).await?;
    Ok(())
}
