//! A02: custom rules are checked before they are stored, every write reports
//! the stored version and whether the running engine took it, and a stored
//! rule the engine cannot take is reported instead of dropped silently.
//!
//! Needs a live Postgres, like the other DB-gated suites:
//!
//! ```text
//! DATABASE_URL=postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf \
//!   cargo test -p waf-api --test custom_rules_apply -- --ignored
//! ```

#![allow(clippy::indexing_slicing)]

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64};

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use bytes::Bytes;
use gateway::{HostRouter, ResponseCache, TunnelRegistry};
use serde_json::{Value, json};
use waf_api::AppState;
use waf_api::handlers::{
    HostCodeFilter, create_custom_rule, delete_custom_rule, list_custom_rules, update_custom_rule,
};
use waf_api::sites::SiteRuntime;
use waf_common::{HostConfig, RequestCtx};
use waf_engine::{PluginManager, WafEngine, WafEngineConfig};
use waf_storage::Database;
use waf_storage::models::{CreateCustomRule, UpdateCustomRule};
use waf_storage::repo::CustomRuleWrite;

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

/// Status and JSON body of a handler result, success or error alike.
async fn answer(result: impl IntoResponse) -> Fallible<(StatusCode, Value)> {
    let response = result.into_response();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024).await?;
    Ok((status, serde_json::from_slice(&bytes)?))
}

/// A unique host code per test (the column holds 32 characters), so runs
/// against a shared database do not see each other's rows.
fn host_code(tag: &str) -> String {
    let unique = uuid::Uuid::new_v4().simple().to_string();
    format!("a02-{tag}-{}", unique.get(..12).unwrap_or(&unique))
}

fn path_rule(host: &str, name: &str, prefix: &str) -> CreateCustomRule {
    CreateCustomRule {
        host_code: host.to_owned(),
        name: name.to_owned(),
        description: None,
        priority: None,
        enabled: Some(true),
        condition_op: Some("and".to_owned()),
        conditions: json!([{ "field": "path", "operator": "starts_with", "value": prefix }]),
        action: Some("block".to_owned()),
        action_status: Some(403),
        action_msg: None,
        script: None,
    }
}

async fn stored_names(state: &Arc<AppState>, host: &str) -> Fallible<Vec<String>> {
    Ok(state
        .db
        .list_custom_rules(Some(host))
        .await?
        .into_iter()
        .map(|r| r.name)
        .collect())
}

fn request(host: &str, path: &str) -> RequestCtx {
    RequestCtx {
        req_id: "a02".to_owned(),
        client_ip: std::net::IpAddr::from([198, 51, 100, 60]),
        client_port: 40_000,
        method: "GET".to_owned(),
        host: "a02.example".to_owned(),
        port: 80,
        path: path.to_owned(),
        query: String::new(),
        headers: HashMap::new(),
        body_preview: Bytes::new(),
        content_length: 0,
        is_tls: false,
        host_config: Arc::new(HostConfig {
            code: host.to_owned(),
            host: "a02.example".to_owned(),
            ..HostConfig::default()
        }),
        geo: None,
    }
}

/// Red on 3f8be3e: the create handler stored the row first, added it to the
/// engine only when it converted, and answered success either way, so a rule
/// whose regex does not compile was stored and reported created while the
/// engine never enforced it.
#[tokio::test]
#[ignore = "requires live Postgres; run with --ignored"]
async fn an_invalid_rule_is_refused_and_not_stored() -> Fallible<()> {
    let state = state().await?;
    let host = host_code("invalid");
    let mut rule = path_rule(&host, "broken regex", "/x");
    rule.conditions = json!([{ "field": "path", "operator": "regex", "value": "(" }]);

    let (status, body) = answer(create_custom_rule(State(Arc::clone(&state)), Json(rule)).await).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"].as_str().is_some_and(|e| e.contains("regex")),
        "the validator's message is the answer: {body}"
    );
    assert!(stored_names(&state, &host).await?.is_empty(), "nothing is stored");

    let (_, listed) = answer(
        list_custom_rules(
            State(Arc::clone(&state)),
            axum::Extension(admin_access()),
            Query(HostCodeFilter {
                host_code: Some(host.clone()),
            }),
        )
        .await,
    )
    .await?;
    assert_eq!(listed["data"], json!([]));
    assert!(state.engine.custom_rules.check(&request(&host, "/x")).is_none());
    Ok(())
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

async fn listed(state: &Arc<AppState>, host: &str) -> Fallible<Value> {
    let (status, body) = answer(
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
    assert_eq!(status, StatusCode::OK, "{body}");
    Ok(body["data"].clone())
}

/// Create a valid rule through the handler and return its id.
async fn created(state: &Arc<AppState>, rule: CreateCustomRule) -> Fallible<(uuid::Uuid, Value)> {
    let (status, body) = answer(create_custom_rule(State(Arc::clone(state)), Json(rule)).await).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let id = body["data"]["id"].as_str().ok_or("no id")?.parse()?;
    Ok((id, body))
}

async fn put(
    state: &Arc<AppState>,
    id: uuid::Uuid,
    rule: CreateCustomRule,
    expected: Option<i32>,
) -> Fallible<(StatusCode, Value)> {
    let req = UpdateCustomRule {
        rule,
        expected_version: expected,
    };
    answer(update_custom_rule(State(Arc::clone(state)), Path(id), Json(req)).await).await
}

#[tokio::test]
#[ignore = "requires live Postgres; run with --ignored"]
async fn create_reports_the_stored_version_and_that_the_engine_took_it() -> Fallible<()> {
    let state = state().await?;
    let host = host_code("create");
    let (_, body) = created(&state, path_rule(&host, "block admin", "/admin")).await?;
    assert_eq!(body["data"]["version"], 1);
    assert_eq!(body["data"]["runtime"]["applied"], true, "{body}");
    assert_eq!(body["data"]["runtime"]["version"], 1);
    assert!(state.engine.custom_rules.check(&request(&host, "/admin/x")).is_some());
    let list = listed(&state, &host).await?;
    assert_eq!(list[0]["runtime"]["applied"], true, "{list}");
    Ok(())
}

#[tokio::test]
#[ignore = "requires live Postgres; run with --ignored"]
async fn an_update_replaces_the_enforced_version() -> Fallible<()> {
    let state = state().await?;
    let host = host_code("update");
    let (id, _) = created(&state, path_rule(&host, "v1", "/old")).await?;

    let (status, body) = put(&state, id, path_rule(&host, "v2", "/new"), Some(1)).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["version"], 2);
    assert_eq!(body["data"]["name"], "v2");
    assert_eq!(body["data"]["runtime"]["applied"], true, "{body}");
    assert_eq!(body["data"]["runtime"]["version"], 2);
    assert!(state.engine.custom_rules.check(&request(&host, "/old")).is_none());
    assert!(state.engine.custom_rules.check(&request(&host, "/new")).is_some());

    // Without expected_version the update applies to whatever is stored.
    let (status, body) = put(&state, id, path_rule(&host, "v3", "/newer"), None).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["version"], 3);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live Postgres; run with --ignored"]
async fn a_failed_update_keeps_the_previous_version_active() -> Fallible<()> {
    let state = state().await?;
    let host = host_code("keep");
    let (id, _) = created(&state, path_rule(&host, "v1", "/old")).await?;

    // Invalid definition: 400 with the validator's message, nothing changes.
    let mut broken = path_rule(&host, "v2", "/new");
    broken.conditions = json!([{ "field": "path", "operator": "regex", "value": "(" }]);
    let (status, body) = put(&state, id, broken, Some(1)).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body["error"].as_str().is_some_and(|e| e.contains("regex")), "{body}");

    // Stale version: 409, nothing changes.
    let (status, body) = put(&state, id, path_rule(&host, "v2", "/new"), Some(7)).await?;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    // Unknown rule: 404.
    let (status, _) = put(&state, uuid::Uuid::new_v4(), path_rule(&host, "v2", "/new"), None).await?;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let row = state.db.get_custom_rule(id).await?.ok_or("row gone")?;
    assert_eq!((row.name.as_str(), row.version), ("v1", 1));
    assert!(state.engine.custom_rules.check(&request(&host, "/old")).is_some());
    assert!(state.engine.custom_rules.check(&request(&host, "/new")).is_none());
    let list = listed(&state, &host).await?;
    assert_eq!(list[0]["runtime"]["applied"], true, "{list}");
    assert_eq!(list[0]["runtime"]["version"], 1);
    Ok(())
}

#[tokio::test]
#[ignore = "requires live Postgres; run with --ignored"]
async fn a_delete_reports_the_rule_taken_off_the_engine() -> Fallible<()> {
    let state = state().await?;
    let host = host_code("delete");
    let (id, _) = created(&state, path_rule(&host, "gone", "/gone")).await?;
    let (status, body) = answer(delete_custom_rule(State(Arc::clone(&state)), Path(id)).await).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["version"], 1);
    assert_eq!(body["runtime"]["removed"], true, "{body}");
    assert!(state.engine.custom_rules.check(&request(&host, "/gone")).is_none());
    assert!(
        stored_names(&state, &host).await?.is_empty(),
        "the rule is no longer stored"
    );
    let (status, _) = answer(delete_custom_rule(State(Arc::clone(&state)), Path(id)).await).await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    Ok(())
}

/// Follow-up to A02: a rule without a name, or with a condition whose value
/// is blank for an operator other than `eq` / `ne` (`path starts_with ""`
/// matched every request), is refused with `400` on create and on update;
/// nothing is stored and the previous version stays enforced. `eq ""` is
/// still accepted.
#[tokio::test]
#[ignore = "requires live Postgres; run with --ignored"]
async fn blank_names_and_blank_values_are_refused_on_create_and_update() -> Fallible<()> {
    let state = state().await?;
    let host = host_code("blank");

    let unnamed = path_rule(&host, "  ", "/x");
    let (status, body) = answer(create_custom_rule(State(Arc::clone(&state)), Json(unnamed)).await).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"].as_str().is_some_and(|e| e.contains("needs a name")),
        "{body}"
    );

    for operator in ["starts_with", "contains", "ends_with", "regex", "contains_ci"] {
        let mut rule = path_rule(&host, "match all", "/x");
        rule.conditions = json!([{ "field": "path", "operator": operator, "value": "" }]);
        let (status, body) = answer(create_custom_rule(State(Arc::clone(&state)), Json(rule)).await).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{operator}: {body}");
        assert!(
            body["error"]
                .as_str()
                .is_some_and(|e| e.starts_with("condition 0: the value is empty")),
            "{operator}: {body}"
        );
    }
    assert!(stored_names(&state, &host).await?.is_empty(), "nothing is stored");
    assert!(state.engine.custom_rules.check(&request(&host, "/anything")).is_none());

    let (id, _) = created(&state, path_rule(&host, "v1", "/old")).await?;
    let mut blank = path_rule(&host, "v2", "");
    let (status, body) = put(&state, id, blank.clone(), Some(1)).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    blank.conditions = json!([{ "field": "path", "operator": "starts_with", "value": "/new" }]);
    blank.name = String::new();
    let (status, body) = put(&state, id, blank, Some(1)).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let row = state.db.get_custom_rule(id).await?.ok_or("row gone")?;
    assert_eq!((row.name.as_str(), row.version), ("v1", 1));
    assert!(state.engine.custom_rules.check(&request(&host, "/old")).is_some());
    assert!(state.engine.custom_rules.check(&request(&host, "/other")).is_none());

    let mut empty_query = path_rule(&host, "empty query", "/x");
    empty_query.conditions = json!([{ "field": "query", "operator": "eq", "value": "" }]);
    created(&state, empty_query).await?;
    Ok(())
}

/// A row of that kind stored before the check existed keeps loading at
/// startup, enforced as stored (with a warning in the log).
#[tokio::test]
#[ignore = "requires live Postgres; run with --ignored"]
async fn a_stored_blank_value_rule_still_loads_after_startup() -> Fallible<()> {
    let state = state().await?;
    let host = host_code("blankload");
    let mut legacy = path_rule(&host, "", "");
    legacy.conditions = json!([{ "field": "path", "operator": "starts_with", "value": "" }]);
    let row = state.db.create_custom_rule(legacy).await?;

    state.engine.reload_rules().await?;

    let list = listed(&state, &host).await?;
    let loaded = list
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["id"] == row.id.to_string()))
        .cloned()
        .unwrap_or(Value::Null);
    assert_eq!(loaded["runtime"]["applied"], true, "{list}");
    assert!(state.engine.custom_rules.check(&request(&host, "/anything")).is_some());
    state.db.delete_custom_rule(row.id).await?;
    Ok(())
}

/// A rule stored before this check existed (written here through the
/// unchecked repository call) that no longer compiles is not dropped
/// silently on startup: the reload logs it and the list shows it as not
/// applied, with the reason; its valid sibling is enforced.
#[tokio::test]
#[ignore = "requires live Postgres; run with --ignored"]
async fn a_stored_rule_that_no_longer_compiles_is_reported_after_startup() -> Fallible<()> {
    let state = state().await?;
    let host = host_code("startup");
    let mut broken = path_rule(&host, "legacy broken", "/b");
    broken.conditions = json!([{ "field": "path", "operator": "regex", "value": "(" }]);
    let bad = state.db.create_custom_rule(broken).await?;
    let good = state
        .db
        .create_custom_rule(path_rule(&host, "legacy good", "/g"))
        .await?;

    state.engine.reload_rules().await?;

    let list = listed(&state, &host).await?;
    let by_id = |id: uuid::Uuid| {
        list.as_array()
            .and_then(|rows| rows.iter().find(|r| r["id"] == id.to_string()))
            .cloned()
            .unwrap_or(Value::Null)
    };
    let bad_row = by_id(bad.id);
    assert_eq!(bad_row["runtime"]["applied"], false, "{list}");
    assert!(
        bad_row["runtime"]["reason"]
            .as_str()
            .is_some_and(|r| r.contains("regex")),
        "{bad_row}"
    );
    assert_eq!(by_id(good.id)["runtime"]["applied"], true, "{list}");
    assert!(state.engine.custom_rules.check(&request(&host, "/g")).is_some());
    assert!(state.engine.custom_rules.check(&request(&host, "/b")).is_none());
    Ok(())
}

/// The repository's checked writes: a refusal by the caller's check rolls
/// the insert or the update back.
#[tokio::test]
#[ignore = "requires live Postgres; run with --ignored"]
async fn checked_writes_roll_back_when_the_check_refuses() -> Fallible<()> {
    let state = state().await?;
    let host = host_code("rollback");
    let refused = state
        .db
        .create_custom_rule_checked(&path_rule(&host, "refused", "/r"), |_| Err("no"))
        .await?;
    assert_eq!(refused.err(), Some("no"));
    assert!(
        stored_names(&state, &host).await?.is_empty(),
        "the refused insert was rolled back"
    );

    let kept = state
        .db
        .create_custom_rule_checked(&path_rule(&host, "kept", "/k"), |_| Ok::<(), &str>(()))
        .await?
        .map_err(str::to_owned)?;
    let outcome = state
        .db
        .update_custom_rule_checked(kept.id, &path_rule(&host, "changed", "/c"), Some(1), |_| Err("no"))
        .await?;
    assert!(matches!(outcome, CustomRuleWrite::Refused("no")));
    let row = state.db.get_custom_rule(kept.id).await?.ok_or("row gone")?;
    assert_eq!((row.name.as_str(), row.version), ("kept", 1));
    Ok(())
}
