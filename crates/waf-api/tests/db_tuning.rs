//! C06: assisted tuning against a real Postgres.
//!
//! Events are labelled, the rules make a suggestion of each kind with its
//! evidence, a person applies each through the existing change path (rule
//! override, custom rule version, API policy version), and reverts it;
//! dismissed suggestions are not made again. Every decision leaves an
//! `audit_log` row and every applied change is in force on the engine.
//!
//! ```text
//! DATABASE_URL=postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf \
//!   cargo test -p waf-api --test db_tuning -- --ignored
//! ```

#![allow(clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64};

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::{Extension, Json};
use chrono::{TimeDelta, Utc};
use gateway::{HostRouter, ResponseCache, TunnelRegistry};
use serde_json::{Value, json};
use uuid::Uuid;
use waf_api::AppState;
use waf_api::api_security::{ImportRequest, import_spec};
use waf_api::auth::Claims;
use waf_api::authz::{Access, Grants, Permission, Role};
use waf_api::sites::SiteRuntime;
use waf_api::tuning::{
    DecisionRequest, GenerateRequest, LabelRequest, apply, dismiss, generate_now, label_event, list_suggestions,
    revert, unlabel_event,
};
use waf_engine::{PluginManager, WafEngine, WafEngineConfig};
use waf_storage::models::{AuditLogQuery, CreateCustomRule, CreateHost, CreateSecurityEvent, SecurityEventQuery};
use waf_storage::{ApiInventoryRow, Database, TuningSuggestionFilter};

type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

const SPEC: &str = r"openapi: 3.0.3
info: { title: shop, version: '1' }
servers: [{ url: 'https://shop.example/v1' }]
paths:
  /users:
    get: {}
";

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| "postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf".to_owned())
}

async fn state() -> Fallible<Arc<AppState>> {
    let db = Arc::new(Database::connect(&database_url(), 4).await?);
    db.migrate().await?;
    // The repository's CRS pack, so CRS rule ids are known.
    let config = WafEngineConfig {
        owasp: waf_common::config::OwaspConfig {
            rules_dir: Some(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/owasp-crs")),
            ..waf_common::config::OwaspConfig::default()
        },
        ..WafEngineConfig::default()
    };
    let engine = Arc::new(WafEngine::new(Arc::clone(&db), config));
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

fn admin(name: &str) -> (Claims, Access) {
    let claims = Claims {
        sub: Uuid::new_v4().to_string(),
        username: name.to_owned(),
        role: "admin".to_owned(),
        exp: i64::MAX,
        pwh: None,
    };
    let grants = access_of(name, Some(Role::Admin), BTreeMap::new(), Permission::SitePolicyWrite);
    (claims, grants)
}

fn access_of(name: &str, global: Option<Role>, sites: BTreeMap<String, Role>, permission: Permission) -> Access {
    Access {
        grants: Arc::new(Grants {
            user_id: Uuid::new_v4(),
            username: name.to_owned(),
            global,
            sites,
        }),
        permission,
    }
}

async fn site(state: &AppState) -> Fallible<String> {
    let host = state
        .db
        .create_host(CreateHost {
            host: format!("tune-{}.test", Uuid::new_v4().simple()),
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

/// Store `n` events of `rule_id` on `path`, one client each, and return
/// their ids.
async fn events(state: &AppState, code: &str, rule_id: &str, path: &str, n: usize) -> Fallible<Vec<Uuid>> {
    let batch = (0..n)
        .map(|i| CreateSecurityEvent {
            host_code: code.to_owned(),
            client_ip: format!("198.51.100.{}", i + 1),
            method: "GET".to_owned(),
            path: path.to_owned(),
            rule_id: Some(rule_id.to_owned()),
            rule_name: format!("rule {rule_id}"),
            action: "block".to_owned(),
            detail: None,
            geo_info: None,
        })
        .collect();
    state.db.create_security_events(batch).await?;
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM security_events WHERE host_code = $1 AND rule_id = $2 AND path = $3 ORDER BY created_at",
    )
    .bind(code)
    .bind(rule_id)
    .bind(path)
    .fetch_all(&state.db.pool)
    .await?;
    Ok(ids)
}

async fn label(state: &Arc<AppState>, claims: &Claims, id: Uuid, value: &str) -> Fallible<(StatusCode, Value)> {
    answer(
        label_event(
            State(Arc::clone(state)),
            Extension(claims.clone()),
            Path(id),
            Json(LabelRequest {
                label: value.to_owned(),
                note: "checked by hand".to_owned(),
            }),
        )
        .await,
    )
    .await
}

async fn run(state: &Arc<AppState>, claims: &Claims, code: &str) -> Fallible<Value> {
    let (status, body) = answer(
        generate_now(
            State(Arc::clone(state)),
            Extension(claims.clone()),
            Json(GenerateRequest {
                host_code: Some(code.to_owned()),
            }),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    Ok(body["data"].clone())
}

async fn open_of(state: &Arc<AppState>, access: &Access, code: &str, kind: &str) -> Fallible<Vec<Value>> {
    let (status, body) = answer(
        list_suggestions(
            State(Arc::clone(state)),
            Extension(access.clone()),
            Query(TuningSuggestionFilter {
                host_code: Some(code.to_owned()),
                status: Some("open".to_owned()),
                kind: Some(kind.to_owned()),
                ..TuningSuggestionFilter::default()
            }),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    Ok(body["data"].as_array().cloned().unwrap_or_default())
}

fn decision(reason: &str) -> Json<DecisionRequest> {
    Json(DecisionRequest {
        reason: reason.to_owned(),
    })
}

async fn decide(
    state: &Arc<AppState>,
    claims: &Claims,
    access: &Access,
    id: Uuid,
    what: &str,
    reason: &str,
) -> Fallible<(StatusCode, Value)> {
    let (s, c, a) = (
        State(Arc::clone(state)),
        Extension(claims.clone()),
        Extension(access.clone()),
    );
    match what {
        "apply" => answer(apply(s, c, a, Path(id), decision(reason)).await).await,
        "revert" => answer(revert(s, c, a, Path(id), decision(reason)).await).await,
        _ => answer(dismiss(s, c, Path(id), decision(reason)).await).await,
    }
}

fn id_of(suggestion: &Value) -> Fallible<Uuid> {
    Ok(serde_json::from_value(suggestion["id"].clone())?)
}

#[tokio::test]
#[ignore = "needs Postgres: DATABASE_URL"]
async fn labelled_crs_and_custom_rule_hits_become_revertible_changes() -> Fallible<()> {
    let state = state().await?;
    let code = site(&state).await?;
    let user = format!("tune-{}", Uuid::new_v4().simple());
    let (claims, access) = admin(&user);

    // ── Labels ──────────────────────────────────────────────────────────────
    let crs_rule = state
        .engine
        .owasp_check()
        .registry(None)
        .into_iter()
        .map(|r| r.id)
        .find(|id| id != "CRS-949110")
        .ok_or("no CRS rule loaded")?;
    let crs_events = events(&state, &code, &crs_rule, "/search", 5).await?;
    for id in &crs_events[..3] {
        let (status, body) = label(&state, &claims, *id, "false_positive").await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["data"]["host_code"], code.as_str());
    }
    let (status, _) = label(&state, &claims, crs_events[3], "maybe").await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "unknown labels are refused");
    let (status, _) = label(&state, &claims, Uuid::new_v4(), "false_positive").await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = label(&state, &claims, crs_events[4], "true_positive").await?;
    assert_eq!(status, StatusCode::OK);
    let (listed, _) = state
        .db
        .list_security_events(&SecurityEventQuery {
            host_code: Some(code.clone()),
            ..SecurityEventQuery::default()
        })
        .await?;
    assert_eq!(
        listed
            .iter()
            .filter(|e| e.label.as_deref() == Some("false_positive"))
            .count(),
        3,
        "the event list carries the labels"
    );

    // One true positive vetoes the CRS suggestion; removing it lets it through.
    run(&state, &claims, &code).await?;
    let vetoed = open_of(&state, &access, &code, "crs_rule_override").await?;
    assert_eq!(vetoed, Vec::<Value>::new(), "one true positive vetoes");
    let (status, body) = answer(
        unlabel_event(
            State(Arc::clone(&state)),
            Extension(claims.clone()),
            Path(crs_events[4]),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let report = run(&state, &claims, &code).await?;
    assert!(report["created"].as_u64() >= Some(1), "{report}");
    let open = open_of(&state, &access, &code, "crs_rule_override").await?;
    assert_eq!(open.len(), 1, "{open:?}");
    let crs = &open[0];
    assert_eq!(crs["evidence"]["labels"]["false_positive"], 3);
    assert_eq!(crs["evidence"]["hits"], 5);
    assert_eq!(crs["evidence"]["basis"], "labels");
    assert_eq!(crs["evidence"]["top_paths"][0]["path"], "/search");
    assert_eq!(crs["evidence"]["sample_event_ids"].as_array().map(Vec::len), Some(5));
    assert!(
        !crs.to_string().contains("198.51.100."),
        "no client address in a suggestion"
    );
    assert_eq!(crs["impact"]["blocks_avoided_at_most"], 5);
    assert_eq!(crs["change"]["action_override"], "log");

    // A second run refreshes, it does not duplicate.
    let report = run(&state, &claims, &code).await?;
    assert_eq!(report["created"], 0, "{report}");

    // A site-scoped operator elsewhere neither sees nor decides it.
    let other = access_of(
        "elsewhere",
        None,
        BTreeMap::from([("some-other-site".to_owned(), Role::Operator)]),
        Permission::SiteEvents,
    );
    let (_, body) = answer(
        list_suggestions(
            State(Arc::clone(&state)),
            Extension(other),
            Query(TuningSuggestionFilter::default()),
        )
        .await,
    )
    .await?;
    assert_eq!(body["total"], 0, "{body}");

    // A site operator cannot apply a CRS override (a global policy change).
    let operator = access_of(
        "op",
        None,
        BTreeMap::from([(code.clone(), Role::Operator)]),
        Permission::SitePolicyWrite,
    );
    let crs_id = id_of(crs)?;
    let (status, _) = decide(&state, &claims, &operator, crs_id, "apply", "").await?;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Apply: an override `log` on this site, in force on the engine.
    let (status, body) = decide(&state, &claims, &access, crs_id, "apply", "search terms look like SQL").await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["status"], "applied");
    let overrides = state.db.list_rule_overrides().await?;
    let ours = overrides
        .iter()
        .find(|o| o.rule_id == crs_rule && o.host_code.as_deref() == Some(code.as_str()))
        .ok_or("override")?;
    assert_eq!(ours.action_override.as_deref(), Some("log"));
    let state_on_site = state
        .engine
        .owasp_check()
        .registry(Some(&code))
        .into_iter()
        .find(|r| r.id == crs_rule)
        .map(|r| r.state);
    assert_eq!(state_on_site, Some(waf_engine::RuleState::LogOnly), "applied at once");
    let (status, _) = decide(&state, &claims, &access, crs_id, "apply", "").await?;
    assert_eq!(status, StatusCode::CONFLICT, "applied once");
    let report = run(&state, &claims, &code).await?;
    assert_eq!(
        report["created"], 0,
        "an applied suggestion is not made again: {report}"
    );

    // Revert needs a reason, then removes the override.
    let (status, _) = decide(&state, &claims, &access, crs_id, "revert", " ").await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, body) = decide(&state, &claims, &access, crs_id, "revert", "attack seen on /search").await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["status"], "reverted");
    assert!(
        !state
            .db
            .list_rule_overrides()
            .await?
            .iter()
            .any(|o| o.rule_id == crs_rule && o.host_code.as_deref() == Some(code.as_str())),
        "the override is gone"
    );

    // ── Custom rule: narrow on the labelled path, then revert. ──────────────
    let rule = state
        .db
        .create_custom_rule(CreateCustomRule {
            host_code: code.clone(),
            name: "block odd agents".to_owned(),
            description: None,
            priority: Some(10),
            enabled: Some(true),
            condition_op: Some("and".to_owned()),
            conditions: json!([{ "field": "user_agent", "operator": "contains", "value": "curl" }]),
            action: Some("block".to_owned()),
            action_status: Some(403),
            action_msg: None,
            script: None,
        })
        .await?;
    let rule_id = rule.id.to_string();
    let on_health = events(&state, &code, &rule_id, "/healthz", 4).await?;
    events(&state, &code, &rule_id, "/admin", 2).await?;
    for id in &on_health[..3] {
        label(&state, &claims, *id, "false_positive").await?;
    }
    run(&state, &claims, &code).await?;
    let open = open_of(&state, &access, &code, "custom_rule_narrow").await?;
    assert_eq!(open.len(), 1, "{open:?}");
    let narrow = &open[0];
    assert_eq!(narrow["change"]["add_condition"]["value"], json!(["/healthz"]));
    assert_eq!(narrow["impact"]["events_excluded"], 4);
    assert_eq!(narrow["change"]["base_version"], 1);
    let narrow_id = id_of(narrow)?;
    let (status, body) = decide(&state, &claims, &access, narrow_id, "apply", "probe traffic").await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let after = state.db.get_custom_rule(rule.id).await?.ok_or("rule")?;
    assert_eq!(after.version, 2);
    assert_eq!(after.conditions.as_array().map(Vec::len), Some(2));
    assert_eq!(after.conditions[1]["operator"], "not_in_list");
    let (status, body) = decide(&state, &claims, &access, narrow_id, "revert", "probe moved").await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let reverted = state.db.get_custom_rule(rule.id).await?.ok_or("rule")?;
    assert_eq!(reverted.version, 3, "a revert is a new version");
    assert_eq!(reverted.conditions, rule.conditions);

    // ── Audit ───────────────────────────────────────────────────────────────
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
    let actions: Vec<&str> = rows.iter().map(|r| r.action.as_str()).collect();
    for expected in [
        "security_event.label",
        "security_event.unlabel",
        "tuning.generate",
        "tuning.apply",
        "tuning.revert",
    ] {
        assert!(actions.contains(&expected), "{expected} missing from {actions:?}");
    }
    Ok(())
}

#[tokio::test]
#[ignore = "needs Postgres: DATABASE_URL"]
async fn a_steady_undocumented_route_is_added_to_the_document_and_rolled_back() -> Fallible<()> {
    let state = state().await?;
    let code = site(&state).await?;
    let user = format!("tune-{}", Uuid::new_v4().simple());
    let (claims, access) = admin(&user);

    let (status, body) = answer(
        import_spec(
            State(Arc::clone(&state)),
            Extension(claims.clone()),
            Path(code.clone()),
            Json(ImportRequest {
                document: SPEC.to_owned(),
                format: None,
                base_path: None,
                note: String::new(),
                activate: true,
                reason: String::new(),
                expected_version: None,
                strict: false,
            }),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let first_version = body["data"]["policy_version"]["id"].as_i64().ok_or("version")?;

    let now = Utc::now();
    let row = |route: &str, hits: i64, days: i64| ApiInventoryRow {
        host_code: code.clone(),
        method: "GET".to_owned(),
        route: route.to_owned(),
        documented: false,
        hits,
        violations: hits,
        first_seen: now - TimeDelta::days(days),
        last_seen: now,
    };
    state
        .db
        .add_api_inventory(&[
            row("/v1/orders/{int}", 500, 5),
            row("/v1/brand-new", 500, 0),
            row("/v1/rare", 3, 9),
        ])
        .await?;

    run(&state, &claims, &code).await?;
    let open = open_of(&state, &access, &code, "api_add_route").await?;
    assert_eq!(open.len(), 1, "only the steady route: {open:?}");
    let add = &open[0];
    assert_eq!(add["change"]["path"], "/orders/{p1}", "relative to the base path");
    assert_eq!(add["change"]["parameters"][0]["schema"]["type"], "integer");
    assert_eq!(add["impact"]["unknown_endpoint_violations"], 500);
    let add_id = id_of(add)?;

    let (status, body) = decide(&state, &claims, &access, add_id, "apply", "mobile app 3.2").await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let applied = &body["data"]["applied"];
    let live = state.engine.api_runtime().site(&code).ok_or("site")?;
    assert_eq!(live.version, applied["policy_version"].as_i64().ok_or("version")?);
    let spec = live.spec.as_ref().ok_or("spec")?;
    assert!(spec.documents("GET", "/v1/orders/{p1}"), "the route is documented");
    assert!(spec.documents("GET", "/v1/users"), "the rest is kept");
    let versions = state.db.list_api_policy_versions(&code, 10).await?;
    assert_eq!(versions.first().map(|v| v.action.as_str()), Some("suggestion"));

    let (status, body) = decide(&state, &claims, &access, add_id, "revert", "wrong route").await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let live = state.engine.api_runtime().site(&code).ok_or("site")?;
    let spec = live.spec.as_ref().ok_or("spec")?;
    assert!(
        !spec.documents("GET", "/v1/orders/{p1}"),
        "the earlier document is back"
    );
    let head = state.db.latest_api_policy(&code).await?.ok_or("head")?;
    assert_eq!(head.rolled_back_to, Some(first_version));

    // Dismissed: not suggested again within dismiss_days.
    state.db.add_api_inventory(&[row("/v1/carts/{uuid}", 900, 4)]).await?;
    run(&state, &claims, &code).await?;
    let open = open_of(&state, &access, &code, "api_add_route").await?;
    let carts = open
        .iter()
        .find(|s| s["change"]["route"] == "/v1/carts/{uuid}")
        .ok_or("carts suggestion")?;
    let (status, _) = decide(&state, &claims, &access, id_of(carts)?, "dismiss", "internal only").await?;
    assert_eq!(status, StatusCode::OK);
    let report = run(&state, &claims, &code).await?;
    assert!(report["settled"].as_u64() >= Some(1), "{report}");
    assert!(
        !open_of(&state, &access, &code, "api_add_route")
            .await?
            .iter()
            .any(|s| s["change"]["route"] == "/v1/carts/{uuid}")
    );
    let (rows, _) = state
        .db
        .list_tuning_suggestions(&TuningSuggestionFilter {
            host_code: Some(code.clone()),
            status: Some("dismissed".to_owned()),
            ..TuningSuggestionFilter::default()
        })
        .await?;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].reason, "internal only");

    let eff = state.db.tuning_effectiveness_report(168).await?;
    assert!(
        matches!(eff.status, "ok" | "no_data"),
        "unexpected effectiveness status: {}",
        eff.status
    );
    Ok(())
}
