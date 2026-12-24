//! B05: the semantic tuning API against a real Postgres.
//!
//! Hits of one site are listed with their outcome, labelled, summarised with
//! label counts, replayed against a candidate change, staged (applied to the
//! engine at once) and rolled back with a recorded reason; a change made from
//! a stale version conflicts, and every write leaves an `audit_log` row.
//!
//! ```text
//! DATABASE_URL=postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf \
//!   cargo test -p waf-api --test db_semantic_policy -- --ignored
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
use waf_api::auth::Claims;
use waf_api::semantic_policy::{
    LabelRequest, PreviewRequest, RollbackRequest, StageRequest, SummaryQuery, hit_summary, label_hit, list_hits,
    preview, rollback, stage,
};
use waf_api::sites::SiteRuntime;
use waf_common::{HostConfig, RequestCtx, WafAction};
use waf_engine::checks::AttackKind;
use waf_engine::checks::content_security::EnforcementMode;
use waf_engine::{PluginManager, RuntimeContentSecurityConfig, WafEngine, WafEngineConfig};
use waf_storage::Database;
use waf_storage::models::{AuditLogQuery, CreateHost, CreateSemanticObservation, SemanticHitFilter};

type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| "postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf".to_owned())
}

async fn state() -> Fallible<Arc<AppState>> {
    state_with(WafEngineConfig::default()).await
}

async fn state_with(config: WafEngineConfig) -> Fallible<Arc<AppState>> {
    let db = Arc::new(Database::connect(&database_url(), 4).await?);
    db.migrate().await?;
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

fn admin(name: &str) -> Claims {
    Claims {
        sub: uuid::Uuid::new_v4().to_string(),
        username: name.to_owned(),
        role: "admin".to_owned(),
        exp: i64::MAX,
        pwh: None,
    }
}

async fn observe(db: &Database, host: &str, rec: &str, effective: &str) -> Fallible<()> {
    db.insert_semantic_observation(CreateSemanticObservation {
        host_code: host.to_owned(),
        client_ip: format!("203.0.113.{}", rand_octet()),
        req_id: uuid::Uuid::new_v4().to_string(),
        scope: "header".to_owned(),
        request_score: 85,
        recommendation: rec.to_owned(),
        degraded: false,
        exhausted: false,
        pipeline: "semantic".to_owned(),
        schema_version: 1,
        observations: json!([{ "detector": "struct_rule", "attack": "sql_injection", "rule_key": "sql.union_null",
                               "provenance": "raw", "confidence": 85 }]),
        primary_family: Some("sql_injection".to_owned()),
        enforce_safe: true,
        effective_action: effective.to_owned(),
    })
    .await?;
    Ok(())
}

fn rand_octet() -> u8 {
    uuid::Uuid::new_v4().as_bytes()[0]
}

#[tokio::test]
#[ignore = "needs Postgres: DATABASE_URL"]
async fn hits_are_labelled_previewed_staged_and_rolled_back() -> Fallible<()> {
    let state = state().await?;
    let name = format!("sp-{}.test", uuid::Uuid::new_v4().simple());
    let host = state
        .db
        .create_host(CreateHost {
            host: name,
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

    // Two shadow hits and one that was not acted on at all.
    observe(&state.db, &code, "block", "log").await?;
    observe(&state.db, &code, "block", "log").await?;
    observe(&state.db, &code, "none", "none").await?;

    let admin_access = || waf_api::authz::Access {
        grants: Arc::new(waf_api::authz::Grants {
            user_id: uuid::Uuid::new_v4(),
            username: "tuner".to_owned(),
            global: Some(waf_api::authz::Role::Admin),
            sites: std::collections::BTreeMap::new(),
        }),
        permission: waf_api::authz::Permission::SystemRead,
    };

    let (status, body) = answer(
        list_hits(
            State(Arc::clone(&state)),
            Extension(admin_access()),
            Query(SemanticHitFilter {
                host_code: Some(code.clone()),
                outcome: Some("shadow".to_owned()),
                ..SemanticHitFilter::default()
            }),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total"], 2, "a `none` recommendation is not a hit: {body}");
    let first = body["data"][0]["id"].as_str().ok_or("id")?.to_owned();
    assert_eq!(body["data"][0]["outcome"], "shadow");
    assert_eq!(body["data"][0]["family"], "sql_injection");

    // Label one hit a false positive.
    let (status, body) = answer(
        label_hit(
            State(Arc::clone(&state)),
            Extension(admin("tuner")),
            Path(first.clone()),
            Json(LabelRequest {
                label: "false_positive".to_owned(),
                note: "search box".to_owned(),
            }),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = answer(
        label_hit(
            State(Arc::clone(&state)),
            Extension(admin("tuner")),
            Path(first.clone()),
            Json(LabelRequest {
                label: "maybe".to_owned(),
                note: String::new(),
            }),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = answer(
        label_hit(
            State(Arc::clone(&state)),
            Extension(admin("tuner")),
            Path(uuid::Uuid::new_v4().to_string()),
            Json(LabelRequest {
                label: "true_positive".to_owned(),
                note: String::new(),
            }),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (_, body) = answer(
        hit_summary(
            State(Arc::clone(&state)),
            Extension(admin_access()),
            Query(SummaryQuery {
                host_code: Some(code.clone()),
                hours: Some(1),
            }),
        )
        .await,
    )
    .await?;
    assert_eq!(body["data"][0]["hits"], 2, "{body}");
    assert_eq!(body["data"][0]["false_positive"], 1, "{body}");
    assert_eq!(body["data"][0]["precision"], 0.0, "{body}");
    assert_eq!(body["data"][0]["mode"], "log_only");

    // Preview: enforce SQL injection on this site at 100 %.
    let change = json!({ "family": "sql_injection", "mode": "enforce", "rollout_bps": 10000, "sites": [code] });
    let (status, body) = answer(
        preview(
            State(Arc::clone(&state)),
            Extension(admin("tuner")),
            Json(serde_json::from_value::<PreviewRequest>(
                json!({ "change": change, "hours": 1 }),
            )?),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let report = &body["data"]["report"];
    assert_eq!(report["rows"], 2, "{body}");
    assert_eq!(report["transitions"]["log->block"], 2, "{body}");
    assert_eq!(report["groups"][0]["false_positive_to_block"], 1, "{body}");

    // A change naming a site that does not exist, or an unknown family, is refused.
    let (status, _) = answer(
        stage(
            State(Arc::clone(&state)),
            Extension(admin("tuner")),
            Json(serde_json::from_value::<StageRequest>(
                json!({ "family": "sql_injection", "mode": "enforce", "rollout_bps": 100, "sites": ["no-such-site"] }),
            )?),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _) = answer(
        stage(
            State(Arc::clone(&state)),
            Extension(admin("tuner")),
            Json(serde_json::from_value::<StageRequest>(
                json!({ "family": "sqli", "mode": "enforce", "sites": [code] }),
            )?),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // Stage it: a new version, in force on the engine at once.
    let (status, body) = answer(
        stage(
            State(Arc::clone(&state)),
            Extension(admin("tuner")),
            Json(serde_json::from_value::<StageRequest>(json!({
                "family": "sql_injection", "mode": "enforce", "rollout_bps": 2500,
                "sites": [code], "reason": "two weeks of shadow, one known false positive fixed"
            }))?),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let staged = body["data"]["id"].as_i64().ok_or("version id")?;
    let parent = body["data"]["parent_id"].as_i64().ok_or("parent id")?;
    let live = state.engine.semantic_policy();
    assert_eq!(live.version(), staged);
    let decision = live
        .lookup(&code, Some(AttackKind::SqlInjection))
        .ok_or("staged entry")?;
    assert_eq!(decision.mode, EnforcementMode::Enforce);
    assert_eq!(decision.rollout_bps, 2500);

    // A second change made from the stale parent conflicts.
    let from_old_parent = state
        .db
        .insert_semantic_policy_version(parent, &json!([]), "stage", "", "racer", None)
        .await;
    assert!(
        matches!(from_old_parent, Err(waf_storage::StorageError::Conflict(_))),
        "{from_old_parent:?}"
    );

    // Rollback: refused without a reason, then restores the parent version.
    let (status, _) = answer(
        rollback(
            State(Arc::clone(&state)),
            Extension(admin("tuner")),
            Json(RollbackRequest {
                to_version: None,
                reason: "  ".to_owned(),
            }),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, body) = answer(
        rollback(
            State(Arc::clone(&state)),
            Extension(admin("tuner")),
            Json(RollbackRequest {
                to_version: None,
                reason: "checkout form blocked".to_owned(),
            }),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["action"], "rollback");
    assert_eq!(body["data"]["reason"], "checkout form blocked");
    assert_eq!(body["data"]["rolled_back_to"], parent);
    assert!(
        state
            .engine
            .semantic_policy()
            .lookup(&code, Some(AttackKind::SqlInjection))
            .is_none(),
        "the rollback removed the staged entry"
    );

    // Every write is in the audit trail with the operator.
    let (entries, _) = state
        .db
        .list_audit_log(&AuditLogQuery {
            admin_username: Some("tuner".to_owned()),
            action: None,
            page: Some(1),
            page_size: Some(200),
            host_codes: None,
        })
        .await?;
    for action in [
        "semantic_policy.label",
        "semantic_policy.stage",
        "semantic_policy.rollback",
    ] {
        assert!(entries.iter().any(|e| e.action == action), "no audit row for {action}");
    }
    Ok(())
}

/// Both SQL detectors agree on it: the lane recommends blocking.
const BLOCKABLE: &str = "1 UNION SELECT NULL, version()";
/// Scored under the family's `block_threshold` (79 of 80 when measured): logged.
const LOG_ONLY: &str = "1' union select password from users--";

/// The shipped `[content_security]`, with the restart warmup taken out so the
/// test does not wait `breaker.window`, and the time budgets raised as in
/// `tests/lane2/run.sh` (an unoptimised build can overrun 5 ms and skip the
/// lane, which a release build does not).
fn shipped_lane() -> Fallible<WafEngineConfig> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../configs/default.toml");
    let cfg = waf_common::config::load_config(path)?;
    let mut content_security = RuntimeContentSecurityConfig::compile(&cfg.content_security)?;
    content_security.breaker.window = std::time::Duration::ZERO;
    content_security.budget.lane2_deadline = std::time::Duration::from_secs(60);
    content_security.budget.lane2_header_deadline = std::time::Duration::from_secs(60);
    Ok(WafEngineConfig {
        content_security,
        ..WafEngineConfig::default()
    })
}

/// A site where only Lane 2 sees a request: every Lane 1 detector, the CRS
/// and the rate limit off.
fn lane2_only(code: &str) -> Arc<HostConfig> {
    let mut host = HostConfig {
        code: code.to_owned(),
        host: "lane2.test".to_owned(),
        guard_status: true,
        ..HostConfig::default()
    };
    let d = &mut host.defense_config;
    (
        d.bot,
        d.sqli,
        d.xss,
        d.scan,
        d.rce,
        d.sensitive,
        d.dir_traversal,
        d.owasp_set,
        d.cc,
    ) = (false, false, false, false, false, false, false, false, false);
    Arc::new(host)
}

/// One form POST with the body `q=<payload>`, written as `curl -d` sends
/// it (not percent-encoded), through the engine: header phase then body, as
/// the proxy runs it. Whether it was blocked.
async fn post_form(engine: &WafEngine, host: &Arc<HostConfig>, client: u8, payload: &str) -> bool {
    let body = format!("q={payload}");
    let mut headers = std::collections::HashMap::new();
    headers.insert(
        "content-type".to_owned(),
        "application/x-www-form-urlencoded".to_owned(),
    );
    headers.insert("content-length".to_owned(), body.len().to_string());
    headers.insert(
        "user-agent".to_owned(),
        "Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0".to_owned(),
    );
    let mut ctx = RequestCtx {
        req_id: uuid::Uuid::new_v4().to_string(),
        client_ip: std::net::IpAddr::from([198, 51, 100, client]),
        client_port: 40000,
        method: "POST".to_owned(),
        host: host.host.clone(),
        port: 80,
        path: "/search".to_owned(),
        query: String::new(),
        headers,
        body_preview: bytes::Bytes::new(),
        content_length: 0,
        is_tls: false,
        host_config: Arc::clone(host),
        geo: None,
    };
    let mut state = engine.new_content_inspection_state();
    let header = engine.inspect_with_state(&mut ctx, &mut state).await;
    if matches!(header.action, WafAction::Block { .. }) {
        return true;
    }
    ctx.body_preview = bytes::Bytes::from(body.clone().into_bytes());
    ctx.content_length = body.len() as u64;
    let decision = engine.inspect_body_with_state(&mut ctx, &mut state).await;
    matches!(decision.action, WafAction::Block { .. })
}

/// The site's shadow hits, once the observation writer has stored `n`.
async fn wait_for_hits(state: &Arc<AppState>, code: &str, n: u64) -> Fallible<Value> {
    let admin_access = waf_api::authz::Access {
        grants: Arc::new(waf_api::authz::Grants {
            user_id: uuid::Uuid::new_v4(),
            username: "tuner".to_owned(),
            global: Some(waf_api::authz::Role::Admin),
            sites: std::collections::BTreeMap::new(),
        }),
        permission: waf_api::authz::Permission::SystemRead,
    };
    for _ in 0..100 {
        let (_, body) = answer(
            list_hits(
                State(Arc::clone(state)),
                Extension(admin_access.clone()),
                Query(SemanticHitFilter {
                    host_code: Some(code.to_owned()),
                    hours: Some(1),
                    ..SemanticHitFilter::default()
                }),
            )
            .await,
        )
        .await?;
        if body["total"].as_u64() >= Some(n) {
            return Ok(body);
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    Err(format!("fewer than {n} hits stored for {code}").into())
}

/// The whole operator path through the real engine: a shadow hit, the preview
/// counting it, the stage, and the same request blocked. Enforce blocks the
/// hits the lane recommends blocking (both SQL detectors agree, score >= the
/// family's `block_threshold`); a hit scored only for logging stays a log.
#[tokio::test]
#[ignore = "needs Postgres: DATABASE_URL"]
async fn a_shadow_hit_is_previewed_staged_and_then_blocked_by_the_engine() -> Fallible<()> {
    let state = state_with(shipped_lane()?).await?;
    let host = state
        .db
        .create_host(CreateHost {
            host: format!("l2-{}.test", uuid::Uuid::new_v4().simple()),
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
    let site = lane2_only(&code);
    let engine = Arc::clone(&state.engine);

    // Shadow: both pass and both are stored as hits.
    assert!(!post_form(&engine, &site, 1, BLOCKABLE).await, "shadow never blocks");
    assert!(!post_form(&engine, &site, 2, LOG_ONLY).await, "shadow never blocks");
    let hits = wait_for_hits(&state, &code, 2).await?;
    let recommendations: Vec<&str> = hits["data"]
        .as_array()
        .ok_or("rows")?
        .iter()
        .filter_map(|h| h["recommendation"].as_str())
        .collect();
    assert!(recommendations.contains(&"block"), "{hits}");
    assert!(recommendations.contains(&"log"), "{hits}");

    // The preview counts the blockable hit, and only that one.
    let change = json!({ "family": "sql_injection", "mode": "enforce", "rollout_bps": 10000, "sites": [code] });
    let (status, body) = answer(
        preview(
            State(Arc::clone(&state)),
            Extension(admin("tuner")),
            Json(serde_json::from_value::<PreviewRequest>(
                json!({ "change": change, "hours": 1 }),
            )?),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let report = &body["data"]["report"];
    assert_eq!(report["rows"], 2, "{body}");
    assert_eq!(report["transitions"]["log->block"], 1, "{body}");
    assert_eq!(report["groups"][0]["to_block"], 1, "{body}");

    // Staged: the blockable request is refused at once, the other is logged.
    let (status, body) = answer(
        stage(
            State(Arc::clone(&state)),
            Extension(admin("tuner")),
            Json(serde_json::from_value::<StageRequest>(json!({
                "family": "sql_injection", "mode": "enforce", "rollout_bps": 10000,
                "sites": [code], "reason": "shadow hits reviewed"
            }))?),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        post_form(&engine, &site, 3, BLOCKABLE).await,
        "the staged enforce blocks it"
    );
    assert!(
        !post_form(&engine, &site, 4, LOG_ONLY).await,
        "a hit scored for logging is not blocked"
    );
    let hits = wait_for_hits(&state, &code, 4).await?;
    let enforced = hits["data"]
        .as_array()
        .ok_or("rows")?
        .iter()
        .filter(|h| h["outcome"] == "enforced")
        .count();
    assert_eq!(enforced, 1, "{hits}");
    Ok(())
}
