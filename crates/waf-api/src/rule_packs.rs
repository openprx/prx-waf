//! Signed CRS rule packs through the admin API (B03).
//!
//! | Route | What it does |
//! |---|---|
//! | `GET /api/rule-packs` | the pack in force, the canary, installed packs, sources, history |
//! | `POST /api/rule-packs` | install an uploaded pack (`.tar` or `.tar.zst` body) |
//! | `POST /api/rule-packs/fetch` | install from an approved source (`{"source": name}` or `{"url": url}`) |
//! | `GET /api/rule-packs/{digest}` | an installed pack and its diff against the pack in force |
//! | `POST /api/rule-packs/{digest}/approve` | put it in force |
//! | `POST /api/rule-packs/{digest}/canary` | run it on `{"percent": n, "sites": [...]}` |
//! | `POST /api/rule-packs/canary/promote` · `/canary/abort` | approve or drop the canary |
//! | `POST /api/rule-packs/rollback` | put back the pack in force before the last approval |
//! | `POST /api/rule-packs/reload` | compile the pack in force again from disk |
//! | `POST /api/rule-packs/sources` · `DELETE …/sources/{name}` | approve or withdraw a source URL |
//!
//! Every write is admin-only, refused on a cluster worker (the Main is the
//! write entry), recorded by the audit middleware, and recorded again here
//! with the pack's digest, name and version and the acting administrator.
//! After a change the Main publishes the pack in force and the canary to its
//! workers, which verify the signature themselves. Without `[rule_packs]
//! store_dir` only `GET` and `reload` work; the rest answer 503.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::{info, warn};
use waf_common::config::NodeRole;
use waf_common::rule_packs::ApprovedSource;
use waf_engine::PolicyKind;
use waf_engine::cluster_policy::rule_pack_rules;
use waf_engine::rule_pack::live::CanarySplit;
use waf_engine::rule_pack::{PackError, RulePackManager};

use crate::auth::Claims;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

fn manager(state: &AppState) -> ApiResult<Arc<RulePackManager>> {
    state.engine.rule_pack_manager().ok_or_else(|| {
        ApiError::ServiceUnavailable(
            "installing rule packs is off: set [rule_packs] store_dir and trusted_keys".to_owned(),
        )
    })
}

fn api_error(e: PackError) -> ApiError {
    match e {
        PackError::NotFound(m) => ApiError::NotFound(m),
        PackError::Conflict(m) => ApiError::Conflict(m),
        PackError::Archive(_) | PackError::Invalid(_) => ApiError::BadRequest(e.to_string()),
        PackError::Manifest(_) | PackError::Signature(_) | PackError::Hash(_) | PackError::Compile(_) => {
            ApiError::Unprocessable(e.to_string())
        }
        PackError::Fetch(m) => ApiError::Upstream(anyhow::anyhow!(m)),
        PackError::Config(m) | PackError::Io(m) => ApiError::Internal(anyhow::anyhow!(m)),
    }
}

/// `sha256:<hex>` from either spelling in a path.
fn digest_of(raw: &str) -> String {
    if raw.starts_with("sha256:") {
        raw.to_owned()
    } else {
        format!("sha256:{raw}")
    }
}

/// One row in `audit_log` with what was done to which pack.
async fn audit(state: &AppState, claims: &Claims, action: &str, digest: Option<&str>, detail: Value) {
    if let Err(e) = state
        .db
        .create_audit_log(
            Some(&claims.username),
            action,
            Some("rule_pack"),
            digest,
            Some(detail),
            None,
        )
        .await
    {
        warn!(action, "audit_log write failed: {e}");
    }
}

/// Publish the pack in force and the canary to the cluster (Main only).
pub async fn publish_rule_pack(state: &AppState) {
    let (Some(node), Some(manager)) = (state.cluster_state.as_ref(), state.engine.rule_pack_manager()) else {
        return;
    };
    let rules = match manager.cluster_state().await {
        Ok((active, canary)) => match rule_pack_rules(&active, canary.as_ref()) {
            Ok(rules) => rules,
            Err(e) => {
                warn!("Cannot encode the rule pack for the cluster: {e}");
                return;
            }
        },
        Err(e) => {
            warn!("Cannot read the rule pack to publish it to the cluster: {e}");
            return;
        }
    };
    node.set_local_main_kind(PolicyKind::RulePack, rules.clone());
    if node.current_role().await == NodeRole::Main
        && let Some(generation) = node.replace_policy_kind(PolicyKind::RulePack, rules).await
    {
        info!(generation, "Published the CRS rule pack to the cluster");
    }
}

/// `GET /api/rule-packs`.
pub async fn list_rule_packs(State(state): State<Arc<AppState>>) -> ApiResult<Json<Value>> {
    let active = state.engine.crs_active();
    let Some(manager) = state.engine.rule_pack_manager() else {
        let (evaluations, detections) = active.counters();
        return Ok(Json(json!({
            "success": true,
            "data": {
                "enabled": false,
                "active": {
                    "digest": active.digest,
                    "origin": "config",
                    "request_rules": active.check.request_rule_count(),
                    "response_rules": active.check.response_rule_count(),
                    "evaluations": evaluations,
                    "detections": detections,
                },
            },
        })));
    };
    let view = manager.view(&state.engine).await;
    let mut data = serde_json::to_value(&view).map_err(|e| ApiError::Internal(e.into()))?;
    if let Some(map) = data.as_object_mut() {
        map.insert("enabled".to_owned(), json!(true));
    }
    Ok(Json(json!({ "success": true, "data": data })))
}

/// `POST /api/rule-packs` with the archive as the body.
pub async fn upload_rule_pack(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let manager = manager(&state)?;
    let report = manager
        .stage_archive(&state.engine, &body, "upload", &claims.username)
        .await
        .map_err(api_error)?;
    audit(
        &state,
        &claims,
        "rule_pack.install",
        Some(&report.pack.digest),
        json!({ "name": report.pack.name, "version": report.pack.version, "signer": report.pack.signer, "origin": "upload" }),
    )
    .await;
    Ok(Json(json!({ "success": true, "data": report })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchRequest {
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
}

/// `POST /api/rule-packs/fetch`.
pub async fn fetch_rule_pack(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Json(request): Json<FetchRequest>,
) -> ApiResult<Json<Value>> {
    let manager = manager(&state)?;
    let report = match (request.source.as_deref(), request.url.as_deref()) {
        (Some(name), None) => manager.stage_source(&state.engine, name, &claims.username).await,
        (None, Some(url)) => manager.stage_url(&state.engine, url, &claims.username).await,
        _ => return Err(ApiError::BadRequest("give exactly one of source and url".to_owned())),
    }
    .map_err(api_error)?;
    audit(
        &state,
        &claims,
        "rule_pack.install",
        Some(&report.pack.digest),
        json!({ "name": report.pack.name, "version": report.pack.version, "signer": report.pack.signer, "origin": report.pack.origin }),
    )
    .await;
    Ok(Json(json!({ "success": true, "data": report })))
}

/// `GET /api/rule-packs/{digest}`.
pub async fn get_rule_pack(State(state): State<Arc<AppState>>, Path(digest): Path<String>) -> ApiResult<Json<Value>> {
    let manager = manager(&state)?;
    let (pack, diff) = manager
        .diff_of(&state.engine, &digest_of(&digest))
        .await
        .map_err(api_error)?;
    Ok(Json(json!({ "success": true, "data": { "pack": pack, "diff": diff } })))
}

/// `POST /api/rule-packs/{digest}/approve`.
pub async fn approve_rule_pack(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(digest): Path<String>,
) -> ApiResult<Json<Value>> {
    let manager = manager(&state)?;
    let digest = digest_of(&digest);
    let report = manager
        .approve(&state.engine, &digest, &claims.username)
        .await
        .map_err(api_error)?;
    audit(
        &state,
        &claims,
        "rule_pack.approve",
        Some(&digest),
        json!({ "previous": report.previous }),
    )
    .await;
    publish_rule_pack(&state).await;
    Ok(Json(json!({ "success": true, "data": report })))
}

/// `POST /api/rule-packs/{digest}/canary`.
pub async fn canary_rule_pack(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(digest): Path<String>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let split: CanarySplit =
        serde_json::from_value(body).map_err(|e| ApiError::BadRequest(format!("invalid canary: {e}")))?;
    let manager = manager(&state)?;
    let digest = digest_of(&digest);
    let report = manager
        .start_canary(&state.engine, &digest, split.clone(), &claims.username)
        .await
        .map_err(api_error)?;
    audit(
        &state,
        &claims,
        "rule_pack.canary",
        Some(&digest),
        json!({ "split": split }),
    )
    .await;
    publish_rule_pack(&state).await;
    Ok(Json(json!({ "success": true, "data": report })))
}

/// `POST /api/rule-packs/canary/promote`.
pub async fn promote_canary(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
) -> ApiResult<Json<Value>> {
    let manager = manager(&state)?;
    let report = manager
        .promote(&state.engine, &claims.username)
        .await
        .map_err(api_error)?;
    audit(
        &state,
        &claims,
        "rule_pack.promote",
        report.active.as_deref(),
        json!({ "previous": report.previous }),
    )
    .await;
    publish_rule_pack(&state).await;
    Ok(Json(json!({ "success": true, "data": report })))
}

/// `POST /api/rule-packs/canary/abort`.
pub async fn abort_canary(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
) -> ApiResult<Json<Value>> {
    let manager = manager(&state)?;
    let report = manager
        .abort(&state.engine, &claims.username)
        .await
        .map_err(api_error)?;
    audit(&state, &claims, "rule_pack.abort", report.active.as_deref(), json!({})).await;
    publish_rule_pack(&state).await;
    Ok(Json(json!({ "success": true, "data": report })))
}

/// `POST /api/rule-packs/rollback`.
pub async fn rollback_rule_pack(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
) -> ApiResult<Json<Value>> {
    let manager = manager(&state)?;
    let report = manager
        .rollback(&state.engine, &claims.username)
        .await
        .map_err(api_error)?;
    audit(
        &state,
        &claims,
        "rule_pack.rollback",
        report.active.as_deref(),
        json!({ "from": report.previous, "to": report.active }),
    )
    .await;
    publish_rule_pack(&state).await;
    Ok(Json(json!({ "success": true, "data": report })))
}

/// `POST /api/rule-packs/reload`: also without a store, for the
/// `[owasp] rules_dir` pack.
pub async fn reload_rule_pack(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
) -> ApiResult<Json<Value>> {
    let report = match state.engine.rule_pack_manager() {
        Some(manager) => manager.reload(&state.engine, &claims.username).await,
        None => waf_engine::rule_pack::reload_base(&state.engine).await,
    }
    .map_err(api_error)?;
    let active = state.engine.crs_active();
    audit(&state, &claims, "rule_pack.reload", active.digest.as_deref(), json!({})).await;
    publish_rule_pack(&state).await;
    Ok(Json(json!({
        "success": true,
        "data": {
            "report": report,
            "digest": active.digest,
            "request_rules": active.check.request_rule_count(),
            "response_rules": active.check.response_rule_count(),
        },
    })))
}

/// `POST /api/rule-packs/sources` with `{"name": …, "url": …}`.
pub async fn add_rule_pack_source(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let source: ApprovedSource =
        serde_json::from_value(body).map_err(|e| ApiError::BadRequest(format!("invalid source: {e}")))?;
    let manager = manager(&state)?;
    manager
        .add_source(source.clone(), &claims.username)
        .await
        .map_err(api_error)?;
    audit(
        &state,
        &claims,
        "rule_pack.source_add",
        None,
        json!({ "name": source.name, "url": source.url }),
    )
    .await;
    Ok(Json(json!({ "success": true, "data": source })))
}

/// `GET /api/rule-packs/sources`.
pub async fn list_rule_pack_sources(State(state): State<Arc<AppState>>) -> ApiResult<Json<Value>> {
    let Some(manager) = state.engine.rule_pack_manager() else {
        return Ok(Json(json!({
            "success": true,
            "data": {
                "enabled": false,
                "sources": [],
            }
        })));
    };
    let sources = manager.sources().await;
    Ok(Json(json!({
        "success": true,
        "data": {
            "enabled": true,
            "sources": sources,
        }
    })))
}

/// `DELETE /api/rule-packs/sources/{name}`.
pub async fn remove_rule_pack_source(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(name): Path<String>,
) -> ApiResult<Json<Value>> {
    let manager = manager(&state)?;
    manager
        .remove_source(&name, &claims.username)
        .await
        .map_err(api_error)?;
    audit(
        &state,
        &claims,
        "rule_pack.source_remove",
        None,
        json!({ "name": name }),
    )
    .await;
    Ok(Json(json!({ "success": true })))
}
