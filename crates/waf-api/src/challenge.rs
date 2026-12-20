//! Per-site interactive challenge settings (B07).
//!
//! `GET /api/challenge/{host_code}` answers a site's settings (the defaults
//! when it stores none); `PUT` replaces them. Admin-only like every site
//! write. A write is validated before it is stored, stored as no document
//! when it equals the defaults, and applied to the live site (and published
//! to the cluster) like any site write. The signing secret is not a site
//! setting and is never answered.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use serde_json::{Value, json};
use waf_common::challenge::ChallengeConfig;

use crate::error::{ApiError, ApiResult};
use crate::handlers::{apply_site, stored_challenge};
use crate::state::AppState;

/// `GET /api/challenge/{host_code}`.
pub async fn get_challenge(
    State(state): State<Arc<AppState>>,
    Path(host_code): Path<String>,
) -> ApiResult<Json<Value>> {
    let host = state
        .db
        .get_host_by_code(&host_code)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("site {host_code} not found")))?;
    let stored = stored_challenge(&host.code, host.challenge_json.as_ref());
    Ok(Json(json!({
        "success": true,
        "data": {
            "host_code": host.code,
            "version": host.version,
            "challenge": stored,
            "secret_configured": !state.engine.challenge_keyring().is_ephemeral(),
        },
    })))
}

/// `GET /api/challenge/{host_code}/stats` — live per-site challenge counters.
pub async fn get_challenge_stats(
    State(state): State<Arc<AppState>>,
    Path(host_code): Path<String>,
) -> ApiResult<Json<Value>> {
    let counters = state.engine.challenge_stats(&host_code);
    Ok(Json(json!({
        "success": true,
        "data": {
            "host_code": host_code,
            "stats": counters,
        },
    })))
}

/// `PUT /api/challenge/{host_code}` with a [`ChallengeConfig`] (missing
/// fields take their defaults; unknown fields are refused; optional
/// `expected_version` enforces optimistic concurrency).
pub async fn put_challenge(
    State(state): State<Arc<AppState>>,
    Path(host_code): Path<String>,
    Json(mut body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let expected_version = body
        .as_object_mut()
        .and_then(|obj| obj.remove("expected_version"))
        .and_then(|v| v.as_i64());
    let config: ChallengeConfig =
        serde_json::from_value(body).map_err(|e| ApiError::BadRequest(format!("invalid challenge settings: {e}")))?;
    config.validate().map_err(ApiError::Unprocessable)?;
    let host = state
        .db
        .get_host_by_code(&host_code)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("site {host_code} not found")))?;
    if let Some(expected) = expected_version
        && expected != host.version
    {
        return Err(ApiError::VersionConflict(waf_common::operations::VersionConflict {
            resource_kind: "challenge".to_owned(),
            resource_id: host.code.clone(),
            expected_version: expected,
            current_version: host.version,
            current_digest: None,
            message: format!("site {} is at version {}, not {expected}", host.code, host.version),
        }));
    }
    let document = if config.is_default() {
        None
    } else {
        Some(serde_json::to_value(&config).map_err(|e| ApiError::Internal(e.into()))?)
    };
    let updated = state
        .db
        .set_host_challenge(&host.code, document.as_ref())
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("site {host_code} not found")))?;
    let runtime = apply_site(&state, &host.code).await;
    Ok(Json(json!({
        "success": true,
        "data": {
            "host_code": host.code,
            "version": updated.version,
            "challenge": config,
            "runtime": runtime,
        },
    })))
}
