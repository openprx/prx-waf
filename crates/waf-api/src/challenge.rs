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
            "challenge": stored,
            "secret_configured": !state.engine.challenge_keyring().is_ephemeral(),
        },
    })))
}

/// `PUT /api/challenge/{host_code}` with a [`ChallengeConfig`] (missing
/// fields take their defaults; unknown fields are refused).
pub async fn put_challenge(
    State(state): State<Arc<AppState>>,
    Path(host_code): Path<String>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let config: ChallengeConfig =
        serde_json::from_value(body).map_err(|e| ApiError::BadRequest(format!("invalid challenge settings: {e}")))?;
    config.validate().map_err(ApiError::Unprocessable)?;
    let host = state
        .db
        .get_host_by_code(&host_code)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("site {host_code} not found")))?;
    let document = if config.is_default() {
        None
    } else {
        Some(serde_json::to_value(&config).map_err(|e| ApiError::Internal(e.into()))?)
    };
    state
        .db
        .set_host_challenge(&host.code, document.as_ref())
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("site {host_code} not found")))?;
    let runtime = apply_site(&state, &host.code).await;
    Ok(Json(json!({
        "success": true,
        "data": { "host_code": host.code, "challenge": config, "runtime": runtime },
    })))
}
