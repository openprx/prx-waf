//! Rate-limit policies per route template and verified identity (B06).
//!
//! `GET /api/rate-limits/{host_code}` answers a site's policies with every
//! secret masked; `PUT` replaces them. Both are admin-only: the policies tell
//! where the limits are and the identity list carries key digests.
//!
//! A write is validated by compiling it as the engine does, stores API keys
//! as SHA-256 digests (a plaintext `key` is never stored), keeps a stored
//! secret where the write sends the mask back, and is applied to the live
//! site (and published to the cluster) like any site write.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use serde_json::{Value, json};
use waf_common::rate_limit::RateLimitConfig;
use waf_engine::checks::rate_limit::CompiledRateLimits;

use crate::error::{ApiError, ApiResult};
use crate::handlers::{apply_site, stored_rate_limit};
use crate::state::AppState;

/// `GET /api/rate-limits/{host_code}`.
pub async fn get_rate_limits(
    State(state): State<Arc<AppState>>,
    Path(host_code): Path<String>,
) -> ApiResult<Json<Value>> {
    let host = state
        .db
        .get_host_by_code(&host_code)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("site {host_code} not found")))?;
    let stored = stored_rate_limit(&host.code, host.rate_limit_json.as_ref());
    Ok(Json(json!({
        "success": true,
        "data": { "host_code": host.code, "rate_limit": stored.masked() },
    })))
}

/// `PUT /api/rate-limits/{host_code}` with a [`RateLimitConfig`].
pub async fn put_rate_limits(
    State(state): State<Arc<AppState>>,
    Path(host_code): Path<String>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let mut config: RateLimitConfig =
        serde_json::from_value(body).map_err(|e| ApiError::BadRequest(format!("invalid rate-limit config: {e}")))?;
    let host = state
        .db
        .get_host_by_code(&host_code)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("site {host_code} not found")))?;
    let stored = stored_rate_limit(&host.code, host.rate_limit_json.as_ref());
    config.resolve_for_storage(&stored).map_err(ApiError::Unprocessable)?;
    CompiledRateLimits::compile(&config).map_err(ApiError::Unprocessable)?;
    let document = if config.is_empty() {
        None
    } else {
        Some(serde_json::to_value(&config).map_err(|e| ApiError::Internal(e.into()))?)
    };
    state
        .db
        .set_host_rate_limit(&host.code, document.as_ref())
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("site {host_code} not found")))?;
    let runtime = apply_site(&state, &host.code).await;
    Ok(Json(json!({
        "success": true,
        "data": { "host_code": host.code, "rate_limit": config.masked(), "runtime": runtime },
    })))
}
