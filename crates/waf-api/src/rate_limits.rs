//! Rate-limit policies per route template and verified identity (B06).
//!
//! `GET /api/rate-limits/{host_code}` answers a site's policies with every
//! secret masked; `PUT` replaces them. Both are admin-only: the policies tell
//! where the limits are and the identity list carries key digests.
//! `GET /api/rate-limits` lists the sites whose policies can be read, each
//! with its source.
//!
//! A site has one of two sources. A database site (the admin API's `hosts`
//! table) is `"source": "database"` and can be written. A site defined in the
//! config file (`[[hosts]]` with `[hosts.rate_limit]`) is
//! `"source": "config_file"` and `"read_only": true`: its policies are read
//! from the running site and a write is refused with `409`, because the
//! config file is what defines them (a write could not outlive a restart).
//!
//! A write is validated by compiling it as the engine does, stores API keys
//! as SHA-256 digests (a plaintext `key` is never stored), keeps a stored
//! secret where the write sends the mask back, and is applied to the live
//! site (and published to the cluster) like any site write.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::{Extension, Json};
use serde_json::{Value, json};
use waf_common::rate_limit::RateLimitConfig;
use waf_engine::checks::rate_limit::CompiledRateLimits;

use crate::authz::Access;
use crate::error::{ApiError, ApiResult};
use crate::handlers::{apply_site, stored_rate_limit};
use crate::state::AppState;

/// `source` of a site stored in the database.
const SOURCE_DATABASE: &str = "database";
/// `source` of a site defined in the config file.
const SOURCE_CONFIG_FILE: &str = "config_file";

/// The `409` answer to a write to the policies of config-file site `code`.
fn config_file_refusal(code: &str) -> ApiError {
    ApiError::Conflict(format!(
        "site {code} is defined in the config file, so its rate-limit policies are read-only here; change \
         [hosts.rate_limit] of its [[hosts]] entry in the config file and restart"
    ))
}

/// `GET /api/rate-limits`: every site whose policies the caller may read,
/// database sites first, each with `source` and `read_only`.
pub async fn list_rate_limit_sites(
    State(state): State<Arc<AppState>>,
    Extension(access): Extension<Access>,
) -> ApiResult<Json<Value>> {
    let filter = access.sites();
    let mut data = Vec::new();
    for host in state.db.list_hosts().await? {
        if filter.allows(&host.code) {
            data.push(json!({
                "host_code": host.code,
                "host": host.host,
                "port": host.port,
                "source": SOURCE_DATABASE,
                "read_only": false,
            }));
        }
    }
    let mut config_sites = state.sites.config_sites();
    config_sites.sort_by(|a, b| (&a.host, a.port).cmp(&(&b.host, b.port)));
    for site in config_sites {
        if filter.allows(&site.code) {
            data.push(json!({
                "host_code": site.code,
                "host": site.host,
                "port": site.port,
                "source": SOURCE_CONFIG_FILE,
                "read_only": true,
            }));
        }
    }
    Ok(Json(json!({ "success": true, "data": data })))
}

/// `GET /api/rate-limits/{host_code}`.
pub async fn get_rate_limits(
    State(state): State<Arc<AppState>>,
    Path(host_code): Path<String>,
) -> ApiResult<Json<Value>> {
    if let Some(host) = state.db.get_host_by_code(&host_code).await? {
        let stored = stored_rate_limit(&host.code, host.rate_limit_json.as_ref());
        return Ok(Json(json!({
            "success": true,
            "data": {
                "host_code": host.code,
                "rate_limit": stored.masked(),
                "source": SOURCE_DATABASE,
                "read_only": false,
            },
        })));
    }
    let site = state
        .sites
        .config_site(&host_code)
        .ok_or_else(|| ApiError::NotFound(format!("site {host_code} not found")))?;
    Ok(Json(json!({
        "success": true,
        "data": {
            "host_code": site.code,
            "rate_limit": site.rate_limit.masked(),
            "source": SOURCE_CONFIG_FILE,
            "read_only": true,
        },
    })))
}

/// `PUT /api/rate-limits/{host_code}` with a [`RateLimitConfig`]. A
/// config-file site is refused with `409` before the body is read.
pub async fn put_rate_limits(
    State(state): State<Arc<AppState>>,
    Path(host_code): Path<String>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let Some(host) = state.db.get_host_by_code(&host_code).await? else {
        if state.sites.config_site(&host_code).is_some() {
            return Err(config_file_refusal(&host_code));
        }
        return Err(ApiError::NotFound(format!("site {host_code} not found")));
    };
    let mut config: RateLimitConfig =
        serde_json::from_value(body).map_err(|e| ApiError::BadRequest(format!("invalid rate-limit config: {e}")))?;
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
        "data": {
            "host_code": host.code,
            "rate_limit": config.masked(),
            "source": SOURCE_DATABASE,
            "read_only": false,
            "runtime": runtime,
        },
    })))
}
