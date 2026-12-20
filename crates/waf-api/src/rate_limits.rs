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
                "version": host.version,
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
            "version": Value::Null,
            "rate_limit": site.rate_limit.masked(),
            "source": SOURCE_CONFIG_FILE,
            "read_only": true,
        },
    })))
}

/// `PUT /api/rate-limits/{host_code}` with a [`RateLimitConfig`] (and optional
/// `expected_version` optimistic concurrency guard). A config-file site is
/// refused with `409` before the body is read.
pub async fn put_rate_limits(
    State(state): State<Arc<AppState>>,
    Path(host_code): Path<String>,
    Json(mut body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let Some(host) = state.db.get_host_by_code(&host_code).await? else {
        if state.sites.config_site(&host_code).is_some() {
            return Err(config_file_refusal(&host_code));
        }
        return Err(ApiError::NotFound(format!("site {host_code} not found")));
    };
    let expected_version = body
        .as_object_mut()
        .and_then(|obj| obj.remove("expected_version"))
        .and_then(|v| v.as_i64());
    if let Some(expected) = expected_version
        && expected != host.version
    {
        return Err(ApiError::VersionConflict(waf_common::operations::VersionConflict {
            resource_kind: "rate_limit".to_owned(),
            resource_id: host.code.clone(),
            expected_version: expected,
            current_version: host.version,
            current_digest: None,
            message: format!("site {} is at version {}, not {expected}", host.code, host.version),
        }));
    }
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
    let updated = state
        .db
        .set_host_rate_limit(&host.code, document.as_ref())
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("site {host_code} not found")))?;
    let runtime = apply_site(&state, &host.code).await;
    Ok(Json(json!({
        "success": true,
        "data": {
            "host_code": host.code,
            "version": updated.version,
            "rate_limit": config.masked(),
            "source": SOURCE_DATABASE,
            "read_only": false,
            "runtime": runtime,
        },
    })))
}

#[derive(Debug, serde::Deserialize)]
pub struct RateLimitPreviewRequest {
    #[serde(default = "default_preview_method")]
    pub method: String,
    #[serde(default = "default_preview_path")]
    pub path: String,
    #[serde(default)]
    pub client_ip: Option<std::net::IpAddr>,
    #[serde(default)]
    pub headers: std::collections::HashMap<String, String>,
}

fn default_preview_method() -> String {
    "GET".to_owned()
}

fn default_preview_path() -> String {
    "/".to_owned()
}

/// `POST /api/rate-limits/{host_code}/preview` — non-mutating match and key
/// resolution preview against the site's active rate-limit policies.
pub async fn preview_rate_limits(
    State(state): State<Arc<AppState>>,
    Path(host_code): Path<String>,
    Json(req): Json<RateLimitPreviewRequest>,
) -> ApiResult<Json<Value>> {
    let host_config = state
        .router
        .list()
        .into_iter()
        .find(|h| h.code == host_code)
        .ok_or_else(|| ApiError::NotFound(format!("site {host_code} not found")))?;
    let headers: std::collections::HashMap<String, String> = req
        .headers
        .into_iter()
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v))
        .collect();
    let ctx = waf_common::RequestCtx {
        req_id: "rate-limit-preview".to_owned(),
        client_ip: req.client_ip.unwrap_or_else(|| std::net::IpAddr::from([192, 0, 2, 10])),
        client_port: 0,
        method: req.method.to_ascii_uppercase(),
        host: host_config.host.clone(),
        port: host_config.port,
        path: req.path,
        query: String::new(),
        headers,
        body_preview: axum::body::Bytes::new(),
        content_length: 0,
        is_tls: false,
        host_config,
        geo: None,
    };
    let preview = state.engine.preview_rate_limit(&ctx);
    Ok(Json(json!({ "success": true, "data": preview })))
}

/// `GET /api/cluster/quotas` — operational statistics for cluster-wide
/// distributed rate-limit quotas (or explicit standalone status).
pub async fn cluster_quota_status(State(state): State<Arc<AppState>>) -> ApiResult<Json<Value>> {
    let report = state
        .engine
        .cluster_quota_stats()
        .unwrap_or_else(|| waf_common::rate_limit::ClusterQuotaStats {
            mode: "standalone".to_owned(),
            node_id: "local".to_owned(),
            is_coordinator: true,
            active_nodes: 1,
            ..Default::default()
        });
    Ok(Json(json!({ "success": true, "data": report })))
}
