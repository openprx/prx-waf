//! WASM Plugin API handlers.
//!
//! Plugins are compiled and link-verified against the sandboxed host ABI before
//! being persisted, loaded immediately into the live `PluginManager`, and
//! executed on the request path after mandatory platform checks.

use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
};
use data_encoding::BASE64;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;
use waf_common::features::WASM_PLUGINS;
use waf_engine::plugins::{
    DEFAULT_MAX_EXEC_MS, DEFAULT_MAX_MEMORY_BYTES, LoadPluginParams, PluginFailurePolicy, wasm_sha256,
};
use waf_storage::models::CreateWasmPlugin;

use crate::error::{ApiError, ApiResult};
use crate::feature_status;
use crate::state::AppState;

/// Body limit of the plugin upload route (16 MiB plus JSON/base64 overhead).
pub const WASM_UPLOAD_MAX: usize = 16 * 1024 * 1024;

/// GET /api/plugins — list all plugins with live sandbox stats.
pub async fn list_plugins(State(state): State<Arc<AppState>>) -> ApiResult<Json<Value>> {
    let rows = state.db.list_wasm_plugins().await?;
    let live = state.plugin_manager.list().await;
    let list: Vec<Value> = rows
        .iter()
        .map(|r| {
            let live_info = live.iter().find(|p| p.id == r.id);
            json!({
                "id": r.id,
                "tenant_id": r.tenant_id,
                "name": r.name,
                "version": r.version,
                "description": r.description,
                "author": r.author,
                "enabled": r.enabled,
                "host_codes": r.host_codes,
                "failure_policy": r.failure_policy,
                "max_memory_bytes": r.max_memory_bytes,
                "max_exec_ms": r.max_exec_ms,
                "sha256": r.sha256,
                "revision": r.revision,
                "config_json": r.config_json,
                "created_at": r.created_at,
                "updated_at": r.updated_at,
                "wasm_size": r.wasm_binary.len(),
                "loaded": live_info.is_some(),
                "applied_to_traffic": r.enabled && live_info.is_some(),
                "stats": live_info.map(|p| &p.stats),
            })
        })
        .collect();
    Ok(Json(json!({
        "plugins": list,
        "applied_to_traffic": true,
        "feature": feature_status::status_json(WASM_PLUGINS),
    })))
}

#[derive(Debug, Deserialize)]
pub struct UploadPluginRequest {
    pub name: String,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub author: Option<String>,
    /// Base64-encoded compiled `.wasm` binary.
    pub wasm_base64: String,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub host_codes: Vec<String>,
    #[serde(default)]
    pub failure_policy: Option<String>,
    #[serde(default)]
    pub max_memory_bytes: Option<i64>,
    #[serde(default)]
    pub max_exec_ms: Option<i32>,
    #[serde(default)]
    pub config_json: Option<Value>,
}

/// POST /api/plugins — compile-verify, store, and load a sandboxed WASM plugin.
pub async fn upload_plugin(
    State(state): State<Arc<AppState>>,
    Json(req): Json<UploadPluginRequest>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let name = req.name.trim();
    if name.is_empty() || name.len() > 128 {
        return Err(ApiError::BadRequest(
            "plugin name must be 1 to 128 characters".to_owned(),
        ));
    }
    let wasm_binary = BASE64
        .decode(req.wasm_base64.trim().as_bytes())
        .map_err(|e| ApiError::BadRequest(format!("invalid wasm_base64: {e}")))?;
    if wasm_binary.len() < 8 || wasm_binary.len() > WASM_UPLOAD_MAX {
        return Err(ApiError::BadRequest(format!(
            "WASM binary size must be 8..={WASM_UPLOAD_MAX} bytes"
        )));
    }
    let failure_policy = match req.failure_policy.as_deref() {
        None | Some("") => PluginFailurePolicy::FailOpen,
        Some(raw) => PluginFailurePolicy::parse(raw)
            .ok_or_else(|| ApiError::Unprocessable(format!("invalid failure_policy '{raw}'")))?,
    };
    let max_memory_bytes = req
        .max_memory_bytes
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(DEFAULT_MAX_MEMORY_BYTES);
    let max_exec_ms = req
        .max_exec_ms
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(DEFAULT_MAX_EXEC_MS);
    let enabled = req.enabled.unwrap_or(true);
    let version = req.version.clone().unwrap_or_else(|| "1.0.0".to_owned());
    let sha256 = wasm_sha256(&wasm_binary);

    // Pre-compile and verify imports before writing anything to the database.
    let probe_id = Uuid::new_v4();
    let probe_params = LoadPluginParams {
        id: probe_id,
        name: name.to_owned(),
        version: version.clone(),
        description: req.description.clone().unwrap_or_default(),
        author: req.author.clone().unwrap_or_default(),
        enabled,
        host_codes: req.host_codes.clone(),
        failure_policy,
        max_memory_bytes,
        max_exec_ms,
        revision: 1,
        wasm_bytes: &wasm_binary,
    };
    waf_engine::plugins::WasmPlugin::from_params(&probe_params)
        .map_err(|e| ApiError::Unprocessable(format!("WASM module validation failed: {e:#}")))?;

    let row = state
        .db
        .create_wasm_plugin(CreateWasmPlugin {
            name: name.to_owned(),
            version: Some(version),
            description: req.description,
            author: req.author,
            wasm_binary: wasm_binary.clone(),
            enabled: Some(enabled),
            config_json: req.config_json,
            host_codes: req.host_codes.clone(),
            failure_policy: Some(failure_policy.as_str().to_owned()),
            max_memory_bytes: i64::try_from(max_memory_bytes).ok(),
            max_exec_ms: i32::try_from(max_exec_ms).ok(),
            sha256: Some(sha256.clone()),
        })
        .await?;

    let info = state
        .plugin_manager
        .load(LoadPluginParams {
            id: row.id,
            name: row.name.clone(),
            version: row.version.clone(),
            description: row.description.clone().unwrap_or_default(),
            author: row.author.clone().unwrap_or_default(),
            enabled: row.enabled,
            host_codes: row.host_codes.clone(),
            failure_policy,
            max_memory_bytes,
            max_exec_ms,
            revision: row.revision,
            wasm_bytes: &wasm_binary,
        })
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("failed to activate plugin: {e:#}")))?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "success": true,
            "data": info,
            "applied_to_traffic": row.enabled,
        })),
    ))
}

#[derive(Debug, Deserialize)]
pub struct UpdatePluginPolicyRequest {
    #[serde(default)]
    pub host_codes: Vec<String>,
    #[serde(default)]
    pub failure_policy: Option<String>,
    #[serde(default)]
    pub max_memory_bytes: Option<i64>,
    #[serde(default)]
    pub max_exec_ms: Option<i32>,
}

/// PUT /api/plugins/:id — update site bindings and sandbox limits.
pub async fn update_plugin(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdatePluginPolicyRequest>,
) -> ApiResult<Json<Value>> {
    let existing = state
        .db
        .get_wasm_plugin(id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("plugin {id} not found")))?;
    let failure_policy = match req.failure_policy.as_deref() {
        None | Some("") => PluginFailurePolicy::parse(&existing.failure_policy).unwrap_or_default(),
        Some(raw) => PluginFailurePolicy::parse(raw)
            .ok_or_else(|| ApiError::Unprocessable(format!("invalid failure_policy '{raw}'")))?,
    };
    let max_memory = req.max_memory_bytes.unwrap_or(existing.max_memory_bytes);
    let max_exec = req.max_exec_ms.unwrap_or(existing.max_exec_ms);
    let updated = state
        .db
        .update_wasm_plugin_policy(id, &req.host_codes, failure_policy.as_str(), max_memory, max_exec)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("plugin {id} not found")))?;

    let mem_usize = usize::try_from(updated.max_memory_bytes).unwrap_or(DEFAULT_MAX_MEMORY_BYTES);
    let exec_u32 = u32::try_from(updated.max_exec_ms).unwrap_or(DEFAULT_MAX_EXEC_MS);
    if !state
        .plugin_manager
        .update_policy(
            id,
            updated.host_codes.clone(),
            failure_policy,
            mem_usize,
            exec_u32,
            updated.revision,
        )
        .await
    {
        let _ = state
            .plugin_manager
            .load(LoadPluginParams {
                id: updated.id,
                name: updated.name.clone(),
                version: updated.version.clone(),
                description: updated.description.clone().unwrap_or_default(),
                author: updated.author.clone().unwrap_or_default(),
                enabled: updated.enabled,
                host_codes: updated.host_codes.clone(),
                failure_policy,
                max_memory_bytes: mem_usize,
                max_exec_ms: exec_u32,
                revision: updated.revision,
                wasm_bytes: &updated.wasm_binary,
            })
            .await;
    }

    Ok(Json(json!({
        "success": true,
        "data": {
            "id": updated.id,
            "name": updated.name,
            "host_codes": updated.host_codes,
            "failure_policy": updated.failure_policy,
            "max_memory_bytes": updated.max_memory_bytes,
            "max_exec_ms": updated.max_exec_ms,
            "revision": updated.revision,
            "enabled": updated.enabled,
        }
    })))
}

/// DELETE /api/plugins/:id — remove a plugin.
pub async fn delete_plugin(State(state): State<Arc<AppState>>, Path(id): Path<Uuid>) -> impl IntoResponse {
    state.plugin_manager.unload(id).await;
    match state.db.delete_wasm_plugin(id).await {
        Ok(true) => (StatusCode::NO_CONTENT).into_response(),
        Ok(false) => (StatusCode::NOT_FOUND, Json(json!({ "error": "plugin not found" }))).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "failed to delete plugin");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "Internal server error" })),
            )
                .into_response()
        }
    }
}

/// POST /api/plugins/:id/enable — enable a stored plugin on live traffic.
pub async fn enable_plugin(State(state): State<Arc<AppState>>, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    let row = state
        .db
        .get_wasm_plugin(id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("plugin {id} not found")))?;
    if !state.plugin_manager.set_enabled(id, true).await {
        let failure_policy = PluginFailurePolicy::parse(&row.failure_policy).unwrap_or_default();
        let mem_usize = usize::try_from(row.max_memory_bytes).unwrap_or(DEFAULT_MAX_MEMORY_BYTES);
        let exec_u32 = u32::try_from(row.max_exec_ms).unwrap_or(DEFAULT_MAX_EXEC_MS);
        state
            .plugin_manager
            .load(LoadPluginParams {
                id: row.id,
                name: row.name.clone(),
                version: row.version.clone(),
                description: row.description.clone().unwrap_or_default(),
                author: row.author.clone().unwrap_or_default(),
                enabled: true,
                host_codes: row.host_codes.clone(),
                failure_policy,
                max_memory_bytes: mem_usize,
                max_exec_ms: exec_u32,
                revision: row.revision,
                wasm_bytes: &row.wasm_binary,
            })
            .await
            .map_err(|e| ApiError::Unprocessable(format!("WASM module failed to load: {e:#}")))?;
    }
    state.db.set_wasm_plugin_enabled(id, true).await?;
    Ok(Json(json!({
        "success": true,
        "enabled": true,
        "applied_to_traffic": true,
    })))
}

/// POST /api/plugins/:id/disable — disable a plugin immediately on live traffic.
pub async fn disable_plugin(State(state): State<Arc<AppState>>, Path(id): Path<Uuid>) -> impl IntoResponse {
    state.plugin_manager.set_enabled(id, false).await;
    match state.db.set_wasm_plugin_enabled(id, false).await {
        Ok(true) => (
            StatusCode::OK,
            Json(json!({ "success": true, "enabled": false, "applied_to_traffic": false })),
        )
            .into_response(),
        Ok(false) => (StatusCode::NOT_FOUND, Json(json!({ "error": "plugin not found" }))).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "failed to update plugin state");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "Internal server error" })),
            )
                .into_response()
        }
    }
}
