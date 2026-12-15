//! WASM Plugin API handlers.
//!
//! Plugins are experimental (A06): stored ones are compiled and listed, but the
//! gateway request path never calls them. Upload and enable are refused;
//! list, disable and delete keep working for stored plugins.

use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::json;
use uuid::Uuid;

use crate::feature_status;
use crate::state::AppState;
use waf_common::features::WASM_PLUGINS;

/// Body limit of the plugin upload route (16 MiB plus form overhead), kept so
/// an oversized upload is cut off before its refusal is sent.
pub const WASM_UPLOAD_MAX: usize = 16 * 1024 * 1024;

/// GET /api/plugins — list all plugins
pub async fn list_plugins(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    match state.db.list_wasm_plugins().await {
        Ok(rows) => {
            // Strip the binary from the listing response
            let list: Vec<serde_json::Value> = rows
                .iter()
                .map(|r| {
                    json!({
                        "id": r.id,
                        "name": r.name,
                        "version": r.version,
                        "description": r.description,
                        "author": r.author,
                        "enabled": r.enabled,
                        "config_json": r.config_json,
                        "created_at": r.created_at,
                        "updated_at": r.updated_at,
                        "wasm_size": r.wasm_binary.len(),
                        "applied_to_traffic": false,
                    })
                })
                .collect();
            // A06: plugins are compiled but never called on the request path;
            // the answer says so rather than letting `enabled` imply effect.
            (
                StatusCode::OK,
                Json(json!({
                    "plugins": list,
                    "applied_to_traffic": false,
                    "feature": feature_status::status_json(WASM_PLUGINS),
                })),
            )
                .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "failed to list plugins");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "Internal server error" })),
            )
                .into_response()
        }
    }
}

/// POST /api/plugins — refused (`422`) before anything is read or stored
/// (A06).
///
/// The gateway request path never calls a WASM plugin, so an upload would
/// store code that does nothing while the list showed it enabled. The
/// answer carries the feature's status and what to use instead. Plugins
/// stored by an earlier release stay listed and can be disabled or deleted.
pub async fn upload_plugin() -> Response {
    feature_status::refuse(WASM_PLUGINS, "Uploading a WASM plugin")
}

/// DELETE /api/plugins/:id — remove a plugin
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

/// POST /api/plugins/:id/enable — refused (`422`) while plugins do not run
/// on traffic (A06): enabling would claim an effect there is none of.
/// Disabling and deleting stay available for stored plugins.
pub async fn enable_plugin() -> Response {
    feature_status::refuse(WASM_PLUGINS, "Enabling a WASM plugin")
}

/// POST /api/plugins/:id/disable
pub async fn disable_plugin(State(state): State<Arc<AppState>>, Path(id): Path<Uuid>) -> impl IntoResponse {
    state.plugin_manager.set_enabled(id, false).await;
    match state.db.set_wasm_plugin_enabled(id, false).await {
        Ok(true) => (StatusCode::OK, Json(json!({ "enabled": false }))).into_response(),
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
