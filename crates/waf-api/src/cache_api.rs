//! Cache management API handlers.

use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
};
use serde_json::json;

use crate::state::AppState;

/// GET /api/cache/stats — cache hit/miss/eviction counters and byte usage
///
/// `bytes_used` / `max_bytes` are the real memory bound: `max_bytes` is
/// `cache.max_size_mb` converted to bytes and `bytes_used` is what the cache
/// currently holds against it (settled, not approximate — see
/// `ResponseCache::usage`). `oversize_rejects` counts responses refused for
/// exceeding `max_entry_bytes`.
pub async fn cache_stats(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let snap = state.cache.stats();
    let (count, bytes_used) = state.cache.usage().await;
    (
        StatusCode::OK,
        Json(json!({
            "hits": snap.hits,
            "misses": snap.misses,
            "evictions": snap.evictions,
            "stores": snap.stores,
            "oversize_rejects": snap.oversize_rejects,
            "entry_count": count,
            "bytes_used": bytes_used,
            "max_bytes": state.cache.max_bytes(),
            "max_entry_bytes": state.cache.max_entry_bytes(),
        })),
    )
        .into_response()
}

/// DELETE /api/cache — flush the entire cache
pub async fn cache_flush(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let receipt = state.cache.flush_with_receipt().await;
    let status = if receipt.status == "failed" {
        StatusCode::INTERNAL_SERVER_ERROR
    } else {
        StatusCode::OK
    };
    (
        status,
        Json(json!({
            "flushed": receipt.status != "failed",
            "operation_id": receipt.operation_id,
            "scope": receipt.scope,
            "target": receipt.target,
            "status": receipt.status,
            "evicted_entries": receipt.evicted_entries,
            "generation": receipt.generation,
            "error": receipt.error,
        })),
    )
        .into_response()
}

/// DELETE /api/cache/host/:host — flush all entries for a given host
pub async fn cache_flush_host(State(state): State<Arc<AppState>>, Path(host): Path<String>) -> impl IntoResponse {
    let receipt = state.cache.purge_host_with_receipt(&host).await;
    let status = if receipt.status == "failed" {
        StatusCode::INTERNAL_SERVER_ERROR
    } else {
        StatusCode::OK
    };
    (
        status,
        Json(json!({
            "flushed_host": host,
            "operation_id": receipt.operation_id,
            "scope": receipt.scope,
            "target": receipt.target,
            "status": receipt.status,
            "evicted_entries": receipt.evicted_entries,
            "generation": receipt.generation,
            "error": receipt.error,
        })),
    )
        .into_response()
}

/// `DELETE /api/cache/tenant/{tenant_id}` — flush all entries belonging to one tenant.
pub async fn cache_flush_tenant(
    State(state): State<Arc<AppState>>,
    Path(tenant_id): Path<String>,
) -> impl IntoResponse {
    let receipt = state.cache.flush_tenant_with_receipt(&tenant_id).await;
    let status = if receipt.status == "failed" {
        StatusCode::INTERNAL_SERVER_ERROR
    } else {
        StatusCode::OK
    };
    (
        status,
        Json(json!({
            "flushed_tenant": tenant_id,
            "operation_id": receipt.operation_id,
            "scope": receipt.scope,
            "target": receipt.target,
            "status": receipt.status,
            "evicted_entries": receipt.evicted_entries,
            "generation": receipt.generation,
            "error": receipt.error,
        })),
    )
        .into_response()
}

/// DELETE /api/cache/key — flush a specific cache key
///
/// Query param: `?key=<encoded-key>`
#[allow(clippy::implicit_hasher)]
pub async fn cache_flush_key(
    State(state): State<Arc<AppState>>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> impl IntoResponse {
    let key = match params.get("key") {
        Some(k) => k.clone(),
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "key query parameter required" })),
            )
                .into_response();
        }
    };
    let receipt = state.cache.purge_key_with_receipt(&key).await;
    let status = if receipt.status == "failed" {
        StatusCode::INTERNAL_SERVER_ERROR
    } else {
        StatusCode::OK
    };
    (
        status,
        Json(json!({
            "flushed_key": key,
            "operation_id": receipt.operation_id,
            "scope": receipt.scope,
            "target": receipt.target,
            "status": receipt.status,
            "evicted_entries": receipt.evicted_entries,
            "generation": receipt.generation,
            "error": receipt.error,
        })),
    )
        .into_response()
}
