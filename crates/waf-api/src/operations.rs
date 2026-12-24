//! Unified change operation receipt endpoints (`GET /api/operations` and
//! `GET /api/operations/{id}`) plus shared helpers for idempotent writes,
//! optimistic version checks, and local-node receipt recording.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;
use waf_common::operations::{
    ChangeReceipt, DEFAULT_TENANT_ID, NodeReceipt, NodeStage, OperationStatus, VersionConflict, canonical_json_sha256,
};
use waf_storage::{NewChangeOperation, OperationFilter};

use crate::authz::{Access, SiteFilter};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

/// Header carrying a caller-supplied idempotency key for safe retries.
pub const IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";

/// Header naming the origin of a change (`ui`, `cli`, `gitops`, `api`, `acme`).
pub const OPERATION_SOURCE_HEADER: &str = "x-operation-source";

/// Extract and validate an optional `Idempotency-Key` header.
pub fn extract_idempotency_key(headers: &HeaderMap) -> ApiResult<Option<String>> {
    let Some(raw) = headers.get(IDEMPOTENCY_KEY_HEADER) else {
        return Ok(None);
    };
    let text = raw
        .to_str()
        .map_err(|_| ApiError::BadRequest("Idempotency-Key header must be valid ASCII".to_owned()))?
        .trim();
    if text.is_empty() {
        return Ok(None);
    }
    if text.len() > 128 {
        return Err(ApiError::BadRequest(
            "Idempotency-Key must be at most 128 characters".to_owned(),
        ));
    }
    Ok(Some(text.to_owned()))
}

/// Extract the change origin (`api` by default).
#[must_use]
pub fn extract_operation_source(headers: &HeaderMap) -> String {
    headers
        .get(OPERATION_SOURCE_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| {
            matches!(
                *s,
                "api" | "ui" | "cli" | "gitops" | "acme" | "cluster_sync" | "upgrade" | "recovery"
            )
        })
        .unwrap_or("api")
        .to_owned()
}

/// Check an optional caller-supplied `expected_version` against `current_version`.
pub fn ensure_expected_version(
    resource_kind: &str,
    resource_id: &str,
    expected_version: Option<i64>,
    current_version: i64,
    current_digest: Option<String>,
) -> ApiResult<()> {
    if let Some(expected) = expected_version
        && expected != current_version
    {
        return Err(ApiError::VersionConflict(VersionConflict {
            resource_kind: resource_kind.to_owned(),
            resource_id: resource_id.to_owned(),
            expected_version: expected,
            current_version,
            current_digest,
            message: format!(
                "{resource_kind} {resource_id} has version {current_version}, expected {expected}; reload before retrying"
            ),
        }));
    }
    Ok(())
}

/// Compute a deterministic SHA-256 digest binding an idempotency key to a
/// specific resource kind, action, target identifier, and request JSON payload.
#[must_use]
pub fn idempotency_request_digest(resource_kind: &str, action: &str, target_key: &str, request_body: &Value) -> String {
    canonical_json_sha256(&json!({
        "resource_kind": resource_kind,
        "action": action,
        "target_key": target_key,
        "body": request_body,
    }))
}

/// Replay a prior idempotent response or reject payload conflicts with `409 Conflict`.
///
/// When `idempotency_key` matches a previously persisted operation, verify the
/// request fingerprint matches; return the saved HTTP response on exact match,
/// or `409 Conflict` if the same key is reused with a different payload/target.
pub async fn check_idempotent_replay(
    state: &AppState,
    tenant_id: Uuid,
    idempotency_key: Option<&str>,
    resource_kind: &str,
    action: &str,
    target_key: &str,
    request_body: &Value,
) -> ApiResult<Option<Response>> {
    let Some(key) = idempotency_key else {
        return Ok(None);
    };
    let Some(existing) = state.db.find_operation_by_idempotency(tenant_id, key).await? else {
        return Ok(None);
    };
    let incoming_digest = idempotency_request_digest(resource_kind, action, target_key, request_body);
    let same_operation = existing.receipt.resource_kind == resource_kind
        && existing.receipt.action == action
        && existing.receipt.payload_digest.as_deref() == Some(incoming_digest.as_str());
    if !same_operation {
        return Err(ApiError::Conflict(format!(
            "Idempotency-Key '{key}' was already used with a different request payload or target"
        )));
    }
    let status = existing
        .response_status
        .and_then(|code| u16::try_from(code).ok())
        .and_then(|code| StatusCode::from_u16(code).ok())
        .unwrap_or(StatusCode::OK);
    let body = existing.response_body.unwrap_or_else(|| {
        json!({
            "success": true,
            "replayed": true,
            "operation": existing.receipt,
        })
    });
    Ok(Some((status, Json(body)).into_response()))
}

/// Context for recording a persisted change receipt and its local-node proof.
#[derive(Debug, Clone)]
pub struct RecordReceiptInput {
    pub idempotency_key: Option<String>,
    pub tenant_id: Uuid,
    pub host_code: Option<String>,
    pub resource_kind: String,
    pub resource_id: String,
    pub action: String,
    pub actor: Option<String>,
    pub source: String,
    pub parent_version: Option<i64>,
    pub expected_version: Option<i64>,
    pub target_version: Option<i64>,
    pub payload_value: Value,
    pub applied: bool,
    pub served: bool,
    pub shadowed: bool,
    pub effective_source: String,
    pub reason: Option<String>,
    pub recoverable_action: Option<String>,
}

/// Persist a change receipt and its local node observation, returning the
/// authoritative [`ChangeReceipt`].
#[allow(clippy::fn_params_excessive_bools)]
pub async fn record_change_receipt(state: &AppState, input: RecordReceiptInput) -> ApiResult<ChangeReceipt> {
    let digest = if input.idempotency_key.is_some()
        && let Some(raw_digest) = input.payload_value.get("_idempotency_digest").and_then(Value::as_str)
    {
        raw_digest.to_owned()
    } else {
        canonical_json_sha256(&input.payload_value)
    };
    let node_id = state
        .cluster_state
        .as_ref()
        .map_or_else(|| "local".to_owned(), |c| c.node_id.clone());

    let local_stage = if input.shadowed {
        NodeStage::Shadowed
    } else if input.served {
        NodeStage::Served
    } else if input.applied {
        NodeStage::Applied
    } else {
        NodeStage::Pending
    };

    let initial_status = if input.shadowed {
        OperationStatus::Shadowed
    } else if input.served {
        OperationStatus::Served
    } else if input.applied {
        OperationStatus::Applied
    } else {
        OperationStatus::Saved
    };

    let (cluster_term, has_remote_peers) = match state.cluster_state.as_ref() {
        Some(c) => {
            let term = i64::try_from(c.election.current_term_sync()).unwrap_or(0);
            let peers_present = !c.peers.read().await.is_empty();
            (term, peers_present)
        }
        None => (0, false),
    };
    let delivered = !has_remote_peers;

    let op_id = Uuid::new_v4();
    let new_op = NewChangeOperation {
        operation_id: op_id,
        idempotency_key: input.idempotency_key,
        tenant_id: input.tenant_id,
        host_code: input.host_code,
        resource_kind: input.resource_kind,
        resource_id: input.resource_id,
        action: input.action,
        actor: input.actor,
        source: input.source,
        parent_version: input.parent_version,
        expected_version: input.expected_version,
        target_version: input.target_version,
        payload_digest: Some(digest.clone()),
        status: initial_status,
        saved: true,
        persisted: true,
        delivered,
        applied: input.applied,
        served: input.served,
        shadowed: input.shadowed,
        reason: input.reason.clone(),
        recoverable_action: input.recoverable_action.clone(),
    };

    let receipt = state.db.create_operation(&new_op).await?;
    let node_receipt = NodeReceipt {
        node_id,
        term: cluster_term,
        generation: input.target_version.unwrap_or(1),
        target_digest: Some(digest.clone()),
        effective_digest: if input.shadowed { None } else { Some(digest) },
        source: input.effective_source,
        stage: local_stage,
        reason: input.reason,
        recoverable_action: input.recoverable_action,
        acked_at: Some(Utc::now()),
        expires_at: None,
    };

    let updated = state
        .db
        .upsert_operation_node(receipt.operation_id, &node_receipt)
        .await?
        .unwrap_or(receipt);
    Ok(updated)
}

#[derive(Debug, Deserialize)]
pub struct ListOperationsQuery {
    pub host_code: Option<String>,
    pub resource_kind: Option<String>,
    pub resource_id: Option<String>,
    pub status: Option<String>,
    pub limit: Option<i64>,
}

/// `GET /api/operations` — list recent change operations visible to the caller.
pub async fn list_operations(
    State(state): State<Arc<AppState>>,
    Extension(access): Extension<Access>,
    Query(q): Query<ListOperationsQuery>,
) -> ApiResult<Json<Value>> {
    let filter = OperationFilter {
        tenant_id: Some(DEFAULT_TENANT_ID),
        host_code: q.host_code,
        resource_kind: q.resource_kind,
        resource_id: q.resource_id,
        status: q.status,
        limit: q.limit.unwrap_or(50),
    };
    let mut rows = state.db.list_operations(&filter).await?;
    if let SiteFilter::Only(allowed) = access.sites() {
        rows.retain(|op| op.host_code.as_ref().is_some_and(|hc| allowed.contains(hc)));
    }
    Ok(Json(json!({ "success": true, "data": rows })))
}

/// `GET /api/operations/{id}` — retrieve a single persisted change receipt by `operation_id`.
pub async fn get_operation(
    State(state): State<Arc<AppState>>,
    Extension(access): Extension<Access>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    let Some(receipt) = state.db.get_operation(id).await? else {
        return Err(ApiError::NotFound(format!("Operation {id} not found")));
    };
    if let SiteFilter::Only(allowed) = access.sites() {
        let permitted = receipt.host_code.as_ref().is_some_and(|hc| allowed.contains(hc));
        if !permitted {
            return Err(ApiError::Forbidden(
                "You do not have access to this operation".to_owned(),
            ));
        }
    }
    Ok(Json(json!({ "success": true, "data": receipt })))
}
