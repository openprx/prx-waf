//! Multi-tenant lifecycle, membership, and migration-check REST handlers.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;
use waf_storage::tenants::{CreateTenant, UpdateTenant};

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

/// `GET /api/tenants` — list all tenants.
pub async fn list_tenants(State(state): State<Arc<AppState>>) -> ApiResult<Json<Value>> {
    let tenants = state.db.list_tenants().await?;
    Ok(Json(json!({ "success": true, "data": tenants })))
}

/// `GET /api/tenants/{id}` — get a single tenant by id.
pub async fn get_tenant(State(state): State<Arc<AppState>>, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    let tenant = state
        .db
        .get_tenant(id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("tenant {id} not found")))?;
    Ok(Json(json!({ "success": true, "data": tenant })))
}

/// `POST /api/tenants` — create a new independent tenant.
pub async fn create_tenant(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateTenant>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let tenant = state.db.create_tenant(&req).await?;
    Ok((StatusCode::CREATED, Json(json!({ "success": true, "data": tenant }))))
}

/// `PUT /api/tenants/{id}` — update tenant metadata, status, or resource budgets.
pub async fn update_tenant(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateTenant>,
) -> ApiResult<Json<Value>> {
    let tenant = state
        .db
        .update_tenant(id, &req)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("tenant {id} not found")))?;
    Ok(Json(json!({ "success": true, "data": tenant })))
}

/// `DELETE /api/tenants/{id}` — delete an empty non-default tenant.
pub async fn delete_tenant(State(state): State<Arc<AppState>>, Path(id): Path<Uuid>) -> ApiResult<StatusCode> {
    if state.db.delete_tenant(id).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::NotFound(format!("tenant {id} not found")))
    }
}

/// `GET /api/tenants/{id}/members` — list members of a tenant.
pub async fn list_tenant_members(State(state): State<Arc<AppState>>, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    let members = state.db.list_tenant_members(id).await?;
    Ok(Json(json!({ "success": true, "data": members })))
}

#[derive(Debug, Deserialize)]
pub struct UpsertTenantMemberRequest {
    pub user_id: Uuid,
    pub role: String,
    #[serde(default)]
    pub source: Option<String>,
}

/// `POST /api/tenants/{id}/members` — add or update a tenant member role.
pub async fn upsert_tenant_member(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<UpsertTenantMemberRequest>,
) -> ApiResult<Json<Value>> {
    let member = state
        .db
        .upsert_tenant_member(id, req.user_id, &req.role, req.source.as_deref().unwrap_or("local"))
        .await?;
    Ok(Json(json!({ "success": true, "data": member })))
}

/// `DELETE /api/tenants/{id}/members/{user_id}` — remove a member from a tenant.
pub async fn remove_tenant_member(
    State(state): State<Arc<AppState>>,
    Path((id, user_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    if state.db.remove_tenant_member(id, user_id).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::NotFound(format!("member {user_id} in tenant {id} not found")))
    }
}

/// `GET /api/tenants/migration-check` — verify tenant ownership invariants.
pub async fn tenant_migration_check(State(state): State<Arc<AppState>>) -> ApiResult<Json<Value>> {
    let report = state.db.check_tenant_migration_readiness().await?;
    Ok(Json(json!({ "success": true, "data": report })))
}
