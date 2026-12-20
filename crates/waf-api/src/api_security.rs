//! API contract management per site (C02): OpenAPI import, the schema mode
//! of every route, rollback, and the endpoint inventory.
//!
//! | Route | What it does |
//! |---|---|
//! | `GET /api/api-security` | every site the caller can read, with its policy in force |
//! | `GET /api/api-security/{host_code}` | the policy in force, its spec and every documented route with its mode |
//! | `GET /api/api-security/{host_code}/versions` | the newest policy versions, with who changed what and why |
//! | `GET /api/api-security/{host_code}/specs` | the imported documents |
//! | `GET /api/api-security/{host_code}/specs/{id}` | one document, its operations and what is not enforced |
//! | `POST /api/api-security/{host_code}/specs/validate` | compile a document and report; stores nothing |
//! | `POST /api/api-security/{host_code}/specs` | import a document as the next version (and activate it) |
//! | `POST /api/api-security/{host_code}/activate` | put an imported document in force (a reason is required) |
//! | `POST /api/api-security/{host_code}/modes` | set routes, the default and unknown endpoints to `off` or `observe` |
//! | `POST /api/api-security/{host_code}/enforce` | the same, `enforce` allowed (two-person approval `api_schema.enforce`) |
//! | `POST /api/api-security/{host_code}/rollback` | restore an earlier version, its document included (a reason is required) |
//! | `GET /api/api-security/{host_code}/inventory` | routes seen in traffic against the document |
//!
//! Every change is a new version made from the one in force (two changes
//! made from the same version: `409`), applied to this node at once,
//! published to a cluster as policy kind `api_policy`, and written to
//! `audit_log` with the site.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tracing::warn;
use waf_common::api_security::{ApiPolicy, ModeChange, SchemaMode, ViolationKind};
use waf_engine::api_schema::{ApiSite, CompiledSpec, ImportOptions, SourceFormat, SpecSource};
use waf_storage::{ApiPolicyVersion, ApiSpecRow, ApiSpecSummary, NewApiPolicyVersion, NewApiSpec};

use crate::auth::Claims;
use crate::authz::Access;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

/// Default inventory window, in hours, and its maximum.
const DEFAULT_INVENTORY_HOURS: i64 = 24 * 7;
const MAX_INVENTORY_HOURS: i64 = 24 * 90;

/// One `audit_log` row about a site's API policy.
async fn audit(state: &AppState, claims: &Claims, host: &str, action: &str, id: &str, detail: Value) {
    if let Err(e) = state
        .db
        .create_site_audit_log(
            Some(&claims.username),
            action,
            Some("api_security"),
            Some(id),
            Some(detail),
            None,
            Some(host),
        )
        .await
    {
        warn!(action, "audit_log write failed: {e}");
    }
}

/// Refuse a host code this node does not route.
fn ensure_site(state: &AppState, host: &str) -> ApiResult<()> {
    if state.router.list().iter().any(|s| s.code == host) {
        Ok(())
    } else {
        Err(ApiError::NotFound(format!("no site with code '{host}'")))
    }
}

pub(crate) fn policy_of(row: &ApiPolicyVersion) -> ApiResult<ApiPolicy> {
    serde_json::from_value(row.policy.clone())
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("API policy version {} does not decode: {e}", row.id)))
}

/// The version in force (0 and the first-policy default when there is none).
async fn current(state: &AppState, host: &str) -> ApiResult<(i64, ApiPolicy)> {
    match state.db.latest_api_policy(host).await? {
        Some(row) => Ok((row.id, policy_of(&row)?)),
        None => Ok((0, ApiPolicy::default())),
    }
}

fn version_json(row: &ApiPolicyVersion) -> Value {
    json!({
        "id": row.id,
        "host_code": row.host_code,
        "parent_id": row.parent_id,
        "spec_id": row.spec_id,
        "policy": row.policy,
        "action": row.action,
        "reason": row.reason,
        "created_by": row.created_by,
        "rolled_back_to": row.rolled_back_to,
        "created_at": row.created_at.to_rfc3339(),
    })
}

fn spec_json(s: &ApiSpecSummary) -> Value {
    json!({
        "id": s.id,
        "version": s.version,
        "title": s.title,
        "api_version": s.api_version,
        "openapi": s.openapi,
        "source_format": s.source_format,
        "base_path": s.base_path,
        "sha256": s.sha256,
        "operations": s.operations,
        "unsupported": s.unsupported,
        "note": s.note,
        "created_by": s.created_by,
        "created_at": s.created_at.to_rfc3339(),
    })
}

/// The compiled spec `spec_id` of `host`: the one the request path already
/// runs when it is the same, else compiled from the stored text.
async fn compiled_spec(state: &AppState, host: &str, spec_id: i64) -> ApiResult<Arc<CompiledSpec>> {
    if let Some(site) = state.engine.api_runtime().site(host)
        && site.policy.spec_id == Some(spec_id)
        && let Some(spec) = &site.spec
    {
        return Ok(Arc::clone(spec));
    }
    let row = state
        .db
        .get_api_spec(host, spec_id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("API spec {spec_id} of '{host}'")))?;
    let source = SpecSource {
        id: row.summary.id,
        raw: row.raw,
        format: row.summary.source_format,
        base_path: row.summary.base_path,
    };
    let compiled = tokio::task::spawn_blocking(move || source.compile())
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("spec compile task failed: {e}")))?
        .map_err(ApiError::Unprocessable)?;
    Ok(Arc::new(compiled))
}

// ─── Reads ──────────────────────────────────────────────────────────────────

/// `GET /api/api-security`.
pub async fn list_sites(
    State(state): State<Arc<AppState>>,
    Extension(access): Extension<Access>,
) -> ApiResult<Json<Value>> {
    let filter = access.sites();
    let runtime = state.engine.api_runtime();
    let mut seen = BTreeSet::new();
    let mut data = Vec::new();
    for site in state.router.list() {
        if !filter.allows(&site.code) || !seen.insert(site.code.clone()) {
            continue;
        }
        let api = runtime.site(&site.code);
        data.push(json!({
            "host_code": site.code,
            "host": site.host,
            "log_only_mode": site.log_only_mode,
            "policy_version": api.as_ref().map(|a| a.version),
            "policy": api.as_ref().map(|a| &a.policy),
            "spec": api.as_ref().and_then(|a| a.spec.as_ref()).map(|s| json!({
                "title": s.title,
                "api_version": s.api_version,
                "openapi": s.openapi,
                "operations": s.operations.len(),
                "base_path": s.base_path,
            })),
            "enforcing": api.as_ref().is_some_and(|a| a.policy.enforces_anything()),
        }));
    }
    Ok(Json(json!({
        "success": true,
        "data": data,
        "inventory_all_sites": runtime.config().inventory_all_sites,
    })))
}

/// `GET /api/api-security/{host_code}`.
pub async fn get_site(State(state): State<Arc<AppState>>, Path(host): Path<String>) -> ApiResult<Json<Value>> {
    ensure_site(&state, &host)?;
    let row = state.db.latest_api_policy(&host).await?;
    let policy = row.as_ref().map(policy_of).transpose()?.unwrap_or_default();
    let spec = match policy.spec_id {
        Some(id) => Some(compiled_spec(&state, &host, id).await?),
        None => None,
    };
    let spec_row = match policy.spec_id {
        Some(id) => state.db.get_api_spec(&host, id).await?.map(|r| spec_json(&r.summary)),
        None => None,
    };
    let operations: Vec<Value> = spec.as_ref().map_or_else(Vec::new, |s| {
        s.summaries()
            .into_iter()
            .map(|op| {
                let mode = policy.mode_of(op.method, &op.path);
                json!({ "operation": op, "mode": mode })
            })
            .collect()
    });
    let undocumented_routes: Vec<&waf_common::api_security::RouteMode> = policy
        .routes
        .iter()
        .filter(|r| !spec.as_ref().is_some_and(|s| s.documents(&r.method, &r.path)))
        .collect();
    let live = state.engine.api_runtime().site(&host);
    Ok(Json(json!({
        "success": true,
        "data": {
            "host_code": host,
            "version": row.as_ref().map(version_json),
            "applied_version": live.as_ref().map(|s| s.version),
            "policy": policy,
            "spec": spec_row,
            "operations": operations,
            "stale_routes": undocumented_routes,
            "modes": SchemaMode::ALL,
            "violation_kinds": ViolationKind::ALL,
            "limits": state.engine.api_runtime().config(),
        }
    })))
}

/// Query of the list routes.
#[derive(Debug, Deserialize)]
pub struct LimitQuery {
    pub limit: Option<i64>,
}

/// `GET /api/api-security/{host_code}/versions`.
pub async fn list_versions(
    State(state): State<Arc<AppState>>,
    Path(host): Path<String>,
    Query(q): Query<LimitQuery>,
) -> ApiResult<Json<Value>> {
    let rows = state.db.list_api_policy_versions(&host, q.limit.unwrap_or(50)).await?;
    Ok(Json(json!({
        "success": true,
        "data": rows.iter().map(version_json).collect::<Vec<_>>(),
    })))
}

/// `GET /api/api-security/{host_code}/specs`.
pub async fn list_specs(
    State(state): State<Arc<AppState>>,
    Path(host): Path<String>,
    Query(q): Query<LimitQuery>,
) -> ApiResult<Json<Value>> {
    let rows = state.db.list_api_specs(&host, q.limit.unwrap_or(50)).await?;
    Ok(Json(json!({
        "success": true,
        "data": rows.iter().map(spec_json).collect::<Vec<_>>(),
    })))
}

/// `GET /api/api-security/{host_code}/specs/{id}`.
pub async fn get_spec(
    State(state): State<Arc<AppState>>,
    Path((host, id)): Path<(String, i64)>,
) -> ApiResult<Json<Value>> {
    let row = state
        .db
        .get_api_spec(&host, id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("API spec {id} of '{host}'")))?;
    let compiled = compiled_spec(&state, &host, id).await?;
    let mut data = spec_json(&row.summary);
    if let Some(obj) = data.as_object_mut() {
        obj.insert("raw".to_owned(), Value::String(row.raw));
        obj.insert("operation_list".to_owned(), json!(compiled.summaries()));
    }
    Ok(Json(json!({ "success": true, "data": data })))
}

// ─── Import ─────────────────────────────────────────────────────────────────

/// Body of [`validate_spec`] and [`import_spec`].
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportRequest {
    /// The OpenAPI document, JSON or YAML text.
    pub document: String,
    /// `json` or `yaml`; guessed when absent.
    #[serde(default)]
    pub format: Option<String>,
    /// A base path instead of the document's `servers`.
    #[serde(default)]
    pub base_path: Option<String>,
    /// What the document is (kept with the spec version).
    #[serde(default)]
    pub note: String,
    /// Put the document in force at once. Default `true`.
    #[serde(default = "default_true")]
    pub activate: bool,
    #[serde(default)]
    pub reason: String,
    /// Optional optimistic concurrency guard on the active policy version.
    #[serde(default)]
    pub expected_version: Option<i64>,
    /// Strict publish gate: refuse import/activation with `422` when any
    /// operation or schema feature is unsupported or unvalidated.
    #[serde(default)]
    pub strict: bool,
}

const fn default_true() -> bool {
    true
}

/// Compile an import off the async runtime.
async fn compile_import(state: &AppState, body: &ImportRequest) -> ApiResult<(CompiledSpec, SourceFormat)> {
    let max = state.engine.api_runtime().config().max_spec_bytes;
    if body.document.len() > max {
        return Err(ApiError::Unprocessable(format!(
            "the document is larger than [api_security] max_spec_bytes ({max} bytes)"
        )));
    }
    let format = match body.format.as_deref() {
        None | Some("") => None,
        Some(f) => Some(
            SourceFormat::parse(f).ok_or_else(|| ApiError::BadRequest(format!("format '{f}' is not json or yaml")))?,
        ),
    };
    let raw = body.document.clone();
    let options = ImportOptions {
        base_path: body.base_path.clone().filter(|b| !b.trim().is_empty()),
    };
    tokio::task::spawn_blocking(move || waf_engine::api_schema::spec::compile_document(&raw, format, &options))
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("spec compile task failed: {e}")))?
        .map_err(ApiError::Unprocessable)
}

fn report_json(spec: &CompiledSpec, format: SourceFormat) -> Value {
    json!({
        "openapi": spec.openapi,
        "title": spec.title,
        "api_version": spec.api_version,
        "base_path": spec.base_path,
        "source_format": format.as_str(),
        "operations": spec.summaries(),
        "coverage": spec.coverage_matrix(),
        "unsupported": spec.unsupported,
        "unsupported_not_listed": spec.unsupported_dropped,
    })
}

fn check_strict_gate(spec: &CompiledSpec, strict: bool) -> ApiResult<()> {
    if !strict {
        return Ok(());
    }
    let unvalidated: Vec<String> = spec
        .coverage_matrix()
        .into_iter()
        .filter(|c| !c.fully_validated)
        .map(|c| format!("{} {}", c.method, c.path))
        .collect();
    let total_unsupported = spec.unsupported.len() + spec.unsupported_dropped;
    if total_unsupported > 0 || !unvalidated.is_empty() {
        return Err(ApiError::Unprocessable(format!(
            "strict publish gate refused spec: {} unsupported feature(s), {} partially validated operation(s) ({})",
            total_unsupported,
            unvalidated.len(),
            unvalidated.join(", ")
        )));
    }
    Ok(())
}

/// `POST /api/api-security/{host_code}/specs/validate`.
pub async fn validate_spec(
    State(state): State<Arc<AppState>>,
    Path(host): Path<String>,
    Json(body): Json<ImportRequest>,
) -> ApiResult<Json<Value>> {
    ensure_site(&state, &host)?;
    let (spec, format) = compile_import(&state, &body).await?;
    Ok(Json(json!({ "success": true, "data": report_json(&spec, format) })))
}

/// Compile and store a document as the site's next spec version, and audit
/// the import. Activating it is the caller's next step.
pub(crate) async fn store_spec(
    state: &AppState,
    claims: &Claims,
    host: &str,
    body: &ImportRequest,
) -> ApiResult<(ApiSpecRow, CompiledSpec, SourceFormat)> {
    let (spec, format) = compile_import(state, body).await?;
    let unsupported = serde_json::to_value(&spec.unsupported).map_err(|e| ApiError::Internal(e.into()))?;
    let sha256 = hex::encode(Sha256::digest(body.document.as_bytes()));
    let operations = i32::try_from(spec.operations.len()).unwrap_or(i32::MAX);
    let base_path = body.base_path.as_deref().filter(|b| !b.trim().is_empty());
    let row = state
        .db
        .insert_api_spec(&NewApiSpec {
            host_code: host,
            title: &spec.title,
            api_version: &spec.api_version,
            openapi: &spec.openapi,
            source_format: format.as_str(),
            base_path,
            raw: &body.document,
            sha256: &sha256,
            operations,
            unsupported: &unsupported,
            note: body.note.trim(),
            created_by: &claims.username,
        })
        .await?;
    let spec_id = row.summary.id;
    audit(
        state,
        claims,
        host,
        "api_security.import",
        &spec_id.to_string(),
        json!({
            "spec_id": spec_id,
            "version": row.summary.version,
            "sha256": sha256,
            "operations": operations,
            "unsupported": spec.unsupported.len() + spec.unsupported_dropped,
            "activate": body.activate,
        }),
    )
    .await;
    Ok((row, spec, format))
}

/// `POST /api/api-security/{host_code}/specs`.
pub async fn import_spec(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(host): Path<String>,
    Json(body): Json<ImportRequest>,
) -> ApiResult<Json<Value>> {
    ensure_site(&state, &host)?;
    let (row, spec, format) = store_spec(&state, &claims, &host, &body).await?;
    check_strict_gate(&spec, body.strict)?;
    let spec_id = row.summary.id;
    let version = if body.activate {
        let (parent, policy) = current(&state, &host).await?;
        if let Some(expected) = body.expected_version
            && expected != parent
        {
            return Err(ApiError::VersionConflict(waf_common::operations::VersionConflict {
                resource_kind: "api_policy".to_owned(),
                resource_id: host.clone(),
                expected_version: expected,
                current_version: parent,
                current_digest: None,
                message: format!("API policy for '{host}' is at version {parent}, not {expected}"),
            }));
        }
        let next = ApiPolicy {
            spec_id: Some(spec_id),
            ..policy
        };
        let committed = commit(
            &state,
            &claims,
            &host,
            Commit {
                parent,
                policy: &next,
                spec: Some(Arc::new(spec.clone())),
                action: "import",
                reason: body.reason.trim(),
                rolled_back_to: None,
            },
            json!({ "from_version": parent, "spec_id": spec_id }),
        )
        .await?;
        Some(version_json(&committed))
    } else {
        None
    };
    Ok(Json(json!({
        "success": true,
        "data": {
            "spec": spec_json(&row.summary),
            "report": report_json(&spec, format),
            "policy_version": version,
        }
    })))
}

// ─── Changes ────────────────────────────────────────────────────────────────

/// A policy version to store.
pub(crate) struct Commit<'a> {
    pub(crate) parent: i64,
    pub(crate) policy: &'a ApiPolicy,
    /// The compiled spec `policy.spec_id` names, when the caller has it.
    pub(crate) spec: Option<Arc<CompiledSpec>>,
    pub(crate) action: &'a str,
    pub(crate) reason: &'a str,
    pub(crate) rolled_back_to: Option<i64>,
}

/// Store a policy version, apply it to this node, publish it and audit it.
pub(crate) async fn commit(
    state: &AppState,
    claims: &Claims,
    host: &str,
    c: Commit<'_>,
    detail: Value,
) -> ApiResult<ApiPolicyVersion> {
    c.policy.validate().map_err(ApiError::Unprocessable)?;
    // Compiled before anything is stored, so a version that cannot run is
    // never in force.
    let spec = match (c.spec, c.policy.spec_id) {
        (Some(spec), Some(_)) => Some(spec),
        (_, Some(id)) => Some(compiled_spec(state, host, id).await?),
        (_, None) => None,
    };
    let value = serde_json::to_value(c.policy).map_err(|e| ApiError::Internal(e.into()))?;
    let row = state
        .db
        .insert_api_policy_version(&NewApiPolicyVersion {
            host_code: host,
            parent_id: c.parent,
            spec_id: c.policy.spec_id,
            policy: &value,
            action: c.action,
            reason: c.reason,
            created_by: &claims.username,
            rolled_back_to: c.rolled_back_to,
        })
        .await?;
    state
        .engine
        .api_runtime()
        .install(ApiSite::new(host.to_owned(), row.id, c.policy.clone(), spec));
    crate::cluster_policy::publish_kind(state, waf_engine::PolicyKind::ApiPolicy).await;
    let mut detail = detail;
    if let Some(obj) = detail.as_object_mut() {
        obj.insert("reason".to_owned(), Value::String(c.reason.to_owned()));
        obj.insert("policy".to_owned(), value);
    }
    audit(
        state,
        claims,
        host,
        &format!("api_security.{}", c.action),
        &row.id.to_string(),
        detail,
    )
    .await;
    Ok(row)
}

/// Body of [`activate`].
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivateRequest {
    pub spec_id: i64,
    pub reason: String,
    #[serde(default)]
    pub expected_version: Option<i64>,
    #[serde(default)]
    pub strict: bool,
}

/// `POST /api/api-security/{host_code}/activate`.
pub async fn activate(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(host): Path<String>,
    Json(body): Json<ActivateRequest>,
) -> ApiResult<Json<Value>> {
    ensure_site(&state, &host)?;
    let reason = body.reason.trim();
    if reason.is_empty() {
        return Err(ApiError::Unprocessable(
            "activating a document needs a reason".to_owned(),
        ));
    }
    let (parent, policy) = current(&state, &host).await?;
    if let Some(expected) = body.expected_version
        && expected != parent
    {
        return Err(ApiError::VersionConflict(waf_common::operations::VersionConflict {
            resource_kind: "api_policy".to_owned(),
            resource_id: host.clone(),
            expected_version: expected,
            current_version: parent,
            current_digest: None,
            message: format!("API policy for '{host}' is at version {parent}, not {expected}"),
        }));
    }
    if body.strict {
        let spec = compiled_spec(&state, &host, body.spec_id).await?;
        check_strict_gate(&spec, true)?;
    }
    if policy.spec_id == Some(body.spec_id) {
        return Err(ApiError::Conflict(format!("spec {} is already in force", body.spec_id)));
    }
    let next = ApiPolicy {
        spec_id: Some(body.spec_id),
        ..policy.clone()
    };
    let row = commit(
        &state,
        &claims,
        &host,
        Commit {
            parent,
            policy: &next,
            spec: None,
            action: "activate",
            reason,
            rolled_back_to: None,
        },
        json!({ "from_version": parent, "from_spec": policy.spec_id, "to_spec": body.spec_id }),
    )
    .await?;
    Ok(Json(json!({ "success": true, "data": version_json(&row) })))
}

/// Body of [`set_modes`] and [`enforce`].
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModesRequest {
    #[serde(default)]
    pub default_mode: Option<SchemaMode>,
    #[serde(default)]
    pub unknown_endpoint: Option<SchemaMode>,
    #[serde(default)]
    pub unknown_fields: Option<SchemaMode>,
    #[serde(default)]
    pub inventory: Option<bool>,
    #[serde(default)]
    pub routes: Vec<waf_common::api_security::RouteMode>,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub expected_version: Option<i64>,
    #[serde(default)]
    pub strict: bool,
}

impl ModesRequest {
    fn change(&self) -> ModeChange {
        ModeChange {
            default_mode: self.default_mode,
            unknown_endpoint: self.unknown_endpoint,
            unknown_fields: self.unknown_fields,
            inventory: self.inventory,
            routes: self.routes.clone(),
        }
    }
}

/// Apply a mode change; `allow_enforce` is set only by the approval-gated
/// route.
async fn change_modes(
    state: &AppState,
    claims: &Claims,
    host: &str,
    body: ModesRequest,
    allow_enforce: bool,
) -> ApiResult<ApiPolicyVersion> {
    ensure_site(state, host)?;
    let change = body.change();
    if change.is_empty() {
        return Err(ApiError::BadRequest("the change sets nothing".to_owned()));
    }
    if change.enforces() && !allow_enforce {
        return Err(ApiError::Unprocessable(
            "enforce is set through POST /api/api-security/{host_code}/enforce".to_owned(),
        ));
    }
    let (parent, policy) = current(state, host).await?;
    if let Some(expected) = body.expected_version
        && expected != parent
    {
        return Err(ApiError::VersionConflict(waf_common::operations::VersionConflict {
            resource_kind: "api_policy".to_owned(),
            resource_id: host.to_owned(),
            expected_version: expected,
            current_version: parent,
            current_digest: None,
            message: format!("API policy for '{host}' is at version {parent}, not {expected}"),
        }));
    }
    let spec = match policy.spec_id {
        Some(id) => Some(compiled_spec(state, host, id).await?),
        None => None,
    };
    if body.strict
        && let Some(spec) = spec.as_ref()
    {
        check_strict_gate(spec, true)?;
    }
    if let Some(unknown) = change
        .routes
        .iter()
        .find(|r| !spec.as_ref().is_some_and(|s| s.documents(&r.method, &r.path)))
    {
        return Err(ApiError::Unprocessable(format!(
            "{} {} is not a documented operation of the document in force",
            unknown.method, unknown.path
        )));
    }
    let next = policy.with_change(&change);
    // The first version of a site may equal the default: storing it is what
    // turns the inventory on for a site without a document.
    if next == policy && parent != 0 {
        return Err(ApiError::Conflict("the change leaves the policy as it is".to_owned()));
    }
    let action = if allow_enforce { "enforce" } else { "modes" };
    commit(
        state,
        claims,
        host,
        Commit {
            parent,
            policy: &next,
            spec,
            action,
            reason: body.reason.trim(),
            rolled_back_to: None,
        },
        json!({ "from_version": parent, "change": change }),
    )
    .await
}

/// `POST /api/api-security/{host_code}/modes`.
pub async fn set_modes(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(host): Path<String>,
    Json(body): Json<ModesRequest>,
) -> ApiResult<Json<Value>> {
    let row = change_modes(&state, &claims, &host, body, false).await?;
    Ok(Json(json!({ "success": true, "data": version_json(&row) })))
}

/// `POST /api/api-security/{host_code}/enforce`.
pub async fn enforce(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(host): Path<String>,
    Json(body): Json<ModesRequest>,
) -> ApiResult<Json<Value>> {
    let row = change_modes(&state, &claims, &host, body, true).await?;
    Ok(Json(json!({ "success": true, "data": version_json(&row) })))
}

/// Body of [`rollback`].
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackRequest {
    /// The version to restore; default: the one before the version in force.
    #[serde(default)]
    pub to_version: Option<i64>,
    pub reason: String,
}

/// The policy before the first version: nothing validated, inventory on.
const fn empty_policy() -> ApiPolicy {
    ApiPolicy {
        spec_id: None,
        inventory: true,
        default_mode: SchemaMode::Off,
        unknown_endpoint: SchemaMode::Off,
        unknown_fields: None,
        routes: Vec::new(),
    }
}

/// Restore policy version `to_version` (default: the parent of the version
/// in force) as a new version. With `expected_head`, refuse when another
/// version has been put in force since.
pub(crate) async fn rollback_to(
    state: &AppState,
    claims: &Claims,
    host: &str,
    expected_head: Option<i64>,
    to_version: Option<i64>,
    reason: &str,
) -> ApiResult<ApiPolicyVersion> {
    if reason.is_empty() {
        return Err(ApiError::Unprocessable("a rollback needs a reason".to_owned()));
    }
    let Some(head) = state.db.latest_api_policy(host).await? else {
        return Err(ApiError::Conflict(format!("site '{host}' has no API policy")));
    };
    if let Some(expected) = expected_head
        && expected != head.id
    {
        return Err(ApiError::Conflict(format!(
            "API policy version {} of '{host}' is in force, not {expected}; roll back on the API Security page",
            head.id
        )));
    }
    let target = to_version.unwrap_or(head.parent_id);
    if target == head.id {
        return Err(ApiError::Conflict(format!("version {target} is already in force")));
    }
    let policy = if target == 0 {
        empty_policy()
    } else {
        let row = state
            .db
            .get_api_policy_version(host, target)
            .await?
            .ok_or_else(|| ApiError::NotFound(format!("API policy version {target} of '{host}'")))?;
        policy_of(&row)?
    };
    commit(
        state,
        claims,
        host,
        Commit {
            parent: head.id,
            policy: &policy,
            spec: None,
            action: "rollback",
            reason,
            rolled_back_to: Some(target),
        },
        json!({ "from_version": head.id, "to_version": target }),
    )
    .await
}

/// `POST /api/api-security/{host_code}/rollback`.
pub async fn rollback(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(host): Path<String>,
    Json(body): Json<RollbackRequest>,
) -> ApiResult<Json<Value>> {
    ensure_site(&state, &host)?;
    let row = rollback_to(&state, &claims, &host, None, body.to_version, body.reason.trim()).await?;
    Ok(Json(json!({ "success": true, "data": version_json(&row) })))
}

// ─── Inventory ──────────────────────────────────────────────────────────────

/// Query of [`inventory`].
#[derive(Debug, Deserialize)]
pub struct InventoryQuery {
    pub hours: Option<i64>,
    pub limit: Option<i64>,
}

/// `GET /api/api-security/{host_code}/inventory`.
pub async fn inventory(
    State(state): State<Arc<AppState>>,
    Path(host): Path<String>,
    Query(q): Query<InventoryQuery>,
) -> ApiResult<Json<Value>> {
    ensure_site(&state, &host)?;
    let hours = q.hours.unwrap_or(DEFAULT_INVENTORY_HOURS).clamp(1, MAX_INVENTORY_HOURS);
    let since = chrono::Utc::now() - chrono::TimeDelta::hours(hours);
    let rows = state
        .db
        .list_api_inventory(&host, since, q.limit.unwrap_or(1000))
        .await?;
    let site = state.engine.api_runtime().site(&host);
    let spec = site.as_ref().and_then(|s| s.spec.clone());
    let documented = |method: &str, route: &str| spec.as_ref().is_some_and(|s| s.documents(method, route));
    let seen: BTreeSet<(String, String)> = rows.iter().map(|r| (r.method.clone(), r.route.clone())).collect();
    let routes: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "method": r.method,
                "route": r.route,
                "documented": documented(&r.method, &r.route),
                "hits": r.hits,
                "violations": r.violations,
                "first_seen": r.first_seen.to_rfc3339(),
                "last_seen": r.last_seen.to_rfc3339(),
            })
        })
        .collect();
    let unseen: Vec<Value> = spec.as_ref().map_or_else(Vec::new, |s| {
        s.operations
            .iter()
            .filter(|op| !seen.contains(&(op.method.to_owned(), op.template.clone())))
            .map(|op| json!({ "method": op.method, "route": op.template }))
            .collect()
    });
    let undocumented = routes
        .iter()
        .filter(|r| r.get("documented") == Some(&Value::Bool(false)))
        .count();
    Ok(Json(json!({
        "success": true,
        "data": {
            "window_hours": hours,
            "has_spec": spec.is_some(),
            "inventory": site.as_ref().map_or_else(
                || state.engine.api_runtime().config().inventory_all_sites,
                |s| s.policy.inventory,
            ),
            "flush_interval_secs": state.engine.api_runtime().config().flush_interval_secs,
            "routes": routes,
            "undocumented": undocumented,
            "documented_unseen": unseen,
        }
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_modes_request_flattens_the_change_and_refuses_unknown_fields() {
        let body: ModesRequest = serde_json::from_value(json!({
            "routes": [{ "method": "POST", "path": "/v1/users", "mode": "enforce" }],
            "unknown_endpoint": "observe",
            "reason": "clean for 7 days"
        }))
        .expect("parses");
        assert!(body.change().enforces());
        assert_eq!(body.change().unknown_endpoint, Some(SchemaMode::Observe));
        assert_eq!(body.reason, "clean for 7 days");
        assert!(serde_json::from_value::<ModesRequest>(json!({ "default_mode": "block" })).is_err());
    }

    #[test]
    fn an_import_activates_by_default_and_rollback_needs_a_reason_field() {
        let body: ImportRequest = serde_json::from_value(json!({ "document": "{}" })).expect("parses");
        assert!(body.activate);
        assert!(serde_json::from_value::<RollbackRequest>(json!({ "to_version": 3 })).is_err());
        assert!(serde_json::from_value::<ImportRequest>(json!({ "document": "{}", "x": 1 })).is_err());
    }

    #[test]
    fn the_policy_before_the_first_version_validates_nothing() {
        let p = empty_policy();
        assert_eq!(p.default_mode, SchemaMode::Off);
        assert_eq!(p.unknown_endpoint, SchemaMode::Off);
        assert!(!p.enforces_anything());
    }
}
