//! Semantic policy operations and explainable tuning (B05).
//!
//! | Route | What it does |
//! |---|---|
//! | `GET /api/semantic-policy` | the policy in force, the lane's config-file posture, the families and sites |
//! | `GET /api/semantic-policy/versions` | the newest versions, with who changed what and why |
//! | `GET /api/semantic-policy/hits` | one page of hits (shadow and enforced) with their labels |
//! | `GET /api/semantic-policy/summary` | hits per site and family over a window, with label counts |
//! | `PUT /api/semantic-policy/hits/{id}/label` | label a hit true or false positive, with a note |
//! | `DELETE /api/semantic-policy/hits/{id}/label` | remove the label |
//! | `POST /api/semantic-policy/preview` | replay recent hits against a candidate change or an earlier version |
//! | `POST /api/semantic-policy/stage` | stage a family's mode and rollout on some sites or on every site |
//! | `POST /api/semantic-policy/rollback` | restore an earlier version (a reason is required) |
//!
//! Reads need a login; writes and the preview are admin-only, refused on a
//! cluster worker, recorded by the audit middleware and recorded again here
//! with the change and the reason. A change is a new version made from the
//! one in force (a concurrent change made from the same version gets `409`);
//! it is applied to this node's request path at once and, on a cluster Main,
//! published to the workers as policy kind `semantic_policy`.

use std::collections::HashSet;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::{Extension, Json};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tracing::warn;
use uuid::Uuid;
use waf_common::semantic_policy::{SemanticPolicyEntry, SemanticStageChange};
use waf_engine::checks::content_security::site_policy::{self, ReplayInput, mode_name, parse_action};
use waf_engine::checks::{AttackKind, SemanticSitePolicy};
use waf_storage::models::{SemanticHit, SemanticHitFilter, SemanticPolicyVersion};

use crate::auth::Claims;
use crate::authz::Access;
use crate::error::{ApiError, ApiResult};
use crate::observations::ObservationSignalDto;
use crate::state::AppState;

/// Default preview validity window, in seconds (15 minutes).
const PREVIEW_TTL_SECS: i64 = 15 * 60;

/// Default and largest replay window, in hours.
const DEFAULT_PREVIEW_HOURS: i64 = 24;
const MAX_PREVIEW_HOURS: i64 = 24 * 30;

/// Default rows a replay reads.
const DEFAULT_PREVIEW_ROWS: i64 = 5_000;

/// One row in `audit_log` with what was done to the semantic policy.
async fn audit(state: &AppState, claims: &Claims, action: &str, resource_id: Option<&str>, detail: Value) {
    if let Err(e) = state
        .db
        .create_audit_log(
            Some(&claims.username),
            action,
            Some("semantic_policy"),
            resource_id,
            Some(detail),
            None,
        )
        .await
    {
        warn!(action, "audit_log write failed: {e}");
    }
}

fn entries_of(row: &SemanticPolicyVersion) -> ApiResult<Vec<SemanticPolicyEntry>> {
    serde_json::from_value(row.entries.clone()).map_err(|e| {
        ApiError::Internal(anyhow::anyhow!(
            "semantic policy version {} does not decode: {e}",
            row.id
        ))
    })
}

/// The version in force and its entries (version 0 and none when nothing
/// was ever staged).
pub(crate) async fn current(state: &AppState) -> ApiResult<(i64, Vec<SemanticPolicyEntry>)> {
    match state.db.latest_semantic_policy().await? {
        Some(row) => Ok((row.id, entries_of(&row)?)),
        None => Ok((0, Vec::new())),
    }
}

/// Codes of the sites this node routes, and those in `log_only_mode`.
fn sites(state: &AppState) -> (Vec<Value>, HashSet<String>, HashSet<String>) {
    let mut listed = Vec::new();
    let mut codes = HashSet::new();
    let mut log_only = HashSet::new();
    for site in state.router.list() {
        if !codes.insert(site.code.clone()) {
            continue;
        }
        if site.log_only_mode {
            log_only.insert(site.code.clone());
        }
        listed.push(json!({ "code": site.code, "host": site.host, "log_only_mode": site.log_only_mode }));
    }
    (listed, codes, log_only)
}

fn version_json(row: &SemanticPolicyVersion) -> Value {
    json!({
        "id": row.id,
        "parent_id": row.parent_id,
        "action": row.action,
        "reason": row.reason,
        "created_by": row.created_by,
        "rolled_back_to": row.rolled_back_to,
        "created_at": row.created_at.to_rfc3339(),
        "entries": row.entries,
    })
}

/// `GET /api/semantic-policy`.
pub async fn get_policy(State(state): State<Arc<AppState>>) -> ApiResult<Json<Value>> {
    let (version, entries) = current(&state).await?;
    let live = state.engine.semantic_policy();
    let config = state.engine.content_security_config();
    let mut overrides: Vec<(&'static str, &'static str)> = config
        .enforcement_overrides
        .iter()
        .map(|(family, mode)| (family.as_config_key(), mode_name(*mode)))
        .collect();
    overrides.sort_unstable();
    let (sites, _, _) = sites(&state);
    Ok(Json(json!({
        "success": true,
        "data": {
            "version": version,
            "applied_version": live.version(),
            "entries": entries,
            "lane": {
                "enabled": config.enabled,
                "enforcement_mode": mode_name(config.enforcement_mode),
                "rollout_bps": config.rollout_bps,
                "enforcement_overrides": overrides
                    .into_iter()
                    .map(|(family, mode)| json!({ "family": family, "mode": mode }))
                    .collect::<Vec<_>>(),
            },
            "families": AttackKind::ALL.map(AttackKind::as_config_key),
            "modes": waf_common::semantic_policy::MODES,
            "sites": sites,
        }
    })))
}

/// Query of [`list_versions`].
#[derive(Debug, Deserialize)]
pub struct VersionsQuery {
    pub limit: Option<i64>,
}

/// `GET /api/semantic-policy/versions`.
pub async fn list_versions(
    State(state): State<Arc<AppState>>,
    Query(q): Query<VersionsQuery>,
) -> ApiResult<Json<Value>> {
    let rows = state.db.list_semantic_policy_versions(q.limit.unwrap_or(50)).await?;
    Ok(Json(json!({
        "success": true,
        "data": rows.iter().map(version_json).collect::<Vec<_>>(),
    })))
}

/// A hit as the tuning page shows it.
#[derive(Debug, Serialize)]
pub struct HitDto {
    pub id: String,
    pub host_code: String,
    pub client_ip: String,
    pub req_id: String,
    pub scope: String,
    pub request_score: i16,
    pub recommendation: String,
    pub degraded: bool,
    pub family: Option<String>,
    pub enforce_safe: Option<bool>,
    pub effective_action: Option<String>,
    /// `shadow` when the request went through, `enforced` when it was blocked.
    pub outcome: &'static str,
    pub label: Option<String>,
    pub label_note: Option<String>,
    pub labelled_by: Option<String>,
    pub labelled_at: Option<String>,
    pub created_at: String,
    pub signals: Vec<ObservationSignalDto>,
}

impl From<SemanticHit> for HitDto {
    fn from(h: SemanticHit) -> Self {
        let signals = serde_json::from_value::<Vec<ObservationSignalDto>>(h.observations).unwrap_or_default();
        let outcome = if h.effective_action.as_deref() == Some("block") {
            "enforced"
        } else {
            "shadow"
        };
        Self {
            id: h.id.to_string(),
            host_code: h.host_code,
            client_ip: h.client_ip,
            req_id: h.req_id,
            scope: h.scope,
            request_score: h.request_score,
            recommendation: h.recommendation,
            degraded: h.degraded,
            family: h.family,
            enforce_safe: h.enforce_safe,
            effective_action: h.effective_action,
            outcome,
            label: h.label,
            label_note: h.label_note,
            labelled_by: h.labelled_by,
            labelled_at: h.labelled_at.map(|t| t.to_rfc3339()),
            created_at: h.created_at.to_rfc3339(),
            signals,
        }
    }
}

/// `GET /api/semantic-policy/hits`.
pub async fn list_hits(
    State(state): State<Arc<AppState>>,
    Extension(access): Extension<Access>,
    Query(mut filter): Query<SemanticHitFilter>,
) -> ApiResult<Json<Value>> {
    filter.allowed_sites = access.sites().host_codes();
    let (rows, total) = state.db.list_semantic_hits(&filter).await?;
    let data: Vec<HitDto> = rows.into_iter().map(HitDto::from).collect();
    Ok(Json(json!({
        "success": true,
        "data": data,
        "total": total,
        "page": filter.page.unwrap_or(1).max(1),
        "page_size": filter.page_size.unwrap_or(50).clamp(1, 500),
    })))
}

/// Query of [`hit_summary`].
#[derive(Debug, Deserialize)]
pub struct SummaryQuery {
    pub host_code: Option<String>,
    pub hours: Option<i64>,
}

/// `GET /api/semantic-policy/summary`.
pub async fn hit_summary(
    State(state): State<Arc<AppState>>,
    Extension(access): Extension<Access>,
    Query(q): Query<SummaryQuery>,
) -> ApiResult<Json<Value>> {
    let site_filter = access.sites();
    let rows = state
        .db
        .semantic_hit_summary(q.host_code.as_deref().filter(|h| !h.is_empty()), q.hours.unwrap_or(24))
        .await?;
    let live = state.engine.semantic_policy();
    let config = state.engine.content_security_config();
    let data: Vec<Value> = rows
        .into_iter()
        .filter(|row| site_filter.allows(&row.host_code))
        .map(|row| {
            let family = AttackKind::from_config_key(&row.family);
            let posture = site_policy::effective_stage(&config, family, live.lookup(&row.host_code, family));
            let labelled = row.true_positive + row.false_positive;
            json!({
                "host_code": row.host_code,
                "family": row.family,
                "hits": row.hits,
                "recommended_block": row.recommended_block,
                "enforced": row.enforced,
                "shadow": row.shadow,
                "true_positive": row.true_positive,
                "false_positive": row.false_positive,
                // Share of labelled hits that were real attacks.
                "precision": ratio(row.true_positive, labelled),
                "mode": mode_name(posture.mode),
                "rollout_bps": posture.rollout_bps,
            })
        })
        .collect();
    Ok(Json(json!({ "success": true, "data": data })))
}

/// `part / whole`, `None` when `whole` is zero. Counts are clamped to `u32`
/// so the conversion to `f64` is exact.
fn ratio(part: i64, whole: i64) -> Option<f64> {
    let clamp = |n: i64| u32::try_from(n.max(0)).unwrap_or(u32::MAX);
    (whole > 0).then(|| f64::from(clamp(part)) / f64::from(clamp(whole)))
}

/// Body of [`label_hit`].
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LabelRequest {
    pub label: String,
    #[serde(default)]
    pub note: String,
}

fn parse_id(raw: &str) -> ApiResult<Uuid> {
    Uuid::parse_str(raw).map_err(|_| ApiError::BadRequest(format!("'{raw}' is not an observation id")))
}

/// `PUT /api/semantic-policy/hits/{id}/label`.
pub async fn label_hit(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
    Json(body): Json<LabelRequest>,
) -> ApiResult<Json<Value>> {
    let id = parse_id(&id)?;
    let note = body.note.trim();
    if !state
        .db
        .label_semantic_observation(id, &body.label, note, &claims.username)
        .await?
    {
        return Err(ApiError::NotFound(format!("observation {id}")));
    }
    audit(
        &state,
        &claims,
        "semantic_policy.label",
        Some(&id.to_string()),
        json!({ "label": body.label, "note": note }),
    )
    .await;
    Ok(Json(
        json!({ "success": true, "data": { "id": id, "label": body.label, "note": note } }),
    ))
}

/// `DELETE /api/semantic-policy/hits/{id}/label`.
pub async fn unlabel_hit(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let id = parse_id(&id)?;
    if !state.db.unlabel_semantic_observation(id).await? {
        return Err(ApiError::NotFound(format!("label of observation {id}")));
    }
    audit(
        &state,
        &claims,
        "semantic_policy.unlabel",
        Some(&id.to_string()),
        json!({}),
    )
    .await;
    Ok(Json(json!({ "success": true })))
}

/// Check the sites a change names against the sites this node routes and
/// compile the result, so an unknown family or site is refused before
/// anything is stored.
fn check_change(
    state: &AppState,
    change: &SemanticStageChange,
    entries: &[SemanticPolicyEntry],
) -> ApiResult<Vec<SemanticPolicyEntry>> {
    if AttackKind::from_config_key(&change.family).is_none() {
        return Err(ApiError::Unprocessable(format!(
            "unknown attack family '{}'",
            change.family
        )));
    }
    let (_, known, _) = sites(state);
    if let Some(unknown) = change.sites.iter().find(|s| !known.contains(*s)) {
        return Err(ApiError::Unprocessable(format!("no site with code '{unknown}'")));
    }
    let next = change.apply(entries).map_err(ApiError::Unprocessable)?;
    SemanticSitePolicy::compile(0, &next).map_err(ApiError::Unprocessable)?;
    Ok(next)
}

/// Body of [`preview`]: a candidate change, or an earlier version to restore.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreviewRequest {
    #[serde(default)]
    pub change: Option<SemanticStageChange>,
    #[serde(default)]
    pub version: Option<i64>,
    #[serde(default)]
    pub hours: Option<i64>,
    #[serde(default)]
    pub limit: Option<i64>,
}

/// `POST /api/semantic-policy/preview`.
pub async fn preview(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Json(body): Json<PreviewRequest>,
) -> ApiResult<Json<Value>> {
    let (version, entries) = current(&state).await?;
    let (candidate_entries, sites_filter, family_filter) = match (&body.change, body.version) {
        (Some(change), None) => {
            let next = check_change(&state, change, &entries)?;
            let sites = (!change.sites.is_empty()).then(|| change.sites.clone());
            (next, sites, Some(change.family.clone()))
        }
        (None, Some(target)) => {
            let row = state
                .db
                .get_semantic_policy_version(target)
                .await?
                .ok_or_else(|| ApiError::NotFound(format!("semantic policy version {target}")))?;
            (entries_of(&row)?, None, None)
        }
        _ => {
            return Err(ApiError::BadRequest(
                "give either a change or a version to preview".to_owned(),
            ));
        }
    };
    let hours = body.hours.unwrap_or(DEFAULT_PREVIEW_HOURS).clamp(1, MAX_PREVIEW_HOURS);
    let since = chrono::Utc::now() - chrono::TimeDelta::hours(hours);
    let rows = state
        .db
        .semantic_replay_rows(
            since,
            sites_filter.as_deref(),
            family_filter.as_deref(),
            body.limit.unwrap_or(DEFAULT_PREVIEW_ROWS),
        )
        .await?;
    let inputs: Vec<ReplayInput> = rows
        .into_iter()
        .filter_map(|row| {
            Some(ReplayInput {
                id: row.id.to_string(),
                host_code: row.host_code,
                client_ip: row.client_ip,
                recommendation: parse_action(&row.recommendation)?,
                family: row.family.as_deref().and_then(AttackKind::from_config_key),
                enforce_safe: row.enforce_safe,
                label: row.label,
                created_at: row.created_at.to_rfc3339(),
            })
        })
        .collect();
    let current_policy = SemanticSitePolicy::compile(version, &entries).map_err(ApiError::Unprocessable)?;
    let candidate = SemanticSitePolicy::compile(0, &candidate_entries).map_err(ApiError::Unprocessable)?;
    let config = state.engine.content_security_config();
    let (_, _, log_only) = sites(&state);
    let report = site_policy::replay(&config, &current_policy, &candidate, &log_only, &inputs);
    let lane_runs = config.enabled && config.enforcement_mode != waf_engine::checks::EnforcementMode::Off;

    let candidate_json = serde_json::to_value(&candidate_entries).map_err(|e| ApiError::Internal(e.into()))?;
    let candidate_digest = waf_common::operations::canonical_json_sha256(&candidate_json);
    let replay_mode = "historical_recompute";
    let expires_at = chrono::Utc::now() + chrono::TimeDelta::seconds(PREVIEW_TTL_SECS);
    let report_json = serde_json::to_value(&report).map_err(|e| ApiError::Internal(e.into()))?;
    let single_site = sites_filter
        .as_deref()
        .filter(|s| s.len() == 1)
        .and_then(|s| s.first().map(String::as_str));
    let stored_preview = state
        .db
        .create_semantic_policy_preview(
            single_site,
            version,
            &candidate_digest,
            replay_mode,
            hours.saturating_mul(3600),
            &report_json,
            Some(&claims.username),
            expires_at,
        )
        .await?;

    Ok(Json(json!({
        "success": true,
        "data": {
            "preview_id": stored_preview.id,
            "base_version": version,
            "from_version": version,
            "candidate_digest": candidate_digest,
            "replay_mode": replay_mode,
            "expires_at": expires_at.to_rfc3339(),
            "candidate_entries": candidate_entries,
            "window_hours": hours,
            "lane_runs": lane_runs,
            "assumptions": [
                "the restart warmup has elapsed and the circuit breaker is closed",
                "rows written before B05 carry no blind-view flag and are replayed as enforceable",
            ],
            "report": report,
        }
    })))
}

/// Body of [`stage`].
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageRequest {
    pub family: String,
    /// `off`, `log_only`, `enforce` or `inherit`.
    pub mode: String,
    #[serde(default)]
    pub rollout_bps: u32,
    /// Host codes; empty means every site.
    #[serde(default)]
    pub sites: Vec<String>,
    #[serde(default)]
    pub reason: String,
    /// Optional optimistic concurrency guard; returns `409` if the policy moved.
    #[serde(default)]
    pub expected_version: Option<i64>,
    /// Optional persisted preview id; verified for freshness, base version and
    /// candidate digest before committing.
    #[serde(default)]
    pub preview_id: Option<Uuid>,
}

impl StageRequest {
    fn change(&self) -> SemanticStageChange {
        SemanticStageChange {
            family: self.family.clone(),
            mode: self.mode.clone(),
            rollout_bps: self.rollout_bps,
            sites: self.sites.clone(),
        }
    }
}

/// Store `entries` as a new version, apply it, publish it and audit it.
async fn commit(
    state: &AppState,
    claims: &Claims,
    parent: i64,
    entries: &[SemanticPolicyEntry],
    action: &str,
    reason: &str,
    rolled_back_to: Option<i64>,
    detail: Value,
) -> ApiResult<SemanticPolicyVersion> {
    let value = serde_json::to_value(entries).map_err(|e| ApiError::Internal(e.into()))?;
    let row = state
        .db
        .insert_semantic_policy_version(parent, &value, action, reason, &claims.username, rolled_back_to)
        .await?;
    if let Err(e) = state.engine.install_semantic_policy(row.id, entries) {
        // Checked before the insert; only a race with a code change gets here.
        warn!(version = row.id, "stored semantic policy did not compile: {e}");
        return Err(ApiError::Unprocessable(e));
    }
    crate::cluster_policy::publish_kind(state, waf_engine::PolicyKind::SemanticPolicy).await;
    audit(
        state,
        claims,
        &format!("semantic_policy.{action}"),
        Some(&row.id.to_string()),
        detail,
    )
    .await;
    Ok(row)
}

/// `POST /api/semantic-policy/stage`.
pub async fn stage(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Json(body): Json<StageRequest>,
) -> ApiResult<Json<Value>> {
    let (version, entries) = current(&state).await?;
    if let Some(expected) = body.expected_version
        && expected != version
    {
        return Err(ApiError::VersionConflict(waf_common::operations::VersionConflict {
            resource_kind: "semantic_policy".to_owned(),
            resource_id: "global".to_owned(),
            expected_version: expected,
            current_version: version,
            current_digest: None,
            message: format!("semantic policy is at version {version}, not {expected}; reload and preview again"),
        }));
    }
    let change = body.change();
    let next = check_change(&state, &change, &entries)?;
    if next == entries {
        return Err(ApiError::Conflict("the change leaves the policy as it is".to_owned()));
    }
    if let Some(preview_id) = body.preview_id {
        let Some(preview) = state.db.get_semantic_policy_preview(preview_id).await? else {
            return Err(ApiError::NotFound(format!("semantic policy preview {preview_id}")));
        };
        if preview.expires_at < chrono::Utc::now() {
            return Err(ApiError::Conflict(format!(
                "preview {preview_id} expired at {}; run a fresh preview before staging",
                preview.expires_at.to_rfc3339()
            )));
        }
        if preview.consumed_at.is_some() {
            return Err(ApiError::Conflict(format!(
                "preview {preview_id} has already been applied"
            )));
        }
        if preview.base_version != version {
            return Err(ApiError::VersionConflict(waf_common::operations::VersionConflict {
                resource_kind: "semantic_policy".to_owned(),
                resource_id: "global".to_owned(),
                expected_version: preview.base_version,
                current_version: version,
                current_digest: None,
                message: format!(
                    "preview {preview_id} was computed against version {}, but version {version} is now active",
                    preview.base_version
                ),
            }));
        }
        let next_json = serde_json::to_value(&next).map_err(|e| ApiError::Internal(e.into()))?;
        let next_digest = waf_common::operations::canonical_json_sha256(&next_json);
        if preview.candidate_digest != next_digest {
            return Err(ApiError::Conflict(format!(
                "preview {preview_id} does not match the staged candidate policy; run a fresh preview"
            )));
        }
    }
    let reason = body.reason.trim();
    let row = commit(
        &state,
        &claims,
        version,
        &next,
        "stage",
        reason,
        None,
        json!({
            "from_version": version,
            "family": change.family,
            "mode": change.mode,
            "rollout_bps": change.rollout_bps,
            "sites": change.sites,
            "reason": reason,
            "preview_id": body.preview_id,
        }),
    )
    .await?;
    if let Some(preview_id) = body.preview_id {
        let _ = state.db.consume_semantic_policy_preview(preview_id).await;
    }
    Ok(Json(json!({ "success": true, "data": version_json(&row) })))
}

/// Body of [`pause`]: halt enforcement for a family on selected sites (or all
/// sites) immediately by switching to `log_only` with `rollout_bps = 0`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PauseRequest {
    pub family: String,
    #[serde(default)]
    pub sites: Vec<String>,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub expected_version: Option<i64>,
}

/// `POST /api/semantic-policy/pause`.
pub async fn pause(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Json(body): Json<PauseRequest>,
) -> ApiResult<Json<Value>> {
    let (version, entries) = current(&state).await?;
    if let Some(expected) = body.expected_version
        && expected != version
    {
        return Err(ApiError::VersionConflict(waf_common::operations::VersionConflict {
            resource_kind: "semantic_policy".to_owned(),
            resource_id: "global".to_owned(),
            expected_version: expected,
            current_version: version,
            current_digest: None,
            message: format!("semantic policy is at version {version}, not {expected}"),
        }));
    }
    let change = SemanticStageChange {
        family: body.family.clone(),
        mode: "log_only".to_owned(),
        rollout_bps: 0,
        sites: body.sites.clone(),
    };
    let next = check_change(&state, &change, &entries)?;
    let reason = if body.reason.trim().is_empty() {
        "paused enforcement"
    } else {
        body.reason.trim()
    };
    let row = commit(
        &state,
        &claims,
        version,
        &next,
        "pause",
        reason,
        None,
        json!({
            "from_version": version,
            "family": change.family,
            "sites": change.sites,
            "reason": reason,
        }),
    )
    .await?;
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

/// `POST /api/semantic-policy/rollback`.
pub async fn rollback(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Json(body): Json<RollbackRequest>,
) -> ApiResult<Json<Value>> {
    let reason = body.reason.trim();
    if reason.is_empty() {
        return Err(ApiError::Unprocessable("a rollback needs a reason".to_owned()));
    }
    let Some(head) = state.db.latest_semantic_policy().await? else {
        return Err(ApiError::Conflict("no semantic policy was ever staged".to_owned()));
    };
    let (target, entries) = match body.to_version {
        Some(id) if id == head.id => {
            return Err(ApiError::Conflict(format!("version {id} is already in force")));
        }
        Some(id) => {
            let row = state
                .db
                .get_semantic_policy_version(id)
                .await?
                .ok_or_else(|| ApiError::NotFound(format!("semantic policy version {id}")))?;
            (id, entries_of(&row)?)
        }
        // The version this one was made from; 0 is the empty policy.
        None if head.parent_id == 0 => (0, Vec::new()),
        None => {
            let row = state
                .db
                .get_semantic_policy_version(head.parent_id)
                .await?
                .ok_or_else(|| ApiError::NotFound(format!("semantic policy version {}", head.parent_id)))?;
            (row.id, entries_of(&row)?)
        }
    };
    SemanticSitePolicy::compile(0, &entries).map_err(ApiError::Unprocessable)?;
    let row = commit(
        &state,
        &claims,
        head.id,
        &entries,
        "rollback",
        reason,
        Some(target),
        json!({ "from_version": head.id, "to_version": target, "reason": reason }),
    )
    .await?;
    Ok(Json(json!({ "success": true, "data": version_json(&row) })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hit_is_enforced_only_when_the_request_was_blocked() {
        let hit = |effective: Option<&str>| SemanticHit {
            id: Uuid::nil(),
            host_code: "h".to_owned(),
            client_ip: "203.0.113.9".to_owned(),
            req_id: "r".to_owned(),
            scope: "body".to_owned(),
            request_score: 80,
            recommendation: "block".to_owned(),
            degraded: false,
            observations: json!([{ "attack": "xss", "rule_key": "xss.script_tag" }]),
            created_at: chrono::Utc::now(),
            family: Some("xss".to_owned()),
            enforce_safe: Some(true),
            effective_action: effective.map(str::to_owned),
            label: None,
            label_note: None,
            labelled_by: None,
            labelled_at: None,
        };
        assert_eq!(HitDto::from(hit(Some("block"))).outcome, "enforced");
        assert_eq!(HitDto::from(hit(Some("log"))).outcome, "shadow");
        let legacy = HitDto::from(hit(None));
        assert_eq!(legacy.outcome, "shadow");
        assert_eq!(legacy.signals.len(), 1);
    }

    #[test]
    fn a_stage_request_carries_the_change_and_its_reason() {
        let body: StageRequest = serde_json::from_value(json!({
            "family": "sql_injection", "mode": "enforce", "rollout_bps": 500,
            "sites": ["shop"], "reason": "precision 0.98 over 7 days"
        }))
        .expect("parses");
        let change = body.change();
        assert_eq!(change.family, "sql_injection");
        assert_eq!(change.sites, vec!["shop".to_owned()]);
        assert!(serde_json::from_value::<StageRequest>(json!({ "family": "xss", "mode": "enforce", "x": 1 })).is_err());
        assert_eq!(body.reason, "precision 0.98 over 7 days");
    }

    #[test]
    fn precision_is_absent_without_labels() {
        assert_eq!(ratio(0, 0), None);
        assert_eq!(ratio(3, 4), Some(0.75));
    }

    #[test]
    fn a_rollback_request_needs_its_reason_field() {
        assert!(serde_json::from_value::<RollbackRequest>(json!({ "to_version": 3 })).is_err());
    }
}
