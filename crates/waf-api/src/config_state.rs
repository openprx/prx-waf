//! Declarative configuration over the admin API (C03).
//!
//! * `GET /api/config/export` answers the live configuration as a document
//!   (`prx-waf export`) and as the objects a plan is made from (`prx-waf
//!   apply` and `diff`), with the ids the writes need.
//! * `POST /api/config/diff` compares a supplied document with the live
//!   state.
//! * `POST /api/config/revisions` records a document `prx-waf apply` put in
//!   force; `GET /api/config/revisions` lists them.
//! * `GET /api/config/drift` compares the newest recorded document with the
//!   live state: what was changed outside Git since the last apply. The
//!   admin UI's drift page shows it.
//!
//! Writes go through the existing per-object routes, so each change is
//! authorised, audited, applied and published to the cluster like one made
//! in the UI. The comparison is `waf_common::declarative::diff`, the one the
//! CLI runs.

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tracing::warn;
use waf_common::api_security::ApiPolicy;
use waf_common::declarative::{
    ALL_SITES, BackendSpec, CODE_PREFIX, ConfigDocument, CustomRuleSpec, DesiredState, LiveObject, LiveState,
    RuleOverrideSpec, SemanticEntrySpec, SiteSpec, UpstreamSpec, diff, port_of, site_key,
};
use waf_storage::models::Host;
use waf_storage::{ConfigRevision, NewConfigRevision};

use crate::auth::Claims;
use crate::error::{ApiError, ApiResult};
use crate::handlers::stored_rate_limit;
use crate::state::AppState;

/// Most revisions one list answers.
const MAX_REVISIONS: i64 = 200;

fn internal(e: impl std::fmt::Display) -> ApiError {
    ApiError::Internal(anyhow::anyhow!("{e}"))
}

/// Host code to site key, for the sites the admin API stores.
struct Sites(HashMap<String, String>);

impl Sites {
    /// The site reference of a stored host code: `*`, the site's key, or
    /// `code:<code>` for a code no stored site has.
    fn reference(&self, code: &str) -> String {
        if code.is_empty() || code == ALL_SITES {
            return ALL_SITES.to_owned();
        }
        self.0
            .get(code)
            .cloned()
            .unwrap_or_else(|| format!("{CODE_PREFIX}{code}"))
    }
}

fn site_spec(host: &Host) -> Result<SiteSpec, String> {
    Ok(SiteSpec {
        host: host.host.clone(),
        port: port_of(host.port, "port")?,
        ssl: host.ssl,
        guard: host.guard_status,
        enabled: host.start_status,
        log_only: host.log_only_mode,
        upstream: UpstreamSpec {
            host: host.remote_host.clone(),
            port: port_of(host.remote_port, "remote_port")?,
            ip: host.remote_ip.clone(),
        },
        remarks: host.remarks.clone(),
        cert_file: host.cert_file.clone(),
        key_file: host.key_file.clone(),
        defense: host
            .defense_json
            .as_ref()
            .and_then(|d| serde_json::from_value(d.clone()).ok()),
        load_balance: waf_common::LoadBalanceStrategy::from_stage(host.load_balance_stage),
        backends: None,
        rate_limits: None,
        api_policy: None,
    })
}

/// The live configuration, read from the database.
///
/// # Errors
///
/// When the database cannot be read or a stored row cannot be represented.
pub async fn live_state(state: &AppState) -> ApiResult<LiveState> {
    let mut objects = Vec::new();
    let hosts = state.db.list_hosts().await?;
    let mut codes = HashMap::with_capacity(hosts.len());
    for host in &hosts {
        let spec = site_spec(host).map_err(|e| internal(format!("site {}: {e}", host.code)))?;
        let key = site_key(&spec.host, spec.port);
        codes.insert(host.code.clone(), key.clone());
        objects.push(LiveObject::site(&host.id.to_string(), &host.code, &spec).map_err(internal)?);
        let limits = stored_rate_limit(&host.code, host.rate_limit_json.as_ref());
        objects.push(LiveObject::rate_limits(&key, &host.code, &limits).map_err(internal)?);
        let row = state.db.latest_api_policy(&host.code).await?;
        let policy = row
            .as_ref()
            .map(crate::api_security::policy_of)
            .transpose()?
            .unwrap_or_else(ApiPolicy::default);
        let digest = match policy.spec_id {
            Some(id) => state.db.get_api_spec(&host.code, id).await?.map(|s| s.summary.sha256),
            None => None,
        };
        objects.push(
            LiveObject::api_policy(&key, &host.code, &policy, digest.as_deref(), row.as_ref().map(|r| r.id))
                .map_err(internal)?,
        );
    }
    let sites = Sites(codes);
    for backend in state.db.list_lb_backends(None).await? {
        let spec = BackendSpec {
            host: backend.backend_host.clone(),
            port: port_of(backend.backend_port, "backend_port").map_err(internal)?,
            weight: u32::try_from(backend.weight).unwrap_or_default(),
            enabled: backend.enabled,
            health_check_url: backend.health_check_url.clone(),
            health_check_interval_secs: u32::try_from(backend.health_check_interval_secs).unwrap_or_default(),
        };
        objects.push(
            LiveObject::backend(
                &backend.id.to_string(),
                &sites.reference(&backend.host_code),
                &backend.host_code,
                &spec,
            )
            .map_err(internal)?,
        );
    }
    for rule in state.db.list_custom_rules(None).await? {
        let spec = CustomRuleSpec {
            site: sites.reference(&rule.host_code),
            name: rule.name.clone(),
            description: rule.description.clone(),
            priority: rule.priority,
            enabled: rule.enabled,
            condition_op: rule.condition_op.clone(),
            conditions: rule.conditions.clone(),
            action: rule.action.clone(),
            action_status: rule.action_status,
            action_msg: rule.action_msg.clone(),
            script: rule.script.clone(),
        };
        objects.push(
            LiveObject::custom_rule(&rule.id.to_string(), &rule.host_code, &spec, i64::from(rule.version))
                .map_err(internal)?,
        );
    }
    for row in state.db.list_rule_overrides().await? {
        let code = row.host_code.as_deref().unwrap_or(ALL_SITES);
        let spec = RuleOverrideSpec {
            rule_id: row.rule_id.clone(),
            site: sites.reference(code),
            enabled: row.enabled,
            action: row.action_override.clone(),
            note: row.note.clone(),
        };
        objects
            .push(LiveObject::rule_override(&row.id.to_string(), row.host_code.as_deref(), &spec).map_err(internal)?);
    }
    let (version, entries) = crate::semantic_policy::current(state).await?;
    for entry in entries {
        let spec = SemanticEntrySpec {
            site: sites.reference(&entry.host_code),
            family: entry.family.clone(),
            mode: entry.mode.clone(),
            rollout_bps: entry.rollout_bps,
        };
        let code = (entry.host_code != ALL_SITES).then_some(entry.host_code.as_str());
        objects.push(LiveObject::semantic(code, &spec, version).map_err(internal)?);
    }
    let mut live = LiveState::new(objects);
    for prov in state.sites.provenance_snapshot() {
        if !prov.served {
            live.runtime_overrides.push(waf_common::declarative::RuntimeOverride {
                kind: waf_common::declarative::Kind::Site,
                key: prov.route_key,
                status: "pending_override".to_owned(),
                reason: prov.reason.unwrap_or_else(|| "local_toml_override".to_owned()),
                shadowed_by: prov.shadowed_by,
            });
        }
    }
    Ok(live)
}

/// The plan from `document` to the live state, or the document's problems
/// as a `422`.
async fn plan_for(state: &AppState, document: &ConfigDocument) -> ApiResult<waf_common::declarative::Plan> {
    let desired = DesiredState::from_document(document).map_err(|errors| ApiError::Unprocessable(errors.join("; ")))?;
    let live = live_state(state).await?;
    Ok(diff(&desired, &live))
}

/// The SHA-256 of a document's canonical JSON.
fn document_digest(document: &Value) -> ApiResult<String> {
    let bytes = serde_json::to_vec(document).map_err(internal)?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

fn revision_json(row: &ConfigRevision, with_document: bool) -> Value {
    let mut value = json!({
        "id": row.id,
        "sha256": row.sha256,
        "name": row.name,
        "revision": row.revision,
        "prune": row.prune,
        "summary": row.summary,
        "applied_by": row.applied_by,
        "created_at": row.created_at.to_rfc3339(),
    });
    if with_document && let Some(object) = value.as_object_mut() {
        object.insert("document".to_owned(), row.document.clone());
    }
    value
}

// ─── Handlers ────────────────────────────────────────────────────────────────

/// `GET /api/config/export`.
pub async fn export(State(state): State<Arc<AppState>>) -> ApiResult<Json<Value>> {
    let live = live_state(&state).await?;
    let document = live.to_document().map_err(internal)?;
    Ok(Json(json!({
        "success": true,
        "data": {
            "document": document,
            "objects": live.objects,
            "conflicts": live.conflicts,
            "runtime_overrides": live.runtime_overrides,
        }
    })))
}

/// Body of [`diff_document`] and [`record_revision`].
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocumentRequest {
    pub document: ConfigDocument,
    /// Whether the apply deleted what the document does not declare.
    #[serde(default)]
    pub prune: bool,
    /// What the apply did (counts by operation), kept with the revision.
    #[serde(default)]
    pub summary: Option<Value>,
}

/// `POST /api/config/diff`.
pub async fn diff_document(
    State(state): State<Arc<AppState>>,
    Json(body): Json<DocumentRequest>,
) -> ApiResult<Json<Value>> {
    let plan = plan_for(&state, &body.document).await?;
    Ok(Json(json!({
        "success": true,
        "data": {
            "summary": plan.summary(),
            "in_sync": plan.in_sync(),
            "deployed": plan.in_sync(),
            "runtime_overrides": plan.runtime_overrides,
            "plan": plan,
        }
    })))
}

/// `GET /api/config/drift`: the newest recorded document against the live
/// state. `revision` is `null` when nothing was ever applied.
pub async fn drift(State(state): State<Arc<AppState>>) -> ApiResult<Json<Value>> {
    let Some(row) = state.db.latest_config_revision().await? else {
        return Ok(Json(json!({
            "success": true,
            "data": { "revision": null, "plan": null, "summary": null, "in_sync": null }
        })));
    };
    let document: ConfigDocument = serde_json::from_value(row.document.clone())
        .map_err(|e| internal(format!("config revision {} does not decode: {e}", row.id)))?;
    let plan = plan_for(&state, &document).await?;
    Ok(Json(json!({
        "success": true,
        "data": {
            "revision": revision_json(&row, false),
            "summary": plan.summary(),
            "in_sync": plan.in_sync(),
            "deployed": plan.in_sync(),
            "runtime_overrides": plan.runtime_overrides,
            "plan": plan,
        }
    })))
}

/// Query of [`list_revisions`].
#[derive(Debug, Deserialize)]
pub struct RevisionQuery {
    pub limit: Option<i64>,
}

/// `GET /api/config/revisions`.
pub async fn list_revisions(
    State(state): State<Arc<AppState>>,
    Query(query): Query<RevisionQuery>,
) -> ApiResult<Json<Value>> {
    let rows = state
        .db
        .list_config_revisions(query.limit.unwrap_or(50).clamp(1, MAX_REVISIONS))
        .await?;
    let data: Vec<Value> = rows.iter().map(|r| revision_json(r, false)).collect();
    Ok(Json(json!({ "success": true, "data": data })))
}

/// `POST /api/config/revisions`: record a document `prx-waf apply` put in
/// force. The document is checked like a plan and stored redacted.
pub async fn record_revision(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Json(body): Json<DocumentRequest>,
) -> ApiResult<Json<Value>> {
    DesiredState::from_document(&body.document).map_err(|errors| ApiError::Unprocessable(errors.join("; ")))?;
    let redacted = body.document.redacted();
    let document = serde_json::to_value(&redacted).map_err(internal)?;
    let sha256 = document_digest(&document)?;
    let summary = body.summary.unwrap_or_else(|| json!({}));
    let name = redacted.metadata.name.as_deref().unwrap_or_default();
    let revision = redacted.metadata.revision.as_deref().unwrap_or_default();
    if name.chars().count() > 200 || revision.chars().count() > 200 {
        return Err(ApiError::Unprocessable(
            "metadata.name and metadata.revision are at most 200 characters".to_owned(),
        ));
    }
    // A run that changed nothing on the document already in force (a GitOps
    // job on a schedule) adds no row.
    let applied = summary.get("applied").and_then(Value::as_u64).unwrap_or(1);
    if applied == 0
        && let Some(latest) = state.db.latest_config_revision().await?
        && latest.sha256 == sha256
        && latest.prune == body.prune
    {
        let mut answer = revision_json(&latest, false);
        if let Some(object) = answer.as_object_mut() {
            object.insert("unchanged".to_owned(), Value::Bool(true));
        }
        return Ok(Json(json!({ "success": true, "data": answer })));
    }
    let row = state
        .db
        .insert_config_revision(&NewConfigRevision {
            document: &document,
            sha256: &sha256,
            name,
            revision,
            prune: body.prune,
            summary: &summary,
            applied_by: &claims.username,
        })
        .await?;
    if let Err(e) = state
        .db
        .create_audit_log(
            Some(&claims.username),
            "config.apply",
            Some("config_revision"),
            Some(&row.id.to_string()),
            Some(json!({ "sha256": sha256, "name": name, "revision": revision, "prune": body.prune, "summary": summary })),
            None,
        )
        .await
    {
        warn!("audit_log write failed: {e}");
    }
    Ok(Json(json!({ "success": true, "data": revision_json(&row, false) })))
}
