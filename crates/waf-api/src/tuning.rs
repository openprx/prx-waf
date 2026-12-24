//! Assisted tuning (C06, pilot): suggestions with evidence, applied only
//! after a person approves them, through the change path that already exists
//! for each kind, and revertible.
//!
//! Suggestions are made by fixed rules from stored events (redacted under
//! `[privacy]`), labels and the API inventory; nothing is learned or
//! trained. Each suggestion carries its evidence (counts, a time window,
//! labels, the busiest paths, sample event ids) and an impact estimate.
//!
//! | Kind | Made when | Applying it |
//! |---|---|---|
//! | `crs_rule_override` | a CRS rule's hits on a site are labelled false positive (none true positive), or come from many clients that set off no other rule | rule override `action_override = log` for the site (`/api/rules/overrides`) |
//! | `custom_rule_narrow` | a custom rule's hits on some paths are labelled false positive (none true positive) | a new version of the rule excluding those paths (`PUT /api/custom-rules/{id}`) |
//! | `api_add_route` | an undocumented API route has steady traffic over days | a new version of the site's OpenAPI document with the route, put in force (`/api/api-security`) |
//!
//! | Route | What it does |
//! |---|---|
//! | `GET /api/tuning/suggestions` | the suggestions of the sites the caller can read |
//! | `GET /api/tuning/suggestions/{id}` | one suggestion |
//! | `POST /api/tuning/generate` | run the rules now (one site, or every site for a global role) |
//! | `POST /api/tuning/suggestions/{id}/apply` | approve and apply (approval action `tuning.apply`) |
//! | `POST /api/tuning/suggestions/{id}/dismiss` | decline |
//! | `POST /api/tuning/suggestions/{id}/revert` | undo an applied suggestion |
//! | `PUT`/`DELETE /api/security-events/{id}/label` | label an event true or false positive |
//!
//! An optional advisor (`[tuning.advisor]`, off by default) receives the
//! redacted evidence of each new suggestion and may answer a note shown with
//! it; it never changes what a suggestion does.

use std::fmt::Write as _;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::{Extension, Json};
use chrono::{DateTime, TimeDelta, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tracing::{info, warn};
use uuid::Uuid;
use waf_common::api_security::ApiPolicy;
use waf_common::tuning::{EventLabel, SuggestionKind, SuggestionStatus, TuningConfig};
use waf_engine::api_schema::spec::parse_document;
use waf_engine::api_schema::{CompiledSpec, SourceFormat};
use waf_storage::models::{CreateCustomRule, CreateRuleOverride, UpdateCustomRule};
use waf_storage::{NewTuningSuggestion, RuleHitStats, RulePathCount, TuningSuggestion, TuningSuggestionFilter};

use crate::auth::Claims;
use crate::authz::{Access, Permission};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

/// Busiest paths kept in the evidence.
const TOP_PATHS: i64 = 10;
/// Sample event ids kept in the evidence.
const SAMPLES: i64 = 10;
/// Paths a narrowed custom rule excludes at most.
const MAX_EXCLUDED_PATHS: usize = 20;
/// Paths read per rule: enough for the evidence and the exclusions.
const PATHS_READ: i64 = 20;
/// Rules read per run.
const MAX_RULES: i64 = 500;
/// Inventory routes read per run.
const MAX_ROUTES: i64 = 500;
/// Longest advisor note kept, in characters.
const MAX_ADVISOR_NOTE: usize = 2000;
/// Largest advisor answer read, in bytes.
const MAX_ADVISOR_BYTES: usize = 64 * 1024;

/// Rules that are never the subject of a suggestion: the CRS aggregate (it
/// names no single cause) and the API contract (tuned on its own page).
fn ignored_rule(rule_id: &str) -> bool {
    rule_id == "CRS-949110" || rule_id == "949110" || rule_id.starts_with(waf_common::api_security::RULE_ID_PREFIX)
}

/// Why a rule's hits look like false positives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Basis {
    /// Enough hits labelled false positive, none true positive.
    Labels,
    /// Many clients, none labelled true positive, and almost none of them
    /// set off any other rule.
    BenignTraffic,
}

impl Basis {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Labels => "labels",
            Self::BenignTraffic => "benign_traffic",
        }
    }
}

/// The basis of a CRS suggestion, if there is one.
fn crs_basis(s: &RuleHitStats, clients_with_other_rules: i64, cfg: &TuningConfig) -> Option<Basis> {
    if s.true_positive > 0 {
        return None;
    }
    if s.false_positive >= i64::from(cfg.min_false_positive_labels) {
        return Some(Basis::Labels);
    }
    let benign = s.hits >= i64::from(cfg.min_hits)
        && s.clients >= i64::from(cfg.min_clients)
        && clients_with_other_rules.saturating_mul(100)
            <= s.clients.saturating_mul(i64::from(cfg.max_other_rule_client_pct));
    benign.then_some(Basis::BenignTraffic)
}

/// The paths a narrowed custom rule should exclude: labelled false positive
/// and never true positive, busiest first.
fn paths_to_exclude(paths: &[RulePathCount]) -> Vec<String> {
    paths
        .iter()
        .filter(|p| p.false_positive > 0 && p.true_positive == 0 && !p.path.is_empty())
        .take(MAX_EXCLUDED_PATHS)
        .map(|p| p.path.clone())
        .collect()
}

/// A route the inventory folded (`/orders/{int}`) as a document path with
/// named parameters (`/orders/{p1}`), and the parameters with their schemas.
fn route_template(route: &str) -> (String, Vec<Value>) {
    let mut params = Vec::new();
    let mut out = String::new();
    for segment in route.split('/').filter(|s| !s.is_empty()) {
        let schema = match segment {
            "{int}" => Some(json!({ "type": "integer" })),
            "{uuid}" => Some(json!({ "type": "string", "format": "uuid" })),
            "{hex}" => Some(json!({ "type": "string", "pattern": "^[0-9a-fA-F]+$" })),
            "{token}" | "{str}" => Some(json!({ "type": "string" })),
            _ => None,
        };
        out.push('/');
        match schema {
            Some(schema) => {
                let name = format!("p{}", params.len() + 1);
                let _ = write!(out, "{{{name}}}");
                params.push(json!({ "name": name, "in": "path", "required": true, "schema": schema }));
            }
            None => out.push_str(segment),
        }
    }
    if out.is_empty() {
        out.push('/');
    }
    (out, params)
}

/// `route` relative to the document's base path, `None` when it is not
/// under it.
fn relative_to_base(route: &str, base: &str) -> Option<String> {
    let base = base.trim_end_matches('/');
    if base.is_empty() {
        return Some(route.to_owned());
    }
    let rest = route.strip_prefix(base)?;
    if rest.is_empty() {
        Some("/".to_owned())
    } else if rest.starts_with('/') {
        Some(rest.to_owned())
    } else {
        None
    }
}

/// A template with every parameter name dropped: `/a/{id}` → `/a/{}`.
fn template_shape(template: &str) -> String {
    template
        .split('/')
        .map(|seg| {
            if seg.starts_with('{') && seg.ends_with('}') {
                "{}"
            } else {
                seg
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Whether the document already has an operation for `method` on a path of
/// the inventory route's shape (a later version may document it).
fn documented(spec: &CompiledSpec, method: &str, route: &str) -> bool {
    let shape = template_shape(route);
    spec.operations
        .iter()
        .any(|op| op.method == method && template_shape(&op.template) == shape)
}

fn fingerprint(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p.as_bytes());
        h.update([0]);
    }
    hex::encode(h.finalize()).chars().take(32).collect()
}

fn window_json(since: DateTime<Utc>, now: DateTime<Utc>, hours: u32) -> Value {
    json!({ "from": since.to_rfc3339(), "to": now.to_rfc3339(), "hours": hours })
}

/// What one run of the rules did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct RunReport {
    /// New suggestions.
    pub created: usize,
    /// Open suggestions whose evidence was refreshed.
    pub refreshed: usize,
    /// Candidates not suggested again (dismissed recently, or applied).
    pub settled: usize,
}

struct Draft {
    host_code: String,
    kind: SuggestionKind,
    fingerprint: String,
    title: String,
    evidence: Value,
    impact: Value,
    change: Value,
}

/// Run every rule over the window, for one site or every site, and store
/// what they suggest.
///
/// # Errors
///
/// The database.
pub async fn generate(state: &AppState, host: Option<&str>) -> anyhow::Result<RunReport> {
    let cfg = state.governance.tuning.clone();
    let now = Utc::now();
    let since = now - TimeDelta::hours(i64::from(cfg.window_hours));
    let mut drafts = rule_drafts(state, &cfg, host, since, now).await?;
    drafts.extend(endpoint_drafts(state, &cfg, host, since, now).await?);
    let mut report = RunReport::default();
    let dismiss_days = i32::try_from(cfg.dismiss_days).unwrap_or(i32::MAX);
    for d in drafts {
        let stored = state
            .db
            .upsert_tuning_suggestion(
                &NewTuningSuggestion {
                    host_code: &d.host_code,
                    kind: d.kind.as_str(),
                    fingerprint: &d.fingerprint,
                    title: &d.title,
                    evidence: &d.evidence,
                    impact: &d.impact,
                    change: &d.change,
                },
                dismiss_days,
            )
            .await?;
        match stored {
            None => report.settled += 1,
            Some((row, true)) => {
                report.created += 1;
                if cfg.advisor.enabled {
                    advise(state, &cfg, &row).await;
                }
            }
            Some((row, false)) => {
                report.refreshed += 1;
                if cfg.advisor.enabled {
                    advise(state, &cfg, &row).await;
                }
            }
        }
    }
    if report.created > 0 {
        info!(
            created = report.created,
            refreshed = report.refreshed,
            "tuning suggestions made"
        );
    }
    Ok(report)
}

async fn rule_drafts(
    state: &AppState,
    cfg: &TuningConfig,
    host: Option<&str>,
    since: DateTime<Utc>,
    now: DateTime<Utc>,
) -> anyhow::Result<Vec<Draft>> {
    let rules = state
        .db
        .tuning_rule_stats(
            host,
            since,
            i64::from(cfg.min_hits),
            i64::from(cfg.min_false_positive_labels),
            MAX_RULES,
        )
        .await?;
    let overrides = state.db.list_rule_overrides().await?;
    let owasp = state.engine.owasp_check();
    let mut drafts = Vec::new();
    for s in rules {
        if ignored_rule(&s.rule_id) {
            continue;
        }
        if owasp.knows_rule(&s.rule_id) {
            // Already softened or off on this site: nothing to suggest.
            let tuned = overrides.iter().any(|o| {
                o.rule_id == s.rule_id
                    && o.host_code.as_deref() == Some(s.host_code.as_str())
                    && (o.enabled == Some(false) || o.action_override.as_deref() == Some("log"))
            });
            if tuned || state.db.get_host_by_code(&s.host_code).await?.is_none() {
                continue;
            }
            let ignore = vec!["CRS-949110".to_owned(), "949110".to_owned()];
            let others = state
                .db
                .tuning_clients_with_other_rules(&s.host_code, &s.rule_id, since, &ignore)
                .await?;
            if let Some(basis) = crs_basis(&s, others, cfg) {
                drafts.push(crs_draft(state, cfg, &s, basis, others, since, now).await?);
            }
        } else if let Ok(id) = Uuid::parse_str(&s.rule_id)
            && s.false_positive >= i64::from(cfg.min_false_positive_labels)
            && s.true_positive == 0
            && let Some(rule) = state.db.get_custom_rule(id).await?
            && rule.host_code == s.host_code
            && rule.enabled
            && rule.condition_op == "and"
            && rule.script.as_deref().is_none_or(|t| t.trim().is_empty())
            && let Some(draft) = custom_draft(state, cfg, &s, &rule, since, now).await?
        {
            drafts.push(draft);
        }
    }
    Ok(drafts)
}

/// The evidence every rule suggestion shares.
async fn rule_evidence(
    state: &AppState,
    cfg: &TuningConfig,
    s: &RuleHitStats,
    since: DateTime<Utc>,
    now: DateTime<Utc>,
) -> anyhow::Result<(Value, Vec<RulePathCount>)> {
    let paths = state
        .db
        .tuning_rule_paths(&s.host_code, &s.rule_id, since, PATHS_READ)
        .await?;
    let samples = state
        .db
        .tuning_rule_samples(&s.host_code, &s.rule_id, since, SAMPLES)
        .await?;
    let privacy = &state.governance.privacy;
    let top: Vec<Value> = paths
        .iter()
        .take(usize::try_from(TOP_PATHS).unwrap_or(10))
        .map(|p| {
            json!({
                "path": privacy.redact_path(&p.path),
                "hits": p.hits,
                "blocked": p.blocked,
                "false_positive": p.false_positive,
                "true_positive": p.true_positive,
            })
        })
        .collect();
    let evidence = json!({
        "window": window_json(since, now, cfg.window_hours),
        "rule_id": s.rule_id,
        "rule_name": s.rule_name,
        "hits": s.hits,
        "blocked": s.blocked,
        "clients": s.clients,
        "distinct_paths": s.paths,
        "labels": { "false_positive": s.false_positive, "true_positive": s.true_positive },
        "first_seen": s.first_seen.to_rfc3339(),
        "last_seen": s.last_seen.to_rfc3339(),
        "top_paths": top,
        "sample_event_ids": samples,
    });
    Ok((evidence, paths))
}

async fn crs_draft(
    state: &AppState,
    cfg: &TuningConfig,
    s: &RuleHitStats,
    basis: Basis,
    clients_with_other_rules: i64,
    since: DateTime<Utc>,
    now: DateTime<Utc>,
) -> anyhow::Result<Draft> {
    let (mut evidence, _) = rule_evidence(state, cfg, s, since, now).await?;
    if let Some(obj) = evidence.as_object_mut() {
        obj.insert("basis".to_owned(), json!(basis.as_str()));
        obj.insert("clients_with_other_rules".to_owned(), json!(clients_with_other_rules));
    }
    let why = match basis {
        Basis::Labels => format!("{} hit(s) labelled false positive", s.false_positive),
        Basis::BenignTraffic => format!("{} hits from {} clients that set off no other rule", s.hits, s.clients),
    };
    Ok(Draft {
        host_code: s.host_code.clone(),
        kind: SuggestionKind::CrsRuleOverride,
        fingerprint: s.rule_id.clone(),
        title: format!(
            "Score CRS rule {} ({}) no more on site {}: {why}",
            s.rule_id, s.rule_name, s.host_code
        ),
        evidence,
        impact: json!({
            "events_in_window": s.hits,
            "blocks_in_window": s.blocked,
            "blocks_avoided_at_most": s.blocked,
            "effect": "The rule keeps matching on this site and every match is still logged, but it no longer adds \
                       to the anomaly score. Blocks in the window it caused would not have happened unless other \
                       rules reached the threshold on their own; the number above is the upper bound.",
            "scope": "site",
        }),
        change: json!({
            "type": "rule_override",
            "rule_id": s.rule_id,
            "host_code": s.host_code,
            "action_override": "log",
        }),
    })
}

async fn custom_draft(
    state: &AppState,
    cfg: &TuningConfig,
    s: &RuleHitStats,
    rule: &waf_storage::models::CustomRule,
    since: DateTime<Utc>,
    now: DateTime<Utc>,
) -> anyhow::Result<Option<Draft>> {
    let (mut evidence, paths) = rule_evidence(state, cfg, s, since, now).await?;
    let exclude = paths_to_exclude(&paths);
    if exclude.is_empty() {
        return Ok(None);
    }
    let (events, blocks) = state
        .db
        .tuning_rule_hits_on_paths(&s.host_code, &s.rule_id, since, &exclude)
        .await?;
    if let Some(obj) = evidence.as_object_mut() {
        obj.insert("basis".to_owned(), json!(Basis::Labels.as_str()));
        obj.insert("rule_version".to_owned(), json!(rule.version));
    }
    let mut parts: Vec<&str> = vec![s.rule_id.as_str()];
    parts.extend(exclude.iter().map(String::as_str));
    Ok(Some(Draft {
        host_code: s.host_code.clone(),
        kind: SuggestionKind::CustomRuleNarrow,
        fingerprint: fingerprint(&parts),
        title: format!(
            "Exclude {} path(s) labelled false positive from custom rule \"{}\"",
            exclude.len(),
            rule.name
        ),
        evidence,
        impact: json!({
            "events_in_window": s.hits,
            "events_excluded": events,
            "blocks_excluded": blocks,
            "effect": "The rule stops matching requests to the excluded paths; everything else it matches stays \
                       as it is.",
        }),
        change: json!({
            "type": "custom_rule_narrow",
            "rule_id": rule.id,
            "rule_name": rule.name,
            "base_version": rule.version,
            "add_condition": { "field": "path", "operator": "not_in_list", "value": exclude },
        }),
    }))
}

async fn endpoint_drafts(
    state: &AppState,
    cfg: &TuningConfig,
    host: Option<&str>,
    since: DateTime<Utc>,
    now: DateTime<Utc>,
) -> anyhow::Result<Vec<Draft>> {
    let rows = state
        .db
        .tuning_endpoint_candidates(
            host,
            since,
            i64::from(cfg.min_endpoint_hits),
            i32::try_from(cfg.min_endpoint_days).unwrap_or(i32::MAX),
            MAX_ROUTES,
        )
        .await?;
    let runtime = state.engine.api_runtime();
    let mut drafts = Vec::new();
    for row in rows {
        let Some(site) = runtime.site(&row.host_code) else {
            continue;
        };
        let (Some(spec), Some(spec_id)) = (site.spec.as_ref(), site.policy.spec_id) else {
            continue;
        };
        let Some(relative) = relative_to_base(&row.route, &spec.base_path) else {
            continue;
        };
        let (path, params) = route_template(&relative);
        if row.method == "OTHER" || documented(spec, &row.method, &row.route) {
            continue;
        }
        let days = (row.last_seen - row.first_seen).num_hours() / 24;
        let default_mode = site.policy.default_mode;
        drafts.push(Draft {
            host_code: row.host_code.clone(),
            kind: SuggestionKind::ApiAddRoute,
            fingerprint: format!("{} {}", row.method, row.route),
            title: format!(
                "Document {} {} on site {}: {} requests over {days} day(s)",
                row.method, row.route, row.host_code, row.hits
            ),
            evidence: json!({
                "window": window_json(since, now, cfg.window_hours),
                "method": row.method,
                "route": row.route,
                "hits": row.hits,
                "violations": row.violations,
                "first_seen": row.first_seen.to_rfc3339(),
                "last_seen": row.last_seen.to_rfc3339(),
                "days": days,
                "document": { "spec_id": spec_id, "title": spec.title, "api_version": spec.api_version },
            }),
            impact: json!({
                "requests_in_inventory": row.hits,
                "unknown_endpoint_violations": row.violations,
                "unknown_endpoint_mode": site.policy.unknown_endpoint,
                "mode_after": default_mode,
                "effect": format!(
                    "The route becomes documented: its requests are validated in the default mode ({}) instead of \
                     being unknown endpoints ({}). The operation documents only its path parameters; refine it in \
                     the document.",
                    default_mode.as_str(),
                    site.policy.unknown_endpoint.as_str()
                ),
            }),
            change: json!({
                "type": "api_add_route",
                "host_code": row.host_code,
                "base_spec_id": spec_id,
                "method": row.method,
                "route": row.route,
                "path": path,
                "parameters": params,
            }),
        });
    }
    Ok(drafts)
}

// ─── Advisor (v1 custom HTTP + PRX remote + Tensvode local) ──────────────────

/// In-process circuit breaker protecting the tuning loop from slow or failing
/// external inference endpoints. Never participates in the request decision path.
struct AdvisorCircuitBreaker {
    consecutive_failures: std::sync::atomic::AtomicU32,
    open_until_epoch_secs: std::sync::atomic::AtomicU64,
}

impl AdvisorCircuitBreaker {
    const fn new() -> Self {
        Self {
            consecutive_failures: std::sync::atomic::AtomicU32::new(0),
            open_until_epoch_secs: std::sync::atomic::AtomicU64::new(0),
        }
    }

    fn now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    fn is_open(&self) -> bool {
        let until = self.open_until_epoch_secs.load(std::sync::atomic::Ordering::Acquire);
        until > Self::now_secs()
    }

    fn record_success(&self) {
        self.consecutive_failures.store(0, std::sync::atomic::Ordering::Release);
        self.open_until_epoch_secs
            .store(0, std::sync::atomic::Ordering::Release);
    }

    fn record_failure(&self, threshold: u32, cooldown_secs: u64) {
        let fails = self
            .consecutive_failures
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
            .saturating_add(1);
        if fails >= threshold.max(1) {
            self.open_until_epoch_secs.store(
                Self::now_secs().saturating_add(cooldown_secs.max(10)),
                std::sync::atomic::Ordering::Release,
            );
        }
    }
}

static ADVISOR_BREAKER: AdvisorCircuitBreaker = AdvisorCircuitBreaker::new();

/// Version identifier recorded with every archived advisor explanation.
const ADVISOR_ADAPTER_VERSION: &str = "advisor-v2";

/// Recursively redact sensitive keys before shipping tuning evidence to any
/// external or local inference advisor (D42 / D43).
fn redact_advisor_value(value: &Value, strict: bool) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                let is_secret = matches!(
                    lower.as_str(),
                    "authorization"
                        | "cookie"
                        | "set-cookie"
                        | "token"
                        | "access_token"
                        | "refresh_token"
                        | "api_key"
                        | "secret"
                        | "password"
                        | "private_key"
                        | "raw_body"
                );
                let is_strict_pii = strict && matches!(lower.as_str(), "client_ip" | "ip" | "email" | "user_agent");
                if is_secret || is_strict_pii {
                    out.insert(k.clone(), Value::String("[REDACTED]".to_owned()));
                } else {
                    out.insert(k.clone(), redact_advisor_value(v, strict));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(|v| redact_advisor_value(v, strict)).collect()),
        other => other.clone(),
    }
}

/// Enforce provider URL invariants: `tensvode_local` must target loopback only
/// so local inference traffic never leaks off-host.
fn validate_advisor_target(cfg: &TuningConfig) -> anyhow::Result<()> {
    let raw = cfg.advisor.url.trim();
    let parsed = reqwest::Url::parse(raw).map_err(|e| anyhow::anyhow!("invalid advisor url '{raw}': {e}"))?;
    if cfg.advisor.provider == waf_common::tuning::AdvisorProvider::TensvodeLocal {
        let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
        let is_loopback =
            host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "[::1]" || host.starts_with("127.");
        anyhow::ensure!(
            is_loopback,
            "tensvode_local advisor must target a loopback host (127.0.0.1 / ::1 / localhost), got '{host}'"
        );
    }
    Ok(())
}

/// Send a new suggestion's redacted evidence to the configured advisor and
/// archive its explanation alongside provider/model/evidence-digest metadata.
/// Failures or an open circuit breaker are logged; the deterministic local
/// suggestion stands.
async fn advise(state: &AppState, cfg: &TuningConfig, row: &TuningSuggestion) {
    if ADVISOR_BREAKER.is_open() {
        warn!(
            provider = cfg.advisor.provider.as_str(),
            "tuning advisor circuit breaker is open; keeping local deterministic suggestion"
        );
        return;
    }
    let strict = !cfg.advisor.redaction_level.eq_ignore_ascii_case("standard");
    let redacted_evidence = redact_advisor_value(&row.evidence, strict);
    let evidence_digest = waf_common::operations::canonical_json_sha256(&redacted_evidence);
    let payload = json!({
        "schema": "prx-waf.tuning.suggestion.v1",
        "redaction_level": cfg.advisor.redaction_level,
        "evidence_digest": evidence_digest,
        "kind": row.kind,
        "title": row.title,
        "evidence": redacted_evidence,
        "impact": redact_advisor_value(&row.impact, strict),
        "change": redact_advisor_value(&row.change, strict),
    });
    match ask_advisor(cfg, &payload).await {
        Ok(Some(note)) => {
            ADVISOR_BREAKER.record_success();
            let model = (!cfg.advisor.model.trim().is_empty()).then_some(cfg.advisor.model.trim());
            let version_tag = format!(
                "{ADVISOR_ADAPTER_VERSION}:sha256:{}",
                &evidence_digest[..evidence_digest.len().min(16)]
            );
            if let Err(e) = state
                .db
                .set_tuning_advisor_archive(row.id, &note, cfg.advisor.provider.as_str(), model, &version_tag)
                .await
            {
                warn!("could not store the advisor note: {e}");
            }
        }
        Ok(None) => {
            ADVISOR_BREAKER.record_success();
        }
        Err(e) => {
            ADVISOR_BREAKER.record_failure(
                cfg.advisor.circuit_breaker_threshold,
                cfg.advisor.circuit_breaker_cooldown_secs,
            );
            warn!(
                provider = cfg.advisor.provider.as_str(),
                "tuning advisor did not answer (local suggestion preserved): {e}"
            );
        }
    }
}

fn build_inference_body(cfg: &TuningConfig, payload: &Value) -> Value {
    match cfg.advisor.provider {
        waf_common::tuning::AdvisorProvider::PrxRemote | waf_common::tuning::AdvisorProvider::TensvodeLocal => {
            let evidence_str = serde_json::to_string(payload).unwrap_or_default();
            json!({
                "model": cfg.advisor.model.trim(),
                "temperature": 0.0,
                "max_tokens": 512,
                "response_format": { "type": "json_object" },
                "messages": [
                    {
                        "role": "system",
                        "content": "You are a WAF rule-tuning analyst. Review the redacted statistical evidence and respond ONLY with a JSON object {\"note\": \"concise explanation with caveats\"}. Do not invent rules or modify policy directly."
                    },
                    {
                        "role": "user",
                        "content": evidence_str
                    }
                ]
            })
        }
        waf_common::tuning::AdvisorProvider::CustomHttp | waf_common::tuning::AdvisorProvider::None => payload.clone(),
    }
}

fn parse_advisor_response(
    provider: waf_common::tuning::AdvisorProvider,
    bytes: &[u8],
) -> anyhow::Result<Option<String>> {
    match provider {
        waf_common::tuning::AdvisorProvider::PrxRemote | waf_common::tuning::AdvisorProvider::TensvodeLocal => {
            let root: Value = serde_json::from_slice(bytes)?;
            let content = root
                .pointer("/choices/0/message/content")
                .and_then(Value::as_str)
                .or_else(|| root.get("note").and_then(Value::as_str))
                .ok_or_else(|| anyhow::anyhow!("inference response missing choices[0].message.content or note"))?;
            let text = serde_json::from_str::<Value>(content).map_or_else(
                |_| content.to_owned(),
                |inner| {
                    inner
                        .get("note")
                        .or_else(|| inner.get("summary"))
                        .and_then(Value::as_str)
                        .unwrap_or(content)
                        .to_owned()
                },
            );
            Ok(clean_note(&text))
        }
        waf_common::tuning::AdvisorProvider::CustomHttp | waf_common::tuning::AdvisorProvider::None => {
            let text = serde_json::from_slice::<Value>(bytes).map_or_else(
                |_| String::from_utf8_lossy(bytes).into_owned(),
                |v| v.get("note").and_then(Value::as_str).unwrap_or_default().to_owned(),
            );
            Ok(clean_note(&text))
        }
    }
}

async fn ask_advisor(cfg: &TuningConfig, payload: &Value) -> anyhow::Result<Option<String>> {
    validate_advisor_target(cfg)?;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(cfg.advisor.timeout_secs))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let body = build_inference_body(cfg, payload);
    let mut req = client.post(cfg.advisor.url.trim()).json(&body);
    if let Some(env_name) = cfg.advisor.api_key_env.as_deref().filter(|s| !s.trim().is_empty())
        && let Ok(token) = std::env::var(env_name.trim())
        && !token.trim().is_empty()
    {
        req = req.bearer_auth(token.trim());
    }
    let response = req.send().await?;
    if !response.status().is_success() {
        anyhow::bail!("status {}", response.status().as_u16());
    }
    let bytes = response.bytes().await?;
    if bytes.len() > MAX_ADVISOR_BYTES {
        anyhow::bail!("answer larger than {MAX_ADVISOR_BYTES} bytes");
    }
    parse_advisor_response(cfg.advisor.provider, &bytes)
}

/// Advisor text as stored: control characters dropped, bounded.
fn clean_note(text: &str) -> Option<String> {
    let cleaned: String = text
        .chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .take(MAX_ADVISOR_NOTE)
        .collect();
    let cleaned = cleaned.trim();
    (!cleaned.is_empty()).then(|| cleaned.to_owned())
}

// ─── Routes ─────────────────────────────────────────────────────────────────

async fn audit(state: &AppState, claims: &Claims, host: &str, action: &str, id: &str, detail: Value) {
    if let Err(e) = state
        .db
        .create_site_audit_log(
            Some(&claims.username),
            action,
            Some("tuning_suggestion"),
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

/// `GET /api/tuning/effectiveness` — controlled A/B comparison of
/// advisor-assisted vs local-only deterministic tuning suggestions.
pub async fn effectiveness(
    State(state): State<Arc<AppState>>,
    Query(query): Query<EffectivenessQuery>,
) -> ApiResult<Json<Value>> {
    let hours = query
        .window_hours
        .unwrap_or_else(|| i64::from(state.governance.tuning.window_hours));
    let report = state.db.tuning_effectiveness_report(hours).await?;
    Ok(Json(json!({
        "success": true,
        "data": report,
        "advisor": {
            "enabled": state.governance.tuning.advisor.enabled,
            "provider": state.governance.tuning.advisor.provider.as_str(),
            "circuit_open": ADVISOR_BREAKER.is_open(),
        }
    })))
}

#[derive(Debug, Deserialize)]
pub struct EffectivenessQuery {
    pub window_hours: Option<i64>,
}

/// `GET /api/tuning/suggestions`.
pub async fn list_suggestions(
    State(state): State<Arc<AppState>>,
    Extension(access): Extension<Access>,
    Query(mut filter): Query<TuningSuggestionFilter>,
) -> ApiResult<Json<Value>> {
    if let Some(status) = filter.status.as_deref()
        && SuggestionStatus::parse(status).is_none()
    {
        return Err(ApiError::BadRequest(format!("unknown status {status:?}")));
    }
    if let Some(kind) = filter.kind.as_deref()
        && SuggestionKind::parse(kind).is_none()
    {
        return Err(ApiError::BadRequest(format!("unknown kind {kind:?}")));
    }
    filter.host_codes = access.sites().host_codes();
    let (rows, total) = state.db.list_tuning_suggestions(&filter).await?;
    let cfg = &state.governance.tuning;
    Ok(Json(json!({
        "success": true,
        "data": rows,
        "total": total,
        "config": {
            "enabled": cfg.enabled,
            "interval_mins": cfg.interval_mins,
            "window_hours": cfg.window_hours,
            "advisor": cfg.advisor.enabled,
        },
    })))
}

/// `GET /api/tuning/suggestions/{id}`.
pub async fn get_suggestion(State(state): State<Arc<AppState>>, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    let row = load(&state, id).await?;
    Ok(Json(json!({ "success": true, "data": row })))
}

async fn load(state: &AppState, id: Uuid) -> ApiResult<TuningSuggestion> {
    state
        .db
        .get_tuning_suggestion(id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("suggestion {id}")))
}

/// Body of [`generate_now`].
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenerateRequest {
    #[serde(default)]
    pub host_code: Option<String>,
}

/// `POST /api/tuning/generate`.
pub async fn generate_now(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Json(body): Json<GenerateRequest>,
) -> ApiResult<Json<Value>> {
    let host = body.host_code.as_deref().filter(|h| !h.is_empty());
    let report = generate(&state, host).await.map_err(ApiError::Internal)?;
    audit(
        &state,
        &claims,
        host.unwrap_or("*"),
        "tuning.generate",
        host.unwrap_or("*"),
        json!(report),
    )
    .await;
    Ok(Json(json!({ "success": true, "data": report })))
}

/// Body of the decision routes.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionRequest {
    #[serde(default)]
    pub reason: String,
}

fn field<'a>(change: &'a Value, name: &str) -> ApiResult<&'a Value> {
    change
        .get(name)
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("stored suggestion has no '{name}'")))
}

fn text<'a>(change: &'a Value, name: &str) -> ApiResult<&'a str> {
    field(change, name)?
        .as_str()
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("stored suggestion field '{name}' is not text")))
}

fn number(change: &Value, name: &str) -> ApiResult<i64> {
    field(change, name)?
        .as_i64()
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("stored suggestion field '{name}' is not a number")))
}

/// `POST /api/tuning/suggestions/{id}/apply`.
pub async fn apply(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Extension(access): Extension<Access>,
    Path(id): Path<Uuid>,
    Json(body): Json<DecisionRequest>,
) -> ApiResult<Json<Value>> {
    let row = load(&state, id).await?;
    if row.status != SuggestionStatus::Open.as_str() {
        return Err(ApiError::Conflict(format!("suggestion {id} is {}", row.status)));
    }
    let reason = body.reason.trim();
    let applied = match SuggestionKind::parse(&row.kind) {
        Some(SuggestionKind::CrsRuleOverride) => {
            // A rule override is global policy; its route needs policy_write.
            if !access.grants.allows(Permission::PolicyWrite, None) {
                return Err(ApiError::Forbidden(
                    "applying a CRS rule override needs the policy_write permission".to_owned(),
                ));
            }
            apply_rule_override(&state, &row, reason).await?
        }
        Some(SuggestionKind::CustomRuleNarrow) => apply_custom_rule(&state, &row).await?,
        Some(SuggestionKind::ApiAddRoute) => apply_api_route(&state, &claims, &row, reason).await?,
        None => {
            return Err(ApiError::Internal(anyhow::anyhow!(
                "unknown suggestion kind {}",
                row.kind
            )));
        }
    };
    let decided = state
        .db
        .decide_tuning_suggestion(id, "open", "applied", &claims.username, reason, Some(&applied))
        .await?
        .ok_or_else(|| ApiError::Conflict(format!("suggestion {id} was decided by someone else meanwhile")))?;
    audit(
        &state,
        &claims,
        &row.host_code,
        "tuning.apply",
        &id.to_string(),
        json!({ "kind": row.kind, "change": row.change, "applied": applied, "reason": reason }),
    )
    .await;
    Ok(Json(json!({ "success": true, "data": decided })))
}

async fn apply_rule_override(state: &Arc<AppState>, row: &TuningSuggestion, reason: &str) -> ApiResult<Value> {
    let rule_id = text(&row.change, "rule_id")?.to_owned();
    let previous = state
        .db
        .list_rule_overrides()
        .await?
        .into_iter()
        .find(|o| o.rule_id == rule_id && o.host_code.as_deref() == Some(row.host_code.as_str()));
    let mut note = format!("tuning suggestion {}", row.id);
    if !reason.is_empty() {
        let _ = write!(note, ": {reason}");
    }
    let (_, Json(answer)) = crate::rules::create_rule_override(
        State(Arc::clone(state)),
        Json(CreateRuleOverride {
            rule_id: rule_id.clone(),
            host_code: Some(row.host_code.clone()),
            enabled: None,
            action_override: Some("log".to_owned()),
            note: Some(note.chars().take(1000).collect()),
        }),
    )
    .await?;
    Ok(json!({
        "type": "rule_override",
        "override_id": answer.pointer("/data/id"),
        "rule_id": rule_id,
        "previous": previous.map(|p| json!({
            "enabled": p.enabled,
            "action_override": p.action_override,
            "note": p.note,
        })),
    }))
}

fn custom_rule_request(rule: &waf_storage::models::CustomRule, conditions: Value) -> CreateCustomRule {
    CreateCustomRule {
        host_code: rule.host_code.clone(),
        name: rule.name.clone(),
        description: rule.description.clone(),
        priority: Some(rule.priority),
        enabled: Some(rule.enabled),
        condition_op: Some(rule.condition_op.clone()),
        conditions,
        action: Some(rule.action.clone()),
        action_status: Some(rule.action_status),
        action_msg: rule.action_msg.clone(),
        script: rule.script.clone(),
    }
}

async fn apply_custom_rule(state: &Arc<AppState>, row: &TuningSuggestion) -> ApiResult<Value> {
    let id = Uuid::parse_str(text(&row.change, "rule_id")?)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("stored rule id: {e}")))?;
    let base = i32::try_from(number(&row.change, "base_version")?).unwrap_or(i32::MAX);
    let rule = state
        .db
        .get_custom_rule(id)
        .await?
        .ok_or_else(|| ApiError::Conflict(format!("custom rule {id} no longer exists")))?;
    if rule.version != base {
        return Err(ApiError::Conflict(format!(
            "custom rule {id} changed since the suggestion was made (version {} now, {base} then); dismiss it and \
             generate again",
            rule.version
        )));
    }
    let mut conditions =
        rule.conditions.as_array().cloned().ok_or_else(|| {
            ApiError::Unprocessable(format!("custom rule {id} has no list of conditions to add one to"))
        })?;
    conditions.push(field(&row.change, "add_condition")?.clone());
    let Json(answer) = crate::handlers::update_custom_rule(
        State(Arc::clone(state)),
        Path(id),
        Json(UpdateCustomRule {
            rule: custom_rule_request(&rule, Value::Array(conditions)),
            expected_version: Some(base),
        }),
    )
    .await?;
    Ok(json!({
        "type": "custom_rule_narrow",
        "rule_id": id,
        "from_version": base,
        "to_version": answer.pointer("/data/version"),
        "previous_conditions": rule.conditions,
    }))
}

async fn apply_api_route(state: &AppState, claims: &Claims, row: &TuningSuggestion, reason: &str) -> ApiResult<Value> {
    let host = row.host_code.as_str();
    let base_spec = number(&row.change, "base_spec_id")?;
    let method = text(&row.change, "method")?.to_ascii_lowercase();
    let path = text(&row.change, "path")?.to_owned();
    let params = field(&row.change, "parameters")?.clone();
    let Some(head) = state.db.latest_api_policy(host).await? else {
        return Err(ApiError::Conflict(format!("site '{host}' has no API policy")));
    };
    let policy = crate::api_security::policy_of(&head)?;
    if policy.spec_id != Some(base_spec) {
        return Err(ApiError::Conflict(
            "another document was put in force since the suggestion was made; dismiss it and generate again".to_owned(),
        ));
    }
    let spec_row = state
        .db
        .get_api_spec(host, base_spec)
        .await?
        .ok_or_else(|| ApiError::Conflict(format!("API spec {base_spec} no longer exists")))?;
    let format = SourceFormat::parse(&spec_row.summary.source_format);
    let (mut doc, _) = parse_document(&spec_row.raw, format).map_err(ApiError::Unprocessable)?;
    let document = with_operation(&mut doc, &path, &method, params, row.id)?;
    let note = format!(
        "{} {path} added by tuning suggestion {}",
        method.to_ascii_uppercase(),
        row.id
    );
    let (spec, compiled, _) = crate::api_security::store_spec(
        state,
        claims,
        host,
        &crate::api_security::ImportRequest {
            document,
            format: Some("json".to_owned()),
            base_path: spec_row.summary.base_path.clone(),
            note,
            activate: true,
            reason: reason.to_owned(),
            expected_version: None,
            strict: false,
        },
    )
    .await?;
    let next = ApiPolicy {
        spec_id: Some(spec.summary.id),
        ..policy
    };
    let version = crate::api_security::commit(
        state,
        claims,
        host,
        crate::api_security::Commit {
            parent: head.id,
            policy: &next,
            spec: Some(Arc::new(compiled)),
            action: "suggestion",
            reason,
            rolled_back_to: None,
        },
        json!({ "from_version": head.id, "spec_id": spec.summary.id, "suggestion": row.id }),
    )
    .await?;
    Ok(json!({
        "type": "api_add_route",
        "spec_id": spec.summary.id,
        "policy_version": version.id,
        "previous_policy_version": head.id,
    }))
}

/// Add `method path` to the document's `paths`, documenting only its path
/// parameters, and return the document as JSON text.
fn with_operation(doc: &mut Value, path: &str, method: &str, params: Value, suggestion: Uuid) -> ApiResult<String> {
    let paths = doc
        .get_mut("paths")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| ApiError::Unprocessable("the document has no paths object".to_owned()))?;
    let item = paths
        .entry(path.to_owned())
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| ApiError::Unprocessable(format!("path item {path} is not an object")))?;
    if item.contains_key(method) {
        return Err(ApiError::Conflict(format!("{method} {path} is already documented")));
    }
    let mut operation = serde_json::Map::new();
    operation.insert("summary".to_owned(), json!("Added from the endpoint inventory"));
    operation.insert(
        "description".to_owned(),
        json!(format!("Approved tuning suggestion {suggestion}.")),
    );
    if params.as_array().is_some_and(|p| !p.is_empty()) {
        operation.insert("parameters".to_owned(), params);
    }
    item.insert(method.to_owned(), Value::Object(operation));
    serde_json::to_string_pretty(doc).map_err(|e| ApiError::Internal(e.into()))
}

/// `POST /api/tuning/suggestions/{id}/dismiss`.
pub async fn dismiss(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<Uuid>,
    Json(body): Json<DecisionRequest>,
) -> ApiResult<Json<Value>> {
    let row = load(&state, id).await?;
    let reason = body.reason.trim();
    let decided = state
        .db
        .decide_tuning_suggestion(id, "open", "dismissed", &claims.username, reason, None)
        .await?
        .ok_or_else(|| ApiError::Conflict(format!("suggestion {id} is {}", row.status)))?;
    audit(
        &state,
        &claims,
        &row.host_code,
        "tuning.dismiss",
        &id.to_string(),
        json!({ "kind": row.kind, "reason": reason }),
    )
    .await;
    Ok(Json(json!({ "success": true, "data": decided })))
}

/// `POST /api/tuning/suggestions/{id}/revert`.
pub async fn revert(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Extension(access): Extension<Access>,
    Path(id): Path<Uuid>,
    Json(body): Json<DecisionRequest>,
) -> ApiResult<Json<Value>> {
    let row = load(&state, id).await?;
    if row.status != SuggestionStatus::Applied.as_str() {
        return Err(ApiError::Conflict(format!(
            "suggestion {id} is {}, not applied",
            row.status
        )));
    }
    let reason = body.reason.trim();
    if reason.is_empty() {
        return Err(ApiError::Unprocessable("a revert needs a reason".to_owned()));
    }
    let applied = row.applied.clone().unwrap_or(Value::Null);
    match SuggestionKind::parse(&row.kind) {
        Some(SuggestionKind::CrsRuleOverride) => {
            if !access.grants.allows(Permission::PolicyWrite, None) {
                return Err(ApiError::Forbidden(
                    "reverting a CRS rule override needs the policy_write permission".to_owned(),
                ));
            }
            revert_rule_override(&state, &row, &applied).await?;
        }
        Some(SuggestionKind::CustomRuleNarrow) => revert_custom_rule(&state, &applied).await?,
        Some(SuggestionKind::ApiAddRoute) => {
            let version = number(&applied, "policy_version")?;
            let previous = number(&applied, "previous_policy_version")?;
            crate::api_security::rollback_to(&state, &claims, &row.host_code, Some(version), Some(previous), reason)
                .await?;
        }
        None => {
            return Err(ApiError::Internal(anyhow::anyhow!(
                "unknown suggestion kind {}",
                row.kind
            )));
        }
    }
    let decided = state
        .db
        .decide_tuning_suggestion(id, "applied", "reverted", &claims.username, reason, None)
        .await?
        .ok_or_else(|| ApiError::Conflict(format!("suggestion {id} was reverted by someone else meanwhile")))?;
    audit(
        &state,
        &claims,
        &row.host_code,
        "tuning.revert",
        &id.to_string(),
        json!({ "kind": row.kind, "applied": applied, "reason": reason }),
    )
    .await;
    Ok(Json(json!({ "success": true, "data": decided })))
}

async fn revert_rule_override(state: &Arc<AppState>, row: &TuningSuggestion, applied: &Value) -> ApiResult<()> {
    let rule_id = text(applied, "rule_id")?.to_owned();
    let current = state
        .db
        .list_rule_overrides()
        .await?
        .into_iter()
        .find(|o| o.rule_id == rule_id && o.host_code.as_deref() == Some(row.host_code.as_str()));
    let Some(current) = current else {
        return Err(ApiError::Conflict(format!(
            "the override of {rule_id} on site {} no longer exists; nothing to revert",
            row.host_code
        )));
    };
    match applied.get("previous").filter(|p| !p.is_null()) {
        None => {
            let _ = crate::rules::delete_rule_override(State(Arc::clone(state)), Path(current.id)).await?;
        }
        Some(previous) => {
            let _ = crate::rules::create_rule_override(
                State(Arc::clone(state)),
                Json(CreateRuleOverride {
                    rule_id,
                    host_code: Some(row.host_code.clone()),
                    enabled: previous.get("enabled").and_then(Value::as_bool),
                    action_override: previous
                        .get("action_override")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    note: previous.get("note").and_then(Value::as_str).map(str::to_owned),
                }),
            )
            .await?;
        }
    }
    Ok(())
}

async fn revert_custom_rule(state: &Arc<AppState>, applied: &Value) -> ApiResult<()> {
    let id = Uuid::parse_str(text(applied, "rule_id")?)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("stored rule id: {e}")))?;
    let to = i32::try_from(number(applied, "to_version")?).unwrap_or(i32::MAX);
    let rule = state
        .db
        .get_custom_rule(id)
        .await?
        .ok_or_else(|| ApiError::Conflict(format!("custom rule {id} no longer exists")))?;
    if rule.version != to {
        return Err(ApiError::Conflict(format!(
            "custom rule {id} changed after the suggestion was applied (version {} now, {to} then); edit it \
             directly",
            rule.version
        )));
    }
    let previous = field(applied, "previous_conditions")?.clone();
    let _ = crate::handlers::update_custom_rule(
        State(Arc::clone(state)),
        Path(id),
        Json(UpdateCustomRule {
            rule: custom_rule_request(&rule, previous),
            expected_version: Some(to),
        }),
    )
    .await?;
    Ok(())
}

// ─── Labels ─────────────────────────────────────────────────────────────────

/// Body of [`label_event`].
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LabelRequest {
    pub label: String,
    #[serde(default)]
    pub note: String,
}

/// `PUT /api/security-events/{id}/label`.
pub async fn label_event(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<Uuid>,
    Json(body): Json<LabelRequest>,
) -> ApiResult<Json<Value>> {
    let label = EventLabel::parse(&body.label)
        .ok_or_else(|| ApiError::BadRequest("label must be true_positive or false_positive".to_owned()))?;
    let row = state
        .db
        .label_security_event(id, label.as_str(), body.note.trim(), &claims.username)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("security event {id}")))?;
    audit(
        &state,
        &claims,
        &row.host_code,
        "security_event.label",
        &id.to_string(),
        json!({ "label": row.label }),
    )
    .await;
    Ok(Json(json!({ "success": true, "data": row })))
}

/// `DELETE /api/security-events/{id}/label`.
pub async fn unlabel_event(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    let labels = state.db.security_event_labels(&[id]).await?;
    let Some(existing) = labels.first() else {
        return Err(ApiError::NotFound(format!("security event {id} has no label")));
    };
    state.db.unlabel_security_event(id).await?;
    audit(
        &state,
        &claims,
        &existing.host_code,
        "security_event.unlabel",
        &id.to_string(),
        json!({ "label": existing.label }),
    )
    .await;
    Ok(Json(json!({ "success": true, "data": null })))
}

/// Start the clock that runs [`generate`] every `interval_mins`.
pub fn spawn_scheduler(state: Arc<AppState>) -> Option<tokio::task::JoinHandle<()>> {
    let cfg = state.governance.tuning.clone();
    if !cfg.enabled {
        return None;
    }
    Some(tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(cfg.interval_mins.max(1) * 60));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // The first tick fires at once; give the node time to come up.
        tick.tick().await;
        loop {
            tick.tick().await;
            if let Err(e) = generate(&state, None).await {
                warn!("tuning suggestions not made this round: {e:#}");
            }
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stats(hits: i64, clients: i64, fp: i64, tp: i64) -> RuleHitStats {
        RuleHitStats {
            host_code: "shop".into(),
            rule_id: "CRS-942100".into(),
            rule_name: "SQL Injection Attack Detected via libinjection".into(),
            hits,
            blocked: hits / 2,
            clients,
            paths: 3,
            false_positive: fp,
            true_positive: tp,
            first_seen: Utc::now(),
            last_seen: Utc::now(),
        }
    }

    #[test]
    fn a_crs_suggestion_needs_labels_or_benign_traffic_and_no_true_positive() {
        let cfg = TuningConfig::default();
        assert_eq!(crs_basis(&stats(5, 2, 3, 0), 0, &cfg), Some(Basis::Labels));
        assert_eq!(
            crs_basis(&stats(500, 40, 3, 1), 0, &cfg),
            None,
            "one true positive vetoes"
        );
        assert_eq!(crs_basis(&stats(60, 20, 0, 0), 2, &cfg), Some(Basis::BenignTraffic));
        assert_eq!(
            crs_basis(&stats(60, 20, 0, 0), 3, &cfg),
            None,
            "15% of clients set off other rules"
        );
        assert_eq!(crs_basis(&stats(49, 20, 0, 0), 0, &cfg), None, "too few hits");
        assert_eq!(crs_basis(&stats(60, 9, 0, 0), 0, &cfg), None, "too few clients");
    }

    #[test]
    fn only_paths_labelled_false_and_never_true_are_excluded() {
        let p = |path: &str, fp: i64, tp: i64| RulePathCount {
            path: path.into(),
            hits: 10,
            blocked: 5,
            false_positive: fp,
            true_positive: tp,
        };
        let paths = [p("/search", 4, 0), p("/login", 2, 1), p("/feed", 0, 0), p("", 1, 0)];
        assert_eq!(paths_to_exclude(&paths), vec!["/search".to_owned()]);
    }

    #[test]
    fn inventory_routes_become_document_paths_with_typed_parameters() {
        let (path, params) = route_template("/orders/{int}/items/{uuid}");
        assert_eq!(path, "/orders/{p1}/items/{p2}");
        assert_eq!(params.len(), 2);
        assert_eq!(
            params.first().and_then(|p| p.pointer("/schema/type")),
            Some(&json!("integer"))
        );
        assert_eq!(
            params.get(1).and_then(|p| p.pointer("/schema/format")),
            Some(&json!("uuid"))
        );
        assert_eq!(route_template("/health").0, "/health");
        assert_eq!(route_template("/").0, "/");
        assert_eq!(
            relative_to_base("/api/v1/orders", "/api/v1").as_deref(),
            Some("/orders")
        );
        assert_eq!(relative_to_base("/api/v10/orders", "/api/v1"), None);
        assert_eq!(relative_to_base("/orders", "").as_deref(), Some("/orders"));
        assert_eq!(relative_to_base("/orders", "/").as_deref(), Some("/orders"));
    }

    #[test]
    fn advisor_notes_are_cleaned_and_bounded() {
        assert_eq!(clean_note("  \u{1b}[31mok\n "), Some("[31mok".to_owned()));
        assert_eq!(clean_note("   "), None);
        assert_eq!(clean_note(&"x".repeat(5000)).map(|n| n.len()), Some(MAX_ADVISOR_NOTE));
        assert_ne!(fingerprint(&["a", "bc"]), fingerprint(&["ab", "c"]));
        assert!(ignored_rule("CRS-949110"));
        assert!(ignored_rule("API-SCHEMA-TYPE"));
        assert!(!ignored_rule("CRS-942100"));
    }
}
