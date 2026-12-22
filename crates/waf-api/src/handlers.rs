use axum::{
    Extension, Json,
    extract::{Path, Query, State},
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Instant;
use uuid::Uuid;

use waf_storage::models::{
    AttackLogQuery, CreateCertificate, CreateCustomRule, CreateHost, CreateIpRule, CreateLbBackend,
    CreateSensitivePattern, CreateUrlRule, Host, LbBackend, SecurityEventQuery, UpdateCustomRule, UpdateHost,
    UpdateLbBackend, UpsertHotlinkConfig,
};
use waf_storage::repo::CustomRuleWrite;

use waf_common::content_security_config::MIN_BODY_MAX_DATA_BYTES;
use waf_common::content_type_policy;
use waf_common::{BackendConfig, DefenseConfig, HostConfig, LoadBalanceStrategy, MAX_BACKEND_WEIGHT};

use crate::authz::Access;
use crate::error::{ApiError, ApiResult};
use crate::sites::RuntimeApply;
use crate::state::AppState;

// ─── Response wrapper ─────────────────────────────────────────────────────────

#[derive(Serialize)]
pub struct ApiResponse<T> {
    pub success: bool,
    pub data: T,
}

impl<T: Serialize> ApiResponse<T> {
    pub const fn ok(data: T) -> Json<Self> {
        Json(Self { success: true, data })
    }
}

// ─── Hosts ────────────────────────────────────────────────────────────────────

/// Build the runtime [`HostConfig`] the proxy serves from a persisted [`Host`]
/// and the site's `lb_backends` rows.
///
/// The one database projection: the admin API's host and backend writes and
/// process startup all go through it ([`crate::sites::SiteRuntime`]), so the
/// field mapping — `log_only_mode`, whose omission once left API-configured
/// log-only hosts silently blocking, and the backend pool, whose omission left
/// API-defined pools unused — cannot drift between them.
///
/// The pool maps the way a config-file `[[hosts]]` entry maps
/// ([`waf_common::config::HostEntry::runtime_config`]): the enabled rows of this
/// site become `backends` ([`backend_pool`]); a non-empty pool turns load
/// balancing on with the strategy stored in `load_balance_stage`
/// ([`LoadBalanceStrategy::from_stage`]); an empty one leaves the single
/// `remote_host`/`remote_port` upstream. The stored `is_enable_load_balance`
/// column is not consulted: the admin API has never written it, and the pool
/// alone decides, as it does for a config-file site. Per-backend
/// `health_check_url` and `health_check_interval_secs` are not used either:
/// every pool, from either source, is health checked by TCP connect at the
/// runtime's interval.
///
/// Fields the admin API does not surface (`exclude_url_log`, block page
/// template, `upstream_ssl`) keep their `HostConfig::default()` values.
///
/// `defense_config` is projected from the persisted `defense_json` JSONB column,
/// field by field ([`defense_config_from_stored`]): a stored config drives the
/// per-host detector toggles and overrides, a field that cannot be read takes
/// its default alone, and `NULL` falls back to `DefenseConfig::default()` —
/// every detector on, the historical behaviour.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub fn host_runtime_config(host: &Host, backends: &[LbBackend]) -> HostConfig {
    let defense_config = host
        .defense_json
        .as_ref()
        .map_or_else(DefenseConfig::default, |stored| {
            defense_config_from_stored(&host.code, stored)
        });
    let backends = backend_pool(&host.code, backends);
    let load_balance_strategy = LoadBalanceStrategy::from_stage(host.load_balance_stage).unwrap_or_else(|| {
        tracing::warn!(
            host_code = %host.code,
            stage = host.load_balance_stage,
            "load_balance_stage of this host names no strategy; its pool is balanced round robin"
        );
        LoadBalanceStrategy::default()
    });
    HostConfig {
        code: host.code.clone(),
        host: host.host.clone(),
        port: host.port as u16,
        ssl: host.ssl,
        guard_status: host.guard_status,
        remote_host: host.remote_host.clone(),
        remote_port: host.remote_port as u16,
        remote_ip: host.remote_ip.clone(),
        cert_file: host.cert_file.clone(),
        key_file: host.key_file.clone(),
        start_status: host.start_status,
        log_only_mode: host.log_only_mode,
        defense_config,
        is_enable_load_balance: !backends.is_empty(),
        load_balance_strategy,
        backends,
        rate_limit: stored_rate_limit(&host.code, host.rate_limit_json.as_ref()),
        challenge: stored_challenge(&host.code, host.challenge_json.as_ref()),
        tenant_id: Some(host.tenant_id.to_string()),
        ..HostConfig::default()
    }
}

/// The rate-limit policies stored for site `host_code` (B06).
///
/// A document that cannot be read is reported at ERROR and read as no policies: it was not
/// written by the admin API, which validates what it stores.
pub fn stored_rate_limit(host_code: &str, stored: Option<&Value>) -> waf_common::rate_limit::RateLimitConfig {
    let Some(stored) = stored else {
        return waf_common::rate_limit::RateLimitConfig::default();
    };
    serde_json::from_value(stored.clone()).unwrap_or_else(|e| {
        tracing::error!(
            host_code,
            "rate_limit_json of this site cannot be read; its rate-limit policies are not enforced: {e}"
        );
        waf_common::rate_limit::RateLimitConfig::default()
    })
}

/// The challenge settings stored for site `host_code` (B07).
///
/// A document that cannot be read, or holds a value out of bounds, is
/// reported at ERROR and read as the defaults: the admin API validates what
/// it stores, so such a document was written by hand.
pub fn stored_challenge(host_code: &str, stored: Option<&Value>) -> waf_common::challenge::ChallengeConfig {
    let Some(stored) = stored else {
        return waf_common::challenge::ChallengeConfig::default();
    };
    match serde_json::from_value::<waf_common::challenge::ChallengeConfig>(stored.clone()) {
        Ok(cfg) => match cfg.validate() {
            Ok(()) => cfg,
            Err(e) => {
                tracing::error!(
                    host_code,
                    "challenge_json of this site is out of bounds; the default challenge settings apply: {e}"
                );
                waf_common::challenge::ChallengeConfig::default()
            }
        },
        Err(e) => {
            tracing::error!(
                host_code,
                "challenge_json of this site cannot be read; the default challenge settings apply: {e}"
            );
            waf_common::challenge::ChallengeConfig::default()
        }
    }
}

/// The live pool of site `host_code` from its `lb_backends` rows.
///
/// Only enabled rows of this site count, in creation order (so every path
/// builds the same pool in the same order, whatever order the rows were read
/// in). A row the runtime cannot dial — an empty host, a port outside
/// 1..=65535, written before the admin API checked them — is left out and
/// reported at WARN; so is a second row for a `host:port` already in the pool.
/// A weight outside 1..=[`MAX_BACKEND_WEIGHT`] is clamped into it.
pub fn backend_pool(host_code: &str, rows: &[LbBackend]) -> Vec<BackendConfig> {
    let mut rows: Vec<&LbBackend> = rows
        .iter()
        .filter(|row| row.enabled && row.host_code == host_code)
        .collect();
    rows.sort_by_key(|row| (row.created_at, row.id));
    let mut pool: Vec<BackendConfig> = Vec::with_capacity(rows.len());
    for row in rows {
        let host = row.backend_host.trim();
        let port = u16::try_from(row.backend_port).ok().filter(|port| *port != 0);
        let (false, Some(port)) = (host.is_empty(), port) else {
            tracing::warn!(
                host_code,
                backend_id = %row.id,
                "a stored backend of this host has no usable address; it is left out of the pool"
            );
            continue;
        };
        if pool.iter().any(|b| b.host == host && b.port == port) {
            tracing::warn!(
                host_code,
                backend_id = %row.id,
                "a stored backend repeats {host}:{port} of this host; the repeat is left out of the pool"
            );
            continue;
        }
        let weight = u32::try_from(row.weight).unwrap_or(1).clamp(1, MAX_BACKEND_WEIGHT);
        let probe_type = waf_common::BackendProbeType::parse(&row.probe_type).unwrap_or_default();
        pool.push(BackendConfig {
            host: host.to_owned(),
            port,
            weight,
            probe_type,
            health_check_url: row.health_check_url.clone(),
            health_check_interval_secs: u32::try_from(row.health_check_interval_secs)
                .unwrap_or(10)
                .clamp(1, 3600),
            probe_timeout_ms: u32::try_from(row.probe_timeout_ms).unwrap_or(5000).clamp(100, 60_000),
            healthy_threshold: u32::try_from(row.healthy_threshold).unwrap_or(1).clamp(1, 20),
            unhealthy_threshold: u32::try_from(row.unhealthy_threshold).unwrap_or(2).clamp(1, 20),
            expected_status_min: u16::try_from(row.expected_status_min).unwrap_or(200).clamp(100, 599),
            expected_status_max: u16::try_from(row.expected_status_max).unwrap_or(399).clamp(100, 599),
        });
    }
    pool
}

/// Read a stored `defense_json` field by field.
///
/// A row that reads whole is used as it is. Otherwise every field the row
/// sets is tried on its own over the defaults: a field whose value cannot be
/// read (the wrong type, out of the type's range) takes its default and is
/// reported at ERROR by name, never by value, and every other field the row
/// sets is kept, missing fields taking their defaults. Before this, one bad
/// field replaced the whole config with the default and switched every
/// toggle of the host back on without a word. Keys `DefenseConfig` does not
/// know are ignored, as a whole-row read ignores them, and reported at WARN
/// by name ([`report_unknown_defense_keys`]).
///
/// Runs in a span naming the host, so the ERROR a per-host override reports
/// when it reads a value of the wrong type names the host too.
fn defense_config_from_stored(host_code: &str, stored: &Value) -> DefenseConfig {
    let _host = tracing::error_span!("defense_json", host_code).entered();
    if let (Value::Object(fields), Some(defaults)) = (stored, default_defense_fields()) {
        report_unknown_defense_keys(&UNKNOWN_KEYS_IN_STORED_ROWS, &defaults, fields, "a stored host row");
    }
    if let Ok(config) = serde_json::from_value::<DefenseConfig>(stored.clone()) {
        return config;
    }
    let Value::Object(fields) = stored else {
        if !stored.is_null() {
            tracing::error!(
                "defense_json of this host is not a JSON object; every defense setting of the host \
                 takes its default"
            );
        }
        return DefenseConfig::default();
    };
    let Some(mut merged) = default_defense_fields() else {
        return DefenseConfig::default();
    };
    for (field, value) in fields {
        let mut candidate = merged.clone();
        candidate.insert(field.clone(), value.clone());
        if serde_json::from_value::<DefenseConfig>(Value::Object(candidate)).is_ok() {
            merged.insert(field.clone(), value.clone());
        } else {
            tracing::error!(
                field = %field,
                "defense_json.{field} of this host cannot be read; that field takes its default and \
                 the host's other defense settings are kept"
            );
        }
    }
    serde_json::from_value(Value::Object(merged)).unwrap_or_else(|_| {
        tracing::error!(
            "defense_json of this host cannot be read even field by field; every defense setting of \
             the host takes its default"
        );
        DefenseConfig::default()
    })
}

/// The per-host overrides of `DefenseConfig`: optional fields that
/// `DefenseConfig::default()` leaves unset, so its serialization omits them.
/// `every_host_override_is_checked` in `tests/host_defense_config.rs` names
/// every override, and `unknown_keys_are_ignored_and_named_at_warn` there
/// fails when one is missing here.
const HOST_OVERRIDE_FIELDS: [&str; 3] = [
    "allowed_request_content_types",
    "max_data_body_bytes",
    "over_data_limit",
];

/// At most this many unknown key names in one WARN, each cut to
/// [`UNKNOWN_KEY_LOG_CHARS`] characters.
const UNKNOWN_KEYS_PER_REPORT: usize = 8;
const UNKNOWN_KEY_LOG_CHARS: usize = 64;

/// At most one WARN about unknown `defense_config` keys per source per this
/// many seconds; the next one counts those it held back.
const UNKNOWN_KEY_REPORT_INTERVAL_SECS: u64 = 30;

/// No report yet.
const NEVER_REPORTED: u64 = u64::MAX;

/// Monotonic anchor for [`ReportThrottle`].
static REPORT_EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

/// A once-per-interval gate for a repeated WARN.
struct ReportThrottle {
    /// Seconds since [`REPORT_EPOCH`] of the last report, or [`NEVER_REPORTED`].
    last: AtomicU64,
    /// Reports held back since the last one.
    held_back: AtomicU64,
}

impl ReportThrottle {
    const fn new() -> Self {
        Self {
            last: AtomicU64::new(NEVER_REPORTED),
            held_back: AtomicU64::new(0),
        }
    }

    /// `Some(held back since the last report)` when a report may be written
    /// now, `None` (and one more held back) otherwise.
    fn ready(&self) -> Option<u64> {
        let now = REPORT_EPOCH.elapsed().as_secs();
        let last = self.last.load(Ordering::Relaxed);
        let due = last == NEVER_REPORTED || now.saturating_sub(last) >= UNKNOWN_KEY_REPORT_INTERVAL_SECS;
        if due
            && self
                .last
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            return Some(self.held_back.swap(0, Ordering::Relaxed));
        }
        self.held_back.fetch_add(1, Ordering::Relaxed);
        None
    }
}

/// Unknown keys in admin API host writes.
static UNKNOWN_KEYS_IN_WRITES: ReportThrottle = ReportThrottle::new();
/// Unknown keys in stored host rows.
static UNKNOWN_KEYS_IN_STORED_ROWS: ReportThrottle = ReportThrottle::new();

/// Whether `key` is a `DefenseConfig` field.
fn is_defense_field(defaults: &Map<String, Value>, key: &str) -> bool {
    defaults.contains_key(key) || HOST_OVERRIDE_FIELDS.contains(&key)
}

/// Report the keys of `fields` that are not `DefenseConfig` fields at WARN,
/// by name only and never by value, through `throttle`. They are ignored:
/// a key written by a newer node or by third-party automation must not
/// fail a host on a patch release.
fn report_unknown_defense_keys(
    throttle: &ReportThrottle,
    defaults: &Map<String, Value>,
    fields: &Map<String, Value>,
    source: &str,
) {
    let mut unknown = fields.keys().filter(|key| !is_defense_field(defaults, key)).peekable();
    if unknown.peek().is_none() {
        return;
    }
    let Some(held_back) = throttle.ready() else {
        return;
    };
    let keys: Vec<String> = unknown
        .take(UNKNOWN_KEYS_PER_REPORT)
        .map(|key| key.chars().take(UNKNOWN_KEY_LOG_CHARS).collect())
        .collect();
    tracing::warn!(
        keys = ?keys,
        held_back,
        "defense_config in {source} has keys this version does not know; they are ignored"
    );
}

/// `DefenseConfig::default()` as a JSON object: the base a stored or
/// written field is read over. The per-host overrides, `None` by default,
/// are not in it.
fn default_defense_fields() -> Option<Map<String, Value>> {
    if let Ok(Value::Object(fields)) = serde_json::to_value(DefenseConfig::default()) {
        Some(fields)
    } else {
        tracing::error!("DefenseConfig::default() does not serialize to a JSON object");
        None
    }
}

/// Refuse a host write whose `defense_config` sets a field to a value the
/// runtime could not use, naming the field and not echoing the value.
///
/// Each field is read on its own over the defaults, so a value of the wrong
/// type is refused here instead of being stored and later read back as the
/// default. The per-host overrides read a value of the wrong type as absent
/// rather than failing, and their values are only checked where they are
/// used, so each is checked here explicitly; `every_host_override_is_checked`
/// in `tests/host_defense_config.rs` fails when one is added without it. Keys
/// `DefenseConfig` does not know are ignored, as the stored row ignores
/// them, and reported at WARN by name ([`report_unknown_defense_keys`]).
fn check_defense_config(body: &Value) -> ApiResult<()> {
    let Some(value) = body.get("defense_config").filter(|value| !value.is_null()) else {
        return Ok(());
    };
    let Value::Object(fields) = value else {
        return Err(ApiError::BadRequest("defense_config must be a JSON object".to_owned()));
    };
    let defaults =
        default_defense_fields().ok_or_else(|| ApiError::Internal(anyhow::anyhow!("no default defense_config")))?;
    for (field, value) in fields {
        if let Some(problem) = defense_field_problem(&defaults, field, value) {
            return Err(ApiError::BadRequest(format!("defense_config.{field}: {problem}")));
        }
    }
    report_unknown_defense_keys(&UNKNOWN_KEYS_IN_WRITES, &defaults, fields, "an admin API host write");
    Ok(())
}

/// Why `value` cannot be `defense_config.<field>`, if it cannot.
fn defense_field_problem(defaults: &Map<String, Value>, field: &str, value: &Value) -> Option<String> {
    match field {
        "allowed_request_content_types" => return media_ranges_problem(value),
        "max_data_body_bytes" => return data_limit_problem(value),
        "over_data_limit" => return over_data_limit_problem(value),
        _ => {}
    }
    let mut candidate = defaults.clone();
    candidate.insert(field.to_owned(), value.clone());
    serde_json::from_value::<DefenseConfig>(Value::Object(candidate))
        .err()
        .map(|_| {
            match defaults.get(field) {
                Some(Value::Bool(_)) => "must be true or false",
                Some(Value::Number(number)) if number.is_f64() => "must be a number",
                Some(Value::Number(_)) => "must be a whole number within this field's range",
                _ => "has a value of the wrong type",
            }
            .to_owned()
        })
}

/// Why `value` cannot be `defense_config.allowed_request_content_types`:
/// `null` (the global list) or a list of valid media ranges.
fn media_ranges_problem(value: &Value) -> Option<String> {
    if value.is_null() {
        return None;
    }
    let Some(entries) = value
        .as_array()
        .and_then(|entries| entries.iter().map(Value::as_str).collect::<Option<Vec<&str>>>())
    else {
        return Some("must be a list of media types, or null for the global list".to_owned());
    };
    content_type_policy::check_media_ranges(&entries)
        .err()
        .map(|error| error.to_string())
}

/// Why `value` cannot be `defense_config.max_data_body_bytes` (B58): `null`
/// (the global `content_security.body.max_data_bytes`), `0` (no limit below
/// the gateway ceiling) or a whole number of at least
/// [`MIN_BODY_MAX_DATA_BYTES`], as the engine reads it.
fn data_limit_problem(value: &Value) -> Option<String> {
    if value.is_null() {
        return None;
    }
    let usable = value
        .as_u64()
        .and_then(|bytes| usize::try_from(bytes).ok())
        .is_some_and(|bytes| bytes == 0 || bytes >= MIN_BODY_MAX_DATA_BYTES);
    (!usable).then(|| format!("must be 0 (no limit) or at least {MIN_BODY_MAX_DATA_BYTES}"))
}

/// Why `value` cannot be `defense_config.over_data_limit` (B58): `null` (the
/// global `content_security.body.over_data_limit`), `"refuse"` or `"allow"`.
fn over_data_limit_problem(value: &Value) -> Option<String> {
    match value {
        Value::Null => None,
        Value::String(policy) if policy == "refuse" || policy == "allow" => None,
        _ => Some("must be refuse or allow".to_owned()),
    }
}

/// Read the body of a host create or update: `defense_config` checked field
/// by field first ([`check_defense_config`]), then the whole request. Either
/// way an invalid body is refused with 400 before the database is touched.
fn host_write<T: DeserializeOwned>(body: Value) -> ApiResult<T> {
    check_defense_config(&body)?;
    serde_json::from_value(body).map_err(|error| ApiError::BadRequest(format!("invalid host request: {error}")))
}

pub async fn list_hosts(
    State(state): State<Arc<AppState>>,
    Extension(access): Extension<Access>,
) -> ApiResult<Json<Value>> {
    let sites = access.sites();
    let mut hosts = state.db.list_hosts().await?;
    hosts.retain(|h| sites.allows(&h.code));
    Ok(Json(json!({ "success": true, "data": hosts })))
}

pub async fn get_host(State(state): State<Arc<AppState>>, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    let host = state
        .db
        .get_host(id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Host {id} not found")))?;
    Ok(Json(json!({ "success": true, "data": host })))
}

pub async fn create_host(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<axum::response::Response> {
    use axum::response::IntoResponse as _;
    let idempotency_key = crate::operations::extract_idempotency_key(&headers)?;
    let req_digest = crate::operations::idempotency_request_digest("host", "create", "hosts", &body);
    if let Some(replayed) = crate::operations::check_idempotent_replay(
        &state,
        waf_common::operations::DEFAULT_TENANT_ID,
        idempotency_key.as_deref(),
        "host",
        "create",
        "hosts",
        &body,
    )
    .await?
    {
        return Ok(replayed);
    }

    let mut req: CreateHost = host_write(body)?;
    req.host = waf_common::net::canonicalize_route_host(&req.host);
    // Validate port ranges before DB write to prevent i32→u16 truncation
    if !(1..=65535).contains(&req.port) {
        return Err(ApiError::BadRequest("port must be between 1 and 65535".into()));
    }
    if !(1..=65535).contains(&req.remote_port) {
        return Err(ApiError::BadRequest("remote_port must be between 1 and 65535".into()));
    }
    check_resolves("remote_host", &req.remote_host).await?;

    let host = state.db.create_host(req).await?;
    let runtime = apply_site(&state, &host.code).await;
    let shadowed = !runtime.applied;
    let has_idempotency_key = idempotency_key.is_some();
    let receipt = crate::operations::record_change_receipt(
        &state,
        crate::operations::RecordReceiptInput {
            idempotency_key,
            tenant_id: waf_common::operations::DEFAULT_TENANT_ID,
            host_code: Some(host.code.clone()),
            resource_kind: "host".to_owned(),
            resource_id: host.id.to_string(),
            action: "create".to_owned(),
            actor: None,
            source: crate::operations::extract_operation_source(&headers),
            parent_version: None,
            expected_version: None,
            target_version: Some(host.version),
            payload_value: if has_idempotency_key {
                json!({ "_idempotency_digest": req_digest, "host": &host })
            } else {
                json!(&host)
            },
            applied: runtime.applied,
            served: runtime.applied,
            shadowed,
            effective_source: if shadowed { "toml" } else { "db" }.to_owned(),
            reason: runtime.reason.clone(),
            recoverable_action: shadowed.then(|| "Remove the conflicting config-file [[hosts]] entry".to_owned()),
        },
    )
    .await?;
    let body = json!({ "success": true, "data": host, "runtime": runtime, "operation": receipt });
    let _ = state
        .db
        .update_operation_state(
            receipt.operation_id,
            receipt.status,
            receipt.delivered,
            receipt.applied,
            receipt.served,
            receipt.shadowed,
            receipt.reason.as_deref(),
            receipt.recoverable_action.as_deref(),
            Some(200),
            Some(&body),
        )
        .await;
    Ok(Json(body).into_response())
}

pub async fn update_host(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Path(id): Path<Uuid>,
    Json(body): Json<Value>,
) -> ApiResult<axum::response::Response> {
    use axum::response::IntoResponse as _;
    let idempotency_key = crate::operations::extract_idempotency_key(&headers)?;
    let target_key = id.to_string();
    let req_digest = crate::operations::idempotency_request_digest("host", "update", &target_key, &body);
    if let Some(replayed) = crate::operations::check_idempotent_replay(
        &state,
        waf_common::operations::DEFAULT_TENANT_ID,
        idempotency_key.as_deref(),
        "host",
        "update",
        &target_key,
        &body,
    )
    .await?
    {
        return Ok(replayed);
    }

    let mut req: UpdateHost = host_write(body)?;
    if let Some(ref mut h) = req.host {
        *h = waf_common::net::canonicalize_route_host(h);
    }
    // Validate port ranges before DB write to prevent i32→u16 truncation
    if let Some(port) = req.port
        && !(1..=65535).contains(&port)
    {
        return Err(ApiError::BadRequest("port must be between 1 and 65535".into()));
    }
    if let Some(remote_port) = req.remote_port
        && !(1..=65535).contains(&remote_port)
    {
        return Err(ApiError::BadRequest("remote_port must be between 1 and 65535".into()));
    }
    if let Some(remote_host) = &req.remote_host {
        check_resolves("remote_host", remote_host).await?;
    }

    let existing = state
        .db
        .get_host(id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Host {id} not found")))?;
    crate::operations::ensure_expected_version("host", &id.to_string(), req.expected_version, existing.version, None)?;
    let parent_version = existing.version;
    let expected_version = req.expected_version;

    let host = state
        .db
        .update_host(id, req)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Host {id} not found")))?;
    let runtime = apply_site(&state, &host.code).await;
    let shadowed = !runtime.applied;
    let has_idempotency_key = idempotency_key.is_some();
    let receipt = crate::operations::record_change_receipt(
        &state,
        crate::operations::RecordReceiptInput {
            idempotency_key,
            tenant_id: waf_common::operations::DEFAULT_TENANT_ID,
            host_code: Some(host.code.clone()),
            resource_kind: "host".to_owned(),
            resource_id: host.id.to_string(),
            action: "update".to_owned(),
            actor: None,
            source: crate::operations::extract_operation_source(&headers),
            parent_version: Some(parent_version),
            expected_version,
            target_version: Some(host.version),
            payload_value: if has_idempotency_key {
                json!({ "_idempotency_digest": req_digest, "host": &host })
            } else {
                json!(&host)
            },
            applied: runtime.applied,
            served: runtime.applied,
            shadowed,
            effective_source: if shadowed { "toml" } else { "db" }.to_owned(),
            reason: runtime.reason.clone(),
            recoverable_action: shadowed.then(|| "Remove the conflicting config-file [[hosts]] entry".to_owned()),
        },
    )
    .await?;
    let body = json!({ "success": true, "data": host, "runtime": runtime, "operation": receipt });
    let _ = state
        .db
        .update_operation_state(
            receipt.operation_id,
            receipt.status,
            receipt.delivered,
            receipt.applied,
            receipt.served,
            receipt.shadowed,
            receipt.reason.as_deref(),
            receipt.recoverable_action.as_deref(),
            Some(200),
            Some(&body),
        )
        .await;
    Ok(Json(body).into_response())
}

/// `GET /api/hosts/conflicts` — list unresolved and resolved migration route conflicts.
pub async fn list_host_conflicts(State(state): State<Arc<AppState>>) -> ApiResult<Json<Value>> {
    let conflicts = state.db.list_route_conflicts().await?;
    Ok(Json(json!({ "success": true, "data": conflicts })))
}

#[derive(Deserialize)]
pub struct ResolveRouteConflictRequest {
    pub chosen_host_id: Uuid,
    #[serde(default)]
    pub delete_others: bool,
}

/// `POST /api/hosts/conflicts/{id}/resolve` — explicitly choose the surviving site for a route conflict.
pub async fn resolve_host_conflict(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<ResolveRouteConflictRequest>,
) -> ApiResult<Json<Value>> {
    let resolved = state
        .db
        .resolve_route_conflict(id, req.chosen_host_id, "admin", req.delete_others)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Route conflict {id} not found")))?;
    if let Some(host) = state.db.get_host(req.chosen_host_id).await? {
        let _ = apply_site(&state, &host.code).await;
    }
    Ok(Json(json!({ "success": true, "data": resolved })))
}

pub async fn delete_host(State(state): State<Arc<AppState>>, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    // Fetch host before deleting to get its code for the runtime
    let host = state
        .db
        .get_host(id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Host {id} not found")))?;
    let deleted = state.db.delete_host(id).await?;
    if !deleted {
        return Err(ApiError::NotFound(format!("Host {id} not found")));
    }
    // Take the site off the proxy: its routes (never another site's) and its
    // backend pool, whose health check stops.
    state.sites.remove_db_site(&host.code).await;
    crate::cluster_policy::publish_kind(&state, waf_engine::PolicyKind::Sites).await;
    // Its own certificate files stop being served.
    if let Some(certs) = &state.certs {
        certs.request_reload();
    }
    // Clear any rules associated with this host
    state.engine.store.allow_ips.clear_host(&host.code);
    state.engine.store.block_ips.clear_host(&host.code);
    state.engine.store.allow_urls.clear_host(&host.code);
    state.engine.store.block_urls.clear_host(&host.code);
    Ok(Json(json!({ "success": true, "data": null })))
}

/// Install the stored state of site `code` on the live proxy.
///
/// The write that preceded this is stored whatever happens here; the answer
/// says whether it is also live. A failure to read the site back is reported
/// as not applied, never as applied.
pub(crate) async fn apply_site(state: &AppState, code: &str) -> RuntimeApply {
    let outcome = state.sites.apply_db_site(&state.db, code).await;
    // Reload certificates AFTER the router holds the updated site routes/files so
    // the cert index reads the committed site state instead of racing ahead of it.
    if let Some(certs) = &state.certs {
        certs.request_reload();
    }
    // Publish the stored site to the cluster, served or not.
    crate::cluster_policy::publish_kind(state, waf_engine::PolicyKind::Sites).await;
    match outcome {
        Ok(outcome) => outcome,
        Err(error) => {
            tracing::error!(host_code = %code, error = %error, "a stored site change could not be applied");
            RuntimeApply::not_applied(code, "the change is stored but could not be read back to apply it")
        }
    }
}

// ─── Allow IPs ───────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct HostCodeFilter {
    pub host_code: Option<String>,
}

pub async fn list_allow_ips(
    State(state): State<Arc<AppState>>,
    Extension(access): Extension<Access>,
    Query(filter): Query<HostCodeFilter>,
) -> ApiResult<Json<Value>> {
    let sites = access.sites();
    let mut rows = state.db.list_allow_ips(filter.host_code.as_deref()).await?;
    rows.retain(|r| sites.allows(&r.host_code));
    Ok(Json(json!({ "success": true, "data": rows })))
}

pub async fn create_allow_ip(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateIpRule>,
) -> ApiResult<Json<Value>> {
    let row = state.db.create_allow_ip(req.clone()).await?;
    // Hot-update engine rules
    state.engine.store.allow_ips.insert(&req.host_code, &req.ip_cidr);
    state
        .cluster_broadcast_upsert(waf_engine::cluster_sync::allow_ip_to_rule(&row))
        .await;
    Ok(Json(json!({ "success": true, "data": row })))
}

pub async fn delete_allow_ip(State(state): State<Arc<AppState>>, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    let deleted = state.db.delete_allow_ip(id).await?;
    if !deleted {
        return Err(ApiError::NotFound(format!("Allow IP {id} not found")));
    }
    // Sync in-memory rules with database
    if let Err(e) = state.engine.store.reload_all().await {
        tracing::warn!("Failed to reload allow IPs after delete: {}", e);
    }
    state
        .cluster_broadcast_delete(waf_engine::cluster_sync::SyncedKind::AllowIp, id)
        .await;
    Ok(Json(json!({ "success": true, "data": null })))
}

// ─── Block IPs ───────────────────────────────────────────────────────────────

pub async fn list_block_ips(
    State(state): State<Arc<AppState>>,
    Extension(access): Extension<Access>,
    Query(filter): Query<HostCodeFilter>,
) -> ApiResult<Json<Value>> {
    let sites = access.sites();
    let mut rows = state.db.list_block_ips(filter.host_code.as_deref()).await?;
    rows.retain(|r| sites.allows(&r.host_code));
    Ok(Json(json!({ "success": true, "data": rows })))
}

pub async fn create_block_ip(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateIpRule>,
) -> ApiResult<Json<Value>> {
    let row = state.db.create_block_ip(req.clone()).await?;
    // Hot-update engine rules
    state.engine.store.block_ips.insert(&req.host_code, &req.ip_cidr);
    state
        .cluster_broadcast_upsert(waf_engine::cluster_sync::block_ip_to_rule(&row))
        .await;
    Ok(Json(json!({ "success": true, "data": row })))
}

pub async fn delete_block_ip(State(state): State<Arc<AppState>>, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    let deleted = state.db.delete_block_ip(id).await?;
    if !deleted {
        return Err(ApiError::NotFound(format!("Block IP {id} not found")));
    }
    // Sync in-memory rules with database
    if let Err(e) = state.engine.store.reload_all().await {
        tracing::warn!("Failed to reload block IPs after delete: {}", e);
    }
    state
        .cluster_broadcast_delete(waf_engine::cluster_sync::SyncedKind::BlockIp, id)
        .await;
    Ok(Json(json!({ "success": true, "data": null })))
}

// ─── Allow URLs ──────────────────────────────────────────────────────────────

pub async fn list_allow_urls(
    State(state): State<Arc<AppState>>,
    Extension(access): Extension<Access>,
    Query(filter): Query<HostCodeFilter>,
) -> ApiResult<Json<Value>> {
    let sites = access.sites();
    let mut rows = state.db.list_allow_urls(filter.host_code.as_deref()).await?;
    rows.retain(|r| sites.allows(&r.host_code));
    Ok(Json(json!({ "success": true, "data": rows })))
}

pub async fn create_allow_url(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateUrlRule>,
) -> ApiResult<Json<Value>> {
    let row = state.db.create_allow_url(req.clone()).await?;
    state
        .cluster_broadcast_upsert(waf_engine::cluster_sync::allow_url_to_rule(&row))
        .await;
    Ok(Json(json!({ "success": true, "data": row })))
}

pub async fn delete_allow_url(State(state): State<Arc<AppState>>, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    let deleted = state.db.delete_allow_url(id).await?;
    if !deleted {
        return Err(ApiError::NotFound(format!("Allow URL {id} not found")));
    }
    // Sync in-memory rules with database
    if let Err(e) = state.engine.store.reload_all().await {
        tracing::warn!("Failed to reload allow URLs after delete: {}", e);
    }
    state
        .cluster_broadcast_delete(waf_engine::cluster_sync::SyncedKind::AllowUrl, id)
        .await;
    Ok(Json(json!({ "success": true, "data": null })))
}

// ─── Block URLs ──────────────────────────────────────────────────────────────

pub async fn list_block_urls(
    State(state): State<Arc<AppState>>,
    Extension(access): Extension<Access>,
    Query(filter): Query<HostCodeFilter>,
) -> ApiResult<Json<Value>> {
    let sites = access.sites();
    let mut rows = state.db.list_block_urls(filter.host_code.as_deref()).await?;
    rows.retain(|r| sites.allows(&r.host_code));
    Ok(Json(json!({ "success": true, "data": rows })))
}

pub async fn create_block_url(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateUrlRule>,
) -> ApiResult<Json<Value>> {
    let row = state.db.create_block_url(req.clone()).await?;
    state
        .cluster_broadcast_upsert(waf_engine::cluster_sync::block_url_to_rule(&row))
        .await;
    Ok(Json(json!({ "success": true, "data": row })))
}

pub async fn delete_block_url(State(state): State<Arc<AppState>>, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    let deleted = state.db.delete_block_url(id).await?;
    if !deleted {
        return Err(ApiError::NotFound(format!("Block URL {id} not found")));
    }
    // Sync in-memory rules with database
    if let Err(e) = state.engine.store.reload_all().await {
        tracing::warn!("Failed to reload block URLs after delete: {}", e);
    }
    state
        .cluster_broadcast_delete(waf_engine::cluster_sync::SyncedKind::BlockUrl, id)
        .await;
    Ok(Json(json!({ "success": true, "data": null })))
}

// ─── Attack Logs ─────────────────────────────────────────────────────────────

pub async fn list_attack_logs(
    State(state): State<Arc<AppState>>,
    Extension(access): Extension<Access>,
    Query(mut query): Query<AttackLogQuery>,
) -> ApiResult<Json<Value>> {
    query.host_codes = access.sites().host_codes();
    let (logs, total) = state.db.list_attack_logs(&query).await?;
    Ok(Json(json!({
        "success": true,
        "data": logs,
        "total": total,
        "page": query.page.unwrap_or(1),
        "page_size": query.page_size.unwrap_or(20),
    })))
}

// ─── Security Events ─────────────────────────────────────────────────────────

pub async fn list_security_events(
    State(state): State<Arc<AppState>>,
    Extension(access): Extension<Access>,
    Query(mut query): Query<SecurityEventQuery>,
) -> ApiResult<Json<Value>> {
    query.host_codes = access.sites().host_codes();
    let (events, total) = state.db.list_security_events(&query).await?;
    Ok(Json(json!({
        "success": true,
        "data": events,
        "total": total,
        "page": query.page.unwrap_or(1),
        "page_size": query.page_size.unwrap_or(20),
    })))
}

// ─── Status ──────────────────────────────────────────────────────────────────

pub async fn get_status(State(state): State<Arc<AppState>>) -> Json<Value> {
    let hosts = state.router.len();
    let allow_ips = state.engine.store.allow_ips.len();
    let block_ips = state.engine.store.block_ips.len();
    let allow_urls = state.engine.store.allow_urls.len();
    let block_urls = state.engine.store.block_urls.len();
    let total_requests = state.total_requests();

    Json(json!({
        "success": true,
        "data": {
            "version": env!("CARGO_PKG_VERSION"),
            "hosts": hosts,
            "rules": {
                "allow_ips": allow_ips,
                "block_ips": block_ips,
                "allow_urls": allow_urls,
                "block_urls": block_urls,
            },
            "total_requests": total_requests,
        }
    }))
}

// ─── Reload ──────────────────────────────────────────────────────────────────

pub async fn reload_rules(State(state): State<Arc<AppState>>) -> ApiResult<Json<Value>> {
    state.engine.reload_rules().await.map_err(ApiError::Internal)?;
    Ok(Json(json!({ "success": true, "data": "Rules reloaded" })))
}

// ─── Custom Rules ─────────────────────────────────────────────────────────────

pub async fn list_custom_rules(
    State(state): State<Arc<AppState>>,
    Extension(access): Extension<Access>,
    Query(filter): Query<HostCodeFilter>,
) -> ApiResult<Json<Value>> {
    let sites = access.sites();
    let mut rows = state.db.list_custom_rules(filter.host_code.as_deref()).await?;
    rows.retain(|r| sites.allows(&r.host_code));
    let data: Vec<Value> = rows.iter().map(|row| custom_rule_json(&state, row)).collect();
    Ok(Json(json!({ "success": true, "data": data })))
}

/// A blank script (the admin UI sends `""`) means "no script": store it as
/// `NULL`. The engine keeps an Allow rule stored with a blank script inactive,
/// because such a script never parsed and the rule never matched; storing
/// `NULL` is what lets a rule created now take effect.
fn without_blank_script(mut req: CreateCustomRule) -> CreateCustomRule {
    if req.script.as_deref().is_some_and(|s| s.trim().is_empty()) {
        req.script = None;
    }
    req
}

/// What this node's engine did with a stored rule (A02), for the API.
///
/// `applied: true` means the engine holds the rule at the stored version;
/// anything else carries the reason.
fn runtime_json(state: &AppState, row: &waf_storage::models::CustomRule) -> Value {
    match state.engine.custom_rule_status(&row.id.to_string()) {
        Some(status) if status.applied && status.version == row.version => json!({
            "applied": true,
            "version": status.version,
            "active": row.enabled,
        }),
        Some(status) if status.applied => json!({
            "applied": false,
            "version": status.version,
            "reason": format!(
                "this node runs version {} of the rule; version {} is stored and has not been loaded here yet",
                status.version, row.version
            ),
        }),
        Some(status) => json!({
            "applied": false,
            "version": status.version,
            "reason": status.reason,
        }),
        None => json!({
            "applied": false,
            "version": null,
            "reason": "this node has not loaded the rule (it was stored by another node, or after the last reload)",
        }),
    }
}

/// A stored rule with its runtime status, and `warnings` when what it does
/// is not what its action says (A06: `challenge` blocks).
fn custom_rule_json(state: &AppState, row: &waf_storage::models::CustomRule) -> Value {
    let mut value = json!(row);
    if let Some(object) = value.as_object_mut() {
        object.insert("runtime".to_owned(), runtime_json(state, row));
        let warnings = action_warnings(&row.action);
        if !warnings.is_empty() {
            object.insert("warnings".to_owned(), json!(warnings));
        }
    }
    value
}

/// What a custom rule's `action` does that its name does not say. For
/// `challenge` (B07): who is shown the page and who gets the site's
/// non-interactive policy instead.
pub fn action_warnings(action: &str) -> Vec<String> {
    if !action.trim().eq_ignore_ascii_case("challenge") {
        return Vec::new();
    }
    vec![waf_common::challenge::CHALLENGE_ACTION_NOTE.to_owned()]
}

/// The one check every custom-rule write runs before anything is stored
/// (A02): the engine's validator, which compiles the conditions and the
/// script and dry-runs the script. Its message is the `400` answer.
fn precheck_custom_rule(req: &CreateCustomRule) -> ApiResult<()> {
    waf_engine::rules::engine::validate_custom_rule(req).map_err(|e| ApiError::BadRequest(e.to_string()))
}

/// Build the engine form of the row just written, inside the write's
/// transaction: a row the engine cannot take is rolled back.
fn engine_form(row: &waf_storage::models::CustomRule) -> Result<waf_engine::CustomRule, String> {
    waf_engine::CustomRulesEngine::prepare(row).map_err(|e| format!("{e:#}"))
}

/// `POST /api/custom-rules` — validate, store, apply (A02).
///
/// The rule is validated and compiled before anything is stored; an invalid
/// rule is a `400` with the validator's message and nothing is written. The
/// stored row is converted to the engine's form inside the insert's
/// transaction, so a row the engine would not take is rolled back (`422`)
/// rather than left behind. The answer carries the stored row (with its
/// `version`) and `runtime`: `applied`, `version`, and `active` (the rule's
/// `enabled`).
pub async fn create_custom_rule(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateCustomRule>,
) -> ApiResult<Json<Value>> {
    let req = without_blank_script(req);
    precheck_custom_rule(&req)?;
    let mut compiled = None;
    let row = state
        .db
        .create_custom_rule_checked(&req, |row| {
            compiled = Some(engine_form(row)?);
            Ok::<(), String>(())
        })
        .await?
        .map_err(|reason| {
            ApiError::Unprocessable(format!("the engine refused the rule, nothing was stored: {reason}"))
        })?;
    if let Some(rule) = compiled {
        state
            .engine
            .custom_rules
            .upsert_rule_with_order(rule, row.version, row.sort_order);
    }
    // Cluster: broadcast so workers pick up the new rule on their request path.
    state
        .cluster_broadcast_upsert(waf_engine::cluster_sync::custom_rule_to_rule(&row))
        .await;
    Ok(Json(json!({ "success": true, "data": custom_rule_json(&state, &row) })))
}

/// `PUT /api/custom-rules/{id}` — replace a rule's definition (A02).
///
/// The body is the complete definition, as on create, plus an optional
/// `expected_version`. The new definition is validated before anything is
/// written; when it is invalid (`400`), when the stored version is not
/// `expected_version` (`409`), or when the engine refuses the written row
/// (`422`, rolled back), nothing changes and the previous version stays
/// stored and enforced. On success the version is incremented, the engine
/// holds the new version in place of the old one, and the answer is as for
/// create.
///
/// A definition identical to the stored one (as the list returned it, before
/// any normalisation) changes nothing: no write, no new version, and the
/// answer says `"changed": false` (A03). That is what makes "open, save
/// unchanged" a no-op in the editor, also for a stored row the current
/// validator would no longer accept.
pub async fn update_custom_rule(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateCustomRule>,
) -> ApiResult<Json<Value>> {
    let expected_version = req.expected_version;
    let rule = without_blank_script(req.rule);
    if let Some(stored) = state.db.get_custom_rule(id).await?
        && expected_version.is_none_or(|v| v == stored.version)
        && same_definition(&stored, &rule)
    {
        return Ok(Json(json!({
            "success": true,
            "changed": false,
            "data": custom_rule_json(&state, &stored),
        })));
    }
    precheck_custom_rule(&rule)?;
    let mut compiled = None;
    let row = match state
        .db
        .update_custom_rule_checked(id, &rule, expected_version, |row| {
            compiled = Some(engine_form(row)?);
            Ok::<(), String>(())
        })
        .await?
    {
        CustomRuleWrite::Written(row) => *row,
        CustomRuleWrite::NotFound => return Err(ApiError::NotFound(format!("Rule {id} not found"))),
        CustomRuleWrite::VersionConflict { current } => {
            return Err(ApiError::VersionConflict(waf_common::operations::VersionConflict {
                resource_kind: "custom_rule".to_owned(),
                resource_id: id.to_string(),
                expected_version: i64::from(expected_version.unwrap_or_default()),
                current_version: i64::from(current),
                current_digest: None,
                message: format!(
                    "rule {id} is at version {current}, not {}; reload it and apply the change again",
                    expected_version.unwrap_or_default()
                ),
            }));
        }
        CustomRuleWrite::Refused(reason) => {
            return Err(ApiError::Unprocessable(format!(
                "the engine refused the new definition, nothing was changed and the previous version stays \
                 active: {reason}"
            )));
        }
    };
    if let Some(rule) = compiled {
        state
            .engine
            .custom_rules
            .upsert_rule_with_order(rule, row.version, row.sort_order);
    }
    state
        .cluster_broadcast_upsert(waf_engine::cluster_sync::custom_rule_to_rule(&row))
        .await;
    Ok(Json(json!({
        "success": true,
        "changed": true,
        "data": custom_rule_json(&state, &row),
    })))
}

/// Whether `req` is the stored rule `row` as written, field by field, with
/// the defaults a write applies to absent fields. `conditions` compares as
/// JSON values, so key order and whitespace do not count.
fn same_definition(row: &waf_storage::models::CustomRule, req: &CreateCustomRule) -> bool {
    row.host_code == req.host_code
        && row.name == req.name
        && row.description == req.description
        && row.priority == req.priority.unwrap_or(100)
        && row.enabled == req.enabled.unwrap_or(true)
        && row.condition_op == req.condition_op.as_deref().unwrap_or("and")
        && row.conditions == req.conditions
        && row.action == req.action.as_deref().unwrap_or("block")
        && row.action_status == req.action_status.unwrap_or(403)
        && row.action_msg == req.action_msg
        && row.script == req.script
}

/// Largest sample body a dry run takes, in bytes.
const DRY_RUN_MAX_BODY_BYTES: usize = 256 * 1024;

/// The sample request of a dry run (A03).
#[derive(Debug, Deserialize)]
pub struct DryRunRequest {
    #[serde(default = "dry_run_method")]
    pub method: String,
    /// Path, optionally with `?query`.
    #[serde(default = "dry_run_path")]
    pub path: String,
    /// Query string without the `?`; appended to one given in `path`.
    #[serde(default)]
    pub query: String,
    /// Header names are matched case-insensitively, as on the request path.
    #[serde(default)]
    pub headers: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub body: String,
    /// Client address; `192.0.2.10` when absent.
    #[serde(default)]
    pub client_ip: Option<std::net::IpAddr>,
}

fn dry_run_method() -> String {
    "GET".to_owned()
}

fn dry_run_path() -> String {
    "/".to_owned()
}

/// `POST /api/custom-rules/dry-run` body: a complete rule definition, as for
/// create, and a sample request.
#[derive(Debug, Deserialize)]
pub struct CustomRuleDryRun {
    pub rule: CreateCustomRule,
    pub request: DryRunRequest,
}

/// `POST /api/custom-rules/dry-run` — validate a rule and evaluate it against
/// a sample request without storing anything (A03).
///
/// The rule goes through the same validator as create (`400` with its
/// message) and the same conversion as a stored row (`422`); then the engine
/// evaluates it alone against the sample request, as the request path does,
/// with the rule's `enabled` flag ignored. Nothing is stored, loaded or
/// broadcast, and a script failure is not counted in the metrics. `GeoIP`
/// fields are empty: the sample has no looked-up location.
pub async fn dry_run_custom_rule(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CustomRuleDryRun>,
) -> ApiResult<Json<Value>> {
    dry_run_custom_rule_with_engine(&state.engine.custom_rules, req)
}

/// Core dry-run implementation usable both by the HTTP handler (with the live
/// rule set for in-context shadowing checks) and by DB-free unit tests.
pub fn dry_run_custom_rule_with_engine(
    engine: &waf_engine::CustomRulesEngine,
    req: CustomRuleDryRun,
) -> ApiResult<Json<Value>> {
    let rule = without_blank_script(req.rule);
    precheck_custom_rule(&rule)?;
    let sample = req.request;
    if sample.body.len() > DRY_RUN_MAX_BODY_BYTES {
        return Err(ApiError::BadRequest(format!(
            "the sample body is {} bytes; a dry run takes at most {DRY_RUN_MAX_BODY_BYTES}",
            sample.body.len()
        )));
    }
    let now = chrono::Utc::now();
    let row = waf_storage::models::CustomRule {
        id: Uuid::nil(),
        host_code: rule.host_code.clone(),
        name: rule.name.clone(),
        description: rule.description.clone(),
        priority: rule.priority.unwrap_or(100),
        enabled: true,
        condition_op: rule.condition_op.clone().unwrap_or_else(|| "and".to_owned()),
        conditions: rule.conditions.clone(),
        action: rule.action.clone().unwrap_or_else(|| "block".to_owned()),
        action_status: rule.action_status.unwrap_or(403),
        action_msg: rule.action_msg.clone(),
        script: rule.script.clone(),
        created_at: now,
        updated_at: now,
        version: 0,
        sort_order: 0,
    };
    let compiled = engine_form(&row)
        .map_err(|reason| ApiError::Unprocessable(format!("the engine refused the rule: {reason}")))?;
    let ctx = dry_run_ctx(&rule.host_code, sample);
    let outcome = waf_engine::CustomRulesEngine::dry_run(&compiled, &ctx);
    let in_context = engine.evaluate_in_context(&compiled, &ctx);
    Ok(Json(json!({
        "success": true,
        "data": {
            "matched": outcome.matched,
            "outcome": outcome.outcome,
            "detail": outcome.detail,
            "evaluated": if compiled.script.is_some() { "script" } else { "conditions" },
            "action_status": row.action_status,
            "warnings": action_warnings(&row.action),
            "action": row.action,
            "in_context": in_context,
        },
    })))
}

/// `GET /api/custom-rules/{id}/revisions` — list recorded version snapshots for a rule.
pub async fn list_custom_rule_revisions(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    let revisions = state.db.list_custom_rule_revisions(id).await?;
    Ok(Json(json!({ "success": true, "data": revisions })))
}

#[derive(Debug, Deserialize)]
pub struct RollbackCustomRuleRequest {
    pub version: i32,
    pub expected_version: Option<i32>,
}

/// `POST /api/custom-rules/{id}/rollback` — restore a prior recorded revision of a custom rule.
pub async fn rollback_custom_rule(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<RollbackCustomRuleRequest>,
) -> ApiResult<Json<Value>> {
    let Some(rev) = state.db.get_custom_rule_revision(id, i64::from(req.version)).await? else {
        return Err(ApiError::NotFound(format!(
            "Revision {} for rule {id} not found",
            req.version
        )));
    };
    let snap = &rev.snapshot;
    let create_req = CreateCustomRule {
        host_code: snap
            .get("host_code")
            .and_then(Value::as_str)
            .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("revision snapshot missing host_code")))?
            .to_owned(),
        name: snap
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("revision snapshot missing name")))?
            .to_owned(),
        description: snap.get("description").and_then(Value::as_str).map(ToOwned::to_owned),
        priority: snap
            .get("priority")
            .and_then(Value::as_i64)
            .and_then(|v| i32::try_from(v).ok()),
        enabled: snap.get("enabled").and_then(Value::as_bool),
        condition_op: snap.get("condition_op").and_then(Value::as_str).map(ToOwned::to_owned),
        conditions: snap
            .get("conditions")
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new())),
        action: snap.get("action").and_then(Value::as_str).map(ToOwned::to_owned),
        action_status: snap
            .get("action_status")
            .and_then(Value::as_i64)
            .and_then(|v| i32::try_from(v).ok()),
        action_msg: snap.get("action_msg").and_then(Value::as_str).map(ToOwned::to_owned),
        script: snap.get("script").and_then(Value::as_str).map(ToOwned::to_owned),
    };
    let create_req = without_blank_script(create_req);
    precheck_custom_rule(&create_req)?;
    let mut compiled = None;
    let row = match state
        .db
        .update_custom_rule_checked(id, &create_req, req.expected_version, |row| {
            compiled = Some(engine_form(row)?);
            Ok::<(), String>(())
        })
        .await?
    {
        CustomRuleWrite::Written(row) => *row,
        CustomRuleWrite::NotFound => return Err(ApiError::NotFound(format!("Rule {id} not found"))),
        CustomRuleWrite::VersionConflict { current } => {
            return Err(ApiError::VersionConflict(waf_common::operations::VersionConflict {
                resource_kind: "custom_rule".to_owned(),
                resource_id: id.to_string(),
                expected_version: i64::from(req.expected_version.unwrap_or_default()),
                current_version: i64::from(current),
                current_digest: None,
                message: format!("rule {id} is at version {current}"),
            }));
        }
        CustomRuleWrite::Refused(reason) => {
            return Err(ApiError::Unprocessable(format!(
                "the engine refused the rolled-back definition: {reason}"
            )));
        }
    };
    if let Some(rule) = compiled {
        state
            .engine
            .custom_rules
            .upsert_rule_with_order(rule, row.version, row.sort_order);
    }
    state
        .cluster_broadcast_upsert(waf_engine::cluster_sync::custom_rule_to_rule(&row))
        .await;
    Ok(Json(json!({
        "success": true,
        "rolled_back_to": req.version,
        "data": custom_rule_json(&state, &row),
    })))
}

#[derive(Debug, Deserialize)]
pub struct ConvertToRhaiRequest {
    #[serde(default)]
    pub condition_op: Option<String>,
    pub conditions: Value,
}

/// `POST /api/custom-rules/convert-to-rhai` — convert structured conditions into a Rhai script.
pub async fn convert_custom_rule_to_rhai(Json(req): Json<ConvertToRhaiRequest>) -> ApiResult<Json<Value>> {
    let op = match req
        .condition_op
        .as_deref()
        .unwrap_or("and")
        .to_ascii_lowercase()
        .as_str()
    {
        "and" => waf_engine::ConditionOp::And,
        "or" => waf_engine::ConditionOp::Or,
        other => {
            return Err(ApiError::BadRequest(format!(
                "condition_op must be \"and\" or \"or\", got {other:?}"
            )));
        }
    };
    let conditions: Vec<waf_engine::Condition> =
        serde_json::from_value(req.conditions).map_err(|e| ApiError::BadRequest(format!("invalid conditions: {e}")))?;
    let script = waf_engine::conditions_to_rhai(&op, &conditions);
    Ok(Json(json!({
        "success": true,
        "data": { "script": script },
    })))
}

/// The request context of a dry-run sample.
fn dry_run_ctx(host_code: &str, sample: DryRunRequest) -> waf_common::RequestCtx {
    let (path, inline_query) = match sample.path.split_once('?') {
        Some((path, query)) => (path.to_owned(), query.to_owned()),
        None => (sample.path, String::new()),
    };
    let query = match (inline_query.is_empty(), sample.query.is_empty()) {
        (true, _) => sample.query,
        (false, true) => inline_query,
        (false, false) => format!("{inline_query}&{}", sample.query),
    };
    let headers: std::collections::HashMap<String, String> = sample
        .headers
        .into_iter()
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value))
        .collect();
    let host = headers
        .get("host")
        .cloned()
        .unwrap_or_else(|| "dry-run.invalid".to_owned());
    let body = sample.body.into_bytes();
    waf_common::RequestCtx {
        req_id: "dry-run".to_owned(),
        client_ip: sample
            .client_ip
            .unwrap_or_else(|| std::net::IpAddr::from([192, 0, 2, 10])),
        client_port: 0,
        method: sample.method.to_ascii_uppercase(),
        host: host.clone(),
        port: 80,
        path,
        query,
        headers,
        content_length: u64::try_from(body.len()).unwrap_or(u64::MAX),
        body_preview: body.into(),
        is_tls: false,
        host_config: Arc::new(HostConfig {
            code: host_code.to_owned(),
            host,
            ..HostConfig::default()
        }),
        geo: None,
    }
}

/// `DELETE /api/custom-rules/{id}` — delete a rule and take it off the
/// engine. The answer names the deleted rule and version and the runtime
/// result (`applied: true`: the engine no longer holds it).
pub async fn delete_custom_rule(State(state): State<Arc<AppState>>, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    let rule = state
        .db
        .get_custom_rule(id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Rule {id} not found")))?;
    let deleted = state.db.delete_custom_rule(id).await?;
    if !deleted {
        return Err(ApiError::NotFound(format!("Rule {id} not found")));
    }
    state
        .engine
        .custom_rules
        .remove_rule(&rule.host_code, &rule.id.to_string());
    let still_held = state.engine.custom_rules.status(&rule.id.to_string()).is_some();
    state
        .cluster_broadcast_delete(waf_engine::cluster_sync::SyncedKind::Custom, id)
        .await;
    Ok(Json(json!({
        "success": true,
        "data": { "id": rule.id, "name": rule.name, "version": rule.version },
        "runtime": { "applied": !still_held, "removed": !still_held },
    })))
}

// ─── Sensitive Patterns ───────────────────────────────────────────────────────

pub async fn list_sensitive_patterns(
    State(state): State<Arc<AppState>>,
    Extension(access): Extension<Access>,
    Query(filter): Query<HostCodeFilter>,
) -> ApiResult<Json<Value>> {
    let sites = access.sites();
    let mut rows = state.db.list_sensitive_patterns(filter.host_code.as_deref()).await?;
    rows.retain(|r| sites.allows(&r.host_code));
    Ok(Json(json!({ "success": true, "data": rows })))
}

pub async fn create_sensitive_pattern(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateSensitivePattern>,
) -> ApiResult<Json<Value>> {
    let row = state.db.create_sensitive_pattern(req).await?;
    // Trigger a full reload to rebuild the AhoCorasick automaton
    if let Err(e) = state.engine.reload_rules().await {
        tracing::warn!("Failed to reload after pattern add: {}", e);
    }
    state
        .cluster_broadcast_upsert(waf_engine::cluster_sync::sensitive_to_rule(&row))
        .await;
    Ok(Json(json!({ "success": true, "data": row })))
}

pub async fn delete_sensitive_pattern(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    let deleted = state.db.delete_sensitive_pattern(id).await?;
    if !deleted {
        return Err(ApiError::NotFound(format!("Pattern {id} not found")));
    }
    if let Err(e) = state.engine.reload_rules().await {
        tracing::warn!("Failed to reload after pattern delete: {}", e);
    }
    state
        .cluster_broadcast_delete(waf_engine::cluster_sync::SyncedKind::Sensitive, id)
        .await;
    Ok(Json(json!({ "success": true, "data": null })))
}

// ─── Hotlink Config ───────────────────────────────────────────────────────────

pub async fn get_hotlink_config(
    State(state): State<Arc<AppState>>,
    Query(filter): Query<HostCodeFilter>,
) -> ApiResult<Json<Value>> {
    let host_code = filter
        .host_code
        .ok_or_else(|| ApiError::BadRequest("host_code required".into()))?;
    let config = state.db.get_hotlink_config(&host_code).await?;
    Ok(Json(json!({ "success": true, "data": config })))
}

pub async fn upsert_hotlink_config(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<UpsertHotlinkConfig>,
) -> ApiResult<Json<Value>> {
    let clearing = req.allowed_domains.as_ref().is_some_and(Vec::is_empty) && req.confirm_clear;
    let existing = state.db.get_hotlink_config(&req.host_code).await?;
    if let Some(expected) = req.expected_version {
        let current = existing.as_ref().map_or(0, |r| r.version);
        crate::operations::ensure_expected_version("hotlink_config", &req.host_code, Some(expected), current, None)?;
    }

    let row = state.db.upsert_hotlink_config(req.clone()).await?;
    // Always reload the engine from the committed database row, never from raw request fields.
    let committed_domains: Vec<String> = serde_json::from_value(row.allowed_domains.clone()).unwrap_or_default();
    let config = waf_engine::checks::anti_hotlink::HotlinkConfig {
        enabled: row.enabled,
        allow_empty_referer: row.allow_empty_referer,
        allowed_domains: committed_domains,
        redirect_url: row.redirect_url.clone(),
    };
    state.engine.hotlink.set_config(&row.host_code, config);

    if clearing {
        let _ = state
            .db
            .create_site_audit_log(
                None,
                "hotlink.clear_allowed_domains",
                Some("hotlink_config"),
                Some(&row.host_code),
                Some(json!({ "confirm_clear": true, "version": row.version })),
                None,
                Some(row.host_code.as_str()),
            )
            .await;
    }

    let receipt = crate::operations::record_change_receipt(
        &state,
        crate::operations::RecordReceiptInput {
            idempotency_key: crate::operations::extract_idempotency_key(&headers)?,
            tenant_id: waf_common::operations::DEFAULT_TENANT_ID,
            host_code: Some(row.host_code.clone()),
            resource_kind: "hotlink_config".to_owned(),
            resource_id: row.host_code.clone(),
            action: if clearing { "clear_domains" } else { "upsert" }.to_owned(),
            actor: None,
            source: crate::operations::extract_operation_source(&headers),
            parent_version: existing.as_ref().map(|r| r.version),
            expected_version: req.expected_version,
            target_version: Some(row.version),
            payload_value: json!(&row),
            applied: true,
            served: true,
            shadowed: false,
            effective_source: "db".to_owned(),
            reason: None,
            recoverable_action: None,
        },
    )
    .await?;

    crate::cluster_policy::publish_kind(&state, waf_engine::PolicyKind::Sites).await;
    Ok(Json(json!({ "success": true, "data": row, "operation": receipt })))
}

// ─── LB Backends ─────────────────────────────────────────────────────────────

pub async fn list_lb_backends(
    State(state): State<Arc<AppState>>,
    Extension(access): Extension<Access>,
    Query(filter): Query<HostCodeFilter>,
) -> ApiResult<Json<Value>> {
    let sites = access.sites();
    let mut rows = state.db.list_lb_backends(filter.host_code.as_deref()).await?;
    rows.retain(|r| sites.allows(&r.host_code));
    let pools = state.sites.pools();
    let enriched: Vec<Value> = rows
        .into_iter()
        .map(|row| {
            let live = pools.get(&row.host_code).and_then(|lb| {
                let target_id = format!("{}:{}", row.backend_host.trim(), row.backend_port);
                lb.health_snapshots().into_iter().find(|s| s.id == target_id)
            });
            let mut obj = serde_json::to_value(&row).unwrap_or_else(|_| json!({}));
            if let Value::Object(ref mut map) = obj {
                if let Some(snap) = live {
                    map.insert("is_healthy".to_owned(), json!(snap.is_healthy));
                    map.insert("health_state".to_owned(), json!(snap.state));
                    map.insert("last_health_check".to_owned(), json!(snap.last_checked_at));
                    map.insert("last_health_reason".to_owned(), json!(snap.last_reason));
                    map.insert("live".to_owned(), json!(snap));
                } else {
                    // No live pool observation on this node: report unknown, never stale healthy.
                    map.insert("health_state".to_owned(), json!("unknown"));
                    map.insert("live".to_owned(), Value::Null);
                }
            }
            obj
        })
        .collect();
    Ok(Json(json!({ "success": true, "data": enriched })))
}

/// `GET /api/lb-backends/live` — read live in-memory pool health snapshots on this node.
pub async fn list_lb_backends_live(
    State(state): State<Arc<AppState>>,
    Extension(access): Extension<Access>,
    Query(filter): Query<HostCodeFilter>,
) -> ApiResult<Json<Value>> {
    let sites = access.sites();
    let node_id = state
        .cluster_state
        .as_ref()
        .map_or_else(|| "local".to_owned(), |c| c.node_id.clone());
    let pools = state.sites.pools();
    let entries: Vec<Value> = pools
        .health_snapshots(filter.host_code.as_deref())
        .into_iter()
        .filter(|(hc, _)| sites.allows(hc))
        .map(|(host_code, backends)| {
            json!({
                "node_id": node_id,
                "host_code": host_code,
                "backends": backends,
            })
        })
        .collect();
    Ok(Json(json!({ "success": true, "data": entries })))
}

pub async fn create_lb_backend(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateLbBackend>,
) -> ApiResult<Json<Value>> {
    check_backend_fields(
        Some(&req.backend_host),
        Some(req.backend_port),
        req.weight,
        req.health_check_interval_secs,
    )?;
    check_resolves("backend_host", req.backend_host.trim()).await?;
    if state.db.get_host_by_code(&req.host_code).await?.is_none() {
        return Err(ApiError::BadRequest(format!(
            "host_code {} names no site stored by the admin API",
            req.host_code
        )));
    }
    check_backend_unique(&state, &req.host_code, None, req.backend_host.trim(), req.backend_port).await?;
    let req = CreateLbBackend {
        backend_host: req.backend_host.trim().to_owned(),
        ..req
    };
    let row = state.db.create_lb_backend(req).await?;
    let runtime = apply_site(&state, &row.host_code).await;
    Ok(Json(json!({ "success": true, "data": row, "runtime": runtime })))
}

pub async fn update_lb_backend(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateLbBackend>,
) -> ApiResult<Json<Value>> {
    check_backend_fields(
        req.backend_host.as_deref(),
        req.backend_port,
        req.weight,
        req.health_check_interval_secs,
    )?;
    if let Some(host) = &req.backend_host {
        check_resolves("backend_host", host.trim()).await?;
    }
    let current = state
        .db
        .get_lb_backend(id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Backend {id} not found")))?;
    let host = req
        .backend_host
        .as_deref()
        .map_or(current.backend_host.as_str(), str::trim);
    let port = req.backend_port.unwrap_or(current.backend_port);
    check_backend_unique(&state, &current.host_code, Some(id), host, port).await?;
    let req = UpdateLbBackend {
        backend_host: req.backend_host.as_deref().map(|h| h.trim().to_owned()),
        ..req
    };
    let row = state
        .db
        .update_lb_backend(id, req)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Backend {id} not found")))?;
    let runtime = apply_site(&state, &row.host_code).await;
    Ok(Json(json!({ "success": true, "data": row, "runtime": runtime })))
}

pub async fn delete_lb_backend(State(state): State<Arc<AppState>>, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    let row = state
        .db
        .delete_lb_backend(id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Backend {id} not found")))?;
    let runtime = apply_site(&state, &row.host_code).await;
    Ok(Json(json!({ "success": true, "data": null, "runtime": runtime })))
}

/// Refuse, before anything is stored, a backend field the runtime could not
/// use. `None` is a field the request leaves alone.
fn check_backend_fields(
    host: Option<&str>,
    port: Option<i32>,
    weight: Option<i32>,
    health_check_interval_secs: Option<i32>,
) -> ApiResult<()> {
    if let Some(host) = host {
        check_backend_host(host.trim())?;
    }
    if let Some(port) = port
        && !(1..=65535).contains(&port)
    {
        return Err(ApiError::BadRequest("backend_port must be between 1 and 65535".into()));
    }
    if let Some(weight) = weight
        && !u32::try_from(weight).is_ok_and(|w| (1..=MAX_BACKEND_WEIGHT).contains(&w))
    {
        return Err(ApiError::BadRequest(format!(
            "weight must be between 1 and {MAX_BACKEND_WEIGHT}"
        )));
    }
    if let Some(interval) = health_check_interval_secs
        && interval < 1
    {
        return Err(ApiError::BadRequest(
            "health_check_interval_secs must be at least 1".into(),
        ));
    }
    Ok(())
}

/// Refuse, before anything is stored, an upstream or backend host that does
/// not resolve from this node: the proxy (same process) could not dial it.
/// An IP literal passes without a lookup. A name that stops resolving later
/// is handled at run time: the proxy skips it and the health check marks it
/// down.
async fn check_resolves(field: &str, host: &str) -> ApiResult<()> {
    if gateway::upstream_addr::resolve(host, 0).await.is_some() {
        return Ok(());
    }
    Err(ApiError::BadRequest(format!(
        "{field} {host} does not resolve from this node; nothing was stored"
    )))
}

/// A backend host the proxy can dial as `host:port`: a hostname, an IPv4
/// address, or an IPv6 address in brackets (`[::1]`) — unbracketed, the port
/// would read as part of the address.
fn check_backend_host(host: &str) -> ApiResult<()> {
    let refuse = |why: &str| Err(ApiError::BadRequest(format!("backend_host {why}")));
    if host.is_empty() {
        return refuse("must not be empty");
    }
    if host.len() > 253 {
        return refuse("must be at most 253 characters");
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')) {
        return if inner.parse::<std::net::Ipv6Addr>().is_ok() {
            Ok(())
        } else {
            refuse("in brackets must be an IPv6 address")
        };
    }
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        return refuse("must put an IPv6 address in brackets, as [::1]");
    }
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return refuse("must be a hostname or an IP address");
    }
    Ok(())
}

/// Refuse a second backend of one site on the same `host:port` (`except` is
/// the backend being updated).
async fn check_backend_unique(
    state: &AppState,
    host_code: &str,
    except: Option<Uuid>,
    host: &str,
    port: i32,
) -> ApiResult<()> {
    let taken = state
        .db
        .list_lb_backends(Some(host_code))
        .await?
        .iter()
        .any(|row| Some(row.id) != except && row.backend_host.trim() == host && row.backend_port == port);
    if taken {
        return Err(ApiError::BadRequest(format!(
            "site {host_code} already has a backend on {host}:{port}"
        )));
    }
    Ok(())
}

// ─── Certificates ─────────────────────────────────────────────────────────────

pub async fn list_certificates(
    State(state): State<Arc<AppState>>,
    Extension(access): Extension<Access>,
    Query(filter): Query<HostCodeFilter>,
) -> ApiResult<Json<Value>> {
    let sites = access.sites();
    let mut rows = state.db.list_certificates(filter.host_code.as_deref()).await?;
    rows.retain(|r| sites.allows(&r.host_code));
    // Don't expose private keys in list response
    let safe: Vec<Value> = rows
        .iter()
        .map(|c| {
            json!({
                "id": c.id,
                "host_code": c.host_code,
                "domain": c.domain,
                "issuer": c.issuer,
                "subject": c.subject,
                "not_before": c.not_before,
                "not_after": c.not_after,
                "auto_renew": c.auto_renew,
                "status": c.status,
                "error_msg": c.error_msg,
                "created_at": c.created_at,
                "updated_at": c.updated_at,
            })
        })
        .collect();
    Ok(Json(json!({ "success": true, "data": safe })))
}

/// The PEM the TLS listener will actually try to serve for this row.
///
/// `cert_index::CertSources` appends `chain_pem` to `cert_pem` before validating,
/// so checking `cert_pem` on its own here would wave through an upload whose
/// intermediate bundle is the broken half and leave the listener to discover it
/// at the next start. Validation has to see the same bytes serving will.
fn served_chain(cert_pem: &str, chain_pem: Option<&str>) -> String {
    match chain_pem {
        Some(chain) if !chain.trim().is_empty() => format!("{}\n{}", cert_pem.trim_end(), chain.trim_start()),
        _ => cert_pem.to_string(),
    }
}

/// A required PEM field, present and not blank.
fn require_pem<'a>(value: Option<&'a String>, field: &str) -> ApiResult<&'a str> {
    value
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::BadRequest(format!("{field} is required and must hold PEM text")))
}

/// Store a certificate the proxy could actually serve.
///
/// Until this checked anything, the endpoint accepted any two strings, reported
/// `status: active`, and left the operator believing a certificate was installed.
/// The listener then skipped the row with a WARN — so the upload was not
/// merely unvalidated, it was *known* to be unusable by the only component
/// that would ever read it, in a log nobody was watching.
///
/// The row is served without a restart: the answer's `activation` reloads the
/// certificate index and reports whether this row now serves a name.
///
/// Rejection is limited to what can never work for anyone: PEM that does not
/// parse, and a key that is not the certificate's. **Expiry is not a rejection.**
/// A not-yet-valid certificate is a legitimate upload — staging a renewal ahead
/// of its `notBefore` is the normal way to avoid a scramble — and an expired one
/// still has uses (a pinned client, a verification-off internal probe) and fails
/// loudly and visibly at the browser rather than silently at startup. Checking it
/// at the door would also buy less than it appears to: nothing re-checks the row
/// afterwards, so "it validated on upload" would mean only that it had not
/// expired at one past instant, while inviting the reading that a stored
/// certificate is a valid one. Both cases are reported as `warnings` instead, and
/// the validity window is now persisted so the expiry alert
/// (`list_certificates_expiring_within`, which filters `not_after IS NOT NULL`)
/// can see a manual upload at all — it never could before.
pub async fn upload_certificate(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateCertificate>,
) -> ApiResult<Json<Value>> {
    let cert_pem = require_pem(req.cert_pem.as_ref(), "cert_pem")?;
    let key_pem = require_pem(req.key_pem.as_ref(), "key_pem")?;
    let chain = served_chain(cert_pem, req.chain_pem.as_deref());

    gateway::tls_listener::validate(&chain, key_pem).map_err(|e| {
        ApiError::BadRequest(format!(
            "{e:#}. Nothing was stored. Confirm the two files belong together — `openssl x509 -noout -pubkey -in \
             cert.pem` and `openssl pkey -pubout -in key.pem` must print the same key — and that each holds the \
             whole BEGIN/END block."
        ))
    })?;
    let facts = gateway::tls_listener::inspect(&chain)
        .map_err(|e| ApiError::BadRequest(format!("{e:#}. Nothing was stored.")))?;

    let now = chrono::Utc::now();
    let mut warnings: Vec<String> = Vec::new();
    if facts.not_after <= now {
        warnings.push(format!(
            "this certificate expired on {} and every client will refuse it; it was stored and will be served anyway, \
             because refusing it here would not be a decision this endpoint can keep making",
            facts.not_after.format("%Y-%m-%d %H:%M:%SZ")
        ));
    } else if facts.not_before > now {
        warnings.push(format!(
            "this certificate is not valid until {}; clients will refuse it until then",
            facts.not_before.format("%Y-%m-%d %H:%M:%SZ")
        ));
    }

    let row = state.db.create_certificate(req.clone()).await?;
    // Second statement, and deliberately not folded into the INSERT: the insert
    // lands `status = 'pending'`, and only this fills the validity window and
    // promotes the row to `active`. If it fails, what survives is a pending row
    // with no metadata — which the listener skips — rather than an active row
    // whose columns say nothing about what it holds.
    state
        .db
        .update_certificate_pem(&waf_storage::models::UpdateCertificatePem {
            id: row.id,
            cert_pem,
            key_pem,
            chain_pem: req.chain_pem.as_deref(),
            not_before: facts.not_before,
            not_after: facts.not_after,
            issuer: &facts.issuer,
            subject: &facts.subject,
        })
        .await?;
    crate::cluster_policy::publish_kind(&state, waf_engine::PolicyKind::Certificates).await;
    Ok(Json(json!({
        "success": true,
        "data": {
            "id": row.id,
            "domain": row.domain,
            "status": "active",
            "not_before": facts.not_before,
            "not_after": facts.not_after,
            "issuer": facts.issuer,
            "subject": facts.subject,
            "warnings": warnings,
            "activation": activation(&state, &format!("store:{}", row.id)).await,
        }
    })))
}

/// Reload the TLS certificate index after a certificate write, attempt to
/// start configured dynamic TLS/QUIC listeners if inactive, and report
/// `cert_selected`, `listeners`, and `served` separately.
///
/// `served` is `true` only when the certificate is selected in the index AND
/// at least one configured TLS or QUIC listener is actually bound and listening.
async fn activation(state: &AppState, source_id: &str) -> Value {
    let Some(certs) = &state.certs else {
        return json!({
            "cert_selected": false,
            "served": false,
            "listeners": null,
            "reason": "this process runs no TLS listener ([proxy] listen_addr_tls is empty and HTTP/3 is off)",
        });
    };
    let report = certs.reload_now().await;
    if let Some(reason) = report.failed(source_id) {
        return json!({
            "cert_selected": false,
            "served": false,
            "listeners": state.dynamic_listeners().map(|m| m.snapshot()),
            "reason": reason,
        });
    }
    let index = certs.store().snapshot();
    let selected = index.served().into_iter().find(|c| c.id == source_id);
    let listener_snap = match state.dynamic_listeners() {
        Some(mgr) => Some(mgr.ensure_started().await),
        None => None,
    };
    let listener_active = listener_snap.as_ref().is_none_or(|s| {
        let tls_failed = matches!(s.tls_status, gateway::dynamic_tls::ListenerStatus::BindFailed);
        let quic_failed = matches!(s.quic_status, gateway::dynamic_tls::ListenerStatus::BindFailed);
        s.any_listening && !tls_failed && !quic_failed
    });

    selected.map_or_else(
        || {
            json!({
                "cert_selected": false,
                "served": false,
                "listeners": listener_snap,
                "reason": "another certificate is preferred for every name this one covers (one that expires \
                           later, is pinned, or is a configured file)",
            })
        },
        |cert| {
            let served = listener_active;
            let reason = if served {
                None
            } else {
                Some(
                    listener_snap
                        .as_ref()
                        .and_then(|s| s.tls_last_error.clone().or_else(|| s.quic_last_error.clone()))
                        .unwrap_or_else(|| "certificate selected, but no TLS/QUIC listener is bound".to_owned()),
                )
            };
            json!({
                "cert_selected": true,
                "served": served,
                "listeners": listener_snap,
                "names": cert.covers,
                "default": index.default_cert().is_some_and(|d| d.id == source_id),
                "reason": reason,
            })
        },
    )
}

#[derive(Deserialize, Default)]
pub struct RevokeCertificateRequest {
    pub reason: Option<String>,
}

/// `POST /api/certificates/{id}/revoke` — revoke a certificate and immediately reload SNI index.
pub async fn revoke_certificate(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    body: Option<Json<RevokeCertificateRequest>>,
) -> ApiResult<Json<Value>> {
    let reason = body.and_then(|Json(r)| r.reason);
    let revoked = state.db.revoke_certificate(id, reason.as_deref()).await?;
    if !revoked {
        return Err(ApiError::NotFound(format!(
            "Certificate {id} not found or already revoked"
        )));
    }
    if let Some(certs) = &state.certs {
        certs.reload_now().await;
    }
    crate::cluster_policy::publish_kind(&state, waf_engine::PolicyKind::Certificates).await;
    Ok(Json(
        json!({ "success": true, "data": { "id": id, "status": "revoked" } }),
    ))
}

/// `POST /api/certificates/{id}/pin` — pin an active certificate for its domain (rollback target).
pub async fn pin_certificate(State(state): State<Arc<AppState>>, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    let Some(cert) = state.db.pin_certificate(id).await? else {
        return Err(ApiError::NotFound(format!(
            "Active non-revoked certificate {id} not found"
        )));
    };
    let act = activation(&state, &format!("store:{id}")).await;
    crate::cluster_policy::publish_kind(&state, waf_engine::PolicyKind::Certificates).await;
    Ok(Json(json!({ "success": true, "data": cert, "activation": act })))
}

/// `GET /api/system/upgrade-status` — live long-lived connection counts, drain
/// state, and the most recent graceful-upgrade receipt.
pub async fn upgrade_status(State(state): State<Arc<AppState>>) -> ApiResult<Json<Value>> {
    let connections = state.connections();
    Ok(Json(json!({
        "success": true,
        "data": {
            "connections": connections.snapshot(),
            "limits": connections.limits(),
            "last_upgrade": connections.last_upgrade_receipt(),
            "listeners": state.dynamic_listeners().map(|m| m.snapshot()),
        }
    })))
}

pub async fn delete_certificate(State(state): State<Arc<AppState>>, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    let deleted = state.db.delete_certificate(id).await?;
    if !deleted {
        return Err(ApiError::NotFound(format!("Certificate {id} not found")));
    }
    // Stop serving it now rather than at the next poll.
    if let Some(certs) = &state.certs {
        certs.reload_now().await;
    }
    crate::cluster_policy::publish_kind(&state, waf_engine::PolicyKind::Certificates).await;
    Ok(Json(json!({ "success": true, "data": null })))
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    // ── Certificate upload validation ────────────────────────────────────────
    //
    // The pairing and parse checks themselves are `gateway::tls_listener`'s and
    // are tested there against real rcgen material. What is pinned here is the
    // part this module owns: that the upload path hands the listener the SAME
    // bytes it will serve (leaf + chain, not the leaf alone), and that a blank
    // field is refused before any of it runs.

    // ── Custom rules ─────────────────────────────────────────────────────────

    fn custom_rule(script: Option<&str>) -> waf_storage::models::CreateCustomRule {
        waf_storage::models::CreateCustomRule {
            host_code: "h1".into(),
            name: "r".into(),
            description: None,
            priority: None,
            enabled: None,
            condition_op: None,
            conditions: serde_json::json!([
                {"field": "path", "operator": "starts_with", "value": "/public/"}
            ]),
            action: Some("allow".into()),
            action_status: None,
            action_msg: None,
            script: script.map(str::to_string),
        }
    }

    /// A blank script is stored as no script, so a rule created after the
    /// upgrade is active; the engine keeps a blank-script Allow row inactive.
    #[test]
    fn a_blank_custom_rule_script_is_stored_as_none() {
        for blank in ["", "   ", "\n\t"] {
            assert_eq!(
                super::without_blank_script(custom_rule(Some(blank))).script,
                None,
                "{blank:?}"
            );
        }
        assert_eq!(super::without_blank_script(custom_rule(None)).script, None);
        assert_eq!(
            super::without_blank_script(custom_rule(Some("path == \"/\"")))
                .script
                .as_deref(),
            Some("path == \"/\""),
            "a real script is kept as written"
        );
    }

    #[test]
    fn a_missing_pem_field_is_refused_by_name() {
        let err = super::require_pem(None, "cert_pem").expect_err("a missing field must not pass");
        assert!(format!("{err}").contains("cert_pem"), "{err}");
    }

    #[test]
    fn a_whitespace_only_pem_field_is_refused() {
        let blank = "   \n\t ".to_string();
        assert!(super::require_pem(Some(&blank), "key_pem").is_err());
    }

    #[test]
    fn a_present_pem_field_is_trimmed_not_rejected() {
        let padded = "  -----BEGIN CERTIFICATE-----\n".to_string();
        let got = super::require_pem(Some(&padded), "cert_pem").expect("a non-blank field must pass");
        assert!(got.starts_with("-----BEGIN"), "{got}");
    }

    #[test]
    fn the_chain_is_appended_the_way_the_listener_appends_it() {
        // Mirrors `cert_index::CertSources::gather`: leaf first, one newline, intermediates
        // after. Validating the leaf alone would accept a broken bundle.
        let joined = super::served_chain("LEAF\n", Some("  INTERMEDIATE\n"));
        assert_eq!(joined, "LEAF\nINTERMEDIATE\n");
    }

    #[test]
    fn an_absent_or_blank_chain_leaves_the_leaf_alone() {
        assert_eq!(super::served_chain("LEAF", None), "LEAF");
        assert_eq!(super::served_chain("LEAF", Some("   ")), "LEAF");
    }

    /// Replicates the port validation logic used in `create_host` / `update_host`.
    fn is_valid_port(port: i32) -> bool {
        (1..=65535).contains(&port)
    }

    #[test]
    fn port_validation_valid_range() {
        assert!(is_valid_port(80));
        assert!(is_valid_port(443));
        assert!(is_valid_port(8080));
    }

    #[test]
    fn port_validation_zero_rejected() {
        assert!(!is_valid_port(0));
    }

    #[test]
    fn port_validation_over_65535_rejected() {
        assert!(!is_valid_port(65536));
        assert!(!is_valid_port(100_000));
    }

    #[test]
    fn port_validation_boundary_1() {
        assert!(is_valid_port(1));
    }

    #[test]
    fn port_validation_boundary_65535() {
        assert!(is_valid_port(65535));
    }

    #[test]
    fn port_validation_negative_rejected() {
        assert!(!is_valid_port(-1));
    }

    #[test]
    fn port_validation_i32_min_rejected() {
        assert!(!is_valid_port(i32::MIN));
    }

    #[test]
    fn port_validation_i32_max_rejected() {
        assert!(!is_valid_port(i32::MAX));
    }

    // ── host log_only_mode wiring (regression for the create/update_host bug) ──
    //
    // Proves the FULL runtime path, not just a field copy: a persisted `Host`
    // with `log_only_mode` set is projected by the SAME `host_runtime_config`
    // helper the handlers use, and the resulting `HostConfig` is fed to a real
    // `WafEngine`. A malicious SQLi request must Block when the host is NOT in
    // log-only mode and downgrade to LogOnly when it IS — so the previously
    // dropped `log_only_mode` field is observably honoured end-to-end.
    //
    // DB-gated exactly like the engine parity suite (`WafEngine::new` needs a
    // live Postgres for the security-event log path). Run with:
    //
    //   DATABASE_URL=postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf \
    //     cargo test -p waf-api -- --ignored --nocapture
    use super::host_runtime_config;
    use std::collections::HashMap;
    use std::sync::Arc;

    use bytes::Bytes;
    use chrono::Utc;
    use uuid::Uuid;
    use waf_common::{RequestCtx, WafAction};
    use waf_engine::{WafEngine, WafEngineConfig};
    use waf_storage::Database;
    use waf_storage::models::Host;

    fn database_url() -> String {
        std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf".to_string())
    }

    /// A persisted host row with the given `log_only_mode`; all other fields are
    /// benign defaults (guard on, no load-balancing).
    fn sample_host(log_only_mode: bool) -> Host {
        Host {
            id: Uuid::new_v4(),
            code: "h-logonly".to_string(),
            host: "example.com".to_string(),
            port: 80,
            ssl: false,
            guard_status: true,
            remote_host: "127.0.0.1".to_string(),
            remote_port: 8080,
            remote_ip: None,
            cert_file: None,
            key_file: None,
            remarks: None,
            start_status: true,
            exclude_url_log: None,
            is_enable_load_balance: false,
            load_balance_stage: 0,
            defense_json: None,
            log_only_mode,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            rate_limit_json: None,
            challenge_json: None,
            version: 1,
            normalized_host: "example.com".to_string(),
            conflict_group_id: None,
            tenant_id: waf_common::operations::DEFAULT_TENANT_ID,
        }
    }

    /// A malicious `SQLi` request bound to the projected runtime config. Benign
    /// User-Agent keeps the header-phase scanner/bot detectors from firing ahead
    /// of the `SQLi` content detector.
    fn malicious_ctx(host: &Host) -> RequestCtx {
        let host_config = Arc::new(host_runtime_config(host, &[]));
        let mut headers = HashMap::new();
        headers.insert("user-agent".to_string(), "Mozilla/5.0 (logonly-wiring)".to_string());
        RequestCtx {
            req_id: "logonly-wiring".to_string(),
            client_ip: "198.51.100.9".parse().expect("ip"),
            client_port: 54321,
            method: "GET".to_string(),
            host: "example.com".to_string(),
            port: 80,
            path: "/".to_string(),
            query: "id=1 union select 1,2,3".to_string(),
            headers,
            body_preview: Bytes::new(),
            content_length: 0,
            is_tls: false,
            host_config,
            geo: None,
        }
    }

    async fn engine() -> WafEngine {
        let db = Arc::new(Database::connect(&database_url(), 5).await.expect("connect Postgres"));
        db.migrate().await.expect("migrate");
        WafEngine::new(db, WafEngineConfig::default())
    }

    #[tokio::test]
    #[ignore = "requires live Postgres; run with --ignored"]
    async fn host_runtime_config_carries_log_only_false_blocks() {
        let eng = engine().await;
        let host = sample_host(false);
        // Sanity: the projection actually carried the field the bug dropped.
        assert!(!host_runtime_config(&host, &[]).log_only_mode);
        let mut ctx = malicious_ctx(&host);
        let decision = eng.inspect(&mut ctx).await;
        assert!(
            matches!(decision.action, WafAction::Block { status: 403, .. }),
            "log_only_mode=false host must Block the SQLi request, got {:?}",
            decision.action
        );
    }

    #[tokio::test]
    #[ignore = "requires live Postgres; run with --ignored"]
    async fn host_runtime_config_carries_log_only_true_downgrades_to_logonly() {
        let eng = engine().await;
        let host = sample_host(true);
        assert!(host_runtime_config(&host, &[]).log_only_mode);
        let mut ctx = malicious_ctx(&host);
        let decision = eng.inspect(&mut ctx).await;
        assert!(
            matches!(decision.action, WafAction::LogOnly),
            "log_only_mode=true host must downgrade the SQLi Block to LogOnly, got {:?}",
            decision.action
        );
        assert!(decision.is_allowed(), "LogOnly must forward (be allowed)");
        assert!(decision.result.is_some(), "the SQLi detection must still be recorded");
    }
}

#[cfg(test)]
mod backend_projection_tests {
    use super::{backend_pool, check_backend_fields, check_backend_host, host_runtime_config};
    use chrono::{Duration, Utc};
    use serde_json::json;
    use uuid::Uuid;
    use waf_common::config::HostEntry;
    use waf_common::{BackendConfig, LoadBalanceStrategy, MAX_BACKEND_WEIGHT};
    use waf_storage::models::{Host, LbBackend};

    const CODE: &str = "a04site";

    fn host(stage: i32) -> Host {
        Host {
            id: Uuid::new_v4(),
            code: CODE.to_owned(),
            host: "shop.test".to_owned(),
            port: 80,
            ssl: false,
            guard_status: true,
            remote_host: "127.0.0.1".to_owned(),
            remote_port: 9001,
            remote_ip: None,
            cert_file: None,
            key_file: None,
            remarks: None,
            start_status: true,
            exclude_url_log: None,
            is_enable_load_balance: false,
            load_balance_stage: stage,
            defense_json: None,
            log_only_mode: false,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            rate_limit_json: None,
            challenge_json: None,
            version: 1,
            normalized_host: "shop.test".to_owned(),
            conflict_group_id: None,
            tenant_id: waf_common::operations::DEFAULT_TENANT_ID,
        }
    }

    /// A row created `age` seconds before now.
    fn row(port: i32, weight: i32, enabled: bool, age: i64) -> LbBackend {
        let at = Utc::now() - Duration::seconds(age);
        LbBackend {
            id: Uuid::new_v4(),
            host_code: CODE.to_owned(),
            backend_host: "127.0.0.1".to_owned(),
            backend_port: port,
            weight,
            enabled,
            health_check_url: None,
            health_check_interval_secs: 10,
            last_health_check: None,
            is_healthy: true,
            probe_type: "tcp".to_owned(),
            probe_timeout_ms: 5000,
            healthy_threshold: 1,
            unhealthy_threshold: 2,
            expected_status_min: 200,
            expected_status_max: 399,
            health_state: "unknown".to_owned(),
            last_health_reason: None,
            version: 1,
            created_at: at,
            updated_at: at,
        }
    }

    fn backend(port: u16, weight: u32) -> BackendConfig {
        BackendConfig::simple("127.0.0.1", port, weight)
    }

    #[test]
    fn stored_backends_become_the_runtime_pool() {
        let config = host_runtime_config(&host(0), &[row(9002, 1, true, 20), row(9003, 1, true, 10)]);
        assert!(config.is_enable_load_balance);
        assert_eq!(config.load_balance_strategy, LoadBalanceStrategy::RoundRobin);
        assert_eq!(config.backends, vec![backend(9002, 1), backend(9003, 1)]);
        assert_eq!((config.remote_host.as_str(), config.remote_port), ("127.0.0.1", 9001));
    }

    #[test]
    fn no_enabled_backend_leaves_the_single_upstream() {
        let config = host_runtime_config(&host(1), &[row(9002, 1, false, 10)]);
        assert!(!config.is_enable_load_balance);
        assert_eq!(config.backends, Vec::<BackendConfig>::new());
    }

    /// The same B/C pool from a config-file entry and from the database
    /// projects to the same runtime pool: the audit's control site (TOML)
    /// split 10/10 while the database site did not.
    #[test]
    fn database_and_config_file_pools_project_alike() {
        let entry: HostEntry = serde_json::from_value(json!({
            "host": "shop.test",
            "port": 80,
            "remote_host": "127.0.0.1",
            "remote_port": 9001,
            "load_balance_strategy": "weighted_round_robin",
            "backends": [
                { "host": "127.0.0.1", "port": 9002, "weight": 3 },
                { "host": "127.0.0.1", "port": 9003 }
            ]
        }))
        .unwrap();
        let from_file = entry.runtime_config(CODE.to_owned());
        let from_db = host_runtime_config(
            &host(LoadBalanceStrategy::WeightedRoundRobin.stage()),
            &[row(9002, 3, true, 20), row(9003, 1, true, 10)],
        );
        assert_eq!(from_db.backends, from_file.backends);
        assert_eq!(from_db.load_balance_strategy, from_file.load_balance_strategy);
        assert_eq!(from_db.is_enable_load_balance, from_file.is_enable_load_balance);
        assert_eq!(
            (from_db.host.as_str(), from_db.port, from_db.remote_port),
            (from_file.host.as_str(), from_file.port, from_file.remote_port)
        );
    }

    #[test]
    fn pool_order_is_creation_order_whatever_the_read_order() {
        let older = row(9002, 5, true, 20);
        let newer = row(9003, 1, true, 10);
        let a = backend_pool(CODE, &[older.clone(), newer.clone()]);
        let b = backend_pool(CODE, &[newer, older]);
        assert_eq!(a, b);
        assert_eq!(a.first().map(|b| b.port), Some(9002));
    }

    #[test]
    fn unusable_repeated_and_foreign_rows_are_left_out() {
        let mut foreign = row(9004, 1, true, 5);
        foreign.host_code = "other".to_owned();
        let mut blank = row(9005, 1, true, 4);
        blank.backend_host = "  ".to_owned();
        let pool = backend_pool(
            CODE,
            &[
                row(9002, 1, true, 30),
                row(9002, 1, true, 20),
                row(0, 1, true, 10),
                row(70_000, 1, true, 9),
                foreign,
                blank,
            ],
        );
        assert_eq!(pool, vec![backend(9002, 1)]);
    }

    #[test]
    fn weights_are_clamped_into_range() {
        let pool = backend_pool(CODE, &[row(9002, 0, true, 20), row(9003, i32::MAX, true, 10)]);
        assert_eq!(pool, vec![backend(9002, 1), backend(9003, MAX_BACKEND_WEIGHT)]);
    }

    #[test]
    fn stages_map_to_strategies_and_back() {
        for strategy in [
            LoadBalanceStrategy::RoundRobin,
            LoadBalanceStrategy::WeightedRoundRobin,
            LoadBalanceStrategy::IpHash,
            LoadBalanceStrategy::LeastConnections,
        ] {
            assert_eq!(LoadBalanceStrategy::from_stage(strategy.stage()), Some(strategy));
            let config = host_runtime_config(&host(strategy.stage()), &[row(9002, 1, true, 1)]);
            assert_eq!(config.load_balance_strategy, strategy);
        }
        let unknown = host_runtime_config(&host(42), &[row(9002, 1, true, 1)]);
        assert_eq!(unknown.load_balance_strategy, LoadBalanceStrategy::RoundRobin);
    }

    #[test]
    fn backend_writes_are_checked_before_they_are_stored() {
        assert!(check_backend_fields(Some("10.0.0.2"), Some(8080), Some(1), Some(30)).is_ok());
        assert!(check_backend_fields(None, None, None, None).is_ok());
        assert!(check_backend_fields(None, Some(0), None, None).is_err());
        assert!(check_backend_fields(None, Some(65_536), None, None).is_err());
        assert!(check_backend_fields(None, None, Some(0), None).is_err());
        assert!(check_backend_fields(None, None, Some(-3), None).is_err());
        assert!(check_backend_fields(None, None, Some(10_001), None).is_err());
        assert!(check_backend_fields(None, None, None, Some(0)).is_err());

        for good in ["origin.internal", "10.0.0.2", "[::1]", "a-b_c.example"] {
            assert!(check_backend_host(good).is_ok(), "{good}");
        }
        for bad in ["", "::1", "[nope]", "a b", "a/b", "user@host", &"a".repeat(254)] {
            assert!(check_backend_host(bad).is_err(), "{bad:?}");
        }
    }
}
