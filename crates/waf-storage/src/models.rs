use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;
use waf_common::{DefenseConfig, LoadBalanceStrategy};

/// Host / site configuration
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Host {
    pub id: Uuid,
    pub code: String,
    pub host: String,
    pub port: i32,
    pub ssl: bool,
    pub guard_status: bool,
    pub remote_host: String,
    pub remote_port: i32,
    pub remote_ip: Option<String>,
    pub cert_file: Option<String>,
    pub key_file: Option<String>,
    pub remarks: Option<String>,
    pub start_status: bool,
    pub exclude_url_log: Option<String>,
    pub is_enable_load_balance: bool,
    pub load_balance_stage: i32,
    pub defense_json: Option<serde_json::Value>,
    pub log_only_mode: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// Rate-limit policies (B06), as `waf_common::rate_limit::RateLimitConfig`.
    /// Never serialised: it holds identity secrets, and the admin API serves it
    /// only through `GET /api/hosts/{code}/rate-limits`, masked.
    #[serde(skip_serializing, default)]
    pub rate_limit_json: Option<serde_json::Value>,
    /// Challenge settings (B07), as `waf_common::challenge::ChallengeConfig`.
    /// Served through `GET /api/challenge/{host_code}`.
    #[serde(skip_serializing, default)]
    pub challenge_json: Option<serde_json::Value>,
    /// Optimistic concurrency version incremented on every host write.
    #[sqlx(default)]
    #[serde(default = "first_version_i64")]
    pub version: i64,
    /// Canonical lowercase route hostname without trailing dot.
    #[sqlx(default)]
    #[serde(default)]
    pub normalized_host: String,
    /// Non-null when this legacy row belongs to an unresolved migration route conflict.
    #[sqlx(default)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_group_id: Option<Uuid>,
    /// Owning tenant identifier.
    #[serde(default = "default_tenant_id_uuid")]
    pub tenant_id: Uuid,
}

const fn first_version_i64() -> i64 {
    1
}

const fn default_tenant_id_uuid() -> Uuid {
    waf_common::operations::DEFAULT_TENANT_ID
}

/// Persisted duplicate-route conflict detected during migration from older schemas.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct RouteMigrationConflict {
    pub id: Uuid,
    pub conflict_key: String,
    pub normalized_host: String,
    pub port: i32,
    pub host_ids: Vec<Uuid>,
    pub host_codes: Vec<String>,
    pub resolution_status: String,
    pub chosen_host_id: Option<Uuid>,
    pub resolved_by: Option<String>,
    pub resolved_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// IP allowlist entry
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct AllowIp {
    pub id: Uuid,
    pub host_code: String,
    pub ip_cidr: String,
    pub remarks: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// IP blocklist entry
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct BlockIp {
    pub id: Uuid,
    pub host_code: String,
    pub ip_cidr: String,
    pub remarks: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// URL allowlist entry
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct AllowUrl {
    pub id: Uuid,
    pub host_code: String,
    pub url_pattern: String,
    pub match_type: String,
    pub remarks: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// URL blocklist entry
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct BlockUrl {
    pub id: Uuid,
    pub host_code: String,
    pub url_pattern: String,
    pub match_type: String,
    pub remarks: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Attack log entry (Phase 1 — IP / URL blacklist hits)
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct AttackLog {
    pub id: Uuid,
    pub host_code: String,
    pub host: String,
    pub client_ip: String,
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub rule_id: Option<String>,
    pub rule_name: String,
    pub action: String,
    pub phase: String,
    pub detail: Option<String>,
    pub request_headers: Option<serde_json::Value>,
    pub geo_info: Option<serde_json::Value>,
    pub created_at: DateTime<Utc>,
}

/// Security event entry (Phase 2 — attack detection)
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct SecurityEvent {
    pub id: Uuid,
    pub host_code: String,
    pub client_ip: String,
    pub method: String,
    pub path: String,
    pub rule_id: Option<String>,
    pub rule_name: String,
    pub action: String,
    pub detail: Option<String>,
    pub geo_info: Option<serde_json::Value>,
    pub created_at: DateTime<Utc>,
    /// The operator's label (`true_positive` / `false_positive`, C06). Only
    /// the event list reads it; absent elsewhere.
    #[sqlx(default)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// SSL Certificate entry
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Certificate {
    pub id: Uuid,
    pub host_code: String,
    pub domain: String,
    pub cert_pem: Option<String>,
    pub key_pem: Option<String>,
    pub chain_pem: Option<String>,
    pub issuer: Option<String>,
    pub subject: Option<String>,
    pub not_before: Option<DateTime<Utc>>,
    pub not_after: Option<DateTime<Utc>>,
    pub auto_renew: bool,
    pub acme_account: Option<serde_json::Value>,
    pub status: String,
    #[serde(default)]
    pub pinned_active: bool,
    pub error_msg: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Custom WAF rule entry
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct CustomRule {
    pub id: Uuid,
    pub host_code: String,
    pub name: String,
    pub description: Option<String>,
    pub priority: i32,
    pub enabled: bool,
    pub condition_op: String,
    pub conditions: serde_json::Value,
    pub action: String,
    pub action_status: i32,
    pub action_msg: Option<String>,
    pub script: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// Incremented by every write that changes the rule.
    #[serde(default = "first_custom_rule_version")]
    pub version: i32,
    /// Persistent deterministic tie-breaker for equal-priority rules.
    #[sqlx(default)]
    #[serde(default)]
    pub sort_order: i64,
}

/// Persisted snapshot of one custom rule revision for diffing and rollback.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct CustomRuleRevision {
    pub id: Uuid,
    pub rule_id: Uuid,
    pub host_code: String,
    pub version: i64,
    pub snapshot: serde_json::Value,
    pub changed_by: Option<String>,
    pub change_reason: Option<String>,
    pub created_at: DateTime<Utc>,
}

const fn first_custom_rule_version() -> i32 {
    1
}

/// Sensitive pattern entry
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct SensitivePattern {
    pub id: Uuid,
    pub host_code: String,
    pub pattern: String,
    pub pattern_type: String,
    pub check_request: bool,
    pub check_response: bool,
    pub action: String,
    pub remarks: Option<String>,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Operator-managed bot detection pattern (`bot_patterns`).
///
/// Additive to the catalogue compiled into `waf-engine`: a row here adds a
/// User-Agent signature or whitelists one, it never removes a built-in.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct BotPattern {
    pub id: i32,
    pub name: String,
    pub pattern: String,
    /// `ua` — the only surface the bot checker inspects. `ip` / `behavior` are
    /// reserved by the 0007 schema and refused at the API boundary.
    pub pattern_type: String,
    /// `block` or `allow`.
    pub action: String,
    pub description: Option<String>,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Create bot pattern request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateBotPattern {
    pub name: String,
    pub pattern: String,
    pub pattern_type: Option<String>,
    pub action: Option<String>,
    pub description: Option<String>,
    pub enabled: Option<bool>,
}

/// Update bot pattern request. Every field is optional; omitted fields keep
/// their stored value.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateBotPattern {
    pub name: Option<String>,
    pub pattern: Option<String>,
    pub action: Option<String>,
    pub description: Option<String>,
    pub enabled: Option<bool>,
}

/// Operator override for one loaded OWASP CRS rule (`rule_overrides`).
///
/// Subtractive, unlike [`BotPattern`]: a row here cannot add a rule, only
/// switch one of the compiled CRS rules off or downgrade it to record-only. The
/// scope is the `hosts` row named by [`Self::host_id`], or every host when it is
/// null.
///
/// [`Self::host_code`] is joined in rather than stored: the request path
/// identifies a host by its code (`HostConfig::code`), the 0007 schema keys this
/// table by the `hosts` UUID, and the engine needs the code. Doing the join here
/// keeps that translation in one place.
/// One kept earlier generation of a cluster policy kind (B03,
/// `policy_history`): what a rollback restores.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct PolicyHistoryRow {
    pub id: i64,
    pub kind: String,
    pub generation: i64,
    /// The registry entries of the kind, as a JSON array.
    pub rules: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct RuleOverride {
    pub id: i32,
    /// Engine rule id (`CRS-942100`) or the bare upstream number (`942100`).
    pub rule_id: String,
    /// `hosts.id`, or `None` for an override that applies to every host.
    pub host_id: Option<Uuid>,
    /// `hosts.code` for [`Self::host_id`]. Not a column — see the type docs.
    pub host_code: Option<String>,
    /// `Some(false)` switches the rule off. `None` inherits.
    pub enabled: Option<bool>,
    /// `log` (evaluate and record, contribute no score) or `block` (restore the
    /// declared action). `None` inherits.
    pub action_override: Option<String>,
    /// Why the operator made this change. Free text, shown in the admin UI.
    pub note: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Create/replace a rule override.
///
/// Upsert semantics on `(rule_id, host_id)`: an operator changing their mind
/// about a rule is editing one decision, not accumulating rows.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateRuleOverride {
    pub rule_id: String,
    /// `hosts.code` to scope this to, or `None` for every host.
    pub host_code: Option<String>,
    pub enabled: Option<bool>,
    pub action_override: Option<String>,
    pub note: Option<String>,
}

/// Replace the decision an existing override carries.
///
/// A **replacement**, not a patch: an absent field is stored as null, because
/// null is a meaningful value here (`enabled = null` means "inherit") and a
/// COALESCE-style patch would make it unreachable. The scope (`rule_id`,
/// `host_id`) is not editable — retargeting an override is deleting one and
/// creating another.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateRuleOverride {
    pub enabled: Option<bool>,
    pub action_override: Option<String>,
    pub note: Option<String>,
}

/// Hotlink configuration entry
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct HotlinkConfig {
    pub id: Uuid,
    pub host_code: String,
    pub enabled: bool,
    pub allow_empty_referer: bool,
    pub allowed_domains: serde_json::Value,
    pub redirect_url: Option<String>,
    #[sqlx(default)]
    #[serde(default = "first_version_i64")]
    pub version: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Load balancer backend entry
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct LbBackend {
    pub id: Uuid,
    pub host_code: String,
    pub backend_host: String,
    pub backend_port: i32,
    pub weight: i32,
    pub enabled: bool,
    pub health_check_url: Option<String>,
    pub health_check_interval_secs: i32,
    pub last_health_check: Option<DateTime<Utc>>,
    pub is_healthy: bool,
    #[sqlx(default)]
    #[serde(default = "default_probe_type_str")]
    pub probe_type: String,
    #[sqlx(default)]
    #[serde(default = "default_probe_timeout_i32")]
    pub probe_timeout_ms: i32,
    #[sqlx(default)]
    #[serde(default = "default_healthy_threshold_i32")]
    pub healthy_threshold: i32,
    #[sqlx(default)]
    #[serde(default = "default_unhealthy_threshold_i32")]
    pub unhealthy_threshold: i32,
    #[sqlx(default)]
    #[serde(default = "default_expected_status_min_i32")]
    pub expected_status_min: i32,
    #[sqlx(default)]
    #[serde(default = "default_expected_status_max_i32")]
    pub expected_status_max: i32,
    #[sqlx(default)]
    #[serde(default = "default_health_state_str")]
    pub health_state: String,
    #[sqlx(default)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_health_reason: Option<String>,
    #[sqlx(default)]
    #[serde(default = "first_version_i64")]
    pub version: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

fn default_probe_type_str() -> String {
    "tcp".to_owned()
}
fn default_health_state_str() -> String {
    "unknown".to_owned()
}
const fn default_probe_timeout_i32() -> i32 {
    5000
}
const fn default_healthy_threshold_i32() -> i32 {
    1
}
const fn default_unhealthy_threshold_i32() -> i32 {
    2
}
const fn default_expected_status_min_i32() -> i32 {
    200
}
const fn default_expected_status_max_i32() -> i32 {
    399
}

// ─── Request / Input types ────────────────────────────────────────────────────

/// Create host request
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateHost {
    pub host: String,
    pub port: i32,
    pub ssl: bool,
    pub guard_status: bool,
    pub remote_host: String,
    pub remote_port: i32,
    pub remote_ip: Option<String>,
    pub cert_file: Option<String>,
    pub key_file: Option<String>,
    pub remarks: Option<String>,
    pub start_status: bool,
    pub log_only_mode: bool,
    /// Per-host Lane1 detector toggles (SQLi/XSS/RCE/traversal/...). `None`
    /// stores SQL `NULL` → the runtime falls back to `DefenseConfig::default()`
    /// (every detector on), preserving the historical default.
    #[serde(default)]
    pub defense_config: Option<DefenseConfig>,
    /// How the site's backend pool (`lb_backends`) is balanced; the same key
    /// and values as `load_balance_strategy` in a config-file `[[hosts]]`
    /// entry. Stored in `load_balance_stage`. `None` stores round robin.
    #[serde(default)]
    pub load_balance_strategy: Option<LoadBalanceStrategy>,
    /// Owning tenant identifier; defaults to `DEFAULT_TENANT_ID` when omitted.
    #[serde(default)]
    pub tenant_id: Option<Uuid>,
}

/// Update host request
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateHost {
    pub host: Option<String>,
    pub port: Option<i32>,
    pub ssl: Option<bool>,
    pub guard_status: Option<bool>,
    pub remote_host: Option<String>,
    pub remote_port: Option<i32>,
    pub remote_ip: Option<String>,
    pub cert_file: Option<String>,
    pub key_file: Option<String>,
    pub remarks: Option<String>,
    pub start_status: Option<bool>,
    pub log_only_mode: Option<bool>,
    /// Per-host Lane1 detector toggles. `None` leaves the stored value
    /// unchanged (COALESCE); `Some(cfg)` overwrites it.
    #[serde(default)]
    pub defense_config: Option<DefenseConfig>,
    /// How the site's backend pool is balanced. `None` leaves the stored
    /// value unchanged.
    #[serde(default)]
    pub load_balance_strategy: Option<LoadBalanceStrategy>,
    /// Optional optimistic concurrency check.
    #[serde(default)]
    pub expected_version: Option<i64>,
}

/// Create IP rule request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateIpRule {
    pub host_code: String,
    pub ip_cidr: String,
    pub remarks: Option<String>,
}

/// Create URL rule request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateUrlRule {
    pub host_code: String,
    pub url_pattern: String,
    pub match_type: String,
    pub remarks: Option<String>,
}

/// Attack log query parameters
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AttackLogQuery {
    pub host_code: Option<String>,
    pub client_ip: Option<String>,
    pub action: Option<String>,
    pub country: Option<String>,
    pub iso_code: Option<String>,
    pub page: Option<i64>,
    pub page_size: Option<i64>,
    /// Restrict to these sites (set by the API from the caller's grants,
    /// never from the query string). `None` is every site.
    #[serde(skip)]
    pub host_codes: Option<Vec<String>>,
}

/// Create security event (used internally by the engine)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSecurityEvent {
    pub host_code: String,
    pub client_ip: String,
    pub method: String,
    pub path: String,
    pub rule_id: Option<String>,
    pub rule_name: String,
    pub action: String,
    pub detail: Option<String>,
    pub geo_info: Option<serde_json::Value>,
}

/// Lane 2 semantic content-security observation (plan v2.2 §13.1).
///
/// Stored in the dedicated `semantic_observations` table. `observations` is a
/// de-identified, versioned JSONB signal array (never the raw payload). P1a
/// ships the schema/model/repo foundation; the hot-path insert lands with the
/// P1 detectors.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct SemanticObservation {
    pub id: Uuid,
    pub host_code: String,
    pub client_ip: String,
    pub req_id: String,
    pub scope: String,
    pub request_score: i16,
    pub recommendation: String,
    pub degraded: bool,
    pub exhausted: bool,
    pub pipeline: String,
    pub schema_version: i32,
    pub observations: serde_json::Value,
    pub created_at: DateTime<Utc>,
    /// The family that decided the verdict (B05; `None` before 0022).
    #[sqlx(default)]
    pub primary_family: Option<String>,
    /// Whether a block could enforce (B05; `None` before 0022).
    #[sqlx(default)]
    pub enforce_safe: Option<bool>,
    /// What the request path did: `block` / `log` / `none` (B05).
    #[sqlx(default)]
    pub effective_action: Option<String>,
}

/// Create-request for a [`SemanticObservation`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSemanticObservation {
    pub host_code: String,
    pub client_ip: String,
    pub req_id: String,
    pub scope: String,
    pub request_score: i16,
    pub recommendation: String,
    pub degraded: bool,
    pub exhausted: bool,
    pub pipeline: String,
    pub schema_version: i32,
    pub observations: serde_json::Value,
    /// The family that decided the verdict, if any (B05).
    pub primary_family: Option<String>,
    /// Whether a block could enforce (B05).
    pub enforce_safe: bool,
    /// What the request path did: `block` / `log` / `none` (B05).
    pub effective_action: String,
}

/// Query parameters for listing [`SemanticObservation`] rows.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SemanticObservationQuery {
    pub host_code: Option<String>,
    pub page: Option<i64>,
    pub page_size: Option<i64>,
}

/// Rich, read-only filter for the P1a-2 semantic observation admin panel.
///
/// Every field is optional and predicates are AND-combined. `attack` and
/// `rule_key` match a signal *inside* the JSONB `observations` array (via
/// containment); the rest match row columns. This is a view-layer query only —
/// it never mutates detection, scoring or the shadow posture.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SemanticObservationFilter {
    pub host_code: Option<String>,
    /// Attack family to match inside the signal array (e.g. `"sql_injection"`).
    pub attack: Option<String>,
    /// Structural rule key to match inside the signal array.
    pub rule_key: Option<String>,
    /// Minimum aggregate request score (0..=100).
    pub min_score: Option<i16>,
    /// Inclusive lower bound on `created_at`.
    pub from: Option<DateTime<Utc>>,
    /// Inclusive upper bound on `created_at`.
    pub to: Option<DateTime<Utc>>,
    pub page: Option<i64>,
    pub page_size: Option<i64>,
    /// Restrict to these sites (set by the API from the caller's grants,
    /// never from the query string). `None` is every site.
    #[serde(skip)]
    pub host_codes: Option<Vec<String>>,
}

/// Filter of the semantic tuning hit list (B05): observations the lane
/// recommended acting on (`block` or `log`), with their label.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SemanticHitFilter {
    pub host_code: Option<String>,
    pub family: Option<String>,
    /// `true_positive`, `false_positive` or `unlabelled`.
    pub label: Option<String>,
    /// `shadow` (the request was not blocked) or `enforced` (it was).
    pub outcome: Option<String>,
    /// Look-back window in hours (default 24, at most 2160).
    pub hours: Option<i64>,
    pub page: Option<i64>,
    pub page_size: Option<i64>,
    /// Optional server-side site allow-list enforced for site-scoped callers.
    #[serde(skip)]
    pub allowed_sites: Option<Vec<String>>,
}

/// One semantic hit with its label (B05).
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct SemanticHit {
    pub id: Uuid,
    pub host_code: String,
    pub client_ip: String,
    pub req_id: String,
    pub scope: String,
    pub request_score: i16,
    pub recommendation: String,
    pub degraded: bool,
    pub observations: serde_json::Value,
    pub created_at: DateTime<Utc>,
    pub family: Option<String>,
    pub enforce_safe: Option<bool>,
    pub effective_action: Option<String>,
    pub label: Option<String>,
    pub label_note: Option<String>,
    pub labelled_by: Option<String>,
    pub labelled_at: Option<DateTime<Utc>>,
}

/// Hits of one site and family over a window, with their labels (B05).
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct SemanticHitSummary {
    pub host_code: String,
    pub family: String,
    pub hits: i64,
    /// The lane recommended a block.
    pub recommended_block: i64,
    /// The request path blocked.
    pub enforced: i64,
    /// Recommended a block or a log, and the request went through.
    pub shadow: i64,
    pub true_positive: i64,
    pub false_positive: i64,
}

/// The fields of a stored observation the policy replay reads (B05).
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct SemanticReplayRow {
    pub id: Uuid,
    pub host_code: String,
    pub client_ip: String,
    pub recommendation: String,
    pub family: Option<String>,
    pub enforce_safe: Option<bool>,
    pub label: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// One version of the staged semantic policy (B05).
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct SemanticPolicyVersion {
    pub id: i64,
    pub parent_id: i64,
    pub entries: serde_json::Value,
    pub action: String,
    pub reason: String,
    pub created_by: String,
    pub rolled_back_to: Option<i64>,
    pub created_at: DateTime<Utc>,
}

/// A persisted, expiring semantic policy preview bound to a base version and
/// candidate digest so `stage` can verify the preview has not gone stale.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct SemanticPolicyPreview {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub host_code: Option<String>,
    pub base_version: i64,
    pub candidate_digest: String,
    pub replay_mode: String,
    pub sample_window_secs: i64,
    pub result_json: serde_json::Value,
    pub created_by: Option<String>,
    pub expires_at: DateTime<Utc>,
    pub consumed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// A grouped `(label, count)` tally used by the observation panel's shadow
/// distribution summaries (attack families / recommendations).
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct LabeledCount {
    pub label: String,
    pub count: i64,
}

/// Security event query parameters
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SecurityEventQuery {
    pub host_code: Option<String>,
    pub client_ip: Option<String>,
    pub rule_name: Option<String>,
    pub action: Option<String>,
    pub country: Option<String>,
    pub iso_code: Option<String>,
    pub page: Option<i64>,
    pub page_size: Option<i64>,
    /// Restrict to these sites (set by the API from the caller's grants,
    /// never from the query string). `None` is every site.
    #[serde(skip)]
    pub host_codes: Option<Vec<String>>,
}

/// Create custom rule request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateCustomRule {
    pub host_code: String,
    pub name: String,
    pub description: Option<String>,
    pub priority: Option<i32>,
    pub enabled: Option<bool>,
    pub condition_op: Option<String>,
    pub conditions: serde_json::Value,
    pub action: Option<String>,
    pub action_status: Option<i32>,
    pub action_msg: Option<String>,
    pub script: Option<String>,
}

/// Update custom rule request (A02).
///
/// The complete new definition, plus the version it was based on. When
/// `expected_version` is given and the stored rule has moved on, the update is
/// refused and nothing changes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCustomRule {
    #[serde(flatten)]
    pub rule: CreateCustomRule,
    #[serde(default)]
    pub expected_version: Option<i32>,
}

/// Create sensitive pattern request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSensitivePattern {
    pub host_code: String,
    pub pattern: String,
    pub pattern_type: Option<String>,
    pub check_request: Option<bool>,
    pub check_response: Option<bool>,
    pub action: Option<String>,
    pub remarks: Option<String>,
}

/// Create/update hotlink config request
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpsertHotlinkConfig {
    pub host_code: String,
    pub enabled: Option<bool>,
    pub allow_empty_referer: Option<bool>,
    /// When `None`, existing `allowed_domains` are preserved unchanged.
    /// Clearing an existing non-empty list requires `confirm_clear: true`.
    pub allowed_domains: Option<Vec<String>>,
    pub redirect_url: Option<String>,
    /// Must be explicitly `true` when replacing a non-empty `allowed_domains` list with `[]`.
    #[serde(default)]
    pub confirm_clear: bool,
    /// Optional optimistic concurrency check.
    #[serde(default)]
    pub expected_version: Option<i64>,
}

/// Create LB backend request
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CreateLbBackend {
    pub host_code: String,
    pub backend_host: String,
    pub backend_port: i32,
    pub weight: Option<i32>,
    pub enabled: Option<bool>,
    pub health_check_url: Option<String>,
    pub health_check_interval_secs: Option<i32>,
    #[serde(default)]
    pub probe_type: Option<String>,
    #[serde(default)]
    pub probe_timeout_ms: Option<i32>,
    #[serde(default)]
    pub healthy_threshold: Option<i32>,
    #[serde(default)]
    pub unhealthy_threshold: Option<i32>,
    #[serde(default)]
    pub expected_status_min: Option<i32>,
    #[serde(default)]
    pub expected_status_max: Option<i32>,
}

/// Update LB backend request. Every field is optional; `None` leaves the
/// stored value unchanged. The host a backend belongs to cannot be changed:
/// delete it and create it under the other host.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateLbBackend {
    pub backend_host: Option<String>,
    pub backend_port: Option<i32>,
    pub weight: Option<i32>,
    pub enabled: Option<bool>,
    pub health_check_url: Option<String>,
    pub health_check_interval_secs: Option<i32>,
    #[serde(default)]
    pub probe_type: Option<String>,
    #[serde(default)]
    pub probe_timeout_ms: Option<i32>,
    #[serde(default)]
    pub healthy_threshold: Option<i32>,
    #[serde(default)]
    pub unhealthy_threshold: Option<i32>,
    #[serde(default)]
    pub expected_status_min: Option<i32>,
    #[serde(default)]
    pub expected_status_max: Option<i32>,
    #[serde(default)]
    pub expected_version: Option<i64>,
}

/// Update certificate PEM data (issued by ACME or manual upload)
#[derive(Debug, Clone)]
pub struct UpdateCertificatePem<'a> {
    pub id: Uuid,
    pub cert_pem: &'a str,
    pub key_pem: &'a str,
    pub chain_pem: Option<&'a str>,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub issuer: &'a str,
    pub subject: &'a str,
}

/// Create certificate request (manual upload)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateCertificate {
    pub host_code: String,
    pub domain: String,
    pub cert_pem: Option<String>,
    pub key_pem: Option<String>,
    pub chain_pem: Option<String>,
    pub auto_renew: Option<bool>,
}

// ─── Phase 4: Auth ────────────────────────────────────────────────────────────

/// Admin user
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct AdminUser {
    pub id: Uuid,
    pub username: String,
    pub email: Option<String>,
    #[serde(skip_serializing)]
    pub password_hash: String,
    pub role: String,
    pub is_active: bool,
    #[serde(skip_serializing)]
    pub totp_secret: Option<String>,
    pub totp_enabled: bool,
    /// Highest TOTP step number already consumed (replay protection).
    #[serde(skip_serializing)]
    pub totp_last_step: i64,
    /// Wrong second-factor codes in a row since the last correct one or lock.
    #[serde(skip_serializing)]
    pub totp_failed_attempts: i32,
    /// Second-factor attempts are refused until then.
    #[serde(skip_serializing)]
    pub totp_locked_until: Option<DateTime<Utc>>,
    pub last_login: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// `local` (password) or `oidc` (the configured `OpenID` Connect provider).
    pub auth_source: String,
    /// Issuer of the OIDC identity this account is bound to.
    pub oidc_issuer: Option<String>,
    /// Subject of the OIDC identity this account is bound to.
    #[serde(skip_serializing)]
    pub oidc_subject: Option<String>,
}

/// Refresh token entry
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct RefreshToken {
    pub id: Uuid,
    pub user_id: Uuid,
    pub token_hash: String,
    pub expires_at: DateTime<Utc>,
    pub revoked: bool,
    pub created_at: DateTime<Utc>,
}

/// Create admin user request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateAdminUser {
    pub username: String,
    pub email: Option<String>,
    pub password: String,
    pub role: Option<String>,
}

// ─── Phase 4: Statistics ──────────────────────────────────────────────────────

/// Aggregated request statistics row
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct RequestStat {
    pub id: Uuid,
    pub host_code: String,
    pub period_start: DateTime<Utc>,
    pub period_type: String,
    pub total_requests: i64,
    pub blocked_requests: i64,
    pub allowed_requests: i64,
    pub stats_json: Option<serde_json::Value>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Persisted windowed traffic summary aggregated from `traffic_stats_buckets`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrafficWindowSummary {
    pub hours: i64,
    pub total_requests: u64,
    pub allowed_requests: u64,
    pub blocked_requests: u64,
    pub challenged_requests: u64,
    pub cached_requests: u64,
    pub error_requests: u64,
    pub early_terminated_requests: u64,
    pub protocol_h1: u64,
    pub protocol_h2: u64,
    pub protocol_h3: u64,
    pub buckets_present: i64,
    pub missing_windows: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_flush_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_flush_error: Option<String>,
}

/// Stats overview (aggregated from existing tables)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatsOverview {
    pub total_requests: i64,
    pub total_blocked: i64,
    pub total_allowed: i64,
    pub hosts_count: i64,
    pub top_ips: Vec<TopEntry>,
    pub top_rules: Vec<TopEntry>,
    pub top_countries: Vec<TopEntry>,
    pub top_isps: Vec<TopEntry>,
}

/// `GeoIP` distribution statistics
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoStats {
    pub top_countries: Vec<TopEntry>,
    pub top_cities: Vec<TopEntry>,
    pub top_isps: Vec<TopEntry>,
    pub country_distribution: Vec<GeoDistEntry>,
}

/// `GeoIP` country distribution entry (for map visualization)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoDistEntry {
    pub iso_code: String,
    pub country: String,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopEntry {
    pub key: String,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeSeriesPoint {
    pub ts: DateTime<Utc>,
    pub total: i64,
    pub blocked: i64,
}

// ─── Phase 4: Notifications ───────────────────────────────────────────────────

/// Notification configuration entry
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct NotificationConfig {
    pub id: Uuid,
    pub name: String,
    pub host_code: Option<String>,
    pub event_type: String,
    pub channel_type: String,
    /// Channel credentials and endpoint settings.
    ///
    /// Secret members (SMTP password, webhook secret/headers, Telegram bot
    /// token) are stored encrypted at rest and must never reach an API client,
    /// so this field is skipped during serialization. Handlers that need to
    /// expose a channel build an explicit, redacted view instead.
    #[serde(skip_serializing)]
    pub config_json: serde_json::Value,
    pub enabled: bool,
    pub rate_limit_secs: i32,
    pub last_triggered: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Notification log entry
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct NotificationLog {
    pub id: Uuid,
    pub config_id: Option<Uuid>,
    pub event_type: String,
    pub channel_type: String,
    pub status: String,
    pub message: Option<String>,
    pub error_msg: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Create notification config request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateNotificationConfig {
    pub name: String,
    pub host_code: Option<String>,
    pub event_type: String,
    pub channel_type: String,
    pub config_json: serde_json::Value,
    pub enabled: Option<bool>,
    pub rate_limit_secs: Option<i32>,
}

/// Update notification config request.
///
/// Every field is optional: omitted fields keep their stored value. The channel
/// type is intentionally not updatable — switching channels would leave secrets
/// encrypted for a schema that no longer applies; delete and recreate instead.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateNotificationConfig {
    pub name: Option<String>,
    pub host_code: Option<String>,
    pub event_type: Option<String>,
    /// Rejected when it disagrees with the stored channel type; accepted (and
    /// ignored) when it matches, so clients can echo back a full object.
    pub channel_type: Option<String>,
    /// Partial channel config. Secret members left out or sent as an empty
    /// string keep the value already stored.
    pub config_json: Option<serde_json::Value>,
    pub enabled: Option<bool>,
    pub rate_limit_secs: Option<i32>,
}

// ─── Phase 5: WASM Plugins ────────────────────────────────────────────────────

/// WASM plugin metadata (binary is stored separately)
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct WasmPluginRow {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub version: String,
    pub description: Option<String>,
    pub author: Option<String>,
    pub wasm_binary: Vec<u8>,
    pub enabled: bool,
    pub config_json: serde_json::Value,
    pub host_codes: Vec<String>,
    pub failure_policy: String,
    pub max_memory_bytes: i64,
    pub max_exec_ms: i32,
    pub sha256: Option<String>,
    pub revision: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Create WASM plugin request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateWasmPlugin {
    pub name: String,
    pub version: Option<String>,
    pub description: Option<String>,
    pub author: Option<String>,
    pub wasm_binary: Vec<u8>,
    pub enabled: Option<bool>,
    pub config_json: Option<serde_json::Value>,
    #[serde(default)]
    pub host_codes: Vec<String>,
    #[serde(default)]
    pub failure_policy: Option<String>,
    #[serde(default)]
    pub max_memory_bytes: Option<i64>,
    #[serde(default)]
    pub max_exec_ms: Option<i32>,
    #[serde(default)]
    pub sha256: Option<String>,
}

// ─── Phase 5: Tunnels ─────────────────────────────────────────────────────────

/// Tunnel configuration row
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct TunnelRow {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub token_hash: String,
    pub target_host: String,
    pub target_port: i32,
    pub host_code: Option<String>,
    pub enabled: bool,
    pub status: String,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revoked_reason: Option<String>,
    pub max_concurrent_streams: i32,
    pub request_timeout_ms: i32,
    pub active_streams: i32,
    pub last_error: Option<String>,
    pub version: i64,
    pub last_seen: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Create tunnel request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateTunnel {
    pub name: String,
    /// Plain-text pre-shared key; will be hashed before storage
    pub token: String,
    pub target_host: String,
    pub target_port: i32,
    #[serde(default)]
    pub host_code: Option<String>,
    pub enabled: Option<bool>,
    #[serde(default)]
    pub max_concurrent_streams: Option<i32>,
    #[serde(default)]
    pub request_timeout_ms: Option<i32>,
}

// ─── Phase 5: Audit Log ───────────────────────────────────────────────────────

/// Admin audit log entry
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct AuditLogEntry {
    pub id: i64,
    pub admin_username: Option<String>,
    pub action: String,
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
    pub detail: Option<serde_json::Value>,
    pub ip_addr: Option<String>,
    pub created_at: DateTime<Utc>,
    /// The site the call was about; `None` for a call that is not about one.
    pub host_code: Option<String>,
}

/// Query parameters for audit log listing
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AuditLogQuery {
    pub admin_username: Option<String>,
    pub action: Option<String>,
    pub page: Option<i64>,
    pub page_size: Option<i64>,
    /// Restrict to these sites (set by the API from the caller's grants,
    /// never from the query string). `None` is every site.
    #[serde(skip)]
    pub host_codes: Option<Vec<String>>,
}

// ─── Phase 6: CrowdSec ────────────────────────────────────────────────────────

/// `CrowdSec` integration configuration stored in database
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct CrowdSecConfigRow {
    pub id: i32,
    pub host_id: Option<Uuid>,
    pub enabled: bool,
    pub mode: String,
    pub lapi_url: Option<String>,
    /// AES-256-GCM encrypted API key (base64 encoded)
    pub api_key_encrypted: Option<String>,
    pub appsec_endpoint: Option<String>,
    /// AES-256-GCM encrypted `AppSec` API key (base64 encoded)
    pub appsec_key_encrypted: Option<String>,
    pub update_frequency_secs: i32,
    pub fallback_action: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Upsert `CrowdSec` config request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertCrowdSecConfig {
    pub host_id: Option<Uuid>,
    pub enabled: bool,
    pub mode: String,
    pub lapi_url: Option<String>,
    /// Plaintext API key (will be encrypted before storage)
    pub api_key: Option<String>,
    pub appsec_endpoint: Option<String>,
    /// Plaintext `AppSec` API key (will be encrypted before storage)
    pub appsec_key: Option<String>,
    pub update_frequency_secs: Option<i32>,
    pub fallback_action: Option<String>,
}

/// A persisted `CrowdSec` event / detection log
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct CrowdSecEventRow {
    pub id: i64,
    pub host_id: Option<Uuid>,
    pub client_ip: Option<String>,
    pub decision_type: Option<String>,
    pub scenario: Option<String>,
    pub action_taken: Option<String>,
    pub request_path: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Insert a new `CrowdSec` event
#[derive(Debug, Clone)]
pub struct CreateCrowdSecEvent {
    pub host_id: Option<Uuid>,
    pub client_ip: String,
    pub decision_type: String,
    pub scenario: String,
    pub action_taken: String,
    pub request_path: Option<String>,
}

/// Query params for listing `CrowdSec` events
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CrowdSecEventQuery {
    pub page: Option<i64>,
    pub page_size: Option<i64>,
}

/// One row of `crowdsec_decisions` — the durable mirror of the in-memory
/// `CrowdSec` decision cache.
///
/// The table is a *cache of active decisions* (its own schema comment), not an
/// audit trail: `crowdsec_events` is the append-only history. Its purpose is to
/// let a restarting process repopulate the bouncer cache from local storage
/// before the first LAPI pull completes, so a LAPI that is unreachable at boot
/// no longer means "every previously banned IP is allowed through".
///
/// `expires_at` is the decision's own expiry (start + duration), not a cache
/// TTL: a row is worthless once `CrowdSec` itself stops enforcing the decision,
/// which is also why the retention pruner keys on this column.
#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct CrowdSecDecisionRow {
    /// Upstream LAPI decision id. Primary key: it is the identity upstream
    /// assigns, so an id reused after a LAPI database reset correctly
    /// *replaces* the stale row instead of coexisting with it.
    pub id: i64,
    /// Origin: "crowdsec", "cscli", "CAPI", …
    pub origin: String,
    /// Scope: "Ip", "Range", "Country", "AS", …
    pub scope: String,
    /// The banned value: IP address, CIDR, country code, AS number, …
    pub value: String,
    /// Decision type: "ban", "captcha", "throttle", …
    #[sqlx(rename = "type")]
    pub type_: String,
    /// Scenario that produced the decision.
    pub scenario: String,
    /// The decision's duration in seconds, as parsed from LAPI's duration
    /// string. `None` when the string was absent or unparseable.
    pub duration_secs: Option<i64>,
    /// Absolute expiry of the decision itself.
    pub expires_at: DateTime<Utc>,
}

/// Column widths declared by migration `0006_crowdsec.sql`. A value longer than
/// its column makes Postgres reject the whole batch, so the writer filters
/// oversized rows out (and counts them) rather than letting one malformed
/// upstream decision drop every decision in the same statement.
impl CrowdSecDecisionRow {
    /// `origin VARCHAR(50)`
    pub const MAX_ORIGIN_LEN: usize = 50;
    /// `scope VARCHAR(50)`
    pub const MAX_SCOPE_LEN: usize = 50;
    /// `value VARCHAR(500)`
    pub const MAX_VALUE_LEN: usize = 500;
    /// `type VARCHAR(50)`
    pub const MAX_TYPE_LEN: usize = 50;
    /// `scenario VARCHAR(255)`
    pub const MAX_SCENARIO_LEN: usize = 255;

    /// Whether every text field fits its declared column width.
    ///
    /// Counted in characters, not bytes: Postgres `VARCHAR(n)` bounds
    /// characters, so a byte-length check would reject valid multi-byte values.
    #[must_use]
    pub fn fits_schema(&self) -> bool {
        self.origin.chars().count() <= Self::MAX_ORIGIN_LEN
            && self.scope.chars().count() <= Self::MAX_SCOPE_LEN
            && self.value.chars().count() <= Self::MAX_VALUE_LEN
            && self.type_.chars().count() <= Self::MAX_TYPE_LEN
            && self.scenario.chars().count() <= Self::MAX_SCENARIO_LEN
    }
}
