//! Declarative configuration (C03).
//!
//! A [`ConfigDocument`] is what `prx-waf apply -f` reads from Git: sites
//! with their backends, rate limits and API policy, custom rules, CRS rule
//! overrides and the semantic policy. It is compared with the live state as a
//! set of normalised objects, one per thing the admin API manages, each named
//! by a stable key that does not depend on database ids:
//!
//! | kind             | key                               |
//! |------------------|-----------------------------------|
//! | `site`           | `host:port`                       |
//! | `backend`        | `host:port/backend-host:port`     |
//! | `rate_limits`    | `host:port`                       |
//! | `api_policy`     | `host:port`                       |
//! | `custom_rule`    | `<site>/<name>`                   |
//! | `rule_override`  | `<site>/<rule id>`                |
//! | `semantic_policy`| `<site>/<family>`                 |
//!
//! `<site>` is a site key, `*` for every site, or `code:<host code>` for a
//! site the admin API does not store (one from the configuration file).
//!
//! Both sides are turned into the same serialised form ([`DesiredState`] from
//! a document, [`LiveState`] from the database by the admin API), and
//! [`diff`] answers the [`Plan`]: what to create, what to change (by field)
//! and what is live but not declared. The CLI and the admin API's drift
//! report run this one function, so they cannot disagree.
//!
//! What a document leaves out is not managed: a list that is absent
//! (`custom_rules:` not written) is never compared, a site without
//! `backends:` keeps whatever backends it has, and a site field left out
//! (or `null`) is not compared. A list that is present is the whole truth
//! for its kind: anything live that it does not name is reported, and is
//! deleted only when the caller asks to prune.
//!
//! Secrets never leave the live side: rate-limit secrets are compared and
//! exported as the admin API's mask, and API keys as their SHA-256 digests.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::api_security::{ApiPolicy, RouteMode, SchemaMode};
use crate::rate_limit::{RateLimitConfig, api_key_digest};
use crate::semantic_policy::SemanticPolicyEntry;
use crate::types::{DefenseConfig, LoadBalanceStrategy};

/// The `apiVersion` this build reads and writes.
pub const API_VERSION: &str = "prx-waf/v1";

/// The site reference of a rule that applies to every site.
pub const ALL_SITES: &str = "*";

/// The prefix of a site reference by host code.
pub const CODE_PREFIX: &str = "code:";

// ─── The document ────────────────────────────────────────────────────────────

/// A declarative configuration document.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigDocument {
    /// Must be [`API_VERSION`].
    #[serde(rename = "apiVersion")]
    pub api_version: String,
    #[serde(default, skip_serializing_if = "Metadata::is_empty")]
    pub metadata: Metadata,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sites: Option<Vec<SiteSpec>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_rules: Option<Vec<CustomRuleSpec>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_overrides: Option<Vec<RuleOverrideSpec>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic_policy: Option<Vec<SemanticEntrySpec>>,
}

/// What a document says about itself; recorded with every applied revision.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    /// A name for the configuration (for example the environment).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The operator's version of the document (for example a Git commit).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
}

impl Metadata {
    /// Whether nothing is set.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.name.is_none() && self.revision.is_none()
    }
}

/// A site (an admin-API host) and what belongs to it.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteSpec {
    /// The host name the site answers for.
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub ssl: bool,
    /// WAF inspection on (`guard_status`).
    #[serde(default = "yes")]
    pub guard: bool,
    /// The site is served (`start_status`).
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Log instead of block, for both lanes (`log_only_mode`).
    #[serde(default)]
    pub log_only: bool,
    pub upstream: UpstreamSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remarks: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub defense: Option<DefenseConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_balance: Option<LoadBalanceStrategy>,
    /// The backend pool; absent leaves the pool unmanaged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backends: Option<Vec<BackendSpec>>,
    /// Rate-limit policies; absent leaves them unmanaged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limits: Option<RateLimitConfig>,
    /// API contract policy; absent leaves it unmanaged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_policy: Option<ApiPolicySpec>,
}

impl SiteSpec {
    /// The site's key, `host:port`.
    #[must_use]
    pub fn key(&self) -> String {
        site_key(&self.host, self.port)
    }
}

/// Where a site forwards to.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamSpec {
    pub host: String,
    pub port: u16,
    /// A fixed address for `host`, skipping resolution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
}

/// One backend of a site's pool.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendSpec {
    pub host: String,
    pub port: u16,
    #[serde(default = "default_weight")]
    pub weight: u32,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_check_url: Option<String>,
    #[serde(default = "default_interval")]
    pub health_check_interval_secs: u32,
}

/// A site's API contract policy (C02).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiPolicySpec {
    /// An OpenAPI document next to the configuration file; the CLI reads it
    /// and fills `spec_sha256`. Never stored or compared itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec_file: Option<String>,
    /// SHA-256 of the OpenAPI document in force; absent leaves the document
    /// unmanaged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec_sha256: Option<String>,
    /// A base path instead of the document's `servers` (import option).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_path: Option<String>,
    #[serde(default = "observe")]
    pub default_mode: SchemaMode,
    #[serde(default = "observe")]
    pub unknown_endpoint: SchemaMode,
    #[serde(default = "yes")]
    pub inventory: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<RouteMode>,
}

/// A custom rule, named by its site and name.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomRuleSpec {
    #[serde(default = "all_sites")]
    pub site: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default = "default_priority")]
    pub priority: i32,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default = "default_condition_op")]
    pub condition_op: String,
    #[serde(default = "empty_conditions")]
    pub conditions: Value,
    #[serde(default = "default_action")]
    pub action: String,
    #[serde(default = "default_action_status")]
    pub action_status: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_msg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script: Option<String>,
}

/// A CRS rule override, named by its site and rule id.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleOverrideSpec {
    pub rule_id: String,
    #[serde(default = "all_sites")]
    pub site: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// One semantic policy entry, named by its site and attack family.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticEntrySpec {
    #[serde(default = "all_sites")]
    pub site: String,
    pub family: String,
    pub mode: String,
    #[serde(default)]
    pub rollout_bps: u32,
}

const fn default_port() -> u16 {
    80
}
const fn yes() -> bool {
    true
}
const fn default_weight() -> u32 {
    1
}
const fn default_interval() -> u32 {
    30
}
const fn observe() -> SchemaMode {
    SchemaMode::Observe
}
const fn default_priority() -> i32 {
    100
}
const fn default_action_status() -> i32 {
    403
}
fn all_sites() -> String {
    ALL_SITES.to_owned()
}
fn default_condition_op() -> String {
    "and".to_owned()
}
fn default_action() -> String {
    "block".to_owned()
}
const fn empty_conditions() -> Value {
    Value::Array(Vec::new())
}

/// The key of a site: its canonical host name (lower-case, trailing DNS dot
/// stripped) and its port.
#[must_use]
pub fn site_key(host: &str, port: u16) -> String {
    format!("{}:{port}", crate::net::canonicalize_route_host(host))
}

/// A site reference in canonical form: `*`, `code:<code>`, or `host:port`
/// (port 80 when none is written).
#[must_use]
pub fn site_ref(reference: &str) -> String {
    let reference = reference.trim();
    if reference.is_empty() || reference == ALL_SITES {
        return ALL_SITES.to_owned();
    }
    if let Some(code) = reference.strip_prefix(CODE_PREFIX) {
        return format!("{CODE_PREFIX}{}", code.trim());
    }
    match reference.rsplit_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok() => {
            format!("{}:{port}", crate::net::canonicalize_route_host(host))
        }
        _ => site_key(reference, default_port()),
    }
}

/// The site part of a nested key (`<site>/<rest>`).
#[must_use]
pub fn site_of(key: &str) -> &str {
    key.split_once('/').map_or(key, |(site, _)| site)
}

/// Rate limits as they are compared and stored outside the database: API
/// keys as their digests, the HMAC secrets as the admin API's mask.
#[must_use]
pub fn redacted_rate_limits(config: &RateLimitConfig) -> RateLimitConfig {
    let mut out = config.clone();
    for key in &mut out.identity.api_keys {
        if let Some(plain) = key.key.take() {
            key.sha256 = api_key_digest(&plain);
        }
    }
    out.masked()
}

/// API policy routes as the admin API stores them: without entries equal to
/// the default mode, sorted.
#[must_use]
pub fn normalized_routes(default_mode: SchemaMode, routes: &[RouteMode]) -> Vec<RouteMode> {
    let mut out: Vec<RouteMode> = Vec::with_capacity(routes.len());
    for route in routes {
        let route = RouteMode {
            method: route.method.trim().to_ascii_uppercase(),
            path: route.path.trim().to_owned(),
            mode: route.mode,
        };
        out.retain(|r| !(r.method == route.method && r.path == route.path));
        out.push(route);
    }
    out.retain(|r| r.mode != default_mode);
    out.sort();
    out
}

impl ConfigDocument {
    /// The document with every secret replaced as [`redacted_rate_limits`]
    /// does: what may be stored as an applied revision or printed.
    #[must_use]
    pub fn redacted(&self) -> Self {
        let mut out = self.clone();
        if let Some(sites) = out.sites.as_mut() {
            for site in sites {
                if let Some(limits) = site.rate_limits.as_mut() {
                    *limits = redacted_rate_limits(limits);
                }
                if let Some(api) = site.api_policy.as_mut() {
                    api.spec_file = None;
                }
            }
        }
        out
    }

    /// Merge `other` into this document: lists are concatenated, metadata
    /// fields set in `other` win.
    ///
    /// # Errors
    ///
    /// When the two documents name different `apiVersion`s.
    pub fn merge(&mut self, other: Self) -> Result<(), String> {
        if self.api_version.is_empty() {
            self.api_version = other.api_version;
        } else if !other.api_version.is_empty() && other.api_version != self.api_version {
            return Err(format!(
                "apiVersion {} and {} cannot be merged",
                self.api_version, other.api_version
            ));
        }
        if other.metadata.name.is_some() {
            self.metadata.name = other.metadata.name;
        }
        if other.metadata.revision.is_some() {
            self.metadata.revision = other.metadata.revision;
        }
        extend(&mut self.sites, other.sites);
        extend(&mut self.custom_rules, other.custom_rules);
        extend(&mut self.rule_overrides, other.rule_overrides);
        extend(&mut self.semantic_policy, other.semantic_policy);
        Ok(())
    }
}

fn extend<T>(into: &mut Option<Vec<T>>, from: Option<Vec<T>>) {
    if let Some(from) = from {
        into.get_or_insert_with(Vec::new).extend(from);
    }
}

// ─── Objects ─────────────────────────────────────────────────────────────────

/// What an object is. The order is the order a plan creates things in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Site,
    Backend,
    RateLimits,
    ApiPolicy,
    CustomRule,
    RuleOverride,
    SemanticPolicy,
}

impl Kind {
    /// Every kind, in creation order.
    pub const ALL: [Self; 7] = [
        Self::Site,
        Self::Backend,
        Self::RateLimits,
        Self::ApiPolicy,
        Self::CustomRule,
        Self::RuleOverride,
        Self::SemanticPolicy,
    ];

    /// The serialised name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Site => "site",
            Self::Backend => "backend",
            Self::RateLimits => "rate_limits",
            Self::ApiPolicy => "api_policy",
            Self::CustomRule => "custom_rule",
            Self::RuleOverride => "rule_override",
            Self::SemanticPolicy => "semantic_policy",
        }
    }

    /// Whether only the fields a desired object sets are compared (a field
    /// left out is not managed). The other kinds are replaced whole by a
    /// write, so every field counts.
    const fn partial(self) -> bool {
        matches!(self, Self::Site | Self::Backend | Self::ApiPolicy)
    }
}

impl std::fmt::Display for Kind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The site object of a site: the spec without its nested parts.
fn site_value(site: &SiteSpec) -> Result<Value, String> {
    let mut site = site.clone();
    site.host = crate::net::canonicalize_route_host(&site.host);
    site.backends = None;
    site.rate_limits = None;
    site.api_policy = None;
    to_value(&site)
}

fn backend_value(backend: &BackendSpec) -> Result<Value, String> {
    let mut backend = backend.clone();
    backend.host = backend.host.trim().to_owned();
    to_value(&backend)
}

fn api_policy_value(api: &ApiPolicySpec) -> Result<Value, String> {
    let api = ApiPolicySpec {
        spec_file: None,
        spec_sha256: api.spec_sha256.as_ref().map(|s| s.trim().to_ascii_lowercase()),
        base_path: None,
        default_mode: api.default_mode,
        unknown_endpoint: api.unknown_endpoint,
        inventory: api.inventory,
        routes: normalized_routes(api.default_mode, &api.routes),
    };
    to_value(&api)
}

fn custom_rule_value(rule: &CustomRuleSpec) -> Result<Value, String> {
    let mut rule = rule.clone();
    rule.site = site_ref(&rule.site);
    rule.name = rule.name.trim().to_owned();
    if rule.script.as_deref().is_some_and(|s| s.trim().is_empty()) {
        rule.script = None;
    }
    to_value(&rule)
}

fn rule_override_value(rule: &RuleOverrideSpec) -> Result<Value, String> {
    let mut rule = rule.clone();
    rule.site = site_ref(&rule.site);
    rule.rule_id = rule.rule_id.trim().to_owned();
    rule.action = rule.action.map(|a| a.trim().to_ascii_lowercase());
    to_value(&rule)
}

fn semantic_value(entry: &SemanticEntrySpec) -> Result<Value, String> {
    let mut entry = entry.clone();
    entry.site = site_ref(&entry.site);
    entry.family = entry.family.trim().to_owned();
    entry.mode = entry.mode.trim().to_owned();
    if entry.mode != "enforce" {
        entry.rollout_bps = 0;
    }
    to_value(&entry)
}

fn to_value<T: Serialize>(value: &T) -> Result<Value, String> {
    serde_json::to_value(value).map_err(|e| e.to_string())
}

// ─── Live state ──────────────────────────────────────────────────────────────

/// One live object, as the admin API exports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveObject {
    pub kind: Kind,
    pub key: String,
    pub value: Value,
    /// The id the admin API writes it by (row id), when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// The host code of the site the object belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_code: Option<String>,
    /// The stored version, for an optimistic write (custom rules).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<i64>,
}

/// A persisted object whose runtime enforcement is currently shadowed or
/// overridden (for example, by a static TOML route taking precedence over DB).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeOverride {
    pub kind: Kind,
    pub key: String,
    pub status: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shadowed_by: Option<String>,
}

/// The live configuration, as the admin API exports it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LiveState {
    pub objects: Vec<LiveObject>,
    /// Keys more than one live row answers to. Such an object cannot be
    /// written by key; `apply` refuses until the duplicates are resolved.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<String>,
    /// Persisted objects that are not actually served at runtime because a
    /// higher-precedence local override (such as a TOML site) shadows them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runtime_overrides: Vec<RuntimeOverride>,
}

/// Builders of live objects from what the admin API stores. Each takes the
/// stored fields and answers the object in the same form a document gives.
impl LiveObject {
    /// A stored site, as its spec (without nested parts).
    ///
    /// # Errors
    ///
    /// When the spec cannot be serialised.
    pub fn site(id: &str, code: &str, spec: &SiteSpec) -> Result<Self, String> {
        Ok(Self {
            kind: Kind::Site,
            key: spec.key(),
            value: site_value(spec)?,
            id: Some(id.to_owned()),
            site_code: Some(code.to_owned()),
            version: None,
        })
    }

    /// A backend row of the site `site_key`.
    ///
    /// # Errors
    ///
    /// When a stored number is out of range.
    pub fn backend(id: &str, site_key: &str, site_code: &str, backend: &BackendSpec) -> Result<Self, String> {
        Ok(Self {
            kind: Kind::Backend,
            key: format!("{site_key}/{}", backend_key(&backend.host, backend.port)),
            value: backend_value(backend)?,
            id: Some(id.to_owned()),
            site_code: Some(site_code.to_owned()),
            version: None,
        })
    }

    /// A site's stored rate limits (empty when it has none).
    ///
    /// # Errors
    ///
    /// When the config cannot be serialised.
    pub fn rate_limits(site_key: &str, site_code: &str, config: &RateLimitConfig) -> Result<Self, String> {
        Ok(Self {
            kind: Kind::RateLimits,
            key: site_key.to_owned(),
            value: to_value(&redacted_rate_limits(config))?,
            id: None,
            site_code: Some(site_code.to_owned()),
            version: None,
        })
    }

    /// A site's API policy in force (the default when it has none) and the
    /// digest of its document.
    ///
    /// # Errors
    ///
    /// When the policy cannot be serialised.
    pub fn api_policy(
        site_key: &str,
        site_code: &str,
        policy: &ApiPolicy,
        spec_sha256: Option<&str>,
        version: Option<i64>,
    ) -> Result<Self, String> {
        let spec = ApiPolicySpec {
            spec_file: None,
            spec_sha256: spec_sha256.map(str::to_owned),
            base_path: None,
            default_mode: policy.default_mode,
            unknown_endpoint: policy.unknown_endpoint,
            inventory: policy.inventory,
            routes: policy.routes.clone(),
        };
        Ok(Self {
            kind: Kind::ApiPolicy,
            key: site_key.to_owned(),
            value: api_policy_value(&spec)?,
            id: None,
            site_code: Some(site_code.to_owned()),
            version,
        })
    }

    /// A custom rule row; `site` is the site reference of its host code.
    ///
    /// # Errors
    ///
    /// When the rule cannot be serialised.
    pub fn custom_rule(id: &str, site_code: &str, rule: &CustomRuleSpec, version: i64) -> Result<Self, String> {
        let value = custom_rule_value(rule)?;
        Ok(Self {
            kind: Kind::CustomRule,
            key: format!("{}/{}", site_ref(&rule.site), rule.name.trim()),
            value,
            id: Some(id.to_owned()),
            site_code: Some(site_code.to_owned()),
            version: Some(version),
        })
    }

    /// A rule override row.
    ///
    /// # Errors
    ///
    /// When the override cannot be serialised.
    pub fn rule_override(id: &str, site_code: Option<&str>, rule: &RuleOverrideSpec) -> Result<Self, String> {
        Ok(Self {
            kind: Kind::RuleOverride,
            key: format!("{}/{}", site_ref(&rule.site), rule.rule_id.trim()),
            value: rule_override_value(rule)?,
            id: Some(id.to_owned()),
            site_code: site_code.map(str::to_owned),
            version: None,
        })
    }

    /// A semantic policy entry of the version `version`.
    ///
    /// # Errors
    ///
    /// When the entry cannot be serialised.
    pub fn semantic(site_code: Option<&str>, entry: &SemanticEntrySpec, version: i64) -> Result<Self, String> {
        Ok(Self {
            kind: Kind::SemanticPolicy,
            key: format!("{}/{}", site_ref(&entry.site), entry.family.trim()),
            value: semantic_value(entry)?,
            id: None,
            site_code: site_code.map(str::to_owned),
            version: Some(version),
        })
    }
}

/// The key part of a backend.
#[must_use]
pub fn backend_key(host: &str, port: u16) -> String {
    format!("{}:{port}", host.trim().to_ascii_lowercase())
}

/// A stored port as a `u16`.
///
/// # Errors
///
/// When it is out of range.
pub fn port_of(port: i32, what: &str) -> Result<u16, String> {
    u16::try_from(port).map_err(|_| format!("stored {what} {port} is out of range"))
}

impl LiveState {
    /// The live state of `objects`; a key that occurs twice is kept once and
    /// listed in `conflicts`.
    #[must_use]
    pub fn new(objects: Vec<LiveObject>) -> Self {
        let mut seen: BTreeMap<(Kind, String), usize> = BTreeMap::new();
        let mut kept = Vec::with_capacity(objects.len());
        for object in objects {
            let count = seen.entry((object.kind, object.key.clone())).or_insert(0);
            *count += 1;
            if *count == 1 {
                kept.push(object);
            }
        }
        let conflicts = seen
            .into_iter()
            .filter(|(_, n)| *n > 1)
            .map(|((kind, key), n)| format!("{kind} {key}: {n} live rows have this key"))
            .collect();
        kept.sort_by(|a, b| (a.kind, &a.key).cmp(&(b.kind, &b.key)));
        Self {
            objects: kept,
            conflicts,
            runtime_overrides: Vec::new(),
        }
    }

    /// The object of `kind` named `key`.
    #[must_use]
    pub fn get(&self, kind: Kind, key: &str) -> Option<&LiveObject> {
        self.objects.iter().find(|o| o.kind == kind && o.key == key)
    }

    /// The live state as a document that `apply` takes back unchanged:
    /// every list present, every site with its backends, rate limits and API
    /// policy. Secrets are masked; re-applying the mask keeps them.
    ///
    /// # Errors
    ///
    /// When a stored object does not read back as its spec.
    pub fn to_document(&self) -> Result<ConfigDocument, String> {
        let mut sites: Vec<SiteSpec> = Vec::new();
        let mut custom_rules = Vec::new();
        let mut rule_overrides = Vec::new();
        let mut semantic_policy = Vec::new();
        for object in &self.objects {
            match object.kind {
                Kind::Site => {
                    let mut site: SiteSpec = from_value(object)?;
                    let key = site.key();
                    let mut backends = Vec::new();
                    for backend in self
                        .objects
                        .iter()
                        .filter(|o| o.kind == Kind::Backend && site_of(&o.key) == key)
                    {
                        backends.push(from_value::<BackendSpec>(backend)?);
                    }
                    site.backends = Some(backends);
                    if let Some(limits) = self.get(Kind::RateLimits, &key) {
                        site.rate_limits = Some(from_value(limits)?);
                    }
                    if let Some(api) = self.get(Kind::ApiPolicy, &key) {
                        site.api_policy = Some(from_value(api)?);
                    }
                    sites.push(site);
                }
                Kind::CustomRule => custom_rules.push(from_value(object)?),
                Kind::RuleOverride => rule_overrides.push(from_value(object)?),
                Kind::SemanticPolicy => semantic_policy.push(from_value(object)?),
                Kind::Backend | Kind::RateLimits | Kind::ApiPolicy => {}
            }
        }
        Ok(ConfigDocument {
            api_version: API_VERSION.to_owned(),
            metadata: Metadata::default(),
            sites: Some(sites),
            custom_rules: Some(custom_rules),
            rule_overrides: Some(rule_overrides),
            semantic_policy: Some(semantic_policy),
        })
    }
}

fn from_value<T: serde::de::DeserializeOwned>(object: &LiveObject) -> Result<T, String> {
    serde_json::from_value(object.value.clone()).map_err(|e| format!("{} {}: {e}", object.kind, object.key))
}

// ─── Desired state ───────────────────────────────────────────────────────────

/// A document as objects, with what it manages.
#[derive(Debug, Clone, Default)]
pub struct DesiredState {
    objects: BTreeMap<(Kind, String), Value>,
    /// The top-level lists the document has.
    managed: BTreeSet<Kind>,
    /// Sites whose `backends` list is present.
    backend_sites: BTreeSet<String>,
    /// Every site key the document declares.
    sites: BTreeSet<String>,
}

impl DesiredState {
    /// Check `document` and turn it into objects.
    ///
    /// # Errors
    ///
    /// Every problem found, each naming the object it is about.
    pub fn from_document(document: &ConfigDocument) -> Result<Self, Vec<String>> {
        let mut out = Self::default();
        let mut errors = Vec::new();
        if document.api_version != API_VERSION {
            errors.push(format!(
                "apiVersion is {:?}; this build reads {API_VERSION:?}",
                document.api_version
            ));
        }
        if let Some(sites) = &document.sites {
            out.managed.insert(Kind::Site);
            for site in sites {
                out.add_site(site, &mut errors);
            }
        }
        if let Some(rules) = &document.custom_rules {
            out.managed.insert(Kind::CustomRule);
            for rule in rules {
                if rule.name.trim().is_empty() {
                    errors.push("custom_rule: a rule has no name".to_owned());
                    continue;
                }
                let key = format!("{}/{}", site_ref(&rule.site), rule.name.trim());
                out.insert(Kind::CustomRule, key, custom_rule_value(rule), &mut errors);
            }
        }
        if let Some(rules) = &document.rule_overrides {
            out.managed.insert(Kind::RuleOverride);
            for rule in rules {
                if rule.rule_id.trim().is_empty() {
                    errors.push("rule_override: an override has no rule_id".to_owned());
                    continue;
                }
                let key = format!("{}/{}", site_ref(&rule.site), rule.rule_id.trim());
                out.insert(Kind::RuleOverride, key, rule_override_value(rule), &mut errors);
            }
        }
        if let Some(entries) = &document.semantic_policy {
            out.managed.insert(Kind::SemanticPolicy);
            for entry in entries {
                let key = format!("{}/{}", site_ref(&entry.site), entry.family.trim());
                let check = SemanticPolicyEntry {
                    host_code: ALL_SITES.to_owned(),
                    family: entry.family.trim().to_owned(),
                    mode: entry.mode.trim().to_owned(),
                    rollout_bps: entry.rollout_bps,
                };
                if let Err(e) = check.validate() {
                    errors.push(format!("semantic_policy {key}: {e}"));
                    continue;
                }
                out.insert(Kind::SemanticPolicy, key, semantic_value(entry), &mut errors);
            }
        }
        if errors.is_empty() { Ok(out) } else { Err(errors) }
    }

    fn add_site(&mut self, site: &SiteSpec, errors: &mut Vec<String>) {
        let key = site.key();
        if site.host.trim().is_empty() || site.port == 0 {
            errors.push(format!("site {key}: host and a port 1-65535 are required"));
            return;
        }
        if site.upstream.host.trim().is_empty() || site.upstream.port == 0 {
            errors.push(format!("site {key}: upstream host and a port 1-65535 are required"));
        }
        self.sites.insert(key.clone());
        self.insert(Kind::Site, key.clone(), site_value(site), errors);
        if let Some(backends) = &site.backends {
            self.backend_sites.insert(key.clone());
            for backend in backends {
                if backend.host.trim().is_empty() || backend.port == 0 {
                    errors.push(format!("site {key}: a backend needs a host and a port 1-65535"));
                    continue;
                }
                let backend_key = format!("{key}/{}", backend_key(&backend.host, backend.port));
                self.insert(Kind::Backend, backend_key, backend_value(backend), errors);
            }
        }
        if let Some(limits) = &site.rate_limits {
            self.insert(
                Kind::RateLimits,
                key.clone(),
                to_value(&redacted_rate_limits(limits)),
                errors,
            );
        }
        if let Some(api) = &site.api_policy {
            if api.spec_file.is_some() && api.spec_sha256.is_none() {
                errors.push(format!(
                    "site {key}: api_policy.spec_file was not read (the CLI fills spec_sha256 from it)"
                ));
            }
            self.insert(Kind::ApiPolicy, key, api_policy_value(api), errors);
        }
    }

    fn insert(&mut self, kind: Kind, key: String, value: Result<Value, String>, errors: &mut Vec<String>) {
        match value {
            Ok(value) => match self.objects.entry((kind, key)) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(value);
                }
                std::collections::btree_map::Entry::Occupied(slot) => {
                    errors.push(format!("{kind} {} is declared twice", slot.key().1));
                }
            },
            Err(e) => errors.push(format!("{kind} {key}: {e}")),
        }
    }

    /// The desired object of `kind` named `key`.
    #[must_use]
    pub fn get(&self, kind: Kind, key: &str) -> Option<&Value> {
        self.objects.get(&(kind, key.to_owned()))
    }

    /// How many objects the document declares.
    #[must_use]
    pub fn len(&self) -> usize {
        self.objects.len()
    }

    /// Whether the document declares nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }

    /// Whether a live object that the document does not name is to be
    /// reported (and deleted when pruning): its kind's list is present, or
    /// (backends) its site's `backends` list is present or its site is
    /// itself not declared while `sites` is managed.
    fn claims(&self, object: &LiveObject) -> bool {
        match object.kind {
            Kind::Site | Kind::CustomRule | Kind::RuleOverride | Kind::SemanticPolicy => {
                self.managed.contains(&object.kind)
            }
            Kind::Backend => {
                let site = site_of(&object.key);
                self.backend_sites.contains(site) || (self.managed.contains(&Kind::Site) && !self.sites.contains(site))
            }
            // Stored on the site row or versioned per site: they go with the
            // site and are never removed on their own.
            Kind::RateLimits | Kind::ApiPolicy => false,
        }
    }
}

// ─── The diff ────────────────────────────────────────────────────────────────

/// What a change does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    /// Declared, not live.
    Create,
    /// Declared and live, with different fields.
    Update,
    /// Live, not declared (deleted only when pruning).
    Delete,
}

/// One difference between the desired and the live state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub kind: Kind,
    pub key: String,
    pub op: Op,
    /// The fields that differ (`update`), dotted for nested ones.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desired: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<i64>,
}

/// The differences between a desired and a live state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    /// Creates and updates in creation order, then deletes in reverse order.
    pub changes: Vec<Change>,
    /// Declared objects that are live as declared.
    pub unchanged: usize,
    /// Live keys more than one row answers to.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<String>,
    /// Declared objects persisted in DB but overridden at runtime (e.g. TOML shadow).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runtime_overrides: Vec<RuntimeOverride>,
}

/// Counts of a plan by operation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanSummary {
    pub create: usize,
    pub update: usize,
    pub delete: usize,
    pub unchanged: usize,
    #[serde(default)]
    pub pending_override: usize,
}

impl Plan {
    /// Whether the live runtime state matches the desired one (nothing to
    /// create or update, nothing undeclared, no conflict, and no runtime shadow).
    #[must_use]
    pub const fn in_sync(&self) -> bool {
        self.changes.is_empty() && self.conflicts.is_empty() && self.runtime_overrides.is_empty()
    }

    /// Counts by operation.
    #[must_use]
    pub fn summary(&self) -> PlanSummary {
        let mut out = PlanSummary {
            unchanged: self.unchanged,
            pending_override: self.runtime_overrides.len(),
            ..PlanSummary::default()
        };
        for change in &self.changes {
            match change.op {
                Op::Create => out.create += 1,
                Op::Update => out.update += 1,
                Op::Delete => out.delete += 1,
            }
        }
        out
    }
}

/// Compare `desired` with `live`.
#[must_use]
pub fn diff(desired: &DesiredState, live: &LiveState) -> Plan {
    let mut changes = Vec::new();
    let mut unchanged = 0;
    for ((kind, key), want) in &desired.objects {
        match live.get(*kind, key) {
            None => changes.push(Change {
                kind: *kind,
                key: key.clone(),
                op: Op::Create,
                fields: Vec::new(),
                desired: Some(want.clone()),
                live: None,
                id: None,
                site_code: None,
                version: None,
            }),
            Some(have) => {
                let fields = differing_fields(want, &have.value, kind.partial());
                if fields.is_empty() {
                    unchanged += 1;
                } else {
                    changes.push(Change {
                        kind: *kind,
                        key: key.clone(),
                        op: Op::Update,
                        fields,
                        desired: Some(want.clone()),
                        live: Some(have.value.clone()),
                        id: have.id.clone(),
                        site_code: have.site_code.clone(),
                        version: have.version,
                    });
                }
            }
        }
    }
    let mut deletes: Vec<Change> = live
        .objects
        .iter()
        .filter(|o| desired.get(o.kind, &o.key).is_none() && desired.claims(o))
        .map(|o| Change {
            kind: o.kind,
            key: o.key.clone(),
            op: Op::Delete,
            fields: Vec::new(),
            desired: None,
            live: Some(o.value.clone()),
            id: o.id.clone(),
            site_code: o.site_code.clone(),
            version: o.version,
        })
        .collect();
    deletes.sort_by(|a, b| (b.kind, &a.key).cmp(&(a.kind, &b.key)));
    changes.extend(deletes);
    let runtime_overrides: Vec<RuntimeOverride> = live
        .runtime_overrides
        .iter()
        .filter(|ov| desired.get(ov.kind, &ov.key).is_some())
        .cloned()
        .collect();
    Plan {
        changes,
        unchanged,
        conflicts: live.conflicts.clone(),
        runtime_overrides,
    }
}

/// The fields of `want` that `have` does not match. With `partial`, a field
/// `want` leaves out or sets to `null` is not compared, at any depth;
/// otherwise every field of either side counts. Arrays compare whole.
fn differing_fields(want: &Value, have: &Value, partial: bool) -> Vec<String> {
    let mut out = Vec::new();
    collect_differences("", want, have, partial, &mut out);
    out
}

fn collect_differences(path: &str, want: &Value, have: &Value, partial: bool, out: &mut Vec<String>) {
    match (want, have) {
        (Value::Object(w), Value::Object(h)) => {
            let mut keys: BTreeSet<&String> = w.keys().collect();
            if !partial {
                keys.extend(h.keys());
            }
            for key in keys {
                let field = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                let w = w.get(key).unwrap_or(&Value::Null);
                let h = h.get(key).unwrap_or(&Value::Null);
                if partial && w.is_null() {
                    continue;
                }
                collect_differences(&field, w, h, partial, out);
            }
        }
        _ => {
            if want != have {
                out.push(if path.is_empty() {
                    "value".to_owned()
                } else {
                    path.to_owned()
                });
            }
        }
    }
}

#[cfg(test)]
mod tests;
