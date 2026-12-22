//! Cluster policy kinds, their digests, and the payload codecs of the kinds
//! that are not row-shaped detection rules (B08).
//!
//! The cluster replicates one generic [`Rule`] registry. [`super::cluster_sync`]
//! maps the six detection-rule tables and the Lane 2 config onto it; this
//! module adds the rest of what the admin API writes, so every policy kind
//! reaches a worker the same way:
//!
//! | kind              | `category`               | registry id                        | payload                      |
//! |-------------------|--------------------------|------------------------------------|------------------------------|
//! | site + its pool   | `cluster-site`           | `cluster-site:<host code>`         | the runtime [`HostConfig`]   |
//! | rule overrides    | `cluster-rule-overrides` | `cluster-rule-overrides:all`       | every `rule_overrides` row   |
//! | bot patterns      | `cluster-bot-patterns`   | `cluster-bot-patterns:all`         | every `bot_patterns` row     |
//! | certificate       | `cluster-certificate`    | `cluster-certificate:<row id>`     | PEM chain + PEM private key  |
//! | CRS rule pack     | `cluster-rule-pack`      | `cluster-rule-pack:active\|canary` | the signed pack's files      |
//! | semantic policy   | `cluster-semantic-policy`| `cluster-semantic-policy:all`      | version + staged entries     |
//! | API policy (C02)  | `cluster-api-policy`     | `cluster-api-policy:<host code>`   | policy version + its spec    |
//!
//! Overrides and bot patterns are each one set-valued entry: the request path
//! loads them as a whole set, and a whole set is what a rollback restores.
//!
//! # Private keys
//!
//! A certificate entry carries its private key. It travels only inside the
//! cluster's mutually authenticated, encrypted QUIC channel, is never written
//! to disk by a worker, is kept out of the Main's rollback history, and the
//! codecs here never log a payload. The policy digest covers the key through
//! SHA-256 only.
//!
//! # Policy kinds and digests
//!
//! [`PolicyKind`] is the unit the Main numbers generations in and workers
//! acknowledge. [`policy_digest`] is a SHA-256 over the canonical JSON of every
//! entry of one kind, ordered by id, so two nodes holding the same effective
//! policy of a kind report the same digest whatever order it arrived in.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tracing::warn;
use waf_common::HostConfig;
use waf_storage::models::{BotPattern, Certificate, RuleOverride};

use crate::checks::{BotAction, RuleOverrideSpec, RuleState, UserBotPattern};
use crate::rules::cluster_sync::{
    CAT_ALLOW_IP, CAT_ALLOW_URL, CAT_BLOCK_IP, CAT_BLOCK_URL, CAT_CUSTOM, CAT_SEMANTIC, CAT_SENSITIVE, SOURCE_CLUSTER,
};
use crate::rules::registry::{Rule, RuleRegistry};

/// `category` of a synced site (with its backend pool).
pub const CAT_SITE: &str = "cluster-site";
/// `category` of a synced per-site hotlink policy (carried under `PolicyKind::Sites`).
pub const CAT_HOTLINK: &str = "cluster-hotlink";
/// `category` of the synced CRS rule-override set.
pub const CAT_RULE_OVERRIDES: &str = "cluster-rule-overrides";
/// `category` of the synced operator bot-pattern set.
pub const CAT_BOT_PATTERNS: &str = "cluster-bot-patterns";
/// `category` of a synced TLS certificate.
pub const CAT_CERTIFICATE: &str = "cluster-certificate";
/// `category` of the synced CRS rule pack in force and its canary (B03).
pub const CAT_RULE_PACK: &str = "cluster-rule-pack";
/// `category` of the synced staged semantic policy (B05).
pub const CAT_SEMANTIC_POLICY: &str = "cluster-semantic-policy";

/// `category` of a site's synced API policy and spec (C02).
pub const CAT_API_POLICY: &str = "cluster-api-policy";
/// `category` of synced WASM plugin metadata and site bindings.
pub const CAT_WASM_PLUGINS: &str = "cluster-wasm-plugins";
/// `category` of synced reverse-tunnel site bindings (never includes raw secrets).
pub const CAT_TUNNELS: &str = "cluster-tunnels";
/// `category` of synced tenant records and budgets.
pub const CAT_TENANTS: &str = "cluster-tenants";

/// Key of the set-valued entries (overrides, bot patterns).
const SET_KEY: &str = "all";

/// `action` stamped on entries that decide nothing by themselves.
const ACTION_POLICY: &str = "config";

/// The only `bot_patterns.pattern_type` the bot checker inspects. The 0007
/// schema also reserves `ip` and `behavior`; IP-based blocking is the IP rule
/// lists' job and behavioural detection is CC's, so neither belongs here.
const BOT_PATTERN_TYPE_UA: &str = "ua";

/// One kind of cluster policy: the unit generations are numbered in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PolicyKind {
    CustomRules,
    IpLists,
    UrlLists,
    SensitivePatterns,
    SemanticConfig,
    Sites,
    RuleOverrides,
    BotPatterns,
    Certificates,
    RulePack,
    SemanticPolicy,
    ApiPolicy,
    WasmPlugins,
    Tunnels,
    Tenants,
}

impl PolicyKind {
    /// Every kind, in the order status output lists them.
    pub const ALL: [Self; 15] = [
        Self::CustomRules,
        Self::IpLists,
        Self::UrlLists,
        Self::SensitivePatterns,
        Self::SemanticConfig,
        Self::Sites,
        Self::RuleOverrides,
        Self::BotPatterns,
        Self::Certificates,
        Self::RulePack,
        Self::SemanticPolicy,
        Self::ApiPolicy,
        Self::WasmPlugins,
        Self::Tunnels,
        Self::Tenants,
    ];

    /// The wire and API name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CustomRules => "custom_rules",
            Self::IpLists => "ip_lists",
            Self::UrlLists => "url_lists",
            Self::SensitivePatterns => "sensitive_patterns",
            Self::SemanticConfig => "semantic_config",
            Self::Sites => "sites",
            Self::RuleOverrides => "rule_overrides",
            Self::BotPatterns => "bot_patterns",
            Self::Certificates => "certificates",
            Self::RulePack => "rule_pack",
            Self::SemanticPolicy => "semantic_policy",
            Self::ApiPolicy => "api_policy",
            Self::WasmPlugins => "wasm_plugins",
            Self::Tunnels => "tunnels",
            Self::Tenants => "tenants",
        }
    }

    /// Parse the wire / API name.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == name)
    }

    /// The kind a registry `category` belongs to.
    #[must_use]
    pub fn of_category(category: &str) -> Option<Self> {
        Some(match category {
            CAT_CUSTOM => Self::CustomRules,
            CAT_BLOCK_IP | CAT_ALLOW_IP => Self::IpLists,
            CAT_BLOCK_URL | CAT_ALLOW_URL => Self::UrlLists,
            CAT_SENSITIVE => Self::SensitivePatterns,
            CAT_SEMANTIC => Self::SemanticConfig,
            CAT_SITE | CAT_HOTLINK => Self::Sites,
            CAT_RULE_OVERRIDES => Self::RuleOverrides,
            CAT_BOT_PATTERNS => Self::BotPatterns,
            CAT_CERTIFICATE => Self::Certificates,
            CAT_RULE_PACK => Self::RulePack,
            CAT_SEMANTIC_POLICY => Self::SemanticPolicy,
            CAT_API_POLICY => Self::ApiPolicy,
            CAT_WASM_PLUGINS => Self::WasmPlugins,
            CAT_TUNNELS => Self::Tunnels,
            CAT_TENANTS => Self::Tenants,
            _ => return None,
        })
    }

    /// The kind of a registry id (`<category>:<key>`); a delete knows only the id.
    #[must_use]
    pub fn of_registry_id(id: &str) -> Option<Self> {
        id.split_once(':').and_then(|(category, _)| Self::of_category(category))
    }

    /// Whether the Main stores this node's own database rows of this kind, as
    /// opposed to its configuration file (the Lane 2 config) or its rule pack
    /// store.
    #[must_use]
    pub const fn is_stored(self) -> bool {
        !matches!(self, Self::SemanticConfig | Self::RulePack)
    }

    /// Whether earlier generations are persisted in the database so rollback
    /// survives a Main restart or failover. Certificates and raw credentials
    /// are excluded so revoked keys/tokens are never resurrected by rollback.
    #[must_use]
    pub const fn persists_history(self) -> bool {
        matches!(
            self,
            Self::CustomRules
                | Self::RuleOverrides
                | Self::IpLists
                | Self::UrlLists
                | Self::SensitivePatterns
                | Self::Sites
                | Self::BotPatterns
                | Self::SemanticPolicy
                | Self::ApiPolicy
                | Self::WasmPlugins
                | Self::Tunnels
                | Self::Tenants
        )
    }

    /// Whether the Main keeps earlier generations of this kind for a rollback.
    /// Certificates are left out so no private key is held longer than the
    /// live entry.
    #[must_use]
    pub const fn keeps_history(self) -> bool {
        !matches!(self, Self::Certificates | Self::RulePack)
    }
}

/// The policy-kind name of a registry id, or `"other"` for an entry no kind
/// claims (only tests and pre-B08 peers write such entries).
#[must_use]
pub fn kind_name_of_registry_id(id: &str) -> &'static str {
    PolicyKind::of_registry_id(id).map_or(OTHER_KIND, PolicyKind::as_str)
}

/// The kind name of registry entries no [`PolicyKind`] claims.
pub const OTHER_KIND: &str = "other";

/// Every entry of the registry whose kind is `kind_name` (see
/// [`kind_name_of_registry_id`]), ordered by id.
#[must_use]
pub fn rules_of_kind(registry: &RuleRegistry, kind_name: &str) -> Vec<Rule> {
    let mut rules: Vec<Rule> = registry
        .rules
        .values()
        .filter(|r| kind_name_of_registry_id(&r.id) == kind_name)
        .cloned()
        .collect();
    rules.sort_by(|a, b| a.id.cmp(&b.id));
    rules
}

/// SHA-256 (hex) over the canonical JSON of `rules`, ordered by id.
///
/// Canonical: every object's keys sorted (the metadata map included), so the
/// digest does not depend on hash-map iteration order. The empty set has a
/// fixed digest too, so "nothing of this kind" is comparable across nodes.
#[must_use]
pub fn policy_digest<'a>(rules: impl IntoIterator<Item = &'a Rule>) -> String {
    let mut sorted: Vec<&Rule> = rules.into_iter().collect();
    sorted.sort_by(|a, b| a.id.cmp(&b.id));
    let mut hasher = Sha256::new();
    for rule in sorted {
        match serde_json::to_value(rule) {
            Ok(value) => hasher.update(value.to_string().as_bytes()),
            // Unreachable for a struct of strings and string maps; hash the id
            // so the digest still differs from a set without this entry.
            Err(_) => hasher.update(rule.id.as_bytes()),
        }
        hasher.update([0]);
    }
    hex::encode(hasher.finalize())
}

/// The digest of every kind in `registry`, keyed by kind name. Every
/// [`PolicyKind`] is present (an absent kind has the empty-set digest).
#[must_use]
pub fn policy_digests(registry: &RuleRegistry) -> BTreeMap<String, String> {
    let mut by_kind: BTreeMap<&'static str, Vec<&Rule>> = BTreeMap::new();
    for kind in PolicyKind::ALL {
        by_kind.insert(kind.as_str(), Vec::new());
    }
    for rule in registry.rules.values() {
        let name = kind_name_of_registry_id(&rule.id);
        if name != OTHER_KIND {
            by_kind.entry(name).or_default().push(rule);
        }
    }
    by_kind
        .into_iter()
        .map(|(name, rules)| (name.to_owned(), policy_digest(rules)))
        .collect()
}

/// Canonical JSON of a serialisable value (object keys sorted).
fn canonical_json<T: Serialize>(value: &T) -> Result<String, serde_json::Error> {
    Ok(serde_json::to_value(value)?.to_string())
}

/// A set-valued or keyed policy entry with its payload in `metadata.payload`.
fn payload_rule(category: &str, key: &str, name: String, payload: String) -> Rule {
    let mut metadata = std::collections::HashMap::new();
    metadata.insert("payload".to_owned(), payload);
    Rule {
        id: format!("{category}:{key}"),
        name,
        description: None,
        category: category.to_owned(),
        source: SOURCE_CLUSTER.to_owned(),
        enabled: true,
        action: ACTION_POLICY.to_owned(),
        severity: None,
        pattern: None,
        tags: Vec::new(),
        metadata,
    }
}

/// The payload of `rule` when it is a cluster entry of `category`.
fn payload_of<'a>(rule: &'a Rule, category: &str) -> Option<&'a str> {
    (rule.source == SOURCE_CLUSTER && rule.category == category)
        .then(|| rule.metadata.get("payload").map(String::as_str))
        .flatten()
}

// ─── Sites ──────────────────────────────────────────────────────────────────────

/// The registry id of the site with host code `code`.
#[must_use]
pub fn site_registry_id(code: &str) -> String {
    format!("{CAT_SITE}:{code}")
}

/// Encode a database site, as the proxy runs it (its backend pool included).
///
/// # Errors
///
/// The `serde_json` error when the site cannot be serialised.
pub fn site_to_rule(site: &HostConfig) -> Result<Rule, serde_json::Error> {
    Ok(payload_rule(
        CAT_SITE,
        &site.code,
        format!("site {}:{}", site.host, site.port),
        canonical_json(site)?,
    ))
}

/// Every synced site in `registry`, by host code. An entry that does not
/// decode is skipped with a warning.
#[must_use]
pub fn synced_sites(registry: &RuleRegistry) -> BTreeMap<String, (String, HostConfig)> {
    let mut sites = BTreeMap::new();
    for rule in registry.rules.values() {
        let Some(payload) = payload_of(rule, CAT_SITE) else {
            continue;
        };
        match serde_json::from_str::<HostConfig>(payload) {
            Ok(site) => {
                sites.insert(site.code.clone(), (payload.to_owned(), site));
            }
            Err(e) => warn!("failed to decode synced site {}: {e}", rule.id),
        }
    }
    sites
}

/// Wire payload of one site's hotlink policy carried under [`PolicyKind::Sites`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotlinkPayload {
    pub host_code: String,
    pub enabled: bool,
    pub allow_empty_referer: bool,
    pub allowed_domains: Vec<String>,
    pub redirect_url: Option<String>,
}

/// Encode a per-site hotlink policy for cluster sync under [`PolicyKind::Sites`].
///
/// # Errors
///
/// The `serde_json` error when the payload cannot be serialised.
pub fn hotlink_to_rule(config: &HotlinkPayload) -> Result<Rule, serde_json::Error> {
    Ok(payload_rule(
        CAT_HOTLINK,
        &config.host_code,
        format!("hotlink {}", config.host_code),
        canonical_json(config)?,
    ))
}

/// Every synced hotlink policy in `registry`, keyed by `host_code`.
#[must_use]
pub fn synced_hotlink_configs(registry: &RuleRegistry) -> BTreeMap<String, crate::checks::anti_hotlink::HotlinkConfig> {
    let mut configs = BTreeMap::new();
    for rule in registry.rules.values() {
        let Some(payload) = payload_of(rule, CAT_HOTLINK) else {
            continue;
        };
        match serde_json::from_str::<HotlinkPayload>(payload) {
            Ok(item) => {
                configs.insert(
                    item.host_code,
                    crate::checks::anti_hotlink::HotlinkConfig {
                        enabled: item.enabled,
                        allow_empty_referer: item.allow_empty_referer,
                        allowed_domains: item.allowed_domains,
                        redirect_url: item.redirect_url,
                    },
                );
            }
            Err(e) => warn!("failed to decode synced hotlink config {}: {e}", rule.id),
        }
    }
    configs
}

// ─── Rule overrides ─────────────────────────────────────────────────────────────

/// The registry id of the rule-override set.
#[must_use]
pub fn rule_overrides_registry_id() -> String {
    format!("{CAT_RULE_OVERRIDES}:{SET_KEY}")
}

/// Encode every `rule_overrides` row as one set entry, ordered by row id.
///
/// # Errors
///
/// The `serde_json` error when a row cannot be serialised.
pub fn rule_overrides_to_rule(rows: &[RuleOverride]) -> Result<Rule, serde_json::Error> {
    let mut rows = rows.to_vec();
    rows.sort_by_key(|r| r.id);
    Ok(payload_rule(
        CAT_RULE_OVERRIDES,
        SET_KEY,
        format!("rule overrides ({})", rows.len()),
        canonical_json(&rows)?,
    ))
}

/// The override rows a set entry carries.
///
/// # Errors
///
/// The `serde_json` error when the payload does not decode.
pub fn rule_override_rows(rule: &Rule) -> Result<Vec<RuleOverride>, serde_json::Error> {
    serde_json::from_str(rule.metadata.get("payload").map_or("[]", String::as_str))
}

/// The specs the request path applies for `rows`, exactly as a database reload
/// builds them: a row scoped to a host that no longer exists, or one whose
/// decision does not resolve, is dropped with a warning.
#[must_use]
pub fn override_specs(rows: Vec<RuleOverride>) -> Vec<RuleOverrideSpec> {
    let mut specs = Vec::with_capacity(rows.len());
    for row in rows {
        if row.host_id.is_some() && row.host_code.is_none() {
            warn!(
                "ignoring rule override {} for {}: it is scoped to a host that no longer exists",
                row.id, row.rule_id
            );
            continue;
        }
        match RuleState::from_row(row.enabled, row.action_override.as_deref()) {
            Ok(state) => specs.push(RuleOverrideSpec {
                rule_id: row.rule_id,
                host_code: row.host_code,
                state,
            }),
            Err(e) => warn!("ignoring rule override {} for {}: {e}", row.id, row.rule_id),
        }
    }
    specs
}

/// A synced override set, with the payload that identifies it.
pub struct SyncedOverrides {
    pub payload: String,
    pub specs: Vec<RuleOverrideSpec>,
}

/// The synced override set in `registry`, or `None` when the Main sent none
/// (this node then keeps the set it loaded itself).
#[must_use]
pub fn synced_overrides(registry: &RuleRegistry) -> Option<SyncedOverrides> {
    let rule = registry.get(&rule_overrides_registry_id())?;
    let payload = payload_of(rule, CAT_RULE_OVERRIDES)?;
    match rule_override_rows(rule) {
        Ok(rows) => Some(SyncedOverrides {
            payload: payload.to_owned(),
            specs: override_specs(rows),
        }),
        Err(e) => {
            warn!("failed to decode the synced rule override set: {e}; keeping the local set");
            None
        }
    }
}

// ─── CRS rule pack (B03) ────────────────────────────────────────────────────────

/// A rule pack as the cluster carries it: the pack in force or the canary.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncedRulePack {
    /// `None`: the receiving node's own `[owasp] rules_dir` pack.
    pub digest: Option<String>,
    /// Every installed file, so the receiver verifies the signature itself.
    pub files: crate::rule_pack::archive::PackFiles,
    /// The canary's split; `None` for the pack in force.
    pub split: Option<crate::rule_pack::live::CanarySplit>,
}

#[derive(Serialize, Deserialize)]
struct RulePackPayload {
    #[serde(default)]
    digest: Option<String>,
    /// Path → base64 of the file.
    #[serde(default)]
    files: BTreeMap<String, String>,
    #[serde(default)]
    split: Option<crate::rule_pack::live::CanarySplit>,
}

fn rule_pack_to_rule(key: &str, pack: &SyncedRulePack) -> Result<Rule, serde_json::Error> {
    use base64::Engine as _;
    let payload = RulePackPayload {
        digest: pack.digest.clone(),
        files: pack
            .files
            .iter()
            .map(|(path, bytes)| (path.clone(), base64::engine::general_purpose::STANDARD.encode(bytes)))
            .collect(),
        split: pack.split.clone(),
    };
    Ok(payload_rule(
        CAT_RULE_PACK,
        key,
        format!("rule pack {key} {}", pack.digest.as_deref().unwrap_or("(rules_dir)")),
        canonical_json(&payload)?,
    ))
}

/// The registry entries of the pack in force and the canary.
///
/// # Errors
///
/// The `serde_json` error when a payload cannot be serialised.
pub fn rule_pack_rules(
    active: &SyncedRulePack,
    canary: Option<&SyncedRulePack>,
) -> Result<Vec<Rule>, serde_json::Error> {
    let mut rules = vec![rule_pack_to_rule("active", active)?];
    if let Some(canary) = canary {
        rules.push(rule_pack_to_rule("canary", canary)?);
    }
    Ok(rules)
}

fn synced_pack_entry(registry: &RuleRegistry, key: &str) -> Option<SyncedRulePack> {
    use base64::Engine as _;
    let rule = registry.get(&format!("{CAT_RULE_PACK}:{key}"))?;
    let payload = payload_of(rule, CAT_RULE_PACK)?;
    let decoded: RulePackPayload = match serde_json::from_str(payload) {
        Ok(p) => p,
        Err(e) => {
            warn!("failed to decode the synced rule pack ({key}): {e}");
            return None;
        }
    };
    let mut files = crate::rule_pack::archive::PackFiles::new();
    for (path, b64) in decoded.files {
        match base64::engine::general_purpose::STANDARD.decode(b64) {
            Ok(bytes) => {
                files.insert(path, bytes);
            }
            Err(e) => {
                warn!("failed to decode {path} of the synced rule pack ({key}): {e}");
                return None;
            }
        }
    }
    Some(SyncedRulePack {
        digest: decoded.digest,
        files,
        split: decoded.split,
    })
}

/// The pack in force and the canary the Main publishes, or `None` when it
/// publishes no rule pack (this node then keeps its own).
#[must_use]
pub fn synced_rule_pack(registry: &RuleRegistry) -> Option<(SyncedRulePack, Option<SyncedRulePack>)> {
    let active = synced_pack_entry(registry, "active")?;
    Some((active, synced_pack_entry(registry, "canary")))
}

// ─── Semantic policy (B05) ──────────────────────────────────────────────────────

#[derive(Serialize, Deserialize)]
struct SemanticPolicyPayload {
    version: i64,
    entries: Vec<waf_common::semantic_policy::SemanticPolicyEntry>,
}

/// The registry id of the staged semantic policy.
#[must_use]
pub fn semantic_policy_registry_id() -> String {
    format!("{CAT_SEMANTIC_POLICY}:{SET_KEY}")
}

/// Encode semantic policy `version` as one set entry.
///
/// # Errors
///
/// The `serde_json` error when an entry cannot be serialised.
pub fn semantic_policy_to_rule(
    version: i64,
    entries: &[waf_common::semantic_policy::SemanticPolicyEntry],
) -> Result<Rule, serde_json::Error> {
    let mut entries = entries.to_vec();
    entries.sort();
    Ok(payload_rule(
        CAT_SEMANTIC_POLICY,
        SET_KEY,
        format!("semantic policy v{version} ({})", entries.len()),
        canonical_json(&SemanticPolicyPayload { version, entries })?,
    ))
}

/// A synced semantic policy, with the payload that identifies it.
pub struct SyncedSemanticPolicy {
    pub payload: String,
    pub version: i64,
    pub entries: Vec<waf_common::semantic_policy::SemanticPolicyEntry>,
}

/// The synced semantic policy in `registry`, or `None` when the Main sent
/// none (this node then keeps its own).
#[must_use]
pub fn synced_semantic_policy(registry: &RuleRegistry) -> Option<SyncedSemanticPolicy> {
    let rule = registry.get(&semantic_policy_registry_id())?;
    let payload = payload_of(rule, CAT_SEMANTIC_POLICY)?;
    match serde_json::from_str::<SemanticPolicyPayload>(payload) {
        Ok(decoded) => Some(SyncedSemanticPolicy {
            payload: payload.to_owned(),
            version: decoded.version,
            entries: decoded.entries,
        }),
        Err(e) => {
            warn!("failed to decode the synced semantic policy: {e}; keeping the local policy");
            None
        }
    }
}

// ─── API policy (C02) ───────────────────────────────────────────────────────────

/// The registry id of site `host_code`'s API policy.
#[must_use]
pub fn api_policy_registry_id(host_code: &str) -> String {
    format!("{CAT_API_POLICY}:{host_code}")
}

/// Encode a site's API policy in force, with the document it names.
///
/// # Errors
///
/// The `serde_json` error when it cannot be serialised.
pub fn api_policy_to_rule(source: &crate::api_schema::SitePolicySource) -> Result<Rule, serde_json::Error> {
    Ok(payload_rule(
        CAT_API_POLICY,
        &source.host_code,
        format!("API policy v{} of {}", source.version, source.host_code),
        canonical_json(source)?,
    ))
}

/// Every synced API policy in `registry`, by host code with its payload,
/// or `None` when the Main sent none (this node then keeps its own). An
/// entry that does not decode is skipped with a warning.
#[must_use]
pub fn synced_api_policies(
    registry: &RuleRegistry,
) -> Option<BTreeMap<String, (String, crate::api_schema::SitePolicySource)>> {
    let mut out = BTreeMap::new();
    let mut any = false;
    for rule in registry.rules.values() {
        let Some(payload) = payload_of(rule, CAT_API_POLICY) else {
            continue;
        };
        any = true;
        match serde_json::from_str::<crate::api_schema::SitePolicySource>(payload) {
            Ok(source) => {
                out.insert(source.host_code.clone(), (payload.to_owned(), source));
            }
            Err(e) => warn!("failed to decode synced API policy {}: {e}", rule.id),
        }
    }
    any.then_some(out)
}

// ─── Bot patterns ───────────────────────────────────────────────────────────────

/// The registry id of the operator bot-pattern set.
#[must_use]
pub fn bot_patterns_registry_id() -> String {
    format!("{CAT_BOT_PATTERNS}:{SET_KEY}")
}

/// Encode every `bot_patterns` row (enabled or not) as one set entry.
///
/// # Errors
///
/// The `serde_json` error when a row cannot be serialised.
pub fn bot_patterns_to_rule(rows: &[BotPattern]) -> Result<Rule, serde_json::Error> {
    let mut rows = rows.to_vec();
    rows.sort_by_key(|r| r.id);
    Ok(payload_rule(
        CAT_BOT_PATTERNS,
        SET_KEY,
        format!("bot patterns ({})", rows.len()),
        canonical_json(&rows)?,
    ))
}

/// The patterns the bot checker runs for `rows`, built as a database reload
/// builds them.
///
/// Disabled rows, rows of a type it does not inspect and rows with an action
/// it cannot carry out are left out (the last two with a warning).
#[must_use]
pub fn user_bot_patterns(rows: Vec<BotPattern>) -> Vec<UserBotPattern> {
    rows.into_iter()
        .filter(|row| row.enabled)
        .filter_map(|row| {
            if row.pattern_type != BOT_PATTERN_TYPE_UA {
                warn!(
                    "ignoring bot pattern {} ({:?}): pattern_type {:?} is not inspected by the bot checker",
                    row.id, row.name, row.pattern_type
                );
                return None;
            }
            let Some(action) = BotAction::parse(&row.action) else {
                warn!(
                    "ignoring bot pattern {} ({:?}): action {:?} is not one the request path can carry out",
                    row.id, row.name, row.action
                );
                return None;
            };
            Some(UserBotPattern {
                id: row.id,
                name: row.name,
                pattern: row.pattern,
                action,
            })
        })
        .collect()
}

/// A synced bot-pattern set, with the payload that identifies it.
pub struct SyncedBotPatterns {
    pub payload: String,
    pub patterns: Vec<UserBotPattern>,
}

/// The synced bot-pattern set in `registry`, or `None` when the Main sent none.
#[must_use]
pub fn synced_bot_patterns(registry: &RuleRegistry) -> Option<SyncedBotPatterns> {
    let rule = registry.get(&bot_patterns_registry_id())?;
    let payload = payload_of(rule, CAT_BOT_PATTERNS)?;
    match serde_json::from_str::<Vec<BotPattern>>(payload) {
        Ok(rows) => Some(SyncedBotPatterns {
            payload: payload.to_owned(),
            patterns: user_bot_patterns(rows),
        }),
        Err(e) => {
            warn!("failed to decode the synced bot pattern set: {e}; keeping the local set");
            None
        }
    }
}

// ─── Certificates ───────────────────────────────────────────────────────────────

/// What a synced certificate entry carries. `Debug` is not derived: the
/// private key must never reach a log line.
#[derive(Clone, Serialize, Deserialize)]
pub struct CertificatePayload {
    /// `certificates.id`.
    pub id: String,
    pub domain: String,
    /// The PEM chain, leaf first (the stored chain already appended).
    pub cert_pem: String,
    /// The PEM private key.
    pub key_pem: String,
    /// Whether an operator explicitly pinned this certificate as preferred.
    #[serde(default)]
    pub pinned: bool,
}

impl std::fmt::Debug for CertificatePayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertificatePayload")
            .field("id", &self.id)
            .field("domain", &self.domain)
            .field("key_pem", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// The registry id of certificate row `id`.
#[must_use]
pub fn certificate_registry_id(id: &str) -> String {
    format!("{CAT_CERTIFICATE}:{id}")
}

/// Encode a `certificates` row that the TLS listeners would serve: an active
/// row with a certificate and a key. `None` for any other row, which is not
/// synced (a worker serves the same rows its Main serves).
#[must_use]
pub fn certificate_to_rule(row: &Certificate) -> Option<Rule> {
    if row.status != "active" {
        return None;
    }
    let (Some(cert_pem), Some(key_pem)) = (row.cert_pem.as_ref(), row.key_pem.as_ref()) else {
        return None;
    };
    let cert_pem = match row.chain_pem.as_deref() {
        Some(chain) if !chain.trim().is_empty() => format!("{}\n{}", cert_pem.trim_end(), chain.trim_start()),
        _ => cert_pem.clone(),
    };
    let payload = CertificatePayload {
        id: row.id.to_string(),
        domain: row.domain.clone(),
        cert_pem,
        key_pem: key_pem.clone(),
        pinned: row.pinned_active,
    };
    match canonical_json(&payload) {
        Ok(json) => Some(payload_rule(
            CAT_CERTIFICATE,
            &payload.id,
            format!("certificate {}", row.domain),
            json,
        )),
        Err(e) => {
            warn!("failed to encode certificate {} for cluster sync: {e}", row.id);
            None
        }
    }
}

/// Every synced certificate in `registry`, ordered by row id.
#[must_use]
pub fn synced_certificates(registry: &RuleRegistry) -> Vec<CertificatePayload> {
    let mut certs: Vec<CertificatePayload> = registry
        .rules
        .values()
        .filter_map(|rule| {
            let payload = payload_of(rule, CAT_CERTIFICATE)?;
            match serde_json::from_str::<CertificatePayload>(payload) {
                Ok(cert) => Some(cert),
                Err(e) => {
                    warn!("failed to decode synced certificate {}: {e}", rule.id);
                    None
                }
            }
        })
        .collect();
    certs.sort_by(|a, b| a.id.cmp(&b.id));
    certs
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn override_row(id: i32, rule_id: &str, enabled: Option<bool>) -> RuleOverride {
        RuleOverride {
            id,
            rule_id: rule_id.to_owned(),
            host_id: None,
            host_code: None,
            enabled,
            action_override: None,
            note: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn bot_row(id: i32, pattern: &str, enabled: bool) -> BotPattern {
        BotPattern {
            id,
            name: format!("bot {id}"),
            pattern: pattern.to_owned(),
            pattern_type: "ua".to_owned(),
            action: "block".to_owned(),
            description: None,
            enabled,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn registry_with(rules: Vec<Rule>) -> RuleRegistry {
        let mut registry = RuleRegistry::new();
        for rule in rules {
            registry.insert(rule);
        }
        registry
    }

    #[test]
    fn every_kind_round_trips_its_name_and_categories() {
        for kind in PolicyKind::ALL {
            assert_eq!(PolicyKind::parse(kind.as_str()), Some(kind));
        }
        assert_eq!(PolicyKind::of_category(CAT_ALLOW_IP), Some(PolicyKind::IpLists));
        assert_eq!(
            PolicyKind::of_registry_id(&site_registry_id("abc")),
            Some(PolicyKind::Sites)
        );
        assert_eq!(kind_name_of_registry_id("sqli-777"), OTHER_KIND);
        assert!(!PolicyKind::Certificates.keeps_history());
        assert!(!PolicyKind::SemanticConfig.is_stored());
    }

    #[test]
    fn the_digest_ignores_order_and_metadata_map_order() {
        let a = rule_overrides_to_rule(&[override_row(1, "942100", Some(false))]).expect("encode");
        let b = site_to_rule(&HostConfig {
            code: "s1".to_owned(),
            host: "shop.test".to_owned(),
            ..HostConfig::default()
        })
        .expect("encode");
        let one = policy_digest([&a, &b]);
        let two = policy_digest([&b, &a]);
        assert_eq!(one, two);
        assert_ne!(one, policy_digest([&a]));
        assert_eq!(policy_digest([]), policy_digest(Vec::<&Rule>::new()));
    }

    #[test]
    fn digests_cover_every_kind_and_skip_unclaimed_entries() {
        let registry = registry_with(vec![
            bot_patterns_to_rule(&[bot_row(1, "(?i)evil", true)]).expect("encode"),
        ]);
        let digests = policy_digests(&registry);
        assert_eq!(digests.len(), PolicyKind::ALL.len());
        assert_ne!(digests["bot_patterns"], digests["rule_overrides"]);
        assert_eq!(digests["rule_overrides"], policy_digest([]));
    }

    #[test]
    fn override_and_bot_sets_decode_as_a_reload_builds_them() {
        let registry = registry_with(vec![
            rule_overrides_to_rule(&[
                override_row(2, "942100", Some(false)),
                override_row(1, "941100", Some(true)),
            ])
            .expect("encode"),
            bot_patterns_to_rule(&[bot_row(1, "(?i)evil", true), bot_row(2, "(?i)off", false)]).expect("encode"),
        ]);
        let overrides = synced_overrides(&registry).expect("override set");
        assert_eq!(overrides.specs.len(), 2);
        assert_eq!(overrides.specs[0].rule_id, "941100", "rows are ordered by id");
        assert_eq!(overrides.specs[1].state, RuleState::Disabled);
        let bots = synced_bot_patterns(&registry).expect("bot set");
        assert_eq!(bots.patterns.len(), 1, "a disabled row is not run");
        assert!(synced_overrides(&RuleRegistry::new()).is_none());
    }

    #[test]
    fn sites_and_certificates_round_trip() {
        let site = HostConfig {
            code: "s1".to_owned(),
            host: "shop.test".to_owned(),
            port: 443,
            ..HostConfig::default()
        };
        let cert = Certificate {
            id: uuid::Uuid::new_v4(),
            host_code: "s1".to_owned(),
            domain: "shop.test".to_owned(),
            cert_pem: Some("CERT".to_owned()),
            key_pem: Some("KEY".to_owned()),
            chain_pem: Some("CHAIN".to_owned()),
            issuer: None,
            subject: None,
            not_before: None,
            not_after: None,
            auto_renew: false,
            acme_account: None,
            status: "active".to_owned(),
            pinned_active: false,
            error_msg: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let mut pending = cert.clone();
        pending.status = "pending".to_owned();
        assert!(certificate_to_rule(&pending).is_none(), "only served rows are synced");
        let registry = registry_with(vec![
            site_to_rule(&site).expect("encode"),
            certificate_to_rule(&cert).expect("active row"),
        ]);
        let sites = synced_sites(&registry);
        assert_eq!(sites["s1"].1.port, 443);
        let certs = synced_certificates(&registry);
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].cert_pem, "CERT\nCHAIN");
        assert!(!format!("{:?}", certs[0]).contains("KEY"), "Debug never shows the key");
    }
}
