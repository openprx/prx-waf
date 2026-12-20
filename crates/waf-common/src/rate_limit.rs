//! Per-site rate-limit policies (B06).
//!
//! What a site declares, in the config file (`[hosts.rate_limit]`), in the
//! database (`hosts.rate_limit_json`, written by
//! `PUT /api/rate-limits/{host_code}`) and in the admin UI.
//!
//! A policy limits the requests that match one route template, counted per
//! client address or per verified identity, with its own token bucket. The
//! engine compiles and enforces these (`waf_engine::checks::rate_limit`),
//! which is also where they are validated.
//!
//! Counters are kept per node: a cluster has no global quota. A client whose
//! requests are spread over `n` nodes can reach `n` times a policy's limit
//! (`waf_common::features`, `cluster_rate_limit_quota`).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Most policies one site may declare; bounds the per-request match cost.
pub const MAX_POLICIES_PER_SITE: usize = 64;
/// Keys a policy tracks when it does not say.
pub const DEFAULT_MAX_KEYS: usize = 10_000;
/// Most keys a policy may track.
pub const MAX_KEYS_LIMIT: usize = 1_000_000;
/// Most API keys one site may list.
pub const MAX_API_KEYS: usize = 1024;
/// What the admin API answers in place of a stored secret, and what a write
/// sends back to keep the stored one.
pub const SECRET_MASK: &str = "********";

/// One site's rate-limit policies and the identities they may key on.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policies: Vec<RateLimitPolicy>,
    #[serde(default, skip_serializing_if = "RateLimitIdentity::is_empty")]
    pub identity: RateLimitIdentity,
}

impl RateLimitConfig {
    /// Whether the site declares nothing.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.policies.is_empty() && self.identity.is_empty()
    }

    /// This config with every secret replaced by [`SECRET_MASK`]: the HMAC
    /// secret for API keys and an HMAC (`HS*`) JWT key. Public keys and the
    /// SHA-256 digests of API keys are kept.
    #[must_use]
    pub fn masked(&self) -> Self {
        let mut out = self.clone();
        if out.identity.api_key_hmac_secret.is_some() {
            out.identity.api_key_hmac_secret = Some(SECRET_MASK.to_owned());
        }
        if let Some(jwt) = out.identity.jwt.as_mut()
            && jwt.is_hmac()
        {
            SECRET_MASK.clone_into(&mut jwt.key);
        }
        for key in &mut out.identity.api_keys {
            key.key = None;
        }
        out
    }

    /// Put the secrets of `stored` back where this config (an admin write)
    /// sends [`SECRET_MASK`], and replace every plaintext API key with its
    /// SHA-256 digest, so a plaintext key is never stored.
    ///
    /// # Errors
    ///
    /// When a masked secret has no stored value to keep.
    pub fn resolve_for_storage(&mut self, stored: &Self) -> Result<(), String> {
        if self.identity.api_key_hmac_secret.as_deref() == Some(SECRET_MASK) {
            self.identity
                .api_key_hmac_secret
                .clone_from(&stored.identity.api_key_hmac_secret);
            if self.identity.api_key_hmac_secret.is_none() {
                return Err("identity.api_key_hmac_secret is masked but no secret is stored".to_owned());
            }
        }
        if let Some(jwt) = self.identity.jwt.as_mut()
            && jwt.key == SECRET_MASK
        {
            match stored.identity.jwt.as_ref() {
                Some(previous) if previous.is_hmac() => jwt.key.clone_from(&previous.key),
                _ => return Err("identity.jwt.key is masked but no HMAC key is stored".to_owned()),
            }
        }
        for key in &mut self.identity.api_keys {
            if let Some(plain) = key.key.take() {
                key.sha256 = api_key_digest(&plain);
            }
        }
        Ok(())
    }
}

/// The SHA-256 digest of an API key, as `api_keys[].sha256` stores it
/// (lowercase hex).
#[must_use]
pub fn api_key_digest(key: &str) -> String {
    hex_lower(&Sha256::digest(key.trim().as_bytes()))
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// One rate-limit policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitPolicy {
    /// Unique within the site; names the policy in events and the UI.
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// HTTP methods the policy applies to; empty means every method.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    /// Route template: `/` separated segments, a `{name}` segment matches any
    /// one segment, and a final `*` segment matches any rest of the path
    /// (a prefix, the empty rest included).
    pub path: String,
    /// What the requests are counted per.
    #[serde(default)]
    pub key: RateLimitKeyBy,
    /// Requests allowed per window, refilled continuously.
    pub requests: u32,
    /// The window, in seconds.
    #[serde(default = "default_window_secs")]
    pub window_secs: u32,
    /// Bucket capacity: requests that may arrive at once. Defaults to
    /// `requests`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst: Option<u32>,
    /// Token cost consumed per matching request (default 1, `1..=1000`).
    #[serde(default = "default_cost")]
    pub cost: u32,
    /// Explicit evaluation priority (lower runs first, overriding route
    /// specificity when set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<i32>,
    /// Behaviour when `key = "identity"` and the request carries no verified
    /// identity (default: fall back to client IP bucket).
    #[serde(default)]
    pub missing_identity_fallback: MissingIdentityFallback,
    /// Optional idle TTL (seconds) after which a tracked key may be expired.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_ttl_secs: Option<u64>,
    /// Counting scope: `node` (local bucket) or `cluster` (global coordinated
    /// budget across cluster nodes).
    #[serde(default)]
    pub scope: QuotaScope,
    /// Consistency mode for `scope = "cluster"` policies.
    #[serde(default)]
    pub consistency: QuotaConsistency,
    /// Behaviour when `scope = "cluster"` cannot reach the quota coordinator.
    #[serde(default)]
    pub degraded_policy: QuotaDegradedPolicy,
    /// What happens to a request over the limit.
    #[serde(default)]
    pub action: RateLimitAction,
    /// Most keys (clients or identities) tracked at once; the least recently
    /// active are evicted past it. Defaults to [`DEFAULT_MAX_KEYS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_keys: Option<usize>,
}

const fn default_cost() -> u32 {
    1
}

/// What happens when an identity-keyed policy sees a request without a verified
/// identity.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MissingIdentityFallback {
    /// Count the request in a per-client-IP bucket (default).
    #[default]
    Ip,
    /// Immediately trigger the policy's action (`block` or `log`).
    Reject,
    /// Skip this policy for unauthenticated requests.
    Skip,
}

/// Whether a policy's budget is counted per node or shared across the cluster.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaScope {
    #[default]
    Node,
    Cluster,
}

/// Consistency mode for cluster-scoped rate-limit quotas.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaConsistency {
    /// Every request deducts from the authoritative coordinator before allowing.
    #[default]
    Strict,
    /// Bounded local lease with periodic reconciliation.
    BoundedEventual,
}

/// Fallback behaviour for cluster-scoped quotas when the coordinator is
/// unreachable or partitioned.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaDegradedPolicy {
    /// Enforce a local share `max(1, limit / active_nodes)` so partitions
    /// never amplify the global budget.
    #[default]
    PartitionShare,
    /// Deny requests until the coordinator is reachable again.
    FailClosed,
    /// Allow requests while recording degraded-allow counters.
    FailOpen,
}

/// Request sent to a cluster quota coordinator for one matching HTTP request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterQuotaRequest {
    pub req_id: String,
    pub host_code: String,
    pub policy_name: String,
    pub key: String,
    pub cost: u32,
    pub requests: u32,
    pub window_secs: u32,
    pub burst: u32,
    pub consistency: QuotaConsistency,
    pub degraded_policy: QuotaDegradedPolicy,
}

/// Decision returned by the cluster quota coordinator (or degraded fallback).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterQuotaDecision {
    pub req_id: String,
    pub allowed: bool,
    pub remaining: u32,
    pub reset_secs: u32,
    pub term: u64,
    pub degraded: bool,
    pub idempotent_replay: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Operational statistics reported by `GET /api/cluster/quotas`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterQuotaStats {
    pub mode: String,
    pub node_id: String,
    pub is_coordinator: bool,
    pub term: u64,
    pub active_nodes: u32,
    pub buckets_tracked: usize,
    pub idempotency_entries: usize,
    pub coordinator_requests: u64,
    pub coordinator_allows: u64,
    pub coordinator_denies: u64,
    pub idempotent_replays: u64,
    pub degraded_fallbacks: u64,
    pub degraded_allows: u64,
    pub degraded_denies: u64,
    pub rpc_errors: u64,
}

/// What a policy counts requests per.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RateLimitKeyBy {
    /// The client address (IPv4, or the IPv6 `/64`).
    #[default]
    Ip,
    /// The verified identity of the request (API key or JWT subject); a
    /// request without a verified identity is counted per client address.
    Identity,
}

/// What happens to a request over a policy's limit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RateLimitAction {
    /// Refused with `429`.
    #[default]
    Block,
    /// Logged as a security event and let through.
    Log,
}

/// How a request proves an identity.
///
/// Nothing here trusts a header as such: an API key counts only when it is listed (by digest) or carries a valid
/// HMAC, and a JWT only when its signature verifies with the configured key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitIdentity {
    /// Request header carrying the API key (e.g. `x-api-key`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_header: Option<String>,
    /// Accepted API keys, each with the id it is counted under.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub api_keys: Vec<ApiKeyEntry>,
    /// Secret for signed API keys of the form `<id>.<hex HMAC-SHA256(secret,
    /// id)>`; the key is counted under `<id>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_hmac_secret: Option<String>,
    /// JWT bearer tokens, counted under their `sub` claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwt: Option<JwtIdentity>,
}

impl RateLimitIdentity {
    /// Whether no identity source is configured.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.api_key_header.is_none()
            && self.api_keys.is_empty()
            && self.api_key_hmac_secret.is_none()
            && self.jwt.is_none()
    }
}

/// One accepted API key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiKeyEntry {
    /// What requests with this key are counted under.
    pub id: String,
    /// Lowercase hex SHA-256 of the key.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    /// The key itself, accepted on input only: the admin API stores its
    /// digest instead, and a config file may give either.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

/// JWT verification for identity keying.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwtIdentity {
    /// Header carrying the token; `authorization` takes a `Bearer` token.
    #[serde(default = "default_jwt_header")]
    pub header: String,
    /// `HS256`, `HS384`, `HS512`, `RS256`, `RS384`, `RS512`, `PS256`,
    /// `PS384`, `PS512`, `ES256`, `ES384` or `EdDSA`.
    pub algorithm: String,
    /// The HMAC secret (`HS*`), or the public key as a JWK (a JSON object, as
    /// an identity provider's JWKS lists it) for the other algorithms.
    pub key: String,
    /// Required `iss`, when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Required `aud`, when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
}

impl JwtIdentity {
    /// Whether the key is a shared secret.
    #[must_use]
    pub fn is_hmac(&self) -> bool {
        self.algorithm.starts_with("HS")
    }
}

const fn default_true() -> bool {
    true
}

const fn default_window_secs() -> u32 {
    60
}

fn default_jwt_header() -> String {
    "authorization".to_owned()
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn with_secrets() -> RateLimitConfig {
        RateLimitConfig {
            policies: Vec::new(),
            identity: RateLimitIdentity {
                api_key_header: Some("x-api-key".to_owned()),
                api_keys: vec![ApiKeyEntry {
                    id: "partner".to_owned(),
                    sha256: String::new(),
                    key: Some("k-123".to_owned()),
                }],
                api_key_hmac_secret: Some("hmac-secret-0123456789".to_owned()),
                jwt: Some(JwtIdentity {
                    header: default_jwt_header(),
                    algorithm: "HS256".to_owned(),
                    key: "jwt-secret-0123456789".to_owned(),
                    issuer: None,
                    audience: None,
                }),
            },
        }
    }

    #[test]
    fn storage_hashes_plain_keys_and_masking_hides_secrets() {
        let mut cfg = with_secrets();
        cfg.resolve_for_storage(&RateLimitConfig::default()).expect("resolve");
        let key = &cfg.identity.api_keys[0];
        assert_eq!(key.key, None, "the plaintext key is not kept");
        assert_eq!(key.sha256, api_key_digest("k-123"));
        assert_eq!(key.sha256.len(), 64);

        let masked = cfg.masked();
        assert_eq!(masked.identity.api_key_hmac_secret.as_deref(), Some(SECRET_MASK));
        assert_eq!(masked.identity.jwt.as_ref().map(|j| j.key.as_str()), Some(SECRET_MASK));
        let text = serde_json::to_string(&masked).expect("json");
        assert!(!text.contains("hmac-secret") && !text.contains("jwt-secret"), "{text}");

        // Writing the masked config back keeps the stored secrets.
        let mut write = masked;
        write.resolve_for_storage(&cfg).expect("keep");
        assert_eq!(write, cfg);
        // A mask with nothing stored is refused.
        assert!(cfg.masked().resolve_for_storage(&RateLimitConfig::default()).is_err());
    }

    #[test]
    fn a_public_jwt_key_is_not_masked() {
        let mut cfg = with_secrets();
        if let Some(jwt) = cfg.identity.jwt.as_mut() {
            "RS256".clone_into(&mut jwt.algorithm);
            r#"{"kty":"RSA","n":"AQAB","e":"AQAB"}"#.clone_into(&mut jwt.key);
        }
        assert_eq!(
            cfg.masked().identity.jwt.map(|j| j.key),
            Some(r#"{"kty":"RSA","n":"AQAB","e":"AQAB"}"#.to_owned())
        );
    }

    #[test]
    fn a_config_file_host_carries_policies_and_refuses_typos() {
        let text = r#"
host = "shop.example"
port = 80
remote_host = "127.0.0.1"
remote_port = 8080

[[rate_limit.policies]]
name = "login"
path = "/account/login"
methods = ["POST"]
requests = 5

[[rate_limit.policies]]
name = "api"
path = "/api/{version}/*"
key = "identity"
requests = 600

[rate_limit.identity]
api_key_header = "x-api-key"
api_keys = [ { id = "partner-a", sha256 = "00" } ]
"#;
        let entry: crate::config::HostEntry = toml::from_str(text).expect("host entry");
        let site = entry.runtime_config("cfg-1".to_owned());
        assert_eq!(site.rate_limit.policies.len(), 2);
        assert_eq!(site.rate_limit.policies[1].key, RateLimitKeyBy::Identity);
        let typo = text.replace("requests = 5", "request = 5");
        assert!(toml::from_str::<crate::config::HostEntry>(&typo).is_err());
    }

    #[test]
    fn defaults_read_from_a_minimal_policy() {
        let p: RateLimitPolicy = toml::from_str("name = \"login\"\npath = \"/login\"\nrequests = 5\n").expect("toml");
        assert!(p.enabled);
        assert_eq!(p.window_secs, 60);
        assert_eq!(p.key, RateLimitKeyBy::Ip);
        assert_eq!(p.action, RateLimitAction::Block);
        assert!(RateLimitConfig::default().is_empty());
    }
}
