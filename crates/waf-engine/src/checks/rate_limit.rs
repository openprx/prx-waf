//! Rate-limit policies per route template and verified identity (B06).
//!
//! A site declares policies in [`RateLimitConfig`] (`HostConfig::rate_limit`).
//! Each policy has its own token bucket per key, a burst, a window and an
//! action. This check runs once per request, in the header phase, after the
//! site-wide CC bucket ([`super::CcCheck`]).
//!
//! # Matching and precedence
//!
//! The request path is normalised first ([`normalise_path`]): percent-decoded,
//! `;` parameters dropped, empty and `.` segments dropped, `..` resolved.
//! Literal segments compare ASCII case-insensitively. Normalising and folding
//! case can only make a policy match more requests, never fewer, so spelling
//! a path differently does not escape a limit.
//!
//! When several policies match, **only the most specific one counts the
//! request**. Specificity, compared in this order:
//!
//! 1. an exact template (no final `*`) before a prefix template;
//! 2. more literal segments before fewer;
//! 3. more segments before fewer;
//! 4. a policy naming methods before one for every method;
//! 5. the policy declared first.
//!
//! # Keys
//!
//! `key = "ip"` counts per client address (IPv4, or the IPv6 `/64`).
//! `key = "identity"` counts per verified identity: an API key listed by
//! digest or carrying a valid HMAC, or the `sub` of a JWT whose signature
//! verifies with the configured key. A request with no verified identity, a
//! wrong key or an invalid token included, is counted per client address, so
//! sending a made-up identity never earns a fresh bucket.
//!
//! # Bounds
//!
//! Memory: each policy tracks at most `max_keys` keys; past that the least
//! recently active key is evicted (second chance over its queue, preferring
//! keys whose bucket has refilled and so carries no state), counted as
//! `prxwaf_budget_events_total{subsystem="rate_limit", limit="key_evicted"}`.
//! Cost per request: at most [`MAX_POLICIES_PER_SITE`] template matches over a
//! path of at most [`MAX_PATH_SEGMENTS`] segments, and at most one identity
//! verification (only for an identity-keyed policy), on a header of at most
//! [`MAX_TOKEN_BYTES`].
//!
//! Counters are per node; a cluster has no global quota.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use dashmap::DashMap;
use hmac::{Hmac, KeyInit, Mac};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use parking_lot::Mutex;
use serde::Serialize;
use sha2::{Digest, Sha256};
use tracing::error;
use waf_common::metrics::{self, BudgetEvent};
use waf_common::net::RateLimitKey;
use waf_common::rate_limit::{
    ClusterQuotaDecision, ClusterQuotaRequest, ClusterQuotaStats, DEFAULT_MAX_KEYS, MAX_API_KEYS, MAX_KEYS_LIMIT,
    MAX_POLICIES_PER_SITE, MissingIdentityFallback, QuotaConsistency, QuotaDegradedPolicy, QuotaScope, RateLimitAction,
    RateLimitConfig, RateLimitIdentity, RateLimitKeyBy, RateLimitPolicy,
};
use waf_common::{DetectionResult, HostConfig, Phase, RequestCtx};

/// Distributed quota backend implemented by `waf-cluster` for `scope = "cluster"`
/// rate-limit policies.
#[async_trait]
pub trait ClusterQuotaBackend: Send + Sync {
    async fn acquire(&self, req: ClusterQuotaRequest) -> ClusterQuotaDecision;
    fn stats(&self) -> ClusterQuotaStats;
}

/// Rule id of a request refused or logged by a rate-limit policy.
pub const RULE_ID: &str = "RL-001";
/// Path segments a template is matched against; the rest is ignored (a
/// prefix template still matches).
pub const MAX_PATH_SEGMENTS: usize = 64;
/// Segments a template may have.
pub const MAX_TEMPLATE_SEGMENTS: usize = 32;
/// Longest API key or JWT considered; a longer one is not verified.
pub const MAX_TOKEN_BYTES: usize = 8192;
/// Longest identity id kept (API key id or JWT `sub`).
const MAX_IDENTITY_BYTES: usize = 256;
/// Keys looked at before the eviction takes the oldest regardless.
const SECOND_CHANCES: usize = 8;

type HmacSha256 = Hmac<Sha256>;

// ─── Templates ────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    /// Compared ASCII case-insensitively; stored lowercase.
    Literal(String),
    /// `{name}`: any one segment.
    Param,
}

/// A parsed route template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathTemplate {
    segments: Vec<Segment>,
    prefix: bool,
}

impl PathTemplate {
    /// Parse `/a/{id}/b` or `/a/*`.
    ///
    /// # Errors
    ///
    /// When the template does not start with `/`, has more than
    /// [`MAX_TEMPLATE_SEGMENTS`] segments, an empty or malformed `{}` segment,
    /// or a `*` anywhere but as the whole last segment.
    pub fn parse(template: &str) -> Result<Self, String> {
        let Some(rest) = template.strip_prefix('/') else {
            return Err(format!("path {template:?} must start with '/'"));
        };
        let mut parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        let prefix = parts.last() == Some(&"*");
        if prefix {
            parts.pop();
        }
        if parts.len() > MAX_TEMPLATE_SEGMENTS {
            return Err(format!(
                "path {template:?} has more than {MAX_TEMPLATE_SEGMENTS} segments"
            ));
        }
        let mut segments = Vec::with_capacity(parts.len());
        for part in parts {
            if part.contains('*') {
                return Err(format!(
                    "path {template:?}: '*' is allowed only as the whole last segment"
                ));
            }
            if let Some(name) = part.strip_prefix('{') {
                let Some(name) = name.strip_suffix('}') else {
                    return Err(format!(
                        "path {template:?}: segment {part:?} opens '{{' without closing it"
                    ));
                };
                if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    return Err(format!(
                        "path {template:?}: parameter {part:?} needs a name of letters, digits or '_'"
                    ));
                }
                segments.push(Segment::Param);
            } else if part.contains('{') || part.contains('}') {
                return Err(format!(
                    "path {template:?}: a parameter must be a whole segment, got {part:?}"
                ));
            } else {
                segments.push(Segment::Literal(normalise_segment(part).to_ascii_lowercase()));
            }
        }
        Ok(Self { segments, prefix })
    }

    /// Whether the normalised path `segments` matches.
    fn matches(&self, segments: &[String]) -> bool {
        if segments.len() < self.segments.len() || (!self.prefix && segments.len() != self.segments.len()) {
            return false;
        }
        self.segments.iter().zip(segments).all(|(t, s)| match t {
            Segment::Param => true,
            Segment::Literal(lit) => lit.eq_ignore_ascii_case(s),
        })
    }

    /// Sort key, greater = more specific (see the module docs).
    fn specificity(&self) -> (bool, usize, usize) {
        let literals = self
            .segments
            .iter()
            .filter(|s| matches!(s, Segment::Literal(_)))
            .count();
        (!self.prefix, literals, self.segments.len())
    }
}

/// Percent-decode one segment (invalid escapes are kept as written).
fn normalise_segment(segment: &str) -> String {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'%'
            && let (Some(hi), Some(lo)) = (
                bytes.get(i + 1).and_then(|c| char::from(*c).to_digit(16)),
                bytes.get(i + 2).and_then(|c| char::from(*c).to_digit(16)),
            )
        {
            // Two hex digits are at most 0xff.
            out.push(u8::try_from(hi * 16 + lo).unwrap_or(b'%'));
            i += 3;
            continue;
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The path as policies see it.
///
/// Split on `/` (an encoded `%2F` included, since it is decoded first), each
/// segment percent-decoded with any `;`
/// parameters dropped, empty and `.` segments dropped and `..` resolved; at
/// most [`MAX_PATH_SEGMENTS`] segments.
#[must_use]
pub fn normalise_path(path: &str) -> Vec<String> {
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let decoded = normalise_segment(path);
    let mut out: Vec<String> = Vec::new();
    for raw in decoded.split(['/', '\\']) {
        let segment = raw.split(';').next().unwrap_or_default();
        match segment {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => {
                if out.len() == MAX_PATH_SEGMENTS {
                    break;
                }
                out.push(s.to_owned());
            }
        }
    }
    out
}

// ─── Buckets ──────────────────────────────────────────────────────────────────

/// What a policy counts a request under.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum LimitKey {
    Client(RateLimitKey),
    Identity(String),
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn refill(&mut self, rate: f64, burst: f64, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = elapsed.mul_add(rate, self.tokens).min(burst);
        self.last = now;
    }

    fn take_cost(&mut self, cost: f64, rate: f64, burst: f64, now: Instant) -> (bool, u32, u32) {
        self.refill(rate, burst, now);
        if self.tokens >= cost {
            self.tokens -= cost;
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let remaining = self.tokens.floor().max(0.0) as u32;
            let deficit = (burst - self.tokens).max(0.0);
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let reset_secs = if rate > 0.0 { (deficit / rate).ceil() as u32 } else { 0 };
            (true, remaining, reset_secs)
        } else {
            let needed = (cost - self.tokens).max(0.0);
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let retry_after = if rate > 0.0 {
                (needed / rate).ceil().max(1.0) as u32
            } else {
                1
            };
            (false, 0, retry_after)
        }
    }

    fn is_expired(&self, ttl: Option<Duration>, now: Instant) -> bool {
        ttl.is_some_and(|d| now.saturating_duration_since(self.last) >= d)
    }

    /// Whether the bucket would be full by `now`: it then carries no state
    /// and dropping it changes nothing.
    fn is_refilled(&self, rate: f64, burst: f64, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        elapsed.mul_add(rate, self.tokens) >= burst
    }
}

/// The buckets of one policy, at most `cap` of them.
struct KeyTable {
    cap: usize,
    ttl: Option<Duration>,
    buckets: DashMap<LimitKey, Bucket>,
    /// Keys in insertion order (second chance on eviction). Taken only when a
    /// key is new, never on the path of a known key.
    order: Mutex<VecDeque<LimitKey>>,
    evictions: AtomicU64,
}

impl KeyTable {
    fn new(cap: usize, ttl: Option<Duration>) -> Self {
        Self {
            cap,
            ttl,
            buckets: DashMap::new(),
            order: Mutex::new(VecDeque::new()),
            evictions: AtomicU64::new(0),
        }
    }

    /// Spend `cost` tokens of `key`; returns `(allowed, remaining, reset_or_retry_secs)`.
    fn take_cost(&self, key: LimitKey, cost: f64, rate: f64, burst: f64, now: Instant) -> (bool, u32, u32) {
        if let Some(mut bucket) = self.buckets.get_mut(&key) {
            if bucket.is_expired(self.ttl, now) {
                bucket.tokens = burst;
                bucket.last = now;
            }
            return bucket.take_cost(cost, rate, burst, now);
        }
        let mut order = self.order.lock();
        // Another thread may have inserted it meanwhile.
        if let Some(mut bucket) = self.buckets.get_mut(&key) {
            if bucket.is_expired(self.ttl, now) {
                bucket.tokens = burst;
                bucket.last = now;
            }
            return bucket.take_cost(cost, rate, burst, now);
        }
        while self.buckets.len() >= self.cap {
            if !self.evict_one(&mut order, rate, burst, now) {
                break;
            }
        }
        let mut bucket = Bucket {
            tokens: burst,
            last: now,
        };
        let result = bucket.take_cost(cost, rate, burst, now);
        self.buckets.insert(key.clone(), bucket);
        order.push_back(key);
        result
    }

    fn peek_remaining(&self, key: &LimitKey, rate: f64, burst: f64, now: Instant) -> u32 {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let full = burst.floor().max(0.0) as u32;
        let Some(bucket) = self.buckets.get(key) else {
            return full;
        };
        if bucket.is_expired(self.ttl, now) {
            return full;
        }
        let elapsed = now.saturating_duration_since(bucket.last).as_secs_f64();
        let current = elapsed.mul_add(rate, bucket.tokens).min(burst);
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        {
            current.floor().max(0.0) as u32
        }
    }

    /// Evict one key: the first refilled or TTL-expired one among the next
    /// [`SECOND_CHANCES`], others going to the back of the queue, else the
    /// oldest. `false` when the queue is empty.
    fn evict_one(&self, order: &mut VecDeque<LimitKey>, rate: f64, burst: f64, now: Instant) -> bool {
        for _ in 0..SECOND_CHANCES {
            let Some(key) = order.pop_front() else {
                return false;
            };
            let evictable = self
                .buckets
                .get(&key)
                .map(|b| b.is_expired(self.ttl, now) || b.is_refilled(rate, burst, now));
            match evictable {
                // Not tracked any more: nothing to evict for it.
                None => {}
                Some(true) => {
                    self.remove(&key);
                    return true;
                }
                Some(false) => order.push_back(key),
            }
        }
        order.pop_front().is_some_and(|key| {
            self.remove(&key);
            true
        })
    }

    fn remove(&self, key: &LimitKey) {
        if self.buckets.remove(key).is_some() {
            self.evictions.fetch_add(1, Ordering::Relaxed);
            metrics::record_budget_event(BudgetEvent::RateLimitKeyEvicted);
        }
    }
}

// ─── Identity ─────────────────────────────────────────────────────────────────

struct JwtVerifier {
    header: String,
    key: DecodingKey,
    validation: Validation,
}

#[derive(serde::Deserialize)]
struct SubjectClaims {
    sub: String,
}

/// Verifies the identity a request claims; never trusts a header as such.
struct IdentityVerifier {
    api_key_header: Option<String>,
    /// SHA-256 of each accepted key → its id.
    api_keys: HashMap<[u8; 32], String>,
    hmac_secret: Option<Vec<u8>>,
    jwt: Option<JwtVerifier>,
}

impl IdentityVerifier {
    fn compile(cfg: &RateLimitIdentity) -> Result<Self, String> {
        let api_key_header = cfg
            .api_key_header
            .as_deref()
            .map(str::trim)
            .map(str::to_ascii_lowercase);
        if let Some(header) = &api_key_header
            && !is_header_name(header)
        {
            return Err(format!("identity.api_key_header {header:?} is not a header name"));
        }
        if (!cfg.api_keys.is_empty() || cfg.api_key_hmac_secret.is_some()) && api_key_header.is_none() {
            return Err("identity.api_keys and identity.api_key_hmac_secret need identity.api_key_header".to_owned());
        }
        if cfg.api_keys.len() > MAX_API_KEYS {
            return Err(format!("identity.api_keys lists more than {MAX_API_KEYS} keys"));
        }
        let mut api_keys = HashMap::with_capacity(cfg.api_keys.len());
        for entry in &cfg.api_keys {
            if !is_identity_id(&entry.id) {
                return Err(format!(
                    "identity.api_keys: id {:?} must be 1 to 128 letters, digits, '.', '_' or '-'",
                    entry.id
                ));
            }
            let digest = match (&entry.key, entry.sha256.as_str()) {
                (Some(key), _) => Sha256::digest(key.trim().as_bytes()).into(),
                (None, hex_digest) => {
                    let bytes = hex::decode(hex_digest).ok().and_then(|b| <[u8; 32]>::try_from(b).ok());
                    bytes.ok_or_else(|| {
                        format!(
                            "identity.api_keys: key {:?} needs sha256 (64 hex digits) or key",
                            entry.id
                        )
                    })?
                }
            };
            if api_keys.insert(digest, entry.id.clone()).is_some() {
                return Err(format!("identity.api_keys: key {:?} repeats another key", entry.id));
            }
        }
        let hmac_secret = match cfg.api_key_hmac_secret.as_deref() {
            Some(secret) if secret.len() < 16 => {
                return Err("identity.api_key_hmac_secret must be at least 16 bytes".to_owned());
            }
            Some(secret) => Some(secret.as_bytes().to_vec()),
            None => None,
        };
        let jwt = cfg.jwt.as_ref().map(compile_jwt).transpose()?;
        Ok(Self {
            api_key_header,
            api_keys,
            hmac_secret,
            jwt,
        })
    }

    const fn is_configured(&self) -> bool {
        self.api_key_header.is_some() || self.jwt.is_some()
    }

    /// The verified identity of `ctx`, or `None`.
    fn verify(&self, ctx: &RequestCtx) -> Option<String> {
        if let Some(header) = &self.api_key_header
            && let Some(value) = ctx.headers.get(header)
            && let Some(id) = self.verify_api_key(value.trim())
        {
            return Some(id);
        }
        let jwt = self.jwt.as_ref()?;
        let value = ctx.headers.get(&jwt.header)?.trim();
        let token = if jwt.header == "authorization" {
            let (scheme, token) = value.split_once(' ')?;
            if !scheme.eq_ignore_ascii_case("bearer") {
                return None;
            }
            token.trim()
        } else {
            value
        };
        if token.is_empty() || token.len() > MAX_TOKEN_BYTES {
            return None;
        }
        let data = jsonwebtoken::decode::<SubjectClaims>(token, &jwt.key, &jwt.validation).ok()?;
        let sub = data.claims.sub;
        (!sub.is_empty() && sub.len() <= MAX_IDENTITY_BYTES).then(|| format!("sub:{sub}"))
    }

    fn verify_api_key(&self, key: &str) -> Option<String> {
        if key.is_empty() || key.len() > MAX_TOKEN_BYTES {
            return None;
        }
        let digest: [u8; 32] = Sha256::digest(key.as_bytes()).into();
        if let Some(id) = self.api_keys.get(&digest) {
            return Some(format!("key:{id}"));
        }
        let secret = self.hmac_secret.as_ref()?;
        let (id, signature) = key.rsplit_once('.')?;
        if !is_identity_id(id) {
            return None;
        }
        let signature = hex::decode(signature).ok()?;
        let mut mac = HmacSha256::new_from_slice(secret).ok()?;
        mac.update(id.as_bytes());
        // Constant-time comparison.
        mac.verify_slice(&signature).ok()?;
        Some(format!("key:{id}"))
    }
}

fn compile_jwt(cfg: &waf_common::rate_limit::JwtIdentity) -> Result<JwtVerifier, String> {
    let header = cfg.header.trim().to_ascii_lowercase();
    if !is_header_name(&header) {
        return Err(format!("identity.jwt.header {header:?} is not a header name"));
    }
    let algorithm: Algorithm = cfg.algorithm.parse().map_err(|_| {
        format!(
            "identity.jwt.algorithm {:?} is not one of HS256, HS384, HS512, RS256, RS384, RS512, PS256, PS384, \
             PS512, ES256, ES384, EdDSA",
            cfg.algorithm
        )
    })?;
    let key = if matches!(algorithm, Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512) {
        if cfg.key.len() < 16 {
            return Err("identity.jwt.key must be at least 16 bytes for an HMAC algorithm".to_owned());
        }
        DecodingKey::from_secret(cfg.key.as_bytes())
    } else {
        // A public key is given as a JWK, the form identity providers publish
        // in their JWKS.
        let jwk: jsonwebtoken::jwk::Jwk = serde_json::from_str(&cfg.key).map_err(|e| {
            format!(
                "identity.jwt.key is not a JWK (JSON) public key for {}: {e}",
                cfg.algorithm
            )
        })?;
        let family_matches = matches!(
            (&jwk.algorithm, algorithm),
            (
                jsonwebtoken::jwk::AlgorithmParameters::RSA(_),
                Algorithm::RS256
                    | Algorithm::RS384
                    | Algorithm::RS512
                    | Algorithm::PS256
                    | Algorithm::PS384
                    | Algorithm::PS512
            ) | (
                jsonwebtoken::jwk::AlgorithmParameters::EllipticCurve(_),
                Algorithm::ES256 | Algorithm::ES384
            ) | (
                jsonwebtoken::jwk::AlgorithmParameters::OctetKeyPair(_),
                Algorithm::EdDSA
            )
        );
        if !family_matches {
            return Err(format!(
                "identity.jwt.key is not an RSA, EC or OKP public key matching {}",
                cfg.algorithm
            ));
        }
        DecodingKey::from_jwk(&jwk)
            .map_err(|e| format!("identity.jwt.key is not a usable JWK for {}: {e}", cfg.algorithm))?
    };
    let mut validation = Validation::new(algorithm);
    if let Some(issuer) = &cfg.issuer {
        validation.set_issuer(&[issuer]);
    }
    match &cfg.audience {
        Some(audience) => validation.set_audience(&[audience]),
        None => validation.validate_aud = false,
    }
    Ok(JwtVerifier {
        header,
        key,
        validation,
    })
}

fn is_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_identity_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

// ─── Policies ─────────────────────────────────────────────────────────────────

struct Policy {
    name: String,
    path: String,
    methods: Vec<String>,
    template: PathTemplate,
    key_by: RateLimitKeyBy,
    requests: u32,
    window_secs: u32,
    burst_u32: u32,
    cost: u32,
    priority: Option<i32>,
    missing_identity_fallback: MissingIdentityFallback,
    scope: QuotaScope,
    consistency: QuotaConsistency,
    degraded: QuotaDegradedPolicy,
    rate: f64,
    burst: f64,
    action: RateLimitAction,
    table: KeyTable,
}

impl Policy {
    fn compile(p: &RateLimitPolicy) -> Result<Self, String> {
        let name = p.name.trim();
        if name.is_empty() || name.len() > 64 {
            return Err(format!("policy name {:?} must be 1 to 64 characters", p.name));
        }
        let template = PathTemplate::parse(p.path.trim()).map_err(|e| format!("policy {name:?}: {e}"))?;
        let mut methods = Vec::with_capacity(p.methods.len());
        for method in &p.methods {
            let method = method.trim().to_ascii_uppercase();
            if method.is_empty() || method.len() > 16 || !method.bytes().all(|b| b.is_ascii_uppercase()) {
                return Err(format!("policy {name:?}: method {method:?} is not an HTTP method"));
            }
            if !methods.contains(&method) {
                methods.push(method);
            }
        }
        if p.requests == 0 || p.requests > 1_000_000 {
            return Err(format!("policy {name:?}: requests must be 1 to 1000000"));
        }
        if p.window_secs == 0 || p.window_secs > 86_400 {
            return Err(format!("policy {name:?}: window_secs must be 1 to 86400"));
        }
        let burst = p.burst.unwrap_or(p.requests);
        if burst == 0 || burst > 1_000_000 {
            return Err(format!("policy {name:?}: burst must be 1 to 1000000"));
        }
        if p.cost == 0 || p.cost > 1_000 {
            return Err(format!("policy {name:?}: cost must be 1 to 1000"));
        }
        if p.cost > burst {
            return Err(format!(
                "policy {name:?}: cost ({}) cannot exceed burst ({burst})",
                p.cost
            ));
        }
        let cap = p.max_keys.unwrap_or(DEFAULT_MAX_KEYS);
        if cap == 0 || cap > MAX_KEYS_LIMIT {
            return Err(format!("policy {name:?}: max_keys must be 1 to {MAX_KEYS_LIMIT}"));
        }
        let ttl = p.key_ttl_secs.filter(|&s| s > 0).map(Duration::from_secs);
        Ok(Self {
            name: name.to_owned(),
            path: p.path.trim().to_owned(),
            methods,
            template,
            key_by: p.key,
            requests: p.requests,
            window_secs: p.window_secs,
            burst_u32: burst,
            cost: p.cost,
            priority: p.priority,
            missing_identity_fallback: p.missing_identity_fallback,
            scope: p.scope,
            consistency: p.consistency,
            degraded: p.degraded_policy,
            rate: f64::from(p.requests) / f64::from(p.window_secs),
            burst: f64::from(burst),
            action: p.action,
            table: KeyTable::new(cap, ttl),
        })
    }

    fn matches(&self, method: &str, segments: &[String]) -> bool {
        (self.methods.is_empty() || self.methods.iter().any(|m| m.eq_ignore_ascii_case(method)))
            && self.template.matches(segments)
    }
}

/// One site's compiled policies, most specific first.
pub struct CompiledRateLimits {
    policies: Vec<Policy>,
    identity: IdentityVerifier,
}

impl CompiledRateLimits {
    /// Compile and validate a site's config.
    ///
    /// # Errors
    ///
    /// A message naming the first invalid setting; nothing is enforced for a
    /// config that does not compile.
    pub fn compile(cfg: &RateLimitConfig) -> Result<Self, String> {
        if cfg.policies.len() > MAX_POLICIES_PER_SITE {
            return Err(format!(
                "a site may declare at most {MAX_POLICIES_PER_SITE} rate-limit policies"
            ));
        }
        let identity = IdentityVerifier::compile(&cfg.identity)?;
        let mut names: Vec<String> = Vec::with_capacity(cfg.policies.len());
        let mut policies: Vec<(usize, Policy)> = Vec::with_capacity(cfg.policies.len());
        for (order, p) in cfg.policies.iter().enumerate() {
            // A disabled policy is still validated, so enabling it later
            // cannot fail.
            let policy = Policy::compile(p)?;
            if names.contains(&policy.name) {
                return Err(format!("policy name {:?} is used twice", policy.name));
            }
            names.push(policy.name.clone());
            if policy.key_by == RateLimitKeyBy::Identity && !identity.is_configured() {
                return Err(format!(
                    "policy {:?} is keyed by identity but the site configures no identity (api_key_header or jwt)",
                    policy.name
                ));
            }
            if p.enabled {
                policies.push((order, policy));
            }
        }
        policies.sort_by(|(ao, a), (bo, b)| {
            // Explicit priority (lower integer runs first) overrides specificity;
            // policies without explicit priority follow specificity order.
            match (a.priority, b.priority) {
                (Some(pa), Some(pb)) => pa.cmp(&pb).then_with(|| {
                    let ka = (a.template.specificity(), !a.methods.is_empty());
                    let kb = (b.template.specificity(), !b.methods.is_empty());
                    kb.cmp(&ka).then(ao.cmp(bo))
                }),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => {
                    let ka = (a.template.specificity(), !a.methods.is_empty());
                    let kb = (b.template.specificity(), !b.methods.is_empty());
                    kb.cmp(&ka).then(ao.cmp(bo))
                }
            }
        });
        Ok(Self {
            policies: policies.into_iter().map(|(_, p)| p).collect(),
            identity,
        })
    }

    /// Names of the policies in the order they are tried.
    #[cfg(test)]
    #[must_use]
    pub fn precedence(&self) -> Vec<&str> {
        self.policies.iter().map(|p| p.name.as_str()).collect()
    }

    /// The policy that counts a `method` request for `path`, by name.
    #[cfg(test)]
    #[must_use]
    pub fn selected(&self, method: &str, path: &str) -> Option<&str> {
        let segments = normalise_path(path);
        self.select(method, &segments).map(|p| p.name.as_str())
    }

    fn select(&self, method: &str, segments: &[String]) -> Option<&Policy> {
        self.policies.iter().find(|p| p.matches(method, segments))
    }

    /// Keys evicted from policy `name` so far.
    #[cfg(test)]
    #[must_use]
    pub fn evictions(&self, name: &str) -> Option<u64> {
        self.policies
            .iter()
            .find(|p| p.name == name)
            .map(|p| p.table.evictions.load(Ordering::Relaxed))
    }

    /// Keys policy `name` tracks now.
    #[cfg(test)]
    #[must_use]
    pub fn tracked_keys(&self, name: &str) -> Option<usize> {
        self.policies
            .iter()
            .find(|p| p.name == name)
            .map(|p| p.table.buckets.len())
    }

    fn resolve_key(&self, policy: &Policy, ctx: &RequestCtx) -> ResolvedKey {
        match policy.key_by {
            RateLimitKeyBy::Identity => self.identity.verify(ctx).map_or_else(
                || match policy.missing_identity_fallback {
                    MissingIdentityFallback::Ip => ResolvedKey::Bucket(
                        LimitKey::Client(RateLimitKey::from_client_ip(ctx.client_ip)),
                        "client address (no verified identity)",
                    ),
                    MissingIdentityFallback::Reject => ResolvedKey::RejectMissingIdentity,
                    MissingIdentityFallback::Skip => ResolvedKey::Skip,
                },
                |id| ResolvedKey::Bucket(LimitKey::Identity(id), "verified identity"),
            ),
            RateLimitKeyBy::Ip => ResolvedKey::Bucket(
                LimitKey::Client(RateLimitKey::from_client_ip(ctx.client_ip)),
                "client address",
            ),
        }
    }

    fn key_string(key: &LimitKey) -> String {
        match key {
            LimitKey::Client(ip) => format!("ip:{ip:?}"),
            LimitKey::Identity(id) => format!("id:{id}"),
        }
    }

    /// Non-mutating dry-run showing which policy matches `ctx`, what key and
    /// scope apply, and the currently available token budget.
    #[must_use]
    pub fn preview(&self, ctx: &RequestCtx) -> RateLimitPreview {
        let now = Instant::now();
        let segments = normalise_path(&ctx.path);
        let Some(policy) = self.select(&ctx.method, &segments) else {
            return RateLimitPreview {
                matched: false,
                policy_name: None,
                path_template: None,
                scope: None,
                cost: None,
                limit: None,
                window_secs: None,
                burst: None,
                key_source: None,
                resolved_key: None,
                remaining_estimate: None,
                would_allow: true,
                note: Some("no rate-limit policy matched this method and path".to_owned()),
            };
        };
        match self.resolve_key(policy, ctx) {
            ResolvedKey::Skip => RateLimitPreview {
                matched: true,
                policy_name: Some(policy.name.clone()),
                path_template: Some(policy.path.clone()),
                scope: Some(policy.scope),
                cost: Some(policy.cost),
                limit: Some(policy.requests),
                window_secs: Some(policy.window_secs),
                burst: Some(policy.burst_u32),
                key_source: Some("skipped (missing verified identity)".to_owned()),
                resolved_key: None,
                remaining_estimate: None,
                would_allow: true,
                note: Some("missing_identity_fallback = skip".to_owned()),
            },
            ResolvedKey::RejectMissingIdentity => RateLimitPreview {
                matched: true,
                policy_name: Some(policy.name.clone()),
                path_template: Some(policy.path.clone()),
                scope: Some(policy.scope),
                cost: Some(policy.cost),
                limit: Some(policy.requests),
                window_secs: Some(policy.window_secs),
                burst: Some(policy.burst_u32),
                key_source: Some("missing verified identity".to_owned()),
                resolved_key: None,
                remaining_estimate: Some(0),
                would_allow: false,
                note: Some("missing_identity_fallback = reject".to_owned()),
            },
            ResolvedKey::Bucket(key, source) => {
                let remaining = policy.table.peek_remaining(&key, policy.rate, policy.burst, now);
                RateLimitPreview {
                    matched: true,
                    policy_name: Some(policy.name.clone()),
                    path_template: Some(policy.path.clone()),
                    scope: Some(policy.scope),
                    cost: Some(policy.cost),
                    limit: Some(policy.requests),
                    window_secs: Some(policy.window_secs),
                    burst: Some(policy.burst_u32),
                    key_source: Some(source.to_owned()),
                    resolved_key: Some(Self::key_string(&key)),
                    remaining_estimate: Some(remaining),
                    would_allow: remaining >= policy.cost,
                    note: None,
                }
            }
        }
    }

    fn check(&self, ctx: &RequestCtx, now: Instant) -> Option<RateLimitHit> {
        let segments = normalise_path(&ctx.path);
        let policy = self.select(&ctx.method, &segments)?;
        let (key, keyed_by) = match self.resolve_key(policy, ctx) {
            ResolvedKey::Bucket(k, src) => (k, src),
            ResolvedKey::Skip => return None,
            ResolvedKey::RejectMissingIdentity => {
                return Some(RateLimitHit {
                    action: policy.action,
                    limit: policy.requests,
                    remaining: 0,
                    reset_secs: policy.window_secs,
                    retry_after_secs: 1,
                    scope: policy.scope,
                    degraded: false,
                    result: DetectionResult {
                        rule_id: Some(RULE_ID.to_owned()),
                        rule_name: format!("Rate limit policy {}", policy.name),
                        phase: Phase::RateLimit,
                        detail: format!(
                            "Policy {} ({}) requires a verified identity (missing_identity_fallback = reject)",
                            policy.name, policy.path
                        ),
                    },
                });
            }
        };
        let (allowed, remaining, reset_or_retry) =
            policy
                .table
                .take_cost(key, f64::from(policy.cost), policy.rate, policy.burst, now);
        if allowed {
            return None;
        }
        Some(RateLimitHit {
            action: policy.action,
            limit: policy.requests,
            remaining,
            reset_secs: reset_or_retry,
            retry_after_secs: reset_or_retry.max(1),
            scope: policy.scope,
            degraded: false,
            result: DetectionResult {
                rule_id: Some(RULE_ID.to_owned()),
                rule_name: format!("Rate limit policy {}", policy.name),
                phase: Phase::RateLimit,
                detail: format!(
                    "Policy {} ({}) allows {} request(s) per {} s (cost {}) per {keyed_by}; exceeded",
                    policy.name, policy.path, policy.requests, policy.window_secs, policy.cost
                ),
            },
        })
    }

    async fn check_async(
        &self,
        ctx: &RequestCtx,
        now: Instant,
        cluster_quota: Option<&Arc<dyn ClusterQuotaBackend>>,
    ) -> Option<RateLimitHit> {
        let segments = normalise_path(&ctx.path);
        let policy = self.select(&ctx.method, &segments)?;
        if policy.scope == QuotaScope::Node || cluster_quota.is_none() {
            return self.check(ctx, now);
        }
        let (key, keyed_by) = match self.resolve_key(policy, ctx) {
            ResolvedKey::Bucket(k, src) => (k, src),
            ResolvedKey::Skip => return None,
            ResolvedKey::RejectMissingIdentity => {
                return Some(RateLimitHit {
                    action: policy.action,
                    limit: policy.requests,
                    remaining: 0,
                    reset_secs: policy.window_secs,
                    retry_after_secs: 1,
                    scope: policy.scope,
                    degraded: false,
                    result: DetectionResult {
                        rule_id: Some(RULE_ID.to_owned()),
                        rule_name: format!("Rate limit policy {}", policy.name),
                        phase: Phase::RateLimit,
                        detail: format!(
                            "Policy {} ({}) requires a verified identity (missing_identity_fallback = reject)",
                            policy.name, policy.path
                        ),
                    },
                });
            }
        };
        let backend = cluster_quota?;
        let decision = backend
            .acquire(ClusterQuotaRequest {
                req_id: ctx.req_id.clone(),
                host_code: ctx.host_config.code.clone(),
                policy_name: policy.name.clone(),
                key: Self::key_string(&key),
                cost: policy.cost,
                requests: policy.requests,
                window_secs: policy.window_secs,
                burst: policy.burst_u32,
                consistency: policy.consistency,
                degraded_policy: policy.degraded,
            })
            .await;
        if decision.allowed {
            return None;
        }
        Some(RateLimitHit {
            action: policy.action,
            limit: policy.requests,
            remaining: decision.remaining,
            reset_secs: decision.reset_secs,
            retry_after_secs: decision.reset_secs.max(1),
            scope: QuotaScope::Cluster,
            degraded: decision.degraded,
            result: DetectionResult {
                rule_id: Some(RULE_ID.to_owned()),
                rule_name: format!("Rate limit policy {}", policy.name),
                phase: Phase::RateLimit,
                detail: format!(
                    "Cluster policy {} ({}) allows {} request(s) per {} s (cost {}) per {keyed_by}; exceeded{}",
                    policy.name,
                    policy.path,
                    policy.requests,
                    policy.window_secs,
                    policy.cost,
                    if decision.degraded { " (degraded)" } else { "" }
                ),
            },
        })
    }
}

enum ResolvedKey {
    Bucket(LimitKey, &'static str),
    RejectMissingIdentity,
    Skip,
}

/// Non-mutating rate-limit match preview returned by `POST /api/rate-limits/{host_code}/preview`.
#[derive(Debug, Clone, Serialize)]
pub struct RateLimitPreview {
    pub matched: bool,
    pub policy_name: Option<String>,
    pub path_template: Option<String>,
    pub scope: Option<QuotaScope>,
    pub cost: Option<u32>,
    pub limit: Option<u32>,
    pub window_secs: Option<u32>,
    pub burst: Option<u32>,
    pub key_source: Option<String>,
    pub resolved_key: Option<String>,
    pub remaining_estimate: Option<u32>,
    pub would_allow: bool,
    pub note: Option<String>,
}

/// A request over a policy's limit.
#[derive(Debug, Clone)]
pub struct RateLimitHit {
    pub action: RateLimitAction,
    pub limit: u32,
    pub remaining: u32,
    pub reset_secs: u32,
    pub retry_after_secs: u32,
    pub scope: QuotaScope,
    pub degraded: bool,
    pub result: DetectionResult,
}

impl RateLimitHit {
    /// Standard `RateLimit-*` and `Retry-After` HTTP response headers.
    #[must_use]
    pub fn response_headers(&self) -> Vec<(String, String)> {
        vec![
            ("ratelimit-limit".to_owned(), self.limit.to_string()),
            ("ratelimit-remaining".to_owned(), self.remaining.to_string()),
            ("ratelimit-reset".to_owned(), self.reset_secs.to_string()),
            ("retry-after".to_owned(), self.retry_after_secs.to_string()),
        ]
    }
}

/// The compiled policies of one site, and the config they came from.
struct SiteEntry {
    /// The `HostConfig` last seen with this config. A `Weak` keeps the
    /// allocation, so its address cannot be reused by another config.
    seen: Weak<HostConfig>,
    source: RateLimitConfig,
    compiled: Option<Arc<CompiledRateLimits>>,
}

/// Rate-limit policies of every site, compiled on first use and again when a
/// site's config changes (its counters then start afresh).
#[derive(Default)]
pub struct RateLimitCheck {
    sites: DashMap<String, SiteEntry>,
}

impl RateLimitCheck {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The policy hit by `ctx`, if any (synchronous local-node path).
    #[must_use]
    pub fn check(&self, ctx: &RequestCtx) -> Option<RateLimitHit> {
        self.check_at(ctx, Instant::now())
    }

    /// Async check that coordinates `scope = "cluster"` policies against
    /// `cluster_quota` when attached.
    pub async fn check_async(
        &self,
        ctx: &RequestCtx,
        cluster_quota: Option<&Arc<dyn ClusterQuotaBackend>>,
    ) -> Option<RateLimitHit> {
        let cfg = &ctx.host_config.rate_limit;
        if cfg.policies.is_empty() {
            if self.sites.contains_key(&ctx.host_config.code) {
                self.sites.remove(&ctx.host_config.code);
            }
            return None;
        }
        let compiled = self.compiled_for(&ctx.host_config)?;
        compiled.check_async(ctx, Instant::now(), cluster_quota).await
    }

    /// Non-mutating match preview against the live compiled policies of `ctx`.
    #[must_use]
    pub fn preview(&self, ctx: &RequestCtx) -> RateLimitPreview {
        let Some(compiled) = self.compiled_for(&ctx.host_config) else {
            return RateLimitPreview {
                matched: false,
                policy_name: None,
                path_template: None,
                scope: None,
                cost: None,
                limit: None,
                window_secs: None,
                burst: None,
                key_source: None,
                resolved_key: None,
                remaining_estimate: None,
                would_allow: true,
                note: Some("no rate-limit policies configured for this site".to_owned()),
            };
        };
        compiled.preview(ctx)
    }

    fn check_at(&self, ctx: &RequestCtx, now: Instant) -> Option<RateLimitHit> {
        let cfg = &ctx.host_config.rate_limit;
        if cfg.policies.is_empty() {
            // A read first: the common case (no state for the site) takes no
            // write lock.
            if self.sites.contains_key(&ctx.host_config.code) {
                self.sites.remove(&ctx.host_config.code);
            }
            return None;
        }
        self.compiled_for(&ctx.host_config)?.check(ctx, now)
    }

    fn compiled_for(&self, host: &Arc<HostConfig>) -> Option<Arc<CompiledRateLimits>> {
        if let Some(entry) = self.sites.get(&host.code)
            && std::ptr::eq(entry.seen.as_ptr(), Arc::as_ptr(host))
        {
            return entry.compiled.clone();
        }
        let mut entry = self.sites.entry(host.code.clone()).or_insert_with(|| SiteEntry {
            seen: Weak::new(),
            source: RateLimitConfig::default(),
            compiled: None,
        });
        if entry.compiled.is_none() || entry.source != host.rate_limit {
            entry.compiled = match CompiledRateLimits::compile(&host.rate_limit) {
                Ok(compiled) => Some(Arc::new(compiled)),
                Err(e) => {
                    error!(
                        host_code = %host.code,
                        "Rate-limit policies of this site are invalid and not enforced: {e}"
                    );
                    None
                }
            };
            entry.source = host.rate_limit.clone();
        }
        entry.seen = Arc::downgrade(host);
        entry.compiled.clone()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use std::collections::HashMap as StdHashMap;
    use std::time::Duration;
    use waf_common::rate_limit::{ApiKeyEntry, JwtIdentity};

    /// How long a policy's bucket takes to refill from empty.
    fn refill_time(policy: &RateLimitPolicy) -> Duration {
        let burst = f64::from(policy.burst.unwrap_or(policy.requests));
        let rate = f64::from(policy.requests) / f64::from(policy.window_secs.max(1));
        Duration::from_secs_f64(burst / rate)
    }

    fn policy(name: &str, path: &str, requests: u32) -> RateLimitPolicy {
        RateLimitPolicy {
            name: name.to_owned(),
            enabled: true,
            methods: Vec::new(),
            path: path.to_owned(),
            key: RateLimitKeyBy::Ip,
            requests,
            window_secs: 60,
            burst: None,
            cost: 1,
            priority: None,
            missing_identity_fallback: MissingIdentityFallback::Ip,
            key_ttl_secs: None,
            scope: QuotaScope::Node,
            consistency: QuotaConsistency::Strict,
            degraded_policy: QuotaDegradedPolicy::PartitionShare,
            action: RateLimitAction::Block,
            max_keys: None,
        }
    }

    fn ctx(host: &Arc<HostConfig>, method: &str, path: &str, ip: &str, headers: &[(&str, &str)]) -> RequestCtx {
        RequestCtx {
            req_id: "t".to_owned(),
            client_ip: ip.parse().unwrap(),
            client_port: 0,
            method: method.to_owned(),
            host: "example.com".to_owned(),
            port: 80,
            path: path.to_owned(),
            query: String::new(),
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect::<StdHashMap<_, _>>(),
            body_preview: Bytes::new(),
            content_length: 0,
            is_tls: false,
            host_config: Arc::clone(host),
            geo: None,
        }
    }

    fn site(cfg: RateLimitConfig) -> Arc<HostConfig> {
        Arc::new(HostConfig {
            code: "s".to_owned(),
            rate_limit: cfg,
            ..HostConfig::default()
        })
    }

    #[test]
    fn templates_match_params_and_prefixes() {
        let t = PathTemplate::parse("/api/users/{id}/orders").unwrap();
        assert!(t.matches(&normalise_path("/api/users/42/orders")));
        assert!(t.matches(&normalise_path("/API/users/42/Orders/")));
        assert!(!t.matches(&normalise_path("/api/users/42")));
        assert!(!t.matches(&normalise_path("/api/users/42/orders/7")));
        let p = PathTemplate::parse("/api/*").unwrap();
        assert!(p.matches(&normalise_path("/api")));
        assert!(p.matches(&normalise_path("/api/a/b/c")));
        assert!(!p.matches(&normalise_path("/apix")));
        let root = PathTemplate::parse("/*").unwrap();
        assert!(root.matches(&normalise_path("/")));
        for bad in ["api", "/a/*/b", "/a/{", "/a/{}", "/a/x{id}", "/a/**"] {
            assert!(PathTemplate::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn path_spellings_do_not_escape_a_template() {
        let t = PathTemplate::parse("/api/login").unwrap();
        for path in [
            "/api/login",
            "/api//login",
            "/api/./login",
            "/api/x/../login",
            "/api/%6cogin",
            "/api%2flogin",
            "/api/login;jsessionid=1",
            "/API/LOGIN",
            "/api\\login",
            "/api/login?x=1",
        ] {
            assert!(t.matches(&normalise_path(path)), "{path}");
        }
        assert_eq!(normalise_path(&"/a".repeat(200)).len(), MAX_PATH_SEGMENTS);
    }

    #[test]
    fn the_most_specific_policy_counts_the_request() {
        let mut get_only = policy("get-user", "/api/users/{id}", 100);
        get_only.methods = vec!["get".to_owned()];
        let cfg = RateLimitConfig {
            policies: vec![
                policy("all", "/*", 100),
                policy("api", "/api/*", 100),
                policy("user", "/api/users/{id}", 100),
                get_only,
                policy("me", "/api/users/me", 100),
                policy("api-again", "/api/*", 100),
            ],
            ..RateLimitConfig::default()
        };
        let compiled = CompiledRateLimits::compile(&cfg).unwrap();
        assert_eq!(
            compiled.precedence(),
            ["me", "get-user", "user", "api", "api-again", "all"]
        );
        assert_eq!(compiled.selected("GET", "/api/users/me"), Some("me"));
        assert_eq!(compiled.selected("GET", "/api/users/7"), Some("get-user"));
        assert_eq!(compiled.selected("POST", "/api/users/7"), Some("user"));
        assert_eq!(compiled.selected("GET", "/api/other"), Some("api"));
        assert_eq!(compiled.selected("GET", "/static/x.css"), Some("all"));
    }

    #[test]
    fn invalid_configs_are_refused() {
        let identity_without_source = RateLimitConfig {
            policies: vec![RateLimitPolicy {
                key: RateLimitKeyBy::Identity,
                ..policy("p", "/a", 1)
            }],
            ..RateLimitConfig::default()
        };
        assert!(CompiledRateLimits::compile(&identity_without_source).is_err());
        let twice = RateLimitConfig {
            policies: vec![policy("p", "/a", 1), policy("p", "/b", 1)],
            ..RateLimitConfig::default()
        };
        assert!(CompiledRateLimits::compile(&twice).is_err());
        let zero = RateLimitConfig {
            policies: vec![policy("p", "/a", 0)],
            ..RateLimitConfig::default()
        };
        assert!(CompiledRateLimits::compile(&zero).is_err());
        let too_many = RateLimitConfig {
            policies: (0..=MAX_POLICIES_PER_SITE)
                .map(|i| policy(&format!("p{i}"), "/a", 1))
                .collect(),
            ..RateLimitConfig::default()
        };
        assert!(CompiledRateLimits::compile(&too_many).is_err());
        let bad_jwt = RateLimitConfig {
            identity: RateLimitIdentity {
                jwt: Some(JwtIdentity {
                    header: "authorization".to_owned(),
                    algorithm: "RS256".to_owned(),
                    key: "not a jwk".to_owned(),
                    issuer: None,
                    audience: None,
                }),
                ..RateLimitIdentity::default()
            },
            ..RateLimitConfig::default()
        };
        assert!(CompiledRateLimits::compile(&bad_jwt).is_err());
    }

    #[test]
    fn a_limited_route_does_not_limit_another() {
        let host = site(RateLimitConfig {
            policies: vec![policy("login", "/login", 2)],
            ..RateLimitConfig::default()
        });
        let check = RateLimitCheck::new();
        let now = Instant::now();
        for _ in 0..2 {
            assert!(
                check
                    .check_at(&ctx(&host, "POST", "/login", "10.0.0.1", &[]), now)
                    .is_none()
            );
        }
        let hit = check
            .check_at(&ctx(&host, "POST", "/login", "10.0.0.1", &[]), now)
            .expect("limited");
        assert_eq!(hit.result.rule_id.as_deref(), Some(RULE_ID));
        assert_eq!(hit.action, RateLimitAction::Block);
        assert!(
            check
                .check_at(&ctx(&host, "GET", "/home", "10.0.0.1", &[]), now)
                .is_none()
        );
        assert!(
            check
                .check_at(&ctx(&host, "POST", "/login", "10.0.0.2", &[]), now)
                .is_none(),
            "another client has its own bucket"
        );
        // A full window later the bucket has refilled.
        let later = now + refill_time(&policy("login", "/login", 2));
        assert!(
            check
                .check_at(&ctx(&host, "POST", "/login", "10.0.0.1", &[]), later)
                .is_none()
        );
    }

    fn identity_site(requests: u32) -> Arc<HostConfig> {
        site(RateLimitConfig {
            policies: vec![RateLimitPolicy {
                key: RateLimitKeyBy::Identity,
                ..policy("api", "/api/*", requests)
            }],
            identity: RateLimitIdentity {
                api_key_header: Some("X-Api-Key".to_owned()),
                api_keys: vec![
                    ApiKeyEntry {
                        id: "alpha".to_owned(),
                        sha256: waf_common::rate_limit::api_key_digest("key-alpha"),
                        key: None,
                    },
                    ApiKeyEntry {
                        id: "beta".to_owned(),
                        sha256: String::new(),
                        key: Some("key-beta".to_owned()),
                    },
                ],
                api_key_hmac_secret: Some("0123456789abcdef-secret".to_owned()),
                jwt: Some(JwtIdentity {
                    header: "authorization".to_owned(),
                    algorithm: "HS256".to_owned(),
                    key: "jwt-secret-0123456789".to_owned(),
                    issuer: Some("issuer-1".to_owned()),
                    audience: None,
                }),
            },
        })
    }

    #[test]
    fn identities_separate_and_unverified_ones_fall_back_to_the_address() {
        let host = identity_site(1);
        let check = RateLimitCheck::new();
        let now = Instant::now();
        let req = |headers: &[(&str, &str)]| ctx(&host, "GET", "/api/x", "10.0.0.9", headers);

        assert!(check.check_at(&req(&[("x-api-key", "key-alpha")]), now).is_none());
        assert!(check.check_at(&req(&[("x-api-key", "key-alpha")]), now).is_some());
        assert!(
            check.check_at(&req(&[("x-api-key", "key-beta")]), now).is_none(),
            "a second key has its own bucket from the same address"
        );
        // Unverified: a made-up key and no key share the address bucket.
        assert!(check.check_at(&req(&[("x-api-key", "made-up")]), now).is_none());
        assert!(check.check_at(&req(&[]), now).is_some(), "the address bucket is spent");
        assert!(check.check_at(&req(&[("x-api-key", "another-made-up")]), now).is_some());
    }

    #[test]
    fn hmac_keys_and_jwt_subjects_are_verified() {
        let host = identity_site(1);
        let compiled = CompiledRateLimits::compile(&host.rate_limit).unwrap();
        let verify = |headers: &[(&str, &str)]| {
            compiled
                .identity
                .verify(&ctx(&host, "GET", "/api", "10.0.0.1", headers))
        };

        let mut mac = HmacSha256::new_from_slice(b"0123456789abcdef-secret").unwrap();
        mac.update(b"tenant-7");
        let signed = format!("tenant-7.{}", hex::encode(mac.finalize().into_bytes()));
        assert_eq!(verify(&[("x-api-key", &signed)]).as_deref(), Some("key:tenant-7"));
        let forged = format!("tenant-8.{}", signed.rsplit_once('.').unwrap().1);
        assert_eq!(verify(&[("x-api-key", &forged)]), None);

        let claims =
            |iss: &str| serde_json::json!({"sub": "user-1", "iss": iss, "exp": chrono::Utc::now().timestamp() + 600});
        let sign = |claims: serde_json::Value, secret: &[u8]| {
            jsonwebtoken::encode(
                &jsonwebtoken::Header::new(Algorithm::HS256),
                &claims,
                &jsonwebtoken::EncodingKey::from_secret(secret),
            )
            .unwrap()
        };
        let good = sign(claims("issuer-1"), b"jwt-secret-0123456789");
        assert_eq!(
            verify(&[("authorization", &format!("Bearer {good}"))]).as_deref(),
            Some("sub:user-1")
        );
        let wrong_key = sign(claims("issuer-1"), b"another-secret-0123456");
        assert_eq!(verify(&[("authorization", &format!("Bearer {wrong_key}"))]), None);
        let wrong_issuer = sign(claims("issuer-2"), b"jwt-secret-0123456789");
        assert_eq!(verify(&[("authorization", &format!("Bearer {wrong_issuer}"))]), None);
        let expired = sign(
            serde_json::json!({"sub": "user-1", "iss": "issuer-1", "exp": 1}),
            b"jwt-secret-0123456789",
        );
        assert_eq!(verify(&[("authorization", &format!("Bearer {expired}"))]), None);
        // An unsigned token (`alg: none`) is never accepted.
        let unsigned = format!(
            "{}.{}.",
            b64(br#"{"alg":"none","typ":"JWT"}"#),
            b64(br#"{"sub":"admin"}"#)
        );
        assert_eq!(verify(&[("authorization", &format!("Bearer {unsigned}"))]), None);
    }

    #[test]
    fn a_jwk_public_key_verifies_es256_tokens() {
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let point = pair.public_key_raw();
        let (x, y) = point[1..].split_at(32);
        let jwk = serde_json::json!({"kty": "EC", "crv": "P-256", "x": b64(x), "y": b64(y)}).to_string();
        let host = site(RateLimitConfig {
            policies: vec![RateLimitPolicy {
                key: RateLimitKeyBy::Identity,
                ..policy("api", "/api/*", 1)
            }],
            identity: RateLimitIdentity {
                jwt: Some(JwtIdentity {
                    header: "authorization".to_owned(),
                    algorithm: "ES256".to_owned(),
                    key: jwk,
                    issuer: None,
                    audience: Some("api".to_owned()),
                }),
                ..RateLimitIdentity::default()
            },
        });
        let compiled = CompiledRateLimits::compile(&host.rate_limit).unwrap();
        let token = |aud: &str| {
            jsonwebtoken::encode(
                &jsonwebtoken::Header::new(Algorithm::ES256),
                &serde_json::json!({"sub": "svc-1", "aud": aud, "exp": chrono::Utc::now().timestamp() + 600}),
                &jsonwebtoken::EncodingKey::from_ec_der(&pair.serialize_der()),
            )
            .unwrap()
        };
        let verify = |t: &str| {
            compiled.identity.verify(&ctx(
                &host,
                "GET",
                "/api",
                "10.0.0.1",
                &[("authorization", &format!("Bearer {t}"))],
            ))
        };
        assert_eq!(verify(&token("api")).as_deref(), Some("sub:svc-1"));
        assert_eq!(
            verify(&token("other")),
            None,
            "a token for another audience is not an identity"
        );
        // An HS256 token signed with the public JWK text as its secret (the
        // algorithm-confusion attack) is refused.
        let confused = jsonwebtoken::encode(
            &jsonwebtoken::Header::new(Algorithm::HS256),
            &serde_json::json!({"sub": "admin", "aud": "api", "exp": chrono::Utc::now().timestamp() + 600}),
            &jsonwebtoken::EncodingKey::from_secret(host.rate_limit.identity.jwt.as_ref().unwrap().key.as_bytes()),
        )
        .unwrap();
        assert_eq!(verify(&confused), None);
    }

    fn b64(bytes: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    #[test]
    fn the_key_cap_evicts_and_counts() {
        let host = site(RateLimitConfig {
            policies: vec![RateLimitPolicy {
                max_keys: Some(4),
                ..policy("p", "/*", 1)
            }],
            ..RateLimitConfig::default()
        });
        let check = RateLimitCheck::new();
        let now = Instant::now();
        for i in 0..100 {
            let _ = check.check_at(&ctx(&host, "GET", "/", &format!("10.0.1.{i}"), &[]), now);
        }
        let compiled = check.compiled_for(&host).unwrap();
        assert_eq!(compiled.tracked_keys("p"), Some(4), "the cap holds");
        assert_eq!(compiled.evictions("p"), Some(96));
    }

    #[test]
    fn eviction_prefers_keys_that_carry_no_state() {
        let table = KeyTable::new(2, None);
        let now = Instant::now();
        let a = LimitKey::Identity("a".to_owned());
        let b = LimitKey::Identity("b".to_owned());
        // `a` spends its only token; `b` has burst 2 and keeps one.
        assert!(table.take_cost(a.clone(), 1.0, 0.001, 1.0, now).0);
        assert!(table.take_cost(b.clone(), 1.0, 0.001, 2.0, now).0);
        let later = now + Duration::from_secs(1);
        // Refilled-ness is judged with the new key's policy rate and burst
        // (one policy, one table, so they are the same in practice); with
        // burst 1 `b` (one token left) is full, `a` is not.
        assert!(
            table
                .take_cost(LimitKey::Identity("c".to_owned()), 1.0, 0.001, 1.0, later)
                .0
        );
        assert!(table.buckets.contains_key(&a), "the spent key keeps its state");
        assert!(!table.buckets.contains_key(&b));
    }

    #[test]
    fn a_config_change_recompiles_and_an_invalid_one_is_not_enforced() {
        let check = RateLimitCheck::new();
        let now = Instant::now();
        let one = site(RateLimitConfig {
            policies: vec![policy("p", "/a", 1)],
            ..RateLimitConfig::default()
        });
        assert!(check.check_at(&ctx(&one, "GET", "/a", "10.0.0.1", &[]), now).is_none());
        assert!(check.check_at(&ctx(&one, "GET", "/a", "10.0.0.1", &[]), now).is_some());
        let invalid = site(RateLimitConfig {
            policies: vec![policy("p", "a-without-slash", 1)],
            ..RateLimitConfig::default()
        });
        assert!(
            check
                .check_at(&ctx(&invalid, "GET", "/a", "10.0.0.1", &[]), now)
                .is_none()
        );
        let none = site(RateLimitConfig::default());
        assert!(check.check_at(&ctx(&none, "GET", "/a", "10.0.0.1", &[]), now).is_none());
        assert!(check.sites.is_empty(), "a site without policies keeps no state");
    }
}
