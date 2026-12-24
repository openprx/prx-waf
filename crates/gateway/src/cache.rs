//! In-memory LRU response cache backed by `moka`.
//!
//! # Off by default, opt-in per host
//!
//! A WAF is not a CDN. Serving one client's origin response to another is
//! only safe when the origin says so, so this cache is built only when
//! `[cache] enabled = true` **and** `[cache] hosts` names at least one site
//! ([`ResponseCache::from_config`]), and it only ever serves or stores
//! responses for the sites listed there ([`ResponseCache::admits_host`]).
//!
//! # Admission
//!
//! * Request side ([`request_key`], [`cacheable_request`]): `GET`/`HEAD` only,
//!   and never with a body, `Authorization`, `Proxy-Authorization`, `Cookie`,
//!   `Upgrade`, `Range`, `If-Range`, `If-Match`, `If-None-Match`,
//!   `If-Modified-Since` or `If-Unmodified-Since`; never with a `Host` other
//!   than the configured site's, a target that is not valid UTF-8, or an
//!   `Accept-Encoding` that refuses an unencoded body — see [`RequestBypass`].
//! * Response side ([`ResponseCache::store_lifetime`], checked before the body
//!   is buffered and again in [`ResponseCache::put`]): status `200` only (never
//!   `206`), no `Set-Cookie`, no `Vary` other than `Accept-Encoding`, no
//!   `Content-Encoding` the request's encoding bucket does not name, and an
//!   explicit opt-in to shared caching in `Cache-Control` (`public` or
//!   `s-maxage`) — see [`StoreRefusal`] and [`ResponseCache::store_lifetime`]
//!   for the exact rules and the TTL.
//!
//! Cache key = `scheme|method|host|port|path?query|ae=<encoding bucket>`
//! (see [`ResponseCache::make_key`] and [`EncodingBucket`]). Each entry
//! expires after its own lifetime, not after the cache-wide `max_ttl_secs`.
//!
//! The cache is bounded **by bytes, not by entries**: `cache.max_size_mb` is
//! converted to a byte budget and handed to moka as a weighted capacity, with
//! [`entry_weight`] charging every entry for the memory it actually holds. See
//! [`ResponseCache::new`] for the accounting and the per-entry admission cap.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use dashmap::DashMap;
use http::HeaderMap;
use http::header;
use moka::Expiry;
use moka::future::Cache;
use moka::notification::RemovalCause;
use pingora_http::RequestHeader;
use tracing::{debug, trace, warn};
use waf_common::HostConfig;
use waf_common::config::CacheConfig;

// ─── Memory accounting constants ──────────────────────────────────────────────

/// Fixed bookkeeping charged to every entry on top of the bytes it owns: the
/// `Arc<CachedResponse>` allocation header and the struct itself, the key
/// `String`'s control block, the header `Vec`'s control block, and moka's own
/// per-entry hash-map node plus TinyLFU/LRU links.
///
/// Deliberately a round over-estimate rather than a measurement — erring high
/// means the process uses *less* memory than the operator budgeted, which is
/// the safe direction for a bound whose whole purpose is to stop an OOM.
const ENTRY_OVERHEAD_BYTES: u64 = 256;

/// Charged per response header on top of `name.len() + value.len()`: two
/// `String` control blocks (24 B each) plus allocator size-class rounding on
/// two small heap allocations.
const HEADER_OVERHEAD_BYTES: u64 = 64;

/// Floor for the byte budget. `max_size_mb = 0` (or any value that rounds to
/// less than this) would otherwise produce a cache that can hold nothing while
/// still paying for every lookup; 1 MiB keeps it functional and is far below
/// any level at which the cache is a memory concern.
const MIN_CACHE_BYTES: u64 = 1024 * 1024;

/// A single entry may occupy at most `budget / MAX_ENTRY_FRACTION`.
///
/// Rationale: an entry that is a large fraction of the budget cannot coexist
/// with a working set. Admitting one 200 MiB object into a 256 MiB cache
/// evicts everything else, is itself evicted by the next such object, and
/// converts the cache into a per-request memcpy that never serves a hit —
/// strictly worse than not caching it at all. Capping at 1/16 guarantees the
/// cache always holds at least 16 entries, so there is always a working set to
/// hit against.
///
/// At the shipped default (256 MiB) the cap is 16 MiB, which is *above* the
/// proxy's own `CACHE_BODY_LIMIT` of 8 MiB — so at defaults this cap never
/// binds and hit rate is unchanged. It only starts rejecting when an operator
/// configures a budget small enough that individual responses would thrash it.
const MAX_ENTRY_FRACTION: u64 = 16;

/// Memory (bytes) a cache entry is charged for.
///
/// Called **once per insert**, never on the read path: the result is stored in
/// [`CachedResponse::weight`] and the moka weigher just reads that field, so
/// the weigher itself is a `u32` load with no iteration.
///
/// Saturating throughout, and clamped to `u32::MAX` because moka weights are
/// `u32`. The clamp can never be reached in practice — the per-entry admission
/// cap in [`ResponseCache::put`] rejects anything near 4 GiB long before it,
/// and the proxy caps a cacheable body at 8 MiB — but saturating rather than
/// wrapping means a hypothetical >4 GiB entry is charged the maximum possible
/// weight (and so rejected), never a small wrapped one (and so admitted).
fn entry_weight(key_len: usize, headers: &[(String, String)], body_len: usize) -> u32 {
    let as_u64 = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    let mut bytes = ENTRY_OVERHEAD_BYTES
        .saturating_add(as_u64(key_len))
        .saturating_add(as_u64(body_len));
    for (name, value) in headers {
        bytes = bytes
            .saturating_add(HEADER_OVERHEAD_BYTES)
            .saturating_add(as_u64(name.len()))
            .saturating_add(as_u64(value.len()));
    }
    u32::try_from(bytes).unwrap_or(u32::MAX)
}

/// A cached HTTP response
#[derive(Debug, Clone)]
pub struct CachedResponse {
    pub status: u16,
    /// Response headers as (name, value) pairs
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
    /// Seconds until expiry (from insertion time). Enforced per entry (a moka
    /// expiry policy); the cache-wide `max_ttl_secs` is only the ceiling.
    pub max_age: u64,
    /// Structured tenant ownership of this cached entry (never parsed by string split).
    tenant_id: Option<String>,
    /// Normalized lowercase site host that owns this cached entry.
    host: String,
    /// Precomputed memory footprint in bytes (see [`entry_weight`]).
    ///
    /// Private and computed at construction so the moka weigher — which runs
    /// inside the cache's own bookkeeping on every insert and eviction pass —
    /// is a single field read instead of a walk over the header vector.
    weight: u32,
}

/// Generation snapshot captured when an origin fill begins on a cache miss.
///
/// If a global, tenant, or host purge advances any matching generation before
/// the origin response finishes, [`ResponseCache::put_if_fresh`] refuses to
/// store the stale response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheGeneration {
    global: u64,
    tenant: u64,
    host: u64,
}

/// Structured execution receipt returned by cache invalidation operations.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CachePurgeReceipt {
    pub operation_id: String,
    pub scope: String,
    pub target: String,
    /// One of `"completed"`, `"no_match"`, or `"failed"`.
    pub status: String,
    pub evicted_entries: u64,
    pub generation: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Cache statistics counters
#[derive(Debug, Default)]
pub struct CacheStats {
    pub hits: AtomicU64,
    pub misses: AtomicU64,
    /// Involuntary removals only: evicted for size, or expired by TTL.
    /// Explicit purges (`purge_key` / `purge_host` / `flush`) are not counted.
    pub evictions: AtomicU64,
    pub stores: AtomicU64,
    /// Responses refused because one entry would exceed
    /// [`ResponseCache::max_entry_bytes`]. Refused, never truncated.
    pub oversize_rejects: AtomicU64,
}

impl CacheStats {
    pub fn snapshot(&self) -> CacheStatsSnapshot {
        CacheStatsSnapshot {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            stores: self.stores.load(Ordering::Relaxed),
            oversize_rejects: self.oversize_rejects.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct CacheStatsSnapshot {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub stores: u64,
    pub oversize_rejects: u64,
}

/// The `Accept-Encoding` dimension of a cache key: the one content-coding,
/// besides none at all (`identity`), that an entry filed under it may be in.
///
/// Every request filed under a bucket accepts its coding and an unencoded
/// body (see [`cacheable_request`]), and [`ResponseCache::store_lifetime`]
/// refuses any other `Content-Encoding`, so an entry is only ever served to
/// clients that can decode it. Other codings (`zstd`, `compress`, ...) have no
/// bucket: a response in one of them is not stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodingBucket {
    Br,
    Gzip,
    Deflate,
    /// No coding accepted besides none at all; also the bucket of a request
    /// without `Accept-Encoding`.
    Identity,
}

impl EncodingBucket {
    /// The bucket as it appears in a key (`ae=<bucket>`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Br => "br",
            Self::Gzip => "gzip",
            Self::Deflate => "deflate",
            Self::Identity => "identity",
        }
    }

    /// The bucket whose coding `coding` names (`x-gzip` is `gzip`), if any.
    /// `identity` names no coding and so no bucket.
    const fn of_coding(coding: &str) -> Option<Self> {
        if coding.eq_ignore_ascii_case("br") {
            Some(Self::Br)
        } else if coding.eq_ignore_ascii_case("gzip") || coding.eq_ignore_ascii_case("x-gzip") {
            Some(Self::Gzip)
        } else if coding.eq_ignore_ascii_case("deflate") {
            Some(Self::Deflate)
        } else {
            None
        }
    }

    /// Whether a body with these `Content-Encoding` lines may be filed under
    /// this bucket: an unencoded body under any bucket, an encoded one only
    /// under the bucket of its single coding. Stacked codings never.
    fn admits_content_encoding<'a>(self, lines: impl Iterator<Item = &'a str>) -> bool {
        let mut codings = lines
            .flat_map(|line| line.split(','))
            .map(str::trim)
            .filter(|coding| !coding.is_empty() && !coding.eq_ignore_ascii_case("identity"));
        match (codings.next(), codings.next()) {
            (None, _) => true,
            (Some(coding), None) => Self::of_coding(coding) == Some(self),
            (Some(_), Some(_)) => false,
        }
    }
}

/// A cache key, and the [`EncodingBucket`] it files entries under.
///
/// Made only by [`ResponseCache::make_key`], so the bucket
/// [`ResponseCache::put`] checks a response against is always the one in the
/// key it is stored at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheKey {
    text: String,
    bucket: EncodingBucket,
    tenant_id: Option<String>,
    host: String,
}

impl CacheKey {
    /// The key as stored (`[tenant=<id>|]scheme|method|host|port|path?query|ae=<bucket>`).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The encoding bucket the key files entries under.
    #[must_use]
    pub const fn bucket(&self) -> EncodingBucket {
        self.bucket
    }

    /// The tenant owning this cache key, if tenant-scoped.
    #[must_use]
    pub fn tenant_id(&self) -> Option<&str> {
        self.tenant_id.as_deref()
    }

    /// The normalized lowercase site host owning this cache key.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }
}

/// Expires every entry after its own lifetime ([`CachedResponse::max_age`]).
///
/// Without it moka knows only the cache-wide `time_to_live` (`max_ttl_secs`),
/// so every entry lived that long whatever lifetime the origin had given it.
struct EntryLifetime;

impl Expiry<String, Arc<CachedResponse>> for EntryLifetime {
    fn expire_after_create(
        &self,
        _key: &String,
        value: &Arc<CachedResponse>,
        _created_at: Instant,
    ) -> Option<Duration> {
        Some(Duration::from_secs(value.max_age))
    }

    /// A re-insert under the same key (two concurrent misses both storing)
    /// carries its own lifetime; the default would keep the old one.
    fn expire_after_update(
        &self,
        _key: &String,
        value: &Arc<CachedResponse>,
        _updated_at: Instant,
        _duration_until_expiry: Option<Duration>,
    ) -> Option<Duration> {
        Some(Duration::from_secs(value.max_age))
    }
}

/// Shared response cache
pub struct ResponseCache {
    inner: Cache<String, Arc<CachedResponse>>,
    stats: Arc<CacheStats>,
    /// Lifetime of a `public` response that names no lifetime of its own,
    /// already capped at `max_ttl` (see [`Self::store_lifetime`]).
    default_ttl: Duration,
    max_ttl: Duration,
    /// Total byte budget (`max_size_mb` × 1 MiB, floored at [`MIN_CACHE_BYTES`]).
    max_bytes: u64,
    /// Largest single entry that will be admitted, in bytes.
    max_entry_bytes: u64,
    /// Sites whose responses may be cached, lower-cased: `HostConfig::host`
    /// values from `[cache] hosts`. Empty means no site.
    hosts: Box<[String]>,
    /// Monotonic generation bumped on every full cache flush.
    global_gen: AtomicU64,
    /// Per-tenant monotonic generation bumped on every tenant flush.
    tenant_gens: DashMap<String, u64>,
    /// Per-host (lowercased) monotonic generation bumped on every host purge.
    host_gens: DashMap<String, u64>,
    /// Monotonic sequence for purge receipt operation IDs.
    op_seq: AtomicU64,
}

impl ResponseCache {
    /// Build the proxy's cache from `[cache]`, or `None` when nothing may be
    /// cached: `enabled = false` (the default), or no site listed in `hosts`.
    ///
    /// The cache is opt-in per host. `enabled = true` on its own caches
    /// nothing, which is what keeps a configuration written for the old
    /// cache-every-host default from silently turning this WAF into a shared
    /// cache for every site.
    #[must_use]
    pub fn from_config(config: &CacheConfig) -> Option<Arc<Self>> {
        if !config.enabled {
            return None;
        }
        let hosts: Vec<String> = config
            .hosts
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        if hosts.is_empty() {
            return None;
        }
        Some(Self::build(
            config.max_size_mb,
            config.default_ttl_secs,
            config.max_ttl_secs,
            hosts.into_boxed_slice(),
        ))
    }

    /// Create a new cache bounded by **bytes**.
    ///
    /// `max_size_mb` is converted to a byte budget and handed to moka as a
    /// *weighted* capacity: every entry is charged [`entry_weight`] bytes
    /// (body, headers, key and fixed bookkeeping) and moka evicts until the
    /// sum of those weights is within budget.
    ///
    /// Without a weigher moka's `max_capacity` counts **entries**, which is
    /// what this cache used to do: `max_size_mb = 256` meant 4 096 entries of
    /// up to 8 MiB each — a nominal 256 MiB budget that permitted ~32 GiB of
    /// resident response bodies. The weigher is what makes the configured
    /// number mean what it says.
    ///
    /// A single entry may not exceed `budget / 16` (see [`MAX_ENTRY_FRACTION`]);
    /// larger responses are refused by [`Self::put`] rather than admitted and
    /// never truncated.
    ///
    /// A cache built here admits **no** site ([`Self::admits_host`] is always
    /// `false`); it is what the management API holds when the proxy has no
    /// cache. The proxy's cache comes from [`Self::from_config`].
    pub fn new(max_size_mb: u64, default_ttl_secs: u64, max_ttl_secs: u64) -> Arc<Self> {
        Self::build(max_size_mb, default_ttl_secs, max_ttl_secs, Box::default())
    }

    fn build(max_size_mb: u64, default_ttl_secs: u64, max_ttl_secs: u64, hosts: Box<[String]>) -> Arc<Self> {
        // `[cache]` validation already refuses more; clamped again here so a
        // cache built from an unvalidated config can never hand moka a
        // time-to-live it refuses by panicking.
        let max_ttl_secs = max_ttl_secs.min(CacheConfig::TTL_LIMIT_SECS);
        // MiB → bytes. Saturating: an absurd `max_size_mb` clamps to u64::MAX
        // instead of wrapping to a tiny budget.
        let max_bytes = max_size_mb.saturating_mul(1024 * 1024).max(MIN_CACHE_BYTES);
        // Clamped to u32::MAX because no entry can ever weigh more than that.
        let max_entry_bytes = (max_bytes / MAX_ENTRY_FRACTION).min(u64::from(u32::MAX));
        let stats = Arc::new(CacheStats::default());
        let evict_stats = Arc::clone(&stats);

        let inner = Cache::builder()
            .max_capacity(max_bytes)
            // Required so `invalidate_entries_if` (tenant and host purges) works instead
            // of returning `PredicateError::InvalidationClosuresDisabled`.
            .support_invalidation_closures()
            // O(1): the weight was computed once, at insert time.
            .weigher(|_key: &String, value: &Arc<CachedResponse>| value.weight)
            .eviction_listener(move |_key, _value, cause| {
                // Only involuntary removals are "evictions"; an operator
                // purging a key is not cache pressure.
                if matches!(cause, RemovalCause::Size | RemovalCause::Expired) {
                    waf_common::metrics::record_budget_event(waf_common::metrics::BudgetEvent::CacheEviction);
                    evict_stats.evictions.fetch_add(1, Ordering::Relaxed);
                }
            })
            // Per-entry lifetime; `time_to_live` stays as the hard ceiling.
            .expire_after(EntryLifetime)
            .time_to_live(Duration::from_secs(max_ttl_secs))
            .build();

        Arc::new(Self {
            inner,
            stats,
            default_ttl: Duration::from_secs(default_ttl_secs.min(max_ttl_secs)),
            max_ttl: Duration::from_secs(max_ttl_secs),
            max_bytes,
            max_entry_bytes,
            hosts,
            global_gen: AtomicU64::new(0),
            tenant_gens: DashMap::new(),
            host_gens: DashMap::new(),
            op_seq: AtomicU64::new(0),
        })
    }

    /// Whether responses for this site may be served from, or stored in, the
    /// cache: `host` (a `HostConfig::host`) is listed in `[cache] hosts`,
    /// compared ASCII case-insensitively. No wildcards.
    #[must_use]
    pub fn admits_host(&self, host: &str) -> bool {
        self.hosts.iter().any(|h| h.eq_ignore_ascii_case(host))
    }

    /// The opted-in sites, lower-cased, in configuration order.
    #[must_use]
    pub fn hosts(&self) -> &[String] {
        &self.hosts
    }

    /// Total byte budget this cache will keep its contents within.
    pub const fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Largest single entry (bytes) that [`Self::put`] will admit.
    ///
    /// The proxy reads this to stop buffering a response body it already knows
    /// the cache would refuse.
    pub const fn max_entry_bytes(&self) -> u64 {
        self.max_entry_bytes
    }

    /// Record a response refused for size **before** it reached [`Self::put`].
    ///
    /// The proxy abandons its accumulation buffer as soon as a body passes the
    /// size it could ever store, so the refusal never reaches `put` and would
    /// otherwise go uncounted — leaving `oversize_rejects` reading 0 on a node
    /// that is in fact refusing responses all day. Calling this keeps the
    /// counter meaning what its name says on the path that actually produces
    /// refusals.
    pub fn note_oversize_reject(&self) {
        waf_common::metrics::record_budget_event(waf_common::metrics::BudgetEvent::CacheOversizeReject);
        self.stats.oversize_rejects.fetch_add(1, Ordering::Relaxed);
    }

    /// Build the cache key for a request.
    ///
    /// The key incorporates every request dimension that can change the response
    /// so that entries can never collide across origins or content negotiation:
    ///
    /// * `scheme` (`http`/`https`) + `host` + `port` — a request for
    ///   `https://a.com:443` must not be served from an `http://a.com:80` entry.
    /// * `method` — `GET` and `HEAD` are cached under distinct keys.
    /// * `path` + `query`.
    /// * the request's [`EncodingBucket`] (the `Accept-Encoding` Vary
    ///   dimension) — together with the `Content-Encoding` check in
    ///   [`Self::store_lifetime`], prevents handing a `br`-encoded body to a
    ///   client that only advertised `gzip`.
    ///
    /// Fields are `|`-separated (a byte that cannot appear in a host, scheme,
    /// method or bucket name) so the segments are unambiguous.
    pub fn make_key(
        scheme: &str,
        method: &str,
        host: &str,
        port: u16,
        path: &str,
        query: &str,
        bucket: EncodingBucket,
    ) -> CacheKey {
        let ae = bucket.as_str();
        CacheKey {
            text: format!("{scheme}|{method}|{host}|{port}|{path}?{query}|ae={ae}"),
            bucket,
            tenant_id: None,
            host: host.trim().to_ascii_lowercase(),
        }
    }

    /// Build a tenant-scoped cache key so separate tenants can never share or
    /// collide on cached responses.
    #[must_use]
    pub fn make_tenant_key(
        tenant_id: &str,
        scheme: &str,
        method: &str,
        host: &str,
        port: u16,
        path: &str,
        query: &str,
        bucket: EncodingBucket,
    ) -> CacheKey {
        let ae = bucket.as_str();
        let tenant = tenant_id.trim();
        CacheKey {
            text: format!("tenant={tenant}|{scheme}|{method}|{host}|{port}|{path}?{query}|ae={ae}"),
            bucket,
            tenant_id: Some(tenant.to_owned()),
            host: host.trim().to_ascii_lowercase(),
        }
    }

    /// Snapshot the current invalidation generations for `key` before an
    /// upstream fetch starts so a concurrent purge fences off stale fills.
    #[must_use]
    pub fn snapshot_generation(&self, key: &CacheKey) -> CacheGeneration {
        let global = self.global_gen.load(Ordering::Acquire);
        let tenant = key
            .tenant_id
            .as_deref()
            .and_then(|t| self.tenant_gens.get(t).map(|v| *v))
            .unwrap_or(0);
        let host = self.host_gens.get(&key.host).map_or(0, |v| *v);
        CacheGeneration { global, tenant, host }
    }

    /// Return `true` iff no global, tenant, or host purge has advanced past `generation`.
    #[must_use]
    pub fn is_generation_current(&self, key: &CacheKey, generation: CacheGeneration) -> bool {
        if self.global_gen.load(Ordering::Acquire) != generation.global {
            return false;
        }
        let current_tenant = key
            .tenant_id
            .as_deref()
            .and_then(|t| self.tenant_gens.get(t).map(|v| *v))
            .unwrap_or(0);
        if current_tenant != generation.tenant {
            return false;
        }
        let current_host = self.host_gens.get(&key.host).map_or(0, |v| *v);
        current_host == generation.host
    }

    fn next_operation_id(&self, scope: &str) -> String {
        let seq = self.op_seq.fetch_add(1, Ordering::Relaxed) + 1;
        format!("cache-{scope}-{seq}")
    }

    /// Invalidate every cached entry belonging to `tenant_id` without touching
    /// any other tenant's cached responses, returning a truthful receipt.
    pub async fn flush_tenant_with_receipt(&self, tenant_id: &str) -> CachePurgeReceipt {
        let target = tenant_id.trim().to_owned();
        let generation = {
            let mut entry = self.tenant_gens.entry(target.clone()).or_insert(0);
            *entry = entry.saturating_add(1);
            *entry
        };
        let op_id = self.next_operation_id("tenant");
        let evicted = Arc::new(AtomicU64::new(0));
        let evicted_counter = Arc::clone(&evicted);
        let match_tenant = target.clone();
        match self.inner.invalidate_entries_if(move |_k, v| {
            let matched = v.tenant_id.as_deref() == Some(match_tenant.as_str());
            if matched {
                evicted_counter.fetch_add(1, Ordering::Relaxed);
            }
            matched
        }) {
            Ok(_predicate_id) => {
                self.inner.run_pending_tasks().await;
                let count = evicted.load(Ordering::Relaxed);
                CachePurgeReceipt {
                    operation_id: op_id,
                    scope: "tenant".to_owned(),
                    target,
                    status: if count > 0 { "completed" } else { "no_match" }.to_owned(),
                    evicted_entries: count,
                    generation,
                    error: None,
                }
            }
            Err(err) => {
                warn!(tenant_id = %target, error = %err, "tenant cache invalidation failed");
                CachePurgeReceipt {
                    operation_id: op_id,
                    scope: "tenant".to_owned(),
                    target,
                    status: "failed".to_owned(),
                    evicted_entries: 0,
                    generation,
                    error: Some(err.to_string()),
                }
            }
        }
    }

    /// Invalidate every cached entry belonging to `tenant_id` without touching
    /// any other tenant's cached responses.
    pub async fn flush_tenant(&self, tenant_id: &str) {
        let _ = self.flush_tenant_with_receipt(tenant_id).await;
    }

    /// Look up a cached response.  Returns `None` on miss.
    pub async fn get(&self, key: &CacheKey) -> Option<Arc<CachedResponse>> {
        let key = key.as_str();
        let result = self.inner.get(key).await;
        if result.is_some() {
            self.stats.hits.fetch_add(1, Ordering::Relaxed);
            trace!(key = %key, "cache hit");
        } else {
            self.stats.misses.fetch_add(1, Ordering::Relaxed);
            trace!(key = %key, "cache miss");
        }
        result
    }

    /// How long a response may be stored, or why it may not be stored at all.
    ///
    /// The single store decision, run by the proxy before it buffers a body
    /// and again by [`Self::put`]. `headers` are the response headers as
    /// `(name, value)` pairs, every line of a repeated name included.
    ///
    /// `bucket` is the [`EncodingBucket`] of the key the response would be
    /// stored at. Stored only when **all** of these hold:
    ///
    /// * the status is `200` — never `206` or any other status;
    /// * there is no `Set-Cookie`;
    /// * `Vary` is absent or names only `Accept-Encoding`, which the bucket
    ///   and the `Content-Encoding` check cover; `Vary: *` or any other member
    ///   refuses the store;
    /// * `Content-Encoding` is absent or `identity`, or names the bucket's own
    ///   coding (`gzip`/`x-gzip`, `br` or `deflate`) and nothing else;
    /// * `Cache-Control` explicitly opts in to shared caching: it has `public`
    ///   or `s-maxage`, and none of `no-store`, `no-cache` or `private`. A bare
    ///   `max-age` does not qualify (a response to a request this cache cannot
    ///   see was personal, such as one with an API key in a custom header, may
    ///   carry one), nor does `Expires`, nor a response without
    ///   `Cache-Control`.
    ///
    /// The lifetime is `s-maxage` if present, else `max-age`, capped at
    /// `max_ttl_secs`. A `public` response with neither is held for
    /// `default_ttl_secs`, also capped at `max_ttl_secs`. A lifetime of zero,
    /// an unparsable (anything but digits, optionally quoted), negative or
    /// repeated `s-maxage`/`max-age`, `must-revalidate`/`proxy-revalidate`
    /// without a lifetime, and a `Cache-Control` line with an unterminated
    /// quoted string all mean not stored: this cache never revalidates.
    pub fn store_lifetime(
        &self,
        bucket: EncodingBucket,
        status: u16,
        headers: &[(String, String)],
    ) -> Result<Duration, StoreRefusal> {
        if status != 200 {
            return Err(StoreRefusal::Status);
        }
        // Never cache a response that sets a cookie: it is, by definition,
        // user/session specific and caching it would serve one user's cookie
        // (and cached body) to everyone else.
        if header_lines(headers, "set-cookie").next().is_some() {
            return Err(StoreRefusal::SetCookie);
        }
        if !vary_is_covered_by_key(header_lines(headers, "vary")) {
            return Err(StoreRefusal::Vary);
        }
        // What the origin negotiated is what decides who can decode the body,
        // not what the key assumed: a `br, zstd` request answered in `zstd`
        // must not be filed where a `gzip, deflate, br` client will find it.
        if !bucket.admits_content_encoding(header_lines(headers, "content-encoding")) {
            return Err(StoreRefusal::ContentEncoding);
        }
        let directives =
            CacheDirectives::parse(header_lines(headers, "cache-control")).ok_or(StoreRefusal::Malformed)?;
        let lifetime = directives.shared_lifetime(self.default_ttl)?;
        let ttl = lifetime.min(self.max_ttl);
        if ttl.is_zero() {
            return Err(StoreRefusal::NoLifetime);
        }
        Ok(ttl)
    }

    /// Store a response if [`Self::store_lifetime`] admits it under the key's
    /// own [`EncodingBucket`] and no purge has invalidated `generation` since
    /// the upstream fetch started.
    ///
    /// Returns `false` if the response must not be cached or was fenced out by
    /// a concurrent purge.
    pub async fn put_if_fresh(
        &self,
        key: CacheKey,
        generation: CacheGeneration,
        status: u16,
        headers: Vec<(String, String)>,
        body: Bytes,
    ) -> bool {
        if !self.is_generation_current(&key, generation) {
            debug!(key = %key.text, "skipping stale cache fill: invalidated while in flight");
            return false;
        }
        let ttl = match self.store_lifetime(key.bucket, status, &headers) {
            Ok(ttl) => ttl,
            Err(reason) => {
                debug!(key = %key.text, ?reason, "skipping cache: response not storable");
                return false;
            }
        };

        // Per-entry admission cap. Refuse the whole response — never store a
        // truncated body, which would serve a corrupt response on every
        // subsequent hit.
        let weight = entry_weight(key.text.len(), &headers, body.len());
        if u64::from(weight) > self.max_entry_bytes {
            debug!(
                key = %key.text,
                weight,
                max_entry_bytes = self.max_entry_bytes,
                "skipping cache: entry exceeds the per-entry size cap"
            );
            waf_common::metrics::record_budget_event(waf_common::metrics::BudgetEvent::CacheOversizeReject);
            self.stats.oversize_rejects.fetch_add(1, Ordering::Relaxed);
            return false;
        }

        let entry = Arc::new(CachedResponse {
            status,
            headers,
            body,
            max_age: ttl.as_secs(),
            tenant_id: key.tenant_id.clone(),
            host: key.host.clone(),
            weight,
        });

        let key_text = key.text.clone();
        self.inner.insert(key_text.clone(), entry).await;
        // Re-check generation after insert to close the narrow race where a
        // purge ran concurrently with `insert`.
        if !self.is_generation_current(&key, generation) {
            self.inner.remove(&key_text).await;
            self.inner.run_pending_tasks().await;
            debug!(key = %key_text, "evicted cache fill that raced with purge");
            return false;
        }
        self.stats.stores.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Store a response if [`Self::store_lifetime`] admits it under the key's
    /// own [`EncodingBucket`].
    ///
    /// Returns `false` if the response must not be cached.
    pub async fn put(&self, key: CacheKey, status: u16, headers: Vec<(String, String)>, body: Bytes) -> bool {
        let generation = self.snapshot_generation(&key);
        self.put_if_fresh(key, generation, status, headers, body).await
    }

    /// Invalidate all entries for a given host using structured entry metadata
    /// (works for both tenant-scoped and non-tenant keys) and return a receipt.
    pub async fn purge_host_with_receipt(&self, host: &str) -> CachePurgeReceipt {
        let target = host.trim().to_ascii_lowercase();
        let generation = {
            let mut entry = self.host_gens.entry(target.clone()).or_insert(0);
            *entry = entry.saturating_add(1);
            *entry
        };
        let op_id = self.next_operation_id("host");
        let evicted = Arc::new(AtomicU64::new(0));
        let evicted_counter = Arc::clone(&evicted);
        let match_host = target.clone();
        match self.inner.invalidate_entries_if(move |_k, v| {
            let matched = v.host.eq_ignore_ascii_case(&match_host);
            if matched {
                evicted_counter.fetch_add(1, Ordering::Relaxed);
            }
            matched
        }) {
            Ok(_predicate_id) => {
                self.inner.run_pending_tasks().await;
                let count = evicted.load(Ordering::Relaxed);
                CachePurgeReceipt {
                    operation_id: op_id,
                    scope: "host".to_owned(),
                    target,
                    status: if count > 0 { "completed" } else { "no_match" }.to_owned(),
                    evicted_entries: count,
                    generation,
                    error: None,
                }
            }
            Err(err) => {
                warn!(host = %target, error = %err, "host cache invalidation failed");
                CachePurgeReceipt {
                    operation_id: op_id,
                    scope: "host".to_owned(),
                    target,
                    status: "failed".to_owned(),
                    evicted_entries: 0,
                    generation,
                    error: Some(err.to_string()),
                }
            }
        }
    }

    /// Invalidate all entries for a given host.
    pub async fn purge_host(&self, host: &str) {
        let _ = self.purge_host_with_receipt(host).await;
    }

    /// Invalidate a single cache key and return a receipt.
    pub async fn purge_key_with_receipt(&self, key: &str) -> CachePurgeReceipt {
        let op_id = self.next_operation_id("key");
        let generation = self.global_gen.load(Ordering::Acquire);
        let removed = self.inner.remove(key).await.is_some();
        self.inner.run_pending_tasks().await;
        CachePurgeReceipt {
            operation_id: op_id,
            scope: "key".to_owned(),
            target: key.to_owned(),
            status: if removed { "completed" } else { "no_match" }.to_owned(),
            evicted_entries: u64::from(removed),
            generation,
            error: None,
        }
    }

    /// Invalidate a single cache key.
    pub async fn purge_key(&self, key: &str) {
        let _ = self.purge_key_with_receipt(key).await;
    }

    /// Flush the entire cache and return a receipt.
    pub async fn flush_with_receipt(&self) -> CachePurgeReceipt {
        let generation = self.global_gen.fetch_add(1, Ordering::AcqRel) + 1;
        let op_id = self.next_operation_id("global");
        self.inner.run_pending_tasks().await;
        let before = self.inner.entry_count();
        self.inner.invalidate_all();
        self.inner.run_pending_tasks().await;
        CachePurgeReceipt {
            operation_id: op_id,
            scope: "global".to_owned(),
            target: "*".to_owned(),
            status: if before > 0 { "completed" } else { "no_match" }.to_owned(),
            evicted_entries: before,
            generation,
            error: None,
        }
    }

    /// Flush the entire cache.
    pub async fn flush(&self) {
        let _ = self.flush_with_receipt().await;
    }

    /// Return current statistics.
    pub fn stats(&self) -> CacheStatsSnapshot {
        self.stats.snapshot()
    }

    /// Approximate entry count.
    pub fn entry_count(&self) -> u64 {
        self.inner.entry_count()
    }

    /// Settle moka's pending maintenance and report `(entries, bytes)`.
    ///
    /// moka applies inserts and evictions from a write buffer during
    /// housekeeping, so [`Self::entry_count`] and the weighted size are only
    /// approximate until that buffer is drained. This forces the drain first,
    /// which makes the numbers exact — at a cost that is fine for the admin
    /// stats endpoint and would not be on the request path.
    pub async fn usage(&self) -> (u64, u64) {
        self.inner.run_pending_tasks().await;
        (self.inner.entry_count(), self.inner.weighted_size())
    }
}

// ─── Request admission ────────────────────────────────────────────────────────

/// Why a request is neither served from nor stored in the shared cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestBypass {
    /// Not `GET` or `HEAD`.
    Method,
    /// `Authorization`, `Proxy-Authorization` or `Cookie`: the response is
    /// specific to this client.
    Credentials,
    /// `Range` or `If-Range`: the origin may answer with a fragment (`206`).
    Range,
    /// `If-Match`, `If-None-Match`, `If-Modified-Since` or
    /// `If-Unmodified-Since`: the answer depends on what this client holds.
    Conditional,
    /// The request carries a body (`Transfer-Encoding`, or a `Content-Length`
    /// other than `0`), which the key does not cover.
    Body,
    /// `Upgrade`: a protocol switch, never a cacheable exchange.
    Upgrade,
    /// An `Accept-Encoding` line that is not valid UTF-8 or whose weights
    /// cannot be read, or one that refuses an unencoded body (`identity;q=0`,
    /// or `*;q=0` without `identity`): no [`EncodingBucket`] fits it.
    AcceptEncoding,
    /// The authority the request was routed on is not the site's canonical
    /// spelling (another port, an explicit default port, brackets around a
    /// hostname, a trailing dot): the origin receives that `Host` verbatim,
    /// and the key does not cover it.
    Authority,
    /// A request target (path or query) that is not valid UTF-8: the key could
    /// only hold a lossy rendering of it, shared by every target that renders
    /// alike.
    Target,
}

/// The cache key of a request to an opted-in site, or why the request
/// bypasses the shared cache.
///
/// `scheme` is the scheme the client used (`http`/`https`), `authority` the
/// authority the request was routed on (`Host`, or `:authority` on h2), and
/// `site` the site it was routed to. On top of [`cacheable_request`], the
/// target must be valid UTF-8 and `authority` must be the site's canonical
/// spelling, ASCII case aside: `host`, or `host:port` when the site is not on
/// the scheme's default port. Any other spelling bypasses the cache.
///
/// Site opt-in ([`ResponseCache::admits_host`]) and an h2 body announced only
/// by the stream state are the caller's to check.
pub fn request_key(
    scheme: &str,
    authority: &str,
    site: &HostConfig,
    head: &RequestHeader,
) -> Result<CacheKey, RequestBypass> {
    // Judged before the target, as it always was: a request that may not use
    // the cache says why by its method and headers first.
    cacheable_request(head.method.as_str(), &head.headers)?;
    if !head.raw_path_is_utf8() {
        return Err(RequestBypass::Target);
    }
    request_key_parts(scheme, authority, site, head.method.as_str(), &head.headers, &head.uri)
}

/// [`request_key`] for a request held as its parts rather than a Pingora head.
///
/// The HTTP/3 forwarder's: its target is an [`http::Uri`] and so always valid
/// UTF-8. The same rules, so a page is one entry whichever protocol stored it
/// and whichever protocol asks.
pub fn request_key_parts(
    scheme: &str,
    authority: &str,
    site: &HostConfig,
    method: &str,
    headers: &HeaderMap,
    uri: &http::Uri,
) -> Result<CacheKey, RequestBypass> {
    let bucket = cacheable_request(method, headers)?;
    let default_port = if scheme == "https" { 443 } else { 80 };
    if !authority_names_site(authority, default_port, &site.host, site.port) {
        return Err(RequestBypass::Authority);
    }
    if let Some(ref tenant_id) = site.tenant_id {
        return Ok(ResponseCache::make_tenant_key(
            tenant_id,
            scheme,
            method,
            &site.host,
            site.port,
            uri.path(),
            uri.query().unwrap_or(""),
            bucket,
        ));
    }
    Ok(ResponseCache::make_key(
        scheme,
        method,
        &site.host,
        site.port,
        uri.path(),
        uri.query().unwrap_or(""),
        bucket,
    ))
}

/// Whether `authority` is exactly the site's canonical spelling, ASCII case
/// aside: `site_host` when `site_port` is the scheme's `default_port`, and
/// `site_host:site_port` otherwise, with an IPv6 literal in brackets
/// (`[addr]` / `[addr]:port`).
///
/// Every other spelling fails, however equivalent as a URL: an explicit
/// default port (`shop.example:80`), a bracketed hostname (`[shop.example]`),
/// a trailing dot. The origin receives the `Host` verbatim and may build its
/// links from it, so the requests that share a key must all have sent it the
/// same `Host`.
fn authority_names_site(authority: &str, default_port: u16, site_host: &str, site_port: u16) -> bool {
    if site_host.is_empty() {
        return false;
    }
    // A configured IPv6 literal may be written with or without brackets; the
    // authority always carries them.
    let host = if site_host.contains(':') && !site_host.starts_with('[') {
        format!("[{site_host}]")
    } else {
        site_host.to_owned()
    };
    let canonical = if site_port == default_port {
        host
    } else {
        format!("{host}:{site_port}")
    };
    authority.eq_ignore_ascii_case(&canonical)
}

/// Whether a request may use the shared cache, judged from its method and
/// headers alone; on success, the request's [`EncodingBucket`] (the
/// `Accept-Encoding` key dimension).
///
/// Site opt-in ([`ResponseCache::admits_host`]) and an h2 body announced only
/// by the stream state are the caller's to check: neither is visible here.
/// [`request_key`] adds the authority and target checks.
pub fn cacheable_request(method: &str, headers: &HeaderMap) -> Result<EncodingBucket, RequestBypass> {
    if method != "GET" && method != "HEAD" {
        return Err(RequestBypass::Method);
    }
    if headers.contains_key(header::AUTHORIZATION)
        || headers.contains_key(header::PROXY_AUTHORIZATION)
        || headers.contains_key(header::COOKIE)
    {
        return Err(RequestBypass::Credentials);
    }
    if headers.contains_key(header::RANGE) || headers.contains_key(header::IF_RANGE) {
        return Err(RequestBypass::Range);
    }
    if headers.contains_key(header::IF_MATCH)
        || headers.contains_key(header::IF_NONE_MATCH)
        || headers.contains_key(header::IF_MODIFIED_SINCE)
        || headers.contains_key(header::IF_UNMODIFIED_SINCE)
    {
        return Err(RequestBypass::Conditional);
    }
    if headers.contains_key(header::TRANSFER_ENCODING)
        || headers
            .get_all(header::CONTENT_LENGTH)
            .iter()
            .any(|v| v.as_bytes().trim_ascii() != b"0")
    {
        return Err(RequestBypass::Body);
    }
    if headers.contains_key(header::UPGRADE) {
        return Err(RequestBypass::Upgrade);
    }

    // Every `Accept-Encoding` line counts, not just the first: the origin
    // joins them, so a key built from the first alone could file one
    // encoding's body under another's bucket.
    let lines = headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .map(|value| std::str::from_utf8(value.as_bytes()))
        .collect::<Result<Vec<&str>, _>>()
        .map_err(|_| RequestBypass::AcceptEncoding)?;
    encoding_bucket(&lines.join(", ")).ok_or(RequestBypass::AcceptEncoding)
}

// ─── Response admission ───────────────────────────────────────────────────────

/// Why a response is not stored. See [`ResponseCache::store_lifetime`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreRefusal {
    /// Any status but `200`; `206` in particular is only a fragment.
    Status,
    /// `Set-Cookie`: the response belongs to one client.
    SetCookie,
    /// `Vary: *`, or a `Vary` member other than `Accept-Encoding`: the response
    /// depends on a request header the key does not cover.
    Vary,
    /// A `Content-Encoding` other than `identity` that is not the coding of
    /// the key's [`EncodingBucket`], or more than one coding: the entry would
    /// be served to clients that may not decode it.
    ContentEncoding,
    /// `no-store`, `no-cache` or `private`.
    Forbidden,
    /// No explicit opt-in to shared caching: no `Cache-Control`, or one with
    /// neither `public` nor `s-maxage`. A bare `max-age` and `Expires` do not
    /// qualify.
    NoSharedFreshness,
    /// A lifetime of zero, an unparsable, negative or repeated `s-maxage` /
    /// `max-age`, or `must-revalidate` / `proxy-revalidate` without a
    /// lifetime. This cache never revalidates.
    NoLifetime,
    /// A `Cache-Control` line with an unterminated quoted string: what it
    /// allows cannot be read.
    Malformed,
}

/// The values of every line of `name` (ASCII case-insensitive) in a header
/// list.
fn header_lines<'a>(headers: &'a [(String, String)], name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    headers
        .iter()
        .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// `true` when every `Vary` member is `Accept-Encoding` (or there is no `Vary`
/// at all), which the key's [`EncodingBucket`] and the `Content-Encoding` check
/// in [`ResponseCache::store_lifetime`] cover together.
fn vary_is_covered_by_key<'a>(lines: impl Iterator<Item = &'a str>) -> bool {
    lines
        .flat_map(|line| line.split(','))
        .map(str::trim)
        .filter(|member| !member.is_empty())
        .all(|member| member.eq_ignore_ascii_case("accept-encoding"))
}

/// A `max-age` / `s-maxage` directive as parsed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Lifetime {
    #[default]
    Absent,
    Secs(u64),
    /// Unparsable, negative, missing its value, or given twice (RFC 9111
    /// §4.2.1 allows treating a repeated directive as stale).
    Invalid,
}

impl Lifetime {
    /// Record one occurrence of the directive. The value must be
    /// delta-seconds (RFC 9111 §1.2.2): ASCII digits only, optionally in the
    /// quoted-string form recipients accept; `+60`, `-1`, `6.5` and the like
    /// are invalid, as is a number beyond `u64`.
    fn record(&mut self, value: Option<&str>) {
        let secs = value.and_then(|v| {
            let v = v.trim();
            let v = v.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(v);
            if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            v.parse::<u64>().ok()
        });
        *self = match (*self, secs) {
            (Self::Absent, Some(secs)) => Self::Secs(secs),
            _ => Self::Invalid,
        };
    }
}

/// Split one `Cache-Control` line at the commas that separate directives,
/// leaving a comma inside a quoted string (RFC 9110 §5.6.4) alone, so
/// `ext="a, max-age=3600"` stays one (unknown) directive. `None` when a quoted
/// string is not closed.
fn split_directives(line: &str) -> Option<Vec<&str>> {
    let mut quoted = false;
    let mut escaped = false;
    let directives: Vec<&str> = line
        .split(|c: char| {
            if quoted {
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == '"' {
                    quoted = false;
                }
                false
            } else if c == '"' {
                quoted = true;
                false
            } else {
                c == ','
            }
        })
        .collect();
    (!quoted).then_some(directives)
}

/// The `Cache-Control` directives the store decision reads.
#[derive(Debug, Default)]
struct CacheDirectives {
    public: bool,
    forbidden: bool,
    must_revalidate: bool,
    s_maxage: Lifetime,
    max_age: Lifetime,
}

impl CacheDirectives {
    /// Parse every `Cache-Control` line. Directive names are matched whole and
    /// case-insensitively; `private="field"` and `no-cache="field"` forbid the
    /// store as their bare forms do. Commas inside quoted strings do not split
    /// directives. Unknown directives are ignored. `None` when a line has an
    /// unterminated quoted string.
    fn parse<'a>(lines: impl Iterator<Item = &'a str>) -> Option<Self> {
        let mut d = Self::default();
        let mut directives = Vec::new();
        for line in lines {
            directives.extend(split_directives(line)?);
        }
        for directive in directives {
            let (name, value) = match directive.split_once('=') {
                Some((name, value)) => (name.trim(), Some(value)),
                None => (directive.trim(), None),
            };
            if name.eq_ignore_ascii_case("public") {
                d.public = true;
            } else if name.eq_ignore_ascii_case("private")
                || name.eq_ignore_ascii_case("no-store")
                || name.eq_ignore_ascii_case("no-cache")
            {
                d.forbidden = true;
            } else if name.eq_ignore_ascii_case("must-revalidate") || name.eq_ignore_ascii_case("proxy-revalidate") {
                d.must_revalidate = true;
            } else if name.eq_ignore_ascii_case("s-maxage") {
                d.s_maxage.record(value);
            } else if name.eq_ignore_ascii_case("max-age") {
                d.max_age.record(value);
            }
        }
        Some(d)
    }

    /// The lifetime a shared cache may keep this response for, before the
    /// `max_ttl` cap; `public_default` is what a bare `public` gets.
    ///
    /// Only `public` or `s-maxage` opts a response in to shared caching. A
    /// bare `max-age` is a lifetime for whoever may keep the response, which a
    /// response personalised by a request header this cache does not see (an
    /// API key in a custom header, say) carries just as well.
    const fn shared_lifetime(&self, public_default: Duration) -> Result<Duration, StoreRefusal> {
        if self.forbidden {
            return Err(StoreRefusal::Forbidden);
        }
        match (self.s_maxage, self.max_age) {
            (Lifetime::Invalid, _) | (_, Lifetime::Invalid) => Err(StoreRefusal::NoLifetime),
            (Lifetime::Absent, _) if !self.public => Err(StoreRefusal::NoSharedFreshness),
            // `s-maxage` opts in on its own; `max-age` only behind `public`.
            (Lifetime::Secs(secs), _) | (Lifetime::Absent, Lifetime::Secs(secs)) => Ok(Duration::from_secs(secs)),
            (Lifetime::Absent, Lifetime::Absent) if self.must_revalidate => Err(StoreRefusal::NoLifetime),
            (Lifetime::Absent, Lifetime::Absent) => Ok(public_default),
        }
    }
}

/// The [`EncodingBucket`] of a request's (joined) `Accept-Encoding` value, or
/// `None` when no bucket fits it.
///
/// Codings are matched as whole tokens, case-insensitively, `x-gzip` as
/// `gzip`. A coding is accepted when listed with a weight above zero, or not
/// listed while `*` is (RFC 9110 §12.5.3); `q=0` refuses it, and a coding
/// listed more than once is accepted only if every listing accepts it. The
/// bucket is the first accepted of `br`, `gzip`, `deflate`, which mirrors what
/// most origins pick, else `identity`; an empty value is `identity`.
///
/// `None` when the value refuses an unencoded body (`identity;q=0`, or `*;q=0`
/// without `identity`), since every bucket must be able to serve one, or when
/// a parameter is not a readable weight (`q=` with a qvalue).
fn encoding_bucket(value: &str) -> Option<EncodingBucket> {
    // Per coding: `None` when not listed, else whether every listing accepts it.
    let (mut br, mut gzip, mut deflate, mut identity, mut any) = (None, None, None, None, None);
    for element in value.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let (coding, params) = element.split_once(';').unwrap_or((element, ""));
        let mut accepted = true;
        for param in params.split(';').map(str::trim).filter(|p| !p.is_empty()) {
            let (name, weight) = param.split_once('=')?;
            if !name.trim().eq_ignore_ascii_case("q") {
                return None;
            }
            accepted = qvalue_is_positive(weight.trim())?;
        }
        let coding = coding.trim();
        let slot = if coding == "*" {
            &mut any
        } else if coding.eq_ignore_ascii_case("identity") {
            &mut identity
        } else {
            match EncodingBucket::of_coding(coding) {
                Some(EncodingBucket::Br) => &mut br,
                Some(EncodingBucket::Gzip) => &mut gzip,
                Some(EncodingBucket::Deflate) => &mut deflate,
                Some(EncodingBucket::Identity) | None => continue,
            }
        };
        *slot = Some(slot.unwrap_or(true) && accepted);
    }
    if !identity.or(any).unwrap_or(true) {
        return None;
    }
    let accepts = |listed: Option<bool>| listed.or(any).unwrap_or(false);
    Some(if accepts(br) {
        EncodingBucket::Br
    } else if accepts(gzip) {
        EncodingBucket::Gzip
    } else if accepts(deflate) {
        EncodingBucket::Deflate
    } else {
        EncodingBucket::Identity
    })
}

/// Whether a qvalue (RFC 9110 §12.4.2: `0` to `1` with at most three
/// decimals) is above zero; `None` when it is not a qvalue.
fn qvalue_is_positive(qvalue: &str) -> Option<bool> {
    let (int, frac) = qvalue.split_once('.').unwrap_or((qvalue, ""));
    if frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match int {
        "0" => Some(frac.bytes().any(|b| b != b'0')),
        "1" if frac.bytes().all(|b| b == b'0') => Some(true),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Headers of a response that explicitly allows shared caching.
    fn shared(extra: &[(&str, &str)]) -> Vec<(String, String)> {
        let mut headers = vec![("cache-control".to_string(), "public, max-age=60".to_string())];
        headers.extend(extra.iter().map(|(n, v)| ((*n).to_string(), (*v).to_string())));
        headers
    }

    fn lines(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(n, v)| ((*n).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn make_key_includes_scheme_host_port_and_method() {
        let http = ResponseCache::make_key("http", "GET", "a.com", 80, "/x", "", EncodingBucket::Identity);
        let https = ResponseCache::make_key("https", "GET", "a.com", 443, "/x", "", EncodingBucket::Identity);
        let head = ResponseCache::make_key("http", "HEAD", "a.com", 80, "/x", "", EncodingBucket::Identity);
        // scheme+port and method are part of the key → no collisions.
        assert_ne!(http, https);
        assert_ne!(http, head);
    }

    #[test]
    fn make_key_varies_on_the_encoding_bucket() {
        let key = |bucket| ResponseCache::make_key("http", "GET", "a.com", 80, "/x", "", bucket);
        let gz = key(EncodingBucket::Gzip);
        // A br-capable client must not share an entry with a gzip-only client.
        assert_ne!(gz, key(EncodingBucket::Br));
        assert_ne!(gz, key(EncodingBucket::Identity));
        assert_eq!(gz, key(EncodingBucket::Gzip));
        assert_eq!(gz.bucket(), EncodingBucket::Gzip);
        assert_eq!(gz.as_str(), "http|GET|a.com|80|/x?|ae=gzip");
    }

    #[test]
    fn encoding_bucket_prefers_br_then_gzip_then_deflate() {
        assert_eq!(encoding_bucket("gzip, deflate, br"), Some(EncodingBucket::Br));
        assert_eq!(encoding_bucket("gzip, deflate, br, zstd"), Some(EncodingBucket::Br));
        assert_eq!(encoding_bucket("gzip, deflate"), Some(EncodingBucket::Gzip));
        assert_eq!(encoding_bucket("deflate"), Some(EncodingBucket::Deflate));
        assert_eq!(encoding_bucket(""), Some(EncodingBucket::Identity));
        assert_eq!(encoding_bucket("identity"), Some(EncodingBucket::Identity));
        assert_eq!(encoding_bucket("GZip, BR"), Some(EncodingBucket::Br));
    }

    #[test]
    fn encoding_bucket_reads_weights_wildcards_and_aliases() {
        // q=0 refuses a coding, in any spelling of zero.
        assert_eq!(encoding_bucket("br;q=0, gzip"), Some(EncodingBucket::Gzip));
        assert_eq!(encoding_bucket("br; q=0.000, gzip;Q=0.5"), Some(EncodingBucket::Gzip));
        assert_eq!(encoding_bucket("gzip;q=0"), Some(EncodingBucket::Identity));
        assert_eq!(encoding_bucket("gzip;q=0, identity"), Some(EncodingBucket::Identity));
        assert_eq!(encoding_bucket("gzip, br;q=0.1"), Some(EncodingBucket::Br));
        assert_eq!(encoding_bucket("gzip;q=1.0"), Some(EncodingBucket::Gzip));
        // A coding listed twice is accepted only if every listing accepts it.
        assert_eq!(encoding_bucket("br, br;q=0, gzip"), Some(EncodingBucket::Gzip));
        // `*` accepts every coding not listed.
        assert_eq!(encoding_bucket("*"), Some(EncodingBucket::Br));
        assert_eq!(encoding_bucket("br;q=0, *"), Some(EncodingBucket::Gzip));
        assert_eq!(encoding_bucket("*;q=0, identity"), Some(EncodingBucket::Identity));
        // `x-gzip` is `gzip`; tokens are matched whole, never as prefixes.
        assert_eq!(encoding_bucket("x-gzip"), Some(EncodingBucket::Gzip));
        assert_eq!(encoding_bucket("brotli"), Some(EncodingBucket::Identity));
        assert_eq!(encoding_bucket("gzipped, deflated"), Some(EncodingBucket::Identity));
        // A coding without a bucket leaves the request in `identity`.
        assert_eq!(encoding_bucket("zstd"), Some(EncodingBucket::Identity));
    }

    #[test]
    fn encoding_bucket_refuses_what_no_bucket_fits() {
        for value in [
            // No unencoded body accepted.
            "identity;q=0",
            "gzip, identity;q=0",
            "*;q=0",
            "br;q=0, *;q=0",
            // Unreadable weights or parameters.
            "gzip;q=2",
            "gzip;q=0.0001",
            "gzip;q=+1",
            "gzip;q=",
            "gzip;level=9",
            "gzip;q",
        ] {
            assert_eq!(encoding_bucket(value), None, "{value}");
        }
        // `identity` listed with a weight overrides `*;q=0`.
        assert_eq!(encoding_bucket("*;q=0, identity;q=0.5"), Some(EncodingBucket::Identity));
    }

    #[tokio::test]
    async fn does_not_cache_response_with_set_cookie() {
        let cache = ResponseCache::new(8, 60, 3600);
        let key = ResponseCache::make_key("http", "GET", "a.com", 80, "/x", "", EncodingBucket::Identity);
        let stored = cache
            .put(
                key.clone(),
                200,
                shared(&[("set-cookie", "sid=abc")]),
                Bytes::from_static(b"body"),
            )
            .await;
        assert!(!stored, "responses with Set-Cookie must never be cached");
        assert!(cache.get(&key).await.is_none());
    }

    #[tokio::test]
    async fn caches_plain_get_and_serves_hit() {
        let cache = ResponseCache::new(8, 60, 3600);
        let key = ResponseCache::make_key("http", "GET", "a.com", 80, "/x", "", EncodingBucket::Identity);
        let stored = cache
            .put(
                key.clone(),
                200,
                shared(&[("content-type", "text/plain")]),
                Bytes::from_static(b"hello"),
            )
            .await;
        assert!(stored);
        let hit = cache.get(&key).await.expect("expected a cache hit");
        assert_eq!(hit.status, 200);
        assert_eq!(hit.body, Bytes::from_static(b"hello"));
    }

    #[tokio::test]
    async fn respects_no_store_cache_control() {
        let cache = ResponseCache::new(8, 60, 3600);
        let key = ResponseCache::make_key("http", "GET", "a.com", 80, "/x", "", EncodingBucket::Identity);
        let stored = cache
            .put(
                key.clone(),
                200,
                lines(&[("cache-control", "no-store")]),
                Bytes::from_static(b"x"),
            )
            .await;
        assert!(!stored);
        assert!(cache.get(&key).await.is_none());
    }

    #[test]
    fn max_size_mb_is_a_byte_budget_not_an_entry_count() {
        let cache = ResponseCache::new(256, 60, 3600);
        assert_eq!(cache.max_bytes(), 256 * 1024 * 1024);
        // 1/16 of the budget, and above the proxy's own 8 MiB body limit, so
        // the per-entry cap does not bind at the shipped default.
        assert_eq!(cache.max_entry_bytes(), 16 * 1024 * 1024);
        assert!(cache.max_entry_bytes() > 8 * 1024 * 1024);
    }

    #[test]
    fn tiny_and_absurd_budgets_stay_sane() {
        // 0 is floored, not turned into a cache that can hold nothing.
        let zero = ResponseCache::new(0, 60, 3600);
        assert_eq!(zero.max_bytes(), MIN_CACHE_BYTES);
        assert_eq!(zero.max_entry_bytes(), MIN_CACHE_BYTES / 16);
        // u64::MAX MiB saturates instead of wrapping to a tiny budget, and the
        // per-entry cap stays inside the u32 the moka weigher can express.
        let huge = ResponseCache::new(u64::MAX, 60, 3600);
        assert_eq!(huge.max_bytes(), u64::MAX);
        assert_eq!(huge.max_entry_bytes(), u64::from(u32::MAX));
    }

    #[test]
    fn entry_weight_counts_key_body_and_headers() {
        let headers = vec![("content-type".to_string(), "text/plain".to_string())];
        let bare = entry_weight(0, &[], 0);
        assert_eq!(u64::from(bare), ENTRY_OVERHEAD_BYTES);
        // body and key bytes are charged one-for-one
        assert_eq!(entry_weight(10, &[], 1000), bare + 1010);
        // headers cost their own bytes plus the fixed per-header charge
        let with_header = entry_weight(0, &headers, 0);
        let expected = u64::from(bare)
            + HEADER_OVERHEAD_BYTES
            + u64::try_from("content-type".len()).unwrap_or(u64::MAX)
            + u64::try_from("text/plain".len()).unwrap_or(u64::MAX);
        assert_eq!(u64::from(with_header), expected);
    }

    #[tokio::test]
    async fn oversize_response_is_refused_not_truncated() {
        // 1 MiB budget → 64 KiB per-entry cap.
        let cache = ResponseCache::new(1, 60, 3600);
        assert_eq!(cache.max_entry_bytes(), 64 * 1024);
        let key = ResponseCache::make_key("http", "GET", "a.com", 80, "/big", "", EncodingBucket::Identity);
        let body = Bytes::from(vec![b'x'; 128 * 1024]);
        let stored = cache.put(key.clone(), 200, shared(&[]), body).await;
        assert!(!stored, "an entry over the per-entry cap must be refused");
        // Refused entirely: no truncated body is served on a later request.
        assert!(cache.get(&key).await.is_none());
        assert_eq!(cache.stats().oversize_rejects, 1);
        assert_eq!(cache.stats().stores, 0);

        // A response just under the cap is still cached, byte-exact.
        let small_key = ResponseCache::make_key("http", "GET", "a.com", 80, "/small", "", EncodingBucket::Identity);
        let small = Bytes::from(vec![b'y'; 60 * 1024]);
        assert!(cache.put(small_key.clone(), 200, shared(&[]), small.clone()).await);
        let hit = cache.get(&small_key).await.expect("under-cap entry should be cached");
        assert_eq!(hit.body, small);
    }

    #[tokio::test]
    async fn total_bytes_stay_within_budget_under_churn() {
        // 4 MiB budget, 64 KiB bodies → ~64 entries fit; insert 20× that many
        // under distinct keys and the cache must evict rather than grow.
        let cache = ResponseCache::new(4, 60, 3600);
        let body = Bytes::from(vec![b'z'; 64 * 1024]);
        for i in 0..1280 {
            let key = ResponseCache::make_key(
                "http",
                "GET",
                "a.com",
                80,
                &format!("/{i}"),
                "",
                EncodingBucket::Identity,
            );
            cache.put(key, 200, shared(&[]), body.clone()).await;
        }
        let (entries, bytes) = cache.usage().await;
        assert!(
            bytes <= cache.max_bytes(),
            "weighted size {bytes} exceeded the {} byte budget",
            cache.max_bytes()
        );
        // Sanity: it did not simply refuse everything — the budget is being
        // used, and the eviction listener saw the pressure.
        assert!(entries > 0, "cache should still hold entries");
        assert!(bytes > cache.max_bytes() / 2, "budget should be substantially used");
        assert_eq!(cache.stats().oversize_rejects, 0);
        assert!(cache.stats().evictions > 0, "size pressure should report evictions");
    }

    #[tokio::test]
    async fn purge_host_removes_only_matching_host() {
        let cache = ResponseCache::new(8, 60, 3600);
        let a = ResponseCache::make_key("http", "GET", "a.com", 80, "/x", "", EncodingBucket::Identity);
        let b = ResponseCache::make_key("http", "GET", "b.com", 80, "/x", "", EncodingBucket::Identity);
        cache.put(a.clone(), 200, shared(&[]), Bytes::from_static(b"a")).await;
        cache.put(b.clone(), 200, shared(&[]), Bytes::from_static(b"b")).await;
        cache.purge_host("a.com").await;
        assert!(cache.get(&a).await.is_none(), "a.com entry should be purged");
        assert!(cache.get(&b).await.is_some(), "b.com entry should remain");
    }

    // ── Store admission ──────────────────────────────────────────────────────

    fn lifetime(cache_control: &str) -> Result<Duration, StoreRefusal> {
        ResponseCache::new(8, 60, 3600).store_lifetime(
            EncodingBucket::Identity,
            200,
            &lines(&[("cache-control", cache_control)]),
        )
    }

    #[test]
    fn explicit_shared_freshness_sets_the_lifetime() {
        // s-maxage opts in on its own, and wins over max-age.
        assert_eq!(lifetime("max-age=30, s-maxage=120"), Ok(Duration::from_secs(120)));
        assert_eq!(lifetime("S-MaxAge=45"), Ok(Duration::from_secs(45)));
        // max-age counts once `public` opts in.
        assert_eq!(lifetime("public, max-age=30"), Ok(Duration::from_secs(30)));
        assert_eq!(lifetime("public, max-age=\"30\""), Ok(Duration::from_secs(30)));
        // A bare `public` gets default_ttl_secs.
        assert_eq!(lifetime("public"), Ok(Duration::from_secs(60)));
        // Every lifetime is capped at max_ttl_secs.
        assert_eq!(lifetime("public, max-age=86400"), Ok(Duration::from_secs(3600)));
        // must-revalidate with a lifetime is fine: the entry is dropped at expiry.
        assert_eq!(
            lifetime("public, max-age=10, must-revalidate"),
            Ok(Duration::from_secs(10))
        );
    }

    #[test]
    fn forbidden_or_missing_freshness_is_not_stored() {
        let cache = ResponseCache::new(8, 60, 3600);
        assert_eq!(
            cache.store_lifetime(EncodingBucket::Identity, 200, &[]),
            Err(StoreRefusal::NoSharedFreshness)
        );
        // `Expires` alone does not qualify.
        assert_eq!(
            cache.store_lifetime(
                EncodingBucket::Identity,
                200,
                &lines(&[("expires", "Thu, 01 Jan 2099 00:00:00 GMT")])
            ),
            Err(StoreRefusal::NoSharedFreshness)
        );
        assert_eq!(lifetime("must-revalidate"), Err(StoreRefusal::NoSharedFreshness));
        // A bare max-age is no opt-in to shared caching.
        for cc in ["max-age=60", "max-age=60, must-revalidate", "max-age=0"] {
            assert_eq!(lifetime(cc), Err(StoreRefusal::NoSharedFreshness), "{cc}");
        }
        for cc in [
            "private, max-age=60",
            "no-store",
            "public, no-cache",
            "max-age=60, private=\"set-cookie\"",
        ] {
            assert_eq!(lifetime(cc), Err(StoreRefusal::Forbidden), "{cc}");
        }
        for cc in [
            "public, max-age=0",
            "public, s-maxage=0, max-age=60",
            "max-age=-1",
            "max-age=soon",
            "max-age",
            "max-age=60, max-age=60",
            "public, must-revalidate",
            "public, proxy-revalidate",
        ] {
            assert_eq!(lifetime(cc), Err(StoreRefusal::NoLifetime), "{cc}");
        }
        // Directive names are matched whole, not as substrings.
        assert_eq!(lifetime("x-private-ext, public, max-age=5"), Ok(Duration::from_secs(5)));
    }

    #[test]
    fn lifetimes_are_digits_only() {
        for cc in [
            "public, max-age=+60",
            "public, max-age=6.5",
            "public, max-age=0x10",
            "public, max-age=\"+60\"",
            "s-maxage= 6 0",
            "s-maxage=99999999999999999999999",
        ] {
            assert_eq!(lifetime(cc), Err(StoreRefusal::NoLifetime), "{cc}");
        }
        // Whitespace around the value is tolerated, and so is the quoted form.
        assert_eq!(lifetime("s-maxage = 60 "), Ok(Duration::from_secs(60)));
        assert_eq!(lifetime("s-maxage=\"60\""), Ok(Duration::from_secs(60)));
    }

    #[test]
    fn commas_inside_quoted_strings_do_not_split_directives() {
        // The directives inside the quoted string are part of `ext`'s value.
        assert_eq!(
            lifetime("ext=\"a, max-age=3600\""),
            Err(StoreRefusal::NoSharedFreshness)
        );
        assert_eq!(lifetime("ext=\"a, public\""), Err(StoreRefusal::NoSharedFreshness));
        assert_eq!(
            lifetime("ext=\"a, s-maxage=3600\""),
            Err(StoreRefusal::NoSharedFreshness)
        );
        // An escaped quote does not close the string.
        assert_eq!(
            lifetime("ext=\"a\\\", s-maxage=3600\""),
            Err(StoreRefusal::NoSharedFreshness)
        );
        // Directives after a closed string are read as usual.
        assert_eq!(
            lifetime("ext=\"a, b\", public, s-maxage=30"),
            Ok(Duration::from_secs(30))
        );
        assert_eq!(
            lifetime("no-cache=\"set-cookie, x-user\", public, max-age=30"),
            Err(StoreRefusal::Forbidden)
        );
        // An unterminated string makes the line unreadable.
        assert_eq!(lifetime("public, ext=\"a, max-age=60"), Err(StoreRefusal::Malformed));
        assert_eq!(lifetime("s-maxage=60, ext=\"open"), Err(StoreRefusal::Malformed));
    }

    #[test]
    fn content_encoding_must_be_the_buckets_own_coding() {
        let cache = ResponseCache::new(8, 60, 3600);
        let store =
            |bucket, encoding: &str| cache.store_lifetime(bucket, 200, &shared(&[("content-encoding", encoding)]));
        // The bucket's own coding, and an unencoded body under any bucket.
        assert!(store(EncodingBucket::Br, "br").is_ok());
        assert!(store(EncodingBucket::Gzip, "gzip").is_ok());
        assert!(store(EncodingBucket::Gzip, "X-GZIP").is_ok());
        assert!(store(EncodingBucket::Deflate, "deflate").is_ok());
        for bucket in [
            EncodingBucket::Br,
            EncodingBucket::Gzip,
            EncodingBucket::Deflate,
            EncodingBucket::Identity,
        ] {
            assert!(store(bucket, "identity").is_ok(), "{bucket:?}");
            assert!(cache.store_lifetime(bucket, 200, &shared(&[])).is_ok(), "{bucket:?}");
        }
        // Anything else would reach clients that may not decode it.
        for (bucket, encoding) in [
            (EncodingBucket::Br, "zstd"),
            (EncodingBucket::Br, "gzip"),
            (EncodingBucket::Gzip, "br"),
            (EncodingBucket::Identity, "gzip"),
            (EncodingBucket::Identity, "br"),
            (EncodingBucket::Gzip, "gzip, br"),
            (EncodingBucket::Gzip, "compress"),
        ] {
            assert_eq!(
                store(bucket, encoding),
                Err(StoreRefusal::ContentEncoding),
                "{bucket:?} {encoding}"
            );
        }
        // A second Content-Encoding line is read too.
        assert_eq!(
            cache.store_lifetime(
                EncodingBucket::Gzip,
                200,
                &shared(&[("content-encoding", "gzip"), ("content-encoding", "br")])
            ),
            Err(StoreRefusal::ContentEncoding)
        );
    }

    /// `put` checks the response against the bucket of the key it would be
    /// stored at, even without the proxy's early check.
    #[tokio::test]
    async fn put_refuses_a_body_its_key_bucket_cannot_decode() {
        let cache = ResponseCache::new(8, 60, 3600);
        let br = ResponseCache::make_key("http", "GET", "a.com", 80, "/x", "", EncodingBucket::Br);
        let zstd = shared(&[("content-encoding", "zstd")]);
        assert!(!cache.put(br.clone(), 200, zstd, Bytes::from_static(b"z")).await);
        assert!(cache.get(&br).await.is_none());
        let plain = shared(&[("content-type", "text/plain")]);
        assert!(cache.put(br.clone(), 200, plain, Bytes::from_static(b"p")).await);
        assert!(cache.get(&br).await.is_some());
    }

    #[test]
    fn repeated_cache_control_lines_are_all_read() {
        let cache = ResponseCache::new(8, 60, 3600);
        let headers = lines(&[("cache-control", "public, max-age=60"), ("Cache-Control", "private")]);
        assert_eq!(
            cache.store_lifetime(EncodingBucket::Identity, 200, &headers),
            Err(StoreRefusal::Forbidden)
        );
    }

    #[test]
    fn only_200_is_stored() {
        let cache = ResponseCache::new(8, 60, 3600);
        for status in [201, 203, 204, 206, 301, 304, 404, 500] {
            assert_eq!(
                cache.store_lifetime(EncodingBucket::Identity, status, &shared(&[])),
                Err(StoreRefusal::Status),
                "{status}"
            );
        }
        assert!(
            cache
                .store_lifetime(EncodingBucket::Identity, 200, &shared(&[]))
                .is_ok()
        );
    }

    #[test]
    fn vary_other_than_accept_encoding_is_not_stored() {
        let cache = ResponseCache::new(8, 60, 3600);
        for vary in ["*", "Origin", "X-Forwarded-Host", "accept-encoding, origin"] {
            assert_eq!(
                cache.store_lifetime(EncodingBucket::Identity, 200, &shared(&[("vary", vary)])),
                Err(StoreRefusal::Vary),
                "{vary}"
            );
        }
        // A second Vary line is read too.
        assert_eq!(
            cache.store_lifetime(
                EncodingBucket::Identity,
                200,
                &shared(&[("vary", "Accept-Encoding"), ("vary", "Cookie")])
            ),
            Err(StoreRefusal::Vary)
        );
        assert!(
            cache
                .store_lifetime(EncodingBucket::Identity, 200, &shared(&[("vary", "Accept-Encoding")]))
                .is_ok()
        );
        assert!(
            cache
                .store_lifetime(
                    EncodingBucket::Identity,
                    200,
                    &shared(&[("Vary", " accept-encoding ,")])
                )
                .is_ok()
        );
    }

    /// A lifetime moka would refuse by panicking is clamped, never handed
    /// over: `[cache]` validation refuses it first, this is the backstop.
    #[test]
    fn absurd_ttl_caps_are_clamped_to_one_year() {
        let cache = ResponseCache::new(8, u64::MAX, u64::MAX);
        let year = Duration::from_secs(CacheConfig::TTL_LIMIT_SECS);
        assert_eq!(
            cache.store_lifetime(EncodingBucket::Identity, 200, &lines(&[("cache-control", "public")])),
            Ok(year)
        );
        assert_eq!(lifetime_with(&cache, "s-maxage=18446744073709551615"), Ok(year));
    }

    fn lifetime_with(cache: &ResponseCache, cache_control: &str) -> Result<Duration, StoreRefusal> {
        cache.store_lifetime(
            EncodingBucket::Identity,
            200,
            &lines(&[("cache-control", cache_control)]),
        )
    }

    #[test]
    fn zero_ttl_caps_refuse_the_store() {
        // default_ttl_secs = 0: a bare `public` has no lifetime left.
        let cache = ResponseCache::new(8, 0, 3600);
        assert_eq!(
            cache.store_lifetime(EncodingBucket::Identity, 200, &lines(&[("cache-control", "public")])),
            Err(StoreRefusal::NoLifetime)
        );
        // max_ttl_secs = 0 caps every lifetime to nothing.
        let cache = ResponseCache::new(8, 60, 0);
        assert_eq!(
            cache.store_lifetime(EncodingBucket::Identity, 200, &shared(&[])),
            Err(StoreRefusal::NoLifetime)
        );
    }

    /// moka's cache-wide `time_to_live` is `max_ttl_secs` (3600 s here); the
    /// entry must still expire after its own one-second lifetime.
    #[tokio::test]
    async fn each_entry_expires_after_its_own_lifetime() {
        let cache = ResponseCache::new(8, 60, 3600);
        let key = ResponseCache::make_key("http", "GET", "a.com", 80, "/short", "", EncodingBucket::Identity);
        let stored = cache
            .put(
                key.clone(),
                200,
                lines(&[("cache-control", "public, max-age=1")]),
                Bytes::from_static(b"x"),
            )
            .await;
        assert!(stored);
        assert!(cache.get(&key).await.is_some(), "fresh entry must be served");
        tokio::time::sleep(Duration::from_millis(1_300)).await;
        assert!(
            cache.get(&key).await.is_none(),
            "an entry outlived its own max-age (cache-wide TTL used instead)"
        );
    }

    // ── Host opt-in ──────────────────────────────────────────────────────────

    #[test]
    fn authority_must_be_the_sites_canonical_spelling() {
        let names = |authority, default_port, port| authority_names_site(authority, default_port, "shop.example", port);
        // The canonical spelling, in any ASCII case.
        assert!(names("shop.example", 80, 80));
        assert!(names("SHOP.Example", 80, 80));
        assert!(names("shop.example", 443, 443));
        assert!(names("shop.example:8080", 80, 8080));
        assert!(names("shop.example:443", 80, 443));
        // An explicit default port, brackets around a hostname and a trailing
        // dot are other spellings the origin would receive verbatim.
        assert!(!names("shop.example:80", 80, 80));
        assert!(!names("shop.example:443", 443, 443));
        assert!(!names("[shop.example]", 80, 80));
        assert!(!names("[shop.example]:80", 80, 80));
        assert!(!names("[shop.example]:8080", 80, 8080));
        assert!(!names("shop.example.", 80, 80));
        assert!(!names("shop.example.:8080", 80, 8080));
        // Another port, or none where the site is off the default port.
        assert!(!names("shop.example:443", 80, 80));
        assert!(!names("shop.example:80", 443, 443));
        assert!(!names("shop.example", 80, 8080));
        assert!(!names("shop.example", 80, 443));
        assert!(!names("shop.example:08080", 80, 8080));
        // An empty port, another host, an empty host.
        assert!(!names("shop.example:", 80, 80));
        assert!(!names("www.shop.example", 80, 80));
        assert!(!names("", 80, 80));
        assert!(!names(":80", 80, 80));
        assert!(!authority_names_site("", 80, "", 80));
        // IPv6 literals, bracketed or not in the configuration.
        assert!(authority_names_site("[::1]:8080", 80, "::1", 8080));
        assert!(authority_names_site("[::1]", 443, "[::1]", 443));
        assert!(authority_names_site("[2001:DB8::1]", 80, "2001:db8::1", 80));
        assert!(!authority_names_site("[::1]:443", 443, "::1", 443));
        assert!(!authority_names_site("::1", 80, "::1", 80));
        assert!(!authority_names_site("[2001:db8:0::1]", 80, "2001:db8::1", 80));
        assert!(!authority_names_site("[::1]x", 80, "::1", 80));
    }

    #[test]
    fn a_cache_built_without_hosts_admits_no_site() {
        assert!(!ResponseCache::new(8, 60, 3600).admits_host("a.com"));
    }

    #[test]
    fn from_config_needs_enabled_and_a_listed_host() {
        let mut config = CacheConfig::default();
        assert!(
            ResponseCache::from_config(&config).is_none(),
            "the default must cache nothing"
        );
        config.enabled = true;
        assert!(
            ResponseCache::from_config(&config).is_none(),
            "enabled without hosts must cache nothing"
        );
        config.hosts = vec!["  ".to_string()];
        assert!(ResponseCache::from_config(&config).is_none());
        config.hosts = vec![" Static.Example.COM ".to_string()];
        let cache = ResponseCache::from_config(&config).expect("enabled with a host");
        assert!(cache.admits_host("static.example.com"));
        assert!(cache.admits_host("STATIC.example.com"));
        assert!(!cache.admits_host("www.example.com"));
        assert!(!cache.admits_host("example.com"));
        assert_eq!(cache.hosts(), ["static.example.com".to_string()]);
        config.enabled = false;
        assert!(
            ResponseCache::from_config(&config).is_none(),
            "hosts without enabled must cache nothing"
        );
    }

    #[tokio::test]
    async fn two_tenant_isolation_and_structured_purge_receipts() {
        let cache = ResponseCache::new(8, 60, 3600);
        let headers = shared(&[]);

        let a1 = ResponseCache::make_tenant_key(
            "tenant-a",
            "http",
            "GET",
            "a1.example",
            80,
            "/item",
            "",
            EncodingBucket::Identity,
        );
        let a2 = ResponseCache::make_tenant_key(
            "tenant-a",
            "http",
            "GET",
            "a2.example",
            80,
            "/item",
            "",
            EncodingBucket::Identity,
        );
        let b1 = ResponseCache::make_tenant_key(
            "tenant-b",
            "http",
            "GET",
            "b1.example",
            80,
            "/item",
            "",
            EncodingBucket::Identity,
        );

        assert!(
            cache
                .put(a1.clone(), 200, headers.clone(), Bytes::from_static(b"a1"))
                .await
        );
        assert!(
            cache
                .put(a2.clone(), 200, headers.clone(), Bytes::from_static(b"a2"))
                .await
        );
        assert!(
            cache
                .put(b1.clone(), 200, headers.clone(), Bytes::from_static(b"b1"))
                .await
        );

        // Purging one tenant-scoped site removes ONLY that host, leaving sibling site & other tenant intact.
        let host_receipt = cache.purge_host_with_receipt("a1.example").await;
        assert_eq!(host_receipt.status, "completed");
        assert_eq!(host_receipt.evicted_entries, 1);
        assert!(cache.get(&a1).await.is_none());
        assert!(cache.get(&a2).await.is_some());
        assert!(cache.get(&b1).await.is_some());

        // Purging tenant-a removes remaining tenant-a entries while preserving tenant-b.
        let tenant_receipt = cache.flush_tenant_with_receipt("tenant-a").await;
        assert_eq!(tenant_receipt.status, "completed");
        assert_eq!(tenant_receipt.evicted_entries, 1);
        assert!(cache.get(&a2).await.is_none());
        assert!(cache.get(&b1).await.is_some());

        // Purging an empty/missing tenant returns truthful `no_match`.
        let empty_receipt = cache.flush_tenant_with_receipt("tenant-missing").await;
        assert_eq!(empty_receipt.status, "no_match");
        assert_eq!(empty_receipt.evicted_entries, 0);
    }

    #[tokio::test]
    async fn stale_inflight_fill_is_fenced_by_purge_generation() {
        let cache = ResponseCache::new(8, 60, 3600);
        let headers = shared(&[]);
        let key = ResponseCache::make_tenant_key(
            "tenant-a",
            "http",
            "GET",
            "slow.example",
            80,
            "/data",
            "",
            EncodingBucket::Identity,
        );

        // Slow origin fetch begins before purge and captures the pre-purge generation.
        let pre_purge_gen = cache.snapshot_generation(&key);

        // Operator purges tenant while origin fetch is still in flight.
        let receipt = cache.flush_tenant_with_receipt("tenant-a").await;
        assert!(receipt.generation >= 1);

        // Late completion of the pre-purge fetch MUST NOT populate stale content.
        let stored = cache
            .put_if_fresh(
                key.clone(),
                pre_purge_gen,
                200,
                headers.clone(),
                Bytes::from_static(b"stale-v1"),
            )
            .await;
        assert!(!stored, "stale fill started before purge must be rejected");
        assert!(cache.get(&key).await.is_none());

        // Fresh fetch started after purge succeeds normally.
        let post_purge_gen = cache.snapshot_generation(&key);
        let stored_fresh = cache
            .put_if_fresh(
                key.clone(),
                post_purge_gen,
                200,
                headers,
                Bytes::from_static(b"fresh-v2"),
            )
            .await;
        assert!(stored_fresh);
        let hit = cache.get(&key).await.expect("fresh entry cached");
        assert_eq!(hit.body, Bytes::from_static(b"fresh-v2"));
    }
}
