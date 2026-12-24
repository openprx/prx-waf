//! Enhanced Load Balancer for Sylvode WAF
//!
//! Strategies:
//!   - **Round Robin** — default, equal distribution
//!   - **IP Hash** — sticky sessions based on client IP (FNV hash)
//!   - **Weighted Round Robin** — backends with higher weight receive more traffic
//!   - **Least Connections** — always pick the backend with the fewest active connections
//!
//! Health checks support per-backend TCP, HTTP, and HTTPS probes bound strictly
//! to the registered backend address (`host:port`), with configurable interval,
//! timeout, and healthy/unhealthy thresholds.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};

use waf_common::{BackendConfig, BackendProbeType, LoadBalanceStrategy};

use crate::upstream_addr;

// ── Health State & Snapshot ───────────────────────────────────────────────────

/// Observed health state of a backend in a live pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendHealthState {
    /// No probe has completed yet; eligible for routing until probed.
    Unknown,
    /// Last probe(s) met `healthy_threshold`.
    Healthy,
    /// Consecutive probe failures met `unhealthy_threshold`; evicted from pool.
    Unhealthy,
}

impl BackendHealthState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Healthy => "healthy",
            Self::Unhealthy => "unhealthy",
        }
    }
}

/// Per-backend probe configuration derived from [`BackendConfig`].
#[derive(Debug, Clone)]
pub struct BackendProbeSpec {
    pub probe_type: BackendProbeType,
    pub path: String,
    pub interval: Duration,
    pub timeout: Duration,
    pub healthy_threshold: u32,
    pub unhealthy_threshold: u32,
    pub expected_status_min: u16,
    pub expected_status_max: u16,
    /// True when the operator explicitly configured a per-backend probe
    /// interval (via [`Self::from_config`]); false for `Backend::new` defaults
    /// so pool-level cadence (`pool_interval`) applies.
    pub custom_interval: bool,
}

impl Default for BackendProbeSpec {
    fn default() -> Self {
        Self {
            probe_type: BackendProbeType::Tcp,
            path: "/".to_owned(),
            interval: Duration::from_secs(10),
            timeout: Duration::from_secs(5),
            healthy_threshold: 1,
            unhealthy_threshold: 2,
            expected_status_min: 200,
            expected_status_max: 399,
            custom_interval: false,
        }
    }
}

impl BackendProbeSpec {
    /// Validate and normalize a health probe path bound strictly to the
    /// backend's own host and port.
    #[must_use]
    pub fn sanitize_probe_path(raw: Option<&str>, backend_host: &str, backend_port: u16) -> String {
        let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return "/".to_owned();
        };
        if raw.starts_with('/') && !raw.starts_with("//") {
            return raw.to_owned();
        }
        // Accept full URLs only when host and port match the registered backend.
        if let Ok(parsed) = reqwest::Url::parse(raw) {
            let same_host = parsed.host_str().is_some_and(|h| h.eq_ignore_ascii_case(backend_host));
            let same_port = parsed.port_or_known_default().is_none_or(|p| p == backend_port);
            if same_host && same_port {
                let mut out = parsed.path().to_owned();
                if let Some(q) = parsed.query() {
                    out.push('?');
                    out.push_str(q);
                }
                return if out.is_empty() { "/".to_owned() } else { out };
            }
        }
        "/".to_owned()
    }

    #[must_use]
    pub fn from_config(cfg: &BackendConfig) -> Self {
        let probe_type = if cfg.probe_type == BackendProbeType::Tcp
            && let Some(url) = cfg.health_check_url.as_deref().map(str::trim)
            && !url.is_empty()
        {
            if url.starts_with("https://") {
                BackendProbeType::Https
            } else {
                BackendProbeType::Http
            }
        } else {
            cfg.probe_type
        };
        Self {
            probe_type,
            path: Self::sanitize_probe_path(cfg.health_check_url.as_deref(), &cfg.host, cfg.port),
            interval: Duration::from_secs(u64::from(cfg.health_check_interval_secs.clamp(1, 3600))),
            timeout: Duration::from_millis(u64::from(cfg.probe_timeout_ms.clamp(100, 60_000))),
            healthy_threshold: cfg.healthy_threshold.clamp(1, 20),
            unhealthy_threshold: cfg.unhealthy_threshold.clamp(1, 20),
            expected_status_min: cfg.expected_status_min.clamp(100, 599),
            expected_status_max: cfg.expected_status_max.clamp(100, 599),
            // Treat untouched default (10s) as inheriting pool_interval; any
            // explicit per-backend override (shorter or longer) is honored directly.
            custom_interval: cfg.health_check_interval_secs != 10,
        }
    }
}

#[derive(Debug, Clone)]
struct ProbeObservation {
    state: BackendHealthState,
    last_checked_at: Option<DateTime<Utc>>,
    last_reason: Option<String>,
    consecutive_successes: u32,
    consecutive_failures: u32,
}

impl Default for ProbeObservation {
    fn default() -> Self {
        Self {
            state: BackendHealthState::Unknown,
            last_checked_at: None,
            last_reason: None,
            consecutive_successes: 0,
            consecutive_failures: 0,
        }
    }
}

/// Live health snapshot of one backend returned by API/WS/alerting.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackendHealthSnapshot {
    pub id: String,
    pub host: String,
    pub port: u16,
    pub weight: u32,
    pub state: BackendHealthState,
    pub is_healthy: bool,
    pub probe_type: BackendProbeType,
    pub probe_path: String,
    pub probe_interval_secs: u64,
    pub probe_timeout_ms: u64,
    pub healthy_threshold: u32,
    pub unhealthy_threshold: u32,
    pub active_connections: usize,
    pub consecutive_successes: u32,
    pub consecutive_failures: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_checked_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub freshness_secs: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_reason: Option<String>,
}

// ── Backend ───────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct Backend {
    pub id: String,
    pub host: String,
    pub port: u16,
    pub weight: u32,
    /// Routing eligibility bit (`true` for `Healthy` and initial `Unknown`,
    /// `false` once marked `Unhealthy`).
    pub is_healthy: Arc<AtomicBool>,
    /// Active connection counter (Least Connections strategy).
    pub active_connections: Arc<AtomicUsize>,
    /// Probe configuration for this backend.
    pub probe: BackendProbeSpec,
    /// Detailed live probe observation (state, timestamp, reason, streaks).
    observation: Arc<RwLock<ProbeObservation>>,
    /// Cached resolved socket address refreshed on health probes.
    resolved: Arc<RwLock<Option<SocketAddr>>>,
}

impl Backend {
    pub fn new(id: impl Into<String>, host: impl Into<String>, port: u16, weight: u32) -> Self {
        Self::with_probe(id, host, port, weight, BackendProbeSpec::default())
    }

    pub fn with_probe(
        id: impl Into<String>,
        host: impl Into<String>,
        port: u16,
        weight: u32,
        probe: BackendProbeSpec,
    ) -> Self {
        let host = host.into();
        let resolved = upstream_addr::ip_literal(&host).map(|ip| SocketAddr::new(ip, port));
        Self {
            id: id.into(),
            host,
            port,
            weight,
            is_healthy: Arc::new(AtomicBool::new(true)),
            active_connections: Arc::new(AtomicUsize::new(0)),
            probe,
            observation: Arc::new(RwLock::new(ProbeObservation::default())),
            resolved: Arc::new(RwLock::new(resolved)),
        }
    }

    pub fn addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// The address to dial: the cached one, else a lookup now (whose answer
    /// is cached). `None` when the host does not resolve.
    pub async fn socket_addr(&self) -> Option<SocketAddr> {
        let cached = *self.resolved.read();
        if cached.is_some() {
            return cached;
        }
        let addr = upstream_addr::resolve(&self.host, self.port).await;
        if addr.is_some() {
            *self.resolved.write() = addr;
        }
        addr
    }

    /// Look the host up again and cache the answer (`None` included).
    async fn refresh_addr(&self) -> Option<SocketAddr> {
        let addr = upstream_addr::resolve(&self.host, self.port).await;
        *self.resolved.write() = addr;
        addr
    }

    /// Whether this backend is currently eligible for request routing
    /// (`Healthy` or initial `Unknown`, `false` when `Unhealthy`).
    pub fn is_healthy(&self) -> bool {
        self.is_healthy.load(Ordering::Relaxed)
    }

    /// Current observed probe state (`Unknown`, `Healthy`, or `Unhealthy`).
    pub fn health_state(&self) -> BackendHealthState {
        self.observation.read().state
    }

    /// Directly set health (used by manual overrides, pool handoff, and tests).
    pub fn set_healthy(&self, healthy: bool) {
        self.is_healthy.store(healthy, Ordering::Relaxed);
        let mut obs = self.observation.write();
        obs.state = if healthy {
            BackendHealthState::Healthy
        } else {
            BackendHealthState::Unhealthy
        };
        if healthy {
            obs.last_reason = None;
        }
    }

    /// Copy live probe observation from an earlier pool instance of the same backend.
    fn inherit_observation_from(&self, previous: &Self) {
        self.is_healthy.store(previous.is_healthy(), Ordering::Relaxed);
        let prev = previous.observation.read().clone();
        *self.observation.write() = prev;
    }

    /// Apply one completed probe outcome using the backend's thresholds.
    ///
    /// Returns `(previous_state, new_state)`.
    pub fn record_probe_result(&self, ok: bool, reason: Option<String>) -> (BackendHealthState, BackendHealthState) {
        let now = Utc::now();
        let mut obs = self.observation.write();
        let prev = obs.state;
        obs.last_checked_at = Some(now);
        if ok {
            obs.consecutive_successes = obs.consecutive_successes.saturating_add(1);
            obs.consecutive_failures = 0;
            obs.last_reason = None;
            if obs.consecutive_successes >= self.probe.healthy_threshold {
                obs.state = BackendHealthState::Healthy;
                self.is_healthy.store(true, Ordering::Relaxed);
            }
        } else {
            obs.consecutive_failures = obs.consecutive_failures.saturating_add(1);
            obs.consecutive_successes = 0;
            obs.last_reason = reason;
            if obs.consecutive_failures >= self.probe.unhealthy_threshold {
                obs.state = BackendHealthState::Unhealthy;
                self.is_healthy.store(false, Ordering::Relaxed);
            }
        }
        (prev, obs.state)
    }

    /// Capture a serializable live health snapshot for API/WS/alerting.
    #[must_use]
    pub fn health_snapshot(&self) -> BackendHealthSnapshot {
        let obs = self.observation.read().clone();
        let freshness_secs = obs.last_checked_at.map(|ts| (Utc::now() - ts).num_seconds().max(0));
        BackendHealthSnapshot {
            id: self.id.clone(),
            host: self.host.clone(),
            port: self.port,
            weight: self.weight,
            state: obs.state,
            is_healthy: self.is_healthy(),
            probe_type: self.probe.probe_type,
            probe_path: self.probe.path.clone(),
            probe_interval_secs: self.probe.interval.as_secs(),
            probe_timeout_ms: u64::try_from(self.probe.timeout.as_millis()).unwrap_or(u64::MAX),
            healthy_threshold: self.probe.healthy_threshold,
            unhealthy_threshold: self.probe.unhealthy_threshold,
            active_connections: self.active_connections.load(Ordering::Relaxed),
            consecutive_successes: obs.consecutive_successes,
            consecutive_failures: obs.consecutive_failures,
            last_checked_at: obs.last_checked_at,
            freshness_secs,
            last_reason: obs.last_reason,
        }
    }

    pub fn acquire_connection(&self) {
        self.active_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn release_connection(&self) {
        let prev = self.active_connections.fetch_sub(1, Ordering::Relaxed);
        if prev == 0 {
            self.active_connections.store(0, Ordering::Relaxed);
        }
    }
}

// ── LoadBalancer ──────────────────────────────────────────────────────────────

/// A per-host load balancer instance.
pub struct LoadBalancer {
    backends: Arc<RwLock<Vec<Backend>>>,
    strategy: LoadBalanceStrategy,
    rr_counter: AtomicUsize,
}

impl LoadBalancer {
    pub fn new(strategy: LoadBalanceStrategy) -> Self {
        Self {
            backends: Arc::new(RwLock::new(Vec::new())),
            strategy,
            rr_counter: AtomicUsize::new(0),
        }
    }

    /// Build a load balancer from a list of serializable [`BackendConfig`]s.
    pub fn from_backend_configs(strategy: LoadBalanceStrategy, configs: &[BackendConfig]) -> Self {
        let lb = Self::new(strategy);
        for cfg in configs {
            let id = format!("{}:{}", cfg.host, cfg.port);
            let probe = BackendProbeSpec::from_config(cfg);
            lb.add_backend(Backend::with_probe(
                id,
                cfg.host.clone(),
                cfg.port,
                cfg.weight.max(1),
                probe,
            ));
        }
        lb
    }

    pub fn add_backend(&self, backend: Backend) {
        let mut backends = self.backends.write();
        if let Some(existing) = backends.iter_mut().find(|b| b.id == backend.id) {
            *existing = backend;
        } else {
            backends.push(backend);
        }
    }

    pub fn remove_backend(&self, id: &str) {
        self.backends.write().retain(|b| b.id != id);
    }

    pub fn set_backends(&self, backends: Vec<Backend>) {
        *self.backends.write() = backends;
    }

    /// Get routing-eligible backends (`Healthy` or `Unknown`).
    pub fn healthy_backends(&self) -> Vec<Backend> {
        self.backends
            .read()
            .iter()
            .filter(|b| b.is_healthy())
            .cloned()
            .collect()
    }

    pub fn all_backends(&self) -> Vec<Backend> {
        self.backends.read().clone()
    }

    /// Live health snapshots of every backend in this pool.
    #[must_use]
    pub fn health_snapshots(&self) -> Vec<BackendHealthSnapshot> {
        self.backends.read().iter().map(Backend::health_snapshot).collect()
    }

    pub fn next_backend(&self, client_ip: IpAddr) -> Option<String> {
        self.select_backend(client_ip).map(|b| b.addr())
    }

    pub async fn pick(&self, client_ip: IpAddr) -> Option<(Backend, SocketAddr)> {
        for _ in 0..self.all_backends().len() {
            let backend = self.select_backend(client_ip)?;
            let Some(addr) = backend.socket_addr().await else {
                backend.set_healthy(false);
                upstream_addr::report_unresolvable(&backend.host, "Backend");
                continue;
            };
            return Some((backend, addr));
        }
        None
    }

    pub fn select_backend(&self, client_ip: IpAddr) -> Option<Backend> {
        let healthy = self.healthy_backends();
        let pool = if healthy.is_empty() {
            self.all_backends()
        } else {
            healthy
        };
        if pool.is_empty() {
            return None;
        }

        let idx = match &self.strategy {
            LoadBalanceStrategy::RoundRobin => self.round_robin_index(pool.len()),
            LoadBalanceStrategy::IpHash => Self::ip_hash_index(client_ip, pool.len()),
            LoadBalanceStrategy::WeightedRoundRobin => self.weighted_round_robin_index(&pool),
            LoadBalanceStrategy::LeastConnections => Self::least_connections_index(&pool),
        };
        pool.get(idx).cloned()
    }

    fn round_robin_index(&self, len: usize) -> usize {
        self.rr_counter.fetch_add(1, Ordering::Relaxed) % len
    }

    #[allow(clippy::cast_possible_truncation)]
    fn ip_hash_index(ip: IpAddr, len: usize) -> usize {
        (fnv_hash_ip(ip) as usize) % len
    }

    #[allow(clippy::cast_possible_truncation)]
    fn weighted_round_robin_index(&self, backends: &[Backend]) -> usize {
        let total_weight: u32 = backends.iter().map(|b| b.weight.max(1)).sum();
        if total_weight == 0 {
            return self.round_robin_index(backends.len());
        }

        let counter = self.rr_counter.fetch_add(1, Ordering::Relaxed);
        let pos = (counter as u32) % total_weight;

        let mut cumulative = 0u32;
        for (idx, backend) in backends.iter().enumerate() {
            cumulative += backend.weight.max(1);
            if pos < cumulative {
                return idx;
            }
        }
        0
    }

    fn least_connections_index(backends: &[Backend]) -> usize {
        backends
            .iter()
            .enumerate()
            .min_by_key(|(_, b)| b.active_connections.load(Ordering::Relaxed))
            .map_or(0, |(idx, _)| idx)
    }
}

// ── FNV hash for IP addresses ─────────────────────────────────────────────────

fn fnv_hash_ip(ip: IpAddr) -> u64 {
    const FNV_OFFSET: u64 = 14_695_981_039_346_656_037;
    const FNV_PRIME: u64 = 1_099_511_628_211;

    let bytes: Vec<u8> = match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    };

    let mut hash = FNV_OFFSET;
    for byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

// ── LoadBalancerRegistry ──────────────────────────────────────────────────────

struct PoolEntry {
    lb: Arc<LoadBalancer>,
    health: Option<tokio::task::AbortHandle>,
}

impl Drop for PoolEntry {
    fn drop(&mut self) {
        if let Some(task) = self.health.take() {
            task.abort();
        }
    }
}

/// Global registry mapping `host_code` to `LoadBalancer`.
pub struct LoadBalancerRegistry {
    lbs: DashMap<String, PoolEntry>,
}

impl LoadBalancerRegistry {
    pub fn new() -> Self {
        Self { lbs: DashMap::new() }
    }

    pub fn get(&self, host_code: &str) -> Option<Arc<LoadBalancer>> {
        self.lbs.get(host_code).map(|e| Arc::clone(&e.lb))
    }

    pub fn register(&self, host_code: &str, lb: LoadBalancer) {
        self.register_arc(host_code, Arc::new(lb));
    }

    pub fn register_arc(&self, host_code: &str, lb: Arc<LoadBalancer>) {
        self.lbs.insert(host_code.to_string(), PoolEntry { lb, health: None });
    }

    /// Install `lb` as the pool of `host_code`, carrying over live health
    /// observations for backends present in both pools, and spawn its health
    /// checker.
    pub fn replace_pool(&self, host_code: &str, lb: Arc<LoadBalancer>, health_interval: Duration) {
        if let Some(old) = self.lbs.get(host_code) {
            let previous = old.lb.all_backends();
            drop(old);
            for backend in lb.all_backends() {
                if let Some(seen) = previous.iter().find(|b| b.id == backend.id) {
                    backend.inherit_observation_from(seen);
                }
            }
        }
        let health = spawn_health_checker(Arc::clone(&lb), health_interval).abort_handle();
        self.lbs.insert(
            host_code.to_string(),
            PoolEntry {
                lb,
                health: Some(health),
            },
        );
    }

    pub fn remove(&self, host_code: &str) {
        self.lbs.remove(host_code);
    }

    pub fn snapshot(&self) -> Vec<(String, Arc<LoadBalancer>)> {
        self.lbs.iter().map(|e| (e.key().clone(), Arc::clone(&e.lb))).collect()
    }

    /// Live backend health snapshots for one site (`host_code`), or all sites when `None`.
    #[must_use]
    pub fn health_snapshots(&self, host_code: Option<&str>) -> Vec<(String, Vec<BackendHealthSnapshot>)> {
        host_code.map_or_else(
            || {
                self.lbs
                    .iter()
                    .map(|entry| (entry.key().clone(), entry.lb.health_snapshots()))
                    .collect()
            },
            |code| {
                self.lbs
                    .get(code)
                    .map(|entry| vec![(code.to_owned(), entry.lb.health_snapshots())])
                    .unwrap_or_default()
            },
        )
    }

    pub fn len(&self) -> usize {
        self.lbs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.lbs.is_empty()
    }
}

impl Default for LoadBalancerRegistry {
    fn default() -> Self {
        Self::new()
    }
}

// ── Health checker ────────────────────────────────────────────────────────────

/// Run a TCP health check against `host:port`.
pub async fn tcp_health_check(host: &str, port: u16, timeout: Duration) -> bool {
    let Some(addr) = upstream_addr::resolve(host, port).await else {
        debug!("Health check {host}:{port}: host does not resolve");
        return false;
    };
    tcp_connect_check(addr, timeout).await.is_ok()
}

async fn tcp_connect_check(addr: SocketAddr, timeout: Duration) -> Result<(), String> {
    match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr)).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => {
            debug!("Health check {addr} failed: {e}");
            Err(format!("tcp connect failed: {e}"))
        }
        Err(_) => {
            debug!("Health check {addr} timed out");
            Err(format!("tcp connect timed out after {}ms", timeout.as_millis()))
        }
    }
}

async fn http_probe_check(backend: &Backend, addr: SocketAddr, scheme: &str, timeout: Duration) -> Result<(), String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .resolve(&backend.host, addr)
        .connect_timeout(timeout)
        .timeout(timeout)
        .user_agent("prx-waf-healthcheck")
        .build()
        .map_err(|e| format!("probe client build error: {e}"))?;

    let path = if backend.probe.path.starts_with('/') {
        backend.probe.path.as_str()
    } else {
        "/"
    };
    let url = format!("{scheme}://{}:{}{path}", backend.host, backend.port);
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("{scheme} probe failed: {e}"))?;
    let status = resp.status().as_u16();
    if (backend.probe.expected_status_min..=backend.probe.expected_status_max).contains(&status) {
        Ok(())
    } else {
        Err(format!(
            "{scheme} probe returned HTTP {status} (expected {}..={})",
            backend.probe.expected_status_min, backend.probe.expected_status_max
        ))
    }
}

/// Run one configured probe (TCP, HTTP, or HTTPS) against `backend`.
pub async fn probe_backend_once(backend: &Backend) -> Result<(), String> {
    let Some(addr) = backend.refresh_addr().await else {
        upstream_addr::report_unresolvable(&backend.host, "Backend");
        return Err(format!("host {} does not resolve", backend.host));
    };
    let timeout = backend.probe.timeout;
    match backend.probe.probe_type {
        BackendProbeType::Tcp => tcp_connect_check(addr, timeout).await,
        BackendProbeType::Http => http_probe_check(backend, addr, "http", timeout).await,
        BackendProbeType::Https => http_probe_check(backend, addr, "https", timeout).await,
    }
}

/// Spawn a background health-check task for a `LoadBalancer`.
///
/// Honors each backend's configured probe interval (`probe.interval`), falling
/// back to `pool_interval` only when the backend probe interval is zero.
pub fn spawn_health_checker(lb: Arc<LoadBalancer>, pool_interval: Duration) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        use std::collections::HashMap;
        use tokio::time::Instant;

        let mut next_due: HashMap<String, Instant> = HashMap::new();
        loop {
            let now = Instant::now();
            let backends = lb.all_backends();
            let mut soonest = now + pool_interval;

            for backend in &backends {
                let cadence = if backend.probe.custom_interval && !backend.probe.interval.is_zero() {
                    backend.probe.interval
                } else {
                    pool_interval
                }
                .max(Duration::from_millis(10));
                let due = next_due.get(&backend.id).copied().unwrap_or(now);
                if now >= due {
                    let result = probe_backend_once(backend).await;
                    let (ok, reason) = match result {
                        Ok(()) => (true, None),
                        Err(err) => (false, Some(err)),
                    };
                    let (prev, curr) = backend.record_probe_result(ok, reason.clone());
                    if prev != BackendHealthState::Unhealthy && curr == BackendHealthState::Unhealthy {
                        warn!(
                            backend = %backend.addr(),
                            probe = backend.probe.probe_type.as_str(),
                            reason = reason.as_deref().unwrap_or("probe failed"),
                            "Backend is now UNHEALTHY"
                        );
                    } else if prev == BackendHealthState::Unhealthy && curr == BackendHealthState::Healthy {
                        info!(
                            backend = %backend.addr(),
                            probe = backend.probe.probe_type.as_str(),
                            "Backend is now HEALTHY"
                        );
                    }
                    let next = Instant::now() + cadence;
                    next_due.insert(backend.id.clone(), next);
                    if next < soonest {
                        soonest = next;
                    }
                } else if due < soonest {
                    soonest = due;
                }
            }

            let sleep_for = soonest.saturating_duration_since(Instant::now());
            tokio::time::sleep(sleep_for.max(Duration::from_millis(10))).await;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn make_lb(strategy: LoadBalanceStrategy) -> LoadBalancer {
        let lb = LoadBalancer::new(strategy);
        lb.add_backend(Backend::new("b1", "10.0.0.1", 8080, 1));
        lb.add_backend(Backend::new("b2", "10.0.0.2", 8080, 2));
        lb.add_backend(Backend::new("b3", "10.0.0.3", 8080, 1));
        lb
    }

    #[test]
    fn new_backend_starts_unknown_before_first_probe() {
        let b = Backend::new("b1", "127.0.0.1", 8080, 1);
        assert_eq!(b.health_state(), BackendHealthState::Unknown);
        assert!(b.is_healthy(), "Unknown remains eligible until first probe completes");
        let snap = b.health_snapshot();
        assert_eq!(snap.state, BackendHealthState::Unknown);
        assert!(snap.last_checked_at.is_none());
    }

    #[test]
    fn thresholds_control_healthy_unhealthy_transitions() {
        let probe = BackendProbeSpec {
            healthy_threshold: 2,
            unhealthy_threshold: 2,
            ..BackendProbeSpec::default()
        };
        let b = Backend::with_probe("b1", "127.0.0.1", 8080, 1, probe);
        // 1 failure is not yet enough when unhealthy_threshold = 2.
        b.record_probe_result(false, Some("fail 1".to_owned()));
        assert_eq!(b.health_state(), BackendHealthState::Unknown);
        assert!(b.is_healthy());
        // 2nd consecutive failure evicts it.
        b.record_probe_result(false, Some("fail 2".to_owned()));
        assert_eq!(b.health_state(), BackendHealthState::Unhealthy);
        assert!(!b.is_healthy());
        // 1 success is not yet enough to recover when healthy_threshold = 2.
        b.record_probe_result(true, None);
        assert_eq!(b.health_state(), BackendHealthState::Unhealthy);
        assert!(!b.is_healthy());
        // 2nd consecutive success restores it.
        b.record_probe_result(true, None);
        assert_eq!(b.health_state(), BackendHealthState::Healthy);
        assert!(b.is_healthy());
    }

    #[test]
    fn probe_path_rejects_cross_host_ssrf_urls() {
        assert_eq!(
            BackendProbeSpec::sanitize_probe_path(Some("/healthz?ok=1"), "127.0.0.1", 8080),
            "/healthz?ok=1"
        );
        assert_eq!(
            BackendProbeSpec::sanitize_probe_path(Some("http://169.254.169.254/latest/meta-data"), "127.0.0.1", 8080),
            "/"
        );
        assert_eq!(
            BackendProbeSpec::sanitize_probe_path(Some("http://127.0.0.1:8080/ready"), "127.0.0.1", 8080),
            "/ready"
        );
    }

    #[tokio::test]
    async fn http_probe_detects_200_and_503_on_registered_backend() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let status_code = Arc::new(std::sync::atomic::AtomicU16::new(200));
        let status_srv = Arc::clone(&status_code);
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let code = status_srv.load(Ordering::Relaxed);
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = stream.read(&mut buf).await;
                    let resp = format!("HTTP/1.1 {code} OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let cfg = BackendConfig {
            host: "127.0.0.1".to_owned(),
            port,
            weight: 1,
            probe_type: BackendProbeType::Http,
            health_check_url: Some("/healthz".to_owned()),
            health_check_interval_secs: 1,
            probe_timeout_ms: 2000,
            healthy_threshold: 1,
            unhealthy_threshold: 1,
            expected_status_min: 200,
            expected_status_max: 299,
        };
        let backend = Backend::with_probe("b", cfg.host.clone(), cfg.port, 1, BackendProbeSpec::from_config(&cfg));
        assert!(probe_backend_once(&backend).await.is_ok());

        status_code.store(503, Ordering::Relaxed);
        let err = probe_backend_once(&backend).await.unwrap_err();
        assert!(err.contains("503"), "expected 503 reason, got: {err}");
        server.abort();
    }

    #[test]
    #[allow(clippy::indexing_slicing)]
    fn test_round_robin() {
        let lb = make_lb(LoadBalanceStrategy::RoundRobin);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        let backends: std::collections::HashSet<String> = (0..6).map(|_| lb.next_backend(ip).unwrap()).collect();
        assert_eq!(backends.len(), 3);
    }

    #[test]
    fn from_backend_configs_builds_pool_and_round_robins() {
        let configs = vec![
            BackendConfig::simple("10.0.0.1", 8080, 1),
            BackendConfig::simple("10.0.0.2", 8080, 1),
        ];
        let lb = LoadBalancer::from_backend_configs(LoadBalanceStrategy::RoundRobin, &configs);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        let seen: std::collections::HashSet<String> = (0..4).map(|_| lb.next_backend(ip).unwrap()).collect();
        assert_eq!(seen.len(), 2, "round-robin should visit both configured backends");
    }

    #[test]
    fn select_backend_tracks_connection_lifecycle() {
        let lb = make_lb(LoadBalanceStrategy::LeastConnections);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();

        let first = lb.select_backend(ip).expect("a backend");
        first.acquire_connection();
        let first_addr = first.addr();

        let second = lb.select_backend(ip).expect("a backend");
        assert_ne!(second.addr(), first_addr, "should pick a less-loaded backend");

        first.release_connection();
        assert_eq!(first.active_connections.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn test_ip_hash_sticky() {
        let lb = make_lb(LoadBalanceStrategy::IpHash);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        let first = lb.next_backend(ip).unwrap();
        for _ in 0..10 {
            assert_eq!(lb.next_backend(ip).unwrap(), first, "IP hash should be sticky");
        }
    }

    #[test]
    #[allow(clippy::indexing_slicing)]
    fn test_least_connections() {
        let lb = make_lb(LoadBalanceStrategy::LeastConnections);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();

        let backends = lb.all_backends();
        for _ in 0..10 {
            backends[0].acquire_connection();
        }

        let next = lb.next_backend(ip).unwrap();
        assert!(
            next == "10.0.0.2:8080" || next == "10.0.0.3:8080",
            "Should pick backend with fewest connections, got {next}",
        );
    }

    #[test]
    fn test_weighted_round_robin() {
        use std::collections::HashMap;
        let lb = make_lb(LoadBalanceStrategy::WeightedRoundRobin);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();

        let mut counts: HashMap<String, usize> = HashMap::new();
        for _ in 0..100 {
            let addr = lb.next_backend(ip).unwrap();
            *counts.entry(addr).or_insert(0) += 1;
        }

        let b2 = counts.get("10.0.0.2:8080").copied().unwrap_or(0);
        let b1 = counts.get("10.0.0.1:8080").copied().unwrap_or(0);
        assert!(b2 > b1, "b2 (weight 2) should get more traffic than b1 (weight 1)");
    }

    #[test]
    #[allow(clippy::indexing_slicing)]
    fn test_unhealthy_backend_skipped() {
        let lb = make_lb(LoadBalanceStrategy::RoundRobin);
        let backends = lb.all_backends();
        backends[0].set_healthy(false);
        backends[2].set_healthy(false);

        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        for _ in 0..10 {
            let addr = lb.next_backend(ip).unwrap();
            assert_eq!(addr, "10.0.0.2:8080", "Should only pick the healthy backend");
        }
    }

    fn pool(addrs: &[(&str, u16)]) -> Arc<LoadBalancer> {
        let configs: Vec<BackendConfig> = addrs
            .iter()
            .map(|(host, port)| BackendConfig::simple(*host, *port, 1))
            .collect();
        Arc::new(LoadBalancer::from_backend_configs(
            LoadBalanceStrategy::RoundRobin,
            &configs,
        ))
    }

    async fn released(weak: &std::sync::Weak<LoadBalancer>) -> bool {
        for _ in 0..1000 {
            if weak.upgrade().is_none() {
                return true;
            }
            tokio::task::yield_now().await;
        }
        weak.upgrade().is_none()
    }

    #[tokio::test]
    async fn replace_pool_swaps_and_stops_the_old_health_task() {
        let registry = LoadBalancerRegistry::new();
        let first = pool(&[("127.0.0.1", 1)]);
        let first_weak = Arc::downgrade(&first);
        registry.replace_pool("h", first, Duration::from_secs(3600));

        let second = pool(&[("127.0.0.1", 2)]);
        registry.replace_pool("h", Arc::clone(&second), Duration::from_secs(3600));

        let live = registry.get("h").unwrap();
        assert!(Arc::ptr_eq(&live, &second), "the new pool serves");
        drop(live);
        assert!(
            released(&first_weak).await,
            "the replaced pool's health task must stop and release the pool"
        );
        assert_eq!(registry.len(), 1);
    }

    #[tokio::test]
    async fn remove_stops_the_health_task() {
        let registry = LoadBalancerRegistry::new();
        let lb = pool(&[("127.0.0.1", 1)]);
        let weak = Arc::downgrade(&lb);
        registry.replace_pool("h", lb, Duration::from_secs(3600));
        registry.remove("h");
        assert!(registry.get("h").is_none());
        assert!(released(&weak).await, "a removed pool's health task must stop");
    }

    #[tokio::test]
    #[allow(clippy::indexing_slicing)]
    async fn replace_pool_carries_health_of_backends_it_keeps() {
        let registry = LoadBalancerRegistry::new();
        let first = pool(&[("127.0.0.1", 1), ("127.0.0.1", 2)]);
        registry.replace_pool("h", Arc::clone(&first), Duration::from_secs(3600));
        first.all_backends()[0].set_healthy(false);

        let second = pool(&[("127.0.0.1", 1), ("127.0.0.1", 3)]);
        registry.replace_pool("h", Arc::clone(&second), Duration::from_secs(3600));
        let health: Vec<(String, bool)> = second
            .all_backends()
            .iter()
            .map(|b| (b.id.clone(), b.is_healthy()))
            .collect();
        assert_eq!(
            health,
            vec![("127.0.0.1:1".to_string(), false), ("127.0.0.1:3".to_string(), true)],
            "a kept backend keeps its observed health; a new one starts eligible"
        );
    }

    #[tokio::test]
    async fn health_task_marks_a_closed_backend_unhealthy() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = listener.local_addr().unwrap().port();
        let closed = {
            let gone = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            gone.local_addr().unwrap().port()
        };
        let registry = LoadBalancerRegistry::new();
        let lb = pool(&[("127.0.0.1", open), ("127.0.0.1", closed)]);
        registry.replace_pool("h", Arc::clone(&lb), Duration::from_millis(20));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while lb.healthy_backends().len() != 1 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let healthy: Vec<String> = lb.healthy_backends().iter().map(Backend::addr).collect();
        assert_eq!(healthy, vec![format!("127.0.0.1:{open}")]);
        drop(listener);
    }

    #[tokio::test]
    async fn health_task_marks_an_unresolvable_backend_unhealthy() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = listener.local_addr().unwrap().port();
        let registry = LoadBalancerRegistry::new();
        let lb = pool(&[("127.0.0.1", open), ("backend.invalid", 8080)]);
        registry.replace_pool("h", Arc::clone(&lb), Duration::from_millis(20));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while lb.healthy_backends().len() != 1 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let healthy: Vec<String> = lb.healthy_backends().iter().map(Backend::addr).collect();
        assert_eq!(healthy, vec![format!("127.0.0.1:{open}")]);
        drop(listener);
    }

    #[tokio::test]
    async fn socket_addr_is_cached_for_literals_and_none_for_unresolvable_names() {
        let literal = Backend::new("l", "127.0.0.1", 81, 1);
        assert_eq!(literal.socket_addr().await, Some("127.0.0.1:81".parse().unwrap()));
        let name = Backend::new("n", "localhost", 82, 1);
        assert!(name.socket_addr().await.is_some_and(|a| a.port() == 82));
        let broken = Backend::new("b", "backend.invalid", 83, 1);
        assert_eq!(broken.socket_addr().await, None);
        assert!(!tcp_health_check("backend.invalid", 83, Duration::from_secs(1)).await);
    }
}
