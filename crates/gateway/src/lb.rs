//! Enhanced Load Balancer for PRX-WAF
//!
//! Strategies:
//!   - **Round Robin** — default, equal distribution
//!   - **IP Hash** — sticky sessions based on client IP (FNV hash)
//!   - **Weighted Round Robin** — backends with higher weight receive more traffic
//!   - **Least Connections** — always pick the backend with the fewest active connections
//!
//! Health checks run as a background Tokio task (TCP connect).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use parking_lot::RwLock;

use dashmap::DashMap;
use tracing::{debug, info, warn};

use waf_common::{BackendConfig, LoadBalanceStrategy};

use crate::upstream_addr;

// ── Backend ───────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct Backend {
    pub id: String,
    pub host: String,
    pub port: u16,
    pub weight: u32,
    pub is_healthy: Arc<std::sync::atomic::AtomicBool>,
    /// Active connection counter (Least Connections strategy)
    pub active_connections: Arc<AtomicUsize>,
    /// The address `host` last resolved to: set at once for an IP literal,
    /// refreshed by every health check for a name, so the request path dials
    /// an address instead of looking the name up. `None` until a name first
    /// resolves, and again once it stops resolving.
    resolved: Arc<RwLock<Option<SocketAddr>>>,
}

impl Backend {
    pub fn new(id: impl Into<String>, host: impl Into<String>, port: u16, weight: u32) -> Self {
        let host = host.into();
        let resolved = upstream_addr::ip_literal(&host).map(|ip| SocketAddr::new(ip, port));
        Self {
            id: id.into(),
            host,
            port,
            weight,
            is_healthy: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            active_connections: Arc::new(AtomicUsize::new(0)),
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

    pub fn is_healthy(&self) -> bool {
        self.is_healthy.load(Ordering::Relaxed)
    }

    pub fn set_healthy(&self, healthy: bool) {
        self.is_healthy.store(healthy, Ordering::Relaxed);
    }

    pub fn acquire_connection(&self) {
        self.active_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn release_connection(&self) {
        let prev = self.active_connections.fetch_sub(1, Ordering::Relaxed);
        // Guard against underflow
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
    /// Round-robin / weighted round-robin counter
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
    ///
    /// Each backend id is derived from `host:port`. Weights are clamped to a
    /// minimum of 1 so a mis-configured `weight = 0` never starves a backend
    /// entirely under weighted round-robin.
    pub fn from_backend_configs(strategy: LoadBalanceStrategy, configs: &[BackendConfig]) -> Self {
        let lb = Self::new(strategy);
        for cfg in configs {
            let id = format!("{}:{}", cfg.host, cfg.port);
            lb.add_backend(Backend::new(id, cfg.host.clone(), cfg.port, cfg.weight.max(1)));
        }
        lb
    }

    /// Add or update a backend.
    pub fn add_backend(&self, backend: Backend) {
        let mut backends = self.backends.write();
        if let Some(existing) = backends.iter_mut().find(|b| b.id == backend.id) {
            *existing = backend;
        } else {
            backends.push(backend);
        }
    }

    /// Remove a backend by ID.
    pub fn remove_backend(&self, id: &str) {
        self.backends.write().retain(|b| b.id != id);
    }

    /// Replace all backends.
    pub fn set_backends(&self, backends: Vec<Backend>) {
        *self.backends.write() = backends;
    }

    /// Get healthy backends only.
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

    /// Pick the next backend address according to the strategy.
    ///
    /// Returns `None` if the pool is empty. Prefer [`select_backend`] when the
    /// caller needs to track the connection lifecycle (Least Connections).
    ///
    /// [`select_backend`]: LoadBalancer::select_backend
    pub fn next_backend(&self, client_ip: IpAddr) -> Option<String> {
        self.select_backend(client_ip).map(|b| b.addr())
    }

    /// Pick the member one request is sent to, with the address to dial.
    ///
    /// The one selection every protocol uses (the Pingora path's
    /// `upstream_peer` and the HTTP/3 forwarder), so a site splits its traffic
    /// the same way whichever protocol the client speaks. A member whose host
    /// does not resolve is marked unhealthy (the health check marks it healthy
    /// again once it resolves), reported, and the next one is tried, at most
    /// once per member. `None` when the pool is empty or nothing resolves.
    ///
    /// The caller holds the member's Least-Connections slot:
    /// [`Backend::acquire_connection`] when it starts using it and
    /// [`Backend::release_connection`] when the request ends.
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

    /// Pick the next backend according to the strategy, returning the full
    /// [`Backend`] so the caller can `acquire_connection` / `release_connection`
    /// (required for correct Least-Connections accounting).
    ///
    /// Healthy backends are preferred; if none are healthy the whole pool is
    /// used as a last resort so traffic is not black-holed during an outage.
    /// Returns `None` only when the pool is completely empty.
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

    // ── Strategy index selection ───────────────────────────────────────────────

    fn round_robin_index(&self, len: usize) -> usize {
        self.rr_counter.fetch_add(1, Ordering::Relaxed) % len
    }

    #[allow(clippy::cast_possible_truncation)] // hash truncation is intentional for index selection
    fn ip_hash_index(ip: IpAddr, len: usize) -> usize {
        (fnv_hash_ip(ip) as usize) % len
    }

    #[allow(clippy::cast_possible_truncation)] // counter truncation to u32 is intentional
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

/// One registered pool and the health-check task that watches it.
///
/// The task is aborted when the entry is dropped, which is what happens when the
/// pool is replaced ([`LoadBalancerRegistry::replace_pool`]) or removed
/// ([`LoadBalancerRegistry::remove`]): a pool that no longer serves traffic must
/// not keep probing its backends, nor keep itself alive through the task.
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
///
/// The proxy reads a pool per request ([`Self::get`]); the control plane swaps
/// a whole pool at once ([`Self::replace_pool`]), so a request sees either the
/// old pool or the new one, never a half-edited one.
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

    /// Register an already-`Arc`-wrapped load balancer, without a health check.
    ///
    /// Replaces (and stops the health check of) any pool already registered
    /// for `host_code`.
    pub fn register_arc(&self, host_code: &str, lb: Arc<LoadBalancer>) {
        self.lbs.insert(host_code.to_string(), PoolEntry { lb, health: None });
    }

    /// Install `lb` as the pool of `host_code`, with a TCP health check every
    /// `health_interval`, and retire the pool it replaces.
    ///
    /// The swap is one map insert: a request picks either the old pool or the
    /// new one. A backend present in both (same `host:port`) starts with the
    /// health the old pool last observed, so rebuilding a pool to change one
    /// weight does not send traffic to a backend already known to be down. The
    /// old pool's health-check task is aborted once the new pool is live.
    ///
    /// Must be called within a Tokio runtime (the health check is spawned).
    pub fn replace_pool(&self, host_code: &str, lb: Arc<LoadBalancer>, health_interval: Duration) {
        if let Some(old) = self.lbs.get(host_code) {
            let previous = old.lb.all_backends();
            drop(old);
            for backend in lb.all_backends() {
                if let Some(seen) = previous.iter().find(|b| b.id == backend.id) {
                    backend.set_healthy(seen.is_healthy());
                }
            }
        }
        let health = spawn_health_checker(Arc::clone(&lb), health_interval).abort_handle();
        // The entry this replaces is dropped here, which aborts its task.
        self.lbs.insert(
            host_code.to_string(),
            PoolEntry {
                lb,
                health: Some(health),
            },
        );
    }

    /// Remove the pool of `host_code` and stop its health check.
    pub fn remove(&self, host_code: &str) {
        self.lbs.remove(host_code);
    }

    /// Every registered pool with its host code, for observers such as the
    /// backend-health notifier. A snapshot: pools swapped afterwards are not
    /// reflected in it.
    pub fn snapshot(&self) -> Vec<(String, Arc<LoadBalancer>)> {
        self.lbs.iter().map(|e| (e.key().clone(), Arc::clone(&e.lb))).collect()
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
///
/// Returns `true` if the host resolves and the connection succeeds within
/// `timeout`. A host that does not resolve is unhealthy, never a panic.
pub async fn tcp_health_check(host: &str, port: u16, timeout: Duration) -> bool {
    let Some(addr) = upstream_addr::resolve(host, port).await else {
        debug!("Health check {host}:{port}: host does not resolve");
        return false;
    };
    tcp_connect_check(addr, timeout).await
}

async fn tcp_connect_check(addr: SocketAddr, timeout: Duration) -> bool {
    match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr)).await {
        Ok(Ok(_)) => true,
        Ok(Err(e)) => {
            debug!("Health check {addr} failed: {e}");
            false
        }
        Err(_) => {
            debug!("Health check {addr} timed out");
            false
        }
    }
}

/// One health check of `backend`: resolve its host again (refreshing the
/// address the request path dials), then connect to it.
async fn check_backend(backend: &Backend, timeout: Duration) -> bool {
    let Some(addr) = backend.refresh_addr().await else {
        upstream_addr::report_unresolvable(&backend.host, "Backend");
        return false;
    };
    tcp_connect_check(addr, timeout).await
}

/// Spawn a background health-check task for a `LoadBalancer`.
///
/// Periodically checks each backend and updates the `is_healthy` flag.
pub fn spawn_health_checker(lb: Arc<LoadBalancer>, interval: Duration) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let timeout = Duration::from_secs(5);
        loop {
            tokio::time::sleep(interval).await;

            let backends = lb.all_backends();
            for backend in &backends {
                let healthy = check_backend(backend, timeout).await;
                let was_healthy = backend.is_healthy();
                backend.set_healthy(healthy);

                if was_healthy && !healthy {
                    warn!("Backend {}:{} is now UNHEALTHY", backend.host, backend.port);
                } else if !was_healthy && healthy {
                    info!("Backend {}:{} is now HEALTHY", backend.host, backend.port);
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_lb(strategy: LoadBalanceStrategy) -> LoadBalancer {
        let lb = LoadBalancer::new(strategy);
        lb.add_backend(Backend::new("b1", "10.0.0.1", 8080, 1));
        lb.add_backend(Backend::new("b2", "10.0.0.2", 8080, 2));
        lb.add_backend(Backend::new("b3", "10.0.0.3", 8080, 1));
        lb
    }

    #[test]
    #[allow(clippy::indexing_slicing)]
    fn test_round_robin() {
        let lb = make_lb(LoadBalanceStrategy::RoundRobin);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        let backends: std::collections::HashSet<String> = (0..6).map(|_| lb.next_backend(ip).unwrap()).collect();
        // Should hit all 3 backends over 6 requests
        assert_eq!(backends.len(), 3);
    }

    #[test]
    fn from_backend_configs_builds_pool_and_round_robins() {
        let configs = vec![
            BackendConfig {
                host: "10.0.0.1".to_string(),
                port: 8080,
                weight: 1,
            },
            BackendConfig {
                host: "10.0.0.2".to_string(),
                port: 8080,
                weight: 1,
            },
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

        // Acquire on the first pick; the counter must be visible via the pool
        // (Backend clones share the same atomic through an Arc).
        let first = lb.select_backend(ip).expect("a backend");
        first.acquire_connection();
        let first_addr = first.addr();

        // With one backend now busy, Least-Connections must avoid it.
        let second = lb.select_backend(ip).expect("a backend");
        assert_ne!(second.addr(), first_addr, "should pick a less-loaded backend");

        // Release restores the count so the backend is selectable again.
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

        // Simulate b1 having many connections
        let backends = lb.all_backends();
        for _ in 0..10 {
            backends[0].acquire_connection();
        }

        // Next picks b2 or b3 (both have 0 connections)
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

        // b2 has weight 2, b1 and b3 have weight 1
        // Expected distribution: b2 ≈ 50%, b1 ≈ 25%, b3 ≈ 25%
        let b2 = counts.get("10.0.0.2:8080").copied().unwrap_or(0);
        let b1 = counts.get("10.0.0.1:8080").copied().unwrap_or(0);
        assert!(b2 > b1, "b2 (weight 2) should get more traffic than b1 (weight 1)");
    }

    #[test]
    #[allow(clippy::indexing_slicing)]
    fn test_unhealthy_backend_skipped() {
        let lb = make_lb(LoadBalanceStrategy::RoundRobin);
        // Mark b1 and b3 unhealthy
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
            .map(|(host, port)| BackendConfig {
                host: (*host).to_string(),
                port: *port,
                weight: 1,
            })
            .collect();
        Arc::new(LoadBalancer::from_backend_configs(
            LoadBalanceStrategy::RoundRobin,
            &configs,
        ))
    }

    /// Yield until `weak` is gone (the aborted task has dropped its `Arc`), or
    /// give up after a bounded number of scheduler turns.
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
            "a kept backend keeps its observed health; a new one starts healthy"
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
