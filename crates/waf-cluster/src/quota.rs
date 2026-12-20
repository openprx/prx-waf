//! Distributed cluster-wide rate-limit quota coordinator and client.
//!
//! Policies with `scope = "cluster"` coordinate through the cluster's current
//! Main node so a client spread across `N` nodes cannot exceed the global
//! budget.
//!
//! - **Strict global cap**: the Main holds the authoritative token buckets.
//!   Requests arriving on Main deduct locally with zero network hops; requests
//!   arriving on workers send a `ClusterMessage::QuotaAcquire` RPC to Main
//!   with a bounded timeout (`QUOTA_RPC_TIMEOUT_MS`).
//! - **Idempotency (`req_id`)**: every acquire decision is memoised by `req_id`
//!   for `IDEMPOTENCY_TTL` (bounded to `MAX_IDEMPOTENCY_ENTRIES`), so retries
//!   or duplicate RPC deliveries never double-deduct a client's budget.
//! - **Partition non-amplification**: when Main is unreachable, an election is
//!   in progress, or the RPC times out, each node applies the policy's
//!   `QuotaDegradedPolicy`:
//!   - `FailClosed`: deny immediately (`degraded = true`).
//!   - `PartitionShare`: enforce a local fallback bucket scaled to
//!     `max(1, requests / active_nodes)` and `max(1, burst / active_nodes)` so
//!     an `N`-node partition never amplifies the global limit by `N`.
//!   - `FailOpen`: allow (`degraded = true`) and record the degraded allow.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use parking_lot::Mutex;
use tokio::sync::oneshot;
use waf_common::rate_limit::{ClusterQuotaDecision, ClusterQuotaRequest, ClusterQuotaStats, QuotaDegradedPolicy};
use waf_engine::checks::rate_limit::ClusterQuotaBackend;

use crate::node::NodeState;
use crate::protocol::ClusterMessage;

/// Maximum time a worker waits for Main to answer a quota acquire RPC.
const QUOTA_RPC_TIMEOUT_MS: u64 = 50;
/// How long an idempotency entry is kept so retries never double-deduct.
const IDEMPOTENCY_TTL: Duration = Duration::from_secs(60);
/// Upper bound on stored idempotency entries per store.
const MAX_IDEMPOTENCY_ENTRIES: usize = 65_536;
/// Upper bound on distinct buckets per store.
const MAX_QUOTA_BUCKETS: usize = 100_000;

#[derive(Debug, Clone)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn take(&mut self, cost: f64, rate: f64, burst: f64, now: Instant) -> (bool, u32, u32) {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = elapsed.mul_add(rate, self.tokens).min(burst);
        self.last = now;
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
}

/// Authoritative or local-fallback token-bucket store with `req_id` idempotency.
pub struct ClusterQuotaStore {
    buckets: Mutex<HashMap<String, Bucket>>,
    idempotency: Mutex<HashMap<String, (Instant, ClusterQuotaDecision)>>,
}

impl Default for ClusterQuotaStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ClusterQuotaStore {
    #[must_use]
    pub fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            idempotency: Mutex::new(HashMap::new()),
        }
    }

    /// Evaluate `req` at `now` under `term`, respecting `req_id` idempotency.
    pub fn acquire(&self, req: &ClusterQuotaRequest, term: u64, degraded: bool, now: Instant) -> ClusterQuotaDecision {
        // 1. Idempotency check: same req_id returns the original verdict without
        //    deducting tokens a second time.
        if !req.req_id.is_empty() {
            let mut idem = self.idempotency.lock();
            if let Some((stored_at, prev)) = idem.get(&req.req_id)
                && now.saturating_duration_since(*stored_at) < IDEMPOTENCY_TTL
            {
                let mut replay = prev.clone();
                replay.idempotent_replay = true;
                return replay;
            }
            if idem.len() >= MAX_IDEMPOTENCY_ENTRIES {
                idem.retain(|_, (ts, _)| now.saturating_duration_since(*ts) < IDEMPOTENCY_TTL);
                if idem.len() >= MAX_IDEMPOTENCY_ENTRIES {
                    idem.clear();
                }
            }
        }

        let bucket_key = format!("{}:{}:{}", req.host_code, req.policy_name, req.key);
        let window = f64::from(req.window_secs.max(1));
        let rate = f64::from(req.requests.max(1)) / window;
        let burst = f64::from(req.burst.max(1));
        let cost = f64::from(req.cost.max(1));

        let (allowed, remaining, reset_secs) = {
            let mut buckets = self.buckets.lock();
            if !buckets.contains_key(&bucket_key) && buckets.len() >= MAX_QUOTA_BUCKETS {
                // Opportunistically drop fully refilled buckets first.
                buckets.retain(|_, b| now.saturating_duration_since(b.last) < Duration::from_secs(300));
                if buckets.len() >= MAX_QUOTA_BUCKETS {
                    buckets.clear();
                }
            }
            let result = buckets
                .entry(bucket_key)
                .or_insert(Bucket {
                    tokens: burst,
                    last: now,
                })
                .take(cost, rate, burst, now);
            drop(buckets);
            result
        };

        let decision = ClusterQuotaDecision {
            req_id: req.req_id.clone(),
            allowed,
            remaining,
            reset_secs,
            term,
            degraded,
            idempotent_replay: false,
            reason: None,
        };

        if !req.req_id.is_empty() {
            self.idempotency
                .lock()
                .insert(req.req_id.clone(), (now, decision.clone()));
        }

        decision
    }

    #[must_use]
    pub fn bucket_count(&self) -> usize {
        self.buckets.lock().len()
    }

    #[must_use]
    pub fn idempotency_count(&self) -> usize {
        self.idempotency.lock().len()
    }
}

/// Correlation table for in-flight worker -> Main quota RPCs.
#[derive(Default)]
pub struct PendingQuotas {
    waiters: Mutex<HashMap<String, oneshot::Sender<ClusterQuotaDecision>>>,
}

impl PendingQuotas {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, req_id: String) -> oneshot::Receiver<ClusterQuotaDecision> {
        let (tx, rx) = oneshot::channel();
        self.waiters.lock().insert(req_id, tx);
        rx
    }

    pub fn resolve(&self, decision: ClusterQuotaDecision) {
        let waiter = self.waiters.lock().remove(&decision.req_id);
        if let Some(tx) = waiter {
            let _ = tx.send(decision);
        }
    }

    pub fn remove(&self, req_id: &str) {
        self.waiters.lock().remove(req_id);
    }
}

/// Per-node cluster quota coordinator attached to `NodeState`.
pub struct ClusterQuotaCoordinator {
    store: ClusterQuotaStore,
    fallback_store: ClusterQuotaStore,
    pending: PendingQuotas,
    coordinator_requests: AtomicU64,
    coordinator_allows: AtomicU64,
    coordinator_denies: AtomicU64,
    idempotent_replays: AtomicU64,
    degraded_fallbacks: AtomicU64,
    degraded_allows: AtomicU64,
    degraded_denies: AtomicU64,
    rpc_errors: AtomicU64,
}

impl Default for ClusterQuotaCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl ClusterQuotaCoordinator {
    #[must_use]
    pub fn new() -> Self {
        Self {
            store: ClusterQuotaStore::new(),
            fallback_store: ClusterQuotaStore::new(),
            pending: PendingQuotas::new(),
            coordinator_requests: AtomicU64::new(0),
            coordinator_allows: AtomicU64::new(0),
            coordinator_denies: AtomicU64::new(0),
            idempotent_replays: AtomicU64::new(0),
            degraded_fallbacks: AtomicU64::new(0),
            degraded_allows: AtomicU64::new(0),
            degraded_denies: AtomicU64::new(0),
            rpc_errors: AtomicU64::new(0),
        }
    }

    /// Execute an authoritative acquire on Main (either local Main traffic or
    /// an inbound `ClusterMessage::QuotaAcquire` from a worker).
    pub fn acquire_authoritative(&self, req: &ClusterQuotaRequest, term: u64) -> ClusterQuotaDecision {
        self.coordinator_requests.fetch_add(1, Ordering::Relaxed);
        let decision = self.store.acquire(req, term, false, Instant::now());
        if decision.idempotent_replay {
            self.idempotent_replays.fetch_add(1, Ordering::Relaxed);
        } else if decision.allowed {
            self.coordinator_allows.fetch_add(1, Ordering::Relaxed);
        } else {
            self.coordinator_denies.fetch_add(1, Ordering::Relaxed);
        }
        decision
    }

    /// Resolve a `ClusterMessage::QuotaAcquireResponse` received from Main.
    pub fn resolve_response(&self, decision: ClusterQuotaDecision) {
        self.pending.resolve(decision);
    }

    /// Apply the policy's degraded fallback when Main cannot be reached.
    pub fn acquire_degraded(
        &self,
        req: &ClusterQuotaRequest,
        term: u64,
        active_nodes: u32,
        reason: &str,
    ) -> ClusterQuotaDecision {
        self.degraded_fallbacks.fetch_add(1, Ordering::Relaxed);
        match req.degraded_policy {
            QuotaDegradedPolicy::FailClosed => {
                self.degraded_denies.fetch_add(1, Ordering::Relaxed);
                ClusterQuotaDecision {
                    req_id: req.req_id.clone(),
                    allowed: false,
                    remaining: 0,
                    reset_secs: req.window_secs.max(1),
                    term,
                    degraded: true,
                    idempotent_replay: false,
                    reason: Some(format!("fail_closed: {reason}")),
                }
            }
            QuotaDegradedPolicy::FailOpen => {
                self.degraded_allows.fetch_add(1, Ordering::Relaxed);
                ClusterQuotaDecision {
                    req_id: req.req_id.clone(),
                    allowed: true,
                    remaining: req.requests,
                    reset_secs: 0,
                    term,
                    degraded: true,
                    idempotent_replay: false,
                    reason: Some(format!("fail_open: {reason}")),
                }
            }
            QuotaDegradedPolicy::PartitionShare => {
                let nodes = active_nodes.max(1);
                let mut scaled = req.clone();
                // Divide quota across the known node count so a partitioned
                // cluster never amplifies the global limit.
                scaled.requests = (req.requests / nodes).max(1);
                scaled.burst = (req.burst / nodes).max(1);
                let mut decision = self.fallback_store.acquire(&scaled, term, true, Instant::now());
                decision.reason = Some(format!("partition_share(1/{nodes}): {reason}"));
                if decision.allowed {
                    self.degraded_allows.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.degraded_denies.fetch_add(1, Ordering::Relaxed);
                }
                decision
            }
        }
    }

    #[must_use]
    pub fn snapshot(&self, node_id: &str, is_coordinator: bool, term: u64, active_nodes: u32) -> ClusterQuotaStats {
        ClusterQuotaStats {
            mode: "cluster".to_owned(),
            node_id: node_id.to_owned(),
            is_coordinator,
            term,
            active_nodes,
            buckets_tracked: self.store.bucket_count() + self.fallback_store.bucket_count(),
            idempotency_entries: self.store.idempotency_count() + self.fallback_store.idempotency_count(),
            coordinator_requests: self.coordinator_requests.load(Ordering::Relaxed),
            coordinator_allows: self.coordinator_allows.load(Ordering::Relaxed),
            coordinator_denies: self.coordinator_denies.load(Ordering::Relaxed),
            idempotent_replays: self.idempotent_replays.load(Ordering::Relaxed),
            degraded_fallbacks: self.degraded_fallbacks.load(Ordering::Relaxed),
            degraded_allows: self.degraded_allows.load(Ordering::Relaxed),
            degraded_denies: self.degraded_denies.load(Ordering::Relaxed),
            rpc_errors: self.rpc_errors.load(Ordering::Relaxed),
        }
    }
}

/// Handle passed to `WafEngine::set_cluster_quota` that dispatches to Main
/// locally or over QUIC, falling back safely on partitions.
pub struct ClusterQuotaHandle {
    node: Weak<NodeState>,
    coordinator: Arc<ClusterQuotaCoordinator>,
    node_id: String,
}

impl ClusterQuotaHandle {
    #[must_use]
    pub fn new(node: &Arc<NodeState>) -> Self {
        Self {
            node: Arc::downgrade(node),
            coordinator: Arc::clone(&node.quota),
            node_id: node.node_id.clone(),
        }
    }
}

#[async_trait]
impl ClusterQuotaBackend for ClusterQuotaHandle {
    async fn acquire(&self, req: ClusterQuotaRequest) -> ClusterQuotaDecision {
        let Some(node) = self.node.upgrade() else {
            return self
                .coordinator
                .acquire_degraded(&req, 0, 1, "cluster node shutting down");
        };
        let term = node.current_term().await;
        let active_nodes = u32::try_from(node.peer_count().await.saturating_add(1)).unwrap_or(u32::MAX);

        if node.is_current_main(&node.node_id).await {
            return self.coordinator.acquire_authoritative(&req, term);
        }

        // Worker path: register waiter and send QuotaAcquire to peers (Main answers).
        let rx = self.coordinator.pending.register(req.req_id.clone());
        node.broadcast(&ClusterMessage::QuotaAcquire(req.clone()));

        if let Ok(Ok(decision)) = tokio::time::timeout(Duration::from_millis(QUOTA_RPC_TIMEOUT_MS), rx).await {
            if decision.allowed {
                self.coordinator.coordinator_allows.fetch_add(1, Ordering::Relaxed);
            } else {
                self.coordinator.coordinator_denies.fetch_add(1, Ordering::Relaxed);
            }
            if decision.idempotent_replay {
                self.coordinator.idempotent_replays.fetch_add(1, Ordering::Relaxed);
            }
            decision
        } else {
            self.coordinator.pending.remove(&req.req_id);
            self.coordinator.rpc_errors.fetch_add(1, Ordering::Relaxed);
            self.coordinator
                .acquire_degraded(&req, term, active_nodes, "coordinator timeout")
        }
    }

    fn stats(&self) -> ClusterQuotaStats {
        let Some(node) = self.node.upgrade() else {
            return self.coordinator.snapshot(&self.node_id, false, 0, 1);
        };
        // Non-blocking snapshot from synchronous API path.
        let is_main = node
            .role_sync()
            .is_some_and(|r| r == waf_common::config::NodeRole::Main);
        let term = node.term_sync().unwrap_or(0);
        let active_nodes = u32::try_from(node.peer_count_sync().saturating_add(1)).unwrap_or(u32::MAX);
        self.coordinator.snapshot(&self.node_id, is_main, term, active_nodes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use waf_common::rate_limit::QuotaConsistency;

    fn sample_req(req_id: &str, limit: u32, degraded_policy: QuotaDegradedPolicy) -> ClusterQuotaRequest {
        ClusterQuotaRequest {
            req_id: req_id.to_owned(),
            host_code: "site1".to_owned(),
            policy_name: "api".to_owned(),
            key: "id:key:alice".to_owned(),
            cost: 1,
            requests: limit,
            window_secs: 60,
            burst: limit,
            consistency: QuotaConsistency::Strict,
            degraded_policy,
        }
    }

    #[test]
    fn strict_global_cap_and_idempotent_replay_never_double_deduct() {
        let coord = ClusterQuotaCoordinator::new();
        // Limit = 3 across all nodes.
        let d1 = coord.acquire_authoritative(&sample_req("r1", 3, QuotaDegradedPolicy::PartitionShare), 1);
        assert!(d1.allowed && !d1.idempotent_replay && d1.remaining == 2);

        // Retrying r1 must return the memoised decision and NOT deduct another token!
        let d1_retry = coord.acquire_authoritative(&sample_req("r1", 3, QuotaDegradedPolicy::PartitionShare), 1);
        assert!(d1_retry.allowed && d1_retry.idempotent_replay && d1_retry.remaining == 2);

        let d2 = coord.acquire_authoritative(&sample_req("r2", 3, QuotaDegradedPolicy::PartitionShare), 1);
        let d3 = coord.acquire_authoritative(&sample_req("r3", 3, QuotaDegradedPolicy::PartitionShare), 1);
        let d4 = coord.acquire_authoritative(&sample_req("r4", 3, QuotaDegradedPolicy::PartitionShare), 1);
        assert!(d2.allowed);
        assert!(d3.allowed);
        assert!(!d4.allowed, "4th distinct request across cluster must be denied");

        let stats = coord.snapshot("main-1", true, 1, 3);
        assert_eq!(stats.coordinator_allows, 3);
        assert_eq!(stats.coordinator_denies, 1);
        assert_eq!(stats.idempotent_replays, 1);
    }

    #[test]
    fn partition_share_never_amplifies_budget_across_three_isolated_nodes() {
        // Global limit = 9 across 3 partitioned nodes -> each node allows at most 3 (total <= 9, NOT 27!).
        let nodes = [
            ClusterQuotaCoordinator::new(),
            ClusterQuotaCoordinator::new(),
            ClusterQuotaCoordinator::new(),
        ];
        let mut total_allowed = 0_u32;
        for (idx, node) in nodes.iter().enumerate() {
            for seq in 0..10 {
                let req = sample_req(&format!("n{idx}-r{seq}"), 9, QuotaDegradedPolicy::PartitionShare);
                if node.acquire_degraded(&req, 2, 3, "partitioned").allowed {
                    total_allowed += 1;
                }
            }
        }
        assert_eq!(
            total_allowed, 9,
            "3 isolated nodes with limit=9 must allow at most 9 total (3 each), never 27"
        );
    }

    #[test]
    fn fail_closed_and_fail_open_degraded_policies_behave_explicitly() {
        let coord = ClusterQuotaCoordinator::new();
        let closed = coord.acquire_degraded(
            &sample_req("fc-1", 10, QuotaDegradedPolicy::FailClosed),
            1,
            3,
            "unreachable",
        );
        assert!(!closed.allowed && closed.degraded);

        let open = coord.acquire_degraded(
            &sample_req("fo-1", 10, QuotaDegradedPolicy::FailOpen),
            1,
            3,
            "unreachable",
        );
        assert!(open.allowed && open.degraded);
    }
}
