//! Long-lived connection accounting, concurrent limits, graceful drain
//! coordination, and persisted upgrade receipts across HTTP/1.1, HTTP/2,
//! HTTP/3, WebSocket, SSE, and streaming uploads.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use chrono::{DateTime, Utc};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

/// Category of an active connection tracked by [`ConnectionRegistry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionKind {
    Http1,
    Http2,
    Http3,
    WebSocket,
    Sse,
    LongUpload,
}

/// Explicit reason a long-lived or streaming connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminationReason {
    Completed,
    ClientCancel,
    SlowConsumer,
    LimitExceeded,
    GracefulDrain,
    UpstreamError,
    Timeout,
}

/// Configurable concurrency caps and slow-consumer deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionLimits {
    pub max_websocket: usize,
    pub max_sse: usize,
    pub max_http3: usize,
    pub max_uploads: usize,
    pub slow_consumer_timeout_ms: u64,
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        Self {
            max_websocket: 4096,
            max_sse: 4096,
            max_http3: 8192,
            max_uploads: 1024,
            slow_consumer_timeout_ms: 30_000,
        }
    }
}

/// Snapshot of active connections and termination reasons.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionSnapshot {
    pub active_http1: usize,
    pub active_http2: usize,
    pub active_http3: usize,
    pub active_websocket: usize,
    pub active_sse: usize,
    pub active_uploads: usize,
    pub draining: bool,
    pub terminated_completed: u64,
    pub terminated_client_cancel: u64,
    pub terminated_slow_consumer: u64,
    pub terminated_limit_exceeded: u64,
    pub terminated_graceful_drain: u64,
    pub terminated_upstream_error: u64,
    pub terminated_timeout: u64,
}

impl ConnectionSnapshot {
    #[must_use]
    pub const fn total_active(&self) -> usize {
        self.active_http1
            + self.active_http2
            + self.active_http3
            + self.active_websocket
            + self.active_sse
            + self.active_uploads
    }
}

/// Persisted outcome of the most recent graceful drain / rolling upgrade.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpgradeReceipt {
    pub started_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<DateTime<Utc>>,
    pub status: String,
    pub grace_period_secs: u64,
    pub active_at_start: usize,
    pub remaining_at_end: usize,
    pub non_migratable_closed: usize,
    pub reconnect_required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Process-wide registry of active connections and graceful drain state.
pub struct ConnectionRegistry {
    limits: RwLock<ConnectionLimits>,
    active_http1: AtomicUsize,
    active_http2: AtomicUsize,
    active_http3: AtomicUsize,
    active_websocket: AtomicUsize,
    active_sse: AtomicUsize,
    active_uploads: AtomicUsize,
    terminated_completed: AtomicU64,
    terminated_client_cancel: AtomicU64,
    terminated_slow_consumer: AtomicU64,
    terminated_limit_exceeded: AtomicU64,
    terminated_graceful_drain: AtomicU64,
    terminated_upstream_error: AtomicU64,
    terminated_timeout: AtomicU64,
    drain_tx: watch::Sender<bool>,
    drain_rx: watch::Receiver<bool>,
    last_upgrade: RwLock<Option<UpgradeReceipt>>,
}

impl Default for ConnectionRegistry {
    fn default() -> Self {
        Self::new(ConnectionLimits::default())
    }
}

impl ConnectionRegistry {
    #[must_use]
    pub fn new(limits: ConnectionLimits) -> Self {
        let (drain_tx, drain_rx) = watch::channel(false);
        Self {
            limits: RwLock::new(limits),
            active_http1: AtomicUsize::new(0),
            active_http2: AtomicUsize::new(0),
            active_http3: AtomicUsize::new(0),
            active_websocket: AtomicUsize::new(0),
            active_sse: AtomicUsize::new(0),
            active_uploads: AtomicUsize::new(0),
            terminated_completed: AtomicU64::new(0),
            terminated_client_cancel: AtomicU64::new(0),
            terminated_slow_consumer: AtomicU64::new(0),
            terminated_limit_exceeded: AtomicU64::new(0),
            terminated_graceful_drain: AtomicU64::new(0),
            terminated_upstream_error: AtomicU64::new(0),
            terminated_timeout: AtomicU64::new(0),
            drain_tx,
            drain_rx,
            last_upgrade: RwLock::new(None),
        }
    }

    #[must_use]
    pub fn limits(&self) -> ConnectionLimits {
        *self.limits.read()
    }

    /// Subscribe to the graceful-drain signal (`true` once draining begins).
    #[must_use]
    pub fn subscribe_drain(&self) -> watch::Receiver<bool> {
        self.drain_rx.clone()
    }

    /// Whether the process is currently draining connections for shutdown or upgrade.
    #[must_use]
    pub fn is_draining(&self) -> bool {
        *self.drain_rx.borrow()
    }

    /// Acquire a tracked connection slot, rejecting new connections when the
    /// per-kind cap is reached or draining has started.
    pub fn try_acquire(self: &Arc<Self>, kind: ConnectionKind) -> Result<ConnectionGuard, TerminationReason> {
        if self.is_draining() {
            self.record_termination(TerminationReason::GracefulDrain);
            return Err(TerminationReason::GracefulDrain);
        }
        let limits = *self.limits.read();
        let (counter, cap) = match kind {
            ConnectionKind::Http1 => (&self.active_http1, usize::MAX),
            ConnectionKind::Http2 => (&self.active_http2, usize::MAX),
            ConnectionKind::Http3 => (&self.active_http3, limits.max_http3),
            ConnectionKind::WebSocket => (&self.active_websocket, limits.max_websocket),
            ConnectionKind::Sse => (&self.active_sse, limits.max_sse),
            ConnectionKind::LongUpload => (&self.active_uploads, limits.max_uploads),
        };
        let mut cur = counter.load(Ordering::Relaxed);
        loop {
            if cur >= cap {
                self.record_termination(TerminationReason::LimitExceeded);
                return Err(TerminationReason::LimitExceeded);
            }
            match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => {
                    return Ok(ConnectionGuard {
                        registry: Arc::clone(self),
                        kind,
                        reason: TerminationReason::Completed,
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }

    pub fn record_termination(&self, reason: TerminationReason) {
        let counter = match reason {
            TerminationReason::Completed => &self.terminated_completed,
            TerminationReason::ClientCancel => &self.terminated_client_cancel,
            TerminationReason::SlowConsumer => &self.terminated_slow_consumer,
            TerminationReason::LimitExceeded => &self.terminated_limit_exceeded,
            TerminationReason::GracefulDrain => &self.terminated_graceful_drain,
            TerminationReason::UpstreamError => &self.terminated_upstream_error,
            TerminationReason::Timeout => &self.terminated_timeout,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    #[must_use]
    pub fn snapshot(&self) -> ConnectionSnapshot {
        ConnectionSnapshot {
            active_http1: self.active_http1.load(Ordering::Relaxed),
            active_http2: self.active_http2.load(Ordering::Relaxed),
            active_http3: self.active_http3.load(Ordering::Relaxed),
            active_websocket: self.active_websocket.load(Ordering::Relaxed),
            active_sse: self.active_sse.load(Ordering::Relaxed),
            active_uploads: self.active_uploads.load(Ordering::Relaxed),
            draining: self.is_draining(),
            terminated_completed: self.terminated_completed.load(Ordering::Relaxed),
            terminated_client_cancel: self.terminated_client_cancel.load(Ordering::Relaxed),
            terminated_slow_consumer: self.terminated_slow_consumer.load(Ordering::Relaxed),
            terminated_limit_exceeded: self.terminated_limit_exceeded.load(Ordering::Relaxed),
            terminated_graceful_drain: self.terminated_graceful_drain.load(Ordering::Relaxed),
            terminated_upstream_error: self.terminated_upstream_error.load(Ordering::Relaxed),
            terminated_timeout: self.terminated_timeout.load(Ordering::Relaxed),
        }
    }

    /// Signal graceful drain and wait up to `grace_period` for active
    /// connections to finish cleanly, recording an [`UpgradeReceipt`].
    pub async fn drain_and_record(&self, grace_period: Duration, receipt_path: Option<&Path>) -> UpgradeReceipt {
        let started_at = Utc::now();
        let before = self.snapshot();
        let non_migratable = before.active_http3 + before.active_websocket + before.active_sse;
        let _ = self.drain_tx.send(true);

        let deadline = tokio::time::Instant::now() + grace_period;
        while self.snapshot().total_active() > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        let after = self.snapshot();
        let remaining = after.total_active();
        let receipt = UpgradeReceipt {
            started_at,
            completed_at: Some(Utc::now()),
            status: if remaining == 0 {
                "drained".to_owned()
            } else {
                "timed_out_with_remaining".to_owned()
            },
            grace_period_secs: grace_period.as_secs(),
            active_at_start: before.total_active(),
            remaining_at_end: remaining,
            non_migratable_closed: non_migratable,
            reconnect_required: non_migratable > 0,
            reason: if remaining > 0 {
                Some(format!("{remaining} active connection(s) exceeded grace period"))
            } else {
                None
            },
        };
        *self.last_upgrade.write() = Some(receipt.clone());
        if let Some(path) = receipt_path
            && let Ok(bytes) = serde_json::to_vec_pretty(&receipt)
        {
            let _ = std::fs::write(path, bytes);
        }
        receipt
    }

    #[must_use]
    pub fn last_upgrade_receipt(&self) -> Option<UpgradeReceipt> {
        self.last_upgrade.read().clone()
    }

    fn decrement(&self, kind: ConnectionKind) {
        let counter = match kind {
            ConnectionKind::Http1 => &self.active_http1,
            ConnectionKind::Http2 => &self.active_http2,
            ConnectionKind::Http3 => &self.active_http3,
            ConnectionKind::WebSocket => &self.active_websocket,
            ConnectionKind::Sse => &self.active_sse,
            ConnectionKind::LongUpload => &self.active_uploads,
        };
        let prev = counter.fetch_sub(1, Ordering::AcqRel);
        if prev == 0 {
            counter.store(0, Ordering::Release);
        }
    }
}

/// Pingora background service that invokes [`ConnectionRegistry::drain_and_record`]
/// when the server enters graceful shutdown or zero-downtime upgrade handover.
pub struct ConnectionDrainService {
    pub connections: Arc<ConnectionRegistry>,
    pub grace_period: Duration,
}

#[async_trait::async_trait]
impl pingora_core::services::background::BackgroundService for ConnectionDrainService {
    async fn start(&self, mut shutdown: pingora_core::server::ShutdownWatch) {
        let _ = shutdown.changed().await;
        let receipt = self.connections.drain_and_record(self.grace_period, None).await;
        tracing::info!(
            status = %receipt.status,
            active_at_start = receipt.active_at_start,
            remaining_at_end = receipt.remaining_at_end,
            non_migratable_closed = receipt.non_migratable_closed,
            "Completed graceful connection drain"
        );
    }
}

/// RAII guard that releases a connection slot and records its termination reason on drop.
pub struct ConnectionGuard {
    registry: Arc<ConnectionRegistry>,
    kind: ConnectionKind,
    reason: TerminationReason,
}

impl ConnectionGuard {
    pub const fn set_reason(&mut self, reason: TerminationReason) {
        self.reason = reason;
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.registry.decrement(self.kind);
        self.registry.record_termination(self.reason);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_connection_limits_and_releases_on_drop() {
        let reg = Arc::new(ConnectionRegistry::new(ConnectionLimits {
            max_sse: 1,
            ..ConnectionLimits::default()
        }));
        let g1 = reg.try_acquire(ConnectionKind::Sse).expect("first SSE slot");
        assert_eq!(reg.snapshot().active_sse, 1);
        assert_eq!(
            reg.try_acquire(ConnectionKind::Sse).err(),
            Some(TerminationReason::LimitExceeded)
        );
        drop(g1);
        assert_eq!(reg.snapshot().active_sse, 0);
        assert_eq!(reg.snapshot().terminated_completed, 1);
        assert_eq!(reg.snapshot().terminated_limit_exceeded, 1);
        assert!(reg.try_acquire(ConnectionKind::Sse).is_ok());
    }

    #[tokio::test]
    async fn graceful_drain_signals_subscribers_and_records_receipt() {
        let reg = Arc::new(ConnectionRegistry::default());
        let mut rx = reg.subscribe_drain();
        let mut g = reg.try_acquire(ConnectionKind::Http3).expect("h3 slot");
        let reg_bg = Arc::clone(&reg);
        tokio::spawn(async move {
            let _ = rx.changed().await;
            g.set_reason(TerminationReason::GracefulDrain);
            drop(g);
            let _ = reg_bg;
        });

        let receipt = reg.drain_and_record(Duration::from_secs(1), None).await;
        assert_eq!(receipt.status, "drained");
        assert_eq!(receipt.active_at_start, 1);
        assert_eq!(receipt.remaining_at_end, 0);
        assert!(receipt.reconnect_required);
        assert_eq!(reg.snapshot().terminated_graceful_drain, 1);
    }
}
