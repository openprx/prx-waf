//! Cluster health monitoring: phi-accrual failure detection and heartbeat sending.

pub mod detector;

pub use detector::{HeartbeatTracker, PhiAccrualDetector};

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::sync::mpsc;
use tracing::{debug, warn};

use crate::election::ANNOUNCE_INTERVAL_MS;
use crate::node::NodeState;
use crate::protocol::ClusterMessage;

/// Send this node's heartbeat on every dialled link, every `interval_ms`
/// (B11).
///
/// Runs on every node, the Main included: in a mesh the Main heartbeats on its
/// own dialled links, and on every link a worker dialled it answers the
/// worker's heartbeat with its own (see the server's heartbeat arm), so a
/// worker hears the Main in a star topology too. Goes through
/// [`NodeState::broadcast`], which counts a dropped heartbeat.
///
/// While this node is Main, its proof rides on the heartbeat once per
/// `ANNOUNCE_INTERVAL_MS` (B11, Addendum 1): a deposed Main, a node that missed
/// the election result and a node in its discovery window all learn the
/// current Main from it.
///
/// Runs until the process exits (tokio task cancellation).
pub async fn run_heartbeat_broadcast(node_state: Arc<NodeState>, interval_ms: u64) {
    let mut ticker = tokio::time::interval(tokio::time::Duration::from_millis(interval_ms.max(1)));
    let mut next_announce_ms = 0u64;
    loop {
        ticker.tick().await;
        let mut hb = node_state.own_heartbeat().await;
        let now_ms = now_unix_ms();
        if now_ms >= next_announce_ms {
            hb.main_proof = node_state.main_announcement().await;
            if hb.main_proof.is_some() {
                next_announce_ms = now_ms.saturating_add(ANNOUNCE_INTERVAL_MS);
            }
        }
        node_state.broadcast(&ClusterMessage::Heartbeat(hb));
    }
}

/// Send periodic heartbeats on an explicit list of peer channels.
///
/// The same heartbeat as [`run_heartbeat_broadcast`], for callers that own
/// their channels instead of registering them with the node. Full and closed
/// channels are skipped without stopping the loop.
///
/// Runs until the process exits (tokio task cancellation).
pub async fn run_heartbeat_sender(
    node_state: Arc<NodeState>,
    interval_ms: u64,
    peer_senders: Vec<mpsc::Sender<ClusterMessage>>,
) {
    let mut ticker = tokio::time::interval(tokio::time::Duration::from_millis(interval_ms.max(1)));
    loop {
        ticker.tick().await;
        let msg = ClusterMessage::Heartbeat(node_state.own_heartbeat().await);
        for sender in &peer_senders {
            match sender.try_send(msg.clone()) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    debug!(
                        node_id = %node_state.node_id,
                        "Heartbeat channel full; dropping heartbeat"
                    );
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    debug!(
                        node_id = %node_state.node_id,
                        "Heartbeat channel closed"
                    );
                }
            }
        }
    }
}

/// Periodically scan peers and evict those that are dead or silent.
///
/// A peer is evicted when the phi-accrual detector declares it dead, or when
/// nothing has been heard from it for `2 × main_silence_ms` whether or not the
/// tracker knows it (B11). The second rule removes entries that never sent a
/// heartbeat at all — stale registrations and the phantom peers an unsolicited
/// join response used to inject (CL-02). Evicting the Main's peer entry does
/// not clear the verified Main; liveness already reads it as gone.
///
/// Runs until the tokio task is cancelled.
pub async fn run_peer_eviction(node_state: Arc<NodeState>, check_interval_ms: u64) {
    let mut ticker = tokio::time::interval(tokio::time::Duration::from_millis(check_interval_ms.max(1000)));
    loop {
        ticker.tick().await;
        evict_dead_peers(&node_state, now_unix_ms()).await;
    }
}

/// One eviction pass at `now_ms`. Returns the evicted node ids.
pub async fn evict_dead_peers(node_state: &NodeState, now_ms: u64) -> Vec<String> {
    let silence_limit_ms = node_state.main_silence_ms().saturating_mul(2);

    // Step 1: snapshot peer ids and last-seen times (async read lock, released immediately).
    let peers: Vec<(String, u64)> = node_state
        .peers
        .read()
        .await
        .iter()
        .map(|p| (p.node_id.clone(), p.last_seen_ms))
        .collect();
    if peers.is_empty() {
        return Vec::new();
    }

    // Step 2: decide (sync lock, short-lived).
    let dead_ids: Vec<String> = {
        let tracker = node_state.heartbeat_tracker.lock();
        peers
            .into_iter()
            .filter(|(id, last_seen_ms)| {
                tracker.is_peer_dead(id, now_ms) || now_ms.saturating_sub(*last_seen_ms) > silence_limit_ms
            })
            .map(|(id, _)| id)
            .collect()
    };

    // Step 3: evict and clean up tracker entries.
    for node_id in &dead_ids {
        if node_state.remove_peer(node_id).await {
            warn!(node_id = %node_id, "Evicted dead or silent peer from cluster");
        }
        // Remove stale detector state so a rejoining node starts fresh.
        node_state.heartbeat_tracker.lock().remove(node_id);
    }
    dead_ids
}

#[allow(clippy::cast_possible_truncation)]
pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
