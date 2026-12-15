pub mod config;
pub mod events;
pub mod policy;
pub mod rules;
pub mod scheduler;

use async_trait::async_trait;
use tracing::{Instrument as _, debug, warn};
use waf_engine::RuleReloader;

use crate::node::NodeState;
use crate::protocol::{ApiForward, ApiForwardResponse, ConfigSync, RuleSyncResponse};

pub use scheduler::{SYNC_INTERVAL_MS, run_config_broadcast_loop, run_rule_pull_loop};

/// Executes an API write request forwarded from a worker on the main node.
///
/// A `ForwardOnly` worker has no local database, so mutating API calls are
/// tunnelled to the main over the cluster QUIC link. The main node attaches an
/// implementation of this trait so the transport dispatch can run the write
/// against the real API/storage layer and return the HTTP result.
#[async_trait]
pub trait ApiForwardHandler: Send + Sync {
    /// Handle a forwarded write and produce the response to relay back to the
    /// originating worker's HTTP client.
    async fn handle(&self, request: ApiForward) -> ApiForwardResponse;
}

/// No-op rule reloader used when no data-plane engine is attached (unit tests,
/// or a node whose engine wiring is deferred).
///
/// Synced rules are still applied to the shared registry; only the post-apply
/// engine notification is skipped.
pub struct NoopRuleReloader;

#[async_trait]
impl RuleReloader for NoopRuleReloader {
    async fn on_rules_updated(&self, _version: u64) -> anyhow::Result<()> {
        Ok(())
    }
}

/// Apply a rule-sync push (`RuleSyncResponse`) received from a peer.
///
/// # Security (H-9)
///
/// The push is applied **only** when `auth_id` — the identity proven by the
/// peer's mTLS certificate — is the current cluster Main, as recorded from an
/// accepted `JoinResponse` or an authenticated `ElectionResult`. A worker never
/// accepts rule state from a non-Main source; doing so would be an
/// unauthenticated cluster-wide rule write (a full snapshot clears and
/// replaces the registry), which is exactly the risk H-9 exists to prevent.
/// Pushes from any other identity are dropped with a warning.
///
/// # Order
///
/// The Main's pushes and its answers to this node's pulls travel on two links,
/// so a message can arrive after a newer one. One that is older than the held
/// policy is ignored; a delta on a state this node does not hold is ignored and
/// answered with a pull (see [`rules::apply_sync_response_shared`]).
///
/// # Breadth guard (B11)
///
/// Even the verified Main cannot exempt everyone from inspection: synced allow
/// rules broad enough to do that are dropped unless this node's own
/// `cluster.accept_broad_synced_allow` is set (see
/// [`rules::apply_sync_response_shared`]).
pub async fn apply_incoming_rule_sync(node_state: &NodeState, auth_id: &str, response: RuleSyncResponse) {
    if !node_state.is_current_main(auth_id).await {
        warn!(
            sender = %auth_id,
            version = response.version,
            "Dropping RuleSyncResponse: sender is not the authenticated cluster Main"
        );
        return;
    }
    // One message at a time: pushes and pull answers arrive on two links, and
    // each is placed against the session and version the previous one left.
    let _serial = node_state.sync_apply.lock().await;
    // Capture the authoritative version before `response` is moved into the
    // applier so we can advance the telemetry counter after a successful apply.
    let version = response.version;
    let full = matches!(response.sync_type, crate::protocol::SyncType::Full);
    let changes = response.changes.len();
    let stamp = response.policy.clone();
    let reloader = node_state.rule_reloader();
    let guard = rules::AllowGuard {
        accept_broad: node_state.config.accept_broad_synced_allow,
    };
    let held_session = node_state.applied_policy_session();
    let held_version = node_state.rule_registry.read().version;
    // The span names the sender on every refusal the applier logs.
    let applied = rules::apply_sync_response_shared(
        response,
        &node_state.rule_registry,
        reloader.as_ref(),
        guard,
        &held_session,
    )
    .instrument(tracing::warn_span!("cluster_rule_sync", sender = %auth_id))
    .await;
    debug!(sender = %auth_id, version, full, changes, held_version, outcome = ?applied, "Rule sync received");
    match applied {
        Ok(rules::SyncOutcome::Applied { .. }) => {}
        Ok(rules::SyncOutcome::Stale) => return,
        Ok(rules::SyncOutcome::Gap) => {
            node_state.request_policy_sync();
            return;
        }
        Err(e) => {
            warn!("Failed to apply rule sync from main: {e}");
            return;
        }
    }
    // Only now that the rules are live in the data-plane registry do we reflect
    // the applied version in the `cluster/status` telemetry. Monotonic, so an
    // out-of-order or stale push never regresses the reported version. This
    // mirrors how `apply_incoming_config_sync` advances `config_version`.
    node_state.advance_rules_version(version).await;
    // B08: record the applied generations and acknowledge a new position at
    // once (the pull carries the acknowledgement; its answer changes nothing,
    // so this does not loop).
    if let Some(stamp) = stamp
        && node_state.note_applied_policy(&stamp, full)
    {
        node_state.request_policy_sync();
    }
}

/// Apply a config-sync push received from a peer.
///
/// Auth-gated to the current Main for the same reason as [`apply_incoming_rule_sync`].
pub async fn apply_incoming_config_sync(node_state: &NodeState, auth_id: &str, sync: &ConfigSync) {
    if !node_state.is_current_main(auth_id).await {
        warn!(sender = %auth_id, "Dropping ConfigSync: sender is not the authenticated cluster Main");
        return;
    }
    let applied = node_state.config_syncer.lock().await.apply_sync(sync);
    match applied {
        Ok(()) => {
            node_state.set_config_version(sync.version).await;
        }
        Err(e) => warn!("Failed to apply config sync: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::sync::mpsc;
    use waf_common::config::ClusterConfig;
    use waf_engine::Rule;

    use super::rules::snapshot_rules;
    use super::*;
    use crate::node::{NodeState, StorageMode};
    use crate::protocol::{ChangeOp, ClusterMessage, RuleChange, RuleSyncRequest, RuleSyncResponse, SyncType};

    fn worker(id: &str) -> Arc<NodeState> {
        let cfg = ClusterConfig {
            node_id: id.to_string(),
            ..ClusterConfig::default()
        };
        Arc::new(NodeState::new(cfg, StorageMode::ForwardOnly).expect("NodeState::new"))
    }

    fn rule(id: &str) -> Rule {
        Rule {
            id: id.to_string(),
            name: format!("rule {id}"),
            description: None,
            category: "custom".to_string(),
            source: "cluster".to_string(),
            enabled: true,
            action: "block".to_string(),
            severity: Some("high".to_string()),
            pattern: Some("evil".to_string()),
            tags: Vec::new(),
            metadata: std::collections::HashMap::new(),
        }
    }

    fn full_snapshot_response(version: u64, rules: &[Rule]) -> RuleSyncResponse {
        RuleSyncResponse {
            version,
            sync_type: SyncType::Full,
            changes: Vec::new(),
            snapshot_lz4: snapshot_rules(rules).expect("snapshot"),
            policy: None,
        }
    }

    fn incremental_upsert(version: u64, r: &Rule) -> RuleSyncResponse {
        RuleSyncResponse {
            version,
            sync_type: SyncType::Incremental,
            changes: vec![RuleChange {
                op: ChangeOp::Upsert,
                rule_id: r.id.clone(),
                rule_json: Some(serde_json::to_value(r).expect("serialize rule")),
            }],
            snapshot_lz4: Vec::new(),
            policy: None,
        }
    }

    /// Clone the registry contents + version out from under the read lock so
    /// assertions never hold the guard (keeps clippy's drop-tightening lint happy).
    fn snapshot(node: &NodeState) -> (std::collections::HashMap<String, Rule>, u64) {
        let reg = node.rule_registry.read();
        (reg.rules.clone(), reg.version)
    }

    #[tokio::test]
    async fn rule_sync_from_non_main_is_rejected() {
        let node = worker("worker-1");
        node.install_main_for_test("main-A", 1, crate::health::now_unix_ms())
            .await;

        // A peer authenticated as "attacker-B" (not the Main) pushes rules.
        apply_incoming_rule_sync(&node, "attacker-B", full_snapshot_response(7, &[rule("r1")])).await;

        let (rules, version) = snapshot(&node);
        assert!(
            !rules.contains_key("r1"),
            "a non-Main peer must not be able to push rules into the data plane"
        );
        assert_eq!(version, 0, "registry version must be untouched by a rejected push");
        assert_eq!(
            *node.rules_version.read().await,
            0,
            "cluster/status telemetry must not advance for a rejected push"
        );
    }

    #[tokio::test]
    async fn rule_sync_with_no_known_main_is_rejected() {
        // No verified Main until the worker has adopted a Main proof.
        let node = worker("worker-1");
        apply_incoming_rule_sync(&node, "anyone", full_snapshot_response(3, &[rule("r1")])).await;
        assert!(!snapshot(&node).0.contains_key("r1"));
    }

    #[tokio::test]
    async fn rule_sync_from_authenticated_main_is_applied_and_takes_effect() {
        let node = worker("worker-1");
        node.install_main_for_test("main-A", 1, crate::health::now_unix_ms())
            .await;

        // Full snapshot from the authenticated Main.
        apply_incoming_rule_sync(&node, "main-A", full_snapshot_response(9, &[rule("r1")])).await;
        let (rules, version) = snapshot(&node);
        let applied = rules
            .get("r1")
            .expect("synced rule must be present in the data-plane registry");
        assert!(applied.enabled, "synced rule must be live (enabled)");
        assert_eq!(applied.pattern.as_deref(), Some("evil"));
        assert_eq!(version, 9, "registry version follows the Main's authoritative version");
        assert_eq!(
            *node.rules_version.read().await,
            9,
            "cluster/status telemetry must report the applied version after a full snapshot"
        );

        // A follow-up incremental upsert from the Main also takes effect.
        let mut r2 = rule("r2");
        r2.action = "log".to_string();
        apply_incoming_rule_sync(&node, "main-A", incremental_upsert(10, &r2)).await;
        let (rules, version) = snapshot(&node);
        assert!(rules.contains_key("r1"), "existing rule survives an incremental update");
        assert_eq!(rules.get("r2").map(|r| r.action.as_str()), Some("log"));
        assert_eq!(version, 10);
        assert_eq!(
            *node.rules_version.read().await,
            10,
            "cluster/status telemetry advances with each applied incremental push"
        );

        // A stale/out-of-order push carrying an older version changes neither the
        // registry nor the monotonic telemetry counter.
        let mut older = r2.clone();
        older.action = "allow".to_string();
        apply_incoming_rule_sync(&node, "main-A", incremental_upsert(4, &older)).await;
        let (rules, version) = snapshot(&node);
        assert_eq!(rules.get("r2").map(|r| r.action.as_str()), Some("log"));
        assert_eq!(version, 10);
        assert_eq!(
            *node.rules_version.read().await,
            10,
            "cluster/status telemetry is monotonic and never regresses"
        );
    }

    #[tokio::test]
    async fn full_snapshot_replaces_removed_rules() {
        let node = worker("worker-1");
        node.install_main_for_test("main-A", 1, crate::health::now_unix_ms())
            .await;

        apply_incoming_rule_sync(&node, "main-A", full_snapshot_response(1, &[rule("r1"), rule("r2")])).await;
        assert_eq!(snapshot(&node).0.len(), 2);

        // A later full snapshot without r2 must drop it (clear + replace).
        apply_incoming_rule_sync(&node, "main-A", full_snapshot_response(2, &[rule("r1")])).await;
        let (rules, _) = snapshot(&node);
        assert!(rules.contains_key("r1"));
        assert!(
            !rules.contains_key("r2"),
            "rules deleted on the Main are removed on the worker"
        );
    }

    /// A configured Main in its tenure, with the pushes it sends to a dialled
    /// peer.
    async fn main_with_pushes() -> (Arc<NodeState>, mpsc::Receiver<ClusterMessage>) {
        let cfg = ClusterConfig {
            node_id: "main-A".to_string(),
            role: "main".to_string(),
            ..ClusterConfig::default()
        };
        let main = Arc::new(NodeState::new(cfg, StorageMode::Full).expect("NodeState::new"));
        main.begin_policy_tenure().await;
        let (tx, rx) = mpsc::channel(64);
        main.add_peer_channel(tx);
        (main, rx)
    }

    /// A worker that follows `main-A`, with the pulls it sends.
    async fn worker_with_pulls() -> (Arc<NodeState>, mpsc::Receiver<ClusterMessage>) {
        let node = worker("worker-1");
        node.install_main_for_test("main-A", 1, crate::health::now_unix_ms())
            .await;
        let (tx, rx) = mpsc::channel(64);
        node.add_peer_channel(tx);
        (node, rx)
    }

    fn next_pull(pulls: &mut mpsc::Receiver<ClusterMessage>) -> RuleSyncRequest {
        match pulls.try_recv() {
            Ok(ClusterMessage::RuleSyncRequest(pull)) => pull,
            other => panic!("expected a pull, got {other:?}"),
        }
    }

    fn next_push(pushes: &mut mpsc::Receiver<ClusterMessage>) -> RuleSyncResponse {
        match pushes.try_recv() {
            Ok(ClusterMessage::RuleSyncResponse(push)) => push,
            other => panic!("expected a push, got {other:?}"),
        }
    }

    /// Answer every pull in order, and one periodic pull after them, as the
    /// link to the Main would.
    async fn settle(main: &NodeState, node: &NodeState, pulls: &mut mpsc::Receiver<ClusterMessage>) {
        node.request_policy_sync();
        for _ in 0..16 {
            let Ok(ClusterMessage::RuleSyncRequest(pull)) = pulls.try_recv() else {
                return;
            };
            let answer = main.answer_rule_sync(&pull).await.expect("answer");
            apply_incoming_rule_sync(node, "main-A", answer).await;
        }
        panic!("the worker keeps pulling");
    }

    /// A joining worker has two pulls in flight when the Main publishes. The
    /// push arrives on the other link before the second answer, a snapshot
    /// from before the publish, and a pull sent in between is answered with
    /// "nothing after version 1". The worker must end on the Main's policy; it
    /// used to hold version 1 without the entry, for good.
    #[tokio::test]
    async fn a_snapshot_overtaken_by_a_push_does_not_undo_it() {
        let (main, mut pushes) = main_with_pushes().await;
        let (node, mut pulls) = worker_with_pulls().await;
        node.request_policy_sync();
        node.request_policy_sync();
        let first = main.answer_rule_sync(&next_pull(&mut pulls)).await.expect("answer");
        let overtaken = main.answer_rule_sync(&next_pull(&mut pulls)).await.expect("answer");
        assert!(matches!(overtaken.sync_type, SyncType::Full));

        apply_incoming_rule_sync(&node, "main-A", first).await;
        main.record_rule_change(ChangeOp::Upsert, "r1".to_string(), Some(rule("r1")))
            .await;
        apply_incoming_rule_sync(&node, "main-A", next_push(&mut pushes)).await;
        assert!(snapshot(&node).0.contains_key("r1"), "the push is applied");

        apply_incoming_rule_sync(&node, "main-A", overtaken).await;
        assert!(
            snapshot(&node).0.contains_key("r1"),
            "an older snapshot does not undo it"
        );
        settle(&main, &node, &mut pulls).await;
        assert!(
            snapshot(&node).0.contains_key("r1"),
            "the worker holds the Main's policy"
        );
        assert_eq!(node.policy_ack().digests, main.policy_ack().digests);
        assert_eq!(node.policy_ack().generations, main.policy_ack().generations);
    }

    /// The version only moves with its content: when the first of two pushes is
    /// lost, the second does not raise the version past the missing change.
    #[tokio::test]
    async fn a_delta_on_a_state_the_worker_does_not_hold_is_pulled_instead() {
        let (main, mut pushes) = main_with_pushes().await;
        let (node, mut pulls) = worker_with_pulls().await;
        settle(&main, &node, &mut pulls).await;
        for id in ["r1", "r2"] {
            main.record_rule_change(ChangeOp::Upsert, id.to_string(), Some(rule(id)))
                .await;
        }
        let lost = next_push(&mut pushes);
        assert_eq!(lost.version, 1);

        apply_incoming_rule_sync(&node, "main-A", next_push(&mut pushes)).await;
        let (rules, version) = snapshot(&node);
        assert!(rules.is_empty(), "a delta on version 1 does not apply on version 0");
        assert_eq!(version, 0);
        let pull = next_pull(&mut pulls);
        assert_eq!(pull.current_version, 0, "the worker asks for what it misses");
        let answer = main.answer_rule_sync(&pull).await.expect("answer");
        apply_incoming_rule_sync(&node, "main-A", answer).await;
        settle(&main, &node, &mut pulls).await;
        assert_eq!(snapshot(&node).0.len(), 2);
        assert_eq!(node.policy_ack().digests, main.policy_ack().digests);

        // The late first push is now older than the held state.
        apply_incoming_rule_sync(&node, "main-A", lost).await;
        assert_eq!(snapshot(&node).1, 2);
    }

    /// A delta of a Main session the worker never synced with is not applied on
    /// top of another session's state; a snapshot of it replaces that state even
    /// at a lower version, as after a Main restart.
    #[tokio::test]
    async fn another_session_starts_with_a_snapshot() {
        let (node, mut pulls) = worker_with_pulls().await;
        let (old, _old_pushes) = main_with_pushes().await;
        for id in ["r1", "r2"] {
            old.record_rule_change(ChangeOp::Upsert, id.to_string(), Some(rule(id)))
                .await;
        }
        settle(&old, &node, &mut pulls).await;
        assert_eq!(snapshot(&node).1, 2);

        let (restarted, mut pushes) = main_with_pushes().await;
        for id in ["r3", "r4", "r5"] {
            restarted
                .record_rule_change(ChangeOp::Upsert, id.to_string(), Some(rule(id)))
                .await;
        }
        let _ = (next_push(&mut pushes), next_push(&mut pushes));
        apply_incoming_rule_sync(&node, "main-A", next_push(&mut pushes)).await;
        assert!(
            !snapshot(&node).0.contains_key("r5"),
            "versions 2 and 2 are two sessions"
        );
        settle(&restarted, &node, &mut pulls).await;
        assert_eq!(snapshot(&node).0.len(), 3);
        assert_eq!(node.policy_ack().digests, restarted.policy_ack().digests);
    }

    #[tokio::test]
    async fn config_sync_is_gated_to_the_authenticated_main() {
        let node = worker("worker-1");
        node.install_main_for_test("main-A", 1, crate::health::now_unix_ms())
            .await;

        let sync = ConfigSync {
            version: 5,
            config_toml: "x = 1".to_string(),
        };

        // Rejected from a non-Main peer.
        apply_incoming_config_sync(&node, "attacker-B", &sync).await;
        assert_eq!(*node.config_version.read().await, 0);

        // Accepted from the authenticated Main.
        apply_incoming_config_sync(&node, "main-A", &sync).await;
        assert_eq!(*node.config_version.read().await, 5);
        assert_eq!(node.config_syncer.lock().await.current_version(), 5);
    }

    #[tokio::test]
    async fn main_records_change_and_answers_worker_pull() {
        // Main records an authoritative change; a worker pull is then answered
        // with a response that carries the rule.
        let main = Arc::new(
            NodeState::new(
                ClusterConfig {
                    node_id: "main-A".to_string(),
                    role: "main".to_string(),
                    ..ClusterConfig::default()
                },
                StorageMode::Full,
            )
            .expect("NodeState::new"),
        );

        main.record_rule_change(ChangeOp::Upsert, "r1".to_string(), Some(rule("r1")))
            .await;
        assert_eq!(*main.rules_version.read().await, 1);
        assert!(snapshot(&main).0.contains_key("r1"));

        // Build a sync response for a brand-new worker (version 0).
        let rules: Vec<Rule> = snapshot(&main).0.into_values().collect();
        let response = {
            let changelog = main.rule_changelog.lock().await;
            rules::handle_sync_request(
                &changelog,
                &crate::protocol::RuleSyncRequest {
                    current_version: 0,
                    policy: None,
                },
                &rules,
            )
            .expect("handle_sync_request")
        };
        // A brand-new worker (version 0) precedes the first recorded change
        // (version 1) → it receives a full snapshot carrying the current rules.
        assert_eq!(response.version, 1);
        assert!(matches!(response.sync_type, SyncType::Full));
        let restored = rules::restore_snapshot(&response.snapshot_lz4).expect("restore snapshot");
        assert_eq!(restored.len(), 1);
        assert_eq!(restored.first().map(|r| r.id.as_str()), Some("r1"));

        // A worker already at version 1 asking after a version-2 change gets an
        // incremental delta instead.
        main.record_rule_change(ChangeOp::Delete, "r1".to_string(), None).await;
        let rules2: Vec<Rule> = snapshot(&main).0.into_values().collect();
        let inc = {
            let changelog2 = main.rule_changelog.lock().await;
            rules::handle_sync_request(
                &changelog2,
                &crate::protocol::RuleSyncRequest {
                    current_version: 1,
                    policy: None,
                },
                &rules2,
            )
            .expect("handle_sync_request")
        };
        assert!(matches!(inc.sync_type, SyncType::Incremental));
        assert_eq!(inc.version, 2);
        assert_eq!(inc.changes.len(), 1);
        assert!(matches!(inc.changes.first().map(|c| c.op), Some(ChangeOp::Delete)));
    }
}
