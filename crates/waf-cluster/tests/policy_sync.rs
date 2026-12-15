//! B08: policy generations, acknowledgements, catch-up, failover and rollback
//! across real nodes.
//!
//! Every test runs three nodes (`run_with_certificates`, each in its own
//! runtime) over loopback QUIC with mTLS in a pinned mesh, pulling every
//! 200 ms. Convergence is read the way an operator reads it: the Main's
//! `policy_status`, where every node acknowledges the Main's generation and
//! digest of every kind, and each worker's own digests.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use waf_cluster::protocol::ChangeOp;
use waf_cluster::{ClusterConfig, HistoryEntry, NodeRole, NodeState, PolicyHistoryStore, PolicySource, StorageMode};
use waf_engine::cluster_policy::{self, PolicyKind};
use waf_engine::{Rule, cluster_sync};

mod common;
use common::{LiveNode, TestPki, free_addr, node_config, wait_until};

const MEMBERS: [&str; 3] = ["a", "b", "c"];

fn pinned(id: &str, addr: SocketAddr) -> String {
    format!("{id}@{addr}")
}

fn config(pki: &TestPki, id: &str, role: &str, addrs: &[(&str, SocketAddr)]) -> ClusterConfig {
    let own = addrs.iter().find(|(n, _)| *n == id).map(|(_, a)| *a).expect("own addr");
    let seeds = addrs
        .iter()
        .filter(|(n, _)| *n != id)
        .map(|(n, a)| pinned(n, *a))
        .collect();
    let token = if role == "main" {
        String::new()
    } else {
        pki.join_token(id)
    };
    let mut cfg = node_config(id, own, role, &MEMBERS, seeds, token);
    cfg.sync.policy_pull_interval_ms = 200;
    cfg
}

/// A synced custom rule, encoded as the Main encodes a `custom_rules` row.
fn custom_rule(n: u128, path: &str) -> Rule {
    let id = format!("{:08x}-0000-0000-0000-{:012x}", 0, n);
    let payload = serde_json::json!({
        "id": id,
        "host_code": "*",
        "name": format!("rule {n}"),
        "description": null,
        "priority": 10,
        "enabled": true,
        "condition_op": "and",
        "conditions": [{ "field": "path", "operator": "starts_with", "value": path }],
        "action": "block",
        "action_status": 403,
        "action_msg": null,
        "script": null,
        "created_at": "1970-01-01T00:00:00Z",
        "updated_at": "1970-01-01T00:00:00Z",
        "version": 1,
    });
    entry(
        &format!("{}:{id}", cluster_sync::CAT_CUSTOM),
        cluster_sync::CAT_CUSTOM,
        payload.to_string(),
    )
}

/// The set entry of `rule_overrides` rows disabling `rule_ids`.
fn overrides(rule_ids: &[&str]) -> Rule {
    let rows: Vec<serde_json::Value> = rule_ids
        .iter()
        .enumerate()
        .map(|(i, rule_id)| {
            serde_json::json!({
                "id": i + 1, "rule_id": rule_id, "host_id": null, "host_code": null, "enabled": false,
                "action_override": null, "note": null,
                "created_at": "1970-01-01T00:00:00Z", "updated_at": "1970-01-01T00:00:00Z",
            })
        })
        .collect();
    entry(
        &cluster_policy::rule_overrides_registry_id(),
        cluster_policy::CAT_RULE_OVERRIDES,
        serde_json::Value::Array(rows).to_string(),
    )
}

fn entry(id: &str, category: &str, payload: String) -> Rule {
    Rule {
        id: id.to_owned(),
        name: id.to_owned(),
        description: None,
        category: category.to_owned(),
        source: cluster_sync::SOURCE_CLUSTER.to_owned(),
        enabled: true,
        action: "block".to_owned(),
        severity: None,
        pattern: None,
        tags: Vec::new(),
        metadata: std::iter::once(("payload".to_owned(), payload)).collect(),
    }
}

/// A stored policy, as a database-backed source would return it.
struct FixedSource(Vec<Rule>);

#[async_trait::async_trait]
impl PolicySource for FixedSource {
    async fn load_policy(&self) -> anyhow::Result<Vec<Rule>> {
        Ok(self.0.clone())
    }
}

/// A history store shared by the processes of one test, as a database is
/// shared by the Main before and after its restart.
#[derive(Default)]
struct MemoryHistory {
    history: parking_lot::Mutex<std::collections::HashMap<String, Vec<HistoryEntry>>>,
    issued: parking_lot::Mutex<std::collections::BTreeMap<String, u64>>,
}

#[async_trait::async_trait]
impl PolicyHistoryStore for MemoryHistory {
    async fn load_history(&self, kind: PolicyKind) -> anyhow::Result<Vec<HistoryEntry>> {
        Ok(self.history.lock().get(kind.as_str()).cloned().unwrap_or_default())
    }

    async fn push_history(&self, kind: PolicyKind, entry: &HistoryEntry, keep: usize) -> anyhow::Result<()> {
        let mut history = self.history.lock();
        let entries = history.entry(kind.as_str().to_owned()).or_default();
        entries.push(entry.clone());
        let excess = entries.len().saturating_sub(keep);
        entries.drain(..excess);
        drop(history);
        Ok(())
    }

    async fn pop_history(&self, kind: PolicyKind) -> anyhow::Result<()> {
        self.history.lock().entry(kind.as_str().to_owned()).or_default().pop();
        Ok(())
    }

    async fn load_generations(&self) -> anyhow::Result<std::collections::BTreeMap<String, u64>> {
        Ok(self.issued.lock().clone())
    }

    async fn raise_generations(&self, generations: &std::collections::BTreeMap<String, u64>) -> anyhow::Result<()> {
        let mut issued = self.issued.lock();
        for (kind, generation) in generations {
            let kept = issued.entry(kind.clone()).or_insert(0);
            *kept = (*kept).max(*generation);
        }
        drop(issued);
        Ok(())
    }
}

fn state(cfg: ClusterConfig) -> Arc<NodeState> {
    Arc::new(NodeState::new(cfg, StorageMode::Full).expect("NodeState::new"))
}

/// Start `a` as the configured Main with `stored` as its database, and `b`, `c`
/// as workers.
fn start_cluster(pki: &TestPki, stored: Vec<Rule>) -> (LiveNode, LiveNode, LiveNode, Vec<(&'static str, SocketAddr)>) {
    let addrs = vec![("a", free_addr()), ("b", free_addr()), ("c", free_addr())];
    let a = state(config(pki, "a", "main", &addrs));
    a.attach_policy_source(Arc::new(FixedSource(stored)));
    let a = LiveNode::start_with_state(pki, a);
    let b = LiveNode::start(pki, config(pki, "b", "worker", &addrs));
    let c = LiveNode::start(pki, config(pki, "c", "worker", &addrs));
    (a, b, c, addrs)
}

/// Every node in the Main's status acknowledges every kind at the Main's
/// generation and digest, and each listed worker's own digests equal the
/// Main's.
async fn converged(main: &Arc<NodeState>, workers: &[&Arc<NodeState>]) -> bool {
    let status = main.policy_status().await;
    if !status.is_main {
        return false;
    }
    for worker in workers {
        let Some(node) = status.nodes.iter().find(|n| n.node_id == worker.node_id) else {
            return false;
        };
        if !node.in_sync {
            return false;
        }
        let ack = worker.policy_ack();
        for kind in &status.kinds {
            if ack.digests.get(&kind.kind) != Some(&kind.digest) {
                return false;
            }
        }
    }
    true
}

async fn wait_converged(main: &Arc<NodeState>, workers: &[&Arc<NodeState>], what: &str) {
    wait_converged_within(Duration::from_secs(10), main, workers, what).await;
}

async fn wait_converged_within(limit: Duration, main: &Arc<NodeState>, workers: &[&Arc<NodeState>], what: &str) {
    let ok = wait_until(limit, || {
        let main = Arc::clone(main);
        let workers: Vec<Arc<NodeState>> = workers.iter().map(|w| Arc::clone(w)).collect();
        async move { converged(&main, &workers.iter().collect::<Vec<_>>()).await }
    })
    .await;
    assert!(
        ok,
        "{what}: not converged; main status {:#?}",
        main.policy_status().await
    );
}

fn has(node: &NodeState, id: &str) -> bool {
    node.rule_registry.read().rules.contains_key(id)
}

async fn wait_port_free(addr: SocketAddr) {
    let free = wait_until(Duration::from_secs(5), || async move {
        std::net::UdpSocket::bind(addr).is_ok()
    })
    .await;
    assert!(free, "{addr} is released by the stopped node");
}

/// A write on the Main reaches every worker: equal digests, acknowledged
/// generations, and a Main that publishes its stored policy at start.
#[tokio::test(flavor = "multi_thread")]
async fn writes_on_the_main_converge_on_every_worker() {
    let pki = TestPki::new();
    let seeded = custom_rule(1, "/seeded");
    let (a, b, c, _) = start_cluster(&pki, vec![seeded.clone()]);
    wait_converged(&a.state, &[&b.state, &c.state], "start").await;
    assert!(has(&b.state, &seeded.id), "the stored policy is published at start");
    let start_generation = a.state.policy_generation(PolicyKind::CustomRules);
    assert!(start_generation >= 1);

    let added = custom_rule(2, "/admin");
    a.state
        .record_rule_change(ChangeOp::Upsert, added.id.clone(), Some(added.clone()))
        .await;
    let generation = a
        .state
        .replace_policy_kind(PolicyKind::RuleOverrides, vec![overrides(&["942100"])])
        .await;
    assert!(generation.is_some());
    assert_eq!(
        a.state.policy_generation(PolicyKind::CustomRules),
        start_generation + 1,
        "one change, one generation"
    );
    assert_eq!(
        a.state
            .replace_policy_kind(PolicyKind::RuleOverrides, vec![overrides(&["942100"])])
            .await,
        None,
        "publishing the same set again is no new generation"
    );

    wait_converged(&a.state, &[&b.state, &c.state], "after writes").await;
    for worker in [&b.state, &c.state] {
        assert!(has(worker, &added.id));
        assert!(has(worker, &cluster_policy::rule_overrides_registry_id()));
        let ack = worker.policy_ack();
        assert_eq!(ack.session, a.state.policy_session());
        assert_eq!(
            ack.generations["custom_rules"],
            a.state.policy_generation(PolicyKind::CustomRules)
        );
    }
}

/// A worker that is down while the Main changes policy catches up when it
/// comes back, and a brand-new worker gets the whole policy, not only later
/// deltas.
#[tokio::test(flavor = "multi_thread")]
async fn an_offline_worker_catches_up_on_reconnect() {
    let pki = TestPki::new();
    let (a, b, mut c, addrs) = start_cluster(&pki, vec![custom_rule(1, "/one")]);
    wait_converged(&a.state, &[&b.state, &c.state], "start").await;

    let c_state = Arc::clone(&c.state);
    c.stop();
    let c_addr = addrs[2].1;
    for n in 2..6 {
        let rule = custom_rule(n, "/while-offline");
        a.state
            .record_rule_change(ChangeOp::Upsert, rule.id.clone(), Some(rule))
            .await;
    }
    let deleted = custom_rule(1, "/one");
    a.state
        .record_rule_change(ChangeOp::Delete, deleted.id.clone(), None)
        .await;
    wait_converged(&a.state, &[&b.state], "b while c is down").await;
    assert!(
        !a.state
            .policy_status()
            .await
            .nodes
            .iter()
            .any(|n| n.node_id == "c" && n.in_sync),
        "c is reported behind while it is down"
    );

    // The same process state comes back (a reconnect).
    wait_port_free(c_addr).await;
    let c = LiveNode::start_with_state(&pki, Arc::clone(&c_state));
    wait_converged(&a.state, &[&b.state, &c.state], "c reconnected").await;
    assert!(has(&c.state, &custom_rule(5, "/").id));
    assert!(!has(&c.state, &deleted.id), "a delete made while c was down reaches it");

    // A new node with nothing applied (a restarted worker process).
    drop(c);
    wait_port_free(c_addr).await;
    let fresh = LiveNode::start(&pki, config(&pki, "c", "worker", &addrs));
    wait_converged(&a.state, &[&b.state, &fresh.state], "fresh c").await;
    assert!(has(&fresh.state, &custom_rule(4, "/").id));
}

/// When the Main stops, the elected Main continues the generations (never
/// back to 0), publishes on its win, the remaining worker converges on it,
/// and its own writes converge too. A node whose configuration sets no Lane 2
/// config does not replace the replicated one.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_main_continues_the_generations() {
    let pki = TestPki::new();
    let (mut a, b, c, _) = start_cluster(&pki, vec![custom_rule(1, "/one")]);
    let semantic = entry(
        &cluster_sync::semantic_registry_id(),
        cluster_sync::CAT_SEMANTIC,
        r#"{"enabled":true}"#.to_owned(),
    );
    a.state
        .record_rule_change(ChangeOp::Upsert, semantic.id.clone(), Some(semantic.clone()))
        .await;
    for n in 2..5 {
        let rule = custom_rule(n, "/before-failover");
        a.state
            .record_rule_change(ChangeOp::Upsert, rule.id.clone(), Some(rule))
            .await;
    }
    wait_converged(&a.state, &[&b.state, &c.state], "before failover").await;
    let before = a.state.policy_generation(PolicyKind::CustomRules);
    let old_session = a.state.policy_session();
    let digest_before = a.state.policy_status().await.kinds[0].digest.clone();

    // Let the startup holds run out, then stop the Main.
    tokio::time::sleep(Duration::from_millis(b.state.startup_hold_ms() + 300)).await;
    a.stop();
    let elected = wait_until(Duration::from_secs(8), || {
        let (b, c) = (Arc::clone(&b.state), Arc::clone(&c.state));
        async move {
            let roles = (b.current_role().await, c.current_role().await);
            matches!(
                roles,
                (NodeRole::Main, NodeRole::Worker) | (NodeRole::Worker, NodeRole::Main)
            )
        }
    })
    .await;
    assert!(elected, "one of b / c is elected");
    let (main, worker) = if b.state.current_role().await == NodeRole::Main {
        (&b.state, &c.state)
    } else {
        (&c.state, &b.state)
    };
    wait_converged(main, &[worker], "after failover").await;
    assert_ne!(main.policy_session(), old_session, "a new tenure");
    assert!(
        main.policy_generation(PolicyKind::CustomRules) > before,
        "generations continue past the old Main's ({before})"
    );
    let status = main.policy_status().await;
    assert_eq!(status.kinds[0].digest, digest_before, "the replicated policy is kept");
    assert!(
        has(main, &semantic.id) && has(worker, &semantic.id),
        "a Main without its own Lane 2 config keeps the replicated one"
    );
    assert!(main.enforces_registry(), "the new Main enforces the replicated policy");

    let after = custom_rule(9, "/after-failover");
    main.record_rule_change(ChangeOp::Upsert, after.id.clone(), Some(after.clone()))
        .await;
    wait_converged(main, &[worker], "a write on the new Main").await;
    assert!(has(worker, &after.id));
}

/// Rolling a kind back restores its previous generation's content on every
/// node, as a new generation; a second rollback goes one further back.
#[tokio::test(flavor = "multi_thread")]
async fn a_rollback_converges() {
    let pki = TestPki::new();
    let (a, b, c, _) = start_cluster(&pki, Vec::new());
    a.state
        .replace_policy_kind(PolicyKind::RuleOverrides, vec![overrides(&["941100"])])
        .await;
    let first = a.state.policy_status().await.kinds[6].clone();
    assert_eq!(first.kind, "rule_overrides");
    a.state
        .replace_policy_kind(PolicyKind::RuleOverrides, vec![overrides(&["941100", "942100"])])
        .await;
    let v1 = custom_rule(1, "/v1");
    a.state
        .record_rule_change(ChangeOp::Upsert, v1.id.clone(), Some(v1.clone()))
        .await;
    let v2 = custom_rule(1, "/v2");
    a.state
        .record_rule_change(ChangeOp::Upsert, v2.id.clone(), Some(v2))
        .await;
    wait_converged(&a.state, &[&b.state, &c.state], "before rollback").await;

    let before = a.state.policy_generation(PolicyKind::RuleOverrides);
    let outcome = a
        .state
        .rollback_policy_kind(PolicyKind::RuleOverrides, None)
        .await
        .expect("a previous generation is kept");
    assert_eq!(outcome.restored_generation, first.generation);
    assert!(outcome.generation > before, "a rollback is a new generation");
    let custom = a
        .state
        .rollback_policy_kind(PolicyKind::CustomRules, None)
        .await
        .expect("custom rules have history");
    assert!(custom.generation > custom.restored_generation);
    wait_converged(&a.state, &[&b.state, &c.state], "after rollback").await;

    let status = a.state.policy_status().await;
    assert_eq!(
        status.kinds[6].digest, first.digest,
        "the overrides are back to the first set"
    );
    let rule_on_b = b
        .state
        .rule_registry
        .read()
        .rules
        .get(&v1.id)
        .cloned()
        .expect("rule on b");
    assert_eq!(
        cluster_policy::policy_digest([&rule_on_b]),
        cluster_policy::policy_digest([&v1]),
        "the custom rule is back to its first definition on a worker"
    );

    // Second rollback of the overrides: back to the state before the first set.
    a.state.rollback_policy_kind(PolicyKind::RuleOverrides, None).await;
    wait_converged(&a.state, &[&b.state, &c.state], "second rollback").await;
    assert!(!has(&c.state, &cluster_policy::rule_overrides_registry_id()));
}

/// The Main restarts and rolls back before any worker has reported to the new
/// process (the workers' links to it are still being re-established). The
/// rollback is still a generation above every one a worker holds, every
/// worker adopts it (one of them restarted earlier), and a worker that still
/// reports the old digest is not shown in sync.
#[tokio::test(flavor = "multi_thread")]
async fn a_rollback_after_a_restart_of_the_main_is_newer_than_every_worker() {
    let pki = TestPki::new();
    let history = Arc::new(MemoryHistory::default());
    let addrs = vec![("a", free_addr()), ("b", free_addr()), ("c", free_addr())];
    let a = state(config(&pki, "a", "main", &addrs));
    a.attach_policy_source(Arc::new(FixedSource(Vec::new())));
    a.attach_policy_history(Arc::clone(&history) as Arc<dyn PolicyHistoryStore>);
    let mut a = LiveNode::start_with_state(&pki, a);
    let mut b = LiveNode::start(&pki, config(&pki, "b", "worker", &addrs));
    let c = LiveNode::start(&pki, config(&pki, "c", "worker", &addrs));
    // The Main publishes its store when it starts; write only after that.
    wait_converged(&a.state, &[&b.state, &c.state], "start").await;

    // Three generations of custom rules: one rule added each time.
    let rules: Vec<Rule> = (1..=3).map(|n| custom_rule(n, &format!("/r{n}"))).collect();
    for rule in &rules {
        a.state
            .record_rule_change(ChangeOp::Upsert, rule.id.clone(), Some(rule.clone()))
            .await;
        wait_converged(&a.state, &[&b.state, &c.state], "a write").await;
    }

    // b restarts as a new process and converges.
    b.stop();
    wait_port_free(addrs[1].1).await;
    b = LiveNode::start(&pki, config(&pki, "b", "worker", &addrs));
    wait_converged(&a.state, &[&b.state, &c.state], "b restarted").await;
    let old_digest = b.state.policy_ack().digests["custom_rules"].clone();
    let held = [&b.state, &c.state]
        .iter()
        .map(|w| w.policy_ack().generations["custom_rules"])
        .max()
        .expect("two workers");

    // The Main restarts: a new process on the same stores (its database).
    a.stop();
    wait_port_free(addrs[0].1).await;
    let restarted = state(config(&pki, "a", "main", &addrs));
    restarted.attach_policy_source(Arc::new(FixedSource(rules.clone())));
    restarted.attach_policy_history(Arc::clone(&history) as Arc<dyn PolicyHistoryStore>);
    restarted.begin_policy_tenure().await;
    let outcome = restarted
        .rollback_policy_kind(PolicyKind::CustomRules, None)
        .await
        .expect("the history survived the restart");
    assert!(
        outcome.generation > held,
        "the rollback ({}) is newer than every generation a worker holds ({held})",
        outcome.generation
    );
    assert!(!has(&restarted, &rules[2].id), "the last rule is rolled back");

    // A worker notices that its own link to the stopped process is dead only
    // when the link times out (30 s without traffic); until then its pulls
    // do not reach the new process.
    let a = LiveNode::start_with_state(&pki, restarted);
    wait_converged_within(
        Duration::from_secs(60),
        &a.state,
        &[&b.state, &c.state],
        "after the rollback",
    )
    .await;
    for worker in [&b.state, &c.state] {
        assert!(
            !has(worker, &rules[2].id),
            "{}: the rolled-back rule is gone",
            worker.node_id
        );
        assert!(
            has(worker, &rules[1].id) && has(worker, &rules[0].id),
            "{}: the earlier rules stay; registry {:?}, main {:?}",
            worker.node_id,
            worker.rule_registry.read().rules.keys().collect::<Vec<_>>(),
            a.state.rule_registry.read().rules.keys().collect::<Vec<_>>()
        );
        assert!(worker.policy_ack().generations["custom_rules"] > held);
        assert_ne!(worker.policy_ack().digests["custom_rules"], old_digest);
    }

    // A worker that still reports the digest it held before the rollback is
    // not in sync, whatever generation it names.
    let mut stale = b.state.policy_ack();
    stale.digests.insert("custom_rules".to_owned(), old_digest);
    a.state.observe_peer_policy("b", &stale).await;
    let status = a.state.policy_status().await;
    let node_b = status.nodes.iter().find(|n| n.node_id == "b").expect("b listed");
    assert!(!node_b.in_sync, "an old digest is not in sync: {node_b:#?}");
    wait_converged(&a.state, &[&b.state, &c.state], "b reports again").await;
}
