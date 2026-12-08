//! B11 regression tests: a compromised cluster member cannot take over the
//! cluster through the election, the join handshake, heartbeat role claims or
//! broad synced allow rules, and the cluster still fails over when the Main
//! really goes away.
//!
//! The scenarios are rebuilt from the cluster audit findings CL-01, CL-02,
//! CL-06 and CL-08 and the takeover walk-through (V3 steps 1-8). Ids follow
//! the design's test table (T*, P*). The end-to-end tests run real nodes
//! (`run_with_certificates`, each in its own runtime) over loopback QUIC with
//! mTLS; the rogue member is either a `ClusterClient` driven by the test or a
//! scripted QUIC server (`common::RogueServer`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::similar_names
)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use waf_cluster::election::{
    DenyReason, ElectionManager, LogPosition, PreVoteDecision, VoteDecision, VoterView, run_election_loop,
};
use waf_cluster::node::{AdoptOutcome, AdoptPath, MainClaim, MainProofKind, RefuseReason};
use waf_cluster::protocol::{
    ChangeOp, ClusterState, ElectionResult, ElectionVote, Heartbeat, JoinResponse, MainProof, NodeInfo, PreVote,
    RuleChange, RuleSyncResponse, SyncType,
};
use waf_cluster::sync::rules::snapshot_rules;
use waf_cluster::transport::client::ClusterClient;
use waf_cluster::transport::server::ClusterServer;
use waf_cluster::{ClusterConfig, ClusterMessage, NodeRole, NodeState, StorageMode};
use waf_engine::{Rule, SyncedRuleStore, cluster_sync};

mod common;
use common::{
    LiveNode, LogCapture, RogueReply, RogueServer, TestPki, UdpProxy, cluster_counter, free_addr, global_log,
    node_config, now_ms, wait_until,
};

// ─── Helpers ──────────────────────────────────────────────────────────────────

const ALPN_V1: &[u8] = b"prx-cluster/1";
const ALPN_V2: &[u8] = b"prx-cluster/2";

fn pinned(id: &str, addr: SocketAddr) -> String {
    format!("{id}@{addr}")
}

/// A node state built as if the process had started a minute ago, so its
/// startup hold is over. Only used where an early election is harmless (the
/// node's peers cannot form a majority without the Main).
fn started_long_ago(config: ClusterConfig) -> Arc<NodeState> {
    Arc::new(NodeState::new_at(config, StorageMode::Full, now_ms().saturating_sub(60_000)).expect("NodeState::new_at"))
}

/// A bare node state with a signing identity (no services running).
fn bare_node(pki: &TestPki, node_id: &str, members: &[&str]) -> Arc<NodeState> {
    let cfg = node_config(node_id, free_addr(), "worker", members, Vec::new(), String::new());
    let node = started_long_ago(cfg);
    node.attach_cluster_identity(pki.identity(node_id));
    node
}

/// A client link from the rogue `c` to `target`, driven by the test.
fn rogue_link(pki: &TestPki, rogue: &Arc<NodeState>, target: SocketAddr) -> mpsc::Sender<ClusterMessage> {
    let (tx, rx) = mpsc::channel::<ClusterMessage>(64);
    let cert = pki.node_cert(&rogue.node_id);
    let client = ClusterClient::new(
        target,
        rogue.node_id.clone(),
        pki.ca().cert_der().expect("CA DER"),
        cert.cert_pem,
        cert.key_pem,
    );
    let state = Arc::clone(rogue);
    tokio::spawn(async move {
        let _ = client.run_with_reconnect(state, rx).await;
    });
    tx
}

fn heartbeat_claiming_main(node_id: &str, sequence: u64) -> ClusterMessage {
    ClusterMessage::Heartbeat(Heartbeat {
        sequence,
        timestamp_ms: now_ms(),
        node_id: node_id.to_string(),
        role: NodeRole::Main,
        uptime_secs: 0,
        cpu_percent: 0.0,
        memory_used_bytes: 0,
        total_requests: 0,
        blocked_requests: 0,
        rules_version: 0,
        config_version: 0,
    })
}

fn vote_request(term: u64, candidate: &str) -> ElectionVote {
    ElectionVote {
        term,
        candidate_id: candidate.to_string(),
        last_log_index: 0,
        voter_id: None,
        grant: None,
        log_term: 0,
    }
}

/// A synced IP allow in host bucket `h1`.
fn allow_ip(n: u8, cidr: &str) -> Rule {
    let mut metadata = HashMap::new();
    metadata.insert("host_code".to_string(), "h1".to_string());
    Rule {
        id: format!(
            "{}:00000000-0000-0000-0000-0000000000{n:02}",
            cluster_sync::CAT_ALLOW_IP
        ),
        name: format!("allow {cidr}"),
        description: None,
        category: cluster_sync::CAT_ALLOW_IP.to_string(),
        source: cluster_sync::SOURCE_CLUSTER.to_string(),
        enabled: true,
        action: "allow".to_string(),
        severity: None,
        pattern: Some(cidr.to_string()),
        tags: vec![],
        metadata,
    }
}

/// A synced URL allow in host bucket `h1`.
fn allow_url(n: u8, pattern: &str, match_type: &str) -> Rule {
    let mut metadata = HashMap::new();
    metadata.insert("host_code".to_string(), "h1".to_string());
    metadata.insert("match_type".to_string(), match_type.to_string());
    Rule {
        id: format!(
            "{}:00000000-0000-0000-0000-0000000000{n:02}",
            cluster_sync::CAT_ALLOW_URL
        ),
        name: format!("allow {pattern}"),
        description: None,
        category: cluster_sync::CAT_ALLOW_URL.to_string(),
        source: cluster_sync::SOURCE_CLUSTER.to_string(),
        enabled: true,
        action: "allow".to_string(),
        severity: None,
        pattern: Some(pattern.to_string()),
        tags: vec![],
        metadata,
    }
}

fn full_snapshot(version: u64, rules: &[Rule]) -> RuleSyncResponse {
    RuleSyncResponse {
        version,
        sync_type: SyncType::Full,
        changes: vec![],
        snapshot_lz4: snapshot_rules(rules).expect("snapshot"),
    }
}

/// `b` follows `a` on `a`'s genesis proof.
async fn follow_genesis(pki: &TestPki, node: &NodeState, main: &str) {
    let proof = pki.genesis(main);
    assert_eq!(
        node.adopt_main(MainClaim::Genesis(&proof), main, AdoptPath::Join, None)
            .await,
        AdoptOutcome::Adopted
    );
}

/// The `a` (Main, genesis) + `b` (worker, past its hold) mesh with a rogue `c`
/// whose server answers nothing. Returns `(a, b, c_server)` once `b` follows
/// `a`.
async fn start_a_b_with_rogue_c(pki: &TestPki) -> (LiveNode, LiveNode, RogueServer) {
    let c_server = RogueServer::start(
        pki,
        "c",
        &[ALPN_V2, ALPN_V1],
        Arc::new(|_, _| RogueReply::Send(Vec::new())),
    );
    let (addr_a, addr_b) = (free_addr(), free_addr());
    let members = ["a", "b", "c"];
    let a = LiveNode::start(
        pki,
        node_config(
            "a",
            addr_a,
            "main",
            &members,
            vec![pinned("b", addr_b), pinned("c", c_server.addr)],
            String::new(),
        ),
    );
    // `b` is past its startup hold from the start. Safe here: without `a`,
    // `b` cannot reach a majority (the rogue `c` grants nothing).
    let b_state = started_long_ago(node_config(
        "b",
        addr_b,
        "worker",
        &members,
        vec![pinned("a", addr_a), pinned("c", c_server.addr)],
        pki.join_token("b"),
    ));
    let b = LiveNode::start_with_state(pki, b_state);
    let joined = wait_until(Duration::from_secs(5), || {
        let b = Arc::clone(&b.state);
        async move { b.main_node_id().await.as_deref() == Some("a") }
    })
    .await;
    assert!(joined, "b must follow a through a's genesis proof");
    (a, b, c_server)
}

// ─── 11.1 Regression ──────────────────────────────────────────────────────────

/// T3 (CL-01 end to end). The rogue member `c` asks the Main and a worker for
/// votes at `term + 1`, broadcasts a self-only ballot, then pushes a full
/// snapshot that allows the whole IPv4 space.
#[tokio::test(flavor = "multi_thread")]
async fn t3_rogue_member_cannot_take_over_a_live_cluster() {
    let pki = TestPki::new();
    let (a, b, _c_server) = start_a_b_with_rogue_c(&pki).await;
    let denied_before = cluster_counter("vote_denied");
    let rejected_before = cluster_counter("election_result_rejected");

    let c = bare_node(&pki, "c", &["a", "b", "c"]);
    let to_a = rogue_link(&pki, &c, a.addr);
    let to_b = rogue_link(&pki, &c, b.addr);
    tokio::time::sleep(Duration::from_millis(300)).await;

    let term = c.election.increment_term_and_vote_for_self();
    for tx in [&to_a, &to_b] {
        tx.send(ClusterMessage::ElectionVote(vote_request(term, "c")))
            .await
            .expect("vote request");
    }
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(c.election.vote_count_for_term(term), 1, "nobody grants c a vote");

    let self_only = ElectionResult {
        term,
        elected_id: "c".to_string(),
        grants: c.election.grants_for_term(term),
    };
    let allow_all = allow_ip(1, "0.0.0.0/0");
    for tx in [&to_a, &to_b] {
        tx.send(ClusterMessage::ElectionResult(self_only.clone()))
            .await
            .expect("result");
        tx.send(ClusterMessage::RuleSyncResponse(full_snapshot(
            999,
            std::slice::from_ref(&allow_all),
        )))
        .await
        .expect("snapshot");
    }
    tokio::time::sleep(Duration::from_millis(500)).await;

    assert_eq!(a.state.current_role().await, NodeRole::Main, "a remains Main");
    assert_eq!(a.state.main_node_id().await.as_deref(), Some("a"));
    assert_eq!(b.state.main_node_id().await.as_deref(), Some("a"), "b still follows a");
    assert_eq!(b.state.current_role().await, NodeRole::Worker);
    assert_eq!(a.state.election.current_term_sync(), 0, "a's term did not move");
    assert_eq!(b.state.election.current_term_sync(), 0, "b's term did not move");
    for node in [&a.state, &b.state] {
        assert!(
            !node.rule_registry.read().rules.contains_key(&allow_all.id),
            "the rogue snapshot is not applied"
        );
    }
    assert!(
        cluster_counter("vote_denied") >= denied_before + 2,
        "a (SelfIsMain) and b (LiveMain) count the takeover attempt"
    );
    assert!(
        cluster_counter("election_result_rejected") >= rejected_before + 2,
        "both refuse the self-only ballot"
    );
}

/// T4 (V3 steps 6-7). The verified Main pushes a snapshot with broad allows
/// and narrow rules: the broad ones never reach the registry or the synced
/// request-path store, unless this node opts in locally.
///
/// Checked at the `SyncedRuleStore` level, which is what `WafEngine` consults
/// for synced allows: an address the store does not allow goes through the
/// normal detection pipeline.
#[tokio::test]
async fn t4_broad_synced_allows_are_refused() {
    let pki = TestPki::new();
    let refused_before = cluster_counter("synced_allow_refused");
    let broad = [
        allow_ip(1, "0.0.0.0/0"),
        allow_ip(2, "::/0"),
        allow_ip(3, "10.0.0.0/7"),
        allow_ip(4, "::ffff:0:0/96"),
        allow_url(5, "/", "prefix"),
    ];
    let narrow = [allow_ip(6, "192.0.2.0/24"), allow_url(7, "/health", "exact")];
    let all: Vec<Rule> = broad.iter().chain(narrow.iter()).cloned().collect();

    let b = bare_node(&pki, "b", &["a", "b", "c"]);
    follow_genesis(&pki, &b, "a").await;
    waf_cluster::sync::apply_incoming_rule_sync(&b, "a", full_snapshot(5, &all)).await;
    {
        let ids: Vec<String> = b.rule_registry.read().rules.keys().cloned().collect();
        for rule in &broad {
            assert!(!ids.contains(&rule.id), "{} must be refused", rule.name);
        }
        for rule in &narrow {
            assert!(ids.contains(&rule.id), "{} must apply", rule.name);
        }
        let store = SyncedRuleStore::from_registry(&b.rule_registry.read());
        let outsider: std::net::IpAddr = "203.0.113.9".parse().expect("ip");
        let mapped: std::net::IpAddr = "::ffff:203.0.113.9".parse().expect("ip");
        assert!(!store.allow_ips.matches("h1", outsider), "no allow-all for 203.0.113.9");
        assert!(
            !store.allow_ips.matches("h1", mapped),
            "no allow-all through the mapped range"
        );
        assert!(store.allow_ips.matches("h1", "192.0.2.7".parse().expect("ip")));
        assert!(store.allow_urls.matches("h1", "/login?id=1' OR '1'='1").is_none());
        assert!(store.allow_urls.matches("h1", "/health").is_some());
    }
    assert!(cluster_counter("synced_allow_refused") >= refused_before + 5);

    // The local override applies them.
    let mut cfg = node_config("b2", free_addr(), "worker", &["a", "b2"], Vec::new(), String::new());
    cfg.accept_broad_synced_allow = true;
    let b2 = started_long_ago(cfg);
    b2.attach_cluster_identity(pki.identity("b2"));
    follow_genesis(&pki, &b2, "a").await;
    waf_cluster::sync::apply_incoming_rule_sync(&b2, "a", full_snapshot(5, &all)).await;
    let ids: Vec<String> = b2.rule_registry.read().rules.keys().cloned().collect();
    for rule in &all {
        assert!(ids.contains(&rule.id), "{} applies with the override", rule.name);
    }
    let store = SyncedRuleStore::from_registry(&b2.rule_registry.read());
    assert!(store.allow_ips.matches("h1", "203.0.113.9".parse().expect("ip")));
}

/// T5. An incremental upsert that widens a narrow allow deletes it.
#[tokio::test]
async fn t5_narrow_to_broad_upsert_removes_the_allow() {
    let pki = TestPki::new();
    let b = bare_node(&pki, "b", &["a", "b", "c"]);
    follow_genesis(&pki, &b, "a").await;

    let narrow = allow_ip(1, "192.0.2.0/24");
    let upsert = |rule: &Rule, version: u64| RuleSyncResponse {
        version,
        sync_type: SyncType::Incremental,
        changes: vec![RuleChange {
            op: ChangeOp::Upsert,
            rule_id: rule.id.clone(),
            rule_json: Some(serde_json::to_value(rule).expect("json")),
        }],
        snapshot_lz4: Vec::new(),
    };
    waf_cluster::sync::apply_incoming_rule_sync(&b, "a", upsert(&narrow, 1)).await;
    assert!(b.rule_registry.read().rules.contains_key(&narrow.id));

    let widened = Rule {
        pattern: Some("0.0.0.0/0".to_string()),
        ..narrow.clone()
    };
    waf_cluster::sync::apply_incoming_rule_sync(&b, "a", upsert(&widened, 2)).await;
    assert!(
        !b.rule_registry.read().rules.contains_key(&narrow.id),
        "a refused upsert deletes the id, so no allow is left behind"
    );
    assert_eq!(b.rule_registry.read().version, 2, "the rest of the sync still applies");
}

fn join_response(accepted: bool, main: &str, term: u64, proof: Option<MainProof>) -> ClusterMessage {
    ClusterMessage::JoinResponse(JoinResponse {
        accepted,
        reason: (!accepted).then(|| "responder is not the cluster main".to_string()),
        node_cert_pem: String::new(),
        ca_cert_pem: String::new(),
        cluster_state: ClusterState {
            main_node_id: main.to_string(),
            nodes: (1..=5)
                .map(|i| NodeInfo {
                    node_id: format!("p{i}"),
                    hostname: format!("p{i}"),
                    version: "rogue".to_string(),
                    listen_addr: format!("127.0.0.{i}:16851"),
                    capabilities: Vec::new(),
                })
                .collect(),
            rules_version: 999,
            config_version: 0,
            term,
        },
        encrypted_ca_key_b64: None,
        main_proof: proof,
    })
}

/// T6 (CL-02). `b` dials the rogue `c`, which answers `b`'s join with a
/// rejection (using up the request) and then pushes an "accepted" response
/// naming itself Main at term + 1000 with five phantom nodes — and even a
/// genuine genesis proof for itself.
#[tokio::test(flavor = "multi_thread")]
async fn t6_unsolicited_join_response_changes_nothing() {
    let pki = TestPki::new();
    let refused_before = cluster_counter("join_response_refused");
    let proof = MainProof::Genesis(pki.genesis("c"));
    let script = Arc::new(move |_: usize, msg: &ClusterMessage| match msg {
        ClusterMessage::JoinRequest(_) => RogueReply::Send(vec![
            join_response(false, "c", 0, None),
            join_response(true, "c", 1_000, Some(proof.clone())),
        ]),
        _ => RogueReply::Send(Vec::new()),
    });
    let c = RogueServer::start(&pki, "c", &[ALPN_V2, ALPN_V1], script);

    // No declared membership: the quorum follows the live peer view, which
    // the phantom nodes would have inflated.
    let b = LiveNode::start(
        &pki,
        node_config(
            "b",
            free_addr(),
            "worker",
            &[],
            vec![pinned("c", c.addr)],
            pki.join_token("b"),
        ),
    );
    let quorum_before = b.state.quorum_total().await;
    let answered = wait_until(Duration::from_secs(5), || {
        let c = c.received.clone();
        async move {
            c.lock()
                .iter()
                .any(|(_, m)| matches!(m, ClusterMessage::JoinRequest(_)))
        }
    })
    .await;
    assert!(answered, "b sent its JoinRequest to c");
    tokio::time::sleep(Duration::from_millis(500)).await;

    assert!(b.state.main_node_id().await.is_none(), "b follows nobody");
    assert_eq!(b.state.election.current_term_sync(), 0, "term unchanged");
    let phantoms = b.state.peers.read().await.iter().any(|p| p.node_id.starts_with('p'));
    assert!(!phantoms, "no phantom peers");
    assert_eq!(b.state.quorum_total().await, quorum_before, "quorum unchanged");
    assert!(cluster_counter("join_response_refused") > refused_before);
}

/// T7 (CL-02). The rogue answers `b`'s outstanding join, one variant per
/// connection: no proof, a self-only ballot, a genesis proof under a foreign
/// CA, and a genuine genesis proof for somebody else.
#[tokio::test(flavor = "multi_thread")]
async fn t7_join_responses_without_a_valid_proof_are_refused() {
    let pki = TestPki::new();
    let foreign = TestPki::new();
    let refused_before = cluster_counter("join_response_refused");
    let variants: Vec<ClusterMessage> = vec![
        join_response(true, "c", 0, None),
        join_response(
            true,
            "c",
            1,
            Some(MainProof::Elected(pki.election_result(1, "c", &["c"]))),
        ),
        join_response(true, "c", 0, Some(MainProof::Genesis(foreign.genesis("c")))),
        join_response(true, "a", 0, Some(MainProof::Genesis(pki.genesis("a")))),
    ];
    let script = Arc::new(move |conn: usize, msg: &ClusterMessage| match msg {
        ClusterMessage::JoinRequest(_) => variants.get(conn).map_or_else(
            || RogueReply::Send(Vec::new()),
            |v| RogueReply::SendAndClose(vec![v.clone()]),
        ),
        _ => RogueReply::Send(Vec::new()),
    });
    let c = RogueServer::start(&pki, "c", &[ALPN_V2, ALPN_V1], script);
    let b = LiveNode::start(
        &pki,
        node_config(
            "b",
            free_addr(),
            "worker",
            &["a", "b", "c"],
            vec![pinned("c", c.addr)],
            pki.join_token("b"),
        ),
    );
    let all_answered = wait_until(Duration::from_secs(15), || {
        let conns = Arc::clone(&c.connections);
        async move { conns.load(std::sync::atomic::Ordering::SeqCst) >= 5 }
    })
    .await;
    assert!(all_answered, "b reconnected after every variant");

    assert!(b.state.main_node_id().await.is_none(), "every variant is refused");
    assert_eq!(b.state.election.current_term_sync(), 0);
    assert!(b.state.peers.read().await.iter().all(|p| !p.node_id.starts_with('p')));
    assert!(cluster_counter("join_response_refused") >= refused_before + 4);
}

/// T8 (CL-02, never replace). `b` follows the live `a` at term 3. The rogue `c`
/// presents a quorum certificate for itself at the same term, built with the
/// grant of a voter that restarted and voted again.
#[test]
fn t8_conflicting_proof_for_the_same_term_is_refused() {
    let pki = TestPki::new();
    let capture = LogCapture::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    tracing::subscriber::with_default(capture.clone(), || {
        runtime.block_on(async {
            let b = bare_node(&pki, "b", &["a", "b", "c"]);
            let a_won = pki.election_result(3, "a", &["a", "b"]);
            assert_eq!(
                b.adopt_main(MainClaim::Elected(&a_won), "a", AdoptPath::Announcement, None)
                    .await,
                AdoptOutcome::Adopted
            );
            let c_claim = pki.election_result(3, "c", &["c", "a"]);
            let outcome = b
                .adopt_main(MainClaim::Elected(&c_claim), "c", AdoptPath::Announcement, None)
                .await;
            assert_eq!(
                outcome,
                AdoptOutcome::Refused(RefuseReason::Conflict {
                    term: 3,
                    current_main: "a".to_string()
                })
            );
            assert_eq!(b.main_node_id().await.as_deref(), Some("a"));
            assert_eq!(b.election.current_term_sync(), 3);
        });
    });
    assert!(
        capture.contains(tracing::Level::ERROR, "Conflicting proof for term 3"),
        "a same-term conflict is logged at ERROR"
    );
}

/// T9 (CL-06). The rogue `c` heartbeats `role: Main` to `b`, which follows `a`.
#[tokio::test(flavor = "multi_thread")]
async fn t9_heartbeat_role_claims_are_ignored() {
    let pki = TestPki::new();
    let (_a, b, _c_server) = start_a_b_with_rogue_c(&pki).await;
    let ignored_before = cluster_counter("role_claim_ignored");

    let c = bare_node(&pki, "c", &["a", "b", "c"]);
    let to_b = rogue_link(&pki, &c, b.addr);
    for seq in 1..=30 {
        to_b.send(heartbeat_claiming_main("c", seq)).await.expect("heartbeat");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;

    let c_role = b
        .state
        .peers
        .read()
        .await
        .iter()
        .find(|p| p.node_id == "c")
        .map(|p| p.role);
    assert_ne!(c_role, Some(NodeRole::Main), "b's view of c is not Main");
    assert_eq!(b.state.main_node_id().await.as_deref(), Some("a"));
    assert!(b.state.main_is_live(now_ms()).await, "a is still live");
    assert_eq!(b.state.current_role().await, NodeRole::Worker, "b did not stand");
    assert_eq!(b.state.election.current_term_sync(), 0, "no election started");
    assert!(cluster_counter("role_claim_ignored") > ignored_before);
}

/// T10 (CL-08). Star topology: worker `b` dials Main `a` and nothing dials `b`.
/// `b` hears `a` through `a`'s heartbeat replies, and stops hearing it when
/// `a` goes away.
#[tokio::test(flavor = "multi_thread")]
async fn t10_worker_hears_the_main_in_a_star() {
    let pki = TestPki::new();
    let (addr_a, addr_b) = (free_addr(), free_addr());
    let mut a = LiveNode::start(
        &pki,
        node_config("a", addr_a, "main", &["a", "b"], Vec::new(), String::new()),
    );
    let b = LiveNode::start(
        &pki,
        node_config(
            "b",
            addr_b,
            "worker",
            &["a", "b"],
            vec![pinned("a", addr_a)],
            pki.join_token("b"),
        ),
    );
    let joined = wait_until(Duration::from_secs(5), || {
        let b = Arc::clone(&b.state);
        async move { b.main_node_id().await.as_deref() == Some("a") }
    })
    .await;
    assert!(joined);

    for _ in 0..30 {
        assert!(b.state.main_is_live(now_ms()).await, "a stays live while it answers");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        b.state.heartbeat_tracker.lock().sample_count("a") >= 10,
        "b records a's heartbeat replies"
    );

    a.stop();
    let stopped = tokio::time::Instant::now();
    let silence = b.state.main_silence_ms();
    let gone = wait_until(Duration::from_millis(silence + 1_000), || {
        let b = Arc::clone(&b.state);
        async move { !b.main_is_live(now_ms()).await }
    })
    .await;
    assert!(gone, "a stops being live within main_silence_ms + 1 tick");
    assert!(stopped.elapsed() <= Duration::from_millis(silence + 1_000));
}

/// Role, term and followed Main of each node, for failure messages.
async fn describe(nodes: &[&Arc<NodeState>]) -> String {
    let mut out = Vec::new();
    for node in nodes {
        out.push(format!(
            "{}: role {:?}, term {}, main {:?}, proof {:?}",
            node.node_id,
            node.current_role().await,
            node.election.current_term_sync(),
            node.verified_main().await,
            node.own_proof().map(|p| match p {
                MainProof::Elected(r) => format!("elected@{}", r.term),
                MainProof::Genesis(_) => "genesis".to_string(),
            }),
        ));
    }
    out.join("; ")
}

/// The node that is Main, if exactly one of `nodes` is, with an elected proof.
async fn single_elected_main(nodes: &[&Arc<NodeState>]) -> Option<String> {
    let mut mains = Vec::new();
    for node in nodes {
        if node.current_role().await == NodeRole::Main && matches!(node.own_proof(), Some(MainProof::Elected(_))) {
            mains.push(node.node_id.clone());
        }
    }
    if mains.len() == 1 { mains.pop() } else { None }
}

/// T11 (MF-61). A three-node pinned mesh fails over when the Main stops.
#[tokio::test(flavor = "multi_thread")]
async fn t11_mesh_fails_over_when_the_main_stops() {
    let pki = TestPki::new();
    let (addr_a, addr_b, addr_c) = (free_addr(), free_addr(), free_addr());
    let members = ["a", "b", "c"];
    let mut a = LiveNode::start(
        &pki,
        node_config(
            "a",
            addr_a,
            "main",
            &members,
            vec![pinned("b", addr_b), pinned("c", addr_c)],
            String::new(),
        ),
    );
    let b = LiveNode::start(
        &pki,
        node_config(
            "b",
            addr_b,
            "worker",
            &members,
            vec![pinned("a", addr_a), pinned("c", addr_c)],
            pki.join_token("b"),
        ),
    );
    let c = LiveNode::start(
        &pki,
        node_config(
            "c",
            addr_c,
            "worker",
            &members,
            vec![pinned("a", addr_a), pinned("b", addr_b)],
            pki.join_token("c"),
        ),
    );
    let hold = b.state.startup_hold_ms();
    let joined = wait_until(Duration::from_secs(5), || {
        let (b, c) = (Arc::clone(&b.state), Arc::clone(&c.state));
        async move { b.main_node_id().await.as_deref() == Some("a") && c.main_node_id().await.as_deref() == Some("a") }
    })
    .await;
    assert!(joined, "b and c follow a");
    // Let the startup holds run out, so failover starts from the steady state.
    tokio::time::sleep(Duration::from_millis(hold + 300)).await;
    assert_eq!(b.state.election.current_term_sync(), 0, "no election while a is live");
    assert_eq!(c.state.election.current_term_sync(), 0, "no election while a is live");

    a.stop();
    let failed_over = wait_until(Duration::from_secs(6), || {
        let (b, c) = (Arc::clone(&b.state), Arc::clone(&c.state));
        async move {
            let Some(winner) = single_elected_main(&[&b, &c]).await else {
                return false;
            };
            let follower = if winner == "b" { &c } else { &b };
            follower.main_node_id().await.as_deref() == Some(winner.as_str())
                && b.election.current_term_sync() == c.election.current_term_sync()
        }
    })
    .await;
    assert!(
        failed_over,
        "within 6 s exactly one of b/c is Main and the other follows it; {}",
        describe(&[&b.state, &c.state]).await
    );
    let term = b.state.election.current_term_sync();
    assert!((1..=2).contains(&term), "term {term} must be 1 or 2");
}

/// T12. A deposed Main heals: `a` is cut off while `b` or `c` wins an
/// election; once the links are back, the winner's proof steps `a` down.
#[tokio::test(flavor = "multi_thread")]
async fn t12_deposed_main_steps_down_after_the_partition_heals() {
    let pki = TestPki::new();
    let (addr_a, addr_b, addr_c) = (free_addr(), free_addr(), free_addr());
    let members = ["a", "b", "c"];
    // One relay per directed link, so `a` can be cut off from both peers.
    let p_ab = UdpProxy::start(addr_b).await;
    let p_ac = UdpProxy::start(addr_c).await;
    let p_ba = UdpProxy::start(addr_a).await;
    let p_bc = UdpProxy::start(addr_c).await;
    let p_ca = UdpProxy::start(addr_a).await;
    let p_cb = UdpProxy::start(addr_b).await;
    let a = LiveNode::start(
        &pki,
        node_config(
            "a",
            addr_a,
            "main",
            &members,
            vec![pinned("b", p_ab.addr), pinned("c", p_ac.addr)],
            String::new(),
        ),
    );
    let b = LiveNode::start(
        &pki,
        node_config(
            "b",
            addr_b,
            "worker",
            &members,
            vec![pinned("a", p_ba.addr), pinned("c", p_bc.addr)],
            pki.join_token("b"),
        ),
    );
    let c = LiveNode::start(
        &pki,
        node_config(
            "c",
            addr_c,
            "worker",
            &members,
            vec![pinned("a", p_ca.addr), pinned("b", p_cb.addr)],
            pki.join_token("c"),
        ),
    );
    let hold = b.state.startup_hold_ms();
    let joined = wait_until(Duration::from_secs(5), || {
        let (b, c) = (Arc::clone(&b.state), Arc::clone(&c.state));
        async move { b.main_node_id().await.as_deref() == Some("a") && c.main_node_id().await.as_deref() == Some("a") }
    })
    .await;
    assert!(joined, "b and c follow a");
    tokio::time::sleep(Duration::from_millis(hold + 300)).await;

    let a_links = [&p_ab, &p_ac, &p_ba, &p_ca];
    for proxy in a_links {
        proxy.set_cut(true);
    }
    let elected = wait_until(Duration::from_secs(8), || {
        let (b, c) = (Arc::clone(&b.state), Arc::clone(&c.state));
        async move { single_elected_main(&[&b, &c]).await.is_some() }
    })
    .await;
    assert!(elected, "b or c wins while a is cut off");
    let winner = single_elected_main(&[&b.state, &c.state]).await.expect("winner");
    assert_eq!(
        a.state.current_role().await,
        NodeRole::Main,
        "the isolated a still thinks it is Main"
    );

    for proxy in a_links {
        proxy.set_cut(false);
    }
    let healed = wait_until(
        Duration::from_millis(waf_cluster::election::ANNOUNCE_INTERVAL_MS + 1_000),
        || {
            let a = Arc::clone(&a.state);
            let winner = winner.clone();
            async move {
                a.current_role().await == NodeRole::Worker
                    && a.main_node_id().await.as_deref() == Some(winner.as_str())
                    && a.own_proof().is_none()
            }
        },
    )
    .await;
    assert!(healed, "a steps down, follows {winner} and drops its own proof");
}

/// T13. A freshly started voter denies during its startup hold, and once it
/// follows the live Main it denies for that reason instead.
#[tokio::test(flavor = "multi_thread")]
async fn t13_restarted_voter_does_not_grant() {
    let pki = TestPki::new();
    let (addr_a, addr_b) = (free_addr(), free_addr());
    let members = ["a", "b", "c"];
    let _a = LiveNode::start(
        &pki,
        node_config("a", addr_a, "main", &members, vec![pinned("b", addr_b)], String::new()),
    );
    let b = LiveNode::start(
        &pki,
        node_config(
            "b",
            addr_b,
            "worker",
            &members,
            vec![pinned("a", addr_a)],
            pki.join_token("b"),
        ),
    );
    let c = bare_node(&pki, "c", &members);
    let to_b = rogue_link(&pki, &c, addr_b);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(b.state.in_startup_hold(now_ms()), "b is inside its hold");

    let term = c.election.increment_term_and_vote_for_self();
    to_b.send(ClusterMessage::ElectionVote(vote_request(term, "c")))
        .await
        .expect("vote request");
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(c.election.vote_count_for_term(term), 1, "no grant during the hold");
    assert_eq!(b.state.election.current_term_sync(), 0);

    let after_hold = wait_until(Duration::from_secs(8), || {
        let b = Arc::clone(&b.state);
        async move { !b.in_startup_hold(now_ms()) && b.main_node_id().await.as_deref() == Some("a") }
    })
    .await;
    assert!(after_hold);
    let denied_before = cluster_counter("vote_denied");
    to_b.send(ClusterMessage::ElectionVote(vote_request(term, "c")))
        .await
        .expect("vote request");
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(c.election.vote_count_for_term(term), 1, "no grant while a is live");
    assert_eq!(b.state.election.current_term_sync(), 0);
    assert!(cluster_counter("vote_denied") > denied_before, "denied as LiveMain");
}

/// T14. A peer that was registered but never sent a heartbeat (a phantom) is
/// evicted after `2 × main_silence_ms`.
#[tokio::test]
async fn t14_phantom_peers_are_evicted() {
    let pki = TestPki::new();
    let b = bare_node(&pki, "b", &[]);
    let now = now_ms();
    let limit = b.main_silence_ms() * 2;
    for (id, last_seen) in [("phantom", now - limit - 1), ("recent", now - limit + 500)] {
        b.add_or_update_peer(waf_cluster::PeerInfo {
            node_id: id.to_string(),
            addr: "127.0.0.1:1".parse().expect("addr"),
            role: NodeRole::Worker,
            last_seen_ms: last_seen,
        })
        .await;
    }
    let evicted = waf_cluster::health::evict_dead_peers(&b, now).await;
    assert_eq!(evicted, vec!["phantom".to_string()]);
    let left: Vec<String> = b.peers.read().await.iter().map(|p| p.node_id.clone()).collect();
    assert_eq!(left, vec!["recent".to_string()]);
}

/// T15. A pinned seed that answers with another identity is closed before a
/// single frame is exchanged, even though `c` holds a valid certificate and a
/// valid genesis proof for itself.
#[tokio::test(flavor = "multi_thread")]
async fn t15_pinned_seed_redirect_is_refused() {
    let pki = TestPki::new();
    let log = global_log();
    let addr_c = free_addr();
    let c_cfg = node_config("c", addr_c, "main", &["a", "b", "c"], Vec::new(), String::new());
    let c_state = Arc::new(NodeState::new(c_cfg, StorageMode::Full).expect("c"));
    *c_state.ca_key_pem.lock() = Some(pki.ca().key_pem().to_string());
    c_state.set_own_proof(Some(MainProof::Genesis(pki.genesis("c"))));
    let c_cert = pki.node_cert("c");
    let server = ClusterServer::new(
        addr_c,
        pki.ca().cert_der().expect("CA DER"),
        c_cert.cert_pem,
        c_cert.key_pem,
    );
    let c_for_server = Arc::clone(&c_state);
    let server_task = tokio::spawn(async move {
        let _ = server.serve(c_for_server).await;
    });
    tokio::time::sleep(Duration::from_millis(100)).await;

    // `b` thinks `a` lives at c's address.
    let b = LiveNode::start(
        &pki,
        node_config(
            "b",
            free_addr(),
            "worker",
            &["a", "b", "c"],
            vec![pinned("a", addr_c)],
            pki.join_token("b"),
        ),
    );
    let warned = wait_until(Duration::from_secs(5), || {
        let log = log.clone();
        async move {
            log.contains(
                tracing::Level::WARN,
                "Pinned cluster seed answered with another identity",
            )
        }
    })
    .await;
    assert!(warned, "the redirect is logged at WARN");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(b.state.main_node_id().await.is_none(), "nothing adopted");
    assert!(
        c_state.peers.read().await.iter().all(|p| p.node_id != "b"),
        "c never processed a frame from b"
    );
    assert!(!b.state.has_dialled_link(), "the link is not kept");
    server_task.abort();
}

// ─── 11.2 Protocol and state ──────────────────────────────────────────────────

/// P5. With `main_eligible = [a, b]`, `c`'s pre-vote and vote are denied, its
/// result is refused, and `c`'s own loop never stands.
#[tokio::test]
async fn p5_ineligible_members_neither_win_nor_stand() {
    let pki = TestPki::new();
    let members = ["a", "b", "c"];
    let mut cfg = node_config("b", free_addr(), "worker", &members, Vec::new(), String::new());
    cfg.main_eligible = vec!["a".to_string(), "b".to_string()];
    let b = started_long_ago(cfg);
    b.attach_cluster_identity(pki.identity("b"));

    let view = b.voter_view(now_ms()).await;
    let pre = PreVote {
        term: 1,
        candidate_id: "c".to_string(),
        log_term: 0,
        log_index: 0,
        voter_id: None,
    };
    assert_eq!(
        b.election.process_prevote(&pre, &view),
        PreVoteDecision::Deny(DenyReason::Ineligible)
    );
    assert!(matches!(
        b.election.process_vote(&vote_request(1, "c"), &view),
        VoteDecision::Deny(DenyReason::Ineligible)
    ));
    let won = pki.election_result(1, "c", &["c", "a"]);
    assert_eq!(
        b.adopt_main(MainClaim::Elected(&won), "c", AdoptPath::Announcement, None)
            .await,
        AdoptOutcome::Refused(RefuseReason::Ineligible)
    );
    assert_eq!(b.election.current_term_sync(), 0);

    // `c` itself, configured with the same list, never stands.
    let mut c_cfg = node_config(
        "c",
        free_addr(),
        "worker",
        &members,
        vec![pinned("a", free_addr())],
        String::new(),
    );
    c_cfg.main_eligible = vec!["a".to_string(), "b".to_string()];
    let c = started_long_ago(c_cfg);
    c.attach_cluster_identity(pki.identity("c"));
    c.note_dialled_link("a", waf_cluster::transport::LinkVersion::V2);
    let loop_task = tokio::spawn(run_election_loop(Arc::clone(&c)));
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    loop_task.abort();
    assert_eq!(c.election.current_term_sync(), 0, "c never stood");
    assert_eq!(c.current_role().await, NodeRole::Worker);
}

/// P7. A repeated announcement of the Main this node already follows is not
/// re-verified and not logged.
#[test]
fn p7_repeated_announcements_are_a_silent_no_op() {
    let pki = TestPki::new();
    let capture = LogCapture::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let b = bare_node(&pki, "b", &["a", "b", "c"]);
    let qc = pki.election_result(2, "a", &["a", "c"]);
    runtime.block_on(async {
        assert_eq!(
            b.adopt_main(MainClaim::Elected(&qc), "a", AdoptPath::Announcement, None)
                .await,
            AdoptOutcome::Adopted
        );
    });
    let verified = b.election.verifications();
    let main = runtime.block_on(b.verified_main()).expect("main");
    assert_eq!(main.kind, MainProofKind::Elected);

    tracing::subscriber::with_default(capture.clone(), || {
        runtime.block_on(async {
            for _ in 0..3 {
                assert_eq!(
                    b.adopt_main(MainClaim::Elected(&qc), "a", AdoptPath::Announcement, None)
                        .await,
                    AdoptOutcome::Refreshed
                );
            }
        });
    });
    assert_eq!(b.election.verifications(), verified, "no re-verification");
    assert_eq!(
        capture.count(tracing::Level::WARN) + capture.count(tracing::Level::INFO),
        0,
        "a no-op announcement logs nothing"
    );
}

fn reject_joins() -> common::RogueScript {
    Arc::new(|_, msg: &ClusterMessage| match msg {
        ClusterMessage::JoinRequest(_) => RogueReply::Send(vec![join_response(false, "x", 0, None)]),
        _ => RogueReply::Send(Vec::new()),
    })
}

/// P8. Version gating: a peer that speaks only `prx-cluster/1` is never sent a
/// `PreVote` and its stream stays up; a v2 peer negotiates v2 and gets one.
#[tokio::test(flavor = "multi_thread")]
async fn p8_prevote_is_only_sent_on_v2_links() {
    let pki = TestPki::new();
    let v1 = RogueServer::start(&pki, "r1", &[ALPN_V1], reject_joins());
    let v2 = RogueServer::start(&pki, "r2", &[ALPN_V2, ALPN_V1], reject_joins());
    let b_state = started_long_ago(node_config(
        "b",
        free_addr(),
        "worker",
        &["b", "r1", "r2"],
        vec![pinned("r1", v1.addr), pinned("r2", v2.addr)],
        String::new(),
    ));
    let _b = LiveNode::start_with_state(&pki, b_state);

    let saw_prevote = wait_until(Duration::from_secs(5), || {
        let frames = v2.received.clone();
        async move {
            frames
                .lock()
                .iter()
                .any(|(_, m)| matches!(m, ClusterMessage::PreVote(_)))
        }
    })
    .await;
    assert!(saw_prevote, "the v2 link carries PreVote");
    // Let b run a few more election rounds against the v1 peer.
    let saw_vote = wait_until(Duration::from_secs(5), || {
        let frames = v1.received.clone();
        async move {
            frames
                .lock()
                .iter()
                .any(|(_, m)| matches!(m, ClusterMessage::ElectionVote(_)))
        }
    })
    .await;
    assert!(
        saw_vote,
        "a v1 peer still counts as a possible pre-vote and gets the signed vote"
    );
    tokio::time::sleep(Duration::from_millis(500)).await;

    let frames = v1.frames();
    assert!(
        frames.iter().all(|(_, m)| !matches!(m, ClusterMessage::PreVote(_))),
        "no PreVote on the v1 link"
    );
    let first_vote = frames
        .iter()
        .position(|(_, m)| matches!(m, ClusterMessage::ElectionVote(_)))
        .expect("vote");
    assert!(
        frames[first_vote..]
            .iter()
            .any(|(_, m)| matches!(m, ClusterMessage::Heartbeat(_))),
        "the v1 stream stays up after the election traffic"
    );
    assert_eq!(
        v1.connections.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "no reconnect on the v1 link"
    );
}

/// P9. A seed that turns out to be this node ends its client task.
#[tokio::test(flavor = "multi_thread")]
async fn p9_self_dial_ends_the_client_task() {
    let pki = TestPki::new();
    let addr = free_addr();
    let a = bare_node(&pki, "a", &[]);
    let cert = pki.node_cert("a");
    let server = ClusterServer::new(
        addr,
        pki.ca().cert_der().expect("CA DER"),
        cert.cert_pem.clone(),
        cert.key_pem.clone(),
    );
    let a_server = Arc::clone(&a);
    let server_task = tokio::spawn(async move {
        let _ = server.serve(a_server).await;
    });
    tokio::time::sleep(Duration::from_millis(100)).await;

    let (tx, rx) = mpsc::channel::<ClusterMessage>(8);
    a.add_peer_channel(tx.clone());
    let client = ClusterClient::new(
        addr,
        "a".to_string(),
        pki.ca().cert_der().expect("CA DER"),
        cert.cert_pem,
        cert.key_pem,
    );
    let ended = tokio::time::timeout(Duration::from_secs(5), client.run_with_reconnect(Arc::clone(&a), rx)).await;
    assert!(matches!(ended, Ok(Ok(()))), "the self-dial ends the client task");
    assert!(tx.is_closed(), "its channel is closed, so broadcast prunes it");
    assert!(!a.has_dialled_link());
    server_task.abort();
}

/// P1 (end to end at the manager): a pre-vote that every voter denies moves no
/// term anywhere.
#[test]
fn p1_denied_prevote_changes_no_term() {
    let pki = TestPki::new();
    let voters: Vec<ElectionManager> = ["a", "b"]
        .iter()
        .map(|id| {
            let em = ElectionManager::new((*id).to_string(), 150, 300);
            em.attach_identity(pki.identity(id));
            em
        })
        .collect();
    let view = VoterView {
        now_ms: now_ms(),
        self_is_main: false,
        in_startup_hold: false,
        live_main: Some("a".to_string()),
        log: LogPosition::default(),
    };
    let pre = PreVote {
        term: 1,
        candidate_id: "c".to_string(),
        log_term: 0,
        log_index: 0,
        voter_id: None,
    };
    for em in &voters {
        assert_eq!(
            em.process_prevote(&pre, &view),
            PreVoteDecision::Deny(DenyReason::LiveMain)
        );
        assert_eq!(em.current_term_sync(), 0);
    }
}
