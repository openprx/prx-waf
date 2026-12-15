//! Integration tests: two-node QUIC mTLS cluster — connect and exchange heartbeats.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;

/// Install the ring crypto provider once per process.
///
/// rustls 0.23 requires an explicit provider when multiple feature flags are
/// enabled (e.g., both `ring` and `aws-lc-rs` pulled in via transitive deps).
fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

use waf_cluster::{
    ClusterMessage, NodeState, RuleReloader, StorageMode,
    crypto::{ca::CertificateAuthority, node_cert::NodeCertificate, token::generate_token},
    node::{AdoptOutcome, AdoptPath, MainClaim, PeerInfo},
    protocol::{ChangeOp, ElectionResult, ElectionVote, RuleSyncRequest, RuleSyncResponse, SyncType},
    sync::rules::{AllowGuard, RuleChangelog, apply_sync_response, handle_sync_request, snapshot_rules},
    transport::{client::ClusterClient, server::ClusterServer},
};
use waf_common::config::{ClusterConfig, NodeRole};
use waf_engine::{Rule, RuleRegistry, SyncedRuleStore, cluster_sync};

mod common;
use common::{TestPki, signature_forgery};

// ─── Shared test helpers ───────────────────────────────────────────────────────

/// No-op [`RuleReloader`] used in rule-sync tests — accepts updates silently.
struct NoopReloader;

#[async_trait::async_trait]
impl RuleReloader for NoopReloader {
    async fn on_rules_updated(&self, _version: u64) -> anyhow::Result<()> {
        Ok(())
    }
}

/// Build a minimal [`Rule`] with the given id for use in tests.
fn make_test_rule(id: &str) -> Rule {
    Rule {
        id: id.to_string(),
        name: format!("Test Rule {id}"),
        description: None,
        category: "sqli".to_string(),
        source: "test".to_string(),
        enabled: true,
        action: "block".to_string(),
        severity: Some("high".to_string()),
        pattern: Some(r"SELECT\s+.+\s+FROM".to_string()),
        tags: vec![],
        metadata: HashMap::new(),
    }
}

/// Bind to a random available port on loopback and return its `SocketAddr`.
fn random_loopback_addr() -> SocketAddr {
    let listener = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind UDP");
    listener.local_addr().expect("local_addr")
}

/// Build a minimal `ClusterConfig` pointing to the given listen address.
fn minimal_config(listen_addr: SocketAddr) -> ClusterConfig {
    ClusterConfig {
        enabled: true,
        listen_addr: listen_addr.to_string(),
        ..ClusterConfig::default()
    }
}

/// Helper: build a `NodeState` with the given id and addr.
fn make_node_state(node_id: &str, config: ClusterConfig) -> Arc<NodeState> {
    let mut cfg = config;
    cfg.node_id = node_id.to_string();
    Arc::new(NodeState::new(cfg, StorageMode::Full).expect("NodeState::new failed"))
}

/// Helper: a `NodeState` wired to an election signing identity under `pki`,
/// exactly as `ClusterNode::run` wires it in production.
fn make_signing_node_state(node_id: &str, config: ClusterConfig, pki: &TestPki) -> Arc<NodeState> {
    let node = make_node_state(node_id, config);
    node.attach_cluster_identity(pki.identity(node_id));
    node
}

/// Helper: like [`make_signing_node_state`], for a node whose startup hold is
/// already over (B11: a member of a multi-node cluster grants no vote during
/// its first seconds).
fn make_settled_signing_node_state(node_id: &str, config: ClusterConfig, pki: &TestPki) -> Arc<NodeState> {
    let mut cfg = config;
    cfg.node_id = node_id.to_string();
    let started = common::now_ms().saturating_sub(60_000);
    let node = Arc::new(NodeState::new_at(cfg, StorageMode::Full, started).expect("NodeState::new_at failed"));
    node.attach_cluster_identity(pki.identity(node_id));
    node
}

// ─── QUIC transport tests ──────────────────────────────────────────────────────

#[tokio::test]
async fn two_nodes_connect_and_exchange_heartbeat() {
    install_crypto_provider();

    // ── Addresses ──────────────────────────────────────────────────────────
    let server_addr = random_loopback_addr();
    let client_addr = random_loopback_addr();

    // ── Shared cluster CA ──────────────────────────────────────────────────
    let ca = CertificateAuthority::generate(365).expect("CA generate");
    let ca_cert_der = ca.cert_der().expect("CA DER");

    // ── Server node cert ───────────────────────────────────────────────────
    let server_cert = NodeCertificate::generate("integration-server", &ca, 1).expect("server cert");

    // ── Client node cert ───────────────────────────────────────────────────
    let client_cert = NodeCertificate::generate("integration-client", &ca, 1).expect("client cert");

    // ── Server state — pre-register client as known peer ──────────────────
    let server_state = make_node_state("integration-server", minimal_config(server_addr));
    {
        let mut peers = server_state.peers.write().await;
        peers.push(PeerInfo {
            node_id: "integration-client".to_string(),
            addr: client_addr,
            role: NodeRole::Worker,
            last_seen_ms: 0,
        });
    }

    // ── Start server ───────────────────────────────────────────────────────
    let server = ClusterServer::new(
        server_addr,
        ca_cert_der.clone(),
        server_cert.cert_pem.clone(),
        server_cert.key_pem.clone(),
    );

    let server_state_srv = Arc::clone(&server_state);
    tokio::spawn(async move {
        if let Err(e) = server.serve(server_state_srv).await {
            tracing::error!("Server error: {e}");
        }
    });

    // Give the server a moment to start listening.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // ── Client state ───────────────────────────────────────────────────────
    let client_state = make_node_state("integration-client", minimal_config(client_addr));

    // ── Client channel: send a heartbeat ──────────────────────────────────
    let (tx, rx) = mpsc::channel::<ClusterMessage>(16);

    let client = ClusterClient::new(
        server_addr,
        "integration-client".to_string(),
        ca_cert_der,
        client_cert.cert_pem,
        client_cert.key_pem,
    );

    let client_state_for_task = Arc::clone(&client_state);
    tokio::spawn(async move {
        if let Err(e) = client.run_with_reconnect(client_state_for_task, rx).await {
            tracing::error!("Client error: {e}");
        }
    });

    // ── Send a heartbeat from client ───────────────────────────────────────
    tokio::time::sleep(Duration::from_millis(80)).await;

    let hb = waf_cluster::protocol::Heartbeat {
        sequence: 1,
        timestamp_ms: 0,
        node_id: "integration-client".to_string(),
        role: NodeRole::Worker,
        uptime_secs: 0,
        cpu_percent: 0.0,
        memory_used_bytes: 0,
        total_requests: 0,
        blocked_requests: 0,
        rules_version: 0,
        config_version: 0,
        main_proof: None,
    };

    tx.send(ClusterMessage::Heartbeat(hb)).await.expect("send heartbeat");

    // ── Verify server updated peer last_seen_ms ────────────────────────────
    tokio::time::sleep(Duration::from_millis(200)).await;

    let peers = server_state.peers.read().await;
    let client_peer = peers
        .iter()
        .find(|p| p.node_id == "integration-client")
        .expect("client peer not found in server state");
    let last_seen = client_peer.last_seen_ms;
    drop(peers);

    assert!(
        last_seen > 0,
        "server should have recorded a heartbeat from the client (last_seen_ms={last_seen})",
    );
}

#[tokio::test]
async fn cert_generation_and_roundtrip() {
    let ca = CertificateAuthority::generate(365).expect("CA generate");
    assert_ne!(ca.cert_pem(), "");
    assert!(ca.cert_pem().starts_with("-----BEGIN CERTIFICATE-----"));
    let _der = ca.cert_der().expect("CA DER");

    let node_cert = NodeCertificate::generate("test-node", &ca, 1).expect("node cert");
    assert_ne!(node_cert.cert_pem, "");
    assert_ne!(node_cert.key_pem, "");

    let chain = node_cert.cert_chain_der().expect("cert chain DER");
    assert_ne!(chain, [] as [rustls::pki_types::CertificateDer<'_>; 0]);
    node_cert.private_key_der().expect("private key DER");
}

// ─── Rule sync tests ───────────────────────────────────────────────────────────

/// A rule created on the main node is correctly delivered to the worker.
///
/// This test exercises the full sync pipeline in-process:
/// 1. Main: record a rule change in the `RuleChangelog`.
/// 2. Worker: issue a `RuleSyncRequest` at version 0 (brand-new node).
/// 3. Main: respond with `handle_sync_request` — expects a **Full** snapshot
///    because the worker has never synced before.
/// 4. Worker: apply via `apply_sync_response` + `NoopReloader`.
/// 5. Assert the worker registry contains the rule at the correct version.
///
/// A second pass then exercises the **Incremental** path:
/// 6. Main: add a second rule to the changelog.
/// 7. Worker: re-request from its current version.
/// 8. Main: responds with one incremental change.
/// 9. Worker: applies and both rules are now present.
#[tokio::test]
async fn rule_created_on_main_synced_to_worker() {
    // ── Main: build a rule and record it in the changelog ─────────────────
    let rule_a = make_test_rule("sqli-001");
    let mut changelog = RuleChangelog::new(500);
    changelog.record_change(ChangeOp::Upsert, rule_a.id.clone(), Some(&rule_a));

    // ── Worker: brand-new — current_version = 0 ───────────────────────────
    let request_v0 = RuleSyncRequest {
        current_version: 0,
        policy: None,
    };

    // ── Main: respond to the request ──────────────────────────────────────
    let resp_full = handle_sync_request(&changelog, &request_v0, std::slice::from_ref(&rule_a))
        .expect("handle_sync_request (full) failed");

    // A worker at version 0 is behind the first changelog entry (version 1),
    // so the main must send a full snapshot.
    assert!(
        matches!(resp_full.sync_type, SyncType::Full),
        "brand-new worker should receive a full snapshot"
    );
    assert!(
        !resp_full.snapshot_lz4.is_empty(),
        "full snapshot payload must not be empty"
    );
    let full_version = resp_full.version;

    // ── Worker: apply the full snapshot ───────────────────────────────────
    let mut worker_registry = RuleRegistry::new();
    let reloader = NoopReloader;
    apply_sync_response(resp_full, &mut worker_registry, &reloader, AllowGuard::default())
        .await
        .expect("apply_sync_response (full) failed");

    assert!(
        worker_registry.rules.contains_key("sqli-001"),
        "worker registry must contain the synced rule after full snapshot"
    );
    assert_eq!(
        worker_registry.version, full_version,
        "worker version must match main's authoritative version after full sync"
    );

    // ── Main: add a second rule ────────────────────────────────────────────
    let rule_b = make_test_rule("xss-001");
    changelog.record_change(ChangeOp::Upsert, rule_b.id.clone(), Some(&rule_b));

    // ── Worker: request from its current version ───────────────────────────
    let request_v1 = RuleSyncRequest {
        current_version: worker_registry.version,
        policy: None,
    };

    let all_rules = [rule_a.clone(), rule_b.clone()];
    let resp_incr =
        handle_sync_request(&changelog, &request_v1, &all_rules).expect("handle_sync_request (incremental) failed");

    assert!(
        matches!(resp_incr.sync_type, SyncType::Incremental),
        "existing worker should receive incremental diff, not full snapshot"
    );
    assert_eq!(resp_incr.changes.len(), 1, "exactly one rule change since last sync");
    assert_eq!(resp_incr.changes[0].rule_id, "xss-001");
    let incr_version = resp_incr.version;

    // ── Worker: apply the incremental diff ────────────────────────────────
    apply_sync_response(resp_incr, &mut worker_registry, &reloader, AllowGuard::default())
        .await
        .expect("apply_sync_response (incremental) failed");

    assert!(
        worker_registry.rules.contains_key("xss-001"),
        "worker registry must contain the new rule after incremental sync"
    );
    assert!(
        worker_registry.rules.contains_key("sqli-001"),
        "worker registry must retain previously synced rules"
    );
    assert_eq!(
        worker_registry.version, incr_version,
        "worker version must match main's authoritative version after incremental sync"
    );

    // ── Verify rule deletion is propagated ────────────────────────────────
    changelog.record_change(ChangeOp::Delete, "sqli-001".to_string(), None);

    let request_v2 = RuleSyncRequest {
        current_version: worker_registry.version,
        policy: None,
    };
    let remaining_rules = [rule_b.clone()];
    let resp_delete =
        handle_sync_request(&changelog, &request_v2, &remaining_rules).expect("handle_sync_request (delete) failed");

    assert!(
        matches!(resp_delete.sync_type, SyncType::Incremental),
        "delete should be delivered as incremental change"
    );
    assert_eq!(resp_delete.changes.len(), 1, "one deletion change");

    apply_sync_response(resp_delete, &mut worker_registry, &reloader, AllowGuard::default())
        .await
        .expect("apply_sync_response (delete) failed");

    assert!(
        !worker_registry.rules.contains_key("sqli-001"),
        "deleted rule must be removed from worker registry"
    );
    assert!(
        worker_registry.rules.contains_key("xss-001"),
        "non-deleted rule must still be present"
    );
}

/// End-to-end **data-plane** proof: a detection rule recorded on the Main is
/// reconstructed into the worker's request-path store.
///
/// This closes the loop the two integration hooks exist for:
/// 1. Main records a cluster-encoded block-IP rule (`record_rule_change`) — the
///    same call the API trigger hook makes.
/// 2. The change travels the sync wire (snapshot → `apply_sync_response`) into a
///    worker `RuleRegistry`.
/// 3. The worker rebuilds a [`SyncedRuleStore`] from that registry (Hook #2's
///    consume side) and the IP now matches on the request path — **no database**.
#[tokio::test]
async fn synced_rule_from_main_takes_effect_on_worker_request_path() {
    // ── Main: record a cluster block-IP rule (as the API hook would) ──────
    let mut metadata = HashMap::new();
    metadata.insert("host_code".to_string(), "h1".to_string());
    let rule_id = format!(
        "{}:{}",
        cluster_sync::CAT_BLOCK_IP,
        "11111111-1111-1111-1111-111111111111"
    );
    let block_ip_rule = Rule {
        id: rule_id.clone(),
        name: "block 10.0.0.0/8".to_string(),
        description: None,
        category: cluster_sync::CAT_BLOCK_IP.to_string(),
        source: cluster_sync::SOURCE_CLUSTER.to_string(),
        enabled: true,
        action: "block".to_string(),
        severity: None,
        pattern: Some("10.0.0.0/8".to_string()),
        tags: vec![],
        metadata,
    };

    let main_state = make_node_state("main-dp", minimal_config(random_loopback_addr()));
    main_state
        .record_rule_change(ChangeOp::Upsert, rule_id.clone(), Some(block_ip_rule.clone()))
        .await;

    // ── Wire: build a full snapshot of the Main's rules and ship it ────────
    let rules: Vec<Rule> = {
        let reg = main_state.rule_registry.read();
        reg.rules.values().cloned().collect()
    };
    let response = waf_cluster::protocol::RuleSyncResponse {
        version: 1,
        sync_type: SyncType::Full,
        changes: vec![],
        snapshot_lz4: waf_cluster::sync::rules::snapshot_rules(&rules).expect("snapshot"),
        policy: None,
    };

    // ── Worker: apply the sync, then rebuild the request-path store ───────
    let mut worker_registry = RuleRegistry::new();
    apply_sync_response(response, &mut worker_registry, &NoopReloader, AllowGuard::default())
        .await
        .expect("apply sync");

    let store = SyncedRuleStore::from_registry(&worker_registry);
    let blocked: std::net::IpAddr = "10.1.2.3".parse().expect("ip");
    let allowed: std::net::IpAddr = "192.168.1.1".parse().expect("ip");
    assert!(
        store.block_ips.matches("h1", blocked),
        "synced block-IP rule must match on the worker request path"
    );
    assert!(
        !store.block_ips.matches("h1", allowed),
        "an unrelated IP must not be blocked"
    );
}

/// End-to-end proof for the Lane 2 config: a semantic posture set on the Main
/// arrives at a worker that has no configuration of its own.
///
/// The same three steps as the block-IP proof above, over the same wire, but for
/// the one piece of detection config that has no database row behind it. Before
/// `SyncedKind::Semantic` existed there was no step 1 to take: the Main's
/// `[content_security]` never left its own process, so a worker whose file
/// omitted the section ran the compiled default — `enabled = false`, no semantic
/// detection at all — with no way to change that short of editing a file on the
/// worker and restarting it.
#[tokio::test]
async fn synced_semantic_config_from_main_reaches_a_worker_with_none_of_its_own() {
    // ── Main: publish its Lane 2 posture (as `publish_semantic_config_if_main`
    //    does at startup) ──────────────────────────────────────────────────────
    let published = waf_common::content_security_config::ContentSecurityConfig {
        enabled: true,
        enforcement_mode: "enforce".to_string(),
        rollout_bps: 10_000,
        rules_disabled: vec!["xss.script_tag".to_string()],
        ..waf_common::content_security_config::ContentSecurityConfig::default()
    };
    let rule = cluster_sync::semantic_config_to_rule(&published).expect("encode semantic config");
    let rule_id = rule.id.clone();

    let main_state = make_node_state("main-sem", minimal_config(random_loopback_addr()));
    main_state
        .record_rule_change(ChangeOp::Upsert, rule_id.clone(), Some(rule))
        .await;

    // ── Wire: full snapshot, exactly as a joining worker would receive ────────
    let rules: Vec<Rule> = {
        let reg = main_state.rule_registry.read();
        reg.rules.values().cloned().collect()
    };
    let response = waf_cluster::protocol::RuleSyncResponse {
        version: 1,
        sync_type: SyncType::Full,
        changes: vec![],
        snapshot_lz4: waf_cluster::sync::rules::snapshot_rules(&rules).expect("snapshot"),
        policy: None,
    };

    // ── Worker: apply, rebuild, and read the posture it is now running ───────
    let mut worker_registry = RuleRegistry::new();
    apply_sync_response(response, &mut worker_registry, &NoopReloader, AllowGuard::default())
        .await
        .expect("apply sync");

    let store = SyncedRuleStore::from_registry(&worker_registry);
    let got = store
        .semantic
        .expect("the worker must have received the Main's Lane 2 config");
    assert!(
        got.compiled.enabled,
        "a worker with no [content_security] of its own must end up running the Main's lane, \
         not the compiled default of off"
    );
    assert_eq!(got.compiled.rollout_bps, 10_000);
    assert!(got.compiled.rule_toggles.forced_off().contains(&"xss.script_tag"));

    // ── And a later change to that posture propagates the same way ───────────
    let narrowed = waf_common::content_security_config::ContentSecurityConfig {
        rollout_bps: 0,
        ..published
    };
    let rule = cluster_sync::semantic_config_to_rule(&narrowed).expect("encode semantic config");
    main_state
        .record_rule_change(ChangeOp::Upsert, rule_id, Some(rule))
        .await;
    let rules: Vec<Rule> = {
        let reg = main_state.rule_registry.read();
        reg.rules.values().cloned().collect()
    };
    let response = waf_cluster::protocol::RuleSyncResponse {
        version: 2,
        sync_type: SyncType::Full,
        changes: vec![],
        snapshot_lz4: waf_cluster::sync::rules::snapshot_rules(&rules).expect("snapshot"),
        policy: None,
    };
    apply_sync_response(response, &mut worker_registry, &NoopReloader, AllowGuard::default())
        .await
        .expect("apply sync");
    assert_eq!(
        SyncedRuleStore::from_registry(&worker_registry)
            .semantic
            .map(|c| c.compiled.rollout_bps),
        Some(0),
        "narrowing the canary on the Main must reach the worker"
    );
}

/// When a worker is too far behind the changelog ring buffer it receives a full
/// snapshot rather than stale incremental changes.
#[tokio::test]
async fn rule_sync_falls_back_to_full_when_worker_too_far_behind() {
    // Fill the changelog to capacity (3 entries max), then request from 0.
    let mut changelog = RuleChangelog::new(3);
    for i in 0..3u32 {
        let rule = make_test_rule(&format!("rule-{i:03}"));
        changelog.record_change(ChangeOp::Upsert, rule.id.clone(), Some(&rule));
    }

    // Worker at version 0 is behind the oldest retained entry (version 1) once
    // the ring buffer has been populated past its capacity.  With max_retained=3
    // and 3 insertions, the oldest entry is version 1, so version 0 < 1 → Full.
    let request = RuleSyncRequest {
        current_version: 0,
        policy: None,
    };
    let rules: Vec<Rule> = (0..3u32).map(|i| make_test_rule(&format!("rule-{i:03}"))).collect();
    let resp = handle_sync_request(&changelog, &request, &rules).expect("handle_sync_request failed");

    assert!(
        matches!(resp.sync_type, SyncType::Full),
        "worker too far behind should receive full snapshot"
    );

    let mut registry = RuleRegistry::new();
    let reloader = NoopReloader;
    apply_sync_response(resp, &mut registry, &reloader, AllowGuard::default())
        .await
        .expect("apply full snapshot after fallback failed");

    assert_eq!(registry.rules.len(), 3, "all 3 rules should be in worker registry");
    assert_eq!(registry.version, changelog.current_version());
}

// ─── End-to-end rule sync over real QUIC mTLS (dispatch path) ───────────────────

/// Full data-plane rule sync across two live QUIC nodes, exercising the wired
/// transport dispatch (not the sync helpers directly):
///
/// 1. Main records a rule (`record_rule_change`) → registry + changelog.
/// 2. Worker sends a `RuleSyncRequest` over QUIC.
/// 3. Main's `dispatch_message` answers with a `RuleSyncResponse`.
/// 4. Worker's `dispatch_incoming` applies it **only after** the authenticated
///    Main identity is recorded (H-9) — a pull before that is dropped.
#[tokio::test]
async fn e2e_rule_sync_applied_only_from_authenticated_main() {
    install_crypto_provider();

    let server_addr = random_loopback_addr();
    let client_addr = random_loopback_addr();

    // B11: the worker verifies the Main's proof against the cluster CA, so the
    // nodes share a `TestPki` instead of a bare CA.
    let pki = TestPki::new();
    let ca_cert_der = pki.ca().cert_der().expect("CA DER");
    let main_cert = pki.node_cert("e2e-main");
    let worker_cert = pki.node_cert("e2e-worker");

    // ── Main node (role = main) with a rule already recorded ──────────────
    let mut main_cfg = minimal_config(server_addr);
    main_cfg.role = "main".to_string();
    let main_state = make_node_state("e2e-main", main_cfg);
    main_state
        .record_rule_change(
            ChangeOp::Upsert,
            "sqli-001".to_string(),
            Some(make_test_rule("sqli-001")),
        )
        .await;

    let server = ClusterServer::new(
        server_addr,
        ca_cert_der.clone(),
        main_cert.cert_pem.clone(),
        main_cert.key_pem.clone(),
    );
    let main_srv = Arc::clone(&main_state);
    tokio::spawn(async move {
        if let Err(e) = server.serve(main_srv).await {
            tracing::error!("e2e server error: {e}");
        }
    });
    tokio::time::sleep(Duration::from_millis(60)).await;

    // ── Worker node (role = worker), main identity NOT yet known ──────────
    let worker_state = make_signing_node_state("e2e-worker", minimal_config(client_addr), &pki);
    let (tx, rx) = mpsc::channel::<ClusterMessage>(16);
    let client = ClusterClient::new(
        server_addr,
        "e2e-worker".to_string(),
        ca_cert_der,
        worker_cert.cert_pem,
        worker_cert.key_pem,
    );
    let worker_for_task = Arc::clone(&worker_state);
    tokio::spawn(async move {
        if let Err(e) = client.run_with_reconnect(worker_for_task, rx).await {
            tracing::error!("e2e client error: {e}");
        }
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    // ── Pull BEFORE the authenticated main is recorded → must be dropped ──
    tx.send(ClusterMessage::RuleSyncRequest(RuleSyncRequest {
        current_version: 0,
        policy: None,
    }))
    .await
    .expect("send pull #1");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !worker_state.rule_registry.read().rules.contains_key("sqli-001"),
        "rule sync must be dropped until the authenticated Main identity is known (H-9)"
    );

    // ── Record the authenticated main identity (as a real join/election would) ──
    // B11: `set_main_node_id` is gone; the Main is adopted from its proof, as
    // the join handshake does it.
    let genesis = pki.genesis("e2e-main");
    assert_eq!(
        worker_state
            .adopt_main(MainClaim::Genesis(&genesis), "e2e-main", AdoptPath::Join, None)
            .await,
        AdoptOutcome::Adopted
    );

    // ── Pull again → now applied over the real dispatch path ──────────────
    tx.send(ClusterMessage::RuleSyncRequest(RuleSyncRequest {
        current_version: 0,
        policy: None,
    }))
    .await
    .expect("send pull #2");
    tokio::time::sleep(Duration::from_millis(250)).await;

    let (rules, version) = {
        let reg = worker_state.rule_registry.read();
        (reg.rules.clone(), reg.version)
    };
    assert!(
        rules.contains_key("sqli-001"),
        "worker must apply the rule pushed by the authenticated Main over QUIC"
    );
    assert!(version >= 1, "worker registry version must follow the Main");
}

// ─── H-11 / N-M / AUD-L4 over real QUIC mTLS ───────────────────────────────────

/// **Attack ① end to end** — a rogue node that holds a perfectly valid cluster
/// certificate announces itself as Main over a live mTLS connection with
/// `term: u64::MAX` and an empty ballot, then immediately pushes a rule.
///
/// Everything up to and including the TLS handshake succeeds — that is the point
/// of the scenario: the attacker is an authenticated cluster member. The victim
/// must still refuse to record it as Main, and therefore refuse the rule push
/// that the `is_current_main` gate protects.
#[tokio::test]
async fn e2e_forged_election_result_cannot_hijack_the_rule_registry() {
    install_crypto_provider();
    let pki = TestPki::new();

    let victim_addr = random_loopback_addr();
    let ca_cert_der = pki.ca().cert_der().expect("CA DER");
    let victim_cert = pki.node_cert("victim");
    let rogue_cert = pki.node_cert("rogue");

    let victim_state = make_signing_node_state("victim", minimal_config(victim_addr), &pki);
    let server = ClusterServer::new(
        victim_addr,
        ca_cert_der.clone(),
        victim_cert.cert_pem.clone(),
        victim_cert.key_pem.clone(),
    );
    let victim_srv = Arc::clone(&victim_state);
    tokio::spawn(async move {
        if let Err(e) = server.serve(victim_srv).await {
            tracing::error!("victim server error: {e}");
        }
    });
    tokio::time::sleep(Duration::from_millis(60)).await;

    let rogue_state = make_signing_node_state("rogue", minimal_config(random_loopback_addr()), &pki);
    let (tx, rx) = mpsc::channel::<ClusterMessage>(16);
    let client = ClusterClient::new(
        victim_addr,
        "rogue".to_string(),
        ca_cert_der,
        rogue_cert.cert_pem,
        rogue_cert.key_pem,
    );
    tokio::spawn(async move {
        if let Err(e) = client.run_with_reconnect(rogue_state, rx).await {
            tracing::error!("rogue client error: {e}");
        }
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    // Step 1: unilateral coronation.
    tx.send(ClusterMessage::ElectionResult(ElectionResult {
        term: u64::MAX,
        elected_id: "rogue".to_string(),
        grants: vec![],
        epoch: None,
    }))
    .await
    .expect("send forged result");

    // Step 2: rewrite the victim's whole rule set as the "new Main".
    tx.send(ClusterMessage::RuleSyncResponse(RuleSyncResponse {
        version: 999,
        sync_type: SyncType::Full,
        changes: vec![],
        snapshot_lz4: snapshot_rules(&[make_test_rule("attacker-owns-you")]).expect("snapshot"),
        policy: None,
    }))
    .await
    .expect("send forged rule push");

    tokio::time::sleep(Duration::from_millis(250)).await;

    assert!(
        !victim_state.is_current_main("rogue").await,
        "a self-declared winner with an empty ballot must not become the authoritative Main"
    );
    assert!(
        victim_state.main_node_id().await.is_none(),
        "no Main may be recorded from an uncorroborated ElectionResult"
    );
    assert!(
        !victim_state
            .rule_registry
            .read()
            .rules
            .contains_key("attacker-owns-you"),
        "the usurper must not be able to rewrite the victim's rules"
    );
    assert_eq!(
        victim_state.election.current_term_sync(),
        0,
        "a forged term must not pin the victim's term"
    );
    assert_eq!(*victim_state.rules_version.read().await, 0);
}

/// **Attack ①f end to end (H-12)** — minority usurpation over live QUIC mTLS.
///
/// The rogue does not fake anything up front: it runs a real election round,
/// really wins the victim's vote and really holds the victim's signature. Only
/// then does it pad the ballot to the quorum it never reached. The victim's own
/// anchor ("I voted for this node in this term") is genuinely satisfied, so this
/// is precisely the case the H-11 design could not refuse — and it is refused
/// here by recounting the signatures.
#[tokio::test]
async fn e2e_minority_usurper_cannot_forge_a_quorum() {
    install_crypto_provider();
    let pki = TestPki::new();
    let foreign = TestPki::new();

    let victim_addr = random_loopback_addr();
    let ca_cert_der = pki.ca().cert_der().expect("CA DER");
    let victim_cert = pki.node_cert("victim");
    let rogue_cert = pki.node_cert("rogue");

    // Five declared members: three signatures are needed to elect.
    let mut victim_cfg = minimal_config(victim_addr);
    victim_cfg.members = ["victim", "rogue", "n3", "n4", "n5"]
        .into_iter()
        .map(String::from)
        .collect();
    // B11 (startup hold): the victim must be past its hold to grant the vote
    // this scenario needs.
    let victim_state = make_settled_signing_node_state("victim", victim_cfg, &pki);

    let server = ClusterServer::new(
        victim_addr,
        ca_cert_der.clone(),
        victim_cert.cert_pem.clone(),
        victim_cert.key_pem.clone(),
    );
    let victim_srv = Arc::clone(&victim_state);
    tokio::spawn(async move {
        if let Err(e) = server.serve(victim_srv).await {
            tracing::error!("victim server error: {e}");
        }
    });
    tokio::time::sleep(Duration::from_millis(60)).await;

    let mut rogue_cfg = minimal_config(random_loopback_addr());
    rogue_cfg.members = ["victim", "rogue", "n3", "n4", "n5"]
        .into_iter()
        .map(String::from)
        .collect();
    let rogue_state = make_signing_node_state("rogue", rogue_cfg, &pki);
    let (tx, rx) = mpsc::channel::<ClusterMessage>(16);
    let client = ClusterClient::new(
        victim_addr,
        "rogue".to_string(),
        ca_cert_der,
        rogue_cert.cert_pem,
        rogue_cert.key_pem,
    );
    let rogue_for_task = Arc::clone(&rogue_state);
    tokio::spawn(async move {
        if let Err(e) = client.run_with_reconnect(rogue_for_task, rx).await {
            tracing::error!("rogue client error: {e}");
        }
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    // ── A real election round: the rogue stands and asks for votes ──────────
    let term = rogue_state.election.increment_term_and_vote_for_self();
    tx.send(ClusterMessage::ElectionVote(ElectionVote {
        term,
        candidate_id: "rogue".to_string(),
        last_log_index: 0,
        voter_id: None,
        grant: None,
        log_term: 0,
        epoch: None,
    }))
    .await
    .expect("send vote request");
    tokio::time::sleep(Duration::from_millis(200)).await;

    let real_grants = rogue_state.election.grants_for_term(term);
    assert_eq!(
        real_grants.len(),
        2,
        "the rogue really holds its own vote and the victim's — a genuine minority"
    );

    // ── …then pads that minority out to a "quorum" ─────────────────────────
    let mut ballot = real_grants;
    ballot.push(signature_forgery(&pki, "n3", term, "rogue"));
    ballot.push(foreign.grant("n4", term, "rogue"));
    ballot.push(pki.grant("n5", term + 1, "rogue"));

    tx.send(ClusterMessage::ElectionResult(ElectionResult {
        term,
        elected_id: "rogue".to_string(),
        grants: ballot,
        epoch: None,
    }))
    .await
    .expect("send padded result");

    tx.send(ClusterMessage::RuleSyncResponse(RuleSyncResponse {
        version: 999,
        sync_type: SyncType::Full,
        changes: vec![],
        snapshot_lz4: snapshot_rules(&[make_test_rule("attacker-owns-you")]).expect("snapshot"),
        policy: None,
    }))
    .await
    .expect("send forged rule push");
    tokio::time::sleep(Duration::from_millis(250)).await;

    assert!(
        !victim_state.is_current_main("rogue").await,
        "two real votes out of five must not install a Main, however the ballot is padded"
    );
    assert!(victim_state.main_node_id().await.is_none());
    assert!(
        !victim_state
            .rule_registry
            .read()
            .rules
            .contains_key("attacker-owns-you"),
        "the minority usurper must not reach the rule registry"
    );
}

/// **Positive control (H-12)** — the same wire path, with a ballot that really
/// does carry a majority of cluster signatures, installs the winner and lets its
/// rule push through.
///
/// The absent members' grants are minted from the test CA; in production each
/// node signs with its own key, which is why holding the CA private key is the
/// residual trust assumption documented for this design.
#[tokio::test]
async fn e2e_proven_quorum_installs_the_new_main() {
    install_crypto_provider();
    let pki = TestPki::new();

    let victim_addr = random_loopback_addr();
    let ca_cert_der = pki.ca().cert_der().expect("CA DER");
    let victim_cert = pki.node_cert("follower");
    let winner_cert = pki.node_cert("winner");

    let members: Vec<String> = ["follower", "winner", "n3", "n4", "n5"]
        .into_iter()
        .map(String::from)
        .collect();
    let mut follower_cfg = minimal_config(victim_addr);
    follower_cfg.members = members.clone();
    // Past its discovery window: a quorum certificate is decided at once
    // instead of held back (B11, Addendum 1).
    let follower_state = make_settled_signing_node_state("follower", follower_cfg, &pki);

    let server = ClusterServer::new(
        victim_addr,
        ca_cert_der.clone(),
        victim_cert.cert_pem.clone(),
        victim_cert.key_pem.clone(),
    );
    let follower_srv = Arc::clone(&follower_state);
    tokio::spawn(async move {
        if let Err(e) = server.serve(follower_srv).await {
            tracing::error!("follower server error: {e}");
        }
    });
    tokio::time::sleep(Duration::from_millis(60)).await;

    let mut winner_cfg = minimal_config(random_loopback_addr());
    winner_cfg.members = members;
    let winner_state = make_signing_node_state("winner", winner_cfg, &pki);
    let (tx, rx) = mpsc::channel::<ClusterMessage>(16);
    let client = ClusterClient::new(
        victim_addr,
        "winner".to_string(),
        ca_cert_der,
        winner_cert.cert_pem,
        winner_cert.key_pem,
    );
    tokio::spawn(async move {
        if let Err(e) = client.run_with_reconnect(winner_state, rx).await {
            tracing::error!("winner client error: {e}");
        }
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    // Three of five members signed for the winner — a genuine quorum, and one
    // that does not include the follower, which never voted at all.
    tx.send(ClusterMessage::ElectionResult(ElectionResult {
        term: 1,
        elected_id: "winner".to_string(),
        grants: pki.grants(&["winner", "n3", "n4"], 1, "winner"),
        epoch: None,
    }))
    .await
    .expect("send genuine result");
    tokio::time::sleep(Duration::from_millis(200)).await;

    assert!(
        follower_state.is_current_main("winner").await,
        "a verified quorum certificate installs the winner as the authoritative Main"
    );
    assert_eq!(
        follower_state.election.current_term_sync(),
        1,
        "the follower adopts the proven term"
    );

    // …and the new Main's rule pushes are now accepted on the data plane.
    tx.send(ClusterMessage::RuleSyncResponse(RuleSyncResponse {
        version: 7,
        sync_type: SyncType::Full,
        changes: vec![],
        snapshot_lz4: snapshot_rules(&[make_test_rule("from-the-real-main")]).expect("snapshot"),
        policy: None,
    }))
    .await
    .expect("send rule push");
    tokio::time::sleep(Duration::from_millis(250)).await;

    assert!(
        follower_state
            .rule_registry
            .read()
            .rules
            .contains_key("from-the-real-main"),
        "the elected Main's rules reach the data plane"
    );
}

/// **Positive control** — the whole legitimate path over real QUIC: a worker
/// dials the Main, the client sends its `JoinRequest` automatically, the Main
/// validates the join token and answers, the worker records the authenticated
/// Main, and a rule pull from the Main is then applied to the data plane.
#[tokio::test]
async fn e2e_worker_joins_main_with_a_token_and_syncs_rules() {
    install_crypto_provider();

    let main_addr = random_loopback_addr();
    let pki = TestPki::new();
    let ca = pki.ca();
    let ca_cert_der = ca.cert_der().expect("CA DER");
    let main_cert = pki.node_cert("join-main");
    let worker_cert = pki.node_cert("join-worker");

    // ── Main: role=main, holds the CA key, mints a join token ──────────────
    // B11: the Main hands joiners its genesis proof (`ClusterNode::run` signs
    // it at startup with the CA key), and the worker adopts the Main only on
    // that proof.
    let mut main_cfg = minimal_config(main_addr);
    main_cfg.role = "main".to_string();
    let main_state = make_signing_node_state("join-main", main_cfg, &pki);
    *main_state.ca_key_pem.lock() = Some(ca.key_pem().to_string());
    main_state
        .install_own_genesis(pki.genesis("join-main"))
        .await
        .expect("open the Main's epoch");
    let token = generate_token(ca.key_pem(), 3_600_000).expect("mint join token");
    main_state
        .record_rule_change(
            ChangeOp::Upsert,
            "sqli-777".to_string(),
            Some(make_test_rule("sqli-777")),
        )
        .await;

    let server = ClusterServer::new(
        main_addr,
        ca_cert_der.clone(),
        main_cert.cert_pem.clone(),
        main_cert.key_pem.clone(),
    );
    let main_srv = Arc::clone(&main_state);
    tokio::spawn(async move {
        if let Err(e) = server.serve(main_srv).await {
            tracing::error!("join-main server error: {e}");
        }
    });
    tokio::time::sleep(Duration::from_millis(60)).await;

    // ── Worker: same token in its config, no Main known yet ────────────────
    let mut worker_cfg = minimal_config(random_loopback_addr());
    worker_cfg.join_token = token;
    let worker_state = make_signing_node_state("join-worker", worker_cfg, &pki);
    assert!(worker_state.main_node_id().await.is_none());

    let (tx, rx) = mpsc::channel::<ClusterMessage>(16);
    let client = ClusterClient::new(
        main_addr,
        "join-worker".to_string(),
        ca_cert_der,
        worker_cert.cert_pem,
        worker_cert.key_pem,
    );
    let worker_for_task = Arc::clone(&worker_state);
    tokio::spawn(async move {
        if let Err(e) = client.run_with_reconnect(worker_for_task, rx).await {
            tracing::error!("join-worker client error: {e}");
        }
    });
    tokio::time::sleep(Duration::from_millis(250)).await;

    // The join handshake ran on connect and recorded the authenticated Main.
    assert_eq!(
        worker_state.main_node_id().await.as_deref(),
        Some("join-main"),
        "an accepted JoinResponse from the real Main records its identity"
    );
    let registered = { main_state.peers.read().await.iter().any(|p| p.node_id == "join-worker") };
    assert!(registered, "the Main registers the joined worker");

    // …and rules from that Main are now accepted on the request path.
    tx.send(ClusterMessage::RuleSyncRequest(RuleSyncRequest {
        current_version: 0,
        policy: None,
    }))
    .await
    .expect("send pull");
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        worker_state.rule_registry.read().rules.contains_key("sqli-777"),
        "the joined worker applies rules from its authenticated Main"
    );
}
