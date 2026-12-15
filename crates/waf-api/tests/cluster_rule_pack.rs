//! B03: a CRS rule pack approved on the cluster Main reaches a worker over a
//! real two-node cluster (loopback QUIC, mTLS), and the worker verifies the
//! signature with its own trusted keys before it runs the pack: a pack
//! signed by a key the worker does not trust, or whose files do not hash to
//! the announced digest, is refused and the worker keeps its own pack.
//!
//! No database. The signing key is made at test time; temporary directories
//! come from `std::env::temp_dir()`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ed25519_dalek::{Signer as _, SigningKey};
use gateway::HostRouter;
use sha2::{Digest as _, Sha256};
use waf_api::cluster_policy::ClusterPolicyApplier;
use waf_api::sites::SiteRuntime;
use waf_cluster::crypto::ca::CertificateAuthority;
use waf_cluster::crypto::node_cert::NodeCertificate;
use waf_cluster::{ClusterConfig, NodeState, StorageMode};
use waf_common::config::OwaspConfig;
use waf_common::rule_packs::RulePacksConfig;
use waf_common::{HostConfig, RequestCtx, WafAction};
use waf_engine::cluster_policy::{SyncedRulePack, rule_pack_rules};
use waf_engine::rule_pack::RulePackManager;
use waf_engine::rule_pack::archive::{PackFiles, write_tar};
use waf_engine::{PolicyKind, RuleReloader, WafEngine, WafEngineConfig};
use waf_storage::Database;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("prx-waf-b03-{tag}-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A loopback UDP socket for one node to serve on, with its address.
///
/// The test holds the socket from the moment its port is chosen until the node
/// serves on it: a port picked by binding and releasing it can be taken by any
/// other socket before the node binds it again, and that node then never
/// serves (a Main that never serves leaves the worker nothing to pull from).
fn node_socket() -> (std::net::UdpSocket, SocketAddr) {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let addr = socket.local_addr().expect("addr");
    (socket, addr)
}

fn config(id: &str, role: &str, listen: SocketAddr, seeds: Vec<String>, token: String) -> ClusterConfig {
    let mut cfg = ClusterConfig {
        enabled: true,
        node_id: id.to_owned(),
        role: role.to_owned(),
        listen_addr: listen.to_string(),
        seeds,
        join_token: token,
        members: vec!["m".to_owned(), "w".to_owned()],
        ..ClusterConfig::default()
    };
    cfg.crypto.auto_generate = false;
    cfg.sync.policy_pull_interval_ms = 200;
    cfg
}

fn run(state: &Arc<NodeState>, ca: &CertificateAuthority, socket: std::net::UdpSocket) {
    let cert = NodeCertificate::generate(&state.node_id, ca, 30).expect("node cert");
    let ca_der = ca.cert_der().expect("CA DER");
    let state = Arc::clone(state);
    tokio::spawn(async move {
        if let Err(e) = waf_cluster::run_with_socket(state, socket, ca_der, cert).await {
            tracing::error!("node stopped: {e}");
        }
    });
}

fn rule(id: &str, needle: &str) -> String {
    format!(
        "rules:\n  - id: \"{id}\"\n    name: \"{id}\"\n    category: \"test\"\n    severity: critical\n    \
         paranoia: 1\n    field: path\n    operator: contains\n    value: \"{needle}\"\n    action: block\n"
    )
}

fn manifest(name: &str, files: &[(&str, &str)]) -> String {
    let mut text = format!(
        "name = \"{name}\"\nversion = \"1.0\"\nupstream = \"test\"\ndeclared = 1\nrequest_rules = 1\nresponse_rules = 0\n"
    );
    for (path, body) in files {
        let _ = write!(
            text,
            "\n[[files]]\npath = \"{path}\"\nsha256 = \"{}\"\n",
            hex::encode(Sha256::digest(body.as_bytes()))
        );
    }
    text
}

/// The files of a pack of `files`, signed by `key`.
fn signed(name: &str, files: &[(&str, &str)], key: &SigningKey) -> PackFiles {
    let manifest = manifest(name, files);
    let mut all = PackFiles::new();
    for (path, body) in files {
        all.insert((*path).to_owned(), body.as_bytes().to_vec());
    }
    let signature = key.sign(manifest.as_bytes());
    all.insert(
        "pack.toml.sig".to_owned(),
        hex::encode(signature.to_bytes()).into_bytes(),
    );
    all.insert("pack.toml".to_owned(), manifest.into_bytes());
    all
}

fn engine(base: &Path) -> Arc<WafEngine> {
    std::fs::write(base.join("base.yaml"), rule("BASE-1", "/blocked-by-base")).expect("base rule");
    std::fs::write(base.join("pack.toml"), manifest("base", &[])).expect("base manifest");
    Arc::new(WafEngine::new(
        Arc::new(Database::connect_lazy_for_tests().expect("lazy db")),
        WafEngineConfig {
            owasp: OwaspConfig {
                rules_dir: Some(base.to_path_buf()),
                ..OwaspConfig::default()
            },
            ..WafEngineConfig::default()
        },
    ))
}

fn manager(store: &Path, key: &SigningKey) -> Arc<RulePackManager> {
    let config = RulePacksConfig {
        store_dir: Some(store.to_path_buf()),
        trusted_keys: vec![hex::encode(key.verifying_key().to_bytes())],
        ..RulePacksConfig::default()
    };
    Arc::new(RulePackManager::open(&config).expect("open").expect("enabled"))
}

async fn blocked(engine: &WafEngine, path: &str, n: u8) -> bool {
    let mut host = HostConfig {
        code: "h1".into(),
        host: "shop.test".into(),
        guard_status: true,
        ..HostConfig::default()
    };
    let defense = &mut host.defense_config;
    defense.bot = false;
    defense.sqli = false;
    defense.xss = false;
    defense.scan = false;
    defense.rce = false;
    defense.sensitive = false;
    defense.dir_traversal = false;
    defense.cc = false;
    defense.owasp_set = true;
    let mut headers = HashMap::new();
    headers.insert("user-agent".to_owned(), "Mozilla/5.0 (cluster-rule-pack)".to_owned());
    let mut ctx = RequestCtx {
        req_id: format!("r-{n}"),
        client_ip: IpAddr::V4(Ipv4Addr::new(198, 18, 0, n)),
        client_port: 40000,
        method: "GET".to_owned(),
        host: "shop.test".to_owned(),
        port: 80,
        path: path.to_owned(),
        query: String::new(),
        headers,
        body_preview: Bytes::new(),
        content_length: 0,
        is_tls: false,
        host_config: Arc::new(host),
        geo: None,
    };
    !matches!(engine.inspect(&mut ctx).await.action, WafAction::Allow)
}

/// Print the cluster's log with a failure: the harness captures it and shows it
/// only when the test fails.
fn show_logs_on_failure() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(
            "waf_cluster=debug,waf_api=info,waf_engine=info,cluster_rule_pack=debug",
        ))
        .with_ansi(false)
        .with_test_writer()
        .try_init();
}

async fn wait_until<F: FnMut() -> bool>(mut check: F) -> bool {
    for _ in 0..200 {
        if check() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_worker_verifies_and_runs_the_mains_rule_pack() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    show_logs_on_failure();
    let ca = CertificateAuthority::generate(30).expect("CA");
    let ((main_socket, main_addr), (worker_socket, worker_addr)) = (node_socket(), node_socket());
    let key = SigningKey::generate(&mut rand::rngs::OsRng);

    let main = Arc::new(
        NodeState::new(
            config("m", "main", main_addr, vec![format!("w@{worker_addr}")], String::new()),
            StorageMode::Full,
        )
        .expect("main state"),
    );
    *main.ca_key_pem.lock() = Some(ca.key_pem().to_owned());
    let token = waf_cluster::crypto::token::generate_token_for_node(ca.key_pem(), 3_600_000, "w").expect("token");
    let worker = Arc::new(
        NodeState::new(
            config("w", "worker", worker_addr, vec![format!("m@{main_addr}")], token),
            StorageMode::Full,
        )
        .expect("worker state"),
    );

    // The Main's engine and pack store.
    let (main_base, main_store) = (TempDir::new("main-base"), TempDir::new("main-store"));
    let main_engine = engine(&main_base.0);
    let main_packs = manager(&main_store.0, &key);

    // The worker's engine reads the replicated registry, with a pack store of
    // its own that trusts the same key.
    let (worker_base, worker_store) = (TempDir::new("worker-base"), TempDir::new("worker-store"));
    let worker_engine = engine(&worker_base.0);
    worker_engine.set_rule_pack_manager(manager(&worker_store.0, &key));
    worker_engine.attach_synced_registry(Arc::clone(&worker.rule_registry));
    let sites = Arc::new(SiteRuntime::with_health_interval(
        Arc::new(HostRouter::new()),
        Duration::from_secs(3600),
    ));
    worker.attach_rule_reloader(Arc::new(ClusterPolicyApplier::new(
        Some(Arc::clone(&worker_engine) as Arc<dyn RuleReloader>),
        Arc::clone(&worker.rule_registry),
        sites,
        None,
    )));

    run(&main, &ca, main_socket);
    run(&worker, &ca, worker_socket);
    let base_digest = worker_engine.crs_active().digest.clone();
    assert!(blocked(&worker_engine, "/blocked-by-base", 1).await);

    // 1. A pack signed by a key the worker does not trust: refused.
    let stranger = SigningKey::generate(&mut rand::rngs::OsRng);
    let forged_files = signed("forged", &[("t.yaml", &rule("F-1", "/blocked-by-forged"))], &stranger);
    let forged = SyncedRulePack {
        digest: Some(format!("sha256:{}", "ab".repeat(32))),
        files: forged_files,
        split: None,
    };
    main.replace_policy_kind(PolicyKind::RulePack, rule_pack_rules(&forged, None).expect("encode"))
        .await;
    let delivered = wait_until(|| worker.rule_registry.read().get("cluster-rule-pack:active").is_some()).await;
    assert!(delivered, "the worker receives the rule pack entry");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        worker_engine.crs_active().digest,
        base_digest,
        "an untrusted pack is not run"
    );
    assert!(!blocked(&worker_engine, "/blocked-by-forged", 2).await);

    // 2. A trusted pack whose files do not hash to the announced digest.
    let trusted_files = signed("real", &[("t.yaml", &rule("T-1", "/blocked-by-pack"))], &key);
    let mismatched = SyncedRulePack {
        digest: Some(format!("sha256:{}", "cd".repeat(32))),
        files: trusted_files,
        split: None,
    };
    main.replace_policy_kind(
        PolicyKind::RulePack,
        rule_pack_rules(&mismatched, None).expect("encode"),
    )
    .await;
    let delivered = wait_until(|| {
        worker
            .rule_registry
            .read()
            .get("cluster-rule-pack:active")
            .is_some_and(|r| r.name.contains("cdcd"))
    })
    .await;
    assert!(delivered, "the second entry arrives");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        worker_engine.crs_active().digest,
        base_digest,
        "a digest mismatch is not run"
    );

    // 3. The pack the Main installed and approved, published as the daemon
    //    publishes it: verified on the worker and in force there.
    let archive = write_tar(&signed("real", &[("t.yaml", &rule("T-1", "/blocked-by-pack"))], &key)).expect("tar");
    let staged = main_packs
        .stage_archive(&main_engine, &archive, "upload", "ops")
        .await
        .expect("staged on the Main");
    main_packs
        .approve(&main_engine, &staged.pack.digest, "ops")
        .await
        .expect("approved on the Main");
    let (active, canary) = main_packs.cluster_state().await.expect("cluster state");
    main.replace_policy_kind(
        PolicyKind::RulePack,
        rule_pack_rules(&active, canary.as_ref()).expect("encode"),
    )
    .await;
    let want = Some(staged.pack.digest.clone());
    let adopted = wait_until(|| worker_engine.crs_active().digest == want).await;
    assert!(adopted, "the worker runs the Main's approved pack");
    assert!(blocked(&worker_engine, "/blocked-by-pack", 3).await);
    assert!(!blocked(&worker_engine, "/blocked-by-base", 4).await);
}
