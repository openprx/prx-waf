//! B08: sites with their backend pools and TLS certificates published on the
//! cluster Main reach a worker's live site table and its TLS certificate
//! index, over a real two-node cluster (loopback QUIC, mTLS), and a delete on
//! the Main takes them off the worker. No database: the worker's applier is
//! the one the daemon installs, minus the engine.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use gateway::HostRouter;
use gateway::cert_index::{CertReloader, CertSources, CertStore};
use waf_api::cluster_policy::ClusterPolicyApplier;
use waf_api::sites::SiteRuntime;
use waf_cluster::crypto::ca::CertificateAuthority;
use waf_cluster::crypto::node_cert::NodeCertificate;
use waf_cluster::{ClusterConfig, NodeState, StorageMode};
use waf_common::{BackendConfig, HostConfig};
use waf_engine::PolicyKind;
use waf_engine::cluster_policy::{certificate_to_rule, site_to_rule};
use waf_storage::models::Certificate;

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

fn tls_material(name: &str) -> (String, String) {
    let key = rcgen::KeyPair::generate().expect("key");
    let params = rcgen::CertificateParams::new(vec![name.to_owned()]).expect("params");
    let cert = params.self_signed(&key).expect("self-signed");
    (cert.pem(), key.serialize_pem())
}

fn certificate_row(name: &str) -> Certificate {
    let (cert_pem, key_pem) = tls_material(name);
    Certificate {
        id: uuid::Uuid::new_v4(),
        host_code: "site-1".to_owned(),
        domain: name.to_owned(),
        cert_pem: Some(cert_pem),
        key_pem: Some(key_pem),
        chain_pem: None,
        issuer: None,
        subject: None,
        not_before: None,
        not_after: None,
        auto_renew: false,
        acme_account: None,
        status: "active".to_owned(),
        error_msg: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    }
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
async fn sites_and_certificates_reach_the_worker() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let ca = CertificateAuthority::generate(30).expect("CA");
    let ((main_socket, main_addr), (worker_socket, worker_addr)) = (node_socket(), node_socket());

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

    // The worker's live site table and certificate index, as the daemon builds
    // them, with nothing of its own.
    let sites = Arc::new(SiteRuntime::with_health_interval(
        Arc::new(HostRouter::new()),
        Duration::from_secs(3600),
    ));
    let certs = CertReloader::new(
        CertStore::new(),
        CertSources {
            proxy_files: (None, None),
            http3_files: (None, None),
            router: Some(Arc::clone(sites.router())),
            db: None,
        },
        30,
    );
    worker.attach_rule_reloader(Arc::new(ClusterPolicyApplier::new(
        None,
        Arc::clone(&worker.rule_registry),
        Arc::clone(&sites),
        Some(Arc::clone(&certs)),
    )));

    run(&main, &ca, main_socket);
    run(&worker, &ca, worker_socket);

    let site = HostConfig {
        code: "site-1".to_owned(),
        host: "shop.test".to_owned(),
        port: 443,
        remote_host: "127.0.0.1".to_owned(),
        remote_port: 9,
        is_enable_load_balance: true,
        backends: vec![
            BackendConfig {
                host: "127.0.0.1".to_owned(),
                port: 18_001,
                weight: 1,
            },
            BackendConfig {
                host: "127.0.0.1".to_owned(),
                port: 18_002,
                weight: 1,
            },
        ],
        ..HostConfig::default()
    };
    let cert = certificate_row("shop.test");
    main.replace_policy_kind(PolicyKind::Sites, vec![site_to_rule(&site).expect("site")])
        .await;
    main.replace_policy_kind(
        PolicyKind::Certificates,
        vec![certificate_to_rule(&cert).expect("active certificate")],
    )
    .await;

    let source = format!("cluster:{}", cert.id);
    let arrived = wait_until(|| {
        let served = certs
            .store()
            .snapshot()
            .select(Some("shop.test"))
            .is_some_and(|c| c.id == source);
        served
            && sites.router().resolve("shop.test:443").is_some()
            && sites.pools().get("site-1").is_some_and(|p| p.all_backends().len() == 2)
    })
    .await;
    assert!(
        arrived,
        "the worker serves the Main's certificate for shop.test and routes the site to its two-member pool"
    );

    // Deleted on the Main: gone from the worker.
    main.replace_policy_kind(PolicyKind::Certificates, Vec::new()).await;
    main.replace_policy_kind(PolicyKind::Sites, Vec::new()).await;
    let removed = wait_until(|| {
        certs.store().snapshot().select(Some("shop.test")).is_none()
            && sites.router().resolve("shop.test:443").is_none()
            && sites.pools().get("site-1").is_none()
    })
    .await;
    assert!(
        removed,
        "a delete on the Main takes the certificate and the site off the worker"
    );
}
