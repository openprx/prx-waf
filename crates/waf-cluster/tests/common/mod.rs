//! Shared cluster-PKI helpers for the integration tests.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use base64::Engine as _;
use parking_lot::Mutex;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls_pki_types::pem::PemObject as _;
use waf_cluster::crypto::{
    ca::CertificateAuthority,
    node_cert::NodeCertificate,
    vote::{ClusterIdentity, EpochId},
};
use waf_cluster::protocol::{ClusterMessage, ElectionResult, GenesisProof, SignedGrant};
use waf_cluster::{ClusterConfig, NodeState, StorageMode};

/// A throwaway cluster PKI: one CA that mints node identities on demand.
///
/// Two `TestPki` instances are two mutually distrusting clusters, which is how
/// the tests build "certificate issued by a CA we do not trust" ballots.
pub struct TestPki {
    ca: CertificateAuthority,
}

impl TestPki {
    /// Generate a fresh cluster CA and install the ring crypto provider.
    pub fn new() -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        Self {
            ca: CertificateAuthority::generate(365).expect("test CA"),
        }
    }

    /// The CA everything under this PKI chains to.
    pub const fn ca(&self) -> &CertificateAuthority {
        &self.ca
    }

    /// Mint a node certificate under this CA.
    pub fn node_cert(&self, node_id: &str) -> NodeCertificate {
        NodeCertificate::generate(node_id, &self.ca, 365).expect("node cert")
    }

    /// Mint a signing identity for `node_id` under this CA.
    pub fn identity(&self, node_id: &str) -> Arc<ClusterIdentity> {
        let cert = self.node_cert(node_id);
        let ca_der = self.ca.cert_der().expect("CA DER");
        Arc::new(ClusterIdentity::new(&cert.cert_pem, &cert.key_pem, &ca_der).expect("cluster identity"))
    }

    /// A single legacy grant: `voter` votes for `candidate` in `term`, with no
    /// cluster epoch.
    pub fn grant(&self, voter: &str, term: u64, candidate: &str) -> SignedGrant {
        self.identity(voter).sign_grant(None, term, candidate)
    }

    /// A whole legacy ballot: every listed voter grants `candidate` its vote in
    /// `term`.
    pub fn grants(&self, voters: &[&str], term: u64, candidate: &str) -> Vec<SignedGrant> {
        voters.iter().map(|v| self.grant(v, term, candidate)).collect()
    }

    /// A cluster epoch minted at `issued_at_ms` (random nonce), so tests can
    /// order epochs by time.
    pub fn epoch(issued_at_ms: u64) -> EpochId {
        EpochId::mint(issued_at_ms).expect("mint epoch")
    }

    /// The genesis proof (epoch certificate) that opens `epoch` with `node_id`
    /// as its Main, signed with this cluster's CA key (B11, Addendum 1).
    pub fn genesis_in(&self, node_id: &str, epoch: &EpochId) -> GenesisProof {
        waf_cluster::crypto::vote::sign_genesis(self.ca.key_pem(), node_id, epoch).expect("genesis proof")
    }

    /// A genesis proof for `node_id` in a fresh epoch minted now. Two calls
    /// give two different epochs: keep the proof to present the same one twice.
    pub fn genesis(&self, node_id: &str) -> GenesisProof {
        self.genesis_in(node_id, &Self::epoch(now_ms()))
    }

    /// A quorum certificate in the epoch `cert` opens: every listed voter
    /// grants `elected` its vote in `term`, signed over that epoch.
    pub fn election_result_in(&self, cert: &GenesisProof, term: u64, elected: &str, voters: &[&str]) -> ElectionResult {
        let epoch = cert.epoch_id().expect("canonical epoch");
        ElectionResult {
            term,
            elected_id: elected.to_string(),
            grants: voters
                .iter()
                .map(|v| self.identity(v).sign_grant(Some(&epoch), term, elected))
                .collect(),
            epoch: Some(cert.clone()),
        }
    }

    /// A quorum certificate as a pre-epoch build signed it: every grant is over
    /// the old `vote-grant/v1` payload (no epoch). Used to show that every
    /// certificate minted before the upgrade is dead (T19).
    pub fn v1_election_result(&self, term: u64, elected: &str, voters: &[&str]) -> ElectionResult {
        let b64 = base64::engine::general_purpose::STANDARD;
        let grants = voters
            .iter()
            .map(|voter| {
                let cert = self.node_cert(voter);
                let key_der = PrivateKeyDer::from_pem_slice(cert.key_pem.as_bytes()).expect("key");
                let key = ring::signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(key_der.secret_der())
                    .expect("ed25519 node key");
                let leaf = CertificateDer::pem_slice_iter(cert.cert_pem.as_bytes())
                    .next()
                    .expect("leaf")
                    .expect("parse leaf");
                let payload = format!("prx-waf/cluster/vote-grant/v1\n{term:016x}\n{elected}");
                SignedGrant {
                    cert_b64: b64.encode(leaf.as_ref()),
                    chain_b64: Vec::new(),
                    signature_b64: b64.encode(key.sign(payload.as_bytes()).as_ref()),
                }
            })
            .collect();
        ElectionResult {
            term,
            elected_id: elected.to_string(),
            grants,
            epoch: None,
        }
    }

    /// A join token bound to `node_id`, minted with this cluster's CA key.
    pub fn join_token(&self, node_id: &str) -> String {
        waf_cluster::crypto::token::generate_token_for_node(self.ca.key_pem(), 3_600_000, node_id).expect("join token")
    }

    /// A legacy `ElectionResult` (no epoch) whose quorum certificate really is
    /// signed by `voters`.
    pub fn election_result(&self, term: u64, elected: &str, voters: &[&str]) -> ElectionResult {
        ElectionResult {
            term,
            elected_id: elected.to_string(),
            grants: self.grants(voters, term, elected),
            epoch: None,
        }
    }
}

/// A grant that is structurally well-formed but cryptographically worthless:
/// a genuine certificate for `voter` paired with a signature from a different
/// key of the same name.
pub fn signature_forgery(pki: &TestPki, voter: &str, term: u64, candidate: &str) -> SignedGrant {
    SignedGrant {
        cert_b64: pki.grant(voter, term, candidate).cert_b64,
        chain_b64: Vec::new(),
        signature_b64: pki.grant(voter, term, candidate).signature_b64,
    }
}

// ─── B11 harness ────────────────────────────────────────────────────────────

/// Read `prxwaf_budget_events_total{subsystem="cluster",limit=<limit>}`.
///
/// Metrics are process-global and tests run in parallel, so callers compare a
/// before/after delta with `>=`.
pub fn cluster_counter(limit: &str) -> u64 {
    let _ = waf_common::metrics::init(&waf_common::metrics::MetricsConfig::default());
    let text = waf_common::metrics::encode()
        .expect("metrics enabled")
        .expect("encode metrics");
    let series = format!("prxwaf_budget_events_total{{subsystem=\"cluster\",limit=\"{limit}\"}} ");
    text.lines()
        .find_map(|line| line.strip_prefix(series.as_str()))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or_default()
}

/// The sockets [`free_addr`] reserved, until a node serves on them.
static RESERVED: LazyLock<Mutex<HashMap<SocketAddr, std::net::UdpSocket>>> = LazyLock::new(Mutex::default);

/// A loopback UDP address reserved for a node of this test process.
///
/// The socket stays bound until [`node_socket`] hands it to the node that
/// serves the address. A port picked by binding and releasing it could be
/// taken by any other socket (another node's client endpoint, another test
/// process) before the node binds it again, and that node would then never
/// serve. An address no node serves stays reserved, and silent, until the
/// process exits.
pub fn free_addr() -> SocketAddr {
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind UDP");
    let addr = sock.local_addr().expect("local_addr");
    RESERVED.lock().insert(addr, sock);
    addr
}

/// The socket a node serves `addr` on: the one [`free_addr`] reserved, or, for
/// a node restarted on the address its stopped predecessor held, the address
/// bound again once the predecessor has released it.
pub fn node_socket(addr: SocketAddr) -> std::net::UdpSocket {
    let reserved = RESERVED.lock().remove(&addr);
    if let Some(sock) = reserved {
        return sock;
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let bound = std::net::UdpSocket::bind(addr);
        if bound.is_ok() || std::time::Instant::now() >= deadline {
            return bound.expect("the address of a restarted node is released by its predecessor");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Wall-clock Unix milliseconds, as the cluster uses them.
pub fn now_ms() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_millis(),
    )
    .expect("ms fit u64")
}

/// A cluster config for the in-process harness (default election timings:
/// 50 ms heartbeats, 150-300 ms election timeouts).
pub fn node_config(
    node_id: &str,
    listen: SocketAddr,
    role: &str,
    members: &[&str],
    seeds: Vec<String>,
    join_token: String,
) -> ClusterConfig {
    let mut cfg = ClusterConfig {
        enabled: true,
        node_id: node_id.to_string(),
        role: role.to_string(),
        listen_addr: listen.to_string(),
        seeds,
        join_token,
        members: members.iter().map(|m| (*m).to_string()).collect(),
        ..ClusterConfig::default()
    };
    cfg.crypto.auto_generate = false;
    cfg
}

/// Poll `check` every 50 ms until it holds or `timeout` passes.
pub async fn wait_until<F, Fut>(timeout: Duration, mut check: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if check().await {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A cluster node running every service (`run_with_socket`) in its own
/// tokio runtime, so a test can stop it the way a crash would: every task and
/// socket of the node goes away at once, without a goodbye on the wire.
pub struct LiveNode {
    pub state: Arc<NodeState>,
    pub addr: SocketAddr,
    runtime: Option<tokio::runtime::Runtime>,
}

impl LiveNode {
    /// Build the node state from `config` (started now) and run it.
    pub fn start(pki: &TestPki, config: ClusterConfig) -> Self {
        let state = Arc::new(NodeState::new(config, StorageMode::Full).expect("NodeState::new"));
        Self::start_with_state(pki, state)
    }

    /// Run an existing node state. A configured Main is given the CA key, as
    /// `ClusterNode::run` would load it, so it signs its genesis proof and
    /// validates join tokens.
    pub fn start_with_state(pki: &TestPki, state: Arc<NodeState>) -> Self {
        let addr: SocketAddr = state.config.listen_addr.parse().expect("listen addr");
        let socket = node_socket(addr);
        if state.config.role == "main" {
            *state.ca_key_pem.lock() = Some(pki.ca().key_pem().to_string());
        }
        let cert = pki.node_cert(&state.node_id);
        let ca_der = pki.ca().cert_der().expect("CA DER");
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("node runtime");
        let run_state = Arc::clone(&state);
        runtime.spawn(async move {
            if let Err(e) = waf_cluster::run_with_socket(run_state, socket, ca_der, cert).await {
                tracing::error!("live node stopped: {e}");
            }
        });
        Self {
            state,
            addr,
            runtime: Some(runtime),
        }
    }

    /// Stop every task and socket of the node at once.
    pub fn stop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

impl Drop for LiveNode {
    fn drop(&mut self) {
        self.stop();
    }
}

/// A UDP relay in front of one node's server, used to cut and heal a link.
pub struct UdpProxy {
    pub addr: SocketAddr,
    cut: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl UdpProxy {
    /// Relay datagrams between one dialler and `target`.
    pub async fn start(target: SocketAddr) -> Self {
        let front = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind proxy");
        let back = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind proxy upstream");
        let addr = front.local_addr().expect("proxy addr");
        let cut = Arc::new(AtomicBool::new(false));
        let cut_task = Arc::clone(&cut);
        let task = tokio::spawn(async move {
            let mut client: Option<SocketAddr> = None;
            let mut up = vec![0u8; 65_536];
            let mut down = vec![0u8; 65_536];
            loop {
                tokio::select! {
                    r = front.recv_from(&mut up) => {
                        let Ok((n, from)) = r else { continue };
                        client = Some(from);
                        if !cut_task.load(Ordering::SeqCst) {
                            let _ = back.send_to(&up[..n], target).await;
                        }
                    }
                    r = back.recv_from(&mut down) => {
                        let Ok((n, _)) = r else { continue };
                        if let Some(c) = client
                            && !cut_task.load(Ordering::SeqCst)
                        {
                            let _ = front.send_to(&down[..n], c).await;
                        }
                    }
                }
            }
        });
        Self { addr, cut, task }
    }

    /// Drop (`true`) or relay (`false`) every datagram, both ways.
    pub fn set_cut(&self, cut: bool) {
        self.cut.store(cut, Ordering::SeqCst);
    }
}

impl Drop for UdpProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// What a [`RogueServer`] does with a received frame.
pub enum RogueReply {
    /// Write these frames back on the stream.
    Send(Vec<ClusterMessage>),
    /// Write these frames, then close the connection.
    SendAndClose(Vec<ClusterMessage>),
}

/// `(connection index, received frame) -> reply`.
pub type RogueScript = Arc<dyn Fn(usize, &ClusterMessage) -> RogueReply + Send + Sync>;

/// A scripted cluster member: a QUIC server with a valid certificate under the
/// cluster CA that answers frames as told instead of following the protocol.
pub struct RogueServer {
    pub addr: SocketAddr,
    /// Every frame received, in order, with the connection it arrived on.
    pub received: Arc<Mutex<Vec<(usize, ClusterMessage)>>>,
    /// Connections accepted so far.
    pub connections: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl RogueServer {
    /// Serve as `node_id`, offering `alpn` (for example only `prx-cluster/1`).
    /// Must be called inside a tokio runtime.
    pub fn start(pki: &TestPki, node_id: &str, alpn: &[&[u8]], script: RogueScript) -> Self {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(pki.ca().cert_der().expect("CA DER")).expect("root");
        let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
            .build()
            .expect("client verifier");
        let cert = pki.node_cert(node_id);
        let certs = CertificateDer::pem_slice_iter(cert.cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .expect("cert chain");
        let key = PrivateKeyDer::from_pem_slice(cert.key_pem.as_bytes()).expect("key");
        let mut tls = rustls::ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .expect("server TLS");
        tls.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        let quic = quinn::crypto::rustls::QuicServerConfig::try_from(tls).expect("QUIC TLS");
        let endpoint = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(quic)),
            "127.0.0.1:0".parse().expect("addr"),
        )
        .expect("rogue endpoint");
        let addr = endpoint.local_addr().expect("rogue addr");
        let received = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let (rx_log, conn_count) = (Arc::clone(&received), Arc::clone(&connections));
        let task = tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let Ok(conn) = incoming.await else { continue };
                let index = conn_count.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(serve_rogue_connection(
                    conn,
                    index,
                    Arc::clone(&rx_log),
                    Arc::clone(&script),
                ));
            }
        });
        Self {
            addr,
            received,
            connections,
            task,
        }
    }

    /// The frames received so far.
    pub fn frames(&self) -> Vec<(usize, ClusterMessage)> {
        self.received.lock().clone()
    }
}

/// One rogue connection: answer every frame on the first stream as scripted.
async fn serve_rogue_connection(
    conn: quinn::Connection,
    index: usize,
    log: Arc<Mutex<Vec<(usize, ClusterMessage)>>>,
    script: RogueScript,
) {
    let Ok((mut send, mut recv)) = conn.accept_bi().await else {
        return;
    };
    while let Ok(msg) = waf_cluster::transport::frame::read_frame::<ClusterMessage, _>(&mut recv).await {
        log.lock().push((index, msg.clone()));
        let (frames, close) = match script(index, &msg) {
            RogueReply::Send(frames) => (frames, false),
            RogueReply::SendAndClose(frames) => (frames, true),
        };
        for frame in &frames {
            if waf_cluster::transport::frame::write_frame(&mut send, frame)
                .await
                .is_err()
            {
                return;
            }
        }
        if close {
            tokio::time::sleep(Duration::from_millis(300)).await;
            conn.close(quinn::VarInt::from_u32(0), b"rogue done");
            return;
        }
    }
}

impl Drop for RogueServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A `tracing` subscriber that records every event's level and message.
///
/// Install it for one thread with `tracing::subscriber::with_default`, or
/// process-wide with [`global_log`].
#[derive(Clone, Default)]
pub struct LogCapture {
    events: Arc<Mutex<Vec<(tracing::Level, String)>>>,
}

impl LogCapture {
    /// `true` when an event at `level` whose message contains `needle` was seen.
    pub fn contains(&self, level: tracing::Level, needle: &str) -> bool {
        self.events
            .lock()
            .iter()
            .any(|(l, m)| *l == level && m.contains(needle))
    }

    /// Number of events at `level`.
    pub fn count(&self, level: tracing::Level) -> usize {
        self.events.lock().iter().filter(|(l, _)| *l == level).count()
    }
}

impl tracing::Subscriber for LogCapture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        struct Message(String);
        impl tracing::field::Visit for Message {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    self.0 = format!("{value:?}");
                }
            }
        }
        let mut message = Message(String::new());
        event.record(&mut message);
        self.events.lock().push((*event.metadata().level(), message.0));
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// The process-wide [`LogCapture`], installed on first use.
pub fn global_log() -> LogCapture {
    static GLOBAL: std::sync::OnceLock<LogCapture> = std::sync::OnceLock::new();
    GLOBAL
        .get_or_init(|| {
            let capture = LogCapture::default();
            let _ = tracing::subscriber::set_global_default(capture.clone());
            capture
        })
        .clone()
}
