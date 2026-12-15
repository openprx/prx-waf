pub mod cluster_forward;
pub mod crypto;
pub mod discovery;
pub mod election;
pub mod health;
pub mod node;
pub mod protocol;
pub mod sync;
#[cfg(test)]
mod test_support;
pub mod transport;

pub use cluster_forward::PendingForwards;
pub use node::{NodeState, PeerInfo, PolicyChange, RollbackOutcome, StorageMode};
pub use protocol::{ChangeOp, ClusterMessage};
pub use sync::policy::{HistoryEntry, PolicyHistoryStore, PolicySource, PolicyStatus};
pub use sync::{ApiForwardHandler, NoopRuleReloader};
pub use waf_common::config::{ClusterConfig, NodeRole};
pub use waf_engine::RuleReloader;

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use rustls::pki_types::CertificateDer;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::crypto::ca::CertificateAuthority;
use crate::crypto::node_cert::NodeCertificate;
use crate::discovery::{SeedSpec, parse_seed};
use crate::election::run_election_loop;
use crate::health::{run_heartbeat_broadcast, run_peer_eviction};
use crate::transport::client::ClusterClient;
use crate::transport::server::ClusterServer;

/// Top-level cluster node handle.
///
/// Create with [`ClusterNode::new`] and then call [`ClusterNode::run`] inside a
/// dedicated tokio runtime (usually a background `std::thread`).
pub struct ClusterNode {
    config: ClusterConfig,
    /// Data-plane rule reloader attached by the cluster↔engine wiring. When set,
    /// applied rule syncs notify the running `WafEngine`.
    rule_reloader: Option<Arc<dyn RuleReloader>>,
    /// Handler that executes forwarded API writes on the main node.
    api_forward_handler: Option<Arc<dyn ApiForwardHandler>>,
    /// Externally-constructed node state shared with the API layer / data plane.
    /// When `None`, [`ClusterNode::run`] builds its own (backward-compatible).
    node_state: Option<Arc<NodeState>>,
}

impl ClusterNode {
    /// Create a cluster node from configuration.
    pub fn new(config: ClusterConfig) -> Result<Self> {
        Ok(Self {
            config,
            rule_reloader: None,
            api_forward_handler: None,
            node_state: None,
        })
    }

    /// Attach a pre-built [`NodeState`] to run on.
    ///
    /// This lets the caller (`main.rs`) share the same `Arc<NodeState>` with the
    /// management API (`AppState.cluster_state`) and the data-plane engine (so
    /// admin writes can broadcast and synced rules can be consumed) instead of
    /// the node building a private state only it can see.
    #[must_use]
    pub fn with_node_state(mut self, node_state: Arc<NodeState>) -> Self {
        self.node_state = Some(node_state);
        self
    }

    /// Attach the data-plane rule reloader (the running `WafEngine`).
    ///
    /// Applied rule syncs land in the shared rule registry and then invoke this
    /// hook so the engine refreshes. Without it, syncs still update the registry
    /// but the engine is not notified.
    #[must_use]
    pub fn with_rule_reloader(mut self, reloader: Arc<dyn RuleReloader>) -> Self {
        self.rule_reloader = Some(reloader);
        self
    }

    /// Attach the handler that executes forwarded API writes on the main node.
    #[must_use]
    pub fn with_api_forward_handler(mut self, handler: Arc<dyn ApiForwardHandler>) -> Self {
        self.api_forward_handler = Some(handler);
        self
    }

    /// Start the cluster node: generate or load certificates, launch QUIC server,
    /// dial seed peers, and run the heartbeat and election loops.
    ///
    /// This function does not return under normal operation.
    pub async fn run(self) -> Result<()> {
        // M-17: refuse an unworkable crypto topology up front rather than
        // failing every mTLS handshake at runtime.
        validate_crypto_topology(&self.config)?;

        let listen_addr: SocketAddr = self.config.listen_addr.parse().context("invalid cluster listen_addr")?;

        // ── NodeState (resolves node_id before cert generation) ──────────────

        // Prefer the externally-shared node state (wired into the API + engine by
        // `main.rs`); otherwise build a private one for backward compatibility.
        let node_state = match self.node_state.clone() {
            Some(state) => state,
            None => Arc::new(
                NodeState::new(self.config.clone(), StorageMode::Full)
                    .context("failed to initialise cluster node state")?,
            ),
        };

        // ── Data-plane sync hooks (cluster↔engine wiring) ────────────────────
        if let Some(reloader) = &self.rule_reloader {
            node_state.attach_rule_reloader(Arc::clone(reloader));
        }
        if let Some(handler) = &self.api_forward_handler {
            node_state.attach_api_forward_handler(Arc::clone(handler));
        }

        // ── Certificate setup ─────────────────────────────────────────────────

        let (ca_cert_der, node_cert) = if self.config.crypto.auto_generate {
            // Generate fresh CA and node certificate in-memory.
            let ca = CertificateAuthority::generate(self.config.crypto.ca_validity_days)
                .context("failed to generate cluster CA")?;
            let ca_cert_der = ca.cert_der().context("failed to DER-encode cluster CA")?;

            // Store CA private key in node state for replication to workers at join time.
            *node_state.ca_key_pem.lock() = Some(ca.key_pem().to_string());

            let node_cert = NodeCertificate::generate(&node_state.node_id, &ca, self.config.crypto.node_validity_days)
                .context("failed to generate node certificate")?;

            (ca_cert_der, node_cert)
        } else {
            // Load certificates from files (auto_generate = false).
            // This is the production path used with docker-compose or pre-provisioned certs.
            let ca_cert_path = &self.config.crypto.ca_cert;
            let ca_cert_pem = std::fs::read_to_string(ca_cert_path)
                .with_context(|| format!("failed to read CA cert from '{ca_cert_path}'"))?;
            let ca = CertificateAuthority::from_cert_pem(ca_cert_pem);
            let ca_cert_der = ca.cert_der().context("failed to DER-encode CA cert")?;

            // CA key is optional — only the main node has it. A CA key that
            // exists but is readable by group or others is fatal (B11, MF-15);
            // a missing or unreadable one stays a warning.
            let ca_key_path = &self.config.crypto.ca_key;
            if !ca_key_path.is_empty() {
                match read_private_file(ca_key_path)? {
                    Ok(key_pem) => *node_state.ca_key_pem.lock() = Some(key_pem),
                    Err(e) => warn!(path = %ca_key_path, "CA key file not readable: {e:#}"),
                }
            }

            let node_cert_path = &self.config.crypto.node_cert;
            let node_cert_pem = std::fs::read_to_string(node_cert_path)
                .with_context(|| format!("failed to read node cert from '{node_cert_path}'"))?;
            let node_key_path = &self.config.crypto.node_key;
            let node_key_pem = read_private_file(node_key_path)?
                .with_context(|| format!("failed to read node key from '{node_key_path}'"))?;
            let node_cert = NodeCertificate::from_pem(node_cert_pem, node_key_pem);

            (ca_cert_der, node_cert)
        };

        run_with_certificates(node_state, listen_addr, ca_cert_der, node_cert).await
    }
}

/// Run every cluster service for `node_state` with its certificate material
/// already in hand: the QUIC server, the seed clients and the heartbeat,
/// eviction, re-join, election and sync loops.
///
/// [`ClusterNode::run`] calls this after generating or loading certificates;
/// tests and embedders with in-memory material call it directly. A CA private
/// key, when this node holds one, must already be in `node_state.ca_key_pem`.
///
/// This function performs **no key-file check**: it never sees a file. An
/// embedder that reads the node key or the CA key from disk must refuse a file
/// that group or others can access itself, as [`ClusterNode::run`] does (B11,
/// MF-15).
///
/// This function does not return under normal operation.
///
/// # Errors
///
/// Returns an error when the cluster topology is invalid, when the signing
/// identity cannot be built from the certificate, or when the server fails.
pub async fn run_with_certificates(
    node_state: Arc<NodeState>,
    listen_addr: SocketAddr,
    ca_cert_der: CertificateDer<'static>,
    node_cert: NodeCertificate,
) -> Result<()> {
    run_services(node_state, Listener::Addr(listen_addr), ca_cert_der, node_cert).await
}

/// [`run_with_certificates`] with the QUIC server on a UDP socket the caller
/// has already bound; the node listens on the socket's address.
///
/// A caller that must hold its port from the moment it is chosen uses this:
/// an in-process cluster picks every node's address before it builds the
/// nodes, because each node's seeds name the others. A port picked by binding
/// and releasing it can be taken by any other socket before the node binds it
/// again, and that node then never serves.
///
/// # Errors
///
/// As [`run_with_certificates`], and when the socket's address cannot be read.
pub async fn run_with_socket(
    node_state: Arc<NodeState>,
    socket: std::net::UdpSocket,
    ca_cert_der: CertificateDer<'static>,
    node_cert: NodeCertificate,
) -> Result<()> {
    run_services(node_state, Listener::Socket(socket), ca_cert_der, node_cert).await
}

/// Where the cluster QUIC server listens.
enum Listener {
    /// Bound by the server when it starts.
    Addr(SocketAddr),
    /// Already bound by the caller.
    Socket(std::net::UdpSocket),
}

/// The body of [`run_with_certificates`] and [`run_with_socket`].
async fn run_services(
    node_state: Arc<NodeState>,
    listener: Listener,
    ca_cert_der: CertificateDer<'static>,
    node_cert: NodeCertificate,
) -> Result<()> {
    let listen_addr = match &listener {
        Listener::Addr(addr) => *addr,
        Listener::Socket(socket) => socket
            .local_addr()
            .context("failed to read the address of the cluster socket")?,
    };
    validate_cluster_topology(&node_state.config, &node_state.node_id)?;

    // ── Election signing identity (H-12) ─────────────────────────────────
    // Built from the same certificate material the QUIC transport presents,
    // so a signed vote grant and an mTLS connection prove the same node.
    // Fail fast: without it this node can neither win nor accept an
    // election, which is far harder to diagnose at 03:00 than a startup
    // error naming the broken certificate.
    let identity = crate::crypto::vote::ClusterIdentity::new(&node_cert.cert_pem, &node_cert.key_pem, &ca_cert_der)
        .context("failed to build the cluster election signing identity from the node certificate")?;
    node_state.attach_cluster_identity(Arc::new(identity));

    attach_genesis_proof(&node_state).await;
    // B08: the configured Main publishes its policy, with a new session, as it
    // starts (an elected Main does so on its election win).
    if node_state.current_role().await == NodeRole::Main {
        node_state.begin_policy_tenure().await;
    }

    info!(
        node_id = %node_state.node_id,
        listen = %listen_addr,
        "Cluster node starting"
    );

    // ── Dial seed peers ──────────────────────────────────────────────────

    let seeds = parsed_seeds(&node_state.config)?;
    warn_about_mesh_gaps(&node_state.config, &node_state.node_id, &seeds);

    for seed in seeds {
        if seed.expected_id.as_deref() == Some(node_state.node_id.as_str()) {
            debug!(seed = %seed.addr, "Skipping a seed pinned to this node itself");
            continue;
        }
        // Resolve hostname+port to SocketAddr (supports DNS names used in docker etc.)
        let Some(seed_addr) = resolve_seed_addr(&seed.addr).await else {
            continue;
        };

        if seed_addr == listen_addr {
            // Never dial ourselves.
            continue;
        }

        let (tx, rx) = mpsc::channel::<ClusterMessage>(256);

        // Register channel with NodeState so broadcast() reaches this peer.
        node_state.add_peer_channel(tx);

        // The JoinRequest is no longer queued here: `ClusterClient` sends it
        // on every (re)connection, so a node that drops its link — or that
        // never received the last ElectionResult (H-12) — re-learns the Main
        // identity instead of never joining again.

        let mut client = ClusterClient::new(
            seed_addr,
            node_state.node_id.clone(),
            ca_cert_der.clone(),
            node_cert.cert_pem.clone(),
            node_cert.key_pem.clone(),
        );
        if let Some(expected) = seed.expected_id {
            client = client.with_expected_peer(expected);
        }

        let state_clone = Arc::clone(&node_state);
        tokio::spawn(async move {
            if let Err(e) = client.run_with_reconnect(state_clone, rx).await {
                tracing::error!("Cluster client for {seed_addr} failed: {e}");
            }
        });
    }

    // ── Heartbeats ───────────────────────────────────────────────────────
    // B11 (MF-61): every node heartbeats on its dialled links, the Main
    // included, so a mesh member can tell when the Main goes away.

    {
        let state_hb = Arc::clone(&node_state);
        let interval_ms = node_state.config.election.heartbeat_interval_ms;
        tokio::spawn(async move {
            run_heartbeat_broadcast(state_hb, interval_ms).await;
        });
    }

    // ── Peer eviction (dead-peer cleanup) ─────────────────────────────────

    {
        let eviction_state = Arc::clone(&node_state);
        // Check 3x the heartbeat interval — gives peers enough time to respond
        // before being declared dead by the phi-accrual detector.
        let eviction_interval_ms = node_state.config.election.heartbeat_interval_ms.saturating_mul(3);
        tokio::spawn(async move {
            run_peer_eviction(eviction_state, eviction_interval_ms).await;
        });
    }

    // ── Re-join loop (re-learn the Main without forcing an election) ──────

    {
        let state_rejoin = Arc::clone(&node_state);
        tokio::spawn(async move {
            crate::discovery::run_rejoin_loop(state_rejoin, crate::discovery::REJOIN_INTERVAL_MS).await;
        });
    }

    // ── Election loop ────────────────────────────────────────────────────

    let state_election = Arc::clone(&node_state);
    tokio::spawn(async move {
        run_election_loop(state_election).await;
    });

    // ── Data-plane sync schedulers ───────────────────────────────────────
    // Worker rule-pull loop: periodically ask the Main for newer rules.
    {
        let state_pull = Arc::clone(&node_state);
        tokio::spawn(async move {
            let interval_ms = state_pull.config.sync.policy_pull_interval_ms;
            crate::sync::run_rule_pull_loop(state_pull, interval_ms).await;
        });
    }
    // Main config-broadcast loop: advertise the current config to peers.
    {
        let state_cfg = Arc::clone(&node_state);
        tokio::spawn(async move {
            crate::sync::run_config_broadcast_loop(state_cfg, crate::sync::SYNC_INTERVAL_MS).await;
        });
    }

    // ── QUIC server (blocks) ─────────────────────────────────────────────

    let server = ClusterServer::new(listen_addr, ca_cert_der, node_cert.cert_pem, node_cert.key_pem);

    match listener {
        Listener::Addr(_) => server.serve(node_state).await,
        Listener::Socket(socket) => server.serve_on(socket, node_state).await,
    }
}

/// Give a configured Main its genesis proof (B11): a CA-key signature over a
/// cluster epoch minted now and its node id, which every node verifies before
/// it follows it.
///
/// A new epoch is minted at every start (Addendum 1), so a restarted
/// configured Main outranks every proof from before its restart and reclaims
/// the cluster, provided its clock was never more than
/// [`crate::election::MAX_EPOCH_CLOCK_SKEW_MS`] ahead: the other nodes refuse
/// an epoch dated further ahead of their own clock. The node enters the epoch
/// before any link is up.
///
/// Without an Ed25519 CA key the Main still runs, but v2 joiners refuse its
/// join answers and the cluster runs without epochs; the WARN says so.
async fn attach_genesis_proof(node_state: &NodeState) {
    if node_state.current_role().await != NodeRole::Main {
        return;
    }
    let ca_key = node_state.ca_key_pem.lock().clone();
    let Some(ca_key) = ca_key else {
        warn!(
            node_id = %node_state.node_id,
            "Configured Main holds no CA key, so it cannot sign a genesis proof; nodes joining it will refuse to follow it"
        );
        return;
    };
    let minted = crate::crypto::vote::EpochId::mint(crate::health::now_unix_ms())
        .and_then(|epoch| crate::crypto::vote::sign_genesis(&ca_key, &node_state.node_id, &epoch));
    let proof = match minted {
        Ok(proof) => proof,
        Err(e) => {
            warn!(
                node_id = %node_state.node_id,
                "Configured Main cannot sign a genesis proof ({e}); nodes joining it will refuse to follow it"
            );
            return;
        }
    };
    match node_state.install_own_genesis(proof).await {
        Ok(epoch) => info!(node_id = %node_state.node_id, %epoch, "Opened a new cluster epoch as the configured Main"),
        Err(e) => warn!(
            node_id = %node_state.node_id,
            "Configured Main cannot open a cluster epoch ({e}); nodes joining it will refuse to follow it"
        ),
    }
}

/// Parse every configured seed; a malformed one fails startup (B11).
fn parsed_seeds(config: &ClusterConfig) -> Result<Vec<SeedSpec>> {
    config.seeds.iter().map(|s| parse_seed(s)).collect()
}

/// Startup validation of the cluster topology (B11).
///
/// * `main_eligible` must be a subset of a declared `members` list;
/// * a node configured with `role = "main"` must be listed in a non-empty
///   `main_eligible` (P3-9): every other node would refuse its genesis proof;
/// * every seed must parse;
/// * every pinned seed id must be a declared member (when `members` is
///   declared).
///
/// `node_id` is this node's effective id (the configured one, or the one
/// resolved at startup).
fn validate_cluster_topology(config: &ClusterConfig, node_id: &str) -> Result<()> {
    config
        .validate()
        .map_err(|e| anyhow::anyhow!("invalid cluster configuration: {e}"))?;
    if config.role == "main" && !config.main_eligible.is_empty() && !config.main_eligible.iter().any(|m| m == node_id) {
        anyhow::bail!(
            "invalid cluster configuration: this node '{node_id}' has role = \"main\" but is not in \
             cluster.main_eligible; no other node would follow it"
        );
    }
    let seeds = parsed_seeds(config)?;
    if !config.members.is_empty() {
        for seed in &seeds {
            if let Some(id) = seed.expected_id.as_deref()
                && !config.members.iter().any(|m| m == id)
            {
                anyhow::bail!(
                    "invalid cluster configuration: seed '{}' is pinned to '{id}', which is not in cluster.members",
                    seed.addr
                );
            }
        }
    }
    Ok(())
}

/// Startup advice on the topology (B11, MF-61): failover needs a link from
/// every member to every other member.
fn warn_about_mesh_gaps(config: &ClusterConfig, own_id: &str, seeds: &[SeedSpec]) {
    if config.members.is_empty() {
        return;
    }
    for member in config.members.iter().filter(|m| *m != own_id) {
        if !seeds.iter().any(|s| s.expected_id.as_deref() == Some(member.as_str())) {
            warn!(
                member = %member,
                "Failover needs a link to every member; member {member} has no pinned seed (node_id@host:port)"
            );
        }
    }
    if seeds.iter().any(|s| s.expected_id.is_none()) {
        info!("Some cluster seeds are unpinned; the pinned form node_id@host:port is recommended");
    }
}

/// Read a key file, refusing one that group or others can access (B11,
/// MF-15).
///
/// The file is opened once, and the mode is read from that open handle
/// (`fstat`), then the contents from the same handle: no path is resolved
/// twice, so the file checked is the file read (P3-3). Symlinks are followed,
/// so a Kubernetes secret mount is judged by its target.
///
/// The outer error is fatal (the file is open and too widely readable); the
/// inner one is an open or read failure, which the caller judges: the node key
/// is required, the CA key optional.
#[cfg(unix)]
fn read_private_file(path: &str) -> Result<Result<String>> {
    match std::fs::File::open(path) {
        Ok(file) => read_private_handle(file, path),
        Err(e) => Ok(Err(
            anyhow::Error::new(e).context(format!("failed to open key file '{path}'"))
        )),
    }
}

/// [`read_private_file`] on an open handle: the mode and the contents both come
/// from `file`; `path` only names it in messages.
#[cfg(unix)]
fn read_private_handle(mut file: std::fs::File, path: &str) -> Result<Result<String>> {
    use std::io::Read as _;
    use std::os::unix::fs::PermissionsExt as _;
    let mode = match file.metadata() {
        Ok(meta) => meta.permissions().mode(),
        Err(e) => {
            return Ok(Err(
                anyhow::Error::new(e).context(format!("failed to read the permissions of key file '{path}'"))
            ));
        }
    };
    if mode & 0o077 != 0 {
        anyhow::bail!(
            "cluster key file '{path}' is accessible to group or others (mode {:o}); refusing to start. \
             Run `chmod 600 {path}` (or 400).",
            mode & 0o7777
        );
    }
    let mut contents = String::new();
    Ok(file
        .read_to_string(&mut contents)
        .map(|_| contents)
        .with_context(|| format!("failed to read key file '{path}'")))
}

/// Read a key file: off Unix there is no mode to check.
#[cfg(not(unix))]
fn read_private_file(path: &str) -> Result<Result<String>> {
    debug!(path, "Key-file permission check skipped on this platform");
    Ok(std::fs::read_to_string(path).with_context(|| format!("failed to read key file '{path}'")))
}

/// Validate that the configured crypto topology can actually form a cluster (M-17).
///
/// With `crypto.auto_generate = true` every node mints its **own** self-signed
/// CA, so no two nodes share a trust anchor and mTLS to any seed can never
/// succeed. That combination silently prevents the cluster from ever forming.
/// We fail fast instead — while still allowing the common single-node bootstrap
/// (`auto_generate = true`, no seeds) to work out of the box.
fn validate_crypto_topology(config: &ClusterConfig) -> Result<()> {
    if config.crypto.auto_generate && !config.seeds.is_empty() {
        anyhow::bail!(
            "invalid cluster crypto topology: crypto.auto_generate=true with {} seed(s) configured. \
             Each auto-generating node creates its own CA, so mTLS to seeds will always fail. \
             Provision a shared CA + node certs and set auto_generate=false to join an existing \
             cluster, or leave seeds empty for a single-node bootstrap.",
            config.seeds.len()
        );
    }
    Ok(())
}

/// Resolve a seed address string (hostname:port or ip:port) to a `SocketAddr`.
///
/// Returns `None` and logs a warning if resolution fails or yields no addresses.
async fn resolve_seed_addr(seed_str: &str) -> Option<SocketAddr> {
    match tokio::net::lookup_host(seed_str).await {
        Ok(mut addrs) => addrs.next().or_else(|| {
            warn!(addr = %seed_str, "Cluster seed resolved to no addresses; skipping");
            None
        }),
        Err(e) => {
            warn!(addr = %seed_str, error = %e, "Cannot resolve cluster seed address; skipping");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(auto_generate: bool, seeds: &[&str]) -> ClusterConfig {
        let mut cfg = ClusterConfig::default();
        cfg.crypto.auto_generate = auto_generate;
        cfg.seeds = seeds.iter().map(|s| (*s).to_string()).collect();
        cfg
    }

    #[test]
    fn auto_generate_with_seeds_is_rejected() {
        let cfg = config(true, &["10.0.0.2:16851"]);
        assert!(
            validate_crypto_topology(&cfg).is_err(),
            "auto_generate + seeds must fail fast"
        );
    }

    #[test]
    fn single_node_auto_generate_is_allowed() {
        let cfg = config(true, &[]);
        assert!(validate_crypto_topology(&cfg).is_ok());
    }

    #[test]
    fn provisioned_certs_with_seeds_is_allowed() {
        let cfg = config(false, &["10.0.0.2:16851"]);
        assert!(validate_crypto_topology(&cfg).is_ok());
    }

    // ── IPv6 address surface ────────────────────────────────────────────────

    /// `listen_addr` goes through `SocketAddr::parse` (`lib.rs:100`), which is
    /// bracket-aware, so a v6 wildcard listener is expressible.
    #[test]
    fn cluster_listen_addr_accepts_ipv6_forms() {
        for s in ["[::]:16851", "[::1]:16851", "[2001:db8::1]:16851", "0.0.0.0:16851"] {
            let parsed: SocketAddr = s.parse().unwrap_or_else(|e| panic!("{s} must parse: {e}"));
            assert_eq!(parsed.to_string(), s, "{s} must round-trip through Display");
        }
        // Unbracketed v6 is correctly refused rather than silently mis-parsed.
        assert!("2001:db8::1:16851".parse::<SocketAddr>().is_err());
    }

    /// Seeds are resolved with `tokio::net::lookup_host`, which accepts a
    /// bracketed v6 literal as well as a hostname.
    #[tokio::test]
    async fn seed_resolution_accepts_bracketed_ipv6_literals() {
        assert_eq!(
            resolve_seed_addr("[2001:db8::1]:16851").await,
            Some("[2001:db8::1]:16851".parse().expect("v6 seed"))
        );
        assert_eq!(
            resolve_seed_addr("10.0.0.2:16851").await,
            Some("10.0.0.2:16851".parse().expect("v4 seed"))
        );
        // An unbracketed v6 literal is *resolver-dependent*: glibc's
        // `getaddrinfo` splits at the last colon and happens to accept
        // `2001:db8::1:16851`, other resolvers reject it. Do not assert which —
        // assert only that it can never resolve to some *other* address, so an
        // operator who omits the brackets is either served correctly or skipped
        // with a warning, never silently pointed somewhere else.
        if let Some(addr) = resolve_seed_addr("2001:db8::1:16851").await {
            assert_eq!(addr, "[2001:db8::1]:16851".parse().expect("v6 seed"));
        }
    }

    /// A peer address survives the round trip the cluster actually performs:
    /// `SocketAddr` → `String` (`transport/server.rs:504`, `discovery.rs:52`)
    /// → `parse` (`transport/client.rs:306`). `Display` brackets v6, so no
    /// hand-rolled `format!("{host}:{port}")` exists on this path to break it.
    #[test]
    fn peer_address_round_trips_through_the_wire_string() {
        for s in ["[2001:db8::1]:16851", "[::1]:16851", "10.0.0.2:16851"] {
            let addr: SocketAddr = s.parse().unwrap_or_else(|e| panic!("{s}: {e}"));
            let on_the_wire = addr.to_string();
            assert_eq!(
                on_the_wire.parse::<SocketAddr>().unwrap_or_else(|e| panic!("{s}: {e}")),
                addr
            );
        }
    }

    // ── B11: topology validation and key-file modes ─────────────────────────

    /// P12: an unknown id in `main_eligible`, a pinned seed outside `members`,
    /// or a malformed seed fails startup.
    #[test]
    fn topology_validation_refuses_inconsistent_configs() {
        let mut cfg = config(false, &["b@10.0.0.2:16851", "c@10.0.0.3:16851"]);
        cfg.node_id = "a".to_string();
        cfg.members = ["a", "b", "c"].into_iter().map(String::from).collect();
        assert!(validate_cluster_topology(&cfg, "a").is_ok());

        cfg.main_eligible = vec!["a".to_string(), "x".to_string()];
        assert!(
            validate_cluster_topology(&cfg, "a").is_err(),
            "main_eligible outside members"
        );
        cfg.main_eligible = vec!["a".to_string(), "b".to_string()];
        assert!(validate_cluster_topology(&cfg, "a").is_ok());

        cfg.seeds.push("x@10.0.0.9:16851".to_string());
        let err = validate_cluster_topology(&cfg, "a").expect_err("pinned seed outside members");
        assert!(err.to_string().contains("not in cluster.members"), "{err}");
        cfg.seeds.pop();

        cfg.seeds.push("not a seed".to_string());
        assert!(validate_cluster_topology(&cfg, "a").is_err(), "malformed seed");
        cfg.seeds.pop();

        // Without a declared membership, pins are not constrained.
        cfg.members.clear();
        cfg.main_eligible.clear();
        cfg.seeds.push("x@10.0.0.9:16851".to_string());
        assert!(validate_cluster_topology(&cfg, "a").is_ok());
    }

    /// P3-9: a node configured as the Main must be main-eligible when the list
    /// is declared — every other node would refuse its genesis proof.
    #[test]
    fn a_configured_main_outside_main_eligible_fails_startup() {
        let mut cfg = config(false, &[]);
        cfg.node_id = "a".to_string();
        cfg.role = "main".to_string();
        cfg.members = ["a", "b", "c"].into_iter().map(String::from).collect();
        assert!(
            validate_cluster_topology(&cfg, "a").is_ok(),
            "no list: every member is eligible"
        );

        cfg.main_eligible = vec!["b".to_string(), "c".to_string()];
        let err = validate_cluster_topology(&cfg, "a").expect_err("a Main outside main_eligible");
        assert!(err.to_string().contains("main_eligible"), "{err}");

        // The effective id is what counts, and only `role = "main"` is bound.
        assert!(validate_cluster_topology(&cfg, "b").is_ok());
        cfg.role = "auto".to_string();
        assert!(validate_cluster_topology(&cfg, "a").is_ok());
        cfg.role = "main".to_string();
        cfg.main_eligible.push("a".to_string());
        assert!(validate_cluster_topology(&cfg, "a").is_ok());
    }

    /// A directory for key-mode fixtures, removed on drop.
    #[cfg(unix)]
    struct KeyDir(std::path::PathBuf);

    #[cfg(unix)]
    impl KeyDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("prx-waf-cluster-keymode-{tag}-{}", std::process::id()));
            std::fs::create_dir_all(&dir).expect("create fixture dir");
            Self(dir)
        }

        fn key_with_mode(&self, name: &str, mode: u32) -> String {
            use std::os::unix::fs::PermissionsExt as _;
            let path = self.0.join(name);
            std::fs::write(&path, "fixture").expect("write fixture");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod fixture");
            path.to_string_lossy().into_owned()
        }
    }

    #[cfg(unix)]
    impl Drop for KeyDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// T16 (MF-15): key files readable by group or others are refused with the
    /// `chmod` hint; owner-only modes pass and are read from the same handle
    /// (P3-3); a missing file is an open error for the caller to judge, not a
    /// mode refusal.
    #[cfg(unix)]
    #[test]
    fn key_files_must_be_private() {
        let dir = KeyDir::new("t16");
        for mode in [0o644, 0o640, 0o604, 0o660, 0o606] {
            let path = dir.key_with_mode(&format!("key-{mode:o}.pem"), mode);
            let err = read_private_file(&path).expect_err("group/other bits must be refused");
            let text = err.to_string();
            assert!(text.contains(&format!("chmod 600 {path}")), "{text}");
            assert!(text.contains(&format!("mode {mode:o}")), "{text}");
        }
        for mode in [0o600, 0o400] {
            let path = dir.key_with_mode(&format!("key-{mode:o}.pem"), mode);
            let read = read_private_file(&path).expect("mode must pass");
            assert_eq!(
                read.expect("readable"),
                "fixture",
                "mode {mode:o} is read from the handle"
            );
        }
        let missing = read_private_file(&dir.0.join("missing.pem").to_string_lossy()).expect("not a mode refusal");
        assert!(missing.is_err(), "a missing file is an open error");
    }

    /// P3-3: the mode is judged on the handle that is read, not on the path.
    /// A private key file that is swapped for a world-readable one after it
    /// was opened is still judged, and read, as the file that was opened; a
    /// check by path would judge the replacement instead.
    #[cfg(unix)]
    #[test]
    fn key_file_is_checked_and_read_through_one_handle() {
        let dir = KeyDir::new("p3-3");
        let path = dir.key_with_mode("node.key", 0o600);
        let opened = std::fs::File::open(&path).expect("open");

        let swap = dir.key_with_mode("swap.key", 0o644);
        std::fs::write(&swap, "replacement").expect("write");
        std::fs::rename(&swap, &path).expect("swap the path");

        let read = read_private_handle(opened, &path).expect("the opened file is private");
        assert_eq!(read.expect("readable"), "fixture", "the opened file is the one read");
        assert!(
            read_private_file(&path).is_err(),
            "the replacement is refused when opened"
        );
    }

    /// T16, end to end: `ClusterNode::run` refuses a world-readable node key and
    /// a world-readable CA key before it starts anything.
    #[cfg(unix)]
    #[tokio::test]
    async fn run_refuses_shared_key_files() {
        let dir = KeyDir::new("t16-run");
        let pki_ca = CertificateAuthority::generate(1).expect("CA");
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert = NodeCertificate::generate("a", &pki_ca, 1).expect("cert");
        let write = |name: &str, body: &str, mode: u32| {
            use std::os::unix::fs::PermissionsExt as _;
            let path = dir.0.join(name);
            std::fs::write(&path, body).expect("write");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
            path.to_string_lossy().into_owned()
        };
        let mut cfg = config(false, &[]);
        cfg.node_id = "a".to_string();
        cfg.listen_addr = "127.0.0.1:0".to_string();
        cfg.crypto.ca_cert = write("ca.pem", pki_ca.cert_pem(), 0o644);
        cfg.crypto.node_cert = write("node.pem", &cert.cert_pem, 0o644);
        cfg.crypto.node_key = write("node.key", &cert.key_pem, 0o644);

        let err = ClusterNode::new(cfg.clone())
            .expect("node")
            .run()
            .await
            .expect_err("a shared node key must stop startup");
        assert!(err.to_string().contains("chmod 600"), "{err}");

        cfg.crypto.node_key = write("node-private.key", &cert.key_pem, 0o600);
        cfg.crypto.ca_key = write("ca.key", pki_ca.key_pem(), 0o640);
        let err = ClusterNode::new(cfg)
            .expect("node")
            .run()
            .await
            .expect_err("a shared CA key must stop startup");
        assert!(err.to_string().contains("chmod 600"), "{err}");
    }
}
