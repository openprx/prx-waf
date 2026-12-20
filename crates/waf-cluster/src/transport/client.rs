//! QUIC mTLS dialer for outbound connections to cluster peers.
//!
//! Implements exponential back-off reconnection and bidirectional framed
//! JSON messaging over a long-lived QUIC control stream.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use base64::Engine as _;
use parking_lot::Mutex as ParkingMutex;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls_pki_types::pem::PemObject as _;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};
use waf_common::metrics::{BudgetEvent, record_budget_event};

use crate::crypto::ca::CLUSTER_SERVER_NAME;
use crate::node::{AdoptOutcome, AdoptPath, MainClaim, NodeState, RefuseReason};
use crate::protocol::{ClusterMessage, JoinResponse, MainProof};
use crate::transport::{LinkVersion, alpn_protocols, apply_election_result, frame, identity, link_version};

/// How long an outstanding `JoinRequest` stays answerable (B11). A
/// `JoinResponse` that arrives later, or with nothing outstanding, is dropped.
pub(crate) const JOIN_REPLY_TIMEOUT_MS: u64 = 10_000;

/// The wildcard address to bind this node's ephemeral QUIC socket to when
/// dialling `peer`.
///
/// A UDP socket is bound to one address family, and `quinn` sends on the socket
/// it was given: an `0.0.0.0`-bound endpoint cannot carry a datagram to an IPv6
/// peer, so every dial to a `[2001:db8::1]:16851` seed failed at the socket
/// layer before this existed. The bind therefore follows the family of the
/// address being dialled.
///
/// **Per-target, not dual-stack**, for two reasons:
///
/// * Binding `[::]` unconditionally would make a v4-only cluster depend on the
///   host having IPv6 at all. On a kernel booted with `ipv6.disable=1` the bind
///   itself fails, and with `net.ipv6.bindv6only=1` the resulting socket cannot
///   reach a v4 peer. Both would be regressions for deployments that work
///   today; selecting per target leaves the v4 path on the exact
///   `0.0.0.0:0` it has always used.
/// * There is nothing to trade away. Each seed gets its own [`ClusterClient`]
///   (`crates/waf-cluster/src/lib.rs:186-210`) and each connection attempt
///   builds its own `quinn::Endpoint`, so a node with both v4 and v6 peers
///   already holds one socket per peer. Mixed-family membership needs no
///   dual-stack socket — it gets a correctly-bound socket per peer for free.
const fn ephemeral_bind_for(peer: SocketAddr) -> SocketAddr {
    if peer.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    }
}

/// Minimum reconnect back-off delay (ms).
const BACKOFF_MIN_MS: u64 = 500;
/// Maximum reconnect back-off delay (ms).
const BACKOFF_MAX_MS: u64 = 30_000;
/// How long a link must have been up for its loss to start the back-off again.
/// A link that is lost sooner counts as a failed attempt, so a peer that keeps
/// accepting and dropping the link is still dialled less and less often.
const STABLE_LINK: Duration = Duration::from_secs(10);

/// Longest delay (ms) between two lookups of a seed name that has never
/// resolved. Shorter than [`BACKOFF_MAX_MS`]: a lookup is cheap, and the peer
/// may be a container that starts seconds after this node.
const RESOLVE_RETRY_MAX_MS: u64 = 5_000;
/// How often an unresolved seed name is reported again.
const UNRESOLVED_WARN_EVERY: Duration = Duration::from_secs(3_600);

/// QUIC mTLS client that maintains a persistent connection to one cluster peer.
///
/// Call [`ClusterClient::run_with_reconnect`] to start the client loop which
/// will reconnect automatically with exponential back-off on failure. The peer
/// is looked up by name before every connection attempt, so it may start after
/// this node and may come back under another address.
pub struct ClusterClient {
    /// `host:port` of the peer, as configured.
    peer: String,
    node_id: String,
    /// DER-encoded cluster CA cert — used as the only trust anchor
    ca_cert_der: CertificateDer<'static>,
    /// Node certificate chain (PEM) presented during TLS handshake
    node_cert_pem: String,
    /// Node private key (PEM) — never log
    node_key_pem: String,
    /// The node id a pinned seed must authenticate as (B11).
    expected_peer: Option<String>,
}

/// How one connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinkEnd {
    /// The link closed; reconnect.
    Closed,
    /// The seed is this node itself; stop dialling it.
    SelfDial,
}

/// The delays between connection attempts: doubled after every failure, up to
/// [`BACKOFF_MAX_MS`], and started again by a link that was up and stable.
struct Backoff {
    next_ms: u64,
}

impl Backoff {
    const fn new() -> Self {
        Self {
            next_ms: BACKOFF_MIN_MS,
        }
    }

    const fn reset(&mut self) {
        self.next_ms = BACKOFF_MIN_MS;
    }

    /// The delay (ms) before the next lookup of a name that has never resolved.
    fn after_unresolved(&mut self) -> u64 {
        let delay_ms = self.next_ms.min(RESOLVE_RETRY_MAX_MS);
        self.next_ms = delay_ms.saturating_mul(2);
        delay_ms
    }

    /// The delay (ms) before the next attempt, after one whose link was up for
    /// `up_for`, or that never had a link.
    fn after_failure(&mut self, up_for: Option<Duration>) -> u64 {
        if up_for.is_some_and(|up| up >= STABLE_LINK) {
            self.reset();
        }
        let delay_ms = self.next_ms;
        self.next_ms = delay_ms.saturating_mul(2).min(BACKOFF_MAX_MS);
        delay_ms
    }
}

/// What is known about the address of a seed, across connection attempts.
#[derive(Default)]
struct SeedAddress {
    /// The last address the name resolved to.
    last: Option<SocketAddr>,
    /// When the current series of failed lookups was last reported.
    warned_at: Option<Instant>,
}

impl SeedAddress {
    /// The address to dial after a lookup of `peer` gave `found`, or `None`
    /// when the name has never resolved.
    ///
    /// A failed lookup of a name that resolved before keeps the last address:
    /// the link must survive an outage of the resolver. A series of failures
    /// is reported once, and again every [`UNRESOLVED_WARN_EVERY`].
    fn update(&mut self, peer: &str, found: std::io::Result<Option<SocketAddr>>) -> Option<SocketAddr> {
        let reason = match found {
            Ok(Some(addr)) => {
                match self.last {
                    Some(last) if last != addr => info!(peer, %last, %addr, "Cluster seed has a new address"),
                    None if self.warned_at.is_some() => info!(peer, %addr, "Cluster seed resolves now"),
                    _ => {}
                }
                self.last = Some(addr);
                self.warned_at = None;
                return self.last;
            }
            Ok(None) => "no addresses".to_string(),
            Err(e) => e.to_string(),
        };
        if self.warned_at.is_none_or(|at| at.elapsed() >= UNRESOLVED_WARN_EVERY) {
            self.warned_at = Some(Instant::now());
            if let Some(last) = self.last {
                warn!(peer, error = %reason, %last, "Cannot resolve cluster seed; using its last address");
            } else {
                warn!(peer, error = %reason, "Cannot resolve cluster seed; retrying in the background");
            }
        } else {
            debug!(peer, error = %reason, "Cannot resolve cluster seed");
        }
        self.last
    }
}

/// Look up a `host:port` seed with the system resolver.
async fn lookup(peer: String) -> std::io::Result<Option<SocketAddr>> {
    Ok(tokio::net::lookup_host(peer).await?.next())
}

/// Per-connection state shared by the send and receive loops (B11).
struct LinkState {
    version: LinkVersion,
    /// When the outstanding `JoinRequest` was written, if one is. One slot per
    /// link: a second request while one is outstanding refreshes the time.
    join_outstanding_since: ParkingMutex<Option<u64>>,
}

impl LinkState {
    const fn new(version: LinkVersion) -> Self {
        Self {
            version,
            join_outstanding_since: ParkingMutex::new(None),
        }
    }

    fn mark_join_sent(&self, now_ms: u64) {
        *self.join_outstanding_since.lock() = Some(now_ms);
    }

    /// Consume the join slot: `true` only when a request is outstanding and
    /// younger than [`JOIN_REPLY_TIMEOUT_MS`]. A response is single use.
    fn take_join_slot(&self, now_ms: u64) -> bool {
        self.join_outstanding_since
            .lock()
            .take()
            .is_some_and(|sent| now_ms.saturating_sub(sent) <= JOIN_REPLY_TIMEOUT_MS)
    }
}

/// Registers a connected dialled link with the node for as long as it lives.
struct DialledLinkGuard<'a> {
    node_state: &'a NodeState,
    peer_id: String,
    version: LinkVersion,
}

impl<'a> DialledLinkGuard<'a> {
    fn new(node_state: &'a NodeState, peer_id: &str, version: LinkVersion) -> Self {
        node_state.note_dialled_link(peer_id, version);
        Self {
            node_state,
            peer_id: peer_id.to_string(),
            version,
        }
    }
}

impl Drop for DialledLinkGuard<'_> {
    fn drop(&mut self) {
        self.node_state.drop_dialled_link(&self.peer_id, self.version);
    }
}

/// Take everything queued for this link while it was down, keeping only what
/// is still meaningful (B11). Vote and pre-vote requests belong to an election
/// round that has moved on, and a fresh `JoinRequest` is written on connect, so
/// those are dropped instead of being delivered late.
fn drain_stale(msg_rx: &mut mpsc::Receiver<ClusterMessage>) -> Vec<ClusterMessage> {
    let mut kept = Vec::new();
    let mut dropped = 0usize;
    while let Ok(msg) = msg_rx.try_recv() {
        match msg {
            ClusterMessage::ElectionVote(_) | ClusterMessage::PreVote(_) | ClusterMessage::JoinRequest(_) => {
                dropped = dropped.saturating_add(1);
            }
            other => kept.push(other),
        }
    }
    if dropped > 0 {
        debug!(dropped, "Dropped stale election traffic queued while the link was down");
    }
    kept
}

impl ClusterClient {
    /// Create a client of `peer`: a `host:port` name or an address.
    pub fn new(
        peer: &impl ToString,
        node_id: String,
        ca_cert_der: CertificateDer<'static>,
        node_cert_pem: String,
        node_key_pem: String,
    ) -> Self {
        Self {
            peer: peer.to_string(),
            node_id,
            ca_cert_der,
            node_cert_pem,
            node_key_pem,
            expected_peer: None,
        }
    }

    /// Pin this seed to `node_id` (B11): a connection that authenticates as
    /// anyone else is closed before any frame is processed, and retried.
    #[must_use]
    pub fn with_expected_peer(mut self, node_id: String) -> Self {
        self.expected_peer = Some(node_id);
        self
    }

    /// Build the rustls `ClientConfig` with mTLS (client cert + CA root).
    fn build_tls_config(&self) -> Result<rustls::ClientConfig> {
        let mut root_store = rustls::RootCertStore::empty();
        root_store
            .add(self.ca_cert_der.clone())
            .context("failed to add cluster CA to client root store")?;

        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(self.node_cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .context("failed to parse node cert PEM")?;

        let key: PrivateKeyDer<'static> = PrivateKeyDer::from_pem_slice(self.node_key_pem.as_bytes())
            .context("no private key found in node key PEM")?;

        let mut tls_config = rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_client_auth_cert(certs, key)
            .context("invalid node TLS certificate or key for client config")?;

        // B11: offer `prx-cluster/2` first, `prx-cluster/1` for pre-B11 peers.
        tls_config.alpn_protocols = alpn_protocols();

        Ok(tls_config)
    }

    /// Establish one QUIC connection to the peer at `peer_addr` and run the control stream loop.
    ///
    /// Returns how the link ended, or an error on failure. `up_since` is set
    /// once the link is authenticated and open, so that the caller can tell a
    /// lost link from one that never came up.
    async fn connect_and_run(
        &self,
        peer_addr: SocketAddr,
        node_state: &Arc<NodeState>,
        msg_rx: &mut mpsc::Receiver<ClusterMessage>,
        up_since: &mut Option<Instant>,
    ) -> Result<LinkEnd> {
        let tls_config = self.build_tls_config()?;
        let quic_config = quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)
            .map_err(|e| anyhow::anyhow!("QUIC client TLS config error: {e:?}"))?;
        let client_config = quinn::ClientConfig::new(Arc::new(quic_config));

        let bind_addr = ephemeral_bind_for(peer_addr);
        let mut endpoint = quinn::Endpoint::client(bind_addr)
            .with_context(|| format!("failed to bind QUIC client endpoint on {bind_addr}"))?;
        endpoint.set_default_client_config(client_config);

        let conn = endpoint
            .connect(peer_addr, CLUSTER_SERVER_NAME)
            .context("QUIC connect initiation failed")?
            .await
            .context("QUIC connect to cluster peer failed")?;

        // H-9: bind this connection to the node_id proven by the server's mTLS
        // certificate so inbound messages can be checked against it.
        let auth_id = identity::authenticated_node_id(&conn)
            .context("failed to read authenticated identity from cluster peer certificate")?;

        // B11: a pinned seed must be the node it names. Every certificate
        // carries the shared cluster server name, so a redirected handshake
        // succeeds; the pin is what refuses it. The pin runs first (P3-5): a
        // pinned seed that answers as this node is a mismatch like any other,
        // so it is retried and never silently dropped as a self-dial.
        if let Some(expected) = self.expected_peer.as_deref()
            && expected != auth_id
        {
            conn.close(quinn::VarInt::from_u32(0), b"unexpected peer identity");
            if node_state.warn_allowed(&auth_id, "pinned_seed_mismatch") {
                warn!(
                    peer = %peer_addr,
                    expected,
                    authenticated = %auth_id,
                    "Pinned cluster seed answered with another identity; link closed"
                );
            }
            anyhow::bail!("pinned seed {peer_addr} authenticated as '{auth_id}', expected '{expected}'");
        }
        // B11: an unpinned seed that resolves to this host is this node.
        if auth_id == node_state.node_id {
            conn.close(quinn::VarInt::from_u32(0), b"self-dial");
            info!(peer = %peer_addr, "Cluster seed is this node itself; no longer dialling it");
            return Ok(LinkEnd::SelfDial);
        }

        let version = link_version(&conn);
        info!(
            peer = %peer_addr,
            node_id = %self.node_id,
            authenticated = %auth_id,
            version = ?version,
            "Connected to cluster peer"
        );

        let (mut send, mut recv) = conn.open_bi().await.context("failed to open cluster control stream")?;
        let _registered = DialledLinkGuard::new(node_state, &auth_id, version);
        *up_since = Some(Instant::now());
        let carried = drain_stale(msg_rx);
        let link = LinkState::new(version);

        // Re-run the join handshake on every (re)connection rather than only
        // once at process start. This is what lets a node that has no verified
        // Main — a fresh node, a restarted one, or one that never received the
        // last `ElectionResult` (H-12) — re-learn the Main
        // identity from a seed without having to disrupt the cluster with a new
        // election. Idempotent on the Main side, and the join token stays
        // re-presentable by the same node (AUD-L4).
        if node_state.current_role().await != waf_common::config::NodeRole::Main {
            let join_req = crate::discovery::join_request_for(node_state);
            frame::write_frame(&mut send, &join_req)
                .await
                .context("failed to send cluster JoinRequest")?;
            link.mark_join_sent(unix_ms());
        }

        let state = Arc::clone(node_state);
        tokio::select! {
            r = send_loop(&mut send, msg_rx, &link, carried) => r.map(|()| LinkEnd::Closed),
            r = recv_loop(&mut recv, &state, &auth_id, &link, peer_addr) => r.map(|()| LinkEnd::Closed),
        }
    }

    /// Connect to the peer and reconnect on failure with exponential back-off,
    /// which starts again after a link that was up for [`STABLE_LINK`].
    ///
    /// Runs until the process exits — or, when the seed turns out to be this
    /// node itself, returns `Ok(())` so the task ends and its channel closes;
    /// [`NodeState::broadcast`] then prunes it. Call this inside a `tokio::spawn`.
    pub async fn run_with_reconnect(
        self,
        node_state: Arc<NodeState>,
        msg_rx: mpsc::Receiver<ClusterMessage>,
    ) -> Result<()> {
        self.run_with_lookup(node_state, msg_rx, lookup).await
    }

    /// [`Self::run_with_reconnect`] with the lookup of the peer's name given.
    async fn run_with_lookup<F, Fut>(
        self,
        node_state: Arc<NodeState>,
        mut msg_rx: mpsc::Receiver<ClusterMessage>,
        mut lookup: F,
    ) -> Result<()>
    where
        F: FnMut(String) -> Fut,
        Fut: Future<Output = std::io::Result<Option<SocketAddr>>>,
    {
        let mut backoff = Backoff::new();
        let mut address = SeedAddress::default();
        loop {
            let known = address.last.is_some();
            let Some(peer_addr) = address.update(&self.peer, lookup(self.peer.clone()).await) else {
                tokio::time::sleep(Duration::from_millis(backoff.after_unresolved())).await;
                continue;
            };
            if !known {
                // The waits so far were for the name, not for the peer.
                backoff.reset();
            }
            let mut up_since = None;
            match self
                .connect_and_run(peer_addr, &node_state, &mut msg_rx, &mut up_since)
                .await
            {
                Ok(LinkEnd::SelfDial) => return Ok(()),
                Ok(LinkEnd::Closed) => {
                    debug!(peer = %peer_addr, "Cluster peer closed cleanly; reconnecting");
                    backoff.reset();
                }
                Err(e) => {
                    // The loss of a link always ends up here: the stream fails.
                    let delay_ms = backoff.after_failure(up_since.map(|since| since.elapsed()));
                    warn!(
                        peer = %peer_addr,
                        delay_ms,
                        "Cluster connection error: {e}; reconnecting"
                    );
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
            }
        }
    }
}

/// Write one outbound message, applying the link's version gate (B11).
async fn write_gated(send: &mut quinn::SendStream, link: &LinkState, msg: &ClusterMessage) -> Result<()> {
    if msg.min_version() > link.version {
        // A v1 peer tears its stream down on a message tag it does not know.
        debug!(version = ?link.version, "Not sending a message this link's protocol version cannot carry");
        return Ok(());
    }
    if matches!(msg, ClusterMessage::JoinRequest(_)) {
        link.mark_join_sent(unix_ms());
    }
    frame::write_frame(send, msg)
        .await
        .context("failed to write cluster frame to peer")
}

/// Write queued outbound messages to the control stream, starting with the
/// messages carried over from before the connection.
///
/// Returns `Ok(())` when `msg_rx` is closed (no more senders).
async fn send_loop(
    send: &mut quinn::SendStream,
    msg_rx: &mut mpsc::Receiver<ClusterMessage>,
    link: &LinkState,
    carried: Vec<ClusterMessage>,
) -> Result<()> {
    for msg in carried {
        write_gated(send, link, &msg).await?;
    }
    loop {
        if let Some(msg) = msg_rx.recv().await {
            write_gated(send, link, &msg).await?;
        } else {
            debug!("Cluster outbound channel closed; send loop exiting");
            return Ok(());
        }
    }
}

/// Read inbound messages from the control stream and dispatch them.
async fn recv_loop(
    recv: &mut quinn::RecvStream,
    node_state: &Arc<NodeState>,
    auth_id: &str,
    link: &LinkState,
    peer_addr: SocketAddr,
) -> Result<()> {
    loop {
        let msg: ClusterMessage = frame::read_frame(recv)
            .await
            .context("failed to read cluster frame from peer")?;
        dispatch_incoming(msg, node_state, auth_id, link, peer_addr).await;
    }
}

/// Handle a `JoinResponse` on a dialled link (B11, MF-14).
///
/// 1. Only an answer to this link's outstanding, unexpired `JoinRequest` is
///    considered; the slot is consumed, so a response is single use.
/// 2. A rejection is logged as before.
/// 3. An acceptance must carry a Main proof, and the proof goes through
///    [`NodeState::adopt_main`] like any other: `cluster_state` (its Main id,
///    node list and rule version) carries no authority and is never applied.
///    A proof held back during this node's discovery window is not a refusal
///    (B11, Addendum 1): it is logged at debug, not counted, and the answer's
///    CA-key blob is dropped (replication comes with the next join).
/// 4. Only after adoption is replicated CA key material stored.
async fn handle_join_response(
    resp: JoinResponse,
    node_state: &NodeState,
    auth_id: &str,
    link: &LinkState,
    peer_addr: SocketAddr,
) {
    if !link.take_join_slot(unix_ms()) {
        refuse_join_response(
            node_state,
            auth_id,
            "unsolicited or late JoinResponse (no outstanding JoinRequest)",
        );
        return;
    }
    if !resp.accepted {
        let reason = resp.reason.as_deref().unwrap_or("unknown");
        if reason == crate::transport::JOIN_REJECT_NOT_MAIN {
            // Routine: this seed is a worker, or a failover moved the Main
            // elsewhere. The re-join loop keeps asking the others.
            debug!(peer = %auth_id, "Seed is not the cluster Main; join not accepted here");
        } else {
            warn!(reason, "JoinRequest rejected by main");
        }
        return;
    }
    let Some(proof) = resp.main_proof.as_ref() else {
        refuse_join_response(node_state, auth_id, "responder sent no Main proof (pre-B11 Main?)");
        return;
    };
    let claim = match proof {
        MainProof::Elected(result) => {
            if result.term != resp.cluster_state.term {
                refuse_join_response(
                    node_state,
                    auth_id,
                    "Main proof term does not match the advertised term",
                );
                return;
            }
            MainClaim::Elected(result)
        }
        MainProof::Genesis(genesis) => MainClaim::Genesis(genesis),
    };
    match node_state
        .adopt_main(claim, auth_id, AdoptPath::Join, Some(peer_addr))
        .await
    {
        AdoptOutcome::Adopted | AdoptOutcome::Refreshed => {}
        AdoptOutcome::Refused(RefuseReason::DiscoveryPending) => {
            debug!(
                responder = %auth_id,
                "Join answer held back: this node is in its discovery window"
            );
            return;
        }
        AdoptOutcome::Refused(reason) => {
            refuse_join_response(node_state, auth_id, &format!("Main proof refused: {reason}"));
            return;
        }
    }

    // Invalidate our rule version against the Main we just joined.
    //
    // Rule versions are issued by the Main's changelog, which lives in memory
    // and starts again at 0 with the process — so they are only comparable
    // within one incarnation of one Main. The damaging case is a Main restart,
    // because the versions do not just drift, they *collide*: the Main
    // republishes its startup state at version 1, the worker is already at
    // version 1 from the previous incarnation, and "changes after version 1" is
    // legitimately empty. Both sides then report a healthy, caught-up sync while
    // the worker serves the old Main's state indefinitely. A restarted Main
    // presents the same proof, so adoption is a no-op refresh; the reset must
    // therefore happen on every accepted join, not only on a Main change.
    //
    // Zero costs one full snapshot per join and cannot collide with anything,
    // because the Main's first issued version is 1.
    node_state.reset_rules_version_for_new_main();

    // Store encrypted CA key for failover if the main provided one.
    if let Some(enc_b64) = resp.encrypted_ca_key_b64 {
        match base64::engine::general_purpose::STANDARD.decode(&enc_b64) {
            Ok(enc_bytes) => {
                *node_state.ca_key_encrypted.lock() = Some(enc_bytes);
                debug!("Stored encrypted CA key from JoinResponse");
            }
            Err(e) => warn!("Failed to decode encrypted_ca_key_b64: {e}"),
        }
    }
}

/// Count and (rate-limited) log a refused `JoinResponse`.
fn refuse_join_response(node_state: &NodeState, auth_id: &str, why: &str) {
    record_budget_event(BudgetEvent::ClusterJoinResponseRefused);
    if node_state.warn_allowed(auth_id, "join_response_refused") {
        warn!(responder = %auth_id, "Refusing JoinResponse: {why}");
    } else {
        debug!(responder = %auth_id, "Refusing JoinResponse: {why}");
    }
}

/// Route an inbound message received from a peer.
///
/// `auth_id` is the identity proven by the peer's mTLS certificate (H-9);
/// messages whose self-declared identity does not match it are dropped.
/// `peer_addr` is the address this node dialled.
async fn dispatch_incoming(
    msg: ClusterMessage,
    node_state: &NodeState,
    auth_id: &str,
    link: &LinkState,
    peer_addr: SocketAddr,
) {
    match msg {
        ClusterMessage::Heartbeat(hb) => {
            node_state
                .handle_heartbeat(auth_id, &hb, unix_ms(), Some(peer_addr))
                .await;
        }

        ClusterMessage::JoinResponse(resp) => {
            handle_join_response(resp, node_state, auth_id, link, peer_addr).await;
        }

        ClusterMessage::ElectionVote(vote) => {
            if let Some(voter_id) = vote.voter_id {
                // H-9 (core): a vote grant may only be attributed to the peer that
                // actually signed this connection. This blocks a peer from forging
                // an arbitrary voter_id to single-handedly manufacture a majority.
                if voter_id != auth_id {
                    warn!(
                        declared = %voter_id,
                        authenticated = %auth_id,
                        candidate = %vote.candidate_id,
                        "Dropping vote grant: voter_id does not match peer certificate identity"
                    );
                    return;
                }
                // This is a vote-grant echo addressed to us as the candidate.
                if vote.candidate_id == node_state.node_id {
                    // H-12: a grant only counts with its signature attached. An
                    // unsigned echo — a pre-H-12 peer, or a peer trying to have
                    // its bare word counted — adds nothing to the ballot.
                    let Some(grant) = vote.grant.as_ref() else {
                        warn!(
                            voter = %voter_id,
                            term = vote.term,
                            "Ignoring unsigned vote grant; the peer must be upgraded to a signed-ballot build"
                        );
                        return;
                    };
                    if node_state.election.record_grant(vote.term, grant, &voter_id) {
                        debug!(voter = %voter_id, term = vote.term, "Signed vote grant received");
                    }
                }
            } else {
                debug!(
                    candidate = %vote.candidate_id,
                    term = vote.term,
                    "Unexpected vote request on client recv path"
                );
            }
        }

        ClusterMessage::PreVote(pre) => {
            let Some(voter_id) = pre.voter_id.as_deref() else {
                debug!(candidate = %pre.candidate_id, "Unexpected pre-vote request on client recv path");
                return;
            };
            // H-9: a pre-vote grant binds to the link identity.
            if voter_id != auth_id {
                warn!(
                    declared = %voter_id,
                    authenticated = %auth_id,
                    "Dropping pre-vote grant: voter_id does not match peer certificate identity"
                );
                return;
            }
            if pre.candidate_id == node_state.node_id && node_state.election.record_prevote(pre.term, auth_id) {
                debug!(voter = %auth_id, term = pre.term, "Pre-vote grant received");
            }
        }

        ClusterMessage::ElectionResult(result) => {
            apply_election_result(node_state, auth_id, &result, Some(peer_addr)).await;
        }

        // ── Data-plane sync (responses / pushes from the Main) ──────────────
        ClusterMessage::RuleSyncResponse(response) => {
            // Reply to our pull, or an unsolicited incremental push. Applied
            // only when the sender is the authenticated Main (H-9).
            crate::sync::apply_incoming_rule_sync(node_state, auth_id, response).await;
        }

        ClusterMessage::ConfigSync(sync) => {
            crate::sync::apply_incoming_config_sync(node_state, auth_id, &sync).await;
        }

        ClusterMessage::ApiForwardResponse(response) => {
            node_state.pending_forwards.resolve(response).await;
        }

        ClusterMessage::QuotaAcquireResponse(decision) => {
            node_state.quota.resolve_response(decision);
        }

        ClusterMessage::NodeLeave { node_id } => {
            // H-9: a node may only announce its own departure.
            if node_id != auth_id {
                warn!(
                    declared = %node_id,
                    authenticated = %auth_id,
                    "Dropping NodeLeave: node_id does not match peer certificate identity"
                );
                return;
            }
            node_state.remove_peer(&node_id).await;
        }

        other => {
            debug!(
                msg_type = ?std::mem::discriminant(&other),
                "Unhandled cluster message from peer"
            );
        }
    }
}

#[allow(clippy::cast_possible_truncation)]
fn unix_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::StorageMode;
    use crate::protocol::{
        ClusterState, ElectionResult, ElectionVote, GenesisProof, Heartbeat, NodeInfo, PreVote, SignedGrant,
    };
    use crate::test_support::TestPki;
    use waf_common::config::{ClusterConfig, NodeRole};

    fn node(id: &str) -> Arc<NodeState> {
        let cfg = ClusterConfig {
            node_id: id.to_string(),
            ..ClusterConfig::default()
        };
        Arc::new(NodeState::new(cfg, StorageMode::Full).expect("NodeState::new"))
    }

    fn node_with_identity(id: &str, pki: &TestPki) -> Arc<NodeState> {
        let n = node(id);
        n.attach_cluster_identity(pki.identity(id));
        n
    }

    fn member_node(id: &str, members: &[&str], pki: &TestPki) -> Arc<NodeState> {
        let cfg = ClusterConfig {
            node_id: id.to_string(),
            members: members.iter().map(|s| (*s).to_string()).collect(),
            ..ClusterConfig::default()
        };
        let n = Arc::new(NodeState::new(cfg, StorageMode::Full).expect("NodeState::new"));
        n.attach_cluster_identity(pki.identity(id));
        n
    }

    fn peer_addr() -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 16851))
    }

    /// A v2 link with no outstanding join.
    fn idle_link() -> LinkState {
        LinkState::new(LinkVersion::V2)
    }

    /// A v2 link whose `JoinRequest` was just written.
    fn joining_link() -> LinkState {
        let link = LinkState::new(LinkVersion::V2);
        link.mark_join_sent(unix_ms());
        link
    }

    async fn dispatch(msg: ClusterMessage, n: &NodeState, auth_id: &str, link: &LinkState) {
        dispatch_incoming(msg, n, auth_id, link, peer_addr()).await;
    }

    fn vote_grant(candidate: &str, voter: &str, term: u64, grant: Option<SignedGrant>) -> ClusterMessage {
        ClusterMessage::ElectionVote(ElectionVote {
            term,
            candidate_id: candidate.to_string(),
            last_log_index: 0,
            voter_id: Some(voter.to_string()),
            grant,
            log_term: 0,
            epoch: None,
        })
    }

    /// A genesis proof for `node_id` in a fresh epoch, signed with the key of
    /// `pki`'s cluster CA.
    fn genesis(pki: &crate::crypto::ca::CertificateAuthority, node_id: &str) -> GenesisProof {
        let epoch = crate::test_support::TestPki::epoch(unix_ms());
        crate::crypto::vote::sign_genesis(pki.key_pem(), node_id, &epoch).expect("genesis proof")
    }

    /// A cluster CA plus identities under it, with access to the CA key so
    /// genesis proofs can be signed (the shared `TestPki` keeps its CA private).
    struct GenesisPki {
        ca: crate::crypto::ca::CertificateAuthority,
    }

    impl GenesisPki {
        fn new() -> Self {
            let _ = rustls::crypto::ring::default_provider().install_default();
            Self {
                ca: crate::crypto::ca::CertificateAuthority::generate(365).expect("CA"),
            }
        }

        fn identity(&self, node_id: &str) -> Arc<crate::crypto::vote::ClusterIdentity> {
            let cert = crate::crypto::node_cert::NodeCertificate::generate(node_id, &self.ca, 365).expect("cert");
            let ca_der = self.ca.cert_der().expect("CA DER");
            Arc::new(
                crate::crypto::vote::ClusterIdentity::new(&cert.cert_pem, &cert.key_pem, &ca_der).expect("identity"),
            )
        }

        fn genesis(&self, node_id: &str) -> GenesisProof {
            genesis(&self.ca, node_id)
        }

        fn grants(&self, voters: &[&str], term: u64, candidate: &str) -> Vec<SignedGrant> {
            voters
                .iter()
                .map(|v| self.identity(v).sign_grant(None, term, candidate))
                .collect()
        }
    }

    /// A node that started a minute ago, so its discovery window is over.
    fn joiner(id: &str, members: &[&str], pki: &GenesisPki) -> Arc<NodeState> {
        joiner_started_at(id, members, pki, unix_ms().saturating_sub(60_000))
    }

    fn joiner_started_at(id: &str, members: &[&str], pki: &GenesisPki, started_ms: u64) -> Arc<NodeState> {
        let cfg = ClusterConfig {
            node_id: id.to_string(),
            members: members.iter().map(|s| (*s).to_string()).collect(),
            ..ClusterConfig::default()
        };
        let n = Arc::new(NodeState::new_at(cfg, StorageMode::Full, started_ms).expect("NodeState::new_at"));
        n.attach_cluster_identity(pki.identity(id));
        n
    }

    fn join_response(accepted: bool, main_node_id: &str, term: u64, proof: Option<MainProof>) -> ClusterMessage {
        ClusterMessage::JoinResponse(JoinResponse {
            accepted,
            reason: None,
            node_cert_pem: String::new(),
            ca_cert_pem: String::new(),
            cluster_state: ClusterState {
                main_node_id: main_node_id.to_string(),
                nodes: Vec::new(),
                rules_version: 0,
                config_version: 0,
                term,
            },
            encrypted_ca_key_b64: None,
            main_proof: proof,
        })
    }

    #[tokio::test]
    async fn forged_voter_id_vote_grant_is_dropped() {
        let pki = TestPki::new();
        let c = node_with_identity("candidate-C", &pki);
        let term = c.election.increment_term_and_vote_for_self();
        assert_eq!(c.election.vote_count_for_term(term), 1, "self-vote only");

        // Peer authenticated as "peer-P" forges a grant from "ghost-majority" —
        // and signs it with a real key, so only the H-9 binding catches it.
        let ghost = pki.grant("ghost-majority", term, "candidate-C");
        dispatch(
            vote_grant("candidate-C", "ghost-majority", term, Some(ghost)),
            &c,
            "peer-P",
            &idle_link(),
        )
        .await;
        assert_eq!(
            c.election.vote_count_for_term(term),
            1,
            "forged voter_id must not inflate the ballot"
        );

        // A grant genuinely attributable to the authenticated peer IS counted.
        let real = pki.grant("peer-P", term, "candidate-C");
        dispatch(
            vote_grant("candidate-C", "peer-P", term, Some(real)),
            &c,
            "peer-P",
            &idle_link(),
        )
        .await;
        assert_eq!(
            c.election.vote_count_for_term(term),
            2,
            "authenticated voter must be counted"
        );
    }

    /// A peer whose `voter_id` matches its certificate but whose grant is not
    /// signed (a pre-H-12 build, or a peer hoping its word is enough) adds
    /// nothing to the ballot.
    #[tokio::test]
    async fn unsigned_vote_grant_is_not_counted() {
        let pki = TestPki::new();
        let c = node_with_identity("candidate-C", &pki);
        let term = c.election.increment_term_and_vote_for_self();

        dispatch(
            vote_grant("candidate-C", "peer-P", term, None),
            &c,
            "peer-P",
            &idle_link(),
        )
        .await;
        assert_eq!(
            c.election.vote_count_for_term(term),
            1,
            "an unsigned grant must not be counted"
        );

        // …nor does a signature for a different candidate, replayed at us.
        let elsewhere = pki.grant("peer-P", term, "another-candidate");
        dispatch(
            vote_grant("candidate-C", "peer-P", term, Some(elsewhere)),
            &c,
            "peer-P",
            &idle_link(),
        )
        .await;
        assert_eq!(
            c.election.vote_count_for_term(term),
            1,
            "a grant addressed to another candidate must not be counted"
        );
    }

    /// Pre-vote echoes count only for the open round and only under the link
    /// identity.
    #[tokio::test]
    async fn prevote_echoes_bind_to_the_link_identity() {
        let pki = TestPki::new();
        let a = member_node("a", &["a", "b", "c"], &pki);
        a.election.begin_prevote(1);
        let echo = |voter: &str, term: u64| {
            ClusterMessage::PreVote(PreVote {
                term,
                candidate_id: "a".to_string(),
                log_term: 0,
                log_index: 0,
                voter_id: Some(voter.to_string()),
                epoch: None,
            })
        };
        dispatch(echo("c", 1), &a, "b", &idle_link()).await;
        assert_eq!(a.election.prevote_count(1), 0, "a forged voter id is not counted");
        dispatch(echo("b", 2), &a, "b", &idle_link()).await;
        assert_eq!(a.election.prevote_count(1), 0, "another round's echo is not counted");
        dispatch(echo("b", 1), &a, "b", &idle_link()).await;
        dispatch(echo("b", 1), &a, "b", &idle_link()).await;
        assert_eq!(a.election.prevote_count(1), 1, "one voter counts once");
    }

    /// **Attack ②** — a peer that answers a join while naming *another* node as
    /// Main is dropped (H-9).
    ///
    /// B11: the same check now runs inside `adopt_main` against the proof, so
    /// this test carries a genuine genesis proof for the third party.
    #[tokio::test]
    async fn join_response_naming_a_third_party_main_is_dropped() {
        let pki = GenesisPki::new();
        let n = joiner("worker-1", &[], &pki);
        let proof = MainProof::Genesis(pki.genesis("real-main"));
        dispatch(
            join_response(true, "real-main", 0, Some(proof)),
            &n,
            "rogue-seed",
            &joining_link(),
        )
        .await;
        assert!(
            n.main_node_id().await.is_none(),
            "a responder may not nominate a third party as Main"
        );
        assert_eq!(n.election.current_term_sync(), 0, "no term adopted from a dropped join");
    }

    /// M-16: a seed outside the declared membership can never become our Main.
    ///
    /// B11: adoption needs a Main proof; `cluster_state.term` alone no longer
    /// moves the term. The declared Main proves itself with a quorum
    /// certificate for term 2, and that is the term adopted.
    #[tokio::test]
    async fn join_response_from_undeclared_member_is_dropped() {
        let pki = GenesisPki::new();
        let n = joiner("worker-1", &["worker-1", "main-A"], &pki);

        let stranger = MainProof::Genesis(pki.genesis("stranger"));
        dispatch(
            join_response(true, "stranger", 0, Some(stranger)),
            &n,
            "stranger",
            &joining_link(),
        )
        .await;
        assert!(n.main_node_id().await.is_none());

        // The declared Main is accepted, and its proof's term is adopted.
        let qc = ElectionResult {
            term: 2,
            elected_id: "main-A".to_string(),
            grants: pki.grants(&["main-A", "worker-1"], 2, "main-A"),
            epoch: None,
        };
        dispatch(
            join_response(true, "main-A", 2, Some(MainProof::Elected(qc))),
            &n,
            "main-A",
            &joining_link(),
        )
        .await;
        assert_eq!(n.main_node_id().await.as_deref(), Some("main-A"));
        assert_eq!(
            n.election.current_term_sync(),
            2,
            "a joined node adopts the proven term so later results verify"
        );
    }

    /// A rejected join must not record a Main or move the term.
    #[tokio::test]
    async fn rejected_join_response_records_nothing() {
        let pki = GenesisPki::new();
        let n = joiner("worker-1", &[], &pki);
        let proof = MainProof::Genesis(pki.genesis("main-A"));
        dispatch(
            join_response(false, "main-A", 9, Some(proof)),
            &n,
            "main-A",
            &joining_link(),
        )
        .await;
        assert!(n.main_node_id().await.is_none());
        assert_eq!(n.election.current_term_sync(), 0);
    }

    /// T6 (unit half, CL-02): a `JoinResponse` with nothing outstanding is
    /// refused however good its proof, and its node list is never registered.
    #[tokio::test]
    async fn unsolicited_join_response_is_refused() {
        let pki = GenesisPki::new();
        let n = joiner("b", &[], &pki);
        let mut msg = join_response(true, "c", 1_000, Some(MainProof::Genesis(pki.genesis("c"))));
        if let ClusterMessage::JoinResponse(r) = &mut msg {
            r.cluster_state.nodes = (1..=5)
                .map(|i| NodeInfo {
                    node_id: format!("p{i}"),
                    hostname: String::new(),
                    version: String::new(),
                    listen_addr: format!("127.0.0.{i}:1"),
                    admin_addr: None,
                    capabilities: Vec::new(),
                })
                .collect();
        }
        dispatch(msg, &n, "c", &idle_link()).await;
        assert!(n.main_node_id().await.is_none());
        assert_eq!(n.election.current_term_sync(), 0);
        assert!(n.peers.read().await.is_empty(), "no phantom peers");
        assert_eq!(n.quorum_total().await, 1);
    }

    /// T7 (unit half): an answer to an outstanding request still needs a proof
    /// that verifies, and the slot is single use.
    #[tokio::test]
    async fn join_response_needs_a_verifying_proof() {
        let pki = GenesisPki::new();
        let foreign = GenesisPki::new();
        let n = joiner("b", &["a", "b", "c"], &pki);

        // (a) no proof
        dispatch(join_response(true, "c", 0, None), &n, "c", &joining_link()).await;
        // (b) a self-only ballot
        let self_only = ElectionResult {
            term: 1,
            elected_id: "c".to_string(),
            grants: pki.grants(&["c"], 1, "c"),
            epoch: None,
        };
        dispatch(
            join_response(true, "c", 1, Some(MainProof::Elected(self_only))),
            &n,
            "c",
            &joining_link(),
        )
        .await;
        // (c) genesis under a foreign CA
        let forged = MainProof::Genesis(foreign.genesis("c"));
        dispatch(join_response(true, "c", 0, Some(forged)), &n, "c", &joining_link()).await;
        // (d) a valid genesis proof for somebody else
        let borrowed = MainProof::Genesis(pki.genesis("a"));
        dispatch(join_response(true, "a", 0, Some(borrowed)), &n, "c", &joining_link()).await;
        assert!(n.main_node_id().await.is_none(), "every variant is refused");
        assert_eq!(n.election.current_term_sync(), 0);

        // A QC whose term disagrees with the advertised term is refused.
        let qc = ElectionResult {
            term: 1,
            elected_id: "a".to_string(),
            grants: pki.grants(&["a", "b"], 1, "a"),
            epoch: None,
        };
        dispatch(
            join_response(true, "a", 7, Some(MainProof::Elected(qc.clone()))),
            &n,
            "a",
            &joining_link(),
        )
        .await;
        assert!(n.main_node_id().await.is_none());

        // The real Main's proof on an outstanding request is adopted, once.
        let link = joining_link();
        let real = join_response(true, "a", 0, Some(MainProof::Genesis(pki.genesis("a"))));
        dispatch(real.clone(), &n, "a", &link).await;
        assert_eq!(n.main_node_id().await.as_deref(), Some("a"));
        assert!(!link.take_join_slot(unix_ms()), "the slot was consumed");
        let peer = n.peers.read().await.iter().find(|p| p.node_id == "a").cloned();
        assert_eq!(
            peer.map(|p| p.addr),
            Some(peer_addr()),
            "the Main is registered at the address this node dialled"
        );
    }

    /// A join answer whose QC arrives during the discovery window is held
    /// back, not refused (B11, Addendum 1): nothing is adopted yet, the
    /// answer's CA-key blob is dropped, and the claim is replayed once the
    /// window is over.
    #[tokio::test]
    async fn join_answer_in_the_discovery_window_is_held_back_not_refused() {
        let pki = GenesisPki::new();
        let n = joiner_started_at("b", &["a", "b", "c"], &pki, unix_ms());
        assert!(n.in_discovery_window(unix_ms()));
        let qc = ElectionResult {
            term: 1,
            elected_id: "a".to_string(),
            grants: pki.grants(&["a", "c"], 1, "a"),
            epoch: None,
        };
        let mut msg = join_response(true, "a", 1, Some(MainProof::Elected(qc)));
        if let ClusterMessage::JoinResponse(r) = &mut msg {
            r.encrypted_ca_key_b64 = Some(base64::engine::general_purpose::STANDARD.encode(b"blob"));
        }
        dispatch(msg, &n, "a", &joining_link()).await;
        assert!(n.main_node_id().await.is_none(), "held back, not adopted");
        assert!(n.ca_key_encrypted.lock().is_none(), "the CA-key blob is dropped");

        let after_window = n.discovery_end_ms();
        assert_eq!(n.flush_pending_claim(after_window).await, Some(AdoptOutcome::Adopted));
        assert_eq!(n.main_node_id().await.as_deref(), Some("a"));
    }

    #[test]
    fn join_slot_expires() {
        let link = LinkState::new(LinkVersion::V2);
        assert!(!link.take_join_slot(1_000), "nothing outstanding");
        link.mark_join_sent(1_000);
        assert!(!link.take_join_slot(1_000 + JOIN_REPLY_TIMEOUT_MS + 1), "late");
        link.mark_join_sent(1_000);
        assert!(link.take_join_slot(1_000 + JOIN_REPLY_TIMEOUT_MS));
        assert!(!link.take_join_slot(1_000 + JOIN_REPLY_TIMEOUT_MS), "single use");
    }

    #[tokio::test]
    async fn reconnect_drops_stale_election_traffic_only() {
        let (tx, mut rx) = mpsc::channel(8);
        tx.try_send(ClusterMessage::PreVote(PreVote {
            term: 1,
            candidate_id: "a".to_string(),
            log_term: 0,
            log_index: 0,
            voter_id: None,
            epoch: None,
        }))
        .expect("queue");
        tx.try_send(vote_grant("a", "b", 1, None)).expect("queue");
        tx.try_send(ClusterMessage::NodeLeave {
            node_id: "a".to_string(),
        })
        .expect("queue");
        let kept = drain_stale(&mut rx);
        assert_eq!(kept.len(), 1);
        assert!(matches!(kept.first(), Some(ClusterMessage::NodeLeave { .. })));
    }

    #[test]
    fn a_stable_link_starts_the_backoff_again_and_a_short_one_does_not() {
        let mut backoff = Backoff::new();
        let unreachable: Vec<u64> = (0..8).map(|_| backoff.after_failure(None)).collect();
        assert_eq!(unreachable, [500, 1_000, 2_000, 4_000, 8_000, 16_000, 30_000, 30_000]);

        // The peer came back and stayed: its next loss is redialled at once.
        assert_eq!(backoff.after_failure(Some(STABLE_LINK)), 500);
        // Then it flaps: every link is lost again before it is stable.
        let flap = Some(STABLE_LINK.saturating_sub(Duration::from_millis(1)));
        let flapping: Vec<u64> = (0..7).map(|_| backoff.after_failure(flap)).collect();
        assert_eq!(flapping, [1_000, 2_000, 4_000, 8_000, 16_000, 30_000, 30_000]);
        assert_eq!(backoff.after_failure(Some(Duration::from_secs(3_600))), 500);
    }

    /// Serve `n` on a socket of its own until the returned endpoint is closed.
    fn serve_node(n: &Arc<NodeState>, pki: &TestPki) -> quinn::Endpoint {
        let cert = pki.node_cert(&n.node_id);
        let server =
            crate::transport::server::ClusterServer::new(peer_addr(), pki.ca_der(), cert.cert_pem, cert.key_pem);
        let endpoint = quinn::Endpoint::server(
            server.server_config().expect("server config"),
            SocketAddr::from(([127, 0, 0, 1], 0)),
        )
        .expect("endpoint");
        tokio::spawn(crate::transport::server::accept_loop(endpoint.clone(), Arc::clone(n)));
        endpoint
    }

    fn client_of(id: &str, peer: &impl ToString, pki: &TestPki) -> ClusterClient {
        let cert = pki.node_cert(id);
        ClusterClient::new(peer, id.to_string(), pki.ca_der(), cert.cert_pem, cert.key_pem)
    }

    /// The back-off only knows a link was up because `connect_and_run` says so
    /// when it fails, which is how the loss of every link is reported.
    #[tokio::test]
    async fn a_lost_link_is_told_from_one_that_never_came_up() {
        let pki = TestPki::new();
        let (a, b) = (node("a"), node("b"));
        let endpoint = serve_node(&b, &pki);
        let addr = endpoint.local_addr().expect("address");
        let (_tx, mut rx) = mpsc::channel(4);

        // Refused: the seed is pinned to another node.
        let mut up_since = None;
        let pinned = client_of("a", &addr, &pki).with_expected_peer("c".to_string());
        assert!(pinned.connect_and_run(addr, &a, &mut rx, &mut up_since).await.is_err());
        assert!(up_since.is_none(), "a refused peer is not a link");

        let closer = async {
            while !a.has_dialled_link() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            endpoint.close(quinn::VarInt::from_u32(0), b"restart");
        };
        let client = client_of("a", &addr, &pki);
        let (ended, ()) = tokio::join!(client.connect_and_run(addr, &a, &mut rx, &mut up_since), closer);
        assert!(ended.is_err(), "a lost link is an error: {ended:?}");
        assert!(up_since.is_some(), "the link was up");
    }

    fn unresolved() -> std::io::Result<Option<SocketAddr>> {
        Err(std::io::Error::other("name or service not known"))
    }

    /// B's name does not resolve when A starts, then resolves, and after a
    /// restart B has another address. A must reach it each time.
    #[tokio::test]
    async fn a_seed_is_dialled_once_it_resolves_and_at_its_new_address() {
        let pki = TestPki::new();
        let (a, b) = (node("a"), node("b"));
        let (first, second) = (serve_node(&b, &pki), serve_node(&b, &pki));
        let first_addr = first.local_addr().expect("address");
        let second_addr = second.local_addr().expect("address");
        assert_ne!(first_addr, second_addr);

        let current = Arc::new(ParkingMutex::new(None));
        let lookups = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let lookup = {
            let (current, lookups) = (Arc::clone(&current), Arc::clone(&lookups));
            move |peer: String| {
                assert_eq!(peer, "node-b:16851", "the configured name is looked up");
                lookups.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let found = *current.lock();
                std::future::ready(found.map_or_else(unresolved, |addr| Ok(Some(addr))))
            }
        };
        let (_tx, rx) = mpsc::channel(4);
        let client = client_of("a", &"node-b:16851", &pki).with_expected_peer("b".to_string());
        let dialler = tokio::spawn(client.run_with_lookup(Arc::clone(&a), rx, lookup));

        let linked = async |want: bool| {
            let reached = async {
                while a.has_dialled_link() != want {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(10), reached)
                .await
                .unwrap_or_else(|_| panic!("has_dialled_link() did not become {want}"));
        };

        while lookups.load(std::sync::atomic::Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(!a.has_dialled_link());
        *current.lock() = Some(first_addr);
        linked(true).await;
        assert_eq!(first.open_connections(), 1);

        *current.lock() = Some(second_addr);
        first.close(quinn::VarInt::from_u32(0), b"restart");
        linked(false).await;
        linked(true).await;
        assert_eq!(second.open_connections(), 1, "the new address is dialled");
        dialler.abort();
    }

    #[test]
    fn a_failed_lookup_keeps_the_last_address_and_is_reported_once() {
        let (one, two) = (peer_addr(), SocketAddr::from(([127, 0, 0, 2], 16851)));
        let mut seed = SeedAddress::default();
        assert_eq!(seed.update("b:1", unresolved()), None);
        let reported = seed.warned_at;
        assert!(reported.is_some());
        assert_eq!(seed.update("b:1", Ok(None)), None);
        assert_eq!(seed.warned_at, reported, "the same outage is not reported again");

        assert_eq!(seed.update("b:1", Ok(Some(one))), Some(one));
        assert!(seed.warned_at.is_none(), "the next outage is a new one");
        assert_eq!(seed.update("b:1", Ok(Some(two))), Some(two));
        assert_eq!(
            seed.update("b:1", unresolved()),
            Some(two),
            "dial the last known address"
        );
        assert!(seed.warned_at.is_some());
    }

    /// Seeds are resolved with `tokio::net::lookup_host`, which accepts a
    /// bracketed v6 literal as well as a hostname.
    #[tokio::test]
    async fn seed_resolution_accepts_bracketed_ipv6_literals() {
        assert_eq!(
            lookup("[2001:db8::1]:16851".to_string()).await.ok().flatten(),
            Some("[2001:db8::1]:16851".parse().expect("v6 seed"))
        );
        assert_eq!(
            lookup("10.0.0.2:16851".to_string()).await.ok().flatten(),
            Some("10.0.0.2:16851".parse().expect("v4 seed"))
        );
        // An unbracketed v6 literal is *resolver-dependent*: glibc's
        // `getaddrinfo` splits at the last colon and happens to accept
        // `2001:db8::1:16851`, other resolvers reject it. Do not assert which —
        // assert only that it can never resolve to some *other* address, so an
        // operator who omits the brackets is either served correctly or told
        // by a warning, never silently pointed somewhere else.
        if let Ok(Some(addr)) = lookup("2001:db8::1:16851".to_string()).await {
            assert_eq!(addr, "[2001:db8::1]:16851".parse().expect("v6 seed"));
        }
    }

    #[test]
    fn an_unresolved_name_is_looked_up_at_least_every_five_seconds() {
        let mut backoff = Backoff::new();
        let delays: Vec<u64> = (0..7).map(|_| backoff.after_unresolved()).collect();
        assert_eq!(delays, [500, 1_000, 2_000, 4_000, 5_000, 5_000, 5_000]);
    }

    #[test]
    fn prevote_needs_a_v2_link() {
        let pre = ClusterMessage::PreVote(PreVote {
            term: 1,
            candidate_id: "a".to_string(),
            log_term: 0,
            log_index: 0,
            voter_id: None,
            epoch: None,
        });
        assert_eq!(pre.min_version(), LinkVersion::V2);
        assert_eq!(vote_grant("a", "b", 1, None).min_version(), LinkVersion::V1);
        assert!(pre.min_version() > LinkVersion::V1);
    }

    // ── Dial-time socket family ─────────────────────────────────────────────
    #[test]
    fn ephemeral_bind_follows_the_peer_family() {
        let v4: SocketAddr = "192.0.2.10:16851".parse().expect("v4 peer");
        assert_eq!(
            ephemeral_bind_for(v4).to_string(),
            "0.0.0.0:0",
            "the v4 path must keep the exact bind it has always used"
        );

        let v6: SocketAddr = "[2001:db8::1]:16851".parse().expect("v6 peer");
        assert_eq!(ephemeral_bind_for(v6).to_string(), "[::]:0");

        // A v4-mapped literal parses as IPv6 and must be dialled from a v6
        // socket — a v4 socket cannot send to `::ffff:a.b.c.d` at all.
        let mapped: SocketAddr = "[::ffff:192.0.2.10]:16851".parse().expect("mapped peer");
        assert!(mapped.is_ipv6());
        assert_eq!(ephemeral_bind_for(mapped).to_string(), "[::]:0");
    }

    /// The bind must be usable, not merely well-formed: bind both families for
    /// real and confirm the socket that comes back is in the family the peer
    /// needs. This is the step that failed before the fix — a `0.0.0.0` socket
    /// has no route to any v6 address.
    #[test]
    fn ephemeral_bind_produces_a_socket_that_can_reach_the_peer() {
        use std::net::UdpSocket;

        let v4_peer: SocketAddr = "127.0.0.1:16851".parse().expect("v4 peer");
        let sock = UdpSocket::bind(ephemeral_bind_for(v4_peer)).expect("bind v4 ephemeral socket");
        assert!(sock.connect(v4_peer).is_ok(), "v4 socket must reach a v4 peer");

        // On a kernel booted with `ipv6.disable=1` there are no v6 sockets at
        // all, so the v6 half simply does not apply — and nothing is broken
        // there, because the v4 assertion above already proved the path in use
        // on such a host is untouched.
        let v6_peer: SocketAddr = "[::1]:16851".parse().expect("v6 peer");
        if let Ok(sock) = UdpSocket::bind(ephemeral_bind_for(v6_peer)) {
            assert!(sock.connect(v6_peer).is_ok(), "v6 socket must reach a v6 peer");
            // The regression itself: the address the code used to hardcode
            // cannot reach this peer.
            let legacy = UdpSocket::bind("0.0.0.0:0").expect("bind legacy v4 socket");
            assert!(
                legacy.connect(v6_peer).is_err(),
                "a v4-bound socket must not be able to reach a v6 peer; \
                 if this ever passes the fix is no longer load-bearing"
            );
        }
    }

    #[tokio::test]
    async fn inbound_heartbeat_with_mismatched_identity_is_dropped() {
        let n = node("self");
        let hb = ClusterMessage::Heartbeat(Heartbeat {
            sequence: 1,
            timestamp_ms: 0,
            node_id: "victim".to_string(),
            role: NodeRole::Main,
            uptime_secs: 0,
            cpu_percent: 0.0,
            memory_used_bytes: 0,
            total_requests: 0,
            blocked_requests: 0,
            rules_version: 0,
            config_version: 0,
            main_proof: None,
        });
        dispatch(hb, &n, "peer-P", &idle_link()).await;
        let registered = { n.peers.read().await.iter().any(|p| p.node_id == "victim") };
        assert!(!registered, "forged inbound heartbeat must not register a peer");
    }
}
