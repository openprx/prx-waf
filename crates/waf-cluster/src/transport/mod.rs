pub mod client;
pub mod frame;
pub mod identity;
pub mod server;

use std::net::SocketAddr;

use tracing::{debug, warn};

use crate::election::DenyReason;
use crate::node::{AdoptPath, MainClaim, NodeState};
use crate::protocol::{ClusterMessage, ElectionResult};

/// Reason a node that is not the Main gives for refusing a join (N-M).
///
/// Expected during a failover or when a worker's seed list contains other
/// workers, so the client logs it at debug rather than warn.
pub(crate) const JOIN_REJECT_NOT_MAIN: &str = "responder is not the cluster main";

/// ALPN of the B11 cluster protocol: adds `PreVote` and the Main proofs.
pub(crate) const ALPN_V2: &[u8] = b"prx-cluster/2";
/// ALPN of the pre-B11 cluster protocol, still accepted for rolling upgrades.
pub(crate) const ALPN_V1: &[u8] = b"prx-cluster/1";

/// The ALPN list both sides offer, newest first.
pub(crate) fn alpn_protocols() -> Vec<Vec<u8>> {
    vec![ALPN_V2.to_vec(), ALPN_V1.to_vec()]
}

/// Protocol version negotiated on one link (B11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LinkVersion {
    /// `prx-cluster/1`: a pre-B11 peer. Never sent a `PreVote`.
    V1,
    /// `prx-cluster/2`.
    V2,
}

/// The link version a connection negotiated, read once from its handshake.
///
/// Anything other than `prx-cluster/2` (including no ALPN at all) is treated
/// as v1, the conservative choice: a v1 peer tears its stream down on a
/// message tag it does not know.
pub(crate) fn link_version(conn: &quinn::Connection) -> LinkVersion {
    let negotiated = conn
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|data| data.protocol);
    if negotiated.as_deref() == Some(ALPN_V2) {
        LinkVersion::V2
    } else {
        LinkVersion::V1
    }
}

impl ClusterMessage {
    /// The oldest link version that can carry this message.
    pub(crate) const fn min_version(&self) -> LinkVersion {
        match self {
            Self::PreVote(_) => LinkVersion::V2,
            _ => LinkVersion::V1,
        }
    }
}

/// Count and log a denied vote or pre-vote (B11).
///
/// Only the takeover signals — a request to depose a Main this node is, or can
/// hear — are counted and logged at WARN, rate-limited per peer. The ordinary
/// denials of an election (a stale term, a split vote) stay at debug.
pub(crate) fn note_vote_denial(node_state: &NodeState, auth_id: &str, term: u64, reason: DenyReason, kind: &str) {
    if reason.is_takeover_signal() {
        waf_common::metrics::record_budget_event(waf_common::metrics::BudgetEvent::ClusterVoteDenied);
        if node_state.warn_allowed(auth_id, "vote_denied") {
            warn!(
                candidate = %auth_id,
                term,
                kind,
                %reason,
                "Denied a {kind} while a live cluster Main exists: possible takeover attempt by {auth_id}"
            );
        }
    } else {
        debug!(candidate = %auth_id, term, kind, %reason, "Denied {kind}");
    }
}

/// Apply an inbound `ElectionResult`, shared by the server and client recv paths.
///
/// # Security (H-9 + H-12 + B11)
///
/// * **H-9** — the winner named in the message must be the peer that actually
///   authenticated this connection, so no node can announce a result on behalf
///   of another.
/// * **H-12 / B11** — the result is a Main proof, and it goes through
///   [`NodeState::adopt_main`], the single writer of the verified Main: the
///   ballot is recounted, and a proof is refused when it conflicts with the
///   Main this node follows in the same term, when this node still hears a live
///   Main and the term is not strictly higher, or when it is stale.
///
/// A refused result changes nothing: no term, role or Main identity change.
/// `peer_addr` is the remote address of a link this node dialled (`None` on
/// the server path, where the remote port is ephemeral).
pub(crate) async fn apply_election_result(
    node_state: &NodeState,
    auth_id: &str,
    result: &ElectionResult,
    peer_addr: Option<SocketAddr>,
) {
    // H-9: only the winner itself may announce its own election result.
    if result.elected_id != auth_id {
        warn!(
            declared = %result.elected_id,
            authenticated = %auth_id,
            "Dropping ElectionResult: elected_id does not match peer certificate identity"
        );
        return;
    }
    debug!(
        elected = %result.elected_id,
        term = result.term,
        "ElectionResult received"
    );
    // A result for a term beyond ours is a catch-up from an election this node
    // did not take part in (or whose result it missed). The path is only a log
    // label: `adopt_main` ranks the claim by (epoch, term) either way.
    let path = if result.term > node_state.election.current_term_sync() {
        AdoptPath::Announcement
    } else {
        AdoptPath::Election
    };
    node_state
        .adopt_main(MainClaim::Elected(result), auth_id, path, peer_addr)
        .await;
}
