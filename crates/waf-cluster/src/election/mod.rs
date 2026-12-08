//! Raft-lite election state machine.
//!
//! Implements term tracking, vote granting, and role transitions.
//!
//! # Election flow
//!
//! 1. Worker waits a random timeout (150–300 ms).
//! 2. If no heartbeat from the main within that window (phi-accrual declares it
//!    dead), the worker transitions to **Candidate**.
//! 3. Candidate increments term, signs a grant for itself, broadcasts
//!    `ElectionVote{candidate_id: self, voter_id: None}` to all peers.
//! 4. Each peer that grants the vote echoes the `ElectionVote` back with
//!    `voter_id: Some(peer_id)` **and** a `SignedGrant` over `(term, candidate)`.
//! 5. Candidate verifies and counts incoming grants; when it reaches N/2+1
//!    (majority of total cluster size) it promotes itself to **Main** and
//!    broadcasts `ElectionResult` carrying every grant it collected.
//! 6. Every node that receives `ElectionResult` recounts those grants for itself
//!    and, if they are a majority, updates its term and role.
//!
//! # Split-brain prevention
//!
//! - Votes are only counted for the candidate's current term; stale-term votes
//!   are discarded.
//! - A node only wins if `vote_count >= (total_nodes / 2) + 1`.
//! - `ElectionResult` with `term < current_term` is silently ignored (fencing).
//! - Quorum is measured against the declared `members` list when configured, so
//!   a partitioned minority cannot shrink the denominator to suit itself.
//!
//! # Byzantine hardening (H-11 → H-12)
//!
//! `ElectionResult` used to be a *self-declared* claim: nothing in the message
//! proved that the votes it listed were ever cast. Before H-11 the receiver
//! adopted the announced winner as the authoritative Main after only checking
//! that the sender's mTLS identity matched `elected_id` (H-9), so **any** node
//! holding a valid cluster certificate could announce `ElectionResult { term:
//! u64::MAX, elected_id: self, voter_ids: [] }` and have the whole cluster
//! accept it — and, through the `is_current_main` gate, accept its rule and
//! config pushes.
//!
//! H-11 anchored acceptance to the one piece of unforgeable local evidence a
//! receiver had: its own vote in that term. That stopped zero-vote and
//! stuffed-ballot takeovers, but it could not stop a candidate that had really
//! collected a *minority* of votes from fabricating the rest of the ballot — the
//! nodes that had voted for it saw their own anchor hold and could not check the
//! other names. It also cost liveness, because a node that had voted for the
//! losing candidate could not corroborate the genuine winner either.
//!
//! H-12 removes the guesswork: every vote grant now carries a
//! [`crate::protocol::SignedGrant`], so `ElectionResult.grants` is a **quorum
//! certificate** that any holder of the cluster CA certificate can recount from
//! first principles — chain-validate each voter certificate, take the voter's
//! `node_id` from its SAN, verify the signature over `(term, elected_id)`, count
//! distinct declared members. [`ElectionManager::process_result`] accepts only
//! when that count is a majority. Forging one entry requires a voter's private
//! key; forging a quorum requires a majority of them. With the ballot verifiable
//! the local-vote anchor is gone, and with it the liveness debt it created.
//!
//! Term monotonicity is unchanged: any single message may advance the term by at
//! most [`MAX_TERM_JUMP`], and no unverified result advances it at all, so
//! `term: u64::MAX` cannot pin the cluster into a permanently un-electable
//! state. A node grants at most one vote per term (`voted_for`), which is what
//! makes two conflicting quorum certificates for one term impossible.
//!
//! # Takeover resistance (B11)
//!
//! H-12 made every *claim* of a won election verifiable, but it left the
//! election itself open: any member could ask for votes at `term + 1` at any
//! time, every node granted the first such request it saw, and nothing checked
//! that the cluster already had a Main it could hear. A single compromised
//! member could therefore win a genuine election against a healthy Main.
//!
//! B11 closes that with one grant predicate ([`ElectionManager::process_vote`],
//! [`ElectionManager::process_prevote`]), applied in a fixed order, which never
//! changes state when it denies:
//!
//! 1. the candidate is a declared member;
//! 2. it is main-eligible;
//! 3. this node is not itself the Main;
//! 4. this node is past its startup hold (and its discovery window);
//! 5. this node hears no live Main — not even the candidate itself — and
//!    (5a) the candidate is in this node's cluster epoch;
//! 6. the term is plausible (no clamping: a far-ahead request is denied);
//! 7. the candidate's log is at least as recent as ours;
//! 8. the candidate has not advanced our term within the cooldown;
//! 9. we have not voted for somebody else in that term;
//! 10. we can sign a grant.
//!
//! A non-binding pre-vote round runs the same checks before any term moves, so
//! a partitioned or misconfigured node can no longer inflate everybody's term.
//! [`TermState::commit`] is the only place `term`, `voted_for` and the epoch
//! change after construction, which is where B27 will persist them.
//!
//! # Cluster epochs (B11, Addendum 1)
//!
//! Terms live in memory until B27, so every restart put a node back at term 0,
//! and a quorum certificate from an earlier cluster lifetime outranked a live
//! Main after any restart. Every grant and every Main proof is therefore bound
//! to a *cluster epoch*: an incarnation the configured Main signs with the
//! cluster CA key at every process start (the genesis proof doubles as the
//! epoch certificate). Grants are signed over `(epoch, term, candidate)`
//! (`vote-grant/v2`), a voter grants only within its own epoch (check 5a), and
//! proofs are ranked by `(epoch, term)` in
//! [`crate::node::NodeState::adopt_main`]. Clusters without such a Main run in
//! the `legacy` epoch, which ranks below every minted one.
//!
//! The rank is the minter's wall clock, so an epoch certificate dated more than
//! [`MAX_EPOCH_CLOCK_SKEW_MS`] ahead of this node's clock is refused wherever
//! one is verified ([`ResultRejection::EpochAhead`]): one start with a clock far
//! ahead would otherwise open an epoch that outranks every later restart.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::Mutex as ParkingMutex;
use parking_lot::RwLock as ParkingRwLock;
use rand::Rng;
use tokio::time::Duration;
use tracing::{debug, info, warn};
use waf_common::config::NodeRole;

use crate::crypto::vote::{ClusterIdentity, EpochId};
use crate::node::{AdoptOutcome, AdoptPath, MainClaim, NodeState};
use crate::protocol::{ClusterMessage, ElectionResult, ElectionVote, GenesisProof, PreVote, SignedGrant};

/// Maximum number of terms a single vote or pre-vote request may advance this
/// node's term.
///
/// Requests further ahead than this are **denied** (B11; they used to be
/// clamped and then granted on the next request). What the bound prevents is a
/// single unverified message pinning the term at (or near) `u64::MAX`, which
/// would deadlock every future election. It does not apply to a fully verified
/// quorum certificate (B11 P3-2): one member cannot forge the term of a real
/// quorum, and a restarted node must be able to follow a Main whose term grew
/// past the ceiling.
pub const MAX_TERM_JUMP: u64 = 1024;

/// Fallback cap on the number of grants examined in one announced ballot.
///
/// Every entry costs a certificate path validation and a signature check, so an
/// authenticated-but-hostile peer must not be able to hand us an unbounded list.
/// When a `members` list is configured the real bound is its size — a legitimate
/// ballot cannot exceed it — and this constant only applies to clusters running
/// without a declared membership. No real cluster fields this many voters.
pub const MAX_BALLOT_GRANTS: usize = 512;

/// How often a Main attaches its proof to a heartbeat on each link (B11).
///
/// A Main that was partitioned away while the rest of the cluster elected a
/// successor learns from this announcement that it is stale and steps down; a
/// node that missed the original result catches up without a join; and a node
/// in its discovery window hears the current Main's proof at least once before
/// the window ends. Both proof kinds are announced, so a restarted configured
/// Main reclaims the cluster through the same path.
pub const ANNOUNCE_INTERVAL_MS: u64 = 5_000;

/// How far ahead of this node's wall clock an epoch certificate may be dated
/// (B11, fix round 2): 5 minutes.
///
/// Epochs rank by the minter's clock. A configured Main that once started with
/// its clock far ahead (an RTC in local time before NTP sync, a wrong or
/// spoofed NTP source) would open an epoch that outranks every epoch it mints
/// later with a correct clock, and a quorum certificate won in it would depose
/// the configured Main after every restart until real time caught up. Every
/// node therefore refuses an epoch certificate whose `issued_at_ms` is more
/// than this far ahead of its own clock, with a reason that names the clock.
/// Cluster clocks must agree within this bound (NTP), and the WARN that names
/// the clocks is worth an alert. A node whose clock lags by more refuses the
/// configured Main's new epoch and, until its clock is within this bound of
/// the epoch's date, behaves as a node without an epoch: it may grant and
/// follow an election without an epoch, which a compromised eligible member
/// can win (residual R2'). It does not fail closed.
pub const MAX_EPOCH_CLOCK_SKEW_MS: u64 = 300_000;

/// The vote this node granted, together with the term it was granted in.
///
/// Enforces the one-vote-per-term rule that makes two conflicting quorum
/// certificates for the same term impossible: this node signs a grant for at
/// most one candidate per term.
#[derive(Debug, Clone)]
struct GrantedVote {
    term: u64,
    candidate_id: String,
}

/// The cluster epoch this node is in (B11, Addendum 1): its id, and the
/// certificate that proves it. The certificate is kept whole so this node can
/// attach it to a quorum certificate it builds.
#[derive(Debug, Clone)]
struct NodeEpoch {
    id: EpochId,
    cert: GenesisProof,
}

/// Term, vote, epoch and per-candidate term-advance stamps, behind one lock so
/// that a vote decision and its commit are a single atomic step (no double
/// vote).
#[derive(Debug, Default)]
struct TermState {
    term: u64,
    voted_for: Option<GrantedVote>,
    /// Candidate id -> when (Unix ms) a vote for it last advanced our term.
    advanced_by: HashMap<String, u64>,
    /// The cluster epoch; `None` = legacy (no epoch learned).
    epoch: Option<NodeEpoch>,
}

impl TermState {
    fn epoch_id(&self) -> Option<EpochId> {
        self.epoch.as_ref().map(|e| e.id)
    }

    /// The single mutation point of `term`, `voted_for` and the epoch after
    /// construction.
    ///
    /// Without an epoch transition a higher `term` resets the vote. With one,
    /// the node enters `epoch` at `term` — which may be lower than before,
    /// because terms count within an epoch — and its vote and cooldown stamps
    /// are cleared. `vote` is then recorded when it is for the (new) current
    /// term. B27 persists the state here, before a grant echo leaves the node,
    /// and turns a failed write into a denial.
    fn commit(&mut self, term: u64, vote: Option<GrantedVote>, epoch: Option<NodeEpoch>) {
        if let Some(epoch) = epoch {
            self.epoch = Some(epoch);
            self.term = term;
            self.voted_for = None;
            self.advanced_by.clear();
        } else if term > self.term {
            self.term = term;
            self.voted_for = None;
        }
        if let Some(vote) = vote
            && vote.term == self.term
        {
            self.voted_for = Some(vote);
        }
    }
}

/// `true` when a request's epoch text names `own` (`None` = legacy on both
/// sides). A malformed id never matches.
fn same_epoch(requested: Option<&str>, own: Option<EpochId>) -> bool {
    requested.map_or_else(
        || own.is_none(),
        |text| EpochId::parse(text).is_ok_and(|id| own == Some(id)),
    )
}

/// The candidates' pre-vote round this node is running, if any.
#[derive(Debug, Default)]
struct PreVoteRound {
    term: u64,
    voters: HashSet<String>,
}

/// A log position, ordered lexicographically by `(term, index)` (B11).
///
/// On a worker it is `(term of the followed Main's proof, rule-registry
/// version)`, on the Main `(own term, changelog version)`. The registry version
/// is reset on every Main change, so the pair always refers to one Main's
/// numbering.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct LogPosition {
    pub term: u64,
    pub index: u64,
}

/// Everything outside the election manager that a vote decision depends on,
/// captured once per request (B11). Keeps [`ElectionManager`] free of transport
/// and async state.
#[derive(Debug, Clone)]
pub struct VoterView {
    pub now_ms: u64,
    pub self_is_main: bool,
    pub in_startup_hold: bool,
    /// `Some` only while this node hears a live, verified Main.
    pub live_main: Option<String>,
    pub log: LogPosition,
}

/// Why a vote or pre-vote was denied. A denial never changes state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    NotMember,
    Ineligible,
    SelfIsMain,
    StartupHold,
    LiveMain,
    StaleTerm,
    TermTooFar,
    StaleLog,
    TermAdvanceCooldown,
    AlreadyVoted,
    NoIdentity,
    /// The candidate is in another cluster epoch (B11, Addendum 1).
    EpochMismatch,
}

impl DenyReason {
    /// `true` for the denials that mean "a member asked to depose a Main this
    /// node can hear" — the takeover signal that is counted and logged at WARN.
    pub const fn is_takeover_signal(self) -> bool {
        matches!(self, Self::SelfIsMain | Self::LiveMain)
    }
}

impl fmt::Display for DenyReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::NotMember => "candidate is not a declared cluster member",
            Self::Ineligible => "candidate is not main-eligible",
            Self::SelfIsMain => "this node is the live cluster Main",
            Self::StartupHold => "this node is inside its startup hold",
            Self::LiveMain => "this node hears a live cluster Main",
            Self::StaleTerm => "term is not ahead of this node's term",
            Self::TermTooFar => "term is implausibly far ahead",
            Self::StaleLog => "candidate's log is behind this node's",
            Self::TermAdvanceCooldown => "candidate advanced this node's term too recently",
            Self::AlreadyVoted => "already voted for another candidate in this term",
            Self::NoIdentity => "no signing identity attached",
            Self::EpochMismatch => "candidate is in another cluster epoch",
        };
        f.write_str(text)
    }
}

/// Outcome of a vote request.
#[derive(Debug, Clone)]
pub enum VoteDecision {
    /// Granted: the signed grant to echo back to the candidate.
    Grant(SignedGrant),
    Deny(DenyReason),
}

/// Outcome of a pre-vote request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreVoteDecision {
    Grant,
    Deny(DenyReason),
}

/// Why a Main proof (a broadcast [`ElectionResult`] or a genesis proof) was not
/// accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultRejection {
    /// Term 0 is never the product of an election.
    ZeroTerm,
    /// The announced term is older than ours (classic fencing; only
    /// [`ElectionManager::process_result`] reports it — adoption ranks proofs).
    StaleTerm { result_term: u64, current_term: u64 },
    /// The winner is not part of the declared cluster membership (M-16).
    IneligibleWinner { elected_id: String },
    /// The winner is a member but not listed in `main_eligible` (B11).
    NotMainEligible { elected_id: String },
    /// The ballot carries more entries than we are willing to verify.
    BallotTooLarge { grants: usize, limit: usize },
    /// No cluster identity is attached, so no grant can be verified. Fail closed
    /// rather than trust an unverifiable ballot.
    NoClusterIdentity,
    /// The announced ballot holds no valid grant from the winner itself.
    WinnerNotInBallot { elected_id: String },
    /// The verified grants do not add up to a quorum.
    QuorumShortfall { counted: usize, quorum_total: usize },
    /// The result's epoch certificate does not verify, names an undeclared
    /// minter, or is from another epoch than this node's (B11, Addendum 1).
    EpochInvalid { reason: String },
    /// A genuine epoch certificate (a genesis proof, or a result's epoch
    /// certificate) is dated more than [`MAX_EPOCH_CLOCK_SKEW_MS`] ahead of
    /// this node's clock: the minter's clock was ahead, or this node's clock
    /// is behind.
    EpochAhead { epoch: EpochId, ahead_ms: u64 },
    /// The genesis proof names a node other than the peer presenting it.
    GenesisWrongNode { named: String, responder: String },
    /// The genesis proof does not verify under the cluster CA key.
    GenesisInvalid { reason: String },
}

impl fmt::Display for ResultRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroTerm => write!(f, "election result carries term 0"),
            Self::StaleTerm {
                result_term,
                current_term,
            } => write!(f, "stale term {result_term} < current term {current_term}"),
            Self::IneligibleWinner { elected_id } => {
                write!(f, "winner '{elected_id}' is not a declared cluster member")
            }
            Self::NotMainEligible { elected_id } => {
                write!(f, "winner '{elected_id}' is not listed in cluster.main_eligible")
            }
            Self::BallotTooLarge { grants, limit } => {
                write!(f, "announced ballot holds {grants} grants, over the {limit} limit")
            }
            Self::NoClusterIdentity => write!(
                f,
                "no cluster certificate identity is attached; vote grants cannot be verified"
            ),
            Self::WinnerNotInBallot { elected_id } => {
                write!(
                    f,
                    "announced ballot holds no valid grant from the winner '{elected_id}'"
                )
            }
            Self::QuorumShortfall { counted, quorum_total } => write!(
                f,
                "announced ballot holds {counted} verified vote(s), short of a majority of {quorum_total}"
            ),
            Self::EpochInvalid { reason } => write!(f, "election result's epoch is not valid here: {reason}"),
            Self::EpochAhead { epoch, ahead_ms } => write!(
                f,
                "cluster epoch {epoch} is dated {ahead_ms} ms ahead of this node's clock, more than the \
                 {MAX_EPOCH_CLOCK_SKEW_MS} ms allowed: the clock of the node that opened it is ahead, or this \
                 node's clock is behind; synchronise the cluster clocks (NTP)"
            ),
            Self::GenesisWrongNode { named, responder } => {
                write!(f, "genesis proof names '{named}' but was presented by '{responder}'")
            }
            Self::GenesisInvalid { reason } => write!(f, "genesis proof does not verify: {reason}"),
        }
    }
}

/// Outcome of validating a broadcast [`ElectionResult`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultDecision {
    /// The result was corroborated by local evidence; take this role and treat
    /// `elected_id` as the authoritative Main.
    Accepted(NodeRole),
    /// The result could not be corroborated and was ignored. No term, role or
    /// Main-identity state was changed.
    Rejected(ResultRejection),
}

impl ResultDecision {
    /// Returns `true` when the result was accepted.
    pub const fn is_accepted(&self) -> bool {
        matches!(self, Self::Accepted(_))
    }
}

/// Raft-lite election state machine shared by all transport handlers.
///
/// All lock operations are short-lived and never held across `.await` points.
pub struct ElectionManager {
    pub(crate) node_id: String,
    /// Term, vote and term-advance stamps (B11: one lock, so a vote decision
    /// and its commit cannot interleave with another).
    state: ParkingMutex<TermState>,
    /// Min/max random election timeout in milliseconds.
    timeout_min_ms: u64,
    timeout_max_ms: u64,
    /// How long one candidate's term advance blocks the next one by the same
    /// candidate: `max(4 × timeout_max_ms, 1000)`.
    term_advance_cooldown_ms: u64,
    /// Verified grants received by THIS node when it is a candidate.
    /// Map: term → voter node id → that voter's signed grant.
    votes_for_me: ParkingMutex<HashMap<u64, HashMap<String, SignedGrant>>>,
    /// Pre-votes received by THIS node for its current pre-vote round.
    prevotes: ParkingMutex<PreVoteRound>,
    /// Declared cluster membership (M-16). When non-empty, only votes from
    /// listed node ids are counted toward quorum; empty means "count any peer".
    members: ParkingRwLock<HashSet<String>>,
    /// Members that may stand and be followed as Main (B11). Empty = all.
    main_eligible: ParkingRwLock<HashSet<String>>,
    /// Certificate identity used to sign this node's grants and to verify
    /// everybody else's (H-12). Attached once the transport certificates are
    /// available; until then no ballot can be produced or accepted.
    identity: ParkingRwLock<Option<Arc<ClusterIdentity>>>,
    /// Number of Main proofs this node has started to verify (observability;
    /// lets the announcement no-op be shown to skip the work).
    verifications: AtomicU64,
    /// When this node last granted its vote to a candidate (Unix ms; 0 =
    /// never). A node that just granted does not stand itself for a while,
    /// so the candidate it voted for has time to announce its win (the Raft
    /// election-timer reset).
    last_grant_ms: AtomicU64,
}

impl ElectionManager {
    /// Create a new election manager for `node_id`.
    pub fn new(node_id: String, timeout_min_ms: u64, timeout_max_ms: u64) -> Self {
        Self {
            node_id,
            state: ParkingMutex::new(TermState::default()),
            timeout_min_ms,
            timeout_max_ms,
            term_advance_cooldown_ms: timeout_max_ms.saturating_mul(4).max(1_000),
            votes_for_me: ParkingMutex::new(HashMap::new()),
            prevotes: ParkingMutex::new(PreVoteRound::default()),
            members: ParkingRwLock::new(HashSet::new()),
            main_eligible: ParkingRwLock::new(HashSet::new()),
            identity: ParkingRwLock::new(None),
            verifications: AtomicU64::new(0),
            last_grant_ms: AtomicU64::new(0),
        }
    }

    /// Attach the certificate identity used to sign and verify vote grants.
    ///
    /// Called once at startup, after the node's certificate material has been
    /// generated or loaded. Elections cannot complete before this is attached.
    pub fn attach_identity(&self, identity: Arc<ClusterIdentity>) {
        if identity.node_id() != self.node_id {
            warn!(
                node_id = %self.node_id,
                certificate_id = %identity.node_id(),
                "Cluster certificate names a different node than the configured node_id; \
                 peers will attribute this node's votes to the certificate identity"
            );
        }
        *self.identity.write() = Some(identity);
    }

    /// Clone the attached certificate identity, if any.
    fn identity(&self) -> Option<Arc<ClusterIdentity>> {
        self.identity.read().clone()
    }

    /// Declare the fixed cluster membership used for vote eligibility (M-16).
    ///
    /// An empty slice clears the membership constraint (any authenticated peer's
    /// vote counts). Called once at node initialisation from configuration.
    pub fn set_members(&self, member_ids: &[String]) {
        let mut members = self.members.write();
        members.clear();
        members.extend(member_ids.iter().cloned());
    }

    /// Declare which members may stand for election and be followed as Main
    /// (B11). An empty slice makes every declared member eligible.
    pub fn set_main_eligible(&self, ids: &[String]) {
        let mut eligible = self.main_eligible.write();
        eligible.clear();
        eligible.extend(ids.iter().cloned());
    }

    /// Returns `true` when `id` passes the `main_eligible` list (empty = all).
    /// Membership is checked separately ([`Self::is_declared_member`]).
    pub fn is_main_eligible(&self, id: &str) -> bool {
        let eligible = self.main_eligible.read();
        eligible.is_empty() || eligible.contains(id)
    }

    /// Size of the declared cluster membership, or `None` when unconstrained.
    fn declared_member_count(&self) -> Option<usize> {
        let members = self.members.read();
        (!members.is_empty()).then(|| members.len())
    }

    /// Returns `true` if `node_id` may take part in elections (it is in the
    /// declared membership, or membership is unconstrained).
    ///
    /// Applies to both voters and candidates: a node outside the declared
    /// membership neither counts toward quorum nor may be recognised as Main.
    pub fn is_declared_member(&self, node_id: &str) -> bool {
        let members = self.members.read();
        members.is_empty() || members.contains(node_id)
    }

    /// Current term (non-blocking, `parking_lot`).
    pub fn current_term_sync(&self) -> u64 {
        self.state.lock().term
    }

    /// Current term (async-compatible wrapper).
    pub fn current_term(&self) -> u64 {
        self.current_term_sync()
    }

    /// The certificate of this node's cluster epoch; `None` = legacy.
    pub fn current_epoch(&self) -> Option<GenesisProof> {
        self.state.lock().epoch.as_ref().map(|e| e.cert.clone())
    }

    /// This node's cluster epoch id; `None` = legacy.
    pub fn current_epoch_id(&self) -> Option<EpochId> {
        self.state.lock().epoch_id()
    }

    /// Enter the cluster epoch that `cert` opens, at `term` (B11, Addendum 1).
    ///
    /// The node's term becomes `term` — which may be lower than before, since
    /// terms count within an epoch — and its vote, the grants it collected and
    /// its pre-vote round are cleared. Refused unless the epoch is newer than
    /// this node's (legacy is the oldest). Returns the epoch entered.
    ///
    /// Does **not** verify the CA signature or the clock bound: callers pass a
    /// certificate that [`Self::verify_genesis`] or [`Self::verify_result`]
    /// accepted, or one this node minted. Crate-private for that reason (R1-4).
    ///
    /// # Errors
    ///
    /// `Err(current epoch)` when the certificate's id is malformed or not newer
    /// than the current epoch.
    pub(crate) fn enter_epoch(&self, cert: &GenesisProof, term: u64) -> Result<EpochId, Option<EpochId>> {
        let mut state = self.state.lock();
        let current = state.epoch_id();
        let Ok(id) = cert.epoch_id() else {
            return Err(current);
        };
        if Some(id) <= current {
            return Err(current);
        }
        state.commit(term, None, Some(NodeEpoch { id, cert: cert.clone() }));
        drop(state);
        self.votes_for_me.lock().clear();
        {
            let mut round = self.prevotes.lock();
            round.term = 0;
            round.voters.clear();
        }
        info!(node_id = %self.node_id, epoch = %id, term, "Entered cluster epoch");
        Ok(id)
    }

    /// The term-advance cooldown in milliseconds.
    pub const fn term_advance_cooldown_ms(&self) -> u64 {
        self.term_advance_cooldown_ms
    }

    /// The vote this node recorded, as `(term, candidate)` (unit tests).
    #[cfg(test)]
    pub(crate) fn recorded_vote(&self) -> Option<(u64, String)> {
        self.state
            .lock()
            .voted_for
            .as_ref()
            .map(|v| (v.term, v.candidate_id.clone()))
    }

    /// `true` while a vote this node granted is recent enough that the
    /// candidate may still be counting it: within `2 × timeout_max_ms`.
    ///
    /// The candidate loop does not stand meanwhile. Without this, a voter that
    /// granted term `t` could stand at `t + 1` a moment before the winner's
    /// proof for `t` arrives, and would then refuse that proof as stale.
    pub fn granted_recently(&self, now_ms: u64) -> bool {
        let at = self.last_grant_ms.load(Ordering::Relaxed);
        at != 0 && now_ms.saturating_sub(at) < self.timeout_max_ms.saturating_mul(2)
    }

    /// Number of Main proofs (results and genesis proofs) this node has started
    /// to verify since it started.
    pub fn verifications(&self) -> u64 {
        self.verifications.load(Ordering::Relaxed)
    }

    /// Returns a random election timeout within the configured range (ms).
    ///
    /// Overflow-safe (P11): a hostile `timeout_min_ms = u64::MAX` saturates
    /// instead of panicking on `+ 1`.
    pub fn election_timeout_ms(&self) -> u64 {
        let mut rng = rand::thread_rng();
        let upper = self.timeout_max_ms.max(self.timeout_min_ms.saturating_add(1));
        rng.gen_range(self.timeout_min_ms..=upper)
    }

    /// Increment the term, clear `voted_for` and `votes_for_me`, then vote for self.
    ///
    /// Returns the new term. Called when this node starts an election. The
    /// self-vote is recorded as a signed grant like any other, so the ballot this
    /// node later announces is verifiable end to end. Without an attached
    /// identity the self-vote cannot be signed and the election will simply not
    /// reach a verifiable quorum — the fail-closed outcome.
    pub fn increment_term_and_vote_for_self(&self) -> u64 {
        let (new_term, epoch) = {
            let mut state = self.state.lock();
            // Saturating: a term pushed to u64::MAX must never wrap (wrapping
            // would silently roll the cluster back to term 0) nor panic.
            let next = state.term.saturating_add(1);
            state.commit(
                next,
                Some(GrantedVote {
                    term: next,
                    candidate_id: self.node_id.clone(),
                }),
                None,
            );
            (state.term, state.epoch_id())
        };
        // Sign before taking the ballot lock: verification and signing are pure
        // and must not be done while holding a lock the transport also wants.
        // The self-grant is signed over the epoch the term was taken in.
        let self_grant = self
            .identity()
            .map(|id| id.sign_grant(epoch.as_ref(), new_term, &self.node_id));
        if self_grant.is_none() {
            warn!(
                node_id = %self.node_id,
                term = new_term,
                "Cannot sign this node's own vote: no cluster certificate identity attached"
            );
        }
        // Keep only the new term's vote bucket (remove older)
        let mut votes = self.votes_for_me.lock();
        votes.retain(|&t, _| t >= new_term);
        if let Some(grant) = self_grant {
            votes.entry(new_term).or_default().insert(self.node_id.clone(), grant);
        }
        drop(votes);
        new_term
    }

    /// Record a signed vote grant addressed to this node as candidate.
    ///
    /// `authenticated_voter` is the identity proven by the peer's mTLS
    /// certificate (H-9). The grant's own signature must resolve to the same
    /// node, so a peer can neither vote twice under different names nor relay
    /// somebody else's grant as its own.
    ///
    /// Returns `true` if this is a new (non-duplicate) verified vote.
    pub fn record_grant(&self, term: u64, grant: &SignedGrant, authenticated_voter: &str) -> bool {
        // Grants only count for the term this node is actually standing in, and
        // only while it is standing (it voted for itself). A grant for a term we
        // never ran in — including a fabricated far-future term — is discarded
        // instead of being parked in the ballot map (H-11).
        let standing_epoch = {
            let state = self.state.lock();
            let standing = term == state.term
                && matches!(
                    state.voted_for.as_ref(),
                    Some(v) if v.term == term && v.candidate_id == self.node_id
                );
            let epoch = state.epoch_id();
            drop(state);
            standing.then_some(epoch)
        };
        let Some(epoch) = standing_epoch else {
            debug!(
                node_id = %self.node_id,
                voter = %authenticated_voter,
                term,
                "Ignoring vote grant: this node is not a candidate in that term"
            );
            return false;
        };
        // M-16: a voter outside the declared membership does not count toward quorum.
        if !self.is_declared_member(authenticated_voter) {
            debug!(
                node_id = %self.node_id,
                voter = %authenticated_voter,
                "Ignoring vote from node outside declared cluster membership"
            );
            return false;
        }
        let Some(identity) = self.identity() else {
            warn!(
                node_id = %self.node_id,
                "Ignoring vote grant: no cluster certificate identity attached to verify it"
            );
            return false;
        };
        // H-12: verify before storing. A grant we cannot verify would poison the
        // ballot we later broadcast — and would make this node believe it had
        // won an election that no peer will accept.
        let signer = match identity.verify_grant(grant, epoch.as_ref(), term, &self.node_id) {
            Ok(signer) => signer,
            Err(e) => {
                warn!(
                    node_id = %self.node_id,
                    voter = %authenticated_voter,
                    term,
                    "Discarding unverifiable vote grant: {e}"
                );
                return false;
            }
        };
        if signer != authenticated_voter {
            warn!(
                node_id = %self.node_id,
                signer = %signer,
                authenticated = %authenticated_voter,
                "Discarding vote grant: signer does not match the peer certificate identity"
            );
            return false;
        }
        self.votes_for_me
            .lock()
            .entry(term)
            .or_default()
            .insert(signer, grant.clone())
            .is_none()
    }

    /// Number of verified votes received for `term`.
    pub fn vote_count_for_term(&self, term: u64) -> usize {
        self.votes_for_me.lock().get(&term).map_or(0, HashMap::len)
    }

    /// Collect the verified voter IDs for `term` (observability / diagnostics).
    pub fn voter_ids_for_term(&self, term: u64) -> Vec<String> {
        self.votes_for_me
            .lock()
            .get(&term)
            .map(|s| s.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Collect the quorum certificate for `term` — every verified grant this
    /// node holds, used when broadcasting its `ElectionResult`.
    pub fn grants_for_term(&self, term: u64) -> Vec<SignedGrant> {
        self.votes_for_me
            .lock()
            .get(&term)
            .map(|s| s.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Returns `true` if `votes` is a majority of `total_nodes`.
    pub const fn is_majority(votes: usize, total_nodes: usize) -> bool {
        total_nodes > 0 && votes > (total_nodes / 2)
    }

    /// Returns `true` if `incoming_term` is not stale (fencing token check).
    ///
    /// This is a **staleness** test only — `>=` is deliberate, because the
    /// legitimate winner of the election this node just took part in announces
    /// its result at exactly the current term. It is *not* an authorisation
    /// check and must never be used on its own to decide whether a peer may act
    /// as Main; use [`crate::node::NodeState::adopt_main`] for that.
    pub fn is_valid_term(&self, incoming_term: u64) -> bool {
        incoming_term >= self.state.lock().term
    }

    /// Move the term to a verified proof's `term` within the proof's `epoch`,
    /// atomically refusing when the node has meanwhile moved to another epoch
    /// or past the term. `Err` carries the current `(epoch, term)`.
    pub(crate) fn advance_to_proof_term(
        &self,
        epoch: Option<EpochId>,
        term: u64,
    ) -> Result<(), (Option<EpochId>, u64)> {
        let mut state = self.state.lock();
        if state.epoch_id() != epoch || term < state.term {
            return Err((state.epoch_id(), state.term));
        }
        state.commit(term, None, None);
        drop(state);
        self.votes_for_me.lock().retain(|&t, _| t >= term);
        Ok(())
    }

    /// Checks 1-5 of the grant predicate, shared by votes and pre-votes.
    ///
    /// Check 5 has no exemption (B11, Addendum 1): a voter that hears a live
    /// Main denies even that Main. A legitimate Main never needs a grant from
    /// its own followers, and the exemption is what turned a replayed
    /// certificate into an honest grant for the replayer.
    fn check_candidate(&self, candidate: &str, view: &VoterView) -> Result<(), DenyReason> {
        if !self.is_declared_member(candidate) {
            return Err(DenyReason::NotMember);
        }
        if !self.is_main_eligible(candidate) {
            return Err(DenyReason::Ineligible);
        }
        if view.self_is_main {
            return Err(DenyReason::SelfIsMain);
        }
        if view.in_startup_hold {
            return Err(DenyReason::StartupHold);
        }
        if view.live_main.is_some() {
            return Err(DenyReason::LiveMain);
        }
        Ok(())
    }

    /// Decide a pre-vote request (B11). Never changes state.
    ///
    /// Checks 1-7 of the grant predicate (5a included), with the term rule
    /// `current < req.term <= current + MAX_TERM_JUMP`.
    pub fn process_prevote(&self, req: &PreVote, view: &VoterView) -> PreVoteDecision {
        if let Err(reason) = self.check_candidate(&req.candidate_id, view) {
            return PreVoteDecision::Deny(reason);
        }
        let (current, epoch) = {
            let state = self.state.lock();
            (state.term, state.epoch_id())
        };
        if !same_epoch(req.epoch.as_deref(), epoch) {
            return PreVoteDecision::Deny(DenyReason::EpochMismatch);
        }
        if req.term <= current {
            return PreVoteDecision::Deny(DenyReason::StaleTerm);
        }
        if req.term > current.saturating_add(MAX_TERM_JUMP) {
            return PreVoteDecision::Deny(DenyReason::TermTooFar);
        }
        let candidate_log = LogPosition {
            term: req.log_term,
            index: req.log_index,
        };
        if candidate_log < view.log {
            return PreVoteDecision::Deny(DenyReason::StaleLog);
        }
        PreVoteDecision::Grant
    }

    /// Decide a vote request and, on a grant, commit and sign it (B11).
    ///
    /// Applies the full grant predicate in its fixed order (see the module
    /// documentation). Every denial leaves the term, the vote and the cooldown
    /// stamps untouched; a grant commits the term and the vote in the same
    /// critical section that decided it, and is signed over this node's epoch.
    ///
    /// Only a grant that advanced the term or recorded a new vote holds back
    /// this node's own candidacy (B11 P3-1): an idempotent re-grant to the same
    /// candidate in the same term does not, so a candidate that re-asks cannot
    /// keep this node from ever standing.
    pub fn process_vote(&self, req: &ElectionVote, view: &VoterView) -> VoteDecision {
        if let Err(reason) = self.check_candidate(&req.candidate_id, view) {
            return VoteDecision::Deny(reason);
        }
        let identity = self.identity();
        let mut state = self.state.lock();
        let epoch = state.epoch_id();
        if !same_epoch(req.epoch.as_deref(), epoch) {
            return VoteDecision::Deny(DenyReason::EpochMismatch);
        }
        let current = state.term;
        if req.term == 0 || req.term < current {
            return VoteDecision::Deny(DenyReason::StaleTerm);
        }
        if req.term > current.saturating_add(MAX_TERM_JUMP) {
            return VoteDecision::Deny(DenyReason::TermTooFar);
        }
        let candidate_log = LogPosition {
            term: req.log_term,
            index: req.last_log_index,
        };
        if candidate_log < view.log {
            return VoteDecision::Deny(DenyReason::StaleLog);
        }
        let advances = req.term > current;
        if advances
            && let Some(&stamped) = state.advanced_by.get(&req.candidate_id)
            && view.now_ms.saturating_sub(stamped) < self.term_advance_cooldown_ms
        {
            return VoteDecision::Deny(DenyReason::TermAdvanceCooldown);
        }
        if let Some(vote) = state.voted_for.as_ref()
            && vote.term == req.term
            && vote.candidate_id != req.candidate_id
        {
            return VoteDecision::Deny(DenyReason::AlreadyVoted);
        }
        let Some(identity) = identity else {
            return VoteDecision::Deny(DenyReason::NoIdentity);
        };
        let new_vote = !matches!(
            state.voted_for.as_ref(),
            Some(v) if v.term == req.term && v.candidate_id == req.candidate_id
        );
        state.commit(
            req.term,
            Some(GrantedVote {
                term: req.term,
                candidate_id: req.candidate_id.clone(),
            }),
            None,
        );
        if advances {
            let cooldown = self.term_advance_cooldown_ms;
            let now = view.now_ms;
            state.advanced_by.retain(|_, at| now.saturating_sub(*at) < cooldown);
            state.advanced_by.insert(req.candidate_id.clone(), now);
        }
        drop(state);
        if new_vote {
            self.last_grant_ms.store(view.now_ms, Ordering::Relaxed);
            info!(
                node_id = %self.node_id,
                candidate = %req.candidate_id,
                term = req.term,
                "Granted election vote"
            );
        } else {
            debug!(
                node_id = %self.node_id,
                candidate = %req.candidate_id,
                term = req.term,
                "Repeated an election vote already granted"
            );
        }
        VoteDecision::Grant(identity.sign_grant(epoch.as_ref(), req.term, &req.candidate_id))
    }

    /// Open this node's pre-vote round for `term`, discarding any earlier one.
    pub fn begin_prevote(&self, term: u64) {
        let mut round = self.prevotes.lock();
        round.term = term;
        round.voters.clear();
    }

    /// Record a pre-vote grant for this node's round at `term`.
    ///
    /// `authenticated_voter` is the link identity (the echo's `voter_id` was
    /// already bound to it). Returns `true` for a new voter.
    pub fn record_prevote(&self, term: u64, authenticated_voter: &str) -> bool {
        if authenticated_voter == self.node_id || !self.is_declared_member(authenticated_voter) {
            return false;
        }
        let mut round = self.prevotes.lock();
        round.term == term && round.voters.insert(authenticated_voter.to_string())
    }

    /// Number of distinct pre-vote grants received for `term`.
    pub fn prevote_count(&self, term: u64) -> usize {
        let round = self.prevotes.lock();
        if round.term == term { round.voters.len() } else { 0 }
    }

    /// Verify an [`ElectionResult`] as a Main proof, without changing state.
    ///
    /// Returns the epoch the result was verified in (`None` = legacy). How it
    /// ranks against this node's own epoch and term is decided by
    /// [`crate::node::NodeState::adopt_main`], not here: this check is pure.
    ///
    /// # Security (H-12, B11)
    ///
    /// `result.grants` is a quorum certificate, so the ballot is **recounted**
    /// rather than believed:
    ///
    /// 1. the term must be non-zero;
    /// 2. the winner must be a declared cluster member (M-16) and main-eligible
    ///    (B11);
    /// 3. the ballot must be of a sane size;
    /// 4. an epoch certificate, when present, must verify under the cluster CA,
    ///    name a declared member as its minter, and be dated no more than
    ///    [`MAX_EPOCH_CLOCK_SKEW_MS`] ahead of `now_ms` (this node's clock);
    /// 5. every grant must chain-validate to the cluster CA, resolve (via its
    ///    certificate SAN) to a distinct declared member, and carry a signature
    ///    over exactly this `(epoch, term, elected_id)` — anything else is
    ///    dropped silently;
    /// 6. the winner's own grant must be among them, and the distinct verified
    ///    voters must be a majority of `quorum_total`.
    ///
    /// There is no staleness test and no term ceiling (B11 P3-2): a verified
    /// certificate cannot carry a forged term, and staleness is a rank question.
    /// `quorum_total` is the cluster size quorum is measured against — see
    /// [`crate::node::NodeState::quorum_total`].
    pub fn verify_result(
        &self,
        result: &ElectionResult,
        quorum_total: usize,
        now_ms: u64,
    ) -> Result<Option<EpochId>, ResultRejection> {
        self.verifications.fetch_add(1, Ordering::Relaxed);
        if result.term == 0 {
            return Err(ResultRejection::ZeroTerm);
        }
        if !self.is_declared_member(&result.elected_id) {
            return Err(ResultRejection::IneligibleWinner {
                elected_id: result.elected_id.clone(),
            });
        }
        if !self.is_main_eligible(&result.elected_id) {
            return Err(ResultRejection::NotMainEligible {
                elected_id: result.elected_id.clone(),
            });
        }
        // Bound the verification work *before* doing any of it. With a declared
        // membership the bound is exact — a legitimate ballot can never hold more
        // grants than there are members — which is one more reason to configure
        // `members`. Without one we fall back to the blunt global cap, since the
        // live peer view may legitimately be smaller than the sender's.
        let limit = self.declared_member_count().unwrap_or(MAX_BALLOT_GRANTS);
        if result.grants.len() > limit {
            return Err(ResultRejection::BallotTooLarge {
                grants: result.grants.len(),
                limit,
            });
        }
        let Some(identity) = self.identity() else {
            return Err(ResultRejection::NoClusterIdentity);
        };

        // The epoch certificate names the epoch's minter, not the winner, so it
        // is not bound to the presenter; it must only be genuine.
        let epoch = match result.epoch.as_ref() {
            None => None,
            Some(cert) => {
                let (minter, id) = identity
                    .verify_genesis(cert)
                    .map_err(|e| ResultRejection::EpochInvalid { reason: e.to_string() })?;
                if !self.is_declared_member(&minter) {
                    return Err(ResultRejection::EpochInvalid {
                        reason: format!("the epoch was opened by '{minter}', not a declared cluster member"),
                    });
                }
                epoch_within_clock_bound(id, now_ms)?;
                Some(id)
            }
        };

        // Recount: only distinct declared members whose signature really covers
        // this epoch, this term and this winner are counted. Our own vote gets
        // no special treatment — if we granted it, our signed grant is in the
        // ballot.
        let mut ballot: HashSet<String> = HashSet::new();
        for grant in &result.grants {
            match identity.verify_grant(grant, epoch.as_ref(), result.term, &result.elected_id) {
                Ok(voter_id) if self.is_declared_member(&voter_id) => {
                    ballot.insert(voter_id);
                }
                Ok(voter_id) => debug!(
                    node_id = %self.node_id,
                    voter = %voter_id,
                    "Discarding grant from a node outside the declared cluster membership"
                ),
                Err(e) => debug!(
                    node_id = %self.node_id,
                    elected = %result.elected_id,
                    term = result.term,
                    "Discarding unverifiable grant from announced ballot: {e}"
                ),
            }
        }
        if !ballot.contains(&result.elected_id) {
            return Err(ResultRejection::WinnerNotInBallot {
                elected_id: result.elected_id.clone(),
            });
        }
        if !Self::is_majority(ballot.len(), quorum_total) {
            return Err(ResultRejection::QuorumShortfall {
                counted: ballot.len(),
                quorum_total,
            });
        }
        Ok(epoch)
    }

    /// Verify a genesis proof presented by `responder`, without changing state
    /// (B11). Returns the epoch it opens.
    ///
    /// Accepted only when it names the responder itself, only for a declared,
    /// main-eligible member, only when the cluster CA key signed it over its
    /// epoch and node id, and only when the epoch is dated no more than
    /// [`MAX_EPOCH_CLOCK_SKEW_MS`] ahead of `now_ms` (this node's clock).
    /// Whether the epoch is new enough to adopt is a rank question for
    /// [`crate::node::NodeState::adopt_main`].
    pub fn verify_genesis(
        &self,
        proof: &GenesisProof,
        responder: &str,
        now_ms: u64,
    ) -> Result<EpochId, ResultRejection> {
        self.verifications.fetch_add(1, Ordering::Relaxed);
        if proof.node_id != responder {
            return Err(ResultRejection::GenesisWrongNode {
                named: proof.node_id.clone(),
                responder: responder.to_string(),
            });
        }
        if !self.is_declared_member(responder) {
            return Err(ResultRejection::IneligibleWinner {
                elected_id: responder.to_string(),
            });
        }
        if !self.is_main_eligible(responder) {
            return Err(ResultRejection::NotMainEligible {
                elected_id: responder.to_string(),
            });
        }
        let Some(identity) = self.identity() else {
            return Err(ResultRejection::NoClusterIdentity);
        };
        let (_, epoch) = identity
            .verify_genesis(proof)
            .map_err(|e| ResultRejection::GenesisInvalid { reason: e.to_string() })?;
        epoch_within_clock_bound(epoch, now_ms)?;
        Ok(epoch)
    }

    /// Validate a broadcast `ElectionResult` and, when it verifies, adopt its
    /// term.
    ///
    /// [`Self::verify_result`] plus a same-epoch term commit: a result from
    /// another epoch than this node's, or behind its term, is refused. A
    /// rejected result changes **nothing**: not the term, not the role, not the
    /// recorded Main identity. The transport goes through
    /// [`crate::node::NodeState::adopt_main`], which ranks epochs and adds the
    /// live-Main and conflict rules on top of this. The epoch clock bound is
    /// judged against this node's clock, read once.
    pub fn process_result(&self, result: &ElectionResult, quorum_total: usize) -> ResultDecision {
        let epoch = match self.verify_result(result, quorum_total, unix_ms()) {
            Ok(epoch) => epoch,
            Err(rejection) => return ResultDecision::Rejected(rejection),
        };
        if let Err((current_epoch, current_term)) = self.advance_to_proof_term(epoch, result.term) {
            if current_epoch != epoch {
                return ResultDecision::Rejected(ResultRejection::EpochInvalid {
                    reason: "the result is from another cluster epoch than this node's".to_string(),
                });
            }
            return ResultDecision::Rejected(ResultRejection::StaleTerm {
                result_term: result.term,
                current_term,
            });
        }
        if result.elected_id == self.node_id {
            info!(
                node_id = %self.node_id,
                term = result.term,
                "Elected as cluster main"
            );
            ResultDecision::Accepted(NodeRole::Main)
        } else {
            info!(
                node_id = %self.node_id,
                elected = %result.elected_id,
                term = result.term,
                "Stepping down — new main elected"
            );
            ResultDecision::Accepted(NodeRole::Worker)
        }
    }
}

// ─── Background election loop ─────────────────────────────────────────────────

/// Long-running election loop (B11).
///
/// * Every tick first replays a Main claim held back during the discovery
///   window, once the window no longer applies (Addendum 1).
/// * A Main does nothing here: its proof rides on its heartbeats.
/// * Otherwise, when this node may stand (eligible, past its startup hold and
///   discovery window, no live verified Main, at least one dialled link): run a
///   pre-vote round at `term + 1` in this node's epoch. Only a pre-vote majority
///   moves the term; then run the signed election and, on a verified majority,
///   adopt itself as Main through [`NodeState::adopt_main`] and announce the
///   result once.
/// * A lone node (no seeds, membership of at most itself) claims Main at once.
///
/// Runs until the tokio task is cancelled.
pub async fn run_election_loop(node_state: Arc<NodeState>) {
    let mut warned_without_epoch = false;
    loop {
        tokio::time::sleep(Duration::from_millis(node_state.election.election_timeout_ms())).await;
        let now_ms = unix_ms();
        node_state.flush_pending_claim(now_ms).await;

        if node_state.current_role().await == NodeRole::Main {
            continue;
        }

        if !node_state.election.is_main_eligible(&node_state.node_id) {
            continue;
        }

        // A genuinely lone node has nobody to ask and nobody to split from.
        if node_state.is_lone_node() {
            node_state.install_sole_main().await;
            continue;
        }

        if node_state.in_startup_hold(now_ms)
            || node_state.election.granted_recently(now_ms)
            || node_state.main_is_live(now_ms).await
        {
            continue;
        }

        // M-16: quorum is based on the declared membership size when configured,
        // otherwise the live peer view (peers + self). A node with seeds but no
        // reachable peer must not promote itself (split-brain prevention).
        let total_nodes = node_state.quorum_total().await;
        if total_nodes <= 1 || !node_state.has_dialled_link() {
            continue;
        }

        // The epoch this round runs in: every request names it, voters grant
        // only within it, and the certificate travels with the result.
        let epoch_cert = node_state.election.current_epoch();
        let epoch_id = node_state.election.current_epoch_id();
        if epoch_id.is_none() && !warned_without_epoch {
            warned_without_epoch = true;
            warn!(
                node_id = %node_state.node_id,
                "Running cluster elections without a cluster epoch: no configured Main with the cluster CA key \
                 was heard, so this node has no protection against replayed election certificates until one is"
            );
        }
        let epoch_text = epoch_id.map(|id| id.to_string());

        // ── Pre-vote: nothing changes anywhere unless a majority would vote ──
        let log = node_state.log_position().await;
        let proposed = node_state.election.current_term_sync().saturating_add(1);
        node_state.election.begin_prevote(proposed);
        node_state.broadcast(&ClusterMessage::PreVote(PreVote {
            term: proposed,
            candidate_id: node_state.node_id.clone(),
            log_term: log.term,
            log_index: log.index,
            voter_id: None,
            epoch: epoch_text.clone(),
        }));
        tokio::time::sleep(Duration::from_millis(node_state.election.election_timeout_ms())).await;

        // A v1 peer is never sent a pre-vote, and no longer counts as a
        // possible yes: its grant could not verify anyway (Addendum 1, a mixed
        // v1/v2 cluster cannot fail over).
        let yes = 1usize.saturating_add(node_state.election.prevote_count(proposed));
        // Stand only if nothing happened meanwhile: no majority, a Main heard
        // again, or a vote granted to another candidate (whose win may be on
        // its way) all mean "not now". `term >= proposed` is that last case
        // seen through the term.
        let after_prevote_ms = unix_ms();
        if !ElectionManager::is_majority(yes, total_nodes)
            || node_state.election.granted_recently(after_prevote_ms)
            || node_state.election.current_term_sync() >= proposed
            || node_state.election.current_epoch_id() != epoch_id
            || node_state.main_is_live(after_prevote_ms).await
        {
            debug!(
                node_id = %node_state.node_id,
                term = proposed,
                yes,
                total_nodes,
                "Pre-vote did not reach a majority; no term change"
            );
            continue;
        }

        // ── Signed election ───────────────────────────────────────────────────
        node_state.transition_to(NodeRole::Candidate).await;
        let new_term = node_state.election.increment_term_and_vote_for_self();
        info!(
            node_id = %node_state.node_id,
            term = new_term,
            total_nodes,
            "Starting election"
        );
        node_state.broadcast(&ClusterMessage::ElectionVote(ElectionVote {
            term: new_term,
            candidate_id: node_state.node_id.clone(),
            last_log_index: log.index,
            voter_id: None,
            grant: None,
            log_term: log.term,
            epoch: epoch_text,
        }));
        tokio::time::sleep(Duration::from_millis(node_state.election.election_timeout_ms())).await;

        let vote_count = node_state.election.vote_count_for_term(new_term);
        if !ElectionManager::is_majority(vote_count, total_nodes) {
            warn!(
                node_id = %node_state.node_id,
                term = new_term,
                votes = vote_count,
                needed = (total_nodes / 2) + 1,
                "Election failed: insufficient votes — backing off"
            );
            node_state.demote_to_worker().await;
            continue;
        }

        // The ballot travels with the announcement: every peer recounts it from
        // the signatures instead of taking our word for it (H-12), over the
        // epoch whose certificate travels with it. This node adopts itself
        // through the same rule every peer applies.
        let qc = ElectionResult {
            term: new_term,
            elected_id: node_state.node_id.clone(),
            grants: node_state.election.grants_for_term(new_term),
            epoch: epoch_cert,
        };
        let own_id = node_state.node_id.clone();
        match node_state
            .adopt_main(MainClaim::Elected(&qc), &own_id, AdoptPath::Election, None)
            .await
        {
            AdoptOutcome::Adopted | AdoptOutcome::Refreshed => {
                node_state.broadcast(&ClusterMessage::ElectionResult(qc));
                info!(
                    node_id = %node_state.node_id,
                    term = new_term,
                    votes = vote_count,
                    total = total_nodes,
                    "Won election — promoted to Main"
                );
            }
            AdoptOutcome::Refused(reason) => {
                warn!(
                    node_id = %node_state.node_id,
                    term = new_term,
                    "Won the vote count but could not adopt the result: {reason}"
                );
                node_state.demote_to_worker().await;
            }
        }
    }
}

/// Refuse a genuine epoch certificate dated more than
/// [`MAX_EPOCH_CLOCK_SKEW_MS`] ahead of `now_ms` (B11, fix round 2). An epoch
/// dated exactly at the bound is accepted.
const fn epoch_within_clock_bound(epoch: EpochId, now_ms: u64) -> Result<(), ResultRejection> {
    let ahead_ms = epoch.issued_at_ms.saturating_sub(now_ms);
    if ahead_ms > MAX_EPOCH_CLOCK_SKEW_MS {
        return Err(ResultRejection::EpochAhead { epoch, ahead_ms });
    }
    Ok(())
}

#[allow(clippy::cast_possible_truncation)]
fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::test_support::TestPki;

    /// This node's clock in the unit tests: far past every epoch they mint
    /// (`TestPki::epoch(1)` to `TestPki::epoch(2_000)`), so only the tests of
    /// the clock bound get near it.
    const NOW_MS: u64 = 1_000_000;

    fn ids(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_string()).collect()
    }

    /// Move `em`'s term to `term` through the single mutation point (what a
    /// verified proof or a granted vote would do).
    fn set_term(em: &ElectionManager, term: u64) {
        em.state.lock().commit(term, None, None);
    }

    /// An election manager wired to a freshly minted identity under `pki`.
    fn manager(node_id: &str, pki: &TestPki) -> ElectionManager {
        let em = ElectionManager::new(node_id.to_string(), 150, 300);
        em.attach_identity(pki.identity(node_id));
        em
    }

    #[test]
    fn vote_from_non_member_is_not_counted() {
        let pki = TestPki::new();
        let em = manager("n1", &pki);
        em.set_members(&ids(&["n1", "n2", "n3"]));
        em.increment_term_and_vote_for_self();
        assert_eq!(em.vote_count_for_term(1), 1, "self vote only");

        let outsider = pki.grant("outsider", 1, "n1");
        assert!(
            !em.record_grant(1, &outsider, "outsider"),
            "vote from a non-member must be rejected"
        );
        assert_eq!(em.vote_count_for_term(1), 1, "outsider must not inflate count");

        let n2 = pki.grant("n2", 1, "n1");
        assert!(em.record_grant(1, &n2, "n2"), "member vote counts");
        assert_eq!(em.vote_count_for_term(1), 2);
        assert!(!em.record_grant(1, &n2, "n2"), "the same voter counts only once");
        assert_eq!(em.vote_count_for_term(1), 2);
    }

    #[test]
    fn empty_membership_counts_any_authenticated_voter() {
        let pki = TestPki::new();
        let em = manager("n1", &pki);
        em.increment_term_and_vote_for_self();
        let grant = pki.grant("any-peer", 1, "n1");
        assert!(em.record_grant(1, &grant, "any-peer"));
        assert_eq!(em.vote_count_for_term(1), 2);
    }

    /// A peer cannot relay another node's grant as if it were its own: the
    /// signer recovered from the certificate must be the authenticated peer.
    #[test]
    fn relayed_grant_attributed_to_the_wrong_peer_is_refused() {
        let pki = TestPki::new();
        let em = manager("n1", &pki);
        em.increment_term_and_vote_for_self();
        let grant = pki.grant("peer-a", 1, "n1");
        assert!(
            !em.record_grant(1, &grant, "peer-b"),
            "peer-b must not be able to submit peer-a's grant"
        );
        assert_eq!(em.vote_count_for_term(1), 1);
    }

    /// A grant signed under a foreign CA never enters the ballot.
    #[test]
    fn grant_from_a_foreign_ca_is_refused() {
        let pki = TestPki::new();
        let foreign = TestPki::new();
        let em = manager("n1", &pki);
        em.increment_term_and_vote_for_self();
        let grant = foreign.grant("peer-a", 1, "n1");
        assert!(!em.record_grant(1, &grant, "peer-a"));
        assert_eq!(em.vote_count_for_term(1), 1);
    }

    #[test]
    fn minority_of_declared_members_is_not_majority() {
        // 5 declared members: a 2-node partition can never reach majority.
        assert!(!ElectionManager::is_majority(2, 5));
        assert!(ElectionManager::is_majority(3, 5));
    }

    /// Without an attached certificate identity a node can neither sign its own
    /// vote nor accept anybody's ballot — the fail-closed posture.
    #[test]
    fn without_an_identity_nothing_is_signed_or_accepted() {
        let em = ElectionManager::new("n1".to_string(), 150, 300);
        em.increment_term_and_vote_for_self();
        assert_eq!(em.vote_count_for_term(1), 0, "no identity, no self-grant");
        assert!(em.identity().is_none());

        let decision = em.process_result(
            &ElectionResult {
                term: 1,
                elected_id: "n2".to_string(),
                grants: Vec::new(),
                epoch: None,
            },
            3,
        );
        assert_eq!(decision, ResultDecision::Rejected(ResultRejection::NoClusterIdentity));
    }

    // ── B11: the grant predicate ─────────────────────────────────────────────

    /// A voter view with nothing standing in the way of a grant.
    fn open_view() -> VoterView {
        VoterView {
            now_ms: 1_000_000,
            self_is_main: false,
            in_startup_hold: false,
            live_main: None,
            log: LogPosition::default(),
        }
    }

    fn vote(term: u64, candidate: &str) -> ElectionVote {
        ElectionVote {
            term,
            candidate_id: candidate.to_string(),
            last_log_index: 0,
            voter_id: None,
            grant: None,
            log_term: 0,
            epoch: None,
        }
    }

    fn prevote(term: u64, candidate: &str) -> PreVote {
        PreVote {
            term,
            candidate_id: candidate.to_string(),
            log_term: 0,
            log_index: 0,
            voter_id: None,
            epoch: None,
        }
    }

    fn denied(decision: &VoteDecision) -> Option<DenyReason> {
        match decision {
            VoteDecision::Deny(reason) => Some(*reason),
            VoteDecision::Grant(_) => None,
        }
    }

    /// The state a denial must leave untouched.
    fn state_of(em: &ElectionManager) -> (u64, Option<(u64, String)>, usize) {
        let st = em.state.lock();
        (
            st.term,
            st.voted_for.as_ref().map(|v| (v.term, v.candidate_id.clone())),
            st.advanced_by.len(),
        )
    }

    /// Checks 1-5 deny in order, and no denial changes the term, the vote or
    /// the cooldown stamps.
    #[test]
    fn predicate_denials_follow_the_documented_order_and_mutate_nothing() {
        let pki = TestPki::new();
        let em = manager("voter", &pki);
        em.set_members(&ids(&["voter", "a", "c", "edge"]));
        em.set_main_eligible(&ids(&["voter", "a", "c"]));
        let before = state_of(&em);

        let cases: Vec<(ElectionVote, VoterView, DenyReason)> = vec![
            (vote(1, "stranger"), open_view(), DenyReason::NotMember),
            (vote(1, "edge"), open_view(), DenyReason::Ineligible),
            (
                vote(1, "c"),
                VoterView {
                    self_is_main: true,
                    ..open_view()
                },
                DenyReason::SelfIsMain,
            ),
            (
                vote(1, "c"),
                VoterView {
                    in_startup_hold: true,
                    ..open_view()
                },
                DenyReason::StartupHold,
            ),
            (
                vote(1, "c"),
                VoterView {
                    live_main: Some("a".to_string()),
                    ..open_view()
                },
                DenyReason::LiveMain,
            ),
            (vote(0, "c"), open_view(), DenyReason::StaleTerm),
            (vote(MAX_TERM_JUMP + 1, "c"), open_view(), DenyReason::TermTooFar),
        ];
        for (req, view, expected) in cases {
            assert_eq!(denied(&em.process_vote(&req, &view)), Some(expected), "{req:?}");
            assert_eq!(state_of(&em), before, "a {expected:?} denial must not change state");
            let pre = PreVote {
                term: req.term.max(1),
                ..prevote(req.term, &req.candidate_id)
            };
            if expected != DenyReason::StaleTerm {
                assert_eq!(
                    em.process_prevote(&pre, &view),
                    PreVoteDecision::Deny(expected),
                    "pre-votes share checks 1-7"
                );
            }
        }

        // T23: check 5 has no exemption (B11, Addendum 1). A voter that
        // hears a live Main denies that Main too, and nothing changes.
        let view = VoterView {
            live_main: Some("a".to_string()),
            ..open_view()
        };
        assert_eq!(
            denied(&em.process_vote(&vote(1, "a"), &view)),
            Some(DenyReason::LiveMain)
        );
        assert_eq!(
            em.process_prevote(&prevote(1, "a"), &view),
            PreVoteDecision::Deny(DenyReason::LiveMain)
        );
        assert_eq!(state_of(&em), before, "the live Main's own request changes nothing");
    }

    /// T27 (unit), check 5a: a voter grants only within its own cluster
    /// epoch, and signs the grant over it.
    #[test]
    fn requests_from_another_epoch_are_denied_and_grants_bind_the_epoch() {
        let pki = TestPki::new();
        let em = manager("voter", &pki);
        let checker = pki.identity("checker");
        let (e1, e2) = (TestPki::epoch(1_000), TestPki::epoch(2_000));
        em.enter_epoch(&pki.genesis_in("main", &e1), 0).expect("enter E1");
        let before = state_of(&em);

        let in_epoch = |term: u64, epoch: Option<&EpochId>| ElectionVote {
            epoch: epoch.map(ToString::to_string),
            ..vote(term, "c")
        };
        let pre_in = |epoch: Option<String>| PreVote {
            epoch,
            ..prevote(1, "c")
        };
        for other in [None, Some(e2.to_string()), Some("not-an-epoch".to_string())] {
            assert_eq!(
                denied(&em.process_vote(
                    &ElectionVote {
                        epoch: other.clone(),
                        ..vote(1, "c")
                    },
                    &open_view()
                )),
                Some(DenyReason::EpochMismatch),
                "{other:?}"
            );
            assert_eq!(
                em.process_prevote(&pre_in(other), &open_view()),
                PreVoteDecision::Deny(DenyReason::EpochMismatch)
            );
        }
        assert_eq!(state_of(&em), before, "an epoch mismatch changes nothing");

        assert_eq!(
            em.process_prevote(&pre_in(Some(e1.to_string())), &open_view()),
            PreVoteDecision::Grant
        );
        let grant = match em.process_vote(&in_epoch(1, Some(&e1)), &open_view()) {
            VoteDecision::Grant(grant) => Some(grant),
            VoteDecision::Deny(_) => None,
        }
        .expect("a request in the voter's epoch is granted");
        assert!(checker.verify_grant(&grant, Some(&e1), 1, "c").is_ok());
        assert!(checker.verify_grant(&grant, Some(&e2), 1, "c").is_err());
        assert!(checker.verify_grant(&grant, None, 1, "c").is_err());

        // A legacy voter grants a legacy request only.
        let legacy = manager("voter", &pki);
        assert!(denied(&legacy.process_vote(&vote(1, "c"), &open_view())).is_none());
        assert_eq!(
            denied(&legacy.process_vote(&in_epoch(2, Some(&e1)), &open_view())),
            Some(DenyReason::EpochMismatch)
        );
    }

    /// P1: a pre-vote never changes state, granted or denied.
    #[test]
    fn prevote_changes_no_state() {
        let pki = TestPki::new();
        let em = manager("voter", &pki);
        let before = state_of(&em);
        assert_eq!(
            em.process_prevote(&prevote(1, "c"), &open_view()),
            PreVoteDecision::Grant
        );
        assert_eq!(
            em.process_prevote(
                &prevote(1, "c"),
                &VoterView {
                    live_main: Some("a".to_string()),
                    ..open_view()
                }
            ),
            PreVoteDecision::Deny(DenyReason::LiveMain)
        );
        assert_eq!(state_of(&em), before);
        // A pre-vote must propose a term strictly ahead of ours.
        assert_eq!(
            em.process_prevote(&prevote(0, "c"), &open_view()),
            PreVoteDecision::Deny(DenyReason::StaleTerm)
        );
    }

    /// P2: a candidate whose log is behind is denied; equal or ahead is granted.
    #[test]
    fn stale_log_is_denied_and_equal_or_newer_is_granted() {
        let pki = TestPki::new();
        let em = manager("voter", &pki);
        let view = VoterView {
            log: LogPosition { term: 2, index: 10 },
            ..open_view()
        };
        set_term(&em, 2);

        let mut behind = vote(3, "c");
        behind.log_term = 2;
        behind.last_log_index = 9;
        assert_eq!(denied(&em.process_vote(&behind, &view)), Some(DenyReason::StaleLog));
        let mut older_term = vote(3, "c");
        older_term.log_term = 1;
        older_term.last_log_index = 999;
        assert_eq!(
            denied(&em.process_vote(&older_term, &view)),
            Some(DenyReason::StaleLog),
            "the log term dominates the index"
        );
        assert_eq!(em.current_term_sync(), 2, "denials leave the term alone");

        let mut equal = vote(3, "c");
        equal.log_term = 2;
        equal.last_log_index = 10;
        assert!(denied(&em.process_vote(&equal, &view)).is_none());
        assert_eq!(em.current_term_sync(), 3);
    }

    /// P3: a second term advance by the same candidate inside the cooldown is
    /// denied; another candidate is not affected.
    #[test]
    fn term_advance_cooldown_is_per_candidate() {
        let pki = TestPki::new();
        let em = manager("voter", &pki);
        let mut view = open_view();
        assert!(denied(&em.process_vote(&vote(1, "c"), &view)).is_none());

        view.now_ms += 10;
        assert_eq!(
            denied(&em.process_vote(&vote(2, "c"), &view)),
            Some(DenyReason::TermAdvanceCooldown)
        );
        assert_eq!(em.current_term_sync(), 1);
        // Re-asking in the same term is not an advance and stays granted.
        assert!(denied(&em.process_vote(&vote(1, "c"), &view)).is_none());
        // Another candidate may move the term.
        assert!(denied(&em.process_vote(&vote(2, "b"), &view)).is_none());
        assert_eq!(em.current_term_sync(), 2);

        // After the cooldown the first candidate may advance again.
        view.now_ms += em.term_advance_cooldown_ms();
        assert!(denied(&em.process_vote(&vote(3, "c"), &view)).is_none());
    }

    /// One vote per term, and the vote decision is atomic with its commit.
    #[test]
    fn already_voted_and_no_identity_are_denied() {
        let pki = TestPki::new();
        let em = manager("voter", &pki);
        assert!(denied(&em.process_vote(&vote(1, "c"), &open_view())).is_none());
        assert_eq!(
            denied(&em.process_vote(&vote(1, "b"), &open_view())),
            Some(DenyReason::AlreadyVoted)
        );

        let unsigned = ElectionManager::new("voter".to_string(), 150, 300);
        assert_eq!(
            denied(&unsigned.process_vote(&vote(1, "c"), &open_view())),
            Some(DenyReason::NoIdentity)
        );
        assert_eq!(unsigned.current_term_sync(), 0, "a node that cannot sign does not move");
    }

    /// The single mutation point keeps the term monotonic for every caller
    /// (replaces the removed `NodeState::increment_term` test).
    #[test]
    fn commit_keeps_the_term_monotonic() {
        let mut st = TermState::default();
        st.commit(3, None, None);
        st.commit(1, None, None);
        assert_eq!(st.term, 3);
        st.commit(
            3,
            Some(GrantedVote {
                term: 3,
                candidate_id: "c".to_string(),
            }),
            None,
        );
        assert_eq!(st.voted_for.as_ref().map(|v| v.candidate_id.as_str()), Some("c"));
        // A vote for a term that is not current is never recorded.
        st.commit(
            4,
            Some(GrantedVote {
                term: 2,
                candidate_id: "x".to_string(),
            }),
            None,
        );
        assert_eq!(st.term, 4);
        assert!(st.voted_for.is_none(), "a term advance resets the vote");
    }

    /// An epoch transition through the single mutation point: the term may go
    /// down (terms count within an epoch), and the vote and the cooldown
    /// stamps are cleared.
    #[test]
    fn commit_with_an_epoch_transition_restarts_the_term_count() {
        let pki = TestPki::new();
        let cert = pki.genesis_in("main", &TestPki::epoch(1_000));
        let id = cert.epoch_id().expect("id");
        let mut st = TermState::default();
        st.commit(
            9,
            Some(GrantedVote {
                term: 9,
                candidate_id: "c".to_string(),
            }),
            None,
        );
        st.advanced_by.insert("c".to_string(), 1);
        st.commit(2, None, Some(NodeEpoch { id, cert }));
        assert_eq!((st.term, st.epoch_id()), (2, Some(id)));
        assert!(st.voted_for.is_none());
        assert!(st.advanced_by.is_empty());
    }

    /// `enter_epoch` accepts only a newer epoch, and clears this node's ballot
    /// and pre-vote round.
    #[test]
    fn enter_epoch_moves_only_forward_and_clears_the_rounds() {
        let pki = TestPki::new();
        let em = manager("n1", &pki);
        em.set_members(&ids(&["n1", "n2", "n3"]));
        let older = pki.genesis_in("n3", &TestPki::epoch(1_000));
        let newer = pki.genesis_in("n3", &TestPki::epoch(2_000));

        em.increment_term_and_vote_for_self();
        em.begin_prevote(1);
        assert!(em.record_prevote(1, "n2"));
        assert_eq!(em.vote_count_for_term(1), 1);

        let entered = em.enter_epoch(&newer, 0).expect("legacy -> newer");
        assert_eq!(Some(entered), em.current_epoch_id());
        assert_eq!(em.current_term_sync(), 0, "the term restarts in the new epoch");
        assert_eq!(em.vote_count_for_term(1), 0, "the old ballot is gone");
        assert_eq!(em.prevote_count(1), 0, "the old pre-vote round is gone");
        assert_eq!(
            em.current_epoch().map(|c| c.epoch),
            Some(newer.epoch.clone()),
            "the whole certificate is kept, to attach to a QC"
        );

        assert_eq!(em.enter_epoch(&older, 0), Err(Some(entered)), "never backwards");
        assert_eq!(em.enter_epoch(&newer, 5), Err(Some(entered)), "nor sideways");
        let malformed = GenesisProof {
            epoch: "junk".to_string(),
            ..newer
        };
        assert_eq!(em.enter_epoch(&malformed, 0), Err(Some(entered)));
        assert_eq!(em.current_term_sync(), 0);
    }

    /// A self-vote in an epoch is signed over that epoch, and the epoch's
    /// QC verifies only with its certificate attached.
    #[test]
    fn a_quorum_certificate_is_verified_over_its_epoch() {
        let pki = TestPki::new();
        let em = manager("n1", &pki);
        em.set_members(&ids(&["n1", "n2", "n3"]));
        let cert = pki.genesis_in("n3", &TestPki::epoch(1_000));
        let id = cert.epoch_id().expect("id");

        let qc = pki.election_result_in(&cert, 4, "n2", &["n2", "n3"]);
        assert_eq!(em.verify_result(&qc, 3, NOW_MS), Ok(Some(id)));

        // Stripped of its certificate, the grants are checked as legacy and
        // none verifies.
        let stripped = ElectionResult {
            epoch: None,
            ..qc.clone()
        };
        assert_eq!(
            em.verify_result(&stripped, 3, NOW_MS),
            Err(ResultRejection::WinnerNotInBallot {
                elected_id: "n2".to_string()
            })
        );
        // Moved to another (genuine) epoch: the grants do not verify there.
        let moved = ElectionResult {
            epoch: Some(pki.genesis_in("n3", &TestPki::epoch(2_000))),
            ..qc.clone()
        };
        assert!(matches!(
            em.verify_result(&moved, 3, NOW_MS),
            Err(ResultRejection::WinnerNotInBallot { .. })
        ));
        // A certificate from a foreign CA, or minted for a non-member.
        let foreign = ElectionResult {
            epoch: Some(TestPki::new().genesis_in("n3", &id)),
            ..qc
        };
        assert!(matches!(
            em.verify_result(&foreign, 3, NOW_MS),
            Err(ResultRejection::EpochInvalid { .. })
        ));
        let outsider = pki.genesis_in("outsider", &id);
        let undeclared = pki.election_result_in(&outsider, 4, "n2", &["n2", "n3"]);
        assert!(matches!(
            em.verify_result(&undeclared, 3, NOW_MS),
            Err(ResultRejection::EpochInvalid { .. })
        ));
        let zero = pki.election_result_in(&cert, 0, "n2", &["n2", "n3"]);
        assert_eq!(em.verify_result(&zero, 3, NOW_MS), Err(ResultRejection::ZeroTerm));
    }

    /// P3-2: no term ceiling on a verified QC, and `verify_result` is pure:
    /// staleness is a rank question for the adoption rule.
    #[test]
    fn a_verified_quorum_certificate_has_no_term_ceiling() {
        let pki = TestPki::new();
        let em = manager("n1", &pki);
        em.set_members(&ids(&["n1", "n2", "n3"]));
        let far = pki.election_result_in(&pki.genesis_in("n3", &TestPki::epoch(1)), 1_030, "n2", &["n2", "n3"]);
        assert!(em.verify_result(&far, 3, NOW_MS).is_ok(), "term 1030 from term 0");
        set_term(&em, 5_000);
        assert!(
            em.verify_result(&far, 3, NOW_MS).is_ok(),
            "pure: a lower term still verifies"
        );
        assert_eq!(em.current_term_sync(), 5_000);
    }

    /// `process_result` refuses a result from another epoch than this node's.
    #[test]
    fn process_result_stays_within_this_nodes_epoch() {
        let pki = TestPki::new();
        let em = manager("n1", &pki);
        em.set_members(&ids(&["n1", "n2", "n3"]));
        let cert = pki.genesis_in("n3", &TestPki::epoch(1_000));
        em.enter_epoch(&cert, 0).expect("enter");

        let legacy = ElectionResult {
            term: 3,
            elected_id: "n2".to_string(),
            grants: pki.grants(&["n2", "n3"], 3, "n2"),
            epoch: None,
        };
        assert!(matches!(
            em.process_result(&legacy, 3),
            ResultDecision::Rejected(ResultRejection::EpochInvalid { .. })
        ));
        let other = pki.election_result_in(&pki.genesis_in("n3", &TestPki::epoch(2_000)), 3, "n2", &["n2", "n3"]);
        assert!(matches!(
            em.process_result(&other, 3),
            ResultDecision::Rejected(ResultRejection::EpochInvalid { .. })
        ));
        assert_eq!(em.current_term_sync(), 0);
        let same = pki.election_result_in(&cert, 3, "n2", &["n2", "n3"]);
        assert_eq!(em.process_result(&same, 3), ResultDecision::Accepted(NodeRole::Worker));
        assert_eq!(em.current_term_sync(), 3);
    }

    #[test]
    fn prevote_round_counts_distinct_declared_voters_for_its_term_only() {
        let pki = TestPki::new();
        let em = manager("cand", &pki);
        em.set_members(&ids(&["cand", "a", "b"]));
        em.begin_prevote(5);
        assert!(em.record_prevote(5, "a"));
        assert!(!em.record_prevote(5, "a"), "one pre-vote per voter");
        assert!(!em.record_prevote(4, "b"), "another round's echo does not count");
        assert!(!em.record_prevote(5, "outsider"));
        assert!(
            !em.record_prevote(5, "cand"),
            "a candidate does not pre-vote for itself"
        );
        assert_eq!(em.prevote_count(5), 1);
        em.begin_prevote(6);
        assert_eq!(em.prevote_count(5), 0);
        assert_eq!(em.prevote_count(6), 0);
    }

    /// A granted vote holds back this node's own candidacy for
    /// `2 × timeout_max_ms`.
    #[test]
    fn a_granted_vote_holds_back_candidacy() {
        let pki = TestPki::new();
        let em = manager("b", &pki);
        let view = open_view();
        assert!(!em.granted_recently(view.now_ms), "never granted");
        assert!(matches!(em.process_vote(&vote(1, "c"), &view), VoteDecision::Grant(_)));
        assert!(em.granted_recently(1_000_000));
        assert!(em.granted_recently(1_000_599));
        assert!(!em.granted_recently(1_000_600), "2 x 300 ms later it may stand");
    }

    /// PB (probe B inverted, P3-1): a candidate that keeps re-asking for the
    /// same term gets the same grant back, but cannot keep this node's own
    /// candidacy on hold: only a term advance or a new vote stamps the hold.
    #[test]
    fn idempotent_re_grants_do_not_refresh_the_candidacy_hold() {
        let pki = TestPki::new();
        let em = manager("b", &pki);
        em.set_members(&ids(&["a", "b", "c"]));
        let t0 = 1_000_000u64;
        let at = |now_ms: u64| VoterView { now_ms, ..open_view() };
        assert!(matches!(
            em.process_vote(&vote(1, "c"), &at(t0)),
            VoteDecision::Grant(_)
        ));
        let mut t = t0;
        for _ in 0..20 {
            t += 500;
            assert!(
                matches!(em.process_vote(&vote(1, "c"), &at(t)), VoteDecision::Grant(_)),
                "re-grant at the same term"
            );
        }
        assert!(
            !em.granted_recently(t0 + 2 * 300),
            "2 x timeout_max_ms after the first grant the hold is over"
        );
        assert!(!em.granted_recently(t + 1));
        // A real new vote (a term advance) still holds candidacy back.
        assert!(matches!(em.process_vote(&vote(2, "a"), &at(t)), VoteDecision::Grant(_)));
        assert!(em.granted_recently(t + 1));
    }

    /// P11: a hostile `timeout_min_ms` does not overflow.
    #[test]
    fn election_timeout_does_not_overflow() {
        let em = ElectionManager::new("n1".to_string(), u64::MAX, 300);
        assert_eq!(em.election_timeout_ms(), u64::MAX);
        let em = ElectionManager::new("n1".to_string(), 150, 300);
        let t = em.election_timeout_ms();
        assert!((150..=300).contains(&t));
    }

    /// P6 (unit): a genesis proof verifies only for the presenting node, only
    /// for an eligible member, and only under the cluster CA. Verification is
    /// pure: whether its epoch is new enough is the adoption rule's question,
    /// so a higher term does not refuse it here.
    #[test]
    fn genesis_is_verified_for_the_signed_node_under_the_cluster_ca() {
        let pki = TestPki::new();
        let em = manager("worker", &pki);
        em.set_members(&ids(&["worker", "main", "other"]));
        let epoch = TestPki::epoch(1_000);
        let proof = pki.genesis_in("main", &epoch);

        assert_eq!(em.verify_genesis(&proof, "main", NOW_MS), Ok(epoch));
        assert!(matches!(
            em.verify_genesis(&proof, "other", NOW_MS),
            Err(ResultRejection::GenesisWrongNode { .. })
        ));
        let foreign = TestPki::new().genesis_in("main", &epoch);
        assert!(matches!(
            em.verify_genesis(&foreign, "main", NOW_MS),
            Err(ResultRejection::GenesisInvalid { .. })
        ));
        em.set_main_eligible(&ids(&["other"]));
        assert!(matches!(
            em.verify_genesis(&proof, "main", NOW_MS),
            Err(ResultRejection::NotMainEligible { .. })
        ));
        em.set_main_eligible(&[]);

        set_term(&em, 1);
        assert_eq!(
            em.verify_genesis(&proof, "main", NOW_MS),
            Ok(epoch),
            "no term-0 test any more"
        );
    }

    /// R1-1 (fix round 2): an epoch certificate dated more than
    /// `MAX_EPOCH_CLOCK_SKEW_MS` ahead of this node's clock is refused at both
    /// verification sites, a genesis claim and a result's epoch certificate,
    /// with a reason that names the clock. One dated exactly at the bound is
    /// accepted. Every check runs at the one explicit clock reading `NOW_MS`.
    #[test]
    fn epoch_certificates_beyond_the_clock_bound_are_refused_at_both_sites() {
        let pki = TestPki::new();
        let em = manager("n1", &pki);
        em.set_members(&ids(&["n1", "n2", "n3"]));
        let at_bound = TestPki::epoch(NOW_MS + MAX_EPOCH_CLOCK_SKEW_MS);
        let beyond = TestPki::epoch(NOW_MS + MAX_EPOCH_CLOCK_SKEW_MS + 1);
        let too_far = ResultRejection::EpochAhead {
            epoch: beyond,
            ahead_ms: MAX_EPOCH_CLOCK_SKEW_MS + 1,
        };

        // The genesis claim.
        let genesis_at = pki.genesis_in("n3", &at_bound);
        let genesis_beyond = pki.genesis_in("n3", &beyond);
        assert_eq!(em.verify_genesis(&genesis_at, "n3", NOW_MS), Ok(at_bound));
        assert_eq!(em.verify_genesis(&genesis_beyond, "n3", NOW_MS), Err(too_far.clone()));

        // A quorum certificate's epoch certificate.
        let qc_at = pki.election_result_in(&genesis_at, 2, "n2", &["n2", "n3"]);
        let qc_beyond = pki.election_result_in(&genesis_beyond, 2, "n2", &["n2", "n3"]);
        assert_eq!(em.verify_result(&qc_at, 3, NOW_MS), Ok(Some(at_bound)));
        assert_eq!(em.verify_result(&qc_beyond, 3, NOW_MS), Err(too_far.clone()));

        // One millisecond later on this node's clock both verify.
        assert_eq!(em.verify_genesis(&genesis_beyond, "n3", NOW_MS + 1), Ok(beyond));
        assert_eq!(em.verify_result(&qc_beyond, 3, NOW_MS + 1), Ok(Some(beyond)));

        // The operator is told to look at the clocks.
        let reason = too_far.to_string();
        assert!(reason.contains("clock") && reason.contains("NTP"), "{reason}");

        // The signature is checked first: a forged certificate dated far ahead
        // is refused as forged, not as a clock problem.
        let forged = TestPki::new().genesis_in("n3", &beyond);
        assert!(matches!(
            em.verify_genesis(&forged, "n3", NOW_MS),
            Err(ResultRejection::GenesisInvalid { .. })
        ));
    }

    /// R10 (review probe K; pins the current behaviour). The configured Main
    /// `a` is down. The elected Main `x` restarted and has no epoch; the other
    /// voter `y` kept epoch `E`. Each denies the other's vote and pre-vote
    /// with `EpochMismatch` and nothing changes, so a three-member cluster has
    /// no Main until `a` returns. It fails closed; B27 (a persisted epoch)
    /// closes it.
    #[test]
    fn r10_an_epoch_split_without_a_main_elects_nobody() {
        let pki = TestPki::new();
        let members = ids(&["a", "x", "y"]);
        let x = manager("x", &pki);
        x.set_members(&members);
        let y = manager("y", &pki);
        y.set_members(&members);
        let e = TestPki::epoch(1_000);
        y.enter_epoch(&pki.genesis_in("a", &e), 7).expect("y in E");
        let (x_before, y_before) = (state_of(&x), state_of(&y));

        let y_asks_x = ElectionVote {
            epoch: Some(e.to_string()),
            ..vote(8, "y")
        };
        assert_eq!(
            denied(&x.process_vote(&y_asks_x, &open_view())),
            Some(DenyReason::EpochMismatch)
        );
        assert_eq!(
            denied(&y.process_vote(&vote(1, "x"), &open_view())),
            Some(DenyReason::EpochMismatch)
        );
        let y_pre = PreVote {
            epoch: Some(e.to_string()),
            ..prevote(8, "y")
        };
        assert_eq!(
            x.process_prevote(&y_pre, &open_view()),
            PreVoteDecision::Deny(DenyReason::EpochMismatch)
        );
        assert_eq!(
            y.process_prevote(&prevote(1, "x"), &open_view()),
            PreVoteDecision::Deny(DenyReason::EpochMismatch)
        );
        assert_eq!(state_of(&x), x_before);
        assert_eq!(state_of(&y), y_before);
        assert_eq!(x.current_epoch_id(), None, "x stays without an epoch");
        assert_eq!(y.current_epoch_id(), Some(e), "y keeps E");
    }

    /// P5 (unit): an ineligible winner's result is refused even with a quorum.
    #[test]
    fn result_for_an_ineligible_winner_is_refused() {
        let pki = TestPki::new();
        let em = manager("a", &pki);
        em.set_members(&ids(&["a", "b", "c"]));
        em.set_main_eligible(&ids(&["a", "b"]));
        let result = ElectionResult {
            term: 1,
            elected_id: "c".to_string(),
            grants: pki.grants(&["c", "a", "b"], 1, "c"),
            epoch: None,
        };
        assert_eq!(
            em.verify_result(&result, 3, NOW_MS),
            Err(ResultRejection::NotMainEligible {
                elected_id: "c".to_string()
            })
        );
        assert_eq!(em.current_term_sync(), 0);
    }
}
