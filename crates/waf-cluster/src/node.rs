//! Cluster node state machine.
//!
//! `NodeState` is the shared, thread-safe runtime state for a single cluster
//! node.  All transport handlers, the election loop, and the health monitor
//! access it through an `Arc<NodeState>`.
//!
//! # The verified Main (B11)
//!
//! A node treats a peer as Main only after verifying a *Main proof*: the quorum
//! certificate the peer won, or — for the configured bootstrap Main only — a
//! genesis proof signed with the cluster CA key. Heartbeat roles and the
//! `cluster_state` of a join response carry no authority. One function,
//! [`NodeState::adopt_main`], decides every Main change, whichever path the
//! proof arrived on, and it is the only writer of the verified Main record.
//!
//! # Cluster epochs (B11, Addendum 1)
//!
//! Proofs are ranked by `(epoch, term)`. A proof from an older epoch than this
//! node's is refused everywhere, a newer epoch is adopted, and within one epoch
//! the term rules apply. A node that starts without an epoch has a *discovery
//! window*: it adopts a genesis proof at once, but holds every quorum
//! certificate back and keeps only the highest-ranked one until the window
//! ends, so a certificate replayed from an earlier cluster lifetime never wins
//! the race against the current Main's announcement.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use anyhow::Result;
use parking_lot::{Mutex as ParkingMutex, RwLock as ParkingRwLock};
use tokio::sync::Mutex as TokioMutex;
use tokio::sync::RwLock;
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};
use waf_common::config::{ClusterConfig, NodeRole};
use waf_common::metrics::{BudgetEvent, record_budget_event};

use waf_engine::cluster_policy::{kind_name_of_registry_id, policy_digest, policy_digests, rules_of_kind};
use waf_engine::{PolicyKind, Rule, RuleRegistry, RuleReloader};

use crate::cluster_forward::PendingForwards;
use crate::crypto::token::{JoinTokenClaims, UsedJoinTokens};
use crate::crypto::vote::{ClusterIdentity, EpochId};
use crate::election::{ANNOUNCE_INTERVAL_MS, ElectionManager, LogPosition, ResultRejection, VoterView};
use crate::health::HeartbeatTracker;
use crate::protocol::{
    ChangeOp, ClusterMessage, ConfigSync, ElectionResult, GenesisProof, Heartbeat, MainProof, PolicyAck, PolicyStamp,
    RuleChange, RuleSyncRequest, RuleSyncResponse, SyncType,
};
use crate::sync::config::ConfigSyncer;
use crate::sync::policy::{
    DEFAULT_POLICY_ACK_TTL_MS, EffectivePolicyReporter, HistoryEntry, KindStatus, MAX_HISTORY_PER_KIND,
    PolicyHistoryStore, PolicyLedger, PolicySource, PolicyStatus, node_status_with_term,
};
use crate::sync::rules::{RuleChangelog, handle_sync_request, snapshot_rules};
use crate::sync::{ApiForwardHandler, NoopRuleReloader};
use crate::transport::LinkVersion;

/// Number of recent rule changes the main node retains for incremental sync.
const RULE_CHANGELOG_CAPACITY: usize = 1_024;

/// Maximum number of spent join-token nonces retained for replay detection.
const USED_JOIN_TOKEN_CAPACITY: usize = 4_096;

/// Minimum spacing of the rate-limited WARNs, per peer and kind.
const WARN_INTERVAL_MS: u64 = 60_000;

/// Upper bound on the rate-limiter's memory before it prunes expired entries.
const WARN_LIMITER_PRUNE_AT: usize = 1_024;

/// Whether this node has a live database connection or must forward writes.
#[derive(Debug, Clone)]
pub enum StorageMode {
    /// Node has its own `PostgreSQL` connection (main, or worker with local DB).
    Full,
    /// Node has no DB — all write operations are forwarded to main.
    ForwardOnly,
}

/// Known peer in the cluster.
#[derive(Debug, Clone)]
pub struct PeerInfo {
    pub node_id: String,
    pub addr: SocketAddr,
    /// `Main` for the verified Main, `Worker` for everyone else. Written only
    /// by [`NodeState::adopt_main`] and peer registration (B11); a peer's own
    /// heartbeat never sets it.
    pub role: NodeRole,
    /// Unix timestamp (ms) of the last received heartbeat from this peer.
    pub last_seen_ms: u64,
}

/// What kind of proof made a node the verified Main.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MainProofKind {
    /// The CA-signed bootstrap proof (term 0).
    Genesis,
    /// A quorum certificate.
    Elected,
}

/// The Main this node follows, and the proof it was adopted on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMain {
    pub node_id: String,
    /// Term of the proof (0 for genesis).
    pub term: u64,
    pub kind: MainProofKind,
    /// The cluster epoch of the proof; `None` = legacy.
    pub epoch: Option<EpochId>,
    /// Last heartbeat from this id, or the adoption time (Unix ms).
    pub contact_ms: u64,
}

/// A claim to be Main, with the proof that has to back it.
#[derive(Debug, Clone, Copy)]
pub enum MainClaim<'a> {
    Elected(&'a ElectionResult),
    Genesis(&'a GenesisProof),
}

impl MainClaim<'_> {
    fn node_id(&self) -> &str {
        match self {
            Self::Elected(result) => &result.elected_id,
            Self::Genesis(proof) => &proof.node_id,
        }
    }

    const fn term(&self) -> u64 {
        match self {
            Self::Elected(result) => result.term,
            Self::Genesis(_) => 0,
        }
    }

    const fn kind(&self) -> MainProofKind {
        match self {
            Self::Elected(_) => MainProofKind::Elected,
            Self::Genesis(_) => MainProofKind::Genesis,
        }
    }

    /// The epoch the claim names, unverified: `Ok(None)` is legacy.
    fn epoch_id(&self) -> Result<Option<EpochId>> {
        match self {
            Self::Elected(result) => result.epoch_id(),
            Self::Genesis(proof) => proof.epoch_id().map(Some),
        }
    }

    /// The certificate of the epoch the claim names: the genesis proof itself,
    /// or the one a quorum certificate carries.
    const fn epoch_cert(&self) -> Option<&GenesisProof> {
        match self {
            Self::Elected(result) => result.epoch.as_ref(),
            Self::Genesis(proof) => Some(proof),
        }
    }

    fn to_proof(self) -> MainProof {
        match self {
            Self::Elected(result) => MainProof::Elected(result.clone()),
            Self::Genesis(proof) => MainProof::Genesis(proof.clone()),
        }
    }
}

impl<'a> From<&'a MainProof> for MainClaim<'a> {
    fn from(proof: &'a MainProof) -> Self {
        match proof {
            MainProof::Elected(result) => Self::Elected(result),
            MainProof::Genesis(proof) => Self::Genesis(proof),
        }
    }
}

/// An epoch for the logs: its id, or `legacy`.
fn epoch_label(epoch: Option<EpochId>) -> String {
    epoch.map_or_else(|| "legacy".to_string(), |id| id.to_string())
}

/// A verified quorum certificate held back during the discovery window
/// (B11, Addendum 1), replayed through [`NodeState::adopt_main`] once the
/// window no longer applies.
#[derive(Debug, Clone)]
struct PendingClaim {
    result: ElectionResult,
    epoch: Option<EpochId>,
    auth_id: String,
    peer_addr: Option<SocketAddr>,
    path: AdoptPath,
}

/// Where a Main claim arrived from (for the logs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdoptPath {
    /// An `ElectionResult` for the term this node took part in, or its own win.
    Election,
    /// An `ElectionResult` for a later term (a catch-up), or a proof carried
    /// on a heartbeat.
    Announcement,
    /// The proof in a `JoinResponse`.
    Join,
}

impl AdoptPath {
    const fn label(self) -> &'static str {
        match self {
            Self::Election => "election",
            Self::Announcement => "announcement",
            Self::Join => "join",
        }
    }
}

/// Why [`NodeState::adopt_main`] refused a claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefuseReason {
    /// The claim names somebody other than the authenticated peer (H-9).
    Identity { named: String },
    /// The claimant is not a declared member (M-16).
    NotMember,
    /// The claimant is not main-eligible.
    Ineligible,
    /// The proof does not verify.
    Proof(ResultRejection),
    /// A different node already holds a verified proof for this term.
    Conflict { term: u64, current_main: String },
    /// A live verified Main exists and the claim's term is not strictly higher.
    LiveMain { current_main: String, current_term: u64 },
    /// The claim's term is behind this node's term.
    Stale { claim_term: u64, current_term: u64 },
    /// The claim is from an older cluster epoch than this node's (B11,
    /// Addendum 1). `None` is the legacy epoch.
    StaleEpoch {
        claim: Option<EpochId>,
        current: Option<EpochId>,
    },
    /// The claim verified but is held back: this node is in its discovery
    /// window and keeps only the highest-ranked certificate until the window
    /// ends. Not a rejection; it is replayed later.
    DiscoveryPending,
}

impl fmt::Display for RefuseReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Identity { named } => write!(f, "claim names '{named}', not the authenticated peer"),
            Self::NotMember => write!(f, "claimant is not a declared cluster member"),
            Self::Ineligible => write!(f, "claimant is not listed in cluster.main_eligible"),
            Self::Proof(rejection) => write!(f, "{rejection}"),
            Self::Conflict { term, current_main } => {
                write!(
                    f,
                    "conflicting proof for term {term}: '{current_main}' already holds it"
                )
            }
            Self::LiveMain {
                current_main,
                current_term,
            } => write!(
                f,
                "live Main '{current_main}' at term {current_term} and the claim's term is not higher"
            ),
            Self::Stale {
                claim_term,
                current_term,
            } => write!(f, "claim term {claim_term} is behind this node's term {current_term}"),
            Self::StaleEpoch { claim, current } => write!(
                f,
                "claim is from cluster epoch {}, older than this node's epoch {}",
                epoch_label(*claim),
                epoch_label(*current)
            ),
            Self::DiscoveryPending => write!(
                f,
                "held back: this node is in its discovery window and keeps the highest-ranked certificate"
            ),
        }
    }
}

/// Result of [`NodeState::adopt_main`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdoptOutcome {
    /// The claim was verified and is now the Main this node follows.
    Adopted,
    /// The claim repeats the Main this node already follows; only the contact
    /// time was refreshed.
    Refreshed,
    /// The claim was refused; nothing changed.
    Refused(RefuseReason),
}

/// Live runtime state for this cluster node.
pub struct NodeState {
    pub node_id: String,
    pub role: RwLock<NodeRole>,
    /// Read by the management API's status endpoint. The election term lives in
    /// [`ElectionManager`]; this field is not written by the cluster.
    pub term: RwLock<u64>,
    pub config: ClusterConfig,
    pub peers: RwLock<Vec<PeerInfo>>,
    pub storage_mode: StorageMode,
    pub rules_version: RwLock<u64>,
    pub config_version: RwLock<u64>,
    // ── P3: election + failure detection ─────────────────────────────────────
    /// Shared Raft-lite election state machine.
    pub election: Arc<ElectionManager>,
    /// Per-peer phi-accrual failure detector (short-lived lock, never held across await).
    pub heartbeat_tracker: ParkingMutex<HeartbeatTracker>,
    /// Outbound channels to all connected peers; used for broadcast.
    peer_channels: ParkingMutex<Vec<mpsc::Sender<ClusterMessage>>>,
    // ── P3: CA key replication ────────────────────────────────────────────────
    /// CA private key PEM held in memory by the main node (never log).
    pub ca_key_pem: ParkingMutex<Option<String>>,
    /// AES-GCM encrypted CA private key stored by worker nodes for failover.
    pub ca_key_encrypted: ParkingMutex<Option<Vec<u8>>>,
    /// Join tokens already spent on this node, keyed by token nonce (AUD-L4).
    ///
    /// A token may be re-presented by the node that first used it (so a restart
    /// or reconnect still works with the operator-configured token) but never by
    /// a different node.
    used_join_tokens: ParkingMutex<UsedJoinTokens>,
    // ── Data-plane synchronisation ────────────────────────────────────────────
    /// Shared rule registry that synced rules are applied into (worker side) and
    /// served from (main side). Behind an `Arc<RwLock>` so a hot-reload swap is
    /// visible to any data-plane reader holding a clone.
    pub rule_registry: Arc<ParkingRwLock<RuleRegistry>>,
    /// Ring buffer of recent rule changes maintained by the main node so workers
    /// can be answered with an incremental delta instead of a full snapshot.
    pub rule_changelog: TokioMutex<RuleChangelog>,
    /// Config version follower (worker) / builder (main).
    pub config_syncer: TokioMutex<ConfigSyncer>,
    /// Held while one rule sync is applied, reload included, so two that arrive
    /// on different links apply one after the other.
    pub(crate) sync_apply: TokioMutex<()>,
    /// Latest config the main advertises to workers. `None` until set.
    config_broadcast: ParkingMutex<Option<ConfigSync>>,
    /// In-flight API write forwards awaiting a response (worker side).
    pub pending_forwards: PendingForwards,
    /// Cluster-wide rate-limit quota coordinator and worker RPC waiter table.
    pub quota: Arc<crate::quota::ClusterQuotaCoordinator>,
    /// The verified Main this node follows (B11). Rule/config pushes are
    /// accepted only from this identity (H-9). Written only by
    /// [`Self::adopt_main`], by the startup of a configured Main, and by a lone
    /// node claiming itself.
    main: RwLock<Option<VerifiedMain>>,
    /// The proof that makes *this* node Main, handed to joiners and announced.
    own_proof: ParkingRwLock<Option<MainProof>>,
    /// The highest-ranked quorum certificate heard during the discovery window
    /// (B11, Addendum 1).
    pending_claim: ParkingMutex<Option<PendingClaim>>,
    /// Last Main proof taken from each peer's heartbeats (Unix ms), so a peer
    /// gets at most one verification per `ANNOUNCE_INTERVAL_MS / 2`.
    proof_limiter: ParkingMutex<HashMap<String, u64>>,
    /// Serialises [`Self::adopt_main`], so two proofs cannot interleave their
    /// checks and commits.
    adopt_lock: TokioMutex<()>,
    /// Process start (Unix ms), for the startup hold and heartbeat uptime.
    started_ms: u64,
    /// One heartbeat sequence for every link this node writes on.
    heartbeat_sequence: AtomicU64,
    /// Links this node dialled that are connected now, per peer id (a peer can
    /// briefly have two while a reconnect overlaps).
    dialled_links: ParkingMutex<HashMap<String, Vec<LinkVersion>>>,
    /// Last WARN per `(peer, kind)` for the rate-limited warnings.
    warn_limiter: ParkingMutex<HashMap<(String, &'static str), u64>>,
    /// Hook fired after synced rules are applied. Defaults to a no-op; the data
    /// plane (`WafEngine`) is attached via [`NodeState::attach_rule_reloader`].
    rule_reloader: ParkingMutex<Arc<dyn RuleReloader>>,
    /// Executor for forwarded API writes (main side). `None` until attached.
    api_forward_handler: ParkingMutex<Option<Arc<dyn ApiForwardHandler>>>,
    // ── B08: policy generations ──────────────────────────────────────────────
    /// Generations, sessions, acknowledgements and rollback history.
    policy: ParkingMutex<PolicyLedger>,
    /// This node's own policy store, read when it becomes Main without having
    /// synced from another Main. `None` until attached.
    policy_source: ParkingMutex<Option<Arc<dyn PolicySource>>>,
    /// Where the rollback history of the persisted kinds is kept beyond this
    /// process (B03). `None` until attached: memory only.
    policy_history: ParkingMutex<Option<Arc<dyn PolicyHistoryStore>>>,
    /// Entries this node publishes whenever it becomes Main: the Lane 2
    /// config, when its own configuration file sets one.
    local_main_policy: ParkingMutex<Vec<Rule>>,
    /// The request path enforces the registry on this Main: it became Main
    /// carrying policy replicated from an earlier Main (B08), which may be the
    /// only copy this node holds.
    enforces_registry: AtomicBool,
    /// Reports per-kind effective runtime digests and override reasons so
    /// acknowledgements reflect actual enforced state rather than received state.
    effective_policy: ParkingMutex<Option<Arc<dyn EffectivePolicyReporter>>>,
    /// Optional admin HTTP address advertised by this node for leader discovery.
    admin_addr: ParkingMutex<Option<String>>,
    /// Known admin HTTP addresses of peers by `node_id`.
    peer_admin_addrs: ParkingMutex<HashMap<String, String>>,
}

/// One change of a policy batch: the operation, the registry id and, for an
/// upsert, the entry.
pub type PolicyChange = (ChangeOp, String, Option<Rule>);

/// What a rollback did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RollbackOutcome {
    /// The generation whose state was restored.
    pub restored_generation: u64,
    /// The new generation the restored state is published as.
    pub generation: u64,
}

impl NodeState {
    /// Create a new node state from configuration, started now.
    ///
    /// The public call signature is backward-compatible with P1/P2 code.
    pub fn new(config: ClusterConfig, storage_mode: StorageMode) -> Result<Self> {
        Self::new_at(config, storage_mode, crate::health::now_unix_ms())
    }

    /// Create a new node state whose process start is `started_ms` (Unix ms).
    ///
    /// The start time anchors the startup hold (B11); [`Self::new`] uses now.
    pub fn new_at(config: ClusterConfig, storage_mode: StorageMode, started_ms: u64) -> Result<Self> {
        let node_id = if config.node_id.is_empty() {
            format!("node-{}", random_suffix())
        } else {
            config.node_id.clone()
        };

        let initial_role = match config.role.as_str() {
            "main" => NodeRole::Main,
            // "worker", "auto", or anything else — starts as Worker, election decides
            _ => NodeRole::Worker,
        };

        let election = Arc::new(ElectionManager::new(
            node_id.clone(),
            config.election.timeout_min_ms,
            config.election.timeout_max_ms,
        ));
        // M-16: constrain vote eligibility to the declared membership (if any).
        election.set_members(&config.members);
        // B11: and Main eligibility to the declared eligible subset (if any).
        election.set_main_eligible(&config.main_eligible);

        // A peer heard on two links must not halve the observed interval (P10).
        let heartbeat_tracker = ParkingMutex::new(HeartbeatTracker::new(
            config.election.phi_suspect,
            config.election.phi_dead,
            config.election.heartbeat_interval_ms / 2,
        ));

        // The configured Main follows itself from the start. Its genesis proof
        // is attached once the CA key is loaded (`ClusterNode::run`).
        let main = (initial_role == NodeRole::Main).then(|| VerifiedMain {
            node_id: node_id.clone(),
            term: 0,
            kind: MainProofKind::Genesis,
            epoch: None,
            contact_ms: started_ms,
        });

        info!(node_id = %node_id, role = ?initial_role, "Cluster node initialized");

        let node_id_for_sync = node_id.clone();

        Ok(Self {
            node_id,
            role: RwLock::new(initial_role),
            term: RwLock::new(0),
            config,
            peers: RwLock::new(Vec::new()),
            storage_mode,
            rules_version: RwLock::new(0),
            config_version: RwLock::new(0),
            election,
            heartbeat_tracker,
            peer_channels: ParkingMutex::new(Vec::new()),
            ca_key_pem: ParkingMutex::new(None),
            ca_key_encrypted: ParkingMutex::new(None),
            used_join_tokens: ParkingMutex::new(UsedJoinTokens::new(USED_JOIN_TOKEN_CAPACITY)),
            rule_registry: Arc::new(ParkingRwLock::new(RuleRegistry::new())),
            rule_changelog: TokioMutex::new(RuleChangelog::new(RULE_CHANGELOG_CAPACITY)),
            config_syncer: TokioMutex::new(ConfigSyncer::new(node_id_for_sync)),
            sync_apply: TokioMutex::new(()),
            config_broadcast: ParkingMutex::new(None),
            pending_forwards: PendingForwards::new(),
            quota: Arc::new(crate::quota::ClusterQuotaCoordinator::new()),
            main: RwLock::new(main),
            own_proof: ParkingRwLock::new(None),
            pending_claim: ParkingMutex::new(None),
            proof_limiter: ParkingMutex::new(HashMap::new()),
            adopt_lock: TokioMutex::new(()),
            started_ms,
            heartbeat_sequence: AtomicU64::new(0),
            dialled_links: ParkingMutex::new(HashMap::new()),
            warn_limiter: ParkingMutex::new(HashMap::new()),
            rule_reloader: ParkingMutex::new(Arc::new(NoopRuleReloader)),
            api_forward_handler: ParkingMutex::new(None),
            policy: ParkingMutex::new(PolicyLedger::new()),
            policy_source: ParkingMutex::new(None),
            policy_history: ParkingMutex::new(None),
            local_main_policy: ParkingMutex::new(Vec::new()),
            enforces_registry: AtomicBool::new(false),
            effective_policy: ParkingMutex::new(None),
            admin_addr: ParkingMutex::new(None),
            peer_admin_addrs: ParkingMutex::new(HashMap::new()),
        })
    }

    // ── Role state machine ────────────────────────────────────────────────────

    /// Read the current role without blocking.
    pub async fn current_role(&self) -> NodeRole {
        *self.role.read().await
    }

    /// Transition to a new role. Every change is logged at WARN and counted.
    pub async fn transition_to(&self, new_role: NodeRole) {
        let mut role = self.role.write().await;
        let from = *role;
        *role = new_role;
        drop(role);
        if from == new_role {
            debug!(node_id = %self.node_id, role = ?new_role, "Node role unchanged");
            return;
        }
        if from == NodeRole::Main {
            // B08: a node that is not Main issues no generations and stops
            // enforcing a registry it no longer publishes.
            self.policy.lock().end_session();
            self.enforces_registry.store(false, Ordering::Release);
        }
        record_budget_event(BudgetEvent::ClusterRoleChange);
        warn!(
            node_id = %self.node_id,
            from = ?from,
            to = ?new_role,
            term = self.election.current_term_sync(),
            "Cluster role transition"
        );
    }

    /// Promote this node to Main.
    ///
    /// Transitions role to Main and logs. If the node had an encrypted CA key
    /// stored (from a previous `JoinResponse`), it is already available for use.
    pub async fn promote_to_main(&self) {
        // Only fire the data-plane promotion hook on a genuine Worker→Main
        // transition, so re-affirming an existing Main leaves the request path
        // untouched (the clear itself is idempotent, but this avoids needless work).
        let was_main = *self.role.read().await == NodeRole::Main;
        self.transition_to(NodeRole::Main).await;
        info!(
            node_id = %self.node_id,
            term = self.election.current_term_sync(),
            "Promoted to Main"
        );

        if !was_main {
            // This node is now the DB-authoritative rule source. Drop any rules
            // it previously consumed from the old Main (the synced store) so the
            // request path stops double-matching them against the DB stores.
            self.rule_reloader().on_promoted_to_main().await;
            // B08: publish on the election win, continuing the generations.
            self.begin_policy_tenure().await;
        }
    }

    /// Demote this node back to Worker (a lost election, or a step-down).
    ///
    /// Clears this node's own Main proof, and its claim on itself as the
    /// verified Main: a node that is not Main must not keep vouching for itself.
    pub async fn demote_to_worker(&self) {
        let current = *self.role.read().await;
        if current != NodeRole::Worker {
            self.transition_to(NodeRole::Worker).await;
        }
        self.set_own_proof(None);
        let mut main = self.main.write().await;
        if main.as_ref().is_some_and(|m| m.node_id == self.node_id) {
            *main = None;
        }
    }

    // ── Term ──────────────────────────────────────────────────────────────────

    /// Read the value of the status-only term field (see [`Self::term`]).
    pub async fn current_term(&self) -> u64 {
        *self.term.read().await
    }

    /// Number of currently tracked peers (excluding self).
    pub async fn peer_count(&self) -> usize {
        self.peers.read().await.len()
    }

    /// Non-blocking role snapshot for synchronous status reporters.
    #[must_use]
    pub fn role_sync(&self) -> Option<NodeRole> {
        self.role.try_read().ok().map(|r| *r)
    }

    /// Non-blocking term snapshot for synchronous status reporters.
    #[must_use]
    pub fn term_sync(&self) -> Option<u64> {
        self.term.try_read().ok().map(|t| *t)
    }

    /// Non-blocking peer count snapshot for synchronous status reporters.
    #[must_use]
    pub fn peer_count_sync(&self) -> usize {
        self.peers.try_read().map_or(0, |p| p.len())
    }

    /// Build a [`crate::quota::ClusterQuotaHandle`] bound to this node state
    /// for `WafEngine::set_cluster_quota`.
    #[must_use]
    pub fn quota_backend(self: &Arc<Self>) -> Arc<crate::quota::ClusterQuotaHandle> {
        Arc::new(crate::quota::ClusterQuotaHandle::new(self))
    }

    // ── Fencing ───────────────────────────────────────────────────────────────

    /// Returns `true` if `incoming_term` is at least the current term.
    ///
    /// Used to reject stale-term leaders (split-brain prevention).
    pub fn fencing_check(&self, incoming_term: u64) -> bool {
        self.election.is_valid_term(incoming_term)
    }

    // ── Cluster topology ──────────────────────────────────────────────────────

    /// Total number of nodes in the cluster (peers + self).
    pub async fn total_nodes(&self) -> usize {
        self.peers.read().await.len() + 1
    }

    /// Cluster size used to compute election quorum (M-16).
    ///
    /// When a fixed `members` list is configured, quorum is derived from its
    /// declared size — which does not shrink when peers are evicted — so a
    /// partitioned minority can never observe a majority. Otherwise this falls
    /// back to the live view (`total_nodes`).
    pub async fn quorum_total(&self) -> usize {
        if self.config.members.is_empty() {
            self.total_nodes().await
        } else {
            self.config.members.len()
        }
    }

    /// `true` for a node that is a cluster of one: no seeds, and a declared
    /// membership of at most itself. Such a node claims Main at once and has
    /// no startup hold (B11).
    pub fn is_lone_node(&self) -> bool {
        self.config.seeds.is_empty() && self.config.members.iter().all(|m| *m == self.node_id)
    }

    /// Add a peer or update its `last_seen` timestamp if already known.
    pub async fn add_or_update_peer(&self, peer: PeerInfo) {
        let mut peers = self.peers.write().await;
        if let Some(existing) = peers.iter_mut().find(|p| p.node_id == peer.node_id) {
            existing.last_seen_ms = peer.last_seen_ms;
            existing.role = peer.role;
            existing.addr = peer.addr;
        } else {
            info!(
                node_id = %peer.node_id,
                addr = %peer.addr,
                role = ?peer.role,
                "New peer registered"
            );
            peers.push(peer);
        }
    }

    /// Remove a peer by `node_id`. Returns `true` if found and removed.
    pub async fn remove_peer(&self, node_id: &str) -> bool {
        let mut peers = self.peers.write().await;
        let before = peers.len();
        peers.retain(|p| p.node_id != node_id);
        let removed = peers.len() < before;
        drop(peers);
        if removed {
            info!(node_id = %node_id, "Peer removed from cluster");
        }
        removed
    }

    // ── Broadcast ─────────────────────────────────────────────────────────────

    /// Register an outbound channel to a peer.
    ///
    /// Called by `ClusterNode::run()` for each dialled seed.
    pub fn add_peer_channel(&self, tx: mpsc::Sender<ClusterMessage>) {
        self.peer_channels.lock().push(tx);
    }

    /// Broadcast `msg` to all registered peer channels (non-blocking).
    ///
    /// A full channel is skipped — but no longer silently.
    /// `docs/dos-budget.md` §3 recorded this as the one hot-path drop that was
    /// neither counted nor logged, which matters because heartbeats and
    /// election messages share this 256-slot channel: a congested peer link can
    /// contribute to a spurious election while leaving no trace at all. It now
    /// leaves a counter.
    ///
    /// A closed channel belongs to a client task that has ended for good (a
    /// seed that turned out to be this node, B11); it is pruned rather than
    /// counted on every broadcast forever.
    pub fn broadcast(&self, msg: &ClusterMessage) {
        let mut channels = self.peer_channels.lock();
        channels.retain(|tx| !tx.is_closed());
        for tx in channels.iter() {
            match tx.try_send(msg.clone()) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_) | mpsc::error::TrySendError::Closed(_)) => {
                    record_budget_event(BudgetEvent::ClusterPeerDrop);
                }
            }
        }
    }

    // ── Version tracking ──────────────────────────────────────────────────────

    /// Update `rules_version` and return it.
    pub async fn set_rules_version(&self, version: u64) -> u64 {
        let mut rv = self.rules_version.write().await;
        *rv = version;
        version
    }

    /// Advance `rules_version` to `version` when it is newer, and return the
    /// resulting value.
    ///
    /// Used on the worker side after it **successfully applies** a rule sync
    /// pushed by the Main, so the `cluster/status` telemetry reflects the rule
    /// version actually live in the data plane. Monotonic: a stale or
    /// out-of-order push carrying an older version leaves the counter untouched,
    /// so the reported version never regresses.
    pub async fn advance_rules_version(&self, version: u64) -> u64 {
        let mut rv = self.rules_version.write().await;
        if version > *rv {
            *rv = version;
        }
        *rv
    }

    /// Update `config_version` and return it.
    pub async fn set_config_version(&self, version: u64) -> u64 {
        let mut cv = self.config_version.write().await;
        *cv = version;
        version
    }

    // ── Data-plane synchronisation ────────────────────────────────────────────

    /// Attach the data-plane rule reloader (the running `WafEngine`).
    ///
    /// Called by the cluster↔engine wiring in `main.rs`. Until attached, applied
    /// rule syncs land in [`Self::rule_registry`] with a no-op engine hook.
    pub fn attach_rule_reloader(&self, reloader: Arc<dyn RuleReloader>) {
        *self.rule_reloader.lock() = reloader;
    }

    /// Clone the currently attached rule reloader.
    pub fn rule_reloader(&self) -> Arc<dyn RuleReloader> {
        Arc::clone(&self.rule_reloader.lock())
    }

    /// Attach the certificate identity that signs this node's vote grants and
    /// verifies everybody else's (H-12).
    ///
    /// Until this is attached the node can neither win an election nor accept
    /// one: ballots are unsigned and unverifiable, so the election path fails
    /// closed. Wired from [`crate::ClusterNode::run`] once the node's
    /// certificate material is available.
    pub fn attach_cluster_identity(&self, identity: Arc<ClusterIdentity>) {
        self.election.attach_identity(identity);
    }

    /// Attach the handler that executes forwarded API writes on the main node.
    pub fn attach_api_forward_handler(&self, handler: Arc<dyn ApiForwardHandler>) {
        *self.api_forward_handler.lock() = Some(handler);
    }

    /// Clone the currently attached API forward handler, if any.
    pub fn api_forward_handler(&self) -> Option<Arc<dyn ApiForwardHandler>> {
        self.api_forward_handler.lock().clone()
    }

    // ── The verified Main (B11) ───────────────────────────────────────────────

    /// The verified Main identity this node follows, if any.
    pub async fn main_node_id(&self) -> Option<String> {
        self.main.read().await.as_ref().map(|m| m.node_id.clone())
    }

    /// The full verified Main record, if any.
    pub async fn verified_main(&self) -> Option<VerifiedMain> {
        self.main.read().await.clone()
    }

    /// Returns `true` when `id` is the verified Main.
    ///
    /// Used to gate acceptance of rule/config pushes so a worker only ever
    /// applies rule state pushed by the real Main (H-9).
    pub async fn is_current_main(&self, id: &str) -> bool {
        self.main.read().await.as_ref().is_some_and(|m| m.node_id == id)
    }

    /// The proof that makes this node Main, if it is one.
    pub fn own_proof(&self) -> Option<MainProof> {
        self.own_proof.read().clone()
    }

    /// Set (or clear) the proof that makes this node Main.
    ///
    /// A bare setter: it does not move this node into the proof's epoch. The
    /// configured Main installs its genesis proof with
    /// [`Self::install_own_genesis`].
    pub fn set_own_proof(&self, proof: Option<MainProof>) {
        *self.own_proof.write() = proof;
    }

    /// Make this node the Main of the epoch that `proof` opens (B11,
    /// Addendum 1).
    ///
    /// Called by the configured Main at startup with the genesis proof it has
    /// just minted, before any link is up: the node enters the epoch at term 0,
    /// records itself as the verified Main in it, and keeps the proof to hand
    /// to joiners and to announce.
    ///
    /// # Errors
    ///
    /// Returns an error when the proof names another node, or its epoch is
    /// malformed or not newer than this node's.
    pub async fn install_own_genesis(&self, proof: GenesisProof) -> Result<EpochId> {
        anyhow::ensure!(
            proof.node_id == self.node_id,
            "genesis proof names '{}', not this node '{}'",
            proof.node_id,
            self.node_id
        );
        // The single-writer discipline of `adopt_main` holds here too.
        let _serial = self.adopt_lock.lock().await;
        let epoch = self.election.enter_epoch(&proof, 0).map_err(|current| {
            anyhow::anyhow!(
                "genesis proof epoch is malformed or not newer than this node's epoch {}",
                epoch_label(current)
            )
        })?;
        *self.main.write().await = Some(VerifiedMain {
            node_id: self.node_id.clone(),
            term: 0,
            kind: MainProofKind::Genesis,
            epoch: Some(epoch),
            contact_ms: crate::health::now_unix_ms(),
        });
        self.set_own_proof(Some(MainProof::Genesis(proof)));
        Ok(epoch)
    }

    /// The proof this node attaches to its heartbeats: its own proof while it
    /// is Main, otherwise none (B11, Addendum 1).
    pub async fn main_announcement(&self) -> Option<MainProof> {
        if self.current_role().await != NodeRole::Main {
            return None;
        }
        self.own_proof()
    }

    /// How long the Main may stay silent before it is considered gone:
    /// `max(40 × heartbeat_interval_ms, 2 × timeout_max_ms, 1000)`.
    pub const fn main_silence_ms(&self) -> u64 {
        let e = &self.config.election;
        let by_heartbeat = e.heartbeat_interval_ms.saturating_mul(40);
        let by_timeout = e.timeout_max_ms.saturating_mul(2);
        let longer = if by_heartbeat > by_timeout {
            by_heartbeat
        } else {
            by_timeout
        };
        if longer > 1_000 { longer } else { 1_000 }
    }

    /// The startup hold: `max(2 × main_silence_ms, REJOIN_INTERVAL_MS)`.
    pub const fn startup_hold_ms(&self) -> u64 {
        let doubled = self.main_silence_ms().saturating_mul(2);
        if doubled > crate::discovery::REJOIN_INTERVAL_MS {
            doubled
        } else {
            crate::discovery::REJOIN_INTERVAL_MS
        }
    }

    /// When the discovery window of a node without an epoch ends (Unix ms):
    /// `started + startup_hold_ms + ANNOUNCE_INTERVAL_MS`, 10 s at defaults.
    pub const fn discovery_end_ms(&self) -> u64 {
        self.started_ms
            .saturating_add(self.startup_hold_ms())
            .saturating_add(ANNOUNCE_INTERVAL_MS)
    }

    /// `true` while this node is in its discovery window (B11, Addendum 1):
    /// it has no cluster epoch yet, and the window has not ended. A lone node
    /// has none.
    ///
    /// Inside the window a genesis proof is adopted at once, but quorum
    /// certificates are held back (only the highest-ranked is kept) until the
    /// window ends, by which time the current Main has announced its proof at
    /// least once.
    pub fn in_discovery_window(&self, now_ms: u64) -> bool {
        !self.is_lone_node() && now_ms < self.discovery_end_ms() && self.election.current_epoch_id().is_none()
    }

    /// `true` while this node may neither grant nor stand (B11).
    ///
    /// A just-restarted voter has no Main and no persisted vote; without the
    /// hold it would be the one honest grant a rogue member needs to depose a
    /// live Main. The hold also covers the discovery window of a node without
    /// an epoch (Addendum 1). A lone node has no hold.
    pub fn in_startup_hold(&self, now_ms: u64) -> bool {
        !self.is_lone_node()
            && (now_ms < self.started_ms.saturating_add(self.startup_hold_ms()) || self.in_discovery_window(now_ms))
    }

    /// `true` when this node follows a verified Main it can still hear.
    ///
    /// This node itself always counts as live. Another Main is live while it
    /// was heard within [`Self::main_silence_ms`] and the phi detector has not
    /// declared it dead. The silence ceiling covers a Main with fewer than two
    /// samples, which phi alone never declares dead (CL-08).
    pub async fn main_is_live(&self, now_ms: u64) -> bool {
        let Some(main) = self.main.read().await.clone() else {
            return false;
        };
        if main.node_id == self.node_id {
            return true;
        }
        if now_ms.saturating_sub(main.contact_ms) > self.main_silence_ms() {
            return false;
        }
        !self
            .heartbeat_tracker
            .lock()
            .exceeds_dead_threshold(&main.node_id, now_ms)
    }

    /// Returns `true` when this node has a verified Main that still looks alive.
    ///
    /// Drives the re-join loop (see [`crate::discovery::run_rejoin_loop`]): a
    /// node whose Main is unknown or silent re-runs the join handshake to
    /// re-learn the current Main.
    pub async fn verified_main_is_live(&self) -> bool {
        self.main_is_live(crate::health::now_unix_ms()).await
    }

    /// This node's log position (see [`LogPosition`]).
    pub async fn log_position(&self) -> LogPosition {
        if self.current_role().await == NodeRole::Main {
            let index = self.rule_changelog.lock().await.current_version();
            return LogPosition {
                term: self.election.current_term_sync(),
                index,
            };
        }
        let term = self.main.read().await.as_ref().map_or(0, |m| m.term);
        let index = self.rule_registry.read().version;
        LogPosition { term, index }
    }

    /// Everything a vote decision needs from this node, at `now_ms`.
    pub async fn voter_view(&self, now_ms: u64) -> VoterView {
        let self_is_main = self.current_role().await == NodeRole::Main;
        let live_main = if self.main_is_live(now_ms).await {
            self.main_node_id().await
        } else {
            None
        };
        VoterView {
            now_ms,
            self_is_main,
            in_startup_hold: self.in_startup_hold(now_ms),
            live_main,
            log: self.log_position().await,
        }
    }

    /// The heartbeat this node sends on every link, and as the Main's reply.
    pub async fn own_heartbeat(&self) -> Heartbeat {
        let now_ms = crate::health::now_unix_ms();
        Heartbeat {
            sequence: self
                .heartbeat_sequence
                .fetch_add(1, Ordering::Relaxed)
                .saturating_add(1),
            timestamp_ms: now_ms,
            node_id: self.node_id.clone(),
            role: self.current_role().await,
            uptime_secs: now_ms.saturating_sub(self.started_ms) / 1_000,
            cpu_percent: 0.0,
            memory_used_bytes: 0,
            total_requests: 0,
            blocked_requests: 0,
            rules_version: *self.rules_version.read().await,
            config_version: *self.config_version.read().await,
            main_proof: None,
        }
    }

    /// Handle a heartbeat from the authenticated peer `auth_id`, on either
    /// path (B11, Addendum 1).
    ///
    /// Records it ([`Self::record_peer_heartbeat`]) and, when it carries a Main
    /// proof, runs the proof through [`Self::adopt_main`] as an announcement —
    /// at most once per peer per `ANNOUNCE_INTERVAL_MS / 2`. A repeat of the
    /// current Main's proof is the cheap no-op. `peer_addr` is the address of a
    /// link this node dialled (`None` on the server path).
    pub async fn handle_heartbeat(&self, auth_id: &str, hb: &Heartbeat, now_ms: u64, peer_addr: Option<SocketAddr>) {
        self.record_peer_heartbeat(auth_id, hb, now_ms).await;
        let Some(proof) = hb.main_proof.as_ref() else {
            return;
        };
        if hb.node_id != auth_id || !self.proof_allowed(auth_id, now_ms) {
            return;
        }
        let outcome = self
            .adopt_main_at(
                MainClaim::from(proof),
                auth_id,
                AdoptPath::Announcement,
                peer_addr,
                now_ms,
            )
            .await;
        debug!(peer = %auth_id, ?outcome, "Main proof carried on a heartbeat");
    }

    /// `true` when a heartbeat-carried proof from `peer` may be verified now.
    fn proof_allowed(&self, peer: &str, now_ms: u64) -> bool {
        let interval = ANNOUNCE_INTERVAL_MS / 2;
        let mut limiter = self.proof_limiter.lock();
        if limiter.len() >= WARN_LIMITER_PRUNE_AT {
            limiter.retain(|_, at| now_ms.saturating_sub(*at) < interval);
        }
        match limiter.get(peer) {
            Some(at) if now_ms.saturating_sub(*at) < interval => false,
            _ => {
                limiter.insert(peer.to_string(), now_ms);
                true
            }
        }
    }

    /// Record a heartbeat from the authenticated peer `auth_id` (B11).
    ///
    /// One recorder for the server and the client path. The heartbeat's `role`
    /// is never read as authority: a peer that claims Main without being the
    /// verified Main is counted and (rate-limited) logged, and nothing else
    /// changes.
    ///
    /// The one way `role` is read can only lower the sender's own standing
    /// (Addendum 1, the ghost-Main fix): a heartbeat from the verified Main
    /// refreshes its liveness only when it says it is Main. An elected Main
    /// that restarted comes back as a Worker and keeps heartbeating; without
    /// this its followers would hear a live Main forever and never elect.
    pub async fn record_peer_heartbeat(&self, auth_id: &str, hb: &Heartbeat, now_ms: u64) {
        if hb.node_id != auth_id {
            warn!(
                declared = %hb.node_id,
                authenticated = %auth_id,
                "Dropping heartbeat: node_id does not match peer certificate identity"
            );
            return;
        }
        let main_id = self.main_node_id().await;
        let is_main = main_id.as_deref() == Some(auth_id);
        let known = {
            let mut peers = self.peers.write().await;
            if let Some(peer) = peers.iter_mut().find(|p| p.node_id == auth_id) {
                peer.last_seen_ms = now_ms;
                true
            } else if self.election.is_declared_member(auth_id) {
                // With an empty membership this still registers anyone with a
                // cluster certificate, as before; admission is B28.
                peers.push(PeerInfo {
                    node_id: auth_id.to_string(),
                    addr: SocketAddr::from(([0, 0, 0, 0], 0)),
                    role: if is_main { NodeRole::Main } else { NodeRole::Worker },
                    last_seen_ms: now_ms,
                });
                true
            } else {
                false
            }
        };
        if !known {
            debug!(peer = %auth_id, "Heartbeat from a node outside the declared membership; not registered");
        }
        self.heartbeat_tracker.lock().record(auth_id, now_ms);
        if is_main && hb.role == NodeRole::Main {
            let mut main = self.main.write().await;
            if let Some(m) = main.as_mut()
                && m.node_id == auth_id
            {
                m.contact_ms = m.contact_ms.max(now_ms);
            }
        } else if is_main {
            debug!(
                peer = %auth_id,
                role = ?hb.role,
                "The verified Main no longer heartbeats as Main; its liveness is not refreshed"
            );
        } else if hb.role == NodeRole::Main {
            record_budget_event(BudgetEvent::ClusterRoleClaimIgnored);
            if self.warn_allowed(auth_id, "role_claim") {
                warn!(
                    peer = %auth_id,
                    verified_main = main_id.as_deref().unwrap_or("none"),
                    "Ignoring a Main role claim in a heartbeat from a node that is not the verified Main"
                );
            }
        }
        debug!(from = %auth_id, seq = hb.sequence, "Heartbeat received");
    }

    /// `true` when a rate-limited WARN of `kind` about `peer` may be logged now
    /// (at most once a minute per peer and kind).
    pub(crate) fn warn_allowed(&self, peer: &str, kind: &'static str) -> bool {
        let now_ms = crate::health::now_unix_ms();
        let mut limiter = self.warn_limiter.lock();
        if limiter.len() >= WARN_LIMITER_PRUNE_AT {
            limiter.retain(|_, at| now_ms.saturating_sub(*at) < WARN_INTERVAL_MS);
        }
        let key = (peer.to_string(), kind);
        match limiter.get(&key) {
            Some(at) if now_ms.saturating_sub(*at) < WARN_INTERVAL_MS => false,
            _ => {
                limiter.insert(key, now_ms);
                true
            }
        }
    }

    // ── Dialled links ─────────────────────────────────────────────────────────

    /// Record a connected link this node dialled to `peer_id`.
    pub fn note_dialled_link(&self, peer_id: &str, version: LinkVersion) {
        self.dialled_links
            .lock()
            .entry(peer_id.to_string())
            .or_default()
            .push(version);
    }

    /// Forget one connected link to `peer_id` of `version`.
    pub fn drop_dialled_link(&self, peer_id: &str, version: LinkVersion) {
        let mut links = self.dialled_links.lock();
        if let Some(versions) = links.get_mut(peer_id) {
            if let Some(pos) = versions.iter().position(|v| *v == version) {
                versions.swap_remove(pos);
            }
            if versions.is_empty() {
                links.remove(peer_id);
            }
        }
    }

    /// `true` when at least one dialled link is connected.
    pub fn has_dialled_link(&self) -> bool {
        !self.dialled_links.lock().is_empty()
    }

    /// Lone-node path: claim Main without an election (B11: only a node with
    /// no seeds and a membership of at most itself gets here).
    pub async fn install_sole_main(&self) {
        let now_ms = crate::health::now_unix_ms();
        let term = self.election.current_term_sync();
        let previous = self.main.write().await.replace(VerifiedMain {
            node_id: self.node_id.clone(),
            term,
            kind: MainProofKind::Genesis,
            epoch: self.election.current_epoch_id(),
            contact_ms: now_ms,
        });
        if previous.as_ref().map(|m| m.node_id.as_str()) != Some(self.node_id.as_str()) {
            record_budget_event(BudgetEvent::ClusterMainChange);
            warn!(
                node_id = %self.node_id,
                term,
                "Single-node cluster — claiming Main role without election"
            );
        }
        self.promote_to_main().await;
    }

    /// Decide a claim to be Main, and adopt it if it holds (B11).
    ///
    /// The single writer of the verified Main. The checks run in this order and
    /// the first failure refuses the claim with no state change:
    ///
    /// 1. **Identity** — the claim names `auth_id`, the authenticated peer (H-9).
    /// 2. **Eligibility** — `auth_id` is a declared, main-eligible member.
    /// 3. **No-op** — the claim repeats the current Main's
    ///    `(id, epoch, term, kind)`: refresh the contact time only. This runs
    ///    *before* the proof check on purpose: the identity is already bound by
    ///    step 1 and the record was verified when it was adopted, so a repeated
    ///    announcement costs no signature checks and logs nothing.
    /// 4. **Proof** — the quorum certificate (with its epoch certificate) or the
    ///    genesis proof verifies. Pure: no freshness test here.
    /// 5. **Epoch rank** (Addendum 1), against this node's epoch:
    ///    a. an older epoch is refused (`StaleEpoch`);
    ///    b. a quorum certificate that arrives during the discovery window is
    ///    held back, keeping only the highest-ranked (`DiscoveryPending`);
    ///    c. a newer epoch is adopted: the node enters it at the claim's term;
    ///    d. in the same epoch: a different node holding a proof for the same
    ///    term is refused at ERROR (`Conflict`); while this node hears a live
    ///    Main only a strictly higher term is adopted (`LiveMain`); a term
    ///    behind this node's is refused (`Stale`).
    /// 6. **Commit** — epoch and term, Main record, peer roles, version reset,
    ///    an immediate rule pull, role change; WARN and count.
    ///
    /// `peer_addr` is the remote address of a link this node dialled, used to
    /// register the Main; `None` keeps the known address.
    pub async fn adopt_main(
        &self,
        claim: MainClaim<'_>,
        auth_id: &str,
        path: AdoptPath,
        peer_addr: Option<SocketAddr>,
    ) -> AdoptOutcome {
        self.adopt_main_at(claim, auth_id, path, peer_addr, crate::health::now_unix_ms())
            .await
    }

    /// [`Self::adopt_main`] at `now_ms` (the discovery window and liveness are
    /// judged at that time).
    async fn adopt_main_at(
        &self,
        claim: MainClaim<'_>,
        auth_id: &str,
        path: AdoptPath,
        peer_addr: Option<SocketAddr>,
        now_ms: u64,
    ) -> AdoptOutcome {
        let _serial = self.adopt_lock.lock().await;
        let claim_term = claim.term();
        let kind = claim.kind();

        if claim.node_id() != auth_id {
            return self.refuse_claim(
                RefuseReason::Identity {
                    named: claim.node_id().to_string(),
                },
                auth_id,
                claim_term,
                path,
            );
        }
        if !self.election.is_declared_member(auth_id) {
            return self.refuse_claim(RefuseReason::NotMember, auth_id, claim_term, path);
        }
        if !self.election.is_main_eligible(auth_id) {
            return self.refuse_claim(RefuseReason::Ineligible, auth_id, claim_term, path);
        }

        // 3. No-op. An unparseable epoch never matches a record, so it falls
        // through to the proof check, which refuses it.
        if let Ok(claim_epoch) = claim.epoch_id() {
            let mut main = self.main.write().await;
            if let Some(current) = main.as_mut()
                && current.node_id == auth_id
                && current.epoch == claim_epoch
                && current.term == claim_term
                && current.kind == kind
            {
                current.contact_ms = current.contact_ms.max(now_ms);
                return AdoptOutcome::Refreshed;
            }
        }

        // 4. Proof.
        let verified = match claim {
            MainClaim::Elected(result) => {
                // The denominator is never smaller than two. `quorum_total`
                // falls back to the *live* peer view when no membership is
                // declared, and that view can be momentarily empty (fresh
                // start, post-eviction, partition), which would make a single
                // self-signed grant a "majority of one". A second node is
                // involved in any claim that reaches here.
                let quorum_total = self.quorum_total().await.max(2);
                self.election.verify_result(result, quorum_total, now_ms)
            }
            MainClaim::Genesis(proof) => self.election.verify_genesis(proof, auth_id, now_ms).map(Some),
        };
        let claim_epoch = match verified {
            Ok(epoch) => epoch,
            Err(rejection) => return self.refuse_claim(RefuseReason::Proof(rejection), auth_id, claim_term, path),
        };

        // 5. Epoch rank.
        let own_epoch = self.election.current_epoch_id();
        if claim_epoch < own_epoch {
            return self.refuse_claim(
                RefuseReason::StaleEpoch {
                    claim: claim_epoch,
                    current: own_epoch,
                },
                auth_id,
                claim_term,
                path,
            );
        }
        if let MainClaim::Elected(result) = claim
            && self.in_discovery_window(now_ms)
        {
            self.hold_back_claim(result, claim_epoch, auth_id, peer_addr, path);
            return AdoptOutcome::Refused(RefuseReason::DiscoveryPending);
        }
        let current = self.verified_main().await;
        if claim_epoch > own_epoch {
            // c. An epoch upgrade: the term may move down, to the claim's.
            let entered = claim
                .epoch_cert()
                .ok_or(own_epoch)
                .and_then(|cert| self.election.enter_epoch(cert, claim_term));
            if let Err(now_current) = entered {
                return self.refuse_claim(
                    RefuseReason::StaleEpoch {
                        claim: claim_epoch,
                        current: now_current,
                    },
                    auth_id,
                    claim_term,
                    path,
                );
            }
            self.commit_main(claim, auth_id, path, peer_addr, now_ms, current, claim_epoch)
                .await;
            return AdoptOutcome::Adopted;
        }

        // d. The same epoch: the term rules.
        if let Some(current) = current.as_ref() {
            if current.term == claim_term && current.node_id != auth_id {
                record_budget_event(BudgetEvent::ClusterResultRejected);
                if self.warn_allowed(auth_id, "conflicting_proof") {
                    error!(
                        claimant = %auth_id,
                        current_main = %current.node_id,
                        term = claim_term,
                        "Conflicting proof for term {claim_term}: refusing to replace the verified Main"
                    );
                }
                return AdoptOutcome::Refused(RefuseReason::Conflict {
                    term: claim_term,
                    current_main: current.node_id.clone(),
                });
            }
            if claim_term <= current.term && self.main_is_live(now_ms).await {
                return self.refuse_claim(
                    RefuseReason::LiveMain {
                        current_main: current.node_id.clone(),
                        current_term: current.term,
                    },
                    auth_id,
                    claim_term,
                    path,
                );
            }
        }
        if let Err((_, current_term)) = self.election.advance_to_proof_term(claim_epoch, claim_term) {
            return self.refuse_claim(
                RefuseReason::Stale {
                    claim_term,
                    current_term,
                },
                auth_id,
                claim_term,
                path,
            );
        }

        self.commit_main(claim, auth_id, path, peer_addr, now_ms, current, claim_epoch)
            .await;
        AdoptOutcome::Adopted
    }

    /// Step 5b of [`Self::adopt_main`]: keep a verified quorum certificate
    /// heard during the discovery window if it outranks the one already kept.
    fn hold_back_claim(
        &self,
        result: &ElectionResult,
        epoch: Option<EpochId>,
        auth_id: &str,
        peer_addr: Option<SocketAddr>,
        path: AdoptPath,
    ) {
        let mut pending = self.pending_claim.lock();
        let outranks = pending
            .as_ref()
            .is_none_or(|kept| (epoch, result.term) > (kept.epoch, kept.result.term));
        if outranks {
            *pending = Some(PendingClaim {
                result: result.clone(),
                epoch,
                auth_id: auth_id.to_string(),
                peer_addr,
                path,
            });
        }
        drop(pending);
        debug!(
            claimant = %auth_id,
            epoch = %epoch_label(epoch),
            term = result.term,
            kept = outranks,
            "Holding a Main claim back during the discovery window"
        );
    }

    /// Replay the claim held back during the discovery window through
    /// [`Self::adopt_main`] (which verifies it again), once the window no
    /// longer applies: it ended, or this node gained an epoch from a genesis
    /// proof. Returns the outcome, or `None` when nothing was replayed.
    pub async fn flush_pending_claim(&self, now_ms: u64) -> Option<AdoptOutcome> {
        if self.in_discovery_window(now_ms) {
            return None;
        }
        let pending = self.pending_claim.lock().take()?;
        let outcome = self
            .adopt_main_at(
                MainClaim::Elected(&pending.result),
                &pending.auth_id,
                pending.path,
                pending.peer_addr,
                now_ms,
            )
            .await;
        debug!(claimant = %pending.auth_id, ?outcome, "Replayed the Main claim held back during discovery");
        Some(outcome)
    }

    /// Step 6 of [`Self::adopt_main`]: install the verified Main and apply
    /// everything that follows from it.
    #[allow(clippy::too_many_arguments)]
    async fn commit_main(
        &self,
        claim: MainClaim<'_>,
        auth_id: &str,
        path: AdoptPath,
        peer_addr: Option<SocketAddr>,
        now_ms: u64,
        previous: Option<VerifiedMain>,
        epoch: Option<EpochId>,
    ) {
        let term = claim.term();
        *self.main.write().await = Some(VerifiedMain {
            node_id: auth_id.to_string(),
            term,
            kind: claim.kind(),
            epoch,
            contact_ms: now_ms,
        });
        let is_self = auth_id == self.node_id;

        {
            let mut peers = self.peers.write().await;
            for peer in peers.iter_mut() {
                peer.role = if peer.node_id == auth_id {
                    NodeRole::Main
                } else {
                    NodeRole::Worker
                };
            }
            if !is_self {
                if let Some(peer) = peers.iter_mut().find(|p| p.node_id == auth_id) {
                    peer.last_seen_ms = now_ms;
                    if let Some(addr) = peer_addr {
                        peer.addr = addr;
                    }
                } else {
                    peers.push(PeerInfo {
                        node_id: auth_id.to_string(),
                        addr: peer_addr.unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0))),
                        role: NodeRole::Main,
                        last_seen_ms: now_ms,
                    });
                }
            }
        }

        let old_role = self.current_role().await;
        if is_self {
            self.set_own_proof(Some(claim.to_proof()));
            self.promote_to_main().await;
        } else {
            // Rule versions are only comparable within one Main's numbering:
            // forget ours so the next pull fetches a full snapshot, and ask for
            // it now instead of waiting for the next tick.
            self.reset_rules_version_for_new_main();
            self.request_policy_sync();
            if old_role != NodeRole::Worker {
                self.transition_to(NodeRole::Worker).await;
            }
            self.set_own_proof(None);
        }

        record_budget_event(BudgetEvent::ClusterMainChange);
        warn!(
            node_id = %self.node_id,
            old_main = previous.as_ref().map_or("none", |m| m.node_id.as_str()),
            new_main = %auth_id,
            epoch = %epoch_label(epoch),
            term,
            kind = ?claim.kind(),
            path = path.label(),
            from = ?old_role,
            to = ?if is_self { NodeRole::Main } else { NodeRole::Worker },
            "Verified cluster Main changed"
        );
    }

    /// Count, log (rate-limited) and return a refused claim.
    fn refuse_claim(&self, reason: RefuseReason, auth_id: &str, claim_term: u64, path: AdoptPath) -> AdoptOutcome {
        record_budget_event(BudgetEvent::ClusterResultRejected);
        if self.warn_allowed(auth_id, "claim_refused") {
            warn!(
                claimant = %auth_id,
                term = claim_term,
                path = path.label(),
                %reason,
                "Refusing a cluster Main claim"
            );
        } else {
            debug!(claimant = %auth_id, term = claim_term, %reason, "Refusing a cluster Main claim");
        }
        AdoptOutcome::Refused(reason)
    }

    /// Install a verified Main record directly, bypassing the proof (unit tests
    /// whose subject is not adoption), last heard at `contact_ms`.
    ///
    /// The caller passes the contact time so a test that checks liveness at an
    /// exact boundary measures from the same clock reading it installed.
    #[cfg(test)]
    pub(crate) async fn install_main_for_test(&self, node_id: &str, term: u64, contact_ms: u64) {
        *self.main.write().await = Some(VerifiedMain {
            node_id: node_id.to_string(),
            term,
            kind: MainProofKind::Elected,
            epoch: self.election.current_epoch_id(),
            contact_ms,
        });
    }

    /// Burn a validated join token so it cannot be replayed by another node.
    ///
    /// # Errors
    ///
    /// Returns an error when the token's nonce was already spent by a
    /// **different** node (AUD-L4 replay), so the caller must reject the join.
    /// Re-presentation by the same node succeeds, which keeps worker restarts
    /// and reconnects working with the operator-configured token.
    pub fn claim_join_token(&self, claims: &JoinTokenClaims, node_id: &str) -> Result<()> {
        let now_ms = crate::health::now_unix_ms();
        self.used_join_tokens.lock().claim(claims, node_id, now_ms)
    }

    /// Forget the rule version we hold, so the next pull is answered with a full
    /// snapshot.
    ///
    /// Called when a new Main is adopted and when a join handshake is accepted.
    /// A rule version is issued by one Main's in-memory changelog and means
    /// nothing against another's — or against the same Main after a restart,
    /// whose counter begins again at 1 and can therefore *collide* with the
    /// version the worker already holds. A collision is worse than a gap:
    /// "changes after version 1" is honestly empty, so the worker keeps the
    /// previous incarnation's state while both sides report a healthy sync.
    ///
    /// Only the registry version is cleared, not the rules. The rules stay live
    /// on the request path until the snapshot replaces them, so re-joining never
    /// opens a window where this node is enforcing nothing.
    ///
    /// The `rules_version` telemetry counter is deliberately left alone: it is
    /// documented as monotonic, it is what `cluster/status` reports, and the
    /// snapshot that follows will carry it forward anyway.
    pub fn reset_rules_version_for_new_main(&self) {
        self.rule_registry.write().version = 0;
    }

    /// Set the config payload the main advertises to workers.
    pub fn set_config_broadcast(&self, sync: ConfigSync) {
        *self.config_broadcast.lock() = Some(sync);
    }

    /// Clone the config payload the main currently advertises, if any.
    pub fn config_broadcast(&self) -> Option<ConfigSync> {
        self.config_broadcast.lock().clone()
    }

    /// Record an authoritative rule change on the main node.
    ///
    /// Updates the shared registry, appends the change to the changelog (so
    /// workers can be answered with an incremental delta), raises the
    /// generation of the change's policy kind (B08), bumps `rules_version`, and
    /// broadcasts an incremental push to any dialed peers. `rule` is `None`
    /// for a delete.
    pub async fn record_rule_change(&self, op: ChangeOp, rule_id: String, rule: Option<Rule>) {
        let kind = kind_name_of_registry_id(&rule_id);
        self.record_policy_changes(kind, vec![(op, rule_id, rule)], true).await;
    }

    // ── B08: policy generations ──────────────────────────────────────────────

    /// Attach the store this node publishes from when it becomes Main without
    /// having synced from another Main (its database).
    pub fn attach_policy_source(&self, source: Arc<dyn PolicySource>) {
        *self.policy_source.lock() = Some(source);
    }

    /// Keep the rollback history of the persisted kinds in `store` (B03), and
    /// seed it from there at the start of every Main tenure.
    pub fn attach_policy_history(&self, store: Arc<dyn PolicyHistoryStore>) {
        *self.policy_history.lock() = Some(store);
    }

    /// Replace the entries of `kind` among those this node publishes whenever
    /// it becomes Main (B03: its rule pack, after every change of it).
    pub fn set_local_main_kind(&self, kind: PolicyKind, rules: Vec<Rule>) {
        let mut local = self.local_main_policy.lock();
        local.retain(|r| PolicyKind::of_registry_id(&r.id) != Some(kind));
        local.extend(rules);
    }

    /// Seed the ledger's rollback history of the persisted kinds, and the
    /// generations issued before this tenure, from the history store, at the
    /// start of a Main tenure.
    async fn seed_policy_history(&self) {
        let Some(store) = self.policy_history.lock().clone() else {
            return;
        };
        match store.load_generations().await {
            Ok(issued) => self.policy.lock().seed_issued(&issued),
            Err(e) => warn!(
                "Cannot read the policy generations issued before: {e:#}; numbering continues from what this node \
                 and the workers report"
            ),
        }
        for kind in PolicyKind::ALL.into_iter().filter(|k| k.persists_history()) {
            match store.load_history(kind).await {
                Ok(entries) => {
                    if !entries.is_empty() {
                        info!(
                            kind = kind.as_str(),
                            kept = entries.len(),
                            "Rollback history restored from the database"
                        );
                    }
                    self.policy.lock().replace_history(kind, entries);
                }
                Err(e) => warn!(
                    kind = kind.as_str(),
                    "Cannot read the kept rollback history: {e:#}; only changes from now on can be rolled back"
                ),
            }
        }
    }

    /// Keep the generations this Main issued in the history store, before
    /// they are published, so a later tenure continues past them.
    async fn persist_issued_generations(&self) {
        let Some(store) = self.policy_history.lock().clone() else {
            return;
        };
        let Some(issued) = self.policy.lock().issued() else {
            return;
        };
        if let Err(e) = store.raise_generations(&issued).await {
            warn!(
                "Cannot keep the issued policy generations in the database: {e:#}; a restarted Main continues from \
                 what the workers report"
            );
        }
    }

    /// Set the entries this node publishes whenever it becomes Main (its Lane 2
    /// config, when its configuration file sets one). Empty leaves those kinds
    /// as replicated.
    pub fn set_local_main_policy(&self, rules: Vec<Rule>) {
        *self.local_main_policy.lock() = rules;
    }

    /// This node's Main session, empty while it is not Main.
    pub fn policy_session(&self) -> String {
        self.policy.lock().session().to_owned()
    }

    /// The generation this Main issued for `kind`.
    pub fn policy_generation(&self, kind: PolicyKind) -> u64 {
        self.policy.lock().generation(kind.as_str())
    }

    /// Whether this Main's request path enforces the replicated registry.
    pub fn enforces_registry(&self) -> bool {
        self.enforces_registry.load(Ordering::Acquire)
    }

    /// Attach an effective-policy reporter so acknowledgements carry actual
    /// runtime digests and override reasons.
    pub fn attach_effective_policy_reporter(&self, reporter: Arc<dyn EffectivePolicyReporter>) {
        *self.effective_policy.lock() = Some(reporter);
    }

    /// Advertise this node's admin HTTP address (for stable leader discovery).
    pub fn set_admin_addr(&self, addr: impl Into<String>) {
        *self.admin_addr.lock() = Some(addr.into());
    }

    /// This node's advertised admin HTTP address, if configured.
    pub fn admin_addr(&self) -> Option<String> {
        self.admin_addr.lock().clone()
    }

    /// Record a peer's advertised admin HTTP address.
    pub fn record_peer_admin_addr(&self, node_id: &str, addr: String) {
        self.peer_admin_addrs.lock().insert(node_id.to_owned(), addr);
    }

    /// Advertised admin HTTP address of the currently verified cluster Main.
    pub async fn leader_admin_addr(&self) -> Option<String> {
        let main_id = self.main_node_id().await?;
        if main_id == self.node_id {
            return self.admin_addr();
        }
        self.peer_admin_addrs.lock().get(&main_id).cloned()
    }

    /// This node's acknowledgement: applied session, term, TTL, generations,
    /// received digests, and actual effective digests / override reasons.
    pub fn policy_ack(&self) -> PolicyAck {
        let (session, generations) = self.policy.lock().applied();
        let digests = policy_digests(&self.rule_registry.read());
        let (effective_digests, override_reasons) = self
            .effective_policy
            .lock()
            .as_ref()
            .map_or_else(Default::default, |r| r.effective_report());
        let term = self.election.current_term_sync();
        PolicyAck {
            session,
            term,
            ttl_ms: DEFAULT_POLICY_ACK_TTL_MS,
            generations,
            digests,
            effective_digests,
            override_reasons,
        }
    }

    /// Pull from the Main now, carrying this node's acknowledgement.
    pub fn request_policy_sync(&self) {
        let current_version = self.rule_registry.read().version;
        self.broadcast(&ClusterMessage::RuleSyncRequest(RuleSyncRequest {
            current_version,
            policy: Some(self.policy_ack()),
        }));
    }

    /// Record a worker-side apply of a sync message stamped `stamp`; see
    /// [`PolicyLedger::note_applied`]. Returns whether the applied position
    /// changed (and an acknowledgement is due).
    pub fn note_applied_policy(&self, stamp: &PolicyStamp, full: bool) -> bool {
        self.policy.lock().note_applied(stamp, full)
    }

    /// The Main session this node's registry was last brought level with; empty
    /// when it never was.
    pub fn applied_policy_session(&self) -> String {
        self.policy.lock().applied_session().to_owned()
    }

    /// Remember a peer's acknowledgement (any role: a node that later wins an
    /// election continues past the highest generation acknowledged to it). A
    /// Main lifted past the peer keeps its new numbering before answering.
    pub async fn observe_peer_policy(&self, peer: &str, ack: &PolicyAck) {
        let lifted = self.policy.lock().observe_peer(peer, ack, crate::health::now_unix_ms());
        if lifted {
            self.persist_issued_generations().await;
        }
    }

    /// Answer a worker's pull (Main side): a full snapshot when the worker's
    /// policy is from another session or unknown, otherwise the version-based
    /// delta; stamped with this Main's generations.
    ///
    /// # Errors
    ///
    /// When the snapshot cannot be serialised.
    pub async fn answer_rule_sync(&self, request: &RuleSyncRequest) -> Result<RuleSyncResponse> {
        // The changelog is locked before the registry is read: a change that
        // lands in between is then in the content but not yet in the version,
        // and the next delta re-applies it (idempotent) instead of missing it.
        // The stamp is read first for the same reason: a tenure or a generation
        // that starts in between is then missing from the stamp, and the next
        // pull corrects that; a stamp ahead of the content would hide it.
        let changelog = self.rule_changelog.lock().await;
        let stamp = self.policy.lock().stamp();
        let rules: Vec<Rule> = self.rule_registry.read().list().into_iter().cloned().collect();
        let session_mismatch = match (&request.policy, &stamp) {
            (Some(ack), Some(stamp)) => ack.session != stamp.session,
            _ => false,
        };
        let mut response = if session_mismatch {
            RuleSyncResponse {
                version: changelog.current_version(),
                sync_type: SyncType::Full,
                changes: Vec::new(),
                snapshot_lz4: snapshot_rules(&rules)?,
                policy: None,
            }
        } else {
            handle_sync_request(&changelog, request, &rules)?
        };
        drop(changelog);
        response.policy = stamp;
        Ok(response)
    }

    /// Record a batch of changes of one policy kind as one generation (Main).
    ///
    /// With `keep_history`, the state of the kind before the batch is kept for
    /// a rollback. Every change is appended to the changelog and the batch is
    /// pushed to dialled peers as one incremental message. Returns the kind's
    /// generation afterwards.
    pub async fn record_policy_changes(&self, kind: &str, changes: Vec<PolicyChange>, keep_history: bool) -> u64 {
        if changes.is_empty() {
            return self.policy.lock().generation(kind);
        }
        let policy_kind = PolicyKind::parse(kind);
        let before = {
            let mut reg = self.rule_registry.write();
            let before =
                (keep_history && policy_kind.is_some_and(PolicyKind::keeps_history)).then(|| rules_of_kind(&reg, kind));
            for (op, id, rule) in &changes {
                match op {
                    ChangeOp::Delete => {
                        reg.remove(id);
                    }
                    ChangeOp::Upsert => {
                        if let Some(r) = rule {
                            reg.insert(r.clone());
                        }
                    }
                }
            }
            before
        };

        let version = {
            let mut changelog = self.rule_changelog.lock().await;
            for (op, id, rule) in &changes {
                changelog.record_change(*op, id.clone(), rule.as_ref());
            }
            changelog.current_version()
        };
        self.set_rules_version(version).await;

        let (generation, stamp, persist) = {
            let mut ledger = self.policy.lock();
            let mut persist = None;
            if let (Some(rules), Some(pk)) = (before, policy_kind) {
                let previous = ledger.generation(kind);
                if pk.persists_history() {
                    persist = Some((
                        pk,
                        HistoryEntry {
                            generation: previous,
                            rules: rules.clone(),
                        },
                    ));
                }
                ledger.push_history(pk, previous, rules);
            }
            let generation = ledger.bump(kind);
            (generation, ledger.stamp(), persist)
        };
        self.persist_issued_generations().await;
        if let Some((pk, entry)) = persist {
            let store = self.policy_history.lock().clone();
            if let Some(store) = store
                && let Err(e) = store.push_history(pk, &entry, MAX_HISTORY_PER_KIND).await
            {
                warn!(
                    kind,
                    "Cannot keep the rollback history in the database: {e:#}; it is kept in memory"
                );
            }
        }

        let push = ClusterMessage::RuleSyncResponse(RuleSyncResponse {
            version,
            sync_type: SyncType::Incremental,
            changes: changes
                .into_iter()
                .map(|(op, rule_id, rule)| RuleChange {
                    op,
                    rule_id,
                    rule_json: rule.as_ref().and_then(|r| serde_json::to_value(r).ok()),
                })
                .collect(),
            snapshot_lz4: Vec::new(),
            policy: stamp,
        });
        self.broadcast(&push);
        self.refresh_enforced_registry(version).await;
        generation
    }

    /// Make the registry entries of `kind` exactly `rules` (Main), as one
    /// generation. Returns the new generation, or `None` when nothing differed.
    pub async fn replace_policy_kind(&self, kind: PolicyKind, rules: Vec<Rule>) -> Option<u64> {
        self.replace_kind(kind, rules, true).await
    }

    async fn replace_kind(&self, kind: PolicyKind, rules: Vec<Rule>, keep_history: bool) -> Option<u64> {
        let name = kind.as_str();
        let current = rules_of_kind(&self.rule_registry.read(), name);
        let mut changes: Vec<PolicyChange> = current
            .iter()
            .filter(|old| !rules.iter().any(|new| new.id == old.id))
            .map(|old| (ChangeOp::Delete, old.id.clone(), None))
            .collect();
        for rule in rules {
            if kind_name_of_registry_id(&rule.id) != name {
                warn!(id = %rule.id, kind = name, "Not publishing a policy entry under another kind");
                continue;
            }
            let unchanged = current
                .iter()
                .any(|old| old.id == rule.id && policy_digest([old]) == policy_digest([&rule]));
            if !unchanged {
                changes.push((ChangeOp::Upsert, rule.id.clone(), Some(rule)));
            }
        }
        if changes.is_empty() {
            return None;
        }
        Some(self.record_policy_changes(name, changes, keep_history).await)
    }

    /// The state of `kind` before its last change, with the generation it was
    /// live at, when the Main still keeps it.
    pub fn previous_policy(&self, kind: PolicyKind) -> Option<(u64, Vec<Rule>)> {
        self.policy
            .lock()
            .peek_history(kind)
            .map(|entry| (entry.generation, entry.rules.clone()))
    }

    /// Restore the state of `kind` before its last change (Main), published as
    /// a new generation. `replacement` is what to publish instead of the kept
    /// state, when the caller restored its store and re-read it; `None`
    /// publishes the kept state itself. The kept state is consumed, so a second
    /// rollback goes one generation further back. `None` when no earlier state
    /// is kept.
    pub async fn rollback_policy_kind(
        &self,
        kind: PolicyKind,
        replacement: Option<Vec<Rule>>,
    ) -> Option<RollbackOutcome> {
        let entry = self.policy.lock().pop_history(kind)?;
        if kind.persists_history() {
            let store = self.policy_history.lock().clone();
            if let Some(store) = store
                && let Err(e) = store.pop_history(kind).await
            {
                warn!(
                    kind = kind.as_str(),
                    "Cannot drop the restored state from the kept rollback history: {e:#}"
                );
            }
        }
        let rules = replacement.unwrap_or(entry.rules);
        // Identical content is still a new generation, so every node can tell
        // the rollback was applied.
        let generation = if let Some(generation) = self.replace_kind(kind, rules, false).await {
            generation
        } else {
            let generation = self.policy.lock().bump(kind.as_str());
            self.persist_issued_generations().await;
            generation
        };
        info!(
            kind = kind.as_str(),
            restored = entry.generation,
            generation,
            "Rolled policy back to an earlier generation"
        );
        Some(RollbackOutcome {
            restored_generation: entry.generation,
            generation,
        })
    }

    /// Start a Main tenure (B08): a new session, generations continued past
    /// everything this node knows of, and its policy published.
    ///
    /// The policy is the replicated registry when this node has synced from
    /// an earlier Main (its own database may not hold that policy: a worker
    /// with a database of its own), otherwise its own store via the attached
    /// [`PolicySource`]. Either way the entries of
    /// [`Self::set_local_main_policy`] are published on top, and every
    /// worker's next pull is answered with a full snapshot.
    pub async fn begin_policy_tenure(&self) {
        self.seed_policy_history().await;
        let continuing = self.policy.lock().has_synced();
        let source = self.policy_source.lock().clone();
        let stored = match source {
            Some(source) if !continuing => match source.load_policy().await {
                Ok(rules) => Some(rules),
                Err(e) => {
                    error!(
                        node_id = %self.node_id,
                        "Cannot read this node's policy store to publish it as Main: {e:#}; publishing the \
                         registry as it stands"
                    );
                    None
                }
            },
            _ => None,
        };
        let local = self.local_main_policy.lock().clone();
        {
            let mut reg = self.rule_registry.write();
            if let Some(rules) = stored {
                let stale: Vec<String> = reg
                    .rules
                    .keys()
                    .filter(|id| PolicyKind::of_registry_id(id).is_some_and(PolicyKind::is_stored))
                    .cloned()
                    .collect();
                for id in stale {
                    reg.remove(&id);
                }
                for rule in rules {
                    if PolicyKind::of_registry_id(&rule.id).is_some_and(PolicyKind::is_stored) {
                        reg.insert(rule);
                    }
                }
            }
            // When continuing from a replicated registry after failover, never
            // let stale boot-time local policy (such as an older initial rule
            // pack A) overwrite a kind that was already synced from the previous
            // Main (such as Pack B). Only fill kinds absent from the registry.
            for rule in local {
                let kind_present = PolicyKind::of_registry_id(&rule.id).is_some_and(|kind| {
                    let prefix = kind.as_str();
                    reg.rules
                        .keys()
                        .any(|existing_id| kind_name_of_registry_id(existing_id) == prefix)
                });
                if continuing && kind_present {
                    continue;
                }
                reg.insert(rule);
            }
        }
        let session = format!("{:016x}{:016x}", rand::random::<u64>(), rand::random::<u64>());
        let stamp = {
            let mut ledger = self.policy.lock();
            ledger.begin_session(session);
            ledger.stamp()
        };
        self.persist_issued_generations().await;
        let version = self.rule_changelog.lock().await.current_version();
        let rules: Vec<Rule> = self.rule_registry.read().list().into_iter().cloned().collect();
        match snapshot_rules(&rules) {
            Ok(snapshot_lz4) => self.broadcast(&ClusterMessage::RuleSyncResponse(RuleSyncResponse {
                version,
                sync_type: SyncType::Full,
                changes: Vec::new(),
                snapshot_lz4,
                policy: stamp.clone(),
            })),
            Err(e) => warn!("Cannot build the policy snapshot to push on becoming Main: {e:#}"),
        }
        info!(
            node_id = %self.node_id,
            continuing,
            entries = rules.len(),
            generations = ?stamp.map(|s| s.generations),
            "Publishing cluster policy as Main"
        );
        if continuing {
            self.enforces_registry.store(true, Ordering::Release);
        }
        self.refresh_enforced_registry(version).await;
    }

    /// Refresh the request path from the registry on a Main that enforces it.
    async fn refresh_enforced_registry(&self, version: u64) {
        if !self.enforces_registry() || self.current_role().await != NodeRole::Main {
            return;
        }
        if let Err(e) = self.rule_reloader().on_rules_updated(version).await {
            warn!("Cannot refresh the request path from the cluster registry: {e:#}");
        }
    }

    /// This node's policy view; on the Main with every node's acknowledged
    /// position against it.
    pub async fn policy_status(&self) -> PolicyStatus {
        let is_main = self.current_role().await == NodeRole::Main;
        let current_term = self.election.current_term_sync();
        let now_ms = crate::health::now_unix_ms();
        let digests = policy_digests(&self.rule_registry.read());
        let (own_effective_digests, own_override_reasons) = self
            .effective_policy
            .lock()
            .as_ref()
            .map_or_else(Default::default, |r| r.effective_report());
        let peers: Vec<String> = self.peers.read().await.iter().map(|p| p.node_id.clone()).collect();
        let ledger = self.policy.lock();
        let (applied_session, applied) = ledger.applied();
        let session = if is_main {
            ledger.session().to_owned()
        } else {
            applied_session
        };
        let kinds: Vec<KindStatus> = PolicyKind::ALL
            .iter()
            .map(|kind| {
                let name = kind.as_str();
                KindStatus {
                    kind: name.to_owned(),
                    generation: if is_main {
                        ledger.generation(name)
                    } else {
                        applied.get(name).copied().unwrap_or(0)
                    },
                    digest: digests.get(name).cloned().unwrap_or_default(),
                    history: if is_main { ledger.history_len(*kind) } else { 0 },
                }
            })
            .collect();
        let mut nodes = Vec::new();
        if is_main {
            let own = crate::sync::policy::NodeAck {
                ack: PolicyAck {
                    session: session.clone(),
                    term: current_term,
                    ttl_ms: DEFAULT_POLICY_ACK_TTL_MS,
                    generations: applied,
                    digests,
                    effective_digests: own_effective_digests,
                    override_reasons: own_override_reasons,
                },
                at_ms: now_ms,
            };
            let mut own_status =
                node_status_with_term(&self.node_id, true, &kinds, &session, current_term, now_ms, Some(&own));
            own_status.last_ack_ms = None;
            nodes.push(own_status);
            let mut ids: Vec<String> = peers;
            ids.extend(ledger.acks().keys().cloned());
            ids.sort();
            ids.dedup();
            for id in ids.into_iter().filter(|id| *id != self.node_id) {
                nodes.push(node_status_with_term(
                    &id,
                    false,
                    &kinds,
                    &session,
                    current_term,
                    now_ms,
                    ledger.acks().get(&id),
                ));
            }
        }
        drop(ledger);
        PolicyStatus {
            node_id: self.node_id.clone(),
            is_main,
            session,
            kinds,
            nodes,
        }
    }
}

fn random_suffix() -> String {
    format!("{:08x}", rand::random::<u32>())
}

#[cfg(test)]
mod tests {
    use super::*;
    use waf_common::config::ClusterConfig;

    fn test_config(node_id: &str, role: &str) -> ClusterConfig {
        use waf_common::config::ClusterElectionConfig;
        ClusterConfig {
            node_id: node_id.to_string(),
            role: role.to_string(),
            election: ClusterElectionConfig {
                timeout_min_ms: 150,
                timeout_max_ms: 300,
                phi_suspect: 5.0,
                phi_dead: 8.0,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn joining_forgets_the_rule_version_but_keeps_the_rules() {
        let node = NodeState::new(test_config("worker-1", "worker"), StorageMode::ForwardOnly).expect("NodeState::new");

        // State carried over from the Main we were talking to before.
        {
            let mut reg = node.rule_registry.write();
            reg.insert(Rule {
                id: "cluster-semantic:00000000-0000-0000-0000-000000000000".to_string(),
                name: "carried".to_string(),
                description: None,
                category: "cluster-semantic".to_string(),
                source: "cluster".to_string(),
                enabled: true,
                action: "config".to_string(),
                severity: None,
                pattern: None,
                tags: Vec::new(),
                metadata: std::collections::HashMap::new(),
            });
            reg.version = 1;
        }

        node.reset_rules_version_for_new_main();

        let (version, rule_count) = {
            let reg = node.rule_registry.read();
            (reg.version, reg.rules.len())
        };
        assert_eq!(
            version, 0,
            "the version must not survive a join: a restarted Main reissues version 1, \
             and a collision reads as 'already caught up' forever"
        );
        assert_eq!(
            rule_count, 1,
            "the rules themselves must stay live until the snapshot replaces them — \
             re-joining must never leave this node enforcing nothing"
        );
    }

    fn test_peer(node_id: &str, last_seen_ms: u64) -> PeerInfo {
        PeerInfo {
            node_id: node_id.to_string(),
            addr: "127.0.0.1:9001".parse().unwrap(),
            role: NodeRole::Worker,
            last_seen_ms,
        }
    }

    // ── Node creation (5) ────────────────────────────────────────────────────

    #[tokio::test]
    async fn node_new_default_id_generated() {
        let config = test_config("", "main");
        let node = NodeState::new(config, StorageMode::Full).unwrap();
        assert_ne!(node.node_id, "");
        assert!(node.node_id.starts_with("node-"));
    }

    #[tokio::test]
    async fn node_new_custom_id() {
        let config = test_config("my-node", "main");
        let node = NodeState::new(config, StorageMode::Full).unwrap();
        assert_eq!(node.node_id, "my-node");
    }

    #[tokio::test]
    async fn node_initial_role_main() {
        let config = test_config("n1", "main");
        let node = NodeState::new(config, StorageMode::Full).unwrap();
        assert_eq!(node.current_role().await, NodeRole::Main);
    }

    #[tokio::test]
    async fn node_initial_role_worker() {
        let config = test_config("n1", "worker");
        let node = NodeState::new(config, StorageMode::Full).unwrap();
        assert_eq!(node.current_role().await, NodeRole::Worker);
    }

    #[tokio::test]
    async fn node_initial_role_auto() {
        let config = test_config("n1", "auto");
        let node = NodeState::new(config, StorageMode::Full).unwrap();
        // "auto" defaults to Worker; election decides the winner later
        assert_eq!(node.current_role().await, NodeRole::Worker);
    }

    // ── Peer management (4) ──────────────────────────────────────────────────

    #[tokio::test]
    async fn add_peer_new() {
        let config = test_config("n1", "main");
        let node = NodeState::new(config, StorageMode::Full).unwrap();
        node.add_or_update_peer(test_peer("n2", 1000)).await;
        assert_eq!(node.total_nodes().await, 2);
    }

    #[tokio::test]
    async fn add_peer_update_existing() {
        let config = test_config("n1", "main");
        let node = NodeState::new(config, StorageMode::Full).unwrap();
        node.add_or_update_peer(test_peer("n2", 1000)).await;
        node.add_or_update_peer(test_peer("n2", 2000)).await;
        // Still only one peer
        assert_eq!(node.total_nodes().await, 2);
        let last_seen = {
            let peers = node.peers.read().await;
            peers.first().map(|p| p.last_seen_ms)
        };
        assert_eq!(last_seen, Some(2000));
    }

    #[tokio::test]
    async fn remove_peer_existing() {
        let config = test_config("n1", "main");
        let node = NodeState::new(config, StorageMode::Full).unwrap();
        node.add_or_update_peer(test_peer("n2", 1000)).await;
        let removed = node.remove_peer("n2").await;
        assert!(removed);
        assert_eq!(node.total_nodes().await, 1);
    }

    #[tokio::test]
    async fn remove_peer_nonexistent() {
        let config = test_config("n1", "main");
        let node = NodeState::new(config, StorageMode::Full).unwrap();
        let removed = node.remove_peer("ghost").await;
        assert!(!removed);
    }

    // ── Role transitions (4) ─────────────────────────────────────────────────

    #[tokio::test]
    async fn total_nodes_includes_self() {
        let config = test_config("n1", "main");
        let node = NodeState::new(config, StorageMode::Full).unwrap();
        assert_eq!(node.total_nodes().await, 1);
    }

    #[tokio::test]
    async fn quorum_total_uses_declared_members() {
        let mut config = test_config("n1", "main");
        config.members = vec!["n1", "n2", "n3", "n4", "n5"]
            .into_iter()
            .map(String::from)
            .collect();
        let node = NodeState::new(config, StorageMode::Full).unwrap();
        // Only one peer is live, but quorum is derived from the declared size.
        node.add_or_update_peer(test_peer("n2", 1000)).await;
        assert_eq!(node.total_nodes().await, 2, "live view shrinks to 2");
        assert_eq!(node.quorum_total().await, 5, "quorum stays at declared size");
        // A 2-node partition is therefore never a majority of 5.
        assert!(!ElectionManager::is_majority(
            node.total_nodes().await,
            node.quorum_total().await
        ));
    }

    #[tokio::test]
    async fn quorum_total_falls_back_to_live_view_without_members() {
        let config = test_config("n1", "main");
        let node = NodeState::new(config, StorageMode::Full).unwrap();
        node.add_or_update_peer(test_peer("n2", 1000)).await;
        assert_eq!(node.quorum_total().await, 2);
    }

    #[tokio::test]
    async fn promote_to_main() {
        let config = test_config("n1", "worker");
        let node = NodeState::new(config, StorageMode::Full).unwrap();
        assert_eq!(node.current_role().await, NodeRole::Worker);
        node.promote_to_main().await;
        assert_eq!(node.current_role().await, NodeRole::Main);
    }

    #[tokio::test]
    async fn demote_to_worker() {
        let config = test_config("n1", "main");
        let node = NodeState::new(config, StorageMode::Full).unwrap();
        assert_eq!(node.current_role().await, NodeRole::Main);
        node.demote_to_worker().await;
        assert_eq!(node.current_role().await, NodeRole::Worker);
    }

    #[tokio::test]
    async fn demote_already_worker_noop() {
        let config = test_config("n1", "worker");
        let node = NodeState::new(config, StorageMode::Full).unwrap();
        // Should not crash or change state
        node.demote_to_worker().await;
        assert_eq!(node.current_role().await, NodeRole::Worker);
    }

    // ── Worker→Main promotion hook (clears the data-plane synced store) ──────────

    /// Records how many times the data-plane promotion hook fired, so the tests
    /// can assert it runs exactly once on a genuine Worker→Main transition.
    struct CountingReloader {
        promoted: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl RuleReloader for CountingReloader {
        async fn on_rules_updated(&self, _version: u64) -> anyhow::Result<()> {
            Ok(())
        }

        async fn on_promoted_to_main(&self) {
            self.promoted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn promote_worker_to_main_fires_hook_once() {
        let config = test_config("n1", "worker");
        let node = NodeState::new(config, StorageMode::Full).unwrap();
        let reloader = Arc::new(CountingReloader {
            promoted: std::sync::atomic::AtomicUsize::new(0),
        });
        node.attach_rule_reloader(Arc::clone(&reloader) as Arc<dyn RuleReloader>);

        assert_eq!(node.current_role().await, NodeRole::Worker);
        node.promote_to_main().await;
        assert_eq!(node.current_role().await, NodeRole::Main);
        assert_eq!(
            reloader.promoted.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "a genuine Worker→Main transition must clear the synced store exactly once"
        );

        // Idempotent: re-affirming an existing Main must not fire the hook again.
        node.promote_to_main().await;
        assert_eq!(
            reloader.promoted.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "re-promoting a node that is already Main must not re-clear the synced store"
        );
    }

    #[tokio::test]
    async fn promote_when_already_main_does_not_fire_hook() {
        // A node that boots as Main (single-node / configured Main) has no synced
        // store to clear; calling promote_to_main must be a no-op for the hook.
        let config = test_config("n1", "main");
        let node = NodeState::new(config, StorageMode::Full).unwrap();
        let reloader = Arc::new(CountingReloader {
            promoted: std::sync::atomic::AtomicUsize::new(0),
        });
        node.attach_rule_reloader(Arc::clone(&reloader) as Arc<dyn RuleReloader>);

        assert_eq!(node.current_role().await, NodeRole::Main);
        node.promote_to_main().await;
        assert_eq!(
            reloader.promoted.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "no Worker→Main transition occurred, so the hook must not fire"
        );
    }

    // ── Version tracking (2) ─────────────────────────────────────────────────

    #[tokio::test]
    async fn set_rules_version() {
        let config = test_config("n1", "main");
        let node = NodeState::new(config, StorageMode::Full).unwrap();
        let returned = node.set_rules_version(42).await;
        assert_eq!(returned, 42);
        let stored = *node.rules_version.read().await;
        assert_eq!(stored, 42);
    }

    #[tokio::test]
    async fn set_config_version() {
        let config = test_config("n1", "main");
        let node = NodeState::new(config, StorageMode::Full).unwrap();
        let returned = node.set_config_version(99).await;
        assert_eq!(returned, 99);
        let stored = *node.config_version.read().await;
        assert_eq!(stored, 99);
    }

    // ── Term and fencing (3) ─────────────────────────────────────────────────

    // `increment_term_monotonic` was removed with `NodeState::increment_term`
    // (B11: that term was never read by the election). Its replacement is
    // `election::tests::commit_keeps_the_term_monotonic`, which covers the
    // single place the real term moves.

    #[tokio::test]
    async fn fencing_check_accepts_current_term() {
        let config = test_config("n1", "main");
        let node = NodeState::new(config, StorageMode::Full).unwrap();
        // Move the election manager's term to 2, as a verified proof would.
        node.election.advance_to_proof_term(None, 2).expect("legacy term 2");
        // incoming term == current election term → accepted
        assert!(node.fencing_check(2));
    }

    #[tokio::test]
    async fn fencing_check_rejects_stale_term() {
        let config = test_config("n1", "main");
        let node = NodeState::new(config, StorageMode::Full).unwrap();
        // Move the election manager's term to 2, as a verified proof would.
        node.election.advance_to_proof_term(None, 2).expect("legacy term 2");
        // stale terms are rejected
        assert!(!node.fencing_check(1));
        assert!(!node.fencing_check(0));
        // future term is accepted (not stale)
        assert!(node.fencing_check(3));
    }

    // ── Broadcast (2) ────────────────────────────────────────────────────────

    #[tokio::test]
    async fn add_peer_channel_and_broadcast() {
        use crate::protocol::{ClusterMessage, Heartbeat};
        use waf_common::config::NodeRole;

        let config = test_config("n1", "main");
        let node = NodeState::new(config, StorageMode::Full).unwrap();

        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        node.add_peer_channel(tx);

        let msg = ClusterMessage::Heartbeat(Heartbeat {
            sequence: 1,
            timestamp_ms: 1000,
            node_id: "n1".to_string(),
            role: NodeRole::Main,
            uptime_secs: 10,
            cpu_percent: 0.5,
            memory_used_bytes: 1024,
            total_requests: 100,
            blocked_requests: 5,
            rules_version: 1,
            config_version: 1,
            main_proof: None,
        });

        node.broadcast(&msg);

        let received = rx.recv().await.expect("expected a message on the channel");
        // Verify we got a Heartbeat variant back
        assert!(matches!(received, ClusterMessage::Heartbeat(_)));
    }

    #[tokio::test]
    async fn broadcast_skips_closed_channel() {
        use crate::protocol::{ClusterMessage, Heartbeat};
        use waf_common::config::NodeRole;

        let config = test_config("n1", "main");
        let node = NodeState::new(config, StorageMode::Full).unwrap();

        let (tx, rx) = tokio::sync::mpsc::channel(16);
        node.add_peer_channel(tx);
        // Drop the receiver to close the channel
        drop(rx);

        let msg = ClusterMessage::Heartbeat(Heartbeat {
            sequence: 2,
            timestamp_ms: 2000,
            node_id: "n1".to_string(),
            role: NodeRole::Main,
            uptime_secs: 20,
            cpu_percent: 1.0,
            memory_used_bytes: 2048,
            total_requests: 200,
            blocked_requests: 10,
            rules_version: 2,
            config_version: 2,
            main_proof: None,
        });

        // Should not panic even though channel is closed
        node.broadcast(&msg);
        // B11 (P9): the closed channel is pruned, so later broadcasts do not
        // count a drop for it forever.
        assert!(node.peer_channels.lock().is_empty(), "a closed channel is pruned");
    }

    // ── CA key initial state (1) ─────────────────────────────────────────────

    #[tokio::test]
    async fn initial_ca_keys_none() {
        let config = test_config("n1", "main");
        let node = NodeState::new(config, StorageMode::Full).unwrap();
        assert!(node.ca_key_pem.lock().is_none());
        assert!(node.ca_key_encrypted.lock().is_none());
    }

    // ── B11: liveness, startup hold, the verified Main ───────────────────────

    fn mesh_config(node_id: &str, role: &str) -> ClusterConfig {
        let mut cfg = test_config(node_id, role);
        cfg.members = vec!["a".to_string(), "b".to_string(), "c".to_string()];
        cfg.seeds = vec!["b@127.0.0.1:1".to_string()];
        cfg
    }

    fn heartbeat_from(node_id: &str, role: NodeRole) -> crate::protocol::Heartbeat {
        crate::protocol::Heartbeat {
            sequence: 1,
            timestamp_ms: 0,
            node_id: node_id.to_string(),
            role,
            uptime_secs: 0,
            cpu_percent: 0.0,
            memory_used_bytes: 0,
            total_requests: 0,
            blocked_requests: 0,
            rules_version: 0,
            config_version: 0,
            main_proof: None,
        }
    }

    #[tokio::test]
    async fn timing_constants_follow_the_design_formulas() {
        let node = NodeState::new(mesh_config("a", "worker"), StorageMode::Full).unwrap();
        // 40 × 50 ms = 2000 ms beats 2 × 300 ms and the 1000 ms floor.
        assert_eq!(node.main_silence_ms(), 2_000);
        // max(2 × 2000, 5000).
        assert_eq!(node.startup_hold_ms(), 5_000);

        let mut fast = mesh_config("a", "worker");
        fast.election.heartbeat_interval_ms = 1;
        fast.election.timeout_max_ms = 10;
        let node = NodeState::new(fast, StorageMode::Full).unwrap();
        assert_eq!(node.main_silence_ms(), 1_000, "the floor applies");
    }

    #[tokio::test]
    async fn startup_hold_applies_to_mesh_members_but_not_to_a_lone_node() {
        let start = 1_000_000;
        let node = NodeState::new_at(mesh_config("a", "worker"), StorageMode::Full, start).unwrap();
        assert!(!node.is_lone_node());
        assert!(node.in_startup_hold(start));
        assert!(node.in_startup_hold(start + 4_999));
        // Without an epoch the hold extends over the discovery window
        // (Addendum 1): startup_hold_ms + ANNOUNCE_INTERVAL_MS.
        assert_eq!(node.discovery_end_ms(), start + 10_000);
        assert!(node.in_discovery_window(start + 9_999));
        assert!(node.in_startup_hold(start + 9_999));
        assert!(!node.in_discovery_window(start + 10_000));
        assert!(!node.in_startup_hold(start + 10_000));

        // A node with an epoch has no discovery window: only the hold.
        let pki = crate::test_support::TestPki::new();
        let with_epoch = NodeState::new_at(mesh_config("a", "worker"), StorageMode::Full, start).unwrap();
        with_epoch
            .election
            .enter_epoch(&pki.genesis_in("c", &crate::test_support::TestPki::epoch(1)), 0)
            .expect("enter");
        assert!(with_epoch.in_startup_hold(start + 4_999));
        assert!(!with_epoch.in_discovery_window(start + 5_000));
        assert!(!with_epoch.in_startup_hold(start + 5_000));

        let lone = NodeState::new_at(test_config("solo", "worker"), StorageMode::Full, start).unwrap();
        assert!(lone.is_lone_node());
        assert!(!lone.in_startup_hold(start));

        let mut self_only = test_config("solo", "worker");
        self_only.members = vec!["solo".to_string()];
        let lone = NodeState::new_at(self_only, StorageMode::Full, start).unwrap();
        assert!(lone.is_lone_node(), "a membership of only itself is still lone");
    }

    #[tokio::test]
    async fn configured_main_follows_itself_from_the_start() {
        let node = NodeState::new(mesh_config("a", "main"), StorageMode::Full).unwrap();
        let main = node.verified_main().await.expect("a configured Main follows itself");
        assert_eq!(main.node_id, "a");
        assert_eq!(main.term, 0);
        assert_eq!(main.kind, MainProofKind::Genesis);
        assert!(node.main_is_live(crate::health::now_unix_ms()).await);

        let worker = NodeState::new(mesh_config("b", "worker"), StorageMode::Full).unwrap();
        assert!(worker.verified_main().await.is_none());
    }

    /// CL-08: a Main with fewer than two samples is never declared dead by phi;
    /// the silence ceiling still retires it.
    #[tokio::test]
    async fn a_silent_main_stops_being_live_after_the_silence_ceiling() {
        let node = NodeState::new(mesh_config("b", "worker"), StorageMode::Full).unwrap();
        let now = crate::health::now_unix_ms();
        node.install_main_for_test("a", 0, now).await;
        assert!(node.main_is_live(now).await);
        assert!(node.main_is_live(now + node.main_silence_ms()).await);
        assert!(!node.main_is_live(now + node.main_silence_ms() + 1).await);
    }

    /// CL-06 (unit): a heartbeat claiming Main changes nothing.
    #[tokio::test]
    async fn heartbeat_role_claims_carry_no_authority() {
        let node = NodeState::new(mesh_config("b", "worker"), StorageMode::Full).unwrap();
        let now = crate::health::now_unix_ms();
        node.install_main_for_test("a", 0, now).await;

        node.record_peer_heartbeat("c", &heartbeat_from("c", NodeRole::Main), now)
            .await;
        let c = node.peers.read().await.iter().find(|p| p.node_id == "c").cloned();
        assert_eq!(
            c.map(|p| p.role),
            Some(NodeRole::Worker),
            "c stays a Worker in our view"
        );
        assert_eq!(node.main_node_id().await.as_deref(), Some("a"));

        // The real Main's heartbeat refreshes its contact time.
        let before = node.verified_main().await.map(|m| m.contact_ms);
        node.record_peer_heartbeat("a", &heartbeat_from("a", NodeRole::Main), now + 500)
            .await;
        let after = node.verified_main().await.map(|m| m.contact_ms);
        assert!(after > before, "the Main's heartbeat is its contact");

        // A heartbeat under another identity is dropped outright.
        node.record_peer_heartbeat("c", &heartbeat_from("a", NodeRole::Main), now + 600)
            .await;
        assert_eq!(node.verified_main().await.map(|m| m.contact_ms), after);
    }

    /// T24 (unit), the ghost-Main fix: a heartbeat from the verified Main
    /// refreshes its liveness only while it says it is Main. A restarted
    /// elected Main comes back as a Worker and keeps heartbeating; its
    /// followers must let it lapse.
    #[tokio::test]
    async fn the_verified_main_heartbeating_as_a_worker_lapses() {
        let node = NodeState::new(mesh_config("b", "worker"), StorageMode::Full).unwrap();
        let now = crate::health::now_unix_ms();
        node.install_main_for_test("a", 3, now).await;
        let before = node.verified_main().await.map(|m| m.contact_ms);

        let silence = node.main_silence_ms();
        for step in 1..=4 {
            node.record_peer_heartbeat("a", &heartbeat_from("a", NodeRole::Worker), now + step * silence / 2)
                .await;
        }
        assert_eq!(
            node.verified_main().await.map(|m| m.contact_ms),
            before,
            "Worker heartbeats from the Main's id do not refresh it"
        );
        assert!(!node.main_is_live(now + silence + 1).await, "the ghost lapses");
        assert!(
            node.peers.read().await.iter().any(|p| p.node_id == "a"),
            "it is still heard as a peer"
        );
    }

    /// A Main proof carried on a heartbeat is adopted (A1.2.8), only from the
    /// peer it names and at most once per peer per `ANNOUNCE_INTERVAL_MS / 2`.
    #[tokio::test]
    async fn heartbeat_carried_proofs_are_adopted_rate_limited_per_peer() {
        let pki = crate::test_support::TestPki::new();
        let started = crate::health::now_unix_ms().saturating_sub(60_000);
        let node = NodeState::new_at(mesh_config("b", "worker"), StorageMode::Full, started).unwrap();
        node.attach_cluster_identity(pki.identity("b"));
        let now = crate::health::now_unix_ms();

        let genesis = pki.genesis_in("a", &crate::test_support::TestPki::epoch(now));
        let with_proof = |from: &str, proof: GenesisProof| Heartbeat {
            main_proof: Some(MainProof::Genesis(proof)),
            ..heartbeat_from(from, NodeRole::Main)
        };

        // Relayed by another peer: the heartbeat names a, the link is c.
        node.handle_heartbeat("c", &with_proof("a", genesis.clone()), now, None)
            .await;
        assert!(node.main_node_id().await.is_none(), "a relayed proof is ignored");

        node.handle_heartbeat("a", &with_proof("a", genesis.clone()), now, None)
            .await;
        assert_eq!(node.main_node_id().await.as_deref(), Some("a"));
        let epoch = genesis.epoch_id().ok();
        assert_eq!(node.election.current_epoch_id(), epoch);

        // A newer epoch from a inside the limiter window is not even looked at;
        // after the window it is adopted.
        let newer = pki.genesis_in("a", &crate::test_support::TestPki::epoch(now + 1));
        node.handle_heartbeat("a", &with_proof("a", newer.clone()), now + 1, None)
            .await;
        assert_eq!(node.election.current_epoch_id(), epoch, "rate-limited");
        node.handle_heartbeat(
            "a",
            &with_proof("a", newer.clone()),
            now + ANNOUNCE_INTERVAL_MS / 2 + 1,
            None,
        )
        .await;
        assert_eq!(node.election.current_epoch_id(), newer.epoch_id().ok());
    }

    /// R1-1 (adoption): `adopt_main` judges the epoch clock bound at the time
    /// it is given, for a genesis claim and for a quorum certificate alike; an
    /// epoch dated exactly at the bound is adopted.
    #[tokio::test]
    async fn adoption_refuses_epochs_dated_beyond_the_clock_bound() {
        use crate::test_support::TestPki;
        let pki = TestPki::new();
        let now = 5_000_000_000;
        let node = NodeState::new_at(mesh_config("b", "worker"), StorageMode::Full, now - 60_000).unwrap();
        node.attach_cluster_identity(pki.identity("b"));
        let bound = crate::election::MAX_EPOCH_CLOCK_SKEW_MS;

        let beyond = pki.genesis_in("a", &TestPki::epoch(now + bound + 1));
        let qc = pki.election_result_in(&beyond, 1, "c", &["c", "b"]);
        for (claim, from) in [(MainClaim::Genesis(&beyond), "a"), (MainClaim::Elected(&qc), "c")] {
            let outcome = node
                .adopt_main_at(claim, from, AdoptPath::Announcement, None, now)
                .await;
            assert!(
                matches!(
                    outcome,
                    AdoptOutcome::Refused(RefuseReason::Proof(ResultRejection::EpochAhead { .. }))
                ),
                "{from}: {outcome:?}"
            );
        }
        assert!(node.main_node_id().await.is_none());
        assert_eq!(node.election.current_epoch_id(), None);

        let at_bound = pki.genesis_in("a", &TestPki::epoch(now + bound));
        assert_eq!(
            node.adopt_main_at(MainClaim::Genesis(&at_bound), "a", AdoptPath::Announcement, None, now)
                .await,
            AdoptOutcome::Adopted
        );
        assert_eq!(node.election.current_epoch_id(), at_bound.epoch_id().ok());
    }

    /// Only a Main announces, and it announces its own proof.
    #[tokio::test]
    async fn only_a_main_announces_its_proof() {
        let pki = crate::test_support::TestPki::new();
        let node = NodeState::new(mesh_config("a", "main"), StorageMode::Full).unwrap();
        node.attach_cluster_identity(pki.identity("a"));
        assert!(node.main_announcement().await.is_none(), "no proof yet");

        let proof = pki.genesis_in("a", &crate::test_support::TestPki::epoch(1));
        let epoch = node.install_own_genesis(proof.clone()).await.expect("install");
        assert_eq!(node.election.current_epoch_id(), Some(epoch));
        assert_eq!(node.verified_main().await.and_then(|m| m.epoch), Some(epoch));
        assert!(matches!(
            node.main_announcement().await,
            Some(MainProof::Genesis(ref g)) if g.epoch == proof.epoch
        ));
        assert!(
            node.install_own_genesis(proof).await.is_err(),
            "the same epoch cannot be opened twice"
        );
        assert!(
            node.install_own_genesis(pki.genesis_in("b", &crate::test_support::TestPki::epoch(2)))
                .await
                .is_err(),
            "nor one naming another node"
        );

        node.demote_to_worker().await;
        assert!(node.main_announcement().await.is_none(), "a Worker announces nothing");
    }

    #[tokio::test]
    async fn heartbeats_from_undeclared_nodes_do_not_register_peers() {
        let node = NodeState::new(mesh_config("b", "worker"), StorageMode::Full).unwrap();
        node.record_peer_heartbeat("stranger", &heartbeat_from("stranger", NodeRole::Worker), 1)
            .await;
        assert!(node.peers.read().await.is_empty());
    }

    #[tokio::test]
    async fn own_heartbeat_numbers_every_beat_once() {
        let node = NodeState::new(mesh_config("a", "main"), StorageMode::Full).unwrap();
        let first = node.own_heartbeat().await;
        let second = node.own_heartbeat().await;
        assert_eq!(first.node_id, "a");
        assert_eq!(first.role, NodeRole::Main);
        assert_eq!(second.sequence, first.sequence + 1);
    }

    #[tokio::test]
    async fn dialled_links_track_each_link_per_peer() {
        let node = NodeState::new(mesh_config("a", "worker"), StorageMode::Full).unwrap();
        assert!(!node.has_dialled_link());
        node.note_dialled_link("b", LinkVersion::V1);
        node.note_dialled_link("c", LinkVersion::V2);
        node.note_dialled_link("stranger", LinkVersion::V1);
        assert!(node.has_dialled_link());
        node.note_dialled_link("b", LinkVersion::V2);
        node.drop_dialled_link("b", LinkVersion::V2);
        assert!(node.has_dialled_link(), "b still has its v1 link");
        node.drop_dialled_link("b", LinkVersion::V1);
        node.drop_dialled_link("c", LinkVersion::V2);
        node.drop_dialled_link("stranger", LinkVersion::V1);
        assert!(!node.has_dialled_link());
    }

    #[tokio::test]
    async fn demoting_a_main_clears_its_own_claim() {
        let node = NodeState::new(mesh_config("a", "main"), StorageMode::Full).unwrap();
        node.demote_to_worker().await;
        assert!(node.verified_main().await.is_none());
        assert!(node.own_proof().is_none());
    }

    #[tokio::test]
    async fn lone_node_claims_main_once() {
        let node = NodeState::new(test_config("solo", "worker"), StorageMode::Full).unwrap();
        node.install_sole_main().await;
        assert_eq!(node.current_role().await, NodeRole::Main);
        assert_eq!(node.main_node_id().await.as_deref(), Some("solo"));
    }

    #[test]
    fn rate_limited_warnings_fire_once_per_peer_and_kind() {
        let node = NodeState::new(mesh_config("a", "worker"), StorageMode::Full).unwrap();
        assert!(node.warn_allowed("c", "vote_denied"));
        assert!(!node.warn_allowed("c", "vote_denied"));
        assert!(node.warn_allowed("c", "role_claim"));
        assert!(node.warn_allowed("b", "vote_denied"));
    }

    #[tokio::test]
    async fn failover_preserves_synced_pack_b_over_stale_boot_pack_a() {
        let worker = NodeState::new(mesh_config("w1", "worker"), StorageMode::Full).unwrap();
        let pack_a = Rule {
            id: "cluster-rule-pack:active".to_owned(),
            name: "pack-a".to_owned(),
            description: None,
            category: "cluster-rule-pack".to_owned(),
            severity: None,
            pattern: Some("pack-a-digest".to_owned()),
            action: "config".to_owned(),
            enabled: true,
            source: "cluster".to_owned(),
            tags: Vec::new(),
            metadata: std::collections::HashMap::from([("pack_version".to_owned(), "A".to_owned())]),
        };
        let pack_b = Rule {
            id: "cluster-rule-pack:active".to_owned(),
            name: "pack-b".to_owned(),
            description: None,
            category: "cluster-rule-pack".to_owned(),
            severity: None,
            pattern: Some("pack-b-digest".to_owned()),
            action: "config".to_owned(),
            enabled: true,
            source: "cluster".to_owned(),
            tags: Vec::new(),
            metadata: std::collections::HashMap::from([("pack_version".to_owned(), "B".to_owned())]),
        };

        // Worker booted with Pack A in its local boot-time policy.
        worker.set_local_main_kind(PolicyKind::RulePack, vec![pack_a]);

        // Then worker synced Pack B from the previous Main.
        worker.rule_registry.write().insert(pack_b);
        let stamp = PolicyStamp {
            session: "old-main-session".to_owned(),
            generations: std::collections::BTreeMap::from([("rule_pack".to_owned(), 2)]),
        };
        assert!(worker.note_applied_policy(&stamp, true));

        // Failover: worker wins election and starts its Main tenure without restarting.
        worker.transition_to(NodeRole::Main).await;
        worker.begin_policy_tenure().await;

        let active = worker
            .rule_registry
            .read()
            .rules
            .get("cluster-rule-pack:active")
            .cloned()
            .expect("rule pack must remain in registry");
        assert_eq!(active.name, "pack-b");
        assert_eq!(active.metadata.get("pack_version").map(String::as_str), Some("B"));
    }
}
