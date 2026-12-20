//! Policy generations, acknowledgements, catch-up and rollback history (B08).
//!
//! # Generations
//!
//! Every policy kind (`waf_engine::PolicyKind`: custom rules, IP lists, URL
//! lists, sensitive patterns, the Lane 2 config, sites, rule overrides, bot
//! patterns, certificates) has a generation number. The Main raises the
//! generation of a kind by one with every change of that kind it records and
//! stamps its current generations on every sync message. Numbering is
//! cluster-wide and never goes back: a Main that starts a tenure (a restart, an
//! election win) continues from the highest generation it has applied or seen
//! acknowledged by any peer, plus one.
//!
//! # Sessions and catch-up
//!
//! Each Main tenure has a random session id. A worker reports the session its
//! policy came from with every pull; when that is not the Main's current
//! session (a new worker, a restarted worker, a restarted or newly elected
//! Main) it is sent a full snapshot, never only the later deltas. Within one
//! session the rule-version delta logic applies as before.
//!
//! # Acknowledgements
//!
//! A worker's pull carries its applied session, its applied generation per
//! kind and the digest of its effective policy per kind; the Main keeps the
//! latest one per node. A worker also pulls at once after it applied a new
//! generation, so its acknowledgement follows within one round trip.
//!
//! # History
//!
//! The Main keeps the state of a kind before each of its last
//! [`MAX_HISTORY_PER_KIND`] changes (certificates excepted: no private key is
//! kept beyond its live entry), so an operator can restore the previous
//! generation. A restore is itself a new, higher generation distributed like
//! any change.
//!
//! The kinds a rollback restores ([`PolicyKind::persists_history`]) are also
//! written to a [`PolicyHistoryStore`] when one is attached (the database,
//! B03), and the ledger is seeded from it at the start of every Main tenure,
//! so a rollback still reaches back after a restart of the Main or a
//! failover to a Main that shares the database.
//!
//! The same store keeps the highest generation issued per kind. A Main
//! continues past it from the start of its tenure, so after a restart it is
//! ahead of every worker before any worker has reported (a worker's link to
//! the new process can take a while to come back), and a rollback made in
//! that window is still a newer generation than the one the workers hold.

use std::collections::{BTreeMap, HashMap, VecDeque};

use async_trait::async_trait;
use serde::Serialize;
use waf_engine::{PolicyKind, Rule};

use crate::protocol::{PolicyAck, PolicyStamp};

/// Earlier states kept per kind for rollback.
pub const MAX_HISTORY_PER_KIND: usize = 8;

/// Most acknowledging nodes remembered; the oldest acknowledgement is dropped
/// past it. Only authenticated cluster members can send one.
pub const MAX_ACKED_NODES: usize = 1_024;

/// Where a node that becomes Main without having synced from any other Main
/// reads its policy: its own database (B08).
#[async_trait]
pub trait PolicySource: Send + Sync {
    /// Every stored policy entry, encoded for the cluster registry. Only the
    /// stored kinds ([`PolicyKind::is_stored`]) are read from the result.
    async fn load_policy(&self) -> anyhow::Result<Vec<Rule>>;
}

/// Where the earlier generations a rollback restores are kept beyond this
/// process (B03). Only kinds with [`PolicyKind::persists_history`] are
/// written.
#[async_trait]
pub trait PolicyHistoryStore: Send + Sync {
    /// Every kept state of `kind`, oldest first.
    async fn load_history(&self, kind: PolicyKind) -> anyhow::Result<Vec<HistoryEntry>>;
    /// Keep `entry` as the newest state of `kind`, and at most `keep` states.
    async fn push_history(&self, kind: PolicyKind, entry: &HistoryEntry, keep: usize) -> anyhow::Result<()>;
    /// Drop the newest kept state of `kind` (a rollback consumed it).
    async fn pop_history(&self, kind: PolicyKind) -> anyhow::Result<()>;
    /// The highest generation per kind issued by any Main on this store.
    async fn load_generations(&self) -> anyhow::Result<BTreeMap<String, u64>>;
    /// Keep `generations` as issued: a kind's kept value only ever rises.
    async fn raise_generations(&self, generations: &BTreeMap<String, u64>) -> anyhow::Result<()>;
}

/// Reports per-kind effective runtime digests and override reasons.
///
/// Used so a node with a local TOML override, rejected rule pack, or invalid
/// contract reports its true enforced state rather than claiming convergence on
/// the received cluster snapshot.
pub trait EffectivePolicyReporter: Send + Sync {
    /// Returns `(effective_digests, override_reasons)` keyed by `PolicyKind::as_str()`.
    fn effective_report(&self) -> (BTreeMap<String, String>, BTreeMap<String, String>);
}

/// Default TTL for policy acknowledgements (30 seconds).
pub const DEFAULT_POLICY_ACK_TTL_MS: u64 = 30_000;

/// One earlier state of a kind.
#[derive(Debug, Clone)]
pub struct HistoryEntry {
    /// The generation this state was live at.
    pub generation: u64,
    pub rules: Vec<Rule>,
}

/// The latest acknowledgement of one node.
#[derive(Debug, Clone)]
pub struct NodeAck {
    pub ack: PolicyAck,
    pub at_ms: u64,
}

/// What a node knows about policy generations.
#[derive(Debug, Default)]
pub struct PolicyLedger {
    /// This node's Main session; empty while it is not Main.
    session: String,
    /// Generation issued per kind (Main side).
    generations: BTreeMap<String, u64>,
    /// The session this node's registry was last brought level with.
    applied_session: String,
    /// Generation applied per kind.
    applied: BTreeMap<String, u64>,
    /// Highest generation per kind any peer acknowledged.
    highest_seen: BTreeMap<String, u64>,
    acks: HashMap<String, NodeAck>,
    history: HashMap<String, VecDeque<HistoryEntry>>,
}

impl PolicyLedger {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// This node's Main session, empty while it is not Main.
    #[must_use]
    pub fn session(&self) -> &str {
        &self.session
    }

    /// The stamp for an outgoing sync message, `None` while not Main.
    #[must_use]
    pub fn stamp(&self) -> Option<PolicyStamp> {
        (!self.session.is_empty()).then(|| PolicyStamp {
            session: self.session.clone(),
            generations: self.generations.clone(),
        })
    }

    /// Whether this node's registry was ever brought level with a Main
    /// session (another Main's, or its own).
    #[must_use]
    pub const fn has_synced(&self) -> bool {
        !self.applied_session.is_empty()
    }

    /// Generations issued before this process (a history store's record of
    /// every Main on it): the next tenure and every later change continue
    /// past them.
    pub fn seed_issued(&mut self, generations: &BTreeMap<String, u64>) {
        for (kind, generation) in generations {
            let seen = self.highest_seen.entry(kind.clone()).or_insert(0);
            *seen = (*seen).max(*generation);
        }
    }

    /// The generations issued while Main, `None` while not Main.
    #[must_use]
    pub fn issued(&self) -> Option<BTreeMap<String, u64>> {
        (!self.session.is_empty()).then(|| self.generations.clone())
    }

    /// The generation issued for `kind`.
    #[must_use]
    pub fn generation(&self, kind: &str) -> u64 {
        self.generations.get(kind).copied().unwrap_or(0)
    }

    /// The highest generation of `kind` this node knows of.
    fn known_max(&self, kind: &str) -> u64 {
        [&self.generations, &self.applied, &self.highest_seen]
            .iter()
            .filter_map(|m| m.get(kind).copied())
            .max()
            .unwrap_or(0)
    }

    /// Start a Main tenure under `session`: every kind continues one past the
    /// highest generation this node knows of, and this node's own registry
    /// counts as applied in the new session.
    pub fn begin_session(&mut self, session: String) {
        let mut kinds: Vec<String> = PolicyKind::ALL.iter().map(|k| k.as_str().to_owned()).collect();
        kinds.extend(self.generations.keys().cloned());
        kinds.extend(self.applied.keys().cloned());
        kinds.extend(self.highest_seen.keys().cloned());
        kinds.sort();
        kinds.dedup();
        for kind in kinds {
            let next = self.known_max(&kind).saturating_add(1);
            self.generations.insert(kind, next);
        }
        self.session = session;
        self.applied_session.clone_from(&self.session);
        self.applied.clone_from(&self.generations);
    }

    /// End this node's Main tenure (a demotion). Generations are kept, so a
    /// later tenure still continues from them.
    pub fn end_session(&mut self) {
        self.session.clear();
    }

    /// Raise the generation of `kind` past everything known, and return it.
    pub fn bump(&mut self, kind: &str) -> u64 {
        let next = self.known_max(kind).saturating_add(1);
        self.generations.insert(kind.to_owned(), next);
        self.applied.insert(kind.to_owned(), next);
        next
    }

    /// Record a worker-side apply of a message stamped `stamp`. A full
    /// snapshot brings this node into the stamp's session; an incremental
    /// message counts only within the session already applied (a delta on top
    /// of another session's state is not that session's policy). Returns
    /// whether the applied position changed.
    pub fn note_applied(&mut self, stamp: &PolicyStamp, full: bool) -> bool {
        if !full && stamp.session != self.applied_session {
            return false;
        }
        if self.applied_session == stamp.session && self.applied == stamp.generations {
            return false;
        }
        self.applied_session.clone_from(&stamp.session);
        self.applied.clone_from(&stamp.generations);
        true
    }

    /// The Main session this node's registry was last brought level with;
    /// empty when it never was.
    #[must_use]
    pub fn applied_session(&self) -> &str {
        &self.applied_session
    }

    /// This node's applied session and generations (its acknowledgement
    /// without the digests).
    #[must_use]
    pub fn applied(&self) -> (String, BTreeMap<String, u64>) {
        (self.applied_session.clone(), self.applied.clone())
    }

    /// Remember `peer`'s acknowledgement. While Main, a peer that reports a
    /// higher generation from another session lifts this node's numbering past
    /// it, so generations stay monotonic for that peer too. Returns whether
    /// it did.
    pub fn observe_peer(&mut self, peer: &str, ack: &PolicyAck, now_ms: u64) -> bool {
        let mut lifted = false;
        for (kind, generation) in &ack.generations {
            let seen = self.highest_seen.entry(kind.clone()).or_insert(0);
            *seen = (*seen).max(*generation);
            if !self.session.is_empty() && ack.session != self.session {
                let own = self.generations.entry(kind.clone()).or_insert(0);
                if *generation >= *own {
                    *own = generation.saturating_add(1);
                    self.applied.insert(kind.clone(), *own);
                    lifted = true;
                }
            }
        }
        if !self.acks.contains_key(peer)
            && self.acks.len() >= MAX_ACKED_NODES
            && let Some(oldest) = self.acks.iter().min_by_key(|(_, a)| a.at_ms).map(|(id, _)| id.clone())
        {
            self.acks.remove(&oldest);
        }
        self.acks.insert(
            peer.to_owned(),
            NodeAck {
                ack: ack.clone(),
                at_ms: now_ms,
            },
        );
        lifted
    }

    /// The latest acknowledgement of every node.
    #[must_use]
    pub const fn acks(&self) -> &HashMap<String, NodeAck> {
        &self.acks
    }

    /// Keep `rules`, the state of `kind` live at `generation`, for a rollback.
    pub fn push_history(&mut self, kind: PolicyKind, generation: u64, rules: Vec<Rule>) {
        if !kind.keeps_history() {
            return;
        }
        let entries = self.history.entry(kind.as_str().to_owned()).or_default();
        if entries.len() >= MAX_HISTORY_PER_KIND {
            entries.pop_front();
        }
        entries.push_back(HistoryEntry { generation, rules });
    }

    /// Replace the kept states of `kind` with `entries` (oldest first), as a
    /// history store holds them; at most [`MAX_HISTORY_PER_KIND`] are kept.
    pub fn replace_history(&mut self, kind: PolicyKind, entries: Vec<HistoryEntry>) {
        if !kind.keeps_history() {
            return;
        }
        let skip = entries.len().saturating_sub(MAX_HISTORY_PER_KIND);
        self.history
            .insert(kind.as_str().to_owned(), entries.into_iter().skip(skip).collect());
    }

    /// The state of `kind` before its last change, if one is kept.
    #[must_use]
    pub fn peek_history(&self, kind: PolicyKind) -> Option<&HistoryEntry> {
        self.history.get(kind.as_str()).and_then(VecDeque::back)
    }

    /// Take the state of `kind` before its last change.
    pub fn pop_history(&mut self, kind: PolicyKind) -> Option<HistoryEntry> {
        self.history.get_mut(kind.as_str()).and_then(VecDeque::pop_back)
    }

    /// How many earlier states of `kind` are kept.
    #[must_use]
    pub fn history_len(&self, kind: PolicyKind) -> usize {
        self.history.get(kind.as_str()).map_or(0, VecDeque::len)
    }
}

/// One kind as this node holds it.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct KindStatus {
    pub kind: String,
    /// On the Main the generation issued; elsewhere the generation applied.
    pub generation: u64,
    pub digest: String,
    /// Earlier states kept for a rollback (Main only, else 0).
    pub history: usize,
}

/// One kind on one node, against the Main's.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct NodeKindStatus {
    pub kind: String,
    pub expected_generation: u64,
    /// `None` when the node has acknowledged nothing in the current session.
    pub acknowledged_generation: Option<u64>,
    pub expected_digest: String,
    pub acknowledged_digest: Option<String>,
    /// Digest of what the node is actually enforcing at runtime.
    pub effective_digest: Option<String>,
    /// Present when local overrides or compile/verification failures prevent
    /// the received cluster snapshot from taking effect.
    pub override_reason: Option<String>,
    /// True when `override_reason` is set or `effective_digest != acknowledged_digest`.
    pub overridden: bool,
    pub in_sync: bool,
}

/// One node's acknowledged position.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct NodePolicyStatus {
    pub node_id: String,
    pub is_self: bool,
    /// When the last acknowledgement arrived (Unix ms); `None` for this node
    /// and for a node never heard from.
    pub last_ack_ms: Option<u64>,
    /// Term attached to the node's latest acknowledgement.
    pub ack_term: Option<u64>,
    /// The node's acknowledgement is from the Main's current session.
    pub session_current: bool,
    /// The node's acknowledgement matches the current cluster term.
    pub term_current: bool,
    /// True when the acknowledgement exceeded its declared TTL.
    pub expired: bool,
    /// Every kind is acknowledged at the expected generation, received digest,
    /// and effective digest with zero overrides, on the current session & term.
    pub in_sync: bool,
    pub kinds: Vec<NodeKindStatus>,
}

/// The policy view of this node: per kind its generation and digest and, on
/// the Main, every node's acknowledged position against it.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PolicyStatus {
    pub node_id: String,
    pub is_main: bool,
    /// The Main session (Main) or the session applied (elsewhere).
    pub session: String,
    pub kinds: Vec<KindStatus>,
    /// Empty except on the Main.
    pub nodes: Vec<NodePolicyStatus>,
}

/// Compare one node's acknowledgement with the Main's position.
#[must_use]
pub fn node_status(
    node_id: &str,
    is_self: bool,
    expected: &[KindStatus],
    session: &str,
    ack: Option<&NodeAck>,
) -> NodePolicyStatus {
    node_status_with_term(
        node_id,
        is_self,
        expected,
        session,
        0,
        crate::health::now_unix_ms(),
        ack,
    )
}

/// Compare one node's acknowledgement with the Main's position, enforcing
/// session, election term, TTL expiry, and effective-vs-received digests.
#[must_use]
pub fn node_status_with_term(
    node_id: &str,
    is_self: bool,
    expected: &[KindStatus],
    session: &str,
    current_term: u64,
    now_ms: u64,
    ack: Option<&NodeAck>,
) -> NodePolicyStatus {
    let session_current = ack.is_some_and(|a| a.ack.session == session);
    let term_current = ack.is_some_and(|a| current_term == 0 || a.ack.term == 0 || a.ack.term == current_term);
    let expired = !is_self && ack.is_some_and(|a| a.ack.ttl_ms > 0 && now_ms.saturating_sub(a.at_ms) > a.ack.ttl_ms);
    let valid_ack = ack.filter(|_| session_current && term_current && !expired);
    let kinds: Vec<NodeKindStatus> = expected
        .iter()
        .map(|k| {
            let acknowledged_generation = valid_ack.and_then(|a| a.ack.generations.get(&k.kind).copied());
            let acknowledged_digest = valid_ack.and_then(|a| a.ack.digests.get(&k.kind).cloned());
            let override_reason = valid_ack
                .and_then(|a| a.ack.override_reasons.get(&k.kind))
                .filter(|r| !r.is_empty())
                .cloned();
            let effective_digest = valid_ack.and_then(|a| {
                a.ack
                    .effective_digests
                    .get(&k.kind)
                    .cloned()
                    .or_else(|| a.ack.digests.get(&k.kind).cloned())
            });
            let overridden =
                override_reason.is_some() || (acknowledged_digest.is_some() && effective_digest != acknowledged_digest);
            let in_sync = !overridden
                && acknowledged_generation == Some(k.generation)
                && acknowledged_digest.as_deref() == Some(k.digest.as_str())
                && effective_digest.as_deref() == Some(k.digest.as_str());
            NodeKindStatus {
                kind: k.kind.clone(),
                expected_generation: k.generation,
                acknowledged_generation,
                expected_digest: k.digest.clone(),
                acknowledged_digest,
                effective_digest,
                override_reason,
                overridden,
                in_sync,
            }
        })
        .collect();
    NodePolicyStatus {
        node_id: node_id.to_owned(),
        is_self,
        last_ack_ms: ack.map(|a| a.at_ms),
        ack_term: ack.map(|a| a.ack.term),
        session_current,
        term_current,
        expired,
        in_sync: session_current && term_current && !expired && kinds.iter().all(|k| k.in_sync),
        kinds,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ack(session: &str, gens: &[(&str, u64)]) -> PolicyAck {
        PolicyAck {
            session: session.to_owned(),
            term: 0,
            ttl_ms: 0,
            generations: gens.iter().map(|(k, g)| ((*k).to_owned(), *g)).collect(),
            digests: BTreeMap::new(),
            effective_digests: BTreeMap::new(),
            override_reasons: BTreeMap::new(),
        }
    }

    #[test]
    fn a_new_session_continues_past_everything_known() {
        let mut ledger = PolicyLedger::new();
        assert!(!ledger.has_synced());
        let stamp = PolicyStamp {
            session: "old".to_owned(),
            generations: std::iter::once(("custom_rules".to_owned(), 7)).collect(),
        };
        assert!(ledger.note_applied(&stamp, true));
        ledger.observe_peer("b", &ack("old", &[("rule_overrides", 4)]), 1);
        ledger.begin_session("new".to_owned());
        assert_eq!(ledger.generation("custom_rules"), 8);
        assert_eq!(ledger.generation("rule_overrides"), 5);
        assert_eq!(ledger.generation("sites"), 1);
        assert_eq!(ledger.stamp().map(|s| s.session), Some("new".to_owned()));
        assert_eq!(ledger.bump("custom_rules"), 9);
        ledger.end_session();
        assert!(ledger.stamp().is_none());
        assert_eq!(ledger.generation("custom_rules"), 9, "a demotion keeps the numbering");
    }

    #[test]
    fn a_delta_from_another_session_is_not_that_sessions_policy() {
        let mut ledger = PolicyLedger::new();
        let stamp = PolicyStamp {
            session: "s1".to_owned(),
            generations: BTreeMap::new(),
        };
        assert!(
            !ledger.note_applied(&stamp, false),
            "incremental from an unknown session"
        );
        assert!(ledger.note_applied(&stamp, true));
        assert!(!ledger.note_applied(&stamp, false), "same position: nothing changed");
    }

    #[test]
    fn a_restarted_main_continues_past_what_was_issued_before() {
        let mut ledger = PolicyLedger::new();
        assert_eq!(ledger.issued(), None, "nothing is issued while not Main");
        ledger.seed_issued(&std::iter::once(("custom_rules".to_owned(), 5)).collect());
        ledger.begin_session("s3".to_owned());
        assert_eq!(ledger.generation("custom_rules"), 6);
        assert_eq!(ledger.bump("custom_rules"), 7, "a rollback right after the restart");
        assert_eq!(ledger.generation("rule_overrides"), 1);
        assert_eq!(ledger.issued().and_then(|g| g.get("custom_rules").copied()), Some(7));
    }

    #[test]
    fn a_main_is_lifted_past_a_peer_from_another_session() {
        let mut ledger = PolicyLedger::new();
        ledger.begin_session("s2".to_owned());
        assert!(ledger.observe_peer("b", &ack("s1", &[("custom_rules", 12)]), 5));
        assert_eq!(ledger.generation("custom_rules"), 13);
        assert!(!ledger.observe_peer("b", &ack("s2", &[("custom_rules", 13)]), 6));
        assert_eq!(
            ledger.generation("custom_rules"),
            13,
            "a current-session ack does not lift"
        );
        assert_eq!(ledger.acks()["b"].at_ms, 6);
    }

    #[test]
    fn history_is_bounded_and_skips_certificates() {
        let mut ledger = PolicyLedger::new();
        for g in 0..(MAX_HISTORY_PER_KIND as u64 + 3) {
            ledger.push_history(PolicyKind::CustomRules, g, Vec::new());
        }
        assert_eq!(ledger.history_len(PolicyKind::CustomRules), MAX_HISTORY_PER_KIND);
        assert_eq!(
            ledger.peek_history(PolicyKind::CustomRules).map(|e| e.generation),
            Some(MAX_HISTORY_PER_KIND as u64 + 2)
        );
        ledger.push_history(PolicyKind::Certificates, 1, Vec::new());
        assert_eq!(ledger.history_len(PolicyKind::Certificates), 0);
        assert!(ledger.pop_history(PolicyKind::Certificates).is_none());
    }

    #[test]
    fn node_status_needs_the_current_session_generation_and_digest() {
        let expected = vec![KindStatus {
            kind: "custom_rules".to_owned(),
            generation: 3,
            digest: "d3".to_owned(),
            history: 0,
        }];
        let mut good = ack("s", &[("custom_rules", 3)]);
        good.digests.insert("custom_rules".to_owned(), "d3".to_owned());
        let node = NodeAck { ack: good, at_ms: 1 };
        assert!(node_status("b", false, &expected, "s", Some(&node)).in_sync);
        assert!(!node_status("b", false, &expected, "other", Some(&node)).in_sync);
        assert!(!node_status("b", false, &expected, "s", None).in_sync);
        let mut drift = node;
        drift.ack.digests.insert("custom_rules".to_owned(), "x".to_owned());
        assert!(!node_status("b", false, &expected, "s", Some(&drift)).in_sync);
    }

    #[test]
    fn override_stale_term_and_expired_ttl_never_report_in_sync() {
        let expected = vec![KindStatus {
            kind: "sites".to_owned(),
            generation: 5,
            digest: "cluster-digest".to_owned(),
            history: 1,
        }];
        let mut base = ack("s", &[("sites", 5)]);
        base.term = 4;
        base.ttl_ms = 10_000;
        base.digests.insert("sites".to_owned(), "cluster-digest".to_owned());
        base.effective_digests
            .insert("sites".to_owned(), "cluster-digest".to_owned());

        let healthy = NodeAck {
            ack: base.clone(),
            at_ms: 100_000,
        };
        let status = node_status_with_term("w1", false, &expected, "s", 4, 105_000, Some(&healthy));
        assert!(status.in_sync);
        assert!(status.term_current);
        assert!(!status.expired);

        // Local TOML override: received matches cluster, effective differs -> NOT in sync.
        let mut overridden = base.clone();
        overridden
            .effective_digests
            .insert("sites".to_owned(), "local-toml-digest".to_owned());
        overridden
            .override_reasons
            .insert("sites".to_owned(), "local_toml_override".to_owned());
        let ov_status = node_status_with_term(
            "w1",
            false,
            &expected,
            "s",
            4,
            105_000,
            Some(&NodeAck {
                ack: overridden,
                at_ms: 100_000,
            }),
        );
        assert!(!ov_status.in_sync);
        let first_kind = ov_status.kinds.first().expect("expected sites kind");
        assert!(first_kind.overridden);
        assert_eq!(first_kind.override_reason.as_deref(), Some("local_toml_override"));

        // Stale election term -> NOT in sync.
        let stale_term = node_status_with_term("w1", false, &expected, "s", 5, 105_000, Some(&healthy));
        assert!(!stale_term.in_sync);
        assert!(!stale_term.term_current);

        // Expired TTL -> NOT in sync.
        let expired = node_status_with_term("w1", false, &expected, "s", 4, 120_000, Some(&healthy));
        assert!(!expired.in_sync);
        assert!(expired.expired);
    }
}
