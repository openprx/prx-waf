use std::collections::VecDeque;

use anyhow::{Context, Result};
use parking_lot::RwLock;
use tracing::warn;
use waf_engine::cluster_sync::{BroadAllow, broad_allow};
use waf_engine::{Rule, RuleRegistry, RuleReloader};

use crate::protocol::{ChangeOp, RuleChange, RuleSyncRequest, RuleSyncResponse, SyncType};

/// Maximum decompressed snapshot size accepted from a peer (256 MiB, M-18).
///
/// lz4 can inflate a tiny payload into an enormous buffer; a malicious peer
/// could send a "decompression bomb" that exhausts memory. The declared
/// (uncompressed) size prefix is validated against this cap **before** the
/// allocation implied by decompression.
pub const MAX_SNAPSHOT_DECOMPRESSED_LEN: usize = 256 * 1024 * 1024;

/// Decompress an lz4 blob produced with a prepended size, rejecting any blob
/// whose declared uncompressed size exceeds [`MAX_SNAPSHOT_DECOMPRESSED_LEN`].
///
/// `lz4_flex::compress_prepend_size` stores the uncompressed length as a
/// little-endian `u32` in the first four bytes; we read and bound-check it
/// before delegating to the decompressor (M-18).
fn checked_decompress(data: &[u8]) -> Result<Vec<u8>> {
    let prefix: [u8; 4] = data
        .get(..4)
        .context("lz4 snapshot too short: missing uncompressed-size prefix")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("lz4 snapshot has a malformed size prefix"))?;
    let declared = u32::from_le_bytes(prefix) as usize;
    if declared > MAX_SNAPSHOT_DECOMPRESSED_LEN {
        anyhow::bail!(
            "lz4 snapshot declares {declared} bytes uncompressed, exceeding the {MAX_SNAPSHOT_DECOMPRESSED_LEN}-byte limit; rejecting"
        );
    }
    lz4_flex::decompress_size_prepended(data).map_err(|e| anyhow::anyhow!("lz4 decompress failed: {e}"))
}

/// Ring-buffer of recent rule changes maintained by the main node.
///
/// Workers send `RuleSyncRequest { current_version }` and receive either an
/// incremental delta (if the worker is caught up enough) or a full snapshot.
pub struct RuleChangelog {
    /// (`version_after_change`, change) pairs in chronological order
    changes: VecDeque<(u64, RuleChange)>,
    max_retained: usize,
    /// Monotonic version counter — incremented by every `record_change` call.
    current_version: u64,
}

impl RuleChangelog {
    /// Create a new changelog with the given ring-buffer capacity.
    pub const fn new(max_retained: usize) -> Self {
        Self {
            changes: VecDeque::new(),
            max_retained,
            current_version: 0,
        }
    }

    /// The version after the last recorded change.
    pub const fn current_version(&self) -> u64 {
        self.current_version
    }

    /// Record a rule change, incrementing the internal version counter.
    ///
    /// `rule` is `None` for `Delete` operations.
    pub fn record_change(&mut self, op: ChangeOp, rule_id: String, rule: Option<&Rule>) {
        self.current_version += 1;
        let version = self.current_version;
        let rule_json = rule.and_then(|r| serde_json::to_value(r).ok());
        let change = RuleChange { op, rule_id, rule_json };
        self.push(version, change);
    }

    /// Append a pre-built change entry at the given version.
    pub fn push(&mut self, version: u64, change: RuleChange) {
        if self.changes.len() >= self.max_retained {
            self.changes.pop_front();
        }
        self.changes.push_back((version, change));
    }

    /// Return all changes with `version > from_version`, or `None` when the
    /// worker cannot be brought up to date incrementally and needs a full
    /// snapshot — either because it is behind the oldest buffered entry, or
    /// because it is *ahead* of us.
    pub fn delta_since(&self, from_version: u64) -> Option<Vec<RuleChange>> {
        if self.changes.is_empty() {
            // No changes ever recorded; worker is already up to date.
            return Some(Vec::new());
        }
        if from_version > self.current_version {
            // The worker claims a version we have never issued, which means it
            // is carrying state from a previous incarnation of the Main: this
            // changelog lives in memory and starts again at 0 on every restart,
            // while the worker's counter does not.
            //
            // Read literally, "changes after version N" is the empty set here,
            // and that is what this used to return — so a restarted Main could
            // never correct a worker again. Everything it republished on the way
            // up landed at versions the worker had already seen the numbers of,
            // and the worker sat on the old state indefinitely while both sides
            // reported a healthy, fully-caught-up sync.
            //
            // A full snapshot is the only honest answer: our registry, not the
            // worker's, is authoritative, and the version it is quoting has no
            // meaning against this changelog.
            return None;
        }
        let first = self.changes.front().map_or(0, |(v, _)| *v);
        if from_version < first {
            // Worker is too far behind; needs a full snapshot.
            return None;
        }
        Some(
            self.changes
                .iter()
                .filter(|(v, _)| *v > from_version)
                .map(|(_, c)| c.clone())
                .collect(),
        )
    }

    /// Build a `RuleSyncResponse` for a worker's sync request.
    ///
    /// Returns an `Incremental` response when possible.  For `Full` responses
    /// the `snapshot_lz4` field is left empty — callers must call
    /// [`handle_sync_request`] or fill it manually.
    pub fn build_response(&self, from_version: u64) -> RuleSyncResponse {
        self.delta_since(from_version).map_or_else(
            || RuleSyncResponse {
                version: self.current_version,
                sync_type: SyncType::Full,
                changes: Vec::new(),
                snapshot_lz4: Vec::new(),
                policy: None,
            },
            |changes| RuleSyncResponse {
                version: self.current_version,
                sync_type: SyncType::Incremental,
                changes,
                snapshot_lz4: Vec::new(),
                policy: None,
            },
        )
    }
}

// ─── Snapshot helpers ──────────────────────────────────────────────────────────

/// Serialize and lz4-compress a rule slice for transmission as a full snapshot.
pub fn snapshot_rules(rules: &[Rule]) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(rules).context("failed to serialize rules to JSON")?;
    Ok(lz4_flex::compress_prepend_size(&json))
}

/// Decompress and deserialize a full snapshot produced by [`snapshot_rules`].
pub fn restore_snapshot(data: &[u8]) -> Result<Vec<Rule>> {
    let json = checked_decompress(data)?;
    serde_json::from_slice(&json).context("failed to deserialize rules from snapshot")
}

// ─── Main-side handler ─────────────────────────────────────────────────────────

/// Respond to a worker's `RuleSyncRequest`.
///
/// Sends incremental changes when the worker is close enough; falls back to a
/// full lz4-compressed snapshot when the worker is too far behind or is new.
///
/// `rules` is the current authoritative rule list on the main node.
pub fn handle_sync_request(
    changelog: &RuleChangelog,
    request: &RuleSyncRequest,
    rules: &[Rule],
) -> Result<RuleSyncResponse> {
    let mut response = changelog.build_response(request.current_version);
    if matches!(response.sync_type, SyncType::Full) {
        response.snapshot_lz4 = snapshot_rules(rules)?;
    }
    Ok(response)
}

// ─── Worker-side appliers ──────────────────────────────────────────────────────

/// The local breadth guard on synced allow rules (B11).
///
/// Built from `cluster.accept_broad_synced_allow`, which is local
/// configuration only: a Main cannot push the override.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AllowGuard {
    /// `true` applies broad synced allows like any other rule.
    pub accept_broad: bool,
}

/// How many refused rules are logged one by one per sync before the rest are
/// summarised, so a hostile snapshot cannot flood the log.
const MAX_REFUSAL_WARNINGS_PER_SYNC: usize = 16;

/// Counts and logs the broad allows one sync refuses.
struct RefusalLog {
    refused: usize,
}

impl RefusalLog {
    const fn new() -> Self {
        Self { refused: 0 }
    }

    /// `true` when `rule` is a broad allow the guard refuses; counted and logged.
    fn refuses(&mut self, guard: AllowGuard, rule: &Rule) -> bool {
        if guard.accept_broad {
            return false;
        }
        let Some(broad) = broad_allow(rule) else {
            return false;
        };
        self.refused = self.refused.saturating_add(1);
        waf_common::metrics::record_budget_event(waf_common::metrics::BudgetEvent::ClusterSyncAllowRefused);
        if self.refused <= MAX_REFUSAL_WARNINGS_PER_SYNC {
            let (what, value) = match &broad {
                BroadAllow::IpPrefix { cidr } => ("cidr", cidr.as_str()),
                BroadAllow::UrlMatchAll { pattern } => ("url_pattern", pattern.as_str()),
            };
            warn!(
                rule_id = %rule.id,
                category = %rule.category,
                what,
                value,
                "Refusing a synced allow rule that would exempt everyone from inspection; set \
                 cluster.accept_broad_synced_allow = true on this node to apply such rules"
            );
        }
        true
    }

    fn finish(self) -> usize {
        if self.refused > MAX_REFUSAL_WARNINGS_PER_SYNC {
            warn!(
                refused = self.refused,
                logged = MAX_REFUSAL_WARNINGS_PER_SYNC,
                "Refused more broad synced allow rules in this sync than are logged individually"
            );
        }
        self.refused
    }
}

/// Apply an incremental change list through the breadth guard.
///
/// A refused upsert is a delete of that id, so a narrow-then-broad edit leaves
/// no allow behind.
fn apply_changes_guarded(
    registry: &mut RuleRegistry,
    changes: Vec<RuleChange>,
    guard: AllowGuard,
    refusals: &mut RefusalLog,
) -> Result<()> {
    for change in changes {
        match change.op {
            ChangeOp::Delete => {
                registry.remove(&change.rule_id);
            }
            ChangeOp::Upsert => {
                if let Some(val) = change.rule_json {
                    let rule: Rule =
                        serde_json::from_value(val).context("failed to deserialize rule from incremental change")?;
                    if refusals.refuses(guard, &rule) {
                        registry.remove(&rule.id);
                    } else {
                        registry.insert(rule);
                    }
                }
            }
        }
    }
    Ok(())
}

/// How a sync message relates to the state this node holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Placement {
    /// It continues (or replaces) the held state.
    Apply,
    /// It describes a state older than the held one.
    Stale,
    /// It is a delta on a state this node does not hold.
    Gap,
}

/// What became of a sync message (see [`apply_sync_response_shared`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncOutcome {
    /// Applied; the number of broad allows refused.
    Applied { refused: usize },
    /// Ignored: this node already holds a newer state of the same session.
    Stale,
    /// Ignored: a delta on a state this node does not hold. The caller pulls.
    Gap,
}

/// Where `response` belongs against the held `(held_session, held_version)`.
///
/// Pushes and pull answers reach a worker on two links, so they arrive in any
/// order. The Main numbers every change, one version each, and a delta always
/// runs up to its `version`, so a delta of `n` changes is one on top of
/// `version - n` and of nothing earlier. Versions compare only within one Main
/// session; a message without a stamp (a pre-B08 Main) has no session, and its
/// snapshots always replace the held state.
fn placement(response: &RuleSyncResponse, held_session: &str, held_version: u64) -> Placement {
    let session = response.policy.as_ref().map(|stamp| stamp.session.as_str());
    match response.sync_type {
        SyncType::Full if session == Some(held_session) && response.version < held_version => Placement::Stale,
        SyncType::Full => Placement::Apply,
        SyncType::Incremental => {
            let changes = u64::try_from(response.changes.len()).unwrap_or(u64::MAX);
            let base = response.version.saturating_sub(changes);
            if session.is_some_and(|s| s != held_session) || base > held_version {
                Placement::Gap
            } else if response.version < held_version {
                Placement::Stale
            } else {
                Placement::Apply
            }
        }
    }
}

/// Decode a full snapshot, dropping the broad allows the guard refuses.
fn guarded_snapshot(data: &[u8], guard: AllowGuard, refusals: &mut RefusalLog) -> Result<Vec<Rule>> {
    let mut rules = restore_snapshot(data)?;
    rules.retain(|rule| !refusals.refuses(guard, rule));
    Ok(rules)
}

/// Apply a `RuleSyncResponse` received from the main node to a local registry.
///
/// * `Incremental` — applies the embedded change list to the existing registry.
/// * `Full` — decompresses the lz4 snapshot, clears the registry, and reloads
///   all rules from scratch.
///
/// Both go through the breadth guard (B11), exactly as in
/// [`apply_sync_response_shared`].
///
/// In both cases the registry version is set to the authoritative value carried
/// by the response, and `reloader.on_rules_updated()` is called so the engine
/// can react (e.g., hot-reload pattern matchers). Returns the number of refused
/// rules.
pub async fn apply_sync_response(
    response: RuleSyncResponse,
    registry: &mut RuleRegistry,
    reloader: &dyn RuleReloader,
    guard: AllowGuard,
) -> Result<usize> {
    let mut refusals = RefusalLog::new();
    match response.sync_type {
        SyncType::Incremental => {
            apply_changes_guarded(registry, response.changes, guard, &mut refusals)?;
        }
        SyncType::Full => {
            let rules = guarded_snapshot(&response.snapshot_lz4, guard, &mut refusals)?;
            registry.clear();
            for rule in rules {
                registry.insert(rule);
            }
        }
    }
    // Override the version accumulated by individual insert/remove calls with
    // the single authoritative version stamped by the main node.
    registry.version = response.version;
    let refused = refusals.finish();
    reloader.on_rules_updated(response.version).await?;
    Ok(refused)
}

/// Apply a `RuleSyncResponse` to a **shared** registry guarded by an `RwLock`,
/// then notify the reloader so the data plane picks up the new rules.
///
/// This is the worker-side entry point used by the transport dispatch. It keeps
/// the registry write lock short and **never holds it across an `.await`**:
///
/// * `Incremental` — mutates the live registry in place under the write lock.
/// * `Full` — decompresses and deserialises the snapshot **off-lock** (bounded
///   by [`MAX_SNAPSHOT_DECOMPRESSED_LEN`], M-18), builds a fresh registry, and
///   swaps it in atomically under a single write lock. Readers therefore never
///   observe a half-cleared registry during a full resync.
///
/// # Breadth guard (B11)
///
/// Unless `guard.accept_broad` is set, a synced allow broad enough to exempt
/// everyone from inspection (see `waf_engine::cluster_sync::broad_allow`) is
/// not applied: an incremental upsert of one becomes a delete of that id, so a
/// narrow-then-broad edit leaves no allow behind, and a full snapshot is
/// filtered before the swap. Each refusal is counted and logged; the rest of the
/// sync applies normally.
///
/// # Order
///
/// `held_session` is the Main session the registry was last brought level with.
/// A message older than the held state is ignored, and so is a delta on a state
/// this node does not hold: raising the registry's version without its content
/// would make every later pull answer "nothing new". The check and the change
/// are one step under the registry's write lock.
///
/// The authoritative `version` from the response is stamped onto the registry,
/// and `reloader.on_rules_updated(version)` is awaited **after** the lock is
/// released.
pub async fn apply_sync_response_shared(
    response: RuleSyncResponse,
    registry: &RwLock<RuleRegistry>,
    reloader: &dyn RuleReloader,
    guard: AllowGuard,
    held_session: &str,
) -> Result<SyncOutcome> {
    let version = response.version;
    let mut refusals = RefusalLog::new();
    // Build a full snapshot's registry off-lock so decompression and
    // deserialisation (the expensive, allocation-heavy work) do not block
    // data-plane readers.
    let fresh = match response.sync_type {
        SyncType::Incremental => None,
        SyncType::Full => {
            let mut fresh = RuleRegistry::new();
            for rule in guarded_snapshot(&response.snapshot_lz4, guard, &mut refusals)? {
                fresh.insert(rule);
            }
            fresh.version = version;
            fresh.mark_loaded();
            Some(fresh)
        }
    };
    {
        let mut reg = registry.write();
        match placement(&response, held_session, reg.version) {
            Placement::Apply => {}
            Placement::Stale => return Ok(SyncOutcome::Stale),
            Placement::Gap => return Ok(SyncOutcome::Gap),
        }
        if let Some(fresh) = fresh {
            // Atomic swap: readers see either the old or the new registry.
            *reg = fresh;
        } else {
            apply_changes_guarded(&mut reg, response.changes, guard, &mut refusals)?;
            reg.version = version;
        }
    }
    let refused = refusals.finish();
    reloader.on_rules_updated(version).await?;
    Ok(SyncOutcome::Applied { refused })
}

// ─── Low-level compression helpers (kept for compatibility) ───────────────────

/// Compress a raw byte slice using lz4 with prepended original size.
pub fn compress_snapshot(data: &[u8]) -> Vec<u8> {
    lz4_flex::compress_prepend_size(data)
}

/// Decompress an lz4-compressed blob produced by [`compress_snapshot`].
///
/// Rejects blobs whose declared uncompressed size exceeds
/// [`MAX_SNAPSHOT_DECOMPRESSED_LEN`] (M-18).
pub fn decompress_snapshot(data: &[u8]) -> Result<Vec<u8>> {
    checked_decompress(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_within_limit() {
        let payload = b"the quick brown fox jumps over the lazy dog";
        let blob = compress_snapshot(payload);
        assert_eq!(decompress_snapshot(&blob).expect("decompress"), payload);
    }

    #[test]
    fn oversized_declared_size_is_rejected_before_decompression() {
        // Valid lz4 body, but forge the prepended size prefix to 300 MiB so the
        // bound check trips before any large allocation.
        let valid = compress_snapshot(b"small payload");
        let huge = u32::try_from(300usize * 1024 * 1024).expect("fits u32").to_le_bytes();
        let mut bomb = Vec::with_capacity(valid.len());
        bomb.extend_from_slice(&huge);
        if let Some(body) = valid.get(4..) {
            bomb.extend_from_slice(body);
        }
        let err = decompress_snapshot(&bomb).expect_err("bomb must be rejected");
        assert!(
            err.to_string().contains("exceeding"),
            "expected size-limit error: {err}"
        );
    }

    #[test]
    fn short_blob_is_rejected() {
        assert!(decompress_snapshot(&[0u8; 2]).is_err());
    }

    fn test_rule(id: &str) -> Rule {
        Rule {
            id: id.to_string(),
            name: id.to_string(),
            description: None,
            category: "cluster-custom".to_string(),
            source: "cluster".to_string(),
            enabled: true,
            action: "block".to_string(),
            severity: None,
            pattern: None,
            tags: Vec::new(),
            metadata: std::collections::HashMap::new(),
        }
    }

    #[test]
    fn a_worker_ahead_of_a_restarted_main_is_sent_a_full_snapshot() {
        // The changelog is in memory and restarts at 0; the worker's registry
        // version does not. So after a Main restart the worker asks for
        // "everything after 7" while the Main has only ever issued version 1.
        //
        // Answering that literally — the empty set, which is what "changes after
        // 7" is here — left the restarted Main permanently unable to correct the
        // worker: everything it republished on the way up sat at versions the
        // worker had already counted past, and both sides reported a healthy
        // sync while the worker served state from the Main's previous life.
        let mut changelog = RuleChangelog::new(16);
        let rule = test_rule("cluster-semantic:00000000-0000-0000-0000-000000000000");
        changelog.record_change(ChangeOp::Upsert, rule.id.clone(), Some(&rule));
        assert_eq!(changelog.current_version(), 1);

        assert!(
            changelog.delta_since(7).is_none(),
            "a worker ahead of the changelog cannot be reconciled incrementally"
        );
        let response = handle_sync_request(
            &changelog,
            &RuleSyncRequest {
                current_version: 7,
                policy: None,
            },
            std::slice::from_ref(&rule),
        )
        .expect("handle_sync_request");
        assert!(matches!(response.sync_type, SyncType::Full));
        assert_eq!(
            response.version, 1,
            "the Main's own version is authoritative, not the worker's"
        );
        let restored = restore_snapshot(&response.snapshot_lz4).expect("restore");
        assert_eq!(restored.first().map(|r| r.id.as_str()), Some(rule.id.as_str()));

        // And the worker converges in exactly one extra round trip: applying the
        // snapshot stamps version 1 onto its registry, which is what the next
        // pull quotes, so this does not become a full-snapshot loop.
        assert_eq!(
            changelog.delta_since(1).map(|c| c.len()),
            Some(0),
            "once caught up the worker is answered incrementally again"
        );
    }

    #[test]
    fn a_worker_exactly_level_with_the_main_still_gets_an_empty_delta() {
        let mut changelog = RuleChangelog::new(16);
        let rule = test_rule("r1");
        changelog.record_change(ChangeOp::Upsert, rule.id.clone(), Some(&rule));
        assert_eq!(
            changelog.delta_since(1).map(|c| c.len()),
            Some(0),
            "being level is not being ahead; it must not force a snapshot"
        );
    }
}
