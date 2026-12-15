//! Staged semantic enforcement per site and attack family, and the replay that
//! previews a change against stored observations (B05).
//!
//! [`SemanticSitePolicy`] is the compiled form of the operator's policy
//! entries ([`waf_common::semantic_policy`]). On the request path the engine
//! looks up the request's site and the verdict's primary family: an entry for
//! that site wins over an entry for every site (`*`), which wins over the
//! `[content_security]` config file. A hit replaces the effective mode and the
//! rollout width; every other guardrail (restart warmup, circuit breaker, the
//! site's `log_only_mode`, the blind-view guard) still applies, exactly as for
//! a config-file `enforce`.
//!
//! [`replay`] answers "what would this change have done": it resolves every
//! stored observation twice, under the policy in force and under the
//! candidate, with the same decision function the request path uses
//! ([`decide`]). It cannot know the warmup latch or the breaker state at the
//! time of the request, so it assumes both let enforcement through; that is
//! the worst case for a change that widens enforcement, which is the case an
//! operator previews.

use std::collections::{BTreeMap, HashMap};

use serde::Serialize;
use waf_common::semantic_policy::{ALL_SITES, SemanticPolicyEntry, validate_entries};

use super::canary::{canary_bucket, in_canary};
use super::config::{EnforcementMode, RuntimeContentSecurityConfig};
use super::types::{AttackKind, SemanticAction};

/// What a policy entry says for one request: the mode and, for `enforce`, the
/// share of clients that are enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StageDecision {
    pub mode: EnforcementMode,
    pub rollout_bps: u32,
}

/// The compiled policy the request path reads.
#[derive(Debug, Clone, Default)]
pub struct SemanticSitePolicy {
    /// The `semantic_policy_versions` id, 0 when nothing was ever staged.
    version: i64,
    by_site: HashMap<String, HashMap<AttackKind, StageDecision>>,
    all_sites: HashMap<AttackKind, StageDecision>,
    entries: Vec<SemanticPolicyEntry>,
}

fn parse_mode(mode: &str) -> Result<EnforcementMode, String> {
    match mode {
        "off" => Ok(EnforcementMode::Off),
        "log_only" => Ok(EnforcementMode::LogOnly),
        "enforce" => Ok(EnforcementMode::Enforce),
        other => Err(format!("unknown mode '{other}'")),
    }
}

/// The API spelling of a mode.
#[must_use]
pub const fn mode_name(mode: EnforcementMode) -> &'static str {
    match mode {
        EnforcementMode::Off => "off",
        EnforcementMode::LogOnly => "log_only",
        EnforcementMode::Enforce => "enforce",
    }
}

/// The API spelling of an action.
#[must_use]
pub const fn action_name(action: SemanticAction) -> &'static str {
    match action {
        SemanticAction::Block => "block",
        SemanticAction::Log => "log",
        SemanticAction::None => "none",
    }
}

/// Parse the stored spelling of an action.
#[must_use]
pub fn parse_action(action: &str) -> Option<SemanticAction> {
    match action {
        "block" => Some(SemanticAction::Block),
        "log" => Some(SemanticAction::Log),
        "none" => Some(SemanticAction::None),
        _ => None,
    }
}

impl SemanticSitePolicy {
    /// Compile `entries` (version `version`).
    ///
    /// # Errors
    ///
    /// A malformed entry, a duplicate site and family, or an unknown family.
    pub fn compile(version: i64, entries: &[SemanticPolicyEntry]) -> Result<Self, String> {
        validate_entries(entries)?;
        let mut policy = Self {
            version,
            entries: entries.to_vec(),
            ..Self::default()
        };
        for entry in entries {
            let family = AttackKind::from_config_key(&entry.family)
                .ok_or_else(|| format!("unknown attack family '{}'", entry.family))?;
            let decision = StageDecision {
                mode: parse_mode(&entry.mode)?,
                rollout_bps: entry.rollout_bps,
            };
            if entry.host_code == ALL_SITES {
                policy.all_sites.insert(family, decision);
            } else {
                policy
                    .by_site
                    .entry(entry.host_code.clone())
                    .or_default()
                    .insert(family, decision);
            }
        }
        Ok(policy)
    }

    /// The version this policy was compiled from.
    #[must_use]
    pub const fn version(&self) -> i64 {
        self.version
    }

    /// The entries this policy was compiled from, sorted.
    #[must_use]
    pub fn entries(&self) -> &[SemanticPolicyEntry] {
        &self.entries
    }

    /// The staged decision for `family` on site `host_code`, if any.
    #[must_use]
    pub fn lookup(&self, host_code: &str, family: Option<AttackKind>) -> Option<StageDecision> {
        let family = family?;
        self.by_site
            .get(host_code)
            .and_then(|m| m.get(&family))
            .or_else(|| self.all_sites.get(&family))
            .copied()
    }
}

/// The mode and rollout width a request gets: the staged decision when there
/// is one, else the config file's per-family override or global mode.
#[must_use]
pub fn effective_stage(
    config: &RuntimeContentSecurityConfig,
    family: Option<AttackKind>,
    stage: Option<StageDecision>,
) -> StageDecision {
    stage.unwrap_or_else(|| StageDecision {
        mode: family
            .and_then(|f| config.enforcement_overrides.get(&f).copied())
            .unwrap_or(config.enforcement_mode),
        rollout_bps: config.rollout_bps,
    })
}

/// One resolution of a recommendation under a mode and rollout width — the
/// decision the request path and the replay share.
///
/// `gate` stands for the state-dependent guardrails (restart warmup and the
/// circuit breaker). It is called only for a request inside the rollout, as
/// the breaker records exactly those samples.
#[allow(clippy::too_many_arguments)]
pub(crate) fn decide(
    stage: StageDecision,
    rollout_salt: &str,
    rec: SemanticAction,
    enforce_safe: bool,
    host_code: &str,
    request_key: &str,
    host_log_only: bool,
    gate: impl FnOnce() -> bool,
) -> SemanticAction {
    if rec == SemanticAction::None {
        return SemanticAction::None;
    }
    match stage.mode {
        EnforcementMode::Off => SemanticAction::None,
        EnforcementMode::LogOnly => SemanticAction::Log,
        EnforcementMode::Enforce => {
            let bucket = canary_bucket(host_code, request_key, rollout_salt);
            if !in_canary(bucket, stage.rollout_bps) {
                return SemanticAction::Log;
            }
            if !gate() || host_log_only {
                return SemanticAction::Log;
            }
            if rec == SemanticAction::Block && !enforce_safe {
                return SemanticAction::Log;
            }
            rec
        }
    }
}

/// One stored observation as the replay reads it.
#[derive(Debug, Clone)]
pub struct ReplayInput {
    pub id: String,
    pub host_code: String,
    /// The canary key the request path used (the client address).
    pub client_ip: String,
    pub recommendation: SemanticAction,
    pub family: Option<AttackKind>,
    /// `None` for rows written before B05; the replay then assumes `true`.
    pub enforce_safe: Option<bool>,
    /// The operator's label, if any (`true_positive` / `false_positive`).
    pub label: Option<String>,
    pub created_at: String,
}

/// A row whose outcome the candidate changes.
#[derive(Debug, Clone, Serialize)]
pub struct ReplayChange {
    pub id: String,
    pub host_code: String,
    pub family: Option<&'static str>,
    pub from: &'static str,
    pub to: &'static str,
    pub label: Option<String>,
    pub created_at: String,
}

/// Per site and family totals of a replay.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ReplayGroup {
    pub host_code: String,
    pub family: String,
    pub rows: u64,
    pub to_block: u64,
    pub to_log: u64,
    pub to_none: u64,
    /// Rows labelled false positive that the candidate would block.
    pub false_positive_to_block: u64,
    /// Rows labelled true positive that the candidate would stop blocking.
    pub true_positive_unblocked: u64,
}

/// What a candidate policy would have done to the replayed rows.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ReplayReport {
    pub rows: u64,
    /// Rows written before B05, replayed with assumed values.
    pub approximated_rows: u64,
    pub changed: u64,
    /// `"log->block"` and the like, for the rows that change.
    pub transitions: BTreeMap<String, u64>,
    pub blocks_now: u64,
    pub blocks_candidate: u64,
    pub groups: Vec<ReplayGroup>,
    /// Up to [`MAX_REPLAY_SAMPLES`] changed rows.
    pub samples: Vec<ReplayChange>,
}

/// Changed rows a report lists.
pub const MAX_REPLAY_SAMPLES: usize = 50;

/// Resolve one row under `policy` with the request path's decision function,
/// assuming the warmup latch and the breaker let enforcement through.
fn replay_one(
    config: &RuntimeContentSecurityConfig,
    policy: &SemanticSitePolicy,
    row: &ReplayInput,
    host_log_only: bool,
) -> SemanticAction {
    let stage = effective_stage(config, row.family, policy.lookup(&row.host_code, row.family));
    decide(
        stage,
        &config.rollout_salt,
        row.recommendation,
        row.enforce_safe.unwrap_or(true),
        &row.host_code,
        &row.client_ip,
        host_log_only,
        || true,
    )
}

/// Replay `rows` under `current` and `candidate`.
///
/// `log_only_sites` are the sites in `log_only_mode`, which never block.
#[must_use]
pub fn replay<S: std::hash::BuildHasher>(
    config: &RuntimeContentSecurityConfig,
    current: &SemanticSitePolicy,
    candidate: &SemanticSitePolicy,
    log_only_sites: &std::collections::HashSet<String, S>,
    rows: &[ReplayInput],
) -> ReplayReport {
    let mut report = ReplayReport::default();
    let mut groups: BTreeMap<(String, String), ReplayGroup> = BTreeMap::new();
    for row in rows {
        report.rows += 1;
        if row.enforce_safe.is_none() {
            report.approximated_rows += 1;
        }
        let host_log_only = log_only_sites.contains(&row.host_code);
        let now = replay_one(config, current, row, host_log_only);
        let next = replay_one(config, candidate, row, host_log_only);
        if now == SemanticAction::Block {
            report.blocks_now += 1;
        }
        if next == SemanticAction::Block {
            report.blocks_candidate += 1;
        }
        let family = row.family.map(AttackKind::as_config_key);
        let group = groups
            .entry((row.host_code.clone(), family.unwrap_or("unknown").to_owned()))
            .or_insert_with(|| ReplayGroup {
                host_code: row.host_code.clone(),
                family: family.unwrap_or("unknown").to_owned(),
                ..ReplayGroup::default()
            });
        group.rows += 1;
        if now == next {
            continue;
        }
        report.changed += 1;
        *report
            .transitions
            .entry(format!("{}->{}", action_name(now), action_name(next)))
            .or_default() += 1;
        match next {
            SemanticAction::Block => {
                group.to_block += 1;
                if row.label.as_deref() == Some("false_positive") {
                    group.false_positive_to_block += 1;
                }
            }
            SemanticAction::Log => group.to_log += 1,
            SemanticAction::None => group.to_none += 1,
        }
        if now == SemanticAction::Block && row.label.as_deref() == Some("true_positive") {
            group.true_positive_unblocked += 1;
        }
        if report.samples.len() < MAX_REPLAY_SAMPLES {
            report.samples.push(ReplayChange {
                id: row.id.clone(),
                host_code: row.host_code.clone(),
                family,
                from: action_name(now),
                to: action_name(next),
                label: row.label.clone(),
                created_at: row.created_at.clone(),
            });
        }
    }
    report.groups = groups.into_values().collect();
    report
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use waf_common::content_security_config::ContentSecurityConfig;

    use super::*;

    fn entry(host: &str, family: &str, mode: &str, bps: u32) -> SemanticPolicyEntry {
        SemanticPolicyEntry {
            host_code: host.to_owned(),
            family: family.to_owned(),
            mode: mode.to_owned(),
            rollout_bps: bps,
        }
    }

    fn log_only_config() -> RuntimeContentSecurityConfig {
        let source = ContentSecurityConfig {
            enabled: true,
            enforcement_mode: "log_only".to_owned(),
            ..ContentSecurityConfig::default()
        };
        RuntimeContentSecurityConfig::compile(&source).expect("valid config")
    }

    fn row(id: &str, host: &str, rec: SemanticAction, label: Option<&str>) -> ReplayInput {
        ReplayInput {
            id: id.to_owned(),
            host_code: host.to_owned(),
            client_ip: format!("198.51.100.{}", id.len()),
            recommendation: rec,
            family: Some(AttackKind::SqlInjection),
            enforce_safe: Some(true),
            label: label.map(str::to_owned),
            created_at: "2026-12-15T00:00:00Z".to_owned(),
        }
    }

    #[test]
    fn a_site_entry_wins_over_every_site_which_wins_over_the_config() {
        let policy = SemanticSitePolicy::compile(
            3,
            &[
                entry("*", "sql_injection", "log_only", 0),
                entry("shop", "sql_injection", "enforce", 10_000),
            ],
        )
        .expect("compiles");
        assert_eq!(policy.version(), 3);
        let shop = policy
            .lookup("shop", Some(AttackKind::SqlInjection))
            .expect("site entry");
        assert_eq!(shop.mode, EnforcementMode::Enforce);
        let blog = policy.lookup("blog", Some(AttackKind::SqlInjection)).expect("* entry");
        assert_eq!(blog.mode, EnforcementMode::LogOnly);
        assert!(policy.lookup("shop", Some(AttackKind::Xss)).is_none());
        assert!(policy.lookup("shop", None).is_none());

        let config = log_only_config();
        let fallback = effective_stage(&config, Some(AttackKind::Xss), None);
        assert_eq!(fallback.mode, EnforcementMode::LogOnly);
    }

    #[test]
    fn an_unknown_family_does_not_compile() {
        assert!(SemanticSitePolicy::compile(1, &[entry("*", "sqli", "enforce", 1)]).is_err());
        assert!(SemanticSitePolicy::compile(1, &[entry("*", "xss", "block", 1)]).is_err());
    }

    #[test]
    fn decide_applies_rollout_site_log_only_and_the_blind_guard() {
        let enforce_all = StageDecision {
            mode: EnforcementMode::Enforce,
            rollout_bps: 10_000,
        };
        let block = SemanticAction::Block;
        assert_eq!(decide(enforce_all, "s", block, true, "h", "k", false, || true), block);
        // Outside the rollout, the site in log_only_mode, a closed gate and a
        // block carried by blind views all hold the request to a log.
        let none = StageDecision {
            mode: EnforcementMode::Enforce,
            rollout_bps: 0,
        };
        assert_eq!(
            decide(none, "s", block, true, "h", "k", false, || true),
            SemanticAction::Log
        );
        assert_eq!(
            decide(enforce_all, "s", block, true, "h", "k", true, || true),
            SemanticAction::Log
        );
        assert_eq!(
            decide(enforce_all, "s", block, true, "h", "k", false, || false),
            SemanticAction::Log
        );
        assert_eq!(
            decide(enforce_all, "s", block, false, "h", "k", false, || true),
            SemanticAction::Log
        );
        let off = StageDecision {
            mode: EnforcementMode::Off,
            rollout_bps: 0,
        };
        assert_eq!(
            decide(off, "s", block, true, "h", "k", false, || true),
            SemanticAction::None
        );
        assert_eq!(
            decide(enforce_all, "s", SemanticAction::None, true, "h", "k", false, || true),
            SemanticAction::None
        );
    }

    #[test]
    fn replay_counts_the_rows_a_candidate_changes() {
        let config = log_only_config();
        let current = SemanticSitePolicy::default();
        let candidate =
            SemanticSitePolicy::compile(1, &[entry("shop", "sql_injection", "enforce", 10_000)]).expect("compiles");
        let rows = vec![
            row("a", "shop", SemanticAction::Block, Some("false_positive")),
            row("bb", "shop", SemanticAction::Block, None),
            row("ccc", "shop", SemanticAction::Log, None),
            row("dddd", "blog", SemanticAction::Block, None),
            row("eeeee", "quiet", SemanticAction::Block, None),
        ];
        let mut log_only_sites = HashSet::new();
        log_only_sites.insert("quiet".to_owned());
        let report = replay(&config, &current, &candidate, &log_only_sites, &rows);
        assert_eq!(report.rows, 5);
        assert_eq!(report.changed, 2, "{report:?}");
        assert_eq!(report.transitions.get("log->block"), Some(&2));
        assert_eq!(report.blocks_now, 0);
        assert_eq!(report.blocks_candidate, 2);
        let shop = report
            .groups
            .iter()
            .find(|g| g.host_code == "shop")
            .expect("shop group");
        assert_eq!(shop.to_block, 2);
        assert_eq!(shop.false_positive_to_block, 1);
        assert_eq!(report.samples.len(), 2);

        // Rolling the candidate back is the mirror image.
        let back = replay(&config, &candidate, &current, &log_only_sites, &rows);
        assert_eq!(back.transitions.get("block->log"), Some(&2));
        assert_eq!(back.groups.iter().map(|g| g.true_positive_unblocked).sum::<u64>(), 0);
    }

    #[test]
    fn replay_assumes_enforce_safe_for_rows_written_before_b05() {
        let config = log_only_config();
        let candidate =
            SemanticSitePolicy::compile(1, &[entry("*", "sql_injection", "enforce", 10_000)]).expect("compiles");
        let mut legacy = row("a", "shop", SemanticAction::Block, None);
        legacy.enforce_safe = None;
        let report = replay(
            &config,
            &SemanticSitePolicy::default(),
            &candidate,
            &HashSet::new(),
            &[legacy],
        );
        assert_eq!(report.approximated_rows, 1);
        assert_eq!(report.blocks_candidate, 1);
    }
}
