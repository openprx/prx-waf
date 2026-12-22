//! Signed CRS rule packs: install, review, approve, canary, promote, abort,
//! roll back and reload, without a restart (B03).
//!
//! # Flow
//!
//! 1. **Install** (`stage`): a pack arrives as an upload or from an approved
//!    source URL. Its manifest signature and file hashes are verified
//!    ([`manifest::verify`]), it is written to `<store_dir>/packs/<digest>/`,
//!    compiled in a staging CRS that serves nothing, and refused unless that
//!    compile is complete. The answer carries the diff against the pack in
//!    force. Nothing on the request path changes.
//! 2. **Approve**: the pack is verified and compiled again from disk and
//!    swapped in atomically: requests in flight finish on the old CRS, the
//!    next one runs the new. The operator overrides in force are applied to
//!    it first.
//! 3. **Canary** (optional, instead of approving at once): the pack runs for
//!    a share of requests, chosen by a hash of the request id, or for listed
//!    sites, with its own detection counters. **Promote** approves it;
//!    **abort** drops it.
//! 4. **Rollback** puts back the pack that was in force before the last
//!    approval, as one action. **Reload** compiles the pack in force again
//!    from disk (for the `[owasp] rules_dir` pack, the edited files).
//!
//! Any failure leaves the pack in force untouched. The pack in force and the
//! canary are pinned by digest in `<store_dir>/state.json` and restored, after
//! verification, when the process starts.

pub mod archive;
pub mod diff;
pub mod live;
pub mod manifest;

use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tracing::{error, info, warn};
use waf_common::config::OwaspConfig;
use waf_common::rule_packs::{ApprovedSource, RulePacksConfig};

use self::archive::PackFiles;
use self::diff::{Fingerprints, PackCounts, PackDiff};
use self::live::CanarySplit;
use self::manifest::{TrustedKey, VerifiedPack};
use crate::audit_log::AuditLogSink;
use crate::checks::{OWASPCheck, RulePackStatus};
use crate::engine::WafEngine;
use crate::rules::cluster_policy::SyncedRulePack;

/// The state file in the store directory.
const STATE_FILE: &str = "state.json";
/// The directory of installed packs in the store directory.
const PACKS_DIR: &str = "packs";
/// History events kept in the state file.
const MAX_HISTORY: usize = 200;
/// How long a source fetch may take.
const FETCH_TIMEOUT: Duration = Duration::from_secs(60);

/// Why a rule pack operation was refused or failed. The pack in force is
/// unchanged in every case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackError {
    /// The archive or directory could not be read.
    Archive(String),
    /// `pack.toml` is missing, malformed or incomplete.
    Manifest(String),
    /// Unsigned, or not signed by a trusted key.
    Signature(String),
    /// A listed file is missing or does not match its SHA-256.
    Hash(String),
    /// The staging compile is not complete.
    Compile(String),
    /// No such pack, source or canary.
    NotFound(String),
    /// The request conflicts with the current state.
    Conflict(String),
    /// A value in the request is invalid.
    Invalid(String),
    /// A configuration problem.
    Config(String),
    /// Fetching from a source failed.
    Fetch(String),
    /// The store could not be read or written.
    Io(String),
}

impl fmt::Display for PackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (what, msg) = match self {
            Self::Archive(m) => ("unreadable pack", m),
            Self::Manifest(m) => ("invalid manifest", m),
            Self::Signature(m) => ("signature refused", m),
            Self::Hash(m) => ("file hash mismatch", m),
            Self::Compile(m) => ("staging compile failed", m),
            Self::NotFound(m) => ("not found", m),
            Self::Conflict(m) => ("conflict", m),
            Self::Invalid(m) => ("invalid request", m),
            Self::Config(m) => ("configuration", m),
            Self::Fetch(m) => ("fetch failed", m),
            Self::Io(m) => ("store", m),
        };
        write!(f, "{what}: {msg}")
    }
}

impl std::error::Error for PackError {}

/// Where an installed pack stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackState {
    /// Installed and verified, waiting for approval.
    Pending,
    /// Approved at least once.
    Approved,
}

/// One installed pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackRecord {
    pub digest: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub upstream: Option<String>,
    /// Id of the trusted key that signed it; `None` under `allow_unsigned`.
    #[serde(default)]
    pub signer: Option<String>,
    pub installed_at: i64,
    pub installed_by: String,
    /// `upload`, `source:<name>` or `cluster`.
    pub origin: String,
    pub state: PackState,
    pub request_rules: usize,
    pub response_rules: usize,
}

/// The canary in force.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryRecord {
    pub digest: String,
    pub split: CanarySplit,
    pub started_at: i64,
    pub started_by: String,
}

/// One recorded action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEvent {
    pub at: i64,
    pub actor: String,
    pub action: String,
    #[serde(default)]
    pub digest: Option<String>,
    #[serde(default)]
    pub detail: String,
}

/// What `state.json` holds.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct StoreState {
    /// The installed pack in force; `None`: the `[owasp] rules_dir` pack.
    #[serde(default)]
    active: Option<String>,
    /// What was in force before each approval, most recent last.
    #[serde(default)]
    rollback: Vec<Option<String>>,
    #[serde(default)]
    canary: Option<CanaryRecord>,
    #[serde(default)]
    packs: Vec<PackRecord>,
    /// Sources added through the admin API.
    #[serde(default)]
    sources: Vec<ApprovedSource>,
    #[serde(default)]
    history: Vec<HistoryEvent>,
}

/// What an install found.
#[derive(Debug, Clone, Serialize)]
pub struct StageReport {
    pub pack: PackRecord,
    pub diff: PackDiff,
    /// Archive files the manifest does not list; not installed.
    pub ignored: Vec<String>,
    /// Set when the pack was accepted under `allow_unsigned`.
    pub unsigned_reason: Option<String>,
    /// The same pack was installed before.
    pub already_installed: bool,
}

/// The outcome of an approve, promote, abort, rollback or reload.
#[derive(Debug, Clone, Serialize)]
pub struct ActionReport {
    pub action: &'static str,
    /// The pack in force afterwards (`None`: the `[owasp] rules_dir` pack).
    pub active: Option<String>,
    /// The pack in force before.
    pub previous: Option<String>,
    /// The canary afterwards.
    pub canary: Option<String>,
}

/// One pack the request path runs, with its counters.
#[derive(Debug, Clone, Serialize)]
pub struct RunningPack {
    /// `None` when nothing is loaded.
    pub digest: Option<String>,
    /// `installed` or `config`.
    pub origin: &'static str,
    pub name: Option<String>,
    pub version: Option<String>,
    pub request_rules: usize,
    pub response_rules: usize,
    pub evaluations: u64,
    pub detections: u64,
    pub response_evaluations: u64,
    pub response_detections: u64,
}

/// One approved source.
#[derive(Debug, Clone, Serialize)]
pub struct SourceView {
    pub name: String,
    pub url: String,
    /// From the configuration file (not removable through the API).
    pub configured: bool,
}

/// Everything the admin API shows about rule packs.
#[derive(Debug, Clone, Serialize)]
pub struct RulePacksView {
    pub active: RunningPack,
    pub canary: Option<(RunningPack, CanarySplit)>,
    pub packs: Vec<PackRecord>,
    /// What a rollback would put back (`Some(None)`: the `[owasp] rules_dir` pack).
    pub rollback_to: Option<Option<String>>,
    pub sources: Vec<SourceView>,
    pub trusted_keys: Vec<String>,
    pub allow_unsigned: bool,
    pub keep: usize,
    /// Most recent first, at most 50.
    pub history: Vec<HistoryEvent>,
}

/// Installs, verifies and switches CRS rule packs; one per process.
pub struct RulePackManager {
    config: RulePacksConfig,
    store_dir: PathBuf,
    trusted: Vec<TrustedKey>,
    state: tokio::sync::Mutex<StoreState>,
}

impl fmt::Debug for RulePackManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RulePackManager")
            .field("store_dir", &self.store_dir)
            .field("trusted", &self.trusted)
            .finish_non_exhaustive()
    }
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn hex_of(digest: &str) -> &str {
    digest.strip_prefix("sha256:").unwrap_or(digest)
}

// The state lock is held across each operation on purpose: it serialises
// installs, switches and the store's state file.
#[allow(clippy::significant_drop_tightening)]
impl RulePackManager {
    /// Open the store `config.store_dir` names; `Ok(None)` when it is unset.
    ///
    /// # Errors
    ///
    /// [`PackError::Config`] for an invalid key, [`PackError::Io`] when the
    /// store cannot be created or its state file cannot be read.
    pub fn open(config: &RulePacksConfig) -> Result<Option<Self>, PackError> {
        let Some(store_dir) = config.store_dir.clone() else {
            return Ok(None);
        };
        let trusted = config
            .trusted_keys
            .iter()
            .map(|k| TrustedKey::from_hex(k))
            .collect::<Result<Vec<_>, _>>()?;
        std::fs::create_dir_all(store_dir.join(PACKS_DIR))
            .map_err(|e| PackError::Io(format!("cannot create {}: {e}", store_dir.display())))?;
        let path = store_dir.join(STATE_FILE);
        let state = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| PackError::Io(format!("{} does not parse: {e}", path.display())))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => StoreState::default(),
            Err(e) => return Err(PackError::Io(format!("cannot read {}: {e}", path.display()))),
        };
        if trusted.is_empty() && !config.allow_unsigned {
            warn!("[rule_packs] has no trusted_keys: every pack will be refused until a key is configured");
        }
        if config.allow_unsigned {
            warn!(
                "[rule_packs] allow_unsigned = true: packs without a trusted signature are accepted (development only)"
            );
        }
        Ok(Some(Self {
            config: config.clone(),
            store_dir,
            trusted,
            state: tokio::sync::Mutex::new(state),
        }))
    }

    /// The store directory.
    #[must_use]
    pub fn store_dir(&self) -> &Path {
        &self.store_dir
    }

    fn pack_dir(&self, digest: &str) -> PathBuf {
        self.store_dir.join(PACKS_DIR).join(hex_of(digest))
    }

    /// Put the pinned pack and canary back in force after a start. A pinned
    /// pack that no longer verifies or compiles is logged at ERROR and the
    /// `[owasp] rules_dir` pack the engine started with stays in force.
    pub async fn restore(&self, engine: &WafEngine) {
        let mut state = self.state.lock().await;
        if let Some(digest) = state.active.clone() {
            match self.load_installed(engine, &digest).await {
                Ok(check) => {
                    engine.activate_crs(check);
                    info!(digest = %digest, "Restored the pinned CRS rule pack");
                }
                Err(e) => {
                    error!(
                        digest = %digest,
                        "The pinned CRS rule pack cannot be restored ({e}); the [owasp] rules_dir pack stays in force"
                    );
                    state.active = None;
                    push_history(&mut state, "system", "restore_failed", Some(digest), e.to_string());
                }
            }
        }
        if let Some(canary) = state.canary.clone() {
            match self.load_installed(engine, &canary.digest).await {
                Ok(check) => engine.set_crs_canary(Some((check, canary.split.clone()))),
                Err(e) => {
                    error!(digest = %canary.digest, "The canary rule pack cannot be restored ({e}); canary dropped");
                    state.canary = None;
                }
            }
        }
        if let Err(e) = self.persist(&state) {
            error!("{e}");
        }
    }

    /// Verify, store and compile a pack from archive bytes; nothing changes
    /// on the request path.
    ///
    /// # Errors
    ///
    /// The [`PackError`] of the first check that failed.
    pub async fn stage_archive(
        &self,
        engine: &WafEngine,
        bytes: &[u8],
        origin: &str,
        actor: &str,
    ) -> Result<StageReport, PackError> {
        let files = archive::read_archive(bytes, self.config.max_pack_bytes)?;
        self.stage_files(engine, files, origin, actor).await
    }

    /// Fetch a pack from the approved source `name` and stage it.
    ///
    /// # Errors
    ///
    /// [`PackError::NotFound`] for an unknown source, [`PackError::Fetch`],
    /// or what staging refuses.
    pub async fn stage_source(&self, engine: &WafEngine, name: &str, actor: &str) -> Result<StageReport, PackError> {
        let url = self
            .sources()
            .await
            .into_iter()
            .find(|s| s.name == name)
            .map(|s| s.url)
            .ok_or_else(|| PackError::NotFound(format!("no approved source named {name:?}")))?;
        let bytes = fetch(&url, self.config.max_pack_bytes).await?;
        self.stage_archive(engine, &bytes, &format!("source:{name}"), actor)
            .await
    }

    /// Fetch a pack from `url`, which must be an approved source's URL.
    ///
    /// # Errors
    ///
    /// [`PackError::Invalid`] for a URL no source approves, else as
    /// [`Self::stage_source`].
    pub async fn stage_url(&self, engine: &WafEngine, url: &str, actor: &str) -> Result<StageReport, PackError> {
        let source = self.sources().await.into_iter().find(|s| s.url == url).ok_or_else(|| {
            PackError::Invalid(format!(
                "{url} is not an approved source URL; add it first (sources add) or list it in \
                     [[rule_packs.sources]]"
            ))
        })?;
        self.stage_source(engine, &source.name, actor).await
    }

    async fn stage_files(
        &self,
        engine: &WafEngine,
        files: PackFiles,
        origin: &str,
        actor: &str,
    ) -> Result<StageReport, PackError> {
        let verified = manifest::verify(&files, &self.trusted, self.config.allow_unsigned)?;
        if let Some(reason) = &verified.unsigned_reason {
            warn!(
                digest = %verified.digest,
                "Installing a rule pack without a trusted signature under allow_unsigned: {reason}"
            );
        }
        let mut state = self.state.lock().await;
        let existing = state.packs.iter().find(|p| p.digest == verified.digest).cloned();
        let dir = self.pack_dir(&verified.digest);
        if existing.is_none() || !dir.is_dir() {
            write_pack(&self.store_dir, &dir, &verified.files)?;
        }
        let check = match compile_installed(engine.crs_builder(), dir.clone(), verified.digest.clone()).await {
            Ok(check) => check,
            Err(e) => {
                if existing.is_none() {
                    remove_dir(&dir);
                }
                push_history(
                    &mut state,
                    actor,
                    "install_refused",
                    Some(verified.digest.clone()),
                    e.to_string(),
                );
                self.persist(&state)?;
                return Err(e);
            }
        };
        let candidate_counts = counts_of(&check);
        let current = engine.crs_active();
        let current_counts = counts_of(&current.check);
        let current_prints = current
            .check
            .pack()
            .path
            .as_deref()
            .and_then(|p| archive::read_directory(p, u64::MAX).ok())
            .map(|f| Fingerprints::of(&f))
            .unwrap_or_default();
        let diff = diff::diff(
            &current_prints,
            &Fingerprints::of(&verified.files),
            (current_counts, candidate_counts),
        );
        let already_installed = existing.is_some();
        let record = existing.unwrap_or_else(|| record_of(&verified, &check, actor, origin));
        if !already_installed {
            state.packs.push(record.clone());
        }
        push_history(
            &mut state,
            actor,
            "install",
            Some(record.digest.clone()),
            format!(
                "{} {} from {origin}: +{} -{} ~{} rules",
                record.name, record.version, diff.added_count, diff.removed_count, diff.changed_count
            ),
        );
        self.prune(&mut state);
        self.persist(&state)?;
        info!(
            digest = %record.digest,
            name = %record.name,
            version = %record.version,
            actor,
            "Rule pack installed and waiting for approval"
        );
        Ok(StageReport {
            pack: record,
            diff,
            ignored: verified.ignored,
            unsigned_reason: verified.unsigned_reason,
            already_installed,
        })
    }

    /// The diff of an installed pack against the pack in force.
    ///
    /// # Errors
    ///
    /// [`PackError::NotFound`] for an unknown digest, [`PackError::Archive`]
    /// when its files cannot be read.
    pub async fn diff_of(&self, engine: &WafEngine, digest: &str) -> Result<(PackRecord, PackDiff), PackError> {
        let record = self
            .state
            .lock()
            .await
            .packs
            .iter()
            .find(|p| p.digest == digest)
            .cloned()
            .ok_or_else(|| PackError::NotFound(format!("no installed pack {digest}")))?;
        let files = archive::read_directory(&self.pack_dir(digest), u64::MAX)?;
        let current = engine.crs_active();
        let current_prints = current
            .check
            .pack()
            .path
            .as_deref()
            .and_then(|p| archive::read_directory(p, u64::MAX).ok())
            .map(|f| Fingerprints::of(&f))
            .unwrap_or_default();
        let candidate = PackCounts {
            request_rules: record.request_rules,
            response_rules: record.response_rules,
            rejected: 0,
        };
        let diff = diff::diff(
            &current_prints,
            &Fingerprints::of(&files),
            (counts_of(&current.check), candidate),
        );
        Ok((record, diff))
    }

    /// Put an installed pack in force.
    ///
    /// # Errors
    ///
    /// [`PackError::NotFound`], [`PackError::Conflict`] when it is already in
    /// force, or what verification and the compile refuse.
    pub async fn approve(&self, engine: &WafEngine, digest: &str, actor: &str) -> Result<ActionReport, PackError> {
        let mut state = self.state.lock().await;
        self.approve_locked(engine, &mut state, digest, actor, "approve").await
    }

    async fn approve_locked(
        &self,
        engine: &WafEngine,
        state: &mut StoreState,
        digest: &str,
        actor: &str,
        action: &'static str,
    ) -> Result<ActionReport, PackError> {
        if !state.packs.iter().any(|p| p.digest == digest) {
            return Err(PackError::NotFound(format!("no installed pack {digest}")));
        }
        if state.active.as_deref() == Some(digest) {
            return Err(PackError::Conflict(format!("{digest} is already in force")));
        }
        let check = self.load_installed(engine, digest).await?;
        let mut next = state.clone();
        let previous = next.active.replace(digest.to_owned());
        next.rollback.push(previous.clone());
        let overflow = next.rollback.len().saturating_sub(self.config.keep);
        next.rollback.drain(..overflow);
        if let Some(record) = next.packs.iter_mut().find(|p| p.digest == digest) {
            record.state = PackState::Approved;
        }
        let clear_canary = next.canary.as_ref().is_some_and(|c| c.digest == digest);
        if clear_canary {
            next.canary = None;
        }
        push_history(
            &mut next,
            actor,
            action,
            Some(digest.to_owned()),
            format!("replaced {}", label(previous.as_deref())),
        );
        // Write-ahead durability: persist and fsync BEFORE swapping live engine state.
        // If persistence fails, keep the previous active pack intact and fail closed.
        self.persist(&next)?;
        *state = next;
        engine.activate_crs(check);
        if clear_canary {
            engine.set_crs_canary(None);
        }
        self.prune(state);
        info!(digest, actor, previous = %label(previous.as_deref()), "CRS rule pack {action}d: now in force");
        Ok(ActionReport {
            action,
            active: state.active.clone(),
            previous,
            canary: state.canary.as_ref().map(|c| c.digest.clone()),
        })
    }

    /// Run an installed pack on the requests `split` selects.
    ///
    /// # Errors
    ///
    /// [`PackError::Invalid`] for an invalid split, [`PackError::NotFound`],
    /// [`PackError::Conflict`] when the pack is in force, or what
    /// verification and the compile refuse.
    pub async fn start_canary(
        &self,
        engine: &WafEngine,
        digest: &str,
        split: CanarySplit,
        actor: &str,
    ) -> Result<ActionReport, PackError> {
        split.validate().map_err(PackError::Invalid)?;
        let mut state = self.state.lock().await;
        if !state.packs.iter().any(|p| p.digest == digest) {
            return Err(PackError::NotFound(format!("no installed pack {digest}")));
        }
        if state.active.as_deref() == Some(digest) {
            return Err(PackError::Conflict(format!("{digest} is already in force")));
        }
        let check = self.load_installed(engine, digest).await?;
        let detail = format!("{}% of requests, sites [{}]", split.percent, split.sites.join(", "));
        let mut next = state.clone();
        next.canary = Some(CanaryRecord {
            digest: digest.to_owned(),
            split: split.clone(),
            started_at: now(),
            started_by: actor.to_owned(),
        });
        push_history(&mut next, actor, "canary", Some(digest.to_owned()), detail);
        // Persist before swapping live canary so restarts agree with reported state.
        self.persist(&next)?;
        *state = next;
        engine.set_crs_canary(Some((check, split)));
        info!(digest, actor, "CRS rule pack canary started");
        Ok(ActionReport {
            action: "canary",
            active: state.active.clone(),
            previous: state.active.clone(),
            canary: Some(digest.to_owned()),
        })
    }

    /// Put the canary in force.
    ///
    /// # Errors
    ///
    /// [`PackError::NotFound`] without a canary, else as [`Self::approve`].
    pub async fn promote(&self, engine: &WafEngine, actor: &str) -> Result<ActionReport, PackError> {
        let mut state = self.state.lock().await;
        let digest = state
            .canary
            .as_ref()
            .map(|c| c.digest.clone())
            .ok_or_else(|| PackError::NotFound("no canary is running".to_owned()))?;
        self.approve_locked(engine, &mut state, &digest, actor, "promote").await
    }

    /// Stop the canary.
    ///
    /// # Errors
    ///
    /// [`PackError::NotFound`] without a canary.
    pub async fn abort(&self, engine: &WafEngine, actor: &str) -> Result<ActionReport, PackError> {
        let mut state = self.state.lock().await;
        let mut next = state.clone();
        let canary = next
            .canary
            .take()
            .ok_or_else(|| PackError::NotFound("no canary is running".to_owned()))?;
        push_history(&mut next, actor, "abort", Some(canary.digest.clone()), String::new());
        self.persist(&next)?;
        *state = next;
        engine.set_crs_canary(None);
        info!(digest = %canary.digest, actor, "CRS rule pack canary aborted");
        Ok(ActionReport {
            action: "abort",
            active: state.active.clone(),
            previous: state.active.clone(),
            canary: None,
        })
    }

    /// Put back the pack in force before the last approval.
    ///
    /// # Errors
    ///
    /// [`PackError::Conflict`] when there is nothing to roll back to, or what
    /// verification and the compile refuse (the pack in force stays).
    pub async fn rollback(&self, engine: &WafEngine, actor: &str) -> Result<ActionReport, PackError> {
        let mut state = self.state.lock().await;
        let Some(target) = state.rollback.last().cloned() else {
            return Err(PackError::Conflict("no earlier pack to roll back to".to_owned()));
        };
        let check = match &target {
            Some(digest) => self.load_installed(engine, digest).await?,
            None => compile_base(engine.crs_builder()).await?,
        };
        let mut next = state.clone();
        next.rollback.pop();
        let previous = std::mem::replace(&mut next.active, target.clone());
        push_history(
            &mut next,
            actor,
            "rollback",
            target.clone(),
            format!("from {} to {}", label(previous.as_deref()), label(target.as_deref())),
        );
        self.persist(&next)?;
        *state = next;
        engine.activate_crs(check);
        warn!(actor, to = %label(target.as_deref()), from = %label(previous.as_deref()), "CRS rule pack rolled back");
        Ok(ActionReport {
            action: "rollback",
            active: target,
            previous,
            canary: state.canary.as_ref().map(|c| c.digest.clone()),
        })
    }

    /// Compile the pack in force again from disk and swap it in.
    ///
    /// # Errors
    ///
    /// What verification and the compile refuse (the pack in force stays).
    pub async fn reload(&self, engine: &WafEngine, actor: &str) -> Result<ActionReport, PackError> {
        let mut state = self.state.lock().await;
        let active = state.active.clone();
        let check = match &active {
            Some(digest) => self.load_installed(engine, digest).await?,
            None => compile_base(engine.crs_builder()).await?,
        };
        let digest = check.pack().digest.clone();
        let mut next = state.clone();
        push_history(
            &mut next,
            actor,
            "reload",
            active.clone(),
            format!(
                "{} recompiled ({})",
                label(active.as_deref()),
                digest.as_deref().unwrap_or("-")
            ),
        );
        self.persist(&next)?;
        *state = next;
        engine.activate_crs(check);
        Ok(ActionReport {
            action: "reload",
            active: active.clone(),
            previous: active,
            canary: state.canary.as_ref().map(|c| c.digest.clone()),
        })
    }

    /// Every approved source: the configured ones, then those added through
    /// the API.
    pub async fn sources(&self) -> Vec<ApprovedSource> {
        let state = self.state.lock().await;
        self.config
            .sources
            .iter()
            .chain(state.sources.iter())
            .cloned()
            .collect()
    }

    /// Approve a source URL.
    ///
    /// # Errors
    ///
    /// [`PackError::Invalid`] for an invalid name or URL,
    /// [`PackError::Conflict`] for a name in use or too many sources.
    pub async fn add_source(&self, source: ApprovedSource, actor: &str) -> Result<(), PackError> {
        source.validate().map_err(PackError::Invalid)?;
        let mut state = self.state.lock().await;
        let taken = self
            .config
            .sources
            .iter()
            .chain(state.sources.iter())
            .any(|s| s.name == source.name);
        if taken {
            return Err(PackError::Conflict(format!("a source named {:?} exists", source.name)));
        }
        if self.config.sources.len().saturating_add(state.sources.len()) >= waf_common::rule_packs::MAX_SOURCES {
            return Err(PackError::Conflict("too many sources".to_owned()));
        }
        push_history(
            &mut state,
            actor,
            "source_add",
            None,
            format!("{} {}", source.name, source.url),
        );
        state.sources.push(source);
        self.persist(&state)
    }

    /// Withdraw a source added through the API.
    ///
    /// # Errors
    ///
    /// [`PackError::Conflict`] for a configured source,
    /// [`PackError::NotFound`] for an unknown one.
    pub async fn remove_source(&self, name: &str, actor: &str) -> Result<(), PackError> {
        if self.config.sources.iter().any(|s| s.name == name) {
            return Err(PackError::Conflict(format!(
                "{name:?} is configured in [[rule_packs.sources]]; remove it from the configuration file"
            )));
        }
        let mut state = self.state.lock().await;
        let before = state.sources.len();
        state.sources.retain(|s| s.name != name);
        if state.sources.len() == before {
            return Err(PackError::NotFound(format!("no source named {name:?}")));
        }
        push_history(&mut state, actor, "source_remove", None, name.to_owned());
        self.persist(&state)
    }

    /// The state for the admin API.
    pub async fn view(&self, engine: &WafEngine) -> RulePacksView {
        let state = self.state.lock().await;
        let running = |slot: &live::CrsSlot, installed: bool| {
            let record = slot
                .digest
                .as_deref()
                .and_then(|d| state.packs.iter().find(|p| p.digest == d));
            let manifest = slot.check.pack().manifest.as_ref();
            let (evaluations, detections) = slot.counters();
            let (response_evaluations, response_detections) = slot.response_counters();
            RunningPack {
                digest: slot.digest.clone(),
                origin: if installed { "installed" } else { "config" },
                name: record
                    .map(|r| r.name.clone())
                    .or_else(|| manifest.map(|m| m.name.clone())),
                version: record
                    .map(|r| r.version.clone())
                    .or_else(|| manifest.and_then(|m| m.version.clone())),
                request_rules: slot.check.request_rule_count(),
                response_rules: slot.check.response_rule_count(),
                evaluations,
                detections,
                response_evaluations,
                response_detections,
            }
        };
        let active = engine.crs_active();
        let canary = engine.crs_canary().map(|c| (running(&c.slot, true), c.split.clone()));
        let sources = self
            .config
            .sources
            .iter()
            .map(|s| (s, true))
            .chain(state.sources.iter().map(|s| (s, false)))
            .map(|(s, configured)| SourceView {
                name: s.name.clone(),
                url: s.url.clone(),
                configured,
            })
            .collect();
        RulePacksView {
            active: running(&active, state.active.is_some()),
            canary,
            packs: state.packs.iter().rev().cloned().collect(),
            rollback_to: state.rollback.last().cloned(),
            sources,
            trusted_keys: self.trusted.iter().map(|k| k.id.clone()).collect(),
            allow_unsigned: self.config.allow_unsigned,
            keep: self.config.keep,
            history: state.history.iter().rev().take(50).cloned().collect(),
        }
    }

    /// The pack in force and the canary as the cluster carries them: the
    /// files of each, so a worker verifies the signature itself.
    ///
    /// # Errors
    ///
    /// [`PackError::Archive`] when an installed pack cannot be read.
    pub async fn cluster_state(&self) -> Result<(SyncedRulePack, Option<SyncedRulePack>), PackError> {
        let state = self.state.lock().await;
        let active = match &state.active {
            Some(digest) => SyncedRulePack {
                digest: Some(digest.clone()),
                files: archive::read_directory(&self.pack_dir(digest), u64::MAX)?,
                split: None,
            },
            None => SyncedRulePack::default(),
        };
        let canary = match &state.canary {
            Some(c) => Some(SyncedRulePack {
                digest: Some(c.digest.clone()),
                files: archive::read_directory(&self.pack_dir(&c.digest), u64::MAX)?,
                split: Some(c.split.clone()),
            }),
            None => None,
        };
        Ok((active, canary))
    }

    /// Adopt the Main's pack in force and canary (worker side). Each pack is
    /// verified with this node's own trusted keys before it is installed; a
    /// refused pack is logged and this node keeps what it runs.
    pub async fn apply_synced(&self, engine: &WafEngine, active: SyncedRulePack, canary: Option<SyncedRulePack>) {
        let mut state = self.state.lock().await;
        let mut next_state = state.clone();
        let mut changed = false;
        let mut pending_active: Option<OWASPCheck> = None;
        let mut pending_canary: Option<Option<(OWASPCheck, CanarySplit)>> = None;

        if next_state.active != active.digest {
            let outcome = match &active.digest {
                Some(digest) => self.install_synced(engine, &mut next_state, digest, active.files).await,
                None => compile_base(engine.crs_builder()).await,
            };
            match outcome {
                Ok(check) => {
                    let previous = std::mem::replace(&mut next_state.active, active.digest.clone());
                    next_state.rollback.push(previous);
                    let overflow = next_state.rollback.len().saturating_sub(self.config.keep);
                    next_state.rollback.drain(..overflow);
                    push_history(
                        &mut next_state,
                        "cluster",
                        "approve",
                        active.digest.clone(),
                        "from the cluster Main".to_owned(),
                    );
                    pending_active = Some(check);
                    changed = true;
                }
                Err(e) => error!(
                    digest = %label(active.digest.as_deref()),
                    "Refused the cluster Main's CRS rule pack ({e}); this node keeps {}",
                    label(next_state.active.as_deref())
                ),
            }
        }
        let wanted = canary.as_ref().and_then(|c| c.digest.clone());
        let running = next_state.canary.as_ref().map(|c| c.digest.clone());
        let split_changed =
            canary.as_ref().and_then(|c| c.split.as_ref()) != next_state.canary.as_ref().map(|c| &c.split);
        if wanted != running || (wanted.is_some() && split_changed) {
            if let Some(SyncedRulePack {
                digest: Some(digest),
                files,
                split: Some(split),
            }) = canary
            {
                match self.install_synced(engine, &mut next_state, &digest, files).await {
                    Ok(check) => {
                        next_state.canary = Some(CanaryRecord {
                            digest: digest.clone(),
                            split: split.clone(),
                            started_at: now(),
                            started_by: "cluster".to_owned(),
                        });
                        pending_canary = Some(Some((check, split)));
                        changed = true;
                    }
                    Err(e) => error!(digest = %digest, "Refused the cluster Main's canary rule pack ({e})"),
                }
            } else {
                next_state.canary = None;
                pending_canary = Some(None);
                changed = true;
            }
        }
        if changed {
            self.prune(&mut next_state);
            // Persist and fsync store state BEFORE swapping live in-memory packs so a
            // disk failure never leaves runtime state ahead of durable state.
            if let Err(e) = self.persist(&next_state) {
                error!(
                    "Failed to persist synced rule pack state before activation ({e}); keeping previous active pack"
                );
                return;
            }
            *state = next_state;
            if let Some(check) = pending_active {
                engine.activate_crs(check);
                info!(digest = %label(state.active.as_deref()), "Adopted the cluster Main's CRS rule pack");
            }
            if let Some(canary_swap) = pending_canary {
                engine.set_crs_canary(canary_swap);
            }
        }
    }

    async fn install_synced(
        &self,
        engine: &WafEngine,
        state: &mut StoreState,
        digest: &str,
        files: PackFiles,
    ) -> Result<OWASPCheck, PackError> {
        let verified = manifest::verify(&files, &self.trusted, self.config.allow_unsigned)?;
        if verified.digest != digest {
            return Err(PackError::Hash(format!(
                "the files carried hash to {}, not the announced {digest}",
                verified.digest
            )));
        }
        let dir = self.pack_dir(digest);
        if !dir.is_dir() {
            write_pack(&self.store_dir, &dir, &verified.files)?;
        }
        let check = compile_installed(engine.crs_builder(), dir, digest.to_owned()).await?;
        if !state.packs.iter().any(|p| p.digest == digest) {
            let mut record = record_of(&verified, &check, "cluster", "cluster");
            record.state = PackState::Approved;
            state.packs.push(record);
        }
        Ok(check)
    }

    /// Verify an installed pack again (signature with the keys trusted now,
    /// and every hash) and compile it.
    async fn load_installed(&self, engine: &WafEngine, digest: &str) -> Result<OWASPCheck, PackError> {
        let dir = self.pack_dir(digest);
        let files = archive::read_directory(&dir, self.config.max_pack_bytes)?;
        let verified = manifest::verify(&files, &self.trusted, self.config.allow_unsigned)?;
        if verified.digest != digest {
            return Err(PackError::Hash(format!(
                "the installed files of {digest} now hash to {}",
                verified.digest
            )));
        }
        compile_installed(engine.crs_builder(), dir, digest.to_owned()).await
    }

    /// Drop installed packs beyond `keep`, never the one in force, the
    /// canary, one a rollback can reach, or one waiting for approval.
    fn prune(&self, state: &mut StoreState) {
        let mut protected: BTreeSet<String> = BTreeSet::new();
        protected.extend(state.active.clone());
        protected.extend(state.canary.as_ref().map(|c| c.digest.clone()));
        protected.extend(state.rollback.iter().flatten().cloned());
        protected.extend(
            state
                .packs
                .iter()
                .filter(|p| p.state == PackState::Pending)
                .map(|p| p.digest.clone()),
        );
        let mut kept = 0usize;
        let mut remove = Vec::new();
        for record in state.packs.iter().rev() {
            if protected.contains(&record.digest) {
                continue;
            }
            if kept < self.config.keep {
                kept = kept.saturating_add(1);
            } else {
                remove.push(record.digest.clone());
            }
        }
        for digest in &remove {
            remove_dir(&self.pack_dir(digest));
        }
        state.packs.retain(|p| !remove.contains(&p.digest));
    }

    /// Record a change already in force. A failed write does not undo it: it
    /// is logged, and the change is lost only at the next restart.
    fn persist(&self, state: &StoreState) -> Result<(), PackError> {
        use std::io::Write as _;
        let path = self.store_dir.join(STATE_FILE);
        let tmp = self.store_dir.join(format!("{STATE_FILE}.tmp"));
        let bytes =
            serde_json::to_vec_pretty(state).map_err(|e| PackError::Io(format!("cannot encode the state: {e}")))?;
        let mut file =
            std::fs::File::create(&tmp).map_err(|e| PackError::Io(format!("cannot create {}: {e}", tmp.display())))?;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|e| PackError::Io(format!("cannot sync {}: {e}", tmp.display())))?;
        drop(file);
        std::fs::rename(&tmp, &path).map_err(|e| PackError::Io(format!("cannot write {}: {e}", path.display())))?;
        if let Ok(dir) = std::fs::File::open(&self.store_dir) {
            let _ = dir.sync_all();
        }
        Ok(())
    }
}

fn label(digest: Option<&str>) -> String {
    digest.map_or_else(|| "the [owasp] rules_dir pack".to_owned(), str::to_owned)
}

fn push_history(state: &mut StoreState, actor: &str, action: &str, digest: Option<String>, detail: String) {
    state.history.push(HistoryEvent {
        at: now(),
        actor: actor.to_owned(),
        action: action.to_owned(),
        digest,
        detail,
    });
    let overflow = state.history.len().saturating_sub(MAX_HISTORY);
    state.history.drain(..overflow);
}

const fn counts_of(check: &OWASPCheck) -> PackCounts {
    PackCounts {
        request_rules: check.request_rule_count(),
        response_rules: check.response_rule_count(),
        rejected: check.load_summary().rejected.len(),
    }
}

fn record_of(verified: &VerifiedPack, check: &OWASPCheck, actor: &str, origin: &str) -> PackRecord {
    PackRecord {
        digest: verified.digest.clone(),
        name: verified.manifest.name.clone(),
        version: verified.manifest.version.clone().unwrap_or_default(),
        upstream: verified.manifest.upstream.clone(),
        signer: verified.signer.clone(),
        installed_at: now(),
        installed_by: actor.to_owned(),
        origin: origin.to_owned(),
        state: PackState::Pending,
        request_rules: check.request_rule_count(),
        response_rules: check.response_rule_count(),
    }
}

/// Compile an installed pack off the async runtime and require it complete
/// and identical to what was verified.
async fn compile_installed(builder: CrsBuilder, dir: PathBuf, digest: String) -> Result<OWASPCheck, PackError> {
    let check = tokio::task::spawn_blocking(move || builder.build_dir(&dir))
        .await
        .map_err(|e| PackError::Compile(format!("the compile task failed: {e}")))?;
    let pack = check.pack();
    if pack.status != RulePackStatus::Complete {
        return Err(PackError::Compile(format!(
            "the pack compiles {}: {}",
            pack.status,
            pack.problems.join("; ")
        )));
    }
    if pack.digest.as_deref() != Some(digest.as_str()) {
        return Err(PackError::Hash(format!(
            "the compiled files hash to {}, not {digest}",
            pack.digest.as_deref().unwrap_or("-")
        )));
    }
    Ok(check)
}

/// Compile the `[owasp] rules_dir` pack (or the minimal pack it selects).
async fn compile_base(builder: CrsBuilder) -> Result<OWASPCheck, PackError> {
    let ready_when_degraded = builder.ready_when_degraded();
    let check = tokio::task::spawn_blocking(move || builder.build_base())
        .await
        .map_err(|e| PackError::Compile(format!("the compile task failed: {e}")))?;
    if !check.pack().is_ready(ready_when_degraded) {
        return Err(PackError::Compile(format!(
            "the [owasp] rules_dir pack compiles {}: {}",
            check.pack().status,
            check.pack().problems.join("; ")
        )));
    }
    Ok(check)
}

/// Write `files` to `dir` through a temporary directory renamed into place.
fn write_pack(store: &Path, dir: &Path, files: &PackFiles) -> Result<(), PackError> {
    let tmp = store
        .join(PACKS_DIR)
        .join(format!(".tmp-{}", uuid::Uuid::new_v4().simple()));
    let io = |e: std::io::Error| PackError::Io(format!("cannot write the pack to {}: {e}", dir.display()));
    let result = (|| {
        std::fs::create_dir_all(&tmp)?;
        for (name, bytes) in files {
            let path = tmp.join(name);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(path, bytes)?;
        }
        if dir.exists() {
            std::fs::remove_dir_all(dir)?;
        }
        std::fs::rename(&tmp, dir)
    })();
    if result.is_err() {
        remove_dir(&tmp);
    }
    result.map_err(io)
}

fn remove_dir(dir: &Path) {
    if let Err(e) = std::fs::remove_dir_all(dir)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        warn!("cannot remove {}: {e}", dir.display());
    }
}

/// GET `url` with no redirect, a timeout, and at most `max_bytes`.
async fn fetch(url: &str, max_bytes: u64) -> Result<Vec<u8>, PackError> {
    waf_common::rule_packs::validate_source_url(url).map_err(PackError::Invalid)?;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(FETCH_TIMEOUT)
        .build()
        .map_err(|e| PackError::Fetch(format!("cannot build an HTTP client: {e}")))?;
    let mut response = client
        .get(url)
        .send()
        .await
        .map_err(|e| PackError::Fetch(format!("{url}: {e}")))?;
    if !response.status().is_success() {
        return Err(PackError::Fetch(format!("{url} answered {}", response.status())));
    }
    if response.content_length().is_some_and(|len| len > max_bytes) {
        return Err(PackError::Fetch(format!(
            "{url}: the pack is larger than {max_bytes} bytes"
        )));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| PackError::Fetch(format!("{url}: {e}")))?
    {
        body.extend_from_slice(&chunk);
        if u64::try_from(body.len()).unwrap_or(u64::MAX) > max_bytes {
            return Err(PackError::Fetch(format!(
                "{url}: the pack is larger than {max_bytes} bytes"
            )));
        }
    }
    Ok(body)
}

/// Compiles a CRS pack the way the engine runs one: its scoring model, its
/// policy settings and its audit sink. Owned, so a blocking task can use it.
#[derive(Clone)]
pub struct CrsBuilder {
    owasp: OwaspConfig,
    audit: Option<Arc<AuditLogSink>>,
}

impl CrsBuilder {
    /// A builder for `owasp` writing rule hits to `audit`.
    #[must_use]
    pub const fn new(owasp: OwaspConfig, audit: Option<Arc<AuditLogSink>>) -> Self {
        Self { owasp, audit }
    }

    /// Compile the pack directory `dir`.
    #[must_use]
    pub fn build_dir(&self, dir: &Path) -> OWASPCheck {
        OWASPCheck::from_directory(dir)
            .with_config(&self.owasp)
            .with_audit_log(self.audit.clone())
    }

    /// Compile the pack `[owasp]` selects.
    #[must_use]
    pub fn build_base(&self) -> OWASPCheck {
        OWASPCheck::from_config(&self.owasp).with_audit_log(self.audit.clone())
    }

    /// Whether a degraded `[owasp]` pack may serve.
    #[must_use]
    pub const fn ready_when_degraded(&self) -> bool {
        self.owasp.ready_when_degraded
    }
}

/// Compile the `[owasp] rules_dir` pack again and put it in force, for a
/// process without a rule pack store.
///
/// # Errors
///
/// [`PackError::Compile`] when it does not compile ready (nothing changes).
pub async fn reload_base(engine: &WafEngine) -> Result<ActionReport, PackError> {
    let check = compile_base(engine.crs_builder()).await?;
    engine.activate_crs(check);
    Ok(ActionReport {
        action: "reload",
        active: None,
        previous: None,
        canary: None,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    /// A directory under the system temporary directory, removed on drop.
    pub struct TestDir(std::path::PathBuf);

    impl TestDir {
        pub fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("prx-waf-{tag}-{}", uuid::Uuid::new_v4().simple()));
            let _ = std::fs::create_dir_all(&dir);
            Self(dir)
        }

        pub fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}
