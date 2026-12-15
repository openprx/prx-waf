//! Identity and completeness of the loaded CRS rule pack (A10).
//!
//! The same binary and configuration used to compile 294 CRS rules from one
//! working directory and 3 from another, because the pack was looked up by a
//! relative path and a missing directory was quietly replaced by the minimal
//! embedded pack. The location is now resolved by the configuration
//! (`[owasp] rules_dir`), and this module says what was actually loaded:
//!
//! * a **digest** of the files that decide the pack's behaviour, so two
//!   processes, or a process and a certified build, can be compared;
//! * the **status** the readiness probe acts on — `complete`, `minimal`
//!   (selected explicitly), `degraded` or `missing` — with the reasons;
//! * the pack's own **manifest** (`pack.toml`), which states how many rules a
//!   complete copy declares and compiles, so a file that went missing is a
//!   degraded pack rather than a smaller one nobody notices.
//!
//! Rules this engine cannot evaluate (an unsupported field, operator,
//! transformation or chain) are a property of the engine version, are listed
//! in the load summary, and do not degrade the pack. Rules that fail for a
//! defect of the pack itself — an invalid value or a missing wordlist — and
//! sources that fail to parse do.

use std::fmt;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use sha2::{Digest, Sha256};
use tracing::{error, info, warn};

use super::{DATA_SUBDIR, LoadSummary, RejectCategory};

/// The manifest file of a rule pack directory.
pub const PACK_MANIFEST_FILE: &str = "pack.toml";

/// What a complete copy of a rule pack contains, from its `pack.toml`.
///
/// The counts are lower bounds: a pack an operator has added rules to is
/// still complete, one that lost a file is not.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackManifest {
    /// Name of the pack, for the operator.
    pub name: String,
    /// The upstream release the pack was converted from, if any.
    #[serde(default)]
    pub upstream: Option<String>,
    /// Rules the pack declares, at least.
    pub declared: usize,
    /// Request-phase rules this engine compiles from it, at least.
    pub request_rules: usize,
    /// Response-phase rules this engine compiles from it, at least.
    pub response_rules: usize,
    /// The pack's version. Required for a pack installed at runtime (B03).
    #[serde(default)]
    pub version: Option<String>,
    /// Every file of the pack with its SHA-256, covered by the pack's
    /// signature. Required for a pack installed at runtime (B03).
    #[serde(default)]
    pub files: Vec<ManifestFile>,
}

/// One file a manifest lists (B03).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestFile {
    /// `<name>.yaml` or `data/<name>`.
    pub path: String,
    /// SHA-256 of the file, 64 hex characters.
    pub sha256: String,
}

/// Whether the loaded pack is the one the configuration asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RulePackStatus {
    /// The configured directory loaded cleanly and meets its manifest.
    Complete,
    /// The minimal embedded pack, selected with `rule_pack = "minimal"`.
    Minimal,
    /// Loaded, but less than the configuration implies; see the problems.
    Degraded,
    /// No rule pack: the directory is not configured, cannot be read, or
    /// yields no enforceable rule. The CRS enforces nothing.
    Missing,
}

impl RulePackStatus {
    /// The spelling used in logs and in the admin API.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Minimal => "minimal",
            Self::Degraded => "degraded",
            Self::Missing => "missing",
        }
    }
}

impl fmt::Display for RulePackStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where the rules of an `OWASPCheck` came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RulePackSource {
    /// A rule pack directory.
    Directory,
    /// The minimal pack compiled into the binary.
    Minimal,
    /// A YAML string or a single file handed to the loader (tests, tools).
    Inline,
    /// No directory was configured.
    Unconfigured,
}

impl RulePackSource {
    /// The spelling used in logs and in the admin API.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Directory => "directory",
            Self::Minimal => "minimal",
            Self::Inline => "inline",
            Self::Unconfigured => "unconfigured",
        }
    }
}

/// The identity of the loaded rule pack.
#[derive(Debug, Clone)]
pub struct RulePackInfo {
    /// Where the rules came from.
    pub source: RulePackSource,
    /// The directory read, for a directory pack (also when it was missing).
    pub path: Option<PathBuf>,
    /// `sha256:<hex>` over the pack's rule files, wordlists and manifest, in
    /// path order; `None` when nothing was read.
    pub digest: Option<String>,
    /// Number of files the digest covers.
    pub files: usize,
    /// The pack's manifest, when it has a readable one.
    pub manifest: Option<PackManifest>,
    /// The verdict the readiness probe acts on.
    pub status: RulePackStatus,
    /// Why the status is not `complete`, one line each.
    pub problems: Vec<String>,
}

impl RulePackInfo {
    /// The pack of rules handed to the loader directly.
    pub(super) fn inline(summary: &LoadSummary, compiled: usize) -> Self {
        let problems = load_problems(summary);
        let status = if compiled == 0 {
            RulePackStatus::Missing
        } else if problems.is_empty() {
            RulePackStatus::Complete
        } else {
            RulePackStatus::Degraded
        };
        Self {
            source: RulePackSource::Inline,
            path: None,
            digest: None,
            files: 0,
            manifest: None,
            status,
            problems,
        }
    }

    /// The minimal embedded pack, selected explicitly.
    pub(super) fn minimal(yaml: &str) -> Self {
        Self {
            source: RulePackSource::Minimal,
            path: None,
            digest: Some(format!("sha256:{}", hex::encode(Sha256::digest(yaml.as_bytes())))),
            files: 1,
            manifest: None,
            status: RulePackStatus::Minimal,
            problems: Vec::new(),
        }
    }

    /// No directory configured: nothing was loaded.
    pub(super) fn unconfigured() -> Self {
        Self {
            source: RulePackSource::Unconfigured,
            path: None,
            digest: None,
            files: 0,
            manifest: None,
            status: RulePackStatus::Missing,
            problems: vec![
                "no rule pack directory is configured: set [owasp] rules_dir, PRXWAF_OWASP_RULES_DIR, or \
                 rule_pack = \"minimal\" to run without the CRS on purpose"
                    .to_owned(),
            ],
        }
    }

    /// Assess the directory pack at `dir` after the loader has read it.
    pub(super) fn directory(dir: &Path, summary: &LoadSummary, request_rules: usize, response_rules: usize) -> Self {
        let mut info = Self {
            source: RulePackSource::Directory,
            path: Some(dir.to_path_buf()),
            digest: None,
            files: 0,
            manifest: None,
            status: RulePackStatus::Complete,
            problems: Vec::new(),
        };
        if !dir.is_dir() {
            info.status = RulePackStatus::Missing;
            info.problems.push(format!(
                "rule pack directory {} does not exist or is not a directory",
                dir.display()
            ));
            return info;
        }

        let (digest, files, digest_problems) = digest_directory(dir);
        info.digest = digest;
        info.files = files;
        info.problems.extend(digest_problems);
        info.problems.extend(load_problems(summary));

        match read_manifest(dir) {
            Ok(Some(manifest)) => {
                info.problems
                    .extend(manifest_problems(&manifest, summary, request_rules, response_rules));
                info.manifest = Some(manifest);
            }
            Ok(None) => info.problems.push(format!(
                "{} has no {PACK_MANIFEST_FILE}: the pack's completeness cannot be verified",
                dir.display()
            )),
            Err(e) => info.problems.push(e),
        }

        info.status = if request_rules.saturating_add(response_rules) == 0 {
            info.problems
                .push(format!("{} yields no enforceable rule", dir.display()));
            RulePackStatus::Missing
        } else if info.problems.is_empty() {
            RulePackStatus::Complete
        } else {
            RulePackStatus::Degraded
        };
        info
    }

    /// Whether the readiness probe may report ready on this pack.
    ///
    /// A missing pack is never ready; a degraded one only when the operator
    /// has said so (`[owasp] ready_when_degraded = true`).
    #[must_use]
    pub const fn is_ready(&self, ready_when_degraded: bool) -> bool {
        match self.status {
            RulePackStatus::Complete | RulePackStatus::Minimal => true,
            RulePackStatus::Degraded => ready_when_degraded,
            RulePackStatus::Missing => false,
        }
    }

    /// Write the pack's identity to the startup log: INFO when complete, WARN
    /// for the explicitly selected minimal pack, ERROR otherwise, always with
    /// the path that was tried.
    pub(super) fn announce(&self, request_rules: usize, response_rules: usize, rejected: usize) {
        let path = self
            .path
            .as_ref()
            .map_or_else(|| "-".to_owned(), |p| p.display().to_string());
        let digest = self.digest.as_deref().unwrap_or("-");
        match self.status {
            RulePackStatus::Complete => info!(
                "OWASP CRS rule pack {path}: {digest}, {} file(s), {request_rules} request + {response_rules} \
                 response rules compiled, {rejected} rejected — complete",
                self.files
            ),
            RulePackStatus::Minimal => warn!(
                "OWASP CRS rule pack: the minimal embedded pack ({digest}, {request_rules} request rules) was \
                 selected with [owasp] rule_pack = \"minimal\" — CRS coverage is NOT active"
            ),
            RulePackStatus::Degraded => error!(
                "OWASP CRS rule pack {path}: {digest}, {request_rules} request + {response_rules} response rules \
                 compiled, {rejected} rejected — DEGRADED: {}",
                self.problems.join("; ")
            ),
            RulePackStatus::Missing => error!(
                "OWASP CRS rule pack MISSING (tried {path}): {} — the CRS enforces no rule and the process \
                 reports not ready",
                self.problems.join("; ")
            ),
        }
    }
}

/// Problems the load summary shows that are defects of the pack itself.
fn load_problems(summary: &LoadSummary) -> Vec<String> {
    let mut problems = Vec::new();
    if !summary.source_errors.is_empty() {
        let sources: Vec<String> = summary
            .source_errors
            .iter()
            .map(|e| format!("{} ({})", e.source, e.error))
            .collect();
        problems.push(format!(
            "{} source(s) failed to load: {}",
            summary.source_errors.len(),
            sources.join(", ")
        ));
    }
    let defects: Vec<&str> = summary
        .rejected
        .iter()
        .filter(|r| {
            matches!(
                r.reason.category(),
                RejectCategory::InvalidValue | RejectCategory::DataFile
            )
        })
        .map(|r| r.rule_id.as_str())
        .collect();
    if !defects.is_empty() {
        problems.push(format!(
            "{} rule(s) not compiled for a defect of the pack (invalid value or missing wordlist): {}",
            defects.len(),
            defects.join(", ")
        ));
    }
    problems
}

/// Where the loaded pack falls short of its manifest.
fn manifest_problems(
    manifest: &PackManifest,
    summary: &LoadSummary,
    request_rules: usize,
    response_rules: usize,
) -> Vec<String> {
    let mut problems = Vec::new();
    for (what, got, want) in [
        ("declared rules", summary.attempted, manifest.declared),
        ("compiled request rules", request_rules, manifest.request_rules),
        ("compiled response rules", response_rules, manifest.response_rules),
    ] {
        if got < want {
            problems.push(format!("{got} {what}, {PACK_MANIFEST_FILE} expects at least {want}"));
        }
    }
    problems
}

/// Read `dir/pack.toml`: `Ok(None)` when there is none.
fn read_manifest(dir: &Path) -> Result<Option<PackManifest>, String> {
    let path = dir.join(PACK_MANIFEST_FILE);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    toml::from_str(&text)
        .map(Some)
        .map_err(|e| format!("cannot parse {}: {e}", path.display()))
}

/// The files that decide what a pack does, as paths relative to its root:
/// the top-level `*.yaml` sources, the manifest, and every regular file in
/// the wordlist directory. Sorted, so the digest does not depend on the
/// order the filesystem lists them in.
fn pack_files(dir: &Path) -> (Vec<PathBuf>, Vec<String>) {
    let mut files = Vec::new();
    let mut problems = Vec::new();
    match std::fs::read_dir(dir) {
        Ok(entries) => {
            for entry in entries.flatten() {
                let path = entry.path();
                let is_source = path.extension().and_then(|e| e.to_str()) == Some("yaml");
                let is_manifest = path.file_name().and_then(|n| n.to_str()) == Some(PACK_MANIFEST_FILE);
                if (is_source || is_manifest) && path.is_file() {
                    files.push(PathBuf::from(entry.file_name()));
                }
            }
        }
        Err(e) => problems.push(format!("cannot list {}: {e}", dir.display())),
    }
    let data = dir.join(DATA_SUBDIR);
    if data.is_dir() {
        match std::fs::read_dir(&data) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    if entry.path().is_file() {
                        files.push(Path::new(DATA_SUBDIR).join(entry.file_name()));
                    }
                }
            }
            Err(e) => problems.push(format!("cannot list {}: {e}", data.display())),
        }
    }
    files.sort();
    (files, problems)
}

/// `sha256:<hex>` over the pack's files: for each, its relative path, a NUL,
/// its length as eight little-endian bytes, and its bytes.
fn digest_directory(dir: &Path) -> (Option<String>, usize, Vec<String>) {
    let (files, mut problems) = pack_files(dir);
    let mut read = Vec::with_capacity(files.len());
    for rel in files {
        match std::fs::read(dir.join(&rel)) {
            Ok(bytes) => read.push((rel, bytes)),
            Err(e) => problems.push(format!("cannot read {} for the pack digest: {e}", rel.display())),
        }
    }
    let digest = digest_pack_entries(read.iter().map(|(rel, bytes)| (rel.as_path(), bytes.as_slice())));
    (digest, read.len(), problems)
}

/// The pack digest over `entries` (relative path, bytes), in path order as
/// [`Path`] orders them; `None` for no entry. The same value a directory
/// holding exactly these files digests to (B03 names a pack by it).
pub fn digest_pack_entries<'a>(entries: impl IntoIterator<Item = (&'a Path, &'a [u8])>) -> Option<String> {
    let mut entries: Vec<(&Path, &[u8])> = entries.into_iter().collect();
    if entries.is_empty() {
        return None;
    }
    entries.sort_by(|a, b| a.0.cmp(b.0));
    let mut hasher = Sha256::new();
    for (rel, bytes) in entries {
        hasher.update(rel.to_string_lossy().as_bytes());
        hasher.update([0u8]);
        hasher.update(u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_le_bytes());
        hasher.update(bytes);
    }
    Some(format!("sha256:{}", hex::encode(hasher.finalize())))
}
