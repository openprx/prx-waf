//! The version and capability manifest (A01).
//!
//! One account of what a build is and enforces: its version and commit, the
//! CRS pack's declared and compiled rule counts, the Lane 2 semantic rule keys
//! and the mode the lane runs in, and the status of the unfinished features
//! ([`waf_common::features`]). The admin API (`GET /api/system/manifest`), the
//! CLI (`prx-waf info`) and the committed `docs/capabilities.json` all come
//! from [`CapabilityManifest::build`], so a number in the README can be
//! checked against the build instead of being copied by hand.

use serde::Serialize;
use waf_common::features::{FEATURES, Feature};

use crate::checks::{EnforcementMode, OWASPCheck, RuntimeContentSecurityConfig, semantic_rule_inventory};

/// The CRS pack: what its manifest promises and what this build compiled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CrsCounts {
    /// The upstream release the pack was converted from (`pack.toml`).
    pub upstream: Option<String>,
    /// `pack.toml` lower bounds: declared, request-phase and response-phase
    /// rules a complete copy of the pack yields.
    pub pack_declared: Option<usize>,
    pub pack_request_rules: Option<usize>,
    pub pack_response_rules: Option<usize>,
    /// What the loader read and compiled.
    pub declared: usize,
    pub compiled: usize,
    pub request_rules: usize,
    pub response_rules: usize,
    /// Declared rules this engine does not enforce (listed by
    /// `GET /api/rules/registry`).
    pub rejected: usize,
}

/// A Lane 2 posture: whether the lane runs, in which mode, and how wide the
/// enforcement canary is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Lane2Mode {
    pub enabled: bool,
    pub enforcement_mode: &'static str,
    pub rollout_bps: u32,
    /// Rule keys that run under this configuration.
    pub rules_on: usize,
}

/// The Lane 2 semantic rule inventory and modes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Lane2Counts {
    /// Rule keys `rules_enabled` / `rules_disabled` accept.
    pub rule_keys: usize,
    /// Keys that ship on / off.
    pub default_on: usize,
    pub default_off: usize,
    /// Attack families the keys belong to.
    pub families: usize,
    /// The posture with no `[content_security]` section at all.
    pub compiled_default: Lane2Mode,
    /// The posture of the configuration the manifest was built from.
    pub configured: Lane2Mode,
}

/// The `/metrics` series bound: at most
/// `series_per_host x max_host_labels + series_fixed` (`docs/metrics.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MetricsSeries {
    pub series_per_host: usize,
    pub series_fixed: usize,
}

/// The whole manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CapabilityManifest {
    pub version: String,
    /// The commit the binary was built from; `None` in the committed copy,
    /// which cannot name the commit that contains it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_sha: Option<String>,
    /// What [`Lane2Counts::configured`] describes: a configuration file, or
    /// `running` for a live process.
    pub config_source: String,
    pub crs: CrsCounts,
    pub lane2: Lane2Counts,
    pub metrics: MetricsSeries,
    pub features: Vec<Feature>,
}

const fn mode_name(mode: EnforcementMode) -> &'static str {
    match mode {
        EnforcementMode::Off => "off",
        EnforcementMode::LogOnly => "log_only",
        EnforcementMode::Enforce => "enforce",
    }
}

fn lane2_mode(config: &RuntimeContentSecurityConfig) -> Lane2Mode {
    let rules_on = semantic_rule_inventory()
        .iter()
        .filter(|rule| config.rule_toggles.is_enabled(rule.key, rule.default_on))
        .count();
    Lane2Mode {
        enabled: config.enabled,
        enforcement_mode: mode_name(config.enforcement_mode),
        rollout_bps: config.rollout_bps,
        rules_on,
    }
}

impl CapabilityManifest {
    /// Build the manifest from the loaded CRS pack and a compiled Lane 2
    /// configuration.
    #[must_use]
    pub fn build(
        version: &str,
        git_sha: Option<&str>,
        config_source: &str,
        owasp: &OWASPCheck,
        content_security: &RuntimeContentSecurityConfig,
    ) -> Self {
        let summary = owasp.load_summary();
        let manifest = owasp.pack().manifest.as_ref();
        let inventory = semantic_rule_inventory();
        let default_on = inventory.iter().filter(|rule| rule.default_on).count();
        let mut families: Vec<&str> = inventory.iter().map(|rule| rule.family.as_config_key()).collect();
        families.sort_unstable();
        families.dedup();
        Self {
            version: version.to_owned(),
            git_sha: git_sha.map(str::to_owned),
            config_source: config_source.to_owned(),
            crs: CrsCounts {
                upstream: manifest.and_then(|m| m.upstream.clone()),
                pack_declared: manifest.map(|m| m.declared),
                pack_request_rules: manifest.map(|m| m.request_rules),
                pack_response_rules: manifest.map(|m| m.response_rules),
                declared: summary.attempted,
                compiled: summary.compiled,
                request_rules: owasp.request_rule_count(),
                response_rules: owasp.response_rule_count(),
                rejected: summary.rejected.len(),
            },
            lane2: Lane2Counts {
                rule_keys: inventory.len(),
                default_on,
                default_off: inventory.len() - default_on,
                families: families.len(),
                compiled_default: lane2_mode(&RuntimeContentSecurityConfig::default()),
                configured: lane2_mode(content_security),
            },
            metrics: MetricsSeries {
                series_per_host: waf_common::metrics::SERIES_PER_HOST,
                series_fixed: waf_common::metrics::SERIES_FIXED,
            },
            features: FEATURES.to_vec(),
        }
    }
}
