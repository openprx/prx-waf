//! The version and capability manifest.
//!
//! One account of what a build is and enforces: its version, commit, build
//! channel, embedded UI digest, CRS pack metadata and compiled counts, Lane 2
//! semantic rule keys and posture, five-state capability matrix, protocol
//! support matrix, and unfinished feature list (`waf_common::features`). The
//! admin API (`GET /api/system/manifest`), the CLI (`prx-waf info`) and the
//! committed `docs/capabilities.json` all come from [`CapabilityManifest::build`].

use serde::Serialize;
use waf_common::features::{
    CapabilityDescriptor, CapabilityState, FEATURES, Feature, ProtocolSupport, default_capabilities,
    default_protocol_matrix,
};

use crate::checks::{EnforcementMode, OWASPCheck, RuntimeContentSecurityConfig, semantic_rule_inventory};

/// The CRS pack: what its manifest promises and what this build compiled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CrsCounts {
    /// The upstream release the pack was converted from (`pack.toml`).
    pub upstream: Option<String>,
    /// Pack type: `full`, `minimal`, `directory`, `embedded`, or `inline`.
    pub pack_type: String,
    /// Pack status verdict (`complete`, `minimal`, `degraded`, `missing`, ...).
    pub pack_status: String,
    /// Content digest (`sha256:<hex>`) over pack files and manifest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pack_digest: Option<String>,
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

/// Live runtime listener and cluster posture used to refine a manifest's
/// `enabled` and `serving` flags on a running process.
#[derive(Debug, Clone, Copy, Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct LiveCapabilityContext {
    pub proxy_serving: bool,
    pub tls_serving: bool,
    pub http2_serving: bool,
    pub http3_enabled: bool,
    pub http3_serving: bool,
    pub cluster_enabled: bool,
    pub cluster_serving: bool,
    pub wasm_enabled: bool,
    pub tunnels_connected: usize,
}

/// The whole manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CapabilityManifest {
    pub version: String,
    /// The commit the binary was built from; `None` in the committed copy,
    /// which cannot name the commit that contains it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_sha: Option<String>,
    /// Build channel (`release` or `next`), populated for live/CLI outputs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    /// Whether tracked source files were dirty at build time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_dirty: Option<bool>,
    /// Fingerprint of embedded Admin UI static assets (`unbuilt` when absent).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ui_digest: Option<String>,
    /// Composite build identifier (`version-channel-sha-ui`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
    /// What [`Lane2Counts::configured`] describes: a configuration file, or
    /// `running` for a live process.
    pub config_source: String,
    pub crs: CrsCounts,
    pub lane2: Lane2Counts,
    pub metrics: MetricsSeries,
    /// Five-state capability matrix separating compiled/configurable/enabled/serving/restricted.
    pub capabilities: Vec<CapabilityDescriptor>,
    /// Protocol support matrix (HTTP/1.1, HTTP/2, HTTP/3, WebSocket, SSE).
    pub protocols: Vec<ProtocolSupport>,
    /// Legacy list of restricted/unfinished features for backwards compatibility.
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
        let pack = owasp.pack();
        let manifest = pack.manifest.as_ref();
        let inventory = semantic_rule_inventory();
        let default_on = inventory.iter().filter(|rule| rule.default_on).count();
        let mut families: Vec<&str> = inventory.iter().map(|rule| rule.family.as_config_key()).collect();
        families.sort_unstable();
        families.dedup();

        let pack_type = match pack.source.as_str() {
            "embedded" => "minimal".to_owned(),
            "directory" if manifest.is_some() => "full".to_owned(),
            other => other.to_owned(),
        };

        Self {
            version: version.to_owned(),
            git_sha: git_sha.map(str::to_owned),
            channel: None,
            git_dirty: None,
            ui_digest: None,
            build_id: None,
            config_source: config_source.to_owned(),
            crs: CrsCounts {
                upstream: manifest.and_then(|m| m.upstream.clone()),
                pack_type,
                pack_status: pack.status.as_str().to_owned(),
                pack_digest: pack.digest.clone(),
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
            capabilities: default_capabilities(content_security.enabled, false),
            protocols: default_protocol_matrix(false, false),
            features: FEATURES.to_vec(),
        }
    }

    /// Attach runtime build provenance (channel, dirty bit, UI digest, build id).
    #[must_use]
    pub fn with_build_provenance(mut self, channel: &str, git_dirty: bool, ui_digest: &str, build_id: String) -> Self {
        self.channel = Some(channel.to_owned());
        self.git_dirty = Some(git_dirty);
        self.ui_digest = Some(ui_digest.to_owned());
        self.build_id = Some(build_id);
        self
    }

    /// Update capability and protocol `enabled` / `serving` states from the
    /// live process so unenabled features never claim to serve traffic.
    #[must_use]
    pub fn with_live_context(mut self, ctx: LiveCapabilityContext) -> Self {
        for cap in &mut self.capabilities {
            match cap.key.as_str() {
                "owasp_crs" | "custom_rules" | "rate_limiting" | "lane2_semantic" => {
                    cap.serving = ctx.proxy_serving && cap.enabled;
                    if cap.serving {
                        cap.state = CapabilityState::Serving;
                    }
                }
                "cluster_sync" => {
                    cap.enabled = ctx.cluster_enabled;
                    cap.serving = ctx.cluster_serving;
                    cap.state = if cap.serving {
                        CapabilityState::Serving
                    } else if cap.enabled {
                        CapabilityState::Enabled
                    } else {
                        CapabilityState::Configurable
                    };
                    if cap.enabled {
                        cap.reason = None;
                    }
                }
                "http3" => {
                    cap.enabled = ctx.http3_enabled;
                    cap.serving = ctx.http3_serving;
                    cap.state = if cap.serving {
                        CapabilityState::Serving
                    } else if cap.enabled {
                        CapabilityState::Enabled
                    } else {
                        CapabilityState::Configurable
                    };
                }
                _ => {}
            }
        }
        for proto in &mut self.protocols {
            match proto.protocol.as_str() {
                "http/1.1" | "websocket" | "sse" => {
                    proto.serving = ctx.proxy_serving;
                }
                "http/2" => {
                    proto.enabled = ctx.tls_serving || ctx.http2_serving;
                    proto.serving = ctx.http2_serving;
                }
                "http/3" => {
                    proto.enabled = ctx.http3_enabled;
                    proto.serving = ctx.http3_serving;
                }
                _ => {}
            }
        }
        self
    }
}
