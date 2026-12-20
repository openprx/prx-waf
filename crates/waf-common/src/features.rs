//! The status of features that exist in the code but are not, or not fully,
//! applied to traffic (A06).
//!
//! One list, read by the admin API (`GET /api/system/features`, and the
//! answers of the routes that manage these features), the CLI refusals and
//! the build manifest, so the status a reader sees is the same everywhere.
//! A feature leaves this list when it is finished, not when it is renamed.

use serde::{Deserialize, Serialize};

/// Five-state operational status for any build capability.
///
/// Separates what is compiled into the binary from what is currently enabled
/// and actively serving traffic so default-off capabilities never claim to
/// protect live requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityState {
    /// Compiled into the binary, requiring explicit configuration to activate.
    Compiled,
    /// Configurable via API/TOML/UI, currently disabled.
    Configurable,
    /// Enabled in configuration, awaiting live listeners or activation.
    Enabled,
    /// Actively handling live traffic on this node.
    Serving,
    /// Present in code with an explicit operational restriction.
    Restricted,
}

/// How a capability synchronises across cluster nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncMode {
    /// Published and acknowledged as an independent policy kind.
    Independent,
    /// Synchronised as part of its parent resource (for example a site).
    WithParent,
    /// Scoped to the local node (for example TLS sockets or local config).
    NodeLocal,
}

/// Structured status of one capability for `prx-waf info`,
/// `GET /api/system/manifest`, README generation, and Admin UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct CapabilityDescriptor {
    pub key: String,
    pub name: String,
    pub state: CapabilityState,
    pub compiled: bool,
    pub configurable: bool,
    pub enabled: bool,
    pub serving: bool,
    pub restricted: bool,
    pub sync_mode: SyncMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Protocol support matrix entry reported by build manifests and live nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct ProtocolSupport {
    pub protocol: String,
    pub compiled: bool,
    pub configurable: bool,
    pub enabled: bool,
    pub serving: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// Static capability baseline for the shipped default configuration.
///
/// Live processes refine `enabled`, `serving`, and `state` from runtime
/// listeners, loaded packs, and active configuration.
#[must_use]
pub fn default_capabilities(lane2_enabled: bool, http3_enabled: bool) -> Vec<CapabilityDescriptor> {
    vec![
        CapabilityDescriptor {
            key: "owasp_crs".to_owned(),
            name: "OWASP CRS rule engine".to_owned(),
            state: CapabilityState::Enabled,
            compiled: true,
            configurable: true,
            enabled: true,
            serving: false,
            restricted: false,
            sync_mode: SyncMode::Independent,
            reason: None,
        },
        CapabilityDescriptor {
            key: "lane2_semantic".to_owned(),
            name: "Lane 2 semantic detection".to_owned(),
            state: if lane2_enabled {
                CapabilityState::Enabled
            } else {
                CapabilityState::Configurable
            },
            compiled: true,
            configurable: true,
            enabled: lane2_enabled,
            serving: false,
            restricted: false,
            sync_mode: SyncMode::Independent,
            reason: None,
        },
        CapabilityDescriptor {
            key: "custom_rules".to_owned(),
            name: "Custom rules (conditions and Rhai)".to_owned(),
            state: CapabilityState::Enabled,
            compiled: true,
            configurable: true,
            enabled: true,
            serving: false,
            restricted: false,
            sync_mode: SyncMode::Independent,
            reason: None,
        },
        CapabilityDescriptor {
            key: "rate_limiting".to_owned(),
            name: "Per-route and identity rate limiting".to_owned(),
            state: CapabilityState::Enabled,
            compiled: true,
            configurable: true,
            enabled: true,
            serving: false,
            restricted: false,
            sync_mode: SyncMode::WithParent,
            reason: None,
        },
        CapabilityDescriptor {
            key: "interactive_challenge".to_owned(),
            name: "Interactive browser challenge".to_owned(),
            state: CapabilityState::Configurable,
            compiled: true,
            configurable: true,
            enabled: false,
            serving: false,
            restricted: false,
            sync_mode: SyncMode::WithParent,
            reason: Some("Enabled per site via challenge configuration.".to_owned()),
        },
        CapabilityDescriptor {
            key: "api_schema".to_owned(),
            name: "OpenAPI contract validation".to_owned(),
            state: CapabilityState::Configurable,
            compiled: true,
            configurable: true,
            enabled: false,
            serving: false,
            restricted: false,
            sync_mode: SyncMode::Independent,
            reason: Some("Enabled per site after importing an OpenAPI spec.".to_owned()),
        },
        CapabilityDescriptor {
            key: "cluster_sync".to_owned(),
            name: "Cluster mTLS policy sync and leader failover".to_owned(),
            state: CapabilityState::Configurable,
            compiled: true,
            configurable: true,
            enabled: false,
            serving: false,
            restricted: false,
            sync_mode: SyncMode::Independent,
            reason: Some("Disabled in standalone mode; enable [cluster] in configuration.".to_owned()),
        },
        CapabilityDescriptor {
            key: "http3".to_owned(),
            name: "HTTP/3 (QUIC)".to_owned(),
            state: if http3_enabled {
                CapabilityState::Enabled
            } else {
                CapabilityState::Configurable
            },
            compiled: true,
            configurable: true,
            enabled: http3_enabled,
            serving: false,
            restricted: false,
            sync_mode: SyncMode::NodeLocal,
            reason: if http3_enabled {
                None
            } else {
                Some("Requires TLS certificates and [proxy] enable_http3 = true.".to_owned())
            },
        },
        CapabilityDescriptor {
            key: CLUSTER_RATE_LIMIT_QUOTA.to_owned(),
            name: "Cluster-wide rate-limit quotas".to_owned(),
            state: CapabilityState::Configurable,
            compiled: true,
            configurable: true,
            enabled: true,
            serving: true,
            restricted: false,
            sync_mode: SyncMode::Independent,
            reason: None,
        },
        CapabilityDescriptor {
            key: WASM_PLUGINS.to_owned(),
            name: "WASM plugins".to_owned(),
            state: CapabilityState::Configurable,
            compiled: true,
            configurable: true,
            enabled: true,
            serving: true,
            restricted: false,
            sync_mode: SyncMode::Independent,
            reason: None,
        },
        CapabilityDescriptor {
            key: TUNNELS.to_owned(),
            name: "Reverse tunnels".to_owned(),
            state: CapabilityState::Configurable,
            compiled: true,
            configurable: true,
            enabled: true,
            serving: true,
            restricted: false,
            sync_mode: SyncMode::Independent,
            reason: None,
        },
    ]
}

/// Static protocol matrix for the shipped build.
#[must_use]
pub fn default_protocol_matrix(tls_enabled: bool, http3_enabled: bool) -> Vec<ProtocolSupport> {
    vec![
        ProtocolSupport {
            protocol: "http/1.1".to_owned(),
            compiled: true,
            configurable: true,
            enabled: true,
            serving: false,
            notes: Some("Plaintext and TLS reverse proxy, WebSocket Upgrade, SSE.".to_owned()),
        },
        ProtocolSupport {
            protocol: "http/2".to_owned(),
            compiled: true,
            configurable: true,
            enabled: tls_enabled,
            serving: false,
            notes: Some("TLS ALPN h2 when TLS listener is active; h2c on plaintext when enabled.".to_owned()),
        },
        ProtocolSupport {
            protocol: "http/3".to_owned(),
            compiled: true,
            configurable: true,
            enabled: http3_enabled,
            serving: false,
            notes: Some(
                "QUIC listener over UDP when TLS certificates are available and enable_http3 = true.".to_owned(),
            ),
        },
        ProtocolSupport {
            protocol: "websocket".to_owned(),
            compiled: true,
            configurable: true,
            enabled: true,
            serving: false,
            notes: Some("HTTP/1.1 Upgrade passthrough with connection limits and drain.".to_owned()),
        },
        ProtocolSupport {
            protocol: "sse".to_owned(),
            compiled: true,
            configurable: true,
            enabled: true,
            serving: false,
            notes: Some("Incremental streaming across HTTP/1.1, HTTP/2, and HTTP/3.".to_owned()),
        },
    ]
}

/// How far a feature is from doing what its name says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FeatureState {
    /// Implemented and wired into the live request path.
    Available,
    /// Parts exist and run, but the feature does not act on proxied traffic.
    Experimental,
    /// Accepted as a setting, but nothing implements it.
    NotImplemented,
}

/// One feature's real status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Feature {
    /// Stable identifier, used in API answers.
    pub key: &'static str,
    /// What the feature is called in the UI, the API and the docs.
    pub name: &'static str,
    pub state: FeatureState,
    /// Whether the feature changes what happens to a proxied request.
    pub applied_to_traffic: bool,
    /// What actually happens, in one or two sentences.
    pub summary: &'static str,
    /// What an operator can do instead, or what the API does with a write.
    pub next_step: &'static str,
}

/// Key of the WASM plugin manager.
pub const WASM_PLUGINS: &str = "wasm_plugins";
/// Key of the reverse tunnels.
pub const TUNNELS: &str = "tunnels";
/// Key of a cluster-wide quota for rate-limit policies (B06).
pub const CLUSTER_RATE_LIMIT_QUOTA: &str = "cluster_rate_limit_quota";

/// Every feature that is not what its name promises.
pub const FEATURES: [Feature; 3] = [
    Feature {
        key: WASM_PLUGINS,
        name: "WASM plugins",
        state: FeatureState::Available,
        applied_to_traffic: true,
        summary: "Sandboxed WebAssembly plugins run on the live request path after mandatory \
                  platform checks with site bindings, memory/fuel/epoch limits, and explicit \
                  fail_open or fail_closed policies.",
        next_step: "Upload a compiled .wasm module via POST /api/plugins and bind it to target sites.",
    },
    Feature {
        key: TUNNELS,
        name: "Reverse tunnels",
        state: FeatureState::Available,
        applied_to_traffic: true,
        summary: "Authorized sites bound to a connected reverse tunnel forward post-WAF HTTP \
                  requests over the multiplexed WebSocket channel to their pre-registered upstream.",
        next_step: "Create a site-bound tunnel via POST /api/tunnels and connect with `prx-waf connector`.",
    },
    Feature {
        key: CLUSTER_RATE_LIMIT_QUOTA,
        name: "Cluster-wide rate-limit quotas",
        state: FeatureState::Available,
        applied_to_traffic: true,
        summary: "Rate-limit policies declare scope = \"node\" or \"cluster\". Cluster-scoped \
                  policies coordinate budgets via the cluster Main with req_id idempotency \
                  and non-amplifying partition fallback.",
        next_step: "Set scope = \"cluster\" on rate-limit policies that require a global cap \
                    across nodes, and inspect live reconciliation counters at GET /api/cluster/quotas.",
    },
];

/// The feature with `key`.
#[must_use]
pub fn feature(key: &str) -> Option<&'static Feature> {
    FEATURES.iter().find(|f| f.key == key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_unique_and_found() {
        for f in &FEATURES {
            assert_eq!(feature(f.key).map(|x| x.key), Some(f.key));
            assert!(!f.summary.is_empty() && !f.next_step.is_empty(), "{}", f.key);
        }
        let mut keys: Vec<&str> = FEATURES.iter().map(|f| f.key).collect();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), FEATURES.len());
        assert!(feature("nope").is_none());
    }

    #[test]
    fn serializes_snake_case_state() {
        let first = FEATURES.first().expect("one feature at least");
        let value = serde_json::to_value(first).expect("serializes");
        assert_eq!(value.get("state"), Some(&serde_json::json!("available")));
        assert_eq!(value.get("key"), Some(&serde_json::json!(WASM_PLUGINS)));
        assert_eq!(
            serde_json::to_value(FeatureState::Experimental).expect("serializes"),
            serde_json::json!("experimental")
        );
        assert_eq!(
            serde_json::to_value(FeatureState::NotImplemented).expect("serializes"),
            serde_json::json!("not_implemented")
        );
        // B07: the challenge action works and left the list.
        assert!(feature("challenge_action").is_none());
    }
}
