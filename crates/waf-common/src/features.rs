//! The status of features that exist in the code but are not, or not fully,
//! applied to traffic (A06).
//!
//! One list, read by the admin API (`GET /api/system/features`, and the
//! answers of the routes that manage these features), the CLI refusals and
//! the build manifest, so the status a reader sees is the same everywhere.
//! A feature leaves this list when it is finished, not when it is renamed.

use serde::Serialize;

/// How far a feature is from doing what its name says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FeatureState {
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

/// Key of the custom-rule `challenge` action.
pub const CHALLENGE: &str = "challenge_action";
/// Key of the WASM plugin manager.
pub const WASM_PLUGINS: &str = "wasm_plugins";
/// Key of the reverse tunnels.
pub const TUNNELS: &str = "tunnels";
/// Key of external rule sources (`[[rules.sources]]`, `rules import/update`,
/// `sources add/remove/update/sync`, the unrouted Rule Sources page).
pub const RULE_SOURCES: &str = "rule_sources";
/// Key of a cluster-wide quota for rate-limit policies (B06).
pub const CLUSTER_RATE_LIMIT_QUOTA: &str = "cluster_rate_limit_quota";

/// Every feature that is not what its name promises.
pub const FEATURES: [Feature; 5] = [
    Feature {
        key: CHALLENGE,
        name: "Custom rule action \"challenge\"",
        state: FeatureState::NotImplemented,
        applied_to_traffic: true,
        summary: "There is no challenge or CAPTCHA page. A custom rule with action \"challenge\" \
                  blocks a matching request with its configured status, exactly as \"block\".",
        next_step: "Rules with action \"challenge\" are still accepted and keep blocking; the \
                    API answers them with a warning. Use \"block\" to say what happens.",
    },
    Feature {
        key: WASM_PLUGINS,
        name: "WASM plugins",
        state: FeatureState::Experimental,
        applied_to_traffic: false,
        summary: "Stored plugins are compiled and listed at startup, but the gateway request path \
                  never calls them, so no plugin inspects, blocks or changes a request.",
        next_step: "Uploading and enabling plugins is refused so nothing is stored that would not \
                    run. Existing plugins stay listed and can be disabled or deleted. Use custom \
                    rules (conditions or a Rhai script) for request logic.",
    },
    Feature {
        key: TUNNELS,
        name: "Reverse tunnels",
        state: FeatureState::Experimental,
        applied_to_traffic: false,
        summary: "A tunnel client can register over /ws/tunnel and is kept alive, but no proxied \
                  request is forwarded through a tunnel.",
        next_step: "Creating tunnels is refused. Existing tunnels stay listed, their clients can \
                    still connect, and they can be deleted. Point the site's upstream at an \
                    address the proxy can reach directly.",
    },
    Feature {
        key: RULE_SOURCES,
        name: "External rule sources",
        state: FeatureState::NotImplemented,
        applied_to_traffic: false,
        summary: "Nothing fetches or loads a remote or local rule source: [[rules.sources]] is \
                  read only by `sources list`, and `rules import`, `rules update`, `rules \
                  reload` and `sources add/remove/update/sync` refuse.",
        next_step: "Put CRS rule files in the [owasp] rules_dir pack and restart; manage custom \
                    rules, IP/URL lists and bot patterns through the admin API; switch CRS rules \
                    off or to log-only with overrides and POST /api/rules/reload.",
    },
    Feature {
        key: CLUSTER_RATE_LIMIT_QUOTA,
        name: "Cluster-wide rate-limit quotas",
        state: FeatureState::NotImplemented,
        applied_to_traffic: true,
        summary: "Rate-limit policies and the site-wide CC limit count requests on each node \
                  separately; nodes share no counters. A client whose requests reach n nodes \
                  can make up to n times a policy's limit.",
        next_step: "Policies sync to every node; size each limit per node, or route a client to \
                    one node (sticky load balancing) where the limit must hold exactly.",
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
        assert_eq!(value.get("state"), Some(&serde_json::json!("not_implemented")));
        assert_eq!(value.get("key"), Some(&serde_json::json!(CHALLENGE)));
    }
}
