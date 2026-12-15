//! Per-site settings of the interactive challenge (B07).
//!
//! A custom rule with action `challenge` asks the client to prove it runs a
//! browser before the request goes on. What a site declares here, in the
//! config file (`[hosts.challenge]`), in the database
//! (`hosts.challenge_json`, written by `PUT /api/challenge/{host_code}`) and
//! in the admin UI, tunes how: the proof-of-work difficulty, how long a
//! clearance lasts and what it is bound to, and what a client that cannot run
//! the page (an API client) gets instead. The engine implements the flow
//! (`waf_engine::challenge`).
//!
//! The clearance cookie is signed with a per-installation secret that is not
//! a site setting: `PRXWAF_CHALLENGE_SECRET` (and
//! `PRXWAF_CHALLENGE_SECRET_PREVIOUS` while a rotation is in progress), the
//! same on every cluster node. See `docs/challenge.md`.

use serde::{Deserialize, Serialize};

/// The path the challenge page posts its solution to. Answered by the WAF on
/// every guarded site and never forwarded to an origin.
pub const CHALLENGE_PATH: &str = "/.well-known/prx-waf/challenge";
/// Name of the clearance cookie.
pub const CLEARANCE_COOKIE: &str = "prxwaf_clearance";
/// Proof-of-work difficulty (leading zero bits) when a site does not say.
pub const DEFAULT_DIFFICULTY: u8 = 16;
/// Lowest accepted difficulty.
pub const MIN_DIFFICULTY: u8 = 4;
/// Highest accepted difficulty: about 16 million hashes on average, tens of
/// seconds in a browser.
pub const MAX_DIFFICULTY: u8 = 24;
/// Clearance lifetime when a site does not say: one hour.
pub const DEFAULT_CLEARANCE_TTL_SECS: u64 = 3_600;
/// Shortest accepted clearance lifetime.
pub const MIN_CLEARANCE_TTL_SECS: u64 = 60;
/// Longest accepted clearance lifetime: seven days.
pub const MAX_CLEARANCE_TTL_SECS: u64 = 7 * 24 * 3_600;
/// IPv4 prefix a clearance is bound to under [`IpBinding::Prefix`].
pub const DEFAULT_IPV4_PREFIX: u8 = 24;
/// IPv6 prefix a clearance is bound to under [`IpBinding::Prefix`].
pub const DEFAULT_IPV6_PREFIX: u8 = 64;
/// Most API path prefixes one site may list.
pub const MAX_API_PATH_PREFIXES: usize = 32;
/// Longest API path prefix.
pub const MAX_API_PATH_PREFIX_LEN: usize = 256;

/// What a clearance is bound to besides the site and the user agent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpBinding {
    /// The exact client address.
    Ip,
    /// The client's network: [`ChallengeConfig::ipv4_prefix`] or
    /// [`ChallengeConfig::ipv6_prefix`] bits. Survives the address changes
    /// of a mobile client or a privacy-extension IPv6 address.
    #[default]
    Prefix,
}

/// What a request matching a `challenge` rule gets when it cannot be shown the page.
///
/// That is any request that is not a browser navigation (a method other than
/// GET/HEAD, an `Accept` without `text/html`, a path under an API prefix), and
/// every match in the body phase.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NonInteractivePolicy {
    /// Refused with 403.
    #[default]
    Block,
    /// Recorded as a log-only event and let through.
    Log,
    /// Refused with 429.
    TooManyRequests,
}

impl NonInteractivePolicy {
    /// The label used in the API, the UI and the logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Log => "log",
            Self::TooManyRequests => "too_many_requests",
        }
    }
}

/// One site's challenge settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ChallengeConfig {
    /// Leading zero bits the proof of work must reach
    /// ([`MIN_DIFFICULTY`]..=[`MAX_DIFFICULTY`]). Each step doubles the work.
    pub difficulty: u8,
    /// How long a clearance cookie lasts, in seconds.
    pub clearance_ttl_secs: u64,
    pub ip_binding: IpBinding,
    /// Bits of an IPv4 address a [`IpBinding::Prefix`] clearance is bound to (8..=32).
    pub ipv4_prefix: u8,
    /// Bits of an IPv6 address a [`IpBinding::Prefix`] clearance is bound to (16..=128).
    pub ipv6_prefix: u8,
    pub non_interactive: NonInteractivePolicy,
    /// Paths that are never shown the page: a request under one gets the
    /// non-interactive policy whatever it accepts. Each starts with `/` and
    /// matches as a literal prefix.
    pub api_path_prefixes: Vec<String>,
}

impl Default for ChallengeConfig {
    fn default() -> Self {
        Self {
            difficulty: DEFAULT_DIFFICULTY,
            clearance_ttl_secs: DEFAULT_CLEARANCE_TTL_SECS,
            ip_binding: IpBinding::Prefix,
            ipv4_prefix: DEFAULT_IPV4_PREFIX,
            ipv6_prefix: DEFAULT_IPV6_PREFIX,
            non_interactive: NonInteractivePolicy::Block,
            api_path_prefixes: Vec::new(),
        }
    }
}

impl ChallengeConfig {
    /// Whether this is the built-in default (stored as no document).
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Check every value against its bounds.
    ///
    /// # Errors
    ///
    /// The first value out of bounds, described for an operator.
    pub fn validate(&self) -> Result<(), String> {
        if !(MIN_DIFFICULTY..=MAX_DIFFICULTY).contains(&self.difficulty) {
            return Err(format!(
                "difficulty must be between {MIN_DIFFICULTY} and {MAX_DIFFICULTY} leading zero bits, got {}",
                self.difficulty
            ));
        }
        if !(MIN_CLEARANCE_TTL_SECS..=MAX_CLEARANCE_TTL_SECS).contains(&self.clearance_ttl_secs) {
            return Err(format!(
                "clearance_ttl_secs must be between {MIN_CLEARANCE_TTL_SECS} and {MAX_CLEARANCE_TTL_SECS}, got {}",
                self.clearance_ttl_secs
            ));
        }
        if !(8..=32).contains(&self.ipv4_prefix) {
            return Err(format!(
                "ipv4_prefix must be between 8 and 32, got {}",
                self.ipv4_prefix
            ));
        }
        if !(16..=128).contains(&self.ipv6_prefix) {
            return Err(format!(
                "ipv6_prefix must be between 16 and 128, got {}",
                self.ipv6_prefix
            ));
        }
        if self.api_path_prefixes.len() > MAX_API_PATH_PREFIXES {
            return Err(format!(
                "at most {MAX_API_PATH_PREFIXES} api_path_prefixes, got {}",
                self.api_path_prefixes.len()
            ));
        }
        for prefix in &self.api_path_prefixes {
            if !prefix.starts_with('/')
                || prefix.len() > MAX_API_PATH_PREFIX_LEN
                || prefix.bytes().any(|b| b.is_ascii_control() || b == b' ')
            {
                return Err(format!(
                    "api_path_prefixes entry {prefix:?} must start with '/', hold no space or control \
                     character and be at most {MAX_API_PATH_PREFIX_LEN} bytes"
                ));
            }
        }
        Ok(())
    }

    /// Whether `path` is under one of the API prefixes.
    #[must_use]
    pub fn is_api_path(&self, path: &str) -> bool {
        self.api_path_prefixes.iter().any(|p| path.starts_with(p.as_str()))
    }
}

/// What a custom-rule answer says about the `challenge` action (A06 warning,
/// rewritten for B07): who sees the page and who gets the site's
/// non-interactive policy.
pub const CHALLENGE_ACTION_NOTE: &str = "A browser navigation (GET or HEAD accepting text/html) is \
     answered with a proof-of-work page and passes once solved; every other matching request (API \
     clients, other methods, the site's API path prefixes, a match in the request body) gets the \
     site's non-interactive policy, block with 403 unless the site's challenge settings say log or \
     429.";

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn default_is_valid_and_round_trips() {
        let cfg = ChallengeConfig::default();
        assert!(cfg.validate().is_ok());
        assert!(cfg.is_default());
        let json = serde_json::to_value(&cfg).expect("serializes");
        assert_eq!(json["ip_binding"], "prefix");
        assert_eq!(json["non_interactive"], "block");
        let back: ChallengeConfig = serde_json::from_value(json).expect("parses");
        assert_eq!(back, cfg);
    }

    #[test]
    fn partial_documents_take_defaults_and_unknown_keys_are_refused() {
        let cfg: ChallengeConfig =
            serde_json::from_str(r#"{"difficulty": 12, "non_interactive": "too_many_requests"}"#).expect("parses");
        assert_eq!(cfg.difficulty, 12);
        assert_eq!(cfg.non_interactive, NonInteractivePolicy::TooManyRequests);
        assert_eq!(cfg.clearance_ttl_secs, DEFAULT_CLEARANCE_TTL_SECS);
        assert!(serde_json::from_str::<ChallengeConfig>(r#"{"dificulty": 12}"#).is_err());
    }

    #[test]
    fn bounds_are_enforced() {
        let bad = [
            ChallengeConfig {
                difficulty: 3,
                ..ChallengeConfig::default()
            },
            ChallengeConfig {
                difficulty: 25,
                ..ChallengeConfig::default()
            },
            ChallengeConfig {
                clearance_ttl_secs: 59,
                ..ChallengeConfig::default()
            },
            ChallengeConfig {
                ipv4_prefix: 7,
                ..ChallengeConfig::default()
            },
            ChallengeConfig {
                ipv6_prefix: 129,
                ..ChallengeConfig::default()
            },
            ChallengeConfig {
                api_path_prefixes: vec!["api".into()],
                ..ChallengeConfig::default()
            },
            ChallengeConfig {
                api_path_prefixes: vec!["/a b".into()],
                ..ChallengeConfig::default()
            },
        ];
        for cfg in bad {
            assert!(cfg.validate().is_err(), "{cfg:?}");
        }
    }

    #[test]
    fn api_prefixes_match_literally() {
        let cfg = ChallengeConfig {
            api_path_prefixes: vec!["/api/".into()],
            ..ChallengeConfig::default()
        };
        assert!(cfg.is_api_path("/api/v1/orders"));
        assert!(!cfg.is_api_path("/apix"));
        assert!(!cfg.is_api_path("/"));
    }
}
