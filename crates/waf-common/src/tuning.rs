//! Assisted tuning (C06): the `[tuning]` configuration and the vocabulary of
//! suggestions.
//!
//! A suggestion is made by deterministic rules from stored, redacted events
//! (no model is trained), carries its evidence and an impact estimate, and
//! changes nothing until a person approves it; it is then applied through
//! the change path that already exists for its kind, and can be reverted.

use serde::{Deserialize, Serialize};

/// `[tuning]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TuningConfig {
    /// Make suggestions on a clock. Off: only on request.
    pub enabled: bool,
    /// Minutes between two runs on the clock (10..=1440).
    pub interval_mins: u64,
    /// The look-back window, in hours (24..=2160).
    pub window_hours: u32,
    /// Hits of one rule on one site before traffic alone can make a
    /// suggestion (10..=1000000).
    pub min_hits: u32,
    /// Distinct clients among those hits (2..=100000).
    pub min_clients: u32,
    /// Hits labelled false positive that make a suggestion on their own
    /// (1..=1000).
    pub min_false_positive_labels: u32,
    /// Percent of a rule's clients that may also have set off another rule
    /// for its traffic to still count as benign (0..=100).
    pub max_other_rule_client_pct: u32,
    /// Requests an undocumented API route needs (10..=10000000).
    pub min_endpoint_hits: u32,
    /// Days between the first and the last request of an undocumented API
    /// route (1..=90).
    pub min_endpoint_days: u32,
    /// Days a dismissed suggestion is not made again (1..=365).
    pub dismiss_days: u32,
    /// An optional external advisor; off by default.
    pub advisor: AdvisorConfig,
}

impl Default for TuningConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_mins: 60,
            window_hours: 168,
            min_hits: 50,
            min_clients: 10,
            min_false_positive_labels: 3,
            max_other_rule_client_pct: 10,
            min_endpoint_hits: 100,
            min_endpoint_days: 3,
            dismiss_days: 30,
            advisor: AdvisorConfig::default(),
        }
    }
}

/// Supported external advisor providers (off by default).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdvisorProvider {
    /// Disabled: only deterministic local statistical suggestions run.
    #[default]
    None,
    /// Legacy advisor v1 JSON webhook (`{note: "..."}`).
    CustomHttp,
    /// PRX remote inference endpoint (OpenAI-compatible JSON chat completions).
    PrxRemote,
    /// Local Tensvode inference server (OpenAI-compatible local HTTP endpoint).
    TensvodeLocal,
}

impl AdvisorProvider {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::CustomHttp => "custom_http",
            Self::PrxRemote => "prx_remote",
            Self::TensvodeLocal => "tensvode_local",
        }
    }
}

/// `[tuning.advisor]`: an optional HTTP endpoint the operator runs.
///
/// It receives the redacted evidence of each new suggestion and may answer a
/// note shown with it. It never changes a suggestion, never enters the request
/// decision path, and is off by default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AdvisorConfig {
    pub enabled: bool,
    /// Which inference adapter to call when enabled.
    pub provider: AdvisorProvider,
    /// `http://` or `https://` URL the evidence is posted to.
    pub url: String,
    /// Model identifier for `prx_remote` or `tensvode_local` adapters.
    pub model: String,
    /// Optional environment variable holding the bearer API token (never logged).
    pub api_key_env: Option<String>,
    /// Redaction policy applied before sending evidence (`"strict"` or `"standard"`).
    pub redaction_level: String,
    /// Seconds to wait for an answer (1..=60).
    pub timeout_secs: u64,
    /// Consecutive failures before opening the advisor circuit breaker (1..=20).
    pub circuit_breaker_threshold: u32,
    /// Cooldown seconds while the circuit breaker stays open (10..=3600).
    pub circuit_breaker_cooldown_secs: u64,
}

impl Default for AdvisorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: AdvisorProvider::None,
            url: String::new(),
            model: String::new(),
            api_key_env: None,
            redaction_level: "strict".to_owned(),
            timeout_secs: 10,
            circuit_breaker_threshold: 3,
            circuit_breaker_cooldown_secs: 120,
        }
    }
}

impl TuningConfig {
    /// Check every bound.
    ///
    /// # Errors
    ///
    /// A message naming the field that is out of range.
    pub fn validate(&self) -> Result<(), String> {
        let checks: [(&str, u64, u64, u64); 12] = [
            ("interval_mins", self.interval_mins, 10, 1440),
            ("window_hours", self.window_hours.into(), 24, 2160),
            ("min_hits", self.min_hits.into(), 10, 1_000_000),
            ("min_clients", self.min_clients.into(), 2, 100_000),
            (
                "min_false_positive_labels",
                self.min_false_positive_labels.into(),
                1,
                1000,
            ),
            (
                "max_other_rule_client_pct",
                self.max_other_rule_client_pct.into(),
                0,
                100,
            ),
            ("min_endpoint_hits", self.min_endpoint_hits.into(), 10, 10_000_000),
            ("min_endpoint_days", self.min_endpoint_days.into(), 1, 90),
            ("dismiss_days", self.dismiss_days.into(), 1, 365),
            ("advisor.timeout_secs", self.advisor.timeout_secs, 1, 60),
            (
                "advisor.circuit_breaker_threshold",
                self.advisor.circuit_breaker_threshold.into(),
                1,
                20,
            ),
            (
                "advisor.circuit_breaker_cooldown_secs",
                self.advisor.circuit_breaker_cooldown_secs,
                10,
                3600,
            ),
        ];
        for (name, value, low, high) in checks {
            if !(low..=high).contains(&value) {
                return Err(format!("tuning.{name} must be {low}..={high}"));
            }
        }
        if !matches!(self.advisor.redaction_level.as_str(), "strict" | "standard") {
            return Err("tuning.advisor.redaction_level must be 'strict' or 'standard'".into());
        }
        if self.advisor.enabled {
            let url = self.advisor.url.trim();
            if !(url.starts_with("http://") || url.starts_with("https://")) || url.len() > 2048 {
                return Err("tuning.advisor.url must be an http:// or https:// URL when the advisor is enabled".into());
            }
            if matches!(
                self.advisor.provider,
                AdvisorProvider::PrxRemote | AdvisorProvider::TensvodeLocal
            ) && self.advisor.model.trim().is_empty()
            {
                return Err(format!(
                    "tuning.advisor.model must be non-empty for provider '{}'",
                    self.advisor.provider.as_str()
                ));
            }
        }
        Ok(())
    }
}

/// What a suggestion proposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuggestionKind {
    /// A CRS rule that fires on traffic labelled or looking benign: score
    /// it no more on the site (rule override `log`).
    CrsRuleOverride,
    /// A custom rule whose hits on some paths are labelled false positive:
    /// exclude those paths (a new version of the rule).
    CustomRuleNarrow,
    /// An API route with steady traffic that the document does not
    /// describe: add it (a new document version).
    ApiAddRoute,
}

impl SuggestionKind {
    pub const ALL: [Self; 3] = [Self::CrsRuleOverride, Self::CustomRuleNarrow, Self::ApiAddRoute];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CrsRuleOverride => "crs_rule_override",
            Self::CustomRuleNarrow => "custom_rule_narrow",
            Self::ApiAddRoute => "api_add_route",
        }
    }

    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == value)
    }
}

/// Where a suggestion stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuggestionStatus {
    /// Waiting for a decision.
    Open,
    /// Approved and applied.
    Applied,
    /// Declined.
    Dismissed,
    /// Applied, then reverted.
    Reverted,
}

impl SuggestionStatus {
    pub const ALL: [Self; 4] = [Self::Open, Self::Applied, Self::Dismissed, Self::Reverted];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Applied => "applied",
            Self::Dismissed => "dismissed",
            Self::Reverted => "reverted",
        }
    }

    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.as_str() == value)
    }
}

/// An operator's verdict on one security event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventLabel {
    TruePositive,
    FalsePositive,
}

impl EventLabel {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TruePositive => "true_positive",
            Self::FalsePositive => "false_positive",
        }
    }

    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "true_positive" => Some(Self::TruePositive),
            "false_positive" => Some(Self::FalsePositive),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_defaults_validate_and_bounds_are_named() {
        assert_eq!(TuningConfig::default().validate(), Ok(()));
        let mut c = TuningConfig {
            window_hours: 1,
            ..TuningConfig::default()
        };
        assert_eq!(c.validate(), Err("tuning.window_hours must be 24..=2160".into()));
        c.window_hours = 168;
        c.advisor.enabled = true;
        assert!(c.validate().is_err(), "an enabled advisor needs a URL");
        c.advisor.url = "https://advisor.internal/tuning".into();
        assert_eq!(c.validate(), Ok(()));
        c.advisor.url = "file:///etc/passwd".into();
        assert!(c.validate().is_err());
    }

    #[test]
    fn names_round_trip() {
        for k in SuggestionKind::ALL {
            assert_eq!(SuggestionKind::parse(k.as_str()), Some(k));
        }
        for s in SuggestionStatus::ALL {
            assert_eq!(SuggestionStatus::parse(s.as_str()), Some(s));
        }
        assert_eq!(EventLabel::parse("false_positive"), Some(EventLabel::FalsePositive));
        assert_eq!(EventLabel::parse("maybe"), None);
        let parsed: TuningConfig = toml::from_str("enabled = false\n[advisor]\ntimeout_secs = 5\n").expect("parses");
        assert!(!parsed.enabled);
        assert_eq!(parsed.advisor.timeout_secs, 5);
        assert!(toml::from_str::<TuningConfig>("model = \"x\"\n").is_err());
    }
}
