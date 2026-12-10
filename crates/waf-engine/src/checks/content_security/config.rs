//! Immutable runtime content-security config, compiled at engine startup.
//!
//! Compiled from the serializable
//! [`waf_common::content_security_config::ContentSecurityConfig`] (plan v2.2
//! §6.5). This is where detector-id strings are resolved to
//! [`super::types::DetectorId`] — `waf-common` deliberately never depends on the
//! engine's `DetectorId`.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nix::time::{ClockId, clock_gettime};
use waf_common::content_security_config::ContentSecurityConfig;

use crate::checks::Lane1BodyBudget;
use crate::checks::body_policy::BodyPolicy;

use super::budget::Budget;
use super::canary::BreakerConfig;
use super::detectors::RuleToggles;
use super::scoring::RuntimeScoringConfig;
use super::types::AttackKind;

/// Runtime enforcement mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnforcementMode {
    /// Semantic lane produces no action at all.
    Off,
    /// Shadow mode — at most a `LogOnly` security event (the safe default).
    LogOnly,
    /// May block, subject to canary + breaker + host `log_only_mode`.
    Enforce,
}

/// Parse a serialized enforcement-mode string into [`EnforcementMode`]. Shared by
/// the global mode and the E0 per-family overrides so both accept exactly the
/// same vocabulary. Assumes [`ContentSecurityConfig::validate`] already ran, but
/// re-checks defensively (a programmatic config may bypass `load_config`).
fn parse_enforcement_mode(s: &str) -> Result<EnforcementMode, String> {
    match s {
        "off" => Ok(EnforcementMode::Off),
        "log_only" => Ok(EnforcementMode::LogOnly),
        "enforce" => Ok(EnforcementMode::Enforce),
        other => Err(format!("unknown enforcement_mode '{other}'")),
    }
}

/// What happens to a structured (JSON / XML) request body, routed by its
/// `Content-Type`, that the CRS body scanner could not fully inspect
/// (`[content_security] uninspectable_body`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UninspectableBodyPolicy {
    /// Refuse it with `403` (rule `BODY-200002`), as `ModSecurity`'s rule 200002
    /// does on `REQBODY_ERROR`. The default.
    Block,
    /// Forward it, counted and logged. Literal extraction keeps CRS reading
    /// the rest of the body.
    Allow,
}

/// Parse the serialized policy. Re-checks defensively, like
/// [`parse_enforcement_mode`].
fn parse_uninspectable_body(s: &str) -> Result<UninspectableBodyPolicy, String> {
    match s {
        "block" => Ok(UninspectableBodyPolicy::Block),
        "allow" => Ok(UninspectableBodyPolicy::Allow),
        other => Err(format!("unknown uninspectable_body '{other}'")),
    }
}

/// SQL dialect assumption. P1 is global `Generic` only (plan §14.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    Generic,
}

/// The monotonic clock the Lane 2 deadline reads (audit V1, CS-01).
///
/// Production reads [`Instant::now`]. A test injects its own, so a deadline
/// test trips on a clock it advances itself and never depends on how fast the
/// machine running it is.
#[derive(Clone)]
pub struct Lane2Clock(Option<Arc<dyn Fn() -> Instant + Send + Sync>>);

impl Lane2Clock {
    /// The system's monotonic clock.
    #[must_use]
    pub const fn system() -> Self {
        Self(None)
    }

    /// **Test only.** A clock that reads `now` instead of the system clock.
    ///
    /// Public, and hidden from the documentation, only because the deadline
    /// tests in `tests/`, in the gateway crate and in the fuzz targets are
    /// separate crates and cannot see a `#[cfg(test)]` item. Production code
    /// never calls it: a config compiled from a file always has
    /// [`Self::system`] (B10 review F8).
    #[doc(hidden)]
    #[must_use]
    pub fn from_fn(now: impl Fn() -> Instant + Send + Sync + 'static) -> Self {
        Self(Some(Arc::new(now)))
    }

    /// The current instant on this clock.
    #[must_use]
    pub fn now(&self) -> Instant {
        self.0.as_ref().map_or_else(Instant::now, |now| now())
    }
}

impl Default for Lane2Clock {
    fn default() -> Self {
        Self::system()
    }
}

impl fmt::Debug for Lane2Clock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_some() {
            "Lane2Clock(injected)"
        } else {
            "Lane2Clock(system)"
        })
    }
}

/// The CPU clock the Lane 1 deadline charges (B53c, D5.1), and the CRS body
/// budget too (B56).
///
/// Production reads `CLOCK_THREAD_CPUTIME_ID`, the CPU time of the calling
/// thread: time the thread waits for a core, or is held back by a CPU quota,
/// does not advance it. One probe read when a config is compiled decides the
/// mode; if it fails, the clock is in wall mode, the deadline charges wall
/// time ([`Lane2Clock`]) as before, and the load says so once. A test injects
/// its own (see [`Self::from_fn`]).
#[derive(Clone)]
pub struct Lane1CpuClock(CpuSource);

#[derive(Clone)]
enum CpuSource {
    /// The calling thread's CPU clock.
    Thread,
    /// No CPU clock: the deadline charges wall time.
    Wall,
    /// A test's clock; `None` is a failed read.
    Injected(Arc<dyn Fn() -> Option<Duration> + Send + Sync>),
}

impl Lane1CpuClock {
    /// The calling thread's CPU clock, or wall mode when a probe read of it
    /// fails.
    #[must_use]
    pub fn thread() -> Self {
        if thread_cpu_time().is_some() {
            Self(CpuSource::Thread)
        } else {
            Self::wall()
        }
    }

    /// Wall mode: there is no CPU reading, so the deadline charges wall time,
    /// which refuses earlier, never later. What [`Self::thread`] falls back
    /// to; public, and hidden from the documentation, for the tests in
    /// `tests/`.
    #[doc(hidden)]
    #[must_use]
    pub const fn wall() -> Self {
        Self(CpuSource::Wall)
    }

    /// **Test only.** A clock that reads `now` instead of the thread's CPU
    /// time.
    ///
    /// Public, and hidden from the documentation, for the same reason as
    /// [`Lane2Clock::from_fn`]: the deadline tests in `tests/` are a separate
    /// crate. A config compiled from a file always has [`Self::thread`].
    #[doc(hidden)]
    #[must_use]
    pub fn from_fn(now: impl Fn() -> Duration + Send + Sync + 'static) -> Self {
        Self(CpuSource::Injected(Arc::new(move || Some(now()))))
    }

    /// A clock whose reads may fail (`None`), for the fallback tests.
    #[cfg(test)]
    pub(crate) fn from_fallible_fn(now: impl Fn() -> Option<Duration> + Send + Sync + 'static) -> Self {
        Self(CpuSource::Injected(Arc::new(now)))
    }

    /// Whether the clock is in wall mode: the deadline charges wall time.
    #[must_use]
    pub const fn is_wall(&self) -> bool {
        matches!(self.0, CpuSource::Wall)
    }

    /// The calling thread's CPU time on this clock: `None` in wall mode or
    /// when the read fails.
    #[must_use]
    pub fn now(&self) -> Option<Duration> {
        match &self.0 {
            CpuSource::Thread => thread_cpu_time(),
            CpuSource::Wall => None,
            CpuSource::Injected(now) => now(),
        }
    }
}

impl Default for Lane1CpuClock {
    fn default() -> Self {
        Self::thread()
    }
}

impl fmt::Debug for Lane1CpuClock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            CpuSource::Thread => "Lane1CpuClock(thread)",
            CpuSource::Wall => "Lane1CpuClock(wall)",
            CpuSource::Injected(_) => "Lane1CpuClock(injected)",
        })
    }
}

/// The calling thread's CPU time, `None` when the clock cannot be read.
fn thread_cpu_time() -> Option<Duration> {
    clock_gettime(ClockId::CLOCK_THREAD_CPUTIME_ID).ok().map(Duration::from)
}

/// One inspection segment's clocks (B53c D5.1, generalised by B56): a span of
/// synchronous inspection work, timed from its start to now, on the wall
/// clock and the CPU clock of the inspection deadlines.
///
/// Lane 1 times one segment per `run_lane1` call, the header phase or one
/// body window; the CRS body budget one per body-window evaluation. Both read
/// the same clocks, [`RuntimeContentSecurityConfig::lane1_clock`] and
/// [`RuntimeContentSecurityConfig::lane1_cpu_clock`].
///
/// A segment is one synchronous call: with no `.await` in it, tokio cannot
/// move it to another worker thread, and when the OS moves the thread to
/// another core its CPU clock moves with it. The segments of one request may
/// run on different threads, so a start reading belongs to its segment alone
/// and is never carried to the next.
pub(crate) struct InspectionSegment<'a> {
    wall: &'a Lane2Clock,
    cpu: &'a Lane1CpuClock,
    wall_started: Instant,
    cpu_started: Option<Duration>,
}

impl<'a> InspectionSegment<'a> {
    /// Start a segment: one read of each clock.
    pub(crate) fn start(wall: &'a Lane2Clock, cpu: &'a Lane1CpuClock) -> Self {
        Self {
            wall,
            cpu,
            wall_started: wall.now(),
            cpu_started: cpu.now(),
        }
    }

    /// Wall time since the start. A thread's CPU time over an interval never
    /// exceeds the interval's wall time, so a segment within the deadline on
    /// this is within it on CPU time, and the CPU clock need not be read.
    pub(crate) fn wall_elapsed(&self) -> Duration {
        self.wall.now().saturating_duration_since(self.wall_started)
    }

    /// The time the segment is charged so far: the thread's CPU time since
    /// the start, never more than the wall time since the start. Wall time
    /// when a CPU read fails, reads below its start, or the clock is in wall
    /// mode, which charges more, so refuses earlier, never later.
    pub(crate) fn elapsed(&self) -> Duration {
        let wall = self.wall_elapsed();
        match (self.cpu_started, self.cpu.now()) {
            (Some(started), Some(now)) if now >= started => now.saturating_sub(started).min(wall),
            _ => wall,
        }
    }
}

/// Compiled, immutable Lane 2 configuration held by the subsystem.
#[derive(Debug, Clone)]
pub struct RuntimeContentSecurityConfig {
    pub enabled: bool,
    pub enforcement_mode: EnforcementMode,
    /// Per-family enforcement-mode overrides (E0). A family present here uses its
    /// mode instead of [`Self::enforcement_mode`]; absent families inherit the
    /// global mode. Empty by default → identical to the pure-global posture.
    pub enforcement_overrides: HashMap<AttackKind, EnforcementMode>,
    pub dialect: Dialect,
    pub hpp_enabled: bool,
    pub rollout_bps: u32,
    pub rollout_salt: String,
    pub budget: Budget,
    /// Lane 1's request-body admission cap. Compiled from
    /// `[content_security.lane1]`; [`Lane1BodyBudget::DEFAULT`] (64 KiB) when the
    /// config does not mention it, because an unbounded Lane 1 is a `DoS` surface
    /// rather than a neutral starting point.
    ///
    /// It lives on this struct because [`super::ContentSecuritySubsystem`] owns
    /// *both* lanes — it is the one place that constructs the four frozen Lane 1
    /// detectors — so this is the config that already reaches them.
    pub lane1_body_budget: Lane1BodyBudget,
    /// Most bytes the Lane 1 detectors may read from one request's header
    /// scope, decoded copies included (`[content_security.lane1]
    /// max_header_scan_bytes`, B53 D4). Over it the request is refused with
    /// `LANE1-001`. `0` = unlimited.
    pub lane1_header_scan_budget: usize,
    /// What the Lane 1 deadline grows by per MiB of body admitted
    /// (`[content_security.lane1] deadline_ms_per_mib`, B58). Zero keeps
    /// the deadline absolute.
    pub lane1_deadline_per_mib: Duration,
    /// `[content_security.body]` (B58): the data limit, what a body over it
    /// gets, and the opaque types. Like `uninspectable_body` it governs the
    /// CRS hosts too, so it applies whether or not Lane 2 is `enabled`.
    pub body: BodyPolicy,
    pub breaker: BreakerConfig,
    pub scoring: RuntimeScoringConfig,
    /// Per-rule amendment to the detectors' compiled-in `default_on` states,
    /// resolved from `rules_enabled` / `rules_disabled`. Empty by default, in
    /// which case every detector compiles exactly the rule set it always did.
    pub rule_toggles: RuleToggles,
    /// The structured-body fail-closed policy. It governs CRS body inspection,
    /// not Lane 2, so it is compiled and honoured whether or not the lane is
    /// `enabled`; it lives here because this is the config that already
    /// reaches the engine and travels with the cluster's Lane 2 sync.
    pub uninspectable_body: UninspectableBodyPolicy,
    /// The clock the Lane 2 deadline (`budget.lane2_deadline`) is measured
    /// on. Always the system clock when compiled from a config file; tests
    /// replace it (see [`Lane2Clock::from_fn`]), and nothing else should.
    #[doc(hidden)]
    pub lane2_clock: Lane2Clock,
    /// The wall clock of the Lane 1 deadline (`budget.lane1_deadline`, B53
    /// D5) and of the CRS body budget (`[owasp] body_deadline_ms`, B56): each
    /// is checked on it first, and the CPU clock is read only once it has
    /// passed. Always the system clock when compiled from a config file;
    /// tests replace it, and nothing else should.
    #[doc(hidden)]
    pub lane1_clock: Lane2Clock,
    /// The CPU clock the Lane 1 deadline (B53c D5.1) and the CRS body budget
    /// (B56) charge. Always [`Lane1CpuClock::thread`] when compiled from a
    /// config file; tests replace it, and nothing else should.
    #[doc(hidden)]
    pub lane1_cpu_clock: Lane1CpuClock,
}

impl Default for RuntimeContentSecurityConfig {
    /// The zero-config default: the entire Lane 2 lane is off, shadow mode,
    /// global generic dialect, HPP off, no rollout, empty scoring — and the
    /// Lane 1 body budget at its 64 KiB default, which is a Lane 1 property and
    /// therefore applies even with Lane 2 off.
    fn default() -> Self {
        Self {
            enabled: false,
            enforcement_mode: EnforcementMode::LogOnly,
            enforcement_overrides: HashMap::new(),
            dialect: Dialect::Generic,
            hpp_enabled: false,
            rollout_bps: 0,
            rollout_salt: String::new(),
            budget: Budget::default(),
            lane1_body_budget: Lane1BodyBudget::DEFAULT,
            lane1_header_scan_budget: waf_common::content_security_config::DEFAULT_LANE1_MAX_HEADER_SCAN_BYTES,
            lane1_deadline_per_mib: Duration::from_millis(
                waf_common::content_security_config::DEFAULT_LANE1_DEADLINE_MS_PER_MIB,
            ),
            body: BodyPolicy::default(),
            breaker: BreakerConfig::default(),
            scoring: RuntimeScoringConfig::default(),
            rule_toggles: RuleToggles::default(),
            uninspectable_body: UninspectableBodyPolicy::Block,
            lane2_clock: Lane2Clock::system(),
            lane1_clock: Lane2Clock::system(),
            lane1_cpu_clock: Lane1CpuClock::thread(),
        }
    }
}

impl RuntimeContentSecurityConfig {
    /// Compile the serializable config into the immutable runtime form.
    ///
    /// Re-runs [`ContentSecurityConfig::validate`] defensively (so a config
    /// constructed programmatically, bypassing `load_config`, is still checked),
    /// then resolves enforcement mode, dialect and the detector-id strings.
    pub fn compile(cfg: &ContentSecurityConfig) -> Result<Self, String> {
        cfg.validate()?;

        let enforcement_mode = parse_enforcement_mode(&cfg.enforcement_mode)?;

        // Resolve the per-family overrides (E0): family-key string → AttackKind,
        // mode string → EnforcementMode. Rejects an unknown family the same way
        // the scoring compile rejects an unknown `[attacks]` family.
        let mut enforcement_overrides = HashMap::new();
        for (family_key, mode) in &cfg.enforcement_overrides {
            let Some(attack) = AttackKind::from_config_key(family_key) else {
                return Err(format!(
                    "enforcement_overrides references unknown attack family '{family_key}'"
                ));
            };
            enforcement_overrides.insert(attack, parse_enforcement_mode(mode)?);
        }

        let dialect = match cfg.dialect.as_str() {
            "generic" => Dialect::Generic,
            other => return Err(format!("unknown dialect '{other}'")),
        };

        Ok(Self {
            enabled: cfg.enabled,
            enforcement_mode,
            enforcement_overrides,
            dialect,
            hpp_enabled: cfg.hpp,
            rollout_bps: cfg.rollout_bps,
            rollout_salt: cfg.rollout_salt.clone(),
            budget: Budget {
                lane1_deadline: Duration::from_millis(cfg.lane1.deadline_ms),
                ..Budget::from_config(&cfg.budget)
            },
            lane1_body_budget: Lane1BodyBudget::from_bytes(cfg.lane1.max_body_bytes),
            lane1_header_scan_budget: cfg.lane1.max_header_scan_bytes,
            lane1_deadline_per_mib: Duration::from_millis(cfg.lane1.deadline_ms_per_mib),
            body: BodyPolicy::compile(&cfg.body)?,
            breaker: BreakerConfig::from_config(&cfg.breaker),
            scoring: RuntimeScoringConfig::compile(cfg)?,
            // Resolved here, against the engine's rule inventory, for the same
            // reason the detector ids are: `waf-common` must not learn what rules
            // exist. An unknown key returns `Err` and the caller (`main.rs`)
            // turns that into a refused startup.
            rule_toggles: RuleToggles::resolve(&cfg.rules_enabled, &cfg.rules_disabled)?,
            uninspectable_body: parse_uninspectable_body(&cfg.uninspectable_body)?,
            lane2_clock: Lane2Clock::system(),
            lane1_clock: Lane2Clock::system(),
            // One probe read: wall mode if this host cannot read it.
            lane1_cpu_clock: Lane1CpuClock::thread(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use waf_common::content_security_config::SemanticAttackConfig;

    use super::*;

    #[test]
    fn default_config_is_off() {
        let rt = RuntimeContentSecurityConfig::default();
        assert!(!rt.enabled);
        assert_eq!(rt.enforcement_mode, EnforcementMode::LogOnly);
        assert_eq!(rt.dialect, Dialect::Generic);
    }

    /// Audit V1, CS-01: the deadline and the header-scope caps compile into
    /// the runtime budget, and the clock is the system's.
    #[test]
    fn lane1_header_budget_and_deadline_compile() {
        let rt = RuntimeContentSecurityConfig::compile(&ContentSecurityConfig::default()).expect("valid");
        assert_eq!(rt.lane1_header_scan_budget, 262_144);
        assert_eq!(rt.budget.lane1_deadline, Duration::from_millis(50));
        assert_eq!(format!("{:?}", rt.lane1_clock), "Lane2Clock(system)");
        let mut cfg = ContentSecurityConfig::default();
        cfg.lane1.max_header_scan_bytes = 0;
        cfg.lane1.deadline_ms = 0;
        let rt = RuntimeContentSecurityConfig::compile(&cfg).expect("valid");
        assert_eq!(
            (rt.lane1_header_scan_budget, rt.budget.lane1_deadline),
            (0, Duration::ZERO)
        );
        let default = RuntimeContentSecurityConfig::default();
        assert_eq!(default.lane1_header_scan_budget, 262_144);
        assert_eq!(default.budget.lane1_deadline, Duration::from_millis(50));
    }

    /// B58: the data limit, its policy, the opaque types and the per-MiB
    /// allowance compile, and the zero-config default carries the shipped
    /// values.
    #[test]
    fn body_policy_and_allowance_compile() {
        use crate::checks::body_policy::OverDataLimit;

        let rt = RuntimeContentSecurityConfig::compile(&ContentSecurityConfig::default()).expect("valid");
        let default = RuntimeContentSecurityConfig::default();
        for config in [&rt, &default] {
            assert_eq!(config.body.max_data_bytes, 1_048_576);
            assert_eq!(config.body.over_data_limit, OverDataLimit::Refuse);
            assert!(config.body.opaque_types.matches("image/webp"));
            assert_eq!(config.lane1_deadline_per_mib, Duration::from_millis(240));
        }
        let mut cfg = ContentSecurityConfig::default();
        cfg.body.max_data_bytes = 0;
        cfg.body.over_data_limit = "allow".to_string();
        cfg.body.opaque_types = vec!["Application/X-Thing".to_string()];
        cfg.lane1.deadline_ms_per_mib = 0;
        let rt = RuntimeContentSecurityConfig::compile(&cfg).expect("valid");
        assert_eq!(rt.body.max_data_bytes, 0);
        assert_eq!(rt.body.over_data_limit, OverDataLimit::Allow);
        assert!(rt.body.opaque_types.matches("application/x-thing"));
        assert!(!rt.body.opaque_types.matches("image/webp"));
        assert_eq!(rt.lane1_deadline_per_mib, Duration::ZERO);
        cfg.body.over_data_limit = "drop".to_string();
        assert!(RuntimeContentSecurityConfig::compile(&cfg).is_err());
    }

    /// B53c T5.4: a compiled config, and the default, charge the thread's
    /// CPU clock; the other modes say what they are.
    #[test]
    fn lane1_cpu_clock_names_its_mode() {
        let rt = RuntimeContentSecurityConfig::compile(&ContentSecurityConfig::default()).expect("valid");
        assert_eq!(format!("{:?}", rt.lane1_cpu_clock), "Lane1CpuClock(thread)");
        assert!(!rt.lane1_cpu_clock.is_wall());
        let default = RuntimeContentSecurityConfig::default();
        assert_eq!(format!("{:?}", default.lane1_cpu_clock), "Lane1CpuClock(thread)");

        let injected = Lane1CpuClock::from_fn(|| Duration::from_millis(7));
        assert_eq!(format!("{injected:?}"), "Lane1CpuClock(injected)");
        assert_eq!(injected.now(), Some(Duration::from_millis(7)));

        let wall = Lane1CpuClock::wall();
        assert_eq!(format!("{wall:?}"), "Lane1CpuClock(wall)");
        assert!(wall.is_wall());
        assert_eq!(wall.now(), None, "wall mode has no CPU reading");
    }

    /// B53c T5.5, on the real clock: a sleeping thread does not advance it,
    /// and a busy one does, at the rate it runs. Neither depends on the load:
    /// the sleep advances it by far less than it lasts, and 20 ms of CPU take
    /// far less than 5 s of wall time on any host that runs the suite.
    #[test]
    fn the_thread_cpu_clock_counts_running_not_waiting() {
        let clock = Lane1CpuClock::thread();
        assert!(!clock.is_wall(), "macOS and Linux read the thread CPU clock");
        let read = || clock.now().expect("the thread CPU clock reads");

        let before = read();
        std::thread::sleep(Duration::from_millis(100));
        let slept = read().saturating_sub(before);
        assert!(
            slept < Duration::from_millis(10),
            "a 100 ms sleep advanced it {slept:?}"
        );

        let wall = Instant::now();
        let from = read();
        let mut spins = 0_u64;
        while read().saturating_sub(from) < Duration::from_millis(20) && wall.elapsed() < Duration::from_secs(5) {
            spins = std::hint::black_box(spins.wrapping_add(1));
        }
        let busy = read().saturating_sub(from);
        assert!(busy >= Duration::from_millis(20), "20 ms of CPU not reached: {busy:?}");
        assert!(
            wall.elapsed() < Duration::from_secs(5),
            "{:?} of wall time",
            wall.elapsed()
        );
    }

    #[test]
    fn lane2_deadline_and_header_caps_compile() {
        let mut cfg = ContentSecurityConfig::default();
        cfg.budget.lane2_deadline_ms = 12;
        cfg.budget.max_header_field_input_bytes = 1024;
        cfg.budget.max_header_ast_attempts = 2;
        cfg.budget.max_header_html_parse_attempts = 1;
        let rt = RuntimeContentSecurityConfig::compile(&cfg).expect("valid");
        assert_eq!(rt.budget.lane2_deadline, std::time::Duration::from_millis(12));
        assert_eq!(rt.budget.max_header_field_input_bytes, 1024);
        assert_eq!(rt.budget.max_header_ast_attempts, 2);
        assert_eq!(rt.budget.max_header_html_parse_attempts, 1);
        assert_eq!(format!("{:?}", rt.lane2_clock), "Lane2Clock(system)");

        let fixed = Instant::now();
        let injected = Lane2Clock::from_fn(move || fixed);
        assert_eq!(format!("{injected:?}"), "Lane2Clock(injected)");
        assert_eq!(injected.now(), fixed);
    }

    #[test]
    fn compile_resolves_detector_ids() {
        let mut weights = BTreeMap::new();
        weights.insert("struct_rule".to_string(), 0.5);
        weights.insert("ast".to_string(), 0.5);
        let mut attacks = BTreeMap::new();
        attacks.insert(
            "sql_injection".to_string(),
            SemanticAttackConfig {
                enabled: true,
                weights,
                log_threshold: 40,
                block_threshold: 80,
                hard_veto_allowlist: Vec::new(),
            },
        );
        let cfg = ContentSecurityConfig {
            enabled: true,
            attacks,
            ..ContentSecurityConfig::default()
        };
        let rt = RuntimeContentSecurityConfig::compile(&cfg).expect("valid config compiles");
        assert!(rt.enabled);
        assert_eq!(rt.scoring.attacks.len(), 1);
    }

    #[test]
    fn shipped_default_toml_compiles_all_families() {
        use super::super::types::AttackKind;

        // Regression: the shipped `configs/default.toml` must load, validate and
        // compile through the runtime — proving every family's detector-id
        // (`struct_rule` / `rce` / `traversal`) resolves and the weight sums are
        // accepted. Guards against config drift breaking startup.
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../configs/default.toml");
        let app = waf_common::config::load_config(path).expect("shipped default.toml must load + validate");
        let rt = RuntimeContentSecurityConfig::compile(&app.content_security)
            .expect("shipped default.toml content_security must compile");
        assert!(rt.enabled, "shipped lane is enabled (shadow)");
        assert_eq!(
            rt.enforcement_mode,
            EnforcementMode::LogOnly,
            "shipped posture is log_only"
        );
        // All ten families present and enabled (SQLi/RCE/Traversal + P-XSS-1 Xss
        // + T2-A Xxe + T2-B NoSqlInjection + T2-C Ssti + T2-D LdapInjection + T2-E
        // XpathInjection + T2-F Deserialization).
        for fam in [
            AttackKind::SqlInjection,
            AttackKind::Rce,
            AttackKind::Traversal,
            AttackKind::Xss,
            AttackKind::Xxe,
            AttackKind::NoSqlInjection,
            AttackKind::Ssti,
            AttackKind::LdapInjection,
            AttackKind::XpathInjection,
            AttackKind::Deserialization,
        ] {
            let ac = rt.scoring.attacks.get(&fam).expect("family present");
            assert!(ac.enabled, "{fam:?} enabled");
            assert!(
                ac.hard_veto_allowlist.is_empty(),
                "{fam:?} hard-veto allowlist must be empty pre-holdout"
            );
        }
    }

    #[test]
    fn compile_resolves_rule_toggles() {
        let cfg = ContentSecurityConfig {
            rules_enabled: vec!["nosql.comparison_operator".to_string()],
            rules_disabled: vec!["sql.union_select".to_string()],
            ..ContentSecurityConfig::default()
        };
        let rt = RuntimeContentSecurityConfig::compile(&cfg).expect("known keys compile");
        assert_eq!(rt.rule_toggles.forced_on(), vec!["nosql.comparison_operator"]);
        assert_eq!(rt.rule_toggles.forced_off(), vec!["sql.union_select"]);
    }

    #[test]
    fn compile_refuses_an_unknown_rule_key() {
        // The whole point of resolving here rather than warning at first use:
        // startup stops, so a typo cannot masquerade as a rule that does nothing.
        let cfg = ContentSecurityConfig {
            rules_enabled: vec!["nosql.comparison_operatr".to_string()],
            ..ContentSecurityConfig::default()
        };
        let err = RuntimeContentSecurityConfig::compile(&cfg).expect_err("must not compile");
        assert!(err.contains("nosql.comparison_operatr"), "{err}");
    }

    #[test]
    fn shipped_default_toml_amends_no_rule() {
        // The shipped config documents the switches with two empty lists. If it
        // ever ships a non-empty one, every recorded detection baseline in the
        // repository is measuring a different rule set than it claims to.
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../configs/default.toml");
        let app = waf_common::config::load_config(path).expect("shipped default.toml must load + validate");
        assert_eq!(app.content_security.rules_enabled, [] as [String; 0]);
        assert_eq!(app.content_security.rules_disabled, [] as [String; 0]);
        let rt = RuntimeContentSecurityConfig::compile(&app.content_security).expect("compiles");
        assert!(rt.rule_toggles.is_empty());
    }

    #[test]
    fn compile_resolves_enforcement_overrides() {
        use super::super::types::AttackKind;

        let mut weights = BTreeMap::new();
        weights.insert("struct_rule".to_string(), 1.0);
        let mut attacks = BTreeMap::new();
        attacks.insert(
            "sql_injection".to_string(),
            SemanticAttackConfig {
                enabled: true,
                weights,
                log_threshold: 40,
                block_threshold: 80,
                hard_veto_allowlist: Vec::new(),
            },
        );
        let mut overrides = BTreeMap::new();
        overrides.insert("sql_injection".to_string(), "enforce".to_string());
        let cfg = ContentSecurityConfig {
            enabled: true,
            // Global stays log_only; only SQLi is overridden to enforce.
            attacks,
            enforcement_overrides: overrides,
            ..ContentSecurityConfig::default()
        };
        let rt = RuntimeContentSecurityConfig::compile(&cfg).expect("valid override compiles");
        assert_eq!(rt.enforcement_mode, EnforcementMode::LogOnly, "global stays shadow");
        assert_eq!(
            rt.enforcement_overrides.get(&AttackKind::SqlInjection).copied(),
            Some(EnforcementMode::Enforce),
            "the SQLi family override resolves to enforce"
        );
        assert!(
            !rt.enforcement_overrides.contains_key(&AttackKind::Rce),
            "an un-overridden family inherits the global mode (absent from the map)"
        );
    }

    #[test]
    fn compile_rejects_unknown_detector() {
        let mut weights = BTreeMap::new();
        weights.insert("nonexistent".to_string(), 1.0);
        let mut attacks = BTreeMap::new();
        attacks.insert(
            "sql_injection".to_string(),
            SemanticAttackConfig {
                enabled: true,
                weights,
                log_threshold: 40,
                block_threshold: 80,
                hard_veto_allowlist: Vec::new(),
            },
        );
        let cfg = ContentSecurityConfig {
            enabled: true,
            attacks,
            ..ContentSecurityConfig::default()
        };
        assert!(RuntimeContentSecurityConfig::compile(&cfg).is_err());
    }
}
