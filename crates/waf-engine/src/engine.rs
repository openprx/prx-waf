use std::ops::ControlFlow;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::Instant;

use arc_swap::{ArcSwap, ArcSwapOption};
use parking_lot::RwLock as ParkingRwLock;
use tracing::{debug, info, warn};
use uuid::Uuid;

use waf_common::metrics;
use waf_common::{AuditLogConfig, DetectionResult, OwaspConfig, Phase, RequestCtx, WafAction, WafDecision};
use waf_storage::{
    Database,
    models::{AttackLog, CreateSecurityEvent, CreateSemanticObservation},
};

mod api;

use crate::audit_log::{AuditLogSink, spawn_worker_if_runtime as spawn_audit_worker_if_runtime};
use crate::block_page::render_block_page;
use crate::checker::{
    RuleStore, check_ip_blacklist, check_ip_feed_blocklist, check_ip_whitelist, check_url_blacklist,
    check_url_whitelist,
};
use crate::checks::body_policy::{
    BODY_LIMIT_STATUS, BodyAdmission, BodyClass, BodyWindowFacts, OverDataLimit, WindowOutcome, Withheld,
    body_limit_result, is_post, record_data_limit,
};
use crate::checks::body_processors::{
    self, BodyRoute, Declaration, StructuredSignals, StructuredWindow, Uninspectable, UninspectableReason,
};
use crate::checks::content_security::budget::{
    CRS_BODY_LIMIT_STATUS, CrsBodyDeadline, CrsBodyLimits, crs_body_load_warnings, warn_crs_body_deadline,
};
use crate::checks::content_security::config::UninspectableBodyPolicy;
use crate::checks::multipart::{self, Boundary};
use crate::checks::owasp::multipart_strict_detection;
use crate::checks::{
    AntiHotlinkCheck, BotCheck, CcCheck, Check, ContentInspectionState, ContentSecuritySubsystem, ContentVerdict,
    GeoCheck, InspectionScope, OWASPCheck, OverrideLoadReport, RuntimeContentSecurityConfig, ScannerCheck,
    SemanticAction, SensitiveCheck,
};
use crate::community::{CommunityChecker, CommunityReporter, RequestInfo};
use crate::crowdsec::{AppSecClient, AppSecResult, CrowdSecChecker, FallbackAction, appsec_to_detection};
use crate::detection_sink::{
    ATTACK_LOG_CHANNEL_CAPACITY, DetectionLogSink, SECURITY_EVENT_CHANNEL_CAPACITY,
    spawn_worker_if_runtime as spawn_detection_worker_if_runtime,
};
use crate::geoip::GeoIpService;
use crate::rules::cluster_sync::{SyncedRuleStore, SyncedSemanticConfig};
use crate::rules::engine::{CustomRuleMatch, CustomRulesEngine, RuleAction};
use crate::rules::registry::RuleRegistry;
use crate::semantic_sink::{
    EVENT_CHANNEL_CAPACITY, OBSERVATION_CHANNEL_CAPACITY, SemanticObservationSink, spawn_worker_if_runtime,
};

/// Rule id of the structured-body fail-closed decision. It echoes
/// `ModSecurity` rule 200002 (`REQBODY_ERROR`), whose role it takes.
const UNINSPECTABLE_BODY_RULE_ID: &str = "BODY-200002";

/// Rule id of the charset floor's refusal (B61): a request whose
/// `Content-Type` `charset` cannot be read as every origin may read it.
const CHARSET_RULE_ID: &str = "BODY-CHARSET-001";

/// Rule name of [`CHARSET_RULE_ID`].
const CHARSET_RULE_NAME: &str = "Request body charset not inspectable";

/// Status of [`CHARSET_RULE_ID`].
const CHARSET_STATUS: u16 = 403;

/// The `uncovered` label: a UTF-16 or UTF-32 body that no chain on its host
/// reads in every byte order an origin may (a CRS-only host).
const CHARSET_UNCOVERED: &str = "uncovered";

/// How often the charset floor's WARN is repeated.
const CHARSET_WARN_INTERVAL_SECS: u64 = 30;

/// Seconds since [`OPT_OUT_EPOCH`] at the last charset floor WARN.
static CHARSET_LAST_WARN: AtomicU64 = AtomicU64::new(OPT_OUT_NEVER_WARNED);

/// Charset floor refusals since process start, for its WARN.
static CHARSET_REFUSALS: AtomicU64 = AtomicU64::new(0);

/// Sentinel for "the opt-out WARN has not been emitted yet".
const OPT_OUT_NEVER_WARNED: u64 = u64::MAX;

/// How often the opt-out WARN is repeated, as for the Lane 1 budget WARN.
const OPT_OUT_WARN_INTERVAL_SECS: u64 = 30;

/// Uninspectable structured bodies forwarded because of
/// `uninspectable_body = "allow"`, since process start. Requests, not windows:
/// each request reports at most once.
static OPT_OUT_ALLOWS: AtomicU64 = AtomicU64::new(0);

/// Seconds since [`OPT_OUT_EPOCH`] at the last opt-out WARN.
static OPT_OUT_LAST_WARN: AtomicU64 = AtomicU64::new(OPT_OUT_NEVER_WARNED);

/// Monotonic anchor for the opt-out WARN throttle.
static OPT_OUT_EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

/// What the OWASP CRS phase decided for one evaluation (B56).
enum CrsVerdict {
    /// Nothing to act on.
    Pass,
    /// A rule, the anomaly score or the strict multipart check decided.
    Detected(DetectionResult),
    /// The request's CRS body budget refused it (`CRS-LIMIT-001`).
    OverBudget(DetectionResult),
}

/// Where one inspected body buffer sits in the request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyWindow {
    /// Absolute offset in the request body of `ctx.body_preview[0]`.
    /// Windows arrive in order; a window may repeat bytes already presented
    /// (the overlap) but must not skip any.
    pub offset: u64,
}

/// WAF engine configuration
#[derive(Debug, Clone, Default)]
pub struct WafEngineConfig {
    /// Whether to log allowed requests that matched whitelist rules
    pub log_whitelist_hits: bool,
    /// Compiled Lane 2 semantic content-security config. Default = lane off
    /// (zero-config never activates the semantic lane).
    pub content_security: RuntimeContentSecurityConfig,
    /// OWASP CRS anomaly-scoring model. Default = the upstream CRS v4.25.0
    /// numbers (critical 5 / error 4 / warning 3 / notice 2, inbound threshold
    /// 5), so a zero-config install decides the way stock CRS decides.
    pub owasp: OwaspConfig,
    /// Per-request rule-hit audit log. Default = disabled: no file is opened,
    /// no writer task is started and the request path is byte-for-byte the one
    /// that existed before the log did.
    pub audit_log: AuditLogConfig,
    /// API schema validation and endpoint inventory limits (C02).
    pub api_security: waf_common::api_security::ApiSecurityConfig,
}

/// Main WAF engine — runs all detection phases.
///
/// Phase 1-4  : IP / URL whitelist + blacklist (fast-path)
/// Phase 16   : `CrowdSec` bouncer (cache lookup — runs early for efficiency)
/// Phase 5-11 : Attack detection (CC, scanner, bot, `SQLi`, XSS, RCE, traversal)
/// Phase 16b  : `CrowdSec` `AppSec` (async HTTP check — runs after local detectors)
/// Phase 12   : Custom rules engine (Rhai scripting)
/// Phase 13   : OWASP CRS subset
/// Phase 14   : Sensitive data detection
/// Phase 15   : Anti-hotlinking
pub struct WafEngine {
    pub store: Arc<RuleStore>,
    pub custom_rules: Arc<CustomRulesEngine>,
    pub sensitive: Arc<SensitiveCheck>,
    pub hotlink: Arc<AntiHotlinkCheck>,
    db: Arc<Database>,
    #[allow(dead_code)]
    config: WafEngineConfig,
    /// CC / rate-limit checker.
    ///
    /// Kept as a dedicated field (not inside a checker vector) so it is invoked
    /// **exactly once per request** — in the header phase ([`inspect`]) only —
    /// preventing the double-counting that would otherwise occur when a request
    /// with a body is inspected again in [`inspect_body`].
    cc_check: CcCheck,
    /// Rate-limit policies per route template and verified identity (B06).
    rate_limit_check: crate::checks::RateLimitCheck,
    /// Optional cluster-wide rate-limit quota backend (wired in cluster mode).
    cluster_quota: OnceLock<Arc<dyn crate::checks::rate_limit::ClusterQuotaBackend>>,
    /// Sandboxed WASM plugin manager wired into the live request pipeline.
    plugins: OnceLock<Arc<crate::plugins::PluginManager>>,
    /// The interactive challenge's signing keys (B07).
    challenge: crate::challenge::ChallengeService,
    /// Bot checker handle, held **in addition to** the copy inside
    /// `header_checkers`.
    ///
    /// [`BotCheck`] is a cloneable handle over one shared `ArcSwapOption`, so
    /// this is the same pattern storage the request path reads — not a second
    /// copy. It is kept here because the checker vector is `Box<dyn Check>` and
    /// a reload needs the concrete type to publish a new snapshot.
    bot_check: BotCheck,
    /// Header-phase-only detectors (scanner / bot). Not re-run for body content.
    header_checkers: Vec<Box<dyn Check>>,
    /// Content-security subsystem — owns the content-type detectors
    /// (`SQLi` / XSS / RCE / traversal) as Lane 1 `legacy_veto`. Replaces the
    /// former `content_checkers` vector; invoked once per content phase (header
    /// and body) via [`ContentSecuritySubsystem::evaluate`], preserving the
    /// original same-order first-match-wins short-circuit and side effects.
    /// Swappable because a cluster worker learns its Lane 2 posture from the
    /// Main rather than from its own TOML — see [`Self::refresh_synced_rules`].
    /// On a standalone node this is written once at construction and read for
    /// the life of the process, so the load is an uncontended atomic pointer
    /// read on a path that already does several.
    content_security: ArcSwap<ContentSecuritySubsystem>,
    /// The exact JSON payload behind the currently-live `content_security`, when
    /// it came from the cluster. `None` means the live config is the one this
    /// node compiled from its own config file.
    ///
    /// This is what makes the rebuild in [`Self::refresh_synced_rules`]
    /// conditional. It has to be: that function runs on every sync tick, and the
    /// subsystem it would otherwise rebuild anchors the restart shadow latch and
    /// the circuit breaker, both measured in minutes.
    semantic_payload: ArcSwapOption<String>,
    /// The CRS pack in force (B03: swapped atomically by a reload, an
    /// approval or a rollback). Shared with the response phase through
    /// [`Self::crs_response_check`].
    crs: Arc<ArcSwap<crate::rule_pack::live::CrsSlot>>,
    /// A pack evaluated instead of the one in force on the requests its split
    /// selects (B03). Shared with [`Self::crs_response_check`].
    crs_canary: Arc<ArcSwapOption<crate::rule_pack::live::CanarySlot>>,
    /// Per-request CRS slot pins shared with [`Self::crs_response_check`] so
    /// header, body, and response phases of an in-flight request evaluate
    /// against the exact same pack generation even during concurrent swaps.
    inflight_crs_pins: Arc<dashmap::DashMap<String, Arc<crate::rule_pack::live::CrsSlot>>>,
    /// The operator override specs last applied, applied again to every pack
    /// swapped in.
    override_specs: ArcSwap<Vec<crate::checks::RuleOverrideSpec>>,
    /// Installs and switches signed rule packs (B03); set once at start when
    /// `[rule_packs] store_dir` is configured.
    rule_packs: OnceLock<Arc<crate::rule_pack::RulePackManager>>,
    /// Whether the "cluster publishes rule packs but no store" warning was
    /// logged.
    rule_pack_unsynced_warned: std::sync::atomic::AtomicBool,
    /// GeoIP-based access control check (Phase 17).
    geo_check: Arc<GeoCheck>,
    // ── Phase 6: `CrowdSec` ───────────────────────────────────────────────────
    /// Bouncer checker (set once after engine construction via `set_crowdsec`)
    crowdsec_checker: OnceLock<Arc<CrowdSecChecker>>,
    /// `AppSec` client (set once after engine construction via `set_crowdsec`)
    appsec_client: OnceLock<Arc<AppSecClient>>,
    // ── Community ──────────────────────────────────────────────────────────
    /// Community blocklist checker (set once after engine construction via `set_community`)
    community_checker: OnceLock<Arc<CommunityChecker>>,
    /// Community signal reporter for pushing detections (set once via `set_community_reporter`)
    community_reporter: OnceLock<Arc<CommunityReporter>>,
    // ── `GeoIP` ────────────────────────────────────────────────────────────────
    /// `GeoIP` lookup service (set once after engine construction via `set_geoip`)
    geoip: OnceLock<Arc<GeoIpService>>,
    // ── Cluster data-plane sync ─────────────────────────────────────────────────
    /// Shared cluster rule registry (`NodeState.rule_registry`). Attached once
    /// via [`Self::attach_synced_registry`] when this node is part of a cluster.
    /// Its presence is what makes [`crate::RuleReloader::on_rules_updated`] consume
    /// synced rules instead of reloading from the local database (worker path).
    synced_registry: OnceLock<Arc<ParkingRwLock<RuleRegistry>>>,
    /// Request-path snapshot rebuilt from the synced registry on every sync.
    ///
    /// Kept **separate** from the database-backed stores so a DB reload never
    /// prunes synced rules and vice-versa. `None` until the first sync arrives;
    /// on a standalone (non-cluster) node it stays `None`, so the request path is
    /// byte-for-byte unchanged.
    synced: ArcSwapOption<SyncedRuleStore>,
    /// Payload of the cluster-synced rule-override set currently applied, so a
    /// sync tick that carries the same set does not rebuild the layer (B08).
    synced_overrides_payload: ArcSwapOption<String>,
    /// Payload of the cluster-synced bot-pattern set currently applied (B08).
    synced_bots_payload: ArcSwapOption<String>,
    /// The operator's staged semantic enforcement per site and family (B05),
    /// from `semantic_policy_versions` or, on a worker, the Main's policy.
    semantic_policy: ArcSwap<crate::checks::SemanticSitePolicy>,
    /// Payload of the cluster-synced semantic policy currently applied (B05).
    synced_semantic_policy_payload: ArcSwapOption<String>,
    /// Bounded, back-pressured sink for Lane 2 semantic observations (codex A-1).
    /// The hot path only `try_send`s here; a single background worker (started in
    /// [`Self::new`] when a runtime is present) drains a bounded batch, then
    /// inserts the rows one-by-one (a drain-batch, **not** a single multi-row SQL
    /// statement — see [`crate::semantic_sink`]). When the lane is off this is
    /// never fed, so it stays idle.
    semantic_sink: Arc<SemanticObservationSink>,
    /// Bounded, back-pressured sink for the two tables an enforced detection
    /// writes: `attack_logs` and `security_events`.
    ///
    /// This used to be a `tokio::spawn` per detection, which is bounded by
    /// nothing at all — the hot path spawned as fast as the proxy could block
    /// requests and the pool drained at whatever `storage.max_connections`
    /// allowed. `tests/perf/results/soak/` records what that costs: half a
    /// million rows in flight and 10.4 GiB/min of RSS growth under a flood one
    /// unauthenticated client can generate. The queue is now bounded, its depth
    /// is on `prxwaf_queue_depth`, and what it has to give up is counted on
    /// `prxwaf_budget_events_total{subsystem="queue"}`.
    detection_sink: Arc<DetectionLogSink>,
    /// Rule-hit audit log, or `None` when `audit_log.enabled = false` (the
    /// default). Held here as well as inside the OWASP check because the marker
    /// line has to be written once per *request*, not once per rule match.
    audit_log: Option<Arc<AuditLogSink>>,
    /// The compiled API policy of every site and the endpoint inventory
    /// (C02).
    api: crate::api_schema::ApiRuntime,
    /// Payloads of the cluster-synced API policies currently applied, by
    /// site (C02).
    synced_api_payloads: ArcSwap<std::collections::BTreeMap<String, String>>,
}

/// Count one detection against the phase that produced it.
///
/// # Why this is a free function called from three places
///
/// There is no single choke point, and assuming there was one is how the first
/// attempt at this shipped a permanently-zero counter. The engine has **two**
/// logging sinks covering disjoint sets of phases —
/// [`WafEngine::log_attack`] for the IP and URL blocklists (including their
/// cluster-synced twins) and [`WafEngine::log_security_event`] for everything
/// that reaches the content pipeline — plus
/// [`WafEngine::record_semantic_log`], which deliberately bypasses both so the
/// shadow lane cannot change legacy logging behaviour. No request path reaches
/// more than one of them, so calling this from each counts every detection
/// exactly once.
///
/// `WafAction::Allow` is not counted: a whitelist hit short-circuits the
/// pipeline but detects nothing, and counting it would make the block-rate
/// ratio meaningless.
///
/// The rule id is deliberately not a label. 291 CRS rules times host times
/// action is the cardinality explosion the metric store exists to prevent;
/// per-rule attribution lives in `security_events` and the audit log, which are
/// queryable and bounded by retention.
fn record_detection_metric(decision: &WafDecision, result: &DetectionResult) {
    let action = match &decision.action {
        WafAction::Allow => return,
        WafAction::Block { .. } => metrics::VerdictAction::Block,
        WafAction::LogOnly => metrics::VerdictAction::LogOnly,
        WafAction::Redirect { .. } => metrics::VerdictAction::Redirect,
        WafAction::Respond { .. } => metrics::VerdictAction::Challenge,
    };
    metrics::record_detection(result.phase, action);
}

impl WafEngine {
    pub fn new(db: Arc<Database>, config: WafEngineConfig) -> Self {
        let store = Arc::new(RuleStore::new(Arc::clone(&db)));
        let custom_rules = Arc::new(CustomRulesEngine::new());
        let sensitive = Arc::new(SensitiveCheck::new());
        let hotlink = Arc::new(AntiHotlinkCheck::new());

        // Audit log: only built when enabled, so the default configuration
        // allocates no channel and starts no task.
        let audit_log = config.audit_log.enabled.then(|| {
            let sink = Arc::new(AuditLogSink::new(&config.audit_log));
            let _ = spawn_audit_worker_if_runtime(&sink);
            sink
        });

        let owasp = Arc::new(OWASPCheck::from_config(&config.owasp).with_audit_log(audit_log.clone()));
        let api = crate::api_schema::ApiRuntime::new(config.api_security.clone());
        let crs = Arc::new(ArcSwap::from_pointee(crate::rule_pack::live::CrsSlot::new(owasp)));
        let geo_check = Arc::new(GeoCheck::new());

        // CC is a dedicated field (single counting point — see field docs).
        let cc_check = CcCheck::new();

        // Header-phase-only detectors. The bot checker goes in twice by handle
        // (see the `bot_check` field docs) so `reload_rules` can republish the
        // operator pattern set that the vector's copy is reading.
        let bot_check = BotCheck::new();
        let header_checkers: Vec<Box<dyn Check>> = vec![Box::new(ScannerCheck::new()), Box::new(bot_check.clone())];

        // Content-type detectors — owned by the content-security subsystem,
        // re-used by both the header and body phases (same frozen order). The
        // Lane 2 semantic config is compiled at startup and threaded in here
        // (default = lane off).
        let content_security = ContentSecuritySubsystem::with_config(config.content_security.clone());
        // B56: the CRS body budget reads the inspection clocks of that config.
        if let Some(line) = crs_body_load_warnings(
            CrsBodyLimits::from_config(&config.owasp),
            &config.content_security.lane1_cpu_clock,
        ) {
            warn!("{line}");
        }

        // Bounded observation sink (codex A-1). Start its single drain worker on
        // the current runtime; when constructed outside a runtime (never on the
        // async server path) no worker starts and observations are dropped+counted
        // rather than panicking.
        let semantic_sink = Arc::new(SemanticObservationSink::new(
            OBSERVATION_CHANNEL_CAPACITY,
            EVENT_CHANNEL_CAPACITY,
        ));
        let _ = spawn_worker_if_runtime(&semantic_sink, Arc::clone(&db));

        // The detection write path. Unlike the semantic sink this one is fed by
        // every posture that blocks anything, so it is always built and its
        // worker always started.
        let detection_sink = Arc::new(DetectionLogSink::new(
            ATTACK_LOG_CHANNEL_CAPACITY,
            SECURITY_EVENT_CHANNEL_CAPACITY,
        ));
        let _ = spawn_detection_worker_if_runtime(&detection_sink, Arc::clone(&db));

        Self {
            store,
            custom_rules,
            sensitive,
            hotlink,
            db,
            config,
            cc_check,
            rate_limit_check: crate::checks::RateLimitCheck::new(),
            cluster_quota: OnceLock::new(),
            plugins: OnceLock::new(),
            challenge: crate::challenge::ChallengeService::default(),
            bot_check,
            header_checkers,
            content_security: ArcSwap::from_pointee(content_security),
            semantic_payload: ArcSwapOption::empty(),
            crs,
            crs_canary: Arc::new(ArcSwapOption::empty()),
            override_specs: ArcSwap::from_pointee(Vec::new()),
            rule_packs: OnceLock::new(),
            rule_pack_unsynced_warned: std::sync::atomic::AtomicBool::new(false),
            geo_check,
            crowdsec_checker: OnceLock::new(),
            appsec_client: OnceLock::new(),
            community_checker: OnceLock::new(),
            community_reporter: OnceLock::new(),
            geoip: OnceLock::new(),
            synced_registry: OnceLock::new(),
            synced: ArcSwapOption::empty(),
            synced_overrides_payload: ArcSwapOption::empty(),
            synced_bots_payload: ArcSwapOption::empty(),
            semantic_policy: ArcSwap::from_pointee(crate::checks::SemanticSitePolicy::default()),
            synced_semantic_policy_payload: ArcSwapOption::empty(),
            semantic_sink,
            detection_sink,
            audit_log,
            api,
            synced_api_payloads: ArcSwap::from_pointee(std::collections::BTreeMap::new()),
            inflight_crs_pins: Arc::new(dashmap::DashMap::new()),
        }
    }

    /// Plug `CrowdSec` components into the engine (called once after init).
    pub fn set_crowdsec(&self, checker: Arc<CrowdSecChecker>, appsec: Option<Arc<AppSecClient>>) {
        let _ = self.crowdsec_checker.set(checker);
        if let Some(ac) = appsec {
            let _ = self.appsec_client.set(ac);
        }
    }

    /// Plug the community checker into the engine (called once after init).
    pub fn set_community(&self, checker: Arc<CommunityChecker>) {
        let _ = self.community_checker.set(checker);
    }

    /// Plug the community signal reporter into the engine (called once after init).
    ///
    /// When set, every WAF detection (block or `log_only`) is pushed to the
    /// community reporter buffer for eventual batch upload.
    pub fn set_community_reporter(&self, reporter: Arc<CommunityReporter>) {
        let _ = self.community_reporter.set(reporter);
    }

    /// Plug the `GeoIP` lookup service into the engine (called once after init).
    ///
    /// After this call every request will have its `ctx.geo` populated before
    /// the checker pipeline runs, enabling `GeoIP`-based rules.
    pub fn set_geoip(&self, service: Arc<GeoIpService>) {
        let _ = self.geoip.set(service);
    }

    /// Sign clearance cookies and challenge tokens with `keyring` (B07). An
    /// engine starts with a random key until this is called.
    pub fn set_challenge_keyring(&self, keyring: crate::challenge::ChallengeKeyring) {
        self.challenge.set_keyring(keyring);
    }

    /// The challenge keys in force (B07).
    pub fn challenge_keyring(&self) -> Arc<crate::challenge::ChallengeKeyring> {
        self.challenge.keyring()
    }

    /// Snapshot of interactive challenge counters for `host_code`.
    pub fn challenge_stats(&self, host_code: &str) -> crate::challenge::ChallengeStats {
        self.challenge.stats(host_code)
    }

    /// Attach the cluster-wide rate-limit quota coordinator (called once at
    /// startup when cluster mode is enabled).
    pub fn set_cluster_quota(&self, backend: Arc<dyn crate::checks::rate_limit::ClusterQuotaBackend>) {
        let _ = self.cluster_quota.set(backend);
    }

    /// Operational statistics for cluster-wide rate-limit quotas, or `None` in
    /// standalone mode.
    pub fn cluster_quota_stats(&self) -> Option<waf_common::rate_limit::ClusterQuotaStats> {
        self.cluster_quota.get().map(|b| b.stats())
    }

    /// Non-mutating dry-run of rate-limit policies for `ctx`.
    pub fn preview_rate_limit(&self, ctx: &RequestCtx) -> crate::checks::rate_limit::RateLimitPreview {
        self.rate_limit_check.preview(ctx)
    }

    /// Attach the sandboxed WASM plugin manager to the live request path.
    pub fn set_plugin_manager(&self, manager: Arc<crate::plugins::PluginManager>) {
        let _ = self.plugins.set(manager);
    }

    /// The attached WASM plugin manager, if configured.
    pub fn plugin_manager(&self) -> Option<&Arc<crate::plugins::PluginManager>> {
        self.plugins.get()
    }

    /// Return a reference to the `GeoCheck` so callers can load rules.
    pub const fn geo_check(&self) -> &Arc<GeoCheck> {
        &self.geo_check
    }

    /// The CRS pack in force: the rules, the scoring model and the audit
    /// sink the request phase runs now. A reload, an approval or a rollback
    /// replaces it (B03); a caller holding this keeps the pack it was handed.
    pub fn owasp_check(&self) -> Arc<OWASPCheck> {
        Arc::clone(&self.crs.load().check)
    }

    /// The CRS for the response phase: evaluates the request's pinned CRS slot
    /// first, falling back to the live active/canary slots when unpinned.
    pub fn crs_response_check(&self) -> crate::rule_pack::live::LiveCrsResponse {
        crate::rule_pack::live::LiveCrsResponse::new(
            Arc::clone(&self.crs),
            Arc::clone(&self.crs_canary),
            Arc::clone(&self.inflight_crs_pins),
        )
    }

    /// Pin the CRS pack slot selected for `(req_id, host_code)` so an
    /// in-flight request keeps a consistent pack generation across header,
    /// body, and response phases.
    pub fn pin_request_policy(&self, req_id: &str, host_code: &str) -> crate::rule_pack::live::RequestPolicyPin {
        if let Some(canary) = self.crs_canary.load_full()
            && canary.split.selects(req_id, host_code)
        {
            return crate::rule_pack::live::RequestPolicyPin::pinned_in_flight(
                req_id,
                Arc::clone(&canary.slot),
                true,
                Arc::clone(&self.inflight_crs_pins),
            );
        }
        crate::rule_pack::live::RequestPolicyPin::pinned_in_flight(
            req_id,
            self.crs.load_full(),
            false,
            Arc::clone(&self.inflight_crs_pins),
        )
    }

    /// The pack in force with its counters (B03).
    pub fn crs_active(&self) -> Arc<crate::rule_pack::live::CrsSlot> {
        self.crs.load_full()
    }

    /// The canary pack with its split and counters, when one runs (B03).
    pub fn crs_canary(&self) -> Option<Arc<crate::rule_pack::live::CanarySlot>> {
        self.crs_canary.load_full()
    }

    /// What compiles a CRS pack the way this engine runs one: its scoring
    /// model, policy settings and audit sink. Owned, for a blocking task.
    pub fn crs_builder(&self) -> crate::rule_pack::CrsBuilder {
        crate::rule_pack::CrsBuilder::new(self.config.owasp.clone(), self.audit_log.clone())
    }

    /// Put `check` in force (B03): the operator overrides in force are
    /// applied to it first, then it is swapped in atomically. Requests in
    /// flight finish on the pack they started with.
    pub fn activate_crs(&self, check: OWASPCheck) {
        let specs = self.override_specs.load();
        if !specs.is_empty() {
            check.load_overrides(&specs);
        }
        let slot = crate::rule_pack::live::CrsSlot::new(Arc::new(check));
        info!(
            digest = slot.digest.as_deref().unwrap_or("-"),
            request_rules = slot.check.request_rule_count(),
            response_rules = slot.check.response_rule_count(),
            "CRS rule pack in force"
        );
        self.crs.store(Arc::new(slot));
    }

    /// Run `canary` (a pack and the requests it takes) beside the pack in
    /// force, or stop the canary with `None` (B03).
    pub fn set_crs_canary(&self, canary: Option<(OWASPCheck, crate::rule_pack::live::CanarySplit)>) {
        let slot = canary.map(|(check, split)| {
            let specs = self.override_specs.load();
            if !specs.is_empty() {
                check.load_overrides(&specs);
            }
            Arc::new(crate::rule_pack::live::CanarySlot {
                slot: Arc::new(crate::rule_pack::live::CrsSlot::new(Arc::new(check))),
                split,
            })
        });
        self.crs_canary.store(slot);
    }

    /// Apply `specs` to the pack in force and the canary, and remember them
    /// for every pack swapped in later.
    fn load_override_specs(&self, specs: Vec<crate::checks::RuleOverrideSpec>) -> OverrideLoadReport {
        let report = self.crs.load().check.load_overrides(&specs);
        if let Some(canary) = self.crs_canary.load().as_ref() {
            canary.slot.check.load_overrides(&specs);
        }
        self.override_specs.store(Arc::new(specs));
        report
    }

    /// Install the rule pack manager (B03); a second call is ignored.
    pub fn set_rule_pack_manager(&self, manager: Arc<crate::rule_pack::RulePackManager>) {
        if self.rule_packs.set(manager).is_err() {
            warn!("rule pack manager already set; ignoring");
        }
    }

    /// The rule pack manager, when `[rule_packs] store_dir` is configured.
    pub fn rule_pack_manager(&self) -> Option<Arc<crate::rule_pack::RulePackManager>> {
        self.rule_packs.get().cloned()
    }

    /// Adopt the rule pack the cluster Main publishes (worker side, B03).
    pub async fn apply_synced_rule_pack(&self) {
        let Some(registry) = self.synced_registry.get() else {
            return;
        };
        let Some((active, canary)) = crate::rules::cluster_policy::synced_rule_pack(&registry.read()) else {
            return;
        };
        match self.rule_pack_manager() {
            Some(manager) => manager.apply_synced(self, active, canary).await,
            None => {
                if !self
                    .rule_pack_unsynced_warned
                    .swap(true, std::sync::atomic::Ordering::Relaxed)
                {
                    warn!(
                        "the cluster Main publishes CRS rule packs; set [rule_packs] store_dir and trusted_keys on \
                         this node to run them (it keeps its own pack)"
                    );
                }
            }
        }
    }

    /// Whether the loaded CRS rule pack lets the process report ready (A10):
    /// complete or explicitly minimal, or degraded with `[owasp]
    /// ready_when_degraded = true`. A missing pack never is.
    pub fn rule_pack_ready(&self) -> bool {
        self.crs
            .load()
            .check
            .pack()
            .is_ready(self.config.owasp.ready_when_degraded)
    }

    /// Reload all rules from the database
    pub async fn reload_rules(&self) -> anyhow::Result<()> {
        // Reload IP/URL rules
        self.store.reload_all().await?;

        // Reload custom rules
        // A02: a stored rule that no longer converts is logged with its id and
        // name and recorded as not applied, which the list API shows.
        let custom_rules = self.db.list_custom_rules(None).await?;
        let refused = self.custom_rules.load_rows(&custom_rules);
        if refused > 0 {
            warn!(
                "{refused} of {} stored custom rule(s) are not enforced; GET /api/custom-rules shows each with \
                 runtime.applied = false and the reason",
                custom_rules.len()
            );
        }

        // Reload sensitive patterns
        let patterns = self.db.list_sensitive_patterns(None).await?;
        {
            let mut by_host: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
            for row in &patterns {
                if row.check_request {
                    by_host
                        .entry(row.host_code.clone())
                        .or_default()
                        .push(row.pattern.clone());
                }
            }
            for (host_code, pats) in by_host {
                self.sensitive.load_host(&host_code, &pats);
            }
        }

        // Reload hotlink configs
        let hotlink_configs = self.db.list_hotlink_configs().await?;
        for row in &hotlink_configs {
            let domains: Vec<String> = row
                .allowed_domains
                .as_array()
                .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                .unwrap_or_default();
            let config = crate::checks::anti_hotlink::HotlinkConfig {
                enabled: row.enabled,
                allow_empty_referer: row.allow_empty_referer,
                allowed_domains: domains,
                redirect_url: row.redirect_url.clone(),
            };
            self.hotlink.set_config(&row.host_code, config);
        }

        // Reload operator bot patterns
        self.reload_bot_patterns().await?;

        // Reload the per-CRS-rule override layer
        self.reload_rule_overrides().await?;

        // Reload the staged semantic policy (B05)
        self.reload_semantic_policy().await?;

        // Reload every site's API policy (C02)
        self.reload_api_policies().await?;

        Ok(())
    }

    /// Load the semantic policy in force from `semantic_policy_versions` and
    /// publish it to the request path (B05). No version: nothing is staged.
    ///
    /// # Errors
    ///
    /// The database. A stored version that does not compile (written around
    /// the API) is logged and leaves the policy in force unchanged.
    pub async fn reload_semantic_policy(&self) -> anyhow::Result<()> {
        let Some(row) = self.db.latest_semantic_policy().await? else {
            return Ok(());
        };
        let entries: Vec<waf_common::semantic_policy::SemanticPolicyEntry> = match serde_json::from_value(row.entries) {
            Ok(entries) => entries,
            Err(e) => {
                warn!(
                    "semantic policy version {} does not decode: {e}; keeping the policy in force",
                    row.id
                );
                return Ok(());
            }
        };
        if let Err(e) = self.install_semantic_policy(row.id, &entries) {
            warn!(
                "semantic policy version {} is not valid: {e}; keeping the policy in force",
                row.id
            );
        }
        Ok(())
    }

    /// Compile and publish semantic policy `version` (B05).
    ///
    /// # Errors
    ///
    /// A malformed entry or an unknown family; the policy in force stays.
    pub fn install_semantic_policy(
        &self,
        version: i64,
        entries: &[waf_common::semantic_policy::SemanticPolicyEntry],
    ) -> Result<(), String> {
        let policy = crate::checks::SemanticSitePolicy::compile(version, entries)?;
        info!(version, entries = entries.len(), "semantic policy in force");
        self.semantic_policy.store(Arc::new(policy));
        Ok(())
    }

    /// The semantic policy the request path reads (B05).
    pub fn semantic_policy(&self) -> Arc<crate::checks::SemanticSitePolicy> {
        self.semantic_policy.load_full()
    }

    /// The Lane 2 runtime config in force.
    pub fn content_security_config(&self) -> crate::checks::RuntimeContentSecurityConfig {
        self.content_security.load().config().clone()
    }

    /// Rebuild the OWASP per-rule override layer from `rule_overrides` and
    /// publish it to the request path.
    ///
    /// Split out of [`Self::reload_rules`] for the same reason
    /// [`Self::reload_bot_patterns`] is: toggling one rule must not cost a full
    /// reload of every IP list, custom rule and sensitive pattern. Nothing is
    /// recompiled here — the CRS rules stay exactly as they were loaded at
    /// startup; only the table saying how each of them is treated is replaced.
    ///
    /// A row the engine cannot act on is dropped **loudly**: an unreadable
    /// `action_override`, a self-contradictory row, or a host-scoped row whose
    /// host has gone. The last one matters most — treating a row with an
    /// unresolvable host as global would silently widen a single-host exemption
    /// into a fleet-wide one.
    pub async fn reload_rule_overrides(&self) -> anyhow::Result<OverrideLoadReport> {
        let rows = self.db.list_rule_overrides().await?;
        let total = rows.len();
        let specs = crate::rules::cluster_policy::override_specs(rows);

        let report = self.load_override_specs(specs);
        debug!(
            "OWASP rule overrides reloaded: {} applied, {} unknown rule id(s), {} rows read",
            report.applied,
            report.unknown_rule_ids.len(),
            total
        );
        Ok(report)
    }

    /// Rebuild the operator bot-pattern layer from the database and publish it
    /// to the request path.
    ///
    /// Split out of [`Self::reload_rules`] so a bot-pattern mutation costs one
    /// small query instead of a full rule reload (IP/URL lists, every custom
    /// rule, every sensitive pattern, every hotlink config). Rows that are
    /// disabled, that name a `pattern_type` the bot checker does not inspect, or
    /// whose `action` the request path cannot carry out are dropped here with a
    /// warning — the API refuses to create them, so reaching this branch means
    /// the row was written straight into the database.
    pub async fn reload_bot_patterns(&self) -> anyhow::Result<()> {
        let rows = self.db.list_bot_patterns(true).await?;
        let total = rows.len();
        let patterns = crate::rules::cluster_policy::user_bot_patterns(rows);

        let report = self.bot_check.load_user_patterns(patterns);
        debug!(
            "Bot patterns reloaded: {} active, {} unusable, {} rows read",
            report.loaded, report.rejected, total
        );
        Ok(())
    }

    /// The bot checker the request path is running, so the admin API can list
    /// and test against the live pattern set rather than a second copy.
    pub const fn bot_check(&self) -> &BotCheck {
        &self.bot_check
    }

    // ── Cluster data-plane sync (worker consume side) ───────────────────────────

    /// Attach the shared cluster rule registry (`NodeState.rule_registry`).
    ///
    /// Called by the cluster↔engine wiring in `main.rs` when this node joins a
    /// cluster. Once attached, [`crate::RuleReloader::on_rules_updated`] rebuilds
    /// the request-path [`SyncedRuleStore`] from this registry instead of
    /// reloading from the local database — the DB-less worker path. Idempotent:
    /// a second call is ignored.
    pub fn attach_synced_registry(&self, registry: Arc<ParkingRwLock<RuleRegistry>>) {
        if self.synced_registry.set(registry).is_err() {
            warn!("synced registry already attached; ignoring duplicate attach");
        }
    }

    /// What this node did with stored custom rule `id` (A02): the status from
    /// the database-loaded rules, else from the cluster-synced ones a worker
    /// runs, else `None` (this node was never handed the rule).
    pub fn custom_rule_status(&self, id: &str) -> Option<crate::rules::engine::CustomRuleStatus> {
        self.custom_rules.status(id).or_else(|| {
            self.synced
                .load()
                .as_ref()
                .and_then(|store| store.custom_rules.status(id))
        })
    }

    /// Returns `true` when a cluster synced registry has been attached.
    pub fn has_synced_registry(&self) -> bool {
        self.synced_registry.get().is_some()
    }

    /// Rebuild the request-path [`SyncedRuleStore`] from the attached registry
    /// and atomically publish it. No-op when no registry is attached.
    ///
    /// The rebuild happens off the request path; readers see either the previous
    /// snapshot or the new one, never a partially-populated store.
    pub fn refresh_synced_rules(&self) {
        let Some(registry) = self.synced_registry.get() else {
            return;
        };
        let (store, overrides, bots, semantic_policy, api_policies, hotlinks) = {
            let guard = registry.read();
            (
                SyncedRuleStore::from_registry(&guard),
                crate::rules::cluster_policy::synced_overrides(&guard),
                crate::rules::cluster_policy::synced_bot_patterns(&guard),
                crate::rules::cluster_policy::synced_semantic_policy(&guard),
                crate::rules::cluster_policy::synced_api_policies(&guard),
                crate::rules::cluster_policy::synced_hotlink_configs(&guard),
            )
        };
        self.apply_synced_semantic_config(store.semantic.as_ref());
        self.synced.store(Some(Arc::new(store)));
        self.apply_synced_overrides(overrides);
        self.apply_synced_bot_patterns(bots);
        self.apply_synced_semantic_policy(semantic_policy);
        self.apply_synced_api_policies(api_policies);
        self.hotlink.replace_all(hotlinks);
    }

    /// Adopt the Main's staged semantic policy when it differs from the one
    /// already applied (B05). `None` keeps this node's own policy.
    fn apply_synced_semantic_policy(&self, incoming: Option<crate::rules::cluster_policy::SyncedSemanticPolicy>) {
        let Some(incoming) = incoming else {
            return;
        };
        if self
            .synced_semantic_policy_payload
            .load()
            .as_deref()
            .is_some_and(|live| *live == incoming.payload)
        {
            return;
        }
        match self.install_semantic_policy(incoming.version, &incoming.entries) {
            Ok(()) => {
                info!(
                    version = incoming.version,
                    "adopting the cluster-synced semantic policy"
                );
                self.synced_semantic_policy_payload
                    .store(Some(Arc::new(incoming.payload)));
            }
            Err(e) => {
                warn!(
                    "the cluster-synced semantic policy {} is not valid: {e}; keeping the policy in force",
                    incoming.version
                );
                // Remembered so the same payload is not reported on every sync tick.
                self.synced_semantic_policy_payload
                    .store(Some(Arc::new(incoming.payload)));
            }
        }
    }

    /// Adopt the Main's CRS rule-override set when it differs from the one
    /// already applied (B08). `None` (the Main sent no set) keeps the layer this
    /// node loaded from its own database. The set replaces the layer whole, as
    /// a database reload does.
    fn apply_synced_overrides(&self, incoming: Option<crate::rules::cluster_policy::SyncedOverrides>) {
        let Some(incoming) = incoming else {
            return;
        };
        if self
            .synced_overrides_payload
            .load()
            .as_deref()
            .is_some_and(|live| *live == incoming.payload)
        {
            return;
        }
        let report = self.load_override_specs(incoming.specs);
        info!(
            applied = report.applied,
            unknown = report.unknown_rule_ids.len(),
            "adopting the cluster-synced CRS rule override set"
        );
        self.synced_overrides_payload.store(Some(Arc::new(incoming.payload)));
    }

    /// Adopt the Main's operator bot-pattern set when it differs from the one
    /// already applied (B08). `None` keeps this node's own set.
    fn apply_synced_bot_patterns(&self, incoming: Option<crate::rules::cluster_policy::SyncedBotPatterns>) {
        let Some(incoming) = incoming else {
            return;
        };
        if self
            .synced_bots_payload
            .load()
            .as_deref()
            .is_some_and(|live| *live == incoming.payload)
        {
            return;
        }
        let report = self.bot_check.load_user_patterns(incoming.patterns);
        info!(
            loaded = report.loaded,
            rejected = report.rejected,
            "adopting the cluster-synced operator bot pattern set"
        );
        self.synced_bots_payload.store(Some(Arc::new(incoming.payload)));
    }

    /// Adopt a cluster-synced Lane 2 config, if the Main sent one and it differs
    /// from what is already live.
    ///
    /// Unlike the rule buckets around it, the semantic config cannot simply be
    /// republished on every sync tick. Rebuilding the subsystem re-anchors the
    /// restart shadow latch and the circuit breaker — state measured in minutes,
    /// against a sync loop that runs every five seconds — so an unconditional
    /// rebuild would leave the lane permanently warming up and never enforcing,
    /// while every log line claimed otherwise. Hence the payload comparison, and
    /// hence [`ContentSecuritySubsystem::reconfigured`] rather than a fresh
    /// build even when the config really did change.
    ///
    /// `None` means the Main published no Lane 2 config: this node keeps the
    /// posture it compiled from its own config file. That is deliberately *not*
    /// the same as being sent a disabled lane, because a Main built before this
    /// feature existed sends nothing, and reading that as "turn Lane 2 off"
    /// would silently disable semantic detection across a mixed-version cluster.
    fn apply_synced_semantic_config(&self, incoming: Option<&SyncedSemanticConfig>) {
        let Some(incoming) = incoming else {
            return;
        };
        if self
            .semantic_payload
            .load()
            .as_deref()
            .is_some_and(|live| live.as_str() == incoming.payload)
        {
            return;
        }
        let next = self.content_security.load().reconfigured(incoming.compiled.clone());
        info!(
            enabled = next.config().enabled,
            rollout_bps = next.config().rollout_bps,
            "adopting cluster-synced Lane 2 semantic config"
        );
        self.content_security.store(Arc::new(next));
        self.semantic_payload.store(Some(Arc::new(incoming.payload.clone())));
    }

    /// The Lane 2 config the request path is currently running, and whether it
    /// came from the cluster. Exists so a test — and `cluster/status` — can read
    /// the *live* posture rather than the one this node started with.
    #[must_use]
    pub fn live_semantic_config(&self) -> (RuntimeContentSecurityConfig, bool) {
        (
            self.content_security.load().config().clone(),
            self.semantic_payload.load().is_some(),
        )
    }

    /// Clear the request-path [`SyncedRuleStore`] (Worker→Main promotion).
    ///
    /// When a worker is elected Main it becomes the DB-authoritative source of
    /// rules, so the rules it previously consumed from the *old* Main must stop
    /// matching — otherwise the same rules are evaluated twice (once from the DB
    /// stores, once from the leftover synced store). Atomically publishes `None`
    /// so the request path falls back to the DB-backed stores on the next
    /// request.
    ///
    /// Idempotent and safe on a standalone node: storing `None` when the store is
    /// already `None` (never synced) is a no-op. The DB-backed stores are
    /// bucket-isolated and untouched. The attached registry itself is left in
    /// place; the worker pull loop stops once this node is Main, so the store is
    /// not re-populated.
    pub fn clear_synced_rules(&self) {
        self.synced.store(None);
    }

    /// Current synced-rule snapshot, if any. Cheap (an `Arc` clone) so it is safe
    /// to call once per request phase.
    ///
    /// While there is one, this node follows the cluster Main (a worker after
    /// its first sync, or an elected Main enforcing the replicated policy), and
    /// the synced custom rules, IP and URL lists and sensitive patterns are the
    /// ones in force: the copy of those kinds this node loaded from its own
    /// database is not evaluated. That copy is read at start (and on this
    /// node's own admin writes), so on a worker sharing the Main's database it
    /// still holds rows the Main deleted or rolled back since. Without a
    /// snapshot (a standalone node, a configured Main, a worker before its
    /// first sync, a promoted Main) the database copy is in force. The threat
    /// feed blocklist is not cluster policy and is always evaluated.
    fn synced_snapshot(&self) -> Option<Arc<SyncedRuleStore>> {
        self.synced.load_full()
    }

    /// Build a block (or log-only) decision from a detection result and record
    /// it to the security-event log (and optionally the community reporter).
    ///
    /// Centralises the previously-duplicated `render_block_page` / `log_only`
    /// branching that every detector phase used.
    fn record_block(&self, ctx: &RequestCtx, result: DetectionResult, report_community: bool) -> WafDecision {
        self.record_block_status(ctx, result, 403, None, report_community)
    }

    /// Like [`record_block`] but with a caller-supplied status code and optional
    /// override body (used by custom rules that set `action_status` /
    /// `action_msg`, M-7).
    fn record_block_status(
        &self,
        ctx: &RequestCtx,
        result: DetectionResult,
        status: u16,
        body_override: Option<String>,
        report_community: bool,
    ) -> WafDecision {
        let decision = if ctx.host_config.log_only_mode {
            WafDecision {
                action: WafAction::LogOnly,
                result: Some(result),
            }
        } else {
            let body = body_override.unwrap_or_else(|| render_block_page(ctx, &result.rule_name));
            WafDecision::block(status, Some(body), result)
        };
        self.log_security_event(ctx, &decision);
        if report_community {
            self.report_community_signal(ctx, &decision);
        }
        decision
    }

    /// Content-type detection sub-pipeline shared by the header and body phases.
    ///
    /// Runs `SQLi` / XSS / RCE / traversal, `CrowdSec` `AppSec`, custom rules,
    /// OWASP CRS and sensitive-data detection.  It deliberately does **not** run
    /// CC / IP / URL / geo / bouncer / community — those are header-phase-only
    /// and must be evaluated exactly once per request (see [`inspect`]).
    async fn inspect_content(
        &self,
        ctx: &RequestCtx,
        scope: InspectionScope,
        state: &mut ContentInspectionState,
        body_window: Option<BodyWindow>,
    ) -> Option<WafDecision> {
        // ── Structured-body scanner and body admission (B58) ──────────────────
        // Fed first, before any phase below can return, so that every window
        // of the body reaches it: a window skipped because Lane 1 vetoed or a
        // custom rule short-circuited would look like a gap to the next one.
        // It feeds CRS, and Lane 1's rendering of a window's members (B53
        // D8); a host with neither skips it. The window is then counted
        // against `content_security.body.max_data_bytes`, which refuses a
        // body over it here, before any detector reads the window.
        let AdmittedBody { structured, logged } = match self.admit_body(ctx, state, body_window) {
            ControlFlow::Continue(admitted) => admitted,
            ControlFlow::Break(decision) => return Some(decision),
        };

        // ── Phase 5-9: SQLi / XSS / RCE / traversal (Lane 1 legacy_veto) ──────
        // Single zero-side-effect subsystem call. `LegacyVeto` maps onto the
        // unchanged `record_block` path (host `log_only_mode` still decides
        // Block vs LogOnly, security-event log + community report preserved) and
        // short-circuits exactly as before. `Semantic` is the Lane 2 additive
        // result: [`dispatch_semantic`] persists the observation, resolves the
        // enforce path and, ONLY when it returns a real Block (enforce +
        // guardrails + A2), short-circuits here. In the shipped `log_only`
        // posture it always returns `None`, so control falls through to the
        // unchanged suffix — byte-for-byte the pre-E0 behaviour. `None` falls
        // through unchanged.
        match self.content_security.load().evaluate_scoped(ctx, scope, state) {
            ContentVerdict::LegacyVeto { result } => {
                return Some(self.record_block(ctx, result, true));
            }
            // B53 D6: Lane 1 could not inspect the request within its bounds.
            // Its own status, no community report: the client exceeded a
            // limit, it was not seen attacking.
            ContentVerdict::Lane1Refused { result, status } => {
                return Some(self.record_block_status(ctx, result, status, None, false));
            }
            ContentVerdict::Semantic(verdict) => {
                if let Some(decision) = self.dispatch_semantic(ctx, scope, verdict) {
                    return Some(decision);
                }
            }
            ContentVerdict::None => {}
        }

        // ── Phase 16b: CrowdSec AppSec — async per-request check ──────────────
        if let Some(appsec) = self.appsec_client.get() {
            match appsec.check_request(ctx).await {
                AppSecResult::Block { message } => {
                    let result = appsec_to_detection(message);
                    return Some(self.record_block(ctx, result, true));
                }
                AppSecResult::Allow => {}
                // H-4: apply the configured failure_action instead of always
                // failing open.
                AppSecResult::Unavailable => {
                    // The 500 ms AppSec deadline is awaited inline on every
                    // request, so a wedged engine adds that to all traffic and
                    // then — on the default `allow` posture — lets it through
                    // unexamined. That is the most expensive fail-open on the
                    // request path and it had no signal at all.
                    metrics::record_budget_event(metrics::BudgetEvent::AppSecUnavailable);
                    match appsec.failure_action() {
                        FallbackAction::Block => {
                            let result = crate::crowdsec::appsec::appsec_unavailable_detection();
                            return Some(self.record_block(ctx, result, false));
                        }
                        FallbackAction::Log => {
                            // Record the outage but let the request continue.
                            let result = crate::crowdsec::appsec::appsec_unavailable_detection();
                            let decision = WafDecision {
                                action: WafAction::LogOnly,
                                result: Some(result),
                            };
                            self.log_security_event(ctx, &decision);
                        }
                        FallbackAction::Allow => {}
                    }
                }
            }
        }

        // Cluster-synced rules live in a separate, DB-isolated store. Snapshot
        // it once for this phase; `None` on a standalone node (zero overhead).
        let synced = self.synced_snapshot();

        // ── Phase 12: Custom rules engine (dispatch on the rule action, M-7) ──
        // Database-backed custom rules, or on a node following the Main the
        // cluster-synced ones instead (see `Self::synced_snapshot`). Both go
        // through the same dispatch so a synced rule behaves identically.
        if synced.is_none()
            && let Some(m) = self.custom_rules.check(ctx)
            && let Some(decision) = self.dispatch_custom_match(ctx, m, scope)
        {
            return Some(decision);
        }
        if let Some(synced) = &synced
            && let Some(m) = synced.custom_rules.check(ctx)
            && let Some(decision) = self.dispatch_custom_match(ctx, m, scope)
        {
            return Some(decision);
        }

        // ── Phase 13: OWASP CRS ────────────────────────────────────────────────
        // Timed separately from Lane 1 and Lane 2 because the three chains share
        // no work and their cost ordering inverts with body size. An operator
        // deciding which layer to turn off needs the individual number, and
        // `tests/perf/RESULTS.md` can only be re-measured offline. In the body
        // phase, `ARGS_POST` and `XML:` come from the structured-body scanner,
        // and the window's offset tells the strict multipart rule whether the
        // buffer starts the body. Its refusal stays out of the community feed.
        // A body window runs under the request's CRS body budget (B56), whose
        // refusal stays out of the feed too: the client exceeded a limit, it
        // was not seen attacking.
        let crs_started = metrics::enabled().then(Instant::now);
        let crs_verdict = self.check_crs(ctx, state, structured, body_window);
        if let Some(started) = crs_started {
            metrics::record_lane_duration(metrics::Lane::Crs, started.elapsed());
        }
        match crs_verdict {
            CrsVerdict::Pass => {}
            CrsVerdict::Detected(result) => {
                let report_community = OWASPCheck::reports_to_community(&result);
                return Some(self.record_block(ctx, result, report_community));
            }
            CrsVerdict::OverBudget(result) => {
                return Some(self.record_block_status(ctx, result, CRS_BODY_LIMIT_STATUS, None, false));
            }
        }

        // ── Phase 13b: structured-body integrity (fail-closed) ─────────────────
        // A JSON or XML body routed by its Content-Type that the scanner could
        // not fully inspect. Runs after CRS, so a body that also carries an
        // attack keeps its CRS attribution.
        // A CRS host decides every condition. Elsewhere the scanner reads for
        // Lane 1, which adds no refusal (B53 D8), except an XML document's
        // own encoding and its entity declarations, which hide text from
        // Lane 1 as they do from the CRS (B61 A2.4).
        if scope == InspectionScope::Body {
            let decision = if ctx.host_config.defense_config.owasp_set {
                self.structured_body_integrity(ctx, state)
            } else {
                self.xml_integrity(ctx, state)
            };
            if let Some(decision) = decision {
                return Some(decision);
            }
        }

        // ── Phase 13c: charset floor (B61) ─────────────────────────────────────
        // A `charset` the WAF cannot read as every origin may is refused on
        // every host that reads bodies, Lane-1-only hosts included (like
        // `BODY-LIMIT-001`, an exception to "Lane 1 adds no refusal"). After
        // the CRS, so a request it refuses keeps its CRS attribution. A
        // `log_only` host logs it once, at the first window with body bytes,
        // and the phase runs on.
        let floor_logged = match self.charset_floor(ctx, state, body_window) {
            Some(decision) if matches!(decision.action, WafAction::LogOnly) => Some(decision),
            Some(decision) => return Some(decision),
            None => None,
        };

        // ── Phase 14: Sensitive data ───────────────────────────────────────────
        if synced.is_none()
            && let Some(result) = self.sensitive.check(ctx)
        {
            return Some(self.record_block(ctx, result, true));
        }
        if let Some(synced) = &synced
            && let Some(result) = synced.sensitive.check(ctx)
        {
            return Some(self.record_block(ctx, result, true));
        }

        // A `log_only` host's data-limit or charset decision, logged already,
        // when nothing after it decided.
        logged.or(floor_logged)
    }

    /// Dispatch a Lane 2 semantic verdict (plan §3.1 / §13.4, E0 enforce wiring).
    ///
    /// Always persists the de-identified observation first (shadow telemetry,
    /// unchanged), then resolves the **effective** action through the block-capable
    /// [`crate::checks::ContentSecuritySubsystem::resolve_enforced_action`]:
    ///
    /// * `Block` (only reachable under `enforce` past all four shadow guardrails +
    ///   the A2 blind guard) → [`record_block`] with `report_community = false`
    ///   (unproven semantic signals never seed the shared blocklist) and returns
    ///   `Some(decision)` so `inspect_content` short-circuits;
    /// * `Log` → records a shadow `LogOnly` security event and returns `None`;
    /// * `None` → nothing, returns `None`.
    ///
    /// The resolver is fed `client_ip` as the canary bucketing key (a stable
    /// per-client bucket, not the per-request `req_id`) and the per-host
    /// `log_only_mode` as the total kill switch. In the shipped `log_only` posture
    /// (empty overrides) the resolver returns at most `Log`, so this is
    /// **record + persist** exactly as before E0 — the action-level shadow
    /// guarantee. A Lane 1 legacy veto never reaches here (it took the `LegacyVeto`
    /// arm and returned earlier).
    fn dispatch_semantic(
        &self,
        ctx: &RequestCtx,
        scope: InspectionScope,
        verdict: crate::checks::SemanticVerdict,
    ) -> Option<WafDecision> {
        // Shadow persistence (plan §13.1): whenever the semantic lane produced any
        // signal — even sub-threshold or on a degraded (fail-open) request —
        // de-identified detection evidence is persisted (below, once the action
        // is resolved) so real-attack target practice can read detection /
        // false-positive rates from the DB. A real Block is persisted too.
        // A degraded verdict means part of this request was never inspected —
        // either a Lane 2 work budget ran out or the Lane 1 body budget withheld
        // the body. `docs/dos-budget.md` calls this the `degrade` exceed
        // behaviour, and until now it existed only as a column in
        // `semantic_observations`, which is not something anyone alerts on.
        // Counted per verdict, i.e. once per request phase that ran the lane;
        // `prxwaf_budget_events_total` says which budget was responsible.
        if verdict.degraded {
            metrics::record_degraded();
        }

        // Resolve the effective action. `request_key = client_ip` gives a stable
        // canary bucket per client; `host_config.log_only_mode` is threaded so the
        // per-host total kill switch downgrades even an enforced family to Log. The
        // primary family drives the per-family enforcement override.
        let family = verdict
            .primary_result
            .as_ref()
            .and_then(|r| crate::checks::AttackKind::from_phase(r.phase));
        // Deliberately the full address, NOT `waf_common::net::RateLimitKey`.
        //
        // The per-IP limiters aggregate IPv6 to a /64 because they are accounting
        // for a *resource* — a bucket a rotating client would otherwise mint an
        // unbounded supply of, evicting everyone else's state on the way. This is
        // not accounting; it is a sampling key for a rollout, and coarsening it
        // hurts:
        //
        // * `rollout_bps` exists to bound the blast radius of turning semantic
        //   enforcement on. The realised enforce-share concentrates on the
        //   configured fraction only in proportion to the number of independent
        //   keys observed. Bucketing by /64 collapses however many addresses a
        //   prefix presents into one coin flip, so a single busy /64 turns a "1 %"
        //   rollout into 0 % or 100 % of that prefix's traffic. That is exactly the
        //   outcome the knob is there to prevent, and the error is asymmetric: an
        //   over-aggregated limiter costs a legitimate client some quota, while an
        //   over-aggregated canary blocks a whole subnet's traffic during the phase
        //   where the operator has explicitly declared they do not yet trust the
        //   detector.
        // * There is no evasion to close. Landing outside the canary yields `Log`,
        //   which is where 100 % of traffic sits in the shipped posture
        //   (`rollout_bps = 0`) and where everything outside the experiment sits
        //   otherwise. Lane 1, OWASP CRS, CC and the blocklists all run regardless,
        //   so rotating out of a canary bucket gains an attacker nothing.
        // * Per-client stability is already delivered. The contrast this key draws
        //   is against `req_id`, which changes every request; a client's address is
        //   stable for the life of a connection and, for RFC 4941 temporary
        //   addresses, for about a day — the same churn an IPv4 DHCP lease has
        //   always given this bucketing.
        let request_key = ctx.client_ip.to_string();
        // B05: the operator's staged decision for this site and family, if
        // any, replaces the config file's mode and rollout width.
        let stage = self.semantic_policy.load().lookup(&ctx.host_config.code, family);
        let effective = self.content_security.load().resolve_staged_action(
            verdict.recommendation,
            family,
            verdict.enforce_safe,
            &ctx.host_config.code,
            &request_key,
            ctx.host_config.log_only_mode,
            Instant::now(),
            stage,
        );

        // Persisted after the resolution so the row says what the request path
        // did with it (B05: the tuning page tells shadow hits from enforced
        // blocks and replays candidate policies against these rows).
        if !verdict.signals.is_empty() {
            self.persist_semantic_observation(ctx, scope, &verdict, family, effective);
        }

        match effective {
            SemanticAction::Block => verdict
                .primary_result
                .map(|result| self.record_block(ctx, result, false)),
            SemanticAction::Log => {
                if let Some(result) = verdict.primary_result {
                    self.record_semantic_log(ctx, result);
                }
                None
            }
            SemanticAction::None => None,
        }
    }

    /// Persist a Lane 2 semantic observation into `semantic_observations`
    /// (plan §13.1). The `observations` JSONB is **de-identified**: it carries
    /// only the structural signal breakdown (detector / attack / field / scope /
    /// confidence / `rule_key` / provenance) and **never** the raw payload or the
    /// per-signal `detail` text. Enqueued on a **bounded** MPSC sink drained by a
    /// single background worker (codex A-1): the hot path only `try_send`s, and a
    /// flood is dropped + counted rather than spawning unbounded tasks / inserts.
    fn persist_semantic_observation(
        &self,
        ctx: &RequestCtx,
        scope: InspectionScope,
        verdict: &crate::checks::SemanticVerdict,
        family: Option<crate::checks::AttackKind>,
        effective: SemanticAction,
    ) {
        let observations = serde_json::Value::Array(
            verdict
                .signals
                .iter()
                .map(|s| {
                    serde_json::json!({
                        "detector": s.detector.as_config_str(),
                        "attack": s.attack.as_config_key(),
                        "field": s.field.as_ref(),
                        "scope": s.scope.as_str(),
                        "confidence": s.confidence,
                        "rule_key": s.rule_key,
                        "provenance": s.provenance.as_str(),
                    })
                })
                .collect(),
        );
        let recommendation = crate::checks::content_security::site_policy::action_name(verdict.recommendation);
        let obs = CreateSemanticObservation {
            host_code: ctx.host_config.code.clone(),
            client_ip: ctx.client_ip.to_string(),
            req_id: ctx.req_id.clone(),
            scope: scope.as_str().to_string(),
            request_score: i16::from(verdict.request_score),
            recommendation: recommendation.to_string(),
            degraded: verdict.degraded,
            // Still mirrors `degraded`. There are now two degradation sources —
            // the Lane 2 work budget and the Lane 1 body budget — and the verdict
            // folds them into one flag, so this column cannot separate them
            // either. It is kept rather than dropped because the schema is
            // written and read by tooling; treat both columns as "part of this
            // request was never inspected", and read the WARN log
            // (`Lane 1 body budget exceeded`) when the distinction matters.
            exhausted: verdict.degraded,
            pipeline: "semantic".to_string(),
            schema_version: 1,
            observations,
            primary_family: family.map(|f| f.as_config_key().to_owned()),
            enforce_safe: verdict.enforce_safe,
            effective_action: crate::checks::content_security::site_policy::action_name(effective).to_owned(),
        };
        // Bounded, back-pressured enqueue (codex A-1). Never awaits, never spawns
        // per-observation; a full channel drops + counts rather than growing
        // unbounded tasks / DB pressure under flood.
        self.semantic_sink.try_persist(obs);
    }

    /// Record a Lane 2 semantic detection as a forced `LogOnly` security event.
    ///
    /// **Never** calls `record_block` (which would emit a Block when the host is
    /// not in log-only mode). Semantic shadow detections are deliberately **not**
    /// reported to the community feed — unproven semantic signals must not
    /// pollute the shared blocklist.
    ///
    /// Enqueued on the **bounded** semantic sink (codex A-1): unlike the legacy /
    /// custom `log_security_event` path (which spawns one fire-and-forget task per
    /// event and is unchanged), the opt-in shadow lane must not let attacker
    /// traffic fan out unbounded Tokio tasks / `security_events` inserts. The hot
    /// path only `try_send`s; a full channel drops + counts (a separate metric
    /// from the observation channel). This deliberately does not go through
    /// [`Self::log_security_event`] so the legacy/custom logging behaviour stays
    /// byte-for-byte unchanged.
    fn record_semantic_log(&self, ctx: &RequestCtx, result: DetectionResult) {
        // The shadow lane does not go through `log_security_event` (that would
        // change the legacy logging behaviour), so it counts its own detections
        // here. Same metric, same labels: an operator comparing Lane 2's
        // log_only volume against Lane 1's block volume — which is the whole
        // point of running a shadow lane — must be able to read both off one
        // series.
        metrics::record_detection(result.phase, metrics::VerdictAction::LogOnly);
        let event = CreateSecurityEvent {
            host_code: ctx.host_config.code.clone(),
            client_ip: ctx.client_ip.to_string(),
            method: ctx.method.clone(),
            path: ctx.path.clone(),
            rule_id: result.rule_id,
            rule_name: result.rule_name,
            // Shadow semantic detections are always LogOnly.
            action: "log_only".to_string(),
            detail: Some(result.detail),
            geo_info: ctx.geo.as_ref().map(|g| {
                serde_json::json!({
                    "country": g.country,
                    "province": g.province,
                    "city": g.city,
                    "isp": g.isp,
                    "iso_code": g.iso_code,
                })
            }),
        };
        self.semantic_sink.try_persist_event(event);
    }

    /// Dispatch a custom-rule match on its configured action (M-7).
    ///
    /// Returns `Some(decision)` when the request must short-circuit (allow /
    /// block / challenge) and `None` when the rule only logged and the pipeline
    /// should continue. Shared by the database-backed and cluster-synced custom
    /// rule engines so both behave identically.
    fn dispatch_custom_match(
        &self,
        ctx: &RequestCtx,
        m: CustomRuleMatch,
        scope: InspectionScope,
    ) -> Option<WafDecision> {
        match m.action {
            // Allow acts as an explicit exception: short-circuit and allow,
            // which skips CRS and the sensitive-data check. The rules engine
            // only reports an Allow match on an unambiguous path, with every
            // condition holding for every reading of its field (ENG-08), so
            // the exception cannot reach a request the origin reads otherwise.
            RuleAction::Allow => Some(WafDecision::allow()),
            // Log records the hit but lets the request continue the pipeline.
            RuleAction::Log => {
                let decision = WafDecision {
                    action: WafAction::LogOnly,
                    result: Some(m.result),
                };
                self.log_security_event(ctx, &decision);
                self.report_community_signal(ctx, &decision);
                None
            }
            // Block denies using the rule's configured status code.
            RuleAction::Block => Some(self.record_block_status(ctx, m.result, m.action_status, m.action_msg, true)),
            // Challenge (B07): a clearance passes the rule, a browser
            // navigation gets the page, anything else the site's
            // non-interactive policy.
            RuleAction::Challenge => self.challenge_match(ctx, m, scope),
        }
    }

    /// A `challenge` rule matched (B07).
    ///
    /// A valid clearance cookie lets the request continue the pipeline. A
    /// browser navigation in the header phase is answered with the
    /// proof-of-work page. Any other request (another method, no HTML in
    /// `Accept`, a path under the site's API prefixes, a match on the body)
    /// gets the site's non-interactive policy: blocked with the rule's
    /// status, refused with 429, or logged and let through. A `log_only`
    /// site records the match and serves no page.
    fn challenge_match(&self, ctx: &RequestCtx, m: CustomRuleMatch, scope: InspectionScope) -> Option<WafDecision> {
        use crate::challenge as ch;
        let cfg = &ctx.host_config.challenge;
        let keys = self.challenge.keyring();
        let binding = ch::Binding::of(ctx);
        let now = std::time::SystemTime::now();
        if let Some(cookies) = ctx.headers.get("cookie")
            && let Some(check) = ch::check_cookie_header(&keys, cfg, &binding, cookies, ch::unix_secs(now))
        {
            metrics::record_clearance_check(check);
            if check == metrics::ClearanceCheck::Valid {
                return None;
            }
        }
        if ctx.host_config.log_only_mode {
            return Some(self.record_block_status(ctx, m.result, m.action_status, m.action_msg, true));
        }
        if scope == InspectionScope::Header && ch::is_browser_navigation(ctx, cfg) {
            let token = ch::issue_token(&keys, cfg, &binding, ch::unix_millis(now));
            let (status, headers, body) = ch::page_response(&token, cfg.difficulty, &ch::return_target(ctx));
            let decision = WafDecision {
                action: WafAction::Respond { status, headers, body },
                result: Some(m.result),
            };
            metrics::record_challenge_event(metrics::ChallengeEvent::Issued);
            self.challenge.record_issued(&ctx.host_config.code);
            self.log_security_event(ctx, &decision);
            return Some(decision);
        }
        metrics::record_challenge_event(metrics::ChallengeEvent::NonInteractive);
        self.challenge.record_non_interactive(&ctx.host_config.code);
        match cfg.non_interactive {
            waf_common::challenge::NonInteractivePolicy::Block => {
                Some(self.record_block_status(ctx, m.result, m.action_status, m.action_msg, true))
            }
            waf_common::challenge::NonInteractivePolicy::TooManyRequests => {
                Some(self.record_block_status(ctx, m.result, 429, m.action_msg, true))
            }
            waf_common::challenge::NonInteractivePolicy::Log => {
                let decision = WafDecision {
                    action: WafAction::LogOnly,
                    result: Some(m.result),
                };
                self.log_security_event(ctx, &decision);
                None
            }
        }
    }

    /// Answer a request to the challenge verification path (B07): a `POST`
    /// carrying a token, a counter and the original path. A verified
    /// solution earns the clearance cookie and a `303` back; anything else is
    /// refused without reaching the origin.
    fn challenge_verify(&self, ctx: &RequestCtx) -> WafDecision {
        use crate::challenge as ch;
        let respond = |(status, headers, body): (u16, Vec<(String, String)>, String)| WafDecision {
            action: WafAction::Respond { status, headers, body },
            result: None,
        };
        let wants_html = ctx
            .headers
            .get("accept")
            .is_some_and(|a| a.to_ascii_lowercase().contains("text/html"));
        let fail = |status: u16, reason: &str, return_path: &str| {
            if wants_html {
                respond(ch::failed_response_html(status, reason, return_path))
            } else {
                respond(ch::failed_response(status, reason))
            }
        };
        if !ctx.method.eq_ignore_ascii_case("POST") {
            let (status, mut headers, body) = ch::failed_response(405, "the verification takes a POST");
            headers.push(("allow".to_owned(), "POST".to_owned()));
            return respond((status, headers, body));
        }
        let raw_payload = if ctx.body_preview.is_empty() {
            Some(ctx.query.as_str())
        } else {
            std::str::from_utf8(&ctx.body_preview).ok()
        };
        let Some(submission) = raw_payload.and_then(ch::parse_submission) else {
            metrics::record_challenge_event(metrics::ChallengeEvent::Failed);
            self.challenge.record_malformed(&ctx.host_config.code);
            return fail(400, "malformed request", "/");
        };
        let cfg = &ctx.host_config.challenge;
        let keys = self.challenge.keyring();
        let binding = ch::Binding::of(ctx);
        let now = std::time::SystemTime::now();
        let now_ms = ch::unix_millis(now);
        match ch::verify_solution(&keys, cfg, &binding, &submission.token, &submission.counter, now_ms) {
            Ok(elapsed) => {
                let ttl_ms = u64::try_from(ch::TOKEN_TTL.as_millis()).unwrap_or(300_000);
                if let Some(nonce) = ch::token_nonce(&submission.token)
                    && !self
                        .challenge
                        .consume_nonce(nonce, now_ms, now_ms.saturating_add(ttl_ms))
                {
                    metrics::record_challenge_event(metrics::ChallengeEvent::Failed);
                    self.challenge
                        .record_solve_error(&ctx.host_config.code, ch::SolveError::Replay);
                    return fail(
                        403,
                        "this challenge token has already been used; reload to request a new one",
                        &submission.return_path,
                    );
                }
                metrics::record_challenge_event(metrics::ChallengeEvent::Solved);
                metrics::record_challenge_solve(elapsed);
                self.challenge.record_solved(&ctx.host_config.code);
                let target = ch::validate_return_path(&submission.return_path).unwrap_or("/");
                let cookie = ch::issue_clearance(&keys, cfg, &binding, ch::unix_secs(now));
                respond(ch::solved_response(
                    target,
                    ch::set_cookie_value(&cookie, cfg, ctx.is_tls),
                ))
            }
            Err(e) => {
                metrics::record_challenge_event(metrics::ChallengeEvent::Failed);
                self.challenge.record_solve_error(&ctx.host_config.code, e);
                debug!(
                    "Challenge solution refused ({e:?}): ip={} host={}",
                    ctx.client_ip, ctx.host_config.code
                );
                let reason = match e {
                    ch::SolveError::Expired => "the challenge expired; please try again",
                    ch::SolveError::Replay => "this challenge token was already used",
                    ch::SolveError::BadToken | ch::SolveError::TooEasy | ch::SolveError::InsufficientWork => {
                        "the solution was not accepted"
                    }
                };
                fail(403, reason, &submission.return_path)
            }
        }
    }

    /// Run the header-phase WAF inspection pipeline (the full pipeline).
    ///
    /// `ctx` is taken as `&mut` so the engine can enrich it with `GeoIP` data
    /// before the checker pipeline runs.  This is the **only** place CC / IP /
    /// URL / geo / bouncer / community checks run, so rate-limit counting and
    /// community reporting happen exactly once per request.  Callers should
    /// check `decision.is_allowed()`.
    pub async fn inspect(&self, ctx: &mut RequestCtx) -> WafDecision {
        let mut state = self.new_content_inspection_state();
        self.inspect_with_state(ctx, &mut state).await
    }

    /// Create a fresh per-request Lane 2 work-budget state using the engine's
    /// compiled budget. HTTP/1.1 stores this in `GatewayCtx` (shared across the
    /// header and body phases); HTTP/3 keeps a local instance (plan §12.3).
    #[must_use]
    pub fn new_content_inspection_state(&self) -> ContentInspectionState {
        ContentInspectionState::new(self.content_security.load().config().budget)
    }

    /// Header-phase inspection sharing a caller-owned Lane 2 budget `state`
    /// across phases (see [`Self::new_content_inspection_state`]). The public
    /// [`Self::inspect`] wraps this with a per-call state.
    pub async fn inspect_with_state(&self, ctx: &mut RequestCtx, state: &mut ContentInspectionState) -> WafDecision {
        // Audit-log marker, before anything can short-circuit: the marker's
        // whole job is to delimit a position in the log, so it has to be
        // written for every request that carries the header, including one the
        // guard or an early phase would drop. A no-op unless the audit log is
        // enabled *and* a marker header is configured (both off by default).
        if let Some(sink) = self.audit_log.as_ref() {
            sink.record_marker(ctx);
        }

        // Skip WAF if guard is disabled for this host
        if !ctx.host_config.guard_status {
            return WafDecision::allow();
        }

        // ── Challenge verification (B07): the WAF's own endpoint ─────────────
        if ctx.path == waf_common::challenge::CHALLENGE_PATH {
            return self.challenge_verify(ctx);
        }

        // ── GeoIP enrichment — populate ctx.geo before any checks ────────────
        if let Some(geoip) = self.geoip.get() {
            ctx.geo = Some(geoip.lookup(ctx.client_ip));
        }

        // Cluster-synced IP/URL rules live in a separate, DB-isolated store.
        // Snapshot once for this pipeline; `None` on a standalone node. While
        // there is one, it replaces the database lists (`Self::synced_snapshot`).
        let synced = self.synced_snapshot();
        let db_lists = synced.is_none();
        let host_code = ctx.host_config.code.clone();

        // ── Phase 1: IP Whitelist — allow immediately if matched ──────────────
        if db_lists {
            let ip_whitelist = check_ip_whitelist(ctx, &self.store);
            if let Some(ref result) = ip_whitelist.result
                && matches!(ip_whitelist.action, WafAction::Allow)
                && result.phase == waf_common::Phase::IpWhitelist
            {
                debug!("Request allowed by IP whitelist: {}", ctx.client_ip);
                return ip_whitelist;
            }
        }
        if let Some(s) = &synced
            && s.allow_ips.matches(&host_code, ctx.client_ip)
        {
            debug!("Request allowed by synced IP whitelist: {}", ctx.client_ip);
            return WafDecision {
                action: WafAction::Allow,
                result: Some(DetectionResult {
                    rule_id: None,
                    rule_name: "IP Whitelist (Cluster Sync)".to_string(),
                    phase: waf_common::Phase::IpWhitelist,
                    detail: format!("IP {} matched synced whitelist", ctx.client_ip),
                }),
            };
        }

        // ── Phase 2: IP Blacklist — block if matched ───────────────────────────
        // The database list (then the threat feeds), or the synced list then
        // the threat feeds: an explicit rule's detail wins either way.
        let ip_blacklist = if db_lists {
            check_ip_blacklist(ctx, &self.store)
        } else {
            WafDecision::allow()
        };
        if !ip_blacklist.is_allowed() {
            self.log_attack(ctx, &ip_blacklist);
            self.report_community_signal(ctx, &ip_blacklist);
            return ip_blacklist;
        }
        if let Some(s) = &synced
            && s.block_ips.matches(&host_code, ctx.client_ip)
        {
            let decision = WafDecision::block(
                403,
                Some("Access denied.".to_string()),
                DetectionResult {
                    rule_id: None,
                    rule_name: "IP Blacklist (Cluster Sync)".to_string(),
                    phase: waf_common::Phase::IpBlacklist,
                    detail: format!("IP {} matched synced blacklist", ctx.client_ip),
                },
            );
            self.log_attack(ctx, &decision);
            self.report_community_signal(ctx, &decision);
            return decision;
        }
        if !db_lists {
            let feed = check_ip_feed_blocklist(ctx, &self.store);
            if !feed.is_allowed() {
                self.log_attack(ctx, &feed);
                self.report_community_signal(ctx, &feed);
                return feed;
            }
        }

        // ── Phase 3: URL Whitelist ─────────────────────────────────────────────
        // A whitelist hit is an *exemption from content inspection*, not a
        // blanket "allow": it is resolved here (so it still wins over the URL
        // blacklist, as before) but the allow decision is held back until the
        // client-scoped phases below have run. A URL rule cannot express trust
        // in a *client*, so it must not switch off IP reputation, geo control
        // or rate limiting — that would turn any whitelisted prefix into a free
        // DoS / blocklist-evasion channel.
        let mut url_whitelist = if db_lists {
            check_url_whitelist(ctx, &self.store)
        } else {
            None
        };
        if url_whitelist.is_none()
            && let Some(s) = &synced
            && let Some(rule_id) = crate::checker::match_url_whitelist(&s.allow_urls, &host_code, &ctx.path)
        {
            url_whitelist = Some(WafDecision {
                action: WafAction::Allow,
                result: Some(DetectionResult {
                    rule_id: Some(rule_id),
                    rule_name: "URL Whitelist (Cluster Sync)".to_string(),
                    phase: waf_common::Phase::UrlWhitelist,
                    detail: format!("Path {} matched synced URL whitelist", ctx.path),
                }),
            });
        }

        // ── Phase 4: URL Blacklist — block if matched ──────────────────────────
        if url_whitelist.is_none() {
            let url_bl = if db_lists {
                check_url_blacklist(ctx, &self.store)
            } else {
                WafDecision::allow()
            };
            if !url_bl.is_allowed() {
                self.log_attack(ctx, &url_bl);
                self.report_community_signal(ctx, &url_bl);
                return url_bl;
            }
            if let Some(s) = &synced
                // Match the raw, decoded and normalised path (M-6 evasion parity).
                && let Some(rule_id) = crate::checker::match_url_blacklist(&s.block_urls, &host_code, &ctx.path)
            {
                let decision = WafDecision::block(
                    403,
                    Some("Access denied.".to_string()),
                    DetectionResult {
                        rule_id: Some(rule_id),
                        rule_name: "URL Blacklist (Cluster Sync)".to_string(),
                        phase: waf_common::Phase::UrlBlacklist,
                        detail: format!("Path {} matched synced URL blacklist", ctx.path),
                    },
                );
                self.log_attack(ctx, &decision);
                self.report_community_signal(ctx, &decision);
                return decision;
            }
        }

        // ── Phase 16a: CrowdSec Bouncer — fast cache lookup ───────────────────
        if let Some(cs) = self.crowdsec_checker.get() {
            if let Some(result) = cs.check(ctx) {
                return self.record_block(ctx, result, true);
            }
            // The lookup missed. On the default path that settles it, and
            // `fallback_for_miss` says so after one comparison against an
            // immutable config field — no atomic, no branch misprediction, the
            // pre-existing behaviour byte for byte. It answers `Some` only when
            // the operator asked for a non-`allow` posture *and* the bouncer
            // currently has no decision set to have missed against, i.e. the
            // miss meant "I never got the list", not "this IP is clean".
            if let Some(action) = cs.fallback_for_miss() {
                // Reached only when the decision cache is empty *and* LAPI is
                // unreachable — "I never got the ban list", not "this IP is
                // clean". With `fallback_action = "block"` this refuses every
                // request, so the rate here is the difference between a
                // CrowdSec outage and a site outage.
                metrics::record_budget_event(metrics::BudgetEvent::CrowdSecFallback);
                match action {
                    FallbackAction::Block => {
                        let result = crate::crowdsec::lapi_unavailable_detection();
                        // Not reported to the community feed: the outage is ours,
                        // not evidence about this client (same reasoning as the
                        // AppSec fallback above).
                        return self.record_block(ctx, result, false);
                    }
                    FallbackAction::Log => {
                        // Record the outage but let the request continue.
                        let result = crate::crowdsec::lapi_unavailable_detection();
                        let decision = WafDecision {
                            action: WafAction::LogOnly,
                            result: Some(result),
                        };
                        self.log_security_event(ctx, &decision);
                    }
                    FallbackAction::Allow => {}
                }
            }
        }

        // ── Phase 18: Community blocklist ─────────────────────────────────────
        if let Some(cc) = self.community_checker.get()
            && let Some(result) = cc.check(ctx)
        {
            // Community detections are not reported back to the community feed.
            return self.record_block(ctx, result, false);
        }

        // ── Phase 17: GeoIP access control ────────────────────────────────────
        if let Some(result) = self.geo_check.check(ctx) {
            return self.record_block(ctx, result, true);
        }

        // ── Phase 11: CC / rate limit — single counting point ─────────────────
        if let Some(result) = self.cc_check.check(ctx) {
            return self.record_block(ctx, result, true);
        }

        // ── Phase 11b: rate-limit policies per route and identity ─────────────
        // The most specific (or highest-priority) matching policy of the site
        // counts the request (per-node or cluster-wide); a `block` policy
        // refuses it with 429, a `log` policy records it and lets it continue.
        if let Some(hit) = self.rate_limit_check.check_async(ctx, self.cluster_quota.get()).await {
            match hit.action {
                waf_common::rate_limit::RateLimitAction::Block => {
                    return self.record_block_status(ctx, hit.result, 429, None, true);
                }
                waf_common::rate_limit::RateLimitAction::Log => {
                    let decision = WafDecision {
                        action: WafAction::LogOnly,
                        result: Some(hit.result),
                    };
                    self.log_security_event(ctx, &decision);
                }
            }
        }

        // ── Phase 27: API contract and endpoint inventory (C02) ───────────────
        // Counted for every request of a site with an API policy; validated
        // unless the URL whitelist exempts the request from inspection.
        if let Some(decision) = self.inspect_api_head(ctx, state, url_whitelist.is_some()) {
            return decision;
        }

        // ── Phase 3 (deferred): URL whitelist exemption ───────────────────────
        // Every client-scoped phase above has now run and cleared the request.
        // The whitelist exempts what remains — scanner / bot fingerprinting,
        // the signature and content detectors, custom rules, OWASP CRS,
        // sensitive-data and hotlink — which is exactly the false-positive
        // surface an allow rule exists to silence (a site that deliberately
        // serves `/phpmyadmin` still whitelists it successfully). The body
        // phase is unaffected: it never consulted the whitelist.
        if let Some(decision) = url_whitelist {
            debug!(
                "Request exempted from content inspection by URL whitelist: {}",
                ctx.path
            );
            return decision;
        }

        // ── Phase 8 / 10: scanner + bot (header-only) ─────────────────────────
        for checker in &self.header_checkers {
            if let Some(result) = checker.check(ctx) {
                return self.record_block(ctx, result, true);
            }
        }

        // ── Phase 5-14: content-type detectors + custom + owasp + sensitive ───
        if let Some(decision) = self.inspect_content(ctx, InspectionScope::Header, state, None).await {
            return decision;
        }

        // ── Phase 15: Anti-hotlinking ──────────────────────────────────────────
        if let Some(result) = self.hotlink.check(ctx) {
            return self.record_block(ctx, result, true);
        }

        // ── Phase 16: Sandboxed WASM plugins ──────────────────────────────────
        // Runs after every mandatory platform check so a plugin can never relax
        // a platform block.
        if let Some(pm) = self.plugins.get()
            && let Some(hit) = pm
                .run_request_for_site(
                    &ctx.host_config.code,
                    &ctx.method,
                    &ctx.path,
                    &ctx.client_ip.to_string(),
                    &ctx.host,
                )
                .await
        {
            let result = DetectionResult {
                rule_id: Some(format!("WASM-{}", hit.plugin_id)),
                rule_name: format!("WASM plugin {}", hit.plugin_name),
                phase: Phase::CustomRule,
                detail: hit.detail,
            };
            match hit.action {
                crate::plugins::PluginAction::Block => {
                    return self.record_block_status(ctx, result, 403, None, true);
                }
                crate::plugins::PluginAction::Log => {
                    let decision = WafDecision {
                        action: WafAction::LogOnly,
                        result: Some(result),
                    };
                    self.log_security_event(ctx, &decision);
                }
                crate::plugins::PluginAction::Allow => {}
            }
        }

        WafDecision::allow()
    }

    /// Run the body-phase WAF inspection.
    ///
    /// Only content-type detection runs here (`SQLi` / XSS / RCE / traversal /
    /// sensitive / custom / OWASP / `AppSec`) against the now-populated
    /// `body_preview`.  CC / IP / URL / geo / bouncer / community are **not**
    /// re-run — they were already evaluated (and counted) in [`inspect`] during
    /// the header phase.
    pub async fn inspect_body(&self, ctx: &mut RequestCtx) -> WafDecision {
        let mut state = self.new_content_inspection_state();
        self.inspect_body_with_state(ctx, &mut state).await
    }

    /// Body-phase inspection of a **whole** body, sharing a caller-owned Lane 2
    /// budget `state` with the header phase (plan §12.3). The public
    /// [`Self::inspect_body`] wraps this with a per-call state.
    ///
    /// `ctx.body_preview` is taken to be the entire body. A caller that
    /// inspects a body window by window must use [`Self::inspect_body_window`]
    /// instead: calling this once per window restarts the structured-body
    /// scanner on every window.
    pub async fn inspect_body_with_state(
        &self,
        ctx: &mut RequestCtx,
        state: &mut ContentInspectionState,
    ) -> WafDecision {
        self.inspect_body_window(ctx, state, BodyWindow { offset: 0 }).await
    }

    /// Body-phase inspection of one window of the request body.
    ///
    /// `ctx.body_preview` holds the window and `window.offset` its absolute
    /// position in the body. Windows of one request must be presented in
    /// order with the same `state`; consecutive windows may overlap but must
    /// not leave a gap. The structured-body scanner in `state` carries its
    /// JSON / XML lexer from each window to the next, so the whole body is
    /// inspected whatever its size.
    pub async fn inspect_body_window(
        &self,
        ctx: &mut RequestCtx,
        state: &mut ContentInspectionState,
        window: BodyWindow,
    ) -> WafDecision {
        // Skip WAF if guard is disabled for this host
        if !ctx.host_config.guard_status {
            return WafDecision::allow();
        }

        // Enrich GeoIP for custom rules that reference geo fields on the body
        // phase (the header-phase enrichment ran on a separate ctx clone).
        if let Some(geoip) = self.geoip.get()
            && ctx.geo.is_none()
        {
            ctx.geo = Some(geoip.lookup(ctx.client_ip));
        }

        // C02: the API schema validator keeps the body it is to validate.
        if let Some(capture) = state.api_capture_mut() {
            capture.feed(&ctx.body_preview, window.offset);
        }

        if let Some(decision) = self
            .inspect_content(ctx, InspectionScope::Body, state, Some(window))
            .await
        {
            return decision;
        }

        WafDecision::allow()
    }

    /// Feed a body window to the structured-body scanner, count it against
    /// the data limit and keep what Lane 1 reads of it in `state` (B58).
    /// Returns the window's members for CRS, or the decision on a body over
    /// the limit.
    ///
    /// Runs while the host reads bodies (any Lane 1 detector or the CRS
    /// on). In the header phase (`body_window` is `None`) only a declared
    /// `Content-Length` over the limit is decided, under `refuse`, and only
    /// when the media type (and for an untyped body the method) alone fixes
    /// the class: a multipart, opaque-typed or untyped body is counted as it
    /// arrives. Under `allow` the request is counted, logged and degraded
    /// once, and Lane 1 reads no more of it; the CRS reads on. In a
    /// `log_only` host the refusal is logged and the phase runs on, with
    /// Lane 1 stopped, so the CRS still reads the window that crossed it.
    fn admit_body(
        &self,
        ctx: &RequestCtx,
        state: &mut ContentInspectionState,
        body_window: Option<BodyWindow>,
    ) -> ControlFlow<WafDecision, AdmittedBody> {
        // A rendering is read by the evaluation of its own window only, never
        // by a later one, even if that window's Lane 1 did not run.
        drop(state.take_lane1_members());
        let defense = &ctx.host_config.defense_config;
        let lane1 = defense.sqli || defense.xss || defense.rce || defense.dir_traversal;
        let crs = defense.owasp_set;
        if !lane1 && !crs {
            return ControlFlow::Continue(AdmittedBody::default());
        }
        let subsystem = self.content_security.load();
        let config = subsystem.config();
        let (limit, policy) = config.body.for_host(ctx);
        let content_type = ctx.headers.get("content-type").map(String::as_str);
        let Some(window) = body_window else {
            if policy == OverDataLimit::Refuse
                && let Some(class) = BodyClass::by_type(content_type, &ctx.method, &config.body.opaque_types)
                && let Some(WindowOutcome::OverLimit { data, class }) =
                    state.body_account_mut().declared_over(ctx.content_length, class, limit)
            {
                return self.refuse_over_data_limit(ctx, state, data, limit, class, None);
            }
            return ControlFlow::Continue(AdmittedBody::default());
        };
        let lane1_reads = lane1 && !state.body_account_mut().passed();
        let mut fed = feed_structured_body(ctx, state, window, lane1_reads, crs);
        let media = content_type.map(body_processors::media_type).unwrap_or_default();
        let scanner = state.structured_mut();
        let facts = BodyWindowFacts {
            offset: window.offset,
            bytes: &ctx.body_preview,
            declared: ctx.content_length,
            content_type,
            media: &media,
            post: is_post(&ctx.method),
            document: scanner.opened_document(),
            multipart: scanner.is_multipart(),
            xml_mirror: scanner.reads_xml_mirror(),
            file_bytes: fed.file_bytes,
        };
        let outcome =
            state
                .body_account_mut()
                .window(&facts, limit, &config.body.opaque_types, config.lane1_body_budget);
        // A body without a `Content-Type` that is text, not opaque and not a
        // document, is read by the CRS as one anonymous parameter too, so the
        // rules that read only parameters see it.
        if let Some(members) = fed.crs.as_mut() {
            members.undeclared_text = media.is_empty() && state.body_account_mut().class() == Some(BodyClass::Text);
        }
        let admission = match outcome {
            WindowOutcome::Admitted(admission) => admission,
            WindowOutcome::OverLimit { data, class } => match policy {
                OverDataLimit::Refuse => {
                    return self.refuse_over_data_limit(ctx, state, data, limit, class, fed.crs);
                }
                OverDataLimit::Allow => {
                    record_data_limit(ctx, OverDataLimit::Allow, data, limit, class);
                    state.mark_degraded();
                    BodyAdmission::Withheld(Withheld::DataLimit)
                }
            },
        };
        state.body_account_mut().set_admission(admission);
        ControlFlow::Continue(AdmittedBody {
            structured: fed.crs,
            logged: None,
        })
    }

    /// The `BODY-LIMIT-001` decision: 413, which ends the phase, or one
    /// `LogOnly` in a `log_only` host, after which Lane 1 reads no more of
    /// the request while the rest of the phase, the CRS on `structured`
    /// included, runs on. No community report: the client sent more than is
    /// inspected, it was not seen attacking.
    #[cold]
    fn refuse_over_data_limit(
        &self,
        ctx: &RequestCtx,
        state: &mut ContentInspectionState,
        data: u64,
        limit: usize,
        class: BodyClass,
        structured: Option<StructuredWindow>,
    ) -> ControlFlow<WafDecision, AdmittedBody> {
        record_data_limit(ctx, OverDataLimit::Refuse, data, limit, class);
        state.mark_degraded();
        let decision = self.record_block_status(
            ctx,
            body_limit_result(data, limit, class),
            BODY_LIMIT_STATUS,
            None,
            false,
        );
        if !matches!(decision.action, WafAction::LogOnly) {
            return ControlFlow::Break(decision);
        }
        state
            .body_account_mut()
            .set_admission(BodyAdmission::Withheld(Withheld::DataLimit));
        ControlFlow::Continue(AdmittedBody {
            structured,
            logged: Some(decision),
        })
    }

    /// Phase 13b: decide a routed structured body the scanner could not fully
    /// inspect, once per request, by `content_security.uninspectable_body`.
    fn structured_body_integrity(&self, ctx: &RequestCtx, state: &mut ContentInspectionState) -> Option<WafDecision> {
        let scanner = state.structured_mut();
        let lost = scanner.take_unreported()?;
        let route = scanner.route();
        let policy = self.content_security.load().config().uninspectable_body;
        log_uninspectable(ctx, route, lost, policy);
        match policy {
            UninspectableBodyPolicy::Block => {
                let result = uninspectable_detection(route, lost);
                Some(self.record_block(ctx, result, false))
            }
            UninspectableBodyPolicy::Allow => {
                record_opt_out_allow(ctx, route, lost);
                None
            }
        }
    }

    /// Phase 13b on a host with Lane 1 and without the CRS (B61 A2.4): a
    /// routed XML body whose own encoding is off the XML allowlist (a UTF-32
    /// or EBCDIC signature, an `encoding` the allowlist does not hold or the
    /// bytes contradict), or whose DOCTYPE declares an entity or an
    /// attribute list or names an external subset, is decided by
    /// `content_security.uninspectable_body` as on a CRS host: `block`
    /// refuses it with `BODY-200002`, the encoding first when both are met;
    /// `allow` forwards it, counted under `structured_body/opt_out_allow`.
    /// The scanner reads an EBCDIC or ISO-2022 document as other text than
    /// an origin decodes, and never expands an entity reference that a
    /// parser joins into other text. Decided, counted and logged once per
    /// request, at the window that met it, whatever the scanner lost first
    /// (a `charset` off the XML allowlist does not mask it). Every other
    /// condition stays as B53 D8 says: Lane 1 reads those bodies itself.
    fn xml_integrity(&self, ctx: &RequestCtx, state: &mut ContentInspectionState) -> Option<WafDecision> {
        let defense = &ctx.host_config.defense_config;
        if !(defense.sqli || defense.xss || defense.rce || defense.dir_traversal) {
            return None;
        }
        let scanner = state.structured_mut();
        let met = scanner.take_xml_condition()?;
        let route = scanner.route();
        metrics::record_budget_event(uninspectable_event(met.reason));
        let policy = self.content_security.load().config().uninspectable_body;
        log_uninspectable(ctx, route, met, policy);
        match policy {
            UninspectableBodyPolicy::Block => {
                let result = uninspectable_detection(route, met);
                Some(self.record_block(ctx, result, false))
            }
            UninspectableBodyPolicy::Allow => {
                record_opt_out_allow(ctx, route, met);
                None
            }
        }
    }

    /// Phase 13c: the charset floor (B61). A request whose `Content-Type`
    /// declaration ([`body_processors::declaration`]) is refused, or a UTF-16
    /// or UTF-32 one no chain on the host reads in every order an origin may,
    /// is refused with `BODY-CHARSET-001` on every host that reads bodies.
    ///
    /// On a host without the CRS, a `multipart/*` request is refused with
    /// `BODY-200003` for every strict error a CRS host refuses in its phase,
    /// `part_charset` among them, with the same record at the same window:
    /// both take [`multipart::strict_refusal`]'s decision (I6), on the
    /// envelope the multipart scanner read, or on the window read on its own
    /// when the scanner routed the body elsewhere. After a strict error the
    /// scanner reads the rest of the body as bytes, which Lane 1 cannot
    /// read as an origin decodes it.
    ///
    /// A blocking host refuses a request-level declaration in the header
    /// phase, before the body is sent; a `log_only` host logs it once, at the
    /// first window that brings body bytes (a body-less request logs
    /// nothing). Decided, logged and counted once per request.
    fn charset_floor(
        &self,
        ctx: &RequestCtx,
        state: &mut ContentInspectionState,
        body_window: Option<BodyWindow>,
    ) -> Option<WafDecision> {
        let defense = &ctx.host_config.defense_config;
        let lane1 = defense.sqli || defense.xss || defense.rce || defense.dir_traversal;
        let crs = defense.owasp_set;
        if (!lane1 && !crs) || state.charset_floor_decided() {
            return None;
        }
        let content_type = ctx.headers.get("content-type").map(String::as_str)?;
        let blocking = !ctx.host_config.log_only_mode;
        let first_bytes = body_window.is_some() && !ctx.body_preview.is_empty();
        if body_processors::media_type(content_type).starts_with("multipart/") {
            // A CRS host refuses it in the CRS phase, with the same record.
            if crs {
                return None;
            }
            let buffer = multipart::StrictBuffer {
                len: u64::try_from(ctx.body_preview.len()).unwrap_or(u64::MAX),
                window: body_window.map(|window| window.offset),
                log_only: !blocking,
            };
            // Each reason is counted where the scanner or the boundary reader
            // found it.
            let scan = if let Some(error) = state.charset_floor_boundary_error(content_type) {
                multipart::EnvelopeScan::Refused(error)
            } else if state.structured_mut().is_multipart() {
                state.take_multipart_scan()
            } else {
                let Boundary::Declared(boundary) = multipart::boundary(content_type) else {
                    return None;
                };
                let envelope = multipart::parse_buffer(&ctx.body_preview, boundary, content_type, buffer.starts_body());
                multipart::EnvelopeScan::of(&envelope)
            };
            let refusal = multipart::strict_refusal(content_type, scan, buffer)?;
            state.decide_charset_floor();
            let result = multipart_strict_detection(ctx, refusal);
            return Some(self.record_block_status(ctx, result, CHARSET_STATUS, None, false));
        }
        if !blocking && !first_bytes {
            return None;
        }
        let label = match body_processors::declaration(content_type.as_bytes()) {
            Declaration::Refused(fault) => fault.label(),
            // Only the structured scanner reads a body as text on a CRS-only
            // host, and only a routed body in the one order its `charset`
            // fixes.
            Declaration::Wide(wide)
                if !lane1 && (!body_processors::routed_by_type(Some(content_type)) || !wide.fixes_order()) =>
            {
                CHARSET_UNCOVERED
            }
            // Decided by the header alone: no later window changes it.
            Declaration::Undeclared | Declaration::Bytes | Declaration::Wide(_) => {
                state.decide_charset_floor();
                return None;
            }
        };
        state.decide_charset_floor();
        metrics::record_budget_event(metrics::BudgetEvent::RequestBodyCharset);
        warn_charset_floor(ctx, label);
        Some(self.record_block_status(ctx, charset_detection(label), CHARSET_STATUS, None, false))
    }

    /// Phase 13: the OWASP CRS, with a body window under the request's CRS
    /// body budget (B56).
    ///
    /// The header phase, a host without the CRS and a budget switched off
    /// evaluate as before. Otherwise the window's bytes are added to the
    /// request's count, the evaluation runs as one segment on the inspection
    /// clocks, and its time is charged to the request. The budget is scaled
    /// by the host's paranoia level, the level the CRS evaluates the request
    /// at (`defense_config.owasp_paranoia`). A refusal is counted and logged
    /// once per request, and the request degraded; a later window of it,
    /// which only a `log_only` host evaluates, skips the CRS.
    fn check_crs(
        &self,
        ctx: &RequestCtx,
        state: &mut ContentInspectionState,
        structured: Option<StructuredWindow>,
        body_window: Option<BodyWindow>,
    ) -> CrsVerdict {
        let limits =
            CrsBodyLimits::from_config(&self.config.owasp).at_paranoia(ctx.host_config.defense_config.owasp_paranoia);
        // B03 / D16: pin the CRS pack slot on the first phase of this request so
        // concurrent pack promotions or canary changes never split one in-flight
        // request across two pack generations.
        let pin = state
            .pin_policy_or_get(|| self.pin_request_policy(&ctx.req_id, &ctx.host_config.code))
            .clone();
        let slot = &pin.slot;
        let counted = ctx.host_config.defense_config.owasp_set;
        if body_window.is_none() || limits.is_off() || !ctx.host_config.defense_config.owasp_set {
            let result = slot
                .check
                .check_with_body(ctx, structured, body_window, Some(state.crs_head_mut()));
            if counted {
                slot.count(result.is_some());
            }
            return result.map_or(CrsVerdict::Pass, CrsVerdict::Detected);
        }
        if state.crs_body_budget_expired() {
            state.mark_degraded();
            return CrsVerdict::Pass;
        }
        let content_security = self.content_security.load();
        let clocks = content_security.config();
        // The window's bytes and the text of its other readings (B61): the
        // text the CRS is handed, which the allowance counts.
        let readings = structured.as_ref().map_or(0, |window| window.reading_bytes);
        let (memo, budget) = state.crs_mut();
        let mut deadline = CrsBodyDeadline::start(
            budget,
            limits,
            &clocks.lane1_clock,
            &clocks.lane1_cpu_clock,
            ctx.body_preview.len(),
            readings,
        );
        let result = slot
            .check
            .check_with_body_deadline(ctx, structured, body_window, Some(memo), Some(&mut deadline));
        slot.count(result.is_some());
        let refused = deadline.finish();
        match result {
            Some(result) if refused => {
                if state.expire_crs_body_budget() {
                    warn_crs_body_deadline(ctx, limits);
                }
                CrsVerdict::OverBudget(result)
            }
            Some(result) => CrsVerdict::Detected(result),
            None => CrsVerdict::Pass,
        }
    }

    // ── Logging helpers ───────────────────────────────────────────────────────

    /// Queue a Phase 1/2 event for the `attack_logs` table.
    ///
    /// Synchronous and non-blocking: one `try_send` into a bounded channel. It
    /// does not spawn, does not await and does not touch the database — see
    /// [`crate::detection_sink`] for why the previous spawn-per-detection was a
    /// denial of service and what is given up instead.
    fn log_attack(&self, ctx: &RequestCtx, decision: &WafDecision) {
        let Some(result) = &decision.result else {
            return;
        };

        let action_str = metrics::RequestAction::of(&decision.action).label();

        record_detection_metric(decision, result);

        let log = AttackLog {
            id: Uuid::new_v4(),
            host_code: ctx.host_config.code.clone(),
            host: ctx.host.clone(),
            client_ip: ctx.client_ip.to_string(),
            method: ctx.method.clone(),
            path: ctx.path.clone(),
            query: if ctx.query.is_empty() {
                None
            } else {
                Some(ctx.query.clone())
            },
            rule_id: result.rule_id.clone(),
            rule_name: result.rule_name.clone(),
            action: action_str.to_string(),
            phase: result.phase.to_string(),
            detail: Some(result.detail.clone()),
            request_headers: None,
            geo_info: ctx.geo.as_ref().map(|g| {
                serde_json::json!({
                    "country": g.country,
                    "province": g.province,
                    "city": g.city,
                    "isp": g.isp,
                    "iso_code": g.iso_code,
                })
            }),
            created_at: chrono::Utc::now(),
        };

        self.detection_sink.try_persist_attack_log(log);
    }

    /// Queue a Phase 2+ event for the `security_events` table.
    ///
    /// Same discipline as [`Self::log_attack`]: bounded, synchronous, counted
    /// when it has to drop.
    fn log_security_event(&self, ctx: &RequestCtx, decision: &WafDecision) {
        let Some(result) = &decision.result else {
            return;
        };

        let action_str = metrics::RequestAction::of(&decision.action).label();

        record_detection_metric(decision, result);

        let event = CreateSecurityEvent {
            host_code: ctx.host_config.code.clone(),
            client_ip: ctx.client_ip.to_string(),
            method: ctx.method.clone(),
            path: ctx.path.clone(),
            rule_id: result.rule_id.clone(),
            rule_name: result.rule_name.clone(),
            action: action_str.to_string(),
            detail: Some(result.detail.clone()),
            geo_info: ctx.geo.as_ref().map(|g| {
                serde_json::json!({
                    "country": g.country,
                    "province": g.province,
                    "city": g.city,
                    "isp": g.isp,
                    "iso_code": g.iso_code,
                })
            }),
        };

        self.detection_sink.try_persist_security_event(event);
    }

    /// Push a detection signal to the community reporter via bounded channel.
    ///
    /// This is a **synchronous** call on the hot path — no `tokio::spawn`,
    /// no async mutex, just a single `try_send` into an MPSC channel.
    /// When the channel is full (back-pressure from flood traffic), the signal is silently
    /// dropped and the reporter logs the drop count periodically.
    fn report_community_signal(&self, ctx: &RequestCtx, decision: &WafDecision) {
        let Some(reporter) = self.community_reporter.get() else {
            return;
        };
        let Some(result) = &decision.result else {
            return;
        };

        let req_info = RequestInfo {
            http_method: ctx.method.clone(),
            request_path: ctx.path.clone(),
            request_host: ctx.host.clone(),
            geo_country: ctx.geo.as_ref().map(|g| g.iso_code.clone()),
        };

        reporter.try_push_detection(ctx.client_ip, result, Some(&req_info));
    }
}

/// What a content phase runs on once [`WafEngine::admit_body`] let it.
#[derive(Default)]
struct AdmittedBody {
    /// The window's members for the CRS.
    structured: Option<StructuredWindow>,
    /// A `log_only` host's data-limit decision, logged already: the phase's
    /// result unless a later check decides.
    logged: Option<WafDecision>,
}

/// One body window as the structured-body scanner read it.
struct FedWindow {
    /// Its members for CRS; `None` on a host whose CRS is off.
    crs: Option<StructuredWindow>,
    /// File-part payload bytes among its bytes (B58).
    file_bytes: u64,
}

/// Feed one body window to the request's structured-body scanner, on a host
/// that reads bodies (B58: every window, so the data limit can class and
/// count it, whatever Lane 1 reads of it).
///
/// With `lane1`, the window's members are also rendered for Lane 1 and kept
/// in `state` for its collection (B53 D8). The scanner's signals are
/// recorded, and its members returned, only when the CRS reads them.
fn feed_structured_body(
    ctx: &RequestCtx,
    state: &mut ContentInspectionState,
    window: BodyWindow,
    lane1: bool,
    crs: bool,
) -> FedWindow {
    let content_type = ctx.headers.get("content-type").map(String::as_str);
    let scanner = state.structured_mut();
    scanner.set_crs_reads(crs);
    if lane1 {
        scanner.request_lane1_members();
    }
    let mut members = scanner.feed(content_type, &ctx.body_preview, window.offset);
    let signals = scanner.take_signals();
    // A strict error is handed over once, in the window that found it: kept,
    // with the window's `partless`, for the charset floor of a host without
    // the CRS (B61 I6).
    if let Some(window) = &members.multipart {
        state.hold_multipart(window);
    }
    if lane1 {
        let rendered = members.lane1_members.take();
        state.set_lane1_members(members.route, rendered);
    }
    let file_bytes = members.multipart.as_ref().map_or(0, |multipart| multipart.file_bytes);
    if !crs {
        return FedWindow { crs: None, file_bytes };
    }
    record_structured_signals(signals);
    FedWindow {
        crs: Some(members),
        file_bytes,
    }
}

/// The security-event record of a charset floor refusal. The header value is
/// never echoed.
fn charset_detection(label: &str) -> DetectionResult {
    DetectionResult {
        rule_id: Some(CHARSET_RULE_ID.to_owned()),
        rule_name: CHARSET_RULE_NAME.to_owned(),
        phase: Phase::Owasp,
        detail: format!("request Content-Type charset cannot be read as an origin may read it ({label})"),
    }
}

/// At most once every [`CHARSET_WARN_INTERVAL_SECS`], say that the charset
/// floor refused requests, with the latest one's host and path.
#[cold]
fn warn_charset_floor(ctx: &RequestCtx, label: &str) {
    let refused = CHARSET_REFUSALS.fetch_add(1, Ordering::Relaxed).saturating_add(1);
    let now = OPT_OUT_EPOCH.elapsed().as_secs();
    let previous = CHARSET_LAST_WARN.load(Ordering::Relaxed);
    if previous != OPT_OUT_NEVER_WARNED && now.saturating_sub(previous) < CHARSET_WARN_INTERVAL_SECS {
        return;
    }
    if CHARSET_LAST_WARN
        .compare_exchange(previous, now, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    warn!(
        refused_requests = refused,
        host = %ctx.host,
        path = %ctx.path,
        reason = label,
        "request body charset cannot be read as every origin may read it: refused with 403 \
         (BODY-CHARSET-001), or logged on a log_only host. See docs/dos-budget.md §2.2."
    );
}

/// The security-event record of a structured-body fail-closed block.
fn uninspectable_detection(route: BodyRoute, lost: Uninspectable) -> DetectionResult {
    let kind = if route == BodyRoute::Xml { "XML" } else { "JSON" };
    DetectionResult {
        rule_id: Some(UNINSPECTABLE_BODY_RULE_ID.to_string()),
        rule_name: "Uninspectable structured request body".to_string(),
        phase: Phase::Owasp,
        detail: format!(
            "{kind} request body could not be inspected ({}) at byte {}; \
             blocked by content_security.uninspectable_body = \"block\"",
            lost.reason.label(),
            lost.offset
        ),
    }
}

/// The media type as the structured-body log lines report it.
fn media_type(ctx: &RequestCtx) -> &str {
    ctx.headers.get("content-type").map_or("", |raw| {
        raw.split_once(';').map_or(raw.as_str(), |(media, _)| media).trim()
    })
}

/// One structured-body decision, at debug level. Body content is never
/// logged.
fn log_uninspectable(ctx: &RequestCtx, route: BodyRoute, lost: Uninspectable, policy: UninspectableBodyPolicy) {
    debug!(
        req_id = %ctx.req_id,
        host = %ctx.host,
        path = %ctx.path,
        client_ip = %ctx.client_ip,
        media_type = media_type(ctx),
        route = route.label(),
        reason = lost.reason.label(),
        offset = lost.offset,
        policy = match policy {
            UninspectableBodyPolicy::Block => "block",
            UninspectableBodyPolicy::Allow => "allow",
        },
        "structured request body could not be fully inspected"
    );
}

/// Count what the scanner noticed in this window. The scanner raises each
/// signal at most once per request, so these counters count requests. Not
/// logged: they fire per request and a client controls them, so a log line
/// here would be a write-amplification surface (the decision itself is
/// logged by [`log_uninspectable`]).
fn record_structured_signals(signals: StructuredSignals) {
    if let Some(reason) = signals.uninspectable {
        metrics::record_budget_event(uninspectable_event(reason));
    }
    if signals.tolerated {
        metrics::record_budget_event(metrics::BudgetEvent::StructuredJsonTolerated);
    }
    if signals.sniffed_fallback {
        metrics::record_budget_event(metrics::BudgetEvent::StructuredSniffedFallback);
    }
}

/// The `structured_body` counter of an uninspectable condition.
const fn uninspectable_event(reason: UninspectableReason) -> metrics::BudgetEvent {
    match reason {
        UninspectableReason::JsonSyntax => metrics::BudgetEvent::StructuredJsonSyntax,
        UninspectableReason::JsonDepth => metrics::BudgetEvent::StructuredJsonDepth,
        UninspectableReason::Charset => metrics::BudgetEvent::StructuredCharset,
        UninspectableReason::XmlSyntax => metrics::BudgetEvent::StructuredXmlSyntax,
        UninspectableReason::XmlMarkupBytes => metrics::BudgetEvent::StructuredXmlMarkupBytes,
        UninspectableReason::XmlEncoding => metrics::BudgetEvent::StructuredXmlEncoding,
        UninspectableReason::XmlEntity => metrics::BudgetEvent::StructuredXmlEntity,
        UninspectableReason::WindowDesync => metrics::BudgetEvent::StructuredWindowDesync,
    }
}

/// Count a body forwarded under `uninspectable_body = "allow"` and, at most
/// once every [`OPT_OUT_WARN_INTERVAL_SECS`], say so out loud.
#[cold]
fn record_opt_out_allow(ctx: &RequestCtx, route: BodyRoute, lost: Uninspectable) {
    metrics::record_budget_event(metrics::BudgetEvent::StructuredOptOutAllow);
    let total = OPT_OUT_ALLOWS.fetch_add(1, Ordering::Relaxed).saturating_add(1);
    let now = OPT_OUT_EPOCH.elapsed().as_secs();
    let previous_warn = OPT_OUT_LAST_WARN.load(Ordering::Relaxed);
    if previous_warn != OPT_OUT_NEVER_WARNED && now.saturating_sub(previous_warn) < OPT_OUT_WARN_INTERVAL_SECS {
        return;
    }
    // Lost race: another thread is emitting this interval's line.
    if OPT_OUT_LAST_WARN
        .compare_exchange(previous_warn, now, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    warn!(
        forwarded_bodies = total,
        req_id = %ctx.req_id,
        host = %ctx.host,
        path = %ctx.path,
        client_ip = %ctx.client_ip,
        media_type = media_type(ctx),
        route = route.label(),
        reason = lost.reason.label(),
        offset = lost.offset,
        "structured request bodies that could not be fully inspected were FORWARDED because \
         content_security.uninspectable_body = \"allow\". CRS still read their text; \
         the latest example is attached."
    );
}
