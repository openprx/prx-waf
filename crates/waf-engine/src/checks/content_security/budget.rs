//! Deterministic per-request `DoS` work budget (plan v2.2 §12).
//!
//! [`ContentInspectionState`] is the **single cross-phase owner** of the Lane 2
//! work budget (plan §12.3). It is defined here in `waf-engine` and threaded
//! through the engine via an explicit `&mut ContentInspectionState` parameter:
//!
//! * HTTP/1.1 stores one instance in `gateway::GatewayCtx` so the header and
//!   body phases of a request share the same budget;
//! * HTTP/3 (which has no `GatewayCtx`) uses a local instance reused across the
//!   two phases.
//!
//! Both entry points reach the same owner type, resolving codex must-fix P1-2
//! (`GatewayCtx` alone could not cover HTTP/3).
//!
//! The time softness (an `Instant` deadline cannot preempt a running parse) is
//! handled at the detector layer; this module is the deterministic *work-count*
//! half. Exceeding any cap sets [`ContentInspectionState::degraded`].
//!
//! Every cap here also increments its own `prxwaf_budget_events_total` slot, so
//! "which budget ran out" is answerable from a scrape rather than only from the
//! per-request `degraded` column. That distinction matters: `degraded` is one
//! flag for ten different caps, and the remedy for each is a different key.
//!
//! Three of those ten — `max_views_per_field`, `max_tokens_per_view` and
//! `max_decode_rounds` — are enforced inside the preprocessor's loops rather
//! than by a `try_take_*` here, because the unit they bound (a field, a view, a
//! decode round) is not something this per-request state can see. They report
//! through [`ContentInspectionState::record_view_cap_miss`] /
//! [`ContentInspectionState::record_token_cap_miss`] /
//! [`ContentInspectionState::record_decode_round_miss`] instead, and only when
//! the loss is demonstrated.
//!
//! There used to be an eleventh key, `max_list_items`, which was accepted from
//! the config and enforced nowhere. It is gone; see
//! [`waf_common::content_security_config::SemanticBudgetConfig`]. Every field of
//! [`Budget`] is now something a code path reads.
//!
//! This module only *records* exhaustion. `degraded` means **"part of this request
//! was never inspected"** — an abstention over the remainder — and it is
//! deliberately **not** a retraction of the signals already produced: since every
//! counter here is attacker-reachable (a wide JSON body, an oversized field, a
//! wide decode fan-out), letting exhaustion clear the verdict would hand an
//! attacker a one-request kill switch for the whole semantic lane (D1). The flag
//! is carried into [`super::types::SemanticVerdict::degraded`] and persisted, so
//! the miss window stays observable without weakening the scored result
//! ([`super::scoring::score`]).

use std::mem;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use waf_common::content_security_config::{DEFAULT_LANE1_DEADLINE_MS, SemanticBudgetConfig};
use waf_common::metrics::{self, BudgetEvent};
use waf_common::{DetectionResult, OwaspConfig, Phase, RequestCtx};

use crate::checks::body_policy::{BodyAccount, BodyAdmission, RawText};
use crate::checks::body_processors::{BodyRoute, StructuredBodyScanner};
use crate::checks::multipart::{self, Boundary, EnvelopeScan, MultipartWindow, StrictError};
use crate::checks::owasp::CrsHeadMemo;

use super::config::{InspectionSegment, Lane1CpuClock, Lane2Clock};
use super::types::InspectionScope;

/// Immutable work-budget caps for one request (compiled from
/// [`SemanticBudgetConfig`]).
#[derive(Debug, Clone, Copy)]
pub struct Budget {
    pub max_fields_per_phase: u32,
    pub max_views_per_field: u32,
    pub max_ast_attempts_per_request: u32,
    pub max_ast_input_bytes_total: usize,
    pub max_html_parse_attempts_per_request: u32,
    pub max_html_parse_input_bytes_total: usize,
    pub max_tokens_per_view: u32,
    pub max_preprocess_output_bytes_total: usize,
    pub max_field_input_bytes: usize,
    pub max_decode_rounds: u8,
    /// Header-scope per-field input cap. The effective cap in the header
    /// scope is the smaller of this and [`Self::max_field_input_bytes`].
    pub max_header_field_input_bytes: usize,
    /// Header-scope AST attempts: the header phase may take at most this many
    /// of [`Self::max_ast_attempts_per_request`].
    pub max_header_ast_attempts: u32,
    /// Header-scope HTML parse attempts: the header phase may take at most
    /// this many of [`Self::max_html_parse_attempts_per_request`].
    pub max_header_html_parse_attempts: u32,
    /// Lane 2 time budget per request, summed over its phases and body
    /// windows (audit V1, CS-01). Checked by the subsystem between views and
    /// between detectors.
    pub lane2_deadline: Duration,
    /// The header phase's slice of [`Self::lane2_deadline`] (B10 review F2).
    /// The header scope stops at the smaller of the two; the body keeps the
    /// rest of the request's deadline.
    pub lane2_header_deadline: Duration,
    /// Lane 1 time budget per request, summed over its phases and body
    /// windows (`[content_security.lane1] deadline_ms`, B53 D5). Checked by
    /// the subsystem before every Lane 1 scan; when it has passed the request
    /// is refused. Zero switches it off. Each phase checks the value of the
    /// configuration it runs on (R.4a INIT-4), not this copy in a request's
    /// state.
    pub lane1_deadline: Duration,
}

impl Default for Budget {
    fn default() -> Self {
        Self::from_config(&SemanticBudgetConfig::default())
    }
}

impl Budget {
    /// Compile the serializable config into immutable caps.
    #[must_use]
    pub const fn from_config(cfg: &SemanticBudgetConfig) -> Self {
        Self {
            max_fields_per_phase: cfg.max_fields_per_phase,
            max_views_per_field: cfg.max_views_per_field,
            max_ast_attempts_per_request: cfg.max_ast_attempts_per_request,
            max_ast_input_bytes_total: cfg.max_ast_input_bytes_total,
            max_html_parse_attempts_per_request: cfg.max_html_parse_attempts_per_request,
            max_html_parse_input_bytes_total: cfg.max_html_parse_input_bytes_total,
            max_tokens_per_view: cfg.max_tokens_per_view,
            max_preprocess_output_bytes_total: cfg.max_preprocess_output_bytes_total,
            max_field_input_bytes: cfg.max_field_input_bytes,
            max_decode_rounds: cfg.max_decode_rounds,
            max_header_field_input_bytes: cfg.max_header_field_input_bytes,
            max_header_ast_attempts: cfg.max_header_ast_attempts,
            max_header_html_parse_attempts: cfg.max_header_html_parse_attempts,
            lane2_deadline: Duration::from_millis(cfg.lane2_deadline_ms),
            lane2_header_deadline: Duration::from_millis(cfg.lane2_header_deadline_ms),
            // Not a Lane 2 key: `[content_security.lane1]` sets it when the
            // runtime config is compiled. The default here is the shipped one.
            lane1_deadline: Duration::from_millis(DEFAULT_LANE1_DEADLINE_MS),
        }
    }

    /// The header-scope caps set above the request-wide cap they lower, as
    /// `(header key, its value, request-wide key, its value)`. Such a cap
    /// changes nothing, because the header scope uses the smaller of the two;
    /// the subsystem names each one in a `WARN` when it loads the config
    /// (B10 review F5), rather than clamping it in silence.
    #[must_use]
    pub fn ineffective_header_caps(&self) -> Vec<(&'static str, u64, &'static str, u64)> {
        let caps = [
            (
                "max_header_field_input_bytes",
                self.max_header_field_input_bytes as u64,
                "max_field_input_bytes",
                self.max_field_input_bytes as u64,
            ),
            (
                "max_header_ast_attempts",
                u64::from(self.max_header_ast_attempts),
                "max_ast_attempts_per_request",
                u64::from(self.max_ast_attempts_per_request),
            ),
            (
                "max_header_html_parse_attempts",
                u64::from(self.max_header_html_parse_attempts),
                "max_html_parse_attempts_per_request",
                u64::from(self.max_html_parse_attempts_per_request),
            ),
        ];
        caps.into_iter()
            .filter(|(_, header, _, request)| header > request)
            .collect()
    }

    /// The Lane 2 deadline that applies in `scope`: the header slice in the
    /// header scope (never more than the request's deadline), the request's
    /// deadline otherwise.
    const fn lane2_deadline_in(&self, scope: InspectionScope) -> Duration {
        match scope {
            InspectionScope::Header if self.lane2_header_deadline.as_nanos() < self.lane2_deadline.as_nanos() => {
                self.lane2_header_deadline
            }
            _ => self.lane2_deadline,
        }
    }

    /// The per-field input cap for `scope`: the header scope takes the
    /// smaller of its own cap and the request-wide one.
    const fn field_input_cap(&self, scope: InspectionScope) -> usize {
        match scope {
            InspectionScope::Header if self.max_header_field_input_bytes < self.max_field_input_bytes => {
                self.max_header_field_input_bytes
            }
            _ => self.max_field_input_bytes,
        }
    }

    /// How many AST attempts the request may have used by the end of `scope`.
    const fn ast_attempt_cap(&self, scope: InspectionScope) -> u32 {
        match scope {
            InspectionScope::Header if self.max_header_ast_attempts < self.max_ast_attempts_per_request => {
                self.max_header_ast_attempts
            }
            _ => self.max_ast_attempts_per_request,
        }
    }

    /// How many HTML parse attempts the request may have used by the end of
    /// `scope`.
    const fn html_parse_attempt_cap(&self, scope: InspectionScope) -> u32 {
        match scope {
            InspectionScope::Header
                if self.max_header_html_parse_attempts < self.max_html_parse_attempts_per_request =>
            {
                self.max_header_html_parse_attempts
            }
            _ => self.max_html_parse_attempts_per_request,
        }
    }
}

/// What the request's header phase left for its body windows to know about
/// Lane 1 (B53 D3): whether the header-scope targets were scanned, and the
/// fingerprint of the header scope they were scanned from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Lane1HeaderMark {
    /// Not scanned on this request, or scanned with a hit (so a `log_only`
    /// host reports the hit again in the body phase, as it always did).
    #[default]
    NotScanned,
    /// Every header-scope target was scanned and none matched.
    Clean(u64),
    /// The header scan budget refused the request; the refusal is not
    /// repeated for every body window.
    Refused(u64),
}

/// One body window's JSON or XML members as Lane 1 reads them (B53 D8).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) enum Lane1Members {
    /// No structured-body feed ran for this evaluation (the header phase, or
    /// a caller that evaluates without the engine): the Lane 1 collection
    /// renders an admitted body itself.
    #[default]
    NotFed,
    /// The engine fed this window to the structured-body scanner with the
    /// rendering requested; its route and rendering, when it brought one.
    Fed(Option<(BodyRoute, String)>),
}

/// Lane 1 target bytes, header plus body, summed over the detectors, that a
/// request must have scanned before the Lane 1 deadline may refuse it (B53
/// R.4a INIT-3).
///
/// Lane 1 matching is linear-time, so below this the bytes bound the work:
/// 64 KiB of detector-bytes is at most one command-injection scan of 64 KiB
/// on its slowest engine, the one-scan overrun the deadline already allows.
/// A request this small is therefore never refused for time, whatever the
/// clock, the regex caches' state, the build or the host load. Not a
/// configuration key.
pub(crate) const LANE1_DEADLINE_FLOOR_BYTES: u64 = 64 * 1024;

/// One MiB: the unit of `deadline_ms_per_mib`.
const MIB: u64 = 1024 * 1024;

/// Lane 1's per-request accounting (B53 D3, D5, D8), kept apart from Lane 2's.
#[derive(Debug, Clone, Default)]
struct Lane1Work {
    /// Whether the header-scope targets were scanned clean, or refused, and
    /// from which header scope.
    header: Lane1HeaderMark,
    /// Lane 1 time already spent on this request, charged by
    /// [`ContentInspectionState::charge_lane1_time`].
    spent: Duration,
    /// Set once the Lane 1 deadline has refused the request.
    deadline_expired: bool,
    /// Bytes of header-scope and of body targets the Lane 1 detectors
    /// scanned, summed over the detectors: the deadline's floor
    /// ([`LANE1_DEADLINE_FLOOR_BYTES`]) and a deterministic work counter for
    /// tests (B53 T4.1).
    scanned: (u64, u64),
    /// The current body window's rendering, set by the engine's feed and
    /// taken by the Lane 1 collection of that window (B53 D8).
    members: Lane1Members,
}

/// Mutable per-request Lane 2 work-accounting state (plan §12.3).
///
/// Counters are cumulative across the header and body phases of one request so
/// a request cannot double its worst-case work by splitting payloads between the
/// two phases. `fields_used` is the only per-phase counter (reset between
/// phases via [`Self::begin_phase`]); everything else is per-request.
#[derive(Debug, Clone)]
pub struct ContentInspectionState {
    budget: Budget,
    fields_used: u32,
    ast_attempts_used: u32,
    ast_input_bytes_used: usize,
    html_parse_attempts_used: u32,
    html_parse_input_bytes_used: usize,
    preprocess_output_bytes_used: usize,
    degraded: bool,
    /// The scope of the phase in progress, set by [`Self::begin_scope`]. It
    /// selects the header-scope caps. A state that never entered a scope
    /// (the preprocessor's own unit tests) uses the request-wide caps.
    scope: InspectionScope,
    /// Lane 2 time already spent on this request by earlier phases and body
    /// windows, charged by [`Self::charge_lane2_time`].
    lane2_spent: Duration,
    /// The part of `lane2_spent` charged in the header scope, which together
    /// may not pass the header slice (B10 fix round 3).
    lane2_header_charged: Duration,
    /// Set once the Lane 2 deadline has expired; every later phase and window
    /// of the request skips Lane 2.
    lane2_deadline_expired: bool,
    /// Set once the header phase's slice of the deadline has expired; the
    /// rest of the header phase skips Lane 2, the body windows do not.
    lane2_header_deadline_expired: bool,
    /// Lane 1's accounting for this request (B53 D3, D5).
    lane1: Lane1Work,
    /// Telemetry: number of Lane 2 evaluations performed on this request
    /// (per-phase). Used for the observation/pipeline counters (plan §3.4).
    semantic_evaluations: u32,
    /// Per-view scratch channel for the two-detector XSS corroboration (P-XSS-2).
    ///
    /// The XSS DOM detector — which already HTML-parses each view exactly once —
    /// stashes the JS **execution contexts** it extracted from that single parse
    /// (event-handler attribute values + `javascript:` / `vbscript:` URL script
    /// bodies) here; the lightweight [`super::xss_js::XssJsTokenDetector`],
    /// registered immediately after it, drains them and classifies dangerous JS
    /// tokens. The token detector therefore never parses HTML itself — no second
    /// parse, no extra parse budget — and it inspects only genuinely-parsed
    /// attributes (never a text node), so `element.onerror = eval(x)` prose or
    /// `<textarea>`/`<template>` inert content never reaches it. The DOM detector
    /// overwrites this on every view it inspects (with the extracted values, or an
    /// empty vec), so a previous view's contexts can never leak forward.
    xss_js_contexts: Vec<String>,
    /// The CRS structured-body scanner (JSON / XML). It lives here because
    /// this is the one per-request object that survives from one gateway body
    /// window to the next; it shares nothing with the Lane 2 counters above
    /// and never sets `degraded`.
    structured: StructuredBodyScanner,
    /// The CRS head memo: each request rule's head part, computed once per
    /// request and reused by every later body window.
    crs_head: CrsHeadMemo,
    /// The CRS body budget's accounting for this request (B56).
    crs_budget: CrsBudget,
    /// The body's class, data bytes against `body.max_data_bytes`, the bytes
    /// Lane 1 admitted, and the current window's admission (B58).
    body: BodyAccount,
    /// The engine's charset floor (B61): whether it has decided this
    /// request, and what it reads of a multipart envelope on a host without
    /// the CRS.
    charset_floor: CharsetFloor,
    /// The request body the API schema validator still has to read (C02),
    /// set by the header phase when the route's body is validated.
    api_body: Option<Box<crate::api_schema::BodyCapture>>,
    /// Per-request pinned CRS rule pack slot so concurrent promotions/canaries
    /// never split a single in-flight request across two pack generations.
    policy_pin: Option<crate::rule_pack::live::RequestPolicyPin>,
}

/// What the engine's charset floor knows of one request (B61).
#[derive(Debug, Clone, Copy, Default)]
struct CharsetFloor {
    decided: bool,
    /// The first strict multipart error the scanner handed over, with its
    /// body offset, that the floor has not taken yet.
    strict: Option<(StrictError, u64)>,
    /// No part had opened by the end of the last window the multipart
    /// scanner read.
    partless: bool,
    /// What the floor read of the `Content-Type`'s boundary.
    boundary: FloorBoundary,
}

/// The charset floor's reading of a multipart `Content-Type`'s boundary,
/// kept so that it reads it once per request.
#[derive(Debug, Clone, Copy, Default)]
enum FloorBoundary {
    #[default]
    Unread,
    /// No boundary error.
    Sound,
    Refused(StrictError),
}

impl ContentInspectionState {
    /// Hand the API schema validator's body capture to the body phase (C02).
    pub fn set_api_capture(&mut self, capture: crate::api_schema::BodyCapture) {
        self.api_body = Some(Box::new(capture));
    }

    /// The API body capture in progress, if any (C02).
    pub fn api_capture_mut(&mut self) -> Option<&mut crate::api_schema::BodyCapture> {
        self.api_body.as_deref_mut()
    }

    /// Take the API body capture to validate the complete body (C02).
    pub fn take_api_capture(&mut self) -> Option<crate::api_schema::BodyCapture> {
        self.api_body.take().map(|b| *b)
    }

    /// Whether the API schema validator waits for the end of the body (C02).
    #[must_use]
    pub const fn api_body_pending(&self) -> bool {
        self.api_body.is_some()
    }

    /// Return this request's pinned CRS rule pack slot, pinning it on first use.
    pub fn pin_policy_or_get(
        &mut self,
        make: impl FnOnce() -> crate::rule_pack::live::RequestPolicyPin,
    ) -> &crate::rule_pack::live::RequestPolicyPin {
        self.policy_pin.get_or_insert_with(make)
    }
}

impl Default for ContentInspectionState {
    fn default() -> Self {
        Self::new(Budget::default())
    }
}

impl ContentInspectionState {
    #[must_use]
    pub const fn new(budget: Budget) -> Self {
        Self {
            budget,
            fields_used: 0,
            ast_attempts_used: 0,
            ast_input_bytes_used: 0,
            html_parse_attempts_used: 0,
            html_parse_input_bytes_used: 0,
            preprocess_output_bytes_used: 0,
            degraded: false,
            scope: InspectionScope::Body,
            lane2_spent: Duration::ZERO,
            lane2_header_charged: Duration::ZERO,
            lane2_deadline_expired: false,
            lane2_header_deadline_expired: false,
            lane1: Lane1Work {
                header: Lane1HeaderMark::NotScanned,
                spent: Duration::ZERO,
                deadline_expired: false,
                scanned: (0, 0),
                members: Lane1Members::NotFed,
            },
            body: BodyAccount::new(),
            api_body: None,
            policy_pin: None,
            charset_floor: CharsetFloor {
                decided: false,
                strict: None,
                partless: false,
                boundary: FloorBoundary::Unread,
            },
            semantic_evaluations: 0,
            xss_js_contexts: Vec::new(),
            structured: StructuredBodyScanner::new(),
            crs_head: CrsHeadMemo::new(),
            crs_budget: CrsBudget {
                spent: Duration::ZERO,
                bytes: 0,
                text: 0,
                expired: false,
            },
        }
    }

    /// The request's structured-body scanner, fed once per body window.
    pub(crate) const fn structured_mut(&mut self) -> &mut StructuredBodyScanner {
        &mut self.structured
    }

    /// The request's CRS head memo, shared by the header phase and every body
    /// window.
    pub(crate) const fn crs_head_mut(&mut self) -> &mut CrsHeadMemo {
        &mut self.crs_head
    }

    /// Reset the per-phase field counter at the start of a phase. Per-request
    /// counters (AST attempts / bytes / degraded) are intentionally preserved.
    pub const fn begin_phase(&mut self) {
        self.fields_used = 0;
        self.semantic_evaluations = self.semantic_evaluations.saturating_add(1);
    }

    /// [`Self::begin_phase`] for a phase of `scope`, whose caps then apply:
    /// the header scope uses the lower header-scope field and attempt caps
    /// (audit V1, CS-01), the body scope the request-wide ones.
    pub const fn begin_scope(&mut self, scope: InspectionScope) {
        self.begin_phase();
        self.scope = scope;
    }

    /// Whether the Lane 2 deadline of the current scope has passed, given
    /// `running`, the Lane 2 time spent so far in the current phase or window.
    /// Earlier phases and windows count through [`Self::charge_lane2_time`].
    /// In the header scope the deadline is the header slice (B10 review F2).
    #[must_use]
    pub fn lane2_deadline_reached(&self, running: Duration) -> bool {
        self.lane2_spent.saturating_add(running) >= self.budget.lane2_deadline_in(self.scope)
    }

    /// Whether the request-wide Lane 2 deadline has passed, in any scope.
    /// When the header slice passes and this does not, only the header phase
    /// stops.
    #[must_use]
    pub fn lane2_request_deadline_reached(&self, running: Duration) -> bool {
        self.lane2_spent.saturating_add(self.chargeable_lane2_time(running)) >= self.budget.lane2_deadline
    }

    /// Add the Lane 2 time one phase or window spent to the request's total.
    /// The header scope is charged at most its slice in all (see
    /// [`Self::chargeable_lane2_time`]).
    pub const fn charge_lane2_time(&mut self, spent: Duration) {
        let charged = self.chargeable_lane2_time(spent);
        self.lane2_spent = self.lane2_spent.saturating_add(charged);
        if matches!(self.scope, InspectionScope::Header) {
            self.lane2_header_charged = self.lane2_header_charged.saturating_add(charged);
        }
    }

    /// The part of `spent`, Lane 2 time in the current phase, that counts
    /// against the request's deadline (B10 fix rounds 2 and 3).
    ///
    /// In the header scope that is at most what is left of the header slice,
    /// across every charge of the scope (fix round 3: the cap was per charge
    /// before, so two header charges could spend twice the slice). The slice
    /// is checked between calls, so one header call can run past it, even
    /// past the whole deadline; charging that overshoot to the request would
    /// leave the body nothing, which is what the slice exists to prevent. With
    /// the cap, the body windows keep at least `lane2_deadline_ms` minus the
    /// slice. A detector call that is already running is never cut short; a
    /// request's Lane 2 time is bounded by the deadline plus one detector call
    /// per phase (the header phase, and the body window in which the deadline
    /// passes), about 4 ms each at the defaults, so about 5 + 2 x 4 = 13 ms
    /// per request, plus 2 x (0.5 + (N - 1) x 0.17) ms with N detector calls
    /// running at once (`docs/dos-budget.md` §2.1).
    /// Outside the header scope all of it counts.
    const fn chargeable_lane2_time(&self, spent: Duration) -> Duration {
        match self.scope {
            InspectionScope::Header => {
                let left = self
                    .budget
                    .lane2_deadline_in(InspectionScope::Header)
                    .saturating_sub(self.lane2_header_charged);
                if spent.as_nanos() > left.as_nanos() {
                    left
                } else {
                    spent
                }
            }
            InspectionScope::Body => spent,
        }
    }

    /// Record that the Lane 2 deadline expired: the rest of this request's
    /// Lane 2 work is skipped, so the request is degraded. Returns `true` the
    /// first time only, so the caller counts and logs once per request.
    pub const fn expire_lane2_deadline(&mut self) -> bool {
        self.degraded = true;
        let first = !self.lane2_deadline_expired;
        self.lane2_deadline_expired = true;
        first
    }

    /// Whether the Lane 2 deadline expired on this request.
    #[must_use]
    pub const fn lane2_deadline_expired(&self) -> bool {
        self.lane2_deadline_expired
    }

    /// Record that the header phase's slice of the Lane 2 deadline expired:
    /// the rest of the header phase's Lane 2 work is skipped, so the request
    /// is degraded, and the body windows keep the rest of the request's
    /// deadline. Returns `true` the first time only.
    pub const fn expire_lane2_header_deadline(&mut self) -> bool {
        self.degraded = true;
        let first = !self.lane2_header_deadline_expired;
        self.lane2_header_deadline_expired = true;
        first
    }

    /// Whether the header phase's slice of the Lane 2 deadline expired on
    /// this request.
    #[must_use]
    pub const fn lane2_header_deadline_expired(&self) -> bool {
        self.lane2_header_deadline_expired
    }

    /// What the header phase recorded about its Lane 1 scan (B53 D3).
    pub(crate) const fn lane1_header_mark(&self) -> Lane1HeaderMark {
        self.lane1.header
    }

    pub(crate) const fn set_lane1_header_mark(&mut self, mark: Lane1HeaderMark) {
        self.lane1.header = mark;
    }

    /// Whether the Lane 1 `deadline` has passed, given `running`, the Lane 1
    /// time spent so far in the current phase or window (B53 D5). Earlier
    /// phases count through [`Self::charge_lane1_time`]. Never, with the
    /// deadline switched off (zero), and never before the request has
    /// scanned `LANE1_DEADLINE_FLOOR_BYTES` (R.4a INIT-3): below the floor
    /// the bytes bound the work, and the time is still charged.
    ///
    /// The deadline is the caller's, read from the configuration the
    /// current phase runs on, not from the one the request started on: a
    /// reload between phases applies to the next phase, and the time and
    /// bytes charged so far carry across it (R.4a INIT-4).
    #[must_use]
    pub fn lane1_deadline_reached(&self, deadline: Duration, running: Duration) -> bool {
        !deadline.is_zero()
            && self.lane1.scanned.0.saturating_add(self.lane1.scanned.1) >= LANE1_DEADLINE_FLOOR_BYTES
            && self.lane1.spent.saturating_add(running) >= deadline
    }

    /// Add one phase's or window's Lane 1 time to the request's total.
    pub const fn charge_lane1_time(&mut self, spent: Duration) {
        self.lane1.spent = self.lane1.spent.saturating_add(spent);
    }

    /// Record that the Lane 1 deadline refused the request: it is degraded,
    /// and every later phase and window skips Lane 1 instead of refusing
    /// again. Returns `true` the first time only, so the refusal is counted
    /// once per request.
    pub const fn expire_lane1_deadline(&mut self) -> bool {
        self.degraded = true;
        let first = !self.lane1.deadline_expired;
        self.lane1.deadline_expired = true;
        first
    }

    /// Lane 1 time charged to this request so far.
    #[must_use]
    pub const fn lane1_spent(&self) -> Duration {
        self.lane1.spent
    }

    /// Whether the Lane 1 deadline refused this request.
    #[must_use]
    pub const fn lane1_deadline_expired(&self) -> bool {
        self.lane1.deadline_expired
    }

    /// Count `header` and `body` target bytes one Lane 1 detector scanned.
    pub(crate) const fn count_lane1_scanned(&mut self, header: u64, body: u64) {
        self.lane1.scanned.0 = self.lane1.scanned.0.saturating_add(header);
        self.lane1.scanned.1 = self.lane1.scanned.1.saturating_add(body);
    }

    /// Keep this body window's structured members for the Lane 1 collection
    /// (B53 D8): `rendered` is `None` when the window brought none.
    pub(crate) fn set_lane1_members(&mut self, route: BodyRoute, rendered: Option<String>) {
        self.lane1.members = Lane1Members::Fed(rendered.map(|rendered| (route, rendered)));
    }

    /// Take the current window's structured members, leaving
    /// [`Lane1Members::NotFed`] for the next evaluation.
    pub(crate) fn take_lane1_members(&mut self) -> Lane1Members {
        mem::take(&mut self.lane1.members)
    }

    /// The request's body accounting (B58), counted by the engine once per
    /// body window.
    pub(crate) const fn body_account_mut(&mut self) -> &mut BodyAccount {
        &mut self.body
    }

    /// Take the current body window's Lane 1 admission, and how its raw
    /// bytes are read as text, leaving none for the next evaluation. `None`
    /// when the engine set none: the caller then applies the whole-body
    /// rule.
    pub(crate) const fn take_body_admission(&mut self) -> Option<(BodyAdmission, RawText)> {
        self.body.take_admission()
    }

    /// The request's Lane 1 deadline with its allowance for the body bytes
    /// admitted so far (B58): `deadline` plus `per_mib` for every MiB, in
    /// proportion. A zero `deadline` stays zero, so `deadline_ms = 0` keeps
    /// switching the deadline off.
    #[must_use]
    pub fn lane1_allowance(&self, deadline: Duration, per_mib: Duration) -> Duration {
        if deadline.is_zero() {
            return Duration::ZERO;
        }
        let extra = per_mib.as_nanos().saturating_mul(u128::from(self.body.admitted())) / u128::from(MIB);
        deadline.saturating_add(Duration::from_nanos(u64::try_from(extra).unwrap_or(u64::MAX)))
    }

    /// **Test only.** Body bytes Lane 1 admitted on this request (B58): what
    /// [`Self::lane1_allowance`] is computed from.
    #[doc(hidden)]
    #[must_use]
    pub const fn lane1_admitted_body_bytes(&self) -> u64 {
        self.body.admitted()
    }

    /// **Test only.** Header-scope and body target bytes the Lane 1
    /// detectors scanned on this request, summed over the detectors (B53
    /// T4.1). A deterministic work counter: it does not depend on the clock.
    #[doc(hidden)]
    #[must_use]
    pub const fn lane1_scanned_bytes(&self) -> (u64, u64) {
        self.lane1.scanned
    }

    #[must_use]
    pub const fn budget(&self) -> &Budget {
        &self.budget
    }

    /// Whether the budget has been exhausted at any point this request.
    #[must_use]
    pub const fn is_degraded(&self) -> bool {
        self.degraded
    }

    /// Force the degraded flag (e.g. a soft time-deadline breach at the detector
    /// layer). Idempotent.
    ///
    /// Not counted here. Its two callers know more than this function does —
    /// the Lane 1 body budget attributes its skip to `lane1_body`, and the
    /// detector layer attributes its own input caps to `detector_limit` — and a
    /// counter here would double-count both under a label meaning "something".
    pub const fn mark_degraded(&mut self) {
        self.degraded = true;
    }

    /// Record that `max_views_per_field` cost this request a view it had already
    /// produced (or a decode round it had already proved distinct).
    ///
    /// The two view-shaped caps live in the preprocessor's own loops rather than
    /// behind a `try_take_*`, so until this existed they narrowed what the lane
    /// looked at without setting `degraded` and without a counter — the exact
    /// shape of miss the rest of this module exists to make visible. They are
    /// deliberately **not** folded into a `try_take_view` counter: the cap is
    /// per *field* while this state is per *request*, and the preprocessor is
    /// the only place that knows which field it is on.
    ///
    /// The bar for calling this is the same one the `try_take_*` methods above
    /// hold themselves to: **work the budget refused**. A refused AST parse is
    /// degradation whether or not that parse would have found anything, and a
    /// refused view is no different. What must not be called a miss is a cap
    /// that merely *equals* the demand — a field that produced every view it had
    /// and stopped lost nothing, and marking it would make `degraded` a constant
    /// for any tight budget, which carries the same information as never marking
    /// it at all.
    pub fn record_view_cap_miss(&mut self) {
        metrics::record_budget_event(BudgetEvent::Lane2ViewsPerField);
        self.degraded = true;
    }

    /// Record that `max_tokens_per_view` cut a view's normalised text short with
    /// tokens still unread. Same contract as [`Self::record_view_cap_miss`]: the
    /// caller must have observed the dropped tokens, and must not attribute a
    /// cut made by the whole-view byte ceiling to the token cap.
    pub fn record_token_cap_miss(&mut self) {
        metrics::record_budget_event(BudgetEvent::Lane2TokensPerView);
        self.degraded = true;
    }

    /// Record that `max_decode_rounds` stopped the URL-decode chain while a
    /// further **distinct** decode was still available.
    ///
    /// The last of the view-shaped caps to report, and the one whose silence was
    /// argued for longest: exhausting the rounds leaves the field inspected at
    /// rounds 0..n rather than uninspected, so the loss was described as a weaker
    /// view rather than a missing one. It is a missing one. A payload wrapped in
    /// one more encoding layer than the cap allows produces views that are all
    /// still encoded, every detector scores it zero, and the verdict comes back
    /// claiming a complete inspection. That is the same failure the two caps
    /// above were wired up to stop being able to make.
    ///
    /// Same contract as [`Self::record_view_cap_miss`]: the caller must have
    /// proved the refused round decodes to something new. A field whose encoding
    /// simply runs out inside the cap lost nothing and must not be marked.
    pub fn record_decode_round_miss(&mut self) {
        metrics::record_budget_event(BudgetEvent::Lane2DecodeRounds);
        self.degraded = true;
    }

    #[must_use]
    pub const fn semantic_evaluations(&self) -> u32 {
        self.semantic_evaluations
    }

    /// Stash the JS execution contexts the XSS DOM detector extracted from the
    /// **current view** (P-XSS-2). Called by the DOM detector on every view it
    /// inspects — with the extracted event-handler / `javascript:`-URL bodies, or
    /// an empty vec — so the token detector, which drains this immediately after,
    /// can never read a previous view's contexts.
    pub fn stash_xss_js_contexts(&mut self, contexts: Vec<String>) {
        self.xss_js_contexts = contexts;
    }

    /// Drain the stashed XSS JS contexts, leaving the channel empty (P-XSS-2).
    /// The token detector classifies dangerous JS tokens inside them.
    #[must_use]
    pub fn take_xss_js_contexts(&mut self) -> Vec<String> {
        std::mem::take(&mut self.xss_js_contexts)
    }

    /// Try to admit one more field in the current phase. Returns `false` (and
    /// marks degraded) once `max_fields_per_phase` is reached.
    #[must_use]
    pub fn try_take_field(&mut self) -> bool {
        if self.fields_used >= self.budget.max_fields_per_phase {
            metrics::record_budget_event(BudgetEvent::Lane2FieldsPerPhase);
            self.degraded = true;
            return false;
        }
        self.fields_used += 1;
        true
    }

    /// Admit a single field's raw **input** length against the per-field cap
    /// (plan §12.2, codex A-2). This is checked on a borrowed view **before**
    /// any clone / decode / normalise allocation, so an oversized field is
    /// rejected without doing the work. Non-cumulative: it bounds one field's
    /// size, not the request total. Marks degraded and returns `false` when the
    /// field exceeds `max_field_input_bytes`.
    ///
    /// In the header scope the cap is `max_header_field_input_bytes` when that
    /// is lower (audit V1, CS-01); a refusal there is counted on the same
    /// `field_input_bytes` label.
    #[must_use]
    pub fn try_admit_field_input(&mut self, n: usize) -> bool {
        if n > self.budget.field_input_cap(self.scope) {
            metrics::record_budget_event(BudgetEvent::Lane2FieldInputBytes);
            self.degraded = true;
            return false;
        }
        true
    }

    /// Try to admit one more AST parse attempt for this request. The header
    /// scope may use at most `max_header_ast_attempts` of them.
    #[must_use]
    pub fn try_take_ast_attempt(&mut self) -> bool {
        if self.ast_attempts_used >= self.budget.ast_attempt_cap(self.scope) {
            metrics::record_budget_event(BudgetEvent::Lane2AstAttempts);
            self.degraded = true;
            return false;
        }
        self.ast_attempts_used += 1;
        true
    }

    /// Try to reserve `n` bytes against the total AST input budget.
    #[must_use]
    pub fn try_take_ast_input_bytes(&mut self, n: usize) -> bool {
        match self.ast_input_bytes_used.checked_add(n) {
            Some(next) if next <= self.budget.max_ast_input_bytes_total => {
                self.ast_input_bytes_used = next;
                true
            }
            _ => {
                metrics::record_budget_event(BudgetEvent::Lane2AstInputBytes);
                self.degraded = true;
                false
            }
        }
    }

    /// Try to admit one more HTML5 fragment-parse attempt for this request
    /// (XSS DOM detector, P-XSS-1). Mirrors [`Self::try_take_ast_attempt`],
    /// including the header-scope cap (`max_header_html_parse_attempts`).
    #[must_use]
    pub fn try_take_html_parse_attempt(&mut self) -> bool {
        if self.html_parse_attempts_used >= self.budget.html_parse_attempt_cap(self.scope) {
            metrics::record_budget_event(BudgetEvent::Lane2HtmlParseAttempts);
            self.degraded = true;
            return false;
        }
        self.html_parse_attempts_used += 1;
        true
    }

    /// Try to reserve `n` bytes against the total HTML-parse input budget.
    #[must_use]
    pub fn try_take_html_parse_input_bytes(&mut self, n: usize) -> bool {
        match self.html_parse_input_bytes_used.checked_add(n) {
            Some(next) if next <= self.budget.max_html_parse_input_bytes_total => {
                self.html_parse_input_bytes_used = next;
                true
            }
            _ => {
                metrics::record_budget_event(BudgetEvent::Lane2HtmlParseInputBytes);
                self.degraded = true;
                false
            }
        }
    }

    /// Try to reserve `n` bytes against the total preprocessor-output budget.
    #[must_use]
    pub fn try_take_preprocess_bytes(&mut self, n: usize) -> bool {
        match self.preprocess_output_bytes_used.checked_add(n) {
            Some(next) if next <= self.budget.max_preprocess_output_bytes_total => {
                self.preprocess_output_bytes_used = next;
                true
            }
            _ => {
                metrics::record_budget_event(BudgetEvent::Lane2PreprocessOutputBytes);
                self.degraded = true;
                false
            }
        }
    }
}

// ── The CRS body budget (B56) ────────────────────────────────────────────────

/// Body bytes the CRS must have been given on a request before its body
/// budget may refuse it (B56). A request whose CRS has read less is never
/// refused for time, whatever the clock; the time is still charged. Not a
/// configuration key.
pub(crate) const CRS_BODY_FLOOR_BYTES: u64 = 64 * 1024;

/// Rule id of the CRS body budget refusal. The non-numeric suffix gives it no
/// upstream CRS id.
pub(crate) const CRS_BODY_LIMIT_RULE_ID: &str = "CRS-LIMIT-001";

/// 403, like every other refusal of a request the CRS could not clear.
pub(crate) const CRS_BODY_LIMIT_STATUS: u16 = 403;

/// One MiB: the unit of `body_deadline_ms_per_mib`.
const CRS_MIB: u64 = 1024 * 1024;

/// CRS body budget refusals since the process started (requests). Never
/// reset; the throttled WARN prints it.
static CRS_BODY_REFUSALS: AtomicU64 = AtomicU64::new(0);

/// Seconds since [`CRS_BODY_WARN_EPOCH`] at the last refusal WARN, or
/// `u64::MAX` before the first one.
static CRS_BODY_LAST_WARN: AtomicU64 = AtomicU64::new(u64::MAX);

/// Monotonic anchor for the refusal WARN throttle.
static CRS_BODY_WARN_EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

/// How often the refusal WARN may repeat, in seconds: the cadence of the
/// Lane 1 deadline WARN.
const CRS_BODY_WARN_INTERVAL_SECS: u64 = 30;

/// What the CRS body budget is multiplied by at paranoia levels 1 to 4, in
/// tenths (B56).
///
/// A higher level evaluates more rules over the same body, so the same
/// benign body costs more CRS time. Each factor is the CRS CPU time per MiB of
/// text read (the unit [`CrsBodyLimits::allowance`] counts: the body's bytes
/// and the text of its other readings) of
/// the costliest benign body shape at that level over the same at level 1,
/// measured on the performance cores of the reference host by
/// `crates/waf-engine/tests/crs_body_cost_timing.rs` and rounded up to a
/// tenth (`docs/dos-budget.md` §2.3): 2.0, 2.4 and 2.2 at levels 2 to 4 over
/// five runs, and 2.5 at level 3 in a single later run. Levels 3 and 4 take
/// 2.5 for margin against that run-to-run noise, and no level takes less
/// than the one below it, whose every rule it also evaluates. A larger
/// factor never creates a refusal. Fixed in code, not configuration: the
/// keys set the level 1 budget, and these keep its margin at every level.
pub const CRS_BODY_PARANOIA_FACTOR_TENTHS: [u32; 4] = [10, 20, 25, 25];

/// The paranoia factor of a host at paranoia level `level`, in tenths. A
/// level below 1 counts as 1, and one above 4 as 4, which evaluates the same
/// rules.
#[must_use]
pub(crate) fn crs_body_paranoia_factor_tenths(level: u8) -> u32 {
    let index = usize::from(level.clamp(1, 4)).saturating_sub(1);
    CRS_BODY_PARANOIA_FACTOR_TENTHS.get(index).copied().unwrap_or(10)
}

/// The CRS body budget of one host, compiled (B56): the two keys
/// (`[owasp] body_deadline_ms` and `body_deadline_ms_per_mib`) and the
/// host's paranoia factor. The CRS CPU time one request's body may cost is
/// the factor times `base` plus `per_mib` for every MiB of text the CRS was
/// handed: every body window's bytes, and the text of every other reading
/// of them (B61), each reading counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CrsBodyLimits {
    base: Duration,
    per_mib: Duration,
    /// The paranoia level the factor is for, 1 to 4.
    paranoia: u8,
    /// [`crs_body_paranoia_factor_tenths`] of `paranoia`.
    factor_tenths: u32,
}

impl CrsBodyLimits {
    /// The two keys of `cfg`, at paranoia level 1 (factor 1.0).
    #[must_use]
    pub(crate) const fn from_config(cfg: &OwaspConfig) -> Self {
        Self {
            base: Duration::from_millis(cfg.body_deadline_ms),
            per_mib: Duration::from_millis(cfg.body_deadline_ms_per_mib),
            paranoia: 1,
            factor_tenths: 10,
        }
    }

    /// These keys for a host at paranoia level `level`, the level the CRS
    /// evaluates its request at (`defense_config.owasp_paranoia`).
    #[must_use]
    pub(crate) fn at_paranoia(self, level: u8) -> Self {
        Self {
            paranoia: level.clamp(1, 4),
            factor_tenths: crs_body_paranoia_factor_tenths(level),
            ..self
        }
    }

    /// Whether the budget is switched off: either key is `0`.
    #[must_use]
    pub(crate) const fn is_off(self) -> bool {
        self.base.is_zero() || self.per_mib.is_zero()
    }

    /// The budget of a request whose CRS has been handed `text` bytes of
    /// body text: the paranoia factor times `base` plus `per_mib` for every
    /// MiB, in proportion.
    #[must_use]
    pub(crate) fn allowance(self, text: u64) -> Duration {
        let per_mib = self.per_mib.as_nanos().saturating_mul(u128::from(text)) / u128::from(CRS_MIB);
        let level1 = self.base.as_nanos().saturating_add(per_mib);
        let scaled = level1.saturating_mul(u128::from(self.factor_tenths)) / 10;
        Duration::from_nanos(u64::try_from(scaled).unwrap_or(u64::MAX))
    }
}

/// The CRS body budget's per-request accounting (B56), kept in
/// [`ContentInspectionState`] beside the CRS head memo.
#[derive(Debug, Clone)]
pub(crate) struct CrsBudget {
    /// CRS body time already charged to this request, every body window's.
    spent: Duration,
    /// Body bytes the CRS was given on this request, every window's, the
    /// gateway's overlap between windows included, since the CRS reads it
    /// again. The floor ([`CRS_BODY_FLOOR_BYTES`]) counts these.
    bytes: u64,
    /// Body text the CRS was handed on this request (B61): [`Self::bytes`]
    /// plus the text of every other reading of those windows, each reading
    /// counted (a UTF-16 or UTF-32 body or field value transcoded, in one
    /// form or several, and a sniffed body's NUL-stripped mirror). The
    /// allowance counts these.
    text: u64,
    /// Set once the budget has refused the request.
    expired: bool,
}

/// One body window's CRS evaluation under the request's body budget (B56):
/// the deadline hook `OWASPCheck::check_with_body_deadline` checks before the
/// window and before every rule.
///
/// The window is one [`InspectionSegment`] on the inspection clocks: the check
/// reads wall time first and the CPU clock only once the wall time has
/// reached the budget, and only CPU time refuses. [`Self::finish`] charges the
/// segment's CPU time to the request.
pub(crate) struct CrsBodyDeadline<'a> {
    budget: &'a mut CrsBudget,
    limits: CrsBodyLimits,
    segment: InspectionSegment<'a>,
    /// The budget was found reached in this window. Sticky: every later
    /// check in the window answers the same.
    reached: bool,
    /// The evaluation returned the refusal.
    refused: bool,
}

impl<'a> CrsBodyDeadline<'a> {
    /// Start a body window of `window` bytes whose other readings produced
    /// `readings` bytes of text: both are added to the request's counts
    /// first, so the allowance covers this window before any rule reads it,
    /// and the window's segment starts.
    pub(crate) fn start(
        budget: &'a mut CrsBudget,
        limits: CrsBodyLimits,
        wall: &'a Lane2Clock,
        cpu: &'a Lane1CpuClock,
        window: usize,
        readings: u64,
    ) -> Self {
        let window = u64::try_from(window).unwrap_or(u64::MAX);
        budget.bytes = budget.bytes.saturating_add(window);
        budget.text = budget.text.saturating_add(window).saturating_add(readings);
        Self {
            budget,
            limits,
            segment: InspectionSegment::start(wall, cpu),
            reached: false,
            refused: false,
        }
    }

    /// Whether the request's CRS body time, this window's on top of what
    /// earlier windows charged, has reached the budget for the text handed
    /// over so far. Never before [`CRS_BODY_FLOOR_BYTES`] of body bytes,
    /// whatever their readings. Checked on wall time
    /// first, which over any interval is never below the thread's CPU time;
    /// only past the budget on wall time is the CPU clock read, and only CPU
    /// time refuses (wall time when the CPU clock cannot be read).
    pub(crate) fn reached(&mut self) -> bool {
        if self.reached {
            return true;
        }
        if self.budget.bytes < CRS_BODY_FLOOR_BYTES {
            return false;
        }
        let allowance = self.limits.allowance(self.budget.text);
        if self.budget.spent.saturating_add(self.segment.wall_elapsed()) < allowance
            || self.budget.spent.saturating_add(self.segment.elapsed()) < allowance
        {
            return false;
        }
        self.reached = true;
        true
    }

    /// Whether [`Self::reached`] found the budget reached in this window.
    pub(crate) const fn is_reached(&self) -> bool {
        self.reached
    }

    /// The `CRS-LIMIT-001` refusal, when the budget was reached in this
    /// window: the evaluation stopped before its verdict was settled and must
    /// not allow the request. `None` otherwise.
    pub(crate) fn refusal(&mut self) -> Option<DetectionResult> {
        if !self.reached {
            return None;
        }
        self.refused = true;
        let allowance = self.limits.allowance(self.budget.text);
        let spent = self.budget.spent.saturating_add(self.segment.elapsed());
        let milli_mib = u128::from(self.budget.bytes).saturating_mul(1000) / u128::from(CRS_MIB);
        let text_milli_mib = u128::from(self.budget.text).saturating_mul(1000) / u128::from(CRS_MIB);
        Some(DetectionResult {
            rule_id: Some(CRS_BODY_LIMIT_RULE_ID.to_string()),
            rule_name: "CRS inspection limit: body time exceeded".to_string(),
            phase: Phase::Owasp,
            detail: format!(
                "owasp.body_deadline_ms + body_deadline_ms_per_mib: {spent} ms of CRS body time reached the \
                 {allowance} ms budget (({base} ms + {per_mib} ms/MiB) x {whole}.{tenth} at paranoia level \
                 {level}) after {mib}.{frac:03} MiB of body inspected, {text_mib}.{text_frac:03} MiB of text read",
                spent = spent.as_millis(),
                allowance = allowance.as_millis(),
                base = self.limits.base.as_millis(),
                per_mib = self.limits.per_mib.as_millis(),
                whole = self.limits.factor_tenths / 10,
                tenth = self.limits.factor_tenths % 10,
                level = self.limits.paranoia,
                mib = milli_mib / 1000,
                frac = milli_mib % 1000,
                text_mib = text_milli_mib / 1000,
                text_frac = text_milli_mib % 1000,
            ),
        })
    }

    /// End the window: charge its time to the request. Returns whether the
    /// evaluation returned the refusal.
    pub(crate) fn finish(self) -> bool {
        self.budget.spent = self.budget.spent.saturating_add(self.segment.elapsed());
        self.refused
    }
}

impl ContentInspectionState {
    /// The request's CRS head memo and CRS body budget, for one evaluation
    /// that needs both (B56).
    pub(crate) const fn crs_mut(&mut self) -> (&mut CrsHeadMemo, &mut CrsBudget) {
        (&mut self.crs_head, &mut self.crs_budget)
    }

    /// Record that the CRS body budget refused the request: it is degraded,
    /// and every later window skips the CRS instead of refusing again (only
    /// a `log_only` host gets that far). Returns `true` the first time only,
    /// so the refusal is counted once per request.
    pub(crate) const fn expire_crs_body_budget(&mut self) -> bool {
        self.degraded = true;
        let first = !self.crs_budget.expired;
        self.crs_budget.expired = true;
        first
    }

    /// Whether the CRS body budget refused this request.
    #[must_use]
    pub const fn crs_body_budget_expired(&self) -> bool {
        self.crs_budget.expired
    }

    /// Whether the engine's charset floor has decided this request (B61).
    pub(crate) const fn charset_floor_decided(&self) -> bool {
        self.charset_floor.decided
    }

    /// Record that the charset floor decided this request, so it is refused,
    /// logged and counted once.
    pub(crate) const fn decide_charset_floor(&mut self) {
        self.charset_floor.decided = true;
    }

    /// Keep what the multipart scanner made of one window for the charset
    /// floor of a host without the CRS (B61 I6): the first strict error it
    /// handed over, which the floor may take in a later window (an earlier
    /// detector of a `log_only` host decided the window that found it), and
    /// whether the window ended before any part opened.
    pub(crate) const fn hold_multipart(&mut self, window: &MultipartWindow) {
        if self.charset_floor.strict.is_none() {
            self.charset_floor.strict = window.strict;
        }
        self.charset_floor.partless = window.partless;
    }

    /// The multipart envelope held for the charset floor, its strict error
    /// taken.
    pub(crate) const fn take_multipart_scan(&mut self) -> EnvelopeScan {
        EnvelopeScan::Read {
            strict: self.charset_floor.strict.take(),
            partless: self.charset_floor.partless,
        }
    }

    /// The boundary error of the `multipart/*` `Content-Type`
    /// `content_type`, read once per request: [`multipart::boundary`] counts
    /// an over-long boundary each time it reads one.
    pub(crate) fn charset_floor_boundary_error(&mut self, content_type: &str) -> Option<StrictError> {
        if matches!(self.charset_floor.boundary, FloorBoundary::Unread) {
            self.charset_floor.boundary = match multipart::boundary(content_type) {
                Boundary::Strict(error) => FloorBoundary::Refused(error),
                Boundary::NotMultipart | Boundary::Declared(_) => FloorBoundary::Sound,
            };
        }
        match self.charset_floor.boundary {
            FloorBoundary::Refused(error) => Some(error),
            FloorBoundary::Unread | FloorBoundary::Sound => None,
        }
    }

    /// CRS body time charged to this request so far (B56).
    #[must_use]
    pub const fn crs_body_spent(&self) -> Duration {
        self.crs_budget.spent
    }

    /// **Test only.** Body bytes the CRS was given on this request, the
    /// budget's floor counts (B56).
    #[doc(hidden)]
    #[must_use]
    pub const fn crs_body_bytes(&self) -> u64 {
        self.crs_budget.bytes
    }

    /// **Test only.** Body text the CRS was handed on this request, its
    /// bytes and the text of their other readings: what the budget's per-MiB
    /// allowance is computed from (B61).
    #[doc(hidden)]
    #[must_use]
    pub const fn crs_body_text(&self) -> u64 {
        self.crs_budget.text
    }
}

/// Count a CRS body budget refusal and say so, at most once per
/// [`CRS_BODY_WARN_INTERVAL_SECS`] (B56). Host and path only, no values.
pub(crate) fn warn_crs_body_deadline(ctx: &RequestCtx, limits: CrsBodyLimits) {
    metrics::record_budget_event(BudgetEvent::CrsBodyDeadline);
    let refused = CRS_BODY_REFUSALS.fetch_add(1, Ordering::Relaxed).saturating_add(1);
    let now = CRS_BODY_WARN_EPOCH.elapsed().as_secs();
    let last = CRS_BODY_LAST_WARN.load(Ordering::Relaxed);
    if last != u64::MAX && now.saturating_sub(last) < CRS_BODY_WARN_INTERVAL_SECS {
        return;
    }
    if CRS_BODY_LAST_WARN
        .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    tracing::warn!(
        refused_requests = refused,
        body_deadline_ms = limits.base.as_millis(),
        body_deadline_ms_per_mib = limits.per_mib.as_millis(),
        paranoia_level = limits.paranoia,
        paranoia_factor_tenths = limits.factor_tenths,
        host = %ctx.host,
        path = %ctx.path,
        "CRS body budget reached (owasp.body_deadline_ms + body_deadline_ms_per_mib): the OWASP CRS rules \
         could not finish this request's body within its CPU budget, so it was refused with 403 \
         (CRS-LIMIT-001), or logged in a log_only host, where the CRS stops for the rest of the request. \
         See docs/dos-budget.md §2.3."
    );
}

/// What a configuration load says about the CRS body budget (B56): that it
/// is off, or that it charges wall time on this host.
#[must_use]
pub(crate) fn crs_body_load_warnings(limits: CrsBodyLimits, cpu: &Lane1CpuClock) -> Option<&'static str> {
    if limits.is_off() {
        return Some(
            "CRS body budget DISABLED (owasp.body_deadline_ms or body_deadline_ms_per_mib = 0): nothing bounds \
             the CPU time the OWASP CRS rules spend on one request's body. See docs/dos-budget.md §2.3.",
        );
    }
    cpu.is_wall().then_some(
        "CRS body budget on WALL time (owasp.body_deadline_ms): this host's thread CPU clock cannot be read, \
         so time a request waits for a core or is throttled by a CPU quota counts too, and a loaded host can \
         refuse legitimate requests with 403 (CRS-LIMIT-001). See docs/dos-budget.md §2.3.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tiny_budget() -> Budget {
        Budget {
            max_fields_per_phase: 2,
            max_views_per_field: 2,
            max_ast_attempts_per_request: 1,
            max_ast_input_bytes_total: 8,
            max_html_parse_attempts_per_request: 1,
            max_html_parse_input_bytes_total: 8,
            max_tokens_per_view: 4,
            max_preprocess_output_bytes_total: 8,
            max_field_input_bytes: 8,
            max_decode_rounds: 2,
            max_header_field_input_bytes: 4,
            max_header_ast_attempts: 1,
            max_header_html_parse_attempts: 1,
            lane2_deadline: Duration::from_millis(5),
            lane2_header_deadline: Duration::from_millis(2),
            lane1_deadline: Duration::from_millis(50),
        }
    }

    #[test]
    fn field_budget_caps_and_degrades() {
        let mut st = ContentInspectionState::new(tiny_budget());
        assert!(st.try_take_field());
        assert!(st.try_take_field());
        assert!(!st.try_take_field(), "third field must be rejected");
        assert!(st.is_degraded());
    }

    #[test]
    fn field_counter_resets_per_phase_but_degraded_persists() {
        let mut st = ContentInspectionState::new(tiny_budget());
        assert!(st.try_take_field());
        assert!(st.try_take_field());
        assert!(!st.try_take_field());
        assert!(st.is_degraded());
        st.begin_phase();
        // Fields free again in the new phase...
        assert!(st.try_take_field());
        // ...but the request-level degraded flag stays set (honest miss window).
        assert!(st.is_degraded());
    }

    #[test]
    fn byte_budgets_reject_overflow() {
        let mut st = ContentInspectionState::new(tiny_budget());
        assert!(st.try_take_preprocess_bytes(8));
        assert!(!st.try_take_preprocess_bytes(1));
        assert!(st.is_degraded());
    }

    #[test]
    fn field_input_cap_rejects_oversized_field_and_degrades() {
        let mut st = ContentInspectionState::new(tiny_budget());
        // 8-byte cap: an 8-byte field is admitted, a 9-byte one is rejected
        // (before any allocation) and marks the request degraded.
        assert!(st.try_admit_field_input(8));
        assert!(!st.is_degraded());
        assert!(
            !st.try_admit_field_input(9),
            "field over the per-field cap must be rejected"
        );
        assert!(st.is_degraded());
    }

    #[test]
    fn ast_attempt_budget_caps() {
        let mut st = ContentInspectionState::new(tiny_budget());
        assert!(st.try_take_ast_attempt());
        assert!(!st.try_take_ast_attempt());
    }

    #[test]
    fn default_budget_matches_config_defaults() {
        let b = Budget::default();
        assert_eq!(b.max_fields_per_phase, 64);
        assert_eq!(b.max_ast_attempts_per_request, 6);
        assert_eq!(b.max_decode_rounds, 3);
        assert_eq!(b.max_header_field_input_bytes, 8 * 1024);
        assert_eq!(b.max_header_ast_attempts, 3);
        assert_eq!(b.max_header_html_parse_attempts, 3);
        assert_eq!(b.lane2_deadline, Duration::from_millis(5));
        assert_eq!(b.lane2_header_deadline, Duration::from_millis(2));
    }

    /// Audit V1, CS-01: the header scope admits smaller fields than the body,
    /// and refuses one over its cap exactly like an oversized body field.
    #[test]
    fn header_scope_uses_the_lower_field_cap() {
        let mut st = ContentInspectionState::new(tiny_budget());
        st.begin_scope(InspectionScope::Header);
        assert!(st.try_admit_field_input(4));
        assert!(!st.is_degraded());
        assert!(!st.try_admit_field_input(5), "over the 4-byte header cap");
        assert!(st.is_degraded());

        let mut st = ContentInspectionState::new(tiny_budget());
        st.begin_scope(InspectionScope::Body);
        assert!(st.try_admit_field_input(8), "the body keeps the request-wide cap");
        assert!(!st.try_admit_field_input(9));

        // A header cap above the request-wide one cannot raise it.
        let mut st = ContentInspectionState::new(Budget {
            max_header_field_input_bytes: 64,
            ..tiny_budget()
        });
        st.begin_scope(InspectionScope::Header);
        assert!(st.try_admit_field_input(8));
        assert!(!st.try_admit_field_input(9));
    }

    /// The header phase may use only its share of the request's AST and HTML
    /// parse attempts; the body phase keeps the rest.
    #[test]
    fn header_scope_takes_only_its_share_of_the_attempts() {
        let budget = Budget {
            max_ast_attempts_per_request: 3,
            max_header_ast_attempts: 1,
            max_html_parse_attempts_per_request: 3,
            max_header_html_parse_attempts: 2,
            ..tiny_budget()
        };
        let mut st = ContentInspectionState::new(budget);
        st.begin_scope(InspectionScope::Header);
        assert!(st.try_take_ast_attempt());
        assert!(!st.try_take_ast_attempt(), "the header share of AST attempts is 1");
        assert!(st.try_take_html_parse_attempt());
        assert!(st.try_take_html_parse_attempt());
        assert!(
            !st.try_take_html_parse_attempt(),
            "the header share of HTML parses is 2"
        );
        assert!(st.is_degraded());

        st.begin_scope(InspectionScope::Body);
        assert!(st.try_take_ast_attempt());
        assert!(st.try_take_ast_attempt());
        assert!(!st.try_take_ast_attempt(), "the request total is 3");
        assert!(st.try_take_html_parse_attempt());
        assert!(!st.try_take_html_parse_attempt(), "the request total is 3");
    }

    /// The Lane 2 deadline is summed over the request's phases, and its
    /// expiry degrades the request and reports itself once.
    #[test]
    fn lane2_deadline_is_per_request_and_expires_once() {
        let mut st = ContentInspectionState::new(tiny_budget());
        assert!(!st.lane2_deadline_reached(Duration::from_millis(4)));
        assert!(st.lane2_deadline_reached(Duration::from_millis(5)));
        st.charge_lane2_time(Duration::from_millis(3));
        assert!(!st.lane2_deadline_reached(Duration::from_millis(1)));
        assert!(st.lane2_deadline_reached(Duration::from_millis(2)));
        assert!(!st.lane2_deadline_expired());
        assert!(!st.is_degraded());
        assert!(st.expire_lane2_deadline(), "the first expiry reports");
        assert!(!st.expire_lane2_deadline(), "a second one does not");
        assert!(st.lane2_deadline_expired());
        assert!(st.is_degraded());
    }

    /// B10 review F2: the header scope stops at its slice of the deadline,
    /// and the body scope sees the whole deadline, minus what the header
    /// phase spent.
    #[test]
    fn the_header_scope_stops_at_its_slice_of_the_deadline() {
        let mut st = ContentInspectionState::new(tiny_budget());
        st.begin_scope(InspectionScope::Header);
        assert!(!st.lane2_deadline_reached(Duration::from_millis(1)));
        assert!(st.lane2_deadline_reached(Duration::from_millis(2)), "the 2 ms slice");
        assert!(!st.lane2_request_deadline_reached(Duration::from_millis(2)));
        assert!(st.expire_lane2_header_deadline(), "the first expiry reports");
        assert!(!st.expire_lane2_header_deadline(), "a second one does not");
        assert!(st.lane2_header_deadline_expired() && st.is_degraded());
        assert!(!st.lane2_deadline_expired(), "the request-wide deadline is untouched");
        st.charge_lane2_time(Duration::from_millis(2));

        st.begin_scope(InspectionScope::Body);
        assert!(
            !st.lane2_deadline_reached(Duration::from_millis(2)),
            "the body has 3 ms left"
        );
        assert!(st.lane2_deadline_reached(Duration::from_millis(3)));

        // A slice above the deadline cannot extend the header phase past it.
        let mut st = ContentInspectionState::new(Budget {
            lane2_header_deadline: Duration::from_millis(50),
            ..tiny_budget()
        });
        st.begin_scope(InspectionScope::Header);
        assert!(st.lane2_deadline_reached(Duration::from_millis(5)));
    }

    /// B10 fix round 2 (review R1-2): the header phase is charged at most its
    /// slice, however long one call ran, so the body keeps the rest of the
    /// deadline. The body is charged in full.
    #[test]
    fn the_header_phase_is_charged_at_most_its_slice() {
        let mut st = ContentInspectionState::new(tiny_budget());
        st.begin_scope(InspectionScope::Header);
        assert!(
            !st.lane2_request_deadline_reached(Duration::from_millis(10)),
            "10 ms in the header phase count as its 2 ms slice"
        );
        st.charge_lane2_time(Duration::from_millis(10));
        st.begin_scope(InspectionScope::Body);
        assert!(!st.lane2_deadline_reached(Duration::from_millis(2)), "3 ms are left");
        assert!(st.lane2_deadline_reached(Duration::from_millis(3)));
        st.charge_lane2_time(Duration::from_millis(10));
        assert!(st.lane2_deadline_reached(Duration::ZERO), "the body is charged in full");

        // With the slice switched off (equal to the deadline) the header phase
        // may spend the whole deadline.
        let mut st = ContentInspectionState::new(Budget {
            lane2_header_deadline: Duration::from_millis(5),
            ..tiny_budget()
        });
        st.begin_scope(InspectionScope::Header);
        st.charge_lane2_time(Duration::from_millis(10));
        st.begin_scope(InspectionScope::Body);
        assert!(st.lane2_deadline_reached(Duration::ZERO));
    }

    /// B10 fix round 3 (round-2 review P3): the header slice caps the header
    /// scope's charges together, not each charge. Two header-scope charges of
    /// one and a half slices each are charged one slice in all.
    #[test]
    fn the_header_phase_is_charged_at_most_its_slice_across_calls() {
        let mut st = ContentInspectionState::new(tiny_budget());
        let slice = st.budget().lane2_deadline_in(InspectionScope::Header);
        assert_eq!(slice, Duration::from_millis(2), "the tiny budget's slice");
        st.begin_scope(InspectionScope::Header);
        st.charge_lane2_time(slice * 3 / 2);
        assert!(
            !st.lane2_request_deadline_reached(slice * 3 / 2),
            "the rest of the slice is all a second header call can be charged"
        );
        st.charge_lane2_time(slice * 3 / 2);
        assert_eq!(st.lane2_spent, slice, "two header charges of 1.5 slices are one slice");
        st.begin_scope(InspectionScope::Body);
        assert!(!st.lane2_deadline_reached(Duration::from_millis(2)), "3 ms are left");
        assert!(st.lane2_deadline_reached(Duration::from_millis(3)));
        st.charge_lane2_time(Duration::from_millis(1));
        assert_eq!(
            st.lane2_spent,
            slice + Duration::from_millis(1),
            "the body is charged in full"
        );
    }

    /// B53 D5: the Lane 1 deadline is per request, switched off by zero,
    /// never reached below the scanned-bytes floor (R.4a INIT-3), and its
    /// expiry is reported once and degrades the request.
    #[test]
    fn lane1_deadline_is_per_request_and_expires_once() {
        let deadline = tiny_budget().lane1_deadline;
        let mut st = ContentInspectionState::new(tiny_budget());
        st.count_lane1_scanned(LANE1_DEADLINE_FLOOR_BYTES - 1, 0);
        assert!(
            !st.lane1_deadline_reached(deadline, Duration::from_secs(3600)),
            "never below the scanned-bytes floor"
        );
        st.count_lane1_scanned(0, 1);
        assert!(!st.lane1_deadline_reached(deadline, Duration::from_millis(49)));
        assert!(st.lane1_deadline_reached(deadline, Duration::from_millis(50)));
        st.charge_lane1_time(Duration::from_millis(30));
        assert!(!st.lane1_deadline_reached(deadline, Duration::from_millis(19)));
        assert!(st.lane1_deadline_reached(deadline, Duration::from_millis(20)));
        assert!(!st.lane1_deadline_expired() && !st.is_degraded());
        assert!(st.expire_lane1_deadline(), "the first expiry reports");
        assert!(!st.expire_lane1_deadline(), "a second one does not");
        assert!(st.lane1_deadline_expired() && st.is_degraded());

        let mut off = ContentInspectionState::new(tiny_budget());
        off.charge_lane1_time(Duration::from_secs(3600));
        off.count_lane1_scanned(LANE1_DEADLINE_FLOOR_BYTES, LANE1_DEADLINE_FLOOR_BYTES);
        assert!(
            !off.lane1_deadline_reached(Duration::ZERO, Duration::from_secs(3600)),
            "0 switches it off"
        );
    }

    /// B53 D3/T4.1: the header mark and the scanned-bytes counter start
    /// empty and record what they are given.
    #[test]
    fn lane1_header_mark_and_scan_counter() {
        let mut st = ContentInspectionState::new(tiny_budget());
        assert_eq!(st.lane1_header_mark(), Lane1HeaderMark::NotScanned);
        assert_eq!(st.lane1_scanned_bytes(), (0, 0));
        st.set_lane1_header_mark(Lane1HeaderMark::Clean(7));
        st.count_lane1_scanned(10, 3);
        st.count_lane1_scanned(5, 0);
        assert_eq!(st.lane1_header_mark(), Lane1HeaderMark::Clean(7));
        assert_eq!(st.lane1_scanned_bytes(), (15, 3));
    }

    /// B10 review F5: a header cap above its request-wide cap changes
    /// nothing, and is reported rather than clamped in silence.
    #[test]
    fn header_caps_above_their_request_wide_caps_are_reported() {
        assert_eq!(Budget::default().ineffective_header_caps(), Vec::new());
        let budget = Budget {
            max_header_field_input_bytes: 65_536,
            max_header_ast_attempts: 99,
            ..Budget::default()
        };
        assert_eq!(
            budget.ineffective_header_caps(),
            vec![
                ("max_header_field_input_bytes", 65_536, "max_field_input_bytes", 16_384),
                ("max_header_ast_attempts", 99, "max_ast_attempts_per_request", 6),
            ]
        );
        // Equal is not "above": the cap is redundant but says what it means.
        let equal = Budget {
            max_header_html_parse_attempts: 6,
            ..Budget::default()
        };
        assert_eq!(equal.ineffective_header_caps(), Vec::new());
    }
}

#[cfg(test)]
mod crs_body_budget_tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use bytes::Bytes;
    use waf_common::HostConfig;

    use super::*;
    use crate::checks::OWASPCheck;
    use crate::engine::BodyWindow;

    const KIB: usize = 1024;

    /// 100 ms + 2000 ms/MiB: 225 ms at 64 KiB.
    fn limits() -> CrsBodyLimits {
        CrsBodyLimits::from_config(&OwaspConfig {
            body_deadline_ms: 100,
            body_deadline_ms_per_mib: 2000,
            ..OwaspConfig::default()
        })
    }

    fn budget() -> CrsBudget {
        CrsBudget {
            spent: Duration::ZERO,
            bytes: 0,
            text: 0,
            expired: false,
        }
    }

    /// A wall clock `step` further on at every read, and a CPU clock reading
    /// the same time without moving it; the counter is the wall reads.
    fn stepping(step: Duration) -> (Lane2Clock, Lane1CpuClock, Arc<AtomicU64>) {
        let nanos = Arc::new(AtomicU64::new(0));
        let reads = Arc::new(AtomicU64::new(0));
        let base = Instant::now();
        let step = u64::try_from(step.as_nanos()).unwrap_or(u64::MAX);
        let (wall_nanos, wall_reads) = (Arc::clone(&nanos), Arc::clone(&reads));
        let wall = Lane2Clock::from_fn(move || {
            wall_reads.fetch_add(1, Ordering::SeqCst);
            base + Duration::from_nanos(wall_nanos.fetch_add(step, Ordering::SeqCst).saturating_add(step))
        });
        let cpu = Lane1CpuClock::from_fn(move || Duration::from_nanos(nanos.load(Ordering::SeqCst)));
        (wall, cpu, reads)
    }

    #[test]
    fn the_allowance_is_the_base_plus_the_rate_per_mib() {
        let limits = limits();
        assert_eq!(limits.allowance(0), Duration::from_millis(100));
        assert_eq!(limits.allowance(64 * 1024), Duration::from_millis(225));
        assert_eq!(limits.allowance(1024 * 1024), Duration::from_millis(2100));
        assert!(
            limits.allowance(u64::MAX) > Duration::from_secs(1 << 33),
            "saturates, never wraps"
        );
        assert!(!limits.is_off());
        for (base, per_mib) in [(0, 2000), (100, 0), (0, 0)] {
            let cfg = OwaspConfig {
                body_deadline_ms: base,
                body_deadline_ms_per_mib: per_mib,
                ..OwaspConfig::default()
            };
            assert!(CrsBodyLimits::from_config(&cfg).is_off(), "{base}/{per_mib}");
        }
    }

    /// The budget of a host is its paranoia factor times the level 1 budget,
    /// base and rate alike; a level outside 1 to 4 takes the nearest factor.
    #[test]
    fn the_paranoia_factor_scales_the_whole_budget() {
        assert_eq!(CRS_BODY_PARANOIA_FACTOR_TENTHS, [10, 20, 25, 25]);
        let mut previous = 10;
        for tenths in CRS_BODY_PARANOIA_FACTOR_TENTHS {
            assert!(tenths >= previous, "a higher level never gets a smaller budget");
            previous = tenths;
        }
        for (level, tenths) in [(0, 10), (1, 10), (2, 20), (3, 25), (4, 25), (5, 25), (u8::MAX, 25)] {
            assert_eq!(crs_body_paranoia_factor_tenths(level), tenths, "level {level}");
        }
        let limits = limits();
        assert_eq!(limits.at_paranoia(1), limits, "the keys are the level 1 budget");
        for level in 0..=5 {
            let tenths = crs_body_paranoia_factor_tenths(level);
            for bytes in [0, 64 * 1024, 1024 * 1024, 10 * 1024 * 1024] {
                assert_eq!(
                    limits.at_paranoia(level).allowance(bytes),
                    limits.allowance(bytes) * tenths / 10,
                    "level {level}, {bytes} bytes"
                );
            }
        }
        assert_eq!(limits.at_paranoia(2).allowance(64 * 1024), Duration::from_millis(450));
        assert_eq!(
            limits.at_paranoia(4).allowance(1024 * 1024),
            Duration::from_millis(5250)
        );
        assert!(
            limits.at_paranoia(4).allowance(u64::MAX) > Duration::from_secs(1 << 33),
            "saturates"
        );
    }

    /// Below the floor nothing is refused, however far over the budget, and
    /// the time is charged; the window that reaches the floor is refused at
    /// its first check.
    #[test]
    fn below_the_floor_the_time_is_charged_and_nothing_refuses() {
        let (wall, cpu, _) = stepping(Duration::from_secs(1));
        let mut budget = budget();
        let mut deadline = CrsBodyDeadline::start(&mut budget, limits(), &wall, &cpu, 60 * KIB, 0);
        assert!(!deadline.reached());
        assert!(!deadline.reached(), "however many checks");
        assert!(deadline.refusal().is_none());
        assert!(!deadline.finish());
        assert_eq!(budget.bytes, 60 * 1024);
        assert!(budget.spent >= Duration::from_secs(1), "charged: {:?}", budget.spent);

        let mut deadline = CrsBodyDeadline::start(&mut budget, limits(), &wall, &cpu, 4 * KIB, 0);
        assert!(deadline.reached(), "64 KiB in, 1 s spent against 225 ms");
        assert!(deadline.is_reached());
        let refusal = deadline.refusal().expect("reached");
        assert!(deadline.finish(), "the refusal was returned");
        assert_eq!(refusal.rule_id.as_deref(), Some(CRS_BODY_LIMIT_RULE_ID));
        assert_eq!(refusal.phase, Phase::Owasp);
        assert!(
            refusal
                .detail
                .contains("owasp.body_deadline_ms + body_deadline_ms_per_mib")
                && refusal
                    .detail
                    .contains("225 ms budget ((100 ms + 2000 ms/MiB) x 1.0 at paranoia level 1)")
                && refusal
                    .detail
                    .contains("after 0.062 MiB of body inspected, 0.062 MiB of text read"),
            "{}",
            refusal.detail
        );
    }

    /// The allowance counts the text the CRS was handed, a window's bytes
    /// and the text of their other readings (B61), and the floor the body
    /// bytes alone: readings never bring a small body under the budget, and
    /// past the floor they widen it in proportion.
    #[test]
    fn the_allowance_counts_the_text_read_and_the_floor_the_body_bytes() {
        let (wall, cpu, _) = stepping(Duration::from_secs(1));
        let mut budget = budget();
        // 32 KiB of body read twice more: 96 KiB of text, under the floor.
        let mut deadline = CrsBodyDeadline::start(&mut budget, limits(), &wall, &cpu, 32 * KIB, 64 * 1024);
        for _ in 0..10 {
            assert!(!deadline.reached(), "under 64 KiB of body, whatever its text");
        }
        assert!(!deadline.finish());
        assert_eq!((budget.bytes, budget.text), (32 * 1024, 96 * 1024));
        assert!(budget.spent >= Duration::from_secs(1), "charged: {:?}", budget.spent);

        // 64 KiB of body, 160 KiB of text: 412.5 ms where the bytes alone
        // would allow 225 ms; over 1 s spent already, so refused at once.
        let mut deadline = CrsBodyDeadline::start(&mut budget, limits(), &wall, &cpu, 32 * KIB, 32 * 1024);
        assert!(deadline.reached());
        let refusal = deadline.refusal().expect("reached");
        assert!(deadline.finish());
        assert!(
            refusal
                .detail
                .contains("the 412 ms budget ((100 ms + 2000 ms/MiB) x 1.0 at paranoia level 1)")
                && refusal
                    .detail
                    .contains("after 0.062 MiB of body inspected, 0.156 MiB of text read"),
            "{}",
            refusal.detail
        );

        // A fresh request of one such window: 300 ms is past what its bytes
        // allow and inside what its text allows.
        let (wall, cpu, _) = stepping(Duration::from_millis(100));
        let mut fresh = self::budget();
        let mut deadline = CrsBodyDeadline::start(&mut fresh, limits(), &wall, &cpu, 64 * KIB, 96 * 1024);
        for spent in [100, 200, 300, 400] {
            assert!(!deadline.reached(), "{spent} ms against 412.5 ms");
        }
        assert!(deadline.reached(), "500 ms against 412.5 ms");
        assert_eq!(limits().allowance(64 * 1024), Duration::from_millis(225));
        assert_eq!(limits().allowance(160 * 1024), Duration::from_micros(412_500));
    }

    /// The check reads wall time first and the CPU clock only past the budget
    /// on it; only CPU time refuses, so time a thread spends waiting does not.
    #[test]
    fn wall_time_is_read_first_and_only_cpu_time_refuses() {
        let cpu_reads = Arc::new(AtomicU64::new(0));
        let counted = Arc::clone(&cpu_reads);
        let cpu = Lane1CpuClock::from_fn(move || {
            counted.fetch_add(1, Ordering::SeqCst);
            Duration::from_millis(1)
        });
        let (wall, _, _) = stepping(Duration::from_millis(50));
        let mut budget = budget();
        let mut deadline = CrsBodyDeadline::start(&mut budget, limits(), &wall, &cpu, 64 * KIB, 0);
        let after_start = cpu_reads.load(Ordering::SeqCst);
        // 50, 100, 150 and 200 ms of wall time: under 225 ms, no CPU read.
        for _ in 0..4 {
            assert!(!deadline.reached());
        }
        assert_eq!(
            cpu_reads.load(Ordering::SeqCst),
            after_start,
            "the CPU clock is not read"
        );
        // Past the budget on wall time; the thread ran for no CPU time.
        for _ in 0..4 {
            assert!(!deadline.reached(), "waiting is not charged");
        }
        assert!(
            cpu_reads.load(Ordering::SeqCst) > after_start,
            "the CPU clock is read past it"
        );
        assert!(!deadline.finish(), "not refused");
        assert_eq!(budget.spent, Duration::ZERO, "no CPU time ran");
    }

    /// Where the thread CPU clock cannot be read, wall time is charged, which
    /// refuses earlier, never later.
    #[test]
    fn wall_mode_charges_wall_time() {
        let (wall, _, _) = stepping(Duration::from_millis(100));
        let cpu = Lane1CpuClock::wall();
        let mut budget = budget();
        let mut deadline = CrsBodyDeadline::start(&mut budget, limits(), &wall, &cpu, 64 * KIB, 0);
        assert!(!deadline.reached(), "100 ms");
        assert!(!deadline.reached(), "200 ms");
        assert!(deadline.reached(), "300 ms against 225 ms");
    }

    #[test]
    fn a_refusal_expires_the_budget_once_and_degrades() {
        let mut state = ContentInspectionState::default();
        assert!(!state.crs_body_budget_expired());
        assert!(state.expire_crs_body_budget());
        assert!(!state.expire_crs_body_budget(), "counted once per request");
        assert!(state.crs_body_budget_expired());
        assert!(state.is_degraded());
        let (_, budget) = state.crs_mut();
        budget.spent = Duration::from_millis(7);
        budget.bytes = 9;
        budget.text = 27;
        assert_eq!(
            (state.crs_body_spent(), state.crs_body_bytes(), state.crs_body_text()),
            (Duration::from_millis(7), 9, 27)
        );
    }

    #[test]
    fn the_load_says_when_the_budget_is_off_or_on_wall_time() {
        assert_eq!(crs_body_load_warnings(limits(), &Lane1CpuClock::thread()), None);
        let wall = crs_body_load_warnings(limits(), &Lane1CpuClock::wall()).expect("wall mode");
        assert!(wall.contains("WALL time") && wall.contains("CRS-LIMIT-001"), "{wall}");
        let off = OwaspConfig {
            body_deadline_ms_per_mib: 0,
            ..OwaspConfig::default()
        };
        let off = crs_body_load_warnings(CrsBodyLimits::from_config(&off), &Lane1CpuClock::thread()).expect("off");
        assert!(off.contains("DISABLED"), "{off}");
    }

    /// Two rules over the path, `first` then a critical one: with a clock of
    /// 80 ms a read, the budget of a 64 KiB window (225 ms) passes after the
    /// first rule and before the second.
    fn two_rules(first_severity: &str, first_action: &str) -> OWASPCheck {
        let rule = |id: &str, severity: &str, action: &str| {
            format!(
                "  - id: {id}\n    name: {id}\n    category: probe\n    severity: {severity}\n    paranoia: 1\n    \
                 field: path\n    operator: contains\n    value: \"/\"\n    action: {action}\n"
            )
        };
        let yaml = format!(
            "version: \"1.0\"\nrules:\n{}{}",
            rule("FIRST-001", first_severity, first_action),
            rule("SECOND-001", "critical", "block")
        );
        OWASPCheck::from_yaml(&yaml)
    }

    fn window_ctx() -> RequestCtx {
        RequestCtx {
            req_id: "b56-unit".into(),
            client_ip: std::net::IpAddr::from([192, 0, 2, 1]),
            client_port: 0,
            method: "POST".into(),
            host: "example.com".into(),
            port: 80,
            path: "/upload".into(),
            query: String::new(),
            headers: HashMap::from([("content-type".to_owned(), "text/plain".to_owned())]),
            body_preview: Bytes::from(vec![b'a'; 64 * KIB]),
            content_length: 64 * 1024,
            is_tls: false,
            host_config: Arc::new(HostConfig::default()),
            geo: None,
        }
    }

    /// What one 64 KiB window decides when the budget passes between the
    /// first rule and the second, and whether the refusal was returned.
    fn decide(check: &OWASPCheck) -> (Option<String>, bool) {
        let (wall, cpu, _) = stepping(Duration::from_millis(80));
        let mut budget = budget();
        let mut deadline = CrsBodyDeadline::start(&mut budget, limits(), &wall, &cpu, 64 * KIB, 0);
        let result = check.check_with_body_deadline(
            &window_ctx(),
            None,
            Some(BodyWindow { offset: 0 }),
            None,
            Some(&mut deadline),
        );
        (result.and_then(|r| r.rule_id), deadline.finish())
    }

    /// An evaluation the budget stops is refused unless what it evaluated
    /// already settled the verdict: a score at the threshold or a `deny`
    /// keeps its attribution, a score below it, or no hit at all, is refused.
    #[test]
    fn a_settled_verdict_keeps_its_rule_and_an_unsettled_one_is_refused() {
        let scoring = OwaspConfig::default();
        let first_match = OwaspConfig {
            anomaly_scoring: false,
            ..OwaspConfig::default()
        };
        assert!(HostConfig::default().defense_config.owasp_set);
        for (severity, action, config, expected) in [
            ("critical", "block", &scoring, (Some("FIRST-001"), false)),
            ("warning", "deny", &scoring, (Some("FIRST-001"), false)),
            ("warning", "block", &scoring, (Some(CRS_BODY_LIMIT_RULE_ID), true)),
            ("warning", "log", &scoring, (Some(CRS_BODY_LIMIT_RULE_ID), true)),
            ("warning", "block", &first_match, (Some("FIRST-001"), false)),
            ("warning", "log", &first_match, (Some(CRS_BODY_LIMIT_RULE_ID), true)),
        ] {
            let check = two_rules(severity, action).with_config(config);
            let (rule, refused) = decide(&check);
            assert_eq!(
                (rule.as_deref(), refused),
                expected,
                "{severity} {action}, scoring {}",
                config.anomaly_scoring
            );
        }
        // Without a deadline the same check evaluates both rules.
        let check = two_rules("warning", "block").with_config(&scoring);
        let full = check.check_with_body(&window_ctx(), None, Some(BodyWindow { offset: 0 }), None);
        assert_eq!(full.and_then(|r| r.rule_id).as_deref(), Some("SECOND-001"));
    }
}
