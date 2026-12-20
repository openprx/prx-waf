//! Prometheus metrics: storage, cardinality control and exposition.
//!
//! # Why this is not just `Family<Labels, Counter>`
//!
//! A WAF is the worst possible place to be careless with metric labels. The
//! obvious labels — client IP, rule id, path, user agent — are all unbounded or
//! effectively unbounded, and a label whose value set is chosen by the attacker
//! is a way to make the *monitoring system* the outage. So the label rules are
//! enforced structurally here rather than by review:
//!
//! * every label except `host` is a **compile-time enumeration**. There is no
//!   API in this module that accepts a caller-supplied label string;
//! * `host` is the single dynamic label, and it is bounded by
//!   [`MetricsConfig::max_host_labels`]. The (bounded+1)-th distinct host and
//!   every one after it is folded into a single `__other__` series, so the
//!   series count is a constant of the configuration and not a function of
//!   traffic;
//! * a client never chooses a `host` value. The gateway interns the
//!   configured host a request routed to, and only after it routed; traffic
//!   that matched no route is counted under the fixed `__unrouted__` value,
//!   and a configured name that is not hostname, IP-literal and port syntax is
//!   counted under the fixed `__invalid__` value. Configured hosts are
//!   interned when they are registered, so they hold their slots from the
//!   first scrape.
//!
//! # Why the storage is hand-rolled atomics
//!
//! Recording happens on the proxy data path, which is CPU-bound and now
//! multi-threaded (`[proxy] worker_threads`). `prometheus_client`'s `Family`
//! takes a `parking_lot::RwLock` read guard on every increment and needs an
//! owned label set to look up with — one shared cache line and one allocation
//! per increment, multiplied by every worker thread. Instead, every counter
//! here lives in a flat `[AtomicU64]` indexed by the label enumeration, so an
//! increment is one relaxed `fetch_add` on a slot no other label combination
//! shares. The `host` label is resolved to an integer slot once per request
//! through a lock-free open-addressed table ([`HostSlots`]).
//!
//! `prometheus_client` is still the exposition layer: [`MetricsState`]
//! implements its [`Collector`] trait, so the text format and `Registry`
//! behaviour come from the library rather than from hand-rolled string
//! formatting. Label values are escaped by the library from 0.25.2 on (`\`,
//! `"` and newline; 0.25.1 wrote them verbatim), but this module does not rely
//! on it: every label value it exports is either a compile-time constant or a
//! `host` value [`host_label_is_valid`] accepted, which contains none of the
//! three.
//!
//! # Cost when disabled
//!
//! [`init`] is the only thing that populates the global. Until it does — and
//! forever, if `[metrics] enabled = false` — every `record_*` entry point is one
//! acquire load of a `OnceLock` and a predictable branch, and no timing clock is
//! read.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use prometheus_client::collector::Collector;
use prometheus_client::encoding::{DescriptorEncoder, NoLabelSet};
use prometheus_client::metrics::MetricType;
use prometheus_client::registry::Registry;
use serde::{Deserialize, Serialize};

use crate::types::{HostConfig, Phase};

// ─────────────────────────────────────────────────────────────────────────────
// Configuration
// ─────────────────────────────────────────────────────────────────────────────

/// `[metrics]` — the Prometheus scrape endpoint.
///
/// **On by default, bound to loopback.** Off-by-default would mean the
/// overwhelming majority of deployments run blind, which is the problem this
/// section exists to solve; binding to `0.0.0.0` by default would publish
/// per-host request volumes and block rates to anyone who can route to the box.
/// `127.0.0.1:9127` is the combination that is useful out of the box and
/// exposes nothing — an operator who wants a remote scraper has to say so, and
/// gets a startup warning when they do.
///
/// The port is deliberately not 9090: that is Prometheus's own listen port, and
/// a node-local Prometheus is the intended scraper, so 9090 would collide on
/// exactly the deployment the default is for. 9091 is pushgateway and is out
/// for the same reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MetricsConfig {
    /// Serve `/metrics` and record into it. When `false` nothing is recorded at
    /// all — the record sites become a `OnceLock` load and a branch — and no
    /// listener is bound.
    pub enabled: bool,
    /// Address the metrics listener binds. Loopback by default.
    pub listen_addr: String,
    /// Upper bound on distinct values of the `host` label. Hosts beyond this
    /// are folded into `__other__`.
    ///
    /// This is the only number in the file that decides how many time series
    /// this process can produce, so it is worth setting deliberately: at most
    /// `29 x max_host_labels + 482` series (`docs/metrics.md`). The default of
    /// 128 fits every deployment that fits in one node's routing table with
    /// room to spare.
    pub max_host_labels: usize,
}

/// Series `/metrics` exports per value of the `host` label: 5 request
/// actions, 5 status classes and 19 duration samples.
pub const SERIES_PER_HOST: usize = 29;

/// Series `/metrics` exports whatever `max_host_labels` is.
///
/// The three fixed `host` values (`__other__`, `__unrouted__`, `__invalid__`)
/// at [`SERIES_PER_HOST`] each, and every series without a `host` label. The
/// worst case is `SERIES_PER_HOST x max_host_labels + SERIES_FIXED`; the test
/// `the_documented_series_count_is_the_exposition` counts it on the real
/// exposition, and the capability manifest carries both numbers.
pub const SERIES_FIXED: usize = 482;

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_addr: "127.0.0.1:9127".to_string(),
            max_host_labels: 128,
        }
    }
}

impl MetricsConfig {
    /// Effective host-slot bound, clamped into a range that can be allocated
    /// and that leaves the `__other__` fold reachable.
    ///
    /// `0` is read as "fold every host into `__other__`", which is a legitimate
    /// posture for an operator who wants aggregate RED and no per-site
    /// breakdown at all.
    #[must_use]
    pub const fn effective_max_hosts(&self) -> usize {
        if self.max_host_labels > MAX_HOST_LABELS_CEILING {
            MAX_HOST_LABELS_CEILING
        } else {
            self.max_host_labels
        }
    }
}

/// Hard ceiling on `max_host_labels`, whatever the config says.
///
/// At the ceiling this process can emit roughly 119 000 series, which is
/// already more than a single Prometheus instance wants from one target. The
/// clamp exists so a typo (`max_host_labels = 1000000`) fails as a capped
/// setting rather than as an allocation.
pub const MAX_HOST_LABELS_CEILING: usize = 4096;

// ─────────────────────────────────────────────────────────────────────────────
// Label enumerations — every one of these is closed at compile time
// ─────────────────────────────────────────────────────────────────────────────

/// What the WAF did with a request. Mirrors [`crate::types::WafAction`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestAction {
    /// Forwarded to the upstream (or served from cache).
    Allow,
    /// Answered by the WAF with a block status.
    Block,
    /// Matched, recorded, and forwarded anyway.
    LogOnly,
    /// Answered with a redirect.
    Redirect,
    /// Answered by the WAF itself with the interactive challenge or its
    /// verification (B07).
    Challenge,
}

impl RequestAction {
    const ALL: [Self; 5] = [Self::Allow, Self::Block, Self::LogOnly, Self::Redirect, Self::Challenge];

    const fn index(self) -> usize {
        self as usize
    }

    /// The exported `action` label value.
    ///
    /// **Public because the log uses it too.** The refusal paths in
    /// `gateway::proxy` tag their `warn!` with `action = …` so that the word an
    /// operator reads off a dashboard is the word they can grep for, and reading
    /// it from here rather than writing `"block"` a second time is what keeps
    /// the two from drifting: renaming a label renames the log field with it,
    /// and there is no spelling of this word that only one surface knows about.
    /// `docs/logs-and-metrics.md` §1 is the audit that made this necessary.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Block => "block",
            Self::LogOnly => "log_only",
            Self::Redirect => "redirect",
            Self::Challenge => "challenge",
        }
    }

    /// The action a [`crate::types::WafAction`] is counted and written down as.
    ///
    /// The evidence tables — `attack_logs.action`, `security_events.action` —
    /// store this same word, and they used to derive it from their own `match`
    /// over `WafAction`, one copy per sink. Three copies of a four-arm match is
    /// three chances for one surface to be renamed and the others not; routing
    /// them all through here makes the metric label, the log field and the
    /// database column one string with one definition.
    #[must_use]
    pub const fn of(action: &crate::types::WafAction) -> Self {
        match action {
            crate::types::WafAction::Allow => Self::Allow,
            crate::types::WafAction::Block { .. } => Self::Block,
            crate::types::WafAction::LogOnly => Self::LogOnly,
            crate::types::WafAction::Redirect { .. } => Self::Redirect,
            crate::types::WafAction::Respond { .. } => Self::Challenge,
        }
    }
}

/// The subset of [`RequestAction`] a *detection* can produce. A detection that
/// allowed the request is not a detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerdictAction {
    Block,
    LogOnly,
    Redirect,
    /// Answered with the interactive challenge page (B07).
    Challenge,
}

impl VerdictAction {
    const ALL: [Self; 4] = [Self::Block, Self::LogOnly, Self::Redirect, Self::Challenge];

    const fn index(self) -> usize {
        self as usize
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::LogOnly => "log_only",
            Self::Redirect => "redirect",
            Self::Challenge => "challenge",
        }
    }
}

/// A step of the interactive challenge flow (B07).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeEvent {
    /// A challenge page was answered.
    Issued,
    /// A solution verified and a clearance cookie was set.
    Solved,
    /// A posted solution did not verify (bad or expired token, binding,
    /// too little work).
    Failed,
    /// A matching request that cannot be shown the page got the site's
    /// non-interactive policy.
    NonInteractive,
}

impl ChallengeEvent {
    const ALL: [Self; 4] = [Self::Issued, Self::Solved, Self::Failed, Self::NonInteractive];

    const fn index(self) -> usize {
        self as usize
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Issued => "issued",
            Self::Solved => "solved",
            Self::Failed => "failed",
            Self::NonInteractive => "non_interactive",
        }
    }
}

/// The result of checking a clearance cookie a request carried (B07).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClearanceCheck {
    /// Signed by a key in force, for this site, address and user agent, and
    /// not expired.
    Valid,
    /// Well formed and signed, but past its expiry.
    Expired,
    /// Malformed, signed by an unknown key, or bound to another site,
    /// address or user agent.
    Rejected,
}

impl ClearanceCheck {
    const ALL: [Self; 3] = [Self::Valid, Self::Expired, Self::Rejected];

    const fn index(self) -> usize {
        self as usize
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Expired => "expired",
            Self::Rejected => "rejected",
        }
    }
}

/// Upper bounds, in nanoseconds, of the time from a challenge page being
/// answered to its solution being verified: a browser at the default
/// difficulty takes well under a second; a page left open takes minutes.
const SOLVE_BUCKETS_NANOS: [u64; 9] = [
    250_000_000,
    500_000_000,
    1_000_000_000,
    2_000_000_000,
    5_000_000_000,
    10_000_000_000,
    30_000_000_000,
    60_000_000_000,
    300_000_000_000,
];

/// Upper bounds, in nanoseconds, of one background write: a multi-row insert
/// of up to 256 rows (or one row, or one append to the audit-log file). Half a
/// millisecond is a local, idle database; ten seconds is a pool that is
/// saturated or a database that is failing over.
const STORAGE_WRITE_BUCKETS_NANOS: [u64; 14] = [
    500_000,
    1_000_000,
    2_500_000,
    5_000_000,
    10_000_000,
    25_000_000,
    50_000_000,
    100_000_000,
    250_000_000,
    500_000_000,
    1_000_000_000,
    2_500_000_000,
    5_000_000_000,
    10_000_000_000,
];

/// Response status bucketed to its class.
///
/// The full status code is deliberately not a label: it is bounded, but 60-odd
/// codes x host multiplies the series count for a question ("is this host
/// erroring") that the class already answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusClass {
    Informational,
    Success,
    Redirection,
    ClientError,
    ServerError,
}

impl StatusClass {
    const ALL: [Self; 5] = [
        Self::Informational,
        Self::Success,
        Self::Redirection,
        Self::ClientError,
        Self::ServerError,
    ];

    /// Classify a status code. Anything outside 100–599 is reported as a server
    /// error, because a proxy that emitted it has a bug worth seeing.
    #[must_use]
    pub const fn of(status: u16) -> Self {
        match status {
            100..=199 => Self::Informational,
            200..=299 => Self::Success,
            300..=399 => Self::Redirection,
            400..=499 => Self::ClientError,
            _ => Self::ServerError,
        }
    }

    const fn index(self) -> usize {
        self as usize
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Informational => "1xx",
            Self::Success => "2xx",
            Self::Redirection => "3xx",
            Self::ClientError => "4xx",
            Self::ServerError => "5xx",
        }
    }
}

/// The three detection chains whose cost is measured separately.
///
/// They are measured separately because they do not share work: the per-lane
/// deltas in `tests/perf/RESULTS.md` sum to the aggregate, and the ordering
/// between them inverts with body size. An operator deciding whether to turn a
/// lane off needs the individual number, not the total.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lane {
    /// The four frozen native detectors: `SQLi` / XSS / RCE / traversal, plus
    /// the Lane 2 semantic scoring that runs in the same subsystem call.
    Lane1,
    /// OWASP CRS rule evaluation.
    Crs,
    /// Lane 2 semantic content security.
    Lane2,
}

impl Lane {
    const ALL: [Self; 3] = [Self::Lane1, Self::Crs, Self::Lane2];

    const fn index(self) -> usize {
        self as usize
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Lane1 => "lane1",
            Self::Crs => "crs",
            Self::Lane2 => "lane2",
        }
    }
}

/// Every bounded resource in the request path whose exceed behaviour costs
/// coverage, availability or observability.
///
/// One variant per row of `docs/dos-budget.md`. The point of the enum is that
/// the mapping is *total*: a limit that can be exceeded but has no variant here
/// is a limit an operator cannot see, and the doc's table is generated against
/// this list.
///
/// The label pair is `(subsystem, limit)`, which keeps the whole set in one
/// metric family instead of forty separate metric names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetEvent {
    // ── §1.1 the limits that reject ──────────────────────────────────────────
    /// More than 64 values of one header name — 431, request refused.
    HeaderValueCountExceeded,
    /// A folded header name over 32 KiB — 431, request refused.
    HeaderFoldBytesExceeded,
    /// More than one `Host` line — 400, request refused as unroutable. Since
    /// Pingora 0.9 that request is normally answered 400 by Pingora itself
    /// (`validate_request_authority`, inside `read_request`) before
    /// `request_filter` runs, so this counter moves only if that check is
    /// bypassed; the WAF's own refusal stays as the layer that does not depend
    /// on it.
    DuplicateHost,
    /// A request target's authority disagreed with its `Host` field — 400,
    /// request refused as unroutable. Reachable on h2 (`:authority` beside a
    /// `Host`) and, since Pingora 0.9 parses absolute-form request targets, on
    /// HTTP/1.1 too. Pingora 0.9 refuses the pair at ingress with the same
    /// byte-exact comparison on both protocols, so this counter is the second
    /// layer and moves only if that one stops. **Any non-zero value is an
    /// attempted request desync**, not a tuning signal: the sender asked this
    /// WAF and the origin to disagree about which site the request addressed.
    ContradictedAuthority,
    /// A request target Pingora 0.9 parses but this proxy does not serve — 400,
    /// request refused. Authority-form outside CONNECT (`GET a.example:443`),
    /// absolute-form with a non-HTTP scheme, or an opaque `scheme:rest`.
    /// Pingora roots the `Uri` at `/` for these and would write the original
    /// bytes to the origin verbatim, so the detectors would have inspected a
    /// different request from the one the origin serves. Like the row above,
    /// a non-zero value is a probe, not a tuning signal.
    UnsupportedRequestTarget,
    /// A request header line whose value is not valid UTF-8. Not a refusal:
    /// the line is decoded byte for byte as Latin-1 and inspected like any
    /// other, so the detectors still see every byte the origin receives.
    /// **Unit: header lines**, not requests. Almost every client sends ASCII,
    /// so a burst from one client is worth a look; a low background rate is
    /// legacy clients sending Latin-1.
    NonUtf8HeaderValue,
    /// Request body over the inspection ceiling with the default
    /// `PRXWAF_BODY_INSPECT_OVERFLOW=reject` — 413.
    RequestBodyRejected,
    /// Request body over the inspection ceiling under
    /// `PRXWAF_BODY_INSPECT_OVERFLOW=log` — the remainder is forwarded
    /// **uninspected**. `docs/dos-budget.md` §1.1 called out that this had no
    /// counter and therefore could not be alerted on.
    RequestBodyForwardedUninspected,
    /// HTTP/3 request body over the 10 MiB buffer — 413.
    Http3BodyRejected,

    // ── §1.2 inspection windows ──────────────────────────────────────────────
    /// Response body past `MAX_INSPECTED_RESPONSE_BYTES`: the remainder is
    /// delivered uninspected and the rules see a truncated view.
    ResponseBodyTruncated,
    /// A response header line whose value is not valid UTF-8, folded byte for
    /// byte as Latin-1 for the response-phase detectors. Only counted when a
    /// response is actually inspected. **Unit: header lines.**
    NonUtf8ResponseHeaderValue,

    // ── §1.3 multipart envelope ──────────────────────────────────────────────
    /// Boundary longer than RFC 2046 allows — the envelope is not parsed at all.
    MultipartBoundaryTooLong,
    /// More than 256 parts — the remainder falls back to whole-body inspection.
    MultipartPartsExceeded,
    /// A part's header block over 8 KiB — that part is dropped whole, name,
    /// filename and body included.
    MultipartPartHeaderBytesExceeded,
    /// A part with more than 32 header lines — that part is dropped whole.
    MultipartPartHeaderLinesExceeded,

    // ── §1.3 CRS body processors ─────────────────────────────────────────────
    /// A body window held more than 512 named JSON members (or 64 KiB of
    /// names): the rest of that window is folded into one anonymous member.
    /// Values still reach `ARGS`, names no longer reach `ARGS_NAMES`.
    /// **Unit: windows.**
    CrsJsonArgsExceeded,
    /// A body window held more than 512 XML attribute values: the rest of
    /// that window is folded into one member. **Unit: windows.**
    CrsXmlAttrsExceeded,
    /// urlencoded parameters past the 256th are folded into one anonymous
    /// member: values still reach `ARGS`, names no longer reach `ARGS_NAMES`.
    FormArgsFolded,

    // ── §1.3 structured-body scanner ─────────────────────────────────────────
    // The first uninspectable condition of a JSON or XML body routed by its
    // `Content-Type`, counted once per request whatever
    // `content_security.uninspectable_body` then decides (`403` rule
    // `BODY-200002` under `block`, forwarded under `allow`).
    /// A byte the lenient JSON dialect cannot place inside the first value.
    StructuredJsonSyntax,
    /// JSON nested deeper than 512 containers.
    StructuredJsonDepth,
    /// A `charset` parameter off the route's allowlist, given twice, or naming
    /// UTF-16 / UTF-32 for a body whose bytes are not.
    StructuredCharset,
    /// An XML error other than a construct cut by a window end.
    StructuredXmlSyntax,
    /// One XML start tag, PI, declaration or DOCTYPE over 64 KiB.
    StructuredXmlMarkupBytes,
    /// A UTF-32 or EBCDIC XML body, or an XML declaration whose `encoding` is
    /// off the allowlist or disagrees with the bytes.
    StructuredXmlEncoding,
    /// An XML DOCTYPE that declares an entity or names an external subset.
    StructuredXmlEntity,
    /// The caller skipped body bytes between two inspection windows.
    StructuredWindowDesync,
    /// An uninspectable routed body forwarded because
    /// `uninspectable_body = "allow"`.
    StructuredOptOutAllow,
    /// A body read as JSON by sniffing (no or an unclaimed `Content-Type`)
    /// hit an error or the depth cap and fell back to literal extraction.
    /// Not refused.
    StructuredSniffedFallback,
    /// A routed JSON body used a deviation from RFC 8259 that the lenient
    /// dialect reads (comments, single quotes, `NaN`, …). Not refused; a
    /// burst from one client is differential probing. **Unit: requests.**
    StructuredJsonTolerated,

    // ── §2.1 Lane 2 work budget ──────────────────────────────────────────────
    /// `max_fields_per_phase`.
    Lane2FieldsPerPhase,
    /// `max_field_input_bytes`.
    Lane2FieldInputBytes,
    /// `max_ast_attempts_per_request`.
    Lane2AstAttempts,
    /// `max_ast_input_bytes_total`.
    Lane2AstInputBytes,
    /// `max_html_parse_attempts_per_request`.
    Lane2HtmlParseAttempts,
    /// `max_html_parse_input_bytes_total`.
    Lane2HtmlParseInputBytes,
    /// `max_views_per_field` refused a unit of view-producing work: a decoded
    /// view already in hand, a decode round already known to differ from the one
    /// before it, or a pending transform text the cap will not let the
    /// preprocessor scan. **Unit: refusals**, not requests — one field can raise
    /// it several times.
    ///
    /// Not raised when the cap merely equals what the field wanted: a field that
    /// produces exactly `max_views_per_field` views and has nothing further to
    /// offer lost nothing.
    Lane2ViewsPerField,
    /// `max_tokens_per_view` cut a view's normalised text short while tokens
    /// remained. **Unit: views truncated** — a field with four views can raise
    /// it four times.
    ///
    /// Not raised when the whole-view byte ceiling (`NormaliseLimits`, §1.3)
    /// stopped the walk first: that is a different limit with its own exceed
    /// behaviour, and attributing it here would blame the token cap for a cut it
    /// did not make.
    Lane2TokensPerView,
    /// `max_decode_rounds` refused a URL-decode round already proved to differ
    /// from the round before it, leaving the field inspected with a residual
    /// encoded layer. **Unit: refusals** — one per field that exhausts its
    /// rounds with a distinct decode still available.
    ///
    /// Not raised when a field simply runs out of encoding inside the cap, which
    /// is the overwhelmingly common case and cost nothing.
    Lane2DecodeRounds,
    /// `max_preprocess_output_bytes_total`.
    Lane2PreprocessOutputBytes,
    /// A Lane 2 detector declined a view because it exceeded that detector's
    /// own input cap: the SQL AST's 256 bytes / 12 nesting levels, the shell
    /// AST's 2 KiB / 20 levels, or the XSS DOM detector's 16 KiB byte cap,
    /// its pre-scan caps (256 start tags, 256 end tags, 64 attributes on one
    /// tag) and its parse-work budget (`XSS_MAX_PARSE_WORK`, one count per
    /// parse that runs out, the document reparse included).
    ///
    /// The SQL and shell declines do not degrade the request: those caps are
    /// per view and the lane still scores the view from its other detectors.
    /// The XSS DOM detector's do (B10 review F3): the JS token detector only
    /// classifies the contexts it extracts, so a view it declines has no
    /// Lane 2 XSS coverage at all. Either way the view was not seen by *that*
    /// detector, a documented exceed behaviour (`docs/dos-budget.md` §1.3).
    Lane2DetectorDegrade,
    /// A third-party Lane 2 parser panicked on a request-controlled string and
    /// the unwind was contained at the detector boundary: that view produced no
    /// signal, the request carried on, the worker survived.
    ///
    /// Any non-zero value is an upstream parser bug reachable from the network
    /// and worth an alert — it is not a tuning knob and no configuration change
    /// makes it go away.
    Lane2ParserPanic,

    // ── §1.3 Lane 2 structured extractor ─────────────────────────────────────
    /// Input over `MAX_EXTRACT_INPUT_BYTES` — the whole extraction is skipped.
    Lane2ExtractInputTooLarge,
    /// GraphQL raw-brace count over the cap — parse declined, falls back to the
    /// whole-body view.
    Lane2GraphqlDeclined,

    // ── §2.2 Lane 1 body budget ──────────────────────────────────────────────
    /// A Lane 1 detector declined to read a body because
    /// `content_security.lane1.max_body_bytes` withheld it. **Unit: detector
    /// invocations, not requests** — one oversized request contributes up to
    /// four per body window.
    Lane1BodySkip,

    // ── §3 queues and background sinks ───────────────────────────────────────
    /// Audit-log record dropped: the 4 096-slot channel was full.
    AuditLogDrop,
    /// An `attack_logs` row for an enforced detection was dropped: the write
    /// queue was full. **The request was still blocked** — what was lost is the
    /// record of it, which is why this must never be read as "nothing was
    /// detected".
    AttackLogWriteDrop,
    /// A `security_events` row for an enforced detection was dropped: the write
    /// queue was full. Same distinction as [`Self::AttackLogWriteDrop`].
    SecurityEventWriteDrop,
    /// Lane 2 observation dropped.
    SemanticObservationDrop,
    /// Lane 2 security event dropped.
    SemanticEventDrop,
    /// Operator notification dropped.
    NotificationDrop,
    /// Community threat-intel signal dropped.
    CommunityReportDrop,
    /// Cluster peer message dropped — `docs/dos-budget.md` §3 records this as
    /// silent and uncounted, which is how a congested peer link contributes to
    /// spurious elections without leaving a trace.
    ClusterPeerDrop,
    /// This node's cluster role changed (Worker, Candidate, Main).
    ClusterRoleChange,
    /// This node adopted a different verified cluster Main.
    ClusterMainChange,
    /// A vote or pre-vote was denied while this node is, or follows, a live
    /// Main: a member asking to depose a Main the cluster can hear.
    ClusterVoteDenied,
    /// A `JoinResponse` was refused: unsolicited, late, or without a valid
    /// Main proof.
    ClusterJoinResponseRefused,
    /// A peer that is not the verified Main claimed the Main role in its
    /// heartbeat; the claim was ignored.
    ClusterRoleClaimIgnored,
    /// An `ElectionResult` or Main proof failed verification or the adoption
    /// rule.
    ClusterResultRejected,
    /// A synced allow rule broad enough to refuse inspection to everyone was
    /// dropped by the local breadth guard.
    ClusterSyncAllowRefused,

    // ── §4.1 response cache ──────────────────────────────────────────────────
    /// A response too large for the cache: streamed through un-cached.
    CacheOversizeReject,
    /// An entry evicted involuntarily under size pressure.
    CacheEviction,

    // ── §5 timeouts ──────────────────────────────────────────────────────────
    /// Upstream connect timeout fired — the client got a 502.
    UpstreamConnectTimeout,
    /// Upstream read (inactivity) timeout fired.
    UpstreamReadTimeout,
    /// Upstream write (inactivity) timeout fired.
    UpstreamWriteTimeout,
    /// The `CrowdSec` `AppSec` request-path check did not answer within
    /// `appsec_timeout_ms` and `appsec_failure_action` was applied.
    AppSecUnavailable,
    /// The `CrowdSec` bouncer had no decision cache and could not reach LAPI, so
    /// `crowdsec.fallback_action` was applied.
    CrowdSecFallback,

    // ── §2.1 Lane 2 deadline ─────────────────────────────────────────────────
    // Appended rather than placed beside the other `lane2_budget` rows, so the
    // variants other batches add stay where they are.
    /// `lane2_deadline_ms` passed: the rest of the request's Lane 2 work was
    /// skipped and the request degraded. **Unit: requests.** In `enforce`
    /// mode an expiry is a request Lane 2 could not block, which is the
    /// number to alert on.
    Lane2Deadline,
    /// `lane2_header_deadline_ms` passed in the header phase: the rest of the
    /// header phase's Lane 2 work was skipped and the request degraded, and
    /// the body keeps the rest of `lane2_deadline_ms`. **Unit: requests.**
    Lane2HeaderDeadline,

    // ── §2.2 Lane 1 header scan budget and deadline ──────────────────────────
    /// `[content_security.lane1] max_header_scan_bytes` refused a request: the
    /// header scope, decoded copies included, was larger than the Lane 1
    /// detectors may read (431, `LANE1-001`). **Unit: requests.**
    Lane1HeaderScanBytes,
    /// `[content_security.lane1] deadline_ms` refused a request: its Lane 1
    /// time passed the deadline (403, `LANE1-002`). **Unit: requests.**
    Lane1Deadline,

    // ── request hygiene (MF-07, MF-18) ───────────────────────────────────────
    /// The upstream answered `101` without completing the client's WebSocket
    /// handshake (`Upgrade: websocket` and the matching
    /// `Sec-WebSocket-Accept`), or with the request or the response not on
    /// HTTP/1.1 — 502, nothing relayed. **Any non-zero value is
    /// worth a look**: an origin that reflects a status code was made to
    /// answer `101`, which would have opened an uninspected channel to it.
    UnverifiedUpgradeResponse,
    /// A request to a cache-listed site carried a client routing header
    /// (`X-Forwarded-Host` and the rest of the list) while `[proxy]
    /// forward_client_host_headers = true`, and bypassed the response cache:
    /// the cache key does not cover those headers. **Unit: requests.**
    CacheBypassRoutingHeader,

    // ── §2.2 request body data limit (B58) ───────────────────────────────────
    /// `[content_security.body] max_data_bytes` refused a request: its body
    /// carried more data than the limit (413, `BODY-LIMIT-001`), or a
    /// `log_only` host logged that. **Unit: requests.**
    BodyDataLimitReject,
    /// `max_data_bytes` was passed under `over_data_limit = "allow"`: the
    /// body was forwarded, Lane 1 stopped at the limit and the request was
    /// marked degraded. **Unit: requests.**
    BodyDataLimitForward,

    // ── §2.3 the CRS body budget ─────────────────────────────────────────────
    /// `[owasp] body_deadline_ms` with `body_deadline_ms_per_mib` refused a
    /// request: the CRS CPU time of its body passed the budget (403,
    /// `CRS-LIMIT-001`). **Unit: requests.**
    CrsBodyDeadline,

    // ── §1.3 multipart envelope: part charsets ───────────────────────────────
    // Appended rather than placed beside the other `multipart` rows, so the
    // variants other batches add stay where they are.
    /// A multipart field part whose `charset` is neither ASCII-compatible nor
    /// UTF-16 or UTF-32 (UTF-7, EBCDIC, an unknown name), is given twice, or
    /// whose UTF-16 or UTF-32 text is not well-formed, or a `_charset_` field
    /// naming such a charset: `403` `BODY-200003` (`part_charset`) on a host
    /// with the CRS, and the rest of the body read as raw text. **Unit:
    /// requests.**
    MultipartPartCharset,

    // ── §2.2 request body charset (B61) ──────────────────────────────────────
    /// A request whose `Content-Type` `charset` cannot be read as every
    /// origin may read it (a name on neither table, two `charset`
    /// parameters, a hidden or escaped one, a byte outside printable ASCII),
    /// or a UTF-16 or UTF-32 body that no chain on its host reads in every
    /// order an origin may: `403` `BODY-CHARSET-001`, or logged on a
    /// `log_only` host. Counted once per request. **Unit: requests.**
    RequestBodyCharset,

    // ── §1.3 custom-rule scripts ─────────────────────────────────────────────
    /// A custom rule's Rhai script failed: a sandbox limit (string, array or
    /// map size, operations) or any other evaluation error. A Block, Challenge
    /// or Log rule then matches (fails closed); an Allow rule does not.
    /// **Unit: script evaluations.**
    CustomRuleScriptFailure,

    // ── §1.4 rate-limit policies ─────────────────────────────────────────────
    /// A rate-limit policy (B06) tracked as many keys as its `max_keys` and
    /// dropped the state of one to make room for a new one; that key starts
    /// again with a full bucket. **Unit: evicted keys.**
    RateLimitKeyEvicted,
}

impl BudgetEvent {
    /// Every variant, in declaration order. The exposition walks this, so a new
    /// variant appears in `/metrics` (at zero) the moment it is added — a
    /// counter an operator has never seen fire still has to be graphable.
    const ALL: [Self; 79] = [
        Self::HeaderValueCountExceeded,
        Self::HeaderFoldBytesExceeded,
        Self::DuplicateHost,
        Self::ContradictedAuthority,
        Self::UnsupportedRequestTarget,
        Self::NonUtf8HeaderValue,
        Self::RequestBodyRejected,
        Self::RequestBodyForwardedUninspected,
        Self::Http3BodyRejected,
        Self::ResponseBodyTruncated,
        Self::NonUtf8ResponseHeaderValue,
        Self::MultipartBoundaryTooLong,
        Self::MultipartPartsExceeded,
        Self::MultipartPartHeaderBytesExceeded,
        Self::MultipartPartHeaderLinesExceeded,
        Self::CrsJsonArgsExceeded,
        Self::CrsXmlAttrsExceeded,
        Self::FormArgsFolded,
        Self::StructuredJsonSyntax,
        Self::StructuredJsonDepth,
        Self::StructuredCharset,
        Self::StructuredXmlSyntax,
        Self::StructuredXmlMarkupBytes,
        Self::StructuredXmlEncoding,
        Self::StructuredXmlEntity,
        Self::StructuredWindowDesync,
        Self::StructuredOptOutAllow,
        Self::StructuredSniffedFallback,
        Self::StructuredJsonTolerated,
        Self::Lane2FieldsPerPhase,
        Self::Lane2FieldInputBytes,
        Self::Lane2AstAttempts,
        Self::Lane2AstInputBytes,
        Self::Lane2HtmlParseAttempts,
        Self::Lane2HtmlParseInputBytes,
        Self::Lane2ViewsPerField,
        Self::Lane2TokensPerView,
        Self::Lane2DecodeRounds,
        Self::Lane2PreprocessOutputBytes,
        Self::Lane2DetectorDegrade,
        Self::Lane2ParserPanic,
        Self::Lane2ExtractInputTooLarge,
        Self::Lane2GraphqlDeclined,
        Self::Lane1BodySkip,
        Self::AuditLogDrop,
        Self::AttackLogWriteDrop,
        Self::SecurityEventWriteDrop,
        Self::SemanticObservationDrop,
        Self::SemanticEventDrop,
        Self::NotificationDrop,
        Self::CommunityReportDrop,
        Self::ClusterPeerDrop,
        Self::ClusterRoleChange,
        Self::ClusterMainChange,
        Self::ClusterVoteDenied,
        Self::ClusterJoinResponseRefused,
        Self::ClusterRoleClaimIgnored,
        Self::ClusterResultRejected,
        Self::ClusterSyncAllowRefused,
        Self::CacheOversizeReject,
        Self::CacheEviction,
        Self::UpstreamConnectTimeout,
        Self::UpstreamReadTimeout,
        Self::UpstreamWriteTimeout,
        Self::AppSecUnavailable,
        Self::CrowdSecFallback,
        Self::Lane2Deadline,
        Self::Lane2HeaderDeadline,
        Self::Lane1HeaderScanBytes,
        Self::Lane1Deadline,
        Self::UnverifiedUpgradeResponse,
        Self::CacheBypassRoutingHeader,
        Self::BodyDataLimitReject,
        Self::BodyDataLimitForward,
        Self::CrsBodyDeadline,
        Self::MultipartPartCharset,
        Self::RequestBodyCharset,
        Self::CustomRuleScriptFailure,
        Self::RateLimitKeyEvicted,
    ];

    const fn index(self) -> usize {
        self as usize
    }

    /// The exported `limit` label value.
    ///
    /// **Public because the drop WARNs use it too.** `docs/metrics.md` sends an
    /// operator to alert on
    /// `prxwaf_budget_events_total{subsystem="queue", limit="attack_log"}`; when
    /// that alert fires they go to the log, and the seven queue-drop WARNs each
    /// used to invent their own word for the same thing — `attack_logs queue
    /// full`, `Semantic observation channel full`, `Community signal channel
    /// full`. None of those contain the token in the alert. Reading it from here
    /// means the string that fired is the string to grep, and a relabelling
    /// cannot leave the log behind. See `docs/logs-and-metrics.md` §4.2.
    #[must_use]
    pub const fn limit(self) -> &'static str {
        self.labels().1
    }

    /// `(subsystem, limit)` — the two labels this event is exported under.
    const fn labels(self) -> (&'static str, &'static str) {
        match self {
            Self::HeaderValueCountExceeded => ("request_headers", "values_per_name"),
            Self::HeaderFoldBytesExceeded => ("request_headers", "folded_bytes"),
            Self::DuplicateHost => ("request_headers", "duplicate_host"),
            Self::ContradictedAuthority => ("request_headers", "contradicted_authority"),
            Self::UnsupportedRequestTarget => ("request_headers", "unsupported_request_target"),
            Self::NonUtf8HeaderValue => ("request_headers", "non_utf8_value"),
            Self::RequestBodyRejected => ("request_body", "inspect_ceiling_reject"),
            Self::RequestBodyForwardedUninspected => ("request_body", "inspect_ceiling_forward"),
            Self::Http3BodyRejected => ("http3_body", "buffer_ceiling"),
            Self::ResponseBodyTruncated => ("response_body", "inspect_ceiling"),
            Self::NonUtf8ResponseHeaderValue => ("response_headers", "non_utf8_value"),
            Self::MultipartBoundaryTooLong => ("multipart", "boundary_len"),
            Self::MultipartPartsExceeded => ("multipart", "parts"),
            Self::MultipartPartHeaderBytesExceeded => ("multipart", "part_header_bytes"),
            Self::MultipartPartHeaderLinesExceeded => ("multipart", "part_header_lines"),
            Self::CrsJsonArgsExceeded => ("crs_body_processor", "json_args"),
            Self::CrsXmlAttrsExceeded => ("crs_body_processor", "xml_attrs"),
            Self::FormArgsFolded => ("crs_body_processor", "form_args"),
            Self::StructuredJsonSyntax => ("structured_body", "json_syntax"),
            Self::StructuredJsonDepth => ("structured_body", "json_depth"),
            Self::StructuredCharset => ("structured_body", "charset"),
            Self::StructuredXmlSyntax => ("structured_body", "xml_syntax"),
            Self::StructuredXmlMarkupBytes => ("structured_body", "xml_markup_bytes"),
            Self::StructuredXmlEncoding => ("structured_body", "xml_encoding"),
            Self::StructuredXmlEntity => ("structured_body", "xml_entity"),
            Self::StructuredWindowDesync => ("structured_body", "window_desync"),
            Self::StructuredOptOutAllow => ("structured_body", "opt_out_allow"),
            Self::StructuredSniffedFallback => ("structured_body", "sniffed_fallback"),
            Self::StructuredJsonTolerated => ("structured_body", "json_tolerated"),
            Self::Lane2FieldsPerPhase => ("lane2_budget", "fields_per_phase"),
            Self::Lane2FieldInputBytes => ("lane2_budget", "field_input_bytes"),
            Self::Lane2AstAttempts => ("lane2_budget", "ast_attempts"),
            Self::Lane2AstInputBytes => ("lane2_budget", "ast_input_bytes"),
            Self::Lane2HtmlParseAttempts => ("lane2_budget", "html_parse_attempts"),
            Self::Lane2HtmlParseInputBytes => ("lane2_budget", "html_parse_input_bytes"),
            Self::Lane2ViewsPerField => ("lane2_budget", "views_per_field"),
            Self::Lane2TokensPerView => ("lane2_budget", "tokens_per_view"),
            Self::Lane2DecodeRounds => ("lane2_budget", "decode_rounds"),
            Self::Lane2PreprocessOutputBytes => ("lane2_budget", "preprocess_output_bytes"),
            Self::Lane2DetectorDegrade => ("lane2_detector", "input_cap"),
            Self::Lane2ParserPanic => ("lane2_detector", "parser_panic"),
            Self::Lane2ExtractInputTooLarge => ("lane2_extract", "input_bytes"),
            Self::Lane2GraphqlDeclined => ("lane2_extract", "graphql_raw_opens"),
            Self::Lane1BodySkip => ("lane1_body", "max_body_bytes"),
            Self::AuditLogDrop => ("queue", "audit_log"),
            Self::AttackLogWriteDrop => ("queue", "attack_log"),
            Self::SecurityEventWriteDrop => ("queue", "security_event"),
            Self::SemanticObservationDrop => ("queue", "semantic_observations"),
            Self::SemanticEventDrop => ("queue", "semantic_events"),
            Self::NotificationDrop => ("queue", "notifications"),
            Self::CommunityReportDrop => ("queue", "community_reporter"),
            Self::ClusterPeerDrop => ("queue", "cluster_peer"),
            Self::ClusterRoleChange => ("cluster", "role_change"),
            Self::ClusterMainChange => ("cluster", "main_change"),
            Self::ClusterVoteDenied => ("cluster", "vote_denied"),
            Self::ClusterJoinResponseRefused => ("cluster", "join_response_refused"),
            Self::ClusterRoleClaimIgnored => ("cluster", "role_claim_ignored"),
            Self::ClusterResultRejected => ("cluster", "election_result_rejected"),
            Self::ClusterSyncAllowRefused => ("cluster", "synced_allow_refused"),
            Self::CacheOversizeReject => ("response_cache", "entry_bytes"),
            Self::CacheEviction => ("response_cache", "total_bytes"),
            Self::UpstreamConnectTimeout => ("upstream_timeout", "connect"),
            Self::UpstreamReadTimeout => ("upstream_timeout", "read"),
            Self::UpstreamWriteTimeout => ("upstream_timeout", "write"),
            Self::AppSecUnavailable => ("crowdsec", "appsec_timeout"),
            Self::CrowdSecFallback => ("crowdsec", "decision_cache_blind"),
            Self::Lane2Deadline => ("lane2_budget", "deadline_ms"),
            Self::Lane2HeaderDeadline => ("lane2_budget", "header_deadline_ms"),
            Self::Lane1HeaderScanBytes => ("lane1_header", "max_header_scan_bytes"),
            Self::Lane1Deadline => ("lane1", "deadline_ms"),
            Self::UnverifiedUpgradeResponse => ("upstream_response", "unverified_upgrade"),
            Self::CacheBypassRoutingHeader => ("response_cache", "routing_header_bypass"),
            Self::CustomRuleScriptFailure => ("custom_rule", "script_failure"),
            Self::RateLimitKeyEvicted => ("rate_limit", "key_evicted"),
            Self::BodyDataLimitReject => ("request_body", "data_limit_reject"),
            Self::BodyDataLimitForward => ("request_body", "data_limit_forward"),
            Self::CrsBodyDeadline => ("crs", "body_deadline_ms"),
            Self::MultipartPartCharset => ("multipart", "part_charset"),
            Self::RequestBodyCharset => ("request_body", "charset"),
        }
    }
}

/// What kind of request body bytes were, for
/// `prxwaf_request_body_bytes_total` (B58): the traffic an operator sizes
/// `content_security.body.max_data_bytes` from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyBytesClass {
    /// A JSON or XML document, routed or sniffed, or a urlencoded form.
    Parsed,
    /// Multipart bytes outside file payloads: part headers and fields.
    MultipartFields,
    /// Multipart file payloads, which the data limit does not count.
    MultipartFiles,
    /// Any other body that is not opaque.
    Text,
    /// A body of one of `content_security.body.opaque_types`, or one without
    /// a media type, sent by a request other than a `POST`, whose first
    /// window holds a NUL byte, that opened no JSON or XML document, which
    /// the data limit does not count.
    Opaque,
}

impl BodyBytesClass {
    const ALL: [Self; 5] = [
        Self::Parsed,
        Self::MultipartFields,
        Self::MultipartFiles,
        Self::Text,
        Self::Opaque,
    ];

    const fn index(self) -> usize {
        self as usize
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Parsed => "parsed",
            Self::MultipartFields => "multipart_fields",
            Self::MultipartFiles => "multipart_files",
            Self::Text => "text",
            Self::Opaque => "opaque",
        }
    }
}

/// A background write path whose **current occupancy** an operator needs to see,
/// not just its drop count.
///
/// [`BudgetEvent`]'s `queue` rows are counters: they fire the moment a queue is
/// already full, which is *after* the interesting part. A queue that is filling
/// but has not yet overflowed produces no signal from them at all, and that is
/// exactly the state a memory-growth investigation is looking for — the depth is
/// the leading indicator, the drop is the trailing one.
///
/// The unit is **items presently owed a write**: incremented when the hot path
/// hands work to a background writer and decremented when that writer is done
/// with it. For a bounded channel that is the queue length; for a path that
/// spawns a task per item it is the number of tasks in flight, which is the same
/// quantity measured on the only structure that path has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueGauge {
    /// `attack_logs` rows owed a write.
    AttackLog,
    /// `security_events` rows owed a write, on the Lane 1 / CRS path.
    SecurityEvent,
    /// Lane 2 observations queued in the semantic sink.
    SemanticObservation,
    /// Lane 2 shadow security events queued in the semantic sink.
    SemanticEvent,
    /// Per-request rule-hit blocks queued for the audit-log file writer.
    AuditLog,
}

impl QueueGauge {
    /// Every variant, in declaration order — the exposition walks this, so a
    /// queue appears in `/metrics` at zero before it has ever been used.
    pub const ALL: [Self; 5] = [
        Self::AttackLog,
        Self::SecurityEvent,
        Self::SemanticObservation,
        Self::SemanticEvent,
        Self::AuditLog,
    ];

    const fn index(self) -> usize {
        self as usize
    }

    /// The exported `queue` label value.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::AttackLog => "attack_log",
            Self::SecurityEvent => "security_event",
            Self::SemanticObservation => "semantic_observations",
            Self::SemanticEvent => "semantic_events",
            Self::AuditLog => "audit_log",
        }
    }
}

/// The two numbers that say whether the database pool is the bottleneck.
///
/// Both are sampled from the live `sqlx` pool rather than counted at a record
/// site, because neither is an event: `Connections` is how many the pool has
/// opened (it grows to `storage.max_connections` under load and stops), and
/// `Idle` is how many of those nobody is holding. `Connections` at the
/// configured maximum with `Idle` at zero is pool saturation, and it is the
/// state that turns a background writer's queue into a growing one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolGauge {
    /// Connections the pool currently owns, open or connecting.
    Connections,
    /// Connections currently idle — owned by the pool and held by nobody.
    Idle,
}

impl PoolGauge {
    const ALL: [Self; 2] = [Self::Connections, Self::Idle];

    const fn index(self) -> usize {
        self as usize
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Connections => "connections",
            Self::Idle => "idle",
        }
    }
}

/// Whether one background write reached its destination — the `result` label
/// of `prxwaf_storage_write_rows_total`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteResult {
    /// The rows were written.
    Ok,
    /// The write failed; the rows are lost (the writer logs a WARN).
    Error,
}

impl WriteResult {
    const ALL: [Self; 2] = [Self::Ok, Self::Error];

    const fn index(self) -> usize {
        self as usize
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Error => "error",
        }
    }
}

/// A table the retention pruner deletes from — the `table` label of
/// `prxwaf_retention_deleted_rows_total`.
///
/// The same nine tables as `waf_storage::RetentionTable`. Repeated here as a
/// closed enumeration because labels in this module are compile-time values
/// and this crate cannot depend on the storage crate; the storage crate maps
/// one onto the other in one `match`, so adding a table there without adding
/// it here does not compile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetentionTableLabel {
    /// `semantic_observations`.
    SemanticObservations,
    /// `security_events`.
    SecurityEvents,
    /// `attack_logs`.
    AttackLogs,
    /// `crowdsec_events`.
    CrowdsecEvents,
    /// `crowdsec_decisions`.
    CrowdsecDecisions,
    /// `refresh_tokens`.
    RefreshTokens,
    /// `notification_log`.
    NotificationLog,
    /// `audit_log`.
    AuditLog,
    /// `request_stats`.
    RequestStats,
}

impl RetentionTableLabel {
    const ALL: [Self; 9] = [
        Self::SemanticObservations,
        Self::SecurityEvents,
        Self::AttackLogs,
        Self::CrowdsecEvents,
        Self::CrowdsecDecisions,
        Self::RefreshTokens,
        Self::NotificationLog,
        Self::AuditLog,
        Self::RequestStats,
    ];

    const fn index(self) -> usize {
        self as usize
    }

    /// The physical table name, which is the exported label value.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::SemanticObservations => "semantic_observations",
            Self::SecurityEvents => "security_events",
            Self::AttackLogs => "attack_logs",
            Self::CrowdsecEvents => "crowdsec_events",
            Self::CrowdsecDecisions => "crowdsec_decisions",
            Self::RefreshTokens => "refresh_tokens",
            Self::NotificationLog => "notification_log",
            Self::AuditLog => "audit_log",
            Self::RequestStats => "request_stats",
        }
    }
}

/// A storage condition an operator should act on before it costs data — the
/// `alert` label of `prxwaf_storage_alert` and the `alert` of a readiness
/// warning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageAlert {
    /// A background-writer queue is at or above `alert_queue_backlog_percent`
    /// of its capacity: the database is not keeping up, and drops are next.
    QueueBacklog,
    /// Rows were dropped from a full queue since the previous check.
    QueueDrops,
    /// A background write failed since the previous check.
    WriteErrors,
    /// The database is at or above `alert_database_size_mb`.
    DatabaseSize,
}

impl StorageAlert {
    const ALL: [Self; 4] = [
        Self::QueueBacklog,
        Self::QueueDrops,
        Self::WriteErrors,
        Self::DatabaseSize,
    ];

    const fn index(self) -> usize {
        self as usize
    }

    /// The exported label value.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::QueueBacklog => "queue_backlog",
            Self::QueueDrops => "queue_drops",
            Self::WriteErrors => "write_errors",
            Self::DatabaseSize => "database_size",
        }
    }
}

/// One raised storage alert, as `GET /api/system/readiness` lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StorageWarning {
    /// Which alert.
    pub alert: StorageAlert,
    /// What was seen, with the numbers.
    pub message: String,
}

/// Thresholds of the storage alerts (`[storage] alert_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageAlertThresholds {
    /// A queue holding at least this percentage of its capacity raises
    /// [`StorageAlert::QueueBacklog`]. `0` switches the alert off.
    pub queue_backlog_percent: u8,
    /// A database of at least this many bytes raises
    /// [`StorageAlert::DatabaseSize`]. `0` switches the alert off.
    pub database_max_bytes: u64,
}

/// Capacity of each background-writer queue, by [`QueueGauge`].
///
/// Process-global rather than a field of [`MetricsState`]: the sinks are built
/// when the engine is, which can be before [`init`], and the alert evaluator
/// needs the capacity whether or not `/metrics` is served.
static QUEUE_CAPACITY: [AtomicI64; QueueGauge::ALL.len()] = [const { AtomicI64::new(0) }; QueueGauge::ALL.len()];

/// `1` while an alert is raised, by [`StorageAlert`]. Process-global for the
/// same reason as [`QUEUE_CAPACITY`].
static STORAGE_ALERTS: [AtomicI64; StorageAlert::ALL.len()] = [const { AtomicI64::new(0) }; StorageAlert::ALL.len()];

/// The warnings of the latest evaluation, for the readiness detail.
static STORAGE_WARNINGS: parking_lot::RwLock<Vec<StorageWarning>> = parking_lot::RwLock::new(Vec::new());

/// Evaluates the storage alerts; one instance per process, driven by a clock
/// (`waf_storage`'s storage monitor).
///
/// It keeps the counter totals of its previous run, so
/// [`StorageAlert::QueueDrops`] and [`StorageAlert::WriteErrors`] mean "since
/// the last check" and clear on their own once the cause stops. The first run
/// only takes the baseline for those two.
#[derive(Debug, Default)]
pub struct StorageAlertEvaluator {
    last_drops: Option<u64>,
    last_errors: Option<u64>,
}

impl StorageAlertEvaluator {
    /// Evaluate every alert on the live counters, publish the result (the
    /// `prxwaf_storage_alert` gauges and [`storage_warnings`]) and return it.
    ///
    /// `database_bytes` is the database size the caller read, `None` when the
    /// read failed (the size alert then keeps quiet rather than guessing).
    pub fn evaluate(&mut self, thresholds: StorageAlertThresholds, database_bytes: Option<u64>) -> Vec<StorageWarning> {
        let snapshot = StorageSnapshot {
            queues: QueueGauge::ALL
                .iter()
                .map(|queue| (*queue, queue_depth(*queue).max(0), queue_capacity(*queue)))
                .collect(),
            drops: queue_drop_total(),
            write_errors: write_error_total(),
            database_bytes,
        };
        let warnings = self.judge(thresholds, &snapshot);
        publish_storage_warnings(&warnings);
        warnings
    }

    /// The alerts `snapshot` raises. Pure apart from the remembered counter
    /// totals, so each alert is testable without the process-wide metrics.
    fn judge(&mut self, thresholds: StorageAlertThresholds, snapshot: &StorageSnapshot) -> Vec<StorageWarning> {
        let mut warnings = Vec::new();
        if thresholds.queue_backlog_percent > 0 {
            let percent = i64::from(thresholds.queue_backlog_percent);
            for (queue, depth, capacity) in &snapshot.queues {
                if *capacity > 0 && depth.saturating_mul(100) >= capacity.saturating_mul(percent) {
                    warnings.push(StorageWarning {
                        alert: StorageAlert::QueueBacklog,
                        message: format!(
                            "queue {} holds {depth} of {capacity} rows (alert at {percent}%)",
                            queue.label()
                        ),
                    });
                }
            }
        }
        if let Some(previous) = self.last_drops.replace(snapshot.drops)
            && snapshot.drops > previous
        {
            warnings.push(StorageWarning {
                alert: StorageAlert::QueueDrops,
                message: format!(
                    "{} rows dropped from full queues since the previous check \
                     (prxwaf_budget_events_total, subsystem queue)",
                    snapshot.drops - previous
                ),
            });
        }
        if let Some(previous) = self.last_errors.replace(snapshot.write_errors)
            && snapshot.write_errors > previous
        {
            warnings.push(StorageWarning {
                alert: StorageAlert::WriteErrors,
                message: format!(
                    "{} rows failed to write since the previous check \
                     (prxwaf_storage_write_rows_total, result error)",
                    snapshot.write_errors - previous
                ),
            });
        }
        if thresholds.database_max_bytes > 0
            && let Some(bytes) = snapshot.database_bytes
            && bytes >= thresholds.database_max_bytes
        {
            warnings.push(StorageWarning {
                alert: StorageAlert::DatabaseSize,
                message: format!(
                    "database holds {bytes} bytes (alert at {} bytes)",
                    thresholds.database_max_bytes
                ),
            });
        }
        warnings
    }
}

/// What one alert evaluation looks at.
#[derive(Debug, Clone, Default)]
struct StorageSnapshot {
    /// `(queue, depth, capacity)`.
    queues: Vec<(QueueGauge, i64, i64)>,
    /// Queue-drop total so far.
    drops: u64,
    /// Failed-row total so far.
    write_errors: u64,
    /// Database size, when it could be read.
    database_bytes: Option<u64>,
}

fn publish_storage_warnings(warnings: &[StorageWarning]) {
    for alert in StorageAlert::ALL {
        let raised = i64::from(warnings.iter().any(|w| w.alert == alert));
        if let Some(slot) = STORAGE_ALERTS.get(alert.index()) {
            slot.store(raised, Ordering::Relaxed);
        }
    }
    *STORAGE_WARNINGS.write() = warnings.to_vec();
}

/// The storage warnings of the latest evaluation (empty before the first).
#[must_use]
pub fn storage_warnings() -> Vec<StorageWarning> {
    STORAGE_WARNINGS.read().clone()
}

/// Whether the Prometheus metrics registry has been installed in this process.
#[must_use]
pub fn metrics_enabled() -> bool {
    metrics().is_some()
}

/// Rows dropped from every full queue so far (`subsystem="queue"` budget
/// events), or `0` with metrics disabled.
#[must_use]
pub fn queue_drop_total() -> u64 {
    metrics().map_or(0, |m| {
        BudgetEvent::ALL
            .iter()
            .filter(|event| event.labels().0 == "queue")
            .filter_map(|event| m.state.budget.get(event.index()))
            .map(|c| c.load(Ordering::Relaxed))
            .fold(0, u64::saturating_add)
    })
}

/// Rows whose background write failed so far, or `0` with metrics disabled.
fn write_error_total() -> u64 {
    QueueGauge::ALL
        .iter()
        .map(|queue| storage_write_rows(*queue, WriteResult::Error))
        .fold(0, u64::saturating_add)
}

// ─────────────────────────────────────────────────────────────────────────────
// Histogram bucket layouts — explicit, not the library defaults
// ─────────────────────────────────────────────────────────────────────────────

/// Upper bounds, in **nanoseconds**, for the per-lane detection histogram.
///
/// The library's default buckets start at 5 ms, which would put every clean
/// small request in the first bucket and tell an operator nothing. Detection
/// work on this proxy runs from ~40 µs (Lane 2 on a small GET) to ~100 ms
/// (Lane 1 on a 1 MiB body) — see `tests/perf/RESULTS.md` — so the layout is
/// 1 µs to 1 s in roughly half-decade steps, which resolves both ends.
///
/// Bounds are integers in nanoseconds so bucketing is an integer comparison
/// against a [`Duration::as_nanos`], with no float conversion on the hot path.
const LANE_BUCKETS_NANOS: [u64; 18] = [
    1_000,
    2_500,
    5_000,
    10_000,
    25_000,
    50_000,
    100_000,
    250_000,
    500_000,
    1_000_000,
    2_500_000,
    5_000_000,
    10_000_000,
    25_000_000,
    50_000_000,
    100_000_000,
    500_000_000,
    1_000_000_000,
];

/// Upper bounds, in nanoseconds, for end-to-end request duration.
///
/// Wider and coarser than [`LANE_BUCKETS_NANOS`] because it includes the
/// upstream round trip: the interesting range is 0.5 ms to 30 s, and the top
/// bucket has to be able to hold a request sitting on an upstream that has no
/// timeout configured (which is the shipped default — `docs/dos-budget.md`
/// §5.1).
const REQUEST_BUCKETS_NANOS: [u64; 16] = [
    500_000,
    1_000_000,
    2_500_000,
    5_000_000,
    10_000_000,
    25_000_000,
    50_000_000,
    100_000_000,
    250_000_000,
    500_000_000,
    1_000_000_000,
    2_500_000_000,
    5_000_000_000,
    10_000_000_000,
    30_000_000_000,
    60_000_000_000,
];

/// Lock-free histogram over a fixed bound layout.
///
/// **Storage is one count per bucket, not a running total.** An observation
/// increments exactly one slot; the cumulative form Prometheus publishes is
/// produced by the encoder, at scrape time, from these. Saying "cumulative"
/// here is what made the exposition wrong once already — see
/// [`Self::snapshot`].
///
/// `counts` has one slot per bound plus one for the `+Inf` overflow. The sum is
/// kept in integer nanoseconds rather than as a float, because there is no
/// stable atomic `f64` add; it is divided into seconds only at scrape time. A
/// `u64` of nanoseconds saturates after ~584 years of accumulated observed
/// time, which is not a bound anyone will reach.
#[derive(Debug)]
struct AtomicHistogram {
    bounds: &'static [u64],
    counts: Box<[AtomicU64]>,
    sum_nanos: AtomicU64,
    count: AtomicU64,
}

impl AtomicHistogram {
    fn new(bounds: &'static [u64]) -> Self {
        let counts = (0..=bounds.len()).map(|_| AtomicU64::new(0)).collect();
        Self {
            bounds,
            counts,
            sum_nanos: AtomicU64::new(0),
            count: AtomicU64::new(0),
        }
    }

    /// Record one observation. Two relaxed `fetch_add`s plus one on the bucket;
    /// the bucket search is a linear scan over at most 18 `u64` comparisons,
    /// which is branch-predictable and beats a binary search at this size.
    fn observe(&self, nanos: u64) {
        let slot = self
            .bounds
            .iter()
            .position(|&b| nanos <= b)
            .unwrap_or(self.bounds.len());
        if let Some(bucket) = self.counts.get(slot) {
            bucket.fetch_add(1, Ordering::Relaxed);
        }
        self.sum_nanos.fetch_add(nanos, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
    }

    /// `(sum_seconds, count, per_bucket_counts)` in the shape
    /// [`prometheus_client::encoding::MetricEncoder::encode_histogram`] wants.
    ///
    /// # The values are per bucket, not cumulative
    ///
    /// Prometheus *publishes* cumulative buckets, but `encode_histogram` is the
    /// thing that makes them cumulative — it keeps a running total across the
    /// slice it is handed (`prometheus-client-0.25.0/src/encoding/text.rs:422`),
    /// exactly as the library's own `Histogram` expects, since that stores one
    /// count per bucket too. Accumulating here as well published every bucket
    /// summed twice, which is silently wrong rather than obviously wrong: the
    /// series still rises, so it still looks like a histogram, and every
    /// `histogram_quantile` computed from it is a fabrication.
    ///
    /// So this returns the slots verbatim. That is also the cheaper shape —
    /// [`Self::observe`] increments exactly one slot, so reading them back
    /// unchanged is the identity, with no arithmetic to get wrong.
    ///
    /// # The last bound is `f64::INFINITY`
    ///
    /// The text encoder of `prometheus_client` 0.25.2 emits the literal `+Inf`
    /// only for `f64::INFINITY` (`encoding/text.rs:429`). Any other bound goes
    /// to the numeric branch: `f64::MAX`, which 0.25.1 matched instead, comes
    /// out as `le="1.7976931348623157e308"`, and a histogram without an
    /// `le="+Inf"` bucket is not a valid histogram in either the Prometheus
    /// text format or `OpenMetrics`.
    ///
    /// # Concurrency
    ///
    /// The counts are read one at a time, so a scrape concurrent with traffic
    /// can observe a bucket total slightly ahead of `count`. Prometheus already
    /// treats a histogram scrape as approximate for exactly this reason, and the
    /// alternative — a lock around the whole observation — is the cost this
    /// module exists to avoid.
    fn snapshot(&self) -> (f64, u64, Vec<(f64, u64)>) {
        let mut buckets = Vec::with_capacity(self.bounds.len() + 1);
        for (i, bound) in self.bounds.iter().enumerate() {
            let count = self.counts.get(i).map_or(0, |c| c.load(Ordering::Relaxed));
            buckets.push((nanos_to_seconds(*bound), count));
        }
        // The catch-all slot for observations past the last bound.
        let overflow = self
            .counts
            .get(self.bounds.len())
            .map_or(0, |c| c.load(Ordering::Relaxed));
        buckets.push((f64::INFINITY, overflow));
        let sum = nanos_to_seconds(self.sum_nanos.load(Ordering::Relaxed));
        (sum, self.count.load(Ordering::Relaxed), buckets)
    }
}

/// Nanoseconds to seconds. Split into whole seconds and the remainder so a
/// large accumulated sum does not lose its sub-second part to `f64` rounding.
#[allow(clippy::cast_precision_loss)]
fn nanos_to_seconds(nanos: u64) -> f64 {
    if nanos == u64::MAX {
        return f64::INFINITY;
    }
    let secs = nanos / 1_000_000_000;
    let rest = nanos % 1_000_000_000;
    secs as f64 + (rest as f64) / 1e9
}

// ─────────────────────────────────────────────────────────────────────────────
// Host label slots — the only dynamic label, and it is bounded
// ─────────────────────────────────────────────────────────────────────────────

/// An interned `host` label. Cheap to copy, cheap to index with; the only way
/// to obtain one is [`resolve_host`], which enforces the bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostSlot(usize);

impl HostSlot {
    /// The fold-everything-else slot. Also what an unresolved host reports as,
    /// so a code path that never calls [`resolve_host`] still produces a valid
    /// (if uninformative) series rather than a wrong one.
    pub const OTHER: Self = Self(usize::MAX);
    /// Requests that matched no configured host, exported as
    /// `host="__unrouted__"`. Fixed, so a client that sends hostnames of its
    /// own choosing can neither name a series nor use up a slot.
    pub const UNROUTED: Self = Self(usize::MAX - 1);
    /// Hosts whose name is not hostname, IP-literal and port syntax, exported
    /// as `host="__invalid__"`. Only [`resolve_host`] returns it.
    pub const INVALID: Self = Self(usize::MAX - 2);

    /// The slot's index in the per-host tables: an interned host's own cell,
    /// or one of the fixed slots after the table, in [`FIXED_HOST_LABELS`]
    /// order.
    const fn index(self, capacity: usize) -> usize {
        let fixed = usize::MAX - self.0;
        if fixed < FIXED_HOST_LABELS.len() {
            capacity + fixed
        } else {
            self.0
        }
    }
}

impl Default for HostSlot {
    fn default() -> Self {
        Self::OTHER
    }
}

/// The label value used for every host past `max_host_labels`.
const OTHER_HOST_LABEL: &str = "__other__";

/// The label values of the fixed slots after the host table, in the order of
/// their indices: [`HostSlot::OTHER`], [`HostSlot::UNROUTED`],
/// [`HostSlot::INVALID`]. Always exported, so the series count does not
/// depend on traffic.
const FIXED_HOST_LABELS: [&str; 3] = [OTHER_HOST_LABEL, "__unrouted__", "__invalid__"];

/// The longest `host` value interned: a 253-byte DNS name plus `:` and a
/// five-digit port.
const MAX_HOST_LABEL_BYTES: usize = 259;

/// Whether `host` may be exported as a `host` label value.
///
/// Accepted: a DNS-style name (ASCII letters, digits, `-`, `_` and `.`), an
/// IPv4 address, or an IPv6 literal, bracketed or bare, optionally followed by
/// `:` and a port of one to five digits.
///
/// None of these can contain `"`, `\`, a newline or any other character a
/// label value would need escaped, so an accepted value is safe whatever the
/// encoder does. A leading `__` is refused too: that prefix belongs to the
/// fixed slots, and a configured host must not be able to pose as one.
#[must_use]
pub fn host_label_is_valid(host: &str) -> bool {
    fn port(digits: &str) -> bool {
        (1..=5).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
    }
    fn ip6(addr: &str) -> bool {
        !addr.is_empty() && addr.bytes().all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
    }
    fn name(host: &str) -> bool {
        !host.is_empty()
            && !host.starts_with("__")
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    }
    if host.is_empty() || host.len() > MAX_HOST_LABEL_BYTES {
        return false;
    }
    if let Some(rest) = host.strip_prefix('[') {
        return rest
            .split_once(']')
            .is_some_and(|(addr, tail)| ip6(addr) && (tail.is_empty() || tail.strip_prefix(':').is_some_and(port)));
    }
    match host.matches(':').count() {
        0 => name(host),
        1 => host
            .split_once(':')
            .is_some_and(|(host, digits)| name(host) && port(digits)),
        _ => ip6(host),
    }
}

/// Lock-free, bounded, append-only host interner.
///
/// Open addressing over `OnceLock` cells: a lookup is a hash plus a short probe
/// of acquire loads, and a first-time insert is a `OnceLock::set`, which is a
/// compare-and-swap. Nothing here takes a lock, in either direction, which
/// matters because this runs once per request on every worker thread.
///
/// Append-only is the right shape: hosts are added by config reload and removed
/// approximately never, and a slot that stops receiving traffic costs one stale
/// series until the process restarts — which is what Prometheus expects anyway.
#[derive(Debug)]
struct HostSlots {
    cells: Box<[OnceLock<Box<str>>]>,
    used: AtomicUsize,
    max: usize,
    /// Set the first time a host was actually turned away into `__other__`
    /// because the table was full.
    ///
    /// **Not** `used >= max`: a node with exactly `max_host_labels` hostnames
    /// fills the table and folds nothing, and reporting that as a fold would
    /// send an operator to change a setting that is already right. This says
    /// what happened, not what could have.
    ///
    /// Deliberately excludes the `max == 0` posture, which means "fold
    /// everything" and is a configuration, not a surprise.
    folded: std::sync::atomic::AtomicBool,
}

impl HostSlots {
    /// Capacity is the smallest power of two that is at least twice `max`, so
    /// the table never runs above 50% load and probes stay short.
    fn new(max: usize) -> Self {
        let mut capacity = 8usize;
        while capacity < max.saturating_mul(2).max(8) {
            match capacity.checked_mul(2) {
                Some(next) => capacity = next,
                None => break,
            }
        }
        let cells = (0..capacity).map(|_| OnceLock::new()).collect();
        Self {
            cells,
            used: AtomicUsize::new(0),
            max,
            folded: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Note that a host was turned away, for [`host_labels_folding`].
    ///
    /// Load before store so that after the first fold this is a relaxed read of
    /// a line every worker thread holds shared, rather than a write that bounces
    /// it between them on every folded request. The flag is one-way, so a lost
    /// race merely means the next folded request sets it.
    #[inline]
    fn note_fold(&self) {
        if !self.folded.load(Ordering::Relaxed) {
            self.folded.store(true, Ordering::Relaxed);
        }
    }

    const fn capacity(&self) -> usize {
        self.cells.len()
    }

    /// FNV-1a. Chosen over `DefaultHasher` because it is stable across releases
    /// (so a slot keeps its identity in a restarted process reading the same
    /// config) and needs no allocation or state.
    fn hash(host: &str) -> usize {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in host.as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        usize::try_from(h).unwrap_or(usize::MAX)
    }

    /// Resolve `host` to its slot, claiming a free one if there is room.
    /// Returns [`HostSlot::INVALID`] for a name [`host_label_is_valid`]
    /// refuses, and [`HostSlot::OTHER`] once `max` distinct hosts have been
    /// seen.
    fn resolve(&self, host: &str) -> HostSlot {
        if !host_label_is_valid(host) {
            return HostSlot::INVALID;
        }
        let capacity = self.capacity();
        if self.max == 0 || capacity == 0 {
            return HostSlot::OTHER;
        }
        let mask = capacity - 1;
        let start = Self::hash(host) & mask;
        for probe in 0..capacity {
            let idx = (start + probe) & mask;
            let Some(cell) = self.cells.get(idx) else {
                self.note_fold();
                return HostSlot::OTHER;
            };
            if let Some(existing) = cell.get() {
                if existing.as_ref() == host {
                    return HostSlot(idx);
                }
                continue;
            }
            // Free cell. Reserve before claiming, so two threads racing on the
            // last free slot cannot both win: the loser sees `used > max` and
            // folds into `__other__`.
            if self.used.fetch_add(1, Ordering::AcqRel) >= self.max {
                self.used.fetch_sub(1, Ordering::AcqRel);
                self.note_fold();
                return HostSlot::OTHER;
            }
            if cell.set(host.into()).is_ok() {
                return HostSlot(idx);
            }
            // Another thread claimed this cell between the load and the set.
            // Give the reservation back and re-examine it: it may hold our own
            // host, and if it does not the probe continues.
            self.used.fetch_sub(1, Ordering::AcqRel);
            if cell.get().is_some_and(|existing| existing.as_ref() == host) {
                return HostSlot(idx);
            }
        }
        // Every cell probed and none was free or ours. Capacity is twice `max`,
        // so this is only reachable once the table is full.
        self.note_fold();
        HostSlot::OTHER
    }

    /// The label value for a slot index, for exposition.
    fn label(&self, idx: usize) -> &str {
        if let Some(fixed) = idx.checked_sub(self.capacity()) {
            return FIXED_HOST_LABELS.get(fixed).copied().unwrap_or(OTHER_HOST_LABEL);
        }
        self.cells
            .get(idx)
            .and_then(|cell| cell.get())
            .map_or(OTHER_HOST_LABEL, |name| name.as_ref())
    }

    /// Slot indices that have been claimed, plus the fixed slots after the
    /// table.
    fn occupied(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.capacity())
            .filter(|idx| self.cells.get(*idx).is_some_and(|c| c.get().is_some()))
            .chain(self.capacity()..self.capacity() + FIXED_HOST_LABELS.len())
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// The metric storage
// ─────────────────────────────────────────────────────────────────────────────

/// Every counter and histogram, in flat tables indexed by the label
/// enumerations. Shared by `Arc` between the record sites and the exposition
/// collector.
#[derive(Debug)]
pub struct MetricsState {
    hosts: HostSlots,
    /// `host_slot * 4 + action`.
    requests: Box<[AtomicU64]>,
    /// `host_slot * 5 + status_class`.
    responses: Box<[AtomicU64]>,
    /// One histogram per host slot.
    request_duration: Box<[AtomicHistogram]>,
    /// `phase_index * 3 + verdict_action`.
    detections: Box<[AtomicU64]>,
    /// One histogram per [`Lane`].
    lane_duration: Box<[AtomicHistogram]>,
    /// One slot per [`BudgetEvent`].
    budget: Box<[AtomicU64]>,
    /// Request body bytes inspected, one slot per [`BodyBytesClass`].
    body_bytes: Box<[AtomicU64]>,
    /// One slot per [`QueueGauge`]. Signed because the increment and the
    /// decrement happen on different threads: a scrape that lands between a
    /// writer's decrement and its producer's increment can legitimately observe
    /// a transient −1, and clamping that to zero inside an unsigned type would
    /// hide a *real* pairing bug behind a plausible number. It is published
    /// clamped and stored honestly.
    queue_depth: Box<[AtomicI64]>,
    /// One slot per [`PoolGauge`], written by the sampler rather than by a
    /// record site.
    pool: Box<[AtomicI64]>,
    /// Requests whose Lane 2 verdict came back `degraded` — part of the request
    /// was never inspected.
    degraded: AtomicU64,
    /// The TLS certificates the listeners serve right now, replaced whole by
    /// the certificate reloader ([`set_tls_certificates`]).
    tls_certificates: parking_lot::RwLock<Vec<TlsCertificate>>,
    /// One slot per [`ChallengeEvent`].
    challenge_events: Box<[AtomicU64]>,
    /// One slot per [`ClearanceCheck`].
    clearance_checks: Box<[AtomicU64]>,
    /// Time from a challenge page to its verified solution.
    challenge_solve: AtomicHistogram,
    /// One histogram per [`QueueGauge`]: how long one background write took.
    storage_write_duration: Box<[AtomicHistogram]>,
    /// `queue_index * 2 + write_result`, in rows.
    storage_writes: Box<[AtomicU64]>,
    /// Rows the retention pruner deleted, one slot per [`RetentionTableLabel`].
    retention_deleted: Box<[AtomicU64]>,
}

impl MetricsState {
    fn new(max_hosts: usize) -> Self {
        let hosts = HostSlots::new(max_hosts);
        // The fixed slots (`__other__`, `__unrouted__`, `__invalid__`) live
        // past the table.
        let host_slots = hosts.capacity() + FIXED_HOST_LABELS.len();
        Self {
            requests: (0..host_slots * RequestAction::ALL.len())
                .map(|_| AtomicU64::new(0))
                .collect(),
            responses: (0..host_slots * StatusClass::ALL.len())
                .map(|_| AtomicU64::new(0))
                .collect(),
            request_duration: (0..host_slots)
                .map(|_| AtomicHistogram::new(&REQUEST_BUCKETS_NANOS))
                .collect(),
            detections: (0..(Phase::MAX_INDEX + 1) * VerdictAction::ALL.len())
                .map(|_| AtomicU64::new(0))
                .collect(),
            lane_duration: Lane::ALL
                .iter()
                .map(|_| AtomicHistogram::new(&LANE_BUCKETS_NANOS))
                .collect(),
            budget: BudgetEvent::ALL.iter().map(|_| AtomicU64::new(0)).collect(),
            body_bytes: BodyBytesClass::ALL.iter().map(|_| AtomicU64::new(0)).collect(),
            queue_depth: QueueGauge::ALL.iter().map(|_| AtomicI64::new(0)).collect(),
            pool: PoolGauge::ALL.iter().map(|_| AtomicI64::new(0)).collect(),
            degraded: AtomicU64::new(0),
            tls_certificates: parking_lot::RwLock::new(Vec::new()),
            challenge_events: ChallengeEvent::ALL.iter().map(|_| AtomicU64::new(0)).collect(),
            clearance_checks: ClearanceCheck::ALL.iter().map(|_| AtomicU64::new(0)).collect(),
            challenge_solve: AtomicHistogram::new(&SOLVE_BUCKETS_NANOS),
            storage_write_duration: QueueGauge::ALL
                .iter()
                .map(|_| AtomicHistogram::new(&STORAGE_WRITE_BUCKETS_NANOS))
                .collect(),
            storage_writes: (0..QueueGauge::ALL.len() * WriteResult::ALL.len())
                .map(|_| AtomicU64::new(0))
                .collect(),
            retention_deleted: RetentionTableLabel::ALL.iter().map(|_| AtomicU64::new(0)).collect(),
            hosts,
        }
    }

    fn bump(table: &[AtomicU64], idx: usize) {
        if let Some(slot) = table.get(idx) {
            slot.fetch_add(1, Ordering::Relaxed);
        }
    }

    const fn host_index(&self, host: HostSlot) -> usize {
        host.index(self.hosts.capacity())
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Exposition
// ─────────────────────────────────────────────────────────────────────────────

// Metric names carry the `prxwaf_` prefix literally rather than through
// `Registry::with_prefix`, so the name in this file is the name on the wire and
// `grep prxwaf_requests` finds both ends of it.

impl Collector for MetricsState {
    fn encode(&self, mut encoder: DescriptorEncoder) -> Result<(), std::fmt::Error> {
        self.encode_red(&mut encoder)?;
        self.encode_detections(&mut encoder)?;
        self.encode_lanes(&mut encoder)?;
        self.encode_budget(&mut encoder)?;
        self.encode_queues(&mut encoder)?;
        self.encode_tls(&mut encoder)?;
        self.encode_challenge(&mut encoder)?;
        self.encode_storage(&mut encoder)?;
        Ok(())
    }
}

impl MetricsState {
    fn encode_red(&self, encoder: &mut DescriptorEncoder) -> Result<(), std::fmt::Error> {
        let mut requests = encoder.encode_descriptor(
            "prxwaf_requests",
            "Requests the WAF reached a decision on, by host and decision",
            None,
            MetricType::Counter,
        )?;
        for slot in self.hosts.occupied() {
            let host = self.hosts.label(slot);
            for action in RequestAction::ALL {
                let idx = slot * RequestAction::ALL.len() + action.index();
                let value = self.requests.get(idx).map_or(0, |c| c.load(Ordering::Relaxed));
                let labels = [("host", host), ("action", action.label())];
                let mut family = requests.encode_family(&labels)?;
                family.encode_counter::<NoLabelSet, u64, u64>(&value, None)?;
            }
        }

        let mut responses = encoder.encode_descriptor(
            "prxwaf_responses",
            "Responses delivered downstream, by host and status class",
            None,
            MetricType::Counter,
        )?;
        for slot in self.hosts.occupied() {
            let host = self.hosts.label(slot);
            for class in StatusClass::ALL {
                let idx = slot * StatusClass::ALL.len() + class.index();
                let value = self.responses.get(idx).map_or(0, |c| c.load(Ordering::Relaxed));
                let labels = [("host", host), ("status", class.label())];
                let mut family = responses.encode_family(&labels)?;
                family.encode_counter::<NoLabelSet, u64, u64>(&value, None)?;
            }
        }

        let mut duration = encoder.encode_descriptor(
            "prxwaf_request_duration_seconds",
            "End-to-end time from the WAF accepting a request to it finishing, by host",
            None,
            MetricType::Histogram,
        )?;
        for slot in self.hosts.occupied() {
            let Some(hist) = self.request_duration.get(slot) else {
                continue;
            };
            let (sum, count, buckets) = hist.snapshot();
            let labels = [("host", self.hosts.label(slot))];
            let mut family = duration.encode_family(&labels)?;
            family.encode_histogram::<NoLabelSet>(sum, count, &buckets, None)?;
        }
        Ok(())
    }

    fn encode_detections(&self, encoder: &mut DescriptorEncoder) -> Result<(), std::fmt::Error> {
        let mut detections = encoder.encode_descriptor(
            "prxwaf_detections",
            "Detections by the phase that produced them and the action taken",
            None,
            MetricType::Counter,
        )?;
        for phase in Phase::ALL {
            for action in VerdictAction::ALL {
                let idx = phase.index() * VerdictAction::ALL.len() + action.index();
                let value = self.detections.get(idx).map_or(0, |c| c.load(Ordering::Relaxed));
                let labels = [("phase", phase.metric_label()), ("action", action.label())];
                let mut family = detections.encode_family(&labels)?;
                family.encode_counter::<NoLabelSet, u64, u64>(&value, None)?;
            }
        }

        let mut degraded = encoder.encode_descriptor(
            "prxwaf_degraded_requests",
            "Requests whose semantic verdict was degraded: part of the request was never inspected",
            None,
            MetricType::Counter,
        )?;
        let value = self.degraded.load(Ordering::Relaxed);
        degraded.encode_counter::<NoLabelSet, u64, u64>(&value, None)?;
        Ok(())
    }

    fn encode_lanes(&self, encoder: &mut DescriptorEncoder) -> Result<(), std::fmt::Error> {
        let mut lanes = encoder.encode_descriptor(
            "prxwaf_inspection_duration_seconds",
            "Time spent inside one detection chain, per request phase it ran in",
            None,
            MetricType::Histogram,
        )?;
        for lane in Lane::ALL {
            let Some(hist) = self.lane_duration.get(lane.index()) else {
                continue;
            };
            let (sum, count, buckets) = hist.snapshot();
            let labels = [("lane", lane.label())];
            let mut family = lanes.encode_family(&labels)?;
            family.encode_histogram::<NoLabelSet>(sum, count, &buckets, None)?;
        }
        Ok(())
    }

    fn encode_budget(&self, encoder: &mut DescriptorEncoder) -> Result<(), std::fmt::Error> {
        let mut budget = encoder.encode_descriptor(
            "prxwaf_budget_events",
            "Times a bounded resource was reached and the documented exceed behaviour ran \
             (see docs/dos-budget.md)",
            None,
            MetricType::Counter,
        )?;
        for event in BudgetEvent::ALL {
            let (subsystem, limit) = event.labels();
            let value = self.budget.get(event.index()).map_or(0, |c| c.load(Ordering::Relaxed));
            let labels = [("subsystem", subsystem), ("limit", limit)];
            let mut family = budget.encode_family(&labels)?;
            family.encode_counter::<NoLabelSet, u64, u64>(&value, None)?;
        }

        let mut body_bytes = encoder.encode_descriptor(
            "prxwaf_request_body_bytes",
            "Request body bytes the WAF inspected, by what they were: data counted against \
             content_security.body.max_data_bytes (parsed, multipart_fields, text) or not \
             (multipart_files, opaque)",
            None,
            MetricType::Counter,
        )?;
        for class in BodyBytesClass::ALL {
            let value = self
                .body_bytes
                .get(class.index())
                .map_or(0, |c| c.load(Ordering::Relaxed));
            let labels = [("class", class.label())];
            let mut family = body_bytes.encode_family(&labels)?;
            family.encode_counter::<NoLabelSet, u64, u64>(&value, None)?;
        }
        Ok(())
    }

    fn encode_queues(&self, encoder: &mut DescriptorEncoder) -> Result<(), std::fmt::Error> {
        let mut depth = encoder.encode_descriptor(
            "prxwaf_queue_depth",
            "Items handed to a background writer and not yet written — the queue in front of \
             the database, before anything is dropped",
            None,
            MetricType::Gauge,
        )?;
        for queue in QueueGauge::ALL {
            // Clamped at the boundary, not in storage: see `queue_depth`.
            let value = self
                .queue_depth
                .get(queue.index())
                .map_or(0, |g| g.load(Ordering::Relaxed))
                .max(0);
            let labels = [("queue", queue.label())];
            let mut family = depth.encode_family(&labels)?;
            family.encode_gauge(&value)?;
        }

        let mut pool = encoder.encode_descriptor(
            "prxwaf_db_pool",
            "Database connection pool occupancy, sampled: connections owned, and of those, idle",
            None,
            MetricType::Gauge,
        )?;
        for gauge in PoolGauge::ALL {
            let value = self.pool.get(gauge.index()).map_or(0, |g| g.load(Ordering::Relaxed));
            let labels = [("state", gauge.label())];
            let mut family = pool.encode_family(&labels)?;
            family.encode_gauge(&value)?;
        }
        Ok(())
    }
}

impl MetricsState {
    fn encode_storage(&self, encoder: &mut DescriptorEncoder) -> Result<(), std::fmt::Error> {
        let mut duration = encoder.encode_descriptor(
            "prxwaf_storage_write_duration_seconds",
            "Time one background write took, by queue: a multi-row insert, a single-row insert, \
             or an append to the audit-log file",
            None,
            MetricType::Histogram,
        )?;
        for queue in QueueGauge::ALL {
            let Some(hist) = self.storage_write_duration.get(queue.index()) else {
                continue;
            };
            let (sum, count, buckets) = hist.snapshot();
            let labels = [("queue", queue.label())];
            let mut family = duration.encode_family(&labels)?;
            family.encode_histogram::<NoLabelSet>(sum, count, &buckets, None)?;
        }

        let mut rows = encoder.encode_descriptor(
            "prxwaf_storage_write_rows",
            "Rows a background writer took off its queue, by queue and whether the write succeeded",
            None,
            MetricType::Counter,
        )?;
        for queue in QueueGauge::ALL {
            for result in WriteResult::ALL {
                let idx = queue.index() * WriteResult::ALL.len() + result.index();
                let value = self.storage_writes.get(idx).map_or(0, |c| c.load(Ordering::Relaxed));
                let labels = [("queue", queue.label()), ("result", result.label())];
                let mut family = rows.encode_family(&labels)?;
                family.encode_counter::<NoLabelSet, u64, u64>(&value, None)?;
            }
        }

        let mut capacity = encoder.encode_descriptor(
            "prxwaf_queue_capacity",
            "Items a background-writer queue holds before it drops; prxwaf_queue_depth over this \
             is how full it is",
            None,
            MetricType::Gauge,
        )?;
        for queue in QueueGauge::ALL {
            let value = queue_capacity(queue);
            let labels = [("queue", queue.label())];
            let mut family = capacity.encode_family(&labels)?;
            family.encode_gauge(&value)?;
        }

        let mut retention = encoder.encode_descriptor(
            "prxwaf_retention_deleted_rows",
            "Rows the retention pruner deleted, by table",
            None,
            MetricType::Counter,
        )?;
        for table in RetentionTableLabel::ALL {
            let value = self
                .retention_deleted
                .get(table.index())
                .map_or(0, |c| c.load(Ordering::Relaxed));
            let labels = [("table", table.label())];
            let mut family = retention.encode_family(&labels)?;
            family.encode_counter::<NoLabelSet, u64, u64>(&value, None)?;
        }

        let mut alerts = encoder.encode_descriptor(
            "prxwaf_storage_alert",
            "1 while a storage alert is raised (queue backlog, queue drops, write errors, \
             database size); the thresholds are the [storage] alert_* settings",
            None,
            MetricType::Gauge,
        )?;
        for alert in StorageAlert::ALL {
            let value = STORAGE_ALERTS
                .get(alert.index())
                .map_or(0, |g| g.load(Ordering::Relaxed));
            let labels = [("alert", alert.label())];
            let mut family = alerts.encode_family(&labels)?;
            family.encode_gauge(&value)?;
        }
        Ok(())
    }
}

impl MetricsState {
    fn encode_challenge(&self, encoder: &mut DescriptorEncoder) -> Result<(), std::fmt::Error> {
        let mut events = encoder.encode_descriptor(
            "prxwaf_challenge_events",
            "Interactive challenge steps: pages issued, solutions verified, solutions refused, and \
             matching requests given the non-interactive policy",
            None,
            MetricType::Counter,
        )?;
        for event in ChallengeEvent::ALL {
            let value = self
                .challenge_events
                .get(event.index())
                .map_or(0, |c| c.load(Ordering::Relaxed));
            let labels = [("event", event.label())];
            let mut family = events.encode_family(&labels)?;
            family.encode_counter::<NoLabelSet, u64, u64>(&value, None)?;
        }

        let mut checks = encoder.encode_descriptor(
            "prxwaf_challenge_clearance_checks",
            "Clearance cookies checked on requests matching a challenge rule, by result",
            None,
            MetricType::Counter,
        )?;
        for result in ClearanceCheck::ALL {
            let value = self
                .clearance_checks
                .get(result.index())
                .map_or(0, |c| c.load(Ordering::Relaxed));
            let labels = [("result", result.label())];
            let mut family = checks.encode_family(&labels)?;
            family.encode_counter::<NoLabelSet, u64, u64>(&value, None)?;
        }

        let mut solve = encoder.encode_descriptor(
            "prxwaf_challenge_solve_seconds",
            "Time from a challenge page being answered to its solution being verified",
            None,
            MetricType::Histogram,
        )?;
        let (sum, count, buckets) = self.challenge_solve.snapshot();
        solve.encode_histogram::<NoLabelSet>(sum, count, &buckets, None)?;
        Ok(())
    }

    fn encode_tls(&self, encoder: &mut DescriptorEncoder) -> Result<(), std::fmt::Error> {
        let certificates = self.tls_certificates.read().clone();
        let mut family = encoder.encode_descriptor(
            "prxwaf_tls_certificate_not_after_seconds",
            "Expiry (notAfter, Unix seconds) of each TLS certificate the listeners serve, by the \
             name it is reported under and where it came from",
            None,
            MetricType::Gauge,
        )?;
        for cert in &certificates {
            let labels = [("name", cert.name.as_str()), ("source", cert.source)];
            let mut series = family.encode_family(&labels)?;
            series.encode_gauge(&cert.not_after_unix)?;
        }
        Ok(())
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Process-global handle
// ─────────────────────────────────────────────────────────────────────────────

/// The registry plus the storage it exposes.
#[derive(Debug)]
pub struct Metrics {
    state: std::sync::Arc<MetricsState>,
    registry: Registry,
}

impl Metrics {
    fn new(max_hosts: usize) -> Self {
        let state = std::sync::Arc::new(MetricsState::new(max_hosts));
        let mut registry = Registry::default();
        registry.register_collector(Box::new(StateCollector(std::sync::Arc::clone(&state))));
        Self { state, registry }
    }

    /// Render the current values in the Prometheus text exposition format.
    pub fn encode(&self) -> Result<String, std::fmt::Error> {
        let mut out = String::new();
        prometheus_client::encoding::text::encode(&mut out, &self.registry)?;
        Ok(out)
    }
}

/// `Collector` is implemented on this wrapper rather than on `Arc<MetricsState>`
/// directly so the blanket `impl Collector for Arc<T>` is not what gets used —
/// the wrapper keeps the registry's ownership of the storage explicit.
#[derive(Debug)]
struct StateCollector(std::sync::Arc<MetricsState>);

impl Collector for StateCollector {
    fn encode(&self, encoder: DescriptorEncoder) -> Result<(), std::fmt::Error> {
        self.0.encode(encoder)
    }
}

static METRICS: OnceLock<Metrics> = OnceLock::new();

/// Bring metrics up. Returns `false` when `config.enabled` is `false` (nothing
/// is allocated and every record site stays a no-op) or when metrics were
/// already initialised.
///
/// Idempotent by construction: a second call cannot replace the storage, which
/// keeps counters monotonic across a config reload.
pub fn init(config: &MetricsConfig) -> bool {
    if !config.enabled {
        return false;
    }
    METRICS.set(Metrics::new(config.effective_max_hosts())).is_ok()
}

/// The live metrics, or `None` when disabled. One acquire load.
#[inline]
#[must_use]
pub fn metrics() -> Option<&'static Metrics> {
    METRICS.get()
}

/// Whether recording is active. Cheap enough to gate a `Instant::now()` on.
#[inline]
#[must_use]
pub fn enabled() -> bool {
    METRICS.get().is_some()
}

/// Render the exposition, or `None` when metrics are disabled.
pub fn encode() -> Option<Result<String, std::fmt::Error>> {
    metrics().map(Metrics::encode)
}

/// Whether at least one hostname has been turned away into `host="__other__"`
/// because `max_host_labels` was already spent.
///
/// The fold is the mechanism that makes this process's series count a property
/// of its configuration rather than of its traffic, so it is not a fault — but
/// it is invisible from both surfaces once it happens. `__other__` cannot name
/// what is inside it without undoing the bound, and the log carries the real
/// host with no indication of which bucket it landed in. An operator whose node
/// fronts more sites than the bound therefore reads `__other__` as a small tail
/// forever, and every per-host panel they build silently omits the remainder.
///
/// Exposed so the scrape endpoint can say so once. Deliberately reports
/// `false` under `max_host_labels = 0`, which is the documented "fold
/// everything" posture: the operator asked for it and the startup broadcast
/// already stated it.
///
/// Two relaxed loads. Called from the scrape handler, never from the request
/// path.
#[must_use]
pub fn host_labels_folding() -> bool {
    metrics().is_some_and(|m| m.state.hosts.folded.load(Ordering::Relaxed))
}

/// The effective `max_host_labels` this process is running with, for the
/// message [`host_labels_folding`] justifies. Zero when metrics are off.
#[must_use]
pub fn host_label_bound() -> usize {
    metrics().map_or(0, |m| m.state.hosts.max)
}

// ─────────────────────────────────────────────────────────────────────────────
// Recording API — the only way to write a metric
// ─────────────────────────────────────────────────────────────────────────────

/// Intern a configured host name into its label slot: once when the host is
/// registered, and once per request that routed to it.
///
/// Takes the [`HostConfig`] itself rather than a string, so passing a client's
/// string cannot happen by accident: it takes a deliberate construction. This
/// is a guard against slips, not a boundary. `HostConfig` has public fields and
/// a `Default`, so code that builds one from client input would compile; keep
/// every caller to a configuration the router holds. A request that matched no
/// route is counted under [`HostSlot::UNROUTED`].
/// A name [`host_label_is_valid`] refuses is exported as `host="__invalid__"`
/// ([`HostSlot::INVALID`]), and hosts past `max_host_labels` collapse to
/// [`HostSlot::OTHER`], which is exported as `host="__other__"`.
#[inline]
#[must_use]
pub fn resolve_host(host: &HostConfig) -> HostSlot {
    metrics().map_or(HostSlot::OTHER, |m| m.state.hosts.resolve(&host.host))
}

/// Protocol of a completed proxy request for internal traffic accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficProtocol {
    Http1,
    Http2,
    Http3,
}

/// Process-lifetime atomic request completion counters, updated unconditionally
/// on every proxy completion regardless of whether `[metrics] enabled` is true.
struct ProcessTrafficCounters {
    total_requests: AtomicU64,
    allowed_requests: AtomicU64,
    blocked_requests: AtomicU64,
    challenged_requests: AtomicU64,
    cached_requests: AtomicU64,
    error_requests: AtomicU64,
    early_terminated_requests: AtomicU64,
    protocol_h1: AtomicU64,
    protocol_h2: AtomicU64,
    protocol_h3: AtomicU64,
}

impl ProcessTrafficCounters {
    const fn new() -> Self {
        Self {
            total_requests: AtomicU64::new(0),
            allowed_requests: AtomicU64::new(0),
            blocked_requests: AtomicU64::new(0),
            challenged_requests: AtomicU64::new(0),
            cached_requests: AtomicU64::new(0),
            error_requests: AtomicU64::new(0),
            early_terminated_requests: AtomicU64::new(0),
            protocol_h1: AtomicU64::new(0),
            protocol_h2: AtomicU64::new(0),
            protocol_h3: AtomicU64::new(0),
        }
    }
}

static PROCESS_TRAFFIC: ProcessTrafficCounters = ProcessTrafficCounters::new();

/// Snapshot of process-wide completed traffic counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficSnapshot {
    pub total_requests: u64,
    pub allowed_requests: u64,
    pub blocked_requests: u64,
    pub challenged_requests: u64,
    pub cached_requests: u64,
    pub error_requests: u64,
    pub early_terminated_requests: u64,
    pub protocol_h1: u64,
    pub protocol_h2: u64,
    pub protocol_h3: u64,
}

/// Per-host traffic delta accumulated since the previous bucket flush.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostTrafficDelta {
    pub host_code: String,
    pub total_requests: u64,
    pub allowed_requests: u64,
    pub blocked_requests: u64,
    pub challenged_requests: u64,
    pub cached_requests: u64,
    pub error_requests: u64,
    pub early_terminated_requests: u64,
    pub protocol_h1: u64,
    pub protocol_h2: u64,
    pub protocol_h3: u64,
}

static HOST_TRAFFIC_DELTAS: OnceLock<parking_lot::Mutex<std::collections::HashMap<String, HostTrafficDelta>>> =
    OnceLock::new();

fn host_deltas() -> &'static parking_lot::Mutex<std::collections::HashMap<String, HostTrafficDelta>> {
    HOST_TRAFFIC_DELTAS.get_or_init(|| parking_lot::Mutex::new(std::collections::HashMap::new()))
}

/// Read the exact process-wide request completion counters.
#[must_use]
pub fn traffic_snapshot() -> TrafficSnapshot {
    TrafficSnapshot {
        total_requests: PROCESS_TRAFFIC.total_requests.load(Ordering::Relaxed),
        allowed_requests: PROCESS_TRAFFIC.allowed_requests.load(Ordering::Relaxed),
        blocked_requests: PROCESS_TRAFFIC.blocked_requests.load(Ordering::Relaxed),
        challenged_requests: PROCESS_TRAFFIC.challenged_requests.load(Ordering::Relaxed),
        cached_requests: PROCESS_TRAFFIC.cached_requests.load(Ordering::Relaxed),
        error_requests: PROCESS_TRAFFIC.error_requests.load(Ordering::Relaxed),
        early_terminated_requests: PROCESS_TRAFFIC.early_terminated_requests.load(Ordering::Relaxed),
        protocol_h1: PROCESS_TRAFFIC.protocol_h1.load(Ordering::Relaxed),
        protocol_h2: PROCESS_TRAFFIC.protocol_h2.load(Ordering::Relaxed),
        protocol_h3: PROCESS_TRAFFIC.protocol_h3.load(Ordering::Relaxed),
    }
}

/// Drain accumulated per-host deltas for persistence into `traffic_stats_buckets`.
#[must_use]
pub fn drain_host_traffic_deltas() -> Vec<HostTrafficDelta> {
    let taken = {
        let mut map = host_deltas().lock();
        if map.is_empty() {
            return Vec::new();
        }
        std::mem::take(&mut *map)
    };
    taken.into_values().collect()
}

/// Record one completed gateway request unconditionally (independent of
/// `[metrics] enabled`), covering protocol, decision, cache hit, HTTP error,
/// and early termination.
pub fn record_traffic_completion(
    host_code: &str,
    action: RequestAction,
    protocol: TrafficProtocol,
    status: Option<u16>,
    cached: bool,
    early_terminated: bool,
) {
    PROCESS_TRAFFIC.total_requests.fetch_add(1, Ordering::Relaxed);
    match action {
        RequestAction::Allow | RequestAction::LogOnly | RequestAction::Redirect => {
            PROCESS_TRAFFIC.allowed_requests.fetch_add(1, Ordering::Relaxed);
        }
        RequestAction::Block => {
            PROCESS_TRAFFIC.blocked_requests.fetch_add(1, Ordering::Relaxed);
        }
        RequestAction::Challenge => {
            PROCESS_TRAFFIC.challenged_requests.fetch_add(1, Ordering::Relaxed);
        }
    }
    if cached {
        PROCESS_TRAFFIC.cached_requests.fetch_add(1, Ordering::Relaxed);
    }
    let is_error = status.is_some_and(|code| code >= 500);
    if is_error {
        PROCESS_TRAFFIC.error_requests.fetch_add(1, Ordering::Relaxed);
    }
    if early_terminated {
        PROCESS_TRAFFIC
            .early_terminated_requests
            .fetch_add(1, Ordering::Relaxed);
    }
    match protocol {
        TrafficProtocol::Http1 => {
            PROCESS_TRAFFIC.protocol_h1.fetch_add(1, Ordering::Relaxed);
        }
        TrafficProtocol::Http2 => {
            PROCESS_TRAFFIC.protocol_h2.fetch_add(1, Ordering::Relaxed);
        }
        TrafficProtocol::Http3 => {
            PROCESS_TRAFFIC.protocol_h3.fetch_add(1, Ordering::Relaxed);
        }
    }

    let key = if host_code.is_empty() {
        "__unrouted__"
    } else {
        host_code
    };
    let mut map = host_deltas().lock();
    let entry = map.entry(key.to_owned()).or_insert_with(|| HostTrafficDelta {
        host_code: key.to_owned(),
        ..HostTrafficDelta::default()
    });
    entry.total_requests = entry.total_requests.saturating_add(1);
    match action {
        RequestAction::Allow | RequestAction::LogOnly | RequestAction::Redirect => {
            entry.allowed_requests = entry.allowed_requests.saturating_add(1);
        }
        RequestAction::Block => {
            entry.blocked_requests = entry.blocked_requests.saturating_add(1);
        }
        RequestAction::Challenge => {
            entry.challenged_requests = entry.challenged_requests.saturating_add(1);
        }
    }
    if cached {
        entry.cached_requests = entry.cached_requests.saturating_add(1);
    }
    if is_error {
        entry.error_requests = entry.error_requests.saturating_add(1);
    }
    if early_terminated {
        entry.early_terminated_requests = entry.early_terminated_requests.saturating_add(1);
    }
    match protocol {
        TrafficProtocol::Http1 => entry.protocol_h1 = entry.protocol_h1.saturating_add(1),
        TrafficProtocol::Http2 => entry.protocol_h2 = entry.protocol_h2.saturating_add(1),
        TrafficProtocol::Http3 => entry.protocol_h3 = entry.protocol_h3.saturating_add(1),
    }
    drop(map);
}

/// One request reached a decision.
#[inline]
pub fn record_request(host: HostSlot, action: RequestAction) {
    if let Some(m) = metrics() {
        let idx = m.state.host_index(host) * RequestAction::ALL.len() + action.index();
        MetricsState::bump(&m.state.requests, idx);
    }
}

/// One response was delivered downstream.
#[inline]
pub fn record_response(host: HostSlot, status: u16) {
    if let Some(m) = metrics() {
        let idx = m.state.host_index(host) * StatusClass::ALL.len() + StatusClass::of(status).index();
        MetricsState::bump(&m.state.responses, idx);
    }
}

/// End-to-end duration of one request.
#[inline]
pub fn record_request_duration(host: HostSlot, elapsed: Duration) {
    if let Some(m) = metrics()
        && let Some(hist) = m.state.request_duration.get(m.state.host_index(host))
    {
        hist.observe(duration_nanos(elapsed));
    }
}

/// One detection, attributed to the phase that produced it.
#[inline]
pub fn record_detection(phase: Phase, action: VerdictAction) {
    if let Some(m) = metrics() {
        let idx = phase.index() * VerdictAction::ALL.len() + action.index();
        MetricsState::bump(&m.state.detections, idx);
    }
}

/// Time one detection chain spent on one request phase.
#[inline]
pub fn record_lane_duration(lane: Lane, elapsed: Duration) {
    if let Some(m) = metrics()
        && let Some(hist) = m.state.lane_duration.get(lane.index())
    {
        hist.observe(duration_nanos(elapsed));
    }
}

/// One step of the interactive challenge flow (B07).
#[inline]
pub fn record_challenge_event(event: ChallengeEvent) {
    if let Some(m) = metrics() {
        MetricsState::bump(&m.state.challenge_events, event.index());
    }
}

/// One clearance cookie checked (B07).
#[inline]
pub fn record_clearance_check(result: ClearanceCheck) {
    if let Some(m) = metrics() {
        MetricsState::bump(&m.state.clearance_checks, result.index());
    }
}

/// One verified solution, `elapsed` after its page was answered (B07).
#[inline]
pub fn record_challenge_solve(elapsed: Duration) {
    if let Some(m) = metrics() {
        m.state.challenge_solve.observe(duration_nanos(elapsed));
    }
}

/// A bounded resource was reached and its exceed behaviour ran.
#[inline]
pub fn record_budget_event(event: BudgetEvent) {
    if let Some(m) = metrics() {
        MetricsState::bump(&m.state.budget, event.index());
    }
}

/// `bytes` more request body bytes of `class` were inspected (B58).
#[inline]
pub fn record_request_body_bytes(class: BodyBytesClass, bytes: u64) {
    if bytes != 0
        && let Some(m) = metrics()
        && let Some(slot) = m.state.body_bytes.get(class.index())
    {
        slot.fetch_add(bytes, Ordering::Relaxed);
    }
}

/// One more item is owed a write by a background writer.
///
/// Must be paired with exactly one [`queue_depth_dec`] on every path the item
/// can leave by, the error and drop paths included — an unpaired increment
/// makes the gauge climb forever and look like the leak it is meant to detect.
#[inline]
pub fn queue_depth_inc(queue: QueueGauge) {
    if let Some(m) = metrics()
        && let Some(slot) = m.state.queue_depth.get(queue.index())
    {
        slot.fetch_add(1, Ordering::Relaxed);
    }
}

/// One item a background writer owed has left the queue — written, dropped or
/// failed. See [`queue_depth_inc`] for the pairing rule.
#[inline]
pub fn queue_depth_dec(queue: QueueGauge) {
    if let Some(m) = metrics()
        && let Some(slot) = m.state.queue_depth.get(queue.index())
    {
        slot.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Publish a sampled connection-pool occupancy. Absolute, not a delta: the
/// caller reads the live pool and states what it saw.
#[inline]
pub fn set_pool_gauge(gauge: PoolGauge, value: i64) {
    if let Some(m) = metrics()
        && let Some(slot) = m.state.pool.get(gauge.index())
    {
        slot.store(value, Ordering::Relaxed);
    }
}

/// One served TLS certificate, as `prxwaf_tls_certificate_not_after_seconds`
/// reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsCertificate {
    /// The name the certificate is reported under (its first bound or covered
    /// DNS name).
    pub name: String,
    /// Where it came from: `proxy_files`, `http3_files`, `site_files` or
    /// `certificates_table`.
    pub source: &'static str,
    /// `notAfter` in Unix seconds.
    pub not_after_unix: i64,
}

/// Most certificates the gauge carries. Sources are configuration, not
/// traffic, so this is a guard against a runaway table, not a fold.
pub const MAX_TLS_CERTIFICATE_SERIES: usize = 1024;

/// Replace the served-certificate table. Called by the certificate reloader
/// after every reload; the first [`MAX_TLS_CERTIFICATE_SERIES`] are kept.
pub fn set_tls_certificates(mut certificates: Vec<TlsCertificate>) {
    if let Some(m) = metrics() {
        certificates.truncate(MAX_TLS_CERTIFICATE_SERIES);
        *m.state.tls_certificates.write() = certificates;
    }
}

/// Current depth of one queue. For tests and for the shutdown log; the
/// exposition reads the same slot.
#[must_use]
pub fn queue_depth(queue: QueueGauge) -> i64 {
    metrics().map_or(0, |m| {
        m.state
            .queue_depth
            .get(queue.index())
            .map_or(0, |g| g.load(Ordering::Relaxed))
    })
}

/// One background write finished: `rows` rows taken off `queue`'s channel,
/// written or lost (`result`), in `elapsed`.
#[inline]
pub fn record_storage_write(queue: QueueGauge, rows: usize, elapsed: Duration, result: WriteResult) {
    if let Some(m) = metrics() {
        if let Some(hist) = m.state.storage_write_duration.get(queue.index()) {
            hist.observe(duration_nanos(elapsed));
        }
        let idx = queue.index() * WriteResult::ALL.len() + result.index();
        if let Some(slot) = m.state.storage_writes.get(idx) {
            slot.fetch_add(u64::try_from(rows).unwrap_or(u64::MAX), Ordering::Relaxed);
        }
    }
}

/// Rows of `queue` whose write ended in `result` so far (tests, alerts).
#[must_use]
pub fn storage_write_rows(queue: QueueGauge, result: WriteResult) -> u64 {
    metrics().map_or(0, |m| {
        m.state
            .storage_writes
            .get(queue.index() * WriteResult::ALL.len() + result.index())
            .map_or(0, |c| c.load(Ordering::Relaxed))
    })
}

/// State the capacity of `queue`. Called once by whoever builds its channel.
pub fn set_queue_capacity(queue: QueueGauge, capacity: usize) {
    if let Some(slot) = QUEUE_CAPACITY.get(queue.index()) {
        slot.store(i64::try_from(capacity).unwrap_or(i64::MAX), Ordering::Relaxed);
    }
}

/// The capacity of `queue`, `0` before its channel was built.
#[must_use]
pub fn queue_capacity(queue: QueueGauge) -> i64 {
    QUEUE_CAPACITY
        .get(queue.index())
        .map_or(0, |slot| slot.load(Ordering::Relaxed))
}

/// The retention pruner deleted `rows` rows of `table`.
#[inline]
pub fn record_retention_deleted(table: RetentionTableLabel, rows: u64) {
    if rows != 0
        && let Some(m) = metrics()
        && let Some(slot) = m.state.retention_deleted.get(table.index())
    {
        slot.fetch_add(rows, Ordering::Relaxed);
    }
}

/// Rows deleted from `table` so far (tests).
#[must_use]
pub fn retention_deleted_rows(table: RetentionTableLabel) -> u64 {
    metrics().map_or(0, |m| {
        m.state
            .retention_deleted
            .get(table.index())
            .map_or(0, |c| c.load(Ordering::Relaxed))
    })
}

/// A request finished with part of it never inspected.
#[inline]
pub fn record_degraded() {
    if let Some(m) = metrics() {
        m.state.degraded.fetch_add(1, Ordering::Relaxed);
    }
}

/// `Duration::as_nanos` is a `u128`; saturate rather than wrap. A duration past
/// 584 years can only come from a clock fault, and folding it into the `+Inf`
/// bucket is the honest rendering of one.
fn duration_nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn state(max_hosts: usize) -> MetricsState {
        MetricsState::new(max_hosts)
    }

    #[test]
    fn host_slots_are_stable_and_distinct() {
        let slots = HostSlots::new(4);
        let a = slots.resolve("a.example");
        let b = slots.resolve("b.example");
        assert_ne!(a, b);
        assert_eq!(a, slots.resolve("a.example"));
        assert_eq!(b, slots.resolve("b.example"));
    }

    #[test]
    fn host_slots_fold_past_the_bound() {
        let slots = HostSlots::new(2);
        let a = slots.resolve("a");
        let b = slots.resolve("b");
        assert_ne!(a, HostSlot::OTHER);
        assert_ne!(b, HostSlot::OTHER);
        // Third distinct host: folded, and folding must not evict the first two.
        assert_eq!(slots.resolve("c"), HostSlot::OTHER);
        assert_eq!(slots.resolve("d"), HostSlot::OTHER);
        assert_eq!(slots.resolve("a"), a);
        assert_eq!(slots.resolve("b"), b);
    }

    #[test]
    fn zero_bound_folds_everything() {
        let slots = HostSlots::new(0);
        assert_eq!(slots.resolve("a"), HostSlot::OTHER);
        assert_eq!(slots.label(slots.capacity()), OTHER_HOST_LABEL);
        // "Fold everything" is a configuration, not an exhaustion. Reporting it
        // would send an operator to change a setting they chose on purpose.
        assert!(!slots.folded.load(Ordering::Relaxed));
    }

    /// The fold flag has to say what happened, not what could have. A node with
    /// exactly `max_host_labels` hostnames fills the table and turns nobody
    /// away; warning it about a bound it fits inside would be a false alarm on
    /// the one signal that is only ever emitted once.
    #[test]
    fn the_fold_flag_needs_a_host_actually_turned_away() {
        let slots = HostSlots::new(3);
        for host in ["a.example", "b.example", "c.example"] {
            assert_ne!(slots.resolve(host), HostSlot::OTHER);
        }
        assert!(
            !slots.folded.load(Ordering::Relaxed),
            "a full table that refused nobody is not a fold"
        );

        // Re-resolving a host already interned is a hit, not a fold.
        assert_ne!(slots.resolve("b.example"), HostSlot::OTHER);
        assert!(!slots.folded.load(Ordering::Relaxed));

        assert_eq!(slots.resolve("d.example"), HostSlot::OTHER);
        assert!(slots.folded.load(Ordering::Relaxed));
    }

    #[test]
    fn host_slot_bound_is_clamped() {
        let cfg = MetricsConfig {
            max_host_labels: usize::MAX,
            ..MetricsConfig::default()
        };
        assert_eq!(cfg.effective_max_hosts(), MAX_HOST_LABELS_CEILING);
    }

    /// `snapshot` returns **per-bucket** counts — the encoder accumulates them.
    /// The published, cumulative form is asserted against the exposition text
    /// in `histogram_buckets_are_cumulative_exactly_once`; this checks the raw
    /// shape that feeds it.
    #[test]
    fn histogram_snapshot_is_per_bucket_and_sums_in_seconds() {
        let h = AtomicHistogram::new(&LANE_BUCKETS_NANOS);
        h.observe(500); // <= 1 µs      -> first bucket
        h.observe(3_000); // <= 5 µs      -> third bucket
        h.observe(2_000_000_000); // over the top bound -> overflow slot
        let (sum, count, buckets) = h.snapshot();
        assert_eq!(count, 3);
        assert!((sum - 2.000_003_5).abs() < 1e-6, "sum was {sum}");

        // Exactly one observation in each of three distinct slots, and nothing
        // anywhere else — not a running total.
        assert_eq!(buckets.iter().map(|b| b.1).sum::<u64>(), count);
        assert_eq!(buckets.first().map(|b| b.1), Some(1));
        assert_eq!(buckets.get(2).map(|b| b.1), Some(1));
        assert_eq!(buckets.get(1).map(|b| b.1), Some(0));
        assert_eq!(buckets.last().map(|b| b.1), Some(1));

        // The overflow bound must be the sentinel the encoder tests for.
        assert_eq!(buckets.last().map(|b| b.0), Some(f64::INFINITY));
        assert!(buckets.iter().rev().skip(1).all(|b| b.0.is_finite()));
    }

    #[test]
    fn bucket_bounds_are_strictly_increasing() {
        for bounds in [LANE_BUCKETS_NANOS.as_slice(), REQUEST_BUCKETS_NANOS.as_slice()] {
            for window in bounds.windows(2) {
                let (lo, hi) = (window.first().copied(), window.get(1).copied());
                assert!(lo < hi, "{window:?} is not strictly increasing");
            }
        }
    }

    /// The structured-body family is exactly the reasons the scanner can
    /// report, and the CRS processor limits the scanner removed stay removed.
    #[test]
    fn structured_body_labels_are_the_scanner_reasons() {
        let structured: Vec<&str> = BudgetEvent::ALL
            .iter()
            .map(|e| e.labels())
            .filter(|(subsystem, _)| *subsystem == "structured_body")
            .map(|(_, limit)| limit)
            .collect();
        assert_eq!(
            structured,
            [
                "json_syntax",
                "json_depth",
                "charset",
                "xml_syntax",
                "xml_markup_bytes",
                "xml_encoding",
                "xml_entity",
                "window_desync",
                "opt_out_allow",
                "sniffed_fallback",
                "json_tolerated",
            ]
        );
        let crs: Vec<&str> = BudgetEvent::ALL
            .iter()
            .map(|e| e.labels())
            .filter(|(subsystem, _)| *subsystem == "crs_body_processor")
            .map(|(_, limit)| limit)
            .collect();
        assert_eq!(crs, ["json_args", "xml_attrs", "form_args"]);
    }

    #[test]
    fn budget_event_list_is_complete_and_indexes_uniquely() {
        for (i, event) in BudgetEvent::ALL.iter().enumerate() {
            assert_eq!(event.index(), i, "BudgetEvent::ALL is out of declaration order at {i}");
        }
        let mut labels: Vec<_> = BudgetEvent::ALL.iter().map(|e| e.labels()).collect();
        labels.sort_unstable();
        let before = labels.len();
        labels.dedup();
        assert_eq!(before, labels.len(), "two BudgetEvents share a label pair");
    }

    /// B56: the CRS body budget refusal is the series the configuration and
    /// `docs/dos-budget.md` name, appended after every older one, and its
    /// exposition starts at zero and counts each record.
    #[test]
    fn the_crs_body_deadline_is_its_own_appended_series() {
        assert_eq!(BudgetEvent::CrsBodyDeadline.labels(), ("crs", "body_deadline_ms"));
        let after = BudgetEvent::ALL
            .iter()
            .skip_while(|event| **event != BudgetEvent::BodyDataLimitForward)
            .nth(1);
        assert_eq!(after, Some(&BudgetEvent::CrsBodyDeadline));
        let m = Metrics::new(0);
        let series = r#"prxwaf_budget_events_total{subsystem="crs",limit="body_deadline_ms"}"#;
        let text = m.encode().expect("encode");
        assert!(text.contains(&format!("{series} 0")), "{text}");
        MetricsState::bump(&m.state.budget, BudgetEvent::CrsBodyDeadline.index());
        let text = m.encode().expect("encode");
        assert!(text.contains(&format!("{series} 1")), "{text}");
    }

    /// B61: the request-body charset refusal is its own series, appended
    /// after the multipart part-charset one, and counts each record.
    #[test]
    fn the_request_body_charset_is_its_own_appended_series() {
        assert_eq!(BudgetEvent::RequestBodyCharset.labels(), ("request_body", "charset"));
        let after = BudgetEvent::ALL
            .iter()
            .skip_while(|event| **event != BudgetEvent::MultipartPartCharset)
            .nth(1);
        assert_eq!(after, Some(&BudgetEvent::RequestBodyCharset));
        let m = Metrics::new(0);
        let series = r#"prxwaf_budget_events_total{subsystem="request_body",limit="charset"}"#;
        let text = m.encode().expect("encode");
        assert!(text.contains(&format!("{series} 0")), "{text}");
        MetricsState::bump(&m.state.budget, BudgetEvent::RequestBodyCharset.index());
        let text = m.encode().expect("encode");
        assert!(text.contains(&format!("{series} 1")), "{text}");
    }

    #[test]
    fn enumerations_index_in_declaration_order() {
        for (i, a) in RequestAction::ALL.iter().enumerate() {
            assert_eq!(a.index(), i);
        }
        for (i, a) in VerdictAction::ALL.iter().enumerate() {
            assert_eq!(a.index(), i);
        }
        for (i, c) in StatusClass::ALL.iter().enumerate() {
            assert_eq!(c.index(), i);
        }
        for (i, l) in Lane::ALL.iter().enumerate() {
            assert_eq!(l.index(), i);
        }
        for (i, c) in BodyBytesClass::ALL.iter().enumerate() {
            assert_eq!(c.index(), i);
        }
    }

    /// B58: the two data-limit events are appended with their labels, the
    /// body-bytes family names every class from zero, and a recorded count
    /// lands in its own class only.
    #[test]
    fn body_data_limit_events_and_body_bytes_are_exported() {
        assert_eq!(
            BudgetEvent::BodyDataLimitReject.labels(),
            ("request_body", "data_limit_reject")
        );
        assert_eq!(
            BudgetEvent::BodyDataLimitForward.labels(),
            ("request_body", "data_limit_forward")
        );
        // Appended after the variants that were there before B58; later
        // batches append after them.
        let after = BudgetEvent::ALL
            .iter()
            .skip_while(|event| **event != BudgetEvent::CacheBypassRoutingHeader)
            .skip(1)
            .take(2)
            .copied()
            .collect::<Vec<_>>();
        assert_eq!(
            after,
            [BudgetEvent::BodyDataLimitReject, BudgetEvent::BodyDataLimitForward]
        );

        let m = Metrics::new(0);
        let text = m.encode().expect("encode");
        for class in ["parsed", "multipart_fields", "multipart_files", "text", "opaque"] {
            assert!(
                text.contains(&format!("prxwaf_request_body_bytes_total{{class=\"{class}\"}} 0")),
                "{text}"
            );
        }
        if let Some(slot) = m.state.body_bytes.get(BodyBytesClass::MultipartFiles.index()) {
            slot.fetch_add(5, Ordering::Relaxed);
        }
        let text = m.encode().expect("encode");
        assert!(
            text.contains("prxwaf_request_body_bytes_total{class=\"multipart_files\"} 5"),
            "{text}"
        );
        assert!(
            text.contains("prxwaf_request_body_bytes_total{class=\"opaque\"} 0"),
            "{text}"
        );
    }

    /// The `action` word is written on three surfaces — the metric label, the
    /// `action = …` field on the gateway's refusal logs, and the `action`
    /// column of `attack_logs` / `security_events`. All three now read it from
    /// [`RequestAction::label`], and this pins both halves of that: the mapping
    /// off `WafAction` is total and correct, and the four words themselves are
    /// what `docs/metrics.md` and `docs/logs-and-metrics.md` promise. Renaming
    /// one has to be a deliberate edit here, not a silent divergence between a
    /// dashboard and a `grep`.
    #[test]
    fn the_action_word_has_exactly_one_definition() {
        use crate::types::WafAction;

        assert_eq!(RequestAction::of(&WafAction::Allow), RequestAction::Allow);
        assert_eq!(
            RequestAction::of(&WafAction::Block {
                status: 403,
                body: None
            }),
            RequestAction::Block
        );
        assert_eq!(RequestAction::of(&WafAction::LogOnly), RequestAction::LogOnly);
        assert_eq!(
            RequestAction::of(&WafAction::Redirect {
                url: "https://example.test/".to_string()
            }),
            RequestAction::Redirect
        );

        assert_eq!(RequestAction::Allow.label(), "allow");
        assert_eq!(RequestAction::Block.label(), "block");
        assert_eq!(RequestAction::LogOnly.label(), "log_only");
        assert_eq!(RequestAction::Redirect.label(), "redirect");

        // A detection's three actions must be spelled identically to the
        // request's, or `detections_total{action="block"}` and
        // `requests_total{action="block"}` would not join.
        assert_eq!(VerdictAction::Block.label(), RequestAction::Block.label());
        assert_eq!(VerdictAction::LogOnly.label(), RequestAction::LogOnly.label());
        assert_eq!(VerdictAction::Redirect.label(), RequestAction::Redirect.label());
    }

    #[test]
    fn status_classification_covers_the_edges() {
        assert_eq!(StatusClass::of(200), StatusClass::Success);
        assert_eq!(StatusClass::of(299), StatusClass::Success);
        assert_eq!(StatusClass::of(300), StatusClass::Redirection);
        assert_eq!(StatusClass::of(403), StatusClass::ClientError);
        assert_eq!(StatusClass::of(502), StatusClass::ServerError);
        // Out of range: reported as a server error rather than silently dropped.
        assert_eq!(StatusClass::of(0), StatusClass::ServerError);
        assert_eq!(StatusClass::of(999), StatusClass::ServerError);
    }

    /// The exposition has to name every series even at zero, otherwise a
    /// counter that has never fired is invisible to a dashboard until the
    /// incident that makes it fire.
    #[test]
    fn exposition_names_every_series_from_zero() {
        let m = Metrics::new(8);
        let text = m.encode().expect("encode");
        assert!(text.contains("prxwaf_budget_events_total"), "{text}");
        assert!(
            text.contains(r#"subsystem="lane2_budget",limit="ast_attempts""#),
            "{text}"
        );
        assert!(text.contains(r#"subsystem="queue",limit="cluster_peer""#), "{text}");
        assert!(
            text.contains(r#"subsystem="structured_body",limit="json_syntax""#),
            "{text}"
        );
        assert!(!text.contains(r#"limit="json_body_bytes""#), "{text}");
        assert!(text.contains("prxwaf_detections_total"), "{text}");
        assert!(text.contains(r#"phase="sql_injection",action="block""#), "{text}");
        assert!(text.contains("prxwaf_inspection_duration_seconds_bucket"), "{text}");
        assert!(text.contains(r#"lane="crs""#), "{text}");
        assert!(text.contains("prxwaf_degraded_requests_total"), "{text}");
        assert!(text.contains("prxwaf_queue_depth"), "{text}");
        assert!(text.contains(r#"queue="attack_log""#), "{text}");
        assert!(text.contains(r#"queue="security_event""#), "{text}");
        assert!(text.contains("prxwaf_db_pool"), "{text}");
        assert!(text.contains(r#"state="idle""#), "{text}");
        // No host has been resolved, so only the fixed slots exist.
        for fixed in FIXED_HOST_LABELS {
            assert!(text.contains(&format!(r#"host="{fixed}""#)), "{text}");
        }
    }

    #[test]
    fn tls_certificate_expiry_is_a_gauge_per_served_certificate() {
        let m = Metrics::new(0);
        *m.state.tls_certificates.write() = vec![
            TlsCertificate {
                name: "a.example".to_owned(),
                source: "site_files",
                not_after_unix: 1_900_000_000,
            },
            TlsCertificate {
                name: "*.b.example".to_owned(),
                source: "certificates_table",
                not_after_unix: 1_800_000_000,
            },
        ];
        let text = m.encode().expect("encode");
        assert!(
            text.contains(
                r#"prxwaf_tls_certificate_not_after_seconds{name="a.example",source="site_files"} 1900000000"#
            ),
            "{text}"
        );
        assert!(
            text.contains(
                r#"prxwaf_tls_certificate_not_after_seconds{name="*.b.example",source="certificates_table"} 1800000000"#
            ),
            "{text}"
        );
    }

    #[test]
    fn queue_gauges_index_uniquely_and_label_uniquely() {
        for (i, queue) in QueueGauge::ALL.iter().enumerate() {
            assert_eq!(queue.index(), i, "QueueGauge::ALL is out of declaration order at {i}");
        }
        let mut labels: Vec<_> = QueueGauge::ALL.iter().map(|q| q.label()).collect();
        let before = labels.len();
        labels.sort_unstable();
        labels.dedup();
        assert_eq!(before, labels.len(), "two QueueGauges share a label");

        for (i, gauge) in PoolGauge::ALL.iter().enumerate() {
            assert_eq!(gauge.index(), i, "PoolGauge::ALL is out of declaration order at {i}");
        }
    }

    /// The pair `docs/metrics.md` tells operators to graph together —
    /// `prxwaf_queue_depth{queue="attack_log"}` against
    /// `prxwaf_budget_events_total{subsystem="queue", limit="attack_log"}` —
    /// only joins if the two families spell the queue the same way. They are
    /// separate enumerations that happen to agree, so nothing but this stops
    /// one of them from being renamed alone. The drop WARNs read the same word
    /// off `QueueGauge::label`, so a divergence would take the log with it.
    #[test]
    fn every_queue_gauge_has_a_drop_counter_spelled_the_same() {
        let drop_limits: Vec<&str> = BudgetEvent::ALL
            .iter()
            .map(|e| e.labels())
            .filter(|(subsystem, _)| *subsystem == "queue")
            .map(|(_, limit)| limit)
            .collect();
        for queue in QueueGauge::ALL {
            assert!(
                drop_limits.contains(&queue.label()),
                "prxwaf_queue_depth{{queue={:?}}} has no matching \
                 prxwaf_budget_events_total{{subsystem=\"queue\", limit={:?}}}; the depth and the drop \
                 cannot be graphed together",
                queue.label(),
                queue.label(),
            );
        }
    }

    /// A gauge is a level, not a count: what reaches the exposition has to be
    /// the difference between the increments and the decrements, and a queue
    /// that drained back to empty has to read zero rather than "how busy it
    /// once was".
    #[test]
    fn queue_depth_is_a_level_and_returns_to_zero() {
        let m = Metrics::new(4);
        let slot = m
            .state
            .queue_depth
            .get(QueueGauge::AttackLog.index())
            .expect("attack_log slot");
        slot.fetch_add(3, Ordering::Relaxed);
        slot.fetch_sub(1, Ordering::Relaxed);
        let text = m.encode().expect("encode");
        assert!(text.contains("prxwaf_queue_depth{queue=\"attack_log\"} 2"), "{text}");

        slot.fetch_sub(2, Ordering::Relaxed);
        let text = m.encode().expect("encode");
        assert!(text.contains("prxwaf_queue_depth{queue=\"attack_log\"} 0"), "{text}");
    }

    /// The storage is signed so a pairing bug stays visible in `queue_depth()`,
    /// but a transient negative must never be published — `-1` on a gauge whose
    /// unit is "items" is not a reading any dashboard can use.
    #[test]
    fn a_transient_negative_depth_is_published_as_zero() {
        let m = Metrics::new(4);
        let slot = m
            .state
            .queue_depth
            .get(QueueGauge::SecurityEvent.index())
            .expect("security_event slot");
        slot.fetch_sub(1, Ordering::Relaxed);
        let text = m.encode().expect("encode");
        assert!(
            text.contains("prxwaf_queue_depth{queue=\"security_event\"} 0"),
            "{text}"
        );
        assert_eq!(slot.load(Ordering::Relaxed), -1, "storage keeps the honest value");
    }

    #[test]
    fn pool_gauge_publishes_what_the_sampler_stored() {
        let m = Metrics::new(4);
        m.state
            .pool
            .get(PoolGauge::Connections.index())
            .expect("connections slot")
            .store(20, Ordering::Relaxed);
        let text = m.encode().expect("encode");
        assert!(text.contains("prxwaf_db_pool{state=\"connections\"} 20"), "{text}");
        assert!(text.contains("prxwaf_db_pool{state=\"idle\"} 0"), "{text}");
    }

    #[test]
    fn recorded_values_reach_the_exposition() {
        let m = Metrics::new(8);
        let slot = m.state.hosts.resolve("site.example");
        let idx = m.state.host_index(slot) * RequestAction::ALL.len() + RequestAction::Block.index();
        MetricsState::bump(&m.state.requests, idx);
        MetricsState::bump(&m.state.budget, BudgetEvent::Lane1BodySkip.index());
        let phase_idx = Phase::Owasp.index() * VerdictAction::ALL.len() + VerdictAction::LogOnly.index();
        MetricsState::bump(&m.state.detections, phase_idx);
        if let Some(h) = m.state.lane_duration.get(Lane::Lane2.index()) {
            h.observe(42_000);
        }

        let text = m.encode().expect("encode");
        assert!(
            text.contains(r#"prxwaf_requests_total{host="site.example",action="block"} 1"#),
            "{text}"
        );
        assert!(
            text.contains(r#"prxwaf_budget_events_total{subsystem="lane1_body",limit="max_body_bytes"} 1"#),
            "{text}"
        );
        assert!(
            text.contains(r#"prxwaf_detections_total{phase="owasp",action="log_only"} 1"#),
            "{text}"
        );
        assert!(
            text.contains(r#"prxwaf_inspection_duration_seconds_count{lane="lane2"} 1"#),
            "{text}"
        );
    }

    // ── Histogram exposition ─────────────────────────────────────────────────
    //
    // These assert on the **text**, not on the store. The store was correct
    // when the exposition was wrong: `observe` increments exactly one slot, and
    // `snapshot` returned a series that satisfied every invariant a test of its
    // return value would have checked. What it did not satisfy was the contract
    // of the function it was passed to — `MetricEncoder::encode_histogram`
    // accumulates the slice itself, so handing it accumulated values
    // accumulated them twice and every `histogram_quantile` downstream was
    // wrong. A test on either side of that seam passes; only one that reads the
    // published bytes catches it.

    /// One histogram's `le` bounds and values, plus its `_sum` and `_count`,
    /// parsed back out of the exposition in emission order.
    struct ParsedHistogram {
        buckets: Vec<(String, u64)>,
        count: u64,
    }

    /// Pull the histogram named `metric` with label text `labels` back out of
    /// an exposition. Deliberately a dumb string parser: reconstructing the
    /// values through the same types that produced them would re-import the
    /// bug.
    fn parse_histogram(text: &str, metric: &str, labels: &str) -> ParsedHistogram {
        let mut buckets = Vec::new();
        let mut count = None;
        for line in text.lines() {
            let Some(rest) = line.strip_prefix(metric) else {
                continue;
            };
            let Some((head, value)) = rest.rsplit_once(' ') else {
                continue;
            };
            if let Some(inner) = head.strip_prefix("_bucket{").and_then(|h| h.strip_suffix('}')) {
                let Some(le) = inner.strip_prefix("le=\"").and_then(|i| i.split('"').next()) else {
                    continue;
                };
                if !inner.contains(labels) {
                    continue;
                }
                buckets.push((le.to_string(), value.parse().expect("bucket value is an integer")));
            } else if head == format!("_count{{{labels}}}") {
                count = Some(value.parse().expect("count is an integer"));
            }
        }
        ParsedHistogram {
            buckets,
            count: count.unwrap_or_else(|| panic!("no _count line for {metric}{{{labels}}} in:\n{text}")),
        }
    }

    /// Assert the three things a Prometheus histogram must satisfy, whatever
    /// its bucket layout.
    fn assert_histogram_is_well_formed(h: &ParsedHistogram, what: &str, text: &str) {
        assert!(!h.buckets.is_empty(), "{what}: no buckets at all in:\n{text}");

        // Cumulative: never decreasing as `le` grows.
        let mut prev = 0u64;
        for (le, value) in &h.buckets {
            assert!(
                *value >= prev,
                "{what}: bucket le={le} is {value}, below the previous {prev} — buckets must be cumulative and \
                 non-decreasing:\n{text}"
            );
            prev = *value;
        }

        // The catch-all bucket holds every observation, by definition.
        let (last_le, last_value) = h.buckets.last().expect("buckets are non-empty");
        assert_eq!(
            last_le, "+Inf",
            "{what}: the final bucket must be le=\"+Inf\", got {last_le:?}:\n{text}"
        );
        assert_eq!(
            *last_value, h.count,
            "{what}: the +Inf bucket is {last_value} but _count is {}. Every observation falls in some bucket, so \
             these are the same number — a mismatch means the bucket values are not what was recorded:\n{text}",
            h.count
        );
    }

    /// The regression. Before the fix the +Inf bucket read 6 against a count of
    /// 3, because the values were accumulated in `snapshot` and then again by
    /// the encoder.
    #[test]
    fn histogram_buckets_are_cumulative_exactly_once() {
        let m = Metrics::new(8);
        for nanos in [500u64, 3_000, 2_000_000_000] {
            if let Some(h) = m.state.lane_duration.get(Lane::Lane1.index()) {
                h.observe(nanos);
            }
        }
        let text = m.encode().expect("encode");
        let h = parse_histogram(&text, "prxwaf_inspection_duration_seconds", r#"lane="lane1""#);
        assert_eq!(h.count, 3);
        assert_histogram_is_well_formed(&h, "lane1 inspection duration", &text);

        // And the published values themselves, not just the invariants. Three
        // observations at 500 ns, 3 µs and 2 s, so the cumulative series is
        // 1 at le=1e-6, still 1 at le=2.5e-6, 2 from le=5e-6 onwards, and 3
        // only in the catch-all. `le` is rendered by `dtoa`, hence the decimal
        // spelling rather than the exponent form the bound is written in.
        assert_eq!(h.buckets.first().map(|b| b.1), Some(1), "{text}");
        assert_eq!(
            h.buckets.iter().find(|b| b.0 == "0.0000025").map(|b| b.1),
            Some(1),
            "second bucket must not have absorbed the first:\n{text}"
        );
        assert_eq!(
            h.buckets.iter().find(|b| b.0 == "0.000005").map(|b| b.1),
            Some(2),
            "{text}"
        );
        // The 2 s observation is past the 1 s top bound, so every finite bucket
        // stops at 2 and only +Inf reaches 3.
        assert_eq!(
            h.buckets.iter().rev().nth(1).map(|b| b.1),
            Some(2),
            "the last finite bucket must not contain the overflow observation:\n{text}"
        );
    }

    /// Prometheus and `OpenMetrics` both require the catch-all bucket to be
    /// spelled `le="+Inf"`. The 0.25.2 encoder emits that spelling only for
    /// `f64::INFINITY`; any other bound is printed as a number.
    #[test]
    fn the_catch_all_bucket_is_spelled_plus_inf() {
        let m = Metrics::new(8);
        if let Some(h) = m.state.lane_duration.get(Lane::Crs.index()) {
            h.observe(1);
        }
        let text = m.encode().expect("encode");
        assert!(text.contains(r#"le="+Inf""#), "no le=\"+Inf\" bucket in:\n{text}");
        assert!(
            !text.contains(r#"le="inf""#),
            "le=\"inf\" is not a legal bucket bound; f64::INFINITY reached dtoa:\n{text}"
        );
        assert!(!text.contains(r#"le="NaN""#), "{text}");
    }

    /// Both histogram families go through the same `snapshot`, so both are
    /// checked — a fix applied to one call site and not the other would leave
    /// half the histograms wrong.
    #[test]
    fn every_exported_histogram_is_well_formed() {
        let m = Metrics::new(8);
        let slot = m.state.hosts.resolve("site.example");
        for (i, nanos) in [1u64, 900_000, 3_000_000, 90_000_000_000].iter().enumerate() {
            if let Some(h) = m.state.request_duration.get(m.state.host_index(slot)) {
                h.observe(*nanos);
            }
            if let Some(h) = m.state.lane_duration.get(i % Lane::ALL.len()) {
                h.observe(*nanos);
            }
        }
        let text = m.encode().expect("encode");

        let request = parse_histogram(&text, "prxwaf_request_duration_seconds", r#"host="site.example""#);
        assert_eq!(request.count, 4);
        assert_histogram_is_well_formed(&request, "request duration", &text);

        for lane in Lane::ALL {
            let labels = format!(r#"lane="{}""#, lane.label());
            let h = parse_histogram(&text, "prxwaf_inspection_duration_seconds", &labels);
            assert_histogram_is_well_formed(&h, lane.label(), &text);
        }

        // A histogram nothing was recorded into must still be well formed:
        // every bucket zero, +Inf zero, count zero.
        let untouched = parse_histogram(&text, "prxwaf_request_duration_seconds", r#"host="__other__""#);
        assert_eq!(untouched.count, 0);
        assert_histogram_is_well_formed(&untouched, "untouched host", &text);
    }

    /// The cardinality claim in the docs is only true if the fold actually
    /// binds. 1 000 distinct hosts against a bound of 16 must produce 17 host
    /// label values, not 1 000.
    #[test]
    fn series_count_is_a_function_of_the_bound_not_the_traffic() {
        let s = state(16);
        for i in 0..1_000 {
            let slot = s.hosts.resolve(&format!("host-{i}.example"));
            let idx = s.host_index(slot) * RequestAction::ALL.len() + RequestAction::Allow.index();
            MetricsState::bump(&s.requests, idx);
        }
        let distinct = s.hosts.occupied().count();
        assert_eq!(distinct, 19, "16 bounded hosts plus the three fixed slots");
    }

    /// `docs/metrics.md` gives the worst case as `29H + 478` series, `H` being
    /// `max_host_labels`: 29 per host label value (5 request actions, 5 status
    /// classes, 19 duration samples) for `H` hosts plus the fixed `__other__`,
    /// `__unrouted__` and `__invalid__`, and 391 without a host label. Counted
    /// here on the real exposition, with more hostnames than the bound admits,
    /// so the documented figures and the code cannot drift apart.
    #[test]
    fn the_documented_series_count_is_the_exposition() {
        for (bound, documented) in [(0, 482), (4, 598), (16, 946), (128, 4_194)] {
            let m = Metrics::new(bound);
            for i in 0..bound + 3 {
                m.state.hosts.resolve(&format!("host-{i}.example"));
            }
            let text = m.encode().expect("encode");
            let series = text
                .lines()
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .count();
            assert_eq!(
                series,
                SERIES_PER_HOST * bound + SERIES_FIXED,
                "max_host_labels = {bound}"
            );
            assert_eq!(series, documented, "the docs/metrics.md row for {bound}");
        }
    }

    /// A `host` value is hostname, IP-literal and port syntax, and nothing a
    /// label value would need escaped gets through.
    #[test]
    fn host_label_syntax_is_hostname_ip_literal_and_port() {
        let long = format!("{}.example", "a".repeat(260));
        for valid in [
            "example.com",
            "a-b_c.example.invalid",
            "localhost",
            "192.0.2.1",
            "192.0.2.1:8080",
            "example.com:65535",
            "[2001:db8::1]",
            "[2001:db8::1]:443",
            "[::ffff:192.0.2.1]",
            "2001:db8::1",
        ] {
            assert!(host_label_is_valid(valid), "{valid:?} must be accepted");
        }
        for invalid in [
            "",
            "a\",action=\"allow",
            "ab\\",
            "a\nb",
            "a b",
            "a/b",
            "caf\u{e9}.example",
            "__other__",
            "__unrouted__",
            "__invalid__",
            "__anything",
            "a:",
            "a:123456",
            "a:b",
            "[2001:db8::1",
            "[2001:db8::1]x",
            "[2001:db8::1]:",
            "[]",
            "[g::1]",
            long.as_str(),
        ] {
            assert!(!host_label_is_valid(invalid), "{invalid:?} must be refused");
        }
    }

    /// A refused name lands in the fixed `__invalid__` slot and takes no slot
    /// from a valid host, however many of them arrive.
    #[test]
    fn a_refused_name_is_counted_under_invalid_and_takes_no_slot() {
        let slots = HostSlots::new(2);
        for i in 0..100 {
            assert_eq!(slots.resolve(&format!("junk-{i}\"")), HostSlot::INVALID);
        }
        assert_eq!(slots.used.load(Ordering::Relaxed), 0);
        assert!(!slots.folded.load(Ordering::Relaxed), "a refused name is not a fold");
        let a = slots.resolve("a.example");
        let b = slots.resolve("b.example");
        assert!(![a, b].contains(&HostSlot::OTHER) && a != b);
        assert_eq!(slots.label(HostSlot::INVALID.index(slots.capacity())), "__invalid__");
        assert_eq!(slots.label(HostSlot::UNROUTED.index(slots.capacity())), "__unrouted__");
        assert_eq!(slots.label(HostSlot::OTHER.index(slots.capacity())), "__other__");
    }

    /// The fixed slots are counted apart from each other and from the hosts,
    /// on every RED series.
    #[test]
    fn the_fixed_slots_are_counted_apart() {
        let m = Metrics::new(4);
        let site = m.state.hosts.resolve("site.example");
        for (slot, times) in [
            (site, 1),
            (HostSlot::OTHER, 2),
            (HostSlot::UNROUTED, 3),
            (HostSlot::INVALID, 4),
        ] {
            for _ in 0..times {
                let idx = m.state.host_index(slot) * RequestAction::ALL.len() + RequestAction::Block.index();
                MetricsState::bump(&m.state.requests, idx);
                let idx = m.state.host_index(slot) * StatusClass::ALL.len() + StatusClass::of(404).index();
                MetricsState::bump(&m.state.responses, idx);
                if let Some(h) = m.state.request_duration.get(m.state.host_index(slot)) {
                    h.observe(1_000);
                }
            }
        }
        let text = m.encode().expect("encode");
        for (host, times) in [
            ("site.example", 1),
            ("__other__", 2),
            ("__unrouted__", 3),
            ("__invalid__", 4),
        ] {
            for (line, value) in [
                (
                    format!(r#"prxwaf_requests_total{{host="{host}",action="block"}}"#),
                    times,
                ),
                (
                    format!(r#"prxwaf_responses_total{{host="{host}",status="4xx"}}"#),
                    times,
                ),
                (
                    format!(r#"prxwaf_request_duration_seconds_count{{host="{host}"}}"#),
                    times,
                ),
            ] {
                assert!(
                    text.contains(&format!("{line} {value}\n")),
                    "{line} {value} in:\n{text}"
                );
            }
        }
    }

    /// B09: the storage families export every label value from the first
    /// scrape and count what is recorded.
    #[test]
    fn storage_families_are_exported_and_count() {
        let m = Metrics::new(0);
        if let Some(h) = m.state.storage_write_duration.get(QueueGauge::AttackLog.index()) {
            h.observe(3_000_000);
        }
        let idx = QueueGauge::SecurityEvent.index() * WriteResult::ALL.len() + WriteResult::Error.index();
        m.state.storage_writes.get(idx).unwrap().fetch_add(7, Ordering::Relaxed);
        m.state
            .retention_deleted
            .get(RetentionTableLabel::AuditLog.index())
            .unwrap()
            .fetch_add(12, Ordering::Relaxed);
        set_queue_capacity(QueueGauge::SemanticEvent, 4096);
        let text = m.encode().unwrap();
        for line in [
            r#"prxwaf_storage_write_duration_seconds_count{queue="attack_log"} 1"#,
            r#"prxwaf_storage_write_duration_seconds_bucket{le="0.005",queue="attack_log"} 1"#,
            r#"prxwaf_storage_write_duration_seconds_count{queue="audit_log"} 0"#,
            r#"prxwaf_storage_write_rows_total{queue="security_event",result="error"} 7"#,
            r#"prxwaf_storage_write_rows_total{queue="security_event",result="ok"} 0"#,
            r#"prxwaf_queue_capacity{queue="semantic_events"} 4096"#,
            r#"prxwaf_retention_deleted_rows_total{table="audit_log"} 12"#,
            r#"prxwaf_retention_deleted_rows_total{table="request_stats"} 0"#,
            r#"prxwaf_storage_alert{alert="queue_backlog"} "#,
            r#"prxwaf_storage_alert{alert="database_size"} "#,
        ] {
            assert!(text.contains(line), "{line} in:\n{text}");
        }
    }

    fn snapshot(depth: i64, drops: u64, errors: u64, bytes: Option<u64>) -> StorageSnapshot {
        StorageSnapshot {
            queues: vec![(QueueGauge::AttackLog, depth, 100), (QueueGauge::AuditLog, 0, 0)],
            drops,
            write_errors: errors,
            database_bytes: bytes,
        }
    }

    const THRESHOLDS: StorageAlertThresholds = StorageAlertThresholds {
        queue_backlog_percent: 80,
        database_max_bytes: 1_000,
    };

    fn alerts(warnings: &[StorageWarning]) -> Vec<StorageAlert> {
        warnings.iter().map(|w| w.alert).collect()
    }

    #[test]
    fn a_full_queue_and_a_big_database_raise_their_alerts() {
        let mut evaluator = StorageAlertEvaluator::default();
        assert_eq!(evaluator.judge(THRESHOLDS, &snapshot(79, 0, 0, Some(999))), Vec::new());
        let raised = evaluator.judge(THRESHOLDS, &snapshot(80, 0, 0, Some(1_000)));
        assert_eq!(
            alerts(&raised),
            vec![StorageAlert::QueueBacklog, StorageAlert::DatabaseSize]
        );
        assert!(
            raised.first().unwrap().message.contains("attack_log holds 80 of 100"),
            "{}",
            raised.first().unwrap().message
        );
        // A queue that was never built (capacity 0) never raises, and a
        // threshold of 0 switches an alert off.
        let off = StorageAlertThresholds {
            queue_backlog_percent: 0,
            database_max_bytes: 0,
        };
        assert_eq!(evaluator.judge(off, &snapshot(100, 0, 0, Some(u64::MAX))), Vec::new());
        assert_eq!(evaluator.judge(THRESHOLDS, &snapshot(0, 0, 0, None)), Vec::new());
    }

    #[test]
    fn drops_and_write_errors_alert_for_the_interval_they_happen_in() {
        let mut evaluator = StorageAlertEvaluator::default();
        // The first run takes the baseline, whatever the totals are.
        assert_eq!(evaluator.judge(THRESHOLDS, &snapshot(0, 50, 3, None)), Vec::new());
        let raised = evaluator.judge(THRESHOLDS, &snapshot(0, 55, 4, None));
        assert_eq!(
            alerts(&raised),
            vec![StorageAlert::QueueDrops, StorageAlert::WriteErrors]
        );
        assert!(
            raised.first().unwrap().message.starts_with("5 rows dropped"),
            "{}",
            raised.first().unwrap().message
        );
        assert!(
            raised.get(1).unwrap().message.starts_with("1 rows failed"),
            "{}",
            raised.get(1).unwrap().message
        );
        // Nothing new: the alerts clear.
        assert_eq!(evaluator.judge(THRESHOLDS, &snapshot(0, 55, 4, None)), Vec::new());
    }

    #[test]
    fn published_warnings_drive_the_gauges() {
        let mut evaluator = StorageAlertEvaluator::default();
        let raised = evaluator.judge(THRESHOLDS, &snapshot(0, 0, 0, Some(5_000)));
        publish_storage_warnings(&raised);
        assert_eq!(
            STORAGE_ALERTS
                .get(StorageAlert::DatabaseSize.index())
                .unwrap()
                .load(Ordering::Relaxed),
            1
        );
        assert_eq!(
            STORAGE_ALERTS
                .get(StorageAlert::QueueBacklog.index())
                .unwrap()
                .load(Ordering::Relaxed),
            0
        );
        assert_eq!(alerts(&storage_warnings()), vec![StorageAlert::DatabaseSize]);
        publish_storage_warnings(&[]);
        assert_eq!(
            STORAGE_ALERTS
                .get(StorageAlert::DatabaseSize.index())
                .unwrap()
                .load(Ordering::Relaxed),
            0
        );
        assert_eq!(storage_warnings(), Vec::new());
    }

    #[test]
    fn record_sites_are_inert_before_init() {
        // The global is process-wide and other tests may have set it; this only
        // asserts the no-op path does not panic and returns the fold slot.
        if !enabled() {
            assert_eq!(resolve_host(&HostConfig::default()), HostSlot::OTHER);
            assert!(encode().is_none());
        }
        record_request(HostSlot::OTHER, RequestAction::Allow);
        record_budget_event(BudgetEvent::AuditLogDrop);
        record_degraded();
        record_lane_duration(Lane::Lane1, Duration::from_micros(3));
        record_request_duration(HostSlot::OTHER, Duration::from_millis(1));
        record_detection(Phase::Xss, VerdictAction::Block);
        record_response(HostSlot::OTHER, 200);
        queue_depth_inc(QueueGauge::AttackLog);
        queue_depth_dec(QueueGauge::AttackLog);
        set_pool_gauge(PoolGauge::Idle, 4);
        record_storage_write(QueueGauge::AttackLog, 3, Duration::from_millis(2), WriteResult::Ok);
        record_retention_deleted(RetentionTableLabel::AttackLogs, 9);
    }

    /// B07: the challenge families export every label value from the first
    /// scrape and count what is recorded.
    #[test]
    fn challenge_families_are_exported_and_count() {
        let m = Metrics::new(0);
        MetricsState::bump(&m.state.challenge_events, ChallengeEvent::Solved.index());
        MetricsState::bump(&m.state.clearance_checks, ClearanceCheck::Rejected.index());
        m.state.challenge_solve.observe(700_000_000);
        let text = m.encode().unwrap();
        for line in [
            r#"prxwaf_challenge_events_total{event="issued"} 0"#,
            r#"prxwaf_challenge_events_total{event="solved"} 1"#,
            r#"prxwaf_challenge_events_total{event="non_interactive"} 0"#,
            r#"prxwaf_challenge_clearance_checks_total{result="rejected"} 1"#,
            r#"prxwaf_challenge_clearance_checks_total{result="valid"} 0"#,
            r#"prxwaf_challenge_solve_seconds_bucket{le="1.0"} 1"#,
            "prxwaf_challenge_solve_seconds_count 1",
        ] {
            assert!(text.lines().any(|l| l == line), "missing {line:?} in\n{text}");
        }
        assert_eq!(RequestAction::Challenge.label(), "challenge");
        assert_eq!(VerdictAction::Challenge.label(), RequestAction::Challenge.label());
    }
}
