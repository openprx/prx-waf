//! Request-body admission (B58): what Lane 1 reads of each body window, and
//! the data limit, `[content_security.body] max_data_bytes`.
//!
//! A body is classed once per request, at the first window that brings
//! bytes, from its media type and what the structured-body scanner made of
//! those bytes:
//!
//! | Class | When | Data bytes | Lane 1 reads in a window |
//! |---|---|---|---|
//! | `parsed` | a JSON or XML document opened (routed or sniffed), or a urlencoded form | every byte | the raw copies and the members |
//! | `multipart` | `multipart/*` with a declared boundary | every byte but file payloads | the field members, form style; the raw copies too while the whole body is within `lane1.max_body_bytes` |
//! | `text` | anything else not opaque | every byte | the raw copies |
//! | `opaque` | one of `opaque_types` (never a `+json` or `+xml` subtype), or untyped, not a `POST`, with a NUL byte in the first window; and no JSON or XML document opened | none | the raw copies while the whole body is within `lane1.max_body_bytes`, otherwise nothing |
//!
//! A `multipart` body whose `Content-Type` also names an XML type, which the
//! structured-body scanner reads as XML beside its envelope, is data in every
//! byte, and Lane 1 reads its raw copies in every window, as for an XML body,
//! besides its members.
//!
//! A body of an opaque type whose first window leaves the sniff open (no
//! significant byte yet) is `text`: it may still open a document, so its
//! bytes count. A body is admitted window by window while its data bytes
//! stay within the limit. The window that takes it over is refused with
//! 413 `BODY-LIMIT-001` before it is scanned, or, under
//! `over_data_limit = "allow"`, forwarded with Lane 1 stopped for the rest of
//! the request. Either way the request is degraded and counted once; in a
//! `log_only` host the rest of that window's inspection, the CRS among it,
//! runs on. A declared `Content-Length` over the limit is refused in the
//! header phase when the media type (and for an untyped body the method)
//! alone fixes the class as `parsed` or `text`; any other body is refused at
//! the window that crosses the limit.
//!
//! The UTF-16 or UTF-32 encoding of a text body is also decided at its first
//! window, and every later window is read for Lane 1 in it
//! ([`RawText`]).
//!
//! The bytes Lane 1 admits also extend its deadline
//! (`lane1.deadline_ms_per_mib`, see
//! [`super::content_security::ContentInspectionState::lane1_allowance`]).
//! `docs/dos-budget.md` §2.2 is the operator's view of this module.

use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use waf_common::content_security_config::{BodyInspectionConfig, DEFAULT_BODY_MAX_DATA_BYTES, DEFAULT_OPAQUE_TYPES};
use waf_common::content_type_policy;
use waf_common::metrics::{self, BodyBytesClass, BudgetEvent};
use waf_common::{DetectionResult, Phase, RequestCtx};

use super::body_processors::TextEncoding;

use super::Lane1BodyBudget;

/// Rule id of the data-limit refusal.
pub(crate) const BODY_LIMIT_RULE_ID: &str = "BODY-LIMIT-001";

/// Status of the data-limit refusal: the client sent more than the WAF
/// inspects.
pub(crate) const BODY_LIMIT_STATUS: u16 = 413;

/// What a body over the data limit gets (`over_data_limit`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverDataLimit {
    /// 413 `BODY-LIMIT-001`; logged instead in a `log_only` host.
    Refuse,
    /// Forwarded, counted and degraded, with Lane 1 stopped at the limit.
    Allow,
}

impl OverDataLimit {
    /// Strict: anything but `refuse` or `allow` is an error.
    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "refuse" => Ok(Self::Refuse),
            "allow" => Ok(Self::Allow),
            other => Err(format!(
                "content_security.body.over_data_limit must be one of refuse/allow, got '{other}'"
            )),
        }
    }
}

/// `opaque_types`, compiled.
///
/// `type/subtype`, `type/*` and `type/prefix*` entries, lowercase, read as
/// the media ranges of the content-type policy are
/// ([`content_type_policy::media_range_matches`]), with one rule of its own
/// (see [`Self::matches`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpaqueTypes {
    ranges: Vec<String>,
}

impl OpaqueTypes {
    /// Compile validated `type/subtype`, `type/*` and `type/prefix*`
    /// entries.
    #[must_use]
    pub fn compile<S: AsRef<str>>(entries: &[S]) -> Self {
        Self {
            ranges: entries
                .iter()
                .map(|entry| entry.as_ref().to_ascii_lowercase())
                .collect(),
        }
    }

    /// Whether `media`, a lowercase media type without parameters, is
    /// opaque. A family matches a media type with a subtype only: `type/*`
    /// is not `type/`, while `type/prefix*` is `type/prefix` too.
    ///
    /// No entry matches a subtype with a `+json` or `+xml` structured-syntax
    /// suffix (RFC 6839): such a body is JSON or XML to the origin, framed or
    /// not (`application/grpc+json` is a JSON codec behind a binary envelope
    /// the document sniff cannot open), so it stays data.
    pub(crate) fn matches(&self, media: &str) -> bool {
        let Some((_, subtype)) = media.split_once('/') else {
            return false;
        };
        if subtype.is_empty() || subtype.ends_with("+json") || subtype.ends_with("+xml") {
            return false;
        }
        content_type_policy::media_type_listed(&self.ranges, media)
    }
}

/// `[content_security.body]`, compiled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodyPolicy {
    /// Most data bytes per request; `0` = no limit below the gateway ceiling.
    pub max_data_bytes: usize,
    pub over_data_limit: OverDataLimit,
    pub opaque_types: OpaqueTypes,
}

impl Default for BodyPolicy {
    fn default() -> Self {
        Self {
            max_data_bytes: DEFAULT_BODY_MAX_DATA_BYTES,
            over_data_limit: OverDataLimit::Refuse,
            opaque_types: OpaqueTypes::compile(&DEFAULT_OPAQUE_TYPES),
        }
    }
}

impl BodyPolicy {
    /// Compile a validated `[content_security.body]`.
    pub fn compile(cfg: &BodyInspectionConfig) -> Result<Self, String> {
        Ok(Self {
            max_data_bytes: cfg.max_data_bytes,
            over_data_limit: OverDataLimit::parse(&cfg.over_data_limit)?,
            opaque_types: OpaqueTypes::compile(&cfg.opaque_types),
        })
    }

    /// The limit and its policy for `ctx`'s host: the host's own
    /// `max_data_body_bytes` and `over_data_limit` where it sets a valid one,
    /// the global value otherwise. An invalid host value is reported at
    /// ERROR (throttled) and replaced by the global value for that field
    /// only.
    pub(crate) fn for_host(&self, ctx: &RequestCtx) -> (usize, OverDataLimit) {
        let defense = &ctx.host_config.defense_config;
        let limit = match defense.max_data_body_bytes {
            None => self.max_data_bytes,
            Some(bytes) if bytes == 0 || bytes >= MIN_HOST_MAX_DATA_BYTES => bytes,
            Some(_) => {
                warn_invalid_host_setting(ctx, "max_data_body_bytes", "0 or at least 65536");
                self.max_data_bytes
            }
        };
        let policy = defense
            .over_data_limit
            .as_deref()
            .map_or(self.over_data_limit, |value| {
                OverDataLimit::parse(value).unwrap_or_else(|_| {
                    warn_invalid_host_setting(ctx, "over_data_limit", "refuse or allow");
                    self.over_data_limit
                })
            });
        (limit, policy)
    }
}

/// The smallest non-zero per-host limit, as for the global key.
const MIN_HOST_MAX_DATA_BYTES: usize = waf_common::content_security_config::MIN_BODY_MAX_DATA_BYTES;

/// What a request body is, for the data limit and for Lane 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BodyClass {
    Parsed,
    Multipart,
    Text,
    Opaque,
}

impl BodyClass {
    /// The class as the refusal and the logs name it.
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Parsed => "parsed",
            Self::Multipart => "multipart",
            Self::Text => "text",
            Self::Opaque => "opaque",
        }
    }

    /// The class of a body whose media type alone decides it, before any
    /// byte arrives: `None` for `multipart/*` (file payloads do not count),
    /// for an opaque type (the body may open a document, or not) and for an
    /// untyped body of a request whose `method` is not `POST` (its first
    /// window decides whether it is binary). An untyped `POST` body is
    /// `text`, as [`classify`] classes it.
    pub(crate) fn by_type(content_type: Option<&str>, method: &str, opaque: &OpaqueTypes) -> Option<Self> {
        let media = content_type.map(super::body_processors::media_type).unwrap_or_default();
        if (media.is_empty() && !is_post(method)) || media.starts_with("multipart/") || opaque.matches(&media) {
            return None;
        }
        Some(
            if media == "application/x-www-form-urlencoded" || super::body_processors::routed_by_type(content_type) {
                Self::Parsed
            } else {
                Self::Text
            },
        )
    }
}

/// Why Lane 1 reads none, or not all, of a body window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Withheld {
    /// `lane1.max_body_bytes`: an opaque body, or a multipart body's raw
    /// copies, larger than it. Counted as `lane1_body/max_body_bytes`.
    BodyBudget,
    /// The request passed `body.max_data_bytes`: Lane 1 stopped for it.
    DataLimit,
}

/// What Lane 1 reads of one body window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BodyAdmission {
    /// The whole body, within `lane1.max_body_bytes`: its raw copies and
    /// its JSON or XML members. What a caller without request state gets,
    /// and an opaque body that small.
    Whole,
    /// One window of a data body within the limit: its raw copies and the
    /// members the structured-body scanner rendered for it.
    Window,
    /// One window of a multipart body: its field members, form style, and
    /// with `raw` (the whole body within `lane1.max_body_bytes`) its raw
    /// copies too.
    MultipartMembers { raw: bool },
    /// No body target at all.
    Withheld(Withheld),
}

impl BodyAdmission {
    /// The admission of a body held in one buffer, for a caller that
    /// carries no request state: the whole body while it is within
    /// `budget`, nothing otherwise.
    pub(crate) fn whole_body(budget: Lane1BodyBudget, ctx: &RequestCtx) -> Self {
        if budget.admits_body(ctx) {
            Self::Whole
        } else {
            Self::Withheld(Withheld::BodyBudget)
        }
    }
}

/// How Lane 1 reads a body window's raw bytes as UTF-16 or UTF-32 text
/// (`body(transcoded)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RawText {
    /// A caller holding the whole body in one buffer: decided from it, as
    /// at a first window.
    Whole,
    /// A window of a request whose encoding was decided at its first window
    /// (`None`: read as it is), at body offset `offset`.
    Window {
        encoding: Option<TextEncoding>,
        offset: u64,
    },
}

/// What the engine knows of one body window once the structured-body
/// scanner has read it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BodyWindowFacts<'a> {
    /// Absolute offset of the window's first byte.
    pub offset: u64,
    /// The window's bytes.
    pub bytes: &'a [u8],
    /// The declared `Content-Length`, `0` when chunked.
    pub declared: u64,
    /// The request's `Content-Type`, for its `charset`.
    pub content_type: Option<&'a str>,
    /// The lowercase media type, without parameters; empty when the request
    /// has no `Content-Type` or an empty one.
    pub media: &'a str,
    /// The request line's method is `POST`: Rack and `WebOb` parse an untyped
    /// `POST` body as a form, so it is never sniffed as binary. The wire
    /// method, because method-override middleware rewrites only a wire
    /// `POST`.
    pub post: bool,
    /// [`super::body_processors::StructuredBodyScanner::opened_document`].
    pub document: Option<bool>,
    /// The multipart scanner reads the body.
    pub multipart: bool,
    /// [`super::body_processors::StructuredBodyScanner::reads_xml_mirror`]:
    /// the body is also read as XML beside its multipart envelope.
    pub xml_mirror: bool,
    /// File-part payload bytes among the window's new bytes.
    pub file_bytes: u64,
}

/// The result of counting one body window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WindowOutcome {
    /// Within the limit, or already past it: what Lane 1 reads.
    Admitted(BodyAdmission),
    /// This window took the request's data over the limit: `data` bytes of
    /// a `class` body. Reported once per request.
    OverLimit { data: u64, class: BodyClass },
}

/// One request's body accounting.
#[derive(Debug, Clone)]
pub(crate) struct BodyAccount {
    /// Decided at the first window that brings bytes.
    class: Option<BodyClass>,
    /// Absolute end of the bytes counted so far.
    consumed: u64,
    /// Data bytes counted so far.
    data: u64,
    /// Bytes Lane 1 admitted over the request, restarts included: what the
    /// deadline allowance is computed from.
    admitted: u64,
    /// The request passed the limit (or was refused for it in the header
    /// phase): Lane 1 reads no more of it, and it is not reported again.
    passed: bool,
    /// The body's text encoding, decided with its class.
    encoding: Option<TextEncoding>,
    /// Absolute offset of the current window.
    offset: u64,
    /// The current window's admission, taken by its Lane 1 evaluation.
    admission: Option<BodyAdmission>,
}

impl BodyAccount {
    /// The body's class, once its first window with bytes decided it.
    pub(crate) const fn class(&self) -> Option<BodyClass> {
        self.class
    }

    /// A request that has sent no body yet.
    pub(crate) const fn new() -> Self {
        Self {
            class: None,
            consumed: 0,
            data: 0,
            admitted: 0,
            passed: false,
            encoding: None,
            offset: 0,
            admission: None,
        }
    }

    /// Bytes Lane 1 admitted on this request.
    pub(crate) const fn admitted(&self) -> u64 {
        self.admitted
    }

    /// Whether the request passed the limit.
    pub(crate) const fn passed(&self) -> bool {
        self.passed
    }

    /// Keep `admission` for the Lane 1 evaluation of the current window.
    pub(crate) const fn set_admission(&mut self, admission: BodyAdmission) {
        self.admission = Some(admission);
    }

    /// Take the current window's admission, with how its raw bytes are
    /// read as text; `None` when the engine decided none (a caller that
    /// evaluates without it).
    pub(crate) const fn take_admission(&mut self) -> Option<(BodyAdmission, RawText)> {
        match self.admission.take() {
            Some(admission) => Some((
                admission,
                RawText::Window {
                    encoding: self.encoding,
                    offset: self.offset,
                },
            )),
            None => None,
        }
    }

    /// The header phase: a declared `Content-Length` over `limit`, for a
    /// body of `class`. The request passes the limit here, so no window of
    /// it is admitted later. `Some` the first time only.
    pub(crate) fn declared_over(&mut self, declared: u64, class: BodyClass, limit: usize) -> Option<WindowOutcome> {
        if self.passed || limit == 0 || declared <= u64::try_from(limit).unwrap_or(u64::MAX) {
            return None;
        }
        self.passed = true;
        Some(WindowOutcome::OverLimit { data: declared, class })
    }

    /// Count one window and decide what Lane 1 reads of it.
    ///
    /// The window's new bytes are those past the bytes already counted (the
    /// gateway's overlap is not counted twice); a window at offset `0` after
    /// bytes were counted restarts the body, as the structured-body scanner
    /// does, and its data count with it. The allowance's admitted bytes and
    /// a passed limit are the request's and stay.
    pub(crate) fn window(
        &mut self,
        facts: &BodyWindowFacts<'_>,
        limit: usize,
        opaque: &OpaqueTypes,
        raw_budget: Lane1BodyBudget,
    ) -> WindowOutcome {
        if facts.offset == 0 && self.consumed > 0 {
            self.class = None;
            self.encoding = None;
            self.consumed = 0;
            self.data = 0;
        }
        self.offset = facts.offset;
        let len = u64::try_from(facts.bytes.len()).unwrap_or(u64::MAX);
        let end = facts.offset.saturating_add(len);
        // A window past the bytes counted leaves a gap; all of it is new.
        let new = if facts.offset > self.consumed {
            len
        } else {
            end.saturating_sub(self.consumed)
        };
        self.consumed = self.consumed.max(end);
        if self.class.is_none() && new > 0 {
            self.class = Some(classify(facts, opaque));
            self.encoding = TextEncoding::of_body(facts.content_type, facts.bytes, facts.offset);
        }
        let Some(class) = self.class else {
            return WindowOutcome::Admitted(BodyAdmission::Window);
        };
        // A multipart body also read as XML is read as an XML body is: data
        // in every byte, and its raw copies in every window, besides its
        // members.
        let as_xml = class == BodyClass::Multipart && facts.xml_mirror;
        let files = if class == BodyClass::Multipart && !as_xml {
            facts.file_bytes.min(new)
        } else {
            0
        };
        let data = match class {
            BodyClass::Opaque => 0,
            BodyClass::Multipart => new - files,
            BodyClass::Parsed | BodyClass::Text => new,
        };
        record_bytes(class, data, files, new);
        if self.passed {
            return WindowOutcome::Admitted(BodyAdmission::Withheld(Withheld::DataLimit));
        }
        self.data = self.data.saturating_add(data);
        if limit != 0 && self.data > u64::try_from(limit).unwrap_or(u64::MAX) {
            self.passed = true;
            return WindowOutcome::OverLimit { data: self.data, class };
        }
        let raw = as_xml || whole_within(raw_budget, end, facts.declared);
        let (admission, admitted) = match class {
            BodyClass::Parsed | BodyClass::Text => (BodyAdmission::Window, new),
            BodyClass::Multipart => (BodyAdmission::MultipartMembers { raw }, if raw { new } else { data }),
            BodyClass::Opaque if raw => (BodyAdmission::Whole, new),
            BodyClass::Opaque => (BodyAdmission::Withheld(Withheld::BodyBudget), 0),
        };
        self.admitted = self.admitted.saturating_add(admitted);
        WindowOutcome::Admitted(admission)
    }
}

/// The class of a body at its first window that brings bytes. A document
/// that opened makes it `parsed` whatever its type; a multipart body with a
/// boundary is `multipart` even when listed as opaque, because its fields
/// are data. An untyped body of a request other than a `POST` whose first
/// window holds a NUL byte sniffs as binary and is treated as an opaque
/// type; an untyped `POST` body, which Rack and `WebOb` parse as a form, and a
/// typed body are never sniffed into one.
fn classify(facts: &BodyWindowFacts<'_>, opaque: &OpaqueTypes) -> BodyClass {
    if facts.document == Some(true) {
        BodyClass::Parsed
    } else if facts.multipart {
        BodyClass::Multipart
    } else if opaque.matches(facts.media) || sniffs_binary(facts) {
        // Not opaque while a document may still open: its bytes count.
        if facts.document == Some(false) {
            BodyClass::Opaque
        } else {
            BodyClass::Text
        }
    } else if facts.media == "application/x-www-form-urlencoded" {
        BodyClass::Parsed
    } else {
        BodyClass::Text
    }
}

/// An untyped body, sent with a method other than `POST`, whose window holds
/// a NUL byte.
fn sniffs_binary(facts: &BodyWindowFacts<'_>) -> bool {
    facts.media.is_empty() && !facts.post && facts.bytes.contains(&0)
}

/// Whether `method`, the request line's, is `POST`. Case-insensitively, so
/// a lowercase spelling some servers pass through is not sniffed either.
pub(crate) const fn is_post(method: &str) -> bool {
    method.eq_ignore_ascii_case("POST")
}

/// Whether the whole body is within `lane1.max_body_bytes`: the bytes up to
/// this window's end and the declared length both are. A chunked body is
/// judged by the bytes so far, so its raw copies stop at the window that
/// passes the budget.
fn whole_within(budget: Lane1BodyBudget, end: u64, declared: u64) -> bool {
    if budget.is_unlimited() {
        return true;
    }
    let max = u64::try_from(budget.max_body_bytes()).unwrap_or(u64::MAX);
    end <= max && declared <= max
}

/// `prxwaf_request_body_bytes_total` for one window's new bytes.
fn record_bytes(class: BodyClass, data: u64, files: u64, new: u64) {
    match class {
        BodyClass::Parsed => metrics::record_request_body_bytes(BodyBytesClass::Parsed, new),
        BodyClass::Text => metrics::record_request_body_bytes(BodyBytesClass::Text, new),
        BodyClass::Opaque => metrics::record_request_body_bytes(BodyBytesClass::Opaque, new),
        BodyClass::Multipart => {
            metrics::record_request_body_bytes(BodyBytesClass::MultipartFields, data);
            metrics::record_request_body_bytes(BodyBytesClass::MultipartFiles, files);
        }
    }
}

/// The `BODY-LIMIT-001` refusal: the data bytes, the limit and the class,
/// never body content.
pub(crate) fn body_limit_result(data: u64, limit: usize, class: BodyClass) -> DetectionResult {
    DetectionResult {
        rule_id: Some(BODY_LIMIT_RULE_ID.to_string()),
        rule_name: "Request body over the inspection limit".to_string(),
        phase: Phase::Owasp,
        detail: format!(
            "content_security.body.max_data_bytes: {data} data bytes over the {limit} byte limit ({})",
            class.label()
        ),
    }
}

/// Sentinel for "no WARN yet", so the first event is reported at once.
const NEVER_WARNED: u64 = u64::MAX;

/// How often each WARN here is repeated.
const WARN_INTERVAL_SECS: u64 = 30;

/// Requests refused (or logged in a `log_only` host) for the data limit.
static DATA_LIMIT_REFUSALS: AtomicU64 = AtomicU64::new(0);
static DATA_LIMIT_REFUSAL_LAST_WARN: AtomicU64 = AtomicU64::new(NEVER_WARNED);

/// Requests forwarded past the data limit under `allow`.
static DATA_LIMIT_FORWARDS: AtomicU64 = AtomicU64::new(0);
static DATA_LIMIT_FORWARD_LAST_WARN: AtomicU64 = AtomicU64::new(NEVER_WARNED);

/// Invalid per-host body settings met on requests.
static INVALID_HOST_SETTINGS: AtomicU64 = AtomicU64::new(0);
static INVALID_HOST_SETTING_LAST_WARN: AtomicU64 = AtomicU64::new(NEVER_WARNED);

/// Anchor of the WARN throttles.
static WARN_EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

/// Whether a WARN throttled by `last` is due now; claims the interval.
fn warn_due(last: &AtomicU64) -> bool {
    let now = WARN_EPOCH.elapsed().as_secs();
    let previous = last.load(Ordering::Relaxed);
    if previous != NEVER_WARNED && now.saturating_sub(previous) < WARN_INTERVAL_SECS {
        return false;
    }
    // Lost race: another thread is emitting this interval's line.
    last.compare_exchange(previous, now, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
}

/// Count a request that passed the data limit, once, and say so at most
/// once per [`WARN_INTERVAL_SECS`] per policy. Host and path only, no
/// values.
#[cold]
pub(crate) fn record_data_limit(ctx: &RequestCtx, policy: OverDataLimit, data: u64, limit: usize, class: BodyClass) {
    match policy {
        OverDataLimit::Refuse => {
            metrics::record_budget_event(BudgetEvent::BodyDataLimitReject);
            let total = DATA_LIMIT_REFUSALS.fetch_add(1, Ordering::Relaxed).saturating_add(1);
            if warn_due(&DATA_LIMIT_REFUSAL_LAST_WARN) {
                tracing::warn!(
                    refused_requests = total,
                    data_bytes = data,
                    max_data_bytes = limit,
                    class = class.label(),
                    host = %ctx.host,
                    path = %ctx.path,
                    "request body over the inspection limit (content_security.body.max_data_bytes): \
                     refused with 413 (BODY-LIMIT-001), or logged in a log_only host, where Lane 1 \
                     stops for the rest of the request. Multipart file payloads and opaque_types \
                     bodies do not count. See docs/dos-budget.md §2.2."
                );
            }
        }
        OverDataLimit::Allow => {
            metrics::record_budget_event(BudgetEvent::BodyDataLimitForward);
            let total = DATA_LIMIT_FORWARDS.fetch_add(1, Ordering::Relaxed).saturating_add(1);
            if warn_due(&DATA_LIMIT_FORWARD_LAST_WARN) {
                tracing::warn!(
                    forwarded_requests = total,
                    data_bytes = data,
                    max_data_bytes = limit,
                    class = class.label(),
                    host = %ctx.host,
                    path = %ctx.path,
                    "request body over the inspection limit FORWARDED because \
                     content_security.body.over_data_limit = \"allow\": the sqli/xss/rce/traversal \
                     detectors did NOT read the body past the limit, and the verdict is marked \
                     degraded. OWASP CRS still read every window. See docs/dos-budget.md §2.2."
                );
            }
        }
    }
}

/// Report a host's invalid body setting, at most once per
/// [`WARN_INTERVAL_SECS`].
#[cold]
fn warn_invalid_host_setting(ctx: &RequestCtx, field: &'static str, expected: &'static str) {
    let total = INVALID_HOST_SETTINGS.fetch_add(1, Ordering::Relaxed).saturating_add(1);
    if !warn_due(&INVALID_HOST_SETTING_LAST_WARN) {
        return;
    }
    tracing::error!(
        requests = total,
        field,
        expected,
        host = %ctx.host,
        "defense_config.{field} of this host is invalid (expected {expected}); the global \
         content_security.body value applies to this field"
    );
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bytes::Bytes;
    use waf_common::HostConfig;

    use super::*;

    const LIMIT: usize = 1024 * 1024;
    const LIMIT_BYTES: u64 = 1024 * 1024;
    const WINDOW: u64 = 64 * 1024;
    const OVERLAP: u64 = 4 * 1024;

    /// The longest window the tests build: one with the overlap before it.
    const FILL: usize = 68 * 1024;
    /// A window's worth of text bytes, and of NUL bytes.
    static TEXT: [u8; FILL] = [b'x'; FILL];
    static NULS: [u8; FILL] = [0; FILL];

    fn bytes(fill: &'static [u8; FILL], len: u64) -> &'static [u8] {
        fill.get(..usize::try_from(len).unwrap_or(usize::MAX)).unwrap_or(fill)
    }

    /// A `PUT` window of `len` text bytes.
    fn facts(offset: u64, len: u64, media: &str) -> BodyWindowFacts<'_> {
        BodyWindowFacts {
            offset,
            bytes: bytes(&TEXT, len),
            declared: 0,
            content_type: None,
            media,
            post: false,
            document: Some(false),
            multipart: false,
            xml_mirror: false,
            file_bytes: 0,
        }
    }

    fn opaque() -> OpaqueTypes {
        OpaqueTypes::compile(&DEFAULT_OPAQUE_TYPES)
    }

    /// The gateway's windows over `len` bytes: `(offset, len)`.
    fn windows(len: u64) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        let mut pos = 0;
        while pos < len {
            let start = pos.saturating_sub(OVERLAP);
            let end = (pos + WINDOW).min(len);
            out.push((start, end - start));
            pos = end;
        }
        out
    }

    #[test]
    fn opaque_types_match_exact_types_and_families() {
        let types = OpaqueTypes::compile(&["Image/*", "application/PDF"]);
        assert!(types.matches("image/png"));
        assert!(types.matches("application/pdf"));
        assert!(!types.matches("image/"), "a family needs a subtype");
        assert!(!types.matches("image"));
        assert!(!types.matches("application/pdf+json"));
        assert!(!types.matches("text/plain"));
        assert!(opaque().matches("application/octet-stream"));
        assert!(opaque().matches("video/mp4"));
        assert!(!opaque().matches("application/json"));

        // `type/prefix*` is the prefix itself and every subtype after it.
        let grpc = OpaqueTypes::compile(&["application/grpc+*", "application/GRPC-web*"]);
        assert!(grpc.matches("application/grpc+proto"));
        assert!(grpc.matches("application/grpc+"), "the prefix itself");
        assert!(grpc.matches("application/grpc-web"));
        assert!(grpc.matches("application/grpc-web-text+proto"));
        assert!(!grpc.matches("application/grpc"));
        assert!(!grpc.matches("application/grpcx"));
        for shipped in [
            "application/grpc",
            "application/grpc+proto",
            "application/grpc-web",
            "application/grpc-web+proto",
            "application/grpc-web-text",
            "application/x-protobuf",
        ] {
            assert!(opaque().matches(shipped), "{shipped}");
        }
        assert!(!opaque().matches("application/protobuf+json"));

        // A `+json` or `+xml` subtype is data whatever the entries say: the
        // JSON gRPC codecs, and an operator's family or exact entry alike.
        for structured in [
            "application/grpc+json",
            "application/grpc-web+json",
            "application/grpc-web-text+json",
            "application/grpc+xml",
        ] {
            assert!(!opaque().matches(structured), "{structured}");
        }
        let operator = OpaqueTypes::compile(&["application/*", "application/vnd.acme+json", "image/svg+xml"]);
        assert!(operator.matches("application/vnd.acme"));
        assert!(!operator.matches("application/vnd.acme+json"));
        assert!(!operator.matches("application/soap+xml"));
        assert!(!operator.matches("image/svg+xml"));
    }

    #[test]
    fn over_data_limit_is_strict() {
        assert_eq!(OverDataLimit::parse("refuse"), Ok(OverDataLimit::Refuse));
        assert_eq!(OverDataLimit::parse("allow"), Ok(OverDataLimit::Allow));
        assert!(OverDataLimit::parse("Allow").is_err());
        assert!(OverDataLimit::parse("").is_err());
    }

    /// A data body is admitted window by window up to the limit, counting
    /// the overlap once, and refused at the window that passes it, once.
    #[test]
    fn data_windows_count_new_bytes_up_to_the_limit() {
        let mut account = BodyAccount::new();
        let mut outcomes = Vec::new();
        for (offset, len) in windows(LIMIT_BYTES + 1) {
            let mut window = facts(offset, len, "application/json");
            window.document = Some(true);
            outcomes.push(account.window(&window, LIMIT, &opaque(), Lane1BodyBudget::DEFAULT));
        }
        assert_eq!(outcomes.len(), 17);
        assert!(
            outcomes
                .iter()
                .take(16)
                .all(|o| *o == WindowOutcome::Admitted(BodyAdmission::Window))
        );
        assert_eq!(
            outcomes.last(),
            Some(&WindowOutcome::OverLimit {
                data: LIMIT_BYTES + 1,
                class: BodyClass::Parsed
            })
        );
        assert_eq!(account.admitted(), LIMIT_BYTES, "the refused window is not admitted");
        // A later window is withheld and not reported again.
        let window = facts(LIMIT_BYTES, 10, "application/json");
        assert_eq!(
            account.window(&window, LIMIT, &opaque(), Lane1BodyBudget::DEFAULT),
            WindowOutcome::Admitted(BodyAdmission::Withheld(Withheld::DataLimit))
        );
    }

    /// `0` is no limit.
    #[test]
    fn a_zero_limit_admits_every_window() {
        let mut account = BodyAccount::new();
        for (offset, len) in windows(3 * LIMIT_BYTES) {
            let outcome = account.window(
                &facts(offset, len, "text/plain"),
                0,
                &opaque(),
                Lane1BodyBudget::DEFAULT,
            );
            assert_eq!(outcome, WindowOutcome::Admitted(BodyAdmission::Window));
        }
        assert_eq!(account.admitted(), 3 * LIMIT_BYTES);
        assert_eq!(account.declared_over(u64::MAX, BodyClass::Text, 0), None);
    }

    /// Multipart file bytes are not data; the fields' members are read in
    /// every window, the raw copies only while the whole body is within the
    /// Lane 1 body budget.
    #[test]
    fn multipart_file_bytes_do_not_count() {
        let mut account = BodyAccount::new();
        let mut window = facts(0, WINDOW, "multipart/form-data");
        window.multipart = true;
        window.file_bytes = WINDOW - 100;
        window.declared = 10 * LIMIT_BYTES;
        assert_eq!(
            account.window(&window, LIMIT, &opaque(), Lane1BodyBudget::DEFAULT),
            WindowOutcome::Admitted(BodyAdmission::MultipartMembers { raw: false })
        );
        for k in 1..100 {
            window.offset = k * WINDOW - OVERLAP;
            window.bytes = bytes(&TEXT, WINDOW + OVERLAP);
            window.file_bytes = WINDOW;
            assert_eq!(
                account.window(&window, LIMIT, &opaque(), Lane1BodyBudget::DEFAULT),
                WindowOutcome::Admitted(BodyAdmission::MultipartMembers { raw: false })
            );
        }
        assert_eq!(account.admitted(), 100, "only the field bytes were admitted");

        let mut small = BodyAccount::new();
        let mut whole = facts(0, 4096, "multipart/form-data");
        whole.multipart = true;
        whole.declared = 4096;
        whole.file_bytes = 4000;
        assert_eq!(
            small.window(&whole, LIMIT, &opaque(), Lane1BodyBudget::DEFAULT),
            WindowOutcome::Admitted(BodyAdmission::MultipartMembers { raw: true })
        );
        assert_eq!(small.admitted(), 4096, "the raw copies read every byte");
    }

    /// A multipart body also read as XML (B61) is read as an XML body is:
    /// its file bytes are data, its raw copies are read in every window
    /// besides its members, and the limit refuses the window that takes it
    /// over. The same windows without the XML reading are the control.
    #[test]
    fn a_multipart_body_read_as_xml_counts_every_byte() {
        for xml_mirror in [true, false] {
            let mut account = BodyAccount::new();
            let mut window = facts(0, WINDOW, "multipart/related");
            window.multipart = true;
            window.xml_mirror = xml_mirror;
            window.file_bytes = WINDOW - 100;
            window.declared = 10 * LIMIT_BYTES;
            let mut outcomes = vec![account.window(&window, LIMIT, &opaque(), Lane1BodyBudget::DEFAULT)];
            for k in 1..20 {
                window.offset = k * WINDOW - OVERLAP;
                window.bytes = bytes(&TEXT, WINDOW + OVERLAP);
                window.file_bytes = WINDOW;
                outcomes.push(account.window(&window, LIMIT, &opaque(), Lane1BodyBudget::DEFAULT));
            }
            if xml_mirror {
                let read = WindowOutcome::Admitted(BodyAdmission::MultipartMembers { raw: true });
                assert!(outcomes.iter().take(16).all(|outcome| *outcome == read), "{outcomes:?}");
                assert_eq!(
                    outcomes.get(16),
                    Some(&WindowOutcome::OverLimit {
                        data: 17 * WINDOW,
                        class: BodyClass::Multipart
                    })
                );
                assert_eq!(
                    account.admitted(),
                    16 * WINDOW,
                    "every byte up to the limit was admitted"
                );
            } else {
                let members = WindowOutcome::Admitted(BodyAdmission::MultipartMembers { raw: false });
                assert!(outcomes.iter().all(|outcome| *outcome == members), "{outcomes:?}");
                assert_eq!(account.admitted(), 100, "only the field bytes were admitted");
            }
        }
    }

    /// Opaque bytes do not count; a small opaque body is read whole, a
    /// larger one not at all.
    #[test]
    fn opaque_bodies_do_not_count() {
        let mut account = BodyAccount::new();
        let mut outcomes = Vec::new();
        for (offset, len) in windows(3 * LIMIT_BYTES) {
            outcomes.push(account.window(
                &facts(offset, len, "application/octet-stream"),
                LIMIT,
                &opaque(),
                Lane1BodyBudget::DEFAULT,
            ));
        }
        assert_eq!(
            outcomes.first(),
            Some(&WindowOutcome::Admitted(BodyAdmission::Whole)),
            "a chunked body's first 64 KiB are within the Lane 1 body budget"
        );
        assert!(
            outcomes
                .iter()
                .skip(1)
                .all(|o| *o == WindowOutcome::Admitted(BodyAdmission::Withheld(Withheld::BodyBudget)))
        );

        let mut declared = BodyAccount::new();
        let mut window = facts(0, WINDOW, "image/png");
        window.declared = 2 * WINDOW;
        assert_eq!(
            declared.window(&window, LIMIT, &opaque(), Lane1BodyBudget::DEFAULT),
            WindowOutcome::Admitted(BodyAdmission::Withheld(Withheld::BodyBudget)),
            "a declared length over the budget withholds the first window too"
        );
    }

    /// An opaque type is parsed when a document opened, and counts as text
    /// while one may still open.
    #[test]
    fn an_opaque_type_that_opens_or_may_open_a_document_counts() {
        for (document, class) in [(Some(true), BodyClass::Parsed), (None, BodyClass::Text)] {
            let mut account = BodyAccount::new();
            let mut over = None;
            for (offset, len) in windows(2 * LIMIT_BYTES) {
                let mut window = facts(offset, len, "application/octet-stream");
                window.document = document;
                if let WindowOutcome::OverLimit { class, .. } =
                    account.window(&window, LIMIT, &opaque(), Lane1BodyBudget::DEFAULT)
                {
                    over = Some(class);
                    break;
                }
            }
            assert_eq!(over, Some(class), "{document:?}");
        }
        // A multipart body listed as opaque is still multipart.
        let listed = OpaqueTypes::compile(&["multipart/*"]);
        let mut window = facts(0, 10, "multipart/form-data");
        window.multipart = true;
        assert_eq!(classify(&window, &listed), BodyClass::Multipart);
    }

    /// An untyped body of a request other than a `POST` whose first window
    /// holds a NUL byte is opaque once no document can open, parsed when one
    /// did, and text while one may; one without a NUL is text. An untyped
    /// `POST` body, which Rack and `WebOb` parse as a form, and a typed body are
    /// never sniffed into opaque.
    #[test]
    fn an_untyped_body_with_a_nul_is_opaque_unless_posted() {
        let types = opaque();
        let class = |media: &str, post: bool, nul: bool, document: Option<bool>| {
            let mut window = facts(0, WINDOW, media);
            window.post = post;
            window.bytes = bytes(if nul { &NULS } else { &TEXT }, WINDOW);
            window.document = document;
            classify(&window, &types)
        };
        assert_eq!(class("", false, true, Some(false)), BodyClass::Opaque);
        assert_eq!(class("", false, true, Some(true)), BodyClass::Parsed);
        assert_eq!(class("", false, true, None), BodyClass::Text);
        assert_eq!(class("", false, false, Some(false)), BodyClass::Text);
        assert_eq!(class("", true, true, Some(false)), BodyClass::Text, "an untyped POST");
        assert_eq!(class("", true, true, Some(true)), BodyClass::Parsed);
        for typed in [
            "text/plain",
            "application/x-www-form-urlencoded",
            "application/json",
            "application/xml",
            "application/x-custom",
        ] {
            assert_ne!(class(typed, false, true, Some(false)), BodyClass::Opaque, "{typed}");
        }
        for (method, post) in [
            ("POST", true),
            ("post", true),
            ("PUT", false),
            ("PATCH", false),
            ("POSTX", false),
        ] {
            assert_eq!(is_post(method), post, "{method}");
        }

        // Classed at the first window: a NUL in a later one changes nothing,
        // and an opaque body's later windows are not counted.
        let mut account = BodyAccount::new();
        let mut text = facts(0, WINDOW, "");
        assert_eq!(
            account.window(&text, LIMIT, &types, Lane1BodyBudget::DEFAULT),
            WindowOutcome::Admitted(BodyAdmission::Window)
        );
        text = facts(WINDOW - OVERLAP, WINDOW, "");
        text.bytes = bytes(&NULS, WINDOW);
        assert_eq!(
            account.window(&text, LIMIT, &types, Lane1BodyBudget::DEFAULT),
            WindowOutcome::Admitted(BodyAdmission::Window),
            "still text"
        );
        let mut binary = BodyAccount::new();
        for (offset, len) in windows(3 * LIMIT_BYTES) {
            let mut window = facts(offset, len, "");
            if offset == 0 {
                window.bytes = bytes(&NULS, len);
            }
            assert!(
                matches!(
                    binary.window(&window, LIMIT, &types, Lane1BodyBudget::DEFAULT),
                    WindowOutcome::Admitted(_)
                ),
                "an untyped binary body is not counted"
            );
        }
    }

    /// A restart at offset 0 counts the body again from its start; the
    /// admitted bytes of the allowance stay.
    #[test]
    fn a_restart_counts_the_body_again() {
        let mut account = BodyAccount::new();
        let budget = Lane1BodyBudget::DEFAULT;
        for _ in 0..20 {
            assert_eq!(
                account.window(&facts(0, WINDOW, "text/plain"), LIMIT, &opaque(), budget),
                WindowOutcome::Admitted(BodyAdmission::Window)
            );
        }
        assert_eq!(account.admitted(), 20 * WINDOW, "every replay was read");
    }

    /// The text encoding is decided at the first window, kept for every
    /// later one whatever its bytes, and decided again by a restart.
    #[test]
    fn the_text_encoding_is_kept_from_the_first_window() {
        static MARKED: [u8; 6] = [0xFF, 0xFE, b'a', 0, b'b', 0];
        let mut account = BodyAccount::new();
        let window = |offset: u64, bytes: &'static [u8], content_type: Option<&'static str>| BodyWindowFacts {
            bytes,
            content_type,
            ..facts(offset, 0, "text/plain")
        };
        let raw_text = |account: &mut BodyAccount| account.take_admission().map(|(_, text)| text);
        let budget = Lane1BodyBudget::DEFAULT;
        let outcome = account.window(&window(0, &MARKED, None), LIMIT, &opaque(), budget);
        let WindowOutcome::Admitted(admission) = outcome else {
            panic!("{outcome:?}");
        };
        account.set_admission(admission);
        let Some(RawText::Window {
            encoding: Some(first),
            offset: 0,
        }) = raw_text(&mut account)
        else {
            panic!("decided at the first window");
        };
        // A later window of plain bytes, at an odd offset, keeps it.
        let outcome = account.window(&window(1001, bytes(&TEXT, 100), None), LIMIT, &opaque(), budget);
        let WindowOutcome::Admitted(admission) = outcome else {
            panic!("{outcome:?}");
        };
        account.set_admission(admission);
        assert_eq!(
            raw_text(&mut account),
            Some(RawText::Window {
                encoding: Some(first),
                offset: 1001
            })
        );
        // A restart with UTF-8 bytes decides again: none.
        let outcome = account.window(&window(0, bytes(&TEXT, 100), None), LIMIT, &opaque(), budget);
        let WindowOutcome::Admitted(admission) = outcome else {
            panic!("{outcome:?}");
        };
        account.set_admission(admission);
        assert_eq!(
            raw_text(&mut account),
            Some(RawText::Window {
                encoding: None,
                offset: 0
            })
        );
        // A declared charset decides when the bytes show no mark.
        let mut declared = BodyAccount::new();
        let outcome = declared.window(
            &window(0, bytes(&TEXT, 100), Some("text/plain; charset=utf-16le")),
            LIMIT,
            &opaque(),
            budget,
        );
        let WindowOutcome::Admitted(admission) = outcome else {
            panic!("{outcome:?}");
        };
        declared.set_admission(admission);
        assert!(matches!(
            raw_text(&mut declared),
            Some(RawText::Window {
                encoding: Some(_),
                offset: 0
            })
        ));
    }

    /// The header phase decides a declared length over the limit once.
    #[test]
    fn a_declared_length_over_the_limit_passes_it_in_the_header_phase() {
        let mut account = BodyAccount::new();
        assert_eq!(account.declared_over(LIMIT_BYTES, BodyClass::Parsed, LIMIT), None);
        assert_eq!(
            account.declared_over(LIMIT_BYTES + 1, BodyClass::Parsed, LIMIT),
            Some(WindowOutcome::OverLimit {
                data: LIMIT_BYTES + 1,
                class: BodyClass::Parsed
            })
        );
        assert!(account.passed());
        assert_eq!(account.declared_over(LIMIT_BYTES + 1, BodyClass::Parsed, LIMIT), None);
        assert_eq!(
            account.window(
                &facts(0, WINDOW, "application/json"),
                LIMIT,
                &opaque(),
                Lane1BodyBudget::DEFAULT
            ),
            WindowOutcome::Admitted(BodyAdmission::Withheld(Withheld::DataLimit))
        );
    }

    #[test]
    fn the_class_by_type_leaves_multipart_and_opaque_types_to_the_body() {
        let types = opaque();
        let by_type = |content_type: Option<&str>| BodyClass::by_type(content_type, "PUT", &types);
        assert_eq!(
            by_type(Some("application/json; charset=utf-8")),
            Some(BodyClass::Parsed)
        );
        assert_eq!(by_type(Some("application/soap+xml")), Some(BodyClass::Parsed));
        assert_eq!(
            by_type(Some("Application/X-WWW-Form-Urlencoded")),
            Some(BodyClass::Parsed)
        );
        assert_eq!(by_type(Some("text/plain")), Some(BodyClass::Text));
        assert_eq!(by_type(None), None, "untyped, not a POST: the first window decides");
        assert_eq!(by_type(Some("")), None);
        assert_eq!(by_type(Some(" ; charset=utf-8")), None);
        for untyped in [None, Some(""), Some(" ; charset=utf-8")] {
            assert_eq!(
                BodyClass::by_type(untyped, "POST", &types),
                Some(BodyClass::Text),
                "an untyped POST is text: {untyped:?}"
            );
        }
        assert_eq!(by_type(Some("application/grpc+proto")), None);
        assert_eq!(by_type(Some("application/grpc+json")), Some(BodyClass::Parsed));
        assert_eq!(by_type(Some("multipart/form-data; boundary=x")), None);
        assert_eq!(by_type(Some("image/png")), None);
    }

    fn host_ctx(max: Option<usize>, over: Option<&str>) -> RequestCtx {
        let mut host = HostConfig::default();
        host.defense_config.max_data_body_bytes = max;
        host.defense_config.over_data_limit = over.map(ToString::to_string);
        RequestCtx {
            req_id: "t".into(),
            client_ip: std::net::IpAddr::from([127, 0, 0, 1]),
            client_port: 0,
            method: "POST".into(),
            host: "example.com".into(),
            port: 80,
            path: "/".into(),
            query: String::new(),
            headers: std::collections::HashMap::new(),
            body_preview: Bytes::new(),
            content_length: 0,
            is_tls: false,
            host_config: Arc::new(host),
            geo: None,
        }
    }

    /// A host's valid overrides apply; an invalid one falls back to the
    /// global value for that field alone.
    #[test]
    fn per_host_overrides_apply_field_by_field() {
        let global = BodyPolicy::default();
        assert_eq!(global.for_host(&host_ctx(None, None)), (LIMIT, OverDataLimit::Refuse));
        assert_eq!(
            global.for_host(&host_ctx(Some(4 * LIMIT), Some("allow"))),
            (4 * LIMIT, OverDataLimit::Allow)
        );
        assert_eq!(global.for_host(&host_ctx(Some(0), None)), (0, OverDataLimit::Refuse));
        assert_eq!(
            global.for_host(&host_ctx(Some(65_535), Some("allow"))),
            (LIMIT, OverDataLimit::Allow),
            "an invalid limit falls back alone"
        );
        assert_eq!(
            global.for_host(&host_ctx(Some(2 * LIMIT), Some("block"))),
            (2 * LIMIT, OverDataLimit::Refuse),
            "an invalid policy falls back alone"
        );
    }

    #[test]
    fn the_refusal_names_the_numbers_and_the_class_only() {
        let result = body_limit_result(1_114_112, LIMIT, BodyClass::Multipart);
        assert_eq!(result.rule_id.as_deref(), Some("BODY-LIMIT-001"));
        assert_eq!(result.rule_name, "Request body over the inspection limit");
        assert_eq!(result.phase, Phase::Owasp);
        assert_eq!(
            result.detail,
            "content_security.body.max_data_bytes: 1114112 data bytes over the 1048576 byte limit (multipart)"
        );
    }
}
