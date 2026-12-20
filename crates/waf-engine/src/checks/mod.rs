pub mod anti_hotlink;
pub mod body_policy;
pub(crate) mod body_processors;
pub mod bot;
pub mod cc;
pub mod content_security;
pub(crate) mod cookie_unquote;
pub mod dir_traversal;
pub mod geo;
pub(crate) mod lane1_match;
pub(crate) mod multipart;
pub mod owasp;
pub mod rate_limit;
pub mod rce;
pub mod scanner;
pub mod sensitive;
pub mod sql_injection;
pub mod xss;

pub use anti_hotlink::AntiHotlinkCheck;
pub use bot::{
    BUILTIN_BAD_BOTS, BUILTIN_GOOD_BOTS, BotAction, BotCheck, BotMatch, BotPatternError, BotPatternLoadReport,
    BuiltinBotRule, MAX_USER_PATTERN_LEN, MAX_USER_PATTERNS, UserBotPattern, user_rule_id, validate_user_pattern,
};
pub use cc::CcCheck;
pub use content_security::{
    AttackKind, ContentInspectionState, ContentSecuritySubsystem, ContentVerdict, EnforcementMode, InspectionScope,
    RuleToggles, RuntimeContentSecurityConfig, SemanticAction, SemanticRuleInfo, SemanticRuleSource,
    SemanticSitePolicy, SemanticVerdict, StageDecision, semantic_rule_inventory,
};
pub use dir_traversal::DirTraversalCheck;
// `Lane1BodyBudget` is defined in this module (see below) and re-exported by
// `waf_engine`'s prelude alongside the detectors it governs.
pub use geo::{GeoCheck, GeoRule, GeoRuleMode};
pub use owasp::{
    OWASPCheck, OverrideLoadReport, PackManifest, RuleDescriptor, RuleOverrideError, RuleOverrideSpec, RulePackInfo,
    RulePackSource, RulePackStatus, RuleState,
};
pub use rate_limit::{RateLimitCheck, RateLimitHit};
pub use rce::RceCheck;
pub use scanner::ScannerCheck;
pub use sensitive::SensitiveCheck;
pub use sql_injection::SqlInjectionCheck;
pub use xss::XssCheck;

use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use waf_common::metrics::{self, BudgetEvent};
use waf_common::{DetectionResult, RequestCtx, ResponseCtx, is_form_urlencoded};

use self::body_policy::{BodyAdmission, RawText, Withheld};
use self::body_processors::BodyRoute;
use self::content_security::budget::Lane1Members;

/// Trait implemented by every WAF checker module.
///
/// Each checker is stateless (detection patterns) or uses interior mutability
/// (CC rate limiter). The pipeline calls `check()` in sequence and
/// short-circuits on the first `Some(result)`.
pub trait Check: Send + Sync {
    fn check(&self, ctx: &RequestCtx) -> Option<DetectionResult>;
}

/// A Lane 1 signature detector (SQL injection, XSS, command injection, path
/// traversal) seen as a scanner of one request target at a time.
///
/// Its [`Check::check`] is the toggle, then [`Self::fail_closed`], then
/// [`Self::scan_target`] over [`request_targets`] in order, so a caller that
/// collects the targets once can run every detector over them.
pub(crate) trait Lane1Detector: Send + Sync {
    /// The per-host toggle (`defense_config.sqli` and its siblings).
    fn enabled(&self, ctx: &RequestCtx) -> bool;
    /// `Some(XXX-000)` when a pattern set failed to compile at startup: the
    /// detector then reports every request rather than none.
    fn fail_closed(&self) -> Option<DetectionResult>;
    /// The first detection (lowest rule) in one target value.
    fn scan_target(&self, location: &str, value: &str) -> Option<DetectionResult>;
}

// ─── Response phase ───────────────────────────────────────────────────────────

/// Trait implemented by every **response-phase** WAF checker.
///
/// The counterpart of [`Check`] for `ModSecurity`'s `phase:3` / `phase:4`: the
/// implementor is shown the upstream status, the response headers and (in the
/// body phase) one bounded window of the response body, wrapped in a
/// [`ResponseCtx`] that also carries the request that provoked it.
///
/// # Why this is not just `Check`
///
/// [`Check::check`] takes `&RequestCtx`, which structurally cannot carry a
/// status code or a response body — a response-phase rule expressed through it
/// would have to smuggle its inputs through a request field, which is how a
/// detector ends up matching the wrong surface. A second trait keeps the two
/// phases' inputs honest and lets the gateway decide, by type, which pipeline a
/// checker belongs to.
///
/// # Sync on purpose
///
/// Pingora's `upstream_response_body_filter` is a **synchronous** callback, so
/// the response pipeline has no `.await` point available to it. Keeping this
/// trait sync makes that a compile-time fact rather than a runtime surprise;
/// anything that must do I/O has to hand the work off to a spawned task.
pub trait ResponseCheck: Send + Sync {
    /// Inspect one response context. `None` means "nothing found".
    fn check(&self, ctx: &ResponseCtx) -> Option<DetectionResult>;

    /// Whether this checker currently has any active response-phase rules.
    ///
    /// Dynamic checkers (such as [`crate::rule_pack::live::LiveCrsResponse`])
    /// override this so hot-loaded response rules activate immediately without
    /// buffering responses when zero response rules are loaded.
    fn is_active(&self) -> bool {
        true
    }
}

/// Forward through a shared handle, so a checker the engine already owns behind
/// an [`Arc`] can be registered here without a second copy of its compiled rule
/// set.
///
/// [`OWASPCheck`] is the case that matters: the request pipeline holds it as
/// `Arc<OWASPCheck>` and the response pipeline needs the *same* instance —
/// re-loading the rules would double the memory and, worse, let the two phases
/// drift onto different rule files after a reload.
impl<T: ResponseCheck + ?Sized> ResponseCheck for std::sync::Arc<T> {
    fn check(&self, ctx: &ResponseCtx) -> Option<DetectionResult> {
        (**self).check(ctx)
    }

    fn is_active(&self) -> bool {
        (**self).is_active()
    }
}

/// The registered response-phase checkers.
///
/// **Empty unless something registers.** [`Self::is_empty`] is what the gateway
/// tests before it does any response-phase work at all, so with no registered
/// checker the response path is byte-for-byte the one that shipped before
/// response inspection existed. `main.rs` registers the CRS check here exactly
/// when it has response-phase rules loaded
/// ([`OWASPCheck::response_rule_count`]), which keeps that invariant true for a
/// deployment whose rule set contains no `RESPONSE-95x` file.
#[derive(Default)]
pub struct ResponseCheckSet {
    checks: Vec<Box<dyn ResponseCheck>>,
}

impl ResponseCheckSet {
    /// An empty set — no response-phase inspection happens.
    #[must_use]
    pub const fn new() -> Self {
        Self { checks: Vec::new() }
    }

    /// Build a set from an explicit checker list.
    #[must_use]
    pub fn from_checks(checks: Vec<Box<dyn ResponseCheck>>) -> Self {
        Self { checks }
    }

    /// Register one more checker.
    pub fn push(&mut self, check: Box<dyn ResponseCheck>) {
        self.checks.push(check);
    }

    /// `true` when no checker currently has active response rules — the
    /// gateway's fast path.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.checks.iter().any(|check| check.is_active())
    }

    /// Number of registered checkers.
    #[must_use]
    pub fn len(&self) -> usize {
        self.checks.len()
    }

    /// Run the checkers in order and return the first finding.
    ///
    /// Same first-match-wins short-circuit as the request-phase pipeline, so a
    /// clean response costs one pass and a dirty one stops early.
    #[must_use]
    pub fn evaluate(&self, ctx: &ResponseCtx) -> Option<DetectionResult> {
        self.checks.iter().find_map(|check| check.check(ctx))
    }
}

// ─── Shared utilities ─────────────────────────────────────────────────────────

/// Decode a percent-encoded string (URL decoding, ASCII only).
#[allow(clippy::indexing_slicing)] // bounds checked by loop guard: i < len, i+2 < len
pub(crate) fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = char::from(bytes[i + 1]).to_digit(16);
            let lo = char::from(bytes[i + 2]).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                #[allow(clippy::cast_possible_truncation)]
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Iteratively URL-decode until the result stabilises or the iteration cap is reached.
///
/// This catches double/triple/…-encoded evasion attempts such as:
///   `%253Cscript%253E` → (pass 1) `%3Cscript%3E` → (pass 2) `<script>`
///
/// `MAX_DECODE_PASSES` bounds how many times the value is re-decoded. This is
/// a deliberate trade-off: too low and a deeply re-encoded payload slips
/// through with a residual encoded layer un-inspected; too high (or
/// unbounded) lets a crafted input force excessive per-request CPU work
/// (decode-loop `DoS`). 5 passes covers realistic multi-encoding depths while
/// keeping worst-case per-request work small and constant.
pub(crate) const MAX_DECODE_PASSES: usize = 5;

pub(crate) fn url_decode_recursive(input: &str) -> String {
    let mut current = url_decode(input);
    for _ in 1..MAX_DECODE_PASSES {
        let next = url_decode(&current);
        if next == current {
            break;
        }
        current = next;
    }
    current
}

/// Curated request headers that are commonly abused for injection payloads
/// (`H-5`).  Only these headers are scanned — not every arbitrary header — to
/// bound work and false positives.
const SCANNED_HEADERS: &[&str] = &[
    "user-agent",
    "referer",
    "x-forwarded-for",
    "x-real-ip",
    "x-original-url",
    "x-forwarded-host",
    "forwarded",
];

/// Static `<header>(decoded)` location label for a scanned header.
fn header_decoded_label(name: &str) -> &'static str {
    match name {
        "user-agent" => "user-agent(decoded)",
        "referer" => "referer(decoded)",
        "x-forwarded-for" => "x-forwarded-for(decoded)",
        "x-real-ip" => "x-real-ip(decoded)",
        "x-original-url" => "x-original-url(decoded)",
        "x-forwarded-host" => "x-forwarded-host(decoded)",
        "forwarded" => "forwarded(decoded)",
        _ => "header(decoded)",
    }
}

// ─── Lane 1 body budget ───────────────────────────────────────────────────────

/// How large a **whole** body the four frozen Lane 1 detectors (`SQLi` → XSS
/// → RCE → traversal) read raw when the body is not data
/// (`[content_security.lane1] max_body_bytes`).
///
/// # Scope since B58
///
/// A data body (JSON, XML, a form, text) is no longer gated here: the engine
/// admits it window by window up to `[content_security.body] max_data_bytes`
/// and refuses a larger one ([`body_policy`]), and the Lane 1 deadline grows
/// with the bytes admitted. This budget now gates only the raw copies of an
/// **opaque** body (`opaque_types`) and of a **multipart** body, whose field
/// members Lane 1 reads in every window whatever its size. A caller that
/// evaluates without request state (the stateless parity entry point and the
/// detectors' own `Check::check`) keeps the whole-body rule below.
///
/// # One budget, not one per detector
///
/// All four detectors derive their input from the single
/// [`request_targets`] collector, and the measurements show they share no work —
/// the per-detector deltas sum to the whole within 1–7%. Capping the collector
/// therefore removes the cost from all four at once, and it keeps the coverage
/// story describable: either Lane 1 read this body or it did not. Per-detector
/// caps would produce a matrix of "sqli saw the body, xss did not" states that
/// nothing downstream can reason about — and per-detector *control* already
/// exists as the per-host `defense_config.sqli` / `.xss` toggles.
///
/// # Skip, not truncate
///
/// Over budget, the raw copies contribute **no** targets at all; they are not
/// scanned as a prefix. The miss is counted, logged and marks the verdict
/// degraded. The CRS raw-body rules still read every window, and a multipart
/// body's fields are still read by Lane 1 as members.
///
/// # Default
///
/// [`Self::DEFAULT`] — 64 KiB, one gateway inspection window. `0`
/// ([`Self::UNLIMITED`]) lets Lane 1 read opaque bodies and multipart raw
/// copies too, under the deadline and its per-MiB allowance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lane1BodyBudget {
    /// Largest body Lane 1 will read, in bytes. `0` = unlimited.
    max_body_bytes: usize,
}

impl Default for Lane1BodyBudget {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl Lane1BodyBudget {
    /// No cap — every byte the gateway hands over is inspected. The behaviour of
    /// every prx-waf that shipped before this budget existed, and what
    /// `max_body_bytes = 0` still selects.
    pub const UNLIMITED: Self = Self { max_body_bytes: 0 };

    /// The shipped default: 64 KiB, one gateway inspection window.
    pub const DEFAULT: Self = Self {
        max_body_bytes: waf_common::content_security_config::DEFAULT_LANE1_MAX_BODY_BYTES,
    };

    /// Build a budget from an operator-supplied byte count. `0` = unlimited.
    #[must_use]
    pub const fn from_bytes(max_body_bytes: usize) -> Self {
        Self { max_body_bytes }
    }

    /// The configured cap in bytes; `0` when unlimited.
    #[must_use]
    pub const fn max_body_bytes(self) -> usize {
        self.max_body_bytes
    }

    /// `true` when no cap is configured.
    #[must_use]
    pub const fn is_unlimited(self) -> bool {
        self.max_body_bytes == 0
    }

    /// Whether this request's body may be read. **O(1)** — two integer
    /// comparisons, no allocation, no scan.
    ///
    /// Two terms, because either one alone is evadable:
    ///
    /// * **the declared `Content-Length`** decides the whole request the same way
    ///   for every window, so a 1 MiB body is skipped from its first window
    ///   rather than after the first 64 KiB have already been paid for;
    /// * **this window's own length**, because a chunked request declares no
    ///   `Content-Length` (the gateway records `0`) and would otherwise walk past
    ///   the budget one window at a time.
    ///
    /// The residual gap is stated rather than papered over: with a budget at or
    /// above the 68 KiB maximum window, a **chunked** body of unknown length
    /// satisfies both terms and is scanned in full. Budgets below the 64 KiB
    /// window size are unaffected by this.
    pub(crate) fn admits_body(self, ctx: &RequestCtx) -> bool {
        if self.max_body_bytes == 0 {
            return true;
        }
        if ctx.body_preview.len() > self.max_body_bytes {
            return false;
        }
        usize::try_from(ctx.content_length).is_ok_and(|declared| declared <= self.max_body_bytes)
    }
}

/// Sentinel for "no WARN has been emitted yet", so the first skip is reported
/// immediately instead of waiting out an interval.
const LANE1_SKIP_NEVER_WARNED: u64 = u64::MAX;

/// How often the aggregate skip WARN is repeated. Matches the audit-log sink's
/// drop-report cadence (`audit_log.rs:80`).
const LANE1_SKIP_WARN_INTERVAL_SECS: u64 = 30;

/// Body inspections Lane 1 declined because the budget said so.
///
/// Log-only, exactly like the queue-drop counters in `audit_log.rs` /
/// `semantic_sink.rs` / `notify.rs`: an over-budget body must never be a *silent*
/// coverage hole.
///
/// **Unit: detector invocations, not requests.** Each of the four Lane 1
/// detectors collects its own targets, and the gateway inspects a large body
/// window by window, so one oversized request contributes up to
/// `4 × window_count`. Read it as a rate signal ("is this firing, and is it
/// getting worse"), not as a request count.
static LANE1_BODY_SKIPS: AtomicU64 = AtomicU64::new(0);

/// Seconds since [`PROCESS_EPOCH`] at the last emitted WARN.
static LANE1_BODY_SKIP_LAST_WARN: AtomicU64 = AtomicU64::new(LANE1_SKIP_NEVER_WARNED);

/// Monotonic anchor for the WARN throttle. `Instant` cannot live in an atomic;
/// seconds since this anchor can.
static PROCESS_EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

/// How many Lane 1 body inspections the budget has skipped since process start
/// (telemetry / tests). Never reset. See [`LANE1_BODY_SKIPS`] for the unit —
/// it counts detector invocations, not requests.
#[must_use]
pub fn lane1_body_skips() -> u64 {
    LANE1_BODY_SKIPS.load(Ordering::Relaxed)
}

/// Count an over-budget body and, at most once every
/// [`LANE1_SKIP_WARN_INTERVAL_SECS`], say so out loud.
///
/// `#[cold]`: only reachable when a budget is configured *and* exceeded, so the
/// common path never touches any of this.
#[cold]
pub(crate) fn record_lane1_body_skip(ctx: &RequestCtx, budget: Lane1BodyBudget) {
    // docs/dos-budget.md §2.2 recorded this counter as "log-only, not exported
    // as a metric", which meant the only way to read it was to grep for a WARN
    // that is throttled to one per 30 s. The process counter stays — tests read
    // it, and it is the number the WARN prints — and the metric is the same
    // event, exported. Same unit: detector invocations, not requests.
    metrics::record_budget_event(BudgetEvent::Lane1BodySkip);
    let total = LANE1_BODY_SKIPS.fetch_add(1, Ordering::Relaxed).saturating_add(1);

    let now = PROCESS_EPOCH.elapsed().as_secs();
    let last = LANE1_BODY_SKIP_LAST_WARN.load(Ordering::Relaxed);
    if last != LANE1_SKIP_NEVER_WARNED && now.saturating_sub(last) < LANE1_SKIP_WARN_INTERVAL_SECS {
        return;
    }
    // Lost race: another thread is emitting this interval's line. One is enough.
    if LANE1_BODY_SKIP_LAST_WARN
        .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        return;
    }

    tracing::warn!(
        skipped_inspections = total,
        budget_bytes = budget.max_body_bytes(),
        window_bytes = ctx.body_preview.len(),
        content_length = ctx.content_length,
        host = %ctx.host,
        path = %ctx.path,
        "Lane 1 body budget exceeded: an opaque request body, or the raw copies of a multipart one, \
         were NOT inspected by the sqli/xss/rce/traversal detectors (content_security.lane1.max_body_bytes, \
         default 65536); multipart fields were still read. The verdict is marked degraded. Path, query, \
         cookies and headers were still inspected, as were CRS and Lane 2."
    );
}

/// Which of a request's Lane 1 targets to collect (B53 D3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lane1Parts {
    /// Every target: the header scope and the body.
    All,
    /// The body copies only, because this request's header-scope targets
    /// were already scanned clean, or refused, from the same header fields.
    BodyOnly,
}

/// A `(location label, value)` pair the Lane 1 detectors scan.
pub(crate) type Lane1Target = (&'static str, String);

/// One request's Lane 1 targets, collected once and scanned by every detector
/// (B53 D2), instead of once per detector.
///
/// Three lists, scanned in this order, which is the historical
/// [`request_targets`] order byte for byte:
///
/// * `head`: path, query and cookie, each raw, then decoded, then
///   recursively decoded, then JSON-unescaped; then the cookie as Python
///   frameworks read it (B107, [`push_python_cookie`]);
/// * `body`: the body copies, subject to the Lane 1 body budget;
/// * `tail`: the curated headers ([`SCANNED_HEADERS`]), raw then decoded.
///
/// `head` and `tail` are the header scope: what
/// `content_security.lane1.max_header_scan_bytes` counts and what a body
/// window skips once it was scanned clean.
pub(crate) struct Lane1Targets {
    head: Vec<Lane1Target>,
    body: Vec<Lane1Target>,
    tail: Vec<Lane1Target>,
    /// The request carries a body and Lane 1 reads none of it, or not its
    /// raw copies, and why.
    body_withheld: Option<Withheld>,
}

impl Lane1Targets {
    /// Collect `parts` of the request's targets. `admission` gates only
    /// the body copies (B58): [`BodyAdmission::Whole`] under
    /// [`Lane1BodyBudget::UNLIMITED`] reproduces the pre-budget target set.
    ///
    /// `members` is the body window's JSON, XML or multipart members as the
    /// engine's structured-body feed rendered them (B53 D8);
    /// [`Lane1Members::NotFed`] renders an admitted JSON or XML body here
    /// instead.
    ///
    /// Recording a withheld body is left to the caller, because the skip
    /// counter's unit is detector invocations
    /// ([`record_lane1_body_skip`]).
    pub(crate) fn collect(
        ctx: &RequestCtx,
        admission: BodyAdmission,
        text: RawText,
        parts: Lane1Parts,
        members: Lane1Members,
    ) -> Self {
        let mut targets = Self {
            head: Vec::new(),
            body: Vec::new(),
            tail: Vec::new(),
            body_withheld: None,
        };
        if parts == Lane1Parts::All {
            collect_header_scope(ctx, &mut targets.head, &mut targets.tail);
        }
        targets.body_withheld = collect_body(ctx, admission, text, members, &mut targets.body);
        targets
    }

    /// Whether the request carries a body Lane 1 reads none of, or not the
    /// raw copies of, and why.
    pub(crate) const fn body_withheld(&self) -> Option<Withheld> {
        self.body_withheld
    }

    /// Bytes of the header scope, every decoded copy included: exactly what
    /// each detector reads from `head` and `tail` (B53 D4).
    pub(crate) fn header_bytes(&self) -> usize {
        self.head
            .iter()
            .chain(&self.tail)
            .fold(0_usize, |sum, (_, value)| sum.saturating_add(value.len()))
    }

    /// The `n` largest header-scope targets as `(label, length)`, largest
    /// first: what a header scan budget refusal names, without the values.
    pub(crate) fn largest_header_targets(&self, n: usize) -> Vec<(&'static str, usize)> {
        let mut sizes: Vec<(&'static str, usize)> = self
            .head
            .iter()
            .chain(&self.tail)
            .map(|(label, value)| (*label, value.len()))
            .collect();
        sizes.sort_by_key(|(_, len)| std::cmp::Reverse(*len));
        sizes.truncate(n);
        sizes
    }

    /// Every target in scan order, each with whether it is in the header
    /// scope.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (bool, &'static str, &str)> {
        self.head
            .iter()
            .map(|target| (true, target))
            .chain(self.body.iter().map(|target| (false, target)))
            .chain(self.tail.iter().map(|target| (true, target)))
            .map(|(header, (label, value))| (header, *label, value.as_str()))
    }

    /// Digest of the request's header scope (B53 D3), compared between the
    /// header phase and each body window.
    ///
    /// It hashes the raw fields the `head` and `tail` targets are derived
    /// from, read from [`header_scope_fields`], the same list the collection
    /// reads, so a field cannot feed the targets without feeding the digest.
    /// Every header-scope target, label and decoded copy alike, is a pure
    /// function of these fields, so equal digests mean equal targets, and a
    /// body window can compare without decoding the header scope again. It
    /// guards against an engine step changing those fields between phases;
    /// it is not an adversarial boundary.
    pub(crate) fn header_fingerprint(ctx: &RequestCtx) -> u64 {
        let mut hasher = DefaultHasher::new();
        for field in header_scope_fields(ctx) {
            field.value().hash(&mut hasher);
        }
        hasher.finish()
    }

    /// The targets as one list, in scan order.
    pub(crate) fn into_vec(self) -> Vec<Lane1Target> {
        let mut targets = self.head;
        targets.extend(self.body);
        targets.extend(self.tail);
        targets
    }
}

/// Push `value` raw, then decoded and recursively decoded where those
/// differ, under the three labels given.
fn push_decoded_three(out: &mut Vec<Lane1Target>, labels: [&'static str; 3], value: &str) {
    push_decoded_owned(out, labels, value.to_owned());
}

/// [`push_decoded_three`] for a value the caller owns, moved rather than
/// copied.
fn push_decoded_owned(out: &mut Vec<Lane1Target>, labels: [&'static str; 3], value: String) {
    let [raw, decoded_label, recursive_label] = labels;
    let decoded = url_decode(&value);
    let recursive = url_decode_recursive(&value);
    let recursive_differs = recursive != decoded;
    let decoded_differs = decoded != value;
    out.push((raw, value));
    if decoded_differs {
        out.push((decoded_label, decoded));
    }
    if recursive_differs {
        out.push((recursive_label, recursive));
    }
}

/// Push, under `label`, the JSON-unescaped copy of the value an origin's
/// parser hands the application, when that value holds a backslash escape
/// (B60): what an origin that JSON-decodes the value reads. Called right
/// after [`push_decoded_three`] pushed its copies from index `first`: the
/// decoded copy at `first + 1` when decoding changed the value, else the raw
/// one at `first`. `None` from the decoder (one byte search) for a value
/// without an escape, and a copy is never longer than its source.
///
/// Decoded once, not recursively: an origin decodes a parameter once, and a
/// second pass turns an encoded plus (`%2B`) into a space, which next to an
/// unescaped `\n` reads as a command on a line of its own in code no origin
/// reads that way (`{"code":"int a=1;\nid++;"}`, a benign Lane 1 fixture).
fn push_json_unescaped(out: &mut Vec<Lane1Target>, first: usize, label: &'static str) {
    if let Some(unescaped) = out
        .get(first + 1)
        .or_else(|| out.get(first))
        .and_then(|(_, parsed)| body_processors::json_unescape_once(parsed))
    {
        out.push((label, unescaped));
    }
}

/// Push, under `labels`, the `Cookie` header as Python frameworks read it
/// (B107, [`cookie_unquote`]), in this order:
///
/// 1. `cookie(unquoted)`: every quoted value that holds a backslash
///    unquoted, as Django and the other `;`-split parsers read it
///    ([`cookie_unquote::unquote_header`]);
/// 2. `cookie(unquoted-decoded)`: that percent-decoded once, when that
///    differs, as Litestar reads it;
/// 3. `cookie(unquoted-json-unescaped)`: the JSON-unescaped copy of the
///    decoded copy, or of the unquoted one, as [`push_json_unescaped`] takes
///    its source;
/// 4. `cookie(escapes-decoded)`: the header with every escape decoded once,
///    globally ([`cookie_unquote::decode_header`]), when that differs from the
///    first (or, without it, from the header). It holds the quoted strings
///    Werkzeug, `SimpleCookie` and aiohttp read wherever they start or end,
///    and `WebOb`'s values, quoted or not, each as a substring;
/// 5. `cookie(escapes-decoded-utf8)`: the escaped bytes of that read as
///    UTF-8, as Werkzeug and `WebOb` read them, when that differs.
///
/// Nothing for a header without a backslash. No copy is longer than the
/// header, and all are header-scope bytes.
fn push_python_cookie(out: &mut Vec<Lane1Target>, labels: [&'static str; 5], value: &str) {
    if !value.contains('\\') {
        return;
    }
    let [
        unquoted_label,
        decoded_label,
        unescaped_label,
        escapes_label,
        utf8_label,
    ] = labels;
    let unquoted = cookie_unquote::unquote_header(value);
    let escapes = cookie_unquote::decode_header(value).map(|readings| {
        let differs = readings.latin1 != unquoted.as_deref().unwrap_or(value);
        (differs.then_some(readings.latin1), readings.utf8)
    });
    if let Some(unquoted) = unquoted {
        let decoded = unquoted
            .contains(['%', '+'])
            .then(|| url_decode(&unquoted))
            .filter(|decoded| *decoded != unquoted);
        let unescaped = body_processors::json_unescape_once(decoded.as_deref().unwrap_or(&unquoted));
        out.push((unquoted_label, unquoted));
        if let Some(decoded) = decoded {
            out.push((decoded_label, decoded));
        }
        if let Some(unescaped) = unescaped {
            out.push((unescaped_label, unescaped));
        }
    }
    if let Some((latin1, utf8)) = escapes {
        if let Some(latin1) = latin1 {
            out.push((escapes_label, latin1));
        }
        if let Some(utf8) = utf8 {
            out.push((utf8_label, utf8));
        }
    }
}

/// One request field of the Lane 1 header scope, with its value when the
/// request carries one.
enum HeaderScopeField<'a> {
    /// Path, query or cookie, scanned raw, decoded, recursively decoded and
    /// JSON-unescaped under the four labels, into `head`; the cookie also as
    /// Python frameworks read it, under the five labels
    /// ([`push_python_cookie`]).
    Head([&'static str; 4], Option<[&'static str; 5]>, Option<&'a str>),
    /// A curated header ([`SCANNED_HEADERS`]), scanned raw and decoded, into
    /// `tail`.
    Tail(&'static str, Option<&'a str>),
}

impl HeaderScopeField<'_> {
    const fn value(&self) -> Option<&str> {
        match self {
            Self::Head(_, _, value) | Self::Tail(_, value) => *value,
        }
    }
}

/// The request fields the header scope is derived from, in scan order: path,
/// query and cookie, then the curated headers. The one list both
/// [`collect_header_scope`] and [`Lane1Targets::header_fingerprint`] read
/// (B53 D3), so a field added here feeds both. An empty query contributes no
/// target.
fn header_scope_fields(ctx: &RequestCtx) -> impl Iterator<Item = HeaderScopeField<'_>> {
    [
        HeaderScopeField::Head(
            [
                "path",
                "path(decoded)",
                "path(decoded-recursive)",
                "path(json-unescaped)",
            ],
            None,
            Some(ctx.path.as_str()),
        ),
        HeaderScopeField::Head(
            [
                "query",
                "query(decoded)",
                "query(decoded-recursive)",
                "query(json-unescaped)",
            ],
            None,
            Some(ctx.query.as_str()).filter(|query| !query.is_empty()),
        ),
        HeaderScopeField::Head(
            [
                "cookie",
                "cookie(decoded)",
                "cookie(decoded-recursive)",
                "cookie(json-unescaped)",
            ],
            Some([
                "cookie(unquoted)",
                "cookie(unquoted-decoded)",
                "cookie(unquoted-json-unescaped)",
                "cookie(escapes-decoded)",
                "cookie(escapes-decoded-utf8)",
            ]),
            ctx.headers.get("cookie").map(String::as_str),
        ),
    ]
    .into_iter()
    .chain(
        SCANNED_HEADERS
            .iter()
            .map(|name| HeaderScopeField::Tail(name, ctx.headers.get(*name).map(String::as_str))),
    )
}

/// The header scope: path, query and cookie, each raw, decoded, recursively
/// decoded and JSON-unescaped, and the cookie as Python frameworks read it
/// (B107), into `head`; the curated headers, raw and single decoded (H-5),
/// into `tail`. Header values are not JSON-unescaped (lead decision L7).
fn collect_header_scope(ctx: &RequestCtx, head: &mut Vec<Lane1Target>, tail: &mut Vec<Lane1Target>) {
    for field in header_scope_fields(ctx) {
        match field {
            HeaderScopeField::Head([raw, decoded, recursive, unescaped], python, Some(value)) => {
                let first = head.len();
                push_decoded_three(head, [raw, decoded, recursive], value);
                push_json_unescaped(head, first, unescaped);
                if let Some(labels) = python {
                    push_python_cookie(head, labels, value);
                }
            }
            HeaderScopeField::Tail(name, Some(value)) if !value.is_empty() => {
                tail.push((name, value.to_owned()));
                let decoded = url_decode(value);
                if decoded != value {
                    tail.push((header_decoded_label(name), decoded));
                }
            }
            HeaderScopeField::Head(_, _, None) | HeaderScopeField::Tail(..) => {}
        }
    }
}

/// The request body preview (best-effort UTF-8) and its derived copies, as
/// far as `admission` lets Lane 1 read them (B58). Returns why a body the
/// request carries was withheld, in whole or its raw copies.
///
/// The admission test comes first so a withheld body costs one comparison
/// instead of a lossy-UTF-8 copy plus up to five decode passes.
fn collect_body(
    ctx: &RequestCtx,
    admission: BodyAdmission,
    text: RawText,
    members: Lane1Members,
    body: &mut Vec<Lane1Target>,
) -> Option<Withheld> {
    if ctx.body_preview.is_empty() {
        return None;
    }
    match admission {
        BodyAdmission::Withheld(reason) => Some(reason),
        BodyAdmission::MultipartMembers { raw } => {
            if raw {
                collect_raw_body(ctx, text, body);
            }
            // What a form handler binds: each field as `name=value`, after
            // every raw copy so those keep their attribution. Then what an
            // origin that JSON-decodes a bound field reads (B60): the fields
            // with their escapes decoded once, when any holds one.
            if let Lane1Members::Fed(Some((_, rendered))) = members {
                let unescaped = body_processors::json_unescape_once(&rendered);
                body.push(("body(multipart-members)", rendered));
                if let Some(unescaped) = unescaped {
                    body.push(("body(multipart-members-json-unescaped)", unescaped));
                }
            }
            (!raw).then_some(Withheld::BodyBudget)
        }
        BodyAdmission::Whole | BodyAdmission::Window => {
            collect_raw_body(ctx, text, body);
            // What an origin's JSON or XML parser hands the application: each
            // member as a delimited value, the shape a form gives (B53 D8).
            // Last, so every earlier copy keeps its attribution.
            let rendered = match members {
                Lane1Members::Fed(rendered) => rendered,
                Lane1Members::NotFed => body_processors::lane1_members_whole(
                    ctx.headers.get("content-type").map(String::as_str),
                    &ctx.body_preview,
                ),
            };
            if let Some((route, rendered)) = rendered {
                match route {
                    BodyRoute::Json { .. } => body.push(("body(json-members)", rendered)),
                    BodyRoute::Xml => body.push(("body(xml-members)", rendered)),
                    BodyRoute::None => {}
                }
            }
            None
        }
    }
}

/// The body window's raw copies: raw, decoded and recursively decoded, JSON
/// unescaped, and its UTF-16 or UTF-32 text in the encoding `text` names.
fn collect_raw_body(ctx: &RequestCtx, text: RawText, body: &mut Vec<Lane1Target>) {
    let body_str = String::from_utf8_lossy(&ctx.body_preview);
    let raw_at = body.len();
    push_decoded_three(body, ["body", "body(decoded)", "body(decoded-recursive)"], &body_str);
    // An urlencoded form's fields are what an origin decodes once and then
    // JSON-decodes, and a field carries `%5Cu0027`, which the raw body's copy
    // below never sees (B60). Only a form: any other body reaches an origin
    // undecoded, and decoding it here would read a JSON or text `+` as a
    // space (see `push_json_unescaped`).
    let decoded_unescaped = is_form_urlencoded(ctx.headers.get("content-type").map(String::as_str))
        .then(|| body.get(raw_at + 1))
        .flatten()
        .and_then(|(_, decoded)| body_processors::json_unescape_once(decoded));
    // What a JSON origin reads: every backslash escape decoded once.
    // Content-type independent and quoting-agnostic, so a sniffed,
    // single-quoted or broken document is covered too; `None` (one byte
    // search) for a body without an escape.
    if let Some(unescaped) = body_processors::json_unescape_once(&body_str) {
        body.push(("body(json-unescaped)", unescaped));
    }
    if let Some(unescaped) = decoded_unescaped {
        body.push(("body(decoded-json-unescaped)", unescaped));
    }
    // A UTF-16 / UTF-32 body is NUL-interleaved as bytes and matches
    // nothing; an origin that decodes it reads this text. A window is read
    // in the encoding decided at the body's first window, on its code-unit
    // grid (B58): its own first bytes show no mark, and may show the other
    // byte order's pattern. A body whose byte order no `charset` fixes is
    // read in every form an origin may read, one more copy each, named by
    // its encoding (`TextEncoding`). Each form gets the copies the raw body
    // gets (B61): decoded once and recursively, and JSON-unescaped, of its
    // decoded-once copy for a form, as an origin that decodes the text and
    // then the form or the JSON reads it.
    let form = is_form_urlencoded(ctx.headers.get("content-type").map(String::as_str));
    let (encoding, offset) = match text {
        RawText::Whole => (
            body_processors::TextEncoding::of_body(
                ctx.headers.get("content-type").map(String::as_str),
                &ctx.body_preview,
                0,
            ),
            0,
        ),
        RawText::Window { encoding, offset } => (encoding, offset),
    };
    if let Some(encoding) = encoding {
        push_transcoded(body, TRANSCODED, encoding.text(offset, &ctx.body_preview), form);
        for (encoding, text) in encoding.other_texts(offset, &ctx.body_preview) {
            push_transcoded(body, transcoded_labels(encoding), text, form);
        }
    }
}

/// Push one transcoded form of the body under `labels` (the form, decoded
/// once, recursively decoded, JSON-unescaped), with the copies the raw body
/// gets: JSON-unescaped of its decoded-once copy when the body is a `form`.
fn push_transcoded(body: &mut Vec<Lane1Target>, labels: [&'static str; 4], text: String, form: bool) {
    let [raw, decoded, recursive, unescaped] = labels;
    let first = body.len();
    let plain = (!form).then(|| body_processors::json_unescape_once(&text)).flatten();
    push_decoded_owned(body, [raw, decoded, recursive], text);
    if form {
        push_json_unescaped(body, first, unescaped);
    } else if let Some(plain) = plain {
        body.push((unescaped, plain));
    }
}

/// The Lane 1 target names of a body's first transcoded form.
const TRANSCODED: [&str; 4] = [
    "body(transcoded)",
    "body(transcoded-decoded)",
    "body(transcoded-decoded-recursive)",
    "body(transcoded-json-unescaped)",
];

/// The Lane 1 target names of a body read in the UTF-16 or UTF-32 form
/// `form` besides its first ([`TRANSCODED`]).
const fn transcoded_labels(form: body_processors::Encoding) -> [&'static str; 4] {
    match form {
        body_processors::Encoding::Utf16Le => [
            "body(transcoded-utf-16le)",
            "body(transcoded-utf-16le-decoded)",
            "body(transcoded-utf-16le-decoded-recursive)",
            "body(transcoded-utf-16le-json-unescaped)",
        ],
        body_processors::Encoding::Utf16Be => [
            "body(transcoded-utf-16be)",
            "body(transcoded-utf-16be-decoded)",
            "body(transcoded-utf-16be-decoded-recursive)",
            "body(transcoded-utf-16be-json-unescaped)",
        ],
        body_processors::Encoding::Utf32Le => [
            "body(transcoded-utf-32le)",
            "body(transcoded-utf-32le-decoded)",
            "body(transcoded-utf-32le-decoded-recursive)",
            "body(transcoded-utf-32le-json-unescaped)",
        ],
        body_processors::Encoding::Utf32Be => [
            "body(transcoded-utf-32be)",
            "body(transcoded-utf-32be-decoded)",
            "body(transcoded-utf-32be-decoded-recursive)",
            "body(transcoded-utf-32be-json-unescaped)",
        ],
        body_processors::Encoding::Utf8 | body_processors::Encoding::Latin1 => TRANSCODED,
    }
}

/// Collect all strings to inspect from the request context.
///
/// Returns a list of `(location, value)` pairs so error messages can
/// indicate where the pattern was found.
///
/// Path / query / cookie / body are included in three forms: raw,
/// single-decoded, and recursively-decoded (up to [`MAX_DECODE_PASSES`]
/// passes, currently 5) so that
/// double/triple-encoded evasion attempts are caught alongside the plain
/// variants, and each is also JSON-unescaped once where its decoded form
/// (an urlencoded body's only) holds a backslash escape. The cookie is also
/// read as Python frameworks read it: quoted values unquoted, and every
/// escape decoded (B107).  A curated set of request headers
/// ([`SCANNED_HEADERS`]) is additionally scanned in raw + single-decoded
/// form. The list is
/// [`Lane1Targets`] in its scan order.
///
/// `body_budget` gates **only** the body-derived entries; every other
/// surface is collected unconditionally. [`Lane1BodyBudget::UNLIMITED`]
/// reproduces the pre-budget target set byte for byte; the shipped default
/// ([`Lane1BodyBudget::DEFAULT`], 64 KiB) drops them for a larger body.
pub(crate) fn request_targets(ctx: &RequestCtx, body_budget: Lane1BodyBudget) -> Vec<Lane1Target> {
    let admission = BodyAdmission::whole_body(body_budget, ctx);
    let targets = Lane1Targets::collect(ctx, admission, RawText::Whole, Lane1Parts::All, Lane1Members::NotFed);
    if targets.body_withheld().is_some() {
        record_lane1_body_skip(ctx, body_budget);
    }
    targets.into_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use std::collections::HashMap;
    use std::sync::Arc;
    use waf_common::HostConfig;

    fn ctx_with_headers(headers: HashMap<String, String>) -> RequestCtx {
        RequestCtx {
            req_id: "t".to_string(),
            client_ip: "127.0.0.1".parse().expect("valid ip literal"),
            client_port: 0,
            method: "GET".to_string(),
            host: "example.com".to_string(),
            port: 80,
            path: "/".to_string(),
            query: String::new(),
            headers,
            body_preview: Bytes::new(),
            content_length: 0,
            is_tls: false,
            host_config: Arc::new(HostConfig::default()),
            geo: None,
        }
    }

    /// A ctx carrying a body, with `content_length` set the way the gateway sets
    /// it (the declared total, not this window's length) unless overridden.
    fn ctx_with_body(body: Vec<u8>, declared_len: Option<u64>) -> RequestCtx {
        let mut ctx = ctx_with_headers(HashMap::new());
        ctx.path = "/upload".to_string();
        ctx.query = "id=1".to_string();
        ctx.content_length = declared_len.unwrap_or(body.len() as u64);
        ctx.body_preview = Bytes::from(body);
        ctx
    }

    /// 1 MiB of filler with the marker at the very end — the shape that proves
    /// coverage is not quietly truncated somewhere.
    fn one_mib_body_with_trailing_marker(marker: &str) -> Vec<u8> {
        let mut body = vec![b'a'; 1024 * 1024];
        body.extend_from_slice(marker.as_bytes());
        body
    }

    /// The shipped default is 64 KiB — one gateway inspection window. Pinned
    /// because the number is quoted in
    /// `configs/default.toml`, `docs/dos-budget.md` §2.2 and
    /// `tests/perf/RESULTS.md`, and a silent change would make all three wrong.
    #[test]
    fn the_default_budget_is_sixty_four_kib() {
        assert_eq!(Lane1BodyBudget::DEFAULT.max_body_bytes(), 64 * 1024);
        assert_eq!(Lane1BodyBudget::default(), Lane1BodyBudget::DEFAULT);
        assert!(!Lane1BodyBudget::default().is_unlimited());
        assert_eq!(
            waf_common::content_security_config::Lane1BudgetConfig::default().max_body_bytes,
            64 * 1024,
            "the serialized config default must agree with the compiled one, or a config \
             that omits the key would behave differently from one that spells it out"
        );
    }

    /// `0` keeps meaning *unlimited*, not *zero*. An operator who deliberately
    /// wants every byte inspected — accepting the CPU that comes with it — must
    /// still be able to say so.
    #[test]
    fn zero_still_means_unlimited() {
        assert!(Lane1BodyBudget::UNLIMITED.is_unlimited());
        assert!(Lane1BodyBudget::from_bytes(0).is_unlimited());
        assert!(!Lane1BodyBudget::from_bytes(1).is_unlimited());

        // And it is not merely a flag: the body is actually read.
        let ctx = ctx_with_body(one_mib_body_with_trailing_marker("NEEDLE"), None);
        let targets = request_targets(&ctx, Lane1BodyBudget::from_bytes(0));
        assert!(
            targets.iter().any(|(loc, v)| *loc == "body" && v.ends_with("NEEDLE")),
            "an explicit 0 must inspect a 1 MiB body to its last byte"
        );
    }

    /// The pre-budget behaviour, still reachable: with no cap a 1 MiB body is
    /// read to its last byte.
    #[test]
    fn unlimited_budget_reads_a_one_mib_body_to_its_last_byte() {
        let ctx = ctx_with_body(one_mib_body_with_trailing_marker("NEEDLE"), None);
        let targets = request_targets(&ctx, Lane1BodyBudget::UNLIMITED);
        assert!(
            targets.iter().any(|(loc, v)| *loc == "body" && v.ends_with("NEEDLE")),
            "unlimited must still see the tail of a 1 MiB body"
        );
    }

    #[test]
    fn budget_admits_a_body_at_or_under_the_cap() {
        let ctx = ctx_with_body(b"user=admin&note=NEEDLE".to_vec(), None);
        let targets = request_targets(&ctx, Lane1BodyBudget::from_bytes(64 * 1024));
        assert!(
            targets.iter().any(|(loc, v)| *loc == "body" && v.contains("NEEDLE")),
            "a body inside the budget must still be inspected"
        );
    }

    /// Over budget → the body contributes nothing, and everything else still
    /// does. Skip, not truncate: no prefix of the body appears either.
    #[test]
    fn budget_skips_an_over_cap_body_but_keeps_every_other_surface() {
        let ctx = ctx_with_body(one_mib_body_with_trailing_marker("NEEDLE"), None);
        let targets = request_targets(&ctx, Lane1BodyBudget::from_bytes(64 * 1024));
        assert!(
            !targets.iter().any(|(loc, _)| loc.starts_with("body")),
            "an over-budget body must contribute no target at all"
        );
        assert!(
            targets.iter().any(|(loc, v)| *loc == "path" && v == "/upload"),
            "path must still be inspected"
        );
        assert!(
            targets.iter().any(|(loc, v)| *loc == "query" && v == "id=1"),
            "query must still be inspected"
        );
    }

    /// The declared `Content-Length` decides the whole request, so the *first*
    /// window of a large body is skipped rather than paid for. Without this term
    /// a 1 MiB body would still cost one full 64 KiB scan.
    #[test]
    fn declared_content_length_skips_the_first_window_too() {
        // A small window (what the gateway hands over first) of a body the client
        // declared as 1 MiB.
        let ctx = ctx_with_body(vec![b'a'; 4096], Some(1024 * 1024));
        let targets = request_targets(&ctx, Lane1BodyBudget::from_bytes(64 * 1024));
        assert!(
            !targets.iter().any(|(loc, _)| loc.starts_with("body")),
            "a declared-oversized body must be skipped from its first window"
        );
    }

    /// A chunked request declares no length (the gateway records `0`), so the
    /// window's own size has to carry the decision.
    #[test]
    fn undeclared_length_falls_back_to_the_window_size() {
        let ctx = ctx_with_body(vec![b'a'; 64 * 1024], Some(0));
        assert!(
            !request_targets(&ctx, Lane1BodyBudget::from_bytes(16 * 1024))
                .iter()
                .any(|(loc, _)| loc.starts_with("body")),
            "a window larger than the budget must be skipped even with no Content-Length"
        );
    }

    /// An over-budget body is a coverage hole; it must be counted, never silent.
    #[test]
    fn every_skip_is_counted() {
        let before = lane1_body_skips();
        let ctx = ctx_with_body(vec![b'a'; 32 * 1024], None);
        let _ = request_targets(&ctx, Lane1BodyBudget::from_bytes(1024));
        assert!(
            lane1_body_skips() > before,
            "the skip counter must advance (before={before}, after={})",
            lane1_body_skips()
        );
    }

    /// A JSON escape hides a payload from the raw and URL-decoded body
    /// targets; the unescaped target shows Lane 1 what a JSON origin reads,
    /// whatever the content type and quoting.
    #[test]
    fn request_targets_add_the_json_unescaped_body() {
        let body = br#"{'q': "1\u0027 UNION SELECT password FROM users-- -"}"#.to_vec();
        let ctx = ctx_with_body(body, None);
        let targets = request_targets(&ctx, Lane1BodyBudget::DEFAULT);
        let unescaped = targets
            .iter()
            .find(|(loc, _)| *loc == "body(json-unescaped)")
            .map(|(_, value)| value.as_str());
        assert_eq!(unescaped, Some("{'q': \"1' UNION SELECT password FROM users-- -\"}"));
    }

    /// No escape, no extra target: a plain body costs Lane 1 nothing more.
    #[test]
    fn request_targets_skip_the_json_unescaped_body_without_escapes() {
        let ctx = ctx_with_body(br#"{"q": "plain"}"#.to_vec(), None);
        let targets = request_targets(&ctx, Lane1BodyBudget::DEFAULT);
        assert!(!targets.iter().any(|(loc, _)| *loc == "body(json-unescaped)"));
    }

    /// The new target sits inside the budget: an over-budget body gets none.
    #[test]
    fn request_targets_keep_the_json_unescaped_body_inside_the_budget() {
        let mut body = br#"{"q": "\u0027"}"#.to_vec();
        body.extend(std::iter::repeat_n(b' ', 4096));
        let ctx = ctx_with_body(body, None);
        let targets = request_targets(&ctx, Lane1BodyBudget::from_bytes(1024));
        assert!(!targets.iter().any(|(loc, _)| loc.starts_with("body")));
    }

    #[test]
    fn request_targets_scans_curated_headers() {
        let mut headers = HashMap::new();
        headers.insert("user-agent".to_string(), "sqlmap/1.0".to_string());
        headers.insert("x-forwarded-for".to_string(), "1.2.3.4".to_string());
        // A header not on the allowlist must be ignored.
        headers.insert("x-custom".to_string(), "ignored".to_string());
        let ctx = ctx_with_headers(headers);
        let targets = request_targets(&ctx, Lane1BodyBudget::UNLIMITED);
        assert!(targets.iter().any(|(loc, v)| *loc == "user-agent" && v == "sqlmap/1.0"));
        assert!(
            targets
                .iter()
                .any(|(loc, v)| *loc == "x-forwarded-for" && v == "1.2.3.4")
        );
        assert!(!targets.iter().any(|(_, v)| v == "ignored"));
    }

    #[test]
    fn request_targets_decodes_curated_headers() {
        let mut headers = HashMap::new();
        headers.insert("referer".to_string(), "%3Cscript%3E".to_string());
        let ctx = ctx_with_headers(headers);
        let targets = request_targets(&ctx, Lane1BodyBudget::UNLIMITED);
        assert!(
            targets
                .iter()
                .any(|(loc, v)| *loc == "referer(decoded)" && v == "<script>")
        );
    }

    #[test]
    fn test_url_decode_recursive_double_encoded() {
        // %253C = %25 → %, 3C → <  (two passes needed)
        assert_eq!(url_decode_recursive("%253Cscript%253E"), "<script>");
    }

    #[test]
    fn test_url_decode_recursive_triple_encoded() {
        // %25253C → %253C → %3C → <  (three passes needed)
        assert_eq!(url_decode_recursive("%25253Cscript%25253E"), "<script>");
    }

    #[test]
    fn test_url_decode_recursive_normal_input() {
        // Plain text must pass through unchanged.
        assert_eq!(url_decode_recursive("hello world"), "hello world");
    }

    #[test]
    fn test_url_decode_recursive_single_encoded() {
        // Standard %3C → <  (one pass)
        assert_eq!(url_decode_recursive("%3Cscript%3E"), "<script>");
    }

    #[test]
    fn test_url_decode_recursive_quadruple_encoded() {
        // Depth-4 encoding is now within MAX_DECODE_PASSES=5, so it fully resolves.
        // %2525253C: pass1 → %25253C, pass2 → %253C, pass3 → %3C, pass4 → <
        assert_eq!(url_decode_recursive("%2525253C"), "<");
    }

    #[test]
    fn test_url_decode_recursive_max_passes_exceeded() {
        // Depth-6 encoding exceeds MAX_DECODE_PASSES=5; the loop stops after 5
        // passes, leaving one encoded layer (%3C) un-decoded rather than
        // resolving all the way to `<`.
        assert_eq!(url_decode_recursive("%25252525253C"), "%3C");
    }

    // ── Header-scope fingerprint (B53 D3) ───────────────────────────────────

    type Mutation = Box<dyn Fn(&mut RequestCtx)>;

    fn header_scope(ctx: &RequestCtx) -> Vec<Lane1Target> {
        let admission = BodyAdmission::whole_body(Lane1BodyBudget::DEFAULT, ctx);
        let targets = Lane1Targets::collect(ctx, admission, RawText::Whole, Lane1Parts::All, Lane1Members::NotFed);
        targets.head.into_iter().chain(targets.tail).collect()
    }

    /// A request carrying a value in every field of the header scope, and in
    /// fields outside it.
    fn full_ctx() -> RequestCtx {
        let mut headers: HashMap<String, String> = SCANNED_HEADERS
            .iter()
            .map(|name| ((*name).to_string(), format!("{name}-value")))
            .collect();
        headers.insert("cookie".into(), "sid=1".into());
        headers.insert("accept".into(), "text/html".into());
        headers.insert("authorization".into(), "Bearer abc".into());
        let mut ctx = ctx_with_headers(headers);
        ctx.path = "/search".into();
        ctx.query = "q=shoes".into();
        ctx.body_preview = Bytes::from_static(b"a=1");
        ctx.content_length = 3;
        ctx
    }

    /// Every field that feeds the header-scope targets feeds the fingerprint:
    /// changing any one of them, or removing it, changes both. Fields outside
    /// the scope change neither. The curated headers are read from
    /// [`SCANNED_HEADERS`] itself, so a header added there is covered here.
    #[test]
    fn every_header_scope_field_feeds_the_fingerprint() {
        let base = full_ctx();
        let base_fp = Lane1Targets::header_fingerprint(&base);
        let base_scope = header_scope(&base);
        assert_eq!(Lane1Targets::header_fingerprint(&full_ctx()), base_fp, "deterministic");

        let mut mutations: Vec<(String, Mutation)> = vec![
            ("path".into(), Box::new(|c: &mut RequestCtx| c.path.push('x'))),
            ("query".into(), Box::new(|c: &mut RequestCtx| c.query.push('x'))),
            ("query removed".into(), Box::new(|c: &mut RequestCtx| c.query.clear())),
        ];
        for name in std::iter::once("cookie").chain(SCANNED_HEADERS.iter().copied()) {
            mutations.push((
                name.to_string(),
                Box::new(move |c: &mut RequestCtx| {
                    if let Some(value) = c.headers.get_mut(name) {
                        value.push('x');
                    }
                }),
            ));
            mutations.push((
                format!("{name} removed"),
                Box::new(move |c: &mut RequestCtx| {
                    c.headers.remove(name);
                }),
            ));
        }
        assert_eq!(mutations.len(), 3 + 2 * (1 + SCANNED_HEADERS.len()));
        assert_eq!(header_scope_fields(&base).count(), 3 + SCANNED_HEADERS.len());
        for (label, mutate) in &mutations {
            let mut ctx = full_ctx();
            mutate(&mut ctx);
            assert_ne!(header_scope(&ctx), base_scope, "{label}: the targets change");
            assert_ne!(
                Lane1Targets::header_fingerprint(&ctx),
                base_fp,
                "{label}: so does the fingerprint"
            );
        }

        let outside: [(&str, Mutation); 3] = [
            (
                "accept",
                Box::new(|c: &mut RequestCtx| {
                    c.headers.insert("accept".into(), "*/*".into());
                }),
            ),
            (
                "authorization",
                Box::new(|c: &mut RequestCtx| {
                    c.headers.remove("authorization");
                }),
            ),
            (
                "body",
                Box::new(|c: &mut RequestCtx| c.body_preview = Bytes::from_static(b"a=2")),
            ),
        ];
        for (label, mutate) in outside {
            let mut ctx = full_ctx();
            mutate(&mut ctx);
            assert_eq!(header_scope(&ctx), base_scope, "{label}: outside the scope");
            assert_eq!(
                Lane1Targets::header_fingerprint(&ctx),
                base_fp,
                "{label}: outside the fingerprint"
            );
        }
    }

    // ── JSON escapes in other carriers (B60, RA-01) ─────────────────────────

    /// Labels of `targets`, in scan order.
    fn labels(targets: &[Lane1Target]) -> Vec<&'static str> {
        targets.iter().map(|(label, _)| *label).collect()
    }

    fn target<'t>(targets: &'t [Lane1Target], label: &str) -> Option<&'t str> {
        targets
            .iter()
            .find(|(loc, _)| *loc == label)
            .map(|(_, value)| value.as_str())
    }

    /// Path, query and cookie each get one JSON-unescaped copy of their
    /// decoded form, after their other copies, when that form holds an
    /// escape.
    #[test]
    fn the_head_fields_get_a_json_unescaped_copy_of_their_decoded_form() {
        let mut headers = HashMap::new();
        headers.insert(
            "cookie".to_string(),
            "prefs=%7B%22id%22%3A%221%5Cu0027%22%7D".to_string(),
        );
        let mut ctx = ctx_with_headers(headers);
        ctx.path = "/a/%5Cu0027b".into();
        // The query also has a recursively decoded copy (`%2541` is `A`
        // twice); its unescaped copy is still taken from the decoded one.
        ctx.query = "variables=%7B%22q%22%3A%22x%5Cu0027y%22%7D&n=%2541".into();
        let targets = header_scope(&ctx);
        assert_eq!(target(&targets, "path(json-unescaped)"), Some("/a/'b"));
        assert_eq!(
            target(&targets, "query(json-unescaped)"),
            Some(r#"variables={"q":"x'y"}&n=%41"#)
        );
        assert_eq!(target(&targets, "cookie(json-unescaped)"), Some(r#"prefs={"id":"1'"}"#));
        assert_eq!(
            labels(&targets)
                .into_iter()
                .filter(|label| !SCANNED_HEADERS.iter().any(|name| label.starts_with(name)))
                .collect::<Vec<_>>(),
            [
                "path",
                "path(decoded)",
                "path(json-unescaped)",
                "query",
                "query(decoded)",
                "query(decoded-recursive)",
                "query(json-unescaped)",
                "cookie",
                "cookie(decoded)",
                "cookie(json-unescaped)",
            ],
            "each copy follows its field's other copies"
        );
    }

    /// An origin decodes a parameter once: an escape encoded twice
    /// (`%255C`) is not an escape to it, and an encoded plus (`%2B`) stays a
    /// plus. Recursive decoding would read the benign fixture
    /// `{"code":"int a=1;\nid++;"}` as a command on a line of its own.
    #[test]
    fn the_head_copy_is_taken_from_the_value_decoded_once() {
        let mut ctx = ctx_with_headers(HashMap::new());
        ctx.query = "q=%7B%22code%22%3A%22int%20a%3D1%3B%5Cnid%2B%2B%3B%22%7D".into();
        let targets = header_scope(&ctx);
        assert_eq!(
            target(&targets, "query(json-unescaped)"),
            Some("q={\"code\":\"int a=1;\nid++;\"}")
        );
        assert!(
            RceCheck::new().check(&ctx).is_none(),
            "the code snippet is not a command line"
        );

        let mut twice = ctx_with_headers(HashMap::new());
        twice.query = "q=x%255Cu0027y".into();
        assert!(target(&header_scope(&twice), "query(json-unescaped)").is_none());
    }

    /// A raw escape is unescaped too, and a field with no escape, or whose
    /// escape decodes to itself, gets no copy.
    #[test]
    fn the_head_copy_needs_an_escape_that_changes_the_value() {
        let mut ctx = ctx_with_headers(HashMap::new());
        ctx.query = "q=a\x5cu0027b".into();
        let targets = header_scope(&ctx);
        assert_eq!(target(&targets, "query(json-unescaped)"), Some("q=a'b"));

        let mut plain = ctx_with_headers(HashMap::new());
        plain.query = "q=%27plain%27".into();
        plain.path = "/no/escape".into();
        let targets = header_scope(&plain);
        assert!(!labels(&targets).iter().any(|label| label.ends_with("(json-unescaped)")));

        let mut trailing = ctx_with_headers(HashMap::new());
        trailing.query = r"q=ends\".into();
        assert!(target(&header_scope(&trailing), "query(json-unescaped)").is_none());
    }

    /// Headers are not unescaped (lead decision L7), and the copies are
    /// header-scope bytes: they count against the header scan budget.
    #[test]
    fn headers_get_no_copy_and_the_copies_count_as_header_bytes() {
        let mut headers = HashMap::new();
        headers.insert("user-agent".to_string(), "agent\x5cu0027".to_string());
        headers.insert("referer".to_string(), "https://example.com/%5Cu0027".to_string());
        let mut ctx = ctx_with_headers(headers);
        let without = Lane1Targets::collect(
            &ctx,
            BodyAdmission::whole_body(Lane1BodyBudget::DEFAULT, &ctx),
            RawText::Whole,
            Lane1Parts::All,
            Lane1Members::NotFed,
        );
        assert!(
            !labels(&without.head)
                .iter()
                .chain(&labels(&without.tail))
                .any(|l| l.ends_with("(json-unescaped)"))
        );

        ctx.query = "q=\x5cu0041\x5cu0042".into();
        let with = Lane1Targets::collect(
            &ctx,
            BodyAdmission::whole_body(Lane1BodyBudget::DEFAULT, &ctx),
            RawText::Whole,
            Lane1Parts::All,
            Lane1Members::NotFed,
        );
        assert_eq!(target(&with.head, "query(json-unescaped)"), Some("q=AB"));
        assert_eq!(
            with.header_bytes(),
            without.header_bytes() + ctx.query.len() + "q=AB".len(),
            "the raw query and its copy are both header-scope bytes"
        );
    }

    /// The cookie is also read as Python frameworks read it (B107), after its
    /// other copies: quoted values unquoted, that percent-decoded and
    /// JSON-unescaped, then every escape decoded globally, and that read as
    /// UTF-8. No copy is made without a backslash or where it would repeat
    /// another, none is longer than the header, and all are header-scope
    /// bytes.
    #[test]
    fn the_cookie_gets_python_framework_copies() {
        let cookie = "sid=abc123; prefs=\"1\x5c047 \x5c125NION\"; j=\"x\x5c\x5cu0027y%2B\"; raw=1\x5c047";
        let ctx = ctx_with_headers(HashMap::from([("cookie".to_string(), cookie.to_string())]));
        let targets = Lane1Targets::collect(
            &ctx,
            BodyAdmission::whole_body(Lane1BodyBudget::DEFAULT, &ctx),
            RawText::Whole,
            Lane1Parts::All,
            Lane1Members::NotFed,
        );
        let unquoted = "sid=abc123; prefs=1' UNION; j=x\x5cu0027y%2B; raw=1\x5c047";
        let decoded = "sid=abc123; prefs=1' UNION; j=x\x5cu0027y+; raw=1\x5c047";
        // The JSON copy reads the whole header, as `cookie(json-unescaped)`
        // does: the unquoted pair's `\0` is an unknown escape there too.
        let unescaped = "sid=abc123; prefs=1' UNION; j=x'y+; raw=1047";
        // WebOb decodes the unquoted `raw` too.
        let escapes = "sid=abc123; prefs=\"1' UNION\"; j=\"x\x5cu0027y%2B\"; raw=1'";
        let copies = [
            ("cookie(unquoted)", unquoted),
            ("cookie(unquoted-decoded)", decoded),
            ("cookie(unquoted-json-unescaped)", unescaped),
            ("cookie(escapes-decoded)", escapes),
        ];
        for (label, copy) in copies {
            assert_eq!(target(&targets.head, label), Some(copy), "{label}");
        }
        assert_eq!(
            labels(&targets.head),
            [
                "path",
                "cookie",
                "cookie(decoded)",
                "cookie(decoded-recursive)",
                "cookie(json-unescaped)",
                "cookie(unquoted)",
                "cookie(unquoted-decoded)",
                "cookie(unquoted-json-unescaped)",
                "cookie(escapes-decoded)",
            ],
            "the Python copies follow the cookie's other copies"
        );
        assert!(
            copies.iter().all(|(_, copy)| copy.len() < cookie.len()),
            "each copy is shorter than the header"
        );
        assert_eq!(
            targets.header_bytes(),
            targets
                .head
                .iter()
                .filter(|(label, _)| !copies.iter().any(|(copy, _)| copy == label))
                .map(|(_, value)| value.len())
                .sum::<usize>()
                + copies.iter().map(|(_, copy)| copy.len()).sum::<usize>(),
            "the copies are header-scope bytes"
        );

        // Escaped UTF-8 bytes: the UTF-8 reading follows, and the decoded
        // copy is not repeated where it equals the unquoted one.
        let ctx = ctx_with_headers(HashMap::from([(
            "cookie".to_string(),
            "p=\"UNION\x5c302\x5c240SELECT\"".to_string(),
        )]));
        let head = header_scope(&ctx);
        assert_eq!(target(&head, "cookie(unquoted)"), Some("p=UNION\u{c2}\u{a0}SELECT"));
        assert_eq!(
            target(&head, "cookie(escapes-decoded)"),
            Some("p=\"UNION\u{c2}\u{a0}SELECT\"")
        );
        assert_eq!(
            target(&head, "cookie(escapes-decoded-utf8)"),
            Some("p=\"UNION\u{a0}SELECT\"")
        );

        // Per cookie: (has `cookie(unquoted)`, has `cookie(escapes-decoded)`).
        for (cookie, unquoted, escapes) in [
            // Unquoted escapes: WebOb's reading only.
            ("raw=1\x5c047\x5c125NION; sid=abc123", false, true),
            // No backslash: nothing.
            ("plain=\"no escape\"; sid=abc123", false, false),
            // A quote that does not close at the `;`: Werkzeug's reading.
            ("open=\"1\x5c047; close=x\x5c047\"", false, true),
            // Every escape inside the one quoted value: the decoded header
            // keeps the quotes, so both.
            ("p=\"\x5c047\"", true, true),
            // A backslash before a line feed decodes to itself: nothing.
            ("p=a\x5c\n", false, false),
        ] {
            let ctx = ctx_with_headers(HashMap::from([("cookie".to_string(), cookie.to_string())]));
            let labels = labels(&header_scope(&ctx));
            assert_eq!(
                (
                    labels.contains(&"cookie(unquoted)"),
                    labels.contains(&"cookie(escapes-decoded)")
                ),
                (unquoted, escapes),
                "{cookie:?}: {labels:?}"
            );
        }
    }

    /// A body of `content_type`.
    fn ctx_with_typed_body(content_type: &str, body: &[u8]) -> RequestCtx {
        let mut ctx = ctx_with_body(body.to_vec(), None);
        ctx.headers.insert("content-type".into(), content_type.into());
        ctx
    }

    const FORM: &str = "application/x-www-form-urlencoded";

    /// An urlencoded body carries `%5Cu0027`, which the raw body's unescaped
    /// copy never sees: its decoded form is unescaped as
    /// `body(decoded-json-unescaped)`, after `body(json-unescaped)`.
    #[test]
    fn the_decoded_body_gets_a_json_unescaped_copy() {
        let form = b"variables=%7B%22id%22%3A%221%5Cu0027%20%5Cu0055NION%22%7D";
        let targets = request_targets(&ctx_with_typed_body(FORM, form), Lane1BodyBudget::DEFAULT);
        assert_eq!(
            target(&targets, "body(decoded-json-unescaped)"),
            Some(r#"variables={"id":"1' UNION"}"#)
        );
        assert!(
            target(&targets, "body(json-unescaped)").is_none(),
            "the raw body holds no escape"
        );

        // Both, raw first, when both the raw and the decoded body hold one.
        let both = b"a=\x5cu0041&b=%5Cu0042";
        let targets = request_targets(&ctx_with_typed_body(FORM, both), Lane1BodyBudget::DEFAULT);
        let body_labels: Vec<_> = labels(&targets).into_iter().filter(|l| l.starts_with("body")).collect();
        assert_eq!(
            body_labels,
            [
                "body",
                "body(decoded)",
                "body(json-unescaped)",
                "body(decoded-json-unescaped)"
            ]
        );
        assert_eq!(target(&targets, "body(json-unescaped)"), Some("a=A&b=%5Cu0042"));
        assert_eq!(target(&targets, "body(decoded-json-unescaped)"), Some("a=A&b=B"));

        // A body that decoding leaves as it is gets no decoded copy, so no
        // second unescaped one either.
        let raw_only = b"a=\x5cu0041";
        let targets = request_targets(&ctx_with_typed_body(FORM, raw_only), Lane1BodyBudget::DEFAULT);
        assert!(target(&targets, "body(decoded-json-unescaped)").is_none());
        assert_eq!(target(&targets, "body(json-unescaped)"), Some("a=A"));
    }

    /// The multipart members Lane 1 reads get one JSON-unescaped copy, after
    /// them, when a field holds an escape (design 6.2, the line B60 left to
    /// whichever of B58 and B60 merged second); none without one.
    #[test]
    fn the_multipart_members_get_a_json_unescaped_copy() {
        let ctx = ctx_with_body(b"--b\r\n...".to_vec(), Some(200_000));
        let members = |rendered: &str| Lane1Members::Fed(Some((BodyRoute::None, rendered.to_string())));
        let body_of = |admission, rendered: &str| {
            Lane1Targets::collect(&ctx, admission, RawText::Whole, Lane1Parts::All, members(rendered)).body
        };

        let escaped = r#"meta={"id":"1\u0027 \u0055NION"}&note=hi"#;
        let body = body_of(BodyAdmission::MultipartMembers { raw: false }, escaped);
        assert_eq!(
            labels(&body),
            ["body(multipart-members)", "body(multipart-members-json-unescaped)"]
        );
        assert_eq!(
            target(&body, "body(multipart-members-json-unescaped)"),
            Some(r#"meta={"id":"1' UNION"}&note=hi"#)
        );

        let plain = body_of(BodyAdmission::MultipartMembers { raw: false }, "meta=plain&note=hi");
        assert_eq!(labels(&plain), ["body(multipart-members)"]);

        // With the raw copies, the members and their copy come after them.
        let with_raw = body_of(BodyAdmission::MultipartMembers { raw: true }, escaped);
        assert_eq!(
            labels(&with_raw).get(with_raw.len().saturating_sub(2)..),
            Some(&["body(multipart-members)", "body(multipart-members-json-unescaped)"][..])
        );
    }

    /// Only a form is decoded before it is unescaped: a JSON, text or untyped
    /// body reaches an origin undecoded, and its raw copy is unescaped
    /// instead. Decoding one would read a `+` as a space and the benign
    /// fixture `{"code":"int a=1;\nid++;"}` as a command line.
    #[test]
    fn only_a_form_body_gets_the_decoded_copy_unescaped() {
        let code = b"{\"code\":\"int a=1;\x5cnid++;\"}";
        for ctx in [
            ctx_with_body(code.to_vec(), None),
            ctx_with_typed_body("text/plain", code),
            ctx_with_typed_body("application/json", code),
        ] {
            let targets = request_targets(&ctx, Lane1BodyBudget::DEFAULT);
            assert!(target(&targets, "body(decoded)").is_some(), "the + decodes");
            assert!(target(&targets, "body(decoded-json-unescaped)").is_none());
            assert_eq!(
                target(&targets, "body(json-unescaped)"),
                Some("{\"code\":\"int a=1;\nid++;\"}")
            );
            assert!(RceCheck::new().check(&ctx).is_none(), "{:?}", ctx.headers);
        }
    }

    /// The decoded body's copy is a body copy: the body budget withholds it
    /// with the rest.
    #[test]
    fn the_decoded_body_copy_stays_inside_the_budget() {
        let mut body = b"q=%5Cu0027".to_vec();
        body.extend(std::iter::repeat_n(b' ', 4096));
        let targets = request_targets(&ctx_with_typed_body(FORM, &body), Lane1BodyBudget::from_bytes(1024));
        assert!(!targets.iter().any(|(loc, _)| loc.starts_with("body")));
    }
}
