use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use bytes::{Bytes, BytesMut};
use http::HeaderMap;
use tracing::warn;
use waf_common::metrics::{self, BudgetEvent, HostSlot, RequestAction};
use waf_common::{HostConfig, RequestCtx, WafDecision};
use waf_engine::engine::BodyWindow;
use waf_engine::{ContentInspectionState, WafEngine};

use crate::lb::Backend;

// ─── Request header folding ───────────────────────────────────────────────────
//
// A `HeaderMap` yields one item **per value**, so a request that repeats a
// header name (`Cookie: a=1` + `Cookie: b=2`) produces two items with the same
// key. Folding that into a `HashMap` with a plain `insert` makes the last line
// win and silently hides every earlier value from the detection pipeline — a
// trivial WAF bypass, because origins re-join those lines per RFC and act on
// all of them. The helpers below fold **every** value of a repeated name into
// one RFC-shaped value so the flat `RequestCtx::headers` map the detectors read
// still carries the complete request.
//
// The same reasoning applies to a value that is not valid UTF-8. HTTP/1.1
// (httparse), h2 and h3 all accept bytes 0x80-0xFF in a header value, and the
// origin receives them untouched, so skipping such a line would hide it from
// every detector while the origin still acts on it. Every line therefore enters
// the fold, decoded by [`decode_header_value`].

/// Decode one header value for the detectors without ever dropping it.
///
/// Valid UTF-8, which includes every ASCII value, is borrowed as is. In a value
/// that is not, every run of valid UTF-8 is still decoded as UTF-8, and only
/// the bytes that break the encoding are decoded as Latin-1 (ISO-8859-1): each
/// such byte becomes the code point with the same number.
///
/// That is lossless and deterministic, and keeps every ASCII byte of the value
/// where it was (no ASCII byte can sit inside a valid multi-byte sequence).
/// Decoding the valid runs as UTF-8 keeps one stray byte from turning the rest
/// of the value into mojibake that the detectors' Unicode folding (full-width
/// `＜` to `<`, for one) no longer recognises.
///
/// Returns [`Cow::Owned`] exactly when the value was not valid UTF-8, which is
/// what the folds count.
#[must_use]
pub fn decode_header_value(bytes: &[u8]) -> Cow<'_, str> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        return Cow::Borrowed(text);
    }
    let mut decoded = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        decoded.push_str(chunk.valid());
        decoded.extend(chunk.invalid().iter().copied().map(char::from));
    }
    Cow::Owned(decoded)
}

/// Maximum number of same-named header lines folded into a single value.
///
/// Repeating a header hundreds of times is an amplification vector (each line
/// multiplies the bytes every detector must scan), so the fold is bounded and
/// a request that exceeds the bound is refused rather than truncated —
/// truncation would itself be a bypass (junk lines first, payload last).
pub const MAX_HEADER_VALUES_PER_NAME: usize = 64;

/// Maximum folded length, in bytes, of one header name's value.
///
/// 32 KiB is far above what any real client sends for a single header (common
/// origin limits sit at 8–16 KiB for *all* headers combined) and well above the
/// largest realistic `Cookie` jar, so this only trips on abuse.
///
/// It bounds the value the detectors read, so it is counted **after**
/// decoding, and it applies to a name's first line as much as to the lines
/// folded onto it. Decoding as Latin-1 widens every byte 0x80-0xFF to two
/// UTF-8 bytes, so a single line of 20 KiB of such bytes folds to 40 KiB.
pub const MAX_FOLDED_HEADER_BYTES: usize = 32 * 1024;

/// Outcome of folding a parsed [`HeaderMap`] into the flat map consumed by the
/// WAF detectors.
#[derive(Debug, Default)]
pub struct FoldedHeaders {
    /// Lower-cased header name → folded value (all lines of that name).
    pub headers: HashMap<String, String>,
    /// Name of the first header that blew [`MAX_HEADER_VALUES_PER_NAME`] or
    /// [`MAX_FOLDED_HEADER_BYTES`]. `Some` means the folded value is incomplete
    /// and the request must be refused (`431`) instead of inspected partially.
    pub overflow: Option<String>,
    /// `true` when the request carried more than one `Host` header line. RFC
    /// 9112 §3.2 requires such a request to be rejected: the WAF routes on one
    /// of them and the origin may pick the other.
    pub duplicate_host: bool,
    /// Header lines whose value was not valid UTF-8. They are folded like every
    /// other line, never skipped (the bytes that break the encoding decoded as
    /// Latin-1); each one is also counted as `BudgetEvent::NonUtf8HeaderValue`.
    pub non_utf8_values: usize,
}

/// Separator used when several lines of the same header name are folded.
///
/// RFC 6265 §5.4 joins cookie-pairs with `"; "`; every other repeatable header
/// is a comma-separated list per RFC 9110 §5.3. Using the RFC separator means
/// the folded value is byte-identical to what an origin reconstructs, so the
/// detectors see exactly the string the backend will parse.
const fn fold_separator(name: &str) -> &'static str {
    if matches!(name.as_bytes(), b"cookie") {
        "; "
    } else {
        ", "
    }
}

/// The `Cookie` lines of `headers` joined into the one line the detectors
/// inspect, or `None` when the request carries at most one `Cookie` line.
///
/// The origin must parse the cookie string the WAF inspected. Several
/// `Cookie` lines reach an HTTP/1.1 origin as they came, and servers join them
/// differently: gunicorn, wsgiref, the Werkzeug development server and Tornado
/// join them with `,`, which can turn values the detectors read apart into one
/// quoted value, and two plain lines `a=1` and `b=2` into one cookie `a` with
/// the value `1,b=2`. [`fold_request_headers`] joins them with `"; "`, and
/// the origin is sent that join as its only `Cookie` line. It is the join
/// RFC 9113 §8.2.3 prescribes for HTTP/2 cookie crumbs forwarded over HTTP/1.1.
///
/// The bytes are joined as sent, so the origin decodes them exactly as the
/// fold did ([`decode_header_value`]). The fold's bounds
/// ([`MAX_HEADER_VALUES_PER_NAME`], [`MAX_FOLDED_HEADER_BYTES`]) refuse an
/// oversized request before it is forwarded, so the join is never larger than
/// what the detectors read.
#[must_use]
pub fn joined_cookie_lines(headers: &HeaderMap) -> Option<Vec<u8>> {
    let lines = headers.get_all(http::header::COOKIE);
    lines.iter().nth(1)?;
    let separator = fold_separator("cookie").as_bytes();
    let mut joined = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        if index > 0 {
            joined.extend_from_slice(separator);
        }
        joined.extend_from_slice(line.as_bytes());
    }
    Some(joined)
}

/// Fold a parsed [`HeaderMap`] into the flat `name → value` map used by
/// [`RequestCtx`], preserving **every** value of a repeated header name.
///
/// No line is ever skipped: a value that is not valid UTF-8 is decoded with its
/// invalid bytes as Latin-1 (see [`decode_header_value`]) and counted, both
/// here and in
/// `prxwaf_budget_events_total{subsystem="request_headers",
/// limit="non_utf8_value"}`.
#[must_use]
pub fn fold_request_headers(headers: &HeaderMap) -> FoldedHeaders {
    // (line count, folded value) per name; the count drives the fold bound.
    let mut folded: HashMap<String, (usize, String)> = HashMap::with_capacity(headers.keys_len());
    let mut overflow: Option<String> = None;
    let mut host_lines: usize = 0;
    let mut non_utf8_values: usize = 0;

    for (name, value) in headers {
        // `http::HeaderName` always stores its name lower-cased, so the map key
        // needs no re-casing.
        let name = name.as_str();
        if name == "host" {
            host_lines = host_lines.saturating_add(1);
        }
        let v = decode_header_value(value.as_bytes());
        if matches!(v, Cow::Owned(_)) {
            non_utf8_values = non_utf8_values.saturating_add(1);
            metrics::record_budget_event(BudgetEvent::NonUtf8HeaderValue);
        }

        if let Some((count, acc)) = folded.get_mut(name) {
            *count = count.saturating_add(1);
            let sep = fold_separator(name);
            let folded_len = acc.len().saturating_add(sep.len()).saturating_add(v.len());
            if *count > MAX_HEADER_VALUES_PER_NAME || folded_len > MAX_FOLDED_HEADER_BYTES {
                if overflow.is_none() {
                    overflow = Some(name.to_string());
                }
                continue;
            }
            acc.push_str(sep);
            acc.push_str(&v);
            continue;
        }

        // The first line of a name is bounded too, after its Latin-1 widening.
        if v.len() > MAX_FOLDED_HEADER_BYTES {
            if overflow.is_none() {
                overflow = Some(name.to_string());
            }
            continue;
        }
        folded.insert(name.to_string(), (1, v.into_owned()));
    }

    FoldedHeaders {
        headers: folded.into_iter().map(|(k, (_, v))| (k, v)).collect(),
        overflow,
        duplicate_host: host_lines > 1,
        non_utf8_values,
    }
}

/// Right-most non-empty `X-Forwarded-For` entry across **all** `XFF` lines.
///
/// `HeaderMap::get` returns only the first line, so with a spoofed
/// `X-Forwarded-For: <attacker>` ahead of the real one the "right-most entry"
/// rule (M-1) would read the attacker's value. Walking every line and taking
/// the last non-empty segment restores the intended semantics: the closest
/// trusted hop always appends last.
///
/// The walk runs from the last line backwards and **stops** at a line that is
/// not valid UTF-8: that line is the right-most hop, and it is unparsable.
/// Skipping it instead would promote the hop written before it, which the
/// client may have written itself, to the right-most position. `None` then
/// means what an unparsable entry has always meant to the caller: fall back to
/// the TCP peer.
#[must_use]
pub fn rightmost_forwarded_for(headers: &HeaderMap) -> Option<&str> {
    for line in headers.get_all("x-forwarded-for").iter().rev() {
        let Ok(text) = std::str::from_utf8(line.as_bytes()) else {
            return None;
        };
        if let Some(entry) = text.split(',').map(str::trim).rfind(|seg| !seg.is_empty()) {
            return Some(entry);
        }
    }
    None
}

// ─── Request body inspection policy ───────────────────────────────────────────

/// Bytes buffered per body inspection window (64 KiB).
///
/// This is a *window* size, not a total: the body is inspected window by
/// window, so it bounds peak memory rather than detection coverage.
pub const BODY_PREVIEW_LIMIT: usize = 64 * 1024;

/// Bytes of the previous window replayed at the head of the next one.
///
/// Without an overlap a payload straddling a window boundary would be split
/// across two scans and matched by neither. 4 KiB comfortably exceeds the
/// longest signature the detectors carry.
pub const BODY_WINDOW_OVERLAP: usize = 4 * 1024;

/// Default ceiling on how many request-body bytes are inspected (10 MiB).
///
/// Deliberately equal to the HTTP/3 body buffer ceiling so the two protocol
/// paths enforce the same limit.
pub const MAX_INSPECTED_BODY_BYTES: usize = 10 * 1024 * 1024;

/// What to do with a request body larger than
/// [`BodyInspectionPolicy::max_total_bytes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BodyOverflowAction {
    /// Refuse the request with `413 Payload Too Large` (fail-closed, default).
    #[default]
    Reject,
    /// Log a warning and forward the remaining bytes **uninspected**.
    /// Fail-open — only for deployments that must accept bodies larger than the
    /// inspection ceiling (bulk uploads) and accept the residual risk.
    LogAndForward,
}

impl BodyOverflowAction {
    /// Parse an operator-supplied spelling; `None` when unrecognised.
    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "reject" | "block" | "413" => Some(Self::Reject),
            "log" | "log_and_forward" | "forward" | "allow" => Some(Self::LogAndForward),
            _ => None,
        }
    }
}

/// How request bodies are inspected.
///
/// Both protocol paths read one process-wide instance
/// ([`body_inspection_policy`]) so HTTP/1.1 and HTTP/3 can never drift apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyInspectionPolicy {
    /// Bytes buffered before a window is scanned (peak-memory bound).
    pub window_bytes: usize,
    /// Bytes of the previous window replayed at the head of the next.
    pub overlap_bytes: usize,
    /// Total body bytes inspected before `overflow` applies. `0` = no ceiling.
    pub max_total_bytes: usize,
    /// Behaviour once `max_total_bytes` is exceeded.
    pub overflow: BodyOverflowAction,
}

impl Default for BodyInspectionPolicy {
    fn default() -> Self {
        Self {
            window_bytes: BODY_PREVIEW_LIMIT,
            overlap_bytes: BODY_WINDOW_OVERLAP,
            max_total_bytes: MAX_INSPECTED_BODY_BYTES,
            overflow: BodyOverflowAction::Reject,
        }
    }
}

impl BodyInspectionPolicy {
    /// Build the policy from the environment, falling back to the safe default.
    ///
    /// | Variable | Meaning |
    /// |----------|---------|
    /// | `PRXWAF_BODY_INSPECT_MAX_BYTES` | inspected-byte ceiling (`0` = unlimited) |
    /// | `PRXWAF_BODY_INSPECT_OVERFLOW` | `reject` (default) or `log` |
    ///
    /// An unparseable value keeps the safe default and logs a warning — a typo
    /// must never quietly turn the WAF fail-open.
    #[must_use]
    pub fn from_env() -> Self {
        Self::from_env_source(|key| std::env::var(key).ok())
    }

    /// Core of [`Self::from_env`], parameterised over the environment source so
    /// it is testable without mutating the process environment.
    fn from_env_source<F>(get_raw: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut policy = Self::default();
        let get = |key: &str| get_raw(key).filter(|v| !v.trim().is_empty());

        if let Some(raw) = get("PRXWAF_BODY_INSPECT_MAX_BYTES") {
            match raw.trim().parse::<usize>() {
                Ok(v) => policy.max_total_bytes = v,
                Err(e) => warn!("PRXWAF_BODY_INSPECT_MAX_BYTES='{raw}' is not a byte count ({e}); keeping default"),
            }
        }
        if let Some(raw) = get("PRXWAF_BODY_INSPECT_OVERFLOW") {
            match BodyOverflowAction::parse(&raw) {
                Some(v) => policy.overflow = v,
                None => {
                    warn!("PRXWAF_BODY_INSPECT_OVERFLOW='{raw}' is not 'reject' or 'log'; keeping fail-closed default");
                }
            }
        }

        policy.normalise()
    }

    /// Clamp the policy into a self-consistent shape (never zero-sized windows,
    /// overlap strictly smaller than the window).
    fn normalise(mut self) -> Self {
        self.window_bytes = self.window_bytes.max(1);
        self.overlap_bytes = self.overlap_bytes.min(self.window_bytes.saturating_sub(1));
        self
    }
}

/// Process-wide body inspection policy, resolved once from the environment.
static BODY_POLICY: OnceLock<BodyInspectionPolicy> = OnceLock::new();

/// The active body inspection policy (shared by HTTP/1.1 and HTTP/3).
pub fn body_inspection_policy() -> &'static BodyInspectionPolicy {
    BODY_POLICY.get_or_init(BodyInspectionPolicy::from_env)
}

/// What the caller must do with one request-body chunk.
///
/// The order is fixed: scan `inspect` first, and only when it comes back clean
/// hand `forward` to the upstream. Nothing ever leaves the WAF before it has
/// been scanned.
#[derive(Debug, Default)]
pub struct BodyStep {
    /// Bytes to scan (previous-window overlap + the new window), if any.
    pub inspect: Option<Bytes>,
    /// Absolute offset in the request body of the first byte of `inspect`.
    /// The engine's structured-body scanner uses it to skip the replayed
    /// overlap; meaningless when `inspect` is `None`.
    pub inspect_offset: u64,
    /// Bytes cleared to travel upstream once `inspect` comes back clean.
    pub forward: Option<Bytes>,
    /// The body exceeded the inspected-byte ceiling under
    /// [`BodyOverflowAction::Reject`]: refuse with `413`, forward nothing.
    pub reject: bool,
    /// Set on the single step where the ceiling was crossed, so the caller can
    /// emit exactly one operator-visible record per request.
    pub over_cap: bool,
}

impl BodyStep {
    /// The window to scan, paired with its offset: what the HTTP/1.1 path
    /// hands the engine.
    #[must_use]
    pub fn window(&self) -> Option<InspectWindow> {
        self.inspect.as_ref().map(|bytes| InspectWindow {
            bytes: bytes.clone(),
            at: BodyWindow {
                offset: self.inspect_offset,
            },
        })
    }
}

/// One request-body window as the engine takes it: the bytes, the replayed
/// overlap included, and the body offset of the first of them.
///
/// The two travel together because the engine's structured-body scanner
/// trusts the offset. Handed over at the wrong offset, a window is re-read or
/// skipped, and offset 0 restarts the parse, which turns a later window of an
/// ordinary body into a syntax error and lets a payload past the first window
/// go unparsed. Only [`BodyStep::window`] and [`BodyWindows::windows`] build
/// one, and both protocol paths hand it to the engine through
/// [`Self::inspect`], so neither call site holds an offset of its own.
#[derive(Debug, Clone)]
pub struct InspectWindow {
    bytes: Bytes,
    at: BodyWindow,
}

impl InspectWindow {
    /// The bytes to scan.
    #[must_use]
    pub const fn bytes(&self) -> &Bytes {
        &self.bytes
    }

    /// Body offset of the first byte.
    #[must_use]
    pub const fn offset(&self) -> u64 {
        self.at.offset
    }

    /// Run the engine's body phase over this window as `request_ctx`'s body.
    pub async fn inspect(
        self,
        engine: &WafEngine,
        request_ctx: &mut RequestCtx,
        state: &mut ContentInspectionState,
    ) -> WafDecision {
        request_ctx.body_preview = self.bytes;
        engine.inspect_body_window(request_ctx, state, self.at).await
    }
}

/// Streaming request-body inspector.
///
/// Buffers the body into windows, hands each window to the detectors **before**
/// it is forwarded, and carries an overlap between windows so a payload split
/// across a boundary is still seen contiguously. Peak buffering is one window
/// plus the largest single chunk the transport delivers.
#[derive(Debug)]
pub struct BodyInspector {
    policy: BodyInspectionPolicy,
    /// Buffered bytes not yet scanned nor forwarded.
    pending: BytesMut,
    /// Tail of the previous window, replayed at the head of the next scan.
    carry: BytesMut,
    /// Total body bytes seen so far.
    total: usize,
    /// Body bytes already handed out in an inspected window, i.e. the absolute
    /// offset of the next window's first new byte.
    emitted: u64,
    /// Ceiling crossed under [`BodyOverflowAction::LogAndForward`]: everything
    /// from here on is passed through without inspection.
    passthrough: bool,
}

impl Default for BodyInspector {
    fn default() -> Self {
        Self::with_policy(*body_inspection_policy())
    }
}

impl BodyInspector {
    /// Build an inspector with an explicit policy (used by tests / embedders).
    #[must_use]
    pub fn with_policy(policy: BodyInspectionPolicy) -> Self {
        Self {
            policy: policy.normalise(),
            pending: BytesMut::new(),
            carry: BytesMut::new(),
            total: 0,
            emitted: 0,
            passthrough: false,
        }
    }

    /// Total request-body bytes seen so far.
    #[must_use]
    pub const fn total(&self) -> usize {
        self.total
    }

    /// Feed one transport chunk (`None` = no new data) and learn what to do.
    pub fn push(&mut self, chunk: Option<Bytes>, end_of_stream: bool) -> BodyStep {
        // Past the ceiling under the fail-open policy: relay untouched.
        if self.passthrough {
            return BodyStep {
                forward: chunk,
                ..BodyStep::default()
            };
        }

        if let Some(c) = &chunk {
            self.total = self.total.saturating_add(c.len());
            self.pending.extend_from_slice(c);
        }

        let mut over_cap = false;
        if self.policy.max_total_bytes > 0 && self.total > self.policy.max_total_bytes {
            over_cap = true;
            if self.policy.overflow == BodyOverflowAction::Reject {
                // Fail-closed: nothing more is forwarded, the caller answers 413.
                self.pending.clear();
                return BodyStep {
                    reject: true,
                    over_cap: true,
                    ..BodyStep::default()
                };
            }
            // Fail-open: scan what is already buffered, then relay the rest.
            self.passthrough = true;
        }

        let window_ready = self.pending.len() >= self.policy.window_bytes;
        if self.pending.is_empty() || !(window_ready || end_of_stream || self.passthrough) {
            // Hold the bytes back until a full window (or the stream) completes.
            return BodyStep {
                over_cap,
                ..BodyStep::default()
            };
        }

        let window = self.pending.split().freeze();
        // The replayed overlap starts `carry.len()` bytes before this window.
        let inspect_offset = self.emitted.saturating_sub(as_offset(self.carry.len()));
        self.emitted = self.emitted.saturating_add(as_offset(window.len()));
        let inspect = if self.carry.is_empty() {
            window.clone()
        } else {
            let mut joined = BytesMut::with_capacity(self.carry.len().saturating_add(window.len()));
            joined.extend_from_slice(&self.carry);
            joined.extend_from_slice(&window);
            joined.freeze()
        };

        // Retain this window's tail as the next window's overlap.
        self.carry.clear();
        let keep = self.policy.overlap_bytes.min(window.len());
        if let Some(tail) = window.get(window.len().saturating_sub(keep)..) {
            self.carry.extend_from_slice(tail);
        }

        BodyStep {
            inspect: Some(inspect),
            inspect_offset,
            forward: Some(window),
            reject: false,
            over_cap,
        }
    }
}

/// A body position as the engine's window offset. Lossless on every supported
/// target; a value that did not fit would read as a gap, which the engine
/// treats as a desync and refuses, never as a silent skip.
fn as_offset(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

/// Overlapping windows over an already-buffered body.
///
/// The HTTP/3 path buffers the whole body before forwarding it, so it walks the
/// buffer with this iterator instead of the streaming [`BodyInspector`]; both
/// produce the same window size and the same overlap, which is what keeps the
/// two protocol paths' detection coverage identical.
pub struct BodyWindows<'a> {
    data: &'a [u8],
    pos: usize,
    window: usize,
    overlap: usize,
}

impl<'a> BodyWindows<'a> {
    /// Walk `data` in `window`-sized windows, each prefixed with the previous
    /// window's last `overlap` bytes.
    #[must_use]
    pub fn new(data: &'a [u8], window: usize, overlap: usize) -> Self {
        let window = window.max(1);
        Self {
            data,
            pos: 0,
            window,
            overlap: overlap.min(window.saturating_sub(1)),
        }
    }

    /// Walk `data` using the process-wide body inspection policy.
    #[must_use]
    pub fn with_policy(data: &'a [u8], policy: &BodyInspectionPolicy) -> Self {
        Self::new(data, policy.window_bytes, policy.overlap_bytes)
    }

    /// The same windows, each paired with the offset of its first byte in
    /// `data`: what the HTTP/3 path hands the engine.
    pub fn windows(mut self) -> impl Iterator<Item = InspectWindow> {
        std::iter::from_fn(move || {
            self.next_with_start().map(|(start, slice)| InspectWindow {
                bytes: Bytes::copy_from_slice(slice),
                at: BodyWindow {
                    offset: as_offset(start),
                },
            })
        })
    }

    fn next_with_start(&mut self) -> Option<(usize, &'a [u8])> {
        if self.pos >= self.data.len() {
            return None;
        }
        let start = self.pos.saturating_sub(self.overlap);
        let end = self.pos.saturating_add(self.window).min(self.data.len());
        let slice = self.data.get(start..end)?;
        self.pos = end;
        Some((start, slice))
    }
}

impl<'a> Iterator for BodyWindows<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        self.next_with_start().map(|(_, slice)| slice)
    }
}

// ─── Per-request proxy state ──────────────────────────────────────────────────

/// Maximum response body size (bytes) that is eligible for caching. Larger
/// responses are streamed through un-cached so a single big object cannot
/// balloon per-request memory. 8 MiB.
pub const CACHE_BODY_LIMIT: usize = 8 * 1024 * 1024;

/// Per-request state stored in the Pingora session context
#[derive(Default)]
pub struct GatewayCtx {
    /// Built `RequestCtx` for WAF pipeline
    pub request_ctx: Option<RequestCtx>,
    /// Resolved upstream address (host:port)
    pub upstream_addr: Option<String>,
    /// Matched host config
    pub host_config: Option<Arc<HostConfig>>,
    /// The authority `request_filter` routed on — `Host`, or the absolute-form
    /// target's authority when the client sent no `Host`. Read again in
    /// `upstream_request_filter`, which is where the upstream request gets
    /// its `Host` if the client's absolute-form target was the only source.
    /// `None` until routing has happened.
    pub routed_authority: Option<String>,
    /// Streaming request-body inspector: buffers the body window by window and
    /// releases each window to the upstream only after it has been scanned.
    pub body_inspector: BodyInspector,
    /// Client bytes relayed after a protocol upgrade (`101 Switching
    /// Protocols`). They belong to the upgraded protocol, not to an HTTP body,
    /// so they pass uninspected; this is their count, reported when the
    /// connection ends.
    pub upgraded_bytes: u64,
    /// Lane 2 semantic work-budget state, shared across the header and body
    /// phases of this request (plan §12.3 — HTTP/1.1 owns it in `GatewayCtx`;
    /// HTTP/3 uses a local instance). Initialised from the engine's compiled
    /// budget in `request_filter`.
    pub content_inspection: ContentInspectionState,
    // ── Load balancing ─────────────────────────────────────────────────────────
    /// Backend chosen by the load balancer for this request. Held so its active
    /// connection counter can be released in `logging` (Least-Connections
    /// accounting). `None` for single-backend hosts.
    pub selected_backend: Option<Backend>,
    // ── Response cache ─────────────────────────────────────────────────────────
    /// Cache key for a cacheable request that missed. `Some` iff the request is
    /// eligible for caching (cache enabled for this host, `GET`/`HEAD` with no
    /// body, credentials, range or conditional headers — see
    /// [`crate::cache::request_key`]) and was not served from cache —
    /// meaning the upstream response is a store candidate. The key carries the
    /// request's encoding bucket, which the stored response must fit.
    pub cache_key: Option<crate::cache::CacheKey>,
    /// Cache invalidation generation captured at cache-miss time so a purge
    /// occurring while the origin fetch is in flight prevents stale resurrection.
    pub cache_generation: Option<crate::cache::CacheGeneration>,
    /// Upstream status captured for a potential cache store.
    pub cache_status: u16,
    /// Upstream response headers captured for a potential cache store.
    pub cache_headers: Vec<(String, String)>,
    /// Whether the captured upstream response is eligible to be stored (set in
    /// the response-header phase, before body accumulation).
    pub cache_store: bool,
    /// Whether this request was answered directly from the response cache.
    pub cache_hit: bool,
    /// Accumulated upstream response body for the pending cache store.
    pub cache_body: BytesMut,
    // ── Response-phase WAF ─────────────────────────────────────────────────────
    // ── Metrics ────────────────────────────────────────────────────────────────
    /// Interned `host` metric label, resolved once in `request_filter`.
    ///
    /// Held rather than re-resolved because the resolution is the only part of
    /// recording that is not a bare atomic (it hashes and probes an
    /// open-addressed table), and because a request must report the same host
    /// slot in every phase even if the routing table changes underneath it.
    /// Defaults to the `__other__` fold, which is what these report as: a
    /// request refused before an authority was settled on (a duplicate `Host`,
    /// an over-long header fold, a contradicting `:authority`), the refusal of
    /// an unsupported request target, and the `/health` and ACME challenge
    /// answers, which never reach routing. A request whose host matched no
    /// configured site is set to `__unrouted__` instead.
    pub metric_host: HostSlot,
    /// When this request entered the WAF. `None` when metrics are disabled, so
    /// the clock is never read on a build nobody is scraping.
    pub started_at: Option<Instant>,
    /// The WAF's decision, stashed at the moment it is made and reported once
    /// in `logging`.
    ///
    /// Recording at the decision site instead would double-count: a request can
    /// be decided in the header phase and again per body window. `logging` is
    /// called exactly once per request on every Pingora path — including the
    /// short-circuit where `request_filter` already wrote the response
    /// (`pingora-proxy-0.9.0/src/lib.rs:1193`) and the error path (`:1387`) — so
    /// it is the only place an exactly-once request counter can live.
    pub metric_action: Option<RequestAction>,
    /// Armed response-body inspector, or `None` when this response is not
    /// inspected.
    ///
    /// `None` is the overwhelmingly common state and the one this round ships
    /// in: [`crate::proxy::WafProxy`] only arms an inspector when a
    /// response-phase detector is registered *and* the response clears
    /// [`crate::response::gate`]. While it is `None` the response path costs one
    /// `Option` test per chunk and behaves exactly as it did before the response
    /// phase existed.
    pub response_inspection: Option<crate::response::ResponseInspector>,
    /// Active connection-drain slot held for the lifetime of this request/stream.
    pub connection_guard: Option<crate::drain::ConnectionGuard>,
}

impl GatewayCtx {
    /// Start request-body inspection over because Pingora is about to retry
    /// the request on another upstream connection.
    ///
    /// On a retry Pingora replays its retry buffer, every body byte read from
    /// the client so far, through `request_body_filter` from byte 0, and then
    /// goes on reading the client. Fed to the old inspector, the replay would
    /// read as new bytes past the ones already seen: the offsets would keep
    /// climbing while the content starts over, and the structured-body scanner
    /// would parse `prefix + prefix + rest`, refusing an ordinary JSON body.
    /// A fresh inspector numbers the replay from 0, which the engine's scanner
    /// takes as a restart (`BodyWindow`), so the new attempt is parsed as the
    /// one body the new upstream receives.
    ///
    /// Why this opens no gap:
    /// - It runs only from the proxy's retry hooks, once Pingora's own policy
    ///   has decided to retry. Pingora retries only when its retry buffer
    ///   still holds every byte read so far (not truncated) and replays all of
    ///   it before reading on, so every byte the new upstream receives passes
    ///   the fresh inspector, from 0, under the same rules. Bytes forwarded to
    ///   the failed upstream were inspected before they left; that connection
    ///   is gone.
    /// - A client cannot call it. The most it can do is provoke an upstream
    ///   error, and what that buys is a second inspection of the same bytes,
    ///   never a skipped one. A refusal is not retried: the WAF's own errors
    ///   are not retryable, and neither is a non-idempotent request.
    /// - The ceiling and the windows start over with the replay, so they bound
    ///   what the new upstream receives. Pingora's retry count and its 64 KiB
    ///   retry buffer bound the extra work.
    pub fn restart_body_inspection(&mut self) {
        self.body_inspector = BodyInspector::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn header_map(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            let name: http::HeaderName = name.parse().expect("valid header name");
            let value = HeaderValue::from_str(value).expect("valid header value");
            map.append(name, value);
        }
        map
    }

    /// Several `Cookie` lines join into the fold the detectors read, byte for
    /// byte and in order; one line, or none, is left as it is.
    #[test]
    fn cookie_lines_join_into_the_inspected_fold() {
        let map = header_map(&[("cookie", "prefs=\"x"), ("accept", "*/*"), ("cookie", "b=2;c=3")]);
        let joined = joined_cookie_lines(&map).expect("two lines join");
        assert_eq!(joined, b"prefs=\"x; b=2;c=3");
        let folded = fold_request_headers(&map);
        assert_eq!(
            folded.headers.get("cookie").map(String::as_bytes),
            Some(joined.as_slice())
        );

        // A byte that is not UTF-8 is joined as sent; the fold reads it as
        // Latin-1.
        let mut map = HeaderMap::new();
        map.append(http::header::COOKIE, HeaderValue::from_static("a=1"));
        map.append(
            http::header::COOKIE,
            HeaderValue::from_bytes(b"b=\xe9").expect("valid header value bytes"),
        );
        assert_eq!(joined_cookie_lines(&map).as_deref(), Some(&b"a=1; b=\xe9"[..]));
        assert_eq!(
            fold_request_headers(&map).headers.get("cookie").map(String::as_str),
            Some("a=1; b=\u{e9}")
        );

        for map in [
            header_map(&[("cookie", "a=1;  b=2")]),
            header_map(&[("accept", "*/*")]),
            HeaderMap::new(),
        ] {
            assert_eq!(joined_cookie_lines(&map), None, "{map:?}");
        }
    }

    // ── Bypass 1: duplicate headers ──────────────────────────────────────────

    /// Attack scenario: the `SQLi` payload rides the **first** `Cookie` line and a
    /// harmless second line follows. The origin re-joins both per RFC 6265, so
    /// the WAF must see both — the pre-fix `insert` kept only `y=1`.
    #[test]
    fn duplicate_cookie_first_line_payload_survives_folding() {
        let payload = "x=' UNION SELECT password FROM users--";
        let map = header_map(&[("cookie", payload), ("cookie", "y=1")]);

        let folded = fold_request_headers(&map);
        let cookie = folded.headers.get("cookie").expect("cookie folded");

        assert!(
            cookie.contains("UNION SELECT password FROM users"),
            "payload from the first Cookie line was dropped: {cookie}"
        );
        assert!(cookie.contains("y=1"), "second Cookie line was dropped: {cookie}");
        assert_eq!(cookie, "x=' UNION SELECT password FROM users--; y=1");
        assert!(folded.overflow.is_none());
        assert!(!folded.duplicate_host);
    }

    #[test]
    fn duplicate_non_cookie_headers_fold_with_comma() {
        let map = header_map(&[("x-forwarded-for", "9.9.9.9"), ("x-forwarded-for", "10.0.0.1")]);
        let folded = fold_request_headers(&map);
        assert_eq!(
            folded.headers.get("x-forwarded-for").map(String::as_str),
            Some("9.9.9.9, 10.0.0.1")
        );
    }

    /// Negative control: ordinary single-valued traffic folds to exactly the
    /// value that was sent (no separators, no duplication, no overflow).
    #[test]
    fn single_valued_headers_are_unchanged() {
        let map = header_map(&[
            ("host", "example.com"),
            ("user-agent", "Mozilla/5.0"),
            ("cookie", "session=abc123"),
        ]);
        let folded = fold_request_headers(&map);
        assert_eq!(folded.headers.get("host").map(String::as_str), Some("example.com"));
        assert_eq!(
            folded.headers.get("user-agent").map(String::as_str),
            Some("Mozilla/5.0")
        );
        assert_eq!(folded.headers.get("cookie").map(String::as_str), Some("session=abc123"));
        assert!(folded.overflow.is_none());
        assert!(!folded.duplicate_host);
    }

    #[test]
    fn header_flood_is_reported_as_overflow() {
        let pairs: Vec<(&str, &str)> = std::iter::repeat_n(("cookie", "a=1"), MAX_HEADER_VALUES_PER_NAME + 5).collect();
        let folded = fold_request_headers(&header_map(&pairs));
        assert_eq!(folded.overflow.as_deref(), Some("cookie"));
    }

    #[test]
    fn oversized_fold_is_reported_as_overflow() {
        let chunk = "b".repeat(8 * 1024);
        let pairs: Vec<(&str, &str)> = std::iter::repeat_n(("x-forwarded-for", chunk.as_str()), 6).collect();
        let folded = fold_request_headers(&header_map(&pairs));
        assert_eq!(folded.overflow.as_deref(), Some("x-forwarded-for"));
    }

    #[test]
    fn duplicate_host_is_flagged() {
        let folded = fold_request_headers(&header_map(&[("host", "good.example"), ("host", "evil.example")]));
        assert!(folded.duplicate_host);
    }

    #[test]
    fn rightmost_forwarded_for_spans_all_lines() {
        // Spoofed line first, real proxy-appended line last.
        let map = header_map(&[("x-forwarded-for", "1.1.1.1"), ("x-forwarded-for", "2.2.2.2, 3.3.3.3")]);
        assert_eq!(rightmost_forwarded_for(&map), Some("3.3.3.3"));
        // Single line keeps the documented right-most semantics.
        let map = header_map(&[("x-forwarded-for", "1.1.1.1, 2.2.2.2")]);
        assert_eq!(rightmost_forwarded_for(&map), Some("2.2.2.2"));
        // Absent header stays `None`.
        assert_eq!(rightmost_forwarded_for(&HeaderMap::new()), None);
    }

    // ── Non-UTF-8 values ─────────────────────────────────────────────────────

    #[test]
    fn decode_borrows_utf8_and_maps_other_bytes_one_to_one() {
        assert!(matches!(
            decode_header_value(b"plain ascii"),
            Cow::Borrowed("plain ascii")
        ));
        assert!(matches!(
            decode_header_value("caf\u{e9}".as_bytes()),
            Cow::Borrowed("caf\u{e9}")
        ));
        // Every byte becomes the code point with the same number.
        let decoded = decode_header_value(b"a\xffb\x80");
        assert!(matches!(decoded, Cow::Owned(_)));
        assert_eq!(decoded, "a\u{ff}b\u{80}");
        // Valid runs stay UTF-8; only the stray byte is decoded as Latin-1.
        let decoded = decode_header_value(b"\xef\xbc\x9cscript\xef\xbc\x9e\xff");
        assert!(matches!(decoded, Cow::Owned(_)));
        assert_eq!(decoded, "\u{ff1c}script\u{ff1e}\u{ff}");
        // A truncated multi-byte sequence is invalid byte for byte.
        assert_eq!(decode_header_value(b"x\xe2\x82y"), "x\u{e2}\u{82}y");
        let all: Vec<u8> = (0x80..=0xffu8).collect();
        let decoded = decode_header_value(&all);
        assert_eq!(
            decoded.chars().map(u32::from).collect::<Vec<_>>(),
            (0x80..=0xffu32).collect::<Vec<_>>()
        );
    }

    #[test]
    fn non_utf8_lines_are_folded_and_counted() {
        let mut map = HeaderMap::new();
        map.append("cookie", HeaderValue::from_bytes(b"a=1\xff").expect("obs-text value"));
        map.append("cookie", HeaderValue::from_static("b=2"));
        map.append("user-agent", HeaderValue::from_static("Mozilla/5.0"));
        let folded = fold_request_headers(&map);
        assert_eq!(folded.headers.get("cookie").map(String::as_str), Some("a=1\u{ff}; b=2"));
        assert_eq!(folded.non_utf8_values, 1);
        assert!(folded.overflow.is_none());
    }

    /// A non-UTF-8 line still counts towards the fold bound: it cannot be used
    /// to slip past [`MAX_HEADER_VALUES_PER_NAME`].
    #[test]
    fn non_utf8_lines_count_towards_the_fold_bound() {
        let mut map = HeaderMap::new();
        for _ in 0..=MAX_HEADER_VALUES_PER_NAME {
            map.append("x-junk", HeaderValue::from_bytes(b"\xff").expect("obs-text value"));
        }
        let folded = fold_request_headers(&map);
        assert_eq!(folded.overflow.as_deref(), Some("x-junk"));
    }

    /// B06 review F9: the fold bound applies to a header's first line too,
    /// counted after the Latin-1 widening. A single 60 KiB line of `0xff`
    /// would fold to 120 KiB for the detectors; it is refused instead, as is
    /// a 20 KiB one that widens past the bound. Every value that is kept stays
    /// within the bound.
    #[test]
    fn a_single_oversized_or_widened_first_line_is_refused() {
        let line = |len: usize| HeaderValue::from_bytes(&vec![0xff; len]).expect("obs-text value");

        let mut map = HeaderMap::new();
        map.append("x-junk", line(60 * 1024));
        map.append("user-agent", HeaderValue::from_static("Mozilla/5.0"));
        let folded = fold_request_headers(&map);
        assert_eq!(folded.overflow.as_deref(), Some("x-junk"));
        assert!(!folded.headers.contains_key("x-junk"));

        // Within the bound in bytes, over it once each byte takes two.
        let widened = 20 * 1024;
        assert!(widened <= MAX_FOLDED_HEADER_BYTES && 2 * widened > MAX_FOLDED_HEADER_BYTES);
        let mut map = HeaderMap::new();
        map.append("cookie", line(widened));
        let folded = fold_request_headers(&map);
        assert_eq!(folded.overflow.as_deref(), Some("cookie"));

        // Controls: the same length in ASCII, and a short non-UTF-8 line,
        // are folded as before.
        let mut map = HeaderMap::new();
        map.append(
            "cookie",
            HeaderValue::from_str(&"a".repeat(widened)).expect("ascii value"),
        );
        map.append("x-short", line(16));
        let folded = fold_request_headers(&map);
        assert!(folded.overflow.is_none());
        assert_eq!(folded.headers.get("cookie").map(String::len), Some(widened));
        assert_eq!(folded.headers.get("x-short").map(String::len), Some(32));
        for value in folded.headers.values() {
            assert!(value.len() <= MAX_FOLDED_HEADER_BYTES);
        }

        // Exactly at the bound after widening is still accepted.
        let mut map = HeaderMap::new();
        map.append("x-edge", line(MAX_FOLDED_HEADER_BYTES / 2));
        let folded = fold_request_headers(&map);
        assert!(folded.overflow.is_none());
        assert_eq!(
            folded.headers.get("x-edge").map(String::len),
            Some(MAX_FOLDED_HEADER_BYTES)
        );
    }

    #[test]
    fn rightmost_forwarded_for_stops_at_a_non_utf8_hop() {
        let mut map = HeaderMap::new();
        map.append("x-forwarded-for", HeaderValue::from_static("1.1.1.1"));
        map.append(
            "x-forwarded-for",
            HeaderValue::from_bytes(b"2.2.2.2\xff").expect("obs-text value"),
        );
        assert_eq!(rightmost_forwarded_for(&map), None);

        // A non-UTF-8 line that is not the right-most one changes nothing.
        let mut map = HeaderMap::new();
        map.append(
            "x-forwarded-for",
            HeaderValue::from_bytes(b"\xff").expect("obs-text value"),
        );
        map.append("x-forwarded-for", HeaderValue::from_static("3.3.3.3"));
        assert_eq!(rightmost_forwarded_for(&map), Some("3.3.3.3"));

        // Empty trailing lines are still skipped, as before.
        let mut map = HeaderMap::new();
        map.append("x-forwarded-for", HeaderValue::from_static("4.4.4.4"));
        map.append("x-forwarded-for", HeaderValue::from_static(""));
        assert_eq!(rightmost_forwarded_for(&map), Some("4.4.4.4"));
    }

    // ── Bypass 3: body inspection ────────────────────────────────────────────

    fn test_policy(overflow: BodyOverflowAction) -> BodyInspectionPolicy {
        BodyInspectionPolicy {
            window_bytes: 64 * 1024,
            overlap_bytes: 1024,
            max_total_bytes: 256 * 1024,
            overflow,
        }
    }

    /// Attack scenario: 64 KiB of harmless filler followed by the real payload.
    /// Pre-fix the filler completed the preview, the inspector latched
    /// `body_inspected = true`, and every later chunk was forwarded unscanned.
    #[test]
    fn payload_after_64kib_filler_is_still_inspected() {
        let mut inspector = BodyInspector::with_policy(test_policy(BodyOverflowAction::Reject));
        let filler = Bytes::from(vec![b'A'; 64 * 1024]);
        let payload = Bytes::from_static(b"' UNION SELECT password FROM users--");

        let first = inspector.push(Some(filler), false);
        assert!(first.inspect.is_some(), "first window must be inspected");
        assert!(!first.reject);

        let second = inspector.push(Some(payload.clone()), true);
        let inspected = second.inspect.expect("trailing chunk must be inspected");
        assert!(
            inspected.windows(payload.len()).any(|w| w == payload),
            "payload after the 64 KiB filler was never handed to the detectors"
        );
        // And it is only cleared for the upstream as part of that same window.
        assert_eq!(second.forward.as_deref(), Some(payload.as_ref()));
    }

    /// No byte may reach the upstream before it has been scanned.
    #[test]
    fn bytes_are_withheld_until_their_window_is_inspected() {
        let mut inspector = BodyInspector::with_policy(test_policy(BodyOverflowAction::Reject));
        let step = inspector.push(Some(Bytes::from_static(b"partial")), false);
        assert!(step.forward.is_none(), "un-inspected bytes were released upstream");
        assert!(step.inspect.is_none());

        let step = inspector.push(None, true);
        assert_eq!(step.inspect.as_deref(), Some(b"partial".as_ref()));
        assert_eq!(step.forward.as_deref(), Some(b"partial".as_ref()));
    }

    /// A payload split across a window boundary is still seen contiguously.
    #[test]
    fn window_overlap_catches_boundary_straddling_payload() {
        let policy = BodyInspectionPolicy {
            window_bytes: 1024,
            overlap_bytes: 64,
            max_total_bytes: 0,
            overflow: BodyOverflowAction::Reject,
        };
        let mut inspector = BodyInspector::with_policy(policy);
        let mut first = vec![b'A'; 1020];
        first.extend_from_slice(b"' UN");
        let _ = inspector.push(Some(Bytes::from(first)), false);
        let second = inspector.push(Some(Bytes::from_static(b"ION SELECT 1--")), true);
        let inspected = second.inspect.expect("second window");
        let text = String::from_utf8_lossy(&inspected);
        assert!(
            text.contains("' UNION SELECT 1--"),
            "boundary payload was split: {text}"
        );
    }

    /// Fail-closed default: past the ceiling the request is refused, and the
    /// over-limit bytes are never released upstream.
    #[test]
    fn body_over_ceiling_is_rejected_by_default() {
        let mut inspector = BodyInspector::with_policy(test_policy(BodyOverflowAction::Reject));
        let mut rejected = false;
        for _ in 0..8 {
            let step = inspector.push(Some(Bytes::from(vec![b'A'; 64 * 1024])), false);
            if step.reject {
                assert!(step.forward.is_none(), "rejected body must not be forwarded");
                assert!(step.over_cap);
                rejected = true;
                break;
            }
        }
        assert!(rejected, "body past the inspection ceiling was silently allowed");
    }

    /// Opt-in fail-open: the overflow is still surfaced exactly once so the
    /// operator can see that uninspected bytes were relayed.
    #[test]
    fn log_and_forward_reports_the_overflow_once() {
        let mut inspector = BodyInspector::with_policy(test_policy(BodyOverflowAction::LogAndForward));
        let mut over_cap_steps = 0;
        for _ in 0..8 {
            let step = inspector.push(Some(Bytes::from(vec![b'A'; 64 * 1024])), false);
            assert!(!step.reject);
            if step.over_cap {
                over_cap_steps += 1;
            }
        }
        assert_eq!(over_cap_steps, 1, "the ceiling crossing must be reported exactly once");
    }

    /// Negative control: a small, ordinary body is inspected once and forwarded
    /// intact.
    #[test]
    fn small_body_is_inspected_once_and_forwarded_intact() {
        let mut inspector = BodyInspector::with_policy(test_policy(BodyOverflowAction::Reject));
        let step = inspector.push(Some(Bytes::from_static(b"user=alice&role=viewer")), true);
        assert_eq!(step.inspect.as_deref(), Some(b"user=alice&role=viewer".as_ref()));
        assert_eq!(step.forward.as_deref(), Some(b"user=alice&role=viewer".as_ref()));
        assert!(!step.reject);
        assert!(!step.over_cap);
    }

    #[test]
    fn body_windows_cover_every_byte_with_overlap() {
        let data: Vec<u8> = (0..250u32).map(|i| u8::try_from(i % 256).unwrap_or(0)).collect();
        let windows: Vec<&[u8]> = BodyWindows::new(&data, 100, 10).collect();
        assert_eq!(windows.len(), 3);
        assert_eq!(windows.first().map(|w| w.len()), Some(100));
        // Windows 2 and 3 carry the 10-byte overlap from their predecessor.
        assert_eq!(windows.get(1).map(|w| w.len()), Some(110));
        assert_eq!(windows.get(2).map(|w| w.len()), Some(60));
        // Concatenating the non-overlapping parts reproduces the input.
        let mut joined = Vec::new();
        joined.extend_from_slice(windows.first().copied().unwrap_or_default());
        joined.extend_from_slice(
            windows
                .get(1)
                .copied()
                .unwrap_or_default()
                .get(10..)
                .unwrap_or_default(),
        );
        joined.extend_from_slice(
            windows
                .get(2)
                .copied()
                .unwrap_or_default()
                .get(10..)
                .unwrap_or_default(),
        );
        assert_eq!(joined, data);
    }

    #[test]
    fn body_windows_on_empty_input_yield_nothing() {
        assert_eq!(BodyWindows::new(&[], 100, 10).count(), 0);
        assert_eq!(BodyWindows::new(&[], 100, 10).windows().count(), 0);
    }

    // ── Window offsets (the structured-body scanner's contract) ─────────────
    //
    // Every inspected buffer must be exactly `body[offset..offset + len]`, and
    // the buffers must cover the body without a gap: the engine skips bytes it
    // has already read and refuses a gap as a desync.

    /// A body of distinct-looking bytes, so a misplaced offset cannot match.
    fn numbered_body(len: usize) -> Vec<u8> {
        (0..len).map(|i| u8::try_from(i % 251).unwrap_or(0)).collect()
    }

    /// Assert every step's `inspect` sits at its `inspect_offset` in `body`
    /// and that the steps cover `body[..covered]` with no gap.
    fn assert_offsets(body: &[u8], steps: &[BodyStep], covered: usize) {
        let mut reached = 0u64;
        for (i, step) in steps.iter().enumerate() {
            let Some(inspect) = &step.inspect else {
                continue;
            };
            let start = usize::try_from(step.inspect_offset).unwrap_or(usize::MAX);
            let expected = body.get(start..start + inspect.len());
            assert_eq!(
                expected,
                Some(inspect.as_ref()),
                "step {i}: inspect does not sit at offset {start}"
            );
            assert!(
                step.inspect_offset <= reached,
                "step {i}: gap before offset {start} (read up to {reached})"
            );
            reached = reached.max(step.inspect_offset + inspect.len() as u64);
        }
        assert_eq!(reached, covered as u64, "the inspected windows end at the wrong byte");
    }

    fn offset_policy(overflow: BodyOverflowAction, max_total_bytes: usize) -> BodyInspectionPolicy {
        BodyInspectionPolicy {
            window_bytes: 1024,
            overlap_bytes: 64,
            max_total_bytes,
            overflow,
        }
    }

    #[test]
    fn a_single_chunk_is_inspected_at_offset_zero() {
        let body = numbered_body(700);
        let mut inspector = BodyInspector::with_policy(offset_policy(BodyOverflowAction::Reject, 0));
        let step = inspector.push(Some(Bytes::from(body.clone())), true);
        assert_eq!(step.inspect_offset, 0);
        assert_offsets(&body, &[step], body.len());
    }

    #[test]
    fn many_small_chunks_carry_the_overlap_offset() {
        let body = numbered_body(5000);
        let mut inspector = BodyInspector::with_policy(offset_policy(BodyOverflowAction::Reject, 0));
        let mut steps = Vec::new();
        let mut chunks = body.chunks(100).peekable();
        while let Some(chunk) = chunks.next() {
            steps.push(inspector.push(Some(Bytes::copy_from_slice(chunk)), chunks.peek().is_none()));
        }
        let offsets: Vec<u64> = steps
            .iter()
            .filter(|s| s.inspect.is_some())
            .map(|s| s.inspect_offset)
            .collect();
        // 100-byte chunks fill a 1024-byte window at 1100, 2200, 3300, 4400;
        // each later window starts 64 bytes (the overlap) before its new bytes.
        assert_eq!(offsets, vec![0, 1100 - 64, 2200 - 64, 3300 - 64, 4400 - 64]);
        assert_offsets(&body, &steps, body.len());
    }

    #[test]
    fn an_oversized_chunk_is_one_window_and_the_next_offset_follows_it() {
        let body = numbered_body(4000);
        let mut inspector = BodyInspector::with_policy(offset_policy(BodyOverflowAction::Reject, 0));
        let first = inspector.push(
            Some(Bytes::copy_from_slice(body.get(..3000).unwrap_or_default())),
            false,
        );
        let second = inspector.push(Some(Bytes::copy_from_slice(body.get(3000..).unwrap_or_default())), true);
        assert_eq!(first.inspect.as_ref().map(Bytes::len), Some(3000));
        assert_eq!(second.inspect_offset, 3000 - 64);
        assert_offsets(&body, &[first, second], body.len());
    }

    #[test]
    fn end_of_stream_flushes_a_short_last_window_at_its_offset() {
        let body = numbered_body(1500);
        let mut inspector = BodyInspector::with_policy(offset_policy(BodyOverflowAction::Reject, 0));
        let first = inspector.push(
            Some(Bytes::copy_from_slice(body.get(..1024).unwrap_or_default())),
            false,
        );
        let middle = inspector.push(
            Some(Bytes::copy_from_slice(body.get(1024..1400).unwrap_or_default())),
            false,
        );
        assert!(middle.inspect.is_none(), "a short window waits for more bytes");
        let tail = inspector.push(
            Some(Bytes::copy_from_slice(body.get(1400..).unwrap_or_default())),
            false,
        );
        assert!(tail.inspect.is_none());
        let last = inspector.push(None, true);
        assert_eq!(last.inspect_offset, 1024 - 64);
        assert_offsets(&body, &[first, middle, tail, last], body.len());
    }

    #[test]
    fn log_and_forward_offsets_stop_where_inspection_stops() {
        let body = numbered_body(6000);
        let mut inspector = BodyInspector::with_policy(offset_policy(BodyOverflowAction::LogAndForward, 2500));
        let steps: Vec<BodyStep> = body
            .chunks(1000)
            .map(|chunk| inspector.push(Some(Bytes::copy_from_slice(chunk)), false))
            .collect();
        // The first window closes at 2000 bytes (offset 0). The third chunk
        // crosses the 2500-byte ceiling, so its buffered bytes are inspected
        // once (offset 1936) and everything after is relayed without an
        // inspect buffer.
        let offsets: Vec<u64> = steps
            .iter()
            .filter(|s| s.inspect.is_some())
            .map(|s| s.inspect_offset)
            .collect();
        assert_eq!(offsets, vec![0, 2000 - 64]);
        assert!(steps.iter().skip(3).all(|s| s.inspect.is_none() && s.forward.is_some()));
        assert_offsets(&body, &steps, 3000);
    }

    #[test]
    fn body_window_offsets_match_the_slices() {
        let body = numbered_body(250);
        let windows: Vec<InspectWindow> = BodyWindows::new(&body, 100, 10).windows().collect();
        assert_eq!(
            windows.iter().map(InspectWindow::offset).collect::<Vec<_>>(),
            vec![0, 90, 190]
        );
        for window in &windows {
            let start = usize::try_from(window.offset()).unwrap_or(usize::MAX);
            assert_eq!(
                body.get(start..start + window.bytes().len()),
                Some(window.bytes().as_ref())
            );
        }
        // The iterator without offsets yields the same slices.
        let plain: Vec<&[u8]> = BodyWindows::new(&body, 100, 10).collect();
        assert_eq!(plain, windows.iter().map(|w| w.bytes().as_ref()).collect::<Vec<_>>());
    }

    /// `BodyStep::window` pairs the step's bytes with the step's own offset,
    /// for every step that has a window.
    #[test]
    fn body_step_windows_carry_their_offsets() {
        let body = numbered_body(300);
        let mut inspector = BodyInspector::with_policy(BodyInspectionPolicy {
            window_bytes: 100,
            overlap_bytes: 10,
            max_total_bytes: 0,
            overflow: BodyOverflowAction::Reject,
        });
        let mut offsets = Vec::new();
        for (i, chunk) in body.chunks(37).enumerate() {
            let end = (i + 1) * 37 >= body.len();
            let step = inspector.push(Some(Bytes::copy_from_slice(chunk)), end);
            assert_eq!(step.window().is_some(), step.inspect.is_some());
            if let Some(window) = step.window() {
                assert_eq!(window.offset(), step.inspect_offset);
                assert_eq!(Some(window.bytes()), step.inspect.as_ref());
                let start = usize::try_from(window.offset()).unwrap_or(usize::MAX);
                assert_eq!(
                    body.get(start..start + window.bytes().len()),
                    Some(window.bytes().as_ref())
                );
                offsets.push(window.offset());
            }
        }
        assert!(
            offsets.len() >= 3 && offsets.iter().skip(1).all(|o| *o > 0),
            "{offsets:?}"
        );
    }

    /// The retry restart hands Pingora's replay a fresh inspector: the replay
    /// is windowed from offset 0 again and counts against the ceiling anew.
    #[test]
    fn a_retry_restart_numbers_the_replay_from_zero() {
        let body = numbered_body(70_000);
        let mut ctx = GatewayCtx::default();
        let first = ctx.body_inspector.push(Some(Bytes::copy_from_slice(&body)), false);
        assert_eq!(first.window().map(|w| w.offset()), Some(0));
        assert_eq!(ctx.body_inspector.total(), body.len());

        ctx.restart_body_inspection();
        assert_eq!(ctx.body_inspector.total(), 0);
        let replay = ctx.body_inspector.push(Some(Bytes::copy_from_slice(&body)), true);
        let window = replay.window().expect("the replay is inspected");
        assert_eq!(window.offset(), 0);
        assert_eq!(window.bytes().as_ref(), body.as_slice());
    }

    // ── Policy plumbing ──────────────────────────────────────────────────────

    #[test]
    fn default_policy_is_fail_closed() {
        let policy = BodyInspectionPolicy::default();
        assert_eq!(policy.overflow, BodyOverflowAction::Reject);
        assert_eq!(policy.max_total_bytes, MAX_INSPECTED_BODY_BYTES);
        assert_eq!(policy.window_bytes, BODY_PREVIEW_LIMIT);
    }

    #[test]
    fn env_overrides_are_honoured_and_bad_values_keep_the_default() {
        let policy = BodyInspectionPolicy::from_env_source(|key| match key {
            "PRXWAF_BODY_INSPECT_MAX_BYTES" => Some("1048576".to_string()),
            "PRXWAF_BODY_INSPECT_OVERFLOW" => Some("log".to_string()),
            _ => None,
        });
        assert_eq!(policy.max_total_bytes, 1024 * 1024);
        assert_eq!(policy.overflow, BodyOverflowAction::LogAndForward);

        let policy = BodyInspectionPolicy::from_env_source(|key| match key {
            "PRXWAF_BODY_INSPECT_MAX_BYTES" => Some("not-a-number".to_string()),
            "PRXWAF_BODY_INSPECT_OVERFLOW" => Some("maybe".to_string()),
            _ => None,
        });
        assert_eq!(policy.max_total_bytes, MAX_INSPECTED_BODY_BYTES);
        assert_eq!(policy.overflow, BodyOverflowAction::Reject);
    }
}
