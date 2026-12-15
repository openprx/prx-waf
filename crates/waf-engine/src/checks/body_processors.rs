//! The `ModSecurity` request body processors the CRS rule set is written
//! against, plus the two structural guards Lane 2 shares with them.
//!
//! # Why a body *processor* and not "the body"
//!
//! Every CRS rule names request *variables*, and which variables a body
//! populates is decided up front by the body processor `ModSecurity` selected
//! for that request's `Content-Type`:
//!
//! | processor    | selected by                                    | populates |
//! |--------------|------------------------------------------------|-----------|
//! | `URLENCODED` | `application/x-www-form-urlencoded`            | `ARGS_POST` |
//! | `MULTIPART`  | `multipart/form-data`                          | `ARGS_POST` (non-file parts), `FILES*` |
//! | `JSON`       | `modsecurity.conf` rule 200001 — `^application/json` | `ARGS_POST` (one per leaf) |
//! | `XML`        | `modsecurity.conf` rule 200000 — the `text/xml`, `application/xml` and `application/soap+xml` family | `XML:` selectors |
//! | none         | anything else, via CRS-901340 `ctl:forceRequestBodyVariable=On` | `REQUEST_BODY` |
//!
//! The reference configuration the CRS regression corpus is scored against
//! (`owasp/modsecurity-crs` — `tests/docker-compose.yml`) ships rules 200000 and
//! 200001, so "CRS detects a payload in a JSON body" means "the JSON processor
//! put that payload in `ARGS`", **not** "a rule read the raw body". A WAF that
//! hands the whole body to the `XML:/*` rules instead is not approximating
//! upstream, it is scanning a surface upstream never offered them — see
//! [`super::owasp`] for what that mis-mapping cost.
//!
//! # Routing is wider than upstream's, on purpose
//!
//! Upstream's JSON processor only ever sees `application/json`. Origins are not
//! that strict: Spring reads `application/*+json`, Go handlers decode `r.Body`
//! whatever the header says, and Flask's `get_json(force=True)` ignores it. A
//! body CRS cannot see as JSON while the origin reads it as JSON is a bypass,
//! so [`StructuredBodyScanner`] sends three groups to the JSON scanner:
//!
//! * **routed**: `application/json…`, `text/json` and `application/*+json`,
//!   except an envelope stream of the streaming RPC types
//!   `application/connect+json`, `application/grpc+json` and
//!   `application/grpc-web+json` (no `charset`, a flag byte `00` or `01`
//!   first), which is sniffed, a root string opening it too;
//! * **sniffed**: every other type no processor claims — `text/plain`, a
//!   missing type, `application/octet-stream`, and an urlencoded body (which
//!   then gets both processors) — when its first significant byte is `{` or
//!   `[`. Whitespace (NUL bytes and Unicode whitespace included), a BOM,
//!   comments and the XSSI prefixes `)]}'`, `)]}',`, `for(;;);` and
//!   `while(1);` may come first, as lenient parsers allow;
//! * **sniffed under an XML type**: a body upstream rule 200000 routes to XML
//!   whose first significant byte is `{` or `[` is read as sniffed JSON.
//!
//! XML keeps upstream rule 200000 otherwise, and an unclaimed body whose first
//! significant byte is `<` is sniffed as XML, except under `text/html` and
//! `application/xhtml+xml`.
//!
//! # Encodings
//!
//! A UTF-16 or UTF-32 byte-order mark, or the RFC 4627 zero-byte pattern of
//! the first four bytes (the one Python's `json.loads` applies), makes the
//! scanner transcode the body to UTF-8 as it streams: a code unit or
//! surrogate pair cut by a window end is carried into the next window, and an
//! invalid sequence becomes U+FFFD. A routed body's `charset` parameter must
//! be on an allowlist and agree with the bytes — for JSON `utf-8`,
//! `us-ascii` and the UTF-16 / UTF-32 names, for XML `utf-8`, `us-ascii`,
//! `iso-8859-1` (transcoded) and the UTF-16 names, the same list applying to
//! the XML declaration's `encoding`. Anything else is reported
//! ([`UninspectableReason::Charset`], [`UninspectableReason::XmlEncoding`]).
//!
//! The zero-byte pattern alone is a guess: read as UTF-8 by an origin that
//! skips NULs (Json.NET between tokens), the same bytes can be another
//! document. A routed JSON body is therefore transcoded on it only when its
//! `charset` names UTF-16 or UTF-32, and reported as `charset` otherwise; a
//! sniffed body, read by its bytes alone, is transcoded. Either way the UTF-8
//! reading with the NULs removed is also read, by a second JSON scanner under
//! the sniffing rule, and inspected only when it opens a JSON document.
//!
//! # Streaming, not a size cap
//!
//! The gateway hands the engine one inspection window at a time (64 KiB plus a
//! 4 KiB overlap) and forwards each clean window before reading the next. A
//! processor that only sees one window, or that gives up above a size, leaves
//! every byte past that point uninspected, and body size is chosen by the
//! attacker. [`StructuredBodyScanner`] therefore keeps its lexer state in the
//! per-request [`super::ContentInspectionState`] and carries it from window to
//! window, so a JSON or XML body is inspected to the gateway's own ceiling
//! with constant memory per request. Each window yields the members whose
//! bytes arrived in it. An open JSON value is flushed at every window end, so
//! nothing in a JSON body waits for the end of the body to be inspected; an
//! XML construct still incomplete when the body ends is never inspected, which
//! is harmless because origins reject an unterminated construct. A
//! `multipart/*` body with a declared boundary is carried the same way, by
//! [`MultipartScanner`].
//!
//! The JSON dialect is a lenient superset of what mainstream origins accept
//! (BOM, `NaN`, lone surrogates, comments, trailing commas, single quotes,
//! unquoted keys, trailing values, JSON5 escapes). The text of every comment
//! is inspected as a value, so a parser that ends a comment somewhere else
//! cannot hide a member in it. Where even that dialect cannot place a byte,
//! the scanner records why and, from that byte on, hands CRS the rest of the
//! body as text, JSON-unescaped once and fragmented like a long value, besides
//! every quoted literal: a construct the scanner misreads cannot hide a member
//! from it. Whether a body routed by its `Content-Type` that hit such a
//! condition is then refused is the engine's decision
//! (`content_security.uninspectable_body`); this module only reports it.
//! Sniffed bodies are never reported.
//!
//! XML attribute values, namespace declarations included, reach the `XML:/*`
//! value as well as `XML://@*`, unlike upstream: only a few CRS rules read the
//! attribute collection. A DOCTYPE that declares an entity or an attribute
//! list, or names an external subset, is reported for a routed body, and the
//! literal values of those declarations (entity values, attribute defaults)
//! are inspected as text. Markup the XML scanner cannot parse or carry (a
//! syntax error, or a start tag or DOCTYPE over the carry cap) is inspected as
//! text up to its `>` instead of being skipped.
//!
//! # Bounds
//!
//! Every entry point here is total: malformed input is a shorter or
//! anonymous answer, never an error or a panic, and every buffer the scanner
//! keeps between windows is bounded by a constant below.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::mem;

use quick_xml::errors::{Error as XmlError, IllFormedError, SyntaxError};
use quick_xml::events::attributes::Attribute;
use quick_xml::events::{BytesRef, BytesStart, Event};
use quick_xml::reader::Reader;
use waf_common::metrics::{self, BudgetEvent};

use super::multipart::{self, Boundary, MultipartScanner, MultipartWindow};

/// Pre-parse structural nesting guard for Lane 2's recursive parsers
/// (`content_security::struct_extract`). A body whose bracket / paren nesting
/// exceeds this is declined there **before** any recursive parser runs, so a
/// pathologically nested payload can never drive parser recursion into a
/// worker-stack overflow. The CRS scanner below has no recursion and tracks
/// [`JSON_MAX_DEPTH`] levels instead.
pub const MAX_PARSE_INPUT_DEPTH: usize = 64;

/// Nested JSON containers tracked exactly. `ModSecurity`'s recommended
/// configuration uses the same JSON depth limit; legitimate documents stay
/// far below it. Deeper than this, a routed body is reported as
/// [`UninspectableReason::JsonDepth`] and a sniffed one falls back to literal
/// extraction; both keep scanning, so a sibling after a deep decoy is still
/// seen.
const JSON_MAX_DEPTH: usize = 512;

/// Named `ARGS_POST` members one window may contribute. The rest of that
/// window's leaves are folded into one anonymous member, as `MAX_FORM_ARGS`
/// does for urlencoded bodies: their values still reach `ARGS`, their names
/// no longer reach `ARGS_NAMES`.
const MAX_JSON_ARGS: usize = 512;

/// What joins the entries of a fold member (JSON leaves and XML attribute
/// values). A space, never `&`, `;`, `|` or a line break: the CRS command
/// injection rules (CRS-932370 and CRS-932380) read any of those followed by a
/// command name as a chained command, so `&url=` would turn an ordinary
/// `url` key into a match. The fold must add no syntax of its own.
pub(super) const FOLD_SEPARATOR: &str = " ";

/// Name bytes the named members of one window may carry before the rest of
/// the window is folded.
const JSON_NAME_BYTES_PER_WINDOW: usize = 64 * 1024;

/// Longest member name. A longer path is shortened from the left at a segment
/// boundary, so the leaf's own key always stays whole.
const JSON_NAME_MAX_BYTES: usize = 1024;

/// Bytes of one key that become part of a member name. A longer key is also
/// emitted in full as a value, so a payload in a long key still reaches the
/// `ARGS` rules.
const JSON_KEY_NAME_BYTES: usize = 256;

/// An open value (or long key) is emitted as a fragment once it reaches this
/// size, and at every window end.
pub(super) const FRAGMENT_BYTES: usize = 64 * 1024;

/// Decoded bytes a fragment shares with the next one, so any substring up to
/// this long lies wholly inside one fragment — the guarantee the gateway's
/// window overlap gives raw bytes.
pub(super) const FRAGMENT_OVERLAP_BYTES: usize = 4 * 1024;

/// Longest incomplete XML construct carried into the next window. A CDATA
/// section or comment never needs a carry (both stream); a start tag, PI, XML
/// declaration or DOCTYPE longer than this is reported as
/// [`UninspectableReason::XmlMarkupBytes`]; one still incomplete at this size
/// is inspected as text up to its `>` rather than parsed.
const XML_CARRY_MAX_BYTES: usize = 64 * 1024;

/// `XML://@*` members per window; the rest are folded into one member.
const MAX_XML_ATTRS: usize = 512;

/// Bytes of the previous window's `XML:/*` text replayed ahead of this
/// window's, so a payload straddling a window boundary is seen contiguously.
const XML_TEXT_OVERLAP_BYTES: usize = 4 * 1024;

/// Longest reference name decoded in an entity or attribute literal, leading
/// zeros of a numeric reference not counted. The longest valid one is
/// `#x10FFFF` (8 bytes) or `#1114111` (8 bytes); a longer name stays as
/// written. The cap is what keeps decoding linear: without it, each `&` of a
/// literal full of them searched the rest of the literal for a `;`.
const REFERENCE_NAME_MAX_BYTES: usize = 32;

/// UTF-8 byte-order mark.
const UTF8_BOM: &[u8] = &[0xEF, 0xBB, 0xBF];

/// What a lone surrogate, an unfinished escape or an invalid byte decodes to.
const REPLACEMENT: &str = "\u{FFFD}";

/// `true` when `ModSecurity` would have selected the **XML** body processor.
///
/// The predicate is upstream's `modsecurity.conf` rule 200000 verbatim —
/// `(?:application(?:/soap\+|/)|text/)xml`, matched on the lowercased header,
/// unanchored. That spelling admits `text/xml`, `application/xml` and
/// `application/soap+xml` and, deliberately, nothing else: `application/xhtml+xml`
/// and `application/atom+xml` do **not** activate the XML processor upstream, so
/// a rule reading `XML:/*` sees nothing for them here either.
///
/// Routing departs from the rule for `multipart/` media types only (B61):
/// [`classify`] reads those as multipart whatever the parameters name, and
/// for one that meets this predicate the scanner's XML mirror keeps the XML
/// reading this route gave it.
pub fn is_xml_content_type(content_type: Option<&str>) -> bool {
    let Some(raw) = content_type else {
        return false;
    };
    let lower = raw.to_ascii_lowercase();
    ["application/soap+xml", "application/xml", "text/xml"]
        .iter()
        .any(|needle| lower.contains(needle))
}

/// Which structured processor a body goes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BodyRoute {
    /// No structured processor: multipart and urlencoded keep their own, and
    /// anything else is left to `REQUEST_BODY`.
    #[default]
    None,
    /// The JSON scanner. `sniffed` is `false` when the `Content-Type` routed
    /// it and `true` when the body's first byte did; only routed bodies are
    /// ever reported as uninspectable.
    Json { sniffed: bool },
    /// The XML scanner (upstream rule 200000).
    Xml,
}

impl BodyRoute {
    /// The `route` field of the structured-body log lines.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Json { .. } => "json",
            Self::Xml => "xml",
        }
    }
}

/// Why a routed structured body could not be fully inspected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UninspectableReason {
    /// A byte the lenient JSON dialect cannot place inside the first
    /// top-level value.
    JsonSyntax,
    /// More than [`JSON_MAX_DEPTH`] nested containers.
    JsonDepth,
    /// The `charset` parameter is not on the route's allowlist, is given
    /// twice, or names UTF-16 / UTF-32 for a body whose bytes are not.
    Charset,
    /// A quick-xml error other than an incomplete construct at a window end.
    XmlSyntax,
    /// One start tag, PI, XML declaration or DOCTYPE over
    /// [`XML_CARRY_MAX_BYTES`].
    XmlMarkupBytes,
    /// A UTF-32 or EBCDIC document, or an XML declaration whose `encoding`
    /// is not on the allowlist or disagrees with the bytes.
    XmlEncoding,
    /// A DOCTYPE that declares an entity (general or parameter) or an
    /// attribute list, or names an external subset.
    XmlEntity,
    /// The caller skipped bytes between two windows.
    WindowDesync,
}

impl UninspectableReason {
    /// The `limit` label and log `reason` field for this condition.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::JsonSyntax => "json_syntax",
            Self::JsonDepth => "json_depth",
            Self::Charset => "charset",
            Self::XmlSyntax => "xml_syntax",
            Self::XmlMarkupBytes => "xml_markup_bytes",
            Self::XmlEncoding => "xml_encoding",
            Self::XmlEntity => "xml_entity",
            Self::WindowDesync => "window_desync",
        }
    }
}

/// The first uninspectable condition of a routed body and where it occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Uninspectable {
    pub reason: UninspectableReason,
    /// Absolute byte offset in the request body.
    pub offset: u64,
}

/// What a scanner noticed since the engine last asked. Each flag is raised at
/// most once per request, so a counter fed from these counts requests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StructuredSignals {
    /// The first uninspectable condition of a routed body, when it was just
    /// recorded.
    pub uninspectable: Option<UninspectableReason>,
    /// A routed JSON body used a dialect deviation from RFC 8259 — a
    /// differential-probing signal, not a decision.
    pub tolerated: bool,
    /// A sniffed body hit an error or the depth cap and fell back to literal
    /// extraction.
    pub sniffed_fallback: bool,
}

/// One window's worth of structured members, handed to CRS for that window.
#[derive(Debug, Default)]
pub struct StructuredWindow {
    pub route: BodyRoute,
    /// `ARGS_POST` members from the JSON scanner, and the anonymous members
    /// of a body transcoded on its zero bytes alone (its UTF-8 reading, see
    /// [`StructuredBodyScanner`]); empty otherwise.
    pub args: Vec<(String, String)>,
    /// `XML:/*` and `XML://@*` from the XML scanner; `None` for other routes.
    pub xml: Option<XmlBody>,
    /// Everything CRS reads of a `multipart/*` body; `None` for other bodies.
    pub multipart: Option<MultipartWindow>,
    /// Lane 1's view of this window's members (B53 D8): `name=value`
    /// entries joined by `&`, the urlencoded-form shape Lane 1 already reads,
    /// with values decoded once and never percent-encoded, and every member
    /// rendered (no count cap, no fold). `None` unless it was requested for
    /// this window (see [`StructuredBodyScanner::request_lane1_members`]) and
    /// the window brought a member.
    ///
    /// - A JSON leaf is named by its own key, at most
    ///   [`JSON_KEY_NAME_BYTES`]; an array element, a comment, literal
    ///   extraction text, the zero-byte UTF-8 reading and the text of a key
    ///   longer than that are anonymous (`=value`).
    /// - An XML text run between two tags is named by the local name of the
    ///   tag before it; a whitespace-only run is skipped, and CDATA, comments
    ///   and processing instructions do not split a run. Each attribute is
    ///   `local-name=value`. References are decoded as for `XML:/*`.
    /// - A multipart field is its [`MultipartWindow::args`] member,
    ///   `name=value` (B58): fragments of a long value, the fold entry and
    ///   the raw members after a strict error included. File payloads are
    ///   not members and are never rendered.
    ///
    /// Every name is read from the window's own bytes just before its value
    /// (a key, a tag), and an open value or run is flushed at the window end
    /// with the same 4 KiB overlap as a fragment, so the rendering stays
    /// within about 1.5 times the window plus that overlap.
    pub lane1_members: Option<String>,
    /// Bytes of text the window's readings other than its own bytes produced
    /// (B61): the UTF-8 text of a UTF-16 or UTF-32 body, the NUL-stripped
    /// bytes its mirror reads, and a multipart window's
    /// [`MultipartWindow::reading_bytes`]. The CRS body budget counts it
    /// with the window's bytes (`docs/dos-budget.md` §2.3).
    pub reading_bytes: u64,
    /// The body has no `Content-Type` and its request is classed `text`
    /// (not opaque, no JSON or XML document opened): the CRS reads the
    /// window as one anonymous `ARGS_POST` member besides `REQUEST_BODY`.
    /// Set by the engine once the window is classed; the scanner leaves it
    /// `false`.
    pub undeclared_text: bool,
    /// The body went to the XML scanner by its `Content-Type` (upstream
    /// rule 200000), not by sniffing, it has no second reading, and no byte
    /// of it so far met an uninspectable condition. Upstream leaves
    /// `REQUEST_BODY` empty for such a body; the CRS rules that also read
    /// `XML:/*` let their whole-body surface stand aside for it, so element
    /// and attribute *names* are not read as values (B04).
    pub xml_parsed: bool,
}

/// Append one `name=value` entry to a Lane 1 rendering (B53 D8). A member
/// with neither a name nor a value adds nothing.
fn push_lane1_entry(out: &mut String, name: &str, value: &str) {
    if name.is_empty() && value.is_empty() {
        return;
    }
    if !out.is_empty() {
        out.push('&');
    }
    out.push_str(name);
    out.push('=');
    out.push_str(value);
}

/// What `ModSecurity`'s XML body processor exposes to the two `XPath` selectors
/// CRS actually uses.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct XmlBody {
    /// `XML:/*` — the *string value* of the document element, i.e. every
    /// descendant text and CDATA node concatenated in document order.
    ///
    /// One value, because `/*` selects one node and `libxml2`'s
    /// `xmlNodeGetContent` — which is what `ModSecurity`'s `var_xml_generate`
    /// calls on it — flattens that node's whole subtree into a single string.
    /// Element *names* are not part of a node's string value and are
    /// therefore absent, which is the difference between this surface and the
    /// raw body.
    ///
    /// Three additions depart from upstream on purpose. The window's
    /// attribute values, namespace declarations included, follow its text,
    /// separated by spaces, because the injection rules read this surface and
    /// not `XML://@*`. The literal values of entities and attribute defaults
    /// a DOCTYPE declares are included where the DOCTYPE is, because the
    /// parsers that expand and apply them deliver that text. Markup the
    /// scanner skips (a syntax error, a construct over the carry cap) is
    /// included as text, references decoded.
    ///
    /// In the body phase this is one window's text, preceded by the last
    /// [`XML_TEXT_OVERLAP_BYTES`] of the text before it (attribute values are
    /// not part of that overlap).
    pub text: String,
    /// `XML://@*` — every attribute value in the document, one collection
    /// member each.
    pub attrs: Vec<String>,
}

// ─── Routing ──────────────────────────────────────────────────────────────────

/// How the `Content-Type` (and for envelope types the first byte) classifies a body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum ContentClass {
    /// Routed to the JSON scanner by the header.
    Json,
    /// Routed to the XML scanner by the header, unless the body opens a JSON
    /// document.
    Xml,
    /// No processor claims the type: JSON if the first significant byte opens
    /// a document, and, when `xml` is set, XML if it is `<`.
    Sniff { xml: bool },
    /// An envelope stream of a streaming RPC type (see
    /// [`is_envelope_stream`]): sniffed as JSON, where a root string opens
    /// the document too, as Json.NET reads `\0"…"`.
    EnvelopeStream,
    /// `multipart/*`, whatever the parameters name: the multipart scanner,
    /// never the JSON or XML route (XML only through the XML mirror).
    Multipart,
    /// Not classified yet.
    #[default]
    Other,
}

/// The media type of a `Content-Type`: the value before the first `;`,
/// trimmed of ASCII whitespace and lowercased.
pub fn media_type(raw: &str) -> String {
    raw.split_once(';')
        .map_or(raw, |(media, _)| media)
        .trim_matches(|c: char| c.is_ascii_whitespace())
        .to_ascii_lowercase()
}

/// Classify a body by its `Content-Type`, and under the streaming RPC types
/// also by its `charset` and first byte. This is the one place the routing
/// predicates live, so widening or narrowing a route is a one-line change.
/// An absent or empty header is "missing".
///
/// A `multipart/` media type is `Multipart` before rule 200000's predicate
/// ([`is_xml_content_type`]) is tested: the one departure from that rule.
fn classify(content_type: Option<&str>, charset: &Charset, first: &[u8]) -> ContentClass {
    let Some(raw) = content_type else {
        return ContentClass::Sniff { xml: true };
    };
    let media = media_type(raw);
    if media.is_empty() {
        return ContentClass::Sniff { xml: true };
    }
    if is_json_envelope(&media) && is_envelope_stream(charset, first) {
        return ContentClass::EnvelopeStream;
    }
    // The `^application/json` prefix is upstream rule 200001's, kept so that
    // `application/json-seq` and friends keep their routing. Checked before
    // XML because rule 200001 runs after 200000 upstream and the last
    // `ctl:requestBodyProcessor` wins.
    if media.starts_with("application/json")
        || media == "text/json"
        || (media.starts_with("application/") && media.ends_with("+json"))
    {
        return ContentClass::Json;
    }
    // A `multipart/` media type is read as multipart whatever its parameters
    // name, before rule 200000's predicate, which matches anywhere in the
    // header: a `type`, `start-info` or boundary that spells an XML type
    // would otherwise route a form to the XML scanner, while the origins,
    // the charset floor and the CRS phase read the media type and parse the
    // body as multipart. Only the multipart scanner reads its fields in
    // their `charset` or mark, and only its envelope carries the parse
    // across windows. The XML mirror keeps the XML route's reading for such
    // a header (see `StructuredBodyScanner::xml_mirror`).
    if media.starts_with("multipart/") {
        return ContentClass::Multipart;
    }
    if is_xml_content_type(content_type) {
        return ContentClass::Xml;
    }
    // An HTML document is not read as XML: its markup is not data.
    ContentClass::Sniff {
        xml: !matches!(media.as_str(), "text/html" | "application/xhtml+xml"),
    }
}

/// Whether the `Content-Type` alone routes a body to the JSON or XML scanner
/// (B58's header-phase class: such a body is `parsed` before a byte of it
/// arrives).
pub fn routed_by_type(content_type: Option<&str>) -> bool {
    matches!(
        classify(content_type, &charset(content_type), &[]),
        ContentClass::Json | ContentClass::Xml
    )
}

/// Whether the structured-body scanner transcodes a body of `content_type`
/// whose `charset` parameter is `charset` from UTF-16 or UTF-32: a body the
/// media type routes to the JSON scanner in one of the six UTF-16 and
/// UTF-32 names, or to the XML scanner in one of the three UTF-16 names
/// (CRS-920480, B59). Any other body in those charsets is read as bytes.
///
/// Only the media type is classified, without the parameters: upstream's
/// XML predicate is unanchored, and a parameter (a multipart boundary may
/// hold `/`) must not route a form to the XML scanner for this allowance.
pub fn transcodes_charset(content_type: Option<&str>, charset: &str) -> bool {
    let Some(media) = content_type.map(media_type) else {
        return false;
    };
    let name = charset.to_ascii_lowercase();
    let declared = match classify(Some(&media), &Charset::One(name.clone()), &[]) {
        ContentClass::Json => json_charset(&name),
        ContentClass::Xml => xml_charset(&name),
        _ => None,
    };
    matches!(declared, Some(Declared::Utf16 | Declared::Utf32))
}

/// Streaming RPC types (Connect, gRPC and gRPC-Web with JSON messages). A
/// request stream frames each message with a 5-byte envelope: a flag byte
/// and a big-endian length. Routed as JSON, every such stream would be
/// refused, so an envelope stream is sniffed instead, until a reader that
/// understands the envelope exists (residual R11). Any other body under
/// these types is routed JSON: Spring and ASP.NET Core read
/// `application/*+json` as JSON, in the `charset` it declares.
fn is_json_envelope(media: &str) -> bool {
    matches!(
        media,
        "application/connect+json" | "application/grpc+json" | "application/grpc-web+json"
    )
}

/// An envelope stream: sent without a `charset`, as Connect and gRPC clients
/// send it, and starting with a request flag byte (`00`, or `01` for a
/// compressed message).
const fn is_envelope_stream(charset: &Charset, first: &[u8]) -> bool {
    matches!(charset, Charset::Absent) && matches!(first.first(), Some(0 | 1))
}

/// What a `Content-Type` says about the body's character set. Also read for
/// a multipart part's `Content-Type` by [`super::multipart::MultipartScanner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Charset {
    Absent,
    /// One `charset` parameter, unquoted, trimmed and lowercased.
    One(String),
    /// More than one `charset` parameter: a parser that takes the first and
    /// one that takes the last read two different bodies.
    Ambiguous,
}

/// The `charset` parameter of a `Content-Type`, read with the RFC 9110
/// parameter grammar: a `;` inside a quoted-string is data, and the name is
/// matched case-insensitively.
pub(super) fn charset(content_type: Option<&str>) -> Charset {
    let mut names = charset_names(content_type).into_iter();
    match (names.next(), names.next()) {
        (None, _) => Charset::Absent,
        (Some(name), None) => Charset::One(name),
        (Some(_), Some(_)) => Charset::Ambiguous,
    }
}

/// Every `charset` parameter of a `Content-Type`, in order, unquoted,
/// trimmed and lowercased, read as [`charset`] reads them.
fn charset_names(content_type: Option<&str>) -> Vec<String> {
    let Some((_, params)) = content_type.and_then(|raw| raw.split_once(';')) else {
        return Vec::new();
    };
    split_params(params)
        .into_iter()
        .filter_map(|param| param.split_once('='))
        .filter(|(name, _)| name.trim().eq_ignore_ascii_case("charset"))
        .map(|(_, value)| unquote(value.trim()).trim().to_ascii_lowercase())
        .collect()
}

/// Split a parameter list at every `;` outside a quoted-string.
fn split_params(params: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut quoted = false;
    let mut escaped = false;
    for (i, c) in params.char_indices() {
        if escaped {
            escaped = false;
        } else if quoted && c == '\\' {
            escaped = true;
        } else if c == '"' {
            quoted = !quoted;
        } else if c == ';' && !quoted {
            out.push(params.get(start..i).unwrap_or_default());
            start = i + 1;
        }
    }
    out.push(params.get(start..).unwrap_or_default());
    out
}

/// A parameter value without its quotes and quoted-pair backslashes.
fn unquote(value: &str) -> Cow<'_, str> {
    let Some(inner) = value.strip_prefix('"').and_then(|rest| rest.strip_suffix('"')) else {
        return Cow::Borrowed(value);
    };
    let mut out = String::with_capacity(inner.len());
    let mut escaped = false;
    for c in inner.chars() {
        if c == '\\' && !escaped {
            escaped = true;
            continue;
        }
        escaped = false;
        out.push(c);
    }
    Cow::Owned(out)
}

// ─── The charset declaration ──────────────────────────────────────────────────

/// What a `Content-Type` value declares about the charset of the text it
/// types: the one rule whole bodies ([`TextEncoding::of_body`]), the
/// multipart request and its field parts
/// ([`super::multipart::MultipartScanner`]) and the engine's charset floor
/// share ([`declaration`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Declaration {
    /// No `charset` parameter, or an empty one: origins read the bytes in
    /// their default, ASCII-compatible, or sniff the same mark and pattern.
    Undeclared,
    /// A `charset` on the ASCII-compatible allowlist, spelled exactly as
    /// listed ([`super::multipart::ascii_compatible`]).
    Bytes,
    /// A UTF-16 or UTF-32 `charset` ([`WideCharset::named`]).
    Wide(WideCharset),
    /// A `charset` the WAF cannot read as every origin may.
    Refused(DeclarationFault),
}

/// Why a declaration is [`Declaration::Refused`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeclarationFault {
    /// A byte outside the printable ASCII range other than HTAB.
    NotPrintable,
    /// The word `charset` appears more or fewer times than the parameters
    /// the RFC 9110 reader names `charset`.
    Mentions,
    /// Two or more `charset` parameters.
    Several,
    /// A `charset` parameter with no media type before it.
    NoMediaType,
    /// A backslash in the parameter's value.
    Escaped,
    /// A name on neither table.
    Unknown,
}

impl DeclarationFault {
    /// The label a refusal is logged and reported under.
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::NotPrintable => "not_printable",
            Self::Mentions => "mentions",
            Self::Several => "several",
            Self::NoMediaType => "no_media_type",
            Self::Escaped => "escaped",
            Self::Unknown => "unknown",
        }
    }
}

/// The parameter name, compared ASCII case-insensitively.
const CHARSET_PARAM: &[u8] = b"charset";

/// What the `Content-Type` value `value` declares: a request's header value
/// as the gateway hands it over, or the value bytes of a part's header line.
/// The first matching rule decides:
///
/// 1. a byte outside `0x20..=0x7E` other than HTAB is refused: a reader that
///    folds case beyond ASCII reads `charſet` (U+017F) as `charset`, and no
///    client sends one;
/// 2. the word `charset`, in any case, appearing more or fewer times than
///    the RFC 9110 reader ([`charset_names`]) finds the parameter is
///    refused: RFC 2231 `charset*` (Django), a `charset` inside a quoted
///    string (Undertow, Jetty, Spring, commons-fileupload), the word in
///    another name or value;
/// 3. two `charset` parameters are refused: Spring and Python keep the last,
///    the others the first;
/// 4. a `charset` with nothing but whitespace before the first `;` is
///    refused: commons-fileupload reads the first token as a parameter;
/// 5. a backslash in the value, quoted or not, is refused: readers disagree
///    on quoted-pairs, and no client escapes a charset;
/// 6. no `charset`, or an empty one, is [`Declaration::Undeclared`]: the JDK,
///    `CPython`, `iconv-lite` and .NET reject an empty name and fall back to
///    their default;
/// 7. a name exactly on the ASCII-compatible allowlist is
///    [`Declaration::Bytes`], with no normalisation beyond ASCII lowercase,
///    since reading the bytes is the unsafe outcome;
/// 8. a name whose every byte is an ASCII letter or digit, `-`, `_` or `.`
///    and that is one of the UTF-16 and UTF-32 names on the table, matched
///    on its letters and digits ([`WideCharset::named`]), is
///    [`Declaration::Wide`]: the key drops only `-`, `_` and `.`, at which
///    no family ends a value, so every family that accepts the name reads
///    the name that the key names (I7);
/// 9. anything else is refused: a space, a tab or any other byte inside a
///    name (Jetty and Undertow end an unquoted value at a space and read
///    the name before it), UTF-7, EBCDIC, ISO-2022, HZ, Python text
///    transforms, `iconv-lite` `:dddd` year suffixes, comments, lists,
///    a quote on one side only, typos and any alias not yet in a table.
///
/// A name joins the ASCII-compatible allowlist only if its bytes are
/// letters, digits, `-`, `_`, `.` or `:`, and every prefix that ends just
/// before a `:` is ASCII-compatible or unknown to every family (Python's
/// `multipart` and Werkzeug end a value at `:` and read that prefix); a
/// name joins the wide table only if its bytes are letters, digits, `-`,
/// `_` or `.`.
///
/// The value is unquoted once: a double-quoted value per RFC 9110, a
/// single-quoted one the same way, as CRS-920480 reads both. An origin that
/// keeps the single quotes sees an unknown name and falls back to its
/// ASCII-compatible default, which the raw copy covers, so unquoting only
/// adds a reading. No suffix is stripped and no parser's normalisation is
/// emulated: a name that is not on a table is refused rather than read the
/// way one origin reads it.
pub fn declaration(value: &[u8]) -> Declaration {
    if value.iter().any(|&b| b != b'\t' && !(0x20..=0x7E).contains(&b)) {
        return Declaration::Refused(DeclarationFault::NotPrintable);
    }
    let Ok(value) = std::str::from_utf8(value) else {
        return Declaration::Refused(DeclarationFault::NotPrintable);
    };
    let mentions = value
        .as_bytes()
        .windows(CHARSET_PARAM.len())
        .filter(|word| word.eq_ignore_ascii_case(CHARSET_PARAM))
        .count();
    let params = charset_params(value);
    if mentions != params.len() {
        return Declaration::Refused(DeclarationFault::Mentions);
    }
    let raw = match params.as_slice() {
        [] => return Declaration::Undeclared,
        [raw] => *raw,
        _ => return Declaration::Refused(DeclarationFault::Several),
    };
    if value.split(';').next().is_none_or(|media| media.trim().is_empty()) {
        return Declaration::Refused(DeclarationFault::NoMediaType);
    }
    if raw.contains('\\') {
        return Declaration::Refused(DeclarationFault::Escaped);
    }
    let raw = raw.trim();
    let name = raw
        .strip_prefix('\'')
        .and_then(|rest| rest.strip_suffix('\''))
        .map_or_else(|| unquote(raw), Cow::Borrowed)
        .trim()
        .to_ascii_lowercase();
    if name.is_empty() {
        Declaration::Undeclared
    } else if multipart::ascii_compatible(&name) {
        Declaration::Bytes
    } else {
        WideCharset::named(&name).map_or(Declaration::Refused(DeclarationFault::Unknown), Declaration::Wide)
    }
}

/// The raw values of every `charset` parameter of a `Content-Type` value,
/// in order, as [`charset_names`] finds them.
fn charset_params(content_type: &str) -> Vec<&str> {
    let Some((_, params)) = content_type.split_once(';') else {
        return Vec::new();
    };
    split_params(params)
        .into_iter()
        .filter_map(|param| param.split_once('='))
        .filter(|(name, _)| name.trim().eq_ignore_ascii_case("charset"))
        .map(|(_, value)| value)
        .collect()
}

/// A character set on a route's allowlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Declared {
    /// UTF-8 or US-ASCII: the bytes are read as they are.
    Utf8,
    Latin1,
    Utf16,
    Utf32,
}

/// The JSON allowlist: RFC 8259's UTF-8 (and its ASCII subset), plus the
/// UTF-16 and UTF-32 forms RFC 4627 allowed and decoders still read.
fn json_charset(name: &str) -> Option<Declared> {
    match name {
        "utf-8" | "utf8" | "us-ascii" => Some(Declared::Utf8),
        "utf-16" | "utf-16le" | "utf-16be" => Some(Declared::Utf16),
        "utf-32" | "utf-32le" | "utf-32be" => Some(Declared::Utf32),
        _ => None,
    }
}

/// The XML allowlist, for the `charset` parameter and the declaration's
/// `encoding` alike: the two encodings every XML processor must read, and
/// ISO-8859-1.
fn xml_charset(name: &str) -> Option<Declared> {
    match name {
        "utf-8" | "utf8" | "us-ascii" => Some(Declared::Utf8),
        "iso-8859-1" | "iso_8859-1" | "iso8859-1" | "latin1" => Some(Declared::Latin1),
        "utf-16" | "utf-16le" | "utf-16be" => Some(Declared::Utf16),
        _ => None,
    }
}

/// A routed body's `charset` parameter against its allowlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpCharset {
    Absent,
    Allowed(Declared),
    /// Not on the allowlist, or given twice.
    Refused,
}

impl HttpCharset {
    fn of(charset: &Charset, allowlist: fn(&str) -> Option<Declared>) -> Self {
        match charset {
            Charset::Absent => Self::Absent,
            Charset::One(name) => allowlist(name).map_or(Self::Refused, Self::Allowed),
            Charset::Ambiguous => Self::Refused,
        }
    }
}

// ─── Encodings ────────────────────────────────────────────────────────────────

/// How a body's bytes become the UTF-8 the lexers read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum Encoding {
    /// Read as they are: UTF-8, or ASCII-compatible bytes read lossily.
    #[default]
    Utf8,
    Latin1,
    Utf16Le,
    Utf16Be,
    Utf32Le,
    Utf32Be,
}

impl Encoding {
    /// Whether the first bytes show this encoding's RFC 4627 zero-byte
    /// pattern: a JSON text starts with two ASCII characters, so each of
    /// its first two code units has its one non-zero byte at a fixed place.
    /// A body of two or three bytes needs the first code unit's pattern.
    const fn zero_pattern(self, first: &[u8]) -> bool {
        match (self, first) {
            (Self::Utf16Be, [0, a, 0, b, ..]) | (Self::Utf16Le, [a, 0, b, 0, ..]) => *a != 0 && *b != 0,
            (Self::Utf16Be, [0, a] | [0, a, _])
            | (Self::Utf16Le, [a, 0] | [a, 0, _])
            | (Self::Utf32Be, [0, 0, 0, a, ..])
            | (Self::Utf32Le, [a, 0, 0, 0, ..]) => *a != 0,
            _ => false,
        }
    }

    /// Bytes per code unit.
    const fn unit(self) -> usize {
        match self {
            Self::Utf8 | Self::Latin1 => 1,
            Self::Utf16Le | Self::Utf16Be => 2,
            Self::Utf32Le | Self::Utf32Be => 4,
        }
    }
}

// ─── UTF-16 and UTF-32 charset names ─────────────────────────────────────────

/// The code-unit width of a UTF-16 or UTF-32 charset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Width {
    Utf16,
    Utf32,
}

impl Width {
    /// The width of a UTF-16 or UTF-32 encoding.
    const fn of(encoding: Encoding) -> Option<Self> {
        match encoding {
            Encoding::Utf16Le | Encoding::Utf16Be => Some(Self::Utf16),
            Encoding::Utf32Le | Encoding::Utf32Be => Some(Self::Utf32),
            Encoding::Utf8 | Encoding::Latin1 => None,
        }
    }

    const fn little_endian(self) -> Encoding {
        match self {
            Self::Utf16 => Encoding::Utf16Le,
            Self::Utf32 => Encoding::Utf32Le,
        }
    }

    const fn big_endian(self) -> Encoding {
        match self {
            Self::Utf16 => Encoding::Utf16Be,
            Self::Utf32 => Encoding::Utf32Be,
        }
    }
}

/// A UTF-16 or UTF-32 `charset`: its width, and the byte order it fixes.
///
/// One table for whole bodies ([`TextEncoding`]) and multipart field parts
/// ([`super::multipart::MultipartScanner`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WideCharset {
    width: Width,
    /// The form every origin that accepts the name reads a text without a
    /// byte-order mark in; `None` when they differ.
    order: Option<Encoding>,
}

impl WideCharset {
    /// The UTF-16 or UTF-32 charset `name` (as [`charset`] gives it) names:
    /// the UTF-16 and UTF-32 names on the table, matched on their letters and
    /// digits when the name holds no byte but letters, digits, `-`, `_` and
    /// `.`; a space, a tab or any other byte inside a name names none (and
    /// [`declaration`] refuses it as `unknown`), since Jetty and Undertow end
    /// an unquoted value at a space and read the name before it (I7). No
    /// family ends a value at `-`, `_` or `.`, so every family that accepts
    /// the name reads the name the key names.
    ///
    /// A name fixes a byte order only when every origin that accepts it reads
    /// it in that order. `utf-16` is big-endian to Java without a mark and
    /// little-endian to .NET and Python on x86; `unicode` is Java's `UTF-16`
    /// and .NET's little-endian `Encoding.Unicode`; `ISO-10646-UCS-2` is
    /// Java's `UTF-16BE` and little-endian to .NET and WHATWG; `ucs-2` is
    /// little-endian to .NET, WHATWG and `iconv-lite` and named by no byte
    /// order in its standard. Those fix none.
    pub(crate) fn named(name: &str) -> Option<Self> {
        if !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return None;
        }
        let key: String = name
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_lowercase())
            .collect();
        let (width, order) = match key.as_str() {
            "utf16" | "u16" | "unicode" | "ucs2" | "iso10646ucs2" | "csunicode" | "csutf16" => (Width::Utf16, None),
            // Java's `UnicodeLittle` and `x-UTF-16LE-BOM` and `UnicodeBig`
            // (an alias of its `UTF-16`) let a mark win, and read a text
            // without one in the order they name.
            "utf16le"
            | "xutf16le"
            | "unicodelittleunmarked"
            | "unicodelittle"
            | "xutf16lebom"
            | "csutf16le"
            | "unicodefeff"
            | "ucs2le" => (Width::Utf16, Some(Encoding::Utf16Le)),
            "utf16be" | "xutf16be" | "unicodebigunmarked" | "unicodebig" | "csutf16be" | "unicodefffe" | "ucs2be" => {
                (Width::Utf16, Some(Encoding::Utf16Be))
            }
            "utf32" | "u32" | "ucs4" | "iso10646ucs4" | "csucs4" | "csutf32" => (Width::Utf32, None),
            "utf32le" | "xutf32le" | "utf32lebom" | "xutf32lebom" | "csutf32le" | "ucs4le" => {
                (Width::Utf32, Some(Encoding::Utf32Le))
            }
            "utf32be" | "xutf32be" | "utf32bebom" | "xutf32bebom" | "csutf32be" | "ucs4be" => {
                (Width::Utf32, Some(Encoding::Utf32Be))
            }
            _ => return None,
        };
        Some(Self { width, order })
    }

    /// Whether every origin that accepts the name reads a text without a
    /// mark in one byte order.
    pub(crate) const fn fixes_order(self) -> bool {
        self.order.is_some()
    }
}

/// The UTF-16 and UTF-32 forms a text is read in, each with the length of
/// the byte-order mark it drops, the first the one a multipart value is held
/// to: a mark's form and the declared ones, so at most three (both orders of
/// one width and a mark of the other).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct TextForms([Option<(Encoding, usize)>; 3]);

impl TextForms {
    /// The forms of a text that opens with the byte-order mark `mark` (its
    /// form and length), under the UTF-16 or UTF-32 `charset` `declared`.
    ///
    /// The mark's form first, which `TextDecoder` and .NET's `StreamReader`
    /// read; then the declared one, which origins that ignore a mark read
    /// (Java's `UTF-16LE` and Python's `utf-16-le` read it as a character):
    /// the order its name fixes, or both orders of its width where origins
    /// differ on the order. A mark never removes a declared form.
    pub(super) fn of(mark: Option<(Encoding, usize)>, declared: Option<WideCharset>) -> Self {
        let mut forms = Self::default();
        if let Some((encoding, length)) = mark {
            forms.add(encoding, length);
        }
        match declared {
            Some(WideCharset { order: Some(order), .. }) => forms.add(order, 0),
            Some(WideCharset { width, order: None }) => forms.both(width),
            None => {}
        }
        forms
    }

    /// `encoding`, unless it is already read.
    fn add(&mut self, encoding: Encoding, mark: usize) {
        if self.iter().any(|(form, _)| form == encoding) {
            return;
        }
        if let Some(slot) = self.0.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some((encoding, mark));
        }
    }

    /// Both byte orders of `width`, little-endian first.
    fn both(&mut self, width: Width) {
        self.add(width.little_endian(), 0);
        self.add(width.big_endian(), 0);
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (Encoding, usize)> + '_ {
        self.0.iter().flatten().copied()
    }

    fn is_empty(&self) -> bool {
        self.0.iter().all(Option::is_none)
    }
}

/// Whether a body shows, in its first four bytes, the zero-byte pattern of
/// the UTF-16 or UTF-32 form its `charset` names (its byte order;
/// little-endian for `utf-16`, as ASP.NET Core decodes it; either order for
/// `utf-32`, which ASP.NET Core does not accept and Jackson and Python
/// decode by the bytes; read in the other order, a UTF-32 pattern's first
/// code unit is above U+10FFFF, so no other document comes out).
fn shows_declared_form(charset: &Charset, first: &[u8]) -> bool {
    let Charset::One(name) = charset else {
        return false;
    };
    let forms: &[Encoding] = match name.as_str() {
        // ASP.NET Core decodes `utf-16` as `Encoding.Unicode`: little-endian.
        "utf-16le" | "utf-16" => &[Encoding::Utf16Le],
        "utf-16be" => &[Encoding::Utf16Be],
        "utf-32le" => &[Encoding::Utf32Le],
        "utf-32be" => &[Encoding::Utf32Be],
        "utf-32" => &[Encoding::Utf32Le, Encoding::Utf32Be],
        _ => &[],
    };
    forms.iter().any(|form| form.zero_pattern(first))
}

/// EBCDIC `<?xm`.
const EBCDIC_XML: &[u8] = &[0x4C, 0x6F, 0xA7, 0x94];

/// The encoding the first bytes of a body show, and the length of the
/// byte-order mark to drop: a UTF-32 or UTF-16 mark, else the RFC 4627
/// pattern of zero bytes among the first four (Python's
/// `json.detect_encoding`, which a JSON or XML text that starts with an ASCII
/// character always shows), else UTF-8. A UTF-8 mark is left to the lexers.
const fn detect_encoding(first: &[u8]) -> (Encoding, usize) {
    match first {
        [0, 0, 0xFE, 0xFF, ..] => (Encoding::Utf32Be, 4),
        [0xFF, 0xFE, 0, 0, ..] => (Encoding::Utf32Le, 4),
        [0xFE, 0xFF, ..] => (Encoding::Utf16Be, 2),
        [0xFF, 0xFE, ..] => (Encoding::Utf16Le, 2),
        [0, 0, _, _, ..] => (Encoding::Utf32Be, 0),
        [0, _, _, _, ..] | [0, _] => (Encoding::Utf16Be, 0),
        [_, 0, 0, 0, ..] => (Encoding::Utf32Le, 0),
        [_, 0, _, _, ..] | [_, 0] => (Encoding::Utf16Le, 0),
        _ => (Encoding::Utf8, 0),
    }
}

/// How a body is read, decided from its `Content-Type` and first bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Plan {
    encoding: Encoding,
    /// Byte-order mark length.
    bom: usize,
    /// A routed body that cannot be read as its type and bytes say.
    lost: Option<UninspectableReason>,
    /// An [`UninspectableReason::XmlEncoding`] condition was met, whatever
    /// was lost first (B61 A2.4: a `charset` off the XML allowlist must not
    /// mask it).
    xml_encoding: bool,
    /// A routed JSON body that is not UTF-8.
    tolerated: bool,
    /// The encoding rests on zero bytes alone: no byte-order mark, and no
    /// `charset` that names it. The body's UTF-8 reading, NULs removed, is
    /// inspected as text as well (see [`StructuredBodyScanner`]).
    mirror: bool,
}

impl Plan {
    const fn by_bytes(first: &[u8]) -> Self {
        let (encoding, bom) = detect_encoding(first);
        Self {
            encoding,
            bom,
            lost: None,
            xml_encoding: false,
            tolerated: false,
            mirror: bom == 0 && !matches!(encoding, Encoding::Utf8),
        }
    }

    /// Only the first condition counts, as in [`Findings::lose`]; an XML
    /// encoding condition is also noted on its own.
    const fn lose(&mut self, reason: UninspectableReason) {
        if matches!(reason, UninspectableReason::XmlEncoding) {
            self.xml_encoding = true;
        }
        if self.lost.is_none() {
            self.lost = Some(reason);
        }
    }

    /// A routed body whose UTF-16 or UTF-32 byte-order mark contradicts the
    /// byte order its `charset` fixes (`charset=utf-16le` with `FE FF`): the
    /// scanner would read the mark's order while Java's `UTF-16LE` and
    /// Python's `utf-16-le` read the declared one, so the body is refused.
    /// No client sends a contradicting mark.
    fn lose_on_contradicting_mark(&mut self, charset: &Charset) {
        if let Charset::One(name) = charset
            && self.bom > 0
            && WideCharset::named(name)
                .and_then(|declared| declared.order)
                .is_some_and(|order| order != self.encoding)
        {
            self.lose(UninspectableReason::Charset);
        }
    }

    /// A routed JSON body: the `charset` must be allowed and must not claim
    /// UTF-16 / UTF-32 for bytes that are not. A byte-order mark decides the
    /// encoding on its own; the zero-byte pattern only together with a
    /// UTF-16 / UTF-32 `charset`, and only when it is the pattern of the
    /// form that `charset` names (its byte order; little-endian for
    /// `utf-16`, as ASP.NET Core decodes it; either order for `utf-32`): an
    /// origin decodes the body in the declared order, so a pattern of the
    /// other order is another document. Without such a
    /// `charset`, the same bytes read as UTF-8 are a different document
    /// (Json.NET skips a NUL between tokens), so the body is refused.
    fn json(charset: &Charset, first: &[u8]) -> Self {
        let mut plan = Self::by_bytes(first);
        match HttpCharset::of(charset, json_charset) {
            HttpCharset::Refused => plan.lose(UninspectableReason::Charset),
            HttpCharset::Allowed(Declared::Utf16 | Declared::Utf32) => {
                if plan.encoding == Encoding::Utf8 || (plan.bom == 0 && !shows_declared_form(charset, first)) {
                    plan.lose(UninspectableReason::Charset);
                }
                plan.mirror = false;
            }
            HttpCharset::Absent | HttpCharset::Allowed(_) => {
                if plan.mirror {
                    plan.lose(UninspectableReason::Charset);
                }
            }
        }
        plan.lose_on_contradicting_mark(charset);
        plan.tolerated = plan.encoding != Encoding::Utf8;
        plan
    }

    /// A routed XML body: a UTF-16 signature is transcoded and a UTF-32 or
    /// EBCDIC one is refused; otherwise the declaration's `encoding`, or the
    /// `charset` when there is none, decides between UTF-8 and ISO-8859-1.
    /// Never mirrored: XML processors reject a NUL, so a UTF-16 body's UTF-8
    /// reading is no document an XML origin reads.
    fn xml(charset: &Charset, first: &[u8]) -> Self {
        let mut plan = Self::by_bytes(first);
        plan.mirror = false;
        let http = HttpCharset::of(charset, xml_charset);
        if http == HttpCharset::Refused {
            plan.lose(UninspectableReason::Charset);
        }
        match plan.encoding {
            Encoding::Utf16Le | Encoding::Utf16Be => plan.lose_on_contradicting_mark(charset),
            Encoding::Utf32Le | Encoding::Utf32Be => plan.lose(UninspectableReason::XmlEncoding),
            Encoding::Utf8 | Encoding::Latin1 => {
                let (body, bom) = first.strip_prefix(UTF8_BOM).map_or((first, false), |body| (body, true));
                if body.starts_with(EBCDIC_XML) {
                    plan.lose(UninspectableReason::XmlEncoding);
                    return plan;
                }
                match declared_xml_encoding(body) {
                    Some(name) => match xml_charset(&name.trim().to_ascii_lowercase()) {
                        Some(Declared::Utf8) => {}
                        Some(Declared::Latin1) if !bom => plan.encoding = Encoding::Latin1,
                        _ => plan.lose(UninspectableReason::XmlEncoding),
                    },
                    None => match http {
                        HttpCharset::Allowed(Declared::Latin1) if !bom => plan.encoding = Encoding::Latin1,
                        HttpCharset::Allowed(Declared::Latin1 | Declared::Utf16 | Declared::Utf32) => {
                            plan.lose(UninspectableReason::Charset);
                        }
                        HttpCharset::Absent | HttpCharset::Allowed(Declared::Utf8) | HttpCharset::Refused => {}
                    },
                }
            }
        }
        plan
    }
}

/// Streaming conversion of a UTF-16, UTF-32 or ISO-8859-1 body to UTF-8. A
/// code unit cut by a window end, and a UTF-16 high surrogate whose low half
/// has not arrived, wait for the next window; an invalid unit becomes U+FFFD.
/// Also the per-part decoder of [`super::multipart::MultipartScanner`], which
/// refuses a part whose text [`Self::malformed`] or [`Self::unfinished`] says
/// is not well-formed.
#[derive(Debug, Clone)]
pub(super) struct Transcoder {
    encoding: Encoding,
    /// Body offset of the first code unit (the byte-order mark's length).
    origin: u64,
    /// Bytes to drop before the next code unit: the byte-order mark, or the
    /// rest of a unit after a gap.
    skip: usize,
    /// The bytes of a code unit cut by the window end (fewer than a unit).
    partial: Vec<u8>,
    high: Option<u16>,
    /// A lone UTF-16 surrogate, or a UTF-32 unit that is no Unicode scalar
    /// value, was read (and became U+FFFD).
    malformed: bool,
}

impl Transcoder {
    pub(super) fn new(encoding: Encoding, bom: usize) -> Self {
        Self {
            encoding,
            origin: u64::try_from(bom).unwrap_or(u64::MAX),
            skip: bom,
            partial: Vec::new(),
            high: None,
            malformed: false,
        }
    }

    /// Whether a lone surrogate or an invalid UTF-32 unit has been read.
    pub(super) const fn malformed(&self) -> bool {
        self.malformed
    }

    /// Whether the bytes read so far end inside a code unit or after a high
    /// surrogate: text that ends here is cut short.
    pub(super) const fn unfinished(&self) -> bool {
        !self.partial.is_empty() || self.high.is_some()
    }

    /// Heap held between calls, for a code unit cut short.
    #[cfg(test)]
    pub(super) const fn retained_bytes(&self) -> usize {
        self.partial.capacity()
    }

    /// Transcode the next bytes of the body. The output is at most twice the
    /// input plus one character.
    pub(super) fn transcode(&mut self, input: &[u8], out: &mut Vec<u8>) {
        let drop = self.skip.min(input.len());
        self.skip -= drop;
        let mut input = input.get(drop..).unwrap_or_default();
        let unit = self.encoding.unit();
        if !self.partial.is_empty() {
            let need = unit.saturating_sub(self.partial.len()).min(input.len());
            let (head, tail) = input.split_at_checked(need).unwrap_or((input, &[]));
            self.partial.extend_from_slice(head);
            input = tail;
            if self.partial.len() < unit {
                return;
            }
            let cut = mem::take(&mut self.partial);
            self.code_unit(&cut, out);
        }
        let mut units = input.chunks_exact(unit);
        for bytes in units.by_ref() {
            self.code_unit(bytes, out);
        }
        self.partial.extend_from_slice(units.remainder());
    }

    fn code_unit(&mut self, bytes: &[u8], out: &mut Vec<u8>) {
        match (self.encoding, bytes) {
            (Encoding::Utf16Le, &[a, b]) => self.utf16(u16::from_le_bytes([a, b]), out),
            (Encoding::Utf16Be, &[a, b]) => self.utf16(u16::from_be_bytes([a, b]), out),
            (Encoding::Utf32Le, &[a, b, c, d]) => self.utf32(u32::from_le_bytes([a, b, c, d]), out),
            (Encoding::Utf32Be, &[a, b, c, d]) => self.utf32(u32::from_be_bytes([a, b, c, d]), out),
            (Encoding::Latin1, &[a]) => push_char(out, Some(char::from(a))),
            _ => out.extend_from_slice(bytes),
        }
    }

    fn utf32(&mut self, unit: u32, out: &mut Vec<u8>) {
        let c = char::from_u32(unit);
        self.malformed |= c.is_none();
        push_char(out, c);
    }

    fn utf16(&mut self, unit: u16, out: &mut Vec<u8>) {
        match unit {
            0xD800..=0xDBFF => {
                if self.high.replace(unit).is_some() {
                    self.lone_surrogate(out);
                }
            }
            0xDC00..=0xDFFF => match self.high.take() {
                Some(high) => {
                    let code = 0x1_0000 + ((u32::from(high) - 0xD800) << 10) + (u32::from(unit) - 0xDC00);
                    push_char(out, char::from_u32(code));
                }
                None => self.lone_surrogate(out),
            },
            _ => {
                if self.high.take().is_some() {
                    self.lone_surrogate(out);
                }
                push_char(out, char::from_u32(u32::from(unit)));
            }
        }
    }

    fn lone_surrogate(&mut self, out: &mut Vec<u8>) {
        self.malformed = true;
        out.extend_from_slice(REPLACEMENT.as_bytes());
    }

    /// The caller skipped bytes and the next window starts at body offset
    /// `abs`: drop what was carried and get back onto the code-unit grid.
    fn realign(&mut self, abs: u64) {
        self.partial.clear();
        self.high = None;
        let unit = u64::try_from(self.encoding.unit()).unwrap_or(1).max(1);
        let skip = if abs < self.origin {
            self.origin - abs
        } else {
            (unit - (abs - self.origin) % unit) % unit
        };
        self.skip = to_usize(skip);
    }
}

/// The UTF-16 or UTF-32 encoding of a body read as text, for the surfaces
/// that read its raw bytes (Lane 1's `body(transcoded)`). Read as bytes,
/// such a body is NUL-interleaved and matches nothing, while an origin that
/// decodes it (Servlet `getReader()` with the declared `charset`, Python's
/// `json.loads`) reads the text.
///
/// Decided once per request, from the body's first bytes and its
/// `Content-Type`, and applied to every window at its body offset (B58): a
/// window that starts mid-body, or on an odd byte, is read on the code-unit
/// grid of the body's start, never by detecting again from its own first
/// bytes, which show no mark and may show either byte order's pattern.
///
/// The forms come from the `Content-Type`'s [`declaration`], read on a
/// positive match only, and a mark or a zero-byte pattern may add a form but
/// never remove one the declaration implies:
///
/// - a UTF-16 or UTF-32 `charset` is read in the order its name fixes, or in
///   both orders of its width where origins differ on the order
///   ([`WideCharset::named`]), and in a byte-order mark's form besides
///   ([`TextForms::of`], as multipart field parts are);
/// - no `charset`, or an ASCII-compatible one, is read in a mark's form;
///   without a mark, the zero-byte pattern's width is read in the order it
///   shows on a body routed as JSON or XML, whose scanner holds it to that
///   order, and in both orders otherwise;
/// - a refused `charset` is refused by the engine (its charset floor), and a
///   `log_only` host reads it as undeclared.
///
/// At most three forms: a `charset` whose order origins differ on and a mark
/// of the other width.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextEncoding {
    /// Each form the body is read in and the body offset of its first code
    /// unit (past the byte-order mark the form drops); the first is
    /// `body(transcoded)`.
    forms: [Option<(Encoding, u64)>; 3],
}

impl TextEncoding {
    /// The encoding of a body whose first bytes, at body offset `offset`,
    /// are `first`. `None` for a body without a UTF-16 or UTF-32 mark,
    /// `charset` or zero-byte pattern, which is read as it is.
    #[must_use]
    pub fn of_body(content_type: Option<&str>, first: &[u8], offset: u64) -> Option<Self> {
        let (detected, bom) = detect_encoding(first);
        let mark = (bom > 0).then_some((detected, bom));
        let declared = content_type.map_or(Declaration::Undeclared, |value| declaration(value.as_bytes()));
        let forms = match declared {
            Declaration::Wide(wide) => TextForms::of(mark, Some(wide)),
            Declaration::Undeclared | Declaration::Bytes | Declaration::Refused(_) => {
                let mut forms = TextForms::of(mark, None);
                // The zero-byte pattern, consulted only without a mark and
                // without a UTF-16 or UTF-32 name: the routed scanner holds
                // such a body to the order the pattern shows.
                if mark.is_none()
                    && let Some(width) = Width::of(detected)
                {
                    forms.add(detected, 0);
                    if !routed_by_type(content_type) {
                        forms.both(width);
                    }
                }
                forms
            }
        };
        if forms.is_empty() {
            return None;
        }
        let mut out = [None; 3];
        for (slot, (encoding, mark)) in out.iter_mut().zip(forms.iter()) {
            *slot = Some((encoding, offset.saturating_add(u64::try_from(mark).unwrap_or(u64::MAX))));
        }
        Some(Self { forms: out })
    }

    /// The text of the body bytes `window`, which start at body offset
    /// `offset`, transcoded to UTF-8 from the first code-unit boundary on,
    /// in the first form. A code unit or surrogate pair cut by the window's
    /// edge is dropped or replaced; the next window, which repeats the end of
    /// this one, reads it whole.
    #[must_use]
    pub fn text(self, offset: u64, window: &[u8]) -> String {
        self.forms
            .first()
            .copied()
            .flatten()
            .map(|form| decode(form, offset, window))
            .unwrap_or_default()
    }

    /// The same window in every other form, each with its encoding.
    pub(super) fn other_texts(self, offset: u64, window: &[u8]) -> impl Iterator<Item = (Encoding, String)> {
        self.forms
            .into_iter()
            .skip(1)
            .flatten()
            .map(move |form| (form.0, decode(form, offset, window)))
    }
}

/// `window`, at body offset `offset`, in the form `encoding` whose first
/// code unit is at body offset `origin`.
fn decode((encoding, origin): (Encoding, u64), offset: u64, window: &[u8]) -> String {
    let mut transcoder = Transcoder::new(encoding, 0);
    transcoder.origin = origin;
    transcoder.realign(offset);
    let mut out = Vec::with_capacity(window.len().saturating_add(window.len() / 2));
    transcoder.transcode(window, &mut out);
    match String::from_utf8(out) {
        Ok(text) => text,
        Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
    }
}

// ─── The per-request scanner ──────────────────────────────────────────────────

/// Whether the conditions the XML scanner meets are reported.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Reporting {
    /// A body routed by its type: reported.
    #[default]
    Routed,
    /// A sniffed body: counted as a fallback only.
    Sniffed,
}

/// The XML conditions a host with Lane 1 and without the CRS refuses (B61
/// A2.4): the first offset of each met in a routed XML body, whatever the
/// scanner lost first.
#[derive(Debug, Clone, Copy, Default)]
struct XmlConditions {
    /// [`UninspectableReason::XmlEncoding`].
    encoding: Option<u64>,
    /// [`UninspectableReason::XmlEntity`].
    entity: Option<u64>,
    /// The engine has taken one for its decision.
    decided: bool,
}

/// What a request's scanner has found so far.
#[derive(Debug, Clone, Copy, Default)]
struct Findings {
    lost: Option<Uninspectable>,
    /// The engine has taken `lost` for its decision.
    decided: bool,
    tolerated: bool,
    fallback: bool,
    reporting: Reporting,
    pending: StructuredSignals,
    xml: XmlConditions,
}

impl Findings {
    const fn new() -> Self {
        Self {
            lost: None,
            decided: false,
            tolerated: false,
            fallback: false,
            reporting: Reporting::Routed,
            pending: StructuredSignals {
                uninspectable: None,
                tolerated: false,
                sniffed_fallback: false,
            },
            xml: XmlConditions {
                encoding: None,
                entity: None,
                decided: false,
            },
        }
    }

    /// Record an uninspectable condition; only the first one counts, but an
    /// XML encoding or entity condition is also noted on its own. For a
    /// sniffed XML body it is a fallback instead.
    const fn lose(&mut self, reason: UninspectableReason, offset: u64) {
        if matches!(self.reporting, Reporting::Sniffed) {
            self.fall_back();
            return;
        }
        match reason {
            UninspectableReason::XmlEncoding if self.xml.encoding.is_none() => self.xml.encoding = Some(offset),
            UninspectableReason::XmlEntity if self.xml.entity.is_none() => self.xml.entity = Some(offset),
            _ => {}
        }
        if self.lost.is_none() {
            self.lost = Some(Uninspectable { reason, offset });
            self.pending.uninspectable = Some(reason);
        }
    }

    const fn tolerate(&mut self) {
        if !self.tolerated {
            self.tolerated = true;
            self.pending.tolerated = true;
        }
    }

    const fn fall_back(&mut self) {
        if !self.fallback {
            self.fallback = true;
            self.pending.sniffed_fallback = true;
        }
    }
}

/// The lexer a request's body was routed to.
#[derive(Debug, Clone, Default)]
enum Lexer {
    /// Not started yet, or routed to no structured processor.
    #[default]
    Inactive,
    /// The JSON scanner; until the first significant byte of a sniffed or
    /// XML-typed body, also the one that decides whether it is JSON at all.
    Json(Box<JsonScanner>),
    Xml(Box<XmlScanner>),
    /// The multipart scanner, for a body whose `Content-Type` declares a
    /// boundary; a header that does not is refused by CRS on its own.
    Multipart(Box<MultipartScanner>),
}

/// Resumable, linear JSON / XML scanner for one request body, fed one
/// gateway window at a time.
///
/// Lives in [`super::ContentInspectionState`], the one per-request object that
/// survives from window to window, and is fed before any body-phase detector
/// can short-circuit, so every window reaches it.
///
/// A body transcoded on the zero-byte pattern alone has a second reading: an
/// origin that decodes it as UTF-8 and skips NULs (Json.NET between tokens)
/// sees other text than the transcoded one. That reading is read by a second
/// JSON scanner under the sniffing rule (the *mirror*): each window's new
/// bytes, NULs removed, at its own positions, with its findings discarded.
/// It emits members only once it opens a JSON document (its first
/// significant byte is `{` or `[`), and it is dropped as soon as it shows
/// that it does not, so a binary body costs it one look at its first bytes.
///
/// Maintainer note: invariants for any reading added here.
/// - Admission: every reading is admitted by its route's rule. A routed body
///   uses the routed opening and fails closed when the reading cannot be
///   trusted; a sniffed body, and every additional reading of any body, uses
///   the sniffing rule. A reading that is not admitted emits nothing beyond
///   comment text.
/// - Ambiguity: where named origin families read the same bytes as
///   different documents, a routed body fails closed and a sniffed body
///   inspects every admitted reading. A reading is added only for an origin
///   family whose behaviour is cited.
/// - Skip-set parity: what the sniffing rule skips before a value is the
///   union of what the cited origins skip there.
/// - Linear cost: every decoder and reading is linear, bounded per window,
///   and pinned by a test that counts work or bytes.
/// - Benign corpus: a change to routing, sniffing, encodings or readings
///   runs the benign binary and wide-text corpora at paranoia 1 and 2.
#[derive(Debug, Clone, Default)]
pub struct StructuredBodyScanner {
    /// Absolute end of the bytes already fed.
    consumed: u64,
    started: bool,
    class: ContentClass,
    /// `None` hands the lexer the body's own bytes.
    transcoder: Option<Transcoder>,
    /// Bytes the transcoder has handed the lexer: the lexer's positions.
    decoded: u64,
    lexer: Lexer,
    /// The UTF-8 reading of a body transcoded on zero bytes alone, until it
    /// shows that it is not JSON.
    mirror: Option<Box<JsonScanner>>,
    /// NUL-stripped bytes fed to the mirror: its positions.
    mirrored: u64,
    /// The XML route's reading of a `multipart/` body whose `Content-Type`
    /// meets rule 200000's predicate ([`is_xml_content_type`]), beside the
    /// multipart lexer (B61). Such a request went to the XML scanner before
    /// a `multipart/` media type was read as multipart first, and an MTOM
    /// or SOAP-with-attachments root part, which has no
    /// `Content-Disposition` and so is no member, is read as XML only here:
    /// its members for Lane 1 and the CRS `XML:` view. It reads the window
    /// bytes as they are; its findings are dropped and its text is not
    /// counted as a reading, since an XML reading of a MIME envelope loses
    /// bytes at part headers and binary parts that no origin's XML parser
    /// reads, and the envelope's strict decision is the request's only
    /// structural refusal.
    xml_mirror: Option<Box<XmlScanner>>,
    findings: Findings,
    /// Render [`StructuredWindow::lane1_members`] for the next window only.
    lane1_requested: bool,
    /// The CRS reads this body's members, so a window that folds members is
    /// counted under `crs_body_processor`. Off when only Lane 1 reads them.
    crs_reads: bool,
}

impl StructuredBodyScanner {
    /// A scanner that has seen nothing yet.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            consumed: 0,
            started: false,
            class: ContentClass::Other,
            transcoder: None,
            decoded: 0,
            lexer: Lexer::Inactive,
            mirror: None,
            mirrored: 0,
            xml_mirror: None,
            findings: Findings::new(),
            lane1_requested: false,
            crs_reads: true,
        }
    }

    /// Render [`StructuredWindow::lane1_members`] for the next window fed
    /// (B53 D8). Without the request a window's members are exactly what
    /// they were before Lane 1 read them.
    pub const fn request_lane1_members(&mut self) {
        self.lane1_requested = true;
    }

    /// Whether the CRS reads the members of the windows fed from now on: when
    /// only Lane 1 does, a window whose members past the caps are folded is
    /// not counted as a CRS body-processor event.
    pub const fn set_crs_reads(&mut self, crs_reads: bool) {
        self.crs_reads = crs_reads;
    }

    /// Feed one window, `window[0]` sitting at absolute body `offset`, and
    /// return the members whose bytes arrived in it.
    ///
    /// Windows arrive in order and may repeat bytes already fed (the gateway's
    /// overlap); those are skipped. `offset == 0` after bytes were fed means
    /// the caller restarted the body, and the scanner starts over. A window
    /// that starts past the bytes already fed is a gap: a routed body records
    /// [`UninspectableReason::WindowDesync`] and every body switches to
    /// literal extraction for the rest.
    ///
    /// The route and the encoding are decided by the first window that brings
    /// bytes, from its first four bytes; the gateway's first window is the
    /// whole body or at least 64 KiB.
    pub fn feed(&mut self, content_type: Option<&str>, window: &[u8], offset: u64) -> StructuredWindow {
        if offset == 0 && self.started {
            *self = Self {
                lane1_requested: self.lane1_requested,
                crs_reads: self.crs_reads,
                ..Self::new()
            };
        }
        let end = offset.saturating_add(len_u64(window));
        let (new, gap) = if offset <= self.consumed {
            let skip = usize::try_from(self.consumed.saturating_sub(offset)).unwrap_or(usize::MAX);
            (window.get(skip..).unwrap_or_default(), false)
        } else {
            (window, true)
        };
        let abs = end.saturating_sub(len_u64(new));
        self.consumed = self.consumed.max(end);
        if !self.started && !new.is_empty() {
            self.start(content_type, new);
        }
        let mut out = StructuredWindow::default();
        if self.started {
            self.lex(new, abs, gap, &mut out);
        }
        self.lane1_requested = false;
        out.route = self.route();
        out.xml_parsed = self.xml_parsed();
        out
    }

    /// Decide the route and the encoding from the body's first bytes.
    fn start(&mut self, content_type: Option<&str>, first: &[u8]) {
        self.started = true;
        let charset = charset(content_type);
        self.class = classify(content_type, &charset, first);
        let (plan, opening) = match self.class {
            ContentClass::Json => (Plan::json(&charset, first), Opening::Routed),
            ContentClass::Xml => (Plan::xml(&charset, first), Opening::XmlUnlessJson),
            ContentClass::Sniff { xml } => (
                Plan::by_bytes(first),
                if xml { Opening::JsonOrXml } else { Opening::Json },
            ),
            ContentClass::EnvelopeStream => (Plan::by_bytes(first), Opening::JsonOrString),
            ContentClass::Multipart => {
                if let Some(Boundary::Declared(boundary)) = content_type.map(multipart::boundary) {
                    self.lexer = Lexer::Multipart(Box::new(MultipartScanner::new(boundary, content_type)));
                }
                if is_xml_content_type(content_type) {
                    self.xml_mirror = Some(Box::new(XmlScanner::new()));
                }
                return;
            }
            ContentClass::Other => return,
        };
        if let Some(reason) = plan.lost {
            self.findings.lose(reason, 0);
        }
        // Noted even behind another first loss (A2.4 masking); `lost` keeps
        // the first.
        if plan.xml_encoding {
            self.findings.lose(UninspectableReason::XmlEncoding, 0);
        }
        if plan.tolerated {
            self.findings.tolerate();
        }
        if plan.encoding != Encoding::Utf8 {
            self.transcoder = Some(Transcoder::new(plan.encoding, plan.bom));
        }
        if plan.mirror {
            // The sniffing rule, with an envelope stream's root strings.
            let mirror = if opening == Opening::JsonOrString {
                Opening::JsonOrString
            } else {
                Opening::Json
            };
            let mut mirror = JsonScanner::new(mirror);
            mirror.lane1_names = Lane1Names::Anonymous;
            self.mirror = Some(Box::new(mirror));
        }
        self.lexer = Lexer::Json(Box::new(JsonScanner::new(opening)));
    }

    /// Transcode the new bytes if need be and lex them.
    fn lex(&mut self, new: &[u8], abs: u64, gap: bool, out: &mut StructuredWindow) {
        let decoded;
        let (text, at) = match &mut self.transcoder {
            None => (new, abs),
            Some(transcoder) => {
                if gap {
                    transcoder.realign(abs);
                }
                let mut buf = Vec::with_capacity(new.len().saturating_add(new.len() / 2));
                transcoder.transcode(new, &mut buf);
                let at = self.decoded;
                self.decoded = self.decoded.saturating_add(len_u64(&buf));
                out.reading_bytes = out.reading_bytes.saturating_add(len_u64(&buf));
                decoded = buf;
                (decoded.as_slice(), at)
            }
        };
        let mut handoff = None;
        let lane1 = self.lane1_requested;
        let mut emitter = Emitter {
            lane1: lane1.then(String::new),
            count_folds: self.crs_reads,
            ..Emitter::default()
        };
        let mut xml_lane1 = None;
        let mut multipart_lane1 = None;
        match &mut self.lexer {
            Lexer::Inactive => {}
            Lexer::Json(json) => {
                if gap {
                    json.desync(abs, at, &mut self.findings);
                }
                if !text.is_empty() {
                    handoff = json.feed(text, at, &mut emitter, &mut self.findings);
                }
            }
            Lexer::Xml(xml) => {
                if gap {
                    xml.desync(abs, &mut self.findings);
                }
                out.xml = Some(if text.is_empty() {
                    XmlBody::default()
                } else {
                    let (body, rendered) = xml.feed(text, at, self.crs_reads, lane1, &mut self.findings);
                    xml_lane1 = rendered;
                    body
                });
            }
            Lexer::Multipart(scanner) => {
                if gap {
                    scanner.desync(abs);
                }
                let window = scanner.feed(text, at);
                out.reading_bytes = out.reading_bytes.saturating_add(window.reading_bytes);
                if lane1 {
                    // B58: the fields as a form shows them, the shape Lane 1
                    // is tuned for (D8's rendering), one entry per member.
                    let mut rendered = String::new();
                    for (name, value) in &window.args {
                        push_lane1_entry(&mut rendered, name, value);
                    }
                    multipart_lane1 = Some(rendered);
                }
                out.multipart = Some(window);
            }
        }
        if let Some(xml) = &mut self.xml_mirror {
            // Its findings are thrown away: it never refuses, tolerates or
            // counts a fallback for the request.
            let mut scratch = Findings::new();
            if gap {
                xml.desync(abs, &mut scratch);
            }
            out.xml = Some(if new.is_empty() {
                XmlBody::default()
            } else {
                let (body, rendered) = xml.feed(new, abs, self.crs_reads, lane1, &mut scratch);
                xml_lane1 = rendered;
                body
            });
        }
        if let Some(from) = handoff {
            // The body is XML from here: sniffed unless its type routed it.
            if self.class != ContentClass::Xml {
                self.findings.reporting = Reporting::Sniffed;
            }
            let mut xml = Box::new(XmlScanner::new());
            let rest = text.get(from..).unwrap_or_default();
            let at = at.saturating_add(len_u64(text.get(..from).unwrap_or_default()));
            let (body, rendered) = xml.feed(rest, at, self.crs_reads, lane1, &mut self.findings);
            out.xml = Some(body);
            xml_lane1 = rendered;
            self.lexer = Lexer::Xml(xml);
        }
        if let Some(mirror) = &mut self.mirror {
            // Its findings are thrown away: the mirror never refuses,
            // tolerates or counts a fallback for the request.
            let mut scratch = Findings::new();
            if gap {
                mirror.desync(abs, self.mirrored, &mut scratch);
            }
            let mut stripped = Vec::with_capacity(new.len());
            for run in new.split(|b| *b == 0) {
                stripped.extend_from_slice(run);
            }
            if !stripped.is_empty() {
                // Its opening never hands the body to the XML scanner.
                mirror.feed(&stripped, self.mirrored, &mut emitter, &mut scratch);
                self.mirrored = self.mirrored.saturating_add(len_u64(&stripped));
                out.reading_bytes = out.reading_bytes.saturating_add(len_u64(&stripped));
            }
            if mirror.is_off() {
                self.mirror = None;
            }
        }
        let json_lane1 = emitter.lane1.take();
        out.args = emitter.finish();
        if lane1 {
            // A sniffed body that turned out to be XML can bring both; a
            // multipart body brings its fields alone.
            let mut rendered = json_lane1.unwrap_or_default();
            for other in [xml_lane1, multipart_lane1].into_iter().flatten() {
                if other.is_empty() {
                    continue;
                }
                if !rendered.is_empty() {
                    rendered.push('&');
                }
                rendered.push_str(&other);
            }
            out.lane1_members = (!rendered.is_empty()).then_some(rendered);
        }
    }

    /// See [`StructuredWindow::xml_parsed`].
    fn xml_parsed(&self) -> bool {
        matches!(self.lexer, Lexer::Xml(_))
            && self.class == ContentClass::Xml
            && self.mirror.is_none()
            && self.findings.lost.is_none()
    }

    /// The route this body took. A sniffed body is [`BodyRoute::None`] until
    /// its first significant byte has arrived.
    #[must_use]
    pub fn route(&self) -> BodyRoute {
        match &self.lexer {
            Lexer::Xml(_) => BodyRoute::Xml,
            Lexer::Json(json) if json.is_json() => BodyRoute::Json {
                sniffed: json.sniffed(),
            },
            Lexer::Inactive | Lexer::Json(_) | Lexer::Multipart(_) => match self.class {
                ContentClass::Json => BodyRoute::Json { sniffed: false },
                ContentClass::Xml => BodyRoute::Xml,
                ContentClass::Sniff { .. }
                | ContentClass::EnvelopeStream
                | ContentClass::Multipart
                | ContentClass::Other => BodyRoute::None,
            },
        }
    }

    /// Whether the body opened a JSON or XML document (B58): `Some(true)`
    /// when it did, routed or sniffed; `Some(false)` when it cannot any
    /// more (the sniff failed, or no JSON or XML scanner reads it); `None`
    /// while that is still open, as before the first significant byte.
    pub(crate) fn opened_document(&self) -> Option<bool> {
        if self.route() != BodyRoute::None {
            return Some(true);
        }
        match &self.lexer {
            Lexer::Xml(_) => Some(true),
            // The UTF-8 reading of a zero-byte transcoded body may still open
            // one while its mirror runs.
            Lexer::Json(json) => (json.is_off() && self.mirror.is_none()).then_some(false),
            Lexer::Inactive | Lexer::Multipart(_) => self.started.then_some(false),
        }
    }

    /// Whether the multipart scanner reads this body: a `multipart/*` type
    /// with a declared boundary.
    pub(crate) const fn is_multipart(&self) -> bool {
        matches!(self.lexer, Lexer::Multipart(_))
    }

    /// Whether this body is also read as XML beside its multipart envelope
    /// (the XML mirror): a `multipart/*` type that names an XML type.
    pub(crate) const fn reads_xml_mirror(&self) -> bool {
        self.xml_mirror.is_some()
    }

    /// First uninspectable condition of a routed body that has not been
    /// decided yet. Returns it once per request.
    pub const fn take_unreported(&mut self) -> Option<Uninspectable> {
        if self.findings.decided {
            return None;
        }
        let lost = self.findings.lost;
        if lost.is_some() {
            self.findings.decided = true;
        }
        lost
    }

    /// The XML condition a host with Lane 1 and without the CRS decides (B61
    /// A2.4): an [`UninspectableReason::XmlEncoding`] or
    /// [`UninspectableReason::XmlEntity`] condition met in a routed XML
    /// body, the encoding first when both are met, whatever the scanner lost
    /// first. Returns it once per request; the CRS-host path
    /// ([`Self::take_unreported`]) is unchanged.
    pub const fn take_xml_condition(&mut self) -> Option<Uninspectable> {
        let xml = &mut self.findings.xml;
        if xml.decided {
            return None;
        }
        let met = match (xml.encoding, xml.entity) {
            (Some(offset), _) => Uninspectable {
                reason: UninspectableReason::XmlEncoding,
                offset,
            },
            (None, Some(offset)) => Uninspectable {
                reason: UninspectableReason::XmlEntity,
                offset,
            },
            (None, None) => return None,
        };
        xml.decided = true;
        Some(met)
    }

    /// What happened since the last call, for the engine's counters.
    pub const fn take_signals(&mut self) -> StructuredSignals {
        mem::replace(
            &mut self.findings.pending,
            StructuredSignals {
                uninspectable: None,
                tolerated: false,
                sniffed_fallback: false,
            },
        )
    }

    /// Bytes the scanner holds between windows (open value, comment or text
    /// fragment, name path, container stack, cut code unit, XML carry and
    /// text overlap). Exists so tests can pin the memory bound.
    #[cfg(test)]
    fn retained_bytes(&self) -> usize {
        let transcoder = self
            .transcoder
            .as_ref()
            .map_or(0, |transcoder| transcoder.partial.len());
        let lexer = match &self.lexer {
            Lexer::Inactive => 0,
            Lexer::Json(json) => json.retained_bytes(),
            Lexer::Xml(xml) => xml.carry.len().saturating_add(xml.tail.len()),
            Lexer::Multipart(scanner) => scanner.retained_bytes(),
        };
        let mirror = self.mirror.as_ref().map_or(0, |mirror| mirror.retained_bytes());
        let xml_mirror = self
            .xml_mirror
            .as_ref()
            .map_or(0, |xml| xml.carry.len().saturating_add(xml.tail.len()));
        transcoder
            .saturating_add(lexer)
            .saturating_add(mirror)
            .saturating_add(xml_mirror)
    }
}

/// Scan a whole body held in one buffer: the streaming scanner fed once, so
/// the route, the encoding and the per-window caps are those of the body
/// phase.
pub fn scan_whole(content_type: Option<&str>, body: &[u8]) -> StructuredWindow {
    StructuredBodyScanner::new().feed(content_type, body, 0)
}

/// Lane 1's rendering of a whole body held in one buffer (B53 D8), for the
/// callers that carry no request state: the streaming scanner fed once with
/// the rendering requested, so it equals the window path's for a body that
/// fits in one window. `None` for a body that is not read as JSON or XML,
/// or that brought no member.
pub fn lane1_members_whole(content_type: Option<&str>, body: &[u8]) -> Option<(BodyRoute, String)> {
    let mut scanner = StructuredBodyScanner::new();
    scanner.set_crs_reads(false);
    scanner.request_lane1_members();
    let window = scanner.feed(content_type, body, 0);
    let rendered = window.lane1_members?;
    if scanner.xml_mirror.is_some() {
        // The XML mirror of a `multipart/` body: the members the XML route
        // rendered, as stateless callers read them before.
        return Some((BodyRoute::Xml, rendered));
    }
    matches!(window.route, BodyRoute::Json { .. } | BodyRoute::Xml).then_some((window.route, rendered))
}

/// `usize` to `u64`, saturating (lossless on every supported target).
fn len_u64(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).unwrap_or(u64::MAX)
}

/// `u64` reader position to `usize`, saturating.
fn to_usize(position: u64) -> usize {
    usize::try_from(position).unwrap_or(usize::MAX)
}

// ─── JSON string escapes (shared with Lane 1's unescaped target) ─────────────

/// Position inside a backslash escape.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Escape {
    #[default]
    Idle,
    /// Just read `\`.
    Backslash,
    /// Inside `\u`, with `len` hex digits collected so far.
    Unicode { len: u8, digits: [u8; 4] },
    /// Inside JSON5's `\x`, with `len` hex digits collected so far.
    Hex { len: u8, digits: [u8; 2] },
    /// Read `\` CR: an LF next belongs to the same line continuation.
    AfterCr,
    /// Read `\` and the first `seen` bytes of U+2028 / U+2029 (`E2 80`).
    LineSeparator { seen: u8 },
}

/// Whether [`EscapeDecoder::step`] used the byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EscapeStep {
    Consumed,
    /// The escape was abandoned; the byte is ordinary text and must be read
    /// again with the decoder idle.
    Reprocess,
}

/// Decodes JSON backslash escapes exactly once, left to right, resumable byte
/// by byte so an escape split across two windows still decodes.
///
/// Lenient where origins are: surrogate pairs combine, a lone surrogate
/// becomes U+FFFD, an unknown escape `\q` becomes `q`, and an unfinished
/// `\u12` becomes `u12`. JSON5's escapes decode as JSON5 reads them: `\xHH`
/// is U+00HH, and `\` before LF, CR, CR LF, U+2028 or U+2029 is a line
/// continuation that decodes to nothing.
#[derive(Debug, Clone, Copy, Default)]
struct EscapeDecoder {
    escape: Escape,
    /// A high surrogate waiting for its low half.
    high: Option<u16>,
    /// Something outside RFC 8259 was decoded since the last
    /// [`Self::take_deviation`].
    deviated: bool,
}

impl EscapeDecoder {
    const fn is_idle(&self) -> bool {
        matches!(self.escape, Escape::Idle)
    }

    /// A `\` was read with the decoder idle.
    const fn begin(&mut self) {
        self.escape = Escape::Backslash;
    }

    const fn take_deviation(&mut self) -> bool {
        mem::replace(&mut self.deviated, false)
    }

    /// Emit U+FFFD for a high surrogate nothing paired.
    fn flush_high(&mut self, out: &mut Vec<u8>) {
        if self.high.take().is_some() {
            self.deviated = true;
            out.extend_from_slice(REPLACEMENT.as_bytes());
        }
    }

    /// Append a run of unescaped bytes.
    fn raw(&mut self, run: &[u8], out: &mut Vec<u8>) {
        if run.is_empty() {
            return;
        }
        self.flush_high(out);
        out.extend_from_slice(run);
    }

    /// One byte while an escape is open.
    fn step(&mut self, b: u8, out: &mut Vec<u8>) -> EscapeStep {
        match self.escape {
            Escape::Idle => self.raw(&[b], out),
            Escape::Backslash => self.after_backslash(b, out),
            Escape::Unicode { len, mut digits } => {
                if !b.is_ascii_hexdigit() {
                    self.abandon_unicode(len, digits, out);
                    return EscapeStep::Reprocess;
                }
                if let Some(slot) = digits.get_mut(usize::from(len)) {
                    *slot = b;
                }
                if len >= 3 {
                    self.escape = Escape::Idle;
                    self.code_unit(hex_u16(digits), out);
                } else {
                    self.escape = Escape::Unicode { len: len + 1, digits };
                }
            }
            Escape::Hex { len, mut digits } => {
                if !b.is_ascii_hexdigit() {
                    self.abandon_hex(len, digits, out);
                    return EscapeStep::Reprocess;
                }
                if let Some(slot) = digits.get_mut(usize::from(len)) {
                    *slot = b;
                }
                if len >= 1 {
                    let [high, low] = digits;
                    self.escape = Escape::Idle;
                    self.deviated = true;
                    self.flush_high(out);
                    push_char(out, char::from_u32(u32::from(hex_u16([b'0', b'0', high, low]))));
                } else {
                    self.escape = Escape::Hex { len: len + 1, digits };
                }
            }
            Escape::AfterCr => {
                self.escape = Escape::Idle;
                if b != b'\n' {
                    return EscapeStep::Reprocess;
                }
            }
            Escape::LineSeparator { seen } => match (seen, b) {
                (1, 0x80) => self.escape = Escape::LineSeparator { seen: 2 },
                (2, 0xA8 | 0xA9) => self.escape = Escape::Idle,
                _ => {
                    self.abandon_line_separator(seen, out);
                    return EscapeStep::Reprocess;
                }
            },
        }
        EscapeStep::Consumed
    }

    /// The byte after `\`. JSON5's escapes are deviations: a line
    /// continuation decodes to nothing, so a pending high surrogate still
    /// pairs with what follows it.
    fn after_backslash(&mut self, b: u8, out: &mut Vec<u8>) {
        let next = match b {
            b'u' => Escape::Unicode { len: 0, digits: [0; 4] },
            b'x' => Escape::Hex { len: 0, digits: [0; 2] },
            b'\n' => Escape::Idle,
            b'\r' => Escape::AfterCr,
            0xE2 => Escape::LineSeparator { seen: 1 },
            _ => {
                self.flush_high(out);
                out.push(self.simple_escape(b));
                Escape::Idle
            }
        };
        if matches!(b, b'x' | b'\n' | b'\r' | 0xE2) {
            self.deviated = true;
        }
        self.escape = next;
    }

    /// The byte after `\` for every escape but `\u`.
    const fn simple_escape(&mut self, b: u8) -> u8 {
        match b {
            b'b' => 0x08,
            b'f' => 0x0C,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'"' | b'\\' | b'/' => b,
            other => {
                // `\q` is not JSON; origins that accept it read `q`.
                self.deviated = true;
                other
            }
        }
    }

    /// `\u` followed by fewer than four hex digits: keep what was written,
    /// minus the backslash.
    fn abandon_unicode(&mut self, len: u8, digits: [u8; 4], out: &mut Vec<u8>) {
        self.escape = Escape::Idle;
        self.deviated = true;
        self.flush_high(out);
        out.push(b'u');
        out.extend(digits.iter().take(usize::from(len)));
    }

    /// `\x` followed by fewer than two hex digits: keep what was written,
    /// minus the backslash.
    fn abandon_hex(&mut self, len: u8, digits: [u8; 2], out: &mut Vec<u8>) {
        self.escape = Escape::Idle;
        self.deviated = true;
        self.flush_high(out);
        out.push(b'x');
        out.extend(digits.iter().take(usize::from(len)));
    }

    /// `\` and the start of a three-byte character that is not U+2028 /
    /// U+2029: an unknown escape, so the backslash goes and the bytes stay.
    fn abandon_line_separator(&mut self, seen: u8, out: &mut Vec<u8>) {
        self.escape = Escape::Idle;
        self.deviated = true;
        self.flush_high(out);
        out.extend([0xE2, 0x80].iter().take(usize::from(seen)));
    }

    /// One decoded UTF-16 code unit.
    fn code_unit(&mut self, unit: u16, out: &mut Vec<u8>) {
        match unit {
            0xD800..=0xDBFF => {
                self.flush_high(out);
                self.high = Some(unit);
            }
            0xDC00..=0xDFFF => {
                if let Some(high) = self.high.take() {
                    let code = 0x1_0000 + ((u32::from(high) - 0xD800) << 10) + (u32::from(unit) - 0xDC00);
                    push_char(out, char::from_u32(code));
                } else {
                    self.deviated = true;
                    out.extend_from_slice(REPLACEMENT.as_bytes());
                }
            }
            _ => {
                self.flush_high(out);
                push_char(out, char::from_u32(u32::from(unit)));
            }
        }
    }

    /// The text ended with an escape open.
    fn finish(&mut self, out: &mut Vec<u8>) {
        match self.escape {
            Escape::Idle => {}
            Escape::Backslash => {
                self.escape = Escape::Idle;
                out.push(b'\\');
            }
            Escape::Unicode { len, digits } => self.abandon_unicode(len, digits, out),
            Escape::Hex { len, digits } => self.abandon_hex(len, digits, out),
            Escape::AfterCr => self.escape = Escape::Idle,
            Escape::LineSeparator { seen } => self.abandon_line_separator(seen, out),
        }
        self.flush_high(out);
    }
}

/// Four ASCII hex digits to their value (non-digits count as zero; the caller
/// only passes digits).
fn hex_u16(digits: [u8; 4]) -> u16 {
    digits.iter().fold(0u16, |acc, d| {
        let nibble = match d {
            b'0'..=b'9' => d - b'0',
            b'a'..=b'f' => d - b'a' + 10,
            b'A'..=b'F' => d - b'A' + 10,
            _ => 0,
        };
        (acc << 4) | u16::from(nibble)
    })
}

fn push_char(out: &mut Vec<u8>, c: Option<char>) {
    let c = c.unwrap_or('\u{FFFD}');
    let mut buf = [0u8; 4];
    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
}

/// Decode every JSON backslash escape in `text` once — `\"`, `\\`, `\/`,
/// `\b`, `\f`, `\n`, `\r`, `\t` and `\uXXXX` (pairs combined, lone surrogates
/// to U+FFFD, an unknown `\q` to `q`), plus JSON5's `\xHH` and line
/// continuations.
///
/// `None` unless an escape changed the text, so a body without one costs a
/// single byte search. Quoting-agnostic: it reads the whole text, so a
/// single-quoted or broken document is decoded too. This is Lane 1's view of
/// what a JSON origin reads, and shares its decoder with the CRS scanner.
pub fn json_unescape_once(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    if !bytes.contains(&b'\\') {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut decoder = EscapeDecoder::default();
    let mut rest = bytes;
    while !rest.is_empty() {
        if decoder.is_idle() {
            let Some(at) = rest.iter().position(|&b| b == b'\\') else {
                decoder.raw(rest, &mut out);
                break;
            };
            let (run, tail) = rest.split_at_checked(at).unwrap_or((rest, &[]));
            decoder.raw(run, &mut out);
            decoder.begin();
            rest = tail.get(1..).unwrap_or_default();
        } else if let Some((&b, tail)) = rest.split_first()
            && decoder.step(b, &mut out) == EscapeStep::Consumed
        {
            rest = tail;
        }
    }
    decoder.finish(&mut out);
    if out == bytes {
        return None;
    }
    Some(match String::from_utf8(out) {
        Ok(text) => text,
        Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
    })
}

// ─── JSON scanner ─────────────────────────────────────────────────────────────

/// JSON whitespace: RFC 8259's four, plus RS (JSON text sequences, RFC 7464)
/// and the vertical tab and form feed JSON5 accepts.
const fn is_json_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x1E | 0x0B | 0x0C)
}

/// A byte of a bare token: a number, `true`/`false`/`null`, `NaN`,
/// `Infinity`, hex, `undefined`, or an unquoted key.
const fn is_bare(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'-' | b'.' | b'$')
}

const fn starts_value(b: u8) -> bool {
    matches!(b, b'{' | b'[' | b'"' | b'\'') || is_bare(b)
}

/// A bare token RFC 8259 allows: `true`, `false`, or a number.
fn is_standard_scalar(token: &[u8]) -> bool {
    if matches!(token, b"true" | b"false") {
        return true;
    }
    let digits = token.strip_prefix(b"-").unwrap_or(token);
    let (int, rest) = split_digits(digits);
    if int.is_empty() || (int.len() > 1 && int.starts_with(b"0")) {
        return false;
    }
    let rest = match rest.strip_prefix(b".") {
        Some(frac) => {
            let (digits, rest) = split_digits(frac);
            if digits.is_empty() {
                return false;
            }
            rest
        }
        None => rest,
    };
    let rest = match rest.strip_prefix(b"e").or_else(|| rest.strip_prefix(b"E")) {
        Some(exp) => {
            let exp = exp.strip_prefix(b"+").or_else(|| exp.strip_prefix(b"-")).unwrap_or(exp);
            let (digits, rest) = split_digits(exp);
            if digits.is_empty() {
                return false;
            }
            rest
        }
        None => rest,
    };
    rest.is_empty()
}

fn split_digits(bytes: &[u8]) -> (&[u8], &[u8]) {
    let n = bytes.iter().take_while(|b| b.is_ascii_digit()).count();
    bytes.split_at_checked(n).unwrap_or((bytes, &[]))
}

/// The prefixes a lenient parser strips from a response-style body before
/// its first value (Gson strips the first); `)]}',` is the first plus the
/// comma [`JsonScanner::detect`] accepts after it.
const XSSI_PREFIXES: [&[u8]; 3] = [b")]}'", b"for(;;);", b"while(1);"];

/// What opens a body for the JSON scanner, by how the body was routed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Opening {
    /// Routed by its type: any value may open it, after comments.
    Routed,
    /// Sniffed: `{` or `[` opens it, after whitespace (NUL bytes, Unicode
    /// whitespace and U+FEFF included), comments and XSSI prefixes; anything
    /// else means it is not JSON.
    Json,
    /// As [`Self::Json`], and `<` hands the body to the XML scanner.
    JsonOrXml,
    /// As [`Self::Json`], and `"` or `'` opens a root string: an envelope
    /// stream, which Json.NET reads as a string after skipping its NULs.
    JsonOrString,
    /// Routed to XML by its type: `{` or `[` opens sniffed JSON, and any
    /// other byte hands the body to the XML scanner.
    XmlUnlessJson,
}

/// Where the JSON scanner is in the document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JsonMode {
    /// Before the first value: BOM, whitespace, comments and, when sniffing,
    /// XSSI prefixes.
    Detect,
    /// Inside the first top-level value.
    Value,
    /// After the first value: further values are parsed (NDJSON, JSON-seq).
    Trailing,
    /// Literal extraction: every quoted literal becomes an anonymous member,
    /// and the rest of the body is inspected as text.
    Extract,
    /// Not JSON: a sniff that failed.
    Off,
    /// The body is XML from the first significant byte on.
    Xml,
}

/// The lexer's position between or inside tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lex {
    Between,
    /// Inside a string opened by this quote byte.
    Str(u8),
    Bare,
    /// Read `/`, expecting `/` or `*`.
    Slash,
    /// Inside a `//` comment.
    LineComment,
    /// Inside a `/* */` comment; `true` right after a `*`.
    BlockComment(bool),
    /// Inside the XSSI prefix `XSSI_PREFIXES[which]`, `matched` bytes in.
    Prefix {
        which: u8,
        matched: u8,
    },
    /// Before a sniffed body's first value: a multi-byte UTF-8 character,
    /// `have` of its bytes collected so far.
    Wide {
        bytes: [u8; 4],
        have: u8,
    },
}

/// What the open token becomes when it closes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Leaf {
    Key,
    Value,
    /// A literal found by literal extraction: an anonymous member.
    Literal,
}

/// The next token a container accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expect {
    ObjKey { after_comma: bool },
    ObjColon,
    ObjValue,
    ObjNext,
    ArrValue { after_comma: bool },
    ArrNext,
}

#[derive(Debug, Clone, Copy)]
struct Frame {
    expect: Expect,
    /// A member was emitted somewhere below this container.
    emitted: bool,
}

/// The object keys on the way down to the current position, which name a
/// leaf the way `msc_json.c` does: keys joined by `.`, array elements named
/// by their array's key, and no synthetic prefix on a top-level key.
///
/// The names matter as much as the values, and rules depend on them:
/// `{"a":{"b":"x"}}` yields `a.b = x` exactly as upstream, and CRS-942290
/// catches `{"$not": …}` through `ARGS_NAMES`, never through the value.
/// Numbers and booleans become members too (upstream adds them through the
/// same `json_add_argument`); `null` is skipped, because upstream's member for
/// it is empty and an empty value cannot match any CRS pattern.
#[derive(Debug, Clone, Default)]
struct NamePath {
    /// `(depth of the object, its current key)`, in increasing depth.
    segs: VecDeque<(u16, String)>,
    /// Sum of the key lengths in `segs`.
    key_bytes: usize,
    cache: String,
    dirty: bool,
    /// Depth of an object whose current key was longer than
    /// [`JSON_KEY_NAME_BYTES`]: Lane 1 does not name its value (B53 D8).
    long_at: Option<u16>,
}

impl NamePath {
    /// Bytes of the joined name.
    fn joined_len(&self) -> usize {
        self.key_bytes.saturating_add(self.segs.len().saturating_sub(1))
    }

    /// Forget the keys of every object at `depth` or deeper.
    fn truncate_from(&mut self, depth: u16) {
        if self.long_at.is_some_and(|long| long >= depth) {
            self.long_at = None;
        }
        while let Some((d, key)) = self.segs.back() {
            if *d < depth {
                break;
            }
            self.key_bytes = self.key_bytes.saturating_sub(key.len());
            self.segs.pop_back();
            self.dirty = true;
        }
    }

    /// The object at `depth` read `key`.
    fn set(&mut self, depth: u16, key: String) {
        self.truncate_from(depth);
        self.key_bytes = self.key_bytes.saturating_add(key.len());
        self.segs.push_back((depth, key));
        // Shorten from the left, never dropping the leaf's own key.
        while self.joined_len() > JSON_NAME_MAX_BYTES && self.segs.len() > 1 {
            if let Some((_, front)) = self.segs.pop_front() {
                self.key_bytes = self.key_bytes.saturating_sub(front.len());
            }
        }
        self.dirty = true;
    }

    fn is_empty(&self) -> bool {
        self.segs.is_empty()
    }

    /// The object at `depth` read a key longer than [`JSON_KEY_NAME_BYTES`].
    const fn mark_long(&mut self, depth: u16) {
        self.long_at = Some(depth);
    }

    /// Lane 1's name for a value in the object at `depth`: the key it read
    /// last. `""` when the innermost container is not an object (an array
    /// element), and when that key was longer than [`JSON_KEY_NAME_BYTES`]:
    /// its whole text is an entry of its own just before, so naming the
    /// value too would render its first bytes twice.
    fn leaf_key(&self, depth: u16) -> &str {
        if self.long_at == Some(depth) {
            return "";
        }
        self.segs
            .back()
            .filter(|(d, _)| *d == depth)
            .map_or("", |(_, key)| key.as_str())
    }

    fn name(&mut self) -> &str {
        if self.dirty {
            self.cache.clear();
            for (i, (_, key)) in self.segs.iter().enumerate() {
                if i > 0 {
                    self.cache.push('.');
                }
                self.cache.push_str(key);
            }
            self.dirty = false;
        }
        &self.cache
    }

    #[cfg(test)]
    const fn retained_bytes(&self) -> usize {
        self.key_bytes.saturating_add(self.cache.len())
    }
}

/// Text inspected as anonymous members, JSON-unescaped once and fragmented
/// like a long value: the content of a comment, and, in literal extraction,
/// the rest of the body.
#[derive(Debug, Clone, Default)]
struct RawText {
    buf: Vec<u8>,
    /// Bytes arrived since the last emission.
    fresh: bool,
    /// The text is the rest of the body in literal extraction. Lane 1 reads
    /// it already, whole, as the `body` and `body(json-unescaped)` targets,
    /// and its extracted literals are rendered one by one; rendering the
    /// text as well would cost the window's bytes a second time (B53 D8).
    extraction: bool,
}

impl RawText {
    fn push(&mut self, mut bytes: &[u8], out: &mut Emitter) {
        while !bytes.is_empty() {
            let room = FRAGMENT_BYTES.saturating_sub(self.buf.len()).max(1);
            let (head, tail) = bytes.split_at_checked(room.min(bytes.len())).unwrap_or((bytes, &[]));
            self.buf.extend_from_slice(head);
            self.fresh = true;
            bytes = tail;
            if self.buf.len() >= FRAGMENT_BYTES {
                self.flush(out);
            }
        }
    }

    /// Emit what arrived since the last emission, after the overlap the last
    /// one left, and keep a new overlap. A character cut by the window end
    /// waits for the next fragment.
    fn flush(&mut self, out: &mut Emitter) {
        if !self.fresh {
            return;
        }
        let whole = self.buf.len() - incomplete_utf8_tail(&self.buf);
        let Some(head) = self.buf.get(..whole).filter(|head| !head.is_empty()) else {
            return;
        };
        let text = String::from_utf8_lossy(head);
        let value = json_unescape_once(&text).unwrap_or_else(|| text.into_owned());
        if !self.extraction {
            out.lane1_entry("", &value);
        }
        out.member("", value);
        self.fresh = false;
        if self.buf.len() > FRAGMENT_OVERLAP_BYTES {
            let mut cut = self.buf.len() - FRAGMENT_OVERLAP_BYTES;
            while self.buf.get(cut).is_some_and(|b| (b & 0xC0) == 0x80) {
                cut += 1;
            }
            self.buf.drain(..cut);
        }
    }

    /// The text ended: emit the rest and forget it.
    fn close(&mut self, out: &mut Emitter) {
        self.flush(out);
        self.buf.clear();
        self.fresh = false;
    }
}

/// Collects one window's members and enforces the per-window caps.
#[derive(Debug, Default)]
struct Emitter {
    args: Vec<(String, String)>,
    name_bytes: usize,
    /// Everything past the caps, as `key=value` entries joined by
    /// [`FOLD_SEPARATOR`].
    fold: String,
    folding: bool,
    /// The fold ends with `key=` and the next value belongs to it.
    after_key: bool,
    /// Lane 1's rendering of the window, when requested (B53 D8).
    lane1: Option<String>,
    /// A window that folds is counted (the CRS reads its members).
    count_folds: bool,
}

impl Emitter {
    /// One entry of Lane 1's rendering, when it is requested.
    fn lane1_entry(&mut self, name: &str, value: &str) {
        if let Some(out) = &mut self.lane1 {
            push_lane1_entry(out, name, value);
        }
    }

    const fn folding(&self) -> bool {
        self.folding
    }

    /// A named member, or a fold entry once a cap is reached.
    fn member(&mut self, name: &str, value: String) {
        if !self.folding {
            let name_bytes = self.name_bytes.saturating_add(name.len());
            if self.args.len() < MAX_JSON_ARGS && name_bytes <= JSON_NAME_BYTES_PER_WINDOW {
                self.name_bytes = name_bytes;
                self.args.push((name.to_owned(), value));
                return;
            }
            self.folding = true;
            if !name.is_empty() {
                self.key(name);
            }
        }
        self.fold_value(&value);
    }

    fn fold_value(&mut self, value: &str) {
        if !self.after_key && !self.fold.is_empty() {
            self.fold.push_str(FOLD_SEPARATOR);
        }
        self.fold.push_str(value);
        self.after_key = false;
    }

    /// A key read while folding goes into the fold where it was read, so the
    /// fold never repeats a key and stays bounded by the window's own bytes.
    fn key(&mut self, key: &str) {
        if !self.folding {
            return;
        }
        if !self.fold.is_empty() {
            self.fold.push_str(FOLD_SEPARATOR);
        }
        self.fold.push_str(key);
        self.fold.push('=');
        self.after_key = true;
    }

    fn finish(mut self) -> Vec<(String, String)> {
        if !self.fold.is_empty() {
            if self.count_folds {
                // Existing label, now meaning "folded in a window".
                metrics::record_budget_event(BudgetEvent::CrsJsonArgsExceeded);
            }
            self.args.push((String::new(), self.fold));
        }
        self.args
    }
}

/// The resumable JSON lexer and its container stack.
#[derive(Debug, Clone)]
struct JsonScanner {
    opening: Opening,
    /// The first top-level value is complete; errors no longer count.
    first_done: bool,
    mode: JsonMode,
    lex: Lex,
    leaf: Leaf,
    stack: Vec<Frame>,
    escape: EscapeDecoder,
    /// Decoded bytes of the open token.
    text: Vec<u8>,
    /// The open key is longer than [`JSON_KEY_NAME_BYTES`].
    long_key: bool,
    /// The first [`JSON_KEY_NAME_BYTES`] of a long key.
    key_head: Vec<u8>,
    path: NamePath,
    /// The open comment's text, or in literal extraction the body's.
    raw: RawText,
    /// Lexer position where literal extraction began.
    extract_at: u64,
    /// The XSSI prefix `)]}'` was just read: one `,` may follow it.
    after_xssi: bool,
    /// How this scanner's members are named in Lane 1's rendering.
    lane1_names: Lane1Names,
}

/// How a JSON scanner names its members in Lane 1's rendering (B53 D8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lane1Names {
    /// A leaf by its own key.
    ByKey,
    /// Every member anonymous: the zero-byte UTF-8 reading.
    Anonymous,
}

impl JsonScanner {
    fn new(opening: Opening) -> Self {
        Self {
            opening,
            first_done: false,
            mode: JsonMode::Detect,
            lex: Lex::Between,
            leaf: Leaf::Value,
            stack: Vec::new(),
            escape: EscapeDecoder::default(),
            text: Vec::new(),
            long_key: false,
            key_head: Vec::new(),
            path: NamePath::default(),
            raw: RawText::default(),
            extract_at: 0,
            after_xssi: false,
            lane1_names: Lane1Names::ByKey,
        }
    }

    /// A sniff that failed: the body is not JSON, and nothing more is read.
    const fn is_off(&self) -> bool {
        matches!(self.mode, JsonMode::Off)
    }

    /// Read as JSON by sniffing rather than by its type.
    const fn sniffed(&self) -> bool {
        !matches!(self.opening, Opening::Routed)
    }

    /// A routed body, or a sniffed one whose first significant byte opened a
    /// JSON document.
    const fn is_json(&self) -> bool {
        !self.sniffed() || matches!(self.mode, JsonMode::Value | JsonMode::Trailing | JsonMode::Extract)
    }

    #[cfg(test)]
    const fn retained_bytes(&self) -> usize {
        self.text
            .len()
            .saturating_add(self.key_head.len())
            .saturating_add(self.raw.buf.len())
            .saturating_add(self.stack.len().saturating_mul(mem::size_of::<Frame>()))
            .saturating_add(self.path.retained_bytes())
    }

    /// Lex `new`, whose first byte sits at lexer position `abs`. Returns
    /// where in `new` the body turned out to be XML, if it did.
    fn feed(&mut self, new: &[u8], abs: u64, out: &mut Emitter, f: &mut Findings) -> Option<usize> {
        if self.mode == JsonMode::Xml {
            return Some(0);
        }
        let mut at = if abs == 0 { self.start_of_body(new, f) } else { 0 };
        while let Some(rest) = new.get(at..).filter(|rest| !rest.is_empty()) {
            let pos = abs.saturating_add(u64::try_from(at).unwrap_or(u64::MAX));
            let used = self.step(rest, pos, out, f);
            if self.mode == JsonMode::Xml {
                return Some(at);
            }
            // Every other handler consumes at least one byte of a non-empty
            // slice; the `max` keeps the loop finite even if one ever did not.
            at = at.saturating_add(used.max(1));
        }
        if self.mode == JsonMode::Extract {
            // Every byte from the extraction point on, inside quotes or not.
            let from = to_usize(self.extract_at.saturating_sub(abs));
            self.raw.push(new.get(from..).unwrap_or_default(), out);
        }
        self.end_of_window(out);
        None
    }

    /// A UTF-8 byte-order mark at the start of the body.
    fn start_of_body(&self, new: &[u8], f: &mut Findings) -> usize {
        if new.starts_with(UTF8_BOM) {
            self.tolerate(f);
            return UTF8_BOM.len();
        }
        0
    }

    fn step(&mut self, rest: &[u8], pos: u64, out: &mut Emitter, f: &mut Findings) -> usize {
        match self.lex {
            Lex::Str(quote) => self.string(rest, quote, out, f),
            Lex::Bare => self.bare(rest, pos, out, f),
            Lex::Slash => self.slash(rest, pos, f),
            Lex::LineComment => self.line_comment(rest, out),
            Lex::BlockComment(star) => self.block_comment(rest, star, out),
            Lex::Prefix { which, matched } => self.prefix(rest, which, matched),
            Lex::Wide { bytes, have } => self.wide(rest, bytes, have),
            Lex::Between => match self.mode {
                JsonMode::Detect => self.detect(rest, pos, out, f),
                JsonMode::Value | JsonMode::Trailing => self.structural(rest, pos, out, f),
                JsonMode::Extract => self.extract(rest),
                JsonMode::Off | JsonMode::Xml => rest.len(),
            },
        }
    }

    const fn tolerate(&self, f: &mut Findings) {
        if !self.sniffed() {
            f.tolerate();
        }
    }

    fn depth(&self) -> u16 {
        u16::try_from(self.stack.len()).unwrap_or(u16::MAX)
    }

    fn expects_key(&self) -> bool {
        matches!(self.stack.last(), Some(frame) if matches!(frame.expect, Expect::ObjKey { .. }))
    }

    fn expects_value(&self) -> bool {
        self.stack
            .last()
            .map_or(matches!(self.mode, JsonMode::Value | JsonMode::Trailing), |frame| {
                matches!(frame.expect, Expect::ObjValue | Expect::ArrValue { .. })
            })
    }

    /// A run of whitespace; flags the non-RFC whitespace bytes.
    fn whitespace(&self, rest: &[u8], f: &mut Findings) -> usize {
        let n = rest.iter().take_while(|b| is_json_ws(**b)).count();
        if rest.iter().take(n).any(|b| matches!(b, 0x1E | 0x0B | 0x0C)) {
            self.tolerate(f);
        }
        n
    }

    /// Before the first value.
    fn detect(&mut self, rest: &[u8], pos: u64, out: &mut Emitter, f: &mut Findings) -> usize {
        let Some(&b) = rest.first() else {
            return 0;
        };
        if is_json_ws(b) {
            return self.whitespace(rest, f);
        }
        if matches!(self.opening, Opening::Json | Opening::JsonOrXml | Opening::JsonOrString) {
            // What Json.NET also skips before a value: NUL bytes, and any
            // Unicode whitespace or U+FEFF (see `wide`).
            if b == 0 {
                return rest.iter().take_while(|b| **b == 0).count();
            }
            if matches!(b, 0xC2..=0xF4) {
                self.lex = Lex::Wide {
                    bytes: [b, 0, 0, 0],
                    have: 1,
                };
                return 1;
            }
        }
        let after_xssi = mem::take(&mut self.after_xssi);
        match self.opening {
            Opening::Routed => {
                if b == b'/' {
                    self.tolerate(f);
                    self.lex = Lex::Slash;
                    return 1;
                }
                if starts_value(b) {
                    self.mode = JsonMode::Value;
                    return self.structural(rest, pos, out, f);
                }
                self.error(rest, pos, f)
            }
            _ if matches!(b, b'{' | b'[') => {
                self.mode = JsonMode::Value;
                self.structural(rest, pos, out, f)
            }
            Opening::XmlUnlessJson => {
                self.mode = JsonMode::Xml;
                0
            }
            Opening::JsonOrXml if b == b'<' => {
                self.mode = JsonMode::Xml;
                0
            }
            Opening::JsonOrString if matches!(b, b'"' | b'\'') => {
                self.mode = JsonMode::Value;
                self.structural(rest, pos, out, f)
            }
            Opening::Json | Opening::JsonOrXml | Opening::JsonOrString => {
                self.before_sniffed_value(rest, b, after_xssi)
            }
        }
    }

    /// A sniffed body before its first value: a comment or an XSSI prefix
    /// may come first, as lenient parsers allow. Any other byte means the
    /// body is not JSON, and it keeps the raw-body surfaces only.
    fn before_sniffed_value(&mut self, rest: &[u8], b: u8, after_xssi: bool) -> usize {
        if b == b'/' {
            self.lex = Lex::Slash;
            return 1;
        }
        if b == b',' && after_xssi {
            return 1;
        }
        let which = XSSI_PREFIXES
            .iter()
            .position(|prefix| prefix.first() == Some(&b))
            .and_then(|which| u8::try_from(which).ok());
        if let Some(which) = which {
            self.lex = Lex::Prefix { which, matched: 1 };
            return 1;
        }
        self.mode = JsonMode::Off;
        rest.len()
    }

    /// A multi-byte UTF-8 character before a sniffed body's first value,
    /// collected across window ends. Unicode whitespace (`char::is_whitespace`,
    /// the set .NET's `char.IsWhiteSpace` accepts) and U+FEFF are skipped, as
    /// Json.NET skips them; any other character, or invalid UTF-8, means the
    /// body is not JSON.
    fn wide(&mut self, rest: &[u8], mut bytes: [u8; 4], have: u8) -> usize {
        let len: usize = match bytes.first() {
            Some(0xC2..=0xDF) => 2,
            Some(0xE0..=0xEF) => 3,
            _ => 4,
        };
        let have = usize::from(have);
        let take = len.saturating_sub(have).min(rest.len());
        for (slot, b) in bytes.iter_mut().skip(have).zip(rest.iter().take(take)) {
            *slot = *b;
        }
        let have = have.saturating_add(take);
        if have < len {
            self.lex = Lex::Wide {
                bytes,
                have: u8::try_from(have).unwrap_or(u8::MAX),
            };
            return take;
        }
        self.lex = Lex::Between;
        let character = bytes
            .get(..len)
            .and_then(|sequence| std::str::from_utf8(sequence).ok())
            .and_then(|text| text.chars().next());
        if character.is_some_and(|c| c.is_whitespace() || c == '\u{FEFF}') {
            return take;
        }
        self.mode = JsonMode::Off;
        rest.len()
    }

    /// Inside an XSSI prefix.
    fn prefix(&mut self, rest: &[u8], which: u8, matched: u8) -> usize {
        let prefix = XSSI_PREFIXES.get(usize::from(which)).copied().unwrap_or_default();
        let want = prefix.get(usize::from(matched)..).unwrap_or_default();
        let n = want.len().min(rest.len());
        if rest.get(..n) != want.get(..n) {
            self.lex = Lex::Between;
            self.mode = JsonMode::Off;
            return rest.len();
        }
        if n < want.len() {
            let matched = matched.saturating_add(u8::try_from(n).unwrap_or(u8::MAX));
            self.lex = Lex::Prefix { which, matched };
        } else {
            self.lex = Lex::Between;
            self.after_xssi = which == 0;
        }
        n
    }

    /// Between tokens inside (or after) a value.
    fn structural(&mut self, rest: &[u8], pos: u64, out: &mut Emitter, f: &mut Findings) -> usize {
        let Some(&b) = rest.first() else {
            return 0;
        };
        if is_json_ws(b) {
            return self.whitespace(rest, f);
        }
        if self.mode == JsonMode::Trailing && self.stack.is_empty() {
            // Anything after the first value is a deviation; a byte that
            // cannot start another value ends structured parsing for good.
            self.tolerate(f);
            if !starts_value(b) && b != b'/' {
                self.begin_extract(pos);
                return self.extract(rest);
            }
        }
        match b {
            b'/' => {
                self.tolerate(f);
                self.lex = Lex::Slash;
                1
            }
            b'{' | b'[' => self.open(b, rest, pos, f),
            b'}' | b']' => self.close(b, rest, pos, out, f),
            b':' => self.colon(rest, pos, f),
            b',' => self.comma(rest, pos, f),
            b'"' | b'\'' => self.start_token(Lex::Str(b), rest, pos, out, f),
            _ if is_bare(b) => self.start_token(Lex::Bare, rest, pos, out, f),
            _ => self.error(rest, pos, f),
        }
    }

    fn open(&mut self, b: u8, rest: &[u8], pos: u64, f: &mut Findings) -> usize {
        if !self.expects_value() {
            return self.error(rest, pos, f);
        }
        if self.stack.len() >= JSON_MAX_DEPTH {
            self.fail(UninspectableReason::JsonDepth, pos, f);
            return self.extract(rest);
        }
        let expect = if b == b'{' {
            Expect::ObjKey { after_comma: false }
        } else {
            Expect::ArrValue { after_comma: false }
        };
        self.stack.push(Frame { expect, emitted: false });
        1
    }

    fn close(&mut self, b: u8, rest: &[u8], pos: u64, out: &mut Emitter, f: &mut Findings) -> usize {
        let fits = match (b, self.stack.last().map(|frame| frame.expect)) {
            (b'}', Some(Expect::ObjKey { after_comma })) | (b']', Some(Expect::ArrValue { after_comma })) => {
                if after_comma {
                    self.tolerate(f);
                }
                true
            }
            (b'}', Some(Expect::ObjNext)) | (b']', Some(Expect::ArrNext)) => true,
            _ => false,
        };
        if !fits {
            return self.error(rest, pos, f);
        }
        let depth = self.depth();
        let Some(frame) = self.stack.pop() else {
            return self.error(rest, pos, f);
        };
        self.path.truncate_from(depth);
        if !frame.emitted && !self.path.is_empty() {
            // An empty container still names a parameter: `{"$where": {}}`
            // must reach `ARGS_NAMES`.
            self.member_of(String::new(), true, false, out);
        } else if frame.emitted
            && let Some(parent) = self.stack.last_mut()
        {
            parent.emitted = true;
        }
        self.value_done();
        1
    }

    fn colon(&mut self, rest: &[u8], pos: u64, f: &mut Findings) -> usize {
        match self.stack.last_mut() {
            Some(frame) if frame.expect == Expect::ObjColon => {
                frame.expect = Expect::ObjValue;
                1
            }
            _ => self.error(rest, pos, f),
        }
    }

    fn comma(&mut self, rest: &[u8], pos: u64, f: &mut Findings) -> usize {
        let next = match self.stack.last().map(|frame| frame.expect) {
            Some(Expect::ObjNext) => Expect::ObjKey { after_comma: true },
            Some(Expect::ArrNext) => Expect::ArrValue { after_comma: true },
            _ => return self.error(rest, pos, f),
        };
        if let Some(frame) = self.stack.last_mut() {
            frame.expect = next;
        }
        1
    }

    /// Open a string or bare token where a key or a value is expected.
    fn start_token(&mut self, lex: Lex, rest: &[u8], pos: u64, out: &mut Emitter, f: &mut Findings) -> usize {
        let leaf = if self.expects_key() {
            Leaf::Key
        } else if self.expects_value() {
            Leaf::Value
        } else {
            return self.error(rest, pos, f);
        };
        if lex == Lex::Str(b'\'') {
            self.tolerate(f);
        }
        if leaf == Leaf::Key {
            // The previous sibling's key no longer names anything; a long
            // key's fragments are named by the parent path.
            self.path.truncate_from(self.depth());
        }
        self.leaf = leaf;
        self.text.clear();
        self.long_key = false;
        self.escape = EscapeDecoder::default();
        self.lex = lex;
        match lex {
            Lex::Bare => self.bare(rest, pos, out, f),
            _ => 1,
        }
    }

    /// A value completed: its container moves on, or the first top-level
    /// value is done.
    fn value_done(&mut self) {
        if let Some(frame) = self.stack.last_mut() {
            frame.expect = match frame.expect {
                Expect::ObjValue => Expect::ObjNext,
                Expect::ArrValue { .. } => Expect::ArrNext,
                other => other,
            };
        } else {
            self.first_done = true;
            self.mode = JsonMode::Trailing;
        }
    }

    /// A byte the dialect cannot place.
    fn error(&mut self, rest: &[u8], pos: u64, f: &mut Findings) -> usize {
        self.fail(UninspectableReason::JsonSyntax, pos, f);
        self.extract(rest)
    }

    /// Switch to literal extraction for the rest of the body. Inside the
    /// first value, a routed body records why and a sniffed one counts a
    /// fallback; after it, trailing data never counts.
    fn fail(&mut self, reason: UninspectableReason, pos: u64, f: &mut Findings) {
        self.begin_extract(pos);
        self.lex = Lex::Between;
        self.stack.clear();
        self.path = NamePath::default();
        if self.first_done {
            return;
        }
        if self.sniffed() {
            f.fall_back();
        } else {
            f.lose(reason, pos);
        }
    }

    /// Literal extraction from lexer position `pos` on.
    fn begin_extract(&mut self, pos: u64) {
        if self.mode != JsonMode::Extract {
            self.mode = JsonMode::Extract;
            self.extract_at = pos;
            self.raw.extraction = true;
        }
    }

    /// The caller skipped bytes, and the window after the gap starts at body
    /// offset `abs` and lexer position `at`: nothing structural can be
    /// trusted any more.
    fn desync(&mut self, abs: u64, at: u64, f: &mut Findings) {
        self.text.clear();
        self.escape = EscapeDecoder::default();
        self.lex = Lex::Between;
        self.stack.clear();
        self.path = NamePath::default();
        // What it held was emitted at the last window end.
        self.raw = RawText::default();
        if self.mode == JsonMode::Off {
            return;
        }
        if self.mode == JsonMode::Detect && self.opening == Opening::XmlUnlessJson {
            // An XML-typed body that showed nothing significant yet.
            f.lose(UninspectableReason::WindowDesync, abs);
            self.mode = JsonMode::Xml;
            return;
        }
        if !self.is_json() {
            self.mode = JsonMode::Off;
            return;
        }
        self.begin_extract(at);
        if self.sniffed() {
            f.fall_back();
        } else {
            f.lose(UninspectableReason::WindowDesync, abs);
        }
    }

    /// Literal extraction: skip to the next quote and open a literal.
    fn extract(&mut self, rest: &[u8]) -> usize {
        let Some(at) = rest.iter().position(|b| matches!(b, b'"' | b'\'')) else {
            return rest.len();
        };
        let quote = rest.get(at).copied().unwrap_or(b'"');
        self.leaf = Leaf::Literal;
        self.text.clear();
        self.long_key = false;
        self.escape = EscapeDecoder::default();
        self.lex = Lex::Str(quote);
        at.saturating_add(1)
    }

    /// Inside a string: copy runs, decode escapes, stop at the closing quote.
    fn string(&mut self, rest: &[u8], quote: u8, out: &mut Emitter, f: &mut Findings) -> usize {
        let mut used = 0usize;
        while let Some(tail) = rest.get(used..).filter(|tail| !tail.is_empty()) {
            if self.escape.is_idle() {
                let stop = tail.iter().position(|b| *b == quote || *b == b'\\');
                let run_len = stop.unwrap_or(tail.len());
                self.raw_run(tail.get(..run_len).unwrap_or_default(), out, f);
                used = used.saturating_add(run_len);
                let Some(&b) = stop.and_then(|i| tail.get(i)) else {
                    break;
                };
                used = used.saturating_add(1);
                if b == quote {
                    self.close_string(out, f);
                    break;
                }
                self.escape.begin();
            } else {
                let Some(&b) = tail.first() else {
                    break;
                };
                if self.escape.step(b, &mut self.text) == EscapeStep::Consumed {
                    used = used.saturating_add(1);
                }
                if self.escape.take_deviation() {
                    self.tolerate(f);
                }
                self.after_append(out);
            }
        }
        used
    }

    /// Unescaped string bytes.
    fn raw_run(&mut self, run: &[u8], out: &mut Emitter, f: &mut Findings) {
        if run.is_empty() {
            return;
        }
        if !self.sniffed() && !f.tolerated && run.iter().any(|b| *b < 0x20) {
            // A raw control character inside a string.
            f.tolerate();
        }
        self.escape.flush_high(&mut self.text);
        if self.escape.take_deviation() {
            self.tolerate(f);
        }
        self.append(run, out);
    }

    /// Append decoded bytes, emitting a fragment each time the open token
    /// reaches [`FRAGMENT_BYTES`].
    fn append(&mut self, mut run: &[u8], out: &mut Emitter) {
        while !run.is_empty() {
            let room = FRAGMENT_BYTES.saturating_sub(self.text.len()).max(1);
            let (head, tail) = run.split_at_checked(room.min(run.len())).unwrap_or((run, &[]));
            self.text.extend_from_slice(head);
            run = tail;
            self.after_append(out);
        }
    }

    fn after_append(&mut self, out: &mut Emitter) {
        if self.leaf == Leaf::Key && !self.long_key && self.text.len() > JSON_KEY_NAME_BYTES {
            self.long_key = true;
            self.key_head = self
                .text
                .get(..JSON_KEY_NAME_BYTES)
                .map(<[u8]>::to_vec)
                .unwrap_or_default();
        }
        if self.text.len() >= FRAGMENT_BYTES && self.flushable() {
            self.flush_fragment(out);
        }
    }

    /// Short keys are never emitted on their own: they become part of a name.
    fn flushable(&self) -> bool {
        self.leaf != Leaf::Key || self.long_key
    }

    fn close_string(&mut self, out: &mut Emitter, f: &mut Findings) {
        self.lex = Lex::Between;
        self.escape.flush_high(&mut self.text);
        if self.escape.take_deviation() {
            self.tolerate(f);
        }
        match self.leaf {
            Leaf::Key => self.key_done(out),
            Leaf::Value => {
                self.emit_token(out, f);
                self.value_done();
            }
            Leaf::Literal => self.emit_token(out, f),
        }
    }

    /// Inside a bare token.
    fn bare(&mut self, rest: &[u8], pos: u64, out: &mut Emitter, f: &mut Findings) -> usize {
        let len = rest.iter().take_while(|b| is_bare(**b)).count();
        self.append(rest.get(..len).unwrap_or_default(), out);
        let Some(after) = rest.get(len..).filter(|after| !after.is_empty()) else {
            // The token continues in the next window.
            return len;
        };
        self.close_bare(out, f);
        let pos = pos.saturating_add(u64::try_from(len).unwrap_or(u64::MAX));
        len.saturating_add(self.structural(after, pos, out, f))
    }

    fn close_bare(&mut self, out: &mut Emitter, f: &mut Findings) {
        self.lex = Lex::Between;
        if self.leaf == Leaf::Key {
            // An unquoted key.
            self.tolerate(f);
            self.key_done(out);
            return;
        }
        if self.text == b"null" {
            // Upstream's member for `null` is empty and matches nothing.
            self.text.clear();
        } else {
            if !is_standard_scalar(&self.text) {
                self.tolerate(f);
            }
            self.emit_token(out, f);
        }
        self.value_done();
    }

    /// A key closed: it names everything below it.
    fn key_done(&mut self, out: &mut Emitter) {
        let long = self.long_key;
        let head = if self.long_key {
            // The tail since the last fragment is still unread; the key is
            // emitted in full as a value under the parent path.
            let tail = String::from_utf8_lossy(&self.text).into_owned();
            self.text.clear();
            self.member(tail, true, out);
            mem::take(&mut self.key_head)
        } else {
            mem::take(&mut self.text)
        };
        self.long_key = false;
        let key = truncate_utf8(String::from_utf8_lossy(&head).into_owned(), JSON_KEY_NAME_BYTES);
        out.key(&key);
        self.path.set(self.depth(), key);
        if long {
            self.path.mark_long(self.depth());
        }
        if let Some(frame) = self.stack.last_mut() {
            frame.expect = Expect::ObjColon;
        }
    }

    /// A value or literal closed: emit it whole.
    fn emit_token(&mut self, out: &mut Emitter, f: &mut Findings) {
        let value = match String::from_utf8(mem::take(&mut self.text)) {
            Ok(value) => value,
            Err(err) => {
                // Invalid UTF-8 inside a string: lossy, as Go and Node read it.
                self.tolerate(f);
                String::from_utf8_lossy(err.as_bytes()).into_owned()
            }
        };
        let named = self.leaf != Leaf::Literal;
        self.member(value, named, out);
    }

    /// Emit the open token so far and keep its tail as the start of the next
    /// fragment.
    fn flush_fragment(&mut self, out: &mut Emitter) {
        // A multi-byte character cut by the window end stays in the buffer
        // and is emitted whole with the next fragment.
        let whole = self.text.len() - incomplete_utf8_tail(&self.text);
        let Some(head) = self.text.get(..whole).filter(|head| !head.is_empty()) else {
            return;
        };
        let value = String::from_utf8_lossy(head).into_owned();
        let named = self.leaf != Leaf::Literal;
        self.member(value, named, out);
        if self.text.len() > FRAGMENT_OVERLAP_BYTES {
            let mut cut = self.text.len() - FRAGMENT_OVERLAP_BYTES;
            while self.text.get(cut).is_some_and(|b| (b & 0xC0) == 0x80) {
                cut += 1;
            }
            self.text.drain(..cut);
        }
    }

    /// Emit the open token's text: a value, a literal, or a long key's own
    /// text.
    fn member(&mut self, value: String, named: bool, out: &mut Emitter) {
        let key_text = self.leaf == Leaf::Key;
        self.member_of(value, named, key_text, out);
    }

    fn member_of(&mut self, value: String, named: bool, key_text: bool, out: &mut Emitter) {
        if let Some(frame) = self.stack.last_mut() {
            frame.emitted = true;
        }
        // Lane 1 names a leaf by its own key only: an array element, a key's
        // own text and the anonymous readings are `=value` (B53 D8).
        let lane1_name = if !named || self.lane1_names == Lane1Names::Anonymous || key_text {
            ""
        } else {
            self.path.leaf_key(self.depth())
        };
        out.lane1_entry(lane1_name, &value);
        if !named {
            out.member("", value);
        } else if out.folding() {
            out.fold_value(&value);
        } else {
            out.member(self.path.name(), value);
        }
    }

    /// Every decoded byte of an open value, and every byte of an open
    /// comment or of the extracted text, is inspected in the window it
    /// arrived in.
    fn end_of_window(&mut self, out: &mut Emitter) {
        match self.lex {
            Lex::Str(_) | Lex::Bare if self.flushable() => self.flush_fragment(out),
            Lex::LineComment | Lex::BlockComment(_) => self.raw.flush(out),
            _ => {}
        }
        if self.mode == JsonMode::Extract {
            self.raw.flush(out);
        }
    }

    fn slash(&mut self, rest: &[u8], pos: u64, f: &mut Findings) -> usize {
        match rest.first() {
            Some(b'/') => {
                self.lex = Lex::LineComment;
                1
            }
            Some(b'*') => {
                self.lex = Lex::BlockComment(false);
                1
            }
            _ if self.mode == JsonMode::Detect && self.sniffed() => {
                // A sniffed body that does not open with a comment is not
                // JSON.
                self.lex = Lex::Between;
                self.mode = JsonMode::Off;
                rest.len()
            }
            _ => {
                // The `/` itself was the byte the dialect cannot place.
                self.lex = Lex::Between;
                self.error(rest, pos.saturating_sub(1), f)
            }
        }
    }

    /// A `//` comment ends at LF or CR, where the parsers that accept
    /// comments end it. Its text is inspected as a value, which also covers
    /// a parser (JSON5) that ends it at U+2028 / U+2029 too and reads the
    /// rest of the line as members.
    fn line_comment(&mut self, rest: &[u8], out: &mut Emitter) -> usize {
        let Some(end) = rest.iter().position(|b| matches!(b, b'\n' | b'\r')) else {
            self.raw.push(rest, out);
            return rest.len();
        };
        self.raw.push(rest.get(..end).unwrap_or_default(), out);
        self.raw.close(out);
        self.lex = Lex::Between;
        end + 1
    }

    /// A `/* */` comment, whose text is inspected as a value. A `*` that
    /// ends the window is held back until the next byte shows whether it
    /// closes the comment.
    fn block_comment(&mut self, rest: &[u8], star: bool, out: &mut Emitter) -> usize {
        if star {
            if rest.first() == Some(&b'/') {
                self.raw.close(out);
                self.lex = Lex::Between;
                return 1;
            }
            self.raw.push(b"*", out);
        }
        if let Some(end) = find_seq(rest, b"*/") {
            self.raw.push(rest.get(..end).unwrap_or_default(), out);
            self.raw.close(out);
            self.lex = Lex::Between;
            return end + 2;
        }
        let held = rest.last() == Some(&b'*');
        let text = rest.len() - usize::from(held);
        self.raw.push(rest.get(..text).unwrap_or_default(), out);
        self.lex = Lex::BlockComment(held);
        rest.len()
    }
}

/// Cut `text` to at most `max` bytes on a character boundary.
fn truncate_utf8(mut text: String, max: usize) -> String {
    if text.len() > max {
        let mut cut = max;
        while cut > 0 && !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
    }
    text
}

// ─── XML scanner ──────────────────────────────────────────────────────────────

/// Where the XML scanner is between windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XmlMode {
    /// quick-xml lexes from an event boundary.
    Markup,
    /// Inside a CDATA section, streaming its content as text.
    CData,
    /// Inside a comment, skipping it.
    Comment,
    /// Resynchronising after an error: resume after the next `>`.
    SkipToGt,
}

/// How a syntax error at a window end is handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Incomplete {
    /// A construct the next window completes: carry its bytes.
    Carry,
    /// `<![CDATA[` opened and not closed: stream it.
    CData,
    /// `<!--` opened and not closed: skip it.
    Comment,
    /// Not an incomplete construct: a real error.
    Invalid,
}

/// One window's surfaces while they are being collected.
#[derive(Debug, Default)]
struct XmlAcc {
    text: String,
    attrs: Vec<String>,
    /// The attribute values that also reach `XML:/*`, joined by
    /// [`FOLD_SEPARATOR`].
    attr_text: String,
    /// Lane 1's rendering of the window, when requested (B53 D8).
    lane1: Option<XmlLane1>,
}

impl XmlAcc {
    /// A start, empty or end tag named `name` ends the open text run, and
    /// names the next one.
    fn lane1_tag(&mut self, name: &[u8]) {
        if let Some(lane1) = &mut self.lane1 {
            lane1.end_run(&self.text);
            lane1.name = truncate_utf8(String::from_utf8_lossy(name).into_owned(), JSON_KEY_NAME_BYTES);
        }
    }

    /// An attribute, `local-name=value`.
    fn lane1_attr(&mut self, name: &[u8], value: &str) {
        if let Some(lane1) = &mut self.lane1 {
            let name = truncate_utf8(String::from_utf8_lossy(name).into_owned(), JSON_KEY_NAME_BYTES);
            push_lane1_entry(&mut lane1.out, &name, value);
        }
    }
}

/// Lane 1's rendering of the XML members while a window is read (B53 D8).
/// The text of a run is the part of [`XmlAcc::text`] since the last tag, so
/// building it copies nothing until the run ends.
#[derive(Debug, Default)]
struct XmlLane1 {
    /// `name=value` entries joined by `&`.
    out: String,
    /// The local name of the last tag: what the run after it is named.
    name: String,
    /// Where in [`XmlAcc::text`] the open run starts.
    run_start: usize,
    /// The last [`FRAGMENT_OVERLAP_BYTES`] of a run the previous window left
    /// open, ahead of this window's part of it.
    carried: String,
}

impl XmlLane1 {
    /// The open run as it stands: the carried tail, then this window's part.
    fn run<'a>(&self, text: &'a str) -> Option<Cow<'a, str>> {
        let new = text.get(self.run_start..).filter(|new| !new.is_empty())?;
        Some(if self.carried.is_empty() {
            Cow::Borrowed(new)
        } else {
            Cow::Owned(format!("{}{new}", self.carried))
        })
    }

    /// A tag ended the run: render it unless it is only whitespace.
    fn end_run(&mut self, text: &str) {
        if let Some(run) = self.run(text)
            && !is_xml_whitespace(&run)
        {
            push_lane1_entry(&mut self.out, &self.name, &run);
        }
        self.carried.clear();
        self.run_start = text.len();
    }

    /// The window ended inside a run: render it as a fragment and carry its
    /// last [`FRAGMENT_OVERLAP_BYTES`] into the next window.
    fn end_window(&mut self, text: &str) {
        if let Some(run) = self.run(text) {
            if !is_xml_whitespace(&run) {
                push_lane1_entry(&mut self.out, &self.name, &run);
            }
            self.carried = text_tail(&run, FRAGMENT_OVERLAP_BYTES);
        }
    }
}

/// Only the four XML whitespace characters (or nothing).
fn is_xml_whitespace(text: &str) -> bool {
    text.bytes().all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
}

/// Restartable XML lexer. quick-xml carries no lexical state between events,
/// so each window restarts it at the last event boundary with the incomplete
/// construct carried over; CDATA and comments, the two constructs that can
/// legitimately be large, stream instead.
#[derive(Debug, Clone)]
struct XmlScanner {
    mode: XmlMode,
    /// Bytes the next window must be lexed after: an incomplete construct, a
    /// partial UTF-8 sequence, or the look-behind of a CDATA / comment end.
    carry: Vec<u8>,
    /// The last [`XML_TEXT_OVERLAP_BYTES`] of text emitted.
    tail: String,
    /// Lane 1 (B53 D8): the name of the open run, and the tail of it a
    /// window end left open. Kept only while the rendering is requested.
    lane1_name: String,
    lane1_carry: String,
}

impl XmlScanner {
    const fn new() -> Self {
        Self {
            mode: XmlMode::Markup,
            carry: Vec::new(),
            tail: String::new(),
            lane1_name: String::new(),
            lane1_carry: String::new(),
        }
    }

    /// Read one window. `lane1` renders Lane 1's view of it as well;
    /// `count_folds` counts a window whose attributes are folded.
    fn feed(
        &mut self,
        new: &[u8],
        abs: u64,
        count_folds: bool,
        lane1: bool,
        f: &mut Findings,
    ) -> (XmlBody, Option<String>) {
        let mut acc = XmlAcc::default();
        if lane1 {
            acc.lane1 = Some(XmlLane1 {
                name: mem::take(&mut self.lane1_name),
                carried: mem::take(&mut self.lane1_carry),
                ..XmlLane1::default()
            });
        } else {
            // A window Lane 1 does not read breaks its view of the run.
            self.lane1_name.clear();
            self.lane1_carry.clear();
        }
        let carried = mem::take(&mut self.carry);
        let base = abs.saturating_sub(len_u64(&carried));
        if carried.is_empty() {
            self.lex(new, base, &mut acc, f);
        } else {
            let mut joined = carried;
            joined.extend_from_slice(new);
            self.lex(&joined, base, &mut acc, f);
        }
        let rendered = acc.lane1.take().map(|mut lane1| {
            lane1.end_window(&acc.text);
            self.lane1_name = lane1.name;
            self.lane1_carry = lane1.carried;
            lane1.out
        });
        (self.finish_window(acc, count_folds), rendered)
    }

    fn desync(&mut self, abs: u64, f: &mut Findings) {
        f.lose(UninspectableReason::WindowDesync, abs);
        self.carry.clear();
        self.mode = XmlMode::Markup;
    }

    fn lex(&mut self, buf: &[u8], base: u64, acc: &mut XmlAcc, f: &mut Findings) {
        let mut pos = 0usize;
        while let Some(rest) = buf.get(pos..).filter(|rest| !rest.is_empty()) {
            let at = base.saturating_add(u64::try_from(pos).unwrap_or(u64::MAX));
            let used = match self.mode {
                XmlMode::Markup => self.markup(rest, at, acc, f),
                XmlMode::CData => self.cdata(rest, acc),
                XmlMode::Comment => self.comment(rest),
                XmlMode::SkipToGt => self.skip_to_gt(rest, acc),
            };
            pos = pos.saturating_add(used.max(1));
        }
    }

    /// Run quick-xml over `rest` from an event boundary. Returns the bytes
    /// consumed: all of them, or where a sub-mode takes over.
    fn markup(&mut self, rest: &[u8], base: u64, acc: &mut XmlAcc, f: &mut Findings) -> usize {
        let mut reader = Reader::from_reader(rest);
        let config = reader.config_mut();
        config.check_end_names = false;
        config.allow_unmatched_ends = true;
        loop {
            let start = reader.buffer_position();
            match reader.read_event() {
                Ok(Event::Eof) => return rest.len(),
                Ok(Event::Text(text)) => {
                    let at_end = to_usize(reader.buffer_position()) >= rest.len();
                    self.text_event(&text, at_end, acc);
                }
                Ok(event) => {
                    let len = reader.buffer_position().saturating_sub(start);
                    markup_event(&event, base.saturating_add(start), len, acc, f);
                }
                Err(err) => {
                    if let Some(resume) = self.markup_error(&err, rest, &reader, start, base, acc, f) {
                        return resume;
                    }
                }
            }
        }
    }

    /// A text run. One that runs to the end of the buffer holds back a partial
    /// UTF-8 sequence for the next window.
    fn text_event(&mut self, text: &[u8], at_end: bool, acc: &mut XmlAcc) {
        let held = if at_end { incomplete_utf8_tail(text) } else { 0 };
        let (whole, partial) = text.split_at_checked(text.len() - held).unwrap_or((text, &[]));
        push_lossy(&mut acc.text, whole);
        if !partial.is_empty() {
            self.carry = partial.to_vec();
        }
    }

    /// Handle a quick-xml error. `None` means the reader carries on.
    fn markup_error(
        &mut self,
        err: &XmlError,
        rest: &[u8],
        reader: &Reader<&[u8]>,
        start: u64,
        base: u64,
        acc: &mut XmlAcc,
        f: &mut Findings,
    ) -> Option<usize> {
        let at = to_usize(reader.error_position()).min(rest.len());
        let tail = rest.get(at..).unwrap_or_default();
        let pos = base.saturating_add(u64::try_from(at).unwrap_or(u64::MAX));
        let progressed = reader.buffer_position() > start;
        match err {
            XmlError::Syntax(kind) => Some(match incomplete_markup(*kind, tail) {
                Incomplete::Carry => {
                    self.hold_markup(tail, pos, acc, f);
                    rest.len()
                }
                Incomplete::CData => {
                    self.mode = XmlMode::CData;
                    at.saturating_add(b"<![CDATA[".len())
                }
                Incomplete::Comment => {
                    self.mode = XmlMode::Comment;
                    at.saturating_add(b"<!--".len())
                }
                Incomplete::Invalid => {
                    f.lose(UninspectableReason::XmlSyntax, pos);
                    at.saturating_add(
                        self.skip_to_gt(tail.get(1..).unwrap_or_default(), acc)
                            .saturating_add(1),
                    )
                }
            }),
            XmlError::IllFormed(IllFormedError::UnclosedReference)
                if to_usize(reader.buffer_position()) >= rest.len() =>
            {
                // `&amp` cut by the window end.
                if tail.len() > XML_CARRY_MAX_BYTES {
                    f.lose(UninspectableReason::XmlSyntax, pos);
                    push_lossy(&mut acc.text, tail);
                } else {
                    self.carry = tail.to_vec();
                }
                Some(rest.len())
            }
            XmlError::IllFormed(_) if progressed => {
                f.lose(UninspectableReason::XmlSyntax, pos);
                None
            }
            _ => {
                f.lose(UninspectableReason::XmlSyntax, pos);
                Some(
                    at.saturating_add(
                        self.skip_to_gt(tail.get(1..).unwrap_or_default(), acc)
                            .saturating_add(1),
                    ),
                )
            }
        }
    }

    /// Carry an incomplete start tag, PI, declaration or DOCTYPE, unless it is
    /// already over the carry cap: then it is inspected as text up to its end
    /// instead, as an over-long JSON string is in fragments, so an attribute
    /// value or entity literal past the cap is still seen.
    fn hold_markup(&mut self, tail: &[u8], pos: u64, acc: &mut XmlAcc, f: &mut Findings) {
        if tail.len() > XML_CARRY_MAX_BYTES {
            f.lose(UninspectableReason::XmlMarkupBytes, pos);
            push_entity_value(&mut acc.text, tail);
            self.mode = XmlMode::SkipToGt;
        } else {
            self.carry = tail.to_vec();
        }
    }

    /// Inside CDATA: stream content until `]]>`.
    fn cdata(&mut self, rest: &[u8], acc: &mut XmlAcc) -> usize {
        if let Some(end) = find_seq(rest, b"]]>") {
            push_lossy(&mut acc.text, rest.get(..end).unwrap_or_default());
            self.mode = XmlMode::Markup;
            return end.saturating_add(3);
        }
        let brackets = rest.iter().rev().take(2).take_while(|b| **b == b']').count();
        let body = rest.get(..rest.len() - brackets).unwrap_or_default();
        let held = incomplete_utf8_tail(body);
        push_lossy(&mut acc.text, body.get(..body.len() - held).unwrap_or_default());
        self.carry = rest.get(body.len() - held..).unwrap_or_default().to_vec();
        rest.len()
    }

    /// Inside a comment: skip until `-->`.
    fn comment(&mut self, rest: &[u8]) -> usize {
        if let Some(end) = find_seq(rest, b"-->") {
            self.mode = XmlMode::Markup;
            return end.saturating_add(3);
        }
        let dashes = rest.iter().rev().take(2).take_while(|b| **b == b'-').count();
        self.carry = rest.get(rest.len() - dashes..).unwrap_or_default().to_vec();
        rest.len()
    }

    /// Resume lexing after the next `>`. The bytes skipped are inspected as
    /// text, references decoded: a construct the scanner cannot parse is
    /// still read, the way literal extraction reads a JSON body.
    fn skip_to_gt(&mut self, rest: &[u8], acc: &mut XmlAcc) -> usize {
        if let Some(gt) = rest.iter().position(|b| *b == b'>') {
            push_entity_value(&mut acc.text, rest.get(..gt).unwrap_or_default());
            self.mode = XmlMode::Markup;
            return gt.saturating_add(1);
        }
        push_entity_value(&mut acc.text, rest);
        self.mode = XmlMode::SkipToGt;
        rest.len()
    }

    /// Build the window's surfaces: the previous text tail ahead of this
    /// window's text, then its attribute values (kept out of the tail, so a
    /// text payload cut by the window end still reads contiguously in the
    /// next window), and the attributes with the per-window cap applied.
    fn finish_window(&mut self, acc: XmlAcc, count_folds: bool) -> XmlBody {
        let mut text = if acc.text.is_empty() {
            String::new()
        } else {
            let mut text = mem::take(&mut self.tail);
            text.push_str(&acc.text);
            self.tail = text_tail(&text, XML_TEXT_OVERLAP_BYTES);
            text
        };
        if !acc.attr_text.is_empty() {
            if !text.is_empty() {
                text.push_str(FOLD_SEPARATOR);
            }
            text.push_str(&acc.attr_text);
        }
        let mut attrs = acc.attrs;
        if attrs.len() > MAX_XML_ATTRS {
            let rest = attrs.split_off(MAX_XML_ATTRS - 1);
            attrs.push(rest.join(FOLD_SEPARATOR));
            if count_folds {
                // Existing label, now meaning "folded in a window".
                metrics::record_budget_event(BudgetEvent::CrsXmlAttrsExceeded);
            }
        }
        XmlBody { text, attrs }
    }
}

/// One complete non-text event at absolute `pos`, `len` bytes long.
///
/// A start tag, PI, XML declaration or DOCTYPE longer than
/// [`XML_CARRY_MAX_BYTES`] is reported whether or not a window boundary cut
/// it, so the limit does not depend on where the windows fall.
fn markup_event(event: &Event<'_>, pos: u64, len: u64, acc: &mut XmlAcc, f: &mut Findings) {
    let oversized = to_usize(len) > XML_CARRY_MAX_BYTES;
    match event {
        Event::CData(text) => push_lossy(&mut acc.text, text),
        Event::GeneralRef(reference) => push_reference(&mut acc.text, reference),
        Event::Start(element) | Event::Empty(element) => {
            if oversized {
                f.lose(UninspectableReason::XmlMarkupBytes, pos);
            }
            acc.lane1_tag(element.local_name().as_ref());
            collect_attrs(element, acc, pos, f);
        }
        Event::End(element) => acc.lane1_tag(element.local_name().as_ref()),
        Event::DocType(doctype) => {
            if oversized {
                f.lose(UninspectableReason::XmlMarkupBytes, pos);
            }
            doctype_entities(doctype, pos, acc, f);
        }
        Event::PI(_) | Event::Decl(_) if oversized => {
            f.lose(UninspectableReason::XmlMarkupBytes, pos);
        }
        _ => {}
    }
}

/// A DOCTYPE, its content between `<!DOCTYPE` and the closing `>`.
///
/// An external subset, an entity declaration (general or parameter) or an
/// attribute-list declaration in the internal subset is reported: the
/// parsers that expand entities and apply attribute defaults deliver text
/// this scanner does not resolve. The literal values of every such
/// declaration (an entity's value, an attribute's default) are added to the
/// text as well, references decoded, which is what such a parser delivers
/// wherever the entity is referenced or the attribute left out; nothing is
/// ever expanded here, so nesting entities costs nothing, and decoding is
/// linear (see [`push_entity_value`]).
fn doctype_entities(content: &[u8], pos: u64, acc: &mut XmlAcc, f: &mut Findings) {
    const DECLARATIONS: [&[u8]; 2] = [b"ENTITY", b"ATTLIST"];
    if names_external_subset(content) {
        f.lose(UninspectableReason::XmlEntity, pos);
    }
    let mut rest = content;
    while let Some(at) = find_seq(rest, b"<!") {
        let after = rest.get(at + 2..).unwrap_or_default();
        let declaration = DECLARATIONS.iter().find(|keyword| {
            after
                .get(..keyword.len())
                .is_some_and(|word| word.eq_ignore_ascii_case(keyword))
        });
        rest = match declaration {
            Some(keyword) => {
                f.lose(UninspectableReason::XmlEntity, pos);
                entity_literals(after.get(keyword.len()..).unwrap_or_default(), &mut acc.text)
            }
            None => after,
        };
    }
}

/// `SYSTEM` or `PUBLIC` after the document type name.
fn names_external_subset(content: &[u8]) -> bool {
    let rest = trim_ascii_start(content);
    let name = rest
        .iter()
        .take_while(|b| !b.is_ascii_whitespace() && **b != b'[')
        .count();
    let rest = trim_ascii_start(rest.get(name..).unwrap_or_default());
    ["SYSTEM", "PUBLIC"].iter().any(|keyword| {
        rest.get(..keyword.len())
            .is_some_and(|word| word.eq_ignore_ascii_case(keyword.as_bytes()))
    })
}

fn trim_ascii_start(bytes: &[u8]) -> &[u8] {
    bytes
        .get(bytes.iter().take_while(|b| b.is_ascii_whitespace()).count()..)
        .unwrap_or_default()
}

/// Add every quoted literal of one declaration to `text` and return what
/// follows the declaration's closing `>`.
fn entity_literals<'a>(mut rest: &'a [u8], text: &mut String) -> &'a [u8] {
    loop {
        let Some(at) = rest.iter().position(|b| matches!(b, b'"' | b'\'' | b'>')) else {
            return &[];
        };
        let quote = rest.get(at).copied().unwrap_or(b'>');
        let after = rest.get(at + 1..).unwrap_or_default();
        if quote == b'>' {
            return after;
        }
        let len = after.iter().position(|b| *b == quote).unwrap_or(after.len());
        let literal = after.get(..len).unwrap_or_default();
        if !literal.is_empty() {
            if !text.is_empty() {
                text.push_str(FOLD_SEPARATOR);
            }
            push_entity_value(text, literal);
        }
        rest = after.get(len + 1..).unwrap_or_default();
    }
}

/// An entity's literal value with character references and the predefined
/// entities resolved; any other reference stays as written.
///
/// Linear in the literal: the search for a reference's `;` stops after
/// [`REFERENCE_NAME_MAX_BYTES`] and at the next `&`, so no byte is examined
/// for more than a bounded number of references.
fn push_entity_value(text: &mut String, literal: &[u8]) {
    let value = String::from_utf8_lossy(literal);
    let mut rest = value.as_ref();
    while let Some(amp) = rest.find('&') {
        let (head, tail) = rest.split_at(amp);
        text.push_str(head);
        let after = tail.get(1..).unwrap_or_default();
        if let Some((c, used)) = literal_reference(after) {
            text.push(c);
            rest = after.get(used..).unwrap_or_default();
        } else {
            text.push('&');
            rest = after;
        }
    }
    text.push_str(rest);
}

/// The character a reference stands for, given the text after its `&`, and
/// the bytes it takes up to and including its `;`: a numeric character
/// reference or one of the five predefined entities. `None` leaves it as
/// written.
///
/// XML allows any number of leading zeros in a numeric reference, so they
/// are skipped before the cap applies: `&#x0000…0027;` still decodes.
fn literal_reference(after: &str) -> Option<(char, usize)> {
    let bytes = after.as_bytes();
    let (radix, digits_at) = match bytes {
        [b'#', b'x' | b'X', ..] => (16, 2),
        [b'#', ..] => (10, 1),
        _ => {
            let end = reference_end(bytes, 0)?;
            let replacement = quick_xml::escape::resolve_predefined_entity(after.get(..end)?)?;
            return Some((replacement.chars().next()?, end + 1));
        }
    };
    let zeros = count_reference_bytes(bytes.get(digits_at..)?.iter().take_while(|b| **b == b'0').count());
    let from = digits_at + zeros;
    let end = reference_end(bytes, from)?;
    let digits = after.get(from..end)?;
    let code = if digits.is_empty() {
        (zeros > 0).then_some(0)?
    } else if digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        u32::from_str_radix(digits, radix).ok()?
    } else {
        return None;
    };
    Some((char::from_u32(code)?, end + 1))
}

/// Where the `;` that ends a reference name starting at `from` is: within
/// [`REFERENCE_NAME_MAX_BYTES`], and before any other `&`.
fn reference_end(bytes: &[u8], from: usize) -> Option<usize> {
    let name = bytes.get(from..)?;
    let at = name
        .iter()
        .take(REFERENCE_NAME_MAX_BYTES)
        .position(|b| matches!(b, b';' | b'&'));
    let examined = at.map_or_else(|| name.len().min(REFERENCE_NAME_MAX_BYTES), |at| at + 1);
    count_reference_bytes(examined);
    let at = at?;
    (name.get(at) == Some(&b';')).then_some(from + at)
}

/// `n`, the bytes examined while looking for a reference's end. Tests count
/// them to pin the decoder's cost without a clock.
#[cfg(not(test))]
const fn count_reference_bytes(n: usize) -> usize {
    n
}

#[cfg(test)]
fn count_reference_bytes(n: usize) -> usize {
    REFERENCE_BYTES_EXAMINED.with(|examined| examined.set(examined.get().saturating_add(n)));
    n
}

#[cfg(test)]
thread_local! {
    /// Bytes [`count_reference_bytes`] counted on this thread.
    static REFERENCE_BYTES_EXAMINED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Classify a quick-xml syntax error whose construct starts at `tail`.
fn incomplete_markup(kind: SyntaxError, tail: &[u8]) -> Incomplete {
    const CDATA: &[u8] = b"<![CDATA[";
    const COMMENT: &[u8] = b"<!--";
    const DOCTYPE: &[u8] = b"<!DOCTYPE";
    match kind {
        SyntaxError::UnclosedTag
        | SyntaxError::UnclosedSingleQuotedAttributeValue
        | SyntaxError::UnclosedDoubleQuotedAttributeValue
        | SyntaxError::UnclosedPI
        | SyntaxError::UnclosedXmlDecl => Incomplete::Carry,
        SyntaxError::UnclosedDoctype => {
            let n = tail.len().min(DOCTYPE.len());
            if tail
                .get(..n)
                .zip(DOCTYPE.get(..n))
                .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
            {
                Incomplete::Carry
            } else {
                Incomplete::Invalid
            }
        }
        SyntaxError::UnclosedCData if tail.starts_with(CDATA) => Incomplete::CData,
        SyntaxError::UnclosedCData if CDATA.starts_with(tail) => Incomplete::Carry,
        SyntaxError::UnclosedComment if tail.starts_with(COMMENT) => Incomplete::Comment,
        SyntaxError::UnclosedComment if COMMENT.starts_with(tail) => Incomplete::Carry,
        SyntaxError::InvalidBangMarkup if tail == b"<!" => Incomplete::Carry,
        _ => Incomplete::Invalid,
    }
}

/// The `encoding` pseudo-attribute of a leading XML declaration.
fn declared_xml_encoding(body: &[u8]) -> Option<String> {
    if !body.starts_with(b"<?xml") {
        return None;
    }
    let decl = body.get(..body.len().min(1024))?;
    let end = find_seq(decl, b"?>")?;
    let decl = decl.get(..end)?;
    let after = find_seq(decl, b"encoding").map(|at| at + b"encoding".len())?;
    let rest = decl.get(after..)?;
    let rest = rest.get(rest.iter().take_while(|b| b.is_ascii_whitespace()).count()..)?;
    let rest = rest.strip_prefix(b"=")?;
    let rest = rest.get(rest.iter().take_while(|b| b.is_ascii_whitespace()).count()..)?;
    let (&quote, value) = rest.split_first()?;
    if !matches!(quote, b'"' | b'\'') {
        return None;
    }
    let len = value.iter().position(|b| *b == quote)?;
    Some(String::from_utf8_lossy(value.get(..len)?).into_owned())
}

/// Collect one element's attribute values into the `XML://@*` collection
/// and the `XML:/*` value. Namespace declarations count too: `ElementTree` puts
/// the URI into the tag name, and a DOM that is not namespace-aware returns
/// it from `getAttribute`.
///
/// Duplicate names are kept (the duplicate check would hide the second
/// value), a value that is not UTF-8 or names an unknown entity is kept
/// lossy, and a malformed attribute is an error.
fn collect_attrs(element: &BytesStart<'_>, acc: &mut XmlAcc, pos: u64, f: &mut Findings) {
    let mut attributes = element.attributes();
    attributes.with_checks(false);
    for attr in attributes {
        match attr {
            Ok(attr) => {
                let value = attr_value(&attr);
                if value.is_empty() {
                    continue;
                }
                acc.lane1_attr(attr.key.local_name().as_ref(), &value);
                if !acc.attr_text.is_empty() {
                    acc.attr_text.push_str(FOLD_SEPARATOR);
                }
                acc.attr_text.push_str(&value);
                acc.attrs.push(value);
            }
            Err(_) => f.lose(UninspectableReason::XmlSyntax, pos),
        }
    }
}

fn attr_value(attr: &Attribute<'_>) -> String {
    if let Ok(value) = attr.normalized_value(quick_xml::XmlVersion::Implicit1_0) {
        return value.into_owned();
    }
    let lossy = String::from_utf8_lossy(&attr.value).into_owned();
    let retry = Attribute {
        key: attr.key,
        value: Cow::Borrowed(lossy.as_bytes()),
    };
    retry
        .normalized_value(quick_xml::XmlVersion::Implicit1_0)
        .map_or_else(|_| lossy.clone(), Cow::into_owned)
}

/// Resolve a reference into the text run: numeric (`&#39;`, `&#x27;`) or one
/// of the five predefined entities.
fn push_reference(text: &mut String, reference: &BytesRef<'_>) {
    let name = String::from_utf8_lossy(reference);
    if let Some(c) = decode_numeric_char_ref(&name) {
        text.push(c);
    } else if let Some(replacement) = quick_xml::escape::resolve_predefined_entity(&name) {
        text.push_str(replacement);
    }
}

fn push_lossy(text: &mut String, bytes: &[u8]) {
    text.push_str(&String::from_utf8_lossy(bytes));
}

/// Bytes at the end of `bytes` that start a UTF-8 sequence the buffer ends
/// before completing (0 to 3).
pub(super) fn incomplete_utf8_tail(bytes: &[u8]) -> usize {
    for back in 1..=3usize.min(bytes.len()) {
        let Some(&b) = bytes.get(bytes.len() - back) else {
            break;
        };
        if (b & 0xC0) == 0x80 {
            continue;
        }
        let need = match b {
            0xC0..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF7 => 4,
            _ => return 0,
        };
        return if need > back { back } else { 0 };
    }
    0
}

/// The last `max` bytes of `text`, starting on a character boundary.
fn text_tail(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let mut cut = text.len() - max;
    while cut < text.len() && !text.is_char_boundary(cut) {
        cut += 1;
    }
    text.get(cut..).unwrap_or_default().to_owned()
}

fn find_seq(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

// ─── One-shot entry points ────────────────────────────────────────────────────

/// String-aware maximum bracket / paren nesting depth. Counts `{ [ (` opens and
/// `} ] )` closes, skipping anything inside a `"…"` string (with `\` escaping) so
/// brackets in a benign string value never inflate the estimate. A cheap linear
/// pre-parse `DoS` guard for Lane 2 — an over-approximation is safe (it only
/// declines more aggressively), never a panic.
pub fn nesting_depth(bytes: &[u8]) -> usize {
    let mut depth: usize = 0;
    let mut max: usize = 0;
    let mut in_string = false;
    let mut escaped = false;
    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' | b'(' => {
                depth += 1;
                max = max.max(depth);
            }
            b'}' | b']' | b')' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    max
}

/// Resolve an XML numeric character reference from a `GeneralRef` name: decimal
/// `#NN` (`&#39;`) or hexadecimal `#xNN` / `#XNN` (`&#x27;`). Returns `None` for a
/// named entity (`apos`), an out-of-range code point, or malformed digits — the
/// caller then falls back to the predefined-entity table. Never panics.
pub fn decode_numeric_char_ref(name: &str) -> Option<char> {
    let rest = name.strip_prefix('#')?;
    // Empty digits make both `from_str_radix` and `parse` fail (→ None), so no
    // explicit emptiness check is needed.
    let code = match rest.strip_prefix(['x', 'X']) {
        Some(hex) => u32::from_str_radix(hex, 16).ok()?,
        None => rest.parse::<u32>().ok()?,
    };
    char::from_u32(code)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::fmt::Write as _;

    use super::*;

    const SQLI: &str = "1' UNION SELECT password FROM users-- -";
    const JSON: Option<&str> = Some("application/json");
    const XML: Option<&str> = Some("application/xml");
    const PLAIN: Option<&str> = Some("text/plain");

    /// No members.
    const NONE: [(String, String); 0] = [];

    /// A body and the members it must yield.
    type Case = (&'static [u8], &'static [(&'static str, &'static str)]);

    /// The route a whole body takes.
    fn route(content_type: Option<&str>, body: &[u8]) -> BodyRoute {
        scan_whole(content_type, body).route
    }

    /// A whole body's members as a routed JSON body.
    fn json_args(body: &[u8]) -> Vec<(String, String)> {
        scan_whole(JSON, body).args
    }

    /// A whole body's surfaces as a routed XML body.
    fn parse_xml(body: &[u8]) -> XmlBody {
        scan_whole(XML, body).xml.unwrap_or_default()
    }

    fn sorted(mut args: Vec<(String, String)>) -> Vec<(String, String)> {
        args.sort();
        args
    }

    fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
        items
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    /// Cut `body` the way the gateway does: each window brings `step` new
    /// bytes and repeats up to `overlap` bytes of the one before. The first
    /// window holds at least four bytes, as the gateway's always does (it is
    /// the whole body or at least 64 KiB), which the BOM and encoding checks
    /// rely on.
    fn windows(body: &[u8], step: usize, overlap: usize) -> Vec<(u64, &[u8])> {
        let mut out = Vec::new();
        let mut end = 0usize;
        loop {
            let start = if end == 0 { 0 } else { end - overlap.min(step - 1) };
            let next = if end == 0 { step.max(4) } else { end + step }.min(body.len());
            out.push((u64::try_from(start).unwrap(), body.get(start..next).unwrap()));
            end = next;
            if end >= body.len() {
                return out;
            }
        }
    }

    struct Run {
        args: Vec<(String, String)>,
        xml: Vec<XmlBody>,
        scanner: StructuredBodyScanner,
    }

    impl Run {
        fn lost(&mut self) -> Option<Uninspectable> {
            self.scanner.take_unreported()
        }

        fn reason(&mut self) -> Option<UninspectableReason> {
            self.lost().map(|lost| lost.reason)
        }

        fn text(&self) -> String {
            self.xml
                .iter()
                .rev()
                .find(|xml| !xml.text.is_empty())
                .map(|xml| xml.text.clone())
                .unwrap_or_default()
        }

        fn attrs(&self) -> Vec<String> {
            self.xml.iter().flat_map(|xml| xml.attrs.clone()).collect()
        }
    }

    fn scan(content_type: Option<&str>, body: &[u8], step: usize, overlap: usize) -> Run {
        let mut scanner = StructuredBodyScanner::new();
        let mut args = Vec::new();
        let mut xml = Vec::new();
        for (offset, window) in windows(body, step, overlap) {
            let out = scanner.feed(content_type, window, offset);
            args.extend(out.args);
            xml.extend(out.xml);
        }
        Run { args, xml, scanner }
    }

    fn whole(content_type: Option<&str>, body: &[u8]) -> Run {
        scan(content_type, body, body.len().max(1), 0)
    }

    fn gateway(content_type: Option<&str>, body: &[u8]) -> Run {
        scan(content_type, body, 64 * 1024, 4 * 1024)
    }

    // ── Routing ──────────────────────────────────────────────────────────────

    #[test]
    fn the_xml_content_types_upstream_rule_200000_selects() {
        assert!(is_xml_content_type(Some("text/xml")));
        assert!(is_xml_content_type(Some("application/xml; charset=utf-8")));
        assert!(is_xml_content_type(Some("APPLICATION/XML")));
        assert!(is_xml_content_type(Some("application/soap+xml")));
        // Not selected upstream, so not selected here.
        assert!(!is_xml_content_type(Some("application/xhtml+xml")));
        assert!(!is_xml_content_type(Some("application/atom+xml")));
        assert!(!is_xml_content_type(Some("application/json")));
        assert!(!is_xml_content_type(None));
    }

    #[test]
    fn a_multipart_media_type_is_read_as_multipart_whatever_its_parameters_name() {
        for (content_type, boundary) in [
            ("multipart/form-data; boundary=b; type=application/xml", "b"),
            ("multipart/form-data; boundary=b; type=\"text/xml\"", "b"),
            (
                "multipart/form-data; boundary=b; start-info=\"application/soap+xml\"",
                "b",
            ),
            (
                "multipart/related; type=\"application/xop+xml\"; boundary=b; start-info=\"application/soap+xml\"",
                "b",
            ),
            ("multipart/form-data; boundary=\"x-text/xml-y\"", "x-text/xml-y"),
            ("Multipart/Form-Data; boundary=b; TYPE=APPLICATION/XML", "b"),
        ] {
            let ct = Some(content_type);
            assert_eq!(
                classify(ct, &charset(ct), &[]),
                ContentClass::Multipart,
                "{content_type}"
            );
            // Rule 200000's predicate still holds; only the route departs.
            assert!(is_xml_content_type(ct), "{content_type}");
            assert!(!routed_by_type(ct), "{content_type}");
            let mut body = format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"q\"\r\n\
                 Content-Type: text/plain; charset=utf-16le\r\n\r\n"
            )
            .into_bytes();
            body.extend("a;b".encode_utf16().flat_map(u16::to_le_bytes));
            body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
            let mut scanner = StructuredBodyScanner::new();
            let out = scanner.feed(ct, &body, 0);
            // The charset floor takes this scanner's envelope, and the CRS
            // phase its window, with the field's reading counted and the XML
            // mirror's text not.
            assert!(scanner.is_multipart(), "{content_type}");
            assert_eq!(out.route, BodyRoute::None, "{content_type}");
            assert!(out.xml.is_some_and(|xml| !xml.text.is_empty()), "{content_type}");
            assert_eq!(out.reading_bytes, 3, "{content_type}");
            let args = out.multipart.map(|window| window.args).unwrap_or_default();
            assert!(
                args.iter().any(|(name, value)| name == "q" && value == "a;b"),
                "{content_type}: {args:?}"
            );
        }
        // The media type alone decides: a parameter naming `multipart/` does
        // not take an XML body from the XML scanner.
        let xml = Some("application/xml; type=multipart/form-data; boundary=b");
        assert_eq!(classify(xml, &charset(xml), &[]), ContentClass::Xml);
    }

    #[test]
    fn the_xml_mirror_reads_a_soap_root_part_beside_the_envelope() {
        let joined = "-1 UNION SELECT 1";
        let body = "--b\r\nContent-Type: application/xop+xml; charset=UTF-8; type=\"application/soap+xml\"\r\n\r\n\
                    <e><t>-1 UNI&#79;N SEL<![CDATA[ECT]]> 1</t></e>\r\n\
                    --b\r\nContent-Type: application/octet-stream\r\n\r\n\u{1}<&\u{2}\r\n--b--\r\n";
        let mtom = "multipart/related; type=\"application/xop+xml\"; boundary=b; start-info=\"application/soap+xml\"";
        let mut scanner = StructuredBodyScanner::new();
        scanner.request_lane1_members();
        let out = scanner.feed(Some(mtom), body.as_bytes(), 0);
        // The envelope still decides the request; the mirror only reads.
        assert!(scanner.is_multipart());
        assert!(scanner.reads_xml_mirror());
        assert_eq!(scanner.opened_document(), Some(false), "no document class");
        assert_eq!(out.route, BodyRoute::None);
        assert_eq!(out.reading_bytes, 0, "the mirror's text is not a counted reading");
        assert!(scanner.take_unreported().is_none(), "the mirror's findings are dropped");
        let text = out.xml.map(|xml| xml.text).unwrap_or_default();
        assert!(text.contains(joined), "{text:?}");
        let members = out.lane1_members.unwrap_or_default();
        assert!(members.contains(joined), "{members}");
        // Stateless callers get the XML route's members, as before.
        let whole = lane1_members_whole(Some(mtom), body.as_bytes());
        assert!(
            whole
                .as_ref()
                .is_some_and(|(route, rendered)| *route == BodyRoute::Xml && rendered.contains(joined)),
            "{whole:?}"
        );
        // A gap desyncs the mirror without a finding, and it reads on.
        let mut scanner = StructuredBodyScanner::new();
        scanner.feed(Some(mtom), body.as_bytes().get(..40).unwrap_or_default(), 0);
        let out = scanner.feed(Some(mtom), b"<e><t>after the gap</t></e>", 1000);
        assert!(scanner.take_unreported().is_none());
        assert!(out.xml.is_some_and(|xml| xml.text.contains("after the gap")));

        // Controls: no XML type in the header, so no mirror: no `XML:` view
        // and no members but the fields (this body has none).
        for control in [
            "multipart/related; type=\"application/xop+xml\"; boundary=b",
            "multipart/form-data; boundary=b",
        ] {
            let mut scanner = StructuredBodyScanner::new();
            scanner.request_lane1_members();
            let out = scanner.feed(Some(control), body.as_bytes(), 0);
            assert!(scanner.is_multipart() && !scanner.reads_xml_mirror(), "{control}");
            assert!(out.xml.is_none(), "{control}");
            assert_eq!(out.lane1_members, None, "{control}");
            assert_eq!(lane1_members_whole(Some(control), body.as_bytes()), None, "{control}");
        }
    }

    /// B04: `xml_parsed` is the condition under which the CRS rules that also
    /// read `XML:/*` drop `REQUEST_BODY`, so it holds only for a body the
    /// `Content-Type` routed to the XML scanner and that was read cleanly.
    #[test]
    fn xml_parsed_holds_only_for_a_clean_typed_xml_body() {
        let parsed = |content_type: Option<&str>, body: &[u8]| scan_whole(content_type, body).xml_parsed;
        assert!(parsed(Some("application/xml"), b"<r><a x=\"1\">t</a></r>"));
        assert!(parsed(Some("text/xml; charset=utf-8"), b"<r/>"));
        assert!(parsed(Some("application/soap+xml"), b"<e:Envelope xmlns:e=\"u\"/>"));
        // Sniffed, not routed: upstream hands such a body to no processor.
        assert!(!parsed(None, b"<r>t</r>"));
        assert!(!parsed(Some("text/plain"), b"<r>t</r>"));
        // Other processors.
        assert!(!parsed(JSON, b"{\"a\":\"<r/>\"}"));
        assert!(!parsed(
            Some("multipart/form-data; boundary=\"application/xml\""),
            b"--x\r\n"
        ));
        // An uninspectable condition keeps the whole body in play.
        assert!(!parsed(
            Some("application/xml"),
            b"<!DOCTYPE r [<!ENTITY e \"v\">]><r>&e;</r>"
        ));
        // Nothing read yet.
        assert!(!parsed(Some("application/xml"), b""));
    }

    #[test]
    fn json_routing_covers_the_types_origins_decode_as_json() {
        let routed = BodyRoute::Json { sniffed: false };
        for content_type in [
            "application/json",
            "application/json; charset=utf-8",
            "Application/JSON",
            "application/json-seq",
            "text/json",
            " text/json ;charset=utf-8",
            "application/vnd.api+json",
            "application/merge-patch+json",
            "application/ld+json",
        ] {
            assert_eq!(route(Some(content_type), b"x"), routed, "{content_type}");
        }
        assert_eq!(route(Some("application/xml"), b"<r/>"), BodyRoute::Xml);
        assert_eq!(route(Some("multipart/form-data; boundary=x"), b"{"), BodyRoute::None);
        // The streaming RPC types are routed too, unless the body is an
        // envelope stream (R11; see the next test).
        for content_type in [
            "application/connect+json",
            "Application/gRPC+JSON",
            "application/grpc-web+json; charset=utf-8",
        ] {
            assert_eq!(route(Some(content_type), b"x"), routed, "{content_type}");
            assert_eq!(route(Some(content_type), b"{}"), routed, "{content_type}");
        }
        assert_eq!(
            route(Some("application/connect+json"), b"\0\0\0\0\x07{\"a\":1}"),
            BodyRoute::None
        );
    }

    /// The JSON test reads the media type, never a parameter: this body is
    /// `text/plain` and only its first byte can make it JSON.
    #[test]
    fn the_json_content_type_is_a_prefix_test_not_a_substring_one() {
        let content_type = Some("text/plain; x=application/json");
        assert_eq!(route(content_type, b"x=1"), BodyRoute::None);
        assert_eq!(route(content_type, b"{}"), BodyRoute::Json { sniffed: true });
    }

    #[test]
    fn unclaimed_bodies_are_sniffed_by_their_first_byte() {
        let sniffed = BodyRoute::Json { sniffed: true };
        for content_type in [
            None,
            Some(""),
            Some("text/plain"),
            Some("text/plain;charset=UTF-8"),
            Some("application/octet-stream"),
            Some("application/x-ndjson"),
            Some("application/x-www-form-urlencoded"),
        ] {
            assert_eq!(route(content_type, b"{\"a\":1}"), sniffed, "{content_type:?}");
            assert_eq!(route(content_type, b" [1]"), sniffed, "{content_type:?}");
            assert_eq!(route(content_type, b"a={}"), BodyRoute::None, "{content_type:?}");
        }
        // A BOM, then any run of whitespace including RS, does not hide it.
        let mut padded = UTF8_BOM.to_vec();
        padded.extend(std::iter::repeat_n(b' ', 70_000));
        padded.extend_from_slice(b"\x1e\r\n\t{");
        assert_eq!(route(PLAIN, &padded), sniffed);
        // UTF-16 is transcoded first.
        assert_eq!(route(PLAIN, b"\xff\xfe{\x00"), sniffed);
    }

    #[test]
    fn the_streaming_scanner_decides_a_sniff_once_the_first_byte_arrives() {
        let mut scanner = StructuredBodyScanner::new();
        let _ = scanner.feed(PLAIN, b"    ", 0);
        assert_eq!(scanner.route(), BodyRoute::None);
        let out = scanner.feed(PLAIN, b"{\"q\":\"x\"}", 4);
        assert_eq!(out.route, BodyRoute::Json { sniffed: true });
        assert_eq!(out.args, pairs(&[("q", "x")]));
    }

    // ── JSON naming (upstream `msc_json.c` parity) ───────────────────────────

    #[test]
    fn json_leaves_take_the_dotted_key_path_upstream_gives_them() {
        let args = sorted(json_args(br#"{"a":{"b":"x"},"c":"y"}"#));
        assert_eq!(args, pairs(&[("a.b", "x"), ("c", "y")]));
    }

    #[test]
    fn json_array_elements_are_members_of_the_key_that_holds_the_array() {
        let args = sorted(json_args(br#"{"tags":["one","two"]}"#));
        assert_eq!(args, pairs(&[("tags", "one"), ("tags", "two")]));
        let nested = json_args(br#"["x",{"a":["y",["z"]]},{"b":{"c":1}}]"#);
        assert_eq!(nested, pairs(&[("", "x"), ("a", "y"), ("a", "z"), ("b.c", "1")]));
    }

    #[test]
    fn a_nosql_operator_key_survives_as_the_member_name() {
        // CRS-942290 reads this through ARGS_NAMES and nothing else.
        assert_eq!(json_args(br#"{"$not": "foo"}"#), pairs(&[("$not", "foo")]));
    }

    #[test]
    fn json_scalars_other_than_null_become_members() {
        let args = sorted(json_args(br#"{"n":42,"t":true,"z":null}"#));
        assert_eq!(args, pairs(&[("n", "42"), ("t", "true")]));
    }

    #[test]
    fn an_empty_container_still_names_its_key() {
        let args = json_args(br#"{"$where":{},"a":[],"b":{"c":[]}}"#);
        assert_eq!(args, pairs(&[("$where", ""), ("a", ""), ("b.c", "")]));
        assert_eq!(json_args(b"{}"), NONE);
        assert_eq!(json_args(b"[]"), NONE);
    }

    // ── JSON dialect ─────────────────────────────────────────────────────────

    /// Every deviation of the lenient dialect is read and flagged once.
    #[test]
    fn every_dialect_deviation_is_read_and_flagged() {
        let cases: &[Case] = &[
            (b"\xef\xbb\xbf{\"a\":\"x\"}", &[("a", "x")]),
            (
                b"{\"a\":NaN,\"b\":-Infinity,\"c\":0x1F,\"d\":undefined}",
                &[("a", "NaN"), ("b", "-Infinity"), ("c", "0x1F"), ("d", "undefined")],
            ),
            (br#"{"a":"x\uD800y"}"#, &[("a", "x\u{FFFD}y")]),
            (br#"{"a":"\uDC00"}"#, &[("a", "\u{FFFD}")]),
            (br#"{"a":"\x41\q"}"#, &[("a", "Aq")]),
            (br#"{"a":"\u12g"}"#, &[("a", "u12g")]),
            (b"{\"a\":\"x\ty\"}", &[("a", "x\ty")]),
            (b"{\"a\":\"x\xffy\"}", &[("a", "x\u{FFFD}y")]),
            (br#"{"a":["x",],}"#, &[("a", "x")]),
            (b"{/*c*/\"a\"://d\n\"x\"}", &[("", "c"), ("", "d"), ("a", "x")]),
            (
                "{\"a\"://c\u{2028}y\r\"x\"}".as_bytes(),
                &[("", "c\u{2028}y"), ("a", "x")],
            ),
            (b"{a:'x',$b_c-d:'y'}", &[("a", "x"), ("$b_c-d", "y")]),
            (
                b"{\"a\":\"x\"}\n{\"b\":\"y\"}\n[\"z\"]",
                &[("a", "x"), ("b", "y"), ("", "z")],
            ),
            (b"\x1e{\"a\":\"x\"}", &[("a", "x")]),
        ];
        for (body, expected) in cases {
            let mut run = whole(JSON, body);
            assert_eq!(run.args, pairs(expected), "{}", String::from_utf8_lossy(body));
            assert_eq!(run.lost(), None, "{}", String::from_utf8_lossy(body));
            assert!(
                run.scanner.take_signals().tolerated,
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }

    #[test]
    fn standard_json_is_not_flagged() {
        let body = br#"{"a":"x\u00e9\"\\\/\n\uD83D\uDE00","b":[1,-2.5e3,true,false,null],"c":{}}"#;
        let mut run = whole(JSON, body);
        assert_eq!(
            run.args,
            pairs(&[
                ("a", "x\u{e9}\"\\/\n\u{1F600}"),
                ("b", "1"),
                ("b", "-2.5e3"),
                ("b", "true"),
                ("b", "false"),
                ("c", ""),
            ])
        );
        assert_eq!(run.scanner.take_signals(), StructuredSignals::default());
    }

    #[test]
    fn a_byte_the_dialect_cannot_place_is_reported_and_extraction_takes_over() {
        let mut run = whole(JSON, br#"{"a" "b", "c": "x"}"#);
        assert_eq!(
            run.lost(),
            Some(Uninspectable {
                reason: UninspectableReason::JsonSyntax,
                offset: 5,
            })
        );
        // The literals, and the rest of the body as text.
        assert_eq!(
            run.args,
            pairs(&[("", "b"), ("", "c"), ("", "x"), ("", r#""b", "c": "x"}"#)])
        );
        // Latched: one decision per request.
        assert_eq!(run.lost(), None);
        for body in [&br#"{"a":}"#[..], b"[1:2]", br#"{"a":1]"#, b"{,}", b"[1 2]", b"}"] {
            let mut run = whole(JSON, body);
            assert_eq!(
                run.reason(),
                Some(UninspectableReason::JsonSyntax),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }

    #[test]
    fn what_follows_the_first_value_never_fails_closed() {
        for body in [&br#"{"a":"x"}]"#[..], br#"{"a":"x"} {"b" "c"}"#, b"\"x\" junk 'lit'"] {
            let mut run = whole(JSON, body);
            assert_eq!(run.lost(), None, "{}", String::from_utf8_lossy(body));
        }
        let run = whole(JSON, br#"{"a":"x"} {"b" "c"}"#);
        assert_eq!(run.args, pairs(&[("a", "x"), ("", "c"), ("", r#""c"}"#)]));
    }

    #[test]
    fn an_unfinished_or_empty_body_is_not_a_failure() {
        let mut truncated = whole(JSON, br#"{"a":"b"#);
        assert_eq!(truncated.lost(), None);
        assert_eq!(truncated.args, pairs(&[("a", "b")]));
        for body in [&b""[..], b"  \n\t ", br#"{"a":["#] {
            let mut run = whole(JSON, body);
            assert_eq!(run.lost(), None);
        }
    }

    #[test]
    fn nesting_is_tracked_to_the_depth_cap() {
        let nested = |depth: usize| format!("{}\"x\"{}", "[".repeat(depth), "]".repeat(depth));
        let mut at_cap = whole(JSON, nested(JSON_MAX_DEPTH).as_bytes());
        assert_eq!(at_cap.lost(), None);
        assert_eq!(at_cap.args, pairs(&[("", "x")]));

        let mut over = whole(JSON, nested(JSON_MAX_DEPTH + 1).as_bytes());
        assert_eq!(
            over.lost(),
            Some(Uninspectable {
                reason: UninspectableReason::JsonDepth,
                offset: u64::try_from(JSON_MAX_DEPTH).unwrap(),
            })
        );
        let rest = format!("[\"x\"{}", "]".repeat(JSON_MAX_DEPTH + 1));
        assert_eq!(over.args, pairs(&[("", "x"), ("", &rest)]));
    }

    /// A deep decoy must not hide the sibling that follows it.
    #[test]
    fn a_sibling_after_a_deep_decoy_is_still_seen() {
        let decoy = |depth: usize| {
            format!(
                "{{\"decoy\":{}{},\"q\":\"{SQLI}\"}}",
                "[".repeat(depth),
                "]".repeat(depth)
            )
        };
        let shallow = json_args(decoy(100).as_bytes());
        assert!(shallow.contains(&("q".to_owned(), SQLI.to_owned())));

        let deep = decoy(600);
        let mut routed = whole(JSON, deep.as_bytes());
        assert_eq!(routed.reason(), Some(UninspectableReason::JsonDepth));
        assert!(routed.args.iter().any(|(_, value)| value == SQLI));

        let mut sniffed = whole(PLAIN, deep.as_bytes());
        assert_eq!(sniffed.lost(), None, "a sniffed body never fails closed");
        assert!(sniffed.scanner.take_signals().sniffed_fallback);
        assert!(sniffed.args.iter().any(|(_, value)| value == SQLI));
    }

    #[test]
    fn a_long_value_is_emitted_in_fragments_that_share_four_kib() {
        let value: String = (0..200_000u32)
            .map(|i| char::from(b'a' + u8::try_from(i % 26).unwrap()))
            .collect();
        let body = format!("{{\"v\":\"{value}\"}}");
        let run = whole(JSON, body.as_bytes());
        assert!(run.args.len() >= 4);
        assert!(
            run.args
                .iter()
                .all(|(name, fragment)| name == "v" && fragment.len() <= FRAGMENT_BYTES)
        );
        let mut rebuilt = run.args.first().unwrap().1.clone();
        for pair in run.args.windows(2) {
            if let [(_, a), (_, b)] = pair {
                let shared = a.get(a.len() - FRAGMENT_OVERLAP_BYTES..).unwrap();
                assert!(b.starts_with(shared));
                rebuilt.push_str(b.get(FRAGMENT_OVERLAP_BYTES..).unwrap());
            }
        }
        assert_eq!(rebuilt, value);
    }

    /// Every byte of an open value is inspected in the window it arrived in,
    /// and a payload cut by the window end is seen whole in the next one.
    #[test]
    fn an_open_value_is_flushed_at_every_window_end() {
        let pad = "A".repeat(64 * 1024 - 20);
        let body = format!("{{\"v\":\"{pad}{SQLI}\"}}");
        let mut scanner = StructuredBodyScanner::new();
        let (first, second) = body.as_bytes().split_at(64 * 1024);
        let out = scanner.feed(JSON, first, 0);
        assert!(out.args.iter().any(|(name, value)| name == "v" && value.len() > 60_000));
        let mut next = first.get(first.len() - 4096..).unwrap().to_vec();
        next.extend_from_slice(second);
        let out = scanner.feed(JSON, &next, u64::try_from(first.len() - 4096).unwrap());
        assert!(out.args.iter().any(|(name, value)| name == "v" && value.contains(SQLI)));
    }

    #[test]
    fn leaves_past_the_member_cap_are_folded_not_dropped() {
        let members: Vec<String> = (0..600).map(|i| format!("\"k{i}\":\"v{i}\"")).collect();
        let body = format!("{{{}}}", members.join(","));
        let args = json_args(body.as_bytes());
        assert_eq!(args.len(), MAX_JSON_ARGS + 1);
        let (name, fold) = args.last().unwrap();
        assert_eq!(name, "");
        assert!(fold.starts_with("k512=v512 k513=v513 "), "{fold}");
        assert!(fold.ends_with(" k599=v599"), "{fold}");
    }

    /// The fold adds no shell syntax: an ordinary `url` key past the cap must
    /// not read as `&url`, a chained Windows command to CRS-932370.
    #[test]
    fn the_fold_adds_no_command_separator() {
        let members: Vec<String> = (0..600)
            .map(|i| format!("{{\"url\":\"https://example.com/{i}\",\"print\":true,\"tags\":[\"a\",\"b\"]}}"))
            .collect();
        let args = json_args(format!("[{}]", members.join(",")).as_bytes());
        let (_, fold) = args.last().unwrap();
        assert!(
            fold.contains(" url=https://example.com/") && fold.contains(" print=true"),
            "{fold}"
        );
        assert!(!fold.contains(['&', ';', '|', '\n', '\r']), "{fold}");
    }

    #[test]
    fn name_bytes_past_the_window_cap_are_folded() {
        let key = "k".repeat(200);
        let members: Vec<String> = (0..400).map(|i| format!("\"{key}{i}\":\"v\"")).collect();
        let args = json_args(format!("{{{}}}", members.join(",")).as_bytes());
        let (named, fold) = args.split_at(args.len() - 1);
        assert!(named.len() < 400);
        assert!(named.iter().map(|(name, _)| name.len()).sum::<usize>() <= JSON_NAME_BYTES_PER_WINDOW);
        assert_eq!(fold.first().map(|(name, _)| name.as_str()), Some(""));
    }

    #[test]
    fn a_long_path_is_shortened_from_the_left_and_keeps_the_leaf_key() {
        let seg = "s".repeat(200);
        let opens = (1..=6).fold(String::new(), |mut acc, i| {
            let _ = write!(acc, "{{\"{seg}{i}\":");
            acc
        });
        let body = format!("{opens}{{\"leaf\":\"x\"}}{}", "}".repeat(6));
        let args = json_args(body.as_bytes());
        let (name, value) = args.first().unwrap();
        assert!(name.len() <= JSON_NAME_MAX_BYTES, "{}", name.len());
        assert!(name.ends_with(&format!("{seg}6.leaf")));
        assert!(!name.contains(&format!("{seg}1")));
        assert_eq!(value, "x");
    }

    #[test]
    fn a_long_key_is_also_inspected_as_a_value() {
        let key = format!("{}{SQLI}", "k".repeat(300));
        let args = json_args(format!("{{\"p\":{{\"{key}\":\"v\"}}}}").as_bytes());
        assert!(args.contains(&("p".to_owned(), key.clone())));
        let head = key.get(..JSON_KEY_NAME_BYTES).unwrap();
        assert!(args.contains(&(format!("p.{head}"), "v".to_owned())));
    }

    // ── Windowing ────────────────────────────────────────────────────────────

    const JSON_CORPUS: &[&str] = &[
        r#"{"a":{"b":"x"},"c":["y",1,true,null],"d":{},"e":[[]]}"#,
        "{\"s\":\"\\u0027\\uD83D\\uDE00\\ud800x\\n\\\"\\\\\",\"u\":\"caf\u{e9} \u{1F600}\"}",
        "\u{FEFF}{a:'x', // c\n \"b\":[NaN,-Infinity,], /* c */ 'c':0x1F,}",
        "{\"a\":\"x\"}\n{\"b\":\"y\"}\n[\"z\"]",
        "{\"a\" \"b\", \"c\": 'it''s'}",
        "[[[[\"deep\"]]],{\"k\":[{\"l\":\"m\"}]}]",
    ];

    /// `split` holds every member of `whole`, plus prefixes of them: an open
    /// value is flushed at each window end (a bare `null` too, before it is
    /// known to be `null`).
    fn assert_same_modulo_fragments(whole: &[(String, String)], split: &[(String, String)], context: &str) {
        let mut extra = split.to_vec();
        for member in whole {
            let at = extra.iter().position(|m| m == member);
            assert!(at.is_some(), "{context}: missing {member:?} in {split:?}");
            if let Some(at) = at {
                extra.remove(at);
            }
        }
        for (name, value) in &extra {
            let prefix = whole.iter().any(|(n, v)| n == name && v.starts_with(value.as_str()));
            assert!(
                prefix || "null".starts_with(value.as_str()),
                "{context}: stray {name:?}={value:?}"
            );
        }
    }

    #[test]
    fn json_split_at_every_point_yields_the_same_members() {
        for (i, doc) in JSON_CORPUS.iter().enumerate() {
            let mut reference = whole(JSON, doc.as_bytes());
            let expected_lost = reference.lost();
            for step in 1..=64 {
                for overlap in [0, 4] {
                    let mut run = scan(JSON, doc.as_bytes(), step, overlap);
                    let context = format!("doc {i} step {step} overlap {overlap}");
                    assert_same_modulo_fragments(&reference.args, &run.args, &context);
                    assert_eq!(run.lost(), expected_lost, "{context}");
                }
            }
        }
    }

    /// Documents, their character data, and their attribute values.
    const XML_CORPUS: &[(&str, &str, &[&str])] = &[
        (
            "<?xml version=\"1.0\"?><r a=\"1\" b='x&amp;y'><!-- c <q> --><![CDATA[ c<!--d ]]>t&lt;&#39;&#x27;<e/>\u{e9}</r>",
            " c<!--d t<''\u{e9}",
            &["1", "x&y"],
        ),
        (
            "<!DOCTYPE r [<!ELEMENT r ANY>]><r><?pi data?>text<b c=\"d\">more</b>&amp;&quot;</r>",
            "textmore&\"",
            &["d"],
        ),
    ];

    /// The character data reads contiguously in one window's `XML:/*` value
    /// wherever the windows fall, and every attribute value reaches that
    /// surface in the window its tag completed in.
    #[test]
    fn xml_split_at_every_point_yields_the_same_text_and_attributes() {
        for (i, (doc, text, attrs)) in XML_CORPUS.iter().enumerate() {
            let mut reference = whole(XML, doc.as_bytes());
            assert_eq!(reference.lost(), None, "doc {i}");
            assert_eq!(reference.text(), format!("{text} {}", attrs.join(" ")), "doc {i}");
            for step in 1..=64 {
                for overlap in [0, 4] {
                    let mut run = scan(XML, doc.as_bytes(), step, overlap);
                    let context = format!("doc {i} step {step} overlap {overlap}");
                    assert_eq!(run.lost(), None, "{context}");
                    assert!(
                        run.xml
                            .iter()
                            .any(|xml| xml.text == *text || xml.text.starts_with(&format!("{text} "))),
                        "{context}: {:?}",
                        run.xml
                    );
                    for attr in *attrs {
                        assert!(run.xml.iter().any(|xml| xml.text.contains(attr)), "{context}: {attr}");
                    }
                    assert_eq!(run.attrs(), reference.attrs(), "{context}");
                }
            }
        }
    }

    #[test]
    fn a_gap_between_windows_is_a_desync() {
        let mut routed = StructuredBodyScanner::new();
        let _ = routed.feed(JSON, br#"{"a":"x","#, 0);
        let out = routed.feed(JSON, br#"zz "b":"y"}"#, 100);
        assert_eq!(
            routed.take_unreported(),
            Some(Uninspectable {
                reason: UninspectableReason::WindowDesync,
                offset: 100,
            })
        );
        assert_eq!(out.args, pairs(&[("", "b"), ("", "y"), ("", r#"zz "b":"y"}"#)]));

        let mut sniffed = StructuredBodyScanner::new();
        let _ = sniffed.feed(PLAIN, br#"{"a":"x","#, 0);
        let _ = sniffed.feed(PLAIN, br#""b":"y"}"#, 100);
        assert_eq!(sniffed.take_unreported(), None);
        assert!(sniffed.take_signals().sniffed_fallback);

        let mut xml = StructuredBodyScanner::new();
        let _ = xml.feed(XML, b"<r>a", 0);
        let _ = xml.feed(XML, b"b</r>", 50);
        assert_eq!(
            xml.take_unreported().map(|lost| lost.reason),
            Some(UninspectableReason::WindowDesync)
        );
    }

    #[test]
    fn offset_zero_restarts_the_body() {
        let mut scanner = StructuredBodyScanner::new();
        let _ = scanner.feed(JSON, br#"{"a" "b"}"#, 0);
        let out = scanner.feed(JSON, br#"{"a":"b"}"#, 0);
        assert_eq!(out.args, pairs(&[("a", "b")]));
        assert_eq!(scanner.take_unreported(), None);
    }

    #[test]
    fn bytes_presented_twice_are_read_once() {
        let mut scanner = StructuredBodyScanner::new();
        let body = br#"{"a":"x","b":"y"}"#;
        let first = scanner.feed(JSON, body.get(..10).unwrap(), 0);
        let again = scanner.feed(JSON, body.get(2..10).unwrap(), 2);
        let rest = scanner.feed(JSON, body.get(6..).unwrap(), 6);
        assert_eq!(first.args, pairs(&[("a", "x")]));
        assert_eq!(again.args, NONE);
        assert_eq!(rest.args, pairs(&[("b", "y")]));
    }

    #[test]
    fn retained_state_stays_small_for_a_one_mib_value() {
        let body = format!("{{\"v\":\"{}\"}}", "A".repeat(1 << 20));
        let cdata = format!("<r><![CDATA[{}]]></r>", "A".repeat(1 << 20));
        let text = format!("<r>{}</r>", "A".repeat(1 << 20));
        for (content_type, doc) in [(JSON, &body), (XML, &cdata), (XML, &text)] {
            let mut scanner = StructuredBodyScanner::new();
            for (offset, window) in windows(doc.as_bytes(), 64 * 1024, 4 * 1024) {
                let _ = scanner.feed(content_type, window, offset);
                assert!(scanner.retained_bytes() <= 8 * 1024, "{}", scanner.retained_bytes());
            }
            assert_eq!(scanner.take_unreported(), None);
        }
    }

    // ── XML ──────────────────────────────────────────────────────────────────

    #[test]
    fn xml_text_is_the_documents_character_data_only() {
        let body = br#"<?xml version="1.0"?><a x="attr-value">one<b>two</b></a>"#;
        let parsed = parse_xml(body);
        // The character data, then the attribute values.
        assert_eq!(parsed.text, "onetwo attr-value");
        assert_eq!(parsed.attrs, vec!["attr-value".to_owned()]);
        // Element names are part of neither surface — that is the whole reason
        // the raw body was the wrong approximation.
        assert!(!parsed.text.contains('b'));
    }

    #[test]
    fn xml_attributes_are_one_member_each() {
        let parsed = parse_xml(br#"<r><t a="1" b="2"/><t a="3" a="4"/></r>"#);
        assert_eq!(
            parsed.attrs,
            vec!["1".to_owned(), "2".to_owned(), "3".to_owned(), "4".to_owned()]
        );
        assert_eq!(parsed.text, "1 2 3 4");
    }

    #[test]
    fn xml_entity_references_are_resolved_into_the_text_run() {
        let parsed = parse_xml(b"<r>&lt;script&gt;&#39;&#x27;</r>");
        assert_eq!(parsed.text, "<script>''");
    }

    #[test]
    fn cdata_is_character_data() {
        let parsed = parse_xml(b"<r><![CDATA[' OR 1=1--]]></r>");
        assert_eq!(parsed.text, "' OR 1=1--");
    }

    #[test]
    fn malformed_xml_yields_what_was_read_and_never_panics() {
        let parsed = parse_xml(b"<r>payload<unclosed");
        assert!(parsed.text.contains("payload"));
    }

    #[test]
    fn a_large_cdata_section_streams_across_windows() {
        let doc = format!("<r><![CDATA[{}<!--]]><q>{SQLI}</q></r>", "A".repeat(100 * 1024));
        let mut run = gateway(XML, doc.as_bytes());
        assert_eq!(run.lost(), None);
        assert!(run.xml.iter().any(|xml| xml.text.contains(SQLI)));
    }

    #[test]
    fn a_large_comment_is_skipped_across_windows() {
        let doc = format!("<r><!--{}<q>hidden</q>--><q>{SQLI}</q></r>", "A".repeat(100 * 1024));
        let mut run = gateway(XML, doc.as_bytes());
        assert_eq!(run.lost(), None);
        assert!(run.xml.iter().all(|xml| !xml.text.contains("hidden")));
        assert!(run.xml.iter().any(|xml| xml.text.contains(SQLI)));
    }

    /// CDATA opened in one window containing `<!--`: a reader restarted on
    /// the next window must not take the rest for a comment.
    #[test]
    fn a_cdata_section_cut_by_a_window_keeps_its_meaning() {
        let mut scanner = StructuredBodyScanner::new();
        let first = format!("<r><![CDATA[{}<!--", "A".repeat(10 * 1024));
        let _ = scanner.feed(XML, first.as_bytes(), 0);
        let out = scanner.feed(
            XML,
            format!("]]><q>{SQLI}</q></r>").as_bytes(),
            u64::try_from(first.len()).unwrap(),
        );
        assert!(out.xml.unwrap().text.contains(SQLI));
        assert_eq!(scanner.take_unreported(), None);
    }

    #[test]
    fn an_oversized_start_tag_is_reported_wherever_the_window_falls() {
        let doc = format!("<r><t a=\"{}\">x</t></r>", "A".repeat(70 * 1024));
        let mut one = whole(XML, doc.as_bytes());
        assert_eq!(
            one.lost(),
            Some(Uninspectable {
                reason: UninspectableReason::XmlMarkupBytes,
                offset: 3,
            })
        );
        let mut windowed = gateway(XML, doc.as_bytes());
        assert_eq!(windowed.reason(), Some(UninspectableReason::XmlMarkupBytes));
        let huge = format!("<r><t a=\"{}\">x</t></r>", "A".repeat(200 * 1024));
        let mut carried = gateway(XML, huge.as_bytes());
        assert_eq!(carried.reason(), Some(UninspectableReason::XmlMarkupBytes));
    }

    #[test]
    fn malformed_markup_is_an_xml_syntax_failure_and_inspection_resumes() {
        let mut attr = whole(XML, b"<r a=>x</r>");
        assert_eq!(attr.reason(), Some(UninspectableReason::XmlSyntax));
        let doc = format!("<r><![XYZ]]>bad<q>{SQLI}</q></r>");
        let mut bang = whole(XML, doc.as_bytes());
        assert_eq!(bang.reason(), Some(UninspectableReason::XmlSyntax));
        assert!(bang.text().contains(SQLI));
        let mut amp = whole(XML, b"<r>a & b</r>");
        assert_eq!(amp.reason(), Some(UninspectableReason::XmlSyntax));
    }

    #[test]
    fn an_unreadable_xml_encoding_is_reported() {
        for doc in [
            &b"\xff\xfe\x00\x00<\x00\x00\x00"[..],
            b"\x00\x00\x00<",
            b"<?xml version=\"1.0\" encoding=\"utf-16\"?><r/>",
            b"<?xml version='1.0' encoding = 'UCS-4'?><r/>",
            b"<?xml version=\"1.0\" encoding=\"IBM037\"?>\x4c\x99\x6e",
            b"<?xml version=\"1.0\" encoding=\"windows-1252\"?><r/>",
            b"\xef\xbb\xbf<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><r/>",
            b"\x4c\x6f\xa7\x94\x93\x40",
        ] {
            let mut run = whole(XML, doc);
            assert_eq!(
                run.lost(),
                Some(Uninspectable {
                    reason: UninspectableReason::XmlEncoding,
                    offset: 0,
                }),
                "{}",
                String::from_utf8_lossy(doc)
            );
        }
        // An ISO-8859-1 document is transcoded.
        let latin = b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><r>caf\xe9 ' OR 1=1--</r>";
        let mut run = whole(XML, latin);
        assert_eq!(run.lost(), None);
        assert_eq!(run.text(), "caf\u{e9} ' OR 1=1--");
    }

    #[test]
    fn attributes_past_the_cap_are_folded() {
        let attrs = (0..600).fold(String::new(), |mut acc, i| {
            let _ = write!(acc, " a{i}=\"v{i}\"");
            acc
        });
        let parsed = parse_xml(format!("<r{attrs}/>").as_bytes());
        assert_eq!(parsed.attrs.len(), MAX_XML_ATTRS);
        assert_eq!(parsed.attrs.get(MAX_XML_ATTRS - 2).map(String::as_str), Some("v510"));
        let fold = parsed.attrs.last().unwrap();
        assert!(fold.starts_with("v511 v512 ") && fold.ends_with(" v599"), "{fold}");
    }

    #[test]
    fn the_text_of_one_window_is_replayed_ahead_of_the_next() {
        let doc = format!("<r>{}{SQLI}</r>", "A".repeat(64 * 1024 - 20));
        let run = gateway(XML, doc.as_bytes());
        let second = run.xml.get(1).unwrap();
        assert!(second.text.contains(SQLI));
        assert!(second.text.len() > XML_TEXT_OVERLAP_BYTES);
    }

    // ── Comments, extraction and sniffing (fix round 1) ──────────────────────

    /// F-1: a `//` comment ends at LF or CR only, so a member after U+2028 is
    /// not swallowed; and the text of every comment is inspected, unescaped
    /// once, without naming an empty container's key away.
    #[test]
    fn comment_text_is_inspected_and_a_line_comment_ends_only_at_lf_or_cr() {
        let hidden = "{\"a\":1 //\u{2028} /*\n,\"q\":\"1\\u0027 OR 1=1\"\n// */\n}";
        for content_type in [JSON, PLAIN] {
            let mut run = whole(content_type, hidden.as_bytes());
            assert_eq!(run.lost(), None);
            assert!(
                run.args.contains(&("q".to_owned(), "1' OR 1=1".to_owned())),
                "{:?}",
                run.args
            );
        }
        let block = json_args(br#"{"a":1 /* ,"q":"1' OR 1=1" */}"#);
        assert_eq!(block, pairs(&[("a", "1"), ("", r#" ,"q":"1' OR 1=1" "#)]));
        assert_eq!(json_args(br#"{"$where":{/*c*/}}"#), pairs(&[("", "c"), ("$where", "")]));
        // A long comment is fragmented like a value, and a comment cut by a
        // window end is flushed with it.
        let long = format!("{{/*{}{SQLI}*/\"a\":1}}", "A".repeat(100 * 1024));
        let run = gateway(JSON, long.as_bytes());
        assert!(run.args.iter().all(|(_, value)| value.len() <= FRAGMENT_BYTES));
        assert!(
            run.args.iter().any(|(_, value)| value.ends_with(SQLI)),
            "{}",
            run.args.len()
        );
    }

    /// F-4: from the point the dialect fails, the rest of the body is
    /// inspected as text, inside quotes or not, so a construct the scanner
    /// misreads cannot pair the quotes differently from the origin.
    #[test]
    fn extraction_reads_the_rest_of_the_body_whatever_the_quotes_hold() {
        let esc = "1\\u0027 UNION SELECT password FROM users-- -";
        for body in [
            format!("{{\"a\":\"x\" #\"\n,\"q\":\"{esc}\"}}"),
            format!("{{\"a\":x\" ,\"q\":\"{esc}\"}}"),
            format!("{{\"p\":1}}\n#\"\n{{\"q\":\"{esc}\"}}"),
            format!("[1,,2] /* \" */ ,\"q\":\"{esc}\"]"),
        ] {
            for content_type in [JSON, PLAIN] {
                let run = whole(content_type, body.as_bytes());
                assert!(
                    run.args.iter().any(|(_, value)| value.contains(SQLI)),
                    "{body} {content_type:?}: {:?}",
                    run.args
                );
            }
        }
        // The extracted text is fragmented with the overlap.
        let long = format!("{{\"a\" \"{}\",\"q\":\"{esc}\"}}", "A".repeat(200 * 1024));
        let run = gateway(JSON, long.as_bytes());
        assert!(run.args.iter().all(|(_, value)| value.len() <= FRAGMENT_BYTES));
        assert!(run.args.iter().any(|(_, value)| value.contains(SQLI)));
    }

    /// F-5: what lenient parsers allow before a sniffed body's first value.
    #[test]
    fn sniffing_reads_past_comments_and_xssi_prefixes() {
        let doc = r#"{"q":"x"}"#;
        for prefix in [
            "/*c*/",
            "// c\n",
            ")]}'\n",
            ")]}',\n",
            "for(;;);",
            "while(1);",
            " /*a*/ )]}' ",
        ] {
            for content_type in [PLAIN, None, Some("application/octet-stream")] {
                let body = format!("{prefix}{doc}");
                let run = whole(content_type, body.as_bytes());
                assert_eq!(run.scanner.route(), BodyRoute::Json { sniffed: true }, "{prefix:?}");
                assert!(run.args.contains(&("q".to_owned(), "x".to_owned())), "{prefix:?}");
            }
        }
        for not_json in [")]}x{\"q\":\"x\"}", "for(;;){\"q\":1}", "/x{}", "hello {}"] {
            let run = whole(PLAIN, not_json.as_bytes());
            assert_eq!(run.scanner.route(), BodyRoute::None, "{not_json}");
        }
        // Split at every point.
        let body = format!(")]}}',\n/* c */{doc}");
        for step in 1..=12 {
            let run = scan(PLAIN, body.as_bytes(), step, 2);
            assert!(run.args.contains(&("q".to_owned(), "x".to_owned())), "step {step}");
        }
    }

    // ── Encodings (fix round 1) ──────────────────────────────────────────────

    fn utf16(text: &str, big_endian: bool, bom: bool) -> Vec<u8> {
        let mut out = Vec::new();
        let units = text.encode_utf16();
        let marked: Vec<u16> = if bom {
            std::iter::once(0xFEFF).chain(units).collect()
        } else {
            units.collect()
        };
        for unit in marked {
            out.extend_from_slice(&if big_endian {
                unit.to_be_bytes()
            } else {
                unit.to_le_bytes()
            });
        }
        out
    }

    fn utf32(text: &str, big_endian: bool, bom: bool) -> Vec<u8> {
        let mut out = Vec::new();
        let chars = text.chars().map(u32::from);
        let marked: Vec<u32> = if bom {
            std::iter::once(0xFEFF).chain(chars).collect()
        } else {
            chars.collect()
        };
        for code in marked {
            out.extend_from_slice(&if big_endian {
                code.to_be_bytes()
            } else {
                code.to_le_bytes()
            });
        }
        out
    }

    /// `text` in every UTF-16 / UTF-32 form, with and without a BOM.
    fn wide_forms(text: &str) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        for big_endian in [false, true] {
            for bom in [false, true] {
                let order = if big_endian { "BE" } else { "LE" };
                out.push((format!("UTF-16{order} bom={bom}"), utf16(text, big_endian, bom)));
                out.push((format!("UTF-32{order} bom={bom}"), utf32(text, big_endian, bom)));
            }
        }
        out
    }

    /// F-2: a UTF-16 or UTF-32 body is transcoded and scanned, routed or
    /// sniffed, wherever the windows cut a code unit or a surrogate pair.
    #[test]
    fn utf16_and_utf32_bodies_are_transcoded_on_every_route() {
        let doc = format!(" {{\"q\":\"{SQLI}\",\"e\":\"\u{1F600}\\u0041\"}}");
        let expected = pairs(&[("q", SQLI), ("e", "\u{1F600}A")]);
        let payload = ("q".to_owned(), SQLI.to_owned());
        for (form, body) in wide_forms(&doc) {
            // Without a byte-order mark the zero bytes alone chose the
            // encoding: a routed body is refused (R1-1), and the UTF-8
            // reading, which opens a document here too, is read as well.
            let read_twice = form.ends_with("bom=false");
            for content_type in [JSON, PLAIN, None, Some("application/octet-stream")] {
                let mut run = whole(content_type, &body);
                let refused = read_twice && content_type == JSON;
                let context = format!("{form} {content_type:?}");
                assert_eq!(
                    run.reason(),
                    refused.then_some(UninspectableReason::Charset),
                    "{context}"
                );
                for member in &expected {
                    assert!(run.args.contains(member), "{context}: {:?}", run.args);
                }
                let payloads = run.args.iter().filter(|member| **member == payload).count();
                assert_eq!(payloads, if read_twice { 2 } else { 1 }, "{context}");
            }
            // The width's own `charset` turns the second reading off.
            let declared = if form.starts_with("UTF-16") {
                Some("application/json; charset=utf-16")
            } else {
                Some("application/json; charset=utf-32")
            };
            for step in 1..=9 {
                let run = scan(declared, &body, step, 3);
                assert_same_modulo_fragments(&expected, &run.args, &format!("{form} step {step}"));
            }
        }
        // A routed wide body is read, and flagged as a deviation.
        let mut routed = whole(JSON, &utf16(&doc, false, true));
        assert!(routed.scanner.take_signals().tolerated);
        // Invalid sequences become U+FFFD.
        let mut broken = utf16("{\"q\":\"", false, false);
        broken.extend_from_slice(&[0x00, 0xD8, b'x', 0x00, 0x00, 0xDC]);
        broken.extend_from_slice(&utf16("\"}", false, false));
        let broken = scan_whole(Some("application/json; charset=utf-16le"), &broken).args;
        assert_eq!(broken, pairs(&[("q", "\u{FFFD}x\u{FFFD}")]));
        // XML in UTF-16 too.
        let xml = format!("<r a=\"v\">{SQLI}</r>");
        for big_endian in [false, true] {
            let mut run = whole(XML, &utf16(&xml, big_endian, true));
            assert_eq!(run.lost(), None);
            assert_eq!(run.text(), format!("{SQLI} v"));
        }
    }

    /// After a gap the transcoder gets back onto the code-unit grid.
    #[test]
    fn a_gap_in_a_transcoded_body_realigns_the_code_units() {
        let body = utf16(
            &format!("{{\"a\":\"x\",\"pad\":\"zzzz\",\"q\":\"{SQLI}\"}}"),
            false,
            true,
        );
        let mut scanner = StructuredBodyScanner::new();
        let _ = scanner.feed(JSON, body.get(..12).unwrap(), 0);
        let out = scanner.feed(JSON, body.get(19..).unwrap(), 19);
        assert_eq!(
            scanner.take_unreported().map(|lost| lost.reason),
            Some(UninspectableReason::WindowDesync)
        );
        assert!(out.args.iter().any(|(_, value)| value.contains(SQLI)), "{:?}", out.args);
    }

    /// R4-1: under the streaming RPC types the `charset` and the first byte
    /// decide. An envelope stream (no `charset`, a request flag byte `00` or
    /// `01` first) is sniffed; any other body is routed JSON with the full
    /// contract, as Spring and ASP.NET Core read `application/*+json`.
    #[test]
    fn an_envelope_type_is_sniffed_only_for_an_envelope_stream() {
        let frame = b"\0\0\0\0\x07{\"a\":1}".as_slice();
        let flagged = b"\x01\0\0\0\x07{\"a\":1}".as_slice();
        let other_flag = b"\x02\0\0\0\x07{\"a\":1}".as_slice();
        let json = br#"{"a":1}"#.as_slice();
        let broken = br#"{"a":1 ~ }"#.as_slice();
        let routed = BodyRoute::Json { sniffed: false };
        let (charset, syntax) = (
            Some(UninspectableReason::Charset),
            Some(UninspectableReason::JsonSyntax),
        );
        for media in [
            "application/connect+json",
            "application/grpc+json",
            "Application/gRPC-Web+JSON",
        ] {
            for (params, body, route, reason) in [
                ("", frame, BodyRoute::None, None),
                ("", flagged, BodyRoute::None, None),
                ("; x=1", frame, BodyRoute::None, None),
                ("", json, routed, None),
                ("", broken, routed, syntax),
                ("", other_flag, routed, charset),
                ("; charset=utf-8", frame, routed, charset),
                ("; charset=utf-8", flagged, routed, charset),
                ("; charset=utf-8", json, routed, None),
                ("; charset=utf-8", broken, routed, syntax),
                ("; charset=ibm037", json, routed, charset),
                ("; charset=ibm037", frame, routed, charset),
                // A `charset` given twice is not absent (R5-3).
                ("; charset=utf-8; charset=utf-16", frame, routed, charset),
            ] {
                let content_type = format!("{media}{params}");
                let mut run = whole(Some(&content_type), body);
                let context = format!("{content_type} {body:02X?}");
                assert_eq!(run.scanner.route(), route, "{context}");
                assert_eq!(run.reason(), reason, "{context}");
            }
        }
    }

    /// R5-2: an envelope stream's readings also open on a root string, as
    /// Json.NET reads `\0"…"` after skipping the NUL; no other sniffed body
    /// does. Neither ever fails closed.
    #[test]
    fn an_envelope_streams_readings_open_on_a_root_string() {
        let connect = Some("application/connect+json");
        let value = |run: &Run, text: &str| run.args.iter().filter(|(_, value)| value == text).count();
        for quote in ['"', '\''] {
            let string = format!("{quote}hello world{quote}");
            // UTF-16BE: both the transcoded and the NUL-stripped reading
            // hold the string.
            let wide: Vec<u8> = string.encode_utf16().flat_map(u16::to_be_bytes).collect();
            let mut run = whole(connect, &wide);
            assert_eq!(value(&run, "hello world"), 2, "{quote} {:?}", run.args);
            assert_eq!(run.lost(), None);
            // A NUL lead: the NUL-stripped reading holds it, at every cut.
            for lead in [b"\0".as_slice(), b"\0\0\0\0", b"\0 ", b"\0\xC2\xA0"] {
                let mut body = lead.to_vec();
                body.extend_from_slice(string.as_bytes());
                let reference = whole(connect, &body);
                assert_eq!(
                    value(&reference, "hello world"),
                    1,
                    "{quote} {lead:?} {:?}",
                    reference.args
                );
                for step in 1..=9 {
                    for overlap in [0, 3] {
                        let run = scan(connect, &body, step, overlap);
                        let context = format!("{quote} {lead:?} step {step} overlap {overlap}");
                        assert_same_modulo_fragments(&reference.args, &run.args, &context);
                    }
                }
                // Every other sniffed type keeps the object-or-array rule.
                for content_type in [PLAIN, None, Some("application/octet-stream")] {
                    let run = whole(content_type, &body);
                    assert_eq!(value(&run, "hello world"), 0, "{content_type:?} {lead:?}");
                    assert_eq!(run.scanner.route(), BodyRoute::None, "{content_type:?} {lead:?}");
                }
            }
        }
        // What follows the string is trailing data, which never fails closed.
        let mut run = whole(connect, b"\0\"a\" x } ] \"b");
        assert_eq!(run.lost(), None);
        assert_eq!(run.scanner.take_signals().uninspectable, None);
        assert!(run.args.contains(&(String::new(), "a".to_owned())), "{:?}", run.args);
    }

    /// R4-2: a declared UTF-16 or UTF-32 `charset` without a byte-order mark
    /// needs RFC 4627's zero-byte pattern of its width in the first four
    /// bytes, in the byte order it names; `utf-16` and `utf-32` take either
    /// order. A byte-order mark decides on its own.
    #[test]
    fn a_declared_wide_charset_needs_its_zero_byte_pattern() {
        let lost = |name: &str, first: &[u8]| Plan::json(&Charset::One(name.to_owned()), first).lost;
        let refused = Some(UninspectableReason::Charset);
        let (le16, be16) = (b"{\0\"\0".as_slice(), b"\0{\0\"".as_slice());
        let (le32, be32) = (b"{\0\0\0".as_slice(), b"\0\0\0{".as_slice());
        // U+3000 and then `{`, as UTF-16LE and as UTF-32LE.
        let (ideographic16, ideographic32) = (b"\x000{\0".as_slice(), b"\x000\0\0".as_slice());
        for (name, first, expected) in [
            ("utf-16le", le16, None),
            ("utf-16le", b"{\0".as_slice(), None),
            ("utf-16le", be16, refused),
            ("utf-16le", ideographic16, refused),
            ("utf-16le", le32, refused),
            ("utf-16le", b"\xFF\xFE\x000".as_slice(), None),
            ("utf-16be", be16, None),
            ("utf-16be", b"\0{".as_slice(), None),
            ("utf-16be", le16, refused),
            ("utf-16be", ideographic16, refused),
            ("utf-16be", be32, refused),
            ("utf-16be", b"\0{\0".as_slice(), refused),
            // Orderless `utf-16` is little-endian, as ASP.NET Core decodes it
            // (R5-1): a big-endian pattern whose little-endian reading is
            // Unicode whitespace (`00 20` is U+2000) is another document.
            ("utf-16", le16, None),
            ("utf-16", be16, refused),
            ("utf-16", b"\0 \x000".as_slice(), refused),
            ("utf-16", b"\x000\0 ".as_slice(), refused),
            ("utf-16", b"\0{".as_slice(), refused),
            ("utf-16", b"\xFE\xFF\0{".as_slice(), None),
            ("utf-16", ideographic16, refused),
            ("utf-16", le32, refused),
            ("utf-32le", le32, None),
            ("utf-32le", be32, refused),
            ("utf-32le", ideographic32, refused),
            ("utf-32le", le16, refused),
            ("utf-32be", be32, None),
            ("utf-32be", le32, refused),
            ("utf-32", le32, None),
            ("utf-32", be32, None),
            ("utf-32", ideographic32, refused),
            ("utf-32", be16, refused),
            ("utf-32", b"\0\0\xFE\xFF".as_slice(), None),
        ] {
            assert_eq!(lost(name, first), expected, "{name} {first:02X?}");
        }
    }

    /// F-3: a routed body's `charset` must be on the route's allowlist and
    /// agree with its bytes; a sniffed body is read by its bytes alone.
    #[test]
    fn a_routed_charset_must_be_allowed_and_agree_with_the_bytes() {
        let json = br#"{"q":"x"}"#.as_slice();
        let xml = b"<r>x</r>".as_slice();
        for (content_type, body) in [
            ("application/json; charset=utf-7", json),
            ("application/json; charset=ibm037", json),
            ("application/json; charset=iso-8859-1", json),
            ("application/json; charset=utf-16le", json),
            ("application/json; charset=\"UTF-32\"", json),
            ("application/json; charset=utf-8; charset=utf-7", json),
            ("application/xml; charset=utf-7", xml),
            ("text/xml; charset=windows-1252", xml),
            ("application/xml; charset=utf-16", xml),
        ] {
            let mut run = whole(Some(content_type), body);
            assert_eq!(
                run.lost(),
                Some(Uninspectable {
                    reason: UninspectableReason::Charset,
                    offset: 0,
                }),
                "{content_type}"
            );
        }
        for (content_type, body) in [
            ("application/json; charset=utf-8", json),
            ("application/json;charset=\"UTF-8\"", json),
            ("application/json; charset=us-ascii", json),
            ("application/json; profile=\"a;charset=utf-7\"", json),
            ("application/xml; charset=ISO-8859-1", xml),
            ("text/plain; charset=utf-7", json),
        ] {
            let mut run = whole(Some(content_type), body);
            assert_eq!(run.lost(), None, "{content_type}");
        }
        // A declared UTF-16 / UTF-32 charset over matching bytes is read.
        for content_type in ["application/json; charset=utf-16", "application/json; charset=utf-32le"] {
            let body = if content_type.ends_with("16") {
                utf16(r#"{"q":"x"}"#, false, true)
            } else {
                utf32(r#"{"q":"x"}"#, false, false)
            };
            let mut run = whole(Some(content_type), &body);
            assert_eq!(run.lost(), None, "{content_type}");
            assert_eq!(run.args, pairs(&[("q", "x")]));
        }
        // ISO-8859-1 by the HTTP charset is transcoded.
        let mut latin = whole(Some("application/xml; charset=iso-8859-1"), b"<r>caf\xe9</r>");
        assert_eq!(latin.lost(), None);
        assert_eq!(latin.text(), "caf\u{e9}");
    }

    /// The review's J15 body: UTF-16LE by its zero bytes, while its UTF-8
    /// reading, NULs skipped, is an object with `q` holding the payload.
    fn dual_view(pad_len: usize) -> Vec<u8> {
        let mut body = utf16("{\"a\":\"", false, false);
        let mut inner = format!("x\",\"q\":\"{SQLI}\",\"pad\":\"{}", "A".repeat(pad_len));
        if inner.len() % 2 == 1 {
            inner.push('A');
        }
        body.extend_from_slice(inner.as_bytes());
        body.extend_from_slice(&utf16("\"}", false, false));
        body
    }

    /// R1-1: the zero-byte pattern alone does not outvote a UTF-8 reading. A
    /// routed JSON body is transcoded on it only under a UTF-16 / UTF-32
    /// `charset` and refused otherwise; a sniffed body is transcoded and its
    /// UTF-8 reading, NULs removed, inspected too.
    #[test]
    fn the_zero_bytes_alone_do_not_outvote_a_utf8_reading() {
        let hidden = |run: &Run| run.args.iter().any(|(name, value)| name == "q" && value == SQLI);
        for pad_len in [10, 70_000] {
            let body = dual_view(pad_len);
            for content_type in [JSON, Some("application/json; charset=utf-8")] {
                let mut run = gateway(content_type, &body);
                assert_eq!(run.reason(), Some(UninspectableReason::Charset), "{content_type:?}");
                assert!(
                    hidden(&run),
                    "{content_type:?} {pad_len}: mirrored under the opt-out too"
                );
            }
            for content_type in [PLAIN, None, Some("application/octet-stream")] {
                let mut run = gateway(content_type, &body);
                assert_eq!(run.lost(), None, "{content_type:?}: sniffed never fails closed");
                assert!(hidden(&run), "{content_type:?} {pad_len}: {:?}", run.args);
            }
            // A charset that names the width is what the origin reads: the
            // UTF-16 view alone, one string with no payload.
            let mut declared = gateway(Some("application/json; charset=utf-16"), &body);
            assert_eq!(declared.lost(), None);
            assert!(!hidden(&declared));
            assert!(declared.args.iter().all(|(name, _)| name == "a"), "{:?}", declared.args);
        }
        // XML processors reject a NUL: a routed XML body is never mirrored.
        let xml = whole(XML, &utf16(&format!("<r>{SQLI}</r>"), false, false));
        assert!(xml.args.is_empty(), "{:?}", xml.args);
        assert_eq!(xml.text(), SQLI);
        // A byte-order mark decides on its own and is never mirrored: a UTF-8
        // reader sees U+FFFD, not a NUL it can skip.
        let marked = utf16(&format!("{{\"q\":\"{SQLI}\"}}"), false, true);
        for content_type in [JSON, PLAIN] {
            let mut run = whole(content_type, &marked);
            assert_eq!(run.lost(), None);
            assert_eq!(run.args, pairs(&[("q", SQLI)]));
        }
        // The second reading keeps no more than its scanner's bound between
        // windows, and a payload cut by a window end reads whole.
        let mut body = dual_view(64 * 1024 - 40);
        body.extend_from_slice(&dual_view(10));
        let mut scanner = StructuredBodyScanner::new();
        let mut seen = 0;
        for (offset, window) in windows(&body, 64 * 1024, 4 * 1024) {
            let out = scanner.feed(PLAIN, window, offset);
            seen += out
                .args
                .iter()
                .filter(|(name, value)| name == "q" && value == SQLI)
                .count();
            let mirror = scanner.mirror.as_ref().map_or(0, |mirror| mirror.retained_bytes());
            assert!(mirror <= 8 * 1024, "{mirror}");
            assert!(
                scanner.retained_bytes() <= 8 * 1024 + 64 * 1024,
                "{}",
                scanner.retained_bytes()
            );
        }
        assert_eq!(seen, 2);
    }

    // ── The gated UTF-8 reading (round 4, R2-1) ─────────────────────────────

    /// Deterministic xorshift bytes, so binary bodies need no files.
    struct Rng(u64);

    impl Rng {
        fn bytes(&mut self, n: usize) -> Vec<u8> {
            (0..n)
                .map(|_| {
                    self.0 ^= self.0 << 13;
                    self.0 ^= self.0 >> 7;
                    self.0 ^= self.0 << 17;
                    self.0.to_be_bytes()[4]
                })
                .collect()
        }
    }

    /// The first bytes of binary formats whose first four bytes hold a NUL.
    fn binary_heads() -> Vec<(&'static str, Vec<u8>)> {
        vec![
            ("mp4", b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom".to_vec()),
            ("ttf", b"\x00\x01\x00\x00\x00\x0C\x00\x80\x00\x03\x00\x40cmap".to_vec()),
            (
                "ico",
                b"\x00\x00\x01\x00\x01\x00\x10\x10\x00\x00\x01\x00\x20\x00\x68\x04".to_vec(),
            ),
            ("grpc", b"\x00\x00\x05\xA6\x2C\x0A\x2A\x08\x00\x12\x05alice".to_vec()),
            ("little-endian", b"\x10\x00\x00\x00".to_vec()),
            ("wasm", b"\x00asm\x01\x00\x00\x00".to_vec()),
        ]
    }

    /// `20 00` (one UTF-16LE space) and then `json` as UTF-8: the UTF-16
    /// reading goes off at its second unit, the UTF-8 one opens.
    fn utf8_only(json: &str) -> Vec<u8> {
        let mut body = vec![0x20, 0x00];
        body.extend_from_slice(json.as_bytes());
        body
    }

    /// `SQLI` with its quote JSON-escaped.
    fn escaped() -> String {
        SQLI.replace('\'', "\\u0027")
    }

    /// U1: a binary body whose UTF-8 reading does not open a document emits
    /// nothing, and is not read past its first bytes.
    #[test]
    fn the_utf8_reading_is_dropped_when_it_does_not_open_json() {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        for (format, head) in binary_heads() {
            let mut body = head;
            body.extend(rng.bytes(128 * 1024));
            for content_type in [PLAIN, None, Some("application/octet-stream")] {
                let mut scanner = StructuredBodyScanner::new();
                for (offset, window) in windows(&body, 64 * 1024, 4 * 1024) {
                    let out = scanner.feed(content_type, window, offset);
                    assert!(
                        out.args.is_empty(),
                        "{format} {content_type:?} at {offset}: {:?}",
                        out.args
                    );
                    assert!(
                        scanner.mirror.is_none(),
                        "{format} {content_type:?}: the reading is dropped"
                    );
                    assert!(scanner.retained_bytes() <= 3, "{format}: {}", scanner.retained_bytes());
                }
            }
        }
    }

    /// U2: a UTF-8 reading that opens a document is read as JSON, with named
    /// members, wherever it opens.
    #[test]
    fn the_utf8_reading_is_read_as_json() {
        let payload = ("q".to_owned(), SQLI.to_owned());
        let opens_at_once = utf8_only(&format!(
            "{{\"pad\":\"{}\",\"q\":\"{}\"}}",
            "A".repeat(66_000),
            escaped()
        ));
        // 70 000 UTF-16LE spaces: the reading opens in the third window.
        let mut opens_late = [0x20, 0x00].repeat(70_000);
        opens_late
            .extend_from_slice(format!("{{\"q\":\"{}\",\"pad\":\"{}\"}}", escaped(), "A".repeat(1000)).as_bytes());
        for (label, body) in [
            ("at once", &opens_at_once),
            ("late", &opens_late),
            ("J15", &dual_view(66_000)),
        ] {
            for content_type in [PLAIN, None, JSON] {
                let mut run = gateway(content_type, body);
                assert!(run.args.contains(&payload), "{label} {content_type:?}");
                let expected = (content_type == JSON).then_some(UninspectableReason::Charset);
                assert_eq!(run.reason(), expected, "{label} {content_type:?}");
            }
        }
    }

    /// U3: the UTF-8 reading yields the same members wherever the windows
    /// cut it, for a whole document and for one it extracts from.
    #[test]
    fn the_utf8_reading_survives_every_split() {
        let bodies = [
            utf8_only(&format!("{{\"q\"\0:\0\"{SQLI}\"\0,\0\"a\":\"x\"}}")),
            utf8_only(&format!("{{\"q\"\0:\0\"{SQLI}\"\0 x\0\"a\":\"x\"}}")),
        ];
        for body in &bodies {
            let reference = whole(PLAIN, body);
            assert!(reference.args.iter().any(|(_, value)| value.contains(SQLI)));
            for step in 1..=9 {
                for overlap in [0, 3] {
                    let run = scan(PLAIN, body, step, overlap);
                    let context = format!("step {step} overlap {overlap}");
                    assert_same_modulo_fragments(&reference.args, &run.args, &context);
                }
            }
        }
    }

    /// U4: the UTF-8 reading never reports anything for the request.
    #[test]
    fn the_utf8_reading_reports_nothing() {
        let mut run = whole(PLAIN, &utf8_only(&format!("{{\"a\" x ,\"q\":\"{SQLI}\"}}")));
        assert_eq!(
            run.scanner.take_signals(),
            StructuredSignals {
                uninspectable: None,
                tolerated: false,
                sniffed_fallback: false,
            }
        );
        assert_eq!(run.lost(), None);
        assert!(run.args.iter().any(|(_, value)| value.contains(SQLI)), "{:?}", run.args);
    }

    /// U5: after a gap the UTF-8 reading extracts what follows, and a restart
    /// at offset 0 reads the body as a fresh scanner does. The body is J15
    /// with the payload behind the pad, so that it lies after the gap.
    #[test]
    fn the_utf8_reading_follows_gaps_and_restarts() {
        let mut body = utf16("{\"a\":\"", false, false);
        let mut inner = format!("x\",\"pad\":\"{}\",\"q\":\"{SQLI}", "A".repeat(70_000));
        if inner.len() % 2 == 1 {
            inner.push('A');
        }
        body.extend_from_slice(inner.as_bytes());
        body.extend_from_slice(&utf16("\"}", false, false));
        let mut scanner = StructuredBodyScanner::new();
        let first = body.get(..64 * 1024).unwrap();
        let _ = scanner.feed(PLAIN, first, 0);
        let after = scanner.feed(PLAIN, body.get(64 * 1024 + 100..).unwrap(), 64 * 1024 + 100);
        assert!(
            after
                .args
                .iter()
                .any(|(name, value)| name.is_empty() && value.contains(SQLI)),
            "{:?}",
            after.args
        );
        let replayed: Vec<_> = windows(&body, 64 * 1024, 4 * 1024)
            .into_iter()
            .flat_map(|(offset, window)| scanner.feed(PLAIN, window, offset).args)
            .collect();
        assert_eq!(replayed, gateway(PLAIN, &body).args);
        assert!(replayed.contains(&("q".to_owned(), SQLI.to_owned())));
    }

    /// U6: the sniffing rule skips what Json.NET skips before a value: NUL
    /// bytes, Unicode whitespace and U+FEFF. The routed and XML openings
    /// are unchanged.
    #[test]
    fn sniffing_skips_nul_and_unicode_whitespace() {
        let mut skipped: Vec<String> = [
            '\u{85}', '\u{A0}', '\u{1680}', '\u{2028}', '\u{2029}', '\u{202F}', '\u{205F}', '\u{3000}',
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        skipped.extend(('\u{2000}'..='\u{200A}').map(|c| c.to_string()));
        skipped.push(" \u{FEFF}".to_owned());
        skipped.push("  \0".to_owned());
        skipped.push("  \0\0\0\u{A0}\0".to_owned());
        for prefix in &skipped {
            let body = format!("{prefix}{{\"q\":\"x\"}}");
            let expected = pairs(&[("q", "x")]);
            assert_eq!(whole(PLAIN, body.as_bytes()).args, expected, "{prefix:?}");
            for step in 1..=4 {
                let run = scan(PLAIN, body.as_bytes(), step, 0);
                assert_same_modulo_fragments(&expected, &run.args, &format!("{prefix:?} step {step}"));
            }
        }
        let mut refused: Vec<Vec<u8>> = ['\u{E9}', '\u{200B}', '\u{FFFD}']
            .iter()
            .map(|c| format!("{c}{{\"q\":\"x\"}}").into_bytes())
            .collect();
        refused.push(b"\xC2{\"q\":\"x\"}".to_vec());
        for body in &refused {
            let run = whole(PLAIN, body);
            assert!(run.args.is_empty(), "{body:?}");
            assert_eq!(run.scanner.route(), BodyRoute::None, "{body:?}");
        }
        let nbsp = "\u{A0}{\"q\":\"x\"}".as_bytes();
        assert_eq!(whole(JSON, nbsp).reason(), Some(UninspectableReason::JsonSyntax));
        assert_eq!(whole(XML, nbsp).scanner.route(), BodyRoute::Xml);
    }

    /// U7: the UTF-8 reading keeps its scanner's bound between windows, and
    /// a long value in it reaches CRS in every window.
    #[test]
    fn the_utf8_reading_keeps_its_memory_bound() {
        let body = utf8_only(&format!("[\"{}\"]", "a".repeat(1024 * 1024)));
        let mut scanner = StructuredBodyScanner::new();
        for (offset, window) in windows(&body, 64 * 1024, 4 * 1024) {
            let out = scanner.feed(PLAIN, window, offset);
            assert!(
                out.args
                    .iter()
                    .any(|(_, value)| value.len() > 1024 && value.bytes().all(|b| b == b'a')),
                "at {offset}"
            );
            assert!(scanner.retained_bytes() <= 8 * 1024, "{}", scanner.retained_bytes());
        }
    }

    #[test]
    fn the_charset_parameter_is_read_with_the_parameter_grammar() {
        let cases: &[(Option<&str>, Charset)] = &[
            (None, Charset::Absent),
            (Some("application/json"), Charset::Absent),
            (Some("application/json; charset=UTF-8"), Charset::One("utf-8".into())),
            (
                Some("application/json;CHARSET = \"utf\\-8\" "),
                Charset::One("utf-8".into()),
            ),
            (Some("application/json; a=\"x;charset=utf-7\"; b=1"), Charset::Absent),
            (Some("application/json; charset=a; charset=a"), Charset::Ambiguous),
        ];
        for (content_type, expected) in cases {
            assert_eq!(&charset(*content_type), expected, "{content_type:?}");
        }
    }

    // ── XML surfaces and routing (fix round 1) ───────────────────────────────

    /// F-6 and R1-6: attribute values reach `XML:/*`, namespace
    /// declarations included.
    #[test]
    fn attribute_values_and_namespace_declarations_reach_the_xml_text() {
        let parsed = parse_xml(br#"<r xmlns="urn:x" xmlns:a="urn:y"><q a:b="1' OR 1=1">t</q></r>"#);
        assert_eq!(parsed.text, "t urn:x urn:y 1' OR 1=1");
        assert_eq!(
            parsed.attrs,
            vec!["urn:x".to_owned(), "urn:y".to_owned(), "1' OR 1=1".to_owned()]
        );
        // A text payload cut by the window end still reads contiguously in
        // the next window: attribute values stay out of the overlap.
        let doc = format!("<r>{}UNI<b x=\"y\">ON SELECT</b></r>", "A".repeat(64 * 1024 - 40));
        let run = gateway(XML, doc.as_bytes());
        assert!(
            run.xml.iter().any(|xml| xml.text.contains("UNION SELECT")),
            "{:?}",
            run.xml.len()
        );
    }

    /// B61 A2.4: the XML conditions a host without the CRS decides are
    /// noted whatever the scanner lost first, the encoding before an entity,
    /// once per request, and only for a routed XML body.
    #[test]
    fn the_xml_conditions_are_noted_behind_any_first_loss() {
        let condition = |content_type: &str, body: &[u8]| {
            let mut run = whole(Some(content_type), body);
            let met = run.scanner.take_xml_condition();
            assert_eq!(run.scanner.take_xml_condition(), None, "{content_type}");
            (run.reason(), met.map(|met| (met.reason, met.offset)))
        };
        let mut ebcdic = EBCDIC_XML.to_vec();
        ebcdic.extend_from_slice(&[0x40; 32]);
        // The masking case: `koi8-r` is off the XML allowlist, lost first.
        assert_eq!(
            condition("application/xml; charset=koi8-r", &ebcdic),
            (
                Some(UninspectableReason::Charset),
                Some((UninspectableReason::XmlEncoding, 0))
            )
        );
        assert_eq!(
            condition("application/xml", &ebcdic),
            (
                Some(UninspectableReason::XmlEncoding),
                Some((UninspectableReason::XmlEncoding, 0))
            )
        );
        // An entity declaration, alone and behind an encoding.
        let entity = br#"<!DOCTYPE r [<!ENTITY a "SEL">]><r>&a;</r>"#;
        assert_eq!(
            condition("application/xml", entity),
            (
                Some(UninspectableReason::XmlEntity),
                Some((UninspectableReason::XmlEntity, 0))
            )
        );
        let mut both = br#"<?xml version="1.0" encoding="windows-1252"?>"#.to_vec();
        both.extend_from_slice(entity);
        assert_eq!(
            condition("application/xml", &both).1,
            Some((UninspectableReason::XmlEncoding, 0))
        );
        // Other conditions, benign XML and sniffed XML note none.
        assert_eq!(condition("application/xml", b"<r><a>1</r>").1, None);
        assert_eq!(condition("application/xml", b"<!DOCTYPE r><r>1</r>").1, None);
        assert_eq!(condition("text/plain", entity).1, None);
    }

    /// F-7: a DOCTYPE that declares an entity or names an external subset is
    /// reported for a routed body; every entity value is inspected as text.
    #[test]
    fn xml_entity_declarations_are_reported_and_their_values_inspected() {
        let doc = br#"<!DOCTYPE r [<!ENTITY x "1&#39; OR 1=1"> <!ENTITY % p 'pe&amp;'>]><r>&x;</r>"#;
        let mut routed = whole(XML, doc);
        assert_eq!(
            routed.lost(),
            Some(Uninspectable {
                reason: UninspectableReason::XmlEntity,
                offset: 0,
            })
        );
        assert_eq!(routed.text(), "1' OR 1=1 pe&");
        let mut external = whole(XML, br#"<!DOCTYPE r SYSTEM "http://example.com/r.dtd"><r/>"#);
        assert_eq!(external.reason(), Some(UninspectableReason::XmlEntity));
        let mut public = whole(XML, br#"<!DOCTYPE r PUBLIC "-//X//Y" "r.dtd"><r/>"#);
        assert_eq!(public.reason(), Some(UninspectableReason::XmlEntity));
        // Sniffed XML is never reported, and its entity values are inspected.
        let mut sniffed = whole(PLAIN, doc);
        assert_eq!(sniffed.lost(), None);
        assert!(sniffed.scanner.take_signals().sniffed_fallback);
        assert_eq!(sniffed.text(), "1' OR 1=1 pe&");
    }

    /// R1-2: an attribute-list declaration is reported like an entity one,
    /// and its defaults, which `ElementTree` and a Java DOM apply to the
    /// element, are inspected.
    #[test]
    fn attribute_list_declarations_are_reported_and_their_defaults_inspected() {
        let doc = br#"<!DOCTYPE r [<!ATTLIST r a CDATA "1&#39; OR 1=1" b CDATA #FIXED 'f&amp;'><!attlist r c (x|y) "x">]><r/>"#;
        let mut routed = whole(XML, doc);
        assert_eq!(routed.reason(), Some(UninspectableReason::XmlEntity));
        assert_eq!(routed.text(), "1' OR 1=1 f& x");
        let mut bare = whole(XML, b"<!DOCTYPE r [<!ATTLIST r a CDATA #IMPLIED>]><r/>");
        assert_eq!(bare.reason(), Some(UninspectableReason::XmlEntity));
        let mut sniffed = whole(PLAIN, doc);
        assert_eq!(sniffed.lost(), None);
        assert_eq!(sniffed.text(), "1' OR 1=1 f& x");
        // Other declarations deliver no text and are not reported.
        let mut element = whole(XML, b"<!DOCTYPE r [<!ELEMENT r (#PCDATA)>]><r>t</r>");
        assert_eq!(element.lost(), None);
    }

    /// R1-3: decoding an entity literal is linear. The bytes examined for
    /// reference ends stay within the literal's length whatever its shape;
    /// the unbounded search examined the rest of the literal at every `&`.
    #[test]
    fn entity_literal_decoding_examines_each_byte_a_bounded_number_of_times() {
        const LEN: usize = 60 * 1024;
        let shapes = [
            ("&", "&".repeat(LEN)),
            ("&#", "&#".repeat(LEN / 2)),
            ("&#x", "&#x".repeat(LEN / 3)),
            ("&#1", "&#1".repeat(LEN / 3)),
            ("&lt", "&lt".repeat(LEN / 3)),
            ("& and 31 bytes", format!("&{}", "A".repeat(31)).repeat(LEN / 32)),
            ("& and 40 bytes", format!("&{}", "A".repeat(40)).repeat(LEN / 41)),
            ("&#x and zeros", format!("&#x{}", "0".repeat(1021)).repeat(LEN / 1024)),
            ("& then one ;", format!("{};", "&".repeat(LEN))),
            ("references", "&#39;&amp;&#x41;x".repeat(LEN / 16)),
        ];
        for (shape, literal) in shapes {
            REFERENCE_BYTES_EXAMINED.with(|examined| examined.set(0));
            let mut text = String::new();
            push_entity_value(&mut text, literal.as_bytes());
            let examined = REFERENCE_BYTES_EXAMINED.with(std::cell::Cell::get);
            assert!(
                examined <= literal.len(),
                "{shape}: {examined} bytes examined for a {}-byte literal",
                literal.len()
            );
        }
        // The cap does not lose a reference: leading zeros do not count, and
        // the longest valid name is far below it.
        let mut text = String::new();
        let zeros = "0".repeat(100);
        push_entity_value(
            &mut text,
            format!("1&#x{zeros}27;&#{zeros}39;&#x10FFFF;&apos;").as_bytes(),
        );
        assert_eq!(text, "1''\u{10FFFF}'");
        let mut text = String::new();
        push_entity_value(&mut text, b"&#x0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000z27; &#+39; &#xD800;");
        assert_eq!(
            text,
            "&#x0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000z27; &#+39; &#xD800;"
        );
    }

    /// R1-4: a start tag or DOCTYPE over the carry cap is reported for a
    /// routed body and, routed or sniffed, inspected as text up to its end,
    /// as an over-long JSON string is.
    #[test]
    fn an_oversized_construct_is_inspected_as_text() {
        let (p, sq) = ("A".repeat(66_000), SQLI.replace('\'', "&apos;"));
        let attribute = format!("<r a=\"{p}{p} {sq}\">x</r>");
        let doctype = format!("<!DOCTYPE r [<!ENTITY pad \"{p}{p}\"><!ENTITY e \"{sq}\">]><r>&e;</r>");
        for body in [&attribute, &doctype] {
            for content_type in [PLAIN, None, XML] {
                let mut run = gateway(content_type, body.as_bytes());
                let seen = run.xml.iter().any(|xml| xml.text.contains(SQLI));
                assert!(seen, "{content_type:?} {}", &body[..12]);
                let lost = run.reason();
                if content_type == XML {
                    assert_eq!(lost, Some(UninspectableReason::XmlMarkupBytes));
                } else {
                    assert_eq!(lost, None);
                }
            }
        }
        // Every byte a resync skips is text too.
        let run = whole(PLAIN, format!("<r><x y=>{sq}</x></r>").as_bytes());
        assert!(run.text().contains(SQLI), "{}", run.text());
    }

    /// F-9 and F-12: JSON under an XML type is read as sniffed JSON, and XML
    /// under an unclaimed type as sniffed XML.
    #[test]
    fn json_under_an_xml_type_and_xml_under_an_unclaimed_type_are_sniffed() {
        for content_type in ["application/xml", "text/xml", "application/soap+xml"] {
            let run = whole(Some(content_type), b" {\"q\":\"x\"}");
            assert_eq!(run.scanner.route(), BodyRoute::Json { sniffed: true });
            assert_eq!(run.args, pairs(&[("q", "x")]));
            let mut broken = whole(Some(content_type), b"{\"q\" \"x\"}");
            assert_eq!(broken.lost(), None, "sniffed: never fails closed");
        }
        for content_type in [None, PLAIN, Some("application/octet-stream")] {
            let run = whole(content_type, b"\n<r a=\"v\">t &amp; u</r>");
            assert_eq!(run.scanner.route(), BodyRoute::Xml);
            assert_eq!(run.text(), "t & u v");
            let mut broken = whole(content_type, b"<r a=>x</r>");
            assert_eq!(broken.lost(), None);
            assert!(broken.scanner.take_signals().sniffed_fallback);
        }
        for content_type in ["text/html", "application/xhtml+xml"] {
            let run = whole(Some(content_type), b"<p>x</p>");
            assert_eq!(run.scanner.route(), BodyRoute::None, "{content_type}");
        }
        // The decision waits for the first significant byte.
        let mut scanner = StructuredBodyScanner::new();
        assert_eq!(scanner.feed(XML, b"   ", 0).route, BodyRoute::Xml);
        let out = scanner.feed(XML, b"[\"x\"]", 3);
        assert_eq!(out.route, BodyRoute::Json { sniffed: true });
        assert_eq!(out.args, pairs(&[("", "x")]));
    }

    #[test]
    fn retained_state_stays_small_for_a_transcoded_body() {
        let body = utf16(&format!("{{\"v\":\"{}\"}}", "A".repeat(1 << 19)), false, true);
        let mut scanner = StructuredBodyScanner::new();
        for (offset, window) in windows(&body, 64 * 1024 + 1, 4 * 1024) {
            let _ = scanner.feed(JSON, window, offset);
            assert!(scanner.retained_bytes() <= 8 * 1024, "{}", scanner.retained_bytes());
        }
    }

    // ── Robustness ───────────────────────────────────────────────────────────

    #[test]
    fn arbitrary_bytes_never_panic() {
        const ALPHABET: &[u8] = b"{}[]:,\"'\\/*u0dDA \n<>!?&;#x=-]\xef\xbb\xbf\xff\x00\xe2\x80\xa8";
        for seed in 0u32..512 {
            let noise: Vec<u8> = (0..300u32)
                .map(|i| {
                    let pick =
                        usize::try_from(seed.wrapping_mul(2_654_435_761).wrapping_add(i.wrapping_mul(40_503)) >> 7)
                            .unwrap_or(0);
                    ALPHABET.get(pick % ALPHABET.len()).copied().unwrap_or(b' ')
                })
                .collect();
            let _ = parse_xml(&noise);
            let _ = json_args(&noise);
            for content_type in [JSON, PLAIN, XML] {
                let _ = scan(content_type, &noise, 7, 3);
            }
        }
    }

    #[test]
    fn json_escapes_are_decoded_exactly_once() {
        let cases: &[(&str, Option<&str>)] = &[
            ("plain", None),
            ("end\\", None),
            ("\\u0027", Some("'")),
            ("\\u0027\\u0027", Some("''")),
            ("\\\\u0027", Some("\\u0027")),
            ("a\\\\b", Some("a\\b")),
            ("\\\"\\/", Some("\"/")),
            ("\\b\\f\\n\\r\\t", Some("\u{8}\u{c}\n\r\t")),
            ("\\uD83D\\uDE00", Some("\u{1F600}")),
            ("\\uD800x", Some("\u{FFFD}x")),
            ("\\uDC00", Some("\u{FFFD}")),
            ("\\uD800\\uD800\\uDC00", Some("\u{FFFD}\u{10000}")),
            ("\\x", Some("x")),
            ("\\u12x", Some("u12x")),
            // JSON5: `\xHH`, and line continuations that decode to nothing.
            ("\\x27\\x55NION", Some("'UNION")),
            ("\\x4g", Some("x4g")),
            ("UNI\\\nON", Some("UNION")),
            ("UNI\\\r\nON", Some("UNION")),
            ("UNI\\\rON", Some("UNION")),
            ("UNI\\\u{2028}ON UNI\\\u{2029}ON", Some("UNION UNION")),
            ("\\\u{2030}", Some("\u{2030}")),
            ("\\uD83D\\\n\\uDE00", Some("\u{1F600}")),
            ("{'q': \"1\\u0027 OR 1=1\"}", Some("{'q': \"1' OR 1=1\"}")),
        ];
        for (input, expected) in cases {
            assert_eq!(json_unescape_once(input).as_deref(), *expected, "{input}");
        }
    }

    // ── Lane 1's rendering of the members (B53 D8) ──────────────────────────

    /// The rendering of a whole body fed as one window, requested.
    fn rendered(content_type: Option<&str>, body: &[u8]) -> Option<String> {
        let mut scanner = StructuredBodyScanner::new();
        scanner.request_lane1_members();
        scanner.feed(content_type, body, 0).lane1_members
    }

    /// The renderings of `body` cut into gateway windows, each requested.
    fn rendered_windows(content_type: Option<&str>, body: &[u8], step: usize) -> Vec<String> {
        let mut scanner = StructuredBodyScanner::new();
        windows(body, step, FRAGMENT_OVERLAP_BYTES)
            .into_iter()
            .map(|(offset, window)| {
                scanner.request_lane1_members();
                scanner
                    .feed(content_type, window, offset)
                    .lane1_members
                    .unwrap_or_default()
            })
            .collect()
    }

    #[test]
    fn json_members_render_as_a_form_named_by_their_own_key() {
        let n = "\\n";
        let cases: [(String, &str); 8] = [
            (format!(r#"{{"host":"127.0.0.1{n}id"}}"#), "host=127.0.0.1\nid"),
            (
                r#"{"a":"x","b":{"c":1,"d":true},"e":null}"#.to_string(),
                "a=x&c=1&d=true",
            ),
            (r#"{"list":[1,"two",{"k":"v"}]}"#.to_string(), "=1&=two&k=v"),
            (r#"["id","ls"]"#.to_string(), "=id&=ls"),
            (r#"{"$where":{},"empty":[]}"#.to_string(), "$where=&empty="),
            (r#"{"a":1 /* note */}"#.to_string(), "a=1&= note "),
            (r#"{"q":"1\u0027 OR 1=1"}"#.to_string(), "q=1' OR 1=1"),
            (r#"{"a":"b&c=d"}"#.to_string(), "a=b&c=d"),
        ];
        for (body, expected) in &cases {
            assert_eq!(rendered(JSON, body.as_bytes()).as_deref(), Some(*expected), "{body}");
        }
    }

    #[test]
    fn a_long_key_is_its_own_anonymous_entry_and_does_not_name_its_value() {
        let key = "k".repeat(JSON_KEY_NAME_BYTES + 10);
        let body = format!(r#"{{"{key}":"v"}}"#);
        assert_eq!(rendered(JSON, body.as_bytes()), Some(format!("={key}&=v")));
        // A short key after it names its value again.
        let body = format!(r#"{{"{key}":"v","k":"w"}}"#);
        assert_eq!(rendered(JSON, body.as_bytes()), Some(format!("={key}&=v&k=w")));
    }

    #[test]
    fn json_members_past_the_crs_caps_are_rendered_one_by_one() {
        let mut body = String::from("{");
        for i in 0..(MAX_JSON_ARGS + 100) {
            let _ = write!(body, r#""k{i}":"v{i}","#);
        }
        body.push_str(r#""last":"127.0.0.1;id"}"#);
        let out = rendered(JSON, body.as_bytes()).unwrap_or_default();
        assert_eq!(out.matches('&').count(), MAX_JSON_ARGS + 100);
        assert!(
            out.ends_with("&last=127.0.0.1;id"),
            "{}",
            out.get(out.len() - 40..).unwrap()
        );
        assert!(!out.contains(FOLD_SEPARATOR), "no fold: entries keep their boundaries");
    }

    #[test]
    fn xml_members_render_runs_and_attributes() {
        let cases: [(&str, &str); 7] = [
            ("<req><host>127.0.0.1&#59;id</host></req>", "host=127.0.0.1;id"),
            (r#"<req host="127.0.0.1&#59;id"/>"#, "host=127.0.0.1;id"),
            (r#"<a x="1">t<b/>u</a>"#, "x=1&a=t&b=u"),
            ("<a>\n  <b>x</b>\n</a>", "b=x"),
            ("<a>x<!--c--><![CDATA[y]]><?pi z?>w</a>", "a=xyw"),
            ("<a>&lt;script&gt;</a>", "a=<script>"),
            ("<ns:a xmlns:ns=\"urn:x\"><ns:b>v</ns:b></ns:a>", "ns=urn:x&b=v"),
        ];
        for (body, expected) in cases {
            assert_eq!(rendered(XML, body.as_bytes()).as_deref(), Some(expected), "{body}");
        }
    }

    #[test]
    fn only_json_and_xml_bodies_are_rendered() {
        assert_eq!(rendered(Some("application/x-www-form-urlencoded"), b"a=1&b=2"), None);
        assert_eq!(rendered(PLAIN, b"just words"), None);
        assert_eq!(rendered(JSON, b"{}"), None, "no member, no rendering");
        assert_eq!(rendered(PLAIN, br#"{"a":"sniffed"}"#).as_deref(), Some("a=sniffed"));
        assert_eq!(
            lane1_members_whole(None, b"<a>sniffed</a>"),
            Some((BodyRoute::Xml, "a=sniffed".to_string()))
        );
        assert_eq!(
            lane1_members_whole(Some("application/x-www-form-urlencoded"), b"a=1"),
            None
        );
    }

    #[test]
    fn utf16_and_utf32_json_render_from_the_transcoded_members() {
        let body = r#"{"host":"127.0.0.1;id"}"#;
        let mut le = vec![0xFF, 0xFE];
        for unit in body.encode_utf16() {
            le.extend_from_slice(&unit.to_le_bytes());
        }
        let out = rendered(JSON, &le).unwrap_or_default();
        assert!(out.contains("host=127.0.0.1;id"), "{out}");
    }

    /// The members of one window, without the request, are exactly what they
    /// were before Lane 1 read them; with it, only the rendering is added.
    #[test]
    fn the_rendering_changes_nothing_the_crs_reads() {
        let bodies: [(Option<&str>, &[u8]); 4] = [
            (JSON, br#"{"a":"x","b":[1,{"c":"y"}],"d":{}} // tail"#),
            (JSON, br#"{"a": "x" "b"}"#),
            (XML, br#"<a x="1">t<b>&#59;</b><![CDATA[c]]></a>"#),
            (PLAIN, br#"[1,2,{"q":"v"}]"#),
        ];
        for (content_type, body) in bodies {
            let plain = scan_whole(content_type, body);
            let mut scanner = StructuredBodyScanner::new();
            scanner.request_lane1_members();
            let with = scanner.feed(content_type, body, 0);
            assert_eq!(plain.args, with.args, "{body:?}");
            assert_eq!(plain.xml, with.xml, "{body:?}");
            assert_eq!(plain.route, with.route, "{body:?}");
            assert_eq!(plain.lane1_members, None);
            assert!(with.lane1_members.is_some(), "{body:?}");
        }
    }

    /// The request covers one window: the next one, not requested, renders
    /// nothing.
    #[test]
    fn a_request_covers_one_window() {
        let body = br#"{"a":"x","b":"y"}"#;
        let mut scanner = StructuredBodyScanner::new();
        scanner.request_lane1_members();
        let (head, tail) = body.split_at(9);
        assert!(scanner.feed(JSON, head, 0).lane1_members.is_some());
        assert_eq!(scanner.feed(JSON, tail, 9).lane1_members, None);
    }

    /// A value or run cut by a window end is rendered in both windows, the
    /// second repeating the last 4 KiB of the first.
    #[test]
    fn a_value_cut_at_a_window_end_appears_in_both_with_the_overlap() {
        let value = "v".repeat(70 * 1024) + ";id";
        for (content_type, body, name) in [
            (JSON, format!(r#"{{"k":"{value}"}}"#), "k="),
            (XML, format!("<k>{value}</k>"), "k="),
        ] {
            let parts = rendered_windows(content_type, body.as_bytes(), 64 * 1024);
            let [first, second] = parts.as_slice() else {
                panic!("{content_type:?}: {} windows", parts.len());
            };
            assert!(first.starts_with(name) && second.starts_with(name), "{content_type:?}");
            let overlap = first.get(first.len() - FRAGMENT_OVERLAP_BYTES..).unwrap();
            assert!(
                second.get(name.len()..).unwrap().starts_with(overlap),
                "{content_type:?}: overlap repeated"
            );
            assert!(second.ends_with(";id"), "{content_type:?}");
        }
    }

    /// The rendering of a window stays within 1.5 times the window plus the
    /// fragment overlap on the shapes that render the most per byte.
    #[test]
    fn the_rendering_is_bounded_by_the_window() {
        let window = 64 * 1024;
        let fill = |unit: &str, open: &str, close: &str| {
            let mut s = String::from(open);
            while s.len() + unit.len() + close.len() <= window {
                s.push_str(unit);
            }
            s.push_str(close);
            s
        };
        let long_key = format!(r#""{}":1,"#, "k".repeat(300));
        // With a byte-order mark; without one, the NUL-stripped UTF-8
        // reading (the mirror) renders its members too.
        let utf16 = |text: &str, bom: bool| {
            let mut out = if bom { vec![0xFF, 0xFE] } else { Vec::new() };
            for unit in text.encode_utf16() {
                out.extend_from_slice(&unit.to_le_bytes());
            }
            out.truncate(window);
            out
        };
        // As deep as the scanner reads, repeated to fill the window.
        let deep = |open: &str, close: &str| {
            let one = format!(
                "{}1{},",
                open.repeat(JSON_MAX_DEPTH - 2),
                close.repeat(JSON_MAX_DEPTH - 2)
            );
            fill(&one, "[", "1]")
        };
        let shapes: Vec<(&str, Option<&str>, Vec<u8>)> = vec![
            ("[1,1,...]", JSON, fill("1,", "[", "1]").into_bytes()),
            ("{\"a\":1,...}", JSON, fill("\"a\":1,", "{", "\"a\":1}").into_bytes()),
            ("deep objects", JSON, deep("{\"a\":", "}").into_bytes()),
            ("deep arrays", JSON, deep("[", "]").into_bytes()),
            (
                "deep objects with empty ones",
                JSON,
                deep("{\"a\":{},\"b\":", "}").into_bytes(),
            ),
            (
                "empty containers",
                JSON,
                fill("\"a\":{},", "{", "\"a\":[]}").into_bytes(),
            ),
            (
                "keys over 256 bytes",
                JSON,
                fill(&long_key, "{", "\"k\":1}").into_bytes(),
            ),
            ("comments", JSON, fill("/*x*/", "[", "1]").into_bytes()),
            (
                "extraction after an error",
                JSON,
                fill("'a' ", "{\"a\" ", "").into_bytes(),
            ),
            ("UTF-16 CJK", JSON, utf16(&fill("\u{4e2d}", "[\"", "\"]"), true)),
            ("UTF-16 [1,1,...]", JSON, utf16(&fill("1,", "[", "1]"), true)),
            (
                "UTF-16 [1,1,...] and the mirror",
                JSON,
                utf16(&fill("1,", "[", "1]"), false),
            ),
            (
                "UTF-16 {\"a\":1,...} and the mirror",
                JSON,
                utf16(&fill("\"a\":1,", "{", "\"a\":1}"), false),
            ),
            ("XML runs", XML, fill("<b/>x", "<a>", "</a>").into_bytes()),
            ("XML attributes", XML, fill(" a=\"1\"", "<a", "/>").into_bytes()),
        ];
        for (label, content_type, body) in shapes {
            let out = rendered(content_type, &body).unwrap_or_default();
            assert!(!out.is_empty(), "{label}: rendered");
            assert!(
                out.len() * 2 <= body.len() * 3 + 2 * FRAGMENT_OVERLAP_BYTES,
                "{label}: {} bytes rendered from {}",
                out.len(),
                body.len()
            );
        }
    }

    /// T-D8.6 on the named cases of the engine tests: one window, requested,
    /// renders what the stateless rendering does.
    #[test]
    fn the_stateless_rendering_equals_the_window_rendering_on_the_named_cases() {
        let cases: [(Option<&str>, &str); 11] = [
            (XML, "<?xml version=\"1.0\"?><req><host>127.0.0.1&#59;id</host></req>"),
            (XML, "<?xml version=\"1.0\"?><req host=\"127.0.0.1&#59;id\"/>"),
            (Some("text/xml"), "<req><host>127.0.0.1&#x3b;id</host></req>"),
            (None, "<req><host>127.0.0.1&#59;id</host></req>"),
            (JSON, r#"{"host":"127.0.0.1\nid"}"#),
            (PLAIN, r#"{"host":"127.0.0.1\u000aid"}"#),
            (None, r#"{"host":"127.0.0.1\r\nid"}"#),
            (JSON, r#"{"cmd":"ls","env":"prod","id":"5"}"#),
            (JSON, r#"["id","ls","cat","env","ping"]"#),
            (JSON, r#"{"a" "b"}"#),
            (
                Some("application/soap+xml"),
                "<s:Envelope xmlns:s=\"urn:s\"><s:Body><Item>Apples</Item></s:Body></s:Envelope>",
            ),
        ];
        for (content_type, body) in cases {
            let mut scanner = StructuredBodyScanner::new();
            scanner.request_lane1_members();
            let fed = scanner.feed(content_type, body.as_bytes(), 0);
            let window = fed.lane1_members.map(|out| (fed.route, out));
            assert!(window.is_some(), "{body}");
            assert_eq!(lane1_members_whole(content_type, body.as_bytes()), window, "{body}");
        }
    }

    /// T-D8.6: the stateless rendering is the window rendering of a body that
    /// fits in one window, over random JSON and XML with escapes, surrogate
    /// pairs, lone surrogates and references.
    #[test]
    fn the_stateless_rendering_equals_the_window_rendering() {
        let mut rng = Rng(0x0B53_D806);
        let json_atoms = [
            "\"a\":",
            "\"host\":",
            "{",
            "}",
            "[",
            "]",
            ",",
            "\"x\"",
            "1",
            "true",
            "null",
            "\"\\n\"",
            "\"\\u003b\"",
            "\"\\uD83D\\uDE00\"",
            "\"\\uD800\"",
            "\"\\\\u0041\"",
            "/*c*/",
            "'s'",
            " ",
        ];
        let xml_atoms = [
            "<a>",
            "</a>",
            "<b x=\"1\"/>",
            "t",
            " ",
            "&#59;",
            "&#x3b;",
            "&lt;",
            "<![CDATA[c]]>",
            "<!--k-->",
            "<c y='&#10;'>",
            "</c>",
            "id",
        ];
        for round in 0..400 {
            let (content_type, atoms, open): (Option<&str>, &[&str], &str) = if round % 2 == 0 {
                (JSON, &json_atoms, "{")
            } else {
                (XML, &xml_atoms, "<r>")
            };
            let mut body = String::from(open);
            let mut byte = || usize::from(rng.bytes(1).first().copied().unwrap_or_default());
            let target = 1 + byte() * 256;
            while body.len() < target.min(64 * 1024 - 16) {
                body.push_str(atoms.get(byte() % atoms.len()).unwrap());
            }
            let window = {
                let mut scanner = StructuredBodyScanner::new();
                scanner.request_lane1_members();
                let fed = scanner.feed(content_type, body.as_bytes(), 0);
                fed.lane1_members.map(|out| (fed.route, out))
            };
            let whole = lane1_members_whole(content_type, body.as_bytes());
            assert_eq!(whole, window.filter(|(route, _)| *route != BodyRoute::None), "{body}");
        }
    }

    /// The forms a body's text is read in, with the body offset of each
    /// one's first code unit.
    fn text_forms(content_type: Option<&str>, body: &[u8]) -> Vec<(Encoding, u64)> {
        TextEncoding::of_body(content_type, body, 0)
            .map_or_else(Vec::new, |encoding| encoding.forms.into_iter().flatten().collect())
    }

    const LE: Encoding = Encoding::Utf16Le;
    const BE: Encoding = Encoding::Utf16Be;
    const LE32: Encoding = Encoding::Utf32Le;
    const BE32: Encoding = Encoding::Utf32Be;

    /// A body's text encoding: one form when its `charset` fixes the byte
    /// order and a mark, if any, agrees; else its mark's form and both
    /// orders of the width named; without a UTF-16 or UTF-32 `charset`, the
    /// mark's form, or the pattern's width in the order it shows on a routed
    /// body and in both orders otherwise; none for a UTF-8 body.
    #[test]
    fn the_text_encoding_is_the_mark_the_charset_or_the_pattern() {
        let cjk = "\u{4E00}\u{4E8C}\u{4E09} x";
        // A mark and no charset: the mark's form.
        assert_eq!(text_forms(None, &utf16(cjk, false, true)), [(LE, 2)]);
        assert_eq!(text_forms(None, &utf16(cjk, true, true)), [(BE, 2)]);
        assert_eq!(
            text_forms(Some("text/plain; charset=utf-8"), &utf16(cjk, true, true)),
            [(BE, 2)]
        );
        // A mark against the order the charset fixes: both, the mark's first.
        assert_eq!(
            text_forms(Some("text/plain; charset=utf-16le"), &utf16(cjk, true, true)),
            [(BE, 2), (LE, 0)]
        );
        assert_eq!(
            text_forms(Some("text/plain; charset=utf-16be"), &utf16(cjk, false, true)),
            [(LE, 2), (BE, 0)]
        );
        // A mark that agrees: one.
        assert_eq!(
            text_forms(Some("text/plain; charset=utf-16le"), &utf16(cjk, false, true)),
            [(LE, 2)]
        );
        // A UTF-8 mark is no UTF-16 mark: the charset decides.
        assert_eq!(
            text_forms(
                Some("text/plain; charset=utf-16le"),
                &[&[0xEF, 0xBB, 0xBF, 0x20][..], &utf16(cjk, false, false)].concat()
            ),
            [(LE, 0)]
        );
        // Without a mark, little-endian U+4E00 (`00 4E`) shows the other
        // order's pattern: a charset that fixes the order decides alone, and
        // the pattern names the width only.
        assert_eq!(text_forms(None, &utf16(cjk, false, false)), [(BE, 0), (LE, 0)]);
        assert_eq!(text_forms(None, &utf16("ab", false, false)), [(LE, 0), (BE, 0)]);
        assert_eq!(
            text_forms(Some("text/plain; charset=UTF-16LE"), &utf16(cjk, false, false)),
            [(LE, 0)]
        );
        assert_eq!(
            text_forms(Some("text/plain; charset=utf-16be"), &utf16(cjk, true, false)),
            [(BE, 0)]
        );
        assert_eq!(
            text_forms(Some("text/plain; charset=utf-16be"), &utf16("ab", false, false)),
            [(BE, 0)]
        );
        // A bare utf-16 or utf-32 without a mark: both orders, whatever the
        // pattern, unless the body is routed as JSON or XML.
        for body in [
            utf16(cjk, false, false),
            utf16(cjk, true, false),
            utf16("ab", true, false),
        ] {
            for content_type in [
                "text/plain; charset=utf-16",
                "application/x-www-form-urlencoded; charset=UTF-16",
                "application/octet-stream; charset=utf-16",
            ] {
                assert_eq!(
                    text_forms(Some(content_type), &body),
                    [(LE, 0), (BE, 0)],
                    "{content_type}"
                );
            }
        }
        assert_eq!(
            text_forms(Some("text/plain; charset=utf-32"), &[0x41, 0, 0, 0]),
            [(LE32, 0), (BE32, 0)]
        );
        // With a mark too: the mark's form first.
        assert_eq!(
            text_forms(Some("text/plain; charset=utf-16"), &utf16(cjk, true, true)),
            [(BE, 2), (LE, 0)]
        );
        assert_eq!(
            text_forms(Some("text/plain; charset=utf-16"), &utf16(cjk, false, true)),
            [(LE, 2), (BE, 0)]
        );
        // B61 R2-2: a routed bare utf-16 is read in both orders too; Java's
        // string readers decode it big-endian without sniffing.
        for (content_type, body) in [
            ("application/json; charset=utf-16", utf16(cjk, false, false)),
            ("application/json; charset=utf-16", utf16("ab", true, false)),
            ("application/xml; charset=UTF-16", utf16("<a>", false, false)),
            ("application/problem+json; charset=utf-16", utf16("ab", false, false)),
        ] {
            assert_eq!(
                text_forms(Some(content_type), &body),
                [(LE, 0), (BE, 0)],
                "{content_type}"
            );
        }
        // No UTF-16 or UTF-32 name: a routed body in the order its pattern
        // shows, as its scanner holds it.
        assert_eq!(
            text_forms(Some("application/json"), &utf16("ab", true, false)),
            [(BE, 0)]
        );
        assert_eq!(text_forms(Some("text/plain; charset=utf-8"), b"plain text"), Vec::new());
        assert_eq!(text_forms(None, b"plain text"), Vec::new());
        assert_eq!(
            TextEncoding::of_body(None, &utf16(cjk, false, true), 100).and_then(|encoding| encoding
                .forms
                .first()
                .copied()
                .flatten()),
            Some((LE, 102)),
            "the mark of a body decided at a later offset"
        );
    }

    /// B58 review D1 (`P16`, `P22`): an alias, two `charset` parameters, an
    /// unknown name and a routed body under a name its scanner refuses are
    /// read in every order an origin may read; a mark of another width than
    /// the charset adds its own form.
    #[test]
    fn an_order_no_charset_fixes_is_read_both_ways() {
        let cjk = "\u{4E00}\u{4E8C}\u{4E09} x";
        for (name, expected) in [
            ("utf16", &[(LE, 0), (BE, 0)][..]),
            ("UTF_16", &[(LE, 0), (BE, 0)]),
            ("u16", &[(LE, 0), (BE, 0)]),
            ("unicode", &[(LE, 0), (BE, 0)]),
            ("ucs-2", &[(LE, 0), (BE, 0)]),
            ("ISO-10646-UCS-2", &[(LE, 0), (BE, 0)]),
            ("csUnicode", &[(LE, 0), (BE, 0)]),
            ("UnicodeBig", &[(BE, 0)]),
            ("UnicodeBigUnmarked", &[(BE, 0)]),
            ("X-UTF-16BE", &[(BE, 0)]),
            ("unicodeFFFE", &[(BE, 0)]),
            ("UnicodeLittleUnmarked", &[(LE, 0)]),
            ("UnicodeLittle", &[(LE, 0)]),
            ("utf_16_le", &[(LE, 0)]),
            ("utf-16-le", &[(LE, 0)]),
            ("X-UTF-16LE-BOM", &[(LE, 0)]),
            ("\"UTF16-LE\"", &[(LE, 0)]),
            ("UTF32", &[(LE32, 0), (BE32, 0)]),
            ("ucs-4", &[(LE32, 0), (BE32, 0)]),
            ("UTF_32BE", &[(BE32, 0)]),
            ("X-UTF-32LE-BOM", &[(LE32, 0)]),
        ] {
            let content_type = format!("text/plain; charset={name}");
            for big_endian in [false, true] {
                assert_eq!(
                    text_forms(Some(&content_type), &utf16(cjk, big_endian, false)),
                    expected,
                    "{name} {big_endian}"
                );
            }
        }
        // A refused declaration (two parameters, an unknown name) is refused
        // by the charset floor; a `log_only` host reads it as undeclared: the
        // mark's form, or the pattern's width (both orders unless routed).
        for content_type in [
            "text/plain; charset=utf-8; charset=utf-16le",
            "text/plain; charset=utf-16le; charset=utf-16le",
            "text/plain; charset=x-unknown",
            "text/plain; charset=\"utf-16le:2024\"",
        ] {
            assert_eq!(
                text_forms(Some(content_type), &utf16(cjk, false, false)),
                [(BE, 0), (LE, 0)],
                "{content_type}"
            );
            assert_eq!(
                text_forms(Some(content_type), &utf16(cjk, true, true)),
                [(BE, 2)],
                "{content_type}"
            );
        }
        assert_eq!(
            text_forms(Some("text/plain; charset=utf-16; charset=utf-32"), b"a\0\0\0"),
            [(LE32, 0), (BE32, 0)]
        );
        // An alias the scanner does not know on a routed body: both orders;
        // a refused one: the order the pattern shows.
        assert_eq!(
            text_forms(Some("application/json; charset=unicode"), &utf16("ab", false, false)),
            [(LE, 0), (BE, 0)]
        );
        for content_type in [
            "application/json; charset=utf-8; charset=utf-16le",
            "application/xml; charset=x-unknown",
        ] {
            assert_eq!(
                text_forms(Some(content_type), &utf16("ab", false, false)),
                [(LE, 0)],
                "{content_type}"
            );
        }
        // A UTF-16 mark on a text whose charset is UTF-32 without an order:
        // the mark's form and both UTF-32 orders.
        assert_eq!(
            text_forms(Some("text/plain; charset=utf-32"), &[0xFF, 0xFE, 1, 0, 0x41, 0, 0, 0]),
            [(LE, 2), (LE32, 0), (BE32, 0)]
        );
        assert_eq!(
            text_forms(Some("text/plain; charset=utf-32be"), &[0xFE, 0xFF, 0, 0x41]),
            [(BE, 2), (BE32, 0)]
        );
    }

    /// The shared table: every name maps to its width and the order it
    /// fixes, whatever its case and punctuation, and no other name does.
    #[test]
    fn wide_charset_names() {
        let utf16 = |order| {
            Some(WideCharset {
                width: Width::Utf16,
                order,
            })
        };
        let utf32 = |order| {
            Some(WideCharset {
                width: Width::Utf32,
                order,
            })
        };
        for (name, expected) in [
            ("utf-16", utf16(None)),
            ("UTF-16", utf16(None)),
            ("utf-16le", utf16(Some(LE))),
            ("x-utf-16le", utf16(Some(LE))),
            ("utf-16be", utf16(Some(BE))),
            ("iso-10646-ucs-2", utf16(None)),
            ("utf-32", utf32(None)),
            ("utf_32le", utf32(Some(LE32))),
            ("utf-32be-bom", utf32(Some(BE32))),
            ("utf-8", None),
            ("unicode-1-1-utf-8", None),
            ("utf-7", None),
            ("unicode_escape", None),
            ("ucs-2-internal", None),
            ("utf-16-x", None),
            ("", None),
        ] {
            assert_eq!(WideCharset::named(name), expected, "{name}");
        }
    }

    const LE16_FIXED: Declaration = Declaration::Wide(WideCharset {
        width: Width::Utf16,
        order: Some(Encoding::Utf16Le),
    });
    const BE16_FIXED: Declaration = Declaration::Wide(WideCharset {
        width: Width::Utf16,
        order: Some(Encoding::Utf16Be),
    });
    const OPEN16: Declaration = Declaration::Wide(WideCharset {
        width: Width::Utf16,
        order: None,
    });
    const OPEN32: Declaration = Declaration::Wide(WideCharset {
        width: Width::Utf32,
        order: None,
    });

    /// B61 C1: the shared declaration rule, one row per condition, the first
    /// matching one deciding.
    #[test]
    fn the_declaration_rule() {
        use Declaration::{Bytes, Refused, Undeclared};
        use DeclarationFault::{Escaped, Mentions, NoMediaType, NotPrintable, Several, Unknown};
        let rows: &[(&[u8], Declaration)] = &[
            // 6: no `charset`, or an empty one.
            (b"text/plain", Undeclared),
            (b"application/json", Undeclared),
            (b"text/plain; charset=", Undeclared),
            (b"text/plain; charset=\"\"", Undeclared),
            (b"text/plain; charset=\" \"", Undeclared),
            (b"text/plain; charset=''", Undeclared),
            (b"multipart/form-data; boundary=abc", Undeclared),
            // 7: the ASCII-compatible allowlist, exactly, as clients spell it.
            (b"text/plain; charset=utf-8", Bytes),
            (b"text/plain; charset=UTF-8", Bytes),
            (b"text/plain; charset=\"utf-8\"", Bytes),
            (b"text/plain; charset='utf-8'", Bytes),
            (b"text/plain; charset=' utf-8 '", Bytes),
            (b"text/plain;charset=utf8", Bytes),
            (b"text/plain;\tcharset=utf-8", Bytes),
            (b"text/plain; charset=latin1", Bytes),
            (b"text/plain; charset=iso-8859-1", Bytes),
            (b"text/plain; charset=windows-1252", Bytes),
            (b"text/plain; charset=cp1252", Bytes),
            (b"text/plain; charset=shift_jis", Bytes),
            (b"text/plain; charset=euc-jp", Bytes),
            (b"text/plain; charset=gbk", Bytes),
            (b"text/plain; charset=gb2312", Bytes),
            (b"text/plain; charset=gb18030", Bytes),
            (b"text/plain; charset=big5", Bytes),
            (b"text/plain; charset=euc-kr", Bytes),
            (b"text/plain; charset=koi8-r", Bytes),
            (b"text/plain; charset=us-ascii", Bytes),
            (b"text/plain; charset=iso_8859-1:1987", Bytes),
            (b"text/plain; charset=ansi_x3.4-1968", Bytes),
            (b"application/octet-stream; charset=binary", Bytes),
            // 8: UTF-16 and UTF-32 names of letters, digits, `-`, `_` and
            // `.`, in any case (I7).
            (b"text/plain; charset=utf-16le", LE16_FIXED),
            (b"text/plain; charset=\" utf-16le \"", LE16_FIXED),
            (b"text/plain; charset= utf-16le", LE16_FIXED),
            (b"text/plain; charset='utf-16le'", LE16_FIXED),
            (b"application/json; charset='UTF-16'", OPEN16),
            (b"text/plain; charset=UTF_16LE", LE16_FIXED),
            (b"text/plain; charset=utf_16_le", LE16_FIXED),
            (b"text/plain; charset=utf-16.le", LE16_FIXED),
            (b"text/plain; charset=UnicodeBigUnmarked", BE16_FIXED),
            (b"text/plain; charset=utf-16", OPEN16),
            (b"application/json; charset=unicode", OPEN16),
            (b"text/plain; charset=UTF-32", OPEN32),
            // 1: a byte outside printable ASCII other than HTAB.
            ("text/plain; char\u{17f}et=utf-16le".as_bytes(), Refused(NotPrintable)),
            (
                "text/plain; charset=utf-8; x=caf\u{e9}".as_bytes(),
                Refused(NotPrintable),
            ),
            (b"text/plain; charset=utf-8; x=caf\xe9", Refused(NotPrintable)),
            (b"text/plain; charset=utf-8\x01", Refused(NotPrintable)),
            (b"text/plain; charset=utf-8\r\n", Refused(NotPrintable)),
            // 2: the word `charset` more or fewer times than the parameter.
            (b"text/plain; charset*=utf-8''utf-16le", Refused(Mentions)),
            (b"text/plain; charset*0=utf-16le", Refused(Mentions)),
            (b"text/plain; charset*=utf-16le", Refused(Mentions)),
            (b"text/plain; x=\"\\\"; charset=utf-16le; y=\"z\"", Refused(Mentions)),
            (b"text/plain; x=\"charset=utf-16le\"", Refused(Mentions)),
            (b"text/plain; xcharset=utf-16le", Refused(Mentions)),
            (b"multipart/form-data; boundary=charset", Refused(Mentions)),
            (b"text/plain; charset=utf-8; x=charset", Refused(Mentions)),
            (b"text/x-charset; charset=utf-8", Refused(Mentions)),
            (b"charset=utf-16le", Refused(Mentions)),
            // 3: two parameters, either order.
            (b"text/plain; charset=utf-8; charset=utf-16le", Refused(Several)),
            (b"text/plain; charset=utf-16le; charset=utf-8", Refused(Several)),
            (b"text/plain; charset=utf-8; CHARSET=utf-8", Refused(Several)),
            // 4: no media type.
            (b"; charset=utf-8", Refused(NoMediaType)),
            (b"  ; charset=utf-16le", Refused(NoMediaType)),
            // 5: a backslash, quoted or not.
            (b"text/plain; charset=\"utf-16\\le\"", Refused(Escaped)),
            (b"text/plain; charset=utf\\-8", Refused(Escaped)),
            // 9: everything else.
            (b"text/plain; charset=utf-7", Refused(Unknown)),
            (b"text/plain; charset=cp037", Refused(Unknown)),
            (b"text/plain; charset=cp500", Refused(Unknown)),
            (b"text/plain; charset=cp1026", Refused(Unknown)),
            (b"text/plain; charset=x-cp037", Refused(Unknown)),
            (b"text/plain; charset=cp1140", Refused(Unknown)),
            (b"text/plain; charset=\"utf-16le:2024\"", Refused(Unknown)),
            (b"text/plain; charset=utf-16le:1999", Refused(Unknown)),
            (b"text/plain; charset=\"utf-8:2024\"", Refused(Unknown)),
            (b"text/plain; charset='utf-16le", Refused(Unknown)),
            (b"text/plain; charset=utf-8'", Refused(Unknown)),
            (b"text/plain; charset='", Refused(Unknown)),
            (b"text/plain; charset=\"'utf-8'\"", Refused(Unknown)),
            (b"text/plain; charset='\"utf-8\"'", Refused(Unknown)),
            (b"text/plain; charset=\"utf-16le (comment)\"", Refused(Unknown)),
            (b"text/plain; charset=\"utf-16le, utf-8\"", Refused(Unknown)),
            (b"text/plain; charset=utf8mb4", Refused(Unknown)),
            (b"text/plain; charset=unicode_escape", Refused(Unknown)),
            (b"text/plain; charset=x-unknown", Refused(Unknown)),
            // 9 (I7): a space inside the name, at which Jetty and Undertow
            // end an unquoted value and read the name before it.
            (b"text/plain; charset=utf-16 le", Refused(Unknown)),
            (b"text/plain; charset=UTF-16 LE", Refused(Unknown)),
            (b"text/plain; charset=\"utf-16 le\"", Refused(Unknown)),
            (b"text/plain; charset=\"UTF 16 LE\"", Refused(Unknown)),
            (b"text/plain; charset=unicode little", Refused(Unknown)),
            (b"text/plain; charset=utf-32 le", Refused(Unknown)),
            (b"text/plain; charset=utf 16le", Refused(Unknown)),
            (b"text/plain; charset=utf-16le x", Refused(Unknown)),
            (b"text/plain; charset=utf-8 x", Refused(Unknown)),
            (b"text/plain; charset=\"utf-16;le\"", Refused(Unknown)),
            // 9 (I7): every other byte inside the name.
            (b"text/plain; charset=utf-16\tle", Refused(Unknown)),
            (b"text/plain; charset=utf-16,le", Refused(Unknown)),
            (b"text/plain; charset=utf-16/le", Refused(Unknown)),
            (b"text/plain; charset=utf-16(le", Refused(Unknown)),
            (b"text/plain; charset=utf-16)le", Refused(Unknown)),
            (b"text/plain; charset=utf-16+le", Refused(Unknown)),
            (b"text/plain; charset=utf-16=le", Refused(Unknown)),
            (b"text/plain; charset=utf-16:le", Refused(Unknown)),
            (b"text/plain; charset=utf-16'le", Refused(Unknown)),
        ];
        let failures: Vec<String> = rows
            .iter()
            .filter_map(|(value, expected)| {
                let got = declaration(value);
                (got != *expected)
                    .then(|| format!("{}: {got:?}, expected {expected:?}", String::from_utf8_lossy(value)))
            })
            .collect();
        assert!(failures.is_empty(), "{} rows:\n{}", failures.len(), failures.join("\n"));
    }

    /// B61 I7: `WideCharset::named` matches a name only when its bytes are
    /// letters, digits, `-`, `_` and `.`; so does the structured scanner's
    /// contradicting-mark check, its other caller.
    #[test]
    fn a_wide_name_holds_only_name_bytes() {
        for name in ["utf-16le", "utf_16_le", "utf-16.le", "utf16le", "UTF-16LE"] {
            assert!(WideCharset::named(name).is_some(), "{name}");
        }
        for name in [
            "utf-16 le",
            "utf 16le",
            "unicode little",
            "utf-32 le",
            "utf-16\tle",
            "utf-16:le",
            "utf-16'le",
            "utf-16+le",
        ] {
            assert_eq!(WideCharset::named(name), None, "{name}");
        }
        // `utf-16 le` with a big-endian mark: the scanner no longer reads the
        // name as a fixed little-endian order the mark contradicts.
        let mut plan = Plan::by_bytes(&[0xFE, 0xFF, 0, b'{']);
        plan.lose_on_contradicting_mark(&Charset::One("utf-16 le".to_owned()));
        assert_eq!(plan.lost, None);
        let mut plan = Plan::by_bytes(&[0xFE, 0xFF, 0, b'{']);
        plan.lose_on_contradicting_mark(&Charset::One("utf-16le".to_owned()));
        assert_eq!(plan.lost, Some(UninspectableReason::Charset));
    }

    /// B61 A2.2, the allowlist procedure: a table name holds only letters,
    /// digits, `-`, `_`, `.` and, on the ASCII-compatible allowlist, `:`;
    /// every prefix of an allowlisted name that ends just before a `:` is
    /// ASCII-compatible or unknown to every family, since Python's
    /// `multipart` and Werkzeug end a value at `:` and read that prefix.
    #[test]
    fn the_tables_hold_only_name_bytes() {
        let name_byte = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
        let oracle = wide_oracle();
        let index = prefix_index(&oracle);
        let known = |prefix: &str| index.contains_key(&alnum_key(prefix));
        for name in super::super::multipart::pass_through_names() {
            assert!(name.bytes().all(|b| name_byte(b) || b == b':'), "{name}");
            for (at, _) in name.match_indices(':') {
                let prefix = name.get(..at).unwrap_or_default();
                assert!(
                    super::super::multipart::ascii_compatible(prefix) || !known(prefix),
                    "{name}: {prefix}"
                );
            }
        }
        for (name, _) in &oracle {
            assert!(name.bytes().all(name_byte), "{name}");
        }
    }

    /// The origin families whose charset readers the alias sweep models.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Family {
        Jdk,
        DotNet,
        Python,
        Whatwg,
        Iconv,
    }

    /// B61 A2.2: SP, HT and every printable byte but letters, digits, `-`,
    /// `_` and `.`: the bytes at which some family ends a `charset` value.
    fn terminators() -> Vec<char> {
        [' ', '\t']
            .into_iter()
            .chain((0x21u8..=0x7E).map(char::from))
            .filter(|c| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | '.'))
            .collect()
    }

    /// The families that end a `charset` value early and read the name
    /// before the byte they end at (A2.2).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Prefix {
        /// Jetty 9.4 and 12, `MimeTypes.getCharsetFromContentType`.
        Jetty,
        /// Undertow, `Headers.extractQuotedValueFromHeader`.
        Undertow,
        /// Python's `multipart` package, `parse_options_header`.
        PyMultipart,
        /// aiohttp's part reader, `parse_mimetype`.
        AiohttpPart,
    }

    impl Prefix {
        const ALL: [Self; 4] = [Self::Jetty, Self::Undertow, Self::PyMultipart, Self::AiohttpPart];

        /// The family whose names table reads the prefix.
        const fn lookup(self) -> Family {
            match self {
                Self::Jetty | Self::Undertow => Family::Jdk,
                Self::PyMultipart | Self::AiohttpPart => Family::Python,
            }
        }

        /// The name this family reads from a `charset` parameter's raw
        /// value, which runs to the end of the `Content-Type`.
        fn read(self, raw: &str) -> String {
            let quoted = raw
                .strip_prefix('"')
                .map(|rest| rest.split('"').next().unwrap_or_default());
            let cut = |ends: &dyn Fn(char) -> bool| raw.split(ends).next().unwrap_or_default().to_owned();
            match self {
                Self::Jetty => quoted.map_or_else(|| cut(&|c| c == ' ' || c == ';'), str::to_owned),
                Self::Undertow => quoted.map_or_else(|| cut(&|c| matches!(c, ' ' | '\t' | ';')), str::to_owned),
                Self::PyMultipart => quoted.map_or_else(|| cut(&|c| !is_tchar(c)), str::to_owned),
                Self::AiohttpPart => raw
                    .split(';')
                    .next()
                    .unwrap_or_default()
                    .trim_matches(|c| c == ' ' || c == '"')
                    .to_owned(),
            }
        }
    }

    /// An RFC 9110 `tchar`.
    const fn is_tchar(c: char) -> bool {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                '!' | '#' | '$' | '%' | '&' | '\'' | '*' | '+' | '-' | '.' | '^' | '_' | '`' | '|' | '~'
            )
    }

    /// A name's letters and digits, lower case: the key the prefix families
    /// are matched on (looser than any of their exact lookups).
    fn alnum_key(name: &str) -> String {
        name.chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_lowercase())
            .collect()
    }

    /// What each family reads for a name, by [`alnum_key`]: every reading
    /// the oracle gives it for a name with that key, and `Other` for a
    /// refused name.
    fn prefix_index(oracle: &[(&str, Vec<(Family, Reads)>)]) -> HashMap<String, Vec<(Family, Reads)>> {
        let mut index: HashMap<String, Vec<(Family, Reads)>> = HashMap::new();
        for (base, families) in oracle {
            index
                .entry(alnum_key(base))
                .or_default()
                .extend(families.iter().copied());
        }
        for base in REFUSED_NAMES {
            let entry = index.entry(alnum_key(base)).or_default();
            entry.extend([(Family::Jdk, Reads::Other), (Family::Python, Reads::Other)]);
        }
        index
    }

    /// For a spelling whose separators are only `-`, `_` and `.`, every
    /// prefix family reads the whole name, bare or quoted.
    fn separator_failures(base: &str, spelling: &str) -> Vec<String> {
        if !spelling
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Vec::new();
        }
        [spelling.to_owned(), format!("\"{spelling}\"")]
            .into_iter()
            .flat_map(|raw| Prefix::ALL.map(|family| (family, family.read(&raw), raw.clone())))
            .filter(|(_, read, _)| read != spelling)
            .map(|(family, read, raw)| format!("{base} | {raw} -> {family:?} reads {read:?}"))
            .collect()
    }

    /// A2.2's variants of `base` for one terminator, lower and upper case:
    /// each separator replaced by it (the others `-`), and the name followed
    /// by it and `le` or `x`.
    fn terminator_variants(base: &str, terminator: char) -> Vec<String> {
        let separators = base
            .char_indices()
            .filter(|(_, c)| matches!(c, '-' | '_' | '.'))
            .map(|(at, _)| at);
        let replace = |at: usize| -> String {
            base.char_indices()
                .map(|(i, c)| match c {
                    _ if i == at => terminator,
                    '-' | '_' | '.' => '-',
                    _ => c,
                })
                .collect()
        };
        separators
            .map(replace)
            .chain([format!("{base}{terminator}le"), format!("{base}{terminator}x")])
            .flat_map(|name| [name.to_ascii_lowercase(), name.to_ascii_uppercase()])
            .collect()
    }

    /// A variant bare and double-quoted, but `;` only inside quotes and `"`
    /// only bare.
    fn terminator_shapes(name: &str, terminator: char) -> Vec<String> {
        let bare = (terminator != ';').then(|| name.to_owned());
        let quoted = (terminator != '"').then(|| format!("\"{name}\""));
        bare.into_iter().chain(quoted).collect()
    }

    /// I7 and the prefix families against one variant's raw value.
    fn terminator_failures(
        base: &str,
        name: &str,
        raw: &str,
        index: &HashMap<String, Vec<(Family, Reads)>>,
    ) -> Vec<String> {
        let value = format!("text/plain; charset={raw}");
        let got = declaration(value.as_bytes());
        let mut failures = Vec::new();
        if !matches!(got, Declaration::Refused(_))
            && !super::super::multipart::ascii_compatible(&name.to_ascii_lowercase())
        {
            failures.push(format!("{base} | {value:?} -> {got:?}, not refused (I7)"));
        }
        for family in Prefix::ALL {
            let prefix = family.read(raw);
            let readings = index.get(&alnum_key(&prefix)).into_iter().flatten();
            for (_, reads) in readings.filter(|(of, reads)| *of == family.lookup() && !covers(got, *reads)) {
                failures.push(format!(
                    "{base} | {value:?} -> {got:?}; {family:?} reads {prefix:?} as {reads:?}"
                ));
            }
        }
        failures
    }

    /// Whether the WAF's reading `got` covers `reads`: a refusal always
    /// does; a wide name of the same width in that order, or open, does.
    fn covers(got: Declaration, reads: Reads) -> bool {
        match (got, reads) {
            (Declaration::Refused(_), _) | (_, Reads::Ascii) => true,
            (Declaration::Wide(wide), Reads::Wide(width, order)) => {
                wide.width == width && wide.order.is_none_or(|fixed| fixed == order)
            }
            _ => false,
        }
    }

    /// How one origin family reads a base name.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Reads {
        /// Every byte below 0x80 as itself.
        Ascii,
        /// UTF-16 or UTF-32 of this width, without a mark in this order.
        Wide(Width, Encoding),
        /// Anything else: UTF-7, EBCDIC, ISO-2022, a text transform.
        Other,
    }

    /// The UTF-16 and UTF-32 names of the B58 and B61 reviews (JDK charset
    /// table, Python `encodings.aliases`, .NET `EncodingData`, WHATWG labels,
    /// `iconv-lite`), with what each family that accepts the name reads
    /// without a mark: Java's `UTF-16` and `UTF-32` big-endian, .NET's and
    /// Python's (on x86) little-endian.
    fn wide_oracle() -> Vec<(&'static str, Vec<(Family, Reads)>)> {
        use Family::{DotNet, Iconv, Jdk, Python, Whatwg};
        let le16 = Reads::Wide(Width::Utf16, Encoding::Utf16Le);
        let be16 = Reads::Wide(Width::Utf16, Encoding::Utf16Be);
        let le32 = Reads::Wide(Width::Utf32, Encoding::Utf32Le);
        let be32 = Reads::Wide(Width::Utf32, Encoding::Utf32Be);
        vec![
            (
                "utf-16",
                vec![
                    (Jdk, be16),
                    (DotNet, le16),
                    (Python, le16),
                    (Whatwg, le16),
                    (Iconv, le16),
                ],
            ),
            ("utf_16", vec![(Jdk, be16), (Python, le16), (Iconv, le16)]),
            ("utf16", vec![(Jdk, be16), (Python, le16), (Iconv, le16)]),
            ("unicode", vec![(Jdk, be16), (DotNet, le16)]),
            ("unicodebig", vec![(Jdk, be16)]),
            (
                "utf-16be",
                vec![
                    (Jdk, be16),
                    (DotNet, be16),
                    (Python, be16),
                    (Whatwg, be16),
                    (Iconv, be16),
                ],
            ),
            ("utf_16be", vec![(Jdk, be16), (Python, be16), (Iconv, be16)]),
            ("iso-10646-ucs-2", vec![(Jdk, be16), (DotNet, le16), (Whatwg, le16)]),
            ("x-utf-16be", vec![(Jdk, be16)]),
            ("unicodebigunmarked", vec![(Jdk, be16)]),
            (
                "utf-16le",
                vec![
                    (Jdk, le16),
                    (DotNet, le16),
                    (Python, le16),
                    (Whatwg, le16),
                    (Iconv, le16),
                ],
            ),
            ("utf_16le", vec![(Jdk, le16), (Python, le16), (Iconv, le16)]),
            ("x-utf-16le", vec![(Jdk, le16)]),
            ("unicodelittleunmarked", vec![(Jdk, le16)]),
            ("x-utf-16le-bom", vec![(Jdk, le16)]),
            ("unicodelittle", vec![(Jdk, le16)]),
            ("u16", vec![(Python, le16)]),
            ("utf_16_le", vec![(Python, le16), (Iconv, le16)]),
            ("utf-16-le", vec![(Python, le16), (Iconv, le16)]),
            ("utf_16_be", vec![(Python, be16), (Iconv, be16)]),
            ("csutf16le", vec![(Iconv, le16)]),
            ("csutf16be", vec![(Iconv, be16)]),
            ("csutf16", vec![(Iconv, le16)]),
            ("ucs-2", vec![(DotNet, le16), (Whatwg, le16), (Iconv, le16)]),
            ("ucs2", vec![(Iconv, le16)]),
            ("unicodefffe", vec![(DotNet, be16), (Whatwg, be16)]),
            ("csunicode", vec![(Whatwg, le16)]),
            ("unicodefeff", vec![(Whatwg, le16)]),
            (
                "utf-32",
                vec![(Jdk, be32), (DotNet, le32), (Python, le32), (Iconv, le32)],
            ),
            ("utf32", vec![(Jdk, be32), (Python, le32), (Iconv, le32)]),
            ("utf_32", vec![(Jdk, be32), (Python, le32)]),
            ("u32", vec![(Python, le32)]),
            (
                "utf-32le",
                vec![(Jdk, le32), (DotNet, le32), (Python, le32), (Iconv, le32)],
            ),
            (
                "utf-32be",
                vec![(Jdk, be32), (DotNet, be32), (Python, be32), (Iconv, be32)],
            ),
            ("utf_32_le", vec![(Python, le32), (Iconv, le32)]),
            ("x-utf-32le", vec![(Jdk, le32)]),
            ("x-utf-32be", vec![(Jdk, be32)]),
            ("utf-32le-bom", vec![(Jdk, le32)]),
            ("utf-32be-bom", vec![(Jdk, be32)]),
            ("x-utf-32be-bom", vec![(Jdk, be32)]),
            ("utf_32be", vec![(Jdk, be32), (Python, be32), (Iconv, be32)]),
            ("ucs-4", vec![(Iconv, le32)]),
            ("ucs4le", vec![(Iconv, le32)]),
            ("ucs4be", vec![(Iconv, be32)]),
            ("csucs4", vec![(Iconv, le32)]),
        ]
    }

    /// Charsets no table may admit: their readers turn ASCII bytes into
    /// other text, or bytes at or above 0x80 into ASCII.
    const REFUSED_NAMES: &[&str] = &[
        "utf-7",
        "utf7",
        "unicode-1-1-utf-7",
        "cp037",
        "ibm037",
        "ebcdic-cp-us",
        "cp500",
        "cp1026",
        "cp1140",
        "iso-2022-jp",
        "iso-2022-kr",
        "hz-gb-2312",
        "unicode_escape",
        "raw_unicode_escape",
        "rot13",
    ];

    /// Every spelling of `base`: each separator position as `-`, `_`, `.` or
    /// nothing, in lower, upper and mixed case.
    fn spellings(base: &str) -> Vec<String> {
        let mut out = vec![String::new()];
        for c in base.chars() {
            let choices: Vec<String> = if matches!(c, '-' | '_' | '.') {
                ["-", "_", ".", ""].iter().map(|s| (*s).to_owned()).collect()
            } else {
                vec![c.to_string()]
            };
            out = out
                .iter()
                .flat_map(|prefix| choices.iter().map(move |choice| format!("{prefix}{choice}")))
                .collect();
        }
        out.into_iter()
            .flat_map(|name| {
                let mixed: String = name
                    .chars()
                    .enumerate()
                    .map(|(i, c)| if i % 2 == 0 { c.to_ascii_uppercase() } else { c })
                    .collect();
                [name.to_ascii_lowercase(), name.to_ascii_uppercase(), mixed]
            })
            .collect()
    }

    /// Every parameter value and `Content-Type` shape of one spelling: the
    /// value bare, quoted, quoted with a backslash, single-quoted, with one
    /// single quote, single-quoted inside double quotes and padded,
    /// with and without an `iconv-lite` year suffix; then alone, beside a
    /// second `charset`, hidden from the RFC 9110 reader, or without a media
    /// type. Each with `true` when the shape is one the rule must refuse
    /// whatever the name.
    fn shapes(spelling: &str) -> Vec<(String, bool)> {
        let mut out = Vec::new();
        for suffix in ["", ":2024"] {
            let name = format!("{spelling}{suffix}");
            let escaped = name.char_indices().nth(1).map_or_else(
                || format!("\\{name}"),
                |(at, _)| {
                    format!(
                        "{}\\{}",
                        name.get(..at).unwrap_or_default(),
                        name.get(at..).unwrap_or_default()
                    )
                },
            );
            for (value, refused) in [
                (name.clone(), false),
                (format!("\"{name}\""), false),
                (format!("\"{escaped}\""), true),
                (format!("'{name}'"), false),
                (format!("'{name}"), true),
                (format!("\"'{name}'\""), true),
                (format!("\" {name} \""), false),
            ] {
                let refused = refused || !suffix.is_empty();
                out.push((format!("text/plain; charset={value}"), refused));
                out.push((format!("text/plain; charset=utf-8; charset={value}"), true));
                out.push((format!("text/plain; charset={value}; charset=utf-8"), true));
                out.push((format!("text/plain; charset*={value}"), true));
                out.push((format!("text/plain; charset*=utf-8''{name}"), true));
                out.push((format!("text/plain; x=\"charset={name}\""), true));
                out.push((format!("text/plain; char\u{17f}et={value}"), true));
                out.push((format!("; charset={value}"), true));
            }
        }
        out
    }

    /// B61 C10 (b): every name of the reviews' alias lists and of the
    /// ASCII-compatible allowlist, in every spelling and shape, against what
    /// the origin families read. A family is taken to accept every spelling
    /// of a name it knows (the widest normalisation, `iconv-lite`'s), which
    /// only makes the check stricter. Every failing cell is printed.
    #[test]
    fn the_alias_sweep() {
        let mut bases: Vec<(String, Vec<Reads>)> = wide_oracle()
            .into_iter()
            .map(|(name, families)| (name.to_owned(), families.into_iter().map(|(_, reads)| reads).collect()))
            .collect();
        bases.extend(super::super::multipart::pass_through_names().map(|name| (name, vec![Reads::Ascii])));
        bases.extend(
            REFUSED_NAMES
                .iter()
                .map(|name| ((*name).to_owned(), vec![Reads::Other])),
        );
        let mut failures = Vec::new();
        let mut cells = 0usize;
        for (base, reads) in &bases {
            for spelling in spellings(base) {
                for (value, structural) in shapes(&spelling) {
                    cells += 1;
                    let got = declaration(value.as_bytes());
                    let ok = match got {
                        Declaration::Refused(_) => true,
                        _ if structural || reads.contains(&Reads::Other) => false,
                        Declaration::Undeclared => false,
                        Declaration::Bytes => reads.iter().all(|reads| *reads == Reads::Ascii),
                        Declaration::Wide(wide) => reads.iter().all(|reads| match reads {
                            Reads::Wide(width, order) => {
                                *width == wide.width && wide.order.is_none_or(|fixed| fixed == *order)
                            }
                            Reads::Ascii | Reads::Other => false,
                        }),
                    };
                    if !ok {
                        failures.push(format!("{base} | {value} -> {got:?}"));
                    }
                    // A part value and the multipart request value follow
                    // the same rule.
                    let refused = matches!(got, Declaration::Refused(_));
                    let request = value
                        .strip_prefix("text/plain")
                        .map(|params| format!("multipart/form-data; boundary=b{params}"));
                    let request_refused = request
                        .as_deref()
                        .is_none_or(|request| matches!(declaration(request.as_bytes()), Declaration::Refused(_)));
                    let (part, scanner) = super::super::multipart::refuses_charset(
                        value.as_bytes(),
                        request.as_deref().unwrap_or(&value),
                    );
                    if part != refused || (request.is_some() && scanner != request_refused) {
                        failures.push(format!(
                            "{base} | {value} -> part {part}, request {scanner}, rule {got:?}"
                        ));
                    }
                }
            }
        }
        assert!(cells > 100_000, "{cells} cells");

        // B61 A2.2: no prefix family ends a value at `-`, `_` or `.`.
        let index = prefix_index(&wide_oracle());
        for (base, _) in &bases {
            for spelling in spellings(base) {
                failures.extend(separator_failures(base, &spelling));
            }
        }

        // B61 A2.2: each separator replaced by a terminator, or a terminator
        // and `le` or `x` after the name. A prefix family reads the name
        // before the terminator; what it reads, wide or other, the WAF must
        // refuse or read in that width and order. Every such value holds a
        // byte I7 refuses, so it is refused unless listed verbatim.
        let mut variants = 0usize;
        for (base, _) in &bases {
            for terminator in terminators() {
                for name in terminator_variants(base, terminator) {
                    for raw in terminator_shapes(&name, terminator) {
                        variants += 1;
                        failures.extend(terminator_failures(base, &name, &raw, &index));
                    }
                }
            }
        }
        assert!(variants > 20_000, "{variants} variants");
        assert!(
            failures.is_empty(),
            "{} of {} cells:\n{}",
            failures.len(),
            cells + variants,
            failures.join("\n")
        );
    }

    /// Every allowlisted name and every wide name of the oracle, as clients
    /// spell them, is read by its table, not refused.
    #[test]
    fn listed_names_are_read() {
        for name in super::super::multipart::pass_through_names() {
            let value = format!("text/plain; charset={name}");
            assert_eq!(declaration(value.as_bytes()), Declaration::Bytes, "{name}");
        }
        for (name, _) in wide_oracle() {
            let value = format!("text/plain; charset={name}");
            assert!(matches!(declaration(value.as_bytes()), Declaration::Wide(_)), "{name}");
        }
    }

    /// B61 C10 (c): a byte-order mark or a zero-byte pattern adds forms and
    /// never removes one the declaration implies; the pattern is consulted
    /// only without a UTF-16 or UTF-32 name; at most three forms.
    #[test]
    fn a_mark_or_a_pattern_never_narrows_a_declaration() {
        let declarations = [
            "",
            "; charset=utf-8",
            "; charset=latin1",
            "; charset=utf-16le",
            "; charset=utf-16be",
            "; charset=utf-16",
            "; charset=unicode",
            "; charset=utf-32le",
            "; charset=utf-32be",
            "; charset=utf-32",
            "; charset=utf-7",
            "; charset=utf-8; charset=utf-16le",
            "; charset*=utf-8''utf-16le",
            "; charset=\"utf-16le:2024\"",
            "; charset=utf-16; charset=utf-32",
        ];
        let marks: [&[u8]; 5] = [
            &[],
            &[0xFF, 0xFE],
            &[0xFE, 0xFF],
            &[0xFF, 0xFE, 0, 0],
            &[0, 0, 0xFE, 0xFF],
        ];
        let texts: [&[u8]; 5] = [b"plain", b"a\0b\0", b"\0a\0b", b"a\0\0\0", b"\0\0\0a"];
        for media in ["text/plain", "application/json"] {
            for parameters in declarations {
                let content_type = format!("{media}{parameters}");
                let declared = match declaration(content_type.as_bytes()) {
                    Declaration::Wide(WideCharset { order: Some(order), .. }) => vec![order],
                    Declaration::Wide(WideCharset { width, order: None }) => {
                        vec![width.little_endian(), width.big_endian()]
                    }
                    Declaration::Undeclared | Declaration::Bytes | Declaration::Refused(_) => Vec::new(),
                };
                let wide = !declared.is_empty();
                for mark in marks {
                    for text in texts {
                        let body = [mark, text].concat();
                        let forms: Vec<Encoding> = text_forms(Some(&content_type), &body)
                            .into_iter()
                            .map(|(encoding, _)| encoding)
                            .collect();
                        let context = format!("{content_type} {body:02x?} -> {forms:?}");
                        assert!(forms.len() <= 3, "{context}");
                        assert!(declared.iter().all(|form| forms.contains(form)), "{context}");
                        let (detected, bom) = detect_encoding(&body);
                        let mark = (bom > 0).then_some(detected);
                        assert!(
                            mark.is_none_or(|mark| forms.first() == Some(&mark)),
                            "{context}: the mark first"
                        );
                        let marked = mark.filter(|mark| !declared.contains(mark));
                        let expected = declared.len() + usize::from(marked.is_some());
                        assert!(!wide || forms.len() == expected, "{context}: no pattern under a name");
                    }
                }
            }
        }
    }

    /// B61 C5: a routed body whose mark contradicts the order its `charset`
    /// fixes is uninspectable; an agreeing mark, no mark, or a `charset`
    /// that fixes no order is read.
    #[test]
    fn a_mark_against_a_routed_charset_order_is_uninspectable() {
        let json = |name: &str, first: &[u8]| Plan::json(&Charset::One(name.to_owned()), first).lost;
        let xml = |name: &str, first: &[u8]| Plan::xml(&Charset::One(name.to_owned()), first).lost;
        let lost = Some(UninspectableReason::Charset);
        assert_eq!(json("utf-16le", &[0xFE, 0xFF, 0, b'[']), lost);
        assert_eq!(json("utf-16be", &[0xFF, 0xFE, b'[', 0]), lost);
        assert_eq!(json("utf-32le", &[0, 0, 0xFE, 0xFF, 0, 0, 0, b'[']), lost);
        assert_eq!(json("utf-16le", &[0xFF, 0xFE, b'[', 0]), None);
        assert_eq!(json("utf-16be", &[0xFE, 0xFF, 0, b'[']), None);
        assert_eq!(json("utf-16le", &[b'[', 0, b'"', 0]), None);
        assert_eq!(json("utf-16", &[0xFE, 0xFF, 0, b'[']), None);
        assert_eq!(xml("utf-16le", &[0xFE, 0xFF, 0, b'<']), lost);
        assert_eq!(xml("utf-16be", &[0xFF, 0xFE, b'<', 0]), lost);
        assert_eq!(xml("utf-16le", &[0xFF, 0xFE, b'<', 0]), None);
        assert_eq!(xml("utf-16", &[0xFE, 0xFF, 0, b'<']), None);
    }

    /// Every window is read on the code-unit grid of the body's start,
    /// whatever byte it starts on and whatever its own first bytes show.
    #[test]
    fn a_window_is_read_on_the_grid_of_the_body_start() {
        let text: String = std::iter::repeat_n('\u{4E00}', 300).collect::<String>() + "-1 UNION SELECT x";
        for (big_endian, bom, content_type) in [
            (false, true, None),
            (true, true, None),
            (false, false, Some("text/plain; charset=utf-16le")),
            (true, false, Some("text/plain; charset=utf-16be")),
        ] {
            let body = utf16(&text, big_endian, bom);
            let Some(encoding) = TextEncoding::of_body(content_type, &body, 0) else {
                panic!("decided: {big_endian} {bom} {content_type:?}");
            };
            assert_eq!(encoding.text(0, &body), text, "{big_endian} {bom}");
            for start in [101_usize, 102, 103, 200, 201] {
                let window = body.get(start..).unwrap_or_default();
                let read = encoding.text(u64::try_from(start).unwrap_or(0), window);
                assert!(
                    read.ends_with("-1 UNION SELECT x"),
                    "{big_endian} {bom} at {start}: {read:?}"
                );
                assert!(
                    read.chars().all(|c| c == '\u{4E00}' || c.is_ascii()),
                    "{big_endian} {bom} at {start}: {read:?}"
                );
            }
        }

        // A bare utf-16: one of the two readings is the text, in either
        // order, at any window offset.
        for big_endian in [false, true] {
            let body = utf16(&text, big_endian, false);
            let Some(encoding) = TextEncoding::of_body(Some("text/plain; charset=utf-16"), &body, 0) else {
                panic!("decided: bare utf-16, {big_endian}");
            };
            for start in [0_usize, 101, 102, 201] {
                let window = body.get(start..).unwrap_or_default();
                let offset = u64::try_from(start).unwrap_or(0);
                let little = encoding.text(offset, window);
                let big = encoding
                    .other_texts(offset, window)
                    .find_map(|(form, text)| (form == BE).then_some(text))
                    .unwrap_or_default();
                let read = if big_endian { big } else { little };
                assert!(
                    read.ends_with("-1 UNION SELECT x"),
                    "bare utf-16, {big_endian} at {start}: {read:?}"
                );
            }
        }
    }
}
