//! `multipart/form-data` request bodies (RFC 2046 §5.1, RFC 7578): the
//! boundary a `Content-Type` declares, and the envelope it delimits.
//!
//! Two jobs, and the second one is what keeps ordinary uploads out of the block
//! log: telling the rule set which parts are *files*, so their contents can be
//! kept out of the parameter surface, and backing three `ModSecurity`
//! variables that cannot be approximated by any other surface:
//!
//! * `FILES` — the `filename="…"` of every part that declares one, i.e. the
//!   name the file had on the client. CRS-920120, CRS-920121, CRS-932180,
//!   CRS-933110, CRS-933111, CRS-933220 and CRS-944140 are all "is this upload
//!   called something dangerous" rules and read nothing else.
//! * `FILES_NAMES` — the form field name (`name="…"`) each of those file parts
//!   was submitted under.
//! * `MULTIPART_PART_HEADERS` — every part's header lines, verbatim, one value
//!   per line. CRS-922120 and CRS-922130 inspect the header text itself.
//!
//! # Why a parser and not a substring scan
//!
//! Handing those rules the raw envelope is not a conservative approximation, it
//! is a different rule. CRS-933110 is `.*\.ph(?:p\d*|tml|ar|ps|t|pt)\.*$` — run
//! against a whole request it blocks every POST to a `.php` URL; run against a
//! part's `filename` it means what upstream means. The converse is just as bad:
//! the boundary lines and the `Content-Type:` header *names* an envelope carries
//! must **not** reach an `ARGS` rule, because CRS-921120 hunts
//! `\r\n…content-type:` as a response-splitting payload and every ordinary file
//! upload contains that verbatim.
//!
//! # One scanner, fed whole or in windows
//!
//! The envelope is read by [`MultipartScanner`], which carries its parse state
//! from one gateway inspection window to the next: the body phase feeds it
//! each window through the structured-body scanner, and [`parse`] feeds it a
//! whole buffer at once for every other caller. Either way it hands over a
//! [`MultipartWindow`] — the `ARGS_POST` members, `FILES`, `FILES_NAMES`,
//! `MULTIPART_PART_HEADERS` and `REQUEST_BODY` text of the bytes it was given —
//! and the first [`StrictError`] the body showed.
//!
//! "This is not a multipart body" is answered before the scanner is built and
//! is a *non-event*. A multipart body that yields no part is something else:
//! its bytes are preamble, and they reach the `REQUEST_BODY` rules as text
//! rather than silently disappearing. [`MultipartWindow::partless`] tells the
//! caller, which refuses such a body when the buffer starts it.
//!
//! # A file part's content is not a parameter, and that is upstream's rule
//!
//! A part that declares `filename=` is a file, and no engine this rule set
//! was written for lets a file's bytes reach an `ARGS`-family or
//! `REQUEST_BODY` variable:
//!
//! * `ModSecurity` v2 sorts each part into `MULTIPART_FILE` or
//!   `MULTIPART_FORMDATA` purely on whether `filename=` was present
//!   (`apache2/msc_multipart.c`), and `multipart_get_arguments()` walks the
//!   `MULTIPART_FORMDATA` parts only — there is no file branch. `REQUEST_BODY`
//!   itself is never even generated for a multipart request.
//! * `ModSecurity` v3 routes file parts to `FILES*` and only the remaining
//!   parts to `ARGS_POST`. It *does* also expose the whole raw body as
//!   `REQUEST_BODY`, which is the known false-positive defect
//!   `owasp-modsecurity/ModSecurity#2146` — open since 2019 and reported
//!   against exactly this symptom.
//! * Coraza copies a file part to a temp file or to `io.Discard` and adds
//!   only non-file parts to `ARGS_POST`; it sets no `REQUEST_BODY` at all.
//!
//! CRS states the same assumption in its own corpus rather than only in its
//! engines: `tests/.../942540.yaml` test 6 uploads a `text/markdown` part
//! whose content is `my name is 'foo'; and I work on CRS.` and asserts
//! CRS-942540 must **not** fire. That pattern (`^(?:[^']*'…)[\s\x0b]*;`)
//! matches those bytes exactly, so the test can only pass on an engine that
//! keeps file content out of `ARGS`. It also rules out the tempting
//! half-measure of scanning "text-like" uploads by `Content-Type`: the file
//! CRS insists must go unscanned *is* text.
//!
//! The split is not a concession to false positives either. It mirrors how
//! the origin parses the same envelope — PHP's `$_FILES` vs `$_POST`, and the
//! equivalent split in Rails, Django, multer and Spring, all key off
//! `filename=` too — so a payload moved into a file part is a payload the
//! application will not evaluate as a parameter. What it *does* become is a
//! stored file, which is the `FILES` rules' beat: CRS-933110, CRS-933111,
//! CRS-932180, CRS-944140 and friends read the declared file name.
//!
//! `filename=""` is where the split stops following upstream. It is what a
//! browser sends for an untouched file input, with no content, and upstream v2
//! and v3 sort it as a file on the parameter's presence; but busboy (multer,
//! `@fastify/multipart`) reads a part with an empty file name as a field, and
//! so does formidable when the part has no `Content-Type`. Such a part's
//! empty name still reaches `FILES`, and its content is read as a field as
//! well, which costs a browser's empty file input nothing. A part whose
//! `Content-Disposition` is malformed enough that no `filename=` can be read
//! out of it is a strict error (see below), which refuses the request.
//!
//! # The boundary is a parameter, and only one
//!
//! [`boundary`] reads the `Content-Type` with the RFC 9110 parameter grammar —
//! a value is a token or a quoted-string, and a `;` inside quotes is data — and
//! selects the parameter *named* `boundary`. A header that does not pin the
//! boundary down to one value every common origin parser agrees on is a
//! [`StrictError`]: the parts inspected here would not be the parts the origin
//! parses, and the caller refuses the request as `ModSecurity`'s rule 200003
//! does on `MULTIPART_STRICT_ERROR`.
//!
//! The envelope must read the same way inside, too. A line that starts with
//! the delimiter but is not a delimiter line, a delimiter line after the
//! close (PHP parses on past it), a folded part header, and a
//! `Content-Disposition` whose `name` or `filename` PHP, RFC and
//! regular-expression readers would take differently are all
//! [`StrictError`]s: wherever PHP's `rfc1867.c` and this parser could
//! disagree about which bytes are a part, a field or a file, the request is
//! refused rather than guessed. So is every other way a body
//! can hide bytes an origin parses (see [`MultipartScanner`]).
//!
//! A field's value is read in its charset as well: a part that declares
//! UTF-16 or UTF-32, one without a charset in a request that declares one of
//! them, or one whose value opens with their byte-order mark, is shown
//! transcoded besides its bytes, and a charset neither the bytes nor a
//! transcoder read, on a part or on the request, is a [`StrictError`] (see
//! [`MultipartScanner`]).
//!
//! # Bounds
//!
//! Every input here is attacker-chosen, so nothing in this module allocates in
//! proportion to something the attacker controls without a ceiling, and nothing
//! can panic: all indexing goes through `get` / slicing that is proven in range
//! by the scan that produced the index.

use std::borrow::Cow;

use waf_common::metrics::{self, BudgetEvent};

mod stream;

pub(super) use stream::ascii_compatible;
pub use stream::refuse_request_charset;
pub use stream::{MultipartScanner, MultipartWindow};
#[cfg(test)]
pub(super) use stream::{pass_through_names, refuses_charset};

/// Longest `boundary=` value accepted, from RFC 2046 §5.1.1 (`1*70 bchars`).
///
/// A longer boundary is not merely unusual, it cannot be produced by a
/// conforming client, and accepting one costs a substring scan per line for a
/// needle no legitimate body contains.
const MAX_BOUNDARY_LEN: usize = 70;

/// Maximum size of one part's header block.
///
/// 8 KiB is the request-header ceiling nginx (`large_client_header_buffers`) and
/// Apache (`LimitRequestFieldSize`) ship by default; a *part* header block has
/// less to carry than a request's, so anything past it is not a header block.
/// A longer block is a [`StrictError::PartHeaderBytes`].
const MAX_PART_HEADER_BYTES: usize = 8 * 1024;

/// Maximum number of header lines in one part.
///
/// RFC 7578 parts carry `Content-Disposition` and at most a couple of
/// `Content-*` companions. 32 is an order of magnitude above any legitimate
/// use. A longer list is a [`StrictError::PartHeaderLines`].
const MAX_PART_HEADER_LINES: usize = 32;

/// Maximum length of one part header line, before its line break.
///
/// PHP reads part header lines through a 5 KiB buffer (`FILLUNIT` in
/// `main/rfc1867.c`) and hands a line that fills it over as a line of its
/// own: the rest of it, even its bare line break, is read as the next line,
/// so a long line can end PHP's header block early and turn the header lines
/// after it into the part's value. `ModSecurity` likewise refuses a part
/// header line longer than its 4 KiB line buffer. A longer line is a
/// [`StrictError::PartHeaderLineBytes`].
const MAX_PART_HEADER_LINE_BYTES: usize = 4096;

/// Read `body` as a whole multipart body, from its first byte: the scanner
/// fed once, at offset 0.
///
/// `boundary` is the value [`boundary`] declared for the `Content-Type`
/// `content_type`, already unquoted; the caller has established that the body claims to be
/// multipart, so the result always describes an envelope and never "this was
/// something else".
pub fn parse(body: &[u8], boundary: &str, content_type: Option<&str>) -> MultipartWindow {
    MultipartScanner::new(boundary, content_type).feed(body, 0)
}

/// Read one buffer of a request on its own: the whole body, or one gateway
/// window the multipart scanner did not read (a `multipart/*` type the
/// structured-body scanner routes elsewhere).
///
/// Read on its own, a later window is a slice: its first byte is not the
/// body's, and neither is its first 64 KiB, nor the offset 0 a request
/// `charset` is refused at, so [`StrictError::NoParts`] and that refusal are
/// dropped from a buffer that does not start the body.
pub fn parse_buffer(body: &[u8], boundary: &str, content_type: &str, starts_body: bool) -> MultipartWindow {
    let mut envelope = parse(body, boundary, Some(content_type));
    if !starts_body
        && matches!(
            envelope.strict,
            Some((StrictError::NoParts, _) | (StrictError::PartCharset, 0))
        )
    {
        envelope.strict = None;
    }
    envelope
}

// ── The strict decision ───────────────────────────────────────────────────────

/// What the strict decision reads of a `multipart/*` request's envelope in
/// one buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeScan {
    /// The `Content-Type` pins no boundary down ([`Boundary::Strict`]).
    Refused(StrictError),
    /// The envelope as read up to the end of the buffer.
    Read {
        /// The first strict error, handed over once, by the buffer that
        /// found it, with its body offset.
        strict: Option<(StrictError, u64)>,
        /// No part had opened by the end of the buffer.
        partless: bool,
    },
}

impl EnvelopeScan {
    /// The scan of one [`MultipartWindow`].
    #[must_use]
    pub const fn of(window: &MultipartWindow) -> Self {
        Self::Read {
            strict: window.strict,
            partless: window.partless,
        }
    }
}

/// Where one buffer of a request sits, for the strict decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrictBuffer {
    /// The buffer's length; zero in the header phase.
    pub len: u64,
    /// The body offset of a gateway window; `None` for the header phase or a
    /// whole-body buffer.
    pub window: Option<u64>,
    /// The host logs instead of refusing (`log_only_mode`).
    pub log_only: bool,
}

impl StrictBuffer {
    /// Whether the buffer starts the body: a whole body, or the window at
    /// offset 0.
    #[must_use]
    pub const fn starts_body(self) -> bool {
        match self.window {
            None => true,
            Some(offset) => offset == 0,
        }
    }
}

/// The strict multipart refusal of one buffer of a `multipart/*` request,
/// and the body offset that decided it when the body did: the one decision
/// (B61 I6) the CRS phase and, on a host without the CRS, the charset floor
/// both take, so the host type decides only which phase refuses.
///
/// Only a buffer that carries body bytes can fail: `ModSecurity`'s multipart
/// processor never runs without a body, and the header phase, which has
/// none, must not refuse what the body phase has not seen. So:
///
/// * a `Content-Type` that pins no boundary down fails every buffer with
///   body bytes;
/// * the first error the scanner latched fails the buffer that found it, at
///   its offset;
/// * [`StrictError::NoParts`] fails a buffer that starts the body and ends
///   before any part opened, at its end: a later window legitimately holds
///   no delimiter line, the middle of a large upload;
/// * in the header phase a blocking host refuses a request `charset` the
///   scanner refuses ([`refuse_request_charset`], counted), before the body
///   is sent; a `log_only` host logs it with the first body bytes, where the
///   scanner refuses it at offset 0.
///
/// A `log_only` host logs each error once per request: an error without an
/// offset, which every buffer shows, only in the buffer that starts the
/// body.
#[must_use]
pub fn strict_refusal(
    content_type: &str,
    scan: EnvelopeScan,
    buffer: StrictBuffer,
) -> Option<(StrictError, Option<u64>)> {
    let has_body = buffer.len > 0;
    let starts_body = buffer.starts_body();
    let error = match scan {
        EnvelopeScan::Refused(error) => has_body.then_some((error, None)),
        EnvelopeScan::Read { strict, partless } => strict
            .map(|(error, at)| (error, Some(at)))
            .or_else(|| (has_body && starts_body && partless).then_some((StrictError::NoParts, Some(buffer.len))))
            .or_else(|| {
                (!has_body && buffer.window.is_none() && !buffer.log_only)
                    .then(|| refuse_request_charset(content_type))
                    .flatten()
                    .map(|(error, at)| (error, Some(at)))
            }),
    };
    error.filter(|(_, at)| starts_body || at.is_some() || !buffer.log_only)
}

/// Lossy UTF-8 view of a slice, borrowing whenever it already is UTF-8.
fn text(bytes: &[u8]) -> Cow<'_, str> {
    String::from_utf8_lossy(bytes)
}

// ── The boundary a `Content-Type` declares ────────────────────────────────────

/// The media-type prefix that makes a body an envelope, compared
/// case-insensitively.
const MULTIPART_PREFIX: &str = "multipart/";

/// The parameter name, in the spelling PHP's case-sensitive search looks for.
const BOUNDARY_PARAM: &[u8] = b"boundary";

/// Why a multipart request fails strict validation: the counterpart of
/// `ModSecurity`'s `MULTIPART_STRICT_ERROR`, which its rule 200003 refuses.
///
/// Every variant means the same thing for the caller: the parts this module
/// would hand to the rules are not necessarily the parts the origin parses, and
/// inspecting one envelope while the origin acts on another is how a payload
/// walks past every `ARGS` rule. The first four are read from the
/// `Content-Type`; the rest from the body, by [`MultipartScanner`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrictError {
    /// A `multipart/*` type without a `boundary` parameter.
    MissingBoundary,
    /// More than one `boundary` parameter: first-wins and last-wins parsers
    /// read two different envelopes.
    DuplicateBoundary,
    /// One `boundary` parameter, but the word also stands where a parser that
    /// searches the header for it as a substring would read a boundary from.
    AmbiguousBoundary,
    /// The value is empty, longer than RFC 2046 allows, not a clean token or
    /// quoted-string, or a quoted-string holding a `;` or `,`.
    InvalidBoundary,
    /// No part: a buffer that starts the request body ends before any part
    /// header block completed, or the first 64 KiB of the body hold no
    /// delimiter line.
    NoParts,
    /// A line that starts with the delimiter follows the closing delimiter: a
    /// parser that reads past the close (PHP does) parses a part the rules
    /// never saw.
    DelimiterAfterClose,
    /// A line that starts with the delimiter but is neither a delimiter line
    /// (the line break, CRLF or LF, at once) nor the close delimiter (the
    /// same, after `--`), as `ModSecurity` refuses it: RFC 2046 transport
    /// padding is refused too. PHP compares delimiter lines as C strings, so
    /// to it `--<boundary>` and a NUL is a delimiter, and a part the rules
    /// read as data is a part there; a padded line is none to PHP, which then
    /// skips lines to the next exact one, even one its 5 KiB line buffer cuts
    /// out of the middle of what the rules read as a part. Also a delimiter
    /// line, the close included, after the first one whose line break, or
    /// the line break before it, is in the other style than the first one's:
    /// parsers that end a line at a bare LF and parsers that need CRLF
    /// throughout split such a body at different places.
    InvalidDelimiter,
    /// A part header line that is folded onto the one before it, has no `:`,
    /// or holds a bare CR, a second or misspelt `Content-Disposition`, or a
    /// NUL anywhere in a part header block, even one a delimiter line cuts
    /// short: PHP ends the block at a line that starts with one, and
    /// `ModSecurity` refuses one anywhere in it. Also a part header line, or
    /// the empty line that ends the block, whose line break is in the other
    /// style than the body's first delimiter line's.
    InvalidPartHeader,
    /// A `Content-Disposition` whose `name` or `filename` PHP and RFC readers
    /// would take differently.
    InvalidDisposition,
    /// The delimiter stands anywhere but at the start of a line, in every
    /// phase: inside a line of the preamble or the epilogue, of a part header
    /// block or of a part's content, right after a bare CR included. PHP
    /// reads the preamble and epilogue lines through a 5 KiB buffer, so it
    /// cuts a longer line into pieces and may read a delimiter line in the
    /// middle of one; Werkzeug and Django split a part at the delimiter after
    /// a bare CR, and Django at the delimiter anywhere: a part the rules read
    /// as text or data is a part there.
    EmbeddedDelimiter,
    /// More than 1 000 parts in one request.
    Parts,
    /// A part header block over [`MAX_PART_HEADER_BYTES`].
    PartHeaderBytes,
    /// A part header block over [`MAX_PART_HEADER_LINES`] lines.
    PartHeaderLines,
    /// A part header line over [`MAX_PART_HEADER_LINE_BYTES`].
    PartHeaderLineBytes,
    /// The caller skipped bytes between two windows.
    WindowDesync,
    /// A field part, or the request, whose `Content-Type` names a charset
    /// that is neither ASCII-compatible nor UTF-16 or UTF-32 (UTF-7, the
    /// EBCDIC family, ISO-2022, an unknown name), names one twice, or
    /// mentions `charset` where the parameter readers may disagree; a field
    /// that names another charset than the request's UTF-16 or UTF-32 one;
    /// a field whose value is not well-formed UTF-16 or UTF-32 text (a lone
    /// surrogate, a unit that is no Unicode scalar value, a code unit cut
    /// short at the end); or a `_charset_` field whose value is not
    /// ASCII-compatible. An origin that decodes the part by a charset reads
    /// other characters than the rules (see [`MultipartScanner`]).
    PartCharset,
}

impl StrictError {
    /// The reason as it appears in the block detail and the log.
    pub const fn label(self) -> &'static str {
        match self {
            Self::MissingBoundary => "missing_boundary",
            Self::DuplicateBoundary => "duplicate_boundary",
            Self::AmbiguousBoundary => "ambiguous_boundary",
            Self::InvalidBoundary => "invalid_boundary",
            Self::NoParts => "no_parts",
            Self::DelimiterAfterClose => "delimiter_after_close",
            Self::InvalidDelimiter => "invalid_delimiter",
            Self::InvalidPartHeader => "invalid_part_header",
            Self::InvalidDisposition => "invalid_disposition",
            Self::EmbeddedDelimiter => "embedded_delimiter",
            Self::Parts => "parts",
            Self::PartHeaderBytes => "part_header_bytes",
            Self::PartHeaderLines => "part_header_lines",
            Self::PartHeaderLineBytes => "part_header_line_bytes",
            Self::WindowDesync => "window_desync",
            Self::PartCharset => "part_charset",
        }
    }
}

/// What a request's `Content-Type` says about its multipart boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Boundary<'a> {
    /// Not a `multipart/*` media type: the body is not an envelope.
    NotMultipart,
    /// Exactly one well-formed `boundary` parameter, unquoted.
    Declared(&'a str),
    /// A `multipart/*` type whose boundary cannot be relied on.
    Strict(StrictError),
}

/// The boundary of a `multipart/*` `Content-Type` value.
///
/// Parameters are read with the RFC 9110 §5.6.6 grammar (RFC 2045 §5.1 for
/// MIME): `;`-separated, each value a token or a quoted-string, a `;` inside
/// quotes being data. The parameter *named* `boundary` (case-insensitively)
/// is selected; zero or several of them is a [`StrictError`].
///
/// Its value must follow `boundary=` directly, and an unquoted value must be a
/// token that runs to the `;` or the end: PHP and regex readers take the
/// boundary from the byte after the `=` and trim nothing, so whitespace around
/// the `=` or after an unquoted value is part of their boundary and not of
/// the grammar's, and token readers stop at the first byte that is not a
/// `tchar`. Whitespace after a closing quote is harmless and allowed.
///
/// The value must also be one the substring-based parsers read the same way,
/// because they are common origins: a quoted value holding a quoted-pair (PHP
/// stops at the escaped quote, the grammar does not), a value holding `;` or
/// `,` quoted or not (regex readers such as Rack's stop there; RFC 2046 has no
/// `;` in a boundary, and no common client puts a `,` in one), an unquoted
/// value holding `"` (PHP stops there), and any other occurrence of the word
/// `boundary` a substring search would land on (see [`substring_ambiguous`])
/// are all refused rather than guessed.
pub fn boundary(content_type: &str) -> Boundary<'_> {
    let media_end = content_type.find(';').unwrap_or(content_type.len());
    let media = content_type.get(..media_end).unwrap_or_default().trim_start();
    let is_multipart = media
        .get(..MULTIPART_PREFIX.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(MULTIPART_PREFIX));
    if !is_multipart {
        return Boundary::NotMultipart;
    }

    let mut declared: Option<Param<'_>> = None;
    let mut count = 0usize;
    for param in (Params {
        text: content_type,
        at: media_end,
    }) {
        if param.name.as_bytes().eq_ignore_ascii_case(BOUNDARY_PARAM) {
            count = count.saturating_add(1);
            declared = Some(param);
        }
    }
    let param = match (count, declared) {
        (1, Some(param)) => param,
        (0, _) | (_, None) => return Boundary::Strict(StrictError::MissingBoundary),
        _ => return Boundary::Strict(StrictError::DuplicateBoundary),
    };

    let Some(after_name) = param
        .raw
        .get(param.name.len()..)
        .and_then(|rest| rest.strip_prefix('='))
    else {
        return Boundary::Strict(StrictError::InvalidBoundary);
    };
    let value = match param.value {
        ParamValue::Token if after_name.bytes().all(is_tchar) => after_name,
        ParamValue::Quoted { text, clean: true } if after_name.starts_with('"') && !text.contains([';', ',']) => text,
        _ => return Boundary::Strict(StrictError::InvalidBoundary),
    };
    if value.is_empty() {
        return Boundary::Strict(StrictError::InvalidBoundary);
    }
    if value.len() > MAX_BOUNDARY_LEN {
        metrics::record_budget_event(BudgetEvent::MultipartBoundaryTooLong);
        return Boundary::Strict(StrictError::InvalidBoundary);
    }
    if substring_ambiguous(content_type, param.name_at) {
        return Boundary::Strict(StrictError::AmbiguousBoundary);
    }
    Boundary::Declared(value)
}

/// `true` when a parser that finds the boundary by searching the header for
/// the word `boundary`, instead of by parameter name, can land anywhere but the
/// declared parameter at `name_at`.
///
/// Such parsers are common origins, and each one reads its own envelope:
///
/// * PHP takes the first `boundary` (case-sensitively, then case-insensitively)
///   and reads the value after the next `=` — for
///   `charset="boundary=zz"; boundary=REAL` that is `zz"`.
/// * Regex readers such as `multipart/.*boundary="?([^";,]+)` take the last
///   `boundary=` — for `boundary=REAL; charset="boundary=zz"` that is `zz`.
/// * The old CRS reading, and `ModSecurity`'s, take the first `boundary=`.
///
/// So any other occurrence before the parameter, any other occurrence
/// followed by `=`, and a lowercase occurrence that PHP's case-sensitive pass
/// would prefer to a declared `Boundary` with an `=` after it are all
/// ambiguous. An occurrence inside the value that none of them would stop at —
/// the `Boundary` of Chrome's `----WebKitFormBoundary…`, the `boundary` of
/// Firefox's `----geckoformboundary…` — is not.
fn substring_ambiguous(content_type: &str, name_at: usize) -> bool {
    let bytes = content_type.as_bytes();
    let declared_exact = bytes.get(name_at..name_at.saturating_add(BOUNDARY_PARAM.len())) == Some(BOUNDARY_PARAM);
    bytes
        .windows(BOUNDARY_PARAM.len())
        .enumerate()
        .filter(|&(at, word)| at != name_at && word.eq_ignore_ascii_case(BOUNDARY_PARAM))
        .any(|(at, word)| {
            let rest = bytes.get(at.saturating_add(BOUNDARY_PARAM.len())..).unwrap_or_default();
            at < name_at
                || rest.trim_ascii_start().first() == Some(&b'=')
                || (!declared_exact && word == BOUNDARY_PARAM && rest.contains(&b'='))
        })
}

/// One parameter of a media type.
struct Param<'a> {
    /// Byte offset of the name in the header value.
    name_at: usize,
    name: &'a str,
    value: ParamValue<'a>,
    /// The parameter as written, from its name to the `;` that ends it or the
    /// end of the header.
    raw: &'a str,
}

/// A parameter's value, as the RFC 9110 grammar classifies it.
enum ParamValue<'a> {
    /// A name with no `=`.
    Absent,
    /// An unquoted value, which [`Param::raw`] holds as written.
    Token,
    /// A quoted-string without its quotes. `clean` is `false` when it holds a
    /// quoted-pair or something other than whitespace follows the closing quote
    /// before the next `;`.
    Quoted { text: &'a str, clean: bool },
    /// A quoted-string with no closing quote: it runs to the end of the header,
    /// so no parameter follows it.
    Unterminated,
}

/// The parameters of a media type, from the `;` at `at` onwards.
struct Params<'a> {
    text: &'a str,
    /// Offset of the `;` that opens the next parameter, or the end of `text`.
    at: usize,
}

impl<'a> Iterator for Params<'a> {
    type Item = Param<'a>;

    fn next(&mut self) -> Option<Param<'a>> {
        let bytes = self.text.as_bytes();
        while self.at < bytes.len() {
            let name_at = skip_ows(bytes, self.at.saturating_add(1));
            let name_end = scan_until(bytes, name_at, |b| b == b'=' || b == b';');
            let name = self
                .text
                .get(name_at..name_end)
                .unwrap_or_default()
                .trim_end_matches([' ', '\t']);
            if bytes.get(name_end) != Some(&b'=') {
                self.at = name_end;
                if name.is_empty() {
                    // `;;` or a trailing `;`: an empty parameter, not a name.
                    continue;
                }
                return Some(Param {
                    name_at,
                    name,
                    value: ParamValue::Absent,
                    raw: self.text.get(name_at..name_end).unwrap_or_default(),
                });
            }
            let value_at = skip_ows(bytes, name_end.saturating_add(1));
            let (value, next) = if bytes.get(value_at) == Some(&b'"') {
                quoted_value(self.text, value_at)
            } else {
                (ParamValue::Token, scan_until(bytes, value_at, |b| b == b';'))
            };
            self.at = next;
            return Some(Param {
                name_at,
                name,
                value,
                raw: self.text.get(name_at..next).unwrap_or_default(),
            });
        }
        None
    }
}

/// The quoted-string whose opening quote is at `open`, and the offset of the
/// `;` (or the end) that closes its parameter.
fn quoted_value(text: &str, open: usize) -> (ParamValue<'_>, usize) {
    let bytes = text.as_bytes();
    let start = open.saturating_add(1);
    let mut at = start;
    let mut clean = true;
    loop {
        match bytes.get(at) {
            None => return (ParamValue::Unterminated, bytes.len()),
            Some(b'"') => break,
            Some(b'\\') => {
                // A quoted-pair: the next byte is data, whatever it is.
                clean = false;
                at = at.saturating_add(2);
            }
            Some(_) => at = at.saturating_add(1),
        }
    }
    let inner = text.get(start..at).unwrap_or_default();
    let close = at.saturating_add(1);
    let end = scan_until(bytes, close, |b| b == b';');
    if !bytes
        .get(close..end)
        .unwrap_or_default()
        .iter()
        .all(|&b| b == b' ' || b == b'\t')
    {
        clean = false;
    }
    (ParamValue::Quoted { text: inner, clean }, end)
}

/// RFC 9110 §5.6.2 `tchar`: the bytes a token is made of.
const fn is_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
        )
}

/// `at` advanced past optional whitespace (`OWS`: spaces and tabs).
fn skip_ows(bytes: &[u8], at: usize) -> usize {
    scan_until(bytes, at, |b| b != b' ' && b != b'\t')
}

/// The first offset at or after `at` whose byte satisfies `stop`, or the end.
fn scan_until(bytes: &[u8], at: usize, stop: impl Fn(u8) -> bool) -> usize {
    bytes
        .get(at..)
        .and_then(|rest| rest.iter().position(|&b| stop(b)))
        .map_or(bytes.len(), |offset| at.saturating_add(offset))
}

// ── Part headers ──────────────────────────────────────────────────────────────

/// Whether the part header `line` (its line break removed) is the
/// `Content-Disposition`, or the strict error a line PHP reads differently is.
///
/// PHP's `multipart_buffer_headers` appends a line that starts with
/// whitespace, or has no `:`, to the header before it (`ModSecurity` calls the
/// first `MULTIPART_HEADER_FOLDING`), so a `filename` can hide on a line of its
/// own. It reads each line as a C string, so a NUL ends the line there, and
/// it ends lines at LF alone, while a parser that also breaks at CR would see
/// a header PHP does not. And it matches the name exactly, so
/// `Content-Disposition :` is another header to PHP and this one to a
/// trimming parser. Each of these is [`StrictError::InvalidPartHeader`].
/// Whitespace is C's `isspace`, which is what PHP tests.
fn is_disposition(line: &[u8]) -> Result<bool, StrictError> {
    if line.contains(&0) || line.contains(&b'\r') || line.first().copied().is_some_and(is_c_space) {
        return Err(StrictError::InvalidPartHeader);
    }
    let Some((name, exact, _)) = header_name(line) else {
        return Err(StrictError::InvalidPartHeader);
    };
    if !name.eq_ignore_ascii_case(b"content-disposition") {
        return Ok(false);
    }
    if !exact {
        return Err(StrictError::InvalidPartHeader);
    }
    Ok(true)
}

/// The value of the part header `line`, one [`is_disposition`] accepted as
/// another header, when it is a `Content-Type`; `None` for any other header.
/// Whitespace before the colon is [`StrictError::InvalidPartHeader`], as for
/// the `Content-Disposition`: PHP matches the name exactly, a trimming parser
/// reads a `Content-Type` there.
fn content_type_value(line: &[u8]) -> Option<Result<&[u8], StrictError>> {
    let (name, exact, value) = header_name(line)?;
    if !name.eq_ignore_ascii_case(b"content-type") {
        return None;
    }
    Some(if exact {
        Ok(value)
    } else {
        Err(StrictError::InvalidPartHeader)
    })
}

/// The name of a part header line, trimmed of C whitespace before its colon,
/// whether nothing was trimmed, and the value after the colon; `None` without
/// a colon.
fn header_name(line: &[u8]) -> Option<(&[u8], bool, &[u8])> {
    let colon = line.iter().position(|&b| b == b':')?;
    let written = line.get(..colon).unwrap_or_default();
    let name_end = written
        .iter()
        .rposition(|&b| !is_c_space(b))
        .map_or(0, |at| at.saturating_add(1));
    let name = written.get(..name_end).unwrap_or_default();
    let value = line.get(colon.saturating_add(1)..).unwrap_or_default();
    Some((name, name_end == colon, value))
}

/// C's `isspace` in the C locale.
const fn is_c_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r')
}

/// A byte of a `Content-Disposition` token: an RFC 9110 `tchar` other than
/// `'`, which PHP's `php_ap_getword` takes for a quote.
const fn is_disposition_tchar(byte: u8) -> bool {
    is_tchar(byte) && byte != b'\''
}

/// What a `Content-Disposition` binds; any of it may be absent.
#[derive(Debug, Default, PartialEq, Eq)]
struct Disposition<'a> {
    /// `name`.
    name: Option<&'a [u8]>,
    /// `filename`: the file name PHP and `ModSecurity` read.
    filename: Option<&'a [u8]>,
    /// `filename*`, decoded: the file name an RFC 6266 reader prefers. Only
    /// beside a `filename`, and only in the form [`ext_filename`] reads.
    filename_star: Option<Cow<'a, str>>,
}

/// `name`, `filename` and `filename*` from a `Content-Disposition` header
/// line, or [`StrictError::InvalidDisposition`] where PHP and RFC readers
/// could take them differently.
///
/// Accepted is one grammar every common origin parser reads the same way:
/// `type *( OWS ";" OWS key "=" value ) OWS [";" OWS]`, where `type` and `key`
/// are tokens and `value` is a token or a double-quoted string. Within it PHP's
/// `rfc1867.c` (`php_ap_getword`, `php_ap_getword_conf`) and an RFC 6266
/// reader agree on every `name` and `filename`. Outside it they do not, and
/// the header is refused:
///
/// * a repeated `name` or `filename` (PHP keeps the last, others the first),
///   and a repeated `filename*` (RFC readers differ on which one counts);
/// * a `name*`, any other `*` key, and a `filename*` in any form but the one
///   [`ext_filename`] reads or without a `filename` beside it (RFC 5987
///   readers take it, PHP ignores it);
/// * a `'` outside a quoted value (PHP quotes with it; it is a token byte to
///   everyone else);
/// * a backslash before a `"` or another backslash in a quoted value (an
///   escape to PHP and RFC readers, a literal byte to `ModSecurity`);
/// * an unterminated quoted value, or anything but whitespace and `;` after
///   one (PHP drops the rest of the parameter);
/// * whitespace around `=` (PHP does not trim the key), an empty or non-token
///   unquoted value, and a missing disposition type;
/// * a `filename=`, `filename*=` or `name=` anywhere in the value beyond the
///   one parameter read for it ([`parameter_patterns_match_what_was_read`]):
///   formidable and multiparty take `filename` and `name` with a regular
///   expression over the whole value, so a decoy key such as `x-filename=`,
///   or a decoy inside another quoted value, names the part for them;
/// * a quoted `filename` whose closing quote is followed neither by the end
///   of the value nor by `;` and a space or tab, when another `"` follows
///   ([`read_past_closing_quote`]): formidable's file-name expression reads on
///   to that quote.
///
/// Any other key is accepted and ignored, as every reader ignores it: the
/// RFC 2183 parameters (`size`, `creation-date`, ...) among them.
///
/// A quoted value keeps every other byte, `;` included: `name="fi;le"` is one
/// parameter, which is exactly what CRS-920120 test 3 sends, and a lone
/// backslash stays a byte, which CRS-920120 tests 40/41
/// (`filename="1.j\s\p"`) exist to catch.
///
/// The one `filename*` accepted is what .NET's `MultipartFormDataContent`
/// writes beside every `filename`. The two names are not compared, as .NET
/// writes a non-ASCII name in `filename` as an RFC 2047 encoded-word; the
/// caller shows both to the file-name rules instead.
fn disposition_params(line: &[u8]) -> Result<Disposition<'_>, StrictError> {
    const INVALID: StrictError = StrictError::InvalidDisposition;
    let Some(colon) = line.iter().position(|&b| b == b':') else {
        return Err(INVALID);
    };
    let value = line.get(colon.saturating_add(1)..).unwrap_or_default();
    let mut read = Disposition::default();

    let type_at = skip_ows(value, 0);
    let type_end = scan_until(value, type_at, |b| !is_disposition_tchar(b));
    if type_end == type_at {
        return Err(INVALID);
    }
    let mut at = skip_ows(value, type_end);
    while at < value.len() {
        if value.get(at) != Some(&b';') {
            return Err(INVALID);
        }
        let key_at = skip_ows(value, at.saturating_add(1));
        if key_at == value.len() {
            break;
        }
        let key_end = scan_until(value, key_at, |b| !is_disposition_tchar(b));
        let key = value.get(key_at..key_end).unwrap_or_default();
        let star = key.eq_ignore_ascii_case(b"filename*");
        if key.is_empty() || (key.contains(&b'*') && !star) || value.get(key_end) != Some(&b'=') {
            return Err(INVALID);
        }
        let value_at = key_end.saturating_add(1);
        if star {
            let (decoded, end) = ext_filename(value, value_at).ok_or(INVALID)?;
            if read.filename_star.replace(decoded).is_some() {
                return Err(INVALID);
            }
            at = skip_ows(value, end);
            continue;
        }
        let quoted = value.get(value_at) == Some(&b'"');
        let (found, value_end) = if quoted {
            let open = value_at.saturating_add(1);
            let close = scan_until(value, open, |b| b == b'"');
            let inner = value.get(open..close).unwrap_or_default();
            if close == value.len() || inner.ends_with(b"\\") || find(inner, b"\\\\").is_some() {
                return Err(INVALID);
            }
            (inner, close.saturating_add(1))
        } else {
            let end = scan_until(value, value_at, |b| !is_disposition_tchar(b));
            if end == value_at {
                return Err(INVALID);
            }
            (value.get(value_at..end).unwrap_or_default(), end)
        };
        let filename = key.eq_ignore_ascii_case(b"filename");
        if filename && quoted && read_past_closing_quote(value, value_end) {
            return Err(INVALID);
        }
        let slot = if key.eq_ignore_ascii_case(b"name") {
            Some(&mut read.name)
        } else if filename {
            Some(&mut read.filename)
        } else {
            None
        };
        if let Some(slot) = slot
            && slot.replace(found).is_some()
        {
            return Err(INVALID);
        }
        at = skip_ows(value, value_end);
    }
    if read.filename_star.is_some() && read.filename.is_none() {
        return Err(INVALID);
    }
    if !parameter_patterns_match_what_was_read(value, &read) {
        return Err(INVALID);
    }
    Ok(read)
}

/// Whether formidable reads a quoted `filename` on past its closing quote,
/// which ends at `after`: into a different name than every grammar reader
/// and the rules see.
///
/// formidable 3.x matches `/\bfilename=("(.*?)"|token)($|;\s)/i`. The quoted
/// value is lazy and must be followed by the end of the value or by `;` and
/// whitespace, so after `filename="a.txt";x=".php"` (no space after the `;`)
/// or `filename="a.txt" ; x=".php"` (whitespace before it) the match runs on
/// to the next `"` that is followed by such an anchor, and the name it reads
/// is `a.txt";x=".php`. Without a later `"` formidable reads no name at all,
/// which hides nothing, so only a closing quote that misses the anchor *and*
/// has another `"` after it is refused. A quoted value here never holds a
/// `"` of its own: backslash escapes are refused.
fn read_past_closing_quote(value: &[u8], after: usize) -> bool {
    let rest = value.get(after..).unwrap_or_default();
    let anchored = matches!(rest, [] | [b';', b' ' | b'\t', ..]);
    !anchored && rest.contains(&b'"')
}

/// Whether `value`, the bytes after a `Content-Disposition`'s colon, holds
/// each of `filename=`, `filename*=` and `name=` exactly as often as `read`
/// holds the parameter: once if it was read, never if not.
///
/// formidable 3.x takes the file name with `/\bfilename=…/i` and the field
/// name with `/\bname=…/i` over the whole value, and multiparty does the same
/// for quoted values, so `x-filename="shell.php"; filename="a.txt"`, or a
/// `filename=` inside another parameter's quoted value, names the part
/// `shell.php` for them while every grammar reader, and the rules, see
/// `a.txt`. A value that holds the pattern only where no such reader matches
/// it, such as a field named `filename` or a file named `filename.txt`, is
/// accepted.
fn parameter_patterns_match_what_was_read(value: &[u8], read: &Disposition<'_>) -> bool {
    [
        (b"filename=".as_slice(), read.filename.is_some()),
        (b"filename*=".as_slice(), read.filename_star.is_some()),
        (b"name=".as_slice(), read.name.is_some()),
    ]
    .into_iter()
    .all(|(pattern, was_read)| parameter_occurrences(value, pattern) == usize::from(was_read))
}

/// How often `pattern`, compared ASCII case-insensitively, starts in `value`
/// at a word boundary: at the first byte, or after a byte that is not an
/// ASCII letter, digit or `_`. That is JavaScript's `\b` without the `u` flag,
/// which takes a byte of `0x80` or above for a non-word character.
fn parameter_occurrences(value: &[u8], pattern: &[u8]) -> usize {
    if pattern.is_empty() {
        return 0;
    }
    value
        .windows(pattern.len())
        .enumerate()
        .filter(|&(at, window)| {
            window.eq_ignore_ascii_case(pattern)
                && at
                    .checked_sub(1)
                    .and_then(|before| value.get(before))
                    .is_none_or(|&byte| !(byte.is_ascii_alphanumeric() || byte == b'_'))
        })
        .count()
}

/// The `filename*` value starting at `at`, decoded, and the offset after it:
/// RFC 8187's `ext-value` in the one form .NET writes, `UTF-8''` (the charset
/// in any case, no language tag) and percent-encoded `attr-char`s. `None`
/// for anything else, for an empty name (Werkzeug reads `UTF-8''` as the
/// name, busboy drops the part, PHP reads `filename`, and no client writes
/// one), and for a name that does not decode to UTF-8 or holds a control
/// character, which readers would drop or stop at.
///
/// PHP's `php_ap_getword` takes the two `'` for an empty quoted string, so it
/// reads the parameter whole and skips it, as it skips any key but `name`
/// and `filename`; an `attr-char` is never a quote or a `;`.
fn ext_filename(value: &[u8], at: usize) -> Option<(Cow<'_, str>, usize)> {
    const PREFIX: &[u8] = b"utf-8''";
    let start = at.checked_add(PREFIX.len())?;
    if !value.get(at..start)?.eq_ignore_ascii_case(PREFIX) {
        return None;
    }
    let mut end = start;
    let mut decoded: Option<Vec<u8>> = None;
    loop {
        match value.get(end).copied() {
            Some(b'%') => {
                let high = value.get(end.saturating_add(1)).copied().and_then(hex_digit)?;
                let low = value.get(end.saturating_add(2)).copied().and_then(hex_digit)?;
                decoded
                    .get_or_insert_with(|| value.get(start..end).unwrap_or_default().to_vec())
                    .push((high << 4) | low);
                end = end.saturating_add(3);
            }
            Some(byte) if is_tchar(byte) && !matches!(byte, b'*' | b'\'' | b'%') => {
                if let Some(decoded) = decoded.as_mut() {
                    decoded.push(byte);
                }
                end = end.saturating_add(1);
            }
            _ => break,
        }
    }
    let name = match decoded {
        Some(bytes) => Cow::Owned(String::from_utf8(bytes).ok()?),
        None => Cow::Borrowed(std::str::from_utf8(value.get(start..end)?).ok()?),
    };
    (!name.is_empty() && !name.chars().any(char::is_control)).then_some((name, end))
}

/// The value of one hexadecimal digit.
fn hex_digit(byte: u8) -> Option<u8> {
    char::from(byte).to_digit(16).and_then(|digit| u8::try_from(digit).ok())
}

/// First offset of `needle` in `hay`.
fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    hay.windows(needle.len()).position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;

    fn envelope(boundary: &str, body: &str) -> String {
        body.replace("--B", &format!("--{boundary}"))
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
        items.iter().map(|(n, v)| ((*n).to_owned(), (*v).to_owned())).collect()
    }

    /// The strict error a body shows, without its offset.
    fn strict(mp: &MultipartWindow) -> Option<StrictError> {
        mp.strict.map(|(error, _)| error)
    }

    #[test]
    fn a_well_formed_upload_yields_its_file_and_field_names() {
        let body = "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"report.pdf\"\r\n\
                    Content-Type: application/pdf\r\n\r\n%PDF-1.4 hello\r\n\
                    --b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhi\r\n--b--\r\n";
        let mp = parse(body.as_bytes(), "b", None);
        assert_eq!(strict(&mp), None);
        assert!(!mp.partless, "a complete envelope has parts");
        assert_eq!(mp.files, strings(&["report.pdf"]));
        assert_eq!(mp.files_names, strings(&["file"]), "only file parts are keys");
        assert_eq!(
            mp.part_headers,
            strings(&[
                "Content-Disposition: form-data; name=\"file\"; filename=\"report.pdf\"",
                "Content-Type: application/pdf",
                "Content-Disposition: form-data; name=\"note\"",
            ])
        );
        assert_eq!(mp.args, pairs(&[("note", "hi")]));
        assert_eq!(
            mp.body, "file\nreport.pdf\nnote\nhi",
            "the file part's content is not a parameter; the ordinary field's is"
        );
    }

    /// A file part's bytes are not a parameter, and a form field's bytes are.
    ///
    /// The two halves are one test on purpose: excluding file content is only
    /// correct while the ordinary fields beside it stay covered, and a change
    /// that dropped both would look like a false-positive fix.
    #[test]
    fn only_a_file_parts_content_is_withheld_from_the_parameter_surface() {
        // Bytes that CRS-942440 (`[';]--`) and CRS-942120 (`||`) both read as
        // SQL, which is what a binary upload looks like to those rules.
        let sqlish = "a';-- b || c";
        let as_file = format!(
            "--b\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"q.pdf\"\r\n\r\n{sqlish}\r\n--b--\r\n"
        );
        assert_eq!(
            parse(as_file.as_bytes(), "b", None).body,
            "doc\nq.pdf",
            "a file part contributes its declared names and nothing else"
        );

        // The same bytes in a part with no `filename=` are an ordinary form
        // field, exactly as `ARGS_POST` would carry them upstream.
        let as_field = format!("--b\r\nContent-Disposition: form-data; name=\"doc\"\r\n\r\n{sqlish}\r\n--b--\r\n");
        assert_eq!(
            parse(as_field.as_bytes(), "b", None).body,
            format!("doc\n{sqlish}"),
            "a non-file part is a parameter and must stay visible"
        );

        // `filename=""` is what a browser sends, with no content, for a file
        // input the user never touched. Upstream v2 and v3 sort it as a file
        // part on the parameter's presence, but busboy, and formidable
        // without a part `Content-Type`, read it as a field: its content is
        // read as one, and the empty name still reaches `FILES`.
        let empty_name =
            format!("--b\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"\"\r\n\r\n{sqlish}\r\n--b--\r\n");
        let mp = parse(empty_name.as_bytes(), "b", None);
        assert_eq!(mp.body, format!("doc\n{sqlish}"));
        assert_eq!(mp.args, pairs(&[("doc", sqlish)]));
        assert_eq!(mp.files, strings(&[""]));

        // An unquoted token is a file name to PHP, and so here: the part is a
        // file, and its name reaches `FILES`.
        let unquoted =
            format!("--b\r\nContent-Disposition: form-data; name=\"doc\"; filename=q.pdf\r\n\r\n{sqlish}\r\n--b--\r\n");
        let mp = parse(unquoted.as_bytes(), "b", None);
        assert_eq!(mp.files, strings(&["q.pdf"]));
        assert!(!mp.body.contains(sqlish));

        // A `Content-Disposition` origins would read differently withholds
        // nothing: it is a strict error, which refuses the request, and the
        // rest of the body is read raw.
        let broken = format!(
            "--b\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"q.pdf\r\n\r\n{sqlish}\r\n--b--\r\n"
        );
        let mp = parse(broken.as_bytes(), "b", None);
        assert_eq!(strict(&mp), Some(StrictError::InvalidDisposition));
        assert!(
            mp.body.contains(sqlish),
            "an unreadable filename parameter must not withhold the payload"
        );
    }

    /// LF-only line endings are the corpus's own spelling and must parse.
    #[test]
    fn bare_lf_line_endings_parse() {
        let body = "--b\nContent-Disposition: form-data; name=\"f\"; filename=\"a.php\"\n\nx\n--b--\n";
        let mp = parse(body.as_bytes(), "b", None);
        assert_eq!(strict(&mp), None);
        assert_eq!(mp.files, strings(&["a.php"]));
        assert_eq!(mp.body, "f\na.php", "`x` is file content, not a parameter");
    }

    /// A semicolon inside a quoted parameter is part of the value, not a
    /// separator (CRS-920120 test 3).
    #[test]
    fn a_quoted_parameter_may_contain_a_semicolon() {
        let body = "--b\nContent-Disposition: form-data; name=\"fi;le\"; filename=\"test\"\n\nx\n--b--\n";
        let mp = parse(body.as_bytes(), "b", None);
        assert_eq!(mp.files_names, strings(&["fi;le"]));
        assert_eq!(mp.files, strings(&["test"]));
    }

    /// A backslash is a literal byte, not an escape (CRS-920120 tests 40/41).
    #[test]
    fn a_backslash_in_a_quoted_parameter_is_literal() {
        let body = "--b\nContent-Disposition: form-data; name=\"cv.p\\d\\f\"; filename=\"1.j\\s\\p\"\n\nx\n--b--\n";
        let mp = parse(body.as_bytes(), "b", None);
        assert_eq!(mp.files, strings(&["1.j\\s\\p"]));
        assert_eq!(mp.files_names, strings(&["cv.p\\d\\f"]));
    }

    /// Empty parameter values are values, not absences (CRS-920120 test 39).
    #[test]
    fn empty_parameter_values_are_preserved() {
        let body = "--b\nContent-Disposition: form-data; name=\"\"; filename=\"\"\n\nx\n--b--\n";
        let mp = parse(body.as_bytes(), "b", None);
        assert_eq!(mp.files, strings(&[""]));
        assert_eq!(mp.files_names, strings(&[""]));
    }

    /// A part with no `filename` is an ordinary form field, not a file.
    #[test]
    fn a_part_without_a_filename_is_not_a_file() {
        let body = "--b\nContent-Disposition: form-data; name=\"note\"\n\nhi\n--b--\n";
        let mp = parse(body.as_bytes(), "b", None);
        assert_eq!(mp.files, strings(&[]));
        assert_eq!(mp.files_names, strings(&[]));
        assert_eq!(mp.args, pairs(&[("note", "hi")]));
    }

    /// Two parts may legitimately carry the same file name.
    #[test]
    fn a_repeated_file_name_is_reported_once_per_part() {
        let body = "--b\nContent-Disposition: form-data; name=\"a\"; filename=\"x.php\"\n\n1\n\
                    --b\nContent-Disposition: form-data; name=\"b\"; filename=\"x.php\"\n\n2\n--b--\n";
        let mp = parse(body.as_bytes(), "b", None);
        assert_eq!(mp.files, strings(&["x.php", "x.php"]));
        assert_eq!(mp.files_names, strings(&["a", "b"]));
    }

    /// A parameter repeated inside one `Content-Disposition` is a strict
    /// error: PHP binds the last occurrence and other parsers the first, so
    /// `filename="a.txt"; filename="shell.php"` is a text file to one and a
    /// web shell to the other. The parts before it are kept.
    #[test]
    fn a_repeated_parameter_is_a_strict_error() {
        for repeated in [
            "name=\"a\"; filename=\"one.txt\"; filename=\"two.php\"",
            "name=\"a\"; name=\"z\"",
            "name=\"a\"; NAME=\"z\"",
            "name=\"a\"; filename=\"one.txt\"; Filename=two.php",
        ] {
            let body = format!(
                "--b\r\nContent-Disposition: form-data; name=\"first\"\r\n\r\n1\r\n\
                 --b\r\nContent-Disposition: form-data; {repeated}\r\n\r\nx\r\n--b--\r\n"
            );
            let mp = parse(body.as_bytes(), "b", None);
            assert_eq!(strict(&mp), Some(StrictError::InvalidDisposition), "{repeated}");
            assert_eq!(
                mp.args.first(),
                Some(&("first".to_owned(), "1".to_owned())),
                "{repeated}"
            );
        }
    }

    /// Two `Content-Disposition` headers in one part: PHP binds the first,
    /// other parsers the last. A strict error.
    #[test]
    fn a_second_content_disposition_is_a_strict_error() {
        let mp = parse(
            b"--b\r\nContent-Disposition: form-data; name=\"a\"; filename=\"one.txt\"\r\n\
              content-disposition: form-data; name=\"z\"; filename=\"two.php\"\r\n\r\nx\r\n--b--\r\n",
            "b",
            None,
        );
        assert_eq!(strict(&mp), Some(StrictError::InvalidPartHeader));
        assert_eq!(mp.files, strings(&[]));
        assert!(mp.args.iter().all(|(name, _)| name.is_empty()), "no part is read");
    }

    /// Header lines reach the rules byte for byte, including the control
    /// character CRS-922130 exists to find.
    #[test]
    fn header_lines_are_verbatim() {
        let body = "--b\r\n\x0eContent-Disposition: form-data; name=\"file\"; filename=\"1.php\"\r\n\
                    Content-Disposition: form-data; name=\"post\"\r\n\r\nx\r\n--b--";
        let mp = parse(body.as_bytes(), "b", None);
        assert_eq!(mp.part_headers.len(), 2);
        assert!(
            mp.part_headers.first().is_some_and(|line| line.starts_with('\u{0e}')),
            "the control byte survives: {:?}",
            mp.part_headers
        );
        // The mangled line is not a `Content-Disposition`, so the second one is.
        assert_eq!(mp.files, strings(&[]), "no part declares a parseable filename");
        assert_eq!(mp.files_names, strings(&[]));
    }

    /// A body that names a boundary it does not contain yields no part, and
    /// its bytes are the `REQUEST_BODY` text, not nothing: the caller must be
    /// able to tell it apart from an empty envelope.
    #[test]
    fn a_body_without_the_boundary_yields_no_part_and_is_shown_whole() {
        let mp = parse(b"<?php system($_GET['c']); ?>", "b", None);
        assert!(mp.partless);
        assert_eq!(mp.body, "<?php system($_GET['c']); ?>");
        assert_eq!(mp.args, pairs(&[]), "no part, no parameter");
        assert_eq!(strict(&mp), None, "under 64 KiB the caller decides");
    }

    /// Parts with no blank line contribute no members (CRS-922130 test 8),
    /// and an envelope made only of them yields no part.
    #[test]
    fn parts_without_a_header_terminator_yield_no_part() {
        let mp = parse(b"--b\ntest\n--b\nyet another test\n--b--\n", "b", None);
        assert!(mp.partless);
        assert_eq!(mp.part_headers, strings(&[]));
    }

    /// A missing closing delimiter does not discard the parts that did arrive
    /// — that is what the first window of a large upload is.
    #[test]
    fn a_missing_closing_delimiter_keeps_the_parts_it_read() {
        let body = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nhello";
        let mp = parse(body.as_bytes(), "b", None);
        assert!(!mp.partless);
        assert_eq!(strict(&mp), None);
        assert_eq!(mp.files, strings(&["a.txt"]));
    }

    /// A header block cut off mid-parameter must not produce a truncated file
    /// name: a negated rule would read the truncation as a violation.
    #[test]
    fn a_truncated_quoted_parameter_yields_no_file_name() {
        let body = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"repo";
        let mp = parse(body.as_bytes(), "b", None);
        assert!(mp.partless, "the header block never completed");
        assert_eq!(mp.files, strings(&[]), "no closing quote, no file name");
    }

    /// A preamble before the first delimiter line is not a part, and its text
    /// is still `REQUEST_BODY`.
    #[test]
    fn a_preamble_is_text_and_the_parts_after_it_parse() {
        let body = "…tail of a payload\r\n--b\r\nContent-Disposition: form-data; name=\"f\"; \
                    filename=\"second.txt\"\r\n\r\npayload\r\n--b--\r\n";
        let mp = parse(body.as_bytes(), "b", None);
        assert_eq!(mp.files, strings(&["second.txt"]));
        assert!(!mp.partless);
        assert!(mp.body.starts_with("…tail of a payload"), "{:?}", mp.body);
    }

    /// A line that starts with the delimiter is a delimiter line, the close,
    /// or a strict error. `--b` and a NUL is a delimiter to PHP, which compares
    /// C strings, and data to a byte reader, wherever the line stands: in the
    /// preamble, in a field, in a file, or at the close. Transport padding is
    /// refused as `ModSecurity` refuses it: PHP takes no padded line for a
    /// delimiter.
    #[test]
    fn a_line_starting_with_the_delimiter_is_a_delimiter_or_a_strict_error() {
        let field = "--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n";
        let file = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\n";
        let hidden = "Content-Disposition: form-data; name=\"bio\"\r\n\r\nevil\r\n--b--\r\n";
        let padded = " ".repeat(65);
        let sixty_four = " ".repeat(64);
        for body in [
            format!("--b\0\r\n{hidden}"),
            format!("{field}x\r\n--b\0\r\n{hidden}"),
            format!("{file}hello\r\n--b\0\r\n{hidden}"),
            format!("{field}x\r\n--bXtra\r\n--b--\r\n"),
            format!("{field}x\r\n--b x\r\n--b--\r\n"),
            format!("{field}x\r\n--b\r\r\n--b--\r\n"),
            format!("{field}x\r\n--b{padded}\r\n{hidden}"),
            format!("{field}x\r\n--b--X\r\n"),
            format!("{field}x\r\n--b--\0\r\n"),
            format!("{field}x\r\n--b---\r\n"),
            format!("{field}x\r\n--b \t\r\nContent-Disposition: form-data; name=\"g\"\r\n\r\ny\r\n--b--\r\n"),
            format!("{field}x\r\n--b{sixty_four}\nContent-Disposition: form-data; name=\"g\"\n\ny\n--b--\n"),
            format!("{field}x\r\n--b-- \t\r\n"),
            format!("{field}x\r\n--b  "),
        ] {
            let mp = parse(body.as_bytes(), "b", None);
            assert_eq!(strict(&mp), Some(StrictError::InvalidDelimiter), "{body:?}");
        }

        // A close at the end of the body, and a buffer that ends inside what
        // can still become a delimiter line, are not errors.
        for body in [
            format!("{field}x\r\n--b--"),
            format!("{field}x\r\n--b--\r"),
            format!("{field}x\r\n--b-"),
            format!("{field}x\r\n--b"),
            format!("{field}x\r\n--b\r"),
        ] {
            let mp = parse(body.as_bytes(), "b", None);
            assert_eq!(strict(&mp), None, "{body:?}");
            assert!(!mp.partless, "{body:?}");
        }
    }

    /// `--boundaryX` is not a delimiter line, and PHP may read one there: it
    /// is refused at its first byte, and the rest of the body is read raw.
    /// A line that starts with only part of the delimiter is payload.
    #[test]
    fn a_line_that_only_starts_with_the_delimiter_is_refused() {
        let body = "--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nx\r\n--bXtra\r\n--b--\r\n";
        let mp = parse(body.as_bytes(), "b", None);
        let at = body.find("--bX").and_then(|at| u64::try_from(at).ok());
        assert_eq!(mp.strict.map(|(_, offset)| offset), at);
        assert_eq!(strict(&mp), Some(StrictError::InvalidDelimiter));
        assert_eq!(mp.args, pairs(&[("f", "x"), ("", "\r\n--bXtra\r\n--b--\r\n")]));

        let body = "--bound\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n--bounXtra\r\n--bound--\r\n";
        let mp = parse(body.as_bytes(), "bound", None);
        assert_eq!(strict(&mp), None);
        assert_eq!(mp.args, pairs(&[("f", "--bounXtra")]));
        assert_eq!(mp.body, "f\n--bounXtra");
    }

    /// A delimiter that is not at the start of a line is no delimiter, and
    /// it is refused where it stands (R6-1): Django splits a part there. The
    /// value up to it is shown, and the rest is read raw.
    #[test]
    fn a_mid_line_boundary_is_refused() {
        let body = "--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nx--b\r\ny\r\n--b--\r\n";
        let mp = parse(body.as_bytes(), "b", None);
        assert_eq!(mp.strict, Some((StrictError::EmbeddedDelimiter, 50)));
        assert_eq!(mp.args, pairs(&[("f", "x--b"), ("", "\r\ny\r\n--b--\r\n")]));
    }

    /// RFC 2046 transport padding between the boundary and the line break is
    /// refused, as `ModSecurity` refuses it, and the rest is read raw.
    #[test]
    fn transport_padding_after_a_delimiter_is_refused() {
        let body = "--b  \r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nx\r\n--b--\r\n";
        let mp = parse(body.as_bytes(), "b", None);
        assert_eq!(mp.strict, Some((StrictError::InvalidDelimiter, 0)));
        assert_eq!(mp.files, strings(&[]));
        assert!(mp.body.contains("filename"), "read raw: {:?}", mp.body);
    }

    /// A boundary longer than RFC 2046 allows, or an empty one, delimits
    /// nothing: the body is read raw. [`boundary`] refuses such a header.
    #[test]
    fn an_unusable_boundary_reads_the_body_raw() {
        let long = "x".repeat(MAX_BOUNDARY_LEN + 1);
        let body = envelope(
            &long,
            "--B\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nx\r\n--B--\r\n",
        );
        for (boundary, body) in [(long.as_str(), body.as_str()), ("", "--\r\n\r\nx\r\n----\r\n")] {
            let mp = parse(body.as_bytes(), boundary, None);
            assert_eq!(mp.args, pairs(&[("", body)]), "{boundary:?}");
            assert_eq!(mp.files, strings(&[]), "{boundary:?}");
            assert!(mp.partless, "{boundary:?}");
        }
    }

    /// A boundary of exactly the RFC maximum still works.
    #[test]
    fn a_maximum_length_boundary_is_accepted() {
        let boundary = "x".repeat(MAX_BOUNDARY_LEN);
        let body = envelope(
            &boundary,
            "--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nx\r\n--B--\r\n",
        );
        let mp = parse(body.as_bytes(), &boundary, None);
        assert_eq!(strict(&mp), None);
        assert_eq!(mp.files, strings(&["a.txt"]));
    }

    /// Every part of a large form is read, up to 1 000 per request; past
    /// that the request is refused rather than cut short.
    #[test]
    fn the_part_count_is_bounded_by_a_refusal() {
        let form = |count: usize| {
            let mut body = String::new();
            for i in 0..count {
                let _ = write!(
                    body,
                    "--b\r\nContent-Disposition: form-data; name=\"f{i}\"; filename=\"f{i}.txt\"\r\n\r\nx\r\n"
                );
            }
            body.push_str("--b--\r\n");
            body
        };
        let mp = parse(form(1000).as_bytes(), "b", None);
        assert_eq!(mp.files.len(), 1000, "every part is read");
        assert_eq!(strict(&mp), None);
        let mp = parse(form(1001).as_bytes(), "b", None);
        assert_eq!(strict(&mp), Some(StrictError::Parts));
        assert_eq!(mp.files.len(), 1000);
    }

    /// A part header block past the byte ceiling is refused, and what was
    /// read of it is shown raw rather than dropped.
    #[test]
    fn an_over_long_part_header_block_is_refused() {
        // Lines under the per-line cap, adding up to more than the block's.
        let filler = format!("X-Pad: {}\r\n", "X".repeat(MAX_PART_HEADER_LINE_BYTES - 7)).repeat(3);
        let body = format!(
            "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n{filler}\r\nx\r\n--b--\r\n"
        );
        let mp = parse(body.as_bytes(), "b", None);
        assert_eq!(strict(&mp), Some(StrictError::PartHeaderBytes));
        assert_eq!(mp.files, strings(&[]));
        assert!(mp.body.contains("filename=\"a.txt\""), "the block is read raw");
    }

    /// So is a part with an unreasonable number of headers.
    #[test]
    fn an_over_long_part_header_list_is_refused() {
        let mut headers = String::new();
        for i in 0..=MAX_PART_HEADER_LINES {
            let _ = write!(headers, "X-{i}: v\r\n");
        }
        let body = format!(
            "--b\r\n{headers}Content-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nx\r\n--b--\r\n"
        );
        let mp = parse(body.as_bytes(), "b", None);
        assert_eq!(strict(&mp), Some(StrictError::PartHeaderLines));
        assert_eq!(mp.files, strings(&[]));
    }

    /// A nested `multipart/mixed` part is one part of the outer envelope; its
    /// inner boundary is payload and is not walked.
    #[test]
    fn a_nested_multipart_part_is_one_outer_part() {
        let body = "--outer\r\nContent-Disposition: form-data; name=\"f\"\r\n\
                    Content-Type: multipart/mixed; boundary=inner\r\n\r\n\
                    --inner\r\nContent-Disposition: attachment; filename=\"deep.php\"\r\n\r\nz\r\n\
                    --inner--\r\n--outer--\r\n";
        let mp = parse(body.as_bytes(), "outer", None);
        assert_eq!(mp.args.len(), 1);
        assert_eq!(
            mp.files,
            strings(&[]),
            "the inner part's file name is not an outer FILES member"
        );
        assert!(mp.body.contains("deep.php"), "but its bytes are still body");
    }

    /// An empty body is an envelope that never started.
    #[test]
    fn an_empty_body_yields_no_part() {
        let mp = parse(b"", "b", None);
        assert!(mp.partless);
        assert_eq!(mp.body, "");
    }

    /// A body that is only the closing delimiter is well formed and empty.
    #[test]
    fn a_closing_delimiter_alone_is_well_formed() {
        let mp = parse(b"--b--\r\n", "b", None);
        assert!(!mp.partless);
        assert_eq!(strict(&mp), None);
        assert_eq!(mp.body, "");
    }

    /// Invalid UTF-8 in a part must not panic and must not be dropped.
    #[test]
    fn invalid_utf8_is_replaced_not_rejected() {
        let mut body = b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\xff.txt\"\r\n\r\n".to_vec();
        body.extend_from_slice(&[0x89, 0x50, 0x4e, 0x47, 0xff, 0xfe]);
        body.extend_from_slice(b"\r\n--b--\r\n");
        let mp = parse(&body, "b", None);
        // The invalid byte becomes U+FFFD; everything around it is preserved,
        // so the file name is still recognisable rather than dropped.
        assert_eq!(mp.files, strings(&["a\u{fffd}.txt"]));
        assert_ne!(mp.body, "");
    }

    /// A `Content-Disposition` with no parameters at all is still a part, and
    /// its payload reaches `REQUEST_BODY` without a name.
    #[test]
    fn a_bare_content_disposition_yields_no_parameters() {
        let mp = parse(
            b"--b\r\nContent-Disposition: form-data\r\n\r\nx\r\n--b--\r\n",
            "b",
            None,
        );
        assert_eq!(mp.files, strings(&[]));
        assert_eq!(mp.files_names, strings(&[]));
        assert_eq!(mp.args, pairs(&[]));
        assert_eq!(mp.body, "x");
    }

    /// An unquoted token value is read as PHP reads it: `filename=a.php` makes
    /// a file part called `a.php`, and `name=f` a field called `f`.
    #[test]
    fn an_unquoted_token_value_is_read_as_php_reads_it() {
        let mp = parse(
            b"--b\r\nContent-Disposition: form-data; name=f; filename=a.php\r\n\r\nx\r\n\
              --b\r\nContent-Disposition: form-data; name=bio\r\n\r\nhello\r\n--b--\r\n",
            "b",
            None,
        );
        assert_eq!(strict(&mp), None);
        assert_eq!(mp.files, strings(&["a.php"]));
        assert_eq!(mp.files_names, strings(&["f"]));
        assert_eq!(mp.args, pairs(&[("bio", "hello")]));
    }

    /// `filename` must not be confused with `name`.
    #[test]
    fn filename_is_not_a_suffix_match_on_name() {
        let mp = parse(
            b"--b\r\nContent-Disposition: form-data; filename=\"a.php\"; name=\"f\"\r\n\r\nx\r\n--b--\r\n",
            "b",
            None,
        );
        assert_eq!(mp.files, strings(&["a.php"]));
        assert_eq!(mp.files_names, strings(&["f"]));
    }

    /// A part header block with no headers at all.
    #[test]
    fn a_headerless_part_is_payload_only() {
        let mp = parse(b"--b\r\n\r\njust payload\r\n--b--\r\n", "b", None);
        assert_eq!(mp.part_headers, strings(&[]));
        assert_eq!(mp.body, "just payload");
    }

    /// Nothing panics, for any input at all.
    #[test]
    fn arbitrary_bytes_never_panic() {
        let seeds: [&[u8]; 12] = [
            b"--b",
            b"--b-",
            b"--b--",
            b"\n--b\n",
            b"--b\r",
            b"--b\r\n",
            b"--b\r\nContent-Disposition:",
            b"--b\r\nContent-Disposition: form-data; name=\"",
            b"--b\r\n\r\n",
            b"\r\n\r\n--b--",
            b"--b\r\nContent-Disposition: form-data; name=;;;=\"\"\r\n\r\nx\r\n--b--",
            b"--b\r\n:\r\n\r\n\r\n--b--",
        ];
        for seed in seeds {
            let _ = parse(seed, "b", None);
        }
        // Every prefix of a realistic envelope, which is what a window boundary
        // produces.
        let full = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\
                    Content-Type: text/plain\r\n\r\npayload\r\n--b--\r\n";
        for end in 0..=full.len() {
            let _ = parse(full.get(..end).unwrap_or_default().as_bytes(), "b", None);
        }
    }

    // ── The `Content-Type` boundary ──────────────────────────────────────────

    /// The parameter named `boundary` is selected by the RFC 9110 grammar:
    /// token or quoted-string, a `;` inside quotes is data, names and the media
    /// type are case-insensitive, whitespace around `=` is tolerated.
    #[test]
    fn the_boundary_is_the_parameter_named_boundary() {
        for (content_type, want) in [
            ("multipart/form-data; boundary=REAL", "REAL"),
            ("multipart/form-data;boundary=REAL", "REAL"),
            ("multipart/form-data; boundary=\"REAL\"", "REAL"),
            ("Multipart/Form-Data; BOUNDARY=REAL", "REAL"),
            ("  multipart/mixed ;  boundary=REAL", "REAL"),
            ("multipart/form-data; boundary=REAL;", "REAL"),
            ("multipart/form-data; charset=utf-8; boundary=REAL", "REAL"),
            ("multipart/form-data; boundary=REAL; charset=utf-8", "REAL"),
            // Whitespace after a closing quote is outside the value for every
            // reader; inside the quotes it is part of it for every reader.
            ("multipart/form-data; boundary=\"REAL\" ; charset=utf-8", "REAL"),
            ("multipart/form-data; boundary=\"quoted value\"", "quoted value"),
            // `;` inside quotes is data: a quoted value before the boundary
            // does not end the parameter list.
            ("multipart/form-data; charset=\"utf-8;x\"; boundary=AaB03x", "AaB03x"),
            ("multipart/form-data; boundary=\"simple boundary\"", "simple boundary"),
            // Browser boundaries carry the word itself, where no substring
            // reader stops.
            (
                "multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW",
                "----WebKitFormBoundary7MA4YWxkTrZu0gW",
            ),
            (
                "multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW; charset=UTF-8",
                "----WebKitFormBoundary7MA4YWxkTrZu0gW",
            ),
            (
                "multipart/form-data; boundary=----geckoformboundary3c8b1f0e9d2a4b6c",
                "----geckoformboundary3c8b1f0e9d2a4b6c",
            ),
        ] {
            assert_eq!(boundary(content_type), Boundary::Declared(want), "{content_type}");
        }
        let at_limit = format!("multipart/form-data; boundary={}", "x".repeat(MAX_BOUNDARY_LEN));
        assert!(matches!(boundary(&at_limit), Boundary::Declared(_)));
    }

    /// A body that does not claim to be multipart is not an envelope, whatever
    /// its parameters say.
    #[test]
    fn a_non_multipart_type_is_not_an_envelope() {
        for content_type in [
            "",
            "application/json",
            "text/plain; boundary=REAL",
            "application/x-www-form-urlencoded",
            "multipart",
            "xmultipart/form-data; boundary=REAL",
        ] {
            assert_eq!(boundary(content_type), Boundary::NotMultipart, "{content_type}");
        }
    }

    /// The audit's boundary confusions, and the reverse readings of the same
    /// headers by substring parsers, are refused rather than guessed.
    #[test]
    fn a_boundary_two_parsers_read_differently_is_a_strict_error() {
        for (content_type, want) in [
            // The ENG-03 headers.
            (
                "multipart/form-data; charset=\"boundary=zz\"; boundary=REAL",
                StrictError::AmbiguousBoundary,
            ),
            (
                "multipart/form-data; type=\"boundary=zz\"; boundary=REAL",
                StrictError::AmbiguousBoundary,
            ),
            (
                "multipart/form-data; boundary=zz; boundary=REAL",
                StrictError::DuplicateBoundary,
            ),
            (
                "multipart/form-data; boundary=zz; Boundary=REAL",
                StrictError::DuplicateBoundary,
            ),
            (
                "multipart/form-data; boundary=zz; boundary =REAL",
                StrictError::DuplicateBoundary,
            ),
            (
                "multipart/form-data; boundary; boundary=REAL",
                StrictError::DuplicateBoundary,
            ),
            // First-substring readers (PHP, the old CRS reading).
            (
                "multipart/form-data; xboundary=zz; boundary=REAL",
                StrictError::AmbiguousBoundary,
            ),
            (
                "multipart/form-data; charset=\"boundary\"; boundary=REAL",
                StrictError::AmbiguousBoundary,
            ),
            // Last-substring readers (`.*boundary="?([^";,]+)`).
            (
                "multipart/form-data; boundary=REAL; charset=\"boundary=zz\"",
                StrictError::AmbiguousBoundary,
            ),
            (
                "multipart/form-data; boundary=\"x boundary=zz\"",
                StrictError::AmbiguousBoundary,
            ),
            // PHP's case-sensitive pass prefers a later lowercase `boundary`
            // to a declared `Boundary`, and reads from the next `=`.
            (
                "multipart/form-data; Boundary=XboundaryY; charset=REAL",
                StrictError::AmbiguousBoundary,
            ),
            // A quoted value hides the only `boundary=` from the grammar, not
            // from a substring reader.
            (
                "multipart/form-data; charset=\"x; boundary=REAL\"",
                StrictError::MissingBoundary,
            ),
            (
                "multipart/form-data; charset=\"utf-8; boundary=REAL",
                StrictError::MissingBoundary,
            ),
        ] {
            assert_eq!(boundary(content_type), Boundary::Strict(want), "{content_type}");
        }
    }

    /// No boundary, or one no conforming client sends, is a strict error.
    #[test]
    fn a_missing_or_invalid_boundary_is_a_strict_error() {
        for content_type in [
            "multipart/form-data",
            "multipart/form-data;",
            "multipart/form-data; charset=utf-8",
            "multipart/form-data; boundaries=REAL",
        ] {
            assert_eq!(
                boundary(content_type),
                Boundary::Strict(StrictError::MissingBoundary),
                "{content_type}"
            );
        }
        let too_long = format!("multipart/form-data; boundary={}", "x".repeat(MAX_BOUNDARY_LEN + 1));
        for content_type in [
            "multipart/form-data; boundary",
            "multipart/form-data; boundary=",
            "multipart/form-data; boundary=\"\"",
            "multipart/form-data; boundary=\"REAL",
            // PHP stops at the escaped quote; the grammar does not.
            "multipart/form-data; boundary=\"RE\\\"AL\"",
            "multipart/form-data; boundary=\"REAL\"x",
            // PHP and regex readers stop at `"` and `,` in an unquoted value.
            "multipart/form-data; boundary=zz\"",
            "multipart/form-data; boundary=REAL,zz",
            // PHP and regex readers keep whitespace around `=` and after an
            // unquoted value; the grammar does not.
            "multipart/form-data; boundary= REAL",
            "multipart/form-data; boundary =REAL",
            "multipart/form-data; boundary = REAL",
            "multipart/form-data; boundary=REAL ; charset=utf-8",
            "multipart/form-data; boundary=REAL\t;charset=utf-8",
            "multipart/form-data; boundary=REAL ",
            "multipart/form-data; boundary=RE AL",
            "multipart/form-data; boundary= \"REAL\"",
            // Token readers stop at the first byte that is not a `tchar`.
            "multipart/form-data; boundary=a/b",
            "multipart/form-data; boundary=a=b",
            "multipart/form-data; boundary=a:b",
            "multipart/form-data; boundary=a(b)",
            // Regex readers such as Rack's stop at `;` and `,` inside quotes
            // as well.
            "multipart/form-data; boundary=\"a;b\"",
            "multipart/form-data; boundary=\"AaB03x;type=part\"",
            "multipart/form-data; boundary=\"REAL;\"",
            "multipart/form-data; boundary=\"a,b\"",
            "multipart/form-data; boundary=\",REAL\"",
            too_long.as_str(),
        ] {
            assert_eq!(
                boundary(content_type),
                Boundary::Strict(StrictError::InvalidBoundary),
                "{content_type}"
            );
        }
    }

    /// Every label is distinct, so a block detail names its reason.
    #[test]
    fn strict_error_labels_are_distinct() {
        let labels = [
            StrictError::MissingBoundary,
            StrictError::DuplicateBoundary,
            StrictError::AmbiguousBoundary,
            StrictError::InvalidBoundary,
            StrictError::NoParts,
            StrictError::DelimiterAfterClose,
            StrictError::InvalidDelimiter,
            StrictError::InvalidPartHeader,
            StrictError::InvalidDisposition,
            StrictError::EmbeddedDelimiter,
            StrictError::PartHeaderLineBytes,
            StrictError::Parts,
            StrictError::PartHeaderBytes,
            StrictError::PartHeaderLines,
            StrictError::WindowDesync,
            StrictError::PartCharset,
        ]
        .map(StrictError::label);
        for (i, label) in labels.iter().enumerate() {
            assert!(!labels.iter().skip(i + 1).any(|other| other == label), "{label}");
        }
    }

    /// A line starting with the delimiter after the close is reported, whatever
    /// follows it, and so is the delimiter anywhere else in the epilogue; the
    /// parts before the close are still read.
    #[test]
    fn a_delimiter_line_after_the_close_is_reported() {
        let part = "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n";
        for (epilogue, want) in [
            // PHP parses this part; RFC 2046 says it is not one.
            (
                "--b\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\nevil\r\n--b--\r\n",
                true,
            ),
            (
                "\r\n\r\n--b\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\nevil\r\n",
                true,
            ),
            ("--b\nContent-Disposition: form-data; name=\"x\"\n\nevil\n", true),
            ("--b  \r\n", true),
            ("--b--\r\n", true),
            ("--bX\r\n", true),
            ("--b\0\r\n", true),
            ("--b", true),
        ] {
            let body = format!("{part}--b--\r\n{epilogue}");
            let mp = parse(body.as_bytes(), "b", None);
            let want = want.then_some(StrictError::DelimiterAfterClose);
            assert_eq!(strict(&mp), want, "{epilogue:?}");
            let (first, rest) = mp.args.split_first().unwrap_or_else(|| panic!("{epilogue:?}"));
            assert_eq!(first, &("a".to_owned(), "1".to_owned()), "{epilogue:?}");
            assert!(
                rest.iter().all(|(name, _)| name.is_empty()),
                "after a refusal the body is read raw: {epilogue:?}"
            );
        }
        // The delimiter inside a line of the epilogue is refused too; an
        // epilogue without it is ignored, as RFC 2046 says. On the close's own
        // line only padding may follow it.
        for (epilogue, want) in [
            ("x--b\r\n", Some(StrictError::EmbeddedDelimiter)),
            (" --b\r\n", Some(StrictError::EmbeddedDelimiter)),
            ("", None),
            ("\r\n", None),
            ("trailing words\r\n", None),
            ("-b\r\n", None),
            ("--c -b\r\n", None),
        ] {
            let body = format!("{part}--b--\r\n{epilogue}");
            assert_eq!(strict(&parse(body.as_bytes(), "b", None)), want, "{epilogue:?}");
        }
        assert_eq!(
            strict(&parse(format!("{part}--b----b\r\n").as_bytes(), "b", None)),
            Some(StrictError::InvalidDelimiter)
        );
        // Without a close there is no epilogue.
        for body in [
            format!("{part}--b\r\nContent-Disposition: form-data; name=\"c\"\r\n\r\n2\r\n"),
            format!("{part}--b--"),
        ] {
            assert_eq!(strict(&parse(body.as_bytes(), "b", None)), None, "{body:?}");
        }
    }

    /// The `Content-Disposition` grammar every common origin parser reads the
    /// same way yields what PHP's `rfc1867.c` yields; the result is checked
    /// against PHP 8.4's reading of each value.
    #[test]
    fn a_canonical_content_disposition_is_read_as_php_reads_it() {
        type Read<'a> = (Option<&'a str>, Option<&'a str>);
        let cases: [(&str, Read<'_>); 15] = [
            ("form-data", (None, None)),
            ("form-data; name=\"a\"", (Some("a"), None)),
            ("form-data; name=\"a\"; filename=\"b.txt\"", (Some("a"), Some("b.txt"))),
            ("form-data;name=\"a\";filename=\"b.txt\"", (Some("a"), Some("b.txt"))),
            (
                "  form-data ;  name=\"a\" ;\tfilename=\"b.txt\" ; ",
                (Some("a"), Some("b.txt")),
            ),
            ("form-data; NAME=\"a\"; FileName=\"b.txt\"", (Some("a"), Some("b.txt"))),
            (
                "form-data; name=\"fi;le\"; filename=\"ok.txt\"",
                (Some("fi;le"), Some("ok.txt")),
            ),
            (
                "form-data; name=\"f\"; filename=\"1.j\\s\\p\"",
                (Some("f"), Some("1.j\\s\\p")),
            ),
            (
                "form-data; name=\"cv\"; filename=\"John's CV.pdf\"",
                (Some("cv"), Some("John's CV.pdf")),
            ),
            ("form-data; name=\"doc\"; filename=\"\"", (Some("doc"), Some(""))),
            (
                "form-data; name=doc; filename=shell.php",
                (Some("doc"), Some("shell.php")),
            ),
            ("form-data; filename=\"a.txt\"", (None, Some("a.txt"))),
            ("attachment; filename=\"report.xml\"", (None, Some("report.xml"))),
            (
                "form-data; name=\"a\"; size=123; creation-date=\"Wed, 12 Feb 1997 16:29:51 -0500\"",
                (Some("a"), None),
            ),
            ("form-data; name=\"\u{6587}\u{4ef6}\"", (Some("\u{6587}\u{4ef6}"), None)),
        ];
        for (value, (name, filename)) in cases {
            let line = format!("Content-Disposition: {value}");
            let read = disposition_params(line.as_bytes()).map(|read| (read.name, read.filename));
            assert_eq!(
                read,
                Ok((name.map(str::as_bytes), filename.map(str::as_bytes))),
                "{value}"
            );
        }
    }

    /// Every `Content-Disposition` that PHP and an RFC 6266 reader could take
    /// differently is refused: the review's D1-D3 and D6, and their kin.
    #[test]
    fn a_content_disposition_origins_read_differently_is_a_strict_error() {
        for value in [
            // D1: PHP keeps the last `filename`, others the first.
            "form-data; name=\"doc\"; filename=\"a.txt\"; filename=\"shell.php\"",
            "form-data; name=\"a\"; name=\"b\"",
            // D2: PHP quotes with `'`, so `filename=` is inside `x`'s value.
            "form-data; name=\"bio\"; x='; filename=\"a.txt\"'",
            "form-data; name=\"doc\"; filename='shell.php'",
            "form-data; name='doc'",
            // D3: `\"` is an escape to PHP and RFC readers.
            "form-data; name=\"bio\"; x=\"\\\"; filename=\"a.txt\"; y=\\\"\"",
            "form-data; name=\"a\\\"",
            "form-data; name=\"a\"; filename=\"dir\\\\\"",
            "form-data; name=\"a\"; filename=\"a\\\\b.php\"",
            // RFC 2231 continuations and `*` keys but the one `filename*`
            // form: PHP ignores them, others do not.
            "form-data; name*=UTF-8''bio",
            "form-data; name=\"doc\"; filename*0=\"shell\"; filename*1=\".php\"",
            "form-data; name=\"doc\"; filename=\"a.txt\"; filename*0*=UTF-8''shell.php",
            // PHP keeps the key as written, so `name ` is another parameter.
            "form-data; name =\"a\"",
            "form-data; name= \"a\"",
            "form-data; name = \"a\"",
            // PHP drops what follows a closing quote; others keep it.
            "form-data; name=\"a\"x",
            "form-data; name=\"a\" x",
            "form-data; name=\"a",
            // Unquoted values must be tokens.
            "form-data; name=",
            "form-data; name=a b",
            "form-data; name=a\"b\"",
            "form-data; name=a\\b",
            "form-data; filename=\u{e9}.php",
            // No disposition type, a bare parameter, an empty parameter.
            "name=\"bio\"",
            "",
            "form-data; filename",
            "form-data;; name=\"a\"",
            "form-data, name=\"a\"",
        ] {
            let line = format!("Content-Disposition: {value}");
            assert_eq!(
                disposition_params(line.as_bytes()),
                Err(StrictError::InvalidDisposition),
                "{value}"
            );
        }
    }

    /// .NET's `filename*=utf-8''<percent-encoded>` beside a `filename` is
    /// read and decoded, whatever the two names say; every other `filename*`
    /// is refused. D6 (`filename="a.txt"; filename*=UTF-8''shell.php`) is
    /// read as both names, for the file-name rules to judge.
    #[test]
    fn one_filename_star_form_is_read_beside_filename() {
        for (value, filename, star) in [
            (
                "form-data; name=file; filename=report.pdf; filename*=utf-8''report.pdf",
                "report.pdf",
                "report.pdf",
            ),
            (
                "form-data; name=file; filename=\"my report.pdf\"; filename*=utf-8''my%20report.pdf",
                "my report.pdf",
                "my report.pdf",
            ),
            (
                "form-data; name=file; filename=\"=?utf-8?B?w6l0w6kucGRm?=\"; filename*=utf-8''%C3%A9t%C3%A9.pdf",
                "=?utf-8?B?w6l0w6kucGRm?=",
                "\u{e9}t\u{e9}.pdf",
            ),
            (
                "form-data; name=\"doc\"; filename=\"a.txt\"; filename*=UTF-8''shell.php",
                "a.txt",
                "shell.php",
            ),
            (
                "form-data; name=file; filename*=UTF-8''sh%65ll.php ; filename=a.txt",
                "a.txt",
                "shell.php",
            ),
        ] {
            let line = format!("Content-Disposition: {value}");
            let read = disposition_params(line.as_bytes());
            let want = Disposition {
                name: Some(if value.contains("\"doc\"") { b"doc" } else { b"file" }),
                filename: Some(filename.as_bytes()),
                filename_star: Some(Cow::Borrowed(star)),
            };
            assert_eq!(read, Ok(want), "{value}");
        }
        for value in [
            // No `filename` beside it.
            "form-data; name=\"file\"; filename*=UTF-8''%C3%A9t%C3%A9.pdf",
            // Twice.
            "form-data; name=file; filename=a; filename*=UTF-8''a; filename*=UTF-8''b.php",
            "form-data; name=file; filename=a; filename*=UTF-8''a; FILENAME*=UTF-8''b.php",
            // Another charset, a language tag, quoted, or not RFC 8187 at all.
            "form-data; name=file; filename=a; filename*=iso-8859-1''a",
            "form-data; name=file; filename=a; filename*=UTF-8'en'a",
            "form-data; name=file; filename=a; filename*=\"UTF-8''a\"",
            "form-data; name=file; filename=a; filename*=UTF-8'a",
            "form-data; name=file; filename=a; filename*=UTF8''a",
            "form-data; name=file; filename=a; filename*=a.php",
            "form-data; name=file; filename=a; filename*=",
            // Empty: Werkzeug reads `UTF-8''`, busboy drops the part, PHP
            // reads `filename`.
            "form-data; name=file; filename=a; filename*=Utf-8''",
            "form-data; name=file; filename=\"\"; filename*=UTF-8''",
            // Not an `attr-char`, or a broken percent-encoding.
            "form-data; name=file; filename=a; filename*=UTF-8''a'b",
            "form-data; name=file; filename=a; filename*=UTF-8''a*b",
            "form-data; name=file; filename=a; filename*=UTF-8''a b",
            "form-data; name=file; filename=a; filename*=UTF-8''a\"b\"",
            "form-data; name=file; filename=a; filename*=UTF-8''a%2",
            "form-data; name=file; filename=a; filename*=UTF-8''a%",
            "form-data; name=file; filename=a; filename*=UTF-8''a%zz",
            // Not UTF-8 once decoded, or a control character in it.
            "form-data; name=file; filename=a; filename*=UTF-8''shell.p%FFhp",
            "form-data; name=file; filename=a; filename*=UTF-8''shell.php%00.txt",
            "form-data; name=file; filename=a; filename*=UTF-8''a%0Ab",
            "form-data; name=file; filename=a; filename*=UTF-8''a%7F",
            "form-data; name=file; filename=a; filename*=UTF-8''a%C2%85",
            // Space around `=`.
            "form-data; name=file; filename=a; filename* =UTF-8''a",
            "form-data; name=file; filename=a; filename*= UTF-8''a",
        ] {
            let line = format!("Content-Disposition: {value}");
            assert_eq!(
                disposition_params(line.as_bytes()),
                Err(StrictError::InvalidDisposition),
                "{value}"
            );
        }
    }

    /// A pattern counts at the value's first byte or after a byte that is not
    /// an ASCII letter, digit or `_`, in any ASCII case: JavaScript's `\b`
    /// without the `u` flag, as formidable's and multiparty's regular
    /// expressions match it.
    #[test]
    fn parameter_patterns_count_at_word_boundaries() {
        for (value, pattern, count) in [
            ("filename=a", "filename=", 1),
            (" form-data; filename=a", "filename=", 1),
            ("; x-filename=a; filename=b", "filename=", 2),
            ("; X-FileName=a; FILENAME=b", "filename=", 2),
            ("; x=\"a; filename=b\"", "filename=", 1),
            ("; x=\"a\u{e9}filename=b\"", "filename=", 1),
            ("; x=\"a\tfilename=b\"", "filename=", 1),
            ("; x=\"a.filename=b\"", "filename=", 1),
            ("; x=\"a_filename=b\"", "filename=", 0),
            ("; x=\"a1filename=b\"", "filename=", 0),
            ("; x=\"afilename=b\"", "filename=", 0),
            ("; filename*=UTF-8''a", "filename=", 0),
            ("; filename =a", "filename=", 0),
            ("; name=\"filename\"", "filename=", 0),
            ("; filename=\"filename.txt\"", "filename=", 1),
            ("; filename*=UTF-8''a", "filename*=", 1),
            ("; x=\"filename*=UTF-8''a\"; FILENAME*=UTF-8''b", "filename*=", 2),
            ("; filename=a", "name=", 0),
            ("; name=a; filename=b", "name=", 1),
            ("; x-name=a; name=b", "name=", 2),
            ("; username=a", "name=", 0),
            ("; user_name=a", "name=", 0),
            ("; user-name=a", "name=", 1),
            ("; name=\"upload_filename\"", "name=", 1),
            ("", "name=", 0),
            ("name", "name=", 0),
        ] {
            assert_eq!(
                parameter_occurrences(value.as_bytes(), pattern.as_bytes()),
                count,
                "{pattern} in {value:?}"
            );
        }
        // A byte of 0x80 or above is a boundary, as in a non-`u` regex.
        assert_eq!(parameter_occurrences(b"; x=\"\x80filename=b\"", b"filename="), 1);
        assert_eq!(parameter_occurrences(b"\xfffilename=b", b"filename="), 1);
        assert_eq!(parameter_occurrences(b"filename=", b""), 0);
    }

    /// formidable's file-name expression ends a quoted value only at a quote
    /// followed by the end of the value or by `;` and whitespace. A closing
    /// quote that misses that anchor is refused when another `"` follows,
    /// which formidable would read on to; without one, formidable reads no
    /// name, and the value is accepted.
    #[test]
    fn a_quoted_file_name_formidable_reads_past_is_refused() {
        for (rest, past) in [
            ("", false),
            ("; x=\"y\"", false),
            (";\tx=\"y\"", false),
            ("; size=1", false),
            (";size=1", false),
            (" ", false),
            (";", false),
            (";x=\".php\"", true),
            (" ; x=\".php\"", true),
            ("\t; x=\".php\"", true),
            (";x=\"y\"; z=1", true),
            (" \"", true),
        ] {
            assert_eq!(read_past_closing_quote(rest.as_bytes(), 0), past, "{rest:?}");
        }
        for value in [
            "form-data; name=\"doc\"; filename=\"a.txt\";x=\".php\"",
            "form-data; name=\"doc\"; filename=\"a.txt\" ; x=\".php\"",
            "form-data; name=\"doc\"; filename=\"\";x=\".php\"",
            "form-data; name=\"doc\"; FILENAME=\"a.txt\";x=\".php\"",
            "form-data; filename=\"a.txt\";name=\"doc\"",
        ] {
            let line = format!("Content-Disposition: {value}");
            assert_eq!(
                disposition_params(line.as_bytes()),
                Err(StrictError::InvalidDisposition),
                "{value}"
            );
        }
        for (value, name, filename) in [
            (
                "form-data; name=\"doc\"; filename=\"a.txt\";size=1",
                Some("doc"),
                Some("a.txt"),
            ),
            (
                "form-data; name=\"doc\"; filename=\"a.txt\"; size=1",
                Some("doc"),
                Some("a.txt"),
            ),
            (
                "form-data; name=\"doc\"; filename=\"a.txt\" ",
                Some("doc"),
                Some("a.txt"),
            ),
            (
                "form-data; name=\"doc\"; filename=\"a.txt\"; x=\"y\"",
                Some("doc"),
                Some("a.txt"),
            ),
            ("form-data; name=\"doc\";filename=\"a.txt\"", Some("doc"), Some("a.txt")),
            ("form-data; name=\"doc\";x=\"y\"", Some("doc"), None),
            (
                "form-data; name=\"doc\"; filename=a.txt;x=\"y\"",
                Some("doc"),
                Some("a.txt"),
            ),
        ] {
            let line = format!("Content-Disposition: {value}");
            let read = disposition_params(line.as_bytes()).map(|read| (read.name, read.filename));
            assert_eq!(
                read,
                Ok((name.map(str::as_bytes), filename.map(str::as_bytes))),
                "{value}"
            );
        }
    }

    /// A `filename=`, `filename*=` or `name=` a regular-expression reader
    /// would match beyond the one parameter read for it is refused: a decoy
    /// key, a decoy inside another quoted value, before or after the real
    /// one. Names that only contain the words, and keys no reader binds,
    /// RFC 2183's among them, are accepted.
    #[test]
    fn a_decoy_parameter_is_refused() {
        for value in [
            "form-data; name=\"doc\"; x-filename=\"shell.php\"; filename=\"a.txt\"",
            "form-data; name=\"doc\"; x=\"a; filename=shell.php; b\"; filename=\"a.txt\"",
            "form-data; name=\"doc\"; X-FileName=\"shell.php\"; filename=\"a.txt\"",
            "form-data; name=\"x; filename=shell.php; \"",
            "form-data; name=\"d; filename=s.php\"; filename=\"a.txt\"",
            "form-data; name=\"doc\"; filename=\"a.txt\"; x=\"filename=s.php\"",
            "form-data; x-name=\"bio\"; name=\"safe\"",
            "form-data; name=\"doc\"; x=\"y; filename*=UTF-8''shell.php\"; filename=\"a.txt\"",
            "form-data; name=\"doc\"; filename=\"a.txt\"; x-filename*=UTF-8''shell.php",
            "form-data; name=\"a\u{e9}filename=s.php\"",
            "form-data; x-filename=\"shell.php\"",
            "form-data; name=\"a\"; x=\"name=b\"",
        ] {
            let line = format!("Content-Disposition: {value}");
            assert_eq!(
                disposition_params(line.as_bytes()),
                Err(StrictError::InvalidDisposition),
                "{value}"
            );
        }
        for (value, name, filename) in [
            ("form-data; name=\"filename\"", Some("filename"), None),
            ("form-data; name=\"upload_filename\"", Some("upload_filename"), None),
            (
                "form-data; name=\"doc\"; filename=\"filename.txt\"",
                Some("doc"),
                Some("filename.txt"),
            ),
            (
                "form-data; name=\"username\"; filename=\"my filename (1).txt\"",
                Some("username"),
                Some("my filename (1).txt"),
            ),
            ("form-data; name=\"a_filename=b\"", Some("a_filename=b"), None),
            (
                "form-data; name=\"f\"; filename=\"a.txt\"; size=1234; \
                 creation-date=\"Wed, 12 Feb 1997 16:29:51 -0500\"; \
                 modification-date=\"Wed, 12 Feb 1997 16:29:51 -0500\"; \
                 read-date=\"Wed, 12 Feb 1997 16:29:51 -0500\"",
                Some("f"),
                Some("a.txt"),
            ),
            (
                "form-data; name=\"attachment\"; filename=\"\"",
                Some("attachment"),
                Some(""),
            ),
            ("form-data", None, None),
        ] {
            let line = format!("Content-Disposition: {value}");
            let read = disposition_params(line.as_bytes()).map(|read| (read.name, read.filename));
            assert_eq!(
                read,
                Ok((name.map(str::as_bytes), filename.map(str::as_bytes))),
                "{value}"
            );
        }
    }

    /// A part header block PHP reads differently is a strict error: a line
    /// folded onto the one before (D5), a line without `:` (also appended by
    /// PHP), a NUL (the end of a C string), and a `Content-Disposition` whose
    /// name is not spelt exactly. Ordinary companions of the disposition, and
    /// header names CRS-922130 exists to flag, are not.
    #[test]
    fn a_part_header_php_reads_differently_is_a_strict_error() {
        let part = |headers: &str| format!("--b\r\n{headers}\r\n\r\nx\r\n--b--\r\n");
        for headers in [
            "Content-Disposition: form-data; name=\"doc\"\r\n\t; filename=\"shell.php\"",
            "Content-Disposition: form-data; name=\"doc\"\r\n ; filename=\"shell.php\"",
            "Content-Disposition: form-data; name=\"doc\"\r\n\x0b; filename=\"shell.php\"",
            "Content-Disposition: form-data; name=\"doc\"\r\n; filename=\"shell.php\"",
            "Content-Disposition: form-data; name=\"doc\"\r\nX-Note: a\r\n\tb",
            "Content-Disposition: form-data; name=\"a\"\0; filename=\"x.php\"",
            "Content-Disposition: form-data; name=\"a\"\r\nContent-Type: text/plain\0x",
            "Content-Disposition : form-data; name=\"a\"; filename=\"x.php\"",
            "Content-Disposition\t: form-data; name=\"a\"",
            "Content-Disposition\x0b: form-data; name=\"a\"",
            "Content-Disposition: form-data; name=\"a\"\rfilename=\"x.php\"",
            "X-Note: a\rContent-Disposition: form-data; name=\"a\"; filename=\"x.php\"",
            " Content-Disposition: form-data; name=\"a\"",
        ] {
            let body = part(headers);
            assert_eq!(
                strict(&parse(body.as_bytes(), "b", None)),
                Some(StrictError::InvalidPartHeader),
                "{headers:?}"
            );
        }
        for headers in [
            "Content-Disposition: form-data; name=\"a\"",
            "content-disposition:form-data; name=\"a\"",
            "Content-Disposition: form-data; name=\"f\"; filename=\"a.pdf\"\r\nContent-Type: application/pdf",
            "Content-Type: text/plain\r\nContent-Disposition: form-data; name=\"a\"",
            "\x0eContent-Disposition: form-data; name=\"f\"; filename=\"1.php\"\r\n\
             Content-Disposition: form-data; name=\"post\"",
        ] {
            let body = part(headers);
            let mp = parse(body.as_bytes(), "b", None);
            assert_eq!(strict(&mp), None, "{headers:?}");
            assert!(!mp.partless, "{headers:?}");
        }
    }

    /// The parameter walk stays in bounds for any header at all.
    #[test]
    fn arbitrary_content_types_never_panic() {
        let full = "multipart/form-data; charset=\"utf-8;\\\"x\"; boundary = \"a;b\" ;x";
        for end in 0..=full.len() {
            let _ = boundary(full.get(..end).unwrap_or_default());
        }
        for content_type in [
            "multipart/;",
            "multipart/;;;;",
            "multipart/;=",
            "multipart/; =\"",
            "multipart/; boundary=\"\\",
            "multipart/; \u{e9}boundary=\u{e9}",
            "multipart/; boundary=\u{1f600}",
        ] {
            let _ = boundary(content_type);
        }
    }

    /// B61 I6: the one strict decision both the CRS phase and the charset
    /// floor take, per buffer: what fails, at which offset, and on a
    /// `log_only` host only once.
    #[test]
    fn the_strict_decision() {
        const PLAIN: &str = "multipart/form-data; boundary=b";
        let buffer = |len: u64, window: Option<u64>, log_only: bool| StrictBuffer { len, window, log_only };
        let refused = EnvelopeScan::Refused(StrictError::DuplicateBoundary);
        let read = |strict, partless| EnvelopeScan::Read { strict, partless };
        for log_only in [false, true] {
            // The header phase has no body and refuses no boundary error.
            assert_eq!(strict_refusal(PLAIN, refused, buffer(0, None, log_only)), None);
            // A boundary error fails the buffer that starts the body...
            for window in [None, Some(0)] {
                assert_eq!(
                    strict_refusal(PLAIN, refused, buffer(10, window, log_only)),
                    Some((StrictError::DuplicateBoundary, None))
                );
            }
            // ...and every later one on a blocking host only.
            assert_eq!(
                strict_refusal(PLAIN, refused, buffer(10, Some(61_440), log_only)),
                (!log_only).then_some((StrictError::DuplicateBoundary, None))
            );
            // A latched error fails the buffer that found it, at its offset,
            // whatever the host.
            for window in [None, Some(0), Some(61_440)] {
                assert_eq!(
                    strict_refusal(
                        PLAIN,
                        read(Some((StrictError::Parts, 70_000)), false),
                        buffer(10, window, log_only)
                    ),
                    Some((StrictError::Parts, Some(70_000)))
                );
            }
            // No part: only a buffer with bytes that starts the body, at its end.
            assert_eq!(
                strict_refusal(PLAIN, read(None, true), buffer(65_536, Some(0), log_only)),
                Some((StrictError::NoParts, Some(65_536)))
            );
            assert_eq!(
                strict_refusal(PLAIN, read(None, true), buffer(65_536, Some(61_440), log_only)),
                None
            );
            assert_eq!(strict_refusal(PLAIN, read(None, true), buffer(0, None, log_only)), None);
            assert_eq!(
                strict_refusal(PLAIN, read(None, false), buffer(10, Some(0), log_only)),
                None
            );
            // A refused request `charset`: in the header phase on a blocking
            // host only; a `log_only` one logs the scanner's refusal at
            // offset 0 with the first bytes.
            let utf7 = "multipart/form-data; boundary=b; charset=utf-7";
            assert_eq!(
                strict_refusal(utf7, read(None, false), buffer(0, None, log_only)),
                (!log_only).then_some((StrictError::PartCharset, Some(0)))
            );
            assert_eq!(
                strict_refusal(utf7, read(None, false), buffer(0, Some(0), log_only)),
                None
            );
            assert_eq!(
                strict_refusal(PLAIN, read(None, false), buffer(0, None, log_only)),
                None
            );
        }
    }

    /// B61 A2.6 N2: the gateway folds repeated `Content-Type` lines with
    /// `, `; a folded multipart type pins no boundary down.
    #[test]
    fn a_folded_content_type_is_a_strict_error() {
        assert_eq!(
            boundary("multipart/form-data; boundary=b, multipart/form-data; boundary=c"),
            Boundary::Strict(StrictError::DuplicateBoundary)
        );
        assert_eq!(
            boundary("multipart/form-data; boundary=b, text/plain; charset=utf-16"),
            Boundary::Strict(StrictError::InvalidBoundary)
        );
    }

    /// A later window read on its own drops `no_parts` and the request
    /// `charset` refusal at offset 0, which only the body's start shows.
    #[test]
    fn a_later_buffer_read_on_its_own_starts_nothing() {
        let utf7 = "multipart/form-data; boundary=b; charset=utf-7";
        let field = b"--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nx\r\n--b--\r\n";
        assert_eq!(
            parse_buffer(field, "b", utf7, true).strict,
            Some((StrictError::PartCharset, 0))
        );
        assert_eq!(parse_buffer(field, "b", utf7, false).strict, None);
        assert!(parse_buffer(b"hello world", "b", "multipart/form-data; boundary=b", true).partless);
    }
}
