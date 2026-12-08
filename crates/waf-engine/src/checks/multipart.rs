//! `multipart/form-data` envelope parsing (RFC 2046 §5.1, RFC 7578).
//!
//! Two jobs, and the second one is what keeps ordinary uploads out of the block
//! log: telling the rule set which parts are *files*, so their contents can be
//! kept out of the parameter surface ([`Multipart::payload_surface`]), and
//! backing three `ModSecurity` variables that cannot be approximated by any
//! other surface:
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
//! # The two failure modes are not the same failure
//!
//! [`parse`] is only reached once the `Content-Type` really did announce
//! `multipart/*` **and** name a boundary; "this is not a multipart body" is
//! answered by the caller before it gets here and is a *non-event*. What this
//! module reports through [`Multipart::malformed`] is the other thing: this is a
//! multipart envelope and it does not hold together — no delimiter line, a part
//! with no header terminator, a limit exceeded, or no closing delimiter. Those
//! two must not be conflated, because the caller draws opposite conclusions from
//! them: a non-multipart body is parsed as a body, while an envelope that
//! yielded nothing must still be shown to the `body` rules rather than silently
//! disappearing (see [`Multipart::yielded_nothing`]).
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
//! `Content-Disposition` whose `name` or `filename` PHP and RFC readers would
//! take differently are all [`StrictError`]s ([`Multipart::strict_error`]):
//! wherever PHP's `rfc1867.c` and this parser could disagree about which bytes
//! are a part, a field or a file, the request is refused rather than guessed.
//!
//! # Bounds
//!
//! Every input here is attacker-chosen, so nothing in this module allocates in
//! proportion to something the attacker controls without a ceiling, and nothing
//! can panic: all indexing goes through `get` / slicing that is proven in range
//! by the scan that produced the index.

use std::borrow::Cow;

use waf_common::metrics::{self, BudgetEvent};

// The resumable scanner. Test-only until the body phase reads it.
#[cfg(test)]
mod stream;

/// Longest `boundary=` value accepted, from RFC 2046 §5.1.1 (`1*70 bchars`).
///
/// A longer boundary is not merely unusual, it cannot be produced by a
/// conforming client, and accepting one costs a substring scan per line for a
/// needle no legitimate body contains.
const MAX_BOUNDARY_LEN: usize = 70;

/// Maximum number of parts extracted from one envelope.
///
/// Deliberately the same budget as [`waf_common::MAX_FORM_ARGS`]: a multipart
/// form is a form, every part is evaluated by every loaded rule exactly as an
/// `ARGS` member is, and the per-part cost does not shrink with the part. The
/// limit is a *precision* budget and not a parse limit — exceeding it stops the
/// part walk and marks the envelope malformed, which makes the remainder fall
/// back to whole-body inspection rather than vanish.
const MAX_PARTS: usize = 256;

/// Maximum size of one part's header block.
///
/// 8 KiB is the request-header ceiling nginx (`large_client_header_buffers`) and
/// Apache (`LimitRequestFieldSize`) ship by default; a *part* header block has
/// less to carry than a request's, so anything past it is not a header block.
/// Bounding it is what keeps the line split below proportional to a constant.
const MAX_PART_HEADER_BYTES: usize = 8 * 1024;

/// Maximum number of header lines in one part.
///
/// RFC 7578 parts carry `Content-Disposition` and at most a couple of
/// `Content-*` companions. 32 is an order of magnitude above any legitimate
/// use and bounds the per-part work independently of the byte ceiling above.
const MAX_PART_HEADER_LINES: usize = 32;

// ── Parsed shape ──────────────────────────────────────────────────────────────

/// One `multipart/*` part, as slices of the body it was parsed from.
///
/// Nothing is copied: every field borrows the inspection window, and the
/// conversion to `str` happens at the use site so a part of a binary upload
/// costs an allocation only if a rule actually reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Part<'a> {
    /// The part's header block, verbatim, without the blank line that ends it.
    headers: &'a [u8],
    /// The part's payload, verbatim, without the line break that introduces the
    /// next delimiter.
    payload: &'a [u8],
    /// `name="…"` of the part's `Content-Disposition`, if it declared one.
    name: Option<&'a [u8]>,
    /// `filename="…"` of the part's `Content-Disposition`.
    ///
    /// `Some` is what makes a part a *file* part upstream, which is why `FILES`
    /// and `FILES_NAMES` are both keyed off this and not off `name`.
    filename: Option<&'a [u8]>,
}

impl<'a> Part<'a> {
    /// The part's header lines, verbatim, one per header.
    ///
    /// Verbatim matters: CRS-922130 (`[^\x21-\x7E][\x21-\x39\x3B-\x7E]*:`) is
    /// looking for exactly the bytes a normaliser would remove, so the leading
    /// `\x0e` of `\x0eContent-Disposition:` has to survive to the matcher. Only
    /// the line terminator itself is dropped, and empty lines are skipped
    /// because `ModSecurity` creates no collection member for them.
    fn header_lines(&self) -> impl Iterator<Item = &'a [u8]> {
        self.headers
            .split(|&b| b == b'\n')
            .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
            .filter(|line| !line.is_empty())
            .take(MAX_PART_HEADER_LINES)
    }

    /// The quoted parameter values in the part's header block.
    ///
    /// These are the part's `name` and `filename` (and any other quoted
    /// parameter), and they are the only piece of the MIME envelope that
    /// upstream shows an `ARGS`-family rule — as collection members, never as
    /// part of the raw body. See [`Multipart::payload_surface`].
    fn quoted_values(&self) -> impl Iterator<Item = &'a [u8]> {
        self.headers
            .split(|&b| b == b'"')
            .enumerate()
            .filter_map(|(index, chunk)| (index % 2 == 1).then_some(chunk))
    }
}

/// A parsed `multipart/*` envelope.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Multipart<'a> {
    parts: Vec<Part<'a>>,
    malformed: bool,
    strict: Option<StrictError>,
}

impl<'a> Multipart<'a> {
    /// `true` when this *is* a multipart envelope but it does not hold together.
    ///
    /// Structural failures only — a missing delimiter line, a part with no
    /// header terminator, a limit exceeded, a missing closing delimiter. What
    /// an origin would read differently is not malformed but a
    /// [`Self::strict_error`].
    pub const fn malformed(&self) -> bool {
        self.malformed
    }

    /// The first strict error the walk met, which also ended it: an invalid
    /// delimiter line, a delimiter line after the close, or a part header block
    /// PHP would read differently. The parts read before it are kept.
    pub const fn strict_error(&self) -> Option<StrictError> {
        self.strict
    }

    /// How many parts were recognised.
    pub const fn part_count(&self) -> usize {
        self.parts.len()
    }

    /// `true` when the envelope is malformed **and** produced no parts at all.
    ///
    /// This is the case the caller must not treat as "the body was empty": a
    /// `Content-Type: multipart/form-data; boundary=x` carrying a body with no
    /// such boundary in it would otherwise hide every byte of that body from
    /// every `REQUEST_BODY` rule, which is a bypass, not a parse result.
    pub const fn yielded_nothing(&self) -> bool {
        self.malformed && self.parts.is_empty()
    }

    /// `FILES`: the `filename="…"` of every file part, in envelope order.
    pub fn files(&self) -> impl Iterator<Item = Cow<'a, str>> {
        self.parts.iter().filter_map(|part| part.filename.map(text))
    }

    /// `FILES_NAMES`: the form field name of every **file** part.
    ///
    /// A part that declares no `filename` is an ordinary form field and
    /// contributes nothing here — upstream `FILES_NAMES` is the key set of the
    /// `FILES` collection, not the key set of all parts. A file part that
    /// declares no `name` cannot be a key and is skipped.
    pub fn files_names(&self) -> impl Iterator<Item = Cow<'a, str>> {
        self.parts
            .iter()
            .filter(|part| part.filename.is_some())
            .filter_map(|part| part.name.map(text))
    }

    /// `MULTIPART_PART_HEADERS`: every part's header lines, one value per line.
    pub fn part_headers(&self) -> impl Iterator<Item = Cow<'a, str>> {
        self.parts.iter().flat_map(Part::header_lines).map(|line| text(line))
    }

    /// `ARGS_POST`: the `name="…"` and payload of every part that is **not** a
    /// file part, which is exactly what upstream's `MULTIPART` body processor
    /// puts in the parameter collection.
    ///
    /// `ModSecurity` v2 sorts parts into `MULTIPART_FILE` / `MULTIPART_FORMDATA`
    /// on the presence of `filename=` and `multipart_get_arguments()` walks the
    /// form-data half only; Coraza does the same. The file half is
    /// [`Self::files`] / [`Self::files_names`] and its *content* is nobody's
    /// parameter — see [`Self::payload_surface`] for the full argument and for
    /// the CRS test that pins it.
    ///
    /// A part with no `name=` cannot be a parameter and is skipped, matching
    /// upstream's requirement that a collection member have a key.
    pub fn form_args(&self) -> impl Iterator<Item = (Cow<'a, str>, Cow<'a, str>)> {
        self.parts
            .iter()
            .filter(|part| part.filename.is_none())
            .filter_map(|part| part.name.map(|name| (text(name), text(part.payload))))
    }

    /// What the `ARGS` / `REQUEST_BODY` rules see of this envelope: every
    /// part's quoted parameter values, plus the payload of every part that is
    /// **not a file part**, newline-separated.
    ///
    /// # The MIME envelope is absent
    ///
    /// Boundary lines and header *names* are deliberately left out. Handing
    /// them over is a false-positive generator: CRS-921120 hunts
    /// `\r\n…content-type:` as a response-splitting payload, which every
    /// ordinary file upload contains verbatim.
    ///
    /// # A file part's *content* is absent, and that is upstream's rule
    ///
    /// A part that declares `filename=` is a file, and no engine this rule set
    /// was written for lets a file's bytes reach an `ARGS`-family or
    /// `REQUEST_BODY` variable:
    ///
    /// * `ModSecurity` v2 sorts each part into `MULTIPART_FILE` or
    ///   `MULTIPART_FORMDATA` purely on whether `filename=` was present
    ///   (`apache2/msc_multipart.c`), and `multipart_get_arguments()` walks the
    ///   `MULTIPART_FORMDATA` parts only — there is no file branch. `REQUEST_BODY`
    ///   itself is never even generated for a multipart request.
    /// * `ModSecurity` v3 routes file parts to `FILES*` and only the remaining
    ///   parts to `ARGS_POST`. It *does* also expose the whole raw body as
    ///   `REQUEST_BODY`, which is the known false-positive defect
    ///   `owasp-modsecurity/ModSecurity#2146` — open since 2019 and reported
    ///   against exactly this symptom.
    /// * Coraza copies a file part to a temp file or to `io.Discard` and adds
    ///   only non-file parts to `ARGS_POST`; it sets no `REQUEST_BODY` at all.
    ///
    /// CRS states the same assumption in its own corpus rather than only in its
    /// engines: `tests/.../942540.yaml` test 6 uploads a `text/markdown` part
    /// whose content is `my name is 'foo'; and I work on CRS.` and asserts
    /// CRS-942540 must **not** fire. That pattern (`^(?:[^']*'…)[\s\x0b]*;`)
    /// matches those bytes exactly, so the test can only pass on an engine that
    /// keeps file content out of `ARGS`. It also rules out the tempting
    /// half-measure of scanning "text-like" uploads by `Content-Type`: the file
    /// CRS insists must go unscanned *is* text.
    ///
    /// The split is not a concession to false positives either. It mirrors how
    /// the origin parses the same envelope — PHP's `$_FILES` vs `$_POST`, and
    /// the equivalent split in Rails, Django, multer and Spring, all key off
    /// `filename=` too — so a payload moved into a file part is a payload the
    /// application will not evaluate as a parameter. What it *does* become is a
    /// stored file, which is the `FILES` rules' beat: CRS-933110, CRS-933111,
    /// CRS-932180, CRS-944140 and friends read the declared file name, and
    /// [`Self::files`] feeds them.
    ///
    /// A part whose `Content-Disposition` is malformed enough that no
    /// `filename=` can be read out of it is *not* a file part and keeps its
    /// payload here, which is the safe direction to be wrong in.
    pub fn payload_surface(&self) -> String {
        let mut out = String::new();
        let mut push = |bytes: &[u8]| {
            if bytes.is_empty() {
                return;
            }
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&text(bytes));
        };
        for part in &self.parts {
            for quoted in part.quoted_values() {
                push(quoted);
            }
            // `filename.is_some()` and not "a non-empty file name": `filename=""`
            // is what a browser sends for an untouched file input, upstream v2
            // and v3 both classify it as a file part, and it is the same test
            // `files()` and `files_names()` above already apply.
            if part.filename.is_none() {
                push(part.payload);
            }
        }
        out
    }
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
/// walks past every `ARGS` rule.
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
    /// A buffer known to start the request body yielded no part.
    NoParts,
    /// A delimiter line follows the closing delimiter.
    DelimiterAfterClose,
    /// A line that starts with the delimiter but is neither a delimiter line
    /// (transport padding, then the line break) nor the closing one. PHP
    /// compares the line as a C string, so `--boundary` and a NUL is a
    /// delimiter there.
    InvalidDelimiter,
    /// A part header line that is folded onto the one before it, has no `:`,
    /// or holds a NUL, or a second or misspelt `Content-Disposition`.
    InvalidPartHeader,
    /// A `Content-Disposition` whose `name` or `filename` PHP and RFC readers
    /// would take differently.
    InvalidDisposition,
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

// ── Parsing ───────────────────────────────────────────────────────────────────

/// Most transport padding accepted between a delimiter and its line break.
///
/// RFC 2046 allows linear whitespace there and sets no limit; no client sends
/// any. A bound keeps the line a resumable scanner has to hold short.
const MAX_TRANSPORT_PADDING: usize = 64;

/// What a line beginning with `--<boundary>` turned out to be.
enum BoundaryLine {
    /// A real delimiter; a part begins after this many further bytes
    /// (transport padding + the line break).
    Part(usize),
    /// The closing `--<boundary>--`, then transport padding and the line break
    /// or the end of the buffer.
    Close,
    /// Neither: `--<boundary>` followed by anything else. A strict error,
    /// because origins disagree on what it is.
    Invalid,
    /// The buffer ends inside what can still become a delimiter line — the
    /// inspection window cut the envelope here.
    Truncated,
}

/// Parse a `multipart/*` body into its parts.
///
/// `boundary` is the value [`boundary`] declared for the `Content-Type`,
/// already unquoted; the caller has established that the body claims to be
/// multipart, so the result always describes an envelope and never "this was
/// something else".
pub fn parse<'a>(body: &'a [u8], boundary: &str) -> Multipart<'a> {
    // A boundary no conforming client could have sent cannot delimit anything;
    // report the envelope as malformed rather than scanning for a needle that
    // is not a boundary.
    if boundary.is_empty() || boundary.len() > MAX_BOUNDARY_LEN {
        metrics::record_budget_event(BudgetEvent::MultipartBoundaryTooLong);
        return Multipart {
            parts: Vec::new(),
            malformed: true,
            strict: None,
        };
    }

    let mut delimiter = Vec::with_capacity(boundary.len().saturating_add(2));
    delimiter.extend_from_slice(b"--");
    delimiter.extend_from_slice(boundary.as_bytes());

    let mut parts: Vec<Part<'a>> = Vec::new();
    let mut malformed = false;
    let mut closed = false;
    let mut strict: Option<StrictError> = None;
    // Offset at which the currently open part's content begins, if one is open.
    let mut open: Option<usize> = None;
    let mut saw_delimiter = false;
    let mut line = Some(0usize);

    while let Some(start) = line {
        let Some(rest) = body.get(start..) else {
            break;
        };
        if rest.starts_with(&delimiter) {
            let after = start.saturating_add(delimiter.len());
            match classify(body.get(after..).unwrap_or_default()) {
                BoundaryLine::Part(skip) => {
                    saw_delimiter = true;
                    if let Some(content) = open.take()
                        && !close_part(body, content, start, &mut parts, &mut malformed, &mut strict)
                    {
                        malformed = true;
                        break;
                    }
                    open = Some(after.saturating_add(skip));
                }
                BoundaryLine::Close => {
                    saw_delimiter = true;
                    if let Some(content) = open.take() {
                        close_part(body, content, start, &mut parts, &mut malformed, &mut strict);
                    }
                    closed = true;
                    if strict.is_none() && delimiter_after_close(body, start, &delimiter) {
                        strict = Some(StrictError::DelimiterAfterClose);
                    }
                    break;
                }
                BoundaryLine::Truncated => {
                    saw_delimiter = true;
                    if let Some(content) = open.take() {
                        close_part(body, content, start, &mut parts, &mut malformed, &mut strict);
                    }
                    malformed = true;
                    break;
                }
                BoundaryLine::Invalid => {
                    strict = Some(StrictError::InvalidDelimiter);
                    break;
                }
            }
        }
        line = next_line(body, start);
    }

    // A part still open at the end of the buffer ran off the edge of the
    // inspection window (or of a body whose final delimiter never arrived).
    // It is still shown to the rules — a complete header block followed by a
    // truncated payload is exactly what a large upload looks like in the first
    // window — but the envelope is recorded as malformed. After a strict error
    // the walk is over, and the part it interrupted is not read.
    if let Some(content) = open.take()
        && strict.is_none()
    {
        close_part(body, content, body.len(), &mut parts, &mut malformed, &mut strict);
        malformed = true;
    }
    if !saw_delimiter || !closed {
        malformed = true;
    }

    Multipart {
        parts,
        malformed,
        strict,
    }
}

/// `true` when a line after the closing delimiter on the line starting at
/// `close` starts with the delimiter `--<boundary>`.
///
/// RFC 2046 makes what follows the close an epilogue to ignore, and [`parse`]
/// stops there. PHP does not: it skips lines until the next `--<boundary>`
/// line and parses the parts after it, so a part placed there would reach such
/// an origin uninspected. Every line that starts with the delimiter counts,
/// whatever follows it; no conforming client writes one in the epilogue.
fn delimiter_after_close(body: &[u8], close: usize, delimiter: &[u8]) -> bool {
    let mut line = next_line(body, close);
    while let Some(start) = line {
        if body.get(start..).is_some_and(|rest| rest.starts_with(delimiter)) {
            return true;
        }
        line = next_line(body, start);
    }
    false
}

/// Close the part whose content starts at `content` and ends at the delimiter
/// line starting at `delimiter_line`.
///
/// Returns `false` when the walk must stop: the part budget is spent, or the
/// part's header block is a strict error, which is recorded in `strict`.
fn close_part<'a>(
    body: &'a [u8],
    content: usize,
    delimiter_line: usize,
    parts: &mut Vec<Part<'a>>,
    malformed: &mut bool,
    strict: &mut Option<StrictError>,
) -> bool {
    if parts.len() >= MAX_PARTS {
        metrics::record_budget_event(BudgetEvent::MultipartPartsExceeded);
        return false;
    }
    let end = strip_trailing_eol(body, delimiter_line);
    let Some(raw) = body.get(content..end.max(content)) else {
        *malformed = true;
        return true;
    };
    match parse_part(raw) {
        Ok(Some(part)) => parts.push(part),
        Ok(None) => *malformed = true,
        Err(error) => {
            *strict = Some(error);
            return false;
        }
    }
    true
}

/// Decide what a `--<boundary>` occurrence at a line start actually is, given
/// the bytes that follow it.
///
/// `ModSecurity`'s rule: a delimiter is followed by transport padding and the
/// line break, the close by `--`, padding and the line break (or the end of
/// the body), and any other line that starts with the delimiter is invalid.
/// RFC 2046 forbids the delimiter inside a part, so no conforming client
/// writes one, and origins read it differently: PHP compares the line as a C
/// string, so a NUL right after the boundary makes it a delimiter there and
/// ordinary data here.
fn classify(rest: &[u8]) -> BoundaryLine {
    // The buffer ends inside the `--` of what may be the close.
    if rest == b"-" {
        return BoundaryLine::Truncated;
    }
    let (close, after) = rest.strip_prefix(b"--").map_or((false, rest), |after| (true, after));
    let padding = after
        .iter()
        .position(|&b| b != b' ' && b != b'\t')
        .unwrap_or(after.len());
    if padding > MAX_TRANSPORT_PADDING {
        return BoundaryLine::Invalid;
    }
    match (close, after.get(padding..)) {
        (false, Some([b'\r', b'\n', ..])) => BoundaryLine::Part(padding.saturating_add(2)),
        (false, Some([b'\n', ..])) => BoundaryLine::Part(padding.saturating_add(1)),
        (false, Some([] | [b'\r'])) => BoundaryLine::Truncated,
        (true, Some([] | [b'\r'] | [b'\r', b'\n', ..] | [b'\n', ..])) => BoundaryLine::Close,
        _ => BoundaryLine::Invalid,
    }
}

/// Start offset of the line after the one beginning at `start`, or `None` at the
/// end of the buffer.
fn next_line(body: &[u8], start: usize) -> Option<usize> {
    let rest = body.get(start..)?;
    let at = rest.iter().position(|&b| b == b'\n')?;
    let next = start.saturating_add(at).saturating_add(1);
    (next < body.len()).then_some(next)
}

/// `delimiter_line` minus the line break that introduces it, so a part's payload
/// does not absorb the CRLF that belongs to the boundary.
fn strip_trailing_eol(body: &[u8], delimiter_line: usize) -> usize {
    let without_lf = match delimiter_line.checked_sub(1) {
        Some(index) if body.get(index) == Some(&b'\n') => index,
        _ => return delimiter_line,
    };
    match without_lf.checked_sub(1) {
        Some(index) if body.get(index) == Some(&b'\r') => index,
        _ => without_lf,
    }
}

/// Split one part into its header block and payload.
///
/// `Ok(None)` means the part is malformed: no blank line separating headers
/// from payload, or a header block past one of the ceilings above. Nothing
/// partial is emitted — a half-read `Content-Disposition` must not produce a
/// half-read file name, because a rule such as CRS-920120 asserts a *property*
/// of that name and would read the truncation as a violation. An error is a
/// complete header block an origin would read differently; see
/// [`is_disposition`] and [`disposition_params`].
fn parse_part(raw: &[u8]) -> Result<Option<Part<'_>>, StrictError> {
    let Some((headers, payload)) = split_header_block(raw) else {
        return Ok(None);
    };
    if headers.len() > MAX_PART_HEADER_BYTES {
        // The part is dropped whole — name, filename and body never reach a
        // detector — so an attacker who can attach an oversized header block to
        // a part removes that part from inspection. The envelope is flagged
        // malformed, but that is one bit for four different causes; this says
        // which.
        metrics::record_budget_event(BudgetEvent::MultipartPartHeaderBytesExceeded);
        return Ok(None);
    }
    let mut lines = 0usize;
    let mut disposition: Option<&[u8]> = None;
    for line in headers.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        lines = lines.saturating_add(1);
        if lines > MAX_PART_HEADER_LINES {
            metrics::record_budget_event(BudgetEvent::MultipartPartHeaderLinesExceeded);
            return Ok(None);
        }
        if is_disposition(line)? && disposition.replace(line).is_some() {
            // PHP binds the first, other parsers the last.
            return Err(StrictError::InvalidPartHeader);
        }
    }
    let (name, filename) = match disposition {
        Some(line) => disposition_params(line)?,
        None => (None, None),
    };
    Ok(Some(Part {
        headers,
        payload,
        name,
        filename,
    }))
}

/// Split a part at the blank line that ends its header block.
///
/// Both spellings are accepted because both occur in the wild and in the CRS
/// corpus: the official regression tests write their bodies as YAML block
/// scalars, which are LF-only.
fn split_header_block(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    // A part that opens on the blank line carries no headers at all. It has to
    // be recognised here rather than by the double-terminator search below,
    // which would not find one: there is no header line in front of the blank
    // line for the first terminator to end.
    if let Some(payload) = raw.strip_prefix(b"\r\n").or_else(|| raw.strip_prefix(b"\n")) {
        return Some((&[], payload));
    }
    let crlf = find(raw, b"\r\n\r\n").map(|at| (at, 4usize));
    let lf = find(raw, b"\n\n").map(|at| (at, 2usize));
    let (at, len) = match (crlf, lf) {
        (Some(a), Some(b)) => {
            if a.0 <= b.0 {
                a
            } else {
                b
            }
        }
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => return None,
    };
    Some((raw.get(..at)?, raw.get(at.saturating_add(len)..)?))
}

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
    let Some(colon) = line.iter().position(|&b| b == b':') else {
        return Err(StrictError::InvalidPartHeader);
    };
    let written = line.get(..colon).unwrap_or_default();
    let name_end = written
        .iter()
        .rposition(|&b| !is_c_space(b))
        .map_or(0, |at| at.saturating_add(1));
    let name = written.get(..name_end).unwrap_or_default();
    if !name.eq_ignore_ascii_case(b"content-disposition") {
        return Ok(false);
    }
    if name_end != colon {
        return Err(StrictError::InvalidPartHeader);
    }
    Ok(true)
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

/// The `name` and `filename` a `Content-Disposition` binds, either absent.
type Disposition<'a> = (Option<&'a [u8]>, Option<&'a [u8]>);

/// `(name, filename)` from a `Content-Disposition` header line, or
/// [`StrictError::InvalidDisposition`] where PHP and RFC readers could take
/// them differently.
///
/// Accepted is one grammar every common origin parser reads the same way:
/// `type *( OWS ";" OWS key "=" value ) OWS [";" OWS]`, where `type` and `key`
/// are tokens and `value` is a token or a double-quoted string. Within it PHP's
/// `rfc1867.c` (`php_ap_getword`, `php_ap_getword_conf`) and an RFC 6266
/// reader agree on every `name` and `filename`. Outside it they do not, and
/// the header is refused:
///
/// * a repeated `name` or `filename` (PHP keeps the last, others the first);
/// * a `name*` or `filename*` (RFC 5987 readers take it, PHP ignores it);
/// * a `'` outside a quoted value (PHP quotes with it; it is a token byte to
///   everyone else);
/// * a backslash before a `"` or another backslash in a quoted value (an
///   escape to PHP and RFC readers, a literal byte to `ModSecurity`);
/// * an unterminated quoted value, or anything but whitespace and `;` after
///   one (PHP drops the rest of the parameter);
/// * whitespace around `=` (PHP does not trim the key), an empty or non-token
///   unquoted value, and a missing disposition type.
///
/// A quoted value keeps every other byte, `;` included: `name="fi;le"` is one
/// parameter, which is exactly what CRS-920120 test 3 sends, and a lone
/// backslash stays a byte, which CRS-920120 tests 40/41
/// (`filename="1.j\s\p"`) exist to catch.
fn disposition_params(line: &[u8]) -> Result<Disposition<'_>, StrictError> {
    const INVALID: StrictError = StrictError::InvalidDisposition;
    let Some(colon) = line.iter().position(|&b| b == b':') else {
        return Err(INVALID);
    };
    let value = line.get(colon.saturating_add(1)..).unwrap_or_default();
    let mut name: Option<&[u8]> = None;
    let mut filename: Option<&[u8]> = None;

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
        if key.is_empty() || key.contains(&b'*') || value.get(key_end) != Some(&b'=') {
            return Err(INVALID);
        }
        let value_at = key_end.saturating_add(1);
        let (found, value_end) = if value.get(value_at) == Some(&b'"') {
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
        let slot = if key.eq_ignore_ascii_case(b"name") {
            Some(&mut name)
        } else if key.eq_ignore_ascii_case(b"filename") {
            Some(&mut filename)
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
    Ok((name, filename))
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

    /// Collect an iterator of `Cow<str>` into owned strings, for assertions.
    fn owned<'a>(values: impl Iterator<Item = Cow<'a, str>>) -> Vec<String> {
        values.map(std::borrow::Cow::into_owned).collect()
    }

    fn envelope(boundary: &str, body: &str) -> String {
        body.replace("--B", &format!("--{boundary}"))
    }

    #[test]
    fn a_well_formed_upload_yields_its_file_and_field_names() {
        let body = "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"report.pdf\"\r\n\
                    Content-Type: application/pdf\r\n\r\n%PDF-1.4 hello\r\n\
                    --b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhi\r\n--b--\r\n";
        let mp = parse(body.as_bytes(), "b");
        assert!(!mp.malformed(), "a complete envelope is not malformed");
        assert_eq!(owned(mp.files()), ["report.pdf"]);
        assert_eq!(owned(mp.files_names()), ["file"], "only file parts are keys");
        assert_eq!(
            owned(mp.part_headers()),
            [
                "Content-Disposition: form-data; name=\"file\"; filename=\"report.pdf\"",
                "Content-Type: application/pdf",
                "Content-Disposition: form-data; name=\"note\"",
            ]
        );
        assert_eq!(
            mp.payload_surface(),
            "file\nreport.pdf\nnote\nhi",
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
            parse(as_file.as_bytes(), "b").payload_surface(),
            "doc\nq.pdf",
            "a file part contributes its declared names and nothing else"
        );

        // The same bytes in a part with no `filename=` are an ordinary form
        // field, exactly as `ARGS_POST` would carry them upstream.
        let as_field = format!("--b\r\nContent-Disposition: form-data; name=\"doc\"\r\n\r\n{sqlish}\r\n--b--\r\n");
        assert_eq!(
            parse(as_field.as_bytes(), "b").payload_surface(),
            format!("doc\n{sqlish}"),
            "a non-file part is a parameter and must stay visible"
        );

        // `filename=""` is what a browser sends for a file input the user never
        // touched. Upstream v2 and v3 both sort it as a file part on the
        // parameter's presence, and so do `files()` / `files_names()` here.
        let empty_name =
            format!("--b\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"\"\r\n\r\n{sqlish}\r\n--b--\r\n");
        assert_eq!(parse(empty_name.as_bytes(), "b").payload_surface(), "doc");

        // An unquoted token is a file name to PHP, and so here: the part is a
        // file, and its name reaches `FILES`.
        let unquoted =
            format!("--b\r\nContent-Disposition: form-data; name=\"doc\"; filename=q.pdf\r\n\r\n{sqlish}\r\n--b--\r\n");
        let mp = parse(unquoted.as_bytes(), "b");
        assert_eq!(owned(mp.files()), ["q.pdf"]);
        assert!(!mp.payload_surface().contains(sqlish));

        // A `Content-Disposition` origins would read differently withholds
        // nothing: it is a strict error, which refuses the request.
        let broken = format!(
            "--b\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"q.pdf\r\n\r\n{sqlish}\r\n--b--\r\n"
        );
        assert_eq!(
            parse(broken.as_bytes(), "b").strict_error(),
            Some(StrictError::InvalidDisposition)
        );
    }

    /// LF-only line endings are the corpus's own spelling and must parse.
    #[test]
    fn bare_lf_line_endings_parse() {
        let body = "--b\nContent-Disposition: form-data; name=\"f\"; filename=\"a.php\"\n\nx\n--b--\n";
        let mp = parse(body.as_bytes(), "b");
        assert!(!mp.malformed());
        assert_eq!(owned(mp.files()), ["a.php"]);
        assert_eq!(mp.payload_surface(), "f\na.php", "`x` is file content, not a parameter");
    }

    /// A semicolon inside a quoted parameter is part of the value, not a
    /// separator (CRS-920120 test 3).
    #[test]
    fn a_quoted_parameter_may_contain_a_semicolon() {
        let body = "--b\nContent-Disposition: form-data; name=\"fi;le\"; filename=\"test\"\n\nx\n--b--\n";
        let mp = parse(body.as_bytes(), "b");
        assert_eq!(owned(mp.files_names()), ["fi;le"]);
        assert_eq!(owned(mp.files()), ["test"]);
    }

    /// A backslash is a literal byte, not an escape (CRS-920120 tests 40/41).
    #[test]
    fn a_backslash_in_a_quoted_parameter_is_literal() {
        let body = "--b\nContent-Disposition: form-data; name=\"cv.p\\d\\f\"; filename=\"1.j\\s\\p\"\n\nx\n--b--\n";
        let mp = parse(body.as_bytes(), "b");
        assert_eq!(owned(mp.files()), ["1.j\\s\\p"]);
        assert_eq!(owned(mp.files_names()), ["cv.p\\d\\f"]);
    }

    /// Empty parameter values are values, not absences (CRS-920120 test 39).
    #[test]
    fn empty_parameter_values_are_preserved() {
        let body = "--b\nContent-Disposition: form-data; name=\"\"; filename=\"\"\n\nx\n--b--\n";
        let mp = parse(body.as_bytes(), "b");
        assert_eq!(owned(mp.files()), [""]);
        assert_eq!(owned(mp.files_names()), [""]);
    }

    /// A part with no `filename` is an ordinary form field, not a file.
    #[test]
    fn a_part_without_a_filename_is_not_a_file() {
        let body = "--b\nContent-Disposition: form-data; name=\"note\"\n\nhi\n--b--\n";
        let mp = parse(body.as_bytes(), "b");
        assert_eq!(owned(mp.files()), [] as [String; 0]);
        assert_eq!(owned(mp.files_names()), [] as [String; 0]);
    }

    /// Two parts may legitimately carry the same file name.
    #[test]
    fn a_repeated_file_name_is_reported_once_per_part() {
        let body = "--b\nContent-Disposition: form-data; name=\"a\"; filename=\"x.php\"\n\n1\n\
                    --b\nContent-Disposition: form-data; name=\"b\"; filename=\"x.php\"\n\n2\n--b--\n";
        let mp = parse(body.as_bytes(), "b");
        assert_eq!(owned(mp.files()), ["x.php", "x.php"]);
        assert_eq!(owned(mp.files_names()), ["a", "b"]);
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
            let mp = parse(body.as_bytes(), "b");
            assert_eq!(mp.strict_error(), Some(StrictError::InvalidDisposition), "{repeated}");
            assert_eq!(mp.part_count(), 1, "{repeated}");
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
        );
        assert_eq!(mp.strict_error(), Some(StrictError::InvalidPartHeader));
        assert_eq!(mp.part_count(), 0);
    }

    /// Header lines reach the rules byte for byte, including the control
    /// character CRS-922130 exists to find.
    #[test]
    fn header_lines_are_verbatim() {
        let body = "--b\r\n\x0eContent-Disposition: form-data; name=\"file\"; filename=\"1.php\"\r\n\
                    Content-Disposition: form-data; name=\"post\"\r\n\r\nx\r\n--b--";
        let mp = parse(body.as_bytes(), "b");
        let headers = owned(mp.part_headers());
        assert_eq!(headers.len(), 2);
        assert!(
            headers.first().is_some_and(|line| line.starts_with('\u{0e}')),
            "the control byte survives: {headers:?}"
        );
        // The mangled line is not a `Content-Disposition`, so the second one is.
        assert!(owned(mp.files()).is_empty(), "no part declares a parseable filename");
        assert_eq!(owned(mp.files_names()), Vec::<String>::new());
    }

    /// A body that names a boundary it does not contain is malformed, and the
    /// caller must be able to tell that apart from an empty envelope.
    #[test]
    fn a_body_without_the_boundary_is_malformed_and_yields_nothing() {
        let mp = parse(b"<?php system($_GET['c']); ?>", "b");
        assert!(mp.malformed());
        assert!(mp.yielded_nothing());
        assert_eq!(mp.payload_surface(), "");
    }

    /// Parts with no blank line are malformed and contribute no members
    /// (CRS-922130 test 8).
    #[test]
    fn parts_without_a_header_terminator_are_malformed() {
        let mp = parse(b"--b\ntest\n--b\nyet another test\n--b--\n", "b");
        assert!(mp.malformed());
        assert!(mp.yielded_nothing());
        assert_eq!(owned(mp.part_headers()), [] as [String; 0]);
    }

    /// A missing closing delimiter is malformed but does not discard the parts
    /// that did arrive — that is what the first window of a large upload is.
    #[test]
    fn a_missing_closing_delimiter_keeps_the_parts_it_read() {
        let body = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nhello";
        let mp = parse(body.as_bytes(), "b");
        assert!(mp.malformed());
        assert!(!mp.yielded_nothing());
        assert_eq!(owned(mp.files()), ["a.txt"]);
    }

    /// A header block cut off mid-parameter must not produce a truncated file
    /// name: a negated rule would read the truncation as a violation.
    #[test]
    fn a_truncated_quoted_parameter_yields_no_file_name() {
        let body = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"repo";
        let mp = parse(body.as_bytes(), "b");
        assert!(mp.malformed());
        assert!(owned(mp.files()).is_empty(), "no closing quote, no file name");
    }

    /// A window that starts in the middle of an envelope still parses the
    /// complete parts it contains and invents nothing from the partial one.
    #[test]
    fn a_window_starting_mid_envelope_parses_only_complete_parts() {
        let body = "…tail of a payload\r\n--b\r\nContent-Disposition: form-data; name=\"f\"; \
                    filename=\"second.txt\"\r\n\r\npayload\r\n--b--\r\n";
        let mp = parse(body.as_bytes(), "b");
        assert_eq!(owned(mp.files()), ["second.txt"]);
        assert!(!mp.malformed(), "a closing delimiter was present");
    }

    /// A line that starts with the delimiter is a delimiter line, the close,
    /// or a strict error. `--b` and a NUL is a delimiter to PHP, which compares
    /// C strings, and data to a byte reader, wherever the line stands: in the
    /// preamble, in a field, in a file, or at the close.
    #[test]
    fn a_line_starting_with_the_delimiter_is_a_delimiter_or_a_strict_error() {
        let field = "--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n";
        let file = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\n";
        let hidden = "Content-Disposition: form-data; name=\"bio\"\r\n\r\nevil\r\n--b--\r\n";
        let padded = " ".repeat(MAX_TRANSPORT_PADDING + 1);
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
        ] {
            let mp = parse(body.as_bytes(), "b");
            assert_eq!(mp.strict_error(), Some(StrictError::InvalidDelimiter), "{body:?}");
        }

        // Delimiters with transport padding, a close at the end of the body
        // or followed by padding, and a buffer that ends inside what can still
        // become a delimiter line are not errors.
        let at_limit = " ".repeat(MAX_TRANSPORT_PADDING);
        for body in [
            format!("{field}x\r\n--b \t\r\nContent-Disposition: form-data; name=\"g\"\r\n\r\ny\r\n--b--\r\n"),
            format!("{field}x\r\n--b{at_limit}\nContent-Disposition: form-data; name=\"g\"\n\ny\n--b--\n"),
            format!("{field}x\r\n--b--"),
            format!("{field}x\r\n--b-- \t\r\n"),
            format!("{field}x\r\n--b--\r"),
            format!("{field}x\r\n--b-"),
            format!("{field}x\r\n--b"),
            format!("{field}x\r\n--b  "),
            format!("{field}x\r\n--b\r"),
        ] {
            let mp = parse(body.as_bytes(), "b");
            assert_eq!(mp.strict_error(), None, "{body:?}");
            assert!(mp.part_count() >= 1, "{body:?}");
        }
    }

    /// A delimiter that is not at the start of a line is not a delimiter.
    #[test]
    fn a_mid_line_boundary_is_not_a_delimiter() {
        let body = "--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nx--b\r\ny\r\n--b--\r\n";
        let mp = parse(body.as_bytes(), "b");
        assert_eq!(mp.parts.len(), 1);
        assert_eq!(mp.payload_surface(), "f\nx--b\r\ny");
    }

    /// RFC 2046 transport padding between the boundary and the line break.
    #[test]
    fn transport_padding_after_a_delimiter_is_tolerated() {
        let body = "--b  \r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nx\r\n--b--\r\n";
        let mp = parse(body.as_bytes(), "b");
        assert!(!mp.malformed());
        assert_eq!(owned(mp.files()), ["a.txt"]);
    }

    /// A boundary longer than RFC 2046 allows is refused outright.
    #[test]
    fn an_over_long_boundary_is_refused() {
        let boundary = "x".repeat(MAX_BOUNDARY_LEN + 1);
        let body = envelope(
            &boundary,
            "--B\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nx\r\n--B--\r\n",
        );
        let mp = parse(body.as_bytes(), &boundary);
        assert!(mp.malformed());
        assert!(mp.yielded_nothing());
    }

    /// A boundary of exactly the RFC maximum still works.
    #[test]
    fn a_maximum_length_boundary_is_accepted() {
        let boundary = "x".repeat(MAX_BOUNDARY_LEN);
        let body = envelope(
            &boundary,
            "--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nx\r\n--B--\r\n",
        );
        let mp = parse(body.as_bytes(), &boundary);
        assert!(!mp.malformed());
        assert_eq!(owned(mp.files()), ["a.txt"]);
    }

    /// An empty boundary is not a boundary.
    #[test]
    fn an_empty_boundary_is_refused() {
        let mp = parse(b"--\r\n\r\nx\r\n----\r\n", "");
        assert!(mp.malformed());
        assert!(mp.yielded_nothing());
    }

    /// The part budget bounds the work an attacker can buy with a fixed body.
    #[test]
    fn the_part_count_is_bounded() {
        let mut body = String::new();
        for i in 0..(MAX_PARTS * 2) {
            let _ = write!(
                body,
                "--b\r\nContent-Disposition: form-data; name=\"f{i}\"; filename=\"f{i}.txt\"\r\n\r\nx\r\n"
            );
        }
        body.push_str("--b--\r\n");
        let mp = parse(body.as_bytes(), "b");
        assert_eq!(mp.parts.len(), MAX_PARTS);
        assert!(mp.malformed(), "the budget was spent, so the envelope is incomplete");
        assert!(!mp.yielded_nothing());
    }

    /// A part header block past the byte ceiling is refused rather than split.
    #[test]
    fn an_over_long_part_header_block_is_refused() {
        let filler = "X".repeat(MAX_PART_HEADER_BYTES + 1);
        let body = format!(
            "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nX-Pad: {filler}\r\n\r\nx\r\n--b--\r\n"
        );
        let mp = parse(body.as_bytes(), "b");
        assert!(mp.malformed());
        assert_eq!(owned(mp.files()), [] as [String; 0]);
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
        let mp = parse(body.as_bytes(), "b");
        assert!(mp.malformed());
        assert_eq!(owned(mp.files()), [] as [String; 0]);
    }

    /// A nested `multipart/mixed` part is one part of the outer envelope; its
    /// inner boundary is payload and is not walked.
    #[test]
    fn a_nested_multipart_part_is_one_outer_part() {
        let body = "--outer\r\nContent-Disposition: form-data; name=\"f\"\r\n\
                    Content-Type: multipart/mixed; boundary=inner\r\n\r\n\
                    --inner\r\nContent-Disposition: attachment; filename=\"deep.php\"\r\n\r\nz\r\n\
                    --inner--\r\n--outer--\r\n";
        let mp = parse(body.as_bytes(), "outer");
        assert_eq!(mp.parts.len(), 1);
        assert!(
            owned(mp.files()).is_empty(),
            "the inner part's file name is not an outer FILES member"
        );
        assert!(
            mp.payload_surface().contains("deep.php"),
            "but its bytes are still body"
        );
    }

    /// An empty body is an envelope that never started.
    #[test]
    fn an_empty_body_is_malformed() {
        let mp = parse(b"", "b");
        assert!(mp.malformed());
        assert!(mp.yielded_nothing());
    }

    /// A body that is only the closing delimiter is well formed and empty.
    #[test]
    fn a_closing_delimiter_alone_is_well_formed() {
        let mp = parse(b"--b--\r\n", "b");
        assert!(!mp.malformed());
        assert!(!mp.yielded_nothing());
        assert_eq!(mp.payload_surface(), "");
    }

    /// Invalid UTF-8 in a part must not panic and must not be dropped.
    #[test]
    fn invalid_utf8_is_replaced_not_rejected() {
        let mut body = b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\xff.txt\"\r\n\r\n".to_vec();
        body.extend_from_slice(&[0x89, 0x50, 0x4e, 0x47, 0xff, 0xfe]);
        body.extend_from_slice(b"\r\n--b--\r\n");
        let mp = parse(&body, "b");
        let files = owned(mp.files());
        // The invalid byte becomes U+FFFD; everything around it is preserved,
        // so the file name is still recognisable rather than dropped.
        assert_eq!(files, ["a\u{fffd}.txt"]);
        assert_ne!(mp.payload_surface(), "");
    }

    /// A `Content-Disposition` with no parameters at all is still a part.
    #[test]
    fn a_bare_content_disposition_yields_no_parameters() {
        let mp = parse(b"--b\r\nContent-Disposition: form-data\r\n\r\nx\r\n--b--\r\n", "b");
        assert_eq!(mp.parts.len(), 1);
        assert_eq!(owned(mp.files()), [] as [String; 0]);
        assert_eq!(owned(mp.files_names()), [] as [String; 0]);
    }

    /// An unquoted token value is read as PHP reads it: `filename=a.php` makes
    /// a file part called `a.php`, and `name=f` a field called `f`.
    #[test]
    fn an_unquoted_token_value_is_read_as_php_reads_it() {
        let mp = parse(
            b"--b\r\nContent-Disposition: form-data; name=f; filename=a.php\r\n\r\nx\r\n\
              --b\r\nContent-Disposition: form-data; name=bio\r\n\r\nhello\r\n--b--\r\n",
            "b",
        );
        assert_eq!(mp.strict_error(), None);
        assert_eq!(owned(mp.files()), ["a.php"]);
        assert_eq!(owned(mp.files_names()), ["f"]);
        assert_eq!(
            mp.form_args()
                .map(|(name, value)| format!("{name}={value}"))
                .collect::<Vec<_>>(),
            ["bio=hello"]
        );
    }

    /// `filename` must not be confused with `name`.
    #[test]
    fn filename_is_not_a_suffix_match_on_name() {
        let mp = parse(
            b"--b\r\nContent-Disposition: form-data; filename=\"a.php\"; name=\"f\"\r\n\r\nx\r\n--b--\r\n",
            "b",
        );
        assert_eq!(owned(mp.files()), ["a.php"]);
        assert_eq!(owned(mp.files_names()), ["f"]);
    }

    /// A part header block with no headers at all.
    #[test]
    fn a_headerless_part_is_payload_only() {
        let mp = parse(b"--b\r\n\r\njust payload\r\n--b--\r\n", "b");
        assert_eq!(mp.parts.len(), 1);
        assert_eq!(owned(mp.part_headers()), [] as [String; 0]);
        assert_eq!(mp.payload_surface(), "just payload");
    }

    /// Every byte offset the walk produces must stay inside the buffer, for any
    /// input at all. The assertion is that nothing panics.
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
            let mp = parse(seed, "b");
            let _ = mp.payload_surface();
            let _ = owned(mp.files());
            let _ = owned(mp.files_names());
            let _ = owned(mp.part_headers());
        }
        // Every prefix of a realistic envelope, which is what a window boundary
        // produces.
        let full = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\
                    Content-Type: text/plain\r\n\r\npayload\r\n--b--\r\n";
        for end in 0..=full.len() {
            let mp = parse(full.get(..end).unwrap_or_default().as_bytes(), "b");
            let _ = mp.payload_surface();
            let _ = owned(mp.files());
            let _ = owned(mp.part_headers());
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
        ]
        .map(StrictError::label);
        for (i, label) in labels.iter().enumerate() {
            assert!(!labels.iter().skip(i + 1).any(|other| other == label), "{label}");
        }
    }

    /// A line starting with the delimiter after the close is reported, whatever
    /// follows it, and the parts before the close are still read.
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
            // An epilogue without a delimiter line is ignored, as RFC 2046 says.
            ("", false),
            ("\r\n", false),
            ("trailing words\r\n", false),
            ("x--b\r\n", false),
            (" --b\r\n", false),
            ("-b\r\n", false),
        ] {
            let body = format!("{part}--b--\r\n{epilogue}");
            let mp = parse(body.as_bytes(), "b");
            let after_close = want.then_some(StrictError::DelimiterAfterClose);
            assert_eq!(mp.strict_error(), after_close, "{epilogue:?}");
            assert_eq!(mp.part_count(), 1, "{epilogue:?}");
            assert!(!mp.malformed(), "{epilogue:?}");
        }
        // Without a close there is no epilogue.
        for body in [
            format!("{part}--b\r\nContent-Disposition: form-data; name=\"c\"\r\n\r\n2\r\n"),
            format!("{part}--b--"),
        ] {
            assert_eq!(parse(body.as_bytes(), "b").strict_error(), None, "{body:?}");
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
            let read = disposition_params(line.as_bytes());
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
            // D6 and RFC 2231 continuations: PHP ignores them, others do not.
            "form-data; name=\"doc\"; filename=\"a.txt\"; filename*=UTF-8''shell.php",
            "form-data; name*=UTF-8''bio",
            "form-data; name=\"doc\"; filename*0=\"shell\"; filename*1=\".php\"",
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
                parse(body.as_bytes(), "b").strict_error(),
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
            let mp = parse(body.as_bytes(), "b");
            assert_eq!(mp.strict_error(), None, "{headers:?}");
            assert_eq!(mp.part_count(), 1, "{headers:?}");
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
}
