//! Resumable `multipart/form-data` scanner: one pass over a request body that
//! arrives in gateway inspection windows, its parse state carried from each
//! window to the next.
//!
//! # Why a window is not an envelope
//!
//! The gateway hands the body phase windows of at least 64 KiB, each replaying
//! the last 4 KiB of the one before. Parsing every window as if it were the
//! whole envelope loses three things:
//!
//! * a field that continues past a window edge: in the next window its bytes
//!   come before the first delimiter line and read as preamble;
//! * a line that only *looks* like a delimiter because a window starts on it:
//!   `--<boundary>` in the middle of a field value is field data, but a window
//!   that starts exactly there sees a delimiter, and whatever header follows
//!   it, at its first byte;
//! * a part header block that straddles the overlap: the first window has no
//!   terminator for it and the second never sees its delimiter.
//!
//! This scanner sees every body byte once, in order, at its absolute offset.
//! A delimiter is recognised only at a true line start of the body, in its
//! one line-break style, the part state survives the window edge, and the
//! bytes of a field value are shown to the rules in the window where they
//! arrive.
//!
//! # What it hands over per window
//!
//! [`MultipartWindow`]: the `ARGS_POST` members whose bytes arrived in the
//! window, as fragments of at most [`FRAGMENT_BYTES`] that share
//! [`FRAGMENT_OVERLAP_BYTES`] with the fragment before them; `FILES`,
//! `FILES_NAMES` and `MULTIPART_PART_HEADERS` for every header block that
//! completed in it; the `REQUEST_BODY` text of the window; and the first
//! body-level [`StrictError`], once.
//!
//! The preamble and the epilogue are not parts, but they are body bytes an
//! origin may read some other way (a JSON preamble to a handler that sniffs
//! the body), so they reach `REQUEST_BODY` as text, fragmented like a field.
//!
//! # Lost inspection is refused, not tolerated
//!
//! A condition under which some byte the origin parses would go uninspected is
//! a [`StrictError`]: no delimiter line in the first 64 KiB, a line that
//! starts with the delimiter but is neither a delimiter line nor the close
//! (`--<boundary>X`, `--<boundary>--X`, and any transport padding, as
//! `ModSecurity` has it; PHP may read a delimiter there, as it compares
//! delimiter lines as C strings, or skip lines past it), a line that starts
//! with the delimiter after the close delimiter, a delimiter line, part
//! header line or empty line in the other line-break style (below), the
//! delimiter anywhere but at the start of a line, in every phase (PHP cuts
//! preamble and epilogue lines at 5 KiB, Werkzeug and Django split a part at
//! the delimiter after a bare CR, and Django at the delimiter anywhere), a
//! header block a delimiter line cuts short (PHP reads it on across the
//! delimiter), a
//! part header block or `Content-Disposition` PHP reads differently
//! ([`is_disposition`], [`disposition_params`]), a NUL anywhere in a header
//! block (PHP ends the block at a line that starts with one), more than
//! [`MAX_PARTS`] parts, a header block or header line over the caps, and a gap
//! between windows. From that point the scanner reads the rest of the body
//! raw ([`Phase::Raw`]), so a request let through by `log_only_mode` is still
//! inspected. Conditions that lose nothing (a short preamble, an epilogue
//! without a delimiter line, nameless parts, LF line breaks throughout, a
//! bare CR or LF inside a part's content, a body that ends inside a part)
//! are tolerated.
//!
//! # One line-break style
//!
//! The line break that ends the first delimiter line, CRLF or a bare LF,
//! fixes the body's style: every later delimiter line, the line break before
//! it included, every part header line and the empty line that ends each
//! header block use it. PHP and Werkzeug end a line at a bare LF, and PHP,
//! Werkzeug and Django take a delimiter after one; busboy, formidable,
//! multiparty and the other CRLF parsers need CRLF throughout, and Go fixes
//! the style at the first delimiter line, as this scanner does. A body that
//! mixes the two therefore splits into other parts for each family, and is
//! refused; one style throughout splits alike for all of them. The preamble
//! and a part's content are not held to the style.
//!
//! Whether a body yields a part at all depends on where the caller's buffer
//! ends, so that is the caller's decision: [`MultipartWindow::partless`] says
//! no part has opened yet, and a caller whose buffer starts the body refuses
//! it as [`StrictError::NoParts`].
//!
//! # A field's charset
//!
//! PHP and Werkzeug read a field's value as its bytes whatever any
//! `Content-Type` says. ASP.NET Core (`FormMultipartSection`) and busboy
//! decode it by its part `charset`, ASP.NET Core by a byte-order mark
//! first; Jetty by its part `charset`, else the `_charset_` field, else the
//! request's `charset`; Tomcat and Django by the request's `charset` alone;
//! Spring and commons-fileupload by the part `charset` through their own
//! parameter readers. Tomcat decodes the part header block in the request's
//! `charset` too; a UTF-16 or UTF-32 header block holds a NUL in every ASCII
//! character, and a header line with a NUL is
//! [`StrictError::InvalidPartHeader`], so no header is read in it. A
//! field's value is therefore always shown as its bytes, and besides that
//! transcoded wherever an origin decodes it to other characters. A part's
//! and the request's `Content-Type` are read by the rule whole bodies use
//! ([`declaration`]), by positive match:
//!
//! * a UTF-16 or UTF-32 `charset` (a name of the table whole bodies share,
//!   [`WideCharset::named`], whose bytes are only letters, digits, `-`, `_`
//!   and `.`) is read in the byte order it fixes; one that
//!   fixes none (a bare `utf-16`, little-endian to ASP.NET Core, Python on
//!   x86 and `TextDecoder` and big-endian to Java's decoders, which Spring
//!   uses for a `@RequestPart` string; `unicode`; `ucs-2`) in both orders;
//! * the request's UTF-16 or UTF-32 `charset` is the `charset` of every
//!   field without one of its own; a field that names another `charset`
//!   than such a request's is [`StrictError::PartCharset`], as Tomcat and
//!   Django read it in the request's and Jetty and Spring in its own;
//! * a UTF-16 or UTF-32 byte-order mark at the start of the value is read in
//!   the form it names, whatever the `charset` (ASP.NET Core lets the mark
//!   win); where the `charset` names another form, the value is read in that
//!   form too, mark included, as origins that ignore the mark read it;
//! * an ASCII-compatible `charset` ([`ascii_compatible`]) without such a
//!   mark, none, or an empty one (`charset=`, `charset=""`) is read as the
//!   bytes only: an origin cannot decode ASCII out of bytes that are not
//!   ASCII, so the bytes show every ASCII character it reads;
//! * a `Content-Type` the rule refuses is [`StrictError::PartCharset`], on a
//!   part or on the request, the request's at offset 0: any other name
//!   (UTF-7, the EBCDIC family, ISO-2022, HZ, Python's text transforms such
//!   as `unicode_escape`, a name with a suffix such as `utf-16le:2024`, a
//!   name with a space, a tab or any other byte inside it, such as
//!   `utf-16 le`, whose prefix Jetty and Undertow read), two
//!   `charset` parameters, the word `charset` other than as the one
//!   parameter the reader found, no media type, a backslash in the value, or
//!   a byte outside printable ASCII, where the Java readers or one folding
//!   case beyond ASCII may find another. Two `Content-Type` lines are
//!   [`StrictError::InvalidPartHeader`]. A CRS host refuses every strict
//!   error in the CRS phase; a Lane-1-only host refuses it in the engine's
//!   charset floor, with the same record at the same window;
//! * so is ([`StrictError::PartCharset`]) a value that is not well-formed
//!   text in the one reading it is held to, the mark's or, without a mark,
//!   the `charset`'s (little-endian for a bare name): a lone surrogate, a
//!   UTF-32 unit that is no Unicode scalar value, or a code unit or
//!   surrogate pair the delimiter cuts short. The other readings show such
//!   a unit as U+FFFD, as their decoders do;
//! * a `_charset_` field (RFC 7578 §4.6), the default charset of the parts
//!   without one, must be empty or ASCII-compatible, UTF-16 and UTF-32
//!   included in what is refused: a default the scanner does not apply would
//!   be read differently by the origin.
//!
//! A file part's charset is not read: its content is never shown.
//!
//! # Residuals
//!
//! A header block still open when the body ends is never shown: no origin
//! parses a part without its header terminator, and no later byte can be
//! read under it.
//!
//! # Bounds
//!
//! Between windows the scanner keeps the delimiter, its search table and
//! substring searcher, how much of it the bytes read so far end in, the
//! line-break style, the head of a line that may still be a delimiter line,
//! an open header block
//! (at most [`MAX_PART_HEADER_BYTES`]), the open field's name and the 4 KiB
//! fragment overlap. In heap, which is what the buffers' capacity holds (a
//! flush drains a fragment buffer without shrinking it), an open field
//! takes about 128 KiB: its fragment buffer grows once to twice the 64 KiB
//! fragment. A transcoded field adds about 64 KiB per reading (at most two,
//! three for a mark of the other width than a `charset` that fixes no
//! order), with a code unit cut short (under 4 bytes) and up to 3 bytes of a
//! possible byte-order mark: about 192 KiB with one reading, 256 KiB with
//! two and 320 KiB with three. One field is open at a time, whatever the
//! part count. Each reading's text is at most twice the bytes it reads plus
//! one character, and is fragmented like the bytes.
//! Nothing can panic: all indexing goes through `get`.

use std::mem;

use memchr::memmem;
use waf_common::MAX_FORM_ARGS;
use waf_common::metrics::{self, BudgetEvent};

use super::{
    Disposition, MAX_BOUNDARY_LEN, MAX_PART_HEADER_BYTES, MAX_PART_HEADER_LINE_BYTES, MAX_PART_HEADER_LINES,
    StrictError, content_type_value, disposition_params, is_disposition, text,
};
use crate::checks::body_processors::{
    Declaration, Encoding, FOLD_SEPARATOR, FRAGMENT_BYTES, FRAGMENT_OVERLAP_BYTES, TextForms, Transcoder, WideCharset,
    declaration, incomplete_utf8_tail,
};

/// Parts one request may carry before it is refused.
///
/// `ModSecurity`'s recommended `SecArgumentsLimit` and PHP's `max_input_vars`
/// are both 1 000. The CRS cost of a large form is bounded per window by the
/// member fold, so this cap exists to refuse what an origin would cut off, not
/// to bound the scanner.
const MAX_PARTS: u32 = 1000;

/// A body whose first 64 KiB hold no delimiter line holds no part.
const NO_PARTS_WITHIN: u64 = 64 * 1024;

/// What one window of a multipart body shows the rules. Everything is owned,
/// so each value keeps one address for as long as the caller holds it.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct MultipartWindow {
    /// `ARGS_POST`: `(name, fragment)` of every field whose bytes arrived in
    /// this window, at most [`MAX_FORM_ARGS`] of them; the rest of the
    /// window's members are folded into one more member with an empty name.
    /// After a strict error, the raw body bytes as members with an empty name.
    pub args: Vec<(String, String)>,
    /// `FILES`: the `filename` of every file part whose header block completed
    /// in this window, and its `filename*` where it has one. A part whose
    /// `filename` is empty is in `FILES` and read as a field as well.
    pub files: Vec<String>,
    /// `FILES_NAMES`: the `name` of those file parts.
    pub files_names: Vec<String>,
    /// `MULTIPART_PART_HEADERS`: the lines of every header block that
    /// completed in this window, verbatim.
    pub part_headers: Vec<String>,
    /// `REQUEST_BODY`: the preamble and epilogue text, the quoted parameter
    /// values of the header blocks and the field fragments of this window,
    /// newline-separated. File content is absent (see the module
    /// documentation of `super`). After a strict error, the raw window.
    pub body: String,
    /// The first strict error of the request and its absolute offset, handed
    /// over in the window it was found in and never again.
    pub strict: Option<(StrictError, u64)>,
    /// No part has opened by the end of this window: no part header block
    /// has completed, and the body has not ended its envelope with a close
    /// delimiter that cut no header block short. A caller whose buffer starts
    /// the body refuses it as [`StrictError::NoParts`].
    pub partless: bool,
    /// Bytes of file-part payload read in this window (B58): what
    /// `content_security.body.max_data_bytes` does not count. The line break
    /// before a delimiter line is counted with the payload it ends.
    pub file_bytes: u64,
    /// Bytes of UTF-8 text the transcoded readings of field values produced
    /// in this window (B61), every reading counted: text the rules read
    /// besides the window's own bytes, which the CRS body budget counts with
    /// them (`docs/dos-budget.md` §2.3).
    pub reading_bytes: u64,
}

/// Where the scanner is in the envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Before the first delimiter line.
    Preamble,
    /// Between a delimiter line and the empty line that ends its header block.
    Headers,
    /// The payload of a part without `filename=`.
    FieldBody,
    /// The payload of a part with `filename=`: never copied.
    FileBody,
    /// After the close delimiter.
    Epilogue,
    /// After a strict error: every later byte is shown raw.
    Raw,
}

/// How much of the current line is known not to be a delimiter line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Head {
    /// Inside a line that is not a delimiter line.
    Body,
    /// At a line start, with the first `n` bytes of the delimiter matched.
    Prefix(usize),
    /// The whole delimiter.
    Full,
    /// The whole delimiter and one `-`.
    Dash,
    /// The whole delimiter and a CR.
    Cr,
    /// The close delimiter.
    Close,
    /// The close delimiter and a CR.
    CloseCr,
}

/// A line break as the envelope reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Break {
    /// CR LF.
    Crlf,
    /// An LF without a CR before it.
    Lf,
}

impl Break {
    const fn bytes(self) -> &'static [u8] {
        match self {
            Self::Crlf => b"\r\n",
            Self::Lf => b"\n",
        }
    }
}

/// Whether a part has opened yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Opening {
    /// No part header block has completed.
    None,
    /// A part header block has completed.
    Opened,
}

/// Where emitted text goes.
#[derive(Debug, Clone, Copy)]
enum Sink<'a> {
    /// A field's value: an `ARGS_POST` member when it is named, and
    /// `REQUEST_BODY` either way.
    Field(Option<&'a str>),
    /// The preamble and the epilogue: `REQUEST_BODY` only.
    Text,
    /// Raw bytes after a strict error: an anonymous member and `REQUEST_BODY`.
    Raw,
}

/// One window's output while it is being built.
#[derive(Debug, Default)]
struct Out {
    window: MultipartWindow,
    /// Members past [`MAX_FORM_ARGS`], as `name=value` entries.
    fold: String,
}

impl Out {
    fn emit(&mut self, sink: Sink<'_>, value: String) {
        match sink {
            Sink::Field(Some(name)) => {
                self.body(&value);
                self.member(name, value);
            }
            // The line break after the close delimiter, or before the first
            // one, is not text a rule can read anything in.
            Sink::Text if value.trim_ascii().is_empty() => {}
            Sink::Field(None) | Sink::Text => self.body(&value),
            Sink::Raw => {
                self.body(&value);
                self.member("", value);
            }
        }
    }

    /// A member, or a fold entry once the window holds [`MAX_FORM_ARGS`].
    fn member(&mut self, name: &str, value: String) {
        if self.window.args.len() < MAX_FORM_ARGS {
            self.window.args.push((name.to_owned(), value));
            return;
        }
        if !self.fold.is_empty() {
            self.fold.push_str(FOLD_SEPARATOR);
        }
        if !name.is_empty() {
            self.fold.push_str(name);
            self.fold.push('=');
        }
        self.fold.push_str(&value);
    }

    fn body(&mut self, value: &str) {
        if value.is_empty() {
            return;
        }
        if !self.window.body.is_empty() {
            self.window.body.push('\n');
        }
        self.window.body.push_str(value);
    }

    fn finish(mut self) -> MultipartWindow {
        if !self.fold.is_empty() {
            // Existing label, now meaning "members folded in a window".
            metrics::record_budget_event(BudgetEvent::MultipartPartsExceeded);
            self.window.args.push((String::new(), self.fold));
        }
        self.window
    }
}

/// A value shown in fragments: each at most [`FRAGMENT_BYTES`], each after the
/// first starting with the last [`FRAGMENT_OVERLAP_BYTES`] of the one before,
/// so every substring of up to 4 KiB lies wholly inside one fragment.
#[derive(Debug, Clone, Default)]
struct Fragment {
    buf: Vec<u8>,
    /// Bytes from here on have not been emitted yet.
    fresh_from: usize,
    /// Something was emitted for this value.
    emitted: bool,
}

impl Fragment {
    fn push(&mut self, mut bytes: &[u8], sink: Sink<'_>, out: &mut Out) {
        while !bytes.is_empty() {
            let room = FRAGMENT_BYTES.saturating_sub(self.buf.len()).max(1);
            let (head, tail) = bytes.split_at_checked(room.min(bytes.len())).unwrap_or((bytes, &[]));
            self.buf.extend_from_slice(head);
            bytes = tail;
            if self.buf.len() >= FRAGMENT_BYTES {
                self.flush(sink, out);
            }
        }
    }

    /// Emit what arrived since the last emission, after the overlap, and keep
    /// a new overlap. A character cut by the window edge waits for the next
    /// fragment.
    fn flush(&mut self, sink: Sink<'_>, out: &mut Out) {
        let whole = self.buf.len().saturating_sub(incomplete_utf8_tail(&self.buf));
        if whole <= self.fresh_from {
            return;
        }
        if let Some(head) = self.buf.get(..whole) {
            out.emit(sink, String::from_utf8_lossy(head).into_owned());
            self.emitted = true;
        }
        if self.buf.len() > FRAGMENT_OVERLAP_BYTES {
            let mut cut = self.buf.len() - FRAGMENT_OVERLAP_BYTES;
            while self.buf.get(cut).is_some_and(|&b| (b & 0xC0) == 0x80) {
                cut += 1;
            }
            self.buf.drain(..cut);
        }
        self.fresh_from = self.buf.len().saturating_sub(incomplete_utf8_tail(&self.buf));
    }

    /// `bytes` transcoded by `transcoder` into the value, fragmented as
    /// [`Self::push`] fragments bytes, with no buffer in between.
    fn push_transcoded(&mut self, transcoder: &mut Transcoder, mut bytes: &[u8], sink: Sink<'_>, out: &mut Out) {
        while !bytes.is_empty() {
            // A byte read becomes at most two written, plus one character a
            // cut code unit or a surrogate completes: the fragment has room.
            let room = (FRAGMENT_BYTES.saturating_sub(self.buf.len()) / 2)
                .saturating_sub(MAX_CHAR_BYTES / 2)
                .max(1);
            let (head, tail) = bytes.split_at_checked(room.min(bytes.len())).unwrap_or((bytes, &[]));
            let before = self.buf.len();
            transcoder.transcode(head, &mut self.buf);
            out.window.reading_bytes = out
                .window
                .reading_bytes
                .saturating_add(len_u64(self.buf.len().saturating_sub(before)));
            bytes = tail;
            if self.buf.len().saturating_add(2 * MAX_CHAR_BYTES) >= FRAGMENT_BYTES {
                self.flush(sink, out);
            }
        }
    }

    /// The value ended: emit the rest (an empty value too, once) and forget it.
    fn finish(&mut self, sink: Sink<'_>, out: &mut Out) {
        if self.buf.len() > self.fresh_from || !self.emitted {
            out.emit(sink, String::from_utf8_lossy(&self.buf).into_owned());
        }
        *self = Self::default();
    }
}

/// The open part's header block.
#[derive(Debug, Clone, Default)]
struct HeaderBlock {
    /// Every byte of the block so far, line breaks included.
    buf: Vec<u8>,
    /// Where the line being read starts in `buf`.
    line_start: usize,
    /// Non-empty lines completed.
    lines: usize,
    /// Length of the block up to the end of the last completed line, and the
    /// length of that line's break.
    complete: usize,
    last_break: usize,
}

impl HeaderBlock {
    /// The block as the caps measure it: up to the end of the last header
    /// line, without its line break. A line still being read counts once it
    /// holds more than a lone CR, because only an empty line can end the
    /// block.
    fn measured(&self) -> usize {
        let partial = self.buf.get(self.line_start..).unwrap_or_default();
        let partial = partial.strip_suffix(b"\r").unwrap_or(partial);
        if partial.is_empty() {
            self.complete.saturating_sub(self.last_break)
        } else {
            self.complete.saturating_add(partial.len())
        }
    }

    /// The length of the line being read, without its line break or a CR
    /// that may start one.
    fn line_len(&self) -> usize {
        let line = self.buf.get(self.line_start..).unwrap_or_default();
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        line.strip_suffix(b"\r").unwrap_or(line).len()
    }

    /// The header lines, without the line break of the last one.
    fn block(&self) -> &[u8] {
        self.buf
            .get(..self.complete.saturating_sub(self.last_break))
            .unwrap_or_default()
    }
}

/// The open field part.
#[derive(Debug, Clone, Default)]
struct Field {
    /// `name="..."`; a nameless field reaches `REQUEST_BODY` only.
    name: Option<String>,
    /// The value as its bytes are.
    value: Fragment,
    /// The value transcoded, where its charset or byte-order mark makes an
    /// origin read other characters than its bytes.
    decode: Decode,
    /// Absolute offset of the part's header block, where a refusal of its
    /// charset is reported.
    at: u64,
    /// The value of a `_charset_` field, up to [`MAX_CHARSET_NAME_BYTES`]
    /// and one byte more.
    default_charset: Option<Vec<u8>>,
}

impl Field {
    /// Bytes of the value, shown as they are and in every transcoded reading.
    fn push(&mut self, bytes: &[u8], out: &mut Out) {
        let sink = Sink::Field(self.name.as_deref());
        self.value.push(bytes, sink, out);
        self.decode.push(bytes, sink, out);
        if let Some(name) = &mut self.default_charset {
            let room = MAX_CHARSET_NAME_BYTES
                .saturating_add(1)
                .saturating_sub(name.len())
                .min(bytes.len());
            name.extend_from_slice(bytes.get(..room).unwrap_or_default());
        }
    }

    /// The reading the value is held to has met a lone surrogate or a UTF-32
    /// unit that is no Unicode scalar value.
    fn malformed(&self) -> bool {
        self.decode.malformed()
    }

    /// The value ended at a delimiter line: `false` when it is not
    /// well-formed text in the reading it is held to, or is a `_charset_`
    /// that names a charset other than an ASCII-compatible one.
    fn end(&mut self, out: &mut Out) -> bool {
        let sink = Sink::Field(self.name.as_deref());
        self.decode.end(sink, out) && self.default_charset.as_deref().is_none_or(is_default_charset)
    }

    fn flush(&mut self, out: &mut Out) {
        let sink = Sink::Field(self.name.as_deref());
        self.value.flush(sink, out);
        self.decode.flush(sink, out);
    }

    /// Emit the rest of every reading.
    fn finish(&mut self, out: &mut Out) {
        let sink = Sink::Field(self.name.as_deref());
        self.value.finish(sink, out);
        self.decode.finish(sink, out);
    }
}

/// Bytes at the start of a value that may be a byte-order mark.
const MARK_BYTES: usize = 4;

/// Longest UTF-8 encoding of one character.
const MAX_CHAR_BYTES: usize = 4;

/// Longest charset name (RFC 2978 §2.3): a longer `_charset_` value names
/// none.
const MAX_CHARSET_NAME_BYTES: usize = 40;

/// How a field's value is read besides as its bytes.
#[derive(Debug, Clone, Default)]
enum Decode {
    /// As its bytes only.
    #[default]
    Raw,
    /// The value's first bytes, until there are [`MARK_BYTES`] of them or it
    /// ends: whether they open with a byte-order mark decides the readings.
    /// `declared` is the UTF-16 or UTF-32 charset the part names, if any.
    Sniff {
        declared: Option<WideCharset>,
        head: Vec<u8>,
    },
    /// Transcoded readings, at most two, or three when a mark of the other
    /// width opens a value whose `charset` fixes no byte order; the first is
    /// the one a byte-order mark, or without one the `charset`, selects, and
    /// the one the value must be well-formed in.
    Wide(Vec<Reading>),
}

/// One transcoded reading of a value.
#[derive(Debug, Clone)]
struct Reading {
    transcoder: Transcoder,
    text: Fragment,
}

impl Decode {
    fn push(&mut self, mut bytes: &[u8], sink: Sink<'_>, out: &mut Out) {
        if let Self::Sniff { declared, head } = self {
            let take = MARK_BYTES.saturating_sub(head.len()).min(bytes.len());
            let (first, rest) = bytes.split_at_checked(take).unwrap_or((bytes, &[]));
            head.extend_from_slice(first);
            if head.len() < MARK_BYTES {
                return;
            }
            let declared = *declared;
            let head = mem::take(head);
            *self = Self::readings(declared, &head);
            self.transcode(&head, sink, out);
            bytes = rest;
        }
        self.transcode(bytes, sink, out);
    }

    /// The readings of a value that opens with `head` (all of it, when it
    /// is shorter than [`MARK_BYTES`]), in a part whose `charset` is
    /// `declared`: the forms [`TextForms::of`] gives, the one a UTF-16 or
    /// UTF-32 byte-order mark names first. A mark's reading drops the mark;
    /// the others read it as a character, as an origin that ignores it does.
    fn readings(declared: Option<WideCharset>, head: &[u8]) -> Self {
        let forms = TextForms::of(byte_order_mark(head), declared);
        let readings: Vec<Reading> = forms
            .iter()
            .map(|(encoding, mark)| Reading {
                transcoder: Transcoder::new(encoding, mark),
                text: Fragment::default(),
            })
            .collect();
        if readings.is_empty() {
            Self::Raw
        } else {
            Self::Wide(readings)
        }
    }

    fn transcode(&mut self, bytes: &[u8], sink: Sink<'_>, out: &mut Out) {
        if let Self::Wide(readings) = self {
            for reading in readings {
                reading.text.push_transcoded(&mut reading.transcoder, bytes, sink, out);
            }
        }
    }

    fn malformed(&self) -> bool {
        match self {
            Self::Wide(readings) => readings.first().is_some_and(|held| held.transcoder.malformed()),
            Self::Raw | Self::Sniff { .. } => false,
        }
    }

    /// The value ended: settle a byte-order mark still in doubt, and say
    /// whether the value is well-formed text in the reading it is held to.
    fn end(&mut self, sink: Sink<'_>, out: &mut Out) -> bool {
        if let Self::Sniff { declared, head } = self {
            let declared = *declared;
            let head = mem::take(head);
            *self = Self::readings(declared, &head);
            self.transcode(&head, sink, out);
        }
        match self {
            Self::Wide(readings) => readings
                .first()
                .is_none_or(|held| !held.transcoder.malformed() && !held.transcoder.unfinished()),
            Self::Raw | Self::Sniff { .. } => true,
        }
    }

    fn flush(&mut self, sink: Sink<'_>, out: &mut Out) {
        if let Self::Wide(readings) = self {
            for reading in readings {
                reading.text.flush(sink, out);
            }
        }
    }

    /// Emit what each reading has not shown yet; a reading with nothing to
    /// show adds no empty member.
    fn finish(&mut self, sink: Sink<'_>, out: &mut Out) {
        if let Self::Wide(readings) = self {
            for reading in readings {
                if reading.text.buf.len() > reading.text.fresh_from {
                    reading.text.finish(sink, out);
                }
            }
        }
        *self = Self::Raw;
    }

    /// Heap held between windows: buffer capacity, not length.
    #[cfg(test)]
    fn retained_bytes(&self) -> usize {
        match self {
            Self::Raw => 0,
            Self::Sniff { head, .. } => head.capacity(),
            Self::Wide(readings) => readings
                .iter()
                .map(|reading| {
                    reading
                        .text
                        .buf
                        .capacity()
                        .saturating_add(reading.transcoder.retained_bytes())
                })
                .sum(),
        }
    }
}

/// The UTF-32 or UTF-16 byte-order mark `head` opens with, and its length,
/// UTF-32 first as ASP.NET Core's `StreamReader` tests. A UTF-8 mark is not
/// one here: a value that opens with it is read as its bytes.
const fn byte_order_mark(head: &[u8]) -> Option<(Encoding, usize)> {
    match head {
        [0, 0, 0xFE, 0xFF, ..] => Some((Encoding::Utf32Be, 4)),
        [0xFF, 0xFE, 0, 0, ..] => Some((Encoding::Utf32Le, 4)),
        [0xFE, 0xFF, ..] => Some((Encoding::Utf16Be, 2)),
        [0xFF, 0xFE, ..] => Some((Encoding::Utf16Le, 2)),
        _ => None,
    }
}

/// The refusal, counted, of a request whose `Content-Type` value
/// `content_type` declares a `charset` the scanner refuses, for a caller
/// with no body bytes yet: a blocking host refuses it in the header phase,
/// before the body is sent. [`MultipartScanner::feed`] refuses it with the
/// first body bytes otherwise.
pub fn refuse_request_charset(content_type: &str) -> Option<(StrictError, u64)> {
    matches!(declaration(content_type.as_bytes()), Declaration::Refused(_)).then(|| {
        metrics::record_budget_event(BudgetEvent::MultipartPartCharset);
        (StrictError::PartCharset, 0)
    })
}

/// How a field part's value is read, from the value of its `Content-Type`
/// and the request's UTF-16 or UTF-32 `charset`, if it has one.
///
/// Tomcat and Django decode every field by the request's `charset`, Jetty
/// one without a `charset` of its own: such a field is read in the
/// request's. A field that names another `charset` than a UTF-16 or UTF-32
/// request's is read differently by the two families, and is refused, as is
/// a value the shared [`declaration`] rule refuses.
fn field_decode(content_type: Option<&[u8]>, request: Option<WideCharset>) -> Result<Decode, StrictError> {
    let own = content_type.map_or(Declaration::Undeclared, declaration);
    let declared = match (own, request) {
        (Declaration::Undeclared, request) => request,
        (Declaration::Bytes, None) => None,
        (Declaration::Wide(own), None) => Some(own),
        (Declaration::Wide(own), Some(request)) if own == request => Some(own),
        (Declaration::Refused(_), _) | (Declaration::Bytes | Declaration::Wide(_), Some(_)) => {
            return Err(StrictError::PartCharset);
        }
    };
    Ok(Decode::Sniff {
        declared,
        head: Vec::new(),
    })
}

/// Whether `name` (unquoted, trimmed, lowercase) names a charset a field is
/// read in as its bytes only.
///
/// The rule: a charset passes when every byte below 0x80 that stands alone
/// decodes to its ASCII character, and no escape or shift sequence turns
/// ASCII bytes into other text. A byte below 0x80 may still be the trail
/// byte of a multi-byte character (`Shift_JIS`, GBK, GB18030, Big5, UHC): the
/// bytes then show an ASCII character the origin does not read, so reading
/// them raw can only over-detect, never miss. ISO-2022 and HZ fail the rule,
/// since an escape between `SEL` and `ECT` is dropped on decoding and the
/// origin reads `SELECT`; so do UTF-7 and the EBCDIC pages. Those, and names
/// not listed here, are refused.
///
/// The names are the WHATWG Encoding Standard labels of the passing
/// encodings, with the IANA and vendor aliases origins also accept.
pub(in crate::checks) fn ascii_compatible(name: &str) -> bool {
    PASS_THROUGH.contains(&name)
        || ["iso-8859-", "iso_8859-", "iso8859-", "iso8859"]
            .iter()
            .any(|prefix| numbered(name, prefix, 1..=16))
        || numbered(name, "latin", 1..=10)
        || ["windows-", "cp", "x-cp"]
            .iter()
            .any(|prefix| numbered(name, prefix, 1250..=1258))
}

/// The charset names [`ascii_compatible`] passes besides the numbered
/// ISO-8859, `latin` and windows-125x families, by encoding.
const PASS_THROUGH: &[&str] = &[
    // `iconv-lite`'s name for ISO-8859-1 (unknown to the other origins,
    // which then read their ASCII-compatible default).
    "binary",
    // UTF-8.
    "utf-8",
    "utf8",
    "unicode-1-1-utf-8",
    "unicode11utf8",
    "unicode20utf8",
    "x-unicode20utf8",
    // US-ASCII and ISO-8859-1, which WHATWG reads as windows-1252.
    "us-ascii",
    "ascii",
    "ansi_x3.4-1968",
    "cp819",
    "ibm819",
    "csisolatin1",
    "iso-ir-100",
    "iso_8859-1:1987",
    "l1",
    // ISO-8859-2 to ISO-8859-16 under their other labels.
    "csisolatin2",
    "iso-ir-101",
    "iso_8859-2:1987",
    "l2",
    "csisolatin3",
    "iso-ir-109",
    "iso_8859-3:1988",
    "l3",
    "csisolatin4",
    "iso-ir-110",
    "iso_8859-4:1988",
    "l4",
    "csisolatincyrillic",
    "cyrillic",
    "iso-ir-144",
    "iso_8859-5:1988",
    "arabic",
    "asmo-708",
    "csiso88596e",
    "csiso88596i",
    "csisolatinarabic",
    "ecma-114",
    "iso-8859-6-e",
    "iso-8859-6-i",
    "iso-ir-127",
    "iso_8859-6:1987",
    "csisolatingreek",
    "ecma-118",
    "elot_928",
    "greek",
    "greek8",
    "iso-ir-126",
    "iso_8859-7:1987",
    "sun_eu_greek",
    "csiso88598e",
    "csisolatinhebrew",
    "hebrew",
    "iso-8859-8-e",
    "iso-ir-138",
    "iso_8859-8:1988",
    "visual",
    "csiso88598i",
    "iso-8859-8-i",
    "logical",
    "csisolatin5",
    "iso-ir-148",
    "iso_8859-9:1989",
    "l5",
    "csisolatin6",
    "iso-ir-157",
    "l6",
    "csisolatin9",
    "l9",
    // IBM866, the DOS Cyrillic page.
    "ibm866",
    "866",
    "cp866",
    "csibm866",
    // Mac Roman and Mac Cyrillic.
    "macintosh",
    "mac",
    "csmacintosh",
    "x-mac-roman",
    "x-mac-cyrillic",
    "x-mac-ukrainian",
    // KOI8-R and KOI8-U.
    "koi8-r",
    "koi8_r",
    "koi8",
    "koi",
    "cskoi8r",
    "koi8-u",
    "koi8-ru",
    // Thai: TIS-620 and windows-874 (ISO-8859-11 is numbered).
    "tis-620",
    "windows-874",
    "dos-874",
    // Shift_JIS and Microsoft's code page 932.
    "shift_jis",
    "shift-jis",
    "sjis",
    "x-sjis",
    "ms_kanji",
    "csshiftjis",
    "windows-31j",
    "cp932",
    "ms932",
    // EUC-JP.
    "euc-jp",
    "x-euc-jp",
    "cseucpkdfmtjapanese",
    // EUC-KR and its extension, code page 949.
    "euc-kr",
    "cseuckr",
    "csksc56011987",
    "iso-ir-149",
    "korean",
    "ks_c_5601-1987",
    "ks_c_5601-1989",
    "ksc5601",
    "ksc_5601",
    "windows-949",
    "cp949",
    // GBK, GB2312 and GB18030.
    "gbk",
    "x-gbk",
    "gb2312",
    "gb_2312",
    "gb_2312-80",
    "csgb2312",
    "csiso58gb231280",
    "iso-ir-58",
    "chinese",
    "gb18030",
    // Big5 and Big5-HKSCS.
    "big5",
    "big5-hkscs",
    "cn-big5",
    "csbig5",
    "x-x-big5",
];

/// Whether a part whose `Content-Type` value is `value` is refused as
/// `part_charset`, and whether a request whose `Content-Type` is
/// `request` is: the alias sweep's check that both follow the shared rule.
#[cfg(test)]
pub(in crate::checks) fn refuses_charset(value: &[u8], request: &str) -> (bool, bool) {
    (
        field_decode(Some(value), None).is_err(),
        MultipartScanner::new("b", Some(request)).request_refused,
    )
}

/// Every name of [`PASS_THROUGH`] and of the numbered families
/// [`ascii_compatible`] passes, for the alias sweep.
#[cfg(test)]
pub(in crate::checks) fn pass_through_names() -> impl Iterator<Item = String> {
    let numbered = ["iso-8859-", "iso_8859-", "iso8859-", "iso8859"]
        .iter()
        .flat_map(|prefix| (1..=16).map(move |n| format!("{prefix}{n}")))
        .chain((1..=10).map(|n| format!("latin{n}")))
        .chain(
            ["windows-", "cp", "x-cp"]
                .iter()
                .flat_map(|prefix| (1250..=1258).map(move |n| format!("{prefix}{n}"))),
        );
    PASS_THROUGH.iter().map(|name| (*name).to_owned()).chain(numbered)
}

/// Whether `name` is `prefix` and a number in `range`, written in decimal
/// digits without a leading zero.
fn numbered(name: &str, prefix: &str, range: std::ops::RangeInclusive<u16>) -> bool {
    name.strip_prefix(prefix).is_some_and(|number| {
        !number.starts_with('0')
            && number.bytes().all(|b| b.is_ascii_digit())
            && number.parse::<u16>().is_ok_and(|number| range.contains(&number))
    })
}

/// Whether a `_charset_` field's value leaves every part without a `charset`
/// read as its bytes: empty, or an ASCII-compatible name, quoted or not.
fn is_default_charset(value: &[u8]) -> bool {
    let value = value.trim_ascii();
    let value = value
        .strip_prefix(b"\"")
        .and_then(|inner| inner.strip_suffix(b"\""))
        .map_or(value, <[u8]>::trim_ascii);
    value.is_empty()
        || (value.len() <= MAX_CHARSET_NAME_BYTES
            && std::str::from_utf8(value).is_ok_and(|name| ascii_compatible(&name.to_ascii_lowercase())))
}

/// Resumable scanner for one request's `multipart/*` body.
#[derive(Debug, Clone)]
pub struct MultipartScanner {
    /// `--` and the boundary.
    delimiter: Vec<u8>,
    /// The search table of `delimiter`: for each prefix, the length of its
    /// longest proper prefix that is also its suffix.
    fallback: Vec<usize>,
    /// The substring searcher of `delimiter`, for the bytes no partial
    /// occurrence carried from before them reaches into.
    finder: memmem::Finder<'static>,
    /// How much of the delimiter ends the body bytes read so far outside
    /// delimiter lines, in every phase, so an occurrence a window edge cuts
    /// is still found. An LF is never part of the delimiter, so it is 0 at
    /// every line start.
    text_match: usize,
    phase: Phase,
    head: Head,
    /// The bytes of the current line while it may still be a delimiter line.
    line: Vec<u8>,
    /// Absolute offset of the current line's first byte.
    line_at: u64,
    /// The body's line-break style: the line break of its first delimiter
    /// line, fixed from then on.
    style: Option<Break>,
    /// The line break before the current line; none before the body's first.
    line_break: Option<Break>,
    /// In a field: the line break before the current line. RFC 2046 makes it
    /// part of the delimiter, so it is released to the value only once the
    /// line proves not to be one.
    held: &'static [u8],
    /// The last body byte read was a CR, so an LF next ends a CRLF. A field
    /// withholds that CR from its value until the next byte says whether it
    /// starts the line break.
    last_cr: bool,
    header: HeaderBlock,
    /// Absolute offset of the open header block's first byte.
    header_at: u64,
    field: Field,
    /// The preamble or epilogue text being shown.
    text: Fragment,
    /// The raw text shown after a strict error.
    raw: Fragment,
    /// Parts opened so far in this request.
    parts: u32,
    /// Whether a part header block has completed, or been cut short.
    opening: Opening,
    /// The first strict error and its offset.
    strict: Option<(StrictError, u64)>,
    /// `strict` was handed over.
    reported: bool,
    /// The caller skipped bytes up to this offset; applied by the next feed.
    gap: Option<u64>,
    /// Absolute offset of the next byte.
    pos: u64,
    /// The request's `charset`, when it is UTF-16 or UTF-32: the charset of
    /// every field without one of its own.
    request: Option<WideCharset>,
    /// The request's `charset` is one the scanner cannot read: the first
    /// feed refuses the body at offset 0.
    request_refused: bool,
}

impl MultipartScanner {
    /// A scanner for the envelope `boundary` delimits.
    ///
    /// `boundary` is the declared value, unquoted. One that cannot delimit
    /// lines (empty, longer than RFC 2046 allows, or holding a line break)
    /// leaves the scanner reading the body raw; [`super::boundary`] refuses
    /// such a header on its own. `content_type` is the request's
    /// `Content-Type`: its `charset` is read as a field part's is (see
    /// [`field_decode`]), and one the scanner cannot read refuses the body.
    pub fn new(boundary: &str, content_type: Option<&str>) -> Self {
        let request = content_type.map_or(Declaration::Undeclared, |value| declaration(value.as_bytes()));
        let usable = !boundary.is_empty() && boundary.len() <= MAX_BOUNDARY_LEN && !boundary.contains(['\r', '\n']);
        let mut delimiter = Vec::with_capacity(boundary.len().saturating_add(2));
        delimiter.extend_from_slice(b"--");
        delimiter.extend_from_slice(boundary.as_bytes());
        let fallback = fallback(&delimiter);
        let finder = memmem::Finder::new(&delimiter).into_owned();
        Self {
            delimiter,
            fallback,
            finder,
            text_match: 0,
            phase: if usable { Phase::Preamble } else { Phase::Raw },
            head: Head::Prefix(0),
            line: Vec::new(),
            line_at: 0,
            style: None,
            line_break: None,
            held: b"",
            last_cr: false,
            header: HeaderBlock::default(),
            header_at: 0,
            field: Field::default(),
            text: Fragment::default(),
            raw: Fragment::default(),
            parts: 0,
            opening: Opening::None,
            strict: None,
            reported: false,
            gap: None,
            pos: 0,
            request: match request {
                Declaration::Wide(declared) => Some(declared),
                Declaration::Undeclared | Declaration::Bytes | Declaration::Refused(_) => None,
            },
            request_refused: matches!(request, Declaration::Refused(_)),
        }
    }

    /// Feed the body bytes not fed before, `new[0]` sitting at absolute
    /// offset `abs`, and return what this window shows the rules.
    ///
    /// A request `charset` the scanner refuses is refused at offset 0 with
    /// the first body bytes, like every other body-level error, so a request
    /// is counted once: a call without any (the header phase) leaves it to
    /// [`refuse_request_charset`].
    pub fn feed(&mut self, new: &[u8], abs: u64) -> MultipartWindow {
        let mut out = Out::default();
        if !new.is_empty() && mem::take(&mut self.request_refused) {
            self.refuse_charset(0, &mut out);
        }
        if let Some(at) = self.gap.take() {
            self.fail(StrictError::WindowDesync, at, &mut out);
        }
        self.pos = abs;
        let mut rest = new;
        while !rest.is_empty() {
            let used = self.step(rest, &mut out).max(1).min(rest.len());
            rest = rest.get(used..).unwrap_or_default();
            self.pos = self.pos.saturating_add(len_u64(used));
            if self.no_delimiter_within_reach() {
                self.fail(StrictError::NoParts, NO_PARTS_WITHIN, &mut out);
            }
        }
        self.end_of_window(&mut out);
        out.window.partless = match self.opening {
            Opening::None => self.phase != Phase::Epilogue,
            Opening::Opened => false,
        };
        if !self.reported && self.strict.is_some() {
            out.window.strict = self.strict;
            self.reported = true;
        }
        out.finish()
    }

    /// The caller skipped the body bytes before `abs`: the parse cannot
    /// continue, and the rest of the body is read raw.
    pub const fn desync(&mut self, abs: u64) {
        if self.gap.is_none() {
            self.gap = Some(abs);
        }
    }

    /// Still in the preamble, and no line that starts within the first
    /// [`NO_PARTS_WITHIN`] bytes can be a delimiter line any more: the line
    /// being read is not one, or it starts past that point.
    fn no_delimiter_within_reach(&self) -> bool {
        self.phase == Phase::Preamble
            && self.pos >= NO_PARTS_WITHIN
            && (self.head == Head::Body || self.line_at >= NO_PARTS_WITHIN)
    }

    /// Consume some bytes from the front of `rest`; at least one.
    fn step(&mut self, rest: &[u8], out: &mut Out) -> usize {
        if self.phase == Phase::Raw {
            self.raw.push(rest, Sink::Raw, out);
            return rest.len();
        }
        let Some(&b) = rest.first() else {
            return 0;
        };
        match self.head {
            Head::Body => self.run(rest, out),
            Head::Prefix(n) if self.delimiter.get(n) == Some(&b) => {
                self.line.push(b);
                let n = n.saturating_add(1);
                if n < self.delimiter.len() {
                    self.head = Head::Prefix(n);
                } else if self.phase == Phase::Epilogue {
                    // PHP goes on parsing after the close, and it takes any
                    // line that starts with the delimiter for one.
                    self.fail(StrictError::DelimiterAfterClose, self.line_at, out);
                } else if self.style.is_some() && self.line_break != self.style {
                    // After the first delimiter line, the delimiter starts a
                    // line only after the body's own line break: parsers
                    // that end a line at a bare LF and parsers that need CRLF
                    // throughout split such a body in different places.
                    self.fail(StrictError::InvalidDelimiter, self.line_at, out);
                } else {
                    self.head = Head::Full;
                }
                1
            }
            Head::Prefix(_) => self.diverge(rest, out),
            Head::Full => match b {
                b'-' => {
                    self.line.push(b);
                    self.head = Head::Dash;
                    1
                }
                b'\r' => {
                    self.line.push(b);
                    self.head = Head::Cr;
                    1
                }
                b'\n' => self.delimiter_line_end(Break::Lf, rest, out),
                _ => self.invalid_delimiter(rest, out),
            },
            Head::Dash if b == b'-' => {
                self.line.push(b);
                self.delimiter_line(true, out);
                1
            }
            Head::Cr if b == b'\n' => self.delimiter_line_end(Break::Crlf, rest, out),
            Head::Close => match b {
                b'\r' => {
                    self.line.push(b);
                    self.head = Head::CloseCr;
                    1
                }
                b'\n' => self.close_line_end(Break::Lf, rest, out),
                _ => self.invalid_delimiter(rest, out),
            },
            Head::CloseCr if b == b'\n' => self.close_line_end(Break::Crlf, rest, out),
            Head::Dash | Head::Cr | Head::CloseCr => self.invalid_delimiter(rest, out),
        }
    }

    /// Whether a delimiter line may end in `brk`: the first one sets the
    /// body's style, and every later one ends in it.
    fn in_style(&self, brk: Break) -> bool {
        self.style.is_none_or(|style| style == brk)
    }

    /// The LF that ends a delimiter line whose line break is `brk`, refused
    /// in the other style.
    fn delimiter_line_end(&mut self, brk: Break, rest: &[u8], out: &mut Out) -> usize {
        if !self.in_style(brk) {
            return self.invalid_delimiter(rest, out);
        }
        self.style = Some(brk);
        self.line_break = Some(brk);
        self.line.push(b'\n');
        self.delimiter_line(false, out);
        1
    }

    /// The LF that ends the close delimiter's line, refused in the other
    /// style: the epilogue starts at the next byte.
    fn close_line_end(&mut self, brk: Break, rest: &[u8], out: &mut Out) -> usize {
        if !self.in_style(brk) {
            return self.invalid_delimiter(rest, out);
        }
        self.style = Some(brk);
        self.line_break = Some(brk);
        self.line.clear();
        self.head = Head::Prefix(0);
        self.line_at = self.pos.saturating_add(1);
        1
    }

    /// The current line starts with the whole delimiter but is neither a
    /// delimiter line nor the close: the line break (CRLF or LF) must follow
    /// at once, after `--` for the close. `ModSecurity` refuses anything else,
    /// transport padding included, and so does this scanner, with `rest` read
    /// raw: an origin that compares delimiter lines as C strings, or by
    /// prefix, reads a delimiter where the rules read data (PHP does), and
    /// one that refuses a padded line skips lines past it, through what the
    /// rules read as a part, to a delimiter line its 5 KiB line buffer cuts
    /// out of the middle of one (PHP does).
    fn invalid_delimiter(&mut self, rest: &[u8], out: &mut Out) -> usize {
        self.fail(StrictError::InvalidDelimiter, self.line_at, out);
        self.raw.push(rest, Sink::Raw, out);
        rest.len()
    }

    /// The current line is not a delimiter line: the line break before it and
    /// its head are ordinary bytes of the current phase, and `rest` continues
    /// the line.
    fn diverge(&mut self, rest: &[u8], out: &mut Out) -> usize {
        // Only a field holds the line break, and the search read it already:
        // it left nothing of the delimiter open.
        let held = mem::take(&mut self.held);
        if self.phase == Phase::FieldBody {
            self.field_push(held, out);
        }
        let line = mem::take(&mut self.line);
        self.data(&line, self.line_at, None, out);
        self.line = line;
        self.line.clear();
        self.head = Head::Body;
        self.run(rest, out)
    }

    /// Read the rest of a line that is not a delimiter line, up to and
    /// including its LF.
    fn run(&mut self, rest: &[u8], out: &mut Out) -> usize {
        let eol = rest.iter().position(|&b| b == b'\n');
        let used = eol.map_or(rest.len(), |at| at.saturating_add(1));
        let run = rest.get(..used).unwrap_or(rest);
        let brk = eol.map(|at| {
            let cr = at
                .checked_sub(1)
                .map_or(self.last_cr, |before| rest.get(before) == Some(&b'\r'));
            if cr { Break::Crlf } else { Break::Lf }
        });
        self.data(run, self.pos, brk, out);
        if let Some(brk) = brk
            && self.phase != Phase::Raw
        {
            self.head = Head::Prefix(0);
            self.line_at = self.pos.saturating_add(len_u64(used));
            self.line_break = Some(brk);
        }
        used
    }

    /// Bytes of the current phase outside a delimiter line, `bytes[0]` at
    /// absolute offset `at`; when `brk` is set they end a line with that line
    /// break. They are searched for the delimiter first, in every phase: it
    /// may stand nowhere but at the start of a line, where it is a delimiter
    /// line or refused on its own. PHP reads the preamble and the epilogue
    /// through a 5 KiB buffer, so it may read a delimiter line in the middle
    /// of one of their lines; Werkzeug and Django split a part at the
    /// delimiter after a bare CR, and Django at the delimiter anywhere.
    fn data(&mut self, bytes: &[u8], at: u64, brk: Option<Break>, out: &mut Out) {
        if bytes.is_empty() {
            return;
        }
        if self.phase == Phase::Raw {
            self.raw.push(bytes, Sink::Raw, out);
            return;
        }
        let withheld = mem::take(&mut self.last_cr);
        let Some(end) = self.find_delimiter(bytes) else {
            self.read(bytes, brk, withheld, out);
            self.last_cr = brk.is_none() && bytes.last() == Some(&b'\r');
            return;
        };
        let (head, tail) = bytes.split_at_checked(end).unwrap_or((bytes, &[]));
        self.read(head, None, withheld, out);
        let start = at
            .saturating_add(len_u64(end))
            .saturating_sub(len_u64(self.delimiter.len()));
        self.fail(StrictError::EmbeddedDelimiter, start, out);
        self.raw.push(tail, Sink::Raw, out);
    }

    /// Bytes the search let through, read by the current phase. `withheld`:
    /// the bytes read before them ended in a CR, which a field withholds.
    fn read(&mut self, bytes: &[u8], brk: Option<Break>, withheld: bool, out: &mut Out) {
        match self.phase {
            Phase::Preamble | Phase::Epilogue => self.text.push(bytes, Sink::Text, out),
            Phase::Headers => self.header_bytes(bytes, brk, out),
            Phase::FieldBody => self.field_bytes(bytes, brk, withheld, out),
            Phase::Raw => self.raw.push(bytes, Sink::Raw, out),
            // File content is never copied (upstream's rule, see the module
            // documentation of `super`): it is only searched, and counted.
            Phase::FileBody => {
                out.window.file_bytes = out.window.file_bytes.saturating_add(len_u64(bytes.len()));
            }
        }
    }

    /// Carry the delimiter search through `bytes`: the length of the head of
    /// `bytes` that completes an occurrence, if one does. Inlined into its
    /// caller, as the per-line cost of a line-heavy body depends on it.
    #[inline]
    fn find_delimiter(&mut self, bytes: &[u8]) -> Option<usize> {
        // Bytes no longer than the delimiter, such as a line of a line-heavy
        // body, are stepped through one at a time: cheaper than the substring
        // searcher, and kept in this shape, which measured fastest there.
        if bytes.len() <= self.delimiter.len() {
            for (i, &b) in bytes.iter().enumerate() {
                let mut k = self.text_match;
                while k > 0 && self.delimiter.get(k) != Some(&b) {
                    k = self.fallback.get(k.saturating_sub(1)).copied().unwrap_or(0);
                }
                if self.delimiter.get(k) == Some(&b) {
                    k = k.saturating_add(1);
                }
                if k >= self.delimiter.len() {
                    self.text_match = 0;
                    return Some(i.saturating_add(1));
                }
                self.text_match = k;
            }
            return None;
        }
        match search(&self.delimiter, &self.fallback, &self.finder, self.text_match, bytes) {
            Ok(end) => {
                self.text_match = 0;
                Some(end)
            }
            Err(open) => {
                self.text_match = open;
                None
            }
        }
    }

    /// Field bytes up to and including a line's LF (whose line break is
    /// `brk`), or up to the window end. The line break before a possible
    /// delimiter is held, not appended, and so is a CR at the window end
    /// until the next byte says whether it starts one (`withheld`: the CR the
    /// bytes before these ended in).
    fn field_bytes(&mut self, run: &[u8], brk: Option<Break>, withheld: bool, out: &mut Out) {
        let data = match brk {
            Some(brk) => {
                self.held = brk.bytes();
                run.strip_suffix(b"\n").unwrap_or(run)
            }
            None => run,
        };
        // The LF alone: a CR withheld before it belongs to its line break.
        let Some((&last, init)) = data.split_last() else {
            return;
        };
        if withheld {
            self.field_push(b"\r", out);
        }
        let data = if last == b'\r' { init } else { data };
        self.field_push(data, out);
        // A CR withheld at the window end from a value refused just now is
        // raw text like the rest.
        if brk.is_none() && last == b'\r' && self.phase == Phase::Raw {
            self.raw.push(b"\r", Sink::Raw, out);
        }
    }

    /// Bytes of the open field's value. A value that stops being well-formed
    /// text in the reading it is held to refuses its part, and the bytes
    /// from then on, these included when the refusal came first, are raw.
    fn field_push(&mut self, bytes: &[u8], out: &mut Out) {
        if self.phase != Phase::FieldBody {
            self.raw.push(bytes, Sink::Raw, out);
            return;
        }
        self.field.push(bytes, out);
        if self.field.malformed() {
            self.refuse_charset(self.field.at, out);
        }
    }

    /// [`StrictError::PartCharset`] at `at`, counted.
    fn refuse_charset(&mut self, at: u64, out: &mut Out) {
        metrics::record_budget_event(BudgetEvent::MultipartPartCharset);
        self.fail(StrictError::PartCharset, at, out);
    }

    /// Header-block bytes up to and including a line's LF (whose line break
    /// is `brk`), or up to the window end. Every header line, and the empty
    /// line that ends the block, ends in the body's line-break style: a
    /// parser that needs CRLF throughout reads a line on past a bare LF,
    /// where PHP and Werkzeug end it, so each reads other headers.
    fn header_bytes(&mut self, run: &[u8], brk: Option<Break>, out: &mut Out) {
        self.header.buf.extend_from_slice(run);
        if !self.check_header_line(run, out) {
            return;
        }
        let Some(brk) = brk else {
            self.check_header_bytes(out);
            return;
        };
        if Some(brk) != self.style {
            self.fail(StrictError::InvalidPartHeader, self.header_at, out);
            return;
        }
        let line = self.header.buf.get(self.header.line_start..).unwrap_or_default();
        let without_lf = line.strip_suffix(b"\n").unwrap_or(line);
        let content = without_lf.strip_suffix(b"\r").unwrap_or(without_lf);
        if content.is_empty() {
            self.end_header_block(out);
            return;
        }
        let line_break = line.len().saturating_sub(content.len());
        self.header.lines = self.header.lines.saturating_add(1);
        self.header.complete = self.header.buf.len();
        self.header.last_break = line_break;
        self.header.line_start = self.header.buf.len();
        if self.header.lines > MAX_PART_HEADER_LINES {
            metrics::record_budget_event(BudgetEvent::MultipartPartHeaderLinesExceeded);
            self.fail(StrictError::PartHeaderLines, self.header_at, out);
            return;
        }
        self.check_header_bytes(out);
    }

    /// The rules on the header line being read, checked as its bytes arrive
    /// (`new` the latest of them), so a block fails at the same byte whatever
    /// window edge cuts it: no NUL, and no line over
    /// [`MAX_PART_HEADER_LINE_BYTES`]. `false` when the block failed.
    fn check_header_line(&mut self, new: &[u8], out: &mut Out) -> bool {
        let reason = if new.contains(&0) {
            StrictError::InvalidPartHeader
        } else if self.header.line_len() > MAX_PART_HEADER_LINE_BYTES {
            StrictError::PartHeaderLineBytes
        } else {
            return true;
        };
        self.fail(reason, self.header_at, out);
        false
    }

    fn check_header_bytes(&mut self, out: &mut Out) {
        if self.phase == Phase::Headers && self.header.measured() > MAX_PART_HEADER_BYTES {
            metrics::record_budget_event(BudgetEvent::MultipartPartHeaderBytesExceeded);
            self.fail(StrictError::PartHeaderBytes, self.header_at, out);
        }
    }

    /// The empty line ended the header block: show it, and open the part's
    /// payload as a file or a field.
    fn end_header_block(&mut self, out: &mut Out) {
        let header = mem::take(&mut self.header);
        let block = header.block();
        let mut disposition = None;
        let mut content_type = None;
        let mut invalid = None;
        for line in block.split(|&b| b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                continue;
            }
            out.window.part_headers.push(text(line).into_owned());
            if invalid.is_some() {
                continue;
            }
            match is_disposition(line) {
                // PHP binds the first, other parsers the last.
                Ok(true) if disposition.is_some() => invalid = Some(StrictError::InvalidPartHeader),
                Ok(true) => disposition = Some(line),
                // Two `Content-Type` lines refuse a field part (below): the
                // first and the last name different charsets.
                Ok(false) => {
                    if let Some(value) = content_type_value(line) {
                        content_type = Some(match content_type {
                            None => value,
                            Some(_) => Err(StrictError::InvalidPartHeader),
                        });
                    }
                }
                Err(error) => invalid = Some(error),
            }
        }
        // The quoted parameter values are the only part of the envelope an
        // `ARGS`-family rule sees upstream, and they reach `REQUEST_BODY`.
        for quoted in block.split(|&b| b == b'"').skip(1).step_by(2) {
            out.body(&text(quoted));
        }
        let read = match (invalid, disposition) {
            (Some(error), _) => Err(error),
            (None, Some(line)) => disposition_params(line),
            (None, None) => Ok(Disposition::default()),
        };
        // A header block PHP reads differently is refused; its lines were
        // shown, and its payload is read raw.
        let Disposition {
            name,
            filename,
            filename_star,
        } = match read {
            Ok(read) => read,
            Err(error) => {
                self.fail(error, self.header_at, out);
                return;
            }
        };
        self.opening = Opening::Opened;
        if let Some(filename) = filename {
            // PHP reads `filename`, an RFC 6266 reader `filename*`: the
            // file-name rules see both.
            out.window.files.push(text(filename).into_owned());
            if let Some(star) = filename_star {
                out.window.files.push(star.into_owned());
            }
            if let Some(name) = name {
                out.window.files_names.push(text(name).into_owned());
            }
            // busboy, and formidable without a part `Content-Type`, read a
            // part with an empty file name as a field: its content is read
            // as one too.
            if !filename.is_empty() {
                self.phase = Phase::FileBody;
                return;
            }
        }
        let request = self.request;
        let decode = match content_type
            .transpose()
            .and_then(|content_type| field_decode(content_type, request))
        {
            Ok(decode) => decode,
            Err(StrictError::PartCharset) => {
                self.refuse_charset(self.header_at, out);
                return;
            }
            Err(error) => {
                self.fail(error, self.header_at, out);
                return;
            }
        };
        let default_charset = name
            .is_some_and(|name| name.eq_ignore_ascii_case(b"_charset_"))
            .then(Vec::new);
        self.field = Field {
            name: name.map(|name| text(name).into_owned()),
            value: Fragment::default(),
            decode,
            at: self.header_at,
            default_charset,
        };
        self.phase = Phase::FieldBody;
    }

    /// A complete delimiter line (`close`: the close delimiter) at a true line
    /// start, never in the epilogue. Its bytes are in `self.line`.
    ///
    /// One that cuts a header block short is refused, as `ModSecurity` flags
    /// `MULTIPART_INVALID_PART`: PHP reads the block on across the delimiter
    /// line and the next block's lines, and files the next payload under the
    /// cut block's `name`, where no rule sees it as that field.
    fn delimiter_line(&mut self, close: bool, out: &mut Out) {
        let at = self.line_at;
        if self.phase == Phase::Headers {
            self.fail(StrictError::InvalidPartHeader, self.header_at, out);
            return;
        }
        if self.phase == Phase::FieldBody && !self.field.end(out) {
            self.refuse_charset(self.field.at, out);
            return;
        }
        self.text_match = 0;
        self.held = b"";
        self.end_part(out);
        if close {
            // Everything after the close line is epilogue. The line itself
            // runs on to its line break, and its bytes stay in `self.line`
            // until then.
            self.phase = Phase::Epilogue;
            self.head = Head::Close;
            return;
        }
        self.line.clear();
        self.phase = Phase::Headers;
        self.header = HeaderBlock::default();
        self.parts = self.parts.saturating_add(1);
        if self.parts > MAX_PARTS {
            self.fail(StrictError::Parts, at, out);
            return;
        }
        self.head = Head::Prefix(0);
        self.line_at = self.pos.saturating_add(1);
        self.header_at = self.line_at;
    }

    /// A delimiter line ends the preamble or the open part.
    fn end_part(&mut self, out: &mut Out) {
        match self.phase {
            Phase::Preamble => self.text.finish(Sink::Text, out),
            Phase::FieldBody => mem::take(&mut self.field).finish(out),
            // Nothing of these is held, the epilogue never ends, and a header
            // block a delimiter line cuts short fails before it gets here.
            Phase::Headers | Phase::FileBody | Phase::Epilogue | Phase::Raw => {}
        }
    }

    /// Latch `reason` (if it is the first) and read the rest of the body raw,
    /// starting with whatever was in flight: the open field's last bytes as
    /// its final fragment, an unfinished header block, the preamble or
    /// epilogue text (whose fragment the raw text continues), and the line
    /// head.
    fn fail(&mut self, reason: StrictError, at: u64, out: &mut Out) {
        if self.strict.is_none() {
            self.strict = Some((reason, at));
        }
        match self.phase {
            Phase::FieldBody => {
                let mut field = mem::take(&mut self.field);
                if mem::take(&mut self.last_cr) {
                    field.push(b"\r", out);
                }
                field.finish(out);
            }
            Phase::Headers => {
                let block = mem::take(&mut self.header).buf;
                self.raw.push(&block, Sink::Raw, out);
            }
            Phase::Preamble | Phase::Epilogue => self.raw = mem::take(&mut self.text),
            // Nothing of these is held, or it is already raw.
            Phase::FileBody | Phase::Raw => {}
        }
        let held = mem::take(&mut self.held);
        let line = mem::take(&mut self.line);
        self.raw.push(held, Sink::Raw, out);
        self.raw.push(&line, Sink::Raw, out);
        self.phase = Phase::Raw;
        self.head = Head::Body;
    }

    /// Every byte that arrived in this window and is shown at all is shown
    /// in it.
    fn end_of_window(&mut self, out: &mut Out) {
        match self.phase {
            Phase::FieldBody => self.field.flush(out),
            Phase::Preamble | Phase::Epilogue => self.text.flush(Sink::Text, out),
            Phase::Raw => self.raw.flush(Sink::Raw, out),
            // Nothing is open in these.
            Phase::Headers | Phase::FileBody => {}
        }
    }

    /// Heap the scanner holds between windows: the capacity of its buffers,
    /// which a flush drains without shrinking. Exists so tests can pin the
    /// memory bound.
    #[cfg(test)]
    pub fn retained_bytes(&self) -> usize {
        [
            self.delimiter.capacity(),
            self.fallback.capacity().saturating_mul(size_of::<usize>()),
            self.finder.needle().len(),
            self.line.capacity(),
            self.held.len(),
            self.header.buf.capacity(),
            self.field.name.as_ref().map_or(0, String::capacity),
            self.field.value.buf.capacity(),
            self.field.decode.retained_bytes(),
            self.field.default_charset.as_ref().map_or(0, Vec::capacity),
            self.text.buf.capacity(),
            self.raw.buf.capacity(),
        ]
        .iter()
        .sum()
    }
}

/// The search table of `needle` (Knuth-Morris-Pratt): entry `i` is the
/// length of the longest proper prefix of `needle[..=i]` that is also its
/// suffix.
fn fallback(needle: &[u8]) -> Vec<usize> {
    let mut table = vec![0; needle.len()];
    let mut k = 0usize;
    for (i, &b) in needle.iter().enumerate().skip(1) {
        while k > 0 && needle.get(k) != Some(&b) {
            k = table.get(k.saturating_sub(1)).copied().unwrap_or(0);
        }
        if needle.get(k) == Some(&b) {
            k = k.saturating_add(1);
        }
        if let Some(slot) = table.get_mut(i) {
            *slot = k;
        }
    }
    table
}

/// Resume the search of `needle` (whose search table is `fallback` and
/// substring searcher `finder`) through `hay`, after bytes that end in the
/// first `open` bytes of `needle`: `Ok` with the length of the head of `hay`
/// that completes the first occurrence, else `Err` with how much of `needle`
/// `hay` leaves open.
///
/// The result is the search table's, stepped one byte at a time, but only
/// the bytes an occurrence open before `hay` may still complete, and the
/// last `needle.len() - 1`, are stepped: an occurrence that starts in `hay`
/// is the substring searcher's to find, and what is left open at the end
/// lies in those last bytes.
#[inline(never)]
fn search(
    needle: &[u8],
    fallback: &[usize],
    finder: &memmem::Finder<'_>,
    open: usize,
    hay: &[u8],
) -> Result<usize, usize> {
    // While `open` exceeds the bytes stepped, the longest open occurrence
    // started before `hay`; from then on, every open one starts in `hay`, at
    // `at - open` or later.
    let mut open = open;
    let mut at = 0usize;
    while open > at {
        let Some(&b) = hay.get(at) else {
            return Err(open);
        };
        open = advance(needle, fallback, open, b);
        at = at.saturating_add(1);
        if open >= needle.len() {
            return Ok(at);
        }
    }
    let from = at.saturating_sub(open);
    let rest = hay.get(from..).unwrap_or_default();
    if let Some(start) = finder.find(rest) {
        return Ok(from.saturating_add(start).saturating_add(needle.len()));
    }
    // No occurrence: what is left open is a suffix of `hay` shorter than
    // `needle`, and starts at `from` or later. Stepped from nothing open, a
    // byte that cannot start `needle` leaves nothing open.
    let tail = hay.len().saturating_sub(needle.len().saturating_sub(1)).max(from);
    let tail = hay.get(tail..).unwrap_or_default();
    let Some(first) = needle.first().and_then(|&b| memchr::memchr(b, tail)) else {
        return Err(0);
    };
    let tail = tail.get(first..).unwrap_or_default();
    Err(tail.iter().fold(0, |open, &b| advance(needle, fallback, open, b)))
}

/// One step of the search table: how much of `needle` is open after `b`,
/// when `open` bytes of it were before.
fn advance(needle: &[u8], fallback: &[usize], open: usize, b: u8) -> usize {
    let mut k = open;
    while k > 0 && needle.get(k) != Some(&b) {
        k = fallback.get(k.saturating_sub(1)).copied().unwrap_or(0);
    }
    if needle.get(k) == Some(&b) {
        k = k.saturating_add(1);
    }
    k
}

/// `usize` to `u64`, saturating (lossless on every supported target).
fn len_u64(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;
    use crate::checks::body_processors::StructuredBodyScanner;

    const B: &str = "b";

    const NO_STRICT: [(StrictError, u64); 0] = [];

    /// Every member of every window, and the strict error.
    #[derive(Debug, Default)]
    struct Run {
        args: Vec<(String, String)>,
        files: Vec<String>,
        files_names: Vec<String>,
        part_headers: Vec<String>,
        bodies: Vec<String>,
        strict: Vec<(StrictError, u64)>,
        partless: bool,
        max_retained: usize,
    }

    impl Run {
        fn add(&mut self, window: MultipartWindow) {
            self.args.extend(window.args);
            self.files.extend(window.files);
            self.files_names.extend(window.files_names);
            self.part_headers.extend(window.part_headers);
            self.bodies.push(window.body);
            self.strict.extend(window.strict);
            self.partless = window.partless;
        }

        fn body(&self) -> String {
            self.bodies.join("\n")
        }
    }

    /// Cut `body` the way the gateway does, `step` new bytes per window
    /// repeating up to `overlap` bytes of the one before, and feed each
    /// window's new bytes as `StructuredBodyScanner::feed` does.
    fn scan(boundary: &str, body: &[u8], step: usize, overlap: usize) -> Run {
        scan_request(boundary, None, body, step, overlap)
    }

    /// [`scan`], for a request whose `Content-Type` is `content_type`.
    fn scan_request(boundary: &str, content_type: Option<&str>, body: &[u8], step: usize, overlap: usize) -> Run {
        let mut scanner = MultipartScanner::new(boundary, content_type);
        let mut run = Run::default();
        let mut consumed = 0usize;
        let mut end = 0usize;
        loop {
            let start = end.saturating_sub(overlap.min(step.saturating_sub(1)));
            let next = (end + step).min(body.len());
            let window = body.get(start..next).unwrap();
            let new = window.get(consumed.saturating_sub(start)..).unwrap();
            run.add(scanner.feed(new, u64::try_from(consumed).unwrap()));
            run.max_retained = run.max_retained.max(scanner.retained_bytes());
            consumed = next;
            end = next;
            if end >= body.len() {
                return run;
            }
        }
    }

    fn whole(boundary: &str, body: &[u8]) -> Run {
        scan(boundary, body, body.len().max(1), 0)
    }

    fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
        items.iter().map(|(n, v)| ((*n).to_owned(), (*v).to_owned())).collect()
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    // ── The envelope ─────────────────────────────────────────────────────────

    #[test]
    fn a_browser_form_yields_its_fields_files_and_headers() {
        let body = "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"report.pdf\"\r\n\
                    Content-Type: application/pdf\r\n\r\n%PDF-1.4 hello\r\n\
                    --b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhi\r\n--b--\r\n";
        let run = whole(B, body.as_bytes());
        assert_eq!(run.args, pairs(&[("note", "hi")]));
        assert_eq!(run.files, strings(&["report.pdf"]));
        assert_eq!(run.files_names, strings(&["file"]));
        assert_eq!(
            run.part_headers,
            strings(&[
                "Content-Disposition: form-data; name=\"file\"; filename=\"report.pdf\"",
                "Content-Type: application/pdf",
                "Content-Disposition: form-data; name=\"note\"",
            ])
        );
        assert_eq!(run.body(), "file\nreport.pdf\nnote\nhi", "file content is absent");
        assert_eq!(run.strict, NO_STRICT);
        assert!(!run.partless);
    }

    /// The same bytes are a parameter in a field and withheld in a file, but
    /// not in a part with an empty file name, which some origins read as a
    /// field.
    #[test]
    fn only_a_file_parts_content_is_withheld() {
        let sqlish = "a';-- b || c";
        let field = format!("--b\r\nContent-Disposition: form-data; name=\"doc\"\r\n\r\n{sqlish}\r\n--b--\r\n");
        let run = whole(B, field.as_bytes());
        assert_eq!(run.args, pairs(&[("doc", sqlish)]));
        assert_eq!(run.body(), format!("doc\n{sqlish}"));
        let file = format!(
            "--b\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"q.pdf\"\r\n\r\n{sqlish}\r\n--b--\r\n"
        );
        let run = whole(B, file.as_bytes());
        assert_eq!(run.args, pairs(&[]));
        assert_eq!(run.files, strings(&["q.pdf"]));
        assert!(!run.body().contains(sqlish));
        // An empty file name is a field to busboy, and to formidable without
        // a part `Content-Type`: its content is read as one, in every window
        // split, and the empty name still reaches `FILES`.
        let empty =
            format!("--b\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"\"\r\n\r\n{sqlish}\r\n--b--\r\n");
        let run = whole(B, empty.as_bytes());
        assert_eq!(run.args, pairs(&[("doc", sqlish)]));
        assert_eq!(run.files, strings(&[""]));
        assert_eq!(run.files_names, strings(&["doc"]));
        assert!(run.body().contains(sqlish));
        for step in [empty.len(), 1, 3, 7] {
            let split = scan(B, empty.as_bytes(), step, 0);
            assert_same_modulo_fragments(&run.args, &split.args, &format!("step {step}"));
            assert_eq!(split.files, run.files, "step {step}");
        }
        // An unquoted file name is a file name, as PHP reads it.
        let unquoted =
            format!("--b\r\nContent-Disposition: form-data; name=\"doc\"; filename=q.pdf\r\n\r\n{sqlish}\r\n--b--\r\n");
        let run = whole(B, unquoted.as_bytes());
        assert_eq!(run.args, pairs(&[]));
        assert_eq!(run.files, strings(&["q.pdf"]));
    }

    #[test]
    fn lf_only_line_breaks_parse() {
        let run = whole(B, b"--b\nContent-Disposition: form-data; name=\"f\"\n\nx\ny\n--b--\n");
        assert_eq!(run.args, pairs(&[("f", "x\ny")]));
    }

    /// A header line that ends in a bare LF in a CRLF body is refused at the
    /// block's first byte (R6-1), whatever window edge cuts it: a parser that
    /// needs CRLF throughout reads `X: a\n\r\n` as one line, and the block on
    /// past it.
    #[test]
    fn a_mixed_header_terminator_is_refused() {
        let body = b"--b\r\nContent-Disposition: form-data; name=\"f\"\n\r\nv\r\n--b--";
        for step in [body.len(), 1, 3] {
            let run = scan(B, body, step, 0);
            assert_eq!(run.strict, [(StrictError::InvalidPartHeader, 5)], "step {step}");
            assert!(!run.args.contains(&("f".to_owned(), "v".to_owned())), "step {step}");
        }
    }

    #[test]
    fn empty_headerless_and_nameless_parts() {
        let body = "--b\r\nContent-Disposition: form-data; name=\"empty\"\r\n\r\n\r\n\
                    --b\r\n\r\njust payload\r\n\
                    --b\r\nContent-Disposition: form-data\r\n\r\nnameless\r\n\
                    --b\r\nContent-Disposition: form-data; name=\"last\"\r\n\r\n--b--\r\n";
        let run = whole(B, body.as_bytes());
        assert_eq!(run.args, pairs(&[("empty", ""), ("last", "")]));
        assert_eq!(run.body(), "empty\njust payload\nnameless\nlast");
    }

    /// `--<boundary>` is a delimiter only at a true line start; a line that
    /// starts with part of it is field data.
    #[test]
    fn delimiter_lookalikes_are_field_data() {
        let value = "--\r\n-b\r\n--c\r\n\r\r\n-";
        let body = format!("--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n{value}\r\n--b--\r\n");
        let run = whole(B, body.as_bytes());
        assert_eq!(run.args, pairs(&[("f", value)]));
        assert_eq!(run.strict, NO_STRICT);
    }

    /// The delimiter inside a line of a part, right after a bare CR included,
    /// is refused at its first byte in a header block, a field and a file,
    /// whatever window edge cuts it (R6-1): Werkzeug and Django split a part
    /// at a delimiter after a bare CR, and Django at one anywhere. The rest is
    /// read raw.
    #[test]
    fn the_delimiter_inside_a_line_of_a_part_is_refused() {
        let field = "--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n";
        let file = "--b\r\nContent-Disposition: form-data; name=\"u\"; filename=\"u.bin\"\r\n\r\n";
        let header = "--b\r\nContent-Disposition: form-data; name=\"f\"\r\nX-A: ";
        for (label, head) in [("field", field), ("file", file), ("header", header)] {
            for (inside, skip) in [("x--b", 1), (" --b", 1), ("\t--b", 1), ("\r--b", 1), ("abc--bc", 3)] {
                let body =
                    format!("{head}{inside}\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nSECRET\r\n--b--");
                let at = u64::try_from(head.len() + skip).unwrap();
                for step in [body.len(), 1, 2, 3, 7] {
                    let run = scan(B, body.as_bytes(), step, 0);
                    let context = format!("{label} {inside:?} step {step}");
                    assert_eq!(run.strict, [(StrictError::EmbeddedDelimiter, at)], "{context}");
                    assert!(run.bodies.concat().contains("SECRET"), "{context}: read raw");
                    assert!(!run.args.iter().any(|(name, _)| name == "q"), "{context}");
                }
            }
        }
    }

    /// RFC 2046 transport padding after a delimiter or the close is refused
    /// at the line start, as `ModSecurity` refuses it, whatever window edge
    /// cuts it: PHP takes no padded line for a delimiter, and skips lines past
    /// it to the next exact one.
    #[test]
    fn transport_padding_is_refused() {
        let field = "--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nx\r\n";
        let sixty_four = " ".repeat(64);
        for (head, line) in [
            ("", "--b \r\n"),
            ("", "--b\t\n"),
            (field, "--b \r\n"),
            (field, "--b\t\r\n"),
            (field, &format!("--b{sixty_four}\r\n")),
            (field, "--b-- \r\n"),
            (field, "--b--\t"),
        ] {
            let body = format!("{head}{line}Content-Disposition: form-data; name=\"q\"\r\n\r\nSECRET\r\n--b--");
            let at = u64::try_from(head.len()).unwrap();
            for step in [body.len(), 1, 3] {
                let run = scan(B, body.as_bytes(), step, 0);
                assert_eq!(
                    run.strict,
                    [(StrictError::InvalidDelimiter, at)],
                    "{line:?} step {step}"
                );
                assert!(run.bodies.concat().contains("SECRET"), "{line:?}: read raw");
            }
        }
    }

    /// The preamble and the epilogue are not parts, but their text is
    /// `REQUEST_BODY`: an origin may read either some other way.
    #[test]
    fn a_preamble_and_an_epilogue_are_text_not_parts() {
        let body = "{\"q\":\"preamble\"}\r\n--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nx\r\n\
                    --b--\r\nThis is the epilogue. -b\r\n";
        let run = whole(B, body.as_bytes());
        assert_eq!(run.args, pairs(&[("f", "x")]));
        assert_eq!(
            run.body(),
            "{\"q\":\"preamble\"}\r\n\nf\nx\nThis is the epilogue. -b\r\n"
        );
        assert_eq!(run.strict, NO_STRICT);
        assert!(!run.partless);
    }

    /// The epilogue's text is shown window by window in fragments that share
    /// 4 KiB, so a payload cut by a window edge is still whole in one of them.
    #[test]
    fn a_long_epilogue_is_shown_in_overlapping_fragments() {
        let mut body = String::from("--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nx\r\n--b--\r\n");
        body.push_str(&"e".repeat(100_000));
        let payload = "java.lang.Runtime.getRuntime().exec(\"id\")";
        let at = 64 * 1024 - 10;
        body.replace_range(at..at + payload.len(), payload);
        let run = scan(B, body.as_bytes(), 64 * 1024, 4 * 1024);
        assert!(run.bodies.len() >= 2);
        assert!(
            run.bodies.iter().any(|window| window.contains(payload)),
            "the payload across the window edge is whole in one window"
        );
        assert_eq!(run.strict, NO_STRICT);
    }

    /// Until the first delimiter line the window's bytes are the body
    /// surface, as for an envelope that yields nothing.
    #[test]
    fn a_body_without_a_delimiter_is_shown_whole_and_flagged() {
        let run = whole(B, b"<?php system($_GET['c']); ?>");
        assert!(run.partless);
        assert_eq!(run.body(), "<?php system($_GET['c']); ?>");
        assert!(run.strict.is_empty(), "under 64 KiB the caller decides");
        let closed = whole(B, b"--b--\r\n");
        assert!(!closed.partless, "the close delimiter alone is an empty form");
        assert_eq!(closed.body(), "");
    }

    /// Whether a part opened decides `partless`: a header block cut short by
    /// a delimiter line opens none (and is refused), nor does one the window
    /// cuts.
    #[test]
    fn partless_until_a_header_block_completes() {
        let run = whole(B, b"--b\ntest\n--b\nyet another test\n--b--\n");
        assert_eq!(run.part_headers, strings(&[]));
        assert_eq!(run.strict, [(StrictError::InvalidPartHeader, 4)]);
        assert!(run.partless, "the header block was cut short");

        let body = b"pre\r\n--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nv\r\n--b--";
        let terminator = body.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        for (end, partless) in [
            (0, true),
            (5, true),
            (12, true),
            (terminator + 3, true),
            (terminator + 4, false),
        ] {
            let mut scanner = MultipartScanner::new(B, None);
            let first = scanner.feed(body.get(..end).unwrap(), 0);
            assert_eq!(first.partless, partless, "cut at {end}");
            let rest = scanner.feed(body.get(end..).unwrap(), u64::try_from(end).unwrap());
            assert!(!rest.partless, "cut at {end}: the part opened later");
            assert_eq!(rest.strict, None, "cut at {end}");
        }
        let mixed = whole(B, b"--b\r\n\r\nv\r\n--b\nX: 1\n--b--");
        assert!(!mixed.partless, "one part opened");
        assert_eq!(
            mixed.strict,
            [(StrictError::InvalidDelimiter, 10)],
            "an LF delimiter line in a CRLF body"
        );
    }

    /// A header block a delimiter line or the close cuts short is refused at
    /// the block's first byte, as `ModSecurity` flags `MULTIPART_INVALID_PART`,
    /// whatever window edge cuts it: PHP reads the block on across the
    /// delimiter and files the next payload under the cut block's `name`.
    /// The rest is read raw. A block the body or the window ends in is not.
    #[test]
    fn a_header_block_a_delimiter_cuts_short_is_refused() {
        let first = part("title", "hello");
        let at = u64::try_from(first.len() + "--b\r\n".len()).unwrap();
        for cut in [
            // R3-S4: the next part is a file, so its payload is file content.
            "Content-Disposition: form-data; name=\"a\"\r\n\
             --b\r\nContent-Disposition: form-data; name=\"b\"; filename=\"x.txt\"\r\n\r\nSECRET\r\n--b--\r\n",
            // R3-S5: the next part has no `Content-Disposition`.
            "Content-Disposition: form-data; name=\"a\"\r\n--b\r\nContent-Type: text/plain\r\n\r\nSECRET\r\n--b--\r\n",
            // Cut by the close; an empty block.
            "Content-Disposition: form-data; name=\"a\"\r\n--b--\r\nSECRET\r\n",
            "--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nSECRET\r\n--b--",
        ] {
            let body = format!("{first}--b\r\n{cut}");
            for step in [body.len(), 1, 3, 7] {
                let run = scan(B, body.as_bytes(), step, 0);
                let context = format!("{cut:?} step {step}");
                assert_eq!(run.strict, [(StrictError::InvalidPartHeader, at)], "{context}");
                assert!(
                    run.args.contains(&("title".to_owned(), "hello".to_owned())),
                    "{context}"
                );
                assert!(run.bodies.concat().contains("SECRET"), "{context}: read raw");
            }
        }
        // LF only, in an LF body.
        let lf = "--b\nContent-Disposition: form-data; name=\"title\"\n\nhello\n\
                  --b\nContent-Disposition: form-data; name=\"a\"\n\
                  --b\nContent-Disposition: form-data; name=\"q\"\n\nSECRET\n--b--";
        let lf_at = u64::try_from(lf.find("--b\nContent-Disposition: form-data; name=\"a\"").unwrap() + 4).unwrap();
        for step in [lf.len(), 1, 3, 7] {
            let run = scan(B, lf.as_bytes(), step, 0);
            assert_eq!(run.strict, [(StrictError::InvalidPartHeader, lf_at)], "LF step {step}");
            assert!(run.bodies.concat().contains("SECRET"), "LF step {step}: read raw");
        }
        // The body, or the window, ends inside the block: nothing to refuse.
        let open = format!("{first}--b\r\nContent-Disposition: form-data; name=\"a\"\r\n");
        for step in [open.len(), 1, 3] {
            assert_eq!(scan(B, open.as_bytes(), step, 0).strict, NO_STRICT, "step {step}");
        }
    }

    /// Header lines reach the rules verbatim. A line whose name is not spelt
    /// `Content-Disposition` is another header, and a second
    /// `Content-Disposition` is refused: PHP binds the first, other parsers
    /// the last.
    #[test]
    fn header_lines_are_verbatim_and_one_disposition_binds() {
        let lines = "--b\r\n\x0eContent-Disposition: form-data; name=\"file\"; filename=\"1.php\"\r\n\
                     Content-Disposition: form-data; name=\"post\"\r\n";
        let body = format!("{lines}\r\nx\r\n--b--");
        let run = whole(B, body.as_bytes());
        assert_eq!(run.part_headers.len(), 2);
        assert!(run.part_headers.first().is_some_and(|line| line.starts_with('\u{0e}')));
        assert!(run.files.is_empty(), "the second line binds, and it is not a file");
        assert_eq!(run.args, pairs(&[("post", "x")]));
        assert_eq!(run.strict, NO_STRICT);

        let second = format!("{lines}Content-Disposition: form-data; name=\"z\"; filename=\"z.php\"\r\n\r\nx\r\n--b--");
        let run = whole(B, second.as_bytes());
        assert_eq!(run.part_headers.len(), 3);
        assert_eq!(run.strict, [(StrictError::InvalidPartHeader, 5)]);
        assert_eq!(run.files, strings(&[]));
    }

    #[test]
    fn invalid_utf8_is_replaced_not_dropped() {
        let mut body = b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\xff.txt\"\r\n\r\n".to_vec();
        body.extend_from_slice(
            b"\x89PNG\xff\xfe\r\n--b\r\nContent-Disposition: form-data; name=\"g\"\r\n\r\n\xffv\r\n--b--",
        );
        let run = whole(B, &body);
        assert_eq!(run.files, strings(&["a\u{fffd}.txt"]));
        assert_eq!(run.args, pairs(&[("g", "\u{fffd}v")]));
    }

    #[test]
    fn an_unusable_boundary_reads_the_body_raw() {
        for boundary in ["", &"x".repeat(MAX_BOUNDARY_LEN + 1), "a\nb"] {
            let run = whole(boundary, b"--x\r\n\r\npayload\r\n");
            assert_eq!(run.args, pairs(&[("", "--x\r\n\r\npayload\r\n")]), "{boundary:?}");
            assert!(run.strict.is_empty(), "the caller refuses the header: {boundary:?}");
        }
        let at_limit = "x".repeat(MAX_BOUNDARY_LEN);
        let body = format!("--{at_limit}\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nv\r\n--{at_limit}--");
        assert_eq!(whole(&at_limit, body.as_bytes()).args, pairs(&[("f", "v")]));
    }

    // ── Windows ──────────────────────────────────────────────────────────────

    /// Envelopes for the split property, and the nameless values each one
    /// carries (they reach `REQUEST_BODY` only).
    fn corpus() -> Vec<(Vec<u8>, Vec<&'static str>)> {
        let mut binary = b"--b\r\nContent-Disposition: form-data; name=\"bin\"; filename=\"a.bin\"\r\n\
                           Content-Type: application/octet-stream\r\n\r\n"
            .to_vec();
        binary.extend_from_slice(b"\x00\r\n--\r\n-b\x01\r\n--c\r\n -b-\r\n\n\t--c \tq\r\r\n\xff\xfe-b\r");
        binary.extend_from_slice(b"\r\n--b\r\nContent-Disposition: form-data; name=\"after\"\r\n\r\nok\r\n--b--\r\n");
        vec![
            (
                b"--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"report.pdf\"\r\n\
                  Content-Type: application/pdf\r\n\r\n%PDF-1.4 hello\r\n\
                  --b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhi there\r\n--b--\r\n"
                    .to_vec(),
                vec![],
            ),
            (
                b"--b\nContent-Disposition: form-data; name=\"f\"\n\nline one\nline two\n--b--\n".to_vec(),
                vec![],
            ),
            (
                b"--b\r\nContent-Disposition: form-data; name=\"bio\"; filename=\"\"\r\n\
                  Content-Type: text/plain\r\n\r\nread as a field\r\n--b--\r\n"
                    .to_vec(),
                vec![],
            ),
            (
                b"pre\n--b\r\nContent-Disposition: form-data; name=\"crlf\"\r\n\r\nx\r\n--b--".to_vec(),
                vec![],
            ),
            (
                b"pre\r\n--b\nContent-Disposition: form-data; name=\"lf\"\n\ny\r\nz\n--b--".to_vec(),
                vec![],
            ),
            (
                b"preamble line\r\n--not\r\n--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nv\r\n\
                  --b--\r\nepilogue -b\r\n-bX\r\n"
                    .to_vec(),
                vec![],
            ),
            (
                b"--b\r\nContent-Disposition: form-data; name=\"empty\"\r\n\r\n\r\n--b\r\n\r\nheaderless\r\n\
                  --b\r\nContent-Disposition: form-data\r\n\r\nnameless\r\n\
                  --b\r\nContent-Disposition: form-data; name=\"up\"; filename=\"\"\r\n\r\n\r\n--b--\r\n"
                    .to_vec(),
                vec!["headerless", "nameless"],
            ),
            (binary, vec![]),
            (
                "--b\r\nContent-Disposition: form-data; name=\"t\u{e9}xt\"\r\n\r\nh\u{e9}llo w\u{f6}rld \u{2713} \
                 \u{1d11e}\u{1d11e}\r\n--b--"
                    .as_bytes()
                    .to_vec(),
                vec![],
            ),
            (
                b"--b\r\nContent-Disposition: form-data; name=\"cr\"\r\n\r\nends with cr\r\r\n\
                  --b\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\na\nb\rc\r\n--b--\r\n"
                    .to_vec(),
                vec![],
            ),
        ]
    }

    /// Every member of `whole` is in `split`, and every other member of
    /// `split` is a prefix of a `whole` member with the same name: an open
    /// value is flushed at each window end.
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
            assert!(
                whole.iter().any(|(n, v)| n == name && v.starts_with(value.as_str())),
                "{context}: stray {name:?}={value:?}"
            );
        }
    }

    /// Fed whole or split at every point, with windows of 1 to 128 new bytes
    /// and overlaps of 0 and 4, an envelope yields the same members modulo
    /// fragment boundaries and exactly the same files, names and headers.
    #[test]
    fn split_at_every_point_yields_the_same_envelope() {
        for (i, (body, nameless)) in corpus().iter().enumerate() {
            let reference = whole(B, body);
            assert!(reference.strict.is_empty(), "doc {i}: {:?}", reference.strict);
            for value in nameless {
                assert!(reference.body().contains(value), "doc {i}: {value}");
            }
            for step in 1..=128 {
                for overlap in [0, 4] {
                    let run = scan(B, body, step, overlap);
                    let context = format!("doc {i} step {step} overlap {overlap}");
                    assert_same_modulo_fragments(&reference.args, &run.args, &context);
                    assert_eq!(run.files, reference.files, "{context}");
                    assert_eq!(run.files_names, reference.files_names, "{context}");
                    assert_eq!(run.part_headers, reference.part_headers, "{context}");
                    assert_eq!(run.strict, reference.strict, "{context}");
                    let bodies = run.bodies.concat();
                    for value in nameless {
                        assert!(bodies.contains(value), "{context}: {value}");
                    }
                }
            }
        }
    }

    /// The forged-delimiter shape: a window that starts on `--<boundary>` in
    /// the middle of a line opens no part there, and the delimiter is refused
    /// where it stands (R6-1); the rest is read raw.
    #[test]
    fn a_window_starting_on_a_mid_line_delimiter_opens_no_part() {
        let head = "--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nAAAA";
        let forged = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\npayload";
        let body = format!("{head}{forged}\r\n--b--\r\n");
        let mut scanner = MultipartScanner::new(B, None);
        let first = scanner.feed(head.as_bytes(), 0);
        let second = scanner.feed(
            body.as_bytes().get(head.len()..).unwrap(),
            u64::try_from(head.len()).unwrap(),
        );
        assert_eq!(first.args, pairs(&[("q", "AAAA")]));
        assert_eq!(
            second.strict,
            Some((StrictError::EmbeddedDelimiter, u64::try_from(head.len()).unwrap()))
        );
        assert!(second.files.is_empty(), "no file part was opened");
        assert!(second.body.contains("payload"), "the rest is read raw");
    }

    /// A field value longer than a fragment is shown in fragments of at most
    /// 64 KiB, consecutive ones sharing exactly 4 KiB, and every byte of it in
    /// the window where it arrived.
    #[test]
    fn a_long_field_is_shown_in_overlapping_fragments() {
        let value: String = (0..200_000u32)
            .map(|i| char::from(b'a' + u8::try_from(i % 26).unwrap()))
            .collect();
        let body = format!("--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n{value}\r\n--b--");
        let run = scan(B, body.as_bytes(), 64 * 1024, 4 * 1024);
        let fragments: Vec<&str> = run.args.iter().map(|(_, v)| v.as_str()).collect();
        assert!(fragments.len() >= 4, "{}", fragments.len());
        let mut rebuilt = String::new();
        for (i, fragment) in fragments.iter().enumerate() {
            assert!(fragment.len() <= FRAGMENT_BYTES);
            if i == 0 {
                rebuilt.push_str(fragment);
                continue;
            }
            let shared = fragment.get(..FRAGMENT_OVERLAP_BYTES).unwrap();
            assert!(rebuilt.ends_with(shared), "fragment {i} replays the last 4 KiB");
            rebuilt.push_str(fragment.get(FRAGMENT_OVERLAP_BYTES..).unwrap());
        }
        assert_eq!(rebuilt, value);
        assert!(run.args.iter().all(|(name, _)| name == "q"));
    }

    /// A multibyte character cut by a window edge is shown whole, in the
    /// next fragment.
    #[test]
    fn a_character_cut_by_the_window_edge_is_not_mangled() {
        let body = "--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n\u{1d11e}x\r\n--b--";
        let cut = body.find('\u{1d11e}').unwrap() + 2;
        let mut scanner = MultipartScanner::new(B, None);
        let first = scanner.feed(body.as_bytes().get(..cut).unwrap(), 0);
        let second = scanner.feed(body.as_bytes().get(cut..).unwrap(), u64::try_from(cut).unwrap());
        assert!(first.args.is_empty(), "{first:?}");
        assert_eq!(second.args, pairs(&[("q", "\u{1d11e}x")]));
    }

    #[test]
    fn members_past_the_window_cap_are_folded() {
        let mut body = String::new();
        for i in 0..300 {
            let _ = write!(
                body,
                "--b\r\nContent-Disposition: form-data; name=\"f{i}\"\r\n\r\nv{i}\r\n"
            );
        }
        body.push_str("--b--");
        let run = whole(B, body.as_bytes());
        assert_eq!(run.args.len(), MAX_FORM_ARGS + 1);
        let (name, fold) = run.args.last().unwrap();
        assert_eq!(name, "");
        assert!(fold.starts_with("f256=v256 f257=v257 "), "{fold}");
        assert!(fold.ends_with("f299=v299"), "{fold}");
        assert!(!fold.contains('&'), "a space separates fold entries");
        // The cap is per window: split, no window folds.
        let split = scan(B, body.as_bytes(), 4 * 1024, 0);
        assert!(split.args.iter().all(|(name, _)| !name.is_empty()));
    }

    // ── Strict errors ────────────────────────────────────────────────────────

    fn part(name: &str, value: &str) -> String {
        format!("--b\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n")
    }

    /// Each strict reason is latched at its offset, handed over once, and the
    /// rest of the body is read raw, whatever the window cut.
    #[test]
    fn every_strict_reason_is_reported_at_its_offset() {
        let first = part("a", "1");
        // The second part's header block starts after its delimiter line.
        let block_at = u64::try_from(first.len() + "--b\r\n".len()).unwrap();

        let preamble = "x".repeat(70 * 1024);
        // Lines at the per-line cap, adding up to more than the block's.
        let header_bytes = format!(
            "{first}--b\r\nContent-Disposition: form-data; name=\"q\"\r\n{}\r\nSECRET\r\n--b--",
            format!("X: {}\r\n", "y".repeat(MAX_PART_HEADER_LINE_BYTES - 3)).repeat(3)
        );
        let header_line = format!(
            "{first}--b\r\nContent-Disposition: form-data; name=\"q\"\r\nX: {}\r\n\r\nSECRET\r\n--b--",
            "y".repeat(MAX_PART_HEADER_LINE_BYTES - 2)
        );
        // PHP ends the block at the NUL line, so SECRET is the value of `q`.
        let header_nul = format!("{first}--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\0\r\nSECRET\r\n--b--");
        // PHP cuts the 5 KiB line and reads a delimiter line after it.
        let embedded_preamble = format!(
            "{}--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nSECRET\r\n{first}--b--",
            "x".repeat(5120)
        );
        let embedded_epilogue = format!(
            "{first}--b--\r\n{}--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nSECRET\r\n",
            "x".repeat(5120)
        );
        let embedded_epilogue_at = u64::try_from(embedded_epilogue.rfind("--b\r\n").unwrap()).unwrap();
        let mut header_lines = format!("{first}--b\r\n");
        for i in 0..=MAX_PART_HEADER_LINES {
            let _ = write!(header_lines, "X-{i}: v\r\n");
        }
        header_lines.push_str("\r\nSECRET\r\n--b--");
        let padding = format!("{first}--b \r\n\r\nSECRET\r\n--b--");
        let after_close = format!("{first}--b--\r\nepilogue\r\n{}--b--", part("q", "SECRET"));
        let after_close_at = u64::try_from(after_close.rfind("--b\r\nContent").unwrap()).unwrap();
        // Any line that starts with the delimiter counts after the close.
        let prefix_after_close = format!("{first}--b--\r\nepilogue\r\n--bX SECRET\r\n");
        let prefix_after_close_at = u64::try_from(prefix_after_close.rfind("--bX").unwrap()).unwrap();
        // A line that starts with the delimiter and holds a NUL, in a file
        // part, smuggles a field PHP parses: the part after it.
        let nul = format!(
            "{first}--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\n\
             data\r\n--b\0\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nSECRET\r\n--b--"
        );
        let nul_at = u64::try_from(nul.find("--b\0").unwrap()).unwrap();
        let mut parts = String::new();
        for i in 0..=MAX_PARTS {
            parts.push_str(&part(&format!("f{i}"), "1"));
        }
        let parts_at = u64::try_from(parts.rfind("--b\r\n").unwrap()).unwrap();
        parts.push_str(&part("q", "SECRET"));
        // A charset neither the bytes nor a transcoder read, refused at its
        // header block; and UTF-16 cut short, refused when the value ends.
        let charset_header = format!(
            "{first}--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\
             Content-Type: text/plain; charset=utf-7\r\n\r\nSECRET\r\n--b--"
        );
        let charset_odd = format!(
            "{first}--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\
             Content-Type: text/plain; charset=utf-16le\r\n\r\nabc\r\n{}--b--",
            part("r", "SECRET")
        );

        for (label, body, reason, at) in [
            ("no_parts", preamble, StrictError::NoParts, NO_PARTS_WITHIN),
            (
                "part_header_bytes",
                header_bytes,
                StrictError::PartHeaderBytes,
                block_at,
            ),
            (
                "part_header_lines",
                header_lines,
                StrictError::PartHeaderLines,
                block_at,
            ),
            (
                "invalid_delimiter",
                padding,
                StrictError::InvalidDelimiter,
                u64::try_from(first.len()).unwrap(),
            ),
            (
                "delimiter_after_close",
                after_close,
                StrictError::DelimiterAfterClose,
                after_close_at,
            ),
            (
                "delimiter_after_close",
                prefix_after_close,
                StrictError::DelimiterAfterClose,
                prefix_after_close_at,
            ),
            ("invalid_delimiter", nul, StrictError::InvalidDelimiter, nul_at),
            ("parts", parts, StrictError::Parts, parts_at),
            (
                "part_header_line_bytes",
                header_line,
                StrictError::PartHeaderLineBytes,
                block_at,
            ),
            (
                "invalid_part_header",
                header_nul,
                StrictError::InvalidPartHeader,
                block_at,
            ),
            (
                "embedded_delimiter",
                embedded_preamble,
                StrictError::EmbeddedDelimiter,
                5120,
            ),
            (
                "embedded_delimiter",
                embedded_epilogue,
                StrictError::EmbeddedDelimiter,
                embedded_epilogue_at,
            ),
            ("part_charset", charset_header, StrictError::PartCharset, block_at),
            ("part_charset", charset_odd, StrictError::PartCharset, block_at),
        ] {
            assert_eq!(reason.label(), label);
            for (step, overlap) in [(body.len(), 0), (997, 13), (64 * 1024, 4 * 1024), (1, 4)] {
                let run = scan(B, body.as_bytes(), step, overlap);
                let context = format!("{label} step {step}");
                assert_eq!(run.strict, [(reason, at)], "{context}");
                if reason != StrictError::NoParts {
                    assert!(
                        run.bodies.concat().contains("SECRET"),
                        "{context}: the rest is read raw"
                    );
                    assert!(
                        run.args
                            .iter()
                            .any(|(name, value)| name.is_empty() && value.contains("SECRET")),
                        "{context}: raw bytes are an anonymous member"
                    );
                }
            }
        }
        // At the bound, and below it, nothing is refused.
        let mut at_cap = String::new();
        for i in 0..MAX_PARTS {
            at_cap.push_str(&part(&format!("f{i}"), "1"));
        }
        at_cap.push_str("--b--");
        assert_eq!(whole(B, at_cap.as_bytes()).strict, NO_STRICT);
    }

    /// A line that starts with the whole delimiter and is neither a delimiter
    /// line nor the close is refused at its first byte, in every phase before
    /// the close, whatever window edge cuts it; the rest is read raw. A line
    /// that holds the delimiter anywhere but at its start, or starts with
    /// part of it, is data.
    #[test]
    fn a_line_that_only_starts_with_the_delimiter_is_refused() {
        let field = "--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nv\r\n";
        let file = "--b\r\nContent-Disposition: form-data; name=\"u\"; filename=\"u.bin\"\r\n\r\nbin\r\n";
        for (label, head) in [
            ("preamble", "pre\r\n"),
            ("field", field),
            ("file", file),
            ("headers", "--b\r\nX: 1\r\n"),
        ] {
            for line in [
                "--b\0",
                "--b\0\r\n",
                "--b \0\r\n",
                "--b\r\0\n",
                "--b-\0\n",
                "--bX\n",
                "--bXtra\r\n",
                "--b-\r\n",
                "--b-x--\r\n",
                "--b \tz\r\n",
                "--b\rq\r\n",
                "--b\r\r\n",
                "--bXYZ abc",
            ] {
                let body = format!("{head}{line}tail SECRET\r\n--b--");
                let at = u64::try_from(head.len()).unwrap();
                for step in [body.len(), 1, 3, 7] {
                    let run = scan(B, body.as_bytes(), step, 0);
                    assert_eq!(
                        run.strict,
                        [(StrictError::InvalidDelimiter, at)],
                        "{label} {line:?} step {step}"
                    );
                    assert!(run.bodies.concat().contains("SECRET"), "{label} {line:?}: read raw");
                }
            }
        }
        // Not a delimiter line: a NUL inside the delimiter, or only part of it.
        for value in ["--\0b", "--c", "-b"] {
            let body = format!("--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n{value}\r\n--b--");
            let run = whole(B, body.as_bytes());
            assert_eq!(run.strict, NO_STRICT, "{value:?}");
        }
        // The delimiter later on the line is refused where it stands (R6-1).
        let value_at = "--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n".len();
        for value in ["\0--b", "x--b\0", " --b\0"] {
            let body = format!("--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n{value}\r\n--b--");
            let run = whole(B, body.as_bytes());
            let at = u64::try_from(value_at + 1).unwrap();
            assert_eq!(run.strict, [(StrictError::EmbeddedDelimiter, at)], "{value:?}");
        }
        // The close delimiter is followed by the line break, as `ModSecurity`
        // requires: anything else on its line, padding included, is refused
        // at the line start, whatever window edge cuts it.
        let at = u64::try_from(field.len()).unwrap();
        for close in [
            "--b--\0",
            "--b--X",
            "--b----b",
            "--b---",
            "--b-- x",
            "--b-- ",
            "--b--\t",
            "--b--\rX",
            "--b--\r\r",
            // An LF close in a CRLF body (R6-1).
            "--b--\n",
        ] {
            let body = format!("{field}{close}\r\ntail SECRET\r\n");
            for step in [body.len(), 1, 3, 7] {
                let run = scan(B, body.as_bytes(), step, 0);
                assert_eq!(
                    run.strict,
                    [(StrictError::InvalidDelimiter, at)],
                    "{close:?} step {step}"
                );
                assert!(run.bodies.concat().contains("SECRET"), "{close:?}: read raw");
            }
        }
        let lf_field = "--b\nContent-Disposition: form-data; name=\"f\"\n\nv\n";
        for (field, close) in [(field, "--b--\r\n"), (lf_field, "--b--\n")] {
            let body = format!("{field}{close}tail\r\n");
            for step in [body.len(), 1, 3, 7] {
                let run = scan(B, body.as_bytes(), step, 0);
                assert_eq!(run.strict, NO_STRICT, "{close:?} step {step}");
                assert_eq!(run.args, pairs(&[("f", "v")]), "{close:?} step {step}");
            }
            assert_eq!(whole(B, body.as_bytes()).body(), "f\nv\ntail\r\n", "{close:?}");
        }
        // A body that ends on its close line, or inside it, has nothing after
        // it to refuse.
        for close in ["--b--", "--b--\r", "--b-"] {
            let body = format!("{field}{close}");
            let run = whole(B, body.as_bytes());
            assert_eq!(run.strict, NO_STRICT, "{close:?}");
            assert_eq!(run.args, pairs(&[("f", "v")]), "{close:?}");
        }
    }

    /// A part header block PHP reads differently (`super::is_disposition`,
    /// `super::disposition_params`) is refused at the block's first byte once
    /// the block completes, whatever window edge cuts it. Its lines are still
    /// shown, and the rest of the body is read raw.
    #[test]
    fn a_part_header_block_php_reads_differently_is_refused() {
        let first = part("a", "1");
        let at = u64::try_from(first.len() + "--b\r\n".len()).unwrap();
        for (headers, reason) in [
            (
                "Content-Disposition: form-data; name=\"doc\"\r\n\t; filename=\"shell.php\"",
                StrictError::InvalidPartHeader,
            ),
            (
                "Content-Disposition: form-data; name=\"a\"\r\ncontent-disposition: form-data; name=\"z\"",
                StrictError::InvalidPartHeader,
            ),
            (
                "X-Note: a\rContent-Disposition: form-data; name=\"a\"; filename=\"x.php\"",
                StrictError::InvalidPartHeader,
            ),
            (
                "Content-Disposition : form-data; name=\"a\"",
                StrictError::InvalidPartHeader,
            ),
            (
                "Content-Disposition: form-data; name=\"doc\"; filename=\"a.txt\"; filename=\"shell.php\"",
                StrictError::InvalidDisposition,
            ),
            (
                "Content-Disposition: form-data; name=\"doc\"; filename*=UTF-8''shell.php",
                StrictError::InvalidDisposition,
            ),
            (
                "Content-Disposition: form-data; name='doc'",
                StrictError::InvalidDisposition,
            ),
        ] {
            let body = format!("{first}--b\r\n{headers}\r\n\r\nSECRET\r\n--b--\r\n");
            for step in [body.len(), 1, 3, 7] {
                let run = scan(B, body.as_bytes(), step, 0);
                let context = format!("{headers:?} step {step}");
                assert_eq!(run.strict, [(reason, at)], "{context}");
                assert_eq!(run.files, strings(&[]), "{context}");
                assert!(run.args.contains(&("a".to_owned(), "1".to_owned())), "{context}");
                assert!(run.bodies.concat().contains("SECRET"), "{context}: read raw");
                let line = headers.split("\r\n").next().unwrap().to_owned();
                assert!(run.part_headers.contains(&line), "{context}: the lines are shown");
            }
        }
    }

    /// A part header line is capped at [`MAX_PART_HEADER_LINE_BYTES`] before
    /// its line break, whatever window edge cuts it: a CR counts only when an
    /// LF follows it.
    #[test]
    fn a_part_header_line_is_capped_before_its_line_break() {
        let cap = MAX_PART_HEADER_LINE_BYTES;
        // The whole body in one line-break style.
        let line = |content: &str, brk: &str| {
            format!("--b{brk}Content-Disposition: form-data; name=\"f\"{brk}{content}{brk}{brk}v{brk}--b--")
        };
        let at_cap = format!("X: {}", "y".repeat(cap - 3));
        let over = format!("{at_cap}y");
        let cr_inside = format!("{}\rz", "y".repeat(cap - 1));
        let refused = |at: u64| vec![(StrictError::PartHeaderLineBytes, at)];
        for (body, want) in [
            (line(&at_cap, "\r\n"), vec![]),
            (line(&at_cap, "\n"), vec![]),
            (line(&over, "\r\n"), refused(5)),
            (line(&over, "\n"), refused(4)),
            (line(&cr_inside, "\r\n"), refused(5)),
        ] {
            for step in [body.len(), 1, 7, cap - 1, cap + 2] {
                let run = scan(B, body.as_bytes(), step, 0);
                assert_eq!(run.strict, want, "step {step}: {:?}", body.get(..60));
            }
        }
    }

    /// A NUL anywhere in a part header block is refused, the block counting
    /// from the byte after its delimiter line; in a value it is data.
    #[test]
    fn a_nul_in_a_part_header_block_is_refused() {
        let cd = "Content-Disposition: form-data; name=\"f\"";
        for block in [
            format!("\0\r\n{cd}\r\n\r\n"),
            format!("{cd}\r\n\0\r\n\r\n"),
            format!("{cd}\0\r\n\r\n"),
            format!("{cd}\r\nX: a\0b\r\n\r\n"),
            format!("{cd}\r\n\0"),
            // In a block a delimiter line then cuts short.
            format!("{cd}\r\nX: \0\r\n"),
        ] {
            let body = format!("--b\r\n{block}SECRET\r\n--b--");
            for step in [body.len(), 1, 5] {
                let run = scan(B, body.as_bytes(), step, 0);
                assert_eq!(
                    run.strict,
                    [(StrictError::InvalidPartHeader, 5)],
                    "{block:?} step {step}"
                );
                assert!(run.bodies.concat().contains("SECRET"), "{block:?}: read raw");
            }
        }
        let body = format!("--b\r\n{cd}\r\n\r\na\0b\r\n--b--");
        assert_eq!(whole(B, body.as_bytes()).strict, NO_STRICT);
    }

    /// Tomcat decodes a part's header block in the request's `charset`: a
    /// header block in the request's UTF-16 or UTF-32 is refused by the NUL
    /// rule, whatever window edges cut it, and read raw.
    #[test]
    fn a_header_block_in_a_wide_request_charset_is_refused() {
        let cd = "Content-Disposition: form-data; name=\"q\"";
        for (charset, encode) in [
            ("utf-16le", utf16le as fn(&str) -> Vec<u8>),
            ("utf-16be", utf16be),
            ("utf-32le", utf32le),
        ] {
            let content_type = format!("{REQUEST}; charset={charset}");
            for headers in [format!("{cd}\r\n"), format!("{cd}\r\nContent-Type: text/plain\r\n")] {
                let mut body = b"--b\r\n".to_vec();
                body.extend(encode(&headers));
                body.extend_from_slice(b"\r\n\r\n");
                body.extend(encode("127.0.0.1;whoami"));
                body.extend_from_slice(
                    b"\r\n--b\r\nContent-Disposition: form-data; name=\"after\"\r\n\r\nSECRET\r\n--b--\r\n",
                );
                for step in CHARSET_STEPS {
                    let run = request_step(&content_type, &body, step);
                    let context = format!("{charset} {headers:?} step {step}");
                    assert_eq!(run.strict, [(StrictError::InvalidPartHeader, 5)], "{context}");
                    assert!(values(&run, "q").is_empty(), "{context}: no field is read");
                    assert!(run.body().contains("SECRET"), "{context}: read raw");
                }
            }
        }
    }

    /// The delimiter anywhere in the preamble or the epilogue is refused at
    /// its first byte, whatever window edges cut it, also where an earlier
    /// partial match overlaps it; partial delimiters are text.
    #[test]
    fn the_delimiter_inside_the_preamble_or_epilogue_is_refused() {
        let part = "--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nv\r\n";
        for (body, at) in [
            (format!("x--b\r\n{part}--b--"), 1),
            (format!("pre\r\n \t--b{part}--b--"), 7),
            (format!("pre\r\n---b\r\n{part}--b--"), 6),
            (format!("{part}--b--\r\nepi--b"), part.len() + 10),
            (format!("{part}--b--\r\n\r\n-\r\n ---b"), part.len() + 14),
        ] {
            for step in [body.len(), 1, 2, 3] {
                let run = scan(B, body.as_bytes(), step, 0);
                let at = u64::try_from(at).unwrap();
                assert_eq!(
                    run.strict,
                    [(StrictError::EmbeddedDelimiter, at)],
                    "{body:?} step {step}"
                );
            }
        }
        // A boundary whose delimiter overlaps itself: `---x-` in `----x-`.
        let boundary = "-x-";
        let body = "----x-\r\n---x-\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nv\r\n---x---";
        for step in [body.len(), 1, 4] {
            let run = scan(boundary, body.as_bytes(), step, 0);
            assert_eq!(run.strict, [(StrictError::EmbeddedDelimiter, 1)], "step {step}");
        }
        for text in ["-b", "--", "--c", "- -b", "-\r\n-b", "--\r\nb"] {
            let body = format!("{text}\r\n{part}--b--\r\n{text}");
            assert_eq!(whole(B, body.as_bytes()).strict, NO_STRICT, "{text:?}");
        }
    }

    #[test]
    fn no_parts_waits_for_a_delimiter_cut_by_the_window_edge() {
        let mut body = "x".repeat(usize::try_from(NO_PARTS_WITHIN).unwrap() - 3);
        body.push_str("\n--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nv\r\n--b--");
        let edge = usize::try_from(NO_PARTS_WITHIN).unwrap();
        let mut scanner = MultipartScanner::new(B, None);
        let first = scanner.feed(body.as_bytes().get(..edge).unwrap(), 0);
        assert_eq!(first.strict, None, "the line at the edge may still be a delimiter");
        assert!(first.partless);
        let second = scanner.feed(body.as_bytes().get(edge..).unwrap(), NO_PARTS_WITHIN);
        assert_eq!(second.strict, None);
        assert_eq!(second.args, pairs(&[("f", "v")]));
    }

    #[test]
    fn a_gap_is_a_desync_and_the_rest_is_raw() {
        let mut scanner = MultipartScanner::new(B, None);
        let first = scanner.feed(b"--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nabc", 0);
        assert_eq!(first.args, pairs(&[("f", "abc")]));
        scanner.desync(100);
        let second = scanner.feed(b"tail SECRET\r\n--b--", 100);
        assert_eq!(second.strict, Some((StrictError::WindowDesync, 100)));
        assert_eq!(second.args, pairs(&[("", "tail SECRET\r\n--b--")]));
        let third = scanner.feed(b"more", 118);
        assert_eq!(third.strict, None, "reported once");
        assert_eq!(
            third.args,
            pairs(&[("", "tail SECRET\r\n--b--more")]),
            "raw text keeps its 4 KiB overlap"
        );
    }

    /// The unfinished header block is shown raw when its cap is exceeded.
    #[test]
    fn a_refused_header_block_is_shown_raw() {
        let body = format!(
            "--b\r\nContent-Disposition: form-data; name=\"' OR 1=1--\"\r\n{}",
            format!("X: {}\r\n", "y".repeat(MAX_PART_HEADER_LINE_BYTES - 3)).repeat(3)
        );
        let run = whole(B, body.as_bytes());
        assert_eq!(
            run.strict.first().map(|(reason, _)| *reason),
            Some(StrictError::PartHeaderBytes)
        );
        assert!(run.body().contains("name=\"' OR 1=1--\""));
    }

    // ── One line-break style, the delimiter nowhere else (R6-1) ─────────────

    /// The boundary of the R6-1 bodies.
    const REAL: &str = "REAL";

    /// An R6-1 body: the review's replay bodies (`L*`, and the clients `C*`)
    /// and the ruling's (`CR*`, `MID1`, `MID2`, `HCR`, `OK1`, `OK4`) byte for
    /// byte, and inert shapes for the ruling's other cases (`MID3`, `ST*`,
    /// `OK2`–`OK6`).
    macro_rules! fixture {
        ($name:literal) => {
            include_str!(concat!(
                "../../../tests/fixtures/multipart-line-breaks/",
                $name,
                ".body"
            ))
            .as_bytes()
        };
    }

    /// The offset of the first `needle` in `body`, plus `plus`.
    fn offset_of(body: &[u8], needle: &[u8], plus: usize) -> u64 {
        let at = body.windows(needle.len()).position(|w| w == needle).unwrap();
        u64::try_from(at + plus).unwrap()
    }

    /// Every body the ruling refuses, with its reason and offset: a delimiter
    /// line in the other style (`L9`, `L6`, `L7`, `ST1`, `ST3`–`ST5`), the
    /// delimiter anywhere but at a line start (`CR*`, `MID*`), and a part
    /// header line or empty line in the other style (`L1`, `L3`, `L4`,
    /// `ST2`, `ST6`), or with a bare CR inside it (`HCR`).
    fn refused_line_break_shapes() -> Vec<(&'static str, &'static [u8], StrictError, u64)> {
        let (delimiter, embedded, header) = (
            StrictError::InvalidDelimiter,
            StrictError::EmbeddedDelimiter,
            StrictError::InvalidPartHeader,
        );
        let second_block = |body: &[u8]| offset_of(body, b"\r\n--REAL\r\n", 10);
        let (mid3, st1, st3) = (fixture!("MID3"), fixture!("ST1"), fixture!("ST3"));
        let (st4, st5) = (fixture!("ST4"), fixture!("ST5"));
        vec![
            (
                "L9",
                fixture!("L9"),
                delimiter,
                offset_of(fixture!("L9"), b"hello\n--REAL", 6),
            ),
            (
                "L6",
                fixture!("L6"),
                delimiter,
                offset_of(fixture!("L6"), b"hello\r\n--REAL", 7),
            ),
            (
                "L7",
                fixture!("L7"),
                delimiter,
                offset_of(fixture!("L7"), b"hello\r\n--REAL", 7),
            ),
            ("L1", fixture!("L1"), header, second_block(fixture!("L1"))),
            ("L3", fixture!("L3"), header, second_block(fixture!("L3"))),
            ("L4", fixture!("L4"), header, second_block(fixture!("L4"))),
            (
                "CR1",
                fixture!("CR1"),
                embedded,
                offset_of(fixture!("CR1"), b"\r--REAL", 1),
            ),
            (
                "CR2",
                fixture!("CR2"),
                embedded,
                offset_of(fixture!("CR2"), b"\r--REAL", 1),
            ),
            (
                "CR3",
                fixture!("CR3"),
                embedded,
                offset_of(fixture!("CR3"), b"\r--REAL", 1),
            ),
            (
                "MID1",
                fixture!("MID1"),
                embedded,
                offset_of(fixture!("MID1"), b"abc--REAL", 3),
            ),
            (
                "MID2",
                fixture!("MID2"),
                embedded,
                offset_of(fixture!("MID2"), b"abc--REAL", 3),
            ),
            ("MID3", mid3, embedded, offset_of(mid3, b"a--REAL", 1)),
            ("ST1", st1, delimiter, offset_of(st1, b"id\n--REAL", 3)),
            ("ST2", fixture!("ST2"), header, 7),
            ("ST3", st3, delimiter, offset_of(st3, b"id\r\n--REAL--", 4)),
            ("ST4", st4, delimiter, offset_of(st4, b"id\n--REAL--", 3)),
            ("ST5", st5, delimiter, offset_of(st5, b"id\r\n--REAL", 4)),
            ("ST6", fixture!("ST6"), header, 8),
            ("HCR", fixture!("HCR"), header, 8),
        ]
    }

    /// Every body the ruling accepts: one style throughout (`OK1`, the
    /// clients), a bare LF or CR inside content (`OK2`, `OK3`), a preamble in
    /// the other style (`OK4`), the close ending the body (`OK5`), and near
    /// misses of the delimiter (`OK6`).
    fn accepted_line_break_shapes() -> Vec<(&'static str, &'static [u8])> {
        vec![
            ("OK1", fixture!("OK1")),
            ("C1", fixture!("C1")),
            ("C2", fixture!("C2")),
            ("C3", fixture!("C3")),
            ("C4", fixture!("C4")),
            ("C5", fixture!("C5")),
            ("C6", fixture!("C6")),
            ("C7", fixture!("C7")),
            ("C8", fixture!("C8")),
            ("OK2", fixture!("OK2")),
            ("OK3", fixture!("OK3")),
            ("OK4", fixture!("OK4")),
            ("OK4-LF", fixture!("OK4-LF")),
            ("OK5", fixture!("OK5")),
            ("OK5-LF", fixture!("OK5-LF")),
            ("OK6", fixture!("OK6")),
            ("OK6-LF", fixture!("OK6-LF")),
        ]
    }

    /// Two windows, split at `cut`.
    fn two_windows(body: &[u8], cut: usize) -> Run {
        let mut scanner = MultipartScanner::new(REAL, None);
        let mut run = Run::default();
        run.add(scanner.feed(body.get(..cut).unwrap(), 0));
        run.add(scanner.feed(body.get(cut..).unwrap(), u64::try_from(cut).unwrap()));
        run
    }

    /// A first attempt that read `body[..first]`, then the caller's restart
    /// from offset 0 (`StructuredBodyScanner::feed` builds a new scanner) in
    /// windows of 61 new bytes that repeat 7: the strict errors the restarted
    /// read reports.
    fn restarted(body: &[u8], first: usize) -> Vec<(StrictError, u64)> {
        let content_type = Some("multipart/form-data; boundary=REAL");
        let mut scanner = StructuredBodyScanner::new();
        let _ = scanner.feed(content_type, body.get(..first).unwrap(), 0);
        let mut strict = Vec::new();
        let mut end = 0usize;
        loop {
            let start = end.saturating_sub(7);
            let next = (end + 61).min(body.len());
            let out = scanner.feed(
                content_type,
                body.get(start..next).unwrap(),
                u64::try_from(start).unwrap(),
            );
            strict.extend(out.multipart.and_then(|window| window.strict));
            end = next;
            if end >= body.len() {
                return strict;
            }
        }
    }

    /// `run` decides as `reference` does: the same strict error and, for an
    /// accepted body, the same members modulo fragments, files, names and
    /// header lines.
    fn assert_same_decision(reference: &Run, run: &Run, context: &str) {
        assert_eq!(run.strict, reference.strict, "{context}");
        if reference.strict.is_empty() {
            assert_same_modulo_fragments(&reference.args, &run.args, context);
            assert_eq!(run.files, reference.files, "{context}");
            assert_eq!(run.files_names, reference.files_names, "{context}");
            assert_eq!(run.part_headers, reference.part_headers, "{context}");
        }
    }

    /// Every R6-1 body is decided as a whole body is, with the ruling's
    /// reason and offset, at every cut: two windows split at each byte,
    /// windows of 1 to 16 new bytes repeating 0 or 4, and a restart from
    /// offset 0 after a first attempt that stopped at each byte.
    #[test]
    fn line_break_shapes_are_decided_alike_at_every_cut() {
        let refused = refused_line_break_shapes()
            .into_iter()
            .map(|(label, body, reason, at)| (label, body, vec![(reason, at)]));
        let accepted = accepted_line_break_shapes()
            .into_iter()
            .map(|(label, body)| (label, body, vec![]));
        for (label, body, want) in refused.chain(accepted) {
            let reference = whole(REAL, body);
            assert_eq!(reference.strict, want, "{label}");
            for cut in 0..=body.len() {
                let context = format!("{label} cut at {cut}");
                assert_same_decision(&reference, &two_windows(body, cut), &context);
                assert_eq!(restarted(body, cut), want, "{context}, restarted");
            }
            for step in 1..=16 {
                for overlap in [0, 4] {
                    let run = scan(REAL, body, step, overlap);
                    assert_same_decision(&reference, &run, &format!("{label} step {step} overlap {overlap}"));
                }
            }
        }
    }

    /// The cuts the ruling names, between two windows.
    #[test]
    fn the_named_cuts_are_decided_alike() {
        let refused = refused_line_break_shapes();
        let shape = |label: &str| {
            refused
                .iter()
                .find(|(name, ..)| *name == label)
                .map(|(_, body, reason, at)| (*body, vec![(*reason, *at)]))
                .unwrap()
        };
        let at = |body: &[u8], needle: &[u8], plus: usize| usize::try_from(offset_of(body, needle, plus)).unwrap();
        let ok1 = fixture!("OK1");
        let (l9, l9_want) = shape("L9");
        let (st2, st2_want) = shape("ST2");
        let (st6, st6_want) = shape("ST6");
        let (cr1, cr1_want) = shape("CR1");
        let (mid1, mid1_want) = shape("MID1");
        let mut cuts = vec![
            // Between the CR and the LF of the break before a delimiter.
            ("OK1", ok1, at(ok1, b"hello\r\n--REAL", 6), vec![]),
            ("L9 bare LF", l9, at(l9, b"hello\n--REAL", 5), l9_want.clone()),
            ("L9 after the bare LF", l9, at(l9, b"hello\n--REAL", 6), l9_want.clone()),
            // Between the CR and the LF of a header line.
            ("ST2", st2, at(st2, b"\"a\"\r\n", 4), st2_want),
            ("ST6", st6, at(st6, b"\"a\"\r\n", 4), st6_want.clone()),
            ("ST6 empty line", st6, at(st6, b"\"a\"\r\n\n", 5), st6_want),
            // Between a bare CR and the delimiter.
            ("CR1", cr1, at(cr1, b"\r--REAL", 1), cr1_want),
            // Between the CR and the LF of the first delimiter line: the
            // style is fixed in the next window.
            ("OK1 first line", ok1, 7, vec![]),
            ("L9 first line", l9, 7, l9_want),
        ];
        // At every byte inside a mid-line delimiter.
        let mid = at(mid1, b"abc--REAL", 3);
        for cut in mid..=mid + "--REAL".len() {
            cuts.push(("MID1", mid1, cut, mid1_want.clone()));
        }
        for (label, body, cut, want) in cuts {
            assert_eq!(two_windows(body, cut).strict, want, "{label} cut at {cut}");
        }
    }

    /// Content is not held to a style: a bare LF or CR inside a field or a
    /// file is data, in either style, unless the delimiter follows it. A
    /// preamble in the other style, a close that ends the body and near
    /// misses of the delimiter are accepted.
    #[test]
    fn line_breaks_inside_content_are_data() {
        let run = whole(REAL, fixture!("OK2"));
        assert_eq!(run.args, pairs(&[("note", "line one\nline two\rline three\r")]));
        assert_eq!(run.files, strings(&["a.txt"]));
        let run = whole(REAL, fixture!("OK3"));
        assert_eq!(run.args, pairs(&[("note", "line one\r\nline two")]));
        assert_eq!(run.files, strings(&["a.txt"]));
        for body in [fixture!("OK4"), fixture!("OK4-LF"), fixture!("OK5"), fixture!("OK5-LF")] {
            let run = whole(REAL, body);
            assert_eq!(run.args, pairs(&[("title", "hello")]), "{body:?}");
            assert_eq!(run.strict, NO_STRICT, "{body:?}");
        }
        let near = "x--REA\r\n--REA\r\nx-REAL\r\n-REAL\r\nx--c\r\n--c";
        assert_eq!(whole(REAL, fixture!("OK6")).args, pairs(&[("note", near)]));
        assert_eq!(
            whole(REAL, fixture!("OK6-LF")).args,
            pairs(&[("note", &near.replace("\r\n", "\n"))])
        );
        for body in [fixture!("OK1"), fixture!("C1"), fixture!("C5"), fixture!("C7")] {
            let run = whole(REAL, body);
            assert_eq!(run.strict, NO_STRICT, "{body:?}");
            assert!(run.args.contains(&("title".to_owned(), "hello".to_owned())), "{body:?}");
        }
    }

    // ── Part charsets ────────────────────────────────────────────────────────

    /// The window steps every charset case runs with: the whole body, and
    /// windows of 1, 2, 3 and 7 new bytes, which cut every code unit,
    /// surrogate pair and byte-order mark at every point.
    const CHARSET_STEPS: [usize; 5] = [0, 1, 2, 3, 7];

    fn scan_step(body: &[u8], step: usize) -> Run {
        if step == 0 {
            whole(B, body)
        } else {
            scan(B, body, step, 0)
        }
    }

    /// A field part with an optional part `Content-Type`, its value as bytes.
    fn typed(name: &str, content_type: Option<&str>, value: &[u8]) -> Vec<u8> {
        let mut out = format!("--b\r\nContent-Disposition: form-data; name=\"{name}\"\r\n").into_bytes();
        if let Some(content_type) = content_type {
            out.extend_from_slice(format!("Content-Type: {content_type}\r\n").as_bytes());
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
        out
    }

    /// `parts`, then a part `after` that must be read as a field only when
    /// nothing before it was refused, then the close.
    fn envelope(parts: &[&[u8]]) -> Vec<u8> {
        let mut out = parts.concat();
        out.extend_from_slice(b"--b\r\nContent-Disposition: form-data; name=\"after\"\r\n\r\nSECRET\r\n--b--\r\n");
        out
    }

    fn utf16le(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn utf16be(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_be_bytes).collect()
    }

    fn units_le(units: &[u16]) -> Vec<u8> {
        units.iter().flat_map(|unit| unit.to_le_bytes()).collect()
    }

    fn utf32le(text: &str) -> Vec<u8> {
        text.chars().flat_map(|c| u32::from(c).to_le_bytes()).collect()
    }

    fn utf32be(text: &str) -> Vec<u8> {
        text.chars().flat_map(|c| u32::from(c).to_be_bytes()).collect()
    }

    /// The text of `bytes` read as UTF-16, big-endian or not, lone
    /// surrogates as U+FFFD.
    fn read_utf16(bytes: &[u8], big_endian: bool) -> String {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| {
                if big_endian {
                    u16::from_be_bytes(pair)
                } else {
                    u16::from_le_bytes(pair)
                }
            })
            .collect();
        String::from_utf16_lossy(&units)
    }

    /// Every distinct value shown for `name`, in order of first appearance.
    fn values(run: &Run, name: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for (member, value) in &run.args {
            if member == name && !out.contains(value) {
                out.push(value.clone());
            }
        }
        out
    }

    /// Where the header block of the part that follows `before` starts.
    fn block_after(before: &[u8]) -> u64 {
        u64::try_from(before.len() + "--b\r\n".len()).unwrap()
    }

    /// A field part that declares UTF-16 or UTF-32, or whose value opens
    /// with their byte-order mark, is shown transcoded besides its bytes, in
    /// every window cut: a code unit, a surrogate pair and the mark itself
    /// cut by a window edge decode as one.
    #[test]
    fn a_utf16_or_utf32_field_is_shown_transcoded_besides_its_bytes() {
        let text = "127.0.0.1;whoami \u{e9}\u{1f600} a\r\nb";
        let little: &[u8] = &[0xFF, 0xFE];
        let big: &[u8] = &[0xFE, 0xFF];
        for (label, content_type, value) in [
            ("utf-16le", Some("text/plain; charset=utf-16le"), utf16le(text)),
            ("utf-16be", Some("text/plain; charset=utf-16be"), utf16be(text)),
            ("utf-32le", Some("text/plain; charset=utf-32le"), utf32le(text)),
            ("utf-32be", Some("text/plain; charset=utf-32be"), utf32be(text)),
            (
                "quoted UTF-16LE",
                Some("text/plain; charset=\"UTF-16LE\""),
                utf16le(text),
            ),
            ("UTF-16LE mark only", None, [little, &utf16le(text)].concat()),
            ("UTF-16BE mark only", None, [big, &utf16be(text)].concat()),
            (
                "UTF-32LE mark only",
                None,
                [&[0xFF, 0xFE, 0, 0][..], &utf32le(text)].concat(),
            ),
            (
                "UTF-32BE mark only",
                None,
                [&[0, 0, 0xFE, 0xFF][..], &utf32be(text)].concat(),
            ),
            (
                "UTF-16LE mark under an ASCII-compatible charset",
                Some("text/plain; charset=iso-8859-1"),
                [little, &utf16le(text)].concat(),
            ),
            (
                "UTF-16LE mark under charset=utf-16",
                Some("text/plain; charset=utf-16"),
                [little, &utf16le(text)].concat(),
            ),
            // Spellings every reader agrees on.
            ("spaces around =", Some("text/plain; charset = utf-16le"), utf16le(text)),
            (
                "tab before the value",
                Some("text/plain;\tcharset=\tutf-16le"),
                utf16le(text),
            ),
            (
                "no space, trailing ;",
                Some("text/plain;charset=utf-16le;"),
                utf16le(text),
            ),
            ("upper case", Some("TEXT/PLAIN; CHARSET=UTF-16LE"), utf16le(text)),
        ] {
            let body = envelope(&[&typed("q", content_type, &value)]);
            for step in CHARSET_STEPS {
                let run = scan_step(&body, step);
                let context = format!("{label} step {step}");
                assert_eq!(run.strict, NO_STRICT, "{context}");
                let shown = values(&run, "q");
                assert!(shown.iter().any(|v| v == text), "{context}: {shown:?}");
                assert!(
                    shown.iter().any(|v| *v == String::from_utf8_lossy(&value)),
                    "{context}: the bytes are shown too"
                );
                assert!(
                    run.args.contains(&("after".to_owned(), "SECRET".to_owned())),
                    "{context}"
                );
                assert!(run.body().contains(text), "{context}: REQUEST_BODY reads the text");
            }
        }
    }

    /// A `charset` that fixes no byte order (a bare `utf-16`, or an alias
    /// origins read in different orders) is read in both byte orders, with a
    /// byte-order mark or without; a mark that names another order than a
    /// `charset` that fixes one adds its reading to the charset's (B58 review
    /// D1, the shared table of [`WideCharset::named`]). Only the reading the
    /// mark (or without one the charset) selects must be well-formed.
    #[test]
    fn origins_that_disagree_on_the_byte_order_get_both_readings() {
        let text = "Gr\u{fc}\u{df}e";
        let le = utf16le(text);
        let be = utf16be(text);
        let mark_be = [&[0xFE, 0xFF][..], &be].concat();
        let little_marked = [&[0xFF, 0xFE][..], &le].concat();
        let mark_be_raw = String::from_utf8_lossy(&mark_be).into_owned();
        let little_marked_raw = String::from_utf8_lossy(&little_marked).into_owned();
        let le_raw = String::from_utf8_lossy(&le).into_owned();
        let be_raw = String::from_utf8_lossy(&be).into_owned();
        for (label, content_type, value, want) in [
            (
                "bare utf-16, little-endian mark",
                "text/plain; charset=utf-16",
                little_marked.clone(),
                vec![
                    little_marked_raw.clone(),
                    text.to_owned(),
                    read_utf16(&little_marked, true),
                ],
            ),
            (
                "unicode (Java big-endian, .NET little-endian), no mark",
                "text/plain; charset=unicode",
                le.clone(),
                vec![le_raw.clone(), text.to_owned(), read_utf16(&le, true)],
            ),
            (
                "ucs-2, no mark",
                "text/plain; charset=ucs-2",
                le.clone(),
                vec![le_raw.clone(), text.to_owned(), read_utf16(&le, true)],
            ),
            (
                "ISO-10646-UCS-2, little-endian mark",
                "text/plain; charset=ISO-10646-UCS-2",
                little_marked.clone(),
                vec![little_marked_raw, text.to_owned(), read_utf16(&little_marked, true)],
            ),
            (
                "UnicodeBigUnmarked, no mark",
                "text/plain; charset=UnicodeBigUnmarked",
                be,
                vec![be_raw, text.to_owned()],
            ),
            (
                "utf-16-le, big-endian mark",
                "text/plain; charset=utf-16-le",
                mark_be.clone(),
                vec![mark_be_raw.clone(), text.to_owned(), read_utf16(&mark_be, false)],
            ),
            // `ß` read big-endian is a lone low surrogate: shown as U+FFFD,
            // and not refused, as only the little-endian reading is held.
            (
                "bare utf-16, no mark",
                "text/plain; charset=utf-16",
                le.clone(),
                vec![le_raw.clone(), text.to_owned(), read_utf16(&le, true)],
            ),
            (
                "bare utf-16, big-endian mark",
                "text/plain; charset=utf-16",
                mark_be.clone(),
                vec![mark_be_raw.clone(), text.to_owned(), read_utf16(&mark_be, false)],
            ),
            (
                "utf-16le, big-endian mark",
                "text/plain; charset=utf-16le",
                mark_be.clone(),
                vec![mark_be_raw, text.to_owned(), read_utf16(&mark_be, false)],
            ),
            (
                "utf-16le, no mark",
                "text/plain; charset=utf-16le",
                le.clone(),
                vec![le_raw, text.to_owned()],
            ),
        ] {
            let body = envelope(&[&typed("q", Some(content_type), &value)]);
            let run = whole(B, &body);
            assert_eq!(run.strict, NO_STRICT, "{label}");
            assert_eq!(values(&run, "q"), want, "{label}");
        }
    }

    /// An ASCII-compatible charset, none, or a UTF-8 byte-order mark: the
    /// value is shown as its bytes only.
    #[test]
    fn an_ascii_compatible_field_is_shown_as_its_bytes_only() {
        for (content_type, value) in [
            (None, &b"Gr\xc3\xbc\xc3\x9fe"[..]),
            (Some("text/plain; charset=utf-8"), b"plain"),
            (Some("text/plain; charset=\"UTF-8\""), b"plain"),
            (Some("text/plain; charset=iso-8859-1"), b"Gr\xfc\xdfe"),
            (Some("text/plain; charset=windows-1252"), b"\x93q\x94"),
            (Some("text/plain; charset=Shift_JIS"), b"\x82\xb1\x82\xf1"),
            // `東京都千代田区` in code page 932: trail bytes `s` and `c`.
            (
                Some("text/plain; charset=Windows-31J"),
                b"\x93\x8c\x8b\x9e\x93s\x90\xe7\x91\xe3\x93c\x8b\xe6",
            ),
            (Some("text/plain; charset=GB18030"), b"\xc4\xe3\xba\xc3"),
            (Some("text/plain; charset=\"Big5-HKSCS\""), b"\xa4\xa4"),
            (Some("text/plain; charset=tis-620"), b"\xca\xc7\xd1\xca\xb4\xd5"),
            (Some("text/plain"), b"\xef\xbb\xbfGr\xc3\xbc\xc3\x9fe"),
            (Some("text/plain; charset=utf-8"), b"\xff"),
            (Some("text/plain; charset=koi8-r"), b"\xfe\xfe\x00\x00"),
        ] {
            let body = envelope(&[&typed("q", content_type, value)]);
            for step in CHARSET_STEPS {
                let run = scan_step(&body, step);
                assert_eq!(run.strict, NO_STRICT, "{content_type:?} step {step}");
                assert_eq!(
                    values(&run, "q").last().map(String::as_str),
                    Some(String::from_utf8_lossy(value).as_ref()),
                    "{content_type:?} step {step}"
                );
                if step == 0 {
                    assert_eq!(values(&run, "q").len(), 1, "{content_type:?}: one reading");
                }
            }
        }
        // An empty value adds no empty transcoded member.
        let body = envelope(&[&typed("q", Some("text/plain; charset=utf-16le"), b"")]);
        assert_eq!(whole(B, &body).args, pairs(&[("q", ""), ("after", "SECRET")]));
    }

    /// A field part in a charset neither its bytes nor a transcoder read,
    /// or with two of them, is refused at its header block, and the rest of
    /// the body is read raw.
    #[test]
    fn a_charset_the_scanner_cannot_read_is_refused() {
        let first = typed("a", None, b"1");
        let at = block_after(&first);
        for content_type in [
            "text/plain; charset=utf-7",
            "text/plain; charset=\"UTF-7\"",
            "text/plain; charset=cp037",
            "text/plain; charset=IBM037",
            "text/plain; charset=cp500",
            "text/plain; charset=cp1026",
            "text/plain; charset=x-cp037",
            "text/plain; charset=cp1140",
            "text/plain; charset=iso-2022-jp",
            "text/plain; charset=ISO-2022-KR",
            "text/plain; charset=\"csISO2022JP\"",
            "text/plain; charset=hz-gb-2312",
            "text/plain; charset=ibm1047",
            "text/plain; charset=ucs-2-internal",
            "text/plain; charset=utf-16-x",
            "text/plain; charset=x-unknown",
            "text/plain; charset=utf-8; charset=utf-7",
            "text/plain; charset=utf-8; CHARSET=utf-8",
            // Where the Java readers find a `charset` this reader does not:
            // Jetty and Spring 5.3 do not let a backslash escape a quote,
            // Spring 6.2 and commons-fileupload let one escape it outside
            // quotes too, and commons-fileupload needs no media type.
            "text/plain; x=\"\\\"; charset=utf-16le; y=\"z\"",
            "text/plain; x='\\\"'; charset=utf-16le; y='\\\"'",
            "charset=utf-16le",
            "charset=utf-8",
            "; charset=utf-8",
            // The word anywhere else.
            "text/plain; x=charset",
            "text/x-charset; charset=utf-8",
            // A byte above 0x7F: `ſ` (U+017F) folds to `s` beyond ASCII.
            "text/plain; char\u{17f}et=utf-16le",
            "text/plain; charset=utf-8; x=caf\u{e9}",
            "text/pl\u{e4}in",
        ] {
            let body = envelope(&[&first, &typed("q", Some(content_type), b"value")]);
            for step in CHARSET_STEPS {
                let run = scan_step(&body, step);
                let context = format!("{content_type:?} step {step}");
                assert_eq!(run.strict, [(StrictError::PartCharset, at)], "{context}");
                assert!(run.args.contains(&("a".to_owned(), "1".to_owned())), "{context}");
                assert!(!run.args.iter().any(|(name, _)| name == "after"), "{context}");
                assert!(run.bodies.concat().contains("SECRET"), "{context}: read raw");
            }
        }
    }

    /// A request `Content-Type` with no `charset`.
    const REQUEST: &str = "multipart/form-data; boundary=b";

    /// [`scan_step`], for a request whose `Content-Type` is `content_type`.
    fn request_step(content_type: &str, body: &[u8], step: usize) -> Run {
        let step = if step == 0 { body.len().max(1) } else { step };
        scan_request(B, Some(content_type), body, step, 0)
    }

    /// The request's UTF-16 or UTF-32 `charset` is the charset of every
    /// field without one of its own, as Tomcat, Jetty and Django decode it,
    /// and agrees with a field that names the same: the field is shown
    /// transcoded besides its bytes, whatever window edge cuts it.
    #[test]
    fn the_request_charset_reads_the_fields_without_their_own() {
        let text = "127.0.0.1;whoami \u{e9}\u{1f600}";
        for (charset, value) in [
            ("utf-16le", utf16le(text)),
            ("\"UTF-16LE\"", utf16le(text)),
            ("utf-16", utf16le(text)),
            ("utf-16", utf16be(text)),
            ("utf-16be", utf16be(text)),
            ("utf-32le", utf32le(text)),
            ("UTF-32BE", utf32be(text)),
            ("utf16", utf16be(text)),
            ("unicode", utf16le(text)),
            ("UnicodeLittleUnmarked", utf16le(text)),
        ] {
            let content_type = format!("{REQUEST}; charset={charset}");
            let own = format!("text/plain; charset={charset}");
            for part_type in [None, Some("text/plain"), Some(own.as_str())] {
                let body = [typed("q", part_type, &value), b"--b--\r\n".to_vec()].concat();
                for step in CHARSET_STEPS {
                    let run = request_step(&content_type, &body, step);
                    let context = format!("{content_type} part {part_type:?} step {step}");
                    assert_eq!(run.strict, NO_STRICT, "{context}");
                    let shown = values(&run, "q");
                    assert!(shown.iter().any(|v| v == text), "{context}: {shown:?}");
                    assert!(
                        shown.iter().any(|v| *v == String::from_utf8_lossy(&value)),
                        "{context}: the bytes are shown too"
                    );
                }
            }
        }
    }

    /// A field that names another `charset` than the request's UTF-16 or
    /// UTF-32 one is refused at its header block: Tomcat and Django read it
    /// in the request's, Jetty and Spring in its own.
    #[test]
    fn a_field_charset_that_contradicts_a_wide_request_charset_is_refused() {
        // An empty value is well-formed in every charset.
        let first = typed("a", None, b"");
        let at = block_after(&first);
        for (request, part_type) in [
            ("utf-16le", "text/plain; charset=utf-8"),
            ("utf-16le", "text/plain; charset=iso-8859-1"),
            ("utf-16le", "text/plain; charset=utf-16be"),
            ("utf-16", "text/plain; charset=utf-16le"),
            ("utf-32le", "text/plain; charset=utf-16le"),
            ("unicode", "text/plain; charset=UnicodeBigUnmarked"),
        ] {
            let content_type = format!("{REQUEST}; charset={request}");
            let body = envelope(&[&first, &typed("q", Some(part_type), &utf16le("v"))]);
            for step in CHARSET_STEPS {
                let run = request_step(&content_type, &body, step);
                let context = format!("{request} / {part_type} step {step}");
                assert_eq!(run.strict, [(StrictError::PartCharset, at)], "{context}");
                assert!(run.body().contains("SECRET"), "{context}: read raw");
            }
        }
        // Another name of the same charset agrees.
        for (request, part_type) in [
            ("utf-16", "text/plain; charset=UTF_16"),
            ("utf-16le", "text/plain; charset=x-utf-16le"),
        ] {
            let content_type = format!("{REQUEST}; charset={request}");
            let body = envelope(&[&first, &typed("q", Some(part_type), &utf16le("v"))]);
            let run = request_step(&content_type, &body, 0);
            assert_eq!(run.strict, NO_STRICT, "{request} / {part_type}");
            assert!(values(&run, "q").iter().any(|v| v == "v"), "{request} / {part_type}");
        }
    }

    /// A request `charset` the scanner cannot read, two of them, or one the
    /// Java readers may find where this reader does not, refuses the body at
    /// offset 0 and reads it raw: Tomcat and Django decode every field, and
    /// Django every file name, by it. Python's text codecs count: Django
    /// accepts any name `codecs.lookup` does.
    #[test]
    fn a_request_charset_the_scanner_cannot_read_refuses_the_body() {
        for params in [
            "charset=utf-7",
            "charset=unicode_escape",
            "charset=raw_unicode_escape",
            "charset=rot13",
            "charset=punycode",
            "charset=cp037",
            "charset=x-unknown",
            "charset=cp037",
            "charset=cp500",
            "charset=cp1026",
            "charset=\"utf-16le:2024\"",
            "charset=utf-8; charset=utf-16le",
            "x=\"\\\"; charset=utf-16le; y=\"z\"",
            "x=charset",
            "char\u{17f}et=utf-16le",
            "x=caf\u{e9}",
        ] {
            let content_type = format!("{REQUEST}; {params}");
            let body = envelope(&[&typed("q", None, b"value")]);
            for step in CHARSET_STEPS {
                let run = request_step(&content_type, &body, step);
                let context = format!("{content_type} step {step}");
                assert_eq!(run.strict, [(StrictError::PartCharset, 0)], "{context}");
                assert!(values(&run, "q").is_empty(), "{context}: no field is read");
                assert!(run.body().contains("SECRET"), "{context}: read raw");
            }
        }
    }

    /// A call without body bytes (the header phase) leaves the request
    /// `charset` refusal to the first bytes, so a request is refused, and
    /// counted, once; a blocking caller refuses it with
    /// [`refuse_request_charset`] before the body is sent.
    #[test]
    fn a_request_charset_is_refused_with_the_first_body_bytes() {
        let content_type = format!("{REQUEST}; charset=utf-7");
        let mut scanner = MultipartScanner::new(B, Some(&content_type));
        assert_eq!(scanner.feed(b"", 0).strict, None, "no body bytes");
        let body = envelope(&[&typed("q", None, b"value")]);
        assert_eq!(scanner.feed(&body, 0).strict, Some((StrictError::PartCharset, 0)));
        assert_eq!(scanner.feed(b"", 0).strict, None, "handed over once");

        assert_eq!(
            refuse_request_charset(&content_type),
            Some((StrictError::PartCharset, 0))
        );
        for readable in [REQUEST.to_owned(), format!("{REQUEST}; charset=utf-16le")] {
            assert_eq!(refuse_request_charset(&readable), None, "{readable}");
        }
    }

    /// An ASCII-compatible request `charset`, or none, changes nothing: a
    /// field is read as its own `charset` says.
    #[test]
    fn an_ascii_compatible_request_charset_changes_nothing() {
        let text = "127.0.0.1;whoami";
        for content_type in [
            REQUEST.to_owned(),
            format!("{REQUEST}; charset=UTF-8"),
            format!("{REQUEST}; charset=ISO-8859-1"),
            format!("{REQUEST}; charset=\"windows-31j\""),
            "multipart/form-data; charset=utf-8; boundary=b".to_owned(),
            // B61 L5: an empty `charset` is no declaration.
            format!("{REQUEST}; charset="),
            format!("{REQUEST}; charset=\"\""),
        ] {
            for (part_type, value, readings) in [
                (None, text.as_bytes().to_vec(), 1),
                (Some("text/plain; charset=utf-8"), text.as_bytes().to_vec(), 1),
                (Some("text/plain; charset=\"\""), text.as_bytes().to_vec(), 1),
                (Some("text/plain; charset="), text.as_bytes().to_vec(), 1),
                (
                    Some("application/octet-stream; charset=binary"),
                    text.as_bytes().to_vec(),
                    1,
                ),
                (Some("text/plain; charset=utf-16le"), utf16le(text), 2),
            ] {
                let body = envelope(&[&typed("q", part_type, &value)]);
                let run = request_step(&content_type, &body, 0);
                let context = format!("{content_type} part {part_type:?}");
                assert_eq!(run.strict, NO_STRICT, "{context}");
                let shown = values(&run, "q");
                assert_eq!(shown.len(), readings, "{context}: {shown:?}");
                assert!(shown.iter().any(|v| v == text), "{context}: {shown:?}");
            }
        }
    }

    /// Two `Content-Type` lines in a field part, or whitespace before the
    /// colon of one, are refused as a part header PHP and other parsers
    /// read differently; a file part's charset is not read at all.
    #[test]
    fn a_field_parts_content_type_must_be_one_line() {
        let first = typed("a", None, b"1");
        let at = block_after(&first);
        for header in [
            "Content-Type: text/plain; charset=utf-8\r\nContent-Type: text/plain; charset=utf-16le\r\n",
            "Content-Type : text/plain; charset=utf-16le\r\n",
        ] {
            let part = format!("--b\r\nContent-Disposition: form-data; name=\"q\"\r\n{header}\r\nv\r\n");
            let body = envelope(&[&first, part.as_bytes()]);
            let run = whole(B, &body);
            assert_eq!(run.strict, [(StrictError::InvalidPartHeader, at)], "{header:?}");
        }
        for header in [
            "Content-Type: text/plain; charset=utf-7\r\n",
            "Content-Type: text/plain\r\nContent-Type: text/plain; charset=cp037\r\n",
        ] {
            let part = format!(
                "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n{header}\r\n+ADs-\r\n"
            );
            let run = whole(B, &envelope(&[part.as_bytes()]));
            assert_eq!(run.strict, NO_STRICT, "{header:?}");
            assert_eq!(run.files, strings(&["a.txt"]));
        }
    }

    /// A value that is not well-formed in the reading its byte-order mark,
    /// or without one its charset, selects is refused at its part's header
    /// block in every window cut: a lone surrogate, a unit that is no Unicode
    /// scalar value, and a code unit or a surrogate pair the delimiter cuts
    /// short. The rest of the body is read raw.
    #[test]
    fn a_value_that_is_not_well_formed_in_its_charset_is_refused() {
        let first = typed("a", None, b"1");
        let at = block_after(&first);
        let le = Some("text/plain; charset=utf-16le");
        let bare = Some("text/plain; charset=utf-16");
        let utf32 = Some("text/plain; charset=utf-32le");
        let odd = [utf16le("ab"), vec![b'c']].concat();
        for (label, content_type, value) in [
            ("lone low surrogate", le, units_le(&[0x61, 0xDC00, 0x62])),
            ("high surrogate before a character", le, units_le(&[0xD800, 0x61])),
            ("two high surrogates", le, units_le(&[0xD800, 0xD801, 0xDC00])),
            ("high surrogate at the end", le, units_le(&[0x61, 0xD800])),
            ("odd byte count", le, odd.clone()),
            ("odd byte count, bare utf-16", bare, odd.clone()),
            ("lone surrogate, bare utf-16", bare, units_le(&[0xDC00, 0x61])),
            ("odd byte count, mark only", None, [&[0xFF, 0xFE][..], &odd].concat()),
            ("unit above U+10FFFF", utf32, 0x0011_0000_u32.to_le_bytes().to_vec()),
            ("surrogate as a UTF-32 unit", utf32, 0xD800_u32.to_le_bytes().to_vec()),
            ("UTF-32 unit cut short", utf32, [utf32le("a"), vec![b'b', 0]].concat()),
            ("UTF-32LE mark, cut short", None, vec![0xFF, 0xFE, 0, 0, b'a']),
            ("one byte", le, vec![b'a']),
        ] {
            let body = envelope(&[&first, &typed("q", content_type, &value)]);
            for step in CHARSET_STEPS {
                let run = scan_step(&body, step);
                let context = format!("{label} step {step}");
                assert_eq!(run.strict, [(StrictError::PartCharset, at)], "{context}");
                assert!(!run.args.iter().any(|(name, _)| name == "after"), "{context}");
                assert!(run.bodies.concat().contains("SECRET"), "{context}: read raw");
            }
        }
    }

    /// A `_charset_` field must be empty or name an ASCII-compatible
    /// charset, whatever window edge cuts it.
    #[test]
    fn a_charset_default_must_be_ascii_compatible() {
        let first = typed("a", None, b"1");
        let at = block_after(&first);
        let long = "x".repeat(MAX_CHARSET_NAME_BYTES + 1);
        for (value, refused) in [
            ("UTF-8", false),
            (" windows-1252\t", false),
            ("iso-8859-15", false),
            ("\"windows-31j\"", false),
            ("cp932", false),
            ("", false),
            ("utf-16", true),
            ("utf-16 le", true),
            ("UTF-16 LE", true),
            ("UTF-32LE", true),
            ("utf-7", true),
            ("cp037", true),
            ("\"utf-7\"", true),
            ("iso-2022-jp", true),
            ("\"windows-31j", true),
            (long.as_str(), true),
        ] {
            for name in ["_charset_", "_CHARSET_"] {
                let body = envelope(&[&first, &typed(name, None, value.as_bytes())]);
                for step in CHARSET_STEPS {
                    let run = scan_step(&body, step);
                    let context = format!("{name}={value:?} step {step}");
                    if refused {
                        assert_eq!(run.strict, [(StrictError::PartCharset, at)], "{context}");
                    } else {
                        assert_eq!(run.strict, NO_STRICT, "{context}");
                        assert!(
                            run.args.contains(&("after".to_owned(), "SECRET".to_owned())),
                            "{context}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn ascii_compatible_names() {
        for name in [
            "utf-8",
            "utf8",
            "us-ascii",
            "ascii",
            "iso-8859-1",
            "iso_8859-1",
            "iso8859-15",
            "iso-8859-16",
            "latin1",
            "latin10",
            "windows-1250",
            "windows-1258",
            "cp1252",
            "koi8-r",
            "koi8-u",
            "gbk",
            "gb2312",
            "gb18030",
            "big5",
            "shift_jis",
            "shift-jis",
            "sjis",
            "x-sjis",
            "ms_kanji",
            "csshiftjis",
            "windows-31j",
            "cp932",
            "euc-jp",
            "euc-kr",
            "cp949",
            "big5-hkscs",
            "tis-620",
            "windows-874",
            "iso-8859-11",
            "iso88591",
            "iso885916",
            "x-cp1251",
            "iso_8859-1:1987",
            "unicode-1-1-utf-8",
        ] {
            assert!(ascii_compatible(name), "{name}");
        }
        for name in [
            "",
            "utf-7",
            "utf-16",
            "cp037",
            "ibm037",
            "cp500",
            "cp1140",
            "iso-8859-0",
            "iso-8859-17",
            "iso-8859-01",
            "iso-8859-+1",
            "iso-8859-",
            "latin0",
            "latin11",
            "windows-1249",
            "windows-1259",
            "cp125",
            "iso-2022-jp",
            "iso-2022-jp-2",
            "csiso2022jp",
            "iso-2022-kr",
            "csiso2022kr",
            "iso-2022-cn",
            "iso-2022-cn-ext",
            "hz-gb-2312",
            "ibm1047",
            "cp1047",
            "ibm500",
            "ucs-2",
            "unicode",
            "iso8859",
            "iso88590",
            "iso885917",
            "x-cp1249",
            "UTF-8",
            "\"utf-8\"",
            " utf-8",
        ] {
            assert!(!ascii_compatible(name), "{name}");
        }
    }

    /// Every listed name is a lowercase, trimmed label a `_charset_` field
    /// can hold, listed once, and not a charset that is transcoded.
    #[test]
    fn pass_through_names_are_well_formed() {
        for (i, name) in PASS_THROUGH.iter().enumerate() {
            assert!(!name.is_empty() && name.len() <= MAX_CHARSET_NAME_BYTES, "{name}");
            assert_eq!(*name, name.to_ascii_lowercase(), "{name}");
            assert_eq!(*name, name.trim(), "{name}");
            assert!(WideCharset::named(name).is_none(), "{name}");
            assert!(
                !PASS_THROUGH.get(i + 1..).unwrap_or_default().contains(name),
                "{name} twice"
            );
        }
    }

    /// Lone surrogates in the second reading of a bare `utf-16` (the
    /// big-endian one) do not refuse the part, and a value cut by a window
    /// edge mid-mark is still read by its mark.
    #[test]
    fn only_the_held_reading_refuses() {
        // Every character's low byte is a surrogate's high byte when read
        // big-endian.
        let text = "\u{d8}\u{dc}\u{df}\u{dd}";
        let body = envelope(&[&typed("q", Some("text/plain; charset=utf-16"), &utf16le(text))]);
        for step in CHARSET_STEPS {
            let run = scan_step(&body, step);
            assert_eq!(run.strict, NO_STRICT, "step {step}");
            assert!(values(&run, "q").iter().any(|v| v == text), "step {step}");
        }
    }

    /// A transcoded field keeps its heap bounded too, one reading of a 1 MiB
    /// `utf-16le` value and two of a bare `utf-16` one under a 4000-byte
    /// name: each reading's fragment buffer adds about 64 KiB of capacity to
    /// the bytes' 128 KiB. Each transcoded reading is shown in fragments of
    /// at most [`FRAGMENT_BYTES`] that overlap, so a word a window edge cuts
    /// is whole in one of them. (The bytes reading is shown as every field's
    /// bytes are, with U+FFFD for bytes that are not UTF-8.)
    #[test]
    fn a_transcoded_field_keeps_its_state_small() {
        let filler = "v\u{e9}\u{1f600}".repeat(1 << 16);
        let word = "127.0.0.1;whoami";
        let value = utf16le(&format!("{filler}{word}{filler}"));
        let marked = [&[0xFF, 0xFE][..], &value].concat();
        for (content_type, value, cap) in [
            ("text/plain; charset=utf-16le", &value, 196 * 1024),
            ("text/plain; charset=utf-16", &value, 260 * 1024),
            // A UTF-16 mark under a UTF-32 charset that fixes no order: the
            // mark's reading and both UTF-32 ones.
            ("text/plain; charset=utf-32", &marked, 324 * 1024),
        ] {
            let body = envelope(&[&typed(&"n".repeat(4000), Some(content_type), value)]);
            let edge = body.len() / 2;
            for step in [64 * 1024, 7919, 509, edge] {
                let context = format!("{content_type} step {step}");
                let run = scan(B, &body, step, 4 * 1024);
                assert!(run.strict.is_empty(), "{context}: {:?}", run.strict);
                assert!(run.max_retained <= cap, "{context}: {}", run.max_retained);
                transcoded_fragments_overlap(&run, word, &context);
            }
        }
    }

    /// The transcoded fragments of the 4000-byte-named field are within the
    /// cap, and one of them holds `word` whole.
    fn transcoded_fragments_overlap(run: &Run, word: &str, context: &str) {
        let text: Vec<usize> = run
            .args
            .iter()
            .filter(|(name, value)| name.len() == 4000 && !value.contains('\u{FFFD}'))
            .map(|(_, value)| value.len())
            .collect();
        assert!(text.len() > 2, "{context}: {text:?}");
        assert!(
            text.iter().all(|&len| len <= FRAGMENT_BYTES),
            "{context}: a fragment over the cap: {text:?}"
        );
        assert!(run.args.iter().any(|(_, v)| v.contains(word)), "{context}");
    }

    // ── Bounds ───────────────────────────────────────────────────────────────

    #[test]
    fn retained_state_stays_small() {
        let field = format!(
            "--b\r\nContent-Disposition: form-data; name=\"{}\"\r\n\r\n{}\r\n--b--",
            "n".repeat(4000),
            "v".repeat(1 << 20)
        );
        let mut file = b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\n\r\n".to_vec();
        let mut seed = 0x0B49_u64;
        while file.len() < 10 << 20 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            file.extend_from_slice(&seed.to_le_bytes());
        }
        file.extend_from_slice(b"\r\n--b--");
        let header = format!(
            "--b\r\nContent-Disposition: form-data; name=\"{}\"\r\nX: {}\r\nY: {}\r\n\r\nv\r\n--b--",
            "n".repeat(4000),
            "y".repeat(4000),
            "z".repeat(MAX_PART_HEADER_BYTES - 8150)
        );
        for (label, body) in [
            ("1 MiB field", field.as_bytes()),
            ("10 MiB file", &file),
            ("8 KiB header", header.as_bytes()),
        ] {
            for step in [64 * 1024, 7919, 509] {
                let run = scan(B, body, step, 4 * 1024);
                assert!(run.strict.is_empty(), "{label}");
                // Heap: an open value's fragment buffer, which grows to 128
                // KiB once and is drained without shrinking, its name and
                // the header block.
                assert!(
                    run.max_retained <= 132 * 1024,
                    "{label} step {step}: {}",
                    run.max_retained
                );
            }
        }
    }

    #[test]
    fn arbitrary_bytes_never_panic() {
        const ALPHABET: &[u8] = b"-b\r\n \t\"=;:xX\xff\xe2";
        let mut seed = 0x5EED_u64;
        for len in 0..400usize {
            let mut body = Vec::with_capacity(len);
            for _ in 0..len {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                body.push(*ALPHABET.get(usize::try_from(seed % 14).unwrap()).unwrap());
            }
            for step in [1, 3, 17, 64] {
                let _ = scan(B, &body, step, 4);
            }
        }
    }

    // ── The delimiter search: substring searcher against the search table ──

    /// Where an occurrence ends, or how much of the delimiter is left open.
    type Found = Result<usize, usize>;

    /// The search table stepped one byte at a time, as the delimiter search
    /// ran before it had a substring searcher: the reference for the
    /// scanner's delimiter search and for `search`.
    fn search_byte_by_byte(needle: &[u8], open: usize, hay: &[u8]) -> Found {
        let table = fallback(needle);
        let mut k = open;
        for (i, &b) in hay.iter().enumerate() {
            while k > 0 && needle.get(k) != Some(&b) {
                k = table.get(k.saturating_sub(1)).copied().unwrap_or(0);
            }
            if needle.get(k) == Some(&b) {
                k = k.saturating_add(1);
            }
            if k >= needle.len() {
                return Ok(i.saturating_add(1));
            }
        }
        Err(k)
    }

    /// `hay` cut at `cuts` and searched piece by piece from nothing open, the
    /// way the scanner carries the search across windows: where each
    /// occurrence ends, and what each piece leaves open. The search starts
    /// over after an occurrence, to reach more states than the scanner,
    /// which stops at the first.
    fn in_pieces(search: &mut dyn FnMut(usize, &[u8]) -> Found, hay: &[u8], cuts: &[usize]) -> Vec<Found> {
        let mut found = Vec::new();
        let mut open = 0;
        let mut at = 0;
        for &end in cuts.iter().chain(std::iter::once(&hay.len())) {
            loop {
                match search(open, hay.get(at..end).unwrap()) {
                    Ok(n) => {
                        at += n;
                        found.push(Ok(at));
                        open = 0;
                    }
                    Err(k) => {
                        found.push(Err(k));
                        open = k;
                        at = end;
                        break;
                    }
                }
            }
        }
        found
    }

    /// Random bytes drawn from `alphabet`.
    fn draw(seed: &mut u64, alphabet: &[u8], len: usize) -> Vec<u8> {
        (0..len)
            .map(|_| {
                *seed ^= *seed << 13;
                *seed ^= *seed >> 7;
                *seed ^= *seed << 17;
                *alphabet
                    .get(usize::try_from(*seed % alphabet.len() as u64).unwrap())
                    .unwrap()
            })
            .collect()
    }

    /// The inputs a delimiter search meets at its worst: random bytes over
    /// the delimiter's own bytes and the line breaks, random bytes of any
    /// value, long runs of `-`, near misses of the delimiter (each prefix,
    /// repeated and overlapping, each byte changed), and CR-heavy data.
    fn search_inputs(needle: &[u8], seed: &mut u64) -> Vec<Vec<u8>> {
        let mut near: Vec<u8> = needle.to_vec();
        near.extend_from_slice(b"\r\nx");
        let cr_heavy = [b'\r', b'\r', b'\r', b'\n', b'-', *needle.last().unwrap()];
        let mut inputs = Vec::new();
        for len in 0..120 {
            inputs.push(draw(seed, &near, len));
        }
        let any: Vec<u8> = (0..=255).collect();
        for len in (0..300).step_by(15) {
            inputs.push(draw(seed, &any, len));
        }
        for len in 0..60 {
            inputs.push(draw(seed, &cr_heavy, len));
        }
        for run in [0, 1, 2, 3, needle.len() - 1, needle.len(), 2 * needle.len() + 3, 200] {
            let dashes = vec![b'-'; run];
            inputs.push(dashes.clone());
            inputs.push([dashes.as_slice(), needle, dashes.as_slice()].concat());
            inputs.push([dashes.as_slice(), b"\r\n", needle].concat());
        }
        for m in 0..needle.len() {
            let prefix = needle.get(..m).unwrap();
            inputs.push([prefix, prefix, prefix].concat());
            inputs.push([prefix, b"\r\n", prefix, b"\r", prefix].concat());
            inputs.push([prefix, needle].concat());
            inputs.push([b"x", prefix, needle, prefix].concat());
            let mut changed = needle.to_vec();
            let byte = changed.get_mut(m).unwrap();
            *byte = if *byte == b'x' { b'y' } else { b'x' };
            inputs.push([changed.as_slice(), needle].concat());
            inputs.push([changed.as_slice(), changed.as_slice(), b"\n"].concat());
        }
        inputs
    }

    /// The substring searcher changes nothing: from every open state, and cut
    /// at every byte, the scanner's delimiter search, and `search` on its
    /// own, give what the search table stepped byte by byte gives, for
    /// delimiters built to overlap themselves and real ones.
    #[test]
    fn the_delimiter_search_matches_the_byte_by_byte_search() {
        let mut seed = 0xB49A_u64;
        let a70 = "a".repeat(70);
        let d70 = "-".repeat(70);
        let xd35 = "x-".repeat(35);
        let boundaries = [
            "b",
            "-",
            "--",
            "a-",
            "-a",
            "ab",
            "aab",
            "aba",
            "REAL",
            "-R-",
            "aaaaaaaaaaaaaaaaaaab",
            "----WebKitFormBoundary7MA4YWxkTrZu0gW",
            a70.as_str(),
            d70.as_str(),
            xd35.as_str(),
        ];
        let mut checked = 0usize;
        for boundary in boundaries {
            let mut scanner = MultipartScanner::new(boundary, None);
            let needle = scanner.delimiter.clone();
            assert_eq!(needle, [b"--".as_slice(), boundary.as_bytes()].concat());
            let table = fallback(&needle);
            let finder = memmem::Finder::new(&needle).into_owned();
            let mut fast = |open: usize, hay: &[u8]| {
                scanner.text_match = open;
                match scanner.find_delimiter(hay) {
                    Some(end) => {
                        assert_eq!(scanner.text_match, 0);
                        Ok(end)
                    }
                    None => Err(scanner.text_match),
                }
            };
            let mut reference = |open: usize, hay: &[u8]| search_byte_by_byte(&needle, open, hay);
            for hay in search_inputs(&needle, &mut seed) {
                for open in 0..needle.len() {
                    let want = reference(open, &hay);
                    let ctx = format!(
                        "boundary {boundary:?}, open {open}, hay {:?}",
                        String::from_utf8_lossy(&hay)
                    );
                    assert_eq!(fast(open, &hay), want, "{ctx}");
                    assert_eq!(search(&needle, &table, &finder, open, &hay), want, "{ctx}");
                }
                for cut in 0..=hay.len() {
                    assert_eq!(
                        in_pieces(&mut fast, &hay, &[cut]),
                        in_pieces(&mut reference, &hay, &[cut]),
                        "boundary {boundary:?}, cut {cut}, hay {:?}",
                        String::from_utf8_lossy(&hay)
                    );
                }
                let mut cuts: Vec<usize> = draw(&mut seed, &[1, 2, 3, 5, 8], 8)
                    .iter()
                    .scan(0usize, |at, &d| {
                        *at += usize::from(d);
                        Some(*at)
                    })
                    .filter(|&c| c <= hay.len())
                    .collect();
                cuts.dedup();
                assert_eq!(
                    in_pieces(&mut fast, &hay, &cuts),
                    in_pieces(&mut reference, &hay, &cuts),
                    "boundary {boundary:?}, cuts {cuts:?}, hay {:?}",
                    String::from_utf8_lossy(&hay)
                );
                checked += 1;
            }
        }
        assert!(checked > 5_000, "{checked}");
    }
}
