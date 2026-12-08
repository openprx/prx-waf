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
//! A delimiter is recognised only at a true line start of the body, the part
//! state survives the window edge, and the bytes of a field value are shown
//! to the rules in the window where they arrive.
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
//! # Lost inspection is refused, not tolerated
//!
//! A condition under which some byte the origin parses would go uninspected is
//! a [`StrictError`]: no delimiter line in the first 64 KiB, a delimiter line
//! after the close delimiter, more than [`MAX_PARTS`] parts, a header block
//! over the caps, delimiter padding over [`MAX_DELIMITER_PADDING`], and a gap
//! between windows. From that point the scanner reads the rest of the body
//! raw ([`Phase::Raw`]), so a request let through by `log_only_mode` is still
//! inspected. Conditions that lose nothing (a short preamble, an epilogue
//! without a delimiter line, `--<boundary>X` lines, nameless parts, LF-only
//! line breaks, a body that ends inside a part) are tolerated.
//!
//! # Bounds
//!
//! Between windows the scanner keeps the delimiter, the head of a line that
//! may still be a delimiter line, an open header block (at most
//! [`MAX_PART_HEADER_BYTES`]), the open field's name and the 4 KiB fragment
//! overlap: under 5 KiB in the steady state and about 12.5 KiB at most.
//! Nothing can panic: all indexing goes through `get`.

use std::mem;

use waf_common::MAX_FORM_ARGS;
use waf_common::metrics::{self, BudgetEvent};

use super::{MAX_BOUNDARY_LEN, MAX_PART_HEADER_BYTES, MAX_PART_HEADER_LINES, disposition_params, is_disposition, text};
use crate::checks::body_processors::{FOLD_SEPARATOR, FRAGMENT_BYTES, FRAGMENT_OVERLAP_BYTES, incomplete_utf8_tail};

/// Parts one request may carry before it is refused.
///
/// `ModSecurity`'s recommended `SecArgumentsLimit` and PHP's `max_input_vars`
/// are both 1 000. The CRS cost of a large form is bounded per window by the
/// member fold, so this cap exists to refuse what an origin would cut off, not
/// to bound the scanner.
const MAX_PARTS: u32 = 1000;

/// Transport padding (SP and HT) allowed between a boundary and the line break
/// of its delimiter line.
///
/// RFC 2046 allows padding but bounds nothing; real clients send none. The
/// bound is what keeps the line head the scanner carries across a window edge
/// to a constant.
const MAX_DELIMITER_PADDING: usize = 64;

/// A body whose first 64 KiB hold no delimiter line holds no part.
const NO_PARTS_WITHIN: u64 = 64 * 1024;

/// Why a multipart body is refused, decided from the body bytes and their
/// offsets. One is latched per request, at its first occurrence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrictError {
    /// No delimiter line in the first 64 KiB of the body.
    NoParts,
    /// A delimiter line after the close delimiter: a parser that reads past
    /// the close (PHP does) parses a part the rules never saw.
    DelimiterAfterClose,
    /// More than [`MAX_PARTS`] parts in one request.
    Parts,
    /// A part header block over [`MAX_PART_HEADER_BYTES`].
    PartHeaderBytes,
    /// A part header block over [`MAX_PART_HEADER_LINES`] lines.
    PartHeaderLines,
    /// More than [`MAX_DELIMITER_PADDING`] bytes of transport padding after a
    /// boundary.
    DelimiterPadding,
    /// The caller skipped bytes between two windows.
    WindowDesync,
}

impl StrictError {
    /// The reason as it appears in the block detail and the log.
    pub const fn label(self) -> &'static str {
        match self {
            Self::NoParts => "no_parts",
            Self::DelimiterAfterClose => "delimiter_after_close",
            Self::Parts => "parts",
            Self::PartHeaderBytes => "part_header_bytes",
            Self::PartHeaderLines => "part_header_lines",
            Self::DelimiterPadding => "delimiter_padding",
            Self::WindowDesync => "window_desync",
        }
    }
}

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
    /// in this window.
    pub files: Vec<String>,
    /// `FILES_NAMES`: the `name` of those file parts.
    pub files_names: Vec<String>,
    /// `MULTIPART_PART_HEADERS`: the lines of every header block that
    /// completed in this window, verbatim.
    pub part_headers: Vec<String>,
    /// `REQUEST_BODY`: the quoted parameter values of the header blocks and
    /// the field fragments of this window, newline-separated. File content is
    /// absent (see `super::Multipart::payload_surface`). While no delimiter
    /// line has been seen, the window's bytes themselves; after a strict
    /// error, the raw window.
    pub body: String,
    /// The first strict error of the request and its absolute offset, handed
    /// over in the window it was found in and never again.
    pub strict: Option<(StrictError, u64)>,
    /// No delimiter line has been seen by the end of this window: every byte
    /// so far was preamble. A caller that knows this window ends the body
    /// refuses it as [`StrictError::NoParts`].
    pub in_preamble: bool,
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
    /// The whole delimiter, then `n` bytes of transport padding.
    Padding(usize),
    /// The whole delimiter and one `-`.
    Dash,
    /// The whole delimiter, then `n` bytes of padding and a CR.
    Cr(usize),
}

/// Where emitted text goes.
#[derive(Debug, Clone, Copy)]
enum Sink<'a> {
    /// A field's value: an `ARGS_POST` member when it is named, and
    /// `REQUEST_BODY` either way.
    Field(Option<&'a str>),
    /// Raw bytes after a strict error: an anonymous member and `REQUEST_BODY`.
    Raw,
}

/// One window's output while it is being built.
#[derive(Debug, Default)]
struct Out {
    window: MultipartWindow,
    /// Members past [`MAX_FORM_ARGS`], as `name=value` entries.
    fold: String,
    /// The window's preamble bytes, shown only if the window never leaves the
    /// preamble.
    preamble: Vec<u8>,
}

impl Out {
    fn emit(&mut self, sink: Sink<'_>, value: String) {
        match sink {
            Sink::Field(Some(name)) => {
                self.body(&value);
                self.member(name, value);
            }
            Sink::Field(None) => self.body(&value),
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
    /// The block as `super::Multipart` measured it: up to the end of the last
    /// header line, without its line break. A line still being read counts
    /// once it holds more than a lone CR, because only an empty line can end
    /// the block.
    fn measured(&self) -> usize {
        let partial = self.buf.get(self.line_start..).unwrap_or_default();
        let partial = partial.strip_suffix(b"\r").unwrap_or(partial);
        if partial.is_empty() {
            self.complete.saturating_sub(self.last_break)
        } else {
            self.complete.saturating_add(partial.len())
        }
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
    value: Fragment,
}

/// Resumable scanner for one request's `multipart/*` body.
#[derive(Debug, Clone)]
pub struct MultipartScanner {
    /// `--` and the boundary.
    delimiter: Vec<u8>,
    phase: Phase,
    head: Head,
    /// The bytes of the current line while it may still be a delimiter line.
    line: Vec<u8>,
    /// Absolute offset of the current line's first byte.
    line_at: u64,
    /// In a field: the line break before the current line. RFC 2046 makes it
    /// part of the delimiter, so it is released to the value only once the
    /// line proves not to be one.
    held: &'static [u8],
    /// In a field: a CR at the end of the bytes read so far, held until the
    /// next byte says whether it starts a line break.
    pending_cr: bool,
    header: HeaderBlock,
    /// Absolute offset of the open header block's first byte.
    header_at: u64,
    field: Field,
    /// The raw text shown after a strict error.
    raw: Fragment,
    /// Parts opened so far in this request.
    parts: u32,
    /// The first strict error and its offset.
    strict: Option<(StrictError, u64)>,
    /// `strict` was handed over.
    reported: bool,
    /// The caller skipped bytes up to this offset; applied by the next feed.
    gap: Option<u64>,
    /// Absolute offset of the next byte.
    pos: u64,
}

impl MultipartScanner {
    /// A scanner for the envelope `boundary` delimits.
    ///
    /// `boundary` is the declared value, unquoted. One that cannot delimit
    /// lines (empty, longer than RFC 2046 allows, or holding a line break)
    /// leaves the scanner reading the body raw; the caller refuses such a
    /// header on its own.
    pub fn new(boundary: &str) -> Self {
        let usable = !boundary.is_empty() && boundary.len() <= MAX_BOUNDARY_LEN && !boundary.contains(['\r', '\n']);
        let mut delimiter = Vec::with_capacity(boundary.len().saturating_add(2));
        delimiter.extend_from_slice(b"--");
        delimiter.extend_from_slice(boundary.as_bytes());
        Self {
            delimiter,
            phase: if usable { Phase::Preamble } else { Phase::Raw },
            head: Head::Prefix(0),
            line: Vec::new(),
            line_at: 0,
            held: b"",
            pending_cr: false,
            header: HeaderBlock::default(),
            header_at: 0,
            field: Field::default(),
            raw: Fragment::default(),
            parts: 0,
            strict: None,
            reported: false,
            gap: None,
            pos: 0,
        }
    }

    /// Feed the body bytes not fed before, `new[0]` sitting at absolute
    /// offset `abs`, and return what this window shows the rules.
    pub fn feed(&mut self, new: &[u8], abs: u64) -> MultipartWindow {
        let mut out = Out::default();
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
        out.window.in_preamble = self.phase == Phase::Preamble;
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
            Head::Prefix(n) => {
                if self.delimiter.get(n) == Some(&b) {
                    self.line.push(b);
                    let n = n.saturating_add(1);
                    self.head = if n == self.delimiter.len() {
                        Head::Padding(0)
                    } else {
                        Head::Prefix(n)
                    };
                    1
                } else {
                    self.diverge(rest, out)
                }
            }
            Head::Padding(n) => match b {
                b'-' if n == 0 => {
                    self.line.push(b);
                    self.head = Head::Dash;
                    1
                }
                b' ' | b'\t' => {
                    self.line.push(b);
                    if n >= MAX_DELIMITER_PADDING {
                        self.fail(StrictError::DelimiterPadding, self.line_at, out);
                    } else {
                        self.head = Head::Padding(n.saturating_add(1));
                    }
                    1
                }
                b'\r' => {
                    self.line.push(b);
                    self.head = Head::Cr(n);
                    1
                }
                b'\n' => {
                    self.line.push(b);
                    self.delimiter_line(false, out);
                    1
                }
                _ => self.diverge(rest, out),
            },
            Head::Dash if b == b'-' => {
                self.line.push(b);
                self.delimiter_line(true, out);
                1
            }
            Head::Cr(_) if b == b'\n' => {
                self.line.push(b);
                self.delimiter_line(false, out);
                1
            }
            Head::Dash | Head::Cr(_) => self.diverge(rest, out),
        }
    }

    /// The current line is not a delimiter line: the line break before it and
    /// its head are ordinary bytes of the current phase, and `rest` continues
    /// the line.
    fn diverge(&mut self, rest: &[u8], out: &mut Out) -> usize {
        let held = mem::take(&mut self.held);
        let line = mem::take(&mut self.line);
        self.ordinary(held, out);
        self.ordinary(&line, out);
        self.line = line;
        self.line.clear();
        self.head = Head::Body;
        self.run(rest, out)
    }

    /// Bytes known to be data of the current phase, line breaks included.
    fn ordinary(&mut self, bytes: &[u8], out: &mut Out) {
        if bytes.is_empty() {
            return;
        }
        match self.phase {
            Phase::Preamble => out.preamble.extend_from_slice(bytes),
            Phase::Headers => {
                self.header.buf.extend_from_slice(bytes);
                self.check_header_bytes(out);
            }
            Phase::FieldBody => self
                .field
                .value
                .push(bytes, Sink::Field(self.field.name.as_deref()), out),
            Phase::Raw => self.raw.push(bytes, Sink::Raw, out),
            // File content is never copied (upstream's rule, see
            // `super::Multipart::payload_surface`) and the epilogue carries
            // nothing: only their line starts are read.
            Phase::FileBody | Phase::Epilogue => {}
        }
    }

    /// Read the rest of a line that is not a delimiter line, up to and
    /// including its LF.
    fn run(&mut self, rest: &[u8], out: &mut Out) -> usize {
        let eol = rest.iter().position(|&b| b == b'\n');
        let used = eol.map_or(rest.len(), |at| at.saturating_add(1));
        let run = rest.get(..used).unwrap_or(rest);
        let ends_line = eol.is_some();
        match self.phase {
            Phase::Preamble => out.preamble.extend_from_slice(run),
            Phase::Headers => self.header_bytes(run, ends_line, out),
            Phase::FieldBody => self.field_bytes(run, ends_line, out),
            Phase::Raw => self.raw.push(run, Sink::Raw, out),
            // Not copied; see `ordinary`.
            Phase::FileBody | Phase::Epilogue => {}
        }
        if ends_line && self.phase != Phase::Raw {
            self.head = Head::Prefix(0);
            self.line_at = self.pos.saturating_add(len_u64(used));
        }
        used
    }

    /// Field bytes up to and including a line's LF, or up to the window end.
    /// The line break before a possible delimiter is held, not appended.
    fn field_bytes(&mut self, run: &[u8], ends_line: bool, out: &mut Out) {
        let data = if ends_line {
            run.strip_suffix(b"\n").unwrap_or(run)
        } else {
            run
        };
        let Some((&last, init)) = data.split_last() else {
            if ends_line {
                // The LF alone: a CR held from the window before belongs to it.
                self.held = if mem::take(&mut self.pending_cr) {
                    b"\r\n"
                } else {
                    b"\n"
                };
            }
            return;
        };
        let sink = Sink::Field(self.field.name.as_deref());
        if mem::take(&mut self.pending_cr) {
            self.field.value.push(b"\r", sink, out);
        }
        let (data, trailing_cr) = if last == b'\r' { (init, true) } else { (data, false) };
        self.field.value.push(data, sink, out);
        if ends_line {
            self.held = if trailing_cr { b"\r\n" } else { b"\n" };
        } else {
            self.pending_cr = trailing_cr;
        }
    }

    /// Header-block bytes up to and including a line's LF, or up to the
    /// window end.
    fn header_bytes(&mut self, run: &[u8], ends_line: bool, out: &mut Out) {
        self.header.buf.extend_from_slice(run);
        if !ends_line {
            self.check_header_bytes(out);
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
        for line in block.split(|&b| b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                continue;
            }
            out.window.part_headers.push(text(line).into_owned());
            if disposition.is_none() && is_disposition(line) == Ok(true) {
                disposition = Some(line);
            }
        }
        // The quoted parameter values are the only part of the envelope an
        // `ARGS`-family rule sees upstream, and they reach `REQUEST_BODY`.
        for quoted in block.split(|&b| b == b'"').skip(1).step_by(2) {
            out.body(&text(quoted));
        }
        // The header lines and dispositions these helpers refuse are refused
        // once the scanner reports `super::StrictError`; until then such a
        // part is read as a nameless field.
        let (name, filename) = disposition
            .and_then(|line| disposition_params(line).ok())
            .unwrap_or_default();
        if let Some(filename) = filename {
            out.window.files.push(text(filename).into_owned());
            if let Some(name) = name {
                out.window.files_names.push(text(name).into_owned());
            }
            self.phase = Phase::FileBody;
        } else {
            self.field = Field {
                name: name.map(|name| text(name).into_owned()),
                value: Fragment::default(),
            };
            self.phase = Phase::FieldBody;
        }
    }

    /// A complete delimiter line (`close`: the close delimiter) at a true line
    /// start. Its bytes are in `self.line`.
    fn delimiter_line(&mut self, close: bool, out: &mut Out) {
        let at = self.line_at;
        if self.phase == Phase::Epilogue {
            self.fail(StrictError::DelimiterAfterClose, at, out);
            return;
        }
        self.held = b"";
        self.line.clear();
        self.end_part(out);
        if close {
            // The rest of the close line, and everything after it, is epilogue.
            self.phase = Phase::Epilogue;
            self.head = Head::Body;
            return;
        }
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

    /// A delimiter line ends the open part. A header block it cuts short is
    /// dropped: no origin parses a part without its header terminator.
    fn end_part(&mut self, out: &mut Out) {
        match self.phase {
            Phase::FieldBody => {
                let mut field = mem::take(&mut self.field);
                field.value.finish(Sink::Field(field.name.as_deref()), out);
            }
            Phase::Headers => self.header = HeaderBlock::default(),
            // Nothing of these is held.
            Phase::Preamble | Phase::FileBody | Phase::Epilogue | Phase::Raw => {}
        }
        self.pending_cr = false;
    }

    /// Latch `reason` (if it is the first) and read the rest of the body raw,
    /// starting with whatever was in flight: the open field's last bytes as
    /// its final fragment, an unfinished header block, this window's
    /// preamble, and the line head.
    fn fail(&mut self, reason: StrictError, at: u64, out: &mut Out) {
        if self.strict.is_none() {
            self.strict = Some((reason, at));
        }
        match self.phase {
            Phase::FieldBody => {
                let mut field = mem::take(&mut self.field);
                if mem::take(&mut self.pending_cr) {
                    field.value.push(b"\r", Sink::Field(field.name.as_deref()), out);
                }
                field.value.finish(Sink::Field(field.name.as_deref()), out);
            }
            Phase::Headers => {
                let block = mem::take(&mut self.header).buf;
                self.raw.push(&block, Sink::Raw, out);
            }
            Phase::Preamble => {
                let preamble = mem::take(&mut out.preamble);
                self.raw.push(&preamble, Sink::Raw, out);
            }
            // Nothing of these is held, or it is already raw.
            Phase::FileBody | Phase::Epilogue | Phase::Raw => {}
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
            Phase::FieldBody => {
                let Field { name, value } = &mut self.field;
                value.flush(Sink::Field(name.as_deref()), out);
            }
            Phase::Preamble => {
                // Nothing parsed yet: the window's bytes are what the
                // `REQUEST_BODY` rules read, as for an envelope that yields
                // nothing.
                let preamble = mem::take(&mut out.preamble);
                out.body(&String::from_utf8_lossy(&preamble));
            }
            Phase::Raw => self.raw.flush(Sink::Raw, out),
            // Nothing is open in these.
            Phase::Headers | Phase::FileBody | Phase::Epilogue => {}
        }
    }

    /// Bytes the scanner holds between windows. Exists so tests can pin the
    /// memory bound.
    #[cfg(test)]
    fn retained_bytes(&self) -> usize {
        [
            self.delimiter.len(),
            self.line.len(),
            self.held.len(),
            self.header.buf.len(),
            self.field.name.as_ref().map_or(0, String::len),
            self.field.value.buf.len(),
            self.raw.buf.len(),
        ]
        .iter()
        .sum()
    }
}

/// `usize` to `u64`, saturating (lossless on every supported target).
fn len_u64(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;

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
        in_preamble: bool,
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
            self.in_preamble = window.in_preamble;
        }

        fn body(&self) -> String {
            self.bodies.join("\n")
        }
    }

    /// Cut `body` the way the gateway does, `step` new bytes per window
    /// repeating up to `overlap` bytes of the one before, and feed each
    /// window's new bytes as `StructuredBodyScanner::feed` does.
    fn scan(boundary: &str, body: &[u8], step: usize, overlap: usize) -> Run {
        let mut scanner = MultipartScanner::new(boundary);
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
        assert!(!run.in_preamble);
    }

    /// The same bytes are a parameter in a field and withheld in a file,
    /// `filename=""` included (an untouched browser file input).
    #[test]
    fn only_a_file_parts_content_is_withheld() {
        let sqlish = "a';-- b || c";
        let field = format!("--b\r\nContent-Disposition: form-data; name=\"doc\"\r\n\r\n{sqlish}\r\n--b--\r\n");
        let run = whole(B, field.as_bytes());
        assert_eq!(run.args, pairs(&[("doc", sqlish)]));
        assert_eq!(run.body(), format!("doc\n{sqlish}"));
        for filename in ["q.pdf", ""] {
            let file = format!(
                "--b\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"{filename}\"\r\n\r\n{sqlish}\r\n--b--\r\n"
            );
            let run = whole(B, file.as_bytes());
            assert!(run.args.is_empty(), "{filename:?}");
            assert_eq!(run.files, strings(&[filename]));
            assert!(!run.body().contains(sqlish), "{filename:?}");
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

    /// One trailing CR is dropped from each header line, and a mixed
    /// `X: a\n\r\n` ends the block.
    #[test]
    fn a_mixed_header_terminator_ends_the_block() {
        let run = whole(B, b"--b\r\nContent-Disposition: form-data; name=\"f\"\n\r\nv\r\n--b--");
        assert_eq!(run.args, pairs(&[("f", "v")]));
        assert_eq!(
            run.part_headers,
            strings(&["Content-Disposition: form-data; name=\"f\""])
        );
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

    /// `--<boundary>` is a delimiter only at a true line start and only when a
    /// line break, padding or `--` follows it.
    #[test]
    fn delimiter_lookalikes_are_field_data() {
        let value = "x--b\r\n--bXtra\r\n--b-\r\n--b \tz\r\n--b\rq\r\n\r\r\n-";
        let body = format!("--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n{value}\r\n--b--\r\n");
        let run = whole(B, body.as_bytes());
        assert_eq!(run.args, pairs(&[("f", value)]));
    }

    /// RFC 2046 transport padding after a delimiter, up to the bound.
    #[test]
    fn transport_padding_is_tolerated_up_to_its_bound() {
        let pad = " ".repeat(MAX_DELIMITER_PADDING);
        let body =
            format!("--b{pad}\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nx\r\n--b\t\r\n\r\ny\r\n--b--");
        let run = whole(B, body.as_bytes());
        assert_eq!(run.args, pairs(&[("f", "x")]));
        assert_eq!(run.strict, NO_STRICT);
        assert_eq!(run.body(), "f\nx\ny");
    }

    #[test]
    fn a_preamble_and_an_epilogue_are_not_parts() {
        let body = "This is the preamble.\r\n--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nx\r\n\
                    --b--\r\nThis is the epilogue. --b\r\n";
        let run = whole(B, body.as_bytes());
        assert_eq!(run.args, pairs(&[("f", "x")]));
        assert_eq!(run.body(), "f\nx", "neither is shown once a part was parsed");
        assert_eq!(run.strict, NO_STRICT);
    }

    /// Until the first delimiter line the window's bytes are the body
    /// surface, as for an envelope that yields nothing.
    #[test]
    fn a_body_without_a_delimiter_is_shown_whole_and_flagged() {
        let run = whole(B, b"<?php system($_GET['c']); ?>");
        assert!(run.in_preamble);
        assert_eq!(run.body(), "<?php system($_GET['c']); ?>");
        assert!(run.strict.is_empty(), "under 64 KiB the caller decides");
        let closed = whole(B, b"--b--\r\n");
        assert!(!closed.in_preamble, "the close delimiter alone is an empty form");
        assert_eq!(closed.body(), "");
    }

    #[test]
    fn a_header_block_cut_by_a_delimiter_is_dropped() {
        let run = whole(B, b"--b\ntest\n--b\nyet another test\n--b--\n");
        assert_eq!(run.part_headers, strings(&[]));
        assert_eq!(run.args, pairs(&[]));
        assert_eq!(run.strict, NO_STRICT);
        assert!(!run.in_preamble);
    }

    #[test]
    fn header_lines_are_verbatim_and_the_first_disposition_binds() {
        let body = "--b\r\n\x0eContent-Disposition: form-data; name=\"file\"; filename=\"1.php\"\r\n\
                    Content-Disposition: form-data; name=\"post\"\r\n\
                    Content-Disposition: form-data; name=\"z\"; filename=\"z.php\"\r\n\r\nx\r\n--b--";
        let run = whole(B, body.as_bytes());
        assert_eq!(run.part_headers.len(), 3);
        assert!(run.part_headers.first().is_some_and(|line| line.starts_with('\u{0e}')));
        assert!(run.files.is_empty(), "the second line binds, and it is not a file");
        assert_eq!(run.args, pairs(&[("post", "x")]));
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
        binary.extend_from_slice(b"\x00\r\n--\r\n--b\x00\r\n--bX\r\n--b-\r\n\n--b \tq\r\r\n\xff\xfe--b");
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
                b"--b  \r\nContent-Disposition: form-data; name=\"pad\"\r\n\r\nx\r\n--b\t\nContent-Disposition: \
                  form-data; name=\"tab\"\n\ny\n--b--"
                    .to_vec(),
                vec![],
            ),
            (
                b"preamble line\r\n--not\r\n--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nv\r\n\
                  --b--\r\nepilogue --b\r\n--bX\r\n"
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
                  --b\r\nContent-Disposition: form-data; name=\"x\"\n\r\nmixed\r\n--b\r\nX: a\r\n--b--\r\n"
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
    /// the middle of a line reads it as the field data it is.
    #[test]
    fn a_window_starting_on_a_mid_line_delimiter_reads_field_data() {
        let head = "--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nAAAA";
        let forged = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\npayload";
        let body = format!("{head}{forged}\r\n--b--\r\n");
        let mut scanner = MultipartScanner::new(B);
        let first = scanner.feed(head.as_bytes(), 0);
        let second = scanner.feed(
            body.as_bytes().get(head.len()..).unwrap(),
            u64::try_from(head.len()).unwrap(),
        );
        assert_eq!(first.args, pairs(&[("q", "AAAA")]));
        assert_eq!(second.args, pairs(&[("q", &format!("AAAA{forged}"))]));
        assert!(second.files.is_empty(), "no file part was opened");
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
        let mut scanner = MultipartScanner::new(B);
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
        let header_bytes = format!(
            "{first}--b\r\nContent-Disposition: form-data; name=\"q\"\r\nX: {}\r\n\r\nSECRET\r\n--b--",
            "y".repeat(MAX_PART_HEADER_BYTES)
        );
        let mut header_lines = format!("{first}--b\r\n");
        for i in 0..=MAX_PART_HEADER_LINES {
            let _ = write!(header_lines, "X-{i}: v\r\n");
        }
        header_lines.push_str("\r\nSECRET\r\n--b--");
        let padding = format!(
            "{first}--b{}\r\n\r\nSECRET\r\n--b--",
            " ".repeat(MAX_DELIMITER_PADDING + 1)
        );
        let after_close = format!("{first}--b--\r\nepilogue\r\n{}--b--", part("q", "SECRET"));
        let after_close_at = u64::try_from(after_close.rfind("--b\r\nContent").unwrap()).unwrap();
        let mut parts = String::new();
        for i in 0..=MAX_PARTS {
            parts.push_str(&part(&format!("f{i}"), "1"));
        }
        let parts_at = u64::try_from(parts.rfind("--b\r\n").unwrap()).unwrap();
        parts.push_str(&part("q", "SECRET"));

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
                "delimiter_padding",
                padding,
                StrictError::DelimiterPadding,
                u64::try_from(first.len()).unwrap(),
            ),
            (
                "delimiter_after_close",
                after_close,
                StrictError::DelimiterAfterClose,
                after_close_at,
            ),
            ("parts", parts, StrictError::Parts, parts_at),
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
        let padded = format!("--b{}\r\n\r\nv\r\n--b--", " ".repeat(MAX_DELIMITER_PADDING));
        for body in [at_cap, padded] {
            assert_eq!(whole(B, body.as_bytes()).strict, NO_STRICT);
        }
    }

    #[test]
    fn no_parts_waits_for_a_delimiter_cut_by_the_window_edge() {
        let mut body = "x".repeat(usize::try_from(NO_PARTS_WITHIN).unwrap() - 3);
        body.push_str("\n--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nv\r\n--b--");
        let edge = usize::try_from(NO_PARTS_WITHIN).unwrap();
        let mut scanner = MultipartScanner::new(B);
        let first = scanner.feed(body.as_bytes().get(..edge).unwrap(), 0);
        assert_eq!(first.strict, None, "the line at the edge may still be a delimiter");
        assert!(first.in_preamble);
        let second = scanner.feed(body.as_bytes().get(edge..).unwrap(), NO_PARTS_WITHIN);
        assert_eq!(second.strict, None);
        assert_eq!(second.args, pairs(&[("f", "v")]));
    }

    #[test]
    fn a_gap_is_a_desync_and_the_rest_is_raw() {
        let mut scanner = MultipartScanner::new(B);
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
            "--b\r\nContent-Disposition: form-data; name=\"' OR 1=1--\"\r\nX: {}",
            "y".repeat(MAX_PART_HEADER_BYTES)
        );
        let run = whole(B, body.as_bytes());
        assert_eq!(
            run.strict.first().map(|(reason, _)| *reason),
            Some(StrictError::PartHeaderBytes)
        );
        assert!(run.body().contains("name=\"' OR 1=1--\""));
    }

    // ── Bounds ───────────────────────────────────────────────────────────────

    #[test]
    fn retained_state_stays_small() {
        let field = format!(
            "--b\r\nContent-Disposition: form-data; name=\"{}\"\r\n\r\n{}\r\n--b--",
            "n".repeat(4 * 1024),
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
            "--b\r\nContent-Disposition: form-data; name=\"{}\"\r\nX: {}\r\n\r\nv\r\n--b--",
            "n".repeat(4 * 1024),
            "y".repeat(3 * 1024)
        );
        for (label, body) in [
            ("1 MiB field", field.as_bytes()),
            ("10 MiB file", &file),
            ("8 KiB header", header.as_bytes()),
        ] {
            for step in [64 * 1024, 7919, 509] {
                let run = scan(B, body, step, 4 * 1024);
                assert!(run.strict.is_empty(), "{label}");
                assert!(run.max_retained <= 12_800, "{label} step {step}: {}", run.max_retained);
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
}
