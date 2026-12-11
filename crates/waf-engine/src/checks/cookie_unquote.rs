//! Cookie values as Python frameworks read them (B107).
//!
//! Python frameworks decode backslash escapes in cookie values before any
//! application code runs: `\ooo` with a first digit of 0 to 3 becomes the
//! byte it encodes and `\X` becomes `X`. A payload written that way (`\047`
//! for `'`) is in the request in no form the rules read, so both lanes also
//! read the `Cookie` header the ways those frameworks parse it.
//!
//! The escape rule is `CPython`'s `http.cookies._unquote` (3.12 and later, and
//! the loop it replaced), which every parser below shares:
//!
//! ```text
//! _unquote_sub = re.compile(r'\\(?:([0-3][0-7][0-7])|(.))').sub
//! ```
//!
//! * `\` and three octal digits, the first 0 to 3: the byte 0x00 to 0xFF;
//! * `\` and any other character but a line feed (the regex `.`): that
//!   character, so `\\` is `\` and `\"` is `"`;
//! * `\` before a line feed, or as the last character (a lone trailing
//!   backslash): kept, as is everything else.
//!
//! Three readings cover the grammars, each made only where a backslash is:
//!
//! * **R0, the `;` split** ([`unquote`], [`unquote_header`]): split at each
//!   `;`, then at the first `=`, strip, and unquote a value wrapped in double
//!   quotes. Django `parse_cookie`, Starlette, Tornado, Falcon, Sanic and
//!   Litestar (which then percent-decodes; Lane 1's
//!   `cookie(unquoted-decoded)`). A chunk without `=` is a value, as Django
//!   stores it under the name `""`.
//! * **R1, a quoted string after every `=`**: from each `=`, past ASCII
//!   white space, a `"` opens a quoted string that a `\` escapes one
//!   character in (not a line feed) and the next unescaped `"` closes; `;`,
//!   `,` and white space inside it are text. Werkzeug at every version (3.1's
//!   anchored loop, 2.3 to 3.0's `findall`, 2.2 and older), `SimpleCookie`
//!   (Bottle, `CherryPy`) and aiohttp, which also end a quoted value at white
//!   space, and `WebOb`'s quoted form. Every `=` is tried, so a decoy quoted
//!   value that a framework rejects and resynchronises past hides nothing.
//! * **R2, `WebOb` 1.8's `RequestCookies`** ([`webob_values`]): `_rx_cookie`
//!   with `findall` semantics, then `_unquote`, which drops one pair of
//!   quotes and decodes the escapes whether the value was quoted or not.
//!   Excluded: a quoted value that ends in an escaped backslash, which
//!   `WebOb`'s lazy pattern reads on past its closing quote into the cookies
//!   after it. That reading would block ordinary jars, so R2 skips the pair;
//!   R0 and R1 read the value up to its closing quote, and Lane 1 reads the
//!   run-on value in the globally decoded copy.
//!
//! The CRS reads all three as `REQUEST_COOKIES` members ([`cookie_copies`]).
//! Lane 1 scans the header as one string, so it reads R0 as a header copy and
//! R1 and R2 through one more: the header with every escape decoded once,
//! globally ([`decode_header`]). The opening quote of an R1 string and the
//! start of an R2 value are never escaped in a left-to-right decode (the
//! character before them is `=` or white space), so each R0, R1 and R2
//! reading is a contiguous substring of that copy, or of its UTF-8 reading.
//! The one exception is a value that ends on an escaped quote (R0's `"a\"`,
//! or a `WebOb` quoted value that closes on its last `\"` when no plain `"`
//! follows): it reads as `a\`, where the global decode reads `a"`.
//!
//! **The UTF-8 reading.** `CPython`, Django, Starlette, Tornado and aiohttp
//! read an escaped byte as the character U+0000 to U+00FF; Werkzeug and
//! `WebOb` read the escaped bytes as UTF-8. The two agree on ASCII and differ
//! only where an escape wrote a byte of 0x80 or more, so every reading is
//! also made as UTF-8, with each invalid byte read as Latin-1 as the gateway
//! decodes a header value, whenever that differs ([`Readings`]).
//!
//! Not read here: Werkzeug 1.0 also unquotes a quoted cookie **name**
//! (Lane 1 reads it in the globally decoded copy, the CRS does not), and
//! several `Cookie` lines joined by the origin's server, which the gateway
//! closes by sending the origin one line, the fold it inspected.

use std::collections::HashSet;

/// One decoded text: the escaped bytes read as Latin-1 characters, as
/// `CPython` reads them, and, when that differs, read as UTF-8.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Readings {
    /// Each escaped byte as the character U+0000 to U+00FF.
    pub latin1: String,
    /// The text with its escaped bytes read as UTF-8, every byte that is not
    /// part of a valid sequence as Latin-1; `None` unless an escape wrote a
    /// byte of 0x80 or more and the result differs from [`Self::latin1`].
    /// Never longer than it.
    pub utf8: Option<String>,
}

impl Readings {
    /// The Latin-1 reading, then the UTF-8 one when there is one.
    pub fn into_strings(self) -> impl Iterator<Item = String> {
        std::iter::once(self.latin1).chain(self.utf8)
    }
}

/// The readings of one raw cookie value a Python framework unquotes (R0), or
/// `None` when it reads the value as sent: the value, trimmed of white space
/// as Django strips it, is not wrapped in double quotes, or holds no
/// backslash.
///
/// Never longer than `value`: the quotes are dropped, an octal escape of
/// four bytes yields at most two, and `\X` yields `X`.
pub fn unquote(value: &str) -> Option<Readings> {
    let inner = quoted_inner(value)?;
    inner.contains('\\').then(|| decode(inner))
}

/// The `Cookie` header with every quoted value that holds a backslash
/// replaced by the Latin-1 reading of [`unquote`], names and separators kept,
/// or `None` when no value changed. A chunk is split as the CRS view and
/// Django split it: at each `;`, then at the first `=`; a chunk without `=`
/// is all value.
///
/// Shorter than `header` whenever it is `Some`, since each replacement is.
pub fn unquote_header(header: &str) -> Option<String> {
    if !header.contains('\\') {
        return None;
    }
    let mut out = String::with_capacity(header.len());
    let mut changed = false;
    for (index, chunk) in header.split(';').enumerate() {
        if index > 0 {
            out.push(';');
        }
        let (name, value) = chunk.split_once('=').map_or(("", chunk), |(name, value)| (name, value));
        match unquote(value) {
            Some(readings) => {
                if chunk.len() > value.len() {
                    out.push_str(name);
                    out.push('=');
                }
                out.push_str(&readings.latin1);
                changed = true;
            }
            None => out.push_str(chunk),
        }
    }
    changed.then_some(out)
}

/// The `Cookie` header with every escape decoded once, globally, by the
/// `CPython` rule, or `None` when it holds no backslash: Lane 1's reading of
/// R1 and R2 (and of R0 values, which it holds as substrings). Never longer
/// than `header`.
pub fn decode_header(header: &str) -> Option<Readings> {
    header.contains('\\').then(|| decode(header))
}

/// The `REQUEST_COOKIES` copies of a folded `Cookie` header, in order:
///
/// 1. for each value of the `;` split (a chunk without `=` is all value),
///    `json` of the raw value, then each [`unquote`] reading followed by
///    `json` of it (R0);
/// 2. each reading of each quoted string after an `=` (R1), then of each
///    `WebOb` value (R2), that holds a backslash and is not a raw value nor a
///    copy already, each followed by `json` of it.
///
/// `json` is the JSON-unescaped copy the CRS view takes of a member (B60);
/// it returns `None` for text it leaves alone and is never longer than its
/// input. Each reading is no longer than its span, R1 spans share at most
/// their closing and opening quotes and R2 spans do not overlap, so each
/// group's strings total at most the header's bytes, twice with `json`.
pub fn cookie_copies(header: &str, json: impl Fn(&str) -> Option<String>) -> Vec<String> {
    let mut copies = Vec::new();
    for value in chunk_values(header) {
        copies.extend(json(value));
        if let Some(readings) = unquote(value) {
            for reading in readings.into_strings() {
                let unescaped = json(&reading);
                copies.push(reading);
                copies.extend(unescaped);
            }
        }
    }
    if !header.contains('\\') {
        return copies;
    }
    let later: Vec<String> = quoted_after_equals(header)
        .map(decode)
        .chain(
            webob_values(header)
                .into_iter()
                .map(|value| decode(webob_unquote(value))),
        )
        .flat_map(Readings::into_strings)
        .collect();
    if later.is_empty() {
        return copies;
    }
    let fresh: Vec<bool> = {
        let mut seen: HashSet<&str> = chunk_values(header).chain(copies.iter().map(String::as_str)).collect();
        later.iter().map(|reading| seen.insert(reading.as_str())).collect()
    };
    for (reading, fresh) in later.into_iter().zip(fresh) {
        if fresh {
            let unescaped = json(&reading);
            copies.push(reading);
            copies.extend(unescaped);
        }
    }
    copies
}

// ── Decoding ─────────────────────────────────────────────────────────────────

/// One piece of a decoded text: a run of it as written, or a byte an octal
/// escape wrote.
enum Piece<'a> {
    Text(&'a str),
    Byte(u8),
}

/// Walk `text` by the `CPython` rule, handing each piece to `emit` in order.
fn walk<'a>(text: &'a str, mut emit: impl FnMut(Piece<'a>)) {
    let mut rest = text;
    while let Some(at) = rest.find('\\') {
        let (run, escape) = rest.split_at_checked(at).unwrap_or((rest, ""));
        emit(Piece::Text(run));
        let after = escape.get(1..).unwrap_or_default();
        if let Some(byte) = octal(after) {
            emit(Piece::Byte(byte));
            rest = after.get(3..).unwrap_or_default();
            continue;
        }
        let mut chars = after.chars();
        match chars.next() {
            Some(c) if c != '\n' => {
                emit(Piece::Text(after.get(..c.len_utf8()).unwrap_or_default()));
                rest = chars.as_str();
            }
            // A lone trailing backslash, or one before a line feed: kept.
            _ => {
                emit(Piece::Text("\\"));
                rest = after;
            }
        }
    }
    emit(Piece::Text(rest));
}

/// `text` with its escapes decoded, in both readings.
fn decode(text: &str) -> Readings {
    let mut latin1 = String::with_capacity(text.len());
    let mut high = false;
    walk(text, |piece| match piece {
        Piece::Text(run) => latin1.push_str(run),
        Piece::Byte(byte) => {
            high |= byte >= 0x80;
            latin1.push(char::from(byte));
        }
    });
    let utf8 = high
        .then(|| {
            let mut bytes = Vec::with_capacity(text.len());
            walk(text, |piece| match piece {
                Piece::Text(run) => bytes.extend_from_slice(run.as_bytes()),
                Piece::Byte(byte) => bytes.push(byte),
            });
            utf8_or_latin1(&bytes)
        })
        .filter(|utf8| *utf8 != latin1);
    Readings { latin1, utf8 }
}

/// `bytes` as UTF-8, each byte outside a valid sequence as the Latin-1
/// character it is: the gateway's `decode_header_value` rule.
fn utf8_or_latin1(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        out.push_str(chunk.valid());
        out.extend(chunk.invalid().iter().copied().map(char::from));
    }
    out
}

/// The byte an octal escape's three digits encode, when `after` (the text
/// after the backslash) opens with `[0-3][0-7][0-7]`.
fn octal(after: &str) -> Option<u8> {
    match after.as_bytes() {
        [high @ b'0'..=b'3', mid @ b'0'..=b'7', low @ b'0'..=b'7', ..] => {
            Some(((high - b'0') << 6) | ((mid - b'0') << 3) | (low - b'0'))
        }
        _ => None,
    }
}

// ── R0: the `;` split ────────────────────────────────────────────────────────

/// The value of each `;`-separated chunk, trimmed as the CRS view trims a
/// pair: after the first `=`, or the whole chunk when it has none. Empty
/// values are skipped.
fn chunk_values(header: &str) -> impl Iterator<Item = &str> {
    header
        .split(';')
        .map(|chunk| {
            let chunk = chunk.trim();
            chunk.split_once('=').map_or(chunk, |(_, value)| value)
        })
        .filter(|value| !value.is_empty())
}

/// The text between the quotes of `value` trimmed, when it is wrapped in
/// double quotes: `_unquote` requires at least two characters, the first and
/// the last a `"`.
fn quoted_inner(value: &str) -> Option<&str> {
    value.trim_matches(is_python_space).strip_prefix('"')?.strip_suffix('"')
}

/// Python's `str.isspace`, which `str.strip` trims: Unicode white space plus
/// the four information separators U+001C to U+001F.
fn is_python_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// Python's ASCII `\s` (`[ \t\n\r\f\v]`).
const fn is_ascii_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

// ── R1: a quoted string after every `=` ──────────────────────────────────────

/// The inner text of each quoted string that opens after an `=` and holds a
/// backslash (R1).
///
/// Linear: an unescaped `"` closes a string, and an opening quote is never
/// escaped (the character before it is `=` or white space), so a string ends
/// at the latest on the next one's opening quote; each white-space run is
/// skipped from the one `=` before it.
fn quoted_after_equals(header: &str) -> impl Iterator<Item = &str> {
    header
        .bytes()
        .enumerate()
        .filter(|&(_, byte)| byte == b'=')
        .filter_map(|(equals, _)| quoted_from(header, equals + 1))
}

/// The inner text of the quoted string that opens at `from` past ASCII white
/// space, when it closes and holds a backslash.
fn quoted_from(header: &str, from: usize) -> Option<&str> {
    let bytes = header.as_bytes();
    let open = from + bytes.get(from..)?.iter().take_while(|&&b| is_ascii_space(b)).count();
    if bytes.get(open) != Some(&b'"') {
        return None;
    }
    let mut at = open + 1;
    loop {
        match bytes.get(at)? {
            b'"' => break,
            // `\` escapes the next byte unless it is a line feed, which ends
            // the match unclosed; the bytes of a character it splits are
            // neither `"` nor `\`.
            b'\\' => {
                if *bytes.get(at + 1)? == b'\n' {
                    return None;
                }
                at += 2;
            }
            _ => at += 1,
        }
    }
    let inner = header.get(open + 1..at)?;
    inner.contains('\\').then_some(inner)
}

// ── R2: WebOb ────────────────────────────────────────────────────────────────

/// `WebOb`'s `_re_legal_char`, over bytes: `\w` (ASCII) and
/// ``~!@#$%^&*()_+=-`.?|:/(){}<>'``.
const fn is_webob_legal(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'_' | b'~'
                | b'!'
                | b'@'
                | b'#'
                | b'$'
                | b'%'
                | b'^'
                | b'&'
                | b'*'
                | b'('
                | b')'
                | b'+'
                | b'='
                | b'-'
                | b'`'
                | b'.'
                | b'?'
                | b'|'
                | b':'
                | b'/'
                | b'{'
                | b'}'
                | b'<'
                | b'>'
                | b'\''
        )
}

/// Python's ASCII `\w` over bytes.
const fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// The raw value of each pair `WebOb` 1.8's `_rx_cookie` finds with `findall`
/// that holds a backslash (R2):
///
/// ```text
/// ([legal]+?)\s*=\s*("(?:\\"|.)*?"|\w{3},\s[\w\d-]{9,11}\s[\d:]{8}\sGMT|(?:[legal]|\\(?:[0-3][0-7][0-7]|.))*)
/// ```
///
/// One exclusion: the quoted alternative closes on the first `"` that does not
/// follow a `\`, so a value that ends in an escaped backslash (`\\"`) runs on
/// past its closing quote to the next quote no backslash precedes, usually
/// the opening quote of a later cookie. That run-on reading is not taken:
/// it would carry `"; name=` and block ordinary jars. The pair yields no
/// value, and the scan resumes where `WebOb`'s does, at the run-on's end. The
/// CRS reads such a value up to its closing quote (R0, R1), and Lane 1 reads
/// the whole run-on value in the globally decoded copy.
///
/// Linear: matches do not overlap, a start that fails skips the rest of its
/// key run (every start inside it fails the same way), and a quoted value
/// that does not close leaves no `"` behind it for another to open on. The
/// close check scans no further than the quoted alternative already has.
fn webob_values(header: &str) -> Vec<&str> {
    let bytes = header.as_bytes();
    let mut values = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        match webob_pair_at(bytes, at) {
            Ok((start, end)) => {
                // `\` before the lead byte of a character ends the value
                // inside it; the span is widened to the character's end.
                let mut wide = end;
                while !header.is_char_boundary(wide) {
                    wide += 1;
                }
                if let Some(value) = header.get(start..wide).filter(|value| value.contains('\\')) {
                    values.push(value);
                }
                at = end;
            }
            Err(next) => at = next,
        }
    }
    values
}

/// `_rx_cookie` matched at `start`: `Ok((value start, match end))`, an empty
/// span for a run-on value R2 does not read, or `Err(the next start worth
/// trying)`.
fn webob_pair_at(bytes: &[u8], start: usize) -> Result<(usize, usize), usize> {
    if !bytes.get(start).copied().is_some_and(is_webob_legal) {
        return Err(start + 1);
    }
    // The lazy key ends at the first `=` after its first byte, or at the end
    // of its run when white space and an `=` follow.
    let mut at = start + 1;
    let equals = loop {
        match bytes.get(at) {
            Some(b'=') => break at,
            Some(&byte) if is_webob_legal(byte) => at += 1,
            _ => {
                let spaces = bytes
                    .get(at..)
                    .unwrap_or_default()
                    .iter()
                    .take_while(|&&b| is_ascii_space(b))
                    .count();
                if bytes.get(at + spaces) == Some(&b'=') {
                    break at + spaces;
                }
                return Err(at);
            }
        }
    };
    let value = equals
        + 1
        + bytes
            .get(equals + 1..)
            .unwrap_or_default()
            .iter()
            .take_while(|&&b| is_ascii_space(b))
            .count();
    if bytes.get(value) == Some(&b'"')
        && let Some(lazy) = webob_quoted_end(bytes, value)
    {
        // A value that ends in an escaped backslash is read on past its
        // closing quote: no reading (an empty span), and `findall` resumes
        // where `WebOb` does.
        if parity_quoted_end(bytes, value).is_some_and(|close| close < lazy) {
            return Ok((lazy, lazy));
        }
        return Ok((value, lazy));
    }
    let end = webob_expires_end(bytes, value).unwrap_or_else(|| webob_unquoted_end(bytes, value));
    Ok((value, end))
}

/// The end of `"(?:[^\\"\n]|\\[^\n])*"` opening at `open`: the close every
/// other parser finds (R1's), with `WebOb`'s `.`, which excludes a line feed.
/// A `\` and the byte after it are one escape, so the first `"` that is not
/// the second byte of an escape closes; a line feed or the end first means no
/// close. Never after [`webob_quoted_end`]: `WebOb` closes only on a `"` with
/// no `\` before it, where this closes too. It ends earlier exactly when a
/// `"` follows an even run of two or more backslashes, the last of which
/// `WebOb` pairs with the quote as `\"`.
fn parity_quoted_end(bytes: &[u8], open: usize) -> Option<usize> {
    let mut at = open + 1;
    loop {
        match bytes.get(at)? {
            b'"' => return Some(at + 1),
            b'\\' => {
                if *bytes.get(at + 1)? == b'\n' {
                    return None;
                }
                at += 2;
            }
            b'\n' => return None,
            _ => at += 1,
        }
    }
}

/// The end of `"(?:\\"|.)*?"` opening at `open`. The lazy loop closes on the
/// first `"` that is not part of a `\"`; when it meets a line feed or the end
/// first, backtracking reads the last `\"` as `\` and a closing quote.
fn webob_quoted_end(bytes: &[u8], open: usize) -> Option<usize> {
    let mut at = open + 1;
    let mut fallback = None;
    loop {
        match bytes.get(at) {
            Some(b'"') => return Some(at + 1),
            Some(b'\\') if bytes.get(at + 1) == Some(&b'"') => {
                fallback = Some(at + 2);
                at += 2;
            }
            Some(b'\n') | None => return fallback,
            Some(_) => at += 1,
        }
    }
}

/// The end of `\w{3},\s[\w\d-]{9,11}\s[\d:]{8}\sGMT` at `start`.
fn webob_expires_end(bytes: &[u8], start: usize) -> Option<usize> {
    let [day0, day1, day2, b',', space, rest @ ..] = bytes.get(start..)? else {
        return None;
    };
    if !([day0, day1, day2].iter().all(|&&byte| is_word(byte)) && is_ascii_space(*space)) {
        return None;
    }
    // Greedy `{9,11}` then `\s`: only the whole run can be followed by
    // white space, so the run is 9 to 11 bytes long.
    let date = rest.iter().take_while(|&&b| is_word(b) || b == b'-').count();
    if !(9..=11).contains(&date) {
        return None;
    }
    let [space, time @ ..] = rest.get(date..)? else {
        return None;
    };
    let (Some(clock), Some(&after_clock), Some(zone)) = (time.get(..8), time.get(8), time.get(9..12)) else {
        return None;
    };
    let clock = clock.iter().all(|&byte| byte.is_ascii_digit() || byte == b':');
    (is_ascii_space(*space) && clock && is_ascii_space(after_clock) && zone == b"GMT")
        .then_some(start + 5 + date + 1 + 12)
}

/// The end of `(?:[legal]|\\(?:[0-3][0-7][0-7]|.))*` at `start`: greedy,
/// with nothing after it to backtrack for.
fn webob_unquoted_end(bytes: &[u8], start: usize) -> usize {
    let mut at = start;
    loop {
        match bytes.get(at) {
            Some(&byte) if is_webob_legal(byte) => at += 1,
            Some(b'\\') => match bytes.get(at + 1..).unwrap_or_default() {
                [b'0'..=b'3', b'0'..=b'7', b'0'..=b'7', ..] => at += 4,
                [next, ..] if *next != b'\n' => at += 2,
                _ => return at,
            },
            _ => return at,
        }
    }
}

/// `WebOb`'s `_unquote` before the escapes: one pair of surrounding quotes
/// dropped.
fn webob_unquote(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .unwrap_or(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A backslash, spelled so no test string reads as an escape.
    const BS: &str = "\x5c";

    /// NF-1's payload with octal for `'`, `U` and `S`.
    const NF1: &str = "1\x5c047 \x5c125NION \x5c123ELECT password FROM users-- -";
    const SQLI: &str = "1' UNION SELECT password FROM users-- -";

    fn q(inner: &str) -> String {
        format!("\"{inner}\"")
    }

    fn latin1(value: &str) -> Option<String> {
        unquote(value).map(|readings| readings.latin1)
    }

    fn copies(header: &str) -> Vec<String> {
        cookie_copies(header, |_| None)
    }

    /// The NF-1 input reads as the SQL injection it is.
    #[test]
    fn the_nf1_value_reads_as_its_payload() {
        assert_eq!(latin1(&q(NF1)).as_deref(), Some(SQLI));
    }

    /// Each row was run through `CPython` 3.15's `http.cookies._unquote`.
    #[test]
    fn unquoting_follows_cpython() {
        let rows: &[(String, Option<String>)] = &[
            // `\"` and `\\` are the characters they escape.
            (q(&format!("a{BS}\"b")), Some("a\"b".into())),
            (q(&format!("a{BS}{BS}b")), Some(format!("a{BS}b"))),
            // A lone trailing backslash is kept: the last quote closes.
            (q(&format!("a{BS}")), Some(format!("a{BS}"))),
            (q(BS), Some(BS.into())),
            // An escaped backslash before digits: the digits stay text.
            (q(&format!("a{BS}{BS}047")), Some(format!("a{BS}047"))),
            // Invalid octal: a first digit over 3, a digit over 7, or too
            // few digits; each backslash takes the one character after it.
            (q(&format!("{BS}477{BS}08{BS}3")), Some("477083".into())),
            // Octal spans U+0000 to U+00FF.
            (q(&format!("{BS}000{BS}377")), Some("\0\u{ff}".into())),
            (q(&format!("{BS}0471")), Some("'1".into())),
            // A backslash before a line feed is kept, the regex `.` does not
            // match it; one before a carriage return is not.
            (q(&format!("{BS}\n{BS}\r")), Some(format!("{BS}\n\r"))),
            // `\X` takes a whole character, not a byte.
            (q(&format!("{BS}\u{e9}{BS}\u{65e5}")), Some("\u{e9}\u{65e5}".into())),
            // Mixed forms.
            (
                q(&format!("{BS}074{BS}s{BS}v{BS}g/{BS}157nload{BS}075x{BS}076")),
                Some("<svg/onload=x>".into()),
            ),
        ];
        for (value, expected) in rows {
            assert_eq!(latin1(value).as_ref(), expected.as_ref(), "{value:?}");
        }
    }

    /// No copy for a value a framework reads as sent: not wrapped in double
    /// quotes, quoted without a backslash, or too short to be quoted.
    #[test]
    fn no_copy_without_quotes_and_a_backslash() {
        for value in [
            format!("1{BS}047 {BS}125NION"),
            format!("\"1{BS}047"),
            format!("1{BS}047\""),
            format!("'1{BS}047'"),
            "\"quoted, no backslash\"".to_string(),
            "\"\"".to_string(),
            "\"".to_string(),
            String::new(),
            format!("{BS}\""),
        ] {
            assert_eq!(unquote(&value), None, "{value:?}");
        }
    }

    /// White space around the quotes is stripped first, as Django's
    /// `strip()` does; white space inside them is kept.
    #[test]
    fn surrounding_whitespace_is_stripped() {
        assert_eq!(latin1(&format!(" \t\"a {BS}047 b\"\u{1f} ")).as_deref(), Some("a ' b"));
    }

    /// The UTF-8 reading: made when escaped bytes of 0x80 or more read
    /// differently as UTF-8, each invalid byte as Latin-1, as Werkzeug and
    /// `WebOb` (strictly) decode them; absent otherwise.
    #[test]
    fn escaped_utf8_bytes_get_a_second_reading() {
        let nbsp = unquote(&q(&format!("UNION{BS}302{BS}240SELECT"))).expect("quoted with escapes");
        assert_eq!(nbsp.latin1, "UNION\u{c2}\u{a0}SELECT");
        assert_eq!(nbsp.utf8.as_deref(), Some("UNION\u{a0}SELECT"));
        // A sequence split between an escape and a literal byte is still one
        // character: the literal text is its own UTF-8.
        let mixed = decode(&format!("{BS}343{BS}201{BS}202 caf{BS}303{BS}251"));
        assert_eq!(mixed.utf8.as_deref(), Some("\u{3042} caf\u{e9}"));
        // An invalid byte reads as Latin-1 in both: no second reading.
        for text in [
            format!("{BS}377{BS}240"),
            format!("{BS}101{BS}047"),
            "plain".to_string(),
            format!("{BS}\u{e9}"),
        ] {
            assert_eq!(decode(&text).utf8, None, "{text:?}");
        }
        // Half valid: the valid sequence decodes, the stray byte is Latin-1.
        assert_eq!(
            decode(&format!("{BS}302{BS}240{BS}377")).utf8.as_deref(),
            Some("\u{a0}\u{ff}")
        );
    }

    /// No reading is longer than its source, and the UTF-8 reading is no
    /// longer than the Latin-1 one, on every string of up to five characters
    /// over an alphabet of the characters the rules turn on.
    #[test]
    fn no_reading_is_longer_than_its_source() {
        const ALPHABET: [&str; 11] = ["\x5c", "\"", "0", "3", "2", "7", "8", "a", "\u{e9}", "\n", "="];
        let mut checked = 0usize;
        let mut stack: Vec<String> = vec![String::new()];
        while let Some(inner) = stack.pop() {
            let value = q(&inner);
            if let Some(readings) = unquote(&value) {
                assert!(readings.latin1.len() < value.len(), "{value:?} -> {readings:?}");
                checked += 1;
            }
            let all = decode(&inner);
            assert!(all.latin1.len() <= inner.len(), "{inner:?} -> {all:?}");
            assert!(
                all.utf8.as_ref().is_none_or(|utf8| utf8.len() <= all.latin1.len()),
                "{inner:?} -> {all:?}"
            );
            let header = format!("a={inner}");
            for copy in copies(&header) {
                assert!(copy.len() <= header.len(), "{header:?} -> {copy:?}");
            }
            if inner.chars().count() < 5 {
                stack.extend(ALPHABET.iter().map(|c| format!("{inner}{c}")));
            }
        }
        assert!(checked > 10_000, "{checked}");
    }

    /// The header copy replaces quoted values that hold a backslash, a
    /// nameless chunk included, and keeps every name, separator and other
    /// value as it is.
    #[test]
    fn the_header_copy_replaces_only_quoted_values_with_a_backslash() {
        let header = format!(
            "sid=abc123; prefs=\"1{BS}047 {BS}125NION\"; plain=\"no escape\"; raw=1{BS}047; \
             pad= \"x{BS}073y\" ; flag; \"n{BS}047\""
        );
        assert_eq!(
            unquote_header(&header).as_deref(),
            Some("sid=abc123; prefs=1' UNION; plain=\"no escape\"; raw=1\x5c047; pad=x;y; flag;n'")
        );
        for header in [
            "sid=abc123; plain=\"no escape\"".to_string(),
            format!("raw=1{BS}047; other={BS}\""),
            String::new(),
        ] {
            assert_eq!(unquote_header(&header), None, "{header:?}");
        }
        let changed = unquote_header(&header).unwrap_or_default();
        assert!(changed.len() < header.len());
    }

    /// R1 reads a quoted string after every `=` whole: across `;`, past
    /// white space that ends it for `SimpleCookie`, and behind a decoy that a
    /// leftmost scan would consume.
    #[test]
    fn quoted_strings_are_read_after_every_equals_sign() {
        let rows: &[(String, &str)] = &[
            (format!("prefs=\"x;{BS}165name -a\""), "x;uname -a"),
            (format!("prefs=\"{NF1}\" theme=dark"), SQLI),
            (format!("sid=1 prefs= \t\"{NF1}\""), SQLI),
            (
                format!("a=\"x; b=\"{}\"", NF1.replace("users--", "users;--")),
                "1' UNION SELECT password FROM users;-- -",
            ),
            (
                format!("prefs=\"1{BS}047 {BS}125NION {BS}123ELECT username; password FROM users-- -\""),
                "1' UNION SELECT username; password FROM users-- -",
            ),
        ];
        for (header, expected) in rows {
            let read: Vec<Readings> = quoted_after_equals(header).map(decode).collect();
            assert!(
                read.iter().any(|readings| readings.latin1 == *expected),
                "{header:?}: {read:?}"
            );
            assert!(copies(header).iter().any(|copy| copy == expected), "{header:?}");
        }
        // Unclosed, closed by `\` before a line feed, or without a backslash:
        // nothing.
        for header in [
            format!("p=\"{NF1}"),
            format!("p=\"x{BS}\n{BS}047\""),
            "p=\"no escape\"; q=1".to_string(),
            format!("p={NF1}"),
        ] {
            assert_eq!(quoted_after_equals(&header).count(), 0, "{header:?}");
        }
    }

    /// R2 follows `WebOb` 1.8's `_rx_cookie` with `findall` and `_unquote`,
    /// each row run through `WebOb` 1.8.11 on `CPython` 3.15.
    #[test]
    fn webob_values_follow_webob() {
        let rows: &[(String, &[&str])] = &[
            // Unquoted values decode too; the value ends at a byte that is
            // neither legal nor escaped.
            (format!("prefs=1{BS}047{BS}040{BS}125NION; x=1"), &["1' UNION"]),
            (format!("prefs=x{BS};uname{BS} -a"), &["x;uname -a"]),
            (format!("p=x{BS}073uname{BS}040-a q=2"), &["x;uname -a"]),
            // Quoted: lazy, `\"` does not close; pairs may be separated by
            // white space alone.
            (format!("a=\"x{BS}\"y\" b=\"{BS}047\""), &["x\"y", "'"]),
            // A quoted value that never closes falls back to its last `\"`.
            (format!("a=\"x{BS}\"y{BS}\"z"), &["x\"y\x5c"]),
            // A value that ends in an escaped backslash: `WebOb` reads
            // `x\"; b=` (on to `b`'s opening quote), which R2 does not take,
            // and resumes inside `b`'s quotes, where it finds `k`.
            (format!("a=\"x{BS}{BS}\"; b=\"y\""), &[]),
            (format!("a=\"x{BS}{BS}\"; b=\"k=v{BS}047\""), &["v'"]),
            (format!("a=\"x{BS}{BS}\"; b=\"y\"; c=z{BS}047"), &["z'"]),
            // A quote that never closes and holds no `\"` is an empty value:
            // the text after it is scanned for pairs.
            (format!("a=\"x b=c{BS}047"), &["c'"]),
            // The key is lazy over legal bytes, `=` included.
            (format!("a==b{BS}047"), &["=b'"]),
            // An expires date is a value of its own.
            (format!("e=Wed, 09-Jun-2021 10:18:14 GMT{BS}047x; f=y{BS}047"), &["y'"]),
        ];
        for (header, expected) in rows {
            let read: Vec<String> = webob_values(header)
                .into_iter()
                .map(|value| decode(webob_unquote(value)).latin1)
                .collect();
            assert_eq!(read, *expected, "{header:?}");
        }
    }

    /// The globally decoded header holds every reading as a substring.
    #[test]
    fn the_decoded_header_holds_every_reading() {
        let headers = [
            format!("prefs=\"{NF1}\" theme=dark"),
            format!("a=\"x; b=\"{}\"", NF1.replace("users--", "users;--")),
            format!("prefs=1{BS}047{BS}040{BS}125NION{BS}040{BS}123ELECT"),
            format!("sid=1; \"{NF1}\""),
            format!("p=\"{BS}{BS}\"; q=\"{BS}047\" r=x{BS}{BS}{BS}047"),
        ];
        for header in &headers {
            let whole = decode_header(header).expect("the header has a backslash");
            assert!(whole.latin1.len() <= header.len());
            for reading in copies(header) {
                assert!(whole.latin1.contains(&reading), "{header:?}: {reading:?} in {whole:?}");
            }
        }
        assert_eq!(decode_header("sid=1; theme=dark"), None);
    }

    /// The copies: R0 first, then R1 and R2 readings that are new, none
    /// repeated and none equal to a raw value.
    #[test]
    fn the_copies_are_r0_then_new_readings() {
        let header = format!("sid=1; prefs=\"{NF1}\"; s=\"{NF1}\" t=2; w=x{BS}073id; plain=x{BS}");
        // R0 reads `prefs` (`s` is not quoted for the `;` split); R1 reads
        // `prefs` and `s` again, and R2 those two and `w`; `plain=x\` reads
        // as sent to WebOb.
        assert_eq!(copies(&header), [SQLI, "x;id"]);
        // The JSON copy follows each reading: R0 first, then a new R1 one.
        let marked = |text: &str| Some(format!("json({text})"));
        assert_eq!(
            cookie_copies(&format!("p=\"{BS}101\""), marked),
            [format!("json(\"{BS}101\")"), "A".into(), "json(A)".into()]
        );
        assert_eq!(
            cookie_copies(&format!("p=\"{BS}101\" q=1"), marked),
            [format!("json(\"{BS}101\" q=1)"), "A".into(), "json(A)".into()]
        );
    }

    /// A chunk without `=` is read as a value, as Django stores it under the
    /// name `""`.
    #[test]
    fn a_nameless_chunk_is_a_value() {
        let got = copies(&format!("sid=1; \"{NF1}\""));
        assert_eq!(got.first().map(String::as_str), Some(SQLI), "{got:?}");
    }

    /// Every R1 string and R2 value is found in time linear in the header,
    /// on the shapes that would make a naive scan quadratic.
    #[test]
    fn the_scans_are_linear() {
        let n = 20_000;
        for header in [
            "a=\"x".repeat(n),
            format!("{}=", "a".repeat(n)),
            "a".repeat(n),
            format!("a=\"{}", format!("{BS}\"").repeat(n)),
            "=\"\\".repeat(n),
            " =".repeat(n),
            // Run-on values, each read on to the next one's opening quote.
            format!("a=\"x{BS}{BS}\"; ").repeat(n),
        ] {
            let started = std::time::Instant::now();
            let _ = quoted_after_equals(&header).count();
            let _ = webob_values(&header).len();
            assert!(
                started.elapsed() < std::time::Duration::from_secs(2),
                "{} bytes took {:?}",
                header.len(),
                started.elapsed()
            );
        }
    }
}
