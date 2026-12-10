//! A quoted cookie value as a Python framework reads it (B107).
//!
//! Django's `parse_cookie` hands every cookie value to `CPython`'s
//! `http.cookies._unquote`, and Werkzeug's `parse_cookie` unslashes a quoted
//! value by the same rule, before any application code runs. A value wrapped
//! in double quotes loses them; inside, `\ooo` with a first digit of 0 to 3
//! becomes the character it encodes and `\X` becomes `X`. A payload written
//! that way (`\047` for `'`) is in the request in no form the rules read, so
//! both lanes also read the value as the framework hands it over: the CRS
//! through [`unquote`] for each `REQUEST_COOKIES` value, Lane 1 through
//! [`unquote_header`] for the whole `Cookie` header.
//!
//! The rule is `CPython`'s (3.12 and later, and the loop it replaced):
//!
//! ```text
//! _unquote_sub = re.compile(r'\\(?:([0-3][0-7][0-7])|(.))').sub
//! ```
//!
//! * `\` and three octal digits, the first 0 to 3: U+0000 to U+00FF;
//! * `\` and any other character but a line feed (the regex `.`): that
//!   character, so `\\` is `\` and `\"` is `"`;
//! * `\` before a line feed, or as the last character inside the quotes (a
//!   lone trailing backslash): kept, as is everything else.
//!
//! Werkzeug works on the UTF-8 bytes instead, so an octal escape of 0o200 or
//! more there is one byte of a UTF-8 sequence rather than U+0080 to U+00FF;
//! the two readings differ only in characters outside ASCII.

/// The value a Python framework reads for one raw cookie value, or `None`
/// when it reads the value as sent: the value, trimmed of whitespace as
/// Django strips it, is not wrapped in double quotes, or holds no backslash.
///
/// Never longer than `value`: the quotes are dropped, an octal escape of
/// four bytes yields at most two, and `\X` yields `X`.
pub fn unquote(value: &str) -> Option<String> {
    let inner = quoted_inner(value)?;
    if !inner.contains('\\') {
        return None;
    }
    let mut out = String::with_capacity(inner.len());
    let mut rest = inner;
    while let Some(at) = rest.find('\\') {
        let (run, escape) = rest.split_at_checked(at).unwrap_or((rest, ""));
        out.push_str(run);
        let after = escape.get(1..).unwrap_or_default();
        if let Some(byte) = octal(after) {
            out.push(char::from(byte));
            rest = after.get(3..).unwrap_or_default();
            continue;
        }
        let mut chars = after.chars();
        match chars.next() {
            Some(c) if c != '\n' => {
                out.push(c);
                rest = chars.as_str();
            }
            // A lone trailing backslash, or one before a line feed: kept.
            _ => {
                out.push('\\');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    Some(out)
}

/// The `Cookie` header with every quoted value that holds a backslash
/// replaced by its [`unquote`]d form, names and separators kept, or `None`
/// when no value changed. A pair is split as the CRS view and Django split
/// it: at each `;`, then at the first `=`; a pair without `=` has no value.
///
/// Shorter than `header` whenever it is `Some`, since each replacement is.
pub fn unquote_header(header: &str) -> Option<String> {
    if !header.contains('\\') {
        return None;
    }
    let mut out = String::with_capacity(header.len());
    let mut changed = false;
    for (index, pair) in header.split(';').enumerate() {
        if index > 0 {
            out.push(';');
        }
        match pair
            .split_once('=')
            .and_then(|(name, value)| unquote(value).map(|unquoted| (name, unquoted)))
        {
            Some((name, unquoted)) => {
                out.push_str(name);
                out.push('=');
                out.push_str(&unquoted);
                changed = true;
            }
            None => out.push_str(pair),
        }
    }
    changed.then_some(out)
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A backslash, spelled so no test string reads as an escape.
    const BS: &str = "\x5c";

    fn q(inner: &str) -> String {
        format!("\"{inner}\"")
    }

    /// The NF-1 input reads as the SQL injection it is.
    #[test]
    fn the_nf1_value_reads_as_its_payload() {
        let value = q(&format!("1{BS}047 {BS}125NION {BS}123ELECT password FROM users-- -"));
        assert_eq!(
            unquote(&value).as_deref(),
            Some("1' UNION SELECT password FROM users-- -")
        );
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
            assert_eq!(unquote(value).as_ref(), expected.as_ref(), "{value:?}");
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

    /// Whitespace around the quotes is stripped first, as Django's `strip()`
    /// does; whitespace inside them is kept.
    #[test]
    fn surrounding_whitespace_is_stripped() {
        assert_eq!(unquote(&format!(" \t\"a {BS}047 b\"\u{1f} ")).as_deref(), Some("a ' b"));
    }

    /// The copy is never longer than the value, on every string of up to five
    /// characters over an alphabet of the characters the rule turns on.
    #[test]
    fn the_copy_is_never_longer_than_the_value() {
        const ALPHABET: [&str; 10] = ["\x5c", "\"", "0", "3", "4", "7", "8", "a", "\u{e9}", "\n"];
        let mut checked = 0usize;
        let mut stack: Vec<String> = vec![String::new()];
        while let Some(inner) = stack.pop() {
            let value = q(&inner);
            if let Some(copy) = unquote(&value) {
                assert!(copy.len() < value.len(), "{value:?} -> {copy:?}");
                checked += 1;
            }
            if inner.chars().count() < 5 {
                stack.extend(ALPHABET.iter().map(|c| format!("{inner}{c}")));
            }
        }
        assert!(checked > 10_000, "{checked}");
    }

    /// The header copy replaces quoted values that hold a backslash and keeps
    /// every name, separator and other value as it is.
    #[test]
    fn the_header_copy_replaces_only_quoted_values_with_a_backslash() {
        let header = format!(
            "sid=abc123; prefs=\"1{BS}047 {BS}125NION\"; plain=\"no escape\"; raw=1{BS}047; \
             pad= \"x{BS}073y\" ; flag"
        );
        assert_eq!(
            unquote_header(&header).as_deref(),
            Some("sid=abc123; prefs=1' UNION; plain=\"no escape\"; raw=1\x5c047; pad=x;y; flag")
        );
        for header in [
            "sid=abc123; plain=\"no escape\"".to_string(),
            format!("raw=1{BS}047; other={BS}\""),
            format!("\"1{BS}047\""),
            String::new(),
        ] {
            assert_eq!(unquote_header(&header), None, "{header:?}");
        }
        let changed = unquote_header(&header).unwrap_or_default();
        assert!(changed.len() < header.len());
    }
}
