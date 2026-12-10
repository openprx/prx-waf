//! Client-chosen values in log lines, bounded and escaped (RB-02, MF-75).
//!
//! The gateway logs refusals at WARN before any rate limit applies. A value
//! the client chose (`Host`, `:authority`, the path, a header name) copied
//! whole into the line lets every refused request write as much log as its
//! head may hold, tens of KiB, and a control character in it could forge a
//! line. [`excerpt`] writes at most [`EXCERPT_BYTES`] of the value, escaped,
//! and its original length when it was cut.

use std::fmt;

/// The most bytes of one client value a log line carries, before escaping.
/// Every DNS name (253 bytes) fits whole, as do most paths.
pub const EXCERPT_BYTES: usize = 256;

/// A client-chosen value as a log line carries it; see [`excerpt`].
#[derive(Debug, Clone, Copy)]
pub struct Excerpt<'a>(&'a str);

/// `value` as a log line may carry it.
///
/// Its first [`EXCERPT_BYTES`] (cut at a character boundary) with control
/// characters, quotes and backslashes escaped as Rust escapes them, then
/// `...(N bytes)` with the original length when the value was longer. An
/// ordinary host or path is written unchanged.
#[must_use]
pub const fn excerpt(value: &str) -> Excerpt<'_> {
    Excerpt(value)
}

impl fmt::Display for Excerpt<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = self.0;
        let cut = value.floor_char_boundary(EXCERPT_BYTES);
        let head = value.get(..cut).unwrap_or_default();
        write!(f, "{}", head.escape_debug())?;
        if cut < value.len() {
            write!(f, "...({} bytes)", value.len())?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ordinary_value_is_written_unchanged() {
        for value in ["shop.example", "/api/v1/items?id=7", "", "/caf\u{e9}"] {
            assert_eq!(excerpt(value).to_string(), value);
        }
    }

    #[test]
    fn a_long_value_is_cut_with_its_length() {
        let value = "a".repeat(30_000);
        let line = excerpt(&value).to_string();
        assert_eq!(line, format!("{}...(30000 bytes)", "a".repeat(EXCERPT_BYTES)));
    }

    #[test]
    fn the_cut_never_splits_a_character() {
        // 255 ASCII bytes and then a two-byte character across the bound.
        let value = format!("{}\u{e9}tail", "a".repeat(EXCERPT_BYTES - 1));
        let line = excerpt(&value).to_string();
        assert_eq!(
            line,
            format!("{}...({} bytes)", "a".repeat(EXCERPT_BYTES - 1), value.len())
        );
    }

    #[test]
    fn control_characters_cannot_forge_a_line() {
        let line = excerpt("x\r\n2026-12-10 WARN forged \"line\"\\").to_string();
        assert!(!line.contains('\n') && !line.contains('\r'), "{line}");
        assert_eq!(line, "x\\r\\n2026-12-10 WARN forged \\\"line\\\"\\\\");
    }

    #[test]
    fn the_escaped_excerpt_stays_bounded() {
        let value = "\u{1}".repeat(10_000);
        let line = excerpt(&value).to_string();
        // Six bytes per escaped control byte, plus the length suffix.
        assert!(line.len() <= EXCERPT_BYTES * 6 + 32, "{}", line.len());
        assert!(line.ends_with("...(10000 bytes)"), "{line}");
    }
}
