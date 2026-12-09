//! Shared plumbing of the four Lane 1 signature detectors (SQL injection, XSS,
//! command injection, path traversal): how their regexes are built, the table
//! of every regex they run, and the one loop that turns a detector's
//! [`Lane1Detector::scan_target`] into a [`super::Check`] verdict.
//!
//! Every Lane 1 regex is declared once, as a [`Lane1Regex`], and built from
//! that declaration with its own lazy DFA cache capacity. The detectors list
//! their declarations through a `lane1_regexes()` function, which is how the
//! DFA stability test rebuilds each regex exactly as production does.
//!
//! # No Unicode word boundary
//!
//! A Unicode `\b` makes the `regex` crate's lazy DFA quit at the first
//! non-ASCII byte and hand the search to the `PikeVM`, about a hundred times
//! slower. No Lane 1 pattern holds one. Each `\b` the patterns had was replaced
//! by an exact equivalent, tagged at the pattern with its rule ("word char" is
//! the Unicode `\w`; under `(?i)` the `k` and `s` of a keyword also match
//! U+212A and U+017F, both word chars, which changes none of this):
//!
//! * **WB-1.** Nothing in the pattern precedes the `\b` (the pattern or a
//!   top-level alternative starts there) and a word char always follows it:
//!   `(?:^|\W)`. The boundary holds exactly when the char before is absent or
//!   not a word char, and consuming that char changes nothing these regexes
//!   report, since every one of them is only asked whether it matches.
//! * **WB-2.** The mirror: nothing follows the `\b` and a word char always
//!   precedes it: `(?:$|\W)`.
//! * **WB-3.** One neighbour is always a word char and the other never is:
//!   the `\b` always held and is deleted.
//! * **WB-5.** A neighbour is a class that can hold either kind of char: the
//!   pattern is restructured by hand, with the proof next to it.
//!
//! The rule WB-4, `(?-u:\b)` between ASCII neighbours, has no site; the DFA
//! stability test fails on any `\b` outside its (empty) allowlist.
//!
//! # Bounded gaps, matched in code
//!
//! Three rules put a bounded "anything" gap between two parts (SQLI-002's
//! comment split, XSS-016, RCE-002). A lazy DFA tracks every place the gap
//! might have started, which multiplies its states, so these rules are matched
//! here instead, in one linear pass each, with exactly the language of the
//! old alternatives (see [`Sqli002Gaps`], [`Xss016Gap`] and [`rce_002`]). A
//! detector runs one only when no rule with a lower index has matched.
//!
//! Each matcher enumerates the starts and ends of its parts with `find_at`,
//! restarted one char after each match **start**, so overlapping matches are
//! not lost. Gaps are counted in chars, as `[\s\S]` and `[^)]` take one char
//! each.

use std::iter::Peekable;
use std::sync::LazyLock;

use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use waf_common::{DetectionResult, RequestCtx};

use super::{Lane1BodyBudget, Lane1Detector, request_targets};

/// The `regex` crate's default lazy DFA cache capacity, per regex and thread.
pub const DFA_2_MIB: usize = 2 << 20;

/// One regex (or regex set) a Lane 1 detector runs.
///
/// Public only so the DFA stability test can read the detectors' tables; it is
/// not part of the crate's API.
#[doc(hidden)]
#[derive(Debug, Clone, Copy)]
pub struct Lane1Regex {
    /// Which rule or matcher this is, for test output and error logs.
    pub name: &'static str,
    /// The pattern, or the set's patterns in set-index order.
    pub patterns: &'static [&'static str],
    /// A [`RegexSet`] (every pattern reported) rather than a single [`Regex`].
    pub set: bool,
    /// Searched with `find_at` (so both lazy DFA directions run) rather than
    /// only asked `is_match` / `matches`.
    pub finds: bool,
    /// The lazy DFA cache capacity in bytes (`dfa_size_limit`).
    pub dfa_size_limit: usize,
}

impl Lane1Regex {
    /// Build the declared set, or `None` (logged) when it does not compile, in
    /// which case the detector fails closed.
    pub fn build_set(&self) -> Option<RegexSet> {
        match RegexSetBuilder::new(self.patterns)
            .dfa_size_limit(self.dfa_size_limit)
            .build()
        {
            Ok(set) => Some(set),
            Err(e) => {
                log_compile_failure(self.name, &e);
                None
            }
        }
    }

    /// Build the declared single regex, or `None` (logged) when it does not
    /// compile or the declaration does not hold exactly one pattern.
    pub fn build(&self) -> Option<Regex> {
        let &[pattern] = self.patterns else {
            log_compile_failure(self.name, &"a single regex must declare exactly one pattern");
            return None;
        };
        match RegexBuilder::new(pattern).dfa_size_limit(self.dfa_size_limit).build() {
            Ok(re) => Some(re),
            Err(e) => {
                log_compile_failure(self.name, &e);
                None
            }
        }
    }
}

#[cold]
fn log_compile_failure(name: &str, error: &dyn std::fmt::Display) {
    tracing::error!(
        "BUG: Lane 1 regex {name} failed to compile: {error} — failing closed \
         (this checker will now flag every request until the code is fixed)"
    );
}

/// [`super::Check::check`] for a Lane 1 detector: the host toggle, then the
/// fail-closed verdict of a pattern set that did not compile, then every
/// request target in order until the first detection.
pub fn check_request<D: Lane1Detector + ?Sized>(
    detector: &D,
    ctx: &RequestCtx,
    body_budget: Lane1BodyBudget,
) -> Option<DetectionResult> {
    if !detector.enabled(ctx) {
        return None;
    }
    if let Some(fail_closed) = detector.fail_closed() {
        return Some(fail_closed);
    }
    request_targets(ctx, body_budget)
        .into_iter()
        .find_map(|(location, value)| detector.scan_target(location, &value))
}

/// The start and end of every match of `re` in `hay`, one per position a match
/// starts at, in order: each search restarts one char after the last start.
fn match_spans<'h>(re: &'h Regex, hay: &'h str) -> impl Iterator<Item = (usize, usize)> + 'h {
    let mut at = 0;
    std::iter::from_fn(move || {
        if at > hay.len() {
            return None;
        }
        let m = re.find_at(hay, at)?;
        at = hay
            .get(m.start()..)
            .and_then(|rest| rest.chars().next())
            .map_or(hay.len() + 1, |c| m.start() + c.len_utf8());
        Some((m.start(), m.end()))
    })
}

/// Whether `hay[from..to]` holds at most `max` chars. Counts at most `4 * max`
/// bytes, so a far `to` costs no more than a near one.
fn within_chars(hay: &str, from: usize, to: usize, max: usize) -> bool {
    let bytes = to.saturating_sub(from);
    if bytes <= max {
        return true;
    }
    bytes <= max * 4 && hay.get(from..to).is_some_and(|gap| gap.chars().count() <= max)
}

/// The latest of `ends` at or before `at`. `ends` is ascending and shared by
/// ascending calls, so a whole pass moves through it once.
fn latest_at_or_before(ends: &mut Peekable<impl Iterator<Item = usize>>, latest: &mut Option<usize>, at: usize) {
    while let Some(end) = ends.next_if(|&end| end <= at) {
        *latest = Some(end);
    }
}

/// Declares a helper regex of a gap matcher: searched with `find_at`, at the
/// default lazy DFA capacity, which the DFA stability test confirms suffices.
const fn helper(name: &'static str, patterns: &'static [&'static str]) -> Lane1Regex {
    Lane1Regex {
        name,
        patterns,
        set: false,
        finds: true,
        dfa_size_limit: DFA_2_MIB,
    }
}

/// Unicode `\w`, the word char of the patterns, tested one char at a time.
const WORD_CHAR_REGEX: Lane1Regex = Lane1Regex {
    finds: false,
    ..helper("word char", &[r"\A\w"])
};

/// SQLI-002 alternative 3's closer: a comment end and the keyword after it.
const SQLI_002_CLOSER_REGEX: Lane1Regex = helper(
    "SQLI-002 closer",
    &[r"(?i)\*/\s*(?:select|union|drop|insert|update|delete|exec|xp_)"],
);

/// SQLI-002 alternative 4's opener: a keyword and the comment start after it.
const SQLI_002_OPENER_REGEX: Lane1Regex = helper(
    "SQLI-002 opener",
    &[r"(?i)(?:select|union|drop|insert|update|delete)\s*/\*"],
);

/// XSS-016's opener, an `<svg` or `<math` tag name.
const XSS_016_OPENER_REGEX: Lane1Regex = helper("XSS-016 opener", &[r"(?i)<\s*(?:svg|math)"]);

/// XSS-016's closers other than an event handler. The trailing boundary of
/// the old `<\s*(?:use|…|maction)\b` is WB-2: it consumes the char after the
/// closer, which does not move the closer's start.
const XSS_016_TAG_CLOSER_REGEX: Lane1Regex = helper(
    "XSS-016 tag closer",
    &[r"(?i)<\s*script|xlink:href|<\s*(?:use|animate|set|foreignobject|maction)(?:$|\W)"],
);

/// XSS-016's event-handler closer, without its leading boundary, which
/// [`Xss016Gap`] checks in code because the gap is measured from it.
const XSS_016_HANDLER_CLOSER_REGEX: Lane1Regex = helper("XSS-016 handler closer", &[r"(?i)on\w{2,20}\s*="]);

/// The word-char test, compiled once; `None` fails the gap matchers closed.
static WORD_CHAR: LazyLock<Option<Regex>> = LazyLock::new(|| WORD_CHAR_REGEX.build());

/// Whether `c` is a Unicode word char.
fn is_word_char(word: &Regex, c: char) -> bool {
    let mut buf = [0; 4];
    word.is_match(c.encode_utf8(&mut buf))
}

/// SQLI-002's comment-split alternatives, which left the SQL injection set:
///
/// * alternative 3, `/\*[\s\S]{0,64}?\*/\s*(?:select|…|xp_)`: some `/*` ends
///   at or before a closer's start, at most 64 chars before it. The latest
///   such `/*` is the one to check;
/// * alternative 4, `(?:select|…|delete)\s*/\*[\s\S]{0,64}?\*/`: the first
///   `*/` at or after an opener's end starts at most 64 chars after it.
///
/// Neither `/*` nor `*/` can overlap itself, so a plain substring search finds
/// every one.
pub struct Sqli002Gaps {
    comment_then_keyword: Regex,
    keyword_then_comment: Regex,
}

/// [`Sqli002Gaps`], compiled once; `None` fails the SQL injection detector closed.
pub static SQLI_002_GAPS: LazyLock<Option<Sqli002Gaps>> = LazyLock::new(|| {
    Some(Sqli002Gaps {
        comment_then_keyword: SQLI_002_CLOSER_REGEX.build()?,
        keyword_then_comment: SQLI_002_OPENER_REGEX.build()?,
    })
});

impl Sqli002Gaps {
    /// The regexes, as the DFA stability test rebuilds them.
    pub const REGEXES: [Lane1Regex; 2] = [SQLI_002_CLOSER_REGEX, SQLI_002_OPENER_REGEX];

    /// Whether alternative 3 or 4 matches `hay`.
    pub fn is_match(&self, hay: &str) -> bool {
        let mut comment_ends = hay.match_indices("/*").map(|(at, _)| at + 2).peekable();
        let mut latest = None;
        for (start, _) in match_spans(&self.comment_then_keyword, hay) {
            latest_at_or_before(&mut comment_ends, &mut latest, start);
            if latest.is_some_and(|end| within_chars(hay, end, start, 64)) {
                return true;
            }
        }
        let mut comment_closes = hay.match_indices("*/").map(|(at, _)| at).peekable();
        for (_, end) in match_spans(&self.keyword_then_comment, hay) {
            while comment_closes.next_if(|&close| close < end).is_some() {}
            if comment_closes
                .peek()
                .is_some_and(|&close| within_chars(hay, end, close, 64))
            {
                return true;
            }
        }
        false
    }
}

/// XSS-016, `<\s*(?:svg|math)\b[\s\S]{0,300}?(?:<\s*script|\bon\w{2,20}\s*=|
/// xlink:href|<\s*(?:use|animate|set|foreignobject|maction)\b)`, which left the
/// XSS set: an opener whose next char is absent or not a word char ends at or
/// before a closer's start, at most 300 chars before it. The latest such
/// opener is the one to check. An event-handler closer counts only where the
/// char before it is absent or not a word char.
pub struct Xss016Gap {
    opener: Regex,
    tag_closer: Regex,
    handler_closer: Regex,
    word: &'static Regex,
}

/// [`Xss016Gap`], compiled once; `None` fails the XSS detector closed.
pub static XSS_016_GAP: LazyLock<Option<Xss016Gap>> = LazyLock::new(|| {
    Some(Xss016Gap {
        opener: XSS_016_OPENER_REGEX.build()?,
        tag_closer: XSS_016_TAG_CLOSER_REGEX.build()?,
        handler_closer: XSS_016_HANDLER_CLOSER_REGEX.build()?,
        word: WORD_CHAR.as_ref()?,
    })
});

impl Xss016Gap {
    /// The regexes, as the DFA stability test rebuilds them.
    pub const REGEXES: [Lane1Regex; 4] = [
        XSS_016_OPENER_REGEX,
        XSS_016_TAG_CLOSER_REGEX,
        XSS_016_HANDLER_CLOSER_REGEX,
        WORD_CHAR_REGEX,
    ];

    /// Whether XSS-016 matches `hay`.
    pub fn is_match(&self, hay: &str) -> bool {
        self.closed_by(hay, &self.tag_closer, false) || self.closed_by(hay, &self.handler_closer, true)
    }

    /// Whether an opener is closed by a `closer` match, which with
    /// `word_boundary` must not follow a word char.
    fn closed_by(&self, hay: &str, closer: &Regex, word_boundary: bool) -> bool {
        let word_char_at = |at: usize| {
            hay.get(at..)
                .and_then(|rest| rest.chars().next())
                .is_some_and(|c| is_word_char(self.word, c))
        };
        let word_char_before = |at: usize| {
            hay.get(..at)
                .and_then(|head| head.chars().next_back())
                .is_some_and(|c| is_word_char(self.word, c))
        };
        let mut opener_ends = match_spans(&self.opener, hay)
            .map(|(_, end)| end)
            .filter(|&end| !word_char_at(end))
            .peekable();
        let mut latest = None;
        for (start, _) in match_spans(closer, hay) {
            if word_boundary && word_char_before(start) {
                continue;
            }
            latest_at_or_before(&mut opener_ends, &mut latest, start);
            if latest.is_some_and(|end| within_chars(hay, end, start, 300)) {
                return true;
            }
        }
        false
    }
}

/// RCE-002, `\$\([^)]{1,200}\)(?:$|[^.(])`, which left the RCE set: the first
/// `)` after a `$(` is at least one and at most 200 chars after it, and is the
/// last char or followed by neither `.` nor `(`. `[^)]` cannot pass a `)`, so
/// the first one is the only one to check, and `$(` cannot overlap itself.
pub fn rce_002(hay: &str) -> bool {
    let bytes = hay.as_bytes();
    let mut closes = hay.match_indices(')').map(|(at, _)| at).peekable();
    for (at, _) in hay.match_indices("$(") {
        let end = at + 2;
        while closes.next_if(|&close| close < end).is_some() {}
        let Some(&close) = closes.peek() else {
            return false;
        };
        if close > end && within_chars(hay, end, close, 200) && !matches!(bytes.get(close + 1), Some(b'.' | b'(')) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SQLI-002's two inline-comment alternatives as they were in the set.
    const OLD_SQLI_002_GAPS: &str = concat!(
        r"(?i)(?:/\*[\s\S]{0,64}?\*/\s*(?:select|union|drop|insert|update|delete|exec|xp_)",
        r"|(?:select|union|drop|insert|update|delete)\s*/\*[\s\S]{0,64}?\*/)",
    );
    const OLD_XSS_016: &str = concat!(
        r"(?i)<\s*(?:svg|math)\b[\s\S]{0,300}?",
        r"(?:<\s*script|\bon\w{2,20}\s*=|xlink:href|<\s*(?:use|animate|set|foreignobject|maction)\b)",
    );
    const OLD_RCE_002: &str = r"\$\([^)]{1,200}\)(?:$|[^.(])";

    /// Asserts that `matcher` gives `expected` on every value, and that the
    /// regex it replaces gives the same.
    fn assert_same(old: &str, matcher: impl Fn(&str) -> bool, rows: &[(String, bool)]) {
        let old = Regex::new(old).unwrap();
        for (value, expected) in rows {
            assert_eq!(old.is_match(value), *expected, "old regex on {value:?}");
            assert_eq!(matcher(value), *expected, "matcher on {value:?}");
        }
    }

    fn rows(rows: &[(&str, bool)]) -> Vec<(String, bool)> {
        rows.iter()
            .map(|&(value, expected)| (value.to_string(), expected))
            .collect()
    }

    #[test]
    fn sqli_002_gaps_match_the_old_alternatives() {
        let gaps = SQLI_002_GAPS.as_ref().unwrap();
        let mut table = rows(&[
            ("/**/select", true),
            ("/*!50000union*/select 1", true),
            ("/*x*/ \n  SELECT", true),
            ("/**/exec xp_cmdshell", true),
            ("/**/xp_cmd", true),
            ("/*/select", false),
            ("/* a /* b */ select", true),
            ("*/select /*", false),
            ("select/**/", true),
            ("SELECT /* x */", true),
            ("\u{17f}elect/**/1", true),
            ("select/*/", false),
            ("exec/**/", false),
            ("select /* never closed", false),
            ("plain text", false),
        ]);
        for (fill, n, expected) in [("a", 64, true), ("a", 65, false), ("é", 64, true), ("é", 65, false)] {
            let gap = fill.repeat(n);
            table.push((format!("/*{gap}*/union"), expected));
            table.push((format!("delete/*{gap}*/"), expected));
        }
        for (n, expected) in [(64, true), (65, false)] {
            let gap = "\u{1f600}".repeat(n);
            table.push((format!("/*{gap}*/drop"), expected));
            table.push((format!("insert /*{gap}*/"), expected));
        }
        let far = "a".repeat(100);
        table.push((format!("/*{far}/* x */select"), true));
        table.push((format!("update /*{far}*/ update /* y */"), true));
        assert_same(OLD_SQLI_002_GAPS, |v| gaps.is_match(v), &table);
    }

    #[test]
    fn xss_016_gap_matches_the_old_rule() {
        let svg = XSS_016_GAP.as_ref().unwrap();
        let mut table = rows(&[
            ("<svg onload=alert(1)>", true),
            ("<svgonload=x>", false),
            ("<svg/onload=x>", true),
            ("<svg><script>", true),
            ("<svg<script>", true),
            ("<svgx><script>", false),
            ("<svg xlink:href=x>", true),
            ("<svg xlin\u{212a}:href=x>", true),
            ("<math><maction>", true),
            ("< MATH >< mAction", true),
            ("<svg><use>", true),
            ("<svg><use", true),
            ("<svg><user>", false),
            ("<svg><set ", true),
            ("<svg><setx", false),
            ("<svg xonload=x>", false),
            ("<svg x-onload=x>", true),
            ("<svg conon=x>", false),
            ("<svg onon=x>", true),
            ("<svg on=x>", false),
            ("<svg ona=x>", false),
            ("<svg onab =x>", true),
            ("<svg\u{e9} onload=x>", false),
            ("<svg\u{a0}onload=x>", true),
            ("<script><svg>", false),
            ("<svg> an icon", false),
        ]);
        let long_handler = format!("<svg on{}=x>", "a".repeat(21));
        table.push((long_handler, false));
        for (fill, n, expected) in [("-", 300, true), ("-", 301, false), ("é", 300, true), ("é", 301, false)] {
            // `n` chars that start and end with a blank, so both boundaries hold.
            let gap = format!(" {} ", fill.repeat(n - 2));
            table.push((format!("<svg{gap}<script>"), expected));
            table.push((format!("<math{gap}xlink:href"), expected));
            table.push((format!("<svg{gap}onclick=x"), expected));
        }
        let far = " ".repeat(400);
        table.push((format!("<svg>{far}<svg><script>"), true));
        assert_same(OLD_XSS_016, |v| svg.is_match(v), &table);
    }

    #[test]
    fn rce_002_matches_the_old_rule() {
        let mut table = rows(&[
            ("$(id)", true),
            ("x=$(id)x", true),
            ("$(id)\n", true),
            ("$()", false),
            ("$(document).ready(f)", false),
            ("$('#a')(1)", false),
            ("$($(id))", true),
            ("$(a$(b).c", false),
            ("$(abc", false),
            (")$(x)", true),
            ("$(a).b $(c)", true),
            ("$ (USD) 42", false),
        ]);
        for (fill, n, expected) in [("a", 200, true), ("a", 201, false), ("é", 200, true), ("é", 201, false)] {
            table.push((format!("$({})", fill.repeat(n)), expected));
        }
        assert_same(OLD_RCE_002, rce_002, &table);
    }

    #[test]
    fn match_spans_restart_after_each_start() {
        let re = Regex::new("a+a").unwrap();
        let spans: Vec<_> = match_spans(&re, "aaaé").collect();
        assert_eq!(spans, [(0, 3), (1, 3)]);
        // An empty match at the end stops the walk instead of searching past it.
        let empty = Regex::new("x*").unwrap();
        assert_eq!(match_spans(&empty, "é").collect::<Vec<_>>(), [(0, 0), (2, 2)]);
    }

    #[test]
    fn within_chars_counts_chars_not_bytes() {
        let hay = "ééé";
        assert!(within_chars(hay, 0, hay.len(), 3));
        assert!(!within_chars(hay, 0, hay.len(), 2));
        assert!(within_chars(hay, 2, 2, 0));
        let wide = "\u{1f600}".repeat(5);
        assert!(!within_chars(&wide, 0, wide.len(), 4));
        assert!(within_chars(&wide, 0, wide.len(), 5));
    }
}
