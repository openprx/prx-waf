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
//!
//! # Separator-anchored shapes
//!
//! RCE-001's pipe and line shapes are a bounded value-like head, a separator,
//! and a command behind it. As regexes their lazy DFAs track every place a
//! head might have started and thrash on long runs of head chars, so
//! [`SeparatorShape`] matches them from their separators instead: a byte
//! search for each separator, a backward scan of at most 131 chars for the
//! head, and an anchored regex for the command behind the separator. Shapes 12
//! and 13 (B111) ask a command behind the prefixes a shell reads in front of a
//! command, read by RCE's command word reader: shape 12 behind the heads of
//! shapes 4 and 5, shape 13 behind those of RCE-001's base pattern and shape 7.

use std::iter::Peekable;
use std::sync::LazyLock;

use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use waf_common::{DetectionResult, RequestCtx};

use super::rce::command_word::{PrefixScan, Prefixes, behind_prefixes};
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

/// The command and its guard behind RCE-001 shape 4's `|`, anchored where the
/// command starts. Matched on the rest of the value, so `$` is its end.
const RCE_001_PIPE_COMMAND_REGEX: Lane1Regex = Lane1Regex {
    finds: false,
    ..helper(
        "RCE-001 pipe command",
        &[r"\A(?:cat|ls|dir|sh|fish|nc|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64)(?:$|[^\w=.|-])"],
    )
};

/// The command and its guard behind RCE-001 shape 5's line break and the
/// blanks after it, anchored where the command starts.
const RCE_001_LINE_COMMAND_REGEX: Lane1Regex = Lane1Regex {
    finds: false,
    ..helper(
        "RCE-001 line command",
        &[concat!(
            r"\A(?:(?:whoami|uname|passthru|popen|mkfifo|chmod|nmap|ncat|wget|curl|bash|zsh)(?:$|[\s;|&`])",
            r"|(?:cat|ls|dir|sh|fish|nc|netcat|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64|chown|dd|shred)",
            r"(?:[ \t]*(?:$|[\r\n;|&`])|[ \t]+(?:[-+]{1,2}[A-Za-z0-9]|[^\s;|&`]{0,40}/|[0-9])))",
        )],
    )
};

/// RCE-001 shape 12's command behind shape 5's line break when a subshell `(`
/// is among the prefixes: a command of shape 5 that the subshell's `)` ends,
/// then the end of the value or of the line, or a separator, behind the `)`
/// (and any further `)`, spaces and tabs), as shape 5 asks behind a command
/// that ends its line.
const RCE_001_SUBSHELL_LINE_COMMAND_REGEX: Lane1Regex = Lane1Regex {
    finds: false,
    ..helper(
        "RCE-001 line command closed by a subshell",
        &[concat!(
            r"\A(?:whoami|uname|passthru|popen|mkfifo|chmod|nmap|ncat|wget|curl|bash|zsh",
            r"|cat|ls|dir|sh|fish|nc|netcat|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64|chown|dd|shred)",
            r"[ \t]*\)[ \t)]*(?:$|[\r\n;|&`])",
        )],
    )
};

/// The command and its guard behind the separator of RCE-001 shape 7's branch
/// (g) and the spaces and tabs after it, anchored where the command starts.
/// Shape 12 asks it behind a pipe's prefixes when no subshell is among them:
/// its names are shape 4's and those of RCE-001's branch (a), and its guard
/// is the one they share.
const RCE_001_PAD_COMMAND_REGEX: Lane1Regex = Lane1Regex {
    finds: false,
    ..helper(
        "RCE-001 padded command",
        &[concat!(
            r"\A(?:whoami|uname|passthru|popen|mkfifo|chmod|nmap|ncat|wget|curl|bash|zsh",
            r"|cat|ls|dir|sh|fish|nc|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64)",
            r"(?:$|[^\w=.|-])",
        )],
    )
};

/// RCE-001's guarded command behind the prefixes of shapes 12 and 13 when a
/// subshell `(` is among them: a command of [`RCE_001_PAD_COMMAND_REGEX`]
/// followed by what reads as the rest of a shell command line inside the
/// subshell, or by the subshell's `)` (and any further `)`, spaces and tabs)
/// and then what a shell reads behind a closed subshell. This guard stands
/// in, behind a subshell, for the one RCE-001 shares unprefixed. What it
/// refuses right behind the name is what the parameter list of a closure or
/// lambda in code puts there (`|(id, v)|`, `|(id)|`, `(id) => id`), so those
/// stay clean; the pattern is the list. A brace expansion glued to the name
/// also counts when blanks and an argument follow it (`(cat{,} /etc/x)`): a
/// shell runs the name with the expansion's words as its first arguments. A
/// composite literal in code has blanks inside its braces or a `)` behind
/// them (`(Point{1, 2})`, `(T{1,2}).x`).
const RCE_001_SUBSHELL_COMMAND_REGEX: Lane1Regex = Lane1Regex {
    finds: false,
    ..helper(
        "RCE-001 command in a subshell",
        &[concat!(
            r"\A(?:whoami|uname|passthru|popen|mkfifo|chmod|nmap|ncat|wget|curl|bash|zsh",
            r"|cat|ls|dir|sh|fish|nc|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64)",
            r#"(?:$|[ \t<>$;&`"'\\\r\n]|\)[ \t)]*(?:$|[;&`"'\\\r\n<>]|[0-9]{1,2}[<>])"#,
            r"|\{[^\s{}()]*,[^\s{}()]*\}[ \t]+[^\s)])",
        )],
    )
};

/// RCE-001 shape 13's command with an argument: the tail of RCE-001's
/// branch (c), anchored where the command starts.
const RCE_001_ARGUMENT_COMMAND_REGEX: Lane1Regex = Lane1Regex {
    finds: false,
    ..helper(
        "RCE-001 command with an argument",
        &[concat!(
            r"\A(?:cat|ls|dir|sh|fish|nc|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64)",
            r#"[ \t]+[^\s;|&"'\]}]"#,
        )],
    )
};

/// RCE-001 shape 13's destructive or exfiltration command with a flag or path
/// argument: the tail of RCE-001's branch (d), anchored where the command
/// starts.
const RCE_001_DESTRUCTIVE_COMMAND_REGEX: Lane1Regex = Lane1Regex {
    finds: false,
    ..helper(
        "RCE-001 destructive command",
        &[concat!(
            r"\A(?:rm|chmod|chown|mkfifo|dd|shred|nc|ncat|netcat|wget|curl|base64|bash|sh|zsh|python[23]?|perl|ruby|php|cat)",
            r"[ \t]+(?:[^\s;|&]{1,40}[ \t]+){0,1}(?:[-+]{1,2}[a-z0-9]|[^\s;|&]{0,40}/)",
        )],
    )
};

/// RCE-001's command with an argument, which shapes 11 to 13 ask behind
/// prefixes read through text that is no shell command line (B114; see
/// [`super::rce::command_word`]): a command of branches (a), (b) or (d),
/// possibly with a brace expansion glued to its name, then blanks and a flag,
/// or a word that holds a `/` (a path or a URL), anchored where the command
/// starts. A header block in a JSON string or a list of strings in code
/// (`"…; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n"`) holds
/// none, so it stays clean.
pub(super) const RCE_001_COMMAND_WITH_ARGUMENT_REGEX: Lane1Regex = Lane1Regex {
    finds: false,
    ..helper(
        "RCE-001 command with an argument behind code",
        &[concat!(
            r"\A(?:whoami|uname|passthru|popen|mkfifo|chmod|nmap|ncat|wget|curl|bash|zsh",
            r"|cat|ls|dir|sh|fish|nc|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64",
            r"|chown|dd|shred|netcat)",
            r"(?:\{[^\s{}()]*,[^\s{}()]*\})?[ \t]+(?:[-+]{1,2}[A-Za-z0-9]|[^\s;|&]{0,40}/)",
        )],
    )
};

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

/// RCE-001's pipe and line shapes (shapes 4 and 5) and branch (g) of its
/// padded-separator shape (shape 7), matched from their separators rather than
/// as regexes. The regexes they replace are kept, as the oracle of the Lane 1
/// exactness test, in `tests/lane1_exact_parity.rs`; each method below gives
/// its own and the argument that the two agree. Shapes 12 and 13 (B111), a
/// command behind the prefixes of a command, are code from the start; the
/// exactness test writes them out on strings.
pub struct SeparatorShape {
    /// The command behind shape 4's `|`.
    pipe: Regex,
    /// The command behind shape 5's line break.
    line: Regex,
    /// The command behind the separator of shape 7's branch (g), and behind
    /// the prefixes of shapes 12 and 13 with no subshell among them.
    padded: Regex,
    /// The command a subshell's `)` ends behind shape 12's line break.
    subshell_line: Regex,
    /// The guarded command behind the prefixes of shapes 12 and 13 with a
    /// subshell among them.
    subshell: Regex,
    /// Branch (c)'s command with an argument, behind shape 13's prefixes.
    argument: Regex,
    /// Branch (d)'s command with a flag or path, behind shape 13's prefixes.
    destructive: Regex,
    /// The command with an argument behind shapes 12 and 13's prefixes read
    /// through code.
    with_argument: Regex,
}

impl SeparatorShape {
    /// The regexes, as the DFA stability test rebuilds them.
    pub const REGEXES: [Lane1Regex; 8] = [
        RCE_001_PIPE_COMMAND_REGEX,
        RCE_001_LINE_COMMAND_REGEX,
        RCE_001_PAD_COMMAND_REGEX,
        RCE_001_SUBSHELL_LINE_COMMAND_REGEX,
        RCE_001_SUBSHELL_COMMAND_REGEX,
        RCE_001_ARGUMENT_COMMAND_REGEX,
        RCE_001_DESTRUCTIVE_COMMAND_REGEX,
        RCE_001_COMMAND_WITH_ARGUMENT_REGEX,
    ];

    /// The matcher, or `None` (logged) when a regex does not compile, in
    /// which case the detector fails closed.
    pub fn build() -> Option<Self> {
        Some(Self {
            pipe: RCE_001_PIPE_COMMAND_REGEX.build()?,
            line: RCE_001_LINE_COMMAND_REGEX.build()?,
            padded: RCE_001_PAD_COMMAND_REGEX.build()?,
            subshell_line: RCE_001_SUBSHELL_LINE_COMMAND_REGEX.build()?,
            subshell: RCE_001_SUBSHELL_COMMAND_REGEX.build()?,
            argument: RCE_001_ARGUMENT_COMMAND_REGEX.build()?,
            destructive: RCE_001_DESTRUCTIVE_COMMAND_REGEX.build()?,
            with_argument: RCE_001_COMMAND_WITH_ARGUMENT_REGEX.build()?,
        })
    }

    /// Whether RCE-001's pipe shape matches `value`. The regex it replaces is
    ///
    /// ```text
    /// (?:^|[=?:,"'\[{(])(?:(?:[^\s|;&`]{0,63}[0-9]|[^\s|;&`]{0,64}[./][A-Za-z0-9_-][^\s|;&`]{0,64})\|[ \t]*|\|)
    /// (?:cat|ls|dir|sh|fish|nc|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64)(?:$|[^\w=.|-])
    /// ```
    ///
    /// (one line in the pattern). Every match holds a `|`, and the head in
    /// front of it holds none, so a match exists exactly when, for some `|`
    /// at `bar`:
    ///
    /// * the command and its guard match where the blanks behind `bar` end
    ///   (a command starts with a letter, so no blank is left over), and the
    ///   value-like head ends at `bar` (see [`value_like_head_ends_at`]); or
    /// * the command and its guard match right behind `bar`, and `bar` opens
    ///   the value (it is the first char, or follows an opener).
    ///
    /// **Linear time.** Each `|` is found once. The blank run behind it is
    /// read only from that `|`; the anchored command regex reads at most the
    /// longest command and one char; the head scan reads at most 131 chars of
    /// the run in front of `bar`, which holds no `|` and so belongs to no
    /// other `|`.
    pub fn pipe_matches(&self, value: &str) -> bool {
        let bytes = value.as_bytes();
        value.match_indices('|').any(|(bar, _)| {
            let after = bar + 1;
            let command = after + blanks_from(bytes, after);
            value
                .get(command..)
                .is_some_and(|rest| starts_like_a_command(rest) && self.pipe.is_match(rest))
                && (value_like_head_ends_at(value, bar) || (command == after && opens_value_at(bytes, bar)))
        })
    }

    /// Whether RCE-001's line shape matches `value`. The regex it replaces is
    ///
    /// ```text
    /// (?:(?:^|[=?:,"'\[{(])(?:[^\s|;&`]{0,63}[0-9]|[^\s|;&`]{0,64}[./][A-Za-z0-9_-][^\s|;&`]{0,64})|^|=)
    /// (?:[^\S\n]*(?:[;&`]{1,2}|\|\|?)[^\S\r\n]*|[^\S\r\n]*)[\r\n][\r\n \t\x0b\x0c]*
    /// (?:(?:whoami|uname|passthru|popen|mkfifo|chmod|nmap|ncat|wget|curl|bash|zsh)(?:$|[\s;|&`])
    /// |(?:cat|ls|dir|sh|fish|nc|netcat|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64|chown|dd|shred)
    /// (?:[ \t]*(?:$|[\r\n;|&`])|[ \t]+(?:[-+]{1,2}[A-Za-z0-9]|[^\s;|&`]{0,40}/|[0-9])))
    /// ```
    ///
    /// (one line in the pattern; the B55 follow-up ruling's text, which lets
    /// the blanks in front of a separator hold a CR). Call the chars
    /// `[\r\n \t\x0b\x0c]` line blanks. A command starts with a letter, so
    /// the line blanks in front of it in a match are a whole run. The break
    /// the pattern names is that run's first: the run starts after the
    /// separator, or after the head when there is none (both end in chars
    /// that are not line blanks), and the pattern allows no break between
    /// there and its break. So a match exists exactly when, for some run of
    /// line blanks holding a break, the command and its guard match where the
    /// run ends, and in front of its first break:
    ///
    /// * after the blanks other than `\r` and `\n` (all of them: the head
    ///   ends in a char that is not blank), the value opens (see
    ///   [`line_head_ends_at`]); or
    /// * those blanks follow a separator of one or two chars, and after the
    ///   blanks other than `\n` in front of it, the value opens.
    ///
    /// **Linear time.** Each run of line blanks is read once, by the byte
    /// search and the skip behind its first break, and the anchored command
    /// regex reads at most about 50 chars past it. The blanks skipped in front
    /// of its first break end at that break, and the blanks skipped in front
    /// of its separator end at that separator, so no two runs skip the same
    /// chars. A head scan reads at most 131 chars, and none crosses the place
    /// another starts at, which is followed by a blank, a separator or a
    /// break, none of which a head holds.
    pub fn line_matches(&self, value: &str) -> bool {
        line_commands(value.as_bytes()).any(|(first_break, command)| {
            value
                .get(command..)
                .is_some_and(|rest| starts_like_a_command(rest) && self.line.is_match(rest))
                && value.get(..first_break).is_some_and(line_opens_before)
        })
    }

    /// Whether RCE-001 shape 12 (B111) matches `value`: shape 4's `|` or
    /// shape 5's line break, each behind its own head, then at least one of
    /// the prefixes a shell reads in front of a command (a subshell or brace
    /// group, `!`, assignments, redirections, the prefix words with their
    /// options; read by [`behind_prefixes`] at any count and length), then
    /// the command, or prefixes that were cut, which count as a command that
    /// matches:
    ///
    /// * behind the pipe, the command as shape 11 reads it behind shape 8's
    ///   lone pipe, which `chain_tail` asks of what follows the prefixes and
    ///   whether a subshell was among them (`127.0.0.1|(id)`,
    ///   `127.0.0.1|x=1 curl http://…`), or as shape 4 and RCE-001's branch
    ///   (a) read it unprefixed: with no subshell among the prefixes, a
    ///   command of either and the guard they share (`127.0.0.1|x=1 cat
    ///   .env`, `127.0.0.1|time id>x`); behind a subshell, such a command
    ///   and the guard of [`RCE_001_SUBSHELL_COMMAND_REGEX`]
    ///   (`127.0.0.1|(cat .env)`, `127.0.0.1|(id) 2>&1`). A closure's
    ///   parameter list in code (`.map(|(id, v)| …)`, `.map(|(id)| …)`)
    ///   stays clean;
    /// * behind the line break, a command of shape 5 and its guard, or,
    ///   behind a subshell, a command of shape 5 that the subshell's `)`
    ///   ends, then what shape 5 asks behind a command that ends its line
    ///   (`127.0.0.1\n(cat /etc/hostname)`, `127.0.0.1\n(id)`).
    ///
    /// Behind prefixes read through text that is no shell command line, the
    /// command also needs an argument
    /// ([`RCE_001_COMMAND_WITH_ARGUMENT_REGEX`]). The heads are what shapes 4
    /// and 5 ask without the prefixes, so a field list (`?sort=name|(id)`)
    /// and prose stay as they were.
    ///
    /// **Linear time.** The separators, the heads and the runs of line blanks
    /// are read as in shapes 4 and 5. The prefixes start right behind a `|`
    /// and its spaces and tabs, or behind a run of line blanks that holds a
    /// line break, so each holds a separator; each walk reads them in linear
    /// time, and what stands behind them is tested a bounded number of times
    /// per offset where they end (see [`super::rce::command_word`]). The
    /// anchored command regexes, `chain_tail`'s included, read a bounded
    /// number of chars past the prefixes, apart from a run of blanks and `)`
    /// behind a command, which ends at the first other char.
    pub fn prefixed_matches(&self, value: &str, chain_tail: impl Fn(&str, bool) -> bool) -> bool {
        self.prefixed_pipe_matches(value, chain_tail) || self.prefixed_line_matches(value)
    }

    /// Shape 12 behind shape 4's `|`.
    fn prefixed_pipe_matches(&self, value: &str, chain_tail: impl Fn(&str, bool) -> bool) -> bool {
        let bytes = value.as_bytes();
        let scan = PrefixScan::default();
        value.match_indices('|').any(|(bar, _)| {
            let after = bar + 1;
            let command = after + blanks_from(bytes, after);
            behind_prefixes(bytes, command, &scan).is_some_and(|prefixes| {
                prefixes.cut
                    || prefixes.rest(value).is_some_and(|rest| {
                        (chain_tail(rest, prefixes.in_subshell)
                            || self.pipe_command_matches(rest, prefixes.in_subshell))
                            && self.carries_what_code_asks(rest, &prefixes)
                    })
            }) && (value_like_head_ends_at(value, bar) || (command == after && opens_value_at(bytes, bar)))
        })
    }

    /// Whether the command at the start of `rest` carries what shapes 12 and
    /// 13 ask of one behind `prefixes`: an argument
    /// ([`RCE_001_COMMAND_WITH_ARGUMENT_REGEX`]) when they were read through
    /// text that is no shell command line, nothing more otherwise.
    fn carries_what_code_asks(&self, rest: &str, prefixes: &Prefixes) -> bool {
        !prefixes.through_code || self.with_argument.is_match(rest)
    }

    /// Shape 12's command at the start of `rest`, behind a pipe's prefixes,
    /// as shape 4 and RCE-001's branch (a) read it unprefixed; behind a
    /// subshell among the prefixes, with the subshell's guard.
    fn pipe_command_matches(&self, rest: &str, in_subshell: bool) -> bool {
        starts_like_a_command(rest) && self.guarded_matches(rest, in_subshell)
    }

    /// A command of shape 4 or RCE-001's branches (a) and (b) at the start of
    /// `rest`, with the guard they share, or behind a subshell among the
    /// prefixes, with the subshell's guard.
    fn guarded_matches(&self, rest: &str, in_subshell: bool) -> bool {
        if in_subshell {
            self.subshell.is_match(rest)
        } else {
            self.padded.is_match(rest)
        }
    }

    /// Shape 12 behind shape 5's line break.
    fn prefixed_line_matches(&self, value: &str) -> bool {
        let bytes = value.as_bytes();
        let scan = PrefixScan::default();
        line_commands(bytes).any(|(first_break, command)| {
            behind_prefixes(bytes, command, &scan).is_some_and(|prefixes| {
                prefixes.cut
                    || prefixes.rest(value).is_some_and(|rest| {
                        starts_like_a_command(rest)
                            && (self.line.is_match(rest) || (prefixes.in_subshell && self.subshell_line.is_match(rest)))
                            && self.carries_what_code_asks(rest, &prefixes)
                    })
            }) && value.get(..first_break).is_some_and(line_opens_before)
        })
    }

    /// Whether RCE-001 shape 13 (B111) matches `value`: a separator run of
    /// RCE-001's base pattern or of shape 7 behind its head, then at least
    /// one of the prefixes a shell reads in front of a command (read by
    /// [`behind_prefixes`] at any count and length), then the command those
    /// branches ask unprefixed behind the same head, blank run and separator
    /// run. Prefixes that were cut count as a command each branch that
    /// applies there matches, so behind the token head any blank run will do,
    /// as for branch (d):
    ///
    /// * behind RCE-001's token head (see [`token_head_ends_at`]) and a glued
    ///   run of one or two separators, branches (a) and (b)'s command and
    ///   guard behind a run with no pipe, or `||` (`127.0.0.1;(cat .env)`,
    ///   `abc;x=1 cat .env`), and behind a lone pipe or a two-char run that
    ///   holds one, branch (a)'s or branch (c)'s (`abc|(curl …)`,
    ///   `abc|time cat .env`);
    /// * behind the token head and a run of blanks other than a line feed,
    ///   branch (d)'s command with a flag or path (`127.0.0.1 ;(rm -f x)`);
    /// * behind the heads and blank runs of shape 7's branches (e), (f) and
    ///   (g), their command and guard (`127.0.0.1\u{a0}|(cat .env)`).
    ///
    /// Behind a subshell among the prefixes, every guarded command takes the
    /// subshell's guard ([`RCE_001_SUBSHELL_COMMAND_REGEX`]), so the parameter
    /// list of a closure or lambda in code (`a;(id) => id`,
    /// `x.map(|(id, v)| …)`) stays clean. A command of branch (a) alone is a
    /// guarded command that shape 4's command regex does not match: no name
    /// of shape 4 followed by a char either guard takes starts a name of
    /// branch (a) followed by one. Behind prefixes read through text that is
    /// no shell command line, the command also needs an argument
    /// ([`RCE_001_COMMAND_WITH_ARGUMENT_REGEX`]).
    ///
    /// **Linear time.** Each separator that does not follow another is found
    /// once and tried with runs of one and two chars. The prefixes start
    /// right behind the run and its spaces and tabs; the walk reads them in
    /// linear time, and what stands behind them is tested a bounded number of
    /// times per offset where they end (see [`super::rce::command_word`]).
    /// The blank runs in
    /// front of the separator are read only from it, as a separator is not
    /// blank. The token head scan reads at most 65 chars and the value-like
    /// head scan at most 131 of the head chars in front of such a run, and a
    /// separator or blank, which no head holds, sits between those and any
    /// other separator's head. The anchored command regexes read a bounded
    /// number of chars, apart from a run of blanks and `)` behind a command,
    /// which ends at the first other char.
    pub fn prefixed_token_matches(&self, value: &str) -> bool {
        let bytes = value.as_bytes();
        let scan = PrefixScan::default();
        value.match_indices([';', '&', '|', '`']).any(|(at, _)| {
            !at.checked_sub(1)
                .and_then(|k| bytes.get(k))
                .is_some_and(|&b| is_separator(b))
                && [1, 2]
                    .into_iter()
                    .any(|len| self.token_run_matches(value, at, len, &scan))
        })
    }

    /// Shape 13 behind the run of `len` separators at `at`, which follows no
    /// separator. `scan` is the walk's (see [`PrefixScan`]).
    fn token_run_matches(&self, value: &str, at: usize, len: usize, scan: &PrefixScan) -> bool {
        let bytes = value.as_bytes();
        let Some(run) = bytes
            .get(at..at + len)
            .filter(|run| run.iter().all(|&b| is_separator(b)))
        else {
            return false;
        };
        let after = at + len;
        let command = after + blanks_from(bytes, after);
        let Some(prefixes) = behind_prefixes(bytes, command, scan) else {
            return false;
        };
        let (Some(rest), Some(front)) = (prefixes.rest(value), value.get(..at)) else {
            return false;
        };
        let reads_a_command = starts_like_a_command(rest) && self.carries_what_code_asks(rest, &prefixes);
        if !(prefixes.cut || reads_a_command) {
            return false;
        }
        // No pipe, or `||`: branches (a) and (b), and shape 7's separators.
        let chain = !run.contains(&b'|') || run == b"||";
        let lone_pipe = run == b"|";
        let blank_run = start_of_trailing(front, |c| c.is_whitespace() && c != '\n');
        if prefixes.cut {
            // The command counts as one every branch that applies here
            // matches: branch (d) behind the token head and any blank run,
            // branch (g) behind its own head and run.
            return token_head_ends_at(value, blank_run) || ((chain || lone_pipe) && padded_head_ends_at(value, front));
        }
        let guarded = || self.guarded_matches(rest, prefixes.in_subshell);
        let blanks = front.get(blank_run..).unwrap_or_default();
        let token_head = token_head_ends_at(value, blank_run)
            && ((blanks.is_empty()
                && if chain {
                    guarded()
                } else {
                    (guarded() && !self.pipe.is_match(rest)) || self.argument.is_match(rest)
                })
                || ((chain || lone_pipe) && blanks.contains('\r') && guarded())
                || (chain
                    && command == after
                    && !blanks.is_empty()
                    && !blanks.contains([' ', '\t', '\r'])
                    && guarded())
                || self.destructive.is_match(rest));
        token_head || ((chain || lone_pipe) && padded_head_ends_at(value, front) && guarded())
    }

    /// Whether branch (g) of RCE-001's padded-separator shape matches
    /// `value`. The regex it replaces is
    ///
    /// ```text
    /// (?:^|[=?:,"'\[{(])(?:[^\s|;&`]{0,63}[0-9]|[^\s|;&`]{0,64}[./][A-Za-z0-9_-][^\s|;&`]{0,64})
    /// (?:[^\S\n]|I)*(?:[^\S \t\n]|I)(?:[^\S\n]|I)*(?:[;&`]{1,2}|\|\|?)[ \t]*
    /// (?:whoami|uname|passthru|popen|mkfifo|chmod|nmap|ncat|wget|curl|bash|zsh
    /// |cat|ls|dir|sh|fish|nc|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64)(?:$|[^\w=.|-])
    /// ```
    ///
    /// (one line in the pattern), where `I` is an invisible non-blank (see
    /// [`is_invisible_non_blank`]; B57). Here a blank means a blank other
    /// than `\n` or an invisible non-blank. A head ends in a digit or, on its
    /// path alternative, in any head char. An invisible non-blank is a head
    /// char but not one of `[A-Za-z0-9_-]`, so a head that ends in some is
    /// still a head without them, and the separator starts with no blank. So
    /// the blanks between head and separator in a match may be taken as the
    /// whole run of blanks in front of the separator, with the char in front
    /// of that run not blank. A command
    /// starts with a letter, so the spaces and tabs behind the separator are
    /// a whole run too. So a match exists exactly when, for some `;`, `&`,
    /// `|` or backtick at `separator`:
    ///
    /// * the run of blanks other than `\n` that ends there holds a blank
    ///   other than a space or tab (so it is not empty);
    /// * the value-like head ends where that run starts (see
    ///   [`value_like_head_ends_at`]; it is false where the run follows a
    ///   `\n` or starts the value, as no head ends in a blank or is empty);
    /// * a separator starts at `separator` (one or two of `;`, `&` and a
    ///   backtick, or `||`, or a lone `|`), and the command and its guard
    ///   match where the spaces and tabs behind it end.
    ///
    /// **Linear time.** Each separator char is found once. The run of blanks
    /// in front of it is read only from that separator: it ends there, holds
    /// no separator, and a separator right behind another has none. The
    /// spaces and tabs behind a separator are read at most once per
    /// separator length, and the anchored command regex reads at most the
    /// longest command and one char. A head scan reads at most 131 chars of
    /// head chars in front of its run, and a separator or blank, which a head
    /// does not hold, sits between that and any other separator's head.
    pub fn padded_matches(&self, value: &str) -> bool {
        let bytes = value.as_bytes();
        let blank = |c: char| (c.is_whitespace() && c != '\n') || is_invisible_non_blank(c);
        value.match_indices([';', '&', '|', '`']).any(|(separator, _)| {
            let Some(front) = value.get(..separator) else {
                return false;
            };
            let run = start_of_trailing(front, blank);
            front
                .get(run..)
                .is_some_and(|blanks| blanks.contains(|c: char| c != ' ' && c != '\t'))
                && separator_lengths(bytes, separator).any(|len| {
                    let after = separator + len;
                    let command = after + blanks_from(bytes, after);
                    value
                        .get(command..)
                        .is_some_and(|rest| starts_like_a_command(rest) && self.padded.is_match(rest))
                })
                && value_like_head_ends_at(value, run)
        })
    }
}

/// Whether `c` is an invisible non-blank: a C0 or C1 control that is not
/// `White_Space`, or a default-ignorable code point (a soft hyphen, a zero-width
/// space, joiner or non-joiner, a bidirectional mark or embedding, a word
/// joiner, a byte-order mark, a variation selector, a tag). It shows no glyph
/// and is not `White_Space`, so a shell reads it as part of the word in front
/// of a separator, as it does a no-break space, while the value-like head of
/// RCE-001 shapes 4 and 7 stops at it; branch (g) of shape 7 counts it in its
/// run (B57, review follow-up of B55b). The set is Unicode's
/// `Default_Ignorable_Code_Point` plus the controls.
pub(super) const fn is_invisible_non_blank(c: char) -> bool {
    matches!(
        c,
        '\u{0}'..='\u{8}'
            | '\u{e}'..='\u{1f}'
            | '\u{7f}'..='\u{84}'
            | '\u{86}'..='\u{9f}'
            | '\u{ad}'
            | '\u{34f}'
            | '\u{61c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fff8}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0fff}'
    )
}

/// Each run of shape 5's line blanks that holds a line break, once: where its
/// first break is, and where the run ends (where a command may start). A run
/// starts at a break; the blanks in front of that break belong to the head.
fn line_commands(bytes: &[u8]) -> impl Iterator<Item = (usize, usize)> + '_ {
    let mut from = 0;
    std::iter::from_fn(move || {
        let first_break = from + bytes.get(from..)?.iter().position(|&b| b == b'\r' || b == b'\n')?;
        let after = first_break + 1;
        let command = after
            + bytes
                .get(after..)
                .unwrap_or_default()
                .iter()
                .take_while(|&&b| is_line_blank(b))
                .count();
        from = command;
        Some((first_break, command))
    })
}

/// The lengths, 1 or 2, of the separators that start at `at`: one or two of
/// `;`, `&` and a backtick, or `||`, or a lone `|`.
fn separator_lengths(bytes: &[u8], at: usize) -> impl Iterator<Item = usize> {
    let first = bytes.get(at).copied();
    let second = bytes.get(at + 1).copied();
    let one = first.is_some_and(|b| is_chain(b) || b == b'|');
    let two = match (first, second) {
        (Some(b'|'), Some(b'|')) => true,
        (Some(a), Some(b)) => is_chain(a) && is_chain(b),
        _ => false,
    };
    [(one, 1), (two, 2)]
        .into_iter()
        .filter_map(|(holds, len)| holds.then_some(len))
}

/// Whether `rest` starts with an ASCII lowercase letter, as every command of
/// shapes 4, 5 and 7 does: the command regexes are asked only where one may
/// start, which spares a regex call at most separators.
fn starts_like_a_command(rest: &str) -> bool {
    rest.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
}

/// A line blank of shape 5, `[\r\n \t\x0b\x0c]`.
const fn is_line_blank(b: u8) -> bool {
    matches!(b, b'\r' | b'\n' | b' ' | b'\t' | 0x0b | 0x0c)
}

/// Whether shape 5's opening, with the separator and the blanks it allows,
/// fills the end of `text`: the part of the pattern in front of `[\r\n]`.
fn line_opens_before(text: &str) -> bool {
    let blanks = start_of_trailing(text, is_inline_blank);
    if line_head_ends_at(text, blanks) {
        return true;
    }
    let bytes = text.as_bytes();
    let before = |n: usize| blanks.checked_sub(n).and_then(|at| bytes.get(at)).copied();
    let one = before(1).is_some_and(|b| matches!(b, b';' | b'&' | b'`' | b'|'));
    let two = match (before(2), before(1)) {
        (Some(b'|'), Some(b'|')) => true,
        (Some(first), Some(second)) => is_chain(first) && is_chain(second),
        _ => false,
    };
    [(one, 1), (two, 2)].into_iter().any(|(holds, len)| {
        holds
            && blanks
                .checked_sub(len)
                .and_then(|separator| text.get(..separator))
                .is_some_and(|front| {
                    line_head_ends_at(text, start_of_trailing(front, |c| c.is_whitespace() && c != '\n'))
                })
    })
}

/// A blank other than a line break, `[^\S\r\n]`.
pub(super) const fn is_inline_blank(c: char) -> bool {
    c.is_whitespace() && c != '\r' && c != '\n'
}

/// `;`, `&` or a backtick: a char of shape 5's two-char separators.
const fn is_chain(b: u8) -> bool {
    matches!(b, b';' | b'&' | b'`')
}

/// Where the longest run of chars at the end of `text` that `blank` accepts
/// begins.
pub(super) fn start_of_trailing(text: &str, blank: impl Fn(char) -> bool) -> usize {
    text.char_indices()
        .rev()
        .find(|&(_, c)| !blank(c))
        .map_or(0, |(at, c)| at + c.len_utf8())
}

/// Whether shape 5's opening, `(?:^|[=?:,"'\[{(])(?:…)|^|=`, ends at `end`:
/// the value-like head, the start of the value, or a `=`.
fn line_head_ends_at(value: &str, end: usize) -> bool {
    end == 0
        || end.checked_sub(1).and_then(|at| value.as_bytes().get(at)) == Some(&b'=')
        || value_like_head_ends_at(value, end)
}

/// The number of spaces and tabs that start `bytes[from..]`.
fn blanks_from(bytes: &[u8], from: usize) -> usize {
    bytes
        .get(from..)
        .unwrap_or_default()
        .iter()
        .take_while(|&&b| b == b' ' || b == b'\t')
        .count()
}

/// A value-boundary opener, `[=?:,"'\[{(]`.
const fn is_opener(c: char) -> bool {
    matches!(c, '=' | '?' | ':' | ',' | '"' | '\'' | '[' | '{' | '(')
}

/// A char of the value-like head's run: anything but whitespace, `|`, `;`,
/// `&` and a backtick. `char::is_whitespace` is the Unicode `White_Space`
/// property, as the patterns' `\s` is.
const fn is_head_char(c: char) -> bool {
    !c.is_whitespace() && !matches!(c, '|' | ';' | '&' | '`')
}

/// A separator of RCE-001's runs: `;`, `&`, `|` or a backtick.
const fn is_separator(b: u8) -> bool {
    matches!(b, b';' | b'&' | b'|' | b'`')
}

/// Whether RCE-001's token head,
///
/// ```text
/// (?:^[^\s|;&`]{1,64}|[=?:,"'\[{(][^\s|;&`=?:,"'\[{(]{0,64})
/// ```
///
/// ends at `end`. Read backwards, an opener within 65 chars ends the second
/// alternative's run (any opener in a run of the first alternative does too,
/// with a shorter run), a char that is not a head char ends both, and the
/// start of the value after 1 to 64 run chars ends the first. Chars, not
/// bytes, are counted, as the regex counts them. Reads back at most 65 chars.
pub(super) fn token_head_ends_at(value: &str, end: usize) -> bool {
    let Some(text) = value.get(..end) else {
        return false;
    };
    // `run` chars of the head have been read when `c` is.
    for (run, c) in (0_usize..).zip(text.chars().rev()) {
        if is_opener(c) {
            return true;
        }
        if run == 64 || !is_head_char(c) {
            return false;
        }
    }
    end > 0
}

/// Whether the head and blank run of shape 7's branch (g) end at the end of
/// `front`: a run of blanks other than a line feed or invisible non-blanks
/// that holds one other than a space or tab, behind the value-like head.
fn padded_head_ends_at(value: &str, front: &str) -> bool {
    let run = start_of_trailing(front, |c| (c.is_whitespace() && c != '\n') || is_invisible_non_blank(c));
    front
        .get(run..)
        .is_some_and(|blanks| blanks.contains(|c: char| c != ' ' && c != '\t'))
        && value_like_head_ends_at(value, run)
}

/// Whether `at` opens the value: it is the start, or follows an opener.
fn opens_value_at(bytes: &[u8], at: usize) -> bool {
    at == 0
        || at
            .checked_sub(1)
            .and_then(|k| bytes.get(k))
            .is_some_and(|&b| is_opener(char::from(b)))
}

/// Whether the value-like head of RCE-001 shapes 4 and 5,
///
/// ```text
/// (?:^|[=?:,"'\[{(])(?:[^\s|;&`]{0,63}[0-9]|[^\s|;&`]{0,64}[./][A-Za-z0-9_-][^\s|;&`]{0,64})
/// ```
///
/// ends at `end`. Both alternatives start right after an opener, or at the
/// start of the value. Any opener in the run would do; the nearest one in
/// front of the part that may hold none gives the shortest run, so it is the
/// one checked.
pub(super) fn value_like_head_ends_at(value: &str, end: usize) -> bool {
    value.get(..end).is_some_and(|text| digit_head(text) || path_head(text))
}

/// The digit alternative, up to 63 head chars and an ASCII digit, ending
/// where `text` ends, behind its anchor: at most 64 run chars, the last a
/// digit, back to the nearest opener or to the start of the value.
fn digit_head(text: &str) -> bool {
    let mut chars = text.chars().rev();
    if !chars.next().is_some_and(|c| c.is_ascii_digit()) {
        return false;
    }
    // `run` chars of the head have been read when `c` is.
    for (run, c) in (1_usize..).zip(chars) {
        if is_opener(c) {
            return true;
        }
        if run == 64 || !is_head_char(c) {
            return false;
        }
    }
    true
}

/// The path alternative, up to 64 head chars, a `.` or `/`, a char of
/// `[A-Za-z0-9_-]` and up to 64 head chars, ending where `text` ends, behind
/// its anchor. Read backwards, a `.` or `/`
/// whose next char is in `[A-Za-z0-9_-]`, at most 66 chars from the end, is a
/// candidate; it needs its nearest opener, or the start of the value, at most
/// 64 chars further back, with no opener and only run chars between. Of the
/// candidates still waiting, the one read last is the nearest to that opener,
/// so it is the only one tracked. At most 131 chars are read.
fn path_head(text: &str) -> bool {
    // Run chars read since the candidate that waits for its opener.
    let mut waiting: Option<usize> = None;
    let mut next: Option<char> = None;
    for (read, c) in (1_usize..).zip(text.chars().rev()) {
        if is_opener(c) {
            if waiting.is_some() {
                return true;
            }
        } else if !is_head_char(c) {
            return false;
        } else if let Some(gap) = waiting {
            waiting = (gap < 64).then_some(gap + 1);
        }
        if matches!(c, '.' | '/')
            && read <= 66
            && next.is_some_and(|z| z.is_ascii_alphanumeric() || z == '_' || z == '-')
        {
            waiting = Some(0);
        }
        if waiting.is_none() && read >= 66 {
            return false;
        }
        next = Some(c);
    }
    waiting.is_some()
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
    /// RCE-001 shape 4 as it was before the last-opener rewrite.
    const OLD_RCE_001_PIPE: &str = concat!(
        r#"(?:^|[=?:,"'\[{(])"#,
        r"(?:(?:[^\s|;&`]{0,63}[0-9]|[^\s|;&`]{0,64}[./][A-Za-z0-9_-][^\s|;&`]{0,64})\|[ \t]*|\|)",
        r"(?:cat|ls|dir|sh|fish|nc|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64)",
        r"(?:$|[^\w=.|-])",
    );
    /// RCE-001 shape 5 as the B55 follow-up ruling gives it.
    const OLD_RCE_001_LINE: &str = concat!(
        r#"(?:(?:^|[=?:,"'\[{(])(?:[^\s|;&`]{0,63}[0-9]|[^\s|;&`]{0,64}[./][A-Za-z0-9_-][^\s|;&`]{0,64})|^|=)"#,
        r"(?:[^\S\n]*(?:[;&`]{1,2}|\|\|?)[^\S\r\n]*|[^\S\r\n]*)[\r\n][\r\n \t\x0b\x0c]*",
        r"(?:(?:whoami|uname|passthru|popen|mkfifo|chmod|nmap|ncat|wget|curl|bash|zsh)(?:$|[\s;|&`])",
        r"|(?:cat|ls|dir|sh|fish|nc|netcat|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64|chown|dd|shred)",
        r"(?:[ \t]*(?:$|[\r\n;|&`])|[ \t]+(?:[-+]{1,2}[A-Za-z0-9]|[^\s;|&`]{0,40}/|[0-9])))",
    );
    /// RCE-001 shape 7's branch (g) as it was before the last-opener rewrite
    /// (`9a7584d`), when it was part of the padded-separator regex.
    const OLD_RCE_001_PAD_G: &str = concat!(
        r#"(?:^|[=?:,"'\[{(])(?:[^\s|;&`]{0,63}[0-9]|[^\s|;&`]{0,64}[./][A-Za-z0-9_-][^\s|;&`]{0,64})"#,
        r"[^\S\n]*[^\S \t\n][^\S\n]*(?:[;&`]{1,2}|\|\|?)[ \t]*",
        r"(?:whoami|uname|passthru|popen|mkfifo|chmod|nmap|ncat|wget|curl|bash|zsh",
        r"|cat|ls|dir|sh|fish|nc|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64)",
        r"(?:$|[^\w=.|-])",
    );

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

    /// Rows that probe the value-like head's bounds: `fill` repeated `n`
    /// times, as the digit run and as each run of the path form.
    fn head_bound_rows(separator: &str) -> Vec<(String, bool)> {
        let mut table = Vec::new();
        for (fill, n, expected) in [
            ("a", 63, true),
            ("a", 64, false),
            ("\u{e9}", 63, true),
            ("\u{e9}", 64, false),
        ] {
            let run = fill.repeat(n);
            table.push((format!("{run}1{separator}"), expected));
            table.push((format!("x={run}1{separator}"), expected));
            table.push((format!("{fill}{run}=1{separator}"), true));
        }
        for (n, expected) in [(64, true), (65, false)] {
            let run = "a".repeat(n);
            let wide = "\u{4e2d}".repeat(n);
            table.push((format!("{run}.b{separator}"), expected));
            table.push((format!("q=x,{wide}/b{separator}"), expected));
            table.push((format!(".b{run}{separator}"), expected));
            table.push((format!("=a/-{wide}{separator}"), expected));
        }
        // A candidate whose run to the opener is too long, and one further
        // back whose run behind it is short enough, or one char too long.
        let short = "a".repeat(10);
        for (n, expected) in [(61, true), (62, false)] {
            let mid = "a".repeat(n);
            table.push((format!("={short}.b{mid}.cd{separator}"), expected));
        }
        table
    }

    /// Rows at the longest head a scan reads: an opener (or the start), 64
    /// run chars, a `.` and a char of `[A-Za-z0-9_-]`, and 64 run chars,
    /// 131 chars in all; one char more on either side is too long.
    fn scan_limit_rows(separator: &str) -> Vec<(String, bool)> {
        let mut table = Vec::new();
        for (anchor, w, z, expected) in [
            ("=", 64, 64, true),
            ("=", 65, 64, false),
            ("=", 64, 65, false),
            ("", 64, 64, true),
            ("", 65, 64, false),
            ("", 64, 65, false),
        ] {
            let (w, z) = ("a".repeat(w), "a".repeat(z));
            table.push((format!("{anchor}{w}.b{z}{separator}"), expected));
            let (w, z) = (w.replace('a', "\u{e9}"), z.replace('a', "\u{4e2d}"));
            table.push((format!("{anchor}{w}/-{z}{separator}"), expected));
        }
        table
    }

    #[test]
    fn whitespace_is_the_regex_class() {
        let all: String = (0..=0x0010_ffff_u32).filter_map(char::from_u32).collect();
        let class = Regex::new(r"\s").unwrap();
        let by_regex: Vec<usize> = class.find_iter(&all).map(|m| m.start()).collect();
        let by_char: Vec<usize> = all
            .char_indices()
            .filter(|&(_, c)| c.is_whitespace())
            .map(|(at, _)| at)
            .collect();
        assert_eq!(by_regex, by_char);
    }

    #[test]
    fn rce_001_pipe_shape_matches_the_old_regex() {
        let shapes = SeparatorShape::build().unwrap();
        let mut table = rows(&[
            ("127.0.0.1|id", true),
            ("127.0.0.1| id", true),
            ("127.0.0.1|\t \tcat /etc", true),
            ("1.2.3.4|python3", true),
            ("1|python4", false),
            ("name|id", false),
            ("|id", true),
            ("| id", false),
            ("=|id", true),
            ("x=|id", true),
            ("x= |id", false),
            ("a.b|id", true),
            ("a.|id", false),
            (".b|id", true),
            ("=.b|id", true),
            ("a//b|id", true),
            ("a/-|id", true),
            ("a.b=c=d|id", true),
            ("q=/x|cat", true),
            ("1|identity", false),
            ("1|id=", false),
            ("1|id.", false),
            ("1|id-x", false),
            ("1|id|", false),
            ("1|id\u{e9}", false),
            ("1|id\u{a0}", true),
            ("1|id x", true),
            ("1 |id", false),
            ("1\u{a0}|id", false),
            ("1|\u{a0}id", false),
            ("a|b|1|id", false),
            ("a|b=1|id", true),
            ("x||id", false),
            ("=||id", false),
            ("(1|id", true),
            ("{\"a\":\"1|id\"}", true),
            ("1;|id", false),
            ("sort=name|id", false),
            ("| id |", false),
            ("", false),
        ]);
        table.extend(head_bound_rows("|id"));
        assert_same(OLD_RCE_001_PIPE, |v| shapes.pipe_matches(v), &table);
    }

    #[test]
    fn rce_001_line_shape_matches_the_ruling_regex() {
        let shapes = SeparatorShape::build().unwrap();
        let mut table = rows(&[
            ("127.0.0.1\nid", true),
            ("127.0.0.1\r\nid", true),
            ("127.0.0.1\rid", true),
            ("127.0.0.1 \n\nid", true),
            ("127.0.0.1;\nid", true),
            ("127.0.0.1 &&\n  id", true),
            ("127.0.0.1\r;\nid", true),
            ("127.0.0.1\r\r ;\nid", true),
            ("127.0.0.1\u{a0};\nid", true),
            ("1\r\u{a0};\nid", true),
            ("1 \r ; \nid", true),
            ("1;\u{a0}\nid", true),
            ("1;\r\nid", true),
            ("1\u{b}\nid", true),
            ("1\u{3000}\nid", true),
            ("1\n;\nid", false),
            ("1\r\n;\nid", false),
            ("1;;\nid", true),
            ("1;&\nid", true),
            ("1;;;\nid", false),
            ("1||\nid", true),
            ("1|\nid", true),
            ("1|||\nid", false),
            ("1&|\nid", false),
            ("1|;\nid", false),
            ("Skills:\npython", false),
            ("Hello\ncat food", false),
            ("id: 5\nid", false),
            ("version 1.2\r\ncat", false),
            ("line one\r\nid", false),
            ("pets=dog;\ncat;\nfish", false),
            ("x=\nid", true),
            ("x= \r\nid", true),
            ("\nid", true),
            ("  \nid", true),
            ("\r\nid", true),
            (";\nid", true),
            ("\u{a0};\nid", true),
            ("a;\nid", false),
            ("1\ncat", true),
            ("1\ncat food", false),
            ("1\ncat /etc/passwd", true),
            ("1\ncat -n", true),
            ("1\ncat\t+x", true),
            ("1\nrm 5", true),
            ("1\ncat \n", true),
            ("1\ncat ;", true),
            ("1\nwhoami", true),
            ("1\nwhoami;", true),
            ("1\nwhoami\u{a0}", true),
            ("1\nwhoamix", false),
            ("1\ncurl x", true),
            ("1\npython3 -c", true),
            ("1\n \t\u{b}\u{c}\r\nid", true),
            ("1\n\u{a0}id", false),
            ("1\nnetcat", true),
            ("1\nidentity", false),
            ("1\nx\nid", false),
            ("1\nx\n2\nid", false),
            ("1\nx=\nid", true),
            ("", false),
            ("\n", false),
        ]);
        table.extend(head_bound_rows("\nid"));
        table.extend(head_bound_rows(";\r\nid"));
        table.extend(head_bound_rows("\r\u{a0}&&\t\ncat\t-x"));
        let breaks = "\n".repeat(100);
        table.push((format!("1{breaks}id"), true));
        table.push((format!("=1.2{breaks}"), false));
        assert_same(OLD_RCE_001_LINE, |v| shapes.line_matches(v), &table);
    }

    #[test]
    fn rce_001_padded_branch_matches_the_old_regex() {
        let shapes = SeparatorShape::build().unwrap();
        let mut table = rows(&[
            ("127.0.0.1\u{a0};id", true),
            ("127.0.0.1\u{a0}; id", true),
            ("127.0.0.1\u{a0};\t \tid", true),
            ("127.0.0.1\u{a0}|id", true),
            ("127.0.0.1\u{a0}| id", true),
            ("127.0.0.1\r; id", true),
            ("x=a.b\u{a0}&& curl x", true),
            ("a/b\u{3000}`whoami`", true),
            // Separators of one and two chars, and longer runs of them.
            ("=1\u{a0};id", true),
            ("=1\u{a0}&id", true),
            ("=1\u{a0}`id", true),
            ("=1\u{a0}|id", true),
            ("=1\u{a0};;id", true),
            ("=1\u{a0};&id", true),
            ("=1\u{a0}&;id", true),
            ("=1\u{a0}`;id", true),
            ("=1\u{a0}&&id", true),
            ("=1\u{a0}``id", true),
            ("=1\u{a0}||id", true),
            ("=1\u{a0};;;id", false),
            ("=1\u{a0}&&&id", false),
            ("=1\u{a0}|||id", false),
            ("=1\u{a0};|id", false),
            ("=1\u{a0}|;id", false),
            ("=1\u{a0}&|id", false),
            ("=1\u{a0}|&id", false),
            ("=1\u{a0}||;id", false),
            // The required blank, as each class of blank.
            ("=1 ;id", false),
            ("=1\t;id", false),
            ("=1 \t \t;id", false),
            ("=1\r;id", true),
            ("=1\u{b};id", true),
            ("=1\u{c};id", true),
            ("=1\u{85};id", true),
            ("=1\u{a0};id", true),
            ("=1\u{1680};id", true),
            ("=1\u{2000};id", true),
            ("=1\u{200a};id", true),
            ("=1\u{2028};id", true),
            ("=1\u{2029};id", true),
            ("=1\u{202f};id", true),
            ("=1\u{205f};id", true),
            ("=1\u{3000};id", true),
            // An invisible non-blank counts in the run since B57.
            ("=1\u{200b};id", true),
            ("=1\u{feff};id", true),
            ("=1 \u{a0} ;id", true),
            ("=1\t\r\t;id", true),
            ("=1\u{a0}\u{a0}\u{a0};id", true),
            // A line feed in the run.
            ("=1\u{a0}\n;id", false),
            ("=1\n\u{a0};id", false),
            ("=1\r\n;id", false),
            ("=1\n\r;id", false),
            ("=1 \n \u{a0} ;id", false),
            // No head: the separator at the start, behind an opener, or
            // behind a run at the start.
            (";id", false),
            ("\u{a0};id", false),
            ("\r;id", false),
            ("=\u{a0};id", false),
            ("x=\u{a0};id", false),
            // Back to back: a run that starts at the previous separator.
            ("=1\u{a0};\u{a0};id", false),
            ("=1\u{a0}&\u{a0}|id", false),
            ("=1;\u{a0};id", false),
            ("=1\u{a0};=2\u{a0};id", true),
            ("=1\u{a0};x\u{a0};id", false),
            ("=1\u{a0};a.b\u{a0};id", false),
            ("=1\u{a0};=a.b\u{a0}; id", true),
            // The head.
            ("Bonjour\u{a0}; cat est un chat", false),
            ("a.b\u{a0}; cat", true),
            ("a.\u{a0};id", false),
            (".b\u{a0};id", true),
            ("x,1\u{a0};id", true),
            ("(1\u{a0};id", true),
            ("{\"h\":\"1\u{a0};id\"}", true),
            ("=\u{e9}1\u{a0};id", true),
            ("a b1\u{a0};id", false),
            ("a=b=1\u{a0};id", true),
            // The command and its guard.
            ("=1\u{a0};identity", false),
            ("=1\u{a0};id=", false),
            ("=1\u{a0};id.", false),
            ("=1\u{a0};id-x", false),
            ("=1\u{a0};id|", false),
            ("=1\u{a0};id\u{e9}", false),
            ("=1\u{a0};id\u{a0}", true),
            ("=1\u{a0};id;", true),
            ("=1\u{a0};nc", true),
            ("=1\u{a0};ncat", true),
            ("=1\u{a0};python3", true),
            ("=1\u{a0};python4", false),
            ("=1\u{a0};ID", false),
            ("=1\u{a0};\u{a0}id", false),
            ("=1\u{a0};\nid", false),
            ("", false),
        ]);
        for separator in ["\u{a0};id", "\r|whoami", "\u{b}&& cat", "\u{3000}\t||\techo"] {
            table.extend(head_bound_rows(separator));
            table.extend(scan_limit_rows(separator));
        }
        assert_same(&new_rce_001_pad_g(), |v| shapes.padded_matches(v), &table);
    }

    /// [`is_invisible_non_blank`] as a regex class.
    const INVISIBLE_NON_BLANK: &str = concat!(
        r"[\x00-\x08\x0e-\x1f\x7f-\x84\x86-\x9f\u{ad}\u{34f}\u{61c}\u{115f}\u{1160}\u{17b4}\u{17b5}",
        r"\u{180b}-\u{180f}\u{200b}-\u{200f}\u{202a}-\u{202e}\u{2060}-\u{206f}\u{3164}\u{fe00}-\u{fe0f}",
        r"\u{feff}\u{ffa0}\u{fff0}-\u{fff8}\u{1bca0}-\u{1bca3}\u{1d173}-\u{1d17a}\u{e0000}-\u{e0fff}]",
    );

    /// Branch (g) as B57 gives it: the old regex, with an invisible non-blank
    /// allowed wherever its run takes a blank.
    fn new_rce_001_pad_g() -> String {
        let i = INVISIBLE_NON_BLANK;
        OLD_RCE_001_PAD_G.replace(
            r"[^\S\n]*[^\S \t\n][^\S\n]*",
            &format!(r"(?:[^\S\n]|{i})*(?:[^\S \t\n]|{i})(?:[^\S\n]|{i})*"),
        )
    }

    #[test]
    fn the_invisible_non_blank_class_is_the_function() {
        let class = Regex::new(&format!("^{INVISIBLE_NON_BLANK}$")).unwrap();
        for c in (0..=0x10_ffff_u32).filter_map(char::from_u32) {
            assert_eq!(
                class.is_match(c.encode_utf8(&mut [0; 4])),
                is_invisible_non_blank(c),
                "U+{:04X}",
                u32::from(c)
            );
            assert!(
                !(is_invisible_non_blank(c) && c.is_whitespace()),
                "U+{:04X}",
                u32::from(c)
            );
        }
    }

    /// B55b review P3-6: an invisible non-blank between a digit-only head
    /// and a separator, which the head does not end in, counts in the run.
    #[test]
    fn rce_001_padded_branch_takes_an_invisible_non_blank_in_its_run() {
        let shapes = SeparatorShape::build().unwrap();
        let new = new_rce_001_pad_g();
        assert_ne!(new, OLD_RCE_001_PAD_G, "the run is rewritten");
        let table = rows(&[
            ("x=1\u{200b}|id", true),
            ("x=1\u{1}|id", true),
            ("8080\u{feff}| id", true),
            ("8080\u{ad}|ls", true),
            ("=1\u{200d}\u{a0}\u{2060};id", true),
            ("=1 \u{200b}|id", true),
            ("=1\u{e0001}&&whoami", true),
            ("a/b\u{200b}|id", true),
            ("x\u{200b}|id", false),
            ("=1\u{200b}|ids", false),
            ("=1\u{200b} |id|", false),
            ("=1|\u{200b}id", false),
            ("=1\u{200b}\n|id", false),
            ("=1\u{85}|id", true),
            ("=1\u{1c}|id", true),
        ]);
        assert_same(&new, |v| shapes.padded_matches(v), &table);
    }

    /// Branch (g) with invisible non-blanks against its regex, on values
    /// assembled from heads, every class of blank and invisible non-blank,
    /// and separators.
    #[test]
    fn rce_001_padded_branch_matches_its_regex_with_invisible_non_blanks() {
        let new = Regex::new(&new_rce_001_pad_g()).unwrap();
        let shapes = SeparatorShape::build().unwrap();
        let pieces = [
            "=",
            "x",
            "1",
            "a/b",
            ".c",
            "\u{200b}",
            "\u{1}",
            "\u{ad}",
            "\u{feff}",
            "\u{e0001}",
            "\u{a0}",
            " ",
            "\t",
            "\n",
            "\r",
            "|",
            ";",
            "&",
            "||",
            "id",
            "ls",
            "whoami",
            "-",
        ];
        let mut state = 0x0B57_06F6_u64;
        let mut next = |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state % n as u64).unwrap()
        };
        let (heads, runs, separators, commands) = (
            ["", "=1", "x=1", "a/b", "8080", "=x", "1.c"],
            [
                "\u{200b}",
                "\u{1}",
                "\u{ad}",
                "\u{feff}",
                "\u{e0001}",
                "\u{a0}",
                " ",
                "\t",
                "\n",
            ],
            ["|", ";", "&&", "||", "`", "| ", ";\t"],
            ["id", "ls", "whoami", "ids", "id|", "id=", "id\u{200b}"],
        );
        let mut matches = 0;
        for round in 0..50_000 {
            let value: String = if round % 2 == 0 {
                let len = 1 + next(10);
                (0..len)
                    .filter_map(|_| pieces.get(next(pieces.len())).copied())
                    .collect()
            } else {
                let run: String = (0..=next(3))
                    .filter_map(|_| runs.get(next(runs.len())).copied())
                    .collect();
                [
                    heads.get(next(heads.len())).copied().unwrap_or_default(),
                    run.as_str(),
                    separators.get(next(separators.len())).copied().unwrap_or_default(),
                    commands.get(next(commands.len())).copied().unwrap_or_default(),
                ]
                .concat()
            };
            let want = new.is_match(&value);
            assert_eq!(shapes.padded_matches(&value), want, "branch (g) on {value:?}");
            matches += usize::from(want);
        }
        assert!(matches > 2_000, "too few matches: {matches}");
    }

    /// Branch (g) against the regex it replaces, with B57's invisible
    /// non-blanks in its run, on values assembled mostly from its edges: head
    /// chars and openers around the 64-char bounds, every class of blank,
    /// line feeds, and runs of separators.
    #[test]
    fn rce_001_padded_branch_matches_the_old_regex_on_generated_values() {
        let (a31, a32, wide) = ("a".repeat(31), "a".repeat(32), "\u{e9}".repeat(16));
        let mut pieces = vec![
            "1",
            "9",
            "a",
            "b",
            "\u{e9}",
            "\u{4e2d}",
            ".",
            "/",
            "-",
            "_",
            "=",
            ":",
            ",",
            "\"",
            "'",
            "(",
            "{",
            "[",
            "?",
            " ",
            "\t",
            "\n",
            "\r",
            "\u{b}",
            "\u{c}",
            "\u{85}",
            "\u{a0}",
            "\u{2028}",
            "\u{3000}",
            "\u{200b}",
            ";",
            "&",
            "|",
            "`",
            ";;",
            "&&",
            "||",
            ";&",
            "|;",
            "id",
            "cat",
            "whoami",
            "python3",
            "nc",
            "ncat",
            "echo",
            "base64",
            "x",
            "a.b",
            "1.2",
            "=1",
            "\u{a0};",
            "\r|",
            " ;",
            "; ",
            "=1\u{a0};",
            "1\r|",
            ".b\u{3000}&&",
            "a/b\u{b};",
            "=1\u{a0}",
            "9\u{2028} ;",
        ];
        pieces.extend([a31.as_str(), a32.as_str(), wide.as_str()]);
        let old = Regex::new(&new_rce_001_pad_g()).unwrap();
        let shapes = SeparatorShape::build().unwrap();
        let mut state = 0x0B53_A4A7_u64;
        let mut next = |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state % n as u64).unwrap()
        };
        let mut matches = 0;
        for _ in 0..50_000 {
            let len = 1 + next(16);
            let value: String = (0..len)
                .filter_map(|_| pieces.get(next(pieces.len())).copied())
                .collect();
            let want = old.is_match(&value);
            assert_eq!(shapes.padded_matches(&value), want, "branch (g) on {value:?}");
            matches += usize::from(want);
        }
        assert!(matches > 500, "too few matches: {matches}");
    }

    /// Both separator shapes against the regexes they replace, on values
    /// assembled from the chars and words the patterns turn on.
    #[test]
    fn separator_shapes_match_the_old_regexes_on_generated_values() {
        let (long_ascii, long_wide) = ("a".repeat(30), "\u{e9}".repeat(15));
        let mut pieces = vec![
            "1", "9", "a", "x", "\u{e9}", "\u{4e2d}", ".", "/", "-", "_", "+", "=", "?", ":", ",", "\"", "'", "[", "{",
            "(", "|", "||", ";", "&", "&&", "`", " ", "\t", "\r", "\n", "\r\n", "\u{b}", "\u{c}", "\u{a0}", "\u{3000}",
            "id", "cat", "whoami", "python3", "echo", "ls", "rm", "curl", "dd", "netcat", "/etc", " -n", " 5", "a.b",
            "1.2", "|id", "| cat", "1|", "\nid", ";\n",
        ];
        pieces.extend([long_ascii.as_str(), long_wide.as_str()]);
        let (old_pipe, old_line) = (
            Regex::new(OLD_RCE_001_PIPE).unwrap(),
            Regex::new(OLD_RCE_001_LINE).unwrap(),
        );
        let shapes = SeparatorShape::build().unwrap();
        let mut state = 0x0B53_A4A4_u64;
        let mut next = |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state % n as u64).unwrap()
        };
        let (mut pipes, mut lines) = (0, 0);
        for _ in 0..50_000 {
            let len = 1 + next(24);
            let value: String = (0..len)
                .filter_map(|_| pieces.get(next(pieces.len())).copied())
                .collect();
            let pipe = old_pipe.is_match(&value);
            let line = old_line.is_match(&value);
            assert_eq!(shapes.pipe_matches(&value), pipe, "pipe shape on {value:?}");
            assert_eq!(shapes.line_matches(&value), line, "line shape on {value:?}");
            pipes += usize::from(pipe);
            lines += usize::from(line);
        }
        assert!(
            pipes > 500 && lines > 500,
            "too few matches: {pipes} pipe, {lines} line"
        );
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

    /// RCE-001's token head as a pattern that ends the text.
    const TOKEN_HEAD_AT_END: &str = r#"(?:^[^\s|;&`]{1,64}|[=?:,"'\[{(][^\s|;&`=?:,"'\[{(]{0,64})\z"#;

    #[test]
    fn the_token_head_ends_where_its_pattern_does() {
        let at_end = |text: &str| token_head_ends_at(text, text.len());
        // At the start of the value: 1 to 64 run chars.
        assert!(at_end("a"));
        assert!(at_end(&"a".repeat(64)));
        assert!(!at_end(&"a".repeat(65)));
        // Behind an opener: 0 to 64 run chars.
        assert!(at_end("x y="));
        assert!(at_end(&format!("x y={}", "a".repeat(64))));
        assert!(!at_end(&format!("x y={}", "a".repeat(65))));
        // A blank or a separator in front of the run ends it.
        assert!(!at_end("x abc"));
        assert!(!at_end("x;abc"));
        assert!(!at_end("x\u{a0}abc"));
        // Chars are counted, not bytes, invisible ones included.
        assert!(at_end(&"\u{e9}".repeat(64)));
        assert!(!at_end(&"\u{e9}".repeat(65)));
        assert!(at_end(&"\u{200b}".repeat(64)));
        assert!(!at_end(&"\u{200b}".repeat(65)));
        // No head at the start of the value, nor inside a char.
        assert!(!token_head_ends_at("abc", 0));
        assert!(!token_head_ends_at("\u{e9}", 1));

        let re = Regex::new(TOKEN_HEAD_AT_END).unwrap();
        let run = "a".repeat(30);
        let pieces = [
            "a",
            "1",
            "=",
            "(",
            "\"",
            " ",
            ";",
            "|",
            "\u{a0}",
            "\u{200b}",
            "\u{e9}",
            run.as_str(),
        ];
        let mut state = 0x0B11_1D04_u64;
        let mut next = |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state % n as u64).unwrap()
        };
        for _ in 0..20_000 {
            let text: String = (0..next(8))
                .map(|_| pieces.get(next(pieces.len())).copied().unwrap())
                .collect();
            for (end, _) in text.char_indices().chain([(text.len(), ' ')]) {
                let head = text.get(..end).unwrap();
                assert_eq!(token_head_ends_at(&text, end), re.is_match(head), "{head:?}");
            }
        }
    }

    /// The names of RCE-001's branch (a), branches (b) and (c), and branch (d).
    const A_NAMES: &str = "whoami|uname|passthru|popen|mkfifo|chmod|nmap|ncat|wget|curl|bash|zsh";
    const B_NAMES: &str = "cat|ls|dir|sh|fish|nc|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64";
    const D_NAMES: &str =
        "rm|chmod|chown|mkfifo|dd|shred|nc|ncat|netcat|wget|curl|base64|bash|sh|zsh|python[23]?|perl|ruby|php|cat";
    /// The subshell's guard, as the design gives it.
    const SUBSHELL_GUARD: &str = r#"(?:$|[ \t<>$;&`"'\\\r\n]|\)[ \t)]*(?:$|[;&`"'\\\r\n<>]|[0-9]{1,2}[<>]))"#;

    /// Every name of `alternation`, its optional digit spelled out.
    fn names(alternation: &str) -> Vec<String> {
        alternation
            .split('|')
            .flat_map(|name| {
                name.strip_suffix("[23]?").map_or_else(
                    || vec![name.to_owned()],
                    |stem| vec![stem.to_owned(), format!("{stem}2"), format!("{stem}3")],
                )
            })
            .collect()
    }

    #[test]
    fn a_command_of_branch_a_alone_is_a_guarded_command_shape_4_does_not_match() {
        let shape = SeparatorShape::build().unwrap();
        let a_guarded = Regex::new(&format!(r"\A(?:{A_NAMES})(?:$|[^\w=.|-])")).unwrap();
        let a_subshell = Regex::new(&format!(r"\A(?:{A_NAMES}){SUBSHELL_GUARD}")).unwrap();
        let mut words: Vec<String> = [A_NAMES, B_NAMES, D_NAMES].into_iter().flat_map(names).collect();
        words.extend(["cats", "idx", "ncatx", "bashful"].map(str::to_owned));
        let mut followers: Vec<String> = (0_u8..=0x7f).map(|b| char::from(b).to_string()).collect();
        followers.extend([String::new(), "\u{e9}".to_owned()]);
        let closed: Vec<String> = followers.iter().map(|f| format!("){f}")).collect();
        followers.extend(closed);
        for word in &words {
            for follower in &followers {
                let rest = format!("{word}{follower}");
                let pipe = shape.pipe.is_match(&rest);
                assert_eq!(
                    shape.padded.is_match(&rest) && !pipe,
                    a_guarded.is_match(&rest),
                    "{rest:?}"
                );
                assert_eq!(
                    shape.subshell.is_match(&rest) && !pipe,
                    a_subshell.is_match(&rest),
                    "{rest:?}"
                );
            }
        }
    }

    #[test]
    fn the_subshell_guard_takes_a_command_line_and_refuses_code() {
        let shape = SeparatorShape::build().unwrap();
        let taken = [
            "",
            " .env",
            "\t-la",
            "<x",
            ">x",
            "$x .env",
            "${IFS}.env",
            ";x",
            "&",
            "`",
            "\"",
            "'",
            "\\\"",
            "\r",
            "\n",
            ")",
            ") ",
            "))",
            ")\t;",
            ")&",
            ")`",
            ")\"",
            ")'",
            ")\\",
            ")\r",
            ")\n",
            ")<x",
            ")>x",
            ")2>&1",
            ") 2>&1",
            ")12<x",
            ") ) >x",
            // A brace expansion glued to the name, then an argument (B114).
            "{,} .env",
            "{,}\t/etc/hostname",
            "{a,b} -e",
        ];
        let refused = [
            ",", ", v)|", ":", ": T)", "?", "?)", "(", "|", "=", "=1", ".x", "-x", "a", "_", "0", "+", "*", "/", "%",
            "!", "@", "#", "[", "]", "}", "~", "^", "\u{e9}", ")|", ")||x", ")=", ") =>", ")->", ").x", ")a", "){",
            ") #c", "):", "),", ")?", ")123>", ")2", ") x",
            // A brace expansion with no argument behind it, a composite
            // literal in code, and braces without a comma.
            "{,}", "{,})", "{,} )", "{1,2}).x", "{1, 2}", "{a: 1}", "{} .env", "{x} .env",
        ];
        for name in ["id", "curl"] {
            for follower in taken {
                assert!(
                    shape.subshell.is_match(&format!("{name}{follower}")),
                    "{name}{follower}"
                );
            }
            for follower in refused {
                assert!(
                    !shape.subshell.is_match(&format!("{name}{follower}")),
                    "{name}{follower}"
                );
            }
        }
    }
}
