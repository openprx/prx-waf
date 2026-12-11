//! ASCII class semantics for the converted CRS regexes (B62): `\b`, `\B`,
//! `\w`, `\W`, `\d`, `\D`, `\s` and `\S` as upstream's PCRE reads them
//! without `UCP`, applied once when a rule loads.
//!
//! The `regex` crate gives those escapes Unicode meaning: `\w` is every
//! Unicode letter, digit and connector, `\d` every decimal digit, `\s` every
//! Unicode space, and `\b` a boundary between Unicode word and non-word
//! characters. CRS writes its patterns for PCRE, where they are ASCII:
//! `[0-9A-Za-z_]`, `[0-9]`, `[\t\n\x0B\f\r ]` and the boundary between an ASCII
//! word character and anything else. The Unicode boundary also costs: the
//! lazy DFA cannot evaluate it on non-ASCII text, so a pattern holding `\b`
//! falls back to a slower engine for every value with a non-ASCII byte, and
//! Unicode prose costs the CRS many times what ASCII text does.
//!
//! [`rewrite`] parses a pattern into the `regex` crate's own syntax tree,
//! replaces each of those escapes by its ASCII equivalent, and prints the tree
//! back, so an escaped backslash (`\\b`), a Unicode class (`\p{L}`) and a
//! literal non-ASCII character are never touched. The YAML stays as
//! converted from upstream. The replacements, in a Unicode-mode context:
//!
//! | Escape | Outside a class | Inside a class |
//! |---|---|---|
//! | `\d`, `\D` | `[[:digit:]]`, `[[:^digit:]]` | `[:digit:]`, `[:^digit:]` |
//! | `\s`, `\S` | `[[:space:]]`, `[[:^space:]]` | `[:space:]`, `[:^space:]` |
//! | `\w`, `\W` | `[[:word:]]`, `[[:^word:]]` | `[:word:]`, `[:^word:]` |
//! | `\b`, `\B` | `(?-u:\b)`, `(?-u:\B)` | — |
//!
//! A negated class keeps matching a whole character, so `\W` still matches
//! `é` as one character, as PCRE does in UTF mode.
//!
//! **Case-insensitive contexts.** Case folding adds `ſ` (U+017F) and the
//! Kelvin sign (U+212A) to an ASCII class that holds `s` or `k`, which PCRE's
//! `\w` never matches. A replacement for `\w` or `\W` under `(?i)` is therefore
//! wrapped in `(?-i:...)`; for a bracketed class that is exact only when the
//! class's other members have no case variants, so a class that holds `\w` or
//! `\W` beside a letter under `(?i)` is refused rather than compiled with a
//! different meaning. `\d` and `\s` have no case variants and need no wrapper.
//!
//! **Already ASCII.** Inside `(?-u)` the escapes already have their ASCII
//! meaning and are left alone.
//!
//! **Fail closed.** A pattern that does not parse, a class that cannot be
//! rewritten exactly, or a printed pattern that still holds a Unicode word
//! boundary is an error; the caller refuses the rule instead of compiling the
//! pattern with Unicode classes.

use std::fmt;

use regex_syntax::ast::parse::ParserBuilder;
use regex_syntax::ast::print::Printer;
use regex_syntax::ast::{
    AssertionKind, Ast, ClassAscii, ClassAsciiKind, ClassBracketed, ClassPerlKind, ClassSet, ClassSetItem, Flag, Flags,
    FlagsItem, FlagsItemKind, Group, GroupKind, Span,
};

/// Why a pattern could not be given ASCII class semantics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum AsciiClassError {
    /// The pattern does not parse; `regex` would refuse it too.
    Parse(String),
    /// A bracketed class holds `\w` or `\W` beside members with case variants
    /// under `(?i)`, which no ASCII rewrite can express exactly.
    CaseFoldedWordClass,
    /// The rewritten pattern did not translate, or still evaluates a Unicode
    /// word boundary.
    Verify(String),
}

impl fmt::Display for AsciiClassError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(err) => f.write_str(err),
            Self::CaseFoldedWordClass => f.write_str(
                "a bracketed class holds \\w or \\W beside letters under (?i); ASCII class semantics cannot be \
                 kept exactly there",
            ),
            Self::Verify(err) => write!(f, "the pattern with ASCII classes does not verify: {err}"),
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Set by [`with_unicode_classes`]: [`rewrite`] leaves every pattern as
    /// written.
    static UNICODE_CLASSES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Run `f` with the rewrite off on this thread, so a test can load the CRS
/// as it compiled before B62 and compare verdicts.
#[cfg(test)]
pub(super) fn with_unicode_classes<T>(f: impl FnOnce() -> T) -> T {
    UNICODE_CLASSES.set(true);
    let out = f();
    UNICODE_CLASSES.set(false);
    out
}

/// The pattern with ASCII class semantics, or `None` when it holds no escape
/// that needs one (the pattern then compiles as written).
pub(super) fn rewrite(pattern: &str) -> Result<Option<String>, AsciiClassError> {
    #[cfg(test)]
    if UNICODE_CLASSES.get() {
        return Ok(None);
    }
    let mut ast = ParserBuilder::new()
        .build()
        .parse(pattern)
        .map_err(|e| AsciiClassError::Parse(e.to_string()))?;
    let mut rewriter = Rewriter { changed: 0 };
    rewriter.visit(
        &mut ast,
        &mut Mode {
            unicode: true,
            case_insensitive: false,
        },
    )?;
    if rewriter.changed == 0 {
        return Ok(None);
    }
    let mut out = String::with_capacity(pattern.len().saturating_add(rewriter.changed.saturating_mul(16)));
    Printer::new()
        .print(&ast, &mut out)
        .map_err(|e| AsciiClassError::Verify(e.to_string()))?;
    verify(&out)?;
    Ok(Some(out))
}

/// The printed pattern must translate, and must not evaluate a Unicode word
/// boundary anywhere: a construct the rewrite missed fails the rule here.
fn verify(pattern: &str) -> Result<(), AsciiClassError> {
    let hir = regex_syntax::ParserBuilder::new()
        .build()
        .parse(pattern)
        .map_err(|e| AsciiClassError::Verify(e.to_string()))?;
    if hir.properties().look_set().contains_word_unicode() {
        return Err(AsciiClassError::Verify("a Unicode word boundary remains".to_owned()));
    }
    Ok(())
}

/// The flags in force at a point of the pattern, tracked as the `regex`
/// translator tracks them: a group restores its caller's flags on exit, and
/// `(?i)` holds to the end of its group, later alternatives included.
#[derive(Debug, Clone, Copy)]
struct Mode {
    unicode: bool,
    case_insensitive: bool,
}

impl Mode {
    fn apply(&mut self, flags: &Flags) {
        if let Some(on) = flags.flag_state(Flag::Unicode) {
            self.unicode = on;
        }
        if let Some(on) = flags.flag_state(Flag::CaseInsensitive) {
            self.case_insensitive = on;
        }
    }
}

struct Rewriter {
    /// Escapes replaced so far.
    changed: usize,
}

impl Rewriter {
    fn visit(&mut self, ast: &mut Ast, mode: &mut Mode) -> Result<(), AsciiClassError> {
        let replacement = match ast {
            Ast::Flags(set) => {
                mode.apply(&set.flags);
                None
            }
            Ast::Group(group) => {
                let mut inner = *mode;
                if let Some(flags) = group.flags() {
                    inner.apply(flags);
                }
                self.visit(&mut group.ast, &mut inner)?;
                None
            }
            Ast::Concat(concat) => {
                for child in &mut concat.asts {
                    self.visit(child, mode)?;
                }
                None
            }
            Ast::Alternation(alternation) => {
                for child in &mut alternation.asts {
                    self.visit(child, mode)?;
                }
                None
            }
            Ast::Repetition(repetition) => {
                self.visit(&mut repetition.ast, mode)?;
                None
            }
            Ast::ClassPerl(perl) if mode.unicode => {
                Some(Replacement::Perl(perl.span, ascii_kind(&perl.kind), perl.negated))
            }
            Ast::Assertion(assertion) if mode.unicode && is_word_boundary(&assertion.kind) => {
                Some(Replacement::Boundary(assertion.span))
            }
            Ast::ClassBracketed(class) if mode.unicode => {
                let words = self.bracketed(class);
                (words > 0 && mode.case_insensitive)
                    .then(|| case_invariant_without_words(class).map(|()| Replacement::Fold(class.span)))
                    .transpose()?
            }
            _ => None,
        };
        if let Some(replacement) = replacement {
            replacement.apply(ast, *mode);
            self.changed = self.changed.saturating_add(1);
        }
        Ok(())
    }

    /// Replace the Perl classes of a bracketed class in place; the count of
    /// `\w` and `\W` among them.
    fn bracketed(&mut self, class: &mut ClassBracketed) -> usize {
        let mut words = 0;
        self.set(&mut class.kind, &mut words);
        words
    }

    fn set(&mut self, set: &mut ClassSet, words: &mut usize) {
        match set {
            ClassSet::Item(item) => self.item(item, words),
            ClassSet::BinaryOp(op) => {
                self.set(&mut op.lhs, words);
                self.set(&mut op.rhs, words);
            }
        }
    }

    fn item(&mut self, item: &mut ClassSetItem, words: &mut usize) {
        match item {
            ClassSetItem::Perl(perl) => {
                if perl.kind == ClassPerlKind::Word {
                    *words = words.saturating_add(1);
                }
                *item = ClassSetItem::Ascii(ClassAscii {
                    span: perl.span,
                    kind: ascii_kind(&perl.kind),
                    negated: perl.negated,
                });
                self.changed = self.changed.saturating_add(1);
            }
            ClassSetItem::Bracketed(nested) => self.set(&mut nested.kind, words),
            ClassSetItem::Union(union) => {
                for member in &mut union.items {
                    self.item(member, words);
                }
            }
            ClassSetItem::Empty(_)
            | ClassSetItem::Literal(_)
            | ClassSetItem::Range(_)
            | ClassSetItem::Ascii(_)
            | ClassSetItem::Unicode(_) => {}
        }
    }
}

/// What a node becomes.
enum Replacement {
    /// A Perl class outside brackets: its span, ASCII kind and negation.
    Perl(Span, ClassAsciiKind, bool),
    /// A word boundary, to run with Unicode off.
    Boundary(Span),
    /// A bracketed class holding `\w` or `\W`, to run with case folding off.
    Fold(Span),
}

impl Replacement {
    fn apply(self, ast: &mut Ast, mode: Mode) {
        match self {
            Self::Perl(span, kind, negated) => {
                let fold_off = mode.case_insensitive && kind == ClassAsciiKind::Word;
                let class = Ast::class_bracketed(ClassBracketed {
                    span,
                    negated: false,
                    kind: ClassSet::Item(ClassSetItem::Ascii(ClassAscii { span, kind, negated })),
                });
                *ast = if fold_off {
                    group(span, Flag::CaseInsensitive, class)
                } else {
                    class
                };
            }
            Self::Boundary(span) => {
                let boundary = std::mem::replace(ast, Ast::empty(span));
                *ast = group(span, Flag::Unicode, boundary);
            }
            Self::Fold(span) => {
                let class = std::mem::replace(ast, Ast::empty(span));
                *ast = group(span, Flag::CaseInsensitive, class);
            }
        }
    }
}

/// `(?-flag:inner)`.
fn group(span: Span, flag: Flag, inner: Ast) -> Ast {
    Ast::group(Group {
        span,
        kind: GroupKind::NonCapturing(Flags {
            span,
            items: vec![
                FlagsItem {
                    span,
                    kind: FlagsItemKind::Negation,
                },
                FlagsItem {
                    span,
                    kind: FlagsItemKind::Flag(flag),
                },
            ],
        }),
        ast: Box::new(inner),
    })
}

const fn ascii_kind(kind: &ClassPerlKind) -> ClassAsciiKind {
    match kind {
        ClassPerlKind::Digit => ClassAsciiKind::Digit,
        ClassPerlKind::Space => ClassAsciiKind::Space,
        ClassPerlKind::Word => ClassAsciiKind::Word,
    }
}

const fn is_word_boundary(kind: &AssertionKind) -> bool {
    match kind {
        AssertionKind::WordBoundary
        | AssertionKind::NotWordBoundary
        | AssertionKind::WordBoundaryStart
        | AssertionKind::WordBoundaryEnd
        | AssertionKind::WordBoundaryStartAngle
        | AssertionKind::WordBoundaryEndAngle
        | AssertionKind::WordBoundaryStartHalf
        | AssertionKind::WordBoundaryEndHalf => true,
        AssertionKind::StartLine | AssertionKind::EndLine | AssertionKind::StartText | AssertionKind::EndText => false,
    }
}

/// Turning case folding off for a class whose `\w` and `\W` became ASCII
/// classes is exact when its other members match the same characters with
/// and without folding. Set operations are refused outright: their operands
/// fold separately, which this check does not model.
fn case_invariant_without_words(class: &ClassBracketed) -> Result<(), AsciiClassError> {
    let mut rest = class.clone();
    rest.negated = false;
    let ClassSet::Item(item) = &mut rest.kind else {
        return Err(AsciiClassError::CaseFoldedWordClass);
    };
    if !drop_words(item) {
        return Err(AsciiClassError::CaseFoldedWordClass);
    }
    if is_empty(item) {
        return Ok(());
    }
    let mut printed = String::new();
    Printer::new()
        .print(&Ast::class_bracketed(rest), &mut printed)
        .map_err(|e| AsciiClassError::Verify(e.to_string()))?;
    let translate = |case_insensitive: bool| {
        regex_syntax::ParserBuilder::new()
            .case_insensitive(case_insensitive)
            .build()
            .parse(&printed)
            .map_err(|e| AsciiClassError::Verify(e.to_string()))
    };
    if translate(true)? == translate(false)? {
        Ok(())
    } else {
        Err(AsciiClassError::CaseFoldedWordClass)
    }
}

/// Remove the ASCII word classes this rewrite put into `item`; `false` when a
/// nested class or a set operation makes that unsafe to model.
fn drop_words(item: &mut ClassSetItem) -> bool {
    match item {
        ClassSetItem::Ascii(ascii) if ascii.kind == ClassAsciiKind::Word => {
            *item = ClassSetItem::Empty(ascii.span);
            true
        }
        ClassSetItem::Union(union) => union.items.iter_mut().all(drop_words),
        ClassSetItem::Bracketed(_) => false,
        ClassSetItem::Empty(_)
        | ClassSetItem::Literal(_)
        | ClassSetItem::Range(_)
        | ClassSetItem::Ascii(_)
        | ClassSetItem::Unicode(_)
        | ClassSetItem::Perl(_) => true,
    }
}

fn is_empty(item: &ClassSetItem) -> bool {
    match item {
        ClassSetItem::Empty(_) => true,
        ClassSetItem::Union(union) => union.items.iter().all(is_empty),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use regex::Regex;

    use super::{AsciiClassError, rewrite};

    /// The pattern as compiled: rewritten, or as written when nothing changed.
    fn compiled(pattern: &str) -> Regex {
        let rewritten = rewrite(pattern).expect("rewrites");
        Regex::new(rewritten.as_deref().unwrap_or(pattern)).expect("compiles")
    }

    fn printed(pattern: &str) -> Option<String> {
        rewrite(pattern).expect("rewrites")
    }

    #[test]
    fn each_escape_becomes_its_ascii_class() {
        assert_eq!(printed(r"\d\D").as_deref(), Some("[[:digit:]][[:^digit:]]"));
        assert_eq!(printed(r"\s\S").as_deref(), Some("[[:space:]][[:^space:]]"));
        assert_eq!(printed(r"\w\W").as_deref(), Some("[[:word:]][[:^word:]]"));
        assert_eq!(printed(r"\bx\B").as_deref(), Some(r"(?-u:\b)x(?-u:\B)"));
    }

    #[test]
    fn a_pattern_without_the_escapes_is_left_as_written() {
        for pattern in [
            r"select.+from",
            r"[^0-9A-Z_a-z]",
            r"\p{L}+",
            r"(?i)union",
            r"日本",
            r"a\.b",
            r"\x41",
        ] {
            assert_eq!(printed(pattern), None, "{pattern}");
        }
    }

    #[test]
    fn an_escaped_backslash_is_not_an_escape() {
        assert_eq!(printed(r"\\b\\w"), None);
        assert_eq!(printed(r"\\\b").as_deref(), Some(r"\\(?-u:\b)"));
        let re = compiled(r"a\\b");
        assert!(re.is_match(r"a\b"));
    }

    #[test]
    fn classes_inside_brackets_keep_their_neighbours() {
        assert_eq!(printed(r"[\w-]").as_deref(), Some("[[:word:]-]"));
        assert_eq!(printed(r"[^\s]").as_deref(), Some("[^[:space:]]"));
        assert_eq!(
            printed(r"[\s\x0b]").as_deref(),
            Some(r"[[:space:]\x0B]"),
            "the printer spells hex in capitals"
        );
        assert_eq!(printed(r"[^\w\s]").as_deref(), Some("[^[:word:][:space:]]"));
        assert_eq!(printed(r"[\da-f:]").as_deref(), Some("[[:digit:]a-f:]"));
        let re = compiled(r"^[\w-]+$");
        assert!(re.is_match("a-b_9"));
        assert!(!re.is_match("aé"));
        let re = compiled(r"^[^\s]+$");
        assert!(re.is_match("a\u{a0}b"), "a no-break space is not an ASCII space");
        assert!(!re.is_match("a b"));
    }

    #[test]
    fn unicode_classes_and_literals_keep_unicode_meaning() {
        let re = compiled(r"\p{L}\w");
        assert!(re.is_match("éa"));
        assert!(!re.is_match("éé"), "\\w is ASCII");
        let re = compiled(r"日\s本");
        assert!(re.is_match("日 本"));
        assert!(
            !re.is_match("日\u{3000}本"),
            "an ideographic space is not an ASCII space"
        );
        let re = compiled(r"[\p{Greek}\d]+");
        assert!(re.is_match("αβ12"));
        assert!(
            !compiled(r"^[\p{Greek}\d]+$").is_match("٣"),
            "Arabic-Indic digits are not ASCII digits"
        );
    }

    #[test]
    fn the_word_boundary_is_ascii() {
        let re = compiled(r"\bselect\b");
        assert!(re.is_match("日select日"), "CJK characters are not word characters");
        assert!(re.is_match("éselect"), "é is not a word character");
        assert!(!re.is_match("xselect"));
        let re = compiled(r"\Bselect");
        assert!(re.is_match("xselect"));
        assert!(!re.is_match("éselect"));
    }

    #[test]
    fn negated_classes_match_a_whole_character() {
        let re = compiled(r"^\W$");
        assert!(re.is_match("é"));
        assert!(re.is_match("日"));
        assert!(!re.is_match("a"));
        let re = compiled(r"^\D\S$");
        assert!(re.is_match("٣é"));
    }

    #[test]
    fn case_insensitive_word_classes_turn_folding_off() {
        assert_eq!(printed(r"(?i)\w").as_deref(), Some("(?i)(?-i:[[:word:]])"));
        assert_eq!(printed(r"(?i)\W").as_deref(), Some("(?i)(?-i:[[:^word:]])"));
        assert_eq!(printed(r"(?i)\d\s").as_deref(), Some("(?i)[[:digit:]][[:space:]]"));
        assert_eq!(printed(r"(?i)[\w+-]").as_deref(), Some("(?i)(?-i:[[:word:]+-])"));
        let re = compiled(r"(?i)^[\w+-]$");
        assert!(re.is_match("K"));
        assert!(!re.is_match("\u{212a}"), "the Kelvin sign is no ASCII word character");
        assert!(!re.is_match("\u{17f}"), "nor is the long s");
        let re = compiled(r"(?i)^\W$");
        assert!(re.is_match("\u{212a}"));
        assert!(!re.is_match("k"));
        let re = compiled(r"(?i)^[\W\d]$");
        assert!(re.is_match("\u{17f}"));
        assert!(re.is_match("7"));
        assert!(!re.is_match("s"));
    }

    #[test]
    fn a_case_insensitive_word_class_beside_letters_is_refused() {
        assert_eq!(rewrite(r"(?i)[\wé]"), Err(AsciiClassError::CaseFoldedWordClass));
        assert_eq!(rewrite(r"(?i)[^\w.a-f]"), Err(AsciiClassError::CaseFoldedWordClass));
        assert_eq!(rewrite(r"(?i)[\w&&a]"), Err(AsciiClassError::CaseFoldedWordClass));
        assert!(rewrite(r"[\wé]").is_ok(), "without (?i) it is exact");
        assert!(rewrite(r"(?i)[\sé]").is_ok(), "\\s has no case variants");
    }

    #[test]
    fn flags_are_scoped_like_the_translator_scopes_them() {
        assert_eq!(printed(r"(?i:a)\w").as_deref(), Some("(?i:a)[[:word:]]"));
        assert_eq!(printed(r"a(?i)b|\w").as_deref(), Some("a(?i)b|(?-i:[[:word:]])"));
        assert_eq!(printed(r"(a(?i)b)\w").as_deref(), Some("(a(?i)b)[[:word:]]"));
        assert_eq!(printed(r"(?i)(?-i:\w)").as_deref(), Some("(?i)(?-i:[[:word:]])"));
    }

    #[test]
    fn a_non_unicode_group_is_already_ascii() {
        assert_eq!(printed(r"(?-u:\w\b)"), None);
        assert_eq!(printed(r"(?-u:\w)\w").as_deref(), Some(r"(?-u:\w)[[:word:]]"));
        let re = compiled(r"(?-u:\w)\b");
        assert!(re.is_match("a日"));
    }

    #[test]
    fn captures_keep_their_numbers() {
        let pattern = r"(\w+)\s*=\s*(?P<v>\d+)\b";
        let original = Regex::new(pattern).expect("compiles");
        let ascii = compiled(pattern);
        assert_eq!(original.captures_len(), ascii.captures_len());
        let caps = ascii.captures("key = 42").expect("matches");
        assert_eq!(caps.get(1).map(|m| m.as_str()), Some("key"));
        assert_eq!(caps.name("v").map(|m| m.as_str()), Some("42"));
    }

    #[test]
    fn an_unparsable_pattern_is_an_error() {
        assert!(matches!(rewrite(r"(\w"), Err(AsciiClassError::Parse(_))));
        assert!(matches!(rewrite(r"[\w"), Err(AsciiClassError::Parse(_))));
    }

    /// On ASCII text the escapes mean the same in both semantics, so the
    /// rewritten pattern must agree with the original everywhere there.
    #[test]
    fn ascii_text_sees_no_difference() {
        let patterns = [
            r"(?i)\b(?:select|union)\b\s+\w+",
            r"[\s\x0b]*\d{2,}\W",
            r"(?i)[\w+-]+@\S+",
            r"\Bfoo\b",
            r"^[^\w\s]+$",
        ];
        let haystacks = [
            "select x",
            "union  all1",
            "a-b+c@d",
            "xfoo bar",
            "foo",
            "!!",
            "12 ",
            "1234;",
            "SELECT\tz",
        ];
        for pattern in patterns {
            let original = Regex::new(pattern).expect("compiles");
            let ascii = compiled(pattern);
            for haystack in haystacks {
                assert_eq!(
                    original.find(haystack).map(|m| m.range()),
                    ascii.find(haystack).map(|m| m.range()),
                    "{pattern} on {haystack:?}"
                );
            }
        }
    }
}
