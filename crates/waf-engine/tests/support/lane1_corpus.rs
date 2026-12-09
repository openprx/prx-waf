//! Inputs shared by the Lane 1 DFA stability test (`lane1_dfa_stability.rs`)
//! and the Lane 1 exactness test (`lane1_exact_parity.rs`).
//!
//! Everything is generated from fixed seeds, so a failure reproduces. No attack
//! payload is written out here: the generators assemble the patterns' own
//! keywords and literals (read from the pattern strings), punctuation,
//! non-ASCII letters and inert values (`id`, `whoami`, addresses in
//! 192.0.2.0/24, `example.invalid`), and the committed rows of
//! `tests/fixtures/lane1/` are read with `include_str!`.

// Each test crate that includes this module uses only part of it.
#![allow(dead_code)]

use std::collections::BTreeSet;

/// Deterministic `SplitMix64`; enough randomness for input generation, and the
/// same sequence on every platform and toolchain.
pub struct Rng(u64);

impl Rng {
    pub const fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub const fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in `0..n` (`0` when `n` is `0`).
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            return 0;
        }
        usize::try_from(self.next_u64() % (n as u64)).unwrap_or(0)
    }

    /// Uniform in `lo..=hi`.
    pub fn range(&mut self, lo: usize, hi: usize) -> usize {
        lo + self.below(hi.saturating_sub(lo) + 1)
    }

    /// True with probability `1 / n`.
    pub fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> Option<&'a T> {
        items.get(self.below(items.len()))
    }

    pub fn pick_str<'a>(&mut self, items: &[&'a str]) -> &'a str {
        self.pick(items).copied().unwrap_or("")
    }
}

/// Non-ASCII characters that are word characters (Unicode `\w`), among them
/// the two that `(?i)` folds onto ASCII letters: KELVIN SIGN (k) and LONG S (s).
pub const NON_ASCII_WORD: &[&str] = &[
    "\u{e9}", "\u{f1}", "\u{4e2d}", "\u{17f}", "\u{212a}", "\u{2126}", "\u{3a9}", "\u{663}", "\u{301}", "\u{200d}",
];

/// Non-ASCII characters that are not word characters.
pub const NON_ASCII_OTHER: &[&str] = &["\u{a0}", "\u{3000}", "\u{2014}", "\u{ab}", "\u{1f600}"];

/// Structural pieces of the Lane 1 shapes: comment and substitution
/// delimiters, markup openers, separators and line breaks.
const STRUCTURE: &[&str] = &[
    "/*", "*/", "/**/", "$(", ")", "(", "<svg", "<math", "<svg ", "<SVG/", "on", "onx=", "onload=", "|", "||", "&&",
    ";", "\r", "\n", "\r\n", "\n\n", "\u{b}", "\u{c}", "'", "\"", "\\\"", "`", "``", "..;", "../", "..\\", "$@", "$1",
    "$0", "${}", "$()", "$'", "=", "==", "<", ">", "<a ", "x=", "%2e%2e", "%00",
];

/// Inert values an injection would be appended to, and inert command words.
const INERT: &[&str] = &[
    "id",
    "whoami",
    "uname",
    "192.0.2.1",
    "192.0.2.17:8080",
    "example.invalid",
    "a.b1",
    "x/y",
    "1",
    "42",
    "a",
    "x",
    "Widget",
    "\u{e9}t\u{e9}",
    "\u{4e2d}\u{6587}",
];

/// Characters for the bounded runs and gaps (`{0,64}`, `{0,200}`, `{0,300}`):
/// one-, two-, three- and four-byte characters, so a bound is exercised in
/// characters rather than bytes.
const FILL_ANY: &[&str] = &[
    "a",
    "b",
    "1",
    " ",
    ".",
    "/",
    "=",
    ":",
    ",",
    "-",
    "\u{e9}",
    "\u{4e2d}",
    "\u{1f600}",
    "\n",
    "*",
    "<",
    "'",
    "\u{a0}",
];

/// Characters of a value head (no blank, no separator), openers included.
const FILL_HEAD: &[&str] = &[
    "a",
    "z",
    "0",
    "7",
    ".",
    "/",
    "_",
    "-",
    "=",
    ":",
    ",",
    "\u{e9}",
    "\u{4e2d}",
    "\u{1f600}",
];

/// The bounds of the patterns' runs and gaps, each with its neighbours.
const BOUNDS: &[usize] = &[
    0, 1, 2, 3, 4, 39, 40, 41, 62, 63, 64, 65, 66, 128, 199, 200, 201, 299, 300, 301,
];

/// The keywords and literals of `patterns`: every run of literal characters
/// (escaped punctuation included) of two or more characters, and the letter
/// runs inside them. Character classes, repetitions and escapes such as `\s`
/// end a run.
pub fn literal_tokens<'a>(patterns: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut tokens = BTreeSet::new();
    for pattern in patterns {
        for run in literal_runs(pattern) {
            for word in run.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                if word.chars().count() >= 2 {
                    tokens.insert(word.to_string());
                }
            }
            tokens.insert(run);
        }
    }
    tokens.into_iter().collect()
}

fn literal_runs(pattern: &str) -> Vec<String> {
    let mut runs = Vec::new();
    let mut run = String::new();
    let mut chars = pattern.chars().peekable();
    let end_run = |run: &mut String, runs: &mut Vec<String>| {
        if run.chars().count() >= 2 {
            runs.push(std::mem::take(run));
        } else {
            run.clear();
        }
    };
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some(e) if e.is_ascii_punctuation() => run.push(e),
                Some('x') => {
                    end_run(&mut run, &mut runs);
                    if chars.peek() == Some(&'{') {
                        for e in chars.by_ref() {
                            if e == '}' {
                                break;
                            }
                        }
                    } else {
                        chars.next();
                        chars.next();
                    }
                }
                _ => end_run(&mut run, &mut runs),
            },
            '[' => {
                end_run(&mut run, &mut runs);
                // Skip the class: a leading `^` or `]` is literal, `\` escapes.
                let mut first = true;
                while let Some(e) = chars.next() {
                    match e {
                        '\\' => {
                            chars.next();
                        }
                        ']' if !first => break,
                        _ => {}
                    }
                    first = e == '^' && first;
                }
            }
            '(' => {
                end_run(&mut run, &mut runs);
                if chars.peek() == Some(&'?') {
                    for e in chars.by_ref() {
                        if e == ':' || e == ')' {
                            break;
                        }
                    }
                }
            }
            '{' => {
                end_run(&mut run, &mut runs);
                for e in chars.by_ref() {
                    if e == '}' {
                        break;
                    }
                }
            }
            ')' | '|' | '*' | '+' | '?' | '.' | '^' | '$' => end_run(&mut run, &mut runs),
            _ => run.push(c),
        }
    }
    end_run(&mut run, &mut runs);
    runs
}

/// A token with its case varied the way `(?i)` patterns see it: upper case,
/// a capital, or `k` and `s` replaced by KELVIN SIGN and LONG S.
fn vary_case(rng: &mut Rng, token: &str) -> String {
    match rng.below(16) {
        0..=2 => token.to_uppercase(),
        3 => {
            let mut chars = token.chars();
            chars
                .next()
                .map(|c| c.to_uppercase().chain(chars).collect())
                .unwrap_or_default()
        }
        4 => token
            .chars()
            .map(|c| match c {
                'k' | 'K' => '\u{212a}',
                's' | 'S' => '\u{17f}',
                other => other,
            })
            .collect(),
        _ => token.to_string(),
    }
}

/// `count` characters drawn from `alphabet`.
fn fill(rng: &mut Rng, alphabet: &[&str], count: usize) -> String {
    (0..count).map(|_| rng.pick_str(alphabet)).collect()
}

/// `count` printable ASCII bytes drawn from `alphabet`.
fn ascii_fill(rng: &mut Rng, alphabet: &[u8], count: usize) -> String {
    (0..count)
        .filter_map(|_| rng.pick(alphabet).copied())
        .map(char::from)
        .collect()
}

/// The exactness test's input generator: strings of 1 to 320 characters built
/// from the patterns' literals, punctuation, non-ASCII word and non-word
/// characters, the shapes' structural pieces and runs sized to every bound.
/// Shaped by patterns (`shaped_by`), it also writes strings each pattern
/// nearly or fully matches, so that every rule is reached and every bound and
/// boundary is tried from both sides.
pub struct Generator {
    rng: Rng,
    literals: Vec<String>,
    shapes: Vec<Node>,
}

impl Generator {
    pub const fn new(seed: u64, literals: Vec<String>) -> Self {
        Self {
            rng: Rng::new(seed),
            literals,
            shapes: Vec::new(),
        }
    }

    /// The same generator, also sampling the shapes of `patterns`.
    pub fn shaped_by<'a>(mut self, patterns: impl IntoIterator<Item = &'a str>) -> Self {
        self.shapes = patterns.into_iter().map(parse_shape).collect();
        self
    }

    fn token(&mut self) -> String {
        let rng = &mut self.rng;
        match rng.below(100) {
            0..=33 => {
                let literal = rng.pick(&self.literals).map_or("", String::as_str);
                vary_case(rng, literal)
            }
            34..=51 => ascii_fill(rng, b"!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~", 1),
            52..=59 => rng.pick_str(&[" ", " ", "  ", "\t", " \t"]).to_string(),
            60..=66 => rng.pick_str(NON_ASCII_WORD).to_string(),
            67..=69 => rng.pick_str(NON_ASCII_OTHER).to_string(),
            70..=84 => rng.pick_str(STRUCTURE).to_string(),
            85..=89 => {
                let count = rng.pick(BOUNDS).copied().unwrap_or(0);
                fill(rng, FILL_ANY, count)
            }
            90..=94 => {
                let count = rng.pick(BOUNDS).copied().unwrap_or(0).min(70);
                fill(rng, FILL_HEAD, count)
            }
            _ => rng.pick_str(INERT).to_string(),
        }
    }

    /// One input of 1 to 320 characters.
    pub fn next_input(&mut self) -> String {
        if !self.shapes.is_empty() && self.rng.below(5) < 2 {
            return self.shaped_input();
        }
        let target = self.rng.range(1, 320);
        let mut out = String::new();
        while out.chars().count() < target {
            let token = self.token();
            out.push_str(&token);
        }
        out.chars().take(target).collect()
    }

    /// A sample of one pattern (sometimes two), between a few tokens, its case
    /// sometimes varied and one character sometimes changed.
    fn shaped_input(&mut self) -> String {
        let mut out = String::new();
        for _ in 0..self.rng.below(3) {
            out.push_str(&self.token());
        }
        for _ in 0..if self.rng.one_in(4) { 2 } else { 1 } {
            let mut sample = String::new();
            if let Some(shape) = self.shapes.get(self.rng.below(self.shapes.len())) {
                sample_node(&mut self.rng, shape, &mut sample);
            }
            if self.rng.one_in(4) {
                sample = vary_case(&mut self.rng, &sample);
            }
            out.push_str(&sample);
        }
        for _ in 0..self.rng.below(3) {
            out.push_str(&self.token());
        }
        if self.rng.one_in(3) {
            out = mutate(&mut self.rng, &out);
        }
        let out: String = out.chars().take(320).collect();
        if out.is_empty() { self.token() } else { out }
    }
}

/// `text` with one character deleted, replaced or inserted.
fn mutate(rng: &mut Rng, text: &str) -> String {
    let mut chars: Vec<char> = text.chars().collect();
    let at = rng.below(chars.len() + 1);
    let other = sample_char(rng, |_| true).unwrap_or(' ');
    match rng.below(3) {
        0 if at < chars.len() => {
            chars.remove(at);
        }
        1 if at < chars.len() => {
            if let Some(c) = chars.get_mut(at) {
                *c = other;
            }
        }
        _ => chars.insert(at, other),
    }
    chars.into_iter().collect()
}

/// A pattern as the sampler reads it: the subset of the `regex` syntax the
/// Lane 1 patterns use. The sampler only steers the generator towards the
/// patterns; a pattern it reads loosely costs coverage, which the exactness
/// test checks, never a false result.
pub enum Node {
    /// A literal character.
    Char(char),
    /// A bracket or Perl class: its items, and whether it is negated.
    Class(Vec<ClassItem>, bool),
    /// `.`: any character but a line feed.
    Any,
    /// An assertion or a flag group: nothing to write.
    Empty,
    /// Alternatives, each a sequence.
    Group(Vec<Vec<Self>>),
    /// A repetition and its bounds.
    Repeat(Box<Self>, usize, Option<usize>),
}

/// One item of a class.
#[derive(Clone, Copy)]
pub enum ClassItem {
    Range(char, char),
    /// `\s`, or `\S` when negated.
    Space(bool),
    /// `\w`, or `\W` when negated.
    Word(bool),
    /// `\d`, or `\D` when negated.
    Digit(bool),
}

impl ClassItem {
    fn contains(self, c: char) -> bool {
        match self {
            Self::Range(lo, hi) => lo <= c && c <= hi,
            Self::Space(negated) => c.is_whitespace() != negated,
            Self::Word(negated) => {
                (c.is_alphanumeric() || c == '_' || NON_ASCII_WORD.iter().any(|w| w.starts_with(c))) != negated
            }
            Self::Digit(negated) => c.is_numeric() != negated,
        }
    }
}

/// What a backslash escape stands for.
enum Escaped {
    Char(char),
    Item(ClassItem),
    Empty,
}

/// Read `pattern` into a sampler tree; whatever it cannot read is skipped.
fn parse_shape(pattern: &str) -> Node {
    let mut parser = Parser {
        chars: pattern.chars().collect(),
        at: 0,
    };
    let mut alternatives = parser.alternation();
    // A stray `)` ends a sequence early; read on past it.
    while parser.at < parser.chars.len() {
        parser.at += 1;
        alternatives.extend(parser.alternation());
    }
    Node::Group(alternatives)
}

struct Parser {
    chars: Vec<char>,
    at: usize,
}

impl Parser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.at).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek();
        if c.is_some() {
            self.at += 1;
        }
        c
    }

    fn eat(&mut self, c: char) -> bool {
        let found = self.peek() == Some(c);
        if found {
            self.at += 1;
        }
        found
    }

    fn alternation(&mut self) -> Vec<Vec<Node>> {
        let mut alternatives = vec![self.sequence()];
        while self.eat('|') {
            alternatives.push(self.sequence());
        }
        alternatives
    }

    fn sequence(&mut self) -> Vec<Node> {
        let mut sequence = Vec::new();
        while let Some(c) = self.peek() {
            if c == '|' || c == ')' {
                break;
            }
            let atom = self.atom();
            sequence.push(self.quantified(atom));
        }
        sequence
    }

    fn atom(&mut self) -> Node {
        match self.bump() {
            Some('(') => {
                if self.eat('?') {
                    loop {
                        match self.bump() {
                            Some(':') => break,
                            Some(')') | None => return Node::Empty,
                            Some(_) => {}
                        }
                    }
                }
                let alternatives = self.alternation();
                self.eat(')');
                Node::Group(alternatives)
            }
            Some('[') => self.class(),
            Some('\\') => match self.escape() {
                Escaped::Char(c) => Node::Char(c),
                Escaped::Item(item) => Node::Class(vec![item], false),
                Escaped::Empty => Node::Empty,
            },
            Some('.') => Node::Any,
            Some('^' | '$') | None => Node::Empty,
            Some(c) => Node::Char(c),
        }
    }

    fn quantified(&mut self, atom: Node) -> Node {
        let (min, max) = match self.peek() {
            Some('*') => (0, None),
            Some('+') => (1, None),
            Some('?') => (0, Some(1)),
            Some('{') => match self.bounds() {
                Some(bounds) => bounds,
                None => return atom,
            },
            _ => return atom,
        };
        if self.peek() != Some('{') {
            self.at += 1;
        }
        self.eat('?');
        Node::Repeat(Box::new(atom), min, max)
    }

    /// `{m}`, `{m,}` or `{m,n}` at the cursor, consumed but for the `{`.
    fn bounds(&mut self) -> Option<(usize, Option<usize>)> {
        let close = self.chars.get(self.at..)?.iter().position(|&c| c == '}')?;
        let inner: String = self.chars.get(self.at + 1..self.at + close)?.iter().collect();
        let (min, max) = match inner.split_once(',') {
            Some((min, "")) => (min.parse().ok()?, None),
            Some((min, max)) => (min.parse().ok()?, Some(max.parse().ok()?)),
            None => {
                let n = inner.parse().ok()?;
                (n, Some(n))
            }
        };
        // Leave the cursor on the `}` so `quantified` steps over it.
        self.at += close;
        Some((min, max))
    }

    fn class(&mut self) -> Node {
        let negated = self.eat('^');
        let mut items = Vec::new();
        let mut first = true;
        while let Some(c) = self.bump() {
            let lo = match c {
                ']' if !first => break,
                '\\' => match self.escape() {
                    Escaped::Char(c) => c,
                    Escaped::Item(item) => {
                        items.push(item);
                        first = false;
                        continue;
                    }
                    Escaped::Empty => continue,
                },
                c => c,
            };
            first = false;
            let range = self.peek() == Some('-') && self.chars.get(self.at + 1).is_some_and(|&n| n != ']');
            if range {
                self.at += 1;
                let hi = match self.bump() {
                    Some('\\') => match self.escape() {
                        Escaped::Char(c) => c,
                        _ => lo,
                    },
                    Some(hi) => hi,
                    None => lo,
                };
                items.push(ClassItem::Range(lo, hi));
            } else {
                items.push(ClassItem::Range(lo, lo));
            }
        }
        Node::Class(items, negated)
    }

    fn escape(&mut self) -> Escaped {
        match self.bump() {
            Some('s') => Escaped::Item(ClassItem::Space(false)),
            Some('S') => Escaped::Item(ClassItem::Space(true)),
            Some('w') => Escaped::Item(ClassItem::Word(false)),
            Some('W') => Escaped::Item(ClassItem::Word(true)),
            Some('d') => Escaped::Item(ClassItem::Digit(false)),
            Some('D') => Escaped::Item(ClassItem::Digit(true)),
            Some('b' | 'B' | 'A' | 'z') | None => Escaped::Empty,
            Some('n') => Escaped::Char('\n'),
            Some('r') => Escaped::Char('\r'),
            Some('t') => Escaped::Char('\t'),
            Some('x') => {
                let digits: String = if self.eat('{') {
                    let mut digits = String::new();
                    while let Some(c) = self.bump() {
                        if c == '}' {
                            break;
                        }
                        digits.push(c);
                    }
                    digits
                } else {
                    [self.bump(), self.bump()].into_iter().flatten().collect()
                };
                u32::from_str_radix(&digits, 16)
                    .ok()
                    .and_then(char::from_u32)
                    .map_or(Escaped::Empty, Escaped::Char)
            }
            Some(c) => Escaped::Char(c),
        }
    }
}

/// The characters a class or `.` is sampled from: printable ASCII, the
/// blanks and line breaks, and the non-ASCII word and non-word characters.
fn sample_char(rng: &mut Rng, accept: impl Fn(char) -> bool) -> Option<char> {
    const BLANKS: &[char] = &['\t', '\n', '\r', '\u{b}', '\u{c}'];
    for _ in 0..64 {
        let c = match rng.below(10) {
            0..=6 => char::from_u32(u32::try_from(rng.range(0x20, 0x7e)).unwrap_or(0x20)),
            7 => rng.pick(BLANKS).copied(),
            8 => rng.pick_str(NON_ASCII_WORD).chars().next(),
            _ => rng.pick_str(NON_ASCII_OTHER).chars().next(),
        };
        if let Some(c) = c.filter(|&c| accept(c)) {
            return Some(c);
        }
    }
    None
}

/// How many times a repetition runs: often at or one past a bound.
fn repeat_count(rng: &mut Rng, min: usize, max: Option<usize>) -> usize {
    let max = max.unwrap_or(min + 4);
    match rng.below(8) {
        0 => min,
        1 => max,
        2 => max + 1,
        3 => min.saturating_sub(1),
        _ => rng.range(min, max.min(min + 6)),
    }
}

/// Write a string shaped by `node`.
fn sample_node(rng: &mut Rng, node: &Node, out: &mut String) {
    if out.len() > 4096 {
        return;
    }
    match node {
        Node::Char(c) => out.push(*c),
        Node::Class(items, negated) => {
            let c = if *negated {
                sample_char(rng, |c| !items.iter().any(|item| item.contains(c)))
            } else {
                match rng.pick(items).copied() {
                    Some(ClassItem::Range(lo, hi)) => {
                        let (lo, hi) = (lo as usize, hi as usize);
                        u32::try_from(rng.range(lo, hi.max(lo))).ok().and_then(char::from_u32)
                    }
                    Some(item) => sample_char(rng, |c| item.contains(c)),
                    None => None,
                }
            };
            out.extend(c);
        }
        Node::Any => out.extend(sample_char(rng, |c| c != '\n')),
        Node::Empty => {}
        Node::Group(alternatives) => {
            if let Some(sequence) = rng.pick(alternatives) {
                for node in sequence {
                    sample_node(rng, node, out);
                }
            }
        }
        Node::Repeat(inner, min, max) => {
            for _ in 0..repeat_count(rng, *min, *max) {
                sample_node(rng, inner, out);
            }
        }
    }
}

/// `unit` called until the text holds `bytes` bytes, cut back to the last
/// character boundary at or below `bytes`.
fn fill_to(bytes: usize, mut unit: impl FnMut(&mut String)) -> String {
    let mut out = String::with_capacity(bytes + 64);
    while out.len() < bytes {
        let before = out.len();
        unit(&mut out);
        if out.len() == before {
            out.push(' ');
        }
    }
    while out.len() > bytes {
        out.pop();
    }
    out
}

fn repeat_to(unit: &str, bytes: usize) -> String {
    fill_to(bytes, |out| out.push_str(unit))
}

/// `head`, then as many whole copies of `unit` as fit in `bytes`.
fn whole_units(head: &str, unit: &str, bytes: usize) -> String {
    let mut out = String::from(head);
    while out.len() + unit.len() <= bytes {
        out.push_str(unit);
    }
    out
}

fn random_ascii(rng: &mut Rng, alphabet: &[u8], bytes: usize) -> String {
    fill_to(bytes, |out| out.push_str(&ascii_fill(rng, alphabet, 64)))
}

/// One input of a corpus: its name and text.
pub type CorpusInput = (String, String);

/// The DFA stability corpus: about a hundred and twenty inputs of up to 64 KiB,
/// from fixed seeds. `literals` are the token grammars' keywords per detector, in the
/// order SQL injection, XSS, command injection, traversal.
pub fn dfa_corpus(literals: &[Vec<String>; 4]) -> Vec<CorpusInput> {
    const N: usize = 64 * 1024;
    let mut rng = Rng::new(0x0B53_A001);
    let mut corpus: Vec<CorpusInput> = Vec::new();
    let mut add = |name: &str, text: String| corpus.push((name.to_string(), text));

    // Token grammars: generator output concatenated, with non-ASCII tokens.
    let [sql, xss, rce, trav] = literals;
    let mixed: Vec<String> = literals.iter().flatten().cloned().collect();
    for (name, seed, tokens) in [
        ("tok-sql", 1, sql),
        ("tok-xss", 2, xss),
        ("tok-rce", 3, rce),
        ("tok-trav", 4, trav),
        ("tok-mixed", 5, &mixed),
    ] {
        let mut generator = Generator::new(seed, tokens.clone());
        add(name, fill_to(N, |out| out.push_str(&generator.next_input())));
    }

    // Targeted grammars, one per gap or run the rewrite touches.
    add(
        "t-dollar-paren",
        fill_to(N, |out| {
            out.push_str("$(");
            let gap = rng.range(0, 210);
            out.push_str(&fill(&mut rng, FILL_ANY, gap));
            if !rng.one_in(3) {
                out.push(')');
            }
            out.push_str(rng.pick_str(&[".", "(", " ", "", "$("]));
        }),
    );
    add(
        "t-nc",
        fill_to(N, |out| {
            out.push_str(rng.pick_str(&["nc", "ncat", "NC", "nc\u{e9}"]));
            out.push_str(&" ".repeat(rng.range(1, 3)));
            for _ in 0..rng.range(0, 5) {
                let len = rng.range(1, 45);
                out.push_str(&fill(&mut rng, FILL_HEAD, len));
                out.push(' ');
            }
            out.push_str(rng.pick_str(&["-e", "-l", "-x", "-\u{e9}", ""]));
            out.push_str(rng.pick_str(&[" ", ";", "", "\n"]));
        }),
    );
    add(
        "t-comment",
        fill_to(N, |out| {
            let piece = match rng.below(8) {
                0 => "/*".to_string(),
                1 => "*/".to_string(),
                2 => {
                    let len = rng.range(0, 70);
                    fill(&mut rng, FILL_ANY, len)
                }
                _ => {
                    let literal = rng.pick(sql).map_or("", String::as_str);
                    vary_case(&mut rng, literal)
                }
            };
            out.push_str(&piece);
            out.push_str(rng.pick_str(&["", " ", "", "\u{e9}"]));
        }),
    );
    add(
        "t-svg",
        fill_to(N, |out| {
            out.push_str(rng.pick_str(&["<svg", "<math", "<SVG", "< svg", "<svg\u{e9}", "<\u{17f}vg"]));
            let gap = rng.range(0, 310);
            out.push_str(&fill(&mut rng, FILL_ANY, gap));
            let closer = match rng.below(6) {
                0 => {
                    let len = rng.range(1, 22);
                    format!("on{}=", ascii_fill(&mut rng, b"abcdefghij", len))
                }
                1 => "<script".to_string(),
                2 => "xlink:hre".to_string(),
                3 => "<use\u{e9}".to_string(),
                4 => "\u{e9}onload=".to_string(),
                _ => String::new(),
            };
            out.push_str(&closer);
        }),
    );
    add(
        "t-dot-pipe",
        fill_to(N, |out| {
            out.push_str(rng.pick_str(&["=", ":", "(", "\"", ","]));
            let len = rng.range(0, 70);
            out.push_str(&fill(&mut rng, FILL_HEAD, len));
            out.push_str(rng.pick_str(&["|", "||", "|", " |"]));
            out.push_str(rng.pick_str(&["", " ", "  "]));
            out.push_str(rng.pick_str(&["id", "cat", "ls", "echo", "name", "x"]));
            out.push_str(rng.pick_str(&["", " ", " -a", " /", "|", "=", "."]));
        }),
    );
    add(
        "t-quote-or",
        fill_to(N, |out| {
            out.push_str(rng.pick_str(&[
                "'", " or ", " and ", "'1'", "=", "1", " ", "OR", "'a'='", "\u{e9}or", "or'",
            ]));
        }),
    );
    add(
        "t-js-min",
        fill_to(N, |out| {
            out.push_str(rng.pick_str(&[
                "function(a){",
                "return a.b(c);",
                "var x=y?z:w;",
                "$(document)",
                ".on(\"click\",",
                "}",
                "x.innerHTML=y;",
                "re.exec(s)",
                "(",
                ")",
                "&&",
                "||",
                "\"<b>\"",
                "a[0]=1;",
            ]));
        }),
    );
    add(
        "t-b64",
        fill_to(N, |out| {
            out.push_str(&ascii_fill(
                &mut rng,
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
                76,
            ));
            out.push_str(rng.pick_str(&["", "=", "==", "\n"]));
        }),
    );
    // One targeted grammar per shape the B09 signature work added.
    add(
        "t-quoted-cmd",
        fill_to(N, |out| {
            out.push_str(rng.pick_str(&["=192.0.2.1", "=a.1", ":x/y", "\"", "=", ""]));
            out.push_str(&" ".repeat(rng.range(0, 4)));
            out.push_str(rng.pick_str(&[";", "&", "|", "||", "`", "\n", "&&"]));
            out.push_str(&" ".repeat(rng.range(0, 5)));
            let quote = rng.pick_str(&["'", "\"", "\\\""]);
            out.push_str(quote);
            out.push_str(rng.pick_str(&["whoami", "uname", "curl", "cat", "id", "name"]));
            out.push_str(quote);
            out.push_str(rng.pick_str(&["", " ", " x", " -v", " 192.0.2.1", " a.b", ";", "\""]));
        }),
    );
    add(
        "t-line-pad",
        fill_to(N, |out| {
            out.push_str(rng.pick_str(&["=1.2", "=a/b", "192.0.2.1", "=", "x"]));
            let blanks = rng.range(0, 8);
            out.push_str(&fill(&mut rng, &[" ", "\t", "\u{b}", "\u{c}"], blanks));
            let breaks = rng.range(1, 4);
            out.push_str(&fill(&mut rng, &["\n", "\r", "\r\n", " "], breaks));
            out.push_str(rng.pick_str(&["id", "whoami", "cat", "ls", "Skills:", "name"]));
            out.push_str(rng.pick_str(&["", " -a", " /x", " 1", "\n", " text"]));
        }),
    );
    add(
        "t-expansion",
        fill_to(N, |out| {
            out.push_str(rng.pick_str(&["w", "who", "c", "cu", ";w", "=x;c"]));
            out.push_str(rng.pick_str(&["$@", "$*", "$()", "${}", "$1", "$9", "$0", "``", "$'h'", "$"]));
            out.push_str(rng.pick_str(&["hoami", "oami", "at", "rl", "", " "]));
        }),
    );
    add(
        "t-unq-attr",
        fill_to(N, |out| {
            out.push_str(rng.pick_str(&["<a", "<p", "<x-y", "< a", "a <b"]));
            for _ in 0..rng.range(0, 4) {
                out.push(' ');
                out.push_str(rng.pick_str(&["x", "title", "href", "data-on"]));
                out.push_str(rng.pick_str(&["=", "= ", "=\n", "=="]));
                let len = rng.range(0, 12);
                out.push_str(&ascii_fill(&mut rng, b"a;(){}&|'\"=1 ", len));
            }
            out.push_str(rng.pick_str(&[" on", "/on", " onx", "on"]));
            let len = rng.range(0, 32);
            out.push_str(&ascii_fill(&mut rng, b"abcdefg", len));
            out.push_str(rng.pick_str(&["=", " =", "==", ">", ""]));
        }),
    );
    add(
        "t-path-param",
        fill_to(N, |out| {
            out.push_str(rng.pick_str(&["..", "..;", "../", ".", "..\\"]));
            let len = rng.range(0, 80);
            out.push_str(&fill(&mut rng, FILL_HEAD, len));
            out.push_str(rng.pick_str(&["/", "\\", "?", " ", "#", ""]));
        }),
    );
    add(
        "t-union-all",
        fill_to(N, |out| {
            out.push_str(rng.pick_str(&["union", "UNION", "\u{e9}union", "\u{4e2d}union", "xunion"]));
            for _ in 0..rng.range(0, 3) {
                out.push_str(rng.pick_str(&[" ", "/**/", "(", "*", "\u{a0}"]));
                if rng.one_in(2) {
                    out.push_str(rng.pick_str(&["all", "ALL", "all\u{e9}"]));
                }
            }
            out.push_str(rng.pick_str(&[" ", "("]));
            out.push_str(rng.pick_str(&["select", "SELECT", "\u{17f}elect", "selected"]));
            out.push_str(rng.pick_str(&["", " ", "\u{e9}", "\u{4e2d}", "_"]));
        }),
    );

    // Named inputs.
    add(
        "json-benign",
        repeat_to(
            "{\"id\": 12345, \"name\": \"Widget\", \"tags\": [\"a\", \"b\"], \"desc\": \"plain text here\"},\n",
            N,
        ),
    );
    add(
        "json-pretty",
        repeat_to(
            "{\n  \"id\": 12345,\n  \"name\": \"Widget; v2\",\n  \"tags\": [\"a\", \"b\"]\n},\n",
            N,
        ),
    );
    add(
        "prose",
        repeat_to(
            "The quick brown fox jumps over the lazy dog; union members or staff may select a plan. ",
            N,
        ),
    );
    add(
        "nonascii-prose",
        repeat_to("Caf\u{e9} na\u{ef}ve r\u{e9}sum\u{e9} union or select \u{fc}ber ", N),
    );
    add(
        "cjk-prose",
        repeat_to(
            "\u{6570}\u{636e}union\u{67e5}\u{8be2}select\u{8868}\u{683c}or\u{548c}and\u{4e2d}\u{6587} ",
            N,
        ),
    );
    add("caf-mix", repeat_to("Caf\u{e9}=a.b1,a/b2:c.d3 ' or '' <a x=1 on ", N));
    add(
        "mix-alpha",
        fill_to(N, |out| {
            out.push_str(rng.pick_str(&["a", "\u{e9}", "b", "\u{4e2d}", "\u{17f}", "\u{212a}", "_", " ", "1"]));
        }),
    );
    add("rce-head-spam", repeat_to("=a.b1,a/b2:c.d3", N));
    add("or-quote-spam", repeat_to("' or '' or 'a' = ", N));
    add("union-spam", repeat_to("union all union ( union /**/ ", N));
    add(
        "tag-attr-spam",
        format!("<a{}", repeat_to(" x=1 y='2' z=\"3\" o", N - 2)),
    );
    add(
        "tag-unquoted-spam",
        format!("<a{}", repeat_to(" x=;() y=a' z=&| o", N - 2)),
    );
    add("lt-spam", repeat_to("<a <b <c on ", N));
    add("lt-eq-spam", repeat_to("<a =b =c ", N));
    add("rand-sql", random_ascii(&mut rng, b"uniOSELCTal' =1-#/*()", N));
    add("rand-html", random_ascii(&mut rng, b"<a on=x\"' /()>", N));
    add("rand-rce-pipe", random_ascii(&mut rng, b",=a.1/b|", N));
    add("rand-rce-line", random_ascii(&mut rng, b",=a.1/b\n", N));
    add("rand-rce-qsep", random_ascii(&mut rng, b"a'\";|&\n 1./-c", N));
    add("rand-dollar", random_ascii(&mut rng, b"a$@*(){}'`;w", N));
    add(
        "rand-uni",
        fill_to(N, |out| {
            let piece = match rng.below(4) {
                0 => rng.pick_str(NON_ASCII_WORD),
                1 => rng.pick_str(NON_ASCII_OTHER),
                2 => rng.pick_str(&["\u{3b1}", "\u{416}", "\u{5d0}", "\u{e01}", "\u{ac00}", "\u{30a2}"]),
                _ => rng.pick_str(&[" ", "=", "<", "'", ";", "|", "/", "."]),
            };
            out.push_str(piece);
        }),
    );
    add(
        "rand-uni-sql",
        fill_to(N, |out| {
            if rng.one_in(2) {
                let literal = rng.pick(sql).map_or("", String::as_str);
                out.push_str(&vary_case(&mut rng, literal));
            } else {
                out.push_str(rng.pick_str(NON_ASCII_WORD));
            }
        }),
    );
    add("dots-semicolon", repeat_to("..;a..;b..;", N));
    add("dots-param-long", format!("..;{}", "a".repeat(N - 3)));
    add("quoted-sep-spam", repeat_to("=a.1;'curl' x;\"wget\" ", N));
    add("json-esc-spam", repeat_to("{\"h\":\"1.2;\\\"curl\\\" x\"},", N));
    add("expansion-spam", repeat_to("w$@h$()o${}a$'m'i``", N));
    add("positional-spam", repeat_to("w$1h$9o$2a ", N));
    add("line-pad-spam", repeat_to("=1.2 \n\n \t", N));
    add("vt-ff-spam", repeat_to("=1.2\u{b}\u{c} \n", N));
    add("line-break-long", format!("=1.2{}", "\n".repeat(N - 4)));
    add("crlf-long", format!("=1.2{}", "\r\n".repeat((N - 4) / 2)));
    add("comment-spam", repeat_to("/* a */ select /*", N));
    add("svg-spam", repeat_to("<svg a=1 b=2 c ", N));
    add("dollar-paren-spam", repeat_to("$(a b c ", N));

    // Unicode blanks around RCE separators: the two inputs of the B53 design's
    // Addendum 2 (shapes 5 and 6 behind no-break spaces), and units of the
    // B55 review's measurements above B53's recorded RCE worst case.
    add("nbsp-line-spam", repeat_to("1\u{a0}\u{a0};\n ", N));
    add("nbsp-quoted-spam", repeat_to("1\u{a0}\u{a0}\u{a0};'curl' x ", N));
    for (name, unit) in [
        ("nbsp-sep-spam", "1\u{a0};x"),
        ("nbsp-sep-cmd-spam", "1\u{a0};idx"),
        ("ideo-sep-spam", "1\u{3000};"),
        ("mixed-blank-sep-spam", "1\u{a0}\u{2003}\u{3000}\u{b}\u{c};"),
        (
            "head64-nbsp-spam",
            "=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\u{a0}\u{a0};x",
        ),
        ("opener-nbsp-spam", "=\u{a0}"),
        ("nbsp-only", "\u{a0}"),
        ("ideo-only", "\u{3000}"),
        ("enspace-only", "\u{2002}"),
        ("nbsp-sep-line-spam", "1\u{a0}\u{a0};\u{a0}\u{a0}\n"),
        ("nbsp-and-and-spam", "1\u{a0}\u{a0}\u{a0}\u{a0}&&"),
        ("positional-ideo-spam", "$1a\u{3000}\u{3000}\u{3000};\n"),
    ] {
        add(name, repeat_to(unit, N));
    }
    add("nbsp-run-then-sep", format!("1{};id", "\u{a0}".repeat(N / 2 - 3)));
    add("ideo-run-then-sep", format!("1{};id", "\u{3000}".repeat(N / 3 - 3)));
    add(
        "sep-nbsp-run-then-break",
        format!("1;{}\nid", "\u{a0}".repeat(N / 2 - 6)),
    );

    // The fourteen units of the B55 review's second cost run (P2-4), at 16, 32
    // and 64 KiB, built as that run built them: the head, then whole units while
    // they fit. A `%2541` head gives a value three decoded copies in the
    // detector; here it is part of the text.
    for (name, head, unit) in [
        ("dollar1+nbsp", "", "$1a=1\u{a0}\u{a0};\u{a0}\n "),
        ("dollarat+nbsp", "", "$@a=1\u{a0}\u{a0};\u{a0}\n "),
        ("dollar1+quote+nbsp", "", "$1a'b'c\u{a0};\n"),
        ("dollarat+quote+nbsp", "", "$@a'b'c\u{a0};\n"),
        ("pct3+dollar1+nbsp", "%2541", "$1a=1\u{a0}\u{a0};\u{a0}\n "),
        ("pct3+dollarat+nbsp", "%2541", "$@a=1\u{a0}\u{a0};\u{a0}\n "),
        ("pct3+dollar1+quote+nbsp", "%2541", "$1a'b'c\u{a0};\n"),
        ("pct3+dollarat+quote+nbsp", "%2541", "$@a'b'c\u{a0};\n"),
        ("pct3+punct-nbsp", "%2541", "=\u{a0}"),
        ("pct3+dollar1+punct-nbsp", "%2541", "$1a=\u{a0}"),
        ("pct3+dollarat+punct-nbsp", "%2541", "$@a=\u{a0}"),
        ("pct3+ideo-only", "%2541", "\u{3000}"),
        ("pct3+dollar1+ideo", "%2541", "$1a\u{3000}\u{3000}\u{3000};\n"),
        ("pct3+dollarat+ideo", "%2541", "$@a\u{3000}\u{3000}\u{3000};\n"),
    ] {
        for kib in [16, 32, 64] {
            add(&format!("cost2-{name}-{kib}k"), whole_units(head, unit, kib * 1024));
        }
    }

    // The further inputs of the B55 follow-up ruling's cost run: a CR around
    // separators, positional-parameter and empty-quote runs, and line
    // continuations.
    add("pct3+ideo-cr", whole_units("%2541", "1\u{3000}\r;\n", N));
    add("cr-sep-spam", repeat_to("1\r;\r&\r|", N));
    add("cr-run-then-sep", format!("1{};id", "\r".repeat(N - 4)));
    add("dollar1-blank-spam", repeat_to("$1 ", N));
    add("emptyq-spam", repeat_to("a\"\"''", N));
    add("bsnl-spam", repeat_to("a\\\n", N));

    corpus.extend(fixture_corpus());
    corpus
}

/// Every committed fixture row, repeated to 64 KiB per file, so the B09 rows
/// are in the corpus at full window size.
fn fixture_corpus() -> Vec<CorpusInput> {
    FIXTURES
        .iter()
        .map(|(name, text)| {
            let rows = fixture_rows(text).join("\n");
            (format!("fixture-{name}"), repeat_to(&format!("{rows}\n"), 64 * 1024))
        })
        .collect()
}

/// The committed Lane 1 fixture files.
const FIXTURES: &[(&str, &str)] = &[
    (
        "benign_near_misses",
        include_str!("../fixtures/lane1/benign_near_misses.tsv"),
    ),
    (
        "line_break_padding",
        include_str!("../fixtures/lane1/line_break_padding.tsv"),
    ),
    (
        "quoted_command_word",
        include_str!("../fixtures/lane1/quoted_command_word.tsv"),
    ),
    (
        "shell_expansion_split",
        include_str!("../fixtures/lane1/shell_expansion_split.tsv"),
    ),
    (
        "traversal_long_path_parameter",
        include_str!("../fixtures/lane1/traversal_long_path_parameter.tsv"),
    ),
    (
        "xss_unquoted_attribute_value",
        include_str!("../fixtures/lane1/xss_unquoted_attribute_value.tsv"),
    ),
];

/// Every input of every committed fixture row, unescaped.
pub fn fixture_inputs() -> Vec<String> {
    FIXTURES.iter().flat_map(|(_, text)| fixture_rows(text)).collect()
}

/// The inputs of one fixture file (`<scope>\t<verdict>\t<literal>` rows).
fn fixture_rows(text: &str) -> Vec<String> {
    text.lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .filter_map(|line| line.splitn(3, '\t').nth(2))
        .map(|literal| unescape(literal).unwrap_or_else(|e| panic!("fixture literal {literal:?}: {e}")))
        .collect()
}

/// A fixture literal: a double-quoted Rust string literal with the escapes
/// `\n`, `\r`, `\t`, `\"`, `\'`, `\\` and `\u{…}`, as
/// `lane1_signature_gaps.rs` reads it.
fn unescape(literal: &str) -> Result<String, String> {
    let inner = literal
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .ok_or_else(|| "not a quoted literal".to_string())?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some(e @ ('"' | '\'' | '\\')) => out.push(e),
            Some('u') => {
                if chars.next() != Some('{') {
                    return Err("\\u without {".to_string());
                }
                let hex: String = chars.by_ref().take_while(|&h| h != '}').collect();
                let code = u32::from_str_radix(&hex, 16).map_err(|e| e.to_string())?;
                out.push(char::from_u32(code).ok_or_else(|| format!("not a char: {hex}"))?);
            }
            other => return Err(format!("unsupported escape {other:?}")),
        }
    }
    Ok(out)
}
