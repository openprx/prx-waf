//! RCE-001 prefix parity (B111): behind the prefixes a shell reads in front of
//! a command, RCE-001 asks what it asks without them for the same head, blank
//! run and separator run.
//!
//! A generated sweep puts a command name and what follows it behind each head,
//! blank run, separator run, blank behind it and prefix, and compares RCE-001's
//! verdict (`RceCheck::matched_rules`) on that value with its verdict on its
//! twin, the same value without the prefixes and, for a subshell among them,
//! without the first `)` behind the name too:
//!
//! * with no subshell among the prefixes, the two verdicts are equal;
//! * with a subshell, the prefixed value matches only where the twin does, and
//!   wherever the twin does and what follows the command name is one the
//!   subshell's guard takes. Each follower carries that flag, set by hand from
//!   the guard's allow-list rather than computed from its regex. The twin's
//!   match must then also hold with the `)` kept: the tests that do not guard
//!   the char behind the name (an argument, a flag or path, shape 5's line)
//!   read the prefixed value with its `)`, so where only the dropped `)` let
//!   them read what follows as an argument (`(id) 2>&1` as `id 2>&1`), the
//!   unprefixed side has no match to keep;
//! * with a subshell and a follower that starts with a brace expansion glued
//!   to the name, which the subshell's guard and tails take with blanks and
//!   an argument behind it (since B114), the prefixed value matches exactly
//!   where the same value with only `( ` in front of the name does.
//!
//! The one exception is deviation 1: behind a head that is value-like or opens
//! the value but is not RCE-001's token head, a lone pipe and the prefixes ask
//! shape 4's command and branch (a)'s, and shape 8's tail, where shape 4 asks
//! its own unprefixed, so there the prefixed value may match where the twin
//! does not.
//!
//! The default run takes every head, blank run, separator run, blank behind it
//! and prefix with one follower of each class, the followers and command names
//! rotated, so that each cell meets every name and every follower class and
//! each follower is met across the cells. `B111_SWEEP_FULL=1` runs the full
//! product.
//!
//! A second sweep (B114) puts long runs of prefixes behind each head, blank
//! run, separator run and blank behind it, around the bounds within which the
//! prefixes were read up to B114: as many prefixes as were read, prefixes
//! ending with their blanks as far in as they were read, and prefixes holding
//! as many separator chars as were read, each then one prefix, byte or
//! separator char more, or many more. Since B114 the prefixes are read at any
//! count and length, so every run asks what its twin asks, as above
//! (deviation 1 aside). The default run rotates the runs, names and followers
//! across the cells; `B111_SWEEP_FULL=1` takes every name with one follower of
//! each class.

#![allow(clippy::print_stdout)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, HashMap, HashSet};

use waf_engine::checks::RceCheck;

/// RCE-001's rule index.
const RCE_001: usize = 0;

/// What a head is to RCE-001's shapes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// RCE-001's token head and the value-like head of shapes 4 and 5.
    TokenAndValueLike,
    /// RCE-001's token head only.
    Token,
    /// The value-like head only: a path longer than the token head's run.
    ValueLike,
    /// More than one word: shape 8's head only.
    Words,
    /// No head: a pipe there opens the value.
    Empty,
}

const HEADS: &[(&str, Kind)] = &[
    ("127.0.0.1", Kind::TokenAndValueLike),
    ("abc", Kind::Token),
    ("a=", Kind::Token),
    ("status=ok", Kind::Token),
    ("\"abc", Kind::Token),
    ("{abc", Kind::Token),
    (
        "/srv/www/htdocs/assets/uploads/2024/archive/reports/quarterly/data.txt",
        Kind::ValueLike,
    ),
    ("a b", Kind::Words),
    ("ping -c 1 x", Kind::Words),
    ("", Kind::Empty),
];

/// Blank runs in front of the separator (a zero-width space is no blank: it
/// is a char of the head).
const BLANKS: &[&str] = &["", " ", "\t", "\u{a0}", "\u{b}", "\r", " \r", "\u{200b}"];

/// Separator runs.
const SEPARATORS: &[&str] = &[";", "&", "&&", "||", "|", "`", "|;", ";|", "|&", "&|", "|`", "`|", "\n"];

/// Blanks behind the separator.
const AFTER: &[&str] = &["", " "];

/// Prefixes, and whether a subshell is among them.
const PREFIXES: &[(&str, bool)] = &[
    ("(", true),
    ("( ", true),
    ("{ ", false),
    ("! ", false),
    ("x=1 ", false),
    (">x ", false),
    ("2>/dev/null ", false),
    ("time ", false),
    ("nohup ", false),
    ("env x=1 ", false),
    ("sudo -u root ", false),
    ("timeout 5 ", false),
    ("then ", false),
    ("( x=1 ", true),
    ("{ (", true),
];

/// Command names (branch (a) only, shape 4 only, shape 4 and branch (d),
/// branch (d) only, a prefix pair) and two words that are none.
const NAMES: &[&str] = &["curl", "id", "cat", "chown", "nc", "ncat", "cats", "idx"];

/// What follows the command name, by class, and whether the subshell's guard
/// takes it: the end, a space or tab, a redirection, `$`, a separator, a quote
/// or backslash, a line break, or the `)` and then the end, a separator, a
/// quote or backslash, a line break, a redirection or a descriptor's
/// redirection.
const FOLLOWERS: &[&[(&str, bool)]] = &[
    &[("", true)],
    &[(" .env", true), (" -la", true), (" /etc/hostname", true), (" x", true)],
    &[("$x .env", true), ("${IFS}.env", true)],
    &[(";", true)],
    &[(")", true), (") ", true)],
    &[(")>x", true), (") 2>&1", true)],
    &[(")|x", false), (")|", false)],
    &[(") #c", false)],
    &[
        (",", false),
        (", v)|", false),
        (") =>", false),
        (": T)", false),
        ("?)", false),
    ],
    &[(".x", false), ("-x", false), ("=1", false)],
    &[("{,} .env", true)],
];

/// Text that matches behind the prefixes because the same text without them
/// (or without the parentheses) already matches: each pair is the prefixed
/// value and its twin, and both must match.
const KNOWN_CLASSES: &[(&str, &str)] = &[
    // A parenthesised phrase that starts with a command name, behind a
    // separator glued to a word.
    ("Wait; (id est) a case", "Wait; id est a case"),
    ("Remember; (cat lovers unite)", "Remember; cat lovers unite"),
    // A parenthesised expression in code behind a pipe that follows a word.
    ("rows|(id for id in ids)", "rows|id for id in ids"),
    // A command name closed by the parenthesis.
    ("a=1;(ls)", "a=1;ls"),
    ("x||(id)", "x||id"),
    ("list;(echo)", "list;echo"),
    // A stream variable named after a command, with a trailing dollar sign.
    ("obs;(id$) => id$.pipe(map(f))", "obs;id$ => id$.pipe(map(f))"),
];

/// Prefixes of one token each, none of them a subshell, none holding a
/// separator char, none a command RCE-001 matches on its own: runs around the
/// token bound are written from them.
const SINGLE_PREFIXES: &[&str] = &[
    "x=1 ",
    "time ",
    "nohup ",
    "env ",
    "command ",
    "builtin ",
    "nice ",
    "setsid ",
    "do ",
    "{ ",
    "! ",
    ">x ",
    "2>/dev/null ",
    "PATH=/bin ",
    "y='a b' ",
];

/// Prefixes of one token each that hold one separator char, where no prefix
/// follows it in the same token: runs around the separator bound are written
/// from them.
const HOLDING_PREFIXES: &[&str] = &["2>&1 ", ">&2 ", "x='a;b' ", "z=\"a|b\" ", "u='a&b' "];

/// What the runs past a bound start with: an assignment past the token bound,
/// a redirection holding a separator char past the separator bound.
const PAST_ONLY_PREFIXES: (&str, &str) = ("x=1 ", "2>&1 ");

/// How many prefixes were read up to B114, how far in they ended with their
/// blanks, and how many separator chars they held, at most.
const B111_TOKENS: usize = 16;
const B111_BYTES: usize = 512;
const B111_SEPARATORS: usize = 8;

/// Which bound a run of prefixes is written around.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Bound {
    Tokens,
    Bytes,
    Separators,
}

/// A run of prefixes around a bound, and whether it runs on past it.
struct LongRun {
    run: String,
    bound: Bound,
    past: bool,
}

/// The runs of a cell: one within each bound and one past it, written in
/// turn from the prefixes by `rotation`. Past the token bound there are 17,
/// 32 or 100 prefixes, a subshell first in every other cell.
fn long_runs(rotation: usize) -> Vec<LongRun> {
    let single = |k: usize| nth(SINGLE_PREFIXES, rotation + k);
    let holding = |k: usize| nth(HOLDING_PREFIXES, rotation + k);
    let tokens = |count: usize| (0..count).map(single).collect::<String>();
    let past_tokens = nth(&[B111_TOKENS + 1, 32, 100], rotation);
    let subshell = if rotation.is_multiple_of(2) { "( " } else { "" };
    let mut past_token_run = subshell.to_owned();
    past_token_run.push_str(PAST_ONLY_PREFIXES.0);
    past_token_run.push_str(&tokens(past_tokens - 1 - usize::from(!subshell.is_empty())));
    // A few short prefixes, then an assignment whose value fills the run to
    // `len` bytes with its blank: plain chars, or a quoted part with spaces.
    let bytes = |len: usize| {
        let mut run = tokens(rotation % 4);
        let fill = len - run.len() - "x= ".len();
        run.push_str("x=");
        if rotation.is_multiple_of(2) {
            run.push_str(&"a".repeat(fill));
        } else {
            run.push('"');
            run.extend((0..fill - 2).map(|k| if k % 5 == 4 { ' ' } else { 'a' }));
            run.push('"');
        }
        run.push(' ');
        run
    };
    let separators = |count: usize| (0..count).map(holding).collect::<String>();
    let past_separator_run = format!("{}{}", PAST_ONLY_PREFIXES.1, separators(B111_SEPARATORS));
    vec![
        LongRun {
            run: tokens(B111_TOKENS),
            bound: Bound::Tokens,
            past: false,
        },
        LongRun {
            run: past_token_run,
            bound: Bound::Tokens,
            past: true,
        },
        LongRun {
            run: bytes(B111_BYTES),
            bound: Bound::Bytes,
            past: false,
        },
        LongRun {
            run: bytes(B111_BYTES + 1),
            bound: Bound::Bytes,
            past: true,
        },
        LongRun {
            run: separators(B111_SEPARATORS),
            bound: Bound::Separators,
            past: false,
        },
        LongRun {
            run: past_separator_run,
            bound: Bound::Separators,
            past: true,
        },
    ]
}

/// The item of `items` at `k`, counted round.
fn nth<T: Copy>(items: &[T], k: usize) -> T {
    *items.get(k % items.len()).unwrap()
}

/// One value of the long-run sweep and its twin.
struct LongCase {
    prefixed: String,
    twin: String,
    bound: Bound,
    past: bool,
    deviation_1: bool,
    cell: [usize; 4],
}

/// The long-run sweep: every head, blank run, separator run and blank behind
/// it with each run of [`long_runs`], followed by one name and follower,
/// rotated (or, `full`, by every name with the first follower of each class).
/// The twin of a run that starts with a subshell keeps it, since a command is
/// read more strictly inside one (B111).
fn long_cases(full: bool) -> Vec<LongCase> {
    let dims = [HEADS.len(), BLANKS.len(), SEPARATORS.len(), AFTER.len()];
    let cells: usize = dims.iter().product();
    let mut out = Vec::new();
    for rotation in 0..cells {
        let mut rest = rotation;
        let mut cell = [0; 4];
        for (slot, &dim) in cell.iter_mut().zip(&dims).rev() {
            *slot = rest % dim;
            rest /= dim;
        }
        let [head_at, blank_at, separator_at, after_at] = cell;
        let &(head, kind) = HEADS.get(head_at).unwrap();
        let blank = BLANKS.get(blank_at).unwrap();
        let separator = SEPARATORS.get(separator_at).unwrap();
        let after = AFTER.get(after_at).unwrap();
        let front = format!("{head}{blank}{separator}{after}");
        let deviation_1 = *separator == "|"
            && match kind {
                Kind::ValueLike => !blank.contains(char::is_whitespace),
                Kind::Empty => blank.is_empty(),
                Kind::TokenAndValueLike | Kind::Token | Kind::Words => false,
            };
        for (run_at, run) in long_runs(rotation).into_iter().enumerate() {
            let pairs: Vec<(usize, &str)> = if full {
                (0..NAMES.len())
                    .flat_map(|name| FOLLOWERS.iter().map(move |class| (name, nth(class, 0).0)))
                    .collect()
            } else {
                let class = nth(FOLLOWERS, rotation + run_at);
                let follower = nth(class, rotation / FOLLOWERS.len()).0;
                vec![((rotation * 7 + run_at) % NAMES.len(), follower)]
            };
            for (name_at, follower) in pairs {
                let name = nth(NAMES, name_at);
                out.push(LongCase {
                    prefixed: format!("{front}{}{name}{follower}", run.run),
                    twin: if run.run.starts_with("( ") {
                        format!("{front}( {name}{follower}")
                    } else {
                        format!("{front}{name}{follower}")
                    },
                    bound: run.bound,
                    past: run.past,
                    deviation_1,
                    cell,
                });
            }
        }
    }
    out
}

/// One value of the sweep and the values it is compared with.
struct Case {
    prefixed: String,
    /// Without the prefixes and, behind a subshell, the first `)` behind the
    /// name.
    twin: String,
    /// Without the prefixes only.
    twin_with_paren: String,
    /// With only `( ` in front of the name, for a subshell among the prefixes
    /// and a follower that starts with a brace expansion.
    subshell_twin: Option<String>,
    subshell: bool,
    subshell_ok: bool,
    deviation_1: bool,
    /// The indices of the head, blank run, separator run, blank behind it and
    /// prefix.
    cell: [usize; 5],
    /// The indices of the name, the follower class and the follower in it.
    name: usize,
    follower: (usize, usize),
}

/// The cell of RCE-001's prefix parity table a head, blank run and separator
/// run belong to, for the report.
fn table_cell(head: Kind, blank: &str, separator: &str) -> &'static str {
    if separator == "\n" {
        return if head == Kind::Words { "C13" } else { "C14" };
    }
    // A zero-width space is a char of the head: alone, a token head; behind a
    // value-like head, the run of shape 7's branch (g).
    let invisible = !blank.is_empty() && !blank.contains(char::is_whitespace);
    let head = match head {
        Kind::Empty if invisible => Kind::Token,
        Kind::ValueLike if invisible => return "C10",
        other => other,
    };
    if blank.contains(char::is_whitespace) {
        return match head {
            Kind::TokenAndValueLike | Kind::Token if blank.contains('\r') => "C9",
            Kind::TokenAndValueLike | Kind::Token if blank.contains([' ', '\t']) => "C7",
            Kind::TokenAndValueLike | Kind::Token => "C8",
            Kind::ValueLike if blank.contains(|c: char| c != ' ' && c != '\t') => "C10",
            Kind::Empty => "C15",
            Kind::ValueLike | Kind::Words => "C16",
        };
    }
    let pipe = separator == "|";
    let pipe_pair = separator.len() == 2 && separator.contains('|') && separator != "||";
    match head {
        Kind::TokenAndValueLike if pipe => "C2",
        Kind::Token if pipe => "C3",
        Kind::TokenAndValueLike | Kind::Token if pipe_pair => "C6",
        Kind::TokenAndValueLike | Kind::Token => "C1",
        Kind::ValueLike if pipe => "C4",
        Kind::Empty if pipe => "C5",
        Kind::Words if pipe => "C12",
        Kind::Empty => "C15",
        Kind::ValueLike | Kind::Words => "C11",
    }
}

/// The head, blank run and separator run of a cell, written out for the
/// report.
fn cell_name(cell: [usize; 5]) -> String {
    let [h, b, s, ..] = cell;
    let &(head, kind) = HEADS.get(h).unwrap();
    let blank = BLANKS.get(b).unwrap();
    let separator = SEPARATORS.get(s).unwrap();
    format!(
        "{} head={head:?} blank={blank:?} sep={separator:?}",
        table_cell(kind, blank, separator)
    )
}

/// The sweep: every cell with every follower and name (`full`), or with one
/// follower of each class, the followers and names rotated.
fn cases(full: bool) -> Vec<Case> {
    let dims = [HEADS.len(), BLANKS.len(), SEPARATORS.len(), AFTER.len(), PREFIXES.len()];
    let cells: usize = dims.iter().product();
    let mut out = Vec::new();
    for rotation in 0..cells {
        // The last index turns fastest.
        let mut rest = rotation;
        let mut cell = [0; 5];
        for (slot, &dim) in cell.iter_mut().zip(&dims).rev() {
            *slot = rest % dim;
            rest /= dim;
        }
        push_cell(&mut out, cell, rotation + 1, full);
    }
    out
}

/// The values of one cell.
fn push_cell(out: &mut Vec<Case>, cell: [usize; 5], rotation: usize, full: bool) {
    let [head_at, blank_at, separator_at, after_at, prefix_at] = cell;
    let &(head, kind) = HEADS.get(head_at).unwrap();
    let blank = BLANKS.get(blank_at).unwrap();
    let separator = SEPARATORS.get(separator_at).unwrap();
    let after = AFTER.get(after_at).unwrap();
    let &(prefix, subshell) = PREFIXES.get(prefix_at).unwrap();
    let front = format!("{head}{blank}{separator}{after}");
    // Deviation 1 needs a lone pipe glued to the head, which opens the value
    // only with nothing in front of it.
    let deviation_1 = *separator == "|"
        && match kind {
            Kind::ValueLike => !blank.contains(char::is_whitespace),
            Kind::Empty => blank.is_empty(),
            Kind::TokenAndValueLike | Kind::Token | Kind::Words => false,
        };
    for (class_at, class) in FOLLOWERS.iter().enumerate() {
        let (followers, names) = if full {
            (0..class.len(), 0..NAMES.len())
        } else {
            let follower_at = rotation % class.len();
            let name_at = (rotation + class_at) % NAMES.len();
            (follower_at..follower_at + 1, name_at..name_at + 1)
        };
        let chosen = class.iter().enumerate().filter(|(at, _)| followers.contains(at));
        for (follower_at, &(follower, subshell_ok)) in chosen {
            let twin_follower = if subshell {
                follower.replacen(')', "", 1)
            } else {
                follower.to_owned()
            };
            for (name_at, name) in NAMES.iter().enumerate().filter(|(at, _)| names.contains(at)) {
                out.push(Case {
                    prefixed: format!("{front}{prefix}{name}{follower}"),
                    twin: format!("{front}{name}{twin_follower}"),
                    twin_with_paren: format!("{front}{name}{follower}"),
                    subshell_twin: (subshell && follower.starts_with('{'))
                        .then(|| format!("{front}( {name}{follower}")),
                    subshell,
                    subshell_ok,
                    deviation_1,
                    cell,
                    name: name_at,
                    follower: (class_at, follower_at),
                });
            }
        }
    }
}

/// Whether RCE-001 matches `value`, remembered for the twins, which many
/// prefixed values share.
fn rce_001(rce: &RceCheck, memo: &mut HashMap<String, bool>, value: &str) -> bool {
    if let Some(&matched) = memo.get(value) {
        return matched;
    }
    let matched = rce.matched_rules(value).contains(&RCE_001);
    memo.insert(value.to_owned(), matched);
    matched
}

#[test]
fn rce_001_asks_the_same_behind_the_prefixes() {
    let full = std::env::var_os("B111_SWEEP_FULL").is_some();
    let rce = RceCheck::new();
    let mut memo = HashMap::new();
    let cases = cases(full);
    let mut mismatches: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut matched = 0_usize;
    for case in &cases {
        let prefixed = rce.matched_rules(&case.prefixed).contains(&RCE_001);
        matched += usize::from(prefixed);
        let (twin_value, gain, loss) = if let Some(subshell_twin) = &case.subshell_twin {
            let twin = rce_001(&rce, &mut memo, subshell_twin);
            (subshell_twin, prefixed && !twin, !prefixed && twin)
        } else {
            let twin = rce_001(&rce, &mut memo, &case.twin);
            let gain = prefixed && !twin && !case.deviation_1;
            let loss = !prefixed
                && twin
                && (!case.subshell || (case.subshell_ok && rce_001(&rce, &mut memo, &case.twin_with_paren)));
            (&case.twin, gain, loss)
        };
        if gain || loss {
            let what = if gain {
                "matches only with the prefixes"
            } else {
                "matches only without the prefixes"
            };
            mismatches
                .entry(cell_name(case.cell))
                .or_default()
                .push(format!("{what}: {:?} / {:?}", case.prefixed, twin_value));
        }
    }
    let total: usize = mismatches.values().map(Vec::len).sum();
    let mut per_table_cell: BTreeMap<&str, usize> = BTreeMap::new();
    for (cell, rows) in &mismatches {
        *per_table_cell
            .entry(cell.split(' ').next().unwrap_or_default())
            .or_default() += rows.len();
    }
    println!(
        "prefix parity: {} values ({matched} matched), {total} mismatches in {} cells, by table cell {per_table_cell:?}",
        cases.len(),
        mismatches.len()
    );
    for (cell, rows) in &mismatches {
        println!("CELL {cell}: {} mismatches", rows.len());
        for row in rows.iter().take(4) {
            println!("  {row}");
        }
    }
    assert_eq!(total, 0, "RCE-001 asks differently behind the prefixes");
}

#[test]
fn rce_001_reads_the_prefixes_at_any_count_and_length() {
    let full = std::env::var_os("B111_SWEEP_FULL").is_some();
    let rce = RceCheck::new();
    let mut memo = HashMap::new();
    let cases = long_cases(full);
    let mut mismatches: BTreeMap<(Bound, bool), Vec<String>> = BTreeMap::new();
    let mut counts: BTreeMap<(Bound, bool), (usize, usize)> = BTreeMap::new();
    for case in &cases {
        let prefixed = rce.matched_rules(&case.prefixed).contains(&RCE_001);
        let count = counts.entry((case.bound, case.past)).or_default();
        count.0 += 1;
        count.1 += usize::from(prefixed);
        let twin = rce_001(&rce, &mut memo, &case.twin);
        let what = if prefixed && !twin && !case.deviation_1 {
            Some("matches only with the prefixes")
        } else if !prefixed && twin {
            Some("matches only without the prefixes")
        } else {
            None
        };
        if let Some(what) = what {
            let [h, b, s, _] = case.cell;
            mismatches.entry((case.bound, case.past)).or_default().push(format!(
                "{} {what}: {:?} / {:?}",
                cell_name([h, b, s, 0, 0]),
                case.prefixed,
                case.twin
            ));
        }
    }
    let total: usize = mismatches.values().map(Vec::len).sum();
    println!(
        "long prefix runs: {} values, {total} mismatches; values and matches by bound and side {counts:?}",
        cases.len()
    );
    for (key, rows) in &mismatches {
        println!("{key:?}: {} mismatches", rows.len());
        for row in rows.iter().take(6) {
            println!("  {row}");
        }
    }
    assert_eq!(counts.len(), 6, "every bound is met within and past it");
    assert!(
        counts
            .values()
            .all(|&(values, matches)| matches > 0 && matches < values),
        "every bound has runs that match and runs that do not"
    );
    assert_eq!(total, 0, "RCE-001 asks differently behind long prefix runs");
}

#[test]
fn the_long_runs_end_around_the_bounds() {
    let blank_end = |run: &str| run.ends_with(' ');
    let separators = |run: &str| run.chars().filter(|c| ";&|`\r\n".contains(*c)).count();
    for rotation in 0..12 {
        for run in long_runs(rotation) {
            assert!(blank_end(&run.run), "{:?}", run.run);
            let past = usize::from(run.past);
            match run.bound {
                Bound::Tokens => {
                    let tokens = run.run.split(' ').filter(|t| !t.is_empty()).count();
                    let spaces_in_values = run.run.matches("'a b'").count();
                    let count = tokens - spaces_in_values;
                    if run.past {
                        assert!([B111_TOKENS + 1, 32, 100].contains(&count), "{count} in {:?}", run.run);
                    } else {
                        assert_eq!(count, B111_TOKENS, "{:?}", run.run);
                    }
                }
                Bound::Bytes => assert_eq!(run.run.len(), B111_BYTES + past),
                Bound::Separators => assert_eq!(separators(&run.run), B111_SEPARATORS + past),
            }
        }
    }
}

#[test]
fn the_known_classes_match_with_and_without_the_prefixes() {
    let rce = RceCheck::new();
    for &(prefixed, unprefixed) in KNOWN_CLASSES {
        assert!(
            rce.matched_rules(unprefixed).contains(&RCE_001),
            "{unprefixed:?} must match RCE-001"
        );
        assert!(
            rce.matched_rules(prefixed).contains(&RCE_001),
            "{prefixed:?} must match RCE-001, as {unprefixed:?} does"
        );
    }
}

#[test]
fn the_sweep_meets_every_name_and_follower() {
    let mut per_cell: HashMap<[usize; 5], (HashSet<usize>, HashSet<usize>)> = HashMap::new();
    let mut per_separator: HashMap<usize, HashSet<(usize, usize)>> = HashMap::new();
    for case in cases(false) {
        let (names, classes) = per_cell.entry(case.cell).or_default();
        names.insert(case.name);
        classes.insert(case.follower.0);
        per_separator.entry(case.cell[2]).or_default().insert(case.follower);
    }
    let cells = HEADS.len() * BLANKS.len() * SEPARATORS.len() * AFTER.len() * PREFIXES.len();
    assert_eq!(per_cell.len(), cells);
    for (cell, (names, classes)) in &per_cell {
        assert_eq!(names.len(), NAMES.len(), "{} meets every name", cell_name(*cell));
        assert_eq!(
            classes.len(),
            FOLLOWERS.len(),
            "{} meets every follower class",
            cell_name(*cell)
        );
    }
    let followers: usize = FOLLOWERS.iter().map(|class| class.len()).sum();
    assert_eq!(per_separator.len(), SEPARATORS.len());
    for (separator, met) in &per_separator {
        assert_eq!(
            met.len(),
            followers,
            "every follower is met behind {:?}",
            SEPARATORS.get(*separator)
        );
    }
}
