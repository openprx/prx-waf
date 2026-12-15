//! The command word of RCE-001 shapes 10 (B109), 11 to 13 (B111): what a shell
//! runs behind a separator once it has read past the prefixes in front of a
//! command, and how that word was written.
//!
//! A shell does not need the command name right behind the separator. It
//! first reads any number of these:
//!
//! * a subshell `(` or a brace group `{` (the brace with a blank behind it);
//! * the pipeline negation `!` (with a blank behind it);
//! * assignment words (`x=1`, `PATH=/bin`, `y='a b'`);
//! * redirections (`>x`, `2>/dev/null`, `2>&1`, `<y`), the descriptor given
//!   as a number or, as bash, zsh and ksh read it, as a name in braces
//!   (`{fd}>/dev/null`);
//! * the prefix words `time`, `exec`, `env`, `nohup`, `command` and
//!   `builtin`, with their options (`env -i`, `exec -a name`, `time -p`).
//!
//! `command` with a `-v` or `-V` option describes the command behind it and
//! runs nothing (`command -v curl >/dev/null` in a CI script), so the
//! prefixes end in front of that option and no command is read there.
//!
//! For shapes 11 to 13, [`behind_prefixes`] skips them, and shape 8's tail,
//! or the command of shape 4 or 5, of RCE-001's base pattern or of shape 7,
//! is asked of the command written plainly behind them. For shape 10,
//! [`after_separator`] skips them, then reads the command word the way a
//! shell removes its quotes: single and double quotes, ANSI-C quotes
//! (`$'\x77'`, octal, `\u` and `\U` escapes), backslash escapes, line
//! continuations, the empty expansions RCE-001's quote-removal copy drops
//! (`$@`, `$1`, `$()`, `${}`, …), and, between two word characters, an empty
//! backtick pair and `cmd.exe`'s caret.
//!
//! The words among the prefixes (an assignment value, a redirection target,
//! an option) are read as far as a shell reads them. Two things in them mark
//! text that is no shell command line: a line break of a JSON string read
//! undecoded (a run of backslashes outside quotes in front of an `n` or `r`:
//! `charset=utf-8\r\nContent-…`), and the boundary between two strings of a
//! list in code (a quoted part of punctuation and blanks with more of the
//! word behind it: `"a; b=c", "d"`). The prefixes are read through them, and
//! [`Prefixes::through_code`] reports it: shapes 11 to 13, whose command is
//! written plainly and which ordinary text holds more often, then ask a
//! command that carries an argument (a flag, a path or a URL), so a header
//! block in a JSON string or a list of strings in code stays clean
//! (`"text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n"`).
//! Shape 10 reads through them as a shell does.
//!
//! **Any count and length.** No cap bounds the number or the length of the
//! prefixes: each start is read up to the command a shell would run. A *run*
//! is the reading of the prefixes from one start; a *crossing* is a separator
//! byte that a run reads inside a prefix: quoted or escaped (`x='a;b'`,
//! `x=\;`) or in a redirection operator (`2>&1`). An unquoted, unescaped one
//! outside an operator ends the run, so every separator byte a run reads
//! before its end is a crossing.
//!
//! A run takes its first [`PREFIX_SEPARATOR_ALLOWANCE`] crossings as they
//! come: that is its fast part. At its next crossing it reads on exactly,
//! counting no more (its long part), when that crossing lies at or past the
//! floor of its walk: one past the furthest byte the earlier long runs of the
//! same walk read, tokens they rejected and bytes they only peeked at
//! included, which a [`PrefixScan`] keeps. Otherwise the run is cut
//! ([`Prefixes::cut`]): the token in progress fails, nothing behind it is
//! read, and every shape counts what stands there as a command it matches,
//! behind the head and separator it asks of a command there. A cut needs two
//! overlapping runs of one walk that each cross more than the allowance; text
//! that holds them is mostly assignments joined by escaped separators
//! (`a=1\;b=2\;…`). Asked again for the start of its most recent long run, a
//! scan answers with that run's result: read again, the run would be cut by
//! its own floor.
//!
//! **Linear time.** Let a value have `n` bytes, let `A` be the allowance, and
//! let `c` be the number of starts a walk derives from one separator byte
//! (one or two separator lengths and the blanks behind them: a constant).
//!
//! * C1: a byte is read in the fast part of at most `c(A+1)` runs. Every
//!   start whose fast part reads it, but the smallest, lies behind a
//!   separator byte that the smallest one's run read in front of it, which is
//!   a crossing of that run, and that run has at most `A` of them there.
//! * C2: long reading is at most `n` bytes per walk. A run reads on only from
//!   a crossing at or past the floor, which lies past every byte an earlier
//!   long run read, so the long parts are disjoint; a repeated start of a
//!   long run is answered without reading.
//! * C3: a cut run reads only its fast part, which C1 covers.
//! * C4: what stands behind a run is tested at most `c(A+1) + 1` times per
//!   offset where runs end. Fast runs that end at an offset all read the byte
//!   in front of it in their fast part, so at most `c(A+1)` of them end
//!   there (C1); at most one long run does, as the long parts are disjoint;
//!   and nothing is tested behind a cut run.
//! * C5: so each walk is O(n), and shapes 10 to 13 run seven walks.
//!
//! The command word shape 10 reads is one of those tests: it starts where a
//! run ends and is read until it can no longer be a command name, a byte no
//! command name holds or more than [`MAX_NAME_LEN`] name bytes. It holds no
//! separator but a line continuation's line feed, which is no separator
//! here, and a backtick pair, which needs a word character on both sides.

use std::cell::Cell;

/// How many crossings (separator bytes read inside the prefixes) a run takes
/// in its fast part: past them it reads on only from the floor of its walk
/// (see the module documentation).
pub(super) const PREFIX_SEPARATOR_ALLOWANCE: usize = 8;

/// The longest command name RCE-001 asks for (`passthru`).
const MAX_NAME_LEN: usize = 8;

/// The prefix words read past in front of a command.
const PREFIX_WORDS: [&[u8]; 6] = [b"time", b"exec", b"env", b"nohup", b"command", b"builtin"];

/// The options of the prefix words that take the next word as their
/// argument: `exec -a name`, `env -u NAME`, `env -C dir`, `env -P path`,
/// `env -S string`, `time -f format`, `time -o file`.
const OPTIONS_WITH_AN_ARGUMENT: [&[u8]; 7] = [b"-a", b"-u", b"-C", b"-P", b"-S", b"-f", b"-o"];

/// The redirection operators, longest first.
const REDIRECTIONS: [&[u8]; 10] = [b"<<<", b"<<-", b">>", b">|", b">&", b"<<", b"<>", b"<&", b">", b"<"];

/// How the command word was written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Disguise {
    /// As it runs: no quote, escape or expansion in it.
    Plain,
    /// One pair of quotes around the whole word (`'id'`, `"id"`, `$'id'`,
    /// `$"id"`), and nothing else.
    WholeQuoted,
    /// Backslashes in front of word characters (`\id`, `c\u\r\l`), and
    /// nothing else. Regular expressions (`\d\d`), TeX and JSON's own
    /// escapes (`\n`, `\r`) read the same way, so this is told apart from a
    /// word hidden otherwise.
    Escaped,
    /// Anything else a shell removes: a quote that splits the word, an
    /// ANSI-C escape, a line continuation, an empty expansion, an empty
    /// backtick pair or a caret, or more than one of these kinds together.
    Hidden,
}

/// The command word a shell runs behind one separator.
#[derive(Clone, Copy, Debug)]
pub(super) struct CommandWord {
    name: [u8; MAX_NAME_LEN],
    len: usize,
    /// How the word was written.
    pub(super) disguise: Disguise,
    /// The offset right behind the word.
    pub(super) end: usize,
    /// A subshell `(` was among the prefixes, so a `)` may end the command.
    pub(super) in_subshell: bool,
    /// An [`Disguise::Escaped`] word starts with a backslash in front of `b`,
    /// `f`, `n`, `r` or `t`: in a JSON string that is an escape of its own,
    /// so the JSON string's end is no end of the command behind it.
    pub(super) json_escape_first: bool,
}

impl CommandWord {
    /// The word after quote removal: ASCII letters, digits and `_` only.
    pub(super) fn name(&self) -> &str {
        self.name
            .get(..self.len)
            .and_then(|name| std::str::from_utf8(name).ok())
            .unwrap_or_default()
    }
}

/// Whether the line feed at `at` continues a line: an odd number of
/// backslashes stands right in front of it. A shell drops the pair, so it
/// separates nothing. The backslashes in front of two line feeds are not the
/// same bytes, so every one is read once.
pub(super) fn continues_a_line(bytes: &[u8], at: usize) -> bool {
    bytes.get(at) == Some(&b'\n')
        && !bytes
            .get(..at)
            .unwrap_or_default()
            .iter()
            .rev()
            .take_while(|&&b| b == b'\\')
            .count()
            .is_multiple_of(2)
}
/// What a shell runs behind one separator, as far as shape 10 reads it.
#[derive(Clone, Copy, Debug)]
pub(super) enum Behind {
    /// The command word, behind the prefixes.
    Word(CommandWord),
    /// The prefixes were cut (see [`Prefixes::cut`]): what stands behind them
    /// counts as a command name the shape matches.
    Cut,
}

/// The state the prefix runs of one walk share: one walk of one shape over
/// one value, which asks for its starts in increasing order. A scan is
/// created by its walk and never shared with another.
#[derive(Default)]
pub(in crate::checks) struct PrefixScan {
    /// One past the furthest byte a long run of this walk read.
    floor: Cell<usize>,
    /// The start and result of the most recent long run.
    last: Cell<Option<(usize, Prefixes)>>,
}

/// The command word behind the separator at `separator`, past the spaces and
/// tabs behind it and the prefixes in front of the command; or that the
/// prefixes were cut; or `None` when what stands there cannot be a command
/// name. `scan` is the walk's (see [`PrefixScan`]).
pub(super) fn after_separator(bytes: &[u8], separator: usize, scan: &PrefixScan) -> Option<Behind> {
    let start = separator + 1 + blanks(bytes, separator + 1);
    let prefixes = skip_prefixes(bytes, start, scan);
    if prefixes.cut {
        return Some(Behind::Cut);
    }
    let mut word = read_command_word(bytes, prefixes.end)?;
    word.in_subshell = prefixes.in_subshell;
    Some(Behind::Word(word))
}

/// The command behind the prefixes that start at `start` (the first byte
/// behind a separator and its spaces and tabs), for shapes 11 to 13, which
/// ask the command of shapes 8, 4 and 5, of RCE-001's base pattern and of
/// shape 7 there: where the prefixes end, whether a subshell `(` was among
/// them, whether they were read through text that is no shell command line,
/// and whether they were cut. `None` when no prefix starts at `start` and
/// they were not cut: those shapes read the command there themselves.
/// `scan` is the walk's (see [`PrefixScan`]).
pub(in crate::checks) fn behind_prefixes(bytes: &[u8], start: usize, scan: &PrefixScan) -> Option<Prefixes> {
    let prefixes = skip_prefixes(bytes, start, scan);
    (prefixes.end > start || prefixes.cut).then_some(prefixes)
}

/// Where the prefixes in front of a command end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::checks) struct Prefixes {
    /// The offset of the command word.
    pub(in crate::checks) end: usize,
    /// A subshell `(` was among the prefixes, so its `)` may end the command.
    pub(in crate::checks) in_subshell: bool,
    /// The prefixes were read through a JSON line break read undecoded or the
    /// boundary between two strings of a list in code (see the module
    /// documentation): shapes 11 to 13 ask a command with an argument behind
    /// them.
    pub(in crate::checks) through_code: bool,
    /// The run was cut (see the module documentation): it crossed more
    /// separator bytes than the allowance, where an earlier long run of the
    /// walk read. Nothing behind it was read, and every shape counts what
    /// stands there as a command it matches.
    pub(in crate::checks) cut: bool,
}

/// What kind of prefix a token is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Prefix {
    Subshell,
    /// A brace group, `!`, an assignment or a redirection.
    Other,
    /// A prefix word other than `command`: options may follow.
    Word,
    /// The prefix word `command`: options may follow, and one that holds a
    /// `v` or `V` makes it describe the command instead of running it.
    Command,
    /// An option of the prefix word in front: more options may follow.
    Option,
}

/// The crossings of one run: how many it may still take in its fast part,
/// whether it reads on in its long part or was cut, the floor of its walk
/// when it started, and the furthest byte it read.
#[derive(Clone, Copy)]
struct Separators {
    left: usize,
    /// Past the allowance, at or past the floor: read on without counting.
    long: bool,
    /// Past the allowance before the floor.
    cut: bool,
    /// The walk's floor when the run started.
    floor: usize,
    /// The furthest offset read, peeks included.
    furthest: usize,
}

impl Separators {
    /// Take `count` crossings, the last of them at `at`. `None` only when the
    /// run is cut there.
    const fn take(&mut self, count: usize, at: usize) -> Option<()> {
        if self.long || count == 0 {
            return Some(());
        }
        if let Some(left) = self.left.checked_sub(count) {
            self.left = left;
        } else if at < self.floor {
            self.cut = true;
            return None;
        } else {
            self.long = true;
        }
        Some(())
    }
}

/// The reader of one prefix run. Every byte the run inspects is read through
/// [`Run::byte`], which records the furthest offset read, so a long run's
/// floor covers all it read.
#[derive(Clone, Copy)]
struct Run<'a> {
    bytes: &'a [u8],
    separators: Separators,
    /// Read through text that is no shell command line.
    through_code: bool,
}

impl Run<'_> {
    /// The byte at `at`, recorded as read.
    fn byte(&mut self, at: usize) -> Option<u8> {
        self.separators.furthest = self.separators.furthest.max(at);
        self.bytes.get(at).copied()
    }

    /// Whether `text` stands at `at`, read up to the first byte that differs.
    fn holds(&mut self, at: usize, text: &[u8]) -> bool {
        text.iter().enumerate().all(|(i, &b)| self.byte(at + i) == Some(b))
    }

    /// The number of bytes from `at` that `class` holds.
    fn count(&mut self, at: usize, class: impl Fn(u8) -> bool) -> usize {
        let mut end = at;
        while self.byte(end).is_some_and(&class) {
            end += 1;
        }
        end - at
    }

    /// The number of spaces and tabs from `at`.
    fn blanks(&mut self, at: usize) -> usize {
        self.count(at, |b| b == b' ' || b == b'\t')
    }

    /// Take one crossing at `at`; `None` when the run is cut there.
    const fn cross(&mut self, at: usize) -> Option<()> {
        self.separators.take(1, at)
    }
}

/// Skip the prefixes from `start`, with no cap on their number or length,
/// taking crossings as the module documentation says. A repeat of the start
/// of the walk's most recent long run is answered from `scan`.
fn skip_prefixes(bytes: &[u8], start: usize, scan: &PrefixScan) -> Prefixes {
    if let Some((at, found)) = scan.last.get()
        && at == start
    {
        return found;
    }
    let mut prefixes = Prefixes {
        end: start,
        in_subshell: false,
        through_code: false,
        cut: false,
    };
    // The prefix word whose options may follow.
    let mut options_of = None;
    let mut run = Run {
        bytes,
        separators: Separators {
            left: PREFIX_SEPARATOR_ALLOWANCE,
            long: false,
            cut: false,
            floor: scan.floor.get(),
            furthest: start,
        },
        through_code: false,
    };
    loop {
        let mut attempt = run;
        let Some((end, kind)) = prefix_token(&mut attempt, prefixes.end, options_of) else {
            // The rejected token's reading counts toward the run: its
            // crossings, a cut among them, and the bytes it read.
            run.separators = attempt.separators;
            prefixes.cut = attempt.separators.cut;
            break;
        };
        run = attempt;
        prefixes.end = end;
        prefixes.in_subshell |= kind == Prefix::Subshell;
        prefixes.through_code = run.through_code;
        options_of = match kind {
            Prefix::Word | Prefix::Command => Some(kind),
            Prefix::Option => options_of,
            Prefix::Subshell | Prefix::Other => None,
        };
    }
    if run.separators.long && !prefixes.cut {
        scan.floor
            .set(scan.floor.get().max(run.separators.furthest.saturating_add(1)));
        scan.last.set(Some((start, prefixes)));
    }
    prefixes
}

/// The prefix that starts at `at`, with the blanks behind it: where it ends
/// and what it is. Every prefix but `(` needs a space or tab behind it.
/// `options_of` is the prefix word whose options may follow, if any. `None`
/// where no prefix starts, at an option that makes `command` describe the
/// command behind it, and where the run is cut.
fn prefix_token(run: &mut Run<'_>, at: usize, options_of: Option<Prefix>) -> Option<(usize, Prefix)> {
    let (end, kind) = match run.byte(at)? {
        b'(' => return Some((at + 1 + run.blanks(at + 1), Prefix::Subshell)),
        b'{' if !matches!(run.byte(at + 1), Some(b' ' | b'\t')) => (redirection_end(run, at)?, Prefix::Other),
        b'{' | b'!' => (at + 1, Prefix::Other),
        b'0'..=b'9' | b'<' | b'>' => (redirection_end(run, at)?, Prefix::Other),
        b'-' if options_of.is_some() => {
            let end = option_end(run, at)?;
            let mut describes = false;
            for i in at..end {
                match run.byte(i) {
                    Some(b' ' | b'\t') | None => break,
                    Some(b'v' | b'V') => describes = true,
                    Some(_) => {}
                }
            }
            if options_of == Some(Prefix::Command) && describes {
                return None;
            }
            (end, Prefix::Option)
        }
        b'A'..=b'Z' | b'a'..=b'z' | b'_' => name_token_end(run, at)?,
        _ => return None,
    };
    let blank = run.blanks(end);
    (blank > 0).then_some((end + blank, kind))
}

/// An assignment word (`NAME=value`, `NAME+=value`) or a prefix word that
/// starts at `at`: where it ends and what it is.
fn name_token_end(run: &mut Run<'_>, at: usize) -> Option<(usize, Prefix)> {
    let name_end = at + run.count(at, is_word);
    match run.byte(name_end) {
        Some(b'=') => return Some((shell_word_end(run, name_end + 1)?, Prefix::Other)),
        Some(b'+') if run.byte(name_end + 1) == Some(b'=') => {
            return Some((shell_word_end(run, name_end + 2)?, Prefix::Other));
        }
        _ => {}
    }
    let is = |run: &mut Run<'_>, word: &[u8]| name_end - at == word.len() && run.holds(at, word);
    if is(run, b"command") {
        Some((name_end, Prefix::Command))
    } else if PREFIX_WORDS.iter().any(|word| is(run, word)) {
        Some((name_end, Prefix::Word))
    } else {
        None
    }
}

/// A redirection that starts at `at`: an optional descriptor (a number, or a
/// name in braces: `{fd}`), an operator, optional spaces and tabs, and a
/// target word. Where it ends.
fn redirection_end(run: &mut Run<'_>, at: usize) -> Option<usize> {
    let op = if run.byte(at) == Some(b'{') {
        let name = at + 1;
        let name_end = name + run.count(name, is_word);
        let first = run.byte(name)?;
        (name_end > name && !first.is_ascii_digit() && run.byte(name_end) == Some(b'}')).then_some(name_end + 1)?
    } else {
        at + run.count(at, |b| b.is_ascii_digit())
    };
    let operator = REDIRECTIONS.into_iter().find(|operator| run.holds(op, operator))?;
    for (i, &b) in operator.iter().enumerate() {
        if is_separator(b) {
            run.cross(op + i)?;
        }
    }
    let after = op + operator.len();
    let target = after + run.blanks(after);
    shell_word_end(run, target).filter(|&end| end > target)
}

/// An option of a prefix word that starts at `at` (a word that starts with
/// `-`), with its argument if it takes one. Where it ends.
fn option_end(run: &mut Run<'_>, at: usize) -> Option<usize> {
    let end = shell_word_end(run, at)?;
    let takes_an_argument = OPTIONS_WITH_AN_ARGUMENT
        .iter()
        .any(|option| end - at == option.len() && run.holds(at, option));
    if !takes_an_argument {
        return Some(end);
    }
    let argument = end + run.blanks(end);
    shell_word_end(run, argument).filter(|&arg_end| argument > end && arg_end > argument)
}

/// The end of the shell word (an assignment value, a redirection target, an
/// option) that starts at `at`: unquoted bytes up to a blank or an operator
/// byte, with quoted parts and escapes read whole. The word may be empty.
/// `None` when a quote does not close, or an escape does not end, within the
/// value, or where the run is cut. A JSON line break read undecoded (a run
/// of backslashes in front of an `n` or `r`) is read through and marks the
/// run [`Run::through_code`].
fn shell_word_end(run: &mut Run<'_>, mut at: usize) -> Option<usize> {
    loop {
        match run.byte(at) {
            None | Some(b' ' | b'\t' | b'\n' | b'\r' | b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>' | b'`') => {
                return Some(at);
            }
            Some(b'\\') => {
                let backslashes = run.count(at, |b| b == b'\\');
                at += backslashes;
                let behind = run.byte(at);
                if matches!(behind, Some(b'n' | b'r')) {
                    run.through_code = true;
                }
                // Backslashes escape one another in pairs; an odd one left
                // over escapes the byte behind the run.
                if backslashes % 2 == 1 {
                    if is_separator(behind?) {
                        run.cross(at)?;
                    }
                    at += 1;
                }
            }
            Some(b'\'') => at = quoted_part_end(run, at + 1, b'\'', false)?,
            Some(b'"') => at = quoted_part_end(run, at + 1, b'"', true)?,
            Some(b'$') if run.byte(at + 1) == Some(b'\'') => at = quoted_part_end(run, at + 2, b'\'', true)?,
            Some(_) => at += 1,
        }
    }
}

/// The offset behind the quoted part of a shell word whose text starts at
/// `from` and that `quote` closes. `None` when it does not close within the
/// value, or where the run is cut. The boundary between two strings of a list
/// (a part that holds bytes but no word character, with more of the word
/// behind it, not the word's end or another quoted part: `'`, `"`, `$'`,
/// `$"`) is read through and marks the run [`Run::through_code`].
fn quoted_part_end(run: &mut Run<'_>, from: usize, quote: u8, escapes: bool) -> Option<usize> {
    let (close, holds_a_word_byte) = closing_quote(run, from, quote, escapes)?;
    let end = close + 1;
    let code = close > from && !holds_a_word_byte;
    if code {
        let runs_on = match run.byte(end) {
            None
            | Some(
                b' ' | b'\t' | b'\n' | b'\r' | b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>' | b'`' | b'\'' | b'"',
            ) => false,
            Some(b'$') => !matches!(run.byte(end + 1), Some(b'\'' | b'"')),
            Some(_) => true,
        };
        run.through_code |= runs_on;
    }
    Some(end)
}

/// The offset of the `quote` that closes a quoted part whose text starts at
/// `from`, a backslash escaping the byte behind it when `escapes` holds, and
/// whether the part's bytes hold a word character. `None` when it does not
/// close within the value, or where the run is cut.
fn closing_quote(run: &mut Run<'_>, from: usize, quote: u8, escapes: bool) -> Option<(usize, bool)> {
    let mut at = from;
    let mut holds_a_word_byte = false;
    loop {
        let b = run.byte(at)?;
        if b == quote {
            return Some((at, holds_a_word_byte));
        }
        let escape = escapes && b == b'\\';
        let (quoted, quoted_at) = if escape { (run.byte(at + 1)?, at + 1) } else { (b, at) };
        holds_a_word_byte |= is_word(b) || is_word(quoted);
        if is_separator(quoted) {
            run.cross(quoted_at)?;
        }
        at += if escape { 2 } else { 1 };
    }
}

/// The command word being read: its name bytes so far, and what was removed.
#[derive(Clone, Copy, Default)]
struct Reading {
    name: [u8; MAX_NAME_LEN],
    len: usize,
    /// Name bytes outside any quotes.
    bare: usize,
    /// Quoted parts (`'…'`, `"…"`, `$'…'`, `$"…"`), empty ones included.
    quoted_parts: usize,
    /// Backslashes removed in front of word characters.
    escapes: usize,
    /// The word starts with a backslash in front of `b`, `f`, `n`, `r` or `t`.
    json_escape_first: bool,
    /// An ANSI-C escape, a line continuation, an empty expansion, an empty
    /// backtick pair or a caret was removed.
    hidden: bool,
}

impl Reading {
    /// Add a name byte; `None` when the word grows past the longest name.
    fn push(&mut self, b: u8) -> Option<()> {
        *self.name.get_mut(self.len)? = b;
        self.len += 1;
        Some(())
    }

    /// The word, ended at `end`.
    const fn finish(self, end: usize) -> CommandWord {
        let disguise = if self.hidden || self.quoted_parts > 1 || (self.quoted_parts == 1 && self.bare > 0) {
            Disguise::Hidden
        } else if self.quoted_parts == 1 {
            Disguise::WholeQuoted
        } else if self.escapes > 0 {
            Disguise::Escaped
        } else {
            Disguise::Plain
        };
        CommandWord {
            name: self.name,
            len: self.len,
            disguise,
            end,
            in_subshell: false,
            json_escape_first: self.json_escape_first && matches!(disguise, Disguise::Escaped),
        }
    }
}

/// What a double-quoted part turned out to be.
enum DoubleQuoted {
    /// A part a command name can stand in, added to the word; the offset
    /// behind its closing quote.
    Read(usize, Reading),
    /// A part that makes the word longer than any command name.
    TooLong,
    /// Not such a part: it holds something else, or it does not close.
    Other,
}

/// The command word that starts at `start`, read up to the byte that ends it,
/// or `None` when it cannot be a command name.
///
/// The word ends where a shell ends it: at the end of the value, a space,
/// tab, line break, `;`, `&`, `|`, `(`, `)`, `<`, `>` or backtick (an empty
/// backtick pair between two word characters excepted). It also ends at a
/// `"` that opens no part a command name can stand in, and at a backslash in
/// front of a byte that is neither a word character nor a line feed: Lane 1
/// reads a JSON body undecoded, so that is the end of the JSON string the
/// value sits in (`{"q":"x;'id'"}`, `{"q":"x;'id'\"…"}`). Any other byte (a
/// `.`, `=`, `-`, `/`, a non-ASCII char, a `'` part that holds anything but
/// word characters) makes the word one that is no command name.
fn read_command_word(bytes: &[u8], start: usize) -> Option<CommandWord> {
    let mut word = Reading::default();
    let mut at = start;
    loop {
        let Some(&b) = bytes.get(at) else {
            return Some(word.finish(at));
        };
        match b {
            _ if is_word(b) => {
                word.push(b)?;
                word.bare += 1;
                at += 1;
            }
            b' ' | b'\t' | b'\n' | b'\r' | b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>' => {
                return Some(word.finish(at));
            }
            b'\\' => match bytes.get(at + 1) {
                Some(b'\n') => {
                    word.hidden = true;
                    at += 2;
                }
                Some(&c) if is_word(c) => {
                    word.push(c)?;
                    word.bare += 1;
                    word.escapes += 1;
                    word.json_escape_first |= at == start && matches!(c, b'b' | b'f' | b'n' | b'r' | b't');
                    at += 2;
                }
                _ => return Some(word.finish(at)),
            },
            b'\'' => {
                at = single_quoted(bytes, at + 1, &mut word)?;
                word.quoted_parts += 1;
            }
            b'"' => match double_quoted(bytes, at + 1, word) {
                DoubleQuoted::Read(end, read) => {
                    word = read;
                    word.quoted_parts += 1;
                    at = end;
                }
                DoubleQuoted::TooLong => return None,
                DoubleQuoted::Other => return Some(word.finish(at)),
            },
            b'$' => match bytes.get(at + 1) {
                Some(b'\'') => {
                    at = ansi_c_quoted(bytes, at + 2, &mut word)?;
                    word.quoted_parts += 1;
                }
                Some(b'"') => {
                    let DoubleQuoted::Read(end, read) = double_quoted(bytes, at + 2, word) else {
                        return None;
                    };
                    word = read;
                    word.quoted_parts += 1;
                    at = end;
                }
                _ => {
                    at += empty_expansion_len(bytes, at)?;
                    word.hidden = true;
                }
            },
            b'`' => {
                if bytes.get(at + 1) != Some(&b'`')
                    || !word_byte_at(bytes, at.checked_sub(1))
                    || !word_byte_at(bytes, Some(at + 2))
                {
                    return Some(word.finish(at));
                }
                word.hidden = true;
                at += 2;
            }
            b'^' if word_byte_at(bytes, at.checked_sub(1)) && word_byte_at(bytes, Some(at + 1)) => {
                word.hidden = true;
                at += 1;
            }
            _ => return None,
        }
    }
}

/// A single-quoted part whose text starts at `from`: word characters only up
/// to the closing quote, added to `word`. The offset behind the closing quote.
fn single_quoted(bytes: &[u8], from: usize, word: &mut Reading) -> Option<usize> {
    let mut at = from;
    loop {
        match *bytes.get(at)? {
            b'\'' => return Some(at + 1),
            b if is_word(b) => word.push(b)?,
            _ => return None,
        }
        at += 1;
    }
}

/// A double-quoted part whose text starts at `from`: word characters, empty
/// expansions and line continuations up to the closing quote, added to a copy
/// of `word`.
fn double_quoted(bytes: &[u8], from: usize, mut word: Reading) -> DoubleQuoted {
    let mut too_long = false;
    let mut at = from;
    loop {
        match bytes.get(at) {
            Some(b'"') if too_long => return DoubleQuoted::TooLong,
            Some(b'"') => return DoubleQuoted::Read(at + 1, word),
            Some(&b) if is_word(b) => {
                too_long |= word.push(b).is_none();
                at += 1;
            }
            Some(b'\\') if bytes.get(at + 1) == Some(&b'\n') => {
                word.hidden = true;
                at += 2;
            }
            Some(b'$') => match empty_expansion_len(bytes, at) {
                Some(len) => {
                    word.hidden = true;
                    at += len;
                }
                None => return DoubleQuoted::Other,
            },
            _ => return DoubleQuoted::Other,
        }
    }
}

/// An ANSI-C quoted part whose text starts at `from` (behind `$'`): word
/// characters and the escapes that stand for one (`\x77`, `\167`, `w`,
/// `\U00000077`) up to the closing quote, added to `word`. The offset behind
/// the closing quote.
fn ansi_c_quoted(bytes: &[u8], from: usize, word: &mut Reading) -> Option<usize> {
    let mut at = from;
    loop {
        match *bytes.get(at)? {
            b'\'' => return Some(at + 1),
            b if is_word(b) => {
                word.push(b)?;
                at += 1;
            }
            b'\\' => {
                let (value, len) = ansi_c_escape(bytes.get(at + 1..).unwrap_or_default())?;
                word.push(u8::try_from(value).ok().filter(|&b| is_word(b))?)?;
                word.hidden = true;
                at += 1 + len;
            }
            _ => return None,
        }
    }
}

/// The code point of the numeric ANSI-C escape that `text` (behind its
/// backslash) starts with, and the escape's length: `x` and one or two hex
/// digits, one to three octal digits, `u` and one to four hex digits, `U` and
/// one to eight hex digits. `None` for any other escape: none of them stands
/// for a word character.
fn ansi_c_escape(text: &[u8]) -> Option<(u32, usize)> {
    let (radix, skip, most) = match text.first()? {
        b'x' => (16, 1, 2),
        b'u' => (16, 1, 4),
        b'U' => (16, 1, 8),
        b'0'..=b'7' => (8, 0, 3),
        _ => return None,
    };
    // At most eight hex digits: the value fits a u32.
    let (mut value, mut count) = (0_u32, 0);
    for digit in text
        .get(skip..)
        .unwrap_or_default()
        .iter()
        .take(most)
        .map_while(|&b| char::from(b).to_digit(radix))
    {
        value = value.saturating_mul(radix).saturating_add(digit);
        count += 1;
    }
    (count > 0).then_some((value, skip + count))
}

/// The length of the empty expansion that starts at `at` (on its `$`), or
/// `None` for any other: `$@`, `$*`, `$!`, `$1` to `$9`, `$()`, `${}`, and
/// the braced forms RCE-001's quote-removal copy drops (`${1}`, `${@}`, …).
fn empty_expansion_len(bytes: &[u8], at: usize) -> Option<usize> {
    let text = bytes.get(at..).unwrap_or_default();
    match text {
        [b'$', b'@' | b'*' | b'!' | b'1'..=b'9', ..] => Some(2),
        [b'$', b'(', b')', ..] | [b'$', b'{', b'}', ..] => Some(3),
        [b'$', b'{', ..] => Some(super::empty_braced_parameter(text)).filter(|&len| len > 0),
        _ => None,
    }
}

/// Whether the byte at `at` is a word character (`[A-Za-z0-9_]`).
fn word_byte_at(bytes: &[u8], at: Option<usize>) -> bool {
    at.and_then(|at| bytes.get(at)).copied().is_some_and(is_word)
}

const fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// A byte shape 10 reads a command behind.
const fn is_separator(b: u8) -> bool {
    matches!(b, b';' | b'&' | b'|' | b'`' | b'\r' | b'\n')
}

/// The number of spaces and tabs that start `bytes[from..]`.
fn blanks(bytes: &[u8], from: usize) -> usize {
    bytes
        .get(from..)
        .unwrap_or_default()
        .iter()
        .take_while(|&&b| b == b' ' || b == b'\t')
        .count()
}

#[cfg(test)]
mod tests {
    use super::{
        Behind, CommandWord, Disguise, PREFIX_SEPARATOR_ALLOWANCE, PrefixScan, Prefixes, after_separator,
        behind_prefixes, continues_a_line,
    };

    /// The command word shape 10 reads behind the first byte of `value` (its
    /// separator), unless the prefixes are cut.
    fn command_word(value: &str) -> Option<CommandWord> {
        match after_separator(value.as_bytes(), 0, &PrefixScan::default()) {
            Some(Behind::Word(word)) => Some(word),
            Some(Behind::Cut) | None => None,
        }
    }

    /// The command word behind the first byte of `value` (its separator).
    fn word(value: &str) -> Option<(String, Disguise, bool)> {
        command_word(value).map(|w| (w.name().to_string(), w.disguise, w.in_subshell))
    }

    /// Whether shape 10 finds the prefixes behind the first byte of `value`
    /// cut.
    fn cut(value: &str) -> bool {
        matches!(
            after_separator(value.as_bytes(), 0, &PrefixScan::default()),
            Some(Behind::Cut)
        )
    }

    /// What shapes 11 to 13 find behind the prefixes from the start of
    /// `value`, read by a walk of their own.
    fn prefixes(value: &str) -> Option<Prefixes> {
        behind_prefixes(value.as_bytes(), 0, &PrefixScan::default())
    }

    /// Where shapes 11 to 13 find the prefixes from the start of `value` end,
    /// and whether they were cut.
    fn plain(value: &str) -> Option<(usize, bool)> {
        prefixes(value).map(|p| (p.end, p.cut))
    }

    fn hidden(value: &str) -> Option<String> {
        written(value, Disguise::Hidden)
    }

    fn escaped(value: &str) -> Option<String> {
        written(value, Disguise::Escaped)
    }

    fn written(value: &str, disguise: Disguise) -> Option<String> {
        word(value).filter(|(_, d, _)| *d == disguise).map(|(n, _, _)| n)
    }

    #[test]
    fn the_command_behind_prefixes_is_found() {
        let behind = |value: &str| prefixes(value).map(|p| (p.end, p.in_subshell));
        assert_eq!(behind("x=1 id"), Some((4, false)));
        assert_eq!(behind("(id)"), Some((1, true)));
        assert_eq!(behind("( ( id"), Some((4, true)));
        assert_eq!(behind("time -p env -i id"), Some((15, false)));
        assert_eq!(behind("{ ! >x id"), Some((7, false)));
        // No prefix: shape 8 reads the command there itself.
        assert_eq!(behind("id"), None);
        assert_eq!(behind("time"), None);
        assert_eq!(behind("x=1"), None);
        assert_eq!(behind("!id"), None);
        assert_eq!(behind(""), None);
        // The words among them are read as a shell reads them.
        let read = |value: &str| prefixes(value).map(|p| (p.end, p.through_code));
        assert_eq!(read("x='a;b c' id"), Some((10, false)));
        assert_eq!(read("x='a'\"b\"$'c' id"), Some((13, false)));
        assert_eq!(read("x=\"a\"b id"), Some((7, false)));
        assert_eq!(read("x=a\", \"$'b' id"), Some((12, false)));
        assert_eq!(read("x=a\"\"b id"), Some((7, false)));
        assert_eq!(read("x=a\", \" id"), Some((8, false)));
        assert_eq!(read("x=a\\; id"), Some((6, false)));
        assert_eq!(read("x=a\\\\b\\\\\\t id"), Some((11, false)));
        assert_eq!(read("x=\"a\\nb\" id"), Some((9, false)));
        // A JSON line break read undecoded and the boundary between two
        // strings of a list are read through, and marked.
        assert_eq!(read("x=a\", \"b id"), Some((9, true)));
        assert_eq!(read("x=a', 'b id"), Some((9, true)));
        assert_eq!(read("x=a$'-'b id"), Some((9, true)));
        assert_eq!(read("x=utf-8\\r\\nb id"), Some((13, true)));
        assert_eq!(read("x=utf-8\\\\r\\\\nb id"), Some((15, true)));
        assert_eq!(read("x=\\\\\\n id"), Some((7, true)));
        assert_eq!(read("x=a\", \"b y=1 id"), Some((13, true)));
        assert_eq!(read("y=1 x=a\", \"b"), Some((4, false)));
        // `command -v` and `command -V` describe the command and run none.
        assert_eq!(behind("command -v id"), Some((8, false)));
        assert_eq!(behind("command -p -V id"), Some((11, false)));
        assert_eq!(behind("command -pv id"), Some((8, false)));
        assert_eq!(behind("command -p id"), Some((11, false)));
        assert_eq!(behind("env -v id"), Some((7, false)));
        assert_eq!(behind("command env -v id"), Some((15, false)));
        assert_eq!(behind("command x=1 -v id"), Some((12, false)));
        assert_eq!(word(";command -v c'ur'l"), None);
        assert_eq!(word(";command -V c'ur'l"), None);
        assert_eq!(
            word(";command -p c'ur'l"),
            Some(("curl".to_owned(), Disguise::Hidden, false))
        );
        // Shape 10 reads them as far as a shell does.
        assert_eq!(
            word(";x=a\", \"b c'ur'l"),
            Some(("curl".to_owned(), Disguise::Hidden, false))
        );
        assert_eq!(
            word(";x=utf-8\\r\\nb c'ur'l"),
            Some(("curl".to_owned(), Disguise::Hidden, false))
        );
    }

    #[test]
    fn a_descriptor_named_in_braces_is_a_redirection() {
        let behind = |value: &str| prefixes(value).map(|p| p.end);
        assert_eq!(behind("{fd}>/dev/null id"), Some(15));
        assert_eq!(behind("{v}<&0 {w}>&2 id"), Some(14));
        assert_eq!(behind("{_x1}>>x id"), Some(9));
        assert_eq!(behind("{ {fd}>x id"), Some(9));
        // Not a name in braces right in front of an operator: no redirection.
        for value in [
            "{1}>x id",
            "{}>x id",
            "{fd} >x id",
            "{fd}x id",
            "{f-d}>x id",
            "{fd}>",
            "{fd",
        ] {
            assert_eq!(behind(value), None, "{value}");
        }
        assert_eq!(hidden(";{fd}>/dev/null c'a't x").as_deref(), Some("cat"));
    }

    #[test]
    fn prefixes_are_read_past() {
        for (value, name) in [
            (";(w'h'oami)", "whoami"),
            (";( ( ( i'd' ) ) )", "id"),
            (";{ c'u'rl x;}", "curl"),
            (";! w'g'et x", "wget"),
            (";x=1 i'd'", "id"),
            (";x+=1 i'd'", "id"),
            (";x='a;b c' y=\"d e\" z=$'\\'' w'h'oami", "whoami"),
            (";x=\\; i'd'", "id"),
            (";>x c'u'rl", "curl"),
            (";2>/dev/null w'h'oami", "whoami"),
            (";2>&1 >>x <y <<<z 3<> w i'd'", "id"),
            (";time env x=1 nohup command builtin exec i'd'", "id"),
            (";env -i -u HOME PATH=/bin w'h'oami", "whoami"),
            (";exec -a name i'd'", "id"),
            (";time -p i'd'", "id"),
            (";(time x=1 c'u'rl x)", "curl"),
            (";{ env w'g'et x;}", "wget"),
            (";>x $'\\x77'hoami", "whoami"),
            (";\t(\ti'd')", "id"),
        ] {
            assert_eq!(hidden(value).as_deref(), Some(name), "{value}");
        }
        assert_eq!(escaped(";! \\id").as_deref(), Some("id"));
    }

    #[test]
    fn a_word_is_read_through_quote_removal() {
        for (value, name) in [
            (";w'h'oami", "whoami"),
            (";w\"h\"oami", "whoami"),
            (";\\w'h'oami", "whoami"),
            (";\\i$@d", "id"),
            (";w\\\nhoami", "whoami"),
            (";w$@hoami", "whoami"),
            (";w$1hoami", "whoami"),
            (";wh$()oami", "whoami"),
            (";wh${}oami", "whoami"),
            (";w${12}hoami", "whoami"),
            (";w\"$@\"hoami", "whoami"),
            (";w``hoami", "whoami"),
            (";who^ami", "whoami"),
            (";$'\\x77'hoami", "whoami"),
            (";$'\\x69\\x64'", "id"),
            (";$'\\151\\144'", "id"),
            (";$'\\u0077'hoami", "whoami"),
            (";$'\\U00000069'd", "id"),
            (";$\"i\"d", "id"),
            (";''id", "id"),
            (";i''d", "id"),
            (";\"\"'id'", "id"),
        ] {
            assert_eq!(hidden(value).as_deref(), Some(name), "{value}");
        }
        for (value, name) in [(";\\id", "id"), (";c\\u\\r\\l", "curl"), (";\\nc x", "nc")] {
            assert_eq!(escaped(value).as_deref(), Some(name), "{value}");
        }
    }

    #[test]
    fn a_word_that_starts_with_a_json_escape_is_marked() {
        let first = |value: &str| command_word(value).map(|w| w.json_escape_first);
        for value in [";\\nc", ";\\rm", ";\\tar", ";\\bash", ";\\fish", "; \\nc", ";x=1 \\nc"] {
            assert_eq!(first(value), Some(true), "{value}");
        }
        for value in [";\\id", ";c\\n", ";n\\c", ";\\n'c'", ";'nc'", ";nc"] {
            assert_eq!(first(value), Some(false), "{value}");
        }
    }

    #[test]
    fn a_word_quoted_whole_is_told_apart() {
        for value in [";'id'", ";\"id\"", ";$'id'", ";$\"id\"", "; 'whoami' x"] {
            assert!(matches!(word(value), Some((_, Disguise::WholeQuoted, _))), "{value}");
        }
        for value in [";id", "; id x", ";(id)", ";x=1 id"] {
            assert!(matches!(word(value), Some((_, Disguise::Plain, _))), "{value}");
        }
        assert!(matches!(word(";(i'd')"), Some((_, _, true))));
        assert!(matches!(word(";{ i'd';}"), Some((_, _, false))));
    }

    #[test]
    fn a_word_ends_where_a_shell_or_a_json_string_ends_it() {
        for (value, name) in [
            (";i'd' -u", "id"),
            (";i'd'\t", "id"),
            (";i'd';x", "id"),
            (";i'd'|x", "id"),
            (";i'd'&x", "id"),
            (";i'd')", "id"),
            (";i'd'>x", "id"),
            (";i'd'`", "id"),
            (";i'd'\"}", "id"),
            (";i'd'\\\"}", "id"),
        ] {
            assert_eq!(hidden(value).as_deref(), Some(name), "{value}");
        }
    }

    #[test]
    fn what_cannot_be_a_command_name_is_no_word() {
        for value in [
            ";i'd'.txt",
            ";i'd'=1",
            ";i'd'-x",
            ";i'd'/x",
            ";i'd'é",
            ";i'd",
            ";i'd x'",
            ";$'\\n'id",
            ";$'\\x2f'id",
            ";$'\\777'id",
            ";$'\\x'id",
            ";$\"x y\"id",
            ";w$(id)hoami",
            ";w$xhoami",
            ";^id",
            ";w'h'oamiwhoami",
            ";$\"whoamiwhoami\"",
            ";{id",
            ";!id",
            ";x=1",
        ] {
            assert!(word(value).is_none(), "{value}: {:?}", word(value));
        }
    }

    #[test]
    fn a_double_quote_that_opens_no_name_part_ends_the_word() {
        assert_eq!(escaped(";\\id\",\"b\":1").as_deref(), Some("id"));
        assert_eq!(escaped(";\\id\"").as_deref(), Some("id"));
        // A part that closes but makes the word too long is no command name.
        assert!(word(";\\id\"abcdefgh\"").is_none());
        assert!(word(";\"whoamiwhoami\"").is_none());
    }

    #[test]
    fn a_backtick_pair_and_a_caret_join_only_between_word_characters() {
        assert_eq!(word(";w``").map(|(n, _, _)| n).as_deref(), Some("w"));
        assert!(word(";who^").is_none());
        assert_eq!(hidden(";w``h``o``a``m``i").as_deref(), Some("whoami"));
    }

    #[test]
    fn options_follow_only_a_prefix_word() {
        assert_eq!(hidden(";env -i w'h'oami").as_deref(), Some("whoami"));
        assert!(word(";x=1 -i w'h'oami").is_none());
        assert!(word(";(-i w'h'oami)").is_none());
        // `-a` takes the next word as its argument.
        assert!(hidden(";exec -a w'h'oami").is_none());
    }

    #[test]
    fn a_prefix_needs_a_blank_behind_it() {
        assert!(word(";x=1;i'd'").is_none());
        assert!(word(";{i'd';}").is_none());
        assert!(word(";!i'd'").is_none());
        assert!(word(";>x").is_some_and(|(n, _, _)| n.is_empty()));
        assert!(word(";time").is_some_and(|(_, d, _)| d == Disguise::Plain));
    }

    /// The prefix tokens the count tests repeat: each prefix kind once.
    const PREFIX_TOKENS: [&str; 15] = [
        "x=1 ",
        "time ",
        "exec ",
        "env ",
        "nohup ",
        "command ",
        "builtin ",
        "( ",
        "(",
        "{ ",
        "! ",
        ">x ",
        "2>/dev/null ",
        "{fd}>x ",
        "env -u HOME time -p ",
    ];

    #[test]
    fn prefixes_are_read_at_any_count() {
        for token in PREFIX_TOKENS {
            for n in [1, 16, 17, 32, 100, 1_000] {
                let value = format!(";{}i'd'", token.repeat(n));
                assert_eq!(hidden(&value).as_deref(), Some("id"), "{n} x {token}");
                let value = format!("{}hello", token.repeat(n));
                assert_eq!(plain(&value), Some((value.len() - 5, false)), "{n} x {token}");
            }
        }
    }

    #[test]
    fn prefixes_are_read_at_any_length() {
        for n in [512, 513, 4_096, 65_536] {
            let bare = format!("x={}", "a".repeat(n - 2));
            let quoted = format!("x='{}'", "a b".repeat((n - 4) / 3));
            let double = format!("x=\"{}\"", "a\\\"b".repeat((n - 4) / 4));
            for assignment in [bare, quoted, double] {
                let value = format!(";{assignment} i'd'");
                assert_eq!(hidden(&value).as_deref(), Some("id"), "{n}");
                let value = format!("{assignment} hello");
                assert_eq!(plain(&value), Some((value.len() - 5, false)), "{n}");
                let value = format!("x=1 {assignment}   id");
                assert_eq!(plain(&value), Some((value.len() - 2, false)), "{n}");
            }
        }
        // A word that is no prefix: nothing follows it, or no blank, or its
        // quote never closes.
        let long = "a".repeat(4_096);
        for value in [
            format!("x={long}"),
            format!("x={long};id"),
            format!("x={long}\"id"),
            format!("x='{long} id"),
        ] {
            assert_eq!(plain(&value), None, "{value}");
            assert!(!cut(&format!(";{value}")), "{value}");
        }
        assert_eq!(plain(&format!("x=1 y={long};id")), Some((4, false)));
    }

    #[test]
    fn one_run_past_the_allowance_reads_on() {
        for n in [PREFIX_SEPARATOR_ALLOWANCE, PREFIX_SEPARATOR_ALLOWANCE + 1, 100, 2_000] {
            let quoted = format!("x='{}' ", ";".repeat(n));
            assert_eq!(hidden(&format!(";{quoted}i'd'")).as_deref(), Some("id"), "{n}");
            assert_eq!(plain(&format!("{quoted}id")), Some((quoted.len(), false)), "{n}");
            let escaped = format!("x={} ", "\\;".repeat(n));
            assert_eq!(plain(&format!("{escaped}id")), Some((escaped.len(), false)), "{n}");
        }
        for n in [PREFIX_SEPARATOR_ALLOWANCE + 1, 40, 1_000] {
            let redirections = "2>&1 ".repeat(n);
            assert_eq!(hidden(&format!(";{redirections}i'd'")).as_deref(), Some("id"), "{n}");
            let value = format!("{redirections}hello");
            assert_eq!(plain(&value), Some((value.len() - 5, false)), "{n}");
        }
        let value = format!(";( x=\"a&b\" {}id)", "2>&1 ".repeat(PREFIX_SEPARATOR_ALLOWANCE));
        assert_eq!(word(&value), Some(("id".to_owned(), Disguise::Plain, true)));
        // A word past the allowance that is no prefix is no prefix still.
        assert_eq!(plain(&format!("x='{}'", "|".repeat(100))), None);
        assert_eq!(plain(&format!("x={};id", "\\;".repeat(100))), None);
    }

    #[test]
    fn an_overlapping_run_past_the_allowance_is_cut() {
        let tokens = 12;
        let value = format!(";{}hello", "x=\\; ".repeat(tokens));
        let bytes = value.as_bytes();
        let scan = PrefixScan::default();
        let token_start = |k: usize| 1 + 5 * k;
        // The first start reads on, past the allowance, to `hello`.
        let first = behind_prefixes(bytes, token_start(0), &scan);
        assert_eq!(first.map(|p| (p.end, p.cut)), Some((value.len() - 5, false)));
        // Behind the first escaped `;`, a run whose ninth crossing lies where
        // the first run read is cut.
        let inner = behind_prefixes(bytes, token_start(1), &scan);
        assert_eq!(inner.map(|p| p.cut), Some(true));
        // Behind the fifth, seven crossings are left: read exactly.
        let late = behind_prefixes(bytes, token_start(5), &scan);
        assert_eq!(late.map(|p| (p.end, p.cut)), Some((value.len() - 5, false)));
        // Shape 10's walk counts a cut as a command.
        let scan = PrefixScan::default();
        assert!(matches!(after_separator(bytes, 0, &scan), Some(Behind::Word(_))));
        assert!(matches!(after_separator(bytes, 4, &scan), Some(Behind::Cut)));
        // Each walk has a floor of its own.
        assert_eq!(
            plain(&value[token_start(1)..]),
            Some((value.len() - 5 - token_start(1), false))
        );
    }

    #[test]
    fn a_rejected_token_counts_toward_the_floor() {
        // The first run reads on in its first token, then reads the second,
        // whose quote never closes, to the end: its floor lies past all of it.
        let inner = format!("{} hello", "w=\\;".repeat(PREFIX_SEPARATOR_ALLOWANCE + 1));
        let value = format!("{} y='z ;{inner}", "x=\\;".repeat(PREFIX_SEPARATOR_ALLOWANCE + 1));
        let bytes = value.as_bytes();
        let scan = PrefixScan::default();
        let first = behind_prefixes(bytes, 0, &scan).map(|p| (p.end, p.cut));
        assert_eq!(first, Some((4 * (PREFIX_SEPARATOR_ALLOWANCE + 1) + 1, false)));
        let start = value.len() - inner.len();
        assert_eq!(behind_prefixes(bytes, start, &scan).map(|p| p.cut), Some(true));
        // Read by a walk of its own, the same run reads on.
        assert_eq!(
            behind_prefixes(bytes, start, &PrefixScan::default()).map(|p| (p.end, p.cut)),
            Some((value.len() - 5, false))
        );
    }

    #[test]
    fn the_same_start_twice_is_answered_alike() {
        let value = format!("{}id", "x=\\; ".repeat(12));
        let scan = PrefixScan::default();
        let first = behind_prefixes(value.as_bytes(), 0, &scan);
        let again = behind_prefixes(value.as_bytes(), 0, &scan);
        assert_eq!(first, again);
        assert_eq!(first.map(|p| (p.end, p.cut)), Some((value.len() - 2, false)));
        assert_eq!(first, behind_prefixes(value.as_bytes(), 0, &PrefixScan::default()));
    }

    #[test]
    fn a_describing_command_ends_the_prefixes_at_any_depth() {
        let value = format!(";{}command -v i'd'", "x=1 ".repeat(100));
        assert!(!cut(&value));
        assert!(word(&value).is_none());
        let value = format!("{}command -v id", "x=1 ".repeat(100));
        assert_eq!(plain(&value), Some((value.len() - 5, false)));
        let value = format!("{}-v id", "command -p ".repeat(100));
        assert_eq!(plain(&value), Some((value.len() - 5, false)));
    }

    #[test]
    fn a_line_feed_behind_an_odd_run_of_backslashes_continues_the_line() {
        assert!(continues_a_line(b"a\\\nb", 2));
        assert!(!continues_a_line(b"a\\\\\nb", 3));
        assert!(continues_a_line(b"\\\\\\\n", 3));
        assert!(!continues_a_line(b"a\nb", 1));
        assert!(!continues_a_line(b"a\\;b", 2));
    }
}
