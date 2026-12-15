//! The command word of RCE-001 shapes 10 (B109), 11 to 13 (B111) and 14
//! (B115): what a shell runs behind a separator once it has read past the
//! prefixes in front of a command, and how that word was written.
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
//! * the words of [`COMMAND_RUNNERS`] (B115), which run the command behind
//!   them: the builtins `time`, `exec`, `command`, `builtin` and `eval`,
//!   programs that execute their operands (`env`, `nohup`, `nice`, `sudo`,
//!   `timeout`, `xargs`, …), and the shell's reserved words that a command
//!   may follow (`if`, `then`, `do`, …). Each is read with its own grammar:
//!   its options (an option that takes an argument takes the next word, or
//!   the rest of its cluster), its operands in front of the command
//!   (`timeout 5`, `chroot /srv`), and a command written as one quoted
//!   string (`su -c 'id'`, `eval "id"`), which is stepped into: the command
//!   is read behind the opening quote, and the closing quote ends it
//!   ([`Prefixes::in_string`], [`Prefixes::rest`]).
//!
//! An option that makes a runner describe or inspect the command behind it
//! instead of running it (`command -v curl >/dev/null` in a CI script,
//! `sudo -l`) ends the prefixes in front of it, and no command is read
//! there. Two reserved-word rules keep code in other languages clean (gate
//! G-RW of the B115 design): a `(` right behind `if`, `elif`, `while` or
//! `until` ends the prefixes instead of opening a subshell (`if (x)` in C),
//! and `until` and `else` are read only in front of a disguised command
//! name, by shape 10 (`repeat x; until y;` in Pascal).
//!
//! For shapes 11 to 14, [`behind_prefixes`] skips them, and shape 8's tail,
//! or the command of shape 4 or 5, of RCE-001's base pattern or of shape 7,
//! is asked of the command written plainly behind them. For shape 10,
//! [`after_separator`] skips them, then reads the command word the way a
//! shell removes its quotes: single and double quotes, ANSI-C quotes
//! (`$'\x77'`, octal, `\u` and `\U` escapes), backslash escapes, line
//! continuations, the empty expansions RCE-001's quote-removal copy drops
//! (`$@`, `$1`, `$()`, `${}`, …), and, between two word characters, an empty
//! backtick pair, `cmd.exe`'s caret and a braced named parameter with no
//! operator (`who${x}ami`: unset, it expands to nothing). A brace term a
//! shell expands (`{a,b}`, `{1..3}`) is read to the first word of its
//! expansion; a word written whole as one comma term (`{cat,/etc/x}`) is
//! marked ([`CommandWord::list`]), and shape 10 asks of it what rule 4 of
//! the design asks.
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
//! * C5: so each walk is O(n), and shapes 10 to 14 run eight walks.
//!
//! Runner words, their options, operands and the opening quote of a command
//! string are prefix tokens like the others, read under the same allowance,
//! floor and cut: C1 to C5 never depended on the kind of a token. The end of
//! a command string is looked for at most [`STRING_END_REACH`] bytes behind
//! the command, once per test.
//!
//! The command word shape 10 reads is one of those tests: it starts where a
//! run ends and is read until it can no longer be a command name, a byte no
//! command name holds or more than [`MAX_NAME_LEN`] name bytes. It holds no
//! separator but a line continuation's line feed, which is no separator
//! here, and a backtick pair, which needs a word character on both sides.
//! Its brace terms are read in two linear passes over the word: pass 1
//! matches each unquoted `{` with its `}` on a stack and classifies the pair
//! once, pass 2 reads the first word and jumps over the rest of each term.
//! Skipped brace bytes are no name bytes, so the word still ends at
//! [`MAX_NAME_LEN`] name bytes. Pass 1 reads from the word's first `{` to
//! the end of the shell word, and runs at most as often as the word is
//! tested (C4); the walk's buffer is reused, so a word allocates nothing once
//! the buffer has grown.

use std::cell::Cell;

/// How many crossings (separator bytes read inside the prefixes) a run takes
/// in its fast part: past them it reads on only from the floor of its walk
/// (see the module documentation).
pub(super) const PREFIX_SEPARATOR_ALLOWANCE: usize = 8;

/// The longest command name RCE-001 asks for (`passthru`).
const MAX_NAME_LEN: usize = 8;

/// A word that runs the command behind it (B115), with its grammar: a shell
/// builtin or reserved word, or a program that executes its operands.
pub(super) struct Runner {
    /// The word.
    name: &'static [u8],
    /// Its options that take an argument, short (`-n`) and long (`--signal`).
    /// An option not listed is read as a flag.
    with_argument: &'static [&'static [u8]],
    /// The operands it reads in front of the command (`timeout 5 id`).
    operands: u8,
    /// Its options that make it describe or inspect a command instead of
    /// running one (`command -v`, `sudo -l`): the prefixes end in front of
    /// them.
    describing: &'static [&'static [u8]],
    /// Its options whose argument is the command, as one string
    /// (`su -c 'id'`, `env -S 'id'`).
    command_string: &'static [&'static [u8]],
    /// Its first operand is the command as one string when it is quoted
    /// (`eval 'id'`).
    string_operand: bool,
    /// A reserved word whose condition a C-family language writes in
    /// parentheses (`if (`, `while (`): a `(` right behind it ends the
    /// prefixes instead of opening a subshell (gate G-RW, fallback F1).
    condition: bool,
    /// A reserved word that code in other languages writes behind a `;`
    /// (Pascal's `until`, `else {`): read only in front of a disguised
    /// command name (shape 10), not by shapes 11 to 14 (gate G-RW, fallback
    /// F2).
    disguised_only: bool,
}

/// A runner with no options, operands or command string.
const RUNNER: Runner = Runner {
    name: b"",
    with_argument: &[],
    operands: 0,
    describing: &[],
    command_string: &[],
    string_operand: false,
    condition: false,
    disguised_only: false,
};

/// The words read past in front of a command (B111, B115). The table is
/// closed: a word outside it ends the prefixes. Each grammar follows the
/// program's usage text (GNU coreutils and util-linux, sudo, doas, findutils,
/// busybox, systemd, strace and ltrace, bash for the builtins and reserved
/// words). Sorted by name: a word is looked up by binary search.
pub(super) const COMMAND_RUNNERS: [Runner; 41] = [
    Runner {
        name: b"builtin",
        ..RUNNER
    },
    Runner {
        name: b"busybox",
        describing: &[b"--list", b"--list-full", b"--help"],
        ..RUNNER
    },
    Runner {
        name: b"chroot",
        with_argument: &[b"--userspec", b"--groups"],
        operands: 1,
        ..RUNNER
    },
    Runner {
        name: b"chrt",
        with_argument: &[
            b"-T",
            b"-P",
            b"-D",
            b"--sched-runtime",
            b"--sched-period",
            b"--sched-deadline",
        ],
        operands: 1,
        describing: &[b"-p", b"--pid", b"-m", b"--max"],
        ..RUNNER
    },
    Runner {
        name: b"command",
        describing: &[b"-v", b"-V"],
        ..RUNNER
    },
    Runner { name: b"do", ..RUNNER },
    Runner {
        name: b"doas",
        with_argument: &[b"-u", b"-C"],
        describing: &[b"-C"],
        ..RUNNER
    },
    Runner {
        name: b"elif",
        condition: true,
        ..RUNNER
    },
    Runner {
        name: b"else",
        disguised_only: true,
        ..RUNNER
    },
    Runner {
        name: b"env",
        with_argument: &[b"-u", b"-C", b"-P", b"-S", b"--unset", b"--chdir", b"--split-string"],
        command_string: &[b"-S", b"--split-string"],
        ..RUNNER
    },
    Runner {
        name: b"eval",
        string_operand: true,
        ..RUNNER
    },
    Runner {
        name: b"exec",
        with_argument: &[b"-a"],
        ..RUNNER
    },
    Runner {
        name: b"fakeroot",
        with_argument: &[b"-s", b"-i"],
        ..RUNNER
    },
    Runner {
        name: b"faketime",
        with_argument: &[b"-f"],
        operands: 1,
        ..RUNNER
    },
    Runner {
        name: b"firejail",
        ..RUNNER
    },
    Runner {
        name: b"flock",
        with_argument: &[b"-w", b"-E", b"-c", b"--timeout", b"--conflict-exit-code", b"--command"],
        operands: 1,
        command_string: &[b"-c", b"--command"],
        ..RUNNER
    },
    // Shell reserved words that a command may follow.
    Runner {
        name: b"if",
        condition: true,
        ..RUNNER
    },
    Runner {
        name: b"ionice",
        with_argument: &[b"-c", b"-n", b"-p", b"-P", b"-u", b"--class", b"--classdata"],
        describing: &[b"-p", b"-P", b"-u", b"--pid", b"--pgid", b"--uid"],
        ..RUNNER
    },
    Runner {
        name: b"ltrace",
        with_argument: &[
            b"-o", b"-e", b"-p", b"-s", b"-u", b"-E", b"-a", b"-n", b"-x", b"-l", b"-w",
        ],
        describing: &[b"-p"],
        ..RUNNER
    },
    Runner {
        name: b"nice",
        with_argument: &[b"-n", b"--adjustment"],
        ..RUNNER
    },
    Runner {
        name: b"nohup",
        ..RUNNER
    },
    Runner {
        name: b"nsenter",
        with_argument: &[b"-t", b"--target"],
        ..RUNNER
    },
    Runner {
        name: b"runuser",
        with_argument: &[
            b"-u",
            b"-g",
            b"-G",
            b"-s",
            b"-c",
            b"--user",
            b"--group",
            b"--supp-group",
            b"--shell",
            b"--command",
        ],
        command_string: &[b"-c", b"--command"],
        ..RUNNER
    },
    Runner {
        name: b"script",
        with_argument: &[
            b"-c",
            b"-E",
            b"-I",
            b"-O",
            b"-B",
            b"-T",
            b"-m",
            b"--command",
            b"--echo",
            b"--log-in",
            b"--log-out",
            b"--log-io",
            b"--log-timing",
            b"--logging-format",
        ],
        command_string: &[b"-c", b"--command"],
        ..RUNNER
    },
    Runner {
        name: b"setpriv",
        ..RUNNER
    },
    Runner {
        name: b"setsid",
        ..RUNNER
    },
    Runner {
        name: b"stdbuf",
        with_argument: &[b"-i", b"-o", b"-e", b"--input", b"--output", b"--error"],
        ..RUNNER
    },
    Runner {
        name: b"strace",
        with_argument: &[
            b"-o", b"-e", b"-p", b"-s", b"-u", b"-E", b"-P", b"-I", b"-a", b"-S", b"-X", b"-O",
        ],
        describing: &[b"-p"],
        ..RUNNER
    },
    Runner {
        name: b"su",
        with_argument: &[
            b"-s",
            b"-g",
            b"-G",
            b"-c",
            b"--shell",
            b"--group",
            b"--supp-group",
            b"--command",
        ],
        command_string: &[b"-c", b"--command"],
        ..RUNNER
    },
    Runner {
        name: b"sudo",
        with_argument: &[
            b"-u",
            b"-g",
            b"-C",
            b"-D",
            b"-h",
            b"-p",
            b"-r",
            b"-t",
            b"-T",
            b"-U",
            b"--user",
            b"--group",
            b"--close-from",
            b"--chdir",
            b"--host",
            b"--prompt",
            b"--role",
            b"--type",
            b"--command-timeout",
            b"--other-user",
        ],
        describing: &[
            b"-l",
            b"-v",
            b"-K",
            b"-k",
            b"-V",
            b"-e",
            b"--list",
            b"--validate",
            b"--remove-timestamp",
            b"--reset-timestamp",
            b"--version",
            b"--edit",
        ],
        ..RUNNER
    },
    Runner {
        name: b"systemd-run",
        with_argument: &[
            b"-p",
            b"-u",
            b"-E",
            b"-H",
            b"-M",
            b"--unit",
            b"--property",
            b"--setenv",
            b"--host",
            b"--machine",
            b"--uid",
            b"--gid",
            b"--nice",
            b"--description",
            b"--slice",
            b"--working-directory",
        ],
        ..RUNNER
    },
    Runner {
        name: b"taskset",
        operands: 1,
        describing: &[b"-p", b"--pid"],
        ..RUNNER
    },
    Runner {
        name: b"then",
        ..RUNNER
    },
    Runner {
        name: b"time",
        with_argument: &[b"-f", b"-o", b"--format", b"--output"],
        ..RUNNER
    },
    Runner {
        name: b"timeout",
        with_argument: &[b"-s", b"-k", b"--signal", b"--kill-after"],
        operands: 1,
        ..RUNNER
    },
    Runner {
        name: b"unbuffer",
        ..RUNNER
    },
    Runner {
        name: b"unshare",
        ..RUNNER
    },
    Runner {
        name: b"until",
        condition: true,
        disguised_only: true,
        ..RUNNER
    },
    Runner {
        name: b"watch",
        with_argument: &[b"-n", b"--interval"],
        ..RUNNER
    },
    Runner {
        name: b"while",
        condition: true,
        ..RUNNER
    },
    Runner {
        name: b"xargs",
        with_argument: &[
            b"-a",
            b"-d",
            b"-E",
            b"-I",
            b"-L",
            b"-n",
            b"-P",
            b"-s",
            b"--arg-file",
            b"--delimiter",
            b"--eof",
            b"--replace",
            b"--max-lines",
            b"--max-args",
            b"--max-procs",
            b"--max-chars",
            b"--process-slot-var",
        ],
        ..RUNNER
    },
];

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
    /// The whole word is one comma term of a brace expansion (`{cat,/x}`):
    /// its first alternative is the name and the others its arguments.
    pub(super) list: Option<BraceList>,
}

/// A command written as one comma term of a brace expansion (B115).
#[derive(Clone, Copy, Debug)]
pub(super) struct BraceList {
    /// One of the alternatives is empty, so the braces only disguise.
    pub(super) empty_alternative: bool,
    /// The alternatives behind the first, from the byte behind its comma to
    /// the closing brace (not included).
    pub(super) rest: (usize, usize),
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
    /// The brace buffer the walk's command words reuse (see [`Braces`]).
    braces: Cell<Braces>,
}

/// The command word behind the separator at `separator`, past the spaces and
/// tabs behind it and the prefixes in front of the command; or that the
/// prefixes were cut; or `None` when what stands there cannot be a command
/// name. `scan` is the walk's (see [`PrefixScan`]).
pub(super) fn after_separator(bytes: &[u8], separator: usize, scan: &PrefixScan) -> Option<Behind> {
    let start = separator + 1 + blanks(bytes, separator + 1);
    let prefixes = skip_prefixes(bytes, start, scan, true);
    if prefixes.cut {
        return Some(Behind::Cut);
    }
    let mut braces = scan.braces.take();
    let word = read_command_word(bytes, prefixes.end, prefixes.in_string, &mut braces);
    scan.braces.set(braces);
    let mut word = word?;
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
    let prefixes = skip_prefixes(bytes, start, scan, false);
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
    /// The quote that closes the command string the command was read in
    /// (`su -c 'id'`, B115): it ends the command, as a subshell's `)` does.
    pub(in crate::checks) in_string: Option<u8>,
    /// The offset of the last word of [`COMMAND_RUNNERS`] read, which may be
    /// a command of RCE-001 itself (`exec ~root`).
    pub(in crate::checks) runner: Option<usize>,
}

/// How far behind a command read in a command string its closing quote is
/// looked for: further than any tail reads into a command and its argument.
const STRING_END_REACH: usize = 256;

impl Prefixes {
    /// What stands behind the prefixes in `value`, where the tails read the
    /// command: up to the quote that closes the command string the command
    /// was read in, if one follows within [`STRING_END_REACH`] bytes, so the
    /// tails see that quote as the end of the value; to the end of `value`
    /// otherwise. Reads at most that many bytes.
    pub(in crate::checks) fn rest<'v>(&self, value: &'v str) -> Option<&'v str> {
        let rest = value.get(self.end..)?;
        let Some(quote) = self.in_string else {
            return Some(rest);
        };
        let reach = rest.as_bytes().get(..STRING_END_REACH).unwrap_or(rest.as_bytes());
        reach
            .iter()
            .position(|&b| b == quote)
            .map_or(Some(rest), |close| rest.get(..close))
    }
}

/// What kind of prefix a token is.
#[derive(Clone, Copy)]
enum Prefix {
    Subshell,
    /// A brace group, `!`, an assignment or a redirection.
    Other,
    /// A word of [`COMMAND_RUNNERS`]: its options and operands may follow.
    Runner(&'static Runner),
    /// An option of the runner in front, its argument, or one of its
    /// operands.
    Grammar,
    /// The opening quote of a command written as one string behind a runner
    /// (`su -c 'id'`): the command starts behind it.
    String,
}

/// Where the grammar of the runner in front stands, while its options and
/// operands are read.
#[derive(Clone, Copy)]
struct Grammar {
    runner: &'static Runner,
    /// Options may still follow: no `--` was read.
    options: bool,
    /// Operands still to read in front of the command.
    operands: u8,
    /// The next byte opens the quoted argument of a command-string option.
    string: bool,
}

impl Grammar {
    /// The grammar right behind `runner`.
    const fn of(runner: &'static Runner) -> Self {
        Self {
            runner,
            options: true,
            operands: runner.operands,
            string: false,
        }
    }
}

/// A prefix token: the offset behind it and its blanks, what it is, and the
/// grammar of the runner in front, if the next token is still part of it.
type Token = (usize, Prefix, Option<Grammar>);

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
    /// Read in front of a disguised command name (shape 10), where the
    /// reserved words of [`Runner::disguised_only`] are prefixes too.
    disguised: bool,
}

impl<'a> Run<'a> {
    /// The bytes from `from` to `to`, recorded as read.
    fn text(&mut self, from: usize, to: usize) -> &'a [u8] {
        if to > from {
            self.separators.furthest = self.separators.furthest.max(to - 1);
        }
        self.bytes.get(from..to).unwrap_or_default()
    }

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
/// of the walk's most recent long run is answered from `scan`. `disguised`
/// reads them in front of a disguised command name (shape 10); a walk reads
/// all its starts the same way.
fn skip_prefixes(bytes: &[u8], start: usize, scan: &PrefixScan, disguised: bool) -> Prefixes {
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
        in_string: None,
        runner: None,
    };
    // The grammar of the runner in front, while it lasts.
    let mut grammar = None;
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
        disguised,
    };
    loop {
        let mut attempt = run;
        let Some((end, kind, next)) = prefix_token(&mut attempt, prefixes.end, grammar) else {
            // The rejected token's reading counts toward the run: its
            // crossings, a cut among them, and the bytes it read.
            run.separators = attempt.separators;
            prefixes.cut = attempt.separators.cut;
            break;
        };
        run = attempt;
        match kind {
            Prefix::String => prefixes.in_string = bytes.get(prefixes.end).copied(),
            Prefix::Runner(_) => prefixes.runner = Some(prefixes.end),
            _ => {}
        }
        prefixes.end = end;
        prefixes.in_subshell |= matches!(kind, Prefix::Subshell);
        prefixes.through_code = run.through_code;
        grammar = next;
    }
    if run.separators.long && !prefixes.cut {
        scan.floor
            .set(scan.floor.get().max(run.separators.furthest.saturating_add(1)));
        scan.last.set(Some((start, prefixes)));
    }
    prefixes
}

/// The prefix that starts at `at`, with the blanks behind it: where it ends,
/// what it is, and the grammar that goes on behind it. Every prefix but `(`
/// and the opening quote of a command string needs a space or tab behind it.
/// `grammar` is the runner's in front while its options and operands may
/// follow. `None` where no prefix starts, at an option that makes a runner
/// describe a command instead of running it, and where the run is cut.
fn prefix_token(run: &mut Run<'_>, at: usize, grammar: Option<Grammar>) -> Option<Token> {
    if let Some(grammar) = grammar {
        match grammar_token(run, at, grammar) {
            GrammarRead::Token(token) => return Some(token),
            GrammarRead::End => return None,
            GrammarRead::Nothing => {}
        }
    }
    let (end, kind) = match run.byte(at)? {
        b'(' => return Some((at + 1 + run.blanks(at + 1), Prefix::Subshell, None)),
        b'{' if !matches!(run.byte(at + 1), Some(b' ' | b'\t')) => (redirection_end(run, at)?, Prefix::Other),
        b'{' | b'!' => (at + 1, Prefix::Other),
        b'0'..=b'9' | b'<' | b'>' => (redirection_end(run, at)?, Prefix::Other),
        b'A'..=b'Z' | b'a'..=b'z' | b'_' => name_token_end(run, at)?,
        _ => return None,
    };
    let blank = run.blanks(end);
    let next = match kind {
        Prefix::Runner(runner) => Some(Grammar::of(runner)),
        _ => None,
    };
    (blank > 0).then_some((end + blank, kind, next))
}

/// What the grammar of the runner in front reads at a token start.
enum GrammarRead {
    /// An option with its argument, an operand, or the opening quote of a
    /// command string.
    Token(Token),
    /// Nothing: another prefix or the command may start there.
    Nothing,
    /// The prefixes end there.
    End,
}

impl From<Option<Token>> for GrammarRead {
    fn from(token: Option<Token>) -> Self {
        token.map_or(Self::End, Self::Token)
    }
}

/// The token at `at` that the grammar of the runner in front reads.
fn grammar_token(run: &mut Run<'_>, at: usize, grammar: Grammar) -> GrammarRead {
    let Some(first) = run.byte(at) else {
        return GrammarRead::End;
    };
    if grammar.runner.condition && first == b'(' {
        return GrammarRead::End;
    }
    let quote = matches!(first, b'\'' | b'"');
    if grammar.string {
        return quote.then(|| string_opened(run, at)).into();
    }
    // Behind an operand, only a command-string option is still read
    // (`flock /tmp/l -c 'id'`, as flock's usage writes it).
    if first == b'-'
        && (grammar.options
            || grammar.runner.command_string.iter().any(|option| {
                run.holds(at, option) && matches!(run.byte(at + option.len()), Some(b' ' | b'\t' | b'\'' | b'"' | b'='))
            }))
    {
        return option_token(run, at, grammar).into();
    }
    if grammar.operands > 0 {
        // The options end at the first operand.
        let next = Grammar {
            options: false,
            operands: grammar.operands.saturating_sub(1),
            ..grammar
        };
        return word_token(run, at, next).into();
    }
    if grammar.runner.string_operand && quote {
        return GrammarRead::Token(string_opened(run, at));
    }
    GrammarRead::Nothing
}

/// A shell word at `at` that the grammar reads (an operand), with the blanks
/// behind it; `next` goes on behind it.
fn word_token(run: &mut Run<'_>, at: usize, next: Grammar) -> Option<Token> {
    let end = shell_word_end(run, at)?;
    let blank = run.blanks(end);
    (end > at && blank > 0).then_some((end + blank, Prefix::Grammar, Some(next)))
}

/// The opening quote at `at` of a command written as one string: the
/// command starts behind it and its spaces and tabs. Its separators are no
/// crossings: the walks find them on their own.
fn string_opened(run: &mut Run<'_>, at: usize) -> Token {
    (at + 1 + run.blanks(at + 1), Prefix::String, None)
}

/// An option of the runner in front, at `at` (a word that starts with `-`),
/// with its argument when it takes the next word.
///
/// `--` ends the options. A long option (`--name` or `--name=value`) takes
/// the next word as its argument when it is listed without a value. In a
/// cluster of short options (`-iu`), a listed letter takes the rest of the
/// cluster as its argument, or the next word when it is the last letter. A
/// describing option ends the prefixes, and so does a missing argument. A
/// command-string option's argument, glued or not, is stepped into when it
/// is quoted: the option's token ends at the quote.
fn option_token(run: &mut Run<'_>, at: usize, grammar: Grammar) -> Option<Token> {
    let runner = grammar.runner;
    let end = shell_word_end(run, at)?;
    let mut next = grammar;
    // The option takes the next word; `true` when it is a command string.
    let mut argument = None;
    if run.byte(at + 1) == Some(b'-') {
        if end == at + 2 {
            next.options = false;
        } else {
            let mut name_end = at + 2;
            while name_end < end && run.byte(name_end) != Some(b'=') {
                name_end += 1;
            }
            let long = run.text(at, name_end);
            if runner.describing.contains(&long) {
                return None;
            }
            if name_end == end && runner.with_argument.contains(&long) {
                argument = Some(runner.command_string.contains(&long));
            } else if runner.command_string.contains(&long) && matches!(run.byte(name_end + 1), Some(b'\'' | b'"')) {
                // `--command='id'`: the command string is its value.
                next.string = true;
                return Some((name_end + 1, Prefix::Grammar, Some(next)));
            }
        }
    } else {
        for letter_at in at + 1..end {
            let option = [b'-', run.byte(letter_at)?];
            let option = option.as_slice();
            if runner.describing.contains(&option) {
                return None;
            }
            if runner.with_argument.contains(&option) {
                let string = runner.command_string.contains(&option);
                if letter_at + 1 == end {
                    argument = Some(string);
                } else if string && matches!(run.byte(letter_at + 1), Some(b'\'' | b'"')) {
                    // `-c'id'`: the command string is glued to its option.
                    next.string = true;
                    return Some((letter_at + 1, Prefix::Grammar, Some(next)));
                }
                break;
            }
        }
    }
    let blank = run.blanks(end);
    if blank == 0 {
        return None;
    }
    let mut end = end + blank;
    if let Some(string) = argument {
        if string && matches!(run.byte(end), Some(b'\'' | b'"')) {
            next.string = true;
            return Some((end, Prefix::Grammar, Some(next)));
        }
        let argument_end = shell_word_end(run, end)?;
        let blank = run.blanks(argument_end);
        if argument_end == end || blank == 0 {
            return None;
        }
        end = argument_end + blank;
    }
    Some((end, Prefix::Grammar, Some(next)))
}

/// An assignment word (`NAME=value`, `NAME+=value`) or a word of
/// [`COMMAND_RUNNERS`] that starts at `at`: where it ends and what it is.
fn name_token_end(run: &mut Run<'_>, at: usize) -> Option<(usize, Prefix)> {
    let name_end = at + run.count(at, is_word);
    match run.byte(name_end) {
        Some(b'=') => return Some((shell_word_end(run, name_end + 1)?, Prefix::Other)),
        Some(b'+') if run.byte(name_end + 1) == Some(b'=') => {
            return Some((shell_word_end(run, name_end + 2)?, Prefix::Other));
        }
        _ => {}
    }
    let word_end = name_end + run.count(name_end, |b| is_word(b) || b == b'-');
    let word = run.text(at, word_end);
    let disguised = run.disguised;
    // Compared byte by byte: a word is short, and a call to `memcmp` per
    // probe costs more than the comparison.
    let index = COMMAND_RUNNERS
        .binary_search_by(|runner| runner.name.iter().cmp(word.iter()))
        .ok()?;
    COMMAND_RUNNERS
        .get(index)
        .filter(|runner| disguised || !runner.disguised_only)
        .map(|runner| (word_end, Prefix::Runner(runner)))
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
    /// backtick pair or a caret was removed, or a brace term replaced by its
    /// first word.
    hidden: bool,
    /// The comma term the word starts with, if it may be the whole word.
    list: Option<BraceTerm>,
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
            list: match self.list {
                Some(term) if term.close + 1 == end => Some(BraceList {
                    empty_alternative: term.empty_alternative,
                    rest: (term.first_end + 1, term.close),
                }),
                _ => None,
            },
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
/// word characters) makes the word one that is no command name. In a command
/// string (`string_end`), its closing quote ends the word too.
///
/// A brace term (B115) is read as a shell expands it, keeping its first word:
/// pass 1 ([`Braces::read`]) finds the terms of the word at its first `{`,
/// pass 2 reads each term's first alternative or first sequence element and
/// jumps over the rest. `braces` is the walk's buffer.
fn read_command_word(bytes: &[u8], start: usize, string_end: Option<u8>, braces: &mut Braces) -> Option<CommandWord> {
    let mut word = Reading::default();
    let mut at = start;
    // The word's brace terms were read, at its first unquoted `{`.
    let mut terms_read = false;
    loop {
        if terms_read {
            at = braces.skip(at);
        }
        let Some(&b) = bytes.get(at) else {
            return Some(word.finish(at));
        };
        match b {
            // The quote that closes the command string the word stands in.
            _ if string_end == Some(b) => return Some(word.finish(at)),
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
                    at += empty_expansion_len(bytes, at).or_else(|| inner_named_parameter_len(bytes, at))?;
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
            b'{' => {
                if !terms_read {
                    braces.read(bytes, at, string_end);
                    terms_read = true;
                }
                // A literal pair or a `{` that does not close: no name.
                let term = braces.enter(at)?;
                if at == start && term.comma {
                    word.list = Some(term);
                }
                word.hidden = true;
                at += 1;
            }
            _ => return None,
        }
    }
}

/// A brace term a shell expands (B115): a pair with a comma at its own depth
/// (`{a,b}`), or a sequence (`{1..3}`, `{a..e}`, `{1..9..2}`).
#[derive(Clone, Copy, Debug)]
struct BraceTerm {
    open: usize,
    close: usize,
    /// Where the term's first word ends: its first comma at its own depth, or
    /// the first `..` of a sequence.
    first_end: usize,
    /// A comma term, not a sequence.
    comma: bool,
    /// A comma term with an empty alternative.
    empty_alternative: bool,
}

/// The brace terms of a command word, and where the reading of its first
/// expansion word jumps over the rest of a term. One buffer serves every word
/// of a walk, so reading a word allocates nothing once it has grown.
#[derive(Default)]
pub(super) struct Braces {
    /// The pairs still open in pass 1.
    open: Vec<OpenPair>,
    /// The terms, by the offset of their `{`.
    terms: Vec<BraceTerm>,
    /// Pending jumps from the end of a term's first word to the byte behind
    /// its `}`; the innermost, which comes first, last.
    jumps: Vec<(usize, usize)>,
}

impl Braces {
    /// Pass 1: the terms of the word whose first unquoted `{` is at `from`,
    /// read once up to the end of the word (a blank, a separator or operator
    /// byte, or a backtick). Braces inside quotes, behind a backslash or of a
    /// `${…}` parameter take no part; a pair without a comma at its own depth
    /// that is no sequence is literal and is not kept. In a command string,
    /// its closing quote (`string_end`) ends the word.
    fn read(&mut self, bytes: &[u8], from: usize, string_end: Option<u8>) {
        self.open.clear();
        self.terms.clear();
        self.jumps.clear();
        let mut at = from;
        'word: loop {
            match bytes.get(at) {
                Some(&b) if string_end == Some(b) => break,
                None | Some(b' ' | b'\t' | b'\n' | b'\r' | b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>' | b'`') => {
                    break;
                }
                Some(b'\\') => at += 2,
                Some(&quote @ (b'\'' | b'"')) => {
                    let escapes = quote == b'"';
                    at += 1;
                    loop {
                        match bytes.get(at) {
                            None => break 'word,
                            Some(&b) if b == quote => break,
                            Some(b'\\') if escapes => at += 2,
                            Some(_) => at += 1,
                        }
                    }
                    at += 1;
                }
                Some(b'$') if bytes.get(at + 1) == Some(&b'{') => {
                    at += 2;
                    while bytes.get(at).is_some_and(|&b| b != b'}') {
                        at += 1;
                    }
                    at += 1;
                }
                Some(b'{') => {
                    if let Some(outer) = self.open.last_mut() {
                        outer.nested = true;
                    }
                    self.open.push(OpenPair {
                        open: at,
                        first_comma: None,
                        empty: false,
                        last: at,
                        nested: false,
                    });
                    at += 1;
                }
                Some(b',') => {
                    if let Some(pair) = self.open.last_mut() {
                        pair.empty |= at == pair.last + 1;
                        pair.first_comma.get_or_insert(at);
                        pair.last = at;
                    }
                    at += 1;
                }
                Some(b'}') => {
                    if let Some(pair) = self.open.pop() {
                        if let Some(first_end) = pair.first_comma {
                            self.terms.push(BraceTerm {
                                open: pair.open,
                                close: at,
                                first_end,
                                comma: true,
                                empty_alternative: pair.empty || at == pair.last + 1,
                            });
                        } else if !pair.nested
                            && let Some(first_end) = sequence_first_end(bytes, pair.open + 1, at)
                        {
                            self.terms.push(BraceTerm {
                                open: pair.open,
                                close: at,
                                first_end,
                                comma: false,
                                empty_alternative: false,
                            });
                        }
                    }
                    at += 1;
                }
                Some(_) => at += 1,
            }
        }
        self.terms.sort_unstable_by_key(|term| term.open);
    }

    /// Pass 2, at the `{` at `at`: its term, whose first word is read next,
    /// with a jump over the rest of the term; `None` for a literal pair.
    fn enter(&mut self, at: usize) -> Option<BraceTerm> {
        let index = self.terms.binary_search_by_key(&at, |term| term.open).ok()?;
        let term = *self.terms.get(index)?;
        self.jumps.push((term.first_end, term.close + 1));
        Some(term)
    }

    /// Where reading goes on from `at`: past the rest of every term whose
    /// first word ends there.
    fn skip(&mut self, mut at: usize) -> usize {
        while let Some(&(from, to)) = self.jumps.last()
            && from == at
        {
            at = to;
            self.jumps.pop();
        }
        at
    }
}

/// A pair still open in pass 1 of the brace reading.
#[derive(Clone, Copy)]
struct OpenPair {
    /// Its `{`.
    open: usize,
    /// Its first comma at its own depth.
    first_comma: Option<usize>,
    /// Whether an alternative so far was empty.
    empty: bool,
    /// Its last `{` or comma at its own depth.
    last: usize,
    /// Whether a pair opened inside it, so that it is no sequence. Only pairs
    /// with no pair inside are read as sequences, and those do not overlap,
    /// so pass 1 reads each byte at most twice.
    nested: bool,
}

/// Where the first element of a brace sequence ends (its first `..`), when
/// `bytes[from..to]` is one: two integers or two single letters, and an
/// optional integer step (`1..3`, `a..e`, `01..10..2`).
fn sequence_first_end(bytes: &[u8], from: usize, to: usize) -> Option<usize> {
    let text = bytes.get(from..to)?;
    let integer = |part: &[u8]| {
        let digits = part.strip_prefix(b"-").unwrap_or(part);
        !digits.is_empty() && digits.iter().all(u8::is_ascii_digit)
    };
    let letter = |part: &[u8]| matches!(part, [b] if b.is_ascii_alphabetic());
    let mut parts = text.split(|&b| b == b'.');
    let first = parts.next()?;
    // `a..b` splits into `a`, ``, `b`; a step adds ``, `s`.
    let (gap, last) = (parts.next()?, parts.next()?);
    let step = match (parts.next(), parts.next(), parts.next()) {
        (None, None, None) => true,
        (Some(gap), Some(step), None) => gap.is_empty() && integer(step),
        _ => false,
    };
    let elements = (integer(first) && integer(last)) || (letter(first) && letter(last));
    (gap.is_empty() && step && elements).then_some(from + first.len())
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

/// The longest parameter name [`inner_named_parameter_len`] reads.
const MAX_PARAMETER_NAME: usize = 64;

/// The length of the braced named parameter with no operator that starts at
/// `at` (on its `$`) inside a command word, with word bytes on both sides
/// (`who${x}ami`, B115): read as empty for the command word only, as a shell
/// expands an unset parameter. `None` for any other, and for a name longer
/// than [`MAX_PARAMETER_NAME`].
fn inner_named_parameter_len(bytes: &[u8], at: usize) -> Option<usize> {
    if !word_byte_at(bytes, at.checked_sub(1)) || bytes.get(at + 1) != Some(&b'{') {
        return None;
    }
    let text = bytes.get(at + 2..)?;
    let name = text
        .iter()
        .take(MAX_PARAMETER_NAME + 1)
        .take_while(|&&b| is_word(b))
        .count();
    let named = (1..=MAX_PARAMETER_NAME).contains(&name) && !text.first().is_some_and(u8::is_ascii_digit);
    (named && text.get(name) == Some(&b'}') && word_byte_at(bytes, Some(at + 3 + name))).then_some(name + 3)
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
        Behind, COMMAND_RUNNERS, CommandWord, Disguise, MAX_NAME_LEN, PREFIX_SEPARATOR_ALLOWANCE, PrefixScan, Prefixes,
        STRING_END_REACH, after_separator, behind_prefixes, continues_a_line,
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

    /// Whether shapes 11 to 14 read the prefixes of `value`, which ends in
    /// `command`, up to that command.
    fn read_up_to(value: &str, command: &str) -> bool {
        plain(value) == Some((value.len() - command.len(), false))
    }

    #[test]
    fn runner_words_are_read_with_their_grammar() {
        for value in [
            "timeout 30 id",
            "timeout -s KILL 30 id",
            "timeout -sKILL 30 id",
            "timeout --signal=TERM 5 id",
            "timeout --signal TERM 5 id",
            "timeout -k 5 -- 30 id",
            "nice -n 5 id",
            "nice -n5 id",
            "nice --adjustment=5 id",
            "ionice -c 3 -n 7 id",
            "ionice --class 2 id",
            "chrt 10 id",
            "chrt -f 10 id",
            "taskset 0x1 id",
            "stdbuf -o L -i0 id",
            "setsid -w id",
            "sudo -u root -g adm id",
            "sudo -uroot id",
            "sudo --user=root id",
            "sudo --user root -- id",
            "doas -u root id",
            "su -s /bin/sh -g adm id",
            "runuser -u daemon id",
            "xargs -n 1 -I {} id",
            "xargs --max-args=1 id",
            "busybox id",
            "chroot --userspec=a:b /srv/root id",
            "chroot '/srv/a b' id",
            "flock -w 5 -E 9 /tmp/l id",
            "watch -n 2 -d id",
            "strace -o /tmp/t -e trace=all id",
            "ltrace -s 64 id",
            "unshare --user=1 id",
            "nsenter -t 1 --mount=/proc/1/ns/mnt id",
            "setpriv --reuid=1 id",
            "systemd-run -p Nice=5 --unit=x id",
            "firejail id",
            "fakeroot -s /tmp/s -i /tmp/i id",
            "unbuffer id",
            "faketime -f +1d now id",
            "script -q id",
            "eval id",
            "sudo nice -n 5 timeout 9 x=1 2>/dev/null id",
            "( env -u HOME chrt 1 id",
        ] {
            assert!(read_up_to(value, "id"), "{value}");
        }
        // An operand is read in front of the command: a command name in its
        // place is the operand.
        assert!(read_up_to("timeout rm -rf /x", "-rf /x"));
        assert!(read_up_to("chroot id x", "x"));
        // A word outside the table ends the prefixes.
        assert_eq!(plain("nicely id"), None);
        assert_eq!(plain("sudoedit id"), None);
        assert!(read_up_to("env sudoedit id", "sudoedit id"));
        // The table is sorted by name, for the binary search, and each word
        // is in it once.
        for pair in COMMAND_RUNNERS.windows(2) {
            if let [first, second] = pair {
                assert!(first.name < second.name, "{:?}", std::str::from_utf8(second.name));
            }
        }
    }

    #[test]
    fn a_describing_option_ends_the_prefixes() {
        for (value, end) in [
            ("command -v id", 8),
            ("command -pV id", 8),
            ("sudo -l id", 5),
            ("sudo -u root -v id", 13),
            ("sudo --list id", 5),
            ("ionice -p 1 id", 7),
            ("chrt -p 1 id", 5),
            ("taskset -p 1 id", 8),
            ("doas -C /etc/doas.conf id", 5),
            ("busybox --list id", 8),
            ("strace -p 1 id", 7),
            ("ltrace -fp 1 id", 7),
        ] {
            assert_eq!(plain(value), Some((end, false)), "{value}");
        }
        // Shape 10 reads no word behind them.
        assert!(word(";sudo -l w'h'oami").is_none());
    }

    #[test]
    fn a_command_string_is_stepped_into() {
        for (value, quote) in [
            ("su -c 'id'", b'\''),
            ("su -c \"id\"", b'"'),
            ("su -c'id'", b'\''),
            ("su --command='id'", b'\''),
            ("runuser -u daemon -c 'id'", b'\''),
            ("flock /tmp/l -c 'id'", b'\''),
            ("script -qc 'id'", b'\''),
            ("env -S 'id'", b'\''),
            ("env --split-string='id'", b'\''),
            ("eval 'id'", b'\''),
            ("eval \" id\"", b'"'),
            ("sudo su -c 'x=1 id'", b'\''),
        ] {
            let found = prefixes(value);
            assert_eq!(found.map(|p| p.in_string), Some(Some(quote)), "{value}");
            assert_eq!(found.map(|p| p.end), value.rfind("id"), "{value}");
            assert_eq!(found.and_then(|p| p.rest(value)), Some("id"), "{value}");
        }
        // Unquoted, the argument is a word, and nothing is stepped into.
        assert_eq!(plain("su -c id x"), Some((9, false)));
        assert_eq!(plain("eval id"), Some((5, false)));
        assert!(prefixes("su -c id x").is_some_and(|p| p.in_string.is_none()));
        // Shape 10 reads the word inside the string.
        assert_eq!(hidden(";su -c 'w\"h\"oami'").as_deref(), Some("whoami"));
    }

    #[test]
    fn the_end_of_a_command_string_is_looked_for_within_its_reach() {
        let far = format!("su -c 'id{}'", " ".repeat(STRING_END_REACH));
        assert_eq!(
            prefixes(&far).and_then(|p| p.rest(&far)).map(str::len),
            Some(far.len() - 7)
        );
        let near = format!("su -c 'id{}' x", " ".repeat(STRING_END_REACH - 3));
        assert_eq!(
            prefixes(&near).and_then(|p| p.rest(&near)).map(str::len),
            Some(STRING_END_REACH - 1)
        );
        let open = "su -c 'id";
        assert_eq!(prefixes(open).and_then(|p| p.rest(open)), Some("id"));
    }

    #[test]
    fn the_last_runner_word_is_recorded() {
        assert_eq!(prefixes("x=1 exec ~root").map(|p| p.runner), Some(Some(4)));
        assert_eq!(prefixes("env exec -e x").map(|p| p.runner), Some(Some(4)));
        assert_eq!(prefixes("x=1 id").map(|p| p.runner), Some(None));
    }

    #[test]
    fn reserved_words_are_read_as_the_gate_left_them() {
        for value in [
            "if id",
            "then id",
            "elif id",
            "do id",
            "while id",
            "if ! id",
            "then do x=1 id",
        ] {
            assert!(read_up_to(value, "id"), "{value}");
        }
        // F1: a `(` right behind a condition word ends the prefixes.
        for value in ["if (id", "elif (id", "while (id"] {
            assert_eq!(plain(value), Some((value.len() - 3, false)), "{value}");
        }
        assert!(read_up_to("then (id", "id"));
        // F2: `until` and `else` are read in front of a disguised name.
        assert_eq!(plain("until id"), None);
        assert_eq!(plain("else id"), None);
        assert_eq!(hidden(";until w'h'oami").as_deref(), Some("whoami"));
        assert_eq!(hidden(";else w'h'oami").as_deref(), Some("whoami"));
        assert_eq!(hidden(";if w'h'oami").as_deref(), Some("whoami"));
    }

    #[test]
    fn the_first_word_of_a_brace_expansion_is_the_name() {
        for (value, name) in [
            (";{who,x}ami", "whoami"),
            (";w{h,x}oami", "whoami"),
            (";whoam{i,x}", "whoami"),
            (";{w{h,y}o,z}ami", "whoami"),
            (";{,x}id", "id"),
            (";i{d,}", "id"),
            (";{c,x}{a,y}t /x", "cat"),
            (";c{a..c}t", "cat"),
            (";c{a..z..2}t", "cat"),
            (";{1..3}id", "1id"),
            (";i{d..f}", "id"),
            (";{cat,/etc/passwd}", "cat"),
            (";env {id,-u}", "id"),
            (";{w'h'o,y}ami", "whoami"),
        ] {
            assert_eq!(hidden(value).as_deref(), Some(name), "{value}");
        }
        // Literal, unbalanced, quoted, escaped and `$`-braced terms are left
        // alone: no name.
        for value in [
            ";{x}id",
            ";{}id",
            ";c{a..}t",
            ";c{a..bb}t",
            ";{a,b id",
            ";'{a,b}'id",
            ";\\{a,b\\}id",
            ";${a,b}id",
            ";a}{b,c",
        ] {
            assert!(word(value).is_none_or(|(n, _, _)| n != "id" && n != "aid"), "{value}");
        }
        // Nesting at any depth.
        let deep = format!(";{}id{}", "{".repeat(64), ",x}".repeat(64));
        assert_eq!(hidden(&deep).as_deref(), Some("id"));
        // A first word past the longest name is no name.
        let long = format!(";{{{},x}}", "a".repeat(MAX_NAME_LEN + 1));
        assert!(word(&long).is_none());
    }

    #[test]
    fn a_whole_comma_term_is_marked_as_a_list() {
        let list = |value: &str| {
            command_word(value)
                .and_then(|w| w.list)
                .map(|l| (l.empty_alternative, l.rest))
        };
        assert_eq!(list(";{cat,/etc/passwd}"), Some((false, (6, 17))));
        assert_eq!(list(";{id,,-u}"), Some((true, (5, 8))));
        assert_eq!(list(";{id,-u,}"), Some((true, (5, 8))));
        // Not the whole word, or no comma term.
        assert_eq!(list(";{id,-u}x"), None);
        assert_eq!(list(";x{id,-u}"), None);
        assert_eq!(list(";c{a..c}t"), None);
        assert_eq!(list(";w'h'oami"), None);
    }

    #[test]
    fn a_named_parameter_inside_a_name_is_read_as_empty() {
        assert_eq!(hidden(";who${x}ami").as_deref(), Some("whoami"));
        assert_eq!(hidden(";un${HOME_dir}ame").as_deref(), Some("uname"));
        // Only inside a word, with no operator, a name that is one.
        for value in [";${x}id", ";id${x}", ";i${x%a}d", ";i${1x}d", ";i${x-}d"] {
            assert!(word(value).is_none_or(|(n, _, _)| n != "id"), "{value}");
        }
        let long = format!(";i${{{}}}d", "x".repeat(65));
        assert!(word(&long).is_none());
        let longest = format!(";i${{{}}}d", "x".repeat(64));
        assert_eq!(hidden(&longest).as_deref(), Some("id"));
    }
}
