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
//! * redirections (`>x`, `2>/dev/null`, `2>&1`, `<y`);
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
//! **Bounded and linear.** Behind one separator at most [`MAX_PREFIX_TOKENS`]
//! prefixes are skipped; they are read within [`MAX_PREFIX_BYTES`] of the
//! first byte behind the separator and its spaces and tabs, so the command
//! word starts at most that far in; and together they may hold at most
//! [`MAX_PREFIX_SEPARATORS`] separator bytes (a quoted or escaped `;`, the `&`
//! of `2>&1`). A byte is read as a prefix only from a separator with no more
//! than that many separators between them, so each byte is read as a prefix
//! from at most `MAX_PREFIX_SEPARATORS + 1` separators. Shapes 11 to 13
//! start the prefixes behind a separator run of shape 8, of RCE-001's base
//! pattern or of shape 7, or shape 4's pipe, and its spaces and tabs, or
//! behind a run of line blanks that holds a line break; each such run holds a
//! separator, so the same bound holds for each of the shapes that read them.
//! The command word holds no separator but a line continuation's line feed,
//! which is no separator here, and a backtick pair, which needs a word
//! character on both sides; a word that does not start where another starts
//! therefore reads none of its bytes but those behind such a pair, and each
//! word is read from at most `MAX_PREFIX_SEPARATORS + 1` separators. A word is
//! read until it can no longer be a command name: a byte no command name
//! holds, or more than [`MAX_NAME_LEN`] name bytes.

/// The most prefixes skipped behind one separator.
pub(super) const MAX_PREFIX_TOKENS: usize = 16;

/// How far behind the separator (and the spaces and tabs right after it) the
/// command word may start, in bytes.
pub(super) const MAX_PREFIX_BYTES: usize = 512;

/// The most separator bytes the prefixes behind one separator may hold,
/// quoted or escaped (`x='a;b'`, `x=\;`) or in a redirection (`2>&1`).
pub(super) const MAX_PREFIX_SEPARATORS: usize = 8;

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

/// The command word behind the separator at `separator`, past the spaces and
/// tabs behind it and the prefixes in front of the command, or `None` when
/// what stands there cannot be a command name.
pub(super) fn after_separator(bytes: &[u8], separator: usize) -> Option<CommandWord> {
    let start = separator + 1 + blanks(bytes, separator + 1);
    let prefixes = skip_prefixes(bytes, start, Words::AsAShell);
    let mut word = read_command_word(bytes, prefixes.end)?;
    word.in_subshell = prefixes.in_subshell;
    Some(word)
}

/// The command behind the prefixes that start at `start` (the first byte
/// behind a separator and its spaces and tabs), for shapes 11 to 13, which
/// ask the command of shapes 8, 4 and 5, of RCE-001's base pattern and of
/// shape 7 there: where the prefixes end, and
/// whether a subshell `(` was among them. `None` when no prefix starts at
/// `start`: those shapes read the command there themselves. The words among
/// the prefixes are read
/// [`Words::NotThroughCode`].
pub(in crate::checks) fn behind_prefixes(bytes: &[u8], start: usize) -> Option<Prefixes> {
    let prefixes = skip_prefixes(bytes, start, Words::NotThroughCode);
    (prefixes.end > start).then_some(prefixes)
}

/// Where the prefixes in front of a command end.
pub(in crate::checks) struct Prefixes {
    /// The offset of the command word.
    pub(in crate::checks) end: usize,
    /// A subshell `(` was among the prefixes, so its `)` may end the command.
    pub(in crate::checks) in_subshell: bool,
}

/// How far a shell word among the prefixes (an assignment value, a
/// redirection target, an option) is read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Words {
    /// As far as a shell reads it. Shape 10 reads them so: ordinary text
    /// seldom holds the disguised command word it asks for behind them.
    AsAShell,
    /// As far as a shell reads it while the text reads as a shell command
    /// line (B111). Shapes 11 to 13 read them so: their command is written
    /// plainly, and ordinary text holds such a command more often. A line
    /// break of a JSON string read undecoded (a run of backslashes outside
    /// quotes in front of an `n` or `r`: `charset=utf-8\r\nContent-…`) and
    /// the boundary between two strings of a list in code (a quoted part of
    /// punctuation and blanks with more of the word behind it:
    /// `"a; b=c", "d"`) mark text that is no shell command line, and the
    /// prefixes end there.
    NotThroughCode,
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

/// Skip the prefixes from `start`: at most [`MAX_PREFIX_TOKENS`], read within
/// [`MAX_PREFIX_BYTES`] of `start`, holding at most [`MAX_PREFIX_SEPARATORS`]
/// separator bytes together.
fn skip_prefixes(bytes: &[u8], start: usize, words: Words) -> Prefixes {
    let window = bytes
        .get(..start.saturating_add(MAX_PREFIX_BYTES).min(bytes.len()))
        .unwrap_or_default();
    let mut prefixes = Prefixes {
        end: start,
        in_subshell: false,
    };
    // The prefix word whose options may follow.
    let mut options_of = None;
    let mut separators = MAX_PREFIX_SEPARATORS;
    for _ in 0..MAX_PREFIX_TOKENS {
        let mut left = separators;
        let Some((end, kind)) = prefix_token(window, prefixes.end, options_of, words, &mut left) else {
            break;
        };
        separators = left;
        prefixes.end = end;
        prefixes.in_subshell |= kind == Prefix::Subshell;
        options_of = match kind {
            Prefix::Word | Prefix::Command => Some(kind),
            Prefix::Option => options_of,
            Prefix::Subshell | Prefix::Other => None,
        };
    }
    prefixes
}

/// The prefix that starts at `at` in `window`, with the blanks behind it:
/// where it ends and what it is. Every prefix but `(` needs a space or tab
/// behind it. `options_of` is the prefix word whose options may follow, if
/// any. `separators` is how many separator bytes it may still hold. `None`
/// at an option that makes `command` describe the command behind it.
fn prefix_token(
    window: &[u8],
    at: usize,
    options_of: Option<Prefix>,
    words: Words,
    separators: &mut usize,
) -> Option<(usize, Prefix)> {
    let (end, kind) = match *window.get(at)? {
        b'(' => return Some((at + 1 + blanks(window, at + 1), Prefix::Subshell)),
        b'{' | b'!' => (at + 1, Prefix::Other),
        b'0'..=b'9' | b'<' | b'>' => (redirection_end(window, at, words, separators)?, Prefix::Other),
        b'-' if options_of.is_some() => {
            let end = option_end(window, at, words, separators)?;
            let describes = window
                .get(at..end)
                .unwrap_or_default()
                .iter()
                .take_while(|&&b| !matches!(b, b' ' | b'\t'))
                .any(|&b| matches!(b, b'v' | b'V'));
            if options_of == Some(Prefix::Command) && describes {
                return None;
            }
            (end, Prefix::Option)
        }
        b'A'..=b'Z' | b'a'..=b'z' | b'_' => name_token_end(window, at, words, separators)?,
        _ => return None,
    };
    let blank = blanks(window, end);
    (blank > 0).then_some((end + blank, kind))
}

/// An assignment word (`NAME=value`, `NAME+=value`) or a prefix word that
/// starts at `at`: where it ends and what it is.
fn name_token_end(window: &[u8], at: usize, words: Words, separators: &mut usize) -> Option<(usize, Prefix)> {
    let name_end = at
        + window
            .get(at..)
            .unwrap_or_default()
            .iter()
            .take_while(|&&b| is_word(b))
            .count();
    match (window.get(name_end), window.get(name_end + 1)) {
        (Some(b'='), _) => Some((shell_word_end(window, name_end + 1, words, separators)?, Prefix::Other)),
        (Some(b'+'), Some(b'=')) => Some((shell_word_end(window, name_end + 2, words, separators)?, Prefix::Other)),
        _ => match window.get(at..name_end) {
            Some(b"command") => Some((name_end, Prefix::Command)),
            Some(name) if PREFIX_WORDS.contains(&name) => Some((name_end, Prefix::Word)),
            _ => None,
        },
    }
}

/// A redirection that starts at `at`: an optional descriptor number, an
/// operator, optional spaces and tabs, and a target word. Where it ends.
fn redirection_end(window: &[u8], at: usize, words: Words, separators: &mut usize) -> Option<usize> {
    let op = at
        + window
            .get(at..)
            .unwrap_or_default()
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
    let rest = window.get(op..).unwrap_or_default();
    let operator = REDIRECTIONS.into_iter().find(|operator| rest.starts_with(operator))?;
    let held = operator.iter().filter(|&&b| is_separator(b)).count();
    *separators = separators.checked_sub(held)?;
    let target = op + operator.len() + blanks(window, op + operator.len());
    shell_word_end(window, target, words, separators).filter(|&end| end > target)
}

/// An option of a prefix word that starts at `at` (a word that starts with
/// `-`), with its argument if it takes one. Where it ends.
fn option_end(window: &[u8], at: usize, words: Words, separators: &mut usize) -> Option<usize> {
    let end = shell_word_end(window, at, words, separators)?;
    if !window
        .get(at..end)
        .is_some_and(|option| OPTIONS_WITH_AN_ARGUMENT.contains(&option))
    {
        return Some(end);
    }
    let argument = end + blanks(window, end);
    shell_word_end(window, argument, words, separators).filter(|&arg_end| argument > end && arg_end > argument)
}

/// The end of the shell word (an assignment value, a redirection target, an
/// option) that starts at `at`: unquoted bytes up to a blank or an operator
/// byte, with quoted parts and escapes read whole. The word may be empty.
/// `None` when a quote does not close, or an escape does not end, within
/// `window`, when the word holds more separator bytes than `separators`
/// (which it uses up), or where `words` finds text that is no shell command
/// line.
fn shell_word_end(window: &[u8], mut at: usize, words: Words, separators: &mut usize) -> Option<usize> {
    loop {
        match window.get(at) {
            None | Some(b' ' | b'\t' | b'\n' | b'\r' | b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>' | b'`') => {
                return Some(at);
            }
            Some(b'\\') => {
                let run = window
                    .get(at..)
                    .unwrap_or_default()
                    .iter()
                    .take_while(|&&b| b == b'\\')
                    .count();
                let behind = window.get(at + run);
                if words == Words::NotThroughCode && matches!(behind, Some(b'n' | b'r')) {
                    return None;
                }
                // Backslashes escape one another in pairs; an odd one left
                // over escapes the byte behind the run.
                at += run;
                if run % 2 == 1 {
                    if is_separator(*behind?) {
                        *separators = separators.checked_sub(1)?;
                    }
                    at += 1;
                }
            }
            Some(b'\'') => at = quoted_part_end(window, at + 1, b'\'', false, words, separators)?,
            Some(b'"') => at = quoted_part_end(window, at + 1, b'"', true, words, separators)?,
            Some(b'$') if window.get(at + 1) == Some(&b'\'') => {
                at = quoted_part_end(window, at + 2, b'\'', true, words, separators)?;
            }
            Some(_) => at += 1,
        }
    }
}

/// The offset behind the quoted part of a shell word whose text starts at
/// `from` and that `quote` closes. `None` when it does not close within
/// `window`, holds more separator bytes than `separators` (which it uses up),
/// or, read [`Words::NotThroughCode`], is the boundary between two strings of
/// a list: it holds bytes but no word character, and more of the word follows
/// it, not the word's end or another quoted part (`'`, `"`, `$'`, `$"`).
fn quoted_part_end(
    window: &[u8],
    from: usize,
    quote: u8,
    escapes: bool,
    words: Words,
    separators: &mut usize,
) -> Option<usize> {
    let close = closing_quote(window, from, quote, escapes, separators)?;
    let end = close + 1;
    if words == Words::AsAShell {
        return Some(end);
    }
    let text = window.get(from..close).unwrap_or_default();
    let code = !text.is_empty() && !text.iter().copied().any(is_word);
    let runs_on = match window.get(end) {
        None
        | Some(b' ' | b'\t' | b'\n' | b'\r' | b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>' | b'`' | b'\'' | b'"') => {
            false
        }
        Some(b'$') => !matches!(window.get(end + 1), Some(b'\'' | b'"')),
        Some(_) => true,
    };
    (!(code && runs_on)).then_some(end)
}

/// The offset of the `quote` that closes a quoted part whose text starts at
/// `from`, a backslash escaping the byte behind it when `escapes` holds.
/// `None` when it does not close within `window` or holds more separator
/// bytes than `separators` (which it uses up).
fn closing_quote(window: &[u8], from: usize, quote: u8, escapes: bool, separators: &mut usize) -> Option<usize> {
    let mut at = from;
    loop {
        let b = *window.get(at)?;
        if b == quote {
            return Some(at);
        }
        let escape = escapes && b == b'\\';
        let quoted = if escape { *window.get(at + 1)? } else { b };
        if is_separator(quoted) {
            *separators = separators.checked_sub(1)?;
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
        Disguise, MAX_PREFIX_BYTES, MAX_PREFIX_SEPARATORS, MAX_PREFIX_TOKENS, after_separator, behind_prefixes,
        continues_a_line,
    };

    /// The command word behind the first byte of `value` (its separator).
    fn word(value: &str) -> Option<(String, Disguise, bool)> {
        after_separator(value.as_bytes(), 0).map(|w| (w.name().to_string(), w.disguise, w.in_subshell))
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
        let behind = |value: &str| behind_prefixes(value.as_bytes(), 0).map(|p| (p.end, p.in_subshell));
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
        // The words among them are read as a shell reads them; a JSON line
        // break read undecoded and the boundary between two strings of a list
        // end the prefixes.
        assert_eq!(behind("x='a;b c' id"), Some((10, false)));
        assert_eq!(behind("x='a'\"b\"$'c' id"), Some((13, false)));
        assert_eq!(behind("x=\"a\"b id"), Some((7, false)));
        assert_eq!(behind("x=a\", \"$'b' id"), Some((12, false)));
        assert_eq!(behind("x=a\"\"b id"), Some((7, false)));
        assert_eq!(behind("x=a\", \" id"), Some((8, false)));
        assert_eq!(behind("x=a\", \"b id"), None);
        assert_eq!(behind("x=a', 'b id"), None);
        assert_eq!(behind("x=a$'-'b id"), None);
        assert_eq!(behind("x=a\\; id"), Some((6, false)));
        assert_eq!(behind("x=a\\\\b\\\\\\t id"), Some((11, false)));
        assert_eq!(behind("x=utf-8\\r\\nb id"), None);
        assert_eq!(behind("x=utf-8\\\\r\\\\nb id"), None);
        assert_eq!(behind("x=\\\\\\n id"), None);
        assert_eq!(behind("x=\"a\\nb\" id"), Some((9, false)));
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
        let first = |value: &str| after_separator(value.as_bytes(), 0).map(|w| w.json_escape_first);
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

    #[test]
    fn prefixes_stop_at_their_caps() {
        let tokens = |n: usize| format!(";{}i'd'", "x=1 ".repeat(n));
        assert_eq!(hidden(&tokens(MAX_PREFIX_TOKENS)).as_deref(), Some("id"));
        assert!(hidden(&tokens(MAX_PREFIX_TOKENS + 1)).is_none());

        let parens = |n: usize| format!(";{}i'd'", "(".repeat(n));
        assert_eq!(hidden(&parens(MAX_PREFIX_TOKENS)).as_deref(), Some("id"));
        assert!(hidden(&parens(MAX_PREFIX_TOKENS + 1)).is_none());

        // The command word starts at most MAX_PREFIX_BYTES behind the start.
        let long = |n: usize| format!("; x={} i'd'", "a".repeat(n));
        let fits = MAX_PREFIX_BYTES - "x= ".len();
        assert_eq!(hidden(&long(fits)).as_deref(), Some("id"));
        assert!(hidden(&long(fits + 1)).is_none());

        let quoted = |n: usize| format!(";x='{}' i'd'", ";".repeat(n));
        assert_eq!(hidden(&quoted(MAX_PREFIX_SEPARATORS)).as_deref(), Some("id"));
        assert!(hidden(&quoted(MAX_PREFIX_SEPARATORS + 1)).is_none());
        let redirections = |n: usize| format!(";{}i'd'", "2>&1 ".repeat(n));
        assert_eq!(hidden(&redirections(MAX_PREFIX_SEPARATORS)).as_deref(), Some("id"));
        assert!(hidden(&redirections(MAX_PREFIX_SEPARATORS + 1)).is_none());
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
