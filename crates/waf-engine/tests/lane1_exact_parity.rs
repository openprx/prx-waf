//! Lane 1 exactness test (B53 T2): the linear-time rewrite of the SQL injection,
//! XSS, command injection and traversal patterns must change no detection.
//!
//! The oracle is the four detectors' patterns as they were once B55b merged
//! (`9a7584d`), copied below verbatim and compiled with plain `RegexSet::new`
//! and `Regex::new`, plus RCE-001 shapes 8 and 9 (B57) as one regex and a
//! plain loop over every separator. For every input, each detector's full set of matched rules
//! (`matched_rules`) must equal the oracle's, and the verdict `Check::check`
//! returns for the input as a request body (rule id, and the "after shell quote
//! removal" detail of the command-injection copy) must equal the oracle's first
//! hit under the old evaluation order.
//!
//! Inputs, all from fixed seeds (see `support/lane1_corpus.rs`):
//!
//! * in CI (debug profile): `CI_INPUTS` generated strings of 1 to 320
//!   characters and every committed fixture row;
//! * in release, run by the runner at acceptance (both `#[ignore]`): 200,000
//!   generated strings, and the soak of 10 million generated strings plus the
//!   64 KiB DFA corpus:
//!
//!   ```text
//!   cargo test --release --locked -p waf-engine --test lane1_exact_parity -- --ignored --nocapture
//!   ```
//!
//! The volume is split because the oracle is slow by construction: its
//! patterns are the ones that fall back to the `PikeVM`, and an unoptimised
//! build runs them at about 14 ms per input.

// The soak prints its progress and the mismatches it finds.
#![allow(clippy::print_stdout)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "support/lane1_corpus.rs"]
mod lane1_corpus;

use std::collections::HashMap;
use std::sync::Arc;

use bytes::Bytes;
use regex::{Regex, RegexSet};
use waf_common::{DefenseConfig, DetectionResult, HostConfig, RequestCtx};
use waf_engine::checks::{Check, DirTraversalCheck, RceCheck, SqlInjectionCheck, XssCheck};

use lane1_corpus::{Generator, dfa_corpus, fixture_inputs, literal_tokens};

/// RCE-001 shape 8's tail behind a separator, without its anchor (B57).
macro_rules! RCE_001_HEAD_TAIL {
    () => {
        concat!(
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
            RCE_001_QUOTED_TAIL!(),
        )
    };
}

/// RCE-001 shape 6's quoted command word and what follows it, as shape 8
/// reuses it (B57).
macro_rules! RCE_001_QUOTED_TAIL {
    () => {
        concat!(
            r#"(?:'(?:whoami|uname)'|\\?"(?:whoami|uname)\\?")[ \t]*(?:$|[;|&`\r\n"\\])"#,
            r"|(?:'(?:whoami|uname|curl|wget|nc|ncat|netcat|nmap|bash|zsh|sh|python[23]?|perl|ruby|php|cat|rm|chmod|base64|mkfifo)'",
            r#"|\\?"(?:whoami|uname|curl|wget|nc|ncat|netcat|nmap|bash|zsh|sh|python[23]?|perl|ruby|php|cat|rm|chmod|base64|mkfifo)\\?")"#,
            r#"[ \t]+(?:[-+]{1,2}[a-z0-9]|[^\s;,'"|&]{0,40}[/.:0-9])"#,
        )
    };
}

/// The Lane 1 patterns and the command-injection quote-removal copy as at
/// `9a7584d` (B55b merged into `embargo`), before the linear-time rewrite.
/// Frozen: never edit these to follow a production change; a deliberate
/// detection change updates the oracle in its own reviewed commit.
#[allow(clippy::all, clippy::pedantic, clippy::nursery)]
mod oracle {
    use std::ops::Range;

    pub const SQLI: &[&str] = &[
        r"(?i)\bunion\b(?:[\s/*(]|all\b)+select\b",
        concat!(
            r"(?i)(?:'\s{0,4}--",
            r#"|'\s{0,4}#[ \t]{0,4}(?:$|[&"'\]}])"#,
            r"|/\*[\s\S]{0,64}?\*/\s*(?:select|union|drop|insert|update|delete|exec|xp_)",
            r"|(?:select|union|drop|insert|update|delete)\s*/\*[\s\S]{0,64}?\*/)",
        ),
        concat!(
            r"(?i)(?:'[\s]*;[\s]*(?:drop|delete|insert|update|exec|select|truncate)\b",
            r"|;\s*(?:drop|truncate)\s+(?:table|database)\b",
            r"|;\s*delete\s+from\b",
            r"|;\s*insert\s+into\b",
            r"|;\s*update\s+\w{1,64}\s+set\b",
            r"|;\s*exec(?:ute)?\s)",
        ),
        r"(?i)\b(sleep|benchmark|waitfor[\s]+delay|pg_sleep)\s*\(",
        r"(?i)\bxp_cmdshell\b",
        r"(?i)\b(information_schema\s*\.\s*\w+|sys\.(tables|columns|databases)|sysobjects|sysusers)\b",
        concat!(
            r"(?i)(?:\b(?:or|and)\b\s*'[^']*'\s*=\s*'",
            r#"|(?:^|[=(,'"\[{:])\s*-?[0-9]+\s+(?:or|and)\s+[0-9]+\s*(?:=|<>|!=|<=?|>=?)\s*[0-9])"#,
        ),
        r"(?i)\bload_file\s*\(",
        r"(?i)\binto[\s]+(outfile|dumpfile)\b",
        r"(?i)[=(,<>]\s*0x[0-9a-f]{4,}\b",
        concat!(
            r"(?i)(?:'\s*(?:or|and)\s+[^']{0,32}[=<>]",
            r"|'\s*union\s+(?:all\s+)?select\b",
            r"|'\s*(?:drop|truncate)\s+(?:table|database)\b",
            r"|'\s*insert\s+into\b",
            r"|'\s*update\s+\w{1,64}\s+set\b",
            r"|'\s*delete\s+from\b",
            r"|'\s*exec(?:ute)?\b",
            r"|'\s*select\s+[\w*])",
        ),
        r"(?i)\b(mysql\.(user|db)|master\.\.(sysdatabases|sysobjects))\b",
    ];

    pub const XSS: &[&str] = &[
        r"(?i)<\s*/?\s*script[\s/>]",
        r"(?i)\bon(abort|blur|change|click|dblclick|drag|drop|error|focus|hashchange|input|keydown|keypress|keyup|load|message|mousedown|mousemove|mouseout|mouseover|mouseup|paste|popstate|reset|resize|scroll|select|submit|touchend|touchmove|touchstart|unload|wheel)\s*=",
        concat!(
            r"(?i)j[\s]*a[\s]*v[\s]*a[\s]*s[\s]*c[\s]*r[\s]*i[\s]*p[\s]*t[\s]*:[\s]{0,4}",
            r"(?:[a-z_$][\w$.]{0,32}[\s]{0,4}[(\[]",
            r"|//|/\*|void|alert|prompt|confirm|eval|document|window|location|top\b|self\b|this\b",
            r"|fetch|import|new[\s]|&#|%[0-9a-f]{2}|\\u00)",
        ),
        r"(?i)v[\s]*b[\s]*s[\s]*c[\s]*r[\s]*i[\s]*p[\s]*t[\s]*:",
        r"(?i)expression\s*\(",
        r"(?i)data:\s*text/html",
        r"(?i)document\s*\.\s*(cookie|write|writeln|body|location|domain|referrer)",
        r"(?i)\beval\s*\(",
        r"(?i)\.innerHTML\s*=\s*[`'\x22]?\s*(?:<|&lt;|&#)",
        r"(?i)\bfromCharCode\b",
        concat!(
            r"(?:&#\s*0*(?:x0*(?:3[ceCE]|2[27]|60)|60|62|34|39|96)\s*;",
            r"|(?:&#\s*x?0*[0-9a-fA-F]{1,6}\s*;){8,})",
        ),
        r"(?i)<\s*svg[^>]*\bon\w+\s*=",
        r"(?i)<\s*img[^>]*src\s*=\s*javascript:",
        r"(?i)<\s*iframe[\s/>]",
        r"(?i)<\s*(object|embed)[\s/>]",
        concat!(
            r"(?i)<\s*(?:svg|math)\b[\s\S]{0,300}?",
            r"(?:<\s*script|\bon\w{2,20}\s*=|xlink:href|<\s*(?:use|animate|set|foreignobject|maction)\b)",
        ),
    ];

    pub const XSS_017: &str = concat!(
        r#"(?i)<[a-z][a-z0-9:-]{0,31}(?:[^<>"';{}()&|]|=\s*[^\s>"'][^\s>]*|"[^"]*"|'[^']*')*?"#,
        r#"(?:[\s/]|"[^"]*"|'[^']*')on[a-z]{3,30}\s*=(?:[^=]|$)"#,
    );

    pub const RCE_001: &str = concat!(
        // (1) value-boundary prefix
        r#"(?:^[^\s|;&`]{1,64}|[=?:,"'\[{(][^\s|;&`]{0,64})"#,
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

    pub const RCE_001_PIPE: &str = concat!(
        r#"(?:^|[=?:,"'\[{(])"#,
        r"(?:(?:[^\s|;&`]{0,63}[0-9]|[^\s|;&`]{0,64}[./][A-Za-z0-9_-][^\s|;&`]{0,64})\|[ \t]*|\|)",
        r"(?:cat|ls|dir|sh|fish|nc|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64)",
        r"(?:$|[^\w=.|-])",
    );

    pub const RCE_001_LINE: &str = concat!(
        r#"(?:(?:^|[=?:,"'\[{(])(?:[^\s|;&`]{0,63}[0-9]|[^\s|;&`]{0,64}[./][A-Za-z0-9_-][^\s|;&`]{0,64})|^|=)"#,
        r"(?:[^\S\n]*(?:[;&`]{1,2}|\|\|?)[^\S\r\n]*|[^\S\r\n]*)[\r\n][\r\n \t\x0b\x0c]*",
        r"(?:(?:whoami|uname|passthru|popen|mkfifo|chmod|nmap|ncat|wget|curl|bash|zsh)(?:$|[\s;|&`])",
        r"|(?:cat|ls|dir|sh|fish|nc|netcat|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64|chown|dd|shred)",
        r"(?:[ \t]*(?:$|[\r\n;|&`])|[ \t]+(?:[-+]{1,2}[A-Za-z0-9]|[^\s;|&`]{0,40}/|[0-9])))",
    );

    pub const RCE_001_QUOTED: &str = concat!(
        r#"(?:^[^\s|;&`]{0,64}|[=?:,"'\[{(][^\s|;&`]{0,64})[^\S\n]*"#,
        r"(?:[;&`\r\n]{1,2}|\|\|?)[ \t]*",
        r#"(?:(?:'(?:whoami|uname)'|\\?"(?:whoami|uname)\\?")[ \t]*(?:$|[;|&`\r\n"\\])"#,
        r"|(?:'(?:whoami|uname|curl|wget|nc|ncat|netcat|nmap|bash|zsh|sh|python[23]?|perl|ruby|php|cat|rm|chmod|base64|mkfifo)'",
        r#"|\\?"(?:whoami|uname|curl|wget|nc|ncat|netcat|nmap|bash|zsh|sh|python[23]?|perl|ruby|php|cat|rm|chmod|base64|mkfifo)\\?")"#,
        r#"[ \t]+(?:[-+]{1,2}[a-z0-9]|[^\s;,'"|&]{0,40}[/.:0-9]))"#,
    );

    pub const RCE_001_PAD: &str = concat!(
        r#"(?:^[^\s|;&`]{1,64}|[=?:,"'\[{(][^\s|;&`]{0,64})"#,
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
        r"|",
        // (g) a value-like head, a run holding a blank other than a space, tab or
        //     line feed, then any separator and blanks; since B57 the run also
        //     takes an invisible non-blank (a control or a default-ignorable
        //     code point), and holding one is enough
        r#"(?:^|[=?:,"'\[{(])(?:[^\s|;&`]{0,63}[0-9]|[^\s|;&`]{0,64}[./][A-Za-z0-9_-][^\s|;&`]{0,64})"#,
        r"(?:[^\S\n]|[\x00-\x08\x0e-\x1f\x7f-\x84\x86-\x9f\u{ad}\u{34f}\u{61c}\u{115f}\u{1160}\u{17b4}\u{17b5}\u{180b}-\u{180f}\u{200b}-\u{200f}\u{202a}-\u{202e}\u{2060}-\u{206f}\u{3164}\u{fe00}-\u{fe0f}\u{feff}\u{ffa0}\u{fff0}-\u{fff8}\u{1bca0}-\u{1bca3}\u{1d173}-\u{1d17a}\u{e0000}-\u{e0fff}])*",
        r"(?:[^\S \t\n]|[\x00-\x08\x0e-\x1f\x7f-\x84\x86-\x9f\u{ad}\u{34f}\u{61c}\u{115f}\u{1160}\u{17b4}\u{17b5}\u{180b}-\u{180f}\u{200b}-\u{200f}\u{202a}-\u{202e}\u{2060}-\u{206f}\u{3164}\u{fe00}-\u{fe0f}\u{feff}\u{ffa0}\u{fff0}-\u{fff8}\u{1bca0}-\u{1bca3}\u{1d173}-\u{1d17a}\u{e0000}-\u{e0fff}])",
        r"(?:[^\S\n]|[\x00-\x08\x0e-\x1f\x7f-\x84\x86-\x9f\u{ad}\u{34f}\u{61c}\u{115f}\u{1160}\u{17b4}\u{17b5}\u{180b}-\u{180f}\u{200b}-\u{200f}\u{202a}-\u{202e}\u{2060}-\u{206f}\u{3164}\u{fe00}-\u{fe0f}\u{feff}\u{ffa0}\u{fff0}-\u{fff8}\u{1bca0}-\u{1bca3}\u{1d173}-\u{1d17a}\u{e0000}-\u{e0fff}])*(?:[;&`]{1,2}|\|\|?)[ \t]*",
        r"(?:whoami|uname|passthru|popen|mkfifo|chmod|nmap|ncat|wget|curl|bash|zsh",
        r"|cat|ls|dir|sh|fish|nc|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64)",
        r"(?:$|[^\w=.|-])",
    );

    /// RCE-001 shape 8 (B57): a command behind a head of any length, one regex
    /// with branches (h1) (a `;`, `&`, backtick or `||` separator glued to the
    /// head, a `;` that closes a character reference excepted), (h2) (a lone
    /// pipe behind two or more words from a value boundary) and (h3) (a line
    /// break behind such a head). Added by B57's own commit.
    pub const RCE_001_HEAD: &str = concat!(
        r"(?:[^\s;&|`#A-Za-z0-9]|(?:^|[^&#A-Za-z0-9])[#A-Za-z0-9]+)(?:[;&`]{1,2}|\|\|)[ \t]*(?:",
        RCE_001_HEAD_TAIL!(),
        r")|&[#A-Za-z0-9]+(?:[&`][;&`]?|\|\|)[ \t]*(?:",
        RCE_001_HEAD_TAIL!(),
        r#")|(?:^|["'=])[^"'=;|&`\r\n]*[^\s"'=;|&`][^\S\r\n]+[^"'=;|&`\r\n]*[^\s"'=;|&`]\|[ \t]*(?:"#,
        RCE_001_HEAD_TAIL!(),
        r#")|(?:^|["'=])[^"'=;|&`\r\n]*[^\s"'=;|&`][^\S\r\n]+[^"'=;|&`\r\n]*[^\s"'=;|&`][^\S\r\n]*[\r\n][\r\n \t\x0b\x0c]*(?:"#,
        r"(?:whoami|uname|passthru|popen|mkfifo|chmod|nmap|ncat|wget|curl|bash|zsh",
        r"|cat|ls|dir|sh|fish|nc|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64)",
        r#"(?:[ \t\r\n\x0b\x0c]*$|[ \t]*[;&`"'\\<])"#,
        r"|",
        RCE_001_QUOTED_TAIL!(),
        r")",
    );

    /// RCE-001 shape 9 (B57): the command name a split command word joins
    /// into, then the end or any char but a word char or a `.` behind the
    /// word.
    pub const RCE_001_SPLIT_WORD: &str = concat!(
        r"\A(?:whoami|uname|passthru|popen|mkfifo|chmod|nmap|ncat|wget|curl|bash|zsh",
        r"|cat|ls|dir|sh|fish|nc|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64",
        r"|chown|dd|shred|netcat)",
        r"(?:$|[^\w.])",
    );

    /// Shape 9's command word right behind a separator and its spaces and tabs.
    pub const RCE_001_COMMAND_WORD: &str = r#"\A[ \t]*([A-Za-z0-9_'"\\^$@*!{}()]+)"#;

    /// RCE-001 shape 9 on `value`: at every `;`, `&`, `|`, backtick, CR or LF,
    /// the word behind it joins, under [`without_shell_quoting`], into a
    /// command name.
    pub fn split_word(value: &str, word: &regex::Regex, name: &regex::Regex) -> bool {
        value.char_indices().any(|(at, c)| {
            if !matches!(c, ';' | '&' | '|' | '`' | '\r' | '\n') {
                return false;
            }
            let rest = &value[at + 1..];
            let Some(found) = word.captures(rest).and_then(|caps| caps.get(1)) else {
                return false;
            };
            without_shell_quoting(found.as_str()).is_some_and(|mut joined| {
                if let Some(next) = rest[found.end()..].chars().next() {
                    joined.push(next);
                }
                name.is_match(&joined)
            })
        })
    }

    /// RCE-001 shape 10 (B109), written out plainly on `&str`: behind every
    /// `;`, `&`, `|`, backtick, CR or LF (but a line feed behind an odd run of
    /// backslashes) and the spaces and tabs after it, the shell prefixes (a
    /// subshell `(`, a brace group `{ `, `! `, assignments, redirections, the
    /// prefix words with their options) are read past: at most 16 of them,
    /// holding at most 8 separator chars together, with the command word at
    /// most 512 bytes in. The command word is then read through the shell's
    /// quote removal. A word that quoting, an ANSI-C escape or an empty
    /// expansion hid matches when it is a command name. A word quoted whole,
    /// or changed only by backslashes in front of its chars, matches only
    /// behind shape 8 (h1)'s separator run glued to a char that is neither
    /// blank nor a quote (and not a character reference's `;`), with the end
    /// of the value or of its JSON string, a `&`, backtick or redirection, a
    /// subshell's `)`, or an argument like shape 6's behind it (for a quoted
    /// word, only behind shape 6's names). The JSON string's end does not
    /// count behind an escaped word that starts with one of JSON's own
    /// escapes. Added by B109's own commit.
    pub mod hidden {
        use regex::Regex;

        const MAX_PREFIXES: usize = 16;
        const MAX_PREFIX_BYTES: usize = 512;
        const MAX_PREFIX_SEPARATORS: usize = 8;
        const MAX_NAME: usize = 8;
        const SEPARATORS: &str = ";&|`\r\n";
        const PREFIX_WORDS: [&str; 6] = ["time", "exec", "env", "nohup", "command", "builtin"];
        const OPTIONS_WITH_AN_ARGUMENT: [&str; 7] = ["-a", "-u", "-C", "-P", "-S", "-f", "-o"];
        /// Shape 6's names, which may take shape 6's argument.
        const QUOTED_ARGUMENT_NAMES: [&str; 22] = [
            "whoami", "uname", "curl", "wget", "nc", "ncat", "netcat", "nmap", "bash", "zsh", "sh", "python",
            "python2", "python3", "perl", "ruby", "php", "cat", "rm", "chmod", "base64", "mkfifo",
        ];

        /// Shape 8 (h1)'s separator run ending the text, glued to a char that
        /// is neither blank, a separator nor a quote; a `;` that closes a
        /// character reference is no separator.
        pub const GLUED_RUN: &str = concat!(
            r##"(?:[^\s;&|`'"#A-Za-z0-9]|(?:^|[^&#A-Za-z0-9])[#A-Za-z0-9]+)(?:[;&`]{1,2}|\|\|)\z"##,
            r"|&[#A-Za-z0-9]+(?:[&`][;&`]?|\|\|)\z",
        );
        /// What may follow a command word quoted whole: the end of the value
        /// or of its JSON string, `&`, a backtick or a redirection.
        pub const QUOTED_END: &str = r#"\A[ \t]*(?:\z|[&`"\\<>])"#;
        /// ... or, for shape 6's names, an argument like shape 6's.
        pub const QUOTED_ARGUMENT: &str = r#"\A[ \t]+(?:[-+]{1,2}[a-z0-9]|[^\s;,'"|&]{0,40}[/.:0-9])"#;
        /// An empty expansion.
        const EXPANSION: &str = r"\$(?:[@*!1-9]|\(\)|\{\}|\{[@*!]\}|\{[1-9][0-9]{0,5}\})";

        pub struct Regexes {
            glued: Regex,
            end: Regex,
            argument: Regex,
            single: Regex,
            ansi_c: Regex,
            ansi_c_escape: Regex,
            double: Regex,
            expansion: Regex,
            redirection: Regex,
            assignment: Regex,
            name_word: Regex,
        }

        impl Regexes {
            pub fn new() -> Self {
                let double = format!(r#"\A\$?"((?:[A-Za-z0-9_]|{EXPANSION}|\\\n)*)""#);
                Self {
                    glued: Regex::new(GLUED_RUN).expect("glued run"),
                    end: Regex::new(QUOTED_END).expect("quoted end"),
                    argument: Regex::new(QUOTED_ARGUMENT).expect("quoted argument"),
                    single: Regex::new(r"\A'([A-Za-z0-9_]*)'").expect("single"),
                    ansi_c: Regex::new(
                        r"\A\$'((?:[A-Za-z0-9_]|\\(?:x[0-9A-Fa-f]{1,2}|u[0-9A-Fa-f]{1,4}|U[0-9A-Fa-f]{1,8}|[0-7]{1,3}))*)'",
                    )
                    .expect("ansi-c"),
                    ansi_c_escape: Regex::new(
                        r"\\(?:x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{1,4})|U([0-9A-Fa-f]{1,8})|([0-7]{1,3}))",
                    )
                    .expect("ansi-c escape"),
                    double: Regex::new(&double).expect("double"),
                    expansion: Regex::new(&format!(r"\A{EXPANSION}")).expect("expansion"),
                    redirection: Regex::new(r"\A[0-9]*(?:<<<|<<-|>>|>\||>&|<<|<>|<&|>|<)[ \t]*").expect("redirection"),
                    assignment: Regex::new(r"\A[A-Za-z_][A-Za-z0-9_]*\+?=").expect("assignment"),
                    name_word: Regex::new(r"\A[A-Za-z_][A-Za-z0-9_]*").expect("name word"),
                }
            }
        }

        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        enum Disguise {
            Plain,
            WholeQuoted,
            /// Only backslashes in front of word chars; `true` when the word
            /// starts with one of JSON's own escapes (`\n`, `\r`, `\t`, `\b`,
            /// `\f`).
            Escaped(bool),
            Hidden,
        }

        /// Shape 10 on `value`; `name` is shape 9's name regex.
        pub fn matches(value: &str, re: &Regexes, name: &Regex) -> bool {
            value.char_indices().any(|(at, c)| {
                if !SEPARATORS.contains(c) {
                    return false;
                }
                let backslashes = value[..at].len() - value[..at].trim_end_matches('\\').len();
                if c == '\n' && backslashes % 2 == 1 {
                    return false;
                }
                let Some((word, disguise, rest, in_subshell)) = command_word(&value[at + 1..], re) else {
                    return false;
                };
                if !name.is_match(&word) {
                    return false;
                }
                let next = rest.trim_start_matches([' ', '\t']).chars().next();
                let json_end = matches!(next, Some('"' | '\\'));
                match disguise {
                    Disguise::Plain => false,
                    Disguise::Hidden => true,
                    Disguise::WholeQuoted => {
                        re.glued.is_match(&value[..at + 1])
                            && (re.end.is_match(rest)
                                || (in_subshell && next == Some(')'))
                                || (QUOTED_ARGUMENT_NAMES.contains(&word.as_str()) && re.argument.is_match(rest)))
                    }
                    Disguise::Escaped(json_first) => {
                        re.glued.is_match(&value[..at + 1])
                            && ((re.end.is_match(rest) && !(json_first && json_end))
                                || (in_subshell && next == Some(')'))
                                || re.argument.is_match(rest))
                    }
                }
            })
        }

        /// The command word in `text` (what follows a separator): its name
        /// after quote removal, how it was written, the text behind it, and
        /// whether a `(` was among the prefixes.
        fn command_word<'t>(text: &'t str, re: &Regexes) -> Option<(String, Disguise, &'t str, bool)> {
            let (word_at, in_subshell, _) = prefixes(text, false, re);
            let (name, disguise, len) = read_word(text, word_at, re)?;
            Some((name, disguise, &text[word_at + len..], in_subshell))
        }

        /// The prefixes that start `text` (what follows a separator) past its
        /// spaces and tabs, read within its first 512 bytes past those: the
        /// offset of the command word in `text`, whether a `(` was among them,
        /// and how many there were. A prefix that does not end, with the
        /// blank behind it, within those bytes is not read, nor (since B111)
        /// an option of `command` that holds a `v` or `V`. Shape 11 (B111)
        /// reads them too, `strict`ly: see [`shell_word_len`].
        pub fn prefixes(text: &str, strict: bool, re: &Regexes) -> (usize, bool, usize) {
            let start = text.trim_start_matches([' ', '\t']);
            let mut cut = start.len().min(MAX_PREFIX_BYTES);
            while !start.is_char_boundary(cut) {
                cut -= 1;
            }
            let window = &start[..cut];
            let mut rest = window;
            let (mut in_subshell, mut options, mut count) = (false, false, 0);
            // The prefix word whose options are being read is `command`.
            let mut of_command = false;
            let mut separators_left = MAX_PREFIX_SEPARATORS;
            for _ in 0..MAX_PREFIXES {
                if let Some(after) = rest.strip_prefix('(') {
                    rest = after.trim_start_matches([' ', '\t']);
                    in_subshell = true;
                    options = false;
                    of_command = false;
                    count += 1;
                    continue;
                }
                let Some((len, is_word)) = prefix(rest, options, strict, re) else {
                    break;
                };
                let token = &rest[..len];
                // `command -v name` (or `-V`) describes `name`, runs nothing.
                let option = token.starts_with('-');
                if option && of_command && token.split([' ', '\t']).next().is_some_and(|o| o.contains(['v', 'V'])) {
                    break;
                }
                let held = rest[..len].chars().filter(|&c| SEPARATORS.contains(c)).count();
                let after = &rest[len..];
                let trimmed = after.trim_start_matches([' ', '\t']);
                if held > separators_left || trimmed.len() == after.len() {
                    break;
                }
                separators_left -= held;
                rest = trimmed;
                options = is_word;
                if !option {
                    of_command = token == "command";
                }
                count += 1;
            }
            (text.len() - start.len() + window.len() - rest.len(), in_subshell, count)
        }

        /// The length of the prefix (not `(`) that starts `text`, without the
        /// blanks behind it, and whether it is a prefix word or an option.
        fn prefix(text: &str, options: bool, strict: bool, re: &Regexes) -> Option<(usize, bool)> {
            if text.starts_with(['{', '!']) {
                return Some((1, false));
            }
            if let Some(found) = re.redirection.find(text) {
                let target = shell_word_len(&text[found.end()..], strict)?;
                return (target > 0).then_some((found.end() + target, false));
            }
            if let Some(found) = re.assignment.find(text) {
                return Some((found.end() + shell_word_len(&text[found.end()..], strict)?, false));
            }
            if let Some(found) = re.name_word.find(text) {
                return PREFIX_WORDS.contains(&found.as_str()).then_some((found.end(), true));
            }
            if options && text.starts_with('-') {
                let option = shell_word_len(text, strict)?;
                if !OPTIONS_WITH_AN_ARGUMENT.contains(&&text[..option]) {
                    return Some((option, true));
                }
                let after = &text[option..];
                let argument = after.trim_start_matches([' ', '\t']);
                let len = shell_word_len(argument, strict)?;
                let blanks = after.len() - argument.len();
                return (blanks > 0 && len > 0).then_some((option + blanks + len, true));
            }
            None
        }

        /// The length of the shell word that starts `text`, quoted parts and
        /// escapes read whole; `None` when a quote does not close or a
        /// backslash ends the text. `strict` (shape 11, B111) also gives
        /// `None` where the word holds a JSON line break read undecoded (a
        /// backslash run outside quotes in front of an `n` or `r`) or the
        /// boundary between two strings of a list (a quoted part of chars
        /// that are no ASCII letter, digit or `_`, followed by neither the
        /// word's end nor another quoted part).
        fn shell_word_len(text: &str, strict: bool) -> Option<usize> {
            const ENDS: &str = " \t\n\r;&|()<>`";
            let mut rest = text;
            loop {
                let Some(c) = rest.chars().next() else {
                    return Some(text.len());
                };
                if ENDS.contains(c) {
                    return Some(text.len() - rest.len());
                }
                let quoted = if let Some(r) = rest.strip_prefix("$'") {
                    Some((r, after_quote(r, '\'', true)?))
                } else if let Some(r) = rest.strip_prefix('\'') {
                    Some((r, after_quote(r, '\'', false)?))
                } else if let Some(r) = rest.strip_prefix('"') {
                    Some((r, after_quote(r, '"', true)?))
                } else {
                    None
                };
                rest = if let Some((inner, after)) = quoted {
                    let part = &inner[..inner.len() - after.len() - 1];
                    let code = !part.is_empty() && !part.chars().any(|c| c.is_ascii_alphanumeric() || c == '_');
                    let next_ends = after
                        .chars()
                        .next()
                        .is_none_or(|n| ENDS.contains(n) || n == '\'' || n == '"');
                    let runs_on = !(next_ends || after.starts_with("$'") || after.starts_with("$\""));
                    if strict && code && runs_on {
                        return None;
                    }
                    after
                } else if let Some(r) = rest.strip_prefix('\\') {
                    if strict && r.trim_start_matches('\\').starts_with(['n', 'r']) {
                        return None;
                    }
                    let mut chars = r.chars();
                    chars.next()?;
                    chars.as_str()
                } else {
                    &rest[c.len_utf8()..]
                };
            }
        }

        fn after_quote(text: &str, quote: char, escapes: bool) -> Option<&str> {
            let mut chars = text.char_indices();
            while let Some((i, c)) = chars.next() {
                if c == quote {
                    return Some(&text[i + 1..]);
                }
                if escapes && c == '\\' {
                    chars.next()?;
                }
            }
            None
        }

        fn is_word(c: char) -> bool {
            c.is_ascii_alphanumeric() || c == '_'
        }

        /// The command word at `at` in `text`: its name after quote removal,
        /// how it was written, and its length; `None` when it cannot be a
        /// command name.
        fn read_word(text: &str, at: usize, re: &Regexes) -> Option<(String, Disguise, usize)> {
            let mut name = String::new();
            let (mut bare, mut parts, mut hidden, mut escaped) = (0, 0, false, false);
            let mut pos = at;
            loop {
                let rest = &text[pos..];
                let prev = text[..pos].chars().next_back();
                let Some(c) = rest.chars().next() else { break };
                if is_word(c) {
                    name.push(c);
                    bare += 1;
                    pos += 1;
                } else if " \t\n\r;&|()<>".contains(c) {
                    break;
                } else if c == '\\' {
                    match rest[1..].chars().next() {
                        Some('\n') => {
                            hidden = true;
                            pos += 2;
                        }
                        Some(e) if is_word(e) => {
                            name.push(e);
                            bare += 1;
                            escaped = true;
                            pos += 2;
                        }
                        _ => break,
                    }
                } else if c == '\'' {
                    let caps = re.single.captures(rest)?;
                    name.push_str(&caps[1]);
                    parts += 1;
                    pos += caps[0].len();
                } else if rest.starts_with("$'") {
                    let caps = re.ansi_c.captures(rest)?;
                    let mut bad = false;
                    let decoded = re.ansi_c_escape.replace_all(&caps[1], |e: &regex::Captures| {
                        hidden = true;
                        let (digits, radix) = match (e.get(1), e.get(2), e.get(3), e.get(4)) {
                            (Some(d), _, _, _) | (_, Some(d), _, _) | (_, _, Some(d), _) => (d.as_str(), 16),
                            (_, _, _, Some(d)) => (d.as_str(), 8),
                            _ => ("", 16),
                        };
                        match u32::from_str_radix(digits, radix).ok().and_then(char::from_u32) {
                            Some(c) if is_word(c) => c.to_string(),
                            _ => {
                                bad = true;
                                String::new()
                            }
                        }
                    });
                    if bad {
                        return None;
                    }
                    name.push_str(&decoded);
                    parts += 1;
                    pos += caps[0].len();
                } else if c == '"' || rest.starts_with("$\"") {
                    match re.double.captures(rest) {
                        Some(caps) => {
                            let body = &caps[1];
                            let kept = without_expansions(body, re);
                            hidden |= kept.len() != body.len();
                            name.push_str(&kept);
                            parts += 1;
                            pos += caps[0].len();
                        }
                        None if c == '"' => break,
                        None => return None,
                    }
                } else if c == '$' {
                    let found = re.expansion.find(rest)?;
                    hidden = true;
                    pos += found.end();
                } else if c == '`' {
                    let pair = rest.starts_with("``")
                        && prev.is_some_and(is_word)
                        && rest[2..].chars().next().is_some_and(is_word);
                    if !pair {
                        break;
                    }
                    hidden = true;
                    pos += 2;
                } else if c == '^' {
                    if !(prev.is_some_and(is_word) && rest[1..].chars().next().is_some_and(is_word)) {
                        return None;
                    }
                    hidden = true;
                    pos += 1;
                } else {
                    return None;
                }
                if name.len() > MAX_NAME {
                    return None;
                }
            }
            let disguise = if hidden || parts > 1 || (parts == 1 && bare > 0) {
                Disguise::Hidden
            } else if parts == 1 {
                Disguise::WholeQuoted
            } else if escaped {
                let json_first = ["\\b", "\\f", "\\n", "\\r", "\\t"]
                    .iter()
                    .any(|e| text[at..].starts_with(e));
                Disguise::Escaped(json_first)
            } else {
                Disguise::Plain
            };
            Some((name, disguise, pos - at))
        }

        /// A double-quoted body without its empty expansions and line
        /// continuations: the word chars it holds.
        fn without_expansions(body: &str, re: &Regexes) -> String {
            let mut out = String::new();
            let mut rest = body;
            while let Some(c) = rest.chars().next() {
                if let Some(found) = re.expansion.find(rest) {
                    rest = &rest[found.end()..];
                } else if let Some(r) = rest.strip_prefix("\\\n") {
                    rest = r;
                } else {
                    out.push(c);
                    rest = &rest[c.len_utf8()..];
                }
            }
            out
        }
    }

    /// RCE-001 shape 11 (B111), written out plainly on `&str`: wherever shape
    /// 8 asks its tail (behind (h1)'s separator run glued to its head, (h2)'s
    /// lone pipe behind a head of words at a value boundary, or (h3)'s line
    /// break behind such a head, with the spaces and tabs or line blanks
    /// after them), shape 10's prefixes are read past first, and when at
    /// least one was read, shape 8's tail is asked behind them. Behind a
    /// subshell `(`, a command of branches (a) and (b) followed by its `)`
    /// (and any further `)`, spaces and tabs) and then what shape 8's tail
    /// asks behind a command that ends the value also counts. Added by B111's
    /// own commit.
    ///
    /// RCE-001 shape 12 (B111) is [`plain::separator_matches`]: behind shape
    /// 4's pipe and shape 5's line break, each behind the head its pattern
    /// above asks, at least one prefix, then, behind the pipe, what shape 11
    /// asks behind (h1) and (h2)'s separators, or a command of shape 4 or
    /// branch (a): with no subshell among the prefixes, with their shared
    /// guard; behind a subshell, with the subshell's guard: the end, a space,
    /// tab, redirection, `$`, separator, quote, backslash or line break, or
    /// the `)` (and any further `)`, spaces and tabs) and the end, a
    /// separator, quote, backslash, line break or redirection. Behind the
    /// line break, shape 5's command, or, behind a subshell `(`, one of its
    /// names followed by the `)` (and any further `)`, spaces and tabs) and
    /// the end of the value or of the line, or a separator. The subshell's
    /// guard was widened by B111's shape 13 commit.
    ///
    /// RCE-001 shape 13 (B111) is [`plain::token_matches`]: behind the token
    /// head of RCE-001's base pattern, or shape 7 (g)'s value-like head, and
    /// the blank runs and separator runs of the base pattern's branches and
    /// shape 7's, at least one prefix, then what those branches ask there
    /// unprefixed: behind the token head and a glued run with no pipe, or
    /// `||`, a command of branches (a) and (b) with their guard; behind a
    /// glued lone pipe or a two-char run holding one, a command of branch
    /// (a) alone with that guard, or branch (c)'s command with an argument;
    /// behind the token head and any blank run and separator run, branch
    /// (d)'s command with a flag or path; behind shape 7's heads and runs,
    /// (e), (f) and (g)'s command with the guard. Behind a subshell among the
    /// prefixes, the guard is the subshell's. Added by B111's own commit.
    pub mod plain {
        use regex::Regex;

        use super::hidden;

        /// Shape 8 (h1)'s separator run ending the text, glued to its head.
        const H1: &str = concat!(
            r"(?:[^\s;&|`#A-Za-z0-9]|(?:^|[^&#A-Za-z0-9])[#A-Za-z0-9]+)(?:[;&`]{1,2}|\|\|)\z",
            r"|&[#A-Za-z0-9]+(?:[&`][;&`]?|\|\|)\z",
        );
        /// Shape 8 (h2)'s head of words at a value boundary and its pipe,
        /// ending the text.
        const H2: &str = r#"(?:^|["'=])[^"'=;|&`\r\n]*[^\s"'=;|&`][^\S\r\n]+[^"'=;|&`\r\n]*[^\s"'=;|&`]\|\z"#;
        /// Shape 8 (h3)'s head and line break, and the line blanks after it,
        /// ending the text.
        const H3: &str = concat!(
            r#"(?:^|["'=])[^"'=;|&`\r\n]*[^\s"'=;|&`][^\S\r\n]+[^"'=;|&`\r\n]*[^\s"'=;|&`]"#,
            r"[^\S\r\n]*[\r\n][\r\n \t\x0b\x0c]*\z",
        );
        /// Shape 4's head and its pipe, ending the text: a value-like head,
        /// after which the pipe's spaces and tabs are skipped...
        const H4: &str = concat!(
            r#"(?:^|[=?:,"'\[{(])"#,
            r"(?:[^\s|;&`]{0,63}[0-9]|[^\s|;&`]{0,64}[./][A-Za-z0-9_-][^\s|;&`]{0,64})\|\z",
        );
        /// ...or a value's start, where the command follows the pipe at once.
        const H4_OPENS: &str = r#"(?:^|[=?:,"'\[{(])\|\z"#;
        /// Shape 5's head and its line break, ending the text; the line
        /// blanks after it are skipped.
        const H5: &str = concat!(
            r#"(?:(?:^|[=?:,"'\[{(])(?:[^\s|;&`]{0,63}[0-9]|[^\s|;&`]{0,64}[./][A-Za-z0-9_-][^\s|;&`]{0,64})|^|=)"#,
            r"(?:[^\S\n]*(?:[;&`]{1,2}|\|\|?)[^\S\r\n]*|[^\S\r\n]*)[\r\n]\z",
        );
        /// The commands of branches (a) and (b).
        const NAMES: &str = concat!(
            r"(?:whoami|uname|passthru|popen|mkfifo|chmod|nmap|ncat|wget|curl|bash|zsh",
            r"|cat|ls|dir|sh|fish|nc|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64)",
        );
        /// The commands of branch (a).
        const A_NAMES: &str = r"(?:whoami|uname|passthru|popen|mkfifo|chmod|nmap|ncat|wget|curl|bash|zsh)";
        /// What may follow a command of a subshell among the prefixes.
        const SUBSHELL_GUARD: &str = r#"(?:$|[ \t<>$;&`"'\\\r\n]|\)[ \t)]*(?:$|[;&`"'\\\r\n<>]|[0-9]{1,2}[<>]))"#;
        /// RCE-001's token head, ending the text.
        const K1: &str = r#"(?:^[^\s|;&`]{1,64}|[=?:,"'\[{(][^\s|;&`=?:,"'\[{(]{0,64})\z"#;
        /// Shape 7 (g)'s value-like head and its run of blanks other than a
        /// line feed and invisible non-blanks, holding one that is neither a
        /// space nor a tab, ending the text.
        const H7_G: &str = concat!(
            r#"(?:^|[=?:,"'\[{(])(?:[^\s|;&`]{0,63}[0-9]|[^\s|;&`]{0,64}[./][A-Za-z0-9_-][^\s|;&`]{0,64})"#,
            r"(?:[^\S\n]|[\x00-\x08\x0e-\x1f\x7f-\x84\x86-\x9f\u{ad}\u{34f}\u{61c}\u{115f}\u{1160}\u{17b4}\u{17b5}\u{180b}-\u{180f}\u{200b}-\u{200f}\u{202a}-\u{202e}\u{2060}-\u{206f}\u{3164}\u{fe00}-\u{fe0f}\u{feff}\u{ffa0}\u{fff0}-\u{fff8}\u{1bca0}-\u{1bca3}\u{1d173}-\u{1d17a}\u{e0000}-\u{e0fff}])*",
            r"(?:[^\S \t\n]|[\x00-\x08\x0e-\x1f\x7f-\x84\x86-\x9f\u{ad}\u{34f}\u{61c}\u{115f}\u{1160}\u{17b4}\u{17b5}\u{180b}-\u{180f}\u{200b}-\u{200f}\u{202a}-\u{202e}\u{2060}-\u{206f}\u{3164}\u{fe00}-\u{fe0f}\u{feff}\u{ffa0}\u{fff0}-\u{fff8}\u{1bca0}-\u{1bca3}\u{1d173}-\u{1d17a}\u{e0000}-\u{e0fff}])",
            r"(?:[^\S\n]|[\x00-\x08\x0e-\x1f\x7f-\x84\x86-\x9f\u{ad}\u{34f}\u{61c}\u{115f}\u{1160}\u{17b4}\u{17b5}\u{180b}-\u{180f}\u{200b}-\u{200f}\u{202a}-\u{202e}\u{2060}-\u{206f}\u{3164}\u{fe00}-\u{fe0f}\u{feff}\u{ffa0}\u{fff0}-\u{fff8}\u{1bca0}-\u{1bca3}\u{1d173}-\u{1d17a}\u{e0000}-\u{e0fff}])*\z",
        );

        pub struct Regexes {
            h1: Regex,
            h2: Regex,
            h3: Regex,
            tail: Regex,
            line_tail: Regex,
            subshell_tail: Regex,
            subshell_line_tail: Regex,
            h4: Regex,
            h4_opens: Regex,
            h5: Regex,
            pipe_command: Regex,
            subshell_command: Regex,
            line_command: Regex,
            subshell_line_command: Regex,
            k1: Regex,
            h7_g: Regex,
            a_command: Regex,
            a_subshell_command: Regex,
            argument_command: Regex,
            destructive_command: Regex,
        }

        impl Regexes {
            pub fn new() -> Self {
                let line_tail = concat!(
                    r"\A(?:(?:whoami|uname|passthru|popen|mkfifo|chmod|nmap|ncat|wget|curl|bash|zsh",
                    r"|cat|ls|dir|sh|fish|nc|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64)",
                    r#"(?:[ \t\r\n\x0b\x0c]*$|[ \t]*[;&`"'\\<])|"#,
                    RCE_001_QUOTED_TAIL!(),
                    r")",
                );
                Self {
                    h1: Regex::new(H1).expect("h1 head"),
                    h2: Regex::new(H2).expect("h2 head"),
                    h3: Regex::new(H3).expect("h3 head"),
                    tail: Regex::new(concat!(r"\A(?:", RCE_001_HEAD_TAIL!(), ")")).expect("tail"),
                    line_tail: Regex::new(line_tail).expect("line tail"),
                    subshell_tail: Regex::new(&format!(r#"\A{NAMES}[ \t]*\)[ \t)]*(?:$|[;&`"'\\\r\n<])"#))
                        .expect("subshell tail"),
                    subshell_line_tail: Regex::new(&format!(
                        r#"\A{NAMES}[ \t]*\)[ \t)]*(?:[ \t\r\n\x0b\x0c]*$|[ \t]*[;&`"'\\<])"#
                    ))
                    .expect("subshell line tail"),
                    h4: Regex::new(H4).expect("h4 head"),
                    h4_opens: Regex::new(H4_OPENS).expect("h4 opening"),
                    h5: Regex::new(H5).expect("h5 head"),
                    pipe_command: Regex::new(&format!(r"\A{NAMES}(?:$|[^\w=.|-])")).expect("pipe command"),
                    subshell_command: Regex::new(&format!(r"\A{NAMES}{SUBSHELL_GUARD}")).expect("subshell command"),
                    line_command: Regex::new(concat!(
                        r"\A(?:(?:whoami|uname|passthru|popen|mkfifo|chmod|nmap|ncat|wget|curl|bash|zsh)(?:$|[\s;|&`])",
                        r"|(?:cat|ls|dir|sh|fish|nc|netcat|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64",
                        r"|chown|dd|shred)",
                        r"(?:[ \t]*(?:$|[\r\n;|&`])|[ \t]+(?:[-+]{1,2}[A-Za-z0-9]|[^\s;|&`]{0,40}/|[0-9])))",
                    ))
                    .expect("line command"),
                    subshell_line_command: Regex::new(concat!(
                        r"\A(?:whoami|uname|passthru|popen|mkfifo|chmod|nmap|ncat|wget|curl|bash|zsh",
                        r"|cat|ls|dir|sh|fish|nc|netcat|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64",
                        r"|chown|dd|shred)[ \t]*\)[ \t)]*(?:$|[\r\n;|&`])",
                    ))
                    .expect("subshell line command"),
                    k1: Regex::new(K1).expect("token head"),
                    h7_g: Regex::new(H7_G).expect("shape 7 (g) head"),
                    a_command: Regex::new(&format!(r"\A{A_NAMES}(?:$|[^\w=.|-])")).expect("branch (a) command"),
                    a_subshell_command: Regex::new(&format!(r"\A{A_NAMES}{SUBSHELL_GUARD}"))
                        .expect("branch (a) subshell command"),
                    argument_command: Regex::new(concat!(
                        r"\A(?:cat|ls|dir|sh|fish|nc|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64)",
                        r#"[ \t]+[^\s;|&"'\]}]"#,
                    ))
                    .expect("argument command"),
                    destructive_command: Regex::new(concat!(
                        r"\A(?:rm|chmod|chown|mkfifo|dd|shred|nc|ncat|netcat|wget|curl|base64|bash|sh|zsh|python[23]?|perl|ruby|php|cat)",
                        r"[ \t]+(?:[^\s;|&]{1,40}[ \t]+){0,1}(?:[-+]{1,2}[a-z0-9]|[^\s;|&]{0,40}/)",
                    ))
                    .expect("destructive command"),
                }
            }
        }

        /// Shape 11 on `value`; `prefixes` are shape 10's regexes.
        pub fn matches(value: &str, re: &Regexes, prefixes: &hidden::Regexes) -> bool {
            value.char_indices().any(|(at, c)| {
                let end = at + c.len_utf8();
                let head = &value[..end];
                let rest = &value[end..];
                let chain =
                    matches!(c, ';' | '&' | '`' | '|') && (re.h1.is_match(head) || (c == '|' && re.h2.is_match(head)));
                let line = matches!(c, '\r' | '\n') && re.h3.is_match(head);
                (chain
                    && behind(
                        rest.trim_start_matches([' ', '\t']),
                        &re.tail,
                        &re.subshell_tail,
                        prefixes,
                    ))
                    || (line
                        && behind(
                            rest.trim_start_matches(['\r', '\n', ' ', '\t', '\x0b', '\x0c']),
                            &re.line_tail,
                            &re.subshell_line_tail,
                            prefixes,
                        ))
            })
        }

        /// Shape 12 on `value`; `prefixes` are shape 10's regexes.
        pub fn separator_matches(value: &str, re: &Regexes, prefixes: &hidden::Regexes) -> bool {
            value.char_indices().any(|(at, c)| {
                let end = at + c.len_utf8();
                let head = &value[..end];
                let rest = &value[end..];
                let pipe = c == '|'
                    && ((re.h4.is_match(head) && behind_pipe(rest.trim_start_matches([' ', '\t']), re, prefixes))
                        || (re.h4_opens.is_match(head)
                            && !rest.starts_with([' ', '\t'])
                            && behind_pipe(rest, re, prefixes)));
                let line = matches!(c, '\r' | '\n')
                    && re.h5.is_match(head)
                    && behind(
                        rest.trim_start_matches(['\r', '\n', ' ', '\t', '\x0b', '\x0c']),
                        &re.line_command,
                        &re.subshell_line_command,
                        prefixes,
                    );
                pipe || line
            })
        }

        /// At least one prefix starts `text`, and behind them shape 11's tail
        /// matches (or its subshell tail behind a `(` among them), or a
        /// command of shape 4 or branch (a) does, as above.
        fn behind_pipe(text: &str, re: &Regexes, prefixes: &hidden::Regexes) -> bool {
            let (word_at, in_subshell, count) = hidden::prefixes(text, true, prefixes);
            let rest = &text[word_at..];
            let command = if in_subshell {
                &re.subshell_command
            } else {
                &re.pipe_command
            };
            count > 0
                && (re.tail.is_match(rest)
                    || (in_subshell && re.subshell_tail.is_match(rest))
                    || command.is_match(rest))
        }

        /// Shape 13 on `value`; `prefixes` are shape 10's regexes.
        pub fn token_matches(value: &str, re: &Regexes, prefixes: &hidden::Regexes) -> bool {
            value.char_indices().any(|(at, c)| {
                is_separator(c)
                    && !value[..at].ends_with(is_separator)
                    && [1, 2]
                        .into_iter()
                        .any(|len| behind_token_run(value, at, len, re, prefixes))
            })
        }

        /// A separator of RCE-001's runs.
        fn is_separator(c: char) -> bool {
            matches!(c, ';' | '&' | '|' | '`')
        }

        /// Shape 13 behind the run of `len` separators at `at`.
        fn behind_token_run(value: &str, at: usize, len: usize, re: &Regexes, prefixes: &hidden::Regexes) -> bool {
            let Some(run) = value.get(at..at + len).filter(|run| run.chars().all(is_separator)) else {
                return false;
            };
            let behind = &value[at + len..];
            let (word_at, in_subshell, count) = hidden::prefixes(behind, true, prefixes);
            if count == 0 {
                return false;
            }
            let rest = &behind[word_at..];
            let (guarded, a_guarded) = if in_subshell {
                (&re.subshell_command, &re.a_subshell_command)
            } else {
                (&re.pipe_command, &re.a_command)
            };
            let chain = !run.contains('|') || run == "||";
            let lone_pipe = run == "|";
            let front = &value[..at];
            let head = front.trim_end_matches(|c: char| c.is_whitespace() && c != '\n');
            let blanks = &front[head.len()..];
            // Branches (a), (b) and (c): the run glued to the head.
            let glued = blanks.is_empty()
                && if chain {
                    guarded.is_match(rest)
                } else {
                    a_guarded.is_match(rest) || re.argument_command.is_match(rest)
                };
            // Shape 7 (e): blanks other than a space, tab, CR or LF, and the
            // command right behind the run.
            let e = chain
                && !blanks.is_empty()
                && !blanks.contains([' ', '\t', '\r'])
                && !behind.starts_with([' ', '\t'])
                && guarded.is_match(rest);
            // Shape 7 (f): a run of blanks holding a CR.
            let f = (chain || lone_pipe) && blanks.contains('\r') && guarded.is_match(rest);
            (re.k1.is_match(head) && (glued || e || f || re.destructive_command.is_match(rest)))
                || ((chain || lone_pipe) && re.h7_g.is_match(front) && guarded.is_match(rest))
        }

        /// At least one prefix starts `text`, and `tail` matches behind them,
        /// or `subshell` does behind a `(` among them.
        fn behind(text: &str, tail: &Regex, subshell: &Regex, prefixes: &hidden::Regexes) -> bool {
            let (word_at, in_subshell, count) = hidden::prefixes(text, true, prefixes);
            let rest = &text[word_at..];
            count > 0 && (tail.is_match(rest) || (in_subshell && subshell.is_match(rest)))
        }
    }

    pub const RCE: &[&str] = &[
        RCE_001,
        r"\$\([^)]{1,200}\)(?:$|[^.(])",
        concat!(
            r#"(?:^[^\s|;&`]{1,64}|[=?:,"'\[{(][^\s|;&`]{0,64})"#,
            r"`[ \t]*(?:/[a-z][a-z0-9/_.-]{0,24}/)?",
            r"(?:cat|ls|dir|id|whoami|uname|wget|curl|nc|ncat|nmap|bash|sh|zsh|python[23]?|perl|ruby|php",
            r"|rm|chmod|mkfifo|echo|base64|touch|mv|cp|dd|env|printenv|hostname|ifconfig|netstat|ps|which",
            r"|system|exec|powershell|cmd)",
            r"\b[^`]{0,200}`",
        ),
        r"(?i)/etc/passwd",
        r"(?i)/proc/self",
        r"(?i)/etc/shadow",
        concat!(
            r#"(?:^[^\s|;&`]{1,64}|[=?:,"'\[{(][^\s|;&`]{0,64})[^\S\n]*"#,
            r"&&[ \t]*(?:cat|ls|wget|curl|bash|sh|nc|nmap|python|perl|ruby|rm|chmod|echo|base64|mkfifo)\b",
        ),
        r"<\?php",
        r"(?i)(?:[\\/]cmd\.exe\b|cmd\.exe\b[\s\x22']{0,4}[/-][a-z])",
        r"(?i)(?:[\\/]powershell(?:\.exe)?\b|\bpowershell(?:\.exe)?\b[\s\x22']{0,4}[-/][a-z])",
        r"(?i)\bbase64_decode\s*\(",
        r"(?i)\bsystem\s*\(",
        r"(?i)(?:^|[^\w.$])exec\s*\(",
        r"(?i)\bpassthru\s*\(",
        r"(?i)\bshell_exec\s*\(",
        r"(?i)\bpopen\s*\(",
        r"(?i)%SystemRoot%",
        r"(?i)[|;&`][ \t]*curl[ \t]+(?:-{1,2}[a-z]{1,12}[ \t]+){0,4}https?://",
        r"(?i)[|;&`][ \t]*wget[ \t]+(?:-{1,2}[a-z]{1,12}[ \t]+){0,4}https?://",
        r"(?i)\bnc(?:at)?[ \t]+(?:[^\s;|&]{1,40}[ \t]+){0,4}-[el]\b",
        r"(?i)\b(?:sh|bash|zsh|ksh|dash|ash|busybox|python[0-9.]*|perl|ruby|node|nodejs|php|pwsh|powershell)\s+-{1,2}(?:c|e|eval|command)\b",
    ];

    pub const TRAV: &[&str] = &[
        r"\.\.(?:;[^/\\?#\s]*)?[/\\]",
        r"(?i)%2e%2e(%2f|%5c|/|\\)",
        r"(?i)%252e%252e",
        r"(?i)\.\.((%c0%af)|(%c1%9c)|(%e0%80%af)|(%c0%9v))",
        r"\.\.\\",
        r"%00",
        concat!(
            r"(?i)/(?:etc/(?:passwd|shadow|gshadow|master\.passwd|sudoers|ssh/|ssl/private|security/opasswd)",
            r"|proc/(?:self|version|cmdline|environ|net/|[0-9]{1,10}/)",
            r"|root/\.[a-z_]",
            r"|home/[^/\s]{1,32}/\.(?:ssh|bash_history|aws|config|npmrc|docker|git-credentials|mysql_history)",
            r"|var/log/(?:auth\.log|secure)",
            r"|dev/(?:tcp|udp)/",
            r"|windows/(?:win\.ini|system32/config)",
            r"|winnt/win\.ini",
            r"|boot\.ini)",
        ),
        r"(?i)[a-z]:[\\/]{1,2}(?:windows|winnt|inetpub|xampp|wamp|boot\.ini)\b",
    ];

    pub fn without_shell_quoting(value: &str) -> Option<String> {
        let expanded = without_empty_expansions(value);
        let text = expanded.as_deref().unwrap_or(value);
        without_split_quotes(text).or(expanded)
    }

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

    fn without_offsets(value: &str, drop: &[usize]) -> String {
        value
            .char_indices()
            .filter(|(at, _)| drop.binary_search(at).is_err())
            .map(|(_, c)| c)
            .collect()
    }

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
}

const DETECTORS: [&str; 4] = ["sqli", "xss", "rce", "trav"];

/// Generated inputs in CI, in the debug profile, sized to take about a minute
/// on a 4 vCPU runner. Measured on an Apple M2 Max: 66 s on 4 threads under a
/// load average of 33 to 46 (132 s of CPU), 18 s on all 12 cores.
const CI_INPUTS: u64 = 20_000;

/// Generated inputs of the release run at acceptance.
const RELEASE_INPUTS: u64 = 200_000;

/// Generated inputs of the release soak.
const SOAK_INPUTS: u64 = 10_000_000;

/// The oracle, compiled once.
struct Oracle {
    sqli: RegexSet,
    xss: RegexSet,
    xss_017: Regex,
    rce: RegexSet,
    rce_001: Regex,
    pipe: Regex,
    line: Regex,
    quoted: Regex,
    pad: Regex,
    head: Regex,
    word: Regex,
    split: Regex,
    hidden: oracle::hidden::Regexes,
    plain: oracle::plain::Regexes,
    trav: RegexSet,
}

impl Oracle {
    fn new() -> Self {
        Self {
            sqli: RegexSet::new(oracle::SQLI).expect("oracle SQLi set"),
            xss: RegexSet::new(oracle::XSS).expect("oracle XSS set"),
            xss_017: Regex::new(oracle::XSS_017).expect("oracle XSS-017"),
            rce: RegexSet::new(oracle::RCE).expect("oracle RCE set"),
            rce_001: Regex::new(oracle::RCE_001).expect("oracle RCE-001"),
            pipe: Regex::new(oracle::RCE_001_PIPE).expect("oracle RCE-001 pipe"),
            line: Regex::new(oracle::RCE_001_LINE).expect("oracle RCE-001 line"),
            quoted: Regex::new(oracle::RCE_001_QUOTED).expect("oracle RCE-001 quoted"),
            pad: Regex::new(oracle::RCE_001_PAD).expect("oracle RCE-001 padded separator"),
            head: Regex::new(oracle::RCE_001_HEAD).expect("oracle RCE-001 multi-token head"),
            word: Regex::new(oracle::RCE_001_COMMAND_WORD).expect("oracle RCE-001 command word"),
            split: Regex::new(oracle::RCE_001_SPLIT_WORD).expect("oracle RCE-001 split command word"),
            hidden: oracle::hidden::Regexes::new(),
            plain: oracle::plain::Regexes::new(),
            trav: RegexSet::new(oracle::TRAV).expect("oracle traversal set"),
        }
    }

    /// Every pattern evaluated once on `value`.
    fn eval(&self, value: &str) -> OracleView {
        let set = |set: &RegexSet| set.matches(value).iter().collect::<Vec<usize>>();
        OracleView {
            sqli: set(&self.sqli),
            xss: set(&self.xss),
            xss_017: self.xss_017.is_match(value),
            rce: set(&self.rce),
            shapes: self.pipe.is_match(value)
                || self.line.is_match(value)
                || self.quoted.is_match(value)
                || self.pad.is_match(value)
                || self.head.is_match(value)
                || oracle::split_word(value, &self.word, &self.split)
                || oracle::hidden::matches(value, &self.hidden, &self.split)
                || oracle::plain::matches(value, &self.plain, &self.hidden)
                || oracle::plain::separator_matches(value, &self.plain, &self.hidden)
                || oracle::plain::token_matches(value, &self.plain, &self.hidden),
            trav: set(&self.trav),
        }
    }

    /// The RCE-001 quote-removal copy's verdict: any RCE-001 shape on it.
    fn copy_hit(&self, value: &str) -> bool {
        oracle::without_shell_quoting(value).is_some_and(|copy| {
            let shapes = self.eval_rce_001(&copy);
            self.rce_001.is_match(&copy) || shapes
        })
    }

    /// The scoped RCE-001 shapes as `check` runs them, on `value`: the four
    /// as they were, shapes 8 and 9 (B57), shape 10 (B109) and shapes 11 to
    /// 13 (B111).
    fn eval_rce_001(&self, value: &str) -> bool {
        (value.contains('|') && self.pipe.is_match(value))
            || (value.contains(['\r', '\n']) && self.line.is_match(value))
            || (value.contains(['\'', '"'])
                && value.contains([';', '&', '|', '`', '\r', '\n'])
                && self.quoted.is_match(value))
            || (value
                .bytes()
                .any(|b| matches!(b, 0x00..=0x08 | 0x0b..=0x1f | 0x7f) || b >= 0x80)
                && value.contains([';', '&', '|', '`'])
                && self.pad.is_match(value))
            || self.head.is_match(value)
            || oracle::split_word(value, &self.word, &self.split)
            || oracle::hidden::matches(value, &self.hidden, &self.split)
            || oracle::plain::matches(value, &self.plain, &self.hidden)
            || oracle::plain::separator_matches(value, &self.plain, &self.hidden)
            || oracle::plain::token_matches(value, &self.plain, &self.hidden)
    }
}

/// The oracle's matches on one value.
struct OracleView {
    sqli: Vec<usize>,
    xss: Vec<usize>,
    xss_017: bool,
    rce: Vec<usize>,
    /// Any of the scoped RCE-001 shapes (pipe, line, quoted, padded
    /// separator, multi-token head, split command word, disguised or plain
    /// command word behind prefixes).
    shapes: bool,
    trav: Vec<usize>,
}

impl OracleView {
    /// Every rule of `detector` that matched, ascending, as `matched_rules`
    /// defines it.
    fn rules(&self, detector: &str) -> Vec<usize> {
        let mut rules = match detector {
            "sqli" => self.sqli.clone(),
            "xss" => {
                let mut rules = self.xss.clone();
                if self.xss_017 {
                    rules.push(16);
                }
                rules
            }
            "rce" => {
                let mut rules = self.rce.clone();
                if self.shapes {
                    rules.push(0);
                }
                rules
            }
            _ => self.trav.clone(),
        };
        rules.sort_unstable();
        rules.dedup();
        rules
    }

    /// The old `Check::check` verdict for `value` as the only target that can
    /// match: the rule id, and whether it came from the quote-removal copy.
    fn first_hit(&self, oracle: &Oracle, detector: &str, value: &str) -> Option<(String, bool)> {
        match detector {
            "sqli" => self.sqli.first().map(|i| (format!("SQLI-{:03}", i + 1), false)),
            "xss" => self
                .xss
                .first()
                .copied()
                .or_else(|| (value.contains('<') && value.contains('=') && self.xss_017).then_some(16))
                .map(|i| (format!("XSS-{:03}", i + 1), false)),
            "rce" => {
                if let Some(i) = self.rce.first() {
                    return Some((format!("RCE-{:03}", i + 1), false));
                }
                // The scoped shapes ran only on a value holding their
                // characters; those guards are exact, so the flags decide.
                if self.shapes {
                    return Some(("RCE-001".to_string(), false));
                }
                oracle.copy_hit(value).then(|| ("RCE-001".to_string(), true))
            }
            _ if value.is_empty() => None,
            _ => self.trav.first().map(|i| (format!("TRAV-{:03}", i + 1), false)),
        }
    }
}

/// The production detectors.
struct Production {
    sqli: SqlInjectionCheck,
    xss: XssCheck,
    rce: RceCheck,
    trav: DirTraversalCheck,
}

impl Production {
    const fn new() -> Self {
        Self {
            sqli: SqlInjectionCheck::new(),
            xss: XssCheck::new(),
            rce: RceCheck::new(),
            trav: DirTraversalCheck::new(),
        }
    }

    fn rules(&self, detector: &str, value: &str) -> Vec<usize> {
        match detector {
            "sqli" => self.sqli.matched_rules(value),
            "xss" => self.xss.matched_rules(value),
            "rce" => self.rce.matched_rules(value),
            _ => self.trav.matched_rules(value),
        }
    }

    fn check(&self, detector: &str, ctx: &RequestCtx) -> Option<DetectionResult> {
        match detector {
            "sqli" => self.sqli.check(ctx),
            "xss" => self.xss.check(ctx),
            "rce" => self.rce.check(ctx),
            _ => self.trav.check(ctx),
        }
    }
}

/// A POST to `/` whose body is `value`, every Lane 1 detector switched on.
fn body_ctx(value: &str) -> RequestCtx {
    RequestCtx {
        req_id: "lane1-parity".into(),
        client_ip: std::net::IpAddr::from([192, 0, 2, 1]),
        client_port: 0,
        method: "POST".into(),
        host: "example.invalid".into(),
        port: 80,
        path: "/".into(),
        query: String::new(),
        headers: HashMap::new(),
        body_preview: Bytes::copy_from_slice(value.as_bytes()),
        content_length: value.len() as u64,
        is_tls: false,
        host_config: Arc::new(HostConfig {
            defense_config: DefenseConfig {
                sqli: true,
                xss: true,
                rce: true,
                dir_traversal: true,
                ..DefenseConfig::default()
            },
            ..HostConfig::default()
        }),
        geo: None,
    }
}

/// Mismatches found so far, the first few kept for the report.
#[derive(Default)]
struct Diff {
    count: usize,
    checked: usize,
    /// Verdicts on a value with targets the oracle does not model where the
    /// oracle missed: compared only when production hit the raw body.
    relaxed: usize,
    /// Of those, the verdicts production hit on such a target, accepted.
    extra_hits: usize,
    /// The inputs with at least one such accepted verdict.
    extra_hit_inputs: usize,
    /// Verdicts the oracle missed and production hit on the JSON or XML
    /// members copy, accepted.
    members_hits: usize,
    examples: Vec<String>,
}

impl Diff {
    fn record(&mut self, what: String) {
        self.count += 1;
        if self.examples.len() < 25 {
            self.examples.push(what);
        }
    }

    fn add(&mut self, part: Self) {
        self.count += part.count;
        self.checked += part.checked;
        self.relaxed += part.relaxed;
        self.extra_hits += part.extra_hits;
        self.extra_hit_inputs += part.extra_hit_inputs;
        self.members_hits += part.members_hits;
        self.examples.extend(part.examples);
        self.examples.truncate(25);
    }

    /// The comparison counts, one line.
    fn summary(&self, label: &str) -> String {
        format!(
            "{label}: {} inputs compared; {} verdicts relaxed (oracle miss on a value with unmodelled body targets), \
             {} of them hit on such a target and were accepted, on {} inputs; {} oracle misses hit on the members \
             copy and were accepted",
            self.checked, self.relaxed, self.extra_hits, self.extra_hit_inputs, self.members_hits
        )
    }

    fn assert_none(&self, label: &str) {
        assert!(
            self.count == 0,
            "{label}: {} differences over {} inputs; first ones:\n{}",
            self.count,
            self.checked,
            self.examples.join("\n")
        );
    }
}

/// Compare oracle and production on `value`: every detector's matched rules,
/// and, for a value that the body decoding leaves as it is (no `%`, no `+`),
/// the verdict of `Check::check` on it as a request body.
fn compare(oracle: &Oracle, production: &Production, value: &str, diff: &mut Diff) -> OracleView {
    diff.checked += 1;
    let view = oracle.eval(value);
    for detector in DETECTORS {
        let (want, have) = (view.rules(detector), production.rules(detector, value));
        if want != have {
            diff.record(format!(
                "{detector} rules {value:?}: oracle {want:?}, production {have:?}"
            ));
        }
    }
    if value.contains(['%', '+']) {
        return view;
    }
    // A body with a backslash escape is also read JSON-unescaped, and a
    // NUL-interleaved one transcoded, as targets after the raw body
    // (`request_targets` in `checks/mod.rs`). The oracle models the raw body
    // only. The relaxation is one-sided: where the oracle misses on such a
    // value, production may hit, but only on one of those later targets, which
    // it reads after the raw body missed; a hit on the raw body, and every
    // verdict where the oracle hits, is compared as before.
    //
    // A body that reads as JSON or XML also gets its members rendered as a
    // delimited copy, the last body target (B53b D8), which the oracle does
    // not model either. The same one-sided rule accepts a hit on it where the
    // oracle misses.
    let later_targets = value.contains(['\\', '\0']);
    let ctx = body_ctx(value);
    let extra_hits = diff.extra_hits;
    let hit_on = |hit: &Option<DetectionResult>, targets: &[&str]| {
        hit.as_ref().is_some_and(|hit| {
            targets
                .iter()
                .any(|target| hit.detail.contains(&format!("detected in {target}")))
        })
    };
    for detector in DETECTORS {
        let want = view.first_hit(oracle, detector, value);
        let hit = production.check(detector, &ctx);
        if later_targets && want.is_none() {
            diff.relaxed += 1;
            if hit_on(
                &hit,
                &[
                    "body(json-unescaped)",
                    "body(transcoded)",
                    "body(transcoded-json-unescaped)",
                ],
            ) {
                diff.extra_hits += 1;
                continue;
            }
        }
        if want.is_none() && hit_on(&hit, &["body(json-members)", "body(xml-members)"]) {
            diff.members_hits += 1;
            continue;
        }
        let have = hit.map(|hit| {
            let from_copy = hit.detail.ends_with(" after shell quote removal");
            (hit.rule_id.unwrap_or_default(), from_copy)
        });
        if want != have {
            diff.record(format!(
                "{detector} verdict {value:?}: oracle {want:?}, production {have:?}"
            ));
        }
    }
    diff.extra_hit_inputs += usize::from(diff.extra_hits > extra_hits);
    view
}

/// Every oracle pattern: the generator's tokens and shapes.
fn oracle_patterns() -> Vec<&'static str> {
    [oracle::SQLI, oracle::XSS, oracle::RCE, oracle::TRAV]
        .into_iter()
        .flatten()
        .copied()
        .chain([
            oracle::XSS_017,
            oracle::RCE_001_PIPE,
            oracle::RCE_001_LINE,
            oracle::RCE_001_QUOTED,
            oracle::RCE_001_PAD,
            oracle::RCE_001_HEAD,
            RCE_001_PREFIXED_SAMPLE,
            RCE_001_PLAIN_PREFIXED_SAMPLE,
            RCE_001_SEPARATOR_PREFIXED_SAMPLE,
            RCE_001_TOKEN_PREFIXED_SAMPLE,
        ])
        .collect()
}

/// What the generator writes for RCE-001 shape 10 (B109), which is code, not
/// a pattern: a separator, a few of the prefixes a shell reads in front of a
/// command, then a disguised command word or a near miss, and what may follow
/// it. Only the generator reads it; the oracle is [`oracle::hidden`].
const RCE_001_PREFIXED_SAMPLE: &str = concat!(
    r#"(?:^|[a-z0-9.)'" ])(?:[;&`\n]{1,2}|\|\|?)[ \t]{0,2}"#,
    r#"(?:\([ \t]?|\{ |! |[a-zA-Z_]{1,2}\+?=(?:[a-z0-9/]{0,3}|'[a-z ;|&]{0,3}'|"[a-z $;]{0,3}"|\\;)[ \t]"#,
    r"|[0-9]?(?:>|>>|<|>&|<<<|<>|>\|)[ \t]?[a-z0-9&]{1,2}[ \t]",
    r"|(?:time|exec|env|nohup|command|builtin)[ \t]{1,2}(?:-[a-zA-Z-]{1,2}[ \t])?(?:-[auCPSfo][ \t][a-z]{1,2}[ \t])?){0,5}",
    r#"(?:w'h'oami|i'd'|c"u"rl|'i'd|\\id|\\w'h'oami|c\\u\\r\\l|\$'\\x69\\x64'|\$'\\151'd|\$'\\u0077'hoami"#,
    r#"|'id'|"id"|'curl'|'whoami'|\$'id'|\$"id"|w\$@hoami|i\$1d|wh\$\(\)oami|wh\$\{\}oami|w\$\{1\}hoami"#,
    r#"|who\^ami|w``hoami|w\\\nhoami|i""d|"w"hoami|n'c'|s'h'|"sh"|i'd'x|'idx'|w'h'oami\.txt|\\nc|\\d\\d|"name")"#,
    r#"(?:$|[ \t]{1,2}(?:-[a-z]|[a-z./:0-9]{1,6})?|[ \t]?[;&|`"'\\<>)=.-])"#,
);

#[test]
fn the_shape_10_sample_is_a_pattern() {
    assert!(Regex::new(RCE_001_PREFIXED_SAMPLE).is_ok());
}

/// What the generator writes for RCE-001 shape 11 (B111), which is code, not
/// a pattern: one of shape 8's heads and separators, a few of the prefixes a
/// shell reads in front of a command, then a command written plainly or a
/// near miss, and what may follow it. Only the generator reads it; the oracle
/// is [`oracle::plain`].
const RCE_001_PLAIN_PREFIXED_SAMPLE: &str = concat!(
    r#"(?:(?:^|[a-z0-9.)'" ])(?:[;&`]{1,2}|\|\|?)|(?:^|[="'])[a-z]{1,3} [a-z0-9]{1,3}[ ]?(?:\||\r?\n[ \t]?))"#,
    r"[ \t]{0,2}",
    r#"(?:\([ \t]?|\{ |! |[a-zA-Z_]{1,2}\+?=(?:[a-z0-9/]{0,3}|'[a-z ;|&]{0,3}'|"[a-z $;]{0,3}"|\\;)[ \t]"#,
    r"|[0-9]?(?:>|>>|<|>&|<<<|<>|>\|)[ \t]?[a-z0-9&]{1,2}[ \t]",
    r"|(?:time|exec|env|nohup|command|builtin)[ \t]{1,2}(?:-[a-zA-Z-]{1,2}[ \t])?(?:-[auCPSfo][ \t][a-z]{1,2}[ \t])?){1,4}",
    r"(?:id|ls|cat|curl|whoami|uname|nc|exec|echo|rm|sh|python3|wget|time|env|ids|cats|idx)",
    r#"(?:$|[ \t]{1,2}(?:-[a-z]{1,2}|/[a-z]{0,3}|[a-z./:0-9]{1,6})?|[ \t]?[;&|`"'\\<>=.-]"#,
    r#"|[ \t]?\)[ \t)]{0,2}(?:[;&|`"'\\<a-z\r\n]|$)?)"#,
);

#[test]
fn the_shape_11_sample_is_a_pattern() {
    assert!(Regex::new(RCE_001_PLAIN_PREFIXED_SAMPLE).is_ok());
}

/// What the generator writes for RCE-001 shape 12 (B111), which is code, not
/// a pattern: one of shape 4's and shape 5's heads (or a near miss) and their
/// pipe or line break, a few of the prefixes a shell reads in front of a
/// command, then a command written plainly or a near miss, and what may
/// follow it. Only the generator reads it; the oracle is
/// [`oracle::plain::separator_matches`].
const RCE_001_SEPARATOR_PREFIXED_SAMPLE: &str = concat!(
    r#"(?:^|[=?:,"'\[{( a-z])(?:[a-z0-9.]{0,3}[0-9]|[a-z]{0,2}[./][a-z0-9_-]{1,3}|[a-z]{1,2})?"#,
    r"(?:\|[ \t]{0,2}|[ \t]?(?:[;&]{1,2}|\|\|?)?[ \t]?\r?\n[\r\n \t]{0,2})",
    r#"(?:\([ \t]?|\{ |! |[a-zA-Z_]{1,2}\+?=(?:[a-z0-9/]{0,3}|'[a-z ;|&]{0,3}'|"[a-z $;]{0,3}"|\\;)[ \t]"#,
    r"|[0-9]?(?:>|>>|<|>&|<<<|<>|>\|)[ \t]?[a-z0-9&]{1,2}[ \t]",
    r"|(?:time|exec|env|nohup|command|builtin)[ \t]{1,2}(?:-[a-zA-Z-]{1,2}[ \t])?(?:-[auCPSfo][ \t][a-z]{1,2}[ \t])?){1,4}",
    r"(?:id|ls|cat|curl|whoami|uname|nc|netcat|dd|chown|shred|nmap|echo|rm|sh|php|wget|time|env|ids|cats|idx|netcats)",
    r#"(?:$|[ \t]{1,2}(?:-[a-z]{1,2}|/[a-z]{0,3}|[a-z./:0-9]{1,6}|[0-9])?|[ \t]?[;&|`"'\\<>=.,-]|\r?\n"#,
    r#"|[ \t]?\)[ \t)]{0,2}(?:[;&|`"'\\<>a-z,.=\r\n]|[0-9]{1,2}[<>]|$)?)"#,
);

#[test]
fn the_shape_12_sample_is_a_pattern() {
    assert!(Regex::new(RCE_001_SEPARATOR_PREFIXED_SAMPLE).is_ok());
}

/// What the generator writes for RCE-001 shape 13 (B111), which is code, not
/// a pattern: a token head, a value-like head or a near miss, a run of blanks
/// other than a line feed (or none), one of RCE-001's separator runs, a few
/// of the prefixes a shell reads in front of a command, then a command
/// written plainly or a near miss, and what may follow it. Only the
/// generator reads it; the oracle is [`oracle::plain::token_matches`].
const RCE_001_TOKEN_PREFIXED_SAMPLE: &str = concat!(
    r#"(?:^|[=?:,"'\[{( ])(?:[a-z]{1,3}|[a-z]{1,2}=[a-z]{0,2}|[0-9.]{0,4}[0-9]|[a-z]{1,2}[./][a-z0-9_-]{1,3})?"#,
    r"(?:[^\S\n]{1,2}|\x{200b}|\r)?",
    r"(?:[;&`]{1,2}|\|[;&`|]?|[;&`]\|)[ \t]{0,2}",
    r#"(?:\([ \t]?|\{ |! |[a-zA-Z_]{1,2}\+?=(?:[a-z0-9/]{0,3}|'[a-z ;|&]{0,3}'|"[a-z $;]{0,3}"|\\;)[ \t]"#,
    r"|[0-9]?(?:>|>>|<|>&|<<<|<>|>\|)[ \t]?[a-z0-9&/]{1,4}[ \t]",
    r"|(?:time|exec|env|nohup|command|builtin)[ \t]{1,2}(?:-[a-zA-Z-]{1,2}[ \t])?(?:-[auCPSfo][ \t][a-z]{1,2}[ \t])?){1,3}",
    r"(?:id|ls|cat|curl|whoami|chown|nc|ncat|rm|chmod|echo|wget|time|env|ids|cats|idx|bashful)",
    r#"(?:$|[ \t]{1,2}(?:-[a-z]{1,2}|/[a-z]{0,3}|\.env|[a-z./:0-9]{1,6})?|\$\{?[a-zA-Z]{1,3}\}?[ .]?[a-z]{0,3}"#,
    r#"|[;&|`"'\\<>=.,:?-]|\r?\n|\{,\} \.env"#,
    r#"|[ \t]?\)[ \t)]{0,2}(?:[;&|`"'\\<>a-z,.=#\r\n]|[0-9]{1,2}[<>]|$)?)"#,
);

#[test]
fn the_shape_13_sample_is_a_pattern() {
    assert!(Regex::new(RCE_001_TOKEN_PREFIXED_SAMPLE).is_ok());
}

/// Shape 7 (g) of [`oracle::RCE_001_PAD`] on its own: its last top-level
/// branch, which B53a moved from the pattern into code. T2 counts the inputs
/// that reach it, so a generator that stops aiming at it shows (B53a review
/// P3-1).
const RCE_001_PAD_G: &str = concat!(
    r#"(?:^|[=?:,"'\[{(])(?:[^\s|;&`]{0,63}[0-9]|[^\s|;&`]{0,64}[./][A-Za-z0-9_-][^\s|;&`]{0,64})"#,
    r"(?:[^\S\n]|[\x00-\x08\x0e-\x1f\x7f-\x84\x86-\x9f\u{ad}\u{34f}\u{61c}\u{115f}\u{1160}\u{17b4}\u{17b5}\u{180b}-\u{180f}\u{200b}-\u{200f}\u{202a}-\u{202e}\u{2060}-\u{206f}\u{3164}\u{fe00}-\u{fe0f}\u{feff}\u{ffa0}\u{fff0}-\u{fff8}\u{1bca0}-\u{1bca3}\u{1d173}-\u{1d17a}\u{e0000}-\u{e0fff}])*",
    r"(?:[^\S \t\n]|[\x00-\x08\x0e-\x1f\x7f-\x84\x86-\x9f\u{ad}\u{34f}\u{61c}\u{115f}\u{1160}\u{17b4}\u{17b5}\u{180b}-\u{180f}\u{200b}-\u{200f}\u{202a}-\u{202e}\u{2060}-\u{206f}\u{3164}\u{fe00}-\u{fe0f}\u{feff}\u{ffa0}\u{fff0}-\u{fff8}\u{1bca0}-\u{1bca3}\u{1d173}-\u{1d17a}\u{e0000}-\u{e0fff}])",
    r"(?:[^\S\n]|[\x00-\x08\x0e-\x1f\x7f-\x84\x86-\x9f\u{ad}\u{34f}\u{61c}\u{115f}\u{1160}\u{17b4}\u{17b5}\u{180b}-\u{180f}\u{200b}-\u{200f}\u{202a}-\u{202e}\u{2060}-\u{206f}\u{3164}\u{fe00}-\u{fe0f}\u{feff}\u{ffa0}\u{fff0}-\u{fff8}\u{1bca0}-\u{1bca3}\u{1d173}-\u{1d17a}\u{e0000}-\u{e0fff}])*(?:[;&`]{1,2}|\|\|?)[ \t]*",
    r"(?:whoami|uname|passthru|popen|mkfifo|chmod|nmap|ncat|wget|curl|bash|zsh",
    r"|cat|ls|dir|sh|fish|nc|python[23]?|perl|ruby|php|exec|system|id|rm|echo|base64)",
    r"(?:$|[^\w=.|-])",
);

/// How many generated inputs reach RCE-001's shape 7, and its (g) branch,
/// on the oracle.
#[derive(Default)]
struct Shape7 {
    /// Any branch of shape 7.
    any: u64,
    /// The (g) branch.
    g: u64,
    /// The (g) branch, and no other RCE-001 shape: base, pipe, line or
    /// quoted.
    g_only: u64,
    /// RCE-001 shape 8 (B57) and no shape that existed before it.
    head_only: u64,
    /// RCE-001 shape 9 (B57) and no shape that existed before it.
    split_only: u64,
    /// RCE-001 shape 10 (B109) and no shape that existed before it.
    hidden_only: u64,
    /// RCE-001 shape 11 (B111) and no shape that existed before it.
    plain_only: u64,
    /// RCE-001 shape 12 (B111) and no shape that existed before it.
    separator_only: u64,
    /// RCE-001 shape 13 (B111) and no shape that existed before it.
    token_only: u64,
}

impl Shape7 {
    fn note(&mut self, oracle: &Oracle, g: &Regex, value: &str) {
        let before_b57 = || {
            oracle.rce_001.is_match(value)
                || oracle.pipe.is_match(value)
                || oracle.line.is_match(value)
                || oracle.quoted.is_match(value)
                || oracle.pad.is_match(value)
        };
        if oracle.head.is_match(value) && !before_b57() {
            self.head_only += 1;
        }
        if oracle::split_word(value, &oracle.word, &oracle.split) && !before_b57() {
            self.split_only += 1;
        }
        if oracle::hidden::matches(value, &oracle.hidden, &oracle.split)
            && !before_b57()
            && !oracle.head.is_match(value)
            && !oracle::split_word(value, &oracle.word, &oracle.split)
        {
            self.hidden_only += 1;
        }
        if oracle::plain::matches(value, &oracle.plain, &oracle.hidden)
            && !before_b57()
            && !oracle.head.is_match(value)
            && !oracle::split_word(value, &oracle.word, &oracle.split)
            && !oracle::hidden::matches(value, &oracle.hidden, &oracle.split)
        {
            self.plain_only += 1;
        }
        if oracle::plain::separator_matches(value, &oracle.plain, &oracle.hidden)
            && !before_b57()
            && !oracle.head.is_match(value)
            && !oracle::split_word(value, &oracle.word, &oracle.split)
            && !oracle::hidden::matches(value, &oracle.hidden, &oracle.split)
            && !oracle::plain::matches(value, &oracle.plain, &oracle.hidden)
        {
            self.separator_only += 1;
        }
        if oracle::plain::token_matches(value, &oracle.plain, &oracle.hidden)
            && !before_b57()
            && !oracle.head.is_match(value)
            && !oracle::split_word(value, &oracle.word, &oracle.split)
            && !oracle::hidden::matches(value, &oracle.hidden, &oracle.split)
            && !oracle::plain::matches(value, &oracle.plain, &oracle.hidden)
            && !oracle::plain::separator_matches(value, &oracle.plain, &oracle.hidden)
        {
            self.token_only += 1;
        }
        if !oracle.pad.is_match(value) {
            return;
        }
        self.any += 1;
        if g.is_match(value) {
            self.g += 1;
            let other = oracle.rce_001.is_match(value)
                || oracle.pipe.is_match(value)
                || oracle.line.is_match(value)
                || oracle.quoted.is_match(value);
            if !other {
                self.g_only += 1;
            }
        }
    }

    const fn add(&mut self, other: &Self) {
        self.any += other.any;
        self.g += other.g;
        self.g_only += other.g_only;
        self.head_only += other.head_only;
        self.split_only += other.split_only;
        self.hidden_only += other.hidden_only;
        self.plain_only += other.plain_only;
        self.separator_only += other.separator_only;
        self.token_only += other.token_only;
    }
}

#[test]
fn the_shape_7_g_branch_is_the_oracle_text() {
    let pad = oracle::RCE_001_PAD;
    let start = pad.len() - RCE_001_PAD_G.len();
    assert!(
        pad.ends_with(RCE_001_PAD_G),
        "RCE_001_PAD_G is not the tail of the oracle's shape 7"
    );
    assert_eq!(
        pad.get(start - 1..start),
        Some("|"),
        "the (g) text is a whole top-level branch"
    );
}

/// Inputs per generator stream. The streams are independent and seeded by
/// their index, so the inputs do not depend on how many threads run them, and
/// every run starts with the same streams: the release run extends CI's inputs.
const STREAM_LEN: u64 = 1_000;

/// How many inputs matched each rule of each detector.
type Coverage = [Vec<u64>; 4];

fn empty_coverage() -> Coverage {
    [vec![0; 12], vec![0; 17], vec![0; 21], vec![0; 8]]
}

fn note_coverage(coverage: &mut Coverage, view: &OracleView) {
    for (detector, seen) in DETECTORS.iter().zip(coverage.iter_mut()) {
        for rule in view.rules(detector) {
            if let Some(count) = seen.get_mut(rule) {
                *count += 1;
            }
        }
    }
}

/// Compare `inputs` generated inputs, in streams of `STREAM_LEN` spread over
/// the machine's threads. Returns the differences, the rules reached and the
/// inputs that reach shape 7.
fn generated_parity(seed: u64, inputs: u64, label: &str) -> (Diff, Coverage, Shape7) {
    let streams = inputs.div_ceil(STREAM_LEN);
    let (oracle, production) = (Oracle::new(), Production::new());
    let g = Regex::new(RCE_001_PAD_G).expect("oracle RCE-001 shape 7 (g)");
    let patterns = oracle_patterns();
    let literals = literal_tokens(patterns.iter().copied());
    let next = std::sync::atomic::AtomicU64::new(0);
    let threads = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let results: Vec<(Diff, Coverage, Shape7)> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..threads)
            .map(|_| {
                scope.spawn(|| {
                    let (mut diff, mut coverage, mut shape7) = (Diff::default(), empty_coverage(), Shape7::default());
                    loop {
                        let stream = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if stream >= streams {
                            break;
                        }
                        let mut generator = Generator::new(seed.wrapping_add(stream), literals.clone())
                            .shaped_by(patterns.iter().copied());
                        let len = STREAM_LEN.min(inputs - stream * STREAM_LEN);
                        for _ in 0..len {
                            let input = generator.next_input();
                            let view = compare(&oracle, &production, &input, &mut diff);
                            note_coverage(&mut coverage, &view);
                            shape7.note(&oracle, &g, &input);
                        }
                        if stream > 0 && stream.is_multiple_of(1_000) {
                            println!("{label}: stream {stream} of {streams} done");
                        }
                    }
                    (diff, coverage, shape7)
                })
            })
            .collect();
        workers.into_iter().map(|w| w.join().expect("parity worker")).collect()
    });
    let (mut diff, mut coverage, mut shape7) = (Diff::default(), empty_coverage(), Shape7::default());
    for (part, seen, shape) in results {
        diff.add(part);
        shape7.add(&shape);
        for (all, one) in coverage.iter_mut().zip(seen) {
            for (count, hits) in all.iter_mut().zip(one) {
                *count += hits;
            }
        }
    }
    (diff, coverage, shape7)
}

/// The rules no input reached, as `detector rule n`.
fn missing_rules(coverage: &Coverage) -> Vec<String> {
    DETECTORS
        .iter()
        .zip(coverage)
        .flat_map(|(detector, seen)| {
            seen.iter()
                .enumerate()
                .filter(|(_, hits)| **hits == 0)
                .map(move |(rule, _)| format!("{detector} rule {}", rule + 1))
        })
        .collect()
}

/// `inputs` generated inputs: no difference, and every rule reached, shape 7
/// (g) included, since a parity test whose inputs never match would pass
/// vacuously.
fn assert_generated_parity(inputs: u64, label: &str) {
    let (diff, coverage, shape7) = generated_parity(0x0B53_7200, inputs, label);
    println!("{}", diff.summary(label));
    for (detector, counts) in DETECTORS.iter().zip(&coverage) {
        println!("{label}: {detector} inputs per rule {counts:?}");
    }
    println!(
        "{label}: RCE-001 shape 7 reached by {} inputs, its (g) branch by {}, {} of them with no other RCE-001 shape",
        shape7.any, shape7.g, shape7.g_only
    );
    diff.assert_none(label);
    let missing = missing_rules(&coverage);
    assert!(missing.is_empty(), "rules the generator never reaches: {missing:?}");
    assert!(shape7.g_only > 0, "no input reaches shape 7 (g) on its own");
    println!(
        "{label}: RCE-001 shape 8 alone reached by {} inputs, shape 9 alone by {}, shape 10 alone by {}, \
         shape 11 alone by {}, shape 12 alone by {}, shape 13 alone by {}",
        shape7.head_only,
        shape7.split_only,
        shape7.hidden_only,
        shape7.plain_only,
        shape7.separator_only,
        shape7.token_only
    );
    assert!(shape7.head_only > 0, "no input reaches shape 8 on its own");
    assert!(shape7.split_only > 0, "no input reaches shape 9 on its own");
    assert!(shape7.hidden_only > 0, "no input reaches shape 10 on its own");
    assert!(shape7.plain_only > 0, "no input reaches shape 11 on its own");
    assert!(shape7.separator_only > 0, "no input reaches shape 12 on its own");
    assert!(shape7.token_only > 0, "no input reaches shape 13 on its own");
}

#[test]
fn generated_inputs_match_the_oracle() {
    assert_generated_parity(CI_INPUTS, "generated");
}

/// The same check over 200,000 inputs, in release at acceptance:
///
/// ```text
/// cargo test --release --locked -p waf-engine --test lane1_exact_parity \
///     generated_inputs_match_the_oracle_in_release -- --ignored --exact --nocapture
/// ```
#[test]
#[ignore = "200,000 inputs: run in release by the runner at acceptance"]
fn generated_inputs_match_the_oracle_in_release() {
    assert_generated_parity(RELEASE_INPUTS, "release");
}

#[test]
fn fixture_rows_match_the_oracle() {
    let (oracle, production) = (Oracle::new(), Production::new());
    let mut diff = Diff::default();
    let inputs = fixture_inputs();
    assert!(inputs.len() > 100, "the Lane 1 fixtures were not read");
    for value in &inputs {
        compare(&oracle, &production, value, &mut diff);
    }
    println!("{}", diff.summary("fixtures"));
    diff.assert_none("fixtures");
}

/// The soak: 10 million generated inputs (other seeds) and the 64 KiB DFA
/// corpus, in release at acceptance:
///
/// ```text
/// cargo test --release --locked -p waf-engine --test lane1_exact_parity \
///     soak_matches_the_oracle -- --ignored --exact --nocapture
/// ```
#[test]
#[ignore = "soak: 10 million inputs, run once by the runner in release"]
fn soak_matches_the_oracle() {
    let (diff, _, _) = generated_parity(0x0B53_7201_0000_0000, SOAK_INPUTS, "soak");
    println!("{}", diff.summary("soak"));
    diff.assert_none("soak");
    let (oracle, production) = (Oracle::new(), Production::new());
    let mut diff = Diff::default();
    let literals = [oracle::SQLI, oracle::XSS, oracle::RCE, oracle::TRAV].map(|p| literal_tokens(p.iter().copied()));
    for (name, value) in dfa_corpus(&literals) {
        let before = diff.count;
        compare(&oracle, &production, &value, &mut diff);
        println!(
            "corpus {name}: {}",
            if diff.count == before { "same" } else { "DIFFERENT" }
        );
    }
    println!("{}", diff.summary("corpus"));
    diff.assert_none("corpus");
}
