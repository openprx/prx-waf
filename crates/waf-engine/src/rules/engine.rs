//! Custom WAF Rules Engine
//!
//! Evaluates user-defined rules stored in `PostgreSQL` against incoming requests.
//! Each rule has:
//!   - Conditions (AND/OR) matching fields of the request
//!   - An action (Block / Allow / Log / Challenge)
//!   - An optional Rhai script for complex evaluation logic
//!
//! # How a condition reads the request (ENG-08)
//!
//! Some fields have more than one reading. `Query`, `Body` and `Cookie` are
//! read raw and percent-decoded; `Path` is read in every form an origin may
//! resolve. Which readings a condition is tested on depends on the rule:
//!
//! * Block, Challenge and Log rules: a positive operator (`eq`, `contains`,
//!   `starts_with`, `regex`, `in_list`, ...) holds when it holds for **any**
//!   reading, so an encoded or non-canonical spelling cannot slip past a
//!   virtual patch; `Path` uses the URL deny-list forms
//!   ([`deny_path_forms`]). A negated operator (`ne`, `not_contains`,
//!   `not_in_list` and their `_ci` variants) reads the field as before (raw
//!   `Query`, `Body` and `Cookie`, single-decoded `Path`), so no rule blocks
//!   more ordinary traffic than it did.
//! * Allow rules: every operator must hold for **every** reading, a
//!   `starts_with` / `starts_with_ci` path condition ends at a path-segment
//!   boundary unless its value ends in `/` (as a URL allow-list `Prefix`
//!   does), and an Allow rule never matches a path whose meaning is ambiguous
//!   ([`whitelist_path`] is `None`), whatever its conditions or script say.
//!   An Allow match skips CRS, so it must not cover a request the origin may
//!   read differently.
//!
//! String operators compare case-sensitively, except `eq` and `ne`; the
//! `*_ci` variants fold ASCII case.
//!
//! # Scripts (ENG-11)
//!
//! A script is a Rhai *expression*, compiled once when the rule is loaded and
//! evaluated per request in a sandbox that limits operations, call and
//! expression depth, and the size of strings, arrays and maps; `eval` is
//! disabled, `sleep` does nothing, `pad` with an empty padding string leaves
//! the string as it is, `parse_json` reads strict JSON and never evaluates
//! its input, and `print` / `debug` output is discarded. The
//! operation limit does not count the calls a closure makes for each element
//! (`filter`, `some`, `map`, ...), so such a script's time grows with the
//! arrays it builds, each at most [`MAX_SCRIPT_ARRAY_LEN`] elements. A new
//! rule's script is at most [`MAX_SCRIPT_BYTES`] ([`validate_custom_rule`]); a
//! stored one loads up to [`MAX_STORED_SCRIPT_BYTES`]. Scripts read the raw
//! fields. Comments of every form, `///` and `/**` included, are plain
//! comments; the script text reaches Rhai unchanged.
//!
//! One evaluation ends in one of these ways:
//!
//! * `true` matches; `false` and `()` (an `if` without `else`) do not.
//! * A result of another type does not match. Nothing was skipped, so the
//!   request cannot have hidden a match.
//! * A *missing name* does not match, as before: a call of a function name
//!   no function has (`path.startswith`), a call with a number of arguments
//!   no function of that name takes (`path.contains()`), a variable that is
//!   not a request field, a data race, or, in a script that cannot produce a
//!   map, a property no type has (`path.lenght`). Whether such an error
//!   occurs depends only on whether the request reaches it, which a request
//!   could always steer.
//! * Any other failure (a sandbox limit, or an error the request data may
//!   cause: a number that does not parse, an index past the end, a method of
//!   a missing value, `parse_json` on text that is not JSON) makes a Block,
//!   Challenge or Log rule match, so a request cannot switch a detecting
//!   rule off; it does not make an Allow rule match. A panic inside the
//!   scripting library is caught and is such a failure: it can depend on the
//!   request data.
//!
//! Every outcome other than a boolean or `()` is counted (`custom_rule` /
//! `script_failure` in `prxwaf_budget_events_total`) and logged at most once
//! a minute per rule.
//!
//! [`validate_custom_rule`] also runs a new rule's script once, under a step
//! and time bound, on a plain `GET /` request, and refuses it when that run
//! hits a missing name, returns a non-boolean, exceeds the bound, or (for a
//! detecting rule) fails in any other way. A stored script is never run at
//! load: [`from_db_rule`] only compiles it, and a stored script that names a
//! variable other than the request fields still loads.

use std::borrow::Cow;
use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::ops::RangeInclusive;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Instant;

use anyhow::Context;
use dashmap::DashMap;
use regex::Regex;
use serde::{Deserialize, Serialize};
use tracing::warn;

use waf_common::metrics::{self, BudgetEvent};
use waf_common::{DetectionResult, HostConfig, Phase, RequestCtx};
use waf_storage::models::{CreateCustomRule, CustomRule as DbCustomRule};

use crate::checker::{deny_path_forms, whitelist_path};
use crate::checks::url_decode;
use crate::rules::{
    contains_ignore_ascii_case, ends_with_ignore_ascii_case, prefix_ends_at_segment, starts_with_ignore_ascii_case,
};

// ── Condition field ───────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionField {
    Ip,
    /// Request path. Block, Challenge and Log rules read every form the URL
    /// deny list tests; Allow rules read the decoded and the canonical path and
    /// never match an ambiguous one (see the module documentation).
    Path,
    /// Query string, read raw and percent-decoded.
    Query,
    Method,
    /// Body window, read raw and percent-decoded.
    Body,
    /// `Cookie` header, read raw and percent-decoded.
    Cookie,
    UserAgent,
    ContentType,
    ContentLength,
    Host,
    /// Arbitrary header — value is the header name (lowercased)
    Header(String),
    // ── GeoIP fields (populated when GeoIP is enabled) ──────────────────────
    /// Full country name (e.g. "China", "United States")
    GeoCountry,
    /// ISO 3166-1 alpha-2 country code (e.g. "CN", "US")
    GeoIso,
    /// Province / state
    GeoProvince,
    /// City
    GeoCity,
    /// ISP / organization
    GeoIsp,
}

// ── Comparison operator ───────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operator {
    /// Equal, ASCII case folded.
    Eq,
    /// Not equal, ASCII case folded.
    Ne,
    Contains,
    NotContains,
    StartsWith,
    EndsWith,
    /// `contains` with ASCII case folded.
    ContainsCi,
    /// `not_contains` with ASCII case folded.
    NotContainsCi,
    /// `starts_with` with ASCII case folded.
    StartsWithCi,
    /// `ends_with` with ASCII case folded.
    EndsWithCi,
    Regex,
    InList,
    NotInList,
    /// `in_list` with ASCII case folded.
    InListCi,
    /// `not_in_list` with ASCII case folded.
    NotInListCi,
    CidrMatch,
    Gt,
    Lt,
    Gte,
    Lte,
}

impl Operator {
    /// Whether the operator holds when a value is *absent* from the field.
    const fn is_negated(&self) -> bool {
        matches!(
            self,
            Self::Ne | Self::NotContains | Self::NotContainsCi | Self::NotInList | Self::NotInListCi
        )
    }
}

// ── Condition value ───────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ConditionValue {
    Str(String),
    List(Vec<String>),
    Number(i64),
}

// ── Single condition ──────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Condition {
    pub field: ConditionField,
    pub operator: Operator,
    pub value: ConditionValue,
}

// ── Condition combinator ──────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ConditionOp {
    #[default]
    And,
    Or,
}

impl ConditionOp {
    pub const fn parse_str(s: &str) -> Self {
        if s.eq_ignore_ascii_case("or") {
            Self::Or
        } else {
            Self::And
        }
    }
}

// ── Rule action ───────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Block,
    Allow,
    Log,
    Challenge,
}

impl RuleAction {
    pub fn parse_str(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "allow" => Self::Allow,
            "log" => Self::Log,
            "challenge" => Self::Challenge,
            _ => Self::Block,
        }
    }
}

// ── Script sandbox ────────────────────────────────────────────────────────────

/// Longest script source a new rule may have, in bytes
/// ([`validate_custom_rule`]).
pub const MAX_SCRIPT_BYTES: usize = 4 * 1024;

/// Longest stored script that still loads, in bytes.
///
/// Stored rules may predate [`MAX_SCRIPT_BYTES`]; a script is compiled once at
/// load, so a longer stored source costs load time only. A longer one is
/// refused at load.
pub const MAX_STORED_SCRIPT_BYTES: usize = 64 * 1024;

/// Interpreter operations one script evaluation may perform. The calls a
/// closure makes for each element (`filter`, `some`, `map`, ...) are not
/// counted.
const MAX_SCRIPT_OPERATIONS: u64 = 10_000;

/// Longest string a script may produce, in bytes. Above the largest request
/// head a client can send (just under 1 MiB on HTTP/1.1), so a script never
/// fails on the size of a request field alone; far below what a script could
/// otherwise ask for (`path.pad(1_000_000_000, 'x')`). Rhai checks it before
/// it allocates a padded string or a blob.
const MAX_SCRIPT_STRING_BYTES: usize = 1 << 20;

/// Longest array (or blob) a script may produce.
const MAX_SCRIPT_ARRAY_LEN: usize = 64 * 1024;

/// Largest object map a script may produce: as many entries as an array, so
/// no map literal a stored script can hold is refused at compile.
const MAX_SCRIPT_MAP_LEN: usize = 64 * 1024;

/// One script-failure warning per rule per this interval.
const SCRIPT_WARN_INTERVAL_MS: u64 = 60_000;

/// Longest excerpt of a script error a warning carries, in bytes.
const ERROR_EXCERPT_BYTES: usize = 256;

/// Longest reason a load warning carries, in bytes.
const LOAD_REASON_BYTES: usize = 1024;

/// Progress callbacks (interpreter steps, closure bodies included) the
/// validation run of a new rule's script may take.
const DRY_RUN_MAX_STEPS: u64 = 100_000;

/// Wall time the validation run of a new rule's script may take.
const DRY_RUN_MAX_TIME: std::time::Duration = std::time::Duration::from_millis(50);

/// A Rhai engine with the sandbox's limits and functions. `strict_variables`
/// makes a name other than the request fields a compile error; it is a
/// parse-time check only, so an expression compiled either way evaluates the
/// same.
fn sandbox(strict_variables: bool) -> rhai::Engine {
    let mut engine = rhai::Engine::new();
    engine.set_max_operations(MAX_SCRIPT_OPERATIONS);
    engine.set_max_call_levels(16);
    engine.set_max_expr_depths(64, 32);
    engine.set_max_string_size(MAX_SCRIPT_STRING_BYTES);
    engine.set_max_array_size(MAX_SCRIPT_ARRAY_LEN);
    engine.set_max_map_size(MAX_SCRIPT_MAP_LEN);
    engine.set_strict_variables(strict_variables);
    // `eval` would parse request data as code on every request.
    engine.disable_symbol("eval");
    // `try`/`catch` is not part of the custom-rule language: a script that
    // fails stops there, and its rule fails as a whole.
    engine.disable_symbol("try");
    // A2.2: every native registered below follows the registration rule stated
    // before `parse_json`; it is what keeps the `rhai` pin in the workspace
    // `Cargo.toml` safe. Check it for any native added here.
    //
    // `sleep` from Rhai's core package holds the worker thread for as long as
    // the script asks, outside the operation limit, and `sleep(1e300)` panics.
    // These overloads shadow both forms however they are reached, by name or
    // through `Fn("sleep")` (`disable_symbol` does not apply to a function),
    // and return at once, so the script goes on as it did when it slept.
    engine.register_fn("sleep", |_: rhai::INT| ());
    engine.register_fn("sleep", |_: rhai::FLOAT| ());
    engine.register_fn("pad", pad_with_string);
    // Rhai's own `parse_json`, without its `metadata` feature, evaluates the
    // text as Rhai; `to_json` would write Rhai's own map format. These
    // overloads sit in the engine's global namespace, which Rhai searches
    // before every package, so every spelling reaches them: a call, a method,
    // `Fn("parse_json")`, a name built at run time.
    //
    // Every native function registered here follows one rule: one whose first
    // parameter is not `&mut` neither panics (it catches its own panics),
    // sleeps, nor calls back into the interpreter, and a `&mut` method does not
    // call back into the interpreter. Rhai 1.26 aborts the process when a panic
    // unwinds through a by-value call whose first argument is a variable
    // (rhai #1188), and `catch_unwind` cannot contain that.
    engine.register_fn("parse_json", parse_json_strict);
    engine.register_fn("to_json", to_json_standard);
    // `print` and `debug` write to stdout by default: one line per request,
    // outside the log pipeline and its rate limits.
    engine.on_print(|_| {});
    engine.on_debug(|_, _, _| {});
    engine
}

/// Rhai's `pad(string, len, padding)`, except that an empty `padding` leaves
/// the string as it is. Rhai's own loop (1.26 and 1.27) never ends on an
/// empty padding, inside one native call that no limit can interrupt.
/// Otherwise as Rhai's: pad with whole copies of `padding`, then a prefix of
/// it, to `len` characters, refusing a length over the string limit before it
/// allocates.
fn pad_with_string(
    string: &mut rhai::ImmutableString,
    len: rhai::INT,
    padding: &str,
) -> Result<(), Box<rhai::EvalAltResult>> {
    let too_large = || {
        Box::new(rhai::EvalAltResult::ErrorDataTooLarge(
            "Length of string".to_owned(),
            rhai::Position::NONE,
        ))
    };
    if len <= 0 || padding.is_empty() {
        return Ok(());
    }
    let len = usize::try_from(len).map_err(|_| too_large())?;
    if len > MAX_SCRIPT_STRING_BYTES {
        return Err(too_large());
    }
    let mut chars = string.chars().count();
    let padding_chars = padding.chars().count();
    if len <= chars {
        return Ok(());
    }
    let padded = string.make_mut();
    while chars < len {
        let missing = len.saturating_sub(chars);
        if padding_chars <= missing {
            padded.push_str(padding);
            chars = chars.saturating_add(padding_chars);
        } else {
            padded.extend(padding.chars().take(missing));
            chars = len;
        }
    }
    if string.len() > MAX_SCRIPT_STRING_BYTES {
        return Err(too_large());
    }
    Ok(())
}

/// The error a script evaluation ends in when the scripting library panics.
/// Constant: it carries no request data.
const SCRIPT_PANICKED: &str = "the scripting library stopped with an internal error";

/// A panic inside the scripting library, caught by [`contain_panic`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ScriptPanic;

/// `f()`, or [`ScriptPanic`] if it panics. It relies on two facts: the
/// release profile unwinds on a panic (it does not set `panic = "abort"`), and
/// Rhai's shared state outlives a panic, since under its `sync` feature a
/// poisoned lock reads as absent instead of panicking again.
fn contain_panic<T>(f: impl FnOnce() -> T) -> Result<T, ScriptPanic> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).map_err(|_| ScriptPanic)
}

/// The sandbox's `parse_json`: strict JSON through `serde_json`, as Rhai's
/// own under its `metadata` feature, which never evaluates its input. A parse
/// error is the script's runtime error, as in Rhai; a panic is caught here,
/// since this function takes its argument by value.
fn parse_json_strict(json: &str) -> Result<rhai::Dynamic, Box<rhai::EvalAltResult>> {
    match contain_panic(|| serde_json::from_str::<rhai::Dynamic>(json)) {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(error.to_string().into()),
        Err(ScriptPanic) => Err(SCRIPT_PANICKED.into()),
    }
}

/// The sandbox's `to_json` for a map: standard JSON with the keys in order,
/// or `ERROR` if it cannot be written, as Rhai's own under its `metadata`
/// feature.
fn to_json_standard(map: &mut rhai::Map) -> String {
    serde_json::to_string(
        &map.iter()
            .map(|(key, value)| (key.as_str(), value))
            .collect::<std::collections::BTreeMap<_, _>>(),
    )
    .unwrap_or_else(|_| "ERROR".into())
}

/// The one Rhai engine that compiles new rules' scripts and evaluates every
/// rule script, so the limits a script was validated under are the limits it
/// runs under.
static SANDBOX: LazyLock<rhai::Engine> = LazyLock::new(|| sandbox(true));

/// Compiles a stored script that names a variable other than the request
/// fields, which [`SANDBOX`] refuses. Such a script loads as before; the
/// variable is a missing name when a request reaches it.
static SANDBOX_LENIENT: LazyLock<rhai::Engine> = LazyLock::new(|| sandbox(false));

/// The sandbox for one validation run: [`SANDBOX`]'s limits and functions,
/// and a bound of [`DRY_RUN_MAX_STEPS`] steps and [`DRY_RUN_MAX_TIME`] from
/// now, which ends the run with `ErrorTerminated`. The progress callback sees
/// the steps inside closures, which the operation limit does not count.
fn bounded_sandbox() -> rhai::Engine {
    let mut engine = sandbox(true);
    let started = Instant::now();
    let steps = AtomicU64::new(0);
    engine.on_progress(move |_| {
        let taken = steps.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        (taken > DRY_RUN_MAX_STEPS || started.elapsed() > DRY_RUN_MAX_TIME).then_some(rhai::Dynamic::UNIT)
    });
    engine
}

/// Every function the sandbox has, by name, with the number of arguments
/// each of its public functions of that name takes, from Rhai's own registry
/// (`Engine::collect_fn_metadata`): the functions [`sandbox`] registers and
/// Rhai's standard packages. Operators such as `-` and property getters such
/// as `get$len` are among them.
static SANDBOX_FUNCTIONS: LazyLock<HashMap<String, Vec<usize>>> = LazyLock::new(|| {
    let mut functions: HashMap<String, Vec<usize>> = HashMap::new();
    let public = SANDBOX.collect_fn_metadata(
        None,
        |info| {
            matches!(info.metadata.access, rhai::FnAccess::Public)
                .then(|| (info.metadata.name.to_string(), info.metadata.num_params))
        },
        true,
    );
    for (name, arguments) in public {
        functions.entry(name).or_default().push(arguments);
    }
    functions
});

/// The numbers of arguments (a method's receiver counted) with which Rhai
/// evaluates the keyword function `name` itself; `None` for another name.
/// These are not among the sandbox's registered functions.
fn keyword_arguments(name: &str) -> Option<RangeInclusive<usize>> {
    match name {
        "call" | "curry" => Some(1..=usize::MAX),
        "Fn" | "type_of" | "print" | "debug" | "eval" | "is_def_var" | "is_shared" => Some(1..=1),
        "is_def_fn" => Some(2..=3),
        _ => None,
    }
}

/// The name and the number of arguments in a "function not found" error's
/// text (`name (T, U)`). A type may itself hold `()`, `<..>` or `[..]`.
/// `None` for a bare name.
fn parse_call(signature: &str) -> Option<(&str, usize)> {
    let (name, rest) = signature.split_once('(')?;
    let mut depth = 0usize;
    let mut commas = 0usize;
    let mut empty = true;
    for c in rest.chars() {
        match c {
            ')' if depth == 0 => return Some((name.trim(), if empty { 0 } else { commas + 1 })),
            '(' | '<' | '[' => depth += 1,
            ')' | '>' | ']' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => commas += 1,
            _ => {}
        }
        if !c.is_whitespace() {
            empty = false;
        }
    }
    None
}

/// `text` made safe for one log line: every character other than printable
/// ASCII and the space is escaped (`\n`, `\u{1b}`, `\u{4e2d}`), so request
/// data quoted in a script error, or stored text quoted in a load error,
/// cannot start a forged line, and the result is cut to at most `max_bytes`.
fn log_excerpt(text: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(text.len().min(max_bytes));
    for c in text.chars() {
        let mark = out.len();
        if c.is_ascii_graphic() || c == ' ' {
            out.push(c);
        } else {
            out.extend(c.escape_default());
        }
        if out.len() > max_bytes {
            out.truncate(mark);
            break;
        }
    }
    out
}

/// Milliseconds since the first call; monotonic.
fn monotonic_ms() -> u64 {
    static EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);
    u64::try_from(EPOCH.elapsed().as_millis()).unwrap_or(u64::MAX - 1)
}

#[cfg(test)]
thread_local! {
    /// Scripts compiled on this thread (test instrumentation for ENG-11).
    static PARSES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn parse_count() -> u64 {
    PARSES.with(std::cell::Cell::get)
}

/// Rate limit for one rule's script-failure warnings.
#[derive(Debug)]
struct FailureLog {
    /// [`monotonic_ms`] of the last warning, or [`Self::NEVER`].
    last_ms: AtomicU64,
    /// Failures not reported since the last warning.
    suppressed: AtomicU64,
}

impl FailureLog {
    const NEVER: u64 = u64::MAX;

    const fn new() -> Self {
        Self {
            last_ms: AtomicU64::new(Self::NEVER),
            suppressed: AtomicU64::new(0),
        }
    }

    /// Count one failure at `now_ms`. `Some(n)` when a warning is due, `n`
    /// being the failures suppressed since the previous warning.
    fn record(&self, now_ms: u64) -> Option<u64> {
        let last = self.last_ms.load(Ordering::Relaxed);
        let due = last == Self::NEVER || now_ms.saturating_sub(last) >= SCRIPT_WARN_INTERVAL_MS;
        if due
            && self
                .last_ms
                .compare_exchange(last, now_ms, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            return Some(self.suppressed.swap(0, Ordering::Relaxed));
        }
        self.suppressed.fetch_add(1, Ordering::Relaxed);
        None
    }
}

/// How one evaluation of a script ended.
#[derive(Debug)]
enum Outcome {
    /// A boolean, or `()` (an `if` without `else`), which is `false`.
    Verdict(bool),
    /// A result of another type, by its type name. No match: the evaluation
    /// completed, so the request cannot have hidden a match.
    NotBoolean(&'static str),
    /// An error that only reaching it causes ([`RuleScript::missing_name`]),
    /// with the reason validation gives for it. No match, as before.
    MissingName(Box<rhai::EvalAltResult>, CustomRuleError),
    /// Any other error: a sandbox limit, or one the request data may cause.
    /// A detecting rule fails closed.
    Failed(Box<rhai::EvalAltResult>),
}

/// A rule's Rhai condition expression, compiled once when the rule is loaded.
#[derive(Debug, Clone)]
pub struct RuleScript {
    ast: Arc<rhai::AST>,
    /// The identifiers written in the source, strings and comments included:
    /// the names a missing-name error may cite.
    words: Arc<HashSet<Box<str>>>,
    /// Whether the script can produce a map (it has a map literal, or names
    /// `parse_json`, `get_fn_metadata_list` or `Fn`). A property error in such
    /// a script may depend on the data, so it is not a missing name.
    map_capable: bool,
    failures: Arc<FailureLog>,
}

impl RuleScript {
    /// Compile a new rule's script as a sandboxed Rhai expression. A name
    /// other than the request fields is a compile error.
    ///
    /// Refuses a source longer than [`MAX_SCRIPT_BYTES`] before parsing it.
    pub fn compile(source: &str) -> Result<Self, CustomRuleError> {
        if source.len() > MAX_SCRIPT_BYTES {
            return Err(CustomRuleError::ScriptTooLong { len: source.len() });
        }
        Self::parse(source, false)
    }

    /// Compile a stored rule's script at load. Refuses a source longer than
    /// [`MAX_STORED_SCRIPT_BYTES`] before parsing it. A script that names a
    /// variable other than the request fields compiles, as it did before.
    fn compile_stored(source: &str) -> Result<Self, CustomRuleError> {
        if source.len() > MAX_STORED_SCRIPT_BYTES {
            return Err(CustomRuleError::StoredScriptTooLong { len: source.len() });
        }
        Self::parse(source, true)
    }

    fn parse(source: &str, lenient: bool) -> Result<Self, CustomRuleError> {
        #[cfg(test)]
        PARSES.with(|c| c.set(c.get() + 1));
        // The request fields are declared as variables, not constants, so the
        // optimizer does not fold these placeholder values into the script.
        let mut fields = rhai::Scope::new();
        for name in SCRIPT_VARIABLES {
            fields.push_dynamic(name, rhai::Dynamic::UNIT);
        }
        let compile = |engine: &rhai::Engine| {
            contain_panic(|| engine.compile_expression_with_scope(&fields, source))
                .map_err(|ScriptPanic| CustomRuleError::ScriptPanicked)
        };
        let ast = match compile(&SANDBOX)? {
            Ok(ast) => ast,
            // Strict variables are checked when parsing only; the AST runs the
            // same on `SANDBOX`, where the name is a missing name.
            Err(error) if lenient && matches!(error.err_type(), rhai::ParseErrorType::VariableUndefined(_)) => {
                compile(&SANDBOX_LENIENT)?.map_err(|error| CustomRuleError::Script(error.to_string()))?
            }
            Err(error) => return Err(CustomRuleError::Script(error.to_string())),
        };
        let words = identifiers(source);
        let map_capable = source.contains("#{")
            || ["parse_json", "get_fn_metadata_list", "Fn"]
                .iter()
                .any(|word| words.contains(*word));
        Ok(Self {
            ast: Arc::new(ast),
            words: Arc::new(words),
            map_capable,
            failures: Arc::new(FailureLog::new()),
        })
    }

    /// Run the compiled expression against the raw request fields. A panic
    /// inside the scripting library ends the run in a runtime error
    /// ([`SCRIPT_PANICKED`]), which is not a missing name.
    fn run(&self, ctx: &RequestCtx) -> Result<rhai::Dynamic, Box<rhai::EvalAltResult>> {
        let mut scope = request_scope(ctx);
        contain_panic(|| SANDBOX.eval_ast_with_scope::<rhai::Dynamic>(&mut scope, &self.ast)).unwrap_or_else(
            |ScriptPanic| {
                Err(Box::new(rhai::EvalAltResult::ErrorRuntime(
                    SCRIPT_PANICKED.into(),
                    rhai::Position::NONE,
                )))
            },
        )
    }

    /// Evaluate the compiled expression against the raw request fields.
    fn outcome(&self, ctx: &RequestCtx) -> Outcome {
        self.classify(self.run(ctx))
    }

    fn classify(&self, result: Result<rhai::Dynamic, Box<rhai::EvalAltResult>>) -> Outcome {
        match result {
            Ok(value) if value.is_unit() => Outcome::Verdict(false),
            Ok(value) => value
                .as_bool()
                .map_or_else(|_| Outcome::NotBoolean(value.type_name()), Outcome::Verdict),
            Err(error) => match self.missing_name(&error) {
                Some(reason) => Outcome::MissingName(error, reason),
                None => Outcome::Failed(error),
            },
        }
    }

    /// Run the script once on [`dry_run_request`], a plain `GET /`, under
    /// [`bounded_sandbox`], and refuse it when the run hits a missing name,
    /// returns something other than a boolean or `()`, exceeds the bound, or,
    /// for a rule other than Allow, fails in any other way: a failing Block,
    /// Challenge or Log script matches, so the rule would match every request
    /// like this one. A panic inside the scripting library refuses it for
    /// every action. The run is not counted or logged as a script failure.
    fn dry_run(&self, action: &RuleAction) -> Result<(), CustomRuleError> {
        let mut scope = request_scope(&dry_run_request());
        let result = contain_panic(|| bounded_sandbox().eval_ast_with_scope::<rhai::Dynamic>(&mut scope, &self.ast))
            .map_err(|ScriptPanic| CustomRuleError::ScriptPanicked)?;
        match self.classify(result) {
            Outcome::Verdict(_) => Ok(()),
            Outcome::NotBoolean(type_name) => Err(CustomRuleError::ScriptResult(type_name)),
            Outcome::MissingName(_, reason) => Err(reason),
            Outcome::Failed(error) if matches!(innermost(&error), rhai::EvalAltResult::ErrorTerminated(..)) => {
                Err(CustomRuleError::ScriptBudget)
            }
            Outcome::Failed(_) if matches!(action, RuleAction::Allow) => Ok(()),
            Outcome::Failed(error) => Err(CustomRuleError::ScriptFailsOnPlainRequest {
                excerpt: log_excerpt(&error.to_string(), ERROR_EXCERPT_BYTES),
            }),
        }
    }

    /// Why `error` would recur on every request that reaches the same place,
    /// if it would: a missing name. Rhai looks a call, a property or a
    /// variable up only when it reaches it, so a misspelling compiles. The
    /// answer reads the code and the error, never the request.
    ///
    /// * A function that no function of that name takes with that many
    ///   arguments, a method's receiver counted: not the sandbox (any
    ///   signature), not Rhai's keyword functions, not the script's own
    ///   closures. `path.startswith(..)`, `path.contains()`. The name must be
    ///   a plain identifier written in the source, so it is neither an
    ///   operator, nor a closure's generated name, nor one request data built
    ///   through `Fn`.
    /// * A property that no type has a getter for, written in the source and
    ///   read from a value that is not `()`, in a script that cannot produce a
    ///   map: `path.lenght`. A property of `()` (a missing value), or any
    ///   property in a script that can produce a map, may depend on the data.
    /// * A variable that is not a request field (only a stored script, compiled
    ///   leniently, can reach one).
    /// * A data race: a closure using a variable it has captured while the
    ///   variable is in use. The captures come from the code, not the data.
    fn missing_name(&self, error: &rhai::EvalAltResult) -> Option<CustomRuleError> {
        let written = |name: &str| self.words.contains(name);
        match innermost(error) {
            rhai::EvalAltResult::ErrorFunctionNotFound(signature, _) => {
                // `name (argument types)`; an invalid name handed to `Fn` comes
                // bare. An expression defines no named function; its closures
                // are the script's functions, under generated names.
                let (name, arguments) = parse_call(signature)?;
                let arities = SANDBOX_FUNCTIONS.get(name);
                let keyword = keyword_arguments(name);
                let callable = keyword.as_ref().is_some_and(|k| k.contains(&arguments))
                    || arities.is_some_and(|a| a.contains(&arguments))
                    || self
                        .ast
                        .iter_functions()
                        .any(|f| f.name == name && f.params.len() == arguments);
                if callable || !written(name) {
                    return None;
                }
                Some(if arities.is_some() || keyword.is_some() {
                    CustomRuleError::ScriptArity {
                        name: name.to_owned(),
                        arguments,
                    }
                } else {
                    CustomRuleError::ScriptFunction(name.to_owned())
                })
            }
            rhai::EvalAltResult::ErrorDotExpr(message, _) => {
                if self.map_capable {
                    return None;
                }
                let (property, of) = message
                    .strip_prefix("Unknown property '")?
                    .split_once("' - a getter is not registered for type '")?;
                let of = of.strip_suffix('\'')?;
                let getter = format!("get${property}");
                if of == "()" || SANDBOX_FUNCTIONS.contains_key(&getter) || !written(property) {
                    return None;
                }
                Some(CustomRuleError::ScriptProperty {
                    name: property.to_owned(),
                    of: of.to_owned(),
                })
            }
            rhai::EvalAltResult::ErrorVariableNotFound(name, _) => {
                Some(CustomRuleError::Script(format!("undefined variable: {name}")))
            }
            rhai::EvalAltResult::ErrorDataRace(..) => Some(CustomRuleError::ScriptDataRace),
            _ => None,
        }
    }
}

/// `error` without the `ErrorInFunctionCall` wrappers a failure in a closure
/// arrives in, one per call it is in.
fn innermost(error: &rhai::EvalAltResult) -> &rhai::EvalAltResult {
    let mut error = error;
    while let rhai::EvalAltResult::ErrorInFunctionCall(_, _, inner, _) = error {
        error = inner.as_ref();
    }
    error
}

/// The identifiers in `source`: every maximal run of ASCII letters, digits
/// and `_` that is a plain Rhai identifier ([`is_identifier`]).
fn identifiers(source: &str) -> HashSet<Box<str>> {
    source
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|word| is_identifier(word))
        .map(Box::from)
        .collect()
}

/// The request a script's dry run reads: `GET /` for `example.com` from a
/// documentation address, with no query, headers or body.
fn dry_run_request() -> RequestCtx {
    RequestCtx {
        req_id: String::new(),
        client_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        client_port: 0,
        method: "GET".to_owned(),
        host: "example.com".to_owned(),
        port: 80,
        path: "/".to_owned(),
        query: String::new(),
        headers: HashMap::new(),
        body_preview: bytes::Bytes::new(),
        content_length: 0,
        is_tls: false,
        host_config: Arc::new(HostConfig::default()),
        geo: None,
    }
}

/// Whether `name` is a plain Rhai identifier: an ASCII letter or `_`, then
/// ASCII letters, digits and `_`.
fn is_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The request fields a script reads, by name: what [`request_scope`] pushes.
const SCRIPT_VARIABLES: [&str; 9] = [
    "ip",
    "path",
    "method",
    "query",
    "host",
    "user_agent",
    "referer",
    "content_type",
    "content_length",
];

/// The scope one evaluation runs in: the raw request fields.
fn request_scope(ctx: &RequestCtx) -> rhai::Scope<'static> {
    let header = |name: &str| ctx.headers.get(name).cloned().unwrap_or_default();
    let mut scope = rhai::Scope::new();
    scope.push("ip", ctx.client_ip.to_string());
    scope.push("path", ctx.path.clone());
    scope.push("method", ctx.method.clone());
    scope.push("query", ctx.query.clone());
    scope.push("host", ctx.host.clone());
    scope.push("user_agent", header("user-agent"));
    scope.push("referer", header("referer"));
    scope.push("content_type", header("content-type"));
    scope.push("content_length", i64::try_from(ctx.content_length).unwrap_or(i64::MAX));
    scope
}

// ── A single custom WAF rule ──────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct CustomRule {
    pub id: String,
    pub host_code: String,
    pub name: String,
    pub priority: i32,
    pub enabled: bool,
    pub condition_op: ConditionOp,
    pub conditions: Vec<Condition>,
    pub action: RuleAction,
    pub action_status: u16,
    pub action_msg: Option<String>,
    /// Optional Rhai expression, compiled at load, that replaces `conditions`
    /// when present.
    pub script: Option<RuleScript>,
    /// Regexes precompiled at load time (M-8), one slot per condition index
    /// (`None` unless that condition uses [`Operator::Regex`]).  Empty when the
    /// rule was built without precompilation (e.g. in unit tests).
    pub regex_cache: Vec<Option<Arc<Regex>>>,
}

/// Outcome of a custom-rule match, carrying the rule's configured action so the
/// engine can dispatch on it (M-7) rather than always blocking with 403.
#[derive(Debug, Clone)]
pub struct CustomRuleMatch {
    pub result: DetectionResult,
    pub action: RuleAction,
    pub action_status: u16,
    pub action_msg: Option<String>,
}

// ── Request readings ──────────────────────────────────────────────────────────

/// Which readings of a field a condition must hold for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Quantifier {
    /// At least one reading (positive operators of detecting rules).
    Any,
    /// Every reading, and at least one must exist (Allow rules).
    Every,
    /// The first reading only, the one used before ENG-08 (negated operators
    /// of detecting rules).
    Primary,
}

impl Quantifier {
    const fn for_condition(action: &RuleAction, operator: &Operator) -> Self {
        match action {
            RuleAction::Allow => Self::Every,
            RuleAction::Block | RuleAction::Log | RuleAction::Challenge => {
                if operator.is_negated() {
                    Self::Primary
                } else {
                    Self::Any
                }
            }
        }
    }

    fn holds(self, readings: &[Cow<'_, str>], pred: impl Fn(&str) -> bool) -> bool {
        match self {
            Self::Any => readings.iter().any(|r| pred(r)),
            Self::Every => !readings.is_empty() && readings.iter().all(|r| pred(r)),
            Self::Primary => readings.first().is_some_and(|r| pred(r)),
        }
    }
}

/// Readings `[raw, percent-decoded]` of a field; one entry when equal.
fn raw_and_decoded(raw: Cow<'_, str>) -> Vec<Cow<'_, str>> {
    let decoded = url_decode(&raw);
    if decoded == *raw {
        vec![raw]
    } else {
        vec![raw, Cow::Owned(decoded)]
    }
}

/// The multi-reading fields of one request, computed at most once per
/// [`CustomRulesEngine::check`] and only when a condition reads them.
struct RequestReadings<'a> {
    ctx: &'a RequestCtx,
    /// [`deny_path_forms`]; the single-decoded path first.
    path_detect: OnceCell<Vec<Cow<'a, str>>>,
    /// `[single-decoded, canonical]`, or `None` for an ambiguous path.
    path_exempt: OnceCell<Option<Vec<Cow<'a, str>>>>,
    query: OnceCell<Vec<Cow<'a, str>>>,
    body: OnceCell<Vec<Cow<'a, str>>>,
    cookie: OnceCell<Vec<Cow<'a, str>>>,
}

impl<'a> RequestReadings<'a> {
    const fn new(ctx: &'a RequestCtx) -> Self {
        Self {
            ctx,
            path_detect: OnceCell::new(),
            path_exempt: OnceCell::new(),
            query: OnceCell::new(),
            body: OnceCell::new(),
            cookie: OnceCell::new(),
        }
    }

    /// Path readings for an Allow rule, or `None` when the path is ambiguous.
    fn exempt_path(&self) -> Option<&[Cow<'a, str>]> {
        let ctx = self.ctx;
        self.path_exempt
            .get_or_init(|| {
                let canonical = whitelist_path(&ctx.path)?;
                let decoded = url_decode(&ctx.path);
                Some(if decoded == *canonical {
                    vec![canonical]
                } else {
                    vec![Cow::Owned(decoded), canonical]
                })
            })
            .as_deref()
    }

    /// Whether `pred` holds for `field` under `quantifier`.
    fn holds(&self, field: &ConditionField, quantifier: Quantifier, pred: impl Fn(&str) -> bool) -> bool {
        let ctx = self.ctx;
        let one = |value: Option<&str>| pred(value.unwrap_or(""));
        match field {
            ConditionField::Path => {
                if quantifier == Quantifier::Every {
                    self.exempt_path().is_some_and(|r| quantifier.holds(r, &pred))
                } else {
                    let readings = self.path_detect.get_or_init(|| deny_path_forms(&ctx.path));
                    quantifier.holds(readings, &pred)
                }
            }
            ConditionField::Query => {
                let readings = self.query.get_or_init(|| raw_and_decoded(Cow::Borrowed(&ctx.query)));
                quantifier.holds(readings, &pred)
            }
            ConditionField::Body => {
                let readings = self
                    .body
                    .get_or_init(|| raw_and_decoded(String::from_utf8_lossy(&ctx.body_preview)));
                quantifier.holds(readings, &pred)
            }
            ConditionField::Cookie => {
                let readings = self.cookie.get_or_init(|| {
                    raw_and_decoded(Cow::Borrowed(ctx.headers.get("cookie").map_or("", String::as_str)))
                });
                quantifier.holds(readings, &pred)
            }
            ConditionField::Ip => pred(&ctx.client_ip.to_string()),
            ConditionField::Method => pred(&ctx.method),
            ConditionField::Host => pred(&ctx.host),
            ConditionField::ContentLength => pred(&ctx.content_length.to_string()),
            ConditionField::UserAgent => one(ctx.headers.get("user-agent").map(String::as_str)),
            ConditionField::ContentType => one(ctx.headers.get("content-type").map(String::as_str)),
            ConditionField::Header(name) => one(ctx.headers.get(&name.to_lowercase()).map(String::as_str)),
            // ── GeoIP fields ────────────────────────────────────────────────
            ConditionField::GeoCountry => one(ctx.geo.as_ref().map(|g| g.country.as_str())),
            ConditionField::GeoIso => one(ctx.geo.as_ref().map(|g| g.iso_code.as_str())),
            ConditionField::GeoProvince => one(ctx.geo.as_ref().map(|g| g.province.as_str())),
            ConditionField::GeoCity => one(ctx.geo.as_ref().map(|g| g.city.as_str())),
            ConditionField::GeoIsp => one(ctx.geo.as_ref().map(|g| g.isp.as_str())),
        }
    }
}

/// What one rule decided for a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    NoMatch,
    Match,
    /// A detecting rule's script failed, and the rule counts as matching.
    FailedClosed,
}

impl Verdict {
    const fn from_match(matched: bool) -> Self {
        if matched { Self::Match } else { Self::NoMatch }
    }
}

/// Longest script error a dry run reports, in bytes.
const DRY_RUN_DETAIL_BYTES: usize = 512;

/// How a dry run ([`CustomRulesEngine::dry_run`]) came out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DryRunKind {
    /// The conditions or the script matched.
    Match,
    /// They did not.
    NoMatch,
    /// An Allow rule on a path the origin may resolve differently: never
    /// matches.
    AmbiguousPath,
    /// The script returned something other than a boolean: no match.
    ScriptNotBoolean,
    /// The script reached a name no function, property or variable has: no
    /// match.
    ScriptMissingName,
    /// The script failed and the rule detects: it matches (fail closed).
    ScriptFailedClosed,
    /// The script of an Allow rule failed: no match.
    ScriptFailed,
}

/// One rule's decision for one sample request (A03 dry run).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DryRunOutcome {
    /// Whether the rule would take its action for the request.
    pub matched: bool,
    pub outcome: DryRunKind,
    /// Why, when the outcome needs a reason (a script error, bounded).
    pub detail: Option<String>,
}

// ── Custom rules engine ───────────────────────────────────────────────────────

/// Thread-safe custom rules engine.
///
/// Rules are cached in a `DashMap<host_code, Vec<CustomRule>>` sorted by
/// priority (ascending — lower number wins).  A special key `"*"` holds
/// global rules that apply to every host.
pub struct CustomRulesEngine {
    rules: DashMap<String, Vec<CustomRule>>,
    /// Persistent deterministic tie-breaker per rule ID for equal-priority sorting.
    sort_orders: DashMap<String, i64>,
    /// What this engine did with each stored rule it was handed, by rule id:
    /// the version it holds, or why it holds none.
    statuses: DashMap<String, CustomRuleStatus>,
}

/// What the running engine did with one stored custom rule (A02).
///
/// `applied` is `true` only when the engine holds the rule at `version`; a
/// disabled rule that is held is applied (it is held, and skipped on the
/// request path). `reason` says why a rule is not applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CustomRuleStatus {
    /// The stored version this status describes.
    pub version: i32,
    /// Whether the engine holds the rule at that version.
    pub applied: bool,
    /// Why it does not, when it does not.
    pub reason: Option<String>,
}

impl CustomRulesEngine {
    pub fn new() -> Self {
        Self {
            rules: DashMap::new(),
            sort_orders: DashMap::new(),
            statuses: DashMap::new(),
        }
    }

    fn sort_bucket(&self, bucket: &mut [CustomRule]) {
        bucket.sort_by(|a, b| {
            let ord_a = self.sort_orders.get(&a.id).map_or(i64::MAX, |v| *v);
            let ord_b = self.sort_orders.get(&b.id).map_or(i64::MAX, |v| *v);
            a.priority
                .cmp(&b.priority)
                .then_with(|| ord_a.cmp(&ord_b))
                .then_with(|| a.id.cmp(&b.id))
        });
    }

    /// Build the engine form of a stored rule, or say why it cannot be
    /// held: the one conversion every load path uses (startup, reload, the
    /// admin API after a write, a cluster worker's rebuild).
    pub fn prepare(row: &DbCustomRule) -> anyhow::Result<CustomRule> {
        from_db_rule(row)
    }

    /// Hold `rule`, built from stored version `version` and persistent
    /// `sort_order`, rejecting stale versions (`version < current`).
    ///
    /// Updates the target host bucket in place so concurrent request reads
    /// never observe a transient gap where the rule is missing.
    pub fn upsert_rule_with_order(&self, rule: CustomRule, version: i32, sort_order: i64) {
        let id = rule.id.clone();
        let target_host = rule.host_code.clone();
        if let Some(existing) = self.statuses.get(&id)
            && version < existing.version
        {
            return;
        }
        self.sort_orders.insert(id.clone(), sort_order);
        {
            let mut bucket = self.rules.entry(target_host.clone()).or_default();
            if let Some(slot) = bucket.iter_mut().find(|r| r.id == id) {
                *slot = rule;
            } else {
                bucket.push(rule);
            }
            self.sort_bucket(&mut bucket);
            drop(bucket);
        }
        // Only remove stale copies if the rule migrated to a different host.
        for mut bucket in self.rules.iter_mut() {
            if bucket.key() != &target_host {
                bucket.value_mut().retain(|r| r.id != id);
            }
        }
        self.statuses.insert(
            id,
            CustomRuleStatus {
                version,
                applied: true,
                reason: None,
            },
        );
    }

    /// Hold `rule`, built from stored version `version`, preserving any
    /// previously assigned `sort_order` so renaming never changes tie order.
    pub fn upsert_rule(&self, rule: CustomRule, version: i32) {
        let existing_order = self.sort_orders.get(&rule.id).map(|v| *v);
        let order = existing_order.unwrap_or_else(|| {
            self.sort_orders
                .iter()
                .map(|e| *e.value())
                .max()
                .unwrap_or(0)
                .saturating_add(1000)
        });
        self.upsert_rule_with_order(rule, version, order);
    }

    /// Replace every held rule with the stored `rows`, preserving persistent
    /// `(priority, sort_order, id)` order deterministically.
    pub fn load_rows<'a>(&self, rows: impl IntoIterator<Item = &'a DbCustomRule>) -> usize {
        let mut by_host: HashMap<String, Vec<CustomRule>> = HashMap::new();
        let mut statuses = HashMap::new();
        let mut orders = HashMap::new();
        let mut refused = 0usize;
        for row in rows {
            orders.insert(row.id.to_string(), row.sort_order);
            match Self::prepare(row) {
                Ok(rule) => {
                    by_host.entry(row.host_code.clone()).or_default().push(rule);
                    statuses.insert(
                        row.id.to_string(),
                        CustomRuleStatus {
                            version: row.version,
                            applied: true,
                            reason: None,
                        },
                    );
                }
                Err(e) => {
                    warn_not_loaded(row, &e);
                    refused = refused.saturating_add(1);
                    statuses.insert(
                        row.id.to_string(),
                        CustomRuleStatus {
                            version: row.version,
                            applied: false,
                            reason: Some(log_excerpt(&format!("{e:#}"), LOAD_REASON_BYTES)),
                        },
                    );
                }
            }
        }
        self.sort_orders.retain(|id, _| orders.contains_key(id));
        for (id, order) in orders {
            self.sort_orders.insert(id, order);
        }
        self.rules.retain(|host, _| by_host.contains_key(host));
        for (host, rules) in by_host {
            self.load_host(&host, rules);
        }
        self.statuses.retain(|id, _| statuses.contains_key(id));
        for (id, status) in statuses {
            self.statuses.insert(id, status);
        }
        refused
    }

    /// What the engine did with stored rule `id`, if it was handed one.
    pub fn status(&self, id: &str) -> Option<CustomRuleStatus> {
        self.statuses.get(id).map(|s| s.value().clone())
    }

    /// Replace all rules for a host (sorted deterministically by priority, `sort_order`, id).
    pub fn load_host(&self, host_code: &str, mut rules: Vec<CustomRule>) {
        rules.retain(|r| r.enabled);
        for (idx, rule) in rules.iter().enumerate() {
            self.sort_orders
                .entry(rule.id.clone())
                .or_insert_with(|| i64::try_from(idx + 1).unwrap_or(1) * 1000);
        }
        self.sort_bucket(&mut rules);
        self.rules.insert(host_code.to_string(), rules);
    }

    /// Append a single rule (hot-add), preserving deterministic tie order.
    #[allow(clippy::significant_drop_tightening)]
    pub fn add_rule(&self, rule: CustomRule) {
        let host_code = rule.host_code.clone();
        if !self.sort_orders.contains_key(&rule.id) {
            let next_order = self
                .sort_orders
                .iter()
                .map(|e| *e.value())
                .max()
                .unwrap_or(0)
                .saturating_add(1000);
            self.sort_orders.entry(rule.id.clone()).or_insert(next_order);
        }
        let mut entry = self.rules.entry(host_code).or_default();
        entry.push(rule);
        self.sort_bucket(&mut entry);
    }

    /// Remove a rule by ID.
    pub fn remove_rule(&self, host_code: &str, rule_id: &str) {
        if let Some(mut rules) = self.rules.get_mut(host_code) {
            rules.retain(|r| r.id != rule_id);
        }
        self.statuses.remove(rule_id);
        self.sort_orders.remove(rule_id);
    }

    /// Evaluate a candidate rule in the context of the live site's existing
    /// rules without mutating live state or counters.
    ///
    /// Mirrors [`Self::check`] evaluation order (host-specific bucket first,
    /// then `"*"` wildcard bucket, sorted by `(priority, sort_order, id)`) and
    /// reports whether an existing higher-precedence rule would shadow the
    /// candidate on the sample request.
    #[must_use]
    pub fn evaluate_in_context(&self, candidate: &CustomRule, ctx: &RequestCtx) -> InContextDryRun {
        let readings = RequestReadings::new(ctx);
        let candidate_matched = Self::eval_list(&readings, std::slice::from_ref(candidate)).is_some();

        let eval_bucket = |scope: &str| -> Option<CustomRuleMatch> {
            let mut rules: Vec<(i64, CustomRule)> = self
                .rules
                .get(scope)
                .map(|existing| {
                    existing
                        .value()
                        .iter()
                        .filter(|r| r.id != candidate.id)
                        .map(|r| (self.sort_orders.get(&r.id).map_or(i64::MAX, |v| *v), r.clone()))
                        .collect()
                })
                .unwrap_or_default();
            if candidate.host_code == scope && candidate.enabled {
                let ord = self.sort_orders.get(&candidate.id).map_or(i64::MAX - 1, |v| *v);
                rules.push((ord, candidate.clone()));
            }
            rules.sort_by(|(ord_a, a), (ord_b, b)| {
                a.priority
                    .cmp(&b.priority)
                    .then_with(|| ord_a.cmp(ord_b))
                    .then_with(|| a.id.cmp(&b.id))
            });
            let ordered: Vec<CustomRule> = rules.into_iter().map(|(_, r)| r).collect();
            Self::eval_list(&readings, &ordered)
        };

        let host_code = &ctx.host_config.code;
        let first_match = eval_bucket(host_code).or_else(|| if host_code == "*" { None } else { eval_bucket("*") });

        let effective_rule_id = first_match.as_ref().and_then(|m| m.result.rule_id.clone());
        let effective_rule_name = first_match.as_ref().map(|m| m.result.rule_name.clone());
        let effective_action = first_match.as_ref().map(|m| match m.action {
            RuleAction::Block => "block".to_owned(),
            RuleAction::Allow => "allow".to_owned(),
            RuleAction::Log => "log".to_owned(),
            RuleAction::Challenge => "challenge".to_owned(),
        });
        let shadowed_by_existing =
            candidate_matched && effective_rule_id.as_deref().is_some_and(|id| id != candidate.id);

        InContextDryRun {
            candidate_matched,
            effective_rule_id,
            effective_rule_name,
            effective_action,
            shadowed_by_existing,
        }
    }

    /// Total number of cached rules.
    pub fn len(&self) -> usize {
        self.rules.iter().map(|e| e.value().len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Evaluate all rules against the request context.
    ///
    /// Returns the first matching rule as a [`CustomRuleMatch`] (carrying its
    /// action), or `None`.
    pub fn check(&self, ctx: &RequestCtx) -> Option<CustomRuleMatch> {
        let host_code = &ctx.host_config.code;
        let readings = RequestReadings::new(ctx);

        // Host-specific rules first
        if let Some(rules) = self.rules.get(host_code)
            && let Some(r) = Self::eval_list(&readings, &rules)
        {
            return Some(r);
        }

        // Global rules
        if let Some(rules) = self.rules.get("*")
            && let Some(r) = Self::eval_list(&readings, &rules)
        {
            return Some(r);
        }

        None
    }

    /// What `rule` alone decides for `ctx` (A03 dry run): the same
    /// evaluation the request path runs, for one rule, without counting or
    /// logging a script failure. The rule's `enabled` flag is not consulted:
    /// a disabled rule is tested as if it were on.
    pub fn dry_run(rule: &CustomRule, ctx: &RequestCtx) -> DryRunOutcome {
        let readings = RequestReadings::new(ctx);
        if matches!(rule.action, RuleAction::Allow) && readings.exempt_path().is_none() {
            return DryRunOutcome {
                matched: false,
                outcome: DryRunKind::AmbiguousPath,
                detail: Some(
                    "an Allow rule never matches a path the origin may resolve differently \
                     (encoded separators, dot segments)"
                        .to_owned(),
                ),
            };
        }
        let Some(script) = rule.script.as_ref() else {
            let matched = Self::eval_conditions(&readings, rule);
            return DryRunOutcome {
                matched,
                outcome: if matched {
                    DryRunKind::Match
                } else {
                    DryRunKind::NoMatch
                },
                detail: None,
            };
        };
        let detecting = !matches!(rule.action, RuleAction::Allow);
        match script.outcome(ctx) {
            Outcome::Verdict(matched) => DryRunOutcome {
                matched,
                outcome: if matched {
                    DryRunKind::Match
                } else {
                    DryRunKind::NoMatch
                },
                detail: None,
            },
            Outcome::NotBoolean(type_name) => DryRunOutcome {
                matched: false,
                outcome: DryRunKind::ScriptNotBoolean,
                detail: Some(format!(
                    "the script returned a value of type {type_name}; a script must return a boolean"
                )),
            },
            Outcome::MissingName(_, reason) => DryRunOutcome {
                matched: false,
                outcome: DryRunKind::ScriptMissingName,
                detail: Some(reason.to_string()),
            },
            Outcome::Failed(error) => DryRunOutcome {
                matched: detecting,
                outcome: if detecting {
                    DryRunKind::ScriptFailedClosed
                } else {
                    DryRunKind::ScriptFailed
                },
                detail: Some(log_excerpt(&error.to_string(), DRY_RUN_DETAIL_BYTES)),
            },
        }
    }

    // ── Private helpers ───────────────────────────────────────────────────────

    fn eval_list(readings: &RequestReadings<'_>, rules: &[CustomRule]) -> Option<CustomRuleMatch> {
        for rule in rules {
            if !rule.enabled {
                continue;
            }
            // An Allow match skips CRS: it is never granted on a path the
            // origin may resolve differently, whatever the rule says.
            if matches!(rule.action, RuleAction::Allow) && readings.exempt_path().is_none() {
                continue;
            }

            let verdict = rule.script.as_ref().map_or_else(
                || Verdict::from_match(Self::eval_conditions(readings, rule)),
                |script| Self::eval_script(readings.ctx, rule, script),
            );
            let detail = match verdict {
                Verdict::NoMatch => continue,
                Verdict::Match => format!("Custom rule '{}' matched", rule.name),
                Verdict::FailedClosed => {
                    format!(
                        "Custom rule '{}' matched: its script failed, so the rule fails closed",
                        rule.name
                    )
                }
            };
            return Some(CustomRuleMatch {
                result: DetectionResult {
                    rule_id: Some(rule.id.clone()),
                    rule_name: rule.name.clone(),
                    phase: Phase::CustomRule,
                    detail,
                },
                action: rule.action.clone(),
                action_status: rule.action_status,
                action_msg: rule.action_msg.clone(),
            });
        }
        None
    }

    /// Evaluate `rule`'s script and settle its outcome ([`Self::settle`]).
    fn eval_script(ctx: &RequestCtx, rule: &CustomRule, script: &RuleScript) -> Verdict {
        Self::settle(rule, script, &script.outcome(ctx))
    }

    /// The verdict for one outcome of `rule`'s script. Every outcome other
    /// than a boolean or `()` is counted and warned about at most once a
    /// minute per rule. A non-boolean result or a missing name does not match;
    /// any other failure makes a Block, Challenge or Log rule match, and an
    /// Allow rule not.
    fn settle(rule: &CustomRule, script: &RuleScript, outcome: &Outcome) -> Verdict {
        let detecting = !matches!(rule.action, RuleAction::Allow);
        // The error, or the type name of a result that is not a boolean.
        let (class, verdict, message, cause) = match outcome {
            Outcome::Verdict(matched) => return Verdict::from_match(*matched),
            Outcome::NotBoolean(type_name) => (
                "result_type",
                Verdict::NoMatch,
                "Custom rule script failed; the rule does not match: the result is not a boolean",
                Err(*type_name),
            ),
            Outcome::MissingName(error, _) => (
                "missing_name",
                Verdict::NoMatch,
                "Custom rule script failed; the rule does not match, as in v0.3.1",
                Ok(error),
            ),
            Outcome::Failed(error) if detecting => (
                "failure",
                Verdict::FailedClosed,
                "Custom rule script failed; the rule matches (fail closed)",
                Ok(error),
            ),
            Outcome::Failed(error) => (
                "failure",
                Verdict::NoMatch,
                "Custom rule script failed; the Allow rule does not match",
                Ok(error),
            ),
        };
        metrics::record_budget_event(BudgetEvent::CustomRuleScriptFailure);
        if let Some(suppressed) = script.failures.record(monotonic_ms()) {
            // The error may quote request data: log an escaped, bounded
            // excerpt and the full length.
            let error = cause.map_or_else(
                |type_name| format!("the result is of type {type_name}"),
                ToString::to_string,
            );
            warn!(
                rule_id = %rule.id,
                rule_name = ?rule.name,
                action = ?rule.action,
                class,
                suppressed,
                error = %log_excerpt(&error, ERROR_EXCERPT_BYTES),
                error_bytes = error.len(),
                "{message}"
            );
        }
        verdict
    }

    fn eval_conditions(readings: &RequestReadings<'_>, rule: &CustomRule) -> bool {
        if rule.conditions.is_empty() {
            return false;
        }
        let eval_at = |i: usize, c: &Condition| {
            let compiled = rule.regex_cache.get(i).and_then(Option::as_ref);
            Self::eval_one(readings, &rule.action, c, compiled)
        };
        match rule.condition_op {
            ConditionOp::And => rule.conditions.iter().enumerate().all(|(i, c)| eval_at(i, c)),
            ConditionOp::Or => rule.conditions.iter().enumerate().any(|(i, c)| eval_at(i, c)),
        }
    }

    fn eval_one(
        readings: &RequestReadings<'_>,
        action: &RuleAction,
        cond: &Condition,
        compiled_regex: Option<&Arc<Regex>>,
    ) -> bool {
        if let (Operator::CidrMatch, ConditionValue::Str(cidr)) = (&cond.operator, &cond.value) {
            // Tests the client address whatever the field says.
            return cidr
                .parse::<ipnet::IpNet>()
                .is_ok_and(|net| net.contains(&readings.ctx.client_ip));
        }
        let quantifier = Quantifier::for_condition(action, &cond.operator);
        // An Allow rule's path prefix ends at a segment boundary, as a URL
        // allow-list `Prefix` does: `/api/public` must not exempt
        // `/api/public-admin`. Detecting rules keep the plain prefix.
        let segment_prefix = matches!(action, RuleAction::Allow) && matches!(cond.field, ConditionField::Path);
        readings.holds(&cond.field, quantifier, |value| {
            operator_holds(cond, compiled_regex, value) && (!segment_prefix || prefix_at_segment(cond, value))
        })
    }
}

/// For a `starts_with` / `starts_with_ci` condition already holding on `path`,
/// whether the value ends at a path-segment boundary there; `true` for any
/// other operator.
fn prefix_at_segment(cond: &Condition, path: &str) -> bool {
    match (&cond.operator, &cond.value) {
        (Operator::StartsWith | Operator::StartsWithCi, ConditionValue::Str(v)) => {
            prefix_ends_at_segment(path.as_bytes(), v.as_bytes())
        }
        _ => true,
    }
}

/// Whether `cond`'s operator holds for one reading `s` of its field.
fn operator_holds(cond: &Condition, compiled_regex: Option<&Arc<Regex>>, s: &str) -> bool {
    match (&cond.operator, &cond.value) {
        (Operator::Eq, ConditionValue::Str(v)) => s.eq_ignore_ascii_case(v),
        (Operator::Ne, ConditionValue::Str(v)) => !s.eq_ignore_ascii_case(v),
        (Operator::Contains, ConditionValue::Str(v)) => s.contains(v.as_str()),
        (Operator::NotContains, ConditionValue::Str(v)) => !s.contains(v.as_str()),
        (Operator::StartsWith, ConditionValue::Str(v)) => s.starts_with(v.as_str()),
        (Operator::EndsWith, ConditionValue::Str(v)) => s.ends_with(v.as_str()),
        (Operator::ContainsCi, ConditionValue::Str(v)) => contains_ignore_ascii_case(s, v),
        (Operator::NotContainsCi, ConditionValue::Str(v)) => !contains_ignore_ascii_case(s, v),
        (Operator::StartsWithCi, ConditionValue::Str(v)) => starts_with_ignore_ascii_case(s, v),
        (Operator::EndsWithCi, ConditionValue::Str(v)) => ends_with_ignore_ascii_case(s, v),
        // M-8: use the precompiled regex; when absent (rule not built via
        // `from_db_rule`) the condition simply does not match.
        (Operator::Regex, ConditionValue::Str(_)) => compiled_regex.is_some_and(|r| r.is_match(s)),
        (Operator::InList, ConditionValue::List(l)) => l.iter().any(|v| v == s),
        (Operator::NotInList, ConditionValue::List(l)) => !l.iter().any(|v| v == s),
        (Operator::InListCi, ConditionValue::List(l)) => l.iter().any(|v| v.eq_ignore_ascii_case(s)),
        (Operator::NotInListCi, ConditionValue::List(l)) => !l.iter().any(|v| v.eq_ignore_ascii_case(s)),
        (Operator::Gt, ConditionValue::Number(n)) => s.parse::<i64>().is_ok_and(|v| v > *n),
        (Operator::Lt, ConditionValue::Number(n)) => s.parse::<i64>().is_ok_and(|v| v < *n),
        (Operator::Gte, ConditionValue::Number(n)) => s.parse::<i64>().is_ok_and(|v| v >= *n),
        (Operator::Lte, ConditionValue::Number(n)) => s.parse::<i64>().is_ok_and(|v| v <= *n),
        _ => false,
    }
}

impl Default for CustomRulesEngine {
    fn default() -> Self {
        Self::new()
    }
}

/// Result of evaluating a candidate custom rule alongside the live site's
/// existing rules without mutating runtime state.
#[derive(Debug, Clone, Serialize)]
pub struct InContextDryRun {
    pub candidate_matched: bool,
    pub effective_rule_id: Option<String>,
    pub effective_rule_name: Option<String>,
    pub effective_action: Option<String>,
    pub shadowed_by_existing: bool,
}

/// Convert structured rule conditions into an equivalent Rhai expression so
/// operators can graduate a condition-based rule into a script without
/// rewriting it by hand.
#[must_use]
pub fn conditions_to_rhai(condition_op: &ConditionOp, conditions: &[Condition]) -> String {
    if conditions.is_empty() {
        return "false".to_owned();
    }
    let joiner = match condition_op {
        ConditionOp::And => " && ",
        ConditionOp::Or => " || ",
    };
    let parts: Vec<String> = conditions
        .iter()
        .map(|cond| {
            let lhs = match &cond.field {
                ConditionField::Ip => "client_ip".to_owned(),
                ConditionField::Method => "method".to_owned(),
                ConditionField::Host => "host".to_owned(),
                ConditionField::Path => "path".to_owned(),
                ConditionField::Query => "query".to_owned(),
                ConditionField::UserAgent => "header(\"user-agent\")".to_owned(),
                ConditionField::ContentType => "header(\"content-type\")".to_owned(),
                ConditionField::Body => "body".to_owned(),
                ConditionField::Header(name) => {
                    format!(
                        "header({})",
                        serde_json::to_string(&name.to_ascii_lowercase()).unwrap_or_default()
                    )
                }
                ConditionField::Cookie => "header(\"cookie\")".to_owned(),
                ConditionField::GeoCountry => "geo_country".to_owned(),
                ConditionField::GeoIso => "geo_iso".to_owned(),
                ConditionField::GeoProvince => "geo_province".to_owned(),
                ConditionField::GeoCity => "geo_city".to_owned(),
                ConditionField::GeoIsp => "geo_isp".to_owned(),
                ConditionField::ContentLength => "content_length".to_owned(),
            };
            let quote = |s: &str| serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned());
            match (&cond.operator, &cond.value) {
                (Operator::Eq, ConditionValue::Str(v)) => {
                    format!("{lhs}.to_lower() == {}.to_lower()", quote(v))
                }
                (Operator::Ne, ConditionValue::Str(v)) => {
                    format!("{lhs}.to_lower() != {}.to_lower()", quote(v))
                }
                (Operator::Contains, ConditionValue::Str(v)) => format!("{lhs}.contains({})", quote(v)),
                (Operator::NotContains, ConditionValue::Str(v)) => format!("!{lhs}.contains({})", quote(v)),
                (Operator::StartsWith, ConditionValue::Str(v)) => format!("{lhs}.starts_with({})", quote(v)),
                (Operator::EndsWith, ConditionValue::Str(v)) => format!("{lhs}.ends_with({})", quote(v)),
                (Operator::ContainsCi, ConditionValue::Str(v)) => {
                    format!("{lhs}.to_lower().contains({}.to_lower())", quote(v))
                }
                (Operator::NotContainsCi, ConditionValue::Str(v)) => {
                    format!("!{lhs}.to_lower().contains({}.to_lower())", quote(v))
                }
                (Operator::StartsWithCi, ConditionValue::Str(v)) => {
                    format!("{lhs}.to_lower().starts_with({}.to_lower())", quote(v))
                }
                (Operator::EndsWithCi, ConditionValue::Str(v)) => {
                    format!("{lhs}.to_lower().ends_with({}.to_lower())", quote(v))
                }
                (Operator::Regex, ConditionValue::Str(v)) => format!("regex_match({}, {lhs})", quote(v)),
                (Operator::CidrMatch, ConditionValue::Str(v)) => format!("cidr_match(client_ip, {})", quote(v)),
                (Operator::InList, ConditionValue::List(l)) => {
                    let items = serde_json::to_string(l).unwrap_or_else(|_| "[]".to_owned());
                    format!("{items}.contains({lhs})")
                }
                (Operator::NotInList, ConditionValue::List(l)) => {
                    let items = serde_json::to_string(l).unwrap_or_else(|_| "[]".to_owned());
                    format!("!{items}.contains({lhs})")
                }
                (Operator::InListCi, ConditionValue::List(l)) => {
                    let lower: Vec<String> = l.iter().map(|s| s.to_ascii_lowercase()).collect();
                    let items = serde_json::to_string(&lower).unwrap_or_else(|_| "[]".to_owned());
                    format!("{items}.contains({lhs}.to_lower())")
                }
                (Operator::NotInListCi, ConditionValue::List(l)) => {
                    let lower: Vec<String> = l.iter().map(|s| s.to_ascii_lowercase()).collect();
                    let items = serde_json::to_string(&lower).unwrap_or_else(|_| "[]".to_owned());
                    format!("!{items}.contains({lhs}.to_lower())")
                }
                (Operator::Gt, ConditionValue::Number(n)) => format!("parse_int({lhs}) > {n}"),
                (Operator::Lt, ConditionValue::Number(n)) => format!("parse_int({lhs}) < {n}"),
                (Operator::Gte, ConditionValue::Number(n)) => format!("parse_int({lhs}) >= {n}"),
                (Operator::Lte, ConditionValue::Number(n)) => format!("parse_int({lhs}) <= {n}"),
                _ => "false".to_owned(),
            }
        })
        .collect();
    parts.join(joiner)
}

// ── Validation and loading ────────────────────────────────────────────────────

/// Why a custom rule definition was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CustomRuleError {
    /// `conditions` is neither `null` nor a list of conditions.
    Conditions(String),
    /// Condition `index` gives its operator a value it can never match
    /// (string operators take a string, `in_list` variants a list,
    /// `gt` / `lt` / `gte` / `lte` a number).
    OperatorValue { index: usize },
    /// Condition `index` is a regex that does not compile.
    Regex { index: usize, message: String },
    /// Condition `index` is a `cidr_match` whose value is not a CIDR.
    Cidr { index: usize },
    /// Condition `index` reads a header without a name.
    HeaderName { index: usize },
    /// Condition `index` has an empty (or whitespace-only) value for an
    /// operator other than `eq` / `ne`: `starts_with ""`, `contains ""` and
    /// `regex ""` match every request, `not_in_list []` too.
    BlankValue { index: usize },
    /// The rule's name is empty or whitespace only.
    Name,
    /// The script is longer than [`MAX_SCRIPT_BYTES`].
    ScriptTooLong { len: usize },
    /// A stored script is longer than [`MAX_STORED_SCRIPT_BYTES`].
    StoredScriptTooLong { len: usize },
    /// The script is not a valid Rhai expression.
    Script(String),
    /// The script names `sleep`, which does nothing in the sandbox.
    ScriptSleeps,
    /// The script calls a function by a name no function has, so it fails
    /// on every request that reaches the call.
    ScriptFunction(String),
    /// The script calls a function with a number of arguments (a method's
    /// receiver counted) that no function of that name takes.
    ScriptArity { name: String, arguments: usize },
    /// The script reads a property that no type has, from a value of type
    /// `of`.
    ScriptProperty { name: String, of: String },
    /// On a plain `GET /` request the script's result is of this type,
    /// neither a boolean nor `()`.
    ScriptResult(&'static str),
    /// The script uses a variable inside a closure while that variable is
    /// in use, so it fails on every request that reaches it.
    ScriptDataRace,
    /// A Block, Challenge or Log script fails on a plain `GET /` request, so
    /// the rule would match every request like it. `excerpt` is the error,
    /// escaped and bounded.
    ScriptFailsOnPlainRequest { excerpt: String },
    /// The script did not finish its validation run within
    /// [`DRY_RUN_MAX_STEPS`] steps and [`DRY_RUN_MAX_TIME`].
    ScriptBudget,
    /// The scripting library panicked while compiling the script or during
    /// its validation run.
    ScriptPanicked,
    /// Neither a condition nor a script: the rule could never match.
    Empty,
    /// `action_status` is outside 100-599.
    ActionStatus(i32),
}

impl fmt::Display for CustomRuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conditions(e) => write!(f, "conditions must be a list of conditions: {e}"),
            Self::OperatorValue { index } => write!(
                f,
                "condition {index}: the value does not fit the operator (string operators take a \
                 string, in_list operators a list, gt/lt/gte/lte a number)"
            ),
            Self::Regex { index, message } => write!(f, "condition {index}: invalid regex: {message}"),
            Self::Cidr { index } => write!(
                f,
                "condition {index}: cidr_match needs a CIDR such as 10.0.0.0/8 or 192.0.2.1/32"
            ),
            Self::HeaderName { index } => write!(f, "condition {index}: the header name is empty"),
            Self::BlankValue { index } => write!(
                f,
                "condition {index}: the value is empty; with an empty value this operator matches every \
                 request (or none), on every site the rule covers. Enter a value or remove the condition \
                 (only eq and ne take an empty value)"
            ),
            Self::Name => write!(f, "the rule needs a name"),
            Self::ScriptTooLong { len } => {
                write!(f, "script is {len} bytes; the limit is {MAX_SCRIPT_BYTES}")
            }
            Self::StoredScriptTooLong { len } => write!(
                f,
                "stored script is {len} bytes; the limit for a stored script is {MAX_STORED_SCRIPT_BYTES}"
            ),
            Self::Script(e) => write!(f, "script is not a valid expression: {e}"),
            Self::ScriptSleeps => write!(f, "script calls sleep, which custom-rule scripts cannot use"),
            Self::ScriptDataRace => write!(
                f,
                "script uses a variable inside a closure while that variable is in use (a data race), so \
                 the script would fail on every request that reaches it"
            ),
            Self::ScriptFailsOnPlainRequest { excerpt } => write!(
                f,
                "script fails on a plain GET / request (`{excerpt}`); a failing script makes a Block, \
                 Challenge or Log rule match, so this rule would block requests like it. Guard the \
                 failing call, for example `query != \"\" && query.parse_int() > 5`."
            ),
            Self::ScriptBudget => write!(
                f,
                "script did not finish within the validation budget on a plain GET / request, and \
                 would take at least as long on every request"
            ),
            Self::ScriptPanicked => write!(
                f,
                "the scripting library stopped with an internal error on this script; rewrite it"
            ),
            Self::ScriptFunction(name) => write!(
                f,
                "script calls `{name}`, but no function has that name, so the script would fail on every \
                 request that reaches the call"
            ),
            Self::ScriptArity { name, arguments } => write!(
                f,
                "script calls `{name}` with {arguments} argument{} (a method's receiver counts as \
                 one), but no function of that name takes that many, so the script would fail on \
                 every request that reaches the call",
                if *arguments == 1 { "" } else { "s" }
            ),
            Self::ScriptProperty { name, of } => write!(
                f,
                "script reads the property `{name}` of a {of} value, but no type has that property, \
                 so the script would fail on every request that reaches it"
            ),
            Self::ScriptResult(type_name) => write!(
                f,
                "script result on a plain GET / request is of type {type_name}; a script must return a \
                 boolean (or `()`, which counts as false)"
            ),
            Self::Empty => write!(f, "a rule needs at least one condition or a script"),
            Self::ActionStatus(s) => write!(f, "action_status {s} is outside 100-599"),
        }
    }
}

impl std::error::Error for CustomRuleError {}

/// `conditions` as stored: `null` is an empty list (a script-only rule).
fn parse_conditions(value: &serde_json::Value) -> Result<Vec<Condition>, CustomRuleError> {
    if value.is_null() {
        return Ok(Vec::new());
    }
    Vec::<Condition>::deserialize(value).map_err(|e| CustomRuleError::Conditions(e.to_string()))
}

/// Precompile every regex condition (M-8): one slot per condition.
fn compile_regexes(conditions: &[Condition]) -> Result<Vec<Option<Arc<Regex>>>, CustomRuleError> {
    conditions
        .iter()
        .enumerate()
        .map(|(index, cond)| match (&cond.operator, &cond.value) {
            (Operator::Regex, ConditionValue::Str(pattern)) => Regex::new(pattern)
                .map(|re| Some(Arc::new(re)))
                .map_err(|e| CustomRuleError::Regex {
                    index,
                    message: e.to_string(),
                }),
            _ => Ok(None),
        })
        .collect()
}

/// A stored script that is not blank. An empty script field (the admin UI's
/// default) means "no script".
fn non_blank(script: Option<&str>) -> Option<&str> {
    script.filter(|s| !s.trim().is_empty())
}

/// Whether a script names `sleep` in its code: a call (`sleep(1)`), a method
/// call (`(1).sleep()`), or the literal name handed to `Fn` (`Fn("sleep")`).
/// Text in strings and comments is data, so `query.contains("sleep(")` does
/// not count. A name built at run time (`Fn("sl" + "eep")`) cannot be seen
/// here; the sandbox's `sleep` overloads make that call fail when it runs.
fn names_sleep(source: &str) -> bool {
    ScriptScan {
        src: source.as_bytes(),
        at: 0,
    }
    .code(false)
}

/// Tells Rhai code from string literals and comments, following the Rhai
/// tokenizer: `\` escapes in `"..."` and `'...'`; a doubled delimiter stands
/// for itself in every quoted form; raw strings `#"..."#` with any number of
/// `#`; back-tick strings, whose `${...}` interpolations are code; `//` and
/// nested `/* */` comments. Only ASCII bytes delimit anything, so scanning the
/// UTF-8 bytes is exact.
struct ScriptScan<'a> {
    src: &'a [u8],
    at: usize,
}

/// Progress through a `Fn ( "name"` sequence.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FnCall {
    None,
    AfterFn,
    AfterParen,
}

impl<'a> ScriptScan<'a> {
    fn byte(&self, ahead: usize) -> Option<u8> {
        self.src.get(self.at.saturating_add(ahead)).copied()
    }

    const fn skip(&mut self, n: usize) {
        self.at = self.at.saturating_add(n);
    }

    /// Scan code to the end of the source or, inside an interpolation, past
    /// its closing `}`; `true` as soon as the code names `sleep`.
    fn code(&mut self, interpolation: bool) -> bool {
        let mut depth = 0usize;
        let mut fn_call = FnCall::None;
        while let Some(b) = self.byte(0) {
            match b {
                b'/' if self.byte(1) == Some(b'/') => self.line_comment(),
                b'/' if self.byte(1) == Some(b'*') => self.block_comment(),
                b' ' | b'\t' | b'\r' | b'\n' => self.skip(1),
                b'"' | b'\'' => {
                    self.skip(1);
                    let text = self.quoted(b);
                    if fn_call == FnCall::AfterParen && text == b"sleep" {
                        return true;
                    }
                    fn_call = FnCall::None;
                }
                b'`' => {
                    self.skip(1);
                    if self.back_tick() {
                        return true;
                    }
                    fn_call = FnCall::None;
                }
                b'#' => {
                    match self.raw_string() {
                        Some(text) if fn_call == FnCall::AfterParen && text == b"sleep" => return true,
                        Some(_) => {}
                        None => self.skip(1),
                    }
                    fn_call = FnCall::None;
                }
                b'(' => {
                    self.skip(1);
                    fn_call = if fn_call == FnCall::AfterFn {
                        FnCall::AfterParen
                    } else {
                        FnCall::None
                    };
                }
                b'{' => {
                    self.skip(1);
                    depth = depth.saturating_add(1);
                    fn_call = FnCall::None;
                }
                b'}' => {
                    self.skip(1);
                    if depth == 0 && interpolation {
                        return false;
                    }
                    depth = depth.saturating_sub(1);
                    fn_call = FnCall::None;
                }
                b'_' | b'a'..=b'z' | b'A'..=b'Z' => {
                    let word = self.word();
                    if word == b"sleep" {
                        return true;
                    }
                    fn_call = if word == b"Fn" { FnCall::AfterFn } else { FnCall::None };
                }
                b'0'..=b'9' => {
                    self.word();
                    fn_call = FnCall::None;
                }
                _ => {
                    self.skip(1);
                    fn_call = FnCall::None;
                }
            }
        }
        false
    }

    /// An identifier or number: the run of ASCII letters, digits and `_`.
    fn word(&mut self) -> &'a [u8] {
        let src = self.src;
        let start = self.at;
        while self.byte(0).is_some_and(|b| b == b'_' || b.is_ascii_alphanumeric()) {
            self.skip(1);
        }
        src.get(start..self.at).unwrap_or_default()
    }

    fn line_comment(&mut self) {
        while self.byte(0).is_some_and(|b| b != b'\n') {
            self.skip(1);
        }
    }

    fn block_comment(&mut self) {
        let mut depth = 0usize;
        while let Some(b) = self.byte(0) {
            match (b, self.byte(1)) {
                (b'/', Some(b'*')) => {
                    self.skip(2);
                    depth = depth.saturating_add(1);
                }
                (b'*', Some(b'/')) => {
                    self.skip(2);
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return;
                    }
                }
                _ => self.skip(1),
            }
        }
    }

    /// Skip a `"..."` or `'...'` literal whose opening `delim` is consumed;
    /// its text as written (escapes not decoded).
    fn quoted(&mut self, delim: u8) -> &'a [u8] {
        let src = self.src;
        let start = self.at;
        while let Some(b) = self.byte(0) {
            // An escape, or a doubled delimiter standing for itself.
            if b == b'\\' || (b == delim && self.byte(1) == Some(delim)) {
                self.skip(2);
            } else if b == delim {
                let text = src.get(start..self.at).unwrap_or_default();
                self.skip(1);
                return text;
            } else {
                self.skip(1);
            }
        }
        src.get(start..).unwrap_or_default()
    }

    /// Skip a back-tick string whose opening back-tick is consumed, scanning
    /// its interpolations as code; `true` when one names `sleep`.
    fn back_tick(&mut self) -> bool {
        while let Some(b) = self.byte(0) {
            match (b, self.byte(1)) {
                // `\${` is a literal `${`, and `` `` `` a literal back-tick.
                (b'\\', Some(b'$')) | (b'`', Some(b'`')) => self.skip(2),
                (b'$', Some(b'{')) => {
                    self.skip(2);
                    if self.code(true) {
                        return true;
                    }
                }
                (b'`', _) => {
                    self.skip(1);
                    return false;
                }
                _ => self.skip(1),
            }
        }
        false
    }

    /// At a `#` that opens a raw string (`#"..."#`, any number of `#`), skip
    /// it and return its text; at any other `#`, `None` and no progress.
    fn raw_string(&mut self) -> Option<&'a [u8]> {
        let rest = self.src.get(self.at..)?;
        let hashes = rest.iter().take_while(|&&b| b == b'#').count();
        if rest.get(hashes) != Some(&b'"') {
            return None;
        }
        let body_start = hashes.saturating_add(1);
        let body = rest.get(body_start..)?;
        let close = body
            .windows(body_start)
            .position(|w| w.first() == Some(&b'"') && w.iter().skip(1).all(|&b| b == b'#'));
        let Some(end) = close else {
            self.at = self.src.len();
            return Some(body);
        };
        self.skip(body_start.saturating_add(end).saturating_add(body_start));
        body.get(..end)
    }
}

/// Whether `cond` has no value where its operator needs one: a string that is
/// empty or whitespace only for any string operator but `eq` / `ne` (which
/// can mean "equal to, or not equal to, the empty string"), or a list with no
/// non-blank entry. The admin UI's editor refuses the same rows.
fn has_blank_value(cond: &Condition) -> bool {
    match (&cond.operator, &cond.value) {
        (Operator::Eq | Operator::Ne, _) | (_, ConditionValue::Number(_)) => false,
        (_, ConditionValue::Str(value)) => value.trim().is_empty(),
        (_, ConditionValue::List(values)) => values.iter().all(|v| v.trim().is_empty()),
    }
}

/// Check that condition `index` can match as written.
fn check_condition(index: usize, cond: &Condition) -> Result<(), CustomRuleError> {
    let fits = matches!(
        (&cond.operator, &cond.value),
        (
            Operator::Eq
                | Operator::Ne
                | Operator::Contains
                | Operator::NotContains
                | Operator::StartsWith
                | Operator::EndsWith
                | Operator::ContainsCi
                | Operator::NotContainsCi
                | Operator::StartsWithCi
                | Operator::EndsWithCi
                | Operator::Regex
                | Operator::CidrMatch,
            ConditionValue::Str(_),
        ) | (
            Operator::InList | Operator::NotInList | Operator::InListCi | Operator::NotInListCi,
            ConditionValue::List(_),
        ) | (
            Operator::Gt | Operator::Lt | Operator::Gte | Operator::Lte,
            ConditionValue::Number(_)
        )
    );
    if !fits {
        return Err(CustomRuleError::OperatorValue { index });
    }
    if has_blank_value(cond) {
        return Err(CustomRuleError::BlankValue { index });
    }
    if let (Operator::CidrMatch, ConditionValue::Str(cidr)) = (&cond.operator, &cond.value)
        && cidr.parse::<ipnet::IpNet>().is_err()
    {
        return Err(CustomRuleError::Cidr { index });
    }
    if let ConditionField::Header(name) = &cond.field
        && name.trim().is_empty()
    {
        return Err(CustomRuleError::HeaderName { index });
    }
    Ok(())
}

/// Validate a custom rule definition before it is stored (MF-32).
///
/// Accepts only a rule the engine enforces as written:
///
/// * `name` is not blank;
/// * `conditions` is `null` or a list of conditions; each operator has a value
///   of the kind it compares (string operators a string, the `in_list`
///   variants a list, `gt` / `lt` / `gte` / `lte` a number); no value is
///   blank, except for `eq` / `ne` (a blank `starts_with`, `contains`,
///   `regex`, ... value matches every request); every `regex` compiles; every
///   `cidr_match` value is a CIDR; every header name is non-empty;
/// * a non-blank `script` is at most [`MAX_SCRIPT_BYTES`], compiles as a
///   sandboxed Rhai expression that reads no variable other than the request
///   fields, and does not name `sleep` (a name built at run time cannot be
///   seen here; such a call does nothing when the script runs); run once on a
///   plain `GET /` request, within [`DRY_RUN_MAX_STEPS`] steps and
///   [`DRY_RUN_MAX_TIME`], it hits no missing name (a function name no
///   function has, a number of arguments no function of that name takes, a
///   property no type has, a data race), returns a boolean or `()`, and, for
///   a rule other than Allow (the default action is Block), does not fail:
///   a failing Block, Challenge or Log script matches;
/// * there is at least one condition or a script;
/// * `action_status`, when given, is 100-599 (the gateway cannot answer with
///   another code).
///
/// The admin API's create and update handlers call it before anything is
/// stored and answer `400` with the error's text (A02). [`from_db_rule`]
/// stays lenient towards stored rows, apart from what it has always refused.
pub fn validate_custom_rule(rule: &CreateCustomRule) -> Result<(), CustomRuleError> {
    if rule.name.trim().is_empty() {
        return Err(CustomRuleError::Name);
    }
    if let Some(status) = rule.action_status
        && !(100..=599).contains(&status)
    {
        return Err(CustomRuleError::ActionStatus(status));
    }
    let conditions = parse_conditions(&rule.conditions)?;
    for (index, cond) in conditions.iter().enumerate() {
        check_condition(index, cond)?;
    }
    compile_regexes(&conditions)?;
    let script = non_blank(rule.script.as_deref());
    if let Some(source) = script {
        let compiled = RuleScript::compile(source)?;
        if names_sleep(source) {
            return Err(CustomRuleError::ScriptSleeps);
        }
        let action = rule.action.as_deref().map_or(RuleAction::Block, RuleAction::parse_str);
        compiled.dry_run(&action)?;
    }
    if conditions.is_empty() && script.is_none() {
        return Err(CustomRuleError::Empty);
    }
    Ok(())
}

/// Warn about a stored rule that the validator would now refuse but that
/// keeps loading as it did: a blank name, or a condition whose blank value
/// makes it match every request (or none). The rule is enforced as stored;
/// the warning tells the operator to fix it.
fn warn_unsafe_stored(row: &DbCustomRule, conditions: &[Condition]) {
    if row.name.trim().is_empty() {
        warn!(
            rule_id = %row.id,
            "Custom rule is stored without a name; it is loaded as stored, give it a name"
        );
    }
    if let Some(index) = conditions.iter().position(has_blank_value) {
        warn!(
            rule_id = %row.id,
            rule_name = ?row.name,
            action = ?row.action,
            condition = index,
            "Custom rule has a condition with an empty value, which matches every request (or none); \
             it is loaded as stored, edit the condition"
        );
    }
}

/// Log that the stored rule `row` was not loaded, with the reason, naming it
/// by id, name and action, so an operator can tell which rule (a Block rule,
/// say) is no longer enforced. The name is quoted and the reason escaped, so
/// stored text cannot break the line.
pub(crate) fn warn_not_loaded(row: &DbCustomRule, error: &anyhow::Error) {
    warn!(
        rule_id = %row.id,
        rule_name = ?row.name,
        action = ?row.action,
        reason = %log_excerpt(&format!("{error:#}"), LOAD_REASON_BYTES),
        "Custom rule skipped at load, so it is not enforced"
    );
}

/// Build the engine form of a stored rule.
///
/// Refuses (the caller warns and skips the rule) malformed conditions JSON, a
/// regex that does not compile, a non-blank script over
/// [`MAX_STORED_SCRIPT_BYTES`] or that does not compile, and an Allow rule
/// stored with a blank script. The script is compiled, never run. Other
/// checks of [`validate_custom_rule`] are not applied here, so a row stored
/// before that check existed keeps loading as it did: a stored script over
/// [`MAX_SCRIPT_BYTES`] loads with a warning, a blank name or a condition
/// with a blank value (which the validator now refuses) loads with a
/// warning, a script that reads a variable other than the request fields
/// loads (that read is a missing name), and an `action_status` outside
/// 100-599 becomes 403.
pub fn from_db_rule(row: &DbCustomRule) -> anyhow::Result<CustomRule> {
    // M-8: parse conditions strictly. Malformed JSON is a load-time error (the
    // caller warns and skips the rule) rather than a silent fail-open to an
    // empty, never-matching condition list.  A null value is a legitimately
    // empty condition list (e.g. a script-only rule).
    let conditions = parse_conditions(&row.conditions)
        .with_context(|| format!("custom rule {} has invalid conditions JSON", row.id))?;

    // Precompile any regex conditions once, at load time. An invalid pattern is
    // a load-time error (skip + warn) instead of a per-request silent no-match.
    let regex_cache = compile_regexes(&conditions).with_context(|| format!("custom rule {}", row.id))?;
    warn_unsafe_stored(row, &conditions);

    let action = RuleAction::parse_str(&row.action);
    let source = non_blank(row.script.as_deref());

    // A blank stored script failed to parse on every request, so the rule
    // never matched. An Allow rule stored that way stays inactive: taking
    // effect now would exempt from CRS requests that were inspected until
    // now. A detecting rule falls back to its conditions (it can only widen).
    if row.script.is_some() && source.is_none() && matches!(action, RuleAction::Allow) {
        anyhow::bail!(
            "custom rule {} is an Allow rule stored with an empty script, which never matched; \
             it stays inactive until it is saved again without the script",
            row.id
        );
    }

    // ENG-11: compile the script once, here. A script that does not compile
    // never matched before; refusing it here warns once. It is not run: a
    // reload, and a cluster worker's rebuild every few seconds, cost compile
    // time only. The 4 KiB limit is for new rules; a longer stored script
    // still loads.
    if let Some(source) = source
        && source.len() > MAX_SCRIPT_BYTES
    {
        warn!(
            rule_id = %row.id,
            script_bytes = source.len(),
            "Custom rule script is over the {MAX_SCRIPT_BYTES}-byte limit for new rules; \
             loading it as stored (a stored script may have up to {MAX_STORED_SCRIPT_BYTES} bytes)"
        );
    }
    let script = source
        .map(RuleScript::compile_stored)
        .transpose()
        .with_context(|| format!("custom rule {} has an invalid script", row.id))?;

    // The gateway cannot answer with a status outside 100-599 (ENG-08
    // cross-lane note); such a stored value blocks with 403 instead.
    let action_status = u16::try_from(row.action_status)
        .ok()
        .filter(|s| (100..=599).contains(s))
        .unwrap_or_else(|| {
            warn!(
                "custom rule {} has action_status {} outside 100-599; using 403",
                row.id, row.action_status
            );
            403
        });

    Ok(CustomRule {
        id: row.id.to_string(),
        host_code: row.host_code.clone(),
        name: row.name.clone(),
        priority: row.priority,
        enabled: row.enabled,
        condition_op: ConditionOp::parse_str(&row.condition_op),
        conditions,
        action,
        action_status,
        action_msg: row.action_msg.clone(),
        script,
        regex_cache,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use std::collections::HashMap;
    use std::sync::Arc;
    use waf_common::HostConfig;

    fn make_ctx(path: &str, method: &str, ip: &str) -> RequestCtx {
        let host_config = Arc::new(HostConfig {
            code: "test".into(),
            host: "example.com".into(),
            ..HostConfig::default()
        });
        RequestCtx {
            req_id: "test".into(),
            client_ip: ip.parse().unwrap(),
            client_port: 12345,
            method: method.into(),
            host: "example.com".into(),
            port: 80,
            path: path.into(),
            query: String::new(),
            headers: HashMap::new(),
            body_preview: Bytes::new(),
            content_length: 0,
            is_tls: false,
            host_config,
            geo: None,
        }
    }

    #[test]
    fn test_ip_cidr_match() {
        let engine = CustomRulesEngine::new();
        let rule = CustomRule {
            id: "r1".into(),
            host_code: "test".into(),
            name: "Block 10.0.0.0/8".into(),
            priority: 1,
            enabled: true,
            condition_op: ConditionOp::And,
            conditions: vec![Condition {
                field: ConditionField::Ip,
                operator: Operator::CidrMatch,
                value: ConditionValue::Str("10.0.0.0/8".into()),
            }],
            action: RuleAction::Block,
            action_status: 403,
            action_msg: None,
            script: None,
            regex_cache: Vec::new(),
        };
        engine.add_rule(rule);

        let ctx = make_ctx("/", "GET", "10.0.1.5");
        assert!(engine.check(&ctx).is_some());

        let ctx2 = make_ctx("/", "GET", "192.168.1.1");
        assert!(engine.check(&ctx2).is_none());
    }

    #[test]
    fn test_path_starts_with() {
        let engine = CustomRulesEngine::new();
        let rule = CustomRule {
            id: "r2".into(),
            host_code: "test".into(),
            name: "Block admin".into(),
            priority: 1,
            enabled: true,
            condition_op: ConditionOp::And,
            conditions: vec![Condition {
                field: ConditionField::Path,
                operator: Operator::StartsWith,
                value: ConditionValue::Str("/admin".into()),
            }],
            action: RuleAction::Block,
            action_status: 403,
            action_msg: None,
            script: None,
            regex_cache: Vec::new(),
        };
        engine.add_rule(rule);

        let ctx = make_ctx("/admin/users", "GET", "1.2.3.4");
        assert!(engine.check(&ctx).is_some());

        let ctx2 = make_ctx("/public", "GET", "1.2.3.4");
        assert!(engine.check(&ctx2).is_none());
    }

    #[test]
    fn test_path_match_uses_decoded_path() {
        // M-6: `/%61dmin` decodes to `/admin` and must match a `/admin` rule.
        let engine = CustomRulesEngine::new();
        let rule = CustomRule {
            id: "r_dec".into(),
            host_code: "test".into(),
            name: "Block admin (decoded)".into(),
            priority: 1,
            enabled: true,
            condition_op: ConditionOp::And,
            conditions: vec![Condition {
                field: ConditionField::Path,
                operator: Operator::StartsWith,
                value: ConditionValue::Str("/admin".into()),
            }],
            action: RuleAction::Block,
            action_status: 403,
            action_msg: None,
            script: None,
            regex_cache: Vec::new(),
        };
        engine.add_rule(rule);

        let ctx = make_ctx("/%61dmin/users", "GET", "1.2.3.4");
        assert!(engine.check(&ctx).is_some());
    }

    #[test]
    fn test_rhai_script() {
        let engine = CustomRulesEngine::new();
        let rule = CustomRule {
            id: "r3".into(),
            host_code: "test".into(),
            name: "Rhai block DELETE on /api".into(),
            priority: 1,
            enabled: true,
            condition_op: ConditionOp::And,
            conditions: vec![],
            action: RuleAction::Block,
            action_status: 403,
            action_msg: None,
            script: Some(
                RuleScript::compile(r#"method == "DELETE" && path.starts_with("/api")"#).expect("valid script"),
            ),
            regex_cache: Vec::new(),
        };
        engine.add_rule(rule);

        let ctx = make_ctx("/api/users/1", "DELETE", "1.2.3.4");
        assert!(engine.check(&ctx).is_some());

        let ctx2 = make_ctx("/api/users/1", "GET", "1.2.3.4");
        assert!(engine.check(&ctx2).is_none());
    }

    /// Natives called on request-field variables, the call shape the workspace
    /// pin of `rhai` guards (see the comment on it in `Cargo.toml`): method,
    /// function and property syntax, on string and integer fields. Rhai hands
    /// such a native a copy of the variable; each script also reads
    /// the variable again after the call, so a copy that is not restored, or a
    /// variable consumed by the call, fails the match. A failing script fails
    /// closed, so a match is checked by its exact detail, not by its presence.
    /// Run this under Miri before lifting the pin.
    #[test]
    fn test_rhai_string_methods_on_request_fields() {
        let engine = CustomRulesEngine::new();
        let scripts = [
            r#"user_agent.contains("sqlmap") && user_agent == "sqlmap/1.8""#,
            r#"path.ends_with(".php") && path.starts_with("/admin") && path == "/admin/login.php""#,
            r#"query.contains("id=") && query.len() == 8 && query == "id=1%27x""#,
            r#"host.starts_with("example") && host.ends_with(".com")"#,
            r#"contains(user_agent, "sqlmap") && user_agent == "sqlmap/1.8""#,
            r#"path.len == 16 && path == "/admin/login.php""#,
            "content_length.max(5) == 5 && content_length == 3",
        ];
        // The scripts that read `user_agent`.
        let reads_user_agent = [0, 4];
        for (i, script) in scripts.into_iter().enumerate() {
            engine.add_rule(CustomRule {
                id: format!("s{i}"),
                host_code: format!("h{i}"),
                name: format!("string method {i}"),
                priority: 1,
                enabled: true,
                condition_op: ConditionOp::And,
                conditions: vec![],
                action: RuleAction::Block,
                action_status: 403,
                action_msg: None,
                script: Some(RuleScript::compile(script).expect("valid script")),
                regex_cache: Vec::new(),
            });
        }
        let matched = |i: usize| Some(format!("Custom rule 'string method {i}' matched"));

        let request = |host_code: &str, user_agent: &str| {
            let mut ctx = make_ctx("/admin/login.php", "GET", "1.2.3.4");
            ctx.query = "id=1%27x".into();
            ctx.content_length = 3;
            ctx.headers.insert("user-agent".into(), user_agent.into());
            ctx.host_config = Arc::new(HostConfig {
                code: host_code.into(),
                host: "example.com".into(),
                ..HostConfig::default()
            });
            ctx
        };

        for i in 0..scripts.len() {
            let hit = verdict(&engine, &request(&format!("h{i}"), "sqlmap/1.8"));
            assert_eq!(hit, matched(i), "script {i} must match");
        }

        // The user-agent rules do not fire for another client, and the others,
        // which never read `user_agent`, still do.
        for i in 0..scripts.len() {
            let hit = verdict(&engine, &request(&format!("h{i}"), "Mozilla/5.0"));
            let expected = if reads_user_agent.contains(&i) {
                None
            } else {
                matched(i)
            };
            assert_eq!(hit, expected, "script {i} with another client");
        }
    }

    #[test]
    fn test_match_carries_action_and_status() {
        // M-7: the match must surface the rule's action + status for dispatch.
        let engine = CustomRulesEngine::new();
        engine.add_rule(CustomRule {
            id: "r_allow".into(),
            host_code: "test".into(),
            name: "Allow exception".into(),
            priority: 1,
            enabled: true,
            condition_op: ConditionOp::And,
            conditions: vec![Condition {
                field: ConditionField::Path,
                operator: Operator::StartsWith,
                value: ConditionValue::Str("/public".into()),
            }],
            action: RuleAction::Allow,
            action_status: 200,
            action_msg: None,
            script: None,
            regex_cache: Vec::new(),
        });

        let m = engine.check(&make_ctx("/public/x", "GET", "1.2.3.4")).expect("match");
        assert!(matches!(m.action, RuleAction::Allow));
        assert_eq!(m.action_status, 200);
    }

    fn db_rule(conditions: serde_json::Value) -> DbCustomRule {
        DbCustomRule {
            id: uuid::Uuid::nil(),
            host_code: "test".into(),
            name: "r".into(),
            description: None,
            priority: 1,
            enabled: true,
            condition_op: "and".into(),
            conditions,
            action: "block".into(),
            action_status: 403,
            action_msg: None,
            script: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            version: 1,
            sort_order: 0,
        }
    }

    #[test]
    fn from_db_rule_precompiles_regex_and_matches() {
        // M-8: a valid regex condition compiles at load and matches at runtime.
        let row = db_rule(serde_json::json!([
            {"field": "path", "operator": "regex", "value": "^/adm[a-z]+$"}
        ]));
        let rule = from_db_rule(&row).expect("valid rule");
        assert_eq!(rule.regex_cache.len(), 1);
        assert!(rule.regex_cache.first().is_some_and(Option::is_some));

        let engine = CustomRulesEngine::new();
        engine.add_rule(rule);
        assert!(engine.check(&make_ctx("/admin", "GET", "1.2.3.4")).is_some());
        assert!(engine.check(&make_ctx("/other", "GET", "1.2.3.4")).is_none());
    }

    #[test]
    fn from_db_rule_rejects_invalid_regex() {
        // M-8: an invalid regex is a load-time error (rule skipped + warned),
        // not a silent fail-open.
        let row = db_rule(serde_json::json!([
            {"field": "path", "operator": "regex", "value": "([unclosed"}
        ]));
        assert!(from_db_rule(&row).is_err());
    }

    /// A02: an updated rule replaces the version the engine held, even when
    /// the update moved it to another host bucket, and the status follows.
    #[test]
    fn upsert_replaces_the_held_version() {
        let engine = CustomRulesEngine::new();
        let mut v1 = db_rule(serde_json::json!([{"field": "path", "operator": "eq", "value": "/old"}]));
        v1.host_code = "*".into();
        engine.upsert_rule(CustomRulesEngine::prepare(&v1).expect("v1"), 1);
        assert!(engine.check(&make_ctx("/old", "GET", "1.2.3.4")).is_some());

        let mut v2 = db_rule(serde_json::json!([{"field": "path", "operator": "eq", "value": "/new"}]));
        v2.version = 2;
        engine.upsert_rule(CustomRulesEngine::prepare(&v2).expect("v2"), 2);
        assert!(
            engine.check(&make_ctx("/old", "GET", "1.2.3.4")).is_none(),
            "v1 is gone"
        );
        assert!(engine.check(&make_ctx("/new", "GET", "1.2.3.4")).is_some());
        assert_eq!(engine.len(), 1);
        let status = engine.status(&v2.id.to_string());
        assert_eq!(status.map(|s| (s.version, s.applied)), Some((2, true)));

        engine.remove_rule("test", &v2.id.to_string());
        assert!(engine.status(&v2.id.to_string()).is_none());
    }

    #[test]
    fn renaming_equal_priority_rule_preserves_first_match_order() {
        let engine = CustomRulesEngine::new();
        let mut r1 = db_rule(serde_json::json!([{"field": "path", "operator": "starts_with", "value": "/api"}]));
        r1.id = uuid::Uuid::from_u128(1);
        r1.name = "alpha-allow".into();
        r1.priority = 10;
        r1.sort_order = 1;
        r1.action = "allow".into();

        let mut r2 = db_rule(serde_json::json!([{"field": "path", "operator": "starts_with", "value": "/api"}]));
        r2.id = uuid::Uuid::from_u128(2);
        r2.name = "beta-block".into();
        r2.priority = 10;
        r2.sort_order = 2;
        r2.action = "block".into();

        assert_eq!(engine.load_rows([&r1, &r2]), 0);
        let before = engine.check(&make_ctx("/api/v1", "GET", "1.2.3.4")).expect("match");
        assert_eq!(before.result.rule_id.as_deref(), Some(r1.id.to_string().as_str()));

        // Rename r1 so its name sorts alphabetically AFTER r2 — sort_order must
        // keep r1 first instead of silently flipping allow->block!
        r1.name = "zzz-allow".into();
        r1.version = 2;
        engine.upsert_rule_with_order(
            CustomRulesEngine::prepare(&r1).expect("r1 v2"),
            r1.version,
            r1.sort_order,
        );

        let after = engine.check(&make_ctx("/api/v1", "GET", "1.2.3.4")).expect("match");
        assert_eq!(after.result.rule_id.as_deref(), Some(r1.id.to_string().as_str()));
        assert!(matches!(after.action, RuleAction::Allow));

        // Stale version update must be ignored.
        r1.action = "block".into();
        r1.version = 1;
        engine.upsert_rule_with_order(
            CustomRulesEngine::prepare(&r1).expect("stale"),
            r1.version,
            r1.sort_order,
        );
        let after_stale = engine.check(&make_ctx("/api/v1", "GET", "1.2.3.4")).expect("match");
        assert!(matches!(after_stale.action, RuleAction::Allow));
    }

    /// A02: a stored rule that no longer converts is recorded as not applied
    /// with the reason, the others load, and a reload empties host buckets
    /// whose rules are gone.
    #[test]
    fn load_rows_reports_rows_it_cannot_hold() {
        let engine = CustomRulesEngine::new();
        let mut gone = db_rule(serde_json::json!([{"field": "path", "operator": "eq", "value": "/gone"}]));
        gone.id = uuid::Uuid::new_v4();
        gone.host_code = "other".into();
        assert_eq!(engine.load_rows([&gone]), 0);

        let good = db_rule(serde_json::json!([{"field": "path", "operator": "eq", "value": "/a"}]));
        let mut bad = db_rule(serde_json::json!([{"field": "path", "operator": "regex", "value": "("}]));
        bad.id = uuid::Uuid::new_v4();
        bad.version = 4;
        assert_eq!(engine.load_rows([&good, &bad]), 1);

        assert!(engine.check(&make_ctx("/a", "GET", "1.2.3.4")).is_some());
        assert_eq!(engine.len(), 1, "the rule of a host with no stored rules is dropped");
        assert!(engine.status(&gone.id.to_string()).is_none());
        let status = engine.status(&bad.id.to_string());
        assert!(
            status.as_ref().is_some_and(|s| !s.applied
                && s.version == 4
                && s.reason.as_deref().is_some_and(|r| r.contains("regex"))),
            "{status:?}"
        );
    }

    #[test]
    fn from_db_rule_rejects_malformed_conditions() {
        // M-8: malformed conditions JSON must error rather than default to an
        // empty (never-matching) list.
        let row = db_rule(serde_json::json!({"not": "an array"}));
        assert!(from_db_rule(&row).is_err());
    }

    // ── Audit regressions (ENG-08 / MF-38, ENG-11 / MF-32) ───────────────────

    fn ctx_with(path: &str, query: &str) -> RequestCtx {
        let mut ctx = make_ctx(path, "GET", "198.51.100.7");
        ctx.query = query.to_string();
        ctx
    }

    fn one_condition_rule(
        id: &str,
        action: RuleAction,
        field: ConditionField,
        op: Operator,
        value: &str,
    ) -> CustomRule {
        CustomRule {
            id: id.to_string(),
            host_code: "test".to_string(),
            name: id.to_string(),
            priority: 1,
            enabled: true,
            condition_op: ConditionOp::And,
            conditions: vec![Condition {
                field,
                operator: op,
                value: ConditionValue::Str(value.to_string()),
            }],
            action,
            action_status: 403,
            action_msg: None,
            script: None,
            regex_cache: Vec::new(),
        }
    }

    /// The audit proof of concept, inverted: a Block rule written against the
    /// plain spelling also matches the percent-encoded query and the path an
    /// origin resolves (dot segments, doubled slashes, `;` path parameters).
    #[test]
    fn audit_l4_eng07_custom_rule_virtual_patch_bypass() {
        let engine = CustomRulesEngine::new();
        engine.load_host(
            "test",
            vec![
                one_condition_rule(
                    "vp-query",
                    RuleAction::Block,
                    ConditionField::Query,
                    Operator::Contains,
                    "class.module",
                ),
                one_condition_rule(
                    "vp-path",
                    RuleAction::Block,
                    ConditionField::Path,
                    Operator::StartsWith,
                    "/admin",
                ),
            ],
        );
        let cases = [
            (
                "query control",
                ctx_with("/", "class.module.classLoader=x"),
                Some("vp-query"),
            ),
            (
                "query %63lass",
                ctx_with("/", "%63lass.module.classLoader=x"),
                Some("vp-query"),
            ),
            (
                "query class%2E",
                ctx_with("/", "class%2Emodule.classLoader=x"),
                Some("vp-query"),
            ),
            ("path control", ctx_with("/admin/users", ""), Some("vp-path")),
            ("path /x/../", ctx_with("/x/../admin/users", ""), Some("vp-path")),
            ("path //", ctx_with("//admin/users", ""), Some("vp-path")),
            ("path /x/..;/", ctx_with("/x/..;/admin/users", ""), Some("vp-path")),
            ("path backslash", ctx_with("/\\admin/users", ""), Some("vp-path")),
            ("benign", ctx_with("/public", "q=classic"), None),
        ];
        let mut failures = Vec::new();
        for (label, ctx, expected) in &cases {
            let hit = engine.check(ctx).and_then(|m| m.result.rule_id);
            if hit.as_deref() != *expected {
                failures.push(format!("{label}: got {hit:?}, want {expected:?}"));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    /// The audit proof of concept, inverted: an Allow rule scoped to a path
    /// prefix no longer matches a path that leaves the prefix at the origin,
    /// so such a request is not exempted from CRS.
    #[test]
    fn audit_l4_eng07b_custom_allow_rule_prefix_escape() {
        let engine = CustomRulesEngine::new();
        engine.load_host(
            "test",
            vec![one_condition_rule(
                "allow-public",
                RuleAction::Allow,
                ConditionField::Path,
                Operator::StartsWith,
                "/api/public/",
            )],
        );
        let control = engine.check(&ctx_with("/api/public/news", ""));
        assert!(
            control.is_some_and(|m| matches!(m.action, RuleAction::Allow)),
            "the control path must stay allowed"
        );
        for path in [
            "/api/public/../admin/users",
            "/api/public/%2e%2e/admin/users",
            "/api/public/..;/admin/users",
            "/api/public/..\\admin/users",
            "/api/public%2f..%2fadmin/users",
        ] {
            let hit = engine.check(&ctx_with(path, "")).map(|m| m.action);
            assert!(hit.is_none(), "Allow rule matched {path}: {hit:?}");
        }
    }

    /// ENG-11: the script is parsed when the rule is loaded, never per request.
    #[test]
    fn script_is_parsed_once() {
        let mut row = db_rule(serde_json::Value::Null);
        row.script = Some(r#"method == "DELETE" && path.starts_with("/api")"#.to_string());
        let before = parse_count();
        let rule = from_db_rule(&row).expect("valid script");
        let engine = CustomRulesEngine::new();
        engine.add_rule(rule);
        for _ in 0..50 {
            assert!(engine.check(&make_ctx("/api/x", "DELETE", "1.2.3.4")).is_some());
            assert!(engine.check(&make_ctx("/api/x", "GET", "1.2.3.4")).is_none());
        }
        assert_eq!(parse_count() - before, 1, "the script must be parsed exactly once");
    }

    /// ENG-08: the case-insensitive operator variants catch the spellings a
    /// case-sensitive virtual patch misses (the `/Admin` and `${JNDI:` rows of
    /// the audit table). The plain operators keep their case sensitivity.
    #[test]
    fn audit_l4_eng07_case_insensitive_operator_variants() {
        let engine = CustomRulesEngine::new();
        engine.load_host(
            "test",
            vec![
                one_condition_rule(
                    "vp-path-ci",
                    RuleAction::Block,
                    ConditionField::Path,
                    Operator::StartsWithCi,
                    "/admin",
                ),
                one_condition_rule(
                    "vp-header-ci",
                    RuleAction::Block,
                    ConditionField::Header("X-Api-Version".to_string()),
                    Operator::ContainsCi,
                    "${jndi:",
                ),
                one_condition_rule(
                    "vp-ua-cs",
                    RuleAction::Block,
                    ConditionField::UserAgent,
                    Operator::Contains,
                    "sqlmap",
                ),
            ],
        );
        let hit = |ctx: &RequestCtx| engine.check(ctx).and_then(|m| m.result.rule_id);
        assert_eq!(hit(&ctx_with("/Admin/users", "")).as_deref(), Some("vp-path-ci"));
        assert_eq!(hit(&ctx_with("/x/..;/ADMIN", "")).as_deref(), Some("vp-path-ci"));
        let mut jndi = ctx_with("/", "");
        jndi.headers
            .insert("x-api-version".to_string(), "${JNDI:ldap://x/a}".to_string());
        assert_eq!(hit(&jndi).as_deref(), Some("vp-header-ci"));
        let mut ua = ctx_with("/", "");
        ua.headers.insert("user-agent".to_string(), "SQLMap/1.7".to_string());
        assert_eq!(hit(&ua), None, "plain `contains` stays case-sensitive");
        assert_eq!(hit(&ctx_with("/public/admin", "")), None);
    }

    #[test]
    fn ci_variants_fold_ascii_case_for_every_operator() {
        let cond = |op: Operator, value: ConditionValue| Condition {
            field: ConditionField::Query,
            operator: op,
            value,
        };
        let s = |v: &str| ConditionValue::Str(v.to_string());
        let l = |v: &[&str]| ConditionValue::List(v.iter().map(ToString::to_string).collect());
        let yes = [
            cond(Operator::ContainsCi, s("UNION")),
            cond(Operator::StartsWithCi, s("ID=")),
            cond(Operator::EndsWithCi, s("SELECT")),
            cond(Operator::InListCi, l(&["ID=1 union select"])),
            cond(Operator::NotContainsCi, s("drop")),
            cond(Operator::NotInListCi, l(&["other"])),
        ];
        for c in &yes {
            assert!(operator_holds(c, None, "id=1 Union Select"), "{:?}", c.operator);
        }
        let no = [
            cond(Operator::NotContainsCi, s("UNION")),
            cond(Operator::NotInListCi, l(&["ID=1 UNION SELECT"])),
            cond(Operator::ContainsCi, s("drop")),
        ];
        for c in &no {
            assert!(!operator_holds(c, None, "id=1 Union Select"), "{:?}", c.operator);
        }
    }

    #[test]
    fn block_rules_read_decoded_body_and_cookie() {
        let engine = CustomRulesEngine::new();
        engine.load_host(
            "test",
            vec![
                one_condition_rule(
                    "vp-body",
                    RuleAction::Block,
                    ConditionField::Body,
                    Operator::Contains,
                    "<script",
                ),
                one_condition_rule(
                    "vp-cookie",
                    RuleAction::Block,
                    ConditionField::Cookie,
                    Operator::Contains,
                    "admin=1",
                ),
            ],
        );
        let mut body = ctx_with("/form", "");
        body.body_preview = Bytes::from_static(b"comment=%3Cscript%3Ealert(1)%3C/script%3E");
        assert_eq!(
            engine.check(&body).and_then(|m| m.result.rule_id).as_deref(),
            Some("vp-body")
        );
        let mut cookie = ctx_with("/", "");
        cookie
            .headers
            .insert("cookie".to_string(), "sid=x; admin%3D1".to_string());
        assert_eq!(
            engine.check(&cookie).and_then(|m| m.result.rule_id).as_deref(),
            Some("vp-cookie")
        );
        assert!(engine.check(&ctx_with("/", "")).is_none(), "an absent cookie is empty");
    }

    /// FP watch for detecting rules: negated operators keep their pre-B17
    /// reading, so an allow-list-style Block rule ("block any path not in
    /// this list") does not start blocking listed paths through a lenient form
    /// such as the trailing-slash-free `/docs`.
    #[test]
    fn negated_operators_of_block_rules_keep_their_reading() {
        let engine = CustomRulesEngine::new();
        let mut rule = one_condition_rule(
            "only-listed",
            RuleAction::Block,
            ConditionField::Path,
            Operator::NotInList,
            "",
        );
        rule.conditions = vec![Condition {
            field: ConditionField::Path,
            operator: Operator::NotInList,
            value: ConditionValue::List(vec!["/docs/".to_string(), "/My Doc".to_string()]),
        }];
        engine.add_rule(rule);
        assert!(engine.check(&ctx_with("/docs/", "")).is_none());
        assert!(engine.check(&ctx_with("/My%20Doc", "")).is_none());
        assert!(engine.check(&ctx_with("/admin", "")).is_some());
    }

    /// An Allow rule must hold for every reading: a raw-only match is not
    /// enough, and a negated condition is broken by the decoded reading.
    #[test]
    fn allow_rules_hold_for_every_reading() {
        let engine = CustomRulesEngine::new();
        engine.load_host(
            "test",
            vec![
                one_condition_rule(
                    "allow-token",
                    RuleAction::Allow,
                    ConditionField::Query,
                    Operator::Contains,
                    "token=abc",
                ),
                one_condition_rule(
                    "allow-clean",
                    RuleAction::Allow,
                    ConditionField::Query,
                    Operator::NotContains,
                    "<script",
                ),
            ],
        );
        let allowed = |q: &str| engine.check(&ctx_with("/", q)).and_then(|m| m.result.rule_id);
        assert_eq!(allowed("token=abc").as_deref(), Some("allow-token"));
        // Decoded reading `q=<script>` breaks `not_contains`; raw `token%3Dabc`
        // breaks `contains`.
        assert_eq!(allowed("q=%3Cscript%3E"), None);
        assert_eq!(allowed("token%3Dabc&q=%3Cscript%3E"), None);
        assert_eq!(allowed("q=plain").as_deref(), Some("allow-clean"));
    }

    /// An Allow rule never matches an ambiguous path, even when none of its
    /// conditions reads the path (here a trusted client network).
    #[test]
    fn allow_rules_skip_ambiguous_paths_whatever_their_conditions() {
        let engine = CustomRulesEngine::new();
        let mut rule = one_condition_rule(
            "allow-office",
            RuleAction::Allow,
            ConditionField::Ip,
            Operator::CidrMatch,
            "",
        );
        rule.conditions = vec![Condition {
            field: ConditionField::Ip,
            operator: Operator::CidrMatch,
            value: ConditionValue::Str("198.51.100.0/24".to_string()),
        }];
        engine.add_rule(rule);
        engine.add_rule(CustomRule {
            id: "allow-script".to_string(),
            priority: 2,
            script: Some(RuleScript::compile("true").expect("valid script")),
            conditions: Vec::new(),
            ..one_condition_rule("allow-script", RuleAction::Allow, ConditionField::Ip, Operator::Eq, "")
        });
        let hit = |p: &str| engine.check(&ctx_with(p, "")).and_then(|m| m.result.rule_id);
        assert_eq!(hit("/app/page").as_deref(), Some("allow-office"));
        for path in ["/app/..;/admin", "/app/..%2fadmin", "/app\\admin", "/app/%2e%2e/admin"] {
            assert_eq!(hit(path), None, "Allow rule matched ambiguous {path}");
        }
    }

    /// Lead decision on B17: prefixes are asymmetric. An Allow rule's path
    /// prefix ends at a segment boundary; a detecting rule's stays a plain
    /// character prefix, so it covers at least what it did before.
    #[test]
    fn allow_path_prefixes_end_at_a_segment_and_block_prefixes_do_not() {
        let allow = CustomRulesEngine::new();
        allow.load_host(
            "test",
            vec![
                one_condition_rule(
                    "allow-public",
                    RuleAction::Allow,
                    ConditionField::Path,
                    Operator::StartsWith,
                    "/api/public",
                ),
                one_condition_rule(
                    "allow-static-ci",
                    RuleAction::Allow,
                    ConditionField::Path,
                    Operator::StartsWithCi,
                    "/Static/",
                ),
            ],
        );
        let allowed = |p: &str| allow.check(&ctx_with(p, "")).and_then(|m| m.result.rule_id);
        assert_eq!(allowed("/api/public").as_deref(), Some("allow-public"));
        assert_eq!(allowed("/api/public/news").as_deref(), Some("allow-public"));
        assert_eq!(allowed("/api/public-admin"), None);
        assert_eq!(allowed("/api/publicity"), None);
        // A value ending in `/` is a plain prefix.
        assert_eq!(allowed("/static/app.js").as_deref(), Some("allow-static-ci"));
        // Non-path fields keep the plain prefix for Allow rules too.
        let ua_allow = CustomRulesEngine::new();
        ua_allow.add_rule(one_condition_rule(
            "allow-monitor",
            RuleAction::Allow,
            ConditionField::UserAgent,
            Operator::StartsWith,
            "Monitor",
        ));
        let mut ctx = ctx_with("/", "");
        ctx.headers.insert("user-agent".to_string(), "MonitorBot/2".to_string());
        assert!(ua_allow.check(&ctx).is_some());

        let block = CustomRulesEngine::new();
        block.add_rule(one_condition_rule(
            "block-admin",
            RuleAction::Block,
            ConditionField::Path,
            Operator::StartsWithCi,
            "/admin",
        ));
        for path in [
            "/admin",
            "/administrator",
            "/admin.php",
            "/ADMIN.php",
            "/x/..;/Admin.php",
        ] {
            assert!(block.check(&ctx_with(path, "")).is_some(), "Block rule missed {path}");
        }
        assert!(block.check(&ctx_with("/public/admin", "")).is_none());
    }

    impl RuleScript {
        /// The script's result as a boolean, `()` being `false`; another
        /// result is an error.
        fn eval(&self, ctx: &RequestCtx) -> Result<bool, Box<rhai::EvalAltResult>> {
            let value = self.run(ctx)?;
            if value.is_unit() {
                return Ok(false);
            }
            value.as_bool().map_err(|actual| {
                Box::new(rhai::EvalAltResult::ErrorMismatchOutputType(
                    "bool".into(),
                    actual.into(),
                    rhai::Position::NONE,
                ))
            })
        }
    }

    fn script_error(source: &str, ctx: &RequestCtx) -> rhai::EvalAltResult {
        match RuleScript::compile(source).expect("valid script").eval(ctx) {
            Ok(v) => panic!("{source}: expected an error, got {v}"),
            Err(e) => *e,
        }
    }

    /// ENG-11: the audit's script fails with the sandbox's size-limit error
    /// (the allocation bound is measured in `tests/custom_rule_script_limits.rs`).
    #[test]
    fn oversized_script_values_fail_with_the_size_limit_error() {
        let ctx = make_ctx("/ping", "GET", "1.2.3.4");
        for source in [
            "path.pad(1_000_000_000, 'x').len() > 0",
            "blob(1_000_000_000).len() > 0",
            "[].pad(1_000_000_000, 0).len() > 0",
        ] {
            let err = script_error(source, &ctx);
            assert!(
                matches!(err, rhai::EvalAltResult::ErrorDataTooLarge(..)),
                "{source}: {err}"
            );
        }
    }

    #[test]
    fn sandbox_limits_are_set() {
        assert_eq!(SANDBOX.max_operations(), MAX_SCRIPT_OPERATIONS);
        assert_eq!(SANDBOX.max_string_size(), MAX_SCRIPT_STRING_BYTES);
        assert_eq!(SANDBOX.max_array_size(), MAX_SCRIPT_ARRAY_LEN);
        assert_eq!(SANDBOX.max_map_size(), MAX_SCRIPT_MAP_LEN);
        assert!(SANDBOX.is_symbol_disabled("eval"));
        // Every scope string must fit, so input size alone never fails a script.
        const { assert!(MAX_SCRIPT_STRING_BYTES >= (1 << 20) - 1) };
    }

    /// `try`/`catch` is not part of the custom-rule language: a new rule whose
    /// script uses it is refused at validation, and a stored one is skipped
    /// at load. `try` can be a closure's body, which an expression may hold.
    #[test]
    fn try_catch_is_unavailable() {
        assert!(SANDBOX.is_symbol_disabled("try"));
        assert!(SANDBOX_LENIENT.is_symbol_disabled("try"));
        for script in [
            r#"path.split("/").map(|s| try { s.len } catch { 0 }).len() > 0"#,
            r#"path.split("/").some(|s| try { s.parse_int() > 0 } catch (e) { false }) || path == "/""#,
        ] {
            let refused = validate_custom_rule(&create(serde_json::Value::Null, Some(script)));
            assert!(
                matches!(refused, Err(CustomRuleError::Script(_))),
                "{script}: {refused:?}"
            );
            assert!(from_db_rule(&script_row("block", script)).is_err(), "{script}");
        }
    }

    #[test]
    fn scripts_cannot_parse_request_data_as_code() {
        assert!(matches!(
            RuleScript::compile("eval(query)"),
            Err(CustomRuleError::Script(_))
        ));
        // `print` is discarded, not written to stdout, and does not fail.
        let script = RuleScript::compile("print(path) == ()").expect("valid script");
        assert!(matches!(script.eval(&make_ctx("/x", "GET", "1.2.3.4")), Ok(true)));
    }

    #[test]
    fn script_length_is_capped_before_parsing() {
        let before = parse_count();
        let long = format!("path == \"{}\"", "a".repeat(MAX_SCRIPT_BYTES));
        assert_eq!(
            RuleScript::compile(&long).map(|_| ()),
            Err(CustomRuleError::ScriptTooLong { len: long.len() })
        );
        assert_eq!(parse_count(), before, "an over-long script is never parsed");
        let at_cap = format!("path == \"{}\"", "a".repeat(MAX_SCRIPT_BYTES - 10));
        assert_eq!(at_cap.len(), MAX_SCRIPT_BYTES);
        assert!(RuleScript::compile(&at_cap).is_ok());
    }

    #[test]
    fn script_content_length_saturates_instead_of_wrapping() {
        let mut ctx = make_ctx("/", "POST", "1.2.3.4");
        ctx.content_length = u64::MAX;
        let script = RuleScript::compile("content_length == 9223372036854775807").expect("valid script");
        assert!(matches!(script.eval(&ctx), Ok(true)));
        let negative = RuleScript::compile("content_length < 0").expect("valid script");
        assert!(matches!(negative.eval(&ctx), Ok(false)));
    }

    #[test]
    fn script_failures_are_reported_once_per_interval() {
        let log = FailureLog::new();
        assert_eq!(log.record(5), Some(0), "the first failure is reported");
        assert_eq!(log.record(10), None);
        assert_eq!(log.record(5 + SCRIPT_WARN_INTERVAL_MS - 1), None);
        assert_eq!(
            log.record(5 + SCRIPT_WARN_INTERVAL_MS),
            Some(2),
            "carries the suppressed count"
        );
        assert_eq!(log.record(5 + SCRIPT_WARN_INTERVAL_MS + 1), None);
    }

    // ── validate_custom_rule (MF-32; the admin API calls it) ─────────────────

    fn create(conditions: serde_json::Value, script: Option<&str>) -> CreateCustomRule {
        CreateCustomRule {
            host_code: "test".into(),
            name: "r".into(),
            description: None,
            priority: None,
            enabled: None,
            condition_op: None,
            conditions,
            action: None,
            action_status: None,
            action_msg: None,
            script: script.map(str::to_string),
        }
    }

    #[test]
    fn validate_accepts_enforceable_rules() {
        let ok = [
            create(
                serde_json::json!([
                    {"field": "path", "operator": "starts_with_ci", "value": "/admin"},
                    {"field": "query", "operator": "regex", "value": "(?i)union\\s+select"},
                    {"field": "ip", "operator": "cidr_match", "value": "10.0.0.0/8"},
                    {"field": "method", "operator": "in_list", "value": ["PUT", "DELETE"]},
                    {"field": "content_length", "operator": "gt", "value": 1024},
                    {"field": {"header": "x-api-version"}, "operator": "contains_ci", "value": "${jndi:"}
                ]),
                None,
            ),
            create(serde_json::Value::Null, Some(r#"method == "DELETE""#)),
            create(serde_json::json!([]), Some("path.starts_with(\"/api\")")),
        ];
        for rule in &ok {
            assert_eq!(validate_settled(rule), Ok(()));
        }
        let mut with_status = create(serde_json::Value::Null, Some("true"));
        for status in [100, 403, 599] {
            with_status.action_status = Some(status);
            assert_eq!(validate_settled(&with_status), Ok(()));
        }
    }

    #[test]
    fn validate_refuses_rules_that_cannot_be_enforced() {
        let cond = |c: serde_json::Value| create(serde_json::json!([c]), None);
        let cases = [
            (create(serde_json::json!({"not": "a list"}), None), "conditions"),
            (
                cond(serde_json::json!({"field": "nope", "operator": "eq", "value": "x"})),
                "conditions",
            ),
            (
                cond(serde_json::json!({"field": "path", "operator": "contains", "value": ["x"]})),
                "fit",
            ),
            (
                cond(serde_json::json!({"field": "path", "operator": "in_list", "value": "x"})),
                "fit",
            ),
            (
                cond(serde_json::json!({"field": "content_length", "operator": "gt", "value": "10"})),
                "fit",
            ),
            (
                cond(serde_json::json!({"field": "path", "operator": "regex", "value": "([unclosed"})),
                "regex",
            ),
            (
                cond(serde_json::json!({"field": "ip", "operator": "cidr_match", "value": "10.0.0.1"})),
                "CIDR",
            ),
            (
                cond(serde_json::json!({"field": {"header": " "}, "operator": "eq", "value": "x"})),
                "header",
            ),
            (create(serde_json::Value::Null, Some("path ==")), "expression"),
            (create(serde_json::Value::Null, Some("eval(query)")), "expression"),
            (create(serde_json::json!([]), Some("   ")), "at least one"),
            (create(serde_json::Value::Null, None), "at least one"),
        ];
        for (rule, needle) in &cases {
            let err = validate_custom_rule(rule).expect_err("must be refused");
            assert!(err.to_string().contains(needle), "{err} (wanted {needle:?})");
        }
        let long = "x".repeat(MAX_SCRIPT_BYTES + 1);
        assert_eq!(
            validate_custom_rule(&create(serde_json::Value::Null, Some(&long))),
            Err(CustomRuleError::ScriptTooLong { len: long.len() })
        );
        for status in [0, 99, 600, 1000, 70_000, -1] {
            let mut rule = create(serde_json::Value::Null, Some("true"));
            rule.action_status = Some(status);
            assert_eq!(validate_custom_rule(&rule), Err(CustomRuleError::ActionStatus(status)));
        }
    }

    /// Follow-up to A02: a blank name, and a blank value for any operator but
    /// `eq` / `ne`, are refused; `path starts_with ""` matched every request
    /// on every site.
    #[test]
    fn validate_refuses_blank_names_and_blank_values() {
        let mut unnamed = create(serde_json::Value::Null, Some("true"));
        for name in ["", "   ", "\t\n"] {
            unnamed.name = name.into();
            assert_eq!(validate_custom_rule(&unnamed), Err(CustomRuleError::Name), "{name:?}");
        }
        let blank = [
            serde_json::json!({"field": "path", "operator": "starts_with", "value": ""}),
            serde_json::json!({"field": "path", "operator": "contains", "value": "  "}),
            serde_json::json!({"field": "path", "operator": "ends_with", "value": ""}),
            serde_json::json!({"field": "path", "operator": "not_contains", "value": ""}),
            serde_json::json!({"field": "query", "operator": "regex", "value": ""}),
            serde_json::json!({"field": "user_agent", "operator": "contains_ci", "value": ""}),
            serde_json::json!({"field": "user_agent", "operator": "starts_with_ci", "value": " "}),
            serde_json::json!({"field": "user_agent", "operator": "ends_with_ci", "value": ""}),
            serde_json::json!({"field": "user_agent", "operator": "not_contains_ci", "value": ""}),
            serde_json::json!({"field": "ip", "operator": "cidr_match", "value": ""}),
            serde_json::json!({"field": "method", "operator": "in_list", "value": []}),
            serde_json::json!({"field": "method", "operator": "not_in_list", "value": ["", " "]}),
            serde_json::json!({"field": "method", "operator": "in_list_ci", "value": []}),
            serde_json::json!({"field": "method", "operator": "not_in_list_ci", "value": []}),
        ];
        for cond in blank {
            let rule = create(
                serde_json::json!([
                    {"field": "method", "operator": "eq", "value": "GET"},
                    cond
                ]),
                None,
            );
            let err = validate_custom_rule(&rule).expect_err("a blank value is refused");
            assert_eq!(err, CustomRuleError::BlankValue { index: 1 }, "{cond}");
            let text = err.to_string();
            assert!(text.starts_with("condition 1: the value is empty"), "{text}");
        }
        // `eq` / `ne` with an empty value mean "equal to, or not equal to, the
        // empty string": allowed, as in the editor.
        for operator in ["eq", "ne"] {
            let rule = create(
                serde_json::json!([{"field": "query", "operator": operator, "value": ""}]),
                None,
            );
            assert_eq!(validate_settled(&rule), Ok(()), "{operator}");
        }
    }

    /// A stored row of that kind keeps loading (startup must not break); it
    /// is enforced as stored and logs a warning.
    #[test]
    fn from_db_rule_loads_stored_blank_names_and_blank_values() {
        let mut row = db_rule(serde_json::json!([
            {"field": "path", "operator": "starts_with", "value": ""}
        ]));
        row.name = "  ".into();
        let rule = from_db_rule(&row).expect("a stored blank-value row loads");
        let engine = CustomRulesEngine::new();
        engine.add_rule(rule);
        assert!(
            engine.check(&make_ctx("/anything", "GET", "1.2.3.4")).is_some(),
            "enforced as stored"
        );
        assert_eq!(engine.load_rows(&[row]), 0, "no row is refused at load");
    }

    #[test]
    fn from_db_rule_compiles_scripts_and_bounds_the_status() {
        let mut row = db_rule(serde_json::json!([
            {"field": "path", "operator": "starts_with", "value": "/admin"}
        ]));
        // A blank script (the admin UI's default) means "no script".
        row.script = Some("  ".to_string());
        let rule = from_db_rule(&row).expect("valid rule");
        assert!(rule.script.is_none());
        let engine = CustomRulesEngine::new();
        engine.add_rule(rule);
        assert!(engine.check(&make_ctx("/admin", "GET", "1.2.3.4")).is_some());

        row.script = Some("path ==".to_string());
        assert!(
            from_db_rule(&row).is_err(),
            "a script that cannot compile is refused at load"
        );

        row.script = None;
        for (stored, used) in [(418, 418), (1000, 403), (99, 403), (-5, 403), (70_000, 403)] {
            row.action_status = stored;
            assert_eq!(from_db_rule(&row).expect("valid rule").action_status, used, "{stored}");
        }
    }

    // ── Fix round 2 (review findings 1-4) ────────────────────────────────────

    /// Finding 1: `sleep` from Rhai's core package held the worker thread, and
    /// `sleep(1e300)` panicked. Every way of reaching it now returns `()` at
    /// once (round 4: it no longer fails, so the script goes on as before).
    #[test]
    fn scripts_cannot_sleep() {
        let ctx = make_ctx("/", "GET", "1.2.3.4");
        for source in [
            "sleep(1) == ()",
            "sleep(1e300) == ()",
            "(1).sleep() == ()",
            r#"Fn("sleep").call(1) == ()"#,
            r#"call(Fn("sleep"), 1.0) == ()"#,
        ] {
            let script = RuleScript::compile(source).expect("valid script");
            let started = Instant::now();
            let outcome = script.eval(&ctx);
            let elapsed = started.elapsed();
            assert!(matches!(outcome, Ok(true)), "{source}: {outcome:?}");
            assert!(
                elapsed < std::time::Duration::from_millis(500),
                "{source} took {elapsed:?}"
            );
        }
    }

    #[test]
    fn validate_refuses_scripts_that_call_sleep() {
        for source in [
            "sleep(1) == ()",
            "(1).sleep() == ()",
            r#"Fn("sleep").call(1) == ()"#,
            r#"call(Fn ( "sleep" ), 1) == ()"#,
            r#"path == "/" || sleep(1) == ()"#,
            r#"path == "a""b" || sleep(1) == ()"#,
            r#"path == "a\"" || sleep(1) == ()"#,
            r##"path == #"""# || sleep(1) == ()"##,
            "`x${sleep(1)}` == path",
        ] {
            let err = validate_custom_rule(&create(serde_json::Value::Null, Some(source))).expect_err(source);
            assert!(err.to_string().contains("sleep"), "{source}: {err}");
        }
        // The word as data is not a call: a time-based SQL injection rule.
        for source in [
            r#"query.contains("sleep(")"#,
            r#"query.contains("a\"sleep(")"#,
            r#"query.contains("a""sleep(")"#,
            r##"query.contains(#"sleep("#)"##,
            "query.contains(`sleep(`)",
            r#"query == "sleep""#,
        ] {
            assert_eq!(
                validate_settled(&create(serde_json::Value::Null, Some(source))),
                Ok(()),
                "{source}"
            );
        }
    }

    /// Finding 2: request size could push a detecting script past a sandbox
    /// limit, and a failing script did not match. A failing Block, Challenge
    /// or Log script now matches; a failing Allow script still does not.
    #[test]
    fn detecting_scripts_fail_closed_and_allow_scripts_do_not() {
        let long_path = format!("/admin{}", "/a".repeat(66_000));
        let long_query = format!("{}class.module.classLoader=x", "x=1&".repeat(66_000));
        let cases = [
            (r#"path.split("/").contains("admin")"#, ctx_with(&long_path, "")),
            (
                r#"query.split("&").some(|p| p.starts_with("class.module"))"#,
                ctx_with("/", &long_query),
            ),
            // A run-time error the request data causes: an index past the
            // segments this path has.
            (r#"path.split("/")[3] == "admin""#, ctx_with("/", "")),
        ];
        for (source, ctx) in &cases {
            for (action, fails_closed) in [
                (RuleAction::Block, true),
                (RuleAction::Challenge, true),
                (RuleAction::Log, true),
                (RuleAction::Allow, false),
            ] {
                let engine = CustomRulesEngine::new();
                engine.add_rule(CustomRule {
                    script: Some(RuleScript::compile(source).expect("valid script")),
                    conditions: Vec::new(),
                    ..one_condition_rule("scripted", action.clone(), ConditionField::Ip, Operator::Eq, "")
                });
                let detail = engine.check(ctx).map(|m| m.result.detail);
                assert_eq!(detail.is_some(), fails_closed, "{source} as {action:?}: {detail:?}");
                if let Some(detail) = detail {
                    assert!(detail.contains("fails closed"), "{detail}");
                }
            }
        }
    }

    /// Lead decision on round 2: a name that is not a request field is a
    /// compile error for a new rule. Round 4: a stored rule with such a typo
    /// loads, and the typo is a missing name that does not match, as before.
    #[test]
    fn unknown_variables_are_refused_at_compile_time() {
        let typo = r#"paht == "/admin""#;
        assert!(matches!(RuleScript::compile(typo), Err(CustomRuleError::Script(_))));
        let err = validate_custom_rule(&create(serde_json::Value::Null, Some(typo))).expect_err("a typo");
        assert!(err.to_string().contains("paht"), "{err}");
        let mut row = db_rule(serde_json::Value::Null);
        row.script = Some(typo.to_string());
        let engine = CustomRulesEngine::new();
        engine.add_rule(from_db_rule(&row).expect("a stored typo loads"));
        assert!(engine.check(&make_ctx("/admin", "GET", "1.2.3.4")).is_none());
        // Captured by a closure, too.
        assert!(RuleScript::compile(r#"query.split("&").some(|p| p == paht)"#).is_err());

        // Every request field is a known name, and the names match the scope
        // a script runs in.
        for name in SCRIPT_VARIABLES {
            assert!(RuleScript::compile(&format!("{name} == {name}")).is_ok(), "{name}");
        }
        let scope = request_scope(&make_ctx("/", "GET", "1.2.3.4"));
        let names: Vec<&str> = scope.iter().map(|(name, ..)| name).collect();
        assert_eq!(names, SCRIPT_VARIABLES);
    }

    /// Lead decision on round 2: `()` (an `if` without `else`) is `false`.
    /// Round 4: any other non-boolean result does not match, for every
    /// action (it was an error that failed closed).
    #[test]
    fn a_unit_result_is_false_and_other_results_do_not_match() {
        let scripted = |id: &str, source: &str| CustomRule {
            script: Some(RuleScript::compile(source).expect("valid script")),
            conditions: Vec::new(),
            ..one_condition_rule(id, RuleAction::Block, ConditionField::Ip, Operator::Eq, "")
        };
        let engine = CustomRulesEngine::new();
        engine.add_rule(scripted("if-without-else", r#"if path.contains("x") { true }"#));
        assert_eq!(
            engine.check(&ctx_with("/x", "")).map(|m| m.result.detail).as_deref(),
            Some("Custom rule 'if-without-else' matched")
        );
        assert!(engine.check(&ctx_with("/y", "")).is_none());

        let string_result = RuleScript::compile("path").expect("valid script");
        let err = string_result
            .eval(&ctx_with("/y", ""))
            .expect_err("a string is not a verdict");
        assert!(
            matches!(*err, rhai::EvalAltResult::ErrorMismatchOutputType(..)),
            "{err}"
        );
        let engine = CustomRulesEngine::new();
        engine.add_rule(scripted("string-result", "path"));
        assert!(engine.check(&ctx_with("/y", "")).is_none());
    }

    #[test]
    fn names_sleep_reads_code_not_data() {
        for (source, named) in [
            ("sleep(1)", true),
            ("x.sleep()", true),
            ("x == 1 || sleep(1)", true),
            (r#"Fn("sleep")"#, true),
            (r#"call(Fn ( /* name */ "sleep" ), 1)"#, true),
            (r##"Fn(#"sleep"#)"##, true),
            ("`${ #{a: sleep(1)}.a }`", true),
            ("`a${`b${sleep(1)}`}`", true),
            (r#"path == "a""b" || sleep(1)"#, true),
            (r#"path == "a\"" || sleep(1)"#, true),
            // A two-hash raw string whose text holds `"#`.
            ("path == ##\"a\"#\"## || sleep(1)", true),
            ("asleep(1) || sleep_x || x.sleepy", false),
            (r#""sleep(1)""#, false),
            (r#""a\"sleep(1)""#, false),
            (r#""a""sleep(1)""#, false),
            (r##"#"sleep(1)"#"##, false),
            ("`sleep(1)`", false),
            ("`a``sleep(1)`", false),
            (r"`\${sleep(1)}`", false),
            ("// sleep(1)", false),
            ("/* /* sleep(1) */ sleep */ 1", false),
            (r#"Fn("sleepy")"#, false),
            (r#"Fn(x, "sleep")"#, false),
            (r#"'s' == "sleep""#, false),
        ] {
            assert_eq!(names_sleep(source), named, "{source}");
        }
    }

    /// Review P3: a script error can quote request data, so the warning
    /// carries an escaped excerpt of at most 256 bytes, never a raw line break.
    #[test]
    fn script_errors_are_logged_as_bounded_escaped_excerpts() {
        let forged = "Error parsing integer number '1\nFAKE level=ERROR \u{1b}[31m\u{2028}\u{4e2d}'";
        let excerpt = log_excerpt(forged, ERROR_EXCERPT_BYTES);
        assert!(excerpt.chars().all(|c| c.is_ascii_graphic() || c == ' '), "{excerpt}");
        for escaped in [r"\n", r"\u{1b}", r"\u{2028}", r"\u{4e2d}"] {
            assert!(excerpt.contains(escaped), "{escaped} missing from {excerpt}");
        }
        let long = "x\n".repeat(1_000);
        for bound in [ERROR_EXCERPT_BYTES, LOAD_REASON_BYTES] {
            let excerpt = log_excerpt(&long, bound);
            assert!(excerpt.len() <= bound, "{}", excerpt.len());
            assert!(excerpt.len() >= bound - 2, "{}", excerpt.len());
        }
        assert_eq!(log_excerpt("plain text", ERROR_EXCERPT_BYTES), "plain text");
    }

    /// Finding 3: a blank stored script failed to parse on every request, so
    /// the rule never matched. An Allow row stored that way stays inactive
    /// (it would skip CRS); a detecting row takes effect.
    #[test]
    fn blank_stored_scripts_keep_allow_rows_dormant() {
        for blank in ["", "   ", "\n"] {
            let mut row = db_rule(serde_json::json!([
                {"field": "path", "operator": "starts_with", "value": "/public/"}
            ]));
            row.script = Some(blank.to_string());
            row.action = "allow".into();
            let err = from_db_rule(&row)
                .map(|_| ())
                .expect_err("a blank-script Allow row stays inactive");
            assert!(format!("{err:#}").contains(&row.id.to_string()), "{err:#}");
            for action in ["block", "challenge", "log"] {
                row.action = action.into();
                let rule = from_db_rule(&row).expect("a blank-script detecting row loads");
                assert!(rule.script.is_none());
                let engine = CustomRulesEngine::new();
                engine.add_rule(rule);
                let hit = engine.check(&make_ctx("/public/report", "GET", "1.2.3.4"));
                assert!(hit.is_some(), "{action} with script {blank:?}");
            }
        }
        // Without a script, an Allow row is active as before.
        let mut row = db_rule(serde_json::json!([
            {"field": "path", "operator": "starts_with", "value": "/public/"}
        ]));
        row.action = "allow".into();
        let engine = CustomRulesEngine::new();
        engine.add_rule(from_db_rule(&row).expect("an Allow row without a script loads"));
        assert!(engine.check(&make_ctx("/public/report", "GET", "1.2.3.4")).is_some());
    }

    /// Finding 4: the 4 KiB source cap is for new rules. A stored script loads
    /// up to 64 KiB, so a long legacy Block script keeps blocking; a longer
    /// one is refused, naming the rule.
    #[test]
    fn long_stored_scripts_still_load() {
        let names = (0..400)
            .map(|i| format!("\"bad-bot-{i:03}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let source = format!("user_agent in [{names}]");
        assert_eq!(source.len(), 6_014);
        let mut row = db_rule(serde_json::Value::Null);
        row.script = Some(source.clone());
        let engine = CustomRulesEngine::new();
        engine.add_rule(from_db_rule(&row).expect("a 6,014-byte stored script loads"));
        let mut ctx = make_ctx("/", "GET", "1.2.3.4");
        ctx.headers.insert("user-agent".into(), "bad-bot-399".into());
        assert!(engine.check(&ctx).is_some(), "the legacy Block rule still blocks");
        ctx.headers.insert("user-agent".into(), "curl/8".into());
        assert!(engine.check(&ctx).is_none());

        assert!(
            validate_custom_rule(&create(serde_json::Value::Null, Some(&source))).is_err(),
            "a new rule keeps the 4 KiB cap"
        );
        row.script = Some(format!("user_agent == \"{}\"", "a".repeat(64 * 1024)));
        let err = from_db_rule(&row).map(|_| ()).expect_err("over 64 KiB");
        assert!(format!("{err:#}").contains(&row.id.to_string()), "{err:#}");
    }

    // ── The dry run at validation (R2-1; round 4: not at load) ───────────────

    fn script_row(action: &str, script: &str) -> DbCustomRule {
        let mut row = db_rule(serde_json::Value::Null);
        row.action = action.into();
        row.script = Some(script.into());
        row
    }

    /// The engine a reload builds from `rows`: a refused row is skipped.
    fn reload(rows: &[DbCustomRule]) -> CustomRulesEngine {
        let engine = CustomRulesEngine::new();
        for row in rows {
            if let Ok(rule) = from_db_rule(row) {
                engine.add_rule(rule);
            }
        }
        engine
    }

    fn detail(engine: &CustomRulesEngine, path: &str, query: &str) -> Option<String> {
        engine.check(&ctx_with(path, query)).map(|m| m.result.detail)
    }

    /// A script that calls a function name no function has, calls a function
    /// with a number of arguments no function of that name takes, reads a
    /// property no type has, or whose result is neither a boolean nor `()`,
    /// fails on every request that reaches the failing place; such a rule did
    /// not match there on 8a97424. Validation refuses it for every action; a
    /// stored one loads (round 4) and does not match those requests.
    #[test]
    fn misspellings_are_refused_at_validation_and_load_without_matching() {
        for (script, reason) in [
            (r#"path.startswith("/admin")"#, "`startswith`"),
            (r#"query.contain("union")"#, "`contain`"),
            // In a closure, and through a function pointer.
            (r#"query.split("&").some(|p| p.startswith("id="))"#, "`startswith`"),
            (r#"Fn("startswith").call(path, "/admin")"#, "`startswith`"),
            // Arity: a method's receiver counts as an argument.
            ("path.contains()", "`contains` with 1 argument"),
            ("type_of(path, 1)", "`type_of` with 2 arguments"),
            (
                r#"query.split("&").some(|p| p.contains())"#,
                "`contains` with 1 argument",
            ),
            // A property no type has.
            ("path.lenght > 3", "`lenght`"),
            ("path", "string"),
            ("content_length", "i64"),
        ] {
            for action in ["block", "challenge", "log", "allow"] {
                let refused = validate_custom_rule(&create_as(action, script));
                assert!(
                    refused.as_ref().is_err_and(|e| e.to_string().contains(reason)),
                    "{action} {script}: {refused:?}"
                );
                let engine = reload(&[script_row(action, script)]);
                assert_eq!(engine.len(), 1, "{action} {script} loads");
                assert_eq!(detail(&engine, "/index.html", "page=1"), None, "{action} {script}");
            }
        }
    }

    /// A known function called on a value the request did not supply (a
    /// missing path segment is `()`) fails only on such requests, so the
    /// script loads; a Block rule fails closed only on those requests. A
    /// missing header would be the same case, but `headers` is not a script
    /// variable (it was not one on 8a97424 either).
    #[test]
    fn known_functions_on_missing_values_load() {
        let script = r#"path.split("/").get(2).contains("a")"#;
        assert_eq!(validate_settled(&create_as("allow", script)), Ok(()));
        // It fails on a plain `GET /`, where a Block rule would match.
        assert!(matches!(
            validate_custom_rule(&create_as("block", script)),
            Err(CustomRuleError::ScriptFailsOnPlainRequest { .. })
        ));
        let block = reload(&[script_row("block", script)]);
        assert_eq!(
            detail(&block, "/x/admin", "").as_deref(),
            Some("Custom rule 'r' matched")
        );
        assert_eq!(detail(&block, "/x/b", ""), None);
        let failed = detail(&block, "/", "");
        assert!(
            failed.as_deref().is_some_and(|d| d.contains("fails closed")),
            "{failed:?}"
        );

        let allow = reload(&[script_row("allow", script)]);
        assert!(
            allow
                .check(&ctx_with("/x/admin", ""))
                .is_some_and(|m| matches!(m.action, RuleAction::Allow))
        );
        assert_eq!(detail(&allow, "/", ""), None);

        assert!(matches!(
            validate_custom_rule(&create(
                serde_json::Value::Null,
                Some(r#"headers["x-key"].contains("a")"#)
            )),
            Err(CustomRuleError::Script(_))
        ));
    }

    /// Errors that depend on the request (an index past the end, a number that
    /// does not parse) are not missing names: such a rule loads and fails
    /// closed on the requests that cause them. Validation refuses a detecting
    /// rule whose script fails that way on a plain `GET /` (round 4).
    #[test]
    fn request_dependent_errors_load_and_fail_closed() {
        for (script, hit, miss, failing) in [
            (
                r#"path.split("/")[3] == "admin""#,
                ("/a/b/admin", ""),
                ("/a/b/c", ""),
                ("/", ""),
            ),
            ("query.parse_int() > 5", ("/", "9"), ("/", "1"), ("/", "abc")),
        ] {
            assert_eq!(validate_settled(&create_as("allow", script)), Ok(()), "{script}");
            assert!(
                matches!(
                    validate_custom_rule(&create_as("block", script)),
                    Err(CustomRuleError::ScriptFailsOnPlainRequest { .. })
                ),
                "{script}"
            );
            let engine = reload(&[script_row("block", script)]);
            assert_eq!(
                detail(&engine, hit.0, hit.1).as_deref(),
                Some("Custom rule 'r' matched"),
                "{script}"
            );
            assert_eq!(detail(&engine, miss.0, miss.1), None, "{script}");
            let failed = detail(&engine, failing.0, failing.1);
            assert!(
                failed.as_deref().is_some_and(|d| d.contains("fails closed")),
                "{script}: {failed:?}"
            );
        }
    }

    /// A script is an expression, so it cannot define a named function (`fn`
    /// is a statement); the functions a script defines are its closures, and
    /// scripts calling them, or a function by name through `Fn`, load.
    #[test]
    fn closures_load_and_named_functions_do_not_compile() {
        for script in [
            r#"(|p| p.starts_with("/api")).call(path)"#,
            r#"query.split("&").some(|p| p.starts_with("id="))"#,
            r#"Fn("contains").call(path, "api")"#,
        ] {
            assert_eq!(
                validate_settled(&create(serde_json::Value::Null, Some(script))),
                Ok(()),
                "{script}"
            );
            let engine = reload(&[script_row("block", script)]);
            assert!(detail(&engine, "/api/users", "id=1").is_some(), "{script}");
            assert_eq!(detail(&engine, "/", ""), None, "{script}");
        }
        assert!(matches!(
            validate_custom_rule(&create(
                serde_json::Value::Null,
                Some(r#"fn is_admin(p) { p == "/admin" } is_admin(path)"#)
            )),
            Err(CustomRuleError::Script(_))
        ));
    }

    /// The 23 scripts the round-2 review found to compile and to agree with
    /// 8a97424 still validate, for every action, load and give the same
    /// results.
    #[test]
    fn legitimate_scripts_validate_and_load() {
        let mut ctx = ctx_with("/api/users", "id=1&q=x");
        ctx.method = "POST".into();
        ctx.headers.insert("user-agent".into(), "Mozilla".into());
        ctx.headers.insert("referer".into(), "https://example.com/".into());
        ctx.headers.insert("content-type".into(), "application/json".into());
        ctx.content_length = 10;
        for (script, expected) in [
            (r#"ip == "198.51.100.7""#, true),
            (r#"path.starts_with("/api")"#, true),
            (r#"method == "POST""#, true),
            (r#"query.contains("id=")"#, true),
            (r#"host == "example.com""#, true),
            (r#"user_agent.contains("Mozilla")"#, true),
            (r#"referer.starts_with("https://")"#, true),
            (r#"content_type.contains("json")"#, true),
            (r"content_length > 5", true),
            (r#"query.split("&").some(|p| p.starts_with("id="))"#, true),
            (r#"query.split("&").some(|p| p == path)"#, false),
            (r#"query.split("&").map(|p| p.len()).len() == 2"#, true),
            (r#"`${method} ${path}` == "POST /api/users""#, true),
            (r#"switch method { "POST" => true, _ => false }"#, true),
            (r#"if path == "/api/users" { true } else { false }"#, true),
            (r"#{a: 1, path: 2}.path == 2", true),
            (r#"is_def_var("path")"#, true),
            (r#"path.split("/").contains("api")"#, true),
            (r#""api" in path"#, true),
            (r#"[method, path].contains("POST")"#, true),
            (r#"path.to_lower().len() > 0 && path.index_of("u") > 0"#, true),
            (r#"Fn("contains").call(path, "api")"#, true),
            (r#"query.split("&").filter(|p| p.contains(method)).len() == 0"#, true),
        ] {
            for action in ["block", "challenge", "log", "allow"] {
                assert_eq!(
                    validate_settled(&create_as(action, script)),
                    Ok(()),
                    "{action} {script}"
                );
            }
            let rule = from_db_rule(&script_row("block", script)).expect(script);
            let verdict = rule.script.as_ref().map(|s| s.eval(&ctx).map_err(|e| e.to_string()));
            assert_eq!(verdict, Some(Ok(expected)), "{script}");
        }
    }

    /// The validation run is an evaluation like any other, under the
    /// sandbox's limits and its `sleep`. A sandbox limit there is a failure
    /// like any other: a detecting rule is refused, an Allow rule accepted,
    /// and a stored Block rule fails closed.
    #[test]
    fn the_dry_run_runs_in_the_sandbox() {
        let built = r#"Fn("sl" + "eep").call(30) == ()"#;
        let started = Instant::now();
        assert_eq!(validate_settled(&create_as("block", built)), Ok(()));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );

        let limit = r"path.pad(2_000_000, 'x').len() > 0";
        assert!(matches!(
            validate_custom_rule(&create_as("block", limit)),
            Err(CustomRuleError::ScriptFailsOnPlainRequest { .. })
        ));
        assert_eq!(validate_settled(&create_as("allow", limit)), Ok(()));
        let failed = detail(&reload(&[script_row("block", limit)]), "/", "");
        assert!(
            failed.as_deref().is_some_and(|d| d.contains("fails closed")),
            "{failed:?}"
        );
    }

    /// Only a plain name written in the script is a missing name: not an
    /// operator applied to other types, not a closure (its name is
    /// generated), not a name request data builds. Those failures may depend
    /// on the request, so a detecting rule fails closed on them.
    #[test]
    fn only_names_written_in_the_script_are_refused() {
        for script in ["path - 1", r#"(|p| p == "/").call()"#, "Fn(method).call(path)"] {
            assert_eq!(validate_settled(&create_as("allow", script)), Ok(()), "{script}");
            assert!(
                matches!(
                    validate_custom_rule(&create_as("block", script)),
                    Err(CustomRuleError::ScriptFailsOnPlainRequest { .. })
                ),
                "{script}"
            );
            let failed = detail(&reload(&[script_row("block", script)]), "/", "");
            assert!(
                failed.as_deref().is_some_and(|d| d.contains("fails closed")),
                "{script}: {failed:?}"
            );
        }
    }

    /// A property some type has loads, and works; so does a property read
    /// from a value the request did not supply (`()`), which another request
    /// may supply as a map that has it.
    #[test]
    fn known_properties_and_missing_values_load() {
        let length = reload(&[script_row("block", "path.len > 3")]);
        assert_eq!(
            detail(&length, "/index.html", "page=1").as_deref(),
            Some("Custom rule 'r' matched")
        );
        assert_eq!(detail(&length, "/", ""), None);

        for script in [
            r#"path.split("/").get(2).len > 3"#,
            r#"#{"/admin": #{flag: true}}[path].flag"#,
        ] {
            assert_eq!(validate_settled(&create_as("allow", script)), Ok(()), "{script}");
            let engine = reload(&[script_row("allow", script)]);
            assert_eq!(detail(&engine, "/", ""), None, "{script}");
        }
        let segment = reload(&[script_row("allow", r#"path.split("/").get(2).len > 3"#)]);
        assert!(segment.check(&ctx_with("/x/admin", "")).is_some());
        let map = reload(&[script_row("allow", r#"#{"/admin": #{flag: true}}[path].flag"#)]);
        assert!(map.check(&ctx_with("/admin", "")).is_some());
    }

    /// R2-2: a rule skipped at load is named in the warning by id, name and
    /// action, with the reason in its own escaped field (R3-4), and its name
    /// cannot break the line.
    #[test]
    fn a_skipped_rule_is_named_in_the_warning() {
        let mut row = script_row("block", "path ==");
        row.name = "Block admin\nFAKE line".into();
        let error = from_db_rule(&row).map(|_| ()).expect_err("a syntax error");
        let logged = warnings(|| warn_not_loaded(&row, &error));
        assert_eq!(logged.lines().count(), 1, "{logged}");
        for part in [
            "Custom rule skipped at load, so it is not enforced ",
            "rule_id=00000000-0000-0000-0000-000000000000",
            r#"rule_name="Block admin\nFAKE line""#,
            r#"action="block""#,
            "reason=custom rule 00000000-0000-0000-0000-000000000000 has an invalid script: script is not a \
             valid expression",
        ] {
            assert!(logged.contains(part), "{part}: {logged}");
        }
    }

    // ── Round 4: failure classes (design 2026-12-10) ─────────────────────────

    /// Lines a `tracing` subscriber wrote while `f` ran on this thread.
    fn warnings(f: impl FnOnce()) -> String {
        #[derive(Clone, Default)]
        struct Lines(Arc<parking_lot::Mutex<Vec<u8>>>);
        impl std::io::Write for Lines {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let lines = Lines::default();
        let writer = lines.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, f);
        String::from_utf8(lines.0.lock().clone()).expect("UTF-8")
    }

    fn request(method: &str, path: &str, query: &str, content_type: &str, user_agent: &str) -> RequestCtx {
        let mut ctx = ctx_with(path, query);
        ctx.method = method.into();
        if !content_type.is_empty() {
            ctx.headers.insert("content-type".into(), content_type.into());
        }
        if !user_agent.is_empty() {
            ctx.headers.insert("user-agent".into(), user_agent.into());
        }
        ctx
    }

    fn create_as(action: &str, script: &str) -> CreateCustomRule {
        let mut rule = create(serde_json::Value::Null, Some(script));
        rule.action = Some(action.into());
        rule
    }

    /// [`validate_custom_rule`] for a script that takes far fewer steps than
    /// the validation bound: a `ScriptBudget` refusal can then only be the
    /// 50 ms wall bound hit while the test thread was descheduled, so it is
    /// retried (twice at most) instead of failing a loaded test run.
    fn validate_settled(rule: &CreateCustomRule) -> Result<(), CustomRuleError> {
        let mut result = validate_custom_rule(rule);
        for _ in 0..2 {
            if result != Err(CustomRuleError::ScriptBudget) {
                break;
            }
            result = validate_custom_rule(rule);
        }
        result
    }

    /// A stored rule, loaded as a reload loads it; panics if it is skipped.
    fn stored(action: &str, script: &str) -> CustomRulesEngine {
        let engine = CustomRulesEngine::new();
        let rule = from_db_rule(&script_row(action, script)).unwrap_or_else(|e| panic!("{script}: {e:#}"));
        engine.add_rule(rule);
        engine
    }

    fn verdict(engine: &CustomRulesEngine, ctx: &RequestCtx) -> Option<String> {
        engine.check(ctx).map(|m| m.result.detail)
    }

    const MATCHED: &str = "Custom rule 'r' matched";
    const FAILED_CLOSED: &str = "Custom rule 'r' matched: its script failed, so the rule fails closed";

    /// `f` run on another thread, or `None` if it does not finish within
    /// `limit` (a hung native call cannot be interrupted).
    fn within<T: Send + 'static>(limit: std::time::Duration, f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(limit).ok()
    }

    /// The fastest of three runs of `f`, so a test thread descheduled once
    /// does not fail a timing bound.
    fn fastest(mut f: impl FnMut()) -> std::time::Duration {
        (0..3)
            .map(|_| {
                let started = Instant::now();
                f();
                started.elapsed()
            })
            .min()
            .unwrap_or_default()
    }

    /// `script` on `ctx` returns `Ok(true)` (checked on another thread first,
    /// so a hang or a panic fails the test instead of stalling it) in under
    /// 50 ms.
    fn true_at_once(script: &str, ctx: &RequestCtx) {
        let compiled = RuleScript::compile(script).expect("valid script");
        let (first, request) = (compiled.clone(), ctx.clone());
        let outcome = within(std::time::Duration::from_secs(5), move || {
            first.eval(&request).map_err(|e| e.to_string())
        });
        assert_eq!(outcome, Some(Ok(true)), "{script}");
        let elapsed = fastest(|| assert!(matches!(compiled.eval(ctx), Ok(true)), "{script}"));
        assert!(elapsed < std::time::Duration::from_millis(50), "{script}: {elapsed:?}");
    }

    /// The nine Block scripts of the round-3 review (R3-1) and the request
    /// each one matched on v0.3.1.
    fn short_circuit_cases() -> Vec<(&'static str, RequestCtx)> {
        vec![
            (
                r#"query.contains("union") || query.contain("select")"#,
                request("GET", "/search", "q=1 union select 2", "", ""),
            ),
            (
                r#"path.ends_with(".php") || query.contain("cmd=")"#,
                request("GET", "/wp-login.php", "", "", ""),
            ),
            (
                r#"user_agent.contains("sqlmap") || user_agent.contain("nikto")"#,
                request("GET", "/", "", "", "sqlmap/1.7"),
            ),
            (
                r#"(method == "GET" && query.contain("debug")) || (method == "POST" && content_type.contains("xml"))"#,
                request("POST", "/api", "", "application/xml", ""),
            ),
            (
                r#"path.starts_with("/admin") || path.lenght > 2000"#,
                request("GET", "/admin/users", "", "", ""),
            ),
            (
                r#"path.contains("/.git/") || user_agent.contains()"#,
                request("GET", "/.git/config", "", "", ""),
            ),
            (
                r#"if path == "/" { query.contain("x") } else { path.contains("admin") }"#,
                request("GET", "/admin", "", "", ""),
            ),
            (
                r#"if path == "/" { 0 } else { path.contains("admin") }"#,
                request("GET", "/admin", "", "", ""),
            ),
            (
                r#"#{"/": "home", "/admin": #{locked: true}}[path].locked == true"#,
                request("GET", "/admin", "", "", ""),
            ),
        ]
    }

    /// T-1: a misspelt name that a request skips (`||`, a branch) does not
    /// cost the rule the requests it matched on v0.3.1: the rule loads and
    /// matches its attack request.
    #[test]
    fn short_circuited_misspellings_keep_matching_their_attacks() {
        for (script, attack) in short_circuit_cases() {
            let engine = stored("block", script);
            assert_eq!(verdict(&engine, &attack).as_deref(), Some(MATCHED), "{script}");
        }
    }

    /// T-2: on a request that reaches the misspelling (or gets a non-boolean
    /// result) the rule does not match, as on v0.3.1. The map lookup of the
    /// ninth script may depend on the request, so it fails closed (design
    /// 1.4, the first I2 residual).
    #[test]
    fn short_circuited_misspellings_do_not_match_plain_requests() {
        let cases = short_circuit_cases();
        let (map_lookup, plain) = cases.split_last().expect("nine cases");
        for (script, _) in plain {
            let engine = stored("block", script);
            for ctx in [ctx_with("/", ""), ctx_with("/index.html", "page=1")] {
                assert_eq!(verdict(&engine, &ctx), None, "{script} on {}?{}", ctx.path, ctx.query);
            }
        }
        let engine = stored("block", map_lookup.0);
        assert_eq!(verdict(&engine, &ctx_with("/", "")).as_deref(), Some(FAILED_CLOSED));
    }

    /// The unconditional misspellings of the round-3 review (`r3_typos_refused`).
    const TYPOS: [&str; 22] = [
        r#"path.startswith("/admin")"#,
        r#"query.contain("union")"#,
        "path.contains()",
        r#"type_of(path, 1) == "string""#,
        r#"path.starts_with("/a", 1)"#,
        "path.len(1) > 3",
        "path.lenght > 3",
        "query.length > 100",
        r#"method.to_upper == "GET""#,
        "path.Len > 3",
        r#"query.split("&").some(|p| p.lenght > 3)"#,
        r#"query.split("&").some(|p| p.contains())"#,
        r#"Fn("startswith").call(path, "/a")"#,
        r#"call(Fn("contains"), path)"#,
        r#"Fn("contains").curry(path).call()"#,
        r#"path.split("/").get() == "x""#,
        "content_length.len > 3",
        "is_def_var() ",
        "Fn() == ()",
        "path",
        "content_length",
        r#"query.split("&")"#,
    ];

    /// T-3: stored, the unconditional misspellings load and never match, as
    /// on v0.3.1. `content_length.len` is a type error (some type has `len`),
    /// so it fails closed (design 1.4).
    #[test]
    fn stored_misspellings_load_and_do_not_match() {
        let requests = [
            ctx_with("/", ""),
            request("GET", "/admin/x", "id=1&cmd=ls", "", "sqlmap"),
            request("POST", "/api/v1", "a=1", "application/json", "Mozilla"),
        ];
        for script in TYPOS {
            let engine = stored("block", script);
            let expected = (script == "content_length.len > 3").then_some(FAILED_CLOSED);
            for ctx in &requests {
                assert_eq!(verdict(&engine, ctx).as_deref(), expected, "{script} on {}", ctx.path);
            }
        }
    }

    /// T-4: a misspelt variable in a branch requests skip no longer costs a
    /// stored rule its working clause; validation still refuses it.
    #[test]
    fn stored_misspelt_variables_load_leniently() {
        let script = r#"path.contains("/admin") || paht == "x""#;
        let engine = stored("block", script);
        assert_eq!(verdict(&engine, &ctx_with("/admin", "")).as_deref(), Some(MATCHED));
        let logged = warnings(|| assert_eq!(verdict(&engine, &ctx_with("/", "")), None));
        assert!(logged.contains("class=\"missing_name\""), "{logged}");
        assert!(logged.contains("paht"), "{logged}");
        let refused = validate_custom_rule(&create(serde_json::Value::Null, Some(script)));
        assert!(matches!(refused, Err(CustomRuleError::Script(_))), "{refused:?}");
    }

    /// T-5: a closure that captures the variable it iterates fails whatever
    /// the request holds; it does not match, as on v0.3.1.
    #[test]
    fn data_races_do_not_match() {
        let engine = stored(
            "block",
            r#"query.split("&").filter(|x| query.split("&").filter(|y| y == x).len() > 1).len() > 0"#,
        );
        for query in ["", "a", "a&b&a"] {
            assert_eq!(verdict(&engine, &ctx_with("/", query)), None, "{query}");
        }
    }

    /// T-6: in a script that can produce a map, a property error may depend
    /// on the request, so it fails closed; a client cannot use one to skip a
    /// later clause.
    #[test]
    fn property_errors_in_map_capable_scripts_fail_closed() {
        let json = stored(
            "block",
            r#"parse_json(query).user.role == "admin" || query.contains("union")"#,
        );
        assert_eq!(
            verdict(&json, &ctx_with("/", r#"{"user":"x","p":"union"}"#)).as_deref(),
            Some(FAILED_CLOSED)
        );
        assert_eq!(
            verdict(&json, &ctx_with("/", r#"{"user":{"role":"admin"}}"#)).as_deref(),
            Some(MATCHED)
        );
        assert_eq!(verdict(&json, &ctx_with("/", r#"{"user":{"role":"x"}}"#)), None);

        let literal = stored(
            "block",
            r#"#{"/": "home", "/admin": #{locked: true}}[path].locked == true || query.contains("union")"#,
        );
        assert_eq!(
            verdict(&literal, &ctx_with("/", "union")).as_deref(),
            Some(FAILED_CLOSED)
        );
    }

    /// T-7: a result that is neither a boolean nor `()` is no match, for
    /// every action.
    #[test]
    fn non_boolean_results_do_not_match() {
        let block = stored("block", "path");
        assert_eq!(verdict(&block, &ctx_with("/", "")), None);
        assert_eq!(verdict(&block, &ctx_with("/admin", "")), None);
        let branch = stored("block", r#"if path == "/" { 0 } else { path.contains("admin") }"#);
        assert_eq!(verdict(&branch, &ctx_with("/", "")), None);
        assert_eq!(verdict(&branch, &ctx_with("/admin", "")).as_deref(), Some(MATCHED));
        let allow = stored("allow", "path");
        assert_eq!(verdict(&allow, &ctx_with("/", "")), None);
    }

    /// T-8: errors that request data causes still fail closed for detecting
    /// rules, and never make an Allow rule match.
    #[test]
    fn data_dependent_errors_still_fail_closed() {
        for (script, path, query) in [
            ("query.parse_int() > 5", "/", "abc"),
            (r#"path.split("/")[5] == "x""#, "/a", ""),
            ("parse_json(query).a.b == 1", "/", "{}"),
        ] {
            let ctx = ctx_with(path, query);
            assert_eq!(
                verdict(&stored("block", script), &ctx).as_deref(),
                Some(FAILED_CLOSED),
                "{script}"
            );
            assert_eq!(verdict(&stored("allow", script), &ctx), None, "{script}");
        }
    }

    /// T-10: `sleep` does nothing, however it is reached, so a script that
    /// calls it behaves as on v0.3.1 without holding the worker.
    #[test]
    fn sleep_does_nothing() {
        let engine = stored("block", r#"sleep(2) == () && path.contains("/admin")"#);
        for (path, expected) in [("/admin", Some(MATCHED)), ("/", None)] {
            let elapsed = fastest(|| assert_eq!(verdict(&engine, &ctx_with(path, "")).as_deref(), expected, "{path}"));
            assert!(elapsed < std::time::Duration::from_millis(50), "{path}: {elapsed:?}");
        }
        for script in [
            "sleep(1e300) == ()",
            "sleep(9223372036854775807) == ()",
            r#"Fn("sl" + "eep").call(30) == ()"#,
            r#"call(Fn("sleep"), 1e300) == ()"#,
            "(2).sleep() == ()",
            "2.sleep() == ()",
        ] {
            true_at_once(script, &ctx_with("/", ""));
        }
    }

    /// T-11: `pad` with an empty padding string returns, leaving the string as
    /// it is (Rhai's own `pad`, on 1.26 and 1.27, never returns); other padding is unchanged.
    #[test]
    fn padding_with_an_empty_string_returns() {
        for (script, query, path) in [
            (r#"path.pad(10, "") == () && path == "/""#, "", "/"),
            (r#"path.pad(10, query) == () && path == "/""#, "", "/"),
            (r#"path.pad(4, "ab") == () && path == "/aba""#, "", "/"),
            (r#"path.pad(3, "ab") == () && path == "/ab""#, "", "/"),
        ] {
            true_at_once(script, &ctx_with(path, query));
        }
        let err = script_error(r#"path.pad(2_000_000, "x") == ()"#, &ctx_with("/", ""));
        assert!(matches!(err, rhai::EvalAltResult::ErrorDataTooLarge(..)), "{err}");
    }

    /// T-12: a map literal as large as an array literal compiles, so a stored
    /// rule with a long map (v0.3.1 had no map limit) still loads; a map a
    /// request makes larger than that fails closed.
    #[test]
    fn large_map_literals_load() {
        let entries = (0..1_100)
            .map(|i| format!("\"/p{i}\": true"))
            .collect::<Vec<_>>()
            .join(", ");
        let engine = stored("block", &format!("#{{{entries}}}[path] == true"));
        assert_eq!(verdict(&engine, &ctx_with("/p7", "")).as_deref(), Some(MATCHED));
        assert_eq!(verdict(&engine, &ctx_with("/x", "")), None);

        let keys = (0..70_000).map(|i| format!("\"k{i}\":0")).collect::<Vec<_>>().join(",");
        let json = stored("block", "parse_json(query).k1 == 1");
        assert_eq!(
            verdict(&json, &ctx_with("/", &format!("{{{keys}}}"))).as_deref(),
            Some(FAILED_CLOSED)
        );
        assert_eq!(MAX_SCRIPT_MAP_LEN, 65_536);
        assert_eq!(SANDBOX.max_map_size(), 65_536);
    }

    /// T-13: a new detecting rule whose script fails on a plain `GET /` would
    /// block requests like it, so validation refuses it; an Allow rule's
    /// failure is no match, so it is accepted. Misspellings and non-boolean
    /// results are refused for every action.
    #[test]
    fn validation_refuses_detecting_scripts_that_fail_on_a_plain_request() {
        for script in [
            "query.parse_int() > 5",
            "path.chars().filter(|c| c == 'a').len() > 0",
            "content_length.len > 3",
        ] {
            for action in ["block", "challenge", "log"] {
                let refused = validate_custom_rule(&create_as(action, script)).map_err(|e| e.to_string());
                assert!(
                    refused
                        .as_ref()
                        .is_err_and(|e| e.contains("plain GET / request") && e.contains("Guard the failing call")),
                    "{action} {script}: {refused:?}"
                );
            }
            assert_eq!(validate_settled(&create_as("allow", script)), Ok(()), "{script}");
        }
        for script in TYPOS.iter().filter(|s| **s != "content_length.len > 3") {
            for action in ["block", "challenge", "log", "allow"] {
                assert!(
                    validate_custom_rule(&create_as(action, script)).is_err(),
                    "{action} {script}"
                );
            }
        }
    }

    /// The round-3 review's nested closures: about a million closure calls on
    /// any request, independent of its data.
    fn nested_closures(n: usize) -> String {
        format!(
            r#"blob({n}, 120).as_string().split("").map(|a| blob({n}, 120).as_string().split("").some(|b| false)).len() < 0"#
        )
    }

    /// The 51 further legitimate scripts of the round-3 review.
    const LEGITIMATE_EXTRA: [&str; 51] = [
        "path.len > 3",
        "path.len() > 3",
        "len(path) > 3",
        "path.is_empty()",
        "query.is_empty",
        r#"path.ends_with(".php") || path.ends_with(".bak")"#,
        r#"path.index_of("..") >= 0"#,
        r#"query.sub_string(0, 3) == "id=""#,
        r#"query.to_upper().contains("CMD")"#,
        r#"user_agent.to_lower().contains("sqlmap")"#,
        r#"path.split("/").len() > 3"#,
        r#"path.split("/").get(1) == "api""#,
        r#"path.split("/")[1] == "api""#,
        r#"content_type.split(";")[0] == "application/json""#,
        r#"method in ["POST", "PUT"]"#,
        r#"["POST", "PUT"].contains(method)"#,
        r#"ip.starts_with("198.51.") || ip.starts_with("10.")"#,
        r#"ip.split(".")[0].parse_int() == 198"#,
        "content_length >= 1_000",
        "content_length.to_string().len() > 3",
        r#"query.split("&").map(|p| p.split("=")[0]).contains("cmd")"#,
        r#"query.split("&").all(|p| p.len() < 100)"#,
        r#"query.split("&").reduce(|s, p| s + p.len(), 0) > 10"#,
        r#"query.split("&").index_of(|p| p.starts_with("cmd")) >= 0"#,
        r#"query.split("&").find(|p| p.starts_with("cmd")) != ()"#,
        "path.chars().filter(|c| c == '/').len() > 2",
        "path.contains('/')",
        r#"(path + "?" + query).contains("cmd")"#,
        "`${path}?${query}`.len() > 20",
        r#"Fn("starts_with").call(path, "/api")"#,
        r#"call(Fn("contains"), path, "api")"#,
        r#"Fn("contains").curry(path).call("api")"#,
        r#"type_of(path) == "string""#,
        r#"is_def_fn("x", 1) == false && content_length >= 0"#,
        r#"#{"/admin": true}[path] == true"#,
        "#{a: 1}.b == ()",
        r#"path.split("/").get(5) == ()"#,
        r#"switch method { "GET" | "HEAD" => false, _ => query.contains("cmd") }"#,
        r#"!path.starts_with("/static") && method != "GET""#,
        r#"query.split("&").some(|p| p in ["cmd=ls", "cmd=id"])"#,
        "query.parse_int() > 5",
        r#"parse_json(query).cmd == "x""#,
        r#"user_agent.split(" ").some(|t| t.starts_with("sqlmap"))"#,
        r#"referer.len() == 0 || referer.starts_with("https://example.com")"#,
        r#"host.ends_with(".internal")"#,
        "timestamp().elapsed >= 0.0",
        "max(content_length, 10) > 100",
        "abs(content_length - 2048) < 10",
        r#"query.split("&").filter(|p| p.len() > 0).map(|p| p.to_upper()).contains("CMD=LS")"#,
        "path.trim() == ()",
        r#"path.split("/").retain(|s| s != "") == () || true"#,
    ];

    /// T-14: the dry run at validation is bounded in steps (closure bodies
    /// included) and time; the legitimate scripts of rounds 2 and 3 validate.
    /// Three of them fail on a plain `GET /` and are refused as detecting
    /// rules (T-13); all of them validate as Allow rules.
    #[test]
    fn validation_is_bounded_and_accepts_legitimate_scripts() {
        let script = nested_closures(1024);
        let started = Instant::now();
        let refused = validate_custom_rule(&create(serde_json::Value::Null, Some(&script))).map_err(|e| e.to_string());
        let elapsed = started.elapsed();
        assert!(
            refused.as_ref().is_err_and(|e| e.contains("validation budget")),
            "{refused:?}"
        );
        assert!(elapsed < std::time::Duration::from_secs(2), "{elapsed:?}");

        let fails_on_a_plain_request = [
            "path.chars().filter(|c| c == '/').len() > 2",
            "query.parse_int() > 5",
            r#"parse_json(query).cmd == "x""#,
        ];
        for script in LEGITIMATE_EXTRA {
            assert_eq!(validate_settled(&create_as("allow", script)), Ok(()), "{script}");
            let as_block = validate_settled(&create_as("block", script));
            if fails_on_a_plain_request.contains(&script) {
                assert!(as_block.is_err(), "{script}");
            } else {
                assert_eq!(as_block, Ok(()), "{script}");
            }
        }
    }

    /// T-15: `parse_json` reads standard JSON only and never evaluates its
    /// input; a Block rule fails closed on input it cannot parse.
    #[test]
    fn parse_json_reads_json_only() {
        let script = RuleScript::compile("parse_json(query)").expect("valid script");
        for input in [r#"{"a": type_of(1)}"#, r#"{"a": sleep(1)}"#, r#"{"a": "x".pad(9, "")}"#] {
            let (compiled, ctx) = (script.clone(), ctx_with("/", input));
            let outcome = within(std::time::Duration::from_secs(5), move || {
                compiled.run(&ctx).map(|_| ()).map_err(|e| e.to_string())
            });
            assert!(outcome.as_ref().is_some_and(Result::is_err), "{input}: {outcome:?}");
            let ctx = ctx_with("/", input);
            let elapsed = fastest(|| assert!(script.run(&ctx).is_err(), "{input}"));
            assert!(elapsed < std::time::Duration::from_millis(50), "{input}: {elapsed:?}");
            let engine = stored("block", r#"parse_json(query).a == "x""#);
            assert_eq!(
                verdict(&engine, &ctx_with("/", input)).as_deref(),
                Some(FAILED_CLOSED),
                "{input}"
            );
        }
        let map = script.run(&ctx_with("/", r#"{"a":1}"#)).expect("JSON");
        assert!(map.is_map(), "{map:?}");
    }

    /// T-16: stored and client text cannot break a warning line.
    #[test]
    fn warnings_escape_stored_and_request_text() {
        let row = db_rule(serde_json::json!([
            {"field": "path\n2026-12-10T00:00:00Z ERROR forged line", "operator": "eq", "value": "x"}
        ]));
        let error = from_db_rule(&row).map(|_| ()).expect_err("an unknown field");
        let logged = warnings(|| warn_not_loaded(&row, &error));
        assert_eq!(logged.lines().count(), 1, "{logged}");
        assert!(logged.contains(r"path\n2026-12-10"), "{logged}");

        let mut row = script_row("block", r#"query.contains("union") || query.contain("select")"#);
        row.name = "Block admin\nFAKE line".into();
        let engine = CustomRulesEngine::new();
        engine.add_rule(from_db_rule(&row).expect("loads"));
        let logged = warnings(|| assert_eq!(engine.check(&ctx_with("/", "")).map(|_| ()), None));
        assert_eq!(logged.lines().count(), 1, "{logged}");
        assert!(logged.contains(r#"rule_name="Block admin\nFAKE line""#), "{logged}");
    }

    /// T-18 (the script half): the names that can make a map from nothing,
    /// and a map literal, make a script map-capable; nothing else does.
    #[test]
    fn map_capable_scripts_are_recognised() {
        for (script, capable) in [
            (r"parse_json(query).a == 1", true),
            ("get_fn_metadata_list().len() > 0", true),
            (r#"Fn("contains").call(path, "a")"#, true),
            ("#{a: 1}.a == 1", true),
            (r#"path.lenght > 3 && query.contains("x")"#, false),
            ("my_parse_json_x == 1 || Fnx == 1 || path.len > 3", false),
            (r#"query.split("&").some(|p| p.lenght > 3)"#, false),
        ] {
            let compiled = RuleScript::compile_stored(script).expect("compiles");
            assert_eq!(compiled.map_capable, capable, "{script}");
        }
        let words = identifiers(r#"path.lenght>3||"a b".contains(x_1)//Fn(""#);
        let mut sorted: Vec<&str> = words.iter().map(AsRef::as_ref).collect();
        sorted.sort_unstable();
        assert_eq!(sorted, ["Fn", "a", "b", "contains", "lenght", "path", "x_1"]);
    }

    /// T-19: loading never runs a script, so a slow script costs no load time.
    #[test]
    fn loading_does_not_run_the_script() {
        let row = script_row("block", &nested_closures(1024));
        let started = Instant::now();
        assert!(from_db_rule(&row).is_ok());
        let elapsed = started.elapsed();
        assert!(elapsed < std::time::Duration::from_millis(100), "{elapsed:?}");
    }

    /// T-20: the load skips a stored row only when it cannot be run as
    /// written; every other stored script loads.
    #[test]
    fn load_refusals_are_limited_to_rows_that_cannot_run() {
        let mut refused = vec![
            db_rule(serde_json::json!({"not": "a list"})),
            db_rule(serde_json::json!([{"field": "path", "operator": "regex", "value": "([unclosed"}])),
            script_row("block", &format!("user_agent == \"{}\"", "a".repeat(64 * 1024))),
            script_row("block", "path =="),
            script_row("block", r#"eval("true") || path == "/x""#),
        ];
        let mut blank_allow = script_row("allow", " ");
        blank_allow.conditions = serde_json::json!([{"field": "path", "operator": "eq", "value": "/x"}]);
        refused.push(blank_allow);
        for row in &refused {
            let error = from_db_rule(row).map(|_| ()).expect_err("refused");
            let logged = warnings(|| warn_not_loaded(row, &error));
            assert_eq!(logged.lines().count(), 1, "{logged}");
            assert!(
                logged.contains("Custom rule skipped at load, so it is not enforced"),
                "{logged}"
            );
        }
        for script in [
            r#"path.startswith("/admin")"#,
            r#"paht == "/admin""#,
            "path",
            r#"query.split("&").filter(|x| query.split("&").filter(|y| y == x).len() > 1).len() > 0"#,
        ] {
            assert!(from_db_rule(&script_row("block", script)).is_ok(), "{script}");
        }
    }

    // ── Round 5: doc comments in stored scripts (R4-1) ───────────────────────

    /// The requests of the round-4 doc-comment probe.
    fn doc_comment_requests() -> [RequestCtx; 4] {
        [
            ctx_with("/", ""),
            ctx_with("/wp-login.php", ""),
            request("GET", "/", "", "", "sqlmap/1.7"),
            ctx_with("/admin", ""),
        ]
    }

    /// R4-1: Rhai's `metadata` feature lexes `///` and `/**` as doc comments,
    /// which an expression refuses. Each spelling the round-4 review found
    /// loads, as on 8a97424, and gives the 8a97424 verdicts on the probe's
    /// requests (`doc_base_verdicts.tsv`), for Block and Allow alike.
    #[test]
    fn doc_comments_in_scripts_compile_as_plain_comments() {
        for (script, matched) in [
            (
                "/// Block admin probes\npath.contains(\"admin\")",
                [false, false, false, true],
            ),
            (
                "/** Block admin probes */ path.contains(\"admin\")",
                [false, false, false, true],
            ),
            ("/**/ path.contains(\"admin\")", [false, false, false, true]),
            (
                "path.contains(\"admin\") /// trailing note",
                [false, false, false, true],
            ),
            (
                "path.contains(\"admin\") ||\n/// second check\npath.contains(\"wp-login\")",
                [false, true, false, true],
            ),
            (
                "path.contains(\"admin\") || /** scanners */ user_agent.contains(\"sqlmap\")",
                [false, false, true, true],
            ),
            (
                "query.split(\"&\").some(|p| /** each */ p == \"admin\") || path.contains(\"admin\")",
                [false, false, false, true],
            ),
        ] {
            for action in ["block", "allow"] {
                let engine = stored(action, script);
                for (ctx, expected) in doc_comment_requests().iter().zip(matched) {
                    assert_eq!(
                        engine.check(ctx).is_some(),
                        expected,
                        "{action} {script:?} on {} {:?}",
                        ctx.path,
                        ctx.headers.get("user-agent")
                    );
                }
            }
            assert_eq!(validate_settled(&create_as("block", script)), Ok(()), "{script:?}");
        }
    }

    /// Text in a string literal is never read as a comment, before or after a
    /// doc comment, in any quoting.
    #[test]
    fn doc_comments_leave_string_literals_unchanged() {
        let engine = stored(
            "block",
            "path == \"///\" || /** note */ query == \"/**\" || /// note\n user_agent == #\"///\"# || \
             content_type == `/** ${\"///\"}`",
        );
        for (ctx, expected) in [
            (ctx_with("///", ""), true),
            (ctx_with("////", ""), false),
            (ctx_with("/x", "/**"), true),
            (ctx_with("/x", "/***"), false),
            (request("GET", "/x", "", "", "///"), true),
            (request("GET", "/x", "", "", "////"), false),
            (request("GET", "/x", "", "/** ///", ""), true),
            (request("GET", "/x", "", "/*** ///", ""), false),
            (ctx_with("/x", ""), false),
        ] {
            assert_eq!(
                engine.check(&ctx).is_some(),
                expected,
                "{} {} {:?}",
                ctx.path,
                ctx.query,
                ctx.headers
            );
        }
    }

    /// Doc comments after CRLF line ends, characters of several bytes,
    /// escapes and a closure are comments.
    #[test]
    fn doc_comments_after_any_text_on_their_line_are_comments() {
        for script in [
            "path.contains(\"admin\")\r\n/// crlf\r\n|| path == \"\\u4e2d\"",
            "path == \"\u{4e2d}\u{6587}\" || path.contains(\"admin\") /// after wide characters",
            "path == \"a\\\"///\" || path.contains(\"admin\") /** after an escaped quote */",
            "path == 'x' || path.contains(\"admin\") /// after a character literal",
            "[1, 2].len() == 2 && path.contains(\"admin\") /** after numbers */",
            "query.split(\"&\").some(|p| p == \"x\" /** in a closure, after code */) || path.contains(\"admin\")",
            "path.contains(\"admin\") /// one\n/// two\n/** three */ /** four */",
        ] {
            let engine = stored("block", script);
            assert!(engine.check(&ctx_with("/admin", "")).is_some(), "{script:?}");
            assert!(engine.check(&ctx_with("/", "")).is_none(), "{script:?}");
        }
    }

    /// Doc comments where Rhai expects a map property, a property name after
    /// `.` or `?.`, or a switch case: each loads as the plain comment it was
    /// on 8a97424 and gives the verdicts the plain comment gives.
    #[test]
    fn doc_comments_where_a_property_or_a_case_is_expected_compile_as_plain_comments() {
        for (script, matched) in [
            (
                "#{a: \"/admin\", /// the login page\n b: \"/wp-login.php\"}.b == path",
                [false, true, false, false],
            ),
            (
                "#{a: \"/admin\", /** login */ \"b\": \"/wp-login.php\", /// last\n}.values().contains(path)",
                [false, true, false, true],
            ),
            ("path./// its length\nlen() > 6", [false, true, false, false]),
            (
                "#{k: path}?./** the path */ k == \"/admin\"",
                [false, false, false, true],
            ),
            (
                "switch path { \"/admin\" => true, /// the login page\n \"/wp-login.php\" => true, _ => false }",
                [false, true, false, true],
            ),
            (
                "switch user_agent { /** scanners */ \"sqlmap/1.7\" => true, _ => path == \"/admin\" }",
                [false, false, true, true],
            ),
            (
                "switch path { \"/admin\" | /// login\n \"/wp-login.php\" => true, _ => false }",
                [false, true, false, true],
            ),
        ] {
            let plain = script.replace("///", "////").replace("/**", "/***");
            for action in ["block", "allow"] {
                let engine = stored(action, script);
                let read_plain = stored(action, &plain);
                for (ctx, expected) in doc_comment_requests().iter().zip(matched) {
                    let label = format!(
                        "{action} {script:?} on {} {:?}",
                        ctx.path,
                        ctx.headers.get("user-agent")
                    );
                    assert_eq!(read_plain.check(ctx).is_some(), expected, "plain: {label}");
                    assert_eq!(engine.check(ctx).is_some(), expected, "{label}");
                }
            }
            assert_eq!(validate_settled(&create_as("block", script)), Ok(()), "{script:?}");
        }
    }

    /// R5-1: the round-5 review's five aligned scripts put a misspelt
    /// variable or a duplicate key next to a `///` or `/**` in a string
    /// literal, after a lone CR, a back-tick string opened before a lone CR, or
    /// a raw string with a quote at a line end. They load unchanged, with the
    /// 8a97424 verdicts (`targeted_base_verdicts.tsv`), or, like the duplicate
    /// key that 8a97424 never compiled either, are refused. An Allow rule
    /// still does not match a path the Allow path gate refuses, such as `///`
    /// with its empty segments, whatever the rule says.
    #[test]
    fn errors_a_doc_comment_does_not_produce_change_no_string_literal() {
        let paths = ["///", "////", "/**", "/***", "k///", "k////", "q", "/"];
        let only = |i: usize| std::array::from_fn::<bool, 8, _>(|j| j == i);
        for (script, matched) in [
            (
                format!(
                    "user_agent == #\"x\"\n\"# || path == \"///\" ||\n{}paht == \"z\"",
                    " ".repeat(15)
                ),
                only(0),
            ),
            (
                format!(
                    "user_agent == #\"x\"\n\"# || path == \"/**\" ||\n{}paht == \"z\"",
                    " ".repeat(15)
                ),
                only(2),
            ),
            (
                format!(
                    "if path == \"q\" {{ // note\r{}paht == \"z\" }} else {{\n path == \"///\" }}",
                    " ".repeat(10)
                ),
                only(0),
            ),
            (
                format!(
                    "if path == \"q\" {{ user_agent == `\rx` ||{}paht == \"z\" }} else {{\n path == \"///\" }}",
                    " ".repeat(5)
                ),
                only(0),
            ),
        ] {
            assert!(RuleScript::compile_stored(&script).is_ok(), "{script:?}");
            for action in ["block", "allow"] {
                let engine = stored(action, &script);
                for (path, base) in paths.iter().zip(matched) {
                    let expected = base && (action == "block" || whitelist_path(path).is_some());
                    assert_eq!(
                        engine.check(&ctx_with(path, "")).is_some(),
                        expected,
                        "{action} {script:?} on {path}"
                    );
                }
            }
        }
        let duplicate = format!(
            "user_agent == #\"x\"\n\"# || #{{\"k///\": 1,\n{}\"k///\": 2}}[path] == 1",
            " ".repeat(10)
        );
        let refused = from_db_rule(&script_row("block", &duplicate))
            .map(|_| ())
            .map_err(|e| format!("{e:#}"));
        assert!(
            refused.as_ref().is_err_and(|e| e.contains("Duplicated property")),
            "{refused:?}"
        );
    }

    /// R6-1: a map literal with a key written twice, used as a switch case,
    /// after a lone CR or a raw string with a quote at a line end, as the
    /// round-6 review aligned them: the raw-string script, the two lone-CR
    /// scripts (with and without a third key that differs from the named one
    /// by one character), and the switch clauses of the five generated
    /// scripts that loaded changed. Rhai reads such a case as not a literal,
    /// so each script is refused at load and at validation, as 8a97424
    /// refused it, and never loads changed.
    #[test]
    fn switch_case_duplicate_keys_never_load() {
        let scripts = [
            format!(
                "user_agent == #\"x\"\n\"# || switch parse_json(query) {{ #{{\"k///\": 1,\n{}\"k///\": 2}} => true, \
                 _ => path == \"/x\" }}",
                " ".repeat(37)
            ),
            "path == \"a\" // c\r|| switch parse_json(query) { #{`k\n///x`: 1, `k\nzzzx`: 2,\n`k\n///x`: 3} => true, \
             _ => false }"
                .to_owned(),
            "path == \"a\" // c\r|| switch parse_json(query) { #{`k\n///x`: 1, `k\n@//x`: 2,\n`k\n///x`: 3} => true, \
             _ => false }"
                .to_owned(),
            "switch user_agent { #{\"x\\\"///\": 1, // c\r\"x\\\"\\\n///\": 2} => true, _ => user_agent == `\r中///文` }"
                .to_owned(),
            " // plain /// and /** 中\nswitch path { #{#\"é/**\"#: 1, // crlf ///\r\n // plain /// and /** 中\n /// c\r\
             \"é\\\n/**\": 2} => true, _ => path == \"${///}\" }"
                .to_owned(),
            " /* a /** nested */ /// b */  // c\rswitch user_agent { #{\"é\\x2F**\": 1,\n\"é\\\n/**\": 2} => true, _ => \
             user_agent == \"a/\\\n//b\" }"
                .to_owned(),
            " /// doc 中文\n /**/  /** multi\r\n line 😀 */ switch path { #{##\"/**/\"##: 1, // c\r // crlf ///\r\n\r\n`\n\
             /**/`: 2} => true, _ => path == #\"/**/\"# }"
                .to_owned(),
            "  // c\r\r\nswitch path { #{`\r\n/**`: 1, /*** long */  //// long\n\n`\r\n/**`: 2} => true, _ => path == \
             \"x\\\"///\" }"
                .to_owned(),
        ];
        for script in &scripts {
            let loaded = from_db_rule(&script_row("block", script))
                .map(|_| ())
                .map_err(|e| format!("{e:#}"));
            assert!(
                loaded.as_ref().is_err_and(|e| e.contains("literal expression")),
                "{script:?}: {loaded:?}"
            );
            let validated = validate_custom_rule(&create_as("block", script));
            assert!(
                matches!(&validated, Err(CustomRuleError::Script(e)) if e.contains("literal expression")),
                "{script:?}: {validated:?}"
            );
        }
    }

    /// Doc comments load wherever they stand and however many there are, as
    /// on 8a97424, and give the verdicts of their plain-comment twin: after a
    /// `\${` escape on their line, after a lone CR that ends a line comment or
    /// follows a back-tick, after a raw string with a quote at a line end,
    /// and 257 or 1,000 of them in one script.
    #[test]
    fn doc_comments_anywhere_and_in_any_number_are_comments() {
        let many = |n: usize| format!("{}path.contains(\"admin\")", "/// note\n".repeat(n));
        let scripts = [
            r#"`a\${b}` == path || path.contains("admin") /// note"#.to_owned(),
            "path == \"q\" // c\r/// after lone CR\n|| path.contains(\"admin\")".to_owned(),
            "user_agent == `\rx` || path.contains(\"admin\") /// note".to_owned(),
            "user_agent == #\"x\"\n\"# || path.contains(\"admin\") /// note".to_owned(),
            many(257),
            many(1_000),
        ];
        for script in &scripts {
            let twin = script.replace("///", "////");
            for action in ["block", "allow"] {
                let (engine, plain) = (stored(action, script), stored(action, &twin));
                for (path, expected) in [("/admin", true), ("/", false)] {
                    let ctx = ctx_with(path, "");
                    assert_eq!(engine.check(&ctx).is_some(), expected, "{action} {script:?} on {path}");
                    assert_eq!(
                        plain.check(&ctx).is_some(),
                        expected,
                        "twin: {action} {script:?} on {path}"
                    );
                }
            }
        }
        // A string result (class R): it loads and never matches.
        let string = r#"`\${\${\${\${\${` + "///" /// note"#;
        for action in ["block", "allow"] {
            let engine = stored(action, string);
            for path in ["/admin", "/", "///"] {
                assert!(engine.check(&ctx_with(path, "")).is_none(), "{action} on {path}");
            }
        }
        let row = script_row("block", &many(1_000));
        let started = Instant::now();
        assert!(from_db_rule(&row).is_ok());
        let elapsed = started.elapsed();
        assert!(elapsed < std::time::Duration::from_millis(100), "{elapsed:?}");
    }

    /// Rhai reads `///` and `/**` as plain comments: its `metadata` feature,
    /// which makes them doc comments that an expression refuses, is off. The
    /// engines are called directly, not through [`RuleScript`]. Any build of
    /// the test graph that turns `metadata` on (a dev-dependency, a member's
    /// feature, `--all-features`) fails here, and the release graph is a
    /// subset of the test graph; `deny.toml` bans the feature as well.
    #[test]
    fn rhai_reads_doc_comments_as_plain_comments() {
        let (bounded, bare) = (bounded_sandbox(), rhai::Engine::new());
        for engine in [&*SANDBOX, &*SANDBOX_LENIENT, &bounded, &bare] {
            for script in ["/// x\ntrue", "/** x */ true", "true /**/", "#{a: /// k\n 1}.a == 1"] {
                let compiled = engine.compile_expression(script).map(|_| ());
                assert!(compiled.is_ok(), "{script:?}: {compiled:?}");
            }
        }
    }

    /// The sandbox's function table is Rhai's own registry
    /// (`Engine::collect_fn_metadata`): one `name/arguments` line per
    /// registered function, sorted bytewise, equal to `sandbox_functions.txt`.
    /// The sandbox's `parse_json` and `to_json` stand beside Rhai's.
    ///
    /// A Rhai upgrade that changes the table changes this file. For each line
    /// that changes, read the function's signature in the Rhai source, then:
    ///
    /// 1. if it can return a map from arguments that are not maps, add its
    ///    name to the names that make a script map-capable
    ///    ([`RuleScript::parse`]);
    /// 2. if it is a by-value native function that can panic, sleep or call
    ///    back into the interpreter, shadow it in [`sandbox`];
    /// 3. run the missing-name tests again.
    ///
    /// The failure message holds the table as the new build sees it, ready to
    /// replace the file. Typed signatures come from a scratch crate outside
    /// this workspace that builds the same sandbox with Rhai's `metadata`
    /// feature, which stays out of this workspace's graph.
    #[test]
    fn the_function_table_is_rhai_s_own() {
        let mut table: Vec<String> = SANDBOX_FUNCTIONS
            .iter()
            .flat_map(|(name, arities)| arities.iter().map(move |n| format!("{name}/{n}")))
            .collect();
        table.sort();
        let expected: Vec<&str> = include_str!("sandbox_functions.txt").lines().collect();
        assert_eq!(table, expected, "the table this build sees:\n{}\n", table.join("\n"));
        for entry in ["parse_json/1", "to_json/1"] {
            assert_eq!(table.iter().filter(|e| *e == entry).count(), 2, "{entry}");
        }
        assert!(table.len() > 800, "{}", table.len());
    }

    /// The table from Rhai's registry still tells a missing name (no match)
    /// from an error the data causes (a detecting rule fails closed).
    #[test]
    fn the_table_still_separates_missing_names_from_type_errors() {
        let misspelt = stored("block", r#"path.startswith("/a")"#);
        assert_eq!(verdict(&misspelt, &ctx_with("/a", "")), None);
        // `contains` takes two arguments, only not an integer and a string.
        let wrong_type = stored(
            "block",
            r#"parse_json(query).a.contains("x") || query.contains("union")"#,
        );
        assert_eq!(
            verdict(&wrong_type, &ctx_with("/", r#"{"a":1,"u":"union"}"#)).as_deref(),
            Some(FAILED_CLOSED)
        );
        let script = r#"to_jsn(#{}) == "" || path == "/x""#;
        assert_eq!(verdict(&stored("block", script), &ctx_with("/x", "")), None);
        assert_eq!(
            validate_custom_rule(&create_as("block", script)),
            Err(CustomRuleError::ScriptFunction("to_jsn".into()))
        );
    }

    /// `parse_json` reads strict JSON and never evaluates its input, and
    /// `to_json` writes standard JSON, by every spelling a script can call
    /// them with: the sandbox registers both, so the results do not depend on
    /// Rhai's features. Each line is the result with Rhai's `metadata`
    /// feature (`parse-json-m126.txt` of the round-7 probes, equal to
    /// `parse-json-n126.txt`).
    #[test]
    fn parse_json_is_strict_in_every_spelling() {
        const EXPECTED: &str = include_str!("parse_json_cases.txt");
        let mut lines = Vec::new();
        for spelling in [
            "parse_json(query)",
            "query.parse_json()",
            "Fn(\"parse_json\").call(query)",
            "call(Fn(\"parse_\" + \"json\"), query)",
            "[query].map(\"parse_json\")[0]",
            "[query].map(\"parse_\" + \"json\")[0]",
            "query.parse_json().to_json()",
            "to_json(parse_json(query))",
        ] {
            let script = RuleScript::compile(spelling).expect("compiles");
            for input in [
                r#"{"a": type_of(1)}"#,
                r#"{"a": 1 + 1}"#,
                r#"{"a": sleep(1e300)}"#,
                r#"{"a":1,"b":[1,2.5,"x",null,true],"c":{"d":"\u001b\/"}}"#,
                r#"{"a":1,"a":2}"#,
                "[1,2]",
                "18446744073709551615",
                "{'a': 1}",
            ] {
                let result = match script.run(&ctx_with("/", input)) {
                    Ok(value) => format!("ok {}:{value:?}", value.type_name()),
                    Err(error) => format!("err {}", error.to_string().replace('\n', " | ")),
                };
                lines.push(format!("{spelling} <- {input}: {result}"));
            }
        }
        let got = lines.join("\n") + "\n";
        assert_eq!(got, EXPECTED);
    }

    /// Xorshift: one seed, the same scripts on every run.
    struct Rng(u64);

    impl Rng {
        fn pick(&mut self, n: usize) -> usize {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            usize::try_from(x % u64::try_from(n.max(1)).unwrap()).unwrap()
        }

        fn choose<T: Copy + Default>(&mut self, items: &[T]) -> T {
            items.get(self.pick(items.len())).copied().unwrap_or_default()
        }
    }

    /// A generated script (the round-5 and round-6 reviews' generator), with
    /// the byte offset of every doc-comment opener written into it.
    #[derive(Default)]
    struct Generated {
        src: String,
        openers: Vec<usize>,
        /// The decoded keys of its switch cases' maps.
        keys: Vec<String>,
        /// Holds a switch case Rhai may refuse: a case or a map key written
        /// twice, or a case that is not a constant.
        refusable: bool,
    }

    impl Generated {
        const VALUES: [&'static str; 12] = [
            "///",
            "/**",
            "a///b",
            "/** x */",
            "\u{4e2d}///\u{6587}",
            "x\"///",
            "\\///",
            "/**/",
            "\u{e9}/**",
            "${///}",
            "q/**/z",
            "\u{1F600}///",
        ];

        fn new(rng: &mut Rng, drift: bool) -> Self {
            let mut g = Self::default();
            if rng.pick(2) == 0 {
                g.sep(rng, drift);
            }
            for i in 0..=rng.pick(4) {
                if i > 0 {
                    g.sep(rng, drift);
                    g.push("||");
                    g.sep(rng, drift);
                }
                g.clause(rng, drift);
                // A misspelt variable on a line of its own: where Rhai's line
                // count drifts, an error points at the line before or after.
                if drift && rng.pick(3) == 0 {
                    g.push(" ||\n");
                    g.push(&" ".repeat(rng.pick(24)));
                    g.push("paht == \"z\"");
                }
            }
            if rng.pick(3) == 0 {
                g.push(" || paht == \"z\"");
            }
            if rng.pick(2) == 0 {
                g.sep(rng, drift);
            }
            g
        }

        /// The source with every opener the generator wrote made plain
        /// (`///` to `////`, `/**` to `/***`): the script as Rhai without its
        /// `metadata` feature, and 8a97424, read it whatever the features.
        fn twin(&self) -> String {
            let mut twin = self.src.clone();
            for &at in self.openers.iter().rev() {
                let plain = if self.src.get(at..).is_some_and(|rest| rest.starts_with("///")) {
                    '/'
                } else {
                    '*'
                };
                twin.insert(at + 2, plain);
            }
            twin
        }

        fn push(&mut self, s: &str) {
            self.src.push_str(s);
        }

        fn opener(&mut self, before: &str, comment: &str, after: &str) {
            self.push(before);
            self.openers.push(self.src.len());
            self.push(comment);
            self.push(after);
        }

        fn sep(&mut self, rng: &mut Rng, drift: bool) {
            for _ in 0..=rng.pick(3) {
                match rng.pick(if drift { 18 } else { 16 }) {
                    0 => self.push(" "),
                    1 => self.push("\t"),
                    2 => self.push("\n"),
                    3 => self.push("\r\n"),
                    4 => self.push(" // plain /// and /** \u{4e2d}\n"),
                    5 => self.push(" // crlf ///\r\n"),
                    6 => self.push(" /* a /** nested */ /// b */ "),
                    7 => self.push(" /* \u{4e2d}\u{6587} \u{2713} \n /** */ */ "),
                    8 => self.opener(" ", "/// doc \u{4e2d}\u{6587}", "\n"),
                    9 => self.opener(" ", "/// doc", "\r\n"),
                    10 => self.opener(" ", "/** doc \u{2713} */", " "),
                    11 => self.opener(" ", "/**/", " "),
                    12 => self.opener(" ", "/** multi\r\n line \u{1F600} */", " "),
                    13 => self.push(" //// long\n"),
                    14 => self.push(" /*** long */ "),
                    15 => self.opener("\t", "///", "\n"),
                    16 => self.push(" // c\r"),
                    _ => self.opener(" ", "/// c", "\r"),
                }
            }
        }

        /// Write `value` as a string literal; `false` when the literal is not
        /// a constant (it interpolates).
        fn lit(&mut self, rng: &mut Rng, drift: bool, value: &str) -> bool {
            let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
            let raw = !value.contains("\"#");
            let tick = !value.contains('`');
            match rng.pick(if drift { 10 } else { 8 }) {
                1 => {
                    let encoded = escaped
                        .replacen('/', "\\x2F", 1)
                        .replace('\u{4e2d}', "\\u4E2D")
                        .replace('\u{1F600}', "\\U0001F600");
                    self.push(&format!("\"{encoded}\""));
                }
                2 => {
                    // A line continuation at a character boundary.
                    let cut = escaped
                        .char_indices()
                        .map(|(i, _)| i)
                        .filter(|&i| {
                            i > 0
                                && escaped
                                    .get(i..)
                                    .is_some_and(|rest| !rest.starts_with(char::is_whitespace))
                                && escaped.get(..i).is_some_and(|head| !head.ends_with('\\'))
                        })
                        .nth(rng.pick(2));
                    match cut.and_then(|i| Some((escaped.get(..i)?, escaped.get(i..)?))) {
                        Some((head, rest)) => self.push(&format!("\"{head}\\\n{rest}\"")),
                        None => self.push(&format!("\"{escaped}\"")),
                    }
                }
                3 if raw => self.push(&format!("#\"{value}\"#")),
                4 if raw => self.push(&format!("##\"{value}\"##")),
                5 if tick => {
                    let lead = rng.choose(&["\n", "\r\n", ""]);
                    self.push(&format!("`{lead}{}`", value.replace("${", "\\${")));
                }
                6 => {
                    self.push("`${");
                    self.sep(rng, drift);
                    self.push(&format!("\"{escaped}\""));
                    self.sep(rng, drift);
                    self.push("}`");
                    return false;
                }
                7 if tick && !value.contains("${") && value.starts_with('/') => {
                    self.push("`/${");
                    self.sep(rng, drift);
                    self.push(&format!("\"{}\"}}`", escaped.get(1..).unwrap_or_default()));
                    return false;
                }
                8 if raw => self.push(&format!("#\"{value}\"\n\"#")),
                9 if tick && !value.contains("${") => self.push(&format!("`\r{value}`")),
                _ => self.push(&format!("\"{escaped}\"")),
            }
            true
        }

        /// A map key: a plain, escaped or raw string literal.
        fn key(&mut self, rng: &mut Rng, drift: bool, value: &str) {
            let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
            match rng.pick(if drift { 4 } else { 3 }) {
                1 if !value.contains("\"#") => self.push(&format!("#\"{value}\"#")),
                2 => self.push(&format!("\"{}\"", escaped.replacen('/', "\\x2F", 1))),
                3 if !value.contains("\"#") => {
                    self.push(&format!("#\"{value}\"\n\"#"));
                    self.keys.push(format!("{value}\"\n"));
                    return;
                }
                _ => self.push(&format!("\"{escaped}\"")),
            }
            self.keys.push(value.to_owned());
        }

        fn clause(&mut self, rng: &mut Rng, drift: bool) {
            let value = rng.choose(&Self::VALUES);
            let field = rng.choose(&["path", "query", "user_agent"]);
            match rng.pick(7) {
                0 | 1 => {
                    self.push(field);
                    self.sep(rng, drift);
                    self.push("==");
                    self.sep(rng, drift);
                    self.lit(rng, drift, value);
                }
                2 => {
                    self.push("query.split(\"&\").some(|p|");
                    self.sep(rng, drift);
                    self.push("p ==");
                    self.sep(rng, drift);
                    self.lit(rng, drift, value);
                    self.sep(rng, drift);
                    self.push(")");
                }
                3 => {
                    self.push("#{k:");
                    self.sep(rng, drift);
                    self.lit(rng, drift, value);
                    self.sep(rng, drift);
                    self.push(&format!("}}.k == {field}"));
                }
                4 => {
                    self.push("(");
                    self.sep(rng, drift);
                    self.push(&format!("{field} == "));
                    self.lit(rng, drift, value);
                    self.sep(rng, drift);
                    self.push(")");
                }
                5 => self.switch_on_string(rng, drift, field),
                _ => self.switch_on_map(rng, drift),
            }
        }

        /// `switch field { case | case => true, ..., _ => false }`, with
        /// comments at the case positions and around `|`.
        fn switch_on_string(&mut self, rng: &mut Rng, drift: bool, field: &str) {
            self.push(&format!("switch {field} {{"));
            let mut used = Vec::new();
            for arm in 0..=rng.pick(2) {
                if arm > 0 {
                    self.push(",");
                }
                for alternative in 0..=rng.pick(1) {
                    self.sep(rng, drift);
                    if alternative > 0 {
                        self.push("|");
                        self.sep(rng, drift);
                    }
                    let value = rng.choose(&Self::VALUES);
                    self.refusable |= used.contains(&value);
                    used.push(value);
                    self.refusable |= !self.lit(rng, drift, value);
                }
                self.sep(rng, drift);
                self.push("=> true");
            }
            self.push(",");
            self.sep(rng, drift);
            self.push("_ => false }");
        }

        /// `switch parse_json(query) { #{key: 1, ...} => true, _ => false }`,
        /// with comments around the keys.
        fn switch_on_map(&mut self, rng: &mut Rng, drift: bool) {
            self.push("switch parse_json(query) {");
            self.sep(rng, drift);
            self.push("#{");
            let mut used = Vec::new();
            for entry in 0..=rng.pick(2) {
                if entry > 0 {
                    self.push(",");
                }
                self.sep(rng, drift);
                let value = rng.choose(&Self::VALUES);
                self.refusable |= used.contains(&value);
                used.push(value);
                self.key(rng, drift, value);
                self.push(": 1");
            }
            self.sep(rng, drift);
            self.push("}");
            self.sep(rng, drift);
            self.push("=> true,");
            self.sep(rng, drift);
            self.push("_ => false }");
        }

        /// The requests the script and its twin are compared on: every value
        /// and its plain-opener spelling as the path, `/`, and for the map
        /// cases, a JSON query that names each key or its plain spelling, and
        /// one that names every key.
        fn requests(&self) -> Vec<RequestCtx> {
            let plain = |s: &str| s.replace("///", "////").replace("/**", "/***");
            let mut requests: Vec<RequestCtx> = Self::VALUES
                .iter()
                .flat_map(|value| [ctx_with(value, ""), ctx_with(&plain(value), "")])
                .chain([ctx_with("/", "")])
                .collect();
            let json = |keys: &[String]| {
                let entries: Vec<String> = keys
                    .iter()
                    .map(|k| format!("{}:1", serde_json::to_string(k).unwrap()))
                    .collect();
                format!("{{{}}}", entries.join(","))
            };
            for key in &self.keys {
                requests.push(ctx_with("/", &json(std::slice::from_ref(key))));
                requests.push(ctx_with("/", &json(&[plain(key)])));
            }
            if !self.keys.is_empty() {
                requests.push(ctx_with("/", &json(&self.keys)));
            }
            requests
        }
    }

    /// A Block rule's verdict: a match, or a failure other than a missing
    /// name (fail closed).
    fn blocks(script: &RuleScript, ctx: &RequestCtx) -> bool {
        matches!(script.outcome(ctx), Outcome::Verdict(true) | Outcome::Failed(_))
    }

    /// R5-1 and R6-1, generated: scripts that mix doc comments with
    /// look-alikes in strings of every quoting, plain and nested comments,
    /// escapes, CRLF, characters of several bytes, misspelt variables and
    /// switch cases (strings, and maps with their keys), where every other
    /// script also holds the line-count drift sources (a lone CR, a raw
    /// string with a quote at a line end) and some a `\${` escape. Each is
    /// compared with its twin, the same source with every doc-comment opener
    /// made plain, as 8a97424 read it: it loads if and only if its twin loads,
    /// with the same Block verdicts; and it loads unless it has a switch case
    /// written twice, a map key written twice, or a case that is not a
    /// constant.
    #[test]
    fn generated_scripts_read_doc_comments_as_plain_comments() {
        const SCRIPTS: usize = 2_000;
        let mut rng = Rng(7);
        let mut both_loaded = 0usize;
        for n in 0..SCRIPTS {
            let g = Generated::new(&mut rng, n % 2 == 1);
            let twin = g.twin();
            let (script, plain) = (RuleScript::compile_stored(&g.src), RuleScript::compile_stored(&twin));
            assert_eq!(script.is_ok(), plain.is_ok(), "{:?}: {script:?}", g.src);
            assert!(script.is_ok() || g.refusable, "refused: {:?}: {script:?}", g.src);
            if let (Ok(script), Ok(plain)) = (script, plain) {
                both_loaded += 1;
                for ctx in g.requests() {
                    assert_eq!(
                        blocks(&script, &ctx),
                        blocks(&plain, &ctx),
                        "{:?} on {:?} {:?}",
                        g.src,
                        ctx.path,
                        ctx.query
                    );
                }
            }
        }
        assert!(both_loaded > SCRIPTS / 2, "{both_loaded}");
    }

    /// A panic inside the scripting library is contained: [`contain_panic`]
    /// catches it, the runtime error it becomes is a failure (class D), and a
    /// Block rule fails closed on it while an Allow rule does not match; both
    /// count it (the warning's rate limit records it). The test function
    /// takes no argument, which keeps it out of the frame Rhai 1.26 aborts in.
    #[test]
    fn panics_in_the_scripting_library_are_contained() {
        let mut engine = sandbox(true);
        engine.register_fn("boom", || -> bool { panic!("boom") });
        let caught = contain_panic(|| engine.eval_expression::<bool>("boom() || true"));
        assert!(matches!(caught, Err(ScriptPanic)), "{caught:?}");

        let panicked = || {
            Err(Box::new(rhai::EvalAltResult::ErrorRuntime(
                SCRIPT_PANICKED.into(),
                rhai::Position::NONE,
            )))
        };
        for (action, expected) in [
            ("block", Verdict::FailedClosed),
            ("challenge", Verdict::FailedClosed),
            ("log", Verdict::FailedClosed),
            ("allow", Verdict::NoMatch),
        ] {
            let rule = from_db_rule(&script_row(action, r#"path == "/""#)).expect("loads");
            let script = rule.script.as_ref().expect("a script");
            let outcome = script.classify(panicked());
            assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
            assert_eq!(CustomRulesEngine::settle(&rule, script, &outcome), expected, "{action}");
            assert_ne!(
                script.failures.last_ms.load(Ordering::Relaxed),
                FailureLog::NEVER,
                "{action}: not counted"
            );
        }
    }

    /// Rhai issue #1190: a closure that reads the request field its array was
    /// built from. Rhai 1.27 reports a data race; Rhai 1.26 panics, and the
    /// panic is caught. A new rule is refused for every action either way,
    /// and a stored Block rule returns: no match (a missing name) on 1.27,
    /// fail closed (a failure) on 1.26.
    #[test]
    fn a_closure_over_its_own_field_is_refused_or_contained() {
        for action in ["block", "challenge", "log", "allow"] {
            let result = validate_custom_rule(&create_as(
                action,
                r#"path.split("/").dedup(|x| path.contains(x)) == ()"#,
            ));
            assert!(
                matches!(
                    result,
                    Err(CustomRuleError::ScriptDataRace | CustomRuleError::ScriptPanicked)
                ),
                "{action}: {result:?}"
            );
        }
        let engine = stored("block", r#"query.split("&").dedup(|x| query.contains(x)) == ()"#);
        let got = verdict(&engine, &ctx_with("/", "a&b"));
        assert!(got.is_none() || got.as_deref() == Some(FAILED_CLOSED), "{got:?}");
    }
}
