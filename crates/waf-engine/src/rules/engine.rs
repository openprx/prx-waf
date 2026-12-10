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
//! disabled, `sleep` fails, and `print` / `debug` output is discarded. Strict
//! variables are on: a name other than the request fields is a compile error.
//! A `()` result (an `if` without `else`) is `false`. The
//! operation limit does not count the calls a closure makes for each element
//! (`filter`, `some`, `map`, ...), so such a script's time grows with the
//! arrays it builds, each at most [`MAX_SCRIPT_ARRAY_LEN`] elements. A new
//! rule's script is at most [`MAX_SCRIPT_BYTES`] ([`validate_custom_rule`]); a
//! stored one loads up to [`MAX_STORED_SCRIPT_BYTES`]. Scripts read the raw
//! fields.
//!
//! When a rule is validated or loaded, its script also runs once on a plain
//! `GET /` request. Rhai looks a call or a property up only when it makes it,
//! so a misspelling compiles. A script is refused when that run calls a
//! function name no function has (`path.startswith`), calls a function with
//! a number of arguments no function of that name takes (`path.contains()`),
//! reads a property no type has (`path.lenght`), or returns something other
//! than a boolean or `()`, since it would fail on every request. Other
//! failures of that run may depend on the request and are accepted.
//!
//! A script that fails at run time (a sandbox limit, an error the request data
//! causes, or a result that is neither a boolean nor `()`) makes a Block,
//! Challenge or Log rule match, so a request cannot switch a detecting rule
//! off; an Allow rule whose script fails does not match. Every failure is counted (`custom_rule` / `script_failure` in
//! `prxwaf_budget_events_total`) and logged at most once a minute per rule.

use std::borrow::Cow;
use std::cell::OnceCell;
use std::collections::HashMap;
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

/// Largest object map a script may produce.
const MAX_SCRIPT_MAP_LEN: usize = 1024;

/// One script-failure warning per rule per this interval.
const SCRIPT_WARN_INTERVAL_MS: u64 = 60_000;

/// Longest excerpt of a script error a warning carries, in bytes.
const ERROR_EXCERPT_BYTES: usize = 256;

/// The error a script gets from `sleep`.
const SLEEP_UNAVAILABLE: &str = "sleep is not available in custom-rule scripts";

/// The one Rhai engine that compiles and evaluates every rule script, so the
/// limits a script was validated under are the limits it runs under.
static SANDBOX: LazyLock<rhai::Engine> = LazyLock::new(|| {
    let mut engine = rhai::Engine::new();
    engine.set_max_operations(MAX_SCRIPT_OPERATIONS);
    engine.set_max_call_levels(16);
    engine.set_max_expr_depths(64, 32);
    engine.set_max_string_size(MAX_SCRIPT_STRING_BYTES);
    engine.set_max_array_size(MAX_SCRIPT_ARRAY_LEN);
    engine.set_max_map_size(MAX_SCRIPT_MAP_LEN);
    // A name that is not a request field (a typo such as `paht`) is a compile
    // error, refused by validation and at load, instead of a run-time error on
    // every request that would make a detecting rule match everything.
    engine.set_strict_variables(true);
    // `eval` would parse request data as code on every request.
    engine.disable_symbol("eval");
    // `sleep` from Rhai's core package holds the worker thread for as long as
    // the script asks, outside the operation limit, and `sleep(1e300)` panics.
    // These overloads shadow both forms however they are reached, by name or
    // through `Fn("sleep")`; `disable_symbol` does not apply to a function.
    engine.register_fn("sleep", |_: rhai::INT| -> Result<(), Box<rhai::EvalAltResult>> {
        Err(SLEEP_UNAVAILABLE.into())
    });
    engine.register_fn("sleep", |_: rhai::FLOAT| -> Result<(), Box<rhai::EvalAltResult>> {
        Err(SLEEP_UNAVAILABLE.into())
    });
    // `print` and `debug` write to stdout by default: one line per request,
    // outside the log pipeline and its rate limits.
    engine.on_print(|_| {});
    engine.on_debug(|_, _, _| {});
    engine
});

/// Every function the sandbox has, by name, with the numbers of arguments
/// its signatures take: Rhai's standard packages and the `sleep` overloads
/// above. Operators such as `-` and property getters such as `get$len` are
/// among them.
static SANDBOX_FUNCTIONS: LazyLock<HashMap<String, Vec<usize>>> = LazyLock::new(|| {
    let mut functions: HashMap<String, Vec<usize>> = HashMap::new();
    for signature in SANDBOX.gen_fn_signatures(true) {
        if let Some((name, arguments)) = parse_call(&signature) {
            functions.entry(name.to_owned()).or_default().push(arguments);
        }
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

/// The name and the number of arguments in a function signature, as
/// `gen_fn_signatures` writes it (`name(a: T, b: U) -> R`) or as a
/// "function not found" error does (`name (T, U)`). A type may itself hold
/// `()`, `<..>` or `[..]`. `None` for a bare name.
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
/// data quoted in a script error cannot start a forged line, and the result is
/// cut to at most [`ERROR_EXCERPT_BYTES`].
fn log_excerpt(text: &str) -> String {
    let mut out = String::with_capacity(text.len().min(ERROR_EXCERPT_BYTES));
    for c in text.chars() {
        let mark = out.len();
        if c.is_ascii_graphic() || c == ' ' {
            out.push(c);
        } else {
            out.extend(c.escape_default());
        }
        if out.len() > ERROR_EXCERPT_BYTES {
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

/// A rule's Rhai condition expression, compiled once when the rule is loaded.
#[derive(Debug, Clone)]
pub struct RuleScript {
    ast: Arc<rhai::AST>,
    failures: Arc<FailureLog>,
}

impl RuleScript {
    /// Compile a new rule's script as a sandboxed Rhai expression.
    ///
    /// Refuses a source longer than [`MAX_SCRIPT_BYTES`] before parsing it.
    pub fn compile(source: &str) -> Result<Self, CustomRuleError> {
        if source.len() > MAX_SCRIPT_BYTES {
            return Err(CustomRuleError::ScriptTooLong { len: source.len() });
        }
        Self::parse(source)
    }

    /// Compile a stored rule's script at load. Refuses a source longer than
    /// [`MAX_STORED_SCRIPT_BYTES`] before parsing it.
    fn compile_stored(source: &str) -> Result<Self, CustomRuleError> {
        if source.len() > MAX_STORED_SCRIPT_BYTES {
            return Err(CustomRuleError::StoredScriptTooLong { len: source.len() });
        }
        Self::parse(source)
    }

    fn parse(source: &str) -> Result<Self, CustomRuleError> {
        #[cfg(test)]
        PARSES.with(|c| c.set(c.get() + 1));
        // Strict variables: the request fields are the only names a script may
        // read. They are declared as variables, not constants, so the
        // optimizer does not fold these placeholder values into the script.
        let mut fields = rhai::Scope::new();
        for name in SCRIPT_VARIABLES {
            fields.push_dynamic(name, rhai::Dynamic::UNIT);
        }
        let ast = SANDBOX
            .compile_expression_with_scope(&fields, source)
            .map_err(|e| CustomRuleError::Script(e.to_string()))?;
        Ok(Self {
            ast: Arc::new(ast),
            failures: Arc::new(FailureLog::new()),
        })
    }

    /// Run the compiled expression against the raw request fields.
    fn run(&self, ctx: &RequestCtx) -> Result<rhai::Dynamic, Box<rhai::EvalAltResult>> {
        let mut scope = request_scope(ctx);
        SANDBOX.eval_ast_with_scope::<rhai::Dynamic>(&mut scope, &self.ast)
    }

    /// Evaluate the compiled expression against the raw request fields.
    ///
    /// `()` (an `if` without `else` whose condition is false) is `false`;
    /// any other result that is not a boolean is an error.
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

    /// Run the script once on [`dry_run_request`], a plain `GET /`, and refuse
    /// it when it fails there in a way no request can change ([`Self::always_fails`])
    /// or when its result is neither a boolean nor `()`.
    ///
    /// Any other failure may depend on the request and is accepted: a known
    /// function called with as many arguments as it takes but of other types
    /// (a method on the `()` a missing value gives), an index out of range, a
    /// sandbox limit. Such a script fails, closed for a detecting rule, on the
    /// requests that make it fail. The run is bounded like every evaluation,
    /// and it is not counted or logged as a script failure.
    fn dry_run(&self, source: &str) -> Result<(), CustomRuleError> {
        match self.run(&dry_run_request()) {
            Ok(value) if value.is_unit() || value.is_bool() => Ok(()),
            Ok(value) => Err(CustomRuleError::ScriptResult(value.type_name())),
            Err(error) => self.always_fails(&error, source).map_or(Ok(()), Err),
        }
    }

    /// Why `error` would recur on every request that reaches the same call,
    /// if it would: Rhai looks a call or a property up only when it makes it,
    /// so a misspelling compiles. The name must be a plain identifier written
    /// in `source`, so it is neither an operator, nor a closure's generated
    /// name, nor one request data built through `Fn`.
    ///
    /// * A function that no function of that name takes with that many
    ///   arguments, a method's receiver counted: not the sandbox (any
    ///   signature), not Rhai's keyword functions, not the script's own.
    ///   `path.startswith(..)`, `path.contains()`.
    /// * A property that no type has a getter for, read from a value that is
    ///   not `()`: `path.lenght`. A property of `()` (a missing value; another
    ///   request may supply a map that has it) and a map's missing key (which
    ///   is `()`, not an error) may depend on the request.
    fn always_fails(&self, error: &rhai::EvalAltResult, source: &str) -> Option<CustomRuleError> {
        let mut error = error;
        // A failure in a closure arrives wrapped once per call it is in.
        while let rhai::EvalAltResult::ErrorInFunctionCall(_, _, inner, _) = error {
            error = inner.as_ref();
        }
        let written = |name: &str| is_identifier(name) && names_word(source, name);
        match error {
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
            _ => None,
        }
    }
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

/// Whether `source` contains `word` as a whole word: not preceded or followed
/// by a character an identifier may contain.
fn names_word(source: &str, word: &str) -> bool {
    let bytes = source.as_bytes();
    let in_name = |b: Option<&u8>| b.is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
    source.match_indices(word).any(|(at, _)| {
        !in_name(at.checked_sub(1).and_then(|i| bytes.get(i))) && !in_name(bytes.get(at.saturating_add(word.len())))
    })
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

// ── Custom rules engine ───────────────────────────────────────────────────────

/// Thread-safe custom rules engine.
///
/// Rules are cached in a `DashMap<host_code, Vec<CustomRule>>` sorted by
/// priority (ascending — lower number wins).  A special key `"*"` holds
/// global rules that apply to every host.
pub struct CustomRulesEngine {
    rules: DashMap<String, Vec<CustomRule>>,
}

impl CustomRulesEngine {
    pub fn new() -> Self {
        Self { rules: DashMap::new() }
    }

    /// Replace all rules for a host (sorted by priority).
    pub fn load_host(&self, host_code: &str, mut rules: Vec<CustomRule>) {
        rules.retain(|r| r.enabled);
        rules.sort_by_key(|r| r.priority);
        self.rules.insert(host_code.to_string(), rules);
    }

    /// Append a single rule (hot-add).
    pub fn add_rule(&self, rule: CustomRule) {
        let host_code = rule.host_code.clone();
        let mut entry = self.rules.entry(host_code).or_default();
        entry.push(rule);
        entry.sort_by_key(|r| r.priority);
    }

    /// Remove a rule by ID.
    pub fn remove_rule(&self, host_code: &str, rule_id: &str) {
        if let Some(mut rules) = self.rules.get_mut(host_code) {
            rules.retain(|r| r.id != rule_id);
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

    /// Evaluate `rule`'s script. A failure (a sandbox limit or any other
    /// error) is counted, warned about at most once a minute per rule, and
    /// makes a Block, Challenge or Log rule match; an Allow rule does not.
    fn eval_script(ctx: &RequestCtx, rule: &CustomRule, script: &RuleScript) -> Verdict {
        match script.eval(ctx) {
            Ok(true) => Verdict::Match,
            Ok(false) => Verdict::NoMatch,
            Err(e) => {
                metrics::record_budget_event(BudgetEvent::CustomRuleScriptFailure);
                let fails_closed = !matches!(rule.action, RuleAction::Allow);
                if let Some(suppressed) = script.failures.record(monotonic_ms()) {
                    // The error may quote request data: log an escaped,
                    // bounded excerpt and the full length.
                    let error = e.to_string();
                    let outcome = if fails_closed {
                        "the rule matches (fail closed)"
                    } else {
                        "the Allow rule does not match"
                    };
                    warn!(
                        rule_id = %rule.id,
                        suppressed,
                        error = %log_excerpt(&error),
                        error_bytes = error.len(),
                        "Custom rule script failed; {outcome}"
                    );
                }
                if fails_closed {
                    Verdict::FailedClosed
                } else {
                    Verdict::NoMatch
                }
            }
        }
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
    /// The script is longer than [`MAX_SCRIPT_BYTES`].
    ScriptTooLong { len: usize },
    /// A stored script is longer than [`MAX_STORED_SCRIPT_BYTES`].
    StoredScriptTooLong { len: usize },
    /// The script is not a valid Rhai expression.
    Script(String),
    /// The script names `sleep`, which always fails in the sandbox.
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
            Self::ScriptTooLong { len } => {
                write!(f, "script is {len} bytes; the limit is {MAX_SCRIPT_BYTES}")
            }
            Self::StoredScriptTooLong { len } => write!(
                f,
                "stored script is {len} bytes; the limit for a stored script is {MAX_STORED_SCRIPT_BYTES}"
            ),
            Self::Script(e) => write!(f, "script is not a valid expression: {e}"),
            Self::ScriptSleeps => write!(f, "script calls sleep, which custom-rule scripts cannot use"),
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
/// * `conditions` is `null` or a list of conditions; each operator has a value
///   of the kind it compares (string operators a string, the `in_list`
///   variants a list, `gt` / `lt` / `gte` / `lte` a number); every `regex`
///   compiles; every `cidr_match` value is a CIDR; every header name is
///   non-empty;
/// * a non-blank `script` is at most [`MAX_SCRIPT_BYTES`], compiles as a
///   sandboxed Rhai expression, and does not name `sleep` (a name built at run
///   time cannot be seen here; such a call fails when the script runs); run
///   once on a plain `GET /` request, it does not call a function name that
///   no function has, call a function with a number of arguments no function
///   of that name takes, read a property no type has, or return something
///   other than a boolean or `()` (each would fail on every request);
/// * there is at least one condition or a script;
/// * `action_status`, when given, is 100-599 (the gateway cannot answer with
///   another code).
///
/// Meant for the admin API's create handler, to answer `400` with the error's
/// text; the handler does not call it yet. [`from_db_rule`] stays lenient
/// towards stored rows, apart from what it has always refused.
pub fn validate_custom_rule(rule: &CreateCustomRule) -> Result<(), CustomRuleError> {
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
        compiled.dry_run(source)?;
    }
    if conditions.is_empty() && script.is_none() {
        return Err(CustomRuleError::Empty);
    }
    Ok(())
}

/// Log that the stored rule `row` was not loaded, with the reason, naming it
/// by id, name and action, so an operator can tell which rule (a Block rule,
/// say) is no longer enforced. The name is quoted with its control
/// characters escaped.
pub(crate) fn warn_not_loaded(row: &DbCustomRule, error: &anyhow::Error) {
    warn!(
        rule_id = %row.id,
        rule_name = ?row.name,
        action = ?row.action,
        "Custom rule skipped at load, so it is not enforced: {error:#}"
    );
}

/// Build the engine form of a stored rule.
///
/// Refuses (the caller warns and skips the rule) malformed conditions JSON, a
/// regex that does not compile, a non-blank script over
/// [`MAX_STORED_SCRIPT_BYTES`], that does not compile, or that fails the
/// plain-`GET /` run [`validate_custom_rule`] describes, and an Allow rule
/// stored with a blank script. Other checks of [`validate_custom_rule`] are
/// not applied here, so a row stored before that check existed keeps loading
/// as it did: a stored script over [`MAX_SCRIPT_BYTES`] loads with a warning,
/// and an `action_status` outside 100-599 becomes 403.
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

    // ENG-11: compile the script once, here. A script that does not compile,
    // or that the dry run shows fails on every request, never matched before;
    // a detecting rule would now fail closed on every request of its host.
    // Refusing it here warns once instead. The 4 KiB limit is for new rules;
    // a longer stored script still loads.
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
        .map(|source| {
            let script = RuleScript::compile_stored(source)?;
            script.dry_run(source)?;
            Ok::<_, CustomRuleError>(script)
        })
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
            assert_eq!(validate_custom_rule(rule), Ok(()));
        }
        let mut with_status = create(serde_json::Value::Null, Some("true"));
        for status in [100, 403, 599] {
            with_status.action_status = Some(status);
            assert_eq!(validate_custom_rule(&with_status), Ok(()));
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
    /// `sleep(1e300)` panicked. Every way of reaching it now fails at once.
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
            assert!(outcome.is_err(), "{source}: {outcome:?}");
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
                validate_custom_rule(&create(serde_json::Value::Null, Some(source))),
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
    /// compile error, so a stored detecting rule with a typo is refused at
    /// load (it never matched before) instead of failing closed on every
    /// request.
    #[test]
    fn unknown_variables_are_refused_at_compile_time() {
        let typo = r#"paht == "/admin""#;
        assert!(matches!(RuleScript::compile(typo), Err(CustomRuleError::Script(_))));
        let err = validate_custom_rule(&create(serde_json::Value::Null, Some(typo))).expect_err("a typo");
        assert!(err.to_string().contains("paht"), "{err}");
        let mut row = db_rule(serde_json::Value::Null);
        row.script = Some(typo.to_string());
        let err = from_db_rule(&row)
            .map(|_| ())
            .expect_err("a stored typo is refused at load");
        assert!(format!("{err:#}").contains(&row.id.to_string()), "{err:#}");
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

    /// Lead decision on round 2: `()` (an `if` without `else`) is `false`;
    /// any other non-boolean result is an error and fails closed.
    #[test]
    fn a_unit_result_is_false_and_other_results_fail_closed() {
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
        let detail = engine.check(&ctx_with("/y", "")).map(|m| m.result.detail);
        assert!(
            detail.as_deref().is_some_and(|d| d.contains("fails closed")),
            "{detail:?}"
        );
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
        let excerpt = log_excerpt(forged);
        assert!(excerpt.chars().all(|c| c.is_ascii_graphic() || c == ' '), "{excerpt}");
        for escaped in [r"\n", r"\u{1b}", r"\u{2028}", r"\u{4e2d}"] {
            assert!(excerpt.contains(escaped), "{escaped} missing from {excerpt}");
        }
        let long = "x\n".repeat(1_000);
        let excerpt = log_excerpt(&long);
        assert!(excerpt.len() <= ERROR_EXCERPT_BYTES, "{}", excerpt.len());
        assert!(excerpt.len() >= ERROR_EXCERPT_BYTES - 2, "{}", excerpt.len());
        assert_eq!(log_excerpt("plain text"), "plain text");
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

    // ── The dry run at validation and load (R2-1) ────────────────────────────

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
    /// fails on every request. Such a rule never matched on 8a97424; failing
    /// closed, it would block its whole host. Validation refuses it and the
    /// load skips it.
    #[test]
    fn scripts_that_fail_on_every_request_are_refused() {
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
            let refused = validate_custom_rule(&create(serde_json::Value::Null, Some(script)));
            assert!(
                refused.as_ref().is_err_and(|e| e.to_string().contains(reason)),
                "{script}: {refused:?}"
            );
            for action in ["block", "challenge", "log", "allow"] {
                let row = script_row(action, script);
                let skipped = from_db_rule(&row).map(|_| ()).map_err(|e| format!("{e:#}"));
                assert!(
                    skipped
                        .as_ref()
                        .is_err_and(|e| e.contains(&row.id.to_string()) && e.contains(reason)),
                    "{action} {script}: {skipped:?}"
                );
                assert_eq!(
                    detail(&reload(&[row]), "/index.html", "page=1"),
                    None,
                    "{action} {script}"
                );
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
        assert_eq!(
            validate_custom_rule(&create(serde_json::Value::Null, Some(script))),
            Ok(())
        );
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
    /// does not parse) are not refused: such a rule loads and fails closed on
    /// the requests that cause them.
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
            assert_eq!(
                validate_custom_rule(&create(serde_json::Value::Null, Some(script))),
                Ok(()),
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
                validate_custom_rule(&create(serde_json::Value::Null, Some(script))),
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
    /// 8a97424 still validate, load and give the same results.
    #[test]
    fn legitimate_scripts_pass_the_dry_run() {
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
            assert_eq!(
                validate_custom_rule(&create(serde_json::Value::Null, Some(script))),
                Ok(()),
                "{script}"
            );
            let rule = from_db_rule(&script_row("block", script)).expect(script);
            let verdict = rule.script.as_ref().map(|s| s.eval(&ctx).map_err(|e| e.to_string()));
            assert_eq!(verdict, Some(Ok(expected)), "{script}");
        }
    }

    /// The dry run is an evaluation like any other, under the sandbox's limits
    /// and its `sleep`. Neither failure is refused: a limit or a run-time
    /// error may depend on the request, so the rule loads and fails closed.
    #[test]
    fn the_dry_run_runs_in_the_sandbox() {
        for script in [
            r#"Fn("sl" + "eep").call(30) == ()"#,
            r"path.pad(2_000_000, 'x').len() > 0",
        ] {
            let started = Instant::now();
            let engine = reload(&[script_row("block", script)]);
            assert!(
                started.elapsed() < std::time::Duration::from_secs(10),
                "{script}: {:?}",
                started.elapsed()
            );
            let failed = detail(&engine, "/", "");
            assert!(
                failed.as_deref().is_some_and(|d| d.contains("fails closed")),
                "{script}: {failed:?}"
            );
        }
    }

    /// The dry run refuses only a plain name written in the script: not an
    /// operator applied to other types, not a closure (its name is
    /// generated), not a name request data builds.
    #[test]
    fn only_names_written_in_the_script_are_refused() {
        for script in ["path - 1", r#"(|p| p == "/").call()"#, "Fn(method).call(path)"] {
            assert_eq!(
                validate_custom_rule(&create(serde_json::Value::Null, Some(script))),
                Ok(()),
                "{script}"
            );
            assert!(from_db_rule(&script_row("block", script)).is_ok(), "{script}");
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
            assert_eq!(
                validate_custom_rule(&create(serde_json::Value::Null, Some(script))),
                Ok(()),
                "{script}"
            );
            let engine = reload(&[script_row("allow", script)]);
            assert_eq!(detail(&engine, "/", ""), None, "{script}");
        }
        let segment = reload(&[script_row("allow", r#"path.split("/").get(2).len > 3"#)]);
        assert!(segment.check(&ctx_with("/x/admin", "")).is_some());
        let map = reload(&[script_row("allow", r#"#{"/admin": #{flag: true}}[path].flag"#)]);
        assert!(map.check(&ctx_with("/admin", "")).is_some());
    }

    /// R2-2: a rule skipped at load is named in the warning by id, name and
    /// action, with the reason, and its name cannot break the line.
    #[test]
    fn a_skipped_rule_is_named_in_the_warning() {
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
        let mut row = script_row("block", r#"path.startswith("/admin")"#);
        row.name = "Block admin\nFAKE line".into();
        let error = from_db_rule(&row).map(|_| ()).expect_err("an unknown function");
        tracing::subscriber::with_default(subscriber, || warn_not_loaded(&row, &error));
        let logged = String::from_utf8(lines.0.lock().clone()).expect("UTF-8");
        assert_eq!(logged.lines().count(), 1, "{logged}");
        for part in [
            "Custom rule skipped at load, so it is not enforced",
            "rule_id=00000000-0000-0000-0000-000000000000",
            r#"rule_name="Block admin\nFAKE line""#,
            r#"action="block""#,
            "`startswith`",
        ] {
            assert!(logged.contains(part), "{part}: {logged}");
        }
    }
}
