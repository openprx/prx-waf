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
//! A script is a Rhai *expression* of at most [`MAX_SCRIPT_BYTES`], compiled
//! once when the rule is loaded and evaluated per request in a sandbox that
//! limits operations, call and expression depth, and the size of strings,
//! arrays and maps; `eval` is disabled and `print` / `debug` output is
//! discarded. A script that fails at run time does not match, and the failure
//! is logged at most once a minute per rule. Scripts read the raw fields.

use std::borrow::Cow;
use std::cell::OnceCell;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Instant;

use anyhow::Context;
use dashmap::DashMap;
use regex::Regex;
use serde::{Deserialize, Serialize};
use tracing::warn;

use waf_common::{DetectionResult, Phase, RequestCtx};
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

/// Longest accepted script source, in bytes.
pub const MAX_SCRIPT_BYTES: usize = 4 * 1024;

/// Interpreter operations one script evaluation may perform.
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
    // `eval` would parse request data as code on every request.
    engine.disable_symbol("eval");
    // `print` and `debug` write to stdout by default: one line per request,
    // outside the log pipeline and its rate limits.
    engine.on_print(|_| {});
    engine.on_debug(|_, _, _| {});
    engine
});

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
    /// Compile `source` as a sandboxed Rhai expression.
    ///
    /// Refuses a source longer than [`MAX_SCRIPT_BYTES`] before parsing it.
    pub fn compile(source: &str) -> Result<Self, CustomRuleError> {
        if source.len() > MAX_SCRIPT_BYTES {
            return Err(CustomRuleError::ScriptTooLong { len: source.len() });
        }
        #[cfg(test)]
        PARSES.with(|c| c.set(c.get() + 1));
        let ast = SANDBOX
            .compile_expression(source)
            .map_err(|e| CustomRuleError::Script(e.to_string()))?;
        Ok(Self {
            ast: Arc::new(ast),
            failures: Arc::new(FailureLog::new()),
        })
    }

    /// Evaluate the compiled expression against the raw request fields.
    fn eval(&self, ctx: &RequestCtx) -> Result<bool, Box<rhai::EvalAltResult>> {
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
        SANDBOX.eval_ast_with_scope::<bool>(&mut scope, &self.ast)
    }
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

            let matched = rule.script.as_ref().map_or_else(
                || Self::eval_conditions(readings, rule),
                |script| Self::eval_script(readings.ctx, rule, script),
            );

            if matched {
                return Some(CustomRuleMatch {
                    result: DetectionResult {
                        rule_id: Some(rule.id.clone()),
                        rule_name: rule.name.clone(),
                        phase: Phase::CustomRule,
                        detail: format!("Custom rule '{}' matched", rule.name),
                    },
                    action: rule.action.clone(),
                    action_status: rule.action_status,
                    action_msg: rule.action_msg.clone(),
                });
            }
        }
        None
    }

    fn eval_script(ctx: &RequestCtx, rule: &CustomRule, script: &RuleScript) -> bool {
        script.eval(ctx).unwrap_or_else(|e| {
            if let Some(suppressed) = script.failures.record(monotonic_ms()) {
                warn!(
                    rule_id = %rule.id,
                    suppressed,
                    "Custom rule script failed and was treated as no match: {e}"
                );
            }
            false
        })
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
    /// The script is not a valid Rhai expression.
    Script(String),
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
            Self::Script(e) => write!(f, "script is not a valid expression: {e}"),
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
/// * a non-blank `script` is at most [`MAX_SCRIPT_BYTES`] and compiles as a
///   sandboxed Rhai expression;
/// * there is at least one condition or a script;
/// * `action_status`, when given, is 100-599 (the gateway cannot answer with
///   another code).
///
/// The admin API calls this before storing a rule and answers `400` with the
/// error's text. [`from_db_rule`] stays lenient towards rows stored before this
/// check existed, apart from what it has always refused.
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
        RuleScript::compile(source)?;
    }
    if conditions.is_empty() && script.is_none() {
        return Err(CustomRuleError::Empty);
    }
    Ok(())
}

/// Build the engine form of a stored rule.
///
/// Refuses (the caller warns and skips the rule) malformed conditions JSON, a
/// regex that does not compile, and a non-blank script that is too long or
/// does not compile: none of those could ever match as written. Other checks of
/// [`validate_custom_rule`] are not applied here, so a row stored before that
/// check existed keeps loading as it did; an `action_status` outside 100-599
/// becomes 403.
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

    // ENG-11: compile the script once, here. A script that does not compile
    // could never match; refusing it here warns once instead of per request.
    let script = non_blank(row.script.as_deref())
        .map(RuleScript::compile)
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
        action: RuleAction::parse_str(&row.action),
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
}
