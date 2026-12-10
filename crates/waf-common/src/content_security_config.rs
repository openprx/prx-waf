//! Serializable configuration for the Lane 2 semantic content-security engine
//! (plan v2.2 §6.5 / §12.2 / §14).
//!
//! This module holds **only** serde-friendly primitives (strings / enums as
//! strings / maps). It deliberately does not depend on `waf-engine`'s internal
//! `DetectorId`; the engine compiles this into an immutable runtime config at
//! startup (plan §6.5: "不得让 `waf-common` 反向依赖 engine 的 `DetectorId`").
//!
//! The **compiled** defaults in this module are all off: `enabled = false`,
//! `enforcement_mode = "log_only"`, HPP off, dialect `generic`, no attack
//! families — proving "零配置不启用" (plan §14.2 / task P1a zero-enforcement
//! constraint). That guarantee is about a process started with **no config
//! file**.
//!
//! It is not the posture of a normal install. `configs/default.toml` ships
//! `enabled = true`, so any deployment using the packaged config runs Lane 2 on
//! every request (in `log_only`, so it still never blocks). When the question is
//! "can an attacker reach this code", the shipped config is the one to read;
//! `Default::default()` here answers a different question.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Top-level Lane 2 semantic content-security configuration.
///
/// `#[serde(default)]` on every field means an empty `[content_security]` TOML
/// table (or a missing one) deserializes to [`ContentSecurityConfig::default`],
/// i.e. the whole semantic lane stays off.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ContentSecurityConfig {
    /// Master switch for the entire Lane 2 semantic lane. Default `false` — the
    /// lane does not run at all unless explicitly enabled.
    pub enabled: bool,
    /// Runtime enforcement mode: `"off"`, `"log_only"` (shadow) or `"enforce"`.
    /// Default `"log_only"`: even when the lane is enabled it can, at most, log.
    pub enforcement_mode: String,
    /// SQL dialect assumption for the (future) AST layer. P1 is global
    /// `"generic"` and does not claim per-host dialects (plan §14.2).
    pub dialect: String,
    /// HTTP-parameter-pollution synthetic-view generation. Global off (plan
    /// §7.4 / §14.2): never claimed per-host.
    pub hpp: bool,
    /// Canary rollout width in basis points (0–10000). `bucket < rollout_bps`
    /// selects a request for `enforce` while the lane is otherwise `log_only`
    /// (plan §13.3). Default 0 → no request is canaried.
    pub rollout_bps: u32,
    /// Stable salt mixed into the deterministic canary hash so bucketing is
    /// reproducible across nodes and restarts (plan §13.3).
    pub rollout_salt: String,
    /// Deterministic `DoS` work-budget caps (plan §12.2).
    pub budget: SemanticBudgetConfig,
    /// Lane 1 (frozen legacy regex detectors) work budget. **64 KiB by
    /// default** — see [`Lane1BudgetConfig`].
    pub lane1: Lane1BudgetConfig,
    /// `[content_security.body]`: how much of a request body is inspected, and
    /// what happens to a larger one (B58). See [`BodyInspectionConfig`].
    pub body: BodyInspectionConfig,
    /// Anomaly-rate circuit-breaker parameters (plan §13.3).
    pub breaker: SemanticBreakerConfig,
    /// Per-attack-family scoring configuration, keyed by attack family
    /// (`"sql_injection"` / `"rce"` / `"xss"` / `"traversal"` / `"xxe"` /
    /// `"nosql_injection"` / `"ssti"` / `"ldap_injection"` / `"xpath_injection"` /
    /// `"deserialization"`).
    /// An absent or disabled family contributes nothing (plan §6.2).
    pub attacks: BTreeMap<String, SemanticAttackConfig>,
    /// Per-attack-family enforcement-mode overrides (E0). Each key is an attack
    /// family (`"sql_injection"` / `"rce"` / `"xss"` / `"traversal"` / `"xxe"` /
    /// `"nosql_injection"` / `"ssti"` / `"ldap_injection"` / `"xpath_injection"` /
    /// `"deserialization"`); each value
    /// is `"off"` / `"log_only"` / `"enforce"` and overrides the global
    /// [`Self::enforcement_mode`] **for that family only**. A family not listed
    /// here inherits the global mode, so the shipped **empty** map is
    /// behaviourally identical to the pure-global posture (zero behaviour
    /// change). This lets an operator switch a single high-confidence family
    /// (e.g. `sql_injection`) to `enforce` while the rest of the lane stays
    /// `log_only`. These are independent of the per-host Lane 1 legacy toggles —
    /// see the A3 contract note in `configs/default.toml`.
    pub enforcement_overrides: BTreeMap<String, String>,
    /// Rule keys to switch **on** regardless of the state they ship in.
    ///
    /// Every Lane 2 detector rule carries a compiled-in `default_on` flag; the
    /// high-noise ones ship off pending calibration. Until this key existed that
    /// flag was the last word — turning one on meant editing Rust and cutting a
    /// release — so "the rule exists but is default-off" described the source
    /// tree and nothing an operator could act on. Listing a key here is how a
    /// default-off rule gets priced against real traffic
    /// (`tests/lane2/` is the instrument, `docs/lane2-blind-spots.md` §5 the
    /// question).
    ///
    /// A key here that is already on is a no-op that pins the rule on across a
    /// future default flip. A key that names no rule stops startup — see
    /// [`Self::rules_disabled`].
    ///
    /// Empty by default: the shipped detector set is exactly its `default_on`
    /// subset, unchanged.
    pub rules_enabled: Vec<String>,
    /// Rule keys to switch **off** regardless of the state they ship in.
    ///
    /// The switch is deliberately two-directional. A default-on rule that
    /// misfires on one deployment's traffic can otherwise only be silenced by
    /// turning off its whole family (`enforcement_overrides`) or the whole lane,
    /// and reaching for a bigger hammer costs more detection than the rule was
    /// producing. `prx-waf rules disable` has offered exactly this for CRS rules
    /// since long before Lane 2 existed.
    ///
    /// It is still a detection this WAF stops performing, so every key listed
    /// here is named in a startup `WARN`.
    ///
    /// Both lists reach every rule the engine carries, including the ones a
    /// detector decides in code rather than by matching a pattern. Those are
    /// marked `code` in `rules semantic`'s DECIDES column, and switching one off
    /// means something slightly different: the detector still runs and still
    /// reports its other constructs, it merely stops naming that one. Only
    /// `ast.comment_obfusc` is outside the surface — it labels a structure that
    /// already matched rather than matching anything itself.
    ///
    /// An unknown key — in either list — fails startup rather than being ignored.
    /// A rule switch that silently does nothing would be indistinguishable from
    /// one that works, and this repository has shipped that defect before
    /// (`start_status`, `max_list_items`, `listen_addr_tls`). `prx-waf rules
    /// semantic` lists every valid key. Listing one key in both directions is
    /// likewise refused rather than resolved by precedence.
    pub rules_disabled: Vec<String>,
    /// What happens to a structured (JSON / XML) request body, routed by its
    /// `Content-Type`, that the CRS body scanner could not fully inspect: a
    /// syntax error inside the document, nesting deeper than the scanner
    /// tracks, a `charset` or XML encoding off the allowlist, an XML entity
    /// declaration, or an oversized XML construct.
    ///
    /// `"block"` (the default) answers `403` with rule `BODY-200002`, as
    /// `ModSecurity`'s rule 200002 does for `REQBODY_ERROR`; a host in
    /// `log_only_mode` logs instead. `"allow"` forwards the body, counted and
    /// logged, while CRS keeps reading its text. Bodies the WAF recognised as
    /// JSON or XML by their first bytes only are never blocked.
    ///
    /// It governs CRS body inspection, not this lane, so it applies whether or
    /// not `enabled` is set. On a host without the CRS where a Lane 1
    /// detector is on, it governs an XML document's own encoding off the
    /// allowlist and its entity declarations the same way (B61), the only
    /// conditions it decides there. Anything other than `"block"` or
    /// `"allow"` fails startup.
    pub uninspectable_body: String,
}

/// Per-attack-family scoring configuration (plan §6.2).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SemanticAttackConfig {
    /// Whether this attack family participates in scoring. An **empty** family
    /// must be `enabled = false` (plan §6.2: 空 family 必须显式关闭并免除权重和
    /// 校验).
    pub enabled: bool,
    /// Per-detector weights. When the family is enabled these must sum to 1.0
    /// over the listed detectors; the loader validates but never re-normalises
    /// (plan §6.2 唯一加载规则).
    pub weights: BTreeMap<String, f64>,
    /// Score at/above which a `log_only` recommendation is produced (0–100).
    pub log_threshold: u8,
    /// Score at/above which a `Block` recommendation is produced (0–100). Must
    /// be `>= log_threshold`.
    pub block_threshold: u8,
    /// Stable `rule_key` allowlist that may hard-veto (single-signal Block)
    /// once holdout-calibrated (plan §6.3). Empty by default.
    pub hard_veto_allowlist: Vec<String>,
}

/// Deterministic work-budget caps with conservative factory defaults
/// (plan §12.2). Every value must be non-zero.
///
/// Every key here is read by something. `max_list_items` used to be here and
/// was not: it was parsed, validated and compiled into `Budget`, and no code
/// path ever consulted it. It was removed rather than pointed at a limit,
/// because the only candidate — the structured extractor's `MAX_VALUE_NODES` —
/// bounds GraphQL argument value nodes, not list items, and adopting the key's
/// 1 024 there would have quadrupled an attacker-reachable walk to make a name
/// come true. A config file still carrying the key parses; it is ignored, which
/// is what it always was.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SemanticBudgetConfig {
    pub max_fields_per_phase: u32,
    pub max_views_per_field: u32,
    pub max_ast_attempts_per_request: u32,
    pub max_ast_input_bytes_total: usize,
    /// Maximum HTML5 fragment-parse attempts per request for the XSS DOM
    /// detector (P-XSS-1). Independent of the AST budget so a request cannot
    /// double its worst-case work by mixing SQL and HTML payloads.
    pub max_html_parse_attempts_per_request: u32,
    /// Total input bytes handed to the HTML5 parser across all views of a
    /// request. A second, cumulative cap on top of the per-parse byte backstop.
    pub max_html_parse_input_bytes_total: usize,
    pub max_tokens_per_view: u32,
    pub max_preprocess_output_bytes_total: usize,
    /// Per-field **input** admission cap in bytes (plan §12.2, codex A-2). A
    /// single field longer than this is rejected on a borrowed view **before**
    /// any clone / URL-decode / normalise allocation happens, so an adversarial
    /// oversized field cannot force unbudgeted work. Default 16 KiB.
    pub max_field_input_bytes: usize,
    /// Bounded recursive-decode rounds for the Lane 2 preprocessor. Default 3,
    /// tighter than the legacy `MAX_DECODE_PASSES = 5` (plan §7.1).
    pub max_decode_rounds: u8,
    /// Per-field input cap for the **header** scope (path, query, cookie and
    /// the curated request headers), in bytes. Default 8 KiB, the per-line
    /// limit common origins enforce (nginx `large_client_header_buffers`,
    /// Apache `LimitRequestFieldSize`). The header scope uses the smaller of
    /// this and [`Self::max_field_input_bytes`]; a field over it is refused
    /// exactly like one over `max_field_input_bytes` (counted, request
    /// degraded) and still reaches Lane 1 and CRS. Audit V1, CS-01: seven
    /// 16 KiB header fields are the cheapest way to buy Lane 2 work.
    pub max_header_field_input_bytes: usize,
    /// How many of the request's [`Self::max_ast_attempts_per_request`] the
    /// header phase may use. Default 3, so the header fields can never spend
    /// the attempts the body needs. The smaller of the two applies.
    pub max_header_ast_attempts: u32,
    /// How many of the request's
    /// [`Self::max_html_parse_attempts_per_request`] the header phase may
    /// use. Default 3; the smaller of the two applies.
    pub max_header_html_parse_attempts: u32,
    /// Lane 2 time budget per request, in milliseconds. Default 5.
    ///
    /// Summed over the request's header phase and every body window, and
    /// measured only while Lane 2 runs, so a slow client never spends it. The
    /// subsystem checks it between views and between detectors; once it has
    /// passed, the rest of the request's Lane 2 work is skipped and the
    /// request is marked degraded. Lane 1 and OWASP CRS run regardless and
    /// still decide, in `log_only` and in `enforce` mode. A detector already
    /// running is not interrupted, so one view can overrun it by one
    /// detector call: about 4 ms for the costliest view the XSS detector
    /// admits or declines (measured up to about 3.3 ms), the document reparse
    /// and the tokenizer work its parse-work meter never charges included:
    /// the run to the next tag once the budget is spent (`docs/dos-budget.md`
    /// §1.3). With N detector calls running at once, each may take up to
    /// about 0.5 + (N - 1) x 0.17 ms longer (§1.3, the parser's shared name
    /// table). With the 5 ms default that is about 5 + 2 x 4 = 13 ms per
    /// request, one call over in each phase. Audit V1, CS-01: without it one
    /// request held a proxy worker thread for 220 ms.
    pub lane2_deadline_ms: u64,
    /// The header phase's slice of [`Self::lane2_deadline_ms`], in
    /// milliseconds. Default 2; must be > 0 and at most `lane2_deadline_ms`.
    ///
    /// The header phase stops when the request's Lane 2 time reaches this,
    /// the request is marked degraded, and the body windows keep the rest of
    /// `lane2_deadline_ms`. The header phase is charged at most this much,
    /// even when one call ran past it, so the body keeps at least
    /// `lane2_deadline_ms` minus this. B10 review F2: without it, expensive header
    /// fields could spend the whole deadline and leave the body with no
    /// Lane 2 inspection at all, without touching the body's payload.
    pub lane2_header_deadline_ms: u64,
}

impl Default for SemanticBudgetConfig {
    fn default() -> Self {
        Self {
            max_fields_per_phase: 64,
            max_views_per_field: 12,
            max_ast_attempts_per_request: 6,
            max_ast_input_bytes_total: 256 * 1024,
            max_html_parse_attempts_per_request: 6,
            max_html_parse_input_bytes_total: 256 * 1024,
            max_tokens_per_view: 512,
            max_preprocess_output_bytes_total: 512 * 1024,
            max_field_input_bytes: 16 * 1024,
            max_decode_rounds: 3,
            max_header_field_input_bytes: 8 * 1024,
            max_header_ast_attempts: 3,
            max_header_html_parse_attempts: 3,
            lane2_deadline_ms: 5,
            lane2_header_deadline_ms: 2,
        }
    }
}

/// Shipped default for [`Lane1BudgetConfig::max_body_bytes`]: 64 KiB.
///
/// The size of one gateway inspection window. It bounds only the raw copies
/// of opaque and multipart bodies (B58); data bodies are bounded by
/// [`BodyInspectionConfig::max_data_bytes`].
pub const DEFAULT_LANE1_MAX_BODY_BYTES: usize = 64 * 1024;

/// Shipped default for [`Lane1BudgetConfig::max_header_scan_bytes`]: 256 KiB.
pub const DEFAULT_LANE1_MAX_HEADER_SCAN_BYTES: usize = 256 * 1024;

/// Shipped default for [`Lane1BudgetConfig::deadline_ms`]: 50 ms.
pub const DEFAULT_LANE1_DEADLINE_MS: u64 = 50;

/// Smallest non-zero [`Lane1BudgetConfig::max_header_scan_bytes`]: one 16 KiB
/// header field and its decoded copy must fit, or ordinary requests would be
/// refused.
const MIN_LANE1_MAX_HEADER_SCAN_BYTES: usize = 16 * 1024;

/// Smallest non-zero [`Lane1BudgetConfig::deadline_ms`]. Lane 1 refuses when
/// its deadline passes, so a deadline that a busy host's preemption alone can
/// exceed would refuse ordinary requests.
const MIN_LANE1_DEADLINE_MS: u64 = 10;

/// Largest [`Lane1BudgetConfig::deadline_ms`]: ten seconds is no bound on one
/// request's pattern work, so a larger value is a typo, not a choice.
const MAX_LANE1_DEADLINE_MS: u64 = 10_000;

/// Lane 1 work budget for the four frozen legacy regex detectors.
///
/// The detectors are `SQLi` / XSS / RCE / traversal; the budget covers the
/// header scope, the deadline and its per-MiB allowance, and the whole-body
/// cap on raw copies of non-data bodies.
///
/// Lane 2 has [`SemanticBudgetConfig`] and the CRS body scanner is linear per
/// window with constant state. Lane 1's cost is linear in the bytes it reads:
/// a data body is bounded by [`BodyInspectionConfig::max_data_bytes`] and the
/// deadline grows with the bytes admitted ([`Self::deadline_ms_per_mib`]), so
/// the time a client can buy is proportional to what it sends and refused
/// past the deadline.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Lane1BudgetConfig {
    /// Largest whole body, in bytes, whose raw copies the four Lane 1
    /// detectors read when the body is not data: an opaque body
    /// ([`BodyInspectionConfig::opaque_types`]) or a multipart body.
    ///
    /// Data bodies (JSON, XML, forms, text) are read window by window up to
    /// [`BodyInspectionConfig::max_data_bytes`] instead, and a multipart body's
    /// field members are read in every window whatever this is. An opaque body
    /// over it, and the raw copies of a multipart body over it, are **skipped**
    /// by Lane 1: counted, logged at `WARN` and recorded on the verdict as
    /// `degraded`. The CRS and Lane 2 still read the body under their own
    /// budgets.
    ///
    /// `0` means **unlimited**: Lane 1 then reads opaque bodies and the raw
    /// copies of multipart bodies too, bounded by the deadline and its per-MiB
    /// allowance. See `docs/dos-budget.md` §2.2.
    pub max_body_bytes: usize,
    /// Most bytes the four Lane 1 detectors may read from the header scope of
    /// one request: the path, query string, cookie and curated headers,
    /// counting every decoded copy, because each copy is scanned in full.
    ///
    /// A request over it is **refused** with 431 (rule `LANE1-001`), not
    /// skipped: a skipped Lane 1 is a bypass. In a `log_only` host the refusal
    /// is logged instead. `0` means unlimited; a non-zero value below 16 KiB
    /// is rejected. Default [`DEFAULT_LANE1_MAX_HEADER_SCAN_BYTES`].
    pub max_header_scan_bytes: usize,
    /// Lane 1 time per request, in milliseconds, summed over the header phase
    /// and every body window and measured only while Lane 1 runs.
    ///
    /// Checked before every scan; when it has passed the request is **refused**
    /// with 403 (rule `LANE1-002`), and in a `log_only` host it is logged and
    /// Lane 1 stops for that request. A scan already running is not
    /// interrupted. A request that has scanned less than 64 KiB of Lane 1
    /// targets, summed over the detectors, is never refused by it. `0`
    /// switches it off; a non-zero value below 10 or above 10 000 is
    /// rejected. Default [`DEFAULT_LANE1_DEADLINE_MS`].
    pub deadline_ms: u64,
    /// Milliseconds added to [`Self::deadline_ms`] for every MiB of request
    /// body Lane 1 admits, so a large body is bounded per byte rather than
    /// refused for its size (B58). Added as each body window is admitted,
    /// before it is scanned. `0` keeps the deadline absolute; at most 10 000.
    /// No effect while `deadline_ms` is `0`. Default
    /// [`DEFAULT_LANE1_DEADLINE_MS_PER_MIB`].
    pub deadline_ms_per_mib: u64,
}

impl Default for Lane1BudgetConfig {
    fn default() -> Self {
        Self {
            max_body_bytes: DEFAULT_LANE1_MAX_BODY_BYTES,
            max_header_scan_bytes: DEFAULT_LANE1_MAX_HEADER_SCAN_BYTES,
            deadline_ms: DEFAULT_LANE1_DEADLINE_MS,
            deadline_ms_per_mib: DEFAULT_LANE1_DEADLINE_MS_PER_MIB,
        }
    }
}

impl Lane1BudgetConfig {
    fn validate(&self) -> Result<(), String> {
        if (1..MIN_LANE1_MAX_HEADER_SCAN_BYTES).contains(&self.max_header_scan_bytes) {
            return Err(format!(
                "content_security.lane1.max_header_scan_bytes must be 0 (unlimited) or at least \
                 {MIN_LANE1_MAX_HEADER_SCAN_BYTES}, got {}",
                self.max_header_scan_bytes
            ));
        }
        if (1..MIN_LANE1_DEADLINE_MS).contains(&self.deadline_ms) || self.deadline_ms > MAX_LANE1_DEADLINE_MS {
            return Err(format!(
                "content_security.lane1.deadline_ms must be 0 (off) or {MIN_LANE1_DEADLINE_MS}..={MAX_LANE1_DEADLINE_MS}, \
                 got {}",
                self.deadline_ms
            ));
        }
        if self.deadline_ms_per_mib > MAX_LANE1_DEADLINE_MS_PER_MIB {
            return Err(format!(
                "content_security.lane1.deadline_ms_per_mib must be 0..={MAX_LANE1_DEADLINE_MS_PER_MIB}, got {}",
                self.deadline_ms_per_mib
            ));
        }
        Ok(())
    }
}

/// Shipped default for [`BodyInspectionConfig::max_data_bytes`]: 1 MiB.
pub const DEFAULT_BODY_MAX_DATA_BYTES: usize = 1024 * 1024;

/// Smallest non-zero [`BodyInspectionConfig::max_data_bytes`]: one gateway
/// inspection window. A smaller limit would refuse bodies Lane 1 always
/// read whole.
pub const MIN_BODY_MAX_DATA_BYTES: usize = 64 * 1024;

/// The gateway's inspection ceiling (`MAX_INSPECTED_BODY_BYTES` in
/// `gateway/src/context.rs`), which bounds every body, files included, and
/// wins over a larger [`BodyInspectionConfig::max_data_bytes`].
pub const BODY_INSPECTION_CEILING_BYTES: usize = 10 * 1024 * 1024;

/// Shipped default for [`BodyInspectionConfig::opaque_types`]: file content
/// and binary RPC framing no origin reads as a form, JSON or XML.
pub const DEFAULT_OPAQUE_TYPES: [&str; 18] = [
    "application/octet-stream",
    "image/*",
    "audio/*",
    "video/*",
    "font/*",
    "application/pdf",
    "application/zip",
    "application/gzip",
    "application/x-gzip",
    "application/zstd",
    "application/x-tar",
    "application/x-7z-compressed",
    "application/vnd.rar",
    "application/wasm",
    "application/grpc",
    "application/grpc+*",
    "application/grpc-web*",
    "application/x-protobuf",
];

/// Shipped default for [`Lane1BudgetConfig::deadline_ms_per_mib`]: 240 ms per
/// MiB, 15 ms per 64 KiB window.
pub const DEFAULT_LANE1_DEADLINE_MS_PER_MIB: u64 = 240;

/// Largest [`Lane1BudgetConfig::deadline_ms_per_mib`].
const MAX_LANE1_DEADLINE_MS_PER_MIB: u64 = 10_000;

/// `[content_security.body]`: how much of a request body the WAF inspects
/// (B58).
///
/// A **data** body (JSON, XML, a form, text, anything not opaque) is read by
/// Lane 1 window by window, and by the CRS, up to [`Self::max_data_bytes`];
/// multipart file payloads and opaque bodies are not data and do not count.
/// A body with more data than that is refused with 413 (rule
/// `BODY-LIMIT-001`), or, with `over_data_limit = "allow"`, forwarded with
/// Lane 1 stopped at the limit. The CRS keeps reading every window either
/// way, up to the gateway's 10 MiB inspection ceiling.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BodyInspectionConfig {
    /// Most data bytes of one request body: every body byte except
    /// multipart file payloads and opaque bodies. `0` = no limit below the
    /// gateway ceiling; otherwise at least [`MIN_BODY_MAX_DATA_BYTES`].
    /// Default [`DEFAULT_BODY_MAX_DATA_BYTES`]. A host may set its own in
    /// `defense_config.max_data_body_bytes`.
    pub max_data_bytes: usize,
    /// What a body over [`Self::max_data_bytes`] gets: `"refuse"` (the
    /// default) answers 413 with rule `BODY-LIMIT-001`, logged instead in a
    /// `log_only` host; `"allow"` forwards it, counted, logged and marked
    /// `degraded`, with Lane 1 stopped at the limit. Anything else fails
    /// startup. A host may set its own in `defense_config.over_data_limit`.
    pub over_data_limit: String,
    /// Media types whose bodies are file content, `type/subtype`, `type/*`
    /// or `type/prefix*` (every subtype that starts with `prefix`, `prefix`
    /// itself included), matched case-insensitively. Such a body is not
    /// counted against [`Self::max_data_bytes`] and Lane 1 reads it only
    /// while the whole body is within `lane1.max_body_bytes`. A subtype with
    /// a `+json` or `+xml` suffix matches no entry. A body with no or an
    /// empty `Content-Type` whose first window holds a NUL byte is opaque too,
    /// unless the request is a `POST`, which origins parse as a form. A body
    /// that opens a JSON or XML document is never opaque, whatever its type,
    /// and neither is a multipart body with a boundary. Default
    /// [`DEFAULT_OPAQUE_TYPES`].
    pub opaque_types: Vec<String>,
}

impl Default for BodyInspectionConfig {
    fn default() -> Self {
        Self {
            max_data_bytes: DEFAULT_BODY_MAX_DATA_BYTES,
            over_data_limit: "refuse".to_string(),
            opaque_types: DEFAULT_OPAQUE_TYPES.iter().map(ToString::to_string).collect(),
        }
    }
}

impl BodyInspectionConfig {
    fn validate(&self) -> Result<(), String> {
        if (1..MIN_BODY_MAX_DATA_BYTES).contains(&self.max_data_bytes) {
            return Err(format!(
                "content_security.body.max_data_bytes must be 0 (no limit) or at least \
                 {MIN_BODY_MAX_DATA_BYTES}, got {}",
                self.max_data_bytes
            ));
        }
        match self.over_data_limit.as_str() {
            "refuse" | "allow" => {}
            other => {
                return Err(format!(
                    "content_security.body.over_data_limit must be one of refuse/allow, got '{other}'"
                ));
            }
        }
        for entry in &self.opaque_types {
            if !is_media_range(entry) {
                return Err(format!(
                    "content_security.body.opaque_types entries must be type/subtype, type/* or \
                     type/prefix*, got '{entry}'"
                ));
            }
        }
        Ok(())
    }
}

/// `type/subtype`, `type/*` or `type/prefix*`: each part an RFC 9110 token
/// without `*` but for the one that may end the subtype, the type not `*`,
/// with no parameters or blanks.
fn is_media_range(entry: &str) -> bool {
    let Some((kind, subtype)) = entry.split_once('/') else {
        return false;
    };
    let token = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b != b'*' && (b.is_ascii_alphanumeric() || b"!#$%&'+-.^_`|~".contains(&b)))
    };
    let prefix = subtype.strip_suffix('*');
    token(kind) && (prefix == Some("") || token(prefix.unwrap_or(subtype)))
}

/// Anomaly-rate circuit-breaker parameters (plan §13.3). Values are calibrated
/// against real traffic later; these are safe starting points.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SemanticBreakerConfig {
    /// Sliding statistics window, seconds.
    pub window_secs: u64,
    /// Minimum samples in the window before the breaker may evaluate.
    pub min_samples: u32,
    /// Anomaly rate (0.0–1.0) at/above which the breaker opens.
    pub anomaly_rate_threshold: f64,
    /// Cooldown before an open breaker transitions to half-open, seconds.
    pub cooldown_secs: u64,
}

impl Default for SemanticBreakerConfig {
    fn default() -> Self {
        Self {
            window_secs: 300,
            min_samples: 200,
            anomaly_rate_threshold: 0.05,
            cooldown_secs: 900,
        }
    }
}

impl Default for ContentSecurityConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            enforcement_mode: "log_only".to_string(),
            dialect: "generic".to_string(),
            hpp: false,
            rollout_bps: 0,
            rollout_salt: String::new(),
            budget: SemanticBudgetConfig::default(),
            lane1: Lane1BudgetConfig::default(),
            body: BodyInspectionConfig::default(),
            breaker: SemanticBreakerConfig::default(),
            attacks: BTreeMap::new(),
            enforcement_overrides: BTreeMap::new(),
            rules_enabled: Vec::new(),
            rules_disabled: Vec::new(),
            uninspectable_body: "block".to_string(),
        }
    }
}

/// Weight sum tolerance (floating-point slack around Σ = 1.0).
const WEIGHT_SUM_EPSILON: f64 = 1e-6;

impl ContentSecurityConfig {
    /// Strictly validate the configuration. Returns a human-readable error
    /// string on the first violation; **never** mutates or re-normalises
    /// (plan §6.2 唯一加载规则: loader 只校验不改写).
    ///
    /// This is the single semantic-validation entry point; the engine's runtime
    /// compilation additionally resolves detector-id strings.
    pub fn validate(&self) -> Result<(), String> {
        match self.enforcement_mode.as_str() {
            "off" | "log_only" | "enforce" => {}
            other => {
                return Err(format!(
                    "content_security.enforcement_mode must be one of off/log_only/enforce, got '{other}'"
                ));
            }
        }

        match self.dialect.as_str() {
            "generic" => {}
            other => {
                return Err(format!(
                    "content_security.dialect only supports 'generic' in P1, got '{other}'"
                ));
            }
        }

        match self.uninspectable_body.as_str() {
            "block" | "allow" => {}
            other => {
                return Err(format!(
                    "content_security.uninspectable_body must be one of block/allow, got '{other}'"
                ));
            }
        }

        if self.rollout_bps > 10_000 {
            return Err(format!(
                "content_security.rollout_bps must be 0..=10000, got {}",
                self.rollout_bps
            ));
        }

        self.budget.validate()?;
        self.lane1.validate()?;
        self.body.validate()?;
        self.breaker.validate()?;

        for (name, family) in &self.attacks {
            if !is_known_attack_family(name) {
                return Err(format!(
                    "content_security.attacks has unknown family '{name}' \
                     (expected sql_injection/rce/xss/traversal/xxe/nosql_injection/ssti/ldap_injection/xpath_injection/deserialization)"
                ));
            }
            family.validate(name)?;
        }

        // Per-family enforcement overrides (E0): each key must be a known family
        // and each value a valid mode. Strict — a typo must fail startup, never
        // silently fall back to the global mode.
        for (name, mode) in &self.enforcement_overrides {
            if !is_known_attack_family(name) {
                return Err(format!(
                    "content_security.enforcement_overrides has unknown family '{name}' \
                     (expected sql_injection/rce/xss/traversal/xxe/nosql_injection/ssti/ldap_injection/xpath_injection/deserialization)"
                ));
            }
            match mode.as_str() {
                "off" | "log_only" | "enforce" => {}
                other => {
                    return Err(format!(
                        "content_security.enforcement_overrides.{name} must be one of \
                         off/log_only/enforce, got '{other}'"
                    ));
                }
            }
        }

        Ok(())
    }
}

impl SemanticBudgetConfig {
    fn validate(&self) -> Result<(), String> {
        let checks: [(&str, u64); 15] = [
            ("max_fields_per_phase", u64::from(self.max_fields_per_phase)),
            ("max_views_per_field", u64::from(self.max_views_per_field)),
            (
                "max_ast_attempts_per_request",
                u64::from(self.max_ast_attempts_per_request),
            ),
            ("max_ast_input_bytes_total", self.max_ast_input_bytes_total as u64),
            (
                "max_html_parse_attempts_per_request",
                u64::from(self.max_html_parse_attempts_per_request),
            ),
            (
                "max_html_parse_input_bytes_total",
                self.max_html_parse_input_bytes_total as u64,
            ),
            ("max_tokens_per_view", u64::from(self.max_tokens_per_view)),
            (
                "max_preprocess_output_bytes_total",
                self.max_preprocess_output_bytes_total as u64,
            ),
            ("max_field_input_bytes", self.max_field_input_bytes as u64),
            ("max_decode_rounds", u64::from(self.max_decode_rounds)),
            ("max_header_field_input_bytes", self.max_header_field_input_bytes as u64),
            ("max_header_ast_attempts", u64::from(self.max_header_ast_attempts)),
            (
                "max_header_html_parse_attempts",
                u64::from(self.max_header_html_parse_attempts),
            ),
            ("lane2_deadline_ms", self.lane2_deadline_ms),
            ("lane2_header_deadline_ms", self.lane2_header_deadline_ms),
        ];
        for (field, value) in checks {
            if value == 0 {
                return Err(format!("content_security.budget.{field} must be > 0"));
            }
        }
        // The header slice is a share of the request's deadline. A larger one
        // would let the header phase spend all of it again, which is the
        // starvation the slice exists to stop.
        if self.lane2_header_deadline_ms > self.lane2_deadline_ms {
            return Err(format!(
                "content_security.budget.lane2_header_deadline_ms ({}) must be <= lane2_deadline_ms ({})",
                self.lane2_header_deadline_ms, self.lane2_deadline_ms
            ));
        }
        Ok(())
    }
}

impl SemanticBreakerConfig {
    fn validate(&self) -> Result<(), String> {
        if self.window_secs == 0 {
            return Err("content_security.breaker.window_secs must be > 0".to_string());
        }
        if self.min_samples == 0 {
            return Err("content_security.breaker.min_samples must be > 0".to_string());
        }
        if self.cooldown_secs == 0 {
            return Err("content_security.breaker.cooldown_secs must be > 0".to_string());
        }
        if !self.anomaly_rate_threshold.is_finite()
            || self.anomaly_rate_threshold <= 0.0
            || self.anomaly_rate_threshold > 1.0
        {
            return Err(format!(
                "content_security.breaker.anomaly_rate_threshold must be in (0.0, 1.0], got {}",
                self.anomaly_rate_threshold
            ));
        }
        Ok(())
    }
}

impl SemanticAttackConfig {
    fn validate(&self, family: &str) -> Result<(), String> {
        if self.block_threshold > 100 {
            return Err(format!(
                "content_security.attacks.{family}.block_threshold must be 0..=100"
            ));
        }
        if self.log_threshold > 100 {
            return Err(format!(
                "content_security.attacks.{family}.log_threshold must be 0..=100"
            ));
        }
        if self.log_threshold > self.block_threshold {
            return Err(format!(
                "content_security.attacks.{family}: log_threshold ({}) must be <= block_threshold ({})",
                self.log_threshold, self.block_threshold
            ));
        }

        // Weights are always range-checked (finite, non-negative). Blind trust
        // of a NaN/negative weight would corrupt the closed score.
        for (detector, weight) in &self.weights {
            if !weight.is_finite() || *weight < 0.0 {
                return Err(format!(
                    "content_security.attacks.{family}.weights.{detector} must be a finite, non-negative number, got {weight}"
                ));
            }
        }

        if self.enabled {
            // An enabled family must have detectors whose weights sum to exactly
            // 1.0. Empty enabled families are illegal (plan §6.2).
            if self.weights.is_empty() {
                return Err(format!(
                    "content_security.attacks.{family} is enabled but has no weights; \
                     an empty attack family must be enabled = false"
                ));
            }
            let sum: f64 = self.weights.values().copied().sum();
            if (sum - 1.0).abs() > WEIGHT_SUM_EPSILON {
                return Err(format!(
                    "content_security.attacks.{family}: enabled detector weights must sum to 1.0, got {sum}"
                ));
            }
        }
        // A disabled family is exempt from the weight-sum rule (plan §6.2).

        Ok(())
    }
}

/// Recognised attack-family keys (must match `waf_engine`'s `AttackKind`).
fn is_known_attack_family(name: &str) -> bool {
    matches!(
        name,
        "sql_injection"
            | "rce"
            | "xss"
            | "traversal"
            | "xxe"
            | "nosql_injection"
            | "ssti"
            | "ldap_injection"
            | "xpath_injection"
            | "deserialization"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_off_and_valid() {
        let cfg = ContentSecurityConfig::default();
        assert!(
            !cfg.enabled,
            "the compiled default must leave the lane off; this says nothing about \
             configs/default.toml, which ships enabled = true"
        );
        assert_eq!(cfg.enforcement_mode, "log_only");
        assert!(!cfg.hpp);
        assert_eq!(cfg.rollout_bps, 0);
        assert!(cfg.attacks.is_empty());
        cfg.validate().expect("default config must validate");
    }

    #[test]
    fn rejects_bad_enforcement_mode() {
        let cfg = ContentSecurityConfig {
            enforcement_mode: "panic".to_string(),
            ..ContentSecurityConfig::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn rejects_enabled_family_with_bad_weight_sum() {
        let mut weights = BTreeMap::new();
        weights.insert("struct_rule".to_string(), 0.5);
        weights.insert("ast".to_string(), 0.3); // sums to 0.8
        let mut attacks = BTreeMap::new();
        attacks.insert(
            "sql_injection".to_string(),
            SemanticAttackConfig {
                enabled: true,
                weights,
                log_threshold: 40,
                block_threshold: 80,
                hard_veto_allowlist: Vec::new(),
            },
        );
        let cfg = ContentSecurityConfig {
            enabled: true,
            attacks,
            ..ContentSecurityConfig::default()
        };
        let err = cfg.validate().expect_err("weight sum 0.8 must be rejected");
        assert!(err.contains("sum to 1.0"), "unexpected error: {err}");
    }

    #[test]
    fn accepts_enabled_family_with_unit_weight_sum() {
        let mut weights = BTreeMap::new();
        weights.insert("struct_rule".to_string(), 0.6);
        weights.insert("ast".to_string(), 0.4);
        let mut attacks = BTreeMap::new();
        attacks.insert(
            "sql_injection".to_string(),
            SemanticAttackConfig {
                enabled: true,
                weights,
                log_threshold: 40,
                block_threshold: 80,
                hard_veto_allowlist: vec!["sql.into_outfile".to_string()],
            },
        );
        let cfg = ContentSecurityConfig {
            enabled: true,
            attacks,
            ..ContentSecurityConfig::default()
        };
        cfg.validate().expect("unit-sum enabled family must validate");
    }

    #[test]
    fn accepts_weight_sum_within_positive_epsilon_boundary() {
        // codex P1a ("epsilon vs clamp口径"): the tolerance is INCLUSIVE at
        // 1 + WEIGHT_SUM_EPSILON. This fixes the exact slack the scorer's
        // `epsilon_weight_slack_still_clamps_to_100` test relies on: a config
        // summing to 1 + 1e-6 must validate (and the scorer's final clamp then
        // absorbs the resulting 100.0001 raw score).
        let mut weights = BTreeMap::new();
        weights.insert("struct_rule".to_string(), 0.6);
        weights.insert("ast".to_string(), 0.4 + WEIGHT_SUM_EPSILON); // sum = 1 + 1e-6
        let mut attacks = BTreeMap::new();
        attacks.insert(
            "sql_injection".to_string(),
            SemanticAttackConfig {
                enabled: true,
                weights,
                log_threshold: 40,
                block_threshold: 80,
                hard_veto_allowlist: Vec::new(),
            },
        );
        let cfg = ContentSecurityConfig {
            enabled: true,
            attacks,
            ..ContentSecurityConfig::default()
        };
        cfg.validate()
            .expect("a weight sum at the +epsilon boundary (1 + 1e-6) must be accepted");
    }

    #[test]
    fn rejects_weight_sum_beyond_epsilon_boundary() {
        // Just past the tolerance (1 + 1e-5) must be rejected — the boundary is
        // tight, so the raw score can never exceed 100 by more than the ~1e-4 the
        // clamp is documented to absorb.
        let mut weights = BTreeMap::new();
        weights.insert("struct_rule".to_string(), 0.6);
        weights.insert("ast".to_string(), 0.4 + 1e-5); // sum = 1 + 1e-5, > epsilon
        let mut attacks = BTreeMap::new();
        attacks.insert(
            "sql_injection".to_string(),
            SemanticAttackConfig {
                enabled: true,
                weights,
                log_threshold: 40,
                block_threshold: 80,
                hard_veto_allowlist: Vec::new(),
            },
        );
        let cfg = ContentSecurityConfig {
            enabled: true,
            attacks,
            ..ContentSecurityConfig::default()
        };
        let err = cfg
            .validate()
            .expect_err("a weight sum beyond the epsilon boundary must be rejected");
        assert!(err.contains("sum to 1.0"), "unexpected error: {err}");
    }

    #[test]
    fn rejects_empty_enabled_family() {
        let mut attacks = BTreeMap::new();
        attacks.insert(
            "xss".to_string(),
            SemanticAttackConfig {
                enabled: true,
                ..SemanticAttackConfig::default()
            },
        );
        let cfg = ContentSecurityConfig {
            enabled: true,
            attacks,
            ..ContentSecurityConfig::default()
        };
        assert!(cfg.validate().is_err(), "empty enabled family must be rejected");
    }

    #[test]
    fn disabled_empty_family_is_exempt() {
        let mut attacks = BTreeMap::new();
        attacks.insert("xss".to_string(), SemanticAttackConfig::default());
        let cfg = ContentSecurityConfig {
            enabled: true,
            attacks,
            ..ContentSecurityConfig::default()
        };
        cfg.validate()
            .expect("disabled empty family must be exempt from weight-sum");
    }

    #[test]
    fn rejects_negative_weight() {
        let mut weights = BTreeMap::new();
        weights.insert("struct_rule".to_string(), -1.0);
        let mut attacks = BTreeMap::new();
        attacks.insert(
            "sql_injection".to_string(),
            SemanticAttackConfig {
                enabled: false, // even a disabled family range-checks weights
                weights,
                ..SemanticAttackConfig::default()
            },
        );
        let cfg = ContentSecurityConfig {
            attacks,
            ..ContentSecurityConfig::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn rejects_threshold_inversion() {
        let mut weights = BTreeMap::new();
        weights.insert("struct_rule".to_string(), 1.0);
        let mut attacks = BTreeMap::new();
        attacks.insert(
            "sql_injection".to_string(),
            SemanticAttackConfig {
                enabled: true,
                weights,
                log_threshold: 90,
                block_threshold: 50,
                hard_veto_allowlist: Vec::new(),
            },
        );
        let cfg = ContentSecurityConfig {
            enabled: true,
            attacks,
            ..ContentSecurityConfig::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn rejects_rollout_bps_over_10000() {
        let cfg = ContentSecurityConfig {
            rollout_bps: 10_001,
            ..ContentSecurityConfig::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn accepts_valid_enforcement_override() {
        let mut overrides = BTreeMap::new();
        overrides.insert("sql_injection".to_string(), "enforce".to_string());
        let cfg = ContentSecurityConfig {
            enabled: true,
            enforcement_overrides: overrides,
            ..ContentSecurityConfig::default()
        };
        cfg.validate().expect("a single-family enforce override must validate");
    }

    #[test]
    fn rejects_enforcement_override_unknown_family() {
        let mut overrides = BTreeMap::new();
        overrides.insert("sqli".to_string(), "enforce".to_string()); // typo
        let cfg = ContentSecurityConfig {
            enforcement_overrides: overrides,
            ..ContentSecurityConfig::default()
        };
        assert!(cfg.validate().is_err(), "an unknown override family must be rejected");
    }

    #[test]
    fn rejects_enforcement_override_bad_mode() {
        let mut overrides = BTreeMap::new();
        overrides.insert("rce".to_string(), "panic".to_string());
        let cfg = ContentSecurityConfig {
            enforcement_overrides: overrides,
            ..ContentSecurityConfig::default()
        };
        assert!(cfg.validate().is_err(), "an unknown override mode must be rejected");
    }

    #[test]
    fn uninspectable_body_defaults_to_block_and_is_validated_strictly() {
        let cfg = ContentSecurityConfig::default();
        assert_eq!(cfg.uninspectable_body, "block");
        assert!(cfg.validate().is_ok());

        let allow = ContentSecurityConfig {
            uninspectable_body: "allow".to_string(),
            ..ContentSecurityConfig::default()
        };
        assert!(allow.validate().is_ok());

        let bad = ContentSecurityConfig {
            uninspectable_body: "log".to_string(),
            ..ContentSecurityConfig::default()
        };
        assert_eq!(
            bad.validate(),
            Err("content_security.uninspectable_body must be one of block/allow, got 'log'".to_string())
        );
    }

    /// Audit V1, CS-01: the Lane 2 deadline and the header-scope caps ship
    /// with their defaults when a config file never names them, and a zero
    /// is refused like every other budget key.
    #[test]
    fn lane2_deadline_and_header_caps_default_and_validate() {
        let absent: ContentSecurityConfig = toml::from_str("enabled = true").expect("parses");
        assert_eq!(absent.budget.lane2_deadline_ms, 5);
        assert_eq!(absent.budget.lane2_header_deadline_ms, 2);
        assert_eq!(absent.budget.max_header_field_input_bytes, 8 * 1024);
        assert_eq!(absent.budget.max_header_ast_attempts, 3);
        assert_eq!(absent.budget.max_header_html_parse_attempts, 3);
        assert!(absent.validate().is_ok());

        let set: ContentSecurityConfig = toml::from_str(
            "[budget]\nlane2_deadline_ms = 20\nmax_header_field_input_bytes = 4096\n\
             max_header_ast_attempts = 1\nmax_header_html_parse_attempts = 2\n",
        )
        .expect("parses");
        assert_eq!(set.budget.lane2_deadline_ms, 20);
        assert_eq!(set.budget.max_header_field_input_bytes, 4096);
        assert_eq!(set.budget.max_header_ast_attempts, 1);
        assert_eq!(set.budget.max_header_html_parse_attempts, 2);

        for (key, zeroed) in [
            (
                "lane2_deadline_ms",
                SemanticBudgetConfig {
                    lane2_deadline_ms: 0,
                    ..SemanticBudgetConfig::default()
                },
            ),
            (
                "lane2_header_deadline_ms",
                SemanticBudgetConfig {
                    lane2_header_deadline_ms: 0,
                    ..SemanticBudgetConfig::default()
                },
            ),
            (
                "max_header_field_input_bytes",
                SemanticBudgetConfig {
                    max_header_field_input_bytes: 0,
                    ..SemanticBudgetConfig::default()
                },
            ),
            (
                "max_header_ast_attempts",
                SemanticBudgetConfig {
                    max_header_ast_attempts: 0,
                    ..SemanticBudgetConfig::default()
                },
            ),
            (
                "max_header_html_parse_attempts",
                SemanticBudgetConfig {
                    max_header_html_parse_attempts: 0,
                    ..SemanticBudgetConfig::default()
                },
            ),
        ] {
            let cfg = ContentSecurityConfig {
                budget: zeroed,
                ..ContentSecurityConfig::default()
            };
            assert_eq!(
                cfg.validate(),
                Err(format!("content_security.budget.{key} must be > 0"))
            );
        }
    }

    /// B10 review F2: the header phase's slice of the Lane 2 deadline is at
    /// most the whole deadline; equal is allowed (no separate slice).
    #[test]
    fn lane2_header_deadline_is_a_share_of_the_deadline() {
        let with = |header: u64, total: u64| ContentSecurityConfig {
            budget: SemanticBudgetConfig {
                lane2_deadline_ms: total,
                lane2_header_deadline_ms: header,
                ..SemanticBudgetConfig::default()
            },
            ..ContentSecurityConfig::default()
        };
        assert!(with(2, 5).validate().is_ok());
        assert!(with(5, 5).validate().is_ok());
        assert_eq!(
            with(6, 5).validate(),
            Err("content_security.budget.lane2_header_deadline_ms (6) must be <= lane2_deadline_ms (5)".to_string())
        );
        let set: ContentSecurityConfig =
            toml::from_str("[budget]\nlane2_deadline_ms = 20\nlane2_header_deadline_ms = 8\n").expect("parses");
        assert_eq!(set.budget.lane2_header_deadline_ms, 8);
        assert!(set.validate().is_ok());
    }

    /// B53 D4/D5: the Lane 1 header scan budget and deadline default to
    /// 256 KiB and 50 ms, `0` switches each off, and values that would refuse
    /// ordinary traffic or bound nothing are rejected.
    #[test]
    fn lane1_header_budget_and_deadline_default_and_validate() {
        let absent: ContentSecurityConfig = toml::from_str("enabled = true").expect("parses");
        assert_eq!(absent.lane1.max_header_scan_bytes, 262_144);
        assert_eq!(absent.lane1.deadline_ms, 50);
        assert_eq!(absent.lane1.max_body_bytes, 65_536);
        assert!(absent.validate().is_ok());

        let set: ContentSecurityConfig =
            toml::from_str("[lane1]\nmax_header_scan_bytes = 0\ndeadline_ms = 0\n").expect("parses");
        assert_eq!((set.lane1.max_header_scan_bytes, set.lane1.deadline_ms), (0, 0));
        assert!(set.validate().is_ok(), "0 switches both off");

        let with = |bytes: usize, ms: u64| ContentSecurityConfig {
            lane1: Lane1BudgetConfig {
                max_header_scan_bytes: bytes,
                deadline_ms: ms,
                ..Lane1BudgetConfig::default()
            },
            ..ContentSecurityConfig::default()
        };
        for ok in [with(16_384, 10), with(1 << 20, 10_000), with(262_144, 50)] {
            assert!(ok.validate().is_ok(), "{:?}", ok.lane1);
        }
        assert_eq!(
            with(16_383, 50).validate(),
            Err(
                "content_security.lane1.max_header_scan_bytes must be 0 (unlimited) or at least 16384, got 16383"
                    .to_string()
            )
        );
        assert!(with(1, 50).validate().is_err());
        for ms in [1, 9, 10_001] {
            assert_eq!(
                with(262_144, ms).validate(),
                Err(format!(
                    "content_security.lane1.deadline_ms must be 0 (off) or 10..=10000, got {ms}"
                )),
            );
        }
    }

    /// B58: the data limit defaults to 1 MiB with `refuse`, the shipped
    /// opaque types and 240 ms per MiB, an older payload without the keys
    /// gets the same, and each key is validated on its own.
    #[test]
    fn body_data_limit_defaults_and_validates() {
        let absent: ContentSecurityConfig = toml::from_str("enabled = true").expect("parses");
        assert_eq!(absent.body.max_data_bytes, 1_048_576);
        assert_eq!(absent.body.over_data_limit, "refuse");
        assert_eq!(absent.body.opaque_types, DEFAULT_OPAQUE_TYPES.to_vec());
        assert_eq!(absent.lane1.deadline_ms_per_mib, 240);
        assert!(absent.validate().is_ok());

        let set: ContentSecurityConfig = toml::from_str(
            "[body]\nmax_data_bytes = 0\nover_data_limit = \"allow\"\nopaque_types = [\"Image/*\", \"application/x-custom\"]\n\
             [lane1]\ndeadline_ms_per_mib = 0\n",
        )
        .expect("parses");
        assert_eq!(set.body.max_data_bytes, 0);
        assert_eq!(set.body.over_data_limit, "allow");
        assert_eq!(set.lane1.deadline_ms_per_mib, 0);
        assert!(
            set.validate().is_ok(),
            "0, allow, mixed case and no allowance are valid"
        );

        let body = |max_data_bytes: usize, over: &str, types: &[&str]| ContentSecurityConfig {
            body: BodyInspectionConfig {
                max_data_bytes,
                over_data_limit: over.to_string(),
                opaque_types: types.iter().map(ToString::to_string).collect(),
            },
            ..ContentSecurityConfig::default()
        };
        assert!(body(65_536, "refuse", &[]).validate().is_ok());
        assert_eq!(
            body(65_535, "refuse", &[]).validate(),
            Err("content_security.body.max_data_bytes must be 0 (no limit) or at least 65536, got 65535".to_string())
        );
        assert!(body(1, "refuse", &[]).validate().is_err());
        for over in ["Refuse", "block", "reject", ""] {
            assert_eq!(
                body(1 << 20, over, &[]).validate(),
                Err(format!(
                    "content_security.body.over_data_limit must be one of refuse/allow, got '{over}'"
                )),
            );
        }
        for bad in [
            "*/*",
            "*/png",
            "image",
            "image/",
            "/png",
            "image/png; q=1",
            "image /png",
            "a/b/c",
            "image/p*g",
            "image/**",
            "image/*png",
            "ima*/png",
        ] {
            assert_eq!(
                body(1 << 20, "refuse", &[bad]).validate(),
                Err(format!(
                    "content_security.body.opaque_types entries must be type/subtype, type/* or \
                     type/prefix*, got '{bad}'"
                )),
            );
        }
        for good in [
            "image/*",
            "application/vnd.rar",
            "application/x-7z-compressed",
            "font/woff2",
            "application/grpc+*",
            "application/grpc-web*",
        ] {
            assert!(body(1 << 20, "refuse", &[good]).validate().is_ok(), "{good}");
        }

        let allowance = |ms: u64| ContentSecurityConfig {
            lane1: Lane1BudgetConfig {
                deadline_ms_per_mib: ms,
                ..Lane1BudgetConfig::default()
            },
            ..ContentSecurityConfig::default()
        };
        assert!(allowance(10_000).validate().is_ok());
        assert_eq!(
            allowance(10_001).validate(),
            Err("content_security.lane1.deadline_ms_per_mib must be 0..=10000, got 10001".to_string())
        );
    }

    #[test]
    fn uninspectable_body_is_block_when_the_key_is_absent() {
        // An older cluster Main's payload, or a config file that never names
        // the key, deserializes to the fail-closed default.
        let absent: ContentSecurityConfig = toml::from_str("enabled = true").expect("parses");
        assert_eq!(absent.uninspectable_body, "block");
        let allow: ContentSecurityConfig = toml::from_str("uninspectable_body = \"allow\"").expect("parses");
        assert_eq!(allow.uninspectable_body, "allow");
    }
}
