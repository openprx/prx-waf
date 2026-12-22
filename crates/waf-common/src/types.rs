use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

/// `GeoIP` information resolved from the client IP address.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GeoIpInfo {
    pub country: String,
    pub province: String,
    pub city: String,
    pub isp: String,
    pub iso_code: String,
}

/// Request context passed through the WAF pipeline
#[derive(Debug, Clone)]
pub struct RequestCtx {
    pub req_id: String,
    /// Client address, **already canonical**.
    ///
    /// Every producer folds an IPv4-mapped IPv6 peer (`::ffff:a.b.c.d`, what a
    /// `[::]` listener reports for an IPv4 client) down to plain IPv4 via
    /// [`crate::net::canonicalize_client_ip`] before filling this field. See
    /// that module for the invariant and the list of normalization points.
    ///
    /// Consumers must therefore **not** normalize again — compare against it
    /// directly.
    pub client_ip: IpAddr,
    pub client_port: u16,
    pub method: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub query: String,
    pub headers: HashMap<String, String>,
    pub body_preview: Bytes,
    pub content_length: u64,
    pub is_tls: bool,
    pub host_config: Arc<HostConfig>,
    /// `GeoIP` info populated by the WAF engine before checks run.
    ///
    /// `None` if `GeoIP` is disabled or the xdb file is missing.
    pub geo: Option<GeoIpInfo>,
}

// ── `ARGS` splitting ──────────────────────────────────────────────────────────

/// Maximum number of `ARGS` members split out of one surface (query string or
/// urlencoded body).
///
/// # Why there is a limit at all
///
/// Per-parameter evaluation multiplies work by the member count: every loaded
/// CRS pattern runs once per member, and the per-invocation cost does not shrink
/// with the member — a 4-byte value costs nearly as much as a 4 KiB one. Against
/// the shipped 216-rule set an extra member costs ~14 us, so an attacker who
/// splits the same bytes across more parameters buys CPU time for free.
///
/// # Why 256 and not the 1000 everyone else uses
///
/// `ModSecurity`'s `SecArgumentsLimit`, PHP's `max_input_vars`, Django's
/// `DATA_UPLOAD_MAX_NUMBER_FIELDS` and Tomcat's `maxParameterCount` all default
/// to 1000 — but those are *parse* limits, where exceeding them means rejecting
/// the request. Here it is a *precision* budget: exceeding it costs sharper
/// matching, never coverage.
///
/// Reaching the limit is **not** a silent drop. [`split_form_args`] emits the
/// entire unsplit remainder as one final nameless member, so every byte of the
/// surface is still handed to the rules — the overflow tail simply degrades to
/// the whole-string behaviour that every request got before splitting existed.
/// The overflow path is therefore never worse than the status quo ante, which
/// makes a low bound cheap: 256 covers the widest realistic HTML form or
/// bulk-edit grid, and it is what keeps the pathological cases close to the
/// pre-splitting cost. Measured (release build, one process, shipped rule set,
/// whole-surface `ARGS` vs. per-parameter `ARGS`):
///
/// | request                        | whole-surface | per-parameter | ratio |
/// |--------------------------------|---------------|---------------|-------|
/// | no query string                | 32.3 us       | 30.5 us       | 0.95x |
/// | 3 query parameters             | 51.2 us       | 76.0 us       | 1.48x |
/// | form POST, 4 parameters        | 44.0 us       | 72.6 us       | 1.65x |
/// | 200 query parameters           | 0.64 ms       | 2.30 ms       | 3.59x |
/// | 8 KiB query, 1 parameter       | 0.67 ms       | 0.73 ms       | 1.10x |
/// | 8 KiB query, 1024 parameters   | 3.29 ms       | 5.71 ms       | 1.73x |
/// | 2000 query parameters          | 6.44 ms       | 8.81 ms       | 1.37x |
///
/// At a 1000-member budget the last two rows read 15.0 ms (4.6x) and 17.9 ms
/// (2.8x) instead — i.e. the budget, not the splitting, is what bounds the
/// amplification an attacker can buy with a fixed number of bytes.
pub const MAX_FORM_ARGS: usize = 256;

/// One `name=value` member of a urlencoded surface, **still percent-encoded**.
///
/// Splitting happens before decoding, which is the order `ModSecurity`'s parser
/// uses and the only order that is correct: an encoded `%26` inside a value is
/// a literal `&` in the value, not a member separator, and decoding first would
/// turn it into one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawArg<'a> {
    /// Text left of the first `=`, or the whole member when it carries no `=`.
    pub name: &'a str,
    /// Text right of the first `=`; empty when the member carries no `=`.
    pub value: &'a str,
}

/// Split a urlencoded surface (`a=1&b=2`) into its members.
///
/// * The separator is `&` only — `ModSecurity`'s `SecArgumentSeparator` default.
/// * A member with no `=` contributes its text as the **name** and an empty
///   value, so `?phpsessid` names a parameter (which is exactly what CRS-943110
///   tests) rather than being an anonymous value.
/// * Empty members (`a=1&&b=2`, a trailing `&`) are skipped: `ModSecurity`
///   creates no `ARGS` entry for them.
/// * Repeated names are preserved in order and never merged — HTTP parameter
///   pollution has to stay visible to the rules (see the `ARGS` note in
///   `checks::owasp`).
/// * At most [`MAX_FORM_ARGS`] members are produced; see that constant for what
///   happens to the remainder.
#[must_use]
pub fn split_form_args(input: &str) -> Vec<RawArg<'_>> {
    let mut out: Vec<RawArg<'_>> = Vec::new();
    let mut rest = input;
    while !rest.is_empty() {
        let (member, tail) = rest.split_once('&').unwrap_or((rest, ""));
        if out.len() + 1 == MAX_FORM_ARGS && !tail.is_empty() {
            // Budget spent and more to come: hand the unsplit remainder over as
            // one member rather than dropping it. `name` stays empty so an
            // `ARGS_NAMES` rule — whose patterns are anchored parameter names —
            // is not run against a string that is not a parameter name.
            // Values still reach `ARGS`; the names past the budget no longer
            // reach `ARGS_NAMES`. That is a real, if narrow, coverage loss and
            // docs/dos-budget.md §1.3 lists it as one.
            crate::metrics::record_budget_event(crate::metrics::BudgetEvent::FormArgsFolded);
            out.push(RawArg { name: "", value: rest });
            return out;
        }
        rest = tail;
        if member.is_empty() {
            continue;
        }
        let (name, value) = member.split_once('=').unwrap_or((member, ""));
        out.push(RawArg { name, value });
    }
    out
}

/// `true` when `content_type` announces a body the `ARGS_POST` splitter can
/// read.
///
/// Only `application/x-www-form-urlencoded` qualifies. JSON / XML / GraphQL /
/// multipart bodies are structured formats whose members are extracted by Lane
/// 2's `struct_extract`; splitting them here on `&` and `=` would invent
/// parameters that do not exist.
#[must_use]
pub fn is_form_urlencoded(content_type: Option<&str>) -> bool {
    content_type.is_some_and(|ct| {
        ct.split(';')
            .next()
            .unwrap_or(ct)
            .trim()
            .eq_ignore_ascii_case("application/x-www-form-urlencoded")
    })
}

// ── Response-phase context ────────────────────────────────────────────────────

/// Context handed to the response-phase detectors.
///
/// # Why this is a separate struct and not a field on [`RequestCtx`]
///
/// The obvious alternative — `RequestCtx { response: Option<ResponseCtx>, .. }`
/// — is wrong twice over. Every request-phase construction site would have to
/// name a field that is *structurally* always `None` there (the response does
/// not exist yet), and every request-phase detector would be handed a field it
/// must remember to ignore; "always `None` on this code path" is a comment, not
/// a type. It also costs the hot path: [`RequestCtx`] is cloned once per body
/// inspection window, so widening it is paid by every request whether or not a
/// response is ever inspected.
///
/// Nesting the other way round matches the real data dependency. Response-phase
/// rules are routinely written against request variables too — CRS 954101
/// (`RESPONSE_STATUS "!@rx ^404$"`) only means anything next to the request that
/// provoked it — so a response context without its request would be unable to
/// express the upstream rule set. Owning the request also makes the struct
/// self-contained, so it can be built once in the gateway and handed to the
/// detectors without lifetime plumbing through Pingora's `&mut` filter
/// callbacks.
#[derive(Debug, Clone)]
pub struct ResponseCtx {
    /// The request this response answers, exactly as the request phase saw it
    /// (`GeoIP`-enriched, folded headers).
    pub request: RequestCtx,
    /// Upstream response status code (`ModSecurity` `RESPONSE_STATUS`).
    pub status: u16,
    /// Folded, lower-cased response headers (`ModSecurity` `RESPONSE_HEADERS`).
    pub headers: HashMap<String, String>,
    /// The slice of the response body handed to the detectors
    /// (`ModSecurity` `RESPONSE_BODY`).
    ///
    /// Empty in the response-header phase. In the body phase this is one
    /// inspection window, which for a streamed response is a *portion* of the
    /// body rather than the whole of it.
    pub body_preview: Bytes,
    /// `true` when the body is larger than the inspection ceiling, so bytes
    /// beyond this window will never be shown to a detector.
    ///
    /// A rule that concludes "no leak present" must treat this as "no leak in
    /// the inspected prefix". This is the same distinction `ModSecurity` draws
    /// with `SecResponseBodyLimitAction ProcessPartial`.
    pub body_truncated: bool,
}

impl ResponseCtx {
    /// Value of a response header by (lower-cased) name.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }

    /// `Content-Type` of the response, if it declared one.
    #[must_use]
    pub fn content_type(&self) -> Option<&str> {
        self.header("content-type")
    }

    /// `Content-Encoding` of the response, if it declared one.
    #[must_use]
    pub fn content_encoding(&self) -> Option<&str> {
        self.header("content-encoding")
    }
}

/// Response media types the response-phase detectors are allowed to read.
///
/// # Where this list comes from
///
/// It is **not** from CRS. `tx.allowed_response_content_type` does not exist in
/// the Core Rule Set (verified against v4.25.0: neither `crs-setup.conf.example`
/// nor `rules/` mentions it — only the request-side
/// `tx.allowed_request_content_type` exists, defaulted by rule 901xxx and
/// consumed by 920420). CRS delegates response-body MIME gating entirely to the
/// connector, which is `ModSecurity`'s `SecResponseBodyMimeType` — its
/// `modsecurity.conf-recommended` default being `text/plain text/html text/xml`.
///
/// This list is that default plus the structured text types a modern origin
/// actually serves errors and stack traces in (`application/json`,
/// `application/xml`, `application/xhtml+xml`). Everything else — images,
/// video, fonts, archives, `application/octet-stream`, and critically
/// `text/event-stream` — is never buffered and never scanned, because scanning
/// it can only cost latency and invent false positives.
pub const INSPECTABLE_RESPONSE_MEDIA_TYPES: &[&str] = &[
    "text/plain",
    "text/html",
    "text/xml",
    "application/xml",
    "application/xhtml+xml",
    "application/json",
    "text/json",
];

/// The media type of a `Content-Type` value: everything left of the first `;`,
/// trimmed. `text/html; charset=utf-8` → `text/html`.
#[must_use]
pub fn media_type_essence(content_type: &str) -> &str {
    content_type.split(';').next().unwrap_or(content_type).trim()
}

/// `true` when a response declaring `content_type` may be shown to the
/// response-phase detectors.
///
/// A response with **no** `Content-Type` is not inspected. The alternative —
/// guessing `text/plain` — would put every untyped byte stream (the exact shape
/// of a file download) through the detectors, and there is no honest way to tell
/// those apart from an untyped error page.
#[must_use]
pub fn is_inspectable_response_media_type(content_type: Option<&str>) -> bool {
    let Some(raw) = content_type else {
        return false;
    };
    let essence = media_type_essence(raw);
    INSPECTABLE_RESPONSE_MEDIA_TYPES
        .iter()
        .any(|allowed| essence.eq_ignore_ascii_case(allowed))
}

/// `true` when `Content-Encoding` makes the response body opaque to detectors
/// that match plaintext patterns.
///
/// CRS handles this with rules 950010 … 956010, each of which opens its file
/// with `SecRule RESPONSE_HEADERS:Content-Encoding "@pm gzip compress deflate br
/// zstd" … skipAfter:END-RESPONSE-<file>` — i.e. upstream simply gives up on a
/// compressed response rather than matching regexes against compressed bytes.
///
/// This predicate is deliberately **stricter** than that phrase list: any
/// content coding other than `identity` counts as opaque, so a coding CRS's
/// `@pm` list has never heard of does not silently become "scan the ciphertext",
/// which is pure cost and a fresh false-positive source.
#[must_use]
pub fn is_opaque_content_encoding(content_encoding: Option<&str>) -> bool {
    let Some(raw) = content_encoding else {
        return false;
    };
    raw.split(',')
        .map(str::trim)
        .any(|coding| !coding.is_empty() && !coding.eq_ignore_ascii_case("identity"))
}

/// WAF action decision
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WafAction {
    Allow,
    Block {
        status: u16,
        body: Option<String>,
    },
    LogOnly,
    Redirect {
        url: String,
    },
    /// A complete answer the WAF gives itself instead of forwarding: the
    /// interactive challenge page and its verification (B07). Every header
    /// in `headers` is written as given; the gateway adds nothing but the
    /// framing.
    Respond {
        status: u16,
        headers: Vec<(String, String)>,
        body: String,
    },
}

/// WAF decision with context
#[derive(Debug, Clone)]
pub struct WafDecision {
    pub action: WafAction,
    pub result: Option<DetectionResult>,
}

impl WafDecision {
    pub const fn allow() -> Self {
        Self {
            action: WafAction::Allow,
            result: None,
        }
    }

    pub const fn block(status: u16, body: Option<String>, result: DetectionResult) -> Self {
        Self {
            action: WafAction::Block { status, body },
            result: Some(result),
        }
    }

    pub const fn is_allowed(&self) -> bool {
        matches!(self.action, WafAction::Allow | WafAction::LogOnly)
    }
}

/// Detection phase
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Phase {
    IpWhitelist = 1,
    IpBlacklist = 2,
    UrlWhitelist = 3,
    UrlBlacklist = 4,
    SqlInjection = 5,
    Xss = 6,
    Rce = 7,
    Scanner = 8,
    DirTraversal = 9,
    Bot = 10,
    RateLimit = 11,
    /// Custom scripted rules engine
    CustomRule = 12,
    /// OWASP Core Rule Set checks
    Owasp = 13,
    /// Sensitive word / data-leak detection
    Sensitive = 14,
    /// Anti-hotlinking (Referer check)
    AntiHotlink = 15,
    /// `CrowdSec` bouncer / `AppSec` decision
    CrowdSec = 16,
    /// `GeoIP`-based access control
    GeoIp = 17,
    /// Community threat intelligence blocklist
    Community = 18,
    /// XML external entity injection (Lane 2 semantic `xxe` family, T2-A)
    Xxe = 19,
    /// `NoSQL` (`MongoDB`-style operator) injection (Lane 2 semantic
    /// `nosql_injection` family, T2-B)
    NoSqlInjection = 20,
    /// Server-side template injection (Lane 2 semantic `ssti` family, T2-C)
    Ssti = 21,
    /// LDAP search-filter injection (Lane 2 semantic `ldap_injection` family,
    /// T2-D)
    LdapInjection = 22,
    /// `XPath` / `XQuery` injection (Lane 2 semantic `xpath_injection` family,
    /// T2-E)
    XpathInjection = 23,
    /// Unsafe / insecure deserialization — object-injection & gadget-chain
    /// signatures (Lane 2 semantic `deserialization` family, T2-F)
    Deserialization = 24,
    /// Response-header phase — `ModSecurity` `phase:3`. The status line and the
    /// response headers are available; the body is not.
    ResponseHeaders = 25,
    /// Response-body phase — `ModSecurity` `phase:4`. The (bounded, possibly
    /// truncated) response body is available alongside the headers.
    ResponseBody = 26,
    /// API contract (C02): the request against its site's imported OpenAPI
    /// document — unknown endpoints, parameters and fields, types, required
    /// values and constraints.
    ApiSchema = 27,
}

impl Phase {
    /// Every phase, for exhaustive iteration.
    ///
    /// Written out rather than derived because the metrics exposition has to
    /// name every `phase` series even at zero — a detection counter that only
    /// appears once it has fired is a counter no dashboard can be built on
    /// ahead of the incident. `phase_list_is_exhaustive` keeps this honest.
    pub const ALL: [Self; 27] = [
        Self::IpWhitelist,
        Self::IpBlacklist,
        Self::UrlWhitelist,
        Self::UrlBlacklist,
        Self::SqlInjection,
        Self::Xss,
        Self::Rce,
        Self::Scanner,
        Self::DirTraversal,
        Self::Bot,
        Self::RateLimit,
        Self::CustomRule,
        Self::Owasp,
        Self::Sensitive,
        Self::AntiHotlink,
        Self::CrowdSec,
        Self::GeoIp,
        Self::Community,
        Self::Xxe,
        Self::NoSqlInjection,
        Self::Ssti,
        Self::LdapInjection,
        Self::XpathInjection,
        Self::Deserialization,
        Self::ResponseHeaders,
        Self::ResponseBody,
        Self::ApiSchema,
    ];

    /// Largest value [`Self::index`] can return. Discriminants start at 1, so a
    /// table indexed by phase needs `MAX_INDEX + 1` slots.
    pub const MAX_INDEX: usize = Self::ApiSchema as usize;

    /// Dense index for table lookup. This is the discriminant, so it is stable
    /// as long as the discriminants are — and they are already load-bearing
    /// (they are persisted in `security_events.phase`).
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Label value for the `phase` metric label.
    ///
    /// Deliberately not [`std::fmt::Display`]: that is prose for an operator
    /// reading a block page ("SQL Injection"), and it contains spaces and
    /// capitals. This is a stable, lowercase, underscore-separated identifier —
    /// changing one of these strings breaks somebody's alerting rule, so they
    /// are written here once and never derived from the display name.
    #[must_use]
    pub const fn metric_label(self) -> &'static str {
        match self {
            Self::IpWhitelist => "ip_whitelist",
            Self::IpBlacklist => "ip_blacklist",
            Self::UrlWhitelist => "url_whitelist",
            Self::UrlBlacklist => "url_blacklist",
            Self::SqlInjection => "sql_injection",
            Self::Xss => "xss",
            Self::Rce => "rce",
            Self::Scanner => "scanner",
            Self::DirTraversal => "dir_traversal",
            Self::Bot => "bot",
            Self::RateLimit => "rate_limit",
            Self::CustomRule => "custom_rule",
            Self::Owasp => "owasp",
            Self::Sensitive => "sensitive",
            Self::AntiHotlink => "anti_hotlink",
            Self::CrowdSec => "crowdsec",
            Self::GeoIp => "geoip",
            Self::Community => "community",
            Self::Xxe => "xxe",
            Self::NoSqlInjection => "nosql_injection",
            Self::Ssti => "ssti",
            Self::LdapInjection => "ldap_injection",
            Self::XpathInjection => "xpath_injection",
            Self::Deserialization => "deserialization",
            Self::ResponseHeaders => "response_headers",
            Self::ResponseBody => "response_body",
            Self::ApiSchema => "api_schema",
        }
    }
}

impl std::fmt::Display for Phase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::IpWhitelist => write!(f, "IP Whitelist"),
            Self::IpBlacklist => write!(f, "IP Blacklist"),
            Self::UrlWhitelist => write!(f, "URL Whitelist"),
            Self::UrlBlacklist => write!(f, "URL Blacklist"),
            Self::SqlInjection => write!(f, "SQL Injection"),
            Self::Xss => write!(f, "XSS"),
            Self::Rce => write!(f, "RCE"),
            Self::Scanner => write!(f, "Scanner"),
            Self::DirTraversal => write!(f, "Directory Traversal"),
            Self::Bot => write!(f, "Bot"),
            Self::RateLimit => write!(f, "Rate Limit"),
            Self::CustomRule => write!(f, "Custom Rule"),
            Self::Owasp => write!(f, "OWASP CRS"),
            Self::Sensitive => write!(f, "Sensitive Data"),
            Self::AntiHotlink => write!(f, "Anti-Hotlink"),
            Self::CrowdSec => write!(f, "CrowdSec"),
            Self::GeoIp => write!(f, "GeoIP"),
            Self::Community => write!(f, "Community"),
            Self::Xxe => write!(f, "XXE"),
            Self::NoSqlInjection => write!(f, "NoSQL Injection"),
            Self::Ssti => write!(f, "SSTI"),
            Self::LdapInjection => write!(f, "LDAP Injection"),
            Self::XpathInjection => write!(f, "XPath Injection"),
            Self::Deserialization => write!(f, "Unsafe Deserialization"),
            Self::ResponseHeaders => write!(f, "Response Headers"),
            Self::ResponseBody => write!(f, "Response Body"),
            Self::ApiSchema => write!(f, "API Schema"),
        }
    }
}

/// Detection result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionResult {
    pub rule_id: Option<String>,
    pub rule_name: String,
    pub phase: Phase,
    pub detail: String,
}

/// Host configuration matching `SamWaf` Hosts model
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostConfig {
    pub code: String,
    pub host: String,
    pub port: u16,
    /// Whether the *site* is TLS.
    ///
    /// Its unambiguous consumer is ACME: `prx-waf` requests and renews a
    /// certificate for every registered host with `ssl = true` and no active
    /// cert. That is a statement about what clients speak to this site, not
    /// about what this process speaks to the origin.
    ///
    /// It has historically also been the *upstream* TLS switch on both data
    /// paths, which is the second job described on [`Self::upstream_ssl`]. Read
    /// [`Self::upstream_uses_tls`], never this field, when the question is how
    /// to dial the backend.
    pub ssl: bool,
    /// Whether the *upstream* is dialled over TLS, when the answer differs from
    /// [`Self::ssl`].
    ///
    /// `None` — the default, and what every database row yields, since there is
    /// no column for it — falls back to `ssl`, which is exactly what both data
    /// paths did before this field existed. Setting it makes the upstream
    /// scheme independent of the site's own scheme.
    ///
    /// The field exists because `ssl` was answering two different questions
    /// with one bit. "Clients reach this site over HTTPS" and "this proxy
    /// reaches the origin over HTTPS" are independent in the commonest reverse
    /// proxy there is — public TLS in front, plaintext to `127.0.0.1:8080`
    /// behind — and `ssl = true` was the only way to say the first, so it
    /// silently said the second too and the origin connection failed. Both
    /// protocols got this wrong identically (`gateway::proxy::upstream_peer`,
    /// `gateway::http3::upstream_scheme`), so the split is not an HTTP/3
    /// question.
    ///
    /// The fallback is kept rather than defaulting to plaintext because the
    /// alternative failure is worse: an operator relying on `ssl = true` to get
    /// a TLS backend would have been silently downgraded to cleartext by the
    /// change, and a proxy that quietly stops encrypting is a security
    /// regression, whereas a 502 is loud. `init_async` warns at startup on
    /// every host that is still relying on the fallback.
    #[serde(default)]
    pub upstream_ssl: Option<bool>,
    pub guard_status: bool,
    pub remote_host: String,
    pub remote_port: u16,
    pub remote_ip: Option<String>,
    pub cert_file: Option<String>,
    pub key_file: Option<String>,
    pub remarks: Option<String>,
    pub start_status: bool,
    pub exclude_url_log: Vec<String>,
    pub is_enable_load_balance: bool,
    pub load_balance_strategy: LoadBalanceStrategy,
    pub defense_config: DefenseConfig,
    pub log_only_mode: bool,
    /// Custom HTML block page template; placeholders: `{{req_id}}`, `{{rule_name}}`, `{{client_ip}}`
    pub block_page_template: Option<String>,
    /// Optional multi-backend pool for load balancing.
    ///
    /// When empty (the default), the single `remote_host`/`remote_port` pair is
    /// used verbatim — this preserves the historical single-backend behaviour
    /// and keeps existing configs working unchanged. When non-empty, a
    /// `LoadBalancer` is built for this host and requests are distributed across
    /// the listed backends according to `load_balance_strategy`.
    #[serde(default)]
    pub backends: Vec<BackendConfig>,
    /// Rate-limit policies per route template and verified identity (B06),
    /// enforced next to the site-wide CC bucket of `defense_config`.
    #[serde(default, skip_serializing_if = "crate::rate_limit::RateLimitConfig::is_empty")]
    pub rate_limit: crate::rate_limit::RateLimitConfig,
    /// Interactive challenge settings (B07), read when a custom rule with
    /// action `challenge` matches.
    #[serde(default, skip_serializing_if = "crate::challenge::ChallengeConfig::is_default")]
    pub challenge: crate::challenge::ChallengeConfig,
    /// Owning tenant identifier for tenant-scoped caching and telemetry isolation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
}

/// Health probe transport for a load-balanced backend.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum BackendProbeType {
    #[default]
    Tcp,
    Http,
    Https,
}

impl BackendProbeType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "tcp" => Some(Self::Tcp),
            "http" => Some(Self::Http),
            "https" => Some(Self::Https),
            _ => None,
        }
    }
}

/// A single upstream backend in a load-balanced pool.
///
/// This is the *serializable* configuration counterpart of the runtime
/// `gateway::lb::Backend` (which additionally carries health/connection state).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackendConfig {
    /// Upstream host or IP.
    pub host: String,
    /// Upstream port.
    pub port: u16,
    /// Relative weight for `WeightedRoundRobin` (defaults to 1). Ignored by
    /// strategies that do not consider weight.
    #[serde(default = "default_backend_weight")]
    pub weight: u32,
    /// Probe transport (`tcp`, `http`, `https`).
    #[serde(default)]
    pub probe_type: BackendProbeType,
    /// Optional HTTP/HTTPS health probe path (bound strictly to `host:port`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_check_url: Option<String>,
    /// Seconds between health probes for this backend.
    #[serde(default = "default_health_interval_secs")]
    pub health_check_interval_secs: u32,
    /// Per-probe timeout in milliseconds.
    #[serde(default = "default_probe_timeout_ms")]
    pub probe_timeout_ms: u32,
    /// Consecutive successes required to mark a backend healthy.
    #[serde(default = "default_healthy_threshold")]
    pub healthy_threshold: u32,
    /// Consecutive failures required to mark a backend unhealthy.
    #[serde(default = "default_unhealthy_threshold")]
    pub unhealthy_threshold: u32,
    /// Minimum acceptable HTTP status code for HTTP/HTTPS probes.
    #[serde(default = "default_expected_status_min")]
    pub expected_status_min: u16,
    /// Maximum acceptable HTTP status code for HTTP/HTTPS probes.
    #[serde(default = "default_expected_status_max")]
    pub expected_status_max: u16,
}

impl Default for BackendConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 80,
            weight: default_backend_weight(),
            probe_type: BackendProbeType::Tcp,
            health_check_url: None,
            health_check_interval_secs: default_health_interval_secs(),
            probe_timeout_ms: default_probe_timeout_ms(),
            healthy_threshold: default_healthy_threshold(),
            unhealthy_threshold: default_unhealthy_threshold(),
            expected_status_min: default_expected_status_min(),
            expected_status_max: default_expected_status_max(),
        }
    }
}

impl BackendConfig {
    /// Build a default TCP-probed backend config with the given address and weight.
    #[must_use]
    pub fn simple(host: impl Into<String>, port: u16, weight: u32) -> Self {
        Self {
            host: host.into(),
            port,
            weight,
            ..Self::default()
        }
    }
}

const fn default_backend_weight() -> u32 {
    1
}

const fn default_health_interval_secs() -> u32 {
    10
}

const fn default_probe_timeout_ms() -> u32 {
    5000
}

const fn default_healthy_threshold() -> u32 {
    1
}

const fn default_unhealthy_threshold() -> u32 {
    2
}

const fn default_expected_status_min() -> u16 {
    200
}

const fn default_expected_status_max() -> u16 {
    399
}

impl HostConfig {
    /// Whether to dial this host's upstream over TLS.
    ///
    /// The single answer for both data paths — `gateway::proxy::upstream_peer`
    /// (HTTP/1.1 and HTTP/2, via `HttpPeer::new`) and
    /// `gateway::http3::upstream_scheme` (the `http`/`https` in the forwarded
    /// URL). Neither reads [`Self::ssl`] directly any more, so the two protocols
    /// cannot drift apart on the question.
    ///
    /// [`Self::upstream_ssl`] wins when set; otherwise this is `ssl`, which is
    /// what both call sites used unconditionally before and is why nothing about
    /// an existing deployment changes.
    #[must_use]
    pub const fn upstream_uses_tls(&self) -> bool {
        match self.upstream_ssl {
            Some(explicit) => explicit,
            None => self.ssl,
        }
    }

    /// Whether this host reaches its upstream over TLS only because
    /// [`Self::upstream_ssl`] is unset and [`Self::ssl`] is true — i.e. it is
    /// relying on the compatibility fallback, and its origin connection is
    /// encrypted as a side effect of a statement about the *site's* scheme.
    ///
    /// Startup reports these so the ambiguity is loud once rather than a 502
    /// nobody can explain. `ssl = false` is not ambiguous: both readings agree.
    #[must_use]
    pub const fn upstream_tls_is_inferred_from_site_tls(&self) -> bool {
        self.upstream_ssl.is_none() && self.ssl
    }
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            code: String::new(),
            host: String::new(),
            port: 80,
            ssl: false,
            upstream_ssl: None,
            guard_status: true,
            remote_host: String::new(),
            remote_port: 8080,
            remote_ip: None,
            cert_file: None,
            key_file: None,
            remarks: None,
            start_status: true,
            exclude_url_log: Vec::new(),
            is_enable_load_balance: false,
            load_balance_strategy: LoadBalanceStrategy::RoundRobin,
            defense_config: DefenseConfig::default(),
            log_only_mode: false,
            block_page_template: None,
            backends: Vec::new(),
            rate_limit: crate::rate_limit::RateLimitConfig::default(),
            challenge: crate::challenge::ChallengeConfig::default(),
            tenant_id: None,
        }
    }
}

/// Load balancing strategy
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LoadBalanceStrategy {
    #[default]
    RoundRobin,
    IpHash,
    WeightedRoundRobin,
    LeastConnections,
}

impl LoadBalanceStrategy {
    /// The value stored for this strategy in the `hosts.load_balance_stage`
    /// column: 0 round robin (the default of every row), 1 weighted round
    /// robin, 2 IP hash, 3 least connections.
    #[must_use]
    pub const fn stage(self) -> i32 {
        match self {
            Self::RoundRobin => 0,
            Self::WeightedRoundRobin => 1,
            Self::IpHash => 2,
            Self::LeastConnections => 3,
        }
    }

    /// The strategy a stored `hosts.load_balance_stage` names, `None` for a
    /// value no strategy is stored as.
    #[must_use]
    pub const fn from_stage(stage: i32) -> Option<Self> {
        match stage {
            0 => Some(Self::RoundRobin),
            1 => Some(Self::WeightedRoundRobin),
            2 => Some(Self::IpHash),
            3 => Some(Self::LeastConnections),
            _ => None,
        }
    }
}

/// The largest backend weight the admin API accepts. Weighted round robin
/// sums the weights of a pool in a `u32`, so an unbounded weight could
/// overflow that sum.
pub const MAX_BACKEND_WEIGHT: u32 = 10_000;

/// Defense configuration per host.
///
/// **A3 contract — these toggles gate Lane 1 (legacy) checkers ONLY.** The
/// per-host `sqli` / `xss` / `rce` / `dir_traversal` flags below switch the
/// frozen Lane 1 regex checkers for this host. They are **independent** of the
/// Lane 2 semantic content-security families (`[content_security.attacks.*]` in
/// `configs/default.toml`): turning off a host's `sqli` here does **not** turn
/// off that host's Lane 2 `sql_injection` family — the two switch sets must be
/// managed separately (chosen contract: *explicit separation*, not linkage).
/// The single per-host kill switch for **both** lanes' blocking is the host's
/// `log_only_mode`, which downgrades every Lane 1 veto AND every Lane 2 enforce
/// Block to a `LogOnly` event. Runtime per-host, per-detector Lane 1 gating of
/// Lane 2 remains a backlog item — but these toggles themselves **do** have a
/// runtime write path: the admin API persists them into `hosts.defense_json`
/// and `host_runtime_config` projects them straight onto the live
/// [`HostConfig`](crate::HostConfig) the router serves, so an API host
/// create/update takes effect without a restart. See the full A3 note in
/// `configs/default.toml`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::struct_field_names)]
pub struct DefenseConfig {
    pub bot: bool,
    pub sqli: bool,
    pub xss: bool,
    pub scan: bool,
    pub rce: bool,
    pub sensitive: bool,
    pub dir_traversal: bool,
    /// Enable the OWASP Core Rule Set check. Default: `true` at paranoia 1.
    ///
    /// Low false-positive: paranoia 1 only. The rules come from the pack
    /// `[owasp] rule_pack` / `rules_dir` select; a missing pack leaves the
    /// check with an empty set (it no-ops, the startup log says so at ERROR
    /// and `GET /ready` answers 503). Never blocks legitimate traffic on a
    /// fresh install.
    pub owasp_set: bool,
    /// CC / rate-limit protection enabled
    #[serde(default = "bool_true")]
    pub cc: bool,
    /// Token bucket refill rate (requests per second)
    #[serde(default = "default_cc_rps")]
    pub cc_rps: f64,
    /// Token bucket burst capacity
    #[serde(default = "default_cc_burst")]
    pub cc_burst: u32,
    /// Violations before auto-ban
    #[serde(default = "default_cc_ban_threshold")]
    pub cc_ban_threshold: u32,
    /// Auto-ban duration in seconds
    #[serde(default = "default_cc_ban_duration_secs")]
    pub cc_ban_duration_secs: u64,
    /// OWASP CRS paranoia level (1-4, default 1 = most permissive)
    #[serde(default = "default_owasp_paranoia")]
    pub owasp_paranoia: u8,
    /// This host's `content_security.body.max_data_bytes` (B58): `0` = no
    /// limit below the gateway ceiling, otherwise at least 65 536. `None`
    /// takes the global value.
    ///
    /// Read leniently: a value of the wrong type is reported at ERROR and
    /// ignored, and a value out of range is reported by the engine, which
    /// uses the global value instead. Either way only this field falls back;
    /// a strict read would fail the whole `DefenseConfig`, and the admin API
    /// then serves the host with every toggle at its default.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lenient_max_data_body_bytes"
    )]
    pub max_data_body_bytes: Option<usize>,
    /// This host's `content_security.body.over_data_limit` (B58):
    /// `"refuse"` or `"allow"`. `None` takes the global value. Read and
    /// checked as [`Self::max_data_body_bytes`] is.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lenient_over_data_limit"
    )]
    pub over_data_limit: Option<String>,
    /// This host's request media types for CRS-920420 (B59): replaces
    /// `[owasp] allowed_request_content_types` for this host when set, with
    /// the same entries (`type/subtype`, `type/*`, `type/prefix*`,
    /// `type/*suffix`, or `*/*` for every type; lowercase, at least one).
    /// `None` takes the global list. `[owasp] refused_request_content_types`
    /// applies whatever this list says.
    ///
    /// Read leniently: a value that is not a list of strings is reported at
    /// ERROR and read as absent, and a list with an invalid entry is reported
    /// by the engine, which uses the global list instead. Either way only
    /// this field falls back; the rest of the host's config is kept.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lenient_allowed_request_content_types"
    )]
    pub allowed_request_content_types: Option<Vec<String>>,
}

/// A per-host override as read: the value, or something else in its place.
#[derive(Deserialize)]
#[serde(untagged)]
enum HostOverride<T> {
    Value(T),
    Other(serde::de::IgnoredAny),
}

/// Read an optional per-host override without ever failing the host config
/// around it: a value of the wrong type is reported at ERROR, by field name
/// and never by value, and read as absent, so the global value `global`
/// applies to that field alone.
fn lenient_host_override<'de, D, T>(
    deserializer: D,
    field: &'static str,
    global: &'static str,
) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(match Option::<HostOverride<T>>::deserialize(deserializer)? {
        Some(HostOverride::Value(value)) => Some(value),
        Some(HostOverride::Other(_)) => {
            tracing::error!(
                field,
                global,
                "defense_config.{field} has a value of the wrong type; it is ignored and the global \
                 {global} applies to this host"
            );
            None
        }
        None => None,
    })
}

fn lenient_allowed_request_content_types<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<String>>, D::Error> {
    lenient_host_override(
        deserializer,
        "allowed_request_content_types",
        "owasp.allowed_request_content_types",
    )
}

fn lenient_max_data_body_bytes<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<usize>, D::Error> {
    lenient_host_override(
        deserializer,
        "max_data_body_bytes",
        "content_security.body.max_data_bytes",
    )
}

fn lenient_over_data_limit<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    lenient_host_override(deserializer, "over_data_limit", "content_security.body.over_data_limit")
}

const fn bool_true() -> bool {
    true
}
const fn default_cc_rps() -> f64 {
    100.0
}
const fn default_cc_burst() -> u32 {
    200
}
const fn default_cc_ban_threshold() -> u32 {
    10
}
const fn default_cc_ban_duration_secs() -> u64 {
    300
}
const fn default_owasp_paranoia() -> u8 {
    1
}

impl Default for DefenseConfig {
    fn default() -> Self {
        Self {
            bot: true,
            sqli: true,
            xss: true,
            scan: true,
            rce: true,
            sensitive: true,
            dir_traversal: true,
            // OWASP CRS on by default (paranoia 1). Safe: embedded fallback
            // rules + graceful no-op when no rules load (see field docs).
            owasp_set: true,
            cc: true,
            cc_rps: default_cc_rps(),
            cc_burst: default_cc_burst(),
            cc_ban_threshold: default_cc_ban_threshold(),
            cc_ban_duration_secs: default_cc_ban_duration_secs(),
            owasp_paranoia: default_owasp_paranoia(),
            max_data_body_bytes: None,
            over_data_limit: None,
            allowed_request_content_types: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(input: &str) -> Vec<(&str, &str)> {
        split_form_args(input).into_iter().map(|a| (a.name, a.value)).collect()
    }

    /// The compatibility half of the `ssl` split: an unset `upstream_ssl` must
    /// reproduce what both data paths did when they read `ssl` directly, or
    /// every existing deployment changes behaviour on upgrade.
    #[test]
    fn upstream_tls_falls_back_to_site_tls() {
        let plain = HostConfig::default();
        assert!(!plain.ssl);
        assert!(!plain.upstream_uses_tls());

        let tls_site = HostConfig {
            ssl: true,
            ..HostConfig::default()
        };
        assert!(tls_site.upstream_uses_tls(), "unset upstream_ssl must follow ssl");
    }

    /// And the half that fixes the trap: an explicit value wins in both
    /// directions, so a TLS site can have a plaintext origin and vice versa.
    #[test]
    fn explicit_upstream_ssl_wins_over_site_tls() {
        let tls_site_plain_origin = HostConfig {
            ssl: true,
            upstream_ssl: Some(false),
            ..HostConfig::default()
        };
        assert!(!tls_site_plain_origin.upstream_uses_tls());

        let plain_site_tls_origin = HostConfig {
            ssl: false,
            upstream_ssl: Some(true),
            ..HostConfig::default()
        };
        assert!(plain_site_tls_origin.upstream_uses_tls());
    }

    /// Only the ambiguous combination is worth a startup warning: `ssl = false`
    /// means both readings agree, and an explicit `upstream_ssl` means the
    /// operator has already answered.
    #[test]
    fn only_the_ambiguous_host_is_reported() {
        let ambiguous = HostConfig {
            ssl: true,
            ..HostConfig::default()
        };
        assert!(ambiguous.upstream_tls_is_inferred_from_site_tls());

        for settled in [
            HostConfig {
                ssl: false,
                ..HostConfig::default()
            },
            HostConfig {
                ssl: true,
                upstream_ssl: Some(true),
                ..HostConfig::default()
            },
            HostConfig {
                ssl: true,
                upstream_ssl: Some(false),
                ..HostConfig::default()
            },
        ] {
            assert!(
                !settled.upstream_tls_is_inferred_from_site_tls(),
                "ssl={} upstream_ssl={:?} is not ambiguous",
                settled.ssl,
                settled.upstream_ssl
            );
        }
    }

    /// A phase missing from `Phase::ALL` is a detection nobody can graph. The
    /// only way to catch that is to check the list against the discriminants,
    /// since Rust cannot enumerate a plain enum's variants.
    #[test]
    fn phase_list_is_exhaustive_and_densely_indexed() {
        let mut seen = [false; Phase::MAX_INDEX + 1];
        for phase in Phase::ALL {
            let i = phase.index();
            assert!(
                (1..=Phase::MAX_INDEX).contains(&i),
                "{phase:?} indexes out of range at {i}"
            );
            assert!(
                !seen.get(i).copied().unwrap_or(true),
                "{phase:?} shares index {i} with another phase"
            );
            if let Some(slot) = seen.get_mut(i) {
                *slot = true;
            }
        }
        // Index 0 is unused (discriminants start at 1); every other index must
        // be claimed, which is what proves no variant was left out of `ALL`.
        assert_eq!(seen.iter().filter(|s| **s).count(), Phase::ALL.len());
        assert_eq!(Phase::ALL.len(), Phase::MAX_INDEX);
    }

    /// Metric label values end up in somebody's alerting rules, so they must be
    /// unique and must stay in the character set Prometheus label values are
    /// conventionally written in.
    #[test]
    fn phase_metric_labels_are_unique_and_well_formed() {
        let mut labels: Vec<&str> = Phase::ALL.iter().map(|p| p.metric_label()).collect();
        for label in &labels {
            assert_ne!(*label, "");
            assert!(
                label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b == b'_' || b.is_ascii_digit()),
                "{label} is not a lowercase snake_case identifier"
            );
        }
        labels.sort_unstable();
        let before = labels.len();
        labels.dedup();
        assert_eq!(before, labels.len(), "two phases share a metric label");
    }

    #[test]
    fn members_split_on_ampersand_and_first_equals() {
        assert_eq!(pairs("a=1&b=2"), [("a", "1"), ("b", "2")]);
        // Only the *first* `=` splits: `a=b=c` is one parameter whose value
        // contains an `=`, which is what every server-side parser does.
        assert_eq!(pairs("a=b=c"), [("a", "b=c")]);
        // A member with no `=` is a name with an empty value.
        assert_eq!(pairs("phpsessid"), [("phpsessid", "")]);
        assert_eq!(pairs("a=1&flag&b=2"), [("a", "1"), ("flag", ""), ("b", "2")]);
        // An empty value is still a member; an empty *member* is not.
        assert_eq!(pairs("a="), [("a", "")]);
        assert_eq!(pairs("&&a=1&&"), [("a", "1")]);
        assert_eq!(pairs(""), [] as [(&str, &str); 0]);
        assert_eq!(pairs("&&&"), [] as [(&str, &str); 0]);
    }

    #[test]
    fn nothing_is_decoded_by_the_splitter() {
        // Splitting before decoding is the whole point: an encoded separator
        // must not become one.
        assert_eq!(pairs("q=a%26b%3Dc"), [("q", "a%26b%3Dc")]);
        assert_eq!(pairs("q=a+b"), [("q", "a+b")]);
    }

    #[test]
    fn repeated_names_are_preserved_in_order() {
        assert_eq!(pairs("id=1&id=2&id=3"), [("id", "1"), ("id", "2"), ("id", "3")]);
        assert_eq!(pairs("a[]=1&a[]=2"), [("a[]", "1"), ("a[]", "2")]);
    }

    #[test]
    fn the_member_budget_keeps_the_tail() {
        let surface = (0..MAX_FORM_ARGS + 10)
            .map(|i| format!("k{i}=v{i}"))
            .collect::<Vec<_>>()
            .join("&");
        let args = split_form_args(&surface);
        assert_eq!(args.len(), MAX_FORM_ARGS);

        let last = args.last().expect("budget produces a final member");
        assert_eq!(last.name, "", "the tail is not a parameter name");
        // Everything from the budget boundary onwards is in the tail, so no
        // byte of the surface goes uninspected.
        let boundary = format!("k{}=v{}", MAX_FORM_ARGS - 1, MAX_FORM_ARGS - 1);
        assert!(last.value.starts_with(&boundary), "tail starts at the boundary");
        assert!(
            last.value
                .ends_with(&format!("k{}=v{}", MAX_FORM_ARGS + 9, MAX_FORM_ARGS + 9)),
            "tail runs to the end of the surface"
        );

        // Exactly at the budget nothing is folded.
        let exact = (0..MAX_FORM_ARGS)
            .map(|i| format!("k{i}=v{i}"))
            .collect::<Vec<_>>()
            .join("&");
        let args = split_form_args(&exact);
        assert_eq!(args.len(), MAX_FORM_ARGS);
        assert_eq!(
            args.last().map(|a| a.name),
            Some(format!("k{}", MAX_FORM_ARGS - 1).as_str())
        );
    }

    // ── Response-phase gates ─────────────────────────────────────────────────

    #[test]
    fn media_type_essence_drops_parameters() {
        assert_eq!(media_type_essence("text/html; charset=utf-8"), "text/html");
        assert_eq!(media_type_essence("  application/json  "), "application/json");
        assert_eq!(media_type_essence("text/html"), "text/html");
        assert_eq!(media_type_essence(""), "");
    }

    #[test]
    fn only_text_shaped_responses_are_inspectable() {
        for ct in [
            "text/html",
            "text/html; charset=UTF-8",
            "TEXT/HTML",
            "text/plain",
            "application/json",
            "application/json;charset=utf-8",
            "text/xml",
            "application/xml",
            "application/xhtml+xml",
        ] {
            assert!(is_inspectable_response_media_type(Some(ct)), "{ct} should be inspected");
        }
        for ct in [
            // The streaming escape hatch: SSE must never be buffered.
            "text/event-stream",
            "application/octet-stream",
            "image/png",
            "video/mp4",
            "font/woff2",
            "application/pdf",
            "application/zip",
            "application/grpc",
            // Prefix collisions must not sneak through.
            "text/htmlx",
            "application/jsonp",
            "",
        ] {
            assert!(
                !is_inspectable_response_media_type(Some(ct)),
                "{ct} must not be inspected"
            );
        }
        // No Content-Type at all: not inspected (see the fn docs).
        assert!(!is_inspectable_response_media_type(None));
    }

    #[test]
    fn compressed_responses_are_opaque() {
        // The exact codings CRS 950010…956010 bail out on.
        for ce in ["gzip", "compress", "deflate", "br", "zstd", "GZIP", " gzip "] {
            assert!(is_opaque_content_encoding(Some(ce)), "{ce} should be opaque");
        }
        // Stricter than the CRS `@pm` list: an unknown coding is opaque too.
        assert!(is_opaque_content_encoding(Some("exi")));
        assert!(is_opaque_content_encoding(Some("identity, gzip")));
        // Only `identity` (and an absent / empty header) is transparent.
        assert!(!is_opaque_content_encoding(Some("identity")));
        assert!(!is_opaque_content_encoding(Some("IDENTITY")));
        assert!(!is_opaque_content_encoding(Some("")));
        assert!(!is_opaque_content_encoding(None));
    }

    #[test]
    fn response_phase_variants_are_appended_not_renumbered() {
        // The discriminants of the pre-existing variants are part of the
        // on-the-wire contract; the response phases must only extend the range.
        assert_eq!(Phase::IpWhitelist as u8, 1);
        assert_eq!(Phase::Deserialization as u8, 24);
        assert_eq!(Phase::ResponseHeaders as u8, 25);
        assert_eq!(Phase::ResponseBody as u8, 26);
        assert_eq!(Phase::ResponseHeaders.to_string(), "Response Headers");
        assert_eq!(Phase::ResponseBody.to_string(), "Response Body");
    }

    #[test]
    fn only_a_urlencoded_form_body_is_splittable() {
        assert!(is_form_urlencoded(Some("application/x-www-form-urlencoded")));
        assert!(is_form_urlencoded(Some(
            "application/x-www-form-urlencoded; charset=UTF-8"
        )));
        assert!(is_form_urlencoded(Some("  Application/X-WWW-Form-Urlencoded  ")));
        assert!(!is_form_urlencoded(Some("application/json")));
        assert!(!is_form_urlencoded(Some("multipart/form-data; boundary=x")));
        assert!(!is_form_urlencoded(Some("")));
        assert!(!is_form_urlencoded(None));
    }

    /// The toggles every stored `DefenseConfig` carries, `sqli` off so a
    /// reset to the default would show.
    const TOGGLES: &str = "bot = true\nsqli = false\nxss = true\nscan = true\nrce = true\n\
                           sensitive = true\ndir_traversal = true\nowasp_set = true\n";

    /// B58: the per-host body overrides are optional, read when present, and
    /// a value of the wrong type is read as absent without resetting the
    /// rest of the host's config.
    #[test]
    fn per_host_body_overrides_are_read_leniently() {
        let absent: DefenseConfig = toml::from_str(TOGGLES).expect("parses");
        assert_eq!(
            (absent.max_data_body_bytes, absent.over_data_limit.as_deref()),
            (None, None)
        );
        let written = toml::to_string(&absent).expect("serializes");
        assert!(
            !written.contains("max_data_body_bytes") && !written.contains("over_data_limit"),
            "absent overrides are not written back: {written}"
        );

        let set: DefenseConfig = toml::from_str(&format!(
            "{TOGGLES}max_data_body_bytes = 2097152\nover_data_limit = \"allow\"\n"
        ))
        .expect("parses");
        assert_eq!(set.max_data_body_bytes, Some(2_097_152));
        assert_eq!(set.over_data_limit.as_deref(), Some("allow"));
        let round: DefenseConfig = toml::from_str(&toml::to_string(&set).expect("serializes")).expect("parses");
        assert_eq!(round.max_data_body_bytes, Some(2_097_152));

        // Out of range is the engine's to report: it is still a number.
        let small: DefenseConfig = toml::from_str(&format!("{TOGGLES}max_data_body_bytes = 5\n")).expect("parses");
        assert_eq!(small.max_data_body_bytes, Some(5));

        for wrong in [
            "max_data_body_bytes = \"lots\"\nover_data_limit = 5\n",
            "max_data_body_bytes = -1\nover_data_limit = [\"refuse\"]\n",
            "max_data_body_bytes = 1.5\nover_data_limit = { mode = \"allow\" }\n",
        ] {
            let read: DefenseConfig = toml::from_str(&format!("{TOGGLES}{wrong}")).expect("never fails");
            assert_eq!(
                (read.max_data_body_bytes, read.over_data_limit.as_deref()),
                (None, None),
                "{wrong}"
            );
            assert!(!read.sqli && read.xss, "the rest of the host config is kept: {wrong}");
        }
    }

    /// B59: the per-host content-type list is optional, read when present,
    /// and a value of the wrong type is read as absent without resetting the
    /// rest of the host's config. Entries are the engine's to check.
    #[test]
    fn per_host_content_types_are_read_leniently() {
        let absent: DefenseConfig = toml::from_str(TOGGLES).expect("parses");
        assert_eq!(absent.allowed_request_content_types, None);
        let written = toml::to_string(&absent).expect("serializes");
        assert!(
            !written.contains("allowed_request_content_types"),
            "an absent list is not written back: {written}"
        );

        let set: DefenseConfig = toml::from_str(&format!(
            "{TOGGLES}allowed_request_content_types = [\"application/json\", \"image/*\"]\n"
        ))
        .expect("parses");
        assert_eq!(
            set.allowed_request_content_types.as_deref(),
            Some(&["application/json".to_string(), "image/*".to_string()][..])
        );
        let round: DefenseConfig = toml::from_str(&toml::to_string(&set).expect("serializes")).expect("parses");
        assert_eq!(round.allowed_request_content_types, set.allowed_request_content_types);

        // An invalid entry is still a list of strings: the engine reports it.
        let upper: DefenseConfig =
            toml::from_str(&format!("{TOGGLES}allowed_request_content_types = [\"Image/PNG\"]\n\n")).expect("parses");
        assert_eq!(
            upper.allowed_request_content_types.as_deref(),
            Some(&["Image/PNG".to_string()][..])
        );

        for wrong in [
            "allowed_request_content_types = \"image/png\"\n",
            "allowed_request_content_types = [1, 2]\n",
            "allowed_request_content_types = { png = true }\n",
            "allowed_request_content_types = [\"image/png\", 3]\n",
        ] {
            let read: DefenseConfig = toml::from_str(&format!("{TOGGLES}{wrong}")).expect("never fails");
            assert_eq!(read.allowed_request_content_types, None, "{wrong}");
            assert!(!read.sqli && read.xss, "the rest of the host config is kept: {wrong}");
        }
    }
}
