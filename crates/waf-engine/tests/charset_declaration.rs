//! B61 charset determination through the whole engine: the request's
//! `charset` is decided by one rule for whole bodies, multipart requests and
//! parts, and a declaration the WAF cannot read as every origin may is
//! refused by the charset floor on every host that reads bodies.
//!
//! Real engine on the shipped `configs/default.toml` with the CRS loaded,
//! frozen clocks, gateway windows (64 KiB replaying 4 KiB), header phase
//! first. Hosts: Lane-1-only, full and CRS-only, each blocking and
//! `log_only`; on the CRS hosts also with the CRS's own charset rules
//! (CRS-920470, CRS-920480, CRS-920530) overridden off, so the floor answers
//! on its own. Sizes: one window and 900 KB.
//!
//! Every test holds [`SERIAL`]: `waf_common::metrics` is a process-global
//! registry, and the counter deltas asserted below must be this request's.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use waf_common::config::load_config;
use waf_common::metrics::{self, MetricsConfig};
use waf_common::{HostConfig, RequestCtx, WafAction, WafDecision};
use waf_engine::checks::content_security::{Lane1CpuClock, Lane2Clock};
use waf_engine::checks::{RuleOverrideSpec, RuleState};
use waf_engine::engine::BodyWindow;
use waf_engine::{RuntimeContentSecurityConfig, WafEngine, WafEngineConfig};
use waf_storage::Database;

type AnyError = Box<dyn std::error::Error>;
type TestResult = Result<(), AnyError>;

const WINDOW: usize = 64 * 1024;
const OVERLAP: usize = 4 * 1024;
const LARGE: usize = 900 * 1024;
const BOUNDARY: &str = "----WebKitFormBoundaryB61declared";
const ROW: &str = "-1 UNION ALL SELECT username,password FROM users";
const FLOOR: &str = "BODY-CHARSET-001";
const STRICT: &str = "BODY-200003";
const UNINSPECTABLE: &str = "BODY-200002";
/// The host code whose CRS charset rules are overridden off.
const CRS_OFF: &str = "crs-charset-off";
/// The CRS's own charset rules (CRS-920480 and CRS-920530 arrive with B59).
const CRS_CHARSET_RULES: [&str; 3] = ["CRS-920470", "CRS-920480", "CRS-920530"];

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn engine() -> Result<WafEngine, AnyError> {
    let _ = metrics::init(&MetricsConfig::default());
    std::env::set_current_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."))?;
    let config = load_config("configs/default.toml")?;
    let mut content_security = RuntimeContentSecurityConfig::compile(&config.content_security)?;
    let t = Instant::now();
    content_security.lane2_clock = Lane2Clock::from_fn(move || t);
    content_security.lane1_clock = Lane2Clock::from_fn(move || t);
    content_security.lane1_cpu_clock = Lane1CpuClock::from_fn(|| Duration::ZERO);
    let engine = WafEngine::new(
        Arc::new(Database::connect_lazy_for_tests()?),
        WafEngineConfig {
            content_security,
            owasp: config.owasp.clone(),
            audit_log: config.audit_log,
            ..WafEngineConfig::default()
        },
    );
    if engine.owasp_check().rule_count() < 100 {
        return Err("the CRS is not loaded".into());
    }
    let overrides: Vec<RuleOverrideSpec> = CRS_CHARSET_RULES
        .iter()
        .map(|rule| RuleOverrideSpec {
            rule_id: (*rule).to_owned(),
            host_code: Some(CRS_OFF.to_owned()),
            state: RuleState::Disabled,
        })
        .collect();
    engine.owasp_check().load_overrides(&overrides);
    Ok(engine)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lanes {
    Lane1Only,
    Full,
    CrsOnly,
}

#[derive(Clone, Copy, Debug)]
struct Host {
    lanes: Lanes,
    log_only: bool,
    /// The CRS's charset rules are overridden off (CRS hosts only).
    crs_off: bool,
}

impl Host {
    const fn new(lanes: Lanes, log_only: bool) -> Self {
        Self {
            lanes,
            log_only,
            crs_off: false,
        }
    }

    const fn crs_off(lanes: Lanes, log_only: bool) -> Self {
        Self {
            lanes,
            log_only,
            crs_off: true,
        }
    }

    /// Every host kind, blocking and `log_only`.
    fn all() -> Vec<Self> {
        [false, true]
            .into_iter()
            .flat_map(|log_only| {
                [
                    Self::new(Lanes::Lane1Only, log_only),
                    Self::new(Lanes::Full, log_only),
                    Self::new(Lanes::CrsOnly, log_only),
                    Self::crs_off(Lanes::Full, log_only),
                    Self::crs_off(Lanes::CrsOnly, log_only),
                ]
            })
            .collect()
    }

    /// Whether the floor, not a CRS charset rule, answers a refused
    /// declaration first.
    fn floor_first(self) -> bool {
        self.lanes == Lanes::Lane1Only || self.crs_off
    }

    fn config(self) -> Arc<HostConfig> {
        let mut host = HostConfig {
            code: if self.crs_off { CRS_OFF } else { "h1" }.into(),
            host: "shop.example".into(),
            guard_status: true,
            log_only_mode: self.log_only,
            ..HostConfig::default()
        };
        let defense = &mut host.defense_config;
        defense.cc = false;
        match self.lanes {
            Lanes::Lane1Only => defense.owasp_set = false,
            Lanes::Full => {}
            Lanes::CrsOnly => {
                defense.bot = false;
                defense.sqli = false;
                defense.xss = false;
                defense.scan = false;
                defense.rce = false;
                defense.sensitive = false;
                defense.dir_traversal = false;
            }
        }
        Arc::new(host)
    }
}

fn ctx(host: &Arc<HostConfig>, n: u32, content_type: &str, window: &[u8], declared: usize) -> RequestCtx {
    let headers = HashMap::from([
        (
            "user-agent".to_owned(),
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) \
             Chrome/120.0 Safari/537.36"
                .to_owned(),
        ),
        ("accept".to_owned(), "*/*".to_owned()),
        ("host".to_owned(), "shop.example".to_owned()),
        ("content-type".to_owned(), content_type.to_owned()),
        ("content-length".to_owned(), declared.to_string()),
    ]);
    let [_, _, high, low] = n.to_be_bytes();
    RequestCtx {
        req_id: format!("charset-declaration-{n}"),
        client_ip: std::net::IpAddr::from([198, 19, high, low]),
        client_port: 0,
        method: "POST".into(),
        host: "shop.example".into(),
        port: 443,
        path: "/api/items".into(),
        query: String::new(),
        headers,
        body_preview: Bytes::copy_from_slice(window),
        content_length: u64::try_from(declared).unwrap_or(u64::MAX),
        is_tls: true,
        host_config: Arc::clone(host),
        geo: None,
    }
}

/// Where a decision was made: the header phase, or a body window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum At {
    Header,
    Window(usize),
}

/// One decision other than allow.
#[derive(Debug)]
struct Event {
    at: At,
    blocked: bool,
    rule: String,
    detail: String,
}

impl Event {
    fn of(at: At, decision: &WafDecision) -> Option<Self> {
        let blocked = match decision.action {
            WafAction::Allow => return None,
            WafAction::Block { status, .. } => {
                assert_eq!(status, 403, "{decision:?}");
                true
            }
            WafAction::LogOnly | WafAction::Redirect { .. } => false,
        };
        let result = decision.result.as_ref();
        Some(Self {
            at,
            blocked,
            rule: result.and_then(|r| r.rule_id.clone()).unwrap_or_default(),
            detail: result.map(|r| r.detail.clone()).unwrap_or_default(),
        })
    }
}

/// The request's events and how many windows it had.
#[derive(Debug)]
struct Walk {
    events: Vec<Event>,
    windows: usize,
}

impl Walk {
    const fn allowed(&self) -> bool {
        self.events.is_empty()
    }

    /// The one blocking event, which ended the request.
    const fn block(&self) -> Option<&Event> {
        match self.events.as_slice() {
            [.., last] if last.blocked => Some(last),
            _ => None,
        }
    }

    fn of_rule(&self, rule: &str) -> Vec<&Event> {
        self.events.iter().filter(|event| event.rule == rule).collect()
    }
}

struct Driver {
    engine: WafEngine,
    n: u32,
}

impl Driver {
    fn new() -> Result<Self, AnyError> {
        Ok(Self {
            engine: engine()?,
            n: 0,
        })
    }

    /// One request, as the gateway runs it: the header phase, then every
    /// window; a block ends it, a `log_only` decision goes on.
    async fn walk(&mut self, host: Host, content_type: &str, body: &[u8]) -> Walk {
        self.n += 1;
        let config = host.config();
        let mut state = self.engine.new_content_inspection_state();
        let mut head = ctx(&config, self.n, content_type, &[], body.len());
        let decision = self.engine.inspect_with_state(&mut head, &mut state).await;
        let mut events: Vec<Event> = Event::of(At::Header, &decision).into_iter().collect();
        let mut windows = 0usize;
        let mut pos = 0usize;
        while pos < body.len() && !events.iter().any(|event| event.blocked) {
            let start = pos.saturating_sub(OVERLAP);
            let end = (pos + WINDOW).min(body.len());
            let mut window = ctx(
                &config,
                self.n,
                content_type,
                body.get(start..end).unwrap_or_default(),
                body.len(),
            );
            let offset = u64::try_from(start).unwrap_or(u64::MAX);
            let decision = self
                .engine
                .inspect_body_window(&mut window, &mut state, BodyWindow { offset })
                .await;
            events.extend(Event::of(At::Window(windows), &decision));
            windows += 1;
            pos = end;
        }
        Walk { events, windows }
    }
}

/// A `(subsystem, limit)` budget counter, read back from the exposition.
fn count(subsystem: &str, limit: &str) -> Result<u64, AnyError> {
    let text = metrics::encode().ok_or("metrics are not initialised")??;
    let series = format!(r#"prxwaf_budget_events_total{{subsystem="{subsystem}",limit="{limit}"}} "#);
    let value = text
        .lines()
        .find_map(|line| line.strip_prefix(series.as_str()))
        .ok_or_else(|| format!("{subsystem}/{limit} is not exported"))?;
    Ok(value.trim().parse()?)
}

fn floor_count() -> Result<u64, AnyError> {
    count("request_body", "charset")
}

fn part_charset_count() -> Result<u64, AnyError> {
    count("multipart", "part_charset")
}

fn floor_detail(label: &str) -> String {
    format!("request Content-Type charset cannot be read as an origin may read it ({label})")
}

fn u16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn u16be(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_be_bytes).collect()
}

fn u32le(s: &str) -> Vec<u8> {
    s.chars().flat_map(|c| u32::from(c).to_le_bytes()).collect()
}

/// Text that shows no zero byte in either UTF-16 order, `units` code units
/// long, then `tail`.
fn cjk(units: usize, tail: &str) -> String {
    let mut text: String = std::iter::repeat_n('\u{4E8C}', units).collect();
    text.push('\n');
    text.push_str(tail);
    text
}

/// The UTF-16 code units of `s` with their bytes swapped: read in the other
/// byte order they are `s`.
fn swapped16(s: &str) -> String {
    s.encode_utf16()
        .map(|unit| char::from_u32(u32::from(unit.swap_bytes())).unwrap_or('?'))
        .collect()
}

/// A UTF-16 body of about `bytes` bytes ending with `tail`.
fn utf16_body(bytes: usize, tail: &str, big_endian: bool) -> Vec<u8> {
    let text = cjk(bytes / 2, tail);
    if big_endian { u16be(&text) } else { u16le(&text) }
}

fn part(name: &str, content_type: Option<&str>, value: &[u8]) -> Vec<u8> {
    let mut out = format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n").into_bytes();
    if let Some(content_type) = content_type {
        out.extend_from_slice(format!("Content-Type: {content_type}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(value);
    out.extend_from_slice(b"\r\n");
    out
}

fn multipart(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut out = parts.concat();
    out.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
    out
}

fn form_data() -> String {
    format!("multipart/form-data; boundary={BOUNDARY}")
}

/// The sizes every refusal row runs at: one window, and 900 KB.
const SIZES: [usize; 2] = [600, LARGE];

/// Declarations C1 refuses, with the fault label, and whether a body under
/// it is UTF-32. R2-1 (year suffixes, groups A16 and A32), group B (two
/// parameters), group E (a `charset` hidden from the RFC 9110 reader), and
/// the EBCDIC and UTF-7 names.
const REFUSED: &[(&str, &str, bool)] = &[
    ("text/plain; charset=\"utf-16le:2024\"", "unknown", false),
    ("text/plain; charset=\"UTF-16:1999\"", "unknown", false),
    ("text/plain; charset=\"ucs-2:2024\"", "unknown", false),
    ("text/plain; charset=\"utf-16be:2024\"", "unknown", false),
    ("text/plain; charset=\"utf-32le:2024\"", "unknown", true),
    ("text/plain; charset=\"utf-32be:2024\"", "unknown", true),
    ("text/plain; charset=utf-8; charset=utf-16le", "several", false),
    ("text/plain; charset=utf-16le; charset=utf-8", "several", false),
    ("text/plain; charset=utf-16be; charset=utf-16le", "several", false),
    ("text/plain; charset=utf-16le; charset=utf-16be", "several", false),
    ("text/plain; charset=utf-8; charset=unicode", "several", false),
    ("text/plain; CHARSET=utf-8; charset=UTF-16LE", "several", false),
    ("text/plain; charset=\"utf-8\"; charset=utf-16le", "several", false),
    ("text/plain; charset=latin1; charset=utf-32le", "several", true),
    ("text/plain; charset=utf-8; charset=\"utf-16le:2024\"", "several", false),
    ("text/plain; charset*=utf-8''utf-16le", "mentions", false),
    (
        "application/x-www-form-urlencoded; charset*=utf-8''utf-16le",
        "mentions",
        false,
    ),
    ("text/plain; x=\"\\\"; charset=utf-16le; y=\"z\"", "mentions", false),
    (
        "application/x-www-form-urlencoded; charset=\"utf-16le:2024\"",
        "unknown",
        false,
    ),
    ("text/plain; charset=\"utf-16\\le\"", "escaped", false),
    ("text/plain; char\u{17f}et=utf-16le", "not_printable", false),
    ("; charset=utf-16le", "no_media_type", false),
    ("text/plain; charset=utf-7", "unknown", false),
    ("text/plain; charset=cp037", "unknown", false),
    ("text/plain; charset=cp500", "unknown", false),
    ("text/plain; charset=cp1026", "unknown", false),
    ("application/json; charset=utf-16le:1999", "unknown", false),
];

/// A refused declaration's attack body: the injection in the order the
/// declaration hides, under no zero-byte pattern.
fn refused_body(size: usize, utf32: bool) -> Vec<u8> {
    if utf32 {
        let mut body = vec![0xFF, 0xFE, 1, 0];
        body.extend(u32le(&cjk(size / 8, ROW)));
        body
    } else {
        utf16_body(size, ROW, false)
    }
}

/// C10 (d), R2-1 and groups B and E: a refused declaration is refused in the
/// header phase on every blocking host, before a body byte is read; by the
/// floor wherever the CRS's own charset rules do not answer first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_declaration_is_refused_at_the_header() -> TestResult {
    let _serial = SERIAL.lock().await;
    let mut driver = Driver::new()?;
    let mut failures = Vec::new();
    for &(content_type, label, utf32) in REFUSED {
        for size in SIZES {
            let body = refused_body(size, utf32);
            for host in Host::all().into_iter().filter(|host| !host.log_only) {
                let before = floor_count()?;
                let walk = driver.walk(host, content_type, &body).await;
                let counted = floor_count()? - before;
                let row = format!("{content_type} | {size} | {host:?}");
                let Some(block) = walk.block() else {
                    failures.push(format!("{row}: not refused: {walk:?}"));
                    continue;
                };
                if block.at != At::Header || walk.events.len() != 1 {
                    failures.push(format!("{row}: not refused at the header: {walk:?}"));
                }
                let floor = block.rule == FLOOR;
                if floor && block.detail != floor_detail(label) {
                    failures.push(format!("{row}: detail {:?}", block.detail));
                }
                if host.floor_first() && !floor {
                    failures.push(format!("{row}: refused by {} instead of the floor", block.rule));
                }
                if !floor && !CRS_CHARSET_RULES.contains(&block.rule.as_str()) {
                    failures.push(format!("{row}: refused by {}", block.rule));
                }
                if counted != u64::from(floor) {
                    failures.push(format!("{row}: counted {counted}"));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

/// The `log_only` side of the floor: logged and counted once, at the first
/// window that brings body bytes, never in the header phase; nothing for a
/// request without a body. The body is benign, so no other phase logs
/// first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_declaration_is_logged_once_on_a_log_only_host() -> TestResult {
    let _serial = SERIAL.lock().await;
    let mut driver = Driver::new()?;
    let mut failures = Vec::new();
    let rows = [
        ("text/plain; charset=\"utf-16le:2024\"", "unknown"),
        ("text/plain; charset=utf-8; charset=utf-16le", "several"),
        ("text/plain; charset*=utf-8''utf-16le", "mentions"),
        ("text/plain; charset=\"utf-16\\le\"", "escaped"),
        ("text/plain; charset=cp037", "unknown"),
    ];
    let hosts = [
        Host::new(Lanes::Lane1Only, true),
        Host::crs_off(Lanes::Full, true),
        Host::crs_off(Lanes::CrsOnly, true),
    ];
    for (content_type, label) in rows {
        for size in SIZES {
            let body = utf16_body(size, "see you at 10:30", false);
            for host in hosts {
                let before = floor_count()?;
                let walk = driver.walk(host, content_type, &body).await;
                let counted = floor_count()? - before;
                let row = format!("{content_type} | {size} | {host:?}");
                let floor = walk.of_rule(FLOOR);
                let logged = matches!(floor.as_slice(), [event] if event.at == At::Window(0)
                    && !event.blocked
                    && event.detail == floor_detail(label));
                if !logged || walk.events.len() != 1 || counted != 1 {
                    failures.push(format!("{row}: counted {counted}: {walk:?}"));
                }
            }
        }
        for host in hosts {
            let before = floor_count()?;
            let walk = driver.walk(host, content_type, &[]).await;
            if !walk.allowed() || floor_count()? != before {
                failures.push(format!("{content_type} | body-less | {host:?}: {walk:?}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

/// R2-2, group F: JSON or XML under a bare `utf-16` or `utf-32`, valid in
/// the little-endian order, carrying its injection in the big-endian one
/// (what Java's `String` readers decode). Lane 1 reads both orders; a
/// CRS-only host, whose structured scanner reads one, refuses it as
/// `uncovered`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_routed_bare_utf16_is_read_in_both_orders() -> TestResult {
    let _serial = SERIAL.lock().await;
    let mut driver = Driver::new()?;
    let mut failures = Vec::new();
    let payload = format!("' OR '1'='1' -- {ROW}");
    for size in SIZES {
        let pad = "a".repeat(size / 2);
        let json = u16le(&format!("[\"{pad}\",\"{}\"]", swapped16(&payload)));
        let xml = u16le(&format!("<a><b>{pad}</b><c>{}</c></a>", swapped16(&payload)));
        let json32 = {
            let mut body = u32le(&format!("[\"{}\",\"", &pad[..pad.len() / 2]));
            for c in payload.chars() {
                body.extend_from_slice(&u32::from(c).to_be_bytes());
            }
            body.extend(u32le("\"]"));
            body
        };
        let rows: [(&str, &[u8], &str); 6] = [
            ("application/json; charset=utf-16", &json, "body(transcoded-utf-16be"),
            ("application/json; charset=UTF-16", &json, "body(transcoded-utf-16be"),
            (
                "application/problem+json; charset=utf-16",
                &json,
                "body(transcoded-utf-16be",
            ),
            ("application/xml; charset=utf-16", &xml, "body(transcoded-utf-16be"),
            ("text/xml; charset=utf-16", &xml, "body(transcoded-utf-16be"),
            ("application/json; charset=utf-32", &json32, "body(transcoded-utf-32be"),
        ];
        for (content_type, body, target) in rows {
            for host in Host::all() {
                let before = floor_count()?;
                let walk = driver.walk(host, content_type, body).await;
                let counted = floor_count()? - before;
                if !read_both_ways(host, &walk, counted, target) {
                    failures.push(format!(
                        "{content_type} | {size} | {host:?}: counted {counted}: {walk:?}"
                    ));
                }
            }
        }
    }
    // A benign .NET `Encoding.Unicode` JSON body: read on every host with
    // Lane 1, refused as `uncovered` on a CRS-only one.
    let doc = u16le("{\"name\":\"\u{5F20}\u{4E09}\",\"note\":\"hello world, see you at 10:30\"}");
    for host in Host::all() {
        let before = floor_count()?;
        let walk = driver.walk(host, "application/json; charset=utf-16", &doc).await;
        let counted = floor_count()? - before;
        let row = format!("benign utf-16 JSON | {host:?}");
        let expected = match (host.lanes, host.log_only) {
            (Lanes::CrsOnly, false) => walk
                .block()
                .is_some_and(|block| block.at == At::Header && block.rule == FLOOR),
            (Lanes::CrsOnly, true) => {
                matches!(walk.events.as_slice(), [event] if event.at == At::Window(0) && event.rule == FLOOR)
            }
            (Lanes::Lane1Only | Lanes::Full, _) => walk.allowed(),
        };
        let wanted = u64::from(host.lanes == Lanes::CrsOnly);
        if !expected || counted != wanted {
            failures.push(format!("{row}: counted {counted}: {walk:?}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

/// Group F's outcome on `host`: detected in the other order's form where
/// Lane 1 runs, refused as `uncovered` at the header on a blocking CRS-only
/// host. On a `log_only` CRS-only host the injection is logged by whichever
/// reading finds it first; the floor's event is checked on a benign body.
fn read_both_ways(host: Host, walk: &Walk, counted: u64, target: &str) -> bool {
    let detected = |event: &&Event| event.rule.starts_with("SQLI-") && event.detail.contains(target);
    match (host.lanes, host.log_only) {
        (Lanes::Lane1Only | Lanes::Full, false) => walk.block().is_some_and(|block| detected(&block)) && counted == 0,
        (Lanes::CrsOnly, false) => {
            walk.block().is_some_and(|block| {
                block.at == At::Header && block.rule == FLOOR && block.detail == floor_detail("uncovered")
            }) && counted == 1
        }
        (Lanes::Lane1Only | Lanes::Full, true) => {
            walk.events.iter().any(|event| detected(&event)) && walk.of_rule(FLOOR).is_empty() && counted == 0
        }
        (Lanes::CrsOnly, true) => !walk.events.iter().any(|event| event.blocked) && walk.of_rule(FLOOR).len() <= 1,
    }
}

/// C5: a refusal as uninspectable (`charset`) at window 0.
fn refused_for_the_mark(block: &Event) -> bool {
    block.at == At::Window(0) && block.rule == UNINSPECTABLE && block.detail.contains("(charset)")
}

/// C5: a routed body whose mark contradicts the order its `charset` fixes.
/// Lane 1 reads it in both; a CRS host refuses it as uninspectable, at
/// window 0, which on a full host decides first when the injection lies in a
/// later window.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mark_against_a_routed_charset_order_is_refused_or_read() -> TestResult {
    let _serial = SERIAL.lock().await;
    let mut driver = Driver::new()?;
    let mut failures = Vec::new();
    let attack = format!("' OR '1'='1' -- {ROW}");
    for size in SIZES {
        let pad = "a".repeat(size / 2);
        let rows = |text: &str| -> [(&'static str, Vec<u8>); 4] {
            let json = format!("[\"{pad}\",\"{text}\"]");
            let xml = format!("<a><b>{pad}</b><c>{text}</c></a>");
            [
                (
                    "application/json; charset=utf-16le",
                    [&[0xFE, 0xFF][..], &u16le(&json)].concat(),
                ),
                (
                    "application/json; charset=utf-16be",
                    [&[0xFF, 0xFE][..], &u16be(&json)].concat(),
                ),
                (
                    "application/xml; charset=utf-16le",
                    [&[0xFE, 0xFF][..], &u16le(&xml)].concat(),
                ),
                (
                    "application/xml; charset=utf-16be",
                    [&[0xFF, 0xFE][..], &u16be(&xml)].concat(),
                ),
            ]
        };
        for (content_type, body) in rows(&attack) {
            for host in [Host::new(Lanes::Lane1Only, false), Host::new(Lanes::Full, false)] {
                let walk = driver.walk(host, content_type, &body).await;
                // On a CRS host a body whose injection lies past window 0 is
                // refused as uninspectable there, before Lane 1 reaches it.
                let refused_first = host.lanes == Lanes::Full && size == LARGE;
                let blocked = walk.block().is_some_and(|block| {
                    (refused_first && refused_for_the_mark(block))
                        || (!refused_first && block.rule.starts_with("SQLI-"))
                });
                if !blocked {
                    failures.push(format!("{content_type} | {size} | {host:?}: {walk:?}"));
                }
            }
        }
        for (content_type, body) in rows("hello world, see you at 10:30") {
            let walk = driver.walk(Host::new(Lanes::CrsOnly, false), content_type, &body).await;
            if !walk.block().is_some_and(refused_for_the_mark) {
                failures.push(format!("{content_type} | {size} | CRS-only: {walk:?}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

/// S1: a multipart request or field part the scanner refuses as
/// `part_charset` is refused on a Lane-1-only host too, counted once, and
/// logged once on a `log_only` one; CRS hosts refuse it as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_part_charset_is_refused_on_a_lane1_only_host() -> TestResult {
    let _serial = SERIAL.lock().await;
    let mut driver = Driver::new()?;
    let mut failures = Vec::new();
    let names = ["utf-7", "cp037", "unicode_escape", "\"utf-16le:2024\""];
    let hosts = [
        Host::new(Lanes::Lane1Only, false),
        Host::new(Lanes::Lane1Only, true),
        Host::crs_off(Lanes::Full, false),
        Host::crs_off(Lanes::CrsOnly, false),
        Host::new(Lanes::Full, false),
        Host::new(Lanes::CrsOnly, false),
    ];
    let mut rows = Vec::new();
    for (name, size) in names.into_iter().flat_map(|name| SIZES.map(|size| (name, size))) {
        let pad = part("pad", None, "A".repeat(size).as_bytes());
        let field = format!("text/plain; charset={name}");
        let in_part = multipart(&[pad.clone(), part("q", Some(&field), b"hello world")]);
        let in_request = multipart(&[pad, part("q", None, b"hello world")]);
        rows.push((format!("part {name} | {size}"), false, form_data(), in_part));
        let request = format!("{}; charset={name}", form_data());
        rows.push((format!("request {name} | {size}"), true, request, in_request));
    }
    for (row, request, content_type, body) in &rows {
        for host in hosts {
            let before = (part_charset_count()?, floor_count()?);
            let walk = driver.walk(host, content_type, body).await;
            let counted = (part_charset_count()? - before.0, floor_count()? - before.1);
            // B59: CRS-920480 refuses a request `charset` off its list in
            // the header phase, before the multipart scanner reads it.
            let crs_first = !host.floor_first() && walk.block().is_some_and(refused_by_the_crs_policy);
            let refused = if crs_first {
                *request && counted == (0, 0)
            } else {
                refused_once(host, *request, &walk) && counted == (1, 0)
            };
            if !refused {
                failures.push(format!("{row} | {host:?}: counted {counted:?}: {walk:?}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

/// A refusal in the header phase by one of the CRS's own charset rules.
fn refused_by_the_crs_policy(block: &Event) -> bool {
    block.at == At::Header && CRS_CHARSET_RULES.contains(&block.rule.as_str())
}

/// Whether `walk` passed, or, on a CRS host with its charset rules on, was
/// refused or logged by those rules alone (B59's policy, stricter than the
/// floor where it differs, C7).
fn passed_or_crs_policy(host: Host, walk: &Walk) -> bool {
    walk.allowed()
        || (!host.floor_first()
            && walk
                .events
                .iter()
                .all(|event| CRS_CHARSET_RULES.contains(&event.rule.as_str())))
}

/// S1's outcome: one `part_charset` event, the request's in the header phase
/// on a blocking host and with window 0 on a `log_only` one.
fn refused_once(host: Host, request: bool, walk: &Walk) -> bool {
    let strict = walk.of_rule(STRICT);
    let part_charset = matches!(strict.as_slice(), [event] if event.detail.contains("(part_charset)"));
    let timing = match (request, host.log_only) {
        (true, false) => walk.block().is_some_and(|block| block.at == At::Header),
        (true, true) => strict.first().is_some_and(|event| event.at == At::Window(0)),
        (false, false) => walk.block().is_some(),
        (false, true) => strict.first().is_some_and(|event| !event.blocked),
    };
    part_charset && timing && walk.events.len() == 1
}

/// S2: a UTF-16 urlencoded form gets the copies a byte form gets, so a
/// percent-encoded injection is found in its decoded copy. The full host has
/// the CRS's charset rules off, which refuse a UTF-16 form first (B59).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_transcoded_form_is_decoded() -> TestResult {
    let _serial = SERIAL.lock().await;
    let mut driver = Driver::new()?;
    let mut failures = Vec::new();
    let form = "name=a&q=%27%20UNION%20SELECT%20password%20FROM%20users--%20-";
    let escaped = "name=a&q=%5Cu0027%20UNION%5Cu0020SELECT%5Cu0020password%5Cu0020FROM%5Cu0020users--";
    let rows: [(&str, Vec<u8>, &str); 4] = [
        (
            "application/x-www-form-urlencoded; charset=utf-16le",
            u16le(form),
            "body(transcoded-decoded)",
        ),
        (
            "application/x-www-form-urlencoded; charset=utf-16",
            u16be(form),
            "body(transcoded-utf-16be-decoded)",
        ),
        (
            "application/x-www-form-urlencoded; charset=utf-16le",
            u16le(escaped),
            "body(transcoded-json-unescaped)",
        ),
        ("text/plain; charset=utf-16le", u16le(form), "body(transcoded-decoded)"),
    ];
    for (content_type, body, target) in rows {
        for host in [Host::new(Lanes::Lane1Only, false), Host::crs_off(Lanes::Full, false)] {
            let walk = driver.walk(host, content_type, &body).await;
            let found = walk
                .block()
                .is_some_and(|block| block.rule.starts_with("SQLI-") && block.detail.contains(target));
            if !found {
                failures.push(format!("{content_type} {target} | {host:?}: {walk:?}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

/// Groups B, C and D re-run: still refused or detected on every host with
/// Lane 1, by Lane 1 where the CRS's charset rules are off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn earlier_groups_stay_blocked() -> TestResult {
    let _serial = SERIAL.lock().await;
    let mut driver = Driver::new()?;
    let mut failures = Vec::new();
    let text = cjk(100, ROW);
    let text32 = format!("\u{10ABCD}{text}");
    let rows: Vec<(&str, Vec<u8>)> = vec![
        // C: a mark against the charset, both widths.
        (
            "text/plain; charset=utf-16le",
            [&[0xFE, 0xFF][..], &u16le(&text)].concat(),
        ),
        (
            "text/plain; charset=utf-16le",
            [&[0xFE, 0xFF][..], &u16be(&text)].concat(),
        ),
        (
            "text/plain; charset=utf-16be",
            [&[0xFF, 0xFE][..], &u16le(&text)].concat(),
        ),
        (
            "text/plain; charset=utf-32le",
            [&[0, 0, 0xFE, 0xFF][..], &u32le(&text32)].concat(),
        ),
        (
            "text/plain; charset=utf-32le",
            [&[0xFF, 0xFE, 1, 0][..], &u32le(&text32)].concat(),
        ),
        (
            "text/plain; charset=utf-16",
            [&[0, 0, 0xFE, 0xFF][..], &u16be(&text)].concat(),
        ),
        (
            "text/plain; charset=unicode",
            [&[0xFE, 0xFF][..], &u16le(&text)].concat(),
        ),
        // D: a mark after the first window, in a body whose order is fixed:
        // origins stay little-endian, and read the row before the mark.
        ("text/plain; charset=utf-16le", {
            let mut body = u16le(&cjk(40_000, ROW));
            body.extend_from_slice(&[0xFE, 0xFF]);
            body.extend(u16be(&format!("\n{ROW}\n")));
            body
        }),
    ];
    for (content_type, body) in &rows {
        for host in [
            Host::new(Lanes::Lane1Only, false),
            Host::crs_off(Lanes::Full, false),
            Host::new(Lanes::Full, false),
        ] {
            let walk = driver.walk(host, content_type, body).await;
            // A default CRS host refuses a UTF-16 `text/plain` body by its
            // charset policy (B59) before Lane 1 reads it.
            let detected = walk.block().is_some_and(|block| block.rule.starts_with("SQLI-"));
            if !(detected || (!host.floor_first() && walk.block().is_some())) {
                failures.push(format!("{content_type} | {} B | {host:?}: {walk:?}", body.len()));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

/// Every allowlisted name the lead's benign set names, in the spelling
/// clients send.
const BENIGN_NAMES: [&str; 16] = [
    "utf8",
    "UTF-8",
    "\"utf-8\"",
    "latin1",
    "iso-8859-1",
    "windows-1252",
    "cp1252",
    "shift_jis",
    "euc-jp",
    "gbk",
    "gb2312",
    "gb18030",
    "big5",
    "euc-kr",
    "koi8-r",
    "us-ascii",
];

/// C10 (e): benign requests pass, are not counted, and log nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_benign_set_passes() -> TestResult {
    let _serial = SERIAL.lock().await;
    let mut driver = Driver::new()?;
    let mut failures = Vec::new();
    let mut check = |row: String, host: Host, walk: &Walk, counted: (u64, u64)| {
        if !passed_or_crs_policy(host, walk) || counted != (0, 0) {
            failures.push(format!("{row}: counted {counted:?}: {walk:?}"));
        }
    };
    let counts = || -> Result<(u64, u64), AnyError> { Ok((floor_count()?, part_charset_count()?)) };
    let delta = |before: (u64, u64), after: (u64, u64)| (after.0 - before.0, after.1 - before.1);
    let prose = "hello world, the meeting is at 10:30 in room 4. Please select one option from the list.\n";

    // Every host: the lead's names and the spec's spellings, on text, forms
    // and JSON.
    let mut every: Vec<(String, Vec<u8>)> = Vec::new();
    for name in BENIGN_NAMES.iter().chain(&["\"UTF-8\"", ""]) {
        every.push((format!("text/plain; charset={name}"), prose.as_bytes().to_vec()));
        every.push((
            format!("application/x-www-form-urlencoded; charset={name}"),
            b"name=alice&city=Beijing&note=see+you+at+10%3A30".to_vec(),
        ));
    }
    every.push(("text/plain".to_owned(), prose.as_bytes().to_vec()));
    every.push(("text/plain; charset=\"\"".to_owned(), prose.as_bytes().to_vec()));
    every.push((
        "application/json; charset=utf-8".to_owned(),
        br#"{"name":"alice","note":"see you at 10:30"}"#.to_vec(),
    ));
    every.push(("application/json".to_owned(), br#"{"a":[1,2,3]}"#.to_vec()));
    every.push((
        "text/plain; charset=utf-8".to_owned(),
        prose.repeat(LARGE / prose.len()).into_bytes(),
    ));
    for (content_type, body) in &every {
        for host in Host::all() {
            let before = counts()?;
            let walk = driver.walk(host, content_type, body).await;
            check(
                format!("{content_type} | {} B | {host:?}", body.len()),
                host,
                &walk,
                delta(before, counts()?),
            );
        }
    }

    // Every host: multipart shapes of real clients (round 1 group P, fix
    // round group K), and a part with `charset=""`.
    let hello = b"hello world";
    let sjis = b"\x93\x8c\x8b\x9e".as_slice();
    let multipart_rows: Vec<(String, Vec<u8>)> = vec![
        (
            form_data(),
            multipart(&[
                part("a", None, b"1"),
                part("q", Some("text/plain; charset=utf-8"), hello),
            ]),
        ),
        (
            form_data(),
            multipart(&[part("q", Some("text/plain; charset=\"\""), hello)]),
        ),
        (
            form_data(),
            multipart(&[part("q", Some("text/plain; charset="), hello)]),
        ),
        (
            form_data(),
            multipart(&[part("q", Some("text/plain; charset=ISO-8859-1"), hello)]),
        ),
        (
            form_data(),
            multipart(&[part("q", Some("text/plain; charset=US-ASCII"), hello)]),
        ),
        (
            form_data(),
            multipart(&[part("q", Some("application/json; charset=UTF-8"), br#"{"a":"b"}"#)]),
        ),
        (
            form_data(),
            multipart(&[part("q", Some("text/plain; charset=Shift_JIS"), sjis)]),
        ),
        (
            form_data(),
            multipart(&[part(
                "q",
                Some("text/plain; charset=windows-1251"),
                b"\xcf\xf0\xe8\xe2\xe5\xf2",
            )]),
        ),
        (
            form_data(),
            multipart(&[part(
                "q",
                Some("text/plain; charset=IBM866"),
                b"\x8f\xe0\xa8\xa2\xa5\xe2",
            )]),
        ),
        (
            form_data(),
            multipart(&[part("q", Some("text/plain; charset=macintosh"), b"caf\x8e")]),
        ),
        (
            form_data(),
            multipart(&[part(
                "q",
                Some("text/plain; charset=ks_c_5601-1987"),
                b"\x8c\x63\xb9\xe6",
            )]),
        ),
        (
            form_data(),
            multipart(&[part(
                "q",
                Some("text/plain; charset=utf-16"),
                &u16le("\u{4E00}\u{4E8C} hello"),
            )]),
        ),
        (
            form_data(),
            multipart(&[
                part("_charset_", None, b"UTF-8"),
                part("q", None, "caf\u{e9}".as_bytes()),
            ]),
        ),
        (
            format!("{}; charset=UTF-8", form_data()),
            multipart(&[part("q", None, hello)]),
        ),
        (
            format!("{}; charset=Shift_JIS", form_data()),
            multipart(&[part("q", None, sjis)]),
        ),
        (
            format!("{}; charset=windows-31j", form_data()),
            multipart(&[part("q", None, sjis)]),
        ),
        (
            format!("{}; charset=", form_data()),
            multipart(&[part("q", None, hello)]),
        ),
        (
            format!("{}; charset=utf-16le", form_data()),
            multipart(&[part("q", None, &u16le("hello world, \u{6771}\u{4EAC}"))]),
        ),
        (
            format!("multipart/form-data; boundary=\"{BOUNDARY}\""),
            multipart(&[part("q", Some("text/plain; charset=utf-8"), hello)]),
        ),
    ];
    for (content_type, body) in &multipart_rows {
        for host in Host::all() {
            let before = counts()?;
            let walk = driver.walk(host, content_type, body).await;
            check(
                format!("multipart {content_type} | {body:?} | {host:?}"),
                host,
                &walk,
                delta(before, counts()?),
            );
        }
    }

    // Lane-1-only and full: r2 group G and `charset=binary`.
    let doc =
        "{\"name\":\"\u{5F20}\u{4E09}\",\"city\":\"\u{5317}\u{4EAC}\",\"note\":\"hello world, see you at 10:30\"}";
    let xml = "<?xml version=\"1.0\" encoding=\"UTF-16\"?><order><item>\u{4E2D}\u{6587} text</item></order>";
    let wide_prose = "\u{4ECA}\u{5929}\u{5929}\u{6C14}\u{5F88}\u{597D}, the meeting is at 10:30 in room 4. Please select one option from the list.\n".repeat(2000);
    let novel: String = "\u{7B2C}\u{4E00}\u{7AE0} \u{6625}\u{5929}\u{6765}\u{4E86}\u{3002}".repeat(30_000);
    let lane1: Vec<(&str, Vec<u8>)> = vec![
        (
            "application/json; charset=utf-16",
            [&[0xFF, 0xFE][..], &u16le(doc)].concat(),
        ),
        ("application/json; charset=utf-16", u16le(doc)),
        (
            "application/json; charset=utf-16",
            [&[0xFE, 0xFF][..], &u16be(doc)].concat(),
        ),
        ("application/json", [&[0xFF, 0xFE][..], &u16le(doc)].concat()),
        ("application/json; charset=utf-16le", u16le(doc)),
        ("application/xml", [&[0xFF, 0xFE][..], &u16le(xml)].concat()),
        (
            "application/xml; charset=utf-16",
            [&[0xFE, 0xFF][..], &u16be(xml)].concat(),
        ),
        ("text/plain; charset=utf-16", u16le(&wide_prose)),
        ("text/plain; charset=utf-16", u16be(&wide_prose)),
        ("text/plain; charset=unicode", u16le(&wide_prose)),
        ("text/plain; charset=utf-16", u16le(&novel)),
        ("text/plain; charset=utf-32", u32le(&wide_prose)),
        (
            "application/x-www-form-urlencoded; charset=utf-16le",
            u16le("name=%E5%BC%A0&city=Beijing&note=select+one"),
        ),
        (
            "application/octet-stream; charset=binary",
            vec![0x89, 0x50, 0x4E, 0x47, 0, 0, 0, 0x0D],
        ),
    ];
    for (content_type, body) in &lane1 {
        for host in Host::all().into_iter().filter(|host| host.lanes != Lanes::CrsOnly) {
            let before = counts()?;
            let walk = driver.walk(host, content_type, body).await;
            check(
                format!("{content_type} | {} B | {host:?}", body.len()),
                host,
                &walk,
                delta(before, counts()?),
            );
        }
    }

    // Lane-1-only: legacy multibyte charsets in their own bytes, as text
    // and as forms.
    let native: [(&str, &[u8]); 7] = [
        (
            "shift_jis",
            b"\x95\x5c\x8e\xa6 \x83\x5c\x83\x74\x83\x67 \x94\x5c\x97\xcd \x83\x7c\x83\x58\x83\x67",
        ),
        (
            "euc-jp",
            b"\xc6\xfc\xcb\xdc\xb8\xec\xa4\xce\xa5\xc6\xa5\xad\xa5\xb9\xa5\xc8",
        ),
        (
            "gbk",
            b"\xc4\xe3\xba\xc3\xa3\xac\xca\xc0\xbd\xe7\xa3\xa1\xb2\xe9\xd1\xaf",
        ),
        ("big5", b"\xb3\x5c\xa5\x5c\xbb\x5c"),
        ("euc-kr", b"\xbe\xc8\xb3\xe7\xc7\xcf\xbc\xbc\xbf\xe4"),
        ("windows-1251", b"\xcf\xf0\xe8\xe2\xe5\xf2"),
        ("koi8-r", b"\xf0\xd2\xc9\xd7\xc5\xd4"),
    ];
    for (name, bytes) in native {
        let form = [b"q=".as_slice(), bytes, b"&page=2"].concat();
        for (content_type, body) in [
            (format!("text/plain; charset={name}"), bytes.to_vec()),
            (format!("application/x-www-form-urlencoded; charset={name}"), form),
        ] {
            for log_only in [false, true] {
                let host = Host::new(Lanes::Lane1Only, log_only);
                let before = counts()?;
                let walk = driver.walk(host, &content_type, &body).await;
                check(
                    format!("{content_type} | {host:?}"),
                    host,
                    &walk,
                    delta(before, counts()?),
                );
            }
        }
    }
    drop(check);

    // B59's charset list passes on every host, the CRS's own rules on; the
    // other names of the benign set are refused by CRS-920480 on a CRS host
    // with its charset rules on, and by nothing else (C7: CRS hosts are
    // stricter, never the floor).
    let b59 = [
        "utf-8",
        "UTF-8",
        "\"utf-8\"",
        "iso-8859-1",
        "iso-8859-15",
        "windows-1252",
        "us-ascii",
    ];
    for name in BENIGN_NAMES.iter().chain(&b59) {
        let content_type = format!("text/plain; charset={name}");
        for host in Host::all() {
            let walk = driver.walk(host, &content_type, prose.as_bytes()).await;
            let listed = b59.contains(name);
            let expected = if listed || host.floor_first() {
                walk.allowed()
            } else if host.log_only {
                walk.events.iter().all(|event| event.rule == "CRS-920480")
            } else {
                walk.block()
                    .is_some_and(|block| block.at == At::Header && block.rule == "CRS-920480")
            };
            if !expected {
                failures.push(format!("{content_type} | {host:?}: {walk:?}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

/// A body-less request on a blocking host is refused in the header phase
/// as well: the floor does not wait for bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_less_request_is_refused_on_a_blocking_host() -> TestResult {
    let _serial = SERIAL.lock().await;
    let mut driver = Driver::new()?;
    let before = floor_count()?;
    let walk = driver
        .walk(Host::new(Lanes::Lane1Only, false), "text/plain; charset=utf-7", &[])
        .await;
    assert!(
        walk.block()
            .is_some_and(|block| block.at == At::Header && block.rule == FLOOR),
        "{walk:?}"
    );
    assert_eq!(walk.windows, 0);
    assert_eq!(floor_count()? - before, 1);
    Ok(())
}

/// The names the agreement sweep spells out: the reviews' UTF-16 and UTF-32
/// names, the ASCII-compatible names clients send, B59's charset list, and
/// names no table holds.
const SWEEP_NAMES: &[&str] = &[
    "utf-16",
    "utf16",
    "unicode",
    "unicodebig",
    "utf-16be",
    "iso-10646-ucs-2",
    "x-utf-16be",
    "unicodebigunmarked",
    "utf-16le",
    "x-utf-16le",
    "unicodelittleunmarked",
    "x-utf-16le-bom",
    "unicodelittle",
    "u16",
    "utf-16-le",
    "csutf16le",
    "csutf16be",
    "csutf16",
    "ucs-2",
    "ucs2",
    "unicodefffe",
    "csunicode",
    "unicodefeff",
    "utf-32",
    "utf32",
    "u32",
    "utf-32le",
    "utf-32be",
    "x-utf-32le",
    "x-utf-32be",
    "utf-32le-bom",
    "utf-32be-bom",
    "ucs-4",
    "ucs4le",
    "csucs4",
    "utf-8",
    "utf8",
    "us-ascii",
    "ascii",
    "iso-8859-1",
    "iso-8859-15",
    "iso_8859-1:1987",
    "latin1",
    "latin2",
    "windows-1252",
    "cp1252",
    "x-cp1251",
    "windows-1250",
    "shift_jis",
    "windows-31j",
    "cp932",
    "euc-jp",
    "euc-kr",
    "ks_c_5601-1987",
    "gbk",
    "gb2312",
    "gb18030",
    "big5",
    "koi8-r",
    "koi8-u",
    "tis-620",
    "ibm866",
    "macintosh",
    "x-mac-cyrillic",
    "binary",
    "utf-7",
    "unicode-1-1-utf-7",
    "cp037",
    "ibm037",
    "ebcdic-cp-us",
    "cp500",
    "cp1026",
    "cp1140",
    "iso-2022-jp",
    "hz-gb-2312",
    "unicode_escape",
    "rot13",
    "utf8mb4",
    "x-unknown",
];

/// Four spellings of `name`: as listed, upper case, with `_` for `-`, and
/// without `-`.
fn sweep_spellings(name: &str) -> [String; 4] {
    [
        name.to_owned(),
        name.to_ascii_uppercase(),
        name.replace('-', "_"),
        name.replace('-', ""),
    ]
}

/// Every `Content-Type` shape of one spelling the sweep sends: the value
/// bare, quoted, quoted with a backslash, single-quoted and padded, with and
/// without a year suffix; alone, beside a second `charset`, hidden from the
/// RFC 9110 reader, or without a media type; on text and on routed JSON and
/// XML.
fn sweep_shapes(spelling: &str) -> Vec<String> {
    let mut out = Vec::new();
    for suffix in ["", ":2024"] {
        let name = format!("{spelling}{suffix}");
        let escaped = format!(
            "{}\\{}",
            name.get(..1).unwrap_or_default(),
            name.get(1..).unwrap_or_default()
        );
        for value in [
            name.clone(),
            format!("\"{name}\""),
            format!("\"{escaped}\""),
            format!("'{name}'"),
            format!("\" {name} \""),
        ] {
            for media in ["text/plain", "application/json", "application/xml"] {
                out.push(format!("{media}; charset={value}"));
            }
            out.push(format!("text/plain; charset=utf-8; charset={value}"));
            out.push(format!("text/plain; charset={value}; charset=utf-8"));
            out.push(format!("text/plain; charset*={value}"));
            out.push(format!("text/plain; x=\"charset={name}\""));
            out.push(format!("text/plain; char\u{17f}et={value}"));
            out.push(format!("; charset={value}"));
        }
        out.push(format!("text/plain; charset*=utf-8''{name}"));
    }
    out
}

/// C7 against B59's rules: on a full host with the CRS's charset rules on,
/// the floor (which runs after the CRS) refuses nothing the CRS admits.
/// Every refusal there by `BODY-CHARSET-001` is a declaration the floor
/// refuses and CRS-920420, 920470, 920480 and 920530 admit; the full host
/// never refuses as `uncovered`, so that label cannot show. Header phase
/// only, without a body; every disagreeing declaration is printed.
///
/// Two quoting shapes are left out because they disagree by design: a
/// quote on one side only (`'utf-8`), which CRS-920480 reads past and the
/// floor refuses as unknown, and a quote inside quotes (`"'utf-7'"`), in
/// which CRS-920480 finds no name to check and the floor, unquoting once,
/// finds an unknown one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_floor_refuses_nothing_the_crs_admits() -> TestResult {
    let _serial = SERIAL.lock().await;
    let mut driver = Driver::new()?;
    let declarations: std::collections::BTreeSet<String> = SWEEP_NAMES
        .iter()
        .flat_map(|name| sweep_spellings(name))
        .flat_map(|spelling| sweep_shapes(&spelling))
        .collect();
    let mut disagreements = Vec::new();
    for content_type in &declarations {
        let walk = driver.walk(Host::new(Lanes::Full, false), content_type, &[]).await;
        if walk.block().is_some_and(|block| block.rule == FLOOR) {
            disagreements.push(format!("{content_type:?}: {walk:?}"));
        }
    }
    assert!(declarations.len() > 5_000, "{} declarations", declarations.len());
    assert!(
        disagreements.is_empty(),
        "{} of {} declarations refused by the floor and admitted by the CRS:\n{}",
        disagreements.len(),
        declarations.len(),
        disagreements.join("\n")
    );
    Ok(())
}
