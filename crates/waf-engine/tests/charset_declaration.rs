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
//! Every test runs in a process of its own ([`in_own_process`]) and holds
//! [`SERIAL`] there: `waf_common::metrics` is a process-global registry, and
//! the counter deltas asserted below must be this request's. One registry per
//! test lets the harness run the tests side by side; in one process they
//! would have to take turns.

use std::collections::HashMap;
use std::fmt::Write as _;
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
/// The host code whose CRS-921421 is overridden off: the CRS rule that
/// refuses a `Content-Type` naming a JSON or XML type after its media type,
/// so MTOM and SOAP with attachments, which a SOAP host has to admit.
const CRS_921421_OFF: &str = "crs-921421-off";
/// The host code whose CRS-921421 and CRS-921120 are overridden off: the
/// latter refuses a line break and a `Content-Type:` in `XML:` text, which
/// the XML reading of a MIME envelope holds at every part header.
const CRS_921421_921120_OFF: &str = "crs-921421-921120-off";

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Set in the environment of the process [`in_own_process`] runs a test in.
const OWN_PROCESS: &str = "PRX_WAF_CHARSET_DECLARATION_OWN_PROCESS";

/// Run the calling test, `name`, in a process of its own.
///
/// In the test binary the harness started, this runs this binary again with
/// only `name` selected and [`OWN_PROCESS`] set, waits for it and answers
/// `None`: the test has run and passed, or an error with the child's output
/// is returned. In that child (or in a binary run with
/// [`OWN_PROCESS`] set, where the tests share one process again) it answers
/// the [`SERIAL`] guard, and the test runs on. A child that did not run
/// exactly one test, and pass it, is a failure, so a misspelt `name` cannot
/// pass unseen.
async fn in_own_process(name: &str) -> Result<Option<tokio::sync::MutexGuard<'static, ()>>, AnyError> {
    if std::env::var_os(OWN_PROCESS).is_some() {
        return Ok(Some(SERIAL.lock().await));
    }
    let output = tokio::process::Command::new(std::env::current_exe()?)
        .args([name, "--exact", "--nocapture", "--test-threads=1"])
        .env(OWN_PROCESS, "1")
        .output()
        .await?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    if output.status.success() && stdout.contains("test result: ok. 1 passed;") {
        return Ok(None);
    }
    Err(Box::new(ChildFailed(format!(
        "{name} in its own process: {}\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    ))))
}

/// A test that failed in its own process, with that process's output, which
/// the harness prints with its line breaks.
struct ChildFailed(String);

impl std::fmt::Debug for ChildFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::fmt::Display for ChildFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ChildFailed {}

fn engine() -> Result<WafEngine, AnyError> {
    engine_with(None)
}

/// The engine, with `content_security.uninspectable_body` set to
/// `uninspectable_body` when given.
fn engine_with(uninspectable_body: Option<&str>) -> Result<WafEngine, AnyError> {
    let _ = metrics::init(&MetricsConfig::default());
    std::env::set_current_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."))?;
    let mut config = load_config("configs/default.toml")?;
    if let Some(policy) = uninspectable_body {
        policy.clone_into(&mut config.content_security.uninspectable_body);
    }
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
        .map(|rule| (*rule, CRS_OFF))
        .chain([
            ("CRS-921421", CRS_921421_OFF),
            ("CRS-921421", CRS_921421_921120_OFF),
            ("CRS-921120", CRS_921421_921120_OFF),
        ])
        .map(|(rule, host)| RuleOverrideSpec {
            rule_id: rule.to_owned(),
            host_code: Some(host.to_owned()),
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

/// Which of the CRS rules that refuse a SOAP request with attachments are
/// overridden off (CRS hosts only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SoapRules {
    /// Both on, as shipped.
    On,
    /// CRS-921421 off.
    No921421,
    /// CRS-921421 and CRS-921120 off.
    No921421Or921120,
}

#[derive(Clone, Copy, Debug)]
struct Host {
    lanes: Lanes,
    log_only: bool,
    /// The CRS's charset rules are overridden off (CRS hosts only).
    crs_off: bool,
    soap: SoapRules,
}

impl Host {
    const fn new(lanes: Lanes, log_only: bool) -> Self {
        Self {
            lanes,
            log_only,
            crs_off: false,
            soap: SoapRules::On,
        }
    }

    const fn crs_off(lanes: Lanes, log_only: bool) -> Self {
        Self {
            lanes,
            log_only,
            crs_off: true,
            soap: SoapRules::On,
        }
    }

    /// A CRS host with `soap` of the SOAP rules off.
    const fn soap(lanes: Lanes, log_only: bool, soap: SoapRules) -> Self {
        Self {
            lanes,
            log_only,
            crs_off: false,
            soap,
        }
    }

    /// CRS-921421 is overridden off.
    fn crs_921421_off(self) -> bool {
        self.soap != SoapRules::On
    }

    /// CRS-921120 is overridden off too.
    fn crs_921120_off(self) -> bool {
        self.soap == SoapRules::No921421Or921120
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
            code: match (self.crs_off, self.soap) {
                (true, _) => CRS_OFF,
                (false, SoapRules::No921421) => CRS_921421_OFF,
                (false, SoapRules::No921421Or921120) => CRS_921421_921120_OFF,
                (false, SoapRules::On) => "h1",
            }
            .into(),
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
            WafAction::LogOnly | WafAction::Redirect { .. } | WafAction::Respond { .. } => false,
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
    let Some(_serial) = in_own_process("a_refused_declaration_is_refused_at_the_header").await? else {
        return Ok(());
    };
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
    let Some(_serial) = in_own_process("a_refused_declaration_is_logged_once_on_a_log_only_host").await? else {
        return Ok(());
    };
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
/// `uncovered`. One window here, with a benign body; 900 KB in the two tests
/// below, which split the hosts so that the harness runs them side by side.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_routed_bare_utf16_is_read_in_both_orders() -> TestResult {
    let Some(_serial) = in_own_process("a_routed_bare_utf16_is_read_in_both_orders").await? else {
        return Ok(());
    };
    let mut driver = Driver::new()?;
    let mut failures = routed_bare_utf16(&mut driver, 600, &Host::all()).await?;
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

/// Group F at 900 KB on the blocking hosts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_routed_bare_utf16_is_read_in_both_orders_at_900_kb_blocking() -> TestResult {
    let Some(_serial) = in_own_process("a_routed_bare_utf16_is_read_in_both_orders_at_900_kb_blocking").await? else {
        return Ok(());
    };
    let hosts: Vec<Host> = Host::all().into_iter().filter(|host| !host.log_only).collect();
    let failures = routed_bare_utf16(&mut Driver::new()?, LARGE, &hosts).await?;
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

/// Group F at 900 KB on the `log_only` hosts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_routed_bare_utf16_is_read_in_both_orders_at_900_kb_log_only() -> TestResult {
    let Some(_serial) = in_own_process("a_routed_bare_utf16_is_read_in_both_orders_at_900_kb_log_only").await? else {
        return Ok(());
    };
    let hosts: Vec<Host> = Host::all().into_iter().filter(|host| host.log_only).collect();
    let failures = routed_bare_utf16(&mut Driver::new()?, LARGE, &hosts).await?;
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

/// Group F's rows at `size` on `hosts`; the failures.
async fn routed_bare_utf16(driver: &mut Driver, size: usize, hosts: &[Host]) -> Result<Vec<String>, AnyError> {
    let mut failures = Vec::new();
    let payload = format!("' OR '1'='1' -- {ROW}");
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
        for &host in hosts {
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
    Ok(failures)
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
    let Some(_serial) = in_own_process("a_mark_against_a_routed_charset_order_is_refused_or_read").await? else {
        return Ok(());
    };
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
/// logged once on a `log_only` one; CRS hosts refuse it as before. One
/// window here, 900 KB in the test below.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_part_charset_is_refused_on_a_lane1_only_host() -> TestResult {
    let Some(_serial) = in_own_process("a_part_charset_is_refused_on_a_lane1_only_host").await? else {
        return Ok(());
    };
    let failures = part_charset_refused(&mut Driver::new()?, 600).await?;
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

/// S1 at 900 KB.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_part_charset_is_refused_on_a_lane1_only_host_at_900_kb() -> TestResult {
    let Some(_serial) = in_own_process("a_part_charset_is_refused_on_a_lane1_only_host_at_900_kb").await? else {
        return Ok(());
    };
    let failures = part_charset_refused(&mut Driver::new()?, LARGE).await?;
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

/// S1's rows behind a field of `size` bytes; the failures.
async fn part_charset_refused(driver: &mut Driver, size: usize) -> Result<Vec<String>, AnyError> {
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
    for name in names {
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
    Ok(failures)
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
    let Some(_serial) = in_own_process("a_transcoded_form_is_decoded").await? else {
        return Ok(());
    };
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
    let Some(_serial) = in_own_process("earlier_groups_stay_blocked").await? else {
        return Ok(());
    };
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
    let Some(_serial) = in_own_process("the_benign_set_passes").await? else {
        return Ok(());
    };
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
    let Some(_serial) = in_own_process("a_body_less_request_is_refused_on_a_blocking_host").await? else {
        return Ok(());
    };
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
/// XML. Then, on text and JSON, the quote shapes CRS-920480 reads past (a
/// quote on one side only, a quote inside quotes) and a space or a tab
/// inside the name (R3-1).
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
    for value in quote_shapes(spelling).into_iter().chain(space_shapes(spelling)) {
        for media in ["text/plain", "application/json"] {
            out.push(format!("{media}; charset={value}"));
        }
    }
    out
}

/// The quote shapes CRS-920480 reads past: a quote on one side only, and a
/// quote inside quotes.
fn quote_shapes(name: &str) -> [String; 5] {
    [
        format!("'{name}"),
        format!("{name}'"),
        format!("\"\"{name}"),
        format!("\"'{name}'\""),
        format!("'\"{name}\"'"),
    ]
}

/// A space or a tab inside the name, bare and quoted (R3-1).
fn space_shapes(name: &str) -> Vec<String> {
    let mut out = Vec::new();
    for separator in [" ", "\t"] {
        let spaced = name.replacen('-', separator, 1);
        if spaced != name {
            out.push(spaced.clone());
            out.push(format!("\"{spaced}\""));
        }
        out.push(format!("{name}{separator}le"));
    }
    out
}

/// C7's exception list (A2.5): quote shapes CRS-920470, 920480 and 920530
/// admit and the floor refuses as `unknown`, each with a wide name, an
/// allowlisted name and an unknown name inside where the CRS admits it.
const C7_EXCEPTIONS: &[&str] = &[
    "text/plain; charset='utf-8",
    "text/plain; charset=utf-8'",
    "application/json; charset='utf-16le",
    "application/json; charset=utf-16le'",
    "text/plain; charset=\"\"utf-16le",
    "text/plain; charset=\"\"utf-8",
    "text/plain; charset=\"\"x-unknown",
    "text/plain; charset=\"'utf-16le'\"",
    "text/plain; charset=\"'utf-8'\"",
    "text/plain; charset=\"'x-unknown'\"",
    "text/plain; charset='\"utf-16le\"'",
    "text/plain; charset='\"utf-8\"'",
    "text/plain; charset='\"x-unknown\"'",
];

/// C7 against B59's rules: on a full host with the CRS's charset rules on,
/// the floor (which runs after the CRS) refuses nothing the CRS admits,
/// except the quote shapes CRS-920480 reads past. Every refusal there by
/// `BODY-CHARSET-001` is a declaration the floor refuses and CRS-920420,
/// 920470, 920480 and 920530 admit; the full host never refuses as
/// `uncovered`, so that label cannot show. Header phase only, without a
/// body; every disagreeing declaration is printed.
///
/// The exceptions (A2.5): a quote on one side only (`'utf-8`), which
/// CRS-920480 reads past, and a quote inside quotes (`"'utf-16le'"`), in
/// which it finds no name to check. The floor, unquoting once, refuses both
/// as `unknown`: it is the stricter side, and no client sends them. They are
/// pinned below, and any other disagreement fails. A space inside the name
/// (R3-1) is refused by the CRS first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_floor_refuses_nothing_the_crs_admits() -> TestResult {
    let Some(_serial) = in_own_process("the_floor_refuses_nothing_the_crs_admits").await? else {
        return Ok(());
    };
    let mut driver = Driver::new()?;
    let full = Host::new(Lanes::Full, false);
    let mut failures = Vec::new();
    for content_type in C7_EXCEPTIONS {
        let walk = driver.walk(full, content_type, &[]).await;
        let floor = walk.block().is_some_and(|block| {
            block.at == At::Header && block.rule == FLOOR && block.detail == floor_detail("unknown")
        });
        if !floor || walk.events.len() != 1 {
            failures.push(format!(
                "exception {content_type:?} not refused by the floor alone: {walk:?}"
            ));
        }
    }
    let spellings: Vec<String> = SWEEP_NAMES.iter().flat_map(|name| sweep_spellings(name)).collect();
    let declarations: std::collections::BTreeSet<String> =
        spellings.iter().flat_map(|spelling| sweep_shapes(spelling)).collect();
    let quoted: std::collections::BTreeSet<String> = spellings
        .iter()
        .flat_map(|spelling| quote_shapes(spelling))
        .flat_map(|value| ["text/plain", "application/json"].map(|media| format!("{media}; charset={value}")))
        .collect();
    let mut exceptions = 0usize;
    for content_type in &declarations {
        let walk = driver.walk(full, content_type, &[]).await;
        if walk.block().is_some_and(|block| block.rule == FLOOR) {
            if quoted.contains(content_type) {
                exceptions += 1;
            } else {
                failures.push(format!("{content_type:?}: {walk:?}"));
            }
        }
    }
    assert!(declarations.len() > 5_000, "{} declarations", declarations.len());
    assert!(exceptions > 0, "the quote shapes are exceptions");
    assert!(
        failures.is_empty(),
        "{} of {} declarations refused by the floor and admitted by the CRS ({exceptions} quote-shape exceptions):\n{}",
        failures.len(),
        declarations.len(),
        failures.join("\n")
    );
    Ok(())
}

// ─── Round 4 (Addendum 2) ────────────────────────────────────────────────────

/// The reviewers' RCE probe: Lane 1 and CRS-932235 detect it in text.
const RCE: &str = "127.0.0.1;whoami";

impl Host {
    /// The eight hosts of the round-3 review: every blocking host, and the
    /// three `log_only` ones with the CRS's charset rules on.
    fn eight() -> Vec<Self> {
        vec![
            Self::new(Lanes::Lane1Only, false),
            Self::new(Lanes::Full, false),
            Self::new(Lanes::CrsOnly, false),
            Self::crs_off(Lanes::Full, false),
            Self::crs_off(Lanes::CrsOnly, false),
            Self::new(Lanes::Lane1Only, true),
            Self::new(Lanes::Full, true),
            Self::new(Lanes::CrsOnly, true),
        ]
    }
}

impl Driver {
    fn with(uninspectable_body: &str) -> Result<Self, AnyError> {
        Ok(Self {
            engine: engine_with(Some(uninspectable_body))?,
            n: 0,
        })
    }
}

fn u32be(s: &str) -> Vec<u8> {
    s.chars().flat_map(|c| u32::from(c).to_be_bytes()).collect()
}

/// A part with the header block `headers` verbatim.
fn part_raw(headers: &str, value: &[u8]) -> Vec<u8> {
    let mut out = format!("--{BOUNDARY}\r\n{headers}\r\n").into_bytes();
    out.extend_from_slice(value);
    out.extend_from_slice(b"\r\n");
    out
}

/// `parts` as a form-data body, behind a 70 KB field when `padded`, so that
/// they arrive in the second window.
fn fields(padded: bool, parts: &[Vec<u8>]) -> Vec<u8> {
    let mut all = Vec::new();
    if padded {
        all.push(part("pad", None, "A".repeat(70_000).as_bytes()));
    }
    all.extend_from_slice(parts);
    multipart(&all)
}

/// The window the field of [`fields`] arrives in.
const fn field_window(padded: bool) -> At {
    if padded { At::Window(1) } else { At::Window(0) }
}

/// `s` in EBCDIC code page 037, for the characters the rows use.
fn ebcdic037(s: &str) -> Vec<u8> {
    s.bytes()
        .map(|b| match b {
            b' ' => 0x40,
            b'<' => 0x4C,
            b'(' => 0x4D,
            b'+' => 0x4E,
            b'&' => 0x50,
            b';' => 0x5E,
            b'-' => 0x60,
            b'/' => 0x61,
            b',' => 0x6B,
            b'_' => 0x6D,
            b'>' => 0x6E,
            b':' => 0x7A,
            b'=' => 0x7E,
            b'"' => 0x7F,
            b'a'..=b'i' => 0x81 + (b - b'a'),
            b'j'..=b'r' => 0x91 + (b - b'j'),
            b's'..=b'z' => 0xA2 + (b - b's'),
            b'A'..=b'I' => 0xC1 + (b - b'A'),
            b'J'..=b'R' => 0xD1 + (b - b'J'),
            b'S'..=b'Z' => 0xE2 + (b - b'S'),
            b'0'..=b'9' => 0xF0 + (b - b'0'),
            // `?` and every character the rows do not use.
            _ => 0x6F,
        })
        .collect()
}

/// One `BODY-200003` event with `label` and no other strict event: blocking
/// on a blocking host, logged on a `log_only` one, at `at`.
fn strict_once(host: Host, walk: &Walk, label: &str, at: At) -> bool {
    match walk.of_rule(STRICT).as_slice() {
        [event] => event.detail.contains(&format!("({label})")) && event.blocked != host.log_only && event.at == at,
        _ => false,
    }
}

/// A2.2 (R3-1): a space inside a `charset` name is refused. Jetty and
/// Undertow end an unquoted value at a space and read `utf-16`, big-endian
/// to the JDK; Python and `iconv-lite` read `utf-16 le` as little-endian.
/// On the eight hosts: a field part is refused as `part_charset` at its
/// window, a multipart request in the header phase, and a whole body by the
/// floor as `unknown` where the CRS's charset rules do not refuse it first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_space_inside_a_charset_name_is_refused() -> TestResult {
    let Some(_serial) = in_own_process("a_space_inside_a_charset_name_is_refused").await? else {
        return Ok(());
    };
    let mut driver = Driver::new()?;
    let mut failures = Vec::new();
    let t16 = format!("\u{4E8C}\u{4E09}{RCE}");

    // Field parts, the value in the order Jetty reads; the last two rows
    // are the little-endian control and UTF-32.
    let parts: [(&str, Vec<u8>); 7] = [
        ("text/plain; charset=utf-16 le", u16be(&t16)),
        ("text/plain; charset=UTF-16 LE", u16be(&t16)),
        ("text/plain; charset=utf-16 le; x=y", u16be(&t16)),
        ("text/plain; charset=unicode little", u16be(&t16)),
        ("text/plain; charset=\"utf-16 le\"", u16be(&t16)),
        ("text/plain; charset=utf-16 le", u16le(&t16)),
        ("text/plain; charset=utf-32 le", u32be(&t16)),
    ];
    for (field, value) in &parts {
        for padded in [false, true] {
            let body = fields(padded, &[part("q", Some(field), value)]);
            for host in Host::eight() {
                let before = part_charset_count()?;
                let walk = driver.walk(host, &form_data(), &body).await;
                let counted = part_charset_count()? - before;
                if !strict_once(host, &walk, "part_charset", field_window(padded)) || counted != 1 {
                    failures.push(format!(
                        "part {field:?} | padded {padded} | {host:?}: counted {counted}: {walk:?}"
                    ));
                }
            }
        }
    }

    // A2.6 N15, pinned: a `_charset_` field with a space is no default an
    // exact allowlist match reads.
    for value in ["utf-16 le", "UTF-16 LE"] {
        let body = fields(
            false,
            &[part("_charset_", None, value.as_bytes()), part("q", None, &u16be(&t16))],
        );
        for host in Host::eight() {
            let before = part_charset_count()?;
            let walk = driver.walk(host, &form_data(), &body).await;
            let counted = part_charset_count()? - before;
            if !strict_once(host, &walk, "part_charset", At::Window(0)) || counted != 1 {
                failures.push(format!("_charset_={value:?} | {host:?}: counted {counted}: {walk:?}"));
            }
        }
    }

    // The request's `charset`, before or after the boundary.
    for content_type in [
        format!("{}; charset=utf-16 le", form_data()),
        format!("multipart/form-data; charset=utf-16 le; boundary={BOUNDARY}"),
    ] {
        for padded in [false, true] {
            let body = fields(padded, &[part("q", None, &u16be(&t16))]);
            for host in Host::eight() {
                let before = part_charset_count()?;
                let walk = driver.walk(host, &content_type, &body).await;
                let counted = part_charset_count()? - before;
                let at = if host.log_only { At::Window(0) } else { At::Header };
                if !strict_once(host, &walk, "part_charset", at) || counted != 1 {
                    failures.push(format!(
                        "request {content_type:?} | padded {padded} | {host:?}: counted {counted}: {walk:?}"
                    ));
                }
            }
        }
    }

    // Whole bodies, in the order Jetty reads.
    let text = cjk(100, ROW);
    let rows: Vec<(&str, Vec<u8>)> = vec![
        ("text/plain; charset=utf-16 le", u16be(&text)),
        ("text/plain; charset=UTF-16 LE", u16be(&text)),
        ("text/plain; charset=unicode little", u16be(&text)),
        ("text/plain; charset=utf-32 le", u32be(&text)),
        (
            "application/x-www-form-urlencoded; charset=utf-16 le",
            u16be(&format!("a=1&q={ROW}")),
        ),
        (
            "application/x-www-form-urlencoded; charset=utf-16 le",
            u16be(&format!("a={}&q={ROW}", "b".repeat(LARGE / 2))),
        ),
        ("application/json; charset=utf-16 le", u16be(&format!("[\"{ROW}\"]"))),
    ];
    for (content_type, body) in &rows {
        for host in Host::eight() {
            let before = floor_count()?;
            let walk = driver.walk(host, content_type, body).await;
            let counted = floor_count()? - before;
            let refused = if host.floor_first() {
                let floor = walk.of_rule(FLOOR);
                let at = if host.log_only { At::Window(0) } else { At::Header };
                let logged = matches!(floor.as_slice(), [event] if event.at == at && event.detail == floor_detail("unknown"))
                    && counted == 1
                    && (host.log_only || walk.events.len() == 1);
                // The named residual (§8, C11.3): on a `log_only` host Lane 1
                // logs a one-window body its zero-byte pattern reading
                // detects first, and that window's decision is returned, so
                // the floor neither logs nor counts it.
                let behind_lane1 = host.log_only
                    && walk.windows == 1
                    && floor.is_empty()
                    && counted == 0
                    && matches!(walk.events.as_slice(), [event] if event.at == At::Window(0) && !event.blocked && event.rule.starts_with("SQLI-"));
                logged || behind_lane1
            } else {
                walk.events
                    .first()
                    .is_some_and(|event| event.at == At::Header && event.rule == "CRS-920470")
                    && walk.events.iter().all(|event| event.blocked != host.log_only)
            };
            if !refused {
                failures.push(format!(
                    "{content_type:?} | {} B | {host:?}: counted {counted}: {walk:?}",
                    body.len()
                ));
            }
        }
    }

    // Control: a name of name bytes in the order it fixes is read.
    for host in [Host::new(Lanes::Lane1Only, false), Host::crs_off(Lanes::Full, false)] {
        let walk = driver.walk(host, "text/plain; charset=utf-16.le", &u16le(&text)).await;
        if walk.block().is_none_or(|block| block.rule != "SQLI-001") {
            failures.push(format!("control utf-16.le | {host:?}: {walk:?}"));
        }
    }
    assert!(failures.is_empty(), "{} rows:\n{}", failures.len(), failures.join("\n"));
    Ok(())
}

/// The UTF-16LE field every A2.3 row ends with: read as bytes after a strict
/// error, and refused with the error on every host.
fn le_field() -> Vec<u8> {
    part(
        "q",
        Some("text/plain; charset=utf-16le"),
        &u16le(&format!("\u{4E8C}\u{4E09}{RCE}")),
    )
}

/// A2.3 rows: `(label, Content-Type, body)`, each a strict multipart error
/// before or in a UTF-16LE field.
fn strict_rows() -> Vec<(&'static str, String, Vec<u8>)> {
    let field = le_field();
    let le = u16le(&format!("\u{4E8C}\u{4E09}{RCE}"));
    let mut rows = Vec::new();
    for padded in [false, true] {
        // PS: the error in an earlier part.
        rows.push((
            "invalid_part_header",
            form_data(),
            fields(
                padded,
                &[
                    part_raw("Content-Disposition: form-data;\r\n name=\"a\"\r\n", b"1"),
                    field.clone(),
                ],
            ),
        ));
        rows.push((
            "invalid_part_header",
            form_data(),
            fields(
                padded,
                &[
                    part_raw(
                        "Content-Disposition: form-data; name=\"a\"\r\nContent-Type: text/plain\r\nContent-Type: text/plain\r\n",
                        b"1",
                    ),
                    field.clone(),
                ],
            ),
        ));
    }
    // PN: the error in the field's own part.
    for headers in [
        "Content-Disposition: form-data; name=\"q\"\r\nContent-Type: text/plain;\r\n charset=utf-16le\r\n",
        "Content-Disposition: form-data; name=\"q\"\r\nContent-Type: text/plain;\r\n\tcharset=utf-16le\r\n",
        "Content-Disposition: form-data; name=\"q\"\r\nContent-Type: text/plain\r\nContent-Type: text/plain; charset=utf-16le\r\n",
    ] {
        rows.push((
            "invalid_part_header",
            form_data(),
            fields(false, &[part("a", None, b"1"), part_raw(headers, &le)]),
        ));
    }
    // The `Content-Type` errors.
    let body = fields(false, &[part("a", None, b"1"), field.clone()]);
    rows.push((
        "duplicate_boundary",
        format!("multipart/form-data; boundary=x; boundary={BOUNDARY}"),
        body.clone(),
    ));
    rows.push((
        "ambiguous_boundary",
        format!("multipart/form-data; type=\"boundary=zz\"; boundary={BOUNDARY}"),
        body.clone(),
    ));
    rows.push(("missing_boundary", "multipart/form-data".to_owned(), body.clone()));
    let long = "b".repeat(71);
    rows.push((
        "invalid_boundary",
        format!("multipart/form-data; boundary={long}"),
        String::from_utf8_lossy(&body).replace(BOUNDARY, &long).into_bytes(),
    ));
    // No delimiter line in the first 64 KiB.
    let mut late = format!("{}\r\n", "A".repeat(70_000)).into_bytes();
    late.extend_from_slice(&body);
    rows.push(("no_parts", form_data(), late));
    // Delimiter lines.
    let mut padded_delimiter = part("a", None, b"1");
    padded_delimiter.extend_from_slice(format!("--{BOUNDARY}  \r\n").as_bytes());
    padded_delimiter.extend_from_slice(
        b"Content-Disposition: form-data; name=\"q\"\r\nContent-Type: text/plain; charset=utf-16le\r\n\r\n",
    );
    padded_delimiter.extend_from_slice(&le);
    padded_delimiter.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());
    rows.push(("invalid_delimiter", form_data(), padded_delimiter));
    rows.push((
        "embedded_delimiter",
        form_data(),
        fields(
            false,
            &[part("a", None, format!("x--{BOUNDARY}y").as_bytes()), field.clone()],
        ),
    ));
    let mut after_close = part("a", None, b"1");
    after_close.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
    after_close.extend_from_slice(&field);
    after_close.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
    rows.push(("delimiter_after_close", form_data(), after_close));
    // Limits.
    let mut many: Vec<Vec<u8>> = (0..1001).map(|i| part(&format!("p{i}"), None, b"1")).collect();
    many.push(field.clone());
    rows.push(("parts", form_data(), fields(false, &many)));
    let lines = (0..=32).fold(String::new(), |mut lines, i| {
        let _ = write!(lines, "X-{i}: v\r\n");
        lines
    });
    rows.push((
        "part_header_lines",
        form_data(),
        fields(
            false,
            &[
                part_raw(&format!("{lines}Content-Disposition: form-data; name=\"a\"\r\n"), b"1"),
                field.clone(),
            ],
        ),
    ));
    let filler = format!("X-Pad: {}\r\n", "X".repeat(4000)).repeat(3);
    rows.push((
        "part_header_bytes",
        form_data(),
        fields(
            false,
            &[
                part_raw(&format!("Content-Disposition: form-data; name=\"a\"\r\n{filler}"), b"1"),
                field.clone(),
            ],
        ),
    ));
    rows.push((
        "part_header_line_bytes",
        form_data(),
        fields(
            false,
            &[
                part_raw(
                    &format!(
                        "Content-Disposition: form-data; name=\"a\"\r\nX-Pad: {}\r\n",
                        "X".repeat(4100)
                    ),
                    b"1",
                ),
                field.clone(),
            ],
        ),
    ));
    rows.push((
        "invalid_disposition",
        form_data(),
        fields(
            false,
            &[
                part_raw(
                    "Content-Disposition: form-data; name=\"doc\"; filename=\"q.pdf\r\n",
                    b"1",
                ),
                field,
            ],
        ),
    ));
    rows
}

/// A2.3 (R3-2): every strict multipart error a CRS host refuses is refused
/// on a Lane-1-only host too, by the charset floor, with the same record
/// (rule, label, offset) at the same window as the shipped full host; a
/// `log_only` Lane-1-only host logs it once. Each row then carries a
/// UTF-16LE field that a strict error leaves read as bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_strict_multipart_error_is_refused_on_a_lane1_only_host() -> TestResult {
    let Some(_serial) = in_own_process("a_strict_multipart_error_is_refused_on_a_lane1_only_host").await? else {
        return Ok(());
    };
    let mut driver = Driver::new()?;
    let mut failures = Vec::new();
    let full = Host::new(Lanes::Full, false);
    for (label, content_type, body) in strict_rows() {
        let reference = driver.walk(full, &content_type, &body).await;
        let Some(expected) = reference.block() else {
            failures.push(format!("{label} | full host: {reference:?}"));
            continue;
        };
        if expected.rule != STRICT || !expected.detail.contains(&format!("({label})")) {
            failures.push(format!("{label} | full host refuses it otherwise: {reference:?}"));
        }
        for host in [
            Host::new(Lanes::Lane1Only, false),
            Host::new(Lanes::Lane1Only, true),
            Host::new(Lanes::CrsOnly, false),
        ] {
            let walk = driver.walk(host, &content_type, &body).await;
            let parity = match walk.of_rule(STRICT).as_slice() {
                [event] => {
                    let logged = event.blocked != host.log_only;
                    event.at == expected.at && event.detail == expected.detail && logged
                }
                _ => false,
            };
            if !parity || (!host.log_only && walk.events.len() != 1) {
                failures.push(format!(
                    "{label} | {} B | {host:?}: {walk:?}, the full host: {expected:?}",
                    body.len()
                ));
            }
        }
    }

    // The gateway folds repeated `Content-Type` lines with `, ` (A2.6 N2):
    // refused on a Lane-1-only host by the strict decision; with the RCE
    // field, by Lane 1 first where it reads the field (it runs before the
    // floor, as before the CRS on a full host, N12).
    for (content_type, label) in [
        (
            "multipart/form-data; boundary=b, multipart/form-data; boundary=c",
            "duplicate_boundary",
        ),
        (
            "multipart/form-data; boundary=b, text/plain; charset=utf-16",
            "invalid_boundary",
        ),
    ] {
        for (field, lane1_may_refuse) in [(part("q", None, b"hello"), false), (le_field(), true)] {
            let body: Vec<u8> = String::from_utf8_lossy(&fields(false, &[field]))
                .replace(BOUNDARY, "b")
                .into_bytes();
            let walk = driver
                .walk(Host::new(Lanes::Lane1Only, false), content_type, &body)
                .await;
            let refused = walk.block().is_some_and(|block| {
                (block.rule == STRICT && block.detail.contains(&format!("({label})")))
                    || (lane1_may_refuse && block.rule != STRICT && block.at == At::Window(0))
            });
            if !refused {
                failures.push(format!(
                    "fold {content_type:?} | lane1 first {lane1_may_refuse}: {walk:?}"
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{} rows:\n{}", failures.len(), failures.join("\n"));
    Ok(())
}

/// A2.3's benign rows: real clients' multipart bodies pass every host, as
/// on the round-3 head: browser `FormData` (Chrome, Firefox), `OkHttp`,
/// python `requests`, `curl -F`, .NET `MultipartFormDataContent`; a body that ends
/// inside a part; a preamble under 64 KiB; LF line breaks throughout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_client_multipart_bodies_pass_every_host() -> TestResult {
    let Some(_serial) = in_own_process("real_client_multipart_bodies_pass_every_host").await? else {
        return Ok(());
    };
    let mut driver = Driver::new()?;
    let mut failures = Vec::new();
    let rebound = |body: &[u8], boundary: &str| -> Vec<u8> {
        String::from_utf8_lossy(body).replace(BOUNDARY, boundary).into_bytes()
    };
    let png = [0x89u8, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0x0D];
    let browser = multipart(&[
        part_raw(
            "Content-Disposition: form-data; name=\"\u{540D}\u{524D}\"\r\n",
            "\u{5F20}\u{4E09}".as_bytes(),
        ),
        part_raw(
            "Content-Disposition: form-data; name=\"file\"; filename=\"r\u{E9}sum\u{E9} \u{6587}\u{4EF6}.pdf\"\r\nContent-Type: application/pdf\r\n",
            b"%PDF-1.4 benign",
        ),
        part_raw(
            "Content-Disposition: form-data; name=\"img\"; filename=\"\u{5199}\u{771F}.png\"\r\nContent-Type: image/png\r\n",
            &png,
        ),
        part_raw(
            "Content-Disposition: form-data; name=\"note\"\r\nContent-Type: text/plain;charset=UTF-8\r\n",
            b"see you at 10:30",
        ),
        part_raw(
            "Content-Disposition: form-data; name=\"blob\"; filename=\"blob\"\r\nContent-Type: application/json\r\n",
            br#"{"a":1}"#,
        ),
    ]);
    let mut rows: Vec<(String, String, Vec<u8>)> = Vec::new();
    for (client, boundary) in [
        ("Chrome FormData", "----WebKitFormBoundary7MA4YWxkTrZu0gW"),
        (
            "Firefox FormData",
            "---------------------------3263457823459872341209384756",
        ),
    ] {
        rows.push((
            client.to_owned(),
            format!("multipart/form-data; boundary={boundary}"),
            rebound(&browser, boundary),
        ));
    }
    for (client, content_type, headers) in [
        (
            "okhttp",
            "multipart/form-data; boundary=a7f3c2b1-1c2d-4e5f-8a9b-0c1d2e3f4a5b",
            "Content-Disposition: form-data; name=\"q\"\r\nContent-Type: text/plain; charset=utf-8\r\n",
        ),
        (
            "python requests",
            "multipart/form-data; boundary=0f1e2d3c4b5a69788796a5b4c3d2e1f0",
            "Content-Disposition: form-data; name=\"q\"\r\n",
        ),
        (
            "curl -F",
            "multipart/form-data; boundary=------------------------d74496d66958873e",
            "Content-Disposition: form-data; name=\"q\"\r\n",
        ),
        (
            ".NET MultipartFormDataContent",
            "multipart/form-data; boundary=\"6d3a8b0e-6b7f-4b0e-9c53-2f4a1e1e6a7d\"",
            "Content-Type: text/plain; charset=utf-8\r\nContent-Disposition: form-data; name=q\r\n",
        ),
    ] {
        let boundary = content_type
            .split("boundary=")
            .nth(1)
            .unwrap_or_default()
            .trim_matches('"');
        rows.push((
            client.to_owned(),
            content_type.to_owned(),
            rebound(
                &multipart(&[part_raw(headers, b"hello world, see you at 10:30")]),
                boundary,
            ),
        ));
    }
    let mut cut = part("a", None, b"1");
    cut.extend_from_slice(
        format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\nthe body ends here").as_bytes(),
    );
    rows.push(("ends inside a part".to_owned(), form_data(), cut));
    let mut preamble = format!("{}\r\n", "preamble text ".repeat(2000)).into_bytes();
    preamble.extend_from_slice(&multipart(&[part("a", None, b"1"), part("b", None, b"2")]));
    rows.push(("preamble under 64 KiB".to_owned(), form_data(), preamble));
    let lf: Vec<u8> = String::from_utf8_lossy(&multipart(&[
        part("a", None, b"1"),
        part("note", Some("text/plain; charset=utf-8"), b"see you at 10:30"),
    ]))
    .replace("\r\n", "\n")
    .into_bytes();
    rows.push(("LF line breaks".to_owned(), form_data(), lf));
    for (client, content_type, body) in &rows {
        for host in Host::eight() {
            let walk = driver.walk(host, content_type, body).await;
            if !walk.allowed() {
                failures.push(format!("{client} | {host:?}: {walk:?}"));
            }
        }
    }
    assert!(failures.is_empty(), "{} rows:\n{}", failures.len(), failures.join("\n"));
    Ok(())
}

/// The EBCDIC 037 document of the A2.4 rows.
fn ebcdic_document() -> Vec<u8> {
    ebcdic037(&format!("<?xml version=\"1.0\" encoding=\"IBM037\"?><a>{ROW}</a>"))
}

/// A2.4 (R3-3): on a Lane-1-only host an XML document's own encoding off
/// the XML allowlist (an EBCDIC or UTF-32 signature, an `encoding` the
/// allowlist does not hold) and an entity or attribute-list declaration, or
/// an external subset, are refused as on a CRS host, with `BODY-200002`, at
/// the window that met them, counted once; the masking `charset` (C1 reads
/// `koi8-r` as bytes, off the XML allowlist) does not hide the document's
/// encoding. CRS hosts are unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_xml_document_encoding_or_entity_is_refused_on_a_lane1_only_host() -> TestResult {
    let Some(_serial) = in_own_process("an_xml_document_encoding_or_entity_is_refused_on_a_lane1_only_host").await?
    else {
        return Ok(());
    };
    let mut driver = Driver::new()?;
    let mut failures = Vec::new();
    let mut iso = b"<?xml version=\"1.0\" encoding=\"ISO-2022-JP\"?><a>-1 UNION ALL SEL".to_vec();
    iso.extend_from_slice(b"\x1b(BECT username,password FROM users</a>");
    let entities = "<!DOCTYPE r [<!ENTITY a \"-1 UN\"><!ENTITY b \"ION ALL SEL\"><!ENTITY c \"ECT username,password FR\"><!ENTITY d \"OM users\">]><r>&a;&b;&c;&d;</r>";
    let mut utf32 = vec![0xFF, 0xFE, 0, 0];
    utf32.extend(
        "<?xml version=\"1.0\"?><a>1</a>"
            .chars()
            .flat_map(|c| u32::from(c).to_le_bytes()),
    );
    let rows: Vec<(&str, &str, Vec<u8>, &str)> = vec![
        (
            "EBCDIC application/xml",
            "application/xml",
            ebcdic_document(),
            "xml_encoding",
        ),
        ("EBCDIC text/xml", "text/xml", ebcdic_document(), "xml_encoding"),
        ("ISO-2022-JP", "application/xml", iso.clone(), "xml_encoding"),
        (
            "ISO-2022-JP, charset=utf-8",
            "application/xml; charset=utf-8",
            iso,
            "xml_encoding",
        ),
        (
            "EBCDIC under charset=koi8-r",
            "application/xml; charset=koi8-r",
            ebcdic_document(),
            "xml_encoding",
        ),
        (
            "entity split",
            "application/xml",
            entities.as_bytes().to_vec(),
            "xml_entity",
        ),
        ("UTF-32 with a mark", "application/xml", utf32, "xml_encoding"),
        (
            "external subset",
            "application/xml",
            b"<!DOCTYPE r SYSTEM \"http://x/y.dtd\"><r>1</r>".to_vec(),
            "xml_entity",
        ),
    ];
    let detail = |label: &str| format!("XML request body could not be inspected ({label}) at byte 0");
    for (row, content_type, body, label) in &rows {
        for host in [Host::new(Lanes::Lane1Only, false), Host::new(Lanes::Lane1Only, true)] {
            let before = count("structured_body", label)?;
            let walk = driver.walk(host, content_type, body).await;
            let counted = count("structured_body", label)? - before;
            let refused = match walk.of_rule(UNINSPECTABLE).as_slice() {
                [event] => {
                    event.at == At::Window(0)
                        && event.blocked != host.log_only
                        && (event.detail.starts_with(&detail(label))
                            || (*label == "xml_entity" && event.detail.contains("(xml_entity)")))
                }
                _ => false,
            };
            if !refused || counted != 1 {
                failures.push(format!("{row} | {host:?}: counted {counted}: {walk:?}"));
            }
        }
        // The full host: unchanged, refused (the masking row as `charset`).
        let walk = driver.walk(Host::new(Lanes::Full, false), content_type, body).await;
        if walk.block().is_none() {
            failures.push(format!("{row} | full host: {walk:?}"));
        }
    }
    // The masking row on a full host whose CRS charset rules are off (with
    // them on, CRS-920480 refuses `koi8-r` first): the first loss, `charset`.
    let walk = driver
        .walk(
            Host::crs_off(Lanes::Full, false),
            "application/xml; charset=koi8-r",
            &ebcdic_document(),
        )
        .await;
    if !walk
        .block()
        .is_some_and(|block| block.rule == UNINSPECTABLE && block.detail.contains("(charset)"))
    {
        failures.push(format!("masking row, full host: {walk:?}"));
    }

    // Controls, still detected: UTF-16 XML without a mark, either order.
    let xml16 = format!("<?xml version=\"1.0\" encoding=\"UTF-16\"?><a>{ROW}</a>");
    for body in [u16le(&xml16), u16be(&xml16)] {
        let walk = driver
            .walk(Host::new(Lanes::Lane1Only, false), "application/xml", &body)
            .await;
        if walk.block().is_none_or(|block| block.rule != "SQLI-001") {
            failures.push(format!("UTF-16 control: {walk:?}"));
        }
    }

    // Benign XML passes a Lane-1-only host.
    let mut marked = vec![0xFF, 0xFE];
    marked.extend(u16le(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?><order><item>\u{4E2D}\u{6587}</item></order>",
    ));
    let benign: Vec<(&str, Vec<u8>)> = vec![
        ("application/xml", b"<order><item>book</item></order>".to_vec()),
        (
            "application/xml",
            b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><order><item>book</item></order>".to_vec(),
        ),
        (
            "application/xml; charset=utf-8",
            "<?xml version=\"1.0\"?><order><item>\u{4E2D}\u{6587}</item></order>".as_bytes().to_vec(),
        ),
        (
            "text/xml",
            b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><order><item>caf\xe9</item></order>".to_vec(),
        ),
        ("application/xml", marked),
        ("application/xml", b"<!DOCTYPE r><r>1</r>".to_vec()),
        (
            "text/xml; charset=utf-8",
            b"<?xml version=\"1.0\" encoding=\"utf-8\"?><soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\"><soap:Body><GetPrice><Item>Apples</Item></GetPrice></soap:Body></soap:Envelope>".to_vec(),
        ),
        (
            "application/soap+xml; charset=utf-8",
            b"<?xml version=\"1.0\" encoding=\"utf-8\"?><soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\"><soap:Body><GetPrice><Item>Apples</Item></GetPrice></soap:Body></soap:Envelope>".to_vec(),
        ),
    ];
    for (content_type, body) in &benign {
        for host in [Host::new(Lanes::Lane1Only, false), Host::new(Lanes::Lane1Only, true)] {
            let walk = driver.walk(host, content_type, body).await;
            if !walk.allowed() {
                failures.push(format!("benign {content_type:?} | {host:?}: {walk:?}"));
            }
        }
    }
    assert!(failures.is_empty(), "{} rows:\n{}", failures.len(), failures.join("\n"));
    Ok(())
}

/// A2.4: `uninspectable_body = "allow"` forwards the EBCDIC document on a
/// Lane-1-only host and counts it under `structured_body/opt_out_allow`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_uninspectable_body_switch_forwards_an_xml_encoding_on_a_lane1_only_host() -> TestResult {
    let Some(_serial) =
        in_own_process("the_uninspectable_body_switch_forwards_an_xml_encoding_on_a_lane1_only_host").await?
    else {
        return Ok(());
    };
    let mut driver = Driver::with("allow")?;
    let before = (
        count("structured_body", "opt_out_allow")?,
        count("structured_body", "xml_encoding")?,
    );
    let walk = driver
        .walk(
            Host::new(Lanes::Lane1Only, false),
            "application/xml",
            &ebcdic_document(),
        )
        .await;
    let counted = (
        count("structured_body", "opt_out_allow")? - before.0,
        count("structured_body", "xml_encoding")? - before.1,
    );
    assert!(walk.allowed(), "{walk:?}");
    assert_eq!(counted, (1, 1));
    Ok(())
}

/// A2.5 (P3-1), a named residual: on a `log_only` host a phase that logs a
/// window first returns its decision, so a one-window request that Lane 1
/// logs is neither logged nor counted by the floor; over two windows, with
/// the payload in the first only, the floor logs the second.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_log_only_floor_event_behind_another_phase_is_not_counted() -> TestResult {
    let Some(_serial) = in_own_process("a_log_only_floor_event_behind_another_phase_is_not_counted").await? else {
        return Ok(());
    };
    let mut driver = Driver::new()?;
    let host = Host::new(Lanes::Lane1Only, true);
    let content_type = "text/plain; charset=\"utf-16le:2024\"";
    // ASCII text, so that Lane 1's zero-byte pattern reading finds the row.
    let one = u16le(&format!("q={ROW}\n"));
    let before = floor_count()?;
    let walk = driver.walk(host, content_type, &one).await;
    assert_eq!(walk.windows, 1, "{walk:?}");
    assert!(walk.of_rule(FLOOR).is_empty(), "{walk:?}");
    assert!(walk.events.iter().any(|event| event.rule == "SQLI-001"), "{walk:?}");
    assert_eq!(floor_count()? - before, 0);

    let two = u16le(&format!("q={ROW}\n{}", "hello world ".repeat(4_000)));
    let before = floor_count()?;
    let walk = driver.walk(host, content_type, &two).await;
    assert_eq!(walk.windows, 2, "{walk:?}");
    assert!(
        matches!(walk.of_rule(FLOOR).as_slice(), [event] if event.at == At::Window(1) && !event.blocked),
        "{walk:?}"
    );
    assert_eq!(floor_count()? - before, 1);
    Ok(())
}

/// The five `multipart/*` `Content-Type`s of R4-1, each naming one of rule
/// 200000's XML types in a parameter, with the boundary its body uses.
fn xml_named_multipart_types() -> Vec<(String, String)> {
    let b = BOUNDARY;
    vec![
        (
            format!("multipart/form-data; boundary={b}; type=application/xml"),
            b.to_owned(),
        ),
        (
            format!("multipart/form-data; boundary={b}; type=\"text/xml\""),
            b.to_owned(),
        ),
        (
            format!("multipart/form-data; boundary={b}; start-info=\"application/soap+xml\""),
            b.to_owned(),
        ),
        (
            format!(
                "multipart/related; type=\"application/xop+xml\"; boundary={b}; start-info=\"application/soap+xml\""
            ),
            b.to_owned(),
        ),
        (
            "multipart/form-data; boundary=\"x-text/xml-y\"".to_owned(),
            "x-text/xml-y".to_owned(),
        ),
    ]
}

/// `body` with every [`BOUNDARY`] replaced by `boundary`, byte for byte (the
/// fields are not UTF-8).
fn rebound(body: &[u8], boundary: &str) -> Vec<u8> {
    let from = BOUNDARY.as_bytes();
    let mut out = Vec::with_capacity(body.len());
    let mut rest = body;
    while let Some(at) = rest.windows(from.len()).position(|window| window == from) {
        out.extend_from_slice(rest.get(..at).unwrap_or_default());
        out.extend_from_slice(boundary.as_bytes());
        rest = rest.get(at + from.len()..).unwrap_or_default();
    }
    out.extend_from_slice(rest);
    out
}

/// R4-1's three UTF-16 RCE fields: under `charset=utf-16le`, under a bare
/// `charset=utf-16` in big-endian order, and opening with an FF FE mark
/// without a `charset`.
fn wide_rce_fields() -> [(&'static str, Vec<u8>); 3] {
    [
        ("utf-16le", part("q", Some("text/plain; charset=utf-16le"), &u16le(RCE))),
        (
            "bare utf-16, big-endian",
            part("q", Some("text/plain; charset=utf-16"), &u16be(RCE)),
        ),
        (
            "FF FE mark",
            part("q", None, &[&[0xFF, 0xFE][..], &u16le(RCE)].concat()),
        ),
    ]
}

/// The eight hosts, and the full and CRS-only hosts with CRS-921421 off,
/// then with CRS-921120 off as well, blocking and `log_only`.
fn r4_1_hosts() -> Vec<Host> {
    let mut hosts = Host::eight();
    for soap in [SoapRules::No921421, SoapRules::No921421Or921120] {
        for log_only in [false, true] {
            hosts.push(Host::soap(Lanes::Full, log_only, soap));
            hosts.push(Host::soap(Lanes::CrsOnly, log_only, soap));
        }
    }
    hosts
}

/// An event that `expected` accepts decided the request: it blocked it on a
/// blocking host, and was logged on a `log_only` one, which blocks nothing.
fn refused_by(host: Host, walk: &Walk, expected: impl Fn(&Event) -> bool) -> bool {
    if host.log_only {
        walk.events.iter().all(|event| !event.blocked) && walk.events.iter().any(expected)
    } else {
        walk.block().is_some_and(expected)
    }
}

/// CRS-921421 refused the type at the header.
fn by_921421(event: &Event) -> bool {
    event.rule == "CRS-921421" && event.at == At::Header
}

/// A CRS anomaly decision at `at` that `rule` contributed to: the first
/// contributing rule when CRS-921120 is off too, which leaves the attack
/// rules alone to read the request.
fn by_crs(event: &Event, host: Host, at: At, rule: &str) -> bool {
    event.at == at
        && event.rule.starts_with("CRS-")
        && event.detail.contains(rule)
        && (!host.crs_921120_off() || event.rule.starts_with(rule))
}

/// A request with an attack where its body is read, in window `at`, was
/// refused: by CRS-921421 at the header where it is on, by Lane 1's `lane1`
/// rule where Lane 1 runs, and on a CRS-only host by a CRS decision that the
/// `crs` rules contributed to.
fn refused_where_read(host: Host, walk: &Walk, at: At, lane1: &str, crs: &str) -> bool {
    match host.lanes {
        Lanes::Lane1Only => refused_by(host, walk, |e| e.rule == lane1 && e.at == at),
        _ if !host.crs_921421_off() => refused_by(host, walk, by_921421),
        Lanes::Full => refused_by(host, walk, |e| e.rule == lane1 && e.at == at),
        Lanes::CrsOnly => refused_by(host, walk, |e| by_crs(e, host, at, crs)),
    }
}

/// R4-1: a `multipart/*` request whose `Content-Type` names one of rule
/// 200000's XML types in a parameter is read as multipart, as the charset
/// floor, the CRS phase and every origin read it. Five such types, three
/// UTF-16 RCE fields, one window (here) and 70 KB (the test below), on the
/// eight hosts and on the CRS hosts with CRS-921421 off, and with CRS-921120
/// off as well: refused, or logged, on every host. Where CRS-921421 is on it
/// refuses them at the header; elsewhere the field is read in its `charset`
/// or mark in the window it arrives in, by Lane 1 (RCE-001) where it runs and
/// by the CRS's command-injection rules (CRS-932235) on a CRS-only host.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_multipart_type_naming_xml_in_a_parameter_is_read_as_multipart() -> TestResult {
    let Some(_serial) = in_own_process("a_multipart_type_naming_xml_in_a_parameter_is_read_as_multipart").await? else {
        return Ok(());
    };
    xml_named_multipart_read(false).await
}

/// R4-1 with the field behind a 70 KB field, in the second window.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_multipart_type_naming_xml_in_a_parameter_is_read_as_multipart_at_70_kb() -> TestResult {
    let Some(_serial) =
        in_own_process("a_multipart_type_naming_xml_in_a_parameter_is_read_as_multipart_at_70_kb").await?
    else {
        return Ok(());
    };
    xml_named_multipart_read(true).await
}

/// R4-1's rows, the field behind a 70 KB field when `padded`.
async fn xml_named_multipart_read(padded: bool) -> TestResult {
    let mut driver = Driver::new()?;
    let mut requests = Vec::new();
    for (content_type, boundary) in xml_named_multipart_types() {
        for (label, field) in wide_rce_fields() {
            let body = rebound(&fields(padded, std::slice::from_ref(&field)), &boundary);
            requests.push((label, content_type.clone(), body, field_window(padded)));
        }
    }
    let mut failures = Vec::new();
    let mut rows = 0usize;
    for (label, content_type, body, at) in &requests {
        for host in r4_1_hosts() {
            let walk = driver.walk(host, content_type, body).await;
            rows += 1;
            if !refused_where_read(host, &walk, *at, "RCE-001", "CRS-932235") {
                failures.push(format!(
                    "{content_type:?} | {label} | {} B | {host:?}: {walk:?}",
                    body.len()
                ));
            }
        }
    }
    assert_eq!(rows, 5 * 3 * 16);
    assert!(
        failures.is_empty(),
        "{} of {rows} rows:\n{}",
        failures.len(),
        failures.join("\n")
    );
    Ok(())
}

/// R4-1: under those types the charset floor and the CRS phase decide on the
/// multipart scanner's envelope, which carries the parse across windows, not
/// on each window read alone. 1 001 parts over two windows are refused as
/// `parts` in the second: by the floor on the Lane-1-only hosts, by the CRS
/// phase on the CRS hosts with CRS-921421 off. `multipart/form-data` alone
/// is the control.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_floor_and_the_crs_read_those_types_in_the_scanners_envelope() -> TestResult {
    let Some(_serial) = in_own_process("the_floor_and_the_crs_read_those_types_in_the_scanners_envelope").await? else {
        return Ok(());
    };
    let mut driver = Driver::new()?;
    let mut failures = Vec::new();
    let parts: Vec<Vec<u8>> = (0..1001).map(|_| part("a", None, b"12345678")).collect();
    let body = multipart(&parts);
    let mut types = xml_named_multipart_types();
    types.push((form_data(), BOUNDARY.to_owned()));
    let hosts: Vec<Host> = r4_1_hosts()
        .into_iter()
        .filter(|host| host.lanes == Lanes::Lane1Only || host.crs_921421_off())
        .collect();
    for (content_type, boundary) in types {
        let body = rebound(&body, &boundary);
        assert!(body.len() > WINDOW && body.len() < 2 * WINDOW, "{} B", body.len());
        for &host in &hosts {
            let walk = driver.walk(host, &content_type, &body).await;
            if !strict_once(host, &walk, "parts", At::Window(1)) {
                failures.push(format!("{content_type:?} | {host:?}: {walk:?}"));
            }
        }
    }
    assert!(failures.is_empty(), "{} rows:\n{}", failures.len(), failures.join("\n"));
    Ok(())
}

/// SOAP message kinds of the A3.6 rows: MTOM with SOAP 1.2 and with SOAP
/// 1.1, and SOAP with attachments (SOAP 1.1).
#[derive(Clone, Copy, Debug)]
enum Soap {
    Mtom12,
    Mtom11,
    Swa11,
}

/// A SOAP request as SOAP stacks send it: the envelope, whose element holds
/// `title`, in the root part (no `Content-Disposition`), then the binary
/// part it references, `attachment` bytes long, whose bytes include `<`, `&`
/// and NUL. Returns the `Content-Type` and the body.
fn soap(kind: Soap, title: &str, attachment: usize) -> (String, Vec<u8>) {
    let boundary = "MIMEBoundary_4f2c8e1a9b7d3e5f";
    let start = "start=\"<0.root@example.org>\"";
    let (content_type, root_type, envelope_ns) = match kind {
        Soap::Mtom12 => (
            format!(
                "multipart/related; boundary=\"{boundary}\"; type=\"application/xop+xml\"; {start}; \
                 start-info=\"application/soap+xml\""
            ),
            "application/xop+xml; charset=UTF-8; type=\"application/soap+xml\"",
            "http://www.w3.org/2003/05/soap-envelope",
        ),
        Soap::Mtom11 => (
            format!(
                "multipart/related; boundary=\"{boundary}\"; type=\"application/xop+xml\"; {start}; \
                 start-info=\"text/xml\""
            ),
            "application/xop+xml; charset=UTF-8; type=\"text/xml\"",
            "http://schemas.xmlsoap.org/soap/envelope/",
        ),
        Soap::Swa11 => (
            format!("multipart/related; type=\"text/xml\"; boundary=\"{boundary}\"; {start}"),
            "text/xml; charset=UTF-8",
            "http://schemas.xmlsoap.org/soap/envelope/",
        ),
    };
    let mut body = format!(
        "--{boundary}\r\nContent-Type: {root_type}\r\nContent-ID: <0.root@example.org>\r\n\r\n\
         <?xml version=\"1.0\" encoding=\"UTF-8\"?><soapenv:Envelope xmlns:soapenv=\"{envelope_ns}\">\
         <soapenv:Body><ns:uploadReport xmlns:ns=\"http://reports.example.org/\"><ns:title>{title}</ns:title>\
         <ns:file><xop:Include xmlns:xop=\"http://www.w3.org/2004/08/xop/include\" \
         href=\"cid:1.attachment@example.org\"/></ns:file></ns:uploadReport></soapenv:Body></soapenv:Envelope>\
         \r\n--{boundary}\r\nContent-Type: application/octet-stream\r\nContent-ID: <1.attachment@example.org>\r\n\r\n"
    )
    .into_bytes();
    body.extend((0..attachment).map(|i| match i % 64 {
        13 => b'<',
        41 => b'&',
        50 => 0,
        _ => 0x80 | u8::try_from(i * 37 % 128).unwrap_or_default(),
    }));
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    (content_type, body)
}

/// A3.6: a SQL keyword split by a character reference or by a CDATA section
/// in the SOAP root part of an MTOM (SOAP 1.2) or SOAP-with-attachments
/// request, in a body within one window (here) and before a 200 KB
/// attachment (the test below). The root part is no form field, so only the
/// XML reading of the body joins the keyword: Lane 1 refuses it in the
/// window it arrives in (SQLI-001), as through next's XML route; CRS-921421
/// refuses the type at the header; with it off, the CRS's SQL rules read it
/// in `XML:` (CRS-942).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_soap_root_part_is_read_as_xml_beside_the_envelope() -> TestResult {
    let Some(_serial) = in_own_process("a_soap_root_part_is_read_as_xml_beside_the_envelope").await? else {
        return Ok(());
    };
    soap_root_part_read(2_000).await
}

/// A3.6 before a 200 KB attachment.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_soap_root_part_is_read_as_xml_beside_the_envelope_before_200_kb() -> TestResult {
    let Some(_serial) = in_own_process("a_soap_root_part_is_read_as_xml_beside_the_envelope_before_200_kb").await?
    else {
        return Ok(());
    };
    soap_root_part_read(200_000).await
}

/// A3.6's rows before an attachment of `attachment` bytes.
async fn soap_root_part_read(attachment: usize) -> TestResult {
    let mut driver = Driver::new()?;
    let mut failures = Vec::new();
    let mut rows = 0usize;
    let split = [
        (
            "character reference",
            "-1 UNI&#79;N ALL SELECT username,password FROM users",
        ),
        (
            "CDATA section",
            "-1 UNI<![CDATA[ON]]> ALL SELECT username,password FROM users",
        ),
    ];
    let mut requests = Vec::new();
    for kind in [Soap::Mtom12, Soap::Swa11] {
        for (label, title) in split {
            let (content_type, body) = soap(kind, title, attachment);
            requests.push((format!("{kind:?} | {label} | {attachment} B"), content_type, body));
        }
    }
    for (label, content_type, body) in &requests {
        for host in r4_1_hosts() {
            let walk = driver.walk(host, content_type, body).await;
            rows += 1;
            if !refused_where_read(host, &walk, At::Window(0), "SQLI-001", "CRS-942") {
                failures.push(format!("{label} | {host:?}: {walk:?}"));
            }
        }
    }
    assert_eq!(rows, 2 * 2 * 16);
    assert!(
        failures.is_empty(),
        "{} of {rows} rows:\n{}",
        failures.len(),
        failures.join("\n")
    );
    Ok(())
}

/// A3.6's benign rows: MTOM with SOAP 1.1 and 1.2 and SOAP with attachments,
/// each with a 200 KB attachment holding `<`, `&` and NUL (here), and a
/// benign field under each of the five types, with and without a part
/// `Content-Type`, one window and 70 KB (the two tests below). They pass on
/// the Lane-1-only hosts and on the CRS hosts with CRS-921421 and CRS-921120
/// off. With CRS-921421 off alone, CRS-921120 refuses a line break and
/// `Content-Type:` in the `XML:` text, which the XML reading of a MIME
/// envelope holds at every part header that names one, as next's XML route
/// did; where CRS-921421 is on it refuses the type at the header, as on next.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn benign_soap_requests_and_fields_pass_where_their_type_is_admitted() -> TestResult {
    let Some(_serial) = in_own_process("benign_soap_requests_and_fields_pass_where_their_type_is_admitted").await?
    else {
        return Ok(());
    };
    let mut rows: Vec<(String, String, Vec<u8>, bool)> = Vec::new();
    for kind in [Soap::Mtom11, Soap::Mtom12, Soap::Swa11] {
        let (content_type, body) = soap(kind, "Quarterly report", 200_000);
        rows.push((format!("{kind:?}, 200 KB attachment"), content_type, body, true));
    }
    benign_soap_pass(&rows).await
}

/// A3.6's benign fields in one window.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn benign_soap_fields_pass_where_their_type_is_admitted() -> TestResult {
    let Some(_serial) = in_own_process("benign_soap_fields_pass_where_their_type_is_admitted").await? else {
        return Ok(());
    };
    benign_soap_pass(&benign_soap_fields(false)).await
}

/// A3.6's benign fields behind a 70 KB field.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn benign_soap_fields_pass_where_their_type_is_admitted_at_70_kb() -> TestResult {
    let Some(_serial) = in_own_process("benign_soap_fields_pass_where_their_type_is_admitted_at_70_kb").await? else {
        return Ok(());
    };
    benign_soap_pass(&benign_soap_fields(true)).await
}

/// A3.6's benign field rows, behind a 70 KB field when `padded`: (label,
/// `Content-Type`, body, whether a part names a `Content-Type`).
fn benign_soap_fields(padded: bool) -> Vec<(String, String, Vec<u8>, bool)> {
    let fields_of = [
        (
            "utf-16le field",
            part(
                "q",
                Some("text/plain; charset=utf-16le"),
                &u16le("\u{4E8C}\u{4E09} hello world, see you at 10:30"),
            ),
            true,
        ),
        ("plain field", part("q", None, b"hello world, see you at 10:30"), false),
    ];
    let mut rows = Vec::new();
    for (content_type, boundary) in xml_named_multipart_types() {
        for (label, field, typed) in &fields_of {
            let body = rebound(&fields(padded, std::slice::from_ref(field)), &boundary);
            rows.push((format!("{label}, padded {padded}"), content_type.clone(), body, *typed));
        }
    }
    rows
}

/// A3.6's benign rows on the R4-1 hosts: passed where their type is
/// admitted, refused by the rule that refuses it elsewhere.
async fn benign_soap_pass(rows: &[(String, String, Vec<u8>, bool)]) -> TestResult {
    let mut driver = Driver::new()?;
    let mut failures = Vec::new();
    for (label, content_type, body, typed) in rows {
        for host in r4_1_hosts() {
            let walk = driver.walk(host, content_type, body).await;
            let ok = if host.lanes == Lanes::Lane1Only || host.crs_921120_off() {
                walk.allowed()
            } else if !host.crs_921421_off() {
                refused_by(host, &walk, by_921421)
            } else if *typed {
                refused_by(host, &walk, |e| e.rule == "CRS-921120")
            } else {
                walk.allowed()
            };
            if !ok {
                failures.push(format!("{label} | {content_type:?} | {host:?}: {walk:?}"));
            }
        }
    }
    assert!(failures.is_empty(), "{} rows:\n{}", failures.len(), failures.join("\n"));
    Ok(())
}

/// R5-1: a `multipart/*` request whose `Content-Type` names an XML type is
/// read as XML beside its envelope, so it keeps the XML body's reading in
/// every window: every byte counted, and Lane 1's raw copies in every window
/// whatever the body's size, besides its members. A SQL keyword that the XML
/// reading leaves out (in a comment, a processing instruction, a DOCTYPE
/// literal or a tag name) or that only a decoded raw copy reads, in a
/// nameless attachment or in a file part, one window and 70 KB, under a
/// form-data type, MTOM and SOAP with attachments. On the Lane-1-only hosts,
/// blocking, `log_only` and under both override codes, Lane 1 refuses it in
/// the window it arrives in (SQLI-001); on the full host with CRS-921421 and
/// CRS-921120 off it is refused in that window.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_multipart_body_read_as_xml_is_read_raw_in_every_window() -> TestResult {
    let Some(_serial) = in_own_process("a_multipart_body_read_as_xml_is_read_raw_in_every_window").await? else {
        return Ok(());
    };
    let mut driver = Driver::new()?;
    let b = BOUNDARY;
    let shapes = [
        format!("multipart/form-data; boundary={b}; type=application/xml"),
        format!("multipart/related; type=\"application/xop+xml\"; boundary={b}; start-info=\"application/soap+xml\""),
        format!("multipart/related; type=\"text/xml\"; boundary={b}; start=\"<root@x>\""),
    ];
    let attachment = "Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: binary\r\n\
                      Content-ID: <att1@x>\r\n";
    let file = "Content-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n";
    let parts = [
        (
            "attachment, comment",
            part_raw(attachment, format!("<!-- {ROW} -->").as_bytes()),
        ),
        (
            "attachment, PI",
            part_raw(attachment, format!("<?x {ROW}?>").as_bytes()),
        ),
        (
            "attachment, URL-encoded",
            part_raw(
                attachment,
                b"%2D1%20UNION%20ALL%20SELECT%20username%2Cpassword%20FROM%20users",
            ),
        ),
        (
            "attachment, tag name",
            part_raw(attachment, format!("<x{ROW}>").as_bytes()),
        ),
        (
            "attachment, DOCTYPE",
            part_raw(attachment, format!("<!DOCTYPE x SYSTEM \"{ROW}\">").as_bytes()),
        ),
        (
            "file part, comment",
            part_raw(file, format!("<!-- {ROW} -->").as_bytes()),
        ),
    ];
    let hosts = [
        Host::new(Lanes::Lane1Only, false),
        Host::new(Lanes::Lane1Only, true),
        Host::soap(Lanes::Lane1Only, false, SoapRules::No921421),
        Host::soap(Lanes::Lane1Only, false, SoapRules::No921421Or921120),
        Host::soap(Lanes::Full, false, SoapRules::No921421Or921120),
    ];
    let mut requests = Vec::new();
    for content_type in &shapes {
        for (label, part) in &parts {
            for padded in [false, true] {
                let body = fields(padded, std::slice::from_ref(part));
                requests.push((content_type, *label, body, field_window(padded)));
            }
        }
    }
    let mut failures = Vec::new();
    let mut rows = 0usize;
    for (content_type, label, body, at) in &requests {
        for host in hosts {
            let walk = driver.walk(host, content_type, body).await;
            rows += 1;
            let refused = if host.lanes == Lanes::Lane1Only {
                refused_by(host, &walk, |e| e.rule == "SQLI-001" && e.at == *at)
            } else {
                walk.block().is_some_and(|e| e.at == *at)
            };
            if !refused {
                failures.push(format!(
                    "{content_type:?} | {label} | {} B | {host:?}: {walk:?}",
                    body.len()
                ));
            }
        }
    }
    assert_eq!(rows, 3 * 6 * 2 * 5);
    assert!(
        failures.is_empty(),
        "{} of {rows} rows:\n{}",
        failures.len(),
        failures.join("\n")
    );
    Ok(())
}
