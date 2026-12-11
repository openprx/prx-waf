//! B56: the CRS body budget through the whole engine (design §8.5).
//!
//! `[owasp] body_deadline_ms` plus `body_deadline_ms_per_mib` for every MiB of
//! body the CRS inspected is the CRS CPU time one request's body may cost.
//! Past it the request is refused with 403 `CRS-LIMIT-001`, counted once
//! under `prxwaf_budget_events_total{subsystem="crs",limit="body_deadline_ms"}`;
//! a `log_only` host logs it once and the CRS stops for the rest of the
//! request; a request whose CRS read less than 64 KiB of body is never
//! refused; either key at `0` switches the budget off.
//!
//! Every engine runs on injected inspection clocks (the wall and CPU clocks
//! the Lane 1 deadline and the CRS body budget share). The stepping clock
//! moves only when it is read: every wall read moves it `step` on, and the
//! CPU clock reads the same time without moving it, so each rule the CRS
//! evaluates under an armed budget, which reads the wall clock once, costs a
//! fixed amount. A calibration request with the clock standing still counts
//! the reads of one window, which fixes the cost of every later window, so
//! the window the budget refuses is predicted from the configuration alone,
//! whatever the host's speed or load. The Lane 1 detectors are off on the
//! test host, so only the CRS reads the clock, and Lane 2 is off.
//!
//! `waf_common::metrics` is a process-global registry, so every test that can
//! record a refusal takes [`SERIAL`] first.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use waf_common::config::load_config;
use waf_common::metrics::{self, MetricsConfig};
use waf_common::{HostConfig, OwaspConfig, RequestCtx, WafAction, WafDecision};
use waf_engine::checks::content_security::{Lane1CpuClock, Lane2Clock};
use waf_engine::checks::{RuleOverrideSpec, RuleState};
use waf_engine::engine::BodyWindow;
use waf_engine::{ContentInspectionState, RuntimeContentSecurityConfig, WafEngine, WafEngineConfig};
use waf_storage::Database;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type AnyError = Box<dyn std::error::Error>;

const KIB: usize = 1024;
const WINDOW: usize = 64 * KIB;
const MIB: f64 = 1_048_576.0;

/// The refusal's rule id.
const LIMIT_RULE: &str = "CRS-LIMIT-001";

/// The refusal's counter.
const LIMIT_SERIES: &str = r#"prxwaf_budget_events_total{subsystem="crs",limit="body_deadline_ms"}"#;

/// What one armed window costs on the stepping clock, by calibration. With
/// 100 ms + 2000 ms/MiB, a 64 KiB window adds 125 ms to the
/// budget, so the time spent outruns it by 75 ms a window and the second
/// window is refused, with 25 ms of margin at the end of the first and
/// 50 ms at the end of the second.
const WINDOW_COST: Duration = Duration::from_millis(200);

/// Held by every test that can record a refusal.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The `tests/lane2/` corpus: committed request fixtures.
const CORPUS: [&str; 4] = [
    include_str!("../../../tests/lane2/corpus/attack-core.jsonl"),
    include_str!("../../../tests/lane2/corpus/attack-t2.jsonl"),
    include_str!("../../../tests/lane2/corpus/benign-app.jsonl"),
    include_str!("../../../tests/lane2/corpus/benign-content.jsonl"),
];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The inspection clocks of one engine: a wall clock `step` further on at
/// every read, and a CPU clock that reads the same time without moving it.
#[derive(Clone)]
struct SteppingClock {
    nanos: Arc<AtomicU64>,
    step: Arc<AtomicU64>,
    reads: Arc<AtomicU64>,
}

impl SteppingClock {
    /// A clock standing still: every read returns the same time.
    fn still() -> Self {
        Self {
            nanos: Arc::new(AtomicU64::new(0)),
            step: Arc::new(AtomicU64::new(0)),
            reads: Arc::new(AtomicU64::new(0)),
        }
    }

    fn set_step(&self, step: Duration) {
        self.step
            .store(u64::try_from(step.as_nanos()).unwrap_or(u64::MAX), Ordering::SeqCst);
    }

    /// Wall-clock reads so far.
    fn reads(&self) -> u64 {
        self.reads.load(Ordering::SeqCst)
    }

    fn wall(&self) -> Lane2Clock {
        let (nanos, step, reads) = (Arc::clone(&self.nanos), Arc::clone(&self.step), Arc::clone(&self.reads));
        let base = Instant::now();
        Lane2Clock::from_fn(move || {
            reads.fetch_add(1, Ordering::SeqCst);
            let by = step.load(Ordering::SeqCst);
            let now = nanos.fetch_add(by, Ordering::SeqCst).saturating_add(by);
            base + Duration::from_nanos(now)
        })
    }

    fn cpu(&self) -> Lane1CpuClock {
        let nanos = Arc::clone(&self.nanos);
        Lane1CpuClock::from_fn(move || Duration::from_nanos(nanos.load(Ordering::SeqCst)))
    }
}

/// An engine from the shipped `configs/default.toml` with `owasp` and Lane 2
/// off, on `clock`.
fn engine(owasp: OwaspConfig, clock: &SteppingClock) -> Result<WafEngine, AnyError> {
    let _ = metrics::init(&MetricsConfig::default());
    // The CRS rule files are resolved relative to the working directory.
    std::env::set_current_dir(repo_root())?;
    let mut cfg = load_config("configs/default.toml")?;
    cfg.content_security.enabled = false;
    let mut content_security = RuntimeContentSecurityConfig::compile(&cfg.content_security)?;
    let frozen = Instant::now();
    content_security.lane2_clock = Lane2Clock::from_fn(move || frozen);
    content_security.lane1_clock = clock.wall();
    content_security.lane1_cpu_clock = clock.cpu();
    let engine = WafEngine::new(
        Arc::new(Database::connect_lazy_for_tests()?),
        WafEngineConfig {
            content_security,
            owasp,
            ..WafEngineConfig::default()
        },
    );
    let rules = engine.owasp_check().rule_count();
    assert!(rules > 100, "the shipped CRS must be loaded, got {rules}");
    Ok(engine)
}

/// The shipped `[owasp]`, with the body budget's two keys.
fn owasp(base_ms: u64, per_mib_ms: u64) -> Result<OwaspConfig, AnyError> {
    std::env::set_current_dir(repo_root())?;
    let shipped = load_config("configs/default.toml")?.owasp;
    Ok(OwaspConfig {
        body_deadline_ms: base_ms,
        body_deadline_ms_per_mib: per_mib_ms,
        ..shipped
    })
}

/// A CRS host with the prx-waf-native detectors off, so the CRS alone reads
/// the inspection clocks.
fn host(log_only: bool) -> Arc<HostConfig> {
    host_at(log_only, 1)
}

/// [`host`] at CRS paranoia level `paranoia`.
fn host_at(log_only: bool, paranoia: u8) -> Arc<HostConfig> {
    let mut host = HostConfig {
        code: "h1".into(),
        host: "example.com".into(),
        guard_status: true,
        log_only_mode: log_only,
        ..HostConfig::default()
    };
    let defense = &mut host.defense_config;
    defense.bot = false;
    defense.sqli = false;
    defense.xss = false;
    defense.scan = false;
    defense.rce = false;
    defense.sensitive = false;
    defense.dir_traversal = false;
    defense.owasp_set = true;
    defense.owasp_paranoia = paranoia;
    Arc::new(host)
}

/// A `text/plain` POST of `length` bytes from client `n`.
fn request(host: &Arc<HostConfig>, n: u8, length: usize) -> RequestCtx {
    let headers = HashMap::from([
        ("host".to_owned(), "example.com".to_owned()),
        (
            "user-agent".to_owned(),
            "Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0".to_owned(),
        ),
        ("content-type".to_owned(), "text/plain".to_owned()),
        ("content-length".to_owned(), length.to_string()),
    ]);
    RequestCtx {
        req_id: format!("b56-{n}"),
        client_ip: IpAddr::from([198, 18, 0, n]),
        client_port: 0,
        method: "POST".into(),
        host: "example.com".into(),
        port: 80,
        path: "/notes".into(),
        query: String::new(),
        headers,
        body_preview: Bytes::new(),
        content_length: u64::try_from(length).unwrap_or(u64::MAX),
        is_tls: false,
        host_config: Arc::clone(host),
        geo: None,
    }
}

/// `len` bytes of benign prose.
fn prose(len: usize) -> Bytes {
    let text = "Minutes of the planning meeting: the team reviewed the roadmap and agreed the checklist. ";
    Bytes::from(text.repeat(len / text.len() + 1).into_bytes()).slice(..len)
}

/// One request in flight: its context and inspection state.
struct Flight<'a> {
    engine: &'a WafEngine,
    ctx: RequestCtx,
    state: ContentInspectionState,
    offset: u64,
}

impl<'a> Flight<'a> {
    /// The header phase, which must allow the request.
    async fn start(engine: &'a WafEngine, ctx: RequestCtx) -> Result<Self, AnyError> {
        let mut flight = Self {
            engine,
            state: engine.new_content_inspection_state(),
            ctx,
            offset: 0,
        };
        let decision = engine.inspect_with_state(&mut flight.ctx, &mut flight.state).await;
        if !decision.is_allowed() {
            return Err(format!("the header phase did not allow the request: {decision:?}").into());
        }
        Ok(flight)
    }

    /// The next body window.
    async fn window(&mut self, bytes: Bytes) -> WafDecision {
        let offset = self.offset;
        self.offset = offset.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        self.ctx.body_preview = bytes;
        self.engine
            .inspect_body_window(&mut self.ctx, &mut self.state, BodyWindow { offset })
            .await
    }
}

/// The rule a decision names, if any.
fn rule(decision: &WafDecision) -> Option<&str> {
    decision.result.as_ref().and_then(|result| result.rule_id.as_deref())
}

fn is_limit_block(decision: &WafDecision) -> bool {
    matches!(decision.action, WafAction::Block { status: 403, .. }) && rule(decision) == Some(LIMIT_RULE)
}

/// The refusal counter's value.
fn refusals() -> Result<u64, AnyError> {
    let text = metrics::encode().ok_or("metrics are not initialised")??;
    let line = text
        .lines()
        .find(|line| line.starts_with(LIMIT_SERIES))
        .ok_or("the CRS body budget counter is not exported")?;
    Ok(line.rsplit(' ').next().ok_or("no value")?.parse()?)
}

/// Set `clock` so that one armed 64 KiB window of benign prose costs about
/// [`WINDOW_COST`]: count the wall reads of one such window, with the clock
/// standing still, on a request of its own.
async fn calibrate(engine: &WafEngine, clock: &SteppingClock, host: &Arc<HostConfig>) -> Result<u64, AnyError> {
    clock.set_step(Duration::ZERO);
    let mut flight = Flight::start(engine, request(host, 200, WINDOW)).await?;
    let before = clock.reads();
    let decision = flight.window(prose(WINDOW)).await;
    let reads = clock.reads().saturating_sub(before);
    assert!(decision.is_allowed(), "the calibration window must pass: {decision:?}");
    assert!(
        reads > 50,
        "an armed window must read the inspection clock before every CRS rule; it read it {reads} times"
    );
    let step = WINDOW_COST.as_nanos() / u128::from(reads);
    clock.set_step(Duration::from_nanos(u64::try_from(step)?));
    Ok(reads)
}

/// The first window, counted from 1, that a budget of `base_ms` plus
/// `per_mib_ms` refuses when every window is 64 KiB and costs `cost`: the
/// first whose end would pass the budget for the bytes given so far.
fn predicted_window(base_ms: u64, per_mib_ms: u64, cost: Duration) -> u32 {
    let per_window = Duration::from_millis(per_mib_ms).mul_f64(64.0 * 1024.0 / MIB);
    (1..=1000)
        .find(|&k| cost * k >= Duration::from_millis(base_ms) + per_window * k)
        .unwrap_or(u32::MAX)
}

/// §8.5: at 100 ms + 2000 ms/MiB the request is refused with 403
/// `CRS-LIMIT-001` in the predicted window, counted once and marked degraded.
#[tokio::test]
async fn the_budget_refuses_in_the_predicted_window() -> TestResult {
    let _serial = SERIAL.lock().await;
    let clock = SteppingClock::still();
    let engine = engine(owasp(100, 2000)?, &clock)?;
    let host = host(false);
    calibrate(&engine, &clock, &host).await?;
    let predicted = predicted_window(100, 2000, WINDOW_COST);
    assert_eq!(
        predicted, 2,
        "100 ms + 2000 ms/MiB at this cost refuses the second window"
    );

    let before = refusals()?;
    let mut flight = Flight::start(&engine, request(&host, 1, 4 * WINDOW)).await?;
    let mut refused_in = None;
    for k in 1..=4 {
        let decision = flight.window(prose(WINDOW)).await;
        if !decision.is_allowed() {
            assert!(is_limit_block(&decision), "window {k}: {decision:?}");
            let detail = decision.result.as_ref().map(|r| r.detail.as_str()).unwrap_or_default();
            assert!(
                detail.contains("owasp.body_deadline_ms") && detail.contains("MiB of body inspected"),
                "{detail}"
            );
            refused_in = Some(k);
            break;
        }
    }
    assert_eq!(refused_in, Some(predicted));
    assert!(flight.state.is_degraded(), "a refused request is degraded");
    assert_eq!(refusals()? - before, 1, "counted once");
    Ok(())
}

/// A host at paranoia level 2 gets the level 1 budget times its factor
/// (2.0) for the same body: the refusal names the scaled budget, and a body
/// window a level 1 host is refused for passes at level 2, although level 2
/// evaluates more rules over it.
#[tokio::test]
async fn a_paranoia_level_2_host_gets_a_larger_budget_for_the_same_body() -> TestResult {
    let _serial = SERIAL.lock().await;
    let clock = SteppingClock::still();
    let engine = engine(owasp(100, 2000)?, &clock)?;
    let (level1, level2) = (host_at(false, 1), host_at(false, 2));

    // Every check is past either budget: the window-start check refuses,
    // naming the budget of one 64 KiB window at each level.
    clock.set_step(Duration::from_secs(1));
    for (host, n, budget) in [
        (
            &level1,
            11,
            "the 225 ms budget ((100 ms + 2000 ms/MiB) x 1.0 at paranoia level 1)",
        ),
        (
            &level2,
            12,
            "the 450 ms budget ((100 ms + 2000 ms/MiB) x 2.0 at paranoia level 2)",
        ),
    ] {
        let mut flight = Flight::start(&engine, request(host, n, WINDOW)).await?;
        let decision = flight.window(prose(WINDOW)).await;
        assert!(is_limit_block(&decision), "{decision:?}");
        let detail = decision.result.as_ref().map(|r| r.detail.as_str()).unwrap_or_default();
        assert!(detail.contains(budget), "{detail}");
    }

    // One window that costs 250 ms at level 1, past its 225 ms. Level 2
    // reads the clock once more for every rule it adds, and stays inside its
    // 450 ms as long as it evaluates less than 1.75x the rules (about 1.6x
    // with the shipped CRS).
    let reads1 = calibrate(&engine, &clock, &level1).await?;
    let reads2 = calibrate(&engine, &clock, &level2).await?;
    assert!(
        reads2 > reads1 && reads2 * 4 < reads1 * 7,
        "level 2 must evaluate more rules than level 1, and less than 1.75x: {reads1} vs {reads2} clock reads"
    );
    let step = Duration::from_millis(250).as_nanos() / u128::from(reads1);
    clock.set_step(Duration::from_nanos(u64::try_from(step)?));
    let mut flight = Flight::start(&engine, request(&level1, 13, WINDOW)).await?;
    let decision = flight.window(prose(WINDOW)).await;
    assert!(is_limit_block(&decision), "level 1: {decision:?}");
    let mut flight = Flight::start(&engine, request(&level2, 14, WINDOW)).await?;
    let decision = flight.window(prose(WINDOW)).await;
    assert!(decision.is_allowed(), "level 2: {decision:?}");
    assert!(!flight.state.crs_body_budget_expired());
    Ok(())
}

/// §8.5, anomaly scoring off: the first-match walk stops at the budget too.
#[tokio::test]
async fn the_budget_refuses_with_anomaly_scoring_off() -> TestResult {
    let _serial = SERIAL.lock().await;
    let clock = SteppingClock::still();
    let config = OwaspConfig {
        anomaly_scoring: false,
        ..owasp(100, 2000)?
    };
    let engine = engine(config, &clock)?;
    let host = host(false);
    calibrate(&engine, &clock, &host).await?;
    let mut flight = Flight::start(&engine, request(&host, 2, 4 * WINDOW)).await?;
    let first = flight.window(prose(WINDOW)).await;
    assert!(first.is_allowed(), "{first:?}");
    let second = flight.window(prose(WINDOW)).await;
    assert!(is_limit_block(&second), "{second:?}");
    Ok(())
}

/// §8.5: below 64 KiB of body the budget never refuses, however far over it
/// the CRS time is, and that time is still charged: the window that reaches
/// the floor is refused before it evaluates a rule.
///
/// Sixty 1 KiB windows each charge one 5 ms step, 300 ms in all, past the
/// 232 ms the budget allows at 68 KiB. A charged request is refused at the
/// start of the 8 KiB window that reaches the floor, after a handful of
/// reads; one whose earlier time was dropped would need about 47 reads of
/// that window's rules to reach the budget.
#[tokio::test]
async fn the_budget_never_refuses_below_the_floor() -> TestResult {
    let _serial = SERIAL.lock().await;
    let clock = SteppingClock::still();
    let engine = engine(owasp(100, 2000)?, &clock)?;
    let host = host(false);
    clock.set_step(Duration::from_millis(5));
    let mut flight = Flight::start(&engine, request(&host, 3, 60 * KIB + 8 * KIB)).await?;
    for k in 1..=60 {
        let decision = flight.window(prose(KIB)).await;
        assert!(decision.is_allowed(), "window {k} ({k} KiB in): {decision:?}");
    }
    let before = clock.reads();
    let decision = flight.window(prose(8 * KIB)).await;
    let reads = clock.reads() - before;
    assert!(is_limit_block(&decision), "68 KiB in: {decision:?}");
    assert!(reads < 20, "refused before a rule was evaluated: {reads} reads");
    Ok(())
}

/// §8.5: a `log_only` host logs the refusal once, as `LogOnly`, marks the
/// request degraded, and the CRS stops for the rest of it: a later window
/// carrying an attack the CRS would report is not evaluated.
#[tokio::test]
async fn a_log_only_host_logs_once_and_the_crs_stops() -> TestResult {
    let _serial = SERIAL.lock().await;
    let clock = SteppingClock::still();
    let engine = engine(owasp(100, 2000)?, &clock)?;
    let host = host(true);
    calibrate(&engine, &clock, &host).await?;

    // The control: on its own, the attack window is reported. A `text/plain`
    // body reaches the CRS through the rules that read `REQUEST_BODY`, among
    // them the Java class rule 944100.
    let attack = Bytes::from_static(b"java.lang.Runtime.getRuntime().exec(\"id\")");
    let mut control = Flight::start(&engine, request(&host, 4, attack.len())).await?;
    let reported = control.window(attack.clone()).await;
    assert!(
        matches!(reported.action, WafAction::LogOnly) && rule(&reported).is_some_and(|r| r.starts_with("CRS-9")),
        "the CRS reports the attack window on its own: {reported:?}"
    );

    let before = refusals()?;
    let mut flight = Flight::start(&engine, request(&host, 5, 3 * WINDOW + attack.len())).await?;
    let first = flight.window(prose(WINDOW)).await;
    assert!(first.is_allowed(), "{first:?}");
    let second = flight.window(prose(WINDOW)).await;
    assert!(
        matches!(second.action, WafAction::LogOnly) && rule(&second) == Some(LIMIT_RULE),
        "{second:?}"
    );
    let reads = clock.reads();
    for (k, bytes) in [(3, prose(WINDOW)), (4, attack)] {
        let decision = flight.window(bytes).await;
        assert!(
            decision.is_allowed() && decision.result.is_none(),
            "window {k}: {decision:?}"
        );
    }
    assert_eq!(
        clock.reads(),
        reads,
        "the CRS no longer runs, so nothing reads its clock"
    );
    assert!(flight.state.is_degraded());
    assert_eq!(refusals()? - before, 1, "logged and counted once per request");
    Ok(())
}

/// §8.5: either key at `0` switches the budget off. Nothing refuses, however
/// slow the CRS, and the inspection clocks are not even read.
#[tokio::test]
async fn either_key_at_zero_switches_the_budget_off() -> TestResult {
    let _serial = SERIAL.lock().await;
    let host = host(false);
    for (base, per_mib) in [(0, 2000), (100, 0), (0, 0)] {
        let clock = SteppingClock::still();
        clock.set_step(Duration::from_secs(10));
        let engine = engine(owasp(base, per_mib)?, &clock)?;
        let mut flight = Flight::start(&engine, request(&host, 6, 4 * WINDOW)).await?;
        for k in 1..=4 {
            let decision = flight.window(prose(WINDOW)).await;
            assert!(decision.is_allowed(), "{base}/{per_mib}, window {k}: {decision:?}");
        }
        assert_eq!(clock.reads(), 0, "{base}/{per_mib}: an off budget reads no clock");
    }
    Ok(())
}

/// The request one corpus row describes, its body padded with spaces to at
/// least 64 KiB when `armed`, so the budget is armed in its body window.
fn row_ctx(line: &str, n: usize, host: &Arc<HostConfig>, armed: bool) -> Result<RequestCtx, AnyError> {
    let row: serde_json::Value = serde_json::from_str(line)?;
    let text = |key: &str| row.get(key).and_then(serde_json::Value::as_str).map(str::to_owned);
    let mut headers: HashMap<String, String> = row
        .get("headers")
        .and_then(serde_json::Value::as_object)
        .map(|map| {
            map.iter()
                .filter_map(|(name, value)| value.as_str().map(|v| (name.to_ascii_lowercase(), v.to_owned())))
                .collect()
        })
        .unwrap_or_default();
    headers
        .entry("host".to_owned())
        .or_insert_with(|| "example.com".to_owned());
    let mut body = text("body").unwrap_or_default();
    if let Some(content_type) = text("content_type") {
        headers.insert("content-type".to_owned(), content_type);
    }
    if armed && !body.is_empty() && body.len() < WINDOW {
        body.push_str(&" ".repeat(WINDOW - body.len()));
    }
    headers.insert("content-length".to_owned(), body.len().to_string());
    let [_, _, high, low] = u32::try_from(n)?.to_be_bytes();
    Ok(RequestCtx {
        req_id: text("id").unwrap_or_default(),
        client_ip: IpAddr::from([198, 19, high, low]),
        client_port: 0,
        method: text("method").unwrap_or_else(|| "GET".to_owned()),
        host: "example.com".into(),
        port: 80,
        path: text("path").unwrap_or_else(|| "/".to_owned()),
        query: text("query").unwrap_or_default(),
        headers,
        content_length: u64::try_from(body.len())?,
        body_preview: Bytes::from(body.into_bytes()),
        is_tls: false,
        host_config: Arc::clone(host),
        geo: None,
    })
}

/// Every decision of one request, the header phase and its body in one
/// window, as comparable lines.
async fn decisions(engine: &WafEngine, request: &RequestCtx) -> Vec<String> {
    let mut state = engine.new_content_inspection_state();
    let mut ctx = request.clone();
    ctx.body_preview = Bytes::new();
    let header = engine.inspect_with_state(&mut ctx, &mut state).await;
    let mut out = vec![format!("{:?} {:?}", header.action, header.result)];
    if !request.body_preview.is_empty() {
        ctx.body_preview = request.body_preview.clone();
        let body = engine
            .inspect_body_window(&mut ctx, &mut state, BodyWindow { offset: 0 })
            .await;
        out.push(format!("{:?} {:?}", body.action, body.result));
    }
    out
}

/// §8.5: on a clock that does not move the budget is never reached, and it
/// changes no decision: the 390 `tests/lane2/` requests, as they are and with
/// their bodies padded to 64 KiB so the budget is armed in every rule of the
/// body window, are decided exactly as with the budget off, with anomaly
/// scoring on and off.
#[tokio::test]
async fn a_budget_not_reached_changes_no_decision_over_the_corpus() -> TestResult {
    let corpus: Vec<&str> = CORPUS
        .iter()
        .flat_map(|text| text.lines())
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert_eq!(corpus.len(), 390);
    let host = host(false);
    let mut failures = Vec::new();
    let (mut armed_windows, mut blocked) = (0usize, 0usize);
    for anomaly_scoring in [true, false] {
        let frozen = SteppingClock::still();
        let budgeted = engine(
            OwaspConfig {
                anomaly_scoring,
                ..owasp(100, 2000)?
            },
            &frozen,
        )?;
        let off = engine(
            OwaspConfig {
                anomaly_scoring,
                ..owasp(0, 0)?
            },
            &SteppingClock::still(),
        )?;
        for armed in [false, true] {
            for (n, line) in corpus.iter().enumerate() {
                let request = row_ctx(line, n, &host, armed)?;
                let reads = frozen.reads();
                let with_budget = decisions(&budgeted, &request).await;
                let without = decisions(&off, &request).await;
                if request.body_preview.len() >= WINDOW && frozen.reads() > reads {
                    armed_windows += 1;
                }
                blocked += without.iter().filter(|d| !d.starts_with("Allow ")).count();
                if with_budget != without {
                    failures.push(format!(
                        "{} (scoring {anomaly_scoring}, armed {armed}):\n  budget {with_budget:#?}\n  off    {without:#?}",
                        request.req_id
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert!(
        armed_windows > 400,
        "the padded bodies must arm the budget: {armed_windows}"
    );
    assert!(blocked > 100, "the corpus must reach decisions: {blocked}");
    Ok(())
}

/// A `multipart/form-data` POST of `length` bytes from client `n`.
fn multipart_request(host: &Arc<HostConfig>, n: u8, length: usize) -> RequestCtx {
    let mut ctx = request(host, n, length);
    ctx.headers.insert(
        "content-type".to_owned(),
        "multipart/form-data; boundary=b61".to_owned(),
    );
    ctx
}

/// A benign form: a note of CJK prose under 64 KiB, sent as UTF-16LE with
/// `charset=utf-16le` (.NET's `Encoding.Unicode`), and a plain ASCII field
/// that takes the body just past the floor. Returns the body and the UTF-8
/// length of the note, the text its UTF-16 reading hands the CRS.
fn utf16_form() -> (Bytes, usize) {
    let note = "会议纪要：团队审阅了路线图，并同意了下一季度的检查清单。".repeat(1040);
    let mut body = b"--b61\r\nContent-Disposition: form-data; name=\"note\"\r\n\
        Content-Type: text/plain; charset=utf-16le\r\n\r\n"
        .to_vec();
    for unit in note.encode_utf16() {
        body.extend_from_slice(&unit.to_le_bytes());
    }
    body.extend_from_slice(b"\r\n--b61\r\nContent-Disposition: form-data; name=\"summary\"\r\n\r\n");
    let summary = prose(8 * KIB);
    body.extend_from_slice(&summary);
    body.extend_from_slice(b"\r\n--b61--\r\n");
    (Bytes::from(body), note.len())
}

/// B61: the budget counts the text the CRS is handed, not the raw body. A
/// benign UTF-16 field under 64 KiB is read twice, as its bytes and in
/// UTF-16, so its text is about 2.5 times its bytes. One window whose CRS
/// time is past what its bytes alone allow, and inside what its text
/// allows, passes; counting the bytes alone refused it.
#[tokio::test]
async fn a_utf16_field_is_charged_against_the_text_it_is_read_as() -> TestResult {
    let _serial = SERIAL.lock().await;
    let clock = SteppingClock::still();
    let engine = engine(owasp(100, 2000)?, &clock)?;
    let host = host(false);
    let (body, note_text) = utf16_form();
    assert!(
        body.len() > WINDOW && body.len() < WINDOW + 8 * KIB && note_text > 0,
        "one window just past the floor: {} bytes",
        body.len()
    );
    let field_bytes = note_text / 3 * 2;
    assert!(field_bytes < WINDOW, "the UTF-16 field is under 64 KiB: {field_bytes}");

    // The window's clock reads, with the clock standing still.
    clock.set_step(Duration::ZERO);
    let mut flight = Flight::start(&engine, multipart_request(&host, 20, body.len())).await?;
    let before = clock.reads();
    let decision = flight.window(body.clone()).await;
    let reads = clock.reads().saturating_sub(before);
    assert!(decision.is_allowed(), "the form is benign: {decision:?}");
    assert!(reads > 50, "{reads} clock reads");
    let bytes = u64::try_from(body.len())?;
    let text = bytes + u64::try_from(note_text)?;
    assert_eq!(flight.state.crs_body_bytes(), bytes);
    assert_eq!(
        flight.state.crs_body_text(),
        text,
        "the window's bytes and the UTF-8 text of the field's UTF-16 reading"
    );

    // Cost the window halfway between the two allowances.
    let allowance =
        |counted: u64| Duration::from_millis(100) + Duration::from_millis(2000).mul_f64(u64_f64(counted) / MIB);
    let (by_bytes, by_text) = (allowance(bytes), allowance(text));
    let cost = (by_bytes + by_text) / 2;
    assert!(
        by_text > by_bytes + Duration::from_millis(150),
        "{by_bytes:?} vs {by_text:?}"
    );
    let step = cost.as_nanos() / u128::from(reads);
    clock.set_step(Duration::from_nanos(u64::try_from(step)?));

    let before = refusals()?;
    let mut flight = Flight::start(&engine, multipart_request(&host, 21, body.len())).await?;
    let decision = flight.window(body).await;
    assert!(
        decision.is_allowed(),
        "about {cost:?} of CRS time against {by_text:?} for its text ({by_bytes:?} for its bytes): {decision:?}"
    );
    assert!(!flight.state.crs_body_budget_expired());
    assert!(
        flight.state.crs_body_spent() > by_bytes,
        "past what the bytes alone allow: {:?}",
        flight.state.crs_body_spent()
    );
    assert_eq!(refusals()? - before, 0);
    Ok(())
}

/// `body` with every `from` replaced by `to`, byte for byte.
fn replace_bytes(body: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len());
    let mut rest = body;
    while let Some(at) = rest.windows(from.len()).position(|window| window == from) {
        out.extend_from_slice(rest.get(..at).unwrap_or_default());
        out.extend_from_slice(to);
        rest = rest.get(at + from.len()..).unwrap_or_default();
    }
    out.extend_from_slice(rest);
    out
}

/// B61: a `multipart/*` request whose `Content-Type` names one of rule
/// 200000's XML types in a parameter is read by the multipart scanner, so
/// the CRS phase reads its fields in the scanner's envelope, and the budget
/// counts the field's UTF-16 reading as it does under `multipart/form-data`
/// alone (the control row). The XML reading the header also asks for is not
/// counted. CRS-921421, which refuses these types at the header, and
/// CRS-921120, which refuses the part headers their `XML:` reading holds,
/// are off on the host, as on a host that serves SOAP attachments.
#[tokio::test]
async fn a_multipart_type_naming_xml_is_charged_for_its_field_readings() -> TestResult {
    let _serial = SERIAL.lock().await;
    let clock = SteppingClock::still();
    let engine = engine(owasp(100, 2000)?, &clock)?;
    let off: Vec<RuleOverrideSpec> = ["CRS-921421", "CRS-921120"]
        .into_iter()
        .map(|rule| RuleOverrideSpec {
            rule_id: rule.to_owned(),
            host_code: Some("h1".to_owned()),
            state: RuleState::Disabled,
        })
        .collect();
    engine.owasp_check().load_overrides(&off);
    let host = host(false);
    let (form, note_text) = utf16_form();
    let note_text = u64::try_from(note_text)?;
    let mut failures = Vec::new();
    for (n, (content_type, boundary)) in [
        ("multipart/form-data; boundary=b61; type=application/xml", "b61"),
        ("multipart/form-data; boundary=b61; type=\"text/xml\"", "b61"),
        (
            "multipart/form-data; boundary=b61; start-info=\"application/soap+xml\"",
            "b61",
        ),
        (
            "multipart/related; type=\"application/xop+xml\"; boundary=b61; start-info=\"application/soap+xml\"",
            "b61",
        ),
        ("multipart/form-data; boundary=\"x-text/xml-y\"", "x-text/xml-y"),
        ("multipart/form-data; boundary=b61", "b61"),
    ]
    .into_iter()
    .enumerate()
    {
        let body = replace_bytes(&form, b"--b61", format!("--{boundary}").as_bytes());
        let bytes = u64::try_from(body.len())?;
        let mut ctx = multipart_request(&host, 30 + u8::try_from(n)?, body.len());
        ctx.headers.insert("content-type".to_owned(), content_type.to_owned());
        let mut flight = Flight::start(&engine, ctx).await?;
        let decision = flight.window(Bytes::from(body)).await;
        let counted = (flight.state.crs_body_bytes(), flight.state.crs_body_text());
        if !decision.is_allowed() || counted != (bytes, bytes + note_text) {
            failures.push(format!(
                "{content_type:?}: (bytes, text) {counted:?}, expected {:?}: {decision:?}",
                (bytes, bytes + note_text)
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

/// `u64` as `f64`, for durations.
const fn u64_f64(value: u64) -> f64 {
    #[allow(clippy::cast_precision_loss)]
    let value = value as f64;
    value
}
