//! B53 T4 and T5: the Lane 1 cost envelope through the whole engine.
//!
//! - T4.1: a body window skips the header-scope targets already scanned
//!   clean, guarded by a fingerprint of the header fields; read from the
//!   deterministic scanned-bytes counter, not a clock.
//! - T4.2: `max_header_scan_bytes` refuses with 431 `LANE1-001`, counting
//!   decoded copies; `0` switches it off; a `log_only` host only logs.
//! - T4.3: `deadline_ms` refuses with 403 `LANE1-002`, once per request; `0`
//!   switches it off; a `log_only` host only logs and stops Lane 1.
//! - T4.4: precedence of the refusals over a detection.
//! - T5: benign controls are scanned and decided as the detectors alone
//!   decide them.
//! - B53c T5.1-T5.3, T5.6: the deadline charges the thread's CPU time, checked
//!   on wall time first; wall mode charges wall time; phases on different
//!   threads each charge their own time.
//!
//! Every request carries a browser User-Agent, and every engine runs on
//! injected clocks: Lane 2's never moves, and Lane 1's wall clock is frozen
//! or scripted per test. A test that moves the wall clock also injects the
//! CPU clock; a frozen wall clock never reaches the CPU clock. `waf_common::metrics` is a process-global registry, so the tests
//! that read it take [`SERIAL`] first.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use waf_common::config::{AppConfig, load_config};
use waf_common::content_security_config::ContentSecurityConfig;
use waf_common::metrics::{self, MetricsConfig};
use waf_common::{DetectionResult, HostConfig, OwaspConfig, Phase, RequestCtx, WafAction, WafDecision};
use waf_engine::checks::content_security::{Lane1CpuClock, Lane2Clock};
use waf_engine::checks::{Check, DirTraversalCheck, RceCheck, SqlInjectionCheck, XssCheck};
use waf_engine::engine::BodyWindow;
use waf_engine::{ContentInspectionState, Lane1BodyBudget, RuntimeContentSecurityConfig, WafEngine, WafEngineConfig};
use waf_storage::Database;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type AnyError = Box<dyn std::error::Error>;

const BROWSER_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
                          (KHTML, like Gecko) Chrome/120.0 Safari/537.36";

/// The smallest header scan budget validation accepts; tests that walk the
/// boundary use it to keep the scanned surface small.
const SMALL_BUDGET: usize = 16 * 1024;

/// Held by every test that reads the metrics registry or records into it.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn shipped_config() -> Result<AppConfig, AnyError> {
    std::env::set_current_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."))?;
    Ok(load_config("configs/default.toml")?)
}

fn frozen_clock() -> Lane2Clock {
    let frozen = Instant::now();
    Lane2Clock::from_fn(move || frozen)
}

/// The shipped `[content_security]`, edited, compiled, on `lane1_clock`.
fn engine_with(edit: impl FnOnce(&mut ContentSecurityConfig), lane1_clock: Lane2Clock) -> Result<WafEngine, AnyError> {
    engine_on(edit, lane1_clock, Lane1CpuClock::thread())
}

/// [`engine_with`], with the Lane 1 deadline charging `cpu`.
fn engine_on(
    edit: impl FnOnce(&mut ContentSecurityConfig),
    lane1_clock: Lane2Clock,
    cpu: Lane1CpuClock,
) -> Result<WafEngine, AnyError> {
    engine_on_owasp(edit, lane1_clock, cpu, OwaspConfig::default())
}

/// [`engine_on`] with `owasp` for the CRS.
fn engine_on_owasp(
    edit: impl FnOnce(&mut ContentSecurityConfig),
    lane1_clock: Lane2Clock,
    cpu: Lane1CpuClock,
    owasp: OwaspConfig,
) -> Result<WafEngine, AnyError> {
    let _ = metrics::init(&MetricsConfig::default());
    let mut source = shipped_config()?.content_security;
    edit(&mut source);
    let mut content_security = RuntimeContentSecurityConfig::compile(&source)?;
    content_security.lane2_clock = frozen_clock();
    content_security.lane1_clock = lane1_clock;
    content_security.lane1_cpu_clock = cpu;
    let db = Arc::new(Database::connect_lazy_for_tests()?);
    Ok(WafEngine::new(
        db,
        WafEngineConfig {
            content_security,
            owasp,
            ..WafEngineConfig::default()
        },
    ))
}

/// A wall clock `step` further on at every read.
fn stepping_clock(step: Duration) -> Lane2Clock {
    let base = Instant::now();
    let reads = AtomicU32::new(0);
    Lane2Clock::from_fn(move || base + step.saturating_mul(reads.fetch_add(1, Ordering::SeqCst)))
}

/// A CPU clock `step` further on at every read.
fn stepping_cpu(step: Duration) -> Lane1CpuClock {
    let reads = AtomicU32::new(0);
    Lane1CpuClock::from_fn(move || step.saturating_mul(reads.fetch_add(1, Ordering::SeqCst)))
}

fn shipped_engine() -> Result<WafEngine, AnyError> {
    engine_with(|_| {}, frozen_clock())
}

/// The shipped engine without the deadline's per-MiB allowance (B58), for
/// the tests that charge exactly `deadline_ms` before a body window: the
/// window's own bytes would otherwise raise the deadline a few microseconds
/// above the charge. `lane1_large_bodies.rs` tests the allowance.
fn absolute_deadline_engine() -> Result<WafEngine, AnyError> {
    engine_with(|cs| cs.lane1.deadline_ms_per_mib = 0, frozen_clock())
}

fn host(log_only: bool) -> Arc<HostConfig> {
    Arc::new(HostConfig {
        code: "h1".into(),
        host: "shop.example".into(),
        guard_status: true,
        log_only_mode: log_only,
        ..HostConfig::default()
    })
}

/// A request with a browser User-Agent, `headers` besides it, and `body`.
fn request(host: Arc<HostConfig>, path: &str, query: &str, headers: &[(&str, &str)], body: &[u8]) -> RequestCtx {
    let mut map = HashMap::from([("user-agent".to_string(), BROWSER_UA.to_string())]);
    for (name, value) in headers {
        map.insert((*name).to_string(), (*value).to_string());
    }
    RequestCtx {
        req_id: "lane1-cost-bound".into(),
        client_ip: std::net::IpAddr::from([203, 0, 113, 9]),
        client_port: 0,
        method: if body.is_empty() { "GET" } else { "POST" }.into(),
        host: "shop.example".into(),
        port: 443,
        path: path.into(),
        query: query.into(),
        headers: map,
        body_preview: Bytes::copy_from_slice(body),
        content_length: u64::try_from(body.len()).unwrap_or(u64::MAX),
        is_tls: true,
        host_config: host,
        geo: None,
    }
}

/// Header-scope bytes of a request none of whose fields decodes to anything
/// else: path, query and the User-Agent, each scanned once.
const fn plain_header_bytes(path: &str, query: &str) -> usize {
    path.len() + query.len() + BROWSER_UA.len()
}

/// A `q=aaa…` query that makes [`plain_header_bytes`] exactly `total`.
fn query_for_total(path: &str, total: usize) -> String {
    let fixed = plain_header_bytes(path, "q=");
    format!("q={}", "a".repeat(total - fixed))
}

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

/// `(LANE1-001 refusals, LANE1-002 refusals, CRS-phase security events
/// blocked, logged)`: the two budget events and the security events written
/// under `phase = owasp`, where both refusals land.
fn counters() -> Result<[u64; 4], AnyError> {
    Ok([
        series(r#"prxwaf_budget_events_total{subsystem="lane1_header",limit="max_header_scan_bytes"}"#)?,
        series(r#"prxwaf_budget_events_total{subsystem="lane1",limit="deadline_ms"}"#)?,
        series(r#"prxwaf_detections_total{phase="owasp",action="block"}"#)?,
        series(r#"prxwaf_detections_total{phase="owasp",action="log_only"}"#)?,
    ])
}

const fn delta(after: [u64; 4], before: [u64; 4]) -> [u64; 4] {
    [
        after[0] - before[0],
        after[1] - before[1],
        after[2] - before[2],
        after[3] - before[3],
    ]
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

/// Run the header phase, then one body window carrying `body`, on one state.
async fn header_then_body(
    engine: &WafEngine,
    ctx: &mut RequestCtx,
    state: &mut ContentInspectionState,
    body: &[u8],
) -> (WafDecision, (u64, u64), WafDecision, (u64, u64)) {
    let header = engine.inspect_with_state(ctx, state).await;
    let after_header = state.lane1_scanned_bytes();
    let window = body_window(engine, ctx, state, body).await;
    (header, after_header, window, state.lane1_scanned_bytes())
}

/// Run one body window carrying `body` on `state`.
async fn body_window(
    engine: &WafEngine,
    ctx: &mut RequestCtx,
    state: &mut ContentInspectionState,
    body: &[u8],
) -> WafDecision {
    ctx.body_preview = Bytes::copy_from_slice(body);
    ctx.content_length = u64::try_from(body.len()).unwrap_or(u64::MAX);
    engine.inspect_body_window(ctx, state, BodyWindow { offset: 0 }).await
}

const JSON_BODY: &[u8] = br#"{"query":"running shoes","filters":{"size":42,"colour":"blue"},"page":2}"#;

/// Its members as Lane 1 also reads them, `body(json-members)` (B53 D8).
const JSON_MEMBERS: &str = "query=running shoes&size=42&colour=blue&page=2";

/// The body bytes one detector scans in a window of [`JSON_BODY`].
const JSON_BODY_SCANNED: usize = JSON_BODY.len() + JSON_MEMBERS.len();

fn u(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Lane 1 target bytes, summed over the detectors, a request must have
/// scanned before the deadline may refuse it (B53 R.4a INIT-3).
const DEADLINE_FLOOR: u64 = 64 * 1024;

/// A query whose header scope is 32 KiB: the four detectors scan 128 KiB of
/// it, past [`DEADLINE_FLOOR`], so the deadline tests are not passed by the
/// floor.
fn over_floor_query() -> String {
    query_for_total("/api/search", 32 * 1024)
}

// ─── T4.1 window deduplication ───────────────────────────────────────────────

/// After a clean header phase, a body window scans none of the header scope
/// and the body as before. Without the header phase every target is scanned.
#[tokio::test]
async fn a_body_window_skips_the_header_scope_scanned_clean() -> TestResult {
    let _serial = SERIAL.lock().await;
    let engine = shipped_engine()?;
    let query = "q=running+shoes&page=2";
    // `+` decodes to a space, so the query is scanned twice.
    let header_bytes = plain_header_bytes("/api/search", query) + "q=running shoes&page=2".len();
    let detectors = 4;

    let mut ctx = request(host(false), "/api/search", query, &[], b"");
    let mut state = engine.new_content_inspection_state();
    let (header, after_header, window, after_window) = header_then_body(&engine, &mut ctx, &mut state, JSON_BODY).await;
    assert!(matches!(header.action, WafAction::Allow), "{header:?}");
    assert!(matches!(window.action, WafAction::Allow), "{window:?}");
    assert_eq!(
        after_header,
        (u(detectors * header_bytes), 0),
        "the header phase scans the header scope"
    );
    assert_eq!(
        after_window,
        (u(detectors * header_bytes), u(detectors * JSON_BODY_SCANNED)),
        "the window scans the body only"
    );

    // A second window of the same request: the body again, nothing else.
    let again = engine
        .inspect_body_window(&mut ctx, &mut state, BodyWindow { offset: 0 })
        .await;
    assert!(matches!(again.action, WafAction::Allow), "{again:?}");
    assert_eq!(
        state.lane1_scanned_bytes(),
        (u(detectors * header_bytes), u(2 * detectors * JSON_BODY_SCANNED))
    );

    // A body inspected on a fresh state, as `inspect_body` does: everything.
    let mut fresh = engine.new_content_inspection_state();
    let mut ctx = request(host(false), "/api/search", query, &[], JSON_BODY);
    let alone = engine
        .inspect_body_window(&mut ctx, &mut fresh, BodyWindow { offset: 0 })
        .await;
    assert!(matches!(alone.action, WafAction::Allow), "{alone:?}");
    assert_eq!(
        fresh.lane1_scanned_bytes(),
        (u(detectors * header_bytes), u(detectors * JSON_BODY_SCANNED))
    );
    Ok(())
}

/// The skip is guarded by a fingerprint of the header fields: a header that
/// changed between the phases is scanned again, so an attack placed there
/// is still found.
#[tokio::test]
async fn a_changed_header_is_scanned_again_in_the_body_window() -> TestResult {
    let _serial = SERIAL.lock().await;
    let engine = shipped_engine()?;
    let referer = "https://shop.example/category/shoes";
    let header_bytes = plain_header_bytes("/api/search", "q=shoes") + referer.len();

    for (label, mutated, blocked) in [
        ("benign", "https://shop.example/category/boots", false),
        (
            "attack",
            "https://shop.example/?id=1' UNION SELECT password FROM users--",
            true,
        ),
    ] {
        let mut ctx = request(host(false), "/api/search", "q=shoes", &[("referer", referer)], b"");
        let mut state = engine.new_content_inspection_state();
        let header = engine.inspect_with_state(&mut ctx, &mut state).await;
        assert!(matches!(header.action, WafAction::Allow), "{label}: {header:?}");
        assert_eq!(state.lane1_scanned_bytes(), (u(4 * header_bytes), 0), "{label}");

        ctx.headers.insert("referer".into(), mutated.into());
        ctx.body_preview = Bytes::from_static(JSON_BODY);
        ctx.content_length = u(JSON_BODY.len());
        let window = engine
            .inspect_body_window(&mut ctx, &mut state, BodyWindow { offset: 0 })
            .await;
        let (header_scanned, _) = state.lane1_scanned_bytes();
        assert!(
            header_scanned > u(4 * header_bytes),
            "{label}: the changed header scope is scanned again"
        );
        if blocked {
            assert_eq!(status(&window), Some(403), "{label}: {window:?}");
            assert!(
                rule_id(&window).is_some_and(|id| id.starts_with("SQLI-")),
                "{label}: {window:?}"
            );
        } else {
            assert!(matches!(window.action, WafAction::Allow), "{label}: {window:?}");
        }
    }
    Ok(())
}

// ─── T4.2 header scan budget ─────────────────────────────────────────────────

/// A header scope of exactly the budget is scanned; one byte more is
/// refused with 431 `LANE1-001` before any scan, counted once and written as
/// a security event; `0` scans all of it.
#[tokio::test]
async fn the_header_scan_budget_refuses_one_byte_over() -> TestResult {
    let _serial = SERIAL.lock().await;
    let engine = engine_with(|cs| cs.lane1.max_header_scan_bytes = SMALL_BUDGET, frozen_clock())?;

    let at = query_for_total("/search", SMALL_BUDGET);
    let mut ctx = request(host(false), "/search", &at, &[], b"");
    let mut state = engine.new_content_inspection_state();
    let before = counters()?;
    let decision = engine.inspect_with_state(&mut ctx, &mut state).await;
    assert!(
        matches!(decision.action, WafAction::Allow),
        "at the budget: {decision:?}"
    );
    assert_eq!(state.lane1_scanned_bytes(), (u(4 * SMALL_BUDGET), 0), "scanned in full");
    assert_eq!(delta(counters()?, before), [0; 4]);

    let over = query_for_total("/search", SMALL_BUDGET + 1);
    let mut ctx = request(host(false), "/search", &over, &[], b"");
    let mut state = engine.new_content_inspection_state();
    let before = counters()?;
    let decision = engine.inspect_with_state(&mut ctx, &mut state).await;
    assert_eq!(status(&decision), Some(431), "{decision:?}");
    let result = decision.result.as_ref().ok_or("a refusal carries its result")?;
    assert_eq!(result.rule_id.as_deref(), Some("LANE1-001"));
    assert_eq!(result.rule_name, "Lane 1 inspection limit: header fields too large");
    assert_eq!(result.phase, Phase::Owasp);
    assert_eq!(
        result.detail,
        format!(
            "content_security.lane1.max_header_scan_bytes: 16385 bytes of path, query, cookie and header \
             targets (decoded copies included) against a budget of 16384; largest: query {}, user-agent {}, \
             path 7",
            over.len(),
            BROWSER_UA.len()
        )
    );
    assert!(!result.detail.contains("aaaa"), "the detail names no values");
    assert_eq!(state.lane1_scanned_bytes(), (0, 0), "refused before any scan");
    assert!(state.is_degraded());
    assert_eq!(
        delta(counters()?, before),
        [1, 0, 1, 0],
        "one refusal, one security event"
    );

    let unlimited = engine_with(|cs| cs.lane1.max_header_scan_bytes = 0, frozen_clock())?;
    let mut ctx = request(host(false), "/search", &over, &[], b"");
    let mut state = unlimited.new_content_inspection_state();
    let before = counters()?;
    let decision = unlimited.inspect_with_state(&mut ctx, &mut state).await;
    assert!(
        matches!(decision.action, WafAction::Allow),
        "0 = unlimited: {decision:?}"
    );
    assert_eq!(state.lane1_scanned_bytes(), (u(4 * (SMALL_BUDGET + 1)), 0));
    assert_eq!(delta(counters()?, before), [0; 4]);
    Ok(())
}

/// Decoded copies count: `%2541` is scanned raw, as `%41` and as `A`, so a
/// query of it costs about 1.8 times its length, and the budget charges that.
/// The same raw length without encoding passes.
#[tokio::test]
async fn the_header_scan_budget_counts_decoded_copies() -> TestResult {
    let _serial = SERIAL.lock().await;
    let engine = engine_with(|cs| cs.lane1.max_header_scan_bytes = SMALL_BUDGET, frozen_clock())?;
    let rest = plain_header_bytes("/search", "q=");
    // `q=` plus k x `%2541` is scanned as 5k + 2, 3k + 2 and k + 2 bytes.
    let k = (SMALL_BUDGET - rest) / 9 + 1;
    let encoded = format!("q={}", "%2541".repeat(k));
    let plain = format!("q={}", "a".repeat(5 * k));
    assert!(plain_header_bytes("/search", &plain) < SMALL_BUDGET);
    assert!(rest + 9 * k + 4 > SMALL_BUDGET);

    let mut ctx = request(host(false), "/search", &plain, &[], b"");
    let mut state = engine.new_content_inspection_state();
    let decision = engine.inspect_with_state(&mut ctx, &mut state).await;
    assert!(
        matches!(decision.action, WafAction::Allow),
        "raw length alone: {decision:?}"
    );

    let mut ctx = request(host(false), "/search", &encoded, &[], b"");
    let mut state = engine.new_content_inspection_state();
    let decision = engine.inspect_with_state(&mut ctx, &mut state).await;
    assert_eq!(status(&decision), Some(431), "{decision:?}");
    assert_eq!(rule_id(&decision), Some("LANE1-001"));
    let detail = &decision.result.as_ref().ok_or("result")?.detail;
    assert!(
        detail.contains("query(decoded) ") && detail.contains("query(decoded-recursive) "),
        "{detail}"
    );
    Ok(())
}

/// The Python cookie copies count (B107). `p="\a\a…"` is scanned raw, as
/// `p="aa…"` (JSON-unescaped, and with every escape decoded) and as `p=aa…`
/// (unquoted); `p=\a\a…xx`, which `WebOb` decodes unquoted, raw and twice as
/// `p=aa…xx`; the same length without a backslash raw alone. Escaped UTF-8
/// bytes add their UTF-8 reading. The budget charges every copy.
#[tokio::test]
async fn the_header_scan_budget_counts_the_python_cookie_copies() -> TestResult {
    let _serial = SERIAL.lock().await;
    let engine = engine_with(|cs| cs.lane1.max_header_scan_bytes = SMALL_BUDGET, frozen_clock())?;
    let rest = plain_header_bytes("/search", "");
    // `p=` + k x `\a` + `xx`, unquoted, is scanned as 2k + 4, k + 4 and
    // k + 4 bytes; quoted, as 2k + 4, k + 4, k + 2 and k + 4; the same
    // length of plain text, as 2k + 4.
    let k = (SMALL_BUDGET - rest - 8) / 3;
    let escapes = "\x5ca".repeat(k);
    let plain = format!("p={}xx", "a".repeat(2 * k));
    let bare = format!("p={escapes}xx");
    let quoted = format!("p=\"{escapes}\"");
    assert_eq!(bare.len(), quoted.len());
    assert_eq!(bare.len(), plain.len());
    assert!(rest + 3 * k + 8 <= SMALL_BUDGET);
    assert!(rest + 4 * k + 10 > SMALL_BUDGET);

    let mut ctx = request(host(false), "/search", "", &[("cookie", &plain)], b"");
    let mut state = engine.new_content_inspection_state();
    let decision = engine.inspect_with_state(&mut ctx, &mut state).await;
    assert!(
        matches!(decision.action, WafAction::Allow),
        "no backslash, no copy: {decision:?}"
    );
    assert_eq!(state.lane1_scanned_bytes(), (u(4 * (rest + 2 * k + 4)), 0));

    for (cookie, total, copy) in [
        (&bare, rest + 4 * k + 12, format!("cookie(escapes-decoded) {}", k + 4)),
        (&quoted, rest + 5 * k + 14, format!("cookie(escapes-decoded) {}", k + 4)),
    ] {
        let mut ctx = request(host(false), "/search", "", &[("cookie", cookie)], b"");
        let mut state = engine.new_content_inspection_state();
        let decision = engine.inspect_with_state(&mut ctx, &mut state).await;
        assert_eq!(status(&decision), Some(431), "{decision:?}");
        assert_eq!(rule_id(&decision), Some("LANE1-001"));
        let detail = &decision.result.as_ref().ok_or("result")?.detail;
        assert!(
            detail.contains(&format!("{total} bytes of path")) && detail.contains(&copy),
            "{detail}"
        );
    }

    // `p="` + j x `\302\240` + `"`: raw 8j + 4, JSON-unescaped 6j + 4,
    // unquoted 4j + 2, every escape decoded 4j + 4, and that as UTF-8 (a
    // no-break space per pair) 2j + 4.
    let j = 100;
    let nbsp = format!("p=\"{}\"", "\x5c302\x5c240".repeat(j));
    let mut ctx = request(host(false), "/search", "", &[("cookie", &nbsp)], b"");
    let mut state = engine.new_content_inspection_state();
    let decision = engine.inspect_with_state(&mut ctx, &mut state).await;
    assert!(matches!(decision.action, WafAction::Allow), "{decision:?}");
    assert_eq!(state.lane1_scanned_bytes(), (u(4 * (rest + 24 * j + 18)), 0));
    Ok(())
}

/// In a `log_only` host the refusal is logged, not enforced, and a later
/// body window scans the body only, without logging the refusal again.
#[tokio::test]
async fn a_log_only_host_logs_the_header_scan_refusal_once() -> TestResult {
    let _serial = SERIAL.lock().await;
    let engine = engine_with(|cs| cs.lane1.max_header_scan_bytes = SMALL_BUDGET, frozen_clock())?;
    let over = query_for_total("/search", SMALL_BUDGET + 1);
    let mut ctx = request(host(true), "/search", &over, &[], b"");
    let mut state = engine.new_content_inspection_state();
    let before = counters()?;
    let (header, after_header, window, after_window) = header_then_body(&engine, &mut ctx, &mut state, JSON_BODY).await;
    assert!(matches!(header.action, WafAction::LogOnly), "{header:?}");
    assert_eq!(rule_id(&header), Some("LANE1-001"));
    assert_eq!(after_header, (0, 0));
    assert!(matches!(window.action, WafAction::Allow), "{window:?}");
    assert_eq!(after_window, (0, u(4 * JSON_BODY_SCANNED)), "the body only");
    assert_eq!(delta(counters()?, before), [1, 0, 0, 1], "counted and logged once");
    Ok(())
}

// ─── T4.3 deadline ───────────────────────────────────────────────────────────

/// A request past the scanned-bytes floor whose Lane 1 time has reached the
/// deadline is refused with 403 `LANE1-002` before its next scan, counted
/// once; a later window of it runs no Lane 1 and counts nothing.
#[tokio::test]
async fn the_deadline_refuses_before_the_next_scan() -> TestResult {
    let _serial = SERIAL.lock().await;
    let engine = absolute_deadline_engine()?;
    let mut ctx = request(host(false), "/api/search", &over_floor_query(), &[], b"");
    let mut state = engine.new_content_inspection_state();
    let header = engine.inspect_with_state(&mut ctx, &mut state).await;
    assert!(matches!(header.action, WafAction::Allow), "{header:?}");
    let after_header = state.lane1_scanned_bytes();
    assert!(after_header.0 >= DEADLINE_FLOOR, "past the floor: {after_header:?}");
    state.charge_lane1_time(Duration::from_millis(50));
    let before = counters()?;
    let window = body_window(&engine, &mut ctx, &mut state, JSON_BODY).await;
    assert_eq!(status(&window), Some(403), "{window:?}");
    let result = window.result.as_ref().ok_or("a refusal carries its result")?;
    assert_eq!(result.rule_id.as_deref(), Some("LANE1-002"));
    assert_eq!(result.rule_name, "Lane 1 inspection limit: time exceeded");
    assert_eq!(result.phase, Phase::Owasp);
    assert_eq!(
        result.detail,
        "content_security.lane1.deadline_ms: 50 ms of Lane 1 time reached the 50 ms deadline in the body phase"
    );
    assert_eq!(
        state.lane1_scanned_bytes(),
        after_header,
        "refused before the first scan"
    );
    assert!(state.lane1_deadline_expired() && state.is_degraded());
    let _ = body_window(&engine, &mut ctx, &mut state, JSON_BODY).await;
    assert_eq!(
        state.lane1_scanned_bytes(),
        after_header,
        "the later window runs no Lane 1"
    );
    assert_eq!(delta(counters()?, before), [0, 1, 1, 0], "once per request");
    Ok(())
}

/// In a `log_only` host the deadline is logged, the request degraded, and
/// Lane 1 stops for the rest of it.
#[tokio::test]
async fn a_log_only_host_logs_the_deadline_and_stops_lane1() -> TestResult {
    let _serial = SERIAL.lock().await;
    let engine = absolute_deadline_engine()?;
    let mut ctx = request(host(true), "/api/search", &over_floor_query(), &[], b"");
    let mut state = engine.new_content_inspection_state();
    let header = engine.inspect_with_state(&mut ctx, &mut state).await;
    assert!(matches!(header.action, WafAction::Allow), "{header:?}");
    let after_header = state.lane1_scanned_bytes();
    state.charge_lane1_time(Duration::from_millis(50));
    let before = counters()?;
    let logged = body_window(&engine, &mut ctx, &mut state, JSON_BODY).await;
    assert!(matches!(logged.action, WafAction::LogOnly), "{logged:?}");
    assert_eq!(rule_id(&logged), Some("LANE1-002"));
    let window = body_window(&engine, &mut ctx, &mut state, JSON_BODY).await;
    assert!(matches!(window.action, WafAction::Allow), "{window:?}");
    assert_eq!(state.lane1_scanned_bytes(), after_header, "no Lane 1 in either window");
    assert!(state.is_degraded());
    assert_eq!(delta(counters()?, before), [0, 1, 0, 1]);
    Ok(())
}

/// `deadline_ms = 0` never refuses, however much Lane 1 time was spent.
#[tokio::test]
async fn a_zero_deadline_never_refuses() -> TestResult {
    let _serial = SERIAL.lock().await;
    let engine = engine_with(|cs| cs.lane1.deadline_ms = 0, frozen_clock())?;
    let mut ctx = request(host(false), "/api/search", &over_floor_query(), &[], b"");
    let mut state = engine.new_content_inspection_state();
    state.charge_lane1_time(Duration::from_secs(3600));
    let before = counters()?;
    let (header, after_header, window, after_window) = header_then_body(&engine, &mut ctx, &mut state, JSON_BODY).await;
    assert!(matches!(header.action, WafAction::Allow), "{header:?}");
    assert!(after_header.0 >= DEADLINE_FLOOR, "past the floor: {after_header:?}");
    assert!(matches!(window.action, WafAction::Allow), "{window:?}");
    assert_eq!(after_window.1, u(4 * JSON_BODY_SCANNED), "scanned");
    assert_eq!(delta(counters()?, before), [0; 4]);
    Ok(())
}

/// A scan already running is not cut short, and finishing past the deadline
/// does not refuse its own phase: inspection completed. The next window
/// refuses before it scans. The wall clock reads 0 until the phase's last
/// read, which is 60 ms on, and so does the CPU clock, which the phase reads
/// at its start and its end (B53c). The request is past the scanned-bytes
/// floor.
#[tokio::test]
async fn a_phase_that_finishes_past_the_deadline_is_not_refused() -> TestResult {
    let _serial = SERIAL.lock().await;
    // Count the header phase's clock reads on a frozen clock first.
    let reads = Arc::new(AtomicU64::new(0));
    let counting = {
        let reads = Arc::clone(&reads);
        let base = Instant::now();
        Lane2Clock::from_fn(move || {
            reads.fetch_add(1, Ordering::SeqCst);
            base
        })
    };
    let engine = engine_with(|_| {}, counting)?;
    let mut ctx = request(host(false), "/api/search", &over_floor_query(), &[], b"");
    let mut state = engine.new_content_inspection_state();
    let _ = engine.inspect_with_state(&mut ctx, &mut state).await;
    let phase_reads = reads.load(Ordering::SeqCst);
    assert!(phase_reads >= 3, "start, a check per scan, and the charge");

    let reads = Arc::new(AtomicU64::new(0));
    let scripted = {
        let reads = Arc::clone(&reads);
        let base = Instant::now();
        Lane2Clock::from_fn(move || {
            let read = reads.fetch_add(1, Ordering::SeqCst);
            if read + 1 >= phase_reads {
                base + Duration::from_millis(60)
            } else {
                base
            }
        })
    };
    let cpu = {
        let reads = AtomicU32::new(0);
        Lane1CpuClock::from_fn(move || {
            if reads.fetch_add(1, Ordering::SeqCst) == 0 {
                Duration::ZERO
            } else {
                Duration::from_millis(60)
            }
        })
    };
    let engine = engine_on(|_| {}, scripted, cpu)?;
    let mut ctx = request(host(false), "/api/search", &over_floor_query(), &[], b"");
    let mut state = engine.new_content_inspection_state();
    let before = counters()?;
    let (header, after_header, window, after_window) = header_then_body(&engine, &mut ctx, &mut state, JSON_BODY).await;
    assert!(matches!(header.action, WafAction::Allow), "{header:?}");
    assert_eq!(after_header.0, 4 * u(32 * 1024), "scanned in full, past the floor");
    assert_eq!(state.lane1_spent(), Duration::from_millis(60));
    assert_eq!(status(&window), Some(403), "{window:?}");
    assert_eq!(rule_id(&window), Some("LANE1-002"));
    assert_eq!(after_window, after_header, "the window refuses before it scans");
    assert_eq!(delta(counters()?, before), [0, 1, 1, 0]);
    Ok(())
}

// ─── T5.7 scanned-bytes floor (R.4a INIT-3) ──────────────────────────────────

/// A clock that advances 60 ms on every read, past the 50 ms deadline at the
/// first check of every phase.
fn jumping_clock() -> Lane2Clock {
    let reads = Arc::new(AtomicU64::new(0));
    let base = Instant::now();
    Lane2Clock::from_fn(move || {
        base + Duration::from_millis(60)
            .saturating_mul(u32::try_from(reads.fetch_add(1, Ordering::SeqCst)).unwrap_or(u32::MAX))
    })
}

/// One header phase on a fresh state: its decision, the Lane 1 bytes it
/// scanned (header plus body), and the state.
async fn header_phase(engine: &WafEngine, query: &str) -> (WafDecision, u64, ContentInspectionState) {
    let mut ctx = request(host(false), "/api/search", query, &[], b"");
    let mut state = engine.new_content_inspection_state();
    let decision = engine.inspect_with_state(&mut ctx, &mut state).await;
    let (header, body) = state.lane1_scanned_bytes();
    (decision, header + body, state)
}

/// T5.7: on a clock that jumps 60 ms per read, so that every check finds
/// the 50 ms deadline passed, a request whose targets total about 1 KiB is
/// allowed and its time still charged; a request over 64 KiB of
/// detector-bytes is refused with `LANE1-002` once it has scanned them.
#[tokio::test]
async fn the_deadline_refuses_only_past_the_scanned_bytes_floor() -> TestResult {
    let _serial = SERIAL.lock().await;
    // The CPU clock jumps with the wall clock, so the deadline is passed on
    // both and only the floor decides (B53c).
    let engine = engine_on(|_| {}, jumping_clock(), stepping_cpu(Duration::from_millis(60)))?;
    let before = counters()?;
    let (small, small_scanned, small_state) = header_phase(&engine, &query_for_total("/api/search", 1024)).await;
    let small_counted = delta(counters()?, before);
    let before = counters()?;
    let (large, large_scanned, large_state) = header_phase(&engine, &over_floor_query()).await;
    let large_counted = delta(counters()?, before);
    let outcome = format!(
        "about 1 KiB: {:?} after {small_scanned} B; over the floor: {:?} after {large_scanned} B",
        rule_id(&small),
        rule_id(&large)
    );

    assert!(matches!(small.action, WafAction::Allow), "{outcome}");
    assert!(small_scanned > 1024 && small_scanned < DEADLINE_FLOOR, "{outcome}");
    assert!(
        small_state.lane1_spent() >= Duration::from_millis(60),
        "its time is still charged"
    );
    assert!(!small_state.lane1_deadline_expired() && !small_state.is_degraded());
    assert_eq!(small_counted, [0; 4]);

    assert_eq!(status(&large), Some(403), "{outcome}");
    assert_eq!(rule_id(&large), Some("LANE1-002"), "{outcome}");
    assert!(
        large_scanned >= DEADLINE_FLOOR,
        "refused only past the floor: {outcome}"
    );
    assert!(
        large_scanned < DEADLINE_FLOOR + 32 * 1024,
        "and before the next scan: {outcome}"
    );
    assert!(large_state.lane1_deadline_expired() && large_state.is_degraded());
    assert_eq!(large_counted, [0, 1, 1, 0], "once");
    Ok(())
}

// ─── B53c T5 the deadline on CPU time ────────────────────────────────────────

/// B53c T5.1: a request on a host where Lane 1 gets little of the core.
/// Every read of the wall clock is 60 ms on, every read of the thread's CPU
/// clock 0.1 ms: the request waited, it did not run. Nothing is refused, and
/// the request is charged its CPU time, not its wall time.
#[tokio::test]
async fn a_request_that_waited_for_a_core_is_not_refused() -> TestResult {
    let _serial = SERIAL.lock().await;
    let engine = engine_on(
        |_| {},
        stepping_clock(Duration::from_millis(60)),
        stepping_cpu(Duration::from_micros(100)),
    )?;
    let mut ctx = request(host(false), "/api/search", &over_floor_query(), &[], b"");
    let mut state = engine.new_content_inspection_state();
    let before = counters()?;
    let (header, after_header, window, after_window) = header_then_body(&engine, &mut ctx, &mut state, JSON_BODY).await;
    assert!(matches!(header.action, WafAction::Allow), "{header:?}");
    assert!(matches!(window.action, WafAction::Allow), "{window:?}");
    assert!(
        after_header.0 >= u(4 * 32 * 1024),
        "the header phase scanned the query: {after_header:?}"
    );
    assert_eq!(after_window.1, u(4 * JSON_BODY_SCANNED), "the window scanned");
    assert!(!state.lane1_deadline_expired());
    assert!(
        state.lane1_spent() > Duration::ZERO && state.lane1_spent() < Duration::from_millis(10),
        "charged {:?}",
        state.lane1_spent()
    );
    assert_eq!(delta(counters()?, before), [0; 4]);
    Ok(())
}

/// B53c T5.2, the T4.3 refusal on both clocks: every read of the wall clock
/// and of the CPU clock is 60 ms on. The request is refused with 403
/// `LANE1-002`, counted once, and its later window runs no Lane 1.
#[tokio::test]
async fn cpu_time_past_the_deadline_refuses_once() -> TestResult {
    let _serial = SERIAL.lock().await;
    let engine = engine_on(
        |_| {},
        stepping_clock(Duration::from_millis(60)),
        stepping_cpu(Duration::from_millis(60)),
    )?;
    let mut ctx = request(host(false), "/api/search", &over_floor_query(), &[], b"");
    let mut state = engine.new_content_inspection_state();
    let before = counters()?;
    let (header, after_header, window, after_window) = header_then_body(&engine, &mut ctx, &mut state, JSON_BODY).await;
    assert_eq!(status(&header), Some(403), "{header:?}");
    assert_eq!(rule_id(&header), Some("LANE1-002"));
    assert!(state.lane1_deadline_expired() && state.is_degraded());
    assert!(
        state.lane1_spent() >= Duration::from_millis(50),
        "{:?}",
        state.lane1_spent()
    );
    assert!(!matches!(window.action, WafAction::Block { .. }), "{window:?}");
    assert_eq!(after_window, after_header, "the later window runs no Lane 1");
    assert_eq!(delta(counters()?, before), [0, 1, 1, 0], "once per request");
    Ok(())
}

/// B53c T5.3: with the CPU clock in wall mode, as on a host whose thread CPU
/// clock cannot be read, the deadline charges wall time: 60 ms per read is
/// refused with 403 `LANE1-002`, as before B53c.
#[tokio::test]
async fn a_wall_mode_cpu_clock_refuses_on_wall_time() -> TestResult {
    let _serial = SERIAL.lock().await;
    let engine = engine_on(|_| {}, stepping_clock(Duration::from_millis(60)), Lane1CpuClock::wall())?;
    let mut ctx = request(host(false), "/api/search", &over_floor_query(), &[], b"");
    let mut state = engine.new_content_inspection_state();
    let before = counters()?;
    let decision = engine.inspect_with_state(&mut ctx, &mut state).await;
    assert_eq!(status(&decision), Some(403), "{decision:?}");
    assert_eq!(rule_id(&decision), Some("LANE1-002"));
    assert!(
        state.lane1_spent() >= Duration::from_millis(50),
        "{:?}",
        state.lane1_spent()
    );
    assert_eq!(delta(counters()?, before), [0, 1, 1, 0]);
    Ok(())
}

thread_local! {
    /// This thread's injected CPU time and how many times it was read.
    static THREAD_CPU: std::cell::Cell<(Duration, u32)> = const { std::cell::Cell::new((Duration::ZERO, 0)) };
}

/// One step of [`THREAD_CPU`] per read.
const CPU_STEP: Duration = Duration::from_micros(100);

/// Run `phase` on a new thread whose CPU clock starts at `base`; its result
/// and the CPU reads it took.
fn on_thread<T: Send>(base: Duration, phase: impl FnOnce() -> T + Send) -> Result<(T, u32), AnyError> {
    std::thread::scope(|scope| {
        scope
            .spawn(move || {
                THREAD_CPU.with(|cpu| cpu.set((base, 0)));
                let out = phase();
                (out, THREAD_CPU.with(|cpu| cpu.get().1))
            })
            .join()
            .map_err(|_| AnyError::from("the phase thread panicked"))
    })
}

fn block_on<F: std::future::Future>(future: F) -> Result<F::Output, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    Ok(rt.block_on(future))
}

/// B53c T5.6: the header phase and the body window run on two threads, as
/// they may on two tokio workers. Each thread's CPU clock reads that thread's
/// time, 10 s apart. Each phase is charged only the reads it took on its own
/// thread; a start carried from one thread to the other would charge about
/// 10 s and refuse the window. The CRS body budget, which reads the same
/// clock, is off, so every read counted is Lane 1's.
#[tokio::test]
async fn phases_on_two_threads_are_each_charged_their_own_time() -> TestResult {
    let _serial = SERIAL.lock().await;
    let cpu = Lane1CpuClock::from_fn(|| {
        THREAD_CPU.with(|cpu| {
            let (now, reads) = cpu.get();
            let now = now + CPU_STEP;
            cpu.set((now, reads + 1));
            now
        })
    });
    let crs_budget_off = OwaspConfig {
        body_deadline_ms: 0,
        ..OwaspConfig::default()
    };
    // Every check is past the deadline on wall time, so every check reads
    // the CPU clock and only CPU time decides.
    let engine = engine_on_owasp(|_| {}, stepping_clock(Duration::from_secs(1)), cpu, crs_budget_off)?;
    // Past the scanned-bytes floor, where the deadline is checked on the CPU
    // clock; below it only the start and end of a phase read it.
    let mut ctx = request(host(false), "/api/search", &over_floor_query(), &[], b"");
    let mut state = engine.new_content_inspection_state();

    let (header, header_reads) = on_thread(Duration::ZERO, || {
        block_on(engine.inspect_with_state(&mut ctx, &mut state))
    })?;
    let header = header?;
    assert!(matches!(header.action, WafAction::Allow), "{header:?}");
    assert!(header_reads > 2, "a CPU read per check");
    let after_header = state.lane1_spent();
    assert_eq!(
        after_header,
        CPU_STEP * (header_reads - 1),
        "the header phase's own reads"
    );

    ctx.body_preview = Bytes::from_static(JSON_BODY);
    ctx.content_length = u(JSON_BODY.len());
    let (window, window_reads) = on_thread(Duration::from_secs(10), || {
        block_on(engine.inspect_body_window(&mut ctx, &mut state, BodyWindow { offset: 0 }))
    })?;
    let window = window?;
    assert!(matches!(window.action, WafAction::Allow), "{window:?}");
    assert!(window_reads > 2, "a CPU read per check");
    assert_eq!(
        state.lane1_spent().saturating_sub(after_header),
        CPU_STEP * (window_reads - 1),
        "the window's own reads"
    );
    assert!(!state.lane1_deadline_expired());
    Ok(())
}

// ─── T4.4 precedence ─────────────────────────────────────────────────────────

/// A request over the budget that also carries an attack is refused for the
/// budget: it is checked before any scan.
#[tokio::test]
async fn the_budget_is_checked_before_a_detection() -> TestResult {
    let _serial = SERIAL.lock().await;
    let engine = engine_with(|cs| cs.lane1.max_header_scan_bytes = SMALL_BUDGET, frozen_clock())?;
    let attack = "id=1%27%20UNION%20SELECT%20password%20FROM%20users--&pad=";
    let query = format!("{attack}{}", "a".repeat(SMALL_BUDGET));
    let mut ctx = request(host(false), "/search", &query, &[], b"");
    let mut state = engine.new_content_inspection_state();
    let decision = engine.inspect_with_state(&mut ctx, &mut state).await;
    assert_eq!(rule_id(&decision), Some("LANE1-001"), "{decision:?}");

    // Within the budget the same attack is the detectors' to decide.
    let mut ctx = request(host(false), "/search", attack, &[], b"");
    let mut state = engine.new_content_inspection_state();
    let decision = engine.inspect_with_state(&mut ctx, &mut state).await;
    assert!(
        rule_id(&decision).is_some_and(|id| id.starts_with("SQLI-")),
        "{decision:?}"
    );
    Ok(())
}

// ─── T5 benign controls ──────────────────────────────────────────────────────

/// The four detectors' own decision on `ctx`, in the frozen order: what Lane
/// 1 decided before the envelope existed.
fn oracle(ctx: &RequestCtx) -> Option<DetectionResult> {
    let budget = Lane1BodyBudget::DEFAULT;
    let detectors: [Box<dyn Check>; 4] = [
        Box::new(SqlInjectionCheck::with_body_budget(budget)),
        Box::new(XssCheck::with_body_budget(budget)),
        Box::new(RceCheck::with_body_budget(budget)),
        Box::new(DirTraversalCheck::with_body_budget(budget)),
    ];
    detectors.iter().find_map(|detector| detector.check(ctx))
}

fn fill(unit: &str, len: usize) -> String {
    let mut s = String::with_capacity(len + unit.len());
    while s.len() + unit.len() <= len {
        s.push_str(unit);
    }
    s
}

/// Large normal requests are scanned in full under the shipped envelope and
/// decided exactly as the detectors alone decide them; none is refused.
#[tokio::test]
async fn benign_controls_are_scanned_and_never_refused() -> TestResult {
    let _serial = SERIAL.lock().await;
    let engine = shipped_engine()?;
    let kib16 = 16 * 1024;
    let grafana = {
        let mut q = String::from("orgId=1&from=now-6h&to=now&refresh=30s");
        let mut i = 0;
        while q.len() < kib16 {
            let _ = write!(q, "&var-instance=node-{i:04}.prod.example.internal%3A9100");
            i += 1;
        }
        q
    };
    let cookie = {
        let mut c = String::new();
        let mut i = 0;
        while c.len() < kib16 {
            let _ = write!(c, "pref_{i}=eyJ0aGVtZSI6ImRhcmsiLCJsYW5nIjoiZW4ifQ; ");
            i += 1;
        }
        c
    };
    let referer = format!(
        "https://shop.example/category/shoes?{}",
        fill("page=2&sort=price&", kib16)
    );
    let text7 = fill("hello world ", kib16);
    let div7 = fill("<div>", kib16);
    let tmpl7 = format!("{}<template>", fill("<div>", kib16 - 10));
    let tmpl7s = format!("{}<template>", fill("<div>", 7 * 1024 - 10));
    let mut adoption = String::new();
    for i in 0..128 {
        let _ = write!(adoption, "<b x={i}><p>");
    }
    adoption.push_str(&"</b>".repeat(128));
    // B10's V1 set: the value in seven fields, the browser User-Agent folded
    // after it as the gateway folds a repeated name.
    let v1 = |value: &str| -> Vec<(&'static str, String)> {
        [
            "cookie",
            "user-agent",
            "referer",
            "x-forwarded-for",
            "x-real-ip",
            "x-original-url",
            "x-forwarded-host",
        ]
        .into_iter()
        .map(|name| {
            if name == "user-agent" {
                (name, format!("{value}, {BROWSER_UA}"))
            } else {
                (name, value.to_string())
            }
        })
        .collect()
    };
    let json = {
        let mut j = String::from("{\"items\":[");
        let mut i = 0;
        while j.len() < 63 * 1024 {
            let _ = write!(
                j,
                "{{\"id\":{i},\"name\":\"Trail runner {i}\",\"price\":89.5,\"tags\":[\"shoes\",\"outdoor\"]}},"
            );
            i += 1;
        }
        j.push_str("{}]}");
        j
    };
    let markdown = {
        let mut m = String::from("| Service | Endpoint | Status |\n|---|---|---|\n");
        let mut i = 0;
        while m.len() < 63 * 1024 {
            let _ = writeln!(
                m,
                "| api-{i} | https://api.example.com/v1/items?page={i}&size=50 | ok |"
            );
            i += 1;
        }
        m
    };
    let logs = {
        let mut l = String::new();
        let mut i = 0;
        while l.len() < 63 * 1024 {
            let _ = writeln!(
                l,
                "2026-12-09T03:{:02}:00Z | worker-{i} | GET /health | 200 | 3 ms",
                i % 60
            );
            i += 1;
        }
        l
    };
    let prose = [
        "我们的商店在周末打折，select 你喜欢的鞋子 from 我们的目录，union 会员可以享受更多优惠。",
        "Puede seleccionar (select) los zapatos que quiera; la unión (union) de tiendas abre de 9 a 21 h.",
        "注文の確認：drop shipping は対応していません。update はメールでお知らせします。",
    ];

    let mut cases: Vec<(String, RequestCtx)> = vec![
        (
            "V1: typical browser request".into(),
            request(
                host(false),
                "/category/shoes",
                "page=2&sort=price",
                &[
                    ("referer", "https://shop.example/"),
                    ("cookie", "sid=7f3a9c2b1e; theme=dark; cart=3"),
                    ("accept", "text/html,application/xhtml+xml"),
                ],
                b"",
            ),
        ),
        (
            "16 KiB cookie".into(),
            request(host(false), "/", "", &[("cookie", &cookie)], b""),
        ),
        (
            "16 KiB referer".into(),
            request(host(false), "/", "", &[("referer", &referer)], b""),
        ),
        (
            "16 KiB Grafana URL".into(),
            request(host(false), "/d/abc/node-exporter", &grafana, &[], b""),
        ),
        (
            "64 KiB JSON body".into(),
            request(
                host(false),
                "/api/items",
                "",
                &[("content-type", "application/json")],
                json.as_bytes(),
            ),
        ),
        (
            "64 KiB markdown table".into(),
            request(
                host(false),
                "/api/notes",
                "",
                &[("content-type", "text/markdown")],
                markdown.as_bytes(),
            ),
        ),
        (
            "64 KiB log lines".into(),
            request(
                host(false),
                "/api/logs",
                "",
                &[("content-type", "text/plain")],
                logs.as_bytes(),
            ),
        ),
    ];
    for (label, value) in [
        ("V1: 7 x 16 KiB plain text", &text7),
        ("V1: 7 x 16 KiB nested <div>", &div7),
        ("V1: 7 x 16 KiB nested <div> + <template>", &tmpl7),
        ("V1: 7 x 7 KiB nested <div> + <template>", &tmpl7s),
        ("V1: 7 x adoption agency, 256 tags", &adoption),
    ] {
        let headers = v1(value);
        let borrowed: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
        cases.push((label.into(), request(host(false), "/search", "q=shoes", &borrowed, b"")));
    }
    for (i, text) in prose.iter().enumerate() {
        cases.push((
            format!("prose {i} in the query"),
            request(host(false), "/search", &format!("q={text}"), &[], b""),
        ));
        cases.push((
            format!("prose {i} in a body"),
            request(
                host(false),
                "/api/reviews",
                "",
                &[("content-type", "text/plain")],
                text.as_bytes(),
            ),
        ));
    }

    for (label, mut ctx) in cases {
        let expected = oracle(&ctx).and_then(|r| r.rule_id);
        let body = std::mem::take(&mut ctx.body_preview);
        ctx.content_length = u(body.len());
        let mut state = engine.new_content_inspection_state();
        let (header, after_header, window, after_window) = header_then_body(&engine, &mut ctx, &mut state, &body).await;
        for decision in [&header, &window] {
            assert!(
                !rule_id(decision).is_some_and(|id| id.starts_with("LANE1-")),
                "{label}: refused: {decision:?}"
            );
        }
        assert!(after_header.0 > 0, "{label}: the header scope is scanned");
        let decided = rule_id(&header).or_else(|| rule_id(&window)).map(str::to_string);
        let lane1_decided = decided.filter(|id| !id.starts_with("CRS-") && !id.starts_with("SEM-"));
        assert_eq!(lane1_decided, expected, "{label}: the detectors' own decision");
        if expected.is_none() && !body.is_empty() {
            assert!(after_window.1 > 0, "{label}: the body is scanned");
        }
    }
    Ok(())
}
