//! B53 T6: release-build timings of Lane 1 under its cost envelope, as
//! evidence only; nothing here asserts a time. Run with
//!
//! ```text
//! CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUST_LOG=off \
//!   cargo test --release --locked -p waf-engine --test lane1_cost_timing -- \
//!   --ignored --nocapture --test-threads=1
//! ```
//!
//! Every figure is the median of [`RUNS`] runs on the system clock, with the
//! host load printed before and after. Each block prints Lane 1 alone (the
//! subsystem with Lane 2 off, through the same entry point the engine uses),
//! the whole engine on the shipped config, the four detectors one by one, and
//! the decision. The Lane 1 deadline runs on the shipped clocks, so every row
//! also counts how many of its runs it refused (`LANE1-002 n/15`): a row whose
//! runs were refused measured the deadline, not the scan. Next to the wall
//! time each row prints the thread CPU time of the timed phase (`cpu`) and of
//! the whole request, header phase included (`request cpu`), which is what
//! the deadline charges since B53c. The last block checks B53c's acceptance:
//! no `LANE1-002` in any row whose request CPU time is under 40 ms.
//!
//! The units are B53a's DFA corpus (`support/lane1_corpus.rs`, the inputs of
//! the T1 stability test), 64 KiB each; a header value takes a unit's first
//! bytes.
//!
//! - Header phase, every unit at the default envelope: a 16 KiB query, a
//!   16 KiB cookie, then the scanned headers grown until the header scope,
//!   decoded copies included, is just within `max_header_scan_bytes`.
//! - The ten units whose Lane 1 header phase took longest, uncapped
//!   (`max_header_scan_bytes = 0`, `deadline_ms = 0`): a 64 KiB query, a
//!   32 KiB cookie and six 32 KiB headers.
//! - One 64 KiB body window per unit, after a typical header phase.
//! - For the same ten units, a later body window after a clean header phase at
//!   the envelope, against the same window on a fresh state, which scans the
//!   header scope again.
//! - The audit's V1 inputs.
//! - D8: one 64 KiB JSON or XML body window after a typical header phase, on
//!   benign documents and on the shapes whose members rendering is largest per
//!   byte. Lane 1 alone renders the members itself (no engine feed); the
//!   engine renders them in its structured-body feed.
//! - The RCE set on a long-lived cache (B53a review P3-2): `regex-automata`
//!   counts a lazy DFA cache's clears over the cache's whole life, and the
//!   meta engine keeps one cache per worker thread across requests. Past three
//!   clears, a clear during a search that read fewer than 10 bytes per cached
//!   state since the last clear makes that search give up, and the `regex`
//!   crate reruns it on the `PikeVM`: the same verdict at a higher cost. The
//!   block finds the corpus units that build the most RCE-set states, mirrors
//!   the production cache with `regex-automata` to warm it past three clears
//!   and count the searches that give up, then searches only fresh
//!   generated input, which fills the cache fastest; it times the same units
//!   and the fresh input on the production detector on one thread before and
//!   after the same warming, times the RCE set on the `PikeVM` alone (every
//!   search a fallback), and
//!   runs whole requests of them through Lane 1, the command-injection
//!   detector alone, at the shipped deadline.
//! - First requests on cold threads (B53 R.4a), in its own test, which must
//!   run alone in a fresh test binary (see [`first_requests_on_cold_threads`]).
#![allow(clippy::print_stdout)]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use nix::time::{ClockId, clock_gettime};
use regex_automata::hybrid::{self, dfa::DFA};
use regex_automata::nfa::thompson::{self, WhichCaptures};
use regex_automata::util::syntax;
use regex_automata::{Input, MatchKind, PatternSet};
use waf_common::config::{AppConfig, load_config};
use waf_common::content_security_config::ContentSecurityConfig;
use waf_common::{HostConfig, RequestCtx};
use waf_engine::checks::content_security::{
    ContentInspectionState, ContentSecuritySubsystem, InspectionScope, RuntimeContentSecurityConfig,
};
use waf_engine::checks::{Check, DirTraversalCheck, RceCheck, SqlInjectionCheck, XssCheck};
use waf_engine::engine::BodyWindow;
use waf_engine::{ContentVerdict, Lane1BodyBudget, WafEngine, WafEngineConfig};
use waf_storage::Database;

#[path = "support/lane1_corpus.rs"]
#[allow(
    clippy::panic,
    reason = "the shared corpus stops at a malformed fixture literal, as in T1 and T2"
)]
mod lane1_corpus;

use lane1_corpus::{Generator, dfa_corpus, literal_tokens};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type AnyError = Box<dyn std::error::Error>;

const RUNS: usize = 15;
const KIB: usize = 1024;
const BROWSER_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
                          (KHTML, like Gecko) Chrome/120.0 Safari/537.36";

/// The scanned headers other than `user-agent`, which keeps the browser
/// value so the bot check lets every request through to Lane 1.
const FILLED_HEADERS: [&str; 6] = [
    "referer",
    "x-forwarded-for",
    "x-real-ip",
    "x-original-url",
    "x-forwarded-host",
    "forwarded",
];

/// The audit's seven V1 header fields; `user-agent` gets the browser value
/// folded after the payload.
const V1_HEADERS: [&str; 7] = [
    "cookie",
    "user-agent",
    "referer",
    "x-forwarded-for",
    "x-real-ip",
    "x-original-url",
    "x-forwarded-host",
];

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v.get(v.len() / 2).copied().unwrap_or_default()
}

/// The calling thread's CPU time, zero if the clock cannot be read.
fn thread_cpu() -> Duration {
    clock_gettime(ClockId::CLOCK_THREAD_CPUTIME_ID).map_or(Duration::ZERO, Duration::from)
}

/// Wall and thread CPU time from [`Self::start`]. The benches run every
/// phase on the calling thread, so its CPU clock covers the whole phase.
struct Timer {
    wall: Instant,
    cpu: Duration,
}

impl Timer {
    fn start() -> Self {
        Self {
            wall: Instant::now(),
            cpu: thread_cpu(),
        }
    }

    /// `(wall, cpu)` since the start.
    fn stop(&self) -> (Duration, Duration) {
        (self.wall.elapsed(), thread_cpu().saturating_sub(self.cpu))
    }
}

/// One row's [`RUNS`] runs.
#[derive(Default)]
struct Runs {
    wall: Vec<Duration>,
    cpu: Vec<Duration>,
    request_cpu: Vec<Duration>,
    refused: usize,
}

impl Runs {
    /// One run: the timed phase's `(wall, cpu)`, the CPU time of the phases
    /// before it in the same request, and its verdict.
    fn push(&mut self, (wall, cpu): (Duration, Duration), before: Duration, verdict: &str) {
        self.wall.push(wall);
        self.cpu.push(cpu);
        self.request_cpu.push(before + cpu);
        self.refused += usize::from(is_lane1_002(verdict));
    }
}

/// A row for the acceptance block.
struct Row {
    label: String,
    request_cpu: Duration,
    refused: usize,
}

/// B53c's acceptance line: a request under this much CPU time is never
/// refused by the deadline.
const ACCEPTANCE_CPU: Duration = Duration::from_millis(40);

fn load() -> String {
    Command::new("uptime").output().map_or_else(
        |e| format!("uptime unavailable: {e}"),
        |out| String::from_utf8_lossy(&out.stdout).trim().to_string(),
    )
}

/// `unit` repeated to at most `len` bytes, cut on a char boundary.
fn repeat_to(unit: &str, len: usize) -> String {
    let mut s = String::with_capacity(len);
    'fill: loop {
        for c in unit.chars() {
            if s.len() + c.len_utf8() > len {
                break 'fill;
            }
            s.push(c);
        }
    }
    s
}

/// The units: B53a's DFA corpus, 64 KiB each, without the 16 and 32 KiB cuts
/// of the B55 cost units, whose 64 KiB forms are kept.
fn units() -> Vec<(String, String)> {
    let literals = [
        SqlInjectionCheck::lane1_regexes(),
        XssCheck::lane1_regexes(),
        RceCheck::lane1_regexes(),
        DirTraversalCheck::lane1_regexes(),
    ]
    .map(|regexes| literal_tokens(regexes.iter().flat_map(|r| r.patterns.iter().copied())));
    dfa_corpus(&literals)
        .into_iter()
        .filter(|(name, text)| !text.is_empty() && !name.ends_with("-16k") && !name.ends_with("-32k"))
        .collect()
}

/// How many units the uncapped and later-window blocks take: those whose
/// Lane 1 header phase at the envelope took longest.
const SLOWEST: usize = 10;

fn shipped_config() -> Result<AppConfig, AnyError> {
    std::env::set_current_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."))?;
    Ok(load_config("configs/default.toml")?)
}

fn compile(
    source: &ContentSecurityConfig,
    edit: impl FnOnce(&mut ContentSecurityConfig),
) -> Result<RuntimeContentSecurityConfig, AnyError> {
    let mut source = source.clone();
    edit(&mut source);
    Ok(RuntimeContentSecurityConfig::compile(&source)?)
}

fn engine_for(cfg: &AppConfig, cs: RuntimeContentSecurityConfig) -> Result<WafEngine, AnyError> {
    let db = Arc::new(Database::connect_lazy_for_tests()?);
    Ok(WafEngine::new(
        db,
        WafEngineConfig {
            content_security: cs,
            owasp: cfg.owasp.clone(),
            audit_log: cfg.audit_log.clone(),
            ..WafEngineConfig::default()
        },
    ))
}

fn host() -> Arc<HostConfig> {
    Arc::new(HostConfig {
        code: "h1".into(),
        host: "shop.example".into(),
        guard_status: true,
        remote_host: "127.0.0.1".into(),
        remote_port: 8080,
        ..HostConfig::default()
    })
}

/// [`host`] with only the command-injection detector on.
fn rce_only_host() -> Arc<HostConfig> {
    let mut config = (*host()).clone();
    let defense = &mut config.defense_config;
    defense.sqli = false;
    defense.xss = false;
    defense.dir_traversal = false;
    Arc::new(config)
}

/// A request from a distinct client per `seed`, so no rate limit carries over.
fn request(seed: u32, query: &str, headers: &[(String, String)], body: &[u8]) -> RequestCtx {
    let mut map: HashMap<String, String> = headers.iter().cloned().collect();
    map.entry("user-agent".into()).or_insert_with(|| BROWSER_UA.into());
    RequestCtx {
        req_id: "b53-timing".into(),
        client_ip: std::net::IpAddr::from(std::net::Ipv4Addr::from(0x0A00_0000u32 | (seed & 0x00FF_FFFF))),
        client_port: 40000,
        method: if body.is_empty() { "GET" } else { "POST" }.into(),
        host: "shop.example".into(),
        port: 80,
        path: "/search".into(),
        query: query.into(),
        headers: map,
        body_preview: Bytes::copy_from_slice(body),
        content_length: u64::try_from(body.len()).unwrap_or(u64::MAX),
        is_tls: false,
        host_config: host(),
        geo: None,
    }
}

/// A request's header-scope bytes, decoded copies included, read from the
/// refusal detail of a subsystem whose budget is the smallest allowed. `None`
/// when the scope is within that budget.
fn header_scope_bytes(probe: &ContentSecuritySubsystem, ctx: &RequestCtx) -> Option<usize> {
    match probe.evaluate(ctx) {
        ContentVerdict::Lane1Refused { result, .. } if result.rule_id.as_deref() == Some("LANE1-001") => result
            .detail
            .strip_prefix("content_security.lane1.max_header_scan_bytes: ")
            .and_then(|rest| rest.split(' ').next())
            .and_then(|n| n.parse().ok()),
        _ => None,
    }
}

/// `user-agent` keeps the browser value in front, so the bot check lets the
/// request through to Lane 1, and carries the unit after it.
fn user_agent(unit: &str, len: usize) -> (String, String) {
    let fill = repeat_to(unit, len.saturating_sub(BROWSER_UA.len() + 1));
    ("user-agent".to_string(), format!("{BROWSER_UA} {fill}"))
}

fn envelope_headers(unit: &str, len: usize) -> Vec<(String, String)> {
    let mut headers = vec![
        ("cookie".to_string(), format!("c={}", repeat_to(unit, 16 * KIB - 2))),
        user_agent(unit, len),
    ];
    for name in FILLED_HEADERS {
        headers.push((name.to_string(), repeat_to(unit, len)));
    }
    headers
}

/// The unit's request at the default envelope: the longest header fill, at
/// most the gateway's 32 KiB per name, whose header scope is within `budget`.
fn at_envelope(probe: &ContentSecuritySubsystem, unit: &str, budget: usize) -> (String, Vec<(String, String)>, usize) {
    let query = format!("q={}", repeat_to(unit, 16 * KIB - 2));
    let total = |len: usize| header_scope_bytes(probe, &request(0, &query, &envelope_headers(unit, len), b""));
    let (mut lo, mut hi) = (0, 32 * KIB);
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if total(mid).is_none_or(|bytes| bytes <= budget) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    let bytes = total(lo).unwrap_or_default();
    (query, envelope_headers(unit, lo), bytes)
}

fn uncapped(unit: &str) -> (String, Vec<(String, String)>) {
    let query = format!("q={}", repeat_to(unit, 64 * KIB - 2));
    let mut headers = vec![
        ("cookie".to_string(), format!("c={}", repeat_to(unit, 32 * KIB - 2))),
        user_agent(unit, 32 * KIB),
    ];
    for name in FILLED_HEADERS {
        headers.push((name.to_string(), repeat_to(unit, 32 * KIB)));
    }
    (query, headers)
}

fn verdict_name(v: &ContentVerdict) -> String {
    match v {
        ContentVerdict::None => "clean".into(),
        ContentVerdict::LegacyVeto { result } | ContentVerdict::Lane1Refused { result, .. } => {
            result.rule_id.clone().unwrap_or_default()
        }
        ContentVerdict::Semantic(v) => format!("lane 2 score {}", v.request_score),
    }
}

fn is_lane1_002(rule: &str) -> bool {
    rule == "LANE1-002"
}

/// Everything one block prints for one request.
struct Bench<'a> {
    rt: &'a tokio::runtime::Runtime,
    engine: &'a WafEngine,
    lane1: &'a ContentSecuritySubsystem,
    seed: u32,
    /// The block and unit the next rows belong to.
    label: String,
    rows: Vec<Row>,
}

impl Bench<'_> {
    const fn next_seed(&mut self) -> u32 {
        self.seed += 1;
        self.seed
    }

    /// The row's median wall time, and its verdict text with how many of the
    /// [`RUNS`] runs the Lane 1 deadline refused and the median CPU times.
    fn finish(&mut self, column: &str, runs: Runs, last: &str) -> (Duration, String) {
        let cpu = median(runs.cpu);
        let request_cpu = median(runs.request_cpu);
        self.rows.push(Row {
            label: format!("{} | {column}", self.label),
            request_cpu,
            refused: runs.refused,
        });
        (
            median(runs.wall),
            format!(
                "{last}; LANE1-002 {}/{RUNS}; cpu {cpu:?}, request cpu {request_cpu:?}",
                runs.refused
            ),
        )
    }

    /// Lane 1 alone, header phase, on a fresh state.
    fn lane1_header(&mut self, query: &str, headers: &[(String, String)]) -> (Duration, String) {
        let mut runs = Runs::default();
        let mut last = String::new();
        for _ in 0..RUNS {
            let ctx = request(self.next_seed(), query, headers, b"");
            let mut st = ContentInspectionState::new(self.lane1.config().budget);
            let timer = Timer::start();
            let v = self.lane1.evaluate_scoped(&ctx, InspectionScope::Header, &mut st);
            let elapsed = timer.stop();
            last = verdict_name(&v);
            runs.push(elapsed, Duration::ZERO, &last);
        }
        self.finish("Lane 1 header", runs, &last)
    }

    /// The engine, header phase.
    fn engine_header(&mut self, query: &str, headers: &[(String, String)]) -> (Duration, String) {
        let mut runs = Runs::default();
        let mut last = String::new();
        for _ in 0..RUNS {
            let mut ctx = request(self.next_seed(), query, headers, b"");
            let mut st = self.engine.new_content_inspection_state();
            let timer = Timer::start();
            let d = self.rt.block_on(self.engine.inspect_with_state(&mut ctx, &mut st));
            let elapsed = timer.stop();
            last = d
                .result
                .and_then(|r| r.rule_id)
                .unwrap_or_else(|| format!("{:?}", d.action));
            runs.push(elapsed, Duration::ZERO, &last);
        }
        self.finish("engine header", runs, &last)
    }

    /// Lane 1 alone, one body window, after a header phase on the same state
    /// when `after_header`, else on a fresh state.
    fn lane1_window(
        &mut self,
        query: &str,
        headers: &[(String, String)],
        body: &[u8],
        after_header: bool,
    ) -> (Duration, String) {
        let mut runs = Runs::default();
        let mut last = String::new();
        for _ in 0..RUNS {
            // The header phase sees no body, as in the gateway.
            let seed = self.next_seed();
            let mut st = ContentInspectionState::new(self.lane1.config().budget);
            let head_timer = Timer::start();
            if after_header {
                let head = request(seed, query, headers, b"");
                let _ = self.lane1.evaluate_scoped(&head, InspectionScope::Header, &mut st);
            }
            let head_cpu = head_timer.stop().1;
            let ctx = request(seed, query, headers, body);
            let before = st.lane1_scanned_bytes();
            let timer = Timer::start();
            let v = self.lane1.evaluate_scoped(&ctx, InspectionScope::Body, &mut st);
            let elapsed = timer.stop();
            let after = st.lane1_scanned_bytes();
            let name = verdict_name(&v);
            runs.push(elapsed, head_cpu, &name);
            last = format!(
                "{name}, window scanned header {} B, body {} B",
                after.0 - before.0,
                after.1 - before.1
            );
        }
        let column = if after_header {
            "Lane 1 window after the header phase"
        } else {
            "Lane 1 window on a fresh state"
        };
        self.finish(column, runs, &last)
    }

    /// The engine, one body window after its header phase.
    fn engine_window(&mut self, query: &str, headers: &[(String, String)], body: &[u8]) -> (Duration, String) {
        let mut runs = Runs::default();
        let mut last = String::new();
        for _ in 0..RUNS {
            // The header phase sees no body, as in the gateway.
            let mut ctx = request(self.next_seed(), query, headers, b"");
            let mut st = self.engine.new_content_inspection_state();
            let head_timer = Timer::start();
            let _ = self.rt.block_on(self.engine.inspect_with_state(&mut ctx, &mut st));
            let head_cpu = head_timer.stop().1;
            ctx.body_preview = Bytes::copy_from_slice(body);
            ctx.content_length = u64::try_from(body.len()).unwrap_or(u64::MAX);
            ctx.method = "POST".into();
            let timer = Timer::start();
            let d = self.rt.block_on(
                self.engine
                    .inspect_body_window(&mut ctx, &mut st, BodyWindow { offset: 0 }),
            );
            let elapsed = timer.stop();
            last = d
                .result
                .and_then(|r| r.rule_id)
                .unwrap_or_else(|| format!("{:?}", d.action));
            runs.push(elapsed, head_cpu, &last);
        }
        self.finish("engine window", runs, &last)
    }
}

/// The four detectors one by one, each on the whole request.
fn per_detector(ctx: &RequestCtx) -> String {
    let budget = Lane1BodyBudget::DEFAULT;
    let detectors: [(&str, Box<dyn Check>); 4] = [
        ("sqli", Box::new(SqlInjectionCheck::with_body_budget(budget))),
        ("xss", Box::new(XssCheck::with_body_budget(budget))),
        ("rce", Box::new(RceCheck::with_body_budget(budget))),
        ("trav", Box::new(DirTraversalCheck::with_body_budget(budget))),
    ];
    detectors
        .iter()
        .map(|(name, check)| {
            let mut t = Vec::new();
            for _ in 0..RUNS {
                let started = Instant::now();
                let _ = std::hint::black_box(check.check(ctx));
                t.push(started.elapsed());
            }
            format!("{name} {:?}", median(t))
        })
        .collect::<Vec<_>>()
        .join(", ")
}

#[test]
#[ignore = "timing evidence; run in release with --ignored --nocapture"]
fn lane1_cost_envelope_timings() -> TestResult {
    let cfg = shipped_config()?;
    let source = &cfg.content_security;
    let budget = source.lane1.max_header_scan_bytes;
    let shipped = compile(source, |_| {})?;
    let lane1_only = ContentSecuritySubsystem::with_config(compile(source, |s| s.enabled = false)?);
    let lane1_uncapped = ContentSecuritySubsystem::with_config(compile(source, |s| {
        s.enabled = false;
        s.lane1.max_header_scan_bytes = 0;
        s.lane1.deadline_ms = 0;
    })?);
    let probe = ContentSecuritySubsystem::with_config(compile(source, |s| {
        s.enabled = false;
        s.lane1.max_header_scan_bytes = 16 * KIB;
    })?);

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let (engine, engine_uncapped) = {
        let _guard = rt.enter();
        (
            engine_for(&cfg, shipped)?,
            engine_for(
                &cfg,
                compile(source, |s| {
                    s.lane1.max_header_scan_bytes = 0;
                    s.lane1.deadline_ms = 0;
                })?,
            )?,
        )
    };
    let mut bench = Bench {
        rt: &rt,
        engine: &engine,
        lane1: &lane1_only,
        seed: 1,
        label: String::new(),
        rows: Vec::new(),
    };

    println!("load before: {}", load());
    println!(
        "median of {RUNS}; envelope max_header_scan_bytes = {budget}, deadline_ms = {}",
        source.lane1.deadline_ms
    );

    let units = units();
    println!("units: {} of B53a's DFA corpus", units.len());

    println!("\n== header phase at the default envelope ==");
    let mut envelopes = Vec::new();
    for (name, unit) in &units {
        bench.label = format!("header at the envelope: {name}");
        let (query, headers, bytes) = at_envelope(&probe, unit, budget);
        let (lane1, lane1_v) = bench.lane1_header(&query, &headers);
        let (engine_t, engine_v) = bench.engine_header(&query, &headers);
        println!(
            "{name:32} scope {bytes:>7} B | Lane 1 {lane1:>12?} ({lane1_v}) | engine {engine_t:>12?} ({engine_v})"
        );
        println!(
            "{:32} per detector: {}",
            "",
            per_detector(&request(0, &query, &headers, b""))
        );
        envelopes.push((lane1, name.as_str(), unit.as_str(), query, headers));
    }
    envelopes.sort_by_key(|(lane1, ..)| std::cmp::Reverse(*lane1));
    envelopes.truncate(SLOWEST);

    println!("\n== header phase uncapped (max_header_scan_bytes = 0, deadline_ms = 0), the {SLOWEST} slowest units ==");
    for (_, name, unit, _, _) in &envelopes {
        bench.label = format!("header uncapped: {name}");
        let (query, headers) = uncapped(unit);
        bench.lane1 = &lane1_uncapped;
        bench.engine = &engine_uncapped;
        let (lane1, lane1_v) = bench.lane1_header(&query, &headers);
        let (engine_t, engine_v) = bench.engine_header(&query, &headers);
        bench.lane1 = &lane1_only;
        bench.engine = &engine;
        let (shipped_t, shipped_v) = bench.engine_header(&query, &headers);
        println!(
            "{name:32} Lane 1 {lane1:>12?} ({lane1_v}) | engine {engine_t:>12?} ({engine_v}) | engine at the \
             default envelope {shipped_t:>12?} ({shipped_v})"
        );
    }

    println!("\n== one 64 KiB body window after a typical header phase ==");
    for (name, unit) in &units {
        bench.label = format!("64 KiB window: {name}");
        let body = format!("q={}", repeat_to(unit, 64 * KIB - 2));
        let headers = vec![(
            "content-type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        )];
        let (lane1, lane1_v) = bench.lane1_window("page=2", &headers, body.as_bytes(), true);
        let (engine_t, engine_v) = bench.engine_window("page=2", &headers, body.as_bytes());
        println!("{name:32} Lane 1 {lane1:>12?} ({lane1_v}) | engine {engine_t:>12?} ({engine_v})");
    }

    println!("\n== a later 64 KiB body window, header scope at the envelope, the {SLOWEST} slowest units ==");
    let body = repeat_to(
        "{\"id\":12345,\"name\":\"Widget v2\",\"tags\":[\"a\",\"b\"]},",
        64 * KIB,
    );
    for (_, name, _, query, mut headers) in envelopes {
        bench.label = format!("later window: {name}");
        headers.push(("content-type".to_string(), "application/json".to_string()));
        let (after, after_v) = bench.lane1_window(&query, &headers, body.as_bytes(), true);
        let (fresh, fresh_v) = bench.lane1_window(&query, &headers, body.as_bytes(), false);
        let (engine_t, engine_v) = bench.engine_window(&query, &headers, body.as_bytes());
        println!(
            "{name:32} Lane 1 after a clean header phase {after:>12?} ({after_v}) | on a fresh state \
             {fresh:>12?} ({fresh_v}) | engine {engine_t:>12?} ({engine_v})"
        );
    }

    println!("\n== the audit's V1 inputs, header phase ==");
    let fill = |unit: &str, suffix: &str, cap: usize| {
        let mut s = String::new();
        while s.len() + unit.len() + suffix.len() <= cap {
            s.push_str(unit);
        }
        s.push_str(suffix);
        s
    };
    let mut adoption = String::new();
    for i in 0..128 {
        write!(adoption, "<b x={i}><p>")?;
    }
    adoption.push_str(&"</b>".repeat(128));
    let typical: Vec<(String, String)> = [
        (
            "accept",
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        ),
        ("accept-language", "en-US,en;q=0.9"),
        ("referer", "https://shop.example/category/shoes?page=2"),
        ("cookie", "sid=7f3a9c2b1e; theme=dark; cart=3"),
    ]
    .iter()
    .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
    .collect();
    let v1 = |value: &str| -> Vec<(String, String)> {
        V1_HEADERS
            .iter()
            .map(|name| {
                let v = if *name == "user-agent" {
                    format!("{value}, {BROWSER_UA}")
                } else {
                    value.to_string()
                };
                ((*name).to_string(), v)
            })
            .collect()
    };
    let inputs: [(&str, Vec<(String, String)>); 6] = [
        ("typical browser request", typical),
        ("7 x 16 KiB plain text", v1(&fill("hello world ", "", 16 * KIB))),
        ("7 x 16 KiB nested <div>", v1(&fill("<div>", "", 16 * KIB))),
        ("7 x 16 KiB <div>+<tmpl>", v1(&fill("<div>", "<template>", 16 * KIB))),
        ("7 x 7 KiB <div>+<tmpl>", v1(&fill("<div>", "<template>", 7 * KIB))),
        ("7 x adoption, 256 tags", v1(&adoption)),
    ];
    for (name, headers) in &inputs {
        bench.label = format!("V1: {name}");
        let (lane1, lane1_v) = bench.lane1_header("", headers);
        let (engine_t, engine_v) = bench.engine_header("", headers);
        println!("{name:24} Lane 1 {lane1:>12?} ({lane1_v}) | engine {engine_t:>12?} ({engine_v})");
        println!(
            "{:24} per detector: {}",
            "",
            per_detector(&request(0, "", headers, b""))
        );
    }

    println!("\n== D8: one 64 KiB JSON or XML body window after a typical header phase ==");
    let utf16 = |text: &str| -> Vec<u8> {
        let mut out: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        out.truncate(64 * KIB);
        out
    };
    // `open`, then `unit` repeated, then `close`, in 64 KiB.
    let json = |unit: &str, open: &str, close: &str| format!("{open}{}", fill(unit, close, 64 * KIB - open.len()));
    let d8: [(&str, &str, Vec<u8>); 6] = [
        (
            "benign JSON",
            "application/json",
            json(
                "{\"id\":12345,\"name\":\"Widget v2\",\"tags\":[\"a\",\"b\"]},",
                "[",
                "{}]",
            )
            .into_bytes(),
        ),
        (
            "benign XML",
            "application/xml",
            json(
                "<item sku=\"A-1\"><name>Running shoes</name><qty>2</qty></item>",
                "<order>",
                "</order>",
            )
            .into_bytes(),
        ),
        ("[1,1,...]", "application/json", json("1,", "[", "1]").into_bytes()),
        (
            "{\"a\":1,...}",
            "application/json",
            json("\"a\":1,", "{", "\"a\":1}").into_bytes(),
        ),
        (
            "UTF-16 [1,1,...], no BOM",
            "application/json",
            utf16(&json("1,", "[", "1]")),
        ),
        (
            "XML attributes",
            "application/xml",
            json(" a=\"1\"", "<a", "/>").into_bytes(),
        ),
    ];
    for (name, content_type, body) in &d8 {
        bench.label = format!("D8: {name}");
        let headers = vec![("content-type".to_string(), (*content_type).to_string())];
        let (lane1, lane1_v) = bench.lane1_window("page=2", &headers, body, true);
        let (engine_t, engine_v) = bench.engine_window("page=2", &headers, body);
        println!("{name:25} Lane 1 {lane1:>12?} ({lane1_v}) | engine {engine_t:>12?} ({engine_v})");
    }

    acceptance(&bench.rows);
    println!("\nload after: {}", load());
    Ok(())
}

/// B53c's acceptance: no `LANE1-002` in the [`RUNS`] runs of any row whose
/// median request CPU time is under [`ACCEPTANCE_CPU`]. Printed, not
/// asserted, like every figure here.
fn acceptance(rows: &[Row]) {
    println!("\n== B53c acceptance: no LANE1-002 where the request CPU time is under {ACCEPTANCE_CPU:?} ==");
    let (under, over): (Vec<&Row>, Vec<&Row>) = rows.iter().partition(|row| row.request_cpu < ACCEPTANCE_CPU);
    let failed: Vec<&&Row> = under.iter().filter(|row| row.refused > 0).collect();
    for row in &failed {
        println!(
            "REFUSED under {ACCEPTANCE_CPU:?}: {} (request cpu {:?}, LANE1-002 {}/{RUNS})",
            row.label, row.request_cpu, row.refused
        );
    }
    for row in &over {
        println!(
            "over {ACCEPTANCE_CPU:?}, not gated: {} (request cpu {:?}, LANE1-002 {}/{RUNS})",
            row.label, row.request_cpu, row.refused
        );
    }
    let refused_runs: usize = rows.iter().map(|row| row.refused).sum();
    println!(
        "rows {}, under {ACCEPTANCE_CPU:?} {}, of them with a refusal {}; refused runs in all rows {refused_runs}; {}",
        rows.len(),
        under.len(),
        failed.len(),
        if failed.is_empty() { "PASS" } else { "FAIL" }
    );
}

/// One whole request through the engine on the calling thread: the header
/// phase, then, with a `body`, one body window. Each phase's wall time, its
/// thread CPU time, the Lane 1 time charged to the request for it, and the
/// decision.
fn cold_row(rt: &tokio::runtime::Runtime, engine: &WafEngine, seed: u32, body: Option<&[u8]>) -> String {
    let headers = body.map_or_else(Vec::new, |_| {
        vec![("content-type".to_string(), "application/json".to_string())]
    });
    let mut ctx = request(seed, "q=running+shoes&page=2", &headers, b"");
    let mut st = engine.new_content_inspection_state();
    let timer = Timer::start();
    let header = rt.block_on(engine.inspect_with_state(&mut ctx, &mut st));
    let (wall, cpu) = timer.stop();
    let mut row = format!(
        "header phase {wall:>12?}, cpu {cpu:>12?}, Lane 1 {:>12?} ({})",
        st.lane1_spent(),
        header
            .result
            .and_then(|r| r.rule_id)
            .unwrap_or_else(|| format!("{:?}", header.action))
    );
    if let Some(body) = body {
        ctx.body_preview = Bytes::copy_from_slice(body);
        ctx.content_length = u64::try_from(body.len()).unwrap_or(u64::MAX);
        ctx.method = "POST".into();
        let charged = st.lane1_spent();
        let timer = Timer::start();
        let window = rt.block_on(engine.inspect_body_window(&mut ctx, &mut st, BodyWindow { offset: 0 }));
        let (wall, cpu) = timer.stop();
        let _ = write!(
            row,
            " | 64 KiB window {wall:>12?}, cpu {cpu:>12?}, Lane 1 {:>12?} ({})",
            st.lane1_spent().saturating_sub(charged),
            window
                .result
                .and_then(|r| r.rule_id)
                .unwrap_or_else(|| format!("{:?}", window.action))
        );
    }
    row
}

/// T6 cold-thread rows (B53 R.4a): a typical request, then a 64 KiB benign
/// JSON window after a typical header phase, each on a newly spawned thread
/// whose regex caches nothing has built yet, then the same request again on
/// that thread. The engine is built, and every Lane 1 pattern compiled, on
/// the test thread, which runs no request (INIT-1, INIT-2). The rows size
/// the first-search cost; they are reported, not gated: the scanned-bytes
/// floor (INIT-3) keeps a small first request from being refused for it.
/// Each phase prints its wall and thread CPU time; Lane 1 is charged on the
/// shipped clocks.
///
/// Run it alone, so that it is the first search of a fresh test binary;
/// after another test's searches the regex pools hand out caches already
/// built:
///
/// ```text
/// CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUST_LOG=off \
///   cargo test --release --locked -p waf-engine --test lane1_cost_timing -- \
///   --ignored --nocapture --exact first_requests_on_cold_threads
/// ```
#[test]
#[ignore = "timing evidence; run alone in release with --ignored --nocapture --exact"]
fn first_requests_on_cold_threads() -> TestResult {
    println!("load before: {}", load());
    let cfg = shipped_config()?;
    let build_rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let started = Instant::now();
    let engine = {
        let _guard = build_rt.enter();
        engine_for(&cfg, compile(&cfg.content_security, |_| {})?)?
    };
    println!("engine build, every Lane 1 pattern compiled: {:?}", started.elapsed());
    let mut json = String::from("[");
    while json.len() + 60 < 64 * KIB {
        json.push_str("{\"id\":12345,\"name\":\"Widget v2\",\"tags\":[\"a\",\"b\"]},");
    }
    json.push_str("{}]");
    let rows: [(&str, Option<&[u8]>); 2] = [
        ("typical request", None),
        ("typical request + 64 KiB JSON window", Some(json.as_bytes())),
    ];
    for (seed, (name, body)) in (1u32..).zip(rows) {
        std::thread::scope(|scope| {
            scope
                .spawn(|| -> Result<(), String> {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(|e| e.to_string())?;
                    println!("{name:38} new thread, cold: {}", cold_row(&rt, &engine, seed, body));
                    println!(
                        "{name:38} same thread, again: {}",
                        cold_row(&rt, &engine, seed + 100, body)
                    );
                    Ok(())
                })
                .join()
                .map_err(|_| "the request thread panicked".to_string())?
        })?;
    }
    println!("load after: {}", load());
    Ok(())
}

/// The RCE set's forward lazy DFA as the meta engine builds it for a set, in
/// T1's configuration: `MatchKind::All`, the production cache capacity, and
/// the give-up rule of three clears below 10 bytes per state.
fn rce_set_dfa() -> Result<DFA, AnyError> {
    let set = RceCheck::lane1_regexes()
        .into_iter()
        .find(|r| r.set)
        .ok_or("the RCE detector has no set")?;
    println!(
        "RCE set: {} patterns, cache capacity {} MiB",
        set.patterns.len(),
        set.dfa_size_limit >> 20
    );
    let nfa = thompson::Compiler::new()
        .syntax(syntax::Config::new())
        .configure(
            thompson::Config::new()
                .utf8(true)
                .shrink(false)
                .which_captures(WhichCaptures::None)
                .nfa_size_limit(Some(10 << 20)),
        )
        .build_many(set.patterns)?;
    let config = hybrid::dfa::Config::new()
        .match_kind(MatchKind::All)
        .starts_for_each_pattern(true)
        .byte_classes(true)
        .unicode_word_boundary(false)
        .cache_capacity(set.dfa_size_limit)
        .skip_cache_capacity_check(false)
        .minimum_cache_clear_count(Some(3))
        .minimum_bytes_per_state(Some(10));
    Ok(hybrid::dfa::Builder::new().configure(config).build_from_nfa(nfa)?)
}

/// One overlapping search of `text`, as `RegexSet::matches` runs it on the
/// lazy DFA; `false` when the DFA gave up.
fn mirror_search(dfa: &DFA, cache: &mut hybrid::dfa::Cache, text: &str) -> bool {
    let mut patset = PatternSet::new(dfa.pattern_len());
    dfa.try_which_overlapping_matches(cache, &Input::new(text), &mut patset)
        .is_ok()
}

/// Each of `dense` searched [`RUNS`] times on the production detector, in
/// rotated order so no unit always follows the same one; median and max.
fn time_dense(rce: &RceCheck, dense: &[(&str, &str)], label: &str) {
    let mut times: Vec<Vec<Duration>> = vec![Vec::new(); dense.len()];
    for run in 0..RUNS {
        // Rotated, so no unit always follows the same one.
        let mut order: Vec<_> = dense.iter().zip(times.iter_mut()).collect();
        order.rotate_left(run % dense.len().max(1));
        for ((_, text), t) in order {
            let started = Instant::now();
            let _ = std::hint::black_box(rce.matched_rules(text));
            t.push(started.elapsed());
        }
    }
    let line: Vec<String> = dense
        .iter()
        .zip(times)
        .map(|((name, _), t)| {
            let max = t.iter().max().copied().unwrap_or_default();
            format!("{name} median {:?} max {max:?}", median(t))
        })
        .collect();
    println!("{label}: {}", line.join(" | "));
}

/// How many warming passes run, at most: enough to pass three clears on the
/// mirror.
const WARM_PASSES: usize = 16;

/// Generated 64 KiB inputs per warming pass.
const WARM_GENERATED: usize = 8;

/// One warming pass: every corpus unit, then [`WARM_GENERATED`] 64 KiB inputs
/// from the exactness generator, shaped by the RCE patterns, on a seed of
/// their own, so that no pass repeats another's generated text.
fn warming_pass(units: &[(String, String)], pass: usize) -> Vec<String> {
    let mut out: Vec<String> = units.iter().map(|(_, text)| text.clone()).collect();
    out.extend(generated(pass));
    out
}

/// [`WARM_GENERATED`] 64 KiB inputs from the exactness generator, shaped by
/// the RCE patterns, on a seed of `pass`'s own: text no earlier pass searched,
/// built from the RCE literals and shapes, so it builds new states densely.
fn generated(pass: usize) -> Vec<String> {
    let rce = RceCheck::lane1_regexes();
    let patterns = || rce.iter().flat_map(|r| r.patterns.iter().copied());
    let mut generator = Generator::new(0x0B53_B000 + pass as u64, literal_tokens(patterns())).shaped_by(patterns());
    (0..WARM_GENERATED)
        .map(|_| {
            let mut text = String::new();
            while text.len() < 64 * KIB {
                text.push_str(&generator.next_input());
                text.push(' ');
            }
            text
        })
        .collect()
}

/// Passes of fresh generated input searched after the warming, with no corpus
/// text between them: the traffic that fills the cache fastest.
const FRESH_PASSES: usize = 4;

/// How many of the units that build the most RCE-set states are timed.
const DENSE: usize = 4;

/// The RCE set with no lazy DFA: a cache capacity too small to build one, so
/// the meta engine runs every search on the `PikeVM`, the engine a search
/// that gives up falls back to. Each of `dense` searched [`RUNS`] times.
fn time_pikevm(dense: &[(&str, &str)]) -> Result<(), String> {
    let set = RceCheck::lane1_regexes()
        .into_iter()
        .find(|r| r.set)
        .ok_or("the RCE detector has no set")?;
    let pikevm = regex::RegexSetBuilder::new(set.patterns)
        .dfa_size_limit(0)
        .build()
        .map_err(|e| e.to_string())?;
    let line: Vec<String> = dense
        .iter()
        .map(|(name, text)| {
            let mut t = Vec::new();
            for _ in 0..RUNS {
                let started = Instant::now();
                let _ = std::hint::black_box(pikevm.matches(text));
                t.push(started.elapsed());
            }
            let max = t.iter().max().copied().unwrap_or_default();
            format!("{name} median {:?} max {max:?}", median(t))
        })
        .collect();
    println!("RCE set on the PikeVM, each unit 64 KiB: {}", line.join(" | "));
    Ok(())
}

/// B53a review P3-2: the RCE set on a cache that has been cleared more than
/// three times over its life, as a long-lived worker thread's cache is.
#[test]
#[ignore = "timing evidence; run in release with --ignored --nocapture"]
fn rce_set_on_a_long_lived_cache() -> TestResult {
    let cfg = shipped_config()?;
    let source = &cfg.content_security;
    let budget = source.lane1.max_header_scan_bytes;
    let lane1_only = ContentSecuritySubsystem::with_config(compile(source, |s| s.enabled = false)?);
    let probe = ContentSecuritySubsystem::with_config(compile(source, |s| {
        s.enabled = false;
        s.lane1.max_header_scan_bytes = 16 * KIB;
    })?);
    let units = units();
    println!("load before: {}", load());
    println!(
        "units: {} of B53a's DFA corpus; deadline_ms = {}",
        units.len(),
        source.lane1.deadline_ms
    );

    // The mirror: the units that build the most states from an empty cache.
    let dfa = rce_set_dfa()?;
    let mut cache = dfa.create_cache();
    let mut built: Vec<(usize, usize, &str, &str)> = units
        .iter()
        .map(|(name, text)| {
            cache.reset(&dfa);
            let _ = mirror_search(&dfa, &mut cache, text);
            (cache.clear_count(), cache.memory_usage(), name.as_str(), text.as_str())
        })
        .collect();
    built.sort_by_key(|(clears, memory, ..)| std::cmp::Reverse((*clears, *memory)));
    built.truncate(DENSE);
    println!("\n== the {DENSE} units that build the most RCE-set states from an empty cache ==");
    for (clears, memory, name, _) in &built {
        println!(
            "{name:32} {:>6} KiB of cache, {clears} clears in one search",
            memory >> 10
        );
    }
    let dense: Vec<(&str, &str)> = built.iter().map(|(_, _, name, text)| (*name, *text)).collect();

    // The mirror, warmed pass by pass until its fourth clear, then the dense
    // units in turn, three rounds.
    cache.reset(&dfa);
    let mut passes = 0;
    let mut warm_gave_up = 0;
    while passes < WARM_PASSES && cache.clear_count() < 4 {
        for text in warming_pass(&units, passes) {
            warm_gave_up += usize::from(!mirror_search(&dfa, &mut cache, &text));
        }
        passes += 1;
    }
    println!(
        "\n== mirror: {passes} warming passes (the corpus and {WARM_GENERATED} generated 64 KiB inputs each), \
         {} clears, {warm_gave_up} searches gave up while warming ==",
        cache.clear_count()
    );
    let mut gave_up = 0;
    for round in 0..3 {
        let line: Vec<String> = dense
            .iter()
            .map(|(name, text)| {
                let ok = mirror_search(&dfa, &mut cache, text);
                gave_up += usize::from(!ok);
                format!("{name} {}", if ok { "dfa" } else { "GAVE UP" })
            })
            .collect();
        println!(
            "round {round}: {} (clears now {})",
            line.join(", "),
            cache.clear_count()
        );
    }
    println!("mirror: {gave_up} of {} dense searches gave up", 3 * dense.len());

    // Then only fresh generated input, which no earlier search has seen.
    let fresh: Vec<String> = (passes..passes + FRESH_PASSES).flat_map(generated).collect();
    let before = cache.clear_count();
    let fresh_gave_up = fresh
        .iter()
        .filter(|text| !mirror_search(&dfa, &mut cache, text))
        .count();
    println!(
        "mirror, fresh generated input only: {fresh_gave_up} of {} searches gave up; clears {before} -> {}",
        fresh.len(),
        cache.clear_count()
    );

    // Production, on one new thread, so its cache is its own: the dense units
    // timed, the same warming, the dense units again, then whole requests.
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let rce = RceCheck::new();
                println!("\n== production RCE detector (matched_rules), one thread, each unit 64 KiB ==");
                time_dense(&rce, &dense, "fresh cache");
                for pass in 0..passes {
                    for text in warming_pass(&units, pass) {
                        let _ = std::hint::black_box(rce.matched_rules(&text));
                    }
                }
                time_dense(&rce, &dense, &format!("after {passes} warming passes"));
                time_pikevm(&dense)?;
                let mut t: Vec<Duration> = fresh
                    .iter()
                    .map(|text| {
                        let started = Instant::now();
                        let _ = std::hint::black_box(rce.matched_rules(text));
                        started.elapsed()
                    })
                    .collect();
                t.sort_unstable();
                let max = t.last().copied().unwrap_or_default();
                println!(
                    "fresh generated input only, {} searches of 64 KiB after the warming: median {:?}, max {max:?}",
                    t.len(),
                    median(t)
                );

                println!(
                    "\n== whole requests through Lane 1 at the shipped deadline, same thread, the \
                     command-injection detector alone =="
                );
                for (seed, (name, text)) in (1u32..).zip(&dense) {
                    let (query, headers, bytes) = at_envelope(&probe, text, budget);
                    let body = format!("q={}", repeat_to(text, 64 * KIB - 2));
                    let mut st = ContentInspectionState::new(lane1_only.config().budget);
                    let mut head = request(seed, &query, &headers, b"");
                    head.host_config = rce_only_host();
                    let timer = Timer::start();
                    let header_v = lane1_only.evaluate_scoped(&head, InspectionScope::Header, &mut st);
                    let (header_t, header_cpu) = timer.stop();
                    let mut ctx = request(seed, &query, &headers, body.as_bytes());
                    ctx.host_config = rce_only_host();
                    let timer = Timer::start();
                    let body_v = lane1_only.evaluate_scoped(&ctx, InspectionScope::Body, &mut st);
                    let (body_t, body_cpu) = timer.stop();
                    println!(
                        "{name:32} header scope {bytes} B: {header_t:?}, cpu {header_cpu:?} ({}) | 64 KiB body \
                         window: {body_t:?}, cpu {body_cpu:?} ({}) | Lane 1 time charged {:?}, deadline refused {}",
                        verdict_name(&header_v),
                        verdict_name(&body_v),
                        st.lane1_spent(),
                        st.lane1_deadline_expired()
                    );
                }
                Ok::<(), String>(())
            })
            .join()
            .map_err(|_| "the production thread panicked".to_string())?
    })?;

    println!("\nload after: {}", load());
    Ok(())
}
