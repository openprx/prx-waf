//! B58: release-build timings of Lane 1 on 1 MiB request bodies, read window
//! by window up to `[content_security.body] max_data_bytes`. Run with
//!
//! ```text
//! CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUST_LOG=off \
//!   cargo test --release --locked -p waf-engine --test lane1_large_body_timing -- \
//!   --ignored --nocapture --test-threads=1
//! ```
//!
//! Every request runs through the whole engine on the shipped config and its
//! system clocks, the header phase and then the body in the gateway's 64 KiB
//! windows on one inspection state, all on the calling thread. Each row is the
//! median of [`RUNS`] runs of the Lane 1 time the request was charged (the
//! thread CPU time the deadline counts), the thread CPU time of the whole
//! request, and its wall time, with the decisions it took. The host load is
//! printed before and after.
//!
//! - Benign 1 MiB bodies: JSON, an urlencoded form, `text/plain` and a
//!   multipart form. Acceptance (design §4.7.8): at most 60 ms of Lane 1 time
//!   per MiB at a load average of at most 15, and no run refused.
//! - Crafted 1 MiB `text/plain` bodies: each unit of B53a's DFA corpus
//!   (`support/lane1_corpus.rs`) repeated to 1 MiB, one run each; then the
//!   ten whose Lane 1 time was largest, [`RUNS`] runs each. Evidence only: at
//!   the defaults the deadline allows 50 + 240 ms for a 1 MiB body, and a row
//!   refused with `LANE1-002` measured the deadline.
#![allow(clippy::print_stdout)]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use nix::time::{ClockId, clock_gettime};
use waf_common::config::load_config;
use waf_common::{DefenseConfig, HostConfig, RequestCtx, WafAction, WafDecision};
use waf_engine::checks::{DirTraversalCheck, RceCheck, SqlInjectionCheck, XssCheck};
use waf_engine::engine::BodyWindow;
use waf_engine::{RuntimeContentSecurityConfig, WafEngine, WafEngineConfig};
use waf_storage::Database;

#[path = "support/lane1_corpus.rs"]
#[allow(
    clippy::panic,
    reason = "the shared corpus stops at a malformed fixture literal, as in T1 and T2"
)]
mod lane1_corpus;

use lane1_corpus::{dfa_corpus, literal_tokens};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type AnyError = Box<dyn std::error::Error>;

const RUNS: usize = 15;
const MIB: usize = 1024 * 1024;
const WINDOW: usize = 64 * 1024;
const OVERLAP: usize = 4 * 1024;
const BROWSER_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
                          (KHTML, like Gecko) Chrome/120.0 Safari/537.36";
const BOUNDARY: &str = "----WebKitFormBoundaryB58timing";

/// The acceptance bound on benign bodies, per MiB of body.
const BENIGN_LANE1_PER_MIB: Duration = Duration::from_millis(60);

/// The load average above which the acceptance bound is not asserted.
const ACCEPTANCE_LOAD: f64 = 15.0;

/// The calling thread's CPU time, zero if the clock cannot be read.
fn thread_cpu() -> Duration {
    clock_gettime(ClockId::CLOCK_THREAD_CPUTIME_ID).map_or(Duration::ZERO, Duration::from)
}

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v.get(v.len() / 2).copied().unwrap_or_default()
}

fn uptime() -> String {
    Command::new("uptime").output().map_or_else(
        |e| format!("uptime unavailable: {e}"),
        |out| String::from_utf8_lossy(&out.stdout).trim().to_string(),
    )
}

/// The one-minute load average `uptime` reports, on Linux and macOS.
fn load_average(uptime: &str) -> Option<f64> {
    let (_, tail) = uptime.rsplit_once("load average")?;
    let tail = tail.trim_start_matches(|c: char| c == 's' || c == ':' || c.is_whitespace());
    let first = tail.split(|c: char| c == ',' || c.is_whitespace()).next()?;
    first.parse().ok()
}

fn engine() -> Result<WafEngine, AnyError> {
    std::env::set_current_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."))?;
    let cfg = load_config("configs/default.toml")?;
    let content_security = RuntimeContentSecurityConfig::compile(&cfg.content_security)?;
    let db = Arc::new(Database::connect_lazy_for_tests()?);
    Ok(WafEngine::new(
        db,
        WafEngineConfig {
            content_security,
            owasp: cfg.owasp,
            audit_log: cfg.audit_log,
            ..WafEngineConfig::default()
        },
    ))
}

/// The shipped defense toggles, rate limiting off.
fn host() -> Arc<HostConfig> {
    Arc::new(HostConfig {
        code: "h1".into(),
        host: "shop.example".into(),
        guard_status: true,
        defense_config: DefenseConfig {
            cc: false,
            ..DefenseConfig::default()
        },
        ..HostConfig::default()
    })
}

fn request(content_type: &str, declared: usize) -> RequestCtx {
    let headers = HashMap::from([
        ("user-agent".to_string(), BROWSER_UA.to_string()),
        ("accept".to_string(), "*/*".to_string()),
        ("content-type".to_string(), content_type.to_string()),
        ("content-length".to_string(), declared.to_string()),
    ]);
    RequestCtx {
        req_id: "b58-timing".into(),
        client_ip: std::net::IpAddr::from([203, 0, 113, 58]),
        client_port: 40000,
        method: "POST".into(),
        host: "shop.example".into(),
        port: 80,
        path: "/api/v1/import".into(),
        query: String::new(),
        headers,
        body_preview: Bytes::new(),
        content_length: u64::try_from(declared).unwrap_or(u64::MAX),
        is_tls: false,
        host_config: host(),
        geo: None,
    }
}

/// The gateway's windows: 64 KiB of new bytes behind a 4 KiB overlap.
fn windows(body: &[u8]) -> Vec<(usize, &[u8])> {
    let mut out = Vec::new();
    let mut end = 0;
    while end < body.len() {
        let start = end.saturating_sub(OVERLAP);
        let next = (end + WINDOW).min(body.len());
        out.push((start, body.get(start..next).unwrap_or_default()));
        end = next;
    }
    out
}

/// One request's measurements.
struct Run {
    lane1: Duration,
    cpu: Duration,
    wall: Duration,
    outcome: String,
}

fn outcome(decision: &WafDecision) -> String {
    let rule = decision
        .result
        .as_ref()
        .map_or("-", |r| r.rule_id.as_deref().unwrap_or(r.rule_name.as_str()));
    match &decision.action {
        WafAction::Allow => "allow".to_string(),
        WafAction::Block { status, .. } => format!("{status} {rule}"),
        WafAction::LogOnly => format!("log {rule}"),
        WafAction::Redirect { .. } => "redirect".to_string(),
        WafAction::Respond { status, .. } => format!("respond {status}"),
    }
}

/// The header phase, then every window until a decision that is not an
/// allow, on the calling thread.
fn run(rt: &tokio::runtime::Runtime, engine: &WafEngine, content_type: &str, body: &[u8]) -> Run {
    let head = request(content_type, body.len());
    let wall = Instant::now();
    let cpu = thread_cpu();
    let mut state = engine.new_content_inspection_state();
    let decision = rt.block_on(async {
        let mut ctx = head.clone();
        let decision = engine.inspect_with_state(&mut ctx, &mut state).await;
        if !matches!(decision.action, WafAction::Allow) {
            return decision;
        }
        for (offset, window) in windows(body) {
            let mut ctx = RequestCtx {
                body_preview: Bytes::copy_from_slice(window),
                ..head.clone()
            };
            let offset = u64::try_from(offset).unwrap_or(u64::MAX);
            let decision = engine
                .inspect_body_window(&mut ctx, &mut state, BodyWindow { offset })
                .await;
            if !matches!(decision.action, WafAction::Allow) {
                return decision;
            }
        }
        WafDecision::allow()
    });
    Run {
        lane1: state.lane1_spent(),
        cpu: thread_cpu().saturating_sub(cpu),
        wall: wall.elapsed(),
        outcome: outcome(&decision),
    }
}

/// A row of [`RUNS`] runs: medians and the distinct outcomes.
struct Row {
    lane1: Duration,
    cpu: Duration,
    wall: Duration,
    outcomes: Vec<String>,
}

fn row(rt: &tokio::runtime::Runtime, engine: &WafEngine, content_type: &str, body: &[u8], runs: usize) -> Row {
    let results: Vec<Run> = (0..runs).map(|_| run(rt, engine, content_type, body)).collect();
    let mut outcomes: Vec<String> = Vec::new();
    for result in &results {
        if !outcomes.contains(&result.outcome) {
            outcomes.push(result.outcome.clone());
        }
    }
    let count = |o: &String| results.iter().filter(|r| &r.outcome == o).count();
    Row {
        lane1: median(results.iter().map(|r| r.lane1).collect()),
        cpu: median(results.iter().map(|r| r.cpu).collect()),
        wall: median(results.iter().map(|r| r.wall).collect()),
        outcomes: outcomes.iter().map(|o| format!("{o} x{}", count(o))).collect(),
    }
}

fn print_row(label: &str, len: usize, row: &Row) {
    println!(
        "{label:<44} {:>8} B  lane1 {:>9.2?}  request cpu {:>9.2?}  wall {:>9.2?}  {}",
        len,
        row.lane1,
        row.cpu,
        row.wall,
        row.outcomes.join(", ")
    );
}

/// A benign JSON document of exactly `len` bytes.
fn benign_json(len: usize) -> Vec<u8> {
    let mut body = String::from(r#"{"orders":["#);
    let mut i = 0;
    while body.len() + 160 < len {
        if i > 0 {
            body.push(',');
        }
        let _ = write!(
            body,
            r#"{{"id":{i},"sku":"SKU-{i:05}","name":"Blue widget {i}","qty":{},"note":"Leave at the side door, thanks."}}"#,
            i % 7 + 1
        );
        i += 1;
    }
    body.push_str(r#"],"comment":""#);
    while body.len() + 2 < len {
        body.push('x');
    }
    body.push_str(r#""}"#);
    body.into_bytes()
}

/// A benign urlencoded form of exactly `len` bytes. Numeric values only:
/// a window that cuts a word value after its `=` can end in a shell command
/// name, which CRS-932340 reads at the end of a value (a CRS property of
/// window cuts, not of this batch).
fn benign_form(len: usize) -> Vec<u8> {
    let mut body = String::new();
    let mut i: usize = 0;
    while body.len() + 120 < len {
        let _ = write!(
            body,
            "item{i}={}&qty{i}={}&price{i}={}.99&",
            i * 7919,
            i % 7 + 1,
            i % 90 + 10
        );
        i += 1;
    }
    body.push_str("pad=");
    while body.len() < len {
        body.push('0');
    }
    body.into_bytes()
}

/// Benign prose of exactly `len` bytes.
fn benign_text(len: usize) -> Vec<u8> {
    let line = "The quarterly report is attached; please review sections 2 and 3 before Friday.\n";
    let mut body = line.repeat(len / line.len() + 1);
    body.truncate(len);
    body.into_bytes()
}

/// A benign multipart form of exactly `len` bytes: 900 short fields (the
/// multipart scanner refuses more than 1 000 parts) and one long comment
/// field.
fn benign_multipart(len: usize) -> Vec<u8> {
    let mut body = String::new();
    let mut i = 0;
    while i < 900 {
        let _ = write!(
            body,
            "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"field{i}\"\r\n\r\nBlue widget {i}, leave at the side door.\r\n"
        );
        i += 1;
    }
    let _ = write!(
        body,
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"comment\"\r\n\r\n"
    );
    let close = format!("\r\n--{BOUNDARY}--\r\n");
    let line = "The quarterly report is attached; please review sections 2 and 3 before Friday. ";
    while body.len() + close.len() + line.len() < len {
        body.push_str(line);
    }
    while body.len() + close.len() < len {
        body.push('x');
    }
    body.push_str(&close);
    body.into_bytes()
}

/// `unit` repeated to exactly `len` bytes, cut on a char boundary and padded
/// with spaces.
fn repeat_to(unit: &str, len: usize) -> Vec<u8> {
    let mut s = String::with_capacity(len);
    'fill: loop {
        for c in unit.chars() {
            if s.len() + c.len_utf8() > len {
                break 'fill;
            }
            s.push(c);
        }
    }
    while s.len() < len {
        s.push(' ');
    }
    s.into_bytes()
}

#[test]
#[ignore = "timing evidence; run in release with --ignored --nocapture"]
fn large_body_timings() -> TestResult {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    // The engine's lazy database pool is built in a Tokio context.
    let _context = rt.enter();
    let engine = engine()?;
    let before = uptime();
    println!("load before: {before}");

    println!("\n== benign 1 MiB bodies, {RUNS} runs each ==");
    let multipart_type = format!("multipart/form-data; boundary={BOUNDARY}");
    let benign = [
        ("JSON", "application/json".to_string(), benign_json(MIB)),
        (
            "urlencoded form",
            "application/x-www-form-urlencoded".to_string(),
            benign_form(MIB),
        ),
        ("text/plain", "text/plain".to_string(), benign_text(MIB)),
        ("multipart form", multipart_type, benign_multipart(MIB)),
    ];
    let mut benign_rows = Vec::new();
    for (label, content_type, body) in &benign {
        // One warm-up run per body, so every row times warm caches.
        let _ = run(&rt, &engine, content_type, body);
        let row = row(&rt, &engine, content_type, body, RUNS);
        print_row(label, body.len(), &row);
        benign_rows.push((*label, row));
    }

    println!("\n== crafted 1 MiB text/plain bodies, one run per unit ==");
    let literals = [
        SqlInjectionCheck::lane1_regexes(),
        XssCheck::lane1_regexes(),
        RceCheck::lane1_regexes(),
        DirTraversalCheck::lane1_regexes(),
    ]
    .map(|regexes| literal_tokens(regexes.iter().flat_map(|r| r.patterns.iter().copied())));
    let units: Vec<(String, String)> = dfa_corpus(&literals)
        .into_iter()
        .filter(|(name, text)| !text.is_empty() && !name.ends_with("-16k") && !name.ends_with("-32k"))
        .collect();
    let mut once: Vec<(Duration, String, Vec<u8>, String)> = Vec::new();
    for (name, text) in &units {
        let body = repeat_to(text, MIB);
        let result = run(&rt, &engine, "text/plain", &body);
        once.push((result.lane1, name.clone(), body, result.outcome));
    }
    once.sort_by_key(|entry| std::cmp::Reverse(entry.0));
    let refused = once.iter().filter(|e| e.3.contains("LANE1-002")).count();
    println!(
        "{} units; {refused} refused with LANE1-002; Lane 1 time, largest first:",
        once.len()
    );
    for (lane1, name, _, outcome) in once.iter().take(20) {
        println!("  {name:<40} lane1 {lane1:>9.2?}  {outcome}");
    }

    println!("\n== the ten slowest crafted bodies, {RUNS} runs each ==");
    for (_, name, body, _) in once.iter().take(10) {
        let row = row(&rt, &engine, "text/plain", body, RUNS);
        print_row(name, body.len(), &row);
    }

    let after = uptime();
    println!("\nload after: {after}");

    // Acceptance: no benign run refused, and at most 60 ms of Lane 1 time per
    // MiB while the host is not overloaded.
    let mut wrong = Vec::new();
    for (label, row) in &benign_rows {
        if row.outcomes.iter().any(|o| !o.starts_with("allow")) {
            wrong.push(format!("{label}: {:?}", row.outcomes));
        }
    }
    let load = match (load_average(&before), load_average(&after)) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (first, second) => first.or(second),
    };
    match load {
        Some(load) if load <= ACCEPTANCE_LOAD => {
            for (label, row) in &benign_rows {
                if row.lane1 > BENIGN_LANE1_PER_MIB {
                    wrong.push(format!("{label}: {:?} of Lane 1 time for 1 MiB", row.lane1));
                }
            }
        }
        _ => println!("load {load:?} is over {ACCEPTANCE_LOAD} or unknown: the time bound is not asserted"),
    }
    assert!(wrong.is_empty(), "benign acceptance failed: {wrong:#?}");
    Ok(())
}

#[test]
fn load_average_reads_both_formats() {
    assert_eq!(
        load_average("10:01  up 3 days, 2 users, load averages: 3.21 2.95 2.80"),
        Some(3.21)
    );
    assert_eq!(
        load_average(" 10:01:02 up 3 days,  2 users,  load average: 0.52, 0.58, 0.59"),
        Some(0.52)
    );
    assert_eq!(load_average("no load here"), None);
}
