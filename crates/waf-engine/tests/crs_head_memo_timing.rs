//! CRS time per body window with and without the head memo (T6 of the B54
//! design). A measurement, not a gate: ignored by default, and meaningful only
//! in a release build.
//!
//! ```text
//! CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
//!   cargo test --release -p waf-engine --test crs_head_memo_timing -- --ignored --nocapture
//! ```
//!
//! A request with a head of about 300 KiB of Unicode prose (the design's
//! `envU` surface) is inspected as the gateway inspects it: the header phase,
//! then 160 body windows of 64 KiB on one state, once with a `text/plain`
//! body and once with a JSON body. The CRS time comes from the engine's own
//! `lane="crs"` duration histogram.
//!
//! - **after**: one engine, so every window reuses the head memo;
//! - **before**: two identically configured engines taking the evaluations in
//!   turn, so every evaluation finds the memo keyed to the other engine's rule
//!   list and evaluates every rule in full, as each window did before the memo.
//!
//! A browser-sized head with the same JSON windows gives the cost of the body
//! part alone. The load average and the core count are printed with the
//! figures, which are inflated on a loaded host while their ratios hold.
#![allow(clippy::print_stdout)]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use waf_common::config::load_config;
use waf_common::metrics::{self, MetricsConfig};
use waf_common::{HostConfig, RequestCtx};
use waf_engine::checks::content_security::Lane2Clock;
use waf_engine::engine::BodyWindow;
use waf_engine::{RuntimeContentSecurityConfig, WafEngine, WafEngineConfig};
use waf_storage::Database;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const KIB: usize = 1024;
const WINDOW: usize = 64 * KIB;
const WINDOWS: usize = 160;

const WORDS: [&str; 20] = [
    "Grüße",
    "aus",
    "München",
    "café",
    "naïve",
    "façade",
    "日本語",
    "テキスト",
    "中文",
    "内容",
    "Привет",
    "мир",
    "the",
    "quarterly",
    "report",
    "señor",
    "über",
    "straße",
    "résumé",
    "review",
];

/// `len` bytes of prose, cut on a character boundary.
fn prose(seed: &mut u64, len: usize) -> String {
    let mut out = String::with_capacity(len + 16);
    while out.len() < len {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        let pick = usize::try_from(*seed % 20).unwrap_or(0);
        out.push_str(WORDS.get(pick).copied().unwrap_or("the"));
        out.push(' ');
    }
    while out.len() > len || !out.is_char_boundary(out.len()) {
        out.pop();
    }
    out
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// An engine from the shipped `configs/default.toml`, Lane 2 off: only the
/// CRS figure is read, and Lane 2 would only add wall time.
fn shipped_engine() -> Result<WafEngine, Box<dyn std::error::Error>> {
    std::env::set_current_dir(repo_root())?;
    let mut cfg = load_config("configs/default.toml")?;
    cfg.content_security.enabled = false;
    let mut content_security = RuntimeContentSecurityConfig::compile(&cfg.content_security)?;
    // Lane 1 on a clock that never moves: its deadline refuses a request whose
    // Lane 1 time passes `deadline_ms`, and a loaded host must not turn a CRS
    // timing row into a Lane 1 refusal.
    let frozen = Instant::now();
    content_security.lane1_clock = Lane2Clock::from_fn(move || frozen);
    let engine = WafEngine::new(
        Arc::new(Database::connect_lazy_for_tests()?),
        WafEngineConfig {
            content_security,
            owasp: cfg.owasp.clone(),
            audit_log: cfg.audit_log,
            ..WafEngineConfig::default()
        },
    );
    assert!(
        engine.owasp_check().rule_count() > 100,
        "the shipped CRS must be loaded"
    );
    Ok(engine)
}

/// The shipped host with the Lane 1 detectors off: they re-read the head in
/// every window too (B53), and only the CRS is measured here.
fn host() -> Arc<HostConfig> {
    let mut host = HostConfig {
        code: "h1".into(),
        host: "example.com".into(),
        guard_status: true,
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
    Arc::new(host)
}

/// A browser request; with `envu`, the head grows to the design's `envU`
/// surface: query and cookie 32 KiB each, `User-Agent` and `Referer` 16 KiB
/// each, and six other headers of 32 KiB each.
fn request(seed: &mut u64, envu: bool, content_type: &str, n: u8) -> RequestCtx {
    let mut headers = HashMap::new();
    for (name, value) in [
        ("host", "example.com"),
        (
            "user-agent",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
        ),
        ("accept", "application/json, text/plain, */*"),
        ("accept-language", "en-US,en;q=0.9"),
        ("cookie", "session=abc123; theme=dark"),
        ("content-type", content_type),
    ] {
        headers.insert(name.to_owned(), value.to_owned());
    }
    let mut query = "page=2&sort=recent".to_owned();
    if envu {
        query = format!("q={}", prose(seed, 32 * KIB).replace(' ', "+"));
        headers.insert("cookie".to_owned(), format!("a={}", prose(seed, 32 * KIB)));
        headers.insert("user-agent".to_owned(), prose(seed, 16 * KIB));
        headers.insert("referer".to_owned(), prose(seed, 16 * KIB));
        for index in 0..6 {
            headers.insert(format!("x-pad-{index}"), prose(seed, 32 * KIB));
        }
    }
    let length = WINDOW * WINDOWS;
    headers.insert("content-length".to_owned(), length.to_string());
    RequestCtx {
        req_id: format!("t6-{n}"),
        client_ip: IpAddr::from([198, 18, 0, n]),
        client_port: 0,
        method: "POST".into(),
        host: "example.com".into(),
        port: 80,
        path: "/api/notes".into(),
        query,
        headers,
        body_preview: Bytes::new(),
        content_length: u64::try_from(length).unwrap_or(u64::MAX),
        is_tls: false,
        host_config: host(),
        geo: None,
    }
}

/// A `text/plain` body and a streaming JSON body, `WINDOWS` windows each.
fn bodies(seed: &mut u64) -> (Bytes, Bytes) {
    let text = Bytes::from(prose(seed, WINDOW * WINDOWS).into_bytes());
    let mut json = String::with_capacity(WINDOW * WINDOWS + KIB);
    json.push_str("{\"items\":[");
    let mut index = 0usize;
    while json.len() < WINDOW * WINDOWS - KIB {
        if index > 0 {
            json.push(',');
        }
        let _ = write!(json, "{{\"name\":\"item {index}\",\"note\":\"{}\"}}", prose(seed, 200));
        index += 1;
    }
    json.push_str("]}");
    (text, Bytes::from(json.into_bytes()))
}

/// The CRS's total time so far, in seconds.
fn crs_seconds() -> Result<f64, Box<dyn std::error::Error>> {
    let text = metrics::encode().ok_or("metrics are not initialised")??;
    let line = text
        .lines()
        .find(|line| line.starts_with(r#"prxwaf_inspection_duration_seconds_sum{lane="crs"}"#))
        .ok_or("no CRS duration sum")?;
    let value = line.rsplit(' ').next().ok_or("no value")?;
    Ok(value.parse()?)
}

/// CRS time of the header phase, and of the windows after it, in seconds,
/// and how many evaluations did not allow the request. Every window is
/// inspected whatever an earlier one decided: this measures cost.
async fn inspect(
    engines: &[&WafEngine],
    request: &RequestCtx,
    body: &Bytes,
    windows: usize,
) -> Result<(f64, f64, usize), Box<dyn std::error::Error>> {
    let mut turn = engines.iter().cycle();
    let first = turn.next().ok_or("no engine")?;
    let mut state = first.new_content_inspection_state();
    let mut ctx = request.clone();
    let start = crs_seconds()?;
    let mut refused = usize::from(!first.inspect_with_state(&mut ctx, &mut state).await.is_allowed());
    let header = crs_seconds()?;
    for index in 0..windows {
        let engine = turn.next().ok_or("no engine")?;
        let from = index * WINDOW;
        ctx.body_preview = body.slice(from..body.len().min(from + WINDOW));
        let offset = u64::try_from(from)?;
        let decision = engine
            .inspect_body_window(&mut ctx, &mut state, BodyWindow { offset })
            .await;
        refused += usize::from(!decision.is_allowed());
    }
    Ok((header - start, crs_seconds()? - header, refused))
}

fn load_average() -> String {
    std::fs::read_to_string("/proc/loadavg").map_or_else(
        |_| {
            std::process::Command::new("sysctl")
                .args(["-n", "vm.loadavg"])
                .output()
                .map_or_else(
                    |_| "unknown".to_owned(),
                    |out| String::from_utf8_lossy(&out.stdout).trim().to_owned(),
                )
        },
        |text| text.trim().to_owned(),
    )
}

#[tokio::test]
#[ignore = "a release-build measurement, run by hand"]
async fn crs_time_per_window_with_and_without_the_head_memo() -> TestResult {
    assert!(metrics::init(&MetricsConfig::default()), "the only test in this binary");
    let memoised = shipped_engine()?;
    let first = shipped_engine()?;
    let second = shipped_engine()?;
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let (text, json) = bodies(&mut seed);
    let cores = std::thread::available_parallelism().map_or(0, std::num::NonZero::get);
    println!("B54T6\tcores {cores}\tload before {}", load_average());
    println!("B54T6\tcase\theader_phase_ms\tlater_window_ms\twindows_total_s\tnot_allowed");
    let report = |label: &str, windows: usize, (header, total, refused): (f64, f64, usize)| {
        let per_window = total * 1000.0 / f64::from(u32::try_from(windows).unwrap_or(u32::MAX));
        println!(
            "B54T6\t{label}\t{:.3}\t{per_window:.3}\t{total:.3}\t{refused}",
            header * 1000.0
        );
        per_window
    };
    let mut n = 0u8;
    let mut next = |envu: bool, content_type: &str| {
        n = n.wrapping_add(1);
        request(&mut seed, envu, content_type, n)
    };
    let small_json = next(false, "application/json");
    report(
        "small head, JSON, after",
        20,
        inspect(&[&memoised], &small_json, &json, 20).await?,
    );
    for (label, content_type, body) in [("text/plain", "text/plain", &text), ("JSON", "application/json", &json)] {
        let after = report(
            &format!("envU head, {label}, after"),
            WINDOWS,
            inspect(&[&memoised], &next(true, content_type), body, WINDOWS).await?,
        );
        let before = report(
            &format!("envU head, {label}, before"),
            WINDOWS,
            inspect(&[&first, &second], &next(true, content_type), body, WINDOWS).await?,
        );
        assert!(after < before, "{label}: the memo must cut the per-window CRS time");
    }
    println!("B54T6\tload after {}", load_average());
    Ok(())
}
