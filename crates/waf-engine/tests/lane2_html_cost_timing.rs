//! Release-build timings of the V1 CS-01 inputs, as evidence only.
//!
//! Not a regression test: it asserts nothing about time, because a timing
//! assertion would depend on the machine. It prints the median header-phase
//! cost of the audit's inputs through a real `WafEngine` built from the shipped
//! `configs/default.toml` with CRS loaded, plus a breakdown by lane, so a run
//! before and after a change can be compared side by side. Run it with
//!
//! ```text
//! cargo test --release -p waf-engine --features test-support \
//!     --test lane2_html_cost_timing -- --ignored --nocapture --test-threads=1
//! ```
//!
//! With the `test-support` feature the XSS detector tables also print the
//! parse-work units of each view and the median's time per unit, the search
//! flags any family above the calibrated unit, and it pairs the families in a
//! mix stage (B10 design, Addendum 1, A1.8). Without it they print the times
//! only.
//!
//! The inputs are the audit's (`verify/poc-v1/v1_cs01.rs`): seven request
//! headers of 16 KiB each, holding plain text, nested `<div>`, or nested `<div>`
//! ending in `<template>`. The per-shape tables add the review rounds' shapes
//! and those of the parse-work design (B10 fix round 3, section 4.3), timed in
//! thread CPU time, so a loaded host inflates them less, and reported as the
//! minimum and median of 15 runs with the load average.

#![allow(clippy::print_stdout)]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use nix::time::{ClockId, clock_gettime};
use waf_common::config::{AppConfig, load_config};
use waf_common::{HostConfig, RequestCtx};
use waf_engine::checks::content_security::{
    ContentInspectionState, ContentSecuritySubsystem, InspectionScope, Lane2Clock, PreprocessCtx, Provenance,
    RuntimeContentSecurityConfig, SemanticDetector, View, XssDomDetector, XssJsTokenDetector,
};
use waf_engine::checks::{Check, DirTraversalCheck, RceCheck, SqlInjectionCheck, XssCheck};
use waf_engine::{Lane1BodyBudget, WafEngine, WafEngineConfig};
use waf_storage::Database;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const RUNS: usize = 15;

const ATTACK_HEADERS: [&str; 7] = [
    "cookie",
    "user-agent",
    "referer",
    "x-forwarded-for",
    "x-real-ip",
    "x-original-url",
    "x-forwarded-host",
];

fn fill(unit: &str, suffix: &str, cap: usize) -> String {
    let mut s = String::new();
    while s.len() + unit.len() + suffix.len() <= cap {
        s.push_str(unit);
    }
    s.push_str(suffix);
    s
}

fn header_set(value: &str) -> Vec<(String, String)> {
    ATTACK_HEADERS
        .iter()
        .map(|h| ((*h).to_string(), value.to_string()))
        .collect()
}

fn typical() -> Vec<(String, String)> {
    [
        ("host", "shop.example"),
        (
            "user-agent",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) \
             Chrome/131.0 Safari/537.36",
        ),
        (
            "accept",
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        ),
        ("accept-language", "en-US,en;q=0.9"),
        ("accept-encoding", "gzip, deflate, br"),
        ("referer", "https://shop.example/category/shoes?page=2"),
        ("cookie", "sid=7f3a9c2b1e; theme=dark; cart=3"),
    ]
    .iter()
    .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
    .collect()
}

fn request(seed: u32, headers: &[(String, String)], host: &Arc<HostConfig>) -> RequestCtx {
    RequestCtx {
        req_id: "b10-timing".into(),
        client_ip: std::net::IpAddr::from(std::net::Ipv4Addr::from(0x0A00_0000u32 | (seed & 0x00FF_FFFF))),
        client_port: 40000,
        method: "GET".into(),
        host: "shop.example".into(),
        port: 80,
        path: "/index.html".into(),
        query: String::new(),
        headers: headers.iter().cloned().collect::<HashMap<_, _>>(),
        body_preview: Bytes::new(),
        content_length: 0,
        is_tls: false,
        host_config: Arc::clone(host),
        geo: None,
    }
}

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v.get(v.len() / 2).copied().unwrap_or_default()
}

/// The minimum and the median.
fn min_median(mut v: Vec<Duration>) -> (Duration, Duration) {
    v.sort();
    (
        v.first().copied().unwrap_or_default(),
        v.get(v.len() / 2).copied().unwrap_or_default(),
    )
}

/// CPU time the calling thread has used.
fn thread_cpu() -> Result<Duration, nix::Error> {
    Ok(Duration::from(clock_gettime(ClockId::CLOCK_THREAD_CPUTIME_ID)?))
}

/// The host's load, as `uptime` prints it.
fn load_average() -> String {
    std::process::Command::new("uptime").output().map_or_else(
        |e| format!("uptime: {e}"),
        |o| String::from_utf8_lossy(&o.stdout).trim().to_string(),
    )
}

fn shipped_config() -> Result<AppConfig, Box<dyn std::error::Error>> {
    // CRS and rule files are resolved relative to the working directory.
    std::env::set_current_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."))?;
    Ok(load_config("configs/default.toml")?)
}

/// `cs` with a Lane 1 clock that never moves: the Lane 1 deadline refuses a
/// request whose Lane 1 time passes `deadline_ms`, and a loaded host must not
/// turn a Lane 2 timing row into a Lane 1 refusal.
fn lane1_clock_frozen(mut cs: RuntimeContentSecurityConfig) -> RuntimeContentSecurityConfig {
    let frozen = Instant::now();
    cs.lane1_clock = Lane2Clock::from_fn(move || frozen);
    cs
}

fn engine_for(cfg: &AppConfig, cs: RuntimeContentSecurityConfig) -> Result<WafEngine, Box<dyn std::error::Error>> {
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

#[test]
#[ignore = "timing evidence; run in release with --ignored --nocapture"]
fn v1_cs01_header_phase_timings() -> TestResult {
    let cfg = shipped_config()?;
    let cs = lane1_clock_frozen(RuntimeContentSecurityConfig::compile(&cfg.content_security)?);
    let mut lane2_off_src = cfg.content_security.clone();
    lane2_off_src.enabled = false;
    let cs_off = lane1_clock_frozen(RuntimeContentSecurityConfig::compile(&lane2_off_src)?);

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let (engine, engine_off) = {
        let _guard = rt.enter();
        (engine_for(&cfg, cs.clone())?, engine_for(&cfg, cs_off)?)
    };
    let host = Arc::new(HostConfig {
        code: "h1".into(),
        host: "shop.example".into(),
        port: 80,
        remote_host: "127.0.0.1".into(),
        remote_port: 8080,
        ..HostConfig::default()
    });

    let inputs: [(&str, Vec<(String, String)>); 7] = [
        ("typical browser request       ", typical()),
        (
            "7 x 16 KiB plain text         ",
            header_set(&fill("hello world ", "", 16 * 1024)),
        ),
        (
            "7 x 16 KiB nested <div>       ",
            header_set(&fill("<div>", "", 16 * 1024)),
        ),
        (
            "7 x 16 KiB nested <div>+<tmpl>",
            header_set(&fill("<div>", "<template>", 16 * 1024)),
        ),
        // Under the 8 KiB header-scope field cap: admitted, and every view is
        // declined by the tag pre-scan instead.
        (
            "7 x 7 KiB nested <div>+<tmpl> ",
            header_set(&fill("<div>", "<template>", 7 * 1024)),
        ),
        // 256 start tags that the adoption agency grows to 8,260 elements per
        // parse: admitted by the pre-scan, declined by the parse-work meter
        // since fix round 3.
        ("7 x adoption agency, 256 tags ", header_set(&adoption(128)?)),
        // Review round 2, R2-1, in 7.9 KiB fields: declined by the meter.
        (
            "7 x R2-1 <body><p> 64 <b> x 31",
            header_set(&recon("<body><p>", "b", 64, 30, "<p>x", 190)),
        ),
    ];

    let sub = ContentSecuritySubsystem::with_config(cs);
    let mut seed = 1u32;
    println!("V1 CS-01 inputs, median of {RUNS} runs, header phase");
    for (label, headers) in &inputs {
        let mut engine_t = Vec::new();
        let mut engine_off_t = Vec::new();
        let mut lane1_t = Vec::new();
        let mut both_lanes_t = Vec::new();
        let mut last = None;
        let mut degraded = false;
        for _ in 0..RUNS {
            seed += 1;
            let mut ctx = request(seed, headers, &host);
            let mut st = engine.new_content_inspection_state();
            let t = Instant::now();
            let d = rt.block_on(engine.inspect_with_state(&mut ctx, &mut st));
            engine_t.push(t.elapsed());
            degraded = st.is_degraded();
            last = Some(d.action);

            seed += 1;
            let mut ctx = request(seed, headers, &host);
            let mut st = engine_off.new_content_inspection_state();
            let t = Instant::now();
            let _ = rt.block_on(engine_off.inspect_with_state(&mut ctx, &mut st));
            engine_off_t.push(t.elapsed());

            let ctx = request(seed, headers, &host);
            let t = Instant::now();
            let _ = sub.evaluate(&ctx);
            lane1_t.push(t.elapsed());

            let mut st = ContentInspectionState::new(sub.config().budget);
            let t = Instant::now();
            let _ = sub.evaluate_scoped(&ctx, InspectionScope::Header, &mut st);
            both_lanes_t.push(t.elapsed());
        }
        let lane1: [(&str, Box<dyn Check>); 4] = [
            (
                "sqli",
                Box::new(SqlInjectionCheck::with_body_budget(Lane1BodyBudget::DEFAULT)),
            ),
            ("xss", Box::new(XssCheck::with_body_budget(Lane1BodyBudget::DEFAULT))),
            ("rce", Box::new(RceCheck::with_body_budget(Lane1BodyBudget::DEFAULT))),
            (
                "traversal",
                Box::new(DirTraversalCheck::with_body_budget(Lane1BodyBudget::DEFAULT)),
            ),
        ];
        let ctx = request(seed, headers, &host);
        let per_detector: Vec<String> = lane1
            .iter()
            .map(|(name, check)| {
                let mut t = Vec::new();
                for _ in 0..RUNS {
                    let started = Instant::now();
                    let _ = check.check(&ctx);
                    t.push(started.elapsed());
                }
                format!("{name} {:?}", median(t))
            })
            .collect();
        println!("  {label}: Lane 1 per detector: {}", per_detector.join(", "));
        println!(
            "  {label}: engine {:>12?} | engine, Lane 2 off {:>12?} | Lane 1 {:>12?} | Lane 1 + Lane 2 {:>12?} | \
             decision {last:?} degraded={degraded}",
            median(engine_t),
            median(engine_off_t),
            median(lane1_t),
            median(both_lanes_t),
        );
    }
    Ok(())
}

/// Cost of one `html5ever` fragment parse (scraper) by input shape: the figures
/// `docs/dos-budget.md` quotes for the XSS DOM detector's per-parse cost.
#[test]
#[ignore = "timing evidence; run in release with --ignored --nocapture"]
fn html_parse_cost_by_shape() -> TestResult {
    let mut article = String::new();
    for i in 0..64 {
        write!(
            article,
            "<h2 id=\"s{i}\">Section {i}</h2><p>Lorem ipsum <a href=\"/p/{i}\">dolor</a> sit \
             <b>amet</b>, consectetur <i>adipiscing</i> elit.</p><ul><li>one</li><li>two</li></ul>"
        )?;
    }
    let shapes: Vec<(String, String)> = vec![
        ("16 KiB nested <div> (3276 deep)".into(), fill("<div>", "", 16 * 1024)),
        (
            "16 KiB nested <div> + <template>".into(),
            fill("<div>", "<template>", 16 * 1024),
        ),
        ("256 nested <div>".into(), "<div>".repeat(256)),
        ("256 flat <b>x</b>".into(), "<b>x</b>".repeat(256)),
        ("1024 flat <b>x</b>".into(), "<b>x</b>".repeat(1024)),
        (
            "256 nested + 768 flat at depth 256".into(),
            format!("{}{}", "<div>".repeat(256), "<b>x</b>".repeat(768)),
        ),
        ("2048 flat <b>x</b>".into(), "<b>x</b>".repeat(2048)),
        (format!("article, {} bytes", article.len()), article),
        ("adoption agency, 256 tags".into(), adoption(128)?),
        ("adoption agency, 1024 tags".into(), adoption(512)?),
        ("formatting reconstruction, 255 tags".into(), reconstruction(127)?),
        ("formatting reconstruction, 1025 tags".into(), reconstruction(512)?),
    ]
    .into_iter()
    .chain(round3_shapes())
    .collect();
    println!(
        "one unbounded Html::parse_fragment (scraper, no meter), thread CPU time, min / median of {RUNS} runs; \
         start tags = what the pre-scan counts; load: {}",
        load_average()
    );
    for (label, input) in &shapes {
        let mut t = Vec::new();
        for _ in 0..RUNS {
            let started = thread_cpu()?;
            let html = scraper::Html::parse_fragment(input);
            let nodes = html.tree.nodes().count();
            t.push(thread_cpu()?.saturating_sub(started));
            std::hint::black_box(nodes);
        }
        let elements = scraper::Html::parse_fragment(input)
            .tree
            .nodes()
            .filter(|n| n.value().is_element())
            .count();
        let start_tags = input
            .as_bytes()
            .windows(2)
            .filter(|w| matches!(w, [b'<', next] if next.is_ascii_alphabetic()))
            .count();
        let (min, med) = min_median(t);
        println!(
            "  {label:<64}: {min:>10.3?} / {med:>10.3?} ({} bytes, {start_tags} start tags, {elements} elements)",
            input.len()
        );
    }
    Ok(())
}

/// What the XSS DOM detector did with a view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Decision {
    /// Declined before any parse, by the named pre-scan cap.
    PreScan(&'static str),
    /// The fragment parse ran out of parse work, or passed a cap on the
    /// operations on shared dynamic names.
    ParseWork,
    /// Parsed; the document reparse, if any, too.
    Parsed,
    /// The fragment was parsed and the document reparse ran out, or passed
    /// a cap on the operations on shared dynamic names.
    ReparseDeclined,
}

impl std::fmt::Display for Decision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PreScan(cap) => write!(f, "declined (pre-scan: {cap})"),
            Self::ParseWork => f.write_str("declined (parse work or name operations)"),
            Self::Parsed => f.write_str("parsed"),
            Self::ReparseDeclined => f.write_str("parsed, reparse declined"),
        }
    }
}

/// HTML parses a request state can still start.
fn parses_left(st: &mut ContentInspectionState) -> u32 {
    let mut left = 0;
    while st.try_take_html_parse_attempt() {
        left += 1;
    }
    left
}

/// Which pre-scan cap a declined view is over: its bytes, its start or end
/// tags as the pre-scan counts them, or else the attributes of one tag.
fn pre_scan_cap(text: &str) -> &'static str {
    let bytes = text.as_bytes();
    let start_tags = bytes
        .windows(2)
        .filter(|w| matches!(w, [b'<', c] if c.is_ascii_alphabetic()))
        .count();
    let end_tags = bytes
        .windows(3)
        .filter(|w| matches!(w, [b'<', b'/', c] if c.is_ascii_alphabetic()))
        .count();
    if text.len() > 16 * 1024 {
        "bytes"
    } else if start_tags > 256 {
        "start tags"
    } else if end_tags > 256 {
        "end tags"
    } else {
        "attributes"
    }
}

/// One call of the XSS DOM detector and the JS token detector after it, as
/// they are registered, on one body view: the most one view can spend between
/// two Lane 2 deadline checks. Returns the thread CPU time and what the DOM
/// detector did with the view, read back from the request state: a decline
/// degrades the request (nothing else does on a fresh state), and the parses
/// it started say which parse ran out.
fn detector_pair(text: &str) -> Result<(Duration, Decision), nix::Error> {
    let req = request(0, &[], &Arc::new(HostConfig::default()));
    let ctx = PreprocessCtx {
        scope: InspectionScope::Body,
        req: &req,
    };
    let view = View {
        location: "body".into(),
        round: 0,
        text: text.into(),
        lower_trunc: text.to_ascii_lowercase(),
        provenance: Provenance::Raw,
    };
    let (dom, js) = (XssDomDetector::new(), XssJsTokenDetector::new());
    let mut st = ContentInspectionState::default();
    let parses = parses_left(&mut ContentInspectionState::default());
    let started = thread_cpu()?;
    let a = dom.detect(&view, &ctx, &mut st);
    let b = js.detect(&view, &ctx, &mut st);
    let took = thread_cpu()?.saturating_sub(started);
    std::hint::black_box((a, b));
    let degraded = st.is_degraded();
    let decision = match (degraded, parses - parses_left(&mut st)) {
        (false, _) => Decision::Parsed,
        (true, 0) => Decision::PreScan(pre_scan_cap(text)),
        (true, 1) => Decision::ParseWork,
        (true, _) => Decision::ReparseDeclined,
    };
    Ok((took, decision))
}

/// Run [`detector_pair`] `runs` times: the minimum, the median, and the
/// decision.
fn time_pair(text: &str, runs: usize) -> Result<(Duration, Duration, Decision), nix::Error> {
    let mut t = Vec::with_capacity(runs);
    let mut decision = Decision::Parsed;
    for _ in 0..runs {
        let (took, d) = detector_pair(text)?;
        t.push(took);
        decision = d;
    }
    let (min, med) = min_median(t);
    Ok((min, med, decision))
}

/// The XSS DOM detector's parse budget, `XSS_MAX_PARSE_WORK` in
/// `xss_dom.rs`.
const PARSE_BUDGET: u64 = 24_576;

/// The calibrated unit in ns, `docs/dos-budget.md` §1.3: the most a unit may
/// cost on the measuring host. A family whose views over a quarter of the
/// budget cost more per unit is flagged (B10 design, A1.8 rule 2).
const CALIBRATED_NS_PER_UNIT: u128 = 148;

/// The parse-work units the XSS DOM detector spends on `text`, fragment parse
/// and document reparse together: deterministic, so one untimed call.
#[cfg(feature = "test-support")]
fn units_of(text: &str) -> Result<Option<u64>, nix::Error> {
    use waf_engine::checks::content_security::xss_dom::take_parse_work;
    let _ = take_parse_work();
    detector_pair(text)?;
    Ok(Some(take_parse_work()))
}

/// Without the `test-support` feature the units are not visible.
#[cfg(not(feature = "test-support"))]
#[allow(clippy::unnecessary_wraps, reason = "the signature of the test-support version")]
const fn units_of(_text: &str) -> Result<Option<u64>, nix::Error> {
    Ok(None)
}

/// `time` per unit in ns, if the units are known and not 0.
fn ns_per_unit(time: Duration, units: Option<u64>) -> Option<u128> {
    units.filter(|u| *u > 0).map(|u| time.as_nanos() / u128::from(u))
}

/// The units and the median's ns per unit of a row, as printed.
fn per_unit(med: Duration, units: Option<u64>) -> String {
    match (units, ns_per_unit(med, units)) {
        (Some(u), Some(ns)) => format!("{u:>6} units, {ns:>4} ns/unit"),
        (Some(u), None) => format!("{u:>6} units"),
        (None, _) => "units n/a (no test-support)".into(),
    }
}

/// `s`, then `unit` repeated while the result stays within `cap` bytes.
fn fill_to(mut s: String, unit: &str, cap: usize) -> String {
    while s.len() + unit.len() <= cap {
        s.push_str(unit);
    }
    s
}

/// One `tag` with distinct attributes `a0 a1 …` up to `cap` bytes, or `attrs`
/// of them when that is given.
fn attr_tag(tag: &str, attrs: Option<usize>, cap: usize) -> Result<String, std::fmt::Error> {
    let mut s = format!("<{tag}");
    let mut i = 0usize;
    while attrs.map_or(s.len() < cap - 8, |n| i < n) {
        write!(s, " a{i:x}")?;
        i += 1;
    }
    s.push('>');
    Ok(s)
}

/// `n` formatting elements of one name, each with `k` shared attributes and a
/// distinct `x`: html5ever's Noah's Ark check compares every new one with
/// every earlier one, cloning and sorting both attribute lists each time.
fn noahs_ark(n: usize, k: usize) -> Result<String, std::fmt::Error> {
    let mut s = String::new();
    for i in 0..n {
        s.push_str("<b");
        for a in 0..k {
            write!(s, " a{a:x}")?;
        }
        write!(s, " x={i:x}>")?;
    }
    Ok(s)
}

/// The worst single detector call (B10 review F1): the XSS DOM detector and
/// the JS token detector on one 16 KiB body view, by markup shape, with
/// whether the pre-scan admits it. The Lane 2 deadline is checked between
/// detectors, so the slowest admitted call here is how far one view can run
/// past it. `docs/dos-budget.md` §1.3 quotes these figures.
#[test]
#[ignore = "timing evidence; run in release with --ignored --nocapture"]
fn xss_detector_cost_by_shape() -> TestResult {
    const KIB16: usize = 16 * 1024;
    let mut shapes: Vec<(String, String)> = vec![
        // The review's shapes (`review-probe-lane2.rs`).
        ("adoption agency, 256 tags".into(), adoption(128)?),
        (
            "255 <div> + </p> flood".into(),
            fill_to("<div>".repeat(255), "</p>", KIB16),
        ),
        (
            "255 <div> + </br> flood".into(),
            fill_to("<div>".repeat(255), "</br>", KIB16),
        ),
        ("<x> attribute flood".into(), attr_tag("x", None, KIB16)?),
        ("<body> attribute flood".into(), attr_tag("body", None, KIB16)?),
        (
            "<body> attribute flood, 8 KiB".into(),
            attr_tag("body", None, 8 * 1024)?,
        ),
        (
            "adoption(128) + </b> flood".into(),
            fill_to(adoption(128)?, "</b>", KIB16),
        ),
        (
            "adoption(127) + <div> + </p> flood".into(),
            fill_to(format!("{}<div>", adoption(127)?), "</p>", KIB16),
        ),
        ("<table> + 250 <b x=i> + x</p> flood".into(), {
            let mut s = String::from("<table>");
            for i in 0..250 {
                write!(s, "<b x={i}>")?;
            }
            fill_to(s, "x</p>", KIB16)
        }),
        // What the caps still admit.
        ("<table> + 250 <b x=i> + text".into(), {
            let mut s = String::from("<table>");
            for i in 0..250 {
                write!(s, "<b x={i}>")?;
            }
            fill_to(s, "x", KIB16)
        }),
        ("<table> + 250 <b x=i> + text + </b> flood".into(), {
            let mut s = String::from("<table>");
            for i in 0..250 {
                write!(s, "<b x={i}>")?;
            }
            fill_to(s, "x</b>", KIB16)
        }),
        ("<body> with 64 attributes".into(), attr_tag("body", Some(64), KIB16)?),
        (
            "<body> with 64 attributes + adoption(127)".into(),
            format!("{}{}", attr_tag("body", Some(64), KIB16)?, adoption(127)?),
        ),
        ("64-attribute tags to 16 KiB".into(), {
            let tag = attr_tag("x", Some(64), KIB16)?;
            fill_to(String::new(), &tag, KIB16)
        }),
        ("255 <div> + 255 formatting reconstruction".into(), reconstruction(127)?),
        // A leading `<body` adds the detector's document reparse of the same
        // markup: the costliest admitted shapes, parsed twice.
        (
            "<body> + adoption(127) + </b> flood".into(),
            fill_to(format!("<body>{}", adoption(127)?), "</b>", KIB16),
        ),
        ("<body> + <table> + 250 <b x=i> + text + </b> flood".into(), {
            let mut s = String::from("<body><table>");
            for i in 0..250 {
                write!(s, "<b x={i}>")?;
            }
            fill_to(s, "x</b>", KIB16)
        }),
        (
            "<body> + Noah's Ark, 64 <b> x 30 shared attrs".into(),
            format!("<body>{}", noahs_ark(64, 30)?),
        ),
        (
            "<body> + Noah's Ark, 128 <b> x 6 shared attrs".into(),
            format!("<body>{}", noahs_ark(128, 6)?),
        ),
        // The round-1 review's end-tag shapes (`review-probe-lane2-r1.rs`),
        // declined by the end-tag cap since fix round 2.
        (
            "128 <b x=i> + 128 <div> + 2048 </b>".into(),
            end_tag_walk("", 128, "<div>", 128, "</b>", 2048)?,
        ),
        (
            "255 <span> + </x> flood".into(),
            fill_to("<span>".repeat(255), "</x>", KIB16),
        ),
        (
            "<svg> + 254 <g> + </x> flood".into(),
            fill_to(format!("<svg>{}", "<g>".repeat(254)), "</x>", KIB16),
        ),
        (
            "<body> + Noah's Ark 64 x 30 + 190 <span> + </x> flood".into(),
            fill_to(
                format!("<body>{}{}", noahs_ark(64, 30)?, "<span>".repeat(190)),
                "</x>",
                KIB16,
            ),
        ),
        // The same shapes at the end-tag cap: what the caps still admit.
        (
            "128 <b x=i> + 128 <div> + 256 </b>".into(),
            end_tag_walk("", 128, "<div>", 128, "</b>", 256)?,
        ),
        (
            "64 <b x=i> + 192 <div> + 256 </b>".into(),
            end_tag_walk("", 64, "<div>", 192, "</b>", 256)?,
        ),
        (
            "192 <b x=i> + 64 <div> + 256 </b>".into(),
            end_tag_walk("", 192, "<div>", 64, "</b>", 256)?,
        ),
        (
            "8 <b x=i> + 248 <div> + 256 </b>".into(),
            end_tag_walk("", 8, "<div>", 248, "</b>", 256)?,
        ),
        (
            "255 <span> + 256 </x>".into(),
            end_tag_walk("", 0, "<span>", 255, "</x>", 256)?,
        ),
        (
            "<svg> + 254 <g> + 256 </x>".into(),
            end_tag_walk("<svg>", 0, "<g>", 254, "</x>", 256)?,
        ),
        (
            "<body> + 127 <b x=i> + 128 <div> + 256 </b>".into(),
            end_tag_walk("<body>", 127, "<div>", 128, "</b>", 256)?,
        ),
        (
            "<body> + 63 <b x=i> + 192 <div> + 256 </b>".into(),
            end_tag_walk("<body>", 63, "<div>", 192, "</b>", 256)?,
        ),
        (
            "<body> + 254 <span> + 256 </x>".into(),
            end_tag_walk("<body>", 0, "<span>", 254, "</x>", 256)?,
        ),
        (
            "<body> + <svg> + 253 <g> + 256 </x>".into(),
            end_tag_walk("<body><svg>", 0, "<g>", 253, "</x>", 256)?,
        ),
        (
            "Noah's Ark 64 x 30 + 191 <div> + 256 </b>".into(),
            format!("{}{}{}", noahs_ark(64, 30)?, "<div>".repeat(191), "</b>".repeat(256)),
        ),
        (
            "Noah's Ark 32 x 62 + 223 <div> + 256 </b>".into(),
            format!("{}{}{}", noahs_ark(32, 62)?, "<div>".repeat(223), "</b>".repeat(256)),
        ),
        (
            "<body> + Noah's Ark 64 x 30 + 190 <div> + 256 </b>".into(),
            format!(
                "<body>{}{}{}",
                noahs_ark(64, 30)?,
                "<div>".repeat(190),
                "</b>".repeat(256)
            ),
        ),
        (
            "<body> + Noah's Ark 32 x 62 + 222 <div> + 256 </b>".into(),
            format!(
                "<body>{}{}{}",
                noahs_ark(32, 62)?,
                "<div>".repeat(222),
                "</b>".repeat(256)
            ),
        ),
        // Fix round 2's adoption agency at its clone-work cap, alone and
        // combined with round 1's formatting-work cap and the end-tag cap
        // (both caps replaced by the parse-work budget in round 3).
        (
            "8 <b> x 8 attrs + 247 <div> + 227 </b>".into(),
            format!("{}{}{}", noahs_ark(8, 7)?, "<div>".repeat(247), "</b>".repeat(227)),
        ),
        (
            "32 <b> x 63 attrs + 223 <div> + 32 </b>".into(),
            format!("{}{}{}", noahs_ark(32, 62)?, "<div>".repeat(223), "</b>".repeat(32)),
        ),
        (
            "<body> + 8 <b> x 8 attrs + 246 <div> + 227 </b>".into(),
            format!(
                "<body>{}{}{}",
                noahs_ark(8, 7)?,
                "<div>".repeat(246),
                "</b>".repeat(227)
            ),
        ),
        (
            "<body> + Noah's Ark 64 x 30 + 190 <div> + 64 </b> + 192 </x>".into(),
            format!(
                "<body>{}{}{}{}",
                noahs_ark(64, 30)?,
                "<div>".repeat(190),
                "</b>".repeat(64),
                "</x>".repeat(192)
            ),
        ),
        (
            "reconstruction of 32 <b> x 63 attrs, 222 times".into(),
            format!("<div>{}</div>{}", noahs_ark(32, 62)?, "x<div></div>".repeat(222)),
        ),
        (
            "reconstruction of 64 <b> x 31 attrs, 190 times".into(),
            format!("<div>{}</div>{}", noahs_ark(64, 30)?, "x<div></div>".repeat(190)),
        ),
        (
            "<body> + reconstruction of 32 <b> x 63 attrs, 221 times".into(),
            format!("<body><div>{}</div>{}", noahs_ark(32, 62)?, "x<div></div>".repeat(221)),
        ),
        (
            "<body> + Noah's Ark 64 x 30 + 190 <span> + 256 </x>".into(),
            format!(
                "<body>{}{}{}",
                noahs_ark(64, 30)?,
                "<span>".repeat(190),
                "</x>".repeat(256)
            ),
        ),
    ];
    // Over round 1's formatting-work cap, then the costliest shapes within it
    // (the cap is replaced by the parse-work budget since round 3):
    // F x (F + 2A) <= 262 144 with F tags of k + 1 attributes each.
    for (n, k) in [
        (255, 4),
        (255, 8),
        (255, 14),
        (128, 30),
        (64, 62),
        (255, 0),
        (170, 2),
        (128, 6),
        (90, 12),
        (64, 30),
        (32, 62),
    ] {
        let markup = noahs_ark(n, k)?;
        if markup.len() <= KIB16 {
            shapes.push((format!("Noah's Ark, {n} <b> x {k} shared attrs"), markup));
        }
    }
    shapes.extend(round3_shapes());
    shapes.extend(review_r3_shapes()?);
    shapes.extend(addendum_rows()?);
    println!(
        "XSS DOM + JS token detector, one body view, thread CPU time, min / median of {RUNS} runs, \
         parse-work units and the median per unit; load: {}",
        load_average()
    );
    for (label, input) in &shapes {
        let (min, med, decision) = time_pair(input, RUNS)?;
        let units = units_of(input)?;
        let start_tags = input
            .as_bytes()
            .windows(2)
            .filter(|w| matches!(w, [b'<', next] if next.is_ascii_alphabetic()))
            .count();
        println!(
            "  {label:<64}: {min:>10.3?} / {med:>10.3?}, {} ({} bytes, {start_tags} start tags, {decision})",
            per_unit(med, units),
            input.len(),
        );
    }
    println!("load after: {}", load_average());
    Ok(())
}

/// `prefix`, then `formatting` `<b x=i>`, `inner` copies of `open`, and
/// `ends` copies of `end`: end tags the tree builder cannot match, each of
/// which walks the open elements or, for `</b>`, runs the adoption agency
/// past every special element (B10 review R1-1).
fn end_tag_walk(
    prefix: &str,
    formatting: usize,
    open: &str,
    inner: usize,
    end: &str,
    ends: usize,
) -> Result<String, std::fmt::Error> {
    let mut s = String::from(prefix);
    for i in 0..formatting {
        write!(s, "<b x={i:x}>")?;
    }
    s.push_str(&open.repeat(inner));
    s.push_str(&end.repeat(ends));
    Ok(s)
}

/// `<b><p>` pairs closed by `</b>`: every `</b>` runs the adoption agency
/// algorithm, which clones the open formatting elements, so the tree grows
/// quadratically in the input.
fn adoption(pairs: usize) -> Result<String, std::fmt::Error> {
    let mut s = String::new();
    for i in 0..pairs {
        write!(s, "<b x={i}><p>")?;
    }
    s.push_str(&"</b>".repeat(pairs));
    Ok(s)
}

/// Formatting elements closed by an enclosing `</div>`, then reconstructed in
/// front of every later text run.
fn reconstruction(formatting: usize) -> Result<String, std::fmt::Error> {
    let mut s = String::from("<div>");
    for i in 0..formatting {
        write!(s, "<b x={i}>")?;
    }
    s.push_str("</div>");
    s.push_str(&"x<div></div>".repeat(formatting));
    Ok(s)
}

/// `<{name} a0 … a{k-1} x={x}>`: `k + 1` attributes, distinct by `x`.
fn fmt_tag(name: &str, k: usize, x: usize) -> String {
    let mut s = format!("<{name}");
    for a in 0..k {
        let _ = write!(s, " a{a:x}");
    }
    let _ = write!(s, " x={x:x}>");
    s
}

/// `open`, `f` formatting elements `<{name}>` of `k + 1` attributes, then
/// `pop` `rounds` times; the text after each `pop` reconstructs them all
/// (review round 2, R2-1).
fn recon(open: &str, name: &str, f: usize, k: usize, pop: &str, rounds: usize) -> String {
    let mut s = String::from(open);
    for i in 0..f {
        s.push_str(&fmt_tag(name, k, i));
    }
    s.push_str(&pop.repeat(rounds));
    s
}

/// `prefix`, then `units` times a `<{tag}>` of `k + 1` attributes and `d`
/// `<div>`: every `<a>` or `<nobr>` after the first runs the adoption agency.
fn misnested(prefix: &str, tag: &str, units: usize, k: usize, d: usize) -> String {
    let mut s = String::from(prefix);
    for i in 0..units {
        s.push_str(&fmt_tag(tag, k, i));
        s.push_str(&"<div>".repeat(d));
    }
    s
}

/// `<{name}>` with `k` attributes of one or two characters and a distinct
/// `x`: many attributes in few bytes.
fn short_tag(name: &str, k: usize, x: usize) -> String {
    const ONE: &str = "abcdefghijklmnopqrstuvwyz0123456789!#$%()*+,-.:;?@[]^_{|}~";
    let mut s = format!("<{name}");
    for c in ONE.chars().take(k) {
        s.push(' ');
        s.push(c);
    }
    for i in ONE.len()..k {
        let _ = write!(s, " z{i:x}");
    }
    let _ = write!(s, " x={x:x}>");
    s
}

/// `s`, then one `<x """…>` tag that fills the view to 16 KiB: a tokenizer
/// error per byte, in a single tag the parse cannot be stopped inside.
fn error_flood_after(s: &str) -> String {
    let room = (16 * 1024usize).saturating_sub(s.len() + 5);
    format!("{s}<x {}>", "\"".repeat(room))
}

/// The round-2 review's adoption-agency intermediates: `n_fe` formatting
/// elements, `units` groups of three formatting elements of `k + 1`
/// attributes and a `<div>`, then `e` end tags of the first ones.
fn aa_intermediates(prefix: &str, n_fe: usize, units: usize, k: usize, e: usize) -> String {
    const NAMES: [&str; 11] = [
        "b", "em", "strong", "tt", "big", "small", "code", "font", "strike", "nobr", "a",
    ];
    let mut s = String::from(prefix);
    let mut names = Vec::new();
    for (j, name) in NAMES.iter().cycle().take(n_fe).enumerate() {
        s.push_str(&fmt_tag(name, 0, j));
        names.push(*name);
    }
    let mut x = 1000;
    for _ in 0..units {
        for n in ["i", "u", "s"] {
            s.push_str(&fmt_tag(n, k, x));
            x += 1;
        }
        s.push_str("<div>");
    }
    let per_name = units.div_ceil(8).max(1);
    let ends: Vec<String> = names
        .iter()
        .rev()
        .flat_map(|n| std::iter::repeat_n(format!("</{n}>"), per_name))
        .cycle()
        .take(e)
        .collect();
    s.push_str(&ends.concat());
    s
}

/// The shapes of the parse-work design (B10 fix round 3, section 4.3) and
/// the top results of its search for the costliest call: what the meter
/// declines, and the costliest views it admits.
fn round3_shapes() -> Vec<(String, String)> {
    const KIB16: usize = 16 * 1024;
    let mut v: Vec<(String, String)> = Vec::new();
    for (b, base) in [("", 1usize), ("<body>", 2)] {
        let label = if b.is_empty() { "" } else { "<body> + " };
        v.push((
            format!("R2-1 {label}<p> + 45 <b> x 64 + <p>x"),
            format!("{b}{}", recon("<p>", "b", 45, 63, "<p>x", 256 - base - 45)),
        ));
        let divs = 256 - base - 45;
        v.push((
            format!("R2-1 {label}{divs} <div> + 45 <b> x 64 + </div>x"),
            format!("{b}{}", recon(&"<div>".repeat(divs), "b", 45, 63, "</div>x", divs)),
        ));
        for (open, pop) in [
            ("<ul><li>", "<li>x"),
            ("<dl><dt>", "<dd>x"),
            ("<p>", "<li>x"),
            ("<p>", "<table>x"),
            ("<p>", "<h1>x"),
            ("<p>", "<button>x"),
            ("<select><option>", "<option>x"),
            ("<table><tr><td>", "<p>x"),
        ] {
            let rounds = 256 - base - 45 - open.matches('<').count();
            v.push((
                format!("{label}{open} + 45 <b> x 64 + {rounds} {pop}"),
                format!("{b}{}", recon(open, "b", 45, 63, pop, rounds)),
            ));
        }
        for name in ["font", "strike", "code", "nobr", "a"] {
            v.push((
                format!("{label}<p> + 45 <{name}> x 64 + <p>x"),
                format!("{b}{}", recon("<p>", name, 45, 63, "<p>x", 256 - base - 45)),
            ));
        }
        v.push((
            format!("{label}misnested <a>: 28 x (<a> x 64 + 8 <div>)"),
            misnested(b, "a", 28, 63, 8),
        ));
        v.push((
            format!("{label}nested <nobr>: 28 x (<nobr> x 64 + 8 <div>)"),
            misnested(b, "nobr", 28, 63, 8),
        ));
        v.push((
            format!("{label}adoption agency intermediates 11/40/7/256"),
            aa_intermediates(b, 11, 40, 7, 256),
        ));
        v.push((
            format!("{label}adoption agency intermediates 11/16/31/64"),
            aa_intermediates(b, 11, 16, 31, 64),
        ));
        v.push((
            format!("{label}round-1 Noah's Ark 64 x 30"),
            format!("{b}{}", noahs_ark_s(64, 30)),
        ));
        let spread = spread_pool(103);
        v.push((
            format!("{label}twelve names, 103 x 59 + <p>x"),
            format!("{b}<p>{spread}<p>x"),
        ));
        let tail = "<p>x".repeat(254 - base);
        let room = KIB16 - b.len() - tail.len() - 40;
        v.push((
            format!("{label}value bytes: <a href=\"javascript:\" 15 KiB + <p>x"),
            format!("{b}<p><a href=\"javascript:{}\">{tail}", "a".repeat(room)),
        ));
        let mut walk = format!("{b}<p>");
        for i in 0..30 {
            walk.push_str("<b");
            for a in 0..63 {
                let _ = write!(walk, " onz{a:x}");
            }
            let _ = write!(walk, " x={i:x}>");
        }
        walk.push_str(&"<p>x".repeat(256 - base - 30));
        v.push((format!("{label}handler walk: <p> + 30 <b> of 64 onz… + <p>x"), walk));
    }
    v.push((
        "header: <body><p> + 64 <b> x 31 + 190 <p>x (7.9 KiB)".into(),
        recon("<body><p>", "b", 64, 30, "<p>x", 190),
    ));
    v.push((
        "header: <body><p> + 28 <b> x 64 + 225 <p>x (8 KiB)".into(),
        recon("<body><p>", "b", 28, 63, "<p>x", 225),
    ));
    v.push((
        "32 <b> x 63, 223 <div>, 32 </b> (12cd704 clone cap)".into(),
        format!(
            "{}{}{}",
            (0..32).map(|i| fmt_tag("b", 62, i)).collect::<String>(),
            "<div>".repeat(223),
            "</b>".repeat(32)
        ),
    ));
    for (f, body) in [(30usize, ""), (45, "<body>")] {
        let run: String = (0..f).map(|i| short_tag("b", 58, i)).collect();
        v.push((
            format!("{body}Noah's Ark {f} x 59 + error flood"),
            error_flood_after(&format!("{body}<p>{run}")),
        ));
    }
    v.push((
        "depth: 85 <div> + <p> + 85 <b x=i> + 85 <p>x".into(),
        format!(
            "{}<p>{}{}",
            "<div>".repeat(85),
            (0..85).fold(String::new(), |mut s, i| {
                let _ = write!(s, "<b x={i}>");
                s
            }),
            "<p>x".repeat(85)
        ),
    ));
    v.push((
        "error flood: <a \"\"\"… 16 KiB".into(),
        format!("<a {}>", "\"".repeat(KIB16 - 4)),
    ));
    v.push((
        "error flood: <body \"\"\"… 16 KiB".into(),
        format!("<body {}>", "\"".repeat(KIB16 - 7)),
    ));
    v.push(("error flood: &#0; 16 KiB".into(), fill_to("<p>".into(), "&#0;", KIB16)));
    v.push(("error flood: </ > 16 KiB".into(), fill_to("<p>".into(), "</ >", KIB16)));
    v.push((
        "error flood: <!----> 16 KiB".into(),
        fill_to("<p>".into(), "<!---->", KIB16),
    ));
    v.push(("<a> + NUL flood".into(), format!("<a>{}", "\0".repeat(KIB16 - 3))));
    // The design's search (section 4.5): its top results.
    v.push((
        "beat: <body> + <p> + 32 <b> x 64 + 221 <p>x".into(),
        recon("<body><p>", "b", 32, 63, "<p>x", 221),
    ));
    v.push((
        "beat: <body> + 64 misnested <a> x 64 + 2 <div>".into(),
        misnested("<body>", "a", 64, 63, 2),
    ));
    v
}

/// `count` distinct attribute names in descending byte order: the two- and
/// three-character strings over an alphabet the tokenizer reads as names.
fn descending_names(count: usize) -> Vec<String> {
    let alphabet: Vec<char> = "abcdefghijklmnopqrstuvwxyz0123456789-_.:@!#$%^*()+[]{}|~;,?`"
        .chars()
        .collect();
    let mut names: Vec<String> = Vec::new();
    for a in &alphabet {
        for b in &alphabet {
            names.push(format!("{a}{b}"));
        }
    }
    'three: for a in &alphabet {
        for b in &alphabet {
            for c in &alphabet {
                if names.len() >= count {
                    break 'three;
                }
                names.push(format!("{a}{b}{c}"));
            }
        }
    }
    names.truncate(count);
    names.sort();
    names.reverse();
    names
}

/// `prefix`, then `<{host}` with `per_tag` of `names` per tag: the tree
/// builder adds every tag's names to the one `html` element (in the document
/// reparse, `body` to the body element), and scraper inserts each into the
/// element's sorted attributes (B10 review R3-1).
fn host_attrs(host: &str, prefix: &str, names: &[String], per_tag: usize) -> String {
    let mut s = String::from(prefix);
    for tag in names.chunks(per_tag.max(1)) {
        let _ = write!(s, "<{host}");
        for name in tag {
            let _ = write!(s, " {name}");
        }
        s.push('>');
    }
    s
}

/// Real event handlers, each a JS context the walk stashes and the token
/// detector classifies.
const HANDLERS: [&str; 24] = [
    "onabort",
    "onblur",
    "onchange",
    "onclick",
    "oncopy",
    "oncut",
    "ondblclick",
    "ondrag",
    "ondrop",
    "onerror",
    "onfocus",
    "oninput",
    "onkeydown",
    "onkeyup",
    "onload",
    "onmousedown",
    "onmouseover",
    "onmouseup",
    "onpaste",
    "onreset",
    "onresize",
    "onscroll",
    "onselect",
    "onsubmit",
];

/// `<p>`, then `n` identical `<b>` carrying every handler of [`HANDLERS`]
/// with `value`, then `rounds` `<p>x`: every round rebuilds the `<b>`
/// elements, handlers included.
fn handler_recon(n: usize, value: &str, rounds: usize) -> String {
    let mut tag = String::from("<b");
    for h in HANDLERS {
        let _ = write!(tag, " {h}={value}");
    }
    tag.push('>');
    format!("<p>{}{}", tag.repeat(n), "<p>x".repeat(rounds))
}

/// The largest `r` up to `hi` for which the detector parses `make(r)` whole,
/// by bisection; 0 if none is.
fn largest_admitted(make: &dyn Fn(usize) -> String, hi: usize) -> Result<usize, nix::Error> {
    let (mut lo, mut hi) = (0usize, hi);
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        let text = make(mid);
        if text.len() <= 16 * 1024 && detector_pair(&text)?.1 == Decision::Parsed {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    Ok(lo)
}

/// The round-3 review's shapes: attributes gathered on the root or body
/// element (R3-1), the tokenizer's run to the next tag after the budget is
/// spent (R3-3), and both with handler reconstruction.
fn review_r3_shapes() -> Result<Vec<(String, String)>, nix::Error> {
    const KIB16: usize = 16 * 1024;
    let mut v: Vec<(String, String)> = Vec::new();
    let names = descending_names(76 * 64);
    let ascending: Vec<String> = names.iter().rev().cloned().collect();
    v.push((
        "R3-1 <html> x 76 of 64 new names, descending".into(),
        host_attrs("html", "", &names, 64),
    ));
    v.push((
        "R3-1 the same names ascending".into(),
        host_attrs("html", "", &ascending, 64),
    ));
    v.push((
        "R3-1 the same after <p>x".into(),
        host_attrs("html", "<p>x", &names, 64),
    ));
    v.push((
        "R3-1 x<body> x 76, descending (reparse)".into(),
        host_attrs("body", "x", &names, 64),
    ));
    v.push((
        "R3-1 <html> x 41 (8 KiB header form)".into(),
        host_attrs("html", "", &descending_names(41 * 64), 64),
    ));
    // R3-3: 28 misnested <a> run out on the last `x` of `x<p>` rounds, then
    // a NUL tail the gate never suspends on.
    let make = |r: usize| format!("{}<p>{}", misnested("", "a", 28, 63, 8), "x<p>".repeat(r));
    let r = largest_admitted(&make, 200)? + 1;
    let prefix = make(r).trim_end_matches("<p>").to_string();
    v.push((
        format!("R3-3 28 misnested <a> + {r} x<p>, run out on the last x"),
        prefix.clone(),
    ));
    v.push(("R3-3 the same + NUL to 16 KiB".into(), fill_to(prefix, "\0", KIB16)));
    // R3-1 and handler reconstruction in one view.
    for count in [256usize, 512, 768] {
        let acc = host_attrs("html", "", &descending_names(count), 64);
        let make = |r: usize| format!("{acc}{}", handler_recon(3, "id()", r));
        let r = largest_admitted(&make, 300)?;
        v.push((
            format!("R3-1 <html> {count} names + 3 <b> of 24 handlers + {r} <p>x"),
            make(r),
        ));
    }
    Ok(v)
}

/// Tag-free tails the gate cannot stop in, since it suspends the tokenizer
/// only at a tag: each fills the view to its end (B10 review R3-3).
const TAILS: [(&str, &str); 5] = [
    ("NUL", "\0"),
    ("&CounterClockwiseContourIntegra", "&CounterClockwiseContourIntegra"),
    ("<!---->", "<!---->"),
    ("CR LF", "\r\n"),
    ("&#x0;", "&#x0;"),
];

/// The largest `r` up to `hi` for which `make(r)` fits in `cap` bytes and
/// `accept` holds of what the detector does with it, by bisection; 0 if none.
fn largest_where(
    make: &dyn Fn(usize) -> String,
    hi: usize,
    cap: usize,
    accept: fn(Decision) -> bool,
) -> Result<usize, nix::Error> {
    let (mut lo, mut hi) = (0usize, hi);
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        let text = make(mid);
        if text.len() <= cap && accept(detector_pair(&text)?.1) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    Ok(lo)
}

/// The edge of a family that grows with `n`: the largest `n` up to `hi` the
/// detector parses whole within `cap` bytes, and the next, if it fits.
fn push_edge(
    v: &mut Vec<(String, String)>,
    label: &str,
    make: &dyn Fn(usize) -> String,
    hi: usize,
    cap: usize,
) -> Result<(), nix::Error> {
    let n = largest_where(make, hi, cap, |d| d == Decision::Parsed)?;
    for (n, at) in [(n, "most admitted"), (n + 1, "one more")] {
        let text = make(n);
        if text.len() <= cap {
            v.push((format!("{label} n={n} ({at}), {} KiB", cap / 1024), text));
        }
    }
    Ok(())
}

/// `prefix`, then `tags` tags of `per_tag` of `names` each, named by `hosts`
/// in turn, each name bare or `=1`.
fn merge_run(prefix: &str, hosts: &[&str], names: &[String], tags: usize, per_tag: usize, value: bool) -> String {
    let mut s = String::from(prefix);
    for (host, chunk) in hosts.iter().cycle().zip(names.chunks(per_tag.max(1)).take(tags)) {
        let _ = write!(s, "<{host}");
        for name in chunk {
            let _ = if value {
                write!(s, " {name}=1")
            } else {
                write!(s, " {name}")
            };
        }
        s.push('>');
    }
    s
}

/// `<{name}>` with the `k` attributes `a0` … and nothing distinct: every
/// such tag has one signature.
fn same_tag(name: &str, k: usize) -> String {
    let mut s = format!("<{name}");
    for a in 0..k {
        let _ = write!(s, " a{a:x}");
    }
    s.push('>');
    s
}

/// A family of shapes that grows with `r`: a label, the most `r` can be, and
/// the shape.
type Family<'a> = (&'static str, usize, Box<dyn Fn(usize) -> String + 'a>);

/// The families that spend a budget, after `prefix`, within `cap` bytes:
/// the costliest per unit, and the costliest per byte (S4 and S5).
fn spending_families(prefix: &str, cap: usize) -> Vec<Family<'_>> {
    let f = 45 * cap / (16 * 1024);
    let pool = descending_names(256 * 64);
    let held: Vec<String> = pool.iter().take(64).cycle().take(256 * 64).cloned().collect();
    vec![
        (
            "held-name <html>",
            255,
            Box::new(move |r| merge_run(prefix, &["html"], &held, r, 64, false)),
        ),
        (
            "fresh-name <p>",
            255,
            Box::new(move |r| merge_run(prefix, &["p"], &pool, r, 64, false)),
        ),
        ("misnested <a>", 28, Box::new(move |r| misnested(prefix, "a", r, 63, 8))),
        (
            "nested <nobr>",
            28,
            Box::new(move |r| misnested(prefix, "nobr", r, 63, 8)),
        ),
        (
            "Noah's Ark",
            250,
            Box::new(move |r| format!("{prefix}{}", noahs_ark_s(r, 62))),
        ),
        (
            "reconstruction",
            200,
            Box::new(move |r| format!("{prefix}{}", recon("<p>", "b", f, 63, "<p>x", r))),
        ),
    ]
}

/// The design's Addendum 1 search shapes, S1 to S9, within `cap` bytes:
/// 16 KiB for a body view, 8 KiB for the header form. Every label starts with
/// the shape's number; the edge of each family is found by bisection.
fn addendum_shapes(cap: usize) -> Result<Vec<(String, String)>, nix::Error> {
    let kib = cap / 1024;
    let pool = descending_names(256 * 64);
    let mut v: Vec<(String, String)> = Vec::new();
    // S1: the other routes to the root merge. Any `<html` starts a document
    // reparse of the view from there; a route before the first `<html` is
    // taken by the fragment parse only, one after a host tag by both.
    // `<template>` ignores the merge, as a control.
    for (route, prefix) in [
        ("in table", "<table>"),
        ("in table, both parses", "<body><table>"),
        ("in select", "<select>"),
        ("in select, both parses", "<body><select>"),
        ("in caption", "<table><caption>"),
        ("in caption, both parses", "<body><table><caption>"),
        ("after </body> (reparse)", "<body>x</body>"),
        ("after </html> (reparse)", "<body>x</body></html>"),
        ("in head (reparse)", "<html><head>"),
        ("in frameset (reparse)", "<html><frameset>"),
        ("-control in template", "<template>"),
        ("-control in template, both parses", "<body><template>"),
    ] {
        let (shape, route) = route
            .strip_prefix("-control ")
            .map_or(("S1", route), |r| ("S1-control", r));
        let make = |n: usize| merge_run(prefix, &["html"], &pool, n, 64, false);
        push_edge(
            &mut v,
            &format!("{shape} <html> of 64 new names {route}"),
            &make,
            255,
            cap,
        )?;
        v.push((
            format!("{shape} <html> of 64 new names {route}, to {kib} KiB"),
            fit(&make, cap),
        ));
    }
    // S2: root and body merges alternated, two lists in the reparse.
    for prefix in ["x", "<body>"] {
        let make = |n: usize| merge_run(prefix, &["html", "body"], &pool, n, 64, false);
        push_edge(
            &mut v,
            &format!("S2 {prefix} then <html> / <body> alternated"),
            &make,
            255,
            cap,
        )?;
        v.push((
            format!("S2 {prefix} then <html> / <body> alternated, to {kib} KiB"),
            fit(&make, cap),
        ));
    }
    // S3: a root merge, then another family spending the rest of the budget.
    // The root's names are new, or after the first tag held: held names cost
    // few units per byte but the most time per unit.
    let held: Vec<String> = pool.iter().take(64).cycle().take(256 * 64).cloned().collect();
    let roots = [256usize, 512, 832].map(|count| {
        (
            format!("<html> {count} names"),
            merge_run("", &["html"], &pool, count / 64, 64, false),
        )
    });
    let held_roots = [8usize, 16, 24, 32, 40, 48, 56, 64].map(|tags| {
        (
            format!("held-name <html> x {tags}"),
            merge_run("", &["html"], &held, tags, 64, false),
        )
    });
    for (root_label, root) in roots.iter().chain(&held_roots) {
        for (family, hi, make) in spending_families(root, cap) {
            push_edge(&mut v, &format!("S3 {root_label} + {family}"), &*make, hi, cap)?;
        }
    }
    // S4: repeated <html> (or <body> in the reparse) of names already held.
    let held: Vec<String> = pool.iter().take(64).cycle().take(256 * 64).cloned().collect();
    for (prefix, host) in [("", "html"), ("x", "body")] {
        let make = |n: usize| merge_run(prefix, &[host], &held, n, 64, false);
        push_edge(
            &mut v,
            &format!("S4 {prefix}<{host}> of 64 names already held"),
            &make,
            255,
            cap,
        )?;
        v.push((
            format!("S4 {prefix}<{host}> of 64 names already held, to {kib} KiB"),
            fit(&make, cap),
        ));
    }
    // S5: fresh names on ordinary elements: the create_element path.
    for (name, prefix, value) in ["p", "i"].into_iter().flat_map(|n| {
        ["", "<body>"]
            .into_iter()
            .flat_map(move |p| [false, true].map(|v| (n, p, v)))
    }) {
        let with = if value { "=1" } else { "" };
        let make = |n: usize| merge_run(prefix, &[name], &pool, n, 64, value);
        push_edge(
            &mut v,
            &format!("S5 {prefix}<{name}> of 64 fresh names{with}"),
            &make,
            255,
            cap,
        )?;
        v.push((
            format!("S5 {prefix}<{name}> of 64 fresh names{with}, to {kib} KiB"),
            fit(&make, cap),
        ));
    }
    // S6: a long active formatting list, then adoption agencies: the list is
    // scanned by name and moved in memory on each.
    for (e, prefix) in [64usize, 128, 200]
        .into_iter()
        .flat_map(|e| ["", "<body>"].map(|p| (e, p)))
    {
        let list: String = (1..=e).map(|n| fmt_tag("i", 0, n)).collect();
        let base = usize::from(!prefix.is_empty());
        v.push((
            format!("S6 {prefix}<b> + {e} <i> + <div> + 256 </b>, {kib} KiB"),
            format!("{prefix}<b>{list}<div>{}", "</b>".repeat(256)),
        ));
        let make = |m: usize| {
            let front: String = (1..=m).map(|j| fmt_tag("b", 0, j)).collect();
            format!("{prefix}{front}{list}<div>{}", "</b>".repeat(256))
        };
        push_edge(
            &mut v,
            &format!("S6 {prefix}<b> x n + {e} <i> + <div> + 256 </b>"),
            &make,
            254 - base - e,
            cap,
        )?;
        let room = 254 - base - e;
        v.push((
            format!("S6 {prefix}<a> + {e} <i> + <div> + {room} misnested <a>, {kib} KiB"),
            format!(
                "{prefix}{}{list}<div>{}",
                fmt_tag("a", 0, 0),
                (1..=room).map(|n| fmt_tag("a", 0, n)).collect::<String>()
            ),
        ));
    }
    // S7: the most residual <a> clones, the later <a> of one signature with
    // them or each distinct.
    for (d, k, prefix) in [7usize, 8].into_iter().flat_map(|d| {
        [1usize, 8, 16, 32, 48, 63, 64]
            .into_iter()
            .flat_map(move |k| ["", "<body>"].map(|p| (d, k, p)))
    }) {
        let room = 256 - usize::from(!prefix.is_empty());
        let shared = format!("{}{}", same_tag("a", k), "<div>".repeat(d));
        let groups = (room / (d + 1)).min((cap - prefix.len()) / shared.len());
        v.push((
            format!("S7 {prefix}{groups} x (<a> of {k} shared + {d} <div>), {kib} KiB"),
            format!("{prefix}{}", shared.repeat(groups)),
        ));
        if k < 64 {
            let make = |g: usize| misnested(prefix, "a", g, k, d);
            push_edge(
                &mut v,
                &format!("S7 {prefix}(<a> of {k} + x, {d} <div>) x n"),
                &make,
                room / (d + 1),
                cap,
            )?;
        }
    }
    // S8: a fragment parse just under the budget, then `<body>`: the
    // document reparse of `<body>` and the tail crosses it on its first
    // charges and then runs the tail to the end of the view. A smaller
    // prefix leaves more of the view to the tail, which both parses run.
    for (tail, unit) in TAILS {
        for (family, hi, make) in spending_families("", cap) {
            let with_tail = |r: usize| fill_to(format!("{}<body>", make(r)), unit, cap);
            let most = largest_where(&with_tail, hi, cap, |d| {
                matches!(d, Decision::Parsed | Decision::ReparseDeclined)
            })?;
            for r in [most, most * 7 / 8, most * 3 / 4, most / 2] {
                v.push((
                    format!("S8 {family} r={r} + <body> + {tail} tail, {kib} KiB"),
                    with_tail(r),
                ));
            }
        }
    }
    // S9: each family at its edge, then `x<p>` rounds that run the budget
    // out on the last `x`, then each tail: the gate cannot stop before the
    // end of the view.
    let root = merge_run("", &["html"], &pool, 8, 64, false);
    for prefix in ["", "<body>"] {
        let mut families = spending_families(prefix, cap);
        families.push((
            "<html> 512 names + misnested <a>",
            28,
            Box::new(|r| misnested(&root, "a", r, 63, 8)),
        ));
        for (family, hi, make) in families {
            let r = largest_where(&*make, hi, cap, |d| d == Decision::Parsed)?;
            let edge = make(r);
            let rounds = |n: usize| format!("{edge}<p>{}", "x<p>".repeat(n));
            let n = largest_where(&rounds, 256, cap, |d| d == Decision::Parsed)? + 1;
            let run_out = rounds(n).trim_end_matches("<p>").to_string();
            for (tail, unit) in TAILS {
                v.push((
                    format!("S9 {prefix}{family} r={r} + {n} x<p>, run out, + {tail} tail, {kib} KiB"),
                    fill_to(run_out.clone(), unit, cap),
                ));
            }
        }
    }
    v.retain(|(_, text)| text.len() <= cap);
    Ok(v)
}

/// Tags the tree builder ignores: tokenized, attributes and all, but never
/// handed to the sink, so they cost no units. `<head>` in body and an
/// unmatched end tag in the fragment parse only (neither starts a reparse);
/// `<html>` and `<head>` inside `<template>` after `<body>`, in both parses.
/// Each fills `cap`; the edges of their mixes with the families that spend
/// the budget are the mix stage's.
fn ignored_shapes(cap: usize) -> Vec<(String, String)> {
    let kib = cap / 1024;
    let pool = descending_names(256 * 64);
    let mut v = Vec::new();
    let pairs = [
        ("<head> in body", "", "head"),
        ("unmatched </x>", "", "/x"),
        ("<html> in <template>, both parses", "<body><template>", "html"),
        ("<head> in <template>, both parses", "<body><template>", "head"),
    ]
    .into_iter()
    .flat_map(|p| [false, true].map(move |value| (p, value)));
    for ((route, prefix, host), value) in pairs {
        let with = if value { "=1" } else { "" };
        let make = |n: usize| merge_run(prefix, &[host], &pool, n, 64, value);
        v.push((
            format!("ignored {route}, 64 fresh names{with}, to {kib} KiB"),
            fit(&make, cap),
        ));
    }
    v
}

/// The labels of [`addendum_shapes`] and [`ignored_shapes`] that
/// [`xss_detector_cost_by_shape`] times: per family S1 to S9, the costliest
/// view the search at `1ef20a0` found the detector admitted and declined, the
/// most ns per unit where a family was flagged, and the S3 mix that took 4.1
/// ms before the 2-unit attribute charge (B10 design, A1.8). [`addendum_rows`]
/// adds the mix stage's costliest mixes.
const ADDENDUM_ROWS: [&str; 24] = [
    "S1 <html> of 64 new names in head (reparse) n=9 (most admitted), 16 KiB",
    "S1 <html> of 64 new names in select, both parses, to 16 KiB",
    "S1-control <html> of 64 new names in template, both parses n=68 (most admitted), 16 KiB",
    "S2 <body> then <html> / <body> alternated n=14 (most admitted), 8 KiB",
    "S2 x then <html> / <body> alternated, to 16 KiB",
    "S3 <html> 256 names + held-name <html> n=74 (most admitted), 16 KiB",
    "S3 held-name <html> x 56 + Noah's Ark n=12 (most admitted), 16 KiB",
    "S3 held-name <html> x 64 + Noah's Ark n=11 (one more), 16 KiB",
    "S4 <html> of 64 names already held n=82 (most admitted), 16 KiB",
    "S4 x<body> of 64 names already held n=82 (most admitted), 16 KiB",
    "S5 <body><p> of 64 fresh names, to 16 KiB",
    "S5 <p> of 64 fresh names=1, to 16 KiB",
    "S5 <body><i> of 64 fresh names=1 n=21 (one more), 16 KiB",
    "S6 <b> + 200 <i> + <div> + 256 </b>, 16 KiB",
    "S6 <body><b> x n + 200 <i> + <div> + 256 </b> n=0 (most admitted), 8 KiB",
    "S7 (<a> of 48 + x, 8 <div>) x n n=22 (most admitted), 8 KiB",
    "S7 (<a> of 48 + x, 8 <div>) x n n=23 (one more), 8 KiB",
    "S8 Noah's Ark r=30 + <body> + &CounterClockwiseContourIntegra tail, 16 KiB",
    "S8 Noah's Ark r=15 + <body> + &CounterClockwiseContourIntegra tail, 16 KiB",
    "S8 held-name <html> r=71 + <body> + NUL tail, 16 KiB",
    "S9 <body>held-name <html> r=82 + 35 x<p>, run out, + CR LF tail, 16 KiB",
    "S9 Noah's Ark r=31 + 73 x<p>, run out, + NUL tail, 16 KiB",
    "ignored <head> in body, 64 fresh names, to 16 KiB",
    "ignored <html> in <template>, both parses, 64 fresh names, to 16 KiB",
];

/// The rows of [`ADDENDUM_ROWS`], from the 16 KiB and 8 KiB forms.
fn addendum_rows() -> Result<Vec<(String, String)>, nix::Error> {
    let mut rows = Vec::new();
    for cap in [16 * 1024, 8 * 1024] {
        rows.extend(addendum_shapes(cap)?);
        rows.extend(ignored_shapes(cap));
    }
    rows.retain(|(label, _)| ADDENDUM_ROWS.contains(&label.as_str()));
    for label in ADDENDUM_ROWS {
        if !rows.iter().any(|(l, _)| l == label) {
            println!("  missing row, no shape is labelled: {label}");
        }
    }
    // The mix stage's costliest: 12/16 of the flagged S4 view, or of the
    // ignored `<html>` control, then the flagged S8 view to its edge.
    let input = |label: &str| rows.iter().find(|(l, _)| l == label).map(|(_, i)| i.clone());
    let s8 = ADDENDUM_ROWS[18];
    let mut mixed = Vec::new();
    for first in [ADDENDUM_ROWS[9], ADDENDUM_ROWS[2]] {
        if let (Some(a), Some(b)) = (input(first), input(s8)) {
            mixed.extend(mix_edge((first, &a), (s8, &b), 12, 16 * 1024)?);
        }
    }
    rows.extend(mixed);
    Ok(rows)
}

/// `make(n)` for the largest `n` up to 255 that fits in `cap` bytes.
fn fit(make: &dyn Fn(usize) -> String, cap: usize) -> String {
    let mut n = 0;
    while n < 255 && make(n + 1).len() <= cap {
        n += 1;
    }
    make(n)
}

/// `n` formatting tags of 59 short attributes, spread over the twelve
/// formatting names other than `a` and `nobr`.
fn spread_pool(n: usize) -> String {
    const NAMES: [&str; 12] = [
        "b", "big", "code", "em", "font", "i", "s", "small", "strike", "strong", "tt", "u",
    ];
    NAMES
        .iter()
        .cycle()
        .take(n)
        .enumerate()
        .map(|(i, name)| short_tag(name, 58, i))
        .collect()
}

/// `n` formatting elements of one name, each with `k` shared attributes and a
/// distinct `x`.
fn noahs_ark_s(n: usize, k: usize) -> String {
    (0..n).map(|i| fmt_tag("b", k, i)).collect()
}

/// A seeded xorshift generator, for the search below.
struct Rng(u64);

impl Rng {
    const fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).unwrap_or(u64::MAX)).unwrap_or(0)
    }
}

/// A random view of up to 16 KiB built from the families the meter has to
/// stop: formatting runs of up to 63 attributes over all formatting names,
/// pops that reconstruct them, misnested `<a>` / `<nobr>`, `<div>` and end
/// tags, values, and tokenizer errors.
fn random_heavy(rng: &mut Rng) -> String {
    const NAMES: [&str; 14] = [
        "b", "i", "a", "nobr", "font", "u", "s", "em", "strong", "code", "tt", "big", "small", "strike",
    ];
    const PIECES: [&str; 16] = [
        "<p>x",
        "</div>x",
        "<div>",
        "<li>x",
        "<h1>x",
        "<table>x",
        "<option>x",
        "</b>",
        "</a>",
        "</nobr>",
        "x",
        "<p>",
        "<ul><li>",
        "<body>",
        "\0",
        "&#0;",
    ];
    let mut s = String::new();
    let target = 2_000 + rng.below(16 * 1024 - 2_000);
    while s.len() < target {
        if rng.below(3) == 0 {
            let name = NAMES.get(rng.below(NAMES.len())).copied().unwrap_or("b");
            let k = rng.below(64);
            s.push_str(&fmt_tag(name, k, rng.below(1 << 16)));
        } else {
            s.push_str(PIECES.get(rng.below(PIECES.len())).copied().unwrap_or("x"));
        }
    }
    s
}

/// The search for a call the parse-work budget does not bound (B10 fix
/// round 3, design section 4.5), repeated on the production detector pair:
/// every reconstruction pop with 16-64 formatting tags of 1-63 attributes,
/// misnested `<a>` and nested `<nobr>`, Noah's Ark alone, with an error
/// flood, rebuilt after `</div>` or walked by `</b>`, twelve-name pools, a
/// reparse of each, and 2 000 random heavy views. Stage
/// one times every candidate three times; stage two times the slowest 25
/// fifteen times. It prints the slowest and what the detector did with each.
#[test]
#[ignore = "timing evidence; run in release with --ignored --nocapture"]
fn xss_detector_worst_case_search() -> TestResult {
    const KIB16: usize = 16 * 1024;
    let mut candidates: Vec<(String, String)> = Vec::new();
    for b in ["", "<body>"] {
        let base = 1 + usize::from(!b.is_empty());
        for (open, pop) in [
            ("<p>", "<p>x"),
            ("<p>", "<h1>x"),
            ("<ul><li>", "<li>x"),
            ("<table><tr><td>", "<p>x"),
            ("<select><option>", "<option>x"),
        ] {
            for f in [16usize, 24, 32, 40, 45, 56, 64] {
                for k in [0usize, 15, 31, 47, 63] {
                    let rounds = 256 - base - f - open.matches('<').count();
                    let input = format!("{b}{}", recon(open, "b", f, k, pop, rounds));
                    if input.len() <= KIB16 {
                        candidates.push((format!("recon {b}{open}{pop} f={f} k={k} r={rounds}"), input));
                    }
                }
            }
        }
        let misnested_params = ["a", "nobr"].into_iter().flat_map(|tag| {
            [8usize, 16, 28, 40, 64].into_iter().flat_map(move |units| {
                [15usize, 31, 47, 63]
                    .into_iter()
                    .flat_map(move |k| [1usize, 2, 4, 8].into_iter().map(move |d| (tag, units, k, d)))
            })
        });
        for (tag, units, k, d) in misnested_params {
            let input = misnested(b, tag, units, k, d);
            if units * (d + 1) + base <= 256 && input.len() <= KIB16 {
                candidates.push((format!("misnested {b}<{tag}> u={units} k={k} d={d}"), input));
            }
        }
        for f in [20usize, 26, 30, 36, 40, 45, 50, 64] {
            let run: String = (0..f).map(|i| short_tag("b", 58, i)).collect();
            candidates.push((
                format!("noah {b}{f} x 59 + error flood"),
                error_flood_after(&format!("{b}<p>{run}")),
            ));
        }
        // Formatting runs alone, closed by a block's end tag and rebuilt in
        // front of every `x<div></div>`, or walked by `</b>` end tags.
        for f in [16usize, 20, 22, 24, 26, 28, 32, 40, 48, 64] {
            for k in [15usize, 31, 47, 55, 62] {
                let run = noahs_ark_s(f, k);
                let rounds = 256 - base - 1 - f;
                for input in [
                    format!("{b}{run}"),
                    format!("{b}<div>{run}</div>{}", "x<div></div>".repeat(rounds)),
                    format!("{b}{run}{}{}", "<div>".repeat(256 - base - f), "</b>".repeat(f.min(64))),
                ] {
                    if input.len() <= KIB16 {
                        candidates.push((format!("formatting {b}f={f} k={k} {} bytes", input.len()), input));
                    }
                }
            }
        }
        for e in [36usize, 60, 84, 103, 120] {
            let run = spread_pool(e);
            for rounds in [1usize, 3, 40] {
                let input = format!("{b}<p>{run}{}", "<p>x".repeat(rounds));
                if input.len() <= KIB16 {
                    candidates.push((format!("spread {b}12 names {e} x 59 + {rounds} <p>x"), input));
                }
            }
        }
    }
    // B10 review R3-1: attributes gathered on the root element, or the body
    // element in the reparse, descending or ascending, alone or before a
    // reconstruction that spends the rest of the budget.
    let root_params = ["html", "body"].into_iter().flat_map(|host| {
        [16usize, 32, 64].into_iter().flat_map(move |per_tag| {
            [4usize, 8, 12, 14, 16, 20, 24, 32, 48, 76]
                .into_iter()
                .flat_map(move |tags| {
                    [false, true].into_iter().flat_map(move |asc| {
                        ["x", "<p>x"]
                            .into_iter()
                            .map(move |prefix| (host, per_tag, tags, asc, prefix))
                    })
                })
        })
    });
    for (host, per_tag, tags, asc, prefix) in root_params {
        let mut names = descending_names(tags * per_tag);
        if asc {
            names.reverse();
        }
        let order = if asc { "asc" } else { "desc" };
        let input = host_attrs(host, prefix, &names, per_tag);
        let tail = format!("{input}{}", recon("<p>", "b", 3, 63, "<p>x", 40));
        for (more, text) in [("", input), (" + recon", tail)] {
            if text.len() <= KIB16 {
                candidates.push((format!("root <{host}> {tags} x {per_tag} {order} {prefix}{more}"), text));
            }
        }
    }
    candidates.extend(review_r3_shapes()?);
    candidates.extend(review_r3c2_shapes());
    for cap in [16 * 1024, 8 * 1024] {
        candidates.extend(addendum_shapes(cap)?);
        candidates.extend(ignored_shapes(cap));
    }
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for i in 0..2_000 {
        candidates.push((format!("random heavy #{i}"), random_heavy(&mut rng)));
    }
    println!("{} candidates; load: {}", candidates.len(), load_average());
    let mut stage1 = Vec::with_capacity(candidates.len());
    for (label, input) in candidates {
        stage1.push(Row::measure(label, input)?);
    }
    stage1.sort_by_key(|r| std::cmp::Reverse(r.med));
    let flagged = report_families(&stage1)?;
    if stage1.iter().all(|r| r.units.is_none()) {
        println!("no units: run with --features test-support for the per-unit check and the mix stage");
    } else if flagged.is_empty() {
        println!("no family over {CALIBRATED_NS_PER_UNIT} ns/unit on its admitted views over a quarter of the budget");
    } else {
        println!("FLAGGED, over {CALIBRATED_NS_PER_UNIT} ns/unit: {}", flagged.join(", "));
    }
    // A1.8 rule 3: the families with the most ns per unit (few units per
    // byte; views of at least 0.5 ms, so the call's fixed cost does not
    // decide, and 12 KiB, so there is a view to cut), paired with those that
    // spend the most units per byte and those
    // that spend the budget at the most ns per unit, at every sixteenth of
    // the view and in both orders, each to the edge the budget admits.
    let timed: Vec<&Row> = stage1
        .iter()
        .filter(|r| r.admitted() && r.med >= Duration::from_micros(500) && r.input.len() >= 12 * 1024)
        .collect();
    let dense: Vec<&Row> = stage1.iter().filter(|r| r.measures_the_unit()).collect();
    let time_heavy = top_families(&timed, |r| r.ns_per_unit().unwrap_or(0), 3);
    let mut unit_dense = top_families(&dense, |r| u128::from(r.units_per_kib().unwrap_or(0)), 3);
    unit_dense.extend(top_families(&dense, |r| r.ns_per_unit().unwrap_or(0), 3));
    let pairs: Vec<(&Row, &Row)> = time_heavy
        .iter()
        .flat_map(|a| unit_dense.iter().map(move |b| (*a, *b)))
        .filter(|(a, b)| a.family() != b.family())
        .flat_map(|(a, b)| [(a, b), (b, a)])
        .collect();
    let mut mixes = Vec::new();
    for ((first, second), part) in pairs.iter().flat_map(|p| (1..16usize).map(move |e| (*p, e))) {
        for (label, input) in mix_edge(
            (&first.label, &first.input),
            (&second.label, &second.input),
            part,
            KIB16,
        )? {
            mixes.push(Row::measure(label, input)?);
        }
    }
    println!(
        "mix stage: {} views from {} pairs ({} by ns/unit x {} by units/KiB, then by ns/unit)",
        mixes.len(),
        pairs.len(),
        time_heavy.iter().map(|r| r.family()).collect::<Vec<_>>().join(", "),
        unit_dense.iter().map(|r| r.family()).collect::<Vec<_>>().join(", "),
    );
    mixes.sort_by_key(|r| std::cmp::Reverse(r.med));
    let _ = report_families(&mixes)?;
    println!("the mix stage's slowest 10, min / median of {RUNS} runs");
    print_slowest(&mixes, 10)?;
    // B10b design, section 7.3: filler put first, so that both parses read it
    // before the budget runs out, then each dense family to the edge the
    // budget admits: tags the tree builder ignores, which the gate now
    // charges, at several sizes, and tags of dynamic names that fill the
    // dynamic-name cap over both parses.
    let fillers = [
        (
            "filler-ignored <body> + <head> of 64 two-letter names",
            ignored_filler(KIB16),
        ),
        (
            "filler-dynamic <body> + <head> of 64 dynamic names, the cap over both parses",
            dynamic_filler(),
        ),
    ];
    let mut filled = Vec::new();
    for (label, filler) in &fillers {
        let parts: &[usize] = if label.starts_with("filler-ignored") {
            &[4, 8, 11, 12]
        } else {
            &[16]
        };
        for (second, part) in unit_dense.iter().flat_map(|r| parts.iter().map(move |p| (*r, *p))) {
            for (mixed, input) in mix_edge((label, filler), (&second.label, &second.input), part, KIB16)? {
                filled.push(Row::measure(mixed, input)?);
            }
        }
    }
    println!(
        "filler stage: {} views, each filler before {}",
        filled.len(),
        unit_dense.iter().map(|r| r.family()).collect::<Vec<_>>().join(", ")
    );
    filled.sort_by_key(|r| std::cmp::Reverse(r.med));
    let _ = report_families(&filled)?;
    println!("the filler stage's slowest 10, min / median of {RUNS} runs");
    print_slowest(&filled, 10)?;
    println!("stage 2: the slowest 25 of the search, the mix stage and the filler stage, min / median of {RUNS} runs");
    let mut all: Vec<&Row> = stage1.iter().chain(&mixes).chain(&filled).collect();
    all.sort_by_key(|r| std::cmp::Reverse(r.med));
    let mut stage2 = Vec::new();
    for row in all.iter().take(25) {
        let (min, med, decision) = time_pair(&row.input, RUNS)?;
        stage2.push((med, min, row, decision));
    }
    stage2.sort_by_key(|c| std::cmp::Reverse(c.0));
    for (med, min, row, decision) in &stage2 {
        println!(
            "  {min:>10.3?} / {med:>10.3?}, {}  {} ({} bytes, {decision})",
            per_unit(*med, row.units),
            row.label,
            row.input.len()
        );
    }
    println!("load after: {}", load_average());
    Ok(())
}

/// The slowest `n` of `rows`, sorted costliest first, re-timed: min / median
/// of [`RUNS`].
fn print_slowest(rows: &[Row], n: usize) -> Result<(), nix::Error> {
    let mut top = Vec::new();
    for row in rows.iter().take(n) {
        let (min, med, decision) = time_pair(&row.input, RUNS)?;
        top.push((med, min, row, decision));
    }
    top.sort_by_key(|c| std::cmp::Reverse(c.0));
    for (med, min, row, decision) in &top {
        println!(
            "  {min:>10.3?} / {med:>10.3?}, {}  {} ({} bytes, {decision})",
            per_unit(*med, row.units),
            row.label,
            row.input.len()
        );
    }
    Ok(())
}

/// `<head>` with 64 distinct two-letter attribute names, the `i`th of a
/// series: ignored in body, inline atoms.
fn two_letter_head(i: usize) -> String {
    const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut s = String::from("<head");
    for a in 0..64 {
        let n = i * 64 + a;
        let first = LETTERS.get(n / LETTERS.len() % LETTERS.len()).copied().unwrap_or(b'z');
        let second = LETTERS.get(n % LETTERS.len()).copied().unwrap_or(b'z');
        s.push(' ');
        s.push(char::from(first));
        s.push(char::from(second));
    }
    s.push('>');
    s
}

/// `<body>`, then `<head>` tags of 64 two-letter names to `cap` bytes: the
/// tree builder ignores them in both parses, and since B10b the gate
/// charges their attributes.
fn ignored_filler(cap: usize) -> String {
    let mut s = String::from("<body>");
    let mut i = 0;
    loop {
        let head = two_letter_head(i);
        if s.len() + head.len() > cap {
            break s;
        }
        s.push_str(&head);
        i += 1;
    }
}

/// `<body>`, then `<head>` tags of 64 dynamic names, one creation (the
/// intern) each in each parse: both parses read them, two creations a name,
/// so they fill the creation cap to the edge the gate admits.
fn dynamic_filler() -> String {
    let names: Vec<String> = (0..names_at_cap(2)).map(|i| format!("data-f{i:05x}")).collect();
    let mut s = String::from("<body>");
    for tag in names.chunks(64) {
        s.push_str("<head");
        for name in tag {
            s.push(' ');
            s.push_str(name);
        }
        s.push('>');
    }
    s
}

/// The B10 review's R3c-2 mixes (`review_r3c_d`): about 11 KiB of ignored
/// `<head>` filler first, then `<div>`, `f` formatting tags of 62 short
/// attributes, `</div>` and `r` times `x<div></div>`, to 16 KiB.
fn review_r3c2_shapes() -> Vec<(String, String)> {
    let mut v = Vec::new();
    for f in [16usize, 18, 20, 22] {
        for r in [60usize, 100, 140] {
            let dense = format!("<div>{}</div>{}", noahs_ark_s(f, 62), "x<div></div>".repeat(r));
            let filler = ignored_filler(16 * 1024 - 8 - dense.len());
            v.push((
                format!("r3c2 ignored <head> filler + {f} <b> of 62 + x + {r} x<div></div>"),
                format!("{filler}{dense}"),
            ));
        }
    }
    v
}

/// One view of the search: its stage-1 median of 3 runs, label and input,
/// what the detector did with it, and its parse-work units.
struct Row {
    med: Duration,
    label: String,
    input: String,
    decision: Decision,
    units: Option<u64>,
}

impl Row {
    fn measure(label: String, input: String) -> Result<Self, nix::Error> {
        let (_, med, decision) = time_pair(&input, 3)?;
        let units = units_of(&input)?;
        Ok(Self {
            med,
            label,
            input,
            decision,
            units,
        })
    }

    /// The label's first word.
    fn family(&self) -> &str {
        self.label.split_whitespace().next().unwrap_or_default()
    }

    fn admitted(&self) -> bool {
        self.decision == Decision::Parsed
    }

    /// Parsed whole at over a quarter of the budget: every unit of its time
    /// is charged, and its fixed cost is small beside its units (A1.8 rule 2).
    fn measures_the_unit(&self) -> bool {
        self.admitted() && self.units.is_some_and(|u| u > PARSE_BUDGET / 4)
    }

    fn ns_per_unit(&self) -> Option<u128> {
        ns_per_unit(self.med, self.units)
    }

    fn units_per_kib(&self) -> Option<u64> {
        let kib = u64::try_from(self.input.len().max(1)).unwrap_or(u64::MAX);
        self.units.map(|u| u.saturating_mul(1024) / kib)
    }
}

/// Per family, the label's first word: the costliest view admitted and
/// declined, and the admitted view over a quarter of the budget with the
/// most ns per unit, each re-timed, the last flagged over the calibrated
/// unit. `rows` are sorted costliest first. Returns the flagged families.
fn report_families(rows: &[Row]) -> Result<Vec<String>, nix::Error> {
    let mut families: Vec<&str> = rows.iter().map(Row::family).collect();
    families.sort_unstable();
    families.dedup();
    println!(
        "per family: the costliest admitted and declined, and the most ns per unit over a quarter \
         of the budget; min / median of {RUNS} runs, units, median per unit"
    );
    let mut flagged = Vec::new();
    for family in families {
        let of = || rows.iter().filter(move |r| r.family() == family);
        let picks = [
            ("admitted", of().find(|r| r.admitted())),
            ("declined", of().find(|r| !r.admitted())),
            (
                "ns/unit",
                of().filter(|r| r.measures_the_unit()).max_by_key(|r| r.ns_per_unit()),
            ),
        ];
        for (kind, row) in picks.into_iter().filter_map(|(k, r)| r.map(|r| (k, r))) {
            let (min, med, decision) = time_pair(&row.input, RUNS)?;
            let over = kind == "ns/unit" && ns_per_unit(med, row.units).is_some_and(|ns| ns > CALIBRATED_NS_PER_UNIT);
            if over {
                flagged.push(format!("{family} ({})", row.label));
            }
            println!(
                "  {family:<10} {kind:<8} {min:>10.3?} / {med:>10.3?}, {}  {} ({} bytes, {decision}){}",
                per_unit(med, row.units),
                row.label,
                row.input.len(),
                if over { "  OVER THE CALIBRATED UNIT" } else { "" }
            );
        }
    }
    Ok(flagged)
}

/// The `n` families whose best row by `key` ranks highest, as that row each.
fn top_families<'a>(rows: &[&'a Row], key: impl Fn(&Row) -> u128, n: usize) -> Vec<&'a Row> {
    let mut best: Vec<&'a Row> = Vec::new();
    for row in rows {
        match best.iter_mut().find(|b| b.family() == row.family()) {
            Some(b) if key(row) > key(b) => *b = row,
            Some(_) => {}
            None => best.push(row),
        }
    }
    best.sort_by_key(|r| std::cmp::Reverse(key(r)));
    best.truncate(n);
    best
}

/// A mix of two views: `first` cut at its last tag within `part` sixteenths
/// of `cap`, then as much of `second`, cut at a tag, as the detector parses
/// whole within `cap`, and that with one tag more.
/// Each is a `(label, input)` pair; a label's first word names its family.
fn mix_edge(
    first: (&str, &str),
    second: (&str, &str),
    part: usize,
    cap: usize,
) -> Result<Vec<(String, String)>, nix::Error> {
    let cuts = |text: &str| -> Vec<usize> { text.match_indices('<').map(|(i, _)| i).chain([text.len()]).collect() };
    let family = |label: &str| label.split_whitespace().next().unwrap_or_default().to_string();
    let limit = cap * part / 16;
    let head_end = cuts(first.1).into_iter().filter(|&i| i <= limit).max().unwrap_or(0);
    let head = first.1.get(..head_end).unwrap_or_default();
    let tail_cuts = cuts(second.1);
    let make = |n: usize| {
        let end = tail_cuts.get(n).copied().unwrap_or(second.1.len());
        format!("{head}{}", second.1.get(..end).unwrap_or_default())
    };
    let n = largest_where(&make, tail_cuts.len().saturating_sub(1), cap, |d| d == Decision::Parsed)?;
    let label = format!(
        "mix {} {part}/16 + {}: [{}] + [{}]",
        family(first.0),
        family(second.0),
        first.0,
        second.0
    );
    Ok([(n, "most admitted"), (n + 1, "one more")]
        .into_iter()
        .filter(|(n, _)| *n < tail_cuts.len())
        .map(|(n, at)| (format!("{label} ({at})"), make(n)))
        .filter(|(_, text)| text.len() <= cap)
        .collect())
}

/// `XSS_MAX_NAME_CREATIONS` in `xss_dom.rs`: the creations (interns and
/// clones) of dynamic names one detector call may cause, both parses
/// together.
const NAME_CREATIONS_CAP: usize = 1_280;

/// `XSS_MAX_NAME_CREATIONS_PER_NAME` in `xss_dom.rs`: the most of them on one
/// name.
const NAME_CREATIONS_PER_NAME_CAP: usize = 512;

/// Creations per dynamic attribute name on an element built from a start
/// tag: the intern and the element's copy.
const CREATIONS_PER_ATTRIBUTE: usize = 2;

/// The room the gate keeps for each dynamic name of a tag before it
/// forwards it (`xss_dom/parse.rs`, the Own term).
const ROOM_PER_NAME: usize = 4;

/// Dynamic names, 64 to a tag, that a detector call admits when each one
/// costs `per_name` creations: the most whole tags `m` for which the last
/// one, its 64 interns made and its room kept, still fits under the cap.
const fn names_at_cap(per_name: usize) -> usize {
    let tag = 64 * per_name;
    let last = 64 + 64 * ROOM_PER_NAME;
    (NAME_CREATIONS_CAP.saturating_sub(last) / tag + 1) * 64
}

/// `count` distinct names of eight lowercase letters and digits, from a
/// seeded generator: longer than an inline atom, and never a known name, so
/// each is a dynamic name.
fn random_names(count: usize, seed: u64) -> Result<Vec<String>, std::str::Utf8Error> {
    const ALPHABET: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = Rng(seed);
    let mut drawn = std::collections::HashSet::new();
    let mut names = Vec::with_capacity(count);
    let mut name = [0u8; 8];
    while names.len() < count {
        for byte in &mut name {
            *byte = ALPHABET.get(rng.below(ALPHABET.len())).copied().unwrap_or(b'a');
        }
        let text = std::str::from_utf8(&name)?;
        if html5ever::LocalName::try_static(text).is_none() && drawn.insert(name) {
            names.push(text.to_string());
        }
    }
    Ok(names)
}

/// `prefix`, then `<span>` tags of 64 of `names` each while they fit in `cap`
/// bytes.
fn span_names(prefix: &str, names: &[String], cap: usize) -> String {
    let mut s = String::from(prefix);
    for tag in names.chunks(64) {
        let mut next = String::from("<span");
        for name in tag {
            next.push(' ');
            next.push_str(name);
        }
        next.push('>');
        if s.len() + next.len() > cap {
            break;
        }
        s.push_str(&next);
    }
    s
}

/// The creations of dynamic names the XSS DOM detector caused on `text`,
/// both parses together, and the most in one bucket of names.
#[cfg(feature = "test-support")]
fn creations_of(text: &str) -> Result<Option<(u32, u32)>, nix::Error> {
    use waf_engine::checks::content_security::xss_dom::take_name_creations;
    let _ = take_name_creations();
    detector_pair(text)?;
    Ok(Some(take_name_creations()))
}

/// Without the `test-support` feature the count is not visible.
#[cfg(not(feature = "test-support"))]
#[allow(clippy::unnecessary_wraps, reason = "the signature of the test-support version")]
const fn creations_of(_text: &str) -> Result<Option<(u32, u32)>, nix::Error> {
    Ok(None)
}

/// `threads` threads, each running the XSS DOM and JS token detectors
/// `RUNS` times on its own view after one barrier, in wall time, which
/// includes waiting on the shared name table. The worst thread's minimum and
/// median.
fn concurrent_pairs(views: &[String], threads: usize) -> (Duration, Duration) {
    let barrier = std::sync::Barrier::new(threads);
    let host = Arc::new(HostConfig::default());
    let per_thread: Vec<(Duration, Duration)> = std::thread::scope(|scope| {
        let handles: Vec<_> = views
            .iter()
            .cycle()
            .take(threads)
            .map(|text| {
                let (barrier, host) = (&barrier, &host);
                scope.spawn(move || {
                    let req = request(0, &[], host);
                    let ctx = PreprocessCtx {
                        scope: InspectionScope::Body,
                        req: &req,
                    };
                    let view = View {
                        location: "body".into(),
                        round: 0,
                        text: text.as_str().into(),
                        lower_trunc: text.to_ascii_lowercase(),
                        provenance: Provenance::Raw,
                    };
                    let (dom, js) = (XssDomDetector::new(), XssJsTokenDetector::new());
                    let mut times = Vec::with_capacity(RUNS);
                    barrier.wait();
                    for _ in 0..RUNS {
                        let mut st = ContentInspectionState::default();
                        let started = Instant::now();
                        let a = dom.detect(&view, &ctx, &mut st);
                        let b = js.detect(&view, &ctx, &mut st);
                        times.push(started.elapsed());
                        std::hint::black_box((a, b));
                    }
                    min_median(times)
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    let min = per_thread.iter().map(|t| t.0).max().unwrap_or_default();
    let med = per_thread.iter().map(|t| t.1).max().unwrap_or_default();
    (min, med)
}

/// The host's performance cores: `hw.perflevel0.physicalcpu` on macOS,
/// otherwise every core `available_parallelism` reports. Past them the worst
/// thread's median measures which kind of core it ran on, not contention.
fn performance_cores() -> usize {
    let all = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    std::process::Command::new("sysctl")
        .args(["-n", "hw.perflevel0.physicalcpu"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .and_then(|text| text.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .map_or(all, |n| n.min(all))
}

/// A dynamic name of ten bytes, `data-{scope}-{k}`: `scope` is `sh` for the
/// name every thread shares, or the thread's two digits for its own.
fn hot_name(scope: &str, k: usize) -> String {
    format!("data-{scope}-n{k}")
}

/// Builds a view from the names `name(k)`.
type ShapeOfNames = Box<dyn Fn(&dyn Fn(usize) -> String) -> String>;

/// `<b {name}={i}>` for `i` in `0..k`: formatting elements of one dynamic
/// attribute name with distinct values, which the list of active formatting
/// elements keeps and compares.
fn hot_bold(name: &str, k: usize) -> String {
    (0..k).fold(String::new(), |mut s, i| {
        let _ = write!(s, "<b {name}={i}>");
        s
    })
}

/// The Addendum 1 rows (A1.6 and A1.9.7): each builds its view from the
/// names `name(k)`, so the same shape runs with names every thread shares and
/// with names of each thread's own. A row whose label starts with "C4u" is
/// information only and must be declined.
fn addendum1_rows() -> Vec<(&'static str, ShapeOfNames)> {
    let at_cap = (NAME_CREATIONS_PER_NAME_CAP - ROOM_PER_NAME) / CREATIONS_PER_ATTRIBUTE;
    vec![
        (
            "C4a one name at the per-name cap: 254 <p N>",
            Box::new(move |name| format!("<p {}>", name(0)).repeat(at_cap)),
        ),
        (
            "C4b two names at the per-name cap each: 254 <p N1 N2>",
            Box::new(move |name| format!("<p {} {}>", name(0), name(1)).repeat(at_cap)),
        ),
        (
            "C4c one name at the per-name cap by end-tag scans: 250 <span>, </N> x 2",
            Box::new(|name| format!("{}{}", "<span>".repeat(250), format!("</{}>", name(0)).repeat(2))),
        ),
        (
            "C4c2 five names by end-tag scans, to the total cap: 250 <span>, </N1> ... </N5>",
            Box::new(|name| {
                let mut s = "<span>".repeat(250);
                for k in 0..5 {
                    let _ = write!(s, "</{}>", name(k));
                }
                s
            }),
        ),
        (
            "C4d 38 <span> of the same 16 names, to the total cap",
            Box::new(|name| {
                let names: Vec<String> = (0..16).map(name).collect();
                format!("<span {}>", names.join(" ")).repeat(38)
            }),
        ),
        (
            "C4e one name at 320, then 10 <b N=i> compared and rebuilt once",
            Box::new(|name| {
                let n = name(0);
                format!("{}<p>{}</p><p>x", format!("<p {n}>").repeat(160), hot_bold(&n, 10))
            }),
        ),
        (
            "C4f Noah's Ark at the per-name edge: 19 <b N=i>",
            Box::new(|name| format!("<p>{}", hot_bold(&name(0), 19))),
        ),
        (
            "C4g 10 <b> of the same 8 names",
            Box::new(|name| {
                let names: Vec<String> = (0..8).map(name).collect();
                (0..10).fold(String::from("<p>"), |mut s, i| {
                    s.push_str("<b");
                    for n in &names {
                        let _ = write!(s, " {n}={i}");
                    }
                    s.push('>');
                    s
                })
            }),
        ),
        (
            "C4u (information) 250 <span> and 250 </N>: the review's end-scan shape",
            Box::new(|name| format!("{}{}", "<span>".repeat(250), format!("</{}>", name(0)).repeat(250))),
        ),
        (
            "C4u2 (information) 73 <b N=i>: Noah's Ark past the cap",
            Box::new(|name| format!("<p>{}", hot_bold(&name(0), 73))),
        ),
    ]
}

/// The benign views with uncommon names of the B10b design, section 6, B1
/// to B6, as the unit tests build them (`xss_dom.rs`, `dynamic_name_corpus`).
fn benign_dynamic_views() -> Vec<(&'static str, String)> {
    let mut gallery = String::from("<div class=\"gallery\">");
    for i in 0..60 {
        let _ = write!(
            gallery,
            "<img src=\"/img/blank.gif\" alt=\"Photo {i}\" data-src=\"https://cdn.example.invalid/p/{i}.jpg\" \
             data-srcset=\"https://cdn.example.invalid/p/{i}-2x.jpg 2x\" loading=\"lazy\">"
        );
    }
    gallery.push_str("</div>");
    let mut grid = String::from("<ul class=\"grid\">");
    for i in 0..60 {
        let _ = write!(
            grid,
            "<li class=\"product\" data-product-id=\"{i}\" data-price=\"1{i}.99\" data-category=\"tools\">\
             <a href=\"/p/{i}\">Product {i}</a></li>"
        );
    }
    grid.push_str("</ul>");
    let mut page = String::from(
        "<body class=\"bg-light\"><nav class=\"navbar\" aria-label=\"Main navigation\">\
         <button class=\"navbar-toggler\" type=\"button\" data-bs-toggle=\"collapse\" data-bs-target=\"#nav\" \
         aria-controls=\"nav\" aria-expanded=\"false\" aria-label=\"Toggle navigation\">\
         <span class=\"navbar-toggler-icon\"></span></button><div class=\"collapse\" id=\"nav\"><ul class=\"navbar-nav\">",
    );
    for d in 0..3 {
        let _ = write!(
            page,
            "<li class=\"nav-item dropdown\"><a class=\"nav-link dropdown-toggle\" href=\"#\" role=\"button\" \
             data-bs-toggle=\"dropdown\" aria-expanded=\"false\">Menu {d}</a><ul class=\"dropdown-menu\">"
        );
        for j in 0..4 {
            let _ = write!(
                page,
                "<li><a class=\"dropdown-item\" href=\"/m/{d}/{j}\">Item {j}</a></li>"
            );
        }
        page.push_str("</ul></li>");
    }
    page.push_str(
        "</ul></div></nav><button type=\"button\" class=\"btn\" data-bs-toggle=\"modal\" data-bs-target=\"#dlg\">\
         Open</button><div class=\"modal fade\" id=\"dlg\" tabindex=\"-1\" aria-labelledby=\"dlg-title\" \
         aria-hidden=\"true\"><div class=\"modal-dialog\"><div class=\"modal-content\"><div class=\"modal-header\">\
         <h5 class=\"modal-title\" id=\"dlg-title\">Title</h5><button type=\"button\" class=\"btn-close\" \
         data-bs-dismiss=\"modal\" aria-label=\"Close\"></button></div><div class=\"modal-body\">Body</div>\
         <div class=\"modal-footer\"><button type=\"button\" class=\"btn\" data-bs-dismiss=\"modal\">Close</button>\
         </div></div></div></div>",
    );
    let mut ionic = String::from("<ion-list>");
    for i in 0..40 {
        let _ = write!(
            ionic,
            "<ion-item button detail=\"false\"><ion-label>Item {i}</ion-label></ion-item>"
        );
    }
    ionic.push_str("</ion-list>");
    let mut template = String::from("<div id=\"app\">");
    for i in 0..80 {
        let _ = match i % 4 {
            0 => write!(
                template,
                "<button v-on:click=\"pick({i})\" v-bind:class=\"c{i}\">A{i}</button>"
            ),
            1 => write!(template, "<a routerlink=\"/item/{i}\">B{i}</a>"),
            2 => write!(template, "<li ng-click=\"open({i})\" ng-class=\"c{i}\">C{i}</li>"),
            _ => write!(template, "<span ng-click=\"go({i})\">D{i}</span>"),
        };
    }
    template.push_str("</div>");
    let document = format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Shop</title></head>\
         <body>{grid}</body></html>"
    );
    vec![
        ("B1", gallery),
        ("B2", grid),
        ("B3", page),
        ("B4", ionic),
        ("B5", template),
        ("B6", document),
    ]
}

/// Runs per benign view for the single-thread overhead row: enough for a
/// median steady to about one per cent.
const BENIGN_RUNS: usize = 801;

/// The benign B1 to B6 single-thread medians, in thread CPU time, before the
/// shared-name count (A1.9.1): `PRX_B10B_BENIGN_BEFORE`, `B1=123456,B2=…` in
/// nanoseconds, as an earlier run of [`xss_detector_benign_overhead`] on a
/// build without the count printed them.
fn benign_before() -> HashMap<String, u128> {
    std::env::var("PRX_B10B_BENIGN_BEFORE")
        .unwrap_or_default()
        .split(',')
        .filter_map(|pair| pair.split_once('='))
        .filter_map(|(label, ns)| Some((label.trim().to_string(), ns.trim().parse().ok()?)))
        .collect()
}

/// The cost of the shared-name count on benign views (B10b design, Addendum
/// 1, A1.9.1): the single-thread median of the XSS DOM and JS token detectors
/// on B1 to B6, in thread CPU time, interleaved over [`BENIGN_RUNS`] rounds.
/// With `PRX_B10B_BENIGN_BEFORE` set to the medians of a build without the
/// count, it fails unless each view's median rises by at most 2 % or 5 us,
/// whichever is larger.
#[test]
#[ignore = "timing evidence; run in release with --ignored --nocapture"]
fn xss_detector_benign_overhead() -> TestResult {
    let views = benign_dynamic_views();
    println!("load before: {}", load_average());
    let mut times: Vec<Vec<Duration>> = vec![Vec::with_capacity(BENIGN_RUNS); views.len()];
    for _ in 0..BENIGN_RUNS {
        for ((_, view), slot) in views.iter().zip(&mut times) {
            slot.push(detector_pair(view)?.0);
        }
    }
    let before = benign_before();
    let mut failures = Vec::new();
    let mut medians = Vec::new();
    for ((label, view), slot) in views.iter().zip(times) {
        let (min, med) = min_median(slot);
        let (_, decision) = detector_pair(view)?;
        let creations = creations_of(view)?.map_or_else(
            || "n/a".to_string(),
            |(total, hottest)| format!("{total} (hottest bucket {hottest})"),
        );
        medians.push(format!("{label}={}", med.as_nanos()));
        let compared = before.get(*label).map_or_else(String::new, |&was| {
            let now = med.as_nanos();
            let allowed = (was / 50).max(5_000);
            if now > was.saturating_add(allowed) {
                failures.push(format!("{label}: {now} ns > {was} ns + {allowed} ns"));
            }
            format!(
                ", before {was} ns, change {} ns",
                i128::try_from(now).unwrap_or(i128::MAX) - i128::try_from(was).unwrap_or(0)
            )
        });
        println!(
            "  {label}: {min:>10.3?} / {med:>10.3?}, {} bytes, {decision}, creations {creations}{compared}",
            view.len()
        );
    }
    println!("medians: {}", medians.join(","));
    println!("load after: {}", load_average());
    if failures.is_empty() {
        Ok(())
    } else {
        println!("FAILED:\n  {}", failures.join("\n  "));
        Err(format!("{} views over the overhead allowance", failures.len()).into())
    }
}

/// The parser's shared name table under concurrent calls (B10b design,
/// section 7.2 and Addendum 1, A1.6). At 1, 2, 4 and 8 threads, up to the
/// host's performance cores, and at 12 for information when the host has 12
/// cores, each thread runs the XSS DOM and JS token detectors 15 times on its
/// view; the worst thread's min / median, in wall time.
///
/// - C5: the thread's own names filling the creation cap to the edge the
///   gate admits, 64 to a `<span>`, fragment only; admitted.
/// - C4a to C4g, and C4u and C4u2 for information: the shapes of Addendum 1
///   (A1.6 and A1.9.7), each run twice, with names every thread shares and
///   with each thread's own.
///
/// Rows C1 to C3 and criterion 1 of section 7.2 are kept outside the
/// repository until the disclosure decision of the design's section 10.
///
/// It fails unless every criterion holds, on the worst thread's medians, at
/// the thread counts up to the performance cores:
/// 2. sharing names costs a call at most
///    0.51 ms + 1 024 x (t - 1) x 0.16 us more than its own names: 0.67,
///    0.99 and 1.66 ms at 2, 4 and 8 threads, for C4a to C4g;
/// 3. at 8 threads every row takes at most 4.8 ms;
///
/// and C4u and C4u2 must be declined.
#[test]
#[ignore = "timing evidence; run in release with --ignored --nocapture"]
fn xss_detector_concurrent_shared_names() -> TestResult {
    const KIB16: usize = 16 * 1024;
    let cores = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    let performance = performance_cores();
    let counts: Vec<usize> = [1usize, 2, 4, 8]
        .into_iter()
        .filter(|&t| t <= performance.max(1))
        .collect();
    let mut runs = counts.clone();
    if cores >= 12 {
        runs.push(12);
    }
    let most = runs.iter().copied().max().unwrap_or(1);
    let per_cap = names_at_cap(CREATIONS_PER_ATTRIBUTE);
    let started = Instant::now();
    let names = random_names(per_cap * most, 0x5EED_0B11)?;
    println!(
        "{} names generated in {:?}; {cores} cores, {performance} performance cores; load: {}",
        names.len(),
        started.elapsed(),
        load_average()
    );
    let own = |t: usize| names.get(t * per_cap..(t + 1) * per_cap).unwrap_or_default().to_vec();
    let mut rows: Vec<(String, Vec<String>)> = vec![(
        "C5 own names, the creation cap's edge, fragment".to_string(),
        (0..most).map(|t| span_names("", &own(t), KIB16)).collect(),
    )];
    // (index of the shared row, index of the own row) of each Addendum 1 row.
    let mut pairs = Vec::new();
    for (label, make) in addendum1_rows() {
        let shared = make(&|k| hot_name("sh", k));
        let owned: Vec<String> = (0..most).map(|t| make(&|k| hot_name(&format!("{t:02}"), k))).collect();
        pairs.push((label, rows.len(), rows.len() + 1));
        rows.push((format!("{label}, shared"), vec![shared]));
        rows.push((format!("{label}, own"), owned));
    }
    let mut failures = Vec::new();
    for (label, views) in &rows {
        let view = views.first().map(String::as_str).unwrap_or_default();
        let (_, decision) = detector_pair(view)?;
        let creations = creations_of(view)?.map_or_else(
            || "n/a".to_string(),
            |(total, hottest)| format!("{total} (hottest bucket {hottest})"),
        );
        println!(
            "  {label}: {} bytes, {decision}, name creations {creations}",
            view.len()
        );
        if label.starts_with("C4u") && decision == Decision::Parsed {
            failures.push(format!("{label}: admitted, must be declined"));
        }
    }
    // (thread count, row index) -> (min, median) of the worst thread.
    let mut table: HashMap<(usize, usize), (Duration, Duration)> = HashMap::new();
    for &t in &runs {
        for (i, (label, views)) in rows.iter().enumerate() {
            let (min, med) = concurrent_pairs(views, t);
            println!("  {t:>2} thread(s)  {min:>10.3?} / {med:>10.3?}  {label}");
            table.insert((t, i), (min, med));
        }
    }
    let med = |t: usize, i: usize| table.get(&(t, i)).map_or(Duration::MAX, |m| m.1);
    let ms = Duration::from_micros;
    let allowance = |t: usize| {
        let ops_per_name = 2 * NAME_CREATIONS_PER_NAME_CAP;
        let extra = u64::try_from(ops_per_name * (t - 1) * 160).unwrap_or(u64::MAX);
        ms(510) + Duration::from_nanos(extra)
    };
    for &t in &counts {
        for (label, shared, owned) in &pairs {
            if label.starts_with("C4u") {
                continue;
            }
            let extra = med(t, *shared).saturating_sub(med(t, *owned));
            if extra > allowance(t) {
                failures.push(format!(
                    "criterion 2, {t} threads, {label}: shared - own {extra:.3?} > {:.3?}",
                    allowance(t)
                ));
            }
        }
    }
    if counts.contains(&8) {
        for (i, (label, _)) in rows.iter().enumerate() {
            if med(8, i) > ms(4_800) {
                failures.push(format!("criterion 3, 8 threads, {label}: {:?} > 4.8ms", med(8, i)));
            }
        }
    }
    println!("shared - own per row, worst thread's medians (criterion 2 allowance):");
    for (label, shared, owned) in &pairs {
        println!(
            "  {label}: {}",
            runs.iter()
                .map(|&t| format!(
                    "{t}: {:.3?} ({:.2?})",
                    med(t, *shared).saturating_sub(med(t, *owned)),
                    allowance(t)
                ))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    println!("load after: {}", load_average());
    if failures.is_empty() {
        println!("criteria 2 and 3 hold");
        Ok(())
    } else {
        println!("FAILED:\n  {}", failures.join("\n  "));
        Err(format!("{} criteria failed", failures.len()).into())
    }
}
