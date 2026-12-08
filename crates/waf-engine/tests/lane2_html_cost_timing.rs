//! Release-build timings of the V1 CS-01 inputs, as evidence only.
//!
//! Not a regression test: it asserts nothing about time, because a timing
//! assertion would depend on the machine. It prints the median header-phase
//! cost of the audit's inputs through a real `WafEngine` built from the shipped
//! `configs/default.toml` with CRS loaded, plus a breakdown by lane, so a run
//! before and after a change can be compared side by side. Run it with
//!
//! ```text
//! cargo test --release -p waf-engine --test lane2_html_cost_timing -- \
//!     --ignored --nocapture --test-threads=1
//! ```
//!
//! The inputs are the audit's (`verify/poc-v1/v1_cs01.rs`): seven request
//! headers of 16 KiB each, holding plain text, nested `<div>`, or nested `<div>`
//! ending in `<template>`.

#![allow(clippy::print_stdout)]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use waf_common::config::{AppConfig, load_config};
use waf_common::{HostConfig, RequestCtx};
use waf_engine::checks::content_security::{
    ContentInspectionState, ContentSecuritySubsystem, InspectionScope, RuntimeContentSecurityConfig,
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

fn shipped_config() -> Result<AppConfig, Box<dyn std::error::Error>> {
    // CRS and rule files are resolved relative to the working directory.
    std::env::set_current_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."))?;
    Ok(load_config("configs/default.toml")?)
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
    let cs = RuntimeContentSecurityConfig::compile(&cfg.content_security)?;
    let mut lane2_off_src = cfg.content_security.clone();
    lane2_off_src.enabled = false;
    let cs_off = RuntimeContentSecurityConfig::compile(&lane2_off_src)?;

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

    let inputs: [(&str, Vec<(String, String)>); 6] = [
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
        // The costliest markup the pre-scan admits: 256 start tags that the
        // adoption agency algorithm grows to 8,260 elements per parse.
        ("7 x adoption agency, 256 tags ", header_set(&adoption(128)?)),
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
    ];
    println!("one Html::parse_fragment, median of {RUNS} runs; start tags = what the pre-scan counts");
    for (label, input) in &shapes {
        let mut t = Vec::new();
        for _ in 0..RUNS {
            let started = Instant::now();
            let html = scraper::Html::parse_fragment(input);
            let nodes = html.tree.nodes().count();
            t.push(started.elapsed());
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
        println!(
            "  {label:<40}: {:>12?} ({} bytes, {start_tags} start tags, {elements} elements)",
            median(t),
            input.len()
        );
    }
    Ok(())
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
