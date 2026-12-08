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
    ContentInspectionState, ContentSecuritySubsystem, InspectionScope, PreprocessCtx, Provenance,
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

/// One call of the XSS DOM detector and the JS token detector after it, as
/// they are registered, on one body view: the most one view can spend between
/// two Lane 2 deadline checks. Returns the time and whether the DOM detector
/// admitted the view (a declined view degrades the request; nothing else does
/// on a fresh request state).
fn detector_pair(text: &str) -> (Duration, bool) {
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
    let started = Instant::now();
    let a = dom.detect(&view, &ctx, &mut st);
    let b = js.detect(&view, &ctx, &mut st);
    let took = started.elapsed();
    std::hint::black_box((a, b));
    (took, !st.is_degraded())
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
        // The adoption agency at the clone-work cap, alone and combined with
        // the formatting-work cap and the end-tag cap.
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
    // Over the formatting-work cap, then the costliest shapes within it:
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
    println!("XSS DOM + JS token detector, one body view, median of {RUNS} runs");
    for (label, input) in &shapes {
        let mut t = Vec::new();
        let mut admitted = false;
        for _ in 0..RUNS {
            let (took, ok) = detector_pair(input);
            t.push(took);
            admitted = ok;
        }
        let start_tags = input
            .as_bytes()
            .windows(2)
            .filter(|w| matches!(w, [b'<', next] if next.is_ascii_alphabetic()))
            .count();
        println!(
            "  {label:<44}: {:>12?} ({} bytes, {start_tags} start tags, {})",
            median(t),
            input.len(),
            if admitted { "admitted" } else { "declined" }
        );
    }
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
