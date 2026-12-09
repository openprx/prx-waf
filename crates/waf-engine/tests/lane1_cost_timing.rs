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
//! the decision.
//!
//! - Header phase, every corpus unit at the default envelope: a 16 KiB query,
//!   a 16 KiB cookie, then the scanned headers grown until the header scope,
//!   decoded copies included, is just within `max_header_scan_bytes`.
//! - The same units uncapped (`max_header_scan_bytes = 0`, `deadline_ms = 0`):
//!   a 64 KiB query, a 32 KiB cookie and six 32 KiB headers.
//! - One 64 KiB body window, after a typical header phase.
//! - A later body window after a clean header phase at the envelope, against
//!   the same window on a fresh state, which scans the header scope again.
//! - The audit's V1 inputs.
//! - D8: one 64 KiB JSON or XML body window after a typical header phase, on
//!   benign documents and on the shapes whose members rendering is largest per
//!   byte. Lane 1 alone renders the members itself (no engine feed); the
//!   engine renders them in its structured-body feed.
#![allow(clippy::print_stdout)]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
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

/// The named units of the design's §2.1 table, built without a random
/// generator: three fixed repetitions and three targeted grammars written out
/// as one period each.
fn units() -> Vec<(&'static str, String)> {
    let unit = |name: &'static str, period: &str| (name, period.to_string());
    vec![
        unit("caf-mix", "Caf\u{e9}=a.b1,a/b2:c.d3 ' or '' <a x=1 on "),
        unit("rce-head-spam", "=a.b1,a/b2:c.d3"),
        unit(
            "prose",
            "The quick brown fox jumps over the lazy dog; union members or staff may select a plan. ",
        ),
        unit("t-dollar-paren", "$(a.b c/d e=f g,h $(x y z) $(.( $( q r"),
        unit("t-nc", "nc  a.b c/d -e;ncat x y -l\nNC  z -x nc\u{e9} q -\u{e9} "),
        unit(
            "t-svg",
            "<svg a=1 b=2 c d=e f <math g h=i <SVG j k <svg\u{e9} l m < svg n o ",
        ),
        unit(
            "cjk-prose",
            "\u{6570}\u{636e}union\u{67e5}\u{8be2}select\u{8868}\u{683c}or\u{548c}and\u{4e2d}\u{6587} ",
        ),
    ]
}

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

/// Everything one block prints for one request.
struct Bench<'a> {
    rt: &'a tokio::runtime::Runtime,
    engine: &'a WafEngine,
    lane1: &'a ContentSecuritySubsystem,
    seed: u32,
}

impl Bench<'_> {
    const fn next_seed(&mut self) -> u32 {
        self.seed += 1;
        self.seed
    }

    /// Lane 1 alone, header phase, on a fresh state.
    fn lane1_header(&mut self, query: &str, headers: &[(String, String)]) -> (Duration, String) {
        let mut t = Vec::new();
        let mut last = String::new();
        for _ in 0..RUNS {
            let ctx = request(self.next_seed(), query, headers, b"");
            let mut st = ContentInspectionState::new(self.lane1.config().budget);
            let started = Instant::now();
            let v = self.lane1.evaluate_scoped(&ctx, InspectionScope::Header, &mut st);
            t.push(started.elapsed());
            last = verdict_name(&v);
        }
        (median(t), last)
    }

    /// The engine, header phase.
    fn engine_header(&mut self, query: &str, headers: &[(String, String)]) -> (Duration, String) {
        let mut t = Vec::new();
        let mut last = String::new();
        for _ in 0..RUNS {
            let mut ctx = request(self.next_seed(), query, headers, b"");
            let mut st = self.engine.new_content_inspection_state();
            let started = Instant::now();
            let d = self.rt.block_on(self.engine.inspect_with_state(&mut ctx, &mut st));
            t.push(started.elapsed());
            last = d
                .result
                .and_then(|r| r.rule_id)
                .unwrap_or_else(|| format!("{:?}", d.action));
        }
        (median(t), last)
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
        let mut t = Vec::new();
        let mut last = String::new();
        for _ in 0..RUNS {
            // The header phase sees no body, as in the gateway.
            let seed = self.next_seed();
            let mut st = ContentInspectionState::new(self.lane1.config().budget);
            if after_header {
                let head = request(seed, query, headers, b"");
                let _ = self.lane1.evaluate_scoped(&head, InspectionScope::Header, &mut st);
            }
            let ctx = request(seed, query, headers, body);
            let before = st.lane1_scanned_bytes();
            let started = Instant::now();
            let v = self.lane1.evaluate_scoped(&ctx, InspectionScope::Body, &mut st);
            t.push(started.elapsed());
            let after = st.lane1_scanned_bytes();
            last = format!(
                "{}, window scanned header {} B, body {} B",
                verdict_name(&v),
                after.0 - before.0,
                after.1 - before.1
            );
        }
        (median(t), last)
    }

    /// The engine, one body window after its header phase.
    fn engine_window(&mut self, query: &str, headers: &[(String, String)], body: &[u8]) -> (Duration, String) {
        let mut t = Vec::new();
        let mut last = String::new();
        for _ in 0..RUNS {
            // The header phase sees no body, as in the gateway.
            let mut ctx = request(self.next_seed(), query, headers, b"");
            let mut st = self.engine.new_content_inspection_state();
            let _ = self.rt.block_on(self.engine.inspect_with_state(&mut ctx, &mut st));
            ctx.body_preview = Bytes::copy_from_slice(body);
            ctx.content_length = u64::try_from(body.len()).unwrap_or(u64::MAX);
            ctx.method = "POST".into();
            let started = Instant::now();
            let d = self.rt.block_on(
                self.engine
                    .inspect_body_window(&mut ctx, &mut st, BodyWindow { offset: 0 }),
            );
            t.push(started.elapsed());
            last = d
                .result
                .and_then(|r| r.rule_id)
                .unwrap_or_else(|| format!("{:?}", d.action));
        }
        (median(t), last)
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
    };

    println!("load before: {}", load());
    println!(
        "median of {RUNS}; envelope max_header_scan_bytes = {budget}, deadline_ms = {}",
        source.lane1.deadline_ms
    );

    println!("\n== header phase at the default envelope ==");
    let mut envelopes = Vec::new();
    for (name, unit) in units() {
        let (query, headers, bytes) = at_envelope(&probe, &unit, budget);
        let (lane1, lane1_v) = bench.lane1_header(&query, &headers);
        let (engine_t, engine_v) = bench.engine_header(&query, &headers);
        println!(
            "{name:15} scope {bytes:>7} B | Lane 1 {lane1:>12?} ({lane1_v}) | engine {engine_t:>12?} ({engine_v})"
        );
        println!(
            "{:15} per detector: {}",
            "",
            per_detector(&request(0, &query, &headers, b""))
        );
        envelopes.push((name, unit, query, headers));
    }

    println!("\n== header phase uncapped (max_header_scan_bytes = 0, deadline_ms = 0) ==");
    for (name, unit) in units() {
        let (query, headers) = uncapped(&unit);
        bench.lane1 = &lane1_uncapped;
        bench.engine = &engine_uncapped;
        let (lane1, lane1_v) = bench.lane1_header(&query, &headers);
        let (engine_t, engine_v) = bench.engine_header(&query, &headers);
        bench.lane1 = &lane1_only;
        bench.engine = &engine;
        let (shipped_t, shipped_v) = bench.engine_header(&query, &headers);
        println!(
            "{name:15} Lane 1 {lane1:>12?} ({lane1_v}) | engine {engine_t:>12?} ({engine_v}) | engine at the \
             default envelope {shipped_t:>12?} ({shipped_v})"
        );
    }

    println!("\n== one 64 KiB body window after a typical header phase ==");
    for (name, unit) in units() {
        let body = format!("q={}", repeat_to(&unit, 64 * KIB - 2));
        let headers = vec![(
            "content-type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        )];
        let (lane1, lane1_v) = bench.lane1_window("page=2", &headers, body.as_bytes(), true);
        let (engine_t, engine_v) = bench.engine_window("page=2", &headers, body.as_bytes());
        println!("{name:15} Lane 1 {lane1:>12?} ({lane1_v}) | engine {engine_t:>12?} ({engine_v})");
    }

    println!("\n== a later 64 KiB body window, header scope at the envelope ==");
    let body = repeat_to(
        "{\"id\":12345,\"name\":\"Widget v2\",\"tags\":[\"a\",\"b\"]},",
        64 * KIB,
    );
    for (name, _, query, mut headers) in envelopes {
        headers.push(("content-type".to_string(), "application/json".to_string()));
        let (after, after_v) = bench.lane1_window(&query, &headers, body.as_bytes(), true);
        let (fresh, fresh_v) = bench.lane1_window(&query, &headers, body.as_bytes(), false);
        let (engine_t, engine_v) = bench.engine_window(&query, &headers, body.as_bytes());
        println!(
            "{name:15} Lane 1 after a clean header phase {after:>12?} ({after_v}) | on a fresh state \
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
        let headers = vec![("content-type".to_string(), (*content_type).to_string())];
        let (lane1, lane1_v) = bench.lane1_window("page=2", &headers, body, true);
        let (engine_t, engine_v) = bench.engine_window("page=2", &headers, body);
        println!("{name:25} Lane 1 {lane1:>12?} ({lane1_v}) | engine {engine_t:>12?} ({engine_v})");
    }

    println!("\nload after: {}", load());
    Ok(())
}
