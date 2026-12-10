//! CRS CPU time per MiB of request body, the figure the CRS body budget's
//! `[owasp] body_deadline_ms_per_mib` is sized from (B56, design §8.2). A
//! measurement, not a gate: ignored by default, and meaningful only in a
//! release build.
//!
//! ```text
//! CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
//!   cargo test --release -p waf-engine --test crs_body_cost_timing -- --ignored --nocapture
//! ```
//!
//! Each shape is a 1 MiB request body inspected as the gateway inspects it:
//! the header phase, then 64 KiB windows with the gateway's 4 KiB overlap, on
//! one state, with the shipped CRS, and with the Lane 1 detectors and Lane 2
//! off.
//! The CPU time is the budget's own charge: the thread CPU time of every body
//! window's CRS evaluation, read from the request's inspection state, with a
//! budget armed but far too large to be reached. It is divided by the bytes
//! the CRS was given, overlap included, which is the unit the budget's
//! per-MiB allowance counts. Wall time is printed beside it for reference.
//!
//! The benign shapes size the default: three times the worst of them,
//! rounded up to 100 ms. The crafted shapes look for a body that costs more
//! per byte than benign traffic; the budget exists to refuse such a body past
//! its rate, so they do not size it.
//! A second pass runs every shape under the shipped keys and counts the
//! refusals: none is expected for a benign shape. The load average and the
//! core count are printed with the figures.
#![allow(clippy::print_stdout)]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use waf_common::config::load_config;
use waf_common::{
    DEFAULT_CRS_BODY_DEADLINE_MS, DEFAULT_CRS_BODY_DEADLINE_MS_PER_MIB, HostConfig, OwaspConfig, RequestCtx,
};
use waf_engine::engine::BodyWindow;
use waf_engine::{RuntimeContentSecurityConfig, WafEngine, WafEngineConfig};
use waf_storage::Database;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type AnyError = Box<dyn std::error::Error>;

const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;
const WINDOW: usize = 64 * KIB;
const OVERLAP: usize = 4 * KIB;
const RUNS: usize = 15;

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

const ASCII_WORDS: [&str; 16] = [
    "the",
    "quarterly",
    "report",
    "shows",
    "steady",
    "growth",
    "across",
    "all",
    "regions",
    "and",
    "the",
    "team",
    "agreed",
    "to",
    "review",
    "budgets",
];

const CJK: [&str; 8] = ["日本語", "テキスト", "中文", "内容", "東京", "検索", "漢字", "한국어"];

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % 1_000_003).unwrap_or(0)
    }

    fn pick<'a>(&mut self, words: &[&'a str]) -> &'a str {
        let at = self.next() % words.len().max(1);
        words.get(at).copied().unwrap_or("x")
    }
}

/// About `len` bytes of words from `words`, joined by `sep`, cut on a
/// character boundary.
fn text(rng: &mut Rng, words: &[&str], sep: &str, len: usize) -> String {
    let mut out = String::with_capacity(len + 16);
    while out.len() < len {
        out.push_str(rng.pick(words));
        out.push_str(sep);
    }
    while out.len() > len || !out.is_char_boundary(out.len()) {
        out.pop();
    }
    out
}

/// `text` percent-encoded as a form value: unreserved bytes kept, a blank as
/// `+`, everything else `%XX`.
fn form_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len() * 3);
    for byte in text.bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(char::from(byte)),
            b' ' => out.push('+'),
            _ => {
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}

/// One measured body shape.
struct Shape {
    name: &'static str,
    benign: bool,
    content_type: String,
    body: Bytes,
}

/// JSON records whose `note` is `note(rng)`, to about `MIB` bytes.
fn json_records(rng: &mut Rng, note: impl Fn(&mut Rng) -> String) -> String {
    let mut json = String::with_capacity(MIB + KIB);
    json.push_str("{\"items\":[");
    let mut index = 0usize;
    while json.len() < MIB - KIB {
        if index > 0 {
            json.push(',');
        }
        let note = note(rng);
        let _ = write!(
            json,
            "{{\"id\":{index},\"name\":\"user {index}\",\"email\":\"user{index}@example.com\",\"active\":true,\
             \"tags\":[\"alpha\",\"beta\"],\"note\":\"{note}\"}}"
        );
        index += 1;
    }
    json.push_str("]}");
    json
}

/// Multipart text fields whose values are `value(rng)`, to about `MIB` bytes.
fn multipart(rng: &mut Rng, value: impl Fn(&mut Rng) -> String) -> String {
    let mut body = String::with_capacity(MIB + KIB);
    let mut index = 0usize;
    while body.len() < MIB - KIB {
        let value = value(rng);
        let _ = write!(
            body,
            "------b56\r\nContent-Disposition: form-data; name=\"field{index}\"\r\n\r\n{value}\r\n"
        );
        index += 1;
    }
    body.push_str("------b56--\r\n");
    body
}

fn shapes() -> Vec<Shape> {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut out = Vec::new();
    let mut add = |name: &'static str, benign: bool, content_type: &str, body: String| {
        out.push(Shape {
            name,
            benign,
            content_type: content_type.to_owned(),
            body: Bytes::from(body.into_bytes()),
        });
    };

    // ── Benign ──────────────────────────────────────────────────────────────
    let body = json_records(&mut rng, |rng| text(rng, &ASCII_WORDS, " ", 200));
    add("json-ascii", true, "application/json", body);
    let body = json_records(&mut rng, |rng| text(rng, &WORDS, " ", 200));
    add("json-unicode-prose", true, "application/json", body);
    let body = json_records(&mut rng, |rng| text(rng, &WORDS, " ", 4000));
    add("json-unicode-long-strings", true, "application/json", body);
    let mut form = String::new();
    for index in 0.. {
        if form.len() >= MIB - KIB {
            break;
        }
        let value = form_encode(&text(&mut rng, &ASCII_WORDS, " ", 1000));
        let _ = write!(form, "{}field{index}={value}", if index == 0 { "" } else { "&" });
    }
    add("form-ascii", true, "application/x-www-form-urlencoded", form);
    let mut form = String::new();
    for index in 0.. {
        if form.len() >= MIB - KIB {
            break;
        }
        let value = form_encode(&text(&mut rng, &WORDS, " ", 1000));
        let _ = write!(form, "{}field{index}={value}", if index == 0 { "" } else { "&" });
    }
    add("form-unicode", true, "application/x-www-form-urlencoded", form);
    let body = multipart(&mut rng, |rng| text(rng, &WORDS, " ", 4000));
    add(
        "multipart-unicode-fields",
        true,
        "multipart/form-data; boundary=----b56",
        body,
    );
    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?><feed>");
    let mut index = 0usize;
    while xml.len() < MIB - KIB {
        let title = text(&mut rng, &WORDS, " ", 60);
        let summary = text(&mut rng, &WORDS, " ", 400);
        let _ = write!(
            xml,
            "<entry id=\"{index}\" lang=\"de\"><title>{title}</title><summary>{summary}</summary></entry>"
        );
        index += 1;
    }
    xml.push_str("</feed>");
    add("xml-unicode", true, "application/xml", xml);
    add("text-ascii", true, "text/plain", text(&mut rng, &ASCII_WORDS, " ", MIB));
    add(
        "text-unicode-prose",
        true,
        "text/plain",
        text(&mut rng, &WORDS, " ", MIB),
    );

    // ── Crafted: the densest per byte found ─────────────────────────────────
    let mut json = String::from("{");
    let mut index = 0usize;
    while json.len() < MIB - 16 {
        let _ = write!(json, "{}\"k{index}\":\"v\"", if index == 0 { "" } else { "," });
        index += 1;
    }
    json.push('}');
    add("json-many-short-members", false, "application/json", json);
    let body = json_records(&mut rng, |rng| text(rng, &CJK, "", 200));
    add("json-cjk-no-blanks", false, "application/json", body);
    let mut form = String::new();
    let mut index = 0usize;
    while form.len() < MIB - 16 {
        let _ = write!(form, "{}a{index}=1", if index == 0 { "" } else { "&" });
        index += 1;
    }
    add(
        "form-many-short-params",
        false,
        "application/x-www-form-urlencoded",
        form,
    );
    let body = multipart(&mut rng, |_| "v".to_owned());
    add(
        "multipart-many-tiny-parts",
        false,
        "multipart/form-data; boundary=----b56",
        body,
    );
    let mut xml = String::from("<?xml version=\"1.0\"?><r>");
    let mut index = 0usize;
    while xml.len() < MIB - KIB {
        let _ = write!(xml, "<e a=\"1\" b=\"2\" c=\"3\" d=\"{index}\"/>");
        index += 1;
    }
    xml.push_str("</r>");
    add("xml-many-attributes", false, "application/xml", xml);
    add("text-cjk-no-blanks", false, "text/plain", text(&mut rng, &CJK, "", MIB));
    let punct: String = "'\"();<>-= ".chars().cycle().take(MIB).collect();
    add("text-punctuation", false, "text/plain", punct);
    out
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// An engine from the shipped `configs/default.toml`, Lane 2 off, the CRS
/// body budget set to `owasp`, on the real inspection clocks.
fn engine(owasp: OwaspConfig) -> Result<WafEngine, AnyError> {
    std::env::set_current_dir(repo_root())?;
    let mut cfg = load_config("configs/default.toml")?;
    cfg.content_security.enabled = false;
    let content_security = RuntimeContentSecurityConfig::compile(&cfg.content_security)?;
    assert!(
        !content_security.lane1_cpu_clock.is_wall(),
        "the thread CPU clock must be readable"
    );
    let engine = WafEngine::new(
        Arc::new(Database::connect_lazy_for_tests()?),
        WafEngineConfig {
            content_security,
            owasp,
            ..WafEngineConfig::default()
        },
    );
    assert!(
        engine.owasp_check().rule_count() > 100,
        "the shipped CRS must be loaded"
    );
    Ok(engine)
}

/// The shipped host with the Lane 1 detectors off: only the CRS is measured.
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

fn request(shape: &Shape, n: usize) -> RequestCtx {
    let headers = HashMap::from([
        ("host".to_owned(), "example.com".to_owned()),
        (
            "user-agent".to_owned(),
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36".to_owned(),
        ),
        ("accept".to_owned(), "application/json, text/plain, */*".to_owned()),
        ("content-type".to_owned(), shape.content_type.clone()),
        ("content-length".to_owned(), shape.body.len().to_string()),
    ]);
    let [_, _, high, low] = u32::try_from(n).unwrap_or(u32::MAX).to_be_bytes();
    RequestCtx {
        req_id: format!("b56t-{n}"),
        client_ip: IpAddr::from([198, 18, high, low]),
        client_port: 0,
        method: "POST".into(),
        host: "example.com".into(),
        port: 80,
        path: "/api/import".into(),
        query: String::new(),
        headers,
        body_preview: Bytes::new(),
        content_length: u64::try_from(shape.body.len()).unwrap_or(u64::MAX),
        is_tls: false,
        host_config: host(),
        geo: None,
    }
}

/// One request's body, window by window as the gateway hands it over: the
/// CRS CPU time charged, the bytes the CRS was given, the wall time of the
/// windows, how many windows did not allow the request, and how many of those
/// were the budget's refusal. Every window is inspected whatever an earlier
/// one decided: this measures cost.
async fn inspect(engine: &WafEngine, shape: &Shape, n: usize) -> (Duration, u64, Duration, usize, usize) {
    let mut state = engine.new_content_inspection_state();
    let mut ctx = request(shape, n);
    let mut not_allowed = usize::from(!engine.inspect_with_state(&mut ctx, &mut state).await.is_allowed());
    let mut refused = 0usize;
    let started = Instant::now();
    let mut pos = 0usize;
    while pos < shape.body.len() {
        let start = pos.saturating_sub(OVERLAP);
        let end = (pos + WINDOW).min(shape.body.len());
        ctx.body_preview = shape.body.slice(start..end);
        pos = end;
        let decision = engine
            .inspect_body_window(
                &mut ctx,
                &mut state,
                BodyWindow {
                    offset: u64::try_from(start).unwrap_or(u64::MAX),
                },
            )
            .await;
        if !decision.is_allowed() {
            not_allowed += 1;
            let rule = decision.result.as_ref().and_then(|r| r.rule_id.as_deref());
            refused += usize::from(rule == Some("CRS-LIMIT-001"));
        }
    }
    (
        state.crs_body_spent(),
        state.crs_body_bytes(),
        started.elapsed(),
        not_allowed,
        refused,
    )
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

/// Milliseconds per MiB of `bytes`.
fn per_mib(time: Duration, bytes: u64) -> f64 {
    #[allow(clippy::cast_precision_loss)]
    let mib = bytes as f64 / 1_048_576.0;
    time.as_secs_f64() * 1000.0 / mib
}

/// `(min, median, max)` of `values`.
fn spread(values: &mut [f64]) -> (f64, f64, f64) {
    values.sort_by(f64::total_cmp);
    let at = |i: usize| values.get(i).copied().unwrap_or(f64::NAN);
    (at(0), at(values.len() / 2), at(values.len().saturating_sub(1)))
}

#[tokio::test]
#[ignore = "a release-build measurement, run by hand"]
async fn crs_cpu_time_per_mib_of_body() -> TestResult {
    let measuring = engine(OwaspConfig {
        body_deadline_ms: 10_000,
        body_deadline_ms_per_mib: 60_000,
        ..OwaspConfig::default()
    })?;
    let shipped = engine(OwaspConfig::default())?;
    let shapes = shapes();
    let cores = std::thread::available_parallelism().map_or(0, std::num::NonZero::get);
    println!("B56T\tcores {cores}\truns {RUNS}\tload before {}", load_average());
    println!(
        "B56T\tclass\tshape\tbody_bytes\tinspected_bytes\tcpu_ms_per_mib min/median/max\twall_ms_per_mib median\t\
         not_allowed\tshipped_refusals"
    );
    let mut n = 0usize;
    let mut benign_worst = 0.0_f64;
    let mut benign_refusals = 0usize;
    for shape in &shapes {
        let (mut cpu, mut wall) = (Vec::new(), Vec::new());
        let (mut inspected, mut not_allowed) = (0u64, 0usize);
        for _ in 0..RUNS {
            n += 1;
            let (spent, bytes, elapsed, blocked, refused) = inspect(&measuring, shape, n).await;
            assert_eq!(refused, 0, "{}: the measuring budget must not be reached", shape.name);
            cpu.push(per_mib(spent, bytes));
            wall.push(per_mib(elapsed, bytes));
            inspected = bytes;
            not_allowed += blocked;
        }
        let mut shipped_refusals = 0usize;
        for _ in 0..RUNS {
            n += 1;
            shipped_refusals += inspect(&shipped, shape, n).await.4;
        }
        let (low, median, high) = spread(&mut cpu);
        let (_, wall_median, _) = spread(&mut wall);
        if shape.benign {
            benign_worst = benign_worst.max(high);
            benign_refusals += shipped_refusals;
        }
        println!(
            "B56T\t{}\t{}\t{}\t{inspected}\t{low:.0}/{median:.0}/{high:.0}\t{wall_median:.0}\t{not_allowed}\t{shipped_refusals}",
            if shape.benign { "benign" } else { "crafted" },
            shape.name,
            shape.body.len(),
        );
    }
    let suggested = (benign_worst * 3.0 / 100.0).ceil() * 100.0;
    println!(
        "B56T\tbenign worst (max of {RUNS} runs) {benign_worst:.0} ms/MiB; 3x rounded up to 100 ms: {suggested:.0} \
         ms/MiB; shipped {DEFAULT_CRS_BODY_DEADLINE_MS} ms + {DEFAULT_CRS_BODY_DEADLINE_MS_PER_MIB} ms/MiB refused \
         {benign_refusals} benign request(s)"
    );
    println!("B56T\tload after {}", load_average());
    Ok(())
}
