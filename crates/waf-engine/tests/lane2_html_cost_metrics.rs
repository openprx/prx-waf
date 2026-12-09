//! The audit's V1 CS-01 inputs through the whole engine, with the reason
//! each one is degraded read back from the budget-event counters.
//!
//! One test, alone in its binary: `waf_common::metrics` is a process-global
//! registry, so a second test recording into it at the same time would change
//! the counts this one asserts. The engine is built from the shipped
//! `configs/default.toml` with the OWASP CRS loaded, and every request carries
//! a benign browser `User-Agent` besides the audit's seven 16 KiB fields. The
//! Lane 2 clock never moves, so the deadline cannot change which views run and
//! the counts are the same on any machine; the deadline has its own tests.
//!
//! Before the work bound, six of the seven fields of each request were
//! admitted (the seventh, the `User-Agent` with the browser value folded on,
//! is just over 16 KiB) and handed to the XSS DOM detector's HTML parser, 16 KiB
//! being within its byte backstop, until the request's parses ran out: 150 to
//! 230 ms of tree building per request.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use waf_common::config::{AppConfig, load_config};
use waf_common::metrics::{self, MetricsConfig};
use waf_common::{HostConfig, RequestCtx, WafAction};
use waf_engine::checks::content_security::Lane2Clock;
use waf_engine::{RuntimeContentSecurityConfig, WafEngine, WafEngineConfig};
use waf_storage::Database;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BROWSER_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
                          (KHTML, like Gecko) Chrome/120.0 Safari/537.36";

/// The audit's seven header fields. `user-agent` is the eighth line: the
/// browser value, folded after the payload exactly as the gateway folds a
/// repeated name.
const ATTACK_HEADERS: [&str; 7] = [
    "cookie",
    "user-agent",
    "referer",
    "x-forwarded-for",
    "x-real-ip",
    "x-original-url",
    "x-forwarded-host",
];

/// The audit's builder (`verify/poc-v1/v1_cs01.rs`).
fn fill(unit: &str, suffix: &str, cap: usize) -> String {
    let mut s = String::new();
    while s.len() + unit.len() + suffix.len() <= cap {
        s.push_str(unit);
    }
    s.push_str(suffix);
    s
}

fn shipped_config() -> Result<AppConfig, Box<dyn std::error::Error>> {
    // CRS and rule files are resolved relative to the working directory.
    std::env::set_current_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."))?;
    Ok(load_config("configs/default.toml")?)
}

fn build_engine(cfg: &AppConfig) -> Result<WafEngine, Box<dyn std::error::Error>> {
    let mut content_security = RuntimeContentSecurityConfig::compile(&cfg.content_security)?;
    let frozen = Instant::now();
    content_security.lane2_clock = Lane2Clock::from_fn(move || frozen);
    content_security.lane1_clock = Lane2Clock::from_fn(move || frozen);
    let db = Arc::new(Database::connect_lazy_for_tests()?);
    Ok(WafEngine::new(
        db,
        WafEngineConfig {
            content_security,
            owasp: cfg.owasp.clone(),
            audit_log: cfg.audit_log.clone(),
            ..WafEngineConfig::default()
        },
    ))
}

/// One header-phase request carrying `value` in each of the seven fields.
fn request(value: &str) -> RequestCtx {
    let mut headers: HashMap<String, String> = ATTACK_HEADERS
        .iter()
        .map(|h| ((*h).to_string(), value.to_string()))
        .collect();
    if let Some(ua) = headers.get_mut("user-agent") {
        ua.push_str(", ");
        ua.push_str(BROWSER_UA);
    }
    request_with(headers)
}

fn request_with(headers: HashMap<String, String>) -> RequestCtx {
    RequestCtx {
        req_id: "lane2-html-cost-metrics".into(),
        client_ip: std::net::IpAddr::from([203, 0, 113, 9]),
        client_port: 0,
        method: "GET".into(),
        host: "shop.example".into(),
        port: 80,
        path: "/index.html".into(),
        query: String::new(),
        headers,
        body_preview: Bytes::new(),
        content_length: 0,
        is_tls: false,
        host_config: Arc::new(HostConfig {
            code: "h1".into(),
            host: "shop.example".into(),
            guard_status: true,
            ..HostConfig::default()
        }),
        geo: None,
    }
}

/// `prxwaf_budget_events_total{subsystem, limit}`, read back from the
/// exposition.
fn budget_event(subsystem: &str, limit: &str) -> Result<u64, Box<dyn std::error::Error>> {
    let text = metrics::encode().ok_or("metrics are not initialised")??;
    let series = format!(r#"prxwaf_budget_events_total{{subsystem="{subsystem}",limit="{limit}"}} "#);
    let line = text
        .lines()
        .find_map(|line| line.strip_prefix(series.as_str()))
        .ok_or_else(|| format!("no series {series}"))?;
    Ok(line.trim().parse()?)
}

/// The Lane 2 counters a V1 input can move.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Counts {
    /// `lane2_budget/field_input_bytes`: a field over the input cap of its
    /// scope, refused before any of the lane's work.
    fields_refused: u64,
    /// `lane2_detector/input_cap`: a view one detector declined. The SQL and
    /// shell AST detectors' size caps count here too, so on its own it does
    /// not say the HTML pre-scan declined anything.
    views_declined: u64,
    /// `lane2_budget/html_parse_attempts`: an HTML parse refused because the
    /// phase's parses were used up, which only happens when views were parsed.
    parses_refused: u64,
}

impl Counts {
    fn read() -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self {
            fields_refused: budget_event("lane2_budget", "field_input_bytes")?,
            views_declined: budget_event("lane2_detector", "input_cap")?,
            parses_refused: budget_event("lane2_budget", "html_parse_attempts")?,
        })
    }

    const fn since(self, before: Self) -> Self {
        Self {
            fields_refused: self.fields_refused - before.fields_refused,
            views_declined: self.views_declined - before.views_declined,
            parses_refused: self.parses_refused - before.parses_refused,
        }
    }
}

/// Run one header phase and return its decision, whether it was degraded, and
/// how far it moved the counters.
async fn header_phase(
    engine: &WafEngine,
    mut ctx: RequestCtx,
) -> Result<(WafAction, bool, Counts), Box<dyn std::error::Error>> {
    let before = Counts::read()?;
    let mut state = engine.new_content_inspection_state();
    let decision = engine.inspect_with_state(&mut ctx, &mut state).await;
    Ok((decision.action, state.is_degraded(), Counts::read()?.since(before)))
}

#[tokio::test]
async fn v1_inputs_complete_with_a_degrade_reason() -> TestResult {
    assert!(
        metrics::init(&MetricsConfig::default()),
        "no other test in this binary may initialise the global registry"
    );
    let cfg = shipped_config()?;
    let engine = build_engine(&cfg)?;
    assert!(engine.owasp_check().rule_count() > 100, "CRS is loaded");

    // The audit's inputs: every field is refused by Lane 2 before any of its
    // work, as a 16 KiB header field is over the 8 KiB header-scope cap. The
    // request is degraded and allowed (none of it is an attack); Lane 1 and
    // CRS still read every byte.
    for (label, value) in [
        ("7 x 16 KiB plain text", fill("hello world ", "", 16 * 1024)),
        ("7 x 16 KiB nested <div>", fill("<div>", "", 16 * 1024)),
        (
            "7 x 16 KiB nested <div> + <template>",
            fill("<div>", "<template>", 16 * 1024),
        ),
    ] {
        let (action, degraded, moved) = header_phase(&engine, request(&value)).await?;
        assert!(matches!(action, WafAction::Allow), "{label}: {action:?}");
        assert!(degraded, "{label}: degraded");
        assert_eq!(
            moved,
            Counts {
                fields_refused: 7,
                views_declined: 0,
                parses_refused: 0,
            },
            "{label}: each of the seven fields is refused, and nothing else ran"
        );
    }

    // The same nested markup in fields within the header-scope cap (7 KiB, so
    // the folded `User-Agent` fits too): the fields are admitted, and the tag
    // pre-scan declines every view of them before it is parsed, so the
    // phase's three HTML parses are never used up. The request is degraded,
    // because a declined view has no Lane 2 XSS coverage (B10 review F3).
    // Before any cap the first three views were parsed at about 8 ms each
    // and the rest refused for want of parses; without the pre-scan the
    // parse-work budget would now stop each of the first three.
    let (action, degraded, moved) = header_phase(&engine, request(&fill("<div>", "<template>", 7 * 1024))).await?;
    assert!(matches!(action, WafAction::Allow), "7 KiB nested: {action:?}");
    assert_eq!(moved.fields_refused, 0, "7 KiB nested: every field admitted");
    assert_eq!(moved.parses_refused, 0, "7 KiB nested: no view was parsed");
    assert!(
        moved.views_declined >= 7,
        "7 KiB nested: at least one declined view per field, got {moved:?}"
    );
    assert!(
        degraded,
        "7 KiB nested: a declined view is counted and degrades the request"
    );

    // Review round 2, R2-1, in a header within every pre-scan cap (B10 fix
    // round 3): the parse-work meter declines the view, and the decline is
    // counted where the pre-scan's are, as `lane2_detector/input_cap`. The
    // SQL and shell detectors' size caps count there too, so the R2-1 header
    // is compared with the same bytes and tokens built on `<q>`, which is not
    // a formatting element and parses cheaply.
    let mut moved_by = Vec::new();
    for tag in ["q", "b"] {
        let mut markup = String::from("<body><p>");
        for i in 0..64 {
            write!(markup, "<{tag}")?;
            for a in 0..30 {
                write!(markup, " a{a:x}")?;
            }
            write!(markup, " x={i:x}>")?;
        }
        markup.push_str(&"<p>x".repeat(190));
        let (_, _, moved) = header_phase(
            &engine,
            request_with(HashMap::from([
                ("user-agent".to_string(), BROWSER_UA.to_string()),
                ("referer".to_string(), markup),
            ])),
        )
        .await?;
        assert_eq!(
            (moved.fields_refused, moved.parses_refused),
            (0, 0),
            "<{tag}>: admitted and parsed, got {moved:?}"
        );
        moved_by.push(moved.views_declined);
    }
    let [control, r2_1] = moved_by.as_slice() else {
        return Err("two header phases".into());
    };
    assert!(
        r2_1 > control,
        "R2-1 header: the meter's decline is counted, {r2_1} views declined against {control} for <q>"
    );

    // Control: a typical browser request moves no counter and is not
    // degraded.
    let (action, degraded, moved) = header_phase(
        &engine,
        request_with(HashMap::from([
            ("user-agent".to_string(), BROWSER_UA.to_string()),
            ("cookie".to_string(), "sid=7f3a9c2b1e; theme=dark; cart=3".to_string()),
            (
                "referer".to_string(),
                "https://shop.example/category/shoes?page=2".to_string(),
            ),
        ])),
    )
    .await?;
    assert!(matches!(action, WafAction::Allow), "typical: {action:?}");
    assert!(!degraded, "typical: not degraded");
    assert_eq!(
        moved,
        Counts {
            fields_refused: 0,
            views_declined: 0,
            parses_refused: 0,
        },
        "typical: no reason counted"
    );
    Ok(())
}
