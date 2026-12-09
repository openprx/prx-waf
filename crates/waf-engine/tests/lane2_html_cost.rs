//! Lane 2 work bound (audit V1, CS-01) through the whole engine.
//!
//! Every case runs a real `WafEngine` built from the shipped
//! `configs/default.toml` with the OWASP CRS loaded and a benign browser
//! `User-Agent`. The Lane 2 clock is injected: the deadline cases use one that
//! jumps a second on every read, so the deadline has always passed by the
//! first check, and the controls use one that never moves, so the deadline
//! can never cut them short however slow the build is. No assertion here
//! depends on how fast the machine is.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use waf_common::config::{AppConfig, load_config};
use waf_common::{DefenseConfig, HostConfig, RequestCtx, WafAction, WafDecision};
use waf_engine::checks::content_security::{
    ContentInspectionState, ContentSecuritySubsystem, ContentVerdict, InspectionScope, Lane2Clock,
    RuntimeContentSecurityConfig, SemanticAction, SemanticVerdict,
};
use waf_engine::engine::BodyWindow;
use waf_engine::{WafEngine, WafEngineConfig};
use waf_storage::Database;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BROWSER_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
                          (KHTML, like Gecko) Chrome/120.0 Safari/537.36";

fn shipped_config() -> Result<AppConfig, Box<dyn std::error::Error>> {
    // CRS and rule files are resolved relative to the working directory.
    std::env::set_current_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."))?;
    Ok(load_config("configs/default.toml")?)
}

/// A clock that reads one second later on every call.
fn jumping_clock() -> Lane2Clock {
    let base = Instant::now();
    let reads = Arc::new(AtomicU64::new(0));
    Lane2Clock::from_fn(move || base + Duration::from_secs(reads.fetch_add(1, Ordering::SeqCst)))
}

/// A clock that never moves.
fn frozen_clock() -> Lane2Clock {
    let frozen = Instant::now();
    Lane2Clock::from_fn(move || frozen)
}

fn compile(cfg: &AppConfig, mode: &str, clock: Lane2Clock) -> Result<RuntimeContentSecurityConfig, String> {
    let mut source = cfg.content_security.clone();
    source.enforcement_mode = mode.to_string();
    source.rollout_bps = 10_000;
    let mut cs = RuntimeContentSecurityConfig::compile(&source)?;
    cs.lane2_clock = clock;
    cs.lane1_clock = frozen_clock();
    Ok(cs)
}

fn build_engine(cfg: &AppConfig, cs: RuntimeContentSecurityConfig) -> Result<WafEngine, Box<dyn std::error::Error>> {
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

fn host(lane1: bool) -> Arc<HostConfig> {
    Arc::new(HostConfig {
        code: "h1".into(),
        host: "example.com".into(),
        guard_status: true,
        defense_config: DefenseConfig {
            sqli: lane1,
            xss: lane1,
            rce: lane1,
            dir_traversal: lane1,
            ..DefenseConfig::default()
        },
        ..HostConfig::default()
    })
}

fn request(host: Arc<HostConfig>, query: &str, headers: &[(&str, &str)], body: &[u8]) -> RequestCtx {
    let mut map: HashMap<String, String> = headers
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    map.insert("user-agent".into(), BROWSER_UA.into());
    if !body.is_empty() {
        map.insert("content-length".into(), body.len().to_string());
    }
    RequestCtx {
        req_id: "lane2-html-cost".into(),
        client_ip: std::net::IpAddr::from([203, 0, 113, 9]),
        client_port: 0,
        method: if body.is_empty() { "GET" } else { "POST" }.into(),
        host: "example.com".into(),
        port: 80,
        path: "/search".into(),
        query: query.into(),
        headers: map,
        body_preview: Bytes::copy_from_slice(body),
        content_length: u64::try_from(body.len()).unwrap_or(u64::MAX),
        is_tls: false,
        host_config: host,
        geo: None,
    }
}

fn rule_id(decision: &WafDecision) -> Option<&str> {
    decision.result.as_ref().and_then(|r| r.rule_id.as_deref())
}

/// Audit V1, CS-01, design point 3: when the Lane 2 deadline passes, the rest
/// of Lane 2 is skipped and the request is degraded, while Lane 1 and CRS
/// still decide, in `log_only` and in `enforce` mode.
#[tokio::test]
async fn lane1_and_crs_still_decide_after_the_lane2_deadline() -> TestResult {
    let cfg = shipped_config()?;
    let sqli = "id=1%27%20UNION%20SELECT%20username%2Cpassword%20FROM%20users--";
    for mode in ["log_only", "enforce"] {
        let engine = build_engine(&cfg, compile(&cfg, mode, jumping_clock())?)?;

        // Lane 1 off for this host: the injection reaches Lane 2, whose deadline
        // has passed by its first check, and CRS still blocks it.
        let mut ctx = request(host(false), sqli, &[], b"");
        let mut state = engine.new_content_inspection_state();
        let crs = engine.inspect_with_state(&mut ctx, &mut state).await;
        assert!(
            matches!(crs.action, WafAction::Block { .. }),
            "{mode}: CRS must still block, got {crs:?}"
        );
        assert!(
            rule_id(&crs).is_some_and(|id| id.starts_with("CRS-")),
            "{mode}: the block is CRS's, got {:?}",
            rule_id(&crs)
        );
        // The header phase is charged at most its slice (B10 fix round 2), so
        // it is the slice that passes here; the rest is the body's.
        assert!(state.lane2_header_deadline_expired(), "{mode}: the header slice passed");
        assert!(
            !state.lane2_deadline_expired(),
            "{mode}: the request-wide deadline did not"
        );
        assert!(state.is_degraded(), "{mode}: and the request is degraded");

        // Lane 1 on: it vetoes before Lane 2 is reached.
        let mut ctx = request(host(true), sqli, &[], b"");
        let mut state = engine.new_content_inspection_state();
        let lane1 = engine.inspect_with_state(&mut ctx, &mut state).await;
        assert!(
            matches!(lane1.action, WafAction::Block { .. }),
            "{mode}: Lane 1 must still block, got {lane1:?}"
        );

        // A benign request is allowed; only Lane 2 was cut short.
        let mut ctx = request(host(true), "q=shoes&page=2", &[], b"");
        let mut state = engine.new_content_inspection_state();
        let benign = engine.inspect_with_state(&mut ctx, &mut state).await;
        assert!(
            matches!(benign.action, WafAction::Allow),
            "{mode}: a benign request passes, got {benign:?}"
        );
        assert!(state.lane2_header_deadline_expired() && state.is_degraded(), "{mode}");
        assert!(
            !state.lane2_deadline_expired(),
            "{mode}: the request-wide deadline did not"
        );

        // The body phase spends the rest of the deadline before its first
        // detector, and CRS still reads the body.
        let body = br#"{"q":"1' UNION SELECT username,password FROM users--"}"#;
        let mut ctx = request(host(false), "", &[("content-type", "application/json")], body);
        let mut state = engine.new_content_inspection_state();
        let _ = engine.inspect_with_state(&mut ctx, &mut state).await;
        let in_body = engine
            .inspect_body_window(&mut ctx, &mut state, BodyWindow { offset: 0 })
            .await;
        assert!(
            matches!(in_body.action, WafAction::Block { .. }),
            "{mode}: CRS still blocks the body, got {in_body:?}"
        );
        assert!(state.lane2_deadline_expired(), "{mode}");
    }
    Ok(())
}

/// The shipped config's Lane 2 verdict on one header-scope or body request,
/// on a clock that never moves.
fn verdict(
    sub: &ContentSecuritySubsystem,
    ctx: &RequestCtx,
    scope: InspectionScope,
) -> Result<SemanticVerdict, Box<dyn std::error::Error>> {
    let mut state = ContentInspectionState::new(sub.config().budget);
    if scope == InspectionScope::Body {
        let _ = sub.evaluate_scoped(ctx, InspectionScope::Header, &mut state);
    }
    match sub.evaluate_scoped(ctx, scope, &mut state) {
        ContentVerdict::Semantic(v) => Ok(v),
        other => Err(format!("expected a Lane 2 verdict, got {other:?}").into()),
    }
}

fn rule_keys(v: &SemanticVerdict) -> Vec<&'static str> {
    let mut keys: Vec<&'static str> = v.signals.iter().map(|s| s.rule_key).collect();
    keys.sort_unstable();
    keys.dedup();
    keys
}

/// Benign controls: ordinary HTML and JSON fields keep the Lane 2 verdicts they
/// had before the work bound, and so does an XSS payload inside the caps.
/// Every expectation here also holds at the commit before this change.
#[test]
fn benign_html_and_json_fields_keep_their_lane2_verdicts() -> TestResult {
    let cfg = shipped_config()?;
    let sub = ContentSecuritySubsystem::with_config(compile(&cfg, "log_only", frozen_clock())?);
    let json = [("content-type", "application/json")];
    let form = [("content-type", "application/x-www-form-urlencoded")];
    let mut article = String::new();
    for i in 0..64 {
        write!(
            article,
            "<h2 id='s{i}'>Section {i}</h2><p>Lorem ipsum <a href='/p/{i}'>dolor</a> sit <b>amet</b>, \
             consectetur <i>adipiscing</i> elit.</p><ul><li>one</li><li>two</li></ul>"
        )?;
    }

    // A typical browser request: nothing to report.
    let typical = request(
        host(true),
        "q=running+shoes&page=2",
        &[
            ("referer", "https://example.com/category/shoes?page=1"),
            ("cookie", "sid=7f3a9c2b1e; theme=dark; cart=3"),
        ],
        b"",
    );
    let v = verdict(&sub, &typical, InspectionScope::Header)?;
    assert!(v.signals.is_empty() && !v.degraded, "typical request: {v:?}");
    assert_eq!(v.recommendation, SemanticAction::None);

    // Small benign HTML in JSON and in a form, and a 514-element article in
    // JSON: no signal. The article was degraded before this change and still
    // is: its 10 KiB leaf runs past `max_tokens_per_view`.
    for (label, headers, body, degraded) in [
        (
            "html in json",
            &json[..],
            br#"{"name":"Alice","bio":"<p>Hello <b>world</b>, see <a href=\"https://example.com/\">my site</a></p>"}"#
                .to_vec(),
            false,
        ),
        (
            "html in form",
            &form[..],
            b"comment=%3Cp%3ENice+%3Ca+href%3D%22https%3A%2F%2Fexample.com%22%3Epost%3C%2Fa%3E%3C%2Fp%3E".to_vec(),
            false,
        ),
        (
            "json fields",
            &json[..],
            br#"{"user":{"id":42,"tags":["a","b"],"active":true},"items":[{"sku":"X-1","qty":2}]}"#.to_vec(),
            false,
        ),
        (
            "article in json",
            &json[..],
            serde_json::to_vec(&serde_json::json!({ "title": "Post", "html": article }))?,
            true,
        ),
    ] {
        let ctx = request(host(true), "", headers, &body);
        let v = verdict(&sub, &ctx, InspectionScope::Body)?;
        assert!(v.signals.is_empty(), "{label}: {:?}", rule_keys(&v));
        assert_eq!(v.degraded, degraded, "{label}: degraded");
        assert_eq!(v.recommendation, SemanticAction::None, "{label}");
    }

    // An XSS payload in a JSON field, inside every cap: the DOM construct and
    // the JS token both still fire, as before. Lane 1 is off for this host,
    // because its XSS regex would veto the request before Lane 2 runs.
    let attack = br#"{"bio":"<img src=x onerror=alert(document.cookie)>"}"#;
    let ctx = request(host(false), "", &json, attack);
    let v = verdict(&sub, &ctx, InspectionScope::Body)?;
    let keys = rule_keys(&v);
    assert!(
        keys.contains(&"xss.event_handler") && keys.contains(&"xss.js_exfil"),
        "xss in json: {keys:?}"
    );
    assert_eq!(v.recommendation, SemanticAction::Block, "xss in json");
    assert!(!v.degraded, "xss in json");
    Ok(())
}

/// A clock that moves `step` on every read until it is frozen, then stays
/// where it is: the header phase looks slow and the body phase free.
struct HeaderOnlyTime {
    base: Instant,
    step_us: u64,
    offset_us: Arc<AtomicU64>,
    stepping: Arc<std::sync::atomic::AtomicBool>,
}

impl HeaderOnlyTime {
    fn new(step: Duration) -> Self {
        Self {
            base: Instant::now(),
            step_us: u64::try_from(step.as_micros()).unwrap_or(u64::MAX),
            offset_us: Arc::new(AtomicU64::new(0)),
            stepping: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        }
    }

    fn clock(&self) -> Lane2Clock {
        let (base, step_us) = (self.base, self.step_us);
        let (offset, stepping) = (Arc::clone(&self.offset_us), Arc::clone(&self.stepping));
        Lane2Clock::from_fn(move || {
            let step = if stepping.load(Ordering::SeqCst) { step_us } else { 0 };
            base + Duration::from_micros(offset.fetch_add(step, Ordering::SeqCst))
        })
    }

    fn freeze(&self) {
        self.stepping.store(false, Ordering::SeqCst);
    }
}

/// B10 review F2: the header phase may spend only its own slice of the Lane 2
/// deadline, so expensive header fields cannot starve the body. Two headers of
/// markup the parse-work budget admits (255 nested `<div>` and a handler), and
/// a clock that runs 6 ms per read while the header phase is inspected, past
/// the whole 5 ms deadline in one detector call: the header phase stops, it is
/// charged only its slice (fix rounds 2 and 3), and the body's XSS is still
/// scored. Before the slice existed, the header phase spent the whole deadline
/// and the body ran no Lane 2 at all; charged in full, it still does.
#[test]
fn expensive_headers_cannot_starve_the_body() -> TestResult {
    let cfg = shipped_config()?;
    let markup = format!("{}<img src=x onerror=id()>", "<div>".repeat(255));
    let headers = [("referer", markup.as_str()), ("x-forwarded-for", markup.as_str())];
    let body = br#"{"bio":"<img src=x onerror=alert(document.cookie)>"}"#;
    for mode in ["log_only", "enforce"] {
        let time = HeaderOnlyTime::new(Duration::from_millis(6));
        let sub = ContentSecuritySubsystem::with_config(compile(&cfg, mode, time.clock())?);
        // Lane 1 is off for this host: its XSS regex would veto the body
        // before Lane 2 runs.
        let mut map: Vec<(&str, &str)> = headers.to_vec();
        map.push(("content-type", "application/json"));
        let ctx = request(host(false), "", &map, body);
        let mut state = ContentInspectionState::new(sub.config().budget);

        let header = sub.evaluate_scoped(&ctx, InspectionScope::Header, &mut state);
        assert!(
            matches!(header, ContentVerdict::Semantic(ref v) if v.degraded),
            "{mode}: the header phase stops and is degraded, got {header:?}"
        );
        assert!(
            !state.lane2_deadline_expired(),
            "{mode}: the request-wide deadline is not spent by the header phase"
        );

        time.freeze();
        let ContentVerdict::Semantic(body_verdict) = sub.evaluate_scoped(&ctx, InspectionScope::Body, &mut state)
        else {
            return Err(format!("{mode}: expected a Lane 2 body verdict").into());
        };
        let keys = rule_keys(&body_verdict);
        assert!(
            keys.contains(&"xss.event_handler") && keys.contains(&"xss.js_exfil"),
            "{mode}: the body XSS is still scored: {keys:?}"
        );
        assert_eq!(body_verdict.recommendation, SemanticAction::Block, "{mode}");
    }
    Ok(())
}

/// `<body><p>`, then 64 `<{tag}>` of 31 attributes, 189 `<p>x` and an inert
/// handler: 7.9 KiB, within the header-scope field cap and every pre-scan
/// cap. With `b`, review round 2's R2-1 (every `<p>x` reconstructs the 64
/// formatting elements); with `q`, which is not a formatting element, the
/// same bytes and tokens parse cheaply.
fn header_markup(tag: &str) -> Result<String, std::fmt::Error> {
    let mut markup = String::from("<body><p>");
    for i in 0..64 {
        write!(markup, "<{tag}")?;
        for a in 0..30 {
            write!(markup, " a{a:x}")?;
        }
        write!(markup, " x={i:x}>")?;
    }
    markup.push_str(&"<p>x".repeat(189));
    markup.push_str("<img src=x onerror=id()>");
    Ok(markup)
}

/// Review round 2, R2-1, in a header. At 12cd704 the fragment parse and its
/// document reparse took about 49 ms in the header phase; the parse-work
/// meter declines it. The clock never moves, so only the meter can stop the
/// parse: the header view yields no XSS signal although its handler is
/// detected in the cheap control, the request-wide deadline is untouched, and
/// the body's XSS is still scored. (The header verdict is degraded either way:
/// 2 048 attributes are past the view's token cap.) Lane 1 is off for this
/// host, because its XSS regex would veto the body before Lane 2 runs.
#[test]
fn header_reconstruction_is_declined() -> TestResult {
    let cfg = shipped_config()?;
    let sub = ContentSecuritySubsystem::with_config(compile(&cfg, "enforce", frozen_clock())?);
    let body = br#"{"bio":"<img src=x onerror=id()>"}"#;
    for (tag, declined) in [("q", false), ("b", true)] {
        let markup = header_markup(tag)?;
        assert!(markup.len() < 8 * 1024, "<{tag}>: within the header-scope field cap");
        let ctx = request(
            host(false),
            "",
            &[("referer", markup.as_str()), ("content-type", "application/json")],
            body,
        );
        let mut state = ContentInspectionState::new(sub.config().budget);

        let ContentVerdict::Semantic(header) = sub.evaluate_scoped(&ctx, InspectionScope::Header, &mut state) else {
            return Err(format!("<{tag}>: expected a Lane 2 header verdict").into());
        };
        assert_eq!(
            rule_keys(&header).contains(&"xss.event_handler"),
            !declined,
            "<{tag}>: the handler is found only if the view is parsed: {:?}",
            rule_keys(&header)
        );
        assert!(header.degraded, "<{tag}>: degraded");
        assert!(
            !state.lane2_header_deadline_expired() && !state.lane2_deadline_expired(),
            "<{tag}>: the clock never moves, so no deadline passed"
        );

        let ContentVerdict::Semantic(body_verdict) = sub.evaluate_scoped(&ctx, InspectionScope::Body, &mut state)
        else {
            return Err(format!("<{tag}>: expected a Lane 2 body verdict").into());
        };
        assert!(
            rule_keys(&body_verdict).contains(&"xss.event_handler"),
            "<{tag}>: the body XSS is still scored: {:?}",
            rule_keys(&body_verdict)
        );
    }
    Ok(())
}
