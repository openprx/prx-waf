//! B53 D8: Lane 1 reads the members of a JSON or XML body as delimited
//! values, `name=value&name=value`, the shape it already reads for an
//! urlencoded form, under `body(json-members)` and `body(xml-members)`.
//!
//! Every case runs a real `WafEngine` built from the shipped
//! `configs/default.toml` with the CRS loaded, frozen Lane 1 and Lane 2
//! clocks, a browser `User-Agent`, and the body cut the way the gateway cuts
//! it: 64 KiB windows with a 4 KiB overlap, one inspection state per request.
//! The tests that read the metrics registry take [`SERIAL`].

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use waf_common::config::{AppConfig, load_config};
use waf_common::metrics::{self, MetricsConfig};
use waf_common::{DefenseConfig, HostConfig, RequestCtx, WafAction, WafDecision};
use waf_engine::checks::content_security::Lane2Clock;
use waf_engine::engine::BodyWindow;
use waf_engine::{RuntimeContentSecurityConfig, WafEngine, WafEngineConfig};
use waf_storage::Database;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type AnyError = Box<dyn std::error::Error>;

const BROWSER_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
                          (KHTML, like Gecko) Chrome/120.0 Safari/537.36";

/// The gateway's inspection window and overlap.
const WINDOW: usize = 64 * 1024;
const OVERLAP: usize = 4 * 1024;

/// Backslash, built at run time so no tool can fold a JSON escape in this
/// file into the character it stands for.
const BS: char = '\x5c';

const XML: Option<&str> = Some("application/xml");
const JSON: Option<&str> = Some("application/json");

/// Held by every test that reads the metrics registry.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn shipped_config() -> Result<AppConfig, AnyError> {
    std::env::set_current_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."))?;
    Ok(load_config("configs/default.toml")?)
}

fn frozen_clock() -> Lane2Clock {
    let frozen = Instant::now();
    Lane2Clock::from_fn(move || frozen)
}

fn shipped_engine() -> Result<WafEngine, AnyError> {
    let _ = metrics::init(&MetricsConfig::default());
    let cfg = shipped_config()?;
    let mut content_security = RuntimeContentSecurityConfig::compile(&cfg.content_security)?;
    content_security.lane2_clock = frozen_clock();
    content_security.lane1_clock = frozen_clock();
    let db = Arc::new(Database::connect_lazy_for_tests()?);
    let engine = WafEngine::new(
        db,
        WafEngineConfig {
            content_security,
            owasp: cfg.owasp.clone(),
            audit_log: cfg.audit_log,
            ..WafEngineConfig::default()
        },
    );
    assert!(engine.owasp_check().rule_count() > 100, "the CRS is loaded");
    Ok(engine)
}

fn host(owasp_set: bool) -> Arc<HostConfig> {
    Arc::new(HostConfig {
        code: "h1".into(),
        host: "example.com".into(),
        guard_status: true,
        defense_config: DefenseConfig {
            owasp_set,
            ..DefenseConfig::default()
        },
        ..HostConfig::default()
    })
}

fn body_ctx(host: &Arc<HostConfig>, content_type: Option<&str>, window: &[u8], declared: usize) -> RequestCtx {
    let mut headers = HashMap::from([("user-agent".to_string(), BROWSER_UA.to_string())]);
    if let Some(content_type) = content_type {
        headers.insert("content-type".to_string(), content_type.to_string());
    }
    RequestCtx {
        req_id: "lane1-structured-members".into(),
        client_ip: std::net::IpAddr::from([203, 0, 113, 9]),
        client_port: 0,
        method: "POST".into(),
        host: "example.com".into(),
        port: 80,
        path: "/api/v1/items".into(),
        query: String::new(),
        headers,
        body_preview: Bytes::copy_from_slice(window),
        content_length: u64::try_from(declared).unwrap_or(u64::MAX),
        is_tls: false,
        host_config: Arc::clone(host),
        geo: None,
    }
}

/// The gateway's windows over `body`: `(offset, bytes)`.
fn gateway_windows(body: &[u8]) -> Vec<(usize, &[u8])> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() || out.is_empty() {
        let start = pos.saturating_sub(OVERLAP);
        let end = (pos + WINDOW).min(body.len());
        out.push((start, body.get(start..end).unwrap_or_default()));
        pos = end;
    }
    out
}

/// What the engine decided for a whole body.
#[derive(Debug)]
struct Verdict {
    action: WafAction,
    rule: String,
    detail: String,
}

impl Verdict {
    fn of(decision: WafDecision) -> Self {
        let (rule, detail) = decision.result.map_or_else(
            || ("-".to_string(), String::new()),
            |result| (result.rule_id.unwrap_or(result.rule_name), result.detail),
        );
        Self {
            action: decision.action,
            rule,
            detail,
        }
    }

    const fn blocked(&self) -> bool {
        matches!(self.action, WafAction::Block { status: 403, .. })
    }

    const fn allowed(&self) -> bool {
        matches!(self.action, WafAction::Allow)
    }

    /// Blocked by Lane 1's command-injection rules reading `label`.
    fn rce_in(&self, label: &str) -> bool {
        self.blocked() && self.rule.starts_with("RCE-") && self.detail.ends_with(&format!("detected in {label}"))
    }
}

/// A `POST` of `body` to `host`.
async fn drive(engine: &WafEngine, host: &Arc<HostConfig>, content_type: Option<&str>, body: &[u8]) -> Verdict {
    drive_request(engine, &body_ctx(host, content_type, b"", body.len()), body).await
}

/// The header phase of `request` (no body), then `body` window by window on
/// one state, as the gateway runs a request. The first decision that is not
/// `Allow`.
async fn drive_request(engine: &WafEngine, request: &RequestCtx, body: &[u8]) -> Verdict {
    let mut state = engine.new_content_inspection_state();
    let mut head = request.clone();
    let decision = engine.inspect_with_state(&mut head, &mut state).await;
    if !matches!(decision.action, WafAction::Allow) {
        return Verdict::of(decision);
    }
    for (offset, window) in gateway_windows(body) {
        let mut ctx = RequestCtx {
            body_preview: Bytes::copy_from_slice(window),
            ..request.clone()
        };
        let offset = u64::try_from(offset).unwrap_or(u64::MAX);
        let decision = engine
            .inspect_body_window(&mut ctx, &mut state, BodyWindow { offset })
            .await;
        if !matches!(decision.action, WafAction::Allow) {
            return Verdict::of(decision);
        }
    }
    Verdict::of(WafDecision::allow())
}

/// Run every case and fail once, naming each case whose outcome was wrong.
async fn expect(engine: &WafEngine, host: &Arc<HostConfig>, cases: &[(&str, Option<&str>, String, &str)]) {
    let mut wrong = Vec::new();
    for (label, content_type, body, location) in cases {
        let verdict = drive(engine, host, *content_type, body.as_bytes()).await;
        let ok = if location.is_empty() {
            verdict.allowed()
        } else {
            verdict.rce_in(location)
        };
        if !ok {
            wrong.push(format!("{label}: {verdict:?}"));
        }
    }
    assert!(wrong.is_empty(), "unexpected outcome for {wrong:#?}");
}

/// Every `structured_body` series of the exposition, summed.
fn structured_signals() -> Result<u64, AnyError> {
    let text = metrics::encode().ok_or("metrics are not initialised")??;
    let mut sum = 0;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(r#"prxwaf_budget_events_total{subsystem="structured_body","#)
            && let Some(value) = rest.rsplit(' ').next()
        {
            sum += value.parse::<u64>()?;
        }
    }
    Ok(sum)
}

/// The XML twin of a JSON-escaped `;id`: the separator written as a
/// character reference, which only an XML parser turns back into `;`.
fn xml_separator_cases() -> Vec<(&'static str, Option<&'static str>, String, &'static str)> {
    vec![
        (
            "X6 text node",
            XML,
            "<?xml version=\"1.0\"?><req><host>127.0.0.1&#59;id</host></req>".to_string(),
            "body(xml-members)",
        ),
        (
            "X6 attribute",
            XML,
            "<?xml version=\"1.0\"?><req host=\"127.0.0.1&#59;id\"/>".to_string(),
            "body(xml-members)",
        ),
        (
            "X6 hex reference, text/xml",
            Some("text/xml"),
            "<req><host>127.0.0.1&#x3b;id</host></req>".to_string(),
            "body(xml-members)",
        ),
        (
            "X6 sniffed, no type",
            None,
            "<req><host>127.0.0.1&#59;id</host></req>".to_string(),
            "body(xml-members)",
        ),
    ]
}

/// T-D8.1: a character reference cannot hide a command separator in a text
/// node or an attribute.
#[tokio::test]
async fn xml_references_cannot_hide_a_command_separator() -> TestResult {
    let engine = shipped_engine()?;
    expect(&engine, &host(true), &xml_separator_cases()).await;
    Ok(())
}

/// The line-break forms of B53 Addendum 1 (A1.1): a JSON-escaped or XML
/// character-referenced line break between a value and a command, which only
/// the members rendering ends at the value's boundary.
fn line_break_cases() -> Vec<(String, Option<&'static str>, String, &'static str)> {
    let n = format!("{BS}n");
    let a1 = format!("{{\"host\":\"127.0.0.1{n}id\"}}");
    let mut decoys = String::new();
    for i in 0..600 {
        decoys.push_str("\"f");
        decoys.push_str(&i.to_string());
        decoys.push_str("\":\"x\",");
    }
    let json = |label: &str, content_type: Option<&'static str>, body: String| {
        (label.to_string(), content_type, body, "body(json-members)")
    };
    let xml = |label: &str, body: &str| {
        (
            label.to_string(),
            XML,
            format!("<?xml version=\"1.0\"?>{body}"),
            "body(xml-members)",
        )
    };
    vec![
        json("A1 application/json", JSON, a1.clone()),
        json("A1 text/plain", Some("text/plain"), a1.clone()),
        json("A1 no type", None, a1),
        json("A5 \\u000a", JSON, format!("{{\"host\":\"127.0.0.1{BS}u000aid\"}}")),
        json("J3 \\r\\n", JSON, format!("{{\"host\":\"127.0.0.1{BS}r{n}id\"}}")),
        json(
            "J1 a key after it",
            JSON,
            format!("{{\"host\":\"127.0.0.1{n}id\",\"port\":\"80\"}}"),
        ),
        json(
            "J2 an array element",
            JSON,
            format!("{{\"hosts\":[\"127.0.0.1{n}id\",\"10.0.0.2\"]}}"),
        ),
        json(
            "D2 600 decoy leaves, then A1",
            JSON,
            format!("{{{decoys}\"host\":\"127.0.0.1{n}id\"}}"),
        ),
        xml("X1 text node", "<req><host>127.0.0.1&#10;id</host></req>"),
        xml(
            "X2 before an adjacent element",
            "<req><host>127.0.0.1&#10;id<port>80</port></host></req>",
        ),
        xml("X3 attribute", "<req host=\"127.0.0.1&#10;id\"/>"),
    ]
}

/// T-D8.2: a line break hidden by a JSON escape or an XML character reference
/// in front of a command is refused with RCE-001 through the members, with
/// and without the CRS.
#[tokio::test]
async fn json_and_xml_line_breaks_before_a_command_are_refused() -> TestResult {
    let engine = shipped_engine()?;
    let mut wrong = Vec::new();
    for (crs, host) in [("CRS", host(true)), ("no CRS", host(false))] {
        for (label, content_type, body, location) in line_break_cases() {
            let verdict = drive(&engine, &host, content_type, body.as_bytes()).await;
            let ok = verdict.blocked()
                && verdict.rule == "RCE-001"
                && verdict.detail.ends_with(&format!("detected in {location}"));
            if !ok {
                wrong.push(format!("{crs}, {label}: {verdict:?}"));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "not refused with RCE-001 through the members: {wrong:#?}"
    );
    Ok(())
}

/// T-D8.5: a host without the CRS still reads the members through Lane 1,
/// and gains no refusal and no structured-body counts from it: a malformed
/// routed JSON body is allowed, not refused with `BODY-200002`.
#[tokio::test]
async fn a_host_without_the_crs_reads_members_through_lane1() -> TestResult {
    let _serial = SERIAL.lock().await;
    let engine = shipped_engine()?;
    let no_crs = host(false);
    expect(&engine, &no_crs, &xml_separator_cases()).await;

    let before = structured_signals()?;
    for (label, content_type, body) in [
        ("malformed routed JSON", JSON, "{\"a\" \"b\"}"),
        ("truncated routed JSON", JSON, "{\"a\":"),
        ("malformed routed XML", XML, "<a><b></a"),
        ("routed JSON with a dialect deviation", JSON, "{'a':1,}"),
    ] {
        let verdict = drive(&engine, &no_crs, content_type, body.as_bytes()).await;
        assert!(verdict.allowed(), "{label}: {verdict:?}");
    }
    assert_eq!(
        structured_signals()? - before,
        0,
        "no structured-body signal is recorded"
    );

    // The same malformed body on a CRS host is refused, so the case above
    // proves the gate and not a lenient scanner.
    let verdict = drive(&engine, &host(true), JSON, br#"{"a" "b"}"#).await;
    assert_eq!(verdict.rule, "BODY-200002", "{verdict:?}");
    Ok(())
}

/// T-D8.3: benign JSON and XML, line breaks and command words included, pass.
#[tokio::test]
async fn benign_json_and_xml_members_pass() -> TestResult {
    let engine = shipped_engine()?;
    let n = format!("{BS}n");
    let cases =
        vec![
        (
            "C1 prose with a line break",
            JSON,
            format!("{{\"comment\":\"Thanks for the quick reply!{n}See you tomorrow at the office.\"}}"),
            "",
        ),
        ("C2 two addresses", JSON, format!("{{\"hosts\":\"10.0.0.1{n}10.0.0.2\"}}"), ""),
        ("C3 command words as values", JSON, "{\"cmd\":\"ls\",\"env\":\"prod\",\"id\":\"5\"}".to_string(), ""),
        ("C4 command words as elements", JSON, "[\"id\",\"ls\",\"cat\",\"env\",\"ping\"]".to_string(), ""),
        (
            "C5 nested settings",
            JSON,
            "{\"user\":{\"id\":42,\"name\":\"Ana & Bo\",\"tags\":[\"a=b\",\"c&d\"],\"bio\":\"I like cats; and dogs\"}}"
                .to_string(),
            "",
        ),
        (
            "XML order",
            XML,
            "<?xml version=\"1.0\"?><order id=\"42\"><item sku=\"A-1\">Running shoes &amp; socks</item>\
             <note>Leave at the door;\nring twice</note></order>"
                .to_string(),
            "",
        ),
        (
            "XML SOAP envelope",
            Some("application/soap+xml"),
            "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\"><soap:Body>\
             <GetPrice><Item>Apples</Item><Unit>kg</Unit></GetPrice></soap:Body></soap:Envelope>"
                .to_string(),
            "",
        ),
    ];
    for host in [host(true), host(false)] {
        expect(&engine, &host, &cases).await;
    }
    Ok(())
}

/// T-D8.3: none of the 220 benign requests of the Lane 2 corpus
/// (`tests/lane2/`) is refused through the members, with or without the CRS.
/// The corpus holds technical content that the pattern rules, the CRS and the
/// scanner check refuse on their own; those decisions are D8's base, and the
/// members are scanned last, so a request they newly refused would name them.
#[tokio::test]
async fn the_benign_corpus_is_not_refused_through_the_members() -> TestResult {
    let engine = shipped_engine()?;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/lane2/corpus");
    let hosts = [host(true), host(false)];
    let mut replayed = 0;
    let mut wrong = Vec::new();
    for file in ["benign-app.jsonl", "benign-content.jsonl"] {
        let corpus = std::fs::read_to_string(root.join(file))?;
        for line in corpus.lines().filter(|line| !line.trim().is_empty()) {
            let row: serde_json::Value = serde_json::from_str(line)?;
            let text = |key: &str| {
                row.get(key)
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_string()
            };
            let mut headers: HashMap<String, String> = row
                .get("headers")
                .and_then(serde_json::Value::as_object)
                .map(|map| {
                    map.iter()
                        .filter_map(|(name, value)| Some((name.to_ascii_lowercase(), value.as_str()?.to_string())))
                        .collect()
                })
                .unwrap_or_default();
            headers
                .entry("user-agent".to_string())
                .or_insert_with(|| BROWSER_UA.to_string());
            let content_type = text("content_type");
            if !content_type.is_empty() {
                headers.insert("content-type".to_string(), content_type);
            }
            let body = text("body");
            for host in &hosts {
                let request = RequestCtx {
                    method: text("method"),
                    path: text("path"),
                    query: text("query"),
                    headers: headers.clone(),
                    ..body_ctx(host, None, b"", body.len())
                };
                let verdict = drive_request(&engine, &request, body.as_bytes()).await;
                if verdict.detail.contains("-members)") {
                    wrong.push(format!(
                        "{} (CRS {}): {} {}",
                        text("id"),
                        host.defense_config.owasp_set,
                        verdict.rule,
                        verdict.detail
                    ));
                }
            }
            replayed += 1;
        }
    }
    assert_eq!(replayed, 220);
    assert!(
        wrong.is_empty(),
        "benign requests refused through the members: {wrong:#?}"
    );
    Ok(())
}

/// T-D8.4, revised by B58: Lane 1 reads the members of every window of a
/// body up to `content_security.body.max_data_bytes` (1 MiB), so a value past
/// the first 64 KiB is read through them, on a CRS host and without one. The
/// data limit is what bounds the members now: a body over it is refused
/// before Lane 1 reads a window past it (`lane1_large_bodies.rs` pins the
/// refusal). Until B58, Lane 1's 64 KiB body budget withheld this body and
/// its members (residual R-D8.1), and this case passed.
#[tokio::test]
async fn the_data_limit_bounds_the_members() -> TestResult {
    let engine = shipped_engine()?;
    let pad = "A".repeat(WINDOW);
    let cases = vec![(
        "X6 past 64 KiB",
        XML,
        format!("<req><pad>{pad}</pad><host>127.0.0.1&#59;id</host></req>"),
        "body(xml-members)",
    )];
    let over = format!(
        "<req><pad>{}</pad><host>127.0.0.1&#59;id</host></req>",
        "A".repeat(1024 * 1024)
    );
    for host in [host(true), host(false)] {
        expect(&engine, &host, &cases).await;
        let verdict = drive(&engine, &host, XML, over.as_bytes()).await;
        assert!(
            matches!(verdict.action, WafAction::Block { status: 413, .. }) && verdict.rule == "BODY-LIMIT-001",
            "{verdict:?}"
        );
    }
    Ok(())
}
