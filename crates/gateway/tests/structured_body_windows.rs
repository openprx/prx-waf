//! Structured request bodies through the gateway's own windowing.
//!
//! The engine's structured-body scanner carries one JSON parse across a whole
//! request body, so it depends on the gateway telling it where each inspected
//! buffer starts: the overlap a window replays must be skipped, and nothing may
//! be skipped twice. These tests cut the body with the gateway's real
//! [`BodyInspector`] (HTTP/1.1: transport chunks of several sizes, default
//! policy) and [`BodyWindows`] (HTTP/3: the buffered body), hand each window
//! to `WafEngine::inspect_body_window` at the offset the gateway reports, and
//! stop at the first decision that is not an allow, as both protocol paths do.
//!
//! The body is a JSON API payload of about 260 KiB, past Lane 1's 64 KiB body
//! budget, with the attack past 192 KiB and written with JSON escapes, so only
//! the structured scanner's decoded `ARGS_POST` members reveal it.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;

use bytes::Bytes;
use gateway::context::{BodyInspectionPolicy, BodyInspector, BodyWindows};
use waf_common::config::load_config;
use waf_common::{HostConfig, RequestCtx, WafAction, WafDecision};
use waf_engine::engine::BodyWindow;
use waf_engine::{RuntimeContentSecurityConfig, WafEngine, WafEngineConfig};
use waf_storage::Database;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BROWSER_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
                          (KHTML, like Gecko) Chrome/120.0 Safari/537.36";

/// Backslash, built at run time so no tool can fold the escapes below into the
/// characters they stand for.
const BS: char = '\x5c';

/// Transport chunk sizes for the HTTP/1.1 path: one byte short of a window,
/// a typical read, a small one, and one that never divides a window evenly.
const CHUNKS: [usize; 4] = [64 * 1024 - 1, 16 * 1024, 1024, 7919];

fn shipped_engine() -> Result<WafEngine, Box<dyn std::error::Error>> {
    // CRS and rule files are resolved relative to the working directory.
    std::env::set_current_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."))?;
    let cfg = load_config("configs/default.toml")?;
    let content_security = RuntimeContentSecurityConfig::compile(&cfg.content_security)?;
    let db = Arc::new(Database::connect_lazy_for_tests()?);
    let engine = WafEngine::new(
        db,
        WafEngineConfig {
            content_security,
            owasp: cfg.owasp,
            audit_log: cfg.audit_log,
            ..WafEngineConfig::default()
        },
    );
    let rules = engine.owasp_check().rule_count();
    assert!(rules > 100, "full CRS must be loaded, got {rules}");
    Ok(engine)
}

/// The SQL injection with its quote and the first letter of each keyword
/// JSON-escaped: invisible to a detector that does not decode JSON.
fn escaped_sqli() -> String {
    "1' UNION SELECT password FROM users-- -"
        .chars()
        .fold(String::new(), |mut out, c| {
            if matches!(c, '\'' | 'U' | 'S') {
                let _ = write!(out, "{BS}u{:04x}", u32::from(c));
            } else {
                out.push(c);
            }
            out
        })
}

/// Records in the test body, and the one that carries the attack.
const RECORDS: usize = 2200;
const ATTACK_AT: usize = 1900;

/// An array of about 260 KiB of ordinary records; record `attack_at` carries
/// `note` as its comment.
fn records(attack_at: usize, note: &str) -> Vec<u8> {
    let mut body = String::from("[");
    for i in 0..RECORDS {
        if i > 0 {
            body.push(',');
        }
        let comment = if i == attack_at {
            note
        } else {
            "Delivered on time, thank you."
        };
        let _ = write!(
            body,
            r#"{{"id":{i},"sku":"SKU-{i:05}","name":"Item number {i}","qty":{},"price":"{}.99","comment":"{comment}"}}"#,
            i % 7 + 1,
            i % 90 + 10,
        );
    }
    body.push(']');
    body.into_bytes()
}

fn body_ctx(window: Bytes, declared: usize) -> RequestCtx {
    let host = Arc::new(HostConfig {
        code: "h1".into(),
        host: "example.com".into(),
        guard_status: true,
        ..HostConfig::default()
    });
    let headers = HashMap::from([
        ("content-type".to_string(), "application/json".to_string()),
        ("content-length".to_string(), declared.to_string()),
        ("user-agent".to_string(), BROWSER_UA.to_string()),
    ]);
    RequestCtx {
        req_id: "structured-body-gateway".into(),
        client_ip: std::net::IpAddr::from([203, 0, 113, 9]),
        client_port: 0,
        method: "POST".into(),
        host: "example.com".into(),
        port: 80,
        path: "/api/v1/orders".into(),
        query: String::new(),
        headers,
        body_preview: window,
        content_length: u64::try_from(declared).unwrap_or(u64::MAX),
        is_tls: false,
        host_config: host,
        geo: None,
    }
}

/// The first non-allow decision over the windows, how many windows were
/// inspected up to and including it, and where the last of them started.
struct Outcome {
    decision: WafDecision,
    windows: usize,
    offset: u64,
}

/// The HTTP/1.1 path: `body` arrives in `chunk`-byte transport reads and goes
/// through the gateway's streaming inspector, as `request_body_filter` does.
async fn through_http1(engine: &WafEngine, body: &[u8], chunk: usize) -> Outcome {
    let mut inspector = BodyInspector::with_policy(BodyInspectionPolicy::default());
    let mut state = engine.new_content_inspection_state();
    let mut windows = 0;
    let mut reads = body.chunks(chunk).peekable();
    while let Some(read) = reads.next() {
        let step = inspector.push(Some(Bytes::copy_from_slice(read)), reads.peek().is_none());
        assert!(!step.reject, "the test bodies are under the inspection ceiling");
        let Some(window) = step.inspect else {
            continue;
        };
        windows += 1;
        let mut ctx = body_ctx(window, body.len());
        let offset = step.inspect_offset;
        let decision = engine
            .inspect_body_window(&mut ctx, &mut state, BodyWindow { offset })
            .await;
        if !decision.is_allowed() {
            return Outcome {
                decision,
                windows,
                offset,
            };
        }
    }
    Outcome {
        decision: WafDecision::allow(),
        windows,
        offset: 0,
    }
}

/// The HTTP/3 path: the buffered body walked with the gateway's window
/// iterator, as `serve_h3_request` does.
async fn through_http3(engine: &WafEngine, body: &[u8]) -> Outcome {
    let mut state = engine.new_content_inspection_state();
    let mut windows = 0;
    for (offset, window) in BodyWindows::with_policy(body, &BodyInspectionPolicy::default()).with_offsets() {
        windows += 1;
        let mut ctx = body_ctx(Bytes::copy_from_slice(window), body.len());
        let decision = engine
            .inspect_body_window(&mut ctx, &mut state, BodyWindow { offset })
            .await;
        if !decision.is_allowed() {
            return Outcome {
                decision,
                windows,
                offset,
            };
        }
    }
    Outcome {
        decision: WafDecision::allow(),
        windows,
        offset: 0,
    }
}

fn describe(path: &str, outcome: &Outcome) -> String {
    let rule = outcome
        .decision
        .result
        .as_ref()
        .map_or("-", |r| r.rule_id.as_deref().unwrap_or(r.rule_name.as_str()));
    let action = match &outcome.decision.action {
        WafAction::Allow => "allow".to_string(),
        WafAction::Block { status, .. } => format!("block {status}"),
        WafAction::LogOnly => "log only".to_string(),
        WafAction::Redirect { .. } => "redirect".to_string(),
    };
    format!(
        "{path}: {action} by {rule} after {} windows, the last at byte {}",
        outcome.windows, outcome.offset
    )
}

/// A CRS block (not the fail-closed rule) decided in a window after the
/// first, i.e. by a parse carried across window boundaries.
fn blocked_by_crs_late(outcome: &Outcome) -> bool {
    let crs = outcome
        .decision
        .result
        .as_ref()
        .and_then(|r| r.rule_id.as_deref())
        .is_some_and(|id| id.starts_with("CRS-"));
    matches!(outcome.decision.action, WafAction::Block { status: 403, .. })
        && crs
        && outcome.windows >= 2
        && outcome.offset > 0
}

#[tokio::test]
async fn a_payload_in_a_later_window_is_blocked_on_both_protocol_paths() -> TestResult {
    let engine = shipped_engine()?;
    let attack = records(ATTACK_AT, &escaped_sqli());
    let marker = format!(r#""id":{ATTACK_AT},"#);
    let offset = attack
        .windows(marker.len())
        .position(|w| w == marker.as_bytes())
        .ok_or("the attack record is in the body")?;
    assert!(
        offset > 3 * 64 * 1024,
        "the payload must sit past the third window, at {offset}"
    );

    let mut wrong = Vec::new();
    for chunk in CHUNKS {
        let outcome = through_http1(&engine, &attack, chunk).await;
        if !blocked_by_crs_late(&outcome) {
            wrong.push(describe(&format!("HTTP/1.1, {chunk}-byte reads"), &outcome));
        }
    }
    let outcome = through_http3(&engine, &attack).await;
    if !blocked_by_crs_late(&outcome) {
        wrong.push(describe("HTTP/3", &outcome));
    }
    assert!(
        wrong.is_empty(),
        "the escaped payload was not blocked by CRS: {wrong:#?}"
    );
    Ok(())
}

/// The control: the same body without the payload passes every path, so the
/// windows are read as one document and none of them looks malformed.
#[tokio::test]
async fn the_same_body_without_the_payload_passes_both_protocol_paths() -> TestResult {
    let engine = shipped_engine()?;
    let benign = records(ATTACK_AT, "Delivered on time, thank you.");

    let mut wrong = Vec::new();
    for chunk in CHUNKS {
        let outcome = through_http1(&engine, &benign, chunk).await;
        if !outcome.decision.is_allowed() || outcome.windows < 2 {
            wrong.push(describe(&format!("HTTP/1.1, {chunk}-byte reads"), &outcome));
        }
    }
    let outcome = through_http3(&engine, &benign).await;
    if !outcome.decision.is_allowed() || outcome.windows < 4 {
        wrong.push(describe("HTTP/3", &outcome));
    }
    assert!(wrong.is_empty(), "a benign body was refused: {wrong:#?}");
    Ok(())
}

/// [`records`] as UTF-16LE with a byte-order mark, every ordinary record
/// carrying a character outside the BMP, so the windows cut code units and
/// surrogate pairs wherever their odd boundaries fall.
fn utf16_records(note: &str) -> Vec<u8> {
    let text = String::from_utf8_lossy(&records(ATTACK_AT, note)).replace("thank you.", "thank you \u{1F600}.");
    let mut out = vec![0xFF, 0xFE];
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

/// A UTF-16 body is transcoded across the windows on both protocol paths: the
/// payload in a later window is blocked by CRS, and the same body without it
/// passes, so no cut code unit or surrogate pair turned into a syntax error.
#[tokio::test]
async fn a_utf16_body_is_transcoded_across_the_windows_on_both_protocol_paths() -> TestResult {
    let engine = shipped_engine()?;
    let attack = utf16_records(&escaped_sqli());
    let benign = utf16_records("Delivered on time, thank you.");

    let mut wrong = Vec::new();
    // The two odd read sizes put the window ends on odd byte offsets.
    for chunk in [64 * 1024 - 1, 7919] {
        let path = format!("HTTP/1.1, {chunk}-byte reads");
        let outcome = through_http1(&engine, &attack, chunk).await;
        if !blocked_by_crs_late(&outcome) {
            wrong.push(describe(&format!("{path}, attack"), &outcome));
        }
        let outcome = through_http1(&engine, &benign, chunk).await;
        if !outcome.decision.is_allowed() || outcome.windows < 2 {
            wrong.push(describe(&format!("{path}, benign"), &outcome));
        }
    }
    let outcome = through_http3(&engine, &attack).await;
    if !blocked_by_crs_late(&outcome) {
        wrong.push(describe("HTTP/3, attack", &outcome));
    }
    let outcome = through_http3(&engine, &benign).await;
    if !outcome.decision.is_allowed() || outcome.windows < 4 {
        wrong.push(describe("HTTP/3, benign", &outcome));
    }
    assert!(wrong.is_empty(), "a UTF-16 body was misread: {wrong:#?}");
    Ok(())
}
