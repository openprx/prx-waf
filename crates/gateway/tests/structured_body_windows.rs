//! Structured request bodies through the gateway's own windowing.
//!
//! The engine's structured-body scanner carries one JSON parse across a whole
//! request body, so it depends on the gateway telling it where each inspected
//! buffer starts: the overlap a window replays must be skipped, and nothing may
//! be skipped twice. These tests cut the body with the gateway's real
//! [`BodyInspector`] (HTTP/1.1: transport chunks of several sizes, default
//! policy) and [`BodyWindows`] (HTTP/3: the buffered body), hand each window
//! to the engine through the gateway's own [`InspectWindow`], and stop at the
//! first decision that is not an allow, as both protocol paths do. The last
//! tests drive the two call sites themselves: `request_body_filter`, with
//! Pingora's upstream retry hooks, and `inspect_buffered_body`.
//!
//! The body is a JSON API payload of about 260 KiB with the attack past
//! 192 KiB and written with JSON escapes, so only the structured scanner's
//! decoded members reveal it. The host runs the CRS alone: since B58 Lane 1
//! reads every window of such a body as well, through the same scanner, and
//! blocks the payload first (`body_data_limit.rs` and the engine's
//! `lane1_large_bodies.rs` test that path).

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use bytes::Bytes;
use gateway::context::{BodyInspectionPolicy, BodyInspector, BodyWindows, GatewayCtx};
use gateway::http3::inspect_buffered_body;
use gateway::proxy::WafProxy;
use gateway::router::HostRouter;
use pingora_core::upstreams::peer::HttpPeer;
use pingora_core::{Error, ErrorType, RetryType};
use pingora_proxy::{ProxyHttp, Session};
use tokio::io::{AsyncWriteExt, DuplexStream};
use waf_common::config::load_config;
use waf_common::{DefenseConfig, HostConfig, RequestCtx, WafAction, WafDecision};
use waf_engine::checks::content_security::Lane2Clock;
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

/// A Lane 2 clock that never moves: the shipped 5 ms Lane 2 deadline
/// (`lane2_deadline_ms`) can then never decide this test's outcome, however
/// slow the build or the machine. The deadline has its own tests.
fn frozen_lane2_clock() -> Lane2Clock {
    let frozen = Instant::now();
    Lane2Clock::from_fn(move || frozen)
}

fn shipped_engine() -> Result<WafEngine, Box<dyn std::error::Error>> {
    // CRS and rule files are resolved relative to the working directory.
    std::env::set_current_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."))?;
    let cfg = load_config("configs/default.toml")?;
    let mut content_security = RuntimeContentSecurityConfig::compile(&cfg.content_security)?;
    content_security.lane2_clock = frozen_lane2_clock();
    content_security.lane1_clock = frozen_lane2_clock();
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
    // The CRS alone, as the module documentation says.
    let host = Arc::new(HostConfig {
        code: "h1".into(),
        host: "example.com".into(),
        guard_status: true,
        defense_config: DefenseConfig {
            sqli: false,
            xss: false,
            rce: false,
            dir_traversal: false,
            ..DefenseConfig::default()
        },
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
        let Some(window) = step.window() else {
            continue;
        };
        windows += 1;
        let mut ctx = body_ctx(Bytes::new(), body.len());
        let offset = window.offset();
        let decision = window.inspect(engine, &mut ctx, &mut state).await;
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
    for window in BodyWindows::with_policy(body, &BodyInspectionPolicy::default()).windows() {
        windows += 1;
        let mut ctx = body_ctx(Bytes::new(), body.len());
        let offset = window.offset();
        let decision = window.inspect(engine, &mut ctx, &mut state).await;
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
        WafAction::Respond { status, .. } => format!("respond {status}"),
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

// ─── The call sites themselves ────────────────────────────────────────────────

/// What one `request_body_filter` run did: the bytes it released upstream,
/// and the status it refused with, if it did.
#[derive(Debug, Default)]
struct Filtered {
    forwarded: Vec<u8>,
    refused: Option<u16>,
}

/// The gateway's HTTP/1.1 proxy over `engine`, a request context for a `PUT`
/// (or `method`) of `len` bytes of `content_type`, and a Pingora session that
/// has read that request's head, with retry buffering on as Pingora turns it
/// on before it proxies. The duplex end returned is the client.
async fn proxied(
    engine: WafEngine,
    method: &str,
    content_type: &str,
    len: usize,
) -> Result<(WafProxy, GatewayCtx, Session, DuplexStream), Box<dyn std::error::Error>> {
    let mut ctx = GatewayCtx {
        content_inspection: engine.new_content_inspection_state(),
        ..GatewayCtx::default()
    };
    let mut request = body_ctx(Bytes::new(), len);
    request.method = method.to_string();
    request
        .headers
        .insert("content-type".to_string(), content_type.to_string());
    ctx.request_ctx = Some(request);
    let proxy = WafProxy::new(Arc::new(HostRouter::new()), Arc::new(engine));

    let (mut client, server) = tokio::io::duplex(1 << 20);
    let mut session = Session::new_h1(Box::new(server));
    let head = format!(
        "{method} /api/v1/items/7 HTTP/1.1\r\nHost: example.com\r\nContent-Type: {content_type}\r\n\
         Content-Length: {len}\r\n\r\n"
    );
    client.write_all(head.as_bytes()).await?;
    assert!(session.read_request().await?, "the request head is read");
    session.as_mut().enable_retry_buffering();
    Ok((proxy, ctx, session, client))
}

/// Run one body chunk through the real `request_body_filter`.
async fn filter(
    proxy: &WafProxy,
    session: &mut Session,
    ctx: &mut GatewayCtx,
    chunk: Option<Bytes>,
    end_of_stream: bool,
    out: &mut Filtered,
) {
    let mut body = chunk;
    match proxy.request_body_filter(session, &mut body, end_of_stream, ctx).await {
        Ok(()) => {
            if let Some(released) = body {
                out.forwarded.extend_from_slice(&released);
            }
        }
        Err(e) => {
            out.refused = Some(match e.etype() {
                ErrorType::HTTPStatus(status) => *status,
                _ => 0,
            });
        }
    }
}

/// Have the client send `bytes`, and read them through the session as
/// Pingora does, so they land in its retry buffer; run each read through
/// `request_body_filter`, the last with `end_of_stream` when `last`.
async fn send_and_filter(
    proxy: &WafProxy,
    session: &mut Session,
    client: &mut DuplexStream,
    ctx: &mut GatewayCtx,
    bytes: &[u8],
    last: bool,
    out: &mut Filtered,
) -> TestResult {
    client.write_all(bytes).await?;
    let mut read = 0;
    while read < bytes.len() && out.refused.is_none() {
        let chunk = session.read_request_body().await?.ok_or("the client sent more body")?;
        read += chunk.len();
        filter(proxy, session, ctx, Some(chunk), last && read >= bytes.len(), out).await;
    }
    Ok(())
}

/// The errors the tests hand Pingora's retry hooks.
#[derive(Debug, Clone, Copy)]
enum Failure {
    /// A reused keep-alive connection the origin had closed: the error Pingora
    /// retries, on a reused connection only.
    ReusedConnectionClosed,
    /// The WAF's own refusal from `request_body_filter`.
    WafRefusal,
}

impl Failure {
    /// The error; Pingora hands the hooks it boxed.
    fn error(self) -> Error {
        match self {
            Self::ReusedConnectionClosed => {
                let mut e = *Error::new(ErrorType::ConnectionClosed);
                e.retry = RetryType::ReusedOnly;
                e
            }
            Self::WafRefusal => *Error::explain(ErrorType::HTTPStatus(403), "WAF blocked request body"),
        }
    }
}

fn peer() -> HttpPeer {
    HttpPeer::new("127.0.0.1:9", false, String::new())
}

/// G-1: Pingora retries an idempotent request on a reused upstream connection
/// that died, and replays the body it read so far (here exactly 64 KiB, the
/// most its retry buffer holds) through `request_body_filter`. The replay must
/// be inspected as the body from byte 0, not as more bytes after the first
/// attempt's: before the restart, this benign JSON `PUT` was refused with
/// `BODY-200002`. The new upstream receives exactly the body.
#[tokio::test]
async fn a_retried_request_body_is_inspected_again_from_byte_zero() -> TestResult {
    let body = records(ATTACK_AT, "Delivered on time, thank you.");
    let (head, rest) = body.split_at(64 * 1024);
    let (proxy, mut ctx, mut session, mut client) =
        proxied(shipped_engine()?, "PUT", "application/json", body.len()).await?;

    let mut first = Filtered::default();
    send_and_filter(&proxy, &mut session, &mut client, &mut ctx, head, false, &mut first).await?;
    assert_eq!(first.refused, None, "the first attempt passes");
    assert_eq!(first.forwarded.as_slice(), head, "the first window went upstream");
    assert!(!session.as_ref().retry_buffer_truncated());

    let e = proxy.error_while_proxy(
        &peer(),
        &mut session,
        Box::new(Failure::ReusedConnectionClosed.error()),
        &mut ctx,
        true,
    );
    assert!(e.retry(), "Pingora's own policy retries this request");

    let mut second = Filtered::default();
    let replay = session.as_ref().get_retry_buffer();
    assert_eq!(
        replay.as_deref(),
        Some(head),
        "the retry buffer is the body read so far"
    );
    filter(&proxy, &mut session, &mut ctx, replay, false, &mut second).await;
    assert_eq!(
        second.refused, None,
        "the replay is the same body from byte 0, not a second document"
    );
    send_and_filter(&proxy, &mut session, &mut client, &mut ctx, rest, true, &mut second).await?;
    assert_eq!(second.refused, None, "the retried body passes");
    assert!(
        second.forwarded == body,
        "the new upstream receives exactly the body ({} of {} bytes)",
        second.forwarded.len(),
        body.len()
    );
    Ok(())
}

/// The restart opens no gap: bytes the failed attempt still held back are in
/// the replay and are inspected there, and a payload later in the body is
/// still found by the parse the replay started.
#[tokio::test]
async fn a_retry_skips_no_byte_of_the_body() -> TestResult {
    let early = records(10, &escaped_sqli());
    let late = records(ATTACK_AT, &escaped_sqli());
    for (label, body, at, read_first) in [
        ("held back", &early, 10, 30_000),
        ("later", &late, ATTACK_AT, 64 * 1024),
    ] {
        let (head, rest) = body.split_at(read_first);
        let (proxy, mut ctx, mut session, mut client) =
            proxied(shipped_engine()?, "PUT", "application/json", body.len()).await?;
        let mut first = Filtered::default();
        send_and_filter(&proxy, &mut session, &mut client, &mut ctx, head, false, &mut first).await?;
        assert_eq!(first.refused, None, "{label}: the first attempt saw no payload yet");

        let e = proxy.error_while_proxy(
            &peer(),
            &mut session,
            Box::new(Failure::ReusedConnectionClosed.error()),
            &mut ctx,
            true,
        );
        assert!(e.retry(), "{label}: retried");
        let mut second = Filtered::default();
        let replay = session.as_ref().get_retry_buffer();
        filter(&proxy, &mut session, &mut ctx, replay, false, &mut second).await;
        if second.refused.is_none() {
            send_and_filter(&proxy, &mut session, &mut client, &mut ctx, rest, true, &mut second).await?;
        }
        assert_eq!(
            second.refused,
            Some(403),
            "{label}: the payload is refused after the retry"
        );
        let marker = format!(r#""id":{at},"#);
        let start = body
            .windows(marker.len())
            .position(|w| w == marker.as_bytes())
            .ok_or("the attack record is in the body")?;
        assert!(
            second.forwarded.len() < start,
            "{label}: nothing from the payload on went upstream"
        );
    }
    Ok(())
}

/// Only a retry restarts inspection. A request Pingora does not retry (not
/// idempotent, or with more body read than its retry buffer holds) and the
/// WAF's own refusal leave the inspector as it is, so no client-side move
/// resets it mid-body.
#[tokio::test]
async fn nothing_but_a_retry_restarts_body_inspection() -> TestResult {
    let body = records(ATTACK_AT, "Delivered on time, thank you.");
    let cases = [
        ("POST", "not idempotent", 30_000, Failure::ReusedConnectionClosed),
        (
            "PUT",
            "retry buffer truncated",
            64 * 1024 + 1,
            Failure::ReusedConnectionClosed,
        ),
        ("PUT", "the WAF refused", 30_000, Failure::WafRefusal),
    ];
    for (method, label, read_first, failure) in cases {
        let (proxy, mut ctx, mut session, mut client) =
            proxied(shipped_engine()?, method, "application/json", body.len()).await?;
        let head = body.get(..read_first).ok_or("the body is long enough")?;
        let mut first = Filtered::default();
        send_and_filter(&proxy, &mut session, &mut client, &mut ctx, head, false, &mut first).await?;
        let seen = ctx.body_inspector.total();
        assert_eq!(seen, read_first, "{label}: the inspector saw the body read");

        let e = proxy.error_while_proxy(&peer(), &mut session, Box::new(failure.error()), &mut ctx, true);
        assert!(!e.retry(), "{label}: not retried");
        assert_eq!(
            ctx.body_inspector.total(),
            seen,
            "{label}: the inspector was not restarted"
        );
    }

    // A connect error is retried as the connector marked it; only a retried
    // one restarts inspection, since only then does a replay follow.
    for retry in [false, true] {
        let (proxy, mut ctx, mut session, mut client) =
            proxied(shipped_engine()?, "PUT", "application/json", body.len()).await?;
        let head = body.get(..30_000).ok_or("the body is long enough")?;
        let mut first = Filtered::default();
        send_and_filter(&proxy, &mut session, &mut client, &mut ctx, head, false, &mut first).await?;
        let mut e = Error::new(ErrorType::ConnectTimedout);
        e.set_retry(retry);
        let e = proxy.fail_to_connect(&mut session, &peer(), &mut ctx, e);
        assert_eq!(e.retry(), retry);
        let expected = if retry { 0 } else { head.len() };
        assert_eq!(ctx.body_inspector.total(), expected, "connect retry {retry}");
    }
    Ok(())
}

/// A proxy that keeps every one of Pingora's default hooks.
struct PingoraDefault;

#[async_trait]
impl ProxyHttp for PingoraDefault {
    type CTX = ();

    fn new_ctx(&self) -> Self::CTX {}

    async fn upstream_peer(&self, _session: &mut Session, _ctx: &mut Self::CTX) -> pingora_core::Result<Box<HttpPeer>> {
        Err(Error::new(ErrorType::ConnectNoRoute))
    }
}

/// A Pingora session that has read a `method` request and its `len`-byte
/// body, with retry buffering on as Pingora turns it on before it proxies.
async fn session_with_body(method: &str, len: usize) -> Result<(Session, DuplexStream), Box<dyn std::error::Error>> {
    let (mut client, server) = tokio::io::duplex(1 << 20);
    let mut session = Session::new_h1(Box::new(server));
    let head = format!("{method} / HTTP/1.1\r\nHost: example.com\r\nContent-Length: {len}\r\n\r\n");
    client.write_all(head.as_bytes()).await?;
    assert!(session.read_request().await?, "the request head is read");
    session.as_mut().enable_retry_buffering();
    client.write_all(&vec![b'a'; len]).await?;
    let mut read = 0;
    while read < len {
        read += session
            .read_request_body()
            .await?
            .ok_or("the client sent more body")?
            .len();
    }
    Ok((session, client))
}

/// The gateway overrides `error_while_proxy` and `fail_to_connect` only to
/// restart body inspection, and copies Pingora's default retry policy into
/// them. Compared decision by decision with a proxy that keeps the defaults,
/// over the method, a complete or truncated retry buffer, the error's retry
/// type and connection reuse, as Pingora's own tests probe its default: a
/// Pingora upgrade that changes the default policy fails here.
#[tokio::test]
async fn the_retry_hooks_keep_pingoras_default_policy() -> TestResult {
    let db = Arc::new(Database::connect_lazy_for_tests()?);
    let engine = WafEngine::new(db, WafEngineConfig::default());
    let proxy = WafProxy::new(Arc::new(HostRouter::new()), Arc::new(engine));
    let mut differ = Vec::new();
    let mut decisions = Vec::new();
    for method in ["GET", "HEAD", "PUT", "DELETE", "OPTIONS", "TRACE", "POST", "PATCH"] {
        // Empty, complete, exactly full, and one byte past the retry buffer.
        for len in [0, 30_000, 64 * 1024, 64 * 1024 + 1] {
            let (mut session, _client) = session_with_body(method, len).await?;
            for retry in [
                RetryType::Decided(true),
                RetryType::Decided(false),
                RetryType::ReusedOnly,
            ] {
                let case = format!("{method} body={len} {retry:?}");
                compare_retry_hooks(&proxy, &mut session, retry, &case, &mut differ, &mut decisions);
            }
        }
    }
    assert!(
        differ.is_empty(),
        "the retry policy left Pingora's default: {differ:#?}"
    );
    // Both outcomes occur, so the comparison is not vacuous.
    assert!(decisions.contains(&true) && decisions.contains(&false));
    Ok(())
}

/// Hand both proxies' retry hooks the same error and record every decision
/// that differs, and whether Pingora's default retries.
fn compare_retry_hooks(
    proxy: &WafProxy,
    session: &mut Session,
    retry: RetryType,
    case: &str,
    differ: &mut Vec<String>,
    decisions: &mut Vec<bool>,
) {
    let error = || {
        let mut e = Error::new(ErrorType::ConnectionClosed);
        e.retry = retry;
        e
    };
    let same = |ours: &Error, default: &Error| (ours.retry, ours.to_string()) == (default.retry, default.to_string());
    for reused in [false, true] {
        let ours = proxy.error_while_proxy(&peer(), session, error(), &mut GatewayCtx::default(), reused);
        let default = PingoraDefault.error_while_proxy(&peer(), session, error(), &mut (), reused);
        if !same(&ours, &default) {
            differ.push(format!(
                "error_while_proxy {case} reused={reused}: {ours:?} / {default:?}"
            ));
        }
        decisions.push(default.retry == RetryType::Decided(true));
    }
    let ours = proxy.fail_to_connect(session, &peer(), &mut GatewayCtx::default(), error());
    let default = PingoraDefault.fail_to_connect(session, &peer(), &mut (), error());
    if !same(&ours, &default) {
        differ.push(format!("fail_to_connect {case}: {ours:?} / {default:?}"));
    }
}

/// A JSON array of 4 KiB objects laid out so that every gateway window after
/// the first starts on the `}` closing an object: windows start 4 KiB (the
/// overlap) before a multiple of 64 KiB on both paths when reads divide
/// 64 KiB. Read from the right offset, the body is one document; restarted at
/// a window, it starts with a `}` no JSON value can, and is refused.
/// Object `attack_at` carries `note`.
fn tiled(attack_at: usize, note: &str) -> Vec<u8> {
    // Each object and its comma fill 4 KiB, and the two bytes `[ ` put every
    // closing brace on a multiple of 4 KiB.
    const OBJECT: usize = 4096 - 1;
    let mut body = String::from("[ ");
    for i in 0..72 {
        if i > 0 {
            body.push(',');
        }
        let text = if i == attack_at {
            note
        } else {
            "Delivered on time, thank you. "
        };
        let mut object = format!(r#"{{"id":{i:02},"comment":"{text}"#);
        while object.len() < OBJECT - 2 {
            object.push('.');
        }
        object.push_str(r#""}"#);
        body.push_str(&object);
    }
    body.push(']');
    body.into_bytes()
}

/// G-3, HTTP/1.1: the real `request_body_filter` hands each window to the
/// engine at its own offset. Handed over at offset 0, a later window of the
/// benign body restarts the parse on a `}` and is refused.
#[tokio::test]
async fn request_body_filter_hands_each_window_its_offset() -> TestResult {
    let benign = tiled(60, "Delivered on time, thank you.");
    let attack = tiled(60, &escaped_sqli());
    assert_eq!(
        benign.get(61_440),
        Some(&b'}'),
        "the second window starts on a closing brace"
    );
    for (label, body) in [("benign", &benign), ("attack", &attack)] {
        let (proxy, mut ctx, mut session, _client) =
            proxied(shipped_engine()?, "POST", "application/json", body.len()).await?;
        let mut out = Filtered::default();
        let mut reads = body.chunks(16 * 1024).peekable();
        while let Some(read) = reads.next() {
            let last = reads.peek().is_none();
            filter(
                &proxy,
                &mut session,
                &mut ctx,
                Some(Bytes::copy_from_slice(read)),
                last,
                &mut out,
            )
            .await;
            if out.refused.is_some() {
                break;
            }
        }
        if label == "benign" {
            assert_eq!(out.refused, None, "the benign body passes");
            assert!(out.forwarded == *body, "and goes upstream whole");
        } else {
            assert_eq!(out.refused, Some(403), "the payload in a later window is refused");
            assert!(
                out.forwarded.len() >= 3 * 64 * 1024,
                "by a later window: {} bytes had gone upstream",
                out.forwarded.len()
            );
        }
    }
    Ok(())
}

/// G-3, HTTP/3: the real `inspect_buffered_body` hands each window to the
/// engine at its own offset, with the same two outcomes.
#[tokio::test]
async fn inspect_buffered_body_hands_each_window_its_offset() -> TestResult {
    let engine = shipped_engine()?;
    let policy = BodyInspectionPolicy::default();
    let benign = tiled(60, "Delivered on time, thank you.");
    let mut state = engine.new_content_inspection_state();
    let mut ctx = body_ctx(Bytes::new(), benign.len());
    let mut action = None;
    let refusal = inspect_buffered_body(&engine, &mut ctx, &mut state, &benign, &policy, &mut action).await;
    assert!(
        refusal.is_none(),
        "the benign body passes: {:?}",
        refusal.map(|d| d.result)
    );
    assert_eq!(action, None);

    let attack = tiled(60, &escaped_sqli());
    let mut state = engine.new_content_inspection_state();
    let mut ctx = body_ctx(Bytes::new(), attack.len());
    let refusal = inspect_buffered_body(&engine, &mut ctx, &mut state, &attack, &policy, &mut action)
        .await
        .ok_or("the payload is refused")?;
    let rule = refusal.result.and_then(|r| r.rule_id).unwrap_or_default();
    assert!(
        rule.starts_with("CRS-"),
        "refused by CRS, not by the fail-closed rule: {rule}"
    );
    assert!(action.is_some(), "the refusal is recorded");
    Ok(())
}
