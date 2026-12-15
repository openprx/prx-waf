//! Multipart request bodies through the gateway's own windowing.
//!
//! The engine's multipart scanner carries one parse of the envelope across a
//! whole request body, so it depends on the gateway telling it where each
//! inspected buffer starts. These tests cut the body with the gateway's real
//! `BodyInspector` (HTTP/1.1: transport chunks of several sizes, default
//! policy) and `BodyWindows` (HTTP/3: the buffered body), hand each window to
//! the engine through the gateway's own `InspectWindow`, and stop at the first
//! decision that is not an allow, as both protocol paths do. The last tests
//! drive `request_body_filter` with Pingora's upstream retry hooks: a retried
//! request is inspected again from byte 0, with a fresh parse.
//!
//! The body is a browser-shaped form of about 260 KiB. Its `notes` field opens
//! in the first window and runs on into the fourth; the payload sits in that
//! continuation, past 192 KiB, and a file part follows it in the same window,
//! so a parse of that window on its own reads the payload as a preamble. The
//! host runs the CRS alone: since B58 Lane 1 reads a multipart body's fields
//! in every window as well, through the same parse, and blocks the payload
//! first (the engine's `lane1_large_bodies.rs` tests that path).

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use gateway::context::{BodyInspectionPolicy, BodyInspector, BodyWindows, GatewayCtx};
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

/// Transport chunk sizes for the HTTP/1.1 path: one byte short of a window,
/// a typical read, a small one, and one that never divides a window evenly.
const CHUNKS: [usize; 4] = [64 * 1024 - 1, 16 * 1024, 1024, 7919];

const BOUNDARY: &str = "----WebKitFormBoundaryGw49m7Qx";

/// Where the payload goes in the `notes` field, and where that field ends.
const ATTACK_AT: usize = 200 * 1024;
const NOTES_END: usize = 250 * 1024;

/// The audit's canonical SQL injection (CRS-942100).
const SQLI: &str = "1' UNION SELECT password FROM users-- -";

/// A clock that never moves, for the Lane 1 deadline (`LANE1-002`, B53 D5):
/// the verdicts below must not depend on how loaded the test host is.
fn frozen_lane1_clock() -> Lane2Clock {
    let frozen = Instant::now();
    Lane2Clock::from_fn(move || frozen)
}

fn shipped_engine() -> Result<WafEngine, Box<dyn std::error::Error>> {
    // CRS and rule files are resolved relative to the working directory.
    std::env::set_current_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."))?;
    let cfg = load_config("configs/default.toml")?;
    let mut content_security = RuntimeContentSecurityConfig::compile(&cfg.content_security)?;
    content_security.lane1_clock = frozen_lane1_clock();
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

fn content_type() -> String {
    format!("multipart/form-data; boundary={BOUNDARY}")
}

/// A `title` field, the long `notes` field with `note` at [`ATTACK_AT`], a
/// file part and the close delimiter.
fn form(note: &str) -> Vec<u8> {
    const PROSE: &str = "the delivery arrived early and every item was packed with care, thank you\r\n";
    let mut body = String::with_capacity(NOTES_END + 1024);
    let _ = write!(
        body,
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nQuarterly notes\r\n\
         --{BOUNDARY}\r\nContent-Disposition: form-data; name=\"notes\"\r\n\r\n"
    );
    while body.len() < ATTACK_AT {
        body.push_str(PROSE);
    }
    body.push_str(note);
    while body.len() < NOTES_END {
        body.push_str(PROSE);
    }
    let _ = write!(
        body,
        "\r\n--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"notes.pdf\"\r\n\
         Content-Type: application/pdf\r\n\r\n%PDF-1.7 report\r\n--{BOUNDARY}--\r\n"
    );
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
        ("content-type".to_string(), content_type()),
        ("content-length".to_string(), declared.to_string()),
        ("user-agent".to_string(), BROWSER_UA.to_string()),
    ]);
    RequestCtx {
        req_id: "multipart-body-gateway".into(),
        client_ip: std::net::IpAddr::from([203, 0, 113, 49]),
        client_port: 0,
        method: "POST".into(),
        host: "example.com".into(),
        port: 80,
        path: "/account/notes".into(),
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
/// iterator, as `inspect_buffered_body` does.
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

/// A CRS block decided in a window after the first, i.e. by a parse carried
/// across window boundaries.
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
async fn a_payload_in_a_continued_field_is_blocked_on_both_protocol_paths() -> TestResult {
    let engine = shipped_engine()?;
    let attack = form(SQLI);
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
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

#[tokio::test]
async fn the_same_form_without_the_payload_passes_both_protocol_paths() -> TestResult {
    let engine = shipped_engine()?;
    let benign = form("Delivered on time, thank you.");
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
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

// ─── Upstream retries ─────────────────────────────────────────────────────────

/// What one `request_body_filter` run did: the bytes it released upstream,
/// and the status it refused with, if it did.
#[derive(Debug, Default)]
struct Filtered {
    forwarded: Vec<u8>,
    refused: Option<u16>,
}

/// The gateway's HTTP/1.1 proxy over `engine`, a request context for a `PUT`
/// of `len` bytes of the multipart form, and a Pingora session that has read
/// that request's head, with retry buffering on as Pingora turns it on before
/// it proxies. The duplex end returned is the client.
async fn proxied(
    engine: WafEngine,
    len: usize,
) -> Result<(WafProxy, GatewayCtx, Session, DuplexStream), Box<dyn std::error::Error>> {
    let mut ctx = GatewayCtx {
        content_inspection: engine.new_content_inspection_state(),
        ..GatewayCtx::default()
    };
    let mut request = body_ctx(Bytes::new(), len);
    request.method = "PUT".to_string();
    ctx.request_ctx = Some(request);
    let proxy = WafProxy::new(Arc::new(HostRouter::new()), Arc::new(engine));

    let (mut client, server) = tokio::io::duplex(1 << 20);
    let mut session = Session::new_h1(Box::new(server));
    let head = format!(
        "PUT /account/notes HTTP/1.1\r\nHost: example.com\r\nContent-Type: {}\r\nContent-Length: {len}\r\n\r\n",
        content_type()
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

/// A reused keep-alive connection the origin had closed: the error Pingora
/// retries, on a reused connection only.
fn reused_connection_closed() -> Error {
    let mut e = *Error::new(ErrorType::ConnectionClosed);
    e.retry = RetryType::ReusedOnly;
    e
}

fn peer() -> HttpPeer {
    HttpPeer::new("127.0.0.1:9", false, String::new())
}

/// Send the first 64 KiB of `body`, fail the upstream connection, and replay
/// what Pingora's retry buffer holds before the rest: the first attempt's
/// outcome and the retry's.
async fn retried(body: &[u8]) -> Result<(Filtered, Filtered), Box<dyn std::error::Error>> {
    let (head, rest) = body.split_at(64 * 1024);
    let engine = shipped_engine()?;
    let (proxy, mut ctx, mut session, mut client) = proxied(engine, body.len()).await?;

    let mut first = Filtered::default();
    send_and_filter(&proxy, &mut session, &mut client, &mut ctx, head, false, &mut first).await?;
    assert!(!session.as_ref().retry_buffer_truncated());

    let e = proxy.error_while_proxy(
        &peer(),
        &mut session,
        Box::new(reused_connection_closed()),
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
    if second.refused.is_none() {
        send_and_filter(&proxy, &mut session, &mut client, &mut ctx, rest, true, &mut second).await?;
    }
    Ok((first, second))
}

/// A retried multipart `PUT` is inspected again from byte 0 with a fresh
/// parse: the replayed first window opens the envelope again rather than
/// continuing the first attempt's `notes` field, and the new upstream
/// receives exactly the body.
#[tokio::test]
async fn a_retried_multipart_request_is_inspected_again_from_byte_zero() -> TestResult {
    let body = form("Delivered on time, thank you.");
    let (first, second) = retried(&body).await?;
    assert_eq!(first.refused, None, "the first attempt passes");
    assert_eq!(second.refused, None, "the retried body passes");
    assert!(
        second.forwarded == body,
        "the new upstream receives exactly the body ({} of {} bytes)",
        second.forwarded.len(),
        body.len()
    );
    Ok(())
}

/// The fresh parse a retry starts still finds the payload later in the
/// continued field.
#[tokio::test]
async fn a_retried_multipart_request_still_refuses_its_payload() -> TestResult {
    let (first, second) = retried(&form(SQLI)).await?;
    assert_eq!(first.refused, None, "the payload is past the first attempt's bytes");
    assert_eq!(second.refused, Some(403), "the retried body is refused");
    Ok(())
}
