//! `[content_security.body] max_data_bytes` through the gateway's own call
//! sites (B58).
//!
//! The shipped limit is 1 MiB of data. A JSON body that declares more is
//! refused with 413 by `request_filter`, in the header phase, so the upstream
//! never sees a byte of it. One that declares no usable length is refused by
//! `request_body_filter` at the window that crosses the limit, after only
//! inspected windows went upstream. A 900 KB JSON body goes upstream whole.
//! Every engine is built from the shipped `configs/default.toml` with the CRS
//! loaded and frozen Lane 1 and Lane 2 clocks.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use gateway::context::GatewayCtx;
use gateway::proxy::WafProxy;
use gateway::router::HostRouter;
use pingora_core::ErrorType;
use pingora_proxy::{ProxyHttp, Session};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use waf_common::config::load_config;
use waf_common::{DefenseConfig, HostConfig, RequestCtx};
use waf_engine::checks::content_security::Lane2Clock;
use waf_engine::{RuntimeContentSecurityConfig, WafEngine, WafEngineConfig};
use waf_storage::Database;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BROWSER_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
                          (KHTML, like Gecko) Chrome/120.0 Safari/537.36";

/// The shipped `max_data_bytes`.
const LIMIT: usize = 1024 * 1024;

fn frozen_clock() -> Lane2Clock {
    let frozen = Instant::now();
    Lane2Clock::from_fn(move || frozen)
}

fn shipped_engine() -> Result<WafEngine, Box<dyn std::error::Error>> {
    // CRS and rule files are resolved relative to the working directory.
    std::env::set_current_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."))?;
    let cfg = load_config("configs/default.toml")?;
    let mut content_security = RuntimeContentSecurityConfig::compile(&cfg.content_security)?;
    content_security.lane2_clock = frozen_clock();
    content_security.lane1_clock = frozen_clock();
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

/// The shipped defense toggles, rate limiting off: these tests send several
/// requests from one address.
fn host() -> Arc<HostConfig> {
    Arc::new(HostConfig {
        code: "h1".into(),
        host: "example.com".into(),
        guard_status: true,
        start_status: true,
        defense_config: DefenseConfig {
            cc: false,
            ..DefenseConfig::default()
        },
        ..HostConfig::default()
    })
}

/// A benign JSON document of exactly `len` bytes.
fn json_body(len: usize) -> Vec<u8> {
    let mut body = String::from(r#"{"records":["#);
    let mut i = 0;
    while body.len() + 80 < len {
        if i > 0 {
            body.push(',');
        }
        let _ = write!(body, r#"{{"id":{i},"sku":"SKU-{i:05}","qty":2}}"#);
        i += 1;
    }
    body.push_str(r#"],"note":""#);
    while body.len() + 2 < len {
        body.push('x');
    }
    body.push_str(r#""}"#);
    body.into_bytes()
}

/// What one `request_body_filter` run did: the bytes it released upstream,
/// and the status it refused with, if it did.
#[derive(Debug, Default)]
struct Filtered {
    forwarded: Vec<u8>,
    refused: Option<u16>,
}

/// A Pingora session that has read a JSON `POST` head with `declared` as its
/// `Content-Length`. The duplex end returned is the client.
async fn session(declared: usize) -> Result<(Session, DuplexStream), Box<dyn std::error::Error>> {
    let (mut client, server) = tokio::io::duplex(4 << 20);
    let mut session = Session::new_h1(Box::new(server));
    let head = format!(
        "POST /api/v1/orders HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\n\
         User-Agent: {BROWSER_UA}\r\nAccept: application/json\r\nContent-Length: {declared}\r\n\r\n"
    );
    client.write_all(head.as_bytes()).await?;
    assert!(session.read_request().await?, "the request head is read");
    Ok((session, client))
}

/// The response head the proxy wrote to the client, up to its blank line.
async fn response_head(client: &mut DuplexStream) -> Result<String, Box<dyn std::error::Error>> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let read = tokio::time::timeout(Duration::from_secs(5), client.read(&mut byte)).await??;
        if read == 0 {
            break;
        }
        head.extend_from_slice(&byte);
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}

/// The context `request_filter` leaves for the body phase, built directly:
/// a request whose head declared `declared` bytes, as the gateway records a
/// chunked request (`0`) or one past the header phase.
fn body_phase_ctx(engine: &WafEngine, declared: usize) -> GatewayCtx {
    let headers = HashMap::from([
        ("content-type".to_string(), "application/json".to_string()),
        ("user-agent".to_string(), BROWSER_UA.to_string()),
        ("accept".to_string(), "application/json".to_string()),
        ("host".to_string(), "example.com".to_string()),
    ]);
    let request = RequestCtx {
        req_id: "body-data-limit".into(),
        client_ip: std::net::IpAddr::from([203, 0, 113, 9]),
        client_port: 0,
        method: "POST".into(),
        host: "example.com".into(),
        port: 80,
        path: "/api/v1/orders".into(),
        query: String::new(),
        headers,
        body_preview: Bytes::new(),
        content_length: u64::try_from(declared).unwrap_or(u64::MAX),
        is_tls: false,
        host_config: host(),
        geo: None,
    };
    GatewayCtx {
        content_inspection: engine.new_content_inspection_state(),
        request_ctx: Some(request),
        ..GatewayCtx::default()
    }
}

/// Send `body` from the client in 16 KiB reads through the real
/// `request_body_filter`, stopping at a refusal.
async fn send_body(
    proxy: &WafProxy,
    session: &mut Session,
    client: &mut DuplexStream,
    ctx: &mut GatewayCtx,
    body: &[u8],
) -> Result<Filtered, Box<dyn std::error::Error>> {
    let mut out = Filtered::default();
    let mut reads = body.chunks(16 * 1024).peekable();
    while let Some(read) = reads.next() {
        client.write_all(read).await?;
        let mut got = 0;
        while got < read.len() {
            let chunk = session.read_request_body().await?.ok_or("the client sent more body")?;
            got += chunk.len();
            let end_of_stream = reads.peek().is_none() && got >= read.len();
            let mut chunk = Some(chunk);
            match proxy.request_body_filter(session, &mut chunk, end_of_stream, ctx).await {
                Ok(()) => {
                    if let Some(released) = chunk {
                        out.forwarded.extend_from_slice(&released);
                    }
                }
                Err(e) => {
                    out.refused = Some(match e.etype() {
                        ErrorType::HTTPStatus(status) => *status,
                        _ => 0,
                    });
                    return Ok(out);
                }
            }
        }
    }
    Ok(out)
}

/// A 2 MiB JSON body is refused with 413 by `request_filter`, in the header
/// phase: the proxy answers before it reads a body byte, so no upstream is
/// chosen and none is sent anything.
#[tokio::test]
async fn a_declared_body_over_the_limit_is_refused_before_the_upstream_sees_a_byte() -> TestResult {
    let engine = shipped_engine()?;
    let router = Arc::new(HostRouter::new());
    router.register(&host());
    let proxy = WafProxy::new(router, Arc::new(engine));
    let (mut session, mut client) = session(2 * LIMIT).await?;
    let mut ctx = GatewayCtx::default();
    let answered = proxy.request_filter(&mut session, &mut ctx).await?;
    assert!(answered, "request_filter answered the request itself");
    let head = response_head(&mut client).await?;
    assert!(head.starts_with("HTTP/1.1 413"), "{head}");
    assert_eq!(
        ctx.content_inspection.lane1_scanned_bytes().1,
        0,
        "no body byte was inspected, let alone forwarded"
    );
    Ok(())
}

/// A body whose head declared no usable length (as a chunked one) is
/// refused at the window that crosses the limit; only inspected windows,
/// none past the limit, went upstream.
#[tokio::test]
async fn a_chunked_body_over_the_limit_is_refused_at_the_crossing_window() -> TestResult {
    let engine = shipped_engine()?;
    let body = json_body(2 * LIMIT);
    let mut ctx = body_phase_ctx(&engine, 0);
    let proxy = WafProxy::new(Arc::new(HostRouter::new()), Arc::new(engine));
    let (mut session, mut client) = session(body.len()).await?;
    let out = send_body(&proxy, &mut session, &mut client, &mut ctx, &body).await?;
    assert_eq!(out.refused, Some(413), "refused with 413");
    assert!(
        out.forwarded.len() <= LIMIT,
        "only bytes within the limit went upstream: {}",
        out.forwarded.len()
    );
    assert!(body.starts_with(&out.forwarded), "and they are the body's first bytes");
    Ok(())
}

/// A 900 KB JSON body is under the limit: it is inspected window by window
/// and goes upstream whole.
#[tokio::test]
async fn a_900_kb_json_body_is_forwarded_whole() -> TestResult {
    let engine = shipped_engine()?;
    let body = json_body(900_000);
    assert_eq!(body.len(), 900_000);
    let mut ctx = body_phase_ctx(&engine, body.len());
    let proxy = WafProxy::new(Arc::new(HostRouter::new()), Arc::new(engine));
    let (mut session, mut client) = session(body.len()).await?;
    let out = send_body(&proxy, &mut session, &mut client, &mut ctx, &body).await?;
    assert_eq!(out.refused, None, "the body passes");
    assert!(out.forwarded == body, "and goes upstream whole");
    let (_, body_scanned) = ctx.content_inspection.lane1_scanned_bytes();
    assert!(
        body_scanned >= 900_000,
        "Lane 1 read every window of it: {body_scanned} bytes"
    );
    Ok(())
}
