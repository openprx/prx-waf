//! The HTTP/3 front end must hand an upstream redirect to the client instead of
//! following it, must not honour proxy environment variables when it dials an
//! origin, and must refuse a backslash in `:path` before any upstream call.
//!
//! Everything runs through the real QUIC listener, as in `metrics_host_label.rs`.

use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use gateway::UpstreamTimeouts;
use gateway::http3::start_http3_server;
use gateway::router::HostRouter;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use waf_common::HostConfig;
use waf_common::metrics::{self, MetricsConfig};
use waf_engine::{WafEngine, WafEngineConfig};
use waf_storage::Database;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type H3Send = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

/// The certificate index the listener serves, holding one certificate.
fn cert_store(cert_pem: String, key_pem: String) -> Arc<gateway::cert_index::CertStore> {
    let store = gateway::cert_index::CertStore::new();
    store.apply(
        &gateway::cert_index::Gathered {
            candidates: vec![gateway::cert_index::CertCandidate {
                id: "test".to_owned(),
                kind: gateway::cert_index::SourceKind::ProxyFiles,
                bind: Vec::new(),
                material: Ok((cert_pem, key_pem)),
                pinned: false,
            }],
            store_unavailable: None,
        },
        chrono::Utc::now(),
    );
    store
}

/// The request head ceiling the listener runs with in these tests: the default
/// of `[proxy.http2] max_header_list_size_bytes`.
const HEAD_LIMIT: u32 = 65_536;

const SITE: &str = "h3.example.invalid";

/// Backslash, built at run time so no tool can fold it into an escape.
const BS: char = '\x5c';

/// A TCP listener that answers every connection with `reply` and counts them.
async fn serve(reply: String) -> Result<(u16, Arc<AtomicUsize>), Box<dyn std::error::Error>> {
    let (port, hits, _heads) = serve_recording(reply).await?;
    Ok((port, hits))
}

type Heads = Arc<tokio::sync::Mutex<Vec<String>>>;

/// [`serve`], also keeping the bytes each connection sent first.
async fn serve_recording(reply: String) -> Result<(u16, Arc<AtomicUsize>, Heads), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    let heads: Heads = Arc::default();
    let recorded = Arc::clone(&heads);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            let reply = reply.clone();
            let recorded = Arc::clone(&recorded);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                recorded
                    .lock()
                    .await
                    .push(String::from_utf8_lossy(buf.get(..n).unwrap_or_default()).into_owned());
                let _ = sock.write_all(reply.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    Ok((port, hits, heads))
}

fn ok_reply(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn site(origin_port: u16) -> Arc<HostConfig> {
    Arc::new(HostConfig {
        code: format!("{SITE}:443"),
        host: SITE.to_owned(),
        port: 443,
        remote_host: "127.0.0.1".to_owned(),
        remote_port: origin_port,
        start_status: true,
        ..HostConfig::default()
    })
}

/// How long a client connection may go without hearing from the listener.
/// With keep-alives every second a quiet live connection stays open, and a
/// listener that is not there fails a test in seconds instead of after quinn's
/// default of 30 s per handshake attempt.
const CLIENT_IDLE: Duration = Duration::from_secs(5);

/// Times the listener is started on a fresh port before a test gives up.
const LISTENER_ATTEMPTS: usize = 5;

type Cert = rustls::pki_types::CertificateDer<'static>;

/// A client endpoint trusting `cert` that gives up on a silent peer after
/// `idle`.
fn client_endpoint(cert: Cert, idle: Duration) -> Result<quinn::Endpoint, Box<dyn std::error::Error>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert)?;
    let mut tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls)?;
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(quinn::IdleTimeout::try_from(idle)?));
    transport.keep_alive_interval(Some(Duration::from_secs(1)));
    let mut client = quinn::ClientConfig::new(Arc::new(quic));
    client.transport_config(Arc::new(transport));
    let mut endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0)))?;
    endpoint.set_default_client_config(client);
    Ok(endpoint)
}

/// Start the real HTTP/3 listener in front of an origin on `origin_port` and
/// return its address and certificate once it has completed a handshake.
///
/// The listener binds its own socket, so its port comes from binding port 0
/// and releasing it, and another socket can take the port in between. When no
/// handshake completes, the listener is started again on a fresh port, and the
/// error it stopped with is reported instead of being lost in its task.
async fn start_listener(
    origin_port: u16,
    timeouts: UpstreamTimeouts,
) -> Result<(SocketAddr, Cert), Box<dyn std::error::Error>> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let router = Arc::new(HostRouter::new());
    router.register(&site(origin_port));
    let engine = Arc::new(WafEngine::new(
        Arc::new(Database::connect_lazy_for_tests()?),
        WafEngineConfig::default(),
    ));
    let mut failures = Vec::new();
    for _ in 0..LISTENER_ATTEMPTS {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let addr = socket.local_addr()?;
        drop(socket);
        let key = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
        let cert = key.cert.der().clone();
        let mut server = tokio::spawn(start_http3_server(
            addr,
            cert_store(key.cert.pem(), key.signing_key.serialize_pem()),
            gateway::http3::Http3Service {
                upstream_tls_verify: false,
                smuggling_detection: false,
                upstream_timeouts: timeouts,
                max_head_bytes: HEAD_LIMIT,
                request_hygiene: gateway::RequestHygiene::default(),
                ..gateway::http3::Http3Service::new(Arc::clone(&engine), Arc::clone(&router))
            },
        ));
        match listener_answers(addr, cert.clone(), &mut server).await {
            Ok(()) => return Ok((addr, cert)),
            Err(failure) => {
                server.abort();
                failures.push(format!("{addr}: {failure}"));
            }
        }
    }
    Err(format!("the HTTP/3 listener never came up: {failures:?}").into())
}

/// Wait up to five seconds for a handshake with the listener at `addr`; the
/// listener's own error if its task ends first.
async fn listener_answers(
    addr: SocketAddr,
    cert: Cert,
    server: &mut tokio::task::JoinHandle<anyhow::Result<()>>,
) -> Result<(), String> {
    let endpoint = client_endpoint(cert, Duration::from_secs(1)).map_err(|e| e.to_string())?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut last = String::from("no attempt");
    while Instant::now() < deadline {
        if server.is_finished() {
            return Err(match server.await {
                Ok(Ok(())) => "the listener stopped".to_owned(),
                Ok(Err(e)) => format!("the listener stopped: {e:#}"),
                Err(e) => format!("the listener task failed: {e}"),
            });
        }
        match endpoint.connect(addr, "localhost") {
            Ok(connecting) => match connecting.await {
                Ok(conn) => {
                    conn.close(quinn::VarInt::from_u32(0x100), b"");
                    return Ok(());
                }
                Err(e) => last = e.to_string(),
            },
            Err(e) => last = e.to_string(),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(format!("no handshake within 5 s: {last}"))
}

/// Start the real HTTP/3 listener in front of an origin on `origin_port` and
/// return a connected client.
async fn start_h3(origin_port: u16, timeouts: UpstreamTimeouts) -> Result<H3Send, Box<dyn std::error::Error>> {
    let (addr, cert) = start_listener(origin_port, timeouts).await?;
    h3_client(addr, cert).await
}

async fn h3_client(addr: SocketAddr, cert: Cert) -> Result<H3Send, Box<dyn std::error::Error>> {
    let endpoint = client_endpoint(cert, CLIENT_IDLE)?;
    let conn = endpoint.connect(addr, "localhost")?.await?;
    let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(conn)).await?;
    tokio::spawn(async move {
        let _closed = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    Ok(send)
}

/// One GET over HTTP/3; returns the response head and body.
async fn get(
    send: &mut H3Send,
    path_and_query: &str,
    extra: &[(&str, &str)],
) -> Result<(http::response::Parts, Vec<u8>), Box<dyn std::error::Error>> {
    let mut request = http::Request::get(format!("https://{SITE}{path_and_query}"))
        .header("user-agent", "Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0");
    for (k, v) in extra {
        request = request.header(*k, *v);
    }
    let mut stream = send.send_request(request.body(())?).await?;
    stream.finish().await?;
    let (parts, ()) = stream.recv_response().await?.into_parts();
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await? {
        use bytes::Buf as _;
        body.extend_from_slice(chunk.copy_to_bytes(chunk.remaining()).as_ref());
    }
    Ok((parts, body))
}

/// An origin that redirects to a second listener, and that second listener.
async fn redirecting_origin() -> Result<(u16, Arc<AtomicUsize>, Arc<AtomicUsize>), Box<dyn std::error::Error>> {
    let (internal_port, internal_hits) = serve(ok_reply("INTERNAL-ONLY")).await?;
    let (origin_port, origin_hits) = serve(format!(
        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{internal_port}/internal\r\n\
         Set-Cookie: sid=abc; Path=/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    ))
    .await?;
    Ok((origin_port, origin_hits, internal_hits))
}

async fn assert_redirect_passes_through(
    send: &mut H3Send,
    extra: &[(&str, &str)],
    internal: &AtomicUsize,
) -> TestResult {
    let (head, body) = get(send, "/redirect", extra).await?;
    assert_eq!(
        head.status.as_u16(),
        302,
        "the origin's 302 reaches the client as a 302"
    );
    let location = head.headers.get("location").and_then(|v| v.to_str().ok()).unwrap_or("");
    assert!(
        location.ends_with("/internal"),
        "Location is relayed intact: {location:?}"
    );
    assert_eq!(
        head.headers.get("set-cookie").and_then(|v| v.to_str().ok()),
        Some("sid=abc; Path=/"),
        "Set-Cookie is relayed intact"
    );
    assert_eq!(body, Vec::<u8>::new());
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        internal.load(Ordering::SeqCst),
        0,
        "the redirect target received a request"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upstream_redirect_is_relayed_not_followed() -> TestResult {
    let (origin, origin_hits, internal) = redirecting_origin().await?;
    let mut send = start_h3(origin, UpstreamTimeouts::default()).await?;
    assert_redirect_passes_through(&mut send, &[("metadata-flavor", "Google")], &internal).await?;
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upstream_redirect_is_relayed_on_the_stream_exempt_client_too() -> TestResult {
    let (origin, origin_hits, internal) = redirecting_origin().await?;
    // A read bound plus the exemption builds the second client; an
    // event-stream `Accept` selects it.
    let timeouts = UpstreamTimeouts {
        read: Some(Duration::from_secs(30)),
        stream_exempt: true,
        ..UpstreamTimeouts::default()
    };
    let mut send = start_h3(origin, timeouts).await?;
    assert_redirect_passes_through(&mut send, &[("accept", "text/event-stream")], &internal).await?;
    // And the bounded client of the same listener.
    assert_redirect_passes_through(&mut send, &[], &internal).await?;
    assert_eq!(origin_hits.load(Ordering::SeqCst), 2);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_backslash_in_the_path_is_refused_before_the_upstream() -> TestResult {
    assert!(
        metrics::init(&MetricsConfig::default()),
        "the only test in this binary that initialises the registry"
    );
    let (origin, origin_hits, heads) = serve_recording(ok_reply("origin")).await?;
    let mut send = start_h3(origin, UpstreamTimeouts::default()).await?;

    for path in [format!("/{BS}admin"), format!("/a/{BS}b")] {
        let (head, _) = get(&mut send, &path, &[]).await?;
        assert_eq!(head.status.as_u16(), 400, "{path:?} is refused");
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(origin_hits.load(Ordering::SeqCst), 0, "the origin received a request");

    // A clean path still goes through.
    let (head, body) = get(&mut send, "/admin", &[]).await?;
    assert_eq!(head.status.as_u16(), 200);
    assert_eq!(body, b"origin");
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1);

    // A backslash in the query is not a path differential: HTTP/1.1 and HTTP/2
    // accept it, so it is forwarded, unchanged.
    let query = format!("/ok?x={BS}y");
    let (head, _) = get(&mut send, &query, &[]).await?;
    assert_eq!(head.status.as_u16(), 200, "{query:?} is forwarded");
    assert_eq!(origin_hits.load(Ordering::SeqCst), 2);
    let received = heads.lock().await.join("\n");
    assert!(
        received.contains(&format!("GET {query} HTTP/1.1")),
        "the query reached the origin unchanged: {received}"
    );

    // Counted as the other pre-routing refusals are: a block on `__other__`.
    let text = metrics::encode().ok_or("metrics are enabled")??;
    let has = |name: &str, labels: &str| text.lines().any(|l| l == format!("{name}{{{labels}}} 2"));
    assert!(
        has("prxwaf_requests_total", r#"host="__other__",action="block""#),
        "{text}"
    );
    assert!(
        has("prxwaf_responses_total", r#"host="__other__",status="4xx""#),
        "{text}"
    );
    Ok(())
}

/// `count` distinct small header names, so neither per-name cap (64 lines, 32
/// KiB folded) can trigger before the whole-head ceiling does. Each field is 4
/// + 1 + 32 = 37 bytes by the RFC 9114 section 4.2.2 count (38 from `h1000` on).
fn many_small_headers(count: usize) -> Vec<(String, String)> {
    (0..count).map(|i| (format!("h{i:03}"), "v".to_owned())).collect()
}

/// A QUIC variable-length integer (RFC 9000 section 16), 4-byte form.
const fn varint(value: u32) -> [u8; 4] {
    (value | 0x8000_0000).to_be_bytes()
}

/// One request head as raw HTTP/3 bytes: a HEADERS frame whose QPACK block uses
/// only the static table and literal fields. Written by hand because the h3
/// client refuses to send a head larger than the ceiling the server advertised,
/// and a hostile client does not.
fn raw_head(path: &str, extra: &[(String, String)]) -> Vec<u8> {
    let mut block = vec![0x00, 0x00, 0xd1, 0xd7]; // prefix; :method GET; :scheme https
    // `user-agent` (static index 95, past the 4-bit prefix) with a browser value.
    let agent = "Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0";
    block.extend_from_slice(&[0x5f, 80, u8::try_from(agent.len()).unwrap_or(0)]);
    block.extend_from_slice(agent.as_bytes());
    let mut field = |name_ref: Option<u8>, name: &str, value: &str| {
        if let Some(index) = name_ref {
            // Literal field line with a static name reference.
            block.push(0x50 | index);
        } else {
            // Literal field line with a literal name (fewer than 7 bytes).
            block.push(0x20 | u8::try_from(name.len()).unwrap_or(0));
            block.extend_from_slice(name.as_bytes());
        }
        block.push(u8::try_from(value.len()).unwrap_or(0));
        block.extend_from_slice(value.as_bytes());
    };
    field(Some(0), ":authority", SITE);
    field(Some(1), ":path", path);
    for (name, value) in extra {
        field(None, name, value);
    }
    let mut out = vec![0x01];
    out.extend_from_slice(&varint(u32::try_from(block.len()).unwrap_or(0)));
    out.extend_from_slice(&block);
    out
}

/// Send `head` on a fresh request stream of a raw QUIC connection to the h3
/// listener and return every byte the server answered with, until it finishes
/// or resets the stream.
async fn raw_exchange(addr: SocketAddr, cert: Cert, head: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let endpoint = client_endpoint(cert, CLIENT_IDLE)?;
    let conn = endpoint.connect(addr, "localhost")?.await?;
    // The client control stream, with an empty SETTINGS frame.
    let mut control = conn.open_uni().await?;
    control.write_all(&[0x00, 0x04, 0x00]).await?;
    let (mut tx, mut rx) = conn.open_bi().await?;
    tx.write_all(head).await?;
    tx.finish()?;
    let answer = tokio::time::timeout(Duration::from_secs(5), rx.read_to_end(1 << 20)).await?;
    Ok(answer.unwrap_or_default())
}

/// A head just under the ceiling is forwarded; a head over it is refused by the
/// listener with 431 and never reaches the origin.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_head_over_the_ceiling_is_refused_before_the_upstream() -> TestResult {
    let (origin, origin_hits) = serve(ok_reply("origin")).await?;
    let (addr, cert) = start_listener(origin, UpstreamTimeouts::default()).await?;

    // 1500 fields of 37 bytes is about 55 KiB: under the 64 KiB ceiling.
    let mut send = h3_client(addr, cert.clone()).await?;
    let under = many_small_headers(1500);
    let refs: Vec<(&str, &str)> = under.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let (head, body) = get(&mut send, "/under", &refs).await?;
    assert_eq!(head.status.as_u16(), 200, "a head under the ceiling is served");
    assert_eq!(body, b"origin");
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1);

    // The same shape on the raw path is served too, so the refusal below is the
    // size and not the hand-made encoding.
    let answer = raw_exchange(addr, cert.clone(), &raw_head("/raw-under", &under)).await?;
    assert!(
        String::from_utf8_lossy(&answer).contains("origin"),
        "a raw head under the ceiling is served: {answer:?}"
    );
    assert_eq!(origin_hits.load(Ordering::SeqCst), 2);

    // 2000 fields is about 73 KiB: over it. The listener answers 431.
    let over = many_small_headers(2000);
    let answer = raw_exchange(addr, cert, &raw_head("/over", &over)).await?;
    // A HEADERS frame whose `:status` value is the Huffman-coded string "431".
    assert!(
        answer.first() == Some(&0x01) && answer.ends_with(&[0x83, 0x69, 0x90, 0xff]),
        "an over-long head is answered 431: {answer:?}"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        origin_hits.load(Ordering::SeqCst),
        2,
        "the over-long head reached the origin"
    );
    Ok(())
}

/// Name of the child half of [`proxy_environment_is_ignored`].
const CHILD: &str = "proxy_environment_child";
/// Set only in the child process; carries the address of the decoy proxy.
const CHILD_ENV: &str = "H3_REDIRECT_TEST_DECOY_PROXY";

/// The decoy proxy must never be dialled. The process environment is not
/// touched here (`unsafe_code` is denied, and other tests share it): the test
/// re-runs this binary with proxy variables set on the child only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_environment_is_ignored() -> TestResult {
    let (proxy_port, proxy_hits) =
        serve("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into()).await?;
    let proxy = format!("http://127.0.0.1:{proxy_port}");
    let exe = std::env::current_exe()?;
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(exe)
            .args(["--exact", CHILD, "--nocapture", "--test-threads=1"])
            .env(CHILD_ENV, "1")
            .env("HTTP_PROXY", &proxy)
            .env("http_proxy", &proxy)
            .env("ALL_PROXY", &proxy)
            .env("all_proxy", &proxy)
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .output()
    })
    .await??;
    let log = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "the child run failed:\n{log}");
    assert!(log.contains("child ran"), "the child test did not run:\n{log}");
    assert_eq!(
        proxy_hits.load(Ordering::SeqCst),
        0,
        "the origin was dialled through the proxy"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(
    clippy::print_stdout,
    reason = "the parent process reads this marker from the child's output"
)]
async fn proxy_environment_child() -> TestResult {
    if std::env::var_os(CHILD_ENV).is_none() {
        return Ok(()); // only meaningful when re-run by the parent
    }
    let (origin, origin_hits) = serve(ok_reply("origin")).await?;
    let mut send = start_h3(origin, UpstreamTimeouts::default()).await?;
    let (head, body) = get(&mut send, "/", &[]).await?;
    assert_eq!(head.status.as_u16(), 200, "the request must reach the origin directly");
    assert_eq!(body, b"origin");
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1);
    println!("child ran");
    Ok(())
}
