//! The HTTP/3 listener bounds what h3 holds of a frame by the request head
//! limit: a frame h3 must hold whole to parse it is refused from its declared
//! length, and a frame of unknown type is discarded as it arrives.
//!
//! Everything runs over raw QUIC against the real listener, because the h3
//! client refuses to send what a hostile client sends.
//!
//! The bound is proved from the client side through QUIC flow control: a sender
//! can write only the stream credit the receiver has granted, which is the
//! initial stream window (quinn's default, 1 250 000 bytes) plus what the
//! receiving application has consumed. So the bytes a test manages to write
//! before the stream is stopped, the connection closes or its time budget runs
//! out are an upper bound on what the listener consumed, plus one window.

use std::fmt::Write as _;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use gateway::UpstreamTimeouts;
use gateway::http3::start_http3_server;
use gateway::router::HostRouter;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use waf_common::HostConfig;
use waf_engine::checks::content_security::Lane2Clock;
use waf_engine::{RuntimeContentSecurityConfig, WafEngine, WafEngineConfig};
use waf_storage::Database;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type AnyResult<T> = Result<T, Box<dyn std::error::Error>>;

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

/// The default of `[proxy.http2] max_header_list_size_bytes`, which the
/// listener also takes as its head limit.
const HEAD_LIMIT: u32 = 65_536;

/// Upper bound on what a client can write against a bounded frame: one stream
/// window (1 250 000), the frame ceiling (65 538) and 64 KiB of slack come to
/// 1 381 074 bytes at the default limit; the tests allow 1.5 MiB.
const WRITE_BOUND: usize = 1_572_864;

const MIB: usize = 1 << 20;

const SITE: &str = "h3.example.invalid";

// HTTP/3 frame types (RFC 9114 section 7.2) and error codes (section 8.1).
const HEADERS: u64 = 0x01;
const DATA: u64 = 0x00;
const GOAWAY: u64 = 0x07;
const H2_PING: u64 = 0x06;
const GREASE: u64 = 0x21;
const PRIORITY_UPDATE: u64 = 0xf0700;
const H3_NO_ERROR: u64 = 0x100;
const H3_FRAME_UNEXPECTED: u64 = 0x105;
const H3_EXCESSIVE_LOAD: u64 = 0x107;
const H3_REQUEST_CANCELLED: u64 = 0x10c;

// ── Captured log ──────────────────────────────────────────────────────────────

/// Every WARN or ERROR event of this test binary, one line each.
type Lines = Arc<parking_lot::Mutex<Vec<String>>>;

struct LogCapture {
    lines: Lines,
}

struct LineWriter<'a>(&'a mut String);

impl tracing::field::Visit for LineWriter<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.0, "{value:?}");
        } else {
            let _ = write!(self.0, " {}={value:?}", field.name());
        }
    }
}

impl tracing::Subscriber for LogCapture {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() <= tracing::Level::WARN
    }

    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        Some(tracing::level_filters::LevelFilter::WARN)
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut line = String::new();
        event.record(&mut LineWriter(&mut line));
        self.lines.lock().push(line);
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// The log of this binary, captured from the first listener on.
fn logs() -> Lines {
    static LINES: OnceLock<Lines> = OnceLock::new();
    Arc::clone(LINES.get_or_init(|| {
        let lines = Lines::default();
        let _ = tracing::subscriber::set_global_default(LogCapture {
            lines: Arc::clone(&lines),
        });
        lines
    }))
}

/// The first captured line `wanted` accepts, waiting up to five seconds for the
/// listener's task to write it.
async fn log_line(wanted: impl Fn(&str) -> bool) -> Option<String> {
    for _ in 0..50 {
        let found = logs().lock().iter().find(|l| wanted(l)).cloned();
        if found.is_some() {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    None
}

// ── Origin and listener ───────────────────────────────────────────────────────

/// A TCP origin that reads each whole request, counts the requests and the body
/// bytes they carried, and answers 200 `origin`.
struct Origin {
    port: u16,
    hits: Arc<AtomicUsize>,
    body_bytes: Arc<AtomicUsize>,
}

impl Origin {
    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

async fn serve() -> AnyResult<Origin> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let hits = Arc::new(AtomicUsize::new(0));
    let body_bytes = Arc::new(AtomicUsize::new(0));
    let (h, b) = (Arc::clone(&hits), Arc::clone(&body_bytes));
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            h.fetch_add(1, Ordering::SeqCst);
            let b = Arc::clone(&b);
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut buf = vec![0u8; 64 * 1024];
                let head_end = loop {
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    request.extend_from_slice(buf.get(..n).unwrap_or_default());
                    if let Some(at) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                        break at + 4;
                    }
                };
                let head = String::from_utf8_lossy(request.get(..head_end).unwrap_or_default()).to_lowercase();
                let length = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                let mut have = request.len() - head_end;
                while have < length {
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    have += n;
                }
                b.fetch_add(have, Ordering::SeqCst);
                let reply = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\norigin";
                let _ = sock.write_all(reply.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    Ok(Origin { port, hits, body_bytes })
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
fn client_endpoint(cert: Cert, idle: Duration) -> AnyResult<quinn::Endpoint> {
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

/// Start the real HTTP/3 listener, with `head_limit` as its head limit, in
/// front of an origin on `origin_port`; return its address and certificate
/// once it has completed a handshake.
///
/// The listener binds its own socket, so its port comes from binding port 0
/// and releasing it, and another socket can take the port in between. When no
/// handshake completes, the listener is started again on a fresh port, and the
/// error it stopped with is reported instead of being lost in its task.
async fn start_listener(origin_port: u16, head_limit: u32) -> AnyResult<(SocketAddr, Cert)> {
    let _ = logs();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let router = Arc::new(HostRouter::new());
    router.register(&site(origin_port));
    // Lane 1's deadline on a clock that never moves: since B58 Lane 1 reads
    // every window of the 1 MiB upload below, which a debug build scans more
    // slowly than the deadline allows. The deadline has its own tests.
    let frozen = Instant::now();
    let engine = Arc::new(WafEngine::new(
        Arc::new(Database::connect_lazy_for_tests()?),
        WafEngineConfig {
            content_security: RuntimeContentSecurityConfig {
                lane1_clock: Lane2Clock::from_fn(move || frozen),
                ..RuntimeContentSecurityConfig::default()
            },
            ..WafEngineConfig::default()
        },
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
                upstream_timeouts: UpstreamTimeouts::default(),
                max_head_bytes: head_limit,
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

/// A raw QUIC connection to the listener, with the client control stream open
/// and an empty SETTINGS frame sent on it.
struct RawConn {
    _endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    control: quinn::SendStream,
}

async fn raw_conn(addr: SocketAddr, cert: Cert) -> AnyResult<RawConn> {
    let endpoint = client_endpoint(cert, CLIENT_IDLE)?;
    let conn = endpoint.connect(addr, "localhost")?.await?;
    let mut control = conn.open_uni().await?;
    // Stream type 0x00 (control), then SETTINGS with no entries.
    control.write_all(&[0x00, 0x04, 0x00]).await?;
    Ok(RawConn {
        _endpoint: endpoint,
        conn,
        control,
    })
}

// ── Wire encoding ─────────────────────────────────────────────────────────────

/// A QUIC variable-length integer (RFC 9000 section 16), shortest form.
fn varint(value: u64) -> Vec<u8> {
    if let Ok(v) = u8::try_from(value)
        && v < 0x40
    {
        return vec![v];
    }
    if let Ok(v) = u16::try_from(value)
        && v < 0x4000
    {
        return (v | 0x4000).to_be_bytes().to_vec();
    }
    if let Ok(v) = u32::try_from(value)
        && v < 0x4000_0000
    {
        return (v | 0x8000_0000).to_be_bytes().to_vec();
    }
    (value | 0xc000_0000_0000_0000).to_be_bytes().to_vec()
}

/// A frame header: the type, then the declared payload length.
fn frame_header(ty: u64, len: usize) -> Vec<u8> {
    let mut out = varint(ty);
    out.extend_from_slice(&varint(u64::try_from(len).unwrap_or(u64::MAX)));
    out
}

/// A whole frame.
fn frame(ty: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = frame_header(ty, payload.len());
    out.extend_from_slice(payload);
    out
}

/// One request head as a raw HEADERS frame whose QPACK block uses only the
/// static table and literal fields; `post` picks `POST` over `GET`. Extra field
/// names must be shorter than 7 bytes and values shorter than 127.
fn raw_head(post: bool, path: &str, extra: &[(String, String)]) -> Vec<u8> {
    // Field section prefix; `:method` GET (static 17) or POST (20); `:scheme` https (23).
    let mut block = vec![0x00, 0x00, if post { 0xd4 } else { 0xd1 }, 0xd7];
    // `user-agent` (static index 95, past the 4-bit prefix) with a browser value.
    let agent = "Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0";
    block.extend_from_slice(&[0x5f, 80, u8::try_from(agent.len()).unwrap_or(0)]);
    block.extend_from_slice(agent.as_bytes());
    let mut field = |name_ref: Option<u8>, name: &str, value: &str| {
        if let Some(index) = name_ref {
            // Literal field line with a static name reference.
            block.push(0x50 | index);
        } else {
            // Literal field line with a literal name.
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
    frame(HEADERS, &block)
}

fn get_head(path: &str) -> Vec<u8> {
    raw_head(false, path, &[])
}

/// `count` distinct small fields of 37 or 38 bytes each by the RFC 9114 section
/// 4.2.2 count.
fn many_small_headers(count: usize) -> Vec<(String, String)> {
    (0..count).map(|i| (format!("h{i:03}"), "v".to_owned())).collect()
}

/// A HEADERS frame whose QPACK block is one small literal field line repeated
/// (6 bytes encoded, 36 counted), `payload` bytes long, cut wherever the length
/// ends. Only the timing harness sends it whole.
fn repeated_field_payload(chunk_len: usize) -> Vec<u8> {
    let field = [0x23u8, b'a', b'b', b'c', 0x01, b'v'];
    field.iter().copied().cycle().take(chunk_len).collect()
}

/// Whether `answer` is a response HEADERS frame whose `:status` is 431 (the
/// Huffman-coded string "431" ends it).
fn is_431(answer: &[u8]) -> bool {
    answer.first() == Some(&0x01) && answer.ends_with(&[0x83, 0x69, 0x90, 0xff])
}

/// Whether `answer` carries the origin's body.
fn served(answer: &[u8]) -> bool {
    answer.windows(6).any(|w| w == b"origin")
}

// ── Writing and reading ───────────────────────────────────────────────────────

/// How a write toward the listener ended.
#[derive(Debug, Default)]
struct Written {
    /// Bytes the stream accepted, `prefix` included.
    bytes: usize,
    /// The code of the peer's `STOP_SENDING`, if it stopped the stream.
    stopped: Option<u64>,
    /// Whether the connection was lost while writing.
    lost: bool,
    /// Time spent writing.
    took: Duration,
}

/// Write `prefix`, then `filler` over and over, until `total` bytes are written,
/// the stream is stopped, the connection is lost or `budget` runs out.
async fn write_until(
    tx: &mut quinn::SendStream,
    prefix: &[u8],
    filler: &[u8],
    total: usize,
    budget: Duration,
) -> Written {
    let started = Instant::now();
    let deadline = tokio::time::Instant::now() + budget;
    let mut out = Written::default();
    let mut pending = prefix;
    while out.bytes < total {
        if pending.is_empty() {
            let take = filler.len().min(total - out.bytes);
            pending = filler.get(..take).unwrap_or_default();
        }
        match tokio::time::timeout_at(deadline, tx.write(pending)).await {
            Ok(Ok(n)) => {
                out.bytes += n;
                pending = pending.get(n..).unwrap_or_default();
            }
            Ok(Err(quinn::WriteError::Stopped(code))) => {
                out.stopped = Some(code.into_inner());
                break;
            }
            Ok(Err(_)) => {
                out.lost = true;
                break;
            }
            Err(_) => break,
        }
    }
    out.took = started.elapsed();
    out
}

/// Zeros to fill a frame payload with.
fn zeros() -> Vec<u8> {
    vec![0u8; 64 * 1024]
}

/// Read a stream to its end, or until `wait` runs out; returns what arrived,
/// or `None` if nothing ended the stream in time, and when the read ended.
async fn read_answer(mut rx: quinn::RecvStream, wait: Duration) -> (Option<Vec<u8>>, Instant) {
    let answer = tokio::time::timeout(wait, rx.read_to_end(MIB)).await;
    let at = Instant::now();
    match answer {
        Ok(Ok(bytes)) => (Some(bytes), at),
        // A reset is an end too; it carries no response.
        Ok(Err(_)) => (Some(Vec::new()), at),
        Err(_) => (None, at),
    }
}

/// Send `request` on a fresh request stream, finish it, and read the answer.
async fn exchange(conn: &quinn::Connection, request: &[u8]) -> AnyResult<Vec<u8>> {
    let (mut tx, rx) = conn.open_bi().await?;
    tx.write_all(request).await?;
    tx.finish()?;
    let (answer, _) = read_answer(rx, Duration::from_secs(30)).await;
    answer.ok_or_else(|| "no answer within 30 s".into())
}

/// The application error code the connection was closed with, if it closed
/// within `wait`.
async fn close_code(conn: &quinn::Connection, wait: Duration) -> Option<u64> {
    match tokio::time::timeout(wait, conn.closed()).await {
        Ok(quinn::ConnectionError::ApplicationClosed(close)) => Some(close.error_code.into_inner()),
        Ok(_) => Some(u64::MAX),
        Err(_) => None,
    }
}

/// Send the header of a HEADERS frame declaring `declared` bytes, then up to
/// `send` bytes of it in all, on a fresh request stream left open, while
/// reading the answer; returns what was written, the answer, and how long the
/// answer took from the first byte.
async fn send_declared_headers(
    conn: &quinn::Connection,
    declared: usize,
    send: usize,
    budget: Duration,
) -> AnyResult<(Written, Option<Vec<u8>>, Duration)> {
    let (mut tx, rx) = conn.open_bi().await?;
    let started = Instant::now();
    let reader = tokio::spawn(read_answer(rx, budget + Duration::from_secs(2)));
    let written = write_until(&mut tx, &frame_header(HEADERS, declared), &zeros(), send, budget).await;
    let (answer, at) = reader.await?;
    Ok((written, answer, at.duration_since(started)))
}

// ── T1, T4: a HEADERS frame declared over the ceiling ─────────────────────────

/// A request HEADERS frame declaring 64 MiB is answered 431 from its frame
/// header; the client cannot push more than one stream window into it; the
/// same connection then serves a normal request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_headers_frame_declared_over_the_ceiling_is_refused_from_its_header() -> TestResult {
    let origin = serve().await?;
    let (addr, cert) = start_listener(origin.port, HEAD_LIMIT).await?;
    let raw = raw_conn(addr, cert).await?;

    let (written, answer, after) = send_declared_headers(&raw.conn, 64 * MIB, 8 * MIB, Duration::from_secs(5)).await?;
    assert!(
        answer.as_deref().is_some_and(is_431),
        "answered 431: {answer:?}, {written:?}"
    );
    assert!(after <= Duration::from_secs(2), "answered after {after:?}");
    assert!(written.bytes <= WRITE_BOUND, "the listener took more: {written:?}");
    assert_eq!(written.stopped, Some(H3_NO_ERROR), "{written:?}");

    // T4: the refusal is the stream's alone.
    let answer = exchange(&raw.conn, &get_head("/after")).await?;
    assert!(served(&answer), "the next request is served: {answer:?}");
    assert_eq!(origin.hits(), 1, "only the second request reached the origin");
    Ok(())
}

// ── T2: the ceiling follows the head limit to the byte ────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_frame_ceiling_follows_the_head_limit_to_the_byte() -> TestResult {
    const LIMIT: u32 = 16_384;
    let origin = serve().await?;
    let (addr, cert) = start_listener(origin.port, LIMIT).await?;
    let raw = raw_conn(addr, cert).await?;
    let ceiling = usize::try_from(LIMIT)? + 2;

    // (a) One byte over the ceiling: 431 from the header, the payload never sent.
    let (written, answer, after) = send_declared_headers(&raw.conn, ceiling + 1, 1024, Duration::from_secs(2)).await?;
    assert!(
        answer.as_deref().is_some_and(is_431),
        "declared {}: answered 431: {answer:?}, {written:?}",
        ceiling + 1
    );
    assert!(after <= Duration::from_secs(2), "answered after {after:?}");
    let line = log_line(|l| l.starts_with("H3 request resolve error: Header too big: actual size: 16387,")).await;
    assert_eq!(
        line.as_deref(),
        Some("H3 request resolve error: Header too big: actual size: 16387, max size: 16384: ip=127.0.0.1"),
        "the refusal is logged with the bare client address"
    );

    // (b) At the ceiling: the decoder still waits for the payload.
    let (mut tx, rx) = raw.conn.open_bi().await?;
    let written = write_until(
        &mut tx,
        &frame_header(HEADERS, ceiling),
        &zeros(),
        1024,
        Duration::from_secs(2),
    )
    .await;
    assert_eq!(written.bytes, 1024, "{written:?}");
    let (answer, _) = read_answer(rx, Duration::from_secs(2)).await;
    assert_eq!(
        answer, None,
        "declared {ceiling}: no answer while the frame is incomplete"
    );
    tx.reset(quinn::VarInt::from_u32(0x10c))?;

    // (c) A head of about 12 KiB decoded, under the limit, is served.
    let answer = exchange(&raw.conn, &raw_head(false, "/under", &many_small_headers(320))).await?;
    assert!(served(&answer), "a head under the limit is served: {answer:?}");
    assert_eq!(origin.hits(), 1);
    Ok(())
}

// ── T3: refused before the payload arrives ────────────────────────────────────

/// Only 4 MiB of a HEADERS frame declaring 64 MiB is sent and the stream is
/// left open: the refusal comes from the frame header, not from the payload.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_headers_frame_is_refused_before_its_payload_arrives() -> TestResult {
    let origin = serve().await?;
    let (addr, cert) = start_listener(origin.port, HEAD_LIMIT).await?;
    let raw = raw_conn(addr, cert).await?;

    let (written, answer, after) = send_declared_headers(&raw.conn, 64 * MIB, 4 * MIB, Duration::from_secs(5)).await?;
    assert!(
        answer.as_deref().is_some_and(is_431),
        "answered 431: {answer:?}, {written:?}"
    );
    assert!(after <= Duration::from_secs(2), "answered after {after:?}");
    assert!(written.bytes <= WRITE_BOUND, "the listener took more: {written:?}");
    assert_eq!(origin.hits(), 0);
    Ok(())
}

// ── T5: an unknown frame is discarded, not held ───────────────────────────────

/// A 32 MiB frame of a reserved type ahead of the request head on the same
/// stream is read and discarded, and the request after it is served. Nothing
/// refuses it: unknown frames have no meaning and any length is allowed. That
/// nothing of it is held is shown by the unit tests of `vendor/h3`; this guards
/// the stream against a framing desync.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unknown_frame_is_discarded_and_the_request_after_it_served() -> TestResult {
    let origin = serve().await?;
    let (addr, cert) = start_listener(origin.port, HEAD_LIMIT).await?;
    let raw = raw_conn(addr, cert).await?;

    let (mut tx, rx) = raw.conn.open_bi().await?;
    let header = frame_header(GREASE, 32 * MIB);
    let total = header.len() + 32 * MIB;
    let written = write_until(&mut tx, &header, &zeros(), total, Duration::from_secs(60)).await;
    assert_eq!(written.bytes, total, "the whole frame is taken: {written:?}");
    tx.write_all(&get_head("/after-unknown")).await?;
    tx.finish()?;
    let (answer, _) = read_answer(rx, Duration::from_secs(30)).await;
    assert!(
        answer.as_deref().is_some_and(served),
        "the request is served: {answer:?}"
    );
    assert_eq!(origin.hits(), 1);
    Ok(())
}

// ── T6: trailers ──────────────────────────────────────────────────────────────

/// A trailing HEADERS frame declaring 64 MiB is refused from its header: the
/// stream is stopped with `H3_REQUEST_CANCELLED`, no response is sent and
/// nothing reaches the origin.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_oversized_trailer_is_refused_from_its_header() -> TestResult {
    let origin = serve().await?;
    let (addr, cert) = start_listener(origin.port, HEAD_LIMIT).await?;
    let raw = raw_conn(addr, cert).await?;

    let (mut tx, rx) = raw.conn.open_bi().await?;
    let reader = tokio::spawn(read_answer(rx, Duration::from_secs(7)));
    let mut prefix = raw_head(true, "/trailers", &[]);
    prefix.extend_from_slice(&frame(DATA, b"abc"));
    let body_len = prefix.len();
    prefix.extend_from_slice(&frame_header(HEADERS, 64 * MIB));
    let written = write_until(&mut tx, &prefix, &zeros(), 8 * MIB, Duration::from_secs(5)).await;
    assert!(
        written.bytes <= WRITE_BOUND + body_len,
        "the listener took more: {written:?}"
    );
    assert_eq!(written.stopped, Some(H3_REQUEST_CANCELLED), "{written:?}");
    let (answer, _) = reader.await?;
    assert_eq!(answer, Some(Vec::new()), "the stream ends without a response");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(origin.hits(), 0, "the request reached the origin");
    Ok(())
}

// ── T7, T8: the control stream ────────────────────────────────────────────────

/// A GOAWAY frame declaring 64 MiB on the control stream closes the connection
/// with `H3_EXCESSIVE_LOAD` from its header.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_oversized_control_frame_closes_the_connection() -> TestResult {
    let origin = serve().await?;
    let (addr, cert) = start_listener(origin.port, HEAD_LIMIT).await?;
    let mut raw = raw_conn(addr, cert).await?;

    let started = Instant::now();
    let written = write_until(
        &mut raw.control,
        &frame_header(GOAWAY, 64 * MIB),
        &zeros(),
        8 * MIB,
        Duration::from_secs(5),
    )
    .await;
    let code = close_code(&raw.conn, Duration::from_secs(2)).await;
    assert_eq!(code, Some(H3_EXCESSIVE_LOAD), "{written:?}");
    assert!(started.elapsed() <= Duration::from_secs(2), "{written:?}");
    assert!(written.bytes <= WRITE_BOUND, "the listener took more: {written:?}");
    let line = log_line(|l| l.starts_with("HTTP/3 accept error: ") && l.contains("H3_EXCESSIVE_LOAD")).await;
    assert!(
        line.as_deref().is_some_and(|l| l.ends_with(": ip=127.0.0.1")),
        "the refusal is logged with the client address: {line:?}"
    );
    Ok(())
}

/// PRIORITY_UPDATE-shaped frames (an extension type the listener does not
/// know) on the control stream are discarded; the connection stays open and
/// serves requests.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_frames_on_the_control_stream_are_discarded() -> TestResult {
    let origin = serve().await?;
    let (addr, cert) = start_listener(origin.port, HEAD_LIMIT).await?;
    let mut raw = raw_conn(addr, cert).await?;

    let mut frames = Vec::new();
    for i in 0..100u8 {
        frames.extend_from_slice(&frame(PRIORITY_UPDATE, &[0x00, i, b'u', b'=', b'3']));
    }
    raw.control.write_all(&frames).await?;
    let answer = exchange(&raw.conn, &get_head("/after-priority")).await?;
    assert!(served(&answer), "the request is served: {answer:?}");
    assert_eq!(raw.conn.close_reason(), None, "the connection stays open");
    assert_eq!(origin.hits(), 1);
    Ok(())
}

// ── T9: an HTTP/2 frame type ──────────────────────────────────────────────────

/// An HTTP/2 PING type on a request stream is a connection error from its
/// header, without its payload.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_http2_frame_type_is_refused_from_its_header() -> TestResult {
    let origin = serve().await?;
    let (addr, cert) = start_listener(origin.port, HEAD_LIMIT).await?;
    let raw = raw_conn(addr, cert).await?;

    let (mut tx, _rx) = raw.conn.open_bi().await?;
    let started = Instant::now();
    let written = write_until(
        &mut tx,
        &frame_header(H2_PING, 64 * MIB),
        &zeros(),
        8 * MIB,
        Duration::from_secs(5),
    )
    .await;
    let code = close_code(&raw.conn, Duration::from_secs(2)).await;
    assert_eq!(code, Some(H3_FRAME_UNEXPECTED), "{written:?}");
    assert!(started.elapsed() <= Duration::from_secs(2), "{written:?}");
    assert!(written.bytes <= WRITE_BOUND, "the listener took more: {written:?}");
    assert_eq!(origin.hits(), 0);
    Ok(())
}

// ── T10: DATA is not held against the ceiling ─────────────────────────────────

/// One DATA frame of 1 MiB, far over the frame ceiling, is streamed through
/// and reaches the origin whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn data_is_streamed_not_held_against_the_ceiling() -> TestResult {
    let origin = serve().await?;
    let (addr, cert) = start_listener(origin.port, HEAD_LIMIT).await?;
    let raw = raw_conn(addr, cert).await?;

    let mut request = raw_head(true, "/upload", &[]);
    request.extend_from_slice(&frame(DATA, &vec![b'a'; MIB]));
    let answer = exchange(&raw.conn, &request).await?;
    assert!(served(&answer), "the upload is served: {answer:?}");
    assert_eq!(origin.hits(), 1);
    assert_eq!(
        origin.body_bytes.load(Ordering::SeqCst),
        MIB,
        "the origin got the whole body"
    );
    Ok(())
}

// ── Floods of small frames ───────────────────────────────────────────────────

/// The most bytes a frame stream may hold when it reads more from QUIC: one
/// incomplete frame within the ceiling at the default limit (65,538 bytes),
/// and its header of at most 16 bytes. The read adds one QUIC chunk.
const HELD_BEFORE_READ: usize = 65_538 + 16;

/// The most bytes a frame stream may hold right after a read: one chunk more,
/// and quinn hands out at most a stream window (1,250,000 bytes by default)
/// in one chunk.
const HELD_AFTER_READ: usize = HELD_BEFORE_READ + 1_250_000;

/// `MAX_PUSH_ID(0)`, which the listener reads and ignores.
const MAX_PUSH_ID_0: [u8; 3] = [0x0d, 0x01, 0x00];

/// A DATA frame carrying one byte.
const DATA_ONE_BYTE: [u8; 3] = [0x00, 0x01, b'a'];

/// `frame` repeated to `len` bytes, rounded down to whole frames.
fn repeated_frames(frame: &[u8], len: usize) -> Vec<u8> {
    frame.iter().copied().cycle().take(len - len % frame.len()).collect()
}

/// The high-water marks of what h3's frame streams held, before and right
/// after a read (`h3::held_bytes_probe`, compiled in through this crate's
/// dev-dependency only).
fn held_peaks() -> (usize, usize) {
    (
        h3::held_bytes_probe::peak_before_read(),
        h3::held_bytes_probe::peak_after_read(),
    )
}

/// The marks are process-wide, so the bounds are checked for every stream of
/// every test in this binary at once; each of them must keep within them.
fn assert_held_within_bounds(case: &str) {
    let (before, after) = held_peaks();
    assert!(
        before <= HELD_BEFORE_READ,
        "{case}: a frame stream held {before} bytes when it read more (after the read: {after})"
    );
    assert!(
        after <= HELD_AFTER_READ,
        "{case}: a frame stream held {after} bytes after a read"
    );
}

/// 4 MiB of 3-byte `MAX_PUSH_ID` frames on the control stream: the frames
/// already received are decoded before more is read, so what arrives behind
/// them is not held. The connection then serves a request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_of_small_control_frames_is_not_held() -> TestResult {
    let origin = serve().await?;
    let (addr, cert) = start_listener(origin.port, HEAD_LIMIT).await?;
    let mut raw = raw_conn(addr, cert).await?;

    let flood = repeated_frames(&MAX_PUSH_ID_0, 4 * MIB);
    let written = write_until(&mut raw.control, &flood, &[], flood.len(), Duration::from_secs(60)).await;
    assert_eq!(written.bytes, flood.len(), "{written:?}");
    let answer = exchange(&raw.conn, &get_head("/after-flood")).await?;
    assert!(served(&answer), "the request is served: {answer:?}");
    assert_eq!(raw.conn.close_reason(), None, "the connection stays open");
    assert_eq!(origin.hits(), 1);
    assert_held_within_bounds("control-stream flood");
    Ok(())
}

/// A request body of 512 Ki DATA frames of one byte each (1.5 MiB on the
/// wire): each is taken from what the listener holds before it reads more,
/// and the body reaches the origin whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_body_of_one_byte_data_frames_is_not_held() -> TestResult {
    let origin = serve().await?;
    let (addr, cert) = start_listener(origin.port, HEAD_LIMIT).await?;
    let raw = raw_conn(addr, cert).await?;

    let frames = 512 * 1024;
    let mut request = raw_head(true, "/drip", &[]);
    request.extend_from_slice(&repeated_frames(&DATA_ONE_BYTE, frames * DATA_ONE_BYTE.len()));
    let answer = exchange(&raw.conn, &request).await?;
    assert!(served(&answer), "the upload is served: {answer:?}");
    assert_eq!(origin.hits(), 1);
    assert_eq!(
        origin.body_bytes.load(Ordering::SeqCst),
        frames,
        "the origin got the whole body"
    );
    assert_held_within_bounds("one-byte DATA frames");
    Ok(())
}

// ── Log: a malformed head ─────────────────────────────────────────────────────

/// A malformed request head is logged by its error code and the bare client
/// address, without the bytes of the offending field.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_malformed_head_is_logged_without_its_field_bytes() -> TestResult {
    let origin = serve().await?;
    let (addr, cert) = start_listener(origin.port, HEAD_LIMIT).await?;
    let raw = raw_conn(addr, cert).await?;

    // A NUL in a field value makes the request malformed (RFC 9114 section 10.3).
    let extra = vec![("xsecr".to_owned(), "tok\0en-MKR4711".to_owned())];
    let _ = exchange(&raw.conn, &raw_head(false, "/malformed", &extra)).await?;
    let line = log_line(|l| l.starts_with("H3 request resolve error: stream error H3_MESSAGE_ERROR")).await;
    assert_eq!(
        line.as_deref(),
        Some("H3 request resolve error: stream error H3_MESSAGE_ERROR: ip=127.0.0.1")
    );
    let leaked: Vec<String> = logs()
        .lock()
        .iter()
        .filter(|l| l.contains("xsecr") || l.contains("Malformed request"))
        .cloned()
        .collect();
    assert!(leaked.is_empty(), "the field reached the log: {leaked:?}");
    assert_eq!(origin.hits(), 0);
    Ok(())
}

// ── Release-mode timings (evidence, no assertion) ─────────────────────────────

/// `ps` figures for this process: CPU seconds (user + system) and RSS in KiB.
fn process_usage() -> (f64, u64) {
    let out = std::process::Command::new("ps")
        .args(["-o", "time=,rss=", "-p", &std::process::id().to_string()])
        .output();
    let text = out
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .unwrap_or_default();
    let mut fields = text.split_whitespace();
    let cpu = fields.next().map_or(0.0, |t| {
        // [[dd-]hh:]mm:ss.ss
        t.split([':', '-']).fold(0.0, |acc, part| {
            f64::mul_add(acc, 60.0, part.parse::<f64>().unwrap_or(0.0))
        })
    });
    let rss = fields.next().and_then(|r| r.parse().ok()).unwrap_or(0);
    (cpu, rss)
}

/// Run with `cargo test --release -p gateway --test h3_frame_bound -- --ignored
/// --nocapture frame_bound_timing`. The test process is the listener too, so
/// the CPU figure is the whole process; RSS is shown but not relied on (macOS
/// compresses repetitive pages). `held` is the high-water mark of what h3's
/// frame streams held, before and right after a read, cumulative over the run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "timing evidence; run on demand in release"]
#[allow(clippy::print_stdout, reason = "the figures are the output")]
async fn frame_bound_timing() -> TestResult {
    let origin = serve().await?;
    let (addr, cert) = start_listener(origin.port, HEAD_LIMIT).await?;
    let budget = Duration::from_secs(600);

    for mib in [32usize] {
        let raw = raw_conn(addr, cert.clone()).await?;
        let (mut tx, rx) = raw.conn.open_bi().await?;
        let declared = mib * MIB;
        let header = frame_header(HEADERS, declared);
        let filler = repeated_field_payload(64 * 1024 - 4);
        let (cpu0, rss0) = process_usage();
        let started = Instant::now();
        let reader = tokio::spawn(read_answer(rx, budget));
        let written = write_until(&mut tx, &header, &filler, header.len() + declared, budget).await;
        let (answer, at) = reader.await?;
        let (cpu1, rss1) = process_usage();
        println!(
            "TIMING headers_mib={mib} declared={declared} written={} stopped={:?} write_s={:.3} answer_s={:.3} \
             is_431={} cpu_s={:.2} rss_kib={rss0}->{rss1} held={:?}",
            written.bytes,
            written.stopped,
            written.took.as_secs_f64(),
            at.duration_since(started).as_secs_f64(),
            answer.as_deref().is_some_and(is_431),
            cpu1 - cpu0,
            held_peaks(),
        );
    }

    for mib in [128usize] {
        let raw = raw_conn(addr, cert.clone()).await?;
        let (mut tx, rx) = raw.conn.open_bi().await?;
        let declared = mib * MIB;
        let header = frame_header(GREASE, declared);
        let (cpu0, rss0) = process_usage();
        let started = Instant::now();
        let written = write_until(&mut tx, &header, &zeros(), header.len() + declared, budget).await;
        tx.write_all(&get_head("/after-unknown")).await?;
        tx.finish()?;
        let (answer, at) = read_answer(rx, budget).await;
        let (cpu1, rss1) = process_usage();
        println!(
            "TIMING unknown_mib={mib} declared={declared} written={} write_s={:.3} served_s={:.3} served={} \
             cpu_s={:.2} rss_kib={rss0}->{rss1} held={:?}",
            written.bytes,
            written.took.as_secs_f64(),
            at.duration_since(started).as_secs_f64(),
            answer.as_deref().is_some_and(served),
            cpu1 - cpu0,
            held_peaks(),
        );
    }

    let filler = repeated_frames(&MAX_PUSH_ID_0, 64 * 1024);
    for mib in [32usize, 128] {
        let mut raw = raw_conn(addr, cert.clone()).await?;
        let total = mib * MIB - (mib * MIB) % MAX_PUSH_ID_0.len();
        let (cpu0, rss0) = process_usage();
        let started = Instant::now();
        let written = write_until(&mut raw.control, &[], &filler, total, budget).await;
        let answer = exchange(&raw.conn, &get_head("/after-flood")).await?;
        let (cpu1, rss1) = process_usage();
        println!(
            "TIMING control_flood_mib={mib} written={} write_s={:.3} served_s={:.3} served={} open={} \
             cpu_s={:.2} rss_kib={rss0}->{rss1} held={:?}",
            written.bytes,
            written.took.as_secs_f64(),
            started.elapsed().as_secs_f64(),
            served(&answer),
            raw.conn.close_reason().is_none(),
            cpu1 - cpu0,
            held_peaks(),
        );
    }

    let frames = 8 * MIB;
    let raw = raw_conn(addr, cert.clone()).await?;
    let (mut tx, rx) = raw.conn.open_bi().await?;
    let filler = repeated_frames(&DATA_ONE_BYTE, 64 * 1024);
    let (cpu0, rss0) = process_usage();
    let started = Instant::now();
    let reader = tokio::spawn(read_answer(rx, budget));
    let head = raw_head(true, "/drip", &[]);
    let written = write_until(
        &mut tx,
        &head,
        &filler,
        head.len() + frames * DATA_ONE_BYTE.len(),
        budget,
    )
    .await;
    tx.finish()?;
    let (answer, at) = reader.await?;
    let (cpu1, rss1) = process_usage();
    println!(
        "TIMING data_flood_frames={frames} written={} write_s={:.3} served_s={:.3} served={} origin_body={} \
         cpu_s={:.2} rss_kib={rss0}->{rss1} held={:?}",
        written.bytes,
        written.took.as_secs_f64(),
        at.duration_since(started).as_secs_f64(),
        answer.as_deref().is_some_and(served),
        origin.body_bytes.load(Ordering::SeqCst),
        cpu1 - cpu0,
        held_peaks(),
    );
    Ok(())
}
