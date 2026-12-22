//! Shared harness for the gateway's end-to-end tests: the real Pingora HTTP
//! proxy service running the real [`WafProxy`], a recording origin behind it,
//! and a raw HTTP/1.1 client in front of it.
//!
//! Everything runs on one multi-thread runtime per test binary, so a gateway
//! started by one test keeps serving while another test is still using its
//! own. Every test talks to its gateway over real TCP sockets, which is what
//! makes these end to end: Pingora parses the request, runs every `ProxyHttp`
//! phase of `WafProxy` in its own order, and writes the request the origin
//! receives.

#![allow(dead_code, reason = "each test binary uses a different part of this harness")]

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use gateway::proxy::WafProxy;
use parking_lot::Mutex;
use pingora_core::apps::HttpServerOptions;
use pingora_core::server::configuration::ServerConf;
use pingora_core::services::Service as _;
use waf_common::HostConfig;
use waf_common::config::load_config;
use waf_common::metrics::{self, MetricsConfig};
use waf_engine::checks::content_security::Lane2Clock;
use waf_engine::{RuntimeContentSecurityConfig, WafEngine, WafEngineConfig};
use waf_storage::Database;

pub type TestResult = Result<(), Box<dyn std::error::Error>>;
pub type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

/// The site every test routes to.
pub const HOST: &str = "shop.example";

/// A browser `User-Agent`, so the bot checks have nothing to say.
pub const BROWSER_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
                              (KHTML, like Gecko) Chrome/131.0 Safari/537.36";

/// How long a client waits for an answer before the test fails.
pub const CLIENT_TIMEOUT: Duration = Duration::from_secs(10);

static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

/// The runtime every gateway and engine of this test binary runs on.
pub fn runtime() -> Fallible<&'static tokio::runtime::Runtime> {
    if let Some(rt) = RUNTIME.get() {
        return Ok(rt);
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;
    // Another test may have won the race; its runtime is the one kept.
    Ok(RUNTIME.get_or_init(|| rt))
}

// ─── Engines ────────────────────────────────────────────────────────────────

/// An engine with no rule files and the compiled defaults: enough for tests
/// about what the proxy forwards, where detections are beside the point.
///
/// The Lane 1 deadline (`LANE1-002`) runs on a clock that never moves, as in
/// [`shipped_engine`]: the four detectors scan a 16 KiB path in about 6 ms of
/// a debug build's CPU on a fast core and in about 45 ms on a slow one, so a
/// long-URL test would otherwise be refused against the shipped 50 ms
/// deadline whenever the test host is slow or loaded. Detections are
/// unchanged; the deadline has its own tests in `waf-engine`. The CRS body
/// budget (`CRS-LIMIT-001`, B56) reads the same clock, so it is kept out of
/// these tests too.
pub fn plain_engine() -> Fallible<Arc<WafEngine>> {
    let frozen = Instant::now();
    let _guard = runtime()?.enter();
    Ok(Arc::new(WafEngine::new(
        Arc::new(Database::connect_lazy_for_tests()?),
        WafEngineConfig {
            content_security: RuntimeContentSecurityConfig {
                lane1_clock: Lane2Clock::from_fn(move || frozen),
                ..RuntimeContentSecurityConfig::default()
            },
            ..WafEngineConfig::default()
        },
    )))
}

/// The engine as the shipped `configs/default.toml` builds it, OWASP CRS
/// included, with the Lane 1 deadline clock frozen so no verdict depends on
/// how loaded the test host is.
pub fn shipped_engine() -> Fallible<Arc<WafEngine>> {
    // CRS and rule files are resolved relative to the working directory.
    std::env::set_current_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."))?;
    let cfg = load_config("configs/default.toml")?;
    let mut content_security = RuntimeContentSecurityConfig::compile(&cfg.content_security)?;
    let frozen = Instant::now();
    content_security.lane1_clock = Lane2Clock::from_fn(move || frozen);
    let _guard = runtime()?.enter();
    let engine = WafEngine::new(
        Arc::new(Database::connect_lazy_for_tests()?),
        WafEngineConfig {
            content_security,
            owasp: cfg.owasp,
            audit_log: cfg.audit_log,
            ..WafEngineConfig::default()
        },
    );
    let rules = engine.owasp_check().rule_count();
    if rules <= 100 {
        return Err(format!("the full CRS must be loaded, got {rules} rules").into());
    }
    Ok(Arc::new(engine))
}

/// [`HOST`] on port 80, proxied to the origin on `origin_port`.
pub fn site(origin_port: u16) -> Arc<HostConfig> {
    Arc::new(HostConfig {
        code: "e2e".into(),
        host: HOST.into(),
        port: 80,
        remote_host: "127.0.0.1".into(),
        remote_port: origin_port,
        ..HostConfig::default()
    })
}

// ─── The gateway ────────────────────────────────────────────────────────────

/// A running Pingora HTTP proxy service; stopped when dropped.
pub struct Gateway {
    pub port: u16,
    shutdown: tokio::sync::watch::Sender<bool>,
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

/// Times the gateway is started on a fresh port before the test gives up.
const GATEWAY_ATTEMPTS: usize = 5;

/// A port nobody listens on right now.
pub fn free_port() -> Fallible<u16> {
    Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

/// Serve `make()` on a fresh loopback port through Pingora's own HTTP proxy
/// service, as `main.rs` does, and return once it accepts connections.
///
/// The service binds its own socket, so its port comes from binding port 0 and
/// releasing it, and another socket can take the port in between; when the
/// service does not come up it is started again on a fresh port.
pub fn start_gateway(make: impl Fn() -> WafProxy) -> Fallible<Gateway> {
    start_gateway_with(make, false)
}

/// [`start_gateway`], also accepting HTTP/2 over cleartext (h2c, prior
/// knowledge) when `h2c` is set. Production speaks HTTP/2 only through TLS
/// ALPN; both reach the same `WafProxy` phases.
pub fn start_gateway_with(make: impl Fn() -> WafProxy, h2c: bool) -> Fallible<Gateway> {
    start_gateway_tls(make, h2c, None).map(|(gateway, _)| gateway)
}

/// [`start_gateway_with`], plus a TLS endpoint on a second port when `certs`
/// is given, attached as `main.rs` attaches it (certificate per handshake from
/// `certs`, ALPN h2 then http/1.1). Returns the gateway and the TLS port (0
/// without one).
pub fn start_gateway_tls(
    make: impl Fn() -> WafProxy,
    h2c: bool,
    certs: Option<&Arc<dyn rustls::server::ResolvesServerCert>>,
) -> Fallible<(Gateway, u16)> {
    let rt = runtime()?;
    let conf = Arc::new(ServerConf::default());
    let mut failures = Vec::new();
    for _ in 0..GATEWAY_ATTEMPTS {
        let port = free_port()?;
        let tls_port = if certs.is_some() { free_port()? } else { 0 };
        let mut service = pingora_proxy::http_proxy_service(&conf, make());
        if h2c && let Some(app) = service.app_logic_mut() {
            let mut options = HttpServerOptions::default();
            options.h2c = true;
            app.server_options = Some(options);
        }
        service.add_tcp(&format!("127.0.0.1:{port}"));
        if let Some(certs) = certs {
            let mut settings = pingora_core::listeners::tls::TlsSettings::intermediate("", "")?;
            settings.set_cert_resolver(Arc::clone(certs));
            settings.enable_h2();
            service.add_tls_with_settings(&format!("127.0.0.1:{tls_port}"), None, settings);
        }
        let (shutdown, watch) = tokio::sync::watch::channel(false);
        let task = rt.spawn(async move { service.start_service(None, watch, 1).await });
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !task.is_finished() {
            let tls_up = tls_port == 0 || TcpStream::connect(("127.0.0.1", tls_port)).is_ok();
            if TcpStream::connect(("127.0.0.1", port)).is_ok() && tls_up {
                return Ok((Gateway { port, shutdown }, tls_port));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        task.abort();
        failures.push(port);
    }
    Err(format!("the gateway never came up on ports {failures:?}").into())
}

/// A gateway for [`site`] in front of the origin on `origin_port`, with
/// `configure` applied to each `WafProxy` it builds.
pub fn start_proxy(engine: &Arc<WafEngine>, origin_port: u16, configure: impl Fn(&mut WafProxy)) -> Fallible<Gateway> {
    let router = Arc::new(gateway::router::HostRouter::new());
    router.register(&site(origin_port));
    start_gateway(|| {
        let mut proxy = WafProxy::new(Arc::clone(&router), Arc::clone(engine));
        configure(&mut proxy);
        proxy
    })
}

// ─── The recording origin ───────────────────────────────────────────────────

/// One request as the origin received it.
#[derive(Debug, Clone)]
pub struct Received {
    /// The raw request head, request line through the blank line.
    pub head: Vec<u8>,
    /// The body, read per `Content-Length`.
    pub body: Vec<u8>,
}

impl Received {
    /// The request target of the request line.
    pub fn target(&self) -> String {
        String::from_utf8_lossy(&self.head)
            .split_whitespace()
            .nth(1)
            .unwrap_or_default()
            .to_owned()
    }

    /// Every value the origin received for `name`, one per header line, raw.
    pub fn header_lines(&self, name: &str) -> Vec<Vec<u8>> {
        head_lines(&self.head)
            .filter_map(|line| {
                let colon = line.iter().position(|&b| b == b':')?;
                let (key, value) = line.split_at(colon);
                key.eq_ignore_ascii_case(name.as_bytes())
                    .then(|| value.get(1..).unwrap_or_default().trim_ascii().to_vec())
            })
            .collect()
    }

    /// The one value of `name` as text; `None` when absent or repeated.
    pub fn header(&self, name: &str) -> Option<String> {
        match self.header_lines(name).as_slice() {
            [one] => Some(String::from_utf8_lossy(one).into_owned()),
            _ => None,
        }
    }
}

/// The header lines of a raw head, request or status line excluded.
fn head_lines(head: &[u8]) -> impl Iterator<Item = &[u8]> {
    head.split(|&b| b == b'\n')
        .skip(1)
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .filter(|line| !line.is_empty())
}

pub fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// The value of `name` in a raw head, case-insensitively.
pub fn head_value(head: &[u8], name: &str) -> Option<String> {
    head_lines(head).find_map(|line| {
        let colon = line.iter().position(|&b| b == b':')?;
        let (key, value) = line.split_at(colon);
        key.eq_ignore_ascii_case(name.as_bytes())
            .then(|| String::from_utf8_lossy(value.get(1..).unwrap_or_default().trim_ascii()).into_owned())
    })
}

/// An origin that records every request and answers by path:
///
/// - an `Upgrade: websocket` request: `101` with the RFC 6455 handshake
///   answer, then every byte it reads is echoed back until the client closes,
///   one read and one write at a time; on [`TURNS_TARGET`] it echoes in turns
///   of [`TURN_BYTES`], on [`PUSH_TARGET`] it sends two turns of its own while
///   it reads, and on [`DEAF_TARGET`] it never reads;
/// - [`ANSWER_FIRST_TARGET`] and [`STREAMS_BOTH_TARGET`]: a response of
///   [`TURN_BYTES`] that does not wait for the request body;
/// - `/forged/…`, whatever the request: a `101` that does not complete a
///   WebSocket handshake (see [`forged_switch`]), then each later read is
///   recorded under [`TUNNEL_TARGET`] and answered as if it were HTTP;
/// - `/static/…`: 26 bytes, `public, max-age=60`; with `Range`, a `206` of
///   the first byte (the V1 poisoning sequence);
/// - `/api/…`: the caller's `X-Api-Key` echoed as JSON, `max-age=60` only;
/// - `/page…`: a script URL built from `X-Forwarded-Host` (else `Host`),
///   `Vary: X-Forwarded-Host`, `public, max-age=60`;
/// - `/reflect…`: the same page without the `Vary`, the origin a shared cache
///   can be poisoned through;
/// - anything else: `200 ok`.
pub struct Origin {
    pub port: u16,
    log: Arc<Mutex<Vec<Received>>>,
}

impl Origin {
    pub fn start() -> Fallible<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let log: Arc<Mutex<Vec<Received>>> = Arc::default();
        let recorded = Arc::clone(&log);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let recorded = Arc::clone(&recorded);
                std::thread::spawn(move || serve_one(stream, &recorded));
            }
        });
        Ok(Self { port, log })
    }

    /// Every request whose target starts with `prefix`, in arrival order.
    pub fn received(&self, prefix: &str) -> Vec<Received> {
        self.log
            .lock()
            .iter()
            .filter(|r| r.target().starts_with(prefix))
            .cloned()
            .collect()
    }
}

fn serve_one(mut stream: TcpStream, log: &Mutex<Vec<Received>>) {
    let _ = stream.set_read_timeout(Some(CLIENT_TIMEOUT));
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 16 * 1024];
    let head_end = loop {
        if let Some(i) = find(&buf, b"\r\n\r\n") {
            break i + 4;
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(chunk.get(..n).unwrap_or_default()),
        }
    };
    let head = buf.get(..head_end).unwrap_or_default().to_vec();
    let mut body = buf.get(head_end..).unwrap_or_default().to_vec();
    let declared = head_value(&head, "content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let upgrade = head_value(&head, "upgrade").is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let target = String::from_utf8_lossy(&head)
        .split_whitespace()
        .nth(1)
        .unwrap_or_default()
        .to_owned();
    if !upgrade && (target == ANSWER_FIRST_TARGET || target == STREAMS_BOTH_TARGET) {
        answer_while_uploading(stream, head, body, target == ANSWER_FIRST_TARGET, log);
        return;
    }
    while !upgrade && body.len() < declared {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(chunk.get(..n).unwrap_or_default()),
        }
    }
    let received = Received { head, body };
    log.lock().push(received.clone());

    if received.target().starts_with("/forged/") {
        forge_a_switch(stream, &received, log);
        return;
    }
    if upgrade {
        match received.target().as_str() {
            TURNS_TARGET => echo_in_turns(stream, &received.body),
            PUSH_TARGET => push_turns(stream, &received.body),
            DEAF_TARGET => {
                let _ = stream.write_all(ACCEPT_WEBSOCKET);
                std::thread::sleep(2 * CLIENT_TIMEOUT);
            }
            _ => echo_websocket(stream, &received.body),
        }
        return;
    }
    let reply = reply_for(&received);
    let _ = stream.write_all(&reply);
    let _ = stream.shutdown(Shutdown::Both);
}

/// The target under which [`Origin::received`] lists the bytes that reached a
/// `/forged/…` connection after its `101`: anything there went through a
/// tunnel the gateway should never have opened.
pub const TUNNEL_TARGET: &str = "/tunnelled-bytes";

/// The `101` a `/forged/<kind>` target is answered with. None of them
/// completes the handshake of the request the tests send (the RFC 6455 key
/// `dGhlIHNhbXBsZSBub25jZQ==`):
///
/// - `bare`: no header at all, what a status-reflecting endpoint sends;
/// - `wrong-accept`: the right headers, the answer to another key;
/// - `no-upgrade`: the right answer without `Upgrade: websocket`;
/// - `http10`: the right headers and answer on an `HTTP/1.0` status line,
///   where no protocol switch exists;
/// - `valid`: the complete handshake, sent whatever the request was, so a
///   request that is not an HTTP/1.1 upgrade can be answered with one;
/// - anything else: `bare`.
fn forged_switch(target: &str) -> &'static [u8] {
    match target.strip_prefix("/forged/") {
        Some(kind) if kind.starts_with("http10") => {
            b"HTTP/1.0 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
              Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
        }
        Some(kind) if kind.starts_with("valid") => {
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
              Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
        }
        Some(kind) if kind.starts_with("wrong-accept") => {
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
              Sec-WebSocket-Accept: HSmrc0sMlYUkAGmm5OPpG2HaGWk=\r\n\r\n"
        }
        Some(kind) if kind.starts_with("no-upgrade") => {
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
              Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
        }
        _ => b"HTTP/1.1 101 Switching Protocols\r\n\r\n",
    }
}

/// Answer `101` without completing the handshake, then treat every later read
/// as an HTTP request: record it under [`TUNNEL_TARGET`] and answer it.
fn forge_a_switch(mut stream: TcpStream, request: &Received, log: &Mutex<Vec<Received>>) {
    if stream.write_all(forged_switch(&request.target())).is_err() {
        return;
    }
    let mut chunk = [0_u8; 16 * 1024];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                let mut head = format!("TUNNEL {TUNNEL_TARGET} HTTP/1.1\r\n").into_bytes();
                head.extend_from_slice(chunk.get(..n).unwrap_or_default());
                log.lock().push(Received { head, body: Vec::new() });
                let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecret";
                if stream.write_all(answer).is_err() {
                    return;
                }
            }
        }
    }
}

/// The WebSocket upgrade target whose origin reads [`TURN_BYTES`], then writes
/// them back, and reads nothing while it writes.
pub const TURNS_TARGET: &str = "/ws/turns";

/// One turn of [`TURNS_TARGET`]: more than the socket buffers on both sides of
/// the gateway hold.
pub const TURN_BYTES: usize = 64 * 1024 * 1024;

/// The complete answer to the WebSocket handshake the tests send.
const ACCEPT_WEBSOCKET: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
                                  Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";

/// Accept the upgrade, then echo every byte read (and any read before the
/// switch) until the client closes.
fn echo_websocket(mut stream: TcpStream, early: &[u8]) {
    if stream.write_all(ACCEPT_WEBSOCKET).is_err() || stream.write_all(early).is_err() {
        return;
    }
    let mut chunk = [0_u8; 16 * 1024];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                if stream.write_all(chunk.get(..n).unwrap_or_default()).is_err() {
                    return;
                }
            }
        }
    }
}

/// Accept the upgrade, then read one turn of [`TURN_BYTES`] and write it back,
/// on one thread, until the client closes.
fn echo_in_turns(stream: TcpStream, early: &[u8]) {
    let Ok(mut writer) = stream.try_clone() else { return };
    if writer.write_all(ACCEPT_WEBSOCKET).is_err() {
        return;
    }
    let mut input = early.chain(stream);
    let mut turn = vec![0_u8; TURN_BYTES];
    while input.read_exact(&mut turn).is_ok() && writer.write_all(&turn).is_ok() {}
}

/// The WebSocket upgrade target whose origin sends two turns of
/// [`TURN_BYTES`] and reads independently. Once as many bytes have come back
/// it sends [`PUSH_RECEIPT`].
pub const PUSH_TARGET: &str = "/ws/push";

/// The WebSocket upgrade target whose origin accepts and then neither reads nor
/// closes.
pub const DEAF_TARGET: &str = "/ws/deaf";

/// What [`PUSH_TARGET`] sends when the client's last byte has arrived.
pub const PUSH_RECEIPT: u8 = b'!';

/// Accept the upgrade, send two turns on a thread of their own, and
/// acknowledge the two turns that come back.
fn push_turns(stream: TcpStream, early: &[u8]) {
    let Ok(mut writer) = stream.try_clone() else { return };
    if writer.write_all(ACCEPT_WEBSOCKET).is_err() {
        return;
    }
    let pushing = std::thread::spawn(move || {
        let turn = vec![0x5a_u8; TURN_BYTES];
        (writer.write_all(&turn).is_ok() && writer.write_all(&turn).is_ok()).then_some(writer)
    });
    let mut input = early.chain(stream);
    let mut chunk = vec![0_u8; 64 * 1024];
    let mut left = 2 * TURN_BYTES;
    while left > 0 {
        match input.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => left = left.saturating_sub(n),
        }
    }
    if let Ok(Some(mut writer)) = pushing.join() {
        let _ = writer.write_all(&[PUSH_RECEIPT]);
    }
}

/// An HTTP target whose origin writes all of its [`TURN_BYTES`] response
/// before it reads any more of the request body.
pub const ANSWER_FIRST_TARGET: &str = "/stream/answer-first";

/// An HTTP target whose origin writes its [`TURN_BYTES`] response and reads
/// the request body independently.
pub const STREAMS_BOTH_TARGET: &str = "/stream/both";

/// Serve [`ANSWER_FIRST_TARGET`] or [`STREAMS_BOTH_TARGET`] and record the
/// request once its whole body has arrived. A chunked body is recorded with
/// its framing.
fn answer_while_uploading(
    mut stream: TcpStream,
    head: Vec<u8>,
    mut body: Vec<u8>,
    answer_first: bool,
    log: &Mutex<Vec<Received>>,
) {
    let Ok(mut writer) = stream.try_clone() else { return };
    let answering = std::thread::spawn(move || {
        // This origin closes after one exchange. Unless it says so, the gateway
        // may send the next request on the connection that is being closed.
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {TURN_BYTES}\r\n\
             Connection: close\r\n\r\n"
        );
        writer.write_all(head.as_bytes()).is_ok() && writer.write_all(&vec![0x5a_u8; TURN_BYTES]).is_ok()
    });
    // Joining before the first read is what makes this origin answer first.
    let mut answering = Some(answering);
    if answer_first && !answering.take().is_some_and(|a| a.join().unwrap_or(false)) {
        return;
    }
    let declared = head_value(&head, "content-length").and_then(|v| v.parse::<usize>().ok());
    let mut chunk = vec![0_u8; 64 * 1024];
    while declared.map_or_else(|| !body.ends_with(b"0\r\n\r\n"), |declared| body.len() < declared) {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => body.extend_from_slice(chunk.get(..n).unwrap_or_default()),
        }
    }
    log.lock().push(Received { head, body });
    if let Some(answering) = answering {
        let _ = answering.join();
    }
}

fn reply_for(request: &Received) -> Vec<u8> {
    let target = request.target();
    let (status, extra, body): (&str, String, String) = if target.starts_with("/static/") {
        if request.header("range").is_some() {
            (
                "206 Partial Content",
                "Content-Range: bytes 0-0/26\r\nCache-Control: public, max-age=60\r\n".into(),
                "A".into(),
            )
        } else {
            (
                "200 OK",
                "Cache-Control: public, max-age=60\r\n".into(),
                "ABCDEFGHIJKLMNOPQRSTUVWXYZ".into(),
            )
        }
    } else if target.starts_with("/api/") {
        let who = request.header("x-api-key").unwrap_or_else(|| "anonymous".into());
        (
            "200 OK",
            "Content-Type: application/json\r\nCache-Control: max-age=60\r\n".into(),
            format!("{{\"user\":\"{who}\"}}"),
        )
    } else if target.starts_with("/page") || target.starts_with("/reflect") {
        let host = request
            .header("x-forwarded-host")
            .or_else(|| request.header("x_forwarded_host"))
            .or_else(|| request.header("host"))
            .unwrap_or_default();
        let vary = if target.starts_with("/page") {
            "Vary: X-Forwarded-Host\r\n"
        } else {
            ""
        };
        (
            "200 OK",
            format!("{vary}Cache-Control: public, max-age=60\r\nContent-Type: text/html\r\n"),
            format!("<script src=\"https://{host}/app.js\"></script>"),
        )
    } else {
        ("200 OK", String::new(), "ok".into())
    };
    format!(
        "HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

// ─── Counters ───────────────────────────────────────────────────────────────

/// The current value of `prxwaf_budget_events_total{subsystem, limit}`.
///
/// The registry is process-global and comes up on the first call, so a test
/// reads its baseline before it acts. Tests in one binary run in parallel and
/// may move the same counter, so compare a difference with `>=`.
pub fn budget_events(subsystem: &str, limit: &str) -> Fallible<u64> {
    let _ = metrics::init(&MetricsConfig::default());
    let text = metrics::encode().ok_or("metrics are disabled")??;
    let series = format!("prxwaf_budget_events_total{{subsystem=\"{subsystem}\",limit=\"{limit}\"}} ");
    let value = text
        .lines()
        .find_map(|line| line.strip_prefix(series.as_str()))
        .ok_or_else(|| format!("no {series}in the exposition"))?;
    Ok(value.trim().parse()?)
}

// ─── The client ─────────────────────────────────────────────────────────────

/// One response as the client received it.
#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub head: Vec<u8>,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn header(&self, name: &str) -> Option<String> {
        head_value(&self.head, name)
    }
}

/// Send one raw request on a fresh connection and read the reply to the end.
pub fn send(port: u16, raw: &[u8]) -> Fallible<Reply> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(CLIENT_TIMEOUT))?;
    stream.write_all(raw)?;
    let mut out = Vec::new();
    // A WAF refusal may close the connection with request bytes unread, which
    // the peer sees as a reset after the reply; keep what arrived.
    let _ = stream.read_to_end(&mut out);
    let split = find(&out, b"\r\n\r\n").map_or(out.len(), |i| i + 4);
    let head = out.get(..split).unwrap_or_default().to_vec();
    let status = String::from_utf8_lossy(&head)
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("no status line in {:?}", String::from_utf8_lossy(&out)))?;
    let body = out.get(split..).unwrap_or_default().to_vec();
    Ok(Reply { status, head, body })
}

/// A `GET` for `target` on [`HOST`] with a browser `User-Agent` (unless
/// `extra` brings its own) and `extra` header lines, each ending in CRLF.
pub fn get(target: &str, extra: &[u8]) -> Vec<u8> {
    request("GET", target, extra, b"")
}

/// A request with `body`, its `Content-Length` added when non-empty.
pub fn request(method: &str, target: &str, extra: &[u8], body: &[u8]) -> Vec<u8> {
    let mut raw = format!("{method} {target} HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n").into_bytes();
    if find(extra, b"User-Agent:").is_none() {
        raw.extend_from_slice(format!("User-Agent: {BROWSER_UA}\r\n").as_bytes());
    }
    raw.extend_from_slice(extra);
    if !body.is_empty() {
        raw.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    raw.extend_from_slice(b"\r\n");
    raw.extend_from_slice(body);
    raw
}

// ─── TLS clients ────────────────────────────────────────────────────────────

/// A TLS client that accepts any certificate, so a handshake completes
/// whatever the server presents and a test reads the presented leaf, or
/// talks through the gateway, afterwards.
pub mod tls {
    use std::sync::Arc;

    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, SignatureScheme};

    /// Accepts every certificate; checks only the handshake signature.
    #[derive(Debug)]
    pub struct AcceptAny(Arc<rustls::crypto::CryptoProvider>);

    impl ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    /// A client config offering `alpn` and accepting any certificate.
    pub fn client_config(alpn: &[u8]) -> rustls::ClientConfig {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
            .with_no_client_auth();
        config.alpn_protocols = vec![alpn.to_vec()];
        config
    }

    /// The certificate index a test listener serves, holding one certificate.
    pub fn cert_store(cert_pem: String, key_pem: String) -> Arc<gateway::cert_index::CertStore> {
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
}

/// [`send`] over TLS (HTTP/1.1, SNI `sni`) to the TLS endpoint on `port`.
pub fn send_tls(port: u16, sni: &str, raw: &[u8]) -> Fallible<Reply> {
    let name = rustls::pki_types::ServerName::try_from(sni.to_owned())?;
    let mut conn = rustls::ClientConnection::new(Arc::new(tls::client_config(b"http/1.1")), name)?;
    let mut sock = TcpStream::connect(("127.0.0.1", port))?;
    sock.set_read_timeout(Some(CLIENT_TIMEOUT))?;
    let mut stream = rustls::Stream::new(&mut conn, &mut sock);
    stream.write_all(raw)?;
    let mut out = Vec::new();
    let _ = stream.read_to_end(&mut out);
    let split = find(&out, b"\r\n\r\n").map_or(out.len(), |i| i + 4);
    let head = out.get(..split).unwrap_or_default().to_vec();
    let status = String::from_utf8_lossy(&head)
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("no status line in {:?}", String::from_utf8_lossy(&out)))?;
    let body = out.get(split..).unwrap_or_default().to_vec();
    Ok(Reply { status, head, body })
}

// ─── HTTP/3 ─────────────────────────────────────────────────────────────────

/// The real HTTP/3 listener and a client of it, as `h3_upstream_redirect.rs`
/// drives them.
pub mod h3 {
    use std::net::{SocketAddr, UdpSocket};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use bytes::{Buf as _, Bytes};
    use gateway::UpstreamTimeouts;
    use gateway::http3::start_http3_server;
    use gateway::router::HostRouter;
    use waf_common::HostConfig;
    use waf_engine::WafEngine;

    use super::{Fallible, HOST};

    pub type H3Send = ::h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;
    type Cert = rustls::pki_types::CertificateDer<'static>;
    type Listener = tokio::task::JoinHandle<anyhow::Result<()>>;

    /// The request head ceiling: the default of
    /// `[proxy.http2] max_header_list_size_bytes`.
    const HEAD_LIMIT: u32 = 65_536;

    /// How long a client connection may go without hearing from the listener.
    const CLIENT_IDLE: Duration = Duration::from_secs(5);

    /// Times the listener is started on a fresh port before a test gives up.
    const LISTENER_ATTEMPTS: usize = 5;

    /// [`HOST`] on port 443, proxied to the origin on `origin_port`.
    pub fn site(origin_port: u16) -> Arc<HostConfig> {
        Arc::new(HostConfig {
            code: "e2e-h3".into(),
            host: HOST.into(),
            port: 443,
            remote_host: "127.0.0.1".into(),
            remote_port: origin_port,
            ..HostConfig::default()
        })
    }

    fn client_endpoint(cert: Cert, idle: Duration) -> Fallible<quinn::Endpoint> {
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

    /// Wait up to five seconds for a handshake with the listener at `addr`;
    /// the listener's own error if its task ends first.
    async fn listener_answers(addr: SocketAddr, cert: Cert, server: &mut Listener) -> Result<(), String> {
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

    /// Start the real HTTP/3 listener for [`site`] and return a connected
    /// client.
    pub async fn start(engine: Arc<WafEngine>, origin_port: u16, hygiene: gateway::RequestHygiene) -> Fallible<H3Send> {
        let router = Arc::new(HostRouter::new());
        router.register(&site(origin_port));
        start_service(gateway::http3::Http3Service {
            upstream_tls_verify: false,
            smuggling_detection: false,
            upstream_timeouts: UpstreamTimeouts::default(),
            max_head_bytes: HEAD_LIMIT,
            request_hygiene: hygiene,
            ..gateway::http3::Http3Service::new(engine, router)
        })
        .await
    }

    /// Start the real HTTP/3 listener serving `service` and return a
    /// connected client. The listener binds its own socket, so it is started
    /// again on a fresh port when no handshake completes.
    pub async fn start_service(service: gateway::http3::Http3Service) -> Fallible<H3Send> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut failures = Vec::new();
        for _ in 0..LISTENER_ATTEMPTS {
            let socket = UdpSocket::bind("127.0.0.1:0")?;
            let addr = socket.local_addr()?;
            drop(socket);
            let key = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
            let cert = key.cert.der().clone();
            let mut server = tokio::spawn(start_http3_server(
                addr,
                super::tls::cert_store(key.cert.pem(), key.signing_key.serialize_pem()),
                service.clone(),
            ));
            match listener_answers(addr, cert.clone(), &mut server).await {
                Ok(()) => return client(addr, cert).await,
                Err(failure) => {
                    server.abort();
                    failures.push(format!("{addr}: {failure}"));
                }
            }
        }
        Err(format!("the HTTP/3 listener never came up: {failures:?}").into())
    }

    async fn client(addr: SocketAddr, cert: Cert) -> Fallible<H3Send> {
        let endpoint = client_endpoint(cert, CLIENT_IDLE)?;
        let conn = endpoint.connect(addr, "localhost")?.await?;
        let (mut driver, send) = ::h3::client::new(h3_quinn::Connection::new(conn)).await?;
        tokio::spawn(async move {
            let _closed = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        Ok(send)
    }

    /// One request over HTTP/3 with a browser `User-Agent`; returns the
    /// status, the response headers and the body.
    pub async fn request(
        send: &mut H3Send,
        method: &str,
        path_and_query: &str,
        extra: &[(&str, &str)],
        body: &[u8],
    ) -> Fallible<(u16, http::HeaderMap, Vec<u8>)> {
        let mut request = http::Request::builder()
            .method(method)
            .uri(format!("https://{HOST}{path_and_query}"))
            .header("user-agent", super::BROWSER_UA);
        for (k, v) in extra {
            request = request.header(*k, *v);
        }
        let mut stream = send.send_request(request.body(())?).await?;
        if !body.is_empty() {
            stream.send_data(Bytes::copy_from_slice(body)).await?;
        }
        stream.finish().await?;
        let (parts, ()) = stream.recv_response().await?.into_parts();
        let mut received = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await? {
            received.extend_from_slice(chunk.copy_to_bytes(chunk.remaining()).as_ref());
        }
        Ok((parts.status.as_u16(), parts.headers, received))
    }
}
