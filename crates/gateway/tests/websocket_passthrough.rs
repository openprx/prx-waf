//! After a `101 Switching Protocols` the connection carries another protocol,
//! not an HTTP body (MF-18).
//!
//! Pingora keeps calling `request_body_filter` for the client's bytes after
//! an upgrade, and the gateway used to feed them to the request-body
//! inspector: a client's first WebSocket message was held back until 64 KiB
//! had accumulated, the connection was cut once 10 MiB had passed, and the
//! "inspected" bytes were masked frames the detectors cannot read. Upgraded
//! bytes now pass untouched and uninspected.
//!
//! That makes the switch itself the thing to guard. A tunnel opens only for a
//! WebSocket handshake the origin completed: a `101` without `Upgrade:
//! websocket` and the `Sec-WebSocket-Accept` answer to the client's key is
//! answered `502` and nothing is relayed, so an origin that reflects a status
//! cannot turn the connection into an uninspected HTTP channel. An upgrade
//! request that declares a body is refused `400`, since the bytes of that body
//! would follow the switch uninspected while the origin reads them as HTTP.
//!
//! Each case drives the real Pingora proxy with a raw client in front of an
//! origin that accepts the upgrade and echoes every byte back, or forges a
//! `101` and answers whatever follows as HTTP.

mod common;

use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use common::{
    BROWSER_UA, DEAF_TARGET, Fallible, HOST, Origin, PUSH_RECEIPT, PUSH_TARGET, TUNNEL_TARGET, TURN_BYTES,
    TURNS_TARGET, TestResult, budget_events, find, plain_engine, shipped_engine, start_proxy,
};
use waf_engine::WafEngine;

/// How long the client waits for an echo. A frame held for a 64 KiB window
/// never comes back, so this only has to be long enough for loopback.
const ECHO_TIMEOUT: Duration = Duration::from_secs(5);

/// A masked client text frame (RFC 6455 section 5.2) carrying `payload`.
fn text_frame(payload: &[u8]) -> Vec<u8> {
    const MASK: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];
    let mut frame = vec![0x81, 0x80 | u8::try_from(payload.len()).unwrap_or(0x7d)];
    frame.extend_from_slice(&MASK);
    frame.extend(payload.iter().zip(MASK.iter().cycle()).map(|(b, m)| b ^ m));
    frame
}

/// The upgrade lines of a WebSocket handshake (RFC 6455 section 1.3's key).
const WEBSOCKET: &str = "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                         Sec-WebSocket-Version: 13\r\n";

/// The upgrade lines of a cleartext HTTP/2 upgrade (RFC 7540 section 3.2).
const H2C: &str = "Upgrade: h2c\r\nConnection: Upgrade, HTTP2-Settings\r\nHTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA\r\n";

/// An HTTP request a client would send through a tunnel it should not have:
/// the origin answers it, and nothing on the way inspects it.
const SMUGGLED: &[u8] = b"GET /internal/report HTTP/1.1\r\nHost: internal\r\n\r\n";

/// Open a connection, send a WebSocket upgrade request for `/ws` (plus
/// `head_extra` header lines and `body` right behind it), and read up to the
/// end of the response head. Returns the stream and the head as received.
fn upgrade(port: u16, method: &str, head_extra: &str, body: &[u8]) -> Fallible<(TcpStream, String)> {
    upgrade_to(port, method, "/ws", WEBSOCKET, head_extra, body)
}

/// [`upgrade`] for any `target`, with the upgrade lines given.
fn upgrade_to(
    port: u16,
    method: &str,
    target: &str,
    upgrade_lines: &str,
    head_extra: &str,
    body: &[u8],
) -> Fallible<(TcpStream, String)> {
    upgrade_over(port, "HTTP/1.1", method, target, upgrade_lines, head_extra, body)
}

/// [`upgrade_to`] with the request line's HTTP `version`.
fn upgrade_over(
    port: u16,
    version: &str,
    method: &str,
    target: &str,
    upgrade_lines: &str,
    head_extra: &str,
    body: &[u8],
) -> Fallible<(TcpStream, String)> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(ECHO_TIMEOUT))?;
    let head = format!(
        "{method} {target} {version}\r\nHost: {HOST}\r\nUser-Agent: {BROWSER_UA}\r\n{upgrade_lines}{head_extra}\r\n"
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    let mut received = Vec::new();
    let mut byte = [0_u8; 1];
    while find(&received, b"\r\n\r\n").is_none() {
        if stream.read(&mut byte)? == 0 {
            break;
        }
        received.extend_from_slice(&byte);
    }
    Ok((stream, String::from_utf8_lossy(&received).into_owned()))
}

fn read_exactly(stream: &mut TcpStream, len: usize) -> Fallible<Vec<u8>> {
    let mut echoed = vec![0_u8; len];
    stream.read_exact(&mut echoed)?;
    Ok(echoed)
}

fn start(engine: &Arc<WafEngine>) -> Fallible<(Origin, common::Gateway)> {
    let origin = Origin::start()?;
    let gateway = start_proxy(engine, origin.port, |_| {})?;
    Ok((origin, gateway))
}

#[test]
fn a_five_byte_text_frame_is_echoed_without_waiting_for_a_window() -> TestResult {
    let (_origin, gateway) = start(&plain_engine()?)?;
    let (mut stream, head) = upgrade(gateway.port, "GET", "", b"")?;
    assert!(head.starts_with("HTTP/1.1 101"), "the upgrade is accepted: {head}");

    for payload in [&b"hello"[..], b"world"] {
        let frame = text_frame(payload);
        stream.write_all(&frame)?;
        let echoed = read_exactly(&mut stream, frame.len())
            .map_err(|e| format!("no echo of a {}-byte message: {e}", payload.len()))?;
        assert_eq!(echoed, frame, "the frame passes untouched both ways");
    }
    Ok(())
}

/// Open a WebSocket to `target` on `port`, send `total` bytes while a second
/// thread reads the echo, and return how many came back. An echo or a write
/// that makes no progress for [`ECHO_TIMEOUT`] is an error.
fn echo_in_bulk(port: u16, target: &str, total: usize) -> Fallible<usize> {
    const CHUNK: usize = 64 * 1024;
    let (mut stream, head) = upgrade_to(port, "GET", target, WEBSOCKET, "", b"")?;
    assert!(head.starts_with("HTTP/1.1 101"), "the upgrade is accepted: {head}");

    let mut reader = stream.try_clone()?;
    let echo = std::thread::spawn(move || -> Result<usize, String> {
        let mut seen = 0_usize;
        let mut buf = vec![0_u8; CHUNK];
        while seen < total {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => seen = seen.saturating_add(n),
                Err(e) => return Err(format!("echo stopped after {seen} bytes: {e}")),
            }
        }
        Ok(seen)
    });
    // Bounded, so a stalled tunnel fails the test instead of leaving this
    // write blocked behind an echo nobody reads any more.
    stream.set_write_timeout(Some(ECHO_TIMEOUT))?;
    let chunk = vec![0x5a_u8; CHUNK];
    let mut written = Ok(());
    for _ in 0..total / CHUNK {
        written = stream.write_all(&chunk);
        if written.is_err() {
            break;
        }
    }
    let seen = echo.join().map_err(|_| "the echo reader panicked")??;
    written?;
    Ok(seen)
}

/// Past the 10 MiB request-body ceiling, which upgraded bytes used to count
/// against: the connection used to be cut there with a `413` written into the
/// tunnel.
///
/// The origin echoes on one thread, as many real ones do: it reads nothing
/// while its own write is blocked.
#[test]
fn a_long_lived_connection_outlasts_the_body_ceiling() -> TestResult {
    const TOTAL: usize = 11 * 1024 * 1024;
    let (_origin, gateway) = start(&plain_engine()?)?;
    let seen = echo_in_bulk(gateway.port, "/ws", TOTAL)?;
    assert_eq!(seen, TOTAL, "every byte came back");
    Ok(())
}

/// Neither side may have to read for the other one's sake.
///
/// The client reads and writes independently; the origin reads one turn, then
/// writes it back and reads nothing meanwhile. While it writes the first turn
/// the client is already sending the second, which fills the buffers towards
/// the origin. The relay used to wait for that write without reading the
/// origin, whose own write then never ended. A turn is larger than all the
/// socket buffers in between, so this needs no unlucky timing.
///
/// The same exchange without the gateway comes first: it completes, so the two
/// endpoints do not block each other by themselves.
#[test]
fn an_origin_that_echoes_in_turns_does_not_stall_the_relay() -> TestResult {
    const TOTAL: usize = 2 * TURN_BYTES;
    let (origin, gateway) = start(&plain_engine()?)?;
    let direct = echo_in_bulk(origin.port, TURNS_TARGET, TOTAL).map_err(|e| format!("without the gateway: {e}"))?;
    assert_eq!(direct, TOTAL, "every byte came back without the gateway");
    let relayed = echo_in_bulk(gateway.port, TURNS_TARGET, TOTAL).map_err(|e| format!("through the gateway: {e}"))?;
    assert_eq!(relayed, TOTAL, "every byte came back through the gateway");
    Ok(())
}

/// The same for the other side: the origin pushes two turns and reads
/// independently, the client reads one turn, then writes it back on one thread
/// and reads nothing meanwhile. While the client writes the first turn the
/// second fills the buffers towards it, so the relay's write to the client is
/// blocked until the client has sent all of its turn.
#[test]
fn a_client_that_echoes_in_turns_does_not_stall_the_relay() -> TestResult {
    fn echo_the_push(port: u16) -> TestResult {
        let (mut stream, head) = upgrade_to(port, "GET", PUSH_TARGET, WEBSOCKET, "", b"")?;
        assert!(head.starts_with("HTTP/1.1 101"), "the upgrade is accepted: {head}");
        stream.set_write_timeout(Some(ECHO_TIMEOUT))?;
        let mut turn = vec![0_u8; TURN_BYTES];
        for n in 1..=2 {
            stream
                .read_exact(&mut turn)
                .map_err(|e| format!("reading turn {n}: {e}"))?;
            stream
                .write_all(&turn)
                .map_err(|e| format!("writing turn {n} back: {e}"))?;
        }
        let receipt = read_exactly(&mut stream, 1).map_err(|e| format!("the origin misses bytes: {e}"))?;
        assert_eq!(receipt, [PUSH_RECEIPT], "the origin has every byte of both turns");
        Ok(())
    }
    let (origin, gateway) = start(&plain_engine()?)?;
    echo_the_push(origin.port).map_err(|e| format!("without the gateway: {e}"))?;
    echo_the_push(gateway.port).map_err(|e| format!("through the gateway: {e}"))?;
    Ok(())
}

/// `write_ms` on an upgraded connection: an origin that takes no more bytes
/// ends the connection, with the log line and the counter of an upstream
/// timeout. The relay used to drop the client's bytes and stay open.
#[test]
fn an_origin_that_never_reads_ends_the_connection_after_the_write_timeout() -> TestResult {
    let origin = Origin::start()?;
    let gateway = start_proxy(&plain_engine()?, origin.port, |proxy| {
        proxy.upstream_timeouts.write = Some(Duration::from_millis(500));
    })?;
    let before = budget_events("upstream_timeout", "write")?;
    let (mut stream, head) = upgrade_to(gateway.port, "GET", DEAF_TARGET, WEBSOCKET, "", b"")?;
    assert!(head.starts_with("HTTP/1.1 101"), "the upgrade is accepted: {head}");
    stream.set_write_timeout(Some(ECHO_TIMEOUT))?;
    let chunk = vec![0x5a_u8; 64 * 1024];
    let cut = (0..1024).find_map(|_| stream.write_all(&chunk).err());
    let cut = cut.ok_or("64 MiB went to an origin that reads nothing")?;
    assert!(
        matches!(cut.kind(), ErrorKind::BrokenPipe | ErrorKind::ConnectionReset),
        "the gateway closes the connection: {cut}"
    );
    assert!(
        budget_events("upstream_timeout", "write")? > before,
        "the timeout is counted"
    );
    Ok(())
}

/// A forged `101` must not open a tunnel: the client gets `502`, and a
/// request it sends behind the upgrade never reaches the origin.
///
/// Each refusal is counted as `upstream_response/unverified_upgrade`.
fn assert_no_tunnel(origin: &Origin, port: u16, target: &str, upgrade_lines: &str) -> TestResult {
    assert_no_tunnel_over(origin, port, "HTTP/1.1", target, upgrade_lines)
}

/// [`assert_no_tunnel`] for a request on HTTP `version`.
fn assert_no_tunnel_over(origin: &Origin, port: u16, version: &str, target: &str, upgrade_lines: &str) -> TestResult {
    let refused_before = budget_events("upstream_response", "unverified_upgrade")?;
    let (mut stream, head) = upgrade_over(port, version, "GET", target, upgrade_lines, "", b"")?;
    assert_eq!(
        head.split_whitespace().nth(1),
        Some("502"),
        "{target}: the forged switch is refused: {head}"
    );
    // The gateway closes the connection after the 502; whatever the client
    // still manages to write must go nowhere.
    let _ = stream.write_all(SMUGGLED);
    let mut rest = Vec::new();
    let _ = stream.read_to_end(&mut rest);
    assert!(
        find(&rest, b"secret").is_none(),
        "{target}: the origin answered through the tunnel: {:?}",
        String::from_utf8_lossy(&rest)
    );
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(
        origin.received(target).len(),
        1,
        "{target}: the origin saw the upgrade request"
    );
    let tunnelled = origin.received(TUNNEL_TARGET);
    assert!(
        tunnelled.is_empty(),
        "{target}: bytes reached the origin after its forged 101: {:?}",
        tunnelled
            .iter()
            .map(|r| String::from_utf8_lossy(&r.head).into_owned())
            .collect::<Vec<_>>()
    );
    let refused_after = budget_events("upstream_response", "unverified_upgrade")?;
    assert!(
        refused_after > refused_before,
        "{target}: the refusal is counted ({refused_before} -> {refused_after})"
    );
    Ok(())
}

/// What a status-reflecting endpoint answers: `101` and no handshake header.
/// The probe behind it is one the shipped rules would block, which shows what
/// an uninspected tunnel would have let through.
#[test]
fn a_forged_101_without_the_handshake_headers_gets_502_and_tunnels_nothing() -> TestResult {
    let (origin, gateway) = start(&shipped_engine()?)?;
    assert_no_tunnel(&origin, gateway.port, "/forged/bare", WEBSOCKET)
}

/// The handshake headers are there but answer another key: not the switch
/// this client asked for.
#[test]
fn a_101_with_the_wrong_accept_value_gets_502() -> TestResult {
    let (origin, gateway) = start(&plain_engine()?)?;
    assert_no_tunnel(&origin, gateway.port, "/forged/wrong-accept", WEBSOCKET)?;
    assert_no_tunnel(&origin, gateway.port, "/forged/no-upgrade", WEBSOCKET)
}

/// `Upgrade: h2c` is never a tunnel: Pingora strips the token before the
/// origin, and a `101` for it is refused. Pinned because upgraded bytes are
/// uninspected: a Pingora default that changed would otherwise reopen
/// cleartext HTTP/2 tunnels without a test noticing.
#[test]
fn an_h2c_upgrade_answered_101_gets_502() -> TestResult {
    let (origin, gateway) = start(&plain_engine()?)?;
    assert_no_tunnel(&origin, gateway.port, "/forged/h2c", H2C)?;
    let received = origin.received("/forged/h2c");
    let first = received.first().ok_or("the origin saw no request")?;
    assert!(
        first.header_lines("upgrade").is_empty(),
        "the h2c token reached the origin: {}",
        String::from_utf8_lossy(&first.head)
    );
    Ok(())
}

/// A protocol switch exists only on HTTP/1.1 (RFC 9110 section 7.8): a `101`
/// is relayed only when the request and the origin's status line are both
/// HTTP/1.1, even when it carries the right handshake answer. Pingora strips
/// `Upgrade` from an HTTP/1.0 request and does not switch on an `HTTP/1.0 101`,
/// so either one would hand the client a `101` for a switch that never happens.
#[test]
fn a_101_is_relayed_only_between_http_1_1_peers() -> TestResult {
    let (origin, gateway) = start(&plain_engine()?)?;
    // An HTTP/1.0 request answered with a complete handshake.
    assert_no_tunnel_over(&origin, gateway.port, "HTTP/1.0", "/forged/valid-to-http10", WEBSOCKET)?;
    // An HTTP/1.1 request answered with the handshake on an HTTP/1.0 line.
    assert_no_tunnel(&origin, gateway.port, "/forged/http10", WEBSOCKET)?;
    // The control: the same complete handshake to an HTTP/1.1 request.
    let (_stream, head) = upgrade_to(gateway.port, "GET", "/forged/valid", WEBSOCKET, "", b"")?;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    Ok(())
}

/// A WebSocket upgrade that declares a body is refused before anything reaches
/// the origin. After the switch the rest of that body would be relayed as
/// upgraded bytes, uninspected, while an origin that follows the declared
/// length reads it as HTTP.
#[test]
fn an_upgrade_request_that_declares_a_body_is_refused() -> TestResult {
    let (origin, gateway) = start(&plain_engine()?)?;
    let cases: [(&str, &str, &[u8]); 3] = [
        ("GET", "Content-Length: 64\r\n", b"early"),
        (
            "POST",
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n",
            b"q=1",
        ),
        ("POST", "Transfer-Encoding: chunked\r\n", b"3\r\nq=1\r\n0\r\n\r\n"),
    ];
    for (method, extra, body) in cases {
        let (_stream, head) = upgrade(gateway.port, method, extra, body)?;
        assert!(head.starts_with("HTTP/1.1 400"), "{method} {extra:?}: {head}");
    }
    // `Content-Length: 0` declares no body: still a WebSocket handshake.
    let (_stream, head) = upgrade(gateway.port, "GET", "Content-Length: 0\r\n", b"")?;
    assert!(head.starts_with("HTTP/1.1 101"), "an empty body is no body: {head}");
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(
        origin.received("/ws").len(),
        1,
        "only the bodyless upgrade reached the origin"
    );
    Ok(())
}
