//! After a `101 Switching Protocols` the connection carries another protocol,
//! not an HTTP body (MF-18).
//!
//! Pingora keeps calling `request_body_filter` for the client's bytes after
//! an upgrade, and the gateway used to feed them to the request-body
//! inspector: a client's first WebSocket message was held back until 64 KiB
//! had accumulated, the connection was cut once 10 MiB had passed, and the
//! "inspected" bytes were masked frames the detectors cannot read. Upgraded
//! bytes now pass untouched and uninspected; only bytes the client sent as an
//! HTTP body before the switch are still inspected, as the body's last window,
//! before anything after them is relayed.
//!
//! Each case drives the real Pingora proxy with a raw client in front of an
//! origin that accepts the upgrade and echoes every byte back.

mod common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use common::{BROWSER_UA, Fallible, HOST, Origin, TestResult, find, plain_engine, shipped_engine, start_proxy};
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

/// Open a connection, send an upgrade request (plus `head_extra` header lines
/// and `body` right behind it), and read up to the end of the `101` head.
/// Returns the stream and the head as received.
fn upgrade(port: u16, method: &str, head_extra: &str, body: &[u8]) -> Fallible<(TcpStream, String)> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(ECHO_TIMEOUT))?;
    let head = format!(
        "{method} /ws HTTP/1.1\r\nHost: {HOST}\r\nUser-Agent: {BROWSER_UA}\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\
         {head_extra}\r\n"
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

/// Past the 10 MiB request-body ceiling, which upgraded bytes used to count
/// against: the connection used to be cut there with a `413` written into the
/// tunnel.
#[test]
fn a_long_lived_connection_outlasts_the_body_ceiling() -> TestResult {
    const TOTAL: usize = 11 * 1024 * 1024;
    const CHUNK: usize = 64 * 1024;
    let (_origin, gateway) = start(&plain_engine()?)?;
    let (mut stream, head) = upgrade(gateway.port, "GET", "", b"")?;
    assert!(head.starts_with("HTTP/1.1 101"), "the upgrade is accepted: {head}");

    let mut reader = stream.try_clone()?;
    let echo = std::thread::spawn(move || -> Result<usize, String> {
        let mut seen = 0_usize;
        let mut buf = vec![0_u8; CHUNK];
        while seen < TOTAL {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => seen = seen.saturating_add(n),
                Err(e) => return Err(format!("echo stopped after {seen} bytes: {e}")),
            }
        }
        Ok(seen)
    });
    let chunk = vec![0x5a_u8; CHUNK];
    for _ in 0..TOTAL / CHUNK {
        stream.write_all(&chunk)?;
    }
    let seen = echo.join().map_err(|_| "the echo reader panicked")??;
    assert_eq!(seen, TOTAL, "every byte came back");
    Ok(())
}

/// Bytes a client sent as an HTTP body before the switch are body bytes: they
/// were held for their inspection window when the `101` arrived, and are
/// inspected and released, in order, ahead of the first bytes after it.
#[test]
fn body_bytes_held_at_the_switch_are_released_in_order() -> TestResult {
    let (_origin, gateway) = start(&plain_engine()?)?;
    let (mut stream, head) = upgrade(gateway.port, "GET", "Content-Length: 64\r\n", b"early")?;
    assert!(head.starts_with("HTTP/1.1 101"), "the upgrade is accepted: {head}");
    let frame = text_frame(b"hello");
    stream.write_all(&frame)?;
    let echoed = read_exactly(&mut stream, 5 + frame.len())?;
    assert_eq!(echoed.get(..5), Some(&b"early"[..]), "the held body comes first");
    assert_eq!(echoed.get(5..), Some(frame.as_slice()));
    Ok(())
}

/// The same held body carrying an attack: it is inspected before release, and
/// since the `101` has already gone out the connection is cut instead of
/// answered.
#[test]
fn an_attack_in_body_bytes_held_at_the_switch_is_not_relayed() -> TestResult {
    let (origin, gateway) = start(&shipped_engine()?)?;
    let attack = b"q=1' UNION SELECT password FROM users-- -";
    let extra = format!(
        "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
        attack.len() + 64
    );
    let (mut stream, head) = upgrade(gateway.port, "POST", &extra, attack)?;
    assert!(head.starts_with("HTTP/1.1 101"), "the upgrade is accepted: {head}");
    let _ = stream.write_all(&text_frame(b"hello"));
    let mut rest = Vec::new();
    let _ = stream.read_to_end(&mut rest);
    assert!(
        find(&rest, b"UNION").is_none(),
        "the held attack was relayed: {:?}",
        String::from_utf8_lossy(&rest)
    );
    std::thread::sleep(Duration::from_millis(200));
    let received = origin.received("/ws");
    assert_eq!(received.len(), 1, "the origin saw the upgrade request");
    assert!(received.iter().all(|r| find(&r.body, b"UNION").is_none()));
    Ok(())
}
