//! A WARN line carries at most a bounded, escaped excerpt of any value the
//! client chose (RB-02, MF-75).
//!
//! The gateway logs refusals at WARN before any rate limit applies, so a value
//! copied whole into the line makes every refused request a log write the
//! client sizes: an unrouted `Host` of tens of KiB was written out in full.
//! Each client value is now cut to its first bytes, escaped, and followed by
//! its original length when it was cut.
//!
//! The same holds for lines this process does not write itself: Pingora's
//! `Fail to proxy` ERROR line carries the request summary `WafProxy` gives
//! it, and the HTTP/3 forwarder's upstream-failure line no longer carries the
//! upstream URL reqwest appends to its error text.
//!
//! This binary installs a process-wide subscriber that records every WARN and
//! ERROR line, Pingora's `log` records included, so it holds only tests that
//! read them.

mod common;

use std::io::Write;
use std::net::TcpListener;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use common::{Origin, TestResult, get, plain_engine, request, runtime, send, start_proxy};
use gateway::RequestHygiene;
use parking_lot::Mutex;

/// Every WARN line written by this process since the subscriber was installed.
fn captured() -> &'static Arc<Mutex<Vec<u8>>> {
    static LINES: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();
    LINES.get_or_init(|| {
        let lines: Arc<Mutex<Vec<u8>>> = Arc::default();
        let sink = Arc::clone(&lines);
        // `try_init` also routes the `log` records Pingora writes. Only this
        // binary sets a subscriber; a second call would fail harmlessly.
        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(move || Capture(Arc::clone(&sink)))
            .try_init();
        lines
    })
}

struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The captured lines that contain `needle`.
fn lines_with(needle: &str) -> Vec<String> {
    String::from_utf8_lossy(&captured().lock())
        .lines()
        .filter(|line| line.contains(needle))
        .map(str::to_owned)
        .collect()
}

/// The longest a WARN line may be with every client value cut: the message,
/// the fields, and a few escaped excerpts.
const LINE_CEILING: usize = 2048;

#[test]
fn an_unrouted_host_is_logged_as_a_bounded_excerpt() -> TestResult {
    captured();
    let origin = Origin::start()?;
    let gateway = start_proxy(&plain_engine()?, origin.port, |_| {})?;
    let host = format!("{}.example", "a".repeat(16 * 1024));
    let raw = format!("GET /unrouted HTTP/1.1\r\nHost: {host}\r\nUser-Agent: probe\r\n\r\n");
    assert_eq!(send(gateway.port, raw.as_bytes())?.status, 404);
    let lines = lines_with("No route found for host");
    let [line] = lines.as_slice() else {
        return Err(format!("expected one line, got {lines:?}").into());
    };
    assert!(line.len() < LINE_CEILING, "{} bytes: {line}", line.len());
    assert!(
        line.contains(&format!("({} bytes)", host.len())),
        "the length is kept: {line}"
    );
    assert!(line.contains("aaaa"), "the start of the value is kept: {line}");
    Ok(())
}

#[test]
fn a_long_path_is_logged_as_a_bounded_excerpt() -> TestResult {
    captured();
    let origin = Origin::start()?;
    let gateway = start_proxy(&plain_engine()?, origin.port, |_| {})?;
    let path = format!("/long/{}", "p".repeat(16 * 1024));
    let raw = request("POST", &path, b"Content-Encoding: gzip\r\n", b"q=1");
    assert_eq!(send(gateway.port, &raw)?.status, 415);
    let lines = lines_with("content coding the detectors cannot read");
    let [line] = lines.as_slice() else {
        return Err(format!("expected one line, got {lines:?}").into());
    };
    assert!(line.len() < LINE_CEILING, "{} bytes: {line}", line.len());
    assert!(
        line.contains(&format!("({} bytes)", path.len())),
        "the length is kept: {line}"
    );
    assert!(
        line.contains("path=/long/ppp"),
        "the start of the value is kept: {line}"
    );
    Ok(())
}

/// A port nothing listens on: bound, then released.
fn dead_port() -> Result<u16, std::io::Error> {
    Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

/// Pingora's own `Fail to proxy` line, here for an origin that refuses the
/// connection, carries the request summary: method, target and `Host`, each
/// bounded.
#[test]
fn pingoras_fail_to_proxy_line_is_bounded() -> TestResult {
    captured();
    let gateway = start_proxy(&plain_engine()?, dead_port()?, |_| {})?;
    let target = format!("/dead/h1/{}", "f".repeat(16 * 1024));
    assert_eq!(send(gateway.port, &get(&target, b""))?.status, 502);
    std::thread::sleep(Duration::from_millis(200));
    let lines = lines_with("/dead/h1/");
    assert!(!lines.is_empty(), "no line names the request");
    for line in &lines {
        assert!(line.len() < LINE_CEILING, "{} bytes: {line}", line.len());
        assert!(
            line.contains(&format!("({} bytes)", target.len())),
            "the length is kept: {line}"
        );
    }
    assert!(
        lines.iter().any(|line| line.contains("Fail to proxy")),
        "Pingora's line is among them: {lines:?}"
    );
    Ok(())
}

/// The HTTP/3 forwarder's upstream-failure line, here for a dead upstream:
/// reqwest's error text ends with the whole upstream URL, the client's path
/// and query included, and is written without it.
#[test]
fn an_http3_upstream_failure_is_logged_bounded() -> TestResult {
    captured();
    let engine = plain_engine()?;
    let dead = dead_port()?;
    let path = format!("/dead/h3/{}?q={}", "d".repeat(16 * 1024), "e".repeat(8 * 1024));
    runtime()?.block_on(async {
        let mut send = common::h3::start(engine, dead, RequestHygiene::default()).await?;
        let (status, _, _) = common::h3::request(&mut send, "GET", &path, &[], b"").await?;
        assert_eq!(status, 502);
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    std::thread::sleep(Duration::from_millis(200));
    let lines = lines_with("H3 upstream");
    let [line] = lines.as_slice() else {
        return Err(format!("expected one line, got {lines:?}").into());
    };
    assert!(line.len() < LINE_CEILING, "{} bytes: {line}", line.len());
    assert!(line.contains("bytes)"), "the target is an excerpt: {line}");
    assert!(!line.contains("eeeeeeee"), "no second copy of the query: {line}");
    Ok(())
}
