//! A WARN line carries at most a bounded, escaped excerpt of any value the
//! client chose (RB-02, MF-75).
//!
//! The gateway logs refusals at WARN before any rate limit applies, so a value
//! copied whole into the line makes every refused request a log write the
//! client sizes: an unrouted `Host` of tens of KiB was written out in full.
//! Each client value is now cut to its first bytes, escaped, and followed by
//! its original length when it was cut.
//!
//! This binary installs a process-wide subscriber that records every WARN
//! line, so it holds only tests that read them.

mod common;

use std::io::Write;
use std::sync::{Arc, OnceLock};

use common::{Origin, TestResult, plain_engine, request, send, start_proxy};
use parking_lot::Mutex;

/// Every WARN line written by this process since the subscriber was installed.
fn captured() -> &'static Arc<Mutex<Vec<u8>>> {
    static LINES: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();
    LINES.get_or_init(|| {
        let lines: Arc<Mutex<Vec<u8>>> = Arc::default();
        let sink = Arc::clone(&lines);
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(move || Capture(Arc::clone(&sink)))
            .finish();
        // Only this binary sets one; a second call would fail harmlessly.
        let _ = tracing::subscriber::set_global_default(subscriber);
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
