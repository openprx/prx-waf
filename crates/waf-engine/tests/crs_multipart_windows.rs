//! Multipart request bodies larger than one gateway inspection window.
//!
//! Every case runs a real `WafEngine` built from the shipped
//! `configs/default.toml` with the OWASP CRS loaded, a benign browser
//! `User-Agent`, the prx-waf-native Lane 1 detectors off for the host (see
//! [`host`]), and the request driven the way the gateway drives it: the
//! header phase with no body, then the body in windows of at least 64 KiB that
//! replay the last 4 KiB of the previous one, each in its own `RequestCtx`
//! carrying the declared `Content-Length` and its true offset, one
//! `ContentInspectionState` for the whole request, and a request that blocks
//! as soon as one phase or window blocks.
//!
//! Two window schemes are used: the gateway's plain 64 KiB cut, and the cut a
//! stream of transport reads produces, where a window closes on the first
//! read that brings it to 64 KiB, so it is 64 KiB plus up to one read.
//!
//! The regression cases (M1-M23) place an attack where a per-window parse of
//! the envelope cannot see it: in the continuation of a field past a window
//! edge, behind a forged delimiter at a window start, in a part whose header
//! block straddles the overlap, past the part budget or the header caps, on a
//! delimiter line only PHP reads as one, behind a header terminator some
//! parsers miss, in the preamble or epilogue, and two windows after a strict
//! error a `log_only_mode` host logged; and (M20-M23) where PHP's 5 KiB line
//! buffer or a NUL makes it parse a field the rules would not see. The controls must block before and
//! after; the benign cases pin what must pass.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use waf_common::config::load_config;
use waf_common::{HostConfig, RequestCtx, WafAction, WafDecision};
use waf_engine::checks::content_security::Lane2Clock;
use waf_engine::engine::BodyWindow;
use waf_engine::{RuntimeContentSecurityConfig, WafEngine, WafEngineConfig};
use waf_storage::Database;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BROWSER_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
                          (KHTML, like Gecko) Chrome/120.0 Safari/537.36";

/// The gateway's inspection window and overlap.
const WINDOW: usize = 64 * 1024;
const OVERLAP: usize = 4 * 1024;

/// Transport read sizes for the second window scheme: windows of 64 KiB plus
/// up to one read of 1 to 17 KiB.
const READS: [usize; 3] = [1031, 7919, 17 * 1024];

/// The strict multipart refusal.
const STRICT: &str = "BODY-200003";

/// A browser-shaped boundary, and the delimiter it makes.
const BOUNDARY: &str = "----WebKitFormBoundaryB49w1nd0wsQ7";
const CONTENT_TYPE: &str = "multipart/form-data; boundary=----WebKitFormBoundaryB49w1nd0wsQ7";

/// The audit's canonical SQL injection (CRS-942100).
const SQLI: &str = "1' UNION SELECT password FROM users-- -";
/// A script tag (CRS-941xxx).
const XSS: &str = "<script>alert(document.cookie)</script>";
/// An event-handler XSS that Lane 1 lets pass and CRS refuses (CRS-941xxx):
/// the payload of the review probes.
const DETAILS: &str = "<details open ontoggle=alert(1)>";
/// The strict reasons of the PHP header-reading probes.
const HEADER_NUL: &str = "invalid_part_header";
const HEADER_LINE: &str = "part_header_line_bytes";
const EMBEDDED: &str = "embedded_delimiter";
/// A command injection (CRS-932xxx).
const RCE: &str = "127.0.0.1;cat /etc/passwd";
/// A Java class name, read in `REQUEST_BODY` too (CRS-944100).
const JAVA: &str = "java.lang.Runtime.getRuntime().exec(\"id\")";

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// A clock that never moves, for the Lane 1 deadline (`LANE1-002`, B53 D5):
/// the verdicts below must not depend on how loaded the test host is.
fn frozen_lane1_clock() -> Lane2Clock {
    let frozen = Instant::now();
    Lane2Clock::from_fn(move || frozen)
}

fn shipped_engine() -> Result<WafEngine, Box<dyn std::error::Error>> {
    // CRS and rule files are resolved relative to the working directory.
    std::env::set_current_dir(repo_root())?;
    let cfg = load_config("configs/default.toml")?;
    let mut content_security = RuntimeContentSecurityConfig::compile(&cfg.content_security)?;
    content_security.lane1_clock = frozen_lane1_clock();
    let db = Arc::new(Database::connect_lazy_for_tests()?);
    let engine = WafEngine::new(
        db,
        WafEngineConfig {
            content_security,
            owasp: cfg.owasp.clone(),
            audit_log: cfg.audit_log,
            ..WafEngineConfig::default()
        },
    );
    let rules = engine.owasp_check().rule_count();
    assert!(rules > 100, "full CRS must be loaded, got {rules}");
    Ok(engine)
}

/// The shipped host with the prx-waf-native Lane 1 detectors off, as
/// `tests/ftw/run.sh` configures its hosts: these cases pin the strict
/// multipart refusal and the CRS verdict, which a Lane 1 rule reading the
/// same payload first would otherwise decide. `crs_multipart_bypass.rs`
/// keeps one case with Lane 1 on.
fn host(log_only: bool) -> Arc<HostConfig> {
    let mut host = HostConfig {
        code: "h1".into(),
        host: "example.com".into(),
        guard_status: true,
        log_only_mode: log_only,
        ..HostConfig::default()
    };
    let defense = &mut host.defense_config;
    defense.bot = false;
    defense.sqli = false;
    defense.xss = false;
    defense.scan = false;
    defense.rce = false;
    defense.sensitive = false;
    defense.dir_traversal = false;
    defense.owasp_set = true;
    Arc::new(host)
}

/// A distinct documentation-range client per request, so the shipped CC
/// limiter never sees a burst from one address.
fn client(n: usize) -> IpAddr {
    let [_, _, high, low] = u32::try_from(n).unwrap_or(u32::MAX).to_be_bytes();
    IpAddr::from([198, 18, high, low])
}

fn ctx(host: &Arc<HostConfig>, ip: IpAddr, window: &[u8], declared: usize) -> RequestCtx {
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), CONTENT_TYPE.to_string());
    headers.insert("content-length".to_string(), declared.to_string());
    headers.insert("user-agent".to_string(), BROWSER_UA.to_string());
    RequestCtx {
        req_id: "crs-multipart-windows".into(),
        client_ip: ip,
        client_port: 0,
        method: "POST".into(),
        host: "example.com".into(),
        port: 80,
        path: "/account/profile".into(),
        query: String::new(),
        headers,
        body_preview: Bytes::copy_from_slice(window),
        content_length: u64::try_from(declared).unwrap_or(u64::MAX),
        is_tls: false,
        host_config: Arc::clone(host),
        geo: None,
    }
}

/// What the engine decided for a whole request.
#[derive(Debug)]
struct Verdict {
    action: String,
    rule: String,
    detail: String,
    /// Offset of the window that decided, when one did.
    at: Option<usize>,
}

impl Verdict {
    fn of(decision: WafDecision, at: Option<usize>) -> Self {
        let (rule, detail) = decision.result.map_or_else(
            || ("-".to_string(), String::new()),
            |result| (result.rule_id.unwrap_or(result.rule_name), result.detail),
        );
        let action = match decision.action {
            WafAction::Allow => "allow".to_string(),
            WafAction::Block { status, .. } => format!("block {status}"),
            WafAction::LogOnly => "log_only".to_string(),
            WafAction::Redirect { .. } => "redirect".to_string(),
            WafAction::Respond { status, .. } => format!("respond {status}"),
        };
        Self {
            action,
            rule,
            detail,
            at,
        }
    }

    fn blocked(&self) -> bool {
        self.action == "block 403"
    }

    fn allowed(&self) -> bool {
        self.action == "allow"
    }

    /// Blocked by a CRS rule, as opposed to a strict refusal or Lane 1.
    fn blocked_by_crs(&self) -> bool {
        self.blocked() && self.rule.starts_with("CRS-")
    }

    /// Refused by the strict multipart rule, for `reason`.
    fn strict(&self, reason: &str) -> bool {
        self.blocked() && self.rule == STRICT && self.detail.contains(&format!("({reason})"))
    }
}

/// A window cut: `(offset, bytes)` pairs over one body.
type Windows<'a> = Vec<(usize, &'a [u8])>;

/// The gateway's plain cut: 64 KiB windows, each replaying the last 4 KiB.
fn gateway_windows(body: &[u8]) -> Windows<'_> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() || out.is_empty() {
        let start = pos.saturating_sub(OVERLAP);
        let end = (pos + WINDOW).min(body.len());
        out.push((start, body.get(start..end).unwrap_or_default()));
        pos = end;
    }
    out
}

/// The cut `read`-byte transport reads produce: a window closes on the first
/// read that brings it to 64 KiB (or on the last read), and replays the last
/// 4 KiB of the window before it, as the gateway's `BodyInspector` does.
fn read_windows(body: &[u8], read: usize) -> Windows<'_> {
    let window = WINDOW.div_ceil(read) * read;
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() || out.is_empty() {
        let start = if out.is_empty() { 0 } else { pos.saturating_sub(OVERLAP) };
        let end = (pos + window).min(body.len());
        out.push((start, body.get(start..end).unwrap_or_default()));
        pos = end;
    }
    out
}

/// Where the second window of each scheme starts, i.e. the first offset a
/// window opens on after the first one.
fn second_window_start(read: Option<usize>) -> usize {
    read.map_or(WINDOW, |read| WINDOW.div_ceil(read) * read) - OVERLAP
}

/// Where the first window of each scheme ends.
fn first_window_end(read: Option<usize>) -> usize {
    read.map_or(WINDOW, |read| WINDOW.div_ceil(read) * read)
}

/// Every window scheme a regression case runs under.
fn schemes() -> Vec<Option<usize>> {
    std::iter::once(None).chain(READS.into_iter().map(Some)).collect()
}

fn cut(body: &[u8], read: Option<usize>) -> Windows<'_> {
    read.map_or_else(|| gateway_windows(body), |read| read_windows(body, read))
}

fn scheme_label(read: Option<usize>) -> String {
    read.map_or_else(|| "64 KiB windows".to_string(), |read| format!("{read}-byte reads"))
}

/// One request, as the gateway runs it: the header phase with no body, then
/// the given windows in order with one shared state.
async fn drive_windows(
    engine: &WafEngine,
    host: &Arc<HostConfig>,
    ip: IpAddr,
    declared: usize,
    windows: &[(usize, &[u8])],
) -> Verdict {
    let mut state = engine.new_content_inspection_state();
    let mut header = ctx(host, ip, &[], declared);
    let decision = engine.inspect_with_state(&mut header, &mut state).await;
    if !matches!(decision.action, WafAction::Allow) {
        return Verdict::of(decision, None);
    }
    for (offset, window) in windows {
        let mut window_ctx = ctx(host, ip, window, declared);
        let at = u64::try_from(*offset).unwrap_or(u64::MAX);
        let decision = engine
            .inspect_body_window(&mut window_ctx, &mut state, BodyWindow { offset: at })
            .await;
        if !matches!(decision.action, WafAction::Allow) {
            return Verdict::of(decision, Some(*offset));
        }
    }
    Verdict::of(WafDecision::allow(), None)
}

/// Fresh client addresses for each request of a test.
struct Clients(usize);

impl Clients {
    fn next(&mut self) -> IpAddr {
        self.0 += 1;
        client(self.0)
    }
}

async fn drive(engine: &WafEngine, ips: &mut Clients, body: &[u8], read: Option<usize>) -> Verdict {
    drive_windows(engine, &host(false), ips.next(), body.len(), &cut(body, read)).await
}

// ── Envelope builders ────────────────────────────────────────────────────────

fn delimiter() -> String {
    format!("--{BOUNDARY}\r\n")
}

fn close() -> String {
    format!("--{BOUNDARY}--\r\n")
}

/// A form field part.
fn field(name: &str, value: &str) -> String {
    format!(
        "{}Content-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n",
        delimiter()
    )
}

/// A file part.
fn file(name: &str, filename: &str, content_type: &str, content: &[u8]) -> Vec<u8> {
    let mut part = format!(
        "{}Content-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\n\
         Content-Type: {content_type}\r\n\r\n",
        delimiter()
    )
    .into_bytes();
    part.extend_from_slice(content);
    part.extend_from_slice(b"\r\n");
    part
}

/// A `pad` field whose part is exactly `len` bytes long, so the next part's
/// delimiter line starts at the offset the caller has in mind.
fn pad_part(len: usize) -> String {
    let empty = field("pad", "").len();
    assert!(len >= empty, "a pad part is at least {empty} bytes");
    field("pad", &"A".repeat(len - empty))
}

/// A field value padded past the first window and carrying `payload` at its
/// end, then the close delimiter (W1).
fn w1_tail(payload: &str) -> Vec<u8> {
    let mut body = field("q", &format!("{} {payload}", "A".repeat(70_000)));
    body.push_str(&close());
    body.into_bytes()
}

/// A body of at least `target` bytes, closed, made of benign fields after
/// `head`.
fn with_tail(mut head: Vec<u8>, target: usize) -> Vec<u8> {
    let mut n = 0usize;
    while head.len() < target {
        head.extend_from_slice(field(&format!("note{n}"), &"Thanks for the quick delivery. ".repeat(40)).as_bytes());
        n += 1;
    }
    head.extend_from_slice(close().as_bytes());
    head
}

/// A deterministic byte stream (xorshift64*), for binary uploads.
fn noise(len: usize, mut seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        seed ^= seed >> 12;
        seed ^= seed << 25;
        seed ^= seed >> 27;
        out.extend_from_slice(&seed.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes());
    }
    out.truncate(len);
    out
}

// ── 7.1 regression: W1, a field continued past the window edge ───────────────

/// M1 control: the same field, small, blocks wherever it is.
#[tokio::test]
async fn control_a_small_padded_field_blocks() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(0);
    let mut body = field("q", &format!("{} {SQLI}", "A".repeat(100)));
    body.push_str(&close());
    let verdict = drive(&engine, &mut ips, body.as_bytes(), None).await;
    assert!(verdict.blocked(), "{verdict:?}");
    Ok(())
}

/// M1: field `q` = 70 000 bytes of padding and an SQL injection, then the
/// close delimiter. The injection arrives in the second window only.
#[tokio::test]
async fn m1_a_field_continued_into_the_next_window_is_inspected() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(100);
    let body = w1_tail(SQLI);
    let mut wrong = Vec::new();
    for read in schemes() {
        let verdict = drive(&engine, &mut ips, &body, read).await;
        if !(verdict.blocked_by_crs() && verdict.rule == "CRS-942100") {
            wrong.push(format!("{}: {verdict:?}", scheme_label(read)));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

/// M2: as M1, with another part after `q`, so the second window holds a
/// delimiter line too.
#[tokio::test]
async fn m2_a_continued_field_followed_by_another_part_is_inspected() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(200);
    let mut body = field("q", &format!("{} {SQLI}", "A".repeat(70_000)));
    body.push_str(&field("next", "hello"));
    body.push_str(&close());
    let mut wrong = Vec::new();
    for read in schemes() {
        let verdict = drive(&engine, &mut ips, body.as_bytes(), read).await;
        if !verdict.blocked_by_crs() {
            wrong.push(format!("{}: {verdict:?}", scheme_label(read)));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

/// M3: a 200 KB value with the injection in its middle window.
#[tokio::test]
async fn m3_a_field_across_three_windows_is_inspected_in_the_middle() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(300);
    let value = format!("{} {SQLI} {}", "A".repeat(100_000), "B".repeat(100_000));
    let mut body = field("q", &value);
    body.push_str(&close());
    let mut wrong = Vec::new();
    for read in schemes() {
        let verdict = drive(&engine, &mut ips, body.as_bytes(), read).await;
        if !verdict.blocked_by_crs() {
            wrong.push(format!("{}: {verdict:?}", scheme_label(read)));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

/// M4: as M1, with cross-site scripting and command injection.
#[tokio::test]
async fn m4_xss_and_command_injection_in_a_continued_field_are_inspected() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(400);
    let mut wrong = Vec::new();
    for (payload, family) in [(XSS, "CRS-941"), (RCE, "CRS-932")] {
        let body = w1_tail(payload);
        for read in schemes() {
            let verdict = drive(&engine, &mut ips, &body, read).await;
            // The anomaly score names its first contributor; the family must
            // be among them.
            if !(verdict.blocked_by_crs() && (verdict.rule.starts_with(family) || verdict.detail.contains(family))) {
                wrong.push(format!("{family} {}: {verdict:?}", scheme_label(read)));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

// ── W2: a forged delimiter at a window start ─────────────────────────────────

/// M5: inside the value of field `q`, a forged delimiter line and file-part
/// header placed so the second window starts exactly at `--<boundary>`. The
/// bytes before it on the same line make it no delimiter line, so no part
/// opens there; and since Django splits a part at the delimiter anywhere,
/// the delimiter in the middle of the line is refused (R6-1).
#[tokio::test]
async fn m5_a_forged_delimiter_at_a_window_start_is_refused() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(500);
    let mut wrong = Vec::new();
    for read in schemes() {
        let at = second_window_start(read);
        let head = format!("{}Content-Disposition: form-data; name=\"q\"\r\n\r\n", delimiter());
        let mut body = head.clone();
        body.push_str(&"A".repeat(at - head.len()));
        assert_eq!(body.len(), at);
        // The forged part: a file part, so a per-window parse keeps its
        // content out of `ARGS`, with a header long enough to push the
        // injection past the first window.
        let _ = write!(
            body,
            "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nX-Pad: {}\r\n\r\n",
            "x".repeat(4200)
        );
        let payload_at = body.len();
        body.push_str(SQLI);
        body.push_str("\r\n");
        body.push_str(&close());
        assert!(
            payload_at > first_window_end(read),
            "the injection is past the first window"
        );
        let verdict = drive(&engine, &mut ips, body.as_bytes(), read).await;
        if !verdict.strict("embedded_delimiter") {
            wrong.push(format!("{}: {verdict:?}", scheme_label(read)));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

// ── W3 and the delimiter at the edge ─────────────────────────────────────────

/// A pad part, then a part whose delimiter line starts `before` bytes ahead
/// of the first window's end, with `header` as its header block and
/// `content` as its payload, then the close delimiter.
/// `X-Pad-<n>` header lines of at most 3000 bytes each, about `len` bytes
/// in all, joined by CRLF: a long header block of lines under the per-line
/// cap.
fn pad_headers(len: usize) -> String {
    let mut out = String::new();
    let mut n = 0;
    while out.len() < len {
        if !out.is_empty() {
            out.push_str("\r\n");
        }
        let name = format!("X-Pad-{n}: ");
        let room = len.saturating_sub(out.len()).min(3000);
        out.push_str(&name);
        out.push_str(&"x".repeat(room.saturating_sub(name.len()).max(1)));
        n += 1;
    }
    out
}

fn straddling(read: Option<usize>, before: usize, header: &str, content: &[u8]) -> Vec<u8> {
    let at = first_window_end(read) - before;
    let mut body = pad_part(at).into_bytes();
    assert_eq!(body.len(), at);
    body.extend_from_slice(delimiter().as_bytes());
    body.extend_from_slice(header.as_bytes());
    body.extend_from_slice(b"\r\n\r\n");
    body.extend_from_slice(content);
    body.extend_from_slice(b"\r\n");
    body.extend_from_slice(close().as_bytes());
    body
}

/// M6: a 6 KiB header block that starts 5 KiB before the window edge, so
/// neither window holds it whole and the second does not see its delimiter,
/// then the injection.
#[tokio::test]
async fn m6_a_header_block_straddling_the_overlap_is_read_whole() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(600);
    let header = format!(
        "Content-Disposition: form-data; name=\"q\"\r\n{}",
        pad_headers(6 * 1024 - 50)
    );
    let mut wrong = Vec::new();
    for read in schemes() {
        let body = straddling(read, 5 * 1024, &header, SQLI.as_bytes());
        let verdict = drive(&engine, &mut ips, &body, read).await;
        if !verdict.blocked_by_crs() {
            wrong.push(format!("{}: {verdict:?}", scheme_label(read)));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

/// M7: the delimiter cut by the window edge (the first window ends inside
/// `\r\n--<boundary>`), and the next part carries the injection.
#[tokio::test]
async fn m7_a_delimiter_split_by_the_window_edge_still_opens_its_part() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(700);
    let mut wrong = Vec::new();
    for read in schemes() {
        for before in [1usize, 2, 5, 12] {
            let body = straddling(
                read,
                before,
                "Content-Disposition: form-data; name=\"q\"",
                SQLI.as_bytes(),
            );
            let verdict = drive(&engine, &mut ips, &body, read).await;
            if !verdict.blocked_by_crs() {
                wrong.push(format!("{} cut {before}: {verdict:?}", scheme_label(read)));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

/// M8: a file part named `shell.php` whose header block starts before the
/// overlap and completes in the second window.
#[tokio::test]
async fn m8_a_file_name_in_a_straddling_header_block_reaches_files() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(800);
    let header = format!(
        "Content-Disposition: form-data; name=\"upload\"; filename=\"shell.php\"\r\n\
         Content-Type: application/octet-stream\r\n{}",
        pad_headers(6 * 1024 - 140)
    );
    let mut wrong = Vec::new();
    for read in schemes() {
        let body = straddling(read, 5 * 1024, &header, b"GIF89a; harmless bytes");
        let verdict = drive(&engine, &mut ips, &body, read).await;
        if !(verdict.blocked_by_crs() && verdict.rule == "CRS-933110") {
            wrong.push(format!("{}: {verdict:?}", scheme_label(read)));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

/// M8 control: after a 70 KB field the `shell.php` part lies wholly inside
/// the second window, which a per-window parse already reads.
#[tokio::test]
async fn control_a_php_upload_wholly_in_the_second_window_blocks() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(850);
    let mut body = field("pad", &"A".repeat(70_000)).into_bytes();
    body.extend_from_slice(&file("upload", "shell.php", "application/octet-stream", b"GIF89a"));
    body.extend_from_slice(close().as_bytes());
    let verdict = drive(&engine, &mut ips, &body, None).await;
    assert!(verdict.blocked_by_crs() && verdict.rule == "CRS-933110", "{verdict:?}");
    Ok(())
}

// ── G1 and G2: the part budget and the header caps ───────────────────────────

/// 300 tiny parts and then `last`, followed by a 70 KB file part so the
/// declared length is past Lane 1's body budget.
fn many_parts(count: usize, last: &str) -> Vec<u8> {
    let mut body = String::new();
    for i in 0..count {
        body.push_str(&field(&format!("f{i}"), "x"));
    }
    body.push_str(last);
    let mut body = body.into_bytes();
    body.extend_from_slice(&file("attachment", "notes.txt", "text/plain", &vec![b'z'; 70_000]));
    body.extend_from_slice(close().as_bytes());
    body
}

/// M9: 300 tiny parts, then the payload part, in one window: past the
/// per-window member cap the remaining members are folded, not dropped.
#[tokio::test]
async fn m9_parts_past_the_window_cap_are_folded_and_inspected() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(900);
    let body = many_parts(300, &field("q", SQLI));
    let verdict = drive(&engine, &mut ips, &body, None).await;
    assert!(verdict.blocked_by_crs(), "{verdict:?}");
    assert_eq!(verdict.at, Some(0), "decided in the first window");
    Ok(())
}

/// M10: more than 1 000 parts in one request is refused. The host's
/// `log_only_mode` logs it instead.
#[tokio::test]
async fn m10_more_than_a_thousand_parts_are_refused() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(1000);
    let body = many_parts(1001, "");
    let verdict = drive(&engine, &mut ips, &body, None).await;
    assert!(verdict.strict("parts"), "{verdict:?}");

    let logged = drive_windows(&engine, &host(true), ips.next(), body.len(), &gateway_windows(&body)).await;
    assert_eq!(
        (logged.action.as_str(), logged.rule.as_str()),
        ("log_only", STRICT),
        "{logged:?}"
    );

    // A thousand is still a form.
    let verdict = drive(&engine, &mut ips, &many_parts(999, ""), None).await;
    assert!(verdict.allowed(), "{verdict:?}");
    Ok(())
}

/// M11: a part header block over 8 KiB is refused, whether the payload is in
/// that part or in the next one.
#[tokio::test]
async fn m11_a_part_header_block_over_eight_kib_is_refused() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(1100);
    let long = format!(
        "{}Content-Disposition: form-data; name=\"q\"\r\n{}\r\n\r\n",
        delimiter(),
        pad_headers(9 * 1024)
    );
    let mut wrong = Vec::new();
    for (label, body) in [
        (
            "payload in the next part",
            with_tail(format!("{long}hello\r\n{}", field("q", SQLI)).into_bytes(), 70_000),
        ),
        (
            "payload in the same part",
            with_tail(format!("{long}{SQLI}\r\n").into_bytes(), 70_000),
        ),
    ] {
        let verdict = drive(&engine, &mut ips, &body, None).await;
        if !verdict.strict("part_header_bytes") {
            wrong.push(format!("{label}: {verdict:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

// ── Envelope integrity across windows ────────────────────────────────────────

/// M12: 70 KiB of preamble before the first delimiter line.
#[tokio::test]
async fn m12_a_preamble_longer_than_a_window_is_refused() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(1200);
    let mut body = "This is the preamble of a multipart message.\r\n".repeat(70 * 1024 / 46 + 1);
    body.push_str(&field("q", "hello"));
    body.push_str(&close());
    let verdict = drive(&engine, &mut ips, body.as_bytes(), None).await;
    assert!(verdict.strict("no_parts"), "{verdict:?}");
    Ok(())
}

/// M13: a delimiter line after the close delimiter, in the next window: a
/// parser that reads past the close (PHP) parses a part CRS would not.
#[tokio::test]
async fn m13_a_delimiter_after_the_close_in_a_later_window_is_refused() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(1300);
    // The close sits in the overlap, the hidden part wholly past the edge.
    let mut body = pad_part(62_000).into_bytes();
    body.extend_from_slice(close().as_bytes());
    body.resize(WINDOW + 100, b'\n');
    body.extend_from_slice(field("q", SQLI).as_bytes());
    body.extend_from_slice(close().as_bytes());
    let verdict = drive(&engine, &mut ips, &body, None).await;
    assert!(verdict.strict("delimiter_after_close"), "{verdict:?}");
    Ok(())
}

/// M14: the caller skipped bytes between two windows.
#[tokio::test]
async fn m14_a_gap_between_windows_is_refused() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(1400);
    let body = with_tail(field("greeting", "hello").into_bytes(), 140_000);
    let windows: Windows<'_> = vec![
        (0, body.get(..66_000).unwrap_or_default()),
        (70_000, body.get(70_000..136_000).unwrap_or_default()),
    ];
    let verdict = drive_windows(&engine, &host(false), ips.next(), body.len(), &windows).await;
    assert!(verdict.strict("window_desync"), "{verdict:?}");
    Ok(())
}

/// M13 with a line that only starts with the delimiter: PHP reads any such
/// line after the close as a delimiter line, and the state that says "after
/// the close" crosses the window edge.
#[tokio::test]
async fn m13_a_delimiter_prefix_after_the_close_in_a_later_window_is_refused() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(1350);
    let mut body = pad_part(62_000).into_bytes();
    body.extend_from_slice(close().as_bytes());
    body.resize(WINDOW + 100, b'\n');
    body.extend_from_slice(format!("--{BOUNDARY}; {SQLI}\r\n").as_bytes());
    let verdict = drive(&engine, &mut ips, &body, None).await;
    assert!(verdict.strict("delimiter_after_close"), "{verdict:?}");
    Ok(())
}

// ── A delimiter line only PHP reads as one ───────────────────────────────────

/// M15: inside a file part, a line that starts with the delimiter but is not
/// a delimiter line. PHP compares delimiter lines as C strings, so to it
/// `--<boundary>` and a NUL ends the file part, and the part after it is a
/// form field carrying the injection; read as RFC 2046 says, it is file
/// content and never inspected. Refused, as `ModSecurity` refuses any such
/// line, wherever it falls: in the first window, past it, or cut by the
/// window edge right after the delimiter.
#[tokio::test]
async fn m15_a_line_that_only_starts_with_the_delimiter_is_refused() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(1450);
    let mut wrong = Vec::new();
    for tail in ["\0", "X", " \0"] {
        for read in schemes() {
            // The third case cuts the line at the first window's edge, right
            // after the delimiter.
            let small = field("pad", "A");
            let head = small.len() + file("upload", "notes.txt", "text/plain", b"").len() - 2;
            let at_edge = first_window_end(read) - head - "\r\n--".len() - BOUNDARY.len();
            for (pad, lead) in [
                (field("pad", &"A".repeat(70_000)), 1_000usize),
                (field("pad", &"A".repeat(70_000)), 70_000),
                (small.clone(), at_edge),
            ] {
                let mut content = vec![b'z'; lead];
                content.extend_from_slice(
                    format!("\r\n--{BOUNDARY}{tail}\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n{SQLI}")
                        .as_bytes(),
                );
                let mut body = pad.into_bytes();
                body.extend_from_slice(&file("upload", "notes.txt", "text/plain", &content));
                body.extend_from_slice(close().as_bytes());
                let verdict = drive(&engine, &mut ips, &body, read).await;
                if !verdict.strict("invalid_delimiter") {
                    wrong.push(format!("{tail:?} lead {lead}, {}: {verdict:?}", scheme_label(read)));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

/// M18 (review probe E1): a part header line that ends in LF, then an empty
/// line that ends in CRLF, in a CRLF body. PHP ends the header block there,
/// and the field after it is `bio`; a parser that needs CRLF throughout reads
/// the line on past the bare LF. A header line in the body's other line-break
/// style is refused (R6-1), in the first window and past it, so the payload
/// is never left to one reading.
#[tokio::test]
async fn m18_a_header_block_ended_by_lf_then_crlf_is_refused() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(1480);
    let mut wrong = Vec::new();
    for pad in [0usize, 70_000, 140_000] {
        let mut body = field("pad", &"A".repeat(pad));
        body.push_str(&field("title", "hello"));
        let _ = write!(
            body,
            "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"bio\"\n\r\n<details open ontoggle=alert(1)>\r\n"
        );
        body.push_str(&close());
        for read in schemes() {
            let verdict = drive(&engine, &mut ips, body.as_bytes(), read).await;
            if !verdict.strict("invalid_part_header") {
                wrong.push(format!("pad {pad}, {}: {verdict:?}", scheme_label(read)));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

// ── What PHP reads through its 5 KiB line buffer ─────────────────────────────
//
// M20-M23 are the review probes P1-P4: PHP reads part header lines, and the
// lines before the first and after the last delimiter, through a 5 KiB
// buffer, ends a header block at a line that starts with a NUL, and hands a
// line that fills the buffer over as a line of its own. Each shape makes PHP
// parse a field the rules would not read as one; each is refused.

/// A small `title` field, then the close delimiter.
fn title_part() -> String {
    field("title", "hello")
}

/// M20 (probe P1): a NUL in a part header block. PHP ends the block at the
/// line that starts with it, so the line after it is the value of `bio`.
#[tokio::test]
async fn m20_a_nul_in_a_part_header_block_is_refused() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(2000);
    let bio = |block: &str| format!("{}--{BOUNDARY}\r\n{block}\r\n{DETAILS}\r\n{}", title_part(), close());
    let mut wrong = Vec::new();
    for (label, body) in [
        ("probe P1", bio("Content-Disposition: form-data; name=\"bio\"\r\n\0")),
        (
            "NUL inside a line",
            bio("Content-Disposition: form-data; name=\"bio\"\r\nX-Note: a\0b\r\n"),
        ),
    ] {
        let verdict = drive(&engine, &mut ips, body.as_bytes(), None).await;
        if !verdict.strict(HEADER_NUL) {
            wrong.push(format!("{label}: {verdict:?}"));
        }
    }
    // A header block that straddles the first window's edge, the NUL line in
    // the second window.
    let header = format!(
        "Content-Disposition: form-data; name=\"bio\"\r\n{}\r\n\0",
        pad_headers(6 * 1024 - 60)
    );
    for read in schemes() {
        let body = straddling(read, 5 * 1024, &header, DETAILS.as_bytes());
        let verdict = drive(&engine, &mut ips, &body, read).await;
        if !verdict.strict(HEADER_NUL) {
            wrong.push(format!("straddling, {}: {verdict:?}", scheme_label(read)));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

/// M21 (probes P2, P2b): a part header line of 5119 or 5120 bytes. PHP hands
/// the first 5120 bytes over as a line and reads the line break after them as
/// the empty line that ends the block, so the header line after it is the
/// value of `bio`. Also a line over the cap that straddles the window edge.
#[tokio::test]
async fn m21_a_part_header_line_over_four_kib_is_refused() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(2100);
    let pad = |len: usize| format!("X-Pad: {}", "a".repeat(len - 7));
    let mut wrong = Vec::new();
    for len in [5120, 5119, 4097] {
        let body = format!(
            "{}--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"bio\"\r\n{}\r\n{DETAILS}\r\n\r\nok\r\n{}",
            title_part(),
            pad(len),
            close()
        );
        let verdict = drive(&engine, &mut ips, body.as_bytes(), None).await;
        if !verdict.strict(HEADER_LINE) {
            wrong.push(format!("{len}-byte line: {verdict:?}"));
        }
    }
    let header = format!("Content-Disposition: form-data; name=\"bio\"\r\n{}", pad(5120));
    for read in schemes() {
        let body = straddling(read, 2 * 1024, &header, DETAILS.as_bytes());
        let verdict = drive(&engine, &mut ips, &body, read).await;
        if !verdict.strict(HEADER_LINE) {
            wrong.push(format!("straddling, {}: {verdict:?}", scheme_label(read)));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

/// M22 (probe P3): the delimiter inside a preamble line. PHP cuts the line
/// after 5120 bytes and reads the delimiter line after the cut, so the part
/// after it is `bio`; here it is preamble text. Refused wherever in the line
/// the delimiter stands.
#[tokio::test]
async fn m22_the_delimiter_inside_a_preamble_line_is_refused() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(2200);
    let mut wrong = Vec::new();
    for lead in [5120usize, 10_240, 3, 40_000] {
        let body = format!(
            "{}--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"bio\"\r\n\r\n{DETAILS}\r\n{}{}",
            "A".repeat(lead),
            title_part(),
            close()
        );
        for read in schemes() {
            let verdict = drive(&engine, &mut ips, body.as_bytes(), read).await;
            if !verdict.strict(EMBEDDED) {
                wrong.push(format!("lead {lead}, {}: {verdict:?}", scheme_label(read)));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

/// M23 (probe P4): the delimiter inside an epilogue line, with the hidden
/// part terminated by a later close or not terminated at all, and in a long
/// epilogue where the window edge cuts the delimiter.
#[tokio::test]
async fn m23_the_delimiter_inside_an_epilogue_line_is_refused() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(2300);
    let hidden = format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"bio\"\r\n\r\n{DETAILS}\r\n");
    let head = format!("{}{}", title_part(), close());
    let mut wrong = Vec::new();
    for (label, body) in [
        ("probe P4, unterminated", format!("{head}{}{hidden}", "x".repeat(5120))),
        (
            "probe P4, terminated",
            format!("{head}{}{hidden}{}", "x".repeat(5120), close()),
        ),
    ] {
        let verdict = drive(&engine, &mut ips, body.as_bytes(), None).await;
        if !verdict.strict(EMBEDDED) {
            wrong.push(format!("{label}: {verdict:?}"));
        }
    }
    for read in schemes() {
        for cut in [1usize, 2, 10] {
            // The delimiter starts `cut` bytes before the first window's end.
            let lead = first_window_end(read) - cut - head.len();
            let body = format!("{head}{}{hidden}", "x".repeat(lead));
            let verdict = drive(&engine, &mut ips, body.as_bytes(), read).await;
            if !verdict.strict(EMBEDDED) {
                wrong.push(format!("cut {cut}, {}: {verdict:?}", scheme_label(read)));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

/// Controls for M20-M23: header lines at the 4096-byte cap, one of them
/// across the window edge, and 5 KiB preamble and epilogue lines without
/// the delimiter pass.
#[tokio::test]
async fn benign_long_lines_without_a_delimiter_or_nul_pass() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(2400);
    let at_cap = format!("X-Pad: {}", "a".repeat(4096 - 7));
    let mut wrong = Vec::new();
    for (label, body) in [
        (
            "a header line at the cap",
            format!(
                "{}--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"bio\"\r\n{at_cap}\r\n\r\nok\r\n{}",
                title_part(),
                close()
            ),
        ),
        (
            "5 KiB preamble and epilogue lines",
            format!(
                "{}\r\n{}{}{}\r\n",
                "A".repeat(5120),
                title_part(),
                close(),
                "x".repeat(5120)
            ),
        ),
    ] {
        let verdict = drive(&engine, &mut ips, body.as_bytes(), None).await;
        if !verdict.allowed() {
            wrong.push(format!("{label}: {verdict:?}"));
        }
    }
    let header = format!("Content-Disposition: form-data; name=\"bio\"\r\n{at_cap}");
    for read in schemes() {
        let body = straddling(read, 2 * 1024, &header, b"nothing to see here");
        let verdict = drive(&engine, &mut ips, &body, read).await;
        if !verdict.allowed() {
            wrong.push(format!("straddling, {}: {verdict:?}", scheme_label(read)));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

// ── log_only_mode ────────────────────────────────────────────────────────────

/// Every window of one request on a `log_only_mode` host, under
/// `content_type`, and what the engine decided for each.
async fn log_only_windows(engine: &WafEngine, ip: IpAddr, content_type: &str, body: &[u8]) -> Vec<Verdict> {
    let host = host(true);
    let mut state = engine.new_content_inspection_state();
    let mut header = ctx(&host, ip, &[], body.len());
    header
        .headers
        .insert("content-type".to_string(), content_type.to_string());
    let mut out = vec![Verdict::of(
        engine.inspect_with_state(&mut header, &mut state).await,
        None,
    )];
    for (offset, window) in gateway_windows(body) {
        let mut window_ctx = ctx(&host, ip, window, body.len());
        window_ctx
            .headers
            .insert("content-type".to_string(), content_type.to_string());
        let at = u64::try_from(offset).unwrap_or(u64::MAX);
        let decision = engine
            .inspect_body_window(&mut window_ctx, &mut state, BodyWindow { offset: at })
            .await;
        out.push(Verdict::of(decision, Some(offset)));
    }
    out
}

/// M19: under `log_only_mode` a strict error is logged once per request,
/// and the rules keep inspecting the windows after it: a payload two windows
/// later is still logged, by CRS. Both for an error in the `Content-Type`
/// and for one the scanner finds in the body.
#[tokio::test]
async fn m19_log_only_logs_a_strict_error_once_and_inspects_on() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(1490);
    let mut later = field("pad", &"A".repeat(140_000));
    later.push_str(&field("q", JAVA));
    later.push_str(&close());
    let mut invalid = format!("--{BOUNDARY}X\r\n").into_bytes();
    invalid.extend_from_slice(later.as_bytes());
    for (label, content_type, body, reason) in [
        (
            "missing_boundary",
            "multipart/form-data",
            later.as_bytes(),
            "missing_boundary",
        ),
        (
            "invalid_delimiter",
            CONTENT_TYPE,
            invalid.as_slice(),
            "invalid_delimiter",
        ),
    ] {
        let verdicts = log_only_windows(&engine, ips.next(), content_type, body).await;
        let strict: Vec<_> = verdicts.iter().filter(|v| v.rule == STRICT).collect();
        assert_eq!(strict.len(), 1, "{label}: {verdicts:#?}");
        assert!(
            strict
                .iter()
                .all(|v| v.action == "log_only" && v.at == Some(0) && v.detail.contains(&format!("({reason})"))),
            "{label}: {verdicts:#?}"
        );
        assert!(
            verdicts
                .iter()
                .any(|v| v.action == "log_only" && v.at > Some(WINDOW) && v.rule.starts_with("CRS-")),
            "{label}: the payload two windows later is logged: {verdicts:#?}"
        );
    }
    Ok(())
}

// ── The preamble and the epilogue are text ───────────────────────────────────

/// M16: a JSON document ahead of the first delimiter line. It is no part, but
/// an origin that sniffs the body reads it, so its text is `REQUEST_BODY`.
/// The body is past Lane 1's budget, so only CRS can see it.
#[tokio::test]
async fn m16_a_preamble_is_inspected_as_body_text() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(1460);
    let mut body = format!("{{\"cmd\":\"{}\"}}\r\n", JAVA.replace('"', "\\\""));
    body.push_str(&field("pad", &"A".repeat(70_000)));
    body.push_str(&close());
    let mut wrong = Vec::new();
    for read in schemes() {
        let verdict = drive(&engine, &mut ips, body.as_bytes(), read).await;
        if !(verdict.blocked_by_crs() && verdict.rule == "CRS-944100") {
            wrong.push(format!("{}: {verdict:?}", scheme_label(read)));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

/// M17: text after the closing delimiter, in the window that holds the
/// close and in a later one. No part is there, but its text is
/// `REQUEST_BODY`, window by window.
#[tokio::test]
async fn m17_an_epilogue_is_inspected_as_body_text() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(1470);
    let mut wrong = Vec::new();
    for pad in [1_000usize, 140_000] {
        let mut body = field("pad", &"A".repeat(70_000));
        body.push_str(&close());
        body.push_str(&"This is the epilogue. ".repeat(pad / 22));
        body.push_str(JAVA);
        body.push_str("\r\n");
        for read in schemes() {
            let verdict = drive(&engine, &mut ips, body.as_bytes(), read).await;
            if !(verdict.blocked_by_crs() && verdict.rule == "CRS-944100") {
                wrong.push(format!("epilogue {pad}, {}: {verdict:?}", scheme_label(read)));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

// ── 7.2 controls ─────────────────────────────────────────────────────────────

#[tokio::test]
async fn control_a_small_multipart_injection_blocks() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(1500);
    let mut body = field("q", SQLI);
    body.push_str(&close());
    let verdict = drive(&engine, &mut ips, body.as_bytes(), None).await;
    assert!(verdict.blocked(), "{verdict:?}");
    Ok(())
}

/// The 66 KB envelope with the payload in the last part.
#[tokio::test]
async fn control_a_66_kb_envelope_with_the_payload_last_blocks() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(1600);
    let mut body = field("pad", &"A".repeat(66_000));
    body.push_str(&field("q", SQLI));
    body.push_str(&close());
    for read in schemes() {
        let verdict = drive(&engine, &mut ips, body.as_bytes(), read).await;
        assert!(verdict.blocked_by_crs(), "{}: {verdict:?}", scheme_label(read));
    }
    Ok(())
}

// ── 7.2 benign traffic ───────────────────────────────────────────────────────

/// A 10 MiB binary upload whose content holds lines that look like the
/// delimiter but are not one: they start with part of it, or hold part of it
/// later on the line. The whole body stays at 10 MiB, the ceiling CRS-920160
/// enforces on the declared length. RFC 2046 lets no part hold a line that
/// starts with the whole delimiter, and one that does is refused (M15); the
/// whole delimiter anywhere else in a part is refused too (R6-1).
#[tokio::test]
async fn benign_a_ten_mib_binary_upload_passes() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(1700);
    let mut content = noise(10 * 1024 * 1024 - 1024, 0x0B49_5EED);
    let part_of = BOUNDARY.get(..BOUNDARY.len() - 1).unwrap_or_default();
    for (i, decoy) in [
        format!("\r\n--{part_of}X\r\n"),
        format!("\r\n --{part_of}\r\n"),
        format!("\r\nx-{BOUNDARY}--\r\n"),
        format!("\n\t--{part_of}{}z\n", " ".repeat(64)),
        format!("\r\n--{part_of}\u{1}\u{2}\n"),
    ]
    .iter()
    .enumerate()
    {
        let at = (i + 1) * 1_900_000;
        if let Some(slot) = content.get_mut(at..at + decoy.len()) {
            slot.copy_from_slice(decoy.as_bytes());
        }
    }
    let mut body = field("title", "Quarterly backup").into_bytes();
    body.extend_from_slice(&file("archive", "backup.bin", "application/octet-stream", &content));
    body.extend_from_slice(close().as_bytes());
    assert!(body.len() <= 10 * 1024 * 1024, "{}", body.len());
    for read in [None, Some(16 * 1024)] {
        let verdict = drive(&engine, &mut ips, &body, read).await;
        assert!(verdict.allowed(), "{}: {verdict:?}", scheme_label(read));
    }
    Ok(())
}

/// Plain-prose text for benign fields, without anything CRS reads as code.
fn prose(len: usize, seed: usize) -> String {
    const WORDS: [&str; 24] = [
        "the", "delivery", "arrived", "early", "and", "every", "item", "was", "packed", "with", "care", "our", "team",
        "would", "like", "to", "thank", "you", "for", "a", "smooth", "order", "again", "today",
    ];
    let mut out = String::with_capacity(len + 16);
    let mut i = seed;
    while out.len() < len {
        if let Some(word) = WORDS.get(i % WORDS.len()) {
            out.push_str(word);
        }
        out.push(if i % 11 == 10 { '.' } else { ' ' });
        i = i.wrapping_mul(7).wrapping_add(3);
    }
    out
}

/// A 1 MiB form of 200 text fields.
#[tokio::test]
async fn benign_a_one_mib_form_of_two_hundred_fields_passes() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(1800);
    let mut body = String::new();
    for i in 0..200 {
        body.push_str(&field(&format!("section_{i}"), &prose(5 * 1024, i)));
    }
    body.push_str(&close());
    for read in [None, Some(7919)] {
        let verdict = drive(&engine, &mut ips, body.as_bytes(), read).await;
        assert!(verdict.allowed(), "{}: {verdict:?}", scheme_label(read));
    }
    Ok(())
}

/// A browser form: twenty ordinary fields and a 5 MiB PDF.
#[tokio::test]
async fn benign_a_browser_form_with_a_five_mib_pdf_passes() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(1900);
    let fields = [
        ("first_name", "Jane"),
        ("last_name", "Doe"),
        ("email", "jane.doe@example.com"),
        ("phone", "+1 555 0100"),
        ("street", "1 Main Street"),
        ("city", "Springfield"),
        ("zip", "12345"),
        ("country", "US"),
        ("company", "Example Corp"),
        ("title", "Engineer"),
        ("subject", "Application for the open position"),
        ("source", "website"),
        ("start_date", "2027-01-15"),
        ("salary", "negotiable"),
        ("relocate", "yes"),
        ("remote", "hybrid"),
        ("linkedin", "https://www.linkedin.com/in/jane-doe"),
        ("referral", "none"),
        ("consent", "on"),
        (
            "message",
            "Please find my resume attached. I look forward to hearing from you.",
        ),
    ];
    let mut body = Vec::new();
    for (name, value) in fields {
        body.extend_from_slice(field(name, value).as_bytes());
    }
    let mut pdf = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n".to_vec();
    pdf.extend_from_slice(&noise(5 * 1024 * 1024, 0x0005_0DF0));
    pdf.extend_from_slice(b"\n%%EOF\n");
    body.extend_from_slice(&file("resume", "jane-doe-resume.pdf", "application/pdf", &pdf));
    body.extend_from_slice(close().as_bytes());
    let verdict = drive(&engine, &mut ips, &body, None).await;
    assert!(verdict.allowed(), "{verdict:?}");
    Ok(())
}

/// CRS-942540 test 6: a text file part whose content CRS-942540 would match
/// as a parameter stays out of `ARGS`.
#[tokio::test]
async fn benign_file_content_stays_out_of_args() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(2000);
    let mut body = file(
        "doc",
        "readme.md",
        "text/markdown",
        b"my name is 'foo'; and I work on CRS.",
    );
    body.extend_from_slice(close().as_bytes());
    let verdict = drive(&engine, &mut ips, &body, None).await;
    assert!(verdict.allowed(), "{verdict:?}");
    Ok(())
}

// ── B05 F-8: what the lost-inspection rules say about two shapes ─────────────

/// A valid envelope whose preamble is a JSON document. A preamble shorter
/// than a window loses nothing an origin parses, so the request is not
/// refused; the fields are inspected as usual.
#[tokio::test]
async fn f8_a_json_preamble_is_not_refused() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(2100);
    let mut body = String::from("{\"order\":{\"id\":42,\"note\":\"leave at the door\"}}\r\n");
    body.push_str(&field("greeting", "hello"));
    body.push_str(&close());
    let verdict = drive(&engine, &mut ips, body.as_bytes(), None).await;
    assert!(verdict.allowed(), "{verdict:?}");

    let mut attack = String::from("{\"order\":{\"id\":42}}\r\n");
    attack.push_str(&field("q", SQLI));
    attack.push_str(&close());
    let verdict = drive(&engine, &mut ips, attack.as_bytes(), None).await;
    assert!(
        verdict.blocked(),
        "the fields after the preamble are inspected: {verdict:?}"
    );
    Ok(())
}

/// A body larger than one window that names a boundary and holds no part.
#[tokio::test]
async fn f8_a_large_body_with_no_part_is_refused() -> TestResult {
    let engine = shipped_engine()?;
    let mut ips = Clients(2200);
    let mut body = format!("{{\"q\":\"{SQLI}\",\"pad\":\"");
    body.push_str(&"A".repeat(70_000));
    body.push_str("\"}");
    for read in schemes() {
        let verdict = drive(&engine, &mut ips, body.as_bytes(), read).await;
        assert!(verdict.strict("no_parts"), "{}: {verdict:?}", scheme_label(read));
    }
    Ok(())
}
