//! The `host` label of the `/metrics` exposition, end to end, on both data
//! planes: HTTP/1.1 through the real `WafProxy` (`request_filter` and
//! `logging`, which is the path HTTP/2 shares) and HTTP/3 through the real
//! listener over QUIC.
//!
//! A client must not be able to choose a label value. One request whose
//! `Host` carries `"` or ends in `\` must not break the scrape, and junk
//! hosts must not use up the bounded host slots the configured sites need.
//!
//! One test, because `waf_common::metrics` is a process-global registry: it
//! is initialised once here, with the shipped bound, and every assertion reads
//! the same scrape.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use gateway::UpstreamTimeouts;
use gateway::http3::start_http3_server;
use gateway::proxy::WafProxy;
use gateway::router::HostRouter;
use pingora_proxy::{ProxyHttp, Session};
use tokio::io::AsyncWriteExt;
use waf_common::HostConfig;
use waf_common::metrics::{self, MetricsConfig};
use waf_engine::{WafEngine, WafEngineConfig};
use waf_storage::Database;

type TestResult = Result<(), Box<dyn std::error::Error>>;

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

/// Backslash, built at run time so no tool can fold it into an escape.
const BS: char = '\x5c';

/// Junk hosts per protocol: as many as the shipped `max_host_labels`.
const JUNK: u32 = 128;

/// The configured sites. Closed (`start_status = false`), so a routed request
/// is answered 503 without an upstream.
const H1_SITE: &str = "h1.example.invalid";
const H3_SITE: &str = "h3.example.invalid";

fn site(host: &str, port: u16) -> Arc<HostConfig> {
    Arc::new(HostConfig {
        code: format!("{host}:{port}"),
        host: host.to_owned(),
        port,
        remote_host: "192.0.2.1".to_owned(),
        remote_port: 80,
        start_status: false,
        ..HostConfig::default()
    })
}

// ─── A strict reader of the text exposition ─────────────────────────────────

#[derive(Debug)]
struct Sample {
    name: String,
    labels: BTreeMap<String, String>,
}

const fn is_name_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_' || c == ':'
}

const fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == ':'
}

fn read_name(s: &str, colon: bool) -> Option<(&str, &str)> {
    let end = s
        .char_indices()
        .find(|&(i, c)| !(if i == 0 { is_name_start(c) } else { is_name_char(c) }) || (!colon && c == ':'))
        .map_or(s.len(), |(i, _)| i);
    (end > 0).then(|| s.split_at(end))
}

/// One label value after its opening quote: the unescaped value and the rest
/// after the closing quote. Only `\\`, `\"` and `\n` are escapes.
fn read_value(s: &str) -> Result<(String, &str), String> {
    let mut out = String::new();
    let mut chars = s.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Ok((out, s.get(i + 1..).unwrap_or(""))),
            '\\' => match chars.next() {
                Some((_, '\\')) => out.push('\\'),
                Some((_, '"')) => out.push('"'),
                Some((_, 'n')) => out.push('\n'),
                other => return Err(format!("invalid escape {other:?}")),
            },
            c => out.push(c),
        }
    }
    Err("unterminated label value".into())
}

fn read_sample(line: &str) -> Result<Sample, String> {
    let (name, mut rest) = read_name(line, true).ok_or("no metric name")?;
    let mut labels = BTreeMap::new();
    if let Some(after) = rest.strip_prefix('{') {
        rest = after;
        loop {
            let (label, after) = read_name(rest, false).ok_or("no label name")?;
            let after = after.strip_prefix("=\"").ok_or("no `=\"` after a label name")?;
            let (value, after) = read_value(after)?;
            if labels.insert(label.to_owned(), value).is_some() {
                return Err(format!("duplicate label `{label}`"));
            }
            if let Some(after) = after.strip_prefix(',') {
                rest = after;
            } else if let Some(after) = after.strip_prefix('}') {
                rest = after;
                break;
            } else {
                return Err("no `,` or `}` after a label value".into());
            }
        }
    }
    let value = rest.strip_prefix(' ').ok_or("no space before the value")?;
    if value != "+Inf" && value != "-Inf" && value != "NaN" && value.parse::<f64>().is_err() {
        return Err(format!("`{value}` is not a sample value"));
    }
    Ok(Sample {
        name: name.to_owned(),
        labels,
    })
}

/// Parse the whole scrape, or say which line is not exposition text.
fn parse_exposition(text: &str) -> Result<Vec<Sample>, String> {
    const SUFFIXES: [&str; 6] = ["", "_total", "_bucket", "_count", "_sum", "_created"];
    let mut families = BTreeSet::new();
    let mut samples = Vec::new();
    let mut ended = false;
    for (n, line) in text.lines().enumerate() {
        let at = |why: String| format!("line {}: {why}: {line}", n + 1);
        if ended {
            return Err(at("text after `# EOF`".into()));
        }
        if line == "# EOF" {
            ended = true;
        } else if let Some(rest) = line.strip_prefix("# TYPE ") {
            let (family, kind) = rest.split_once(' ').ok_or_else(|| at("no type".into()))?;
            if read_name(family, true).is_none_or(|(_, tail)| !tail.is_empty()) {
                return Err(at("bad family name".into()));
            }
            if !["counter", "gauge", "histogram", "info", "unknown"].contains(&kind) {
                return Err(at("unknown type".into()));
            }
            families.insert(family.to_owned());
        } else if line.starts_with("# HELP ") || line.starts_with("# UNIT ") {
        } else {
            let sample = read_sample(line).map_err(at)?;
            let known = SUFFIXES.iter().any(|suffix| {
                sample
                    .name
                    .strip_suffix(suffix)
                    .is_some_and(|family| families.contains(family))
            });
            if !known {
                return Err(at("sample of an undeclared family".into()));
            }
            samples.push(sample);
        }
    }
    if !ended {
        return Err("no `# EOF`".into());
    }
    Ok(samples)
}

/// The value of one series, read leniently so it works on a broken scrape.
fn series(text: &str, name: &str, labels: &str) -> Option<f64> {
    let prefix = format!("{name}{{{labels}}} ");
    text.lines()
        .find_map(|line| line.strip_prefix(prefix.as_str()))
        .and_then(|v| v.trim().parse().ok())
}

/// Requests counted so far, from every `_count` line, leniently.
fn requests_counted(text: &str) -> f64 {
    text.lines()
        .filter(|line| line.starts_with("prxwaf_request_duration_seconds_count"))
        .filter_map(|line| line.rsplit(' ').next())
        .filter_map(|value| value.parse::<f64>().ok())
        .sum()
}

fn scrape() -> Result<String, Box<dyn std::error::Error>> {
    Ok(metrics::encode().ok_or("metrics are not initialised")??)
}

// ─── The two data planes ────────────────────────────────────────────────────

/// One HTTP/1.1 request through `request_filter` and `logging`, as Pingora
/// runs them for a request the WAF answers itself.
async fn h1_request(proxy: &WafProxy, host: &str) -> TestResult {
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let mut session = Session::new_h1(Box::new(server));
    client
        .write_all(format!("GET /status HTTP/1.1\r\nHost: {host}\r\nUser-Agent: probe\r\n\r\n").as_bytes())
        .await?;
    assert!(session.read_request().await?, "the request head is read");
    let mut ctx = proxy.new_ctx();
    let answered = proxy.request_filter(&mut session, &mut ctx).await?;
    assert!(answered, "{host:?} is answered by the WAF");
    proxy.logging(&mut session, None, &mut ctx).await;
    Ok(())
}

/// How long a client connection may go without hearing from the listener.
/// With keep-alives every second a quiet live connection stays open, and a
/// listener that is not there fails the test in seconds instead of after
/// quinn's default of 30 s per handshake attempt.
const CLIENT_IDLE: Duration = Duration::from_secs(5);

/// Times the listener is started on a fresh port before the test gives up.
const LISTENER_ATTEMPTS: usize = 5;

type Cert = rustls::pki_types::CertificateDer<'static>;
type Listener = tokio::task::JoinHandle<anyhow::Result<()>>;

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

/// Start the real HTTP/3 listener; return its address, its certificate and
/// its task once it has completed a handshake.
///
/// The listener binds its own socket, so its port comes from binding port 0
/// and releasing it, and another socket can take the port in between. When no
/// handshake completes, the listener is started again on a fresh port, and the
/// error it stopped with is reported instead of being lost in its task.
async fn start_listener(
    engine: &Arc<WafEngine>,
    router: &Arc<HostRouter>,
) -> Result<(SocketAddr, Cert, Listener), Box<dyn std::error::Error>> {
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
                max_head_bytes: 65_536,
                request_hygiene: gateway::RequestHygiene::default(),
                ..gateway::http3::Http3Service::new(Arc::clone(engine), Arc::clone(router))
            },
        ));
        match listener_answers(addr, cert.clone(), &mut server).await {
            Ok(()) => return Ok((addr, cert, server)),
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

/// An HTTP/3 client of the listener at `addr`, trusting `cert`.
async fn h3_client(
    addr: SocketAddr,
    cert: Cert,
) -> Result<h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>, Box<dyn std::error::Error>> {
    let endpoint = client_endpoint(cert, CLIENT_IDLE)?;
    let conn = endpoint.connect(addr, "localhost")?.await?;
    let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(conn)).await?;
    tokio::spawn(async move {
        let _closed = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    Ok(send)
}

/// One HTTP/3 request for `authority`; returns the status.
async fn h3_request(
    send: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    authority: &str,
) -> Result<u16, Box<dyn std::error::Error>> {
    let request = http::Request::get(format!("https://{authority}/status")).body(())?;
    let mut stream = send.send_request(request).await?;
    stream.finish().await?;
    let response = stream.recv_response().await?;
    while stream.recv_data().await?.is_some() {}
    Ok(response.status().as_u16())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_cannot_choose_a_host_label_on_either_protocol() -> TestResult {
    let _ = rustls::crypto::ring::default_provider().install_default();
    assert!(
        metrics::init(&MetricsConfig::default()),
        "the only test in this binary initialises the registry"
    );
    let router = Arc::new(HostRouter::new());
    router.register(&site(H1_SITE, 80));
    router.register(&site(H3_SITE, 443));
    let engine = Arc::new(WafEngine::new(
        Arc::new(Database::connect_lazy_for_tests()?),
        WafEngineConfig::default(),
    ));
    let proxy = WafProxy::new(Arc::clone(&router), Arc::clone(&engine));

    let mut failures: Vec<String> = Vec::new();

    // Configured sites are named from the first scrape, before any traffic.
    let before = scrape()?;
    for site in [H1_SITE, H3_SITE] {
        if series(
            &before,
            "prxwaf_requests_total",
            &format!("host=\"{site}\",action=\"allow\""),
        )
        .is_none()
        {
            failures.push(format!("{site} has no series before its first request"));
        }
    }

    // HTTP/1.1: two hosts a client chooses to break the label quoting.
    let injected = "a\",action=\"allow";
    let trailing = format!("ab{BS}");
    for host in [injected, trailing.as_str()] {
        h1_request(&proxy, host).await?;
    }

    // HTTP/3: junk authorities, then the configured site.
    let (addr, cert, listener) = start_listener(&engine, &router).await?;
    let mut send = h3_client(addr, cert).await?;
    for i in 0..JUNK {
        let status = h3_request(&mut send, &format!("junk3-{i}.example.invalid")).await?;
        assert_eq!(status, 404, "an unrouted authority is answered 404");
    }
    // The site by its name and by its name and port: both route to it, and
    // both count under its configured name.
    for authority in [H3_SITE.to_owned(), format!("{H3_SITE}:443")] {
        assert_eq!(
            h3_request(&mut send, &authority).await?,
            503,
            "the closed site answers 503"
        );
    }

    // HTTP/1.1: junk hosts, then the configured site.
    for i in 0..JUNK {
        h1_request(&proxy, &format!("junk1-{i}.example.invalid")).await?;
    }
    for host in [H1_SITE.to_owned(), format!("{H1_SITE}:80")] {
        h1_request(&proxy, &host).await?;
    }

    // HTTP/3 records after its response went out: wait until every request
    // is counted.
    let expected_total = f64::from(2 + 2 * (JUNK + 2));
    let mut text = scrape()?;
    for _ in 0..100 {
        if (requests_counted(&text) - expected_total).abs() < 0.5 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        text = scrape()?;
    }
    listener.abort();
    if (requests_counted(&text) - expected_total).abs() >= 0.5 {
        failures.push(format!(
            "{} requests counted, {expected_total} sent",
            requests_counted(&text)
        ));
    }

    // The scrape is exposition text a scraper accepts.
    match parse_exposition(&text) {
        Ok(samples) => {
            let mut hosts = BTreeSet::new();
            for sample in &samples {
                if let Some(host) = sample.labels.get("host") {
                    hosts.insert(host.clone());
                }
                if sample.name == "prxwaf_requests_total" {
                    let names: Vec<&str> = sample.labels.keys().map(String::as_str).collect();
                    if names != ["action", "host"] {
                        failures.push(format!("a request series has the labels {names:?}"));
                    }
                }
            }
            let allowed: BTreeSet<String> = [H1_SITE, H3_SITE, "__other__", "__unrouted__", "__invalid__"]
                .iter()
                .map(|h| (*h).to_owned())
                .collect();
            let foreign: Vec<&String> = hosts.difference(&allowed).collect();
            if !foreign.is_empty() {
                failures.push(format!(
                    "{} host label values a client chose, for example {:?}",
                    foreign.len(),
                    foreign.iter().take(3).collect::<Vec<_>>()
                ));
            }
            // Every histogram series ends in the `+Inf` bucket.
            let mut buckets: BTreeMap<(String, BTreeMap<String, String>), bool> = BTreeMap::new();
            for sample in samples.iter().filter(|s| s.name.ends_with("_bucket")) {
                let mut labels = sample.labels.clone();
                let le = labels.remove("le").unwrap_or_default();
                let seen = buckets.entry((sample.name.clone(), labels)).or_default();
                *seen |= le == "+Inf";
            }
            if buckets.is_empty() || buckets.values().any(|seen| !seen) {
                failures.push(format!(
                    "{} of {} histogram series have no le=\"+Inf\" bucket",
                    buckets.values().filter(|seen| !**seen).count(),
                    buckets.len()
                ));
            }
        }
        Err(e) => failures.push(format!("the scrape is not exposition text: {e}")),
    }
    if text.contains("junk") {
        failures.push("a junk host name is in the scrape".into());
    }

    // The configured sites kept their own series on both protocols, and the
    // unrouted traffic of both is in the fixed slot.
    for (site, want) in [(H1_SITE, 2.0), (H3_SITE, 2.0)] {
        let got = series(
            &text,
            "prxwaf_requests_total",
            &format!("host=\"{site}\",action=\"block\""),
        );
        if got != Some(want) {
            failures.push(format!(
                "{site}: {got:?} blocked requests on its own series, want {want}"
            ));
        }
    }
    let unrouted = series(&text, "prxwaf_requests_total", "host=\"__unrouted__\",action=\"block\"");
    let want = f64::from(2 + 2 * JUNK);
    if unrouted != Some(want) {
        failures.push(format!("__unrouted__: {unrouted:?} blocked requests, want {want}"));
    }

    assert!(
        failures.is_empty(),
        "{} failures:\n  {}",
        failures.len(),
        failures.join("\n  ")
    );
    Ok(())
}

/// The reader refuses what a scraper refuses: a duplicate label name, a value
/// whose quoting a trailing backslash broke, an escape the format does not
/// have, a histogram bucket bound that is not a number.
#[test]
fn the_reader_refuses_what_a_scraper_refuses() {
    let family = "# TYPE prxwaf_requests counter\n";
    let accepted =
        format!("{family}prxwaf_requests_total{{host=\"a{BS}\"b{BS}{BS}c{BS}n\",action=\"block\"}} 1\n# EOF\n");
    let samples = parse_exposition(&accepted).unwrap_or_default();
    assert_eq!(
        samples.first().and_then(|s| s.labels.get("host")).map(String::as_str),
        Some("a\"b\\c\n"),
        "{accepted}"
    );
    for refused in [
        format!("{family}prxwaf_requests_total{{host=\"a\",action=\"allow\",action=\"block\"}} 1\n# EOF\n"),
        format!("{family}prxwaf_requests_total{{host=\"ab{BS}\",action=\"block\"}} 1\n# EOF\n"),
        format!("{family}prxwaf_requests_total{{host=\"a{BS}x\",action=\"block\"}} 1\n# EOF\n"),
        format!("{family}prxwaf_requests_total{{host=\"a\"}} one\n# EOF\n"),
        format!("{family}prxwaf_other_total{{host=\"a\"}} 1\n# EOF\n"),
        format!("{family}prxwaf_requests_total{{host=\"a\"}} 1\n"),
    ] {
        assert!(parse_exposition(&refused).is_err(), "accepted:\n{refused}");
    }
}
