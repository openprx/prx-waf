//! B02: one site, one runtime, whichever protocol the client speaks.
//!
//! The same site is served by the real Pingora proxy service (HTTP/1.1 and
//! h2c on one port, HTTP/1.1 over TLS on another) and by the real HTTP/3
//! listener, both given the same router, backend pool, response cache and
//! response-phase detectors, as `main.rs` gives them. Three loopback origins
//! answer with their own name. Checked over HTTP/1.1, h2 and HTTP/3 alike:
//!
//! - round robin over the pool splits 30 requests 10/10/10 on every protocol;
//! - an attack request gets the same 403 and reaches no origin;
//! - a response the detectors flag is seen by them on every protocol;
//! - in enforce mode HTTP/3 answers such a response 403;
//! - a page stored by an HTTPS client of one protocol is a cache hit for the
//!   other (one key space).
//!
//! `--nocapture` prints each protocol's split.

#![allow(clippy::print_stderr)]

mod common;

use std::collections::HashMap;
use std::io::{Read as _, Write as _};
use std::net::{Shutdown, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::{
    Fallible, HOST, TestResult, get, plain_engine, runtime, send, send_tls, shipped_engine, start_gateway_tls,
};
use gateway::cache::ResponseCache;
use gateway::http3::Http3Service;
use gateway::lb::{Backend, LoadBalancer, LoadBalancerRegistry};
use gateway::proxy::WafProxy;
use gateway::response::{ResponseInspectMode, ResponseInspectionPolicy};
use gateway::router::HostRouter;
use waf_common::config::{CacheConfig, UpstreamTimeoutConfig};
use waf_common::{DetectionResult, HostConfig, LoadBalanceStrategy, Phase, ResponseCtx};
use waf_engine::WafEngine;
use waf_engine::checks::{ResponseCheck, ResponseCheckSet};

/// What a flagged response carries.
const LEAK: &str = "ORA-00933";

const SITE_CODE: &str = "parity";

// ─── Origins ────────────────────────────────────────────────────────────────

/// A loopback origin answering every request with its name; `/leak…` adds
/// [`LEAK`], `/static/…` is cacheable.
struct NamedOrigin {
    name: &'static str,
    port: u16,
    hits: Arc<AtomicUsize>,
}

impl NamedOrigin {
    fn start(name: &'static str) -> Fallible<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let hits = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&hits);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let counted = Arc::clone(&counted);
                std::thread::spawn(move || {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut head = Vec::new();
                    let mut byte = [0_u8; 1];
                    while !head.ends_with(b"\r\n\r\n") {
                        match stream.read(&mut byte) {
                            Ok(1) => head.push(byte[0]),
                            _ => return,
                        }
                    }
                    counted.fetch_add(1, Ordering::SeqCst);
                    let target = String::from_utf8_lossy(&head)
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .to_owned();
                    let (body, cache) = if target.starts_with("/leak") {
                        (format!("{name} {LEAK}"), "no-store")
                    } else if target.starts_with("/static/") {
                        (name.to_owned(), "public, max-age=60")
                    } else {
                        (name.to_owned(), "no-store")
                    };
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nCache-Control: {cache}\r\nContent-Length: \
                         {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(reply.as_bytes());
                    let _ = stream.shutdown(Shutdown::Both);
                });
            }
        });
        Ok(Self { name, port, hits })
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

// ─── The response-phase detector ────────────────────────────────────────────

/// Stand-in for CRS 951230: an Oracle error in a response body. Counts what
/// it found, so a test sees the detector ran whatever the mode.
struct OracleLeak(Arc<AtomicUsize>);

impl ResponseCheck for OracleLeak {
    fn check(&self, ctx: &ResponseCtx) -> Option<DetectionResult> {
        String::from_utf8_lossy(&ctx.body_preview).contains(LEAK).then(|| {
            self.0.fetch_add(1, Ordering::SeqCst);
            DetectionResult {
                rule_id: Some("951230".to_owned()),
                rule_name: "Oracle SQL Information Leakage".to_owned(),
                phase: Phase::ResponseBody,
                detail: "Oracle error in response body".to_owned(),
            }
        })
    }
}

// ─── One site, two listeners ────────────────────────────────────────────────

/// What both listeners share: the site runtime `main.rs` builds once.
struct Runtime {
    engine: Arc<WafEngine>,
    router: Arc<HostRouter>,
    pools: Arc<LoadBalancerRegistry>,
    cache: Option<Arc<ResponseCache>>,
    checks: Arc<ResponseCheckSet>,
    findings: Arc<AtomicUsize>,
}

/// [`HOST`] on 443, its upstream pooled over `origins` (round robin), or the
/// first origin alone when `pooled` is false.
fn runtime_for(origins: &[&NamedOrigin], pooled: bool, cached: bool) -> Fallible<Runtime> {
    let first = origins.first().ok_or("no origin")?;
    let router = Arc::new(HostRouter::new());
    router.register(&Arc::new(HostConfig {
        code: SITE_CODE.into(),
        host: HOST.into(),
        port: 443,
        remote_host: "127.0.0.1".into(),
        remote_port: first.port,
        guard_status: true,
        ..HostConfig::default()
    }));
    let pools = Arc::new(LoadBalancerRegistry::new());
    if pooled {
        let lb = LoadBalancer::new(LoadBalanceStrategy::RoundRobin);
        for origin in origins {
            lb.add_backend(Backend::new(origin.name, "127.0.0.1", origin.port, 1));
        }
        pools.register(SITE_CODE, lb);
    }
    let cache = if cached {
        ResponseCache::from_config(&CacheConfig {
            enabled: true,
            hosts: vec![HOST.into()],
            ..CacheConfig::default()
        })
    } else {
        None
    };
    let findings = Arc::new(AtomicUsize::new(0));
    let checks = Arc::new(ResponseCheckSet::from_checks(vec![Box::new(OracleLeak(Arc::clone(
        &findings,
    )))]));
    Ok(Runtime {
        engine: shipped_engine()?,
        router,
        pools,
        cache,
        checks,
        findings,
    })
}

impl Runtime {
    fn proxy(&self) -> WafProxy {
        let mut proxy = WafProxy::new(Arc::clone(&self.router), Arc::clone(&self.engine));
        proxy.lb_registry = Arc::clone(&self.pools);
        proxy.cache.clone_from(&self.cache);
        proxy.response_checks = Arc::clone(&self.checks);
        proxy
    }

    fn h3_service(&self, mode: ResponseInspectMode) -> Http3Service {
        Http3Service {
            upstream_tls_verify: false,
            lb_registry: Arc::clone(&self.pools),
            cache: self.cache.clone(),
            response_checks: Arc::clone(&self.checks),
            response_policy: ResponseInspectionPolicy {
                mode,
                ..ResponseInspectionPolicy::default()
            },
            ..Http3Service::new(Arc::clone(&self.engine), Arc::clone(&self.router))
        }
    }
}

// ─── Clients ────────────────────────────────────────────────────────────────

/// One response: status, `x-cache`, body.
type Answer = (u16, Option<String>, String);

fn h1(port: u16, target: &str, extra: &[u8]) -> Fallible<Answer> {
    let reply = send(port, &get(target, extra))?;
    Ok((
        reply.status,
        reply.header("x-cache"),
        String::from_utf8_lossy(&reply.body).into_owned(),
    ))
}

fn h1_tls(port: u16, target: &str) -> Fallible<Answer> {
    let reply = send_tls(port, HOST, &get(target, b""))?;
    Ok((
        reply.status,
        reply.header("x-cache"),
        String::from_utf8_lossy(&reply.body).into_owned(),
    ))
}

async fn h2c(port: u16, target: &str, extra: &[(&str, &str)]) -> Fallible<Answer> {
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
    let (client, connection) = h2::client::handshake(tcp).await?;
    tokio::spawn(async move {
        let _closed = connection.await;
    });
    let mut client = client.ready().await?;
    let mut request = http::Request::builder()
        .method("GET")
        .uri(format!("http://{HOST}{target}"))
        .header("user-agent", common::BROWSER_UA);
    for (name, value) in extra {
        request = request.header(*name, *value);
    }
    let (response, _) = client.send_request(request.body(())?, true)?;
    let (parts, mut body) = response.await?.into_parts();
    let mut bytes = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk?;
        let _ = body.flow_control().release_capacity(chunk.len());
        bytes.extend_from_slice(&chunk);
    }
    Ok((
        parts.status.as_u16(),
        parts
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
        String::from_utf8_lossy(&bytes).into_owned(),
    ))
}

async fn h3(send: &mut common::h3::H3Send, target: &str, extra: &[(&str, &str)]) -> Fallible<Answer> {
    let (status, headers, body) = common::h3::request(send, "GET", target, extra, b"").await?;
    Ok((
        status,
        headers.get("x-cache").and_then(|v| v.to_str().ok()).map(str::to_owned),
        String::from_utf8_lossy(&body).into_owned(),
    ))
}

/// Which origin answered each of `answers`; every one must be a 200.
fn split(protocol: &str, answers: &[Answer]) -> Fallible<HashMap<String, usize>> {
    let mut counts = HashMap::new();
    for (status, _, body) in answers {
        if *status != 200 {
            return Err(format!("{protocol}: answered {status}: {body}").into());
        }
        *counts.entry(body.clone()).or_insert(0) += 1;
    }
    Ok(counts)
}

const ATTACK_COOKIE: &str = "sid=1' UNION SELECT password FROM users--";

// ─── Tests ──────────────────────────────────────────────────────────────────

#[test]
fn one_site_splits_blocks_and_inspects_alike_on_every_protocol() -> TestResult {
    let a = NamedOrigin::start("A")?;
    let b = NamedOrigin::start("B")?;
    let c = NamedOrigin::start("C")?;
    let site = runtime_for(&[&a, &b, &c], true, false)?;
    let (gateway, _) = start_gateway_tls(|| site.proxy(), true, None)?;
    let port = gateway.port;
    let rt = runtime()?;
    let mut h3_client = rt.block_on(common::h3::start_service(site.h3_service(ResponseInspectMode::Observe)))?;

    // ── The same split over the same pool ──────────────────────────────────
    let expected: HashMap<String, usize> = [("A", 10), ("B", 10), ("C", 10)]
        .into_iter()
        .map(|(n, k)| (n.to_owned(), k))
        .collect();
    let over_h1 = (0..30)
        .map(|i| h1(port, &format!("/split/h1/{i}"), b""))
        .collect::<Fallible<Vec<_>>>()?;
    let over_h2 = rt.block_on(async {
        let mut answers = Vec::new();
        for i in 0..30 {
            answers.push(h2c(port, &format!("/split/h2/{i}"), &[]).await?);
        }
        Fallible::Ok(answers)
    })?;
    let over_h3 = rt.block_on(async {
        let mut answers = Vec::new();
        for i in 0..30 {
            answers.push(h3(&mut h3_client, &format!("/split/h3/{i}"), &[]).await?);
        }
        Fallible::Ok(answers)
    })?;
    for (protocol, answers) in [("HTTP/1.1", &over_h1), ("h2", &over_h2), ("HTTP/3", &over_h3)] {
        let counts = split(protocol, answers)?;
        eprintln!("{protocol}: {counts:?}");
        assert_eq!(counts, expected, "{protocol} splits the pool as the others do");
    }

    // ── The same verdict on an attack, and nothing forwarded ───────────────
    let before = a.hits() + b.hits() + c.hits();
    let cookie = format!("Cookie: {ATTACK_COOKIE}\r\n");
    let blocked = [
        h1(port, "/account", cookie.as_bytes())?,
        rt.block_on(h2c(port, "/account", &[("cookie", ATTACK_COOKIE)]))?,
        rt.block_on(h3(&mut h3_client, "/account", &[("cookie", ATTACK_COOKIE)]))?,
    ];
    for (protocol, (status, _, _)) in ["HTTP/1.1", "h2", "HTTP/3"].iter().zip(&blocked) {
        assert_eq!(*status, 403, "{protocol} blocks the attack");
    }
    assert_eq!(a.hits() + b.hits() + c.hits(), before, "no attack reached an origin");

    // ── The response detectors see every protocol's responses ──────────────
    let leaks = [
        h1(port, "/leak/h1", b"")?,
        rt.block_on(h2c(port, "/leak/h2", &[]))?,
        rt.block_on(h3(&mut h3_client, "/leak/h3", &[]))?,
    ];
    for (protocol, (status, _, body)) in ["HTTP/1.1", "h2", "HTTP/3"].iter().zip(&leaks) {
        // Observe mode: found and logged, delivered untouched.
        assert_eq!(*status, 200, "{protocol}");
        assert!(body.contains(LEAK), "{protocol}: {body}");
    }
    assert_eq!(site.findings.load(Ordering::SeqCst), 3, "one finding per protocol");
    Ok(())
}

#[test]
fn http3_answers_a_flagged_response_403_in_enforce_mode() -> TestResult {
    let a = NamedOrigin::start("A")?;
    let site = runtime_for(&[&a], false, false)?;
    runtime()?.block_on(async {
        let mut client = common::h3::start_service(site.h3_service(ResponseInspectMode::Enforce)).await?;
        let (status, _, body) = h3(&mut client, "/leak/enforced", &[]).await?;
        assert_eq!(status, 403);
        assert!(!body.contains(LEAK), "nothing of the flagged response is sent: {body}");
        let (status, _, body) = h3(&mut client, "/clean", &[]).await?;
        assert_eq!((status, body.as_str()), (200, "A"));
        Fallible::Ok(())
    })?;
    assert_eq!(site.findings.load(Ordering::SeqCst), 1);
    Ok(())
}

/// Wait until `fetch` answers a cache hit (the Pingora path stores from a
/// spawned task, so the entry lands just after the response).
fn until_hit(mut fetch: impl FnMut() -> Fallible<Answer>) -> Fallible<Answer> {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let answer = fetch()?;
        if answer.1.as_deref() == Some("HIT") || Instant::now() >= deadline {
            return Ok(answer);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn a_page_cached_over_one_protocol_is_a_hit_over_the_other() -> TestResult {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let a = NamedOrigin::start("A")?;
    let site = runtime_for(&[&a], false, true)?;
    let key = rcgen::generate_simple_self_signed(vec![HOST.to_owned()])?;
    let resolver: Arc<dyn rustls::server::ResolvesServerCert> =
        common::tls::cert_store(key.cert.pem(), key.signing_key.serialize_pem());
    let (_gateway, tls_port) = start_gateway_tls(|| site.proxy(), false, Some(&resolver))?;
    let rt = runtime()?;
    let mut client = rt.block_on(common::h3::start_service(site.h3_service(ResponseInspectMode::Observe)))?;

    // Stored over HTTP/3, served from the cache over HTTPS/1.1.
    let first = rt.block_on(h3(&mut client, "/static/one", &[]))?;
    assert_eq!((first.0, first.1.as_deref(), first.2.as_str()), (200, None, "A"));
    let hits = a.hits();
    let second = until_hit(|| h1_tls(tls_port, "/static/one"))?;
    assert_eq!(
        (second.0, second.1.as_deref(), second.2.as_str()),
        (200, Some("HIT"), "A")
    );
    assert_eq!(a.hits(), hits, "the hit did not reach the origin");

    // Stored over HTTPS/1.1, served from the cache over HTTP/3.
    let first = h1_tls(tls_port, "/static/two")?;
    assert_eq!((first.0, first.1.as_deref()), (200, None));
    let hits = a.hits();
    let second = until_hit(|| rt.block_on(h3(&mut client, "/static/two", &[])))?;
    assert_eq!(
        (second.0, second.1.as_deref(), second.2.as_str()),
        (200, Some("HIT"), "A")
    );
    assert_eq!(a.hits(), hits, "the hit did not reach the origin");
    Ok(())
}

/// HTTP/3 streaming supports `[proxy.upstream_timeouts] write_ms` without
/// refusing startup.
#[test]
fn http3_starts_with_streaming_write_timeout() -> TestResult {
    let engine = plain_engine()?;
    let service = Http3Service {
        upstream_timeouts: gateway::UpstreamTimeouts::from_config(&UpstreamTimeoutConfig {
            write_ms: 1_000,
            ..UpstreamTimeoutConfig::default()
        }),
        ..Http3Service::new(engine, Arc::new(HostRouter::new()))
    };
    let outcome = runtime()?.block_on(async move {
        tokio::time::timeout(
            std::time::Duration::from_millis(150),
            gateway::http3::start_http3_server(
                "127.0.0.1:0".parse().expect("valid loopback addr"),
                gateway::cert_index::CertStore::new(),
                service,
            ),
        )
        .await
    });
    assert!(
        outcome.is_err(),
        "expected HTTP/3 listener to stay serving with write_ms configured, got early return: {outcome:?}"
    );
    Ok(())
}
