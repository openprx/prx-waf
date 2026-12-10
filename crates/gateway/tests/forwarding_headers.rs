//! What the origin is told about the client (MF-17, owner decision D-8).
//!
//! An origin behind this WAF learns the client address and scheme from the
//! forwarding headers the WAF sends, so those must be the WAF's own and never
//! the client's: `X-Forwarded-For` is replaced unless the peer is a trusted
//! proxy (then the peer is appended to its chain), `X-Real-IP` and
//! `X-Forwarded-Proto` are set. The headers some origins take as the request's
//! real path or host (`X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Host`,
//! `Forwarded`) are dropped unless `[proxy] forward_client_host_headers` is
//! on, because the detectors inspected the request line and `Host`, not them.
//!
//! Every case runs through the real Pingora proxy (HTTP/1.1) or the real QUIC
//! listener (HTTP/3) to a recording origin, and reads what that origin received.

mod common;

use common::{HOST, Origin, Received, TestResult, get, plain_engine, runtime, send, start_proxy};
use gateway::RequestHygiene;

/// The headers only the WAF may write.
const SPOOFED: &[u8] = b"X-Forwarded-For: 10.0.0.1\r\nX-Forwarded-For: 192.0.2.66\r\n\
                         X-Real-IP: 127.0.0.9\r\nX-Forwarded-Proto: https\r\n";

/// The headers some origins read as the request's real path or host.
const ROUTING: &[u8] = b"X-Original-URL: /admin\r\nX-Rewrite-URL: /admin\r\n\
                         X-Forwarded-Host: attacker.example\r\n\
                         Forwarded: for=198.51.100.7;host=attacker.example;proto=https\r\n";

const ROUTING_NAMES: [&str; 4] = ["x-original-url", "x-rewrite-url", "x-forwarded-host", "forwarded"];

/// The single request the origin received for `target`.
fn only(origin: &Origin, target: &str) -> Result<Received, String> {
    match origin.received(target).as_slice() {
        [one] => Ok(one.clone()),
        other => Err(format!("the origin received {} requests for {target}", other.len())),
    }
}

fn assert_set_by_the_waf(received: &Received, xff: &str, proto: &str) {
    assert_eq!(
        received.header_lines("x-forwarded-for"),
        vec![xff.as_bytes().to_vec()],
        "exactly one X-Forwarded-For line, the WAF's: {}",
        String::from_utf8_lossy(&received.head)
    );
    assert_eq!(received.header("x-real-ip").as_deref(), Some("127.0.0.1"));
    assert_eq!(received.header("x-forwarded-proto").as_deref(), Some(proto));
}

fn assert_no_routing_headers(received: &Received) {
    for name in ROUTING_NAMES {
        assert!(
            received.header_lines(name).is_empty(),
            "{name} reached the origin: {}",
            String::from_utf8_lossy(&received.head)
        );
    }
}

#[test]
fn a_spoofed_x_forwarded_for_reaches_the_origin_replaced() -> TestResult {
    let origin = Origin::start()?;
    let gateway = start_proxy(&plain_engine()?, origin.port, |_| {})?;
    assert_eq!(send(gateway.port, &get("/xff/spoofed", SPOOFED))?.status, 200);
    assert_set_by_the_waf(&only(&origin, "/xff/spoofed")?, "127.0.0.1", "http");
    Ok(())
}

#[test]
fn forwarding_headers_are_set_when_the_client_sends_none() -> TestResult {
    let origin = Origin::start()?;
    let gateway = start_proxy(&plain_engine()?, origin.port, |_| {})?;
    assert_eq!(send(gateway.port, &get("/xff/none", b""))?.status, 200);
    assert_set_by_the_waf(&only(&origin, "/xff/none")?, "127.0.0.1", "http");
    Ok(())
}

#[test]
fn x_original_url_and_the_other_routing_headers_are_stripped() -> TestResult {
    let origin = Origin::start()?;
    let gateway = start_proxy(&plain_engine()?, origin.port, |_| {})?;
    assert_eq!(send(gateway.port, &get("/public", ROUTING))?.status, 200);
    let received = only(&origin, "/public")?;
    assert_no_routing_headers(&received);
    // The request line and Host the detectors inspected are what the origin got.
    assert_eq!(received.target(), "/public");
    assert_eq!(received.header("host").as_deref(), Some(HOST));
    Ok(())
}

/// A peer inside `trusted_proxies` keeps its chain, with itself appended, and
/// keeps the scheme it reports; the derived client is `X-Real-IP`.
#[test]
fn a_trusted_proxy_chain_is_appended_to() -> TestResult {
    let origin = Origin::start()?;
    let loopback: ipnet::IpNet = "127.0.0.0/8".parse()?;
    let gateway = start_proxy(&plain_engine()?, origin.port, |proxy| {
        proxy.trust_proxy_headers = true;
        proxy.trusted_proxies = vec![loopback];
    })?;
    let extra = b"X-Forwarded-For: 203.0.113.7\r\nX-Real-IP: 10.9.9.9\r\nX-Forwarded-Proto: https\r\n";
    assert_eq!(send(gateway.port, &get("/xff/trusted", extra))?.status, 200);
    let received = only(&origin, "/xff/trusted")?;
    assert_eq!(
        received.header_lines("x-forwarded-for"),
        vec![b"203.0.113.7, 127.0.0.1".to_vec()],
        "{}",
        String::from_utf8_lossy(&received.head)
    );
    assert_eq!(received.header("x-real-ip").as_deref(), Some("203.0.113.7"));
    assert_eq!(received.header("x-forwarded-proto").as_deref(), Some("https"));
    Ok(())
}

/// `[proxy] forward_client_host_headers = true` hands the routing headers to
/// an origin that needs them; the gateway's own forwarding headers are still
/// the gateway's.
#[test]
fn the_routing_headers_reach_the_origin_when_forwarded_on_purpose() -> TestResult {
    let origin = Origin::start()?;
    let gateway = start_proxy(&plain_engine()?, origin.port, |proxy| {
        proxy.request_hygiene.forward_client_host_headers = true;
    })?;
    let mut extra = ROUTING.to_vec();
    extra.extend_from_slice(SPOOFED);
    assert_eq!(send(gateway.port, &get("/opted-in", &extra))?.status, 200);
    let received = only(&origin, "/opted-in")?;
    assert_eq!(received.header("x-original-url").as_deref(), Some("/admin"));
    assert_eq!(received.header("x-rewrite-url").as_deref(), Some("/admin"));
    assert_eq!(received.header("x-forwarded-host").as_deref(), Some("attacker.example"));
    assert_eq!(
        received.header("forwarded").as_deref(),
        Some("for=198.51.100.7;host=attacker.example;proto=https")
    );
    assert_set_by_the_waf(&received, "127.0.0.1", "http");
    Ok(())
}

/// The same rules on HTTP/3, where the peer is never a trusted proxy and the
/// scheme is always `https`.
#[test]
fn the_http3_forwarder_applies_the_same_rules() -> TestResult {
    let origin = Origin::start()?;
    let engine = plain_engine()?;
    runtime()?.block_on(async {
        let mut send = common::h3::start(engine, origin.port, RequestHygiene::default()).await?;
        let extra = [
            ("x-forwarded-for", "10.0.0.1"),
            ("x-real-ip", "127.0.0.9"),
            ("x-forwarded-proto", "http"),
            ("x-original-url", "/admin"),
            ("x-rewrite-url", "/admin"),
            ("x-forwarded-host", "attacker.example"),
            ("forwarded", "for=198.51.100.7;host=attacker.example"),
        ];
        let (status, _, _) = common::h3::request(&mut send, "GET", "/h3/public", &extra, b"").await?;
        assert_eq!(status, 200);
        let received = only(&origin, "/h3/public")?;
        assert_set_by_the_waf(&received, "127.0.0.1", "https");
        assert_no_routing_headers(&received);
        Ok(())
    })
}

#[test]
fn the_http3_forwarder_honours_the_opt_in_too() -> TestResult {
    let origin = Origin::start()?;
    let engine = plain_engine()?;
    let hygiene = RequestHygiene {
        forward_client_host_headers: true,
        ..RequestHygiene::default()
    };
    runtime()?.block_on(async {
        let mut send = common::h3::start(engine, origin.port, hygiene).await?;
        let extra = [("x-forwarded-for", "10.0.0.1"), ("x-original-url", "/admin")];
        let (status, _, _) = common::h3::request(&mut send, "GET", "/h3/opted-in", &extra, b"").await?;
        assert_eq!(status, 200);
        let received = only(&origin, "/h3/opted-in")?;
        assert_eq!(received.header("x-original-url").as_deref(), Some("/admin"));
        assert_set_by_the_waf(&received, "127.0.0.1", "https");
        Ok(())
    })
}
