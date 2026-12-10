//! What the origin is told about the client (MF-17, owner decision D-8).
//!
//! An origin behind this WAF learns the client address and scheme from the
//! forwarding headers the WAF sends, so those must be the WAF's own and never
//! the client's: `X-Forwarded-For` is replaced unless the peer is a trusted
//! proxy (then the peer is appended to its chain), `X-Real-IP` and
//! `X-Forwarded-Proto` are set, and the client-IP aliases (`True-Client-IP`,
//! `Client-IP`, `X-Client-IP`, `X-Cluster-Client-IP`) are never forwarded. The
//! headers some origins take as the request's real path, host, port or scheme
//! (`X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Host`, `Forwarded`,
//! `X-Forwarded-Port`, `-Prefix`, `-Ssl`, `-Scheme`, `-Server`, `X-Host`,
//! `X-Original-Host`, `X-HTTP-Host-Override`, `Front-End-Https`,
//! `X-Url-Scheme`) are dropped unless
//! `[proxy] forward_client_host_headers` is on, because the detectors
//! inspected the request line and `Host`, not them.
//!
//! Names are matched the way CGI-style servers read them: case-insensitively
//! and with every byte that is not a letter or digit read as `-`, so
//! `X_Forwarded_For` and `X.Forwarded.For` are the same header as
//! `X-Forwarded-For` (each becomes `HTTP_X_FORWARDED_FOR` somewhere: Rack and
//! CGI fold `_`, PHP and Apache 2.2 fold `.` too).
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
                         Forwarded: for=198.51.100.7;host=attacker.example;proto=https\r\n\
                         X-Forwarded-Port: 1337\r\nX-Forwarded-Prefix: //attacker.example\r\n\
                         X-Forwarded-Ssl: on\r\nX-Forwarded-Scheme: https\r\n\
                         X-Forwarded-Server: attacker.example\r\nX-Host: attacker.example\r\n\
                         X-Original-Host: attacker.example\r\nX-HTTP-Host-Override: attacker.example\r\n\
                         Front-End-Https: on\r\nX-Url-Scheme: https\r\n";

const ROUTING_NAMES: [&str; 14] = [
    "x-original-url",
    "x-rewrite-url",
    "x-forwarded-host",
    "forwarded",
    "x-forwarded-port",
    "x-forwarded-prefix",
    "x-forwarded-ssl",
    "x-forwarded-scheme",
    "x-forwarded-server",
    "x-host",
    "x-original-host",
    "x-http-host-override",
    "front-end-https",
    "x-url-scheme",
];

/// Client-IP aliases some origins read ahead of `X-Real-IP`.
const ALIASES: &[u8] = b"True-Client-IP: 6.6.6.6\r\nClient-IP: 6.6.6.6\r\nX-Client-IP: 6.6.6.6\r\n\
                         X-Cluster-Client-IP: 6.6.6.6\r\nTrue_Client_IP: 6.6.6.6\r\n\
                         X_Cluster_Client_IP: 6.6.6.6\r\n";

/// The managed headers in the spellings a CGI-style origin merges with the
/// WAF's own: underscores or dots for dashes, any case.
const UNDERSCORED: &[u8] = b"X_Forwarded_For: 6.6.6.6\r\nX_Real_IP: 6.6.6.6\r\n\
                             X.Forwarded.For: 5.5.5.5\r\nX.Real.IP: 5.5.5.5\r\nX.Forwarded.Host: attacker.example\r\n\
                             True.Client.IP: 5.5.5.5\r\nX~Original~URL: /admin\r\n\
                             X-Forwarded_Host: attacker.example\r\nX_Original_URL: /admin\r\n\
                             x-FORWARDED-for: 7.7.7.7\r\nX_FORWARDED_PROTO: https\r\n\
                             X_Original_Host: attacker.example\r\nFront_End_Https: on\r\n";

/// Every name the WAF manages, in the form the tests compare names in.
const MANAGED: [&str; 21] = [
    "x-forwarded-for",
    "x-real-ip",
    "x-forwarded-proto",
    "true-client-ip",
    "client-ip",
    "x-client-ip",
    "x-cluster-client-ip",
    "x-original-url",
    "x-rewrite-url",
    "x-forwarded-host",
    "forwarded",
    "x-forwarded-port",
    "x-forwarded-prefix",
    "x-forwarded-ssl",
    "x-forwarded-scheme",
    "x-forwarded-server",
    "x-host",
    "x-original-host",
    "x-http-host-override",
    "front-end-https",
    "x-url-scheme",
];

/// Every header line of the head the origin received whose name, read the
/// CGI way (lower case, any byte but a letter or digit as `-`), is `managed`;
/// as `name: value` text.
fn spelled_as(received: &Received, managed: &str) -> Vec<String> {
    let cgi = |name: &str| -> String {
        name.trim()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect()
    };
    String::from_utf8_lossy(&received.head)
        .split("\r\n")
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| cgi(name) == managed)
        .map(|(name, value)| format!("{name}:{value}"))
        .collect()
}

/// The origin received no client-IP alias, in any spelling.
fn assert_no_aliases(received: &Received) {
    for name in ["true-client-ip", "client-ip", "x-client-ip", "x-cluster-client-ip"] {
        assert!(
            spelled_as(received, name).is_empty(),
            "{name} reached the origin: {}",
            String::from_utf8_lossy(&received.head)
        );
    }
}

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
            spelled_as(received, name).is_empty(),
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
    assert_eq!(received.header("x-forwarded-port").as_deref(), Some("1337"));
    assert_eq!(
        received.header("x-forwarded-prefix").as_deref(),
        Some("//attacker.example")
    );
    assert_eq!(received.header("x-forwarded-ssl").as_deref(), Some("on"));
    assert_eq!(received.header("x-forwarded-scheme").as_deref(), Some("https"));
    assert_eq!(
        received.header("x-forwarded-server").as_deref(),
        Some("attacker.example")
    );
    assert_eq!(received.header("x-host").as_deref(), Some("attacker.example"));
    assert_eq!(received.header("x-original-host").as_deref(), Some("attacker.example"));
    assert_eq!(
        received.header("x-http-host-override").as_deref(),
        Some("attacker.example")
    );
    assert_eq!(received.header("front-end-https").as_deref(), Some("on"));
    assert_eq!(received.header("x-url-scheme").as_deref(), Some("https"));
    assert_set_by_the_waf(&received, "127.0.0.1", "http");
    Ok(())
}

/// A CGI-style origin (Rack, CGI and `FastCGI` gateways) reads `X_Forwarded_For`
/// as the same `HTTP_X_FORWARDED_FOR` as the WAF's `X-Forwarded-For` and
/// merges or overrides it, and PHP and Apache 2.2 fold `X.Forwarded.For` into
/// it as well, so every spelling of a managed name is the managed header:
/// replaced or dropped like the dashed one.
#[test]
fn underscore_spellings_of_the_managed_headers_are_dropped() -> TestResult {
    let origin = Origin::start()?;
    let gateway = start_proxy(&plain_engine()?, origin.port, |_| {})?;
    assert_eq!(send(gateway.port, &get("/underscore", UNDERSCORED))?.status, 200);
    let received = only(&origin, "/underscore")?;
    assert_eq!(
        spelled_as(&received, "x-forwarded-for"),
        vec!["X-Forwarded-For: 127.0.0.1".to_owned()],
        "{}",
        String::from_utf8_lossy(&received.head)
    );
    assert_eq!(
        spelled_as(&received, "x-real-ip"),
        vec!["X-Real-IP: 127.0.0.1".to_owned()]
    );
    assert_eq!(
        spelled_as(&received, "x-forwarded-proto"),
        vec!["X-Forwarded-Proto: http".to_owned()]
    );
    assert_no_routing_headers(&received);
    assert_no_aliases(&received);
    Ok(())
}

/// How a case configures its gateway, given the loopback network.
type Setup = fn(&mut gateway::proxy::WafProxy, ipnet::IpNet);

/// The client-IP aliases are never the client's to send: not by default, not
/// with the routing opt-in, and not from a trusted proxy, whose address
/// claims the WAF already carries in `X-Forwarded-For` and `X-Real-IP`.
#[test]
fn client_ip_aliases_are_never_forwarded() -> TestResult {
    let loopback: ipnet::IpNet = "127.0.0.0/8".parse()?;
    let setups: [(&str, Setup); 3] = [
        ("default", |_, _| {}),
        ("opt-in", |proxy, _| {
            proxy.request_hygiene.forward_client_host_headers = true;
        }),
        ("trusted", |proxy, net| {
            proxy.trust_proxy_headers = true;
            proxy.trusted_proxies = vec![net];
        }),
    ];
    for (label, setup) in setups {
        let origin = Origin::start()?;
        let gateway = start_proxy(&plain_engine()?, origin.port, |proxy| setup(proxy, loopback))?;
        let target = format!("/aliases/{label}");
        assert_eq!(send(gateway.port, &get(&target, ALIASES))?.status, 200, "{label}");
        let received = only(&origin, &target)?;
        assert_no_aliases(&received);
        assert_eq!(received.header("x-real-ip").as_deref(), Some("127.0.0.1"), "{label}");
    }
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
            ("x-forwarded-port", "1337"),
            ("x-forwarded-prefix", "//attacker.example"),
            ("x-forwarded-ssl", "on"),
            ("x-forwarded-scheme", "http"),
            ("x-forwarded-server", "attacker.example"),
            ("x-host", "attacker.example"),
            ("x-original-host", "attacker.example"),
            ("x-http-host-override", "attacker.example"),
            ("front-end-https", "on"),
            ("x-url-scheme", "https"),
            ("true-client-ip", "6.6.6.6"),
            ("x-cluster-client-ip", "6.6.6.6"),
            ("client-ip", "6.6.6.6"),
            ("x-client-ip", "6.6.6.6"),
        ];
        let (status, _, _) = common::h3::request(&mut send, "GET", "/h3/public", &extra, b"").await?;
        assert_eq!(status, 200);
        let received = only(&origin, "/h3/public")?;
        assert_set_by_the_waf(&received, "127.0.0.1", "https");
        assert_no_routing_headers(&received);
        assert_no_aliases(&received);
        Ok(())
    })
}

#[test]
fn underscore_spellings_are_dropped_over_http3_too() -> TestResult {
    let origin = Origin::start()?;
    let engine = plain_engine()?;
    runtime()?.block_on(async {
        let mut send = common::h3::start(engine, origin.port, RequestHygiene::default()).await?;
        let extra = [
            ("x_forwarded_for", "6.6.6.6"),
            ("x_real_ip", "6.6.6.6"),
            ("x-forwarded_host", "attacker.example"),
            ("x_original_url", "/admin"),
            ("x_forwarded_proto", "http"),
            ("true_client_ip", "6.6.6.6"),
            ("x_cluster_client_ip", "6.6.6.6"),
            ("x_http_host_override", "attacker.example"),
            ("x.forwarded.for", "6.6.6.6"),
            ("x.real.ip", "6.6.6.6"),
            ("x.forwarded.host", "attacker.example"),
            ("client.ip", "6.6.6.6"),
        ];
        let (status, _, _) = common::h3::request(&mut send, "GET", "/h3/underscore", &extra, b"").await?;
        assert_eq!(status, 200);
        let received = only(&origin, "/h3/underscore")?;
        for name in MANAGED {
            let lines = spelled_as(&received, name);
            assert!(
                lines
                    .iter()
                    .all(|line| !line.contains('_') && !line.contains("6.6.6.6") && !line.contains("attacker")),
                "{name}: {lines:?}"
            );
        }
        assert_set_by_the_waf(&received, "127.0.0.1", "https");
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
