//! Several `Cookie` lines reach the origin as the one line the detectors
//! inspected (B107).
//!
//! The gateway folds a request's `Cookie` lines with `"; "` for the
//! detectors. Forwarded unchanged, the lines are joined again by the origin's
//! server, and not always the same way: gunicorn, wsgiref, the Werkzeug
//! development server and Tornado join them with `,`. Two lines
//! `prefs="x` and `\073\165name -a"` then reach Django as one quoted value,
//! `x,;uname -a`, while the detectors read two unquoted halves. The gateway
//! therefore sends the origin the fold as the only `Cookie` line, on HTTP/1.1,
//! HTTP/2 (where clients split cookies into crumbs, RFC 9113 §8.2.3) and
//! HTTP/3 alike. One line is forwarded byte for byte, and the fold's bounds
//! still refuse an oversized request before anything is forwarded.
//!
//! Every case runs through the real Pingora proxy (HTTP/1.1, and HTTP/2 over
//! cleartext with prior knowledge) or the real QUIC listener (HTTP/3) to a
//! recording origin, and reads what that origin received.

mod common;

use std::sync::Arc;

use common::{
    Fallible, HOST, Origin, Received, TestResult, get, plain_engine, runtime, send, shipped_engine, start_gateway,
    start_gateway_with, start_proxy,
};
use gateway::RequestHygiene;
use gateway::context::{MAX_FOLDED_HEADER_BYTES, MAX_HEADER_VALUES_PER_NAME};
use gateway::proxy::WafProxy;
use gateway::router::HostRouter;
use waf_common::HostConfig;
use waf_engine::WafEngine;

/// A backslash, spelled so no source line reads as an escape.
const BS: char = '\x5c';

/// The only request the origin received under `target`.
fn only(origin: &Origin, target: &str) -> Fallible<Received> {
    match origin.received(target).as_slice() {
        [one] => Ok(one.clone()),
        other => Err(format!("{} requests reached {target}", other.len()).into()),
    }
}

/// `Cookie:` header lines, one per value.
fn cookie_lines(values: &[&str]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|value| format!("Cookie: {value}\r\n").into_bytes())
        .collect()
}

#[test]
fn several_http1_cookie_lines_reach_the_origin_as_one() -> TestResult {
    let origin = Origin::start()?;
    let gateway = start_proxy(&plain_engine()?, origin.port, |_| {})?;
    let reply = send(gateway.port, &get("/h1/two", &cookie_lines(&["a=1", "b=2"])))?;
    assert_eq!(reply.status, 200);
    let received = only(&origin, "/h1/two")?;
    assert_eq!(received.header_lines("cookie"), [b"a=1; b=2".to_vec()]);
    Ok(())
}

#[test]
fn one_cookie_line_is_forwarded_byte_for_byte() -> TestResult {
    let origin = Origin::start()?;
    let gateway = start_proxy(&plain_engine()?, origin.port, |_| {})?;
    let line = "a=1;b=2;  c=\"x y\" ;d";
    let reply = send(gateway.port, &get("/h1/one", &cookie_lines(&[line])))?;
    assert_eq!(reply.status, 200);
    let received = only(&origin, "/h1/one")?;
    assert_eq!(received.header_lines("cookie"), [line.as_bytes().to_vec()]);
    // No `Cookie` line in, none out.
    let reply = send(gateway.port, &get("/h1/none", b""))?;
    assert_eq!(reply.status, 200);
    let none: [Vec<u8>; 0] = [];
    assert_eq!(only(&origin, "/h1/none")?.header_lines("cookie"), none);
    Ok(())
}

/// The fold's bounds still apply: as many lines as it folds are forwarded as
/// one; one line more, or a fold over its byte bound, is refused with `431`
/// and nothing reaches the origin.
#[test]
fn the_fold_bounds_still_refuse_before_forwarding() -> TestResult {
    let origin = Origin::start()?;
    let gateway = start_proxy(&plain_engine()?, origin.port, |_| {})?;

    let values: Vec<String> = (0..MAX_HEADER_VALUES_PER_NAME).map(|i| format!("c{i}=1")).collect();
    let refs: Vec<&str> = values.iter().map(String::as_str).collect();
    let reply = send(gateway.port, &get("/limit/most", &cookie_lines(&refs)))?;
    assert_eq!(reply.status, 200);
    assert_eq!(
        only(&origin, "/limit/most")?.header_lines("cookie"),
        [refs.join("; ").into_bytes()]
    );

    let values: Vec<String> = (0..=MAX_HEADER_VALUES_PER_NAME).map(|i| format!("c{i}=1")).collect();
    let refs: Vec<&str> = values.iter().map(String::as_str).collect();
    let reply = send(gateway.port, &get("/limit/lines", &cookie_lines(&refs)))?;
    assert_eq!(reply.status, 431);
    assert!(origin.received("/limit/lines").is_empty());

    let half = format!("a={}", "x".repeat(MAX_FOLDED_HEADER_BYTES / 2));
    let reply = send(gateway.port, &get("/limit/bytes", &cookie_lines(&[&half, &half])))?;
    assert_eq!(reply.status, 431);
    assert!(origin.received("/limit/bytes").is_empty());
    Ok(())
}

/// HTTP/2 clients send cookie crumbs as separate fields; the origin behind
/// an HTTP/1.1 connection receives them as one line.
#[test]
fn http2_cookie_crumbs_reach_the_origin_as_one_line() -> TestResult {
    let origin = Origin::start()?;
    let engine = plain_engine()?;
    let router = Arc::new(HostRouter::new());
    router.register(&common::site(origin.port));
    let gateway = start_gateway_with(|| WafProxy::new(Arc::clone(&router), Arc::clone(&engine)), true)?;
    runtime()?.block_on(async {
        for (target, crumbs, expected) in [
            ("/h2/crumbs", &["a=1", "b=2", "c=3"][..], "a=1; b=2; c=3"),
            ("/h2/one", &["a=1;b=2"][..], "a=1;b=2"),
        ] {
            let status = h2c_get(gateway.port, target, crumbs).await?;
            assert_eq!(status, 200, "{target}");
            assert_eq!(
                only(&origin, target)?.header_lines("cookie"),
                [expected.as_bytes().to_vec()],
                "{target}"
            );
        }
        Ok(())
    })
}

/// One `GET` over HTTP/2 with prior knowledge, a field per crumb.
async fn h2c_get(port: u16, target: &str, crumbs: &[&str]) -> Fallible<u16> {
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
    for crumb in crumbs {
        request = request.header("cookie", *crumb);
    }
    let (response, _) = client.send_request(request.body(())?, true)?;
    Ok(response.await?.status().as_u16())
}

#[test]
fn http3_cookie_fields_reach_the_origin_as_one_line() -> TestResult {
    let origin = Origin::start()?;
    let engine = plain_engine()?;
    runtime()?.block_on(async {
        let mut send = common::h3::start(engine, origin.port, RequestHygiene::default()).await?;
        let extra = [("cookie", "a=1"), ("accept", "*/*"), ("cookie", "b=2")];
        let (status, _, _) = common::h3::request(&mut send, "GET", "/h3/crumbs", &extra, b"").await?;
        assert_eq!(status, 200);
        assert_eq!(
            only(&origin, "/h3/crumbs")?.header_lines("cookie"),
            [b"a=1; b=2".to_vec()]
        );
        let extra = [("cookie", "a=1;b=2")];
        let (status, _, _) = common::h3::request(&mut send, "GET", "/h3/one", &extra, b"").await?;
        assert_eq!(status, 200);
        assert_eq!(only(&origin, "/h3/one")?.header_lines("cookie"), [b"a=1;b=2".to_vec()]);
        Ok(())
    })
}

// ── Escape payloads split across two lines ───────────────────────────────────

/// Which detection lanes the site runs, as `waf-engine`'s
/// `tests/quoted_cookie_escapes.rs` configures them.
#[derive(Debug, Clone, Copy)]
enum Lanes {
    Shipped,
    CrsOnly,
    Lane1Only,
}

fn gateway_for(engine: &Arc<WafEngine>, origin_port: u16, lanes: Lanes) -> Fallible<common::Gateway> {
    let mut site = HostConfig::clone(&common::site(origin_port));
    let defense = &mut site.defense_config;
    defense.owasp_paranoia = 1;
    match lanes {
        Lanes::Shipped => {}
        Lanes::CrsOnly => {
            defense.sqli = false;
            defense.xss = false;
            defense.rce = false;
            defense.dir_traversal = false;
            defense.owasp_set = true;
        }
        Lanes::Lane1Only => defense.owasp_set = false,
    }
    let router = Arc::new(HostRouter::new());
    router.register(&Arc::new(site));
    start_gateway(|| WafProxy::new(Arc::clone(&router), Arc::clone(engine)))
}

/// M1 and M3 from the B107 review: a quoted value opened on the first
/// `Cookie` line and closed on the second. Both block on the shipped host and
/// on the CRS alone, and M1 on Lane 1 alone. M3's fold decodes to
/// `x; ;uname -a`, no command for Lane 1 alone; it passes there, and the
/// origin receives the fold as one line, which no server re-joins into
/// `x,;uname -a`.
#[test]
fn escape_payloads_split_across_lines_are_decided_on_the_fold() -> TestResult {
    let origin = Origin::start()?;
    let engine = shipped_engine()?;
    let m1 = [
        format!("prefs=\"1{BS}047 {BS}125NION {BS}123ELECT username"),
        "password FROM users-- -\"".to_string(),
    ];
    let m3 = ["prefs=\"x".to_string(), format!("{BS}073{BS}165name -a\"")];
    let mut outcomes = Vec::new();
    for lanes in [Lanes::Shipped, Lanes::CrsOnly, Lanes::Lane1Only] {
        let gateway = gateway_for(&engine, origin.port, lanes)?;
        for (row, lines) in [("m1", &m1), ("m3", &m3)] {
            let target = format!("/split/{lanes:?}/{row}");
            let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
            let reply = send(gateway.port, &get(&target, &cookie_lines(&refs)))?;
            outcomes.push((lanes, row, reply.status, target));
        }
    }
    let mut wrong = Vec::new();
    for (lanes, row, status, target) in &outcomes {
        let expected = match (lanes, *row) {
            (Lanes::Lane1Only, "m3") => 200,
            _ => 403,
        };
        if *status != expected {
            wrong.push(format!("{lanes:?} {row}: {status}, expected {expected}"));
        }
        let reached = origin.received(target);
        if expected == 403 && !reached.is_empty() {
            wrong.push(format!("{lanes:?} {row}: a blocked request reached the origin"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    let passed = only(&origin, "/split/Lane1Only/m3")?;
    assert_eq!(
        passed.header_lines("cookie"),
        [format!("prefs=\"x; {BS}073{BS}165name -a\"").into_bytes()]
    );
    Ok(())
}
