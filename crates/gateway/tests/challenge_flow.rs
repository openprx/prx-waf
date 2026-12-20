//! The interactive challenge (B07) through the real proxy, HTTP/1.1 and
//! HTTP/3, to a recording origin.
//!
//! - a browser navigation matching a `challenge` rule gets the page, nothing
//!   reaches the origin;
//! - solving it (the work done here as the page's script does it) earns the
//!   clearance cookie and a `303` back to the original target, and the next
//!   request with the cookie passes;
//! - an API request gets the site's non-interactive policy;
//! - the cookie replayed from another network is refused;
//! - the verification endpoint refuses a bogus solution and an open
//!   redirect.

mod common;

use std::sync::Arc;

use common::{HOST, Origin, TestResult, get, plain_engine, request, send, start_gateway};
use gateway::proxy::WafProxy;
use waf_common::HostConfig;
use waf_common::challenge::{CHALLENGE_PATH, ChallengeConfig, NonInteractivePolicy};
use waf_engine::WafEngine;
use waf_engine::challenge::{ChallengeKeyring, work_bits};
use waf_engine::rules::engine::{
    Condition, ConditionField, ConditionOp, ConditionValue, CustomRule, Operator, RuleAction,
};

fn challenge_rule() -> CustomRule {
    CustomRule {
        id: "challenge-all".into(),
        host_code: "*".into(),
        name: "challenge every page".into(),
        priority: 1,
        enabled: true,
        condition_op: ConditionOp::And,
        conditions: vec![Condition {
            field: ConditionField::Path,
            operator: Operator::StartsWith,
            value: ConditionValue::Str("/".into()),
        }],
        action: RuleAction::Challenge,
        action_status: 403,
        action_msg: None,
        script: None,
        regex_cache: Vec::new(),
    }
}

fn challenge_engine() -> Result<Arc<WafEngine>, Box<dyn std::error::Error>> {
    let engine = plain_engine()?;
    engine.set_challenge_keyring(ChallengeKeyring::new(&[42u8; 32], None, 0)?);
    engine.custom_rules.add_rule(challenge_rule());
    Ok(engine)
}

fn site(origin_port: u16, non_interactive: NonInteractivePolicy) -> Arc<HostConfig> {
    Arc::new(HostConfig {
        code: "ch".into(),
        host: HOST.into(),
        port: 80,
        remote_host: "127.0.0.1".into(),
        remote_port: origin_port,
        challenge: ChallengeConfig {
            difficulty: 8,
            non_interactive,
            api_path_prefixes: vec!["/api/".into()],
            ..ChallengeConfig::default()
        },
        ..HostConfig::default()
    })
}

/// The value of `data-<name>` on the page.
fn page_attr(body: &str, name: &str) -> Option<String> {
    let start = body.find(&format!("data-{name}=\""))? + name.len() + 7;
    let end = body.get(start..)?.find('"')? + start;
    Some(body.get(start..end)?.replace("&amp;", "&").replace("&quot;", "\""))
}

/// What the page's script does: the first counter with enough zero bits.
fn solve(token: &str, difficulty: u32) -> String {
    (0u64..u64::from(u32::MAX))
        .map(|n| n.to_string())
        .find(|n| work_bits(token, n) >= difficulty)
        .unwrap_or_default()
}

fn encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

const HTML: &[u8] = b"Accept: text/html,application/xhtml+xml\r\n";

fn from(ip: &str, extra: &[u8]) -> Vec<u8> {
    let mut line = format!("X-Forwarded-For: {ip}\r\n").into_bytes();
    line.extend_from_slice(extra);
    line
}

#[test]
fn a_browser_solves_the_challenge_and_passes() -> TestResult {
    let origin = Origin::start()?;
    let engine = challenge_engine()?;
    let router = Arc::new(gateway::router::HostRouter::new());
    router.register(&site(origin.port, NonInteractivePolicy::Block));
    // Every client is 127.0.0.1; the trusted X-Forwarded-For says who it is.
    let loopback: ipnet::IpNet = "127.0.0.1/32".parse()?;
    let gateway = start_gateway(|| {
        let mut proxy = WafProxy::new(Arc::clone(&router), Arc::clone(&engine));
        proxy.trust_proxy_headers = true;
        proxy.trusted_proxies = vec![loopback];
        proxy
    })?;
    let port = gateway.port;
    let browser = "203.0.113.7";

    // 1. The page, not the origin.
    let page = send(port, &get("/shop?item=1", &from(browser, HTML)))?;
    assert_eq!(page.status, 403);
    assert!(
        page.header("content-type").is_some_and(|c| c.starts_with("text/html")),
        "{:?}",
        page.header("content-type")
    );
    assert_eq!(page.header("cache-control").as_deref(), Some("no-store"));
    assert!(page.header("set-cookie").is_none());
    let body = String::from_utf8(page.body)?;
    let token = page_attr(&body, "token").ok_or("no token on the page")?;
    assert_eq!(page_attr(&body, "difficulty").as_deref(), Some("8"));
    assert_eq!(page_attr(&body, "return").as_deref(), Some("/shop?item=1"));
    assert_eq!(page_attr(&body, "action").as_deref(), Some(CHALLENGE_PATH));
    assert!(origin.received("/shop").is_empty(), "the origin saw nothing");

    // 2. The solution earns the cookie and a 303 back.
    let n = solve(&token, 8);
    let verify = format!(
        "{CHALLENGE_PATH}?t={}&n={n}&r={}",
        encode(&token),
        encode("/shop?item=1")
    );
    let solved = send(port, &request("POST", &verify, &from(browser, HTML), b""))?;
    assert_eq!(solved.status, 303);
    assert_eq!(solved.header("location").as_deref(), Some("/shop?item=1"));
    let set_cookie = solved.header("set-cookie").ok_or("no clearance cookie")?;
    assert!(
        set_cookie.contains("HttpOnly") && set_cookie.contains("SameSite=Lax"),
        "{set_cookie}"
    );
    assert!(
        !set_cookie.contains("Secure"),
        "plain HTTP gets no Secure attribute: {set_cookie}"
    );
    let cookie = set_cookie.split(';').next().ok_or("empty Set-Cookie")?.to_owned();
    assert!(
        origin.received(CHALLENGE_PATH).is_empty(),
        "the verification never reaches the origin"
    );

    // 3. With the cookie the request passes.
    let with_cookie = from(
        browser,
        format!("Accept: text/html\r\nCookie: a=1; {cookie}\r\n").as_bytes(),
    );
    let pass = send(port, &get("/shop?item=1", &with_cookie))?;
    assert_eq!(pass.status, 200);
    assert_eq!(origin.received("/shop").len(), 1);
    // The neighbour on the same /24 shares the clearance (prefix binding).
    let neighbour = from(
        "203.0.113.99",
        format!("Accept: text/html\r\nCookie: {cookie}\r\n").as_bytes(),
    );
    assert_eq!(send(port, &get("/shop", &neighbour))?.status, 200);

    // 4. Replayed from another network: the page again, never the origin.
    let replayed_elsewhere = from(
        "198.51.100.20",
        format!("Accept: text/html\r\nCookie: {cookie}\r\n").as_bytes(),
    );
    let refused = send(port, &get("/shop?item=2", &replayed_elsewhere))?;
    assert_eq!(refused.status, 403);
    assert!(String::from_utf8(refused.body)?.contains("data-token"));
    // Replayed by another browser on the same address.
    let other_ua = from(
        browser,
        format!("User-Agent: curl/8.0\r\nAccept: text/html\r\nCookie: {cookie}\r\n").as_bytes(),
    );
    assert_eq!(send(port, &get("/shop?item=3", &other_ua))?.status, 403);
    assert!(origin.received("/shop?item=2").is_empty() && origin.received("/shop?item=3").is_empty());

    // 5. API clients get the non-interactive policy (block, the rule's 403),
    //    not the page.
    for raw in [
        get("/shop", &from(browser, b"Accept: application/json\r\n")),
        get("/api/v1/orders", &from(browser, HTML)),
        request("POST", "/shop", &from(browser, HTML), b"a=1"),
    ] {
        let reply = send(port, &raw)?;
        assert_eq!(reply.status, 403);
        assert!(
            !String::from_utf8(reply.body)?.contains("data-token"),
            "no page for an API client"
        );
    }
    // An API client with a valid clearance passes like a browser.
    let api_with_cookie = from(
        browser,
        format!("Accept: application/json\r\nCookie: {cookie}\r\n").as_bytes(),
    );
    assert_eq!(send(port, &get("/api/v1/orders", &api_with_cookie))?.status, 200);

    // 6. The verification refuses a bogus solution, rejects replaying a used
    //    token, and accepts a fresh POST-body solution while clamping an open
    //    redirect to `/`.
    let bogus = format!("{CHALLENGE_PATH}?t={}&n=x&r=%2F", encode(&token));
    assert_eq!(
        send(port, &request("POST", &bogus, &from(browser, HTML), b""))?.status,
        403
    );
    let replay = format!("{CHALLENGE_PATH}?t={}&n={n}&r=%2F", encode(&token));
    assert_eq!(
        send(port, &request("POST", &replay, &from(browser, HTML), b""))?.status,
        403,
        "replaying a solved token nonce must be refused"
    );
    let fresh_page = send(port, &get("/shop?fresh=1", &from(browser, HTML)))?;
    let fresh_token = page_attr(&String::from_utf8(fresh_page.body)?, "token").ok_or("no fresh token on page")?;
    let fresh_n = solve(&fresh_token, 8);
    let form_body = format!("t={}&n={fresh_n}&r={}", encode(&fresh_token), encode("//evil.example/"));
    let form_headers = from(
        browser,
        b"Accept: text/html\r\nContent-Type: application/x-www-form-urlencoded\r\n",
    );
    let redirected = send(
        port,
        &request("POST", CHALLENGE_PATH, &form_headers, form_body.as_bytes()),
    )?;
    assert_eq!(redirected.status, 303);
    assert_eq!(
        redirected.header("location").as_deref(),
        Some("/"),
        "never off the site"
    );
    assert_eq!(send(port, &get(CHALLENGE_PATH, &from(browser, HTML)))?.status, 405);
    Ok(())
}

#[test]
fn the_non_interactive_policy_can_be_429_or_log() -> TestResult {
    let origin = Origin::start()?;
    let engine = challenge_engine()?;
    let limited = Arc::new(gateway::router::HostRouter::new());
    limited.register(&site(origin.port, NonInteractivePolicy::TooManyRequests));
    let gateway = start_gateway(|| WafProxy::new(Arc::clone(&limited), Arc::clone(&engine)))?;
    let api = get("/api/v1", b"Accept: application/json\r\n");
    assert_eq!(send(gateway.port, &api)?.status, 429);
    drop(gateway);

    let logged = Arc::new(gateway::router::HostRouter::new());
    logged.register(&site(origin.port, NonInteractivePolicy::Log));
    let gateway = start_gateway(|| WafProxy::new(Arc::clone(&logged), Arc::clone(&engine)))?;
    assert_eq!(send(gateway.port, &api)?.status, 200, "logged and let through");
    assert_eq!(origin.received("/api/v1").len(), 1);
    // A browser still gets the page.
    assert_eq!(send(gateway.port, &get("/", HTML))?.status, 403);
    Ok(())
}

#[test]
fn http3_serves_the_same_challenge_with_a_secure_cookie() -> TestResult {
    let origin = Origin::start()?;
    let engine = challenge_engine()?;
    let rt = common::runtime()?;
    rt.block_on(async {
        let mut client = common::h3::start(engine, origin.port, gateway::RequestHygiene::default()).await?;
        let html = [("accept", "text/html")];
        let (status, _, body) = common::h3::request(&mut client, "GET", "/h3?x=1", &html, b"").await?;
        assert_eq!(status, 403);
        let body = String::from_utf8(body)?;
        let token = page_attr(&body, "token").ok_or("no token on the page")?;
        let difficulty: u32 = page_attr(&body, "difficulty").ok_or("no difficulty")?.parse()?;
        let n = solve(&token, difficulty);
        let verify = format!("{CHALLENGE_PATH}?t={}&n={n}&r={}", encode(&token), encode("/h3?x=1"));
        let (status, headers, _) = common::h3::request(&mut client, "POST", &verify, &html, b"").await?;
        assert_eq!(status, 303);
        let set_cookie = headers
            .get("set-cookie")
            .and_then(|v| v.to_str().ok())
            .ok_or("no clearance cookie")?
            .to_owned();
        assert!(set_cookie.ends_with("; Secure"), "HTTP/3 is always TLS: {set_cookie}");
        let cookie = set_cookie.split(';').next().ok_or("empty Set-Cookie")?.to_owned();
        let (status, _, _) = common::h3::request(
            &mut client,
            "GET",
            "/h3?x=1",
            &[("accept", "text/html"), ("cookie", cookie.as_str())],
            b"",
        )
        .await?;
        assert_eq!(status, 200);
        assert_eq!(origin.received("/h3").len(), 1);
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    Ok(())
}
