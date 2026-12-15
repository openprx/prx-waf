//! The first CRS false-positive and missed-detection batch (B04), through the
//! whole engine as the gateway drives it: the header phase, then the body as
//! one window on the same state.
//!
//! Each fix has its benign samples, which must pass, and its attack samples,
//! which the named CRS rule must still refuse:
//!
//! - an XML element or attribute *name* is not a value: a body the XML
//!   processor parsed reaches the rules that also read `XML:/*` through the
//!   XML surfaces only, not as one blob (CRS FTW 944100-11.., 944110-11..,
//!   944120-6.., 944210-6..);
//! - a plain path (letters, digits, `-./_`) is no target of the XSS keyword
//!   rules tagged `xss-perf-disable`, as upstream rule 941010 decides
//!   (CRS FTW 941180-7);
//! - `REQUEST_URI_RAW` is the whole request target, query included
//!   (CRS FTW 921240-1/2, 930100-3).
//!
//! The CRS-only host turns the Lane 1 detectors off, as the FTW harness does,
//! so a refusal is the CRS rule's own; the benign samples also pass the
//! shipped defaults, except a path naming `document.cookie`, which Lane 1's
//! own XSS-007 refuses.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use waf_common::config::load_config;
use waf_common::{DefenseConfig, HostConfig, RequestCtx, WafAction, WafDecision};
use waf_engine::checks::content_security::Lane2Clock;
use waf_engine::engine::BodyWindow;
use waf_engine::{RuntimeContentSecurityConfig, WafEngine, WafEngineConfig};
use waf_storage::Database;

type AnyError = Box<dyn std::error::Error>;
type TestResult = Result<(), AnyError>;

const BROWSER_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
                          (KHTML, like Gecko) Chrome/120.0 Safari/537.36";

const XML: Option<&str> = Some("application/xml");

fn shipped_engine() -> Result<WafEngine, AnyError> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../configs/default.toml");
    let cfg = load_config(path.to_str().ok_or("utf-8 path")?)?;
    let mut content_security = RuntimeContentSecurityConfig::compile(&cfg.content_security)?;
    let frozen = Instant::now();
    content_security.lane2_clock = Lane2Clock::from_fn(move || frozen);
    content_security.lane1_clock = Lane2Clock::from_fn(move || frozen);
    let engine = WafEngine::new(
        Arc::new(Database::connect_lazy_for_tests()?),
        WafEngineConfig {
            content_security,
            owasp: cfg.owasp,
            ..WafEngineConfig::default()
        },
    );
    assert!(engine.owasp_check().rule_count() > 100, "the shipped CRS is loaded");
    Ok(engine)
}

/// The shipped defaults (`crs_only == false`), or the CRS with every Lane 1
/// detector off.
fn host(crs_only: bool) -> Arc<HostConfig> {
    let mut defense_config = DefenseConfig::default();
    if crs_only {
        defense_config.sqli = false;
        defense_config.xss = false;
        defense_config.rce = false;
        defense_config.dir_traversal = false;
        defense_config.sensitive = false;
        defense_config.scan = false;
        defense_config.bot = false;
    }
    Arc::new(HostConfig {
        code: "crs-batch1".into(),
        host: "batch1.example.com".into(),
        guard_status: true,
        defense_config,
        ..HostConfig::default()
    })
}

struct Request<'a> {
    method: &'a str,
    path: &'a str,
    query: &'a str,
    content_type: Option<&'a str>,
    body: &'a [u8],
}

const fn get<'a>(path: &'a str, query: &'a str) -> Request<'a> {
    Request {
        method: "GET",
        path,
        query,
        content_type: None,
        body: b"",
    }
}

const fn post<'a>(content_type: Option<&'a str>, body: &'a [u8]) -> Request<'a> {
    Request {
        method: "POST",
        path: "/api/import",
        query: "",
        content_type,
        body,
    }
}

fn describe(decision: &WafDecision) -> String {
    format!(
        "{:?} {:?}",
        decision.action,
        decision.result.as_ref().map(|r| (&r.rule_id, &r.detail))
    )
}

async fn drive(engine: &WafEngine, crs_only: bool, request: &Request<'_>) -> WafDecision {
    let host = host(crs_only);
    let mut headers = HashMap::from([
        ("host".to_owned(), host.host.clone()),
        ("user-agent".to_owned(), BROWSER_UA.to_owned()),
        ("accept".to_owned(), "*/*".to_owned()),
    ]);
    if let Some(content_type) = request.content_type {
        headers.insert("content-type".to_owned(), content_type.to_owned());
    }
    if !request.body.is_empty() {
        headers.insert("content-length".to_owned(), request.body.len().to_string());
    }
    let ctx = RequestCtx {
        req_id: "crs-batch1".into(),
        client_ip: IpAddr::from([198, 51, 100, 61]),
        client_port: 0,
        method: request.method.into(),
        host: host.host.clone(),
        port: 80,
        path: request.path.into(),
        query: request.query.into(),
        headers,
        body_preview: Bytes::new(),
        content_length: u64::try_from(request.body.len()).unwrap_or(u64::MAX),
        is_tls: false,
        host_config: Arc::clone(&host),
        geo: None,
    };
    let mut state = engine.new_content_inspection_state();
    let mut head = ctx.clone();
    let decision = engine.inspect_with_state(&mut head, &mut state).await;
    if !matches!(decision.action, WafAction::Allow) || request.body.is_empty() {
        return decision;
    }
    let mut ctx = RequestCtx {
        body_preview: Bytes::copy_from_slice(request.body),
        ..ctx
    };
    engine
        .inspect_body_window(&mut ctx, &mut state, BodyWindow { offset: 0 })
        .await
}

/// Refused by the CRS with `rule` among the contributors.
fn refused_by(decision: &WafDecision, rule: &str) -> bool {
    matches!(decision.action, WafAction::Block { status: 403, .. })
        && decision
            .result
            .as_ref()
            .is_some_and(|r| r.rule_id.as_deref() == Some(rule) || r.detail.contains(rule))
}

async fn assert_allowed(engine: &WafEngine, request: &Request<'_>) {
    assert_allowed_on(engine, request, &[true, false]).await;
}

/// Allowed by the CRS; Lane 1 has its own say (see the caller).
async fn assert_crs_allows(engine: &WafEngine, request: &Request<'_>) {
    assert_allowed_on(engine, request, &[true]).await;
}

async fn assert_allowed_on(engine: &WafEngine, request: &Request<'_>, postures: &[bool]) {
    for &crs_only in postures {
        let decision = drive(engine, crs_only, request).await;
        assert!(
            matches!(decision.action, WafAction::Allow),
            "{} {}?{} {:?} (crs_only {crs_only}): {}",
            request.method,
            request.path,
            request.query,
            String::from_utf8_lossy(request.body),
            describe(&decision)
        );
    }
}

async fn assert_refused(engine: &WafEngine, request: &Request<'_>, rule: &str) {
    let decision = drive(engine, true, request).await;
    assert!(
        refused_by(&decision, rule),
        "{rule} {} {}?{} {:?}: {}",
        request.method,
        request.path,
        request.query,
        String::from_utf8_lossy(request.body),
        describe(&decision)
    );
}

#[tokio::test]
async fn xml_element_and_attribute_names_are_not_values() -> TestResult {
    let engine = shipped_engine()?;
    for body in [
        b"<java.lang.Runtime>foo</java.lang.Runtime>".as_slice(),
        b"<xml java.lang.Runtime=\"foo\"/>",
        b"<order><java.lang.ProcessBuilder>3</java.lang.ProcessBuilder></order>",
        b"<cfg><org.apache.commons.collections.functors.InvokerTransformer/></cfg>",
    ] {
        assert_allowed(&engine, &post(XML, body)).await;
    }
    assert_refused(&engine, &post(XML, b"<xml>java.lang.Runtime</xml>"), "CRS-944100").await;
    assert_refused(&engine, &post(XML, b"<xml attr=\"java.lang.Runtime\"/>"), "CRS-944100").await;
    assert_refused(
        &engine,
        &post(
            XML,
            b"<a>org.apache.commons.collections.functors.invokertransformer runtime</a>",
        ),
        "CRS-944120",
    )
    .await;
    // Not routed to the XML processor: the body is still one value.
    assert_refused(
        &engine,
        &post(Some("text/plain"), b"<java.lang.Runtime>foo</java.lang.Runtime>"),
        "CRS-944100",
    )
    .await;
    Ok(())
}

#[tokio::test]
async fn a_plain_path_is_no_xss_keyword_target() -> TestResult {
    let engine = shipped_engine()?;
    for path in [
        "/get/javascript-manual/document.cookie",
        "/docs/window.location",
        "/a/.innerHTML",
    ] {
        assert_crs_allows(&engine, &get(path, "")).await;
    }
    // Lane 1's native XSS-007 still reads `document.cookie` in a path; that
    // detector is not the CRS and keeps its own policy.
    assert_allowed(&engine, &get("/docs/window.location", "")).await;
    assert_refused(&engine, &get("/x/document.cookie;", ""), "CRS-941180").await;
    assert_refused(&engine, &get("/x", "q=document.cookie"), "CRS-941180").await;
    Ok(())
}

#[tokio::test]
async fn the_raw_request_uri_includes_the_query() -> TestResult {
    let engine = shipped_engine()?;
    for query in ["os=unix&pipe=a|b", "q=unix+socket"] {
        assert_allowed(&engine, &get("/search", query)).await;
    }
    assert_refused(&engine, &get("/", "unix:AAAAAAAAA|http://example.com/"), "CRS-921240").await;
    assert_refused(&engine, &get("/", "unix%3AAAAAAAAAA|http://example.com/"), "CRS-921240").await;
    Ok(())
}
