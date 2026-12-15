//! C02: an API contract is enforced alike over HTTP/1.1, h2 and HTTP/3.
//!
//! One engine carries an enforced OpenAPI policy for the Pingora site and the
//! HTTP/3 site. Over every protocol, a JSON body with a field the schema
//! does not allow is answered 403 and its body never reaches the origin
//! whole, a valid body goes through, a required body that is missing is
//! refused, and an undocumented endpoint is refused in the header phase.

mod common;

use std::sync::Arc;

use common::{Fallible, HOST, Origin, TestResult, plain_engine, request, runtime, send, start_gateway_with};
use gateway::proxy::WafProxy;
use gateway::router::HostRouter;
use waf_common::api_security::{ApiPolicy, RouteMode, SchemaMode};
use waf_engine::WafEngine;
use waf_engine::api_schema::{SitePolicySource, SpecSource};

const SPEC: &str = r#"
openapi: 3.0.3
info: { title: users, version: "1" }
paths:
  /v1/users:
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [name]
              additionalProperties: false
              properties:
                name: { type: string, maxLength: 32 }
  /v1/health:
    get: {}
"#;

const UNKNOWN_FIELD: &[u8] = br#"{"name":"ann","admin":true}"#;
const VALID: &[u8] = br#"{"name":"ann"}"#;

fn enforce(engine: &WafEngine, host_code: &str) -> Fallible<()> {
    engine.install_api_policy(&SitePolicySource {
        host_code: host_code.to_owned(),
        version: 1,
        policy: ApiPolicy {
            unknown_endpoint: SchemaMode::Enforce,
            routes: vec![RouteMode {
                method: "POST".into(),
                path: "/v1/users".into(),
                mode: SchemaMode::Enforce,
            }],
            ..ApiPolicy::default()
        },
        spec: Some(SpecSource {
            id: 1,
            raw: SPEC.into(),
            format: "yaml".into(),
            base_path: None,
        }),
    })?;
    Ok(())
}

fn h1(port: u16, method: &str, target: &str, body: &[u8]) -> Fallible<u16> {
    let extra: &[u8] = if body.is_empty() {
        b""
    } else {
        b"Content-Type: application/json\r\n"
    };
    Ok(send(port, &request(method, target, extra, body))?.status)
}

async fn h2c(port: u16, method: &str, target: &str, body: &[u8]) -> Fallible<u16> {
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
    let (client, connection) = h2::client::handshake(tcp).await?;
    tokio::spawn(async move {
        let _closed = connection.await;
    });
    let mut client = client.ready().await?;
    let mut builder = http::Request::builder()
        .method(method)
        .uri(format!("http://{HOST}{target}"))
        .header("user-agent", common::BROWSER_UA);
    if !body.is_empty() {
        builder = builder
            .header("content-type", "application/json")
            .header("content-length", body.len());
    }
    let (response, mut stream) = client.send_request(builder.body(())?, body.is_empty())?;
    if !body.is_empty() {
        stream.send_data(bytes::Bytes::copy_from_slice(body), true)?;
    }
    Ok(response.await?.status().as_u16())
}

async fn h3(client: &mut common::h3::H3Send, method: &str, target: &str, body: &[u8]) -> Fallible<u16> {
    let extra: &[(&str, &str)] = if body.is_empty() {
        &[]
    } else {
        &[("content-type", "application/json")]
    };
    Ok(common::h3::request(client, method, target, extra, body).await?.0)
}

#[test]
fn an_enforced_contract_answers_alike_on_every_protocol() -> TestResult {
    let origin = Origin::start()?;
    let engine = plain_engine()?;
    enforce(&engine, &common::site(origin.port).code)?;
    enforce(&engine, &common::h3::site(origin.port).code)?;

    let router = Arc::new(HostRouter::new());
    router.register(&common::site(origin.port));
    let gateway = start_gateway_with(|| WafProxy::new(Arc::clone(&router), Arc::clone(&engine)), true)?;
    let port = gateway.port;
    let rt = runtime()?;
    let mut client = rt.block_on(common::h3::start(
        Arc::clone(&engine),
        origin.port,
        gateway::RequestHygiene::default(),
    ))?;

    let cases: [(&str, &str, &[u8], u16, &str); 4] = [
        (
            "POST",
            "/v1/users",
            UNKNOWN_FIELD,
            403,
            "a field the schema does not allow",
        ),
        ("POST", "/v1/users", VALID, 200, "a valid body"),
        ("POST", "/v1/users", b"", 403, "a required body that is missing"),
        ("GET", "/v1/admin", b"", 403, "an undocumented endpoint"),
    ];
    for (method, target, body, expected, what) in cases {
        let over_h1 = h1(port, method, target, body)?;
        let over_h2 = rt.block_on(h2c(port, method, target, body))?;
        let over_h3 = rt.block_on(h3(&mut client, method, target, body))?;
        assert_eq!(
            (over_h1, over_h2, over_h3),
            (expected, expected, expected),
            "{what}: HTTP/1.1, h2, HTTP/3"
        );
    }

    let leaked = origin
        .received("/v1/users")
        .iter()
        .filter(|r| r.body.as_slice() == UNKNOWN_FIELD)
        .count();
    assert_eq!(leaked, 0, "a refused body never reaches the origin whole");
    let passed = origin
        .received("/v1/users")
        .iter()
        .filter(|r| r.body.as_slice() == VALID)
        .count();
    assert_eq!(passed, 3, "the valid body went through on each protocol");
    assert!(
        origin.received("/v1/admin").is_empty(),
        "nothing undocumented went through"
    );
    Ok(())
}
