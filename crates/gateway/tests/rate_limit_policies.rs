//! Rate-limit policies per route template and verified identity (B06),
//! through the real Pingora proxy to a recording origin.
//!
//! - one route is limited while another is not;
//! - an identity-keyed policy gives two API keys separate buckets;
//! - a request whose identity does not verify is counted per client address.
//!
//! Every client here is 127.0.0.1, so "per address" means one shared bucket.

mod common;

use std::sync::Arc;

use common::{HOST, Origin, TestResult, get, plain_engine, send, start_gateway};
use gateway::proxy::WafProxy;
use waf_common::HostConfig;
use waf_common::rate_limit::{
    ApiKeyEntry, RateLimitAction, RateLimitConfig, RateLimitIdentity, RateLimitKeyBy, RateLimitPolicy, api_key_digest,
};

fn policy(name: &str, path: &str, requests: u32, key: RateLimitKeyBy) -> RateLimitPolicy {
    RateLimitPolicy {
        name: name.to_owned(),
        enabled: true,
        methods: Vec::new(),
        path: path.to_owned(),
        key,
        requests,
        // Long enough that nothing refills during the test.
        window_secs: 3600,
        burst: None,
        cost: 1,
        priority: None,
        missing_identity_fallback: waf_common::rate_limit::MissingIdentityFallback::Ip,
        key_ttl_secs: None,
        scope: waf_common::rate_limit::QuotaScope::Node,
        consistency: waf_common::rate_limit::QuotaConsistency::Strict,
        degraded_policy: waf_common::rate_limit::QuotaDegradedPolicy::PartitionShare,
        action: RateLimitAction::Block,
        max_keys: None,
    }
}

fn site(origin_port: u16) -> Arc<HostConfig> {
    Arc::new(HostConfig {
        code: "rl".into(),
        host: HOST.into(),
        port: 80,
        remote_host: "127.0.0.1".into(),
        remote_port: origin_port,
        rate_limit: RateLimitConfig {
            policies: vec![
                policy("login", "/login", 2, RateLimitKeyBy::Ip),
                policy("api", "/api/{version}/*", 2, RateLimitKeyBy::Identity),
            ],
            identity: RateLimitIdentity {
                api_key_header: Some("x-api-key".to_owned()),
                api_keys: vec![
                    ApiKeyEntry {
                        id: "alpha".to_owned(),
                        sha256: api_key_digest("key-alpha"),
                        key: None,
                    },
                    ApiKeyEntry {
                        id: "beta".to_owned(),
                        sha256: api_key_digest("key-beta"),
                        key: None,
                    },
                ],
                ..RateLimitIdentity::default()
            },
        },
        ..HostConfig::default()
    })
}

fn status(port: u16, target: &str, extra: &[u8]) -> Result<u16, Box<dyn std::error::Error>> {
    Ok(send(port, &get(target, extra))?.status)
}

#[test]
fn route_and_identity_policies_through_the_proxy() -> TestResult {
    let origin = Origin::start()?;
    let engine = plain_engine()?;
    let router = Arc::new(gateway::router::HostRouter::new());
    router.register(&site(origin.port));
    let gateway = start_gateway(|| WafProxy::new(Arc::clone(&router), Arc::clone(&engine)))?;
    let port = gateway.port;

    // One route is limited, another is not.
    assert_eq!(status(port, "/login", b"")?, 200);
    assert_eq!(status(port, "/login", b"")?, 200);
    assert_eq!(
        status(port, "/login", b"")?,
        429,
        "the third login in the window is refused"
    );
    assert_eq!(
        status(port, "/LOGIN/", b"")?,
        429,
        "another spelling of the route is the same route"
    );
    for _ in 0..5 {
        assert_eq!(status(port, "/home", b"")?, 200, "an unlimited route is not affected");
    }
    assert_eq!(
        origin.received("/login").len(),
        2,
        "refused requests never reach the origin"
    );

    // Identity-keyed: two keys, two buckets, from one address.
    let alpha = b"X-Api-Key: key-alpha\r\n";
    let beta = b"X-Api-Key: key-beta\r\n";
    assert_eq!(status(port, "/api/v1/orders", alpha)?, 200);
    assert_eq!(status(port, "/api/v1/orders", alpha)?, 200);
    assert_eq!(status(port, "/api/v1/orders", alpha)?, 429, "alpha spent its bucket");
    assert_eq!(status(port, "/api/v2/users", beta)?, 200, "beta has its own bucket");
    assert_eq!(status(port, "/api/v2/users", beta)?, 200);
    assert_eq!(status(port, "/api/v2/users", beta)?, 429);

    // Unverified: a made-up key and no key fall back to the address bucket.
    assert_eq!(status(port, "/api/v1/orders", b"X-Api-Key: made-up-1\r\n")?, 200);
    assert_eq!(status(port, "/api/v1/orders", b"")?, 200);
    assert_eq!(
        status(port, "/api/v1/orders", b"X-Api-Key: made-up-2\r\n")?,
        429,
        "a fresh made-up key does not earn a fresh bucket"
    );
    Ok(())
}
