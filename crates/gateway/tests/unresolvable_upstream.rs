//! A04 round 2: an upstream or pool backend whose host does not resolve is a
//! failed upstream, never a panic.
//!
//! Pingora's `HttpPeer::new` resolves a `host:port` string itself and panics
//! when the name does not resolve; the proxy used to hand it exactly that, so
//! one mistyped backend name (now writable through the admin API without a
//! restart) dropped every request that picked it. The proxy now builds every
//! peer from an address it resolved itself.
//!
//! - a site whose single upstream does not resolve answers `502`;
//! - a pool with one unresolvable member sends every request to the member
//!   that resolves;
//! - a pool where no member resolves falls back to the site's single upstream.
//!
//! Names under `.invalid` (RFC 2606) never resolve.

mod common;

use std::sync::Arc;

use common::{HOST, Origin, TestResult, get, plain_engine, send, start_gateway};
use gateway::proxy::WafProxy;
use gateway::router::HostRouter;
use gateway::{LoadBalancer, LoadBalancerRegistry};
use waf_common::{BackendConfig, HostConfig, LoadBalanceStrategy};

const REQUESTS: usize = 20;

fn site(remote_host: &str, remote_port: u16) -> Arc<HostConfig> {
    Arc::new(HostConfig {
        code: "unresolvable".into(),
        host: HOST.into(),
        port: 80,
        remote_host: remote_host.into(),
        remote_port,
        ..HostConfig::default()
    })
}

fn backend(host: &str, port: u16) -> BackendConfig {
    BackendConfig {
        host: host.to_owned(),
        port,
        weight: 1,
    }
}

/// A gateway serving `site`, with `pool` as its load-balanced pool when given.
fn gateway_for(site: &Arc<HostConfig>, pool: Option<Vec<BackendConfig>>) -> common::Fallible<common::Gateway> {
    let engine = plain_engine()?;
    let router = Arc::new(HostRouter::new());
    router.register(site);
    let registry = Arc::new(LoadBalancerRegistry::new());
    if let Some(pool) = pool {
        registry.register(
            &site.code,
            LoadBalancer::from_backend_configs(LoadBalanceStrategy::RoundRobin, &pool),
        );
    }
    start_gateway(|| {
        let mut proxy = WafProxy::new(Arc::clone(&router), Arc::clone(&engine));
        proxy.lb_registry = Arc::clone(&registry);
        proxy
    })
}

#[test]
fn an_unresolvable_single_upstream_answers_502() -> TestResult {
    let gateway = gateway_for(&site("upstream.invalid", 8080), None)?;
    for i in 0..3 {
        let reply = send(gateway.port, &get(&format!("/single/{i}"), b""))?;
        assert_eq!(reply.status, 502, "request {i}");
    }
    Ok(())
}

#[test]
fn an_unresolvable_pool_member_is_skipped() -> TestResult {
    let origin = Origin::start()?;
    let gateway = gateway_for(
        &site("127.0.0.1", 9),
        Some(vec![
            backend("pool-member.invalid", 8080),
            backend("127.0.0.1", origin.port),
        ]),
    )?;
    for i in 0..REQUESTS {
        let reply = send(gateway.port, &get(&format!("/pool/{i}"), b""))?;
        assert_eq!(reply.status, 200, "request {i}");
    }
    assert_eq!(
        origin.received("/pool/").len(),
        REQUESTS,
        "the member that resolves carries every request"
    );
    Ok(())
}

#[test]
fn a_pool_with_no_resolvable_member_falls_back_to_the_single_upstream() -> TestResult {
    let origin = Origin::start()?;
    let gateway = gateway_for(
        &site("127.0.0.1", origin.port),
        Some(vec![backend("a.invalid", 8080), backend("b.invalid", 8080)]),
    )?;
    for i in 0..4 {
        let reply = send(gateway.port, &get(&format!("/fallback/{i}"), b""))?;
        assert_eq!(reply.status, 200, "request {i}");
    }
    assert_eq!(origin.received("/fallback/").len(), 4);
    Ok(())
}
