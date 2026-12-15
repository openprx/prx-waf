//! A04: backend pools stored through the admin API drive the live proxy the
//! way pools from the config file do.
//!
//! Three loopback origins answer every request with their own name (`A`, `B`,
//! `C`). A site is created through the real `create_host` handler with origin
//! `A` as its upstream, and its pool is then edited through the real backend
//! handlers while 20 requests at a time go through the real Pingora proxy
//! service over TCP. Each step counts which origin answered:
//!
//! - adding `B` and `C` moves all traffic off `A` and splits it 10/10;
//! - weighted round robin with `B` at weight 3 splits it 15/5;
//! - disabling, re-enabling and deleting a backend change the split at once;
//! - an origin that stops listening is taken out by the health check;
//! - a restart (the site table rebuilt from the database) keeps the split;
//! - a database site on a route the config file holds is stored but answered
//!   as not applied, and the config-file site keeps the route;
//! - deleting the site takes it off the proxy and stops its pool.
//!
//! Before A04 every request of every step went to `A`.
//!
//! Hosts that do not resolve (names under `.invalid`, RFC 2606) are covered
//! by two more tests: the admin API refuses them before storing anything, and
//! a stored backend that does not resolve (written before the check, or a
//! name that stopped resolving) is skipped, live and after a restart, while a
//! config-file site whose upstream does not resolve answers 502 and leaves the
//! other sites served.
//!
//! Needs a live Postgres, like the other DB-gated suites:
//!
//! ```text
//! DATABASE_URL=postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf \
//!   cargo test -p waf-api --test db_backend_pools -- --ignored --nocapture
//! ```
//!
//! Each step prints its split on stderr (`--nocapture`), so a run is its own
//! evidence.

#![allow(clippy::indexing_slicing, clippy::print_stderr)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicU32, AtomicU64};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::{post, put};
use gateway::proxy::WafProxy;
use gateway::{HostRouter, ResponseCache, TunnelRegistry};
use pingora_core::server::configuration::ServerConf;
use pingora_core::services::Service as _;
use serde_json::{Value, json};
use tower::ServiceExt;
use waf_api::AppState;
use waf_api::handlers::{
    create_host, create_lb_backend, delete_host, delete_lb_backend, update_host, update_lb_backend,
};
use waf_api::sites::SiteRuntime;
use waf_common::HostConfig;
use waf_engine::checks::content_security::Lane2Clock;
use waf_engine::{PluginManager, RuntimeContentSecurityConfig, WafEngine, WafEngineConfig};
use waf_storage::Database;
use waf_storage::models::CreateLbBackend;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

/// Requests per measured step, as in the audit.
const REQUESTS: usize = 20;

/// Health-check interval of the pools under test (production: 10 s).
const HEALTH_INTERVAL: Duration = Duration::from_millis(100);

const BROWSER_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
                          (KHTML, like Gecko) Chrome/131.0 Safari/537.36";

static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

fn runtime() -> Fallible<&'static tokio::runtime::Runtime> {
    if let Some(rt) = RUNTIME.get() {
        return Ok(rt);
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;
    Ok(RUNTIME.get_or_init(|| rt))
}

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| "postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf".to_owned())
}

// ─── Origins ────────────────────────────────────────────────────────────────

/// A loopback origin that answers every request with its name, one request
/// per connection. Stopping it closes its listener, so connects are refused.
struct NamedOrigin {
    name: &'static str,
    port: u16,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl NamedOrigin {
    fn start(name: &'static str) -> Fallible<Self> {
        Self::start_on(name, 0)
    }

    fn start_on(name: &'static str, port: u16) -> Fallible<Self> {
        let rt = runtime()?;
        let listener = rt.block_on(tokio::net::TcpListener::bind(("127.0.0.1", port)))?;
        let port = listener.local_addr()?.port();
        let task = rt.spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    continue;
                };
                tokio::spawn(answer(stream, name));
            }
        });
        Ok(Self {
            name,
            port,
            task: Some(task),
        })
    }

    fn stop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl Drop for NamedOrigin {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn answer(mut stream: tokio::net::TcpStream, name: &'static str) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut head = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        match stream.read(&mut chunk).await {
            // A health probe connects and closes without a request.
            Ok(0) | Err(_) => return,
            Ok(n) => head.extend_from_slice(chunk.get(..n).unwrap_or_default()),
        }
        if head.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{name}",
        name.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

// ─── The proxy ──────────────────────────────────────────────────────────────

/// A running Pingora HTTP proxy service; stopped when dropped.
struct Gateway {
    port: u16,
    shutdown: tokio::sync::watch::Sender<bool>,
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

/// The engine with the compiled defaults and a Lane 1 deadline clock that
/// never moves, so no verdict depends on how loaded the test host is.
fn engine(db: &Arc<Database>) -> Fallible<Arc<WafEngine>> {
    let frozen = Instant::now();
    let _guard = runtime()?.enter();
    Ok(Arc::new(WafEngine::new(
        Arc::clone(db),
        WafEngineConfig {
            content_security: RuntimeContentSecurityConfig {
                lane1_clock: Lane2Clock::from_fn(move || frozen),
                ..RuntimeContentSecurityConfig::default()
            },
            ..WafEngineConfig::default()
        },
    )))
}

/// Serve the proxy over `sites` on a fresh loopback port, the way `main.rs`
/// wires it: the router and the pool registry of the site table.
fn start_gateway(sites: &SiteRuntime, engine: &Arc<WafEngine>) -> Fallible<Gateway> {
    let rt = runtime()?;
    let conf = Arc::new(ServerConf::default());
    for _ in 0..5 {
        let port = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
        let mut proxy = WafProxy::new(Arc::clone(sites.router()), Arc::clone(engine));
        proxy.lb_registry = sites.pools();
        let mut service = pingora_proxy::http_proxy_service(&conf, proxy);
        service.add_tcp(&format!("127.0.0.1:{port}"));
        let (shutdown, watch) = tokio::sync::watch::channel(false);
        let task = rt.spawn(async move { service.start_service(None, watch, 1).await });
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !task.is_finished() {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return Ok(Gateway { port, shutdown });
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        task.abort();
    }
    Err("the gateway never came up".into())
}

/// One `GET` for `host` through the proxy: the status and the body.
fn get(gateway: &Gateway, host: &str, path: &str) -> Fallible<(u16, String)> {
    let mut stream = TcpStream::connect(("127.0.0.1", gateway.port))?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {BROWSER_UA}\r\nAccept: text/html\r\n\
         Accept-Language: en-US\r\nConnection: close\r\n\r\n"
    )?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    let text = String::from_utf8_lossy(&raw);
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("no status line in {text:?}"))?;
    let body = text.split("\r\n\r\n").nth(1).unwrap_or_default().to_owned();
    Ok((status, body))
}

/// Which origin answered each of [`REQUESTS`] requests for `host`, by name;
/// every answer must be a 200.
fn split(gateway: &Gateway, host: &str, step: &str) -> Fallible<HashMap<String, usize>> {
    let mut counts = HashMap::new();
    for i in 0..REQUESTS {
        let (status, body) = get(gateway, host, &format!("/product/{step}/{i}"))?;
        if status != 200 {
            return Err(format!("{step}: request {i} answered {status}: {body}").into());
        }
        *counts.entry(body).or_insert(0) += 1;
    }
    eprintln!("{step}: {counts:?}");
    Ok(counts)
}

fn hits(counts: &HashMap<String, usize>, origin: &NamedOrigin) -> usize {
    counts.get(origin.name).copied().unwrap_or(0)
}

// ─── The admin API ──────────────────────────────────────────────────────────

fn state(db: &Arc<Database>, engine: &Arc<WafEngine>, sites: &Arc<SiteRuntime>) -> Arc<AppState> {
    Arc::new(AppState {
        db: Arc::clone(db),
        engine: Arc::clone(engine),
        router: Arc::clone(sites.router()),
        sites: Arc::clone(sites),
        request_counter: Arc::new(AtomicU64::new(0)),
        blocked_counter: Arc::new(AtomicU64::new(0)),
        ws_connections: Arc::new(AtomicU32::new(0)),
        jwt_secret: String::new(),
        notif_rate_limiter: waf_api::notifications::new_rate_limiter(),
        cache: ResponseCache::new(0, 60, 3600),
        plugin_manager: Arc::new(PluginManager::new()),
        tunnel_registry: TunnelRegistry::new(),
        crowdsec_cache: None,
        crowdsec_client: None,
        crowdsec_lapi_url: None,
        community_reporter: None,
        cluster_state: None,
        cors_origins: Vec::new(),
        security_config: waf_common::config::SecurityConfig::default(),
        rate_limiter: None,
        login_rate_limiter: None,
        certs: None,
        governance: Arc::default(),
    })
}

/// The site and backend write routes, unauthenticated, over `state`.
fn api(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/hosts", post(create_host))
        .route("/api/hosts/{id}", put(update_host).delete(delete_host))
        .route("/api/lb-backends", post(create_lb_backend))
        .route(
            "/api/lb-backends/{id}",
            put(update_lb_backend).delete(delete_lb_backend),
        )
        .with_state(state)
}

/// Send `body` to `uri`; the status and the response body.
fn call_status(app: &Router, method: &str, uri: &str, body: &Value) -> Fallible<(StatusCode, Value)> {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(body)?))?;
    let response = runtime()?.block_on(app.clone().oneshot(request))?;
    let status = response.status();
    let bytes = runtime()?.block_on(axum::body::to_bytes(response.into_body(), 1 << 20))?;
    Ok((status, serde_json::from_slice(&bytes)?))
}

/// Send `body` to `uri`; the response body, which must come with 200.
fn call(app: &Router, method: &str, uri: &str, body: &Value) -> Fallible<Value> {
    let (status, value) = call_status(app, method, uri, body)?;
    if status != StatusCode::OK {
        return Err(format!("{method} {uri} answered {status}: {value}").into());
    }
    Ok(value)
}

fn add_backend(app: &Router, code: &str, origin: &NamedOrigin, weight: i32) -> Fallible<(String, Value)> {
    let reply = call(
        app,
        "POST",
        "/api/lb-backends",
        &json!({
            "host_code": code,
            "backend_host": "127.0.0.1",
            "backend_port": origin.port,
            "weight": weight,
            "enabled": true
        }),
    )?;
    let id = reply["data"]["id"].as_str().ok_or("no backend id")?.to_owned();
    Ok((id, reply["runtime"].clone()))
}

fn applied(runtime: &Value, backends: u64) -> TestResult {
    if runtime["applied"] != json!(true) || runtime["backends"] != json!(backends) {
        return Err(format!("expected applied with {backends} backends, got {runtime}").into());
    }
    Ok(())
}

/// Wait until the live pool of `code` has `healthy` healthy backends.
fn wait_for_health(sites: &SiteRuntime, code: &str, healthy: usize) -> TestResult {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if sites
            .pools()
            .get(code)
            .is_some_and(|lb| lb.healthy_backends().len() == healthy)
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(format!("the pool of {code} never had {healthy} healthy backend(s)").into())
}

// ─── The test ───────────────────────────────────────────────────────────────

#[test]
#[ignore = "requires live Postgres; run with DATABASE_URL and --ignored"]
#[allow(clippy::too_many_lines)]
fn database_backend_pools_drive_live_traffic() -> TestResult {
    let rt = runtime()?;
    let db = Arc::new(rt.block_on(Database::connect(&database_url(), 4))?);
    rt.block_on(db.migrate())?;
    let engine = engine(&db)?;

    let origin_a = NamedOrigin::start("A")?;
    let origin_b = NamedOrigin::start("B")?;
    let mut origin_c = NamedOrigin::start("C")?;

    let tag = uuid::Uuid::new_v4().simple().to_string();
    let site = format!("a04-{}.test", tag.get(..12).unwrap_or_default());

    let sites = Arc::new(SiteRuntime::with_health_interval(
        Arc::new(HostRouter::new()),
        HEALTH_INTERVAL,
    ));
    let app = api(state(&db, &engine, &sites));
    let gateway = start_gateway(&sites, &engine)?;

    // ── The site, through the API, upstream A ────────────────────────────
    let created = call(
        &app,
        "POST",
        "/api/hosts",
        &json!({
            "host": site, "port": 80, "ssl": false, "guard_status": true,
            "remote_host": "127.0.0.1", "remote_port": origin_a.port,
            "start_status": true, "log_only_mode": false
        }),
    )?;
    applied(&created["runtime"], 0)?;
    let host_id = created["data"]["id"].as_str().ok_or("no host id")?.to_owned();
    let code = created["data"]["code"].as_str().ok_or("no host code")?.to_owned();
    let counts = split(&gateway, &site, "initial")?;
    assert_eq!(hits(&counts, &origin_a), REQUESTS, "{counts:?}");

    // ── Two enabled, equal-weight backends B and C ───────────────────────
    let (id_b, runtime_b) = add_backend(&app, &code, &origin_b, 1)?;
    applied(&runtime_b, 1)?;
    let (id_c, runtime_c) = add_backend(&app, &code, &origin_c, 1)?;
    applied(&runtime_c, 2)?;
    assert_eq!(runtime_c["strategy"], json!("round_robin"));
    let counts = split(&gateway, &site, "pool-b-c")?;
    assert_eq!(hits(&counts, &origin_a), 0, "A must leave rotation: {counts:?}");
    assert_eq!(
        (hits(&counts, &origin_b), hits(&counts, &origin_c)),
        (10, 10),
        "{counts:?}"
    );

    // ── Weighted round robin, B at weight 3 ──────────────────────────────
    let updated = call(
        &app,
        "PUT",
        &format!("/api/hosts/{host_id}"),
        &json!({ "load_balance_strategy": "weighted_round_robin" }),
    )?;
    applied(&updated["runtime"], 2)?;
    assert_eq!(updated["runtime"]["strategy"], json!("weighted_round_robin"));
    let reweighted = call(
        &app,
        "PUT",
        &format!("/api/lb-backends/{id_b}"),
        &json!({ "weight": 3 }),
    )?;
    applied(&reweighted["runtime"], 2)?;
    let counts = split(&gateway, &site, "weight-b-3")?;
    assert_eq!(
        (hits(&counts, &origin_b), hits(&counts, &origin_c)),
        (15, 5),
        "{counts:?}"
    );

    // ── Disable C, then enable it again ──────────────────────────────────
    let disabled = call(
        &app,
        "PUT",
        &format!("/api/lb-backends/{id_c}"),
        &json!({ "enabled": false }),
    )?;
    applied(&disabled["runtime"], 1)?;
    let counts = split(&gateway, &site, "c-disabled")?;
    assert_eq!(hits(&counts, &origin_b), REQUESTS, "{counts:?}");
    let enabled = call(
        &app,
        "PUT",
        &format!("/api/lb-backends/{id_c}"),
        &json!({ "enabled": true }),
    )?;
    applied(&enabled["runtime"], 2)?;
    let counts = split(&gateway, &site, "c-enabled")?;
    assert_eq!(
        (hits(&counts, &origin_b), hits(&counts, &origin_c)),
        (15, 5),
        "{counts:?}"
    );

    // ── Delete B; add it back at weight 1 ────────────────────────────────
    let deleted = call(&app, "DELETE", &format!("/api/lb-backends/{id_b}"), &Value::Null)?;
    applied(&deleted["runtime"], 1)?;
    let counts = split(&gateway, &site, "b-deleted")?;
    assert_eq!(hits(&counts, &origin_c), REQUESTS, "{counts:?}");
    let (id_b, runtime_b) = add_backend(&app, &code, &origin_b, 1)?;
    applied(&runtime_b, 2)?;
    let counts = split(&gateway, &site, "b-readded")?;
    assert_eq!(
        (hits(&counts, &origin_b), hits(&counts, &origin_c)),
        (10, 10),
        "{counts:?}"
    );

    // ── C stops listening: the health check takes it out ─────────────────
    let c_port = origin_c.port;
    origin_c.stop();
    wait_for_health(&sites, &code, 1)?;
    let counts = split(&gateway, &site, "c-down")?;
    assert_eq!(hits(&counts, &origin_b), REQUESTS, "{counts:?}");
    let origin_c = NamedOrigin::start_on("C", c_port)?;
    wait_for_health(&sites, &code, 2)?;
    let counts = split(&gateway, &site, "c-back")?;
    assert_eq!(
        (hits(&counts, &origin_b), hits(&counts, &origin_c)),
        (10, 10),
        "{counts:?}"
    );

    // ── Restart: a new site table rebuilt from the database ──────────────
    drop(gateway);
    drop(app);
    let old_pool = Arc::downgrade(&sites.pools().get(&code).ok_or("no live pool before restart")?);
    drop(sites);
    let deadline = Instant::now() + Duration::from_secs(5);
    while old_pool.upgrade().is_some() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        old_pool.upgrade().is_none(),
        "the dropped site table's pool must be released"
    );

    // A config-file site the restarted process also serves, on a route a
    // database site will then try to take.
    let file_site = format!("a04-file-{}.test", tag.get(..12).unwrap_or_default());
    let config_site = HostConfig {
        code: format!("cfg-{}", tag.get(..8).unwrap_or_default()),
        host: file_site.clone(),
        port: 80,
        remote_host: "127.0.0.1".into(),
        remote_port: origin_a.port,
        ..HostConfig::default()
    };
    let sites = Arc::new(SiteRuntime::with_health_interval(
        Arc::new(HostRouter::new()),
        HEALTH_INTERVAL,
    ));
    rt.block_on(sites.load(&db, vec![config_site]))?;
    let app = api(state(&db, &engine, &sites));
    let gateway = start_gateway(&sites, &engine)?;
    let counts = split(&gateway, &site, "after-restart")?;
    assert_eq!(hits(&counts, &origin_a), 0, "{counts:?}");
    assert_eq!(
        (hits(&counts, &origin_b), hits(&counts, &origin_c)),
        (10, 10),
        "{counts:?}"
    );

    // ── Precedence: the config-file site keeps its route ─────────────────
    let shadowed = call(
        &app,
        "POST",
        "/api/hosts",
        &json!({
            "host": file_site, "port": 80, "ssl": false, "guard_status": true,
            "remote_host": "127.0.0.1", "remote_port": origin_b.port,
            "start_status": true, "log_only_mode": false
        }),
    )?;
    assert_eq!(shadowed["runtime"]["applied"], json!(false), "{shadowed}");
    let reason = shadowed["runtime"]["reason"].as_str().unwrap_or_default();
    assert!(reason.contains("config file"), "{reason}");
    let counts = split(&gateway, &file_site, "config-file-site")?;
    assert_eq!(hits(&counts, &origin_a), REQUESTS, "{counts:?}");
    let shadowed_id = shadowed["data"]["id"].as_str().ok_or("no host id")?.to_owned();
    call(&app, "DELETE", &format!("/api/hosts/{shadowed_id}"), &Value::Null)?;
    let counts = split(&gateway, &file_site, "config-file-site-kept")?;
    assert_eq!(
        hits(&counts, &origin_a),
        REQUESTS,
        "deleting the shadowed database site must not take the config-file site's route: {counts:?}"
    );

    // ── Delete the site: off the proxy, pool stopped ─────────────────────
    let live_pool = Arc::downgrade(&sites.pools().get(&code).ok_or("no live pool")?);
    for id in [&id_b, &id_c] {
        call(&app, "DELETE", &format!("/api/lb-backends/{id}"), &Value::Null)?;
    }
    call(&app, "DELETE", &format!("/api/hosts/{host_id}"), &Value::Null)?;
    assert!(sites.pools().get(&code).is_none());
    let deadline = Instant::now() + Duration::from_secs(5);
    while live_pool.upgrade().is_some() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        live_pool.upgrade().is_none(),
        "the removed pool's health task must stop"
    );
    let (status, body) = get(&gateway, &site, "/product/after-delete")?;
    assert_eq!(status, 404, "a deleted site is not served: {body}");

    drop(gateway);
    Ok(())
}

/// A site created through the API with upstream `origin`; its id and code.
fn create_site(app: &Router, site: &str, origin: &NamedOrigin) -> Fallible<(String, String)> {
    let created = call(
        app,
        "POST",
        "/api/hosts",
        &json!({
            "host": site, "port": 80, "ssl": false, "guard_status": true,
            "remote_host": "127.0.0.1", "remote_port": origin.port,
            "start_status": true, "log_only_mode": false
        }),
    )?;
    let id = created["data"]["id"].as_str().ok_or("no host id")?.to_owned();
    let code = created["data"]["code"].as_str().ok_or("no host code")?.to_owned();
    Ok((id, code))
}

#[test]
#[ignore = "requires live Postgres; run with DATABASE_URL and --ignored"]
fn the_api_refuses_hosts_that_do_not_resolve() -> TestResult {
    let rt = runtime()?;
    let db = Arc::new(rt.block_on(Database::connect(&database_url(), 4))?);
    rt.block_on(db.migrate())?;
    let engine = engine(&db)?;
    let origin_a = NamedOrigin::start("A")?;
    let origin_b = NamedOrigin::start("B")?;
    let tag = uuid::Uuid::new_v4().simple().to_string();
    let site = format!("a04-dns-{}.test", tag.get(..12).unwrap_or_default());
    let sites = Arc::new(SiteRuntime::with_health_interval(
        Arc::new(HostRouter::new()),
        HEALTH_INTERVAL,
    ));
    let app = api(state(&db, &engine, &sites));

    // A new site whose upstream does not resolve: refused, nothing stored.
    // Sibling tests share the database and add hosts in parallel, so check
    // for this run's unique hostname rather than comparing row counts.
    let bad_site = format!("bad-{site}");
    let (status, reply) = call_status(
        &app,
        "POST",
        "/api/hosts",
        &json!({
            "host": bad_site, "port": 80, "ssl": false, "guard_status": true,
            "remote_host": "origin.invalid", "remote_port": 8080,
            "start_status": true, "log_only_mode": false
        }),
    )?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{reply}");
    assert!(reply.to_string().contains("does not resolve"), "{reply}");
    assert!(
        !rt.block_on(db.list_hosts())?.iter().any(|host| host.host == bad_site),
        "nothing is stored"
    );

    let (host_id, code) = create_site(&app, &site, &origin_a)?;
    let (status, reply) = call_status(
        &app,
        "PUT",
        &format!("/api/hosts/{host_id}"),
        &json!({ "remote_host": "origin.invalid" }),
    )?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{reply}");

    // A backend that does not resolve: refused, nothing stored.
    let (status, reply) = call_status(
        &app,
        "POST",
        "/api/lb-backends",
        &json!({ "host_code": code, "backend_host": "backend.invalid", "backend_port": 8080 }),
    )?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{reply}");
    assert!(reply.to_string().contains("does not resolve"), "{reply}");
    assert!(
        rt.block_on(db.list_lb_backends(Some(&code)))?.is_empty(),
        "nothing is stored"
    );

    let (id_b, _) = add_backend(&app, &code, &origin_b, 1)?;
    let (status, reply) = call_status(
        &app,
        "PUT",
        &format!("/api/lb-backends/{id_b}"),
        &json!({ "backend_host": "backend.invalid" }),
    )?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{reply}");

    // The refused writes changed nothing live: the site still uses its pool.
    let gateway = start_gateway(&sites, &engine)?;
    let counts = split(&gateway, &site, "after-refusals")?;
    assert_eq!(hits(&counts, &origin_b), REQUESTS, "{counts:?}");

    call(&app, "DELETE", &format!("/api/lb-backends/{id_b}"), &Value::Null)?;
    call(&app, "DELETE", &format!("/api/hosts/{host_id}"), &Value::Null)?;
    drop(gateway);
    Ok(())
}

#[test]
#[ignore = "requires live Postgres; run with DATABASE_URL and --ignored"]
fn unresolvable_backends_are_skipped_live_and_after_a_restart() -> TestResult {
    let rt = runtime()?;
    let db = Arc::new(rt.block_on(Database::connect(&database_url(), 4))?);
    rt.block_on(db.migrate())?;
    let engine = engine(&db)?;
    let origin_a = NamedOrigin::start("A")?;
    let origin_b = NamedOrigin::start("B")?;
    let tag = uuid::Uuid::new_v4().simple().to_string();
    let site = format!("a04-skip-{}.test", tag.get(..12).unwrap_or_default());

    let sites = Arc::new(SiteRuntime::with_health_interval(
        Arc::new(HostRouter::new()),
        HEALTH_INTERVAL,
    ));
    let app = api(state(&db, &engine, &sites));
    let gateway = start_gateway(&sites, &engine)?;
    let (host_id, code) = create_site(&app, &site, &origin_a)?;
    let (id_b, _) = add_backend(&app, &code, &origin_b, 1)?;

    // A stored backend that does not resolve: a row written before the API
    // checked names, or a name that has stopped resolving since.
    let bad = rt.block_on(db.create_lb_backend(CreateLbBackend {
        host_code: code.clone(),
        backend_host: "backend.invalid".into(),
        backend_port: 8080,
        weight: Some(1),
        enabled: Some(true),
        health_check_url: None,
        health_check_interval_secs: None,
    }))?;
    let outcome = rt.block_on(sites.apply_db_site(&db, &code))?;
    assert!(outcome.applied, "{outcome:?}");
    let counts = split(&gateway, &site, "one-member-unresolvable")?;
    assert_eq!(hits(&counts, &origin_b), REQUESTS, "{counts:?}");

    // Restart with a config-file site whose upstream and pool do not resolve.
    drop(gateway);
    drop(app);
    drop(sites);
    let bad_site = format!("a04-bad-{}.test", tag.get(..12).unwrap_or_default());
    let config_site = HostConfig {
        code: format!("cfg-{}", tag.get(..8).unwrap_or_default()),
        host: bad_site.clone(),
        port: 80,
        remote_host: "origin.invalid".into(),
        remote_port: 8080,
        is_enable_load_balance: true,
        backends: vec![waf_common::BackendConfig {
            host: "pool.invalid".into(),
            port: 8080,
            weight: 1,
        }],
        ..HostConfig::default()
    };
    let sites = Arc::new(SiteRuntime::with_health_interval(
        Arc::new(HostRouter::new()),
        HEALTH_INTERVAL,
    ));
    rt.block_on(sites.load(&db, vec![config_site]))?;
    let app = api(state(&db, &engine, &sites));
    let gateway = start_gateway(&sites, &engine)?;
    let counts = split(&gateway, &site, "restart-one-member-unresolvable")?;
    assert_eq!(hits(&counts, &origin_b), REQUESTS, "{counts:?}");
    for i in 0..3 {
        let (status, body) = get(&gateway, &bad_site, &format!("/product/bad/{i}"))?;
        assert_eq!(status, 502, "a site with no upstream that resolves answers 502: {body}");
    }
    let counts = split(&gateway, &site, "other-sites-still-served")?;
    assert_eq!(hits(&counts, &origin_b), REQUESTS, "{counts:?}");

    rt.block_on(db.delete_lb_backend(bad.id))?;
    call(&app, "DELETE", &format!("/api/lb-backends/{id_b}"), &Value::Null)?;
    call(&app, "DELETE", &format!("/api/hosts/{host_id}"), &Value::Null)?;
    drop(gateway);
    Ok(())
}
