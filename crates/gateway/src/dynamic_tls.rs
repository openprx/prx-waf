//! Dynamic TLS and QUIC listener activation after startup.
//!
//! When the process starts with zero certificates and ACME disabled, static
//! listeners cannot bind at boot. [`DynamicListenerManager`] retains the
//! configured TLS and QUIC bind addresses and genuinely binds and starts them
//! as soon as the first valid certificate is loaded, without restarting the
//! process. Bind failures are recorded explicitly (never reported as `served`)
//! and retried cleanly until resolved.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Bytes, Frame, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tracing::{info, warn};

use crate::cert_index::CertStore;
use crate::drain::ConnectionRegistry;
use crate::http3::Http3Service;
use crate::lb::LoadBalancerRegistry;
use crate::router::HostRouter;
use waf_engine::WafEngine;

/// Operational state of one dynamic listener socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListenerStatus {
    /// Not configured in `default.toml` / config file.
    Disabled,
    /// Configured, waiting for at least one valid certificate.
    InactiveNoCerts,
    /// Bound and actively accepting connections.
    Listening,
    /// Bind failed (for example port in use); retrying in background.
    BindFailed,
}

/// Truthful status of configured TLS and QUIC listeners.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicListenerSnapshot {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_configured_addr: Option<String>,
    pub tls_status: ListenerStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_last_error: Option<String>,
    pub tls_retries: u32,
    pub tls_generation: u64,
    pub tls_last_changed_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quic_configured_addr: Option<String>,
    pub quic_status: ListenerStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quic_last_error: Option<String>,
    pub quic_retries: u32,
    pub quic_generation: u64,
    pub quic_last_changed_at: String,
    pub any_listening: bool,
}

#[derive(Debug, Clone)]
struct ListenerSlot {
    addr: Option<SocketAddr>,
    status: ListenerStatus,
    last_error: Option<String>,
    retries: u32,
    generation: u64,
    last_changed_at: String,
    next_retry_after: Option<Instant>,
}

impl ListenerSlot {
    fn new(addr: Option<SocketAddr>, already_bound: bool) -> Self {
        let status = match (addr, already_bound) {
            (None, _) => ListenerStatus::Disabled,
            (Some(_), true) => ListenerStatus::Listening,
            (Some(_), false) => ListenerStatus::InactiveNoCerts,
        };
        Self {
            addr,
            status,
            last_error: None,
            retries: 0,
            generation: u64::from(already_bound),
            last_changed_at: chrono::Utc::now().to_rfc3339(),
            next_retry_after: None,
        }
    }

    const fn backoff_duration(retries: u32) -> Duration {
        match retries {
            0 | 1 => Duration::from_secs(1),
            2 => Duration::from_secs(2),
            _ => Duration::from_secs(5),
        }
    }
}

/// Manages runtime binding of configured TLS (HTTP/1.1 + HTTP/2 ALPN) and
/// QUIC (HTTP/3) listeners once certificates become available.
pub struct DynamicListenerManager {
    cert_store: Arc<CertStore>,
    router: Arc<HostRouter>,
    engine: Arc<WafEngine>,
    lb_registry: Arc<LoadBalancerRegistry>,
    connections: Arc<ConnectionRegistry>,
    http_client: reqwest::Client,
    h3_service: RwLock<Option<Http3Service>>,
    tls: RwLock<ListenerSlot>,
    quic: RwLock<ListenerSlot>,
    start_lock: tokio::sync::Mutex<()>,
}

impl DynamicListenerManager {
    /// Create a manager describing which listeners are configured and whether
    /// any were already bound at boot.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cert_store: Arc<CertStore>,
        router: Arc<HostRouter>,
        engine: Arc<WafEngine>,
        lb_registry: Arc<LoadBalancerRegistry>,
        connections: Arc<ConnectionRegistry>,
        tls_addr: Option<SocketAddr>,
        tls_bound_at_boot: bool,
        quic_addr: Option<SocketAddr>,
        quic_bound_at_boot: bool,
        h3_service: Option<Http3Service>,
    ) -> Self {
        let http_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            cert_store,
            router,
            engine,
            lb_registry,
            connections,
            http_client,
            h3_service: RwLock::new(h3_service),
            tls: RwLock::new(ListenerSlot::new(tls_addr, tls_bound_at_boot)),
            quic: RwLock::new(ListenerSlot::new(quic_addr, quic_bound_at_boot)),
            start_lock: tokio::sync::Mutex::new(()),
        }
    }

    /// Attach (or replace) the HTTP/3 service configuration used when dynamic
    /// QUIC activation binds after the first certificate is loaded.
    pub fn set_h3_service(&self, service: Http3Service) {
        *self.h3_service.write() = Some(service);
    }

    /// Whether any configured listener that should currently be serving (because
    /// at least one valid certificate is loaded, or because a bind attempt
    /// already failed) is NOT in [`ListenerStatus::Listening`].
    #[must_use]
    pub fn has_unhealthy_required_listener(&self) -> bool {
        let has_cert = !self.cert_store.snapshot().served().is_empty();
        let tls_status = self.tls.read().status;
        let quic_status = self.quic.read().status;
        let slot_unhealthy = |status: ListenerStatus| {
            matches!(status, ListenerStatus::BindFailed)
                || (has_cert && matches!(status, ListenerStatus::InactiveNoCerts))
        };
        slot_unhealthy(tls_status) || slot_unhealthy(quic_status)
    }

    /// Snapshot current listener bind state (used by certificate activation,
    /// readiness probes, and capability manifests).
    #[must_use]
    pub fn snapshot(&self) -> DynamicListenerSnapshot {
        let tls = self.tls.read().clone();
        let quic = self.quic.read().clone();
        let any_listening = tls.status == ListenerStatus::Listening || quic.status == ListenerStatus::Listening;
        DynamicListenerSnapshot {
            tls_configured_addr: tls.addr.map(|a| a.to_string()),
            tls_status: tls.status,
            tls_last_error: tls.last_error,
            tls_retries: tls.retries,
            tls_generation: tls.generation,
            tls_last_changed_at: tls.last_changed_at,
            quic_configured_addr: quic.addr.map(|a| a.to_string()),
            quic_status: quic.status,
            quic_last_error: quic.last_error,
            quic_retries: quic.retries,
            quic_generation: quic.generation,
            quic_last_changed_at: quic.last_changed_at,
            any_listening,
        }
    }

    /// Attempt to start any configured-but-inactive TLS or QUIC listener when
    /// at least one valid certificate is loaded in [`CertStore`].
    ///
    /// Safe to call repeatedly; already-listening sockets are untouched, and
    /// failed binds record their error cleanly without panicking or reporting
    /// `Listening`.
    pub async fn ensure_started(self: &Arc<Self>) -> DynamicListenerSnapshot {
        let _guard = self.start_lock.lock().await;
        let has_cert = !self.cert_store.snapshot().served().is_empty();
        if !has_cert {
            return self.snapshot();
        }

        // 1. Dynamic TLS (HTTP/1.1 + HTTP/2 via ALPN) listener.
        let tls_target = {
            let slot = self.tls.read();
            if matches!(
                slot.status,
                ListenerStatus::InactiveNoCerts | ListenerStatus::BindFailed
            ) {
                slot.addr
            } else {
                None
            }
        };
        if let Some(addr) = tls_target {
            match self.bind_dynamic_tls(addr).await {
                Ok(()) => {
                    let mut slot = self.tls.write();
                    slot.status = ListenerStatus::Listening;
                    slot.last_error = None;
                    slot.next_retry_after = None;
                    slot.generation = slot.generation.saturating_add(1);
                    slot.last_changed_at = chrono::Utc::now().to_rfc3339();
                    drop(slot);
                    info!(%addr, "Dynamic TLS listener started after certificate activation");
                }
                Err(err) => {
                    let mut slot = self.tls.write();
                    slot.status = ListenerStatus::BindFailed;
                    slot.retries = slot.retries.saturating_add(1);
                    slot.last_error = Some(err.clone());
                    slot.last_changed_at = chrono::Utc::now().to_rfc3339();
                    slot.next_retry_after = Some(Instant::now() + ListenerSlot::backoff_duration(slot.retries));
                    warn!(%addr, retries = slot.retries, error = %err, "Dynamic TLS listener bind failed");
                }
            }
        }

        // 2. Dynamic QUIC (HTTP/3) listener.
        let quic_target = {
            let slot = self.quic.read();
            if matches!(
                slot.status,
                ListenerStatus::InactiveNoCerts | ListenerStatus::BindFailed
            ) {
                slot.addr
            } else {
                None
            }
        };
        if let Some(addr) = quic_target {
            match self.bind_dynamic_quic(addr) {
                Ok(()) => {
                    let mut slot = self.quic.write();
                    slot.status = ListenerStatus::Listening;
                    slot.last_error = None;
                    slot.next_retry_after = None;
                    slot.generation = slot.generation.saturating_add(1);
                    slot.last_changed_at = chrono::Utc::now().to_rfc3339();
                    drop(slot);
                    info!(%addr, "Dynamic HTTP/3 QUIC listener started after certificate activation");
                }
                Err(err) => {
                    let mut slot = self.quic.write();
                    slot.status = ListenerStatus::BindFailed;
                    slot.retries = slot.retries.saturating_add(1);
                    slot.last_error = Some(err.clone());
                    slot.last_changed_at = chrono::Utc::now().to_rfc3339();
                    slot.next_retry_after = Some(Instant::now() + ListenerSlot::backoff_duration(slot.retries));
                    warn!(%addr, retries = slot.retries, error = %err, "Dynamic HTTP/3 QUIC listener bind failed");
                }
            }
        }

        self.snapshot()
    }

    /// Spawn a background retry loop that retries failed dynamic binds with
    /// bounded backoff (1s -> 2s -> 5s) once a certificate is present.
    pub fn spawn_retry_loop(self: &Arc<Self>, retry_interval: Duration) -> tokio::task::JoinHandle<()> {
        let me = Arc::clone(self);
        let tick = retry_interval
            .min(Duration::from_secs(1))
            .max(Duration::from_millis(250));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(tick);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                let now = Instant::now();
                let tls_due = {
                    let slot = me.tls.read();
                    matches!(slot.status, ListenerStatus::BindFailed)
                        && slot.next_retry_after.is_none_or(|deadline| now >= deadline)
                };
                let quic_due = {
                    let slot = me.quic.read();
                    matches!(slot.status, ListenerStatus::BindFailed)
                        && slot.next_retry_after.is_none_or(|deadline| now >= deadline)
                };
                if tls_due || quic_due {
                    let _ = me.ensure_started().await;
                }
            }
        })
    }

    async fn bind_dynamic_tls(&self, addr: SocketAddr) -> Result<(), String> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let resolver: Arc<dyn rustls::server::ResolvesServerCert> = self.cert_store.clone();
        let mut tls_cfg =
            rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
                .with_no_client_auth()
                .with_cert_resolver(resolver);
        tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| format!("failed to bind TLS listener on {addr}: {e}"))?;
        let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
        let router = Arc::clone(&self.router);
        let engine = Arc::clone(&self.engine);
        let lb_registry = Arc::clone(&self.lb_registry);
        let http_client = self.http_client.clone();
        let mut drain_rx = self.connections.subscribe_drain();
        let listen_port = addr.port();

        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    res = listener.accept() => res,
                    _ = drain_rx.changed() => {
                        if *drain_rx.borrow() {
                            info!(%addr, "Dynamic TLS listener stopping for graceful drain");
                            break;
                        }
                        continue;
                    }
                };
                let Ok((tcp, peer)) = accepted else {
                    continue;
                };
                let acceptor = acceptor.clone();
                let router = Arc::clone(&router);
                let engine = Arc::clone(&engine);
                let lb_registry = Arc::clone(&lb_registry);
                let http_client = http_client.clone();
                tokio::spawn(serve_dynamic_tls_conn(
                    tcp,
                    peer,
                    listen_port,
                    acceptor,
                    router,
                    engine,
                    lb_registry,
                    http_client,
                ));
            }
        });
        Ok(())
    }

    fn bind_dynamic_quic(&self, addr: SocketAddr) -> Result<(), String> {
        let Some(h3_service) = self.h3_service.read().clone() else {
            return Err("HTTP/3 service configuration is not attached".to_owned());
        };
        let _ = rustls::crypto::ring::default_provider().install_default();
        let resolver: Arc<dyn rustls::server::ResolvesServerCert> = self.cert_store.clone();
        let mut tls_cfg = rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_no_client_auth()
            .with_cert_resolver(resolver);
        tls_cfg.alpn_protocols = vec![b"h3".to_vec()];
        let quic_cfg = quinn::crypto::rustls::QuicServerConfig::try_from(tls_cfg)
            .map_err(|e| format!("QUIC TLS config error: {e:?}"))?;
        let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_cfg));
        let endpoint = quinn::Endpoint::server(server_cfg, addr)
            .map_err(|e| format!("failed to bind QUIC listener on {addr}: {e}"))?;
        let drain_rx = self.connections.subscribe_drain();
        tokio::spawn(async move {
            crate::http3::serve_http3_endpoint(endpoint, h3_service, Some(drain_rx)).await;
        });
        Ok(())
    }
}

type DynamicBody = BoxBody<Bytes, std::io::Error>;

/// Bounded streaming HTTP body backed by a Tokio `mpsc` channel.
///
/// Each upstream chunk is forwarded immediately (no full-body buffering for
/// SSE/chunked streams), bounded channel capacity enforces backpressure when a
/// client reads slowly, and dropping the body cancels the upstream producer.
struct ChannelBody {
    rx: mpsc::Receiver<Result<Frame<Bytes>, std::io::Error>>,
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}

fn boxed_full(bytes: Bytes) -> DynamicBody {
    Full::new(bytes).map_err(|never| match never {}).boxed()
}

fn boxed_stream(rx: mpsc::Receiver<Result<Frame<Bytes>, std::io::Error>>) -> DynamicBody {
    ChannelBody { rx }.boxed()
}

#[allow(clippy::too_many_arguments)]
async fn handle_dynamic_tls_request(
    req: Request<Incoming>,
    peer: SocketAddr,
    listen_port: u16,
    router: Arc<HostRouter>,
    engine: Arc<WafEngine>,
    lb_registry: Arc<LoadBalancerRegistry>,
    http_client: reqwest::Client,
) -> Result<Response<DynamicBody>, std::convert::Infallible> {
    let authority = req
        .uri()
        .authority()
        .map(ToString::to_string)
        .or_else(|| {
            req.headers()
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        })
        .unwrap_or_default();

    let protocol = if req.version() == http::Version::HTTP_2 {
        waf_common::metrics::TrafficProtocol::Http2
    } else {
        waf_common::metrics::TrafficProtocol::Http1
    };

    let Some(host_cfg) = router.resolve_for_listener(&authority, Some(listen_port)) else {
        waf_common::metrics::record_traffic_completion(
            "__unrouted__",
            waf_common::metrics::RequestAction::Allow,
            protocol,
            Some(404),
            false,
            false,
        );
        return Ok(simple_response(StatusCode::NOT_FOUND, "Host not configured"));
    };

    if !host_cfg.start_status {
        return Ok(simple_response(StatusCode::SERVICE_UNAVAILABLE, "Site is stopped"));
    }

    let method = req.method().as_str().to_owned();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str)
        .to_owned();
    let (path, query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p.to_owned(), q.to_owned()),
        None => (path_and_query.clone(), String::new()),
    };

    let mut headers_map = std::collections::HashMap::new();
    for (k, v) in req.headers() {
        if let Ok(val) = v.to_str() {
            headers_map.insert(k.as_str().to_ascii_lowercase(), val.to_owned());
        }
    }

    let client_ip = waf_common::net::canonicalize_client_ip(peer.ip());
    let mut req_ctx = waf_common::RequestCtx {
        req_id: uuid::Uuid::new_v4().to_string(),
        client_ip,
        client_port: peer.port(),
        method: method.clone(),
        host: host_cfg.host.clone(),
        port: listen_port,
        path,
        query,
        headers: headers_map,
        body_preview: Bytes::new(),
        content_length: req
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0),
        is_tls: true,
        host_config: Arc::clone(&host_cfg),
        geo: None,
    };

    if host_cfg.guard_status {
        let decision = engine.inspect(&mut req_ctx).await;
        if let waf_common::WafAction::Block { status, body } = decision.action {
            let code = StatusCode::from_u16(status).unwrap_or(StatusCode::FORBIDDEN);
            waf_common::metrics::record_traffic_completion(
                &host_cfg.code,
                waf_common::metrics::RequestAction::Block,
                protocol,
                Some(code.as_u16()),
                false,
                false,
            );
            return Ok(simple_response(code, body.as_deref().unwrap_or("Access Denied")));
        }
    }

    let (upstream_host, upstream_port) = if let Some(lb) = lb_registry.get(&host_cfg.code)
        && let Some((backend, _)) = lb.pick(client_ip).await
    {
        (backend.host, backend.port)
    } else {
        (host_cfg.remote_host.clone(), host_cfg.remote_port)
    };
    let scheme = if host_cfg.upstream_uses_tls() { "https" } else { "http" };
    let url = format!("{scheme}://{upstream_host}:{upstream_port}{path_and_query}");

    let req_headers = req.headers().clone();
    let req_method = req.method().clone();
    let body_bytes = match req.into_body().collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => return Ok(simple_response(StatusCode::BAD_REQUEST, "Invalid request body")),
    };

    let mut builder = http_client.request(req_method, &url);
    for (k, v) in &req_headers {
        let name = k.as_str();
        if name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("host")
        {
            continue;
        }
        builder = builder.header(k, v);
    }
    if !authority.is_empty() {
        builder = builder.header(http::header::HOST, &authority);
    }
    if !body_bytes.is_empty() {
        builder = builder.body(body_bytes);
    }

    let Ok(up) = builder.send().await else {
        waf_common::metrics::record_traffic_completion(
            &host_cfg.code,
            waf_common::metrics::RequestAction::Allow,
            protocol,
            Some(502),
            false,
            false,
        );
        return Ok(simple_response(StatusCode::BAD_GATEWAY, "Bad Gateway"));
    };
    let status = StatusCode::from_u16(up.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let up_headers = up.headers().clone();
    let is_sse = up_headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("text/event-stream"));
    let mut resp = Response::builder().status(status);
    for (k, v) in &up_headers {
        let name = k.as_str();
        if name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("connection")
            || (is_sse && name.eq_ignore_ascii_case("content-length"))
        {
            continue;
        }
        resp = resp.header(k, v);
    }
    if is_sse && !up_headers.contains_key("x-accel-buffering") {
        resp = resp.header("x-accel-buffering", "no");
    }
    // Stream upstream chunks immediately over a bounded channel so SSE
    // events arrive incrementally with backpressure and client-cancel
    // propagation rather than buffering the entire upstream body.
    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(16);
    tokio::spawn(async move {
        let mut up = up;
        let chunk_idle_timeout = Duration::from_secs(300);
        loop {
            match tokio::time::timeout(chunk_idle_timeout, up.chunk()).await {
                Ok(Ok(Some(chunk))) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    if tx.send(Ok(Frame::data(chunk))).await.is_err() {
                        // Downstream client closed: stop reading upstream immediately.
                        break;
                    }
                }
                Ok(Ok(None)) => break,
                Ok(Err(err)) => {
                    let _ = tx.send(Err(std::io::Error::other(err.to_string()))).await;
                    break;
                }
                Err(_) => {
                    let _ = tx
                        .send(Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "upstream stream idle timeout",
                        )))
                        .await;
                    break;
                }
            }
        }
    });
    waf_common::metrics::record_traffic_completion(
        &host_cfg.code,
        waf_common::metrics::RequestAction::Allow,
        protocol,
        Some(status.as_u16()),
        false,
        false,
    );
    Ok(resp
        .body(boxed_stream(rx))
        .unwrap_or_else(|_| simple_response(StatusCode::BAD_GATEWAY, "Response build error")))
}

#[allow(clippy::too_many_arguments)]
async fn serve_dynamic_tls_conn(
    tcp: tokio::net::TcpStream,
    peer: SocketAddr,
    listen_port: u16,
    acceptor: TlsAcceptor,
    router: Arc<HostRouter>,
    engine: Arc<WafEngine>,
    lb_registry: Arc<LoadBalancerRegistry>,
    http_client: reqwest::Client,
) {
    let Ok(tls_stream) = acceptor.accept(tcp).await else {
        return;
    };
    let io = TokioIo::new(tls_stream);
    let service = service_fn(move |req: Request<Incoming>| {
        let router = Arc::clone(&router);
        let engine = Arc::clone(&engine);
        let lb_registry = Arc::clone(&lb_registry);
        let http_client = http_client.clone();
        async move { handle_dynamic_tls_request(req, peer, listen_port, router, engine, lb_registry, http_client).await }
    });
    let _ = AutoServerBuilder::new(TokioExecutor::new())
        .serve_connection(io, service)
        .await;
}

fn simple_response(status: StatusCode, body: &str) -> Response<DynamicBody> {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(boxed_full(Bytes::from(body.to_owned())))
        .unwrap_or_else(|_| Response::new(boxed_full(Bytes::from_static(b"error"))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use waf_engine::WafEngineConfig;
    use waf_storage::Database;

    #[tokio::test]
    async fn dynamic_tls_starts_on_first_cert_and_reports_bind_failure_honestly() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let db = Arc::new(Database::connect_lazy_for_tests().expect("lazy db"));
        let engine = Arc::new(WafEngine::new(Arc::clone(&db), WafEngineConfig::default()));
        let router = Arc::new(HostRouter::new());
        let lbs = Arc::new(LoadBalancerRegistry::new());
        let conns = Arc::new(ConnectionRegistry::default());
        let store = crate::cert_index::CertStore::new();

        // Grab an occupied port to test honest BindFailed reporting.
        let occupied = TcpListener::bind("127.0.0.1:0").await.expect("bind occupied");
        let busy_addr = occupied.local_addr().expect("local addr");

        let mgr = Arc::new(DynamicListenerManager::new(
            Arc::clone(&store),
            Arc::clone(&router),
            Arc::clone(&engine),
            Arc::clone(&lbs),
            Arc::clone(&conns),
            Some(busy_addr),
            false,
            None,
            false,
            None,
        ));
        // Before any cert is loaded, status is InactiveNoCerts and any_listening is false.
        let snap0 = mgr.ensure_started().await;
        assert_eq!(snap0.tls_status, ListenerStatus::InactiveNoCerts);
        assert!(!snap0.any_listening);

        // Load a real self-signed cert into CertStore.
        let key_pair = rcgen::KeyPair::generate().expect("keypair");
        let params = rcgen::CertificateParams::new(vec!["dyn.test".to_owned()]).expect("params");
        let cert = params.self_signed(&key_pair).expect("self-signed");
        let candidate = crate::cert_index::CertCandidate {
            id: "store:first".to_owned(),
            kind: crate::cert_index::SourceKind::Store,
            bind: Vec::new(),
            material: Ok((cert.pem(), key_pair.serialize_pem())),
            pinned: false,
        };
        store.apply(
            &crate::cert_index::Gathered {
                candidates: vec![candidate],
                store_unavailable: None,
            },
            chrono::Utc::now(),
        );

        // While the port is occupied, ensure_started MUST report BindFailed (never Listening!).
        let snap1 = mgr.ensure_started().await;
        assert_eq!(snap1.tls_status, ListenerStatus::BindFailed);
        assert!(!snap1.any_listening);
        assert!(snap1.tls_last_error.is_some());

        // Release the occupied port and retry — now it binds and listens without restart!
        drop(occupied);
        let snap2 = mgr.ensure_started().await;
        assert_eq!(snap2.tls_status, ListenerStatus::Listening);
        assert!(snap2.any_listening);
        assert!(snap2.tls_last_error.is_none());
    }

    #[tokio::test]
    async fn dynamic_tls_streams_sse_first_event_without_full_body_buffering() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let _ = rustls::crypto::ring::default_provider().install_default();
        // Start a real raw TCP upstream that emits SSE Event 1 immediately,
        // sleeps 1.2s, and emits Event 2 before closing.
        let upstream = TcpListener::bind("127.0.0.1:0").await.expect("bind sse upstream");
        let up_addr = upstream.local_addr().expect("up addr");
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = upstream.accept().await {
                let mut req_buf = [0u8; 1024];
                let _ = sock.read(&mut req_buf).await;
                let head = concat!(
                    "HTTP/1.1 200 OK\r\n",
                    "Content-Type: text/event-stream\r\n",
                    "Cache-Control: no-cache\r\n",
                    "Transfer-Encoding: chunked\r\n",
                    "\r\n",
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let ev1 = b"data: event-1\n\n";
                let chunk1 = format!("{:x}\r\n", ev1.len());
                let _ = sock.write_all(chunk1.as_bytes()).await;
                let _ = sock.write_all(ev1).await;
                let _ = sock.write_all(b"\r\n").await;
                let _ = sock.flush().await;

                tokio::time::sleep(Duration::from_millis(1200)).await;
                let ev2 = b"data: event-2\n\n";
                let chunk2 = format!("{:x}\r\n", ev2.len());
                let _ = sock.write_all(chunk2.as_bytes()).await;
                let _ = sock.write_all(ev2).await;
                let _ = sock.write_all(b"\r\n0\r\n\r\n").await;
                let _ = sock.flush().await;
            }
        });

        let db = Arc::new(Database::connect_lazy_for_tests().expect("lazy db"));
        let engine = Arc::new(WafEngine::new(Arc::clone(&db), WafEngineConfig::default()));
        let router = Arc::new(HostRouter::new());
        let lbs = Arc::new(LoadBalancerRegistry::new());
        let conns = Arc::new(ConnectionRegistry::default());
        let store = crate::cert_index::CertStore::new();

        // Pick a free port for dynamic TLS.
        let probe = TcpListener::bind("127.0.0.1:0").await.expect("probe port");
        let tls_addr = probe.local_addr().expect("tls addr");
        drop(probe);

        let host_cfg = Arc::new(waf_common::HostConfig {
            code: "sse-site".to_owned(),
            host: "sse.test".to_owned(),
            port: tls_addr.port(),
            ssl: true,
            upstream_ssl: Some(false),
            guard_status: false,
            remote_host: "127.0.0.1".to_owned(),
            remote_port: up_addr.port(),
            remote_ip: Some("127.0.0.1".to_owned()),
            start_status: true,
            ..waf_common::HostConfig::default()
        });
        router.register(&host_cfg);

        let key_pair = rcgen::KeyPair::generate().expect("keypair");
        let params = rcgen::CertificateParams::new(vec!["sse.test".to_owned()]).expect("params");
        let cert = params.self_signed(&key_pair).expect("self-signed");
        let cert_pem = cert.pem();
        let candidate = crate::cert_index::CertCandidate {
            id: "store:sse".to_owned(),
            kind: crate::cert_index::SourceKind::Store,
            bind: Vec::new(),
            material: Ok((cert_pem.clone(), key_pair.serialize_pem())),
            pinned: false,
        };
        store.apply(
            &crate::cert_index::Gathered {
                candidates: vec![candidate],
                store_unavailable: None,
            },
            chrono::Utc::now(),
        );

        let mgr = Arc::new(DynamicListenerManager::new(
            Arc::clone(&store),
            Arc::clone(&router),
            Arc::clone(&engine),
            Arc::clone(&lbs),
            Arc::clone(&conns),
            Some(tls_addr),
            false,
            None,
            false,
            None,
        ));
        let snap = mgr.ensure_started().await;
        assert_eq!(snap.tls_status, ListenerStatus::Listening);

        let root_cert = reqwest::Certificate::from_pem(cert_pem.as_bytes()).expect("reqwest root cert");
        let client = reqwest::Client::builder()
            .add_root_certificate(root_cert)
            .resolve("sse.test", tls_addr)
            .build()
            .expect("client");

        let started = Instant::now();
        let mut resp = client
            .get(format!("https://sse.test:{}/events", tls_addr.port()))
            .send()
            .await
            .expect("sse send");
        assert_eq!(resp.status(), StatusCode::OK);
        let first_chunk = resp.chunk().await.expect("first chunk ok").expect("first chunk some");
        let first_event_elapsed = started.elapsed();
        assert!(
            String::from_utf8_lossy(&first_chunk).contains("event-1"),
            "expected event-1, got {:?}",
            String::from_utf8_lossy(&first_chunk)
        );
        assert!(
            first_event_elapsed < Duration::from_millis(500),
            "SSE first event arrived too late ({first_event_elapsed:?}), indicating full-body buffering"
        );
    }
}
