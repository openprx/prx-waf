//! HTTP/3 (QUIC) listener using `quinn` and `h3`.
//!
//! Runs alongside the Pingora-based HTTP/1.1+TLS listener.  Sends an
//! `Alt-Svc: h3=":443"; ma=86400` header via the existing proxy so that
//! QUIC-capable clients can upgrade.
//!
//! The listener accepts QUIC connections, decodes HTTP/3 requests, runs
//! them through the WAF engine (header **and** body phases, identical to the
//! HTTP/1.1 path), and forwards allowed requests to the **per-host** upstream
//! selected by the same [`HostRouter`] that Pingora uses.  Requests whose
//! authority matches no configured route are rejected (404) and never
//! forwarded — closing the H3 detection-bypass / SSRF surface (audit H-7).
//!
//! A site is served by the same runtime on every protocol: the backend pool
//! pick ([`crate::lb::LoadBalancer::pick`], strategies, health state and
//! resolved addresses), the response cache (one key space, so a page stored
//! over HTTP/1.1 is served over HTTP/3 and the other way round), the
//! response-phase detectors, the upstream timeouts and the request log line.
//! Where HTTP/3 differs, `docs/protocol-matrix.md` says so; the combinations
//! it lists as unsupported are refused at config load.
//!
//! "Authority" is deliberate: HTTP/3 has no `Host` *header*, it has an
//! `:authority` pseudo-header, and a compliant client sends only that.  See
//! [`crate::authority`] for how the two are reconciled — that resolver is
//! shared with the HTTP/1.1 and h2 paths so all three protocols answer "which
//! site is this?" the same way.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use anyhow::Context;
use bytes::{Buf, Bytes};
use tracing::{debug, info, warn};
use uuid::Uuid;

use waf_common::metrics::{self, BudgetEvent, HostSlot, RequestAction};
use waf_common::{DetectionResult, HostConfig, RequestCtx, WafAction, WafDecision};
use waf_engine::checks::ResponseCheckSet;
use waf_engine::{ContentInspectionState, WafEngine};

use crate::authority::{RouteAuthority, route_authority};
use crate::cache::{CacheGeneration, CacheKey, CachedResponse, ResponseCache, request_key_parts};
use crate::context::{
    BodyInspectionPolicy, BodyOverflowAction, BodyWindows, body_inspection_policy, fold_request_headers,
    joined_cookie_lines,
};
use crate::lb::{Backend, LoadBalancerRegistry};
use crate::log_excerpt::excerpt;
use crate::proxy::{cache_body_limit, is_uncacheable_header, request_action_of, storable_headers};
use crate::request_hygiene::{ForwardingHeaders, RequestHygiene, X_FORWARDED_FOR, X_FORWARDED_PROTO, X_REAL_IP};
use crate::response::{
    ResponseInspectMode, ResponseInspectionPolicy, ResponseInspector, fold_response_headers, gate as response_gate,
    response_inspection_policy,
};
use crate::router::HostRouter;
use crate::upstream_addr;
use crate::upstream_timeout::{UpstreamTimeouts, headers_are_streaming};

// ─── Limits ───────────────────────────────────────────────────────────────────

/// Absolute per-request body buffer ceiling for a single HTTP/3 request.
///
/// The H3 forwarder buffers the whole body before handing it to `reqwest`, so
/// an explicit hard cap is required to bound per-request memory regardless of
/// the configured inspection policy.  Requests exceeding this are rejected with
/// 413 rather than partially forwarded — a WAF must never relay unscanned
/// bytes.
///
/// The *inspection* ceiling is [`crate::context::BodyInspectionPolicy`], shared
/// with the HTTP/1.1 path, and defaults to the same 10 MiB so both protocols
/// behave identically out of the box.
const MAX_H3_REQUEST_BODY: usize = 10 * 1024 * 1024;

/// Longest h3 error text an HTTP/3 log line carries; longer text is cut on a
/// character boundary and marked. The texts h3 builds itself are short; the
/// cap bounds what a peer can put in the rest, such as the reason of a
/// transport-level close, and the stream-error reason that quotes a client's
/// field bytes is not logged at all ([`h3_resolve_error_text`]).
const MAX_H3_ERROR_LOG_TEXT: usize = 256;

// The listener needs the patched h3 0.0.8 in `vendor/h3` (see its README), which
// refuses a frame it must hold whole from the frame's declared length and
// discards frames of unknown type as they arrive. The constant exists only in
// that copy: a dependency change that drops the `[patch.crates-io]` entry, or
// moves h3-quinn to another h3, fails the build here instead of silently
// losing the bound.
const _: u32 = h3::VENDOR_FRAME_BOUND;

// ─── Alt-Svc header value ─────────────────────────────────────────────────────

/// Returns the `Alt-Svc` header value advertising HTTP/3 on the given port.
pub fn alt_svc_header(port: u16) -> String {
    format!("h3=\":{port}\"; ma=86400")
}

// ─── Upstream helpers ─────────────────────────────────────────────────────────

/// Scheme (`http`/`https`) to use when connecting to a host's upstream.
///
/// Delegates to [`HostConfig::upstream_uses_tls`], the same predicate
/// [`crate::proxy`] hands to `HttpPeer::new`, so the two protocols answer "is
/// the origin connection encrypted" from one place. Reading `host_config.ssl`
/// here directly is what let the site's own scheme decide the upstream's.
const fn upstream_scheme(host_config: &HostConfig) -> &'static str {
    if host_config.upstream_uses_tls() {
        "https"
    } else {
        "http"
    }
}

/// The absolute upstream URL for one request to `upstream`.
///
/// The host is the upstream's *name* (a pool member's `host`, or the site's
/// `remote_host`), as the Pingora path passes it as the TLS SNI, so an `https`
/// origin is verified against the same name on every protocol. The address
/// dialled is the one the pick resolved, through [`PinnedResolver`].
fn upstream_url(host_config: &HostConfig, upstream: &UpstreamChoice, path_and_query: &str) -> String {
    let host = match upstream_addr::ip_literal(&upstream.host) {
        Some(IpAddr::V6(v6)) => format!("[{v6}]"),
        Some(IpAddr::V4(v4)) => v4.to_string(),
        None => upstream.host.clone(),
    };
    format!(
        "{}://{}:{}{}",
        upstream_scheme(host_config),
        host,
        upstream.port,
        path_and_query
    )
}

/// The upstream one request goes to: a pool member or the site's single
/// upstream, with the address to dial.
struct UpstreamChoice {
    /// The name as configured (pool member `host`, or `remote_host`).
    host: String,
    port: u16,
    /// What `host` resolved to for this request.
    addr: SocketAddr,
    /// The pool member's Least-Connections slot, released when the request
    /// ends, however it ends. `None` for the single upstream.
    _slot: Option<ConnectionSlot>,
}

/// One active request on a pool member, for Least-Connections accounting.
///
/// The Pingora path acquires in `upstream_peer` and releases in `logging`;
/// HTTP/3 has no `logging` callback, so the release is a `Drop`.
struct ConnectionSlot(Backend);

impl ConnectionSlot {
    fn hold(backend: Backend) -> Self {
        backend.acquire_connection();
        Self(backend)
    }
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        self.0.release_connection();
    }
}

/// Pick the upstream for one request to `host_config`, exactly as the Pingora
/// path's `upstream_peer` does: the site's pool when it has one
/// ([`crate::lb::LoadBalancer::pick`]), else its single upstream, looked up
/// with [`upstream_addr::resolve`]. `None` when nothing resolves (reported,
/// rate-limited), which the caller answers 502 as Pingora does.
async fn choose_upstream(
    registry: &LoadBalancerRegistry,
    host_config: &HostConfig,
    client_ip: IpAddr,
) -> Option<UpstreamChoice> {
    if let Some(lb) = registry.get(&host_config.code) {
        if let Some((backend, addr)) = lb.pick(client_ip).await {
            return Some(UpstreamChoice {
                host: backend.host.clone(),
                port: backend.port,
                addr,
                _slot: Some(ConnectionSlot::hold(backend)),
            });
        }
        debug!(
            "Load balancer for host {} returned no backend; using single upstream",
            host_config.host
        );
    }
    let Some(addr) = upstream_addr::resolve(&host_config.remote_host, host_config.remote_port).await else {
        upstream_addr::report_unresolvable(&host_config.remote_host, "Upstream");
        return None;
    };
    Some(UpstreamChoice {
        host: host_config.remote_host.clone(),
        port: host_config.remote_port,
        addr,
        _slot: None,
    })
}

/// The DNS resolver of the forwarder's `reqwest` clients.
///
/// A name is answered with the address the pick last resolved it to, so the
/// connection goes to the member the pick chose (the Pingora path dials that
/// address directly). A name the pick has not resolved yet is looked up with
/// [`upstream_addr::resolve`], the Pingora path's lookup, never the system
/// resolver behind its back. One per QUIC connection, holding at most one entry
/// per upstream name its requests used.
#[derive(Default)]
struct PinnedResolver {
    pins: parking_lot::RwLock<HashMap<String, IpAddr>>,
}

impl PinnedResolver {
    fn pin(&self, host: &str, ip: IpAddr) {
        if upstream_addr::ip_literal(host).is_none() {
            self.pins.write().insert(host.to_ascii_lowercase(), ip);
        }
    }
}

impl reqwest::dns::Resolve for PinnedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_ascii_lowercase();
        let pinned = self.pins.read().get(&host).copied();
        Box::pin(async move {
            let ip = match pinned {
                Some(ip) => Some(ip),
                None => upstream_addr::resolve(&host, 0).await.map(|a| a.ip()),
            };
            ip.map_or_else(
                || Err(format!("upstream host {} does not resolve", excerpt(&host)).into()),
                |ip| {
                    let addrs: reqwest::dns::Addrs = Box::new(std::iter::once(SocketAddr::new(ip, 0)));
                    Ok(addrs)
                },
            )
        })
    }
}

/// Hop-by-hop headers (RFC 7230 §6.1) that must not cross a proxy boundary.
/// `content-length`/`host` are handled separately at each call site.
fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

// ─── Upstream clients ─────────────────────────────────────────────────────────

/// The `reqwest` clients this connection dials upstreams with.
///
/// `[proxy.upstream_timeouts]` reaches the H3 forwarder through
/// [`UpstreamTimeouts::apply_to_reqwest`]; see that method for the
/// stage-by-stage mapping and for the two places reqwest's semantics differ
/// from Pingora's.
///
/// There are two clients rather than one because `stream_exempt` is a
/// *per-request* decision while reqwest's read timeout is a *per-client*
/// setting (`ClientBuilder::read_timeout`; `RequestBuilder` offers only a total
/// deadline). The second client is built only when the exemption can actually
/// bite, so the default install still constructs exactly one client, as before.
struct UpstreamClients {
    /// Carries every configured bound. Used for all ordinary requests.
    bounded: reqwest::Client,
    /// `bounded` minus the read timeout, for requests that
    /// [`headers_are_streaming`] flags while `stream_exempt` is on.
    exempt: Option<reqwest::Client>,
    /// What both clients resolve upstream names with.
    resolver: Arc<PinnedResolver>,
}

impl UpstreamClients {
    /// Build the client(s) for one QUIC connection.
    ///
    /// `danger_accept_invalid_certs` only relaxes verification for `https`
    /// upstreams; `http` backends are unaffected.
    fn build(upstream_tls_verify: bool, timeouts: UpstreamTimeouts) -> reqwest::Result<Self> {
        // An origin's redirect is the client's to follow, never the WAF's: a
        // followed `Location` would make the gateway fetch whatever the origin
        // names, with the client's headers. Proxy variables in the environment
        // must not redirect origin traffic either.
        let resolver = Arc::new(PinnedResolver::default());
        let base = || {
            reqwest::Client::builder()
                .danger_accept_invalid_certs(!upstream_tls_verify)
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .dns_resolver(Arc::clone(&resolver))
        };

        let bounded = timeouts.apply_to_reqwest(base(), false).build()?;
        // Only worth a second client when an exemption would change something.
        let exempt = if timeouts.stream_exempt && timeouts.read.is_some() {
            Some(timeouts.apply_to_reqwest(base(), true).build()?)
        } else {
            None
        };

        Ok(Self {
            bounded,
            exempt,
            resolver,
        })
    }

    /// The client to use for a request with these headers.
    fn select(&self, headers: &http::HeaderMap) -> &reqwest::Client {
        match &self.exempt {
            Some(exempt) if headers_are_streaming(headers) => exempt,
            _ => &self.bounded,
        }
    }
}

// ─── TLS config builder ───────────────────────────────────────────────────────

/// Build a `rustls::ServerConfig` suitable for QUIC (ALPN "h3") that picks
/// its certificate per handshake from `certs`, the same certificate index the
/// TCP TLS listener serves ([`crate::cert_index::CertStore`]).
pub fn build_tls_config(certs: Arc<dyn rustls::server::ResolvesServerCert>) -> rustls::ServerConfig {
    let mut tls_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(certs);

    // 0-RTT is off. A replayed early-data request would reach the origin with
    // nothing in the WAF to detect the replay. QUIC allows only 0 or `u32::MAX`
    // here; 0 is also rustls' default, and quinn's `QuicServerConfig::try_from`
    // keeps whatever value it is given, so this line is what holds it off.
    tls_config.max_early_data_size = 0;
    tls_config.alpn_protocols = vec![b"h3".to_vec()];

    tls_config
}

// ─── HTTP/3 server ────────────────────────────────────────────────────────────

/// What every HTTP/3 request on a listener is served with.
///
/// Every field but the TLS certificate. [`Self::new`] gives the defaults the
/// Pingora path also starts from; `main` fills each field from the same
/// configuration the Pingora path reads.
#[derive(Clone)]
pub struct Http3Service {
    /// The WAF engine: header and body phases, as on HTTP/1.1.
    pub engine: Arc<WafEngine>,
    /// The live site table, the one `WafProxy` routes on.
    pub router: Arc<HostRouter>,
    /// Verify the certificate of an `https` upstream (`[http3]
    /// upstream_tls_verify`). Default `true`.
    pub upstream_tls_verify: bool,
    /// `[proxy] smuggling_detection`: log framing-header desync indicators.
    /// Default `true`.
    pub smuggling_detection: bool,
    /// The resolved `[proxy.upstream_timeouts]`, shared with the Pingora path.
    /// Unlimited by default, in which case the upstream clients are built
    /// exactly as they always were.
    pub upstream_timeouts: UpstreamTimeouts,
    /// The request head ceiling, counted as RFC 9114 section 4.2.2 counts it
    /// (name + value + 32 bytes per field), which is how RFC 9113 section
    /// 6.5.2 counts the HTTP/2 header list. `main` passes `[proxy.http2]
    /// max_header_list_size_bytes`, so both protocols share one knob. A larger
    /// head is answered 431 before any inspection or upstream call.
    ///
    /// The same value also bounds the declared length of every HTTP/3 frame h3
    /// must hold whole to parse it: a request's HEADERS and trailing HEADERS,
    /// and the frames of the control stream. A frame whose encoded length is
    /// over the limit plus 2 bytes (the QPACK prefix) is refused from its frame
    /// header, before its payload is received; a request head refused this way
    /// is answered the same 431. Frames of unknown type are discarded as they
    /// arrive, without being held. DATA is streamed and bounded by
    /// [`MAX_H3_REQUEST_BODY`]. The number of streams per connection and the
    /// QUIC flow-control windows are still quinn's defaults. Default 65 536.
    pub max_head_bytes: u32,
    /// The resolved `[proxy] forward_client_host_headers` and
    /// `request_content_encoding`, shared with the Pingora path: the
    /// forwarding headers the origin receives and whether an encoded request
    /// body is refused are the same on every protocol.
    pub request_hygiene: RequestHygiene,
    /// The backend pools, the registry `WafProxy::lb_registry` holds. A site
    /// with a pool is split across it as on HTTP/1.1 and h2. Empty by default.
    pub lb_registry: Arc<LoadBalancerRegistry>,
    /// The response cache `WafProxy::cache` holds; `None` when caching is off
    /// (the default).
    pub cache: Option<Arc<ResponseCache>>,
    /// The response-phase detectors `WafProxy::response_checks` holds. Empty
    /// by default, in which case no response is inspected.
    pub response_checks: Arc<ResponseCheckSet>,
    /// How responses are inspected: `PRXWAF_RESPONSE_INSPECT_*`, as on the
    /// Pingora path ([`response_inspection_policy`]).
    pub response_policy: ResponseInspectionPolicy,
    /// Optional reverse-tunnel registry for sites forwarding through a tunnel connector.
    pub tunnel_registry: Option<Arc<crate::tunnel::TunnelRegistry>>,
    /// Optional connection drain & long-lived limit tracker.
    pub connections: Option<Arc<crate::drain::ConnectionRegistry>>,
}

impl Http3Service {
    /// The defaults for `engine` and `router`.
    pub fn new(engine: Arc<WafEngine>, router: Arc<HostRouter>) -> Self {
        Self {
            engine,
            router,
            upstream_tls_verify: true,
            smuggling_detection: true,
            upstream_timeouts: UpstreamTimeouts::default(),
            max_head_bytes: 65_536,
            request_hygiene: RequestHygiene::default(),
            lb_registry: Arc::new(LoadBalancerRegistry::new()),
            cache: None,
            response_checks: Arc::new(ResponseCheckSet::new()),
            response_policy: *response_inspection_policy(),
            tunnel_registry: None,
            connections: None,
        }
    }
}

/// Start the HTTP/3 listener.  Runs until the process exits.
///
/// `certs` chooses the certificate for each handshake by SNI; `main` passes
/// the [`crate::cert_index::CertStore`] the TCP TLS listener serves, so both
/// present the same certificate for a name and a certificate update reaches
/// both at once.
///
/// Every request goes through the same WAF inspection pipeline and per-host
/// routing as HTTP/1.1 traffic handled by Pingora; see [`Http3Service`].
/// Maximum buffered upstream response size when pre-header inspection is active.
const MAX_H3_BUFFERED_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Explicit response buffering policy for HTTP/3 forwarding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseBufferPolicy {
    /// Forward headers immediately and stream body chunks incrementally (SSE and standard streams).
    StreamingWindow,
    /// Buffer up to `max_bytes` before headers so enforce-mode response rules can return 403 cleanly.
    BufferedBeforeHeaders { max_bytes: usize },
}

/// Start the HTTP/3 server on `listen_addr` using Quinn + h3.
pub async fn start_http3_server(
    listen_addr: SocketAddr,
    certs: Arc<dyn rustls::server::ResolvesServerCert>,
    service: Http3Service,
) -> anyhow::Result<()> {
    let timeouts = service.upstream_timeouts;
    if !timeouts.is_unlimited() {
        info!("HTTP/3 upstream timeouts: {}", timeouts.reqwest_summary());
    }

    let tls_config = build_tls_config(certs);
    let quic_config = quinn::crypto::rustls::QuicServerConfig::try_from(tls_config)
        .map_err(|e| anyhow::anyhow!("QUIC TLS config error: {e:?}"))?;
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_config));

    let endpoint = quinn::Endpoint::server(server_config, listen_addr).context("failed to bind QUIC endpoint")?;

    info!("HTTP/3 listener on {}", listen_addr);
    let drain_rx = service.connections.as_ref().map(|c| c.subscribe_drain());
    serve_http3_endpoint(endpoint, service, drain_rx).await;
    Ok(())
}

/// Serve an already-bound QUIC endpoint with optional graceful drain (`GOAWAY`).
pub async fn serve_http3_endpoint(
    endpoint: quinn::Endpoint,
    service: Http3Service,
    mut drain_rx: Option<tokio::sync::watch::Receiver<bool>>,
) {
    let service = Arc::new(service);
    loop {
        let incoming = match drain_rx.as_mut() {
            Some(rx) => {
                tokio::select! {
                    inc = endpoint.accept() => inc,
                    _ = rx.changed() => {
                        if *rx.borrow() {
                            info!("HTTP/3 listener received graceful drain signal; stopping accept");
                            break;
                        }
                        continue;
                    }
                }
            }
            None => endpoint.accept().await,
        };
        let Some(incoming) = incoming else {
            break;
        };
        let service = Arc::clone(&service);
        let conn_drain = drain_rx.clone();
        tokio::spawn(async move {
            let _conn_guard = if let Some(ref reg) = service.connections {
                match reg.try_acquire(crate::drain::ConnectionKind::Http3) {
                    Ok(g) => Some(g),
                    Err(reason) => {
                        debug!(?reason, "HTTP/3 connection rejected by drain/limit registry");
                        return;
                    }
                }
            } else {
                None
            };
            match incoming.await {
                Ok(conn) => {
                    if let Err(e) = handle_quic_connection(conn, service, conn_drain).await {
                        warn!("HTTP/3 connection error: {}", peer_error_text(&e));
                    }
                }
                Err(e) => warn!("QUIC accept error: {}", peer_error_text(&e)),
            }
        });
    }
    endpoint.wait_idle().await;
}

/// Handle a single QUIC connection — serve all HTTP/3 requests on it.
async fn handle_quic_connection(
    conn: quinn::Connection,
    service: Arc<Http3Service>,
    mut drain_rx: Option<tokio::sync::watch::Receiver<bool>>,
) -> anyhow::Result<()> {
    let peer = conn.remote_address();
    debug!(%peer, "HTTP/3 connection accepted");
    // The bare canonical address every other HTTP/3 refusal logs as `ip=`.
    let client_ip = waf_common::net::canonicalize_client_ip(peer.ip());

    let h3_conn = h3_quinn::Connection::new(conn);
    let mut server_conn: h3::server::Connection<_, bytes::Bytes> = h3::server::builder()
        .max_field_section_size(u64::from(service.max_head_bytes))
        .build(h3_conn)
        .await
        .context("h3 handshake failed")?;

    let clients = Arc::new(UpstreamClients::build(
        service.upstream_tls_verify,
        service.upstream_timeouts,
    )?);

    loop {
        let next = match drain_rx.as_mut() {
            Some(rx) => {
                tokio::select! {
                    res = server_conn.accept() => res,
                    _ = rx.changed() => {
                        if *rx.borrow() {
                            let _ = server_conn.shutdown(0).await;
                            break;
                        }
                        continue;
                    }
                }
            }
            None => server_conn.accept().await,
        };
        match next {
            Ok(Some(resolver)) => {
                let clients = Arc::clone(&clients);
                let service = Arc::clone(&service);
                let remote = peer;
                tokio::spawn(async move {
                    // h3 0.0.8: use resolver.resolve_request() to get (req, stream)
                    match resolver.resolve_request().await {
                        Ok((req, stream)) => {
                            if let Err(e) = handle_h3_request(req, stream, &clients, &service, remote).await {
                                warn!("HTTP/3 request error: {}", peer_error_text(&e));
                            }
                        }
                        Err(e) => warn!(
                            "H3 request resolve error: {}: ip={}",
                            h3_resolve_error_text(&e),
                            client_ip
                        ),
                    }
                });
            }
            Ok(None) => break,
            Err(e) => {
                warn!("HTTP/3 accept error: {}: ip={}", peer_error_text(&e), client_ip);
                break;
            }
        }
    }

    Ok(())
}

/// The text of a request resolve error for the log.
///
/// A stream error is logged by its code alone: for a malformed request h3's
/// reason quotes the offending field's name and value bytes, which are the
/// client's and can be anything it sent. The other errors print sizes, codes or
/// h3's own messages, through [`capped_log_text`] as a backstop.
fn h3_resolve_error_text(e: &h3::error::StreamError) -> String {
    match e {
        h3::error::StreamError::StreamError { code, .. } => format!("stream error {code:?}"),
        other => peer_error_text(other),
    }
}

/// An error's text for one log line, through [`capped_log_text`] at
/// [`MAX_H3_ERROR_LOG_TEXT`]. Every error from quinn, h3 or h3-quinn that the
/// listener logs goes through here: quinn's `Display` for a closed connection
/// writes the peer's `CONNECTION_CLOSE` reason verbatim, and h3 and anyhow pass
/// that text on, so it can carry any bytes the peer chose.
fn peer_error_text(e: &dyn std::fmt::Display) -> String {
    capped_log_text(&e.to_string(), MAX_H3_ERROR_LOG_TEXT)
}

/// `text` for one log line: control characters escaped, so a peer's text
/// cannot start a line of its own, then cut to at most `max` bytes on a
/// character boundary, with a marker when anything was cut.
fn capped_log_text(text: &str, max: usize) -> String {
    let mut out = String::with_capacity(text.len().min(max));
    for c in text.chars() {
        if out.len() > max {
            break;
        }
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    if out.len() > max {
        out.truncate(out.floor_char_boundary(max));
        out.push_str("…(truncated)");
    }
    out
}

// ─── RED accounting ───────────────────────────────────────────────────────────

/// What one finished HTTP/3 request contributes to the RED metrics.
///
/// The HTTP/1.1 path stashes exactly these three values on `GatewayCtx` and
/// reads them back in Pingora's `logging()` callback, which runs once on every
/// completion path and is therefore the only place a per-request counter can be
/// bumped exactly once (`crate::proxy`). HTTP/3 has no such callback: the
/// forwarder does not run under Pingora at all, so there is no equivalent
/// position to record from. [`handle_h3_request`] is the stand-in — it wraps the
/// handler proper, which cannot return without passing back through it — and
/// this struct is the stand-in for the context the handler writes its verdict
/// into on the way out.
///
/// Recording at the refusal sites instead would over-count for the same reason
/// it does on HTTP/1.1: a request is decided in the header phase and again per
/// body window.
#[derive(Default)]
struct H3Outcome {
    /// Interned `host` label. Left at the `__other__` fold for a request
    /// refused before an authority was resolved, which is where the HTTP/1.1
    /// path leaves its own pre-routing refusals.
    host: HostSlot,
    /// The WAF's decision. `None` means nothing refused the request and reads
    /// as `action="allow"`, matching the HTTP/1.1 default.
    action: Option<RequestAction>,
    /// The status actually written downstream — not the one this handler
    /// intended — so an upstream 502 and a WAF 403 stay distinguishable. `None`
    /// when no response header ever went out, which is what
    /// `Session::response_written()` reports on the HTTP/1.1 path.
    status: Option<u16>,
    /// `method host path` of a routed request, for the `Request completed`
    /// line the Pingora path writes in `logging`.
    request_line: Option<String>,
    /// The upstream address dialled, when one was.
    upstream: Option<SocketAddr>,
}

/// Send a simple (self-generated) HTTP/3 response with a body and finish the
/// stream.  Used for WAF blocks, routing errors and oversized-body rejections.
///
/// Records the status into `outcome` only once the header has actually gone out,
/// so a stream that dies mid-response contributes a request and a duration but
/// no response — the same asymmetry the HTTP/1.1 path has.
async fn respond_simple<C>(
    stream: &mut h3::server::RequestStream<C, Bytes>,
    status: http::StatusCode,
    content_type: &str,
    body: Bytes,
    outcome: &mut H3Outcome,
) -> anyhow::Result<()>
where
    C: h3::quic::BidiStream<Bytes>,
{
    respond_with_headers(stream, status, content_type, &[], body, outcome).await
}

/// [`respond_simple`] with `extra` response headers.
async fn respond_with_headers<C>(
    stream: &mut h3::server::RequestStream<C, Bytes>,
    status: http::StatusCode,
    content_type: &str,
    extra: &[(http::HeaderName, &'static str)],
    body: Bytes,
    outcome: &mut H3Outcome,
) -> anyhow::Result<()>
where
    C: h3::quic::BidiStream<Bytes>,
{
    let mut builder = http::Response::builder()
        .status(status)
        .header("content-length", body.len().to_string())
        .header("content-type", content_type)
        .header("server", "prx-waf/h3");
    for (name, value) in extra {
        builder = builder.header(name, *value);
    }
    let response = builder
        .body(())
        .map_err(|e| anyhow::anyhow!("failed to build H3 response: {e}"))?;

    stream.send_response(response).await.context("h3 send_response")?;
    outcome.status = Some(status.as_u16());
    if !body.is_empty() {
        stream.send_data(body).await.context("h3 send_data")?;
    }
    stream.finish().await.context("h3 finish")?;
    Ok(())
}

/// Serve one HTTP/3 request and record it on the RED metrics exactly once.
///
/// This is the HTTP/3 counterpart of Pingora's `logging()` callback and exists
/// for the same reason: [`serve_h3_request`] has a dozen return paths — three
/// refusals before an authority is even settled on, two more from routing, two
/// 413s, a WAF block and a WAF redirect in each of the two inspection phases,
/// two upstream failures, the normal relay, and any `?` on the QUIC stream — and
/// every one of them has to contribute one `prxwaf_requests_total`, one duration
/// observation and at most one `prxwaf_responses_total`. Wrapping is the only
/// structure that gets that for free; a counter at each site would be a dozen
/// places to forget one.
///
/// The clock starts before routing, so the histogram covers refusals rather than
/// only the requests that reached an upstream — as it does on HTTP/1.1.
///
/// Neither protocol adds a `proto` label. See `docs/metrics.md`.
async fn handle_h3_request<C>(
    req: http::Request<()>,
    stream: h3::server::RequestStream<C, Bytes>,
    clients: &UpstreamClients,
    service: &Http3Service,
    peer: SocketAddr,
) -> anyhow::Result<()>
where
    C: h3::quic::BidiStream<Bytes>,
{
    // `enabled()` gates the clock read itself: with metrics off this is one
    // `OnceLock` load and no `clock_gettime`, per request.
    let started = metrics::enabled().then(std::time::Instant::now);
    let mut outcome = H3Outcome::default();

    let result = serve_h3_request(req, stream, clients, service, peer, &mut outcome).await;

    // Recorded on the error path too: a request whose QUIC stream broke still
    // happened, and dropping it would make the request count disagree with the
    // duration count under exactly the conditions worth alerting on.
    record_h3_outcome(&outcome, started);
    if let Some(line) = &outcome.request_line {
        debug!(
            "Request completed: {line} → upstream={}",
            outcome.upstream.map_or_else(|| "unknown".to_owned(), |a| a.to_string())
        );
    }

    result
}

/// Translate one finished request's [`H3Outcome`] into the three RED series.
///
/// Split out from [`handle_h3_request`] because it is the half that can be
/// driven in a unit test: `h3::server::RequestStream` has no public constructor,
/// so the handler itself is only reachable over a real QUIC connection (see
/// `tests/e2e-http3-red-metrics.sh`), while this arithmetic — the `allow`
/// default, the response series existing only when a header went out, the shared
/// host table — is exactly where a divergence from HTTP/1.1 would hide.
fn record_h3_outcome(outcome: &H3Outcome, started: Option<std::time::Instant>) {
    let action = outcome.action.unwrap_or(RequestAction::Allow);
    metrics::record_traffic_completion(
        "",
        action,
        metrics::TrafficProtocol::Http3,
        outcome.status,
        false,
        outcome.status.is_none(),
    );
    if !metrics::enabled() {
        return;
    }
    metrics::record_request(outcome.host, action);
    if let Some(status) = outcome.status {
        metrics::record_response(outcome.host, status);
    }
    if let Some(started) = started {
        metrics::record_request_duration(outcome.host, started.elapsed());
    }
}

/// Handle one HTTP/3 request: route → WAF (header + body) → forward → relay.
///
/// Mirrors the HTTP/1.1 pipeline in `proxy.rs`:
///   1. Resolve the request authority ([`route_authority`]) via the router;
///      unknown authority → 404 (no forward).  Administratively closed host →
///      503.
///   2. WAF header-phase inspection ([`WafEngine::inspect`]).
///   3. Read the request body (bounded) and run body-phase inspection
///      ([`WafEngine::inspect_body`]).
///   4. Forward the request (original headers + body) to the per-host upstream
///      and relay the upstream status / headers / body back to the client.
///
/// Writes its verdict into `outcome` as it goes; [`handle_h3_request`] turns
/// that into the metrics after this returns, however it returns.
async fn serve_h3_request<C>(
    req: http::Request<()>,
    mut stream: h3::server::RequestStream<C, Bytes>,
    clients: &UpstreamClients,
    service: &Http3Service,
    peer: SocketAddr,
    outcome: &mut H3Outcome,
) -> anyhow::Result<()>
where
    C: h3::quic::BidiStream<Bytes>,
{
    // ── Normalization boundary for the HTTP/3 data plane ─────────────────────
    // The QUIC listener has the same dual-stack behaviour as the TCP one: bound
    // to `[::]`, an IPv4 client's `remote_address()` comes back as
    // `::ffff:a.b.c.d`. Fold it once, here, and use `client_ip` from this point
    // on instead of `peer.ip()` — see `waf_common::net` for the invariant.
    // H3 has no X-Forwarded-For path, so unlike the HTTP/1.1 + HTTP/2 plane the
    // socket peer is the only source an address can arrive from.
    let client_ip = waf_common::net::canonicalize_client_ip(peer.ip());

    let (parts, ()) = req.into_parts();
    let path_and_query = parts.uri.path_and_query().map_or("/", |p| p.as_str()).to_string();
    let path = parts.uri.path().to_string();
    let query = parts.uri.query().unwrap_or("").to_string();
    let method = parts.method.to_string();

    // ── Health check endpoint (host-independent), as on HTTP/1.1 and h2 ─────
    if parts.method == http::Method::GET && path == "/health" {
        return respond_simple(
            &mut stream,
            http::StatusCode::OK,
            "text/plain; charset=utf-8",
            Bytes::new(),
            outcome,
        )
        .await;
    }

    // ── Backslash in the `:path` path ────────────────────────────────────────
    // The forwarder rebuilds the target as a URL string and reqwest's parser
    // turns `\` into `/` after inspection, so `/\admin` would reach the origin
    // as `//admin` having passed a `/admin` rule (some origins fold `\` too).
    // Refused before routing and before any upstream call. Only the path: a
    // backslash in the query is not rewritten and HTTP/1.1 and HTTP/2 accept it.
    // No authority has been settled on, so this lands on `__other__` like the
    // other pre-routing refusals.
    if path.contains('\\') {
        outcome.action = Some(RequestAction::Block);
        warn!(
            "Rejecting H3 request with a backslash in the :path path: ip={}",
            client_ip
        );
        return respond_simple(
            &mut stream,
            http::StatusCode::BAD_REQUEST,
            "text/plain; charset=utf-8",
            Bytes::from_static(b"Bad Request"),
            outcome,
        )
        .await;
    }

    // ── Header folding (identical semantics to the HTTP/1.1 path) ────────────
    // Repeated header names are folded into one RFC-shaped value so the
    // detectors see every value, and the two abuse cases folding cannot
    // represent faithfully are refused outright.
    let folded = fold_request_headers(&parts.headers);
    if folded.duplicate_host {
        // Refused before `route_authority`, which compares `:authority` with
        // the first `Host` line only — as does the `h3` decoder.
        // No authority has been settled on, so this lands on `__other__`, which
        // is where the HTTP/1.1 path leaves the same refusal.
        outcome.action = Some(RequestAction::Block);
        warn!("Rejecting H3 request with duplicate Host headers: ip={}", client_ip);
        return respond_simple(
            &mut stream,
            http::StatusCode::BAD_REQUEST,
            "text/plain; charset=utf-8",
            Bytes::from_static(b"Bad Request"),
            outcome,
        )
        .await;
    }
    if let Some(name) = &folded.overflow {
        outcome.action = Some(RequestAction::Block);
        warn!(
            "Rejecting H3 request: header '{}' exceeds the fold limits: ip={}",
            excerpt(name),
            client_ip
        );
        return respond_simple(
            &mut stream,
            http::StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "text/plain; charset=utf-8",
            Bytes::from_static(b"Request Header Fields Too Large"),
            outcome,
        )
        .await;
    }
    let mut headers = folded.headers;

    // ── Routing authority (`:authority`, not a `Host` header) ────────────────
    let authority = match route_authority(&parts.uri, &parts.headers) {
        RouteAuthority::Found(a) => a,
        RouteAuthority::Contradicted => {
            // Deliberately not attributed to either candidate: the request is
            // refused precisely because which host it addressed is unknowable,
            // and interning one of the two would put a name on the wrong site's
            // block rate.
            outcome.action = Some(RequestAction::Block);
            warn!(
                "Rejecting H3 request whose Host disagrees with :authority: ip={}",
                client_ip
            );
            return respond_simple(
                &mut stream,
                http::StatusCode::BAD_REQUEST,
                "text/plain; charset=utf-8",
                Bytes::from_static(b"Bad Request"),
                outcome,
            )
            .await;
        }
        // Unroutable. Fall through to the router with an empty authority so
        // this lands on exactly the same 404 as an unknown host — never a
        // default config, never a forward.
        RouteAuthority::Missing => "",
    };

    // The detectors must not see a different request depending on the wire
    // protocol: a rule that matches on the `Host` header has to fire on HTTP/3
    // too, where the same value arrives as `:authority`. `entry` rather than
    // `insert` so a client-sent `Host` — already proven byte-equal to
    // `:authority` above — is preserved exactly as it was received.
    if !authority.is_empty() {
        headers
            .entry("host".to_string())
            .or_insert_with(|| authority.to_string());
    }

    // ── Host routing (matches proxy.rs; no default-config fall-through) ──────
    let Some(host_config) = service.router.resolve(authority) else {
        // Unknown authority: previously this path built a default HostConfig
        // and forwarded anyway (audit H-7). Now unrouted traffic is refused and
        // never reaches an upstream.
        //
        // Counted as a block, as on HTTP/1.1: the WAF refused it and nothing
        // reached an upstream. `prxwaf_responses_total{status="4xx"}` carries
        // the 404 itself, which is what separates "refused by routing" from
        // "refused by detection".
        //
        // Attributed to the fixed `__unrouted__` label, as on HTTP/1.1, never
        // to the authority the client sent: that is the client's choice, and
        // interning it would let any client name a series or use up the
        // bounded host slots.
        outcome.host = HostSlot::UNROUTED;
        outcome.action = Some(RequestAction::Block);
        warn!("No H3 route found for authority: {}", excerpt(authority));
        return respond_simple(
            &mut stream,
            http::StatusCode::NOT_FOUND,
            "text/plain; charset=utf-8",
            Bytes::from_static(b"Not Found"),
            outcome,
        )
        .await;
    };

    // Intern the host label once, from the configured host this request routed
    // to, exactly as the HTTP/1.1 path does. HTTP/3 shares the one bounded
    // table, so `max_host_labels` governs both protocols.
    outcome.host = metrics::resolve_host(&host_config);

    // ── HTTP request-smuggling structural detection (shadow / log-only) ──────
    // The CL/TE desync primitives are HTTP/1.1-specific: HTTP/3 carries body
    // length via its own frame layer and forbids the `Transfer-Encoding` and
    // connection-specific headers at the protocol level (the `h3`/`http` stack
    // enforces this). The same structural detector is still applied here for
    // defence in depth — a duplicate/obfuscated framing header that somehow
    // survives into the parsed map is logged. In practice h3 requests rarely
    // trip it; the check is cheap and log-only, and never alters routing.
    if service.smuggling_detection {
        let findings = crate::smuggling::detect(&parts.headers);
        if !findings.is_empty() {
            crate::smuggling::log_findings(&findings, client_ip, authority, &path);
        }
    }

    // Administratively closed site → 503.
    if !host_config.start_status {
        outcome.action = Some(RequestAction::Block);
        warn!("H3 site closed for authority: {}", excerpt(authority));
        return respond_simple(
            &mut stream,
            http::StatusCode::SERVICE_UNAVAILABLE,
            "text/plain; charset=utf-8",
            Bytes::from_static(b"Service Unavailable"),
            outcome,
        )
        .await;
    }

    let content_length = headers
        .get("content-length")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);

    // Build RequestCtx for WAF inspection.
    let mut request_ctx = RequestCtx {
        req_id: Uuid::new_v4().to_string(),
        client_ip,
        client_port: peer.port(),
        method,
        host: host_config.host.clone(),
        port: host_config.port,
        path,
        query,
        headers,
        body_preview: Bytes::new(),
        content_length,
        is_tls: true, // QUIC is always encrypted
        host_config: Arc::clone(&host_config),
        geo: None,
    };
    outcome.request_line = Some(format!(
        "{} {} {}",
        request_ctx.method,
        request_ctx.host,
        excerpt(&request_ctx.path)
    ));

    // For interactive challenge verification POSTs with a body, read the
    // bounded form body before header-phase inspection so tokens stay out of
    // the URL query string.
    if request_ctx.path == waf_common::challenge::CHALLENGE_PATH
        && request_ctx.method.eq_ignore_ascii_case("POST")
        && (request_ctx.content_length > 0 || request_ctx.headers.contains_key("transfer-encoding"))
    {
        const MAX_CHALLENGE_BODY: usize = 4096;
        let mut body_buf = Vec::new();
        while body_buf.len() < MAX_CHALLENGE_BODY {
            match tokio::time::timeout(std::time::Duration::from_secs(2), stream.recv_data()).await {
                Ok(Ok(Some(mut chunk))) => {
                    use bytes::Buf as _;
                    while chunk.has_remaining() && body_buf.len() < MAX_CHALLENGE_BODY {
                        let slice = chunk.chunk();
                        let take = slice.len().min(MAX_CHALLENGE_BODY.saturating_sub(body_buf.len()));
                        if let Some(bytes) = slice.get(..take) {
                            body_buf.extend_from_slice(bytes);
                        }
                        chunk.advance(take);
                    }
                    if request_ctx.content_length > 0
                        && u64::try_from(body_buf.len()).unwrap_or(u64::MAX) >= request_ctx.content_length
                    {
                        break;
                    }
                }
                _ => break,
            }
        }
        if !body_buf.is_empty() {
            request_ctx.body_preview = Bytes::from(body_buf);
        }
    }

    // ── WAF header-phase inspection ─────────────────────────────────────────
    // HTTP/3 has no GatewayCtx, so the Lane 2 budget lives in a local instance
    // reused across the header and body phases (plan §12.3).
    let engine = &service.engine;
    let mut content_inspection = engine.new_content_inspection_state();
    let decision = engine
        .inspect_with_state(&mut request_ctx, &mut content_inspection)
        .await;
    // Recorded even when the decision allows: `log_only` is an allow for the
    // request and a detection for the operator, and conflating the two is what
    // makes a shadow rollout unreadable. `request_action_of` is the HTTP/1.1
    // mapping, imported rather than restated.
    if let Some(action) = request_action_of(&decision.action) {
        outcome.action = Some(action);
    }
    if !decision.is_allowed()
        && let Some(handled) = respond_waf_action(&mut stream, &decision.action, &request_ctx, outcome).await?
    {
        return handled;
    }

    // ── Request body content coding (MF-21), as on HTTP/1.1 ─────────────────
    // Refused after the header phase and before a byte of the body is read:
    // the detectors would read the encoded bytes while an origin that decodes
    // request bodies acts on the plain text.
    if service.request_hygiene.refuses_body_coding(&parts.headers) {
        outcome.action = Some(RequestAction::Block);
        warn!(
            action = RequestAction::Block.label(),
            "Refusing an H3 request body in a content coding the detectors cannot read: ip={} path={} host={}",
            request_ctx.client_ip,
            excerpt(&request_ctx.path),
            request_ctx.host,
        );
        return respond_with_headers(
            &mut stream,
            http::StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "text/plain; charset=utf-8",
            &[(http::header::ACCEPT_ENCODING, "identity")],
            Bytes::from_static(b"Unsupported Media Type"),
            outcome,
        )
        .await;
    }

    // ── Read the request body (bounded) ─────────────────────────────────────
    let mut body_buf: Vec<u8> = Vec::new();
    let mut too_large = false;
    loop {
        let chunk = stream.recv_data().await.context("reading H3 request body")?;
        let Some(mut buf) = chunk else { break };
        while buf.has_remaining() {
            let slice = buf.chunk();
            let n = slice.len();
            if body_buf.len() + n > MAX_H3_REQUEST_BODY {
                too_large = true;
                break;
            }
            body_buf.extend_from_slice(slice);
            buf.advance(n);
        }
        if too_large {
            break;
        }
    }

    if too_large {
        metrics::record_budget_event(metrics::BudgetEvent::Http3BodyRejected);
        // A refusal, so a block — the same label the HTTP/1.1 path puts on its
        // own over-ceiling body rejection.
        outcome.action = Some(RequestAction::Block);
        warn!(
            "H3 request body exceeds {} byte limit: ip={} host={}",
            MAX_H3_REQUEST_BODY, request_ctx.client_ip, request_ctx.host,
        );
        return respond_simple(
            &mut stream,
            http::StatusCode::PAYLOAD_TOO_LARGE,
            "text/plain; charset=utf-8",
            Bytes::from_static(b"Payload Too Large"),
            outcome,
        )
        .await;
    }

    // ── WAF body-phase inspection ───────────────────────────────────────────
    // The whole buffered body is scanned in overlapping windows — the same
    // window size, overlap and inspected-byte ceiling the HTTP/1.1 path uses —
    // so padding the front of the body with harmless bytes cannot push the
    // payload past the scanner on either protocol.
    if !body_buf.is_empty() {
        let policy = body_inspection_policy();
        let ceiling = policy.max_total_bytes;
        if ceiling > 0 && body_buf.len() > ceiling {
            if policy.overflow == BodyOverflowAction::Reject {
                outcome.action = Some(RequestAction::Block);
                warn!(
                    "H3 request body ({} bytes) exceeds the {ceiling} byte inspection ceiling: ip={} host={}",
                    body_buf.len(),
                    request_ctx.client_ip,
                    request_ctx.host,
                );
                return respond_simple(
                    &mut stream,
                    http::StatusCode::PAYLOAD_TOO_LARGE,
                    "text/plain; charset=utf-8",
                    Bytes::from_static(b"Payload Too Large"),
                    outcome,
                )
                .await;
            }
            warn!(
                "H3 request body ({} bytes) exceeds the {ceiling} byte inspection ceiling; the remainder is forwarded \
                 UNINSPECTED (PRXWAF_BODY_INSPECT_OVERFLOW=log): ip={} host={}",
                body_buf.len(),
                request_ctx.client_ip,
                request_ctx.host,
            );
        }

        request_ctx.content_length = body_buf.len() as u64;
        let inspect_len = if ceiling > 0 {
            body_buf.len().min(ceiling)
        } else {
            body_buf.len()
        };
        let inspectable = body_buf.get(..inspect_len).unwrap_or(&body_buf);

        let refusal = inspect_buffered_body(
            engine,
            &mut request_ctx,
            &mut content_inspection,
            inspectable,
            policy,
            &mut outcome.action,
        )
        .await;
        if let Some(decision) = refusal
            && let Some(handled) = respond_waf_action(&mut stream, &decision.action, &request_ctx, outcome).await?
        {
            return handled;
        }
    }

    // ── API contract: the complete body (C02) ───────────────────────────────
    // The same end-of-body validation the HTTP/1.1 and h2 path runs, over
    // the whole buffered body (an empty one included, so a required body
    // that is missing is seen).
    if content_inspection.api_body_pending() {
        let total = u64::try_from(body_buf.len()).unwrap_or(u64::MAX);
        let decision = engine.finish_body(&request_ctx, &mut content_inspection, total);
        if let Some(recorded) = request_action_of(&decision.action) {
            outcome.action = Some(recorded);
        }
        if !decision.is_allowed()
            && let Some(handled) = respond_waf_action(&mut stream, &decision.action, &request_ctx, outcome).await?
        {
            return handled;
        }
    }

    // ── Response cache lookup ───────────────────────────────────────────────
    // After every detection, as on the Pingora path: a hit still had to pass
    // them, it only skips the upstream. A request that sent a body bypasses
    // the cache, which is what the Pingora path decides from its framing.
    let cache_key = match &service.cache {
        Some(cache) if body_buf.is_empty() => h3_cache_key(service, cache, &host_config, authority, &parts),
        _ => None,
    };
    let cache_generation = match (&service.cache, &cache_key) {
        (Some(cache), Some(key)) => Some(cache.snapshot_generation(key)),
        _ => None,
    };
    if let (Some(cache), Some(key)) = (&service.cache, &cache_key)
        && let Some(hit) = cache.get(key).await
    {
        return respond_cached(&mut stream, &hit, outcome).await;
    }

    // ── Site-bound reverse tunnel forwarding (after WAF inspection) ─────────
    if let Some(tunnels) = &service.tunnel_registry {
        let fwd_headers: Vec<(String, String)> = request_ctx
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let tunnel_req = crate::tunnel::TunnelHttpRequest::from_parts(
            request_ctx.req_id.clone(),
            request_ctx.method.clone(),
            path_and_query.clone(),
            fwd_headers,
            &body_buf,
        );
        if let Some(tunnel_result) = tunnels.forward_for_host(&host_config.code, tunnel_req).await {
            match tunnel_result {
                Ok(resp) => {
                    let status = http::StatusCode::from_u16(resp.status).unwrap_or(http::StatusCode::BAD_GATEWAY);
                    let resp_body = resp.decode_body().unwrap_or_default();
                    let mut builder = http::Response::builder()
                        .status(status)
                        .header("content-length", resp_body.len().to_string())
                        .header("x-prx-tunnel", "forwarded");
                    for (name, value) in &resp.headers {
                        if is_hop_by_hop(name) || name.eq_ignore_ascii_case("content-length") {
                            continue;
                        }
                        builder = builder.header(name.as_str(), value.as_str());
                    }
                    let response = builder
                        .body(())
                        .map_err(|e| anyhow::anyhow!("failed to build H3 tunnel response: {e}"))?;
                    stream.send_response(response).await.context("h3 send_response")?;
                    outcome.status = Some(status.as_u16());
                    if !resp_body.is_empty() {
                        stream.send_data(Bytes::from(resp_body)).await.context("h3 send_data")?;
                    }
                    stream.finish().await.context("h3 finish")?;
                    return Ok(());
                }
                Err(err) => {
                    let status = match err {
                        crate::tunnel::TunnelForwardError::Timeout => http::StatusCode::GATEWAY_TIMEOUT,
                        crate::tunnel::TunnelForwardError::Overloaded => http::StatusCode::TOO_MANY_REQUESTS,
                        _ => http::StatusCode::SERVICE_UNAVAILABLE,
                    };
                    return respond_simple(
                        &mut stream,
                        status,
                        "text/plain; charset=utf-8",
                        Bytes::from(err.to_string()),
                        outcome,
                    )
                    .await;
                }
            }
        }
    }

    // ── Forward the request to the per-host upstream ────────────────────────
    let Some(upstream) = choose_upstream(&service.lb_registry, &host_config, client_ip).await else {
        // As on the Pingora path: a 502, and the decision stands as an allow.
        return respond_simple(
            &mut stream,
            http::StatusCode::BAD_GATEWAY,
            "text/plain; charset=utf-8",
            Bytes::from_static(b"Bad Gateway"),
            outcome,
        )
        .await;
    };
    clients.resolver.pin(&upstream.host, upstream.addr.ip());
    outcome.upstream = Some(upstream.addr);
    let target = upstream_url(&host_config, &upstream, &path_and_query);
    debug!(method = %request_ctx.method, %target, addr = %upstream.addr, "HTTP/3 → upstream");

    let method = reqwest::Method::from_bytes(parts.method.as_str().as_bytes()).context("invalid H3 method")?;
    let mut req_builder = clients.select(&parts.headers).request(method, &target);
    // Several `Cookie` fields reach the origin as the one line the detectors
    // inspected (`joined_cookie_lines`).
    let cookie = joined_cookie_lines(&parts.headers);
    for (name, value) in &parts.headers {
        let key = name.as_str();
        // Skip hop-by-hop headers and content-length (reqwest sets it from the
        // body). `host` is re-derived below from the routed authority. The
        // client's forwarding headers are replaced below, and its routing
        // headers are dropped unless `[proxy] forward_client_host_headers`
        // (MF-17, D-8; `crate::request_hygiene`). Joined `Cookie` lines are
        // sent once, below.
        if is_hop_by_hop(key)
            || key.eq_ignore_ascii_case("content-length")
            || key.eq_ignore_ascii_case("host")
            || service.request_hygiene.drops(key)
            || (cookie.is_some() && *name == http::header::COOKIE)
        {
            continue;
        }
        req_builder = req_builder.header(key, value.as_bytes());
    }
    if let Some(cookie) = cookie {
        req_builder = req_builder.header(http::header::COOKIE, cookie);
    }
    // HTTP/3 takes the client address from the QUIC peer alone and honours
    // no `X-Forwarded-For`, so the peer is never a trusted proxy here and
    // nothing the client sent is kept; the connection is always encrypted.
    let forwarding = ForwardingHeaders::new(&parts.headers, client_ip, client_ip, false, true);
    req_builder = req_builder
        .header(X_FORWARDED_FOR, forwarding.x_forwarded_for)
        .header(X_REAL_IP, forwarding.x_real_ip)
        .header(X_FORWARDED_PROTO, forwarding.x_forwarded_proto);
    // Name the origin's vhost with the authority this request was routed on.
    // A compliant HTTP/3 client sends no Host line, so left alone reqwest
    // derives one from the *upstream* address and a name-based origin serves
    // the wrong site. Deriving it from the routed authority also makes the two
    // impossible to disagree: whatever vhost the origin picks is the one whose
    // policy the WAF just applied. The value is either a parsed
    // `http::uri::Authority` or a `HeaderValue` the client already sent, so it
    // cannot carry a control character into the upstream request.
    if !authority.is_empty() {
        match http::HeaderValue::from_str(authority) {
            Ok(value) => req_builder = req_builder.header(http::header::HOST, value),
            // Unreachable for anything h3 decoded — an authority holds no
            // character a header value forbids. Record it instead of letting
            // reqwest quietly substitute the backend address.
            Err(e) => warn!(
                "H3 authority '{}' is not a representable Host value: {e}",
                excerpt(authority)
            ),
        }
    }
    if !body_buf.is_empty() {
        req_builder = req_builder.body(body_buf);
    }

    let resp = match req_builder.send().await {
        Ok(r) => r,
        Err(e) => {
            // The decision stands as an allow: the WAF let this through and the
            // upstream failed. `prxwaf_responses_total{status="5xx"}` carries
            // the 502, and the pair of series is what tells the two apart.
            log_upstream_failure(e, &request_ctx.host, &target, "request");
            return respond_simple(
                &mut stream,
                http::StatusCode::BAD_GATEWAY,
                "text/plain; charset=utf-8",
                Bytes::from_static(b"Bad Gateway"),
                outcome,
            )
            .await;
        }
    };

    // ── Relay the upstream response (status + headers + body) ───────────────
    let status = http::StatusCode::from_u16(resp.status().as_u16()).context("invalid upstream status")?;
    let upstream_headers = resp.headers().clone();
    let is_sse = upstream_headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("text/event-stream"));
    let has_response_checks = !service.response_checks.is_empty();
    let buffer_policy = if is_sse || !has_response_checks {
        ResponseBufferPolicy::StreamingWindow
    } else {
        ResponseBufferPolicy::BufferedBeforeHeaders {
            max_bytes: MAX_H3_BUFFERED_RESPONSE_BYTES,
        }
    };
    let write_timeout = service.upstream_timeouts.write;

    match buffer_policy {
        ResponseBufferPolicy::StreamingWindow => {
            let mut builder = http::Response::builder().status(status);
            for (name, value) in &upstream_headers {
                let key = name.as_str();
                if is_hop_by_hop(key) {
                    continue;
                }
                builder = builder.header(key, value.as_bytes());
            }
            let response = builder
                .body(())
                .map_err(|e| anyhow::anyhow!("failed to build H3 streaming response: {e}"))?;
            stream.send_response(response).await.context("h3 send_response")?;
            outcome.status = Some(status.as_u16());

            let mut resp = resp;
            let mut cache_accum = if service.cache.is_some() && cache_key.is_some() && !is_sse {
                Some(bytes::BytesMut::new())
            } else {
                None
            };
            while let Some(chunk) = resp.chunk().await.transpose() {
                let chunk = match chunk {
                    Ok(c) => c,
                    Err(e) => {
                        log_upstream_failure(e, &request_ctx.host, &target, "streaming response body");
                        drop(upstream);
                        return Ok(());
                    }
                };
                if chunk.is_empty() {
                    continue;
                }
                if let Some(ref mut buf) = cache_accum {
                    if buf.len().saturating_add(chunk.len()) <= MAX_H3_BUFFERED_RESPONSE_BYTES {
                        buf.extend_from_slice(&chunk);
                    } else {
                        cache_accum = None;
                    }
                }
                let send_res = match write_timeout {
                    Some(limit) => tokio::time::timeout(limit, stream.send_data(chunk))
                        .await
                        .map_err(|_| anyhow::anyhow!("h3 response write timed out after {}ms", limit.as_millis()))?,
                    None => stream.send_data(chunk).await,
                };
                if let Err(e) = send_res {
                    // Client cancelled or reset the stream: drop upstream immediately.
                    debug!(error = %e, "H3 downstream stream closed; aborting upstream response");
                    drop(resp);
                    drop(upstream);
                    return Ok(());
                }
            }
            drop(upstream);
            stream.finish().await.context("h3 finish")?;

            if let (Some(cache), Some(key), Some(buf)) = (&service.cache, cache_key, cache_accum) {
                store_response(
                    cache,
                    key,
                    cache_generation,
                    status.as_u16(),
                    &upstream_headers,
                    buf.freeze(),
                )
                .await;
            }
            Ok(())
        }
        ResponseBufferPolicy::BufferedBeforeHeaders { max_bytes } => {
            let mut resp = resp;
            let mut body_buf = bytes::BytesMut::new();
            while let Some(chunk_res) = resp.chunk().await.transpose() {
                let chunk = match chunk_res {
                    Ok(c) => c,
                    Err(e) => {
                        log_upstream_failure(e, &request_ctx.host, &target, "response body");
                        drop(upstream);
                        return respond_simple(
                            &mut stream,
                            http::StatusCode::BAD_GATEWAY,
                            "text/plain; charset=utf-8",
                            Bytes::from_static(b"Bad Gateway"),
                            outcome,
                        )
                        .await;
                    }
                };
                if body_buf.len().saturating_add(chunk.len()) > max_bytes {
                    drop(resp);
                    drop(upstream);
                    return respond_simple(
                        &mut stream,
                        http::StatusCode::BAD_GATEWAY,
                        "text/plain; charset=utf-8",
                        Bytes::from_static(b"Upstream response exceeded pre-header inspection buffer bound"),
                        outcome,
                    )
                    .await;
                }
                body_buf.extend_from_slice(&chunk);
            }
            let body_bytes = body_buf.freeze();
            drop(upstream);

            if let Some(finding) = inspect_buffered_response(
                &service.response_checks,
                &service.response_policy,
                &request_ctx,
                status.as_u16(),
                &upstream_headers,
                &body_bytes,
            ) {
                warn!(
                    "WAF blocked upstream response: rule={} phase={} status={} ip={} host={} path={} detail={}",
                    finding.rule_name,
                    finding.phase,
                    status.as_u16(),
                    request_ctx.client_ip,
                    request_ctx.host,
                    excerpt(&request_ctx.path),
                    finding.detail,
                );
                return respond_simple(
                    &mut stream,
                    http::StatusCode::FORBIDDEN,
                    "text/html; charset=utf-8",
                    Bytes::from_static(b"Access Denied"),
                    outcome,
                )
                .await;
            }

            let mut builder = http::Response::builder().status(status);
            for (name, value) in &upstream_headers {
                let key = name.as_str();
                if is_hop_by_hop(key) || key.eq_ignore_ascii_case("content-length") {
                    continue;
                }
                builder = builder.header(key, value.as_bytes());
            }
            let response = builder
                .header("content-length", body_bytes.len().to_string())
                .body(())
                .map_err(|e| anyhow::anyhow!("failed to build H3 response: {e}"))?;

            stream.send_response(response).await.context("h3 send_response")?;
            outcome.status = Some(status.as_u16());
            if !body_bytes.is_empty() {
                match write_timeout {
                    Some(limit) => tokio::time::timeout(limit, stream.send_data(body_bytes.clone()))
                        .await
                        .map_err(|_| anyhow::anyhow!("h3 response write timed out"))?
                        .context("h3 send_data")?,
                    None => stream.send_data(body_bytes.clone()).await.context("h3 send_data")?,
                }
            }
            stream.finish().await.context("h3 finish")?;

            if let (Some(cache), Some(key)) = (&service.cache, cache_key) {
                store_response(
                    cache,
                    key,
                    cache_generation,
                    status.as_u16(),
                    &upstream_headers,
                    body_bytes,
                )
                .await;
            }
            Ok(())
        }
    }
}

/// The cache key of an HTTP/3 request to an opted-in site, or `None` when it
/// bypasses the cache: the Pingora path's `cacheable_request_key`, with the
/// scheme `https` (QUIC is always TLS), so a page is one entry for HTTPS
/// clients of every protocol.
fn h3_cache_key(
    service: &Http3Service,
    cache: &ResponseCache,
    site: &HostConfig,
    authority: &str,
    parts: &http::request::Parts,
) -> Option<CacheKey> {
    if !cache.admits_host(&site.host) {
        return None;
    }
    if service.request_hygiene.forwards_routing_header(&parts.headers) {
        metrics::record_budget_event(BudgetEvent::CacheBypassRoutingHeader);
        debug!("Response cache bypassed: the request forwards a client routing header");
        return None;
    }
    match request_key_parts(
        "https",
        authority,
        site,
        parts.method.as_str(),
        &parts.headers,
        &parts.uri,
    ) {
        Ok(key) => Some(key),
        Err(reason) => {
            debug!(?reason, "Response cache bypassed for this request");
            None
        }
    }
}

/// Answer from the cache, as the Pingora path does: every stored line
/// replayed, plus `x-cache: HIT`.
async fn respond_cached<C>(
    stream: &mut h3::server::RequestStream<C, Bytes>,
    hit: &CachedResponse,
    outcome: &mut H3Outcome,
) -> anyhow::Result<()>
where
    C: h3::quic::BidiStream<Bytes>,
{
    let status = http::StatusCode::from_u16(hit.status).context("invalid cached status")?;
    let mut builder = http::Response::builder().status(status);
    for (name, value) in &hit.headers {
        // The stored lines are already free of hop-by-hop headers; the length
        // is set from the stored body.
        if name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        builder = builder.header(name.as_str(), value.as_str());
    }
    let response = builder
        .header("x-cache", "HIT")
        .header("content-length", hit.body.len().to_string())
        .body(())
        .map_err(|e| anyhow::anyhow!("failed to build H3 cached response: {e}"))?;
    stream.send_response(response).await.context("h3 send_response")?;
    outcome.status = Some(hit.status);
    if !hit.body.is_empty() {
        stream.send_data(hit.body.clone()).await.context("h3 send_data")?;
    }
    stream.finish().await.context("h3 finish")?;
    Ok(())
}

/// Store an upstream response in the shared cache when the Pingora path would:
/// replayable header values, a response `store_lifetime` admits, and a body
/// within [`cache_body_limit`]. Hop-by-hop lines are not stored.
async fn store_response(
    cache: &ResponseCache,
    key: CacheKey,
    generation: Option<CacheGeneration>,
    status: u16,
    headers: &http::HeaderMap,
    body: Bytes,
) {
    let Some(lines) = storable_headers(headers) else {
        debug!("Not caching: a response header value is not UTF-8 and could not be replayed verbatim");
        return;
    };
    if let Err(reason) = cache.store_lifetime(key.bucket(), status, &lines) {
        debug!(?reason, "Not caching the upstream response");
        return;
    }
    let limit = cache_body_limit(cache);
    if body.len() > limit {
        debug!("Response exceeds {limit} byte cache limit; not caching");
        cache.note_oversize_reject();
        return;
    }
    let lines = lines
        .into_iter()
        .filter(|(name, _)| !is_uncacheable_header(name))
        .collect();
    if let Some(generation) = generation {
        cache.put_if_fresh(key, generation, status, lines, body).await;
    } else {
        cache.put(key, status, lines, body).await;
    }
}

/// The response-phase detectors over a whole upstream response, in the
/// windows the Pingora path scans a streamed one in.
///
/// Returns the finding when the response must be refused: enforce mode and a
/// site not in `log_only_mode`. Otherwise a finding is logged, as on the
/// Pingora path, and `None` lets the response through.
fn inspect_buffered_response(
    checks: &ResponseCheckSet,
    policy: &ResponseInspectionPolicy,
    request: &RequestCtx,
    status: u16,
    headers: &http::HeaderMap,
    body: &Bytes,
) -> Option<DetectionResult> {
    let header_str = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    let decision = response_gate(
        !checks.is_empty(),
        request.host_config.guard_status,
        status,
        header_str("content-type"),
        header_str("content-encoding"),
    );
    if !decision.is_inspect() {
        if !checks.is_empty() {
            debug!("Response phase skipped: {}", decision.reason());
        }
        return None;
    }

    let mut inspector = ResponseInspector::new(*policy, status, fold_response_headers(headers));
    let step_bytes = policy.window_bytes.max(1);
    let mut offset = 0;
    while offset < body.len() {
        let end = offset.saturating_add(step_bytes).min(body.len());
        let mut chunk = Some(body.slice(offset..end));
        offset = end;
        let step = inspector.push(&mut chunk, offset >= body.len());
        if step.over_cap {
            warn!(
                "Response body exceeds the {} byte inspection ceiling; the remainder is delivered UNINSPECTED: \
                 host={} path={}",
                policy.max_total_bytes,
                request.host,
                excerpt(&request.path),
            );
        }
        if let Some(window) = step.inspect {
            let response_ctx = inspector.context(request, window, step.truncated);
            if let Some(finding) = checks.evaluate(&response_ctx) {
                let log_only = policy.mode == ResponseInspectMode::Observe || request.host_config.log_only_mode;
                if !log_only {
                    return Some(finding);
                }
                warn!(
                    "WAF response detection (log only): rule={} phase={} status={} ip={} host={} path={} detail={}",
                    finding.rule_name,
                    finding.phase,
                    status,
                    request.client_ip,
                    request.host,
                    excerpt(&request.path),
                    finding.detail,
                );
                return None;
            }
        }
        if step.truncated {
            break;
        }
    }
    None
}

/// Record an upstream failure on the H3 path.
///
/// A timeout is separated out and logged at target `waf.upstream_timeout` —
/// the same target the Pingora path uses (`crate::proxy`) — so one query finds
/// every expiry regardless of which protocol the client spoke. `phase` names
/// where it bit ("request" covers connect + send, "response body" the relay).
///
/// The target carries the client's path and query, so it is written as an
/// excerpt ([`crate::log_excerpt`]), and the error without the URL reqwest
/// would otherwise append to its text: that is the same target again, whole.
fn log_upstream_failure(err: reqwest::Error, host: &str, target: &str, phase: &str) {
    let target = excerpt(target);
    let err = err.without_url();
    if err.is_timeout() {
        warn!(
            target: "waf.upstream_timeout",
            "H3 upstream timed out during {phase}: host={host} target={target} err={err}; \
             bound by [proxy.upstream_timeouts]"
        );
    } else {
        warn!("H3 upstream {phase} failed: host={host} target={target} err={err}");
    }
}

/// Emit the client response for a non-allow WAF decision.
///
/// Returns `Ok(Some(Ok(())))` when the action produced a terminal response
/// (Block / Redirect) — the caller must then return.  Returns `Ok(None)` for
/// non-terminal actions (e.g. `LogOnly`) so the caller continues forwarding.
/// The body phase of an HTTP/3 request over its buffered body: every window in
/// order, until one is refused. Each window's action is recorded in `action`;
/// returns the refusing decision, or `None` when every window allowed.
///
/// A window that allows leaves an earlier phase's real decision standing —
/// `request_action_of` returns `None` for a plain allow precisely so this loop
/// cannot erase it.
pub async fn inspect_buffered_body(
    engine: &WafEngine,
    request_ctx: &mut RequestCtx,
    state: &mut ContentInspectionState,
    body: &[u8],
    policy: &BodyInspectionPolicy,
    action: &mut Option<RequestAction>,
) -> Option<WafDecision> {
    for window in BodyWindows::with_policy(body, policy).windows() {
        let decision = window.inspect(engine, request_ctx, state).await;
        if let Some(recorded) = request_action_of(&decision.action) {
            *action = Some(recorded);
        }
        if !decision.is_allowed() {
            return Some(decision);
        }
    }
    None
}

async fn respond_waf_action<C>(
    stream: &mut h3::server::RequestStream<C, Bytes>,
    action: &WafAction,
    ctx: &RequestCtx,
    outcome: &mut H3Outcome,
) -> anyhow::Result<Option<anyhow::Result<()>>>
where
    C: h3::quic::BidiStream<Bytes>,
{
    match action {
        WafAction::Block { status, body } => {
            warn!(
                "WAF blocked HTTP/3 request: ip={} path={} host={}",
                ctx.client_ip,
                excerpt(&ctx.path),
                ctx.host,
            );
            let status_code = http::StatusCode::from_u16(*status).unwrap_or(http::StatusCode::FORBIDDEN);
            let body_str = body.clone().unwrap_or_else(|| "Access Denied".to_string());
            let result = respond_simple(
                stream,
                status_code,
                "text/html; charset=utf-8",
                Bytes::from(body_str),
                outcome,
            )
            .await;
            Ok(Some(result))
        }
        WafAction::Redirect { url } => {
            let response = http::Response::builder()
                .status(http::StatusCode::FOUND)
                .header("location", url.as_str())
                .header("content-length", "0")
                .header("server", "prx-waf/h3")
                .body(())
                .map_err(|e| anyhow::anyhow!("failed to build H3 redirect response: {e}"))?;
            let result = async {
                stream.send_response(response).await.context("h3 send_response")?;
                outcome.status = Some(http::StatusCode::FOUND.as_u16());
                stream.finish().await.context("h3 finish")?;
                Ok(())
            }
            .await;
            Ok(Some(result))
        }
        // The challenge page or its verification (B07), written as given.
        WafAction::Respond { status, headers, body } => {
            let status_code = http::StatusCode::from_u16(*status).unwrap_or(http::StatusCode::FORBIDDEN);
            let head_only = ctx.method.eq_ignore_ascii_case("HEAD");
            let mut builder = http::Response::builder()
                .status(status_code)
                .header("content-length", body.len().to_string())
                .header("server", "prx-waf/h3");
            for (name, value) in headers {
                builder = builder.header(name.as_str(), value.as_str());
            }
            let response = builder
                .body(())
                .map_err(|e| anyhow::anyhow!("failed to build H3 challenge response: {e}"))?;
            let body = Bytes::copy_from_slice(body.as_bytes());
            let result = async {
                stream.send_response(response).await.context("h3 send_response")?;
                outcome.status = Some(status_code.as_u16());
                if !head_only && !body.is_empty() {
                    stream.send_data(body).await.context("h3 send_data")?;
                }
                stream.finish().await.context("h3 finish")?;
                Ok(())
            }
            .await;
            Ok(Some(result))
        }
        // Allow / LogOnly are not terminal — keep forwarding.
        WafAction::Allow | WafAction::LogOnly => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use waf_common::HostConfig;

    fn host_cfg(host: &str, remote_host: &str, remote_port: u16, ssl: bool) -> Arc<HostConfig> {
        Arc::new(HostConfig {
            host: host.to_string(),
            port: if ssl { 443 } else { 80 },
            ssl,
            remote_host: remote_host.to_string(),
            remote_port,
            start_status: true,
            ..HostConfig::default()
        })
    }

    #[test]
    fn tls_config_refuses_zero_rtt_early_data() {
        // `install_default` errors only when a provider is already set.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let config = build_tls_config(crate::cert_index::CertStore::new());

        assert_eq!(config.max_early_data_size, 0, "0-RTT early data must stay off");
        assert_eq!(config.alpn_protocols, vec![b"h3".to_vec()]);
        // quinn must accept the config as built (0 is a legal QUIC value).
        assert!(quinn::crypto::rustls::QuicServerConfig::try_from(config).is_ok());
    }

    #[test]
    fn alt_svc_header_formats_port() {
        assert_eq!(alt_svc_header(443), "h3=\":443\"; ma=86400");
    }

    /// The URL for the site's single upstream.
    fn upstream_target(cfg: &HostConfig, path_and_query: &str) -> String {
        let choice = UpstreamChoice {
            host: cfg.remote_host.clone(),
            port: cfg.remote_port,
            addr: SocketAddr::from(([127, 0, 0, 1], cfg.remote_port)),
            _slot: None,
        };
        upstream_url(cfg, &choice, path_and_query)
    }

    #[test]
    fn an_ipv6_upstream_is_bracketed_in_the_url() {
        for literal in ["::1", "[::1]"] {
            let cfg = host_cfg("a.com", literal, 9000, false);
            assert_eq!(upstream_target(&cfg, "/"), "http://[::1]:9000/", "{literal}");
        }
    }

    /// A pool member's slot is taken for the request and given back when the
    /// choice is dropped, as `logging` gives it back on the Pingora path.
    #[tokio::test]
    async fn a_pool_pick_holds_a_connection_slot_until_dropped() {
        let registry = LoadBalancerRegistry::new();
        let lb = crate::lb::LoadBalancer::new(waf_common::LoadBalanceStrategy::RoundRobin);
        lb.add_backend(Backend::new("m1", "127.0.0.1", 9001, 1));
        registry.register("site", lb);
        let site = HostConfig {
            code: "site".to_owned(),
            host: "a.com".to_owned(),
            remote_host: "127.0.0.1".to_owned(),
            remote_port: 9000,
            ..HostConfig::default()
        };
        let member = registry.get("site").and_then(|lb| lb.all_backends().into_iter().next());
        let Some(member) = member else {
            panic!("the member is registered");
        };
        let choice = choose_upstream(&registry, &site, IpAddr::from([127, 0, 0, 1])).await;
        let Some(choice) = choice else {
            panic!("a literal member resolves");
        };
        assert_eq!(choice.addr, SocketAddr::from(([127, 0, 0, 1], 9001)));
        assert_eq!(member.active_connections.load(std::sync::atomic::Ordering::Relaxed), 1);
        drop(choice);
        assert_eq!(member.active_connections.load(std::sync::atomic::Ordering::Relaxed), 0);

        // No pool: the single upstream, no slot.
        let lone = HostConfig {
            code: "lone".to_owned(),
            ..site
        };
        let choice = choose_upstream(&registry, &lone, IpAddr::from([127, 0, 0, 1])).await;
        assert_eq!(choice.map(|c| c.addr), Some(SocketAddr::from(([127, 0, 0, 1], 9000))));
    }

    /// A name the pick resolved is dialled at that address; a literal is never
    /// pinned (reqwest dials it directly).
    #[tokio::test]
    async fn the_resolver_answers_with_the_picked_address() {
        use reqwest::dns::Resolve as _;
        let resolver = PinnedResolver::default();
        resolver.pin("Backend.Example", IpAddr::from([10, 0, 0, 7]));
        resolver.pin("10.0.0.8", IpAddr::from([10, 0, 0, 9]));
        assert_eq!(resolver.pins.read().len(), 1);
        let name: reqwest::dns::Name = "backend.example".parse().unwrap();
        let addrs: Vec<SocketAddr> = resolver.resolve(name).await.unwrap().collect();
        assert_eq!(addrs, vec![SocketAddr::from(([10, 0, 0, 7], 0))]);
        let unknown: reqwest::dns::Name = "backend.invalid".parse().unwrap();
        assert!(resolver.resolve(unknown).await.is_err());
    }

    #[test]
    fn upstream_target_uses_per_host_http_backend() {
        let cfg = host_cfg("a.com", "10.0.0.5", 9000, false);
        assert_eq!(upstream_target(&cfg, "/x?y=1"), "http://10.0.0.5:9000/x?y=1");
    }

    #[test]
    fn upstream_target_uses_https_when_ssl() {
        let cfg = host_cfg("a.com", "backend", 8443, true);
        assert_eq!(upstream_target(&cfg, "/"), "https://backend:8443/");
    }

    /// The commonest reverse proxy there is: TLS at the edge, plaintext origin.
    /// `ssl = true` alone sends `https://` at a backend that does not speak it
    /// and the request 502s, so `upstream_ssl = false` has to override it.
    #[test]
    fn upstream_ssl_false_overrides_a_tls_site() {
        let mut cfg = HostConfig {
            host: "a.com".to_string(),
            port: 443,
            ssl: true,
            remote_host: "127.0.0.1".to_string(),
            remote_port: 8080,
            start_status: true,
            ..HostConfig::default()
        };
        assert_eq!(upstream_target(&Arc::new(cfg.clone()), "/"), "https://127.0.0.1:8080/");
        cfg.upstream_ssl = Some(false);
        assert_eq!(upstream_target(&Arc::new(cfg), "/"), "http://127.0.0.1:8080/");
    }

    /// And the other direction: a plaintext listener in front of a TLS origin.
    #[test]
    fn upstream_ssl_true_overrides_a_plaintext_site() {
        let cfg = HostConfig {
            host: "a.com".to_string(),
            port: 80,
            ssl: false,
            upstream_ssl: Some(true),
            remote_host: "origin.internal".to_string(),
            remote_port: 8443,
            start_status: true,
            ..HostConfig::default()
        };
        assert_eq!(upstream_target(&Arc::new(cfg), "/"), "https://origin.internal:8443/");
    }

    #[test]
    fn upstream_target_is_not_hardcoded_loopback() {
        // Regression guard for audit H-7: H3 must not forward to 127.0.0.1:8080.
        let cfg = host_cfg("a.com", "192.168.1.10", 3000, false);
        let target = upstream_target(&cfg, "/api");
        assert!(!target.contains("127.0.0.1:8080"), "target still hard-coded: {target}");
        assert_eq!(target, "http://192.168.1.10:3000/api");
    }

    #[test]
    fn unknown_host_does_not_resolve() {
        let router = HostRouter::new();
        router.register(&host_cfg("known.com", "10.0.0.1", 8080, false));
        assert!(router.resolve("known.com").is_some());
        // Unknown host resolves to None → handler returns 404, no forward.
        assert!(router.resolve("evil.com").is_none());
    }

    #[test]
    fn resolved_backend_is_per_host() {
        let router = HostRouter::new();
        router.register(&host_cfg("a.com", "10.0.0.1", 1111, false));
        router.register(&host_cfg("b.com", "10.0.0.2", 2222, false));
        let a = router.resolve("a.com").expect("a route");
        let b = router.resolve("b.com").expect("b route");
        assert_eq!(upstream_target(&a, "/"), "http://10.0.0.1:1111/");
        assert_eq!(upstream_target(&b, "/"), "http://10.0.0.2:2222/");
    }

    // ── Routing authority ───────────────────────────────────────────────────

    /// Build the `(uri, headers)` pair a request with these two fields
    /// produces, so each case names only what the client actually sent.
    fn authority_of(pseudo_authority: Option<&str>, host_field: Option<&str>) -> Option<String> {
        // `h3` builds exactly this shape: scheme + authority + path, with the
        // authority coming from `:authority` (or, absent that, from `Host`).
        let uri: http::Uri = pseudo_authority.map_or_else(
            || http::Uri::from_static("/x"),
            |a| format!("https://{a}/x").parse().expect("valid uri"),
        );

        let mut map = http::HeaderMap::new();
        if let Some(h) = host_field {
            let value = http::HeaderValue::from_str(h).expect("valid header value");
            map.insert(http::header::HOST, value);
        }

        match route_authority(&uri, &map) {
            RouteAuthority::Found(a) => Some(a.to_string()),
            RouteAuthority::Contradicted => Some("<contradicted>".to_string()),
            RouteAuthority::Missing => None,
        }
    }

    /// The regression this whole path exists for: a compliant HTTP/3 client
    /// sends `:authority` and no `Host` at all. Reading the header map found
    /// nothing and every such request 404'd.
    ///
    /// The resolver's own truth table — contradiction, empty `Host`, `Host`
    /// alone — is asserted once, in `crate::authority`, because all three
    /// protocols now share it. What is asserted here is the part that is
    /// HTTP/3's: the shape `h3` hands up, and what the router then does with it.
    #[test]
    fn authority_pseudo_header_alone_is_routable() {
        assert_eq!(authority_of(Some("a.com"), None).as_deref(), Some("a.com"));
    }

    /// Neither present: nothing to route on. The handler turns this into the
    /// unknown-authority 404 rather than a default config.
    #[test]
    fn missing_authority_and_host_yields_nothing() {
        assert!(authority_of(None, None).is_none());
        // And the empty authority the handler then routes with resolves to no
        // host, so the request is never forwarded.
        let router = HostRouter::new();
        router.register(&host_cfg("known.com", "10.0.0.1", 8080, false));
        assert!(router.resolve("").is_none());
    }

    /// The authority is routed verbatim, so the router's port rules (and its
    /// refusal to fall through on a non-default port) apply to HTTP/3 exactly
    /// as they do to HTTP/1.1.
    #[test]
    fn authority_with_a_port_routes_through_the_same_rules() {
        let router = HostRouter::new();
        router.register(&host_cfg("a.com", "10.0.0.1", 8080, false));

        let resolves = |pseudo: &str| {
            authority_of(Some(pseudo), None)
                .and_then(|a| router.resolve(&a))
                .is_some()
        };
        assert!(resolves("a.com"));
        assert!(resolves("a.com:443"));
        assert!(!resolves("a.com:31337"));
        assert!(!resolves("evil.com"));
    }

    // ── Upstream client selection ───────────────────────────────────────────

    /// `reqwest` builds panic without a process-level `CryptoProvider` under
    /// the workspace's `rustls-no-provider` feature; the daemon installs one at
    /// `crates/prx-waf/src/main.rs:344`.
    fn install_crypto_provider() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }

    fn timeouts(cfg: waf_common::UpstreamTimeoutConfig) -> UpstreamTimeouts {
        UpstreamTimeouts::from_config(&cfg)
    }

    fn headers(pairs: &[(&str, &str)]) -> http::HeaderMap {
        let mut map = http::HeaderMap::new();
        for (k, v) in pairs {
            let name = http::HeaderName::from_bytes(k.as_bytes()).expect("valid header name");
            let value = http::HeaderValue::from_str(v).expect("valid header value");
            map.insert(name, value);
        }
        map
    }

    /// The shipped default must build exactly one client, as it always has —
    /// no second client, and therefore no possible change of behaviour.
    #[test]
    fn default_config_builds_a_single_unbounded_client() {
        install_crypto_provider();
        let clients =
            UpstreamClients::build(true, timeouts(waf_common::UpstreamTimeoutConfig::default())).expect("build");
        assert!(clients.exempt.is_none());
        assert!(std::ptr::eq(
            clients.select(&headers(&[("accept", "text/event-stream")])),
            &raw const clients.bounded
        ));
    }

    /// A read bound without the exemption also needs only one client: every
    /// request, streaming or not, is bounded.
    #[test]
    fn read_bound_without_exemption_builds_a_single_client() {
        install_crypto_provider();
        let clients = UpstreamClients::build(
            true,
            timeouts(waf_common::UpstreamTimeoutConfig {
                read_ms: 2000,
                ..waf_common::UpstreamTimeoutConfig::default()
            }),
        )
        .expect("build");
        assert!(clients.exempt.is_none());
    }

    /// `stream_exempt` on with a read bound: two clients, and the streaming
    /// request is routed to the exempt one while everything else is not.
    #[test]
    fn stream_exempt_routes_streaming_requests_to_the_exempt_client() {
        install_crypto_provider();
        let clients = UpstreamClients::build(
            true,
            timeouts(waf_common::UpstreamTimeoutConfig {
                read_ms: 2000,
                stream_exempt: true,
                ..waf_common::UpstreamTimeoutConfig::default()
            }),
        )
        .expect("build");
        let exempt = clients.exempt.as_ref().expect("exempt client must exist");

        for streaming in [
            headers(&[("upgrade", "websocket")]),
            headers(&[("accept", "text/html, text/event-stream;q=0.9")]),
        ] {
            assert!(std::ptr::eq(clients.select(&streaming), exempt));
        }
        for ordinary in [headers(&[]), headers(&[("accept", "application/json")])] {
            assert!(std::ptr::eq(clients.select(&ordinary), &raw const clients.bounded));
        }
    }

    /// The exemption is pointless without a read bound to exempt from, so no
    /// second client is built for it.
    #[test]
    fn stream_exempt_without_a_read_bound_builds_a_single_client() {
        install_crypto_provider();
        let clients = UpstreamClients::build(
            true,
            timeouts(waf_common::UpstreamTimeoutConfig {
                connect_ms: 1000,
                stream_exempt: true,
                ..waf_common::UpstreamTimeoutConfig::default()
            }),
        )
        .expect("build");
        assert!(clients.exempt.is_none());
    }

    // ── RED accounting ──────────────────────────────────────────────────────

    /// Count of one `name{labels} value` series in a scrape, or 0 when the
    /// series is absent — a counter that has never been touched is not exported.
    fn series(text: &str, name: &str, labels: &str) -> u64 {
        let prefix = format!("{name}{{{labels}}} ");
        text.lines()
            .find_map(|line| line.strip_prefix(prefix.as_str()))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0)
    }

    /// Every H3 return path, recorded once each, lands on the labels the
    /// HTTP/1.1 path would have used for the same outcome.
    ///
    /// One test rather than several: `waf_common::metrics` is a process-global
    /// registry, so two tests recording into it concurrently would each see the
    /// other's counts. The whole table is driven here and asserted once.
    ///
    /// This proves the translation, not the wiring — that each request passes
    /// through it exactly once is a property of the real handler and is asserted
    /// against a live QUIC client in `tests/e2e-http3-red-metrics.sh`.
    #[test]
    fn every_h3_return_path_records_the_labels_http1_would_have() {
        assert!(
            waf_common::metrics::init(&waf_common::metrics::MetricsConfig::default()),
            "no other gateway test may initialise the global registry"
        );

        let site = HostConfig {
            host: "h3.test".to_owned(),
            ..HostConfig::default()
        };
        let host = waf_common::metrics::resolve_host(&site);
        // The refusals that happen before an authority is settled on keep the
        // default slot, which is the `__other__` fold.
        let unsettled = HostSlot::default();

        // (host, action, status, times) — one row per return path of
        // `serve_h3_request`, in the order they appear in it.
        let paths: &[(HostSlot, Option<RequestAction>, Option<u16>, usize)] = &[
            // backslash in :path → 400
            (unsettled, Some(RequestAction::Block), Some(400), 1),
            // duplicate Host → 400
            (unsettled, Some(RequestAction::Block), Some(400), 1),
            // header fold overflow → 431
            (unsettled, Some(RequestAction::Block), Some(431), 1),
            // :authority contradicted by Host → 400
            (unsettled, Some(RequestAction::Block), Some(400), 1),
            // unknown authority → 404, on the fixed `__unrouted__` slot: the
            // authority is the client's choice and is never interned
            (HostSlot::UNROUTED, Some(RequestAction::Block), Some(404), 2),
            // site administratively closed → 503
            (host, Some(RequestAction::Block), Some(503), 1),
            // WAF header- or body-phase block → the rule's status
            (host, Some(RequestAction::Block), Some(403), 1),
            // WAF redirect
            (host, Some(RequestAction::Redirect), Some(302), 1),
            // body over the hard cap / inspection ceiling → 413
            (host, Some(RequestAction::Block), Some(413), 1),
            // log-only detection: an allow for the request, a detection for the
            // operator, and the two must not be conflated
            (host, Some(RequestAction::LogOnly), Some(200), 1),
            // upstream unreachable → 502, still an allow decision
            (host, None, Some(502), 1),
            // normal relay
            (host, None, Some(200), 3),
            // the stream died before a response header went out: a request and
            // a duration, no response
            (host, None, None, 1),
        ];

        let mut sent = 0;
        for &(host, action, status, times) in paths {
            for _ in 0..times {
                record_h3_outcome(
                    &H3Outcome {
                        host,
                        action,
                        status,
                        ..H3Outcome::default()
                    },
                    Some(std::time::Instant::now()),
                );
                sent += 1;
            }
        }

        let text = waf_common::metrics::encode()
            .expect("metrics are enabled")
            .expect("encode");

        // Requests, by action. 16 sent, 16 counted, none twice.
        let routed = r#"host="h3.test""#;
        let other = r#"host="__other__""#;
        let unrouted = r#"host="__unrouted__""#;
        assert_eq!(
            series(&text, "prxwaf_requests_total", &format!("{other},action=\"block\"")),
            4
        );
        assert_eq!(
            series(&text, "prxwaf_requests_total", &format!("{unrouted},action=\"block\"")),
            2
        );
        assert_eq!(
            series(&text, "prxwaf_requests_total", &format!("{routed},action=\"block\"")),
            3
        );
        assert_eq!(
            series(&text, "prxwaf_requests_total", &format!("{routed},action=\"redirect\"")),
            1
        );
        assert_eq!(
            series(&text, "prxwaf_requests_total", &format!("{routed},action=\"log_only\"")),
            1
        );
        // 5 allow: the 502, the three relays and the aborted stream. The
        // log_only row is not one of them — that is the distinction the two
        // series exist to keep.
        assert_eq!(
            series(&text, "prxwaf_requests_total", &format!("{routed},action=\"allow\"")),
            5
        );

        let total: u64 = ["allow", "block", "log_only", "redirect"]
            .iter()
            .flat_map(|action| [other, unrouted, routed].map(|host| format!("{host},action=\"{action}\"")))
            .map(|labels| series(&text, "prxwaf_requests_total", &labels))
            .sum();
        assert_eq!(total, sent, "one request in, one counted");

        // Responses, by class. One fewer than the requests: the row whose
        // stream died wrote no header.
        assert_eq!(
            series(&text, "prxwaf_responses_total", &format!("{other},status=\"4xx\"")),
            4
        );
        assert_eq!(
            series(&text, "prxwaf_responses_total", &format!("{routed},status=\"2xx\"")),
            4
        );
        assert_eq!(
            series(&text, "prxwaf_responses_total", &format!("{routed},status=\"3xx\"")),
            1
        );
        assert_eq!(
            series(&text, "prxwaf_responses_total", &format!("{unrouted},status=\"4xx\"")),
            2
        );
        assert_eq!(
            series(&text, "prxwaf_responses_total", &format!("{routed},status=\"4xx\"")),
            2
        );
        assert_eq!(
            series(&text, "prxwaf_responses_total", &format!("{routed},status=\"5xx\"")),
            2
        );

        let responses: u64 = ["1xx", "2xx", "3xx", "4xx", "5xx"]
            .iter()
            .flat_map(|class| [other, unrouted, routed].map(|host| format!("{host},status=\"{class}\"")))
            .map(|labels| series(&text, "prxwaf_responses_total", &labels))
            .sum();
        assert_eq!(responses, sent - 1, "every request but the aborted one wrote a status");

        // Durations: one observation per request, refusals included.
        assert_eq!(
            series(&text, "prxwaf_request_duration_seconds_count", routed)
                + series(&text, "prxwaf_request_duration_seconds_count", other)
                + series(&text, "prxwaf_request_duration_seconds_count", unrouted),
            sent,
        );

        // The host label came from the shared bounded table, not a second one,
        // so `max_host_labels` governs HTTP/3 as well.
        assert_eq!(waf_common::metrics::resolve_host(&site), host);
    }

    /// The default an unfinished outcome carries is the HTTP/1.1 default:
    /// nothing refused the request, so it is an allow, attributed to the fold.
    #[test]
    fn a_request_no_path_decided_is_an_allow_on_the_fold() {
        let outcome = H3Outcome::default();
        assert_eq!(outcome.action.unwrap_or(RequestAction::Allow), RequestAction::Allow);
        assert_eq!(outcome.host, HostSlot::default());
        assert!(outcome.status.is_none());
    }

    /// The WAF-decision → label mapping is the HTTP/1.1 one, imported rather
    /// than restated, so `action="block"` cannot come to mean two things.
    #[test]
    fn the_action_mapping_is_shared_with_http1() {
        assert_eq!(request_action_of(&WafAction::Allow), None);
        assert_eq!(
            request_action_of(&WafAction::Block {
                status: 403,
                body: None
            }),
            Some(RequestAction::Block)
        );
        assert_eq!(request_action_of(&WafAction::LogOnly), Some(RequestAction::LogOnly));
        assert_eq!(
            request_action_of(&WafAction::Redirect {
                url: "https://example.test/".to_string()
            }),
            Some(RequestAction::Redirect)
        );
    }

    #[test]
    fn hop_by_hop_filter() {
        assert!(is_hop_by_hop("connection"));
        assert!(is_hop_by_hop("transfer-encoding"));
        assert!(is_hop_by_hop("upgrade"));
        assert!(!is_hop_by_hop("content-type"));
        assert!(!is_hop_by_hop("x-custom"));
        // content-length / host are handled explicitly, not via this filter.
        assert!(!is_hop_by_hop("content-length"));
        assert!(!is_hop_by_hop("host"));
    }

    #[test]
    fn a_log_text_within_the_cap_is_kept_whole() {
        assert_eq!(capped_log_text("short", 256), "short");
        let exact = "a".repeat(256);
        assert_eq!(capped_log_text(&exact, 256), exact);
    }

    #[test]
    fn a_long_log_text_is_cut_on_a_char_boundary_and_marked() {
        let cut = capped_log_text(&"x".repeat(1000), 256);
        assert_eq!(cut, format!("{}…(truncated)", "x".repeat(256)));
        // A three-byte character straddles byte 256: the cut falls before it.
        let text = format!("{}€tail", "y".repeat(255));
        let cut = capped_log_text(&text, 256);
        assert_eq!(cut, format!("{}…(truncated)", "y".repeat(255)));
    }

    #[test]
    fn a_peer_text_cannot_start_a_log_line_of_its_own() {
        let text = "closed by peer: bye\nWARN forged line\r\u{1b}[31m\u{0}";
        let logged = capped_log_text(text, 256);
        assert!(!logged.contains(['\n', '\r', '\u{1b}', '\u{0}']), "{logged:?}");
        assert_eq!(logged, "closed by peer: bye\\nWARN forged line\\r\\u{1b}[31m\\u{0}");
        // Escaping counts against the cap.
        let cut = capped_log_text(&"\n".repeat(300), 256);
        assert!(cut.len() <= 256 + "…(truncated)".len(), "{}", cut.len());
        assert!(cut.ends_with("…(truncated)"));
    }

    #[test]
    fn a_peer_close_reason_in_an_error_cannot_start_a_log_line() {
        let closed = |reason: Vec<u8>| {
            quinn::ConnectionError::ConnectionClosed(quinn::ConnectionClose {
                error_code: quinn::TransportErrorCode::PROTOCOL_VIOLATION,
                frame_type: None,
                reason: Bytes::from(reason),
            })
        };
        let e = closed(b"bye\nWARN forged line\r".to_vec());
        // quinn writes the peer's reason into the error's text as it came.
        assert!(e.to_string().contains("bye\nWARN"), "{e}");
        let logged = peer_error_text(&e);
        assert!(!logged.contains(['\n', '\r']), "{logged:?}");
        assert!(logged.ends_with("bye\\nWARN forged line\\r"), "{logged:?}");
        // The request and connection lines get it wrapped in anyhow.
        assert_eq!(peer_error_text(&anyhow::Error::new(e)), logged);
        // A reason as long as a datagram allows is cut to the cap.
        let long = peer_error_text(&closed(vec![b'z'; 1200]));
        assert!(
            long.len() <= MAX_H3_ERROR_LOG_TEXT + "…(truncated)".len(),
            "{}",
            long.len()
        );
        assert!(long.ends_with("…(truncated)"));
    }
}
