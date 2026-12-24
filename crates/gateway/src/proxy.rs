use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use tracing::{debug, warn};
use uuid::Uuid;

use pingora_core::upstreams::peer::HttpPeer;
use pingora_http::{RequestHeader, ResponseHeader};
use pingora_proxy::{ProxyHttp, Session};

use waf_common::metrics::{self, BudgetEvent, HostSlot, RequestAction};
use waf_common::{HostConfig, RequestCtx, WafAction, WafDecision};
use waf_engine::WafEngine;
use waf_engine::checks::ResponseCheckSet;

use crate::authority::{RequestAuthority, RouteAuthority, rewrite_absolute_form_to_origin, route_request_authority};
use crate::cache::{CacheKey, ResponseCache, request_key};
use crate::context::{
    CACHE_BODY_LIMIT, FoldedHeaders, GatewayCtx, MAX_HEADER_VALUES_PER_NAME, body_inspection_policy,
    fold_request_headers, joined_cookie_lines, rightmost_forwarded_for,
};
use crate::lb::LoadBalancerRegistry;
use crate::log_excerpt::excerpt;
use crate::request_hygiene::{ForwardingHeaders, RequestHygiene, X_FORWARDED_FOR, X_FORWARDED_PROTO, X_REAL_IP};
use crate::response::{
    ResponseInspectMode, ResponseInspector, fold_response_headers, gate as response_gate, response_inspection_policy,
};
use crate::router::HostRouter;
use crate::ssl::ChallengeStore;
use crate::upgrade::{declares_body, is_websocket_upgrade, relays_switch};
use crate::upstream_addr;
use crate::upstream_timeout::{UpstreamTimeouts, is_streaming_request};

/// Pingora-based reverse proxy with WAF integration
pub struct WafProxy {
    pub router: Arc<HostRouter>,
    pub engine: Arc<WafEngine>,
    /// Whether to trust X-Forwarded-For headers for client IP extraction.
    /// Should only be `true` when running behind a trusted reverse proxy.
    pub trust_proxy_headers: bool,
    /// Parsed trusted proxy CIDR ranges (from config).
    /// When non-empty and `trust_proxy_headers` is true, only XFF headers
    /// from connections originating within these ranges are honoured.
    pub trusted_proxies: Vec<ipnet::IpNet>,
    /// Pending ACME HTTP-01 challenge tokens served at
    /// `/.well-known/acme-challenge/{token}`. Shared with the `SslManager`
    /// when ACME is enabled; an empty store otherwise.
    pub acme_challenges: Arc<ChallengeStore>,
    /// Per-host load balancers keyed by `HostConfig::code`. A host with a
    /// registered balancer distributes traffic across its backend pool; hosts
    /// absent from the registry fall back to their single
    /// `remote_host`/`remote_port` (backward compatible).
    pub lb_registry: Arc<LoadBalancerRegistry>,
    /// Shared response cache. `None` when caching is disabled — in which case
    /// the request/response paths behave exactly as before (no cache lookups or
    /// stores are performed).
    pub cache: Option<Arc<ResponseCache>>,
    /// Enable shadow / log-only HTTP request-smuggling structural detection in
    /// [`request_filter`]. When `true` (default) the request framing headers are
    /// inspected for desync indicators and any match is logged; the request's
    /// allow/block decision is **never** changed. `false` skips the check.
    pub smuggling_detection: bool,
    /// Response-phase detectors (`ModSecurity` `phase:3` / `phase:4`).
    ///
    /// **Empty by default, and empty as this ships.** The whole response path
    /// keys off [`ResponseCheckSet::is_empty`]: while the set is empty no
    /// response is gated, buffered, scanned or delayed, and
    /// [`upstream_response_body_filter`](ProxyHttp::upstream_response_body_filter)
    /// runs the same cache-only code it ran before the response phase existed.
    /// The CRS `RESPONSE-95x` rules attach here once `checks::owasp` learns to
    /// evaluate `RESPONSE_BODY` / `RESPONSE_STATUS`.
    pub response_checks: Arc<ResponseCheckSet>,
    /// Per-stage timeouts stamped onto every upstream peer.
    ///
    /// **Unlimited by default**, which is what Pingora's own `PeerOptions`
    /// carry: with nothing configured, [`UpstreamTimeouts::apply`] returns
    /// without writing to the peer and no timer is armed. See
    /// [`crate::upstream_timeout`] and `[proxy.upstream_timeouts]`.
    pub upstream_timeouts: UpstreamTimeouts,
    /// What reaches the origin besides the inspected request: the forwarding
    /// headers the gateway writes, the client routing headers it drops, and
    /// whether a request body in a content coding is refused. The default is
    /// the safe answer to each (`[proxy] forward_client_host_headers = false`,
    /// `request_content_encoding = "refuse"`); see [`crate::request_hygiene`].
    pub request_hygiene: RequestHygiene,
    /// Optional reverse-tunnel registry for sites routing through authorized
    /// connector tunnels.
    pub tunnel_registry: Option<Arc<crate::tunnel::TunnelRegistry>>,
    /// Optional connection drain & long-lived limit registry.
    pub connections: Option<Arc<crate::drain::ConnectionRegistry>>,
}

/// Which authority `request_filter` routes on, or which refusal it owes.
///
/// Pure, so the wiring from [`route_request_authority`] to the two refusals is
/// a unit-tested fact rather than something only an E2E run can reach. Rule 3's
/// contradiction is answered by Pingora one layer down on both HTTP/1.1
/// (`read_request`) and h2 (stream accept), so no request on the wire
/// exercises the `Contradicted` arm today; the defence in depth it provides
/// is pinned by the tests on this function instead.
///
/// `Ok("")` is the unroutable case: routed with an empty authority so it lands
/// on exactly the same 404 as an unknown host — never a default config, never
/// a forward.
pub(crate) fn authority_verdict(head: &RequestHeader) -> Result<String, BudgetEvent> {
    match route_request_authority(head) {
        RequestAuthority::Resolved(RouteAuthority::Found(a)) => Ok(a.to_owned()),
        RequestAuthority::Resolved(RouteAuthority::Missing) => Ok(String::new()),
        RequestAuthority::Resolved(RouteAuthority::Contradicted) => Err(BudgetEvent::ContradictedAuthority),
        RequestAuthority::UnsupportedTarget => Err(BudgetEvent::UnsupportedRequestTarget),
    }
}

impl WafProxy {
    pub fn new(router: Arc<HostRouter>, engine: Arc<WafEngine>) -> Self {
        Self {
            router,
            engine,
            trust_proxy_headers: false,
            trusted_proxies: Vec::new(),
            acme_challenges: Arc::new(ChallengeStore::new()),
            lb_registry: Arc::new(LoadBalancerRegistry::new()),
            cache: None,
            smuggling_detection: true,
            response_checks: Arc::new(ResponseCheckSet::new()),
            upstream_timeouts: UpstreamTimeouts::default(),
            request_hygiene: RequestHygiene::default(),
            tunnel_registry: None,
            connections: None,
        }
    }

    /// The connection's peer address, IPv4-mapped IPv6 folded to IPv4; `None`
    /// for a peer that has no IP address.
    fn peer_ip(session: &Session) -> Option<std::net::IpAddr> {
        session
            .client_addr()
            .and_then(|a| a.as_inet())
            .map(|a| waf_common::net::canonicalize_client_ip(a.ip()))
    }

    /// Whether `peer` is a proxy whose `X-Forwarded-For` this gateway honours:
    /// `trust_proxy_headers` is on and the peer is inside `trusted_proxies`
    /// (or the list is empty, which `main.rs` refuses at startup).
    fn peer_is_trusted(&self, peer: std::net::IpAddr) -> bool {
        self.trust_proxy_headers
            && (self.trusted_proxies.is_empty() || self.trusted_proxies.iter().any(|net| net.contains(&peer)))
    }

    /// Whether the client reached this gateway over TLS.
    fn is_tls(session: &Session) -> bool {
        session.digest().and_then(|d| d.ssl_digest.as_ref()).is_some()
    }

    /// Extract client IP from session.
    ///
    /// Only reads X-Forwarded-For when `trust_proxy_headers` is enabled
    /// **and** the TCP peer address falls within `trusted_proxies` (or the
    /// list is empty, which means "trust any peer" for backwards compat).
    /// Otherwise always uses the TCP peer address.
    ///
    /// # Normalization boundary
    ///
    /// This is **the** point where a client address enters the HTTP/1.1 +
    /// HTTP/2 data plane, so it is also the only place that folds IPv4-mapped
    /// IPv6 (`::ffff:a.b.c.d`) down to plain IPv4 — see
    /// [`waf_common::net`] for why that matters and what breaks without it.
    /// An address can arrive here from exactly two sources, the TCP peer and a
    /// trusted `X-Forwarded-For` entry, and both are folded below. Everything
    /// downstream (`RequestCtx::client_ip`, blocklists, `CrowdSec`, `GeoIP`, the CC
    /// limiter) receives a canonical address and must not fold again.
    ///
    /// The peer fold has to happen *before* the `trusted_proxies` containment
    /// test, not merely on the return value: a `10.0.0.0/8` entry does not
    /// contain `::ffff:10.0.0.1`, so an unfolded peer would silently stop
    /// trusting a correctly configured IPv4 front proxy.
    fn extract_client_ip(&self, session: &Session) -> std::net::IpAddr {
        // Always resolve peer address first
        let peer_ip = Self::peer_ip(session).unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));

        // When a trusted_proxies list is configured, only honour XFF from
        // connections that originate within those CIDR ranges.
        if self.peer_is_trusted(peer_ip) {
            // Take the *right-most* non-empty entry rather than the left-most
            // one. The left-most value is fully client-controlled and can be
            // spoofed to bypass IP blocklists / rate limits; the right-most
            // entry is the address appended by the closest (trusted) proxy.
            //
            // The scan spans **every** `X-Forwarded-For` line: `get_header`
            // returns only the first one, so a client that prepends its own
            // `X-Forwarded-For` line would otherwise have its spoofed value
            // read as the right-most entry.
            if let Some(rightmost) = rightmost_forwarded_for(&session.req_header().headers)
                && let Ok(ip) = rightmost.parse()
            {
                // A dual-stack front proxy may write the mapped form into XFF
                // even when this listener is IPv4-only, so this fold is not
                // redundant with the peer one above.
                return waf_common::net::canonicalize_client_ip(ip);
            }
        }

        peer_ip
    }

    /// Build a `RequestCtx` from the Pingora session.
    ///
    /// `headers` is the already-folded header map (see [`fold_request_headers`])
    /// — it must carry **every** value of a repeated header name, because the
    /// detectors only ever see this flat map.
    fn build_request_ctx(
        &self,
        session: &Session,
        host_config: Arc<HostConfig>,
        headers: HashMap<String, String>,
    ) -> RequestCtx {
        let client_ip = self.extract_client_ip(session);
        let client_port = session
            .client_addr()
            .and_then(|a| a.as_inet())
            .map_or(0, std::net::SocketAddr::port);

        let method = session.req_header().method.to_string();
        let uri = session.req_header().uri.clone();
        let path = uri.path().to_string();
        let query = uri.query().unwrap_or("").to_string();

        let host = host_config.host.clone();
        let port = host_config.port;

        // Parse Content-Length for informational purposes
        let content_length = headers
            .get("content-length")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);

        RequestCtx {
            req_id: Uuid::new_v4().to_string(),
            client_ip,
            client_port,
            method,
            host,
            port,
            path,
            query,
            headers,
            body_preview: Bytes::new(),
            content_length,
            is_tls: false,
            host_config,
            geo: None, // populated by WafEngine::inspect when GeoIP is enabled
        }
    }

    /// Compute the cache key for a request **iff** it may use the shared cache.
    ///
    /// The site must be opted in (`[cache] hosts`, see
    /// [`ResponseCache::admits_host`]) and the request must pass
    /// [`request_key`]: `GET`/`HEAD` with no body, credentials, `Upgrade`,
    /// range or conditional headers, the site's own authority, a UTF-8 target
    /// and an `Accept-Encoding` that fits a bucket. With `[proxy]
    /// forward_client_host_headers` on, it must also carry no client routing
    /// header ([`RequestHygiene::forwards_routing_header`]). Anything else returns
    /// `None`, so it is never served from — nor stored in — the shared cache.
    /// Returns `None` unless a host is resolved.
    fn cacheable_request_key(
        &self,
        session: &mut Session,
        ctx: &GatewayCtx,
        cache: &ResponseCache,
    ) -> Option<CacheKey> {
        let host_config = ctx.host_config.as_ref()?;
        if !cache.admits_host(&host_config.host) {
            return None;
        }
        // The key does not cover the client routing headers. With `[proxy]
        // forward_client_host_headers` on they reach the origin, and one it
        // reflects into a `public` page would be the page every later visitor
        // gets; such a request is neither served from the cache nor stored.
        if self
            .request_hygiene
            .forwards_routing_header(&session.req_header().headers)
        {
            metrics::record_budget_event(BudgetEvent::CacheBypassRoutingHeader);
            debug!("Response cache bypassed: the request forwards a client routing header");
            return None;
        }
        let authority = ctx.routed_authority.as_deref()?;

        let scheme = if Self::is_tls(session) { "https" } else { "http" };
        let key = match request_key(scheme, authority, host_config, session.req_header()) {
            Ok(key) => key,
            Err(reason) => {
                debug!(?reason, "Response cache bypassed for this request");
                return None;
            }
        };

        // h2 announces a request body by leaving the HEADERS frame's stream
        // open, which no header shows; HTTP/1.1 bodies were judged above from
        // `Content-Length` / `Transfer-Encoding`.
        if session.is_http2() && !session.is_body_empty() {
            debug!("Response cache bypassed for an h2 request with a body");
            return None;
        }
        Some(key)
    }

    /// Feed one response-body chunk to the response-phase detectors.
    ///
    /// Called only when [`GatewayCtx::response_inspection`] is armed. Returns
    /// `Err` when the response must be abandoned, which is the strongest action
    /// available at this point: the status line left the process before the
    /// first body byte arrived, so a finding cannot be turned into a `403`. What
    /// it *can* do is make sure the offending bytes never leave — in
    /// [`ResponseInspectMode::Enforce`] the chunk is withheld until its window
    /// comes back clean, so a hit inside the inspected prefix leaks nothing —
    /// and hand the client a message it is obliged to reject: Pingora answers
    /// the error by closing the downstream connection without completing the
    /// body, which is a `Content-Length` shortfall or a chunked body with no
    /// terminating chunk (RFC 9112 §8, an incomplete message).
    ///
    /// In [`ResponseInspectMode::Observe`] — the default — and for a host in
    /// `log_only_mode`, a finding is recorded and the response is delivered
    /// untouched.
    fn inspect_response_chunk(
        &self,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut GatewayCtx,
    ) -> pingora_core::Result<()> {
        // Disjoint field borrows: the inspector is mutated while the request
        // context and host config are read.
        let GatewayCtx {
            response_inspection,
            request_ctx,
            host_config,
            ..
        } = ctx;
        let Some(inspector) = response_inspection.as_mut() else {
            return Ok(());
        };

        let step = inspector.push(body, end_of_stream);

        if step.over_cap {
            let policy = response_inspection_policy();
            warn!(
                "Response body exceeds the {} byte inspection ceiling; the remainder is delivered UNINSPECTED: \
                 host={} path={}",
                policy.max_total_bytes,
                request_ctx.as_ref().map_or("", |c| c.host.as_str()),
                excerpt(request_ctx.as_ref().map_or("", |c| c.path.as_str())),
            );
        }

        let Some(window) = step.inspect else {
            return Ok(());
        };
        let Some(request) = request_ctx.as_ref() else {
            return Ok(());
        };

        let response_ctx = inspector.context(request, window, step.truncated);
        let Some(result) = self.response_checks.evaluate(&response_ctx) else {
            return Ok(());
        };

        // A host in log_only_mode downgrades every veto, exactly as it does for
        // the request phase.
        let log_only =
            inspector.mode() == ResponseInspectMode::Observe || host_config.as_ref().is_some_and(|h| h.log_only_mode);

        if log_only {
            warn!(
                "WAF response detection (log only): rule={} phase={} status={} ip={} host={} path={} detail={}",
                result.rule_name,
                result.phase,
                response_ctx.status,
                request.client_ip,
                request.host,
                excerpt(&request.path),
                result.detail,
            );
            return Ok(());
        }

        warn!(
            "WAF abandoned response: rule={} phase={} status={} ip={} host={} path={} detail={}",
            result.rule_name,
            result.phase,
            response_ctx.status,
            request.client_ip,
            request.host,
            excerpt(&request.path),
            result.detail,
        );

        // Withhold whatever this window would have released; the abort below
        // must not race a partial write of the offending bytes.
        *body = None;

        // `HTTPStatus(403)` is not cosmetic, and it is not guaranteed either.
        //
        // Pingora drains upstream tasks in batches: it filters every task in the
        // batch into `filtered_tasks` and only then calls
        // `write_response_tasks` (`proxy_h1.rs`). Returning `Err` here aborts
        // that loop through `?`, so a header sitting in the *same* batch is
        // dropped unwritten — `fail_to_proxy` then finds `response_written() ==
        // None` and emits a genuine `403`. That is the likely path for the small
        // origin responses the CRS `RESPONSE-95x` rules exist to catch (an error
        // page, a stack trace, a JSON fault) arriving from a fast backend.
        //
        // When the header went out in an earlier batch — any streamed or large
        // response — `respond_error` sees a written response, declines to write
        // a second one, and closes the connection instead. Both outcomes are
        // acceptable; only the first is a status code, and which one occurs is a
        // property of upstream timing, so nothing may be built on top of it.
        Err(pingora_core::Error::explain(
            pingora_core::ErrorType::HTTPStatus(403),
            "WAF blocked upstream response",
        ))
    }

    /// Write the gateway's forwarding headers onto the upstream request and
    /// drop the client's routing headers (see [`crate::request_hygiene`]).
    ///
    /// The client's own `X-Forwarded-For`, `X-Real-IP` and `X-Forwarded-Proto`
    /// and its client-IP aliases are always removed, in every spelling a
    /// CGI-style origin reads as the same header (`X_Forwarded_For` too). The
    /// three are written again from the connection, which every request that
    /// reaches an upstream has a peer address and a request context for;
    /// without those nothing is invented in their place.
    fn rewrite_forwarding_headers(
        &self,
        session: &Session,
        upstream_request: &mut RequestHeader,
        ctx: &GatewayCtx,
    ) -> pingora_core::Result<()> {
        let forwarding = Self::peer_ip(session)
            .zip(ctx.request_ctx.as_ref())
            .map(|(peer, request)| {
                ForwardingHeaders::new(
                    &session.req_header().headers,
                    peer,
                    request.client_ip,
                    self.peer_is_trusted(peer),
                    Self::is_tls(session),
                )
            });
        // Collected first: removing while walking the map would invalidate the
        // walk. Empty, and so free, for a request that sent none of them.
        let dropped: Vec<http::HeaderName> = upstream_request
            .headers
            .keys()
            .filter(|name| self.request_hygiene.drops(name.as_str()))
            .cloned()
            .collect();
        for name in &dropped {
            upstream_request.remove_header(name);
        }
        if let Some(set) = forwarding {
            upstream_request.insert_header(X_FORWARDED_FOR, set.x_forwarded_for)?;
            upstream_request.insert_header(X_REAL_IP, set.x_real_ip)?;
            upstream_request.insert_header(X_FORWARDED_PROTO, set.x_forwarded_proto)?;
        }
        Ok(())
    }

    /// Relay the client's bytes after an upgrade (`101 Switching Protocols`).
    ///
    /// They belong to the upgraded protocol, not to an HTTP body (MF-18).
    /// WebSocket frames from a client are masked (RFC 6455 section 5.3), so
    /// the body detectors would read noise, and holding them for a 64 KiB
    /// window stalls every interactive protocol until the client happens to
    /// send that much; counting them against the body ceiling cut long-lived
    /// connections at 10 MiB. They now pass as they arrive, untouched and
    /// uninspected, and are counted in [`GatewayCtx::upgraded_bytes`], which
    /// `logging` reports when the connection ends.
    ///
    /// A switch happens only for a bodyless WebSocket upgrade whose handshake
    /// the origin completed (`request_filter` refuses an upgrade that declares
    /// a body, `upstream_response_filter` any other `101`; see
    /// [`crate::upgrade`]), so no HTTP body byte can still be held for
    /// inspection here. Should one ever be, the connection is cut rather than
    /// the byte relayed uninspected or dropped from the stream.
    fn relay_upgraded(body: Option<&Bytes>, ctx: &mut GatewayCtx) -> pingora_core::Result<()> {
        if ctx.body_inspector.push(None, true).window().is_some() {
            return Err(pingora_core::Error::explain(
                pingora_core::ErrorType::InternalError,
                "request body bytes were still held for inspection at a protocol switch",
            ));
        }
        let len = body.map_or(0, Bytes::len);
        ctx.upgraded_bytes = ctx
            .upgraded_bytes
            .saturating_add(u64::try_from(len).unwrap_or(u64::MAX));
        Ok(())
    }
}

/// Content type of the block page written for a WAF `Block` verdict.
const BLOCK_CONTENT_TYPE: &str = "text/html; charset=utf-8";

/// Content type of the WAF's short plain-text refusals (400, 404, 413, 431, 503).
const REFUSAL_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Header for a response the WAF writes itself instead of the origin's.
///
/// Every such response says what its body is (`content-type`), forbids MIME
/// sniffing (`x-content-type-options: nosniff`), and forbids any cache between
/// this WAF and the client from keeping it (`cache-control: no-store`), so one
/// client's refusal is never replayed to another.
fn waf_response_header(status: u16, content_type: &'static str) -> pingora_core::Result<Box<ResponseHeader>> {
    let mut response = ResponseHeader::build(status, Some(3))?;
    response.insert_header(http::header::CONTENT_TYPE, content_type)?;
    response.insert_header(http::header::CACHE_CONTROL, "no-store")?;
    response.insert_header(http::header::X_CONTENT_TYPE_OPTIONS, "nosniff")?;
    Ok(Box::new(response))
}

/// Header of the block page written for a WAF `Block` verdict, in the header
/// or the body phase.
fn block_response_header(status: u16) -> pingora_core::Result<Box<ResponseHeader>> {
    waf_response_header(status, BLOCK_CONTENT_TYPE)
}

/// Header of a plain-text refusal (unroutable, closed site, oversized headers
/// or body).
fn refusal_response_header(status: u16) -> pingora_core::Result<Box<ResponseHeader>> {
    waf_response_header(status, REFUSAL_CONTENT_TYPE)
}

/// Header of the `415` for a request body in a content coding: a plain-text
/// refusal that also names the one coding accepted (RFC 9110 section 15.5.16).
fn unsupported_coding_response_header() -> pingora_core::Result<Box<ResponseHeader>> {
    let mut response = refusal_response_header(415)?;
    response.insert_header(http::header::ACCEPT_ENCODING, "identity")?;
    Ok(response)
}

/// Header of the `302` written for a WAF `Redirect` verdict, in the header or
/// the body phase.
///
/// It has no body, so no `content-type`; like the block page it forbids MIME
/// sniffing and any cache between this WAF and the client, so the redirect
/// one client earned is never replayed to another.
fn redirect_response_header(location: &str) -> pingora_core::Result<Box<ResponseHeader>> {
    let mut response = ResponseHeader::build(302, Some(3))?;
    response.insert_header(http::header::LOCATION, location)?;
    response.insert_header(http::header::CACHE_CONTROL, "no-store")?;
    response.insert_header(http::header::X_CONTENT_TYPE_OPTIONS, "nosniff")?;
    Ok(Box::new(response))
}

/// Hop-by-hop headers (RFC 7230 §6.1) that must not be forwarded from a cached
/// response, plus `set-cookie` which is already rejected at store time. These
/// are connection-specific and would corrupt a replayed response.
pub(crate) fn is_uncacheable_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "set-cookie"
    )
}

/// Every upstream response header line as a `(name, value)` pair, or `None`
/// when a value is not valid UTF-8.
///
/// A cached response is replayed from these strings, so a value that cannot be
/// held as one would be replayed altered or not at all; such a response is not
/// stored. Every line is kept, repeated names included, so the store decision
/// sees every `Cache-Control`, `Vary` and `Set-Cookie` line rather than the
/// first.
pub(crate) fn storable_headers(headers: &http::HeaderMap) -> Option<Vec<(String, String)>> {
    headers
        .iter()
        .map(|(name, value)| {
            std::str::from_utf8(value.as_bytes())
                .ok()
                .map(|v| (name.as_str().to_string(), v.to_string()))
        })
        .collect()
}

/// The largest response body worth buffering for the cache: the global
/// per-request bound, or the cache's own per-entry admission cap when that is
/// smaller (a small `cache.max_size_mb` makes it smaller). Accumulating past
/// the cap only to have `ResponseCache::put` refuse the entry is per-request
/// memory spent for nothing. Shared with the HTTP/3 forwarder.
pub(crate) fn cache_body_limit(cache: &ResponseCache) -> usize {
    usize::try_from(cache.max_entry_bytes())
        .unwrap_or(CACHE_BODY_LIMIT)
        .min(CACHE_BODY_LIMIT)
}

/// Body value that withholds the current chunk from the upstream.
///
/// Pingora treats `None` as "the downstream body is finished" and closes the
/// upstream stream, so a chunk that is merely being buffered for inspection has
/// to be replaced with an **empty** `Bytes`: Pingora skips writing it (an empty
/// write would be a terminating chunk on the wire) and keeps the stream open.
/// Once the downstream really is done, `None` is the correct value.
const fn withheld_body(end_of_stream: bool) -> Option<Bytes> {
    if end_of_stream { None } else { Some(Bytes::new()) }
}

/// Body value that releases `forward` (already inspected) to the upstream,
/// falling back to [`withheld_body`] when there is nothing to release yet.
fn release_body(forward: Option<Bytes>, end_of_stream: bool) -> Option<Bytes> {
    forward.or_else(|| withheld_body(end_of_stream))
}

/// Map a WAF decision onto the metric label, or `None` when the decision is a
/// plain allow.
///
/// `None` rather than `Some(Allow)` so a later phase's real decision cannot be
/// overwritten by an earlier phase's non-decision: the body phase runs after
/// the header phase and both call this.
///
/// Shared with the HTTP/3 handler rather than duplicated there: the mapping is
/// what makes `action="block"` mean the same thing on both protocols, and two
/// copies of it would be free to drift on one dashboard.
pub(crate) const fn request_action_of(action: &WafAction) -> Option<RequestAction> {
    match action {
        WafAction::Allow => None,
        WafAction::Block { .. } => Some(RequestAction::Block),
        WafAction::LogOnly => Some(RequestAction::LogOnly),
        WafAction::Redirect { .. } => Some(RequestAction::Redirect),
        WafAction::Respond { .. } => Some(RequestAction::Challenge),
    }
}

/// Build the header of a response the WAF answers itself (B07): `status`,
/// every header as the engine gave it, and the body's length.
fn waf_answer_header(
    status: u16,
    headers: &[(String, String)],
    body_len: usize,
) -> pingora_core::Result<Box<ResponseHeader>> {
    let mut response = ResponseHeader::build(status, Some(headers.len() + 1))?;
    for (name, value) in headers {
        response.append_header(name.clone(), value.as_str())?;
    }
    response.insert_header(http::header::CONTENT_LENGTH, body_len.to_string())?;
    Ok(Box::new(response))
}

/// Whether the origin's response is already on its way to the client, so the
/// WAF cannot answer this request any more.
///
/// An origin may answer while the request body is still arriving. A refusal
/// written then would land inside the origin's response; the connection is cut
/// instead, and the client sees an incomplete response.
fn response_started(session: &Session) -> bool {
    session
        .response_written()
        .is_some_and(|response| !response.status.is_informational())
        || session.has_pending_downstream_proxy_tasks()
}

/// Write a response the WAF answers itself (B07); a `HEAD` gets the header
/// only.
async fn write_waf_answer(
    session: &mut Session,
    status: u16,
    headers: &[(String, String)],
    body: &str,
) -> pingora_core::Result<()> {
    let head_only = session.req_header().method == http::Method::HEAD || body.is_empty();
    session
        .write_response_header(waf_answer_header(status, headers, body.len())?, head_only)
        .await?;
    if !head_only {
        session
            .write_response_body(Some(Bytes::copy_from_slice(body.as_bytes())), true)
            .await?;
    }
    Ok(())
}

/// Whether Pingora will retry after `e`. Read off the field rather than with
/// `Error::retry`, which panics on a retry type still left undecided.
fn will_retry(e: &pingora_core::Error) -> bool {
    e.retry == pingora_core::RetryType::Decided(true)
}

/// How many lines the raw request carries for `name`.
///
/// Only called on the refusal path, to tell the two `431` causes apart for the
/// metric. `fold_request_headers` knows which bound it hit but returns only the
/// offending name; threading a reason back out would put a metrics concern into
/// the fold return type for the benefit of a path that is, by construction,
/// rare.
fn header_line_count(headers: &http::HeaderMap, name: &str) -> usize {
    name.parse::<http::HeaderName>()
        .map_or(0, |name| headers.get_all(&name).iter().count())
}

#[async_trait]
impl ProxyHttp for WafProxy {
    type CTX = GatewayCtx;

    fn new_ctx(&self) -> Self::CTX {
        GatewayCtx::default()
    }

    /// The `METHOD target, Host: host` summary Pingora writes into its own
    /// lines, `Fail to proxy` among them. Pingora's default copies the
    /// client's request target and `Host` whole; each part is written here as
    /// a bounded excerpt ([`crate::log_excerpt`]) instead, so a client cannot
    /// make one failed request a line of tens of kilobytes.
    fn request_summary(&self, session: &Session, _ctx: &Self::CTX) -> String {
        let request = session.req_header();
        let host = request
            .headers
            .get(http::header::HOST)
            .map_or(Cow::Borrowed(""), |host| String::from_utf8_lossy(host.as_bytes()));
        format!(
            "{} {}, Host: {}",
            excerpt(request.method.as_str()),
            excerpt(&String::from_utf8_lossy(request.raw_path())),
            excerpt(&host),
        )
    }

    /// Select the upstream peer.
    ///
    /// Host routing, site-status checks and WAF header inspection all happen in
    /// [`request_filter`] (which runs *before* this stage in Pingora's fixed
    /// phase order).  By the time we get here `ctx.host_config` is guaranteed to
    /// be populated for any request that was allowed through, so we simply
    /// rebuild the peer from it.
    async fn upstream_peer(&self, session: &mut Session, ctx: &mut GatewayCtx) -> pingora_core::Result<Box<HttpPeer>> {
        // Streaming intent has to be read off the request: the peer is built
        // before any response byte exists. Only consulted when a read/write
        // bound is actually configured *and* the exemption is on.
        let streaming = self.upstream_timeouts.stream_exempt && is_streaming_request(session.req_header());

        let host_config = ctx.host_config.as_ref().ok_or_else(|| {
            pingora_core::Error::explain(
                pingora_core::ErrorType::ConnectProxyFailure,
                "internal: upstream_peer reached without a resolved host",
            )
        })?;

        // `upstream_ssl` when the operator set it, `ssl` otherwise — see
        // `HostConfig::upstream_uses_tls`. Shared with the HTTP/3 forwarder so
        // one host cannot dial its origin two different ways.
        let use_tls = host_config.upstream_uses_tls();

        // Multi-backend path: if this host has a registered load balancer, pick a
        // backend from the pool. The client IP (already resolved in
        // `request_filter`) feeds the IpHash strategy for sticky sessions.
        //
        // Every peer is built from a resolved `SocketAddr`, never from a name:
        // `HttpPeer::new` resolves a name itself and panics when it does not
        // resolve. The pick is the one the HTTP/3 forwarder makes too
        // (`LoadBalancer::pick`), so a site splits the same way on every
        // protocol.
        if let Some(lb) = self.lb_registry.get(&host_config.code) {
            let client_ip = ctx
                .request_ctx
                .as_ref()
                .map_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), |c| c.client_ip);

            if let Some((backend, peer_addr)) = lb.pick(client_ip).await {
                // Track the active connection for Least-Connections accounting;
                // released in `logging`. Guard against a retry re-entering this
                // callback by releasing any previously selected backend first.
                if let Some(prev) = ctx.selected_backend.take() {
                    prev.release_connection();
                }
                backend.acquire_connection();
                let sni = backend.host.clone();
                ctx.selected_backend = Some(backend);

                // Per request, so `debug`: at `info` (what the shipped unit
                // runs) a request flood becomes a log flood as well.
                debug!("Proxying {} → {} (load-balanced)", host_config.host, peer_addr);
                let mut peer = HttpPeer::new(peer_addr, use_tls, sni);
                self.upstream_timeouts.apply(&mut peer, streaming);
                return Ok(Box::new(peer));
            }
            // Empty pool, or no member resolves → fall through to the single
            // backend. Per request, so `debug`; an unresolvable member is
            // reported (rate-limited) by the pick.
            debug!(
                "Load balancer for host {} returned no backend; using single upstream",
                host_config.host
            );
        }

        // Single-backend path (unchanged, backward compatible). A name is looked
        // up here, asynchronously; one that does not resolve is a failed
        // upstream (502), not a panic.
        let Some(peer_addr) = upstream_addr::resolve(&host_config.remote_host, host_config.remote_port).await else {
            upstream_addr::report_unresolvable(&host_config.remote_host, "Upstream");
            // `HTTPStatus(502)`: a bare error type would be answered 500, and
            // this is an upstream that cannot be reached, not a fault here.
            return Err(pingora_core::Error::explain(
                pingora_core::ErrorType::HTTPStatus(502),
                "upstream host does not resolve",
            ));
        };
        debug!("Proxying {} → {}", host_config.host, peer_addr);
        let mut peer = HttpPeer::new(peer_addr, use_tls, host_config.remote_host.clone());
        self.upstream_timeouts.apply(&mut peer, streaming);
        Ok(Box::new(peer))
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut GatewayCtx) -> pingora_core::Result<bool> {
        // Start the request clock before anything can return early, so the
        // duration histogram covers ACME probes, 404s and refusals rather than
        // only the requests that made it to an upstream. `enabled()` gates the
        // clock read itself: with metrics off this is one `OnceLock` load and no
        // `clock_gettime`.
        if metrics::enabled() {
            ctx.started_at = Some(std::time::Instant::now());
        }

        // ── ACME HTTP-01 challenge (M-4) ──────────────────────────────────────
        // Answer Let's Encrypt validation probes before any host routing or WAF
        // inspection. Reads only the raw request path from the session and is
        // fully decoupled from `ctx.request_ctx`.
        let key_authorization = {
            let path = session.req_header().uri.path();
            self.acme_challenges.response_for_path(path)
        };
        if let Some(key_auth) = key_authorization {
            let mut response = pingora_http::ResponseHeader::build(200, None)?;
            response.insert_header("content-type", "text/plain")?;
            session.write_response_header(Box::new(response), false).await?;
            session.write_response_body(Some(Bytes::from(key_auth)), true).await?;
            return Ok(true);
        }

        // ── Health check endpoint (host-independent) ──────────────────────────
        let is_health = {
            let head = session.req_header();
            head.method.as_str() == "GET" && head.uri.path() == "/health"
        };
        if is_health {
            let _ = session.respond_error(200).await;
            return Ok(true);
        }

        // Track active HTTP/1.1, HTTP/2, and WebSocket connections for graceful
        // drain and per-kind caps (`D11`).
        if let Some(ref connections) = self.connections {
            let is_ws = session
                .req_header()
                .headers
                .get("upgrade")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
            let kind = if is_ws {
                crate::drain::ConnectionKind::WebSocket
            } else if session.is_http2() {
                crate::drain::ConnectionKind::Http2
            } else {
                crate::drain::ConnectionKind::Http1
            };
            if let Ok(guard) = connections.try_acquire(kind) {
                ctx.connection_guard = Some(guard);
            } else {
                session
                    .write_response_header(refusal_response_header(503)?, false)
                    .await?;
                session
                    .write_response_body(Some(Bytes::from_static(b"Service Unavailable")), true)
                    .await?;
                return Ok(true);
            }
        }

        // ── Header folding (must precede routing and inspection) ──────────────
        // Every value of a repeated header name is folded into one RFC-shaped
        // value so the detectors see the complete request, and the two abuse
        // cases that folding cannot represent faithfully are refused outright.
        let folded = fold_request_headers(&session.req_header().headers);
        if folded.duplicate_host {
            // RFC 9112 §3.2: more than one Host line is unroutable — we would
            // pick one and the origin might pick the other.
            metrics::record_budget_event(BudgetEvent::DuplicateHost);
            ctx.metric_action = Some(RequestAction::Block);
            // `action` is the metric's own label value, not a second spelling of
            // it: this refusal lands in `prxwaf_requests_total{action="block"}`
            // and an operator pivoting off that series has to be able to grep
            // the same token. Same for every refusal below.
            warn!(
                action = RequestAction::Block.label(),
                "Rejecting request with duplicate Host headers: ip={}",
                self.extract_client_ip(session)
            );
            session
                .write_response_header(refusal_response_header(400)?, false)
                .await?;
            session
                .write_response_body(Some(Bytes::from_static(b"Bad Request")), true)
                .await?;
            return Ok(true);
        }
        if let Some(name) = &folded.overflow {
            // The folded value would be incomplete; inspecting a truncated
            // header is exactly the bypass the fold closes, so refuse instead.
            // `fold_request_headers` records only the first offending name, so
            // which of the two bounds was hit is re-derived here rather than
            // threaded back out of the fold: over the line count, or over the
            // byte count.
            metrics::record_budget_event(
                if header_line_count(&session.req_header().headers, name) > MAX_HEADER_VALUES_PER_NAME {
                    BudgetEvent::HeaderValueCountExceeded
                } else {
                    BudgetEvent::HeaderFoldBytesExceeded
                },
            );
            ctx.metric_action = Some(RequestAction::Block);
            warn!(
                action = RequestAction::Block.label(),
                "Rejecting request: header '{}' exceeds the fold limits: ip={}",
                excerpt(name),
                self.extract_client_ip(session)
            );
            session
                .write_response_header(refusal_response_header(431)?, false)
                .await?;
            session
                .write_response_body(Some(Bytes::from_static(b"Request Header Fields Too Large")), true)
                .await?;
            return Ok(true);
        }
        let FoldedHeaders { mut headers, .. } = folded;

        // ── Routing authority (moved here from upstream_peer, C-1) ────────────
        // `route_request_authority` rather than `get_header("host")`, because
        // this call site serves h2 as well as HTTP/1.1, and since Pingora 0.9
        // neither protocol keeps its authority in the `Host` field alone: an h2
        // request carries it in `:authority`, which Pingora leaves in
        // `RequestHeader::uri`, and an HTTP/1.1 absolute-form request carries
        // it in the raw request target, which Pingora keeps out of the `Uri`
        // altogether. The resolver reads both places and applies one rule set
        // (see `crate::authority`); a target form this proxy does not serve is
        // its own refusal, distinct from a contradiction.
        let host_header = match authority_verdict(session.req_header()) {
            Ok(host_header) => host_header,
            Err(refusal) => {
                // Either way the request is not one this WAF can vouch for, and
                // picking a side is the desync itself: with a contradiction this
                // WAF would apply the policy of one authority while the origin
                // resolved its vhost from the other; with an unsupported target
                // Pingora would write the target to the origin verbatim while
                // the detectors had inspected a path of `/`. Deliberately not
                // attributed to any candidate host, so no site's block rate
                // carries the other's traffic.
                metrics::record_budget_event(refusal);
                ctx.metric_action = Some(RequestAction::Block);
                let reason = if refusal == BudgetEvent::UnsupportedRequestTarget {
                    "whose target is neither origin-form nor absolute-form"
                } else {
                    "whose Host disagrees with the request authority"
                };
                warn!(
                    action = RequestAction::Block.label(),
                    "Rejecting request {reason}: ip={}",
                    self.extract_client_ip(session)
                );
                session
                    .write_response_header(refusal_response_header(400)?, false)
                    .await?;
                session
                    .write_response_body(Some(Bytes::from_static(b"Bad Request")), true)
                    .await?;
                return Ok(true);
            }
        };

        // The detectors must not see a different request depending on the wire
        // protocol: CRS-920350 reads the `Host` header to flag a numeric-IP
        // vhost, and it has to see the same value on h2, where that value
        // arrived as `:authority` and no `Host` field exists at all, and on an
        // HTTP/1.1 absolute-form request sent without one. `entry` rather than
        // `insert` so a client-sent `Host`, already proven byte-equal above,
        // stays exactly as it was received.
        if !host_header.is_empty() {
            headers.entry("host".to_string()).or_insert_with(|| host_header.clone());
        }
        ctx.routed_authority = Some(host_header.clone());

        debug!("Routing request for host: {}", host_header);

        let Some(host_config) = self.router.resolve(&host_header) else {
            // Unknown host: previously fell through to a pass-through; now we
            // respond 404 so unrouted traffic is never forwarded / inspected.
            //
            // Counted under the fixed `__unrouted__` label, never under the
            // name the client sent: that name is the client's choice, and
            // interning it would let any client name a series, break the
            // scrape's quoting or use up the bounded host slots. The log line
            // below carries the name.
            ctx.metric_host = HostSlot::UNROUTED;
            warn!(
                action = RequestAction::Block.label(),
                "No route found for host: {}",
                excerpt(&host_header)
            );
            // Counted as a Block: the WAF refused it and nothing reached an
            // upstream. `prxwaf_responses_total{status="4xx"}` carries the 404
            // itself, so the two together separate "refused by routing" from
            // "refused by detection", which `prxwaf_detections_total` answers.
            ctx.metric_action = Some(RequestAction::Block);
            session
                .write_response_header(refusal_response_header(404)?, false)
                .await?;
            session
                .write_response_body(Some(Bytes::from_static(b"Not Found")), true)
                .await?;
            return Ok(true);
        };

        // Intern the host label once, from the configured host this request
        // routed to. Everything downstream indexes with the integer, so this is
        // the only hash+probe on the request path, and the configured hosts
        // were already interned when they were registered.
        ctx.metric_host = metrics::resolve_host(&host_config);

        // Site administratively closed → 503 (previously an opaque proxy error).
        if !host_config.start_status {
            warn!(
                action = RequestAction::Block.label(),
                "Site closed for host: {}",
                excerpt(&host_header)
            );
            ctx.metric_action = Some(RequestAction::Block);
            session
                .write_response_header(refusal_response_header(503)?, false)
                .await?;
            session
                .write_response_body(Some(Bytes::from_static(b"Service Unavailable")), true)
                .await?;
            return Ok(true);
        }

        let upstream_addr = format!("{}:{}", host_config.remote_host, host_config.remote_port);
        ctx.upstream_addr = Some(upstream_addr);
        ctx.host_config = Some(Arc::clone(&host_config));

        // ── HTTP request-smuggling structural detection (shadow / log-only) ───
        // Inspect the *raw* request framing headers (the `RequestCtx` HashMap
        // collapses duplicates, so we must read `HeaderMap` directly). Cheap:
        // two `get_all` walks, zero allocation for a clean request, no body
        // access. Matches are logged only — the request continues unchanged and
        // the allow/block decision below is untouched.
        if self.smuggling_detection {
            let findings = crate::smuggling::detect(&session.req_header().headers);
            if !findings.is_empty() {
                let client_ip = self.extract_client_ip(session);
                let path = session.req_header().uri.path();
                crate::smuggling::log_findings(&findings, client_ip, &host_header, path);
            }
        }

        // ── WAF header-phase inspection ───────────────────────────────────────
        let mut request_ctx = self.build_request_ctx(session, host_config, headers);
        // For interactive challenge verification POSTs with a body, read the
        // bounded application/x-www-form-urlencoded body here so tokens stay
        // out of the URL query string. Skip when no body is declared so Pingora
        // never blocks on a bodyless POST.
        if request_ctx.path == waf_common::challenge::CHALLENGE_PATH
            && request_ctx.method.eq_ignore_ascii_case("POST")
            && (request_ctx.content_length > 0 || request_ctx.headers.contains_key("transfer-encoding"))
        {
            const MAX_CHALLENGE_BODY: usize = 4096;
            let mut body_buf = Vec::new();
            while body_buf.len() < MAX_CHALLENGE_BODY {
                match tokio::time::timeout(std::time::Duration::from_secs(2), session.read_request_body()).await {
                    Ok(Ok(Some(chunk))) if !chunk.is_empty() => {
                        let remaining = MAX_CHALLENGE_BODY.saturating_sub(body_buf.len());
                        let take = chunk.len().min(remaining);
                        if let Some(slice) = chunk.get(..take) {
                            body_buf.extend_from_slice(slice);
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
        let client_ip = request_ctx.client_ip;
        // Logged only, and the client's choice: bounded and escaped.
        let path_text = request_ctx.path.clone();
        let path = excerpt(&path_text);
        let host = request_ctx.host.clone();

        // Initialise the Lane 2 budget from the engine's compiled config so the
        // header and body phases of this request share one budget (plan §12.3).
        ctx.content_inspection = self.engine.new_content_inspection_state();

        // ctx is &mut so the engine can enrich it with GeoIP
        let decision = self
            .engine
            .inspect_with_state(&mut request_ctx, &mut ctx.content_inspection)
            .await;

        // Persist the (GeoIP-enriched) request context for the body phase and logging.
        ctx.request_ctx = Some(request_ctx);

        // Record the decision even when it allows: `LogOnly` is an allow for
        // the request and a detection for the operator, and the two must not be
        // conflated. `record_detection` fires from the engine, which is the only
        // place that knows which phase produced the verdict.
        if let Some(action) = request_action_of(&decision.action) {
            ctx.metric_action = Some(action);
        }

        // The phase that produced the verdict, spelled as
        // `prxwaf_detections_total{phase=…}` spells it. `Phase::to_string()` —
        // which is what `attack_logs.phase` stores — renders "SQL Injection",
        // and a log carrying that form would be a third spelling of a thing
        // that already has two.
        let detected_phase = decision.result.as_ref().map(|r| r.phase.metric_label());

        if !decision.is_allowed() {
            match &decision.action {
                WafAction::Block { status, body } => {
                    warn!(
                        action = RequestAction::Block.label(),
                        phase = detected_phase,
                        "WAF blocked request: ip={client_ip} path={path} host={host}"
                    );
                    let status_code = *status;
                    let body_str = body.clone().unwrap_or_else(|| "Access Denied".to_string());

                    session
                        .write_response_header(block_response_header(status_code)?, false)
                        .await?;
                    let body_bytes = Bytes::from(body_str);
                    session.write_response_body(Some(body_bytes), true).await?;
                    return Ok(true);
                }
                WafAction::Redirect { url } => {
                    // Previously silent. A redirect verdict increments
                    // `prxwaf_requests_total{action="redirect"}` exactly as a
                    // block increments its own label, and a counter that moves
                    // with nothing in the log to explain it is the shape of
                    // divergence this pass exists to remove. Same frequency
                    // class as a block — it fires only when a configured rule
                    // resolves to `redirect` — so it costs what the block line
                    // costs. The destination is operator-configured, not
                    // request-controlled, so naming it is safe.
                    warn!(
                        action = RequestAction::Redirect.label(),
                        phase = detected_phase,
                        "WAF redirected request: ip={client_ip} path={path} host={host} to={url}"
                    );
                    session
                        .write_response_header(redirect_response_header(url)?, true)
                        .await?;
                    return Ok(true);
                }
                WafAction::Respond { status, headers, body } => {
                    // The challenge page or its verification (B07): answered
                    // here, never forwarded.
                    debug!(
                        action = RequestAction::Challenge.label(),
                        phase = detected_phase,
                        "WAF answered a challenge step: ip={client_ip} path={path} host={host} status={status}"
                    );
                    write_waf_answer(session, *status, headers, body).await?;
                    return Ok(true);
                }
                WafAction::Allow | WafAction::LogOnly => {}
            }
        }

        // ── WebSocket upgrade with a body (MF-18) ─────────────────────────────
        // Pingora reads every client byte after a `101` as upgraded, so the
        // rest of a declared body would follow the switch uninspected while an
        // origin that honours the declared length reads it as HTTP. Real
        // WebSocket clients send a bodyless `GET`; refuse anything else before
        // a byte of it is read or forwarded. Other upgrade tokens never switch
        // (`crate::upgrade`), so they are left to the body inspector.
        let request_headers = &session.req_header().headers;
        if is_websocket_upgrade(request_headers) && declares_body(request_headers) {
            ctx.metric_action = Some(RequestAction::Block);
            warn!(
                action = RequestAction::Block.label(),
                "Refusing a WebSocket upgrade request that declares a body: ip={client_ip} path={path} host={host}"
            );
            session
                .write_response_header(refusal_response_header(400)?, false)
                .await?;
            session
                .write_response_body(Some(Bytes::from_static(b"Bad Request")), true)
                .await?;
            return Ok(true);
        }

        // ── Request body content coding (MF-21) ───────────────────────────────
        // A body in a content coding is inspected as the encoded bytes, which
        // no detector can read, while an origin that decodes request bodies
        // acts on the plain text. Refused here, after the header phase has run
        // (so blocklists, rate limits and header detections still apply and
        // still win), and before a byte of the body is read or forwarded.
        if self.request_hygiene.refuses_body_coding(&session.req_header().headers) {
            ctx.metric_action = Some(RequestAction::Block);
            warn!(
                action = RequestAction::Block.label(),
                "Refusing a request body in a content coding the detectors cannot read: ip={client_ip} path={path} \
                 host={host}"
            );
            session
                .write_response_header(unsupported_coding_response_header()?, false)
                .await?;
            session
                .write_response_body(Some(Bytes::from_static(b"Unsupported Media Type")), true)
                .await?;
            return Ok(true);
        }

        // ── Response cache lookup ─────────────────────────────────────────────
        // Runs only after the WAF has cleared the request (a cache hit still
        // must pass every detection above; it only lets us skip the upstream).
        if let Some(cache) = &self.cache
            && let Some(key) = self.cacheable_request_key(session, ctx, cache)
        {
            if let Some(hit) = cache.get(&key).await {
                ctx.cache_hit = true;
                let mut response = ResponseHeader::build(hit.status, None)?;
                for (name, value) in &hit.headers {
                    // `append`, not `insert`: a repeated header (several `Link`
                    // lines, say) is replayed line for line. Individual
                    // malformed headers must not fail the whole response; skip
                    // them rather than aborting.
                    let _ = response.append_header(name.clone(), value.clone());
                }
                let _ = response.insert_header("x-cache", "HIT");
                session.write_response_header(Box::new(response), false).await?;
                session.write_response_body(Some(hit.body.clone()), true).await?;
                return Ok(true);
            }
            // Miss: remember the key and current generation so the response
            // phase can store the result only if no purge happened in flight.
            ctx.cache_generation = Some(cache.snapshot_generation(&key));
            ctx.cache_key = Some(key);
        }

        // ── Authorized reverse-tunnel origin forwarding (D24) ─────────────────
        if let Some(tunnels) = &self.tunnel_registry
            && let Some(req_ctx) = ctx.request_ctx.as_ref()
            && tunnels.tunnel_for_host(&req_ctx.host_config.code).await.is_some()
        {
            let mut body_bytes = Vec::new();
            if req_ctx.content_length > 0 || req_ctx.headers.contains_key("transfer-encoding") {
                const MAX_TUNNEL_BODY: usize = 1024 * 1024;
                while body_bytes.len() < MAX_TUNNEL_BODY {
                    match tokio::time::timeout(std::time::Duration::from_secs(5), session.read_request_body()).await {
                        Ok(Ok(Some(chunk))) if !chunk.is_empty() => {
                            let rem = MAX_TUNNEL_BODY.saturating_sub(body_bytes.len());
                            let take = chunk.len().min(rem);
                            if let Some(s) = chunk.get(..take) {
                                body_bytes.extend_from_slice(s);
                            }
                            if req_ctx.content_length > 0
                                && u64::try_from(body_bytes.len()).unwrap_or(u64::MAX) >= req_ctx.content_length
                            {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            }
            let path_and_query = if req_ctx.query.is_empty() {
                req_ctx.path.clone()
            } else {
                format!("{}?{}", req_ctx.path, req_ctx.query)
            };
            let fwd_headers: Vec<(String, String)> =
                req_ctx.headers.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            let tunnel_req = crate::tunnel::TunnelHttpRequest::from_parts(
                req_ctx.req_id.clone(),
                req_ctx.method.clone(),
                path_and_query,
                fwd_headers,
                &body_bytes,
            );
            if let Some(result) = tunnels.forward_for_host(&req_ctx.host_config.code, tunnel_req).await {
                match result {
                    Ok(resp) => {
                        let status = if (100..=599).contains(&resp.status) {
                            resp.status
                        } else {
                            502
                        };
                        let mut header = ResponseHeader::build(status, None)?;
                        for (k, v) in &resp.headers {
                            let _ = header.append_header(k.clone(), v.clone());
                        }
                        let _ = header.insert_header("x-prx-tunnel", "forwarded");
                        let resp_body = resp.decode_body().unwrap_or_default();
                        session.write_response_header(Box::new(header), false).await?;
                        session.write_response_body(Some(Bytes::from(resp_body)), true).await?;
                        return Ok(true);
                    }
                    Err(err) => {
                        let status = match err {
                            crate::tunnel::TunnelForwardError::Timeout => 504,
                            crate::tunnel::TunnelForwardError::Overloaded => 429,
                            _ => 503,
                        };
                        warn!(host = %req_ctx.host_config.code, error = %err, "Tunnel forwarding failed");
                        let header = ResponseHeader::build(status, None)?;
                        session.write_response_header(Box::new(header), false).await?;
                        session
                            .write_response_body(Some(Bytes::from(format!("Tunnel unavailable: {err}"))), true)
                            .await?;
                        return Ok(true);
                    }
                }
            }
        }

        Ok(false)
    }

    /// Make the origin's request the request the detectors inspected.
    ///
    /// An absolute-form HTTP/1.1 target is rewritten to origin-form here and,
    /// when the client sent no `Host`, the upstream request is given the
    /// routed authority as its `Host` — see
    /// [`crate::authority::rewrite_absolute_form_to_origin`].
    ///
    /// The forwarding headers are the gateway's own (MF-17, D-8):
    /// `X-Forwarded-For`, `X-Real-IP` and `X-Forwarded-Proto` are written by
    /// [`ForwardingHeaders`], the client-IP aliases are dropped, and the
    /// client routing headers
    /// ([`crate::request_hygiene::CLIENT_ROUTING_HEADERS`]) are dropped unless
    /// `[proxy] forward_client_host_headers` is on, each in every spelling a
    /// CGI-style origin reads as the same header. Pingora runs this for every upstream
    /// attempt on a fresh copy of the client's request, so a retry gets the
    /// same answer.
    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut GatewayCtx,
    ) -> pingora_core::Result<()> {
        if let Some(authority) = ctx.routed_authority.as_deref()
            && rewrite_absolute_form_to_origin(upstream_request, authority)?
        {
            debug!("Rewrote an absolute-form request target to origin-form for the upstream: host={authority}");
        }
        // Several `Cookie` lines (HTTP/1.1 repeats, HTTP/2 crumbs) reach the
        // origin as the one line the detectors inspected.
        if let Some(cookie) = joined_cookie_lines(&upstream_request.headers) {
            upstream_request.insert_header(http::header::COOKIE, cookie)?;
        }
        self.rewrite_forwarding_headers(session, upstream_request, ctx)
    }

    /// Inspect the request body window by window and release each window to the
    /// upstream only after it has been scanned.
    ///
    /// This callback is invoked for each body chunk *before* it is forwarded.
    /// Chunks are buffered (and withheld from the upstream) until a full
    /// inspection window — or the end of the stream — is available; the window
    /// is then handed to the WAF and, if clean, forwarded. Consecutive windows
    /// overlap, so a payload split across a boundary is still seen contiguously.
    ///
    /// Unlike the previous implementation this never stops inspecting after the
    /// first window: a request that pads 64 KiB of harmless bytes in front of
    /// its payload no longer bypasses body detection. Bodies larger than the
    /// policy's inspected-byte ceiling are refused with `413` by default (see
    /// [`crate::context::BodyInspectionPolicy`]).
    ///
    /// After a `101 Switching Protocols` Pingora keeps calling this for the
    /// client's bytes, which then belong to another protocol: they are relayed
    /// as they arrive, untouched and uninspected ([`Self::relay_upgraded`]).
    async fn request_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut GatewayCtx,
    ) -> pingora_core::Result<()> {
        if session.was_upgraded() {
            return Self::relay_upgraded(body.as_ref(), ctx);
        }

        let step = ctx.body_inspector.push(body.take(), end_of_stream);

        // Nothing may leave the WAF until its window has been scanned; the
        // release happens at the end of this function. Note that a `None` body
        // means *end of body* to Pingora (it flags `upstream_end_of_body` and
        // terminates the upstream stream), so a withheld chunk must be an
        // **empty** `Bytes` — Pingora skips writing it and keeps the stream
        // open. `None` is only correct once the downstream really is done.
        *body = withheld_body(end_of_stream);

        if step.reject {
            metrics::record_budget_event(BudgetEvent::RequestBodyRejected);
            ctx.metric_action = Some(RequestAction::Block);
            let policy = body_inspection_policy();
            let (ip, path, host) = ctx.request_ctx.as_ref().map_or_else(
                || (String::from("unknown"), String::new(), String::new()),
                |c| (c.client_ip.to_string(), c.path.clone(), c.host.clone()),
            );
            warn!(
                action = RequestAction::Block.label(),
                "WAF rejected request body over the {} byte inspection ceiling: ip={ip} path={} host={host}",
                policy.max_total_bytes,
                excerpt(&path),
            );
            if !response_started(session) {
                session
                    .write_response_header(refusal_response_header(413)?, false)
                    .await?;
                session
                    .write_response_body(Some(Bytes::from_static(b"Payload Too Large")), true)
                    .await?;
            }
            return Err(pingora_core::Error::explain(
                pingora_core::ErrorType::HTTPStatus(413),
                "request body exceeds the WAF inspection ceiling",
            ));
        }

        if step.over_cap {
            // Only reachable under the opt-in fail-open policy — never silent.
            // docs/dos-budget.md §1.1 recorded that this path had a WARN and no
            // counter, so an operator could not alert on how much traffic was
            // being forwarded past the inspection ceiling. This is that counter.
            metrics::record_budget_event(BudgetEvent::RequestBodyForwardedUninspected);
            let policy = body_inspection_policy();
            warn!(
                "Request body exceeds the {} byte inspection ceiling; remaining bytes are forwarded UNINSPECTED \
                 (PRXWAF_BODY_INSPECT_OVERFLOW=log): ip={} path={}",
                policy.max_total_bytes,
                ctx.request_ctx
                    .as_ref()
                    .map_or_else(String::new, |c| c.client_ip.to_string()),
                excerpt(ctx.request_ctx.as_ref().map_or("", |c| c.path.as_str())),
            );
        }

        let window = step.window();
        // C02: the end of a body the API schema validator waits for.
        let finish_api_body = end_of_stream && ctx.content_inspection.api_body_pending();
        if window.is_none() && !finish_api_body {
            *body = release_body(step.forward, end_of_stream);
            return Ok(());
        }

        // A RequestCtx clone whose body is this window.
        let Some(mut request_ctx) = ctx.request_ctx.clone() else {
            *body = release_body(step.forward, end_of_stream);
            return Ok(());
        };

        // Run body-phase WAF inspection (content detectors only — CC / IP / URL
        // / geo / bouncer / community already ran once in the header phase).
        // Shares the header phase's Lane 2 budget (plan §12.3). The window
        // carries its offset, which lets the structured-body scanner skip the
        // replayed overlap and carry one JSON/XML parse across the whole body.
        let mut decision = match window {
            Some(window) => {
                window
                    .inspect(&self.engine, &mut request_ctx, &mut ctx.content_inspection)
                    .await
            }
            None => WafDecision::allow(),
        };

        // C02: once the whole body has been seen, validate it against the
        // route's schema, before the last window is released upstream. The
        // same call ends the HTTP/3 body phase.
        if finish_api_body && decision.is_allowed() {
            if let Some(action) = request_action_of(&decision.action) {
                ctx.metric_action = Some(action);
            }
            let total = u64::try_from(ctx.body_inspector.total()).unwrap_or(u64::MAX);
            decision = self
                .engine
                .finish_body(&request_ctx, &mut ctx.content_inspection, total);
        }

        if let Some(action) = request_action_of(&decision.action) {
            ctx.metric_action = Some(action);
        }

        let detected_phase = decision.result.as_ref().map(|r| r.phase.metric_label());

        if !decision.is_allowed() {
            match &decision.action {
                WafAction::Block {
                    status,
                    body: block_body,
                } => {
                    warn!(
                        action = RequestAction::Block.label(),
                        phase = detected_phase,
                        "WAF blocked request (body): ip={} path={} host={}",
                        request_ctx.client_ip,
                        excerpt(&request_ctx.path),
                        request_ctx.host,
                    );
                    let status_code = *status;
                    if !response_started(session) {
                        let body_str = block_body.clone().unwrap_or_else(|| "Access Denied".to_string());
                        session
                            .write_response_header(block_response_header(status_code)?, false)
                            .await?;
                        let body_bytes = Bytes::from(body_str);
                        session.write_response_body(Some(body_bytes), true).await?;
                    }

                    return Err(pingora_core::Error::explain(
                        pingora_core::ErrorType::HTTPStatus(status_code),
                        "WAF blocked request body",
                    ));
                }
                WafAction::Redirect { url } => {
                    warn!(
                        action = RequestAction::Redirect.label(),
                        phase = detected_phase,
                        "WAF redirected request (body): ip={} path={} host={} to={url}",
                        request_ctx.client_ip,
                        excerpt(&request_ctx.path),
                        request_ctx.host,
                    );
                    if !response_started(session) {
                        session
                            .write_response_header(redirect_response_header(url)?, true)
                            .await?;
                    }

                    return Err(pingora_core::Error::explain(
                        pingora_core::ErrorType::HTTPStatus(302),
                        "WAF redirected request",
                    ));
                }
                WafAction::Respond { status, headers, body } => {
                    // The engine answers body-phase challenge matches with the
                    // non-interactive policy; written as given if it ever
                    // does not.
                    if !response_started(session) {
                        write_waf_answer(session, *status, headers, body).await?;
                    }
                    return Err(pingora_core::Error::explain(
                        pingora_core::ErrorType::HTTPStatus(*status),
                        "WAF answered the request",
                    ));
                }
                WafAction::Allow | WafAction::LogOnly => {}
            }
        }

        // Scanned and clean: release this window to the upstream.
        *body = release_body(step.forward, end_of_stream);

        Ok(())
    }

    /// Refuse a `101` that is not this request's WebSocket handshake, arm the
    /// response-phase WAF for this response, then capture the upstream
    /// response headers and decide whether the body is worth buffering for a
    /// cache store. The cache half runs only when the request was a cache-store
    /// candidate (`ctx.cache_key` set in `request_filter`).
    ///
    /// Note what is **not** happening here: the status is not being held back.
    /// By the time this returns, Pingora writes the header task straight to the
    /// downstream socket (`proxy_h1.rs`, `write_response_tasks`), so nothing the
    /// body phase later discovers can change it. See [`crate::response`] for why
    /// that constraint is structural and what the response phase does instead.
    async fn upstream_response_filter(
        &self,
        session: &mut Session,
        upstream_response: &mut pingora_http::ResponseHeader,
        ctx: &mut GatewayCtx,
    ) -> pingora_core::Result<()>
    where
        Self::CTX: Send + Sync,
    {
        // ── Protocol switch (MF-18) ───────────────────────────────────────────
        // Past a `101` the client's bytes reach the origin uninspected, so the
        // switch must be one the origin really made: the completed WebSocket
        // handshake of this request, between two HTTP/1.1 peers. A
        // status-reflecting endpoint answers `101` and keeps reading HTTP.
        // Refused here, before Pingora writes the `101` downstream, so the
        // session never turns upgraded and the client gets a `502` on a
        // connection that is then closed.
        let request = session.req_header();
        if upstream_response.status == http::StatusCode::SWITCHING_PROTOCOLS
            && !relays_switch(
                request.version,
                &request.headers,
                upstream_response.version,
                &upstream_response.headers,
            )
        {
            metrics::record_budget_event(BudgetEvent::UnverifiedUpgradeResponse);
            warn!(
                "Refusing a 101 from the upstream that is not an HTTP/1.1 switch completing the client's WebSocket \
                 handshake: ip={} path={} host={} upstream={}",
                ctx.request_ctx
                    .as_ref()
                    .map_or_else(|| "unknown".to_owned(), |c| c.client_ip.to_string()),
                excerpt(ctx.request_ctx.as_ref().map_or("", |c| c.path.as_str())),
                ctx.request_ctx.as_ref().map_or("", |c| c.host.as_str()),
                ctx.upstream_addr.as_deref().unwrap_or("unknown"),
            );
            return Err(pingora_core::Error::explain(
                pingora_core::ErrorType::HTTPStatus(502),
                "upstream 101 is not an HTTP/1.1 switch completing the WebSocket handshake",
            ));
        }

        // ── Response-phase WAF arming ─────────────────────────────────────────
        // The `is_empty` test comes first and short-circuits everything: with no
        // registered response detector not a single header is folded and no
        // inspector is allocated, so this whole block is one pointer test.
        if !self.response_checks.is_empty() {
            let status = upstream_response.status.as_u16();
            let guard_status = ctx.host_config.as_ref().is_some_and(|h| h.guard_status);
            let header_str = |name: &str| {
                upstream_response
                    .headers
                    .get(name)
                    .and_then(|v| std::str::from_utf8(v.as_bytes()).ok())
            };
            // Gate on the raw header map first; the fold only happens for a
            // response that is actually going to be inspected.
            let decision = response_gate(
                true,
                guard_status,
                status,
                header_str("content-type"),
                header_str("content-encoding"),
            );
            if decision.is_inspect() {
                let headers = fold_response_headers(&upstream_response.headers);
                ctx.response_inspection = Some(ResponseInspector::new(*response_inspection_policy(), status, headers));
            } else {
                debug!("Response phase skipped: {}", decision.reason());
            }
        }

        let Some(cache) = self.cache.as_ref() else {
            return Ok(());
        };
        let Some(bucket) = ctx.cache_key.as_ref().map(CacheKey::bucket) else {
            return Ok(());
        };

        // Early rejection, so a response that may not be stored is never
        // buffered. `put()` runs the same decision again as a safety net.
        let status = upstream_response.status.as_u16();
        let Some(headers) = storable_headers(&upstream_response.headers) else {
            debug!("Not caching: a response header value is not UTF-8 and could not be replayed verbatim");
            ctx.cache_key = None;
            return Ok(());
        };
        if let Err(reason) = cache.store_lifetime(bucket, status, &headers) {
            debug!(?reason, "Not caching the upstream response");
            ctx.cache_key = None;
            return Ok(());
        }

        ctx.cache_status = status;
        ctx.cache_headers = headers
            .into_iter()
            .filter(|(name, _)| !is_uncacheable_header(name))
            .collect();
        ctx.cache_store = true;
        Ok(())
    }

    /// Accumulate the upstream response body (bounded by [`CACHE_BODY_LIMIT`])
    /// and, at end of stream, hand the complete response off to the cache.
    ///
    /// This callback is synchronous, so the (async) `moka` insert is performed
    /// on a detached Tokio task rather than blocking the proxy hot path.
    fn upstream_response_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut GatewayCtx,
    ) -> pingora_core::Result<Option<std::time::Duration>> {
        // ── Response-phase WAF ────────────────────────────────────────────────
        // `response_inspection` is `None` unless `upstream_response_filter` armed
        // an inspector, which it only does when a response detector is
        // registered. With none registered this is the *only* difference from
        // the cache-only filter that shipped before: one `Option` test.
        //
        // It runs **before** the cache accumulator on purpose. In enforce mode
        // the inspector re-times chunks (withholding each one until its window
        // is scanned) without adding, dropping or reordering a byte, so the
        // accumulator below still sees the complete body in order — but only if
        // it reads `body` after the inspector has finished with it.
        if ctx.response_inspection.is_some()
            && let Err(e) = self.inspect_response_chunk(body, end_of_stream, ctx)
        {
            // The response was abandoned mid-stream; a partial body must never
            // reach the cache.
            ctx.cache_store = false;
            ctx.cache_key = None;
            ctx.cache_body.clear();
            return Err(e);
        }

        if !ctx.cache_store {
            return Ok(None);
        }

        // Buffer only up to what is actually cacheable.
        let body_limit = self.cache.as_deref().map_or(CACHE_BODY_LIMIT, cache_body_limit);

        if let Some(chunk) = body {
            if ctx.cache_body.len().saturating_add(chunk.len()) > body_limit {
                // Response too large to cache: abandon and release the buffer.
                // The body still streams to the client untouched — refused, not
                // truncated. Counted here because this short-circuit runs
                // before `ResponseCache::put`, which is where refusals are
                // otherwise tallied.
                debug!("Response exceeds {body_limit} byte cache limit; not caching");
                if let Some(cache) = &self.cache {
                    cache.note_oversize_reject();
                }
                ctx.cache_store = false;
                ctx.cache_key = None;
                ctx.cache_body.clear();
                return Ok(None);
            }
            ctx.cache_body.extend_from_slice(chunk);
        }

        if end_of_stream && let (Some(cache), Some(key)) = (self.cache.clone(), ctx.cache_key.take()) {
            let status = ctx.cache_status;
            let headers = std::mem::take(&mut ctx.cache_headers);
            let body_bytes = Bytes::copy_from_slice(&ctx.cache_body);
            let generation = ctx.cache_generation.take();
            ctx.cache_store = false;
            ctx.cache_body.clear();

            tokio::spawn(async move {
                if let Some(generation) = generation {
                    cache.put_if_fresh(key, generation, status, headers, body_bytes).await;
                } else {
                    cache.put(key, status, headers, body_bytes).await;
                }
            });
        }

        Ok(None)
    }

    /// Pingora's default retry policy, unchanged: an error after the upstream
    /// connection was made is retried only for an idempotent request whose
    /// body retry buffer is complete, and a `ReusedOnly` error only on a
    /// reused connection. When the request will be retried, body inspection
    /// starts over, because the retry replays the body from byte 0
    /// ([`GatewayCtx::restart_body_inspection`] says why that is safe).
    fn error_while_proxy(
        &self,
        peer: &HttpPeer,
        session: &mut Session,
        e: Box<pingora_core::Error>,
        ctx: &mut GatewayCtx,
        client_reused: bool,
    ) -> Box<pingora_core::Error> {
        let mut e = e.more_context(format!("Peer: {peer}"));
        if !session.req_header().method.is_idempotent() || session.as_ref().retry_buffer_truncated() {
            e.set_retry(false);
        } else {
            e.retry.decide_reuse(client_reused);
        }
        if will_retry(&e) {
            ctx.restart_body_inspection();
        }
        e
    }

    /// Pingora's default, which leaves the retry decision to the connector,
    /// plus the same restart as [`Self::error_while_proxy`]: the next attempt
    /// replays the retry buffer from byte 0 as well.
    fn fail_to_connect(
        &self,
        _session: &mut Session,
        _peer: &HttpPeer,
        ctx: &mut GatewayCtx,
        e: Box<pingora_core::Error>,
    ) -> Box<pingora_core::Error> {
        if will_retry(&e) {
            ctx.restart_body_inspection();
        }
        e
    }

    async fn logging(&self, session: &mut Session, error: Option<&pingora_core::Error>, ctx: &mut GatewayCtx) {
        // Pingora calls this exactly once per request on every path — the normal
        // finish (`pingora-proxy-0.9.0/src/lib.rs:533`), the `request_filter`
        // short-circuit where the WAF already wrote the response (`:1193`) and
        // the error path (`:1387`) — which makes it the only place a request
        // counter can be incremented exactly once. Recording at the decision
        // sites instead would double-count: a request is decided in the header
        // phase and again per body window.
        //
        // The default is `Allow`, because reaching here with no stashed decision
        // means nothing refused the request.
        let action = ctx.metric_action.unwrap_or(RequestAction::Allow);
        let written_status = session.response_written().map(|r| r.status.as_u16());
        let protocol = if session.is_http2() {
            metrics::TrafficProtocol::Http2
        } else {
            metrics::TrafficProtocol::Http1
        };
        let host_code = ctx.host_config.as_ref().map_or("__unrouted__", |hc| hc.code.as_str());
        metrics::record_traffic_completion(
            host_code,
            action,
            protocol,
            written_status,
            ctx.cache_hit,
            error.is_some() && written_status.is_none(),
        );

        if metrics::enabled() {
            let host = ctx.metric_host;
            metrics::record_request(host, action);
            // The status actually written downstream, not the one the WAF
            // intended: an upstream 502 and a WAF 403 are both interesting and
            // only this reads the real one.
            if let Some(status) = written_status {
                metrics::record_response(host, status);
            }
            if let Some(started) = ctx.started_at {
                metrics::record_request_duration(host, started.elapsed());
            }
        }

        // Release the load-balanced backend's active-connection slot (paired
        // with the acquire in `upstream_peer`) so Least-Connections accounting
        // stays balanced even on errors / early termination.
        if let Some(backend) = ctx.selected_backend.take() {
            backend.release_connection();
        }

        // An upstream timeout is a configured cut, not a mystery 502: say so at
        // WARN, naming the stage and the peer, so `[proxy.upstream_timeouts]`
        // can be tuned from the log instead of from guesswork. These error
        // types have no other source in this proxy — nothing else arms a timer
        // on the upstream connection.
        if let Some(err) = error {
            let stage = match err.etype() {
                pingora_core::ErrorType::ConnectTimedout => Some("connect"),
                pingora_core::ErrorType::ReadTimedout => Some("read"),
                pingora_core::ErrorType::WriteTimedout => Some("write"),
                _ => None,
            };
            if let Some(stage) = stage {
                metrics::record_budget_event(match err.etype() {
                    pingora_core::ErrorType::ConnectTimedout => BudgetEvent::UpstreamConnectTimeout,
                    pingora_core::ErrorType::WriteTimedout => BudgetEvent::UpstreamWriteTimeout,
                    _ => BudgetEvent::UpstreamReadTimeout,
                });
                warn!(
                    target: "waf.upstream_timeout",
                    "Upstream {stage} timeout ({}) → upstream={} host={} path={}",
                    self.upstream_timeouts.summary(),
                    ctx.upstream_addr.as_deref().unwrap_or("unknown"),
                    ctx.request_ctx.as_ref().map_or("unknown", |c| c.host.as_str()),
                    excerpt(ctx.request_ctx.as_ref().map_or("unknown", |c| c.path.as_str())),
                );
            }
        }

        if session.was_upgraded() {
            debug!(
                "Upgraded connection closed: {} client bytes relayed uninspected → upstream={}",
                ctx.upgraded_bytes,
                ctx.upstream_addr.as_deref().unwrap_or("unknown"),
            );
        }

        if let Some(req_ctx) = &ctx.request_ctx {
            debug!(
                "Request completed: {} {} {} → upstream={}",
                req_ctx.method,
                req_ctx.host,
                req_ctx.path,
                ctx.upstream_addr.as_deref().unwrap_or("unknown"),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The request exactly as `pingora-core`'s HTTP/1.1 server builds it.
    fn http1(target: &[u8], host_lines: &[&str]) -> RequestHeader {
        let mut head = RequestHeader::build("GET", target, None).expect("BUG: this request target parses");
        for line in host_lines {
            head.append_header(http::header::HOST, *line)
                .expect("a test Host line is a valid header value");
        }
        head
    }

    // ── `authority_verdict`: the four verdicts, wired to what request_filter does ──

    #[test]
    fn verdict_routes_on_host_alone() {
        assert_eq!(
            authority_verdict(&http1(b"/x", &["a.example"])).as_deref(),
            Ok("a.example")
        );
    }

    #[test]
    fn verdict_routes_on_the_target_authority_alone() {
        // Reading only `uri.authority()` — the Pingora 0.8 wiring — answers ""
        // here and 404s a request Pingora 0.9 delivers with a routable target.
        assert_eq!(
            authority_verdict(&http1(b"http://a.example/x", &[])).as_deref(),
            Ok("a.example")
        );
        assert_eq!(
            authority_verdict(&http1(b"http://a.example/x", &["a.example"])).as_deref(),
            Ok("a.example")
        );
    }

    #[test]
    fn verdict_for_no_authority_at_all_is_the_empty_string() {
        // Routed with an empty authority so it lands on the unknown-host 404.
        assert_eq!(authority_verdict(&http1(b"/x", &[])).as_deref(), Ok(""));
    }

    #[test]
    fn verdict_for_a_contradicted_pair_is_the_contradiction_refusal() {
        // Pingora 0.9 refuses this pair in read_request, so no wire request
        // reaches this arm; this test is what keeps the arm honest.
        assert_eq!(
            authority_verdict(&http1(b"http://a.example/x", &["b.example"])),
            Err(BudgetEvent::ContradictedAuthority)
        );
        assert_eq!(
            authority_verdict(&http1(b"http://a.example/x", &[""])),
            Err(BudgetEvent::ContradictedAuthority)
        );
    }

    #[test]
    fn verdict_for_an_unsupported_target_is_its_own_refusal() {
        // Not "" (a 404 with no counter) and never a route: Pingora would
        // forward `GET a.example:443 HTTP/1.1` verbatim.
        for target in [&b"a.example:443"[..], b"foo:bar", b"ftp://a.example/x"] {
            assert_eq!(
                authority_verdict(&http1(target, &["a.example"])),
                Err(BudgetEvent::UnsupportedRequestTarget),
                "{}",
                String::from_utf8_lossy(target)
            );
        }
    }

    /// Pingora reads `None` as "downstream body finished". A chunk that is only
    /// being held back for inspection must therefore be an empty `Bytes`,
    /// otherwise the upstream stream is closed mid-request and the body is
    /// truncated.
    #[test]
    fn withheld_chunk_is_empty_not_none() {
        assert_eq!(withheld_body(false), Some(Bytes::new()));
        assert_eq!(withheld_body(true), None);
    }

    /// The header phase and the body phase both stash a decision, and the body
    /// phase runs last. A plain allow must not be able to overwrite a `LogOnly`
    /// the header phase already recorded, which is why this returns `None`
    /// rather than `Some(Allow)`.
    #[test]
    fn a_plain_allow_does_not_overwrite_an_earlier_decision() {
        assert_eq!(request_action_of(&WafAction::Allow), None);
        assert_eq!(request_action_of(&WafAction::LogOnly), Some(RequestAction::LogOnly));
        assert_eq!(
            request_action_of(&WafAction::Block {
                status: 403,
                body: None
            }),
            Some(RequestAction::Block)
        );
        assert_eq!(
            request_action_of(&WafAction::Redirect {
                url: "https://example.test/".to_string()
            }),
            Some(RequestAction::Redirect)
        );
    }

    /// The two `431` causes are distinguished by re-counting the header lines,
    /// so the count has to be right — including for a name the request does not
    /// carry at all, which the fold cannot produce but a future caller could.
    #[test]
    fn header_lines_are_counted_per_name() {
        let mut headers = http::HeaderMap::new();
        for value in ["a=1", "b=2", "c=3"] {
            headers.append(
                http::HeaderName::from_static("cookie"),
                http::HeaderValue::from_static(value),
            );
        }
        assert_eq!(header_line_count(&headers, "cookie"), 3);
        assert_eq!(header_line_count(&headers, "user-agent"), 0);
        // An unparseable name cannot index a HeaderMap; report zero rather than
        // failing the refusal path that is trying to emit a metric.
        assert_eq!(header_line_count(&headers, "not a header name"), 0);
    }

    // ── Responses the WAF writes itself ─────────────────────────────────────

    fn header_str<'a>(response: &'a ResponseHeader, name: &str) -> Option<&'a str> {
        response.headers.get(name).and_then(|v| v.to_str().ok())
    }

    /// GW-17: a block page is typed, never sniffed and never cached.
    #[test]
    fn block_responses_carry_type_nosniff_and_no_store() {
        for status in [403, 406, 429] {
            let response = block_response_header(status).expect("block header builds");
            assert_eq!(response.status.as_u16(), status);
            assert_eq!(header_str(&response, "content-type"), Some("text/html; charset=utf-8"));
            assert_eq!(header_str(&response, "cache-control"), Some("no-store"));
            assert_eq!(header_str(&response, "x-content-type-options"), Some("nosniff"));
        }
    }

    #[test]
    fn plain_refusals_carry_type_nosniff_and_no_store() {
        for status in [400, 404, 413, 431, 503] {
            let response = refusal_response_header(status).expect("refusal header builds");
            assert_eq!(response.status.as_u16(), status);
            assert_eq!(header_str(&response, "content-type"), Some("text/plain; charset=utf-8"));
            assert_eq!(header_str(&response, "cache-control"), Some("no-store"));
            assert_eq!(header_str(&response, "x-content-type-options"), Some("nosniff"));
        }
    }

    /// The WAF's redirect is never cached or sniffed either.
    #[test]
    fn redirects_carry_location_nosniff_and_no_store() {
        let response = redirect_response_header("https://shop.example/blocked").expect("redirect header builds");
        assert_eq!(response.status.as_u16(), 302);
        assert_eq!(header_str(&response, "location"), Some("https://shop.example/blocked"));
        assert_eq!(header_str(&response, "cache-control"), Some("no-store"));
        assert_eq!(header_str(&response, "x-content-type-options"), Some("nosniff"));
    }

    #[test]
    fn released_window_is_forwarded_verbatim() {
        let window = Bytes::from_static(b"user=alice");
        assert_eq!(release_body(Some(window.clone()), false), Some(window.clone()));
        assert_eq!(release_body(Some(window.clone()), true), Some(window));
        // Nothing to release yet: withhold rather than terminate the stream.
        assert_eq!(release_body(None, false), Some(Bytes::new()));
        assert_eq!(release_body(None, true), None);
    }

    // ── Cache store capture ──────────────────────────────────────────────────

    /// Every line is captured, so the store decision reads the second
    /// `Cache-Control` line too, not only the first.
    #[test]
    fn storable_headers_keep_every_line() {
        let mut headers = http::HeaderMap::new();
        headers.append("cache-control", http::HeaderValue::from_static("public, max-age=60"));
        headers.append("cache-control", http::HeaderValue::from_static("private"));
        headers.append("link", http::HeaderValue::from_static("</a.css>; rel=preload"));
        let captured = storable_headers(&headers).expect("all values are UTF-8");
        assert_eq!(captured.len(), 3);
        let cache = ResponseCache::new(8, 60, 3600);
        assert_eq!(
            cache.store_lifetime(crate::cache::EncodingBucket::Identity, 200, &captured),
            Err(crate::cache::StoreRefusal::Forbidden)
        );
    }

    /// A value a `String` cannot hold verbatim makes the response unstorable,
    /// rather than stored with that header silently missing.
    #[test]
    fn storable_headers_refuse_a_non_utf8_value() {
        let mut headers = http::HeaderMap::new();
        headers.append("cache-control", http::HeaderValue::from_static("public, max-age=60"));
        headers.append(
            "content-disposition",
            http::HeaderValue::from_bytes(b"attachment; filename=\"r\xe9sum\xe9.pdf\"")
                .expect("obs-text is a valid value"),
        );
        assert!(storable_headers(&headers).is_none());
    }
}
