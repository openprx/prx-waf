//! What the origin is told about the client, and which request bodies are not
//! relayed at all (MF-17, MF-21; owner decision D-8).
//!
//! The detectors inspect the request line, `Host`, the headers and the body
//! as the client sent them. Two things can make the origin act on something
//! else:
//!
//! - **Forwarding headers.** An origin learns the client address and scheme
//!   from `X-Forwarded-For`, `X-Real-IP` and `X-Forwarded-Proto` (some read
//!   [`CLIENT_IP_ALIASES`] such as `True-Client-IP` first), and several
//!   frameworks take the request's real path, host, port or scheme from
//!   [`CLIENT_ROUTING_HEADERS`]. Forwarded as the client wrote them, they let
//!   a client choose its own address for the origin's allowlists and rate
//!   limits, or have `/public` inspected and `/admin` served. The gateway
//!   therefore writes the first three itself, never forwards the client-IP
//!   aliases, and drops the routing headers unless `[proxy]
//!   forward_client_host_headers` is on.
//!
//!   Names are compared the way CGI-style servers read them: ASCII
//!   case-insensitively, with every byte that is not a letter or digit read
//!   as `-`. Rack, CGI and `FastCGI` gateways turn both `X-Forwarded-For` and
//!   `X_Forwarded_For` into `HTTP_X_FORWARDED_FOR`, and PHP and Apache 2.2
//!   fold `X.Forwarded.For` into it as well, so such a spelling would merge
//!   with, or override, the gateway's own header.
//! - **Content codings.** A body declared `Content-Encoding: gzip` is inspected
//!   as compressed bytes, which no detector can read, while an origin that
//!   decodes request bodies acts on the plain text. Such a request is refused
//!   with `415` unless `[proxy] request_content_encoding = "passthrough"`.
//!
//! Shared by the HTTP/1.1 and HTTP/2 proxy ([`crate::proxy`]) and the HTTP/3
//! forwarder ([`crate::http3`]), so the protocols cannot drift apart.

use std::net::IpAddr;

use http::{HeaderMap, HeaderValue};
use waf_common::config::{ProxyConfig, RequestContentEncoding};

/// `X-Forwarded-For`, as written to the origin.
pub const X_FORWARDED_FOR: &str = "X-Forwarded-For";
/// `X-Real-IP`, as written to the origin.
pub const X_REAL_IP: &str = "X-Real-IP";
/// `X-Forwarded-Proto`, as written to the origin.
pub const X_FORWARDED_PROTO: &str = "X-Forwarded-Proto";

/// The forwarding headers only the gateway writes, lower-cased. A client's
/// copy is never forwarded; [`ForwardingHeaders`] replaces it.
pub const WAF_WRITTEN_HEADERS: [&str; 3] = ["x-forwarded-for", "x-real-ip", "x-forwarded-proto"];

/// Client-IP aliases some origins read ahead of `X-Real-IP`, lower-cased. Never
/// forwarded, whoever sent them: the gateway's `X-Forwarded-For` and
/// `X-Real-IP` are the client address the origin is told.
pub const CLIENT_IP_ALIASES: [&str; 4] = ["true-client-ip", "client-ip", "x-client-ip", "x-cluster-client-ip"];

/// Client headers that origins read as the request's real path, host, port or
/// scheme, lower-cased; dropped unless `[proxy] forward_client_host_headers`.
///
/// Frameworks that trust the WAF as a proxy honour the whole `X-Forwarded-*`
/// family, not only the headers the WAF writes: Symfony and Laravel read
/// `-Port` and `-Prefix`, Spring reads `-Prefix`, `-Port` and `-Ssl`, Rails
/// reads `-Port`, `-Ssl` and `-Scheme`. The rest are host and scheme
/// overrides other servers, frameworks and front ends honour.
pub const CLIENT_ROUTING_HEADERS: [&str; 14] = [
    "x-original-url",
    "x-rewrite-url",
    "x-forwarded-host",
    "forwarded",
    "x-forwarded-port",
    "x-forwarded-prefix",
    "x-forwarded-ssl",
    "x-forwarded-scheme",
    "x-forwarded-server",
    "x-host",
    "x-original-host",
    "x-http-host-override",
    "front-end-https",
    "x-url-scheme",
];

/// Whether header `name` is the managed header `managed`, as a CGI-style
/// server reads it.
///
/// `managed` is lower-case letters and digits, `-` separated. `name` is read
/// ASCII case-insensitively, with every byte that is not a letter or digit
/// (`_`, `.`, `~` and the rest a header name may hold) read as `-`.
#[must_use]
pub fn same_header(name: &str, managed: &str) -> bool {
    name.len() == managed.len()
        && name.bytes().zip(managed.bytes()).all(|(byte, want)| {
            let byte = if byte.is_ascii_alphanumeric() {
                byte.to_ascii_lowercase()
            } else {
                b'-'
            };
            byte == want
        })
}

/// Whether header `name` is one of `list`, read as [`same_header`] reads it.
fn listed(name: &str, list: &[&str]) -> bool {
    list.iter().any(|managed| same_header(name, managed))
}

/// The `[proxy]` settings that decide what reaches the origin.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RequestHygiene {
    /// Forward [`CLIENT_ROUTING_HEADERS`] instead of dropping them.
    pub forward_client_host_headers: bool,
    /// Refuse (the default) or pass through a request body in a content
    /// coding.
    pub request_content_encoding: RequestContentEncoding,
}

impl RequestHygiene {
    #[must_use]
    pub const fn from_config(config: &ProxyConfig) -> Self {
        Self {
            forward_client_host_headers: config.forward_client_host_headers,
            request_content_encoding: config.request_content_encoding,
        }
    }

    /// Whether a request with these headers is refused with `415` before any
    /// of it reaches the origin.
    #[must_use]
    pub fn refuses_body_coding(&self, headers: &HeaderMap) -> bool {
        self.request_content_encoding == RequestContentEncoding::Refuse && declares_content_coding(headers)
    }

    /// Whether the client's header `name` is left out of the upstream request,
    /// in any spelling a CGI-style origin would read as the same header
    /// ([`same_header`]).
    #[must_use]
    pub fn drops(&self, name: &str) -> bool {
        listed(name, &WAF_WRITTEN_HEADERS)
            || listed(name, &CLIENT_IP_ALIASES)
            || (!self.forward_client_host_headers && listed(name, &CLIENT_ROUTING_HEADERS))
    }

    /// Whether this request hands the origin a routing header the client
    /// chose: `forward_client_host_headers` is on and the request carries one
    /// of [`CLIENT_ROUTING_HEADERS`], in any spelling.
    ///
    /// The response cache keys on the URL and the canonical `Host` only, so an
    /// origin that reflects such a header into a shared page would have the
    /// client's page served to every later visitor. Such a request bypasses
    /// the cache.
    #[must_use]
    pub fn forwards_routing_header(&self, headers: &HeaderMap) -> bool {
        self.forward_client_host_headers
            && headers
                .keys()
                .any(|name| listed(name.as_str(), &CLIENT_ROUTING_HEADERS))
    }
}

/// Whether the request declares a content coding other than `identity`.
///
/// Every `Content-Encoding` line counts and every comma-separated member of
/// each, compared case-insensitively. Empty members are list syntax, not
/// codings. A member that is not plain ASCII is not `identity`, so a value
/// the gateway cannot read is treated as a coding it cannot decode.
#[must_use]
pub fn declares_content_coding(headers: &HeaderMap) -> bool {
    headers
        .get_all(http::header::CONTENT_ENCODING)
        .iter()
        .flat_map(|line| line.as_bytes().split(|&b| b == b','))
        .map(<[u8]>::trim_ascii)
        .any(|coding| !coding.is_empty() && !coding.eq_ignore_ascii_case(b"identity"))
}

/// What the gateway tells the origin about the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardingHeaders {
    /// The client chain: the peer alone, or a trusted proxy's chain with the
    /// peer appended.
    pub x_forwarded_for: HeaderValue,
    /// The client address the WAF itself acted on.
    pub x_real_ip: HeaderValue,
    /// `http` or `https`.
    pub x_forwarded_proto: HeaderValue,
}

impl ForwardingHeaders {
    /// Decide the forwarding headers for one request.
    ///
    /// - `request`: the client's headers, as received.
    /// - `peer`: the connection's peer address, canonical
    ///   ([`waf_common::net::canonicalize_client_ip`]).
    /// - `client`: the client address the WAF derived and acted on.
    /// - `peer_trusted`: the peer is a trusted proxy (`[proxy]
    ///   trust_proxy_headers` with the peer inside `trusted_proxies`). Its
    ///   `X-Forwarded-For` chain is kept with the peer appended, the way each
    ///   proxy in a chain appends the address it received the request from,
    ///   and a single `X-Forwarded-Proto` of `http` or `https` it sent is kept,
    ///   since a front proxy that terminated TLS knows the client's scheme and
    ///   this hop does not. From any other peer both are replaced.
    /// - `tls`: the connection to this gateway is TLS (or QUIC).
    #[must_use]
    pub fn new(request: &HeaderMap, peer: IpAddr, client: IpAddr, peer_trusted: bool, tls: bool) -> Self {
        let own_scheme = if tls { "https" } else { "http" };
        let scheme = if peer_trusted {
            trusted_scheme(request).unwrap_or(own_scheme)
        } else {
            own_scheme
        };
        let peer_value = ip_value(peer);
        let x_forwarded_for = if peer_trusted {
            appended_chain(request, &peer_value).unwrap_or(peer_value)
        } else {
            peer_value
        };
        Self {
            x_forwarded_for,
            x_real_ip: ip_value(client),
            x_forwarded_proto: HeaderValue::from_static(scheme),
        }
    }
}

/// An address as a header value.
fn ip_value(ip: IpAddr) -> HeaderValue {
    // The text of an address is digits, `.`, `:` and hex letters, so this
    // cannot fail; the fallback keeps that a fact of this function rather than
    // a panic site.
    HeaderValue::from_str(&ip.to_string()).unwrap_or_else(|_| HeaderValue::from_static("unknown"))
}

/// Every `X-Forwarded-For` line of a trusted peer joined into one list, with
/// `peer` appended; `None` when it sent none.
fn appended_chain(request: &HeaderMap, peer: &HeaderValue) -> Option<HeaderValue> {
    let mut chain: Vec<u8> = Vec::new();
    for line in request.get_all("x-forwarded-for") {
        let line = line.as_bytes().trim_ascii();
        if line.is_empty() {
            continue;
        }
        if !chain.is_empty() {
            chain.extend_from_slice(b", ");
        }
        chain.extend_from_slice(line);
    }
    if chain.is_empty() {
        return None;
    }
    chain.extend_from_slice(b", ");
    chain.extend_from_slice(peer.as_bytes());
    // Every part was a valid header value already; joined with ", " it still
    // is. A failure would leave the peer alone, which is the replace answer.
    HeaderValue::from_bytes(&chain).ok()
}

/// The scheme a trusted peer reported: its one `X-Forwarded-Proto` line, when
/// that is exactly `http` or `https`.
fn trusted_scheme(request: &HeaderMap) -> Option<&'static str> {
    let mut lines = request.get_all("x-forwarded-proto").iter();
    let (Some(only), None) = (lines.next(), lines.next()) else {
        return None;
    };
    let value = only.as_bytes().trim_ascii();
    if value.eq_ignore_ascii_case(b"https") {
        Some("https")
    } else if value.eq_ignore_ascii_case(b"http") {
        Some("http")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn headers(lines: &[(&str, &[u8])]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in lines {
            let name: http::HeaderName = name.parse().expect("valid header name");
            map.append(name, HeaderValue::from_bytes(value).expect("valid header value"));
        }
        map
    }

    const PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));

    fn text(value: &HeaderValue) -> &str {
        value.to_str().expect("ASCII value")
    }

    #[test]
    fn an_untrusted_peer_replaces_every_forwarding_header() {
        let request = headers(&[
            ("x-forwarded-for", b"10.0.0.1"),
            ("x-forwarded-for", b"127.0.0.1"),
            ("x-real-ip", b"127.0.0.1"),
            ("x-forwarded-proto", b"https"),
        ]);
        let set = ForwardingHeaders::new(&request, PEER, PEER, false, false);
        assert_eq!(text(&set.x_forwarded_for), "192.0.2.10");
        assert_eq!(text(&set.x_real_ip), "192.0.2.10");
        assert_eq!(text(&set.x_forwarded_proto), "http");
        let tls = ForwardingHeaders::new(&request, PEER, PEER, false, true);
        assert_eq!(text(&tls.x_forwarded_proto), "https");
    }

    #[test]
    fn a_trusted_peer_has_itself_appended_to_its_chain() {
        let request = headers(&[
            ("x-forwarded-for", b"198.51.100.1, 203.0.113.7"),
            ("x-forwarded-for", b" "),
            ("x-forwarded-for", b"10.1.1.1 "),
            ("x-forwarded-proto", b"HTTPS"),
        ]);
        let set = ForwardingHeaders::new(&request, PEER, CLIENT, true, false);
        assert_eq!(
            text(&set.x_forwarded_for),
            "198.51.100.1, 203.0.113.7, 10.1.1.1, 192.0.2.10"
        );
        assert_eq!(text(&set.x_real_ip), "203.0.113.7");
        assert_eq!(text(&set.x_forwarded_proto), "https");
    }

    #[test]
    fn a_trusted_peer_without_a_chain_or_scheme_gets_the_gateways_own() {
        let set = ForwardingHeaders::new(&HeaderMap::new(), PEER, PEER, true, true);
        assert_eq!(text(&set.x_forwarded_for), "192.0.2.10");
        assert_eq!(text(&set.x_forwarded_proto), "https");
    }

    /// Only one exact `http`/`https` line is a scheme a trusted proxy
    /// reported; anything else is answered from this hop.
    #[test]
    fn an_unclear_trusted_scheme_is_not_forwarded() {
        for lines in [
            &[("x-forwarded-proto", &b"https, http"[..])][..],
            &[("x-forwarded-proto", b"https"), ("x-forwarded-proto", b"http")],
            &[("x-forwarded-proto", b"javascript")],
        ] {
            let set = ForwardingHeaders::new(&headers(lines), PEER, PEER, true, false);
            assert_eq!(text(&set.x_forwarded_proto), "http", "{lines:?}");
        }
    }

    /// A non-UTF-8 byte in a trusted chain is carried, not decoded: the origin
    /// sees the chain its trusted proxy wrote, plus this hop.
    #[test]
    fn a_trusted_chain_is_carried_byte_for_byte() {
        let request = headers(&[("x-forwarded-for", b"198.51.100.1\xff")]);
        let set = ForwardingHeaders::new(&request, PEER, PEER, true, false);
        assert_eq!(set.x_forwarded_for.as_bytes(), b"198.51.100.1\xff, 192.0.2.10");
    }

    #[test]
    fn ipv6_addresses_are_written_bare() {
        let v6: IpAddr = "2001:db8::7".parse().expect("valid address");
        let set = ForwardingHeaders::new(&HeaderMap::new(), v6, v6, false, false);
        assert_eq!(text(&set.x_forwarded_for), "2001:db8::7");
        assert_eq!(text(&set.x_real_ip), "2001:db8::7");
    }

    #[test]
    fn identity_is_not_a_coding_and_everything_else_is() {
        let none = HeaderMap::new();
        assert!(!declares_content_coding(&none));
        for value in [
            &b"identity"[..],
            b"IDENTITY",
            b" identity ",
            b"",
            b",",
            b"identity, ,identity",
        ] {
            assert!(
                !declares_content_coding(&headers(&[("content-encoding", value)])),
                "{:?}",
                String::from_utf8_lossy(value)
            );
        }
        for value in [
            &b"gzip"[..],
            b"GZip",
            b"identity, gzip",
            b"br",
            b"deflate",
            b"x-custom",
            b"identit\xff",
        ] {
            assert!(
                declares_content_coding(&headers(&[("content-encoding", value)])),
                "{:?}",
                String::from_utf8_lossy(value)
            );
        }
        // A second line counts too.
        assert!(declares_content_coding(&headers(&[
            ("content-encoding", b"identity"),
            ("content-encoding", b"gzip"),
        ])));
    }

    #[test]
    fn the_passthrough_opt_out_refuses_nothing() {
        let gzip = headers(&[("content-encoding", b"gzip")]);
        assert!(RequestHygiene::default().refuses_body_coding(&gzip));
        let passthrough = RequestHygiene {
            request_content_encoding: RequestContentEncoding::Passthrough,
            ..RequestHygiene::default()
        };
        assert!(!passthrough.refuses_body_coding(&gzip));
    }

    #[test]
    fn the_routing_headers_are_dropped_unless_forwarded_on_purpose() {
        let default = RequestHygiene::default();
        let forwarding = RequestHygiene {
            forward_client_host_headers: true,
            ..RequestHygiene::default()
        };
        for name in CLIENT_ROUTING_HEADERS {
            assert!(default.drops(name), "{name}");
            assert!(!forwarding.drops(name), "{name}");
        }
        // The gateway's own headers and the client-IP aliases are never the
        // client's, opt-in or not.
        for name in WAF_WRITTEN_HEADERS.into_iter().chain(CLIENT_IP_ALIASES) {
            assert!(default.drops(name), "{name}");
            assert!(forwarding.drops(name), "{name}");
        }
        for name in [
            "host",
            "cookie",
            "user-agent",
            "x-forwarded",
            "x-forwarded-for2",
            "x-real-ip-",
        ] {
            assert!(!default.drops(name), "{name}");
        }
    }

    /// `X_Forwarded_For` is `HTTP_X_FORWARDED_FOR` to a CGI-style origin, the
    /// same as `X-Forwarded-For`; every spelling of a managed name is managed.
    #[test]
    fn every_spelling_a_cgi_origin_merges_is_the_same_header() {
        let default = RequestHygiene::default();
        for name in [
            "x_forwarded_for",
            "X_Forwarded_For",
            "x-FORWARDED_for",
            "x_real_ip",
            "X_FORWARDED_PROTO",
            "true_client_ip",
            "Client_IP",
            "x-forwarded_host",
            "X_Original_URL",
            "x_forwarded_prefix",
            "X_HOST",
            "x_cluster_client_ip",
            "Front_End_Https",
            "X_URL_SCHEME",
            "X.Forwarded.For",
            "x.real.ip",
            "X.Forwarded.Host",
            "true.client.ip",
            "x~original~url",
            "x_forwarded.proto",
        ] {
            assert!(default.drops(name), "{name}");
        }
        assert!(same_header("X_Forwarded_For", "x-forwarded-for"));
        assert!(same_header("x.forwarded.for", "x-forwarded-for"));
        assert!(!same_header("x-forwarded-fo", "x-forwarded-for"));
        assert!(!same_header("x-forwarded-for2", "x-forwarded-for"));
        assert!(!same_header("x-forwardedXfor", "x-forwarded-for"));
        // A managed name is letters, digits and `-`: nothing reads as `_`.
        assert!(!same_header("x-forwarded-for", "x_forwarded_for"));
    }

    #[test]
    fn a_routing_header_is_forwarded_only_with_the_opt_in() {
        let forwarding = RequestHygiene {
            forward_client_host_headers: true,
            ..RequestHygiene::default()
        };
        for name in CLIENT_ROUTING_HEADERS.into_iter().chain(["x_forwarded_host", "X-HOST"]) {
            let request = headers(&[(name, b"attacker.example")]);
            assert!(forwarding.forwards_routing_header(&request), "{name}");
            assert!(!RequestHygiene::default().forwards_routing_header(&request), "{name}");
        }
        let plain = headers(&[("x-forwarded-for", b"10.0.0.1"), ("true-client-ip", b"10.0.0.1")]);
        assert!(!forwarding.forwards_routing_header(&plain));
    }

    #[test]
    fn the_settings_come_from_proxy_config() {
        let config = ProxyConfig {
            forward_client_host_headers: true,
            request_content_encoding: RequestContentEncoding::Passthrough,
            ..ProxyConfig::default()
        };
        assert_eq!(
            RequestHygiene::from_config(&config),
            RequestHygiene {
                forward_client_host_headers: true,
                request_content_encoding: RequestContentEncoding::Passthrough,
            }
        );
        assert_eq!(
            RequestHygiene::from_config(&ProxyConfig::default()),
            RequestHygiene::default()
        );
    }
}
