//! Which protocol switches the gateway relays (MF-18).
//!
//! After a `101 Switching Protocols` the client's bytes pass to the origin
//! untouched and uninspected: they belong to the upgraded protocol, not to an
//! HTTP body. That is only safe while the switch is real. Two things could
//! turn it into an uninspected HTTP channel:
//!
//! - **A `101` the origin did not mean.** An endpoint that reflects a status
//!   code (a health check, a URL fetcher) can be made to answer `101` while it
//!   keeps reading HTTP; everything the client sends after it would reach the
//!   origin as requests no detector saw. A `101` is relayed only when it
//!   completes the client's WebSocket handshake (RFC 6455 section 4.2.2):
//!   `Upgrade: websocket` and the `Sec-WebSocket-Accept` derived from the
//!   request's `Sec-WebSocket-Key`, which a reflected status does not carry.
//!   Pingora already forwards no upgrade token but `websocket`
//!   (`H1UpgradePolicy::WebSocketOnly`); this check holds even if that
//!   default changes. The switch must also be one HTTP/1.1 defines (RFC 9110
//!   section 7.8): the request and the origin's status line are both
//!   HTTP/1.1, or there is nothing to switch and the `101` is refused too.
//!
//!   What this cannot tell apart: an origin endpoint that copies
//!   attacker-chosen request values into its response headers can be made to
//!   send the right `Upgrade` and `Sec-WebSocket-Accept`, because the client
//!   picks the key the accept value is derived from. Such an endpoint still
//!   completes the handshake, and the bytes after it pass uninspected.
//! - **A body declared before the switch.** Pingora reads the rest of the
//!   client's bytes as upgraded the moment the `101` is written, so the
//!   remainder of a declared body would follow uninspected, while an origin
//!   that honours the declared length reads it as HTTP. A WebSocket upgrade
//!   that declares a body is refused with `400` before anything is sent.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http::header::{CONTENT_LENGTH, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY, TRANSFER_ENCODING, UPGRADE};
use http::{HeaderMap, Version};

/// The GUID RFC 6455 section 1.3 appends to the client's key.
const WEBSOCKET_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Whether the request asks to switch to WebSocket: an `Upgrade` member that is
/// `websocket`, ASCII case-insensitively, on any line.
#[must_use]
pub fn is_websocket_upgrade(request: &HeaderMap) -> bool {
    request
        .get_all(UPGRADE)
        .iter()
        .flat_map(|line| line.as_bytes().split(|&b| b == b','))
        .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"websocket"))
}

/// Whether the request declares a body: a `Transfer-Encoding`, or a
/// `Content-Length` line that is not `0`. A length that does not parse counts
/// as a body.
#[must_use]
pub fn declares_body(request: &HeaderMap) -> bool {
    request.contains_key(TRANSFER_ENCODING)
        || request.get_all(CONTENT_LENGTH).iter().any(|line| {
            let value = line.as_bytes().trim_ascii();
            value.is_empty() || !value.iter().all(|&b| b == b'0')
        })
}

/// The `Sec-WebSocket-Accept` value that answers `key` (RFC 6455 section
/// 4.2.2): base64 of the SHA-1 of the key followed by the GUID.
#[must_use]
pub fn websocket_accept(key: &[u8]) -> String {
    let mut context = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
    context.update(key);
    context.update(WEBSOCKET_GUID);
    STANDARD.encode(context.finish())
}

/// The value of the only `name` line, trimmed; `None` when there is not
/// exactly one.
fn only_value<'a>(headers: &'a HeaderMap, name: &http::HeaderName) -> Option<&'a [u8]> {
    let mut lines = headers.get_all(name).iter();
    match (lines.next(), lines.next()) {
        (Some(only), None) => Some(only.as_bytes().trim_ascii()),
        _ => None,
    }
}

/// Whether `response`, a `101`, completes the WebSocket handshake `request`
/// started.
///
/// The request must be a WebSocket upgrade with exactly one non-empty
/// `Sec-WebSocket-Key`. The response must carry exactly one `Upgrade` line,
/// `websocket` (RFC 6455 section 4.1 has the client fail on anything else),
/// and exactly one `Sec-WebSocket-Accept` equal to [`websocket_accept`] of the
/// key. Anything else is not a switch this gateway relays.
#[must_use]
pub fn completes_websocket_handshake(request: &HeaderMap, response: &HeaderMap) -> bool {
    if !is_websocket_upgrade(request) {
        return false;
    }
    let Some(key) = only_value(request, &SEC_WEBSOCKET_KEY).filter(|key| !key.is_empty()) else {
        return false;
    };
    let upgrade_ok = only_value(response, &UPGRADE).is_some_and(|value| value.eq_ignore_ascii_case(b"websocket"));
    upgrade_ok
        && only_value(response, &SEC_WEBSOCKET_ACCEPT).is_some_and(|accept| accept == websocket_accept(key).as_bytes())
}

/// Whether a `101` from the origin is a protocol switch this gateway relays.
///
/// The request and the response must both be HTTP/1.1, where a switch exists,
/// and the response must [complete the WebSocket
/// handshake](completes_websocket_handshake) the request started.
#[must_use]
pub fn relays_switch(
    request_version: Version,
    request: &HeaderMap,
    response_version: Version,
    response: &HeaderMap,
) -> bool {
    request_version == Version::HTTP_11
        && response_version == Version::HTTP_11
        && completes_websocket_handshake(request, response)
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    fn headers(lines: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in lines {
            let name: http::HeaderName = name.parse().expect("valid header name");
            map.append(name, HeaderValue::from_str(value).expect("valid header value"));
        }
        map
    }

    /// RFC 6455 section 1.3's worked example.
    const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
    const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

    fn request() -> HeaderMap {
        headers(&[
            ("upgrade", "websocket"),
            ("connection", "Upgrade"),
            ("sec-websocket-key", KEY),
            ("sec-websocket-version", "13"),
        ])
    }

    #[test]
    fn the_accept_value_matches_the_rfc_example() {
        assert_eq!(websocket_accept(KEY.as_bytes()), ACCEPT);
    }

    #[test]
    fn a_completed_handshake_is_a_switch() {
        let response = headers(&[
            ("upgrade", "WebSocket"),
            ("connection", "Upgrade"),
            ("sec-websocket-accept", ACCEPT),
        ]);
        assert!(completes_websocket_handshake(&request(), &response));
    }

    #[test]
    fn anything_short_of_the_handshake_is_not() {
        let cases: [&[(&str, &str)]; 7] = [
            // What a status-reflecting endpoint sends.
            &[],
            &[("upgrade", "websocket")],
            &[("sec-websocket-accept", ACCEPT)],
            // The answer to another key.
            &[
                ("upgrade", "websocket"),
                ("sec-websocket-accept", "HSmrc0sMlYUkAGmm5OPpG2HaGWk="),
            ],
            &[("upgrade", "h2c"), ("sec-websocket-accept", ACCEPT)],
            &[
                ("upgrade", "websocket"),
                ("upgrade", "websocket"),
                ("sec-websocket-accept", ACCEPT),
            ],
            &[
                ("upgrade", "websocket"),
                ("sec-websocket-accept", ACCEPT),
                ("sec-websocket-accept", ACCEPT),
            ],
        ];
        for lines in cases {
            assert!(!completes_websocket_handshake(&request(), &headers(lines)), "{lines:?}");
        }
    }

    #[test]
    fn a_switch_is_relayed_only_between_http_1_1_peers() {
        let response = headers(&[
            ("upgrade", "websocket"),
            ("connection", "Upgrade"),
            ("sec-websocket-accept", ACCEPT),
        ]);
        let request = request();
        assert!(relays_switch(Version::HTTP_11, &request, Version::HTTP_11, &response));
        for (asked, answered) in [
            (Version::HTTP_10, Version::HTTP_11),
            (Version::HTTP_11, Version::HTTP_10),
            (Version::HTTP_10, Version::HTTP_10),
            (Version::HTTP_2, Version::HTTP_11),
            (Version::HTTP_11, Version::HTTP_2),
            (Version::HTTP_09, Version::HTTP_11),
        ] {
            assert!(
                !relays_switch(asked, &request, answered, &response),
                "{asked:?} answered {answered:?}"
            );
        }
        // The versions are not enough on their own.
        assert!(!relays_switch(
            Version::HTTP_11,
            &request,
            Version::HTTP_11,
            &HeaderMap::new()
        ));
    }

    #[test]
    fn a_101_to_anything_but_a_websocket_request_is_not_a_switch() {
        let response = headers(&[("upgrade", "websocket"), ("sec-websocket-accept", ACCEPT)]);
        for lines in [
            &[("upgrade", "h2c"), ("sec-websocket-key", KEY)][..],
            &[("sec-websocket-key", KEY)],
            &[("upgrade", "websocket")],
            &[("upgrade", "websocket"), ("sec-websocket-key", "")],
            &[
                ("upgrade", "websocket"),
                ("sec-websocket-key", KEY),
                ("sec-websocket-key", KEY),
            ],
        ] {
            assert!(!completes_websocket_handshake(&headers(lines), &response), "{lines:?}");
        }
    }

    #[test]
    fn websocket_is_found_in_any_upgrade_member() {
        assert!(is_websocket_upgrade(&headers(&[("upgrade", "websocket")])));
        assert!(is_websocket_upgrade(&headers(&[("upgrade", "h2c, WebSocket")])));
        assert!(is_websocket_upgrade(&headers(&[
            ("upgrade", "h2c"),
            ("upgrade", "websocket")
        ])));
        assert!(!is_websocket_upgrade(&headers(&[("upgrade", "h2c")])));
        assert!(!is_websocket_upgrade(&headers(&[("upgrade", "websocket/13")])));
        assert!(!is_websocket_upgrade(&HeaderMap::new()));
    }

    #[test]
    fn a_body_is_declared_by_any_length_but_zero_or_any_transfer_coding() {
        for lines in [
            &[("content-length", "64")][..],
            &[("content-length", "0"), ("content-length", "5")],
            &[("content-length", "abc")],
            &[("content-length", "")],
            &[("transfer-encoding", "chunked")],
            &[("transfer-encoding", "identity")],
        ] {
            assert!(declares_body(&headers(lines)), "{lines:?}");
        }
        for lines in [&[][..], &[("content-length", "0")], &[("content-length", " 00 ")]] {
            assert!(!declares_body(&headers(lines)), "{lines:?}");
        }
    }
}
