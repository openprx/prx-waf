//! Regression tests for the response cache's admission model (MF-06, MF-07).
//!
//! The cache used to be on for every host and stored any 2xx, keyed on the URL
//! alone, for 60 s even without `Cache-Control`. These tests pin the model that
//! replaced it, at the three points the proxy consults: the site opt-in
//! ([`ResponseCache::from_config`], [`ResponseCache::admits_host`]), the
//! request side ([`request_key`], [`cacheable_request`]) and the store
//! decision ([`ResponseCache::store_lifetime`], re-run by
//! [`ResponseCache::put`]).
//!
//! Each scenario follows the sequence the end-to-end reproduction used: the
//! request that would have poisoned or leaked, then the request that would
//! have been served the poisoned or leaked entry.

// Test helpers outside `#[test]` functions build fixed, known-valid inputs.
#![allow(clippy::expect_used)]

use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use gateway::ResponseCache;
use gateway::cache::{CacheKey, EncodingBucket, RequestBypass, StoreRefusal, cacheable_request, request_key};
use http::{HeaderMap, HeaderName, HeaderValue};
use pingora_http::RequestHeader;
use waf_common::HostConfig;
use waf_common::config::{CacheConfig, load_config};

const HOST: &str = "shop.example";
const BROWSER_AE: &str = "gzip, deflate, br, zstd";
/// What Safari sends: no `zstd`.
const SAFARI_AE: &str = "gzip, deflate, br";

fn headers(lines: &[(&str, &str)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in lines {
        let name: HeaderName = name.parse().expect("valid header name");
        map.append(name, HeaderValue::from_str(value).expect("valid header value"));
    }
    map
}

fn response(lines: &[(&str, &str)]) -> Vec<(String, String)> {
    lines
        .iter()
        .map(|(n, v)| ((*n).to_string(), (*v).to_string()))
        .collect()
}

/// A cache with [`HOST`] opted in, as `[cache] enabled = true, hosts = [HOST]`
/// builds it.
fn opted_in_cache() -> Arc<ResponseCache> {
    let config = CacheConfig {
        enabled: true,
        hosts: vec![HOST.to_string()],
        ..CacheConfig::default()
    };
    ResponseCache::from_config(&config).expect("an enabled cache with a listed host")
}

/// The plain-HTTP site [`HOST`] on port 80, as routed.
fn site() -> HostConfig {
    HostConfig {
        code: "shop".into(),
        host: HOST.into(),
        port: 80,
        ..HostConfig::default()
    }
}

/// A `GET` for `target` with these request headers, as the proxy parses it.
fn get(target: &[u8], lines: &[(&str, &str)]) -> RequestHeader {
    let mut head = RequestHeader::build("GET", target, None).expect("a valid request target");
    for (name, value) in lines {
        head.append_header((*name).to_string(), *value)
            .expect("a valid request header");
    }
    head
}

/// The key the proxy would use for `GET path`, sent over plain HTTP with
/// `Host: shop.example` and these request headers, or the reason it would
/// bypass the cache.
fn key_for(cache: &ResponseCache, path: &str, lines: &[(&str, &str)]) -> Result<CacheKey, RequestBypass> {
    assert!(cache.admits_host(HOST));
    request_key("http", HOST, &site(), &get(path.as_bytes(), lines))
}

// ── Off by default ──────────────────────────────────────────────────────────

#[test]
fn the_shipped_config_caches_nothing() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../configs/default.toml");
    let app = load_config(&path.to_string_lossy()).expect("the shipped configs/default.toml loads");
    assert!(!app.cache.enabled, "the shipped config turns the cache on");
    assert_eq!(
        app.cache.hosts,
        Vec::<String>::new(),
        "the shipped config opts a host in"
    );
    assert!(
        ResponseCache::from_config(&app.cache).is_none(),
        "the shipped config builds a proxy cache"
    );
    // A config without any `[cache]` table gets the compiled default.
    assert!(ResponseCache::from_config(&CacheConfig::default()).is_none());
}

/// A configuration written for the old default (`enabled = true`, no `hosts`)
/// must not keep caching every site.
#[test]
fn enabled_without_hosts_caches_nothing() {
    let config = CacheConfig {
        enabled: true,
        ..CacheConfig::default()
    };
    assert!(ResponseCache::from_config(&config).is_none());
}

#[test]
fn only_listed_sites_are_admitted() {
    let cache = opted_in_cache();
    assert!(cache.admits_host(HOST));
    assert!(cache.admits_host("SHOP.example"));
    assert!(!cache.admits_host("api.shop.example"));
    assert!(!cache.admits_host("other.example"));
}

// ── MF-06: Range poisoning ──────────────────────────────────────────────────

/// `Range: bytes=0-0` then a plain request for the same URL: the plain request
/// must get the origin's full `200`, never a stored one-byte `206`.
#[tokio::test]
async fn range_then_plain_never_serves_a_stored_206() {
    let cache = opted_in_cache();

    // Attacker: the Range request does not use the cache at all.
    let attacker = [("range", "bytes=0-0"), ("accept-encoding", BROWSER_AE)];
    assert_eq!(key_for(&cache, "/static/app.js", &attacker), Err(RequestBypass::Range));

    // Even a 206 that reached the store under the plain key is refused, with
    // an origin lifetime that would otherwise have pinned it for an hour.
    let key = key_for(&cache, "/static/app.js", &[("accept-encoding", BROWSER_AE)]).expect("plain GET is cacheable");
    let partial = response(&[
        ("content-range", "bytes 0-0/26"),
        ("cache-control", "public, max-age=3600"),
    ]);
    assert_eq!(
        cache.store_lifetime(key.bucket(), 206, &partial),
        Err(StoreRefusal::Status)
    );
    assert!(!cache.put(key.clone(), 206, partial, Bytes::from_static(b"A")).await);

    // Victim: a miss, so the origin answers.
    assert!(cache.get(&key).await.is_none(), "a stored 206 was served");

    // The origin's full 200 is what gets stored and served afterwards.
    let full = response(&[("cache-control", "public, max-age=60")]);
    assert!(
        cache
            .put(
                key.clone(),
                200,
                full,
                Bytes::from_static(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ")
            )
            .await
    );
    let hit = cache.get(&key).await.expect("the full response is cached");
    assert_eq!(hit.status, 200);
    assert_eq!(hit.body, Bytes::from_static(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"));
}

#[test]
fn range_and_conditional_requests_bypass_the_cache() {
    for (name, value, reason) in [
        ("range", "bytes=0-0", RequestBypass::Range),
        ("if-range", "\"v1\"", RequestBypass::Range),
        ("if-match", "\"v1\"", RequestBypass::Conditional),
        ("if-none-match", "\"v1\"", RequestBypass::Conditional),
        (
            "if-modified-since",
            "Thu, 01 Jan 2026 00:00:00 GMT",
            RequestBypass::Conditional,
        ),
        (
            "if-unmodified-since",
            "Thu, 01 Jan 2026 00:00:00 GMT",
            RequestBypass::Conditional,
        ),
    ] {
        assert_eq!(
            cacheable_request("GET", &headers(&[(name, value)])),
            Err(reason),
            "{name}"
        );
    }
}

// ── MF-07: cross-user leaks and unkeyed-header poisoning ────────────────────

/// A response without `Cache-Control` is not stored: the cache no longer
/// invents a 60 s lifetime for it.
#[tokio::test]
async fn a_response_without_cache_control_is_not_stored() {
    let cache = opted_in_cache();
    let key = key_for(&cache, "/page", &[]).expect("plain GET is cacheable");
    let bare = response(&[("content-type", "text/html")]);
    assert_eq!(
        cache.store_lifetime(key.bucket(), 200, &bare),
        Err(StoreRefusal::NoSharedFreshness)
    );
    assert!(
        !cache
            .put(key.clone(), 200, bare, Bytes::from_static(b"<p>hi</p>"))
            .await
    );
    assert!(cache.get(&key).await.is_none());

    // `Expires` alone does not qualify either.
    let expires = response(&[("expires", "Thu, 01 Jan 2099 00:00:00 GMT")]);
    assert_eq!(
        cache.store_lifetime(key.bucket(), 200, &expires),
        Err(StoreRefusal::NoSharedFreshness)
    );
}

/// An origin that reflects `X-Forwarded-Host` (or `Origin`) and says so in
/// `Vary`: the poisoned page must not be stored for the next visitor.
#[tokio::test]
async fn vary_on_an_unkeyed_header_is_not_stored() {
    let cache = opted_in_cache();
    let poisoner = [("x-forwarded-host", "attacker.example")];
    let key = key_for(&cache, "/page", &poisoner).expect("the poisoner's GET is cacheable");
    for vary in ["X-Forwarded-Host", "Origin", "*"] {
        let reflected = response(&[
            ("vary", vary),
            ("content-type", "text/html"),
            ("cache-control", "public, max-age=60"),
        ]);
        assert_eq!(
            cache.store_lifetime(key.bucket(), 200, &reflected),
            Err(StoreRefusal::Vary),
            "{vary}"
        );
        assert!(
            !cache
                .put(
                    key.clone(),
                    200,
                    reflected,
                    Bytes::from_static(b"<script src=\"https://attacker.example/app.js\"></script>"),
                )
                .await,
            "{vary}"
        );
    }

    // The next visitor, without the header, gets a miss and the origin.
    let visitor_key = key_for(&cache, "/page", &[]).expect("plain GET is cacheable");
    assert_eq!(visitor_key, key);
    assert!(cache.get(&visitor_key).await.is_none(), "a poisoned page was served");

    // `Vary: Accept-Encoding` is covered by the key's bucket and the
    // `Content-Encoding` check, and stays cacheable.
    let negotiated = response(&[("vary", "Accept-Encoding"), ("cache-control", "public, max-age=60")]);
    assert!(cache.store_lifetime(key.bucket(), 200, &negotiated).is_ok());
}

/// A user authenticating with a custom header the cache cannot know about
/// (`X-Api-Key`), and an API that sends no shared-cache permission: the
/// response must not be served to the next, keyless, request.
#[tokio::test]
async fn a_non_public_response_to_an_api_key_request_is_not_served_to_a_keyless_one() {
    let cache = opted_in_cache();
    let victim = [("x-api-key", "victim-key-9f2c")];
    let key = key_for(&cache, "/api/me", &victim).expect("custom credential headers cannot be enumerated");
    let body = Bytes::from_static(b"{\"user\":\"victim-key-9f2c\",\"email\":\"victim-key-9f2c@corp.example\"}");

    for cache_control in [
        None,
        Some("private, max-age=60"),
        Some("no-store"),
        Some("no-cache"),
        // A bare max-age is no opt-in to shared caching (F7): an API that
        // forgot `private` is not shared either.
        Some("max-age=60"),
        Some("max-age=60, must-revalidate"),
    ] {
        let mut lines = vec![("content-type", "application/json")];
        if let Some(cc) = cache_control {
            lines.push(("cache-control", cc));
        }
        assert!(
            !cache.put(key.clone(), 200, response(&lines), body.clone()).await,
            "stored with Cache-Control {cache_control:?}"
        );
    }

    let attacker_key = key_for(&cache, "/api/me", &[]).expect("keyless GET is cacheable");
    assert_eq!(attacker_key, key);
    assert!(cache.get(&attacker_key).await.is_none(), "the victim's response leaked");
}

/// The same exchange where the API's answer says only `max-age=60`: the
/// keyless request that follows is a miss, not the victim's data.
#[tokio::test]
async fn a_bare_max_age_response_to_an_api_key_request_is_not_shared() {
    let cache = opted_in_cache();
    let key = key_for(&cache, "/api/me", &[("x-api-key", "victim-key-9f2c")]).expect("cacheable request");
    let personal = response(&[("content-type", "application/json"), ("cache-control", "max-age=60")]);
    assert_eq!(
        cache.store_lifetime(key.bucket(), 200, &personal),
        Err(StoreRefusal::NoSharedFreshness)
    );
    assert!(
        !cache
            .put(key.clone(), 200, personal, Bytes::from_static(b"{\"user\":\"victim\"}"))
            .await
    );
    let keyless = key_for(&cache, "/api/me", &[]).expect("keyless GET is cacheable");
    assert!(
        cache.get(&keyless).await.is_none(),
        "a bare max-age response was shared"
    );

    // Positive control: an origin that opts in with `public` is shared.
    let shared = response(&[("cache-control", "public, max-age=60")]);
    assert!(cache.put(key, 200, shared, Bytes::from_static(b"{}")).await);
    assert!(cache.get(&keyless).await.is_some());
}

#[test]
fn a_get_with_a_body_is_not_cached() {
    assert_eq!(
        cacheable_request("GET", &headers(&[("content-length", "5")])),
        Err(RequestBypass::Body)
    );
    assert_eq!(
        cacheable_request("GET", &headers(&[("transfer-encoding", "chunked")])),
        Err(RequestBypass::Body)
    );
    // An explicit empty body is no body.
    assert!(cacheable_request("GET", &headers(&[("content-length", "0")])).is_ok());
}

#[test]
fn credentials_methods_and_upgrades_bypass_the_cache() {
    assert_eq!(
        cacheable_request("GET", &headers(&[("authorization", "Bearer x")])),
        Err(RequestBypass::Credentials)
    );
    assert_eq!(
        cacheable_request("GET", &headers(&[("cookie", "sid=1")])),
        Err(RequestBypass::Credentials)
    );
    assert_eq!(
        cacheable_request("GET", &headers(&[("proxy-authorization", "Basic eA==")])),
        Err(RequestBypass::Credentials)
    );
    assert_eq!(
        cacheable_request("GET", &headers(&[("upgrade", "websocket"), ("connection", "upgrade")])),
        Err(RequestBypass::Upgrade)
    );
    for method in ["POST", "PUT", "DELETE", "OPTIONS"] {
        assert_eq!(
            cacheable_request(method, &headers(&[])),
            Err(RequestBypass::Method),
            "{method}"
        );
    }
    assert!(cacheable_request("HEAD", &headers(&[])).is_ok());
}

// ── The Accept-Encoding key dimension ───────────────────────────────────────

/// An `Accept-Encoding` line that is not UTF-8 used to be dropped from the key,
/// filing the response under the `identity` bucket whatever the origin chose.
#[test]
fn a_non_utf8_accept_encoding_bypasses_the_cache() {
    let mut request = HeaderMap::new();
    request.append(
        "accept-encoding",
        HeaderValue::from_bytes(b"br\xff").expect("valid header value bytes"),
    );
    assert_eq!(cacheable_request("GET", &request), Err(RequestBypass::AcceptEncoding));
}

/// Every `Accept-Encoding` line feeds the key, not only the first.
#[test]
fn every_accept_encoding_line_feeds_the_key() {
    let split = headers(&[("accept-encoding", "identity"), ("accept-encoding", "br")]);
    assert_eq!(cacheable_request("GET", &split), Ok(EncodingBucket::Br));
    let refused = headers(&[("accept-encoding", "br"), ("accept-encoding", "br;q=0")]);
    assert_eq!(cacheable_request("GET", &refused), Ok(EncodingBucket::Identity));
    assert_eq!(cacheable_request("GET", &headers(&[])), Ok(EncodingBucket::Identity));
}

/// F1, as reproduced: an origin that negotiates `zstd` first (Caddy's default
/// `encode`) answers a `br, zstd` request in `zstd`. That body must not be
/// filed where a Safari request (`gzip, deflate, br`, no `zstd`) finds it.
#[tokio::test]
async fn a_zstd_body_negotiated_for_one_client_is_not_served_to_another() {
    let cache = opted_in_cache();
    let attacker = key_for(&cache, "/neg", &[("accept-encoding", "br, zstd")]).expect("cacheable request");
    let safari = key_for(&cache, "/neg", &[("accept-encoding", SAFARI_AE)]).expect("cacheable request");
    assert_eq!(attacker, safari, "both requests accept br, so they share a bucket");

    let zstd = response(&[
        ("content-encoding", "zstd"),
        ("vary", "Accept-Encoding"),
        ("cache-control", "public, max-age=3600"),
    ]);
    assert_eq!(
        cache.store_lifetime(attacker.bucket(), 200, &zstd),
        Err(StoreRefusal::ContentEncoding)
    );
    assert!(
        !cache
            .put(attacker, 200, zstd, Bytes::from_static(b"(zstd frame)"))
            .await
    );
    assert!(cache.get(&safari).await.is_none(), "Safari was served a zstd body");

    // The origin's br answer to Safari is what gets stored, and serves both.
    let br = response(&[
        ("content-encoding", "br"),
        ("vary", "Accept-Encoding"),
        ("cache-control", "public, max-age=3600"),
    ]);
    assert!(
        cache
            .put(safari.clone(), 200, br, Bytes::from_static(b"(br stream)"))
            .await
    );
    assert!(cache.get(&safari).await.is_some());
}

/// F1, as reproduced: `Accept-Encoding: *` answered in `gzip` (Express
/// `compression`) must not reach a client that sent no `Accept-Encoding`
/// (curl) or refused every coding (`identity`, wget).
#[tokio::test]
async fn a_wildcard_request_does_not_fill_the_unencoded_entry() {
    let cache = opted_in_cache();
    let attacker = key_for(&cache, "/neg2", &[("accept-encoding", "*")]).expect("cacheable request");
    let curl = key_for(&cache, "/neg2", &[]).expect("cacheable request");
    let wget = key_for(&cache, "/neg2", &[("accept-encoding", "identity")]).expect("cacheable request");
    assert_eq!(curl.bucket(), EncodingBucket::Identity);
    assert_eq!(wget, curl);
    assert_ne!(attacker, curl, "`*` accepts every coding, so it is no identity request");

    let gzip = response(&[
        ("content-encoding", "gzip"),
        ("vary", "Accept-Encoding"),
        ("cache-control", "public, max-age=3600"),
    ]);
    // Refused under the attacker's own (br) bucket, and under the identity
    // bucket it would have shared before.
    assert!(
        !cache
            .put(attacker, 200, gzip.clone(), Bytes::from_static(b"\x1f\x8b"))
            .await
    );
    assert!(
        !cache
            .put(curl.clone(), 200, gzip, Bytes::from_static(b"\x1f\x8b"))
            .await
    );
    assert!(cache.get(&curl).await.is_none(), "curl was served a gzip body");
}

/// An unencoded body is fine for every client, so it is stored under any
/// bucket: images and small files keep their hit rate.
#[tokio::test]
async fn an_unencoded_body_is_stored_under_any_bucket() {
    let cache = opted_in_cache();
    let gzip_only = key_for(&cache, "/logo.png", &[("accept-encoding", "gzip")]).expect("cacheable request");
    assert_eq!(gzip_only.bucket(), EncodingBucket::Gzip);
    let image = response(&[
        ("content-type", "image/png"),
        ("vary", "Accept-Encoding"),
        ("cache-control", "public, max-age=600"),
    ]);
    assert!(
        cache
            .put(gzip_only.clone(), 200, image, Bytes::from_static(b"\x89PNG"))
            .await
    );
    assert!(cache.get(&gzip_only).await.is_some());
}

// ── The authority and the target ────────────────────────────────────────────

/// F2, as reproduced: `Host: shop.example:443` routes to the port-80 site, but
/// the origin builds its links from that `Host`. It must not share the
/// `Host: shop.example` entry, and neither may any other spelling the router
/// accepts for the same site.
#[test]
fn a_host_naming_another_port_bypasses_the_cache() {
    let cache = opted_in_cache();
    let at = |authority: &str| request_key("http", authority, &site(), &get(b"/next", &[]));
    let canonical = key_for(&cache, "/next", &[]).expect("cacheable request");
    assert_eq!(at("shop.example:443"), Err(RequestBypass::Authority));
    assert_eq!(at("shop.example:8080"), Err(RequestBypass::Authority));
    assert_eq!(at("shop.example:"), Err(RequestBypass::Authority));
    // Only ASCII case is normalised.
    assert_eq!(at("Shop.Example"), Ok(canonical));

    // A TLS site: only `shop.example` itself.
    let tls = HostConfig { port: 443, ..site() };
    let over_tls = |authority: &str| request_key("https", authority, &tls, &get(b"/next", &[]));
    assert!(over_tls("shop.example").is_ok());
    assert_eq!(over_tls("shop.example:80"), Err(RequestBypass::Authority));
}

/// F2-r1, as reproduced: the router also accepts `[shop.example]`,
/// `[shop.example]:80` and `shop.example:80` for the port-80 site (and
/// `shop.example:443` for a TLS site), and the origin receives each verbatim.
/// An origin that reflects `Host` would put `http://[shop.example]/next`, or
/// `https://shop.example:80/next` behind TLS offload, into the shared entry.
#[test]
fn every_other_spelling_of_the_site_bypasses_the_cache() {
    let at = |authority: &str| request_key("http", authority, &site(), &get(b"/next", &[]));
    for spelling in [
        "[shop.example]",
        "[shop.example]:80",
        "shop.example:80",
        "shop.example.",
    ] {
        assert_eq!(at(spelling), Err(RequestBypass::Authority), "{spelling}");
    }
    let tls = HostConfig { port: 443, ..site() };
    let over_tls = |authority: &str| request_key("https", authority, &tls, &get(b"/next", &[]));
    for spelling in ["shop.example:443", "[shop.example]", "[shop.example]:443"] {
        assert_eq!(over_tls(spelling), Err(RequestBypass::Authority), "{spelling}");
    }
}

/// F5: the key can only hold a lossy rendering of a target that is not UTF-8,
/// which `/a\xff`, `/a\xfe` and `/a\xef\xbf\xbd` share while the origin receives
/// three different targets.
#[test]
fn a_non_utf8_target_bypasses_the_cache() {
    let target = |raw: &[u8]| request_key("http", HOST, &site(), &get(raw, &[]));
    assert_eq!(target(b"/a\xff"), Err(RequestBypass::Target));
    assert_eq!(target(b"/a\xfe"), Err(RequestBypass::Target));
    assert_eq!(target(b"/a?q=\xfe"), Err(RequestBypass::Target));
    // Valid UTF-8 and percent-encoded targets are keyed as sent.
    let replacement = target("/a\u{fffd}".as_bytes()).expect("a UTF-8 target is cacheable");
    let escaped = target(b"/a%FF").expect("a percent-encoded target is cacheable");
    assert_ne!(replacement, escaped);
}

// ── Lifetime ────────────────────────────────────────────────────────────────

#[test]
fn lifetimes_follow_explicit_freshness_and_the_caps() {
    let cache = opted_in_cache(); // default_ttl_secs = 60, max_ttl_secs = 3600
    let ttl = |cc: &str| cache.store_lifetime(EncodingBucket::Identity, 200, &response(&[("cache-control", cc)]));
    assert_eq!(ttl("s-maxage=120, max-age=10").map(|d| d.as_secs()), Ok(120));
    assert_eq!(ttl("public, max-age=30").map(|d| d.as_secs()), Ok(30));
    assert_eq!(ttl("max-age=30"), Err(StoreRefusal::NoSharedFreshness));
    assert_eq!(ttl("public").map(|d| d.as_secs()), Ok(60));
    assert_eq!(ttl("public, max-age=86400").map(|d| d.as_secs()), Ok(3600));
    assert_eq!(ttl("public, max-age=0"), Err(StoreRefusal::NoLifetime));
    // F6: lifetimes are digits only, and a quoted string grants nothing.
    assert_eq!(ttl("public, max-age=+60"), Err(StoreRefusal::NoLifetime));
    assert_eq!(ttl("ext=\"a, s-maxage=3600\""), Err(StoreRefusal::NoSharedFreshness));
    assert_eq!(
        ttl("ext=\"a, max-age=3600\", public"),
        Ok(std::time::Duration::from_secs(60))
    );
    assert_eq!(ttl("public, must-revalidate"), Err(StoreRefusal::NoLifetime));
    assert_eq!(ttl("public, proxy-revalidate"), Err(StoreRefusal::NoLifetime));
    assert_eq!(
        cache.store_lifetime(
            EncodingBucket::Identity,
            200,
            &response(&[("cache-control", "public, max-age=60"), ("set-cookie", "sid=1")])
        ),
        Err(StoreRefusal::SetCookie)
    );
}
