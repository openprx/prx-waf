//! B59: the request content-type policy through the whole engine (body
//! coverage design §5.3, review round 2).
//!
//! - CRS-920420: a request whose `Content-Type` media type is off the
//!   allowlist (`[owasp] allowed_request_content_types`, `*/*` by default,
//!   or the host's `defense_config.allowed_request_content_types`, which
//!   replaces it) or on `[owasp] refused_request_content_types` (the
//!   serialization formats the WAF cannot read into, for every host) is
//!   refused at PL1; a request without a `Content-Type` is not this rule's.
//! - CRS-920480: a `charset` parameter off
//!   `[owasp] allowed_request_content_type_charsets`, a UTF-16 or UTF-32
//!   name outside the JSON and XML bodies prx-waf transcodes, or any RFC 2231
//!   `charset*` parameter.
//! - CRS-920530: more than one `charset` parameter.
//!
//! All three are scored CRS rules: the anomaly threshold, `owasp_set`, the
//! rule override table and `log_only` apply to them as to any other.
//!
//! Every engine is built from the shipped `configs/default.toml` with the
//! CRS loaded and the Lane 1 and Lane 2 clocks frozen. A request runs the
//! header phase and then its body as one gateway window, on one inspection
//! state, as the gateway runs it.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use waf_common::config::{AppConfig, load_config};
use waf_common::content_type_policy::DEFAULT_REFUSED_REQUEST_CONTENT_TYPES;
use waf_common::{DefenseConfig, HostConfig, OwaspConfig, RequestCtx, WafAction, WafDecision};
use waf_engine::checks::content_security::Lane2Clock;
use waf_engine::engine::BodyWindow;
use waf_engine::{OWASPCheck, RuleOverrideSpec, RuleState, RuntimeContentSecurityConfig, WafEngine, WafEngineConfig};
use waf_storage::Database;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type AnyError = Box<dyn std::error::Error>;

const BROWSER_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
                          (KHTML, like Gecko) Chrome/120.0 Safari/537.36";

/// The benign rows of the Lane 2 corpus (`tests/lane2/corpus/`) the
/// content-type policy refuses at its shipped default on a CRS host, and
/// that nothing refused before it. Each is a serialization format the WAF
/// cannot read into, on the default refused list on purpose; a host that
/// takes one disables CRS-920420 for that host.
const POLICY_REFUSED_BENIGN_ROWS: [&str; 2] = [
    "content-084", // application/x-plist
    "content-098", // application/yaml
];

/// Benign corpus rows of media types the earlier, narrower default list
/// named: they pass.
const POLICY_ALLOWED_BENIGN_ROWS: [&str; 2] = [
    "content-060", // application/x-sentry-envelope
    "content-082", // image/svg+xml, through image/*
];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn shipped_config() -> Result<AppConfig, AnyError> {
    // The CRS rule files are resolved relative to the working directory.
    std::env::set_current_dir(repo_root())?;
    Ok(load_config("configs/default.toml")?)
}

/// An engine from the shipped config, with `owasp` in place of its `[owasp]`.
fn engine_with(owasp: OwaspConfig) -> Result<WafEngine, AnyError> {
    let cfg = shipped_config()?;
    let mut content_security = RuntimeContentSecurityConfig::compile(&cfg.content_security)?;
    let frozen = Instant::now();
    content_security.lane2_clock = Lane2Clock::from_fn(move || frozen);
    content_security.lane1_clock = Lane2Clock::from_fn(move || frozen);
    let engine = WafEngine::new(
        Arc::new(Database::connect_lazy_for_tests()?),
        WafEngineConfig {
            content_security,
            owasp,
            ..WafEngineConfig::default()
        },
    );
    let rules = engine.owasp_check().rule_count();
    assert!(rules > 100, "the shipped CRS must be loaded, got {rules}");
    Ok(engine)
}

/// The engine of the shipped config.
fn shipped_engine() -> Result<WafEngine, AnyError> {
    engine_with(shipped_config()?.owasp)
}

/// Upstream CRS v4.25.0's allowlist, the opt-in to upstream parity.
const UPSTREAM_PARITY: [&str; 6] = [
    "application/x-www-form-urlencoded",
    "multipart/form-data",
    "text/xml",
    "application/xml",
    "application/soap+xml",
    "application/json",
];

/// The shipped `[owasp]`, with `allowed` as the global allowlist and, when
/// given, `refused` as the refused list.
fn owasp_with(allowed: &[&str], refused: Option<&[&str]>) -> Result<OwaspConfig, AnyError> {
    let mut owasp = shipped_config()?.owasp;
    owasp.allowed_request_content_types = allowed.iter().map(ToString::to_string).collect();
    if let Some(refused) = refused {
        owasp.refused_request_content_types = refused.iter().map(ToString::to_string).collect();
    }
    Ok(owasp)
}

/// A shipped-default host (every detector on, the CRS at PL1) with `code`
/// and the given media-type list.
fn host(code: &str, types: Option<&[&str]>) -> Arc<HostConfig> {
    Arc::new(HostConfig {
        code: code.into(),
        host: format!("{code}.example.com"),
        guard_status: true,
        defense_config: DefenseConfig {
            allowed_request_content_types: types.map(|types| types.iter().map(ToString::to_string).collect()),
            ..DefenseConfig::default()
        },
        ..HostConfig::default()
    })
}

/// A `method` request of `body` to `host`, with `content_type` if any.
fn request(host: &Arc<HostConfig>, method: &str, content_type: Option<&str>, body: &[u8]) -> RequestCtx {
    let mut headers = HashMap::from([
        ("host".to_owned(), host.host.clone()),
        ("user-agent".to_owned(), BROWSER_UA.to_owned()),
        ("accept".to_owned(), "*/*".to_owned()),
    ]);
    if let Some(content_type) = content_type {
        headers.insert("content-type".to_owned(), content_type.to_owned());
    }
    if !body.is_empty() {
        headers.insert("content-length".to_owned(), body.len().to_string());
    }
    RequestCtx {
        req_id: "b59-content-type-policy".into(),
        client_ip: IpAddr::from([198, 51, 100, 59]),
        client_port: 0,
        method: method.into(),
        host: host.host.clone(),
        port: 80,
        path: "/api/v1/items".into(),
        query: String::new(),
        headers,
        body_preview: Bytes::new(),
        content_length: u64::try_from(body.len()).unwrap_or(u64::MAX),
        is_tls: false,
        host_config: Arc::clone(host),
        geo: None,
    }
}

/// What the engine decided for a request.
#[derive(Debug)]
struct Verdict {
    action: WafAction,
    rule: String,
    detail: String,
}

impl Verdict {
    fn of(decision: WafDecision) -> Self {
        let (rule, detail) = decision.result.map_or_else(
            || ("-".to_owned(), String::new()),
            |result| (result.rule_id.unwrap_or(result.rule_name), result.detail),
        );
        Self {
            action: decision.action,
            rule,
            detail,
        }
    }

    const fn allowed(&self) -> bool {
        matches!(self.action, WafAction::Allow)
    }

    /// Refused with 403, `rule` the leading CRS contributor.
    fn refused_by(&self, rule: &str) -> bool {
        matches!(self.action, WafAction::Block { status: 403, .. }) && self.rule == rule
    }

    /// Refused with 403 by the CRS score, `rule` one of its contributors.
    fn refused_with(&self, rule: &str) -> bool {
        matches!(self.action, WafAction::Block { status: 403, .. })
            && (self.rule == rule || self.detail.contains(&format!("{rule} critical +5")))
    }

    /// Refused with 403 by the multipart request-charset refusal.
    fn refused_as_part_charset(&self) -> bool {
        self.refused_by("BODY-200003") && self.detail.contains("(part_charset)")
    }
}

/// The header phase of `request`, then `body` as one window on the same
/// state. The first decision that is not `Allow`.
async fn drive(engine: &WafEngine, request: &RequestCtx, body: &[u8]) -> Verdict {
    let mut state = engine.new_content_inspection_state();
    let mut head = request.clone();
    let decision = engine.inspect_with_state(&mut head, &mut state).await;
    if !matches!(decision.action, WafAction::Allow) || body.is_empty() {
        return Verdict::of(decision);
    }
    let mut ctx = RequestCtx {
        body_preview: Bytes::copy_from_slice(body),
        ..request.clone()
    };
    Verdict::of(
        engine
            .inspect_body_window(&mut ctx, &mut state, BodyWindow { offset: 0 })
            .await,
    )
}

/// A `POST` of `body` under `content_type` to `host`.
async fn post(engine: &WafEngine, host: &Arc<HostConfig>, content_type: Option<&str>, body: &[u8]) -> Verdict {
    drive(engine, &request(host, "POST", content_type, body), body).await
}

const JSON_BODY: &[u8] = br#"{"name":"keyboard","qty":2}"#;

/// Design §5.3 and review F2: the shipped refused list refuses the
/// serialization formats the WAF cannot read into through CRS-920420,
/// whatever the method, the case or the parameters: every exact entry, and
/// concrete types under the suffix entries.
#[tokio::test]
async fn the_refused_list_blocks_the_serialization_formats() -> TestResult {
    let engine = shipped_engine()?;
    let host = host("h1", None);
    let mut cases: Vec<(&str, String)> = DEFAULT_REFUSED_REQUEST_CONTENT_TYPES
        .iter()
        .filter(|entry| !entry.contains('*'))
        .map(|entry| ("POST", (*entry).to_owned()))
        .collect();
    assert_eq!(cases.len(), 30, "every exact entry");
    for (method, content_type) in [
        ("POST", "application/openapi+yaml"),
        ("POST", "application/cose+cbor"),
        ("GET", "application/x-amf"),
        ("PUT", "application/yaml; charset=utf-8"),
        ("PATCH", "Application/X-YAML"),
        ("POST", "application/x-java-serialized-object; version=1"),
        ("POST", "APPLICATION/X-MSGPACK"),
        ("POST", "Application/SOAP+MSBIN1"),
        ("POST", "application/soap+msbinsession1; action=\"urn:op\""),
    ] {
        cases.push((method, content_type.to_owned()));
    }
    let mut wrong = Vec::new();
    for (method, content_type) in &cases {
        let verdict = drive(
            &engine,
            &request(&host, method, Some(content_type), JSON_BODY),
            JSON_BODY,
        )
        .await;
        if !verdict.refused_by("CRS-920420") {
            wrong.push(format!("{method} {content_type}: {verdict:?}"));
        }
    }
    assert!(wrong.is_empty(), "not refused by CRS-920420: {wrong:#?}");
    Ok(())
}

/// A body of a shape the media type admits, so no other rule reads it as
/// malformed.
fn body_for(media: &str) -> (String, Vec<u8>) {
    if media.starts_with("multipart/") {
        let body = b"--b59\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhello\r\n--b59--\r\n".to_vec();
        return (format!("{media}; boundary=b59"), body);
    }
    let body: &[u8] = if media == "application/x-ndjson" {
        b"{\"sku\":\"A-1\",\"qty\":2}\n{\"sku\":\"B-7\",\"qty\":1}\n"
    } else if media == "application/x-sentry-envelope" {
        b"{\"event_id\":\"9ec79c33ec9942ab8353589fcb2e04dc\"}\n{\"type\":\"event\"}\n{\"message\":\"checkout failed\"}\n"
    } else if media.contains("json") || media == "application/csp-report" {
        JSON_BODY
    } else if media == "image/svg+xml" {
        b"<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"8\" height=\"8\"><rect width=\"8\" height=\"8\"/></svg>"
    } else if media.contains("xml") {
        b"<item><name>keyboard</name></item>"
    } else if media == "application/x-www-form-urlencoded" {
        b"name=keyboard&qty=2"
    } else if media.starts_with("application/grpc") || media == "application/x-protobuf" {
        b"\x00\x00\x00\x00\x0a\x0a\x08keyboard"
    } else if let Some(magic) = binary_magic(media) {
        magic
    } else {
        b"a short note about the order"
    };
    (media.to_owned(), body.to_vec())
}

/// The opening bytes of an upload of `media`, for the binary types the
/// tests upload.
fn binary_magic(media: &str) -> Option<&'static [u8]> {
    Some(match media {
        "image/png" => b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x08\x00\x00\x00\x08\x08\x02",
        "audio/mpeg" => b"ID3\x03\x00\x00\x00\x00\x00\x0f\xff\xfb\x90\x64\x00",
        "video/mp4" => b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom\x00\x00\x00\x08free",
        "font/woff2" => b"wOF2\x00\x01\x00\x00\x00\x00\x0c\x80\x00\x0d\x00\x00\x00",
        "application/wasm" => b"\x00asm\x01\x00\x00\x00\x01\x05\x01\x60\x00\x01\x7f",
        "application/pdf" => b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<< /Type /Catalog >>\nendobj\n",
        "application/zip" => b"PK\x03\x04\x14\x00\x00\x00\x08\x00\x00\x00!\x00",
        "application/gzip" => b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\xcbH\xcd\xc9\xc9\x07\x00",
        _ => return None,
    })
}

/// Upstream semantics: a request without a `Content-Type`, or with one that
/// names no media type (`^[^;\s]+` does not match), is not CRS-920420's,
/// even under an allowlist.
#[tokio::test]
async fn a_request_without_a_media_type_is_not_policy_checked() -> TestResult {
    let engine = engine_with(owasp_with(&UPSTREAM_PARITY, None)?)?;
    let host = host("h1", None);
    let get = drive(&engine, &request(&host, "GET", None, b""), b"").await;
    assert!(get.allowed(), "{get:?}");
    let untyped = post(&engine, &host, None, b"a short note about the order").await;
    assert!(untyped.allowed(), "{untyped:?}");
    let empty = post(&engine, &host, Some(""), b"a short note about the order").await;
    assert!(!empty.detail.contains("CRS-920420"), "{empty:?}");
    Ok(())
}

/// Review F2: upstream parity is opt-in. A global allowlist refuses every
/// type it does not name through CRS-920420; the refused list still
/// applies.
#[tokio::test]
async fn an_opt_in_allowlist_refuses_every_type_it_does_not_name() -> TestResult {
    let engine = engine_with(owasp_with(&UPSTREAM_PARITY, None)?)?;
    let host = host("h1", None);
    for (content_type, body) in [
        ("application/x-foo", JSON_BODY),
        ("text/plain", b"a short note".as_slice()),
        ("application/x-yaml", b"name: keyboard\n".as_slice()),
        ("multipart/mixed; boundary=0000", b"--0000--\r\n".as_slice()),
    ] {
        let verdict = post(&engine, &host, Some(content_type), body).await;
        assert!(verdict.refused_by("CRS-920420"), "{content_type}: {verdict:?}");
    }
    for (content_type, body) in [
        ("application/json", JSON_BODY),
        ("application/json; charset=utf-8", JSON_BODY),
        ("Application/JSON", JSON_BODY),
        ("application/x-www-form-urlencoded", b"name=keyboard&qty=2".as_slice()),
        ("text/xml", b"<item><name>keyboard</name></item>".as_slice()),
    ] {
        let verdict = post(&engine, &host, Some(content_type), body).await;
        assert!(verdict.allowed(), "{content_type}: {verdict:?}");
    }
    Ok(())
}

/// Review F2: a host's allowlist replaces the global one for that host
/// only: `application/x-foo` is refused on the host that opted in and
/// passes elsewhere. The refused list applies to every host and wins over a
/// host's allowlist.
#[tokio::test]
async fn a_host_allowlist_applies_to_that_host_only() -> TestResult {
    let engine = shipped_engine()?;
    let strict = host("strict", Some(&UPSTREAM_PARITY));
    let other = host("other", None);

    let refused = post(&engine, &strict, Some("application/x-foo"), JSON_BODY).await;
    assert!(refused.refused_by("CRS-920420"), "the strict host: {refused:?}");
    let allowed = post(&engine, &other, Some("application/x-foo"), JSON_BODY).await;
    assert!(allowed.allowed(), "other hosts keep */*: {allowed:?}");
    let allowed = post(&engine, &strict, Some("application/json"), JSON_BODY).await;
    assert!(allowed.allowed(), "{allowed:?}");

    let yaml = b"name: keyboard\nqty: 2\n";
    let listing_yaml = host("listing-yaml", Some(&["application/json", "application/x-yaml"]));
    for host in [&strict, &other, &listing_yaml] {
        let refused = post(&engine, host, Some("application/x-yaml"), yaml).await;
        assert!(refused.refused_by("CRS-920420"), "{}: {refused:?}", host.code);
    }
    Ok(())
}

/// `*/*` on the allowlist and an empty refused list switch the policy off;
/// a host's `*/*` opens one host of an opt-in global allowlist.
#[tokio::test]
async fn the_policy_switches_off_with_any_type_and_no_refused_type() -> TestResult {
    let off = engine_with(owasp_with(&["*/*"], Some(&[]))?)?;
    for content_type in ["application/x-amf", "application/x-yaml", "application/x-foo"] {
        let verdict = post(&off, &host("h1", None), Some(content_type), JSON_BODY).await;
        assert!(verdict.allowed(), "{content_type}: {verdict:?}");
    }

    let parity = engine_with(owasp_with(&UPSTREAM_PARITY, None)?)?;
    let verdict = post(
        &parity,
        &host("open", Some(&["*/*"])),
        Some("application/x-foo"),
        JSON_BODY,
    )
    .await;
    assert!(verdict.allowed(), "host */*: {verdict:?}");
    let verdict = post(&parity, &host("closed", None), Some("application/x-foo"), JSON_BODY).await;
    assert!(
        verdict.refused_by("CRS-920420"),
        "other hosts keep the global list: {verdict:?}"
    );
    Ok(())
}

/// A host list that is not valid (an entry not lowercase, an empty list) is
/// not used: the global list applies to that field, and the rest of the
/// host's config stays as it is.
#[tokio::test]
async fn an_invalid_host_list_falls_back_to_the_global_list() -> TestResult {
    let engine = engine_with(owasp_with(&UPSTREAM_PARITY, None)?)?;
    for (label, list) in [
        ("uppercase", &["Application/X-Foo"][..]),
        ("empty", &[][..]),
        ("parameters", &["application/x-foo; q=1"][..]),
    ] {
        let host = host(label, Some(list));
        let refused = post(&engine, &host, Some("application/x-foo"), JSON_BODY).await;
        assert!(refused.refused_by("CRS-920420"), "{label}: {refused:?}");
        let allowed = post(&engine, &host, Some("application/json"), JSON_BODY).await;
        assert!(allowed.allowed(), "{label}: the global list applies: {allowed:?}");
    }
    Ok(())
}

/// Design §5.3 and B05 residual R7: `charset=utf-7` hits CRS-920480, in any
/// spelling of the parameter; upstream's positives and negatives
/// (920480-1..-23) read the same way.
#[tokio::test]
async fn a_charset_off_the_list_is_refused_by_crs_920480() -> TestResult {
    let engine = shipped_engine()?;
    let host = host("h1", None);
    let mut wrong = Vec::new();
    for content_type in [
        "text/plain; charset=utf-7",
        "text/plain;charset=UTF-7",
        "text/plain; charset=\"utf-7\"",
        "text/plain; charset='utf-7'",
        "text/plain; CHARSET=utf-7",
        "text/plain; Charset = utf-7",
        "application/x-www-form-urlencoded; charset=garbage",
        "application/x-www-form-urlencoded; charset=UTF-80",
        "application/x-www-form-urlencoded;charset=ibm037",
        "application/x-www-form-urlencoded; charset=\"utf-88\"",
    ] {
        let verdict = post(&engine, &host, Some(content_type), b"note=hello").await;
        if !verdict.refused_by("CRS-920480") {
            wrong.push(format!("{content_type}: {verdict:?}"));
        }
    }
    assert!(wrong.is_empty(), "not refused by CRS-920480: {wrong:#?}");

    for content_type in [
        "application/x-www-form-urlencoded; charset=utf-8",
        "application/x-www-form-urlencoded;charset=UTF-8",
        "application/x-www-form-urlencoded;charset=iso-8859-1",
        "application/x-www-form-urlencoded;charset=ISO-8859-15",
        "application/x-www-form-urlencoded; charset=windows-1252",
        "application/x-www-form-urlencoded; charset=us-ascii",
        "application/x-www-form-urlencoded; charset=\"utf-8\"",
        "application/x-www-form-urlencoded; charset='utf-8'",
    ] {
        let verdict = post(&engine, &host, Some(content_type), b"note=hello").await;
        if !verdict.allowed() {
            wrong.push(format!("{content_type}: {verdict:?}"));
        }
    }
    assert!(wrong.is_empty(), "allowed charsets refused: {wrong:#?}");
    Ok(())
}

/// The engine of the shipped config with `rule_ids` disabled.
fn shipped_engine_without(rule_ids: &[&str]) -> Result<WafEngine, AnyError> {
    let engine = shipped_engine()?;
    let overrides: Vec<RuleOverrideSpec> = rule_ids
        .iter()
        .map(|rule_id| RuleOverrideSpec {
            rule_id: (*rule_id).into(),
            host_code: None,
            state: RuleState::Disabled,
        })
        .collect();
    let report = engine.owasp_check().load_overrides(&overrides);
    assert!(report.unknown_rule_ids.is_empty(), "{report:?}");
    Ok(engine)
}

fn utf16le(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn utf16be(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_be_bytes).collect()
}

fn utf32le(text: &str) -> Vec<u8> {
    text.chars().flat_map(|c| u32::from(c).to_le_bytes()).collect()
}

fn utf32be(text: &str) -> Vec<u8> {
    text.chars().flat_map(|c| u32::from(c).to_be_bytes()).collect()
}

/// `text` with every byte but ASCII letters and digits percent-encoded.
fn percent_encoded(text: &str) -> String {
    text.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// A multipart body of one field `q` holding `value`, without a part
/// `Content-Type`, under the boundary `b59`.
fn multipart_field(value: &[u8]) -> Vec<u8> {
    let mut body = b"--b59\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n".to_vec();
    body.extend_from_slice(value);
    body.extend_from_slice(b"\r\n--b59--\r\n");
    body
}

/// Review F1: a UTF-16 or UTF-32 `charset` names a form, multipart or text
/// body that prx-waf reads as bytes while ASP.NET Core (urlencoded) and
/// Django (multipart, from the request-level `charset`) decode it, so
/// CRS-920480 refuses those names under every media type but the routed
/// JSON family (all six) and the routed XML types (the UTF-16 names).
#[tokio::test]
async fn utf16_and_utf32_are_refused_outside_json_and_xml() -> TestResult {
    let engine = shipped_engine()?;
    let host = host("h1", None);
    let command = ";cat /etc/passwd";
    let script = "<script>alert(document.cookie)</script>";
    let form = |payload: &str| format!("q={}", percent_encoded(payload));
    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "application/x-www-form-urlencoded; charset=utf-16",
            utf16le(&form(script)),
        ),
        (
            "application/x-www-form-urlencoded; charset=utf-16",
            utf16le(&form(command)),
        ),
        (
            "application/x-www-form-urlencoded; charset=utf-16le",
            utf16le(&form(command)),
        ),
        (
            "application/x-www-form-urlencoded; charset=utf-32le",
            utf32le(&form(command)),
        ),
        (
            "multipart/form-data; boundary=b59; charset=utf-16le",
            multipart_field(&utf16le(command)),
        ),
        (
            "multipart/form-data; boundary=b59; charset=utf-16",
            multipart_field(&utf16le(command)),
        ),
        (
            "multipart/form-data; boundary=b59; charset=utf-32le",
            multipart_field(&utf32le(command)),
        ),
        ("text/plain; charset=utf-16le", utf16le(command)),
        ("application/octet-stream; charset=utf-16be", utf16be(command)),
        // XML is read in the UTF-16 names only, as B05's XML list has it.
        ("application/xml; charset=utf-32le", utf32le("<item>keyboard</item>")),
        // A parameter does not route: the boundary names an XML type.
        (
            "multipart/form-data; boundary=\"application/xml\"; charset=utf-16le",
            utf16le(command),
        ),
    ];
    // A benign body is refused too: the charset alone decides.
    cases.push((
        "application/x-www-form-urlencoded; charset=utf-16",
        utf16le("note=hello"),
    ));
    let mut wrong = Vec::new();
    for (content_type, body) in &cases {
        let verdict = post(&engine, &host, Some(content_type), body).await;
        if !verdict.refused_with("CRS-920480") {
            wrong.push(format!("{content_type}: {verdict:?}"));
        }
    }
    assert!(wrong.is_empty(), "not refused by CRS-920480: {wrong:#?}");
    Ok(())
}

/// Review F1: the charsets the structured-body scanner transcodes pass under
/// the types it routes: the six UTF-16 and UTF-32 names for JSON
/// (`application/json…`, `text/json`, `application/*+json`), the three
/// UTF-16 names for XML (`text/xml`, `application/xml`,
/// `application/soap+xml`), each body in the form its charset names.
#[tokio::test]
async fn json_and_xml_pass_in_the_charsets_the_scanner_transcodes() -> TestResult {
    let engine = shipped_engine()?;
    let host = host("h1", None);
    let json = r#"{"name":"keyboard","qty":2}"#;
    let xml = "<item><name>keyboard</name></item>";
    let mut cases: Vec<(String, Vec<u8>)> = Vec::new();
    for media in ["application/json", "text/json", "application/merge-patch+json"] {
        for (charset, body) in [
            ("utf-16", utf16le(json)),
            ("utf-16le", utf16le(json)),
            ("UTF-16BE", utf16be(json)),
            ("utf-32", utf32le(json)),
            ("utf-32le", utf32le(json)),
            ("utf-32be", utf32be(json)),
        ] {
            cases.push((format!("{media}; charset={charset}"), body));
        }
    }
    for media in ["text/xml", "application/xml", "application/soap+xml"] {
        for (charset, body) in [
            ("utf-16", utf16le(xml)),
            ("utf-16le", utf16le(xml)),
            ("utf-16be", utf16be(xml)),
        ] {
            cases.push((format!("{media}; charset={charset}"), body));
        }
    }
    let mut wrong = Vec::new();
    for (content_type, body) in &cases {
        let verdict = post(&engine, &host, Some(content_type), body).await;
        if !verdict.allowed() {
            wrong.push(format!("{content_type}: {verdict:?}"));
        }
    }
    assert!(wrong.is_empty(), "transcoded charsets refused: {wrong:#?}");
    Ok(())
}

/// Review F3: CRS-920480 refuses every RFC 2231 `charset*` parameter, and
/// reads a quoted value without the blanks inside its quotes, so the shapes
/// Django reads as UTF-7 are refused by CRS-920480 itself, CRS-920470 (the
/// header grammar) switched off.
#[tokio::test]
async fn rfc2231_and_padded_charset_values_are_refused_by_crs_920480() -> TestResult {
    let engine = shipped_engine_without(&["CRS-920470"])?;
    let shipped = shipped_engine()?;
    let host = host("h1", None);
    let mut wrong = Vec::new();
    for content_type in [
        "application/x-www-form-urlencoded; charset*=utf-7",
        "application/x-www-form-urlencoded; charset*=utf-8''utf-7",
        "application/x-www-form-urlencoded; charset*=utf-8''utf-8",
        "application/x-www-form-urlencoded; Charset*0=utf-7",
        "application/x-www-form-urlencoded; charset *= utf-7",
        "application/x-www-form-urlencoded; charset=\" utf-7\"",
        "application/x-www-form-urlencoded; charset=\"utf-7 \"",
        "application/x-www-form-urlencoded; charset=\"\tutf-7\"",
        "text/plain; charset*=utf-7",
    ] {
        let verdict = post(&engine, &host, Some(content_type), b"note=hello").await;
        if !verdict.refused_by("CRS-920480") {
            wrong.push(format!("without CRS-920470, {content_type}: {verdict:?}"));
        }
        let verdict = post(&shipped, &host, Some(content_type), b"note=hello").await;
        if !verdict.refused_with("CRS-920480") {
            wrong.push(format!("shipped, {content_type}: {verdict:?}"));
        }
    }
    assert!(wrong.is_empty(), "not refused by CRS-920480: {wrong:#?}");

    // Blanks inside the quotes do not make an allowed charset refused.
    let padded = post(
        &engine,
        &host,
        Some("application/x-www-form-urlencoded; charset=\" utf-8 \""),
        b"note=hello",
    )
    .await;
    assert!(padded.allowed(), "{padded:?}");
    Ok(())
}

/// Review R3-1: the parameter name folds ASCII case only, so a `charſet`
/// (U+017F) decoy in front of the real parameter cannot stand in for it:
/// CRS-920480 reads the `charset` an origin reads and refuses a UTF-16 or
/// UTF-32 name there, with CRS-920470 off as with it on.
///
/// The multipart row is refused before CRS-920480 is reached: the multipart
/// request-charset refusal (B61) runs at the header ahead of the CRS rules
/// and refuses it as `BODY-200003 (part_charset)`.
#[tokio::test]
async fn a_long_s_decoy_does_not_hide_the_charset_from_crs_920480() -> TestResult {
    let engine = shipped_engine_without(&["CRS-920470"])?;
    let shipped = shipped_engine()?;
    let host = host("h1", None);
    let mut wrong = Vec::new();
    for (content_type, body, multipart) in [
        (
            "application/x-www-form-urlencoded; charſet=utf-8; charset=utf-16le",
            b"note=hello".to_vec(),
            false,
        ),
        (
            "multipart/form-data; boundary=b59; charſet=utf-8; charset=utf-16le",
            multipart_field(b"hello"),
            true,
        ),
        ("text/plain; charſet=utf-8; charset=utf-32le", b"hello".to_vec(), false),
    ] {
        let verdict = post(&engine, &host, Some(content_type), &body).await;
        let refused = if multipart {
            verdict.refused_as_part_charset()
        } else {
            verdict.refused_by("CRS-920480")
        };
        if !refused {
            wrong.push(format!("without CRS-920470, {content_type}: {verdict:?}"));
        }
        let verdict = post(&shipped, &host, Some(content_type), &body).await;
        let refused = if multipart {
            verdict.refused_as_part_charset()
        } else {
            verdict.refused_with("CRS-920480")
        };
        if !refused {
            wrong.push(format!("shipped, {content_type}: {verdict:?}"));
        }
    }
    assert!(wrong.is_empty(), "the decoy hid the charset: {wrong:#?}");

    // A lone `charſet` is not a charset parameter, so CRS-920480 reads none;
    // CRS-920470 refuses the non-ASCII header in the shipped set. Without it,
    // the request charset floor (B61), which runs after the CRS rules,
    // refuses the byte outside printable ASCII: an origin that folds case
    // beyond ASCII reads `charset=utf-7` there.
    let lone = "application/x-www-form-urlencoded; charſet=utf-7";
    let verdict = post(&engine, &host, Some(lone), b"note=hello").await;
    assert!(
        verdict.refused_by("BODY-CHARSET-001") && verdict.detail.ends_with("(not_printable)"),
        "without CRS-920470: {verdict:?}"
    );
    let verdict = post(&shipped, &host, Some(lone), b"note=hello").await;
    assert!(verdict.refused_by("CRS-920470"), "shipped: {verdict:?}");
    Ok(())
}

/// Review F2: ordinary traffic that is not a serialization format the WAF
/// cannot read into passes the shipped policy: git smart HTTP, `CalDAV` and
/// `CardDAV`, the archive types `opaque_types` forwards, office and text
/// documents, DNS over HTTPS, OCSP, `GraphQL` and JSON text sequences, and
/// the media, font, document and RPC types of the earlier default list.
#[tokio::test]
async fn ordinary_traffic_passes_the_default_policy() -> TestResult {
    let engine = shipped_engine()?;
    let host = host("h1", None);
    let git_request: &[u8] = b"0032want 0123456789abcdef0123456789abcdef01234567\n00000009done\n";
    let mut cases: Vec<(String, Vec<u8>)> = [
        ("application/x-git-upload-pack-request", git_request),
        ("application/x-git-receive-pack-request", b"0000".as_slice()),
        (
            "text/calendar; charset=utf-8",
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nEND:VCALENDAR\r\n".as_slice(),
        ),
        (
            "text/vcard",
            b"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Ann Lee\r\nEND:VCARD\r\n".as_slice(),
        ),
        ("text/csv", b"name,qty\nkeyboard,2\n".as_slice()),
        ("text/markdown", b"# Notes\n\nA short note.\n".as_slice()),
        ("text/html", b"<p>hello</p>".as_slice()),
        ("application/x-tar", b"notes.txt\0\0\0\0".as_slice()),
        ("application/x-gzip", b"\x1f\x8b\x08\x00\x00\x00\x00\x00".as_slice()),
        ("application/zstd", b"\x28\xb5\x2f\xfd\x00\x58".as_slice()),
        ("application/x-7z-compressed", b"7z\xbc\xaf\x27\x1c\x00\x04".as_slice()),
        ("application/vnd.rar", b"Rar!\x1a\x07\x01\x00".as_slice()),
        (
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            b"PK\x03\x04\x14\x00".as_slice(),
        ),
        ("application/json-seq", b"\x1e{\"a\":1}\n".as_slice()),
        (
            "application/dns-message",
            b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01".as_slice(),
        ),
        ("application/ocsp-request", b"\x30\x42\x30\x40".as_slice()),
        ("application/graphql", b"{ items { id name } }".as_slice()),
    ]
    .into_iter()
    .map(|(content_type, body)| (content_type.to_owned(), body.to_vec()))
    .collect();
    for media in [
        "image/png",
        "audio/mpeg",
        "video/mp4",
        "font/woff2",
        "application/wasm",
        "application/pdf",
        "application/zip",
        "application/gzip",
        "application/x-ndjson",
        "application/x-sentry-envelope",
        "application/csp-report",
        "application/grpc",
        "application/grpc-web+proto",
        "application/x-protobuf",
        "application/octet-stream",
        "text/plain",
        "image/svg+xml",
        "application/atom+xml",
        "application/cloudevents+json",
    ] {
        let (content_type, body) = body_for(media);
        cases.push((content_type, body));
    }
    let mut wrong = Vec::new();
    for (content_type, body) in &cases {
        let verdict = post(&engine, &host, Some(content_type), body).await;
        if !verdict.allowed() {
            wrong.push(format!("{content_type}: {verdict:?}"));
        }
    }
    assert!(wrong.is_empty(), "ordinary traffic refused: {wrong:#?}");
    Ok(())
}

/// Design §5.3: two `charset` parameters hit CRS-920530 (920530-1..-4).
#[tokio::test]
async fn two_charset_parameters_are_refused_by_crs_920530() -> TestResult {
    let engine = shipped_engine()?;
    let host = host("h1", None);
    for content_type in [
        "application/x-www-form-urlencoded; charset=utf-8; charset=utf-7",
        "application/x-www-form-urlencoded; charset=utf-8; boundary=\"charset=utf-7\"",
        "application/x-www-form-urlencoded; charset=utf-8; CHARSET=utf-7",
        "text/plain; charset=utf-8; charset=utf-8",
    ] {
        let verdict = post(&engine, &host, Some(content_type), b"note=hello").await;
        assert!(verdict.refused_with("CRS-920530"), "{content_type}: {verdict:?}");
    }
    let one = post(
        &engine,
        &host,
        Some("application/x-www-form-urlencoded; charset=utf-8"),
        b"note=hello",
    )
    .await;
    assert!(one.allowed(), "{one:?}");
    Ok(())
}

/// The three rules are ordinary scored CRS rules: they are in the rule set
/// under both id spellings, a rule override disables or downgrades them,
/// `owasp_set = false` and a `log_only` host apply, and a higher anomaly
/// threshold lets one match through.
#[tokio::test]
async fn the_policy_rules_are_scored_crs_rules() -> TestResult {
    let shipped = shipped_config()?;
    let check = OWASPCheck::from_config(&shipped.owasp);
    for id in ["CRS-920420", "920420", "CRS-920480", "920480", "CRS-920530", "920530"] {
        assert!(check.knows_rule(id), "`prx-waf rules disable {id}` resolves the rule");
    }

    let amf = |engine: WafEngine, host: Arc<HostConfig>| async move {
        post(&engine, &host, Some("application/x-amf"), JSON_BODY).await
    };

    let engine = shipped_engine()?;
    let report = engine.owasp_check().load_overrides(&[RuleOverrideSpec {
        rule_id: "CRS-920420".into(),
        host_code: None,
        state: RuleState::Disabled,
    }]);
    assert!(report.unknown_rule_ids.is_empty(), "{report:?}");
    let verdict = amf(engine, host("h1", None)).await;
    assert!(verdict.allowed(), "disabled: {verdict:?}");

    let engine = shipped_engine()?;
    engine.owasp_check().load_overrides(&[RuleOverrideSpec {
        rule_id: "920420".into(),
        host_code: Some("quiet".into()),
        state: RuleState::LogOnly,
    }]);
    let quiet = post(&engine, &host("quiet", None), Some("application/x-amf"), JSON_BODY).await;
    assert!(quiet.allowed(), "downgraded for one host: {quiet:?}");
    let loud = post(&engine, &host("loud", None), Some("application/x-amf"), JSON_BODY).await;
    assert!(loud.refused_by("CRS-920420"), "other hosts keep it: {loud:?}");

    let mut no_crs = HostConfig::clone(&host("no-crs", None));
    no_crs.defense_config.owasp_set = false;
    let verdict = amf(shipped_engine()?, Arc::new(no_crs)).await;
    assert!(verdict.allowed(), "owasp_set = false: {verdict:?}");

    let mut log_only = HostConfig::clone(&host("log-only", None));
    log_only.log_only_mode = true;
    let verdict = amf(shipped_engine()?, Arc::new(log_only)).await;
    assert!(
        matches!(verdict.action, WafAction::LogOnly),
        "log_only host: {verdict:?}"
    );

    let lenient = engine_with(OwaspConfig {
        inbound_anomaly_score_threshold: 6,
        ..shipped.owasp
    })?;
    let verdict = post(&lenient, &host("h1", None), Some("application/x-amf"), JSON_BODY).await;
    assert!(verdict.allowed(), "a critical rule alone scores 5 < 6: {verdict:?}");
    Ok(())
}

/// The Lane 2 benign corpus (`tests/lane2/corpus/benign-*.jsonl`) on a
/// shipped CRS host: the three policy rules refuse no request that was
/// allowed without them, apart from the named rows of
/// [`POLICY_REFUSED_BENIGN_ROWS`], each a serialization format on the
/// default refused list; the rows of [`POLICY_ALLOWED_BENIGN_ROWS`] pass.
#[tokio::test]
async fn the_benign_corpus_gains_no_unnamed_refusal() -> TestResult {
    let with_policy = shipped_engine()?;
    let without_policy = shipped_engine()?;
    let disabled = ["CRS-920420", "CRS-920480", "CRS-920530"].map(|rule_id| RuleOverrideSpec {
        rule_id: rule_id.into(),
        host_code: None,
        state: RuleState::Disabled,
    });
    let report = without_policy.owasp_check().load_overrides(&disabled);
    assert!(report.unknown_rule_ids.is_empty(), "{report:?}");

    let host = host("h1", None);
    let mut replayed = 0;
    let mut newly_refused = BTreeSet::new();
    let mut allowed_rows = BTreeSet::new();
    for file in ["benign-app.jsonl", "benign-content.jsonl"] {
        let corpus = std::fs::read_to_string(repo_root().join("tests/lane2/corpus").join(file))?;
        for line in corpus.lines().filter(|line| !line.trim().is_empty()) {
            let row: serde_json::Value = serde_json::from_str(line)?;
            let text = |key: &str| {
                row.get(key)
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_owned()
            };
            let content_type = text("content_type");
            let body = text("body");
            let mut request = request(
                &host,
                &text("method"),
                (!content_type.is_empty()).then_some(content_type.as_str()),
                body.as_bytes(),
            );
            request.path = text("path");
            request.query = text("query");
            // The row's own headers win over the defaults.
            let row_headers = row
                .get("headers")
                .and_then(serde_json::Value::as_object)
                .into_iter()
                .flatten()
                .filter_map(|(name, value)| Some((name.to_ascii_lowercase(), value.as_str()?.to_owned())));
            request.headers.extend(row_headers);
            let before = drive(&without_policy, &request, body.as_bytes()).await;
            let after = drive(&with_policy, &request, body.as_bytes()).await;
            if before.allowed() && !after.allowed() {
                newly_refused.insert(text("id"));
            }
            if after.allowed() {
                allowed_rows.insert(text("id"));
            }
            replayed += 1;
        }
    }
    assert_eq!(replayed, 220);
    let named: BTreeSet<String> = POLICY_REFUSED_BENIGN_ROWS.iter().map(ToString::to_string).collect();
    assert_eq!(newly_refused, named, "benign rows the policy refuses");
    for id in POLICY_ALLOWED_BENIGN_ROWS {
        assert!(allowed_rows.contains(id), "{id} passes with the policy on");
    }
    Ok(())
}
