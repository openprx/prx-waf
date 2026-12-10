//! B59: the request content-type policy through the whole engine (body
//! coverage design §5.3).
//!
//! - CRS-920420: a request whose `Content-Type` media type is off
//!   `[owasp] allowed_request_content_types` (or off the host's
//!   `defense_config.allowed_request_content_types`, which replaces it) is
//!   refused at PL1; a request without a `Content-Type` is not this rule's;
//!   `*/*` switches the policy off.
//! - CRS-920480: a `charset` parameter off
//!   `[owasp] allowed_request_content_type_charsets`.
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
use waf_common::content_type_policy::DEFAULT_ALLOWED_REQUEST_CONTENT_TYPES;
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
/// cannot read into, which the default refuses on purpose; a host that
/// takes one lists it in `defense_config.allowed_request_content_types`.
const POLICY_REFUSED_BENIGN_ROWS: [&str; 2] = [
    "content-084", // application/x-plist
    "content-098", // application/yaml
];

/// Benign corpus rows whose media type the default list allows: they pass.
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

/// The shipped `[owasp]`, with `types` as the global media-type list.
fn owasp_with_types(types: &[&str]) -> Result<OwaspConfig, AnyError> {
    Ok(OwaspConfig {
        allowed_request_content_types: types.iter().map(ToString::to_string).collect(),
        ..shipped_config()?.owasp
    })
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

/// Design §5.3: an `application/x-amf` body is refused by CRS-920420, and so
/// is every other media type off the list, whatever the method: the
/// serialization formats the WAF cannot read into (YAML, plist, AMF, Java
/// serialization, msgpack, CBOR, BSON) and unlisted types. Upstream's own
/// positives (920420-2..-8, -11) are among them.
#[tokio::test]
async fn an_off_list_media_type_is_refused_by_crs_920420() -> TestResult {
    let engine = shipped_engine()?;
    let host = host("h1", None);
    let mut wrong = Vec::new();
    for (method, content_type) in [
        ("POST", "application/x-amf"),
        ("GET", "application/x-amf"),
        ("POST", "application/x-java-serialized-object"),
        ("POST", "application/msgpack"),
        ("POST", "application/x-msgpack"),
        ("POST", "application/x-yaml"),
        ("PUT", "application/yaml"),
        ("POST", "text/yaml"),
        ("POST", "application/x-plist"),
        ("POST", "application/cbor"),
        ("POST", "application/bson"),
        ("POST", "my-new-content-type"),
        ("PROPFIND", "my-new-content-type"),
        ("POST", "multipart/; boundary=0000"),
        ("POST", "multipart/mixed; boundary=0000"),
        ("POST", "application/foo; boundary=0000"),
        ("OPTIONS", "application"),
        ("POST", "Application/X-AMF"),
        ("POST", "*/*"),
    ] {
        let verdict = drive(
            &engine,
            &request(&host, method, Some(content_type), JSON_BODY),
            JSON_BODY,
        )
        .await;
        // PROPFIND is also off the method policy (CRS-911100), which leads.
        if !verdict.refused_with("CRS-920420") {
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

/// The opening bytes of an upload of `media`, for the binary types on the
/// default list.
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

/// Design §5.3 and the lead's B59 decision: every media type on the default
/// list passes, gRPC and protobuf, media, fonts, documents and archives
/// included, with and without parameters and in any case; each wildcard
/// entry is exercised through concrete types it covers.
#[tokio::test]
async fn every_media_type_on_the_default_list_passes() -> TestResult {
    let engine = shipped_engine()?;
    let host = host("h1", None);
    let mut media_types: Vec<String> = DEFAULT_ALLOWED_REQUEST_CONTENT_TYPES
        .iter()
        .filter(|entry| !entry.contains('*'))
        .map(ToString::to_string)
        .collect();
    media_types.extend(
        [
            "application/cloudevents+json",
            "application/merge-patch+json",
            "application/atom+xml",
            "application/rss+xml",
            "application/grpc+proto",
            "application/grpc+json",
            "application/grpc-web",
            "application/grpc-web+proto",
            "application/grpc-web-text",
            "image/png",
            "image/svg+xml",
            "audio/mpeg",
            "video/mp4",
            "font/woff2",
        ]
        .map(ToString::to_string),
    );
    assert_eq!(media_types.len(), 33, "19 exact entries and 14 wildcard cases");
    let mut wrong = Vec::new();
    for media in &media_types {
        let (content_type, body) = body_for(media);
        for content_type in [
            content_type.clone(),
            content_type
                .to_ascii_uppercase()
                .replace("BOUNDARY=B59", "boundary=b59"),
            if content_type.contains(';') {
                content_type.clone()
            } else {
                format!("{content_type}; charset=utf-8")
            },
        ] {
            let verdict = post(&engine, &host, Some(&content_type), &body).await;
            if !verdict.allowed() {
                wrong.push(format!("{content_type}: {verdict:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "refused on the default list: {wrong:#?}");
    Ok(())
}

/// Upstream semantics: a request without a `Content-Type`, or with one that
/// names no media type (`^[^;\s]+` does not match), is not CRS-920420's.
#[tokio::test]
async fn a_request_without_a_media_type_is_not_policy_checked() -> TestResult {
    let engine = shipped_engine()?;
    let host = host("h1", None);
    let get = drive(&engine, &request(&host, "GET", None, b""), b"").await;
    assert!(get.allowed(), "{get:?}");
    let untyped = post(&engine, &host, None, b"a short note about the order").await;
    assert!(untyped.allowed(), "{untyped:?}");
    let empty = post(&engine, &host, Some(""), b"a short note about the order").await;
    assert!(!empty.detail.contains("CRS-920420"), "{empty:?}");
    Ok(())
}

/// Design §5.3: a host override that adds `application/x-yaml` allows it
/// for that host only, and an override replaces the global list rather
/// than adding to it.
#[tokio::test]
async fn a_host_list_replaces_the_global_list_for_that_host_only() -> TestResult {
    let engine = shipped_engine()?;
    let mut with_yaml: Vec<&str> = DEFAULT_ALLOWED_REQUEST_CONTENT_TYPES.to_vec();
    with_yaml.push("application/x-yaml");
    let config_host = host("config", Some(&with_yaml));
    let other = host("other", None);
    let yaml = b"name: keyboard\nqty: 2\n";

    let allowed = post(&engine, &config_host, Some("application/x-yaml"), yaml).await;
    assert!(
        allowed.allowed(),
        "the config host lists application/x-yaml: {allowed:?}"
    );
    let refused = post(&engine, &other, Some("application/x-yaml"), yaml).await;
    assert!(refused.refused_by("CRS-920420"), "other hosts do not: {refused:?}");
    let refused = post(&engine, &config_host, Some("application/x-msgpack"), yaml).await;
    assert!(
        refused.refused_by("CRS-920420"),
        "only application/x-yaml was added: {refused:?}"
    );

    let json_only = host("json-only", Some(&["application/json"]));
    let refused = post(&engine, &json_only, Some("text/plain"), b"a short note").await;
    assert!(
        refused.refused_by("CRS-920420"),
        "the host list replaces the global one: {refused:?}"
    );
    let allowed = post(&engine, &json_only, Some("application/json"), JSON_BODY).await;
    assert!(allowed.allowed(), "{allowed:?}");
    Ok(())
}

/// Design §5.3: `*/*` switches the policy off, globally or for one host.
#[tokio::test]
async fn any_media_type_switches_the_policy_off() -> TestResult {
    let off = engine_with(owasp_with_types(&["*/*"])?)?;
    let verdict = post(&off, &host("h1", None), Some("application/x-amf"), JSON_BODY).await;
    assert!(verdict.allowed(), "global */*: {verdict:?}");

    let shipped = shipped_engine()?;
    let verdict = post(
        &shipped,
        &host("open", Some(&["*/*"])),
        Some("application/x-amf"),
        JSON_BODY,
    )
    .await;
    assert!(verdict.allowed(), "host */*: {verdict:?}");
    let verdict = post(&shipped, &host("closed", None), Some("application/x-amf"), JSON_BODY).await;
    assert!(verdict.refused_by("CRS-920420"), "other hosts keep it: {verdict:?}");

    // A global list without `*/*` is read as written.
    let narrow = engine_with(owasp_with_types(&["application/json"])?)?;
    let verdict = post(&narrow, &host("h1", None), Some("text/plain"), b"a short note").await;
    assert!(verdict.refused_by("CRS-920420"), "global list: {verdict:?}");
    Ok(())
}

/// A host list that is not valid (an entry not lowercase, an empty list) is
/// not used: the global list applies to that field, and the rest of the
/// host's config stays as it is.
#[tokio::test]
async fn an_invalid_host_list_falls_back_to_the_global_list() -> TestResult {
    let engine = shipped_engine()?;
    for (label, list) in [
        ("uppercase", &["Application/X-YAML"][..]),
        ("empty", &[][..]),
        ("parameters", &["application/x-yaml; q=1"][..]),
    ] {
        let host = host(label, Some(list));
        let yaml = b"name: keyboard\n";
        let refused = post(&engine, &host, Some("application/x-yaml"), yaml).await;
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

/// The UTF-16 and UTF-32 names the structured-body scanner transcodes are
/// on the charset list: a JSON body in the charset it declares passes.
#[tokio::test]
async fn the_transcoded_charsets_pass() -> TestResult {
    let engine = shipped_engine()?;
    let host = host("h1", None);
    let text = r#"{"name":"keyboard"}"#;
    let little: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let big: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
    for (charset, body) in [("utf-16le", &little), ("utf-16be", &big), ("UTF-16", &little)] {
        let content_type = format!("application/json; charset={charset}");
        let verdict = post(&engine, &host, Some(&content_type), body).await;
        assert!(verdict.allowed(), "{content_type}: {verdict:?}");
    }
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
    let check = OWASPCheck::new();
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
/// [`POLICY_REFUSED_BENIGN_ROWS`], each a serialization format off the
/// default list; the rows of [`POLICY_ALLOWED_BENIGN_ROWS`] pass.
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
