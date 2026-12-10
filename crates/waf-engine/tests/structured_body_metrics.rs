//! The `structured_body` counters, through the whole engine.
//!
//! One test, alone in its binary: `waf_common::metrics` is a process-global
//! registry, so a second test recording into it at the same time would change
//! the counts this one asserts. The cases are the design's C1, C2, C3 and B4
//! and the two reasons of fix round 1, run in order against the cumulative
//! counters, so an event counted twice or on the wrong label fails the step
//! that caused it.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use waf_common::config::{AppConfig, load_config};
use waf_common::metrics::{self, MetricsConfig};
use waf_common::{HostConfig, RequestCtx, WafAction, WafDecision};
use waf_engine::checks::content_security::Lane2Clock;
use waf_engine::engine::BodyWindow;
use waf_engine::{RuleOverrideSpec, RuleState, RuntimeContentSecurityConfig, WafEngine, WafEngineConfig};
use waf_storage::Database;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BROWSER_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
                          (KHTML, like Gecko) Chrome/120.0 Safari/537.36";

/// Every `structured_body` limit label, in declaration order.
const LIMITS: [&str; 11] = [
    "json_syntax",
    "json_depth",
    "charset",
    "xml_syntax",
    "xml_markup_bytes",
    "xml_encoding",
    "xml_entity",
    "window_desync",
    "opt_out_allow",
    "sniffed_fallback",
    "json_tolerated",
];

fn shipped_config() -> Result<AppConfig, Box<dyn std::error::Error>> {
    // CRS and rule files are resolved relative to the working directory.
    std::env::set_current_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."))?;
    Ok(load_config("configs/default.toml")?)
}

/// A Lane 2 clock that never moves: the shipped 5 ms Lane 2 deadline
/// (`lane2_deadline_ms`) can then never decide this test's outcome, however
/// slow the build or the machine. The deadline has its own tests.
fn frozen_lane2_clock() -> Lane2Clock {
    let frozen = Instant::now();
    Lane2Clock::from_fn(move || frozen)
}

fn build_engine(cfg: &AppConfig) -> Result<WafEngine, Box<dyn std::error::Error>> {
    let mut content_security = RuntimeContentSecurityConfig::compile(&cfg.content_security)?;
    content_security.lane2_clock = frozen_lane2_clock();
    content_security.lane1_clock = frozen_lane2_clock();
    let db = Arc::new(Database::connect_lazy_for_tests()?);
    Ok(WafEngine::new(
        db,
        WafEngineConfig {
            content_security,
            owasp: cfg.owasp.clone(),
            audit_log: cfg.audit_log.clone(),
            ..WafEngineConfig::default()
        },
    ))
}

/// One request whose whole body is one gateway window.
async fn inspect(engine: &WafEngine, content_type: &str, body: &[u8]) -> WafDecision {
    let host = Arc::new(HostConfig {
        code: "h1".into(),
        host: "example.com".into(),
        guard_status: true,
        ..HostConfig::default()
    });
    let headers = HashMap::from([
        ("content-type".to_string(), content_type.to_string()),
        ("content-length".to_string(), body.len().to_string()),
        ("user-agent".to_string(), BROWSER_UA.to_string()),
    ]);
    let mut ctx = RequestCtx {
        req_id: "structured-body-metrics".into(),
        client_ip: std::net::IpAddr::from([203, 0, 113, 9]),
        client_port: 0,
        method: "POST".into(),
        host: "example.com".into(),
        port: 80,
        path: "/api/v1/items".into(),
        query: String::new(),
        headers,
        body_preview: Bytes::copy_from_slice(body),
        content_length: u64::try_from(body.len()).unwrap_or(u64::MAX),
        is_tls: false,
        host_config: host,
        geo: None,
    };
    let mut state = engine.new_content_inspection_state();
    engine
        .inspect_body_window(&mut ctx, &mut state, BodyWindow { offset: 0 })
        .await
}

/// The current `structured_body` counters, read back from the exposition.
fn structured_counts() -> Result<HashMap<String, u64>, Box<dyn std::error::Error>> {
    let text = metrics::encode().ok_or("metrics are not initialised")??;
    let prefix = r#"prxwaf_budget_events_total{subsystem="structured_body",limit=""#;
    let mut counts = HashMap::new();
    for line in text.lines() {
        let Some(rest) = line.strip_prefix(prefix) else {
            continue;
        };
        let Some((limit, value)) = rest.split_once(r#""} "#) else {
            continue;
        };
        counts.insert(limit.to_string(), value.trim().parse()?);
    }
    Ok(counts)
}

/// Assert the counters equal `expected`, every other label at zero.
fn assert_counts(step: &str, expected: &[(&str, u64)]) -> TestResult {
    let counts = structured_counts()?;
    for limit in LIMITS {
        let want = expected.iter().find(|(l, _)| *l == limit).map_or(0, |(_, n)| *n);
        assert_eq!(
            counts.get(limit).copied(),
            Some(want),
            "{step}: structured_body/{limit} (all counters: {counts:?})"
        );
    }
    Ok(())
}

fn rule_of(decision: &WafDecision) -> Option<&str> {
    decision.result.as_ref().and_then(|r| r.rule_id.as_deref())
}

#[tokio::test]
async fn structured_body_counters_count_each_request_once() -> TestResult {
    assert!(
        metrics::init(&MetricsConfig::default()),
        "no other test in this binary may initialise the global registry"
    );
    let mut cfg = shipped_config()?;
    let blocking = build_engine(&cfg)?;
    // CRS-920480 refuses `charset=utf-7` in the header phase (B59), before the
    // body reader would count it; it is off here so the charset case below
    // reads the body reader's counter.
    let report = blocking.owasp_check().load_overrides(&[RuleOverrideSpec {
        rule_id: "CRS-920480".into(),
        host_code: None,
        state: RuleState::Disabled,
    }]);
    assert!(report.unknown_rule_ids.is_empty(), "{report:?}");
    cfg.content_security.uninspectable_body = "allow".to_string();
    let allowing = build_engine(&cfg)?;
    assert_counts("start", &[])?;

    // C1: a routed body the dialect cannot place is refused and counted once.
    let malformed = br#"{"a" "b"}"#;
    let c1 = inspect(&blocking, "application/json", malformed).await;
    assert!(
        matches!(c1.action, WafAction::Block { status: 403, .. }) && rule_of(&c1) == Some("BODY-200002"),
        "C1: {c1:?}"
    );
    assert_counts("C1", &[("json_syntax", 1)])?;

    // C2: the same body under the opt-out is forwarded; the condition is still
    // counted, and so is the forwarding.
    let c2 = inspect(&allowing, "application/json", malformed).await;
    assert!(matches!(c2.action, WafAction::Allow), "C2: {c2:?}");
    assert_counts("C2", &[("json_syntax", 2), ("opt_out_allow", 1)])?;

    // C3: a sniffed body falls back to literal extraction; never refused.
    let c3 = inspect(&blocking, "text/plain", b"{oops this is prose}").await;
    assert!(matches!(c3.action, WafAction::Allow), "C3: {c3:?}");
    assert_counts(
        "C3",
        &[("json_syntax", 2), ("opt_out_allow", 1), ("sniffed_fallback", 1)],
    )?;

    // B4: RFC 8259 deviations in a routed body are read and flagged once per
    // request, however many there are (BOM, comment, two trailing commas).
    let mut tolerated = "\u{feff}".as_bytes().to_vec();
    tolerated.extend_from_slice(b"{\"a\": 1, // note\n \"b\": [1, 2,],}");
    let b4 = inspect(&blocking, "application/json", &tolerated).await;
    assert!(matches!(b4.action, WafAction::Allow), "B4: {b4:?}");
    assert_counts(
        "B4",
        &[
            ("json_syntax", 2),
            ("opt_out_allow", 1),
            ("sniffed_fallback", 1),
            ("json_tolerated", 1),
        ],
    )?;

    // A charset off the allowlist, and a DOCTYPE that declares an entity.
    let charset = inspect(&blocking, "application/json; charset=utf-7", br#"{"a":"b"}"#).await;
    assert_eq!(rule_of(&charset), Some("BODY-200002"), "charset: {charset:?}");
    let entity = inspect(
        &blocking,
        "application/xml",
        br#"<!DOCTYPE r [<!ENTITY x "y">]><r>&x;</r>"#,
    )
    .await;
    assert_eq!(rule_of(&entity), Some("BODY-200002"), "xml_entity: {entity:?}");
    assert_counts(
        "charset and xml_entity",
        &[
            ("json_syntax", 2),
            ("charset", 1),
            ("xml_entity", 1),
            ("opt_out_allow", 1),
            ("sniffed_fallback", 1),
            ("json_tolerated", 1),
        ],
    )?;
    Ok(())
}
