//! A custom-rule script that fails is counted, whatever its class: a failing
//! Block script still blocks (fail closed) unless the failure is a missing
//! name or a non-boolean result, which do not match; a failing Allow script
//! exempts nothing.
//!
//! One test, alone in its binary: `waf_common::metrics` is a process-global
//! registry, so a second test recording into it at the same time would change
//! the count this one asserts.

use std::collections::HashMap;
use std::sync::Arc;

use bytes::Bytes;
use waf_common::metrics::{self, MetricsConfig};
use waf_common::{HostConfig, RequestCtx};
use waf_engine::rules::engine::{CustomRulesEngine, RuleAction, from_db_rule};
use waf_storage::models::CustomRule as DbCustomRule;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SERIES: &str = r#"prxwaf_budget_events_total{subsystem="custom_rule",limit="script_failure"} "#;

fn ctx(path: &str) -> RequestCtx {
    RequestCtx {
        req_id: "script-failure".into(),
        client_ip: std::net::IpAddr::from([198, 51, 100, 7]),
        client_port: 0,
        method: "GET".into(),
        host: "example.com".into(),
        port: 80,
        path: path.into(),
        query: String::new(),
        headers: HashMap::new(),
        body_preview: Bytes::new(),
        content_length: 0,
        is_tls: false,
        host_config: Arc::new(HostConfig {
            code: "h1".into(),
            host: "example.com".into(),
            ..HostConfig::default()
        }),
        geo: None,
    }
}

fn script_row(action: &str, script: &str) -> DbCustomRule {
    DbCustomRule {
        id: uuid::Uuid::nil(),
        host_code: "h1".into(),
        name: "split-path".into(),
        description: None,
        priority: 1,
        enabled: true,
        condition_op: "and".into(),
        conditions: serde_json::Value::Null,
        action: action.into(),
        action_status: 403,
        action_msg: None,
        script: Some(script.to_string()),
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
        version: 1,
        sort_order: 0,
    }
}

/// The `custom_rule/script_failure` counter, read back from the exposition.
fn failures() -> Result<u64, Box<dyn std::error::Error>> {
    let text = metrics::encode().ok_or("metrics are not initialised")??;
    let value = text
        .lines()
        .find_map(|line| line.strip_prefix(SERIES))
        .ok_or("the custom_rule/script_failure series is not exported")?;
    Ok(value.trim().parse()?)
}

#[test]
fn script_failures_are_counted_and_detecting_rules_fail_closed() -> TestResult {
    assert!(
        metrics::init(&MetricsConfig::default()),
        "no other test in this binary may initialise the global registry"
    );
    assert_eq!(failures()?, 0, "exported at zero before any failure");

    // A path with more segments than a script array may hold.
    let oversized = ctx(&format!("/admin{}", "/a".repeat(66_000)));
    let script = r#"path.split("/").contains("admin")"#;

    let block = CustomRulesEngine::new();
    block.add_rule(from_db_rule(&script_row("block", script))?);
    assert!(
        matches!(block.check(&oversized).map(|m| m.action), Some(RuleAction::Block)),
        "a Block script stopped by a sandbox limit must still block"
    );
    assert_eq!(failures()?, 1);
    assert!(block.check(&ctx("/admin/users")).is_some(), "the ordinary match");
    assert!(block.check(&ctx("/public")).is_none());
    assert_eq!(failures()?, 1, "a script that ran is not a failure");

    let allow = CustomRulesEngine::new();
    allow.add_rule(from_db_rule(&script_row("allow", script))?);
    assert!(
        allow.check(&oversized).is_none(),
        "a failing Allow script must not exempt the request"
    );
    assert_eq!(failures()?, 2);

    // A missing name the request reaches does not match, and is counted.
    let typo = CustomRulesEngine::new();
    typo.add_rule(from_db_rule(&script_row(
        "block",
        r#"query.contains("union") || query.contain("select")"#,
    ))?);
    let mut attack = ctx("/search");
    attack.query = "q=1 union select 2".into();
    assert!(
        typo.check(&attack).is_some(),
        "the clause before the typo still matches"
    );
    assert_eq!(failures()?, 2, "a script that ran is not a failure");
    assert!(typo.check(&ctx("/")).is_none(), "the typo does not match");
    assert_eq!(failures()?, 3);

    // A non-boolean result does not match, for every action, and is counted.
    for action in ["block", "allow"] {
        let result = CustomRulesEngine::new();
        result.add_rule(from_db_rule(&script_row(action, "path"))?);
        assert!(result.check(&ctx("/public")).is_none(), "{action}");
    }
    assert_eq!(failures()?, 5);

    // An error the request data may cause still fails closed.
    let data = CustomRulesEngine::new();
    data.add_rule(from_db_rule(&script_row("block", "query.parse_int() > 5"))?);
    assert!(data.check(&ctx("/")).is_some(), "an empty query does not parse");
    assert_eq!(failures()?, 6);
    Ok(())
}
