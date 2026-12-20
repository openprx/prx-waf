//! Feature capability status and promoted feature contracts.
//!
//! Verifies that `/api/system/features` honestly reflects the active state of
//! WASM plugins, reverse tunnels, and cluster-wide rate-limit quotas, and that
//! custom rule challenge dry-runs report clear operator guidance.

#![allow(clippy::indexing_slicing)]

use axum::http::StatusCode;
use axum::response::IntoResponse;
use serde_json::{Value, json};
use waf_api::feature_status::list_features;
use waf_api::handlers::{CustomRuleDryRun, dry_run_custom_rule_with_engine};
use waf_common::features::{CLUSTER_RATE_LIMIT_QUOTA, TUNNELS, WASM_PLUGINS};

type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

async fn answer(result: impl IntoResponse) -> Fallible<(StatusCode, Value)> {
    let response = result.into_response();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024).await?;
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)?
    };
    Ok((status, body))
}

#[tokio::test]
async fn the_status_list_reflects_available_features_honestly() -> Fallible<()> {
    let (status, body) = answer(list_features().await).await?;
    assert_eq!(status, StatusCode::OK);
    let rows = body["data"].as_array().ok_or("data is a list")?;
    let state_of = |key: &str| {
        rows.iter()
            .find(|row| row["key"] == key)
            .map(|row| (row["state"].clone(), row["applied_to_traffic"].clone()))
    };
    assert_eq!(state_of("challenge_action"), None);
    assert_eq!(state_of("rule_sources"), None);
    assert_eq!(state_of(WASM_PLUGINS), Some((json!("available"), json!(true))));
    assert_eq!(state_of(TUNNELS), Some((json!("available"), json!(true))));
    assert_eq!(
        state_of(CLUSTER_RATE_LIMIT_QUOTA),
        Some((json!("available"), json!(true)))
    );
    for row in rows {
        assert!(row["summary"].as_str().is_some_and(|s| !s.is_empty()), "{row}");
        assert!(row["next_step"].as_str().is_some_and(|s| !s.is_empty()), "{row}");
    }
    Ok(())
}

#[tokio::test]
async fn a_challenge_rule_is_tested_with_a_note_on_who_gets_the_page() -> Fallible<()> {
    let request: CustomRuleDryRun = serde_json::from_value(json!({
        "rule": {
            "host_code": "*",
            "name": "challenge",
            "conditions": [{"field": "path", "operator": "starts_with", "value": "/login"}],
            "action": "challenge",
        },
        "request": {"path": "/login"},
    }))?;
    let engine = waf_engine::CustomRulesEngine::new();
    let (status, body) = answer(dry_run_custom_rule_with_engine(&engine, request)).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["matched"], true);
    let warning = body["data"]["warnings"][0].as_str().ok_or("one warning")?;
    assert!(warning.contains("proof-of-work page"), "{warning}");
    assert!(warning.contains("non-interactive policy"), "{warning}");

    let block: CustomRuleDryRun = serde_json::from_value(json!({
        "rule": {"host_code": "*", "name": "block", "conditions": [], "action": "block",
                 "script": "true"},
        "request": {},
    }))?;
    let (_, body) = answer(dry_run_custom_rule_with_engine(&engine, block)).await?;
    assert_eq!(body["data"]["warnings"], json!([]));
    Ok(())
}
