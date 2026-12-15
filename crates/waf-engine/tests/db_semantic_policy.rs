//! B05: a staged semantic policy on the real engine path.
//!
//! The config file keeps the lane in shadow (`log_only`); a staged entry for
//! one site switches its SQL injection family to `enforce` at 100 %, and the
//! same request is blocked on that site only. Every observation records what
//! the request path did with it (`effective_action`), its primary family and
//! whether a block could enforce. `#[ignore]`d and gated on a live Postgres:
//!
//! ```bash
//! DATABASE_URL=postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf \
//!   cargo test -p waf-engine --test db_semantic_policy -- --ignored --nocapture
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use waf_common::content_security_config::{ContentSecurityConfig, SemanticAttackConfig, SemanticBreakerConfig};
use waf_common::semantic_policy::SemanticPolicyEntry;
use waf_common::{DefenseConfig, HostConfig, OwaspConfig, RequestCtx, RulePack};
use waf_engine::checks::content_security::Lane2Clock;
use waf_engine::{RuntimeContentSecurityConfig, WafEngine, WafEngineConfig};
use waf_storage::Database;
use waf_storage::models::SemanticHitFilter;

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| "postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf".to_string())
}

/// The lane in shadow, the SQL injection family scored by the structural
/// detector alone with a low block threshold, and a one-second restart
/// warmup so the test can wait it out.
async fn engine() -> (WafEngine, Arc<Database>) {
    let db = Arc::new(Database::connect(&database_url(), 5).await.expect("connect Postgres"));
    db.migrate().await.expect("migrate");
    let mut weights = std::collections::BTreeMap::new();
    weights.insert("struct_rule".to_string(), 1.0);
    let mut attacks = std::collections::BTreeMap::new();
    attacks.insert(
        "sql_injection".to_string(),
        SemanticAttackConfig {
            enabled: true,
            weights,
            log_threshold: 10,
            block_threshold: 20,
            hard_veto_allowlist: Vec::new(),
        },
    );
    let cfg = ContentSecurityConfig {
        enabled: true,
        enforcement_mode: "log_only".to_string(),
        attacks,
        breaker: SemanticBreakerConfig {
            window_secs: 1,
            ..SemanticBreakerConfig::default()
        },
        ..ContentSecurityConfig::default()
    };
    let mut content_security = RuntimeContentSecurityConfig::compile(&cfg).expect("valid semantic config");
    let frozen = Instant::now();
    content_security.lane2_clock = Lane2Clock::from_fn(move || frozen);
    content_security.lane1_clock = Lane2Clock::from_fn(move || frozen);
    let eng = WafEngine::new(
        Arc::clone(&db),
        WafEngineConfig {
            content_security,
            owasp: OwaspConfig {
                rule_pack: RulePack::Minimal,
                ..OwaspConfig::default()
            },
            ..WafEngineConfig::default()
        },
    );
    (eng, db)
}

/// A request to `host_code` whose query is a plain union-select injection.
/// The site's native SQL injection detector and CRS are off, so only Lane 2
/// decides it.
fn ctx(host_code: &str, n: u32) -> RequestCtx {
    let host_config = Arc::new(HostConfig {
        code: host_code.to_string(),
        host: "example.com".to_string(),
        guard_status: true,
        log_only_mode: false,
        defense_config: DefenseConfig {
            sqli: false,
            owasp_set: false,
            ..DefenseConfig::default()
        },
        ..HostConfig::default()
    });
    let mut headers = HashMap::new();
    headers.insert("user-agent".to_string(), "Mozilla/5.0 (b05)".to_string());
    RequestCtx {
        req_id: format!("b05-{n}"),
        client_ip: "198.51.100.77".parse().expect("ip"),
        client_port: 40000,
        method: "GET".to_string(),
        host: "example.com".to_string(),
        port: 80,
        path: "/items".to_string(),
        query: "id=1 union select null,null,null from users--".to_string(),
        headers,
        body_preview: Bytes::new(),
        content_length: 0,
        is_tls: false,
        host_config,
        geo: None,
    }
}

fn entry(host: &str, mode: &str) -> SemanticPolicyEntry {
    SemanticPolicyEntry {
        host_code: host.to_string(),
        family: "sql_injection".to_string(),
        mode: mode.to_string(),
        rollout_bps: 10_000,
    }
}

#[tokio::test]
#[ignore = "requires live Postgres; run with --ignored"]
async fn a_staged_site_enforces_and_every_hit_records_what_happened() {
    let (eng, db) = engine().await;
    let site = format!("b05-{}", uuid::Uuid::new_v4().simple());
    let other = format!("b05-other-{}", uuid::Uuid::new_v4().simple());
    // Wait out the one-second restart warmup.
    tokio::time::sleep(Duration::from_millis(1200)).await;

    // Config file only: shadow, the request goes through.
    let mut first = ctx(&site, 1);
    assert!(eng.inspect(&mut first).await.is_allowed(), "shadow must not block");

    // Staged enforce for `site` only.
    eng.install_semantic_policy(7, &[entry(&site, "enforce")])
        .expect("compiles");
    assert_eq!(eng.semantic_policy().version(), 7);
    let mut second = ctx(&site, 2);
    let decision = eng.inspect(&mut second).await;
    assert!(!decision.is_allowed(), "the staged site must block: {decision:?}");
    let mut elsewhere = ctx(&other, 3);
    assert!(
        eng.inspect(&mut elsewhere).await.is_allowed(),
        "another site stays in shadow"
    );

    // Back to shadow for the site: allowed again.
    eng.install_semantic_policy(8, &[entry(&site, "log_only")])
        .expect("compiles");
    let mut third = ctx(&site, 4);
    assert!(
        eng.inspect(&mut third).await.is_allowed(),
        "log_only stage must not block"
    );

    // The observations say what happened, newest first: log, block, log.
    let mut rows = Vec::new();
    for _ in 0..50 {
        let (found, _) = db
            .list_semantic_hits(&SemanticHitFilter {
                host_code: Some(site.clone()),
                hours: Some(1),
                ..SemanticHitFilter::default()
            })
            .await
            .expect("query hits");
        if found.len() >= 3 {
            rows = found;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(rows.len(), 3, "three hits persisted for the staged site");
    let actions: Vec<Option<&str>> = rows.iter().map(|r| r.effective_action.as_deref()).collect();
    assert!(actions.contains(&Some("block")), "{actions:?}");
    assert_eq!(actions.iter().filter(|a| **a == Some("log")).count(), 2, "{actions:?}");
    for row in &rows {
        assert_eq!(row.family.as_deref(), Some("sql_injection"));
        assert_eq!(row.enforce_safe, Some(true), "a raw-view hit can enforce");
        assert_eq!(row.recommendation, "block");
    }

    // A policy naming an unknown family is refused and the policy in force stays.
    let bad = SemanticPolicyEntry {
        family: "sqli".to_string(),
        ..entry(&site, "enforce")
    };
    assert!(eng.install_semantic_policy(9, &[bad]).is_err());
    assert_eq!(eng.semantic_policy().version(), 8);
}
