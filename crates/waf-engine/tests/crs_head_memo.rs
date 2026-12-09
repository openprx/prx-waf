//! The CRS head memo at the engine level (T2 of the B54 design).
//!
//! The engine keeps one `ContentInspectionState` per request, from the header
//! phase through the last body window, and the CRS keeps each rule's head part
//! in it, so a later window evaluates only what the body can change. These
//! tests run the same requests two ways and require the same decision from
//! every evaluation:
//!
//! - **memoised**: one engine and one state, so every window after the header
//!   phase reuses the head memo;
//! - **reference**: one state, with two identically configured engines taking
//!   the evaluations in turn. The memo's key includes the generation of the
//!   engine's rule list, so every evaluation finds the memo keyed to the other
//!   engine, clears it and evaluates every rule in full, while the
//!   structured-body scanner in the same state carries across the windows as
//!   it does in the memoised run.
//!
//! "Each window on a fresh state" is not a valid reference here: the state
//! also carries the structured-body scanner, and a window after the first on a
//! fresh scanner is a gap, which changes what the CRS reads for reasons that
//! have nothing to do with the memo. The audit record of each evaluation is
//! compared at the check itself (`checks::owasp` unit tests), where the audit
//! channel can be drained in order.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use waf_common::config::load_config;
use waf_common::{HostConfig, RequestCtx, WafDecision};
use waf_engine::checks::content_security::Lane2Clock;
use waf_engine::engine::BodyWindow;
use waf_engine::{RuntimeContentSecurityConfig, WafEngine, WafEngineConfig};
use waf_storage::Database;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The `tests/lane2/` corpus: committed request fixtures.
const ATTACKS: [&str; 2] = [
    include_str!("../../../tests/lane2/corpus/attack-core.jsonl"),
    include_str!("../../../tests/lane2/corpus/attack-t2.jsonl"),
];
const BENIGN: [&str; 2] = [
    include_str!("../../../tests/lane2/corpus/benign-app.jsonl"),
    include_str!("../../../tests/lane2/corpus/benign-content.jsonl"),
];

/// Benign prose, three times over the body of a row that carries none, so its
/// head meets several body windows.
const FILLER_BODY: &str = "Minutes of the planning meeting. The team reviewed the quarterly \
    roadmap, agreed the release checklist and assigned the follow-up items. The next review is \
    scheduled once the beta feedback has been collected and summarised for everyone. ";

/// The first window, then the size of every later one.
const FIRST_WINDOW: usize = 256;
const WINDOW: usize = 64;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// A clock that never moves, for the Lane 1 deadline (`LANE1-002`, B53 D5):
/// the verdicts below must not depend on how loaded the test host is.
fn frozen_lane1_clock() -> Lane2Clock {
    let frozen = Instant::now();
    Lane2Clock::from_fn(move || frozen)
}

/// An engine from the shipped `configs/default.toml`, scoring on or off.
fn shipped_engine(anomaly_scoring: bool) -> Result<WafEngine, Box<dyn std::error::Error>> {
    // CRS and rule files are resolved relative to the working directory.
    std::env::set_current_dir(repo_root())?;
    let mut cfg = load_config("configs/default.toml")?;
    cfg.owasp.anomaly_scoring = anomaly_scoring;
    let engine = WafEngine::new(
        Arc::new(Database::connect_lazy_for_tests()?),
        WafEngineConfig {
            content_security: RuntimeContentSecurityConfig {
                lane1_clock: frozen_lane1_clock(),
                ..RuntimeContentSecurityConfig::compile(&cfg.content_security)?
            },
            owasp: cfg.owasp.clone(),
            audit_log: cfg.audit_log,
            ..WafEngineConfig::default()
        },
    );
    let rules = engine.owasp_check().rule_count();
    assert!(rules > 100, "the shipped CRS must be loaded, got {rules}");
    Ok(engine)
}

/// The shipped host with the prx-waf-native Lane 1 detectors off, so the CRS
/// decides what it reads rather than a Lane 1 rule reading it first.
fn host(paranoia: u8, log_only: bool) -> Arc<HostConfig> {
    let mut host = HostConfig {
        code: "h1".into(),
        host: "example.com".into(),
        guard_status: true,
        log_only_mode: log_only,
        ..HostConfig::default()
    };
    let defense = &mut host.defense_config;
    defense.bot = false;
    defense.sqli = false;
    defense.xss = false;
    defense.scan = false;
    defense.rce = false;
    defense.sensitive = false;
    defense.dir_traversal = false;
    defense.owasp_set = true;
    defense.owasp_paranoia = paranoia;
    Arc::new(host)
}

/// A distinct benchmarking-range client per request, so the shipped CC
/// limiter never sees a burst from one address.
fn client(n: usize) -> IpAddr {
    let [_, _, high, low] = u32::try_from(n).unwrap_or(u32::MAX).to_be_bytes();
    IpAddr::from([198, 18, high, low])
}

/// The request one corpus row describes; a row without a body gets the
/// filler as a `text/plain` body.
fn row_ctx(line: &str, n: usize, host: &Arc<HostConfig>) -> Result<RequestCtx, Box<dyn std::error::Error>> {
    let row: serde_json::Value = serde_json::from_str(line)?;
    let text = |key: &str| row.get(key).and_then(serde_json::Value::as_str).map(str::to_owned);
    let mut headers: HashMap<String, String> = row
        .get("headers")
        .and_then(serde_json::Value::as_object)
        .map(|map| {
            map.iter()
                .filter_map(|(name, value)| value.as_str().map(|v| (name.to_ascii_lowercase(), v.to_owned())))
                .collect()
        })
        .unwrap_or_default();
    headers
        .entry("host".to_owned())
        .or_insert_with(|| "example.com".to_owned());
    let body = if let Some(body) = text("body") {
        if let Some(content_type) = text("content_type") {
            headers.insert("content-type".to_owned(), content_type);
        }
        body
    } else {
        headers.insert("content-type".to_owned(), "text/plain".to_owned());
        FILLER_BODY.repeat(3)
    };
    headers.insert("content-length".to_owned(), body.len().to_string());
    Ok(RequestCtx {
        req_id: text("id").unwrap_or_default(),
        client_ip: client(n),
        client_port: 0,
        method: text("method").unwrap_or_else(|| "GET".to_owned()),
        host: "example.com".into(),
        port: 80,
        path: text("path").unwrap_or_else(|| "/".to_owned()),
        query: text("query").unwrap_or_default(),
        headers,
        content_length: u64::try_from(body.len())?,
        body_preview: Bytes::from(body.into_bytes()),
        is_tls: false,
        host_config: Arc::clone(host),
        geo: None,
    })
}

/// The body in windows: `(offset, bytes)`.
fn windows(body: &Bytes) -> Vec<(u64, Bytes)> {
    let mut out = Vec::new();
    let mut start = 0usize;
    while start < body.len() {
        let len = if start == 0 { FIRST_WINDOW } else { WINDOW };
        let end = body.len().min(start + len);
        out.push((u64::try_from(start).unwrap_or(u64::MAX), body.slice(start..end)));
        start = end;
    }
    out
}

/// Everything a decision says, as one comparable line.
fn describe(decision: &WafDecision) -> String {
    format!("{:?} {:?}", decision.action, decision.result)
}

/// One request as the gateway inspects it — the header phase without the
/// body, then every window on the same state — with the engines taking the
/// evaluations in turn.
async fn inspect(engines: &[&WafEngine], request: &RequestCtx) -> Vec<String> {
    let mut turn = engines.iter().cycle();
    let Some(first) = turn.next() else {
        return Vec::new();
    };
    let mut state = first.new_content_inspection_state();
    let mut ctx = request.clone();
    ctx.body_preview = Bytes::new();
    let mut out = vec![describe(&first.inspect_with_state(&mut ctx, &mut state).await)];
    for (offset, bytes) in windows(&request.body_preview) {
        let Some(engine) = turn.next() else { break };
        ctx.body_preview = bytes;
        out.push(describe(
            &engine
                .inspect_body_window(&mut ctx, &mut state, BodyWindow { offset })
                .await,
        ));
    }
    out
}

/// The first `count` rows of each corpus file group.
fn rows(files: &[&'static str], count: usize) -> Vec<&'static str> {
    files
        .iter()
        .flat_map(|text| text.lines())
        .filter(|line| !line.trim().is_empty())
        .take(count)
        .collect()
}

/// 50 attack and 50 benign `tests/lane2/` requests, each a header phase and
/// its body windows, get the same decision from every evaluation with the
/// head memo as with every rule evaluated in full — at paranoia levels 1 and
/// 4, on a `log_only` host, and with anomaly scoring off.
#[tokio::test]
async fn the_head_memo_changes_no_decision_over_the_corpus() -> TestResult {
    let corpus: Vec<&str> = rows(&ATTACKS, 50).into_iter().chain(rows(&BENIGN, 50)).collect();
    assert_eq!(corpus.len(), 100);
    let mut failures = Vec::new();
    let (mut evaluations, mut blocked) = (0usize, 0usize);
    for (anomaly_scoring, paranoia, log_only) in
        [(true, 1, false), (true, 4, false), (true, 1, true), (false, 1, false)]
    {
        let memoised = shipped_engine(anomaly_scoring)?;
        let first = shipped_engine(anomaly_scoring)?;
        let second = shipped_engine(anomaly_scoring)?;
        let host = host(paranoia, log_only);
        for (n, line) in corpus.iter().enumerate() {
            let request = row_ctx(line, n, &host)?;
            let with_memo = inspect(&[&memoised], &request).await;
            let reference = inspect(&[&first, &second], &request).await;
            evaluations += with_memo.len();
            blocked += reference.iter().filter(|d| !d.starts_with("Allow ")).count();
            if with_memo != reference {
                failures.push(format!(
                    "{} (scoring {anomaly_scoring}, PL{paranoia}, log_only {log_only}):\n  memo {with_memo:#?}\n  full {reference:#?}",
                    request.req_id
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert!(
        evaluations > 1500,
        "the corpus must span several windows per request: {evaluations}"
    );
    assert!(blocked > 100, "the corpus must reach decisions: {blocked}");
    Ok(())
}
