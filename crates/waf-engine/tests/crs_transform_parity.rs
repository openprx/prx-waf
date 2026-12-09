//! Transformation parity between the converted CRS rules and upstream.
//!
//! A CRS pattern is written against the output of its rule's `t:` chain, so a
//! transformation the converter drops, reorders or invents changes what the
//! rule matches without changing a byte of its pattern. The expected lists
//! come from `rules/owasp-crs/upstream-transforms.tsv`, recorded from the
//! upstream `.conf` files by an extractor that shares no code with the
//! conversion itself (`modsec2yaml.py --record-transforms`).
//!
//! The same record says which rules upstream marks `multiMatch`, i.e. which
//! rules test the operator against every form their `t:` chain passes through
//! rather than against the final one only. The converted rules must carry that
//! flag where upstream does, and the review rows in
//! `tests/fixtures/crs/multimatch.tsv` must fire the rule they name.

// Each probe row's verdict is printed: the per-row output is the evidence a red
// or green run leaves behind.
#![allow(clippy::print_stdout)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsStr;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Instant;

use bytes::Bytes;
use serde::Deserialize;
use waf_common::config::load_config;
use waf_common::{DefenseConfig, HostConfig, RequestCtx, WafAction};
use waf_engine::checks::content_security::Lane2Clock;
use waf_engine::checks::owasp::RejectCategory;
use waf_engine::{OWASPCheck, RuntimeContentSecurityConfig, WafEngine, WafEngineConfig};
use waf_storage::Database;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// `(crs_id, link)` → ordered transformation names; link 0 is the rule
/// itself, 1.. its chain links in declaration order.
type Record = BTreeMap<(u32, usize), Vec<String>>;

/// The `(crs_id, link)` pairs upstream marks `multiMatch`.
type MultiMatch = BTreeSet<(u32, usize)>;

/// The probe rows of `multiMatch` rules: `<scope>\t<paranoia>\t<rule>\t<input>`.
const MULTIMATCH_ROWS: &str = include_str!("fixtures/crs/multimatch.tsv");

#[derive(Deserialize)]
struct RuleFile {
    #[serde(default)]
    rules: Vec<YamlRule>,
}

#[derive(Deserialize)]
struct YamlRule {
    id: String,
    crs_id: Option<u32>,
    #[serde(default)]
    transform: Vec<String>,
    #[serde(default)]
    multi_match: bool,
    #[serde(default)]
    chain: Vec<YamlCondition>,
}

#[derive(Deserialize)]
struct YamlCondition {
    #[serde(default)]
    transform: Vec<String>,
    #[serde(default)]
    multi_match: bool,
}

fn crs_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/owasp-crs")
}

/// Parse the committed upstream record. Returns the transformation lists and
/// the rule/link pairs upstream marks `multiMatch`.
fn upstream_record() -> Result<(Record, MultiMatch), Box<dyn std::error::Error>> {
    let text = std::fs::read_to_string(crs_dir().join("upstream-transforms.tsv"))?;
    let mut record = Record::new();
    let mut multi_match = MultiMatch::new();
    for (n, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        let [id, link, transforms, multi] = cols.as_slice() else {
            return Err(format!("upstream-transforms.tsv:{}: expected 4 columns, got {line:?}", n + 1).into());
        };
        let id: u32 = id.parse()?;
        let link: usize = link.parse()?;
        let list = if *transforms == "-" {
            Vec::new()
        } else {
            transforms.split(',').map(str::to_owned).collect()
        };
        if record.insert((id, link), list).is_some() {
            return Err(format!("upstream-transforms.tsv:{}: duplicate entry {id}/{link}", n + 1).into());
        }
        if *multi == "multiMatch" {
            multi_match.insert((id, link));
        }
    }
    Ok((record, multi_match))
}

/// Every converted rule in `rules/owasp-crs/*.yaml`, as `(file, rule)`.
fn converted_rules() -> Result<Vec<(String, YamlRule)>, Box<dyn std::error::Error>> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(crs_dir())?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(OsStr::to_str) == Some("yaml"))
        .collect();
    paths.sort();
    let mut out = Vec::new();
    for path in paths {
        let file: RuleFile = serde_yaml::from_str(&std::fs::read_to_string(&path)?)?;
        let name = path.file_name().and_then(OsStr::to_str).unwrap_or_default().to_owned();
        out.extend(file.rules.into_iter().map(|r| (name.clone(), r)));
    }
    Ok(out)
}

/// Every converted rule's own transformation list, and every chain link's,
/// equals what upstream declares for it. A converted rule whose id upstream
/// does not have is an error too: there is nothing to check it against.
#[test]
fn converted_transform_lists_match_upstream() -> TestResult {
    let (record, _) = upstream_record()?;
    let mut checked = 0usize;
    let mut mismatches = Vec::new();
    for (file, rule) in converted_rules()? {
        let Some(crs_id) = rule.crs_id else {
            continue;
        };
        let lists = std::iter::once(&rule.transform).chain(rule.chain.iter().map(|c| &c.transform));
        for (link, got) in lists.enumerate() {
            checked += 1;
            match record.get(&(crs_id, link)) {
                Some(want) if want == got => {}
                Some(want) => mismatches.push(format!(
                    "{file} {} link {link}: converted {got:?}, upstream {want:?}",
                    rule.id
                )),
                None => mismatches.push(format!(
                    "{file} {} link {link}: no upstream rule/link to compare with",
                    rule.id
                )),
            }
        }
    }
    assert!(
        checked > 250,
        "only {checked} rule/link lists found; is rules/owasp-crs/ in place?"
    );
    assert!(
        mismatches.is_empty(),
        "{} converted transformation list(s) differ from upstream:\n{}",
        mismatches.len(),
        mismatches.join("\n")
    );
    Ok(())
}

/// The command-alternation family. Upstream v4.25.0 declares `t:none` and no
/// other transformation on these, unlike their `t:cmdLine` siblings: the
/// patterns carry their own `["')\[\\]*` evasion classes and leave quote
/// splitting of the command word to the paranoia-level 2 rules (932240). Lane 1
/// RCE-001 covers that gap at paranoia level 1. Pinned so that nobody "restores"
/// a transformation upstream never had.
#[test]
fn command_alternation_family_has_no_upstream_transformation() -> TestResult {
    let (record, _) = upstream_record()?;
    let converted = converted_rules()?;
    for id in [932_230_u32, 932_231, 932_232, 932_235, 932_236, 932_250, 932_260] {
        assert_eq!(
            record.get(&(id, 0)).map(Vec::len),
            Some(0),
            "upstream {id} must be recorded with no transformation"
        );
        let rule = converted
            .iter()
            .find(|(_, r)| r.crs_id == Some(id))
            .map(|(_, r)| r)
            .ok_or_else(|| format!("CRS-{id} is not in rules/owasp-crs/"))?;
        assert!(rule.transform.is_empty(), "CRS-{id} must carry no transformation");
    }
    Ok(())
}

/// Every transformation the converted rules name is one the engine performs:
/// no converted rule is refused for an unsupported transformation.
#[test]
fn engine_implements_every_converted_transformation() {
    let checker = OWASPCheck::from_directory(&crs_dir());
    let summary = checker.load_summary();
    assert!(summary.source_errors.is_empty(), "{:?}", summary.source_errors);
    assert_eq!(
        summary.rule_ids(RejectCategory::UnsupportedTransformation),
        Vec::<&str>::new(),
        "converted rules refused for an unsupported transformation"
    );
}

/// `multiMatch` runs the operator against the value before the `t:` chain and
/// again after every step that changed it, not only against the final value.
/// Every converted rule, and every chain link, carries `multi_match` exactly
/// where upstream declares `multiMatch`.
#[test]
fn converted_multi_match_flags_match_upstream() -> TestResult {
    let (record, multi_match) = upstream_record()?;
    let mut mismatches = Vec::new();
    let mut flagged = BTreeSet::new();
    for (file, rule) in converted_rules()? {
        let Some(crs_id) = rule.crs_id else {
            continue;
        };
        let flags = std::iter::once(rule.multi_match).chain(rule.chain.iter().map(|c| c.multi_match));
        for (link, got) in flags.enumerate() {
            if !record.contains_key(&(crs_id, link)) {
                // Reported by `converted_transform_lists_match_upstream`.
                continue;
            }
            let want = multi_match.contains(&(crs_id, link));
            if got != want {
                mismatches.push(format!(
                    "{file} {} link {link}: converted multi_match {got}, upstream multiMatch {want}",
                    rule.id
                ));
            }
            if got {
                flagged.insert(crs_id);
            }
        }
    }
    assert!(
        mismatches.is_empty(),
        "{} converted multi_match flag(s) differ from upstream:\n{}",
        mismatches.len(),
        mismatches.join("\n")
    );
    // Pinned so that the set the engine now evaluates this way stays visible.
    assert_eq!(
        flagged.into_iter().collect::<Vec<_>>(),
        vec![930_110, 934_100, 934_101, 934_130, 934_160, 942_100, 942_131, 942_500],
        "converted rules that evaluate every intermediate form"
    );
    Ok(())
}

/// One row of `tests/fixtures/crs/multimatch.tsv`.
struct ProbeRow<'a> {
    line: usize,
    scope: &'a str,
    paranoia: u8,
    rule: &'a str,
    input: &'a str,
}

fn probe_rows() -> Result<Vec<ProbeRow<'static>>, Box<dyn std::error::Error>> {
    let mut rows = Vec::new();
    for (n, line) in MULTIMATCH_ROWS.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        let [scope, paranoia, rule, input] = cols.as_slice() else {
            return Err(format!("multimatch.tsv:{}: expected 4 columns, got {line:?}", n + 1).into());
        };
        if !matches!(*scope, "query" | "form" | "path") {
            return Err(format!("multimatch.tsv:{}: unknown scope {scope:?}", n + 1).into());
        }
        rows.push(ProbeRow {
            line: n + 1,
            scope,
            paranoia: paranoia.parse()?,
            rule,
            input,
        });
    }
    assert!(rows.len() >= 10, "multimatch.tsv: only {} rows", rows.len());
    Ok(rows)
}

/// Percent-encode everything but the RFC 3986 unreserved set, as a client
/// would put the value on the wire.
fn pct(raw: &str) -> String {
    raw.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'~') {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// A fresh client address per request, so the per-IP rate limiter never
/// decides a verdict.
fn next_client_ip() -> IpAddr {
    static NEXT: AtomicU32 = AtomicU32::new(1);
    let [_, a, b, c] = NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes();
    IpAddr::from([10, a, b, c])
}

const BROWSER_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
                          (KHTML, like Gecko) Chrome/120.0 Safari/537.36";

/// The request a row describes, evaluated at `paranoia`.
fn probe_ctx(row: &ProbeRow<'_>, paranoia: u8) -> RequestCtx {
    let mut headers = HashMap::new();
    headers.insert("user-agent".to_owned(), BROWSER_UA.to_owned());
    let (method, path, query, body) = match row.scope {
        "query" => (
            "GET",
            "/ping".to_owned(),
            format!("q={}", pct(row.input)),
            String::new(),
        ),
        "form" => (
            "POST",
            "/ping".to_owned(),
            String::new(),
            format!("q={}", pct(row.input)),
        ),
        _ => ("GET", row.input.to_owned(), String::new(), String::new()),
    };
    if !body.is_empty() {
        headers.insert(
            "content-type".to_owned(),
            "application/x-www-form-urlencoded".to_owned(),
        );
        headers.insert("content-length".to_owned(), body.len().to_string());
    }
    RequestCtx {
        req_id: "crs-multimatch".into(),
        client_ip: next_client_ip(),
        client_port: 0,
        method: method.into(),
        host: "example.com".into(),
        port: 80,
        path,
        query,
        headers,
        content_length: body.len() as u64,
        body_preview: Bytes::from(body.into_bytes()),
        is_tls: false,
        host_config: Arc::new(HostConfig {
            code: "h1".into(),
            host: "example.com".into(),
            guard_status: true,
            defense_config: DefenseConfig {
                owasp_set: true,
                owasp_paranoia: paranoia,
                ..DefenseConfig::default()
            },
            ..HostConfig::default()
        }),
        geo: None,
    }
}

/// `true` when `detail` names `rule` among the rules that contributed.
fn names_rule(detail: &str, rule: &str) -> bool {
    detail.contains(&format!("{rule} "))
}

/// The review rows of the `multiMatch` rules, through the CRS alone: each one
/// fires the rule its row names. Without `multiMatch` the Node.js rows reach
/// their operator only as base64 noise and the traversal rows only after
/// `t:cmdLine` has turned their `;` into a space.
#[test]
fn multimatch_probe_rows_fire_their_rule() -> TestResult {
    let checker = OWASPCheck::from_directory(&crs_dir());
    assert!(checker.rule_count() > 100, "CRS must be loaded");
    let mut failures = Vec::new();
    for row in probe_rows()? {
        let result = checker.check(&probe_ctx(&row, row.paranoia));
        let detail = result.as_ref().map_or("-", |r| r.detail.as_str());
        println!(
            "[multimatch.tsv:{}] {} PL{} {:?} -> {}",
            row.line, row.scope, row.paranoia, row.input, detail
        );
        if !names_rule(detail, row.rule) {
            failures.push(format!(
                "multimatch.tsv:{}: {} PL{} {:?} did not fire {} ({detail})",
                row.line, row.scope, row.paranoia, row.input, row.rule
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

/// A clock that never moves, for the Lane 1 deadline (`LANE1-002`, B53 D5):
/// the verdicts below must not depend on how loaded the test host is.
fn frozen_lane1_clock() -> Lane2Clock {
    let frozen = Instant::now();
    Lane2Clock::from_fn(move || frozen)
}

/// The paranoia-level 1 query and form rows through the whole engine with the
/// shipped `configs/default.toml` and Lane 1 on: every one is blocked, and a
/// CRS verdict names the row's rule. These are the rows that passed every
/// layer before `multiMatch`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multimatch_probe_rows_block_through_the_default_engine() -> TestResult {
    std::env::set_current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))?;
    let cfg = load_config("configs/default.toml")?;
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
    assert!(engine.owasp_check().rule_count() > 100, "CRS must be loaded");
    let mut failures = Vec::new();
    for row in probe_rows()?
        .into_iter()
        .filter(|r| r.paranoia == 1 && matches!(r.scope, "query" | "form"))
    {
        let mut ctx = probe_ctx(&row, 1);
        ctx.host_config = Arc::new(HostConfig {
            code: "h1".into(),
            host: "example.com".into(),
            guard_status: true,
            ..HostConfig::default()
        });
        let mut state = engine.new_content_inspection_state();
        let decision = if row.scope == "form" {
            engine.inspect_body_with_state(&mut ctx, &mut state).await
        } else {
            engine.inspect_with_state(&mut ctx, &mut state).await
        };
        let blocked = matches!(decision.action, WafAction::Block { .. } | WafAction::Redirect { .. });
        let (rule, detail) = decision
            .result
            .as_ref()
            .map_or(("-", "-"), |r| (r.rule_id.as_deref().unwrap_or("-"), r.detail.as_str()));
        println!(
            "[engine multimatch.tsv:{}] {} {:?} -> blocked={blocked} rule={rule}",
            row.line, row.scope, row.input
        );
        if !blocked || (rule.starts_with("CRS-") && !names_rule(detail, row.rule)) {
            failures.push(format!(
                "multimatch.tsv:{}: {} {:?} -> blocked={blocked} rule={rule} ({detail}); want {}",
                row.line, row.scope, row.input, row.rule
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}
