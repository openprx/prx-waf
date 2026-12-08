//! Transformation parity between the converted CRS rules and upstream.
//!
//! A CRS pattern is written against the output of its rule's `t:` chain, so a
//! transformation the converter drops, reorders or invents changes what the
//! rule matches without changing a byte of its pattern. The expected lists
//! come from `rules/owasp-crs/upstream-transforms.tsv`, recorded from the
//! upstream `.conf` files by an extractor that shares no code with the
//! conversion itself (`modsec2yaml.py --record-transforms`).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use waf_engine::OWASPCheck;
use waf_engine::checks::owasp::RejectCategory;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// `(crs_id, link)` → ordered transformation names; link 0 is the rule
/// itself, 1.. its chain links in declaration order.
type Record = BTreeMap<(u32, usize), Vec<String>>;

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
    chain: Vec<YamlCondition>,
}

#[derive(Deserialize)]
struct YamlCondition {
    #[serde(default)]
    transform: Vec<String>,
}

fn crs_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/owasp-crs")
}

/// Parse the committed upstream record. Returns the transformation lists and
/// the ids upstream marks `multiMatch`.
fn upstream_record() -> Result<(Record, BTreeSet<u32>), Box<dyn std::error::Error>> {
    let text = std::fs::read_to_string(crs_dir().join("upstream-transforms.tsv"))?;
    let mut record = Record::new();
    let mut multi_match = BTreeSet::new();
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
            multi_match.insert(id);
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

/// `multiMatch` runs the operator after every transformation step, not only on
/// the final value. The engine matches the final value only, so these rules can
/// miss a value one of the intermediate forms would have matched. Pinned as a
/// known gap so that it stays visible and a new one cannot arrive unnoticed.
#[test]
fn multimatch_rules_are_the_known_set() -> TestResult {
    let (_, multi_match) = upstream_record()?;
    let converted: BTreeSet<u32> = converted_rules()?.iter().filter_map(|(_, r)| r.crs_id).collect();
    let gap: Vec<u32> = multi_match.intersection(&converted).copied().collect();
    assert_eq!(
        gap,
        vec![930_110, 934_100, 934_101, 934_130, 934_160, 942_100, 942_131, 942_500],
        "converted rules whose upstream multiMatch the engine does not implement"
    );
    Ok(())
}
