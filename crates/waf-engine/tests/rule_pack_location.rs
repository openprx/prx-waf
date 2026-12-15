//! A10: the rule pack a configuration loads does not depend on the working
//! directory.
//!
//! The audit ran the same binary, configuration and database from the
//! repository root (294 CRS rules) and from a crate directory (3 rules, the
//! embedded fallback). Here the shipped `configs/default.toml` is loaded from
//! several working directories, by absolute and by relative path, and every
//! load must yield the same pack: same directory, same digest, same compiled
//! counts, status `complete`.
//!
//! One test in its own binary, because it changes the process's working
//! directory.

use std::path::{Path, PathBuf};

use waf_common::load_config;
use waf_engine::{OWASPCheck, RulePackStatus};

type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

fn repo_root() -> Fallible<PathBuf> {
    Ok(std::fs::canonicalize(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."),
    )?)
}

/// What one load produced.
#[derive(Debug, PartialEq, Eq)]
struct Loaded {
    dir: PathBuf,
    digest: Option<String>,
    request: usize,
    response: usize,
    status: RulePackStatus,
}

fn load_from(cwd: &Path, config: &Path) -> Fallible<Loaded> {
    std::env::set_current_dir(cwd)?;
    let config = load_config(config.to_str().ok_or("utf-8 path")?)?;
    let dir = config.owasp.rules_dir.clone().ok_or("load_config resolves the pack")?;
    let check = OWASPCheck::from_config(&config.owasp);
    Ok(Loaded {
        dir: std::fs::canonicalize(dir)?,
        digest: check.pack().digest.clone(),
        request: check.request_rule_count(),
        response: check.response_rule_count(),
        status: check.pack().status,
    })
}

#[test]
fn the_rule_pack_does_not_depend_on_the_working_directory() -> Fallible<()> {
    let root = repo_root()?;
    let engine_crate = root.join("crates/waf-engine");
    let rules = root.join("rules");
    let absolute = root.join("configs/default.toml");

    let runs = [
        (root.clone(), absolute.clone()),
        (engine_crate.clone(), absolute.clone()),
        (rules.clone(), absolute),
        (root.clone(), PathBuf::from("configs/default.toml")),
        (engine_crate, PathBuf::from("../../configs/default.toml")),
        (rules, PathBuf::from("../configs/default.toml")),
    ];

    let expected = load_from(&runs[0].0, &runs[0].1)?;
    assert_eq!(expected.status, RulePackStatus::Complete);
    assert_eq!(expected.dir, std::fs::canonicalize(root.join("rules/owasp-crs"))?);
    assert_eq!(
        (expected.request, expected.response),
        (235, 59),
        "the full shipped pack"
    );
    assert!(expected.digest.is_some());

    for (cwd, config) in &runs {
        let got = load_from(cwd, config)?;
        assert_eq!(
            got,
            expected,
            "cwd {} with --config {}",
            cwd.display(),
            config.display()
        );
    }
    Ok(())
}
