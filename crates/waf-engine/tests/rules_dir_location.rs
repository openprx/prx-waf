//! The `[rules] dir` a configuration names does not depend on the working
//! directory: it is resolved against the configuration file like the CRS
//! pack (`rule_pack_location.rs`).
//!
//! One test in its own binary, because it changes the process's working
//! directory.

use std::path::{Path, PathBuf};

use waf_common::load_config;
use waf_engine::rules::manager::RuleManager;

type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

fn repo_root() -> Fallible<PathBuf> {
    Ok(std::fs::canonicalize(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."),
    )?)
}

/// The resolved directory and what a full load read from it.
#[derive(Debug, PartialEq, Eq)]
struct DirLoad {
    dir: PathBuf,
    rules: usize,
    sources: usize,
    errors: Vec<String>,
}

fn load_from(cwd: &Path, config: &Path) -> Fallible<DirLoad> {
    std::env::set_current_dir(cwd)?;
    let config = load_config(config.to_str().ok_or("utf-8 path")?)?;
    let dir = config
        .rules
        .dir
        .clone()
        .ok_or("load_config resolves the rule directory")?;
    let mut manager = RuleManager::new(&config.rules);
    let report = manager.load_all()?;
    Ok(DirLoad {
        dir: std::fs::canonicalize(dir)?,
        rules: report.rules_loaded,
        sources: report.sources_loaded,
        errors: report.errors,
    })
}

#[test]
fn the_rules_dir_does_not_depend_on_the_working_directory() -> Fallible<()> {
    let root = repo_root()?;
    let engine_crate = root.join("crates/waf-engine");
    let configs = root.join("configs");
    let absolute = root.join("configs/default.toml");

    // Three working directories, each with an absolute and a relative
    // --config.
    let runs = [
        (root.clone(), absolute.clone()),
        (engine_crate.clone(), absolute.clone()),
        (configs.clone(), absolute),
        (root.clone(), PathBuf::from("configs/default.toml")),
        (engine_crate, PathBuf::from("../../configs/default.toml")),
        (configs, PathBuf::from("default.toml")),
    ];

    let expected = load_from(&runs[0].0, &runs[0].1)?;
    assert_eq!(expected.dir, std::fs::canonicalize(root.join("rules"))?);
    assert!(
        expected.errors.iter().all(|e| !e.contains("does not exist")),
        "the shipped directory is found: {:?}",
        expected.errors
    );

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

    // A directory that does not exist is reported with its path, not skipped
    // in silence.
    let mut config = load_config(root.join("configs/default.toml").to_str().ok_or("utf-8 path")?)?;
    let missing = root.join("configs/no-such-rules-dir");
    config.rules.dir = Some(missing.clone());
    let report = RuleManager::new(&config.rules).load_all()?;
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains(&missing.display().to_string()) && e.contains("does not exist")),
        "{:?}",
        report.errors
    );
    Ok(())
}
