//! A01: `docs/capabilities.json` is the manifest this build produces for the
//! shipped configuration.
//!
//! The README's numbers are checked against that file by
//! `scripts/capabilities.py check`; this test checks the file against the
//! build, so neither can drift. After a change that moves a number (a
//! re-converted CRS pack, a Lane 2 rule, a feature status, the version),
//! regenerate both:
//!
//! ```text
//! PRX_WAF_UPDATE_CAPABILITIES=1 cargo test -p waf-engine --test capability_manifest
//! scripts/capabilities.py render
//! ```

use std::path::{Path, PathBuf};

use waf_engine::{CapabilityManifest, OWASPCheck, RuntimeContentSecurityConfig};

type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn shipped_manifest() -> Fallible<String> {
    let config_path = repo().join("configs/default.toml");
    let config = waf_common::load_config(config_path.to_str().ok_or("utf-8 path")?)?;
    let owasp = OWASPCheck::from_config(&config.owasp);
    let content_security = RuntimeContentSecurityConfig::compile(&config.content_security)?;
    let manifest = CapabilityManifest::build(
        env!("CARGO_PKG_VERSION"),
        None,
        "configs/default.toml",
        &owasp,
        &content_security,
    );
    Ok(format!("{}\n", serde_json::to_string_pretty(&manifest)?))
}

#[test]
fn the_committed_manifest_is_what_this_build_produces() -> Fallible<()> {
    let generated = shipped_manifest()?;
    let path = repo().join("docs/capabilities.json");
    if std::env::var_os("PRX_WAF_UPDATE_CAPABILITIES").is_some() {
        std::fs::write(&path, &generated)?;
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == generated,
        "docs/capabilities.json is stale; regenerate it with \
         PRX_WAF_UPDATE_CAPABILITIES=1 cargo test -p waf-engine --test capability_manifest, \
         then scripts/capabilities.py render.\n--- generated ---\n{generated}"
    );
    Ok(())
}

#[test]
fn the_shipped_pack_meets_its_own_manifest() -> Fallible<()> {
    let generated: serde_json::Value = serde_json::from_str(&shipped_manifest()?)?;
    let crs = generated.get("crs").ok_or("crs")?;
    let at_least = |loaded: &str, promised: &str| {
        crs.get(loaded).and_then(serde_json::Value::as_u64) >= crs.get(promised).and_then(serde_json::Value::as_u64)
    };
    assert!(at_least("declared", "pack_declared"), "{crs}");
    assert!(at_least("request_rules", "pack_request_rules"), "{crs}");
    assert!(at_least("response_rules", "pack_response_rules"), "{crs}");
    Ok(())
}
