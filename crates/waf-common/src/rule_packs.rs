//! `[rule_packs]`: signed CRS rule packs installed while the process runs (B03).
//!
//! The CRS the process starts with is the `[owasp] rules_dir` pack. With a
//! `store_dir` configured, an administrator can install another pack (from an
//! upload or from an approved source URL), look at what it changes, approve
//! it, run it on a share of the traffic first, and roll back, all without a
//! restart. A pack is accepted only when its manifest is signed by one of
//! `trusted_keys`, unless the development switch `allow_unsigned` is on.
//! The key list lives here, in the configuration file, and nowhere an API
//! write can reach.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Default number of installed packs kept on disk.
pub const DEFAULT_KEEP: usize = 5;
/// Most installed packs kept on disk.
pub const MAX_KEEP: usize = 50;
/// Default size limit of one pack (the archive and its unpacked files each).
pub const DEFAULT_MAX_PACK_BYTES: u64 = 8 * 1024 * 1024;
/// Smallest configurable size limit.
pub const MIN_MAX_PACK_BYTES: u64 = 64 * 1024;
/// Largest configurable size limit. A pack also travels to every cluster
/// worker inside one 16 MiB message, as base64.
pub const MAX_MAX_PACK_BYTES: u64 = 10 * 1024 * 1024;
/// Most approved sources (configured and added through the API together).
pub const MAX_SOURCES: usize = 32;
/// Longest source URL.
pub const MAX_SOURCE_URL_LEN: usize = 2048;

/// One place a pack may be fetched from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovedSource {
    /// Short name, `[A-Za-z0-9_-]`, 1 to 64 characters.
    pub name: String,
    /// The exact URL fetched: `https://`, or `http://` to a loopback address.
    pub url: String,
}

impl ApprovedSource {
    /// Check the name and the URL.
    ///
    /// # Errors
    ///
    /// A message naming the problem.
    pub fn validate(&self) -> Result<(), String> {
        validate_source_name(&self.name)?;
        validate_source_url(&self.url)
    }
}

/// The `[rule_packs]` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulePacksConfig {
    /// Where installed packs and their state are kept. A relative value is
    /// resolved against the configuration file's directory. Unset (the
    /// default): installing packs is off and the CRS is the `[owasp]
    /// rules_dir` pack, read at start and by a reload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_dir: Option<PathBuf>,
    /// Ed25519 public keys, 64 hex characters each, whose signature over a
    /// pack's `pack.toml` makes it installable.
    #[serde(default)]
    pub trusted_keys: Vec<String>,
    /// Development only: accept a pack with no signature or one no trusted
    /// key made. Logged at WARN on every such install.
    #[serde(default)]
    pub allow_unsigned: bool,
    /// Installed packs kept on disk, besides the one in force, the canary and
    /// those waiting for approval (1 to 50).
    #[serde(default = "default_keep")]
    pub keep: usize,
    /// Largest pack accepted, in bytes, for the archive and for its unpacked
    /// files each (64 KiB to 10 MiB).
    #[serde(default = "default_max_pack_bytes")]
    pub max_pack_bytes: u64,
    /// Approved sources. More can be added through the admin API; these
    /// cannot be removed there.
    #[serde(default)]
    pub sources: Vec<ApprovedSource>,
}

const fn default_keep() -> usize {
    DEFAULT_KEEP
}

const fn default_max_pack_bytes() -> u64 {
    DEFAULT_MAX_PACK_BYTES
}

impl Default for RulePacksConfig {
    fn default() -> Self {
        Self {
            store_dir: None,
            trusted_keys: Vec::new(),
            allow_unsigned: false,
            keep: DEFAULT_KEEP,
            max_pack_bytes: DEFAULT_MAX_PACK_BYTES,
            sources: Vec::new(),
        }
    }
}

impl RulePacksConfig {
    /// Check every value.
    ///
    /// # Errors
    ///
    /// A message naming the first invalid value.
    pub fn validate(&self) -> Result<(), String> {
        for key in &self.trusted_keys {
            parse_public_key_hex(key).map_err(|e| format!("rule_packs.trusted_keys: {e}"))?;
        }
        if !(1..=MAX_KEEP).contains(&self.keep) {
            return Err(format!("rule_packs.keep must be 1 to {MAX_KEEP}, got {}", self.keep));
        }
        if !(MIN_MAX_PACK_BYTES..=MAX_MAX_PACK_BYTES).contains(&self.max_pack_bytes) {
            return Err(format!(
                "rule_packs.max_pack_bytes must be {MIN_MAX_PACK_BYTES} to {MAX_MAX_PACK_BYTES}, got {}",
                self.max_pack_bytes
            ));
        }
        if self.sources.len() > MAX_SOURCES {
            return Err(format!("rule_packs.sources: at most {MAX_SOURCES} sources"));
        }
        for (i, source) in self.sources.iter().enumerate() {
            source.validate().map_err(|e| format!("rule_packs.sources: {e}"))?;
            if self.sources.iter().take(i).any(|s| s.name == source.name) {
                return Err(format!("rule_packs.sources: the name {:?} is used twice", source.name));
            }
        }
        Ok(())
    }

    /// Resolve [`Self::store_dir`] against the configuration file at
    /// `config_path`, the way `[owasp] rules_dir` is placed.
    pub fn resolve_paths(&mut self, config_path: &Path) {
        if let Some(dir) = self.store_dir.take() {
            self.store_dir = Some(crate::config::resolve_config_path(config_path, dir));
        }
    }
}

/// The 32 bytes of an Ed25519 public key written as 64 hex characters.
///
/// # Errors
///
/// A message when the text is not 64 hex characters.
pub fn parse_public_key_hex(text: &str) -> Result<[u8; 32], String> {
    let text = text.trim();
    if text.len() != 64 {
        return Err(format!(
            "an Ed25519 public key is 64 hex characters, got {} characters",
            text.len()
        ));
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let pair = text
            .get(i * 2..i * 2 + 2)
            .ok_or_else(|| "an Ed25519 public key is 64 hex characters".to_owned())?;
        *slot = u8::from_str_radix(pair, 16).map_err(|_| "an Ed25519 public key is hex".to_owned())?;
    }
    Ok(out)
}

/// A source name: `[A-Za-z0-9_-]`, 1 to 64 characters.
///
/// # Errors
///
/// A message when the name has another character or length.
pub fn validate_source_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(format!("source name {name:?} must be 1 to 64 of [A-Za-z0-9_-]"))
    }
}

/// A source URL: `https://`, or `http://` to a loopback address, with a host,
/// no user information and no fragment, at most [`MAX_SOURCE_URL_LEN`] bytes.
///
/// # Errors
///
/// A message naming what is wrong.
pub fn validate_source_url(url: &str) -> Result<(), String> {
    if url.len() > MAX_SOURCE_URL_LEN {
        return Err(format!("source URL longer than {MAX_SOURCE_URL_LEN} bytes"));
    }
    if url.bytes().any(|b| b.is_ascii_control() || b == b' ' || b == b'#') {
        return Err("source URL with a space, a control character or a fragment".to_owned());
    }
    let (secure, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err(format!("source URL {url:?} must start with https://"));
    };
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(format!("source URL {url:?} needs a host and no user information"));
    }
    if !secure && !is_loopback_authority(authority) {
        return Err(format!(
            "source URL {url:?} is plain http: use https (plain http only to a loopback address)"
        ));
    }
    Ok(())
}

/// Whether `authority` (`host[:port]`) names a loopback address.
fn is_loopback_authority(authority: &str) -> bool {
    let host = authority.strip_prefix('[').map_or_else(
        || authority.rsplit_once(':').map_or(authority, |(h, _)| h),
        |rest| rest.split(']').next().unwrap_or_default(),
    );
    host.eq_ignore_ascii_case("localhost") || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid_and_off() {
        let cfg = RulePacksConfig::default();
        assert!(cfg.validate().is_ok());
        assert!(cfg.store_dir.is_none());
        assert!(!cfg.allow_unsigned);
    }

    #[test]
    fn keys_limits_and_sources_are_checked() {
        let key = "ab".repeat(32);
        let mut cfg = RulePacksConfig {
            trusted_keys: vec![key.clone()],
            ..RulePacksConfig::default()
        };
        assert!(cfg.validate().is_ok());
        assert_eq!(parse_public_key_hex(&key).map(|k| k[0]), Ok(0xab));
        cfg.trusted_keys = vec!["abc".to_owned()];
        assert!(cfg.validate().is_err());
        cfg.trusted_keys = vec!["zz".repeat(32)];
        assert!(cfg.validate().is_err());
        cfg.trusted_keys.clear();
        cfg.keep = 0;
        assert!(cfg.validate().is_err());
        cfg.keep = 3;
        cfg.max_pack_bytes = 1;
        assert!(cfg.validate().is_err());
        cfg.max_pack_bytes = DEFAULT_MAX_PACK_BYTES;
        let source = |name: &str, url: &str| ApprovedSource {
            name: name.to_owned(),
            url: url.to_owned(),
        };
        cfg.sources = vec![source("crs", "https://rules.example/crs.tar.zst")];
        assert!(cfg.validate().is_ok());
        cfg.sources.push(source("crs", "https://rules.example/other.tar"));
        assert!(cfg.validate().is_err(), "duplicate name");
    }

    #[test]
    fn source_urls_need_https_except_to_loopback() {
        for ok in [
            "https://rules.example/pack.tar",
            "https://rules.example:8443/p?v=1",
            "http://127.0.0.1:8080/pack.tar",
            "http://localhost/pack.tar",
            "http://[::1]:9000/pack.tar",
        ] {
            assert!(validate_source_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://rules.example/pack.tar",
            "ftp://rules.example/pack.tar",
            "https://user:pw@rules.example/pack.tar",
            "https:///pack.tar",
            "https://rules.example/pack.tar#x",
            "https://rules.example/pa ck.tar",
            "http://127.0.0.1.evil.example/pack.tar",
        ] {
            assert!(validate_source_url(bad).is_err(), "{bad}");
        }
        assert!(validate_source_name("crs-main_1").is_ok());
        assert!(validate_source_name("").is_err());
        assert!(validate_source_name("a/b").is_err());
    }
}
