//! Verifying a rule pack: the detached Ed25519 signature over its
//! `pack.toml`, then every file the manifest lists against its SHA-256.
//!
//! The manifest is the unit of trust. It names the pack and its version,
//! states the counts a complete copy compiles (the A10 completeness check),
//! and lists every file with its SHA-256; the signature covers the
//! manifest's exact bytes. So a verified manifest pins the whole pack, and
//! the files installed are exactly the ones it lists, under the names it
//! lists. A file in the archive the manifest does not list is reported and
//! never installed.

use std::collections::BTreeSet;
use std::path::Path;

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest as _, Sha256};

use super::PackError;
use super::archive::PackFiles;
use crate::checks::owasp::DATA_SUBDIR;
use crate::checks::owasp::{PACK_MANIFEST_FILE, PackManifest, digest_pack_entries};

/// The detached signature file next to `pack.toml`: the 64-byte Ed25519
/// signature over `pack.toml`'s exact bytes, as 128 hex characters.
pub const SIGNATURE_FILE: &str = "pack.toml.sig";
/// Largest `pack.toml` read.
const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
/// Longest pack name or version.
const MAX_LABEL_LEN: usize = 64;
/// Longest file name in a pack.
const MAX_FILE_NAME_LEN: usize = 128;

/// One key a pack signature is checked against.
#[derive(Clone)]
pub struct TrustedKey {
    /// `sha256(public key)`, first 8 bytes, hex: how logs and the API name the
    /// key that signed a pack.
    pub id: String,
    key: VerifyingKey,
}

impl TrustedKey {
    /// A key from its 32 public bytes.
    ///
    /// # Errors
    ///
    /// [`PackError::Config`] when the bytes are not a valid Ed25519 point.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, PackError> {
        let key = VerifyingKey::from_bytes(bytes).map_err(|e| PackError::Config(format!("trusted key: {e}")))?;
        Ok(Self { id: key_id(bytes), key })
    }

    /// A key from 64 hex characters (the `[rule_packs] trusted_keys` form).
    ///
    /// # Errors
    ///
    /// [`PackError::Config`] when the text is not a valid key.
    pub fn from_hex(text: &str) -> Result<Self, PackError> {
        let bytes = waf_common::rule_packs::parse_public_key_hex(text).map_err(PackError::Config)?;
        Self::from_bytes(&bytes)
    }
}

impl std::fmt::Debug for TrustedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrustedKey")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// The id of a public key: the first 8 bytes of its SHA-256, hex.
#[must_use]
pub fn key_id(public: &[u8; 32]) -> String {
    let digest = Sha256::digest(public);
    hex::encode(digest.get(..8).unwrap_or_default())
}

/// A pack that passed verification.
#[derive(Debug, Clone)]
pub struct VerifiedPack {
    /// The pack's identity: the A10 digest of the files it installs, the
    /// same value `GET /ready` and the rules registry report once it runs.
    pub digest: String,
    pub manifest: PackManifest,
    /// The id of the trusted key whose signature verified; `None` for a pack
    /// accepted under `allow_unsigned`.
    pub signer: Option<String>,
    /// Why the signature was not checked or did not verify, for a pack
    /// accepted under `allow_unsigned`.
    pub unsigned_reason: Option<String>,
    /// What is installed: `pack.toml`, its signature when present, and every
    /// listed file.
    pub files: PackFiles,
    /// Archive files the manifest does not list (not installed).
    pub ignored: Vec<String>,
}

/// Verify the signature and the files of a pack.
///
/// # Errors
///
/// * [`PackError::Manifest`]: no `pack.toml`, or one that does not parse or
///   lacks a version or a file list, or lists a file that cannot be part of a
///   pack;
/// * [`PackError::Signature`]: unsigned, malformed, or no trusted key made
///   the signature (unless `allow_unsigned`);
/// * [`PackError::Hash`]: a listed file is missing or its SHA-256 differs.
pub fn verify(files: &PackFiles, trusted: &[TrustedKey], allow_unsigned: bool) -> Result<VerifiedPack, PackError> {
    let manifest_bytes = files
        .get(PACK_MANIFEST_FILE)
        .ok_or_else(|| PackError::Manifest(format!("the pack has no {PACK_MANIFEST_FILE}")))?;
    if manifest_bytes.len() > MAX_MANIFEST_BYTES {
        return Err(PackError::Manifest(format!(
            "{PACK_MANIFEST_FILE} is larger than 1 MiB"
        )));
    }
    let text = std::str::from_utf8(manifest_bytes)
        .map_err(|_| PackError::Manifest(format!("{PACK_MANIFEST_FILE} is not UTF-8")))?;
    let manifest: PackManifest =
        toml::from_str(text).map_err(|e| PackError::Manifest(format!("{PACK_MANIFEST_FILE}: {e}")))?;
    check_manifest(&manifest)?;

    let (signer, unsigned_reason) = match check_signature(manifest_bytes, files.get(SIGNATURE_FILE), trusted) {
        Ok(id) => (Some(id), None),
        Err(reason) if allow_unsigned => (None, Some(reason)),
        Err(reason) => return Err(PackError::Signature(reason)),
    };

    let mut installed = PackFiles::new();
    for entry in &manifest.files {
        let bytes = files
            .get(&entry.path)
            .ok_or_else(|| PackError::Hash(format!("{} is listed in {PACK_MANIFEST_FILE} but missing", entry.path)))?;
        let actual = hex::encode(Sha256::digest(bytes));
        if !actual.eq_ignore_ascii_case(&entry.sha256) {
            return Err(PackError::Hash(format!(
                "{}: SHA-256 {actual} does not match {} in {PACK_MANIFEST_FILE}",
                entry.path, entry.sha256
            )));
        }
        installed.insert(entry.path.clone(), bytes.clone());
    }
    installed.insert(PACK_MANIFEST_FILE.to_owned(), manifest_bytes.clone());
    let digest = digest_pack_entries(
        installed
            .iter()
            .map(|(path, bytes)| (Path::new(path.as_str()), bytes.as_slice())),
    )
    .ok_or_else(|| PackError::Manifest("the pack has no file".to_owned()))?;
    if let Some(sig) = files.get(SIGNATURE_FILE) {
        installed.insert(SIGNATURE_FILE.to_owned(), sig.clone());
    }
    let ignored = files
        .keys()
        .filter(|name| !installed.contains_key(*name))
        .cloned()
        .collect();
    Ok(VerifiedPack {
        digest,
        manifest,
        signer,
        unsigned_reason,
        files: installed,
        ignored,
    })
}

/// The fields a pack installed at runtime needs beyond the A10 manifest.
fn check_manifest(manifest: &PackManifest) -> Result<(), PackError> {
    let label_ok = |s: &str| !s.trim().is_empty() && s.len() <= MAX_LABEL_LEN && s.chars().all(|c| !c.is_control());
    if !label_ok(&manifest.name) {
        return Err(PackError::Manifest(format!(
            "name must be 1 to {MAX_LABEL_LEN} printable characters"
        )));
    }
    match manifest.version.as_deref() {
        Some(v) if label_ok(v) => {}
        _ => {
            return Err(PackError::Manifest(format!(
                "a pack needs a version of 1 to {MAX_LABEL_LEN} printable characters"
            )));
        }
    }
    if manifest.files.is_empty() {
        return Err(PackError::Manifest(
            "a pack lists its files ([[files]]) with their SHA-256".to_owned(),
        ));
    }
    if manifest.files.len() > super::archive::MAX_FILES {
        return Err(PackError::Manifest("too many files".to_owned()));
    }
    let mut seen = BTreeSet::new();
    let mut sources = 0usize;
    for entry in &manifest.files {
        let is_source = check_file_path(&entry.path)?;
        if is_source {
            sources = sources.saturating_add(1);
        }
        if entry.sha256.len() != 64 || !entry.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(PackError::Manifest(format!(
                "{}: sha256 must be 64 hex characters",
                entry.path
            )));
        }
        if !seen.insert(entry.path.as_str()) {
            return Err(PackError::Manifest(format!("{} is listed twice", entry.path)));
        }
    }
    if sources == 0 {
        return Err(PackError::Manifest(
            "a pack lists at least one rule file (*.yaml)".to_owned(),
        ));
    }
    Ok(())
}

/// Whether `path` is a rule file (`<name>.yaml`) or a wordlist
/// (`data/<name>`); anything else is refused. Returns `true` for a rule file.
fn check_file_path(path: &str) -> Result<bool, PackError> {
    let name_ok = |name: &str| {
        !name.is_empty()
            && name.len() <= MAX_FILE_NAME_LEN
            && !name.starts_with('.')
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    let refused = || {
        PackError::Manifest(format!(
            "{path:?} cannot be part of a rule pack: files are <name>.yaml at the top level or \
             {DATA_SUBDIR}/<name>, names of [A-Za-z0-9._-]"
        ))
    };
    if let Some(name) = path.strip_prefix(DATA_SUBDIR).and_then(|rest| rest.strip_prefix('/')) {
        return if name_ok(name) { Ok(false) } else { Err(refused()) };
    }
    if name_ok(path)
        && path
            .rsplit_once('.')
            .is_some_and(|(stem, ext)| ext == "yaml" && !stem.is_empty())
        && path != PACK_MANIFEST_FILE
    {
        Ok(true)
    } else {
        Err(refused())
    }
}

/// The id of the trusted key whose signature over `manifest` verifies, or
/// why there is none.
fn check_signature(manifest: &[u8], signature: Option<&Vec<u8>>, trusted: &[TrustedKey]) -> Result<String, String> {
    let Some(raw) = signature else {
        return Err(format!("the pack is not signed (no {SIGNATURE_FILE})"));
    };
    let text = std::str::from_utf8(raw)
        .map_err(|_| format!("{SIGNATURE_FILE} is not hex text"))?
        .trim();
    let bytes = hex::decode(text).map_err(|_| format!("{SIGNATURE_FILE} is not hex"))?;
    let bytes: [u8; 64] = bytes
        .try_into()
        .map_err(|_| format!("{SIGNATURE_FILE} is not a 64-byte Ed25519 signature"))?;
    let signature = Signature::from_bytes(&bytes);
    if trusted.is_empty() {
        return Err("no trusted key is configured ([rule_packs] trusted_keys)".to_owned());
    }
    trusted
        .iter()
        .find(|k| k.key.verify_strict(manifest, &signature).is_ok())
        .map(|k| k.id.clone())
        .ok_or_else(|| "the signature was not made by a trusted key over this pack.toml".to_owned())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
pub(crate) mod tests {
    use std::fmt::Write as _;

    use ed25519_dalek::{Signer as _, SigningKey};

    use super::*;

    /// A signing key made at test time.
    pub fn signing_key() -> SigningKey {
        SigningKey::generate(&mut rand::rngs::OsRng)
    }

    pub fn trusted(key: &SigningKey) -> TrustedKey {
        TrustedKey::from_bytes(&key.verifying_key().to_bytes()).unwrap()
    }

    /// A pack of `rules` (file name, YAML) with a manifest listing them,
    /// signed by `key` when given.
    pub fn pack(version: &str, rules: &[(&str, &str)], key: Option<&SigningKey>) -> PackFiles {
        let mut files = PackFiles::new();
        let mut manifest = format!(
            "name = \"test-pack\"\nversion = \"{version}\"\nupstream = \"test\"\ndeclared = 1\nrequest_rules = 1\nresponse_rules = 0\n"
        );
        for (name, yaml) in rules {
            files.insert((*name).to_owned(), yaml.as_bytes().to_vec());
            let _ = write!(
                manifest,
                "\n[[files]]\npath = \"{name}\"\nsha256 = \"{}\"\n",
                hex::encode(Sha256::digest(yaml.as_bytes()))
            );
        }
        if let Some(key) = key {
            let sig = key.sign(manifest.as_bytes());
            files.insert(SIGNATURE_FILE.to_owned(), hex::encode(sig.to_bytes()).into_bytes());
        }
        files.insert(PACK_MANIFEST_FILE.to_owned(), manifest.into_bytes());
        files
    }

    pub const RULE: &str = "rules:\n  - id: \"T-1\"\n    name: \"test\"\n    category: \"test\"\n    severity: critical\n    paranoia: 1\n    field: path\n    operator: contains\n    value: \"/blocked-by-pack\"\n    action: block\n";

    #[test]
    fn a_pack_signed_by_a_trusted_key_verifies() {
        let key = signing_key();
        let mut files = pack("1.0", &[("a.yaml", RULE)], Some(&key));
        files.insert("README.md".to_owned(), b"notes".to_vec());
        let verified = verify(&files, &[trusted(&key)], false).unwrap();
        assert_eq!(verified.signer.as_deref(), Some(trusted(&key).id.as_str()));
        assert_eq!(verified.manifest.version.as_deref(), Some("1.0"));
        assert!(verified.digest.starts_with("sha256:"));
        assert_eq!(verified.ignored, vec!["README.md".to_owned()]);
        assert!(!verified.files.contains_key("README.md"));
    }

    #[test]
    fn unsigned_invalid_and_untrusted_signatures_are_refused() {
        let key = signing_key();
        let other = signing_key();
        let unsigned = pack("1.0", &[("a.yaml", RULE)], None);
        let err = verify(&unsigned, &[trusted(&key)], false).unwrap_err();
        assert!(matches!(err, PackError::Signature(_)), "{err}");
        let ok = verify(&unsigned, &[trusted(&key)], true).unwrap();
        assert!(ok.signer.is_none() && ok.unsigned_reason.is_some(), "allow_unsigned");

        let mut garbled = pack("1.0", &[("a.yaml", RULE)], Some(&key));
        garbled.insert(SIGNATURE_FILE.to_owned(), b"00".to_vec());
        assert!(matches!(
            verify(&garbled, &[trusted(&key)], false),
            Err(PackError::Signature(_))
        ));

        let mut flipped = pack("1.0", &[("a.yaml", RULE)], Some(&key));
        let sig = flipped.get_mut(SIGNATURE_FILE).unwrap();
        sig[0] = if sig[0] == b'0' { b'1' } else { b'0' };
        assert!(matches!(
            verify(&flipped, &[trusted(&key)], false),
            Err(PackError::Signature(_))
        ));

        let by_other = pack("1.0", &[("a.yaml", RULE)], Some(&other));
        let err = verify(&by_other, &[trusted(&key)], false).unwrap_err();
        assert!(err.to_string().contains("trusted key"), "{err}");
    }

    #[test]
    fn a_tampered_file_or_manifest_is_refused() {
        let key = signing_key();
        let mut files = pack("1.0", &[("a.yaml", RULE)], Some(&key));
        files.insert("a.yaml".to_owned(), RULE.replace("blocked", "allowed").into_bytes());
        assert!(matches!(
            verify(&files, &[trusted(&key)], false),
            Err(PackError::Hash(_))
        ));

        let mut files = pack("1.0", &[("a.yaml", RULE)], Some(&key));
        files.remove("a.yaml");
        assert!(matches!(
            verify(&files, &[trusted(&key)], false),
            Err(PackError::Hash(_))
        ));

        let mut files = pack("1.0", &[("a.yaml", RULE)], Some(&key));
        let manifest = files.get_mut(PACK_MANIFEST_FILE).unwrap();
        manifest.extend_from_slice(b"\n");
        assert!(
            matches!(verify(&files, &[trusted(&key)], false), Err(PackError::Signature(_))),
            "a changed manifest no longer matches its signature"
        );
    }

    #[test]
    fn file_names_outside_the_pack_layout_are_refused() {
        for bad in [
            "../x.yaml",
            "/etc/x.yaml",
            "sub/x.yaml",
            "data/../x",
            "data/.hidden",
            ".x.yaml",
            "x.yml",
            "pack.toml",
        ] {
            assert!(check_file_path(bad).is_err(), "{bad}");
        }
        assert_eq!(check_file_path("sqli.yaml").ok(), Some(true));
        assert_eq!(check_file_path("data/words.txt").ok(), Some(false));
        let key = signing_key();
        let files = pack("", &[("a.yaml", RULE)], Some(&key));
        assert!(
            matches!(verify(&files, &[trusted(&key)], false), Err(PackError::Manifest(_))),
            "no version"
        );
    }
}
