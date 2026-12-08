/// AES-256-GCM encryption utilities for sensitive config fields.
///
/// The master key is derived from the `MASTER_KEY` environment variable. New
/// ciphertexts use a slow, salted KDF (Argon2id over the key material with a
/// per-ciphertext random salt) so a weak passphrase cannot be brute-forced
/// offline (M-12). Legacy ciphertexts written with the previous single-round,
/// unsalted SHA-256 KDF are still decryptable for backward-compatible migration.
use aes_gcm::{
    Aes256Gcm, Key,
    aead::{Aead, KeyInit, Nonce},
};
use anyhow::Context as _;
use argon2::Argon2;
use rand::RngCore as _;
use sha2::{Digest, Sha256};

/// Magic + version prefix marking the Argon2id + random-salt field format.
///
/// Four-byte magic `PWF1` followed by a one-byte format version (`0x01`).
const FIELD_MAGIC_V1: [u8; 5] = *b"PWF1\x01";
/// Random salt length for Argon2id derivation.
const SALT_LEN: usize = 16;
/// AES-GCM nonce length.
const NONCE_LEN: usize = 12;
/// New-format header length: magic/version (5) + salt (16) + nonce (12).
const FIELD_HEADER_LEN: usize = FIELD_MAGIC_V1.len() + SALT_LEN + NONCE_LEN;

/// Minimum `MASTER_KEY` length accepted for encryption at rest.
///
/// Raised from 16 to 32 characters (BUG-2): the master key protects all
/// encrypted-at-rest fields, so it warrants a stronger floor than the cluster
/// CA passphrase (which keeps its own 16-char minimum in `waf-cluster`).
pub const MASTER_KEY_MIN_LEN: usize = 32;

/// Known placeholder and example secrets that must never protect real data.
///
/// The same list `waf-api`'s `validate_jwt_secret` refuses, plus the literal
/// `MASTER_KEY` the fire-drill compose profile shipped in cleartext through the
/// audited commit 79a1778. Compared after ASCII lowercasing.
const PLACEHOLDER_SECRET_BLOCKLIST: &[&str] = &[
    "change-me-in-production-with-a-long-random-secret",
    "cluster-demo-jwt-secret-change-in-production",
    "change-me-in-production",
    "changeme",
    "change_me",
    "secret",
    "your-secret-key",
    "please-change-me",
    "firedrill-jwt-secret-not-for-prod-please-change-me-32chars",
    "firedrill-master-key-not-for-prod-please-change-32c",
];

/// Markers that identify a placeholder wherever they appear in a secret. They
/// are matched after lowercasing and dropping every non-alphanumeric character,
/// so `not-for-prod`, `NOT_FOR_PROD`, `not for prod` and `change me` are all
/// caught alike.
const PLACEHOLDER_SECRET_MARKERS: &[&str] = &["notforprod", "changeme"];

/// Returns `true` when `secret` is a known placeholder rather than a real,
/// operator-chosen secret.
///
/// Applies the exact-match blocklist and the marker rule `waf-api` uses for
/// `JWT_SECRET`, so a secret refused there is refused here too.
#[must_use]
pub fn is_placeholder_secret(secret: &str) -> bool {
    let lowered = secret.to_ascii_lowercase();
    if PLACEHOLDER_SECRET_BLOCKLIST
        .iter()
        .any(|bad| lowered == bad.to_ascii_lowercase())
    {
        return true;
    }
    let normalised: String = lowered.chars().filter(char::is_ascii_alphanumeric).collect();
    PLACEHOLDER_SECRET_MARKERS
        .iter()
        .any(|marker| normalised.contains(marker))
}

/// Derive a 32-byte value from an arbitrary master password string via SHA-256.
///
/// Retained for the legacy decryption path and as the input keying material fed
/// into the new Argon2id KDF. Not a strong stand-alone KDF on its own.
pub fn derive_key(master_password: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"prx-waf-v1:");
    hasher.update(master_password.as_bytes());
    let result = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(result.as_slice());
    key
}

/// Load master key from `MASTER_KEY` env var.
///
/// Returns an error if the variable is unset, shorter than
/// [`MASTER_KEY_MIN_LEN`], or a known placeholder (see
/// [`is_placeholder_secret`]). Operators **must** set `MASTER_KEY` to a strong
/// random value in production.
pub fn master_key() -> anyhow::Result<[u8; 32]> {
    master_key_from(std::env::var("MASTER_KEY").ok().as_deref())
}

/// Validate and derive a master key from a raw `MASTER_KEY` value.
///
/// Split out from [`master_key`] so the length policy is testable without
/// mutating process-global environment state.
fn master_key_from(value: Option<&str>) -> anyhow::Result<[u8; 32]> {
    match value {
        Some(s) if is_placeholder_secret(s) => Err(anyhow::anyhow!(
            "MASTER_KEY is a known placeholder value (it contains \"not-for-prod\" or \"change-me\" in some \
             spelling, or is a published example). Set a unique random value of at least {MASTER_KEY_MIN_LEN} \
             characters. Secrets already encrypted under the placeholder (CrowdSec API key, notification \
             channel secrets) must be re-entered after the key is changed."
        )),
        Some(s) if s.len() >= MASTER_KEY_MIN_LEN => Ok(derive_key(s)),
        Some(_) => Err(anyhow::anyhow!(
            "MASTER_KEY is too short: set at least {MASTER_KEY_MIN_LEN} characters for encryption at rest."
        )),
        None => Err(anyhow::anyhow!(
            "MASTER_KEY environment variable is not set. \
             Set a strong random value (>= {MASTER_KEY_MIN_LEN} chars) for encryption at rest."
        )),
    }
}

/// Derive a 32-byte AES key from input keying material and a salt via Argon2id.
fn argon2_derive(ikm: &[u8], salt: &[u8]) -> anyhow::Result<[u8; 32]> {
    let mut out = [0u8; 32];
    Argon2::default()
        .hash_password_into(ikm, salt, &mut out)
        .map_err(|e| anyhow::anyhow!("argon2 key derivation failed: {e}"))?;
    Ok(out)
}

/// Encrypt `plaintext` with AES-256-GCM, deriving the encryption key with
/// Argon2id over `key` and a fresh random salt (M-12).
///
/// Returns base64(`FIELD_MAGIC_V1` || salt || nonce || ciphertext).
pub fn encrypt_field(key: &[u8; 32], plaintext: &str) -> anyhow::Result<String> {
    use base64::Engine as _;

    let mut salt = [0u8; SALT_LEN];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    let aes_key = argon2_derive(key, &salt)?;

    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(aes_key));
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::<Aes256Gcm>::from(nonce_bytes);
    let ciphertext = cipher
        .encrypt(&nonce, plaintext.as_bytes())
        .map_err(|e| anyhow::anyhow!("encryption error: {e}"))?;

    let mut out = Vec::with_capacity(FIELD_HEADER_LEN + ciphertext.len());
    out.extend_from_slice(&FIELD_MAGIC_V1);
    out.extend_from_slice(&salt);
    out.extend_from_slice(nonce.as_slice());
    out.extend_from_slice(&ciphertext);
    Ok(base64::engine::general_purpose::STANDARD.encode(out))
}

/// Decrypt a value produced by [`encrypt_field`].
///
/// Handles both the current Argon2id format and the legacy
/// `base64(nonce || ciphertext)` SHA-256 format for backward-compatible
/// migration (M-12).
pub fn decrypt_field(key: &[u8; 32], encoded: &str) -> anyhow::Result<String> {
    use base64::Engine as _;

    let combined = base64::engine::general_purpose::STANDARD.decode(encoded)?;

    if combined.starts_with(&FIELD_MAGIC_V1) && combined.len() >= FIELD_HEADER_LEN {
        // Current format: Argon2id-derived key with embedded random salt.
        let salt = combined
            .get(FIELD_MAGIC_V1.len()..FIELD_MAGIC_V1.len() + SALT_LEN)
            .context("ciphertext truncated: missing salt")?;
        let nonce_bytes = combined
            .get(FIELD_MAGIC_V1.len() + SALT_LEN..FIELD_HEADER_LEN)
            .context("ciphertext truncated: missing nonce")?;
        let ct = combined
            .get(FIELD_HEADER_LEN..)
            .context("ciphertext truncated: missing body")?;
        let aes_key = argon2_derive(key, salt)?;
        let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(aes_key));
        let nonce = Nonce::<Aes256Gcm>::try_from(nonce_bytes)
            .map_err(|_| anyhow::anyhow!("ciphertext malformed: bad nonce length"))?;
        let plaintext = cipher
            .decrypt(&nonce, ct)
            .map_err(|e| anyhow::anyhow!("decryption error: {e}"))?;
        return Ok(String::from_utf8(plaintext)?);
    }

    // Legacy format: nonce || ciphertext, key used directly as the AES-256 key.
    if combined.len() < NONCE_LEN {
        return Err(anyhow::anyhow!("ciphertext too short"));
    }
    let (nonce_bytes, ct) = combined.split_at(NONCE_LEN);
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(*key));
    let nonce = Nonce::<Aes256Gcm>::try_from(nonce_bytes)
        .map_err(|_| anyhow::anyhow!("ciphertext malformed: bad nonce length"))?;
    let plaintext = cipher
        .decrypt(&nonce, ct)
        .map_err(|e| anyhow::anyhow!("decryption error: {e}"))?;
    Ok(String::from_utf8(plaintext)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    /// Reproduce the pre-M-12 on-disk format (base64(nonce || ct), SHA-256 key).
    fn legacy_encrypt(key: &[u8; 32], plaintext: &str) -> String {
        let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(*key));
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::<Aes256Gcm>::from(nonce_bytes);
        let ct = cipher.encrypt(&nonce, plaintext.as_bytes()).expect("legacy encrypt");
        let mut combined = nonce.to_vec();
        combined.extend_from_slice(&ct);
        base64::engine::general_purpose::STANDARD.encode(combined)
    }

    #[test]
    fn new_format_roundtrip() {
        let key = derive_key("strong-master-password");
        let plain = "smtp-secret-password-123";
        let enc = encrypt_field(&key, plain).unwrap();
        let raw = base64::engine::general_purpose::STANDARD.decode(&enc).unwrap();
        assert!(
            raw.starts_with(&FIELD_MAGIC_V1),
            "new ciphertext must carry the magic prefix"
        );
        let dec = decrypt_field(&key, &enc).unwrap();
        assert_eq!(plain, dec);
    }

    #[test]
    fn decrypts_legacy_sha256_format() {
        let key = derive_key("legacy-master-password");
        let enc = legacy_encrypt(&key, "legacy-secret");
        // New code must still decrypt the old, unsalted format for migration.
        assert_eq!(decrypt_field(&key, &enc).unwrap(), "legacy-secret");
    }

    #[test]
    fn wrong_key_fails() {
        let key = derive_key("correct-master-password");
        let enc = encrypt_field(&key, "secret").unwrap();
        let wrong = derive_key("wrong-master-password");
        assert!(decrypt_field(&wrong, &enc).is_err());
    }

    #[test]
    fn distinct_salts_produce_distinct_ciphertexts() {
        let key = derive_key("strong-master-password");
        let a = encrypt_field(&key, "same").unwrap();
        let b = encrypt_field(&key, "same").unwrap();
        assert_ne!(a, b, "random salt+nonce must randomise ciphertexts");
    }

    #[test]
    fn master_key_enforces_min_length() {
        assert_eq!(MASTER_KEY_MIN_LEN, 32, "BUG-2: MASTER_KEY floor must be 32");

        let too_short = "a".repeat(MASTER_KEY_MIN_LEN - 1);
        assert!(
            master_key_from(Some(&too_short)).is_err(),
            "a 31-char MASTER_KEY must be rejected"
        );

        let at_min = "a".repeat(MASTER_KEY_MIN_LEN);
        assert!(
            master_key_from(Some(&at_min)).is_ok(),
            "a 32-char MASTER_KEY must be accepted"
        );

        assert!(master_key_from(None).is_err(), "an unset MASTER_KEY must be rejected");
    }

    /// T17 (B11, routed from the B01 review): the fire-drill `MASTER_KEY` and
    /// every spelling of the placeholder markers are refused, while a random
    /// value of the required length is still accepted.
    #[test]
    fn master_key_rejects_placeholders() {
        for placeholder in [
            // The literal the fire-drill compose profile shipped through 79a1778.
            "firedrill-master-key-not-for-prod-please-change-32c",
            "Xk9$mP2vLq7w-NOT_FOR_PROD-Zr4nTb8yEc3jHu6sAd0F",
            "Xk9$mP2vLq7w not for prod Zr4nTb8yEc3jHu6sAd0F",
            "Xk9$mP2vLq7w-change me-Zr4nTb8yEc3jHu6sAd0F1234",
            "Xk9$mP2vLq7w.Change.Me.Zr4nTb8yEc3jHu6sAd0F1234",
            "change-me-in-production-with-a-long-random-secret",
        ] {
            assert!(
                is_placeholder_secret(placeholder),
                "must be a placeholder: {placeholder}"
            );
            let err = master_key_from(Some(placeholder)).expect_err("a placeholder MASTER_KEY must be refused");
            let msg = err.to_string();
            assert!(msg.contains("placeholder"), "{msg}");
            assert!(
                msg.contains("re-entered"),
                "the refusal must tell the operator what happens to data already encrypted: {msg}"
            );
        }

        let random = "Xk9$mP2vLq7wZr4nTb8yEc3jHu6sAd0F";
        assert!(!is_placeholder_secret(random));
        assert!(
            master_key_from(Some(random)).is_ok(),
            "a random 32-character value is accepted"
        );
    }
}
