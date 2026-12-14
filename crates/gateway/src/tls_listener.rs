//! Checks a certificate and key must pass before anything serves them.
//!
//! [`validate`] answers "can this pair be served at all" — the chain parses,
//! the key parses, and the key is the leaf's — with the same protocol versions
//! the listeners run. [`inspect`] answers "what is it": the validity window and
//! the names on the leaf. The admin API's upload, ACME issuance and the
//! certificate index ([`crate::cert_index`]) all run them, so a certificate is
//! judged the same way wherever it enters.

use anyhow::{Context as _, bail};

/// Parse a certificate chain and key, and check they belong together.
///
/// The same three steps rustls takes when a server is given one certificate,
/// in the same order and with the TLS 1.2 and 1.3 the listeners run. Errors
/// carry the failing step because "invalid
/// certificate" alone does not distinguish a truncated PEM from a key that
/// belongs to a different certificate.
pub fn validate(cert_pem: &str, key_pem: &str) -> anyhow::Result<()> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use rustls_pki_types::pem::PemObject as _;

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<_, _>>()
        .context("the certificate PEM does not parse")?;
    if certs.is_empty() {
        bail!("the certificate PEM holds no CERTIFICATE block");
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).context("the private key PEM does not parse")?;

    rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("the certificate and the private key are not a pair")?;
    Ok(())
}

/// What a certificate says about itself: the identity it claims and the window
/// it claims it for.
///
/// The `certificates` table has columns for all four and, for a manual upload,
/// has never held any of them — `create_certificate` inserts the PEM and leaves
/// `not_before` / `not_after` / `issuer` / `subject` NULL. That is not cosmetic:
/// `list_certificates_due_renewal` and `list_certificates_expiring_within` both
/// filter on `not_after IS NOT NULL`, so an uploaded certificate is invisible to
/// the renewal worklist and to the expiry alert — the one certificate class that
/// most needs the alert, because nothing else is going to renew it.
#[derive(Debug, Clone)]
pub struct CertificateFacts {
    pub not_before: chrono::DateTime<chrono::Utc>,
    pub not_after: chrono::DateTime<chrono::Utc>,
    pub issuer: String,
    pub subject: String,
}

/// Read the validity window and the names out of the leaf of a PEM chain.
///
/// Separate from [`validate`] and deliberately not folded into it: `validate`
/// answers "can this be served at all", which is the question whose wrong answer
/// makes Pingora panic, and it must keep answering only that. This answers "what
/// is it", which nothing on the serving path needs and which the store does.
pub fn inspect(cert_pem: &str) -> anyhow::Result<CertificateFacts> {
    use rustls::pki_types::CertificateDer;
    use rustls_pki_types::pem::PemObject as _;
    use x509_parser::prelude::{FromDer as _, X509Certificate};

    let leaf: CertificateDer<'static> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .next()
        .transpose()
        .context("the certificate PEM does not parse")?
        .ok_or_else(|| anyhow::anyhow!("the certificate PEM holds no CERTIFICATE block"))?;

    let (_, leaf) = X509Certificate::from_der(leaf.as_ref()).context("the leaf certificate is not valid X.509 DER")?;
    let validity = leaf.validity();
    let not_before = chrono::DateTime::from_timestamp(validity.not_before.timestamp(), 0)
        .context("the certificate's notBefore is not a representable instant")?;
    let not_after = chrono::DateTime::from_timestamp(validity.not_after.timestamp(), 0)
        .context("the certificate's notAfter is not a representable instant")?;
    Ok(CertificateFacts {
        not_before,
        not_after,
        issuer: leaf.issuer().to_string(),
        subject: leaf.subject().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider() {
        // Returns Err once a provider is installed; every test needs one and
        // only the first call can win.
        let _ = rustls::crypto::ring::default_provider().install_default();
    }

    fn self_signed(domain: &str) -> (String, String) {
        let key_pair = rcgen::KeyPair::generate().expect("BUG: key generation must succeed in tests");
        let params =
            rcgen::CertificateParams::new(vec![domain.to_string()]).expect("BUG: SAN list must be valid in tests");
        let cert = params
            .self_signed(&key_pair)
            .expect("BUG: self-signing must succeed in tests");
        (cert.pem(), key_pair.serialize_pem())
    }

    #[test]
    fn accepts_a_matching_pair() {
        provider();
        let (cert, key) = self_signed("waf.test");
        assert!(validate(&cert, &key).is_ok());
    }

    #[test]
    fn rejects_a_key_from_a_different_certificate() {
        provider();
        let (cert, _) = self_signed("waf.test");
        let (_, other_key) = self_signed("other.test");
        let err = validate(&cert, &other_key).expect_err("a mismatched pair must not validate");
        assert!(format!("{err:#}").contains("not a pair"), "{err:#}");
    }

    #[test]
    fn rejects_pem_without_a_certificate() {
        provider();
        let (_, key) = self_signed("waf.test");
        let err = validate("not a certificate", &key).expect_err("garbage must not validate");
        assert!(format!("{err:#}").contains("no CERTIFICATE block"), "{err:#}");
    }

    #[test]
    fn inspect_reads_the_leafs_window_and_names() {
        provider();
        let (cert, _) = self_signed("waf.test");
        let facts = inspect(&cert).expect("a self-signed certificate must be inspectable");
        let now = chrono::Utc::now();
        assert!(facts.not_before <= now, "{:?}", facts.not_before);
        assert!(facts.not_after > now, "{:?}", facts.not_after);
        assert_eq!(facts.issuer, facts.subject, "a self-signed leaf issues itself");
    }

    #[test]
    fn inspect_refuses_text_that_is_not_a_certificate() {
        provider();
        // Well-formed base64 between the markers, so the PEM layer is happy and
        // the failure has to come from the DER decode. That distinction is the
        // reason the two steps report separately.
        let err = inspect("-----BEGIN CERTIFICATE-----\nbm9wZQ==\n-----END CERTIFICATE-----")
            .expect_err("garbage inside the markers must not inspect");
        assert!(format!("{err:#}").contains("X.509 DER"), "{err:#}");
    }

    #[test]
    fn inspect_refuses_an_empty_chain() {
        provider();
        let err = inspect("").expect_err("an empty PEM must not inspect");
        assert!(format!("{err:#}").contains("no CERTIFICATE block"), "{err:#}");
    }
}
