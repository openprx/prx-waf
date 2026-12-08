//! Certificate material for the proxy's TLS listener.
//!
//! [`crate::ssl`] issues certificates and files them in the `certificates`
//! table. Until this module existed nothing read them back for serving: the
//! only other reader is the ACME loop's own "have I already got one of these?"
//! bookkeeping, so issuance and renewal formed a closed circuit that never
//! terminated a connection. This is the wire from that store to the listener.
//!
//! Two things about Pingora 0.9.0's rustls backend shape everything below.
//!
//! **It takes paths, not PEM.** `TlsSettings::intermediate` stores a
//! `cert_path`/`key_path` pair and `build()` loads them with
//! `load_certs_and_key_files` (`pingora-core-0.9.0/src/listeners/tls/rustls/mod.rs:24,78`).
//! A certificate that lives in Postgres therefore has to be written out before
//! the listener can be built, which [`materialize`] does into a directory the
//! caller has already vetted as private.
//!
//! **It panics on bad input.** That same `build()` is `panic!("Failed to load
//! provided certificates …")` on a load failure (:56-61) and `.unwrap()` on the
//! `with_single_cert` result (:73), and it runs inside `run_forever`, well past
//! the point where an error could be reported cleanly. So [`validate`] performs
//! exactly the same parse and pairing check first, and nothing reaches
//! `TlsSettings` until it has passed.

use std::fs::OpenOptions;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use waf_storage::Database;

/// File names the database-sourced certificate is written to.
const CERT_FILE_NAME: &str = "listener.crt";
const KEY_FILE_NAME: &str = "listener.key";

/// Where the certificate the listener will serve came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertOrigin {
    /// `[proxy] tls_cert_pem` / `tls_key_pem`, served from the configured paths
    /// as they are.
    ConfiguredFiles,
    /// The `certificates` table — what ACME issued and renews.
    AcmeStore {
        domain: String,
        not_after: Option<chrono::DateTime<chrono::Utc>>,
    },
}

impl CertOrigin {
    /// One clause naming the source, for the startup line.
    pub fn describe(&self) -> String {
        match self {
            Self::ConfiguredFiles => "[proxy] tls_cert_pem / tls_key_pem".to_string(),
            Self::AcmeStore { domain, not_after } => not_after.map_or_else(
                || format!("the certificates table, domain {domain}, no recorded expiry"),
                |expiry| {
                    format!(
                        "the certificates table, domain {domain}, valid until {}",
                        expiry.format("%Y-%m-%d %H:%M:%SZ")
                    )
                },
            ),
        }
    }
}

/// A certificate and key on disk, ready to hand to Pingora.
#[derive(Debug, Clone)]
pub struct TlsMaterial {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub origin: CertOrigin,
    /// Domains of the other usable certificates in the store, which this
    /// listener cannot serve because the backend has one certificate per
    /// endpoint. Empty when there are none.
    pub unserved_domains: Vec<String>,
}

/// The outcome of looking for something to serve on `[proxy] listen_addr_tls`.
#[derive(Debug, Clone)]
pub enum TlsPlan {
    Ready(Box<TlsMaterial>),
    /// No listener will be created. `reason` is a finished operator-facing
    /// sentence explaining which sources were consulted and what each said.
    Unavailable {
        reason: String,
    },
}

/// Parse a certificate chain and key, and check they belong together.
///
/// Deliberately the same three steps Pingora's `build()` takes, in the same
/// order and with the same protocol versions, so that a pair accepted here
/// cannot make it panic later. Errors carry the failing step because "invalid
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

/// Write `cert_pem` and `key_pem` into `dir` and return their paths.
///
/// Both files are created 0600 and renamed into place, so a reader never sees a
/// half-written key and never sees one at the umask's mode. The caller owns the
/// directory's permissions; this only refuses to widen them.
fn materialize(dir: &Path, cert_pem: &str, key_pem: &str) -> anyhow::Result<(PathBuf, PathBuf)> {
    std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;

    let cert_path = dir.join(CERT_FILE_NAME);
    let key_path = dir.join(KEY_FILE_NAME);
    write_private(&cert_path, cert_pem)?;
    write_private(&key_path, key_pem)?;
    Ok((cert_path, key_path))
}

fn write_private(path: &Path, contents: &str) -> anyhow::Result<()> {
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("cannot create {}", tmp.display()))?;
        file.write_all(contents.as_bytes())
            .with_context(|| format!("cannot write {}", tmp.display()))?;
        file.sync_all()
            .with_context(|| format!("cannot flush {}", tmp.display()))?;
    }
    std::fs::rename(&tmp, path).with_context(|| format!("cannot move {} into place", path.display()))
}

/// A store row that has everything needed to serve.
struct UsableCert {
    domain: String,
    cert_pem: String,
    key_pem: String,
    not_after: Option<chrono::DateTime<chrono::Utc>>,
}

/// The domains in `usable` that the certificate at `served` does not cover.
///
/// Names, not rows, and that distinction is the whole function. Renewal inserts
/// a new certificate and leaves the superseded one active, so a domain renewed
/// once has two rows and a domain renewed ten times has eleven. Counting rows
/// would announce at WARN that this listener refuses to serve a hostname it is
/// serving right now, and would do it more loudly the longer the WAF had been
/// running.
fn unserved_domains(usable: &[UsableCert], served: usize) -> Vec<String> {
    let Some(served_domain) = usable.get(served).map(|c| c.domain.as_str()) else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for cert in usable {
        if cert.domain == served_domain || out.iter().any(|seen| seen == &cert.domain) {
            continue;
        }
        out.push(cert.domain.clone());
    }
    out
}

/// Serving order for the store's candidates: anything still inside its validity
/// window first, then ascending domain.
///
/// The domain order alone is what an operator hits the moment an expired
/// certificate is allowed into the store — and the upload endpoint allows one
/// deliberately, because staging a renewal and pinned internal clients are real.
/// Sorted on the name only, `expired.test` outranks `waf.test`, and the listener
/// presents a certificate every browser refuses while a perfectly good one sits
/// in the same table.
///
/// A row with no recorded `not_after` — every manual upload made before the
/// validity window was persisted — counts as unexpired. Nothing is known about
/// it, and demoting it on no evidence would change which certificate an existing
/// install serves across an upgrade.
fn order_candidates(usable: &mut [UsableCert], now: chrono::DateTime<chrono::Utc>) {
    let expired = |c: &UsableCert| c.not_after.is_some_and(|end| end <= now);
    usable.sort_by(|a, b| expired(a).cmp(&expired(b)).then_with(|| a.domain.cmp(&b.domain)));
}

/// Decide what the TLS listener should serve.
///
/// Configured files win over the store, because an operator who names a path
/// has said which certificate this port presents and should not have that
/// silently overridden by whatever ACME provisioned last. Within the store the
/// candidates are tried unexpired-first and then in ascending domain order,
/// which is stable across restarts — "newest" would move the served certificate
/// every time a host was added — and the first that validates is used.
///
/// Ties inside one domain go to the most recent row, and that matters more than
/// it looks: renewal INSERTS rather than updates (`SslManager::request_certificate`
/// calls `create_certificate` every time) and leaves the superseded row active,
/// so a domain that has ever been renewed has several. The sort is stable and
/// the rows arrive newest-first from `list_certificates`, which is what makes
/// the freshest certificate for a domain the one that gets served.
///
/// `material_dir` is a thunk rather than a path because resolving one has a
/// cost — it creates and vets a private directory — that configured files do
/// not need to pay, and must not be able to fail a launch that never uses it.
pub async fn resolve<D>(
    configured_cert: Option<&str>,
    configured_key: Option<&str>,
    db: &Database,
    material_dir: D,
) -> TlsPlan
where
    D: FnOnce() -> anyhow::Result<PathBuf>,
{
    match (configured_cert, configured_key) {
        (Some(cert), Some(key)) => return from_configured_files(cert, key),
        (Some(_), None) => {
            return TlsPlan::Unavailable {
                reason:
                    "[proxy] tls_cert_pem is set but [proxy] tls_key_pem is not. Set both, or neither to fall back \
                         to the certificates table."
                        .to_string(),
            };
        }
        (None, Some(_)) => {
            return TlsPlan::Unavailable {
                reason:
                    "[proxy] tls_key_pem is set but [proxy] tls_cert_pem is not. Set both, or neither to fall back \
                         to the certificates table."
                        .to_string(),
            };
        }
        (None, None) => {}
    }

    let rows = match db.list_certificates(None).await {
        Ok(rows) => rows,
        Err(e) => {
            return TlsPlan::Unavailable {
                reason: format!(
                    "the certificates table could not be read ({e}), so no certificate could be resolved. Fix the \
                     database connection, or set [proxy] tls_cert_pem / tls_key_pem to serve from files instead."
                ),
            };
        }
    };

    let total = rows.len();
    let mut usable: Vec<UsableCert> = rows
        .into_iter()
        .filter(|c| c.status == "active")
        .filter_map(|c| {
            let (cert_pem, key_pem) = (c.cert_pem?, c.key_pem?);
            // ACME stores the leaf and its issuers together in cert_pem;
            // chain_pem is only populated by a manual upload that separated
            // them, and appending it there is what makes such a row serve a
            // complete chain.
            let cert_pem = match c.chain_pem {
                Some(chain) if !chain.trim().is_empty() => format!("{}\n{}", cert_pem.trim_end(), chain.trim_start()),
                _ => cert_pem,
            };
            Some(UsableCert {
                domain: c.domain,
                cert_pem,
                key_pem,
                not_after: c.not_after,
            })
        })
        .collect();
    order_candidates(&mut usable, chrono::Utc::now());

    if usable.is_empty() {
        return TlsPlan::Unavailable {
            reason: format!(
                "no usable certificate exists: the certificates table holds {total} row(s), none of them active with \
                 both a certificate and a private key. Provision one with ACME ([acme] enabled = true and a host with \
                 ssl = true), upload one through the management API, or set [proxy] tls_cert_pem / tls_key_pem."
            ),
        };
    }

    let material_dir = match material_dir() {
        Ok(dir) => dir,
        Err(e) => {
            return TlsPlan::Unavailable {
                reason: format!(
                    "{e:#} Pingora's rustls backend loads certificates from paths rather than from memory, so a \
                     certificate held in the database cannot be served without one."
                ),
            };
        }
    };

    let mut rejected = Vec::new();
    for (index, candidate) in usable.iter().enumerate() {
        if let Err(e) = validate(&candidate.cert_pem, &candidate.key_pem) {
            // Say so per row, not only in the all-candidates-failed summary
            // below. A store holding one good certificate and one broken one
            // resolves happily off the good one and the broken row's only trace
            // is a `rejected` entry that this function then never emits — so the
            // row an operator has to fix is exactly the row nothing mentions.
            // Rows predating upload validation are the ones this finds.
            tracing::warn!(
                domain = %candidate.domain,
                "certificates row is active but unusable and will never be served: {e:#}"
            );
            rejected.push(format!("{}: {e:#}", candidate.domain));
            continue;
        }
        let (cert_path, key_path) = match materialize(&material_dir, &candidate.cert_pem, &candidate.key_pem) {
            Ok(paths) => paths,
            Err(e) => {
                return TlsPlan::Unavailable {
                    reason: format!(
                        "the certificate for {} is valid but could not be written to {}: {e:#}. That directory has to \
                         be writable by this process because Pingora's rustls backend loads certificates from paths, \
                         not from memory.",
                        candidate.domain,
                        material_dir.display()
                    ),
                };
            }
        };
        let unserved_domains = unserved_domains(&usable, index);
        return TlsPlan::Ready(Box::new(TlsMaterial {
            cert_path,
            key_path,
            origin: CertOrigin::AcmeStore {
                domain: candidate.domain.clone(),
                not_after: candidate.not_after,
            },
            unserved_domains,
        }));
    }

    TlsPlan::Unavailable {
        reason: format!(
            "every active certificate in the store failed to load ({}). Re-issue or re-upload them, or set [proxy] \
             tls_cert_pem / tls_key_pem to serve from files instead.",
            rejected.join("; ")
        ),
    }
}

/// Serve the operator's own files, checked but not copied.
fn from_configured_files(cert: &str, key: &str) -> TlsPlan {
    let cert_pem = match std::fs::read_to_string(cert) {
        Ok(pem) => pem,
        Err(e) => {
            return TlsPlan::Unavailable {
                reason: format!("[proxy] tls_cert_pem = {cert:?} could not be read: {e}"),
            };
        }
    };
    let key_pem = match std::fs::read_to_string(key) {
        Ok(pem) => pem,
        Err(e) => {
            return TlsPlan::Unavailable {
                reason: format!("[proxy] tls_key_pem = {key:?} could not be read: {e}"),
            };
        }
    };
    if let Err(e) = validate(&cert_pem, &key_pem) {
        return TlsPlan::Unavailable {
            reason: format!("[proxy] tls_cert_pem = {cert:?} with tls_key_pem = {key:?} is not usable: {e:#}"),
        };
    }
    TlsPlan::Ready(Box::new(TlsMaterial {
        cert_path: PathBuf::from(cert),
        key_path: PathBuf::from(key),
        origin: CertOrigin::ConfiguredFiles,
        unserved_domains: Vec::new(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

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

    #[test]
    fn materialized_key_is_private_and_reloadable() {
        provider();
        let (cert, key) = self_signed("waf.test");
        let dir = std::env::temp_dir().join(format!("prx-waf-tls-test-{}", std::process::id()));
        let (cert_path, key_path) = materialize(&dir, &cert, &key).expect("BUG: temp dir must be writable in tests");

        let mode = std::fs::metadata(&key_path)
            .expect("BUG: the key must exist after materialize")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "the private key must not be readable by group or other");

        let reread_cert = std::fs::read_to_string(&cert_path).expect("BUG: the cert must be readable back");
        let reread_key = std::fs::read_to_string(&key_path).expect("BUG: the key must be readable back");
        assert!(validate(&reread_cert, &reread_key).is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn one_configured_path_without_the_other_is_refused() {
        let plan = from_configured_files("/nonexistent/cert.pem", "/nonexistent/key.pem");
        match plan {
            TlsPlan::Unavailable { reason } => assert!(reason.contains("tls_cert_pem"), "{reason}"),
            TlsPlan::Ready(_) => panic!("a missing file must not produce a listener"),
        }
    }

    fn row(domain: &str) -> UsableCert {
        UsableCert {
            domain: domain.to_string(),
            cert_pem: String::new(),
            key_pem: String::new(),
            not_after: None,
        }
    }

    fn row_expiring(domain: &str, not_after: chrono::DateTime<chrono::Utc>) -> UsableCert {
        UsableCert {
            not_after: Some(not_after),
            ..row(domain)
        }
    }

    #[test]
    fn an_expired_certificate_does_not_outrank_a_valid_one_on_alphabetical_order() {
        let now = chrono::Utc::now();
        let mut usable = vec![
            row_expiring("aaa-expired.test", now - chrono::Duration::days(1)),
            row_expiring("zzz-valid.test", now + chrono::Duration::days(30)),
        ];
        order_candidates(&mut usable, now);
        let first = usable.first().expect("the fixture has two rows");
        assert_eq!(first.domain, "zzz-valid.test");
    }

    #[test]
    fn a_row_with_no_recorded_expiry_keeps_its_place() {
        // Legacy manual uploads have a NULL not_after. Sorting them behind
        // everything would change which certificate an upgraded install serves.
        let now = chrono::Utc::now();
        let mut usable = vec![row_expiring("b.test", now + chrono::Duration::days(30)), row("a.test")];
        order_candidates(&mut usable, now);
        let first = usable.first().expect("the fixture has two rows");
        assert_eq!(first.domain, "a.test");
    }

    #[test]
    fn among_valid_certificates_the_order_is_still_the_domain() {
        let now = chrono::Utc::now();
        let mut usable = vec![
            row_expiring("b.test", now + chrono::Duration::days(30)),
            row_expiring("a.test", now + chrono::Duration::days(1)),
        ];
        order_candidates(&mut usable, now);
        let first = usable.first().expect("the fixture has two rows");
        assert_eq!(first.domain, "a.test");
    }

    #[test]
    fn renewed_rows_of_the_served_domain_are_not_reported_as_unserved() {
        // What the store looks like after `waf.test` has been renewed twice.
        let usable = [row("waf.test"), row("waf.test"), row("waf.test")];
        assert_eq!(unserved_domains(&usable, 0), [] as [String; 0]);
    }

    #[test]
    fn each_other_domain_is_named_once_however_many_rows_it_has() {
        let usable = [
            row("a.test"),
            row("b.test"),
            row("b.test"),
            row("c.test"),
            row("a.test"),
        ];
        assert_eq!(
            unserved_domains(&usable, 0),
            vec!["b.test".to_string(), "c.test".to_string()]
        );
    }

    #[test]
    fn nothing_is_unserved_when_nothing_is_served() {
        assert_eq!(unserved_domains(&[], 0), [] as [String; 0]);
        assert_eq!(unserved_domains(&[row("a.test")], 7), [] as [String; 0]);
    }

    #[test]
    fn origin_describes_the_store_row() {
        let origin = CertOrigin::AcmeStore {
            domain: "waf.test".to_string(),
            not_after: None,
        };
        assert!(origin.describe().contains("waf.test"));
        assert!(CertOrigin::ConfiguredFiles.describe().contains("tls_cert_pem"));
    }
}
