//! Certificate selection by SNI, and live certificate updates.
//!
//! One [`CertStore`] serves every TLS listener of the process: the Pingora
//! endpoint on `[proxy] listen_addr_tls` (HTTP/1.1 and HTTP/2 by ALPN) and the
//! QUIC endpoint on `[http3] listen_addr`. Both hand rustls the store as their
//! [`ResolvesServerCert`], so a client sees the same certificate for the same
//! name whichever protocol it speaks, and a change reaches both at once.
//!
//! # Sources
//!
//! A certificate comes from one of four places ([`SourceKind`]):
//!
//! - `[proxy] tls_cert_pem` / `tls_key_pem` and `[http3] cert_pem` / `key_pem`,
//!   the configured files;
//! - a site's `cert_file` / `key_file` (a `[[hosts]]` entry or a database
//!   site), bound to that site's host name;
//! - the `certificates` table, which ACME issues and renews into and the admin
//!   API uploads into.
//!
//! # Selection policy
//!
//! Each certificate is indexed under the DNS names its leaf covers (the
//! subjectAltName DNS entries; the common name when there are none) and, for a
//! site's own files, under the site's host name as well. A client's SNI is
//! looked up, ASCII case aside and without a trailing dot:
//!
//! 1. an exact name;
//! 2. else a wildcard one label up (`*.example.com` covers `a.example.com`,
//!    not `example.com` and not `a.b.example.com`, as RFC 6125 section 6.4.3
//!    has a client check it);
//! 3. else the default certificate, which is also what a client that sends no
//!    SNI gets.
//!
//! When several certificates cover one name, the first of these wins: one
//! that has not expired, then one from configured files over one from the
//! `certificates` table, then the one that expires last (so a renewal replaces
//! the certificate it renews as soon as it is stored), then source order and
//! source id, which makes the choice stable.
//!
//! The default certificate is `[proxy] tls_cert_pem`, else `[http3] cert_pem`,
//! else, among the certificates that win a name of their own, the one that
//! sorts first by (expired, configured over table, first name). A certificate
//! a renewal replaced therefore stops being served altogether rather than
//! living on as the default.
//!
//! # Live updates
//!
//! [`CertReloader`] gathers every source again on a timer (`[proxy]
//! tls_reload_interval_secs`), after an ACME issuance or renewal, and after an
//! admin API certificate or site write. A source whose bytes did not change is
//! not parsed again; the index is rebuilt and swapped in one step only when
//! something changed. A source whose new material does not load (a PEM that
//! does not parse, a key that is not the certificate's, a file that cannot be
//! read) keeps serving the certificate it last loaded, and the failure is
//! logged at ERROR once per distinct failure. While the database cannot be
//! read, the certificates loaded from it keep serving.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use parking_lot::RwLock;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use sha2::{Digest as _, Sha256};
use tracing::{error, info, warn};
use waf_storage::Database;

use crate::router::HostRouter;

/// Largest certificate or key file read from disk. A PEM chain is a few
/// kilobytes; anything far beyond that is not a certificate, and reading it
/// whole on every poll would be the cost of a typo.
const MAX_PEM_FILE_BYTES: u64 = 1024 * 1024;

// ─── Sources ────────────────────────────────────────────────────────────────

/// Where a certificate came from. The order of the variants is the source
/// order used to break ties.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SourceKind {
    /// `[proxy] tls_cert_pem` / `tls_key_pem`.
    ProxyFiles,
    /// `[http3] cert_pem` / `key_pem`.
    Http3Files,
    /// A site's `cert_file` / `key_file`.
    SiteFiles,
    /// A row of the `certificates` table (ACME or an upload).
    Store,
    /// A certificate the cluster Main serves, synced to this node (B08).
    Cluster,
}

impl SourceKind {
    /// The label used in logs and in the `source` metric label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::ProxyFiles => "proxy_files",
            Self::Http3Files => "http3_files",
            Self::SiteFiles => "site_files",
            Self::Store => "certificates_table",
            Self::Cluster => "cluster",
        }
    }

    /// Configured files rank above the table.
    const fn is_configured(self) -> bool {
        !matches!(self, Self::Store | Self::Cluster)
    }
}

/// One certificate and key to consider, before it is parsed.
#[derive(Debug, Clone)]
pub struct CertCandidate {
    /// Stable identity of the source across reloads: `proxy`, `http3`,
    /// `site:<code>` or `store:<row id>`. A source that fails to load keeps
    /// serving what it last loaded under this id.
    pub id: String,
    pub kind: SourceKind,
    /// Names the certificate is served for beyond the names it covers: a
    /// site's host name for the site's own files. Empty for every other source.
    pub bind: Vec<String>,
    /// The PEM chain (leaf first) and the PEM key, or why they could not be
    /// read.
    pub material: Result<(String, String), String>,
    /// Whether an operator explicitly pinned this certificate as preferred for its domain.
    pub pinned: bool,
}

impl CertCandidate {
    /// What identifies this candidate's input: the PEM bytes, bound names, and
    /// pinned status. Unchanged input is not parsed again.
    fn digest(&self) -> Option<[u8; 32]> {
        let (cert, key) = self.material.as_ref().ok()?;
        let mut hasher = Sha256::new();
        hasher.update(cert.as_bytes());
        hasher.update([0]);
        hasher.update(key.as_bytes());
        hasher.update([u8::from(self.pinned)]);
        for name in &self.bind {
            hasher.update([0]);
            hasher.update(name.as_bytes());
        }
        Some(hasher.finalize().into())
    }
}

/// Everything a reload found.
#[derive(Debug, Default)]
pub struct Gathered {
    pub candidates: Vec<CertCandidate>,
    /// The `certificates` table could not be read this time. The certificates
    /// already loaded from it are kept rather than dropped.
    pub store_unavailable: Option<String>,
}

// ─── A loaded certificate ───────────────────────────────────────────────────

/// A certificate that parsed, paired with its key, and can be served.
#[derive(Debug)]
pub struct ServedCert {
    pub id: String,
    pub kind: SourceKind,
    /// The DNS names the leaf covers, lower case, wildcards as `*.name`.
    pub covers: Vec<String>,
    /// Names bound by the source (a site's host), lower case.
    pub bound: Vec<String>,
    pub not_after: DateTime<Utc>,
    /// Operator-pinned certificate takes precedence over unpinned certificates covering the same name.
    pub pinned: bool,
    digest: [u8; 32],
    key: Arc<CertifiedKey>,
}

impl ServedCert {
    /// The name this certificate is reported under: the first bound name,
    /// else the first name it covers, else its source id.
    pub fn primary_name(&self) -> &str {
        self.bound
            .first()
            .or_else(|| self.covers.first())
            .map_or(self.id.as_str(), String::as_str)
    }

    fn is_expired(&self, now: DateTime<Utc>) -> bool {
        self.not_after <= now
    }

    /// The names this certificate is indexed under.
    fn index_names(&self) -> impl Iterator<Item = &str> {
        self.bound.iter().chain(self.covers.iter()).map(String::as_str)
    }

    /// Whether the leaf covers `name` (exactly or by a one-label wildcard).
    fn covers_name(&self, name: &str) -> bool {
        self.covers.iter().any(|c| {
            c == name
                || c.strip_prefix("*.")
                    .is_some_and(|parent| name.split_once('.').is_some_and(|(_, rest)| rest == parent))
        })
    }
}

/// A name as it is compared: ASCII lower case, no trailing dot.
pub fn normalize_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Parse and pair a candidate's material.
fn load(candidate: &CertCandidate, digest: [u8; 32]) -> Result<ServedCert, String> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use rustls_pki_types::pem::PemObject as _;

    let (cert_pem, key_pem) = candidate.material.as_ref().map_err(Clone::clone)?;
    // The same checks, in the same order, the upload endpoint applies.
    crate::tls_listener::validate(cert_pem, key_pem).map_err(|e| format!("{e:#}"))?;
    let facts = crate::tls_listener::inspect(cert_pem).map_err(|e| format!("{e:#}"))?;

    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|e| format!("the certificate PEM does not parse: {e}"))?;
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|e| format!("the private key PEM does not parse: {e}"))?;
    let provider = rustls::crypto::ring::default_provider();
    let certified = CertifiedKey::from_der(chain, key, &provider)
        .map_err(|e| format!("the certificate and the private key are not a pair: {e}"))?;

    let covers = leaf_names(cert_pem)?;
    let bound: Vec<String> = candidate
        .bind
        .iter()
        .map(|n| normalize_name(n))
        .filter(|n| !n.is_empty())
        .collect();
    if covers.is_empty() && bound.is_empty() {
        return Err("the certificate names no DNS name (no subjectAltName DNS entry and no common name)".to_owned());
    }
    let served = ServedCert {
        id: candidate.id.clone(),
        kind: candidate.kind,
        covers,
        bound,
        not_after: facts.not_after,
        pinned: candidate.pinned,
        digest,
        key: Arc::new(certified),
    };
    for name in &served.bound {
        if !served.covers_name(name) {
            warn!(
                source = %served.id,
                name = %name,
                "the certificate is bound to a name it does not cover; clients asking for that name will reject it"
            );
        }
    }
    Ok(served)
}

/// Add `raw`, normalized, to `names` unless it is empty or already there.
fn push_name(names: &mut Vec<String>, raw: &str) {
    let name = normalize_name(raw);
    if !name.is_empty() && !names.contains(&name) {
        names.push(name);
    }
}

/// The DNS names the leaf of a PEM chain covers: its subjectAltName DNS
/// entries, else its common name. Lower case, deduplicated, in order.
fn leaf_names(cert_pem: &str) -> Result<Vec<String>, String> {
    use rustls::pki_types::CertificateDer;
    use rustls_pki_types::pem::PemObject as _;
    use x509_parser::prelude::{FromDer as _, GeneralName, X509Certificate};

    let leaf: CertificateDer<'static> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .next()
        .transpose()
        .map_err(|e| format!("the certificate PEM does not parse: {e}"))?
        .ok_or_else(|| "the certificate PEM holds no CERTIFICATE block".to_owned())?;
    let (_, leaf) = X509Certificate::from_der(leaf.as_ref())
        .map_err(|e| format!("the leaf certificate is not valid X.509 DER: {e}"))?;

    let mut names: Vec<String> = Vec::new();
    if let Ok(Some(san)) = leaf.subject_alternative_name() {
        for general in &san.value.general_names {
            if let GeneralName::DNSName(dns) = general {
                push_name(&mut names, dns);
            }
        }
    }
    if names.is_empty() {
        for cn in leaf.subject().iter_common_name() {
            if let Ok(cn) = cn.as_str() {
                push_name(&mut names, cn);
            }
        }
    }
    Ok(names)
}

// ─── The index ──────────────────────────────────────────────────────────────

/// Name → certificate, built once per change and never edited in place.
#[derive(Debug, Default)]
pub struct CertIndex {
    /// Every certificate that loaded, served or not, in candidate order.
    loaded: Vec<Arc<ServedCert>>,
    exact: HashMap<String, usize>,
    /// `example.com` for a certificate covering `*.example.com`.
    wildcard: HashMap<String, usize>,
    default: Option<usize>,
    /// When the ranking was computed. A certificate that expires later than
    /// this and earlier than now makes the next reload rebuild the index.
    built_at: DateTime<Utc>,
}

/// (expired, not pinned, from the table, latest expiry first, source order, position).
type Rank = (bool, bool, bool, std::cmp::Reverse<DateTime<Utc>>, SourceKind, usize);

/// The ranking key of a certificate for a name it covers; lower wins.
fn rank(cert: &ServedCert, position: usize, now: DateTime<Utc>) -> Rank {
    (
        cert.is_expired(now),
        !cert.pinned,
        !cert.kind.is_configured(),
        std::cmp::Reverse(cert.not_after),
        cert.kind,
        position,
    )
}

impl CertIndex {
    /// Index `loaded` as of `now` (see the module documentation for the
    /// policy).
    pub fn build(loaded: Vec<Arc<ServedCert>>, now: DateTime<Utc>) -> Self {
        let mut exact: HashMap<String, usize> = HashMap::new();
        let mut wildcard: HashMap<String, usize> = HashMap::new();
        for (position, cert) in loaded.iter().enumerate() {
            for name in cert.index_names() {
                let (table, key) = match name.strip_prefix("*.") {
                    Some(parent) if !parent.is_empty() => (&mut wildcard, parent),
                    _ => (&mut exact, name),
                };
                let better = match table.get(key) {
                    Some(&held) => loaded
                        .get(held)
                        .is_none_or(|other| rank(cert, position, now) < rank(other, held, now)),
                    None => true,
                };
                if better {
                    table.insert(key.to_owned(), position);
                }
            }
        }

        let default = loaded
            .iter()
            .position(|c| c.kind == SourceKind::ProxyFiles)
            .or_else(|| loaded.iter().position(|c| c.kind == SourceKind::Http3Files))
            .or_else(|| {
                // Only a certificate that wins a name of its own: a renewed
                // one must not live on as the default.
                exact
                    .values()
                    .chain(wildcard.values())
                    .copied()
                    .filter_map(|position| loaded.get(position).map(|cert| (position, cert)))
                    .min_by(|(pa, a), (pb, b)| {
                        (
                            a.is_expired(now),
                            !a.pinned,
                            !a.kind.is_configured(),
                            a.primary_name(),
                            pa,
                        )
                            .cmp(&(
                                b.is_expired(now),
                                !b.pinned,
                                !b.kind.is_configured(),
                                b.primary_name(),
                                pb,
                            ))
                    })
                    .map(|(position, _)| position)
            });

        Self {
            loaded,
            exact,
            wildcard,
            default,
            built_at: now,
        }
    }

    /// The certificate a client asking for `sni` is served, `None` when the
    /// index is empty.
    pub fn select(&self, sni: Option<&str>) -> Option<&Arc<ServedCert>> {
        if let Some(sni) = sni {
            let name = normalize_name(sni);
            let position = self.exact.get(&name).copied().or_else(|| {
                name.split_once('.')
                    .and_then(|(_, parent)| self.wildcard.get(parent).copied())
            });
            if let Some(cert) = position.and_then(|p| self.loaded.get(p)) {
                return Some(cert);
            }
        }
        self.default_cert()
    }

    /// The certificate served without SNI or for a name nothing covers.
    pub fn default_cert(&self) -> Option<&Arc<ServedCert>> {
        self.default.and_then(|p| self.loaded.get(p))
    }

    /// Every certificate some name (or the default) selects, once each, in
    /// candidate order. A certificate every one of whose names a better one
    /// took (a renewed one, say) is loaded but not served.
    pub fn served(&self) -> Vec<&Arc<ServedCert>> {
        let used: HashSet<usize> = self
            .exact
            .values()
            .chain(self.wildcard.values())
            .chain(self.default.iter())
            .copied()
            .collect();
        self.loaded
            .iter()
            .enumerate()
            .filter(|(position, _)| used.contains(position))
            .map(|(_, cert)| cert)
            .collect()
    }

    /// Every certificate that loaded.
    pub fn loaded(&self) -> &[Arc<ServedCert>] {
        &self.loaded
    }

    pub const fn is_empty(&self) -> bool {
        self.loaded.is_empty()
    }

    /// The names served exactly or by wildcard, sorted, for the startup line.
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .exact
            .keys()
            .cloned()
            .chain(self.wildcard.keys().map(|parent| format!("*.{parent}")))
            .collect();
        names.sort_unstable();
        names
    }

    /// Whether a certificate crossed its expiry since the ranking was made.
    fn ranking_is_stale(&self, now: DateTime<Utc>) -> bool {
        self.loaded
            .iter()
            .any(|c| c.not_after > self.built_at && c.not_after <= now)
    }

    /// `(id, digest)` of every loaded certificate, to tell whether a reload
    /// changed anything.
    fn identity(&self) -> Vec<(&str, [u8; 32])> {
        self.loaded.iter().map(|c| (c.id.as_str(), c.digest)).collect()
    }
}

// ─── The store (the resolver) ───────────────────────────────────────────────

/// The live index, shared by every TLS listener and swapped whole.
pub struct CertStore {
    index: RwLock<Arc<CertIndex>>,
}

impl std::fmt::Debug for CertStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let index = self.snapshot();
        f.debug_struct("CertStore")
            .field("loaded", &index.loaded.len())
            .field("names", &(index.exact.len() + index.wildcard.len()))
            .finish()
    }
}

/// What one reload did.
#[derive(Debug, Default, Clone)]
pub struct ReloadReport {
    /// The index was rebuilt and swapped in.
    pub changed: bool,
    /// Certificates loaded and certificates served after the reload.
    pub loaded: usize,
    pub served: usize,
    /// Sources whose new material did not load and that had nothing loaded
    /// before: `(id, reason)`.
    pub rejected: Vec<(String, String)>,
    /// Sources whose new material did not load and that keep serving what
    /// they loaded before: `(id, reason)`.
    pub kept_previous: Vec<(String, String)>,
    /// Why the `certificates` table could not be read, when it could not.
    pub store_unavailable: Option<String>,
}

impl ReloadReport {
    /// Whether the source `id` failed to load in this reload.
    pub fn failed(&self, id: &str) -> Option<&str> {
        self.rejected
            .iter()
            .chain(self.kept_previous.iter())
            .find(|(failed, _)| failed == id)
            .map(|(_, reason)| reason.as_str())
    }
}

impl CertStore {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            index: RwLock::new(Arc::new(CertIndex::default())),
        })
    }

    /// The index in force right now.
    pub fn snapshot(&self) -> Arc<CertIndex> {
        Arc::clone(&self.index.read())
    }

    /// Load `gathered` and swap the index in when anything changed.
    ///
    /// A candidate whose input is unchanged reuses its loaded certificate. One
    /// whose new input does not load keeps the certificate it loaded before,
    /// if any. With the table unreadable, its certificates are carried over.
    pub fn apply(&self, gathered: &Gathered, now: DateTime<Utc>) -> ReloadReport {
        let current = self.snapshot();
        let previous: HashMap<&str, &Arc<ServedCert>> = current.loaded.iter().map(|c| (c.id.as_str(), c)).collect();
        let mut report = ReloadReport {
            store_unavailable: gathered.store_unavailable.clone(),
            ..ReloadReport::default()
        };

        let mut loaded: Vec<Arc<ServedCert>> = Vec::with_capacity(gathered.candidates.len());
        let mut seen: HashSet<String> = HashSet::new();
        for candidate in &gathered.candidates {
            if !seen.insert(candidate.id.clone()) {
                continue;
            }
            let prior = previous.get(candidate.id.as_str());
            let outcome = match candidate.digest() {
                Some(digest) if prior.is_some_and(|p| p.digest == digest) => {
                    prior.map(|p| Arc::clone(p)).ok_or_else(String::new)
                }
                Some(digest) => load(candidate, digest).map(Arc::new),
                None => Err(candidate.material.as_ref().err().cloned().unwrap_or_default()),
            };
            match outcome {
                Ok(cert) => loaded.push(cert),
                Err(reason) => match prior {
                    Some(prior) => {
                        report.kept_previous.push((candidate.id.clone(), reason));
                        loaded.push(Arc::clone(prior));
                    }
                    None => report.rejected.push((candidate.id.clone(), reason)),
                },
            }
        }
        if gathered.store_unavailable.is_some() {
            for cert in &current.loaded {
                if cert.kind == SourceKind::Store && seen.insert(cert.id.clone()) {
                    loaded.push(Arc::clone(cert));
                }
            }
        }

        let identity: Vec<(&str, [u8; 32])> = loaded.iter().map(|c| (c.id.as_str(), c.digest)).collect();
        let changed = identity != current.identity() || current.ranking_is_stale(now);
        if changed {
            let index = CertIndex::build(loaded, now);
            report.loaded = index.loaded.len();
            report.served = index.served().len();
            *self.index.write() = Arc::new(index);
        } else {
            report.loaded = current.loaded.len();
            report.served = current.served().len();
        }
        report.changed = changed;
        report
    }
}

impl ResolvesServerCert for CertStore {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let index = self.snapshot();
        index
            .select(client_hello.server_name())
            .map(|cert| Arc::clone(&cert.key))
    }
}

// ─── Gathering ──────────────────────────────────────────────────────────────

/// Where a reload reads certificates from.
pub struct CertSources {
    /// `[proxy] tls_cert_pem` / `tls_key_pem`, as configured.
    pub proxy_files: (Option<String>, Option<String>),
    /// `[http3] cert_pem` / `key_pem`, as configured.
    pub http3_files: (Option<String>, Option<String>),
    /// The live site table: every site's `cert_file` / `key_file`.
    pub router: Option<Arc<HostRouter>>,
    /// The `certificates` table.
    pub db: Option<Arc<Database>>,
}

/// Read a PEM file, bounded by [`MAX_PEM_FILE_BYTES`].
async fn read_pem(path: &str) -> Result<String, String> {
    let meta = tokio::fs::metadata(Path::new(path))
        .await
        .map_err(|e| format!("{path} cannot be read: {e}"))?;
    if meta.len() > MAX_PEM_FILE_BYTES {
        return Err(format!(
            "{path} is {} bytes, more than the {MAX_PEM_FILE_BYTES} a PEM file is read up to",
            meta.len()
        ));
    }
    tokio::fs::read_to_string(path)
        .await
        .map_err(|e| format!("{path} cannot be read: {e}"))
}

/// A candidate read from a certificate file and a key file; `None` when
/// neither is set, a refused candidate when only one is.
async fn file_candidate(
    id: String,
    kind: SourceKind,
    bind: Vec<String>,
    cert: Option<&str>,
    key: Option<&str>,
) -> Option<CertCandidate> {
    let cert = cert.map(str::trim).filter(|s| !s.is_empty());
    let key = key.map(str::trim).filter(|s| !s.is_empty());
    let material = match (cert, key) {
        (None, None) => return None,
        (Some(cert), Some(key)) => match (read_pem(cert).await, read_pem(key).await) {
            (Ok(cert), Ok(key)) => Ok((cert, key)),
            (Err(e), _) | (_, Err(e)) => Err(e),
        },
        _ => Err("the certificate file and the key file must be set together".to_owned()),
    };
    Some(CertCandidate {
        id,
        kind,
        bind,
        material,
        pinned: false,
    })
}

impl CertSources {
    /// Read every source once.
    pub async fn gather(&self) -> Gathered {
        let mut gathered = Gathered::default();
        let (cert, key) = &self.proxy_files;
        gathered.candidates.extend(
            file_candidate(
                "proxy".to_owned(),
                SourceKind::ProxyFiles,
                Vec::new(),
                cert.as_deref(),
                key.as_deref(),
            )
            .await,
        );
        let (cert, key) = &self.http3_files;
        gathered.candidates.extend(
            file_candidate(
                "http3".to_owned(),
                SourceKind::Http3Files,
                Vec::new(),
                cert.as_deref(),
                key.as_deref(),
            )
            .await,
        );
        if let Some(router) = &self.router {
            let mut sites = router.list();
            sites.sort_by(|a, b| a.code.cmp(&b.code));
            for site in sites {
                gathered.candidates.extend(
                    file_candidate(
                        format!("site:{}", site.code),
                        SourceKind::SiteFiles,
                        vec![site.host.clone()],
                        site.cert_file.as_deref(),
                        site.key_file.as_deref(),
                    )
                    .await,
                );
            }
        }
        if let Some(db) = &self.db {
            match db.list_certificates(None).await {
                Ok(rows) => {
                    for row in rows {
                        if row.status != "active" {
                            continue;
                        }
                        let (Some(cert_pem), Some(key_pem)) = (row.cert_pem, row.key_pem) else {
                            continue;
                        };
                        // ACME stores the leaf and its issuers together in
                        // cert_pem; an upload may carry the issuers apart.
                        let cert_pem = match row.chain_pem {
                            Some(chain) if !chain.trim().is_empty() => {
                                format!("{}\n{}", cert_pem.trim_end(), chain.trim_start())
                            }
                            _ => cert_pem,
                        };
                        gathered.candidates.push(CertCandidate {
                            id: format!("store:{}", row.id),
                            kind: SourceKind::Store,
                            bind: Vec::new(),
                            material: Ok((cert_pem, key_pem)),
                            pinned: row.pinned_active,
                        });
                    }
                }
                Err(e) => gathered.store_unavailable = Some(e.to_string()),
            }
        }
        gathered
    }
}

// ─── The reloader ───────────────────────────────────────────────────────────

/// What a reload remembers between runs, so a failure or an expiry is said
/// once rather than every poll.
#[derive(Default)]
struct ReloadMemory {
    /// `id` → the failure last logged for it.
    failures: HashMap<String, String>,
    store_failure: Option<String>,
    /// `id` → the remaining-day count last warned about.
    expiry_warned: HashMap<String, i64>,
}

/// A certificate the cluster Main serves, synced to this node (B08). `Debug`
/// is not derived: the key must never reach a log line.
#[derive(Clone, PartialEq, Eq)]
pub struct ClusterCertificate {
    /// The Main's `certificates.id`; served under the source id `cluster:<id>`.
    pub id: String,
    /// The PEM chain, leaf first.
    pub cert_pem: String,
    /// The PEM private key.
    pub key_pem: String,
    /// Whether this certificate is explicitly pinned on the Main.
    pub pinned: bool,
}

/// Keeps a [`CertStore`] in step with its sources.
pub struct CertReloader {
    store: Arc<CertStore>,
    sources: CertSources,
    /// Certificates synced from the cluster Main, served next to the other
    /// sources (B08). Empty on a standalone node and on the Main.
    cluster: parking_lot::RwLock<Vec<ClusterCertificate>>,
    memory: tokio::sync::Mutex<ReloadMemory>,
    dirty: std::sync::atomic::AtomicBool,
    wake: tokio::sync::Notify,
    /// Warn this many days before a served certificate expires.
    warn_days: i64,
}

impl CertReloader {
    pub fn new(store: Arc<CertStore>, sources: CertSources, warn_days: i64) -> Arc<Self> {
        Arc::new(Self {
            store,
            sources,
            cluster: parking_lot::RwLock::new(Vec::new()),
            memory: tokio::sync::Mutex::new(ReloadMemory::default()),
            dirty: std::sync::atomic::AtomicBool::new(false),
            wake: tokio::sync::Notify::new(),
            warn_days: warn_days.max(0),
        })
    }

    pub const fn store(&self) -> &Arc<CertStore> {
        &self.store
    }

    /// Gather every source and apply it now. Reloads run one at a time.
    pub async fn reload_now(&self) -> ReloadReport {
        let mut memory = self.memory.lock().await;
        let mut gathered = self.sources.gather().await;
        gathered
            .candidates
            .extend(self.cluster.read().iter().map(|cert| CertCandidate {
                id: format!("cluster:{}", cert.id),
                kind: SourceKind::Cluster,
                bind: Vec::new(),
                material: Ok((cert.cert_pem.clone(), cert.key_pem.clone())),
                pinned: cert.pinned,
            }));
        let now = Utc::now();
        let report = self.store.apply(&gathered, now);
        self.say(&report, &mut memory, now);
        report
    }

    /// Replace the certificates synced from the cluster Main and reload when
    /// they changed. Returns whether they changed.
    pub async fn set_cluster_certificates(&self, mut certs: Vec<ClusterCertificate>) -> bool {
        certs.sort_by(|a, b| a.id.cmp(&b.id));
        {
            let mut current = self.cluster.write();
            if *current == certs {
                return false;
            }
            *current = certs;
        }
        self.reload_now().await;
        true
    }

    /// Ask the background task for a reload without waiting for it.
    pub fn request_reload(&self) {
        self.dirty.store(true, std::sync::atomic::Ordering::Release);
        self.wake.notify_one();
    }

    /// Reload every `interval` (never when `None`) and whenever
    /// [`Self::request_reload`] is called, coalescing rapid requests so no
    /// reload trigger is ever lost while an earlier reload is in flight.
    pub fn spawn(self: &Arc<Self>, interval: Option<Duration>) -> tokio::task::JoinHandle<()> {
        let me = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                if !me.dirty.swap(false, std::sync::atomic::Ordering::AcqRel) {
                    match interval {
                        Some(every) => {
                            tokio::select! {
                                () = tokio::time::sleep(every) => {}
                                () = me.wake.notified() => {}
                            }
                        }
                        None => me.wake.notified().await,
                    }
                    me.dirty.store(false, std::sync::atomic::Ordering::Release);
                }
                me.reload_now().await;
            }
        })
    }

    /// Log what changed, publish the expiry gauges and warn about expiry.
    fn say(&self, report: &ReloadReport, memory: &mut ReloadMemory, now: DateTime<Utc>) {
        let mut failing: HashSet<&str> = HashSet::new();
        for (id, reason) in &report.rejected {
            failing.insert(id);
            if memory.failures.get(id) != Some(reason) {
                error!(source = %id, "certificate not loaded, nothing is served from this source: {reason}");
                memory.failures.insert(id.clone(), reason.clone());
            }
        }
        for (id, reason) in &report.kept_previous {
            failing.insert(id);
            if memory.failures.get(id) != Some(reason) {
                error!(
                    source = %id,
                    "new certificate material does not load; the certificate loaded before keeps serving: {reason}"
                );
                memory.failures.insert(id.clone(), reason.clone());
            }
        }
        memory.failures.retain(|id, _| failing.contains(id.as_str()));
        match &report.store_unavailable {
            Some(reason) if memory.store_failure.as_ref() != Some(reason) => {
                warn!("the certificates table cannot be read; the certificates loaded from it keep serving: {reason}");
                memory.store_failure = Some(reason.clone());
            }
            Some(_) => {}
            None => memory.store_failure = None,
        }

        let index = self.store.snapshot();
        if report.changed {
            info!(
                loaded = report.loaded,
                served = report.served,
                names = %index.names().join(", "),
                default = index.default_cert().map_or("none", |c| c.primary_name()),
                "TLS certificate index updated"
            );
        }

        let served = index.served();
        waf_common::metrics::set_tls_certificates(
            served
                .iter()
                .map(|c| waf_common::metrics::TlsCertificate {
                    name: c.primary_name().to_owned(),
                    source: c.kind.label(),
                    not_after_unix: c.not_after.timestamp(),
                })
                .collect(),
        );

        let mut live: HashSet<&str> = HashSet::new();
        for cert in served {
            live.insert(cert.id.as_str());
            let days_left = (cert.not_after - now).num_days();
            if days_left > self.warn_days {
                continue;
            }
            if memory.expiry_warned.get(&cert.id) == Some(&days_left) {
                continue;
            }
            memory.expiry_warned.insert(cert.id.clone(), days_left);
            if cert.is_expired(now) {
                warn!(
                    source = %cert.id,
                    name = %cert.primary_name(),
                    not_after = %cert.not_after,
                    "served TLS certificate has EXPIRED; clients refuse it"
                );
            } else {
                warn!(
                    source = %cert.id,
                    name = %cert.primary_name(),
                    not_after = %cert.not_after,
                    days_left,
                    "served TLS certificate expires within {} day(s)",
                    self.warn_days
                );
            }
        }
        memory.expiry_warned.retain(|id, _| live.contains(id.as_str()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }

    fn cert_for(names: &[&str]) -> (String, String) {
        let key = rcgen::KeyPair::generate().expect("test key");
        let params =
            rcgen::CertificateParams::new(names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>()).expect("names");
        let cert = params.self_signed(&key).expect("self-signed");
        (cert.pem(), key.serialize_pem())
    }

    fn candidate(id: &str, kind: SourceKind, names: &[&str]) -> CertCandidate {
        CertCandidate {
            id: id.to_owned(),
            kind,
            bind: Vec::new(),
            material: Ok(cert_for(names)),
            pinned: false,
        }
    }

    fn gathered(candidates: Vec<CertCandidate>) -> Gathered {
        Gathered {
            candidates,
            store_unavailable: None,
        }
    }

    fn selected(store: &CertStore, sni: Option<&str>) -> Option<String> {
        store.snapshot().select(sni).map(|c| c.id.clone())
    }

    #[test]
    fn exact_wildcard_and_default_selection() {
        provider();
        let store = CertStore::new();
        let report = store.apply(
            &gathered(vec![
                candidate("store:a", SourceKind::Store, &["a.example"]),
                candidate("store:wild", SourceKind::Store, &["*.example"]),
                candidate("store:b", SourceKind::Store, &["b.example"]),
            ]),
            Utc::now(),
        );
        assert!(report.changed);
        assert_eq!(report.loaded, 3);
        assert_eq!(selected(&store, Some("a.example")).as_deref(), Some("store:a"));
        assert_eq!(selected(&store, Some("B.Example.")).as_deref(), Some("store:b"));
        assert_eq!(selected(&store, Some("c.example")).as_deref(), Some("store:wild"));
        // A wildcard covers one label: not the parent, not two labels down.
        // Both fall to the default, the first by (configured, name): `*.example`.
        let default = selected(&store, None);
        assert_eq!(default.as_deref(), Some("store:wild"));
        assert_eq!(selected(&store, Some("example")), default);
        assert_eq!(selected(&store, Some("x.c.example")), default);
    }

    #[test]
    fn configured_files_are_the_default_and_win_a_shared_name() {
        provider();
        let store = CertStore::new();
        store.apply(
            &gathered(vec![
                candidate("store:a", SourceKind::Store, &["a.example"]),
                candidate("proxy", SourceKind::ProxyFiles, &["a.example", "p.example"]),
            ]),
            Utc::now(),
        );
        assert_eq!(selected(&store, None).as_deref(), Some("proxy"));
        assert_eq!(selected(&store, Some("a.example")).as_deref(), Some("proxy"));
        assert_eq!(selected(&store, Some("unknown.example")).as_deref(), Some("proxy"));
    }

    #[test]
    fn a_site_binding_serves_the_site_name() {
        provider();
        let store = CertStore::new();
        let mut site = candidate("site:s1", SourceKind::SiteFiles, &["shop.example"]);
        site.bind = vec!["Shop.Example".to_owned()];
        store.apply(
            &gathered(vec![candidate("store:x", SourceKind::Store, &["shop.example"]), site]),
            Utc::now(),
        );
        assert_eq!(selected(&store, Some("shop.example")).as_deref(), Some("site:s1"));
        assert_eq!(
            store.snapshot().served().len(),
            1,
            "the shadowed table row is not served"
        );
    }

    #[test]
    fn unchanged_input_is_not_rebuilt_and_a_renewal_takes_over() {
        provider();
        let store = CertStore::new();
        let old = candidate("store:old", SourceKind::Store, &["a.example"]);
        let first = store.apply(&gathered(vec![old.clone()]), Utc::now());
        assert!(first.changed);
        let again = store.apply(&gathered(vec![old.clone()]), Utc::now());
        assert!(!again.changed, "the same bytes rebuild nothing");

        // rcgen's default window ends in 4096; a renewal that ends later wins.
        let key = rcgen::KeyPair::generate().expect("key");
        let mut params = rcgen::CertificateParams::new(vec!["a.example".to_owned()]).expect("names");
        params.not_after = rcgen::date_time_ymd(4097, 1, 1);
        let renewed = CertCandidate {
            id: "store:new".to_owned(),
            kind: SourceKind::Store,
            bind: Vec::new(),
            material: Ok((params.self_signed(&key).expect("cert").pem(), key.serialize_pem())),
            pinned: false,
        };
        let report = store.apply(&gathered(vec![renewed.clone(), old.clone()]), Utc::now());
        assert!(report.changed);
        assert_eq!(selected(&store, Some("a.example")).as_deref(), Some("store:new"));
        // The renewed certificate is not kept on as the default either.
        assert_eq!(selected(&store, None).as_deref(), Some("store:new"));
        assert_eq!(report.served, 1, "{report:?}");

        // Pinning the older certificate must immediately override the newer expiry.
        let mut pinned_old = old;
        pinned_old.pinned = true;
        let pin_report = store.apply(&gathered(vec![renewed, pinned_old]), Utc::now());
        assert!(pin_report.changed, "pinning must trigger an index rebuild");
        assert_eq!(selected(&store, Some("a.example")).as_deref(), Some("store:old"));
        assert_eq!(selected(&store, None).as_deref(), Some("store:old"));
    }

    #[test]
    fn a_broken_replacement_keeps_the_previous_certificate() {
        provider();
        let store = CertStore::new();
        let good = candidate("proxy", SourceKind::ProxyFiles, &["a.example"]);
        store.apply(&gathered(vec![good]), Utc::now());
        let before = store.snapshot().select(None).map(|c| c.digest);

        let (cert, _) = cert_for(&["a.example"]);
        let (_, other_key) = cert_for(&["b.example"]);
        let broken = CertCandidate {
            id: "proxy".to_owned(),
            kind: SourceKind::ProxyFiles,
            bind: Vec::new(),
            material: Ok((cert, other_key)),
            pinned: false,
        };
        let report = store.apply(&gathered(vec![broken]), Utc::now());
        assert!(!report.changed);
        assert!(
            report.failed("proxy").is_some_and(|r| r.contains("not a pair")),
            "{report:?}"
        );
        assert_eq!(store.snapshot().select(None).map(|c| c.digest), before);

        let unreadable = CertCandidate {
            id: "proxy".to_owned(),
            kind: SourceKind::ProxyFiles,
            bind: Vec::new(),
            material: Err("/nope cannot be read".to_owned()),
            pinned: false,
        };
        let report = store.apply(&gathered(vec![unreadable]), Utc::now());
        assert_eq!(report.kept_previous.len(), 1);
        assert_eq!(store.snapshot().select(None).map(|c| c.digest), before);
    }

    #[test]
    fn a_broken_new_source_is_rejected_and_a_removed_one_dropped() {
        provider();
        let store = CertStore::new();
        let report = store.apply(
            &gathered(vec![CertCandidate {
                id: "store:bad".to_owned(),
                kind: SourceKind::Store,
                bind: Vec::new(),
                material: Ok(("garbage".to_owned(), "garbage".to_owned())),
                pinned: false,
            }]),
            Utc::now(),
        );
        assert_eq!(report.rejected.len(), 1);
        assert!(store.snapshot().is_empty());

        store.apply(
            &gathered(vec![candidate("store:a", SourceKind::Store, &["a.example"])]),
            Utc::now(),
        );
        assert!(!store.snapshot().is_empty());
        let report = store.apply(&gathered(Vec::new()), Utc::now());
        assert!(report.changed);
        assert!(store.snapshot().is_empty());
    }

    #[test]
    fn an_unreadable_table_keeps_its_certificates() {
        provider();
        let store = CertStore::new();
        store.apply(
            &gathered(vec![candidate("store:a", SourceKind::Store, &["a.example"])]),
            Utc::now(),
        );
        let report = store.apply(
            &Gathered {
                candidates: Vec::new(),
                store_unavailable: Some("connection refused".to_owned()),
            },
            Utc::now(),
        );
        assert!(!report.changed);
        assert_eq!(selected(&store, Some("a.example")).as_deref(), Some("store:a"));
    }

    #[test]
    fn an_expired_certificate_yields_a_name_to_a_valid_one() {
        provider();
        let now = Utc::now();
        let key = rcgen::KeyPair::generate().expect("key");
        let mut params = rcgen::CertificateParams::new(vec!["a.example".to_owned()]).expect("names");
        params.not_before = rcgen::date_time_ymd(2000, 1, 1);
        params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        let expired = CertCandidate {
            id: "proxy".to_owned(),
            kind: SourceKind::ProxyFiles,
            bind: Vec::new(),
            material: Ok((params.self_signed(&key).expect("cert").pem(), key.serialize_pem())),
            pinned: false,
        };
        let store = CertStore::new();
        store.apply(
            &gathered(vec![expired, candidate("store:a", SourceKind::Store, &["a.example"])]),
            now,
        );
        assert_eq!(selected(&store, Some("a.example")).as_deref(), Some("store:a"));
        // The configured files stay the default.
        assert_eq!(selected(&store, None).as_deref(), Some("proxy"));
    }

    #[test]
    fn names_fall_back_to_the_common_name() {
        provider();
        let key = rcgen::KeyPair::generate().expect("key");
        let mut params = rcgen::CertificateParams::default();
        params.distinguished_name.push(rcgen::DnType::CommonName, "CN.Example");
        let pem = params.self_signed(&key).expect("cert").pem();
        assert_eq!(leaf_names(&pem).expect("names"), vec!["cn.example".to_owned()]);
    }

    #[tokio::test]
    async fn file_sources_report_unreadable_and_half_configured_files() {
        let missing = file_candidate(
            "proxy".to_owned(),
            SourceKind::ProxyFiles,
            Vec::new(),
            Some("/nonexistent/prx-waf/cert.pem"),
            Some("/nonexistent/prx-waf/key.pem"),
        )
        .await;
        assert!(missing.is_some_and(|c| c.material.is_err()));
        assert!(
            file_candidate("proxy".to_owned(), SourceKind::ProxyFiles, Vec::new(), None, Some(" "))
                .await
                .is_none()
        );

        let router = Arc::new(HostRouter::new());
        router.register(&Arc::new(waf_common::HostConfig {
            code: "half".to_owned(),
            host: "half.example".to_owned(),
            cert_file: Some("/x.pem".to_owned()),
            ..waf_common::HostConfig::default()
        }));
        let sources = CertSources {
            proxy_files: (Some("/c.pem".to_owned()), None),
            http3_files: (None, None),
            router: Some(router),
            db: None,
        };
        let gathered = sources.gather().await;
        let [proxy, site] = gathered.candidates.as_slice() else {
            panic!("two candidates expected: {:?}", gathered.candidates);
        };
        assert_eq!(proxy.id, "proxy");
        assert_eq!(site.id, "site:half");
        for half in [proxy, site] {
            assert!(
                half.material.as_ref().is_err_and(|e| e.contains("together")),
                "{half:?}"
            );
        }
    }
}
