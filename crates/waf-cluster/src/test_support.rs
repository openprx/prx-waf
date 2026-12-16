//! Shared certificate helpers for the in-crate unit tests.
//!
//! Every election test needs a cluster CA plus per-node signing identities under
//! it; building that by hand in each test module obscures what the test is
//! actually asserting.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use rustls::pki_types::CertificateDer;

use crate::crypto::ca::CertificateAuthority;
use crate::crypto::node_cert::NodeCertificate;
use crate::crypto::vote::{ClusterIdentity, EpochId};
use crate::protocol::{ElectionResult, GenesisProof, SignedGrant};

/// A throwaway cluster PKI: one CA that mints node identities on demand.
pub struct TestPki {
    ca: CertificateAuthority,
}

impl TestPki {
    /// Generate a fresh cluster CA and install the ring crypto provider.
    pub fn new() -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        Self {
            ca: CertificateAuthority::generate(365).expect("test CA"),
        }
    }

    /// The CA certificate (DER).
    pub fn ca_der(&self) -> CertificateDer<'static> {
        self.ca.cert_der().expect("CA DER")
    }

    /// Mint a node certificate under this CA.
    pub fn node_cert(&self, node_id: &str) -> NodeCertificate {
        NodeCertificate::generate(node_id, &self.ca, 365).expect("node cert")
    }

    /// Mint a signing identity for `node_id` under this CA.
    pub fn identity(&self, node_id: &str) -> Arc<ClusterIdentity> {
        let cert = self.node_cert(node_id);
        let ca_der = self.ca_der();
        Arc::new(ClusterIdentity::new(&cert.cert_pem, &cert.key_pem, &ca_der).expect("cluster identity"))
    }

    /// A single legacy grant: `voter` votes for `candidate` in `term`, with no
    /// cluster epoch.
    pub fn grant(&self, voter: &str, term: u64, candidate: &str) -> SignedGrant {
        self.identity(voter).sign_grant(None, term, candidate)
    }

    /// A whole legacy ballot: every listed voter grants `candidate` its vote in
    /// `term`.
    pub fn grants(&self, voters: &[&str], term: u64, candidate: &str) -> Vec<SignedGrant> {
        voters.iter().map(|v| self.grant(v, term, candidate)).collect()
    }

    /// A cluster epoch minted at `issued_at_ms` (random nonce).
    pub fn epoch(issued_at_ms: u64) -> EpochId {
        EpochId::mint(issued_at_ms).expect("mint epoch")
    }

    /// The genesis proof (epoch certificate) opening `epoch` with `node_id` as
    /// its Main, signed with this cluster's CA key.
    pub fn genesis_in(&self, node_id: &str, epoch: &EpochId) -> GenesisProof {
        crate::crypto::vote::sign_genesis(self.ca.key_pem(), node_id, epoch).expect("genesis proof")
    }

    /// A quorum certificate in the epoch `cert` opens: every listed voter
    /// grants `elected` its vote in `term`, signed over that epoch.
    pub fn election_result_in(&self, cert: &GenesisProof, term: u64, elected: &str, voters: &[&str]) -> ElectionResult {
        let epoch = cert.epoch_id().expect("canonical epoch");
        ElectionResult {
            term,
            elected_id: elected.to_string(),
            grants: voters
                .iter()
                .map(|v| self.identity(v).sign_grant(Some(&epoch), term, elected))
                .collect(),
            epoch: Some(cert.clone()),
        }
    }
}
