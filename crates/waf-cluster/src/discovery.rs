use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use tracing::debug;
use waf_common::config::{ClusterConfig, NodeRole};

use crate::node::NodeState;
use crate::protocol::{ClusterMessage, JoinRequest, NodeInfo};

/// How often a node without a live, verified Main re-runs the join handshake.
pub const REJOIN_INTERVAL_MS: u64 = 5_000;

/// Longest node id accepted in a pinned seed (a DNS name's length limit).
const MAX_NODE_ID_LEN: usize = 253;

/// One configured seed (B11).
///
/// `host:port` is unpinned, as before. `node_id@host:port` pins the identity:
/// a link to that address that authenticates as anyone else is closed. Every
/// node certificate carries the shared `cluster.prx-waf` name, so without the
/// pin a redirected handshake would succeed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedSpec {
    /// The node id the seed must authenticate as, when pinned.
    pub expected_id: Option<String>,
    /// `host:port` (a hostname, an IPv4 address or a bracketed IPv6 address).
    pub addr: String,
}

/// Parse a seed entry: `host:port` or `node_id@host:port`.
///
/// The last `@` splits the two parts. The node id must be a valid certificate
/// node name: 1-253 characters of `A-Z a-z 0-9 . _ -`, and not the shared
/// cluster server name.
///
/// # Errors
///
/// Returns an error naming the entry when the id is invalid or the address has
/// no `host:port` shape.
pub fn parse_seed(seed: &str) -> Result<SeedSpec> {
    let trimmed = seed.trim();
    let (expected_id, addr) = match trimmed.rsplit_once('@') {
        Some((id, addr)) => {
            anyhow::ensure!(is_valid_node_id(id), "cluster seed {seed:?}: invalid node id {id:?}");
            (Some(id.to_string()), addr)
        }
        None => (None, trimmed),
    };
    let (host, port) = addr
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("cluster seed {seed:?}: expected host:port"))?;
    anyhow::ensure!(
        !host.is_empty() && !host.contains('@'),
        "cluster seed {seed:?}: empty or malformed host"
    );
    port.parse::<u16>()
        .map_err(|e| anyhow::anyhow!("cluster seed {seed:?}: invalid port {port:?}: {e}"))?;
    Ok(SeedSpec {
        expected_id,
        addr: addr.to_string(),
    })
}

/// `true` for a string that can be a node id in a certificate SAN.
fn is_valid_node_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_NODE_ID_LEN
        && id != crate::crypto::ca::CLUSTER_SERVER_NAME
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Static seed-based peer discovery.
///
/// Reads the `seeds` list from `ClusterConfig` and parses each entry's address
/// as a literal `SocketAddr` (pinned entries included). mDNS auto-discovery is
/// deferred to a future release.
pub struct StaticSeeds {
    seeds: Vec<SocketAddr>,
}

impl StaticSeeds {
    /// Build the seed list from configuration, returning an error if any
    /// address cannot be parsed.
    pub fn from_config(config: &ClusterConfig) -> Result<Self> {
        let seeds = config
            .seeds
            .iter()
            .map(|s| {
                let spec = parse_seed(s)?;
                spec.addr
                    .parse::<SocketAddr>()
                    .map_err(|e| anyhow::anyhow!("invalid seed address {s:?}: {e}"))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self { seeds })
    }

    /// Return the resolved peer addresses.
    pub fn peers(&self) -> &[SocketAddr] {
        &self.seeds
    }
}

/// Build the `JoinRequest` this node presents to a Main.
pub(crate) fn join_request_for(node_state: &NodeState) -> ClusterMessage {
    ClusterMessage::JoinRequest(JoinRequest {
        token: node_state.config.join_token.clone(),
        csr_pem: String::new(),
        node_info: NodeInfo {
            node_id: node_state.node_id.clone(),
            hostname: node_state.node_id.clone(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            listen_addr: node_state.config.listen_addr.clone(),
            admin_addr: node_state.admin_addr(),
            capabilities: vec!["waf".to_string()],
        },
    })
}

/// Periodically re-run the join handshake while this node has no live, verified
/// Main.
///
/// # Why (H-12 liveness)
///
/// A node only recognises a new Main from an `ElectionResult` whose quorum
/// certificate it can verify. Verification no longer depends on this node having
/// taken part in the ballot, so a node that voted for the losing candidate keeps
/// up on its own — but a node that never *received* the announcement (message
/// loss, a partition that healed after the election, or a process that started
/// afterwards) still holds no leader at all, and must be able to catch up
/// without forcing a disruptive new election.
///
/// The join handshake is that catch-up path: it is answered only by a node that
/// really is the Main (N-M) and that holds the cluster CA private key needed to
/// validate the join token, it is cheap, idempotent, and invisible to the rest
/// of the cluster. Runs until the tokio task is cancelled.
pub async fn run_rejoin_loop(node_state: Arc<NodeState>, interval_ms: u64) {
    let mut ticker = tokio::time::interval(tokio::time::Duration::from_millis(interval_ms.max(500)));
    loop {
        ticker.tick().await;

        if node_state.current_role().await == NodeRole::Main {
            continue;
        }
        if node_state.verified_main_is_live().await {
            continue;
        }
        debug!(
            node_id = %node_state.node_id,
            "No live verified cluster Main — re-running the join handshake"
        );
        node_state.broadcast(&join_request_for(&node_state));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_and_pinned_seeds_parse() {
        assert_eq!(
            parse_seed("node-b:16851").expect("plain"),
            SeedSpec {
                expected_id: None,
                addr: "node-b:16851".to_string()
            }
        );
        assert_eq!(
            parse_seed("node-b@node-b:16851").expect("pinned"),
            SeedSpec {
                expected_id: Some("node-b".to_string()),
                addr: "node-b:16851".to_string()
            }
        );
        assert_eq!(
            parse_seed("n1@[2001:db8::1]:16851").expect("pinned v6"),
            SeedSpec {
                expected_id: Some("n1".to_string()),
                addr: "[2001:db8::1]:16851".to_string()
            }
        );
        assert_eq!(parse_seed(" a.b_c-1@10.0.0.2:1 ").expect("trimmed").addr, "10.0.0.2:1");
    }

    #[test]
    fn malformed_seeds_are_refused() {
        for bad in [
            "",
            "node-b",
            "node-b:",
            "node-b:notaport",
            ":16851",
            "@node-b:16851",
            "bad id@node-b:16851",
            "cluster.prx-waf@node-b:16851",
            "a@b@node-b:16851",
        ] {
            assert!(parse_seed(bad).is_err(), "{bad:?} must be refused");
        }
        let long_id = "x".repeat(MAX_NODE_ID_LEN + 1);
        assert!(parse_seed(&format!("{long_id}@h:1")).is_err());
    }

    #[test]
    fn static_seeds_accept_pinned_literals() {
        let config = ClusterConfig {
            seeds: vec!["b@127.0.0.1:16851".to_string(), "127.0.0.2:16851".to_string()],
            ..ClusterConfig::default()
        };
        let seeds = StaticSeeds::from_config(&config).expect("seeds");
        assert_eq!(seeds.peers().len(), 2);
    }
}
