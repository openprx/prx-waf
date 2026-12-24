//! Phase 4: Cluster API handlers
//!
//! Routes (only active when `cluster_state` is Some in AppState):
//!   GET  /api/cluster/status        — topology + health
//!   GET  /api/cluster/nodes         — list all nodes with health
//!   GET  /api/cluster/nodes/:id     — single node detail
//!   POST /api/cluster/token         — generate join token (main node only)
//!   POST /api/cluster/nodes/remove  — remove a node from the peer list

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    Json,
    extract::{Path, State},
};
use serde::{Deserialize, Serialize};
use tracing::warn;
use waf_cluster::NodeState;
use waf_common::config::NodeRole;

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

// ── Helpers ───────────────────────────────────────────────────────────────────

#[allow(clippy::cast_possible_truncation)] // u128 millis won't overflow u64 for millennia
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn node_health(last_seen_ms: u64) -> &'static str {
    let age_ms = now_ms().saturating_sub(last_seen_ms);
    if age_ms < 5_000 {
        "healthy"
    } else if age_ms < 15_000 {
        "suspect"
    } else {
        "dead"
    }
}

fn require_cluster(state: &AppState) -> ApiResult<Arc<NodeState>> {
    state
        .cluster_state
        .clone()
        .ok_or_else(|| ApiError::NotFound("cluster not enabled".into()))
}

// ── Response types ────────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
pub struct NodeInfo {
    pub node_id: String,
    pub role: NodeRole,
    pub addr: Option<String>,
    pub last_seen_ms: Option<u64>,
    pub health: &'static str,
    pub is_self: bool,
    pub rules_version: u64,
    pub config_version: u64,
}

#[derive(Debug, Serialize)]
pub struct ClusterStatusResponse {
    pub enabled: bool,
    pub node_id: String,
    pub role: NodeRole,
    pub term: u64,
    pub total_nodes: usize,
    pub rules_version: u64,
    pub config_version: u64,
    pub listen_addr: String,
    pub nodes: Vec<NodeInfo>,
    /// Policy generations and digests per kind, and on the Main every node's
    /// acknowledgement of them (B08); the same as `GET /api/cluster/policy`.
    pub policy: waf_cluster::PolicyStatus,
}

#[derive(Debug, Serialize)]
pub struct NodeListResponse {
    pub nodes: Vec<NodeInfo>,
    pub total: usize,
}

#[derive(Debug, Serialize)]
pub struct NodeDetailResponse {
    pub node_id: String,
    pub role: NodeRole,
    pub addr: Option<String>,
    pub last_seen_ms: Option<u64>,
    pub health: &'static str,
    pub is_self: bool,
    pub term: u64,
    pub rules_version: u64,
    pub config_version: u64,
}

#[derive(Debug, Serialize)]
pub struct TokenResponse {
    pub token: String,
    pub ttl_ms: u64,
}

#[derive(Debug, Deserialize)]
pub struct GenerateTokenRequest {
    pub ttl_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub struct RemoveNodeRequest {
    pub node_id: String,
}

// ── Handlers ──────────────────────────────────────────────────────────────────

/// GET /api/cluster/status — cluster topology + health
pub async fn cluster_status(State(state): State<Arc<AppState>>) -> ApiResult<Json<ClusterStatusResponse>> {
    let ns = require_cluster(&state)?;

    let role = *ns.role.read().await;
    let term = *ns.term.read().await;
    let rules_version = *ns.rules_version.read().await;
    let config_version = *ns.config_version.read().await;
    let peers = ns.peers.read().await.clone();

    let mut nodes: Vec<NodeInfo> = peers
        .iter()
        .map(|p| NodeInfo {
            node_id: p.node_id.clone(),
            role: p.role,
            addr: Some(p.addr.to_string()),
            last_seen_ms: Some(p.last_seen_ms),
            health: node_health(p.last_seen_ms),
            is_self: false,
            rules_version: 0,
            config_version: 0,
        })
        .collect();

    nodes.insert(
        0,
        NodeInfo {
            node_id: ns.node_id.clone(),
            role,
            addr: Some(ns.config.listen_addr.clone()),
            last_seen_ms: None,
            health: "healthy",
            is_self: true,
            rules_version,
            config_version,
        },
    );

    let total = nodes.len();
    Ok(Json(ClusterStatusResponse {
        enabled: true,
        node_id: ns.node_id.clone(),
        role,
        term,
        total_nodes: total,
        rules_version,
        config_version,
        listen_addr: ns.config.listen_addr.clone(),
        nodes,
        policy: ns.policy_status().await,
    }))
}

/// GET /api/cluster/nodes — list all nodes with health
pub async fn list_cluster_nodes(State(state): State<Arc<AppState>>) -> ApiResult<Json<NodeListResponse>> {
    let ns = require_cluster(&state)?;

    let role = *ns.role.read().await;
    let rules_version = *ns.rules_version.read().await;
    let config_version = *ns.config_version.read().await;
    let peers = ns.peers.read().await.clone();

    let mut nodes: Vec<NodeInfo> = peers
        .iter()
        .map(|p| NodeInfo {
            node_id: p.node_id.clone(),
            role: p.role,
            addr: Some(p.addr.to_string()),
            last_seen_ms: Some(p.last_seen_ms),
            health: node_health(p.last_seen_ms),
            is_self: false,
            rules_version: 0,
            config_version: 0,
        })
        .collect();

    nodes.insert(
        0,
        NodeInfo {
            node_id: ns.node_id.clone(),
            role,
            addr: Some(ns.config.listen_addr.clone()),
            last_seen_ms: None,
            health: "healthy",
            is_self: true,
            rules_version,
            config_version,
        },
    );

    let total = nodes.len();
    Ok(Json(NodeListResponse { nodes, total }))
}

/// GET /api/cluster/nodes/:id — single node detail
pub async fn get_cluster_node(
    Path(id): Path<String>,
    State(state): State<Arc<AppState>>,
) -> ApiResult<Json<NodeDetailResponse>> {
    let ns = require_cluster(&state)?;

    // Check if querying self
    if ns.node_id == id {
        let role = *ns.role.read().await;
        let term = *ns.term.read().await;
        let rules_version = *ns.rules_version.read().await;
        let config_version = *ns.config_version.read().await;
        return Ok(Json(NodeDetailResponse {
            node_id: ns.node_id.clone(),
            role,
            addr: Some(ns.config.listen_addr.clone()),
            last_seen_ms: None,
            health: "healthy",
            is_self: true,
            term,
            rules_version,
            config_version,
        }));
    }

    let peer = {
        let peers = ns.peers.read().await;
        peers.iter().find(|p| p.node_id == id).cloned()
    };

    let peer = peer.ok_or_else(|| ApiError::NotFound(format!("node '{id}' not found")))?;

    let term = *ns.term.read().await;
    Ok(Json(NodeDetailResponse {
        node_id: peer.node_id,
        role: peer.role,
        addr: Some(peer.addr.to_string()),
        last_seen_ms: Some(peer.last_seen_ms),
        health: node_health(peer.last_seen_ms),
        is_self: false,
        term,
        rules_version: 0,
        config_version: 0,
    }))
}

/// POST /api/cluster/token — generate a join token (main node only)
pub async fn generate_join_token(
    State(state): State<Arc<AppState>>,
    Json(req): Json<GenerateTokenRequest>,
) -> ApiResult<Json<TokenResponse>> {
    let ns = require_cluster(&state)?;

    // Clone CA key out of parking_lot mutex without crossing an await point.
    let ca_key =
        ns.ca_key_pem.lock().clone().ok_or_else(|| {
            ApiError::NotFound("CA key not available — token generation requires the Main node".into())
        })?;

    let ttl_ms = req.ttl_ms.unwrap_or(3_600_000); // default 1 h

    let token = waf_cluster::crypto::token::generate_token(&ca_key, ttl_ms).map_err(|e| {
        warn!(err = %e, "Failed to generate cluster join token");
        ApiError::Internal(anyhow::anyhow!("token generation failed: {e}"))
    })?;

    Ok(Json(TokenResponse { token, ttl_ms }))
}

/// POST /api/cluster/nodes/remove — remove a node from the peer list
pub async fn remove_cluster_node(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RemoveNodeRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    let ns = require_cluster(&state)?;

    if ns.node_id == req.node_id {
        return Err(ApiError::BadRequest("cannot remove self from cluster".into()));
    }

    let removed = {
        let mut peers = ns.peers.write().await;
        let before = peers.len();
        peers.retain(|p| p.node_id != req.node_id);
        peers.len() != before
    };

    if !removed {
        return Err(ApiError::NotFound(format!("node '{}' not found", req.node_id)));
    }

    Ok(Json(serde_json::json!({ "removed": req.node_id })))
}

/// GET /api/cluster/leader — return the active authoritative Main node and
/// advertised admin address (term-fenced against `cluster_leader_lease`).
pub async fn cluster_leader(State(state): State<Arc<AppState>>) -> ApiResult<Json<serde_json::Value>> {
    let lease = state.db.get_leader_lease().await.ok().flatten();
    if let Some(ns) = &state.cluster_state {
        let role = ns.current_role().await;
        let term = ns.election.current_term_sync();
        let main_node_id = ns.main_node_id().await;
        let leader_admin_addr = ns
            .leader_admin_addr()
            .await
            .or_else(|| lease.as_ref().map(|l| l.leader_admin_addr.clone()));
        return Ok(Json(serde_json::json!({
            "success": true,
            "data": {
                "cluster_enabled": true,
                "self_node_id": ns.node_id,
                "self_role": role,
                "term": term,
                "leader_node_id": main_node_id.or_else(|| lease.as_ref().map(|l| l.leader_node_id.clone())),
                "leader_admin_addr": leader_admin_addr,
                "lease": lease,
            }
        })));
    }
    Ok(Json(serde_json::json!({
        "success": true,
        "data": {
            "cluster_enabled": false,
            "leader_node_id": "standalone",
            "leader_admin_addr": serde_json::Value::Null,
            "term": 0,
            "lease": lease,
        }
    })))
}

/// Keep `cluster_leader_lease` and Kubernetes leader Pod labels synchronized.
///
/// Renews `cluster_leader_lease` while Main and patches this Pod's
/// `prx-waf.sylvode.org/cluster-role` label (`main` / `worker`) when running
/// inside Kubernetes so the `-admin` Service routes writes to the active Main.
pub fn spawn_leader_lease_and_label_sync(
    node: Arc<NodeState>,
    db: Arc<waf_storage::Database>,
    admin_addr: String,
) -> tokio::task::JoinHandle<()> {
    node.set_admin_addr(admin_addr.clone());
    tokio::spawn(async move {
        const LEASE_TTL_SECS: i32 = 20;
        let lease_ttl = std::time::Duration::from_secs(20);
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(5));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_label: Option<&'static str> = None;
        let mut last_renewed: Option<std::time::Instant> = None;
        let mut consecutive_renew_errors: u32 = 0;
        loop {
            ticker.tick().await;
            let role = node.current_role().await;
            let term = i64::try_from(node.election.current_term_sync()).unwrap_or(1).max(1);
            if role == NodeRole::Main {
                match db
                    .upsert_leader_lease(&node.node_id, &admin_addr, term, LEASE_TTL_SECS)
                    .await
                {
                    Ok(true) => {
                        last_renewed = Some(std::time::Instant::now());
                        consecutive_renew_errors = 0;
                    }
                    Ok(false) => {
                        warn!(
                            node_id = %node.node_id,
                            term,
                            "Cluster leader lease held by higher term or another node; stepping down to Worker"
                        );
                        last_renewed = None;
                        consecutive_renew_errors = 0;
                        node.demote_to_worker().await;
                    }
                    Err(e) => {
                        consecutive_renew_errors = consecutive_renew_errors.saturating_add(1);
                        let expired = last_renewed.map_or(consecutive_renew_errors >= 4, |t| t.elapsed() >= lease_ttl);
                        if expired {
                            warn!(
                                node_id = %node.node_id,
                                consecutive_renew_errors,
                                "Cluster leader lease renewal failed past lease TTL; stepping down to Worker: {e:#}"
                            );
                            last_renewed = None;
                            consecutive_renew_errors = 0;
                            node.demote_to_worker().await;
                        } else {
                            warn!(
                                node_id = %node.node_id,
                                consecutive_renew_errors,
                                "Failed to renew cluster_leader_lease: {e:#}"
                            );
                        }
                    }
                }
            } else {
                last_renewed = None;
                consecutive_renew_errors = 0;
            }
            let effective_role = node.current_role().await;
            let desired_label = if effective_role == NodeRole::Main {
                "main"
            } else {
                "worker"
            };
            if last_label != Some(desired_label) && sync_k8s_pod_role_label(desired_label).await {
                last_label = Some(desired_label);
            }
        }
    })
}

/// Patch the local Kubernetes Pod's `prx-waf.sylvode.org/cluster-role` label
/// when running inside a cluster with downward API env vars and a mounted
/// service-account token. Returns `true` when synced or not running in K8s.
async fn sync_k8s_pod_role_label(role_label: &str) -> bool {
    let (Ok(api_host), Ok(pod_name), Ok(pod_ns)) = (
        std::env::var("KUBERNETES_SERVICE_HOST"),
        std::env::var("POD_NAME"),
        std::env::var("POD_NAMESPACE"),
    ) else {
        return true;
    };
    let token_path = "/var/run/secrets/kubernetes.io/serviceaccount/token";
    let ca_path = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";
    let Ok(token) = tokio::fs::read_to_string(token_path).await else {
        return true;
    };
    let port = std::env::var("KUBERNETES_SERVICE_PORT").unwrap_or_else(|_| "443".to_owned());
    let mut builder = reqwest::Client::builder().timeout(std::time::Duration::from_secs(5));
    if let Ok(ca_pem) = tokio::fs::read(ca_path).await
        && let Ok(cert) = reqwest::Certificate::from_pem(&ca_pem)
    {
        builder = builder.add_root_certificate(cert);
    }
    let Ok(client) = builder.build() else {
        return false;
    };
    let url = format!("https://{api_host}:{port}/api/v1/namespaces/{pod_ns}/pods/{pod_name}");
    let body = serde_json::json!({
        "metadata": {
            "labels": {
                "prx-waf.sylvode.org/cluster-role": role_label
            }
        }
    });
    match client
        .patch(&url)
        .bearer_auth(token.trim())
        .header("content-type", "application/merge-patch+json")
        .json(&body)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => true,
        Ok(resp) => {
            warn!(
                status = %resp.status(),
                role_label,
                "Kubernetes leader pod-label patch returned non-2xx"
            );
            false
        }
        Err(e) => {
            warn!(role_label, "Kubernetes leader pod-label patch failed: {e}");
            false
        }
    }
}
