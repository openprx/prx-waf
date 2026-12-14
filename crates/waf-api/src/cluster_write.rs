//! The Main node is the only management write entry of a cluster (A09).
//!
//! A management write on a worker used to land in the worker's own database
//! and engine, while the cluster sync hook (see `cluster_sync_hook`) skipped
//! the broadcast: the change took effect on that one node, was never sent to
//! the others, and was overwritten by the next sync from the Main. There is no
//! API forwarding path to the Main (the `ApiForward` frames exist in the
//! cluster protocol, but no node installs a handler and no API code sends
//! them), so every write is refused on a node that is not the Main, the same
//! way for every route: `409 Conflict` naming the Main when it is known.
//!
//! What stays available on a worker: every read, and the three writes that
//! store nothing and change no policy — the custom-rule dry run, this node's
//! response-cache flushes and the `CrowdSec` connectivity test. Sign-in
//! (`/api/auth/*`) is not a management write and is not behind this guard.
//!
//! A standalone node (no `[cluster]`) and the Main are not affected.

use std::sync::Arc;

use axum::Json;
use axum::body::Body;
use axum::extract::{MatchedPath, State};
use axum::http::{Method, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use waf_cluster::NodeState;
use waf_common::config::NodeRole;

/// Writes that store nothing and change no policy, by route pattern.
const NODE_LOCAL_WRITES: [&str; 5] = [
    "/api/custom-rules/dry-run",
    "/api/cache",
    "/api/cache/host/{host}",
    "/api/cache/key",
    "/api/crowdsec/test",
];

/// Stable `code` of the refusal, for scripts.
pub const NOT_MAIN: &str = "cluster_not_main";

const fn is_write(method: &Method) -> bool {
    !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// The Main this node knows: its id, and its cluster address when the peer
/// list has it.
async fn known_main(node: &NodeState) -> Option<(String, Option<String>)> {
    let verified = node.main_node_id().await;
    let peers = node.peers.read().await.clone();
    let id = match verified {
        Some(id) => id,
        None => peers.iter().find(|p| p.role == NodeRole::Main)?.node_id.clone(),
    };
    let addr = peers.iter().find(|p| p.node_id == id).map(|p| p.addr.to_string());
    Some((id, addr))
}

/// The refusal of a write on `node`, or `None` when the write may proceed.
///
/// `route` is the matched route pattern (`/api/hosts/{id}`), falling back to
/// the request path.
pub async fn refusal(node: Option<&Arc<NodeState>>, method: &Method, route: &str) -> Option<Response> {
    let node = node?;
    if !is_write(method) || NODE_LOCAL_WRITES.contains(&route) {
        return None;
    }
    let role = node.current_role().await;
    if role == NodeRole::Main {
        return None;
    }
    let role_name = match role {
        NodeRole::Worker => "worker",
        NodeRole::Candidate | NodeRole::Main => "candidate",
    };
    let main = known_main(node).await;
    let error = match &main {
        Some((id, Some(addr))) => format!(
            "This node ('{}') is a cluster {role_name}; management changes are accepted only on \
             the main node '{id}' (cluster address {addr}). Nothing was changed. Send the \
             request to the main node's admin API; it reaches this node through cluster sync.",
            node.node_id
        ),
        Some((id, None)) => format!(
            "This node ('{}') is a cluster {role_name}; management changes are accepted only on \
             the main node '{id}'. Nothing was changed. Send the request to the main node's admin \
             API; it reaches this node through cluster sync.",
            node.node_id
        ),
        None => format!(
            "This node ('{}') is a cluster {role_name} and no main node is known yet (an \
             election may be in progress); management changes are accepted only on the main \
             node. Nothing was changed. Retry on the main node once GET /api/cluster/status \
             names it.",
            node.node_id
        ),
    };
    let main_json = main.map(|(node_id, cluster_addr)| json!({ "node_id": node_id, "cluster_addr": cluster_addr }));
    Some(
        (
            StatusCode::CONFLICT,
            Json(json!({
                "success": false,
                "error": error,
                "code": NOT_MAIN,
                "role": role_name,
                "main": main_json,
            })),
        )
            .into_response(),
    )
}

/// Axum middleware: refuse management writes on a node that is not the
/// cluster Main. Its state is the node's cluster state (`None` when the node
/// is standalone).
pub async fn main_only_writes(State(node): State<Option<Arc<NodeState>>>, req: Request<Body>, next: Next) -> Response {
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map_or_else(|| req.uri().path().to_owned(), |m| m.as_str().to_owned());
    if let Some(refused) = refusal(node.as_ref(), req.method(), &route).await {
        return refused;
    }
    next.run(req).await
}
