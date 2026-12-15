//! A09: the cluster Main is the only management write entry.
//!
//! Every write route of the admin API is sent through the full router, signed
//! in as an administrator, on a worker, on a candidate, on the Main and on a
//! standalone node. On a node that is not the Main each one is refused with
//! `409 {"code": "cluster_not_main"}` naming the Main, before its handler runs
//! (the database here never connects, so a handler that ran would answer
//! something else). Reads and the three node-local writes pass.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64};

use crate::AppState;
use crate::auth::generate_access_token;
use crate::server::build_router;
use crate::sites::SiteRuntime;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use gateway::{HostRouter, ResponseCache, TunnelRegistry};
use serde_json::Value;
use tower::ServiceExt;
use waf_cluster::{NodeState, PeerInfo, StorageMode};
use waf_common::config::{ClusterConfig, NodeRole};
use waf_engine::{PluginManager, WafEngine, WafEngineConfig};
use waf_storage::Database;

type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

const SECRET: &str = "a-cluster-write-test-secret-that-is-long-enough-0123456789";
const ID: &str = "00000000-0000-0000-0000-000000000001";

/// Every write route of the admin API, by class (method, path).
const WRITES: &[(&str, &str, &str)] = &[
    ("hosts", "POST", "/api/hosts"),
    ("hosts", "PUT", "/api/hosts/{id}"),
    ("hosts", "DELETE", "/api/hosts/{id}"),
    ("ip and url lists", "POST", "/api/allow-ips"),
    ("ip and url lists", "DELETE", "/api/allow-ips/{id}"),
    ("ip and url lists", "POST", "/api/block-ips"),
    ("ip and url lists", "DELETE", "/api/block-ips/{id}"),
    ("ip and url lists", "POST", "/api/allow-urls"),
    ("ip and url lists", "DELETE", "/api/allow-urls/{id}"),
    ("ip and url lists", "POST", "/api/block-urls"),
    ("ip and url lists", "DELETE", "/api/block-urls/{id}"),
    ("reload", "POST", "/api/reload"),
    ("reload", "POST", "/api/rules/reload"),
    ("custom rules", "POST", "/api/custom-rules"),
    ("custom rules", "PUT", "/api/custom-rules/{id}"),
    ("custom rules", "DELETE", "/api/custom-rules/{id}"),
    ("bot patterns", "POST", "/api/bot-patterns"),
    ("bot patterns", "PUT", "/api/bot-patterns/{id}"),
    ("bot patterns", "DELETE", "/api/bot-patterns/{id}"),
    ("rule overrides", "POST", "/api/rules/overrides"),
    ("rule overrides", "PUT", "/api/rules/overrides/{id}"),
    ("rule overrides", "DELETE", "/api/rules/overrides/{id}"),
    ("sensitive patterns", "POST", "/api/sensitive-patterns"),
    ("sensitive patterns", "DELETE", "/api/sensitive-patterns/{id}"),
    ("hotlink", "POST", "/api/hotlink-config"),
    ("backends", "POST", "/api/lb-backends"),
    ("backends", "PUT", "/api/lb-backends/{id}"),
    ("backends", "DELETE", "/api/lb-backends/{id}"),
    ("certificates", "POST", "/api/certificates"),
    ("certificates", "DELETE", "/api/certificates/{id}"),
    ("notifications", "POST", "/api/notifications"),
    ("notifications", "PUT", "/api/notifications/{id}"),
    ("notifications", "DELETE", "/api/notifications/{id}"),
    ("notifications", "POST", "/api/notifications/{id}/test"),
    ("plugins", "POST", "/api/plugins"),
    ("plugins", "DELETE", "/api/plugins/{id}"),
    ("plugins", "POST", "/api/plugins/{id}/enable"),
    ("plugins", "POST", "/api/plugins/{id}/disable"),
    ("tunnels", "POST", "/api/tunnels"),
    ("tunnels", "DELETE", "/api/tunnels/{id}"),
    ("cluster", "POST", "/api/cluster/token"),
    ("cluster", "POST", "/api/cluster/nodes/remove"),
    ("crowdsec", "DELETE", "/api/crowdsec/decisions/{id}"),
    ("crowdsec", "PUT", "/api/crowdsec/config"),
    ("accounts", "POST", "/api/admin/users/totp-reset"),
    ("accounts", "POST", "/api/account/totp/setup"),
    ("accounts", "POST", "/api/account/totp/verify"),
    ("accounts", "POST", "/api/account/totp/disable"),
];

/// Writes that store nothing and change no policy; allowed on a worker.
const NODE_LOCAL: &[(&str, &str)] = &[
    ("POST", "/api/custom-rules/dry-run"),
    ("DELETE", "/api/cache"),
    ("DELETE", "/api/cache/host/example.com"),
    ("DELETE", "/api/cache/key"),
    ("POST", "/api/crowdsec/test"),
];

fn node(role: &str) -> Fallible<Arc<NodeState>> {
    let cfg = ClusterConfig {
        node_id: format!("{role}-node"),
        role: role.to_owned(),
        ..ClusterConfig::default()
    };
    Ok(Arc::new(NodeState::new(cfg, StorageMode::Full)?))
}

/// A worker that knows the Main from its peer list.
async fn worker_with_main() -> Fallible<Arc<NodeState>> {
    let worker = node("worker")?;
    worker.peers.write().await.push(PeerInfo {
        node_id: "main-a".to_owned(),
        addr: SocketAddr::from(([10, 0, 0, 1], 16851)),
        role: NodeRole::Main,
        last_seen_ms: 0,
    });
    Ok(worker)
}

fn state(cluster: Option<Arc<NodeState>>) -> Fallible<Arc<AppState>> {
    let db = Arc::new(Database::connect_lazy_for_tests()?);
    let engine = Arc::new(WafEngine::new(Arc::clone(&db), WafEngineConfig::default()));
    let sites = Arc::new(SiteRuntime::new(Arc::new(HostRouter::new())));
    Ok(Arc::new(AppState {
        db,
        engine,
        router: Arc::clone(sites.router()),
        sites,
        request_counter: Arc::new(AtomicU64::new(0)),
        blocked_counter: Arc::new(AtomicU64::new(0)),
        ws_connections: Arc::new(AtomicU32::new(0)),
        jwt_secret: SECRET.to_owned(),
        notif_rate_limiter: crate::notifications::new_rate_limiter(),
        cache: ResponseCache::new(0, 60, 3600),
        plugin_manager: Arc::new(PluginManager::new()),
        tunnel_registry: TunnelRegistry::new(),
        crowdsec_cache: None,
        crowdsec_client: None,
        crowdsec_lapi_url: None,
        community_reporter: None,
        cluster_state: cluster,
        cors_origins: Vec::new(),
        security_config: waf_common::config::SecurityConfig::default(),
        rate_limiter: None,
        login_rate_limiter: None,
        certs: None,
        governance: Arc::default(),
    }))
}

/// Send `method path` with an empty JSON object as an administrator.
async fn send(state: &Arc<AppState>, method: &str, path: &str, role: &str) -> Fallible<(StatusCode, Value)> {
    let token = generate_access_token(super::grant(state.as_ref(), role), "tester", role, SECRET)?;
    let mut request = Request::builder()
        .method(method)
        .uri(path.replace("{id}", ID))
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from("{}"))?;
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40_000))));
    let response = build_router(Arc::clone(state)).oneshot(request).await?;
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024).await?;
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Ok((status, body))
}

fn refused(status: StatusCode, body: &Value) -> bool {
    status == StatusCode::CONFLICT && body["code"] == "cluster_not_main"
}

#[tokio::test]
async fn every_write_class_is_refused_on_a_worker_naming_the_main() -> Fallible<()> {
    let state = state(Some(worker_with_main().await?))?;
    for (class, method, path) in WRITES {
        let (status, body) = send(&state, method, path, "admin").await?;
        assert!(refused(status, &body), "{class}: {method} {path} -> {status} {body}");
        assert_eq!(body["role"], "worker", "{method} {path}");
        assert_eq!(body["main"]["node_id"], "main-a", "{method} {path}");
        assert_eq!(body["main"]["cluster_addr"], "10.0.0.1:16851", "{method} {path}");
        let error = body["error"].as_str().unwrap_or_default();
        assert!(
            error.contains("main node 'main-a'") && error.contains("Nothing was changed"),
            "{error}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn reads_and_node_local_writes_pass_on_a_worker() -> Fallible<()> {
    let state = state(Some(worker_with_main().await?))?;
    for path in [
        "/api/cluster/status",
        "/api/plugins",
        "/api/system/features",
        "/api/status",
    ] {
        let (status, body) = send(&state, "GET", path, "admin").await?;
        assert!(!refused(status, &body), "GET {path} -> {status} {body}");
    }
    for (method, path) in NODE_LOCAL {
        let (status, body) = send(&state, method, path, "admin").await?;
        assert!(!refused(status, &body), "{method} {path} -> {status} {body}");
    }
    Ok(())
}

#[tokio::test]
async fn a_candidate_without_a_known_main_refuses_and_says_so() -> Fallible<()> {
    let candidate = node("worker")?;
    candidate.transition_to(NodeRole::Candidate).await;
    let state = state(Some(candidate))?;
    let (status, body) = send(&state, "POST", "/api/custom-rules", "admin").await?;
    assert!(refused(status, &body), "{status} {body}");
    assert_eq!(body["role"], "candidate");
    assert_eq!(body["main"], Value::Null);
    let error = body["error"].as_str().unwrap_or_default();
    assert!(error.contains("no main node is known yet"), "{error}");
    Ok(())
}

#[tokio::test]
async fn the_admin_gate_answers_before_the_cluster_guard() -> Fallible<()> {
    // A non-admin learns nothing about the cluster from a refused write.
    let state = state(Some(worker_with_main().await?))?;
    let (status, body) = send(&state, "POST", "/api/hosts", "viewer").await?;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    Ok(())
}

#[tokio::test]
async fn the_main_and_a_standalone_node_are_not_affected() -> Fallible<()> {
    for state in [state(Some(node("main")?))?, state(None)?] {
        for (class, method, path) in WRITES.iter().filter(|(class, _, _)| {
            // The handlers behind these reach the database or the plugin and
            // tunnel refusals; one per class is enough to show the guard lets
            // them through.
            matches!(*class, "hosts" | "custom rules" | "plugins" | "tunnels" | "cluster")
        }) {
            let (status, body) = send(&state, method, path, "admin").await?;
            assert!(!refused(status, &body), "{class}: {method} {path} -> {status} {body}");
        }
    }
    Ok(())
}
