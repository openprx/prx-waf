//! Health and readiness endpoints.
//!
//! * `GET /health` — liveness, unchanged: 200 with component status when the
//!   database answers, 503 otherwise. Container health checks use it.
//! * `GET /ready` — readiness (A10): 200 `{"status":"ready"}` only when the
//!   database answers **and** the CRS rule pack is complete (or the minimal
//!   pack was selected explicitly, or it is degraded and `[owasp]
//!   ready_when_degraded = true`); otherwise 503 `{"status":"not_ready"}`.
//!   Unauthenticated, like `/health`, so a load balancer can probe it, and
//!   for that reason it says nothing else: which component failed, the pack's
//!   path and its digest are for administrators only.
//! * `GET /api/system/readiness` — admin-only: the same verdict with the
//!   reasons, and the storage warnings (queue backlog, drops, write errors,
//!   database size), which never change the verdict.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::{Json, extract::State, http::StatusCode, response::IntoResponse};
use serde_json::{Value, json};

use crate::error::ApiResult;
use crate::rules::pack_json;
use crate::state::AppState;

/// How long the readiness probe waits for a database connection.
const READINESS_DB_TIMEOUT: Duration = Duration::from_secs(3);

/// The inputs of the readiness verdict.
#[allow(clippy::struct_excessive_bools)]
struct Readiness {
    db_ok: bool,
    pack_ready: bool,
    listeners_ready: bool,
    restore_in_progress: bool,
}

impl Readiness {
    async fn probe(state: &AppState) -> Self {
        let db_ok = matches!(
            tokio::time::timeout(READINESS_DB_TIMEOUT, state.db.pool().acquire()).await,
            Ok(Ok(_))
        );
        let restore_in_progress = state.governance.restore_in_progress.load(Ordering::Acquire);
        let dynamic_unhealthy = state
            .governance
            .dynamic_listeners
            .as_ref()
            .is_some_and(|mgr| mgr.has_unhealthy_required_listener());
        let listeners_ready = if state.governance.dynamic_listeners.is_some() {
            state.governance.listeners_ready.load(Ordering::Acquire) && !dynamic_unhealthy
        } else {
            // Standalone unit tests construct `Governance::default()` without listeners.
            !restore_in_progress
        };
        Self {
            db_ok,
            pack_ready: state.engine.rule_pack_ready(),
            listeners_ready,
            restore_in_progress,
        }
    }

    const fn ready(&self) -> bool {
        self.db_ok && self.pack_ready && self.listeners_ready && !self.restore_in_progress
    }

    const fn code(&self) -> StatusCode {
        if self.ready() {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        }
    }

    const fn label(&self) -> &'static str {
        if self.ready() { "ready" } else { "not_ready" }
    }
}

/// GET /livez — pure process liveness probe (zero database or upstream I/O).
///
/// A transient database outage across multiple liveness probe periods will
/// never restart healthy data-plane pods serving traffic from memory.
pub async fn liveness_check() -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(json!({
            "status": "alive",
            "version": env!("CARGO_PKG_VERSION"),
        })),
    )
}

/// GET /startupz — startup completion probe.
///
/// Returns 200 once the rule pack is loaded, no restore is blocking startup,
/// and all required configured listeners (including TLS/QUIC when certificates
/// are present) are bound rather than failed.
pub async fn startup_check(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let pack_ready = state.engine.rule_pack_ready();
    let restore_in_progress = state.governance.restore_in_progress.load(Ordering::Acquire);
    let listeners_ok = state.governance.dynamic_listeners.as_ref().is_none_or(|mgr| {
        state.governance.listeners_ready.load(Ordering::Acquire) && !mgr.has_unhealthy_required_listener()
    });
    let started = pack_ready && !restore_in_progress && listeners_ok;
    let code = if started {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        code,
        Json(json!({
            "status": if started { "started" } else { "starting" },
        })),
    )
}

/// GET /ready & GET /readyz — the bare verdict, for unauthenticated probes.
pub async fn readiness_check(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let readiness = Readiness::probe(&state).await;
    (readiness.code(), Json(json!({ "status": readiness.label() }))).into_response()
}

/// GET /api/system/readiness — the verdict with its reasons (admin only).
///
/// Always answers 200 when the caller is authorised; the verdict is in the
/// body, so the reasons stay readable while the process is not ready.
pub async fn readiness_detail(State(state): State<Arc<AppState>>) -> ApiResult<Json<Value>> {
    let readiness = Readiness::probe(&state).await;
    let owasp = state.engine.owasp_check();
    let summary = owasp.load_summary();
    let listener_snap = state.governance.dynamic_listeners.as_ref().map(|mgr| mgr.snapshot());
    Ok(Json(json!({
        "success": true,
        "data": {
            "status": readiness.label(),
            "components": {
                "database": if readiness.db_ok { "ok" } else { "error" },
                "rule_pack": pack_json(owasp.pack(), readiness.pack_ready),
                "listeners": if readiness.listeners_ready { "ok" } else { "degraded" },
                "listeners_detail": listener_snap,
                "restore_in_progress": readiness.restore_in_progress,
            },
            "rules": {
                "request_compiled": owasp.request_rule_count(),
                "response_compiled": owasp.response_rule_count(),
                "declared": summary.attempted,
                "rejected": summary.rejected.len(),
            },
            // Storage alerts (B09): conditions to act on before they cost
            // data. They do not change the verdict; a node with a backlog
            // still serves.
            "warnings": waf_common::metrics::storage_warnings(),
            "version": env!("CARGO_PKG_VERSION"),
        }
    })))
}

/// GET /api/system/manifest — the capability manifest of this process (A01).
///
/// Admin only. Version and commit, the CRS pack's
/// declared and compiled counts, the Lane 2 rule keys and the mode the lane
/// runs in now, and the status of the unfinished features. The committed
/// `docs/capabilities.json` is the same document for the shipped
/// configuration, without the commit.
pub async fn system_manifest(State(state): State<Arc<AppState>>) -> ApiResult<Json<Value>> {
    let (content_security, _) = state.engine.live_semantic_config();
    let cluster_enabled = state.cluster_state.is_some();
    let listener_snap = state.governance.dynamic_listeners.as_ref().map(|mgr| mgr.snapshot());
    let tls_serving = listener_snap.as_ref().map_or_else(
        || state.certs.is_some(),
        |s| s.tls_status == gateway::dynamic_tls::ListenerStatus::Listening,
    );
    let http3_enabled = listener_snap.as_ref().is_some_and(|s| s.quic_configured_addr.is_some());
    let http3_serving = listener_snap
        .as_ref()
        .is_some_and(|s| s.quic_status == gateway::dynamic_tls::ListenerStatus::Listening);
    let plugins = state.plugin_manager.list().await;
    let wasm_enabled = plugins.iter().any(|p| p.enabled);
    let tunnels_connected = state
        .tunnel_registry
        .list_status()
        .await
        .into_iter()
        .filter(|t| t.connected)
        .count();
    let manifest = waf_engine::CapabilityManifest::build(
        crate::build_info::VERSION,
        crate::build_info::git_sha(),
        "running",
        &state.engine.owasp_check(),
        &content_security,
    )
    .with_build_provenance(
        crate::build_info::BUILD_CHANNEL,
        crate::build_info::GIT_DIRTY,
        crate::build_info::UI_DIGEST,
        crate::build_info::build_id(),
    )
    .with_live_context(waf_engine::LiveCapabilityContext {
        proxy_serving: true,
        tls_serving,
        http2_serving: tls_serving,
        http3_enabled,
        http3_serving,
        cluster_enabled,
        cluster_serving: cluster_enabled,
        wasm_enabled,
        tunnels_connected,
    });
    Ok(Json(json!({ "success": true, "data": manifest })))
}

/// GET /health
pub async fn health_check(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let db_ok = state.db.pool().acquire().await.is_ok();

    let plugins = state.plugin_manager.list().await;
    let tunnels = state.tunnel_registry.list_status().await;
    let connected_tunnels = tunnels.iter().filter(|t| t.connected).count();

    let cache_stats = state.cache.stats();

    let status: Value = json!({
        "status": if db_ok { "ok" } else { "degraded" },
        "components": {
            "database": if db_ok { "ok" } else { "error" },
            "waf_engine": "ok",
            "plugins": {
                "loaded": plugins.len(),
                "enabled": plugins.iter().filter(|p| p.enabled).count(),
            },
            "tunnels": {
                "configured": tunnels.len(),
                "connected": connected_tunnels,
            },
            "cache": {
                "entries": state.cache.entry_count(),
                "hits": cache_stats.hits,
                "misses": cache_stats.misses,
            },
        },
        "counters": {
            "total_requests": state.total_requests(),
            "total_blocked":  state.total_blocked(),
        },
        "version": env!("CARGO_PKG_VERSION"),
    });

    let code = if db_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (code, Json(status)).into_response()
}
