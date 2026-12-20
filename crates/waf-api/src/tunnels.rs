//! Authorized reverse-tunnel REST API and WebSocket server endpoint.
//!
//! Tunnels bind an authorized site (`host_code`) to a pre-registered upstream
//! behind NAT. `/ws/tunnel` authenticates the bearer token and verifies the
//! tunnel is enabled and non-revoked **before** upgrading to WebSocket, then
//! multiplexes post-WAF HTTP requests (`REQ_JSON` / `RSP_JSON`) over the live
//! connection.

use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, Query, State, WebSocketUpgrade},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::feature_status;
use crate::state::AppState;
use gateway::{FRAME_RSP_PREFIX, TunnelConfig, TunnelConnection, TunnelHttpResponse, generate_token, hash_token};
use waf_common::features::TUNNELS;
use waf_storage::models::CreateTunnel;

// ─── REST handlers ─────────────────────────────────────────────────────────────

/// GET /api/tunnels — list configured tunnels with live connectivity and stream stats.
pub async fn list_tunnels(State(state): State<Arc<AppState>>) -> ApiResult<Json<Value>> {
    let rows = state.db.list_tunnels().await?;
    let live = state.tunnel_registry.list_status().await;
    let list: Vec<Value> = rows
        .iter()
        .map(|r| {
            let status = live.iter().find(|s| s.id == r.id);
            let connected = status.is_some_and(|s| s.connected);
            let revoked = r.revoked_at.is_some();
            json!({
                "id": r.id,
                "tenant_id": r.tenant_id,
                "name": r.name,
                "host_code": r.host_code,
                "target_host": r.target_host,
                "target_port": r.target_port,
                "enabled": r.enabled,
                "revoked": revoked,
                "revoked_at": r.revoked_at,
                "revoked_reason": r.revoked_reason,
                "status": if revoked { "revoked" } else if connected { "connected" } else { "disconnected" },
                "connected": connected,
                "max_concurrent_streams": r.max_concurrent_streams,
                "request_timeout_ms": r.request_timeout_ms,
                "active_streams": status.map_or(0, |s| s.active_streams),
                "requests_forwarded": status.map_or(0, |s| s.requests_forwarded),
                "request_errors": status.map_or(0, |s| s.request_errors),
                "last_error": status.and_then(|s| s.last_error.clone()).or_else(|| r.last_error.clone()),
                "last_seen": r.last_seen,
                "created_at": r.created_at,
                "forwards_traffic": r.enabled && !revoked && connected,
            })
        })
        .collect();
    Ok(Json(json!({
        "tunnels": list,
        "applied_to_traffic": true,
        "feature": feature_status::status_json(TUNNELS),
    })))
}

#[derive(Debug, Deserialize)]
pub struct CreateTunnelRequest {
    pub name: String,
    pub target_host: String,
    pub target_port: i32,
    #[serde(default)]
    pub host_code: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub max_concurrent_streams: Option<i32>,
    #[serde(default)]
    pub request_timeout_ms: Option<i32>,
}

/// POST /api/tunnels — create a site-bound tunnel and issue its bearer token once.
pub async fn create_tunnel(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateTunnelRequest>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let name = req.name.trim();
    if name.is_empty() || name.len() > 128 {
        return Err(ApiError::BadRequest(
            "tunnel name must be 1 to 128 characters".to_owned(),
        ));
    }
    let target_host = req.target_host.trim();
    if target_host.is_empty() || target_host.len() > 255 {
        return Err(ApiError::BadRequest("target_host is required".to_owned()));
    }
    if !(1..=65535).contains(&req.target_port) {
        return Err(ApiError::BadRequest("target_port must be 1..=65535".to_owned()));
    }
    if let Some(ref host_code) = req.host_code {
        let exists =
            state.db.get_host_by_code(host_code).await?.is_some() || state.sites.config_site(host_code).is_some();
        if !exists {
            return Err(ApiError::Unprocessable(format!("site '{host_code}' is not registered")));
        }
    }

    let plain_token = generate_token();
    let token_hash = hash_token(&plain_token);
    let create = CreateTunnel {
        name: name.to_owned(),
        token: plain_token.clone(),
        target_host: target_host.to_owned(),
        target_port: req.target_port,
        host_code: req.host_code.clone(),
        enabled: req.enabled,
        max_concurrent_streams: req.max_concurrent_streams,
        request_timeout_ms: req.request_timeout_ms,
    };
    let row = state.db.create_tunnel(&create, &token_hash).await?;

    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let port_u16 = row.target_port as u16;
    state
        .tunnel_registry
        .register(TunnelConfig {
            id: row.id,
            name: row.name.clone(),
            token_hash,
            host_code: row.host_code.clone(),
            target_host: row.target_host.clone(),
            target_port: port_u16,
            enabled: row.enabled,
            revoked: false,
            max_concurrent_streams: usize::try_from(row.max_concurrent_streams).unwrap_or(128),
            request_timeout_ms: u64::try_from(row.request_timeout_ms).unwrap_or(30_000),
        })
        .await;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "success": true,
            "data": {
                "id": row.id,
                "name": row.name,
                "host_code": row.host_code,
                "target_host": row.target_host,
                "target_port": row.target_port,
                "enabled": row.enabled,
                "connected": false,
                "token": plain_token,
            }
        })),
    ))
}

/// POST /api/tunnels/:id/enable
pub async fn enable_tunnel(State(state): State<Arc<AppState>>, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    let Some(row) = state.db.set_tunnel_enabled(id, true).await? else {
        return Err(ApiError::NotFound(format!(
            "Active tunnel {id} not found (may be revoked)"
        )));
    };
    state.tunnel_registry.set_enabled(id, true).await;
    Ok(Json(json!({ "success": true, "enabled": row.enabled })))
}

/// POST /api/tunnels/:id/disable
pub async fn disable_tunnel(State(state): State<Arc<AppState>>, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    let Some(row) = state.db.set_tunnel_enabled(id, false).await? else {
        return Err(ApiError::NotFound(format!("Active tunnel {id} not found")));
    };
    state.tunnel_registry.set_enabled(id, false).await;
    Ok(Json(json!({ "success": true, "enabled": row.enabled })))
}

#[derive(Debug, Default, Deserialize)]
pub struct RevokeTunnelRequest {
    #[serde(default)]
    pub reason: Option<String>,
}

/// POST /api/tunnels/:id/revoke — permanently revoke a tunnel token and drop its live session.
pub async fn revoke_tunnel(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    body: Option<Json<RevokeTunnelRequest>>,
) -> ApiResult<Json<Value>> {
    let reason = body.and_then(|Json(b)| b.reason);
    let Some(row) = state.db.revoke_tunnel(id, reason.as_deref()).await? else {
        return Err(ApiError::NotFound(format!("Tunnel {id} not found")));
    };
    state.tunnel_registry.revoke(id).await;
    Ok(Json(json!({
        "success": true,
        "revoked": true,
        "revoked_at": row.revoked_at,
        "revoked_reason": row.revoked_reason,
    })))
}

/// DELETE /api/tunnels/:id
pub async fn delete_tunnel(State(state): State<Arc<AppState>>, Path(id): Path<Uuid>) -> ApiResult<StatusCode> {
    state.tunnel_registry.unregister(id).await;
    if state.db.delete_tunnel(id).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::NotFound(format!("Tunnel {id} not found")))
    }
}

// ─── WebSocket tunnel endpoint ────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct TunnelConnectQuery {
    token: Option<String>,
}

fn extract_tunnel_token(headers: &HeaderMap, q: &TunnelConnectQuery) -> Option<String> {
    if let Some(auth) = headers.get(axum::http::header::AUTHORIZATION)
        && let Ok(s) = auth.to_str()
        && let Some(token) = s.strip_prefix("Bearer ")
    {
        return Some(token.to_string());
    }
    if let Some(ref token) = q.token {
        warn!(
            "Tunnel WebSocket auth via ?token= query parameter is deprecated; use Authorization: Bearer header instead"
        );
        return Some(token.clone());
    }
    None
}

/// GET /ws/tunnel — WebSocket endpoint for tunnel connector clients.
///
/// Authenticates the bearer token and verifies the tunnel is enabled and
/// non-revoked **before** accepting the WebSocket upgrade.
pub async fn ws_tunnel(
    State(state): State<Arc<AppState>>,
    Query(q): Query<TunnelConnectQuery>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> axum::response::Response {
    let Some(token) = extract_tunnel_token(&headers, &q) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "token required — use Authorization: Bearer header" })),
        )
            .into_response();
    };

    let token_hash = hash_token(&token);
    let cfg = match state.db.get_tunnel_by_token_hash(&token_hash).await {
        Ok(Some(c)) if c.enabled && c.revoked_at.is_none() => c,
        Ok(_) => {
            warn!("Tunnel authentication rejected before upgrade (unknown, disabled, or revoked token)");
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "invalid, disabled, or revoked tunnel token" })),
            )
                .into_response();
        }
        Err(e) => {
            warn!("Tunnel authentication DB error: {e}");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": "tunnel authentication unavailable" })),
            )
                .into_response();
        }
    };

    let registry = state.tunnel_registry.clone();
    let db = state.db.clone();

    ws.on_upgrade(move |socket| async move {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(64);
        let tunnel_id = cfg.id;
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let target_port = cfg.target_port as u16;
        let max_streams = usize::try_from(cfg.max_concurrent_streams).unwrap_or(128);
        let timeout_ms = u64::try_from(cfg.request_timeout_ms).unwrap_or(30_000);

        // Ensure config entry is present in the live registry before connecting.
        registry
            .register(TunnelConfig {
                id: tunnel_id,
                name: cfg.name.clone(),
                token_hash: cfg.token_hash.clone(),
                host_code: cfg.host_code.clone(),
                target_host: cfg.target_host.clone(),
                target_port,
                enabled: cfg.enabled,
                revoked: cfg.revoked_at.is_some(),
                max_concurrent_streams: max_streams,
                request_timeout_ms: timeout_ms,
            })
            .await;

        let conn = TunnelConnection::with_limits(
            tunnel_id,
            cfg.name.clone(),
            cfg.host_code.clone(),
            cfg.target_host.clone(),
            target_port,
            max_streams,
            timeout_ms,
            tx,
        );
        registry.connect(conn.clone()).await;
        let _ = db.update_tunnel_status(tunnel_id, "connected").await;

        let (mut ws_sink, mut ws_stream) = socket.split();
        let _ = ws_sink.send(axum::extract::ws::Message::Text("OK".into())).await;
        info!(tunnel = %cfg.name, host_code = ?cfg.host_code, "Tunnel WebSocket session established");

        let mut keepalive = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            tokio::select! {
                _ = keepalive.tick() => {
                    if ws_sink.send(axum::extract::ws::Message::Text("PING".into())).await.is_err() {
                        break;
                    }
                }
                Some(out_msg) = rx.recv() => {
                    if ws_sink.send(axum::extract::ws::Message::Text(out_msg.into())).await.is_err() {
                        break;
                    }
                }
                msg = ws_stream.next() => {
                    match msg {
                        Some(Ok(axum::extract::ws::Message::Text(text))) => {
                            conn.touch().await;
                            let trimmed = text.trim();
                            if trimmed == "PONG" {
                                debug!(tunnel = %cfg.name, "Tunnel PONG received");
                            } else if let Some(json_str) = trimmed.strip_prefix(FRAME_RSP_PREFIX) {
                                match serde_json::from_str::<TunnelHttpResponse>(json_str) {
                                    Ok(rsp) => {
                                        if !conn.resolve_response(rsp) {
                                            debug!(tunnel = %cfg.name, "Tunnel response arrived after timeout");
                                        }
                                    }
                                    Err(e) => warn!(tunnel = %cfg.name, "Invalid tunnel RSP_JSON frame: {e}"),
                                }
                            } else {
                                debug!(tunnel = %cfg.name, "Tunnel message: {trimmed}");
                            }
                        }
                        Some(Ok(axum::extract::ws::Message::Ping(p))) => {
                            conn.touch().await;
                            let _ = ws_sink.send(axum::extract::ws::Message::Pong(p)).await;
                        }
                        Some(Ok(axum::extract::ws::Message::Close(_))) | None => break,
                        Some(Err(e)) => {
                            warn!(tunnel = %cfg.name, "Tunnel WS error: {e}");
                            break;
                        }
                        _ => {}
                    }
                }
            }
        }

        registry.disconnect(tunnel_id).await;
        let _ = db.update_tunnel_status(tunnel_id, "disconnected").await;
        info!(tunnel = %cfg.name, "Tunnel WebSocket session closed");
    })
}
