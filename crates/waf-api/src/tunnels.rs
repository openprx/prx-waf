//! Tunnel API handlers + WebSocket tunnel server endpoint.
//!
//! Tunnels are experimental (A06): a client registers and is kept alive, but no
//! proxied request is forwarded through a tunnel. Creating tunnels is refused;
//! stored tunnels stay listed, connectable and deletable.

use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, Query, State, WebSocketUpgrade},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::json;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::feature_status;
use crate::state::AppState;
use gateway::{TunnelConnection, hash_token};
use waf_common::features::TUNNELS;

// ─── REST handlers ─────────────────────────────────────────────────────────────

/// GET /api/tunnels
pub async fn list_tunnels(State(state): State<Arc<AppState>>) -> ApiResult<Json<serde_json::Value>> {
    let rows = state.db.list_tunnels().await?;
    let live = state.tunnel_registry.list_status().await;
    let list: Vec<serde_json::Value> = rows
        .iter()
        .map(|r| {
            let status = live.iter().find(|s| s.id == r.id);
            let connected = status.is_some_and(|s| s.connected);
            json!({
                "id": r.id,
                "name": r.name,
                "target_host": r.target_host,
                "target_port": r.target_port,
                "enabled": r.enabled,
                "connected": connected,
                "last_seen": r.last_seen,
                "created_at": r.created_at,
                "forwards_traffic": false,
            })
        })
        .collect();
    Ok(Json(json!({
        "tunnels": list,
        "applied_to_traffic": false,
        "feature": feature_status::status_json(TUNNELS),
    })))
}

/// POST /api/tunnels — refused (`422`) before anything is stored (A06).
///
/// A tunnel client can register and is kept alive, but no proxied request is
/// forwarded through a tunnel, so a new tunnel would be a credential for a
/// path that carries no traffic. Tunnels stored by an earlier release stay
/// listed, their clients can still connect, and they can be deleted.
pub async fn create_tunnel() -> axum::response::Response {
    feature_status::refuse(TUNNELS, "Creating a tunnel")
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

/// Extract the tunnel pre-shared token from the request.
///
/// Priority (mirrors `websocket.rs`'s `extract_ws_token`):
///   1. `Authorization: Bearer <token>` header (preferred — never logged)
///   2. `?token=<token>` query parameter (deprecated — may end up in access
///      logs / proxy logs / browser history)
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

/// GET /ws/tunnel — WebSocket endpoint for tunnel client connections.
///
/// The client should pass `Authorization: Bearer <plain-text-token>`;
/// `?token=<plain-text-token>` in the query string is still accepted for
/// backward compatibility but is deprecated (logs a warning) since it can
/// leak into access logs. After the WebSocket handshake the server sends
/// `OK` on success or closes the connection with a 4401 close code on auth
/// failure.
pub async fn ws_tunnel(
    State(state): State<Arc<AppState>>,
    Query(q): Query<TunnelConnectQuery>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> axum::response::Response {
    let Some(token) = extract_tunnel_token(&headers, &q) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "token required — use Authorization header" })),
        )
            .into_response();
    };

    let token_hash = hash_token(&token);
    let registry = state.tunnel_registry.clone();
    let db = state.db.clone();

    // Authenticate before upgrading
    let cfg = state.db.get_tunnel_by_token_hash(&token_hash).await;

    ws.on_upgrade(move |socket| async move {
        let cfg = match cfg {
            Ok(Some(c)) if c.enabled => c,
            _ => {
                warn!("Tunnel auth failed");
                return;
            }
        };

        // Register in live connections
        let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(32);
        let tunnel_id = cfg.id;
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let target_port = cfg.target_port as u16;
        let conn = TunnelConnection::new(tunnel_id, cfg.name.clone(), cfg.target_host.clone(), target_port, tx);
        registry.connect(conn.clone()).await;
        let _ = db.update_tunnel_status(tunnel_id, "connected").await;

        let (mut ws_sink, mut ws_stream) = socket.split();

        // Send OK greeting
        let _ = ws_sink.send(axum::extract::ws::Message::Text("OK".into())).await;

        info!(tunnel = %cfg.name, "Tunnel WebSocket session started");

        loop {
            tokio::select! {
                // Outbound: messages from handlers to the tunnel client
                msg = rx.recv() => {
                    match msg {
                        Some(m) => {
                            if ws_sink.send(axum::extract::ws::Message::Text(m.into())).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    }
                }
                // Inbound: messages from the tunnel client
                frame = ws_stream.next() => {
                    match frame {
                        Some(Ok(axum::extract::ws::Message::Text(txt))) => {
                            debug!(tunnel = %cfg.name, msg = %txt, "Tunnel msg");
                            conn.touch().await;
                            if txt.starts_with("PONG") {
                                // keepalive — no action needed
                            }
                        }
                        Some(Ok(axum::extract::ws::Message::Close(_))) | None => break,
                        _ => {}
                    }
                }
            }
        }

        registry.disconnect(tunnel_id).await;
        let _ = db.update_tunnel_status(tunnel_id, "disconnected").await;
        info!(tunnel = %cfg.name, "Tunnel WebSocket session ended");
    })
}
