//! Authorized reverse-tunnel origin connector.
//!
//! A tunnel connector running behind NAT connects to `/ws/tunnel` with
//! `Authorization: Bearer <token>`. Once authenticated and bound to an
//! authorized site (`host_code`), the gateway forwards post-WAF HTTP requests
//! through the multiplexed WebSocket channel to the pre-registered upstream
//! `target_host:target_port`.
//!
//! Protocol (text frames):
//! - `S->C` `OK` — authenticated and registered
//! - `S->C` `REQ_JSON <json>` — serialized [`TunnelHttpRequest`]
//! - `C->S` `RSP_JSON <json>` — serialized [`TunnelHttpResponse`]
//! - `S->C` `PING` / `C->S` `PONG` — keepalive

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use tokio::sync::{RwLock, Semaphore, mpsc, oneshot};
use tracing::{info, warn};
use uuid::Uuid;

/// Prefix for multiplexed HTTP request frames sent to the connector.
pub const FRAME_REQ_PREFIX: &str = "REQ_JSON ";
/// Prefix for multiplexed HTTP response frames sent from the connector.
pub const FRAME_RSP_PREFIX: &str = "RSP_JSON ";

// ─── Wire frames ──────────────────────────────────────────────────────────────

/// One HTTP request sent from the WAF gateway to a connected tunnel client.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelHttpRequest {
    pub req_id: String,
    pub method: String,
    pub path_and_query: String,
    pub headers: Vec<(String, String)>,
    /// Base64-encoded request body (empty for bodyless requests).
    pub body_b64: String,
}

/// One HTTP response returned from the tunnel client to the WAF gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelHttpResponse {
    pub req_id: String,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    /// Base64-encoded response body.
    pub body_b64: String,
    #[serde(default)]
    pub error: Option<String>,
}

impl TunnelHttpRequest {
    #[must_use]
    pub fn from_parts(
        req_id: String,
        method: String,
        path_and_query: String,
        headers: Vec<(String, String)>,
        body: &[u8],
    ) -> Self {
        Self {
            req_id,
            method,
            path_and_query,
            headers,
            body_b64: base64::engine::general_purpose::STANDARD.encode(body),
        }
    }

    #[must_use]
    pub fn decode_body(&self) -> Option<Vec<u8>> {
        base64::engine::general_purpose::STANDARD.decode(&self.body_b64).ok()
    }
}

impl TunnelHttpResponse {
    #[must_use]
    pub fn from_parts(req_id: String, status: u16, headers: Vec<(String, String)>, body: &[u8]) -> Self {
        Self {
            req_id,
            status,
            headers,
            body_b64: base64::engine::general_purpose::STANDARD.encode(body),
            error: None,
        }
    }

    #[must_use]
    pub fn decode_body(&self) -> Option<Vec<u8>> {
        base64::engine::general_purpose::STANDARD.decode(&self.body_b64).ok()
    }
}

/// Failure modes when forwarding a request over a site's reverse tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelForwardError {
    /// Site has a configured tunnel, but it is disabled or revoked.
    DisabledOrRevoked,
    /// Site has a configured tunnel, but no connector is currently connected.
    Disconnected,
    /// Concurrent stream ceiling (`max_concurrent_streams`) reached.
    Overloaded,
    /// Connector failed to reply within `request_timeout_ms`.
    Timeout,
    /// Channel closed mid-flight or malformed frame.
    Transport(String),
}

impl std::fmt::Display for TunnelForwardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DisabledOrRevoked => write!(f, "site tunnel is disabled or revoked"),
            Self::Disconnected => write!(f, "site tunnel connector is disconnected"),
            Self::Overloaded => write!(f, "site tunnel concurrent stream limit reached"),
            Self::Timeout => write!(f, "site tunnel upstream request timed out"),
            Self::Transport(msg) => write!(f, "site tunnel transport error: {msg}"),
        }
    }
}

// ─── Tunnel info ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelStatus {
    pub id: Uuid,
    pub name: String,
    pub host_code: Option<String>,
    pub target_host: String,
    pub target_port: u16,
    pub enabled: bool,
    pub revoked: bool,
    pub connected: bool,
    pub active_streams: usize,
    pub max_concurrent_streams: usize,
    pub request_timeout_ms: u64,
    pub requests_forwarded: u64,
    pub request_errors: u64,
    pub last_error: Option<String>,
    pub last_seen: Option<DateTime<Utc>>,
}

// ─── Active tunnel connection ─────────────────────────────────────────────────

/// A live multiplexed tunnel connection backed by a WebSocket.
pub struct TunnelConnection {
    pub tunnel_id: Uuid,
    pub name: String,
    pub host_code: Option<String>,
    pub target_host: String,
    pub target_port: u16,
    /// Channel for sending text frames down to the tunnel client.
    pub tx: mpsc::Sender<String>,
    pub connected_at: Instant,
    pub last_seen: tokio::sync::Mutex<Option<Instant>>,
    pub max_concurrent_streams: usize,
    pub request_timeout_ms: u64,
    stream_permits: Arc<Semaphore>,
    pending: DashMap<String, oneshot::Sender<TunnelHttpResponse>>,
    active_streams: AtomicUsize,
    requests_forwarded: AtomicU64,
    request_errors: AtomicU64,
    last_error: parking_lot::Mutex<Option<String>>,
}

impl TunnelConnection {
    pub fn new(
        tunnel_id: Uuid,
        name: String,
        target_host: String,
        target_port: u16,
        tx: mpsc::Sender<String>,
    ) -> Arc<Self> {
        Self::with_limits(tunnel_id, name, None, target_host, target_port, 128, 30_000, tx)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_limits(
        tunnel_id: Uuid,
        name: String,
        host_code: Option<String>,
        target_host: String,
        target_port: u16,
        max_concurrent_streams: usize,
        request_timeout_ms: u64,
        tx: mpsc::Sender<String>,
    ) -> Arc<Self> {
        let cap = max_concurrent_streams.clamp(1, 4096);
        Arc::new(Self {
            tunnel_id,
            name,
            host_code,
            target_host,
            target_port,
            tx,
            connected_at: Instant::now(),
            last_seen: tokio::sync::Mutex::new(Some(Instant::now())),
            max_concurrent_streams: cap,
            request_timeout_ms: request_timeout_ms.clamp(500, 300_000),
            stream_permits: Arc::new(Semaphore::new(cap)),
            pending: DashMap::new(),
            active_streams: AtomicUsize::new(0),
            requests_forwarded: AtomicU64::new(0),
            request_errors: AtomicU64::new(0),
            last_error: parking_lot::Mutex::new(None),
        })
    }

    pub async fn ping(&self) {
        let _ = self.tx.send("PING".to_string()).await;
    }

    pub async fn touch(&self) {
        *self.last_seen.lock().await = Some(Instant::now());
    }

    /// Resolve an inbound `RSP_JSON` response frame from the connector.
    pub fn resolve_response(&self, resp: TunnelHttpResponse) -> bool {
        if let Some((_, tx)) = self.pending.remove(&resp.req_id) {
            let _ = tx.send(resp);
            return true;
        }
        false
    }

    /// Fail all in-flight pending requests when the WebSocket disconnects.
    pub fn abort_all_pending(&self, reason: &str) {
        *self.last_error.lock() = Some(reason.to_owned());
        let keys: Vec<String> = self.pending.iter().map(|e| e.key().clone()).collect();
        for key in keys {
            if let Some((_, tx)) = self.pending.remove(&key) {
                let _ = tx.send(TunnelHttpResponse {
                    req_id: key,
                    status: 502,
                    headers: Vec::new(),
                    body_b64: String::new(),
                    error: Some(reason.to_owned()),
                });
            }
        }
    }

    /// Forward one HTTP request over this tunnel connection with stream-limit
    /// and timeout enforcement.
    pub async fn forward(&self, req: TunnelHttpRequest) -> Result<TunnelHttpResponse, TunnelForwardError> {
        let Ok(_permit) = self.stream_permits.clone().try_acquire_owned() else {
            self.request_errors.fetch_add(1, Ordering::Relaxed);
            *self.last_error.lock() = Some("concurrent stream limit reached".to_owned());
            return Err(TunnelForwardError::Overloaded);
        };
        let frame = serde_json::to_string(&req)
            .map(|json| format!("{FRAME_REQ_PREFIX}{json}"))
            .map_err(|e| TunnelForwardError::Transport(e.to_string()))?;

        let (tx, rx) = oneshot::channel();
        let req_id = req.req_id.clone();
        self.pending.insert(req_id.clone(), tx);
        self.active_streams.fetch_add(1, Ordering::Relaxed);

        let send_res = self.tx.send(frame).await;
        if let Err(e) = send_res {
            self.pending.remove(&req_id);
            self.active_streams.fetch_sub(1, Ordering::Relaxed);
            self.request_errors.fetch_add(1, Ordering::Relaxed);
            *self.last_error.lock() = Some("tunnel outbound channel closed".to_owned());
            return Err(TunnelForwardError::Transport(e.to_string()));
        }

        let timeout = Duration::from_millis(self.request_timeout_ms);
        let outcome = tokio::time::timeout(timeout, rx).await;
        self.active_streams.fetch_sub(1, Ordering::Relaxed);

        match outcome {
            Ok(Ok(resp)) => {
                if let Some(err) = &resp.error {
                    self.request_errors.fetch_add(1, Ordering::Relaxed);
                    *self.last_error.lock() = Some(err.clone());
                } else {
                    self.requests_forwarded.fetch_add(1, Ordering::Relaxed);
                }
                Ok(resp)
            }
            Ok(Err(_)) => {
                self.pending.remove(&req_id);
                self.request_errors.fetch_add(1, Ordering::Relaxed);
                *self.last_error.lock() = Some("connector disconnected mid-request".to_owned());
                Err(TunnelForwardError::Disconnected)
            }
            Err(_) => {
                self.pending.remove(&req_id);
                self.request_errors.fetch_add(1, Ordering::Relaxed);
                *self.last_error.lock() = Some("request timed out waiting for connector".to_owned());
                Err(TunnelForwardError::Timeout)
            }
        }
    }

    #[must_use]
    pub fn active_stream_count(&self) -> usize {
        self.active_streams.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn forwarded_count(&self) -> u64 {
        self.requests_forwarded.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn error_count(&self) -> u64 {
        self.request_errors.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn last_error_message(&self) -> Option<String> {
        self.last_error.lock().clone()
    }
}

// ─── Tunnel registry ──────────────────────────────────────────────────────────

/// Registry of all configured and connected tunnels.
pub struct TunnelRegistry {
    configs: RwLock<HashMap<Uuid, TunnelConfig>>,
    connections: RwLock<HashMap<Uuid, Arc<TunnelConnection>>>,
}

/// A persisted tunnel configuration (mirrors the `tunnels` DB table).
#[derive(Debug, Clone)]
pub struct TunnelConfig {
    pub id: Uuid,
    pub name: String,
    pub token_hash: String,
    pub host_code: Option<String>,
    pub target_host: String,
    pub target_port: u16,
    pub enabled: bool,
    pub revoked: bool,
    pub max_concurrent_streams: usize,
    pub request_timeout_ms: u64,
}

impl TunnelRegistry {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            configs: RwLock::new(HashMap::new()),
            connections: RwLock::new(HashMap::new()),
        })
    }

    // ── Config management ─────────────────────────────────────────────────────

    pub async fn register(&self, cfg: TunnelConfig) {
        self.configs.write().await.insert(cfg.id, cfg);
    }

    pub async fn unregister(&self, id: Uuid) {
        self.configs.write().await.remove(&id);
        let removed = self.connections.write().await.remove(&id);
        if let Some(conn) = removed {
            conn.abort_all_pending("tunnel unregistered");
        }
    }

    pub async fn set_enabled(&self, id: Uuid, enabled: bool) {
        if let Some(cfg) = self.configs.write().await.get_mut(&id) {
            cfg.enabled = enabled;
        }
        if !enabled {
            let removed = self.connections.write().await.remove(&id);
            if let Some(conn) = removed {
                conn.abort_all_pending("tunnel disabled");
            }
        }
    }

    pub async fn revoke(&self, id: Uuid) {
        if let Some(cfg) = self.configs.write().await.get_mut(&id) {
            cfg.enabled = false;
            cfg.revoked = true;
        }
        let removed = self.connections.write().await.remove(&id);
        if let Some(conn) = removed {
            conn.abort_all_pending("tunnel revoked");
        }
    }

    pub async fn list_configs(&self) -> Vec<TunnelConfig> {
        self.configs.read().await.values().cloned().collect()
    }

    pub async fn get_config(&self, id: Uuid) -> Option<TunnelConfig> {
        self.configs.read().await.get(&id).cloned()
    }

    /// Look up an active, non-revoked tunnel by its SHA-256 token hash using a
    /// constant-time comparison.
    pub async fn find_by_token(&self, token_hash: &str) -> Option<TunnelConfig> {
        self.configs
            .read()
            .await
            .values()
            .find(|c| c.enabled && !c.revoked && constant_time_eq(&c.token_hash, token_hash))
            .cloned()
    }

    // ── Connection management ─────────────────────────────────────────────────

    pub async fn connect(&self, conn: Arc<TunnelConnection>) {
        info!(tunnel = %conn.name, host_code = ?conn.host_code, "Tunnel client connected");
        let previous = self.connections.write().await.insert(conn.tunnel_id, conn);
        if let Some(old) = previous {
            old.abort_all_pending("replaced by newer tunnel connection");
        }
    }

    pub async fn disconnect(&self, tunnel_id: Uuid) {
        let removed = self.connections.write().await.remove(&tunnel_id);
        if let Some(conn) = removed {
            conn.abort_all_pending("tunnel client disconnected");
            info!(tunnel = %conn.name, "Tunnel client disconnected");
        }
    }

    pub async fn is_connected(&self, tunnel_id: Uuid) -> bool {
        self.connections.read().await.contains_key(&tunnel_id)
    }

    pub async fn get_connection(&self, tunnel_id: Uuid) -> Option<Arc<TunnelConnection>> {
        self.connections.read().await.get(&tunnel_id).cloned()
    }

    /// Whether `host_code` has any tunnel bound to it (enabled, disabled, or revoked).
    pub async fn tunnel_for_host(&self, host_code: &str) -> Option<TunnelConfig> {
        self.configs
            .read()
            .await
            .values()
            .find(|c| c.host_code.as_deref() == Some(host_code))
            .cloned()
    }

    /// Forward an HTTP request for `host_code` through its bound tunnel.
    /// Returns `None` if `host_code` is NOT bound to any tunnel (use normal upstream).
    /// Returns `Some(Ok(resp))` if forwarded through a connected tunnel.
    /// Returns `Some(Err(err))` if `host_code` IS bound to a tunnel that is
    /// disabled, revoked, disconnected, overloaded, or timed out.
    pub async fn forward_for_host(
        &self,
        host_code: &str,
        req: TunnelHttpRequest,
    ) -> Option<Result<TunnelHttpResponse, TunnelForwardError>> {
        let cfg = self.tunnel_for_host(host_code).await?;
        if !cfg.enabled || cfg.revoked {
            return Some(Err(TunnelForwardError::DisabledOrRevoked));
        }
        let Some(conn) = self.get_connection(cfg.id).await else {
            return Some(Err(TunnelForwardError::Disconnected));
        };
        Some(conn.forward(req).await)
    }

    pub async fn connected_count(&self) -> usize {
        self.connections.read().await.len()
    }

    pub async fn list_status(&self) -> Vec<TunnelStatus> {
        let configs = self.configs.read().await;
        let connections = self.connections.read().await;

        configs
            .values()
            .map(|c| {
                let conn = connections.get(&c.id);
                let connected = conn.is_some();
                let last_seen = conn.and_then(|cn| cn.last_seen.try_lock().ok().and_then(|g| *g).map(|_| Utc::now()));
                TunnelStatus {
                    id: c.id,
                    name: c.name.clone(),
                    host_code: c.host_code.clone(),
                    target_host: c.target_host.clone(),
                    target_port: c.target_port,
                    enabled: c.enabled,
                    revoked: c.revoked,
                    connected,
                    active_streams: conn.map_or(0, |cn| cn.active_stream_count()),
                    max_concurrent_streams: c.max_concurrent_streams,
                    request_timeout_ms: c.request_timeout_ms,
                    requests_forwarded: conn.map_or(0, |cn| cn.forwarded_count()),
                    request_errors: conn.map_or(0, |cn| cn.error_count()),
                    last_error: conn.and_then(|cn| cn.last_error_message()),
                    last_seen,
                }
            })
            .collect()
    }
}

/// Forward one [`TunnelHttpRequest`] from a connector client to its local
/// pre-registered upstream (`http://<target_host>:<target_port>`) using `reqwest`.
pub async fn connector_execute_local(
    client: &reqwest::Client,
    upstream_base: &str,
    req: TunnelHttpRequest,
) -> TunnelHttpResponse {
    let url = format!(
        "{}{}",
        upstream_base.trim_end_matches('/'),
        if req.path_and_query.starts_with('/') {
            req.path_and_query.clone()
        } else {
            format!("/{}", req.path_and_query)
        }
    );
    let method = match reqwest::Method::from_bytes(req.method.as_bytes()) {
        Ok(m) => m,
        Err(e) => {
            return TunnelHttpResponse {
                req_id: req.req_id,
                status: 400,
                headers: Vec::new(),
                body_b64: String::new(),
                error: Some(format!("invalid method: {e}")),
            };
        }
    };
    let mut builder = client.request(method, &url);
    for (name, value) in &req.headers {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "connection" | "keep-alive" | "transfer-encoding" | "upgrade" | "proxy-connection"
        ) {
            continue;
        }
        builder = builder.header(name.as_str(), value.as_str());
    }
    if let Some(body) = req.decode_body()
        && !body.is_empty()
    {
        builder = builder.body(body);
    }
    match builder.send().await {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let headers: Vec<(String, String)> = resp
                .headers()
                .iter()
                .filter_map(|(k, v)| {
                    let name = k.as_str().to_ascii_lowercase();
                    if matches!(
                        name.as_str(),
                        "connection" | "keep-alive" | "transfer-encoding" | "upgrade"
                    ) {
                        return None;
                    }
                    v.to_str().ok().map(|val| (name, val.to_owned()))
                })
                .collect();
            let body = resp.bytes().await.unwrap_or_default();
            TunnelHttpResponse::from_parts(req.req_id, status, headers, &body)
        }
        Err(e) => {
            warn!(url = %url, "connector upstream request failed: {e}");
            TunnelHttpResponse {
                req_id: req.req_id,
                status: 502,
                headers: Vec::new(),
                body_b64: String::new(),
                error: Some(format!("upstream error: {e}")),
            }
        }
    }
}

/// Constant-time equality for equal-length hex token hashes.
fn constant_time_eq(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Hash a plain-text tunnel token with SHA-256 (lowercase hex).
#[must_use]
pub fn hash_token(token: &str) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(token.as_bytes());
    hex::encode(hash)
}

/// Generate a cryptographically random 32-byte hex tunnel token.
#[must_use]
pub fn generate_token() -> String {
    use rand::RngCore as _;
    let mut buf = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

/// Run the reverse-tunnel connector client loop.
///
/// Connects to `ws_url` (`ws://host:port/ws/tunnel`) with
/// `Authorization: Bearer <token>` and forwards inbound `REQ_JSON` frames to
/// `upstream_base` (`http://127.0.0.1:8080`).
pub async fn run_connector(ws_url: &str, token: &str, upstream_base: &str) -> anyhow::Result<()> {
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::net::TcpStream;

    let stripped = ws_url
        .strip_prefix("ws://")
        .ok_or_else(|| anyhow::anyhow!("connector url must start with ws:// (got {ws_url})"))?;
    let (host_port, path) = stripped
        .split_once('/')
        .map_or_else(|| (stripped, "/ws/tunnel".to_owned()), |(h, p)| (h, format!("/{p}")));
    let client = reqwest::Client::builder().timeout(Duration::from_secs(30)).build()?;

    let mut backoff_ms = 500_u64;
    loop {
        info!(url = %ws_url, upstream = %upstream_base, "Connector dialing WAF tunnel endpoint");
        let Ok(stream) = TcpStream::connect(host_port).await else {
            warn!(host_port, backoff_ms, "Connector dial failed; retrying");
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
            backoff_ms = (backoff_ms * 2).min(15_000);
            continue;
        };
        backoff_ms = 500;
        let mut reader = BufReader::new(stream);
        let mut key_raw = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut key_raw);
        let ws_key = base64::engine::general_purpose::STANDARD.encode(key_raw);
        let handshake = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\nAuthorization: Bearer {token}\r\n\r\n"
        );
        if reader.get_mut().write_all(handshake.as_bytes()).await.is_err() {
            continue;
        }
        let mut status_line = String::new();
        if reader.read_line(&mut status_line).await.unwrap_or(0) == 0 || !status_line.contains("101") {
            anyhow::bail!("tunnel handshake rejected: {}", status_line.trim());
        }
        loop {
            let mut hdr = String::new();
            if reader.read_line(&mut hdr).await.unwrap_or(0) == 0 || hdr == "\r\n" || hdr == "\n" {
                break;
            }
        }
        info!("Connector WebSocket upgraded; awaiting tunnel requests");

        let (out_tx, mut out_rx) = mpsc::channel::<String>(64);
        let (mut rd, mut wr) = tokio::io::split(reader);
        let write_task = tokio::spawn(async move {
            while let Some(text) = out_rx.recv().await {
                if write_ws_text_frame(&mut wr, text.as_bytes()).await.is_err() {
                    break;
                }
            }
        });

        loop {
            let mut hdr = [0u8; 2];
            if rd.read_exact(&mut hdr).await.is_err() {
                break;
            }
            let opcode = hdr[0] & 0x0f;
            let masked = (hdr[1] & 0x80) != 0;
            let len7 = u64::from(hdr[1] & 0x7f);
            let payload_len = match len7 {
                0..=125 => len7,
                126 => {
                    let mut ext = [0u8; 2];
                    if rd.read_exact(&mut ext).await.is_err() {
                        break;
                    }
                    u64::from(u16::from_be_bytes(ext))
                }
                _ => {
                    let mut ext = [0u8; 8];
                    if rd.read_exact(&mut ext).await.is_err() {
                        break;
                    }
                    u64::from_be_bytes(ext)
                }
            };
            if payload_len > 16 * 1024 * 1024 {
                break;
            }
            let mask_key = if masked {
                let mut m = [0u8; 4];
                if rd.read_exact(&mut m).await.is_err() {
                    break;
                }
                Some(m)
            } else {
                None
            };
            let Ok(len_usize) = usize::try_from(payload_len) else {
                break;
            };
            let mut buf = vec![0u8; len_usize];
            if rd.read_exact(&mut buf).await.is_err() {
                break;
            }
            if let Some(m) = mask_key {
                for (i, b) in buf.iter_mut().enumerate() {
                    if let Some(&mk) = m.get(i % 4) {
                        *b ^= mk;
                    }
                }
            }
            if opcode == 0x8 {
                break;
            }
            if opcode == 0x1
                && let Ok(text) = std::str::from_utf8(&buf)
            {
                dispatch_connector_text_frame(text, &client, upstream_base, &out_tx).await;
            }
        }
        write_task.abort();
        warn!("Connector disconnected; reconnecting");
        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
    }
}

async fn dispatch_connector_text_frame(
    text: &str,
    client: &reqwest::Client,
    upstream_base: &str,
    out_tx: &mpsc::Sender<String>,
) {
    let trimmed = text.trim();
    if trimmed == "PING" {
        let _ = out_tx.send("PONG".to_owned()).await;
        return;
    }
    let Some(json_str) = trimmed.strip_prefix(FRAME_REQ_PREFIX) else {
        return;
    };
    let Ok(req) = serde_json::from_str::<TunnelHttpRequest>(json_str) else {
        return;
    };
    let c = client.clone();
    let up = upstream_base.to_owned();
    let tx = out_tx.clone();
    tokio::spawn(async move {
        let rsp = connector_execute_local(&c, &up, req).await;
        if let Ok(encoded) = serde_json::to_string(&rsp) {
            let _ = tx.send(format!("{FRAME_RSP_PREFIX}{encoded}")).await;
        }
    });
}

async fn write_ws_text_frame<W: tokio::io::AsyncWrite + Unpin>(wr: &mut W, payload: &[u8]) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt as _;
    let mut mask = [0u8; 4];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut mask);
    let mut header = Vec::with_capacity(14);
    header.push(0x81); // FIN + text frame
    let len = payload.len();
    if len <= 125 {
        #[allow(clippy::cast_possible_truncation)]
        header.push(0x80 | (len as u8));
    } else if len <= 65535 {
        header.push(0x80 | 0x7e);
        #[allow(clippy::cast_possible_truncation)]
        header.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        header.push(0x80 | 0x7f);
        header.extend_from_slice(&(len as u64).to_be_bytes());
    }
    header.extend_from_slice(&mask);
    let mut masked = Vec::with_capacity(len);
    for (i, &b) in payload.iter().enumerate() {
        let m = mask.get(i % 4).copied().unwrap_or(0);
        masked.push(b ^ m);
    }
    wr.write_all(&header).await?;
    wr.write_all(&masked).await?;
    wr.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_token_is_deterministic_sha256_hex() {
        let h1 = hash_token("secret-token");
        let h2 = hash_token("secret-token");
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);
        assert_ne!(h1, hash_token("other-token"));
    }

    #[tokio::test]
    async fn tunnel_forwards_multiplexed_http_and_enforces_revoke_and_disconnect() {
        let reg = TunnelRegistry::new();
        let id = Uuid::new_v4();
        let token_hash = hash_token("tok-1");
        reg.register(TunnelConfig {
            id,
            name: "edge-a".to_owned(),
            token_hash: token_hash.clone(),
            host_code: Some("site-tunnel".to_owned()),
            target_host: "127.0.0.1".to_owned(),
            target_port: 8080,
            enabled: true,
            revoked: false,
            max_concurrent_streams: 4,
            request_timeout_ms: 2_000,
        })
        .await;

        // Disconnected tunnel reports explicit error rather than misrouting.
        let req = TunnelHttpRequest::from_parts("req-0".to_owned(), "GET".to_owned(), "/hello".to_owned(), vec![], b"");
        assert_eq!(
            reg.forward_for_host("site-tunnel", req).await,
            Some(Err(TunnelForwardError::Disconnected))
        );

        // Connect simulated connector task answering REQ_JSON with UPSTREAM-TUNNEL marker.
        let (tx, mut rx) = mpsc::channel::<String>(16);
        let conn = TunnelConnection::with_limits(
            id,
            "edge-a".to_owned(),
            Some("site-tunnel".to_owned()),
            "127.0.0.1".to_owned(),
            8080,
            4,
            2_000,
            tx,
        );
        reg.connect(Arc::clone(&conn)).await;
        let conn_bg = Arc::clone(&conn);
        tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                if let Some(json) = frame.strip_prefix(FRAME_REQ_PREFIX)
                    && let Ok(r) = serde_json::from_str::<TunnelHttpRequest>(json)
                {
                    let rsp = TunnelHttpResponse::from_parts(
                        r.req_id,
                        200,
                        vec![("x-origin".to_owned(), "UPSTREAM-TUNNEL".to_owned())],
                        format!("echo:{}", r.path_and_query).as_bytes(),
                    );
                    conn_bg.resolve_response(rsp);
                }
            }
        });

        let ok = reg
            .forward_for_host(
                "site-tunnel",
                TunnelHttpRequest::from_parts(
                    "req-1".to_owned(),
                    "GET".to_owned(),
                    "/api/ping?a=1".to_owned(),
                    vec![],
                    b"",
                ),
            )
            .await
            .expect("site bound")
            .expect("forwarded");
        assert_eq!(ok.status, 200);
        assert_eq!(ok.decode_body().as_deref(), Some(b"echo:/api/ping?a=1".as_slice()));

        // Revoking disconnects immediately and blocks token auth + forwarding.
        reg.revoke(id).await;
        assert!(reg.find_by_token(&token_hash).await.is_none());
        assert_eq!(
            reg.forward_for_host(
                "site-tunnel",
                TunnelHttpRequest::from_parts("req-2".to_owned(), "GET".to_owned(), "/".to_owned(), vec![], b""),
            )
            .await,
            Some(Err(TunnelForwardError::DisabledOrRevoked))
        );
    }
}
