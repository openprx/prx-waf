use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use gateway::{HostRouter, ResponseCache, TunnelRegistry};
use waf_engine::{CommunityReporter, CrowdSecClient, DecisionCache, PluginManager, WafEngine};
use waf_storage::Database;

use crate::notifications::NotifRateLimiter;

/// Shared application state for the API server.
#[derive(Clone)]
pub struct AppState {
    pub db: Arc<Database>,
    pub engine: Arc<WafEngine>,
    pub router: Arc<HostRouter>,
    /// The live site table over `router`: routes and backend pools of every
    /// site, config-file and database alike. Admin API site and backend writes
    /// apply through it; the proxy reads its pool registry.
    pub sites: Arc<crate::sites::SiteRuntime>,
    /// Total request counter (incremented by the proxy layer)
    pub request_counter: Arc<AtomicU64>,
    /// Blocked request counter
    pub blocked_counter: Arc<AtomicU64>,
    /// Active WebSocket connection count (capped at 50)
    pub ws_connections: Arc<AtomicU32>,
    /// JWT signing/verifying secret (from env `JWT_SECRET`)
    pub jwt_secret: String,
    /// In-process rate limiter for notifications
    pub notif_rate_limiter: NotifRateLimiter,
    // ── Phase 5 ──────────────────────────────────────────────────────────────
    /// Response cache (moka-backed, bounded by bytes).
    ///
    /// The live proxy cache is built from `[cache]` in the config and assigned
    /// here by the daemon so the stats/purge endpoints operate on the same
    /// instance. [`AppState::new`] only installs a placeholder — see there.
    pub cache: Arc<ResponseCache>,
    /// WASM plugin manager
    pub plugin_manager: Arc<PluginManager>,
    /// Reverse tunnel registry
    pub tunnel_registry: Arc<TunnelRegistry>,
    // ── Phase 6: CrowdSec ────────────────────────────────────────────────────
    /// In-memory decision cache (None if `CrowdSec` not enabled)
    pub crowdsec_cache: Option<Arc<DecisionCache>>,
    /// LAPI client for delete/test operations (None if `CrowdSec` not enabled)
    pub crowdsec_client: Option<Arc<CrowdSecClient>>,
    /// LAPI base URL (for display in status endpoint)
    pub crowdsec_lapi_url: Option<String>,
    // ── Community threat intelligence ──────────────────────────────────────
    /// Community signal reporter (None if community sharing not enabled)
    pub community_reporter: Option<Arc<CommunityReporter>>,
    // ── Phase 7: Cluster ─────────────────────────────────────────────────────
    /// Shared cluster node state (None when running in standalone mode)
    pub cluster_state: Option<Arc<waf_cluster::NodeState>>,
    /// Allowed CORS origins for admin API (empty = allow all — insecure default)
    pub cors_origins: Vec<String>,
    /// Security config for IP allowlist and rate limiting
    pub security_config: waf_common::config::SecurityConfig,
    /// In-process API rate limiter (None if rate limiting disabled)
    pub rate_limiter: Option<Arc<crate::security::ApiRateLimiter>>,
    /// Dedicated rate limiter for login endpoint — stricter than general API
    /// to mitigate brute-force credential attacks (None if disabled)
    pub login_rate_limiter: Option<Arc<crate::security::ApiRateLimiter>>,
    /// The certificate index the TLS listeners serve, and what keeps it
    /// current. `None` when this process runs no TLS listener. Certificate and
    /// site writes reload it, so a change is served without a restart.
    pub certs: Option<Arc<gateway::cert_index::CertReloader>>,
    /// Single sign-on and two-person approval (C01).
    pub governance: Arc<Governance>,
}

/// Single sign-on, two-person approval and export redaction settings of the
/// admin API.
#[derive(Default)]
pub struct Governance {
    /// The OIDC provider, `None` when `[oidc]` is off.
    pub oidc: Option<Arc<crate::oidc::OidcClient>>,
    /// Which changes need a second person.
    pub approvals: waf_common::access_config::ApprovalsConfig,
    /// What an export redacts (C04); the default policy when `[privacy]` is
    /// absent.
    pub privacy: Arc<waf_common::privacy::Redactor>,
    /// Assisted tuning (C06); the defaults when `[tuning]` is absent.
    pub tuning: waf_common::tuning::TuningConfig,
    /// Dynamic TLS / QUIC listener manager activated on first valid certificate.
    pub dynamic_listeners: Option<Arc<gateway::dynamic_tls::DynamicListenerManager>>,
    /// Long-lived connection accounting, limits, and graceful drain state.
    pub connections: Arc<gateway::drain::ConnectionRegistry>,
    /// True while a cross-resource backup restore is in progress; readiness
    /// probes return 503 while set.
    pub restore_in_progress: std::sync::atomic::AtomicBool,
    /// True once required proxy listeners have bound (or in standalone test mode).
    pub listeners_ready: std::sync::atomic::AtomicBool,
    /// Grants of test accounts, so a unit test can walk the route table
    /// without a database.
    #[cfg(test)]
    pub(crate) test_grants: parking_lot::RwLock<std::collections::HashMap<uuid::Uuid, crate::authz::Grants>>,
}

/// Minimum acceptable length for `JWT_SECRET` (characters).
const JWT_SECRET_MIN_LEN: usize = 32;

/// Minimum number of distinct characters required (low-entropy guard).
const JWT_SECRET_MIN_DISTINCT: usize = 8;

/// Known placeholder / example secrets that must never be used in production.
/// Includes the historical `docker-compose` defaults so an operator who relies
/// on the shipped compose file cannot silently run with a public secret.
const JWT_SECRET_BLOCKLIST: &[&str] = &[
    "change-me-in-production-with-a-long-random-secret",
    "cluster-demo-jwt-secret-change-in-production",
    "change-me-in-production",
    "changeme",
    "change_me",
    "secret",
    "your-secret-key",
    "please-change-me",
    // The literal secret of the fire-drill compose profile (docker-compose.firedrill.yml
    // shipped it in cleartext through the audited commit 79a1778 and earlier).
    "firedrill-jwt-secret-not-for-prod-please-change-me-32chars",
];

/// Markers that identify a secret as a placeholder wherever they appear. They
/// are matched against the secret after lowercasing and dropping every
/// non-alphanumeric character, so `not-for-prod`, `NOT_FOR_PROD`, `not for
/// prod` and `notforprod` are all caught alike.
const JWT_SECRET_PLACEHOLDER_MARKERS: &[&str] = &["notforprod", "changeme"];

/// Validate a candidate `JWT_SECRET` for production use.
///
/// Rejects secrets that are too short, appear on the known-placeholder
/// blocklist, or have too few distinct characters (low entropy). Extracted as
/// a pure function so the policy can be unit-tested in isolation.
pub fn validate_jwt_secret(secret: &str) -> anyhow::Result<()> {
    if secret.is_empty() {
        anyhow::bail!(
            "JWT_SECRET is not set. Set a strong random secret (>= {JWT_SECRET_MIN_LEN} chars) before starting the server."
        );
    }
    if secret.chars().count() < JWT_SECRET_MIN_LEN {
        anyhow::bail!("JWT_SECRET is too short: it must be at least {JWT_SECRET_MIN_LEN} characters.");
    }

    let lowered = secret.to_ascii_lowercase();
    if JWT_SECRET_BLOCKLIST
        .iter()
        .any(|bad| lowered == bad.to_ascii_lowercase())
    {
        anyhow::bail!("JWT_SECRET matches a known placeholder value. Generate a unique random secret.");
    }
    let normalised: String = lowered.chars().filter(char::is_ascii_alphanumeric).collect();
    if JWT_SECRET_PLACEHOLDER_MARKERS
        .iter()
        .any(|marker| normalised.contains(marker))
    {
        anyhow::bail!(
            "JWT_SECRET contains a placeholder marker (\"not-for-prod\" or \"change-me\", in any spelling). Generate a unique random secret."
        );
    }

    let distinct = secret.chars().collect::<std::collections::HashSet<_>>().len();
    if distinct < JWT_SECRET_MIN_DISTINCT {
        anyhow::bail!(
            "JWT_SECRET has too few distinct characters ({distinct}); at least {JWT_SECRET_MIN_DISTINCT} are required. Use a random secret."
        );
    }

    Ok(())
}

impl AppState {
    /// Create new application state.
    ///
    /// Returns an error if the `JWT_SECRET` environment variable is not set,
    /// too short, a known placeholder, or too low-entropy. In production this
    /// ensures the operator explicitly configures a strong secret.
    pub fn new(db: Arc<Database>, engine: Arc<WafEngine>, router: Arc<HostRouter>) -> anyhow::Result<Self> {
        let jwt_secret = std::env::var("JWT_SECRET").unwrap_or_default();
        validate_jwt_secret(&jwt_secret)?;

        Ok(Self {
            db,
            engine,
            sites: Arc::new(crate::sites::SiteRuntime::new(Arc::clone(&router))),
            router,
            request_counter: Arc::new(AtomicU64::new(0)),
            blocked_counter: Arc::new(AtomicU64::new(0)),
            ws_connections: Arc::new(AtomicU32::new(0)),
            jwt_secret,
            notif_rate_limiter: crate::notifications::new_rate_limiter(),
            // Placeholder only. The daemon overwrites `cache` with the
            // config-built instance whenever `[cache] enabled = true`
            // (`prx-waf/src/main.rs`), and when caching is disabled nothing
            // ever inserts into it — only the proxy writes to this cache, and
            // a disabled proxy cache is `None`. It is sized at the floor
            // instead of a hardcoded 256 so that no path can mistake it for a
            // configured budget: an empty cache costs nothing either way, but
            // a number that is never honoured is the bug this file used to
            // have a copy of.
            cache: ResponseCache::new(0, 60, 3600),
            plugin_manager: Arc::new(PluginManager::new()),
            tunnel_registry: TunnelRegistry::new(),
            crowdsec_cache: None,
            crowdsec_client: None,
            crowdsec_lapi_url: None,
            community_reporter: None,
            cluster_state: None,
            cors_origins: Vec::new(),
            security_config: waf_common::config::SecurityConfig::default(),
            rate_limiter: None,
            login_rate_limiter: None,
            certs: None,
            governance: Arc::new(Governance::default()),
        })
    }

    /// Broadcast a rule upsert to the cluster (Main-only; no-op otherwise).
    ///
    /// Called by rule-mutation handlers after a successful DB write so every
    /// worker's request path picks up the change. `rule` must already carry the
    /// stable cluster-sync id (see `waf_engine::cluster_sync`).
    pub async fn cluster_broadcast_upsert(&self, rule: waf_engine::Rule) {
        crate::cluster_sync_hook::record_if_main(
            self.cluster_state.as_ref(),
            waf_cluster::protocol::ChangeOp::Upsert,
            rule.id.clone(),
            Some(rule),
        )
        .await;
    }

    /// Broadcast a rule delete to the cluster (Main-only; no-op otherwise).
    pub async fn cluster_broadcast_delete(&self, kind: waf_engine::cluster_sync::SyncedKind, id: uuid::Uuid) {
        crate::cluster_sync_hook::record_if_main(
            self.cluster_state.as_ref(),
            waf_cluster::protocol::ChangeOp::Delete,
            waf_engine::cluster_sync::registry_id(kind, id),
            None,
        )
        .await;
    }

    pub fn increment_requests(&self) {
        self.request_counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn increment_blocked(&self) {
        self.blocked_counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn total_requests(&self) -> u64 {
        let manual = self.request_counter.load(Ordering::Relaxed);
        let live = waf_common::metrics::traffic_snapshot().total_requests;
        manual.max(live)
    }

    pub fn total_blocked(&self) -> u64 {
        let manual = self.blocked_counter.load(Ordering::Relaxed);
        let live = waf_common::metrics::traffic_snapshot().blocked_requests;
        manual.max(live)
    }

    #[must_use]
    pub fn dynamic_listeners(&self) -> Option<&Arc<gateway::dynamic_tls::DynamicListenerManager>> {
        self.governance.dynamic_listeners.as_ref()
    }

    #[must_use]
    pub fn connections(&self) -> &Arc<gateway::drain::ConnectionRegistry> {
        &self.governance.connections
    }
}

#[cfg(test)]
mod tests {
    use super::validate_jwt_secret;

    #[test]
    fn rejects_empty_secret() {
        assert!(validate_jwt_secret("").is_err());
    }

    #[test]
    fn rejects_short_secret() {
        assert!(validate_jwt_secret("short-secret").is_err());
        // 31 distinct-ish chars but under 32 length
        assert!(validate_jwt_secret("abcdefghijklmnopqrstuvwxyz01234").is_err());
    }

    #[test]
    fn rejects_compose_default_secrets() {
        assert!(validate_jwt_secret("change-me-in-production-with-a-long-random-secret").is_err());
        assert!(validate_jwt_secret("cluster-demo-jwt-secret-change-in-production").is_err());
    }

    #[test]
    fn rejects_fire_drill_secret() {
        assert!(validate_jwt_secret("firedrill-jwt-secret-not-for-prod-please-change-me-32chars").is_err());
    }

    #[test]
    fn rejects_secrets_containing_placeholder_markers() {
        // High-entropy-looking, long enough, not on the exact blocklist.
        assert!(validate_jwt_secret("Xk9$mP2vLq7w-change-me-Zr4nTb8yEc3jHu6s").is_err());
        assert!(validate_jwt_secret("Xk9$mP2vLq7w-CHANGE-ME-Zr4nTb8yEc3jHu6s").is_err());
        assert!(validate_jwt_secret("Xk9$mP2vLq7w-Not-For-Prod-Zr4nTb8yEc3jHu6s").is_err());
    }

    #[test]
    fn rejects_placeholder_markers_with_other_separators() {
        for secret in [
            "Xk9$mP2vLq7w_not_for_prod_Zr4nTb8yEc3jHu6s",
            "Xk9$mP2vLq7w notforprod Zr4nTb8yEc3jHu6s",
            "Xk9$mP2vLq7wNOTFORPRODZr4nTb8yEc3jHu6s",
            "Xk9$mP2vLq7w.not.for.prod.Zr4nTb8yEc3jHu6s",
            "Xk9$mP2vLq7w_change_me_Zr4nTb8yEc3jHu6s",
            "Xk9$mP2vLq7w change me Zr4nTb8yEc3jHu6s",
            "Xk9$mP2vLq7wchangemeZr4nTb8yEc3jHu6s",
            "Xk9$mP2vLq7w.Change.Me.Zr4nTb8yEc3jHu6s",
            "firedrill-jwt-secret-not_for_prod-please-change_me-32chars",
        ] {
            assert!(validate_jwt_secret(secret).is_err(), "must be rejected: {secret}");
        }
    }

    #[test]
    fn rejects_low_entropy_secret() {
        // 40 chars but only 1 distinct character.
        assert!(validate_jwt_secret(&"a".repeat(40)).is_err());
        // 32 chars, 2 distinct characters.
        assert!(validate_jwt_secret("abababababababababababababababab").is_err());
    }

    #[test]
    fn accepts_strong_secret() {
        assert!(validate_jwt_secret("Xk9$mP2vLq7wZr4nTb8yEc3jHu6sAd0F").is_ok());
    }
}
