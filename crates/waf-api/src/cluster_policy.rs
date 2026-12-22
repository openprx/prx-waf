//! Cluster policy (B08): what the Main publishes, how a worker applies the
//! kinds the request-path engine does not own, the status of every node's
//! acknowledged generations, and rollback.
//!
//! # Publishing (Main)
//!
//! Every stored policy kind is encoded from the database the same way here
//! ([`encode_kind`]). The Main publishes all of them when it starts
//! ([`DbPolicySource`], read by `NodeState::begin_policy_tenure`) and
//! republishes one kind after each admin write of that kind
//! ([`publish_kind`]): the kind is re-read and the registry is made equal to
//! it, as one generation, only when something differs. Custom rules, IP/URL
//! lists and sensitive patterns are additionally pushed row by row by their
//! handlers, as before. Certificates issued or renewed by ACME are picked up
//! by [`spawn_certificate_publisher`].
//!
//! # Applying (worker)
//!
//! [`ClusterPolicyApplier`] is the node's rule reloader: it hands every
//! applied sync to the engine (detection rules, Lane 2 config, rule
//! overrides, bot patterns) and then applies the sites with their backend
//! pools through [`SiteRuntime`], exactly as an admin write installs a site,
//! and the certificates through the TLS certificate index. Both layouts work
//! the same: with a shared database the synced site is the one the worker
//! already loaded and is installed again; with a database of its own the
//! worker serves what the Main serves.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, State};
use gateway::cert_index::{CertReloader, ClusterCertificate};
use parking_lot::RwLock as ParkingRwLock;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tracing::{info, warn};
use waf_cluster::{EffectivePolicyReporter, HistoryEntry, NodeState, PolicyHistoryStore, PolicySource, PolicyStatus};
use waf_common::config::NodeRole;
use waf_engine::cluster_policy::{
    CAT_TENANTS, CAT_TUNNELS, CAT_WASM_PLUGINS, HotlinkPayload, PolicyKind, bot_patterns_to_rule, certificate_to_rule,
    hotlink_to_rule, policy_digest, rule_override_rows, rule_overrides_to_rule, site_to_rule, synced_certificates,
    synced_sites,
};
use waf_engine::cluster_sync;
use waf_engine::{Rule, RuleRegistry, RuleReloader};
use waf_storage::models::{CustomRule, LbBackend};
use waf_storage::{Database, NewOutboxEntry};

use crate::error::{ApiError, ApiResult};
use crate::handlers::host_runtime_config;
use crate::sites::SiteRuntime;
use crate::state::AppState;

/// How often the Main republishes the certificate table (ACME issues and
/// renews outside the admin API).
pub const CERTIFICATE_PUBLISH_INTERVAL: Duration = Duration::from_secs(60);

/// Encode every row of a stored `kind` from the database.
///
/// # Errors
///
/// When the database cannot be read or an entry cannot be encoded.
pub async fn encode_kind(db: &Database, kind: PolicyKind) -> anyhow::Result<Vec<Rule>> {
    Ok(match kind {
        PolicyKind::CustomRules => db
            .list_custom_rules(None)
            .await?
            .iter()
            .map(cluster_sync::custom_rule_to_rule)
            .collect(),
        PolicyKind::IpLists => {
            let mut rules: Vec<Rule> = db
                .list_block_ips(None)
                .await?
                .iter()
                .map(cluster_sync::block_ip_to_rule)
                .collect();
            rules.extend(
                db.list_allow_ips(None)
                    .await?
                    .iter()
                    .map(cluster_sync::allow_ip_to_rule),
            );
            rules
        }
        PolicyKind::UrlLists => {
            let mut rules: Vec<Rule> = db
                .list_block_urls(None)
                .await?
                .iter()
                .map(cluster_sync::block_url_to_rule)
                .collect();
            rules.extend(
                db.list_allow_urls(None)
                    .await?
                    .iter()
                    .map(cluster_sync::allow_url_to_rule),
            );
            rules
        }
        PolicyKind::SensitivePatterns => db
            .list_sensitive_patterns(None)
            .await?
            .iter()
            .map(cluster_sync::sensitive_to_rule)
            .collect(),
        PolicyKind::Sites => {
            let hosts = db.list_hosts().await?;
            let mut backends: BTreeMap<String, Vec<LbBackend>> = BTreeMap::new();
            for row in db.list_lb_backends(None).await? {
                backends.entry(row.host_code.clone()).or_default().push(row);
            }
            let mut hotlinks = db.list_hotlink_configs().await?;
            hotlinks.sort_by(|a, b| a.host_code.cmp(&b.host_code));
            let mut rules = Vec::with_capacity(hosts.len() + hotlinks.len());
            for host in &hosts {
                let pool = backends.get(&host.code).map_or(&[][..], Vec::as_slice);
                rules.push(site_to_rule(&host_runtime_config(host, pool))?);
            }
            for row in &hotlinks {
                let allowed_domains: Vec<String> =
                    serde_json::from_value(row.allowed_domains.clone()).unwrap_or_default();
                rules.push(hotlink_to_rule(&HotlinkPayload {
                    host_code: row.host_code.clone(),
                    enabled: row.enabled,
                    allow_empty_referer: row.allow_empty_referer,
                    allowed_domains,
                    redirect_url: row.redirect_url.clone(),
                })?);
            }
            rules
        }
        PolicyKind::RuleOverrides => vec![rule_overrides_to_rule(&db.list_rule_overrides().await?)?],
        PolicyKind::BotPatterns => vec![bot_patterns_to_rule(&db.list_bot_patterns(false).await?)?],
        PolicyKind::Certificates => db
            .list_certificates(None)
            .await?
            .iter()
            .filter_map(certificate_to_rule)
            .collect(),
        PolicyKind::SemanticPolicy => match db.latest_semantic_policy().await? {
            Some(row) => {
                let entries: Vec<waf_common::semantic_policy::SemanticPolicyEntry> =
                    serde_json::from_value(row.entries)?;
                vec![waf_engine::cluster_policy::semantic_policy_to_rule(row.id, &entries)?]
            }
            None => Vec::new(),
        },
        PolicyKind::ApiPolicy => {
            let mut rules = Vec::new();
            for row in db.api_policies_in_force().await? {
                let source = waf_engine::api_schema::SitePolicySource::from_stored(&row)?;
                rules.push(waf_engine::cluster_policy::api_policy_to_rule(&source)?);
            }
            rules
        }
        PolicyKind::WasmPlugins => {
            let mut plugins = db.list_wasm_plugins().await?;
            plugins.sort_by_key(|p| p.id);
            let summaries: Vec<Value> = plugins
                .iter()
                .map(|p| {
                    json!({
                        "id": p.id,
                        "tenant_id": p.tenant_id,
                        "name": p.name,
                        "version": p.version,
                        "enabled": p.enabled,
                        "host_codes": p.host_codes,
                        "failure_policy": p.failure_policy,
                        "max_memory_bytes": p.max_memory_bytes,
                        "max_exec_ms": p.max_exec_ms,
                        "sha256": p.sha256,
                        "revision": p.revision,
                    })
                })
                .collect();
            vec![Rule {
                id: format!("{CAT_WASM_PLUGINS}:all"),
                name: "wasm_plugins".to_owned(),
                description: None,
                category: CAT_WASM_PLUGINS.to_owned(),
                severity: None,
                pattern: None,
                action: "config".to_owned(),
                enabled: true,
                source: "cluster".to_owned(),
                tags: Vec::new(),
                metadata: std::collections::HashMap::from([("payload".to_owned(), serde_json::to_string(&summaries)?)]),
            }]
        }
        PolicyKind::Tunnels => {
            let mut tunnels = db.list_tunnels().await?;
            tunnels.sort_by_key(|t| t.id);
            // Deliberately exclude token_hash so secrets never enter cluster policy.
            let summaries: Vec<Value> = tunnels
                .iter()
                .map(|t| {
                    json!({
                        "id": t.id,
                        "tenant_id": t.tenant_id,
                        "name": t.name,
                        "host_code": t.host_code,
                        "target_host": t.target_host,
                        "target_port": t.target_port,
                        "enabled": t.enabled,
                        "revoked": t.revoked_at.is_some(),
                        "max_concurrent_streams": t.max_concurrent_streams,
                        "request_timeout_ms": t.request_timeout_ms,
                        "version": t.version,
                    })
                })
                .collect();
            vec![Rule {
                id: format!("{CAT_TUNNELS}:all"),
                name: "tunnels".to_owned(),
                description: None,
                category: CAT_TUNNELS.to_owned(),
                severity: None,
                pattern: None,
                action: "config".to_owned(),
                enabled: true,
                source: "cluster".to_owned(),
                tags: Vec::new(),
                metadata: std::collections::HashMap::from([("payload".to_owned(), serde_json::to_string(&summaries)?)]),
            }]
        }
        PolicyKind::Tenants => {
            let mut tenants = db.list_tenants().await?;
            tenants.sort_by_key(|t| t.id);
            vec![Rule {
                id: format!("{CAT_TENANTS}:all"),
                name: "tenants".to_owned(),
                description: None,
                category: CAT_TENANTS.to_owned(),
                severity: None,
                pattern: None,
                action: "config".to_owned(),
                enabled: true,
                source: "cluster".to_owned(),
                tags: Vec::new(),
                metadata: std::collections::HashMap::from([("payload".to_owned(), serde_json::to_string(&tenants)?)]),
            }]
        }
        // Not stored: the Main's configuration file, or its rule pack store,
        // is the source (published through the local Main policy).
        PolicyKind::SemanticConfig | PolicyKind::RulePack => Vec::new(),
    })
}

/// Every stored policy kind of one database, for the cluster registry.
pub struct DbPolicySource {
    db: Arc<Database>,
}

impl DbPolicySource {
    #[must_use]
    pub const fn new(db: Arc<Database>) -> Self {
        Self { db }
    }
}

#[async_trait::async_trait]
impl PolicySource for DbPolicySource {
    async fn load_policy(&self) -> anyhow::Result<Vec<Rule>> {
        let mut rules = Vec::new();
        for kind in PolicyKind::ALL.into_iter().filter(|k| k.is_stored()) {
            rules.extend(encode_kind(&self.db, kind).await?);
        }
        Ok(rules)
    }
}

/// Cluster policy kept in the database across Main tenures.
///
/// The rollback history of `custom_rules` and `rule_overrides` is in the
/// `policy_history` table (B03) and the highest generation issued per kind in
/// `policy_generations` (B08), so both survive a restart of the Main and a
/// failover to a Main sharing the database.
pub struct DbPolicyHistory {
    db: Arc<Database>,
}

impl DbPolicyHistory {
    #[must_use]
    pub const fn new(db: Arc<Database>) -> Self {
        Self { db }
    }
}

#[async_trait::async_trait]
impl PolicyHistoryStore for DbPolicyHistory {
    async fn load_history(&self, kind: PolicyKind) -> anyhow::Result<Vec<HistoryEntry>> {
        let rows = self.db.list_policy_history(kind.as_str()).await?;
        let mut entries = Vec::with_capacity(rows.len());
        for row in rows {
            let rules: Vec<Rule> = serde_json::from_value(row.rules)?;
            entries.push(HistoryEntry {
                generation: u64::try_from(row.generation).unwrap_or(0),
                rules,
            });
        }
        Ok(entries)
    }

    async fn push_history(&self, kind: PolicyKind, entry: &HistoryEntry, keep: usize) -> anyhow::Result<()> {
        let rules = serde_json::to_value(&entry.rules)?;
        self.db
            .push_policy_history(
                kind.as_str(),
                i64::try_from(entry.generation).unwrap_or(i64::MAX),
                &rules,
                i64::try_from(keep).unwrap_or(i64::MAX),
            )
            .await?;
        Ok(())
    }

    async fn pop_history(&self, kind: PolicyKind) -> anyhow::Result<()> {
        self.db.pop_policy_history(kind.as_str()).await?;
        Ok(())
    }

    async fn load_generations(&self) -> anyhow::Result<BTreeMap<String, u64>> {
        Ok(self
            .db
            .list_policy_generations()
            .await?
            .into_iter()
            .map(|(kind, generation)| (kind, u64::try_from(generation).unwrap_or(0)))
            .collect())
    }

    async fn raise_generations(&self, generations: &BTreeMap<String, u64>) -> anyhow::Result<()> {
        let rows: Vec<(String, i64)> = generations
            .iter()
            .map(|(kind, generation)| (kind.clone(), i64::try_from(*generation).unwrap_or(i64::MAX)))
            .collect();
        self.db.raise_policy_generations(&rows).await?;
        Ok(())
    }
}

/// Republish one stored kind after a write, when this node is the Main.
///
/// A failure is logged: the write is stored and live on this node, and the
/// next write of the kind (or the next Main start) publishes it.
pub async fn publish_kind(state: &AppState, kind: PolicyKind) {
    let Some(node) = state.cluster_state.as_ref() else {
        return;
    };
    publish_kind_on(node, &state.db, kind).await;
}

async fn publish_kind_on(node: &NodeState, db: &Database, kind: PolicyKind) -> bool {
    if node.current_role().await != NodeRole::Main {
        return false;
    }
    match encode_kind(db, kind).await {
        Ok(rules) => {
            if let Some(generation) = node.replace_policy_kind(kind, rules).await {
                info!(
                    kind = kind.as_str(),
                    generation, "Published a new cluster policy generation"
                );
            }
            true
        }
        Err(e) => {
            warn!(
                kind = kind.as_str(),
                "Cannot read the {} to publish them to the cluster: {e:#}; enqueuing outbox retry",
                kind.as_str()
            );
            let next_ver = i64::try_from(node.policy_generation(kind).saturating_add(1)).unwrap_or(1);
            let entry = NewOutboxEntry {
                operation_id: None,
                policy_kind: kind.as_str().to_owned(),
                tenant_id: waf_storage::tenants::DEFAULT_TENANT_ID,
                resource_id: None,
                version: next_ver,
                payload_digest: None,
            };
            if let Err(enq_err) = db.enqueue_outbox(&entry).await {
                warn!(kind = kind.as_str(), "Failed to enqueue outbox retry: {enq_err:#}");
            }
            false
        }
    }
}

/// Process all due rows in `cluster_publish_outbox` while this node is Main.
/// Returns `(published_count, failed_count)`.
pub async fn drain_publish_outbox(node: &NodeState, db: &Database) -> (usize, usize) {
    if node.current_role().await != NodeRole::Main {
        return (0, 0);
    }
    let due = match db.claim_due_outbox_entries(50).await {
        Ok(rows) => rows,
        Err(e) => {
            warn!("Cannot read cluster_publish_outbox: {e:#}");
            return (0, 0);
        }
    };
    let mut published = 0usize;
    let mut failed = 0usize;
    for row in due {
        let Some(kind) = PolicyKind::parse(&row.policy_kind) else {
            let _ = db.mark_outbox_failed(row.id, "unknown policy_kind").await;
            failed += 1;
            continue;
        };
        match encode_kind(db, kind).await {
            Ok(rules) => {
                let _ = node.replace_policy_kind(kind, rules).await;
                if let Err(e) = db.mark_outbox_published(row.id).await {
                    warn!(outbox_id = row.id, "Failed to mark outbox row published: {e:#}");
                }
                published += 1;
            }
            Err(e) => {
                let _ = db.mark_outbox_failed(row.id, &format!("{e:#}")).await;
                failed += 1;
            }
        }
    }
    if let Ok(stalled) = db.count_stalled_outbox(60).await
        && stalled > 0
    {
        warn!(stalled, "Cluster policy publish outbox has stalled items");
    }
    (published, failed)
}

/// Periodically reconcile `cluster_publish_outbox` while this node is Main,
/// ensuring transient read failures converge automatically without a second
/// admin write or process restart.
pub fn spawn_outbox_reconciler(
    node: Arc<NodeState>,
    db: Arc<Database>,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut prune_counter = 0u32;
        loop {
            ticker.tick().await;
            let _ = drain_publish_outbox(&node, &db).await;
            prune_counter = prune_counter.wrapping_add(1);
            if prune_counter.is_multiple_of(360) {
                let _ = db.prune_outbox(14).await;
            }
        }
    })
}

/// Republish the certificate table every [`CERTIFICATE_PUBLISH_INTERVAL`]
/// while this node is the Main, so ACME issuance and renewal reach workers.
pub fn spawn_certificate_publisher(node: Arc<NodeState>, db: Arc<Database>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(CERTIFICATE_PUBLISH_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let _ = publish_kind_on(&node, &db, PolicyKind::Certificates).await;
        }
    })
}

// ─── Worker side ──────────────────────────────────────────────────────────────

/// The node's rule reloader in a cluster: the engine, then the sites and the
/// certificates of the synced registry.
pub struct ClusterPolicyApplier {
    engine: Option<Arc<dyn RuleReloader>>,
    registry: Arc<ParkingRwLock<RuleRegistry>>,
    sites: Arc<SiteRuntime>,
    certs: Option<Arc<CertReloader>>,
    /// Payload of every site this applier installed, by host code.
    applied_sites: tokio::sync::Mutex<BTreeMap<String, String>>,
}

impl ClusterPolicyApplier {
    /// `engine` receives every applied sync first (`None` in tests that only
    /// look at sites and certificates).
    #[must_use]
    pub fn new(
        engine: Option<Arc<dyn RuleReloader>>,
        registry: Arc<ParkingRwLock<RuleRegistry>>,
        sites: Arc<SiteRuntime>,
        certs: Option<Arc<CertReloader>>,
    ) -> Self {
        Self {
            engine,
            registry,
            sites,
            certs,
            applied_sites: tokio::sync::Mutex::new(BTreeMap::new()),
        }
    }

    /// Install every synced site whose payload changed and take off every site
    /// this applier installed that the Main no longer publishes. Returns
    /// whether anything changed.
    #[allow(clippy::significant_drop_tightening)] // the guard serialises whole applies
    async fn apply_sites(&self) -> bool {
        let synced = synced_sites(&self.registry.read());
        let mut applied = self.applied_sites.lock().await;
        let mut changed = false;
        for (code, (payload, site)) in &synced {
            if applied.get(code) == Some(payload) {
                continue;
            }
            let outcome = self.sites.install_synced_site(site.clone()).await;
            if !outcome.applied {
                warn!(
                    host_code = %code,
                    "Synced site is not served on this node: {}",
                    outcome.reason.as_deref().unwrap_or("route conflict")
                );
            }
            applied.insert(code.clone(), payload.clone());
            changed = true;
        }
        let gone: Vec<String> = applied.keys().filter(|c| !synced.contains_key(*c)).cloned().collect();
        for code in gone {
            self.sites.remove_db_site(&code).await;
            applied.remove(&code);
            changed = true;
        }
        changed
    }

    /// Serve exactly the synced certificates next to this node's own.
    async fn apply_certificates(&self, sites_changed: bool) {
        let Some(certs) = &self.certs else {
            return;
        };
        let synced: Vec<ClusterCertificate> = synced_certificates(&self.registry.read())
            .into_iter()
            .map(|c| ClusterCertificate {
                id: c.id,
                cert_pem: c.cert_pem,
                key_pem: c.key_pem,
                pinned: c.pinned,
            })
            .collect();
        let reloaded = certs.set_cluster_certificates(synced).await;
        if sites_changed && !reloaded {
            // A site's certificate files are a source too.
            certs.request_reload();
        }
    }
}

impl EffectivePolicyReporter for ClusterPolicyApplier {
    fn effective_report(&self) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
        let mut effective_digests = BTreeMap::new();
        let mut override_reasons = BTreeMap::new();

        let provenance = self.sites.provenance_snapshot();
        let shadowed: Vec<String> = provenance
            .iter()
            .filter(|p| !p.served)
            .map(|p| {
                format!(
                    "{} ({})",
                    p.route_key,
                    p.reason.as_deref().unwrap_or("local_toml_override")
                )
            })
            .collect();
        if !shadowed.is_empty() {
            override_reasons.insert(
                PolicyKind::Sites.as_str().to_owned(),
                format!("local_toml_override: {}", shadowed.join("; ")),
            );
            let mut hasher = Sha256::new();
            for item in &provenance {
                hasher.update(item.route_key.as_bytes());
                hasher.update(b":");
                hasher.update(if item.served {
                    b"served".as_slice()
                } else {
                    b"shadowed".as_slice()
                });
                hasher.update(b":");
                hasher.update(item.code.as_bytes());
                hasher.update(b"\n");
            }
            effective_digests.insert(PolicyKind::Sites.as_str().to_owned(), hex::encode(hasher.finalize()));
        }

        (effective_digests, override_reasons)
    }
}

#[async_trait::async_trait]
impl RuleReloader for ClusterPolicyApplier {
    async fn on_rules_updated(&self, version: u64) -> anyhow::Result<()> {
        if let Some(engine) = &self.engine {
            engine.on_rules_updated(version).await?;
        }
        let sites_changed = self.apply_sites().await;
        self.apply_certificates(sites_changed).await;
        Ok(())
    }

    async fn on_promoted_to_main(&self) {
        if let Some(engine) = &self.engine {
            engine.on_promoted_to_main().await;
        }
    }
}

// ─── Admin API ────────────────────────────────────────────────────────────────

fn cluster(state: &AppState) -> ApiResult<Arc<NodeState>> {
    state
        .cluster_state
        .clone()
        .ok_or_else(|| ApiError::NotFound("cluster not enabled".into()))
}

/// `GET /api/cluster/policy` — this node's generation and digest per policy
/// kind and, on the Main, every node's acknowledged generation and digest
/// against them.
pub async fn policy_status(State(state): State<Arc<AppState>>) -> ApiResult<Json<PolicyStatus>> {
    Ok(Json(cluster(&state)?.policy_status().await))
}

/// `GET /api/cluster/policy/outbox` — inspect pending/failed/published outbox rows.
pub async fn list_policy_outbox(State(state): State<Arc<AppState>>) -> ApiResult<Json<Value>> {
    let entries = state.db.list_outbox_entries(100).await?;
    let stalled = state.db.count_stalled_outbox(60).await?;
    Ok(Json(json!({
        "success": true,
        "data": {
            "stalled": stalled,
            "entries": entries,
        }
    })))
}

/// `POST /api/cluster/policy/reconcile` — manually drain the outbox and republish
/// every stored policy kind on the current Main.
pub async fn reconcile_policy_outbox(State(state): State<Arc<AppState>>) -> ApiResult<Json<Value>> {
    let node = cluster(&state)?;
    if node.current_role().await != NodeRole::Main {
        return Err(ApiError::Conflict("only the cluster Main can reconcile policy".into()));
    }
    let (published, failed) = drain_publish_outbox(&node, &state.db).await;
    let mut refreshed_kinds = Vec::new();
    for kind in PolicyKind::ALL.into_iter().filter(|k| k.is_stored()) {
        if publish_kind_on(&node, &state.db, kind).await {
            refreshed_kinds.push(kind.as_str());
        }
    }
    Ok(Json(json!({
        "success": true,
        "data": {
            "outbox_published": published,
            "outbox_failed": failed,
            "refreshed_kinds": refreshed_kinds,
        }
    })))
}

/// `GET /api/cluster/policy/{kind}/rollback-preview` — preview the impact of
/// rolling back `kind` to its previous kept generation before executing it.
pub async fn rollback_policy_preview(
    State(state): State<Arc<AppState>>,
    Path(kind): Path<String>,
) -> ApiResult<Json<Value>> {
    let node = cluster(&state)?;
    let kind = PolicyKind::parse(&kind).ok_or_else(|| {
        ApiError::NotFound(format!(
            "unknown policy kind {kind:?}; kinds: {}",
            PolicyKind::ALL.map(PolicyKind::as_str).join(", ")
        ))
    })?;
    if matches!(kind, PolicyKind::Certificates | PolicyKind::RulePack) {
        return Err(ApiError::Unprocessable(format!(
            "{} cannot be rolled back through policy history (revoked credentials and signed packs use dedicated workflows)",
            kind.as_str()
        )));
    }
    let current_generation = node.policy_generation(kind);
    let current_rules = waf_engine::cluster_policy::rules_of_kind(&node.rule_registry.read(), kind.as_str());
    let current_digest = policy_digest(current_rules.iter());
    let Some((target_generation, target_rules)) = node.previous_policy(kind) else {
        return Err(ApiError::Conflict(format!(
            "no earlier generation of {} is kept on this Main",
            kind.as_str()
        )));
    };
    let target_digest = policy_digest(target_rules.iter());
    Ok(Json(json!({
        "success": true,
        "data": {
            "kind": kind.as_str(),
            "current_generation": current_generation,
            "current_digest": current_digest,
            "current_count": current_rules.len(),
            "target_generation": target_generation,
            "target_digest": target_digest,
            "target_count": target_rules.len(),
            "secrets_excluded": true,
            "revoked_credentials_protected": true,
        }
    })))
}

/// `POST /api/cluster/policy/{kind}/rollback` — restore the previous
/// generation of `kind` on the Main and distribute it as a new generation.
pub async fn rollback_policy(State(state): State<Arc<AppState>>, Path(kind): Path<String>) -> ApiResult<Json<Value>> {
    let node = cluster(&state)?;
    let kind = PolicyKind::parse(&kind).ok_or_else(|| {
        ApiError::NotFound(format!(
            "unknown policy kind {kind:?}; kinds: {}",
            PolicyKind::ALL.map(PolicyKind::as_str).join(", ")
        ))
    })?;
    if !matches!(
        kind,
        PolicyKind::CustomRules | PolicyKind::RuleOverrides | PolicyKind::BotPatterns
    ) {
        return Err(ApiError::Unprocessable(format!(
            "rollback restores custom_rules, rule_overrides, and bot_patterns; {} cannot be rolled back directly",
            kind.as_str()
        )));
    }
    if node.current_role().await != NodeRole::Main {
        return Err(ApiError::Conflict("only the cluster Main rolls policy back".into()));
    }
    let Some((restored_generation, rules)) = node.previous_policy(kind) else {
        return Err(ApiError::Conflict(format!(
            "no earlier generation of {} is kept on this Main (the last eight changes of a kind since this node \
             became Main are kept)",
            kind.as_str()
        )));
    };
    restore_database(&state, kind, &rules).await?;
    let replacement = encode_kind(&state.db, kind).await.map_err(ApiError::Internal)?;
    let outcome = node
        .rollback_policy_kind(kind, Some(replacement))
        .await
        .ok_or_else(|| ApiError::Conflict("the earlier generation was taken by a concurrent rollback".into()))?;
    Ok(Json(json!({
        "success": true,
        "data": {
            "kind": kind.as_str(),
            "restored_generation": restored_generation,
            "generation": outcome.generation,
        }
    })))
}

/// Make the Main's database hold `rules` (an earlier generation of `kind`)
/// and reload the Main's own request path from it.
async fn restore_database(state: &AppState, kind: PolicyKind, rules: &[Rule]) -> ApiResult<()> {
    match kind {
        PolicyKind::CustomRules => {
            let mut rows = Vec::with_capacity(rules.len());
            for rule in rules {
                let payload = rule.metadata.get("payload").map_or("", String::as_str);
                let row: CustomRule = serde_json::from_str(payload).map_err(|e| {
                    ApiError::Internal(anyhow::anyhow!("kept custom rule {} does not decode: {e}", rule.id))
                })?;
                rows.push(row);
            }
            state.db.restore_custom_rules(&rows).await?;
            state.engine.reload_rules().await.map_err(ApiError::Internal)?;
        }
        PolicyKind::RuleOverrides => {
            let rows = match rules.first() {
                Some(rule) => rule_override_rows(rule)
                    .map_err(|e| ApiError::Internal(anyhow::anyhow!("kept rule override set does not decode: {e}")))?,
                None => Vec::new(),
            };
            state.db.replace_rule_overrides(&rows).await?;
            state.engine.reload_rule_overrides().await.map_err(ApiError::Internal)?;
        }
        PolicyKind::BotPatterns => {
            let rows: Vec<waf_storage::models::BotPattern> = match rules.first() {
                Some(rule) => {
                    let payload = rule.metadata.get("payload").map_or("[]", String::as_str);
                    serde_json::from_str(payload)
                        .map_err(|e| ApiError::Internal(anyhow::anyhow!("kept bot pattern set does not decode: {e}")))?
                }
                None => Vec::new(),
            };
            state.db.replace_bot_patterns(&rows).await?;
            state.engine.reload_bot_patterns().await.map_err(ApiError::Internal)?;
        }
        _ => {
            return Err(ApiError::Unprocessable(format!(
                "{} cannot be rolled back",
                kind.as_str()
            )));
        }
    }
    Ok(())
}
