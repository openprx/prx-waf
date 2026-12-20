//! The live site table: which sites the proxy routes, and the backend pool of
//! each.
//!
//! Sites come from two sources, the config file (`[[hosts]]`) and the
//! database (the admin API's `hosts` and `lb_backends` tables). Both are
//! projected onto the same runtime [`HostConfig`] — config-file entries by
//! [`waf_common::config::HostEntry::runtime_config`], database rows by
//! [`crate::handlers::host_runtime_config`] — and both go through this module
//! to reach the proxy, so a backend pool means the same thing whichever source
//! defined it: a non-empty pool is load balanced with the site's strategy and
//! health checked, an empty one leaves the single `remote_host:remote_port`
//! upstream.
//!
//! # Precedence
//!
//! **A config-file site owns its route.** Config-file sites are installed
//! first and their router keys (`host:port`, plus the bare hostname on ports
//! 80 and 443) are reserved. A database site never takes a reserved key: when
//! its own `host:port` is reserved it is not served at all and its backend
//! pool is not built; when only its bare hostname is reserved it is served on
//! `host:port` alone. A config-file site's code is derived from its route
//! (`cfg-` and 12 hex digits of the SHA-256 of `host:port`, host lower-cased;
//! [`waf_common::config::config_site_codes`]), so it is the same at every
//! start, and never the code of a database site (16 hex digits, no prefix).
//! The two sources therefore never share a code: the route is the only
//! identity they can share and the only place they can conflict. Startup logs
//! a WARN for every conflict, and an admin API write whose site loses to a
//! config-file site answers `runtime.applied = false` with the reason.
//!
//! # Live changes
//!
//! An admin API write re-reads the site and all of its backends from the
//! database and installs the result: the route is replaced in place, the pool
//! is rebuilt and swapped in one step ([`LoadBalancerRegistry::replace_pool`]),
//! and the replaced pool's health-check task is stopped. Writes are applied
//! one at a time, each from what the database holds when it is applied, so the
//! last apply always installs the latest stored state.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use gateway::{HostRouter, LoadBalancer, LoadBalancerRegistry};
use serde::Serialize;
use tracing::{info, warn};
use waf_common::{HostConfig, LoadBalanceStrategy};
use waf_storage::models::LbBackend;
use waf_storage::{Database, StorageError};

use crate::handlers::host_runtime_config;

/// How often each pool's backends are probed (TCP connect), unless the
/// runtime is built with another interval.
pub const DEFAULT_HEALTH_INTERVAL: Duration = Duration::from_secs(10);

/// What became of a site change on the live proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuntimeApply {
    /// `true` when the proxy now serves the stored site as stored.
    pub applied: bool,
    pub host_code: String,
    /// Backends in the live pool; 0 means the site uses its single
    /// `remote_host:remote_port` upstream (or is not served).
    pub backends: usize,
    /// The pool's balancing strategy, when there is a pool.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strategy: Option<LoadBalanceStrategy>,
    /// Why the change is not live, when it is not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl RuntimeApply {
    fn applied(config: &HostConfig) -> Self {
        let pooled = !config.backends.is_empty();
        Self {
            applied: true,
            host_code: config.code.clone(),
            backends: config.backends.len(),
            strategy: pooled.then_some(config.load_balance_strategy),
            reason: None,
        }
    }

    /// A change that is stored but not live, and why.
    pub fn not_applied(host_code: &str, reason: impl Into<String>) -> Self {
        Self {
            applied: false,
            host_code: host_code.to_owned(),
            backends: 0,
            strategy: None,
            reason: Some(reason.into()),
        }
    }
}

/// Counts of a startup load, for the startup log.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LoadSummary {
    pub config_sites: usize,
    pub database_sites: usize,
    /// Database sites not served because a config-file site holds their route.
    pub shadowed: usize,
    pub pools: usize,
}

/// Where a live or shadowed site originated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteSource {
    ConfigFile,
    Database,
    ClusterSync,
}

/// Snapshot of one site's effective routing status and provenance.
#[derive(Debug, Clone, Serialize)]
pub struct SiteProvenance {
    pub code: String,
    pub route_key: String,
    pub source: SiteSource,
    pub served: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shadowed_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// The live site table shared by the admin API and the proxy.
pub struct SiteRuntime {
    router: Arc<HostRouter>,
    pools: Arc<LoadBalancerRegistry>,
    /// Router keys held by config-file sites; database sites never take them.
    config_routes: parking_lot::RwLock<HashSet<String>>,
    /// Codes of the config-file sites, which the admin API shows read-only.
    config_codes: parking_lot::RwLock<HashSet<String>>,
    /// Config-file sites retained by code so overrides can be removed and rebuilt cleanly.
    config_entries: parking_lot::RwLock<HashMap<String, HostConfig>>,
    /// Database/synced sites retained by code (including currently shadowed ones) so
    /// removing a config-file override automatically promotes them without rewriting policy.
    dynamic_entries: parking_lot::RwLock<HashMap<String, (SiteSource, HostConfig)>>,
    /// Per-code provenance and shadow state for truthful reporting and cluster acks.
    provenance: parking_lot::RwLock<HashMap<String, SiteProvenance>>,
    health_interval: Duration,
    /// Serialises applies, so two writes for one site cannot install their
    /// reads in the opposite order and leave the older state live.
    apply_lock: tokio::sync::Mutex<()>,
}

impl SiteRuntime {
    /// A runtime over `router`, with an empty pool registry and the default
    /// health-check interval.
    pub fn new(router: Arc<HostRouter>) -> Self {
        Self::with_health_interval(router, DEFAULT_HEALTH_INTERVAL)
    }

    pub fn with_health_interval(router: Arc<HostRouter>, health_interval: Duration) -> Self {
        Self {
            router,
            pools: Arc::new(LoadBalancerRegistry::new()),
            config_routes: parking_lot::RwLock::new(HashSet::new()),
            config_codes: parking_lot::RwLock::new(HashSet::new()),
            config_entries: parking_lot::RwLock::new(HashMap::new()),
            dynamic_entries: parking_lot::RwLock::new(HashMap::new()),
            provenance: parking_lot::RwLock::new(HashMap::new()),
            health_interval,
            apply_lock: tokio::sync::Mutex::new(()),
        }
    }

    /// Return provenance and shadow state for every known site (served and shadowed).
    #[must_use]
    pub fn provenance_snapshot(&self) -> Vec<SiteProvenance> {
        let mut entries: Vec<SiteProvenance> = self.provenance.read().values().cloned().collect();
        entries.sort_by(|a, b| a.route_key.cmp(&b.route_key).then_with(|| a.code.cmp(&b.code)));
        entries
    }

    /// Return provenance for one site code, if known.
    #[must_use]
    pub fn provenance_for(&self, code: &str) -> Option<SiteProvenance> {
        self.provenance.read().get(code).cloned()
    }

    /// Replace the active config-file site set and atomically rebuild routes and
    /// pools so removing a config-file override immediately promotes any shadowed
    /// database or synced site without re-writing policy.
    pub async fn replace_config_sites(&self, new_config_sites: Vec<HostConfig>) {
        let _apply = self.apply_lock.lock().await;
        // Release old config-file sites from router and pools.
        let old_codes: Vec<String> = self.config_codes.read().iter().cloned().collect();
        for code in &old_codes {
            self.take_off(code);
        }
        self.config_routes.write().clear();
        self.config_codes.write().clear();
        self.config_entries.write().clear();
        self.provenance
            .write()
            .retain(|_, p| p.source != SiteSource::ConfigFile);

        // Install the new config-file sites first.
        for site in new_config_sites {
            self.install_config_site(site);
        }

        // Re-apply every known database/synced site against the updated reserved set.
        let dynamic: Vec<(SiteSource, HostConfig)> = self.dynamic_entries.read().values().cloned().collect();
        for (source, site) in dynamic {
            let _ = self.install_dynamic_site(source, site);
        }
    }

    pub const fn router(&self) -> &Arc<HostRouter> {
        &self.router
    }

    /// The config-file site with code `code`, as it runs. `None` for a
    /// database site (or a site the cluster Main publishes) and for an
    /// unknown code.
    pub fn config_site(&self, code: &str) -> Option<Arc<HostConfig>> {
        if !self.config_codes.read().contains(code) {
            return None;
        }
        self.router.list().into_iter().find(|site| site.code == code)
    }

    /// Every config-file site, as it runs, in no particular order.
    pub fn config_sites(&self) -> Vec<Arc<HostConfig>> {
        let codes = self.config_codes.read();
        self.router
            .list()
            .into_iter()
            .filter(|site| codes.contains(&site.code))
            .collect()
    }

    /// The pool registry the proxy must read (`WafProxy::lb_registry`).
    pub fn pools(&self) -> Arc<LoadBalancerRegistry> {
        Arc::clone(&self.pools)
    }

    /// Install every site at startup: the config-file sites first, which
    /// reserves their routes, then every database site with its backends.
    ///
    /// Must run within a Tokio runtime (pool health checks are spawned).
    pub async fn load(&self, db: &Database, config_sites: Vec<HostConfig>) -> Result<LoadSummary, StorageError> {
        let hosts = db.list_hosts().await?;
        let rows = db.list_lb_backends(None).await?;
        let mut by_code: HashMap<&str, Vec<LbBackend>> = HashMap::new();
        for row in &rows {
            by_code.entry(row.host_code.as_str()).or_default().push(row.clone());
        }

        let _apply = self.apply_lock.lock().await;
        let mut summary = LoadSummary::default();
        for site in config_sites {
            if !site.backends.is_empty() {
                summary.pools += 1;
            }
            self.install_config_site(site);
            summary.config_sites += 1;
        }
        for host in &hosts {
            let backends = by_code.get(host.code.as_str()).map_or(&[][..], Vec::as_slice);
            let outcome = self.install_db_site(host_runtime_config(host, backends));
            summary.database_sites += 1;
            if outcome.applied {
                if outcome.backends > 0 {
                    summary.pools += 1;
                }
            } else {
                summary.shadowed += 1;
                warn!(
                    host_code = %host.code,
                    "Database site {}:{} is not served: {}",
                    host.host,
                    host.port,
                    outcome.reason.as_deref().unwrap_or("route conflict"),
                );
            }
        }
        info!(
            "Sites loaded: {} from the config file, {} from the database ({} not served: route held by the config \
             file), {} load-balanced pool(s)",
            summary.config_sites, summary.database_sites, summary.shadowed, summary.pools,
        );
        // Name every upstream and backend host that does not resolve, in the
        // background so a slow resolver cannot hold startup up. Such a host
        // does not stop anything: the proxy answers 502 for a site whose
        // upstream cannot be reached and skips a pool member it cannot reach.
        let served = self.router.list();
        tokio::spawn(async move {
            for (site, host) in unresolvable_hosts(&served).await {
                warn!(
                    site = %site,
                    host = %host,
                    "Upstream or backend host does not resolve; the proxy skips it (502 when a site has no other \
                     upstream) until it resolves"
                );
            }
        });
        Ok(summary)
    }

    /// Re-read database site `code` and its backends, and make the live route
    /// and pool match them. A site the database no longer has is taken off.
    pub async fn apply_db_site(&self, db: &Database, code: &str) -> Result<RuntimeApply, StorageError> {
        let _apply = self.apply_lock.lock().await;
        let Some(host) = db.get_host_by_code(code).await? else {
            self.take_off(code);
            return Ok(RuntimeApply::not_applied(code, "the site no longer exists"));
        };
        let backends = db.list_lb_backends(Some(code)).await?;
        let outcome = self.install_db_site(host_runtime_config(&host, &backends));
        if !outcome.applied {
            warn!(
                host_code = %code,
                "Database site {}:{} is stored but not served: {}",
                host.host,
                host.port,
                outcome.reason.as_deref().unwrap_or("route conflict"),
            );
        }
        Ok(outcome)
    }

    /// Install a site the cluster Main publishes, exactly as a database
    /// site: the precedence rule against this node's config-file sites
    /// applies, the route is replaced in place and the pool rebuilt.
    pub async fn install_synced_site(&self, site: HostConfig) -> RuntimeApply {
        let _apply = self.apply_lock.lock().await;
        self.install_dynamic_site(SiteSource::ClusterSync, site)
    }

    /// Take database site `code` off the proxy: its routes (those it still
    /// holds) and its pool, whose health check stops.
    pub async fn remove_db_site(&self, code: &str) {
        let _apply = self.apply_lock.lock().await;
        self.dynamic_entries.write().remove(code);
        self.provenance.write().remove(code);
        self.take_off(code);
    }

    /// Install a config-file site: reserve its routes, register it and build
    /// its pool.
    fn install_config_site(&self, site: HostConfig) {
        let primary = HostRouter::primary_key(&site.host, site.port);
        self.config_entries.write().insert(site.code.clone(), site.clone());
        let site = Arc::new(site);
        self.config_routes
            .write()
            .extend(HostRouter::route_keys(&site.host, site.port));
        self.config_codes.write().insert(site.code.clone());
        self.router.register(&site);
        self.install_pool(&site);
        self.provenance.write().insert(
            site.code.clone(),
            SiteProvenance {
                code: site.code.clone(),
                route_key: primary,
                source: SiteSource::ConfigFile,
                served: true,
                shadowed_by: None,
                reason: None,
            },
        );
    }

    /// Install a database site under the precedence rule.
    fn install_db_site(&self, site: HostConfig) -> RuntimeApply {
        self.install_dynamic_site(SiteSource::Database, site)
    }

    fn install_dynamic_site(&self, source: SiteSource, site: HostConfig) -> RuntimeApply {
        self.dynamic_entries
            .write()
            .insert(site.code.clone(), (source, site.clone()));
        let site = Arc::new(site);
        let primary = HostRouter::primary_key(&site.host, site.port);
        let registered = {
            let reserved = self.config_routes.read();
            if reserved.contains(&primary) {
                Vec::new()
            } else {
                self.router.register_except(&site, &reserved)
            }
        };
        // Keys the site held under an earlier route (an update that moved it,
        // or one that now loses to the config file) are released.
        self.router.unregister_code(&site.code, &registered);
        if registered.is_empty() {
            self.pools.remove(&site.code);
            let reason = format!(
                "the config file defines a site on {primary}; a config-file site takes precedence over a \
                 database site on the same route"
            );
            self.provenance.write().insert(
                site.code.clone(),
                SiteProvenance {
                    code: site.code.clone(),
                    route_key: primary,
                    source,
                    served: false,
                    shadowed_by: Some("config_file".to_owned()),
                    reason: Some(reason.clone()),
                },
            );
            return RuntimeApply::not_applied(&site.code, reason);
        }
        self.install_pool(&site);
        self.provenance.write().insert(
            site.code.clone(),
            SiteProvenance {
                code: site.code.clone(),
                route_key: primary,
                source,
                served: true,
                shadowed_by: None,
                reason: None,
            },
        );
        RuntimeApply::applied(&site)
    }

    /// Build and swap in the pool of `site`, or remove it when the site has
    /// no backends.
    fn install_pool(&self, site: &HostConfig) {
        if site.backends.is_empty() {
            self.pools.remove(&site.code);
            return;
        }
        let lb = LoadBalancer::from_backend_configs(site.load_balance_strategy, &site.backends);
        self.pools.replace_pool(&site.code, Arc::new(lb), self.health_interval);
        info!(
            "Load balancer active for host {}:{} ({} backends, strategy {:?})",
            site.host,
            site.port,
            site.backends.len(),
            site.load_balance_strategy,
        );
    }

    fn take_off(&self, code: &str) {
        self.router.unregister_code(code, &[]);
        self.pools.remove(code);
    }
}

/// Every `(site, host)` among the upstreams and pool members of `sites`
/// whose host does not resolve.
pub async fn unresolvable_hosts(sites: &[Arc<HostConfig>]) -> Vec<(String, String)> {
    let mut missing = Vec::new();
    for site in sites {
        let name = format!("{}:{}", site.host, site.port);
        let hosts = std::iter::once((site.remote_host.as_str(), site.remote_port))
            .chain(site.backends.iter().map(|b| (b.host.as_str(), b.port)));
        for (host, port) in hosts {
            if gateway::upstream_addr::resolve(host, port).await.is_none()
                && !missing.iter().any(|(s, h): &(String, String)| *s == name && h == host)
            {
                missing.push((name.clone(), host.to_owned()));
            }
        }
    }
    missing
}

#[cfg(test)]
mod tests {
    use super::*;
    use waf_common::BackendConfig;

    fn backend(port: u16) -> BackendConfig {
        BackendConfig::simple("127.0.0.1", port, 1)
    }

    fn site(code: &str, host: &str, port: u16, backends: Vec<BackendConfig>) -> HostConfig {
        HostConfig {
            code: code.to_owned(),
            host: host.to_owned(),
            port,
            remote_host: "127.0.0.1".to_owned(),
            remote_port: 9,
            is_enable_load_balance: !backends.is_empty(),
            backends,
            ..HostConfig::default()
        }
    }

    fn runtime() -> SiteRuntime {
        SiteRuntime::with_health_interval(Arc::new(HostRouter::new()), Duration::from_secs(3600))
    }

    #[tokio::test]
    async fn a_config_site_wins_its_route_over_a_database_site() {
        let sites = runtime();
        sites.install_config_site(site("cfg-1", "shop.test", 80, vec![backend(1)]));
        let outcome = sites.install_db_site(site("db1", "shop.test", 80, vec![backend(2), backend(3)]));

        assert!(!outcome.applied);
        assert!(outcome.reason.as_deref().unwrap_or_default().contains("config file"));
        assert_eq!(sites.router.resolve("shop.test").unwrap().code, "cfg-1");
        assert!(sites.pools.get("db1").is_none(), "the shadowed site gets no pool");
        assert_eq!(sites.pools.get("cfg-1").unwrap().all_backends().len(), 1);
    }

    #[tokio::test]
    async fn a_database_site_on_its_own_route_is_served_with_its_pool() {
        let sites = runtime();
        sites.install_config_site(site("cfg-1", "shop.test", 80, Vec::new()));
        let outcome = sites.install_db_site(site("db1", "shop.test", 443, vec![backend(2), backend(3)]));

        assert!(outcome.applied, "{outcome:?}");
        assert_eq!(outcome.backends, 2);
        assert_eq!(outcome.strategy, Some(LoadBalanceStrategy::RoundRobin));
        assert_eq!(sites.router.resolve("shop.test:443").unwrap().code, "db1");
        assert_eq!(
            sites.router.resolve("shop.test").unwrap().code,
            "cfg-1",
            "the bare hostname stays with the config-file site"
        );
        assert_eq!(sites.pools.get("db1").unwrap().all_backends().len(), 2);
    }

    #[tokio::test]
    async fn config_sites_are_told_apart_from_database_sites() {
        let sites = runtime();
        sites.install_config_site(site("cfg-1", "shop.test", 80, Vec::new()));
        sites.install_db_site(site("db1", "other.test", 80, Vec::new()));
        assert_eq!(
            sites.config_site("cfg-1").map(|s| s.host.clone()).as_deref(),
            Some("shop.test")
        );
        assert!(
            sites.config_site("db1").is_none(),
            "a database site is not a config-file site"
        );
        assert!(sites.config_site("nope").is_none());
        let listed: Vec<String> = sites.config_sites().iter().map(|s| s.code.clone()).collect();
        assert_eq!(listed, vec!["cfg-1".to_owned()]);
    }

    #[tokio::test]
    async fn a_moved_database_site_releases_its_old_route() {
        let sites = runtime();
        sites.install_db_site(site("db1", "old.test", 80, vec![backend(2)]));
        sites.install_db_site(site("db1", "new.test", 8080, vec![backend(2)]));
        assert!(sites.router.resolve("old.test").is_none());
        assert!(sites.router.resolve("old.test:80").is_none());
        assert_eq!(sites.router.resolve("new.test:8080").unwrap().code, "db1");
    }

    #[tokio::test]
    async fn emptying_a_pool_falls_back_to_the_single_upstream() {
        let sites = runtime();
        sites.install_db_site(site("db1", "shop.test", 80, vec![backend(2)]));
        assert!(sites.pools.get("db1").is_some());
        let outcome = sites.install_db_site(site("db1", "shop.test", 80, Vec::new()));
        assert!(outcome.applied);
        assert_eq!((outcome.backends, outcome.strategy), (0, None));
        assert!(sites.pools.get("db1").is_none());
    }

    #[tokio::test]
    async fn taking_a_site_off_keeps_other_sites_routes() {
        let sites = runtime();
        sites.install_config_site(site("cfg-1", "shop.test", 80, Vec::new()));
        sites.install_db_site(site("db1", "other.test", 80, vec![backend(2)]));
        sites.remove_db_site("db1").await;
        assert!(sites.router.resolve("other.test").is_none());
        assert!(sites.pools.get("db1").is_none());
        sites.remove_db_site("cfg-1-not-a-db-site").await;
        assert_eq!(sites.router.resolve("shop.test").unwrap().code, "cfg-1");
    }

    #[tokio::test]
    async fn unresolvable_upstreams_and_members_are_named() {
        let mut bad = site("cfg-1", "bad.test", 80, vec![backend(2)]);
        bad.remote_host = "origin.invalid".to_owned();
        bad.backends.push(BackendConfig::simple("pool.invalid", 8080, 1));
        let good = site("db1", "good.test", 80, vec![backend(3)]);
        let named = unresolvable_hosts(&[Arc::new(bad), Arc::new(good)]).await;
        assert_eq!(
            named,
            vec![
                ("bad.test:80".to_owned(), "origin.invalid".to_owned()),
                ("bad.test:80".to_owned(), "pool.invalid".to_owned()),
            ]
        );
    }

    #[tokio::test]
    async fn removing_config_override_auto_activates_shadowed_db_site() {
        let sites = runtime();
        sites.install_config_site(site("cfg-1", "shop.test", 80, vec![backend(1)]));
        let outcome = sites.install_db_site(site("db1", "shop.test", 80, vec![backend(2), backend(3)]));
        assert!(!outcome.applied);
        assert_eq!(sites.router.resolve("shop.test").unwrap().code, "cfg-1");
        assert!(!sites.provenance_for("db1").unwrap().served);

        // Remove the config-file override without rewriting the DB site.
        sites.replace_config_sites(Vec::new()).await;
        assert_eq!(sites.router.resolve("shop.test").unwrap().code, "db1");
        assert!(sites.provenance_for("db1").unwrap().served);
        assert_eq!(sites.pools.get("db1").unwrap().all_backends().len(), 2);
    }
}
