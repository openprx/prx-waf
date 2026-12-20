use dashmap::DashMap;
use std::collections::HashSet;
use std::sync::Arc;
use waf_common::HostConfig;
use waf_common::net::canonicalize_route_host;

/// Routes incoming requests to the correct upstream based on canonicalized
/// `Host` / `:authority` and listener port.
pub struct HostRouter {
    /// Key: canonical `"host:port"` or bare `"host"` (for default ports 80/443).
    routes: DashMap<String, Arc<HostConfig>>,
}

impl Default for HostRouter {
    fn default() -> Self {
        Self { routes: DashMap::new() }
    }
}

impl HostRouter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Canonicalize a route's primary key (`"<canonical_host>:<port>"`).
    #[must_use]
    pub fn primary_key(host: &str, port: u16) -> String {
        let norm = canonicalize_route_host(host);
        format!("{norm}:{port}")
    }

    /// Register a host configuration.
    ///
    /// Also interns the host's `host` metrics label so a configured site holds
    /// its slot from the first scrape.
    pub fn register(&self, config: &Arc<HostConfig>) {
        let _slot = waf_common::metrics::resolve_host(config);
        for key in Self::route_keys(&config.host, config.port) {
            self.routes.insert(key, Arc::clone(config));
        }
    }

    /// The keys [`Self::register`] files a site under: canonical `"host:port"`
    /// first, and the canonical bare hostname as well for default ports 80/443.
    #[must_use]
    pub fn route_keys(host: &str, port: u16) -> Vec<String> {
        let norm = canonicalize_route_host(host);
        let mut keys = vec![format!("{norm}:{port}")];
        if port == 80 || port == 443 {
            keys.push(norm);
        }
        keys
    }

    /// [`Self::register`], leaving every key in `reserved` to whoever holds it.
    pub fn register_except(&self, config: &Arc<HostConfig>, reserved: &HashSet<String>) -> Vec<String> {
        let keys: Vec<String> = Self::route_keys(&config.host, config.port)
            .into_iter()
            .filter(|key| !reserved.contains(key))
            .collect();
        if keys.is_empty() {
            return keys;
        }
        let _slot = waf_common::metrics::resolve_host(config);
        for key in &keys {
            self.routes.insert(key.clone(), Arc::clone(config));
        }
        keys
    }

    /// Remove a host configuration.
    pub fn unregister(&self, host: &str, port: u16) {
        for key in Self::route_keys(host, port) {
            self.routes.remove(&key);
        }
    }

    /// Remove every route held by the site `code`, except the keys in `keep`.
    pub fn unregister_code(&self, code: &str, keep: &[String]) {
        self.routes
            .retain(|key, held| held.code != code || keep.iter().any(|k| k == key));
    }

    /// Resolve a request to a host config using the `Host` header value without
    /// a listener-port hint.
    #[must_use]
    pub fn resolve(&self, host_header: &str) -> Option<Arc<HostConfig>> {
        self.resolve_for_listener(host_header, None)
    }

    /// Resolve a request to a host config using the `Host` header value and an
    /// optional listener port (`80` for HTTP, `443` for TLS/QUIC, or custom).
    ///
    /// Resolution order:
    /// 1. Exact canonical `host:port` when `host_header` includes an explicit port.
    /// 2. Canonical `host:<listener_port>` when `host_header` omits the port and
    ///    `listener_port` is known (prevents port-80 and port-443 sites on the
    ///    same hostname from clobbering each other's bare-host fallback).
    /// 3. Bare-hostname fallback only when the port is absent or default (80/443).
    #[must_use]
    pub fn resolve_for_listener(&self, host_header: &str, listener_port: Option<u16>) -> Option<Arc<HostConfig>> {
        let trimmed = host_header.trim();
        if trimmed.is_empty() {
            return None;
        }

        let (raw_host, explicit_port) = split_host_port(trimmed);
        let norm_host = canonicalize_route_host(raw_host);
        if norm_host.is_empty() {
            return None;
        }

        // 1. Explicit port present in Host/:authority.
        if let Some(port_str) = explicit_port {
            let exact = format!("{norm_host}:{port_str}");
            if let Some(entry) = self.routes.get(&exact) {
                return Some(Arc::clone(&*entry));
            }
            // Non-default explicit port must not fall back to bare hostname.
            if port_str != "80" && port_str != "443" {
                return None;
            }
            if let Some(entry) = self.routes.get(&norm_host) {
                return Some(Arc::clone(&*entry));
            }
            return None;
        }

        // 2. No explicit port: prefer listener-port-specific entry first.
        if let Some(lp) = listener_port {
            let scoped = format!("{norm_host}:{lp}");
            if let Some(entry) = self.routes.get(&scoped) {
                return Some(Arc::clone(&*entry));
            }
        }

        // 3. Bare-hostname key (registered only for default ports 80/443).
        if let Some(entry) = self.routes.get(&norm_host) {
            return Some(Arc::clone(&*entry));
        }

        None
    }

    /// List all registered host configs (deduplicated by code).
    #[must_use]
    pub fn list(&self) -> Vec<Arc<HostConfig>> {
        let mut seen: HashSet<String> = HashSet::new();
        let mut result: Vec<Arc<HostConfig>> = Vec::new();

        for entry in &self.routes {
            let config: &Arc<HostConfig> = entry.value();
            let code = config.code.clone();
            if seen.insert(code) {
                result.push(Arc::clone(config));
            }
        }

        result
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.routes.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }
}

/// Split a `Host` header value into `(host, Option<port>)`.
fn split_host_port(host_header: &str) -> (&str, Option<&str>) {
    if let Some(rest) = host_header.strip_prefix('[') {
        if let Some((addr, tail)) = rest.split_once(']') {
            let port = tail.strip_prefix(':').filter(|p| !p.is_empty());
            return (addr, port);
        }
        return (host_header, None);
    }

    match host_header.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() => (host, Some(port)),
        Some((host, _)) => (host, None),
        None => (host_header, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use waf_common::HostConfig;

    fn cfg(host: &str, port: u16) -> Arc<HostConfig> {
        Arc::new(HostConfig {
            code: format!("{host}:{port}"),
            host: host.to_string(),
            port,
            ..HostConfig::default()
        })
    }

    #[test]
    fn split_host_port_variants() {
        assert_eq!(split_host_port("a.com"), ("a.com", None));
        assert_eq!(split_host_port("a.com:80"), ("a.com", Some("80")));
        assert_eq!(split_host_port("a.com:31337"), ("a.com", Some("31337")));
        assert_eq!(split_host_port("a.com:"), ("a.com", None));
        assert_eq!(split_host_port("[::1]"), ("::1", None));
        assert_eq!(split_host_port("[2001:db8::1]:443"), ("2001:db8::1", Some("443")));
    }

    #[test]
    fn canonicalizes_case_and_trailing_dot() {
        let router = HostRouter::new();
        router.register(&cfg("Shop.Example.COM.", 80));

        assert_eq!(router.resolve("shop.example.com").unwrap().code, "Shop.Example.COM.:80");
        assert_eq!(
            router.resolve("SHOP.EXAMPLE.COM:80").unwrap().code,
            "Shop.Example.COM.:80"
        );
        assert_eq!(
            router.resolve("shop.example.com.").unwrap().code,
            "Shop.Example.COM.:80"
        );
    }

    #[test]
    fn listener_port_separates_port_80_and_443_on_same_host() {
        let router = HostRouter::new();
        router.register(&cfg("dual.example", 80));
        router.register(&cfg("dual.example", 443));

        assert_eq!(
            router.resolve_for_listener("dual.example", Some(80)).unwrap().code,
            "dual.example:80"
        );
        assert_eq!(
            router.resolve_for_listener("dual.example", Some(443)).unwrap().code,
            "dual.example:443"
        );
        assert_eq!(router.resolve("dual.example:80").unwrap().code, "dual.example:80");
        assert_eq!(router.resolve("dual.example:443").unwrap().code, "dual.example:443");
    }

    #[test]
    fn non_default_port_does_not_match_bare_host() {
        let router = HostRouter::new();
        router.register(&cfg("a.com", 80));

        assert!(router.resolve("a.com").is_some());
        assert!(router.resolve("a.com:80").is_some());
        assert!(router.resolve("a.com:443").is_some());
        assert!(router.resolve("a.com:31337").is_none());
    }

    #[test]
    fn ipv6_literal_resolves_by_bare_host() {
        let router = HostRouter::new();
        router.register(&cfg("::1", 443));
        assert!(router.resolve("[::1]:443").is_some());
        assert!(router.resolve("[::1]").is_some());
        assert!(router.resolve("[::1]:31337").is_none());
    }

    #[test]
    fn register_except_leaves_reserved_keys_alone() {
        let router = HostRouter::new();
        let file_site = cfg("a.com", 80);
        router.register(&file_site);
        let reserved: HashSet<String> = HostRouter::route_keys("a.com", 80).into_iter().collect();

        let db_same_route = Arc::new(HostConfig {
            code: "db".into(),
            ..(*cfg("a.com", 80)).clone()
        });
        assert_eq!(router.register_except(&db_same_route, &reserved), Vec::<String>::new());
        assert_eq!(router.resolve("a.com:80").unwrap().code, "a.com:80");

        let db_tls = Arc::new(HostConfig {
            code: "db-tls".into(),
            ..(*cfg("a.com", 443)).clone()
        });
        assert_eq!(
            router.register_except(&db_tls, &reserved),
            vec!["a.com:443".to_string()]
        );
        assert_eq!(router.resolve("a.com:443").unwrap().code, "db-tls");
        assert_eq!(router.resolve("a.com").unwrap().code, "a.com:80");
    }

    #[test]
    fn unregister_code_removes_only_the_named_sites_keys() {
        let router = HostRouter::new();
        router.register(&cfg("a.com", 80));
        router.register(&cfg("b.com", 8080));
        router.unregister_code("someone-else", &[]);
        assert!(router.resolve("a.com").is_some(), "another site's route is kept");
        router.unregister_code("a.com:80", &["a.com:80".to_string()]);
        assert!(router.resolve("a.com").is_none(), "the bare key is released");
        assert!(router.resolve("a.com:80").is_some(), "a kept key stays");
        router.unregister_code("a.com:80", &[]);
        assert!(router.resolve("a.com:80").is_none());
        assert!(router.resolve("b.com:8080").is_some());
    }
}
