//! Endpoint inventory from real traffic (C02).
//!
//! Every request of a site with an API policy (or of every site with
//! `[api_security] inventory_all_sites`) is counted under its route: the
//! documented template it matched, or, when it matched none, its path with
//! identifier-like segments folded into placeholders (`/users/{int}`). The
//! counters live in memory, bounded per site and method, and are written to
//! `api_endpoint_inventory` by [`Inventory::drain`] on a clock.

use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};

use dashmap::DashMap;

/// The route counted when a site and method already have the maximum number
/// of templates.
pub const OTHER_ROUTE: &str = "(other)";

/// Longest normalised template kept.
const MAX_TEMPLATE_CHARS: usize = 256;

/// Most segments of a normalised template; deeper paths end in `{...}`.
const MAX_TEMPLATE_SEGMENTS: usize = 16;

/// One route's counters since the last drain.
#[derive(Debug)]
struct Entry {
    documented: bool,
    hits: AtomicU64,
    violations: AtomicU64,
    first_seen: AtomicI64,
    last_seen: AtomicI64,
}

/// What [`Inventory::drain`] hands the database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryDelta {
    pub host_code: String,
    pub method: String,
    pub route: String,
    pub documented: bool,
    pub hits: u64,
    pub violations: u64,
    /// Unix seconds.
    pub first_seen: i64,
    pub last_seen: i64,
}

#[derive(Debug, Default)]
struct SiteRoutes {
    /// `METHOD route` → counters.
    entries: DashMap<String, Entry>,
    len: AtomicUsize,
}

/// The in-memory inventory of every site.
#[derive(Debug)]
pub struct Inventory {
    sites: DashMap<String, SiteRoutes>,
    max_routes: usize,
}

impl Inventory {
    #[must_use]
    pub fn new(max_routes_per_site: usize) -> Self {
        Self {
            sites: DashMap::new(),
            max_routes: max_routes_per_site.max(1),
        }
    }

    /// Count one request of `host_code` on `method route`, with whether it
    /// broke the contract, at unix second `now`.
    pub fn record(&self, host_code: &str, method: &str, route: &str, documented: bool, violated: bool, now: i64) {
        let site = self
            .sites
            .get(host_code)
            .unwrap_or_else(|| self.sites.entry(host_code.to_owned()).or_default().downgrade());
        let mut key = format!("{method} {route}");
        if !site.entries.contains_key(&key) && site.len.load(Ordering::Relaxed) >= self.max_routes {
            key = format!("{method} {OTHER_ROUTE}");
        }
        let entry = site.entries.entry(key).or_insert_with(|| {
            site.len.fetch_add(1, Ordering::Relaxed);
            Entry {
                documented,
                hits: AtomicU64::new(0),
                violations: AtomicU64::new(0),
                first_seen: AtomicI64::new(now),
                last_seen: AtomicI64::new(now),
            }
        });
        entry.hits.fetch_add(1, Ordering::Relaxed);
        if violated {
            entry.violations.fetch_add(1, Ordering::Relaxed);
        }
        entry.last_seen.fetch_max(now, Ordering::Relaxed);
        drop(entry);
        drop(site);
    }

    /// Count a violation found after the request was counted (its body),
    /// when the route is still held.
    pub fn record_violation(&self, host_code: &str, method: &str, route: &str) {
        if let Some(site) = self.sites.get(host_code)
            && let Some(entry) = site.entries.get(&format!("{method} {route}"))
        {
            entry.violations.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Take every counter since the last drain and forget the routes that
    /// saw nothing, so the memory held is what one interval's traffic needs.
    pub fn drain(&self) -> Vec<InventoryDelta> {
        let mut out = Vec::new();
        for site in &self.sites {
            for entry in &site.entries {
                let hits = entry.hits.swap(0, Ordering::Relaxed);
                let violations = entry.violations.swap(0, Ordering::Relaxed);
                if hits == 0 && violations == 0 {
                    continue;
                }
                let (method, route) = entry.key().split_once(' ').unwrap_or(("", entry.key()));
                let last = entry.last_seen.load(Ordering::Relaxed);
                out.push(InventoryDelta {
                    host_code: site.key().clone(),
                    method: method.to_owned(),
                    route: route.to_owned(),
                    documented: entry.documented,
                    hits,
                    violations,
                    first_seen: entry.first_seen.swap(last, Ordering::Relaxed),
                    last_seen: last,
                });
            }
            site.entries.retain(|_, e| {
                let keep = e.hits.load(Ordering::Relaxed) > 0;
                if !keep {
                    site.len.fetch_sub(1, Ordering::Relaxed);
                }
                keep
            });
        }
        self.sites.retain(|_, s| !s.entries.is_empty());
        out
    }

    /// Put back deltas a failed write could not store, so the counts are
    /// not lost.
    pub fn restore(&self, deltas: Vec<InventoryDelta>) {
        for d in deltas {
            let site = self.sites.entry(d.host_code).or_default().downgrade();
            let key = format!("{} {}", d.method, d.route);
            let entry = site.entries.entry(key).or_insert_with(|| {
                site.len.fetch_add(1, Ordering::Relaxed);
                Entry {
                    documented: d.documented,
                    hits: AtomicU64::new(0),
                    violations: AtomicU64::new(0),
                    first_seen: AtomicI64::new(d.first_seen),
                    last_seen: AtomicI64::new(d.last_seen),
                }
            });
            entry.hits.fetch_add(d.hits, Ordering::Relaxed);
            entry.violations.fetch_add(d.violations, Ordering::Relaxed);
            entry.first_seen.fetch_min(d.first_seen, Ordering::Relaxed);
            entry.last_seen.fetch_max(d.last_seen, Ordering::Relaxed);
        }
    }
}

/// A request path as an inventory route when it matched no documented
/// template: query dropped, a trailing `/` dropped, and identifier-like
/// segments folded (`{int}`, `{uuid}`, `{hex}`, `{token}`, `{str}`).
#[must_use]
pub fn normalize_path(path: &str) -> String {
    let path = path.split('?').next().unwrap_or_default().trim_end_matches('/');
    if path.is_empty() {
        return "/".to_owned();
    }
    let mut out = String::new();
    for (i, seg) in path.split('/').skip(1).enumerate() {
        if i >= MAX_TEMPLATE_SEGMENTS {
            out.push_str("/{...}");
            break;
        }
        out.push('/');
        out.push_str(&classify(seg));
        if out.len() > MAX_TEMPLATE_CHARS {
            out.truncate(MAX_TEMPLATE_CHARS);
            out.push_str("{...}");
            break;
        }
    }
    out
}

fn classify(seg: &str) -> String {
    if seg.is_empty() {
        return String::new();
    }
    if seg.bytes().all(|b| b.is_ascii_digit()) {
        return "{int}".to_owned();
    }
    if seg.len() == 36 && uuid::Uuid::try_parse(seg).is_ok() {
        return "{uuid}".to_owned();
    }
    if seg.len() >= 16 && seg.bytes().all(|b| b.is_ascii_hexdigit()) {
        return "{hex}".to_owned();
    }
    let has_digit = seg.bytes().any(|b| b.is_ascii_digit());
    let token_chars = seg
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'=' | b'.'));
    if seg.len() >= 20 && has_digit && token_chars {
        return "{token}".to_owned();
    }
    if seg.len() > 64 || seg.contains('%') || !seg.bytes().all(|b| b.is_ascii_graphic()) {
        return "{str}".to_owned();
    }
    seg.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifier_segments_fold_into_placeholders() {
        assert_eq!(normalize_path("/users/42/orders/"), "/users/{int}/orders");
        assert_eq!(normalize_path("/o/123e4567-e89b-12d3-a456-426614174000"), "/o/{uuid}");
        assert_eq!(normalize_path("/c/0123456789abcdef0123"), "/c/{hex}");
        assert_eq!(normalize_path("/t/eyJhbGciOiJIUzI1NiJ9abc123"), "/t/{token}");
        assert_eq!(normalize_path("/s/caf%C3%A9"), "/s/{str}");
        assert_eq!(normalize_path("/"), "/");
        assert_eq!(normalize_path(""), "/");
        let deep = "/a".repeat(40);
        assert!(normalize_path(&deep).ends_with("/{...}"));
    }

    #[test]
    fn counts_drain_once_and_routes_are_bounded() {
        let inv = Inventory::new(2);
        inv.record("shop", "GET", "/a", true, false, 100);
        inv.record("shop", "GET", "/a", true, true, 105);
        inv.record("shop", "GET", "/b", false, false, 101);
        inv.record("shop", "GET", "/c", false, false, 102);
        let mut deltas = inv.drain();
        deltas.sort_by(|a, b| a.route.cmp(&b.route));
        assert_eq!(deltas.len(), 3);
        let a = deltas.iter().find(|d| d.route == "/a").expect("a");
        assert_eq!((a.hits, a.violations, a.first_seen, a.last_seen), (2, 1, 100, 105));
        assert!(a.documented);
        assert!(
            deltas.iter().any(|d| d.route == OTHER_ROUTE),
            "the third route is folded"
        );
        assert!(inv.drain().is_empty(), "nothing new since the drain");
        inv.restore(deltas);
        inv.record_violation("shop", "GET", "/a");
        inv.record_violation("shop", "GET", "/missing");
        let deltas = inv.drain();
        assert_eq!(deltas.iter().map(|d| d.hits).sum::<u64>(), 4);
        assert_eq!(deltas.iter().map(|d| d.violations).sum::<u64>(), 2);
    }
}
