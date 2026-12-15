pub mod builtin;
pub mod cluster_policy;
pub mod cluster_sync;
pub mod engine;
pub mod formats;
pub mod hot_reload;
pub mod ip_feed;
pub mod manager;
pub mod registry;
pub mod sources;

use dashmap::DashMap;
use ipnet::IpNet;
use std::net::IpAddr;
use tracing::debug;

/// Warn when an operator-supplied entry is written in IPv4-mapped IPv6 form.
///
/// Client addresses are folded to plain IPv4 at ingress (see
/// [`waf_common::net`]), so a `::ffff:1.2.3.4` entry is now dead: it can never
/// match anything. Historically it *was* the only spelling that worked on a
/// `[::]` listener, so deployments that hit the old lockout may well have such
/// entries. They are reported, never rewritten — silently editing an operator's
/// blocklist is worse than telling them a line of it is inert.
fn warn_if_ipv4_mapped(entry: &str) {
    if let Some(fixed) = waf_common::net::ipv4_mapped_entry_rewrite(entry) {
        tracing::warn!(
            "IP rule '{entry}' is written in IPv4-mapped IPv6 form and will never match: client \
             addresses are normalized to plain IPv4 before matching. Rewrite it as '{fixed}'."
        );
    }
}

/// In-memory IP rule store with CIDR support.
///
/// Matching is exact-family: an entry and a client address must be in the same
/// address family for [`IpNet::contains`] to have any chance of returning
/// `true`. That is safe here only because every client address has already been
/// folded to its canonical family at ingress — see [`waf_common::net`] for the
/// invariant. This type deliberately does **not** normalize; it only warns
/// about entries whose spelling makes them unreachable.
#[derive(Default)]
pub struct IpRuleSet {
    /// Exact IP entries and CIDR ranges per `host_code`
    /// key: `host_code` ("*" for global), value: list of `IpNet`
    entries: DashMap<String, Vec<IpNet>>,
}

impl IpRuleSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Load rules from storage entries
    pub fn load(&self, host_code: &str, cidrs: &[String]) {
        let nets: Vec<IpNet> = cidrs
            .iter()
            .filter_map(|s| {
                warn_if_ipv4_mapped(s);
                // Try parsing as CIDR first, then as plain IP
                s.parse::<IpNet>()
                    .or_else(|_| s.parse::<IpAddr>().map(IpNet::from))
                    .ok()
                    .inspect(|_| debug!("Loaded IP rule: {}", s))
                    .or_else(|| {
                        tracing::warn!("Invalid IP/CIDR: {}", s);
                        None
                    })
            })
            .collect();
        self.entries.insert(host_code.to_string(), nets);
    }

    /// Load pre-parsed networks into a bucket, atomically replacing it.
    ///
    /// Like [`Self::load`] but takes already-parsed [`IpNet`] values, avoiding a
    /// re-stringify/re-parse round-trip. Used by the IP-feed adapter, where each
    /// bucket key is a feed name so a refresh replaces only that source.
    pub fn load_nets(&self, host_code: &str, nets: Vec<IpNet>) {
        self.entries.insert(host_code.to_string(), nets);
    }

    /// Return the first bucket key whose ranges contain `ip`, ignoring host
    /// scoping.
    ///
    /// Whereas [`Self::matches`] is host-scoped (host bucket + global `"*"`),
    /// this scans **every** bucket and is used for threat-intel feed sets, where
    /// each bucket is a source name and every entry is globally applicable. The
    /// returned key is the matching source name, enabling block-reason
    /// traceability.
    pub fn match_source(&self, ip: IpAddr) -> Option<String> {
        for entry in &self.entries {
            if entry.value().iter().any(|net| net.contains(&ip)) {
                return Some(entry.key().clone());
            }
        }
        None
    }

    /// Check if an IP matches any rule for a given `host_code`
    pub fn matches(&self, host_code: &str, ip: IpAddr) -> bool {
        // Check host-specific rules
        if let Some(nets) = self.entries.get(host_code)
            && nets.iter().any(|net| net.contains(&ip))
        {
            return true;
        }
        // Check global rules (host_code = "*")
        if let Some(nets) = self.entries.get("*")
            && nets.iter().any(|net| net.contains(&ip))
        {
            return true;
        }
        false
    }

    /// Insert a single rule
    pub fn insert(&self, host_code: &str, cidr: &str) {
        warn_if_ipv4_mapped(cidr);
        let net = cidr
            .parse::<IpNet>()
            .or_else(|_| cidr.parse::<IpAddr>().map(IpNet::from));

        if let Ok(net) = net {
            self.entries.entry(host_code.to_string()).or_default().push(net);
        } else {
            tracing::warn!("Failed to parse IP/CIDR for insert: {}", cidr);
        }
    }

    /// Remove all rules for a `host_code`
    pub fn clear_host(&self, host_code: &str) {
        self.entries.remove(host_code);
    }

    /// Remove all rules across all hosts
    pub fn clear_all(&self) {
        self.entries.clear();
    }

    /// Total number of rules
    pub fn len(&self) -> usize {
        self.entries.iter().map(|e| e.value().len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Atomically replace all entries with those from `other`.
    ///
    /// Uses an overwrite-then-prune strategy to minimize the window
    /// where rules might be missing:
    /// 1. Copy all entries from `other` (existing keys are overwritten in place)
    /// 2. Remove any stale keys not present in `other`
    ///
    /// During step 1, readers see either old or new rules for each key — never empty.
    /// The only brief gap is during step 2 for keys being removed.
    pub fn swap_from(&self, other: &Self) {
        // Phase 1: Overwrite / insert all keys from the new set
        for entry in &other.entries {
            self.entries.insert(entry.key().clone(), entry.value().clone());
        }

        // Phase 2: Collect stale keys, then remove them
        let new_keys: std::collections::HashSet<String> = other.entries.iter().map(|e| e.key().clone()).collect();
        let stale_keys: Vec<String> = self
            .entries
            .iter()
            .map(|e| e.key().clone())
            .filter(|k| !new_keys.contains(k))
            .collect();
        for key in stale_keys {
            self.entries.remove(&key);
        }
    }
}

/// URL match type
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UrlMatchType {
    Exact,
    Prefix,
    Contains,
    Suffix,
}

impl UrlMatchType {
    pub fn parse_str(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "prefix" => Self::Prefix,
            "contains" => Self::Contains,
            "suffix" => Self::Suffix,
            _ => Self::Exact,
        }
    }
}

/// Which list a URL rule belongs to. The two compare differently, and each
/// difference errs on its own safe side (ENG-07).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlList {
    /// Allow (whitelist) rules exempt a request from inspection, so they never
    /// cover more than the operator wrote: letters compare byte-exactly, and a
    /// `Prefix` pattern ends at a path-segment boundary unless it ends in `/`
    /// (`/admin` covers `/admin` and `/admin/...`, not `/administrator`).
    Allow,
    /// Deny (blacklist) rules never cover less than they used to: ASCII letter
    /// case is folded, because many origins route case-insensitively (IIS,
    /// Express by default), and a `Prefix` pattern is a plain character prefix
    /// (`/admin` also covers `/admin.php` and `/administrator`).
    Deny,
}

impl UrlList {
    const fn case(self) -> UrlCase {
        match self {
            Self::Allow => UrlCase::Sensitive,
            Self::Deny => UrlCase::Insensitive,
        }
    }
}

/// How two byte strings compare letters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UrlCase {
    /// Byte-exact.
    Sensitive,
    /// ASCII letters compare equal regardless of case.
    Insensitive,
}

/// Whether `pattern`, already found at the start of `path`, ends at a
/// path-segment boundary there: the pattern ends in `/`, or the path ends
/// with it or continues with `/`.
pub(crate) fn prefix_ends_at_segment(path: &[u8], pattern: &[u8]) -> bool {
    pattern.ends_with(b"/") || path.len() == pattern.len() || path.get(pattern.len()) == Some(&b'/')
}

/// URL rule entry
#[derive(Debug, Clone)]
pub struct UrlRule {
    pub id: String,
    pub pattern: String,
    pub match_type: UrlMatchType,
}

impl UrlRule {
    /// Whether `path` matches this rule as a rule of `list` (see [`UrlList`]
    /// for how allow and deny rules compare).
    pub fn matches(&self, path: &str, list: UrlList) -> bool {
        let path_bytes = path.as_bytes();
        let pattern = self.pattern.as_bytes();
        let case = list.case();
        match self.match_type {
            UrlMatchType::Exact => bytes_eq(path_bytes, pattern, case),
            UrlMatchType::Prefix => {
                starts_with_case(path_bytes, pattern, case)
                    && (list == UrlList::Deny || prefix_ends_at_segment(path_bytes, pattern))
            }
            UrlMatchType::Contains => contains_case(path_bytes, pattern, case),
            UrlMatchType::Suffix => ends_with_case(path_bytes, pattern, case),
        }
    }
}

fn bytes_eq(a: &[u8], b: &[u8], case: UrlCase) -> bool {
    match case {
        UrlCase::Sensitive => a == b,
        UrlCase::Insensitive => a.eq_ignore_ascii_case(b),
    }
}

fn starts_with_case(haystack: &[u8], needle: &[u8], case: UrlCase) -> bool {
    haystack
        .get(..needle.len())
        .is_some_and(|head| bytes_eq(head, needle, case))
}

fn ends_with_case(haystack: &[u8], needle: &[u8], case: UrlCase) -> bool {
    haystack
        .len()
        .checked_sub(needle.len())
        .and_then(|start| haystack.get(start..))
        .is_some_and(|tail| bytes_eq(tail, needle, case))
}

fn contains_case(haystack: &[u8], needle: &[u8], case: UrlCase) -> bool {
    if needle.is_empty() {
        return true;
    }
    match case {
        UrlCase::Sensitive => memchr::memmem::find(haystack, needle).is_some(),
        UrlCase::Insensitive => haystack.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle)),
    }
}

/// `haystack` contains `needle`, ASCII letters compared regardless of case.
pub(crate) fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    contains_case(haystack.as_bytes(), needle.as_bytes(), UrlCase::Insensitive)
}

/// `haystack` starts with `needle`, ASCII letters compared regardless of case.
pub(crate) fn starts_with_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    starts_with_case(haystack.as_bytes(), needle.as_bytes(), UrlCase::Insensitive)
}

/// `haystack` ends with `needle`, ASCII letters compared regardless of case.
pub(crate) fn ends_with_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    ends_with_case(haystack.as_bytes(), needle.as_bytes(), UrlCase::Insensitive)
}

/// In-memory URL rule store
#[derive(Default)]
pub struct UrlRuleSet {
    /// key: `host_code`, value: list of `UrlRule`
    entries: DashMap<String, Vec<UrlRule>>,
}

impl UrlRuleSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn load(&self, host_code: &str, rules: Vec<UrlRule>) {
        self.entries.insert(host_code.to_string(), rules);
    }

    /// The first rule (host rules, then global `*` rules) that matches `path`
    /// as an allow (whitelist) rule.
    pub fn matches(&self, host_code: &str, path: &str) -> Option<String> {
        self.matches_any(host_code, &[path], UrlList::Allow)
    }

    /// The first rule (host rules, then global `*` rules) that matches any of
    /// `paths` as a rule of `list`. Deny matching passes every form of the
    /// request path an origin may resolve.
    pub fn matches_any(&self, host_code: &str, paths: &[&str], list: UrlList) -> Option<String> {
        let first_hit = |rules: &[UrlRule]| {
            rules
                .iter()
                .find(|r| paths.iter().any(|p| r.matches(p, list)))
                .map(|r| r.id.clone())
        };
        if let Some(rules) = self.entries.get(host_code)
            && let Some(id) = first_hit(&rules)
        {
            return Some(id);
        }
        self.entries.get("*").and_then(|rules| first_hit(&rules))
    }

    /// Whether any rule could apply to `host_code` (its own or global rules).
    pub fn has_rules_for(&self, host_code: &str) -> bool {
        self.entries.get(host_code).is_some_and(|r| !r.is_empty())
            || self.entries.get("*").is_some_and(|r| !r.is_empty())
    }

    pub fn insert(&self, host_code: &str, rule: UrlRule) {
        self.entries.entry(host_code.to_string()).or_default().push(rule);
    }

    pub fn clear_host(&self, host_code: &str) {
        self.entries.remove(host_code);
    }

    /// Remove all rules across all hosts
    pub fn clear_all(&self) {
        self.entries.clear();
    }

    pub fn len(&self) -> usize {
        self.entries.iter().map(|e| e.value().len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Atomically replace all entries with those from `other`.
    ///
    /// Uses an overwrite-then-prune strategy to minimize the window
    /// where rules might be missing:
    /// 1. Copy all entries from `other` (existing keys are overwritten in place)
    /// 2. Remove any stale keys not present in `other`
    pub fn swap_from(&self, other: &Self) {
        // Phase 1: Overwrite / insert all keys from the new set
        for entry in &other.entries {
            self.entries.insert(entry.key().clone(), entry.value().clone());
        }

        // Phase 2: Collect stale keys, then remove them
        let new_keys: std::collections::HashSet<String> = other.entries.iter().map(|e| e.key().clone()).collect();
        let stale_keys: Vec<String> = self
            .entries
            .iter()
            .map(|e| e.key().clone())
            .filter(|k| !new_keys.contains(k))
            .collect();
        for key in stale_keys {
            self.entries.remove(&key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use std::sync::Arc;

    // -------------------------------------------------------------------------
    // IpRuleSet basic (5)
    // -------------------------------------------------------------------------

    #[test]
    fn ip_rule_set_insert_and_lookup() {
        let set = IpRuleSet::new();
        set.insert("h1", "192.168.1.1");
        let ip: IpAddr = "192.168.1.1".parse().unwrap();
        assert!(set.matches("h1", ip));
    }

    #[test]
    fn ip_rule_set_remove() {
        let set = IpRuleSet::new();
        set.insert("h1", "10.0.0.1");
        set.clear_host("h1");
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(!set.matches("h1", ip));
    }

    #[test]
    fn ip_rule_set_remove_nonexistent() {
        let set = IpRuleSet::new();
        // Must not panic
        set.clear_host("nonexistent");
    }

    #[test]
    fn ip_rule_set_clear_all() {
        let set = IpRuleSet::new();
        set.insert("h1", "10.0.0.1");
        set.insert("h2", "10.0.0.2");
        set.insert("h3", "10.0.0.3");
        set.clear_all();
        assert_eq!(set.len(), 0);
    }

    #[test]
    fn ip_rule_set_clear_host() {
        let set = IpRuleSet::new();
        set.insert("h1", "10.1.0.1");
        set.insert("h2", "10.2.0.1");
        set.clear_host("h1");
        let ip1: IpAddr = "10.1.0.1".parse().unwrap();
        let ip2: IpAddr = "10.2.0.1".parse().unwrap();
        assert!(!set.matches("h1", ip1));
        assert!(set.matches("h2", ip2));
    }

    // -------------------------------------------------------------------------
    // IpRuleSet swap_from (7)
    // -------------------------------------------------------------------------

    #[test]
    fn ip_rule_set_swap_from_add_new() {
        let target = IpRuleSet::new();
        let source = IpRuleSet::new();
        source.insert("h_new", "172.16.0.1");
        target.swap_from(&source);
        let ip: IpAddr = "172.16.0.1".parse().unwrap();
        assert!(target.matches("h_new", ip));
    }

    #[test]
    fn ip_rule_set_swap_from_update() {
        let target = IpRuleSet::new();
        target.insert("h1", "10.0.0.1");

        let source = IpRuleSet::new();
        source.insert("h1", "10.0.0.2");
        target.swap_from(&source);

        let old_ip: IpAddr = "10.0.0.1".parse().unwrap();
        let new_ip: IpAddr = "10.0.0.2".parse().unwrap();
        // After swap, h1 should only have the new IP
        assert!(!target.matches("h1", old_ip));
        assert!(target.matches("h1", new_ip));
    }

    #[test]
    fn ip_rule_set_swap_from_prune_stale() {
        let target = IpRuleSet::new();
        target.insert("stale", "1.1.1.1");
        target.insert("keep", "2.2.2.2");

        let source = IpRuleSet::new();
        source.insert("keep", "2.2.2.2");
        target.swap_from(&source);

        let stale_ip: IpAddr = "1.1.1.1".parse().unwrap();
        assert!(!target.matches("stale", stale_ip));
        let keep_ip: IpAddr = "2.2.2.2".parse().unwrap();
        assert!(target.matches("keep", keep_ip));
    }

    #[test]
    fn ip_rule_set_swap_from_empty_source() {
        let target = IpRuleSet::new();
        target.insert("h1", "10.0.0.1");
        target.insert("h2", "10.0.0.2");

        let source = IpRuleSet::new();
        target.swap_from(&source);

        assert_eq!(target.len(), 0);
    }

    #[test]
    fn ip_rule_set_swap_from_empty_target() {
        let target = IpRuleSet::new();
        let source = IpRuleSet::new();
        source.insert("h1", "192.168.0.1");
        source.insert("h2", "192.168.0.2");

        target.swap_from(&source);

        let ip1: IpAddr = "192.168.0.1".parse().unwrap();
        let ip2: IpAddr = "192.168.0.2".parse().unwrap();
        assert!(target.matches("h1", ip1));
        assert!(target.matches("h2", ip2));
    }

    #[test]
    fn ip_rule_set_swap_no_gap() {
        let target = IpRuleSet::new();
        target.insert("h1", "10.0.0.1");

        let source = IpRuleSet::new();
        source.insert("h1", "10.0.0.1");

        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(target.matches("h1", ip));
        target.swap_from(&source);
        assert!(target.matches("h1", ip));
    }

    #[test]
    fn ip_rule_set_swap_idempotent() {
        let target = IpRuleSet::new();
        let source = IpRuleSet::new();
        source.insert("h1", "10.0.0.1");
        source.insert("h2", "10.0.0.2");

        target.swap_from(&source);
        let len_after_first = target.len();

        target.swap_from(&source);
        let len_after_second = target.len();

        assert_eq!(len_after_first, len_after_second);

        let ip1: IpAddr = "10.0.0.1".parse().unwrap();
        let ip2: IpAddr = "10.0.0.2".parse().unwrap();
        assert!(target.matches("h1", ip1));
        assert!(target.matches("h2", ip2));
    }

    // -------------------------------------------------------------------------
    // IpRuleSet concurrent (2)
    // -------------------------------------------------------------------------

    #[test]
    fn ip_rule_set_concurrent_read_during_swap() {
        let target = Arc::new(IpRuleSet::new());
        target.insert("h1", "10.0.0.1");

        let readers: Vec<_> = (0..10)
            .map(|_| {
                let t = Arc::clone(&target);
                std::thread::spawn(move || {
                    for _ in 0..100 {
                        let ip: IpAddr = "10.0.0.1".parse().unwrap();
                        let _ = t.matches("h1", ip);
                    }
                })
            })
            .collect();

        let source = IpRuleSet::new();
        source.insert("h1", "10.0.0.2");
        for _ in 0..5 {
            target.swap_from(&source);
        }

        for handle in readers {
            handle.join().unwrap();
        }
    }

    #[test]
    fn ip_rule_set_concurrent_insert_remove() {
        let set = Arc::new(IpRuleSet::new());

        let inserters: Vec<_> = (0..5)
            .map(|i| {
                let s = Arc::clone(&set);
                std::thread::spawn(move || {
                    for j in 0..20u8 {
                        s.insert(&format!("h{i}"), &format!("10.{i}.{j}.1"));
                    }
                })
            })
            .collect();

        let removers: Vec<_> = (0..5)
            .map(|i| {
                let s = Arc::clone(&set);
                std::thread::spawn(move || {
                    for _ in 0..10 {
                        s.clear_host(&format!("h{i}"));
                    }
                })
            })
            .collect();

        for h in inserters {
            h.join().unwrap();
        }
        for h in removers {
            h.join().unwrap();
        }
        // Just verifying no panic occurred; length state is non-deterministic
    }

    // -------------------------------------------------------------------------
    // UrlRuleSet basic (4)
    // -------------------------------------------------------------------------

    #[test]
    fn url_rule_set_insert_and_lookup() {
        let set = UrlRuleSet::new();
        set.insert(
            "h1",
            UrlRule {
                id: "rule1".to_string(),
                pattern: "/admin".to_string(),
                match_type: UrlMatchType::Exact,
            },
        );
        assert_eq!(set.matches("h1", "/admin"), Some("rule1".to_string()));
        assert_eq!(set.matches("h1", "/other"), None);
    }

    #[test]
    fn url_rule_set_remove() {
        let set = UrlRuleSet::new();
        set.insert(
            "h1",
            UrlRule {
                id: "rule1".to_string(),
                pattern: "/admin".to_string(),
                match_type: UrlMatchType::Exact,
            },
        );
        set.clear_host("h1");
        assert_eq!(set.matches("h1", "/admin"), None);
    }

    #[test]
    fn url_rule_set_clear_all() {
        let set = UrlRuleSet::new();
        set.insert(
            "h1",
            UrlRule {
                id: "r1".to_string(),
                pattern: "/a".to_string(),
                match_type: UrlMatchType::Exact,
            },
        );
        set.insert(
            "h2",
            UrlRule {
                id: "r2".to_string(),
                pattern: "/b".to_string(),
                match_type: UrlMatchType::Exact,
            },
        );
        set.clear_all();
        assert_eq!(set.len(), 0);
    }

    #[test]
    fn url_rule_set_clear_host() {
        let set = UrlRuleSet::new();
        set.insert(
            "h1",
            UrlRule {
                id: "r1".to_string(),
                pattern: "/admin".to_string(),
                match_type: UrlMatchType::Exact,
            },
        );
        set.insert(
            "h2",
            UrlRule {
                id: "r2".to_string(),
                pattern: "/secret".to_string(),
                match_type: UrlMatchType::Exact,
            },
        );
        set.clear_host("h1");
        assert_eq!(set.matches("h1", "/admin"), None);
        assert_eq!(set.matches("h2", "/secret"), Some("r2".to_string()));
    }

    // -------------------------------------------------------------------------
    // UrlRuleSet swap_from (3)
    // -------------------------------------------------------------------------

    #[test]
    fn url_rule_set_swap_from_add_new() {
        let target = UrlRuleSet::new();
        let source = UrlRuleSet::new();
        source.insert(
            "h_new",
            UrlRule {
                id: "r_new".to_string(),
                pattern: "/new".to_string(),
                match_type: UrlMatchType::Prefix,
            },
        );
        target.swap_from(&source);
        assert_eq!(target.matches("h_new", "/new/path"), Some("r_new".to_string()));
    }

    #[test]
    fn url_rule_set_swap_from_prune_stale() {
        let target = UrlRuleSet::new();
        target.insert(
            "stale",
            UrlRule {
                id: "rs".to_string(),
                pattern: "/stale".to_string(),
                match_type: UrlMatchType::Exact,
            },
        );
        target.insert(
            "keep",
            UrlRule {
                id: "rk".to_string(),
                pattern: "/keep".to_string(),
                match_type: UrlMatchType::Exact,
            },
        );

        let source = UrlRuleSet::new();
        source.insert(
            "keep",
            UrlRule {
                id: "rk".to_string(),
                pattern: "/keep".to_string(),
                match_type: UrlMatchType::Exact,
            },
        );
        target.swap_from(&source);

        assert_eq!(target.matches("stale", "/stale"), None);
        assert_eq!(target.matches("keep", "/keep"), Some("rk".to_string()));
    }

    #[test]
    fn url_rule_set_swap_from_empty() {
        let target = UrlRuleSet::new();
        target.insert(
            "h1",
            UrlRule {
                id: "r1".to_string(),
                pattern: "/x".to_string(),
                match_type: UrlMatchType::Exact,
            },
        );
        let source = UrlRuleSet::new();
        target.swap_from(&source);
        assert_eq!(target.len(), 0);
    }

    // -------------------------------------------------------------------------
    // Len/utility (4)
    // -------------------------------------------------------------------------

    #[test]
    fn ip_rule_set_len_accuracy() {
        let set = IpRuleSet::new();
        set.insert("h1", "10.0.0.1");
        set.insert("h1", "10.0.0.2");
        set.insert("h2", "192.168.0.1");
        assert_eq!(set.len(), 3);
    }

    #[test]
    fn url_rule_set_len_accuracy() {
        let set = UrlRuleSet::new();
        set.insert(
            "h1",
            UrlRule {
                id: "r1".to_string(),
                pattern: "/a".to_string(),
                match_type: UrlMatchType::Exact,
            },
        );
        set.insert(
            "h1",
            UrlRule {
                id: "r2".to_string(),
                pattern: "/b".to_string(),
                match_type: UrlMatchType::Exact,
            },
        );
        set.insert(
            "h2",
            UrlRule {
                id: "r3".to_string(),
                pattern: "/c".to_string(),
                match_type: UrlMatchType::Exact,
            },
        );
        assert_eq!(set.len(), 3);
    }

    #[test]
    fn ip_rule_set_host_entries_only_host() {
        let set = IpRuleSet::new();
        set.insert("h1", "10.1.0.1");
        set.insert("h2", "10.2.0.1");
        set.clear_host("h1");

        let ip1: IpAddr = "10.1.0.1".parse().unwrap();
        let ip2: IpAddr = "10.2.0.1".parse().unwrap();
        assert!(!set.matches("h1", ip1));
        assert!(set.matches("h2", ip2));
    }

    #[test]
    fn url_rule_set_host_entries_only_host() {
        let set = UrlRuleSet::new();
        set.insert(
            "h1",
            UrlRule {
                id: "r1".to_string(),
                pattern: "/h1".to_string(),
                match_type: UrlMatchType::Exact,
            },
        );
        set.insert(
            "h2",
            UrlRule {
                id: "r2".to_string(),
                pattern: "/h2".to_string(),
                match_type: UrlMatchType::Exact,
            },
        );
        set.clear_host("h1");

        assert_eq!(set.matches("h1", "/h1"), None);
        assert_eq!(set.matches("h2", "/h2"), Some("r2".to_string()));
    }

    // -------------------------------------------------------------------------
    // IpRuleSet CIDR / IPv6 / wildcard (5)
    // -------------------------------------------------------------------------

    #[test]
    #[allow(clippy::unwrap_used)]
    fn ip_rule_set_cidr_range_match() {
        let set = IpRuleSet::new();
        set.load("h1", &["192.168.0.0/24".to_string()]);
        let in_range: IpAddr = "192.168.0.50".parse().unwrap();
        let out_of_range: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(set.matches("h1", in_range));
        assert!(!set.matches("h1", out_of_range));
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn ip_rule_set_ipv6_cidr_match() {
        let set = IpRuleSet::new();
        set.insert("h1", "2001:db8::/32");
        let in_range: IpAddr = "2001:db8::1".parse().unwrap();
        let out_of_range: IpAddr = "2001:db9::1".parse().unwrap();
        assert!(set.matches("h1", in_range));
        assert!(!set.matches("h1", out_of_range));
    }

    /// The fail-**open** half of the IPv4-mapped defect, at the exact place it
    /// used to be a bypass: a `[::]` listener handed `::ffff:203.0.113.9` to a
    /// blacklist holding `203.0.113.0/24`, `IpNet::contains` returned `false`
    /// across address families, and a banned attacker was let through.
    ///
    /// Canonicalization at ingress is what closes it — asserted here against
    /// the real `IpRuleSet` so the guarantee is tested where it is consumed,
    /// not only where the helper is defined.
    #[test]
    #[allow(clippy::unwrap_used)]
    fn ip_rule_set_blocks_canonicalized_mapped_client() {
        let set = IpRuleSet::new();
        set.load("h1", &["203.0.113.0/24".to_string()]);

        let mapped: IpAddr = "::ffff:203.0.113.9".parse().unwrap();
        // Raw, as it arrives from a dual-stack socket: no match — the bypass.
        assert!(!set.matches("h1", mapped));
        // Canonicalized at ingress, as the gateway now always does: blocked.
        assert!(set.matches("h1", waf_common::net::canonicalize_client_ip(mapped)));

        // A genuine IPv6 client is not swept up by the fold.
        let real_v6: IpAddr = "2001:db8::203.0.113.9".parse().unwrap();
        assert!(!set.matches("h1", waf_common::net::canonicalize_client_ip(real_v6)));
    }

    /// The mirror image on the allow side, and the reason mapped-form entries
    /// now warn at load: an operator who wrote `::ffff:10.0.0.1` to survive the
    /// old behaviour has an entry that matches nothing at all once clients are
    /// canonical.
    #[test]
    #[allow(clippy::unwrap_used)]
    fn ip_rule_set_mapped_entry_is_dead_after_normalization() {
        let set = IpRuleSet::new();
        set.load("h1", &["::ffff:10.0.0.1".to_string()]);

        let client = waf_common::net::canonicalize_client_ip("::ffff:10.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(client, "10.0.0.1".parse::<IpAddr>().unwrap());
        assert!(
            !set.matches("h1", client),
            "mapped entry must be reported, not silently work"
        );
        assert_eq!(
            waf_common::net::ipv4_mapped_entry_rewrite("::ffff:10.0.0.1").as_deref(),
            Some("10.0.0.1")
        );
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn ip_rule_set_global_wildcard_fallback() {
        let set = IpRuleSet::new();
        set.insert("*", "203.0.113.0/24");
        let ip: IpAddr = "203.0.113.42".parse().unwrap();
        // The "*" bucket should match any host_code lookup
        assert!(set.matches("any_host", ip));
        assert!(set.matches("another_host", ip));
    }

    #[test]
    fn ip_rule_set_invalid_cidr_ignored() {
        let set = IpRuleSet::new();
        set.insert("h1", "not-a-cidr");
        assert_eq!(set.len(), 0);
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn ip_rule_set_host_specific_before_global() {
        let set = IpRuleSet::new();
        // Host-specific rule: 10.0.0.0/8 on "h1"
        set.insert("h1", "10.0.0.0/8");
        // Global rule: 192.168.0.0/24 on "*"
        set.insert("*", "192.168.0.0/24");

        let host_ip: IpAddr = "10.5.5.5".parse().unwrap();
        let global_ip: IpAddr = "192.168.0.100".parse().unwrap();
        let unmatched_ip: IpAddr = "172.16.0.1".parse().unwrap();

        // Host-specific rule matches for h1
        assert!(set.matches("h1", host_ip));
        // Global rule matches for h1 (fallback also checked)
        assert!(set.matches("h1", global_ip));
        // Global rule matches for a different host
        assert!(set.matches("h2", global_ip));
        // Neither rule matches this IP for h2
        assert!(!set.matches("h2", unmatched_ip));
    }

    // -------------------------------------------------------------------------
    // UrlRuleSet match types (3)
    // -------------------------------------------------------------------------

    #[test]
    fn url_rule_set_prefix_match() {
        let set = UrlRuleSet::new();
        set.insert(
            "h1",
            UrlRule {
                id: "prefix_rule".to_string(),
                pattern: "/api".to_string(),
                match_type: UrlMatchType::Prefix,
            },
        );
        assert_eq!(set.matches("h1", "/api/users"), Some("prefix_rule".to_string()));
        assert_eq!(set.matches("h1", "/home"), None);
    }

    #[test]
    fn url_rule_set_contains_match() {
        let set = UrlRuleSet::new();
        set.insert(
            "h1",
            UrlRule {
                id: "contains_rule".to_string(),
                pattern: "admin".to_string(),
                match_type: UrlMatchType::Contains,
            },
        );
        assert_eq!(set.matches("h1", "/foo/admin/bar"), Some("contains_rule".to_string()));
        assert_eq!(set.matches("h1", "/home"), None);
    }

    #[test]
    fn url_rule_set_suffix_match() {
        let set = UrlRuleSet::new();
        set.insert(
            "h1",
            UrlRule {
                id: "suffix_rule".to_string(),
                pattern: ".php".to_string(),
                match_type: UrlMatchType::Suffix,
            },
        );
        assert_eq!(set.matches("h1", "/index.php"), Some("suffix_rule".to_string()));
        assert_eq!(set.matches("h1", "/index.html"), None);
    }

    // -------------------------------------------------------------------------
    // UrlRule allow and deny matching (ENG-07)
    // -------------------------------------------------------------------------

    fn url_rule(pattern: &str, match_type: UrlMatchType) -> UrlRule {
        UrlRule {
            id: "r".to_string(),
            pattern: pattern.to_string(),
            match_type,
        }
    }

    #[test]
    fn allow_prefix_ends_at_a_segment_boundary() {
        let rule = url_rule("/admin", UrlMatchType::Prefix);
        assert!(rule.matches("/admin", UrlList::Allow));
        assert!(rule.matches("/admin/", UrlList::Allow));
        assert!(rule.matches("/admin/users", UrlList::Allow));
        assert!(!rule.matches("/administrator", UrlList::Allow));
        assert!(!rule.matches("/admin.php", UrlList::Allow));
        assert!(!rule.matches("/adm", UrlList::Allow));
        // A pattern ending in `/` names its own boundary: a plain prefix.
        let dir = url_rule("/static/", UrlMatchType::Prefix);
        assert!(dir.matches("/static/app.js", UrlList::Allow));
        assert!(!dir.matches("/static", UrlList::Allow));
        // The root and the empty pattern still cover every absolute path.
        assert!(url_rule("/", UrlMatchType::Prefix).matches("/anything", UrlList::Allow));
        assert!(url_rule("", UrlMatchType::Prefix).matches("/anything", UrlList::Allow));
    }

    /// A deny `Prefix` keeps its pre-B17 character-prefix meaning, so no
    /// existing deny rule covers less than it did.
    #[test]
    fn deny_prefix_stays_a_character_prefix() {
        let rule = url_rule("/admin", UrlMatchType::Prefix);
        for path in ["/admin", "/admin/users", "/administrator", "/admin.php", "/ADMIN.php"] {
            assert!(rule.matches(path, UrlList::Deny), "{path} not denied");
        }
        assert!(!rule.matches("/adm", UrlList::Deny));
        assert!(!rule.matches("/public/admin", UrlList::Deny));
        let login = url_rule("/wp-login", UrlMatchType::Prefix);
        assert!(login.matches("/wp-login.php", UrlList::Deny));
        assert!(!login.matches("/wp-login.php", UrlList::Allow));
    }

    #[test]
    fn deny_folds_case_and_allow_does_not() {
        let cases = [
            (url_rule("/admin", UrlMatchType::Prefix), "/ADMIN/users"),
            (url_rule("/actuator/env", UrlMatchType::Exact), "/Actuator/Env"),
            (url_rule("secret", UrlMatchType::Contains), "/a/SeCrEt/b"),
            (url_rule(".php", UrlMatchType::Suffix), "/index.PHP"),
        ];
        for (rule, path) in &cases {
            assert!(!rule.matches(path, UrlList::Allow), "{path} allowed in another case");
            assert!(rule.matches(path, UrlList::Deny), "{path} not denied in another case");
        }
        // Folding is ASCII only: the Kelvin sign is not `k`.
        assert!(!url_rule("/k", UrlMatchType::Exact).matches("/\u{212a}", UrlList::Deny));
        assert!(!url_rule(".php", UrlMatchType::Suffix).matches("php", UrlList::Deny));
    }

    #[test]
    fn url_rule_set_matches_any_form_in_rule_order() {
        let set = UrlRuleSet::new();
        set.load(
            "h1",
            vec![
                UrlRule {
                    id: "first".to_string(),
                    pattern: "/a".to_string(),
                    match_type: UrlMatchType::Prefix,
                },
                UrlRule {
                    id: "second".to_string(),
                    pattern: "/b".to_string(),
                    match_type: UrlMatchType::Prefix,
                },
            ],
        );
        set.load(
            "*",
            vec![UrlRule {
                id: "global".to_string(),
                pattern: "/g".to_string(),
                match_type: UrlMatchType::Exact,
            }],
        );
        assert_eq!(
            set.matches_any("h1", &["/x", "/B/1"], UrlList::Deny).as_deref(),
            Some("second")
        );
        assert_eq!(set.matches_any("h1", &["/x", "/B/1"], UrlList::Allow), None);
        assert_eq!(
            set.matches_any("h1", &["/x", "/G"], UrlList::Deny).as_deref(),
            Some("global")
        );
        assert_eq!(set.matches_any("h1", &[], UrlList::Deny), None);
        assert!(set.has_rules_for("h1"));
        assert!(set.has_rules_for("other"), "global rules apply to every host");
        let empty = UrlRuleSet::new();
        empty.load("h1", Vec::new());
        assert!(!empty.has_rules_for("h1"));
    }

    // -------------------------------------------------------------------------
    // UrlRuleSet wildcard fallback (1)
    // -------------------------------------------------------------------------

    #[test]
    fn url_rule_set_global_wildcard_fallback() {
        let set = UrlRuleSet::new();
        set.insert(
            "*",
            UrlRule {
                id: "global_rule".to_string(),
                pattern: "/blocked".to_string(),
                match_type: UrlMatchType::Exact,
            },
        );
        // The "*" bucket should match any host_code lookup
        assert_eq!(set.matches("any_host", "/blocked"), Some("global_rule".to_string()));
        assert_eq!(set.matches("another_host", "/blocked"), Some("global_rule".to_string()));
        // A non-matching path should return None
        assert_eq!(set.matches("any_host", "/allowed"), None);
    }

    // -------------------------------------------------------------------------
    // Concurrent swap correctness (1)
    // -------------------------------------------------------------------------

    #[test]
    #[allow(clippy::unwrap_used)]
    fn ip_rule_set_concurrent_swap_correctness() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let set = Arc::new(IpRuleSet::new());

        // Populate initial source with 100 known entries (10.0.0.0/24 block)
        let initial_source = IpRuleSet::new();
        for i in 0u8..100 {
            initial_source.insert("h1", &format!("10.0.0.{i}"));
        }
        set.swap_from(&initial_source);

        let done = Arc::new(AtomicBool::new(false));

        // Spawn 5 reader threads that continuously call matches()
        let readers: Vec<_> = (0..5)
            .map(|_| {
                let s = Arc::clone(&set);
                let d = Arc::clone(&done);
                std::thread::spawn(move || {
                    let mut saw_match = false;
                    while !d.load(Ordering::Relaxed) {
                        let ip: IpAddr = "10.0.0.50".parse().unwrap();
                        if s.matches("h1", ip) {
                            saw_match = true;
                        }
                        std::thread::yield_now();
                    }
                    // After done is set, do a final check
                    let ip: IpAddr = "10.0.0.50".parse().unwrap();
                    saw_match || s.matches("h1", ip)
                })
            })
            .collect();

        // Main thread performs a swap with a new source that also contains the probe IP
        let new_source = IpRuleSet::new();
        for i in 0u8..100 {
            new_source.insert("h1", &format!("10.0.0.{i}"));
        }
        // Also add extra entries to verify swap completeness
        new_source.insert("h1", "10.1.1.1");
        set.swap_from(&new_source);

        // Signal readers to stop
        done.store(true, Ordering::Relaxed);

        // All readers should have seen at least one match (or the final check passes)
        for handle in readers {
            let saw = handle.join().unwrap();
            assert!(saw, "reader thread should have seen a match for 10.0.0.50");
        }

        // After swap, the new entry must be visible
        let new_ip: IpAddr = "10.1.1.1".parse().unwrap();
        assert!(set.matches("h1", new_ip));
    }

    // -------------------------------------------------------------------------
    // Edge cases (2)
    // -------------------------------------------------------------------------

    #[test]
    fn url_rule_set_concurrent_swap() {
        let target = Arc::new(UrlRuleSet::new());

        let handles: Vec<_> = (0..8)
            .map(|i| {
                let t = Arc::clone(&target);
                std::thread::spawn(move || {
                    let source = UrlRuleSet::new();
                    source.insert(
                        &format!("h{i}"),
                        UrlRule {
                            id: format!("r{i}"),
                            pattern: format!("/path{i}"),
                            match_type: UrlMatchType::Prefix,
                        },
                    );
                    t.swap_from(&source);
                })
            })
            .collect();

        for h in handles {
            h.join().unwrap();
        }
    }

    #[test]
    fn ip_rule_set_large_dataset_swap() {
        let source = IpRuleSet::new();
        for i in 0u32..10_000 {
            let a = u8::try_from(i >> 8).unwrap_or(0);
            let b = (i & 0xff) as u8;
            source.insert("bulk", &format!("10.{a}.{b}.1"));
        }

        let target = IpRuleSet::new();
        target.swap_from(&source);

        assert_eq!(target.len(), 10_000);
    }
}
