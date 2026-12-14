//! Resolving upstream and backend hosts without panicking.
//!
//! Pingora's `HttpPeer::new` resolves a `host:port` string with the blocking
//! resolver and panics when it does not resolve, so a peer must never be
//! built from a name: every peer the proxy builds comes from a [`SocketAddr`]
//! resolved here. An address literal (`10.0.0.2`, `[::1]`, `::1`) is used as
//! it is, with no lookup; a name is looked up asynchronously, bounded by
//! [`RESOLVE_TIMEOUT`]. A name that does not resolve is `None`, which the
//! caller treats as a failed upstream.

use std::net::{IpAddr, SocketAddr};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tracing::warn;

/// How long one lookup may take before the host counts as unresolvable.
pub const RESOLVE_TIMEOUT: Duration = Duration::from_secs(2);

/// The address `host` names on `port`, or `None` when it does not resolve
/// within [`RESOLVE_TIMEOUT`].
pub async fn resolve(host: &str, port: u16) -> Option<SocketAddr> {
    if let Some(ip) = ip_literal(host) {
        return Some(SocketAddr::new(ip, port));
    }
    if host.is_empty() {
        return None;
    }
    match tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host((host, port))).await {
        Ok(Ok(mut addrs)) => addrs.next(),
        Ok(Err(_)) | Err(_) => None,
    }
}

/// `host` as an IP address, bracketed or not, without any lookup.
pub fn ip_literal(host: &str) -> Option<IpAddr> {
    let bare = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    bare.parse().ok()
}

/// At most one [`report_unresolvable`] WARN per this many seconds.
const REPORT_INTERVAL_SECS: u64 = 10;
const NEVER: u64 = u64::MAX;

static EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);
static LAST_REPORT: AtomicU64 = AtomicU64::new(NEVER);
static HELD_BACK: AtomicU64 = AtomicU64::new(0);

/// WARN that an upstream host does not resolve, naming the host only.
///
/// At most once per [`REPORT_INTERVAL_SECS`] for the whole process; the next
/// report counts the ones held back. Called from the request path, where a
/// broken name would otherwise write one line per request.
pub fn report_unresolvable(host: &str, role: &str) {
    let now = EPOCH.elapsed().as_secs();
    let last = LAST_REPORT.load(Ordering::Relaxed);
    let due = last == NEVER || now.saturating_sub(last) >= REPORT_INTERVAL_SECS;
    if due
        && LAST_REPORT
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        let held_back = HELD_BACK.swap(0, Ordering::Relaxed);
        warn!(
            host,
            held_back,
            "{role} host does not resolve; it is skipped (further reports within {REPORT_INTERVAL_SECS}s are \
             held back and counted)"
        );
        return;
    }
    HELD_BACK.fetch_add(1, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn literals_resolve_without_a_lookup() {
        assert_eq!(resolve("127.0.0.1", 80).await, Some("127.0.0.1:80".parse().unwrap()));
        assert_eq!(resolve("[::1]", 443).await, Some("[::1]:443".parse().unwrap()));
        assert_eq!(resolve("::1", 443).await, Some("[::1]:443".parse().unwrap()));
    }

    #[tokio::test]
    async fn names_that_do_not_resolve_are_none() {
        assert_eq!(resolve("backend.invalid", 80).await, None);
        assert_eq!(resolve("", 80).await, None);
        assert_eq!(resolve("not a host", 80).await, None);
    }

    #[tokio::test]
    async fn localhost_resolves() {
        assert!(resolve("localhost", 8080).await.is_some_and(|a| a.port() == 8080));
    }

    #[test]
    fn reports_are_rate_limited() {
        report_unresolvable("a.invalid", "Backend");
        let held = HELD_BACK.load(Ordering::Relaxed);
        report_unresolvable("a.invalid", "Backend");
        assert!(
            HELD_BACK.load(Ordering::Relaxed) > held,
            "a second report within the interval is held back"
        );
    }
}
