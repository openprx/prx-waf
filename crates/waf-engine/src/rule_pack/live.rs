//! The CRS the request path runs: the pack in force and an optional canary,
//! each swapped atomically, with per-pack detection counters.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use arc_swap::{ArcSwap, ArcSwapOption};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use waf_common::{DetectionResult, RequestCtx, ResponseCtx};

use crate::checks::{OWASPCheck, ResponseCheck};

/// Most sites a canary may name.
pub const MAX_CANARY_SITES: usize = 256;

/// One compiled pack the request path can run.
pub struct CrsSlot {
    pub check: Arc<OWASPCheck>,
    /// The pack's digest (`sha256:…`), `None` when nothing was loaded.
    pub digest: Option<String>,
    /// Requests and windows this pack evaluated.
    pub evaluations: AtomicU64,
    /// Detections this pack made.
    pub detections: AtomicU64,
    /// Responses this pack evaluated.
    pub response_evaluations: AtomicU64,
    /// Response-phase detections this pack made.
    pub response_detections: AtomicU64,
}

impl CrsSlot {
    /// A slot for `check`, its counters at zero.
    #[must_use]
    pub fn new(check: Arc<OWASPCheck>) -> Self {
        let digest = check.pack().digest.clone();
        Self {
            check,
            digest,
            evaluations: AtomicU64::new(0),
            detections: AtomicU64::new(0),
            response_evaluations: AtomicU64::new(0),
            response_detections: AtomicU64::new(0),
        }
    }

    /// Count one evaluation and, when `detected`, one detection.
    pub fn count(&self, detected: bool) {
        self.evaluations.fetch_add(1, Ordering::Relaxed);
        if detected {
            self.detections.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Count one response-phase evaluation and, when `detected`, one detection.
    pub fn count_response(&self, detected: bool) {
        self.response_evaluations.fetch_add(1, Ordering::Relaxed);
        if detected {
            self.response_detections.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// `(evaluations, detections)`.
    #[must_use]
    pub fn counters(&self) -> (u64, u64) {
        (
            self.evaluations.load(Ordering::Relaxed),
            self.detections.load(Ordering::Relaxed),
        )
    }

    /// `(response_evaluations, response_detections)`.
    #[must_use]
    pub fn response_counters(&self) -> (u64, u64) {
        (
            self.response_evaluations.load(Ordering::Relaxed),
            self.response_detections.load(Ordering::Relaxed),
        )
    }
}

/// Which requests a canary pack evaluates instead of the pack in force.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanarySplit {
    /// Share of requests, 0 to 100, chosen by a hash of the request id.
    #[serde(default)]
    pub percent: u8,
    /// Host codes whose every request runs the canary.
    #[serde(default)]
    pub sites: Vec<String>,
}

impl CanarySplit {
    /// Check the bounds: a percentage of at most 100, at most
    /// [`MAX_CANARY_SITES`] sites, and something selected.
    ///
    /// # Errors
    ///
    /// A message naming the problem.
    pub fn validate(&self) -> Result<(), String> {
        if self.percent > 100 {
            return Err(format!("percent must be 0 to 100, got {}", self.percent));
        }
        if self.sites.len() > MAX_CANARY_SITES {
            return Err(format!("at most {MAX_CANARY_SITES} sites"));
        }
        if self.sites.iter().any(|s| s.is_empty() || s.len() > 64) {
            return Err("a site is named by its host code (1 to 64 characters)".to_owned());
        }
        if self.percent == 0 && self.sites.is_empty() {
            return Err("a canary needs a percent above 0 or at least one site".to_owned());
        }
        Ok(())
    }

    /// Whether the request with `req_id` on site `host_code` runs the canary.
    /// The same request id always gives the same answer, so the header and
    /// body phases of one request run the same pack.
    #[must_use]
    pub fn selects(&self, req_id: &str, host_code: &str) -> bool {
        if self.sites.iter().any(|s| s == host_code) {
            return true;
        }
        self.percent > 0 && bucket(req_id) < u64::from(self.percent)
    }
}

/// `req_id` → 0..100, FNV-1a 64: stable across processes and builds.
#[must_use]
pub fn bucket(req_id: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in req_id.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash % 100
}

/// A pack evaluated on a share of the traffic.
pub struct CanarySlot {
    pub slot: Arc<CrsSlot>,
    pub split: CanarySplit,
}

/// Drop guard that releases an in-flight request's CRS slot pin once the
/// request finishes (including response-phase inspection).
pub struct InflightPinGuard {
    req_id: String,
    pins: Arc<DashMap<String, Arc<CrsSlot>>>,
}

impl Drop for InflightPinGuard {
    fn drop(&mut self) {
        self.pins.remove(&self.req_id);
    }
}

/// A per-request pinned CRS slot so header, body, and response phases of an
/// in-flight request evaluate against a consistent pack generation even during
/// concurrent hot swaps.
#[derive(Clone)]
pub struct RequestPolicyPin {
    pub slot: Arc<CrsSlot>,
    pub is_canary: bool,
    _guard: Option<Arc<InflightPinGuard>>,
}

impl RequestPolicyPin {
    #[must_use]
    pub const fn new(slot: Arc<CrsSlot>, is_canary: bool) -> Self {
        Self {
            slot,
            is_canary,
            _guard: None,
        }
    }

    /// Create a pin registered in `pins` for `req_id` so response-phase checks
    /// on the same request observe the identical CRS slot until this pin drops.
    #[must_use]
    pub fn pinned_in_flight(
        req_id: &str,
        slot: Arc<CrsSlot>,
        is_canary: bool,
        pins: Arc<DashMap<String, Arc<CrsSlot>>>,
    ) -> Self {
        const MAX_INFLIGHT_PINS: usize = 65_536;
        let guard = if pins.len() < MAX_INFLIGHT_PINS {
            pins.insert(req_id.to_owned(), Arc::clone(&slot));
            Some(Arc::new(InflightPinGuard {
                req_id: req_id.to_owned(),
                pins,
            }))
        } else {
            None
        };
        Self {
            slot,
            is_canary,
            _guard: guard,
        }
    }
}

impl std::fmt::Debug for RequestPolicyPin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestPolicyPin")
            .field("digest", &self.slot.digest)
            .field("is_canary", &self.is_canary)
            .finish_non_exhaustive()
    }
}

/// Response-phase CRS evaluator reading the request-pinned CRS slot first and
/// falling back to the live active/canary slots when no request pin exists.
///
/// Selects the exact same pack as the request phase so hot-loaded packs and
/// canary splits apply consistently across both phases without mid-request
/// generation drift.
pub struct LiveCrsResponse {
    active: Arc<ArcSwap<CrsSlot>>,
    canary: Arc<ArcSwapOption<CanarySlot>>,
    inflight_pins: Arc<DashMap<String, Arc<CrsSlot>>>,
}

impl LiveCrsResponse {
    #[must_use]
    pub const fn new(
        active: Arc<ArcSwap<CrsSlot>>,
        canary: Arc<ArcSwapOption<CanarySlot>>,
        inflight_pins: Arc<DashMap<String, Arc<CrsSlot>>>,
    ) -> Self {
        Self {
            active,
            canary,
            inflight_pins,
        }
    }
}

impl ResponseCheck for LiveCrsResponse {
    fn check(&self, ctx: &ResponseCtx) -> Option<DetectionResult> {
        if let Some(pinned) = self.inflight_pins.get(&ctx.request.req_id) {
            let slot = Arc::clone(pinned.value());
            drop(pinned);
            if slot.check.response_rule_count() == 0 {
                return None;
            }
            let result = ResponseCheck::check(&*slot.check, ctx);
            slot.count_response(result.is_some());
            return result;
        }
        let active = self.active.load_full();
        let canary = self.canary.load_full();
        let slot = select(&active, canary.as_ref(), &ctx.request);
        if slot.check.response_rule_count() == 0 {
            return None;
        }
        let result = ResponseCheck::check(&*slot.check, ctx);
        slot.count_response(result.is_some());
        result
    }

    fn is_active(&self) -> bool {
        if self.active.load().check.response_rule_count() > 0 {
            return true;
        }
        if self
            .canary
            .load()
            .as_ref()
            .is_some_and(|c| c.slot.check.response_rule_count() > 0)
        {
            return true;
        }
        self.inflight_pins
            .iter()
            .any(|entry| entry.value().check.response_rule_count() > 0)
    }
}

/// The slot a request runs: the canary when it selects the request, else
/// the pack in force.
#[must_use]
pub fn select<'a>(active: &'a Arc<CrsSlot>, canary: Option<&'a Arc<CanarySlot>>, ctx: &RequestCtx) -> &'a CrsSlot {
    match canary {
        Some(c) if c.split.selects(&ctx.req_id, &ctx.host_config.code) => &c.slot,
        _ => active,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_split_is_deterministic_and_close_to_its_share() {
        let split = CanarySplit {
            percent: 20,
            sites: vec!["shop".to_owned()],
        };
        let chosen = (0..10_000)
            .filter(|i| split.selects(&format!("req-{i}"), "other"))
            .count();
        assert!((1_700..=2_300).contains(&chosen), "{chosen}");
        for i in 0..100 {
            let id = format!("req-{i}");
            assert_eq!(split.selects(&id, "other"), split.selects(&id, "other"));
        }
        assert!(split.selects("anything", "shop"), "a listed site always runs it");
        assert_eq!(bucket("req-1"), bucket("req-1"));
        let none = CanarySplit::default();
        assert!(none.validate().is_err());
        assert!(!none.selects("req-1", "shop"));
        assert!(
            CanarySplit {
                percent: 101,
                sites: Vec::new()
            }
            .validate()
            .is_err()
        );
    }
}
