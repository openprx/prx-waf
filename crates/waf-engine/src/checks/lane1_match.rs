//! Shared plumbing of the four Lane 1 signature detectors (SQL injection, XSS,
//! command injection, path traversal): how their regexes are built, the table
//! of every regex they run, and the one loop that turns a detector's
//! [`Lane1Detector::scan_target`] into a [`super::Check`] verdict.
//!
//! Every Lane 1 regex is declared once, as a [`Lane1Regex`], and built from
//! that declaration with its own lazy DFA cache capacity. The detectors list
//! their declarations through a `lane1_regexes()` function, which is how the
//! DFA stability test rebuilds each regex exactly as production does.
//!
//! # No Unicode word boundary
//!
//! A Unicode `\b` makes the `regex` crate's lazy DFA quit at the first
//! non-ASCII byte and hand the search to the `PikeVM`, about a hundred times
//! slower. No Lane 1 pattern holds one. Each `\b` the patterns had was replaced
//! by an exact equivalent, tagged at the pattern with its rule ("word char" is
//! the Unicode `\w`; under `(?i)` the `k` and `s` of a keyword also match
//! U+212A and U+017F, both word chars, which changes none of this):
//!
//! * **WB-1.** Nothing in the pattern precedes the `\b` (the pattern or a
//!   top-level alternative starts there) and a word char always follows it:
//!   `(?:^|\W)`. The boundary holds exactly when the char before is absent or
//!   not a word char, and consuming that char changes nothing these regexes
//!   report, since every one of them is only asked whether it matches.
//! * **WB-2.** The mirror: nothing follows the `\b` and a word char always
//!   precedes it: `(?:$|\W)`.
//! * **WB-3.** One neighbour is always a word char and the other never is:
//!   the `\b` always held and is deleted.
//! * **WB-5.** A neighbour is a class that can hold either kind of char: the
//!   pattern is restructured by hand, with the proof next to it.
//!
//! The rule WB-4, `(?-u:\b)` between ASCII neighbours, has no site; the DFA
//! stability test fails on any `\b` outside its (empty) allowlist.

use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use waf_common::{DetectionResult, RequestCtx};

use super::{Lane1BodyBudget, Lane1Detector, request_targets};

/// The `regex` crate's default lazy DFA cache capacity, per regex and thread.
pub const DFA_2_MIB: usize = 2 << 20;

/// One regex (or regex set) a Lane 1 detector runs.
///
/// Public only so the DFA stability test can read the detectors' tables; it is
/// not part of the crate's API.
#[doc(hidden)]
#[derive(Debug, Clone, Copy)]
pub struct Lane1Regex {
    /// Which rule or matcher this is, for test output and error logs.
    pub name: &'static str,
    /// The pattern, or the set's patterns in set-index order.
    pub patterns: &'static [&'static str],
    /// A [`RegexSet`] (every pattern reported) rather than a single [`Regex`].
    pub set: bool,
    /// Searched with `find_at` (so both lazy DFA directions run) rather than
    /// only asked `is_match` / `matches`.
    pub finds: bool,
    /// The lazy DFA cache capacity in bytes (`dfa_size_limit`).
    pub dfa_size_limit: usize,
}

impl Lane1Regex {
    /// Build the declared set, or `None` (logged) when it does not compile, in
    /// which case the detector fails closed.
    pub fn build_set(&self) -> Option<RegexSet> {
        match RegexSetBuilder::new(self.patterns)
            .dfa_size_limit(self.dfa_size_limit)
            .build()
        {
            Ok(set) => Some(set),
            Err(e) => {
                log_compile_failure(self.name, &e);
                None
            }
        }
    }

    /// Build the declared single regex, or `None` (logged) when it does not
    /// compile or the declaration does not hold exactly one pattern.
    pub fn build(&self) -> Option<Regex> {
        let &[pattern] = self.patterns else {
            log_compile_failure(self.name, &"a single regex must declare exactly one pattern");
            return None;
        };
        match RegexBuilder::new(pattern).dfa_size_limit(self.dfa_size_limit).build() {
            Ok(re) => Some(re),
            Err(e) => {
                log_compile_failure(self.name, &e);
                None
            }
        }
    }
}

#[cold]
fn log_compile_failure(name: &str, error: &dyn std::fmt::Display) {
    tracing::error!(
        "BUG: Lane 1 regex {name} failed to compile: {error} — failing closed \
         (this checker will now flag every request until the code is fixed)"
    );
}

/// [`super::Check::check`] for a Lane 1 detector: the host toggle, then the
/// fail-closed verdict of a pattern set that did not compile, then every
/// request target in order until the first detection.
pub fn check_request<D: Lane1Detector + ?Sized>(
    detector: &D,
    ctx: &RequestCtx,
    body_budget: Lane1BodyBudget,
) -> Option<DetectionResult> {
    if !detector.enabled(ctx) {
        return None;
    }
    if let Some(fail_closed) = detector.fail_closed() {
        return Some(fail_closed);
    }
    request_targets(ctx, body_budget)
        .into_iter()
        .find_map(|(location, value)| detector.scan_target(location, &value))
}
