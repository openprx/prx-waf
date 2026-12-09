//! Lane 2 XSS DOM semantic detector (plan §5.2, P-XSS-1).
//!
//! The **fourth** semantic attack family. It upgrades XSS from the frozen Lane 1
//! regex ([`crate::checks::XssCheck`], kept unchanged and additive) to a WHATWG
//! HTML5 **fragment parse**: the input is parsed with Servo's `html5ever` core
//! (via `scraper`) in the `body` context — the plan's "most dangerous context"
//! (§3.1) — and a match fires **only** on structure that really parses into
//! executable content:
//!
//! * a `<script>` element (`xss.script_tag`);
//! * an `on*=` event-handler attribute — restricted to the real HTML/SVG event
//!   handler names ([`EVENT_HANDLERS`]), so `once` / `online` / `onward` never
//!   fire — on a **genuinely parsed** element (`<svg onload>` gets its own key;
//!   every other handler is `event_handler`) — the string `onclick=` sitting in
//!   a *text* node never fires, which is the core false-positive win over the
//!   Lane 1 regex (plan §3.1 / §6.1);
//! * a dangerous URL scheme (`javascript:` / `vbscript:` / `data:text/html`,
//!   compared after removing ASCII tab/CR/LF and trimming leading control/space —
//!   exactly what a browser's URL parser strips, so an internal space keeps
//!   `java script:` inert) on a real URL attribute (`href` / `src` / `action` /
//!   `formaction`);
//! * `<iframe srcdoc>` (and, default-off since P-XSS-2, `<object>`/`<embed>` /
//!   `<base href>` — see [`scan_element`]);
//! * a `<body>` / `<frameset>` / `<html>` start-tag event handler, recovered by a
//!   budgeted document reparse the body-context fragment parse would drop (FN-1).
//!
//! **P-XSS-2.** Alongside the strongest structural construct, the same single
//! parse also extracts the JS **execution contexts** (event-handler attribute
//! values + `javascript:`/`vbscript:` URL script bodies) and stashes them in
//! [`ContentInspectionState`] for the second `Xss`-family detector
//! ([`super::xss_js::XssJsTokenDetector`]) — so a Block recommendation needs both
//! the DOM structure AND a dangerous JS token (0.5/0.5 corroboration), while a
//! lone structural hit stays at Log. `<template>` content is skipped (FP-5,
//! inert) and the noisy `<object>`/`<embed>`/`<base href>` constructs are
//! default-off (FP-4). Rawtext elements (`<textarea>`/`<title>`/`<style>`/
//! `<script>` content) need no special handling — html5ever already parses their
//! body as text, so no dangerous element or attribute is ever produced there
//! (the fire-drill's `<textarea>` probe was clean by construction).
//!
//! Like the other detectors it returns a **context-free** [`DetectionFinding`];
//! the pipeline ([`View::to_signal`](super::preprocess::View::to_signal)) stamps
//! provenance / field / scope / detector-id, so a `BlindDecoded` (base64/hex) XSS
//! view can never be relabelled hard-veto-capable (codex A-1). It runs on every
//! decode view, so an encoded XSS payload surfaces through the shared decode
//! chain. **Shadow only**: the `Xss` family ships `enforcement_mode = log_only`,
//! so a match is at most logged, never a Block.
//!
//! **Honest ceiling (plan §7).** A pure reverse proxy parses the input in
//! isolation, not in the target page's real context. Parse-differential (an
//! unclosed trailing tag the browser would auto-complete) and mutation-XSS
//! (re-serialisation surprises) are physical false-negative sources that a WHATWG
//! reference parser only *minimises*, never eliminates. The default-off
//! `dangling_open_tag` weak signal (below) keeps a low-confidence trace of the
//! unclosed-tag case for shadow calibration; it ships off, and
//! `rules_enabled = ["xss.dangling_open_tag"]` is how a deployment turns it on to
//! measure it.

use std::borrow::Cow;

use scraper::node::Element;
use scraper::{Html, Node};

use super::budget::ContentInspectionState;
use super::detectors::{CodeRule, RuleToggles};
use super::preprocess::{PreprocessCtx, SemanticDetector, View};
use super::types::{AttackKind, Confidence, DetectionFinding, DetectorId};

mod parse;

use parse::{ParseKind, ParseMeter, parse_bounded};

/// Per-parse byte backstop (plan §5.3). An input longer than this is declined
/// for the HTML parser (no signal — fail-open) regardless of the per-request
/// byte budget. Coordinated with `max_field_input_bytes` (default 16 KiB).
///
/// Bytes bound the tokenizer, which is linear, but **not** the tree builder.
/// `html5ever`'s tree construction is arena-backed and non-recursive, so a deep
/// nesting never touches the call stack, but it is not linear: most start tags
/// run a scope check that walks the stack of open elements, so `<div>` nested
/// `d` deep costs O(d) per tag and O(n·d) for the parse. 3 275 nested `<div>`
/// (16 KiB) cost about 16 ms per parse in a release build (audit V1, CS-01).
/// [`XSS_MAX_PARSE_WORK`] is the bound on that half. The bytes still bound
/// the tokenizer, whose per-byte work (error paths, a tag's attributes) the
/// parse-work meter does not see, and the attribute-value bytes it charges.
const XSS_MAX_INPUT_BYTES: usize = 16 * 1024;

/// Work units one detector call may spend parsing: the fragment parse and the
/// document reparse together (B10 fix round 3).
///
/// The tree builder's work is metered as it happens, not predicted from the
/// bytes: one unit per element and per attribute it holds, one per 16
/// attribute-value bytes, per tree mutation and per child moved, one per 16
/// tree-builder lookups, one per parse error, one per 16 attributes an
/// element already holds for each attribute added to it, and the Noah's Ark
/// comparisons of every formatting start tag, charged before they run. The
/// gate between the tokenizer and the tree builder charges the tokenizer's
/// work on every tag token, whatever the tree builder then does with it:
/// one unit per attribute, `ceil(a² / 64)` for a tag of `a` attributes (its
/// duplicate check), and one per 16 attribute-value bytes
/// (`xss_dom/parse.rs`; B10b design, section 4.3). A unit costs 20 to about
/// 150 ns of parse, walk and token detection. A parse that runs out is
/// stopped at the next tag and its tree dropped; the view is declined like an
/// oversized one (no signal, counted as `lane2_detector/input_cap`, request
/// degraded). If only the reparse runs out, the fragment's findings stand and
/// the request is degraded.
///
/// Ordinary markup stays far below it: a 31-section article uses about 1 300
/// units, 90 links of ten attributes about 3 200, 255 nested `<div>` about
/// 4 600, and 120 `<font>` tags with all-distinct styles, the largest benign
/// shape found, about 18 200 (74 %). The costliest call measured, the
/// document reparse included, took up to about 3.3 ms in a release build.
/// The tokenizer work the meter never charges is its run to the next tag
/// once the budget is spent, up to about 1 ms once per call, and it adds to
/// what the budget charges. The documents state about 4 ms
/// (`docs/dos-budget.md` §1.3).
const XSS_MAX_PARSE_WORK: u64 = 24_576;

/// Creations (an intern or a clone) of dynamic names that one detector call
/// may cause, over both parses (B10b design, Addendum 1, A1.9). Each creation
/// is dropped once, so the call makes at most twice as many updates to the
/// shared entries.
///
/// html5ever interns every tag and attribute name. A name of more than seven
/// bytes that is not one of the parser's known names is a dynamic atom: its
/// entry lives in one table that every parse in the process shares (keyed per
/// process, `vendor/string_cache/README.md`), and every copy or drop of it
/// updates the entry's reference count. Calls that carry the same names at
/// once take turns on those entries, which the parse-work meter, counting the
/// work of one call, cannot see. The patched `string_cache` counts the
/// creations on the parsing thread as they happen (`op_count`), and the gate
/// between the tokenizer and the tree builder forwards a token only if what
/// it may add still fits under this cap and [`XSS_MAX_NAME_CREATIONS_PER_NAME`]
/// (`xss_dom/parse.rs`). Past either the call's parse is stopped, its tree
/// dropped and the view declined like a spent budget (no signal, counted as
/// `lane2_detector/input_cap`, request degraded; if only the reparse crosses
/// it, the fragment's findings stand).
///
/// At least one and a half times the largest benign view measured: a 60-item
/// product grid of three `data-*` attributes sent as a whole document, 720
/// creations over its two parses.
const XSS_MAX_NAME_CREATIONS: u32 = 1_280;

/// The most of [`XSS_MAX_NAME_CREATIONS`] on any one name, counted per bucket
/// of names (two names that share a bucket share a count, which only
/// over-counts; B10b design, Addendum 1, A1.9).
///
/// The extra time a call takes with others running at once grows with the
/// updates to its most-used name: an entry that every call updates is a
/// queue. At least one and a half times the busiest name of a benign view:
/// 40 Ionic list items, 240 creations of `ion-item`.
const XSS_MAX_NAME_CREATIONS_PER_NAME: u32 = 512;

/// Most start tags one view may hand the HTML parser (audit V1, CS-01).
///
/// A fast decline, not the cost bound: [`XSS_MAX_PARSE_WORK`] bounds what the
/// tree builder does with the elements, including those its recovery paths
/// build without a start tag (a `<p>` for a `</p>`, clones of formatting
/// elements). Counted by the linear [`within_parse_caps`] pre-scan before any
/// parse, so an element flood is declined in microseconds instead of after
/// spending the budget; a view over the cap is declined like an oversized one
/// (no signal, counted as `lane2_detector/input_cap`, request degraded).
///
/// End tags are not counted here (B10 fix round 3): `</p>` and `</br>` build
/// an element, but the meter charges it, and counting them declined ordinary
/// articles and forum pages. End tags have a cap of their own,
/// [`XSS_MAX_END_TAGS`]. The per-request attempt caps bound how many parses
/// one request buys, and the Lane 2 deadline stops the lane between
/// detectors.
const XSS_MAX_ELEMENTS: usize = 256;

/// Most end tags one view may hand the HTML parser (B10 fix round 2).
///
/// A fast decline since fix round 3: [`XSS_MAX_PARSE_WORK`] charges what an
/// end tag makes the tree builder do ("any other end tag" walks the open
/// elements back to a match, a formatting end tag runs the adoption agency,
/// `</p>` builds a `<p>`), and this cap declines an end-tag flood, the `</p>`
/// flood included, in microseconds instead of after spending the budget.
/// Counted by [`within_parse_caps`] as every `</` followed by an ASCII letter,
/// which is what the tokenizer needs to open an end tag. Well-formed markup has
/// at most one end tag per element, so the cap is [`XSS_MAX_ELEMENTS`]: it
/// declines nothing the element cap admits as well-formed.
const XSS_MAX_END_TAGS: usize = XSS_MAX_ELEMENTS;

/// Most attributes one tag may carry into the HTML parser (B10 review F1).
///
/// html5ever checks every new attribute of a tag against each one the tag
/// already has (`Tokenizer::finish_attribute`), so one tag with *n* attributes
/// costs O(n²): a single `<x a0 a1 …>` of 3 330 attributes took about 14 ms to
/// parse at 16 KiB, and twice that as `<body …>`, which the detector parses a
/// second time as a document. That is one start tag to [`XSS_MAX_ELEMENTS`].
/// Capping each tag at 64 keeps the sum of squares linear in the input
/// (at most 64 comparisons per attribute). Ordinary markup stays far below it.
/// The tokenizer does this before the tree builder sees the tag, so the
/// parse-work meter cannot bound it; this cap does.
const XSS_MAX_ATTRIBUTES_PER_TAG: u8 = 64;

/// What the pre-scan models of the tokenizer: the states a tag passes through
/// (the WHATWG tag states, as html5ever 0.39 implements them in its
/// `tokenizer/mod.rs`). The data state is implicit.
#[derive(Clone, Copy)]
enum TagState {
    TagOpen,
    EndTagOpen,
    TagName,
    BeforeAttrName,
    AttrName,
    AfterAttrName,
    BeforeAttrValue,
    AttrValueDoubleQuoted,
    AttrValueSingleQuoted,
    AttrValueUnquoted,
    AfterAttrValueQuoted,
    SelfClosingStartTag,
}

impl TagState {
    const COUNT: usize = 12;

    const ALL: [Self; Self::COUNT] = [
        Self::TagOpen,
        Self::EndTagOpen,
        Self::TagName,
        Self::BeforeAttrName,
        Self::AttrName,
        Self::AfterAttrName,
        Self::BeforeAttrValue,
        Self::AttrValueDoubleQuoted,
        Self::AttrValueSingleQuoted,
        Self::AttrValueUnquoted,
        Self::AfterAttrValueQuoted,
        Self::SelfClosingStartTag,
    ];

    const fn index(self) -> usize {
        self as usize
    }

    /// The tokenizer's move on byte `b` in this state: the next state, or
    /// `None` when the tag ends or never started (back to data), and whether
    /// the move starts a new attribute. `b` is one byte of UTF-8; every byte
    /// of a multi-byte character is "anything else" in every state here, as
    /// the character is, so the first one alone can start an attribute.
    const fn step(self, b: u8) -> Option<(Self, bool)> {
        let ws = matches!(b, b'\t' | b'\n' | 0x0c | b' ');
        match self {
            Self::TagOpen => match b {
                b'/' => Some((Self::EndTagOpen, false)),
                _ if b.is_ascii_alphabetic() => Some((Self::TagName, false)),
                // `<!`, `<?` and anything else open no tag.
                _ => None,
            },
            Self::EndTagOpen => {
                if b.is_ascii_alphabetic() {
                    Some((Self::TagName, false))
                } else {
                    None
                }
            }
            Self::TagName => match b {
                _ if ws => Some((Self::BeforeAttrName, false)),
                b'/' => Some((Self::SelfClosingStartTag, false)),
                b'>' => None,
                _ => Some((Self::TagName, false)),
            },
            // After a quoted value and after `/`, anything but whitespace, `/`
            // and `>` is reconsumed in the before-attribute-name state, which
            // starts an attribute with it.
            Self::BeforeAttrName | Self::AfterAttrValueQuoted | Self::SelfClosingStartTag => match b {
                _ if ws => Some((Self::BeforeAttrName, false)),
                b'/' => Some((Self::SelfClosingStartTag, false)),
                b'>' => None,
                _ => Some((Self::AttrName, true)),
            },
            Self::AttrName => match b {
                _ if ws => Some((Self::AfterAttrName, false)),
                b'/' => Some((Self::SelfClosingStartTag, false)),
                b'=' => Some((Self::BeforeAttrValue, false)),
                b'>' => None,
                _ => Some((Self::AttrName, false)),
            },
            Self::AfterAttrName => match b {
                _ if ws => Some((Self::AfterAttrName, false)),
                b'/' => Some((Self::SelfClosingStartTag, false)),
                b'=' => Some((Self::BeforeAttrValue, false)),
                b'>' => None,
                _ => Some((Self::AttrName, true)),
            },
            Self::BeforeAttrValue => match b {
                _ if ws => Some((Self::BeforeAttrValue, false)),
                b'"' => Some((Self::AttrValueDoubleQuoted, false)),
                b'\'' => Some((Self::AttrValueSingleQuoted, false)),
                b'>' => None,
                _ => Some((Self::AttrValueUnquoted, false)),
            },
            Self::AttrValueDoubleQuoted => match b {
                b'"' => Some((Self::AfterAttrValueQuoted, false)),
                _ => Some((Self::AttrValueDoubleQuoted, false)),
            },
            Self::AttrValueSingleQuoted => match b {
                b'\'' => Some((Self::AfterAttrValueQuoted, false)),
                _ => Some((Self::AttrValueSingleQuoted, false)),
            },
            Self::AttrValueUnquoted => match b {
                _ if ws => Some((Self::BeforeAttrName, false)),
                b'>' => None,
                _ => Some((Self::AttrValueUnquoted, false)),
            },
        }
    }
}

/// One reading of the tag being tokenized, as [`within_parse_caps`] follows
/// it: the attributes it has started.
#[derive(Clone, Copy)]
struct Reading {
    attrs: u8,
}

impl Reading {
    /// Two readings in the same tokenizer state make the same moves from here
    /// on, so they are kept as one that is at least as costly as either.
    fn merge(self, other: Option<Self>) -> Self {
        other.map_or(self, |other| Self {
            attrs: self.attrs.max(other.attrs),
        })
    }
}

/// Cheap pre-scan that runs **before** any HTML parse (audit V1, CS-01; B10
/// review F1): one linear pass that declines the view when it has more than
/// [`XSS_MAX_ELEMENTS`] start tags or [`XSS_MAX_END_TAGS`] end tags, or gives
/// one tag more than [`XSS_MAX_ATTRIBUTES_PER_TAG`] attributes. The tree
/// builder's work is not predicted here; [`XSS_MAX_PARSE_WORK`] meters it
/// (B10 fix round 3). Nor are the names a view carries: the gate between the
/// tokenizer and the tree builder caps their creations as they happen
/// ([`XSS_MAX_NAME_CREATIONS`], [`XSS_MAX_NAME_CREATIONS_PER_NAME`]; B10b).
///
/// **Elements and end tags.** A start tag here is `<` followed by an ASCII
/// letter, which is what the HTML tokenizer needs to open one, counted
/// wherever it appears. An end tag is `</` followed by an ASCII letter,
/// counted the same way. The counts do not model comments, rawtext or
/// attribute values, so text such as `a<b` inside a `<script>` is counted as
/// a tag. Every miscount is an over-count.
///
/// **Attributes.** The tag states of the tokenizer are followed exactly, but
/// the scan cannot know when the tokenizer is in a comment, a rawtext element
/// or CDATA instead of the data state, because that depends on the tree
/// builder. So it follows every reading at once: the data state is assumed
/// possible at every byte, every `<` there starts a tag reading, and the
/// readings are merged per tokenizer state, keeping the largest attribute
/// count. Whatever state the real tokenizer enters a tag from, one reading
/// starts at the same `<` and then makes exactly the tokenizer's moves, so the
/// count for the tag it builds is never lower than the tokenizer's. A quote
/// the tokenizer never sees (in a comment) cannot hide the tags after it, and
/// a `<` inside a tag does not restart the count. CR, which the tokenizer reads
/// as LF, is followed both ways. At most twelve readings, so the pass is
/// linear.
fn within_parse_caps(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut elements = 0usize;
    let mut end_tags = 0usize;
    // The readings of the current tag, per tokenizer state.
    let mut readings: [Option<Reading>; TagState::COUNT] = [None; TagState::COUNT];
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'<' {
            match bytes.get(i + 1) {
                Some(c) if c.is_ascii_alphabetic() => {
                    elements += 1;
                    if elements > XSS_MAX_ELEMENTS {
                        return false;
                    }
                }
                Some(b'/') if bytes.get(i + 2).is_some_and(u8::is_ascii_alphabetic) => {
                    end_tags += 1;
                    if end_tags > XSS_MAX_END_TAGS {
                        return false;
                    }
                }
                _ => {}
            }
        }

        let mut next: [Option<Reading>; TagState::COUNT] = [None; TagState::COUNT];
        for state in TagState::ALL {
            let Some(&Some(reading)) = readings.get(state.index()) else {
                continue;
            };
            let moves = if b == b'\r' {
                [state.step(b'\n'), state.step(b'\r')]
            } else {
                [state.step(b), None]
            };
            for (to, starts_attr) in moves.into_iter().flatten() {
                let attrs = if starts_attr {
                    reading.attrs.saturating_add(1)
                } else {
                    reading.attrs
                };
                if attrs > XSS_MAX_ATTRIBUTES_PER_TAG {
                    return false;
                }
                if let Some(slot) = next.get_mut(to.index()) {
                    *slot = Some(Reading { attrs }.merge(*slot));
                }
            }
        }
        if b == b'<'
            && let Some(slot) = next.get_mut(TagState::TagOpen.index())
        {
            // From the data state: a new tag with no attributes yet. No other
            // state moves to this one, so there is nothing to merge with.
            *slot = Some(Reading { attrs: 0 }.merge(*slot));
        }
        readings = next;
    }
    true
}

/// The parse work, in units, and the creations of dynamic names, in total
/// (against [`XSS_MAX_NAME_CREATIONS`]) and in the busiest bucket of names
/// (against [`XSS_MAX_NAME_CREATIONS_PER_NAME`]), of the last detector call on
/// this thread that parsed, its fragment parse and document reparse
/// together, and the creations the gate's last check read: for unit tests,
/// and with the `test-support` feature for the timing harness.
#[cfg(any(test, feature = "test-support"))]
mod parse_work {
    use std::cell::Cell;

    use super::ParseMeter;

    thread_local! {
        static PARSE_WORK: Cell<u64> = const { Cell::new(0) };
        static CREATIONS: Cell<[(u32, u32); 2]> = const { Cell::new([(0, 0); 2]) };
    }

    /// Note `meter` as it stands.
    pub(super) fn set(meter: &ParseMeter) {
        PARSE_WORK.with(|c| c.set(meter.spent()));
        CREATIONS.with(|c| c.set([meter.creations(), meter.checked()]));
    }

    #[cfg(test)]
    pub(super) fn reset() {
        PARSE_WORK.with(|c| c.set(0));
        CREATIONS.with(|c| c.set([(0, 0); 2]));
    }

    pub(super) fn take() -> u64 {
        PARSE_WORK.with(|c| c.replace(0))
    }

    /// `[(total, hottest) now, (total, hottest) at the last check]`.
    pub(super) fn take_creations() -> [(u32, u32); 2] {
        CREATIONS.with(|c| c.replace([(0, 0); 2]))
    }
}

/// Takes the parse-work units of the last [`XssDomDetector`] call on this
/// thread.
///
/// The units are those of its fragment parse and document reparse together,
/// or 0 if no call has parsed since the last take; the count is reset to 0.
/// Only with the `test-support` feature, for the timing harness
/// (`tests/lane2_html_cost_timing.rs`), which reports time per unit.
#[cfg(feature = "test-support")]
#[must_use]
pub fn take_parse_work() -> u64 {
    parse_work::take()
}

/// Takes the creations of dynamic names of the last [`XssDomDetector`] call
/// on this thread that parsed.
///
/// They are counted in total and in the busiest bucket of names, as the
/// patched `string_cache` counted them on this thread from the start of the
/// call to its end.
///
/// The counts are those of both parses together, or `(0, 0)` if no call has
/// parsed since the last take; they are reset. Only with the `test-support`
/// feature, for the timing harness.
#[cfg(feature = "test-support")]
#[must_use]
pub fn take_name_creations() -> (u32, u32) {
    let [now, _] = parse_work::take_creations();
    now
}

/// Test-only work counters for the HTML half of the detector: walk steps and
/// elements walked, per thread, so a test can prove the per-parse work is
/// linear (or declined) without timing anything.
#[cfg(test)]
mod work {
    use std::cell::Cell;

    thread_local! {
        static WALK_STEPS: Cell<u64> = const { Cell::new(0) };
        static ELEMENTS: Cell<u64> = const { Cell::new(0) };
        static DECLINES: Cell<u64> = const { Cell::new(0) };
    }

    /// One `Lane2DetectorDegrade` recorded by this detector.
    pub(super) fn decline() {
        DECLINES.with(|c| c.set(c.get() + 1));
    }

    /// Declines since the last call; resets the count.
    pub(super) fn take_declines() -> u64 {
        DECLINES.with(|c| c.replace(0))
    }

    pub(super) fn walk_step() {
        WALK_STEPS.with(|c| c.set(c.get() + 1));
    }

    pub(super) fn element() {
        ELEMENTS.with(|c| c.set(c.get() + 1));
    }

    /// `(walk steps, elements walked)` since the last call; resets both.
    pub(super) fn take() -> (u64, u64) {
        (WALK_STEPS.with(|c| c.replace(0)), ELEMENTS.with(|c| c.replace(0)))
    }
}

/// Cheap pre-filter: an HTML element cannot exist without a tag-open (`<`
/// immediately followed by a name char, `/`, or `!`). Fields without one — the
/// overwhelming majority of traffic, and every entity-encoded payload *before*
/// its decoded view — skip the parser and the HTML budget entirely (mirrors
/// [`super::detectors`] `ast_prefilter`). Liberal on the safe side: a value that
/// slips through simply parses to no dangerous element.
fn looks_like_markup(s: &str) -> bool {
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'<'
            && let Some(&next) = bytes.get(i + 1)
            && (next.is_ascii_alphabetic() || next == b'/' || next == b'!')
        {
            return true;
        }
    }
    false
}

/// Byte offset of the **first** literal `<body`, `<frameset`, or `<html`
/// start-tag (case-insensitive, name terminated by a tag delimiter), or `None`.
/// html5ever's body-context *fragment* parse silently drops the event-handler
/// attributes of a second `<body>`/`<frameset>` (a browser reflecting the payload
/// merges them onto the live document element and executes them — a genuine XSS).
/// A full *document* parse recovers them, so this gates a second, budget-charged
/// reparse (FN-1).
///
/// The offset (not just a bool) matters for a second false-negative source
/// (FN-2): the WHATWG **frameset-ok** flag is set to "not ok" by any preceding
/// non-whitespace content, after which a `<frameset onload=…>` / `<frameset
/// onpageshow=…>` start-tag is *dropped* even by a full document parse — so
/// `x<frameset onload=…>` or `<p>hi</p><frameset onpageshow=…>` would silently
/// miss. Reparsing the **suffix from this offset** (dropping the prefix that
/// zeroed frameset-ok) restores a fresh frameset-ok, recovering the handler as a
/// genuinely-parsed attribute — no text-level attribute scan, so the anti-FP
/// property is preserved. The suffix is a superset of what a whole-document
/// reparse could recover (leading non-host content only ever *hurts*), so this is
/// strictly-higher recall with no regression. The `<body-panel>` custom element
/// must not match, hence the delimiter check.
fn first_document_level_host(s: &str) -> Option<usize> {
    const HOSTS: &[&[u8]] = &[b"body", b"frameset", b"html"];
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b != b'<' {
            continue;
        }
        let Some(rest) = bytes.get(i + 1..) else {
            continue;
        };
        for host in HOSTS {
            if let Some(head) = rest.get(..host.len())
                && head.eq_ignore_ascii_case(host)
                && let Some(&after) = rest.get(host.len())
                && matches!(after, b' ' | b'\t' | b'\n' | b'\r' | 0x0c | b'/' | b'>')
            {
                return Some(i);
            }
        }
    }
    None
}

/// Text-only elements (rawtext / RCDATA / script-data) whose textual content is
/// **not** parsed as markup by the HTML tokenizer. A `<body`/`<frameset`/`<html`
/// tag-open sitting inside one of these is inert text — a browser never turns it
/// into a live element — so the FN-2 frameset-ok suffix reparse (which strips the
/// wrapper) must not resurrect it. `noscript` is included because a browser
/// reflecting a payload runs with scripting enabled, where `<noscript>` content is
/// rawtext.
const RAWTEXT_ELEMENTS: &[&[u8]] = &[
    b"script",
    b"style",
    b"textarea",
    b"title",
    b"xmp",
    b"iframe",
    b"noembed",
    b"noframes",
    b"noscript",
];

/// First byte offset (`>= from`) at which `needle` occurs in `haystack`, or
/// `None`. `needle` must be non-empty (all call sites pass constants).
fn find_from(haystack: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    let start = from.min(haystack.len());
    haystack
        .get(start..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| start + p)
}

/// First byte offset (`>= from`) of a `</name` end-tag-open (case-insensitive,
/// name terminated by a tag delimiter) in `haystack`, or `None`.
fn find_closing_tag(haystack: &[u8], from: usize, name: &[u8]) -> Option<usize> {
    let mut i = from;
    while let Some(&b) = haystack.get(i) {
        if b == b'<'
            && haystack.get(i + 1) == Some(&b'/')
            && haystack
                .get(i + 2..i + 2 + name.len())
                .is_some_and(|h| h.eq_ignore_ascii_case(name))
            && haystack
                .get(i + 2 + name.len())
                .is_none_or(|&c| matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0c | b'>' | b'/'))
        {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Is the tag-open at byte offset `host_idx` genuinely at HTML **data** (document)
/// level in the full input — i.e. NOT inside a comment (`<!-- … -->`) nor inside
/// the text content of a [`RAWTEXT_ELEMENTS`] element? Only then is the FN-2
/// frameset-ok **suffix reparse** legitimate. Reparsing the suffix from `host_idx`
/// as a document strips whatever wrapped the host, so a host the browser would
/// only ever see as inert comment / rawtext text must be left alone — otherwise a
/// lazy, never-executed `<!-- <body onload> -->` or
/// `<textarea><body onload></textarea>` would be "revived" into a false
/// event-handler hit (the P1 regression this guards).
///
/// It scans only the discarded prefix `[0, host_idx)`, tracking the tokenizer's
/// coarse state (data / comment / rawtext). Conservative by construction: any
/// unterminated comment or rawtext element covering the offset returns `false`
/// (skip the reparse). A comment / rawtext element that *closes* before the host
/// leaves the host at data level → `true`, so the legitimate frameset-ok recovery
/// (`x<frameset onload=…>`, `<p>hi</p><frameset onpageshow=…>`) is preserved.
fn host_offset_at_data_level(s: &str, host_idx: usize) -> bool {
    let bytes = s.as_bytes();
    let limit = host_idx.min(bytes.len());
    let mut i = 0usize;
    while i < limit {
        if bytes.get(i) != Some(&b'<') {
            i += 1;
            continue;
        }
        let after_lt = i + 1;
        // Comment `<!-- … -->`: if it does not close before `host_idx`, the host is
        // commented out (inert) → not data level.
        if bytes.get(after_lt..).is_some_and(|r| r.starts_with(b"!--")) {
            let Some(end) = find_from(bytes, after_lt + 3, b"-->") else {
                return false;
            };
            let after = end + 3;
            if after > limit {
                return false;
            }
            i = after;
            continue;
        }
        // Start tag of a rawtext / RCDATA element: its content up to the matching
        // close tag is text, so a host inside it is inert.
        let mut rawtext: Option<&[u8]> = None;
        for &name in RAWTEXT_ELEMENTS {
            if bytes
                .get(after_lt..after_lt + name.len())
                .is_some_and(|h| h.eq_ignore_ascii_case(name))
                && bytes
                    .get(after_lt + name.len())
                    .is_none_or(|&c| matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0c | b'>' | b'/'))
            {
                rawtext = Some(name);
                break;
            }
        }
        if let Some(name) = rawtext {
            // The start tag must close with `>` before its text content begins.
            let Some(gt) = find_from(bytes, after_lt + name.len(), b">") else {
                return false;
            };
            match find_closing_tag(bytes, gt + 1, name) {
                // Rawtext closes before the host → keep scanning after it as data.
                Some(close) if close <= limit => {
                    i = close;
                    continue;
                }
                // Never closed, or closes only after the host → host is inside it.
                _ => return false,
            }
        }
        i += 1;
    }
    true
}

/// URL attributes whose value is resolved as a navigation / fetch target and can
/// therefore carry a dangerous scheme. `xlink:href` reduces to the local name
/// `href` after parsing, so it is covered.
const URL_ATTRS: &[&str] = &["href", "src", "action", "formaction"];

/// Real HTML / SVG event-handler content attribute names (the `on*` allowlist).
/// Drawn from the WHATWG HTML event-handler content attributes, the SVG/SMIL
/// timing handlers (`onbegin`/`onend`/`onrepeat`), the animation/transition/
/// pointer/touch families, and the `<body>`/`<frameset>` window-reflected set —
/// the same surface `DOMPurify` strips. A bare `on` prefix is **not** enough: this
/// is what keeps `once` / `online` / `onward` / `ongoing` and custom `on-*` data
/// attributes clean (FP-2), while every genuine handler still fires. Sorted and
/// unique, for [`is_event_handler`]'s binary search.
const EVENT_HANDLERS: &[&str] = &[
    "onabort",
    "onafterprint",
    "onanimationcancel",
    "onanimationend",
    "onanimationiteration",
    "onanimationstart",
    "onauxclick",
    "onbeforeinput",
    "onbeforematch",
    "onbeforeprint",
    "onbeforetoggle",
    "onbeforeunload",
    "onbegin",
    "onblur",
    "oncancel",
    "oncanplay",
    "oncanplaythrough",
    "onchange",
    "onclick",
    "onclose",
    "oncontextlost",
    "oncontextmenu",
    "oncontextrestored",
    "oncopy",
    "oncuechange",
    "oncut",
    "ondblclick",
    "ondrag",
    "ondragend",
    "ondragenter",
    "ondragleave",
    "ondragover",
    "ondragstart",
    "ondrop",
    "ondurationchange",
    "onemptied",
    "onend",
    "onended",
    "onenterpictureinpicture",
    "onerror",
    "onfocus",
    "onfocusin",
    "onfocusout",
    "onformdata",
    "onfullscreenchange",
    "onfullscreenerror",
    "ongotpointercapture",
    "onhashchange",
    "oninput",
    "oninvalid",
    "onkeydown",
    "onkeypress",
    "onkeyup",
    "onlanguagechange",
    "onleavepictureinpicture",
    "onload",
    "onloadeddata",
    "onloadedmetadata",
    "onloadstart",
    "onlostpointercapture",
    "onmessage",
    "onmessageerror",
    "onmousedown",
    "onmouseenter",
    "onmouseleave",
    "onmousemove",
    "onmouseout",
    "onmouseover",
    "onmouseup",
    "onoffline",
    "ononline",
    "onpagehide",
    "onpageshow",
    "onpaste",
    "onpause",
    "onplay",
    "onplaying",
    "onpointercancel",
    "onpointerdown",
    "onpointerenter",
    "onpointerleave",
    "onpointermove",
    "onpointerout",
    "onpointerover",
    "onpointerrawupdate",
    "onpointerup",
    "onpopstate",
    "onprogress",
    "onratechange",
    "onrejectionhandled",
    "onrepeat",
    "onreset",
    "onresize",
    "onscroll",
    "onscrollend",
    "onsecuritypolicyviolation",
    "onseeked",
    "onseeking",
    "onselect",
    "onselectionchange",
    "onselectstart",
    "onshow",
    "onslotchange",
    "onstalled",
    "onstorage",
    "onsubmit",
    "onsuspend",
    "ontimeupdate",
    "ontoggle",
    "ontouchcancel",
    "ontouchend",
    "ontouchmove",
    "ontouchstart",
    "ontransitioncancel",
    "ontransitionend",
    "ontransitionrun",
    "ontransitionstart",
    "onunhandledrejection",
    "onunload",
    "onvolumechange",
    "onwaiting",
    "onwebkitanimationend",
    "onwebkitanimationiteration",
    "onwebkitanimationstart",
    "onwebkittransitionend",
    "onwheel",
];

// ── The construct table ───────────────────────────────────────────────────────
//
// Nine dangerous constructs, six default-on. They are declared once here and
// referenced by the walk, so the key and the confidence an operator reads out of
// `prx-waf rules semantic` are literally the ones the detector emits — there is no
// second copy to drift.

/// A `<script>` element that really parses as one.
const SCRIPT_TAG: CodeRule = CodeRule {
    key: "xss.script_tag",
    confidence: 90,
    default_on: true,
};
/// `<svg onload=…>` — its own key because the SVG load handler is the classic
/// filter-bypass vector.
const SVG_ONLOAD: CodeRule = CodeRule {
    key: "xss.svg_onload",
    confidence: 88,
    default_on: true,
};
/// `<iframe srcdoc=…>` — an inline document the browser parses and executes.
const IFRAME_SRCDOC: CodeRule = CodeRule {
    key: "xss.iframe_srcdoc",
    confidence: 85,
    default_on: true,
};
/// Any other real `on*=` event-handler attribute on a parsed element.
const EVENT_HANDLER: CodeRule = CodeRule {
    key: "xss.event_handler",
    confidence: 85,
    default_on: true,
};
/// A `javascript:` / `vbscript:` URL in a real URL attribute.
const JS_URL: CodeRule = CodeRule {
    key: "xss.js_url",
    confidence: 85,
    default_on: true,
};
/// A `data:text/html` URL in a real URL attribute.
const DATA_HTML_URL: CodeRule = CodeRule {
    key: "xss.data_html_url",
    confidence: 82,
    default_on: true,
};
/// FP-4 (P-XSS-2): `<object>` / `<embed>`. **DEFAULT-OFF** — legitimate PDF and
/// media embeds hit it 3/3 in the fire drill.
const OBJECT_EMBED: CodeRule = CodeRule {
    key: "xss.object_embed",
    confidence: 80,
    default_on: false,
};
/// FP-4 (P-XSS-2): `<base href=…>`. **DEFAULT-OFF** — SPA `<base href="/app/">`
/// hits it unconditionally.
const BASE_HREF: CodeRule = CodeRule {
    key: "xss.base_href",
    confidence: 80,
    default_on: false,
};
/// Plan §4 坑1 weak signal: the input ends in an unclosed dangerous start tag.
/// **DEFAULT-OFF** pending shadow calibration.
const DANGLING_OPEN_TAG: CodeRule = CodeRule {
    key: "xss.dangling_open_tag",
    confidence: 50,
    default_on: false,
};

/// Every construct this detector can name, for [`semantic_rule_inventory`].
pub(super) const XSS_DOM_RULES: &[CodeRule] = &[
    SCRIPT_TAG,
    SVG_ONLOAD,
    IFRAME_SRCDOC,
    EVENT_HANDLER,
    JS_URL,
    DATA_HTML_URL,
    OBJECT_EMBED,
    BASE_HREF,
    DANGLING_OPEN_TAG,
];

/// Is `attr` a genuine event-handler content attribute? Cheap `on` prefix reject
/// first, then an allowlist membership test — a bare `on` prefix never matches.
/// A binary search, because [`EVENT_HANDLERS`] is sorted and unique (pinned by
/// a test): a linear scan of its 126 names per `on…` attribute made the walk
/// of a view full of such attributes the costliest part of a call.
fn is_event_handler(attr: &str) -> bool {
    attr.starts_with("on") && EVENT_HANDLERS.binary_search(&attr).is_ok()
}

/// Classify a URL attribute value's scheme the way a browser's URL parser reads
/// it: remove **only** ASCII tab/CR/LF from anywhere (defeats `java\tscript:` /
/// newline obfuscation the tokenizer leaves in the decoded value), trim leading
/// C0-control-or-space, and lowercase. Internal spaces are **kept** — a space
/// inside the scheme (`java script:`) makes it inert, and the browser does not
/// execute it, so neither do we (FP-3). Returns the strongest dangerous-scheme
/// construct, or `None`.
fn dangerous_scheme(value: &str) -> Option<&'static CodeRule> {
    let mut norm = String::with_capacity(value.len());
    for c in value.chars() {
        if c == '\t' || c == '\n' || c == '\r' {
            continue;
        }
        norm.push(c.to_ascii_lowercase());
    }
    let scheme = norm.trim_start_matches(|c: char| c == ' ' || c.is_control());
    if scheme.starts_with("javascript:") || scheme.starts_with("vbscript:") {
        Some(&JS_URL)
    } else if scheme.starts_with("data:text/html") {
        Some(&DATA_HTML_URL)
    } else {
        None
    }
}

/// Keep `cand` if the operator's toggles leave it enabled AND it is strictly
/// stronger (higher confidence) than the current best. Ties keep the incumbent —
/// the walk order is deterministic (arena order), but confidence alone decides
/// the reported construct.
///
/// This is the **single** gate for the whole detector: every construct the walk
/// can name is proposed here, so a switched-off construct is skipped and the next
/// strongest still wins. That matters — an `<svg onload=…>` inside a `<script>`
/// block reports `xss.script_tag` today, and disabling `xss.script_tag` must leave
/// it reporting `xss.svg_onload`, not nothing. The three P-XSS-2 default-off
/// constructs (`object_embed`, `base_href`, `dangling_open_tag`) come through the
/// same gate, which is what replaced the old `include_weak` flag: they were
/// reachable only from a `#[cfg(test)]` constructor and are now reachable from
/// `rules_enabled`, which is the difference between a rule that could be
/// calibrated and one that could only be described.
fn keep_stronger(best: &mut Option<&'static CodeRule>, cand: &'static CodeRule, on: &RuleToggles) {
    if !on.allows(cand) {
        return;
    }
    if best.is_none_or(|b| cand.confidence > b.confidence) {
        *best = Some(cand);
    }
}

/// Extract the JS script body of a `javascript:` / `vbscript:` URL value — the
/// text after the scheme, with tab/CR/LF stripped and leading control/space
/// trimmed exactly as [`dangerous_scheme`] normalises it, but with the original
/// **case preserved** (a JS token like `String.fromCharCode` / `atob` is
/// case-significant). Returns `None` for a non-JS scheme (e.g. `data:text/html`,
/// whose body is HTML, not JS). The token detector ([`super::xss_js`])
/// classifies dangerous tokens inside the returned body.
fn js_url_body(value: &str) -> Option<String> {
    let mut norm = String::with_capacity(value.len());
    for c in value.chars() {
        if c == '\t' || c == '\n' || c == '\r' {
            continue;
        }
        norm.push(c);
    }
    let trimmed = norm.trim_start_matches(|c: char| c == ' ' || c.is_control());
    let lower = trimmed.to_ascii_lowercase();
    for scheme in ["javascript:", "vbscript:"] {
        if lower.starts_with(scheme) {
            // `scheme` is ASCII, so its byte length is the same in `trimmed`.
            return trimmed.get(scheme.len()..).map(str::to_string);
        }
    }
    None
}

/// Scan one parsed element for the strongest dangerous construct it introduces,
/// and (P-XSS-2) collect the JS **execution contexts** it exposes — event-handler
/// attribute values and `javascript:` / `vbscript:` URL script bodies — into
/// `js_contexts` for the token detector to corroborate.
///
/// Every branch fires only on a **real parsed element / attribute** — the whole
/// point of the DOM upgrade. Event handlers are matched against the
/// [`EVENT_HANDLERS`] allowlist (not a bare `on` prefix); the URL-scheme branches
/// run only on the curated [`URL_ATTRS`] set.
///
/// The two P-XSS-2 default-off constructs — `<object>`/`<embed>` and
/// `<base href>` — fired unconditionally at confidence 80 in P-XSS-1, but the
/// fire-drill showed legitimate PDF/media embeds and SPA `<base href="/app/">`
/// hit them 3/3 (`report/prx-waf-pxss-fire-drill-2026-07-23.md` §4.3). Per the
/// "default-on 只留低误报" discipline they ship **default-off**, leaving
/// corroboration to demote any residual hit — they carry no JS sink, so the token
/// detector never corroborates them and a lone structural hit stays at Log. They
/// are proposed unconditionally here and rejected by [`keep_stronger`], so an
/// operator can price one through `rules_enabled` without a code change.
///
/// The JS execution contexts are collected **regardless** of whether the
/// construct that exposed them is switched on. Disabling `xss.event_handler`
/// silences that construct's own signal; it does not blind the token detector to
/// an `eval(` sitting in the handler it silenced, because the two are separate
/// rules and only one of them was switched.
fn scan_element(el: &Element, on: &RuleToggles, js_contexts: &mut Vec<String>) -> Option<&'static CodeRule> {
    let name = el.name(); // html5ever lowercases HTML local names
    let mut best: Option<&'static CodeRule> = None;

    match name {
        "script" => keep_stronger(&mut best, &SCRIPT_TAG, on),
        "object" | "embed" => keep_stronger(&mut best, &OBJECT_EMBED, on),
        "base" if el.attr("href").is_some() => keep_stronger(&mut best, &BASE_HREF, on),
        "iframe" if el.attr("srcdoc").is_some() => keep_stronger(&mut best, &IFRAME_SRCDOC, on),
        _ => {}
    }

    for (attr, value) in el.attrs() {
        if is_event_handler(attr) {
            // P-XSS-2: the handler's VALUE is a JS execution context.
            js_contexts.push(value.to_string());
            if name == "svg" && attr == "onload" {
                keep_stronger(&mut best, &SVG_ONLOAD, on);
            } else {
                keep_stronger(&mut best, &EVENT_HANDLER, on);
            }
        }
        if URL_ATTRS.contains(&attr)
            && let Some(cand) = dangerous_scheme(value)
        {
            // P-XSS-2: a `javascript:` / `vbscript:` URL's script body is a JS
            // execution context (a `data:text/html` URL is HTML, not JS → `None`).
            if let Some(body) = js_url_body(value) {
                js_contexts.push(body);
            }
            keep_stronger(&mut best, cand, on);
        }
    }

    best
}

/// Dangerous start-tag names for the default-off `dangling_open_tag` weak signal
/// (plan §4 坑1). An input that ends with one of these tag-opens and no closing
/// `>` is dropped by the WHATWG fragment parser but would be auto-completed by a
/// browser reflecting it into a larger page.
const DANGLING_TAGS: &[&str] = &[
    "script", "img", "svg", "iframe", "object", "embed", "base", "body", "video", "audio", "math",
];

/// Default-off weak signal (plan §4 坑1): the input ends with an **unclosed**
/// dangerous start tag (`…<img src=x onerror=alert(1)` with no trailing `>`),
/// which the fragment parser discards but a browser would complete. Low
/// confidence, non-hard-veto by construction; switched on with
/// `rules_enabled = ["xss.dangling_open_tag"]` so it can be shadow-calibrated
/// before it ever runs in production.
fn dangling_open_tag(s: &str) -> Option<&'static CodeRule> {
    // Find the last tag-open `<name`; if nothing closes it, it is dangling.
    let mut idx = s.len();
    for (i, c) in s.char_indices().rev() {
        if c == '<' {
            idx = i;
            break;
        }
        if c == '>' {
            // A closed tag terminates the scan — the trailing region is complete.
            return None;
        }
    }
    let after = s.get(idx + 1..)?;
    if after.contains('>') {
        return None;
    }
    let name: String = after
        .chars()
        .take_while(char::is_ascii_alphabetic)
        .collect::<String>()
        .to_ascii_lowercase();
    if !name.is_empty() && DANGLING_TAGS.contains(&name.as_str()) {
        Some(&DANGLING_OPEN_TAG)
    } else {
        None
    }
}

/// HTML5 DOM semantic XSS detector (plan §5.2, P-XSS-1). Registered in the `Xss`
/// attack family; parses each normalised view's text as an HTML fragment and
/// fires on the strongest dangerous construct.
pub struct XssDomDetector {
    /// The operator's per-rule amendment, consulted by [`keep_stronger`] as each
    /// construct is proposed. Empty is the shipped posture and reproduces the
    /// six-construct default-on set exactly.
    toggles: RuleToggles,
}

impl XssDomDetector {
    /// Emit the **default-on** low-false-positive construct set only.
    ///
    /// Equivalent to [`Self::with_toggles`] with no operator amendment.
    #[must_use]
    pub fn new() -> Self {
        Self::with_toggles(&RuleToggles::default())
    }

    /// Emit the constructs the operator's [`RuleToggles`] leaves enabled.
    #[must_use]
    pub fn with_toggles(toggles: &RuleToggles) -> Self {
        Self {
            toggles: toggles.clone(),
        }
    }

    /// Test-only: also emit the three default-off constructs.
    #[cfg(test)]
    #[must_use]
    pub fn with_all_constructs() -> Self {
        Self::with_toggles(&RuleToggles::all())
    }

    /// Walk a parsed fragment and return the strongest default-on construct,
    /// collecting the JS execution contexts (P-XSS-2) into `js_contexts`.
    ///
    /// FP-5: `<template>` **content** is inert — it is cloned into a document
    /// fragment and never parsed/executed in place — so a `<script>` / `on*=`
    /// inside a template must NOT fire (fire-drill §4.9).
    ///
    /// One pre-order traversal per subtree, carrying how many `<template>`
    /// elements are open above the current node, so the walk is O(n) whatever
    /// the depth (audit V1, CS-01: the per-node ancestor walk it replaces was
    /// O(n·depth), about 5.4 million steps for 3 275 nested `<div>`). Every
    /// node of the arena is visited exactly once: the walk starts at every
    /// parentless node, which covers the document root and any subtree the tree
    /// builder detached (a `<body>` replaced by a `<frameset>`), as the arena
    /// iteration it replaces did. The walk is a loop, not a recursion, so a
    /// deep tree never grows the call stack.
    fn scan_fragment(html: &Html, on: &RuleToggles, js_contexts: &mut Vec<String>) -> Option<&'static CodeRule> {
        let is_template = |node: &Node| node.as_element().is_some_and(|e| e.name() == "template");
        let mut best: Option<&'static CodeRule> = None;
        for root in html.tree.nodes().filter(|n| n.parent().is_none()) {
            // `<template>` elements open above `node`; content under one is inert.
            let mut open_templates = 0usize;
            let mut node = root;
            'walk: loop {
                // Enter `node`.
                #[cfg(test)]
                work::walk_step();
                if let Some(el) = node.value().as_element() {
                    #[cfg(test)]
                    work::element();
                    if open_templates == 0
                        && let Some(cand) = scan_element(el, on, js_contexts)
                    {
                        keep_stronger(&mut best, cand, on);
                    }
                    if el.name() == "template" {
                        open_templates += 1;
                    }
                }
                if let Some(child) = node.first_child() {
                    node = child;
                    continue;
                }
                // Leave `node` and every ancestor whose last child it closes,
                // then step to the next sibling.
                loop {
                    #[cfg(test)]
                    work::walk_step();
                    if is_template(node.value()) {
                        open_templates = open_templates.saturating_sub(1);
                    }
                    if node.id() == root.id() {
                        break 'walk;
                    }
                    if let Some(sibling) = node.next_sibling() {
                        node = sibling;
                        continue 'walk;
                    }
                    match node.parent() {
                        Some(parent) => node = parent,
                        None => break 'walk,
                    }
                }
            }
        }
        best
    }
}

impl Default for XssDomDetector {
    fn default() -> Self {
        Self::new()
    }
}

/// A view or reparse this detector declines: counted as
/// `lane2_detector/input_cap`, and the request is degraded (B10 review F3).
fn decline(state: &mut ContentInspectionState) {
    #[cfg(test)]
    work::decline();
    waf_common::metrics::record_budget_event(waf_common::metrics::BudgetEvent::Lane2DetectorDegrade);
    state.mark_degraded();
}

impl SemanticDetector for XssDomDetector {
    fn id(&self) -> DetectorId {
        DetectorId::XssDom
    }

    fn detect(
        &self,
        view: &View<'_>,
        _ctx: &PreprocessCtx<'_>,
        state: &mut ContentInspectionState,
    ) -> Option<DetectionFinding> {
        // Parse the REAL view text, not `lower_trunc` (which collapses whitespace
        // and truncates tokens — that would mangle the HTML).
        let text = view.text.as_ref();
        // P-XSS-2: reset the corroboration channel for THIS view up front, before
        // any early return, so a previous view's JS contexts can never leak to the
        // token detector (which drains this immediately after us).
        state.stash_xss_js_contexts(Vec::new());
        // Cheap gate: no tag-open → no element → clean. Skips the parser + budget.
        if !looks_like_markup(text) {
            return None;
        }
        // Stack/DoS backstops BEFORE spending budget: decline oversized input, or
        // markup with more start tags, end tags or attributes per tag than one
        // parse may take (no signal). The pre-scan is linear and runs before
        // any parse, so a flood never reaches the parser, and a tag the
        // tokenizer would spend O(n²) on never reaches it (audit V1, CS-01; B10
        // review F1). What the tree builder does with the rest is metered
        // during the parse (`XSS_MAX_PARSE_WORK`).
        //
        // The request is degraded, unlike the other detectors' input caps (B10
        // review F3). The token detector only classifies the contexts this one
        // stashes, so a declined view has no Lane 2 XSS coverage at all, and
        // padding a browser never renders (tags in a comment or an attribute
        // value) is enough to cause it.
        if text.len() > XSS_MAX_INPUT_BYTES || !within_parse_caps(text) {
            decline(state);
            return None;
        }
        // Per-request HTML-parse budget (attempt + cumulative bytes). Exhaustion
        // marks the request degraded → scoring fails open (Lane 2 never overrides
        // the legacy verdict).
        if !state.try_take_html_parse_attempt() {
            return None;
        }
        if !state.try_take_html_parse_input_bytes(text.len()) {
            return None;
        }

        // P-XSS-2: JS execution contexts extracted during the parse walk, stashed
        // for the token detector to corroborate (event-handler values + js-url
        // script bodies). Collected even when no construct fires so the token
        // detector can still classify (a benign handler value simply carries no
        // dangerous token).
        let mut js_contexts: Vec<String> = Vec::new();
        // One meter for the call: the document reparse below spends what the
        // fragment parse left (B10 fix round 3). A parse that runs out is
        // declined like an oversized view; the contexts stashed above stay
        // empty.
        let meter = ParseMeter::new(
            XSS_MAX_PARSE_WORK,
            XSS_MAX_NAME_CREATIONS,
            XSS_MAX_NAME_CREATIONS_PER_NAME,
        );
        let parsed = parse_bounded(text, ParseKind::Fragment, &meter);
        #[cfg(any(test, feature = "test-support"))]
        parse_work::set(&meter);
        let Some(html) = parsed else {
            decline(state);
            return None;
        };
        let mut best = Self::scan_fragment(&html, &self.toggles, &mut js_contexts);
        // FN-1/FN-2: the body-context fragment parse drops `<body>`/`<frameset>`
        // start-tag event handlers (asymmetric with `<html>`, which it keeps), and
        // a full document parse still drops a `<frameset on*=>` once the WHATWG
        // frameset-ok flag has been zeroed by preceding non-whitespace content. A
        // document parse of the **suffix from the first host tag-open** merges the
        // host start-tag attributes onto the document element AND starts with a
        // fresh frameset-ok, recovering both. It takes its own parse-budget
        // attempt/bytes so it never bypasses the cap; if the budget is spent the
        // recovery is simply skipped (fail-open). If the reparse runs out of
        // the call's parse work, it is declined and the request degraded, and
        // the fragment's findings and contexts stand.
        //
        // The suffix reparse strips whatever wrapped the host tag-open, so it must
        // only run when the host is genuinely at document/data level in the full
        // input. `host_offset_at_data_level` rejects a host that is commented out
        // or buried in rawtext / RCDATA (`<textarea>`/`<title>`/`<style>`/`<xmp>`/
        // `<noscript>`) content — inert markup a browser never executes — so a lazy
        // `<!-- <body onload> -->` is not "revived" into a false handler hit.
        if let Some(host_idx) = first_document_level_host(text)
            && host_offset_at_data_level(text, host_idx)
            && let Some(doc_input) = text.get(host_idx..)
            && state.try_take_html_parse_attempt()
            && state.try_take_html_parse_input_bytes(doc_input.len())
        {
            let reparsed = parse_bounded(doc_input, ParseKind::Document, &meter);
            #[cfg(any(test, feature = "test-support"))]
            parse_work::set(&meter);
            match reparsed {
                Some(document) => {
                    if let Some(cand) = Self::scan_fragment(&document, &self.toggles, &mut js_contexts) {
                        keep_stronger(&mut best, cand, &self.toggles);
                    }
                }
                None => decline(state),
            }
        }
        // Once more after the walks: they create no dynamic name (U8 checks
        // that the count still equals the one the last check read).
        #[cfg(any(test, feature = "test-support"))]
        parse_work::set(&meter);
        // Hand the extracted JS contexts to the token detector (P-XSS-2). Done
        // before the weak-signal fallback: `dangling_open_tag` is text-level and
        // exposes no parsed attribute, so it contributes no JS context.
        state.stash_xss_js_contexts(js_contexts);
        if best.is_none()
            && let Some(cand) = dangling_open_tag(text)
        {
            keep_stronger(&mut best, cand, &self.toggles);
        }
        let rule = best?;
        let (rule_key, confidence) = (rule.key, rule.confidence);
        Some(DetectionFinding {
            attack: AttackKind::Xss,
            confidence: Confidence::saturating(confidence),
            rule_key,
            detail: Cow::Owned(format!(
                "xss dom construct '{rule_key}' matched (confidence {confidence})"
            )),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::collections::HashMap;
    use std::fmt::Write as _;
    use std::sync::Arc;

    use bytes::Bytes;
    use html5ever::LocalName;
    use waf_common::{HostConfig, RequestCtx};

    use super::*;
    use crate::checks::content_security::budget::{Budget, ContentInspectionState};
    use crate::checks::content_security::types::{InspectionScope, Provenance};

    fn view(text: &str) -> View<'static> {
        // The XSS detector reads `view.text`; `lower_trunc` is only used by the
        // preprocessor's other consumers, so a simple lowercase is enough here.
        View {
            location: Cow::Borrowed("body"),
            round: 0,
            text: Cow::Owned(text.to_string()),
            lower_trunc: text.to_ascii_lowercase(),
            provenance: Provenance::Raw,
        }
    }

    fn throwaway_req() -> RequestCtx {
        RequestCtx {
            req_id: "t".to_string(),
            client_ip: "127.0.0.1".parse().expect("ip"),
            client_port: 0,
            method: "GET".to_string(),
            host: "example.com".to_string(),
            port: 80,
            path: "/".to_string(),
            query: String::new(),
            headers: HashMap::new(),
            body_preview: Bytes::new(),
            content_length: 0,
            is_tls: false,
            host_config: Arc::new(HostConfig::default()),
            geo: None,
        }
    }

    fn fire(text: &str) -> Option<DetectionFinding> {
        run(&XssDomDetector::new(), text)
    }

    fn fire_without(off: &[&str], text: &str) -> Option<DetectionFinding> {
        let keys: Vec<String> = off.iter().map(|k| (*k).to_string()).collect();
        let toggles = RuleToggles::resolve(&[], &keys).expect("xss dom keys are in the inventory");
        run(&XssDomDetector::with_toggles(&toggles), text)
    }

    /// The two constructs `docs/lane2-latent-pressure.md` attributes three of the
    /// ten benign-corpus false positives to. Until this shipped they could only be
    /// silenced by taking the whole `xss` family.
    #[test]
    fn script_tag_and_event_handler_can_be_switched_off() {
        assert_eq!(
            fire("<script>alert(1)</script>").expect("fires by default").rule_key,
            "xss.script_tag"
        );
        assert!(
            fire_without(&["xss.script_tag"], "<script>alert(1)</script>").is_none(),
            "the script-tag construct must go quiet"
        );
        assert_eq!(
            fire("<div onclick=\"x()\">y</div>").expect("fires by default").rule_key,
            "xss.event_handler"
        );
        assert!(fire_without(&["xss.event_handler"], "<div onclick=\"x()\">y</div>").is_none());
        // Neither switch touches the other construct.
        assert_eq!(
            fire_without(&["xss.event_handler"], "<script>alert(1)</script>")
                .expect("still fires")
                .rule_key,
            "xss.script_tag"
        );
    }

    /// A switched-off construct must not take the rest of the walk with it: the
    /// detector keeps parsing and the next-strongest enabled construct wins.
    #[test]
    fn the_next_strongest_construct_still_wins() {
        let payload = "<div onclick=y()>z</div><script>x</script><svg onload=alert(1)>";
        assert_eq!(
            fire(payload).expect("script tag outranks svg onload").rule_key,
            "xss.script_tag"
        );
        assert_eq!(
            fire_without(&["xss.script_tag"], payload)
                .expect("the svg handler is still there")
                .rule_key,
            "xss.svg_onload"
        );
        assert_eq!(
            fire_without(&["xss.script_tag", "xss.svg_onload"], payload)
                .expect("and below that, the generic handler")
                .rule_key,
            "xss.event_handler"
        );
    }

    /// The three P-XSS-2 default-off constructs used to be reachable only from a
    /// `#[cfg(test)]` constructor. They ship off exactly as before, and are now
    /// priceable one at a time through `rules_enabled`.
    #[test]
    fn default_off_constructs_are_reachable_from_config() {
        let payload = "<object data=x.swf></object>";
        assert!(fire(payload).is_none(), "still default-off");
        let toggles = RuleToggles::resolve(&["xss.object_embed".to_string()], &[]).expect("known key");
        let f = run(&XssDomDetector::with_toggles(&toggles), payload).expect("switched on, it fires");
        assert_eq!(f.rule_key, "xss.object_embed");
        assert_eq!(f.confidence, 80);
        // And nothing else came along with it.
        assert!(
            run(&XssDomDetector::with_toggles(&toggles), "<base href=\"/app/\">").is_none(),
            "enabling one default-off construct must not enable its neighbour"
        );
    }

    /// Disabling a construct silences that construct's own signal; it does not
    /// blind the token detector to what the construct exposed. The two are
    /// separate rules and only one of them was switched.
    #[test]
    fn switching_a_construct_off_still_feeds_the_token_detector() {
        let req = throwaway_req();
        let pctx = PreprocessCtx {
            scope: InspectionScope::Body,
            req: &req,
        };
        let mut st = ContentInspectionState::default();
        let toggles = RuleToggles::resolve(&[], &["xss.event_handler".to_string()]).expect("known key");
        let det = XssDomDetector::with_toggles(&toggles);
        assert!(
            det.detect(&view("<div onclick=\"eval(atob('YQ=='))\">y</div>"), &pctx, &mut st)
                .is_none(),
            "the DOM construct is switched off"
        );
        assert_eq!(
            st.take_xss_js_contexts(),
            vec!["eval(atob('YQ=='))".to_string()],
            "the handler value is still handed to the token detector"
        );
    }

    fn run(det: &dyn SemanticDetector, text: &str) -> Option<DetectionFinding> {
        let req = throwaway_req();
        let pctx = PreprocessCtx {
            scope: InspectionScope::Body,
            req: &req,
        };
        let mut st = ContentInspectionState::default();
        det.detect(&view(text), &pctx, &mut st)
    }

    // ── Positive: each dangerous construct fires with the right rule_key ───────

    #[test]
    fn script_tag_fires() {
        let f = fire("<script>alert(1)</script>").expect("script tag must fire");
        assert_eq!(f.rule_key, "xss.script_tag");
        assert_eq!(f.attack, AttackKind::Xss);
        assert_eq!(f.confidence, 90);
    }

    #[test]
    fn svg_onload_fires() {
        let f = fire("<svg onload=alert(1)>").expect("svg onload must fire");
        assert_eq!(f.rule_key, "xss.svg_onload");
        assert_eq!(f.confidence, 88);
    }

    #[test]
    fn img_onerror_event_handler_fires() {
        let f = fire("<img src=x onerror=alert(1)>").expect("img onerror must fire");
        assert_eq!(f.rule_key, "xss.event_handler");
        assert_eq!(f.confidence, 85);
    }

    #[test]
    fn svg_animate_onbegin_fires() {
        // SMIL vector: <svg><animate onbegin=…> — animate is a real parsed SVG
        // element (body-context foreign content), so its on* handler fires.
        let f = fire("<svg><animate onbegin=alert(1) attributeName=x dur=1s>").expect("animate onbegin must fire");
        assert_eq!(f.rule_key, "xss.event_handler");
        assert_eq!(f.attack, AttackKind::Xss);
    }

    #[test]
    fn javascript_url_with_tab_obfuscation_fires() {
        // A tab inside the scheme (`javas\tcript:`) must be stripped before the
        // scheme comparison — the classic evasion.
        let f = fire("<a href=\"javas\tcript:alert(1)\">x</a>").expect("js url must fire");
        assert_eq!(f.rule_key, "xss.js_url");
        assert_eq!(f.confidence, 85);
        // Numeric-entity tab (`&#9;`) the tokenizer decodes into the attribute.
        let f2 = fire("<a href=\"javascript&#9;:alert(1)\">x</a>");
        // `javascript` + tab + `:` → after stripping the tab it is `javascript:`.
        assert_eq!(f2.expect("entity-tab js url must fire").rule_key, "xss.js_url");
    }

    #[test]
    fn vbscript_url_fires() {
        assert_eq!(
            fire("<a href=vbscript:msgbox(1)>x</a>").expect("vbscript url").rule_key,
            "xss.js_url"
        );
    }

    #[test]
    fn data_text_html_url_fires() {
        let f = fire("<iframe src=\"data:text/html,<script>alert(1)</script>\"></iframe>")
            .expect("data:text/html must fire");
        // srcdoc is absent, but the data: URL scheme fires js/data url; iframe
        // srcdoc is not present so the scheme construct is the hit.
        assert_eq!(f.rule_key, "xss.data_html_url");
    }

    #[test]
    fn iframe_srcdoc_fires() {
        let f = fire("<iframe srcdoc=\"<script>alert(1)</script>\"></iframe>").expect("iframe srcdoc must fire");
        assert_eq!(f.rule_key, "xss.iframe_srcdoc");
        assert_eq!(f.confidence, 85);
    }

    #[test]
    fn object_embed_and_base_href_are_default_off_but_fire_with_all_constructs() {
        // FP-4 (P-XSS-2): legitimate media/PDF embeds and SPA `<base href>` hit
        // these 3/3 in the fire-drill, so they ship DEFAULT-OFF and stay clean on
        // the production set…
        for benign in [
            "<object data=evil.swf></object>",
            "<embed src=evil.swf>",
            "<base href=\"http://evil.example/\">",
        ] {
            assert!(
                fire(benign).is_none(),
                "object/embed/base_href must be default-off (FP-4): {benign:?}"
            );
        }
        // …but still fire under the test/future all-constructs set.
        assert_eq!(
            run(
                &XssDomDetector::with_all_constructs(),
                "<object data=evil.swf></object>"
            )
            .expect("object fires with all constructs")
            .rule_key,
            "xss.object_embed"
        );
        assert_eq!(
            run(&XssDomDetector::with_all_constructs(), "<embed src=evil.swf>")
                .expect("embed fires with all constructs")
                .rule_key,
            "xss.object_embed"
        );
        assert_eq!(
            run(
                &XssDomDetector::with_all_constructs(),
                "<base href=\"http://evil.example/\">"
            )
            .expect("base href fires with all constructs")
            .rule_key,
            "xss.base_href"
        );
    }

    #[test]
    fn template_inert_content_is_clean() {
        // FP-5 (P-XSS-2): `<template>` content is cloned into a document fragment
        // and never parsed/executed in place, so a `<script>` / `on*=` inside a
        // template must NOT fire (fire-drill §4.9). The same construct OUTSIDE a
        // template still fires (control), proving it is the template gate, not the
        // pre-filter, doing the work.
        for inert in [
            "<template><script>alert(1)</script></template>",
            "<template><img src=x onerror=alert(1)></template>",
            "<template><svg onload=alert(1)></template>",
            "<div><template><a href=\"javascript:alert(1)\">x</a></template></div>",
        ] {
            assert!(fire(inert).is_none(), "template content is inert: {inert:?}");
        }
        // Control: the SAME script, not wrapped in a template, still fires.
        assert_eq!(
            fire("<script>alert(1)</script>").expect("bare script fires").rule_key,
            "xss.script_tag"
        );
    }

    #[test]
    fn strongest_construct_wins() {
        // A <script> (90) co-occurring with an event handler (85) reports script.
        let f = fire("<img onerror=alert(1)><script>alert(2)</script>").expect("must fire");
        assert_eq!(f.rule_key, "xss.script_tag", "highest-confidence construct wins");
    }

    // ── False-positive regression: the five Lane 1 regex FPs → clean (plan §6) ─

    #[test]
    fn lane1_false_positives_are_clean() {
        // The exact shapes the Lane 1 XSS regex FIRES on but that are NOT
        // executable content — the core ROI of the DOM upgrade (plan §4/§6). None
        // contains a tag-open, so the DOM parse yields no dangerous element.
        for benign in [
            "The onclick= handler fires twice per second",       // bug-tracker comment
            "set onload=true in the service configuration file", // config doc
            "element.onerror = function(e) { retry(); }",        // Markdown / JS snippet
            "id,event,handler\n42,onchange=recalc,cell",         // CSV cell
            "see https://docs.example.com/javascript:guide/intro", // URL path segment
        ] {
            assert!(
                fire(benign).is_none(),
                "Lane 1 FP must be clean under DOM semantics: {benign:?}"
            );
        }
    }

    #[test]
    fn event_handler_string_in_text_node_is_clean() {
        // Stronger proof it is not merely the pre-filter: these DO parse to real
        // elements, but the `onclick=` / `javascript:` strings sit in TEXT / code
        // content, not as parsed attributes — so no construct fires.
        for benign in [
            "<p>The onclick= handler is described in the docs.</p>",
            "<code>element.onerror = fn</code>",
            "<pre>href=\"javascript:void(0)\" is an anti-pattern</pre>",
            "<div>data:text/html is a URI scheme</div>",
        ] {
            assert!(
                fire(benign).is_none(),
                "handler/scheme text must stay clean: {benign:?}"
            );
        }
    }

    #[test]
    fn ordinary_benign_markup_is_clean() {
        for benign in [
            "<p>Hello <b>world</b></p>",
            "<a href=\"https://example.com/page\">link</a>",
            "<img src=\"/static/logo.png\" alt=\"logo\">",
            "<div class=\"card\"><span>content</span></div>",
            "a < b and c > d in a math expression",
            "<!-- a comment only -->",
        ] {
            assert!(fire(benign).is_none(), "benign markup must be clean: {benign:?}");
        }
    }

    // ── FN-1: body/frameset/html start-tag event handlers (document reparse) ───

    #[test]
    fn body_frameset_start_tag_handlers_fire() {
        // The body-context fragment parse drops these; the document reparse
        // recovers them. `<body onload>` is a canonical reflected-XSS vector.
        for payload in [
            "<body onload=alert(1)>",
            "<body onpageshow=alert(1)>",
            "<frameset onload=alert(1)>",
        ] {
            let f = fire(payload).unwrap_or_else(|| panic!("must fire: {payload:?}"));
            assert_eq!(f.rule_key, "xss.event_handler", "payload {payload:?}");
            assert_eq!(f.attack, AttackKind::Xss);
        }
        // `<html on*>` is retained even by the fragment parse (asymmetric), so it
        // fires regardless of the reparse.
        assert_eq!(
            fire("<html onmouseover=alert(1)>")
                .expect("html handler fires")
                .rule_key,
            "xss.event_handler"
        );
    }

    #[test]
    fn frameset_handler_after_frameset_ok_zeroing_prefix_fires() {
        // FN-2: preceding non-whitespace content zeroes the WHATWG frameset-ok
        // flag, so a full document parse of the whole input DROPS the following
        // `<frameset on*=>` start tag — a browser reflecting the payload into a
        // fresh context still executes it. Reparsing the suffix from the first host
        // tag-open restores a fresh frameset-ok and recovers the handler.
        for payload in [
            "x<frameset onload=alert(1)>",
            "x<frameset onpageshow=alert(1)>",
            "<p>hi</p><frameset onload=alert(1)>",
            "<p>text</p><frameset onpageshow=alert(1)>",
            "lorem ipsum<frameset onunload=alert(1)>",
            "x<body onload=alert(1)>",
            "<div>content</div><body onpageshow=alert(1)>",
        ] {
            let f = fire(payload).unwrap_or_else(|| panic!("must fire (frameset-ok reset): {payload:?}"));
            assert_eq!(f.rule_key, "xss.event_handler", "payload {payload:?}");
            assert_eq!(f.attack, AttackKind::Xss);
        }
    }

    #[test]
    fn frameset_window_reflected_event_handlers_fire() {
        // Audit follow-up (D-3): the bare `<frameset on*=>` FN. The document-reparse
        // recovery is event-agnostic — every window-reflected handler the WHATWG spec
        // hoists onto `<body>`/`<frameset>` (`onpageshow` / `onpagehide` /
        // `onbeforeunload` / `onhashchange` / `onresize` / `onstorage` / `onpopstate`
        // / `onmessage` …) recovers identically to `onload`, so a bare
        // `<frameset onpageshow=…>` must fire just like `<frameset onload=…>`.
        for payload in [
            "<frameset onpageshow=alert(1)>",
            "<frameset onpagehide=alert(1)>",
            "<frameset onbeforeunload=alert(1)>",
            "<frameset onhashchange=alert(1)>",
            "<frameset onresize=alert(1)>",
            "<frameset onstorage=alert(1)>",
            "<frameset onpopstate=alert(1)>",
            "<frameset onmessage=alert(1)>",
        ] {
            let f = fire(payload).unwrap_or_else(|| panic!("frameset window handler must fire: {payload:?}"));
            assert_eq!(f.rule_key, "xss.event_handler", "payload {payload:?}");
            assert_eq!(f.attack, AttackKind::Xss);
        }
    }

    #[test]
    fn frameset_word_in_prose_stays_clean() {
        // Anti-FP for FN-2: the word "frameset"/"body" in prose (no `<frameset`
        // start tag) and a real `<frameset>`/`<body>` with no handler must both
        // stay clean — the suffix reparse only fires on a genuinely-parsed handler
        // attribute, never a text-node lookalike.
        for benign in [
            "<p>the frameset onload attribute is documented here</p>",
            "see the <body> element and its onload=true option in the manual",
            "<p>intro</p><frameset cols=\"50%,50%\"><frame src=a></frameset>",
            "text before<frameset rows=\"*\">",
        ] {
            assert!(
                fire(benign).is_none(),
                "frameset/body prose or handler-free markup must be clean: {benign:?}"
            );
        }
    }

    #[test]
    fn frameset_suffix_reparse_ignores_wrapped_lazy_content() {
        // Regression (P1): the FN-2 frameset-ok **suffix reparse** parses the raw
        // suffix from the first `<body`/`<frameset`/`<html` tag-open as a document,
        // which strips whatever *wrapped* that tag-open. A host sitting inside an
        // HTML comment or the text content of a rawtext / RCDATA element
        // (`<textarea>`/`<title>`/`<style>`/`<xmp>`/`<noscript>`) is **inert** — a
        // browser never turns it into a live element — so the reparse must NOT
        // "revive" it into a false `xss.event_handler` hit. Each of these is clean
        // in a real browser; the WAF must agree.
        for benign in [
            "<!-- <body onload=alert(1)> -->",
            "<!-- <frameset onpageshow=alert(1)> -->",
            "<textarea><body onload=alert(1)></textarea>",
            "<title><frameset onload=alert(1)></title>",
            "<xmp><body onload=alert(1)></xmp>",
            "<noscript><body onload=alert(1)></noscript>",
            "<style><frameset onload=alert(1)></style>",
        ] {
            assert!(
                fire(benign).is_none(),
                "commented / rawtext-wrapped host is inert, must stay clean: {benign:?}"
            );
        }
        // Control: the SAME hosts UNWRAPPED (genuinely at document level) still
        // fire — proving the guard rejects only the wrapping, not the recovery.
        for payload in ["<body onload=alert(1)>", "x<frameset onpageshow=alert(1)>"] {
            assert_eq!(
                fire(payload)
                    .unwrap_or_else(|| panic!("unwrapped host must still fire: {payload:?}"))
                    .rule_key,
                "xss.event_handler",
                "payload {payload:?}"
            );
        }
        // A comment / rawtext element that CLOSES before the host leaves the host
        // genuinely at data level — it must still fire.
        for payload in [
            "<!-- note --><frameset onload=alert(1)>",
            "<style>.a{}</style><body onpageshow=alert(1)>",
        ] {
            assert_eq!(
                fire(payload)
                    .unwrap_or_else(|| panic!("host after a closed wrapper must fire: {payload:?}"))
                    .rule_key,
                "xss.event_handler",
                "payload {payload:?}"
            );
        }
    }

    #[test]
    fn body_without_handler_stays_clean() {
        // The document reparse only recovers real handlers — a benign body/html
        // shell must not fire.
        for benign in [
            "<body class=\"page\">hello</body>",
            "<html lang=\"en\"><body><p>hi</p></body></html>",
            "<body once=true online>",
        ] {
            assert!(
                fire(benign).is_none(),
                "benign document shell must be clean: {benign:?}"
            );
        }
    }

    // ── FP-2: `on` prefix is not enough — only real event handlers fire ────────

    #[test]
    fn non_event_on_prefixed_attributes_are_clean() {
        // These parse to real elements with real attributes, but the attribute
        // name is NOT an event handler (only the `on` prefix), so nothing fires.
        for benign in [
            "<button once=true>go</button>",
            "<span online>x</span>",
            "<a onward href=\"/next\">next</a>",
            "<div ongoing>y</div>",
            "<x on-foo=bar>z</x>",
        ] {
            assert!(
                fire(benign).is_none(),
                "non-handler `on*` attr must be clean: {benign:?}"
            );
        }
    }

    #[test]
    fn real_event_handlers_still_fire() {
        // A representative slice across the handler families still fires.
        for payload in [
            "<div ontoggle=alert(1)>x</div>",
            "<div onanimationstart=alert(1)>x</div>",
            "<div onpointerdown=alert(1)>x</div>",
            "<div onbeforeinput=alert(1)>x</div>",
        ] {
            assert_eq!(
                fire(payload)
                    .unwrap_or_else(|| panic!("handler must fire: {payload:?}"))
                    .rule_key,
                "xss.event_handler",
                "payload {payload:?}"
            );
        }
    }

    // ── FP-3: URL scheme strips only tab/CR/LF, keeps internal spaces ──────────

    #[test]
    fn internal_space_in_scheme_is_clean() {
        // A browser's URL parser does NOT remove internal spaces, so `java script:`
        // is not a `javascript:` scheme and never executes → we must not fire.
        for benign in [
            "<a href=\"java script:alert(1)\">x</a>",
            "<a href=\"java\u{0c}script:alert(1)\">x</a>", // form-feed is not stripped internally
        ] {
            assert!(
                fire(benign).is_none(),
                "internal-space scheme must be clean: {benign:?}"
            );
        }
    }

    #[test]
    fn tab_cr_lf_and_leading_space_scheme_still_fires() {
        // tab / CR / LF are stripped from anywhere; leading control/space is
        // trimmed — the classic evasions must still fire.
        for payload in [
            "<a href=\"javas\tcript:alert(1)\">x</a>",
            "<a href=\"javas\ncript:alert(1)\">x</a>",
            "<a href=\"javas\rcript:alert(1)\">x</a>",
            "<a href=\"  javascript:alert(1)\">x</a>",
        ] {
            assert_eq!(
                fire(payload)
                    .unwrap_or_else(|| panic!("evasion must fire: {payload:?}"))
                    .rule_key,
                "xss.js_url",
                "payload {payload:?}"
            );
        }
    }

    // ── Pre-filter / parser safety ─────────────────────────────────────────────

    #[test]
    fn prefilter_skips_non_markup() {
        assert!(!looks_like_markup("a < b < c"));
        assert!(!looks_like_markup("no tags here at all"));
        assert!(looks_like_markup("<a href=x>"));
        assert!(looks_like_markup("</div>"));
        assert!(looks_like_markup("<!doctype html>"));
    }

    #[test]
    fn deeply_nested_divs_do_not_overflow_the_stack() {
        // Arena-backed tree building + non-recursive walk: a very deep nesting
        // parses, walks and drops without a stack overflow. The detector never
        // parses one this deep (`XSS_MAX_ELEMENTS`), so the walk is driven
        // directly here.
        let depth = 3000; // 3000 × "<div>" = 15000 bytes < XSS_MAX_INPUT_BYTES
        let deep = "<div>".repeat(depth);
        assert!(deep.len() < XSS_MAX_INPUT_BYTES);
        let toggles = RuleToggles::default();
        let mut js = Vec::new();
        assert!(
            XssDomDetector::scan_fragment(&Html::parse_fragment(&deep), &toggles, &mut js).is_none(),
            "deep benign nesting must be clean, not crash"
        );
        // A dangerous element buried at the bottom of a deep tree is still found
        // by the walk.
        let deep_attack = format!("{}<img src=x onerror=alert(1)>", "<div>".repeat(depth));
        assert_eq!(
            XssDomDetector::scan_fragment(&Html::parse_fragment(&deep_attack), &toggles, &mut js)
                .expect("buried handler must still be found")
                .key,
            "xss.event_handler"
        );
        // Through the detector, the deepest nesting the cap admits still fires.
        let admitted = format!("{}<img src=x onerror=alert(1)>", "<div>".repeat(XSS_MAX_ELEMENTS - 1));
        assert_eq!(
            fire(&admitted)
                .expect("buried handler within the cap must fire")
                .rule_key,
            "xss.event_handler"
        );
    }

    /// The audit's V1 builder (`verify/poc-v1/v1_cs01.rs`): `unit` repeated while
    /// it still fits in `cap` bytes together with `suffix`, then `suffix`.
    fn v1_fill(unit: &str, suffix: &str, cap: usize) -> String {
        let mut s = String::new();
        while s.len() + unit.len() + suffix.len() <= cap {
            s.push_str(unit);
        }
        s.push_str(suffix);
        s
    }

    fn count(n: usize) -> u64 {
        u64::try_from(n).expect("fits in u64")
    }

    /// Audit V1, CS-01: the work on the audit's nested `<div>` inputs, with
    /// and without a trailing `<template>`, is declined before any parse, and
    /// the walk itself is linear in the size of the tree whatever its depth.
    /// The per-node ancestor walk this replaced took about 5.4 million steps
    /// on the template input.
    #[test]
    fn nested_div_work_is_declined_and_the_walk_is_linear() {
        for (label, input) in [
            ("nested <div>", v1_fill("<div>", "", 16 * 1024)),
            ("nested <div> + <template>", v1_fill("<div>", "<template>", 16 * 1024)),
        ] {
            assert!(input.len() <= XSS_MAX_INPUT_BYTES, "{label}: within the byte backstop");
            assert!(input.matches("<div>").count() >= 3_274, "{label}: the audit's input");

            // Through the detector: declined before any parse or walk.
            let _ = work::take();
            let req = throwaway_req();
            let pctx = PreprocessCtx {
                scope: InspectionScope::Header,
                req: &req,
            };
            let mut st = ContentInspectionState::default();
            assert!(XssDomDetector::new().detect(&view(&input), &pctx, &mut st).is_none());
            assert_eq!(
                work::take(),
                (0, 0),
                "{label}: the view must be declined before it is parsed"
            );
            assert!(
                st.is_degraded(),
                "{label}: a declined view has no Lane 2 XSS coverage, so the request is degraded"
            );

            // The walk alone, on the parsed tree: one entry and one exit per node.
            let html = Html::parse_fragment(&input);
            let nodes = count(html.tree.nodes().count());
            let mut js = Vec::new();
            let _ = XssDomDetector::scan_fragment(&html, &RuleToggles::default(), &mut js);
            let (steps, elements) = work::take();
            assert!(
                steps <= 2 * nodes,
                "{label}: {steps} walk steps for {nodes} nodes is not linear"
            );
            assert!(
                elements <= nodes,
                "{label}: {elements} elements walked for {nodes} nodes"
            );
        }

        // Within the cap, through the detector: the work grows with the depth,
        // linearly.
        // `<template>` and `<script>` are two more start tags.
        for depth in [64usize, 128, XSS_MAX_ELEMENTS - 2] {
            let input = format!("{}<template><script>x</script></template>", "<div>".repeat(depth));
            let _ = work::take();
            assert!(fire(&input).is_none(), "template content is inert at depth {depth}");
            let (steps, elements) = work::take();
            let bound = count(depth) + 8;
            assert!(
                elements > count(depth) && elements <= bound,
                "depth {depth}: {elements} elements walked"
            );
            assert!(
                steps <= 2 * bound,
                "depth {depth}: {steps} walk steps is not linear in {bound} nodes"
            );
        }
    }

    /// The element cap counts start tags only, declines the view before any
    /// parse, and admits exactly `XSS_MAX_ELEMENTS` of them.
    #[test]
    fn element_cap_declines_before_parsing() {
        let handler = "<img src=x onerror=alert(1)>";
        let at_cap = format!("{}{handler}", "<b>x</b>".repeat(XSS_MAX_ELEMENTS - 1));
        assert_eq!(
            fire(&at_cap).expect("within the cap the handler fires").rule_key,
            "xss.event_handler"
        );
        let over = format!("{}{handler}", "<b>x</b>".repeat(XSS_MAX_ELEMENTS));
        let _ = work::take();
        assert!(fire(&over).is_none(), "one start tag over the cap declines the view");
        assert_eq!(work::take(), (0, 0), "a declined view is never parsed");

        assert!(within_parse_caps(&"<div>".repeat(XSS_MAX_ELEMENTS)));
        assert!(!within_parse_caps(&"<div>".repeat(XSS_MAX_ELEMENTS + 1)));
        // End tags, comments, declarations and a `<` not followed by a letter
        // open no element. End tags have a cap of their own
        // (`end_tags_are_capped`).
        assert!(within_parse_caps(&format!(
            "{}{}",
            "</b>".repeat(XSS_MAX_ELEMENTS),
            "<div>".repeat(XSS_MAX_ELEMENTS)
        )));
        assert!(within_parse_caps(
            &"a < b <1 <!-- c --> <!doctype html>".repeat(XSS_MAX_ELEMENTS)
        ));
        // Case does not matter to the tokenizer, nor to the count.
        assert!(!within_parse_caps(&"<DiV>".repeat(XSS_MAX_ELEMENTS + 1)));
    }

    /// Run the detector once in `scope` and return what it found, the walk
    /// work it did (`(0, 0)` means it never parsed), and whether the request
    /// came out degraded.
    fn detect_counted(text: &str, scope: InspectionScope) -> (Option<DetectionFinding>, (u64, u64), bool) {
        let req = throwaway_req();
        let pctx = PreprocessCtx { scope, req: &req };
        let mut st = ContentInspectionState::default();
        st.begin_scope(scope);
        let _ = work::take();
        let found = XssDomDetector::new().detect(&view(text), &pctx, &mut st);
        (found, work::take(), st.is_degraded())
    }

    /// One start tag carrying `attrs` distinct attributes, `a0 a1 …`.
    fn one_tag_with_attrs(tag: &str, attrs: usize) -> String {
        let mut s = format!("<{tag}");
        for i in 0..attrs {
            let _ = write!(s, " a{i:x}");
        }
        s.push('>');
        s
    }

    /// The reviewer's attribute flood: one tag with distinct attributes until
    /// `cap` bytes. html5ever checks each new attribute against every earlier
    /// one of the same tag, so this one tag is quadratic work.
    fn attr_flood(tag: &str, cap: usize) -> String {
        let mut s = format!("<{tag}");
        let mut i = 0usize;
        while s.len() < cap - 8 {
            let _ = write!(s, " a{i:x}");
            i += 1;
        }
        s.push('>');
        s
    }

    /// B10 review F1: one start tag with thousands of distinct attributes is a
    /// single start tag to the element cap, yet html5ever spends O(n²) on it
    /// (14 ms at 16 KiB, about 49 ms for `<body …>` with its document reparse).
    /// The pre-scan declines it before any parse, and the decline degrades the
    /// request (F3).
    #[test]
    fn attribute_flood_is_declined_before_parsing() {
        for (label, input, scope) in [
            ("<x> 16 KiB", attr_flood("x", 16 * 1024), InspectionScope::Body),
            ("<body> 16 KiB", attr_flood("body", 16 * 1024), InspectionScope::Body),
            ("<x> 8 KiB", attr_flood("x", 8 * 1024), InspectionScope::Header),
            ("<body> 8 KiB", attr_flood("body", 8 * 1024), InspectionScope::Header),
        ] {
            assert!(input.len() <= XSS_MAX_INPUT_BYTES, "{label}: within the byte backstop");
            let (found, walked, degraded) = detect_counted(&input, scope);
            assert!(found.is_none(), "{label}");
            assert_eq!(walked, (0, 0), "{label}: declined before any parse");
            assert!(degraded, "{label}: a declined view has no Lane 2 XSS coverage");
        }

        // The cap counts attribute starts per tag: 64 are parsed, 65 are not.
        let img = |attrs: usize| {
            format!(
                "{} src=x onerror=alert(1)>",
                one_tag_with_attrs("img", attrs).trim_end_matches('>')
            )
        };
        let (found, walked, degraded) = detect_counted(&img(62), InspectionScope::Body);
        assert_eq!(found.map(|f| f.rule_key), Some("xss.event_handler"), "64 attributes");
        assert_ne!(walked, (0, 0));
        assert!(!degraded);
        let (found, walked, degraded) = detect_counted(&img(63), InspectionScope::Body);
        assert!(found.is_none() && walked == (0, 0) && degraded, "65 attributes");
    }

    /// The attribute count follows the tokenizer through quoted values, end
    /// tags and attribute names that hold a `<`, and cannot be thrown off by a
    /// quote the tokenizer never sees (inside a comment). Each input below is
    /// one tag with 70 or more attributes to html5ever.
    #[test]
    fn attribute_count_follows_the_tokenizer() {
        // `n` attributes `{before}{prefix}{i:x}{after}`, numbered in hex.
        let joined = |before: &str, prefix: &str, after: &str, n: usize| -> String {
            let mut s = String::new();
            for i in 0..n {
                let _ = write!(s, "{before}{prefix}{i:x}{after}");
            }
            s
        };
        let many = |prefix: &str, n: usize| joined(" ", prefix, "", n);
        let cases = [
            // A `>` inside a quoted value does not end the tag.
            ("quoted >", format!("<x a=\"> \"{}>", many("b", 70))),
            ("single-quoted >", format!("<x a='>'{}>", many("b", 70))),
            // Attributes on an end tag are tokenized (and deduplicated) too.
            ("end tag", format!("</x{}>", many("b", 70))),
            // `<y` inside a tag is an attribute name, not a new tag.
            ("< in names", format!("<x{} <y{}>", many("a", 40), many("b", 40))),
            // A quote after an unquoted value is part of the value.
            ("unquoted quote", format!("<x a=b\"{}>", many("c", 70))),
            // A closing quote followed by a name byte starts an attribute.
            ("quote-glued", format!("<x {}>", joined("", "a", "=\"v\"", 70))),
            // A quote inside a comment opens nothing; the real tag after it counts.
            ("comment quote", format!("<!-- <y a=\" --><x{}>\"", many("b", 70))),
            // A `/` between attributes separates them.
            ("slashes", format!("<x{}>", joined("/", "a", "", 70))),
            // CR is whitespace to the tokenizer.
            ("carriage returns", format!("<x{}>", joined("\r", "a", "", 70))),
        ];
        for (label, input) in cases {
            let (found, walked, degraded) = detect_counted(&input, InspectionScope::Body);
            assert!(
                found.is_none() && walked == (0, 0) && degraded,
                "{label}: must be declined before parsing: {input:?}"
            );
        }

        // Ordinary markup and prose are admitted: a rich tag, many tags with a
        // few attributes each, and a long text with no tag at all.
        let rich = "<a href=\"/p?q=1&amp;r=2\" class=\"btn btn-primary\" id=x title='a > b' \
                    data-x=1 data-y=2 aria-label=\"Open\" target=_blank rel=\"noopener noreferrer\">go</a>";
        let many_tags = "<span class=a id=b title=c>x</span>".repeat(200);
        let prose = format!("<p>{}</p>", "word ".repeat(3000));
        for (label, input) in [("rich", rich.to_string()), ("many tags", many_tags), ("prose", prose)] {
            let (_, walked, degraded) = detect_counted(&input, InspectionScope::Body);
            assert_ne!(walked, (0, 0), "{label}: parsed");
            assert!(!degraded, "{label}");
        }
    }

    /// B10 review F1: `</p>` and `</br>` build an element without a start tag
    /// (the tree builder inserts a `<p>`, and treats `</br>` as `<br>`). Since
    /// fix round 3 the parse-work meter charges those elements, so they no
    /// longer count toward the element cap, which declined ordinary articles;
    /// a `</p>` flood is still declined, by the end-tag cap, before parsing.
    #[test]
    fn element_creating_end_tags_are_metered() {
        let divs = "<div>".repeat(XSS_MAX_ELEMENTS - 1);
        for end in ["</p>", "</br>", "</P >", "</BR/>", "</p\t>", "</br\n>"] {
            // 255 `<div>` and two element-building end tags: 257 elements, all
            // parsed now.
            let input = format!("{divs}{end}{end}");
            let (_, walked, degraded) = detect_counted(&input, InspectionScope::Body);
            assert_ne!(walked, (0, 0), "{end:?}: parsed");
            assert!(!degraded, "{end:?}");
        }
        // 200 bare `</p>` build 200 `<p>`, each charged as an element and an
        // append.
        let (_, walked, degraded) = detect_counted(&"</p>".repeat(200), InspectionScope::Body);
        assert_ne!(walked, (0, 0), "200 </p>: parsed");
        assert!(!degraded, "200 </p>");
        let units = parse_work::take();
        assert!(
            units >= 400,
            "200 </p>: {units} units, the elements they build are charged"
        );
        // The reviewer's flood: 255 `<div>` and `</p>` to 16 KiB, 4 034 elements.
        let mut flood = divs;
        while flood.len() + 4 <= 16 * 1024 {
            flood.push_str("</p>");
        }
        let (_, walked, degraded) = detect_counted(&flood, InspectionScope::Body);
        assert_eq!(walked, (0, 0), "</p> flood: declined before parsing");
        assert!(degraded, "</p> flood");
    }

    /// B10 fix round 2 (review R1-1): an end tag that builds no element still
    /// buys tree-builder work. Each one walks the open elements, and a
    /// formatting one runs up to eight adoption-agency steps, each moving a
    /// formatting element past a special one. So end tags have a cap of their
    /// own, `XSS_MAX_ELEMENTS`: well-formed markup has at most one per
    /// element.
    #[test]
    fn end_tags_are_capped() {
        let fill_to = |mut s: String, unit: &str| {
            while s.len() + unit.len() <= 16 * 1024 {
                s.push_str(unit);
            }
            s
        };
        let mut adoption_walk = String::new();
        for i in 0..128 {
            let _ = write!(adoption_walk, "<b x={i:x}>");
        }
        adoption_walk.push_str(&"<div>".repeat(128));
        adoption_walk.push_str(&"</b>".repeat(2048));
        let mut admitted = Vec::new();
        for (label, input) in [
            ("128 <b x=i>, 128 <div>, 2 048 </b>", adoption_walk),
            ("255 <span>, then </x> to 16 KiB", fill_to("<span>".repeat(255), "</x>")),
            (
                "<svg> + 254 <g>, then </x> to 16 KiB",
                fill_to(format!("<svg>{}", "<g>".repeat(254)), "</x>"),
            ),
            ("257 </b>", "</b>".repeat(XSS_MAX_ELEMENTS + 1)),
            ("257 </X >", "</X >".repeat(XSS_MAX_ELEMENTS + 1)),
        ] {
            // Every shape is checked before the first failure is reported,
            // so a regression shows the walk work of each.
            let (found, walked, degraded) = detect_counted(&input, InspectionScope::Body);
            if found.is_some() || walked != (0, 0) || !degraded {
                admitted.push(format!("{label}: walked {walked:?}, degraded {degraded}"));
            }
        }
        assert_eq!(
            admitted,
            Vec::<String>::new(),
            "must be declined before parsing, degraded"
        );
        let payload = "<img src=x onerror=alert(document.cookie)>";
        for (label, input) in [
            (
                "255 closed <span> and a payload",
                format!("{}{payload}", "<span>x</span>".repeat(255)),
            ),
            ("256 </b>", "</b>".repeat(XSS_MAX_ELEMENTS)),
            (
                "comments, bogus and text end tags",
                format!("{}{payload}", "</ x></1></>a</ b>".repeat(2 * XSS_MAX_ELEMENTS)),
            ),
        ] {
            let (found, walked, degraded) = detect_counted(&input, InspectionScope::Body);
            assert_ne!(walked, (0, 0), "{label}: must be parsed");
            assert!(!degraded, "{label}");
            assert_eq!(found.is_some(), input.ends_with(payload), "{label}");
        }
    }

    /// `n` formatting elements `<b …>`, each with `k` shared attributes and a
    /// distinct `x`.
    fn formatting_run(n: usize, k: usize) -> String {
        (0..n).map(|i| fmt_tag("b", k, i)).collect()
    }

    /// B10 fix round 2, metered since round 3: every formatting end tag the
    /// tree builder cannot match runs the adoption agency, which clones
    /// formatting elements, each clone copying the element's attributes. The
    /// round-2 clone shapes are declined by the parse-work meter now,
    /// including the one at round 2's clone cap, and ordinary markup is
    /// parsed.
    #[test]
    fn adoption_agency_clones_are_metered() {
        let walk = |n: usize, k: usize, ends: usize| {
            format!(
                "{}{}{}",
                formatting_run(n, k),
                "<div>".repeat(255 - n),
                "</b>".repeat(ends)
            )
        };
        let mut admitted = Vec::new();
        for (label, input) in [
            ("32 <b> x 63 attributes, 223 <div>, 256 </b>", walk(32, 62, 256)),
            ("64 <b> x 31 attributes, 191 <div>, 256 </b>", walk(64, 30, 256)),
            ("8 <b> x 15 attributes, 247 <div>, 256 </b>", walk(8, 14, 256)),
            (
                "<body>, 32 <b> x 63 attributes, 222 <div>, 256 </b>",
                format!("<body>{}", walk(33, 62, 256)),
            ),
            ("32 <b> x 63 attributes, 223 <div>, 33 </b>", walk(32, 62, 33)),
            // At round 2's clone cap, which admitted them.
            ("32 <b> x 63 attributes, 223 <div>, 32 </b>", walk(32, 62, 32)),
            ("8 <b> x 8 attributes, 247 <div>, 227 </b>", walk(8, 7, 227)),
            ("128 <b x=i>, 127 <div>, 256 </b>", walk(128, 0, 256)),
        ] {
            let call = call(&input);
            if call.found.is_some() || !call.degraded || call.parses == 0 || call.spent > METER_BOUND {
                admitted.push(format!("{label}: {call:?}"));
            }
        }
        assert_eq!(
            admitted,
            Vec::<String>::new(),
            "must be declined by the meter, within its bound, and degraded"
        );

        let payload = "<img src=x onerror=id()>";
        let mut links = String::new();
        for i in 0..100 {
            let _ = write!(
                links,
                "<a href=/p/{i} class=l title=t{i} rel=nofollow target=_blank>post {i}</a> "
            );
        }
        for (label, input) in [
            ("100 links of 5 attributes, closed", format!("{links}{payload}")),
            ("255 flat <b>x</b>", format!("{}{payload}", "<b>x</b>".repeat(255))),
            // A non-formatting end tag runs no adoption agency.
            (
                "8 <b> x 8 attributes, 246 <div>, 256 </div>",
                format!(
                    "{}{}{}{payload}",
                    formatting_run(8, 7),
                    "<div>".repeat(246),
                    "</div>".repeat(256)
                ),
            ),
        ] {
            let call = call(&input);
            assert!(call.found.is_some() && !call.degraded, "{label}: {call:?}");
        }
    }

    // ── B10 fix round 3: the parse-work meter ─────────────────────────────────

    /// An inert handler: fires `xss.event_handler` wherever it is parsed.
    const PAYLOAD: &str = "<img src=x onerror=id()>";

    /// What one call may spend: the budget, plus the one token that crosses
    /// it, which cannot be interrupted (design section 3.4; the largest
    /// overshoot measured was 1 686 units).
    const METER_BOUND: u64 = XSS_MAX_PARSE_WORK + 4_096;

    /// One detector call on a fresh body-scope request.
    struct Call {
        found: Option<&'static str>,
        degraded: bool,
        /// Parse work the call spent, both parses.
        spent: u64,
        /// Creations of dynamic names, against [`XSS_MAX_NAME_CREATIONS`],
        /// both parses, at the end of the call.
        creations: u32,
        /// The creations in the busiest bucket of names, against
        /// [`XSS_MAX_NAME_CREATIONS_PER_NAME`].
        hottest: u32,
        /// `(creations, hottest)` as the gate's last check read them.
        checked: (u32, u32),
        /// Parses started: 0 when the pre-scan declined the view, 2 when the
        /// document reparse ran.
        parses: u64,
        /// `Lane2DetectorDegrade` events this detector recorded.
        declines: u64,
        /// What the call stashed for the token detector.
        contexts: Vec<String>,
    }

    /// The contexts are summarised: a view that was parsed when it should
    /// not have been can stash megabytes of them.
    impl std::fmt::Debug for Call {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            let first: Vec<String> = self
                .contexts
                .iter()
                .take(3)
                .map(|c| c.chars().take(24).collect())
                .collect();
            f.debug_struct("Call")
                .field("found", &self.found)
                .field("degraded", &self.degraded)
                .field("spent", &self.spent)
                .field("creations", &self.creations)
                .field("hottest", &self.hottest)
                .field("checked", &self.checked)
                .field("parses", &self.parses)
                .field("declines", &self.declines)
                .field("contexts", &(self.contexts.len(), first))
                .finish()
        }
    }

    fn call(text: &str) -> Call {
        let req = throwaway_req();
        let pctx = PreprocessCtx {
            scope: InspectionScope::Body,
            req: &req,
        };
        let mut st = ContentInspectionState::default();
        let _ = parse::hooks::take_parses();
        let _ = work::take_declines();
        parse_work::reset();
        let found = XssDomDetector::new()
            .detect(&view(text), &pctx, &mut st)
            .map(|f| f.rule_key);
        let [(creations, hottest), checked] = parse_work::take_creations();
        Call {
            found,
            degraded: st.is_degraded(),
            spent: parse_work::take(),
            creations,
            hottest,
            checked,
            parses: parse::hooks::take_parses(),
            declines: work::take_declines(),
            contexts: st.take_xss_js_contexts(),
        }
    }

    /// Declined by the meter in the fragment parse: the view passed the
    /// pre-scan, the parse ran out, nothing was found or stashed, the request
    /// is degraded and the decline counted once, and the work stayed within
    /// the bound.
    fn assert_declined_by_the_meter(label: &str, input: &str) {
        assert!(input.len() <= XSS_MAX_INPUT_BYTES, "{label}: within the byte cap");
        assert!(within_parse_caps(input), "{label}: within the pre-scan caps");
        let call = call(input);
        assert!(
            call.found.is_none()
                && call.degraded
                && call.declines == 1
                && call.parses == 1
                && call.contexts.is_empty()
                && call.spent > XSS_MAX_PARSE_WORK
                && call.spent <= METER_BOUND,
            "{label}: must be declined by the meter within {METER_BOUND} units, got {call:?}"
        );
    }

    /// `<{name} a0 … a{k-1} x={x}>`: `k + 1` attributes, distinct by `x`.
    fn fmt_tag(name: &str, k: usize, x: usize) -> String {
        let mut s = format!("<{name}");
        for a in 0..k {
            let _ = write!(s, " a{a:x}");
        }
        let _ = write!(s, " x={x:x}>");
        s
    }

    /// `open`, `f` formatting elements `<{name}>` of `k + 1` attributes, then
    /// `pop` `rounds` times. Each `pop` closes the element the formatting
    /// elements were opened in, and the text after it reconstructs every one
    /// of them, cloning its attributes.
    fn recon(open: &str, name: &str, f: usize, k: usize, pop: &str, rounds: usize) -> String {
        let mut s = String::from(open);
        for i in 0..f {
            s.push_str(&fmt_tag(name, k, i));
        }
        s.push_str(&pop.repeat(rounds));
        s
    }

    /// `units` times: a `<{tag}>` of `k + 1` attributes and `d` `<div>`.
    /// Every `<a>` or `<nobr>` after the first runs the adoption agency.
    fn misnested(tag: &str, units: usize, k: usize, d: usize) -> String {
        let mut s = String::new();
        for i in 0..units {
            s.push_str(&fmt_tag(tag, k, i));
            s.push_str(&"<div>".repeat(d));
        }
        s
    }

    /// `<{name}>` with `k` attributes of one or two characters and a
    /// distinct `x`: many attributes in few bytes.
    fn short_tag(name: &str, k: usize, x: usize) -> String {
        const ONE: &str = "abcdefghijklmnopqrstuvwyz0123456789!#$%()*+,-.:;?@[]^_{|}~";
        let mut s = format!("<{name}");
        for c in ONE.chars().take(k) {
            s.push(' ');
            s.push(c);
        }
        for i in ONE.len()..k {
            let _ = write!(s, " z{i:x}");
        }
        let _ = write!(s, " x={x:x}>");
        s
    }

    /// B10 review round 2, R2-1: after `<p>`, every `<p>x` closes the
    /// paragraph and its text reconstructs the 45 open formatting elements,
    /// cloning each with its 64 attributes. Within every pre-scan cap, it took
    /// 46 ms in one call at 12cd704. The meter declines it.
    #[test]
    fn reconstruction_after_p_is_declined() {
        let input = format!("{}{PAYLOAD}", recon("<p>", "b", 45, 63, "<p>x", 209));
        assert_declined_by_the_meter("<p> + 45 <b> x 64 + 209 <p>x", &input);
    }

    /// R2-1, the `</div>` form: each `</div>x` closes the block the
    /// formatting elements were opened in.
    #[test]
    fn reconstruction_after_div_end_tag_is_declined() {
        let input = format!("{}{PAYLOAD}", recon(&"<div>".repeat(210), "b", 45, 63, "</div>x", 210));
        assert_declined_by_the_meter("210 <div> + 45 <b> x 64 + 210 </div>x", &input);
    }

    /// R2-1 with `<body>`: at 12cd704 the document reparse doubled it to
    /// about 100 ms. The fragment parse and the reparse share one budget, so
    /// the fragment parse runs out and the reparse never starts.
    #[test]
    fn reconstruction_with_body_is_declined_in_one_budget() {
        for (label, input) in [
            (
                "<body> + <p> + 45 <b> x 64 + 208 <p>x",
                format!("<body>{}{PAYLOAD}", recon("<p>", "b", 45, 63, "<p>x", 208)),
            ),
            (
                "<body> + 209 <div> + 45 <b> x 64 + 209 </div>x",
                format!(
                    "<body>{}{PAYLOAD}",
                    recon(&"<div>".repeat(209), "b", 45, 63, "</div>x", 209)
                ),
            ),
        ] {
            assert_declined_by_the_meter(label, &input);
        }
    }

    /// The other ways to close the formatting elements' parent and
    /// reconstruct them, and the other formatting names.
    #[test]
    fn reconstruction_family_is_declined() {
        let mut shapes: Vec<(String, String)> = Vec::new();
        for (open, pop) in [
            ("<ul><li>", "<li>x"),
            ("<dl><dt>", "<dd>x"),
            ("<p>", "<li>x"),
            ("<p>", "<table>x"),
            ("<p>", "<h1>x"),
            ("<p>", "<button>x"),
            ("<select><option>", "<option>x"),
            ("<table><tr><td>", "<p>x"),
        ] {
            let rounds = XSS_MAX_ELEMENTS - 1 - 45 - open.matches('<').count();
            let input = format!("{}{PAYLOAD}", recon(open, "b", 45, 63, pop, rounds));
            shapes.push((format!("{open} + 45 <b> x 64 + {rounds} {pop}"), input));
        }
        for name in ["font", "strike", "code", "nobr"] {
            let input = format!("{}{PAYLOAD}", recon("<p>", name, 45, 63, "<p>x", 209));
            shapes.push((format!("<p> + 45 <{name}> x 64 + 209 <p>x"), input));
        }
        for (label, input) in &shapes {
            assert_declined_by_the_meter(label, input);
        }
    }

    /// The same groups as [`misnested`] with `<a>`, each closed at once, so
    /// no `<a>` finds one open: the same tags and attributes without the
    /// adoption agency. (`<nobr>` has no such control: the Noah's Ark gate
    /// charges it whether or not it is closed.)
    fn a_closed_at_once(units: usize, k: usize, d: usize) -> String {
        let mut s = String::new();
        for i in 0..units {
            s.push_str(&fmt_tag("a", k, i));
            s.push_str("</a>");
            s.push_str(&"<div>".repeat(d));
        }
        s
    }

    /// Misnested `<a>` at the start-tag cap: 28 groups of an `<a>` of 51
    /// attributes and 8 `<div>`. Every `<a>` after the first runs the
    /// adoption agency, and the fragment parse stays within the budget.
    /// (32 attributes until B10b: a clone now pays one unit per attribute in
    /// the sink, the token's other unit at the gate, so it takes more
    /// attributes to come as close to the budget.)
    fn misnested_a_at_the_cap() -> String {
        misnested("a", 28, 50, 8)
    }

    /// Round-2 review: an `<a>` or `<nobr>` start tag with one of its name
    /// already open runs the adoption agency, which clones elements without
    /// any end tag. The clones are charged as they are built: nested `<nobr>`
    /// is declined, and misnested `<a>` spends what the same `<a>` closed at
    /// once do not, over three fifths of the budget. Misnested `<a>` at
    /// the start-tag cap is parsed within the budget, at over nine tenths of
    /// it; with `<body>` its reparse is declined and the fragment's findings
    /// stand.
    #[test]
    fn adoption_agency_start_tags_are_metered() {
        assert_declined_by_the_meter(
            "28 x (<nobr> of 64 attributes + 8 <div>)",
            &format!("{}{PAYLOAD}", misnested("nobr", 28, 63, 8)),
        );
        assert_declined_by_the_meter(
            "<body> + 28 x (<nobr> of 64 attributes + 8 <div>)",
            &format!("<body>{}{PAYLOAD}", misnested("nobr", 28, 63, 8)),
        );

        let closed = call(&format!("{}{PAYLOAD}", a_closed_at_once(28, 50, 8)));
        let a = call(&format!("{}{PAYLOAD}", misnested_a_at_the_cap()));
        assert!(
            a.found == Some("xss.event_handler")
                && !a.degraded
                && a.parses == 1
                && a.spent > XSS_MAX_PARSE_WORK * 9 / 10
                && a.spent <= XSS_MAX_PARSE_WORK
                && a.spent.saturating_sub(closed.spent) > XSS_MAX_PARSE_WORK * 3 / 5,
            "28 x (<a> of 51 attributes + 8 <div>): parsed within the budget, the adoption \
             agency's clones most of it; got {a:?}, closed at once {closed:?}"
        );

        let body = call(&format!("<body>{}{PAYLOAD}", misnested_a_at_the_cap()));
        assert!(
            body.found == Some("xss.event_handler")
                && body.degraded
                && body.parses == 2
                && body.declines == 1
                && body.spent > XSS_MAX_PARSE_WORK
                && body.spent <= METER_BOUND,
            "<body> + misnested <a>: the fragment is parsed, the reparse declined, got {body:?}"
        );
    }

    /// Round-1 review: a formatting start tag is compared with every entry of
    /// the list of active formatting elements, cloning and sorting both
    /// attribute lists, before the tree builder builds anything the sink
    /// could charge. The gate charges those comparisons before they run.
    /// Ordinary formatting markup stays cheap: three identical entries is all
    /// the list keeps.
    #[test]
    fn noahs_ark_comparisons_are_charged_before_they_run() {
        let run: String = (0..45).map(|i| short_tag("b", 63, i)).collect();
        assert_declined_by_the_meter(
            "<p> + 45 <b> of 63 one- and two-letter attributes",
            &format!("<p>{run}{PAYLOAD}"),
        );

        let mut font = String::new();
        for i in 0..120 {
            let _ = write!(
                font,
                "<font face=\"Arial\" size=\"{}\" color=\"#{:06x}\">line</font> ",
                1 + i % 3,
                i * 977
            );
        }
        for (label, input, at_most) in [
            ("255 <b>x</b>", format!("{}{PAYLOAD}", "<b>x</b>".repeat(255)), 2_000),
            ("120 <font>, every style distinct", format!("{font}{PAYLOAD}"), 20_000),
        ] {
            let call = call(&input);
            assert!(
                call.found == Some("xss.event_handler") && !call.degraded && call.spent <= at_most,
                "{label}: parsed within {at_most} units, got {call:?}"
            );
        }
    }

    /// The gate keeps one pool across the formatting names, not one per name:
    /// a pool per name lets a view spread a long list of active formatting
    /// elements over twelve names cheaply, and one `<p>x` then reconstructs
    /// all of it in a single token, past the bound (30 208 units).
    #[test]
    fn formatting_entries_share_one_pool() {
        const NAMES: [&str; 12] = [
            "b", "big", "code", "em", "font", "i", "s", "small", "strike", "strong", "tt", "u",
        ];
        let mut input = String::from("<p>");
        for (i, name) in NAMES.iter().cycle().take(103).enumerate() {
            input.push_str(&short_tag(name, 58, i));
        }
        input.push_str("<p>x");
        assert_declined_by_the_meter("twelve names, 103 tags of 59 attributes + <p>x", &input);
    }

    /// Reconstruction clones attribute values: one formatting element with a
    /// 15 KiB value, reconstructed 252 times, copied 3.7 MB. Value bytes are
    /// charged.
    #[test]
    fn reconstructed_attribute_values_are_charged() {
        let tail = format!("{}{PAYLOAD}", "<p>x".repeat(252));
        for (open, name) in [
            ("<a href=\"javascript:", "<a href=\"javascript:…\">"),
            ("<b onclick=\"", "<b onclick=\"…\">"),
            ("<b title=\"", "<b title=\"…\">"),
        ] {
            let room = XSS_MAX_INPUT_BYTES - tail.len() - open.len() - 5;
            let input = format!("<p>{open}{}\">{tail}", "a".repeat(room));
            assert_declined_by_the_meter(&format!("<p>{name} of 15 KiB + 252 <p>x"), &input);
        }
    }

    /// `is_event_handler` searches `EVENT_HANDLERS` by bisection, which is
    /// only right while the list is sorted and has no duplicates.
    #[test]
    fn event_handler_list_is_sorted() {
        for pair in EVENT_HANDLERS.windows(2) {
            let [a, b] = pair else {
                panic!("windows(2) yields pairs");
            };
            assert!(a < b, "{a:?} must sort before {b:?}, once");
        }
        for name in EVENT_HANDLERS {
            assert!(is_event_handler(name), "{name}");
        }
    }

    /// The detector's walk looks up every `on…` attribute of every element,
    /// so reconstructed formatting elements of 64 `onz…` attributes cost
    /// the walk as much as the parse. The meter's unit includes the walk.
    #[test]
    fn handler_walk_shape_is_declined() {
        let mut input = String::from("<p>");
        for i in 0..30 {
            let mut tag = String::from("<b");
            for a in 0..63 {
                let _ = write!(tag, " onz{a:x}");
            }
            let _ = write!(tag, " x={i:x}>");
            input.push_str(&tag);
        }
        input.push_str(&"<p>x".repeat(224));
        input.push_str(PAYLOAD);
        assert_declined_by_the_meter("<p> + 30 <b> of 64 onz… + 224 <p>x", &input);
    }

    /// Every NUL in the data state is a tokenizer error and a tree-builder
    /// error, and neither builds anything. Parse errors are charged.
    #[test]
    fn parse_errors_are_charged() {
        let input = format!("<a>{}", "\0".repeat(XSS_MAX_INPUT_BYTES - 3));
        assert_declined_by_the_meter("<a> + 16 KiB of NUL", &input);
    }

    /// Once the meter is spent, the gate forwards nothing more, suspends the
    /// tokenizer at the next tag, and the driver drops the parse without
    /// ending it, from every tokenizer state: inside rawtext, RCDATA, script
    /// data, plaintext, a comment, CDATA, and a tag cut off by the end of the
    /// input.
    #[test]
    fn exhausted_parse_stops_at_the_next_tag_and_never_ends() {
        const NULS: usize = 100;
        let nul = "\0".repeat(NULS);
        let tail = "<i>y</i>".repeat(40);
        let inputs = [
            format!("<script>{nul}</script>{tail}"),
            format!("<textarea>{nul}</textarea>{tail}"),
            format!("<title>{nul}</title>{tail}"),
            format!("<style>{nul}</style>{tail}"),
            format!("<xmp>{nul}</xmp>{tail}"),
            format!("<plaintext>{nul}{tail}"),
            format!("<noscript>{nul}</noscript>{tail}"),
            format!("<iframe>{nul}</iframe>{tail}"),
            format!("<!--{nul}-->{tail}"),
            format!("<svg><![CDATA[{nul}]]></svg>{tail}"),
            format!("{tail}<div class=\"{nul}"),
            format!("<p><div class=\"{nul}"),
        ];
        let _ = parse::hooks::take_tokens_after_exhaustion();
        let _ = parse::hooks::take_ends();
        for input in &inputs {
            for kind in [ParseKind::Fragment, ParseKind::Document] {
                for budget in 1..=64 {
                    let meter = ParseMeter::new(budget, u32::MAX, u32::MAX);
                    let parsed = parse_bounded(input, kind, &meter);
                    let (tags, others) = parse::hooks::take_tokens_after_exhaustion();
                    let ends = parse::hooks::take_ends();
                    let at = format!("{kind:?} at {budget} units: {input:?}");
                    assert!(parsed.is_none() && meter.exhausted(), "declined: {at}");
                    assert_eq!(ends, 0, "never ended: {at}");
                    assert!(tags <= 1, "{tags} tags after the meter ran out: {at}");
                    assert!(
                        others <= 2 * count(NULS) + 8,
                        "{others} other tokens after the meter ran out: {at}"
                    );
                }
                // Control: the same input, unmetered, is parsed and ended.
                let meter = ParseMeter::new(u64::MAX, u32::MAX, u32::MAX);
                assert!(parse_bounded(input, kind, &meter).is_some(), "{kind:?}: {input:?}");
                assert_eq!(parse::hooks::take_ends(), 1, "{kind:?}: {input:?}");
                assert_eq!(parse::hooks::take_tokens_after_exhaustion(), (0, 0));
            }
        }
    }

    /// A seeded xorshift generator, for the differential below.
    struct Rng(u64);

    impl Rng {
        const fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: usize) -> usize {
            usize::try_from(self.next() % count(n)).expect("below n")
        }

        fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
            from.get(self.below(from.len())).copied().unwrap_or_default()
        }
    }

    /// A random fragment of up to `max` bytes: tree-builder pieces from
    /// every insertion mode, and formatting tags with up to 3 attributes, or
    /// up to 63 when `heavy`, some of them `on…` and some with values.
    fn random_fragment(rng: &mut Rng, max: usize, heavy: bool) -> String {
        const PIECES: &[&str] = &[
            "<p>",
            "x",
            "<p>x",
            "</div>x",
            "<div>",
            "</div>",
            "<li>x",
            "<ul>",
            "<dd>x",
            "<dt>",
            "<table>",
            "<tr>",
            "<td>",
            "</td>",
            "</table>",
            "<b>",
            "</b>",
            "<i>",
            "</i>",
            "<a>",
            "</a>",
            "<nobr>",
            "</nobr>",
            "<svg>",
            "<math>",
            "<mi>",
            "<foreignObject>",
            "</svg>",
            "<template>",
            "</template>",
            "<select>",
            "<option>",
            "<frameset>",
            "<body>",
            "<html>",
            "<!--c-->",
            "<![CDATA[x]]>",
            "<script>x</script>",
            "<textarea>x</textarea>",
            "<style>",
            "</style>",
            "<button>",
            "<h1>",
            "</h1>",
            "<form>",
            "</form>",
            "<object>",
            "<marquee>",
            "</p>",
            "</br>",
            "<br>",
            "<img>",
            "\r\n",
            "&amp;",
            "&#0;",
            "\0",
            " ",
            "<plaintext>",
            "<frame>",
            "<caption>",
            "<col>",
            "<colgroup>",
            "<tbody>",
            "<head>",
            "</head>",
            "<title>",
            "<noscript>",
            "<iframe>",
            "<applet>",
            "<input>",
            "<keygen>",
            "<hr>",
            "<pre>\n",
            "<listing>",
            "<image>",
            "<isindex>",
            "<rb>",
            "<rt>",
            "<ruby>",
            "<math><annotation-xml encoding=text/html>",
            "<svg><desc>",
            "<x y=1>",
            "</x>",
            "<selectedcontent>",
            "<search>",
        ];
        const FORMATTING: &[&str] = &[
            "b", "i", "a", "nobr", "font", "u", "s", "em", "strong", "code", "tt", "big", "small", "strike",
        ];
        let mut s = String::new();
        let target = 1 + rng.below(max);
        while s.len() < target {
            let r = rng.below(10);
            if r < 3 || (heavy && r < 6) {
                let name = rng.pick(FORMATTING);
                let k = rng.below(if heavy { 64 } else { 4 });
                let prefix = if rng.below(4) == 0 { "on" } else { "a" };
                let value = if rng.below(5) == 0 {
                    "x".repeat(rng.below(200))
                } else {
                    String::new()
                };
                let _ = write!(s, "<{name}");
                for a in 0..k {
                    if value.is_empty() {
                        let _ = write!(s, " {prefix}{a:x}");
                    } else {
                        let _ = write!(s, " {prefix}{a:x}={value}");
                    }
                }
                let _ = write!(s, " x={:x}>", rng.below(1 << 16));
            } else {
                s.push_str(rng.pick(PIECES));
            }
        }
        s
    }

    /// The benign views of the design's corpus (section 4.2), each of which
    /// the meter must admit with room to spare. `true` marks the synthetic
    /// one, the largest benign-shaped view found.
    fn benign_corpus() -> Vec<(&'static str, String, bool)> {
        let mut v = Vec::new();
        let mut article = String::new();
        for i in 0..31 {
            let _ = write!(
                article,
                "<h2 id=\"s{i}\">Section {i}</h2><p>Lorem ipsum <a href=\"/p/{i}\">dolor</a> sit <b>amet</b>, \
                 consectetur <i>adipiscing</i> elit.</p><ul><li>one</li><li>two</li></ul>"
            );
        }
        v.push(("article, 31 sections", article, false));
        let mut forum = String::new();
        for i in 0..40 {
            let _ = write!(
                forum,
                "<blockquote class=\"q\"><p><b>user{i}</b> wrote:</p><p>quoted <i>text</i></p></blockquote>\
                 <p>reply {i}</p>"
            );
        }
        v.push(("forum, 40 quotes", forum, false));
        let mut links = String::new();
        for i in 0..90 {
            let _ = write!(
                links,
                "<a href=\"https://example.invalid/p/{i}\" class=\"lnk\" id=\"l{i}\" title=\"T{i}\" \
                 rel=\"noopener\" target=\"_blank\" data-x=\"{i}\" aria-label=\"L{i}\" style=\"color:red\" \
                 tabindex=\"0\">link</a><br>"
            );
        }
        v.push(("90 links of 10 attributes", links, false));
        let mut links = String::new();
        for i in 0..200 {
            let _ = write!(links, "<a href=\"/p/{i}\" title=\"t{i}\">post {i}</a> ");
        }
        v.push(("200 links of 2 attributes", links, false));
        let mut items = String::from("<ul class=\"products\">");
        for i in 0..60 {
            let _ = write!(
                items,
                "<li><a href=\"https://example.invalid/item/{i}\" class=\"item-link\" data-id=\"{i}\">Item {i}</a> \
                 <span class=\"price\">$1{i}.99</span> <em>new</em></li>"
            );
        }
        items.push_str("</ul>");
        v.push(("product list, 60 items", items, false));
        let mut inline = String::from(
            "<a href=\"/x\" class=c id=i title=t rel=r target=_blank data-a=1 data-b=2 aria-label=l>l</a>",
        );
        for (i, t) in ["b", "i", "em", "strong", "u"].iter().cycle().take(200).enumerate() {
            let _ = write!(inline, "<{t}>w{i}</{t}> ");
        }
        v.push(("200 inline runs + one link of 9 attributes", inline, false));
        let mut sloppy = String::from("<p><b>Note:</b> <i><b>unclosed");
        for i in 0..120 {
            let _ = write!(sloppy, "<p>Paragraph {i} text goes here.");
        }
        v.push(("sloppy CMS, 2 unclosed formatting tags + 120 <p>", sloppy, false));
        let mut email = String::from(
            "<font face=\"Arial\" size=\"2\" color=\"#333333\"><b class=x><i class=y><u><span style=\"x\">\
             <strong id=z>",
        );
        for i in 0..120 {
            let _ = write!(email, "<p>Line {i} of the old newsletter");
        }
        v.push(("sloppy email, 5 unclosed formatting tags + 120 <p>", email, false));
        let mut table = String::from(
            "<table class=\"t\" border=\"1\"><thead><tr><th>A</th><th>B</th><th>C</th></tr></thead><tbody>",
        );
        for r in 0..20 {
            table.push_str("<tr>");
            for c in 0..4 {
                let _ = write!(table, "<td class=\"c{c}\">cell {r}.{c} <a href=\"/r/{r}\">l</a></td>");
            }
            table.push_str("</tr>");
        }
        table.push_str("</tbody></table>");
        v.push(("table 20 x 4 with links", table, false));
        let mut document = String::from(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Newsletter</title>\
             <style>td{font:12px Arial}</style></head><body style=\"margin:0;padding:0\" bgcolor=\"#ffffff\">\
             <table width=\"600\" cellpadding=\"0\" cellspacing=\"0\" align=\"center\">",
        );
        for r in 0..30 {
            let _ = write!(
                document,
                "<tr><td style=\"padding:8px\"><font face=\"Arial\" size=\"2\">Item {r} \
                 <a href=\"https://example.invalid/i/{r}\">more</a></font></td></tr>"
            );
        }
        document.push_str("</table></body></html>");
        v.push(("email document, with the <body> reparse", document, false));
        let mut svg = String::new();
        for i in 0..60 {
            let _ = write!(
                svg,
                "<svg viewBox=\"0 0 24 24\" width=\"24\" height=\"24\"><path d=\"M12 2L2 7l10 5 10-5-10-5zm0 \
                 {i}l-10 5 10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5\"/></svg>"
            );
        }
        v.push(("60 inline SVG icons", svg, false));
        v.push((
            "inline data: image",
            format!(
                "<p>Pasted image:</p><img alt=\"x\" src=\"data:image/png;base64,{}\">",
                "QUFB".repeat(3500)
            ),
            false,
        ));
        let mut styled = String::new();
        for i in 0..6 {
            let _ = write!(
                styled,
                "<div class=\"w{i}\" style=\"{}\">block</div>",
                "color:#123456;margin:1px 2px;".repeat(80)
            );
        }
        v.push(("6 <div> with a 2.4 KiB style", styled, false));
        let mut code = String::from("<pre><code>");
        for i in 0..250 {
            let _ = writeln!(code, "<span class=\"tok-k\" data-l=\"{i}\">fn</span> x{i}();");
        }
        code.push_str("</code></pre>");
        v.push(("syntax highlighting, 250 spans", code, false));
        v.push(("nested lists, 60 deep", "<ul><li>item".repeat(60), false));
        v.push((
            "small HTML in JSON",
            "<p>Hello <b>world</b>, see <a href=\"https://example.invalid/\">my site</a></p>".to_string(),
            false,
        ));
        let mut rich = String::new();
        for i in 0..85 {
            let _ = write!(rich, "<b>bold {i}</b> <i>it</i> <code class=\"lang-rs\">x</code> ");
        }
        v.push(("rich text, 255 closed <b> / <i> / <code>", rich, false));
        v.push(("255 nested <div>", "<div>".repeat(255), false));
        v.extend(dynamic_name_corpus());
        let mut font = String::new();
        for i in 0..120 {
            let _ = write!(
                font,
                "<font face=\"Arial\" size=\"{}\" color=\"#{:06x}\">line</font> ",
                1 + i % 3,
                i * 977
            );
        }
        v.push(("synthetic: 120 <font>, every style distinct", font, true));
        v
    }

    /// The benign shapes with uncommon names of the B10b design (section 6,
    /// B1 to B6): `data-*` attributes longer than seven bytes, custom
    /// elements and framework attributes, each a dynamic name every time the
    /// tokenizer reads it.
    fn dynamic_name_corpus() -> Vec<(&'static str, String, bool)> {
        let mut v = Vec::new();
        let mut gallery = String::from("<div class=\"gallery\">");
        for i in 0..60 {
            let _ = write!(
                gallery,
                "<img src=\"/img/blank.gif\" alt=\"Photo {i}\" data-src=\"https://cdn.example.invalid/p/{i}.jpg\" \
                 data-srcset=\"https://cdn.example.invalid/p/{i}-2x.jpg 2x\" loading=\"lazy\">"
            );
        }
        gallery.push_str("</div>");
        v.push((
            "B1 lazy gallery, 60 <img> with data-src and data-srcset",
            gallery,
            false,
        ));
        let mut grid = String::from("<ul class=\"grid\">");
        for i in 0..60 {
            let _ = write!(
                grid,
                "<li class=\"product\" data-product-id=\"{i}\" data-price=\"1{i}.99\" data-category=\"tools\">\
                 <a href=\"/p/{i}\">Product {i}</a></li>"
            );
        }
        grid.push_str("</ul>");
        v.push(("B2 product grid, 60 <li> of 3 data-* attributes", grid.clone(), false));
        let mut page = String::from(
            "<body class=\"bg-light\"><nav class=\"navbar\" aria-label=\"Main navigation\">\
             <button class=\"navbar-toggler\" type=\"button\" data-bs-toggle=\"collapse\" data-bs-target=\"#nav\" \
             aria-controls=\"nav\" aria-expanded=\"false\" aria-label=\"Toggle navigation\">\
             <span class=\"navbar-toggler-icon\"></span></button><div class=\"collapse\" id=\"nav\"><ul class=\"navbar-nav\">",
        );
        for d in 0..3 {
            let _ = write!(
                page,
                "<li class=\"nav-item dropdown\"><a class=\"nav-link dropdown-toggle\" href=\"#\" role=\"button\" \
                 data-bs-toggle=\"dropdown\" aria-expanded=\"false\">Menu {d}</a><ul class=\"dropdown-menu\">"
            );
            for j in 0..4 {
                let _ = write!(
                    page,
                    "<li><a class=\"dropdown-item\" href=\"/m/{d}/{j}\">Item {j}</a></li>"
                );
            }
            page.push_str("</ul></li>");
        }
        page.push_str(
            "</ul></div></nav><button type=\"button\" class=\"btn\" data-bs-toggle=\"modal\" data-bs-target=\"#dlg\">\
             Open</button><div class=\"modal fade\" id=\"dlg\" tabindex=\"-1\" aria-labelledby=\"dlg-title\" \
             aria-hidden=\"true\"><div class=\"modal-dialog\"><div class=\"modal-content\"><div class=\"modal-header\">\
             <h5 class=\"modal-title\" id=\"dlg-title\">Title</h5><button type=\"button\" class=\"btn-close\" \
             data-bs-dismiss=\"modal\" aria-label=\"Close\"></button></div><div class=\"modal-body\">Body</div>\
             <div class=\"modal-footer\"><button type=\"button\" class=\"btn\" data-bs-dismiss=\"modal\">Close</button>\
             </div></div></div></div>",
        );
        v.push(("B3 component page in <body>: navbar, 3 dropdowns, a modal", page, false));
        let mut ionic = String::from("<ion-list>");
        for i in 0..40 {
            let _ = write!(
                ionic,
                "<ion-item button detail=\"false\"><ion-label>Item {i}</ion-label></ion-item>"
            );
        }
        ionic.push_str("</ion-list>");
        v.push(("B4 web components, 40 <ion-item> with <ion-label>", ionic, false));
        let mut template = String::from("<div id=\"app\">");
        for i in 0..80 {
            let _ = match i % 4 {
                0 => write!(
                    template,
                    "<button v-on:click=\"pick({i})\" v-bind:class=\"c{i}\">A{i}</button>"
                ),
                1 => write!(template, "<a routerlink=\"/item/{i}\">B{i}</a>"),
                2 => write!(template, "<li ng-click=\"open({i})\" ng-class=\"c{i}\">C{i}</li>"),
                _ => write!(template, "<span ng-click=\"go({i})\">D{i}</span>"),
            };
        }
        template.push_str("</div>");
        v.push((
            "B5 framework template, 80 elements with v-on / ng-click / routerlink",
            template,
            false,
        ));
        v.push((
            "B6 the B2 product grid as a whole document, both parses",
            format!(
                "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Shop</title></head>\
                 <body>{grid}</body></html>"
            ),
            false,
        ));
        v
    }

    /// Ordinary markup is parsed, with room to spare: every view of the
    /// design's benign corpus, with a handler appended, is detected and not
    /// degraded, and spends at most a quarter of the budget, the synthetic
    /// all-distinct `<font>` email at most three quarters. Before fix round 3
    /// the article and the forum were declined, because their `</p>` counted
    /// as elements. Every view causes at most two thirds of
    /// [`XSS_MAX_NAME_CREATIONS`] creations of dynamic names, and at most two
    /// thirds of [`XSS_MAX_NAME_CREATIONS_PER_NAME`] in one bucket of names
    /// (B10b design, Addendum 1, A1.9.7: each cap is at least one and a half
    /// times the largest benign view). The buckets come from the process's
    /// random key, so two of a view's names may share one and add up; the
    /// test then allows the whole per-name cap and names them if it fails.
    #[test]
    fn benign_markup_is_parsed_with_margin() {
        let mut failures = Vec::new();
        for (label, markup, synthetic) in benign_corpus() {
            let input = format!("{markup}{PAYLOAD}");
            let at_most = if synthetic {
                XSS_MAX_PARSE_WORK * 3 / 4
            } else {
                XSS_MAX_PARSE_WORK / 4
            };
            let (call, _, names) = recorded_call(&input);
            let shared = names_sharing_a_bucket(&names);
            let hottest_at_most = if shared.is_empty() {
                XSS_MAX_NAME_CREATIONS_PER_NAME * 2 / 3
            } else {
                XSS_MAX_NAME_CREATIONS_PER_NAME
            };
            if call.found != Some("xss.event_handler")
                || call.degraded
                || call.spent > at_most
                || call.creations > XSS_MAX_NAME_CREATIONS * 2 / 3
                || call.hottest > hottest_at_most
            {
                failures.push(format!(
                    "{label} (at most {at_most}, names sharing a bucket {shared:?}): {call:?}"
                ));
            }
        }
        assert_eq!(failures, Vec::<String>::new());
    }

    /// The bounded parse is scraper's parse: with no limit it builds the
    /// tree `Html::parse_fragment` and `Html::parse_document` build, for 2 000
    /// seeded random fragments, the benign corpus and every attack shape in
    /// this module; with a small limit it builds the same tree or none.
    #[test]
    fn bounded_parse_matches_scraper() {
        let mut corpus: Vec<String> = benign_corpus().into_iter().map(|(_, s, _)| s).collect();
        corpus.extend([
            recon("<p>", "b", 45, 63, "<p>x", 210),
            recon(&"<div>".repeat(211), "b", 45, 63, "</div>x", 211),
            format!("<body>{}", recon("<p>", "b", 64, 30, "<p>x", 190)),
            recon("<select><option>", "b", 45, 63, "<option>x", 208),
            recon("<table><tr><td>", "font", 45, 63, "<p>x", 207),
            misnested("a", 28, 63, 8),
            format!("<body>{}", misnested("a", 28, 63, 8)),
            misnested("nobr", 28, 63, 8),
            format!("<p>{}", (0..45).map(|i| short_tag("b", 63, i)).collect::<String>()),
            format!("<a>{}", "\0".repeat(2_000)),
            format!("<p><a href=\"javascript:{}\">{}", "a".repeat(4_000), "<p>x".repeat(60)),
            format!("<a {}>", "\"".repeat(4_000)),
        ]);
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        for i in 0..2_000 {
            corpus.push(random_fragment(
                &mut rng,
                if i % 3 == 0 { 4096 } else { 400 },
                i % 5 == 0,
            ));
        }
        let mut mismatches = Vec::new();
        let mut declined = 0u32;
        for (i, input) in corpus.iter().enumerate() {
            for kind in [ParseKind::Fragment, ParseKind::Document] {
                let reference = match kind {
                    ParseKind::Fragment => Html::parse_fragment(input),
                    ParseKind::Document => Html::parse_document(input),
                };
                let same = |html: &Html| {
                    html.tree == reference.tree
                        && html.quirks_mode == reference.quirks_mode
                        && html.html() == reference.html()
                };
                if !parse_bounded(input, kind, &ParseMeter::new(u64::MAX, u32::MAX, u32::MAX)).is_some_and(|h| same(&h))
                {
                    mismatches.push(format!("#{i} {kind:?} unlimited"));
                }
                match parse_bounded(
                    input,
                    kind,
                    &ParseMeter::new(2_000, XSS_MAX_NAME_CREATIONS, XSS_MAX_NAME_CREATIONS_PER_NAME),
                ) {
                    None => declined += 1,
                    Some(h) if same(&h) => {}
                    Some(_) => mismatches.push(format!("#{i} {kind:?} at 2 000 units")),
                }
            }
        }
        assert_eq!(mismatches, Vec::<String>::new(), "{} inputs", corpus.len());
        assert!(declined > 0, "the small limit declined some inputs");
    }

    /// `count` distinct attribute names in descending byte order: the two- and
    /// three-character strings over an alphabet the tokenizer reads as names.
    fn descending_names(count: usize) -> Vec<String> {
        let alphabet: Vec<char> = "abcdefghijklmnopqrstuvwxyz0123456789-_.:@!#$%^*()+[]{}|~;,?`"
            .chars()
            .collect();
        let mut names: Vec<String> = Vec::new();
        for a in &alphabet {
            for b in &alphabet {
                names.push(format!("{a}{b}"));
            }
        }
        'three: for a in &alphabet {
            for b in &alphabet {
                for c in &alphabet {
                    if names.len() >= count {
                        break 'three;
                    }
                    names.push(format!("{a}{b}{c}"));
                }
            }
        }
        names.truncate(count);
        names.sort();
        names.reverse();
        names
    }

    /// `prefix`, then `<{host}` with 64 of `names` per tag. The tree builder
    /// adds every tag's names to the one `html` element (in the document
    /// reparse, `body` to the body element), and scraper inserts each into
    /// the element's sorted attributes: for descending names, at the front.
    fn host_attrs(host: &str, prefix: &str, names: &[String]) -> String {
        let mut s = String::from(prefix);
        for tag in names.chunks(64) {
            let _ = write!(s, "<{host}");
            for name in tag {
                let _ = write!(s, " {name}");
            }
            s.push('>');
        }
        s
    }

    /// B10 review R3-1: the attributes repeated `<html>` tags add to the root
    /// element are charged by the attributes it already holds. At 0663571 they
    /// were charged flat: 76 `<html>` tags of 64 new names were admitted at
    /// 10 059 units and took about 18 ms.
    #[test]
    fn attributes_added_to_the_root_are_charged_by_what_it_holds() {
        let names = descending_names(76 * 64);
        let html = host_attrs("html", "", &names);
        assert_eq!(html.len(), 16_312, "the review's input");
        assert_declined_by_the_meter("<html> x 76 of 64 new names, descending", &html);
        assert_declined_by_the_meter("the same after <p>x", &host_attrs("html", "<p>x", &names));
        assert_declined_by_the_meter(
            "<html> x 41, the 8 KiB header form",
            &host_attrs("html", "", &descending_names(41 * 64)),
        );
        let ascending: Vec<String> = names.iter().rev().cloned().collect();
        assert_declined_by_the_meter(
            "the same names ascending: charged by count, not position",
            &host_attrs("html", "", &ascending),
        );
    }

    /// B10 review R3-1, in the document reparse: a body context ignores
    /// `<body>` in the fragment parse, and the reparse adds every tag's names
    /// to the body element. At 0663571 the 76-tag form was admitted at 5 125
    /// units and took about 10 ms in the reparse alone. A page's own few
    /// attributes stay cheap.
    #[test]
    fn attributes_added_to_the_body_in_the_reparse_are_charged_by_what_it_holds() {
        let names = descending_names(76 * 64);
        let body = call(&host_attrs("body", "x", &names));
        assert!(
            body.degraded
                && body.parses == 2
                && body.declines == 1
                && body.spent > XSS_MAX_PARSE_WORK
                && body.spent <= METER_BOUND,
            "<body> x 76: the reparse is declined within the bound: {body:?}"
        );
        // An element that holds a few attributes and gains a few stays cheap.
        let page = call("<html lang=en><body class=a><html lang=de dir=ltr><body class=b id=main><p>x");
        assert!(!page.degraded && page.declines == 0 && page.spent < 64, "{page:?}");
    }

    /// B10 Addendum 1, A1.8: an attribute costs about two units of work, in
    /// the tokenizer's duplicate check, interning its name and scraper's
    /// sorted insert or search. Charged at one, 56 `<html>` tags of 64 names
    /// the root already holds and then 18 Noah's Ark tags were admitted at
    /// 23 629 units over both parses and took 4.1 ms: the held-name tags fill
    /// the view at few units per byte, Noah's Ark the rest of the budget at
    /// many. At two units per attribute the reparse runs out. The held-name
    /// tags alone stay parsed: the view's bytes bound them.
    #[test]
    fn attribute_heavy_tags_mixed_with_noahs_ark_are_declined() {
        let pool = descending_names(256 * 64);
        let held: Vec<String> = pool.iter().take(64).cycle().take(56 * 64).cloned().collect();
        let noah: String = (0..18).map(|i| fmt_tag("b", 62, i)).collect();
        let mix = call(&format!("{}{noah}", host_attrs("html", "", &held)));
        assert!(
            mix.degraded
                && mix.parses == 2
                && mix.declines == 1
                && mix.spent > XSS_MAX_PARSE_WORK
                && mix.spent <= METER_BOUND,
            "56 held-name <html> + 18 Noah's Ark: the reparse is declined within the bound: {mix:?}"
        );
        let alone = call(&host_attrs("html", "", &held));
        assert!(
            !alone.degraded && alone.declines == 0,
            "the held-name tags alone: {alone:?}"
        );
    }

    /// The reparse spends what the fragment parse left. When it runs out, the
    /// fragment's findings and the contexts it stashed stand, and the request
    /// is degraded. The fragment parse alone is admitted and spends over half
    /// the budget, so the reparse of the same markup cannot fit in the rest.
    #[test]
    fn reparse_decline_keeps_fragment_findings() {
        let alone = call(&format!("{PAYLOAD}{}", misnested_a_at_the_cap()));
        assert!(
            !alone.degraded && alone.parses == 1 && alone.spent > XSS_MAX_PARSE_WORK / 2,
            "the fragment alone is admitted and spends over half the budget: {alone:?}"
        );
        let call = call(&format!("{PAYLOAD}<body>{}", misnested_a_at_the_cap()));
        assert_eq!(call.found, Some("xss.event_handler"), "{call:?}");
        assert!(call.contexts.iter().any(|c| c == "id()"), "{call:?}");
        assert!(
            call.degraded && call.parses == 2 && call.declines == 1 && call.spent <= METER_BOUND,
            "the reparse is declined and the request degraded: {call:?}"
        );
    }

    /// B10 review F3: a view the pre-scan declines has no Lane 2 XSS coverage
    /// at all (the token detector only reads what this detector stashes), and
    /// padding the browser never renders is enough to trigger it. The decline
    /// must therefore degrade the request, like a field over its byte cap.
    #[test]
    fn a_declined_view_degrades_the_request() {
        let payload = "<img src=x onerror=alert(document.cookie)>";
        let pad = "<a".repeat(XSS_MAX_ELEMENTS + 1);
        for (label, input) in [
            (
                "257 real <a> first",
                format!("{}{payload}", "<a>".repeat(XSS_MAX_ELEMENTS + 1)),
            ),
            ("257 '<a' in a comment", format!("<!--{pad}-->{payload}")),
            (
                "257 '<a' in an attribute value",
                format!("<img title=\"{pad}\" src=x onerror=alert(document.cookie)>"),
            ),
        ] {
            let (found, walked, degraded) = detect_counted(&input, InspectionScope::Body);
            assert!(found.is_none() && walked == (0, 0), "{label}: declined");
            assert!(degraded, "{label}: the decline is visible on the request");
        }
        // Declined by the parse-work meter (B10 fix round 3): the same
        // degrade, the same counter, and nothing for the token detector.
        let req = throwaway_req();
        let pctx = PreprocessCtx {
            scope: InspectionScope::Body,
            req: &req,
        };
        let mut st = ContentInspectionState::default();
        let _ = work::take_declines();
        let metered = format!("{}{payload}", recon("<p>", "b", 45, 63, "<p>x", 209));
        assert!(XssDomDetector::new().detect(&view(&metered), &pctx, &mut st).is_none());
        assert!(st.is_degraded(), "a meter decline is visible on the request");
        assert_eq!(work::take_declines(), 1, "and counted once as input_cap");
        assert!(
            st.take_xss_js_contexts().is_empty(),
            "nothing reaches the token detector"
        );
        // Control: the payload alone fires and degrades nothing.
        let (found, _, degraded) = detect_counted(payload, InspectionScope::Body);
        assert_eq!(found.map(|f| f.rule_key), Some("xss.event_handler"));
        assert!(!degraded);
    }

    /// The pre-order walk visits every element of the arena exactly once,
    /// including a subtree the tree builder detached (a `<body>` that a
    /// `<frameset>` replaced), as the arena iteration it replaced did.
    #[test]
    fn walk_visits_every_arena_element_once() {
        for input in [
            "<p>Hello <b>world</b></p>",
            "<div onclick=x()></div><frameset onload=y()>",
            "<table><a href=javascript:x><img onerror=y></table>",
            "<b><p>x</b>y</p>",
            "<template><div><template><img onerror=x></template></div></template><svg onload=y>",
        ] {
            for html in [Html::parse_fragment(input), Html::parse_document(input)] {
                let arena = count(html.tree.nodes().filter(|n| n.value().is_element()).count());
                let _ = work::take();
                let mut js = Vec::new();
                let _ = XssDomDetector::scan_fragment(&html, &RuleToggles::default(), &mut js);
                let (_, elements) = work::take();
                assert_eq!(elements, arena, "every element walked once: {input:?}");
            }
        }
        // Nested templates: the inner template's content stays inert after the
        // inner one closes, and the walk leaves the outer one correctly.
        assert!(fire("<template><div><template><img onerror=x></template><img onerror=y></div></template>").is_none());
        assert_eq!(
            fire("<template><img onerror=x></template><svg onload=y>")
                .expect("content after a closed template fires")
                .rule_key,
            "xss.svg_onload"
        );
    }

    #[test]
    fn oversized_input_is_declined_by_byte_backstop() {
        // Over the per-parse byte cap → declined (no signal), even though it
        // contains a real script tag. Fail-open: no parse is attempted.
        let big = format!("<script>{}</script>", "a".repeat(XSS_MAX_INPUT_BYTES));
        assert!(big.len() > XSS_MAX_INPUT_BYTES);
        assert!(fire(&big).is_none(), "over-length input must be declined");
    }

    #[test]
    fn html_parse_budget_exhaustion_stops_parsing() {
        let det = XssDomDetector::new();
        let req = throwaway_req();
        let pctx = PreprocessCtx {
            scope: InspectionScope::Body,
            req: &req,
        };
        let mut st = ContentInspectionState::new(Budget {
            max_html_parse_attempts_per_request: 1,
            ..Budget::default()
        });
        // First parse spends the single attempt and hits.
        assert!(det.detect(&view("<script>x</script>"), &pctx, &mut st).is_some());
        assert!(!st.is_degraded());
        // The next parse cannot take an attempt → no signal, request degraded.
        assert!(det.detect(&view("<svg onload=x>"), &pctx, &mut st).is_none());
        assert!(st.is_degraded());
    }

    #[test]
    fn malformed_input_is_fail_safe_not_a_panic() {
        // Broken / truncated markup must never panic and must not spuriously fire.
        for weird in [
            "<<<<<<",
            "<script",
            "<<img src",
            "<div<div<div",
            "<a href=",
            "<!--",
            "<svg><",
        ] {
            // Just must not panic; result may be None or a finding.
            let _ = fire(weird);
        }
        // A bare unclosed non-dangerous fragment stays clean on the default set.
        assert!(fire("<span class=x").is_none());
    }

    // ── B10b: the parser's shared name table ───────────────────────────────────

    /// `count` distinct names `{prefix}` and five hex digits. With a prefix of
    /// three bytes or more they are longer than seven bytes and not among the
    /// parser's known names, so every one the tokenizer interns is dynamic.
    fn long_names(prefix: &str, count: usize) -> Vec<String> {
        (0..count).map(|i| format!("{prefix}{i:05x}")).collect()
    }

    /// `<{open} n n …>` with `per_tag` of `names` each, as many tags as it
    /// takes. `open` may be an end tag (`/name`).
    fn tags_with(open: &str, names: &[String], per_tag: usize) -> String {
        let mut s = String::new();
        for tag in names.chunks(per_tag) {
            let _ = write!(s, "<{open}");
            for name in tag {
                let _ = write!(s, " {name}");
            }
            s.push('>');
        }
        s
    }

    /// `<{name}` with `count` distinct two-letter attribute names: inline
    /// atoms, so none is dynamic.
    fn two_letter_tag(name: &str, count: usize) -> String {
        const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
        let mut s = format!("<{name}");
        for i in 0..count {
            let first = LETTERS.get(i / LETTERS.len()).copied().unwrap_or(b'z');
            let second = LETTERS.get(i % LETTERS.len()).copied().unwrap_or(b'z');
            s.push(' ');
            s.push(char::from(first));
            s.push(char::from(second));
        }
        s.push('>');
        s
    }

    /// A meter with the call's budget and caps of creations.
    fn call_meter() -> ParseMeter {
        ParseMeter::new(
            XSS_MAX_PARSE_WORK,
            XSS_MAX_NAME_CREATIONS,
            XSS_MAX_NAME_CREATIONS_PER_NAME,
        )
    }

    /// Declined on the caps of creations in the fragment parse: the view
    /// passed the pre-scan, the parse stopped at a token, nothing was found
    /// or stashed, the request is degraded and the decline counted once; with
    /// the budget alone the fragment parse is admitted.
    fn assert_declined_on_names(label: &str, input: &str) {
        assert!(input.len() <= XSS_MAX_INPUT_BYTES, "{label}: within the byte cap");
        assert!(within_parse_caps(input), "{label}: within the pre-scan caps");
        let unlimited = ParseMeter::new(XSS_MAX_PARSE_WORK, u32::MAX, u32::MAX);
        assert!(
            parse_bounded(input, ParseKind::Fragment, &unlimited).is_some(),
            "{label}: within the budget"
        );
        // Only the call's own parse counts in the hooks below.
        let _ = parse::hooks::take_ends();
        let _ = parse::hooks::take_tokens_after_exhaustion();
        let call = call(input);
        assert!(
            call.found.is_none() && call.degraded && call.declines == 1 && call.parses == 1 && call.contexts.is_empty(),
            "{label}: must be declined on the caps of creations, got {call:?}"
        );
    }

    /// Admitted: the handler appended is found and the request not degraded.
    fn assert_admitted(label: &str, call: &Call) {
        assert!(
            call.found == Some("xss.event_handler") && !call.degraded && call.declines == 0,
            "{label}: must be admitted, got {call:?}"
        );
    }

    /// One detector call on `text` with every forwarded token's growth
    /// recorded: the call, the tokens, and the hashes of the dynamic names
    /// their tags carried.
    fn recorded_call(text: &str) -> (Call, Vec<parse::hooks::Growth>, Vec<u32>) {
        let _ = parse::hooks::take_growth();
        parse::hooks::record(true);
        let call = call(text);
        parse::hooks::record(false);
        let (growth, names) = parse::hooks::take_growth();
        (call, growth, names)
    }

    /// The distinct names among `hashes`, grouped by the bucket of the
    /// shared-name count they fall in, for the buckets that hold more than
    /// one.
    fn names_sharing_a_bucket(hashes: &[u32]) -> Vec<Vec<u32>> {
        let mut distinct = hashes.to_vec();
        distinct.sort_unstable();
        distinct.dedup();
        let mut buckets: HashMap<usize, Vec<u32>> = HashMap::new();
        for hash in distinct {
            buckets
                .entry(string_cache::op_count::bucket(hash))
                .or_default()
                .push(hash);
        }
        buckets.into_values().filter(|names| names.len() > 1).collect()
    }

    /// The most distinct names among `hashes` that share one bucket of the
    /// shared-name count, at least one.
    fn names_per_bucket(hashes: &[u32]) -> u32 {
        let most = names_sharing_a_bucket(hashes).iter().map(Vec::len).max().unwrap_or(1);
        u32::try_from(most).unwrap_or(u32::MAX)
    }

    /// B10b design, Addendum 1, A1.9.7 (U1): one call may cause
    /// [`XSS_MAX_NAME_CREATIONS`] creations of dynamic names. A dynamic
    /// attribute name on `<p>` makes two, the tokenizer's intern and the
    /// element's copy, and the gate forwards a tag only with room for four
    /// per name: 158 tags of four distinct names make 1 264 and are
    /// admitted; at the 159th, its names interned, 1 268 and room for 16
    /// pass the cap, and the view is declined like a spent budget, degrading
    /// the request and counted once. The parse stops at that tag and is
    /// never ended.
    #[test]
    fn name_creations_are_capped_per_call() {
        let names = long_names("data-x", 159 * 4);
        let (at_edge, _) = names.split_at(158 * 4);
        let admitted = call(&format!("{PAYLOAD}{}", tags_with("p", at_edge, 4)));
        assert_admitted("158 tags", &admitted);
        assert_eq!(admitted.creations, 1_264, "{admitted:?}");
        let over = format!("{}{PAYLOAD}", tags_with("p", &names, 4));
        let _ = parse::hooks::take_ends();
        let _ = parse::hooks::take_tokens_after_exhaustion();
        assert_declined_on_names("159 tags", &over);
        assert_eq!(parse::hooks::take_ends(), 0, "the declined parse is never ended");
        assert_eq!(
            parse::hooks::take_tokens_after_exhaustion(),
            (1, 0),
            "the tag that would pass the cap is the last token"
        );
        let declined = call(&over);
        assert_eq!(
            (declined.creations, declined.checked.0),
            (1_268, 1_268),
            "nothing is created after the check: {declined:?}"
        );
    }

    /// B10b design, Addendum 1, A1.9.4: an input that ends inside a tag. The
    /// tokenizer interns that tag's attribute names but never emits the tag;
    /// the gate still reads them at the end-of-input tokens (the parse error
    /// and the end of file), which it checks like any other token. U1's 158
    /// tags of four names (1 264 creations), then `<p` and 64 more names with
    /// no `>`, end past the cap and are declined (B10b review F5).
    #[test]
    fn names_of_an_unfinished_last_tag_are_capped() {
        let names = long_names("data-x", 158 * 4 + 64);
        let (tags, last) = names.split_at(158 * 4);
        let input = format!("{PAYLOAD}{}<p {}", tags_with("p", tags, 4), last.join(" "));
        assert!(input.len() <= XSS_MAX_INPUT_BYTES && within_parse_caps(&input));
        let _ = parse::hooks::take_ends();
        let call = call(&input);
        assert_eq!(parse::hooks::take_ends(), 1, "the parse reaches its end: {call:?}");
        assert!(
            call.found.is_none() && call.degraded && call.declines == 1 && call.parses == 1,
            "declined after the end of input: {call:?}"
        );
        assert!(call.creations > XSS_MAX_NAME_CREATIONS, "{call:?}");
    }

    /// B10b design, Addendum 1, A1.9.4: the read after `Tokenizer::end`.
    /// Every token the gate sees, the end-of-input ones included, is checked
    /// before the tree builder runs it, so what the tree builder creates
    /// while it ends the parse is read only after the end. A test hook
    /// creates 64 dynamic names there, on top of U1's 158 tags (1 264): the
    /// view is declined (B10b review F5).
    #[test]
    fn creations_after_the_end_of_input_are_read() {
        let names = long_names("data-x", 158 * 4);
        let input = format!("{PAYLOAD}{}", tags_with("p", &names, 4));
        assert_admitted("158 tags", &call(&input));
        parse::hooks::create_after_end(64);
        let call = call(&input);
        assert!(
            call.found.is_none() && call.degraded && call.declines == 1 && call.parses == 1,
            "declined after the end of input: {call:?}"
        );
        assert_eq!(call.creations, 1_264 + 64, "{call:?}");
    }

    /// B10b design, section 4.2 (U2): only dynamic names count. Ten tags of
    /// 60 distinct known names longer than seven bytes (event handlers,
    /// `contenteditable`, `aria-*`), and ten tags of 60 distinct names of
    /// seven bytes, create no dynamic name.
    #[test]
    fn static_and_inline_names_do_not_count() {
        use string_cache::StaticAtomSet as _;
        let mut known: Vec<String> = ["onmouseover", "contenteditable", "aria-label"]
            .iter()
            .map(|n| (*n).to_string())
            .collect();
        for atom in html5ever::LocalNameStaticSet::get().atoms {
            if known.len() >= 60 {
                break;
            }
            if atom.len() > 7
                && atom.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
                && !known.iter().any(|k| k == atom)
            {
                known.push((*atom).to_string());
            }
        }
        assert_eq!(known.len(), 60);
        assert!(
            known.iter().all(|n| LocalName::from(n.as_str()).is_static()),
            "known names are static atoms"
        );
        let short: Vec<String> = (0..60).map(|i| format!("n{i:06}")).collect();
        assert!(
            short
                .iter()
                .all(|n| n.len() == 7 && LocalName::from(n.as_str()).is_inline()),
            "names of seven bytes are inline atoms"
        );
        for (label, names) in [("600 known long names", &known), ("600 names of seven bytes", &short)] {
            let input = format!("{}{PAYLOAD}", tags_with("p", names, 60).repeat(10));
            let meter = call_meter();
            assert!(parse_bounded(&input, ParseKind::Fragment, &meter).is_some(), "{label}");
            assert_eq!(meter.creations(), (0, 0), "{label}");
            let call = call(&input);
            assert_admitted(label, &call);
            assert_eq!((call.creations, call.hottest), (0, 0), "{label}: {call:?}");
        }
    }

    /// B10b design, Addendum 1, A1.9.7 (U3): the cap covers the call, both
    /// parses together. With `<body>`, the document reparse creates the
    /// fragment's names again: 384 names on six `<span>` make 768 in each
    /// parse, which alone fits, both do not. The reparse is declined at its
    /// third `<span>`, 1 024 + 64 interned and room for 256 more, and the
    /// fragment's finding and contexts stand.
    #[test]
    fn the_name_cap_spans_both_parses() {
        let names = long_names("data-y", 384);
        let input = format!("{PAYLOAD}<body>{}", tags_with("span", &names, 64));
        let call = call(&input);
        assert_eq!(call.found, Some("xss.event_handler"), "{call:?}");
        assert!(call.contexts.iter().any(|c| c == "id()"), "{call:?}");
        assert!(
            call.degraded
                && call.parses == 2
                && call.declines == 1
                && call.creations == 768 + 2 * 128 + 64
                && call.checked.0 + 4 * 64 > XSS_MAX_NAME_CREATIONS,
            "the reparse is declined at its third <span>: {call:?}"
        );
        let alone = call_without_reparse(&format!("{PAYLOAD}{}", tags_with("span", &names, 64)));
        assert_admitted("one parse", &alone);
        assert_eq!(alone.creations, 768, "one parse alone is within the cap: {alone:?}");
    }

    /// One detector call on `text`, which must open no document-level host,
    /// so only the fragment parse runs.
    fn call_without_reparse(text: &str) -> Call {
        assert!(first_document_level_host(text).is_none(), "no reparse");
        call(text)
    }

    /// B10b design, section 4.2 and Addendum 1 (U4): the tokenizer interns
    /// the names of end tags, their attributes included, and of the tags the
    /// tree builder ignores (`<head>` in body), and nothing copies them. 100
    /// end tags and 100 ignored tags of four distinct names create 400 each,
    /// exactly, one in each name's bucket; 220 end tags of six names, 170
    /// ignored tags of eight, or 110 and 85 of them, pass the cap.
    #[test]
    fn end_and_ignored_tags_count_their_names() {
        let names = long_names("dzz", 1_400);
        for (label, open) in [("end tags </p>", "/p"), ("ignored <head>", "head")] {
            let names = names.get(..400).unwrap_or_default();
            let hashes: Vec<u32> = names.iter().map(|n| LocalName::from(n.as_str()).get_hash()).collect();
            let input = format!("{PAYLOAD}{}", tags_with(open, names, 4));
            let call = call_without_reparse(&input);
            assert_admitted(label, &call);
            assert_eq!(
                (call.creations, call.hottest),
                (400, names_per_bucket(&hashes)),
                "{label}: {call:?}"
            );
        }
        let end_tags = tags_with("/p", names.get(..1_320).unwrap_or_default(), 6);
        let ignored = tags_with("head", names.get(..1_360).unwrap_or_default(), 8);
        let half_end: String = end_tags.split_inclusive('>').take(110).collect();
        let half_ignored: String = ignored.split_inclusive('>').take(85).collect();
        for (label, input) in [
            (
                "110 end tags of six and 85 ignored tags of eight",
                format!("{half_end}{half_ignored}"),
            ),
            ("220 end tags of six dynamic attributes", end_tags),
            ("170 ignored <head> of eight dynamic attributes", ignored),
        ] {
            assert_declined_on_names(label, &format!("{input}{PAYLOAD}"));
        }
    }

    /// B10b design, section 4.1: the shared table takes a name's bucket from
    /// a per-process random key, not from the static atom set's public one:
    /// the hash a dynamic atom stores is not the one the public key gives.
    /// Red if the workspace's `[patch.crates-io]` for `string_cache` is lost,
    /// or a bump moves to a `string_cache` the patch does not apply to.
    #[test]
    fn the_name_table_is_keyed_per_process() {
        use string_cache::StaticAtomSet as _;
        let key = html5ever::LocalNameStaticSet::get().key;
        let names = long_names("data-keyed-", 16);
        let atoms: Vec<LocalName> = names.iter().map(|n| LocalName::from(n.as_str())).collect();
        assert!(atoms.iter().all(LocalName::is_dynamic), "dynamic atoms");
        let unkeyed: Vec<&String> = names
            .iter()
            .zip(&atoms)
            .filter(|(name, atom)| atom.get_hash() == phf_shared::hash(name.as_str(), &key).g)
            .map(|(name, _)| name)
            .collect();
        assert!(
            unkeyed.len() <= 1,
            "{} of 16 dynamic atoms carry the public-key hash: {unkeyed:?}",
            unkeyed.len()
        );
    }

    /// B10b design, Addendum 1, A1.9.1: the shared-name count belongs to the
    /// thread and the meter that started it. Creations on the thread count,
    /// whoever makes them; a second meter on the thread ends the first one's
    /// count, which then reads as spent; another thread's creations do not
    /// count.
    #[test]
    fn the_name_count_is_per_thread_and_per_meter() {
        let first = call_meter();
        let name = LocalName::from("data-count-name");
        let copy = name.clone();
        assert_eq!(first.creations(), (2, 2), "an intern and a clone");
        std::thread::spawn(|| {
            let other = LocalName::from("data-other-thread");
            let copy = other.clone();
            other == copy
        })
        .join()
        .map_or_else(|_| panic!("the other thread"), |same| assert!(same));
        assert_eq!(first.creations(), (2, 2), "another thread's creations do not count");
        let second = call_meter();
        assert_eq!(second.creations(), (0, 0), "a new meter starts from zero");
        assert_eq!(
            first.creations(),
            (u32::MAX, u32::MAX),
            "the first meter's count has ended"
        );
        assert!(
            parse_bounded("<p>x", ParseKind::Fragment, &first).is_none(),
            "a meter whose count has ended parses nothing"
        );
        assert!(parse_bounded("<p>x", ParseKind::Fragment, &second).is_some());
        drop((name, copy));
    }

    /// The largest `k` up to `max` for which `view(k)` is admitted, and the
    /// call at `k`; `view(k + 1)` must be declined.
    fn largest_admitted(label: &str, max: usize, view: impl Fn(usize) -> String) -> (usize, Call) {
        let mut admitted = None;
        for k in 1..=max {
            let call = call(&view(k));
            if call.degraded {
                break;
            }
            admitted = Some((k, call));
        }
        let (k, call) = admitted.unwrap_or_else(|| panic!("{label}: nothing admitted"));
        assert!(k < max, "{label}: still admitted at {max}");
        assert_admitted(label, &call);
        assert_declined_on_names(&format!("{label}, {} times", k + 1), &view(k + 1));
        (k, call)
    }

    /// B10b design, Addendum 1, A1.9.7 (U5): one name is capped at
    /// [`XSS_MAX_NAME_CREATIONS_PER_NAME`] creations, whatever the total.
    /// `<p N>` of one dynamic name makes two on it; the gate forwards a tag
    /// only with room for four, so 254 of them, 508, are admitted, and the
    /// 255th is declined, well within [`XSS_MAX_NAME_CREATIONS`].
    #[test]
    fn one_name_is_capped() {
        let tag = "<p data-one-name>";
        let admitted = call(&format!("{PAYLOAD}{}", tag.repeat(254)));
        assert_admitted("254 tags", &admitted);
        assert_eq!((admitted.creations, admitted.hottest), (508, 508), "{admitted:?}");
        assert_declined_on_names("255 tags", &format!("{}{PAYLOAD}", tag.repeat(255)));
    }

    /// `count` `<span>` start tags, never closed.
    fn open_spans(count: usize) -> String {
        "<span>".repeat(count)
    }

    /// B10b design, Addendum 1, A1.6 and A1.9.4 (U6): an end tag of a dynamic
    /// name clones the name for every open element it passes, so the gate
    /// forwards one only if a scan past every element the parse has created
    /// still fits under the per-name cap. After 250 `<span>` (252 elements
    /// with the fragment's `html` and context), an unmatched `</N>` creates
    /// 252; two fit under 512, the third is declined before the tree builder
    /// runs it. The review's 250 `<span>` and 250 `</N>`, about 63 000
    /// creations on one name, are declined.
    #[test]
    fn end_tag_scans_are_prechecked() {
        let end = "</data-scan-name>";
        let two = call_without_reparse(&format!("{PAYLOAD}{}{}", open_spans(250), end.repeat(2)));
        assert_admitted("two scans", &two);
        assert!(
            two.hottest == two.creations && two.hottest <= XSS_MAX_NAME_CREATIONS_PER_NAME && two.hottest >= 2 * 250,
            "{two:?}"
        );
        assert_declined_on_names("three scans", &format!("{}{}{PAYLOAD}", open_spans(250), end.repeat(3)));
        assert_declined_on_names(
            "250 <span> and 250 </N>",
            &format!("{}{}{PAYLOAD}", open_spans(250), end.repeat(250)),
        );
    }

    /// `<b data-hot=i>` for `i` in `0..k`: formatting elements of one dynamic
    /// attribute name with distinct values, so the list of active formatting
    /// elements keeps every one.
    fn hot_bold(k: usize) -> String {
        (0..k).fold(String::new(), |mut s, i| {
            let _ = write!(s, "<b data-hot={i}>");
            s
        })
    }

    /// B10b design, Addendum 1, A1.9.6 (U7): ten `<b data-hot=i>` in a `<p>`
    /// make 130 creations on `data-hot` (Noah's Ark compares included), and
    /// each `<p>x` after `</p>` rebuilds all ten, 30 more. The gate allows
    /// every token room for one rebuild, so the rebuilds are admitted while
    /// the count stays within the per-name cap, and the view is declined at
    /// the token that would pass it, before the tree builder runs it: real
    /// creations never pass the cap.
    #[test]
    fn reconstruction_is_bounded_before_it_runs() {
        let view = |rounds: usize| format!("{PAYLOAD}<p>{}</p>{}", hot_bold(10), "<p>x".repeat(rounds));
        let (rounds, admitted) = largest_admitted("<p>x rebuilding ten <b>", 60, view);
        assert!(
            (10..=14).contains(&rounds)
                && admitted.hottest <= XSS_MAX_NAME_CREATIONS_PER_NAME
                && admitted.hottest + 2 * 30 > XSS_MAX_NAME_CREATIONS_PER_NAME,
            "{rounds} rebuilds: {admitted:?}"
        );
        let over = call(&view(rounds + 1));
        assert!(
            over.degraded && over.hottest <= XSS_MAX_NAME_CREATIONS_PER_NAME,
            "declined before the rebuild runs: {over:?}"
        );
    }

    /// `<i data-feather=i></i>` for `i` in `0..k`: icons, each closed at once.
    fn icons(k: usize) -> String {
        (0..k).fold(String::new(), |mut s, i| {
            let _ = write!(s, "<i data-feather=\"icon-{i}\"></i>");
            s
        })
    }

    /// `<b n0=i … n7=i>` of eight dynamic names, for `i` in `0..k`.
    fn wide_bold(k: usize) -> String {
        let names = long_names("data-wide-", 8);
        (0..k).fold(String::new(), |mut s, i| {
            s.push_str("<b");
            for name in &names {
                let _ = write!(s, " {name}={i}");
            }
            s.push('>');
            s
        })
    }

    /// B10b design, Addendum 1, A1.9 (U9): a formatting start tag is compared
    /// with every entry of its name in the list of active formatting
    /// elements, each compare copying both attribute lists, so `k` nested
    /// `<b data-hot=i>` make `k² + 3k` creations on `data-hot` (the `k`-th
    /// interns it, copies it twice in each of `k - 1` compares, and three
    /// times for the element and its entry). The gate allows each one room
    /// for its compares and declines the view at the tag that would pass the
    /// per-name cap, at the 20th; 15 are
    /// admitted, 73 declined. Twenty `<b>` of eight names pass the total cap
    /// first. Icons closed at once, `<i data-feather=…></i>`, make five each
    /// and leave no entry, but the gate cannot see the entry go and keeps
    /// room for it: 30 are admitted, the edge is at about 51, and 80 are
    /// declined (Lane 2 then skips the view and the request is degraded).
    #[test]
    fn noah_compares_are_capped() {
        let (k, at_edge) = largest_admitted("nested <b data-hot=i>", 40, |k| format!("{PAYLOAD}<p>{}", hot_bold(k)));
        assert!(
            (18..=21).contains(&k) && at_edge.hottest <= XSS_MAX_NAME_CREATIONS_PER_NAME,
            "{k} <b>: {at_edge:?}"
        );
        assert_admitted("15 <b>", &call(&format!("{PAYLOAD}<p>{}", hot_bold(15))));
        let many = call(&format!("<p>{}{PAYLOAD}", hot_bold(73)));
        assert!(
            many.degraded && many.hottest <= XSS_MAX_NAME_CREATIONS_PER_NAME,
            "73 <b>: {many:?}"
        );
        let (wide, recorded, names) = recorded_call(&format!("<p>{}{PAYLOAD}", wide_bold(20)));
        assert!(
            wide.degraded
                && wide.creations <= XSS_MAX_NAME_CREATIONS
                && wide.hottest <= names_per_bucket(&names) * XSS_MAX_NAME_CREATIONS_PER_NAME / 3,
            "20 <b> of 8 names, declined on the total: {wide:?}, {} tokens",
            recorded.len()
        );
        assert_admitted("30 icons", &call(&format!("{PAYLOAD}{}", icons(30))));
        let (edge, at_edge) = largest_admitted("icons", 80, |k| format!("{PAYLOAD}{}", icons(k)));
        assert!(
            (45..=57).contains(&edge) && at_edge.hottest == 5 * u32::try_from(edge).unwrap_or(u32::MAX),
            "{edge} icons: {at_edge:?}"
        );
        assert!(call(&format!("{PAYLOAD}{}", icons(80))).degraded, "80 icons");
    }

    /// B10b design, section 4.3: tags the tree builder ignores pay for the
    /// tokenizer's work on their attributes. 50 `<head>` tags of 64
    /// two-letter names in body cost the gate 64 + 64 units each.
    #[test]
    fn ignored_tags_pay_for_their_attributes() {
        let input = format!("{}{PAYLOAD}", two_letter_tag("head", 64).repeat(50));
        let call = call_without_reparse(&input);
        assert_admitted("50 <head>", &call);
        assert_eq!(call.creations, 0, "{call:?}");
        assert!(call.spent >= 50 * (64 + 64), "{call:?}");
    }

    /// B10b design, section 4.3: a tag token's attributes are charged at the
    /// gate, once per token, and an element's in the sink, once per element
    /// instance. `<p>` with ten attributes costs the gate
    /// 10 + ceil(100 / 64) = 12 and the sink 1 + 10 = 11, ten more than a bare
    /// `<p>`. A clone of `<b x=1>` (closed by `<p>`, rebuilt for the text)
    /// costs the sink 1 + 1, one more than a clone of `<b>`, and the gate
    /// nothing. The detector never asks scraper for an element's classes,
    /// which would intern each class name.
    #[test]
    fn attribute_units_are_split_between_gate_and_sink() {
        let spent = |input: &str| {
            let meter = ParseMeter::new(u64::MAX, u32::MAX, u32::MAX);
            assert!(parse_bounded(input, ParseKind::Fragment, &meter).is_some(), "{input}");
            meter.spent()
        };
        assert_eq!(
            spent(&one_tag_with_attrs("p", 10)) - spent("<p>"),
            12 + 10,
            "gate 12, sink 10 more"
        );
        let token = spent("<p><b x=1><p>") - spent("<p><b><p>");
        assert_eq!(token, 2 + 1, "the token: gate 1 + 1; the element: sink 1 more");
        let with_clone = spent("<p><b x=1><p>x") - spent("<p><b><p>x");
        assert_eq!(with_clone - token, 1, "the clone: sink 1 more, gate nothing");
        for (file, source) in [
            ("xss_dom.rs", include_str!("xss_dom.rs")),
            ("xss_dom/parse.rs", include_str!("xss_dom/parse.rs")),
        ] {
            assert!(
                !source.contains(concat!(".class", "es(")),
                "{file} asks scraper for an element's class list"
            );
        }
    }

    /// B10b design, section 4.3, the B10 review's R3c-2 mix: about 11 KiB of
    /// `<head>` tags of 64 two-letter names, which the tree builder ignores
    /// in body, put first so that both parses tokenize them, then 20
    /// formatting tags of 62 short attributes and a `<div>` tail. Uncharged,
    /// the filler cost about 190 units for 2 ms and the mix was admitted at
    /// 22 943 units in 4.1 ms. Now the filler alone, 54 whole tags, spends
    /// 64 + 64 units a tag in each parse, about 14 000 over both, and the mix
    /// is declined in the reparse.
    #[test]
    fn the_r3c2_mix_is_declined_or_cheap() {
        let formatting: String = (0..20).map(|i| fmt_tag("b", 62, i)).collect();
        let dense = format!("<div>{formatting}</div>{}", "x<div></div>".repeat(60));
        let room = XSS_MAX_INPUT_BYTES - 8 - "<body>".len() - dense.len();
        let head = two_letter_tag("head", 64);
        let heads = room / head.len();
        let filler = head.repeat(heads);
        let alone = call(&format!("<body>{filler}"));
        assert!(
            heads >= 54 && !alone.degraded && alone.parses == 2 && alone.spent >= count(2 * heads * 128),
            "{heads} <head> filler tags, both parses: {alone:?}"
        );
        let mix = format!("<body>{filler}{dense}");
        assert!(mix.len() <= XSS_MAX_INPUT_BYTES && within_parse_caps(&mix));
        let call = call(&mix);
        assert!(
            call.degraded && call.parses == 2 && call.declines == 1 && call.spent <= METER_BOUND,
            "the mix: the reparse is declined within the bound: {call:?}"
        );
    }

    /// `<nobr><p>`, `k` formatting tags of one dynamic name over the twelve
    /// formatting names other than `nobr` and `a`, then `</p><nobr>x`: the
    /// second `<nobr>` rebuilds the `k` entries, runs the adoption agency on
    /// the first, which is still in scope, and rebuilds them again (B10b
    /// review F4).
    fn nobr_rebuilt_twice(k: usize) -> String {
        const NAMES: [&str; 12] = [
            "b", "big", "code", "em", "font", "i", "s", "small", "strike", "strong", "tt", "u",
        ];
        let mut s = format!("{PAYLOAD}<nobr><p>");
        for i in 0..k {
            let _ = write!(
                s,
                "<{} data-hot={i}>",
                NAMES.get(i % NAMES.len()).copied().unwrap_or("b")
            );
        }
        s.push_str("</p><nobr>x");
        s
    }

    /// B10b design, Addendum 1, A1.9.7 (U8): what the gate allows each token
    /// covers what the token creates. For every forwarded token of every
    /// shape below, the growth of the call's creations of dynamic names over
    /// the tree builder's run is at most the headroom the gate allowed it, in
    /// total and, per bucket of names, times the most of the view's names
    /// that share a bucket. For an admitted view, the count at the end of the
    /// call equals the one the last check read: nothing after the last check,
    /// the walks included, creates a dynamic name. A declined view ends at
    /// most one tag's interns past its last check. The shapes: every path of
    /// A1.2, the shapes of the tests above, the search's dynamic-name filler
    /// before a dense family, and the benign B1 to B6.
    #[test]
    fn headroom_covers_every_token() {
        let n = "data-op-name";
        let filler = format!("<body>{}", tags_with("head", &long_names("data-f", 512), 64));
        let shapes: Vec<(&str, String)> = vec![
            (
                "start tag names",
                format!("{PAYLOAD}{}", format!("<{n}>x</{n}>").repeat(40)),
            ),
            (
                "plain attributes",
                format!("{PAYLOAD}{}", tags_with("p", &long_names("data-a", 200), 8)),
            ),
            ("formatting attributes", format!("{PAYLOAD}<p>{}", hot_bold(18))),
            (
                "reconstruction, 50 times",
                format!("{PAYLOAD}<p><b {n} data-op-other>{}", "<p>x".repeat(50)),
            ),
            (
                "adoption agency",
                format!("{PAYLOAD}{}", format!("<b {n}=1><p>x</b>y</p>").repeat(20)),
            ),
            (
                "misnested <a>",
                format!("{PAYLOAD}{}", format!("<a {n}=1>x<div><a {n}=2>y</div>").repeat(20)),
            ),
            ("<a> rebuilt", format!("{PAYLOAD}<p><a {n}=1></p>{}", "<p>x".repeat(20))),
            (
                "misnested <a> past eight <div>, rebuilt",
                format!(
                    "{PAYLOAD}{}{}",
                    (0..28).fold(String::new(), |mut s, i| {
                        let _ = write!(s, "<a {n}={i} data-op-other={i}>{}", "<div>".repeat(8));
                        s
                    }),
                    "</div>x".repeat(20)
                ),
            ),
            (
                "<a> in table cells, rebuilt",
                format!(
                    "{PAYLOAD}<table><tr>{}</table>",
                    format!("<td><a {n}=1><p>x</p><p>y</td>").repeat(20)
                ),
            ),
            (
                "misnested <nobr> over <b>",
                format!("{PAYLOAD}{}", format!("<nobr><b {n}=1><nobr>x").repeat(10)),
            ),
            ("<nobr> rebuilt twice, 36 entries", nobr_rebuilt_twice(36)),
            ("<nobr> rebuilt twice, 40 entries", nobr_rebuilt_twice(40)),
            ("<nobr> rebuilt twice, 42 entries", nobr_rebuilt_twice(42)),
            ("<nobr> rebuilt twice, 44 entries", nobr_rebuilt_twice(44)),
            (
                "end-tag scan at depth 250",
                format!("{PAYLOAD}{}</{n}>", open_spans(250)),
            ),
            (
                "end tag matched under 20",
                format!("{PAYLOAD}<{n}>{}</{n}>", open_spans(20)),
            ),
            (
                "end-tag attributes",
                format!("{PAYLOAD}{}", tags_with("/p", &long_names("data-e", 200), 4)),
            ),
            (
                "ignored tags",
                format!("{PAYLOAD}{}", tags_with("head", &long_names("data-h", 200), 4)),
            ),
            (
                "foreign content",
                format!("{PAYLOAD}<svg>{}</svg>", format!("<{n} {n}=1/>").repeat(40)),
            ),
            (
                "svg and math start tags",
                format!(
                    "{PAYLOAD}{}",
                    format!("<svg {n}=1></svg><math {n}=1></math>").repeat(20)
                ),
            ),
            (
                "foster parenting",
                format!("{PAYLOAD}<table>{}</table>", format!("<{n} {n}=1>").repeat(30)),
            ),
            (
                "U1, 158 tags of four",
                format!("{PAYLOAD}{}", tags_with("p", &long_names("data-x", 158 * 4), 4)),
            ),
            ("U5, 254 <p N>", format!("{PAYLOAD}{}", format!("<p {n}>").repeat(254))),
            (
                "U6, two scans",
                format!("{PAYLOAD}{}{}", open_spans(250), format!("</{n}>").repeat(2)),
            ),
            (
                "U7, ten <b> rebuilt",
                format!("{PAYLOAD}<p>{}</p>{}", hot_bold(10), "<p>x".repeat(12)),
            ),
            ("U9, 30 icons", format!("{PAYLOAD}{}", icons(30))),
            ("U9, 51 icons", format!("{PAYLOAD}{}", icons(51))),
            ("declined: U9, 80 icons", format!("{PAYLOAD}{}", icons(80))),
            ("dynamic filler, both parses", format!("{filler}{PAYLOAD}")),
            (
                "dynamic filler, then reconstruction",
                format!("{filler}{}", recon("<p>", "b", 20, 20, "<p>x", 40)),
            ),
            (
                "dynamic filler, then misnested <a>",
                format!("{filler}{}", misnested("a", 20, 20, 4)),
            ),
            (
                "declined: 255 <p N>",
                format!("{}{PAYLOAD}", format!("<p {n}>").repeat(255)),
            ),
            (
                "declined: 250 <span> and 250 </N>",
                format!("{}{}", open_spans(250), format!("</{n}>").repeat(250)),
            ),
            ("declined: U9, 73 <b>", format!("<p>{}{PAYLOAD}", hot_bold(73))),
            (
                "declined: U9, 20 <b> of 8 names",
                format!("<p>{}{PAYLOAD}", wide_bold(20)),
            ),
            (
                "declined: U7, ten <b> rebuilt 40 times",
                format!("<p>{}</p>{}{PAYLOAD}", hot_bold(10), "<p>x".repeat(40)),
            ),
        ];
        let mut failures = Vec::new();
        let mut report = Vec::new();
        for (label, input) in shapes.into_iter().chain(
            dynamic_name_corpus()
                .into_iter()
                .map(|(label, markup, _)| (label, format!("{markup}{PAYLOAD}"))),
        ) {
            let (call, growth, names) = recorded_call(&input);
            let per_bucket = names_per_bucket(&names);
            let mut worst = (0u32, 0u32);
            for (i, g) in growth.iter().enumerate() {
                let total = g.after.0.saturating_sub(g.before.0);
                let hottest = g.after.1.saturating_sub(g.before.1);
                if total > g.room.0 || hottest > g.room.1.saturating_mul(per_bucket) {
                    failures.push(format!(
                        "{label}: token {i} grew ({total}, {hottest}) past its room {:?} x {per_bucket}",
                        g.room
                    ));
                }
                worst = (worst.0.max(total), worst.1.max(hottest));
            }
            let end = if call.degraded {
                call.creations <= call.checked.0.saturating_add(65)
                    && call.hottest <= call.checked.1.saturating_add(65)
                    && call.hottest <= XSS_MAX_NAME_CREATIONS_PER_NAME.saturating_add(65)
            } else {
                (call.creations, call.hottest) == call.checked
            };
            if !end {
                failures.push(format!("{label}: created after the last check: {call:?}"));
            }
            report.push(format!(
                "{label}: {} tokens, largest growth {worst:?}, names per bucket {per_bucket}, {call:?}",
                growth.len()
            ));
        }
        assert_eq!(failures, Vec::<String>::new(), "{report:#?}");
    }

    // ── Default-off weak signal (dangling_open_tag) ────────────────────────────

    #[test]
    fn dangling_open_tag_is_default_off_but_fires_with_all_constructs() {
        // plan §4 坑1: an input ending in an unclosed dangerous tag is dropped by
        // the WHATWG fragment parser (→ clean on the default set) but retained as a
        // low-confidence weak signal under the all-constructs (test/future) set.
        let dangling = "<img src=x onerror=alert(1)"; // no trailing '>'
        assert!(fire(dangling).is_none(), "dangling tag is default-off in production");
        let f = run(&XssDomDetector::with_all_constructs(), dangling).expect("weak signal fires with all constructs");
        assert_eq!(f.rule_key, "xss.dangling_open_tag");
        assert_eq!(f.confidence, 50);
        // A closed benign tag is not dangling even with all constructs.
        assert!(run(&XssDomDetector::with_all_constructs(), "<p>ok</p>").is_none());
    }
}
