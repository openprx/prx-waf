//! The XSS DOM detector's bounded HTML parse (B10 fix round 3).
//!
//! The byte pre-scan in the detector cannot predict what html5ever's tree
//! builder will do: three review rounds found three tree-builder paths it did
//! not model (attributes, end tags, reconstruction of active formatting
//! elements). So the parse meters the work it actually does instead.
//!
//! - [`MeteredSink`] wraps scraper's tree sink and charges every tree
//!   operation to a [`ParseMeter`].
//! - [`WorkGate`] sits between html5ever's tokenizer and its tree builder. It
//!   charges the one tree-builder cost the sink cannot see (the "Noah's Ark"
//!   comparisons of a formatting start tag) before the tree builder runs it,
//!   and once the meter is spent it stops forwarding tokens and suspends the
//!   tokenizer at the next tag.
//! - [`parse_bounded`] drives the two exactly as `Html::parse_fragment` and
//!   `Html::parse_document` drive html5ever, feeding the whole input at once,
//!   and drops the partial tree when the meter runs out.
//!
//! An admitted parse builds the same tree as scraper's own parse: the wrappers
//! only delegate and count, and the gate changes nothing until the meter is
//! spent. The tree-builder facts the Noah's Ark charge rests on are those of
//! html5ever 0.39, the version scraper uses (see the workspace manifest).

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

use html5ever::tendril::StrTendril;
use html5ever::tokenizer::{BufferQueue, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts};
use html5ever::tree_builder::{ElementFlags, NodeOrText, QuirksMode, TreeBuilder, TreeSink, create_element};
use html5ever::{Attribute, LocalName, ParseOpts, QualName, TokenizerResult, local_name, ns};
use scraper::{Html, HtmlTreeSink};

/// A node of scraper's tree.
type NodeId = <HtmlTreeSink as TreeSink>::Handle;

/// Attribute value bytes per unit. Reconstruction and the adoption agency
/// clone attribute values with the element, so a long value cloned many
/// times costs in proportion to its length; a whole 16 KiB view of values is
/// about 1 000 units.
const VALUE_BYTES_PER_UNIT: u64 = 16;

/// Units per attribute of an element created or merged into. One attribute
/// costs about two units of work before and in the sink: the tokenizer's
/// duplicate check against the tag's earlier attributes, interning its name
/// as an atom, and scraper's sorted insert or binary search. Charged at one
/// unit, attribute-heavy tags cost about 300 ns per unit, bounded per view by
/// its bytes alone; mixed with a family that spends many units per byte, such
/// as Noah's Ark, they took one call past 4 ms (B10 Addendum 1 search, S3).
const UNITS_PER_ATTRIBUTE: u64 = 2;

/// Tree-builder lookups (`elem_name`, `same_node`) per unit. The tree
/// builder's own loops (scope checks, the open-element and active-formatting
/// walks) go through these two calls, each a few nanoseconds; charging every
/// sixteenth keeps their unit at about the cost of the other operations.
const WALK_STEPS_PER_UNIT: u8 = 16;

/// Attributes an element already holds per unit, charged for each attribute
/// `add_attrs_if_missing` adds to it (B10 review R3-1). scraper keeps an
/// element's attributes in a sorted `Vec` and inserts each one it adds, moving
/// every attribute after it; the same per-16 unit as the lookups.
const HELD_ATTRS_PER_UNIT: usize = 16;

/// Noah's Ark compare-units per unit: one compare-unit is one attribute
/// cloned and sorted, or one entry skipped. Fitted so that a view dominated
/// by these comparisons costs about the same per unit as the other paths
/// (about 115 to 120 ns on the measuring host).
const NOAH_COMPARES_PER_UNIT: u64 = 3;

/// Identical formatting elements the list of active formatting elements
/// keeps: the Noah's Ark clause removes the earliest of three identical ones
/// (same name, same attributes in any order) before a fourth is added, and no
/// other path adds an entry.
const NOAH_IDENTICAL_KEPT: u8 = 3;

/// The work one detector call may spend parsing, in units of about 100 to
/// 150 ns, shared by every parse of the call. The meter never shrinks: once
/// spent, the call's remaining parses are declined.
pub(super) struct ParseMeter {
    limit: u64,
    spent: Cell<u64>,
    /// Lookups since the last one charged (see [`WALK_STEPS_PER_UNIT`]).
    walk: Cell<u8>,
}

impl ParseMeter {
    pub(super) const fn new(limit: u64) -> Self {
        Self {
            limit,
            spent: Cell::new(0),
            walk: Cell::new(0),
        }
    }

    /// Units charged so far.
    #[cfg(any(test, feature = "test-support"))]
    pub(super) const fn spent(&self) -> u64 {
        self.spent.get()
    }

    /// Whether the charges have passed the limit.
    pub(super) const fn exhausted(&self) -> bool {
        self.spent.get() > self.limit
    }

    fn charge(&self, units: u64) {
        self.spent.set(self.spent.get().saturating_add(units));
    }

    /// One tree-builder lookup; every [`WALK_STEPS_PER_UNIT`]th is charged.
    fn walk_step(&self) {
        let steps = self.walk.get().saturating_add(1);
        if steps >= WALK_STEPS_PER_UNIT {
            self.walk.set(0);
            self.charge(1);
        } else {
            self.walk.set(steps);
        }
    }

    /// The charge for an attribute list: [`UNITS_PER_ATTRIBUTE`] per
    /// attribute and one per [`VALUE_BYTES_PER_UNIT`] value bytes.
    fn attrs_charge(attrs: &[Attribute]) -> u64 {
        let bytes = attrs.iter().fold(0u64, |sum, attr| {
            sum.saturating_add(u64::try_from(attr.value.len()).unwrap_or(u64::MAX))
        });
        u64::try_from(attrs.len())
            .unwrap_or(u64::MAX)
            .saturating_mul(UNITS_PER_ATTRIBUTE)
            .saturating_add(bytes / VALUE_BYTES_PER_UNIT)
    }

    /// The charge for adding `attrs` to an element that holds `held`, on top
    /// of [`Self::attrs_charge`]: for each attribute the element does not hold
    /// yet, one unit per [`HELD_ATTRS_PER_UNIT`] attributes it holds at that
    /// moment, rounded up, the count growing with each one added. `held` is
    /// sorted by name, and found the way scraper finds it, so an attribute
    /// already held costs one binary search, which `attrs_charge` covers.
    fn held_attrs_charge<V>(held: &[(QualName, V)], attrs: &[Attribute]) -> u64 {
        let mut count = held.len();
        let mut units = 0u64;
        for attr in attrs {
            if held.binary_search_by(|(name, _)| name.cmp(&attr.name)).is_err() {
                let moved = u64::try_from(count.div_ceil(HELD_ATTRS_PER_UNIT)).unwrap_or(u64::MAX);
                units = units.saturating_add(moved);
                count = count.saturating_add(1);
            }
        }
        units
    }
}

/// scraper's tree sink, charging every tree operation to a [`ParseMeter`].
///
/// Every `TreeSink` method delegates to the inner sink, including those with
/// a default body, so an override in a future scraper is still called. Those
/// pass through uncharged, as do `pop`, `mark_script_already_started`,
/// `set_quirks_mode`, `get_document` and `get_template_contents`, because
/// each is O(1) in scraper 0.27.0, the exact version the workspace pins (design
/// Addendum 1, A1.1). On any scraper or html5ever bump, re-check
/// `maybe_clone_an_option_into_selectedcontent` first: implemented, it would
/// deep-copy an option's subtree on every `</option>`, uncharged.
struct MeteredSink<'m> {
    inner: HtmlTreeSink,
    meter: &'m ParseMeter,
}

impl TreeSink for MeteredSink<'_> {
    type Handle = NodeId;
    type Output = Html;
    type ElemName<'a>
        = <HtmlTreeSink as TreeSink>::ElemName<'a>
    where
        Self: 'a;

    fn finish(self) -> Html {
        self.inner.finish()
    }

    /// Charged, not forwarded: scraper only keeps the messages, and the
    /// detector never reads them.
    fn parse_error(&self, _msg: Cow<'static, str>) {
        self.meter.charge(1);
    }

    fn get_document(&self) -> NodeId {
        self.inner.get_document()
    }

    fn elem_name<'a>(&'a self, target: &'a NodeId) -> Self::ElemName<'a> {
        self.meter.walk_step();
        self.inner.elem_name(target)
    }

    fn create_element(&self, name: QualName, attrs: Vec<Attribute>, flags: ElementFlags) -> NodeId {
        self.meter.charge(1u64.saturating_add(ParseMeter::attrs_charge(&attrs)));
        self.inner.create_element(name, attrs, flags)
    }

    fn create_comment(&self, text: StrTendril) -> NodeId {
        self.meter.charge(1);
        self.inner.create_comment(text)
    }

    fn create_pi(&self, target: StrTendril, data: StrTendril) -> NodeId {
        self.meter.charge(1);
        self.inner.create_pi(target, data)
    }

    fn append(&self, parent: &NodeId, child: NodeOrText<NodeId>) {
        self.meter.charge(1);
        self.inner.append(parent, child);
    }

    fn append_based_on_parent_node(&self, element: &NodeId, prev_element: &NodeId, child: NodeOrText<NodeId>) {
        self.meter.charge(1);
        self.inner.append_based_on_parent_node(element, prev_element, child);
    }

    fn append_doctype_to_document(&self, name: StrTendril, public_id: StrTendril, system_id: StrTendril) {
        self.meter.charge(1);
        self.inner.append_doctype_to_document(name, public_id, system_id);
    }

    fn mark_script_already_started(&self, node: &NodeId) {
        self.inner.mark_script_already_started(node);
    }

    fn pop(&self, node: &NodeId) {
        self.inner.pop(node);
    }

    fn get_template_contents(&self, target: &NodeId) -> NodeId {
        self.inner.get_template_contents(target)
    }

    fn same_node(&self, x: &NodeId, y: &NodeId) -> bool {
        self.meter.walk_step();
        self.inner.same_node(x, y)
    }

    fn set_quirks_mode(&self, mode: QuirksMode) {
        self.inner.set_quirks_mode(mode);
    }

    fn append_before_sibling(&self, sibling: &NodeId, new_node: NodeOrText<NodeId>) {
        self.meter.charge(1);
        self.inner.append_before_sibling(sibling, new_node);
    }

    /// One unit, the attributes and their value bytes, and for each one the
    /// element does not hold yet, the attributes it holds
    /// ([`ParseMeter::held_attrs_charge`]). Repeated `<html>` tags add their
    /// attributes to the root element this way, and repeated `<body>` tags to
    /// the body element in the document reparse; charged flat, 76 `<html>`
    /// tags of 64 new names cost about 18 ms at 41 % of the budget (B10
    /// review R3-1).
    fn add_attrs_if_missing(&self, target: &NodeId, attrs: Vec<Attribute>) {
        // The borrow ends here: the inner sink borrows the tree mutably.
        let held = self
            .inner
            .0
            .borrow()
            .tree
            .get(*target)
            .and_then(|node| node.value().as_element())
            .map_or(0, |element| ParseMeter::held_attrs_charge(&element.attrs, &attrs));
        self.meter.charge(
            1u64.saturating_add(ParseMeter::attrs_charge(&attrs))
                .saturating_add(held),
        );
        self.inner.add_attrs_if_missing(target, attrs);
    }

    fn associate_with_form(&self, target: &NodeId, form: &NodeId, nodes: (&NodeId, Option<&NodeId>)) {
        self.inner.associate_with_form(target, form, nodes);
    }

    fn remove_from_parent(&self, target: &NodeId) {
        self.meter.charge(1);
        self.inner.remove_from_parent(target);
    }

    /// One unit, and one per child moved.
    fn reparent_children(&self, node: &NodeId, new_parent: &NodeId) {
        // The borrow ends here: the inner sink borrows the tree mutably.
        let children = self
            .inner
            .0
            .borrow()
            .tree
            .get(*node)
            .map_or(0, |n| n.children().count());
        self.meter
            .charge(1u64.saturating_add(u64::try_from(children).unwrap_or(u64::MAX)));
        self.inner.reparent_children(node, new_parent);
    }

    fn is_mathml_annotation_xml_integration_point(&self, handle: &NodeId) -> bool {
        self.inner.is_mathml_annotation_xml_integration_point(handle)
    }

    fn set_current_line(&self, line_number: u64) {
        self.inner.set_current_line(line_number);
    }

    fn allow_declarative_shadow_roots(&self, intended_parent: &NodeId) -> bool {
        self.inner.allow_declarative_shadow_roots(intended_parent)
    }

    fn attach_declarative_shadow(&self, location: &NodeId, template: &NodeId, attrs: &[Attribute]) -> bool {
        self.inner.attach_declarative_shadow(location, template, attrs)
    }

    fn maybe_clone_an_option_into_selectedcontent(&self, option: &NodeId) {
        self.inner.maybe_clone_an_option_into_selectedcontent(option);
    }
}

/// The elements the tree builder puts in the list of active formatting
/// elements through the Noah's Ark clause, as far as the gate charges them.
/// `a` is not among them, and its comparisons are uncharged: its start tag
/// first runs the adoption agency on any open `a`
/// (`handle_misnested_a_tags`), but when that runs out of its eight
/// iterations a clone of the old `a` stays in the list and later `a` tags
/// are compared with it. What bounds that is the 256-start-tag pre-scan cap
/// together with the budget (about 22 groups of 49 attributes fit; B10
/// review R3-2). Charging every `a` would make link-heavy pages pay, since the
/// gate cannot see which `</a>` removes an entry; raising the start-tag cap
/// requires charging `a` first (the B10 design's decision O2).
const NOAH_NAMES: [LocalName; 13] = [
    local_name!("b"),
    local_name!("big"),
    local_name!("code"),
    local_name!("em"),
    local_name!("font"),
    local_name!("i"),
    local_name!("nobr"),
    local_name!("s"),
    local_name!("small"),
    local_name!("strike"),
    local_name!("strong"),
    local_name!("tt"),
    local_name!("u"),
];

/// What the gate knows of the list of active formatting elements: an upper
/// bound on its entries and their attributes.
///
/// One pool across names. Comparisons only run between entries of one name,
/// but the pool also bounds the list itself, which one reconstructing token
/// rebuilds whole; per-name pools would let a view spread a long list over
/// the thirteen names cheaply. The pool never shrinks and ignores markers,
/// both of which over-count.
#[derive(Default)]
struct NoahPool {
    entries: u64,
    attrs: u64,
    /// Compare-units not yet charged (see [`NOAH_COMPARES_PER_UNIT`]).
    carry: u64,
    /// How many times each signature, (name, attributes sorted as the
    /// tree builder sorts them), has been counted into the pool. A map, not
    /// a hash: a collision would merge two signatures and under-count. At
    /// most one entry per formatting start tag.
    counted: BTreeMap<(usize, Vec<Attribute>), u8>,
}

impl NoahPool {
    /// The compare-units for a new formatting start tag named `NOAH_NAMES[name]`
    /// with `attrs`: it is compared with every entry the pool holds, each
    /// comparison cloning and sorting both attribute lists. The tag then
    /// joins the pool unless three identical ones already did.
    fn admit(&mut self, name: usize, attrs: &[Attribute]) -> u64 {
        let a = u64::try_from(attrs.len()).unwrap_or(u64::MAX);
        let compares = self
            .entries
            .saturating_mul(a.saturating_add(1))
            .saturating_add(self.attrs)
            .saturating_add(a);
        let mut key = attrs.to_vec();
        key.sort();
        let count = self.counted.entry((name, key)).or_insert(0);
        if *count < NOAH_IDENTICAL_KEPT {
            *count += 1;
            self.entries = self.entries.saturating_add(1);
            self.attrs = self.attrs.saturating_add(a);
        }
        compares
    }

    /// Add `compares` to the carry and return the whole units in it.
    const fn units(&mut self, compares: u64) -> u64 {
        let carry = self.carry.saturating_add(compares);
        self.carry = carry % NOAH_COMPARES_PER_UNIT;
        carry / NOAH_COMPARES_PER_UNIT
    }
}

/// The token sink between html5ever's tokenizer and its tree builder.
struct WorkGate<'m> {
    tb: TreeBuilder<NodeId, MeteredSink<'m>>,
    meter: &'m ParseMeter,
    /// Set while the driver feeds input, cleared before it ends the parse:
    /// the tokenizer may be suspended only while feeding.
    feeding: Cell<bool>,
    noah: RefCell<NoahPool>,
}

impl WorkGate<'_> {
    /// What the gate answers a token once the meter is spent: the tree
    /// builder never sees it. A tag token while feeding suspends the
    /// tokenizer, so `Tokenizer::feed` returns and the driver stops; the
    /// tokenizer acts on a suspension for tag tokens only, and must not get
    /// one while it is ending (`Tokenizer::end` treats it as unreachable).
    fn refuse(&self, token: &Token) -> TokenSinkResult<NodeId> {
        #[cfg(test)]
        hooks::token_after_exhaustion(matches!(token, Token::TagToken(_)));
        if self.feeding.get() && matches!(token, Token::TagToken(_)) {
            TokenSinkResult::Script(self.tb.sink.get_document())
        } else {
            TokenSinkResult::Continue
        }
    }

    /// Charge the Noah's Ark comparisons a formatting start tag will run.
    fn charge_noah(&self, token: &Token) {
        let Token::TagToken(tag) = token else {
            return;
        };
        if tag.kind != TagKind::StartTag {
            return;
        }
        let Some(name) = NOAH_NAMES.iter().position(|n| *n == tag.name) else {
            return;
        };
        let units = {
            let mut pool = self.noah.borrow_mut();
            let compares = pool.admit(name, &tag.attrs);
            pool.units(compares)
        };
        self.meter.charge(units);
    }
}

impl TokenSink for WorkGate<'_> {
    type Handle = NodeId;

    fn process_token(&self, token: Token, line_number: u64) -> TokenSinkResult<NodeId> {
        if self.meter.exhausted() {
            return self.refuse(&token);
        }
        // Charged before the tree builder runs the comparisons, so they never
        // run past the budget.
        self.charge_noah(&token);
        if self.meter.exhausted() {
            return self.refuse(&token);
        }
        self.tb.process_token(token, line_number)
    }

    fn end(&self) {
        if !self.meter.exhausted() {
            self.tb.end();
        }
    }

    fn adjusted_current_node_present_but_not_in_html_namespace(&self) -> bool {
        self.tb.adjusted_current_node_present_but_not_in_html_namespace()
    }
}

/// Which of scraper's two parses to replicate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ParseKind {
    /// `Html::parse_fragment`: a fragment in a `<body>` context.
    Fragment,
    /// `Html::parse_document`.
    Document,
}

/// Parse `input` exactly as `Html::parse_fragment` or `Html::parse_document`
/// would, charging `meter`, or return `None` once the meter is spent; the
/// partial tree is dropped.
///
/// The driver repeats html5ever's: the same tree builder, tokenizer, options
/// and initial state, and the whole input fed in one buffer, as
/// `Parser::one` feeds it. After the meter is spent the tokenizer is never
/// ended, so no input can reach the tokenizer's end-of-input path in a state
/// it does not expect.
pub(super) fn parse_bounded(input: &str, kind: ParseKind, meter: &ParseMeter) -> Option<Html> {
    #[cfg(test)]
    hooks::parse_started();
    let opts = ParseOpts::default();
    let (tb, tokenizer_opts) = match kind {
        ParseKind::Document => {
            let sink = MeteredSink {
                inner: HtmlTreeSink::new(Html::new_document()),
                meter,
            };
            (TreeBuilder::new(sink, opts.tree_builder), opts.tokenizer)
        }
        ParseKind::Fragment => {
            let sink = MeteredSink {
                inner: HtmlTreeSink::new(Html::new_fragment()),
                meter,
            };
            let context = create_element(&sink, QualName::new(None, ns!(html), local_name!("body")), Vec::new());
            let tb = TreeBuilder::new_for_fragment(sink, context, None, opts.tree_builder);
            let initial_state = tb.tokenizer_state_for_context_elem(false);
            (
                tb,
                TokenizerOpts {
                    initial_state: Some(initial_state),
                    ..opts.tokenizer
                },
            )
        }
    };
    let tokenizer = Tokenizer::new(
        WorkGate {
            tb,
            meter,
            feeding: Cell::new(true),
            noah: RefCell::new(NoahPool::default()),
        },
        tokenizer_opts,
    );
    let queue = BufferQueue::default();
    queue.push_back(StrTendril::from_slice(input));
    loop {
        if meter.exhausted() {
            return None;
        }
        // `Script` is a real `</script>` or the gate's suspension; either way
        // the loop checks the meter and feeds again, as html5ever's driver
        // does.
        if matches!(tokenizer.feed(&queue), TokenizerResult::Done) {
            break;
        }
    }
    if meter.exhausted() {
        return None;
    }
    tokenizer.sink.feeding.set(false);
    #[cfg(test)]
    hooks::parse_ended();
    tokenizer.end();
    if meter.exhausted() {
        return None;
    }
    Some(tokenizer.sink.tb.sink.finish())
}

/// Test-only counters, per thread: parses started, parses ended (the
/// tokenizer's end-of-input run), and tokens that reached the gate after the
/// meter was spent.
#[cfg(test)]
pub(super) mod hooks {
    use std::cell::Cell;

    thread_local! {
        static PARSES: Cell<u64> = const { Cell::new(0) };
        static ENDS: Cell<u64> = const { Cell::new(0) };
        static TAGS_AFTER: Cell<u64> = const { Cell::new(0) };
        static OTHERS_AFTER: Cell<u64> = const { Cell::new(0) };
    }

    pub(super) fn parse_started() {
        PARSES.with(|c| c.set(c.get() + 1));
    }

    pub(super) fn parse_ended() {
        ENDS.with(|c| c.set(c.get() + 1));
    }

    pub(super) fn token_after_exhaustion(tag: bool) {
        let counter = if tag { &TAGS_AFTER } else { &OTHERS_AFTER };
        counter.with(|c| c.set(c.get() + 1));
    }

    /// Parses started since the last call; resets the count.
    pub(in super::super) fn take_parses() -> u64 {
        PARSES.with(|c| c.replace(0))
    }

    /// Calls of `Tokenizer::end` since the last call; resets the count.
    pub(in super::super) fn take_ends() -> u64 {
        ENDS.with(|c| c.replace(0))
    }

    /// `(tag tokens, other tokens)` that reached the gate after the meter
    /// was spent, since the last call; resets both.
    pub(in super::super) fn take_tokens_after_exhaustion() -> (u64, u64) {
        (TAGS_AFTER.with(|c| c.replace(0)), OTHERS_AFTER.with(|c| c.replace(0)))
    }
}

#[cfg(test)]
mod tests {
    use super::{Attribute, LocalName, ParseMeter, QualName, StrTendril, ns};

    fn names(prefix: &str, count: usize) -> Vec<QualName> {
        (0..count)
            .map(|i| QualName::new(None, ns!(), LocalName::from(format!("{prefix}{i:02x}"))))
            .collect()
    }

    fn attrs(names: Vec<QualName>) -> Vec<Attribute> {
        names
            .into_iter()
            .map(|name| Attribute {
                name,
                value: StrTendril::new(),
            })
            .collect()
    }

    /// Design Addendum 1, A1.8: two units per attribute, and one per 16
    /// value bytes, whether the element is created or merged into.
    #[test]
    fn attributes_are_charged_two_units_each() {
        assert_eq!(ParseMeter::attrs_charge(&attrs(names("a", 64))), 128);
        let valued = vec![Attribute {
            name: QualName::new(None, ns!(), LocalName::from("title")),
            value: StrTendril::from("v".repeat(40)),
        }];
        assert_eq!(ParseMeter::attrs_charge(&valued), 2 + 40 / 16);
        assert_eq!(ParseMeter::attrs_charge(&[]), 0);
    }

    /// Design Addendum 1, A1.2: each attribute added to an element is charged
    /// one unit per 16 attributes the element holds at the moment it is
    /// inserted, rounded up. An element of 64 that gains 64 new ones holds 64,
    /// 65, … 127 in turn: 4 + 16 x 5 + 16 x 6 + 16 x 7 + 15 x 8 = 412 units on
    /// top of `attrs_charge`. Names it already holds cost no insert.
    #[test]
    fn held_attributes_are_charged_as_each_one_is_inserted() {
        let mut held: Vec<(QualName, ())> = names("h", 64).into_iter().map(|name| (name, ())).collect();
        held.sort_by(|a, b| a.0.cmp(&b.0));
        let new = attrs(names("n", 64));
        assert_eq!(ParseMeter::held_attrs_charge(&held, &new), 412);
        assert_eq!(
            ParseMeter::held_attrs_charge::<()>(&[], &new),
            156,
            "an empty element: 0 + 16 x 1 + 16 x 2 + 16 x 3 + 15 x 4"
        );
        let again = attrs(held.iter().map(|(name, ())| name.clone()).collect());
        assert_eq!(
            ParseMeter::held_attrs_charge(&held, &again),
            0,
            "every name already held"
        );
    }
}
