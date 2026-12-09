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
//!   counts the operations each tag will cause on the parser's shared entries
//!   of uncommon names and declines the call past [`ParseMeter`]'s caps on
//!   them, charges each tag token for the tokenizer's work on its attributes,
//!   ignored tags and end tags included, and charges the one tree-builder cost
//!   the sink cannot see (the "Noah's Ark" comparisons of a formatting start
//!   tag) before the tree builder runs it (B10b design, section 4.3 and
//!   Addendum 1). Once the meter is spent it stops forwarding tokens and
//!   suspends the tokenizer at the next tag.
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
use std::collections::{BTreeMap, HashMap};

use string_cache::op_count;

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

/// Units per attribute of an element created or merged into: scraper's
/// sorted insert or binary search, and the later walk, once per element
/// instance (the first, every clone, a merge).
///
/// One attribute costs about two units of work in all. B10 charged both in
/// the sink (Addendum 1, A1.8: charged at one unit, attribute-heavy tags cost
/// about 300 ns per unit, and mixed with Noah's Ark took one call past 4 ms).
/// The tokenizer's unit, its work on the attribute and interning the name,
/// is now charged at the gate for every tag token ([`ParseMeter::gate_attrs_charge`]),
/// so that the tags the tree builder ignores pay for it too (B10 review
/// R3c-2; B10b design, section 4.3). An element built from a token still pays
/// two units per attribute.
const UNITS_PER_ATTRIBUTE: u64 = 1;

/// Attribute pairs per unit of the tokenizer's duplicate check: each new
/// attribute is compared with every one the tag already has, `a(a - 1) / 2`
/// string compares of about 4 ns for a tag of `a`, about `a² / 74` units of
/// 148 ns. Charged at the gate as `ceil(a² / 64)` (B10b design, section 4.3);
/// [`super::XSS_MAX_ATTRIBUTES_PER_TAG`] keeps `a` at 64 or fewer.
const ATTRIBUTE_PAIRS_PER_UNIT: u64 = 64;

/// Headroom, in creations of dynamic names (an intern or a clone, as
/// `string_cache::op_count` counts them), for each dynamic name of a tag the
/// gate forwards: what the tree builder may still copy of it, the element's
/// copy of a start tag's name and attributes and the copy the list of active
/// formatting elements keeps, or the copy an end tag's name gets once its
/// scan has matched (`generate_implied_end_except`). The tokenizer's intern
/// and its `last_start_tag_name` copy are made before the gate sees the token,
/// so the count it reads holds them already (B10b design, Addendum 1, A1.9.4).
const OWN_CREATIONS_PER_NAME: u32 = 4;

/// The same for an `svg` or `math` start tag, whose attribute names the tree
/// builder also copies in its two passes that adjust foreign names
/// (`adjust_svg_attributes` or `adjust_mathml_attributes`, then
/// `adjust_foreign_attributes`).
const OWN_CREATIONS_PER_FOREIGN_NAME: u32 = 6;

/// Headroom past the elements of the parse for a tag whose name is dynamic:
/// an end tag's scan clones the name once for each open element it passes,
/// and there are never more open elements than elements created.
const SCAN_CREATIONS_SLACK: u32 = 2;

/// Creations per dynamic attribute of a formatting entry when the tree
/// builder reconstructs it: the entry's tag, its attribute list and the new
/// element's copy.
const RECONSTRUCTION_CREATIONS_PER_ATTRIBUTE: u32 = 3;

/// Reconstructions of the list of active formatting elements one `nobr`
/// start tag may run: one before it, and one more after the adoption agency
/// when a `nobr` is in scope (html5ever 0.39, `tree_builder/rules.rs`, the
/// `<nobr>` arm). Every other token runs at most one.
const NOBR_RECONSTRUCTIONS: u32 = 2;

/// Creations per dynamic attribute of a formatting entry in one run of the
/// adoption agency: at most eight outer iterations of four copies, two
/// creations each.
const ADOPTION_CREATIONS_PER_ATTRIBUTE: u32 = 64;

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
/// 150 ns, shared by every parse of the call, and the creations of dynamic
/// names it may cause, in total and on any one name. The meter never
/// shrinks: once spent, the call's remaining parses are declined.
///
/// A dynamic name is a tag or attribute name that is neither inline (seven
/// bytes or fewer) nor one of the parser's static names; `string_cache` keeps
/// it in one table that every parse in the process shares, and every intern,
/// clone or drop of it updates its entry. Calls that carry the same names at
/// once take turns on those entries. The patched `string_cache` counts the
/// creations (interns and clones; each is dropped once) on this thread, in
/// total and per bucket of names (`op_count`); the meter reads those counts,
/// which are exact for everything that has happened, and only bounds what
/// the next token may add (B10b design, Addendum 1, A1.9).
pub(super) struct ParseMeter {
    limit: u64,
    spent: Cell<u64>,
    /// Lookups since the last one charged (see [`WALK_STEPS_PER_UNIT`]).
    walk: Cell<u8>,
    /// The call's count of creations of dynamic names. It reads only on the
    /// thread that made the meter, and only until another meter is made on
    /// it; otherwise the meter reads as spent.
    names: op_count::Session,
    /// The most creations of dynamic names the call may cause.
    creations_limit: u32,
    /// The most of them on any one name (counted per bucket of names, which
    /// only over-counts).
    per_name_limit: u32,
    /// Elements created in the current parse, never fewer than the open
    /// elements an end tag can pass.
    elements: Cell<u32>,
    /// Set when the gate stops the call on the caps of creations; spent like
    /// the budget from then on.
    stopped: Cell<bool>,
    /// The counts the last check read.
    #[cfg(any(test, feature = "test-support"))]
    checked: Cell<(u32, u32)>,
}

/// What the next token may add to the creations of dynamic names, in total
/// and on any one name (B10b design, Addendum 1, A1.9.4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Headroom {
    total: u32,
    name: u32,
}

impl Headroom {
    const fn add(&mut self, total: u32, name: u32) {
        self.total = self.total.saturating_add(total);
        self.name = self.name.saturating_add(name);
    }
}

impl ParseMeter {
    /// A meter for one detector call; it starts the call's count of
    /// creations of dynamic names on this thread.
    pub(super) fn new(limit: u64, creations_limit: u32, per_name_limit: u32) -> Self {
        Self {
            limit,
            spent: Cell::new(0),
            walk: Cell::new(0),
            names: op_count::begin(),
            creations_limit,
            per_name_limit,
            elements: Cell::new(0),
            stopped: Cell::new(false),
            #[cfg(any(test, feature = "test-support"))]
            checked: Cell::new((0, 0)),
        }
    }

    /// Units charged so far.
    #[cfg(any(test, feature = "test-support"))]
    pub(super) const fn spent(&self) -> u64 {
        self.spent.get()
    }

    /// The creations of dynamic names since the meter was made, in total and
    /// in the busiest bucket of names, as they stand now; `u32::MAX` for both
    /// if the count cannot be read.
    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn creations(&self) -> (u32, u32) {
        op_count::read(&self.names).unwrap_or((u32::MAX, u32::MAX))
    }

    /// The counts the last check read.
    #[cfg(any(test, feature = "test-support"))]
    pub(super) const fn checked(&self) -> (u32, u32) {
        self.checked.get()
    }

    /// Whether the charges have passed the limit, or the gate stopped the
    /// call on the caps of creations of dynamic names.
    pub(super) const fn exhausted(&self) -> bool {
        self.spent.get() > self.limit || self.stopped.get()
    }

    fn charge(&self, units: u64) {
        self.spent.set(self.spent.get().saturating_add(units));
    }

    /// Stop the call: the current parse stops at this token and every later
    /// parse of the call is declined.
    fn stop(&self) {
        self.stopped.set(true);
    }

    /// Whether `room` more creations fit under both caps, read from the
    /// call's count as it stands; a count that cannot be read fits nothing.
    fn names_fit(&self, room: Headroom) -> bool {
        let Some((total, hottest)) = op_count::read(&self.names) else {
            return false;
        };
        #[cfg(any(test, feature = "test-support"))]
        self.checked.set((total, hottest));
        total.saturating_add(room.total) <= self.creations_limit
            && hottest.saturating_add(room.name) <= self.per_name_limit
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

    /// The sink's charge for an attribute list: [`UNITS_PER_ATTRIBUTE`] per
    /// attribute and one per [`VALUE_BYTES_PER_UNIT`] value bytes.
    fn attrs_charge(attrs: &[Attribute]) -> u64 {
        u64::try_from(attrs.len())
            .unwrap_or(u64::MAX)
            .saturating_mul(UNITS_PER_ATTRIBUTE)
            .saturating_add(value_bytes(attrs) / VALUE_BYTES_PER_UNIT)
    }

    /// The gate's charge for a tag token's attributes, whatever the tree
    /// builder then does with the token (B10b design, section 4.3): one unit
    /// per attribute for the tokenizer's work on it and interning its name,
    /// `ceil(a² / 64)` for the duplicate check of a tag of `a` (see
    /// [`ATTRIBUTE_PAIRS_PER_UNIT`]), and one per [`VALUE_BYTES_PER_UNIT`]
    /// value bytes for tokenizing the values.
    fn gate_attrs_charge(attrs: &[Attribute]) -> u64 {
        let a = u64::try_from(attrs.len()).unwrap_or(u64::MAX);
        a.saturating_add(a.saturating_mul(a).div_ceil(ATTRIBUTE_PAIRS_PER_UNIT))
            .saturating_add(value_bytes(attrs) / VALUE_BYTES_PER_UNIT)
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

/// The attributes of a list whose names are dynamic atoms.
fn dynamic_count(attrs: &[Attribute]) -> u32 {
    let count = attrs.iter().filter(|attr| attr.name.local.is_dynamic()).count();
    u32::try_from(count).unwrap_or(u32::MAX)
}

/// The decoded value bytes of an attribute list.
fn value_bytes(attrs: &[Attribute]) -> u64 {
    attrs.iter().fold(0u64, |sum, attr| {
        sum.saturating_add(u64::try_from(attr.value.len()).unwrap_or(u64::MAX))
    })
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
        self.meter.elements.set(self.meter.elements.get().saturating_add(1));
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

/// The HTML formatting elements: [`NOAH_NAMES`] and `a`. An end tag of one
/// runs the adoption agency, which copies formatting entries with their
/// attributes.
const FORMATTING_NAMES: [LocalName; 14] = [
    local_name!("a"),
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
/// bound on its entries and their attributes, and on the entries that carry
/// each dynamic attribute name.
///
/// One pool across names. Comparisons only run between entries of one name,
/// but the pool also bounds the list itself, which one reconstructing token
/// rebuilds whole; per-name pools would let a view spread a long list over
/// the thirteen names cheaply. The pool never shrinks and ignores markers,
/// both of which over-count. It only bounds what the next token may do: the
/// creations of dynamic names it allows for are never added to a count
/// (B10b design, Addendum 1, A1.9.4).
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
    /// For each dynamic attribute name, keyed by the atom's hash
    /// (`Atom::get_hash`, the process's keyed hash for a dynamic atom), the
    /// formatting start tags forwarded that carry it. Two names whose hashes
    /// collide share a count, which only over-counts; the pool holds no atom.
    dynamic: HashMap<u32, u32>,
    /// The largest count in `dynamic`.
    dynamic_max: u32,
    /// The counts in `dynamic` added up: the dynamic attributes of every
    /// formatting start tag forwarded.
    dynamic_total: u32,
    /// The most dynamic attributes on one formatting start tag forwarded.
    dynamic_attrs_max: u32,
    /// The most dynamic attributes on one `a` start tag forwarded. `a` is
    /// kept out of the counts above: a new `<a>` first removes the earlier
    /// one from the list (`handle_misnested_a_tags`), so one `a` entry is
    /// bounded, and a page of links that share a name does not add up.
    a_attrs_max: u32,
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

    /// Note a formatting start tag in [`NOAH_NAMES`] forwarded with
    /// `attrs`: one more entry that may carry each of its dynamic attribute
    /// names.
    fn admit_dynamic(&mut self, attrs: &[Attribute]) {
        let mut on_tag = 0u32;
        for attr in attrs.iter().filter(|attr| attr.name.local.is_dynamic()) {
            on_tag = on_tag.saturating_add(1);
            let count = self.dynamic.entry(attr.name.local.get_hash()).or_insert(0);
            *count = count.saturating_add(1);
            self.dynamic_max = self.dynamic_max.max(*count);
        }
        self.dynamic_total = self.dynamic_total.saturating_add(on_tag);
        self.dynamic_attrs_max = self.dynamic_attrs_max.max(on_tag);
    }

    /// Note an `a` start tag forwarded with `attrs`.
    fn admit_link(&mut self, attrs: &[Attribute]) {
        self.a_attrs_max = self.a_attrs_max.max(dynamic_count(attrs));
    }

    /// What `token` may add to the creations of dynamic names (B10b design,
    /// Addendum 1, A1.9.4), given the elements of the parse so far: the
    /// sum of the terms that apply to it.
    ///
    /// - Own: each dynamic name of a tag, [`OWN_CREATIONS_PER_NAME`], or
    ///   [`OWN_CREATIONS_PER_FOREIGN_NAME`] on an `svg` or `math` start tag.
    /// - Scan: a tag whose name is dynamic, one per element and
    ///   [`SCAN_CREATIONS_SLACK`].
    /// - Noah's Ark: a formatting start tag is compared with every entry,
    ///   each compare copying both attribute lists: each of its dynamic
    ///   names once per entry, and each entry's.
    /// - Reconstruction: any token may rebuild every entry and one `a`,
    ///   [`RECONSTRUCTION_CREATIONS_PER_ATTRIBUTE`] for each dynamic name; a
    ///   `nobr` start tag [`NOBR_RECONSTRUCTIONS`] times.
    /// - Adoption agency: run by the end tag of a formatting element, `a`
    ///   included, and by an `a` or `nobr` start tag while one is open,
    ///   [`ADOPTION_CREATIONS_PER_ATTRIBUTE`] for each dynamic attribute of
    ///   one entry and of one `a`. Even a plain `</a>` copies its tag once.
    fn headroom(&self, token: &Token, elements: u32) -> Headroom {
        let mut room = Headroom::default();
        let formatting = self.dynamic_total > 0 || self.a_attrs_max > 0;
        if let Token::TagToken(tag) = token {
            let start = tag.kind == TagKind::StartTag;
            let dynamic_tag = tag.name.is_dynamic();
            let attrs = dynamic_count(&tag.attrs);
            let names = attrs.saturating_add(u32::from(dynamic_tag));
            if names > 0 {
                let own = if start && (tag.name == local_name!("svg") || tag.name == local_name!("math")) {
                    OWN_CREATIONS_PER_FOREIGN_NAME
                } else {
                    OWN_CREATIONS_PER_NAME
                };
                room.add(names.saturating_mul(own), own);
            }
            if dynamic_tag {
                let scan = elements.saturating_add(SCAN_CREATIONS_SLACK);
                room.add(scan, scan);
            }
            if start && (attrs > 0 || formatting) && NOAH_NAMES.contains(&tag.name) {
                let entries = u32::try_from(self.entries).unwrap_or(u32::MAX);
                let per_name = if attrs > 0 { entries } else { 0 };
                room.add(
                    entries.saturating_mul(attrs).saturating_add(self.dynamic_total),
                    per_name.saturating_add(self.dynamic_max),
                );
            }
            let adopts = if start {
                tag.name == local_name!("a") || tag.name == local_name!("nobr")
            } else {
                FORMATTING_NAMES.contains(&tag.name)
            };
            if formatting && adopts {
                let copied = self.dynamic_attrs_max.saturating_add(self.a_attrs_max);
                room.add(
                    ADOPTION_CREATIONS_PER_ATTRIBUTE.saturating_mul(copied),
                    ADOPTION_CREATIONS_PER_ATTRIBUTE,
                );
            }
        }
        if formatting {
            let rebuilds = match token {
                Token::TagToken(tag) if tag.kind == TagKind::StartTag && tag.name == local_name!("nobr") => {
                    NOBR_RECONSTRUCTIONS
                }
                _ => 1,
            };
            let per_rebuild = RECONSTRUCTION_CREATIONS_PER_ATTRIBUTE.saturating_mul(rebuilds);
            let total = self.dynamic_total.saturating_add(self.a_attrs_max);
            let per_name = self.dynamic_max.saturating_add(u32::from(self.a_attrs_max > 0));
            room.add(per_rebuild.saturating_mul(total), per_rebuild.saturating_mul(per_name));
        }
        room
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

    /// Charge the Noah's Ark comparisons a formatting start tag will run, and
    /// note the entry it adds.
    fn charge_noah(&self, token: &Token) {
        let Token::TagToken(tag) = token else {
            return;
        };
        if tag.kind != TagKind::StartTag {
            return;
        }
        if tag.name == local_name!("a") {
            self.noah.borrow_mut().admit_link(&tag.attrs);
            return;
        }
        let Some(name) = NOAH_NAMES.iter().position(|n| *n == tag.name) else {
            return;
        };
        let units = {
            let mut pool = self.noah.borrow_mut();
            let compares = pool.admit(name, &tag.attrs);
            pool.admit_dynamic(&tag.attrs);
            pool.units(compares)
        };
        self.meter.charge(units);
    }

    /// Whether what `token` may add to the creations of dynamic names fits
    /// under the call's caps, from the count as it stands.
    fn names_fit(&self, token: &Token) -> bool {
        let room = self.noah.borrow().headroom(token, self.meter.elements.get());
        let fits = self.meter.names_fit(room);
        #[cfg(test)]
        hooks::token_checked(token, self.meter.checked(), (room.total, room.name));
        fits
    }
}

impl TokenSink for WorkGate<'_> {
    type Handle = NodeId;

    /// In this order (B10b design, section 4.2 and Addendum 1, A1.9.4):
    /// refuse once the meter is spent; stop the call and refuse unless what
    /// the token may add to the creations of dynamic names, on top of the
    /// call's count as it stands, fits under both caps; charge the
    /// tokenizer's work on a tag's attributes; charge Noah's Ark; refuse if
    /// any of that spent the meter; forward.
    fn process_token(&self, token: Token, line_number: u64) -> TokenSinkResult<NodeId> {
        if self.meter.exhausted() {
            return self.refuse(&token);
        }
        if !self.names_fit(&token) {
            self.meter.stop();
            return self.refuse(&token);
        }
        if let Token::TagToken(tag) = &token {
            self.meter.charge(ParseMeter::gate_attrs_charge(&tag.attrs));
        }
        // Charged before the tree builder runs the comparisons, so they never
        // run past the budget.
        self.charge_noah(&token);
        if self.meter.exhausted() {
            return self.refuse(&token);
        }
        let result = self.tb.process_token(token, line_number);
        #[cfg(test)]
        hooks::token_forwarded(self.meter.creations());
        result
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
    meter.elements.set(0);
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
    #[cfg(test)]
    hooks::ended();
    // What the end of input made, the tree builder's last token included,
    // must fit under both caps too (B10b design, Addendum 1, A1.9.4).
    if meter.exhausted() || !meter.names_fit(Headroom::default()) {
        meter.stop();
        return None;
    }
    Some(tokenizer.sink.tb.sink.finish())
}

/// Test-only counters, per thread: parses started, parses ended (the
/// tokenizer's end-of-input run), and tokens that reached the gate after the
/// meter was spent; and, when switched on, each forwarded token's creations
/// of dynamic names against the headroom the gate allowed it.
#[cfg(test)]
pub(super) mod hooks {
    use std::cell::{Cell, RefCell};

    use html5ever::tokenizer::Token;

    /// One forwarded token: the call's creations of dynamic names, in total
    /// and in the busiest bucket, as the gate read them before it, the
    /// headroom the gate allowed it, and the creations after the tree
    /// builder ran it.
    #[derive(Clone, Copy, Debug)]
    pub(in super::super) struct Growth {
        pub(in super::super) before: (u32, u32),
        pub(in super::super) room: (u32, u32),
        pub(in super::super) after: (u32, u32),
    }

    /// The counts before a checked token and the room it was allowed.
    type Checked = ((u32, u32), (u32, u32));

    thread_local! {
        static PARSES: Cell<u64> = const { Cell::new(0) };
        static ENDS: Cell<u64> = const { Cell::new(0) };
        static TAGS_AFTER: Cell<u64> = const { Cell::new(0) };
        static OTHERS_AFTER: Cell<u64> = const { Cell::new(0) };
        static RECORDING: Cell<bool> = const { Cell::new(false) };
        static PENDING: Cell<Option<Checked>> = const { Cell::new(None) };
        static GROWTH: RefCell<Vec<Growth>> = const { RefCell::new(Vec::new()) };
        static NAMES: RefCell<Vec<u32>> = const { RefCell::new(Vec::new()) };
        static AFTER_END: Cell<u32> = const { Cell::new(0) };
    }

    /// The next parse on this thread interns `names` dynamic names after
    /// `Tokenizer::end` returns and before the meter's last read: creations
    /// that only that read can see.
    pub(in super::super) fn create_after_end(names: u32) {
        AFTER_END.with(|c| c.set(names));
    }

    pub(super) fn ended() {
        for i in 0..AFTER_END.with(|c| c.replace(0)) {
            let _ = super::LocalName::from(format!("data-after-end-{i:05}").as_str());
        }
    }

    /// Record every forwarded token's growth from now on, or stop.
    pub(in super::super) fn record(on: bool) {
        RECORDING.with(|c| c.set(on));
        PENDING.with(|c| c.set(None));
    }

    pub(super) fn token_checked(token: &Token, before: (u32, u32), room: (u32, u32)) {
        if !RECORDING.with(Cell::get) {
            return;
        }
        PENDING.with(|c| c.set(Some((before, room))));
        if let Token::TagToken(tag) = token {
            NAMES.with(|names| {
                let mut names = names.borrow_mut();
                if tag.name.is_dynamic() {
                    names.push(tag.name.get_hash());
                }
                for attr in tag.attrs.iter().filter(|attr| attr.name.local.is_dynamic()) {
                    names.push(attr.name.local.get_hash());
                }
            });
        }
    }

    pub(super) fn token_forwarded(after: (u32, u32)) {
        if let Some((before, room)) = PENDING.with(Cell::take) {
            GROWTH.with(|growth| growth.borrow_mut().push(Growth { before, room, after }));
        }
    }

    /// The tokens recorded since the last call, and the hashes of the
    /// dynamic names their tags carried; resets both.
    pub(in super::super) fn take_growth() -> (Vec<Growth>, Vec<u32>) {
        (GROWTH.with(RefCell::take), NAMES.with(RefCell::take))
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

    /// B10b design, section 4.3: an attribute's two units are split between
    /// the gate, which charges every tag token one per attribute, the
    /// duplicate check as `ceil(a² / 64)` and one per 16 value bytes, and
    /// the sink, which charges an element created or merged into one per
    /// attribute and one per 16 value bytes. An element built from a token
    /// still pays two units per attribute (Addendum 1, A1.8).
    #[test]
    fn attribute_list_charges_at_the_gate_and_in_the_sink() {
        let wide = attrs(names("a", 64));
        assert_eq!(ParseMeter::attrs_charge(&wide), 64, "sink: one unit per attribute");
        assert_eq!(
            ParseMeter::gate_attrs_charge(&wide),
            64 + 64,
            "gate: one per attribute and 64 x 64 / 64 for the duplicate check"
        );
        let ten = attrs(names("a", 10));
        assert_eq!(ParseMeter::gate_attrs_charge(&ten), 10 + 2, "ceil(100 / 64) = 2");
        assert_eq!(ParseMeter::gate_attrs_charge(&attrs(names("a", 1))), 1 + 1);
        let valued = vec![Attribute {
            name: QualName::new(None, ns!(), LocalName::from("title")),
            value: StrTendril::from("v".repeat(40)),
        }];
        assert_eq!(ParseMeter::attrs_charge(&valued), 1 + 40 / 16);
        assert_eq!(ParseMeter::gate_attrs_charge(&valued), 1 + 1 + 40 / 16);
        assert_eq!(ParseMeter::attrs_charge(&[]), 0);
        assert_eq!(ParseMeter::gate_attrs_charge(&[]), 0);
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
