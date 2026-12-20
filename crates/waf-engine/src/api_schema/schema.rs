//! Compiled JSON schemas and their bounded validator (C02).
//!
//! Schemas are compiled once, at import, into an arena of [`SchemaNode`]s.
//! A `$ref` is a node that points at the node of its target, so a recursive
//! schema is a cycle in the arena rather than an infinite tree; the
//! validator is bounded by the depth of the value it walks and by a step
//! budget, never by the schema.
//!
//! What a node checks is the subset `docs/api-security.md` lists: `type`
//! (one or a list), `nullable` (3.0), `enum`, `const`, `format` (a fixed
//! list), `minimum` / `maximum` and their exclusive forms (3.0 booleans and
//! 3.1 numbers), `multipleOf`, `minLength` / `maxLength`, `pattern`,
//! `items`, `minItems` / `maxItems`, `properties`, `required`,
//! `additionalProperties`, `minProperties` / `maxProperties`, `allOf`,
//! `anyOf` and `oneOf`.

use std::collections::HashMap;
use std::fmt::Write as _;

use regex::Regex;
use serde_json::Value;
use waf_common::api_security::ViolationKind;

/// Index of a node in a [`SchemaArena`].
pub type NodeId = u32;

/// A JSON type, as a bit in [`SchemaNode::types`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonType {
    Null,
    Boolean,
    Integer,
    Number,
    String,
    Array,
    Object,
}

impl JsonType {
    /// The type named `name` in a schema.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "null" => Self::Null,
            "boolean" => Self::Boolean,
            "integer" => Self::Integer,
            "number" => Self::Number,
            "string" => Self::String,
            "array" => Self::Array,
            "object" => Self::Object,
            _ => return None,
        })
    }

    const fn bit(self) -> u8 {
        match self {
            Self::Null => 1,
            Self::Boolean => 1 << 1,
            Self::Integer => 1 << 2,
            Self::Number => 1 << 3,
            Self::String => 1 << 4,
            Self::Array => 1 << 5,
            Self::Object => 1 << 6,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Boolean => "boolean",
            Self::Integer => "integer",
            Self::Number => "number",
            Self::String => "string",
            Self::Array => "array",
            Self::Object => "object",
        }
    }

    const ALL: [Self; 7] = [
        Self::Null,
        Self::Boolean,
        Self::Integer,
        Self::Number,
        Self::String,
        Self::Array,
        Self::Object,
    ];
}

/// A set of [`JsonType`]s; empty means any type.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TypeSet(u8);

impl TypeSet {
    /// Add `ty`.
    pub const fn insert(&mut self, ty: JsonType) {
        self.0 |= ty.bit();
    }

    /// Whether `ty` is in the set.
    #[must_use]
    pub const fn contains(self, ty: JsonType) -> bool {
        self.0 & ty.bit() != 0
    }

    /// Whether the set constrains nothing.
    #[must_use]
    pub const fn is_any(self) -> bool {
        self.0 == 0
    }

    fn names(self) -> String {
        JsonType::ALL
            .iter()
            .filter(|t| self.contains(**t))
            .map(|t| t.name())
            .collect::<Vec<_>>()
            .join("|")
    }

    /// Whether `value` is of a type in the set. An integer-valued number is
    /// an `integer`, and every integer is a `number`.
    fn admits(self, value: &Value) -> bool {
        if self.is_any() {
            return true;
        }
        match value {
            Value::Null => self.contains(JsonType::Null),
            Value::Bool(_) => self.contains(JsonType::Boolean),
            Value::Number(n) => {
                self.contains(JsonType::Number) || (self.contains(JsonType::Integer) && number_is_integer(n))
            }
            Value::String(_) => self.contains(JsonType::String),
            Value::Array(_) => self.contains(JsonType::Array),
            Value::Object(_) => self.contains(JsonType::Object),
        }
    }
}

fn number_is_integer(n: &serde_json::Number) -> bool {
    n.is_i64() || n.is_u64() || n.as_f64().is_some_and(|f| f.is_finite() && f.fract() == 0.0)
}

/// The formats the validator checks. Others are reported at import and not
/// enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    DateTime,
    Date,
    Time,
    Email,
    Uuid,
    Ipv4,
    Ipv6,
    Uri,
    Hostname,
    Int32,
    Int64,
    Float,
    Double,
    Byte,
}

impl Format {
    /// The format named `name`. `Known(None)` for the annotation-only
    /// formats (`binary`, `password`), `Unknown` for a format the validator
    /// does not know.
    #[must_use]
    pub fn parse(name: &str) -> FormatLookup {
        FormatLookup::Known(Some(match name {
            "date-time" => Self::DateTime,
            "date" => Self::Date,
            "time" => Self::Time,
            "email" => Self::Email,
            "uuid" => Self::Uuid,
            "ipv4" => Self::Ipv4,
            "ipv6" => Self::Ipv6,
            "uri" => Self::Uri,
            "hostname" => Self::Hostname,
            "int32" => Self::Int32,
            "int64" => Self::Int64,
            "float" => Self::Float,
            "double" => Self::Double,
            "byte" => Self::Byte,
            "binary" | "password" => return FormatLookup::Known(None),
            _ => return FormatLookup::Unknown,
        }))
    }

    const fn name(self) -> &'static str {
        match self {
            Self::DateTime => "date-time",
            Self::Date => "date",
            Self::Time => "time",
            Self::Email => "email",
            Self::Uuid => "uuid",
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
            Self::Uri => "uri",
            Self::Hostname => "hostname",
            Self::Int32 => "int32",
            Self::Int64 => "int64",
            Self::Float => "float",
            Self::Double => "double",
            Self::Byte => "byte",
        }
    }

    /// Whether `value` satisfies the format. A format constrains only the
    /// values of the type it is about; others pass.
    fn admits(self, value: &Value) -> bool {
        match (self, value) {
            (Self::Int32, Value::Number(n)) => n.as_i64().is_some_and(|i| i32::try_from(i).is_ok()),
            (Self::Int64, Value::Number(n)) => n.is_i64() || (n.as_f64().is_some_and(|f| f.fract() != 0.0)),
            (Self::Float, Value::Number(n)) => n.as_f64().is_some_and(|f| f.abs() <= f64::from(f32::MAX)),
            (Self::DateTime, Value::String(s)) => chrono::DateTime::parse_from_rfc3339(s).is_ok(),
            (Self::Date, Value::String(s)) => s.len() == 10 && chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d").is_ok(),
            (Self::Time, Value::String(s)) => chrono::DateTime::parse_from_rfc3339(&format!("1970-01-01T{s}")).is_ok(),
            (Self::Email, Value::String(s)) => is_email(s),
            (Self::Uuid, Value::String(s)) => s.len() == 36 && uuid::Uuid::try_parse(s).is_ok(),
            (Self::Ipv4, Value::String(s)) => s.parse::<std::net::Ipv4Addr>().is_ok(),
            (Self::Ipv6, Value::String(s)) => s.parse::<std::net::Ipv6Addr>().is_ok(),
            (Self::Uri, Value::String(s)) => is_uri(s),
            (Self::Hostname, Value::String(s)) => is_hostname(s),
            (Self::Byte, Value::String(s)) => {
                use base64::Engine as _;
                base64::engine::general_purpose::STANDARD.decode(s).is_ok()
            }
            _ => true,
        }
    }
}

fn is_email(s: &str) -> bool {
    if s.len() > 254 || s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    match s.rsplit_once('@') {
        Some((local, domain)) => !local.is_empty() && local.len() <= 64 && is_hostname(domain) && domain.contains('.'),
        None => false,
    }
}

fn is_uri(s: &str) -> bool {
    let Some((scheme, rest)) = s.split_once(':') else {
        return false;
    };
    let mut chars = scheme.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        && !rest.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn is_hostname(s: &str) -> bool {
    let s = s.strip_suffix('.').unwrap_or(s);
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

/// What [`Format::parse`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatLookup {
    /// A checked format, or `None` for an annotation-only one.
    Known(Option<Format>),
    /// Not a format the validator knows.
    Unknown,
}

/// A numeric bound.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Bound {
    pub value: f64,
    pub exclusive: bool,
}

/// What an object allows beyond its `properties`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Additional {
    #[default]
    Any,
    Deny,
    Schema(NodeId),
}

/// OpenAPI `discriminator` object: picks the concrete variant schema by
/// reading `property_name` on an object.
#[derive(Debug, Clone)]
pub struct Discriminator {
    pub property_name: String,
    pub mapping: HashMap<String, NodeId>,
}

/// One compiled schema.
#[derive(Debug, Clone, Default)]
pub struct SchemaNode {
    /// `false` schema: nothing is valid.
    pub never: bool,
    /// The `$ref` target, validated before this node's own keywords.
    pub reference: Option<NodeId>,
    pub types: TypeSet,
    pub enum_values: Option<Vec<Value>>,
    pub format: Option<Format>,
    pub minimum: Option<Bound>,
    pub maximum: Option<Bound>,
    pub multiple_of: Option<f64>,
    pub min_length: Option<u64>,
    pub max_length: Option<u64>,
    pub pattern: Option<Regex>,
    pub items: Option<NodeId>,
    pub min_items: Option<u64>,
    pub max_items: Option<u64>,
    pub properties: HashMap<String, NodeId>,
    pub required: Vec<String>,
    pub additional: Additional,
    pub min_properties: Option<u64>,
    pub max_properties: Option<u64>,
    pub all_of: Vec<NodeId>,
    pub any_of: Vec<NodeId>,
    pub one_of: Vec<NodeId>,
    /// JSON Schema `not`: value must NOT match this subschema.
    pub not: Option<NodeId>,
    /// OpenAPI `discriminator`: routes object validation by property value.
    pub discriminator: Option<Discriminator>,
}

/// Every compiled schema of one document.
#[derive(Debug, Clone, Default)]
pub struct SchemaArena {
    nodes: Vec<SchemaNode>,
}

impl SchemaArena {
    /// Reserve a node; filled later with [`Self::set`].
    pub fn alloc(&mut self) -> NodeId {
        self.nodes.push(SchemaNode::default());
        NodeId::try_from(self.nodes.len().saturating_sub(1)).unwrap_or(NodeId::MAX)
    }

    /// Fill node `id`.
    pub fn set(&mut self, id: NodeId, node: SchemaNode) {
        if let Some(slot) = self.nodes.get_mut(id as usize) {
            *slot = node;
        }
    }

    /// Node `id`.
    #[must_use]
    pub fn get(&self, id: NodeId) -> Option<&SchemaNode> {
        self.nodes.get(id as usize)
    }

    /// Number of nodes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Whether no node was compiled.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// The types node `id` declares, following `$ref` (a bounded number of
    /// hops), to decide how a parameter's text is read.
    #[must_use]
    pub fn declared_types(&self, mut id: NodeId) -> TypeSet {
        for _ in 0..16 {
            let Some(node) = self.get(id) else {
                return TypeSet::default();
            };
            if !node.types.is_any() {
                return node.types;
            }
            match node.reference {
                Some(next) => id = next,
                None => return node.types,
            }
        }
        TypeSet::default()
    }

    /// The `items` node of `id`, following `$ref`.
    #[must_use]
    pub fn items_of(&self, mut id: NodeId) -> Option<NodeId> {
        for _ in 0..16 {
            let node = self.get(id)?;
            if node.items.is_some() {
                return node.items;
            }
            id = node.reference?;
        }
        None
    }
}

/// One way a request broke its contract. `location` names where (`query.limit`,
/// `body.items[2].name`), never the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    pub kind: ViolationKind,
    pub location: String,
    pub detail: String,
}

/// Longest location rendered in a violation.
const MAX_LOCATION_CHARS: usize = 160;

/// Most violations kept for one request.
pub const MAX_VIOLATIONS: usize = 8;

/// One step of a location.
#[derive(Debug, Clone, Copy)]
enum Seg<'v> {
    Key(&'v str),
    Index(usize),
}

/// Text that is safe in a log line: printable, bounded.
#[must_use]
pub fn sanitize(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for c in text.chars().take(max_chars) {
        if c.is_control() {
            out.push('?');
        } else {
            out.push(c);
        }
    }
    if text.chars().count() > max_chars {
        out.push('~');
    }
    out
}

/// Validates values against one arena within a step budget.
pub struct Validator<'a> {
    arena: &'a SchemaArena,
    steps_left: u32,
    max_depth: usize,
    pub deny_unknown_fields: bool,
    pub violations: Vec<Violation>,
    /// The step budget ran out; the rest of the value was not validated.
    pub exhausted: bool,
}

impl<'a> Validator<'a> {
    #[must_use]
    pub const fn new(arena: &'a SchemaArena, max_steps: u32, max_depth: usize) -> Self {
        Self {
            arena,
            steps_left: max_steps,
            max_depth,
            deny_unknown_fields: false,
            violations: Vec::new(),
            exhausted: false,
        }
    }

    /// Enable reporting undocumented properties on objects that declare
    /// `properties` even when `additionalProperties` was omitted.
    #[must_use]
    pub const fn with_deny_unknown_fields(mut self, deny: bool) -> Self {
        self.deny_unknown_fields = deny;
        self
    }

    /// Validate `value` against node `id`; violations are recorded with
    /// `root` (`body`, `query.limit`, ...) as the start of their location.
    pub fn validate(&mut self, id: NodeId, value: &Value, root: &str) {
        let mut loc = Vec::new();
        self.check(id, value, root, &mut loc, 0, true);
        if self.exhausted && self.violations.len() < MAX_VIOLATIONS {
            self.violations.push(Violation {
                kind: ViolationKind::Limit,
                location: root.to_owned(),
                detail: "validation step budget exhausted".to_owned(),
            });
        }
    }

    fn render(root: &str, loc: &[Seg<'_>]) -> String {
        let mut out = String::from(root);
        for seg in loc {
            if out.len() > MAX_LOCATION_CHARS {
                out.push('~');
                break;
            }
            match seg {
                Seg::Key(k) => {
                    out.push('.');
                    out.push_str(&sanitize(k, 64));
                }
                Seg::Index(i) => {
                    let _ = write!(out, "[{i}]");
                }
            }
        }
        out
    }

    fn fail(&mut self, record: bool, kind: ViolationKind, root: &str, loc: &[Seg<'_>], detail: String) -> bool {
        if record && self.violations.len() < MAX_VIOLATIONS {
            self.violations.push(Violation {
                kind,
                location: Self::render(root, loc),
                detail,
            });
        }
        false
    }

    /// Whether `value` is valid against `id`. With `record` the reasons are
    /// kept; without it (inside `anyOf` / `oneOf`) the first failure returns.
    fn check<'v>(
        &mut self,
        id: NodeId,
        value: &'v Value,
        root: &str,
        loc: &mut Vec<Seg<'v>>,
        depth: usize,
        record: bool,
    ) -> bool {
        if self.steps_left == 0 {
            self.exhausted = true;
            return false;
        }
        self.steps_left -= 1;
        if depth > self.max_depth {
            return self.fail(
                record,
                ViolationKind::Limit,
                root,
                loc,
                format!("nested deeper than {}", self.max_depth),
            );
        }
        let arena = self.arena;
        let Some(node) = arena.get(id) else {
            return true;
        };
        if node.never {
            return self.fail(
                record,
                ViolationKind::UnknownField,
                root,
                loc,
                "no value is allowed here".to_owned(),
            );
        }
        let mut ok = true;
        if let Some(target) = node.reference {
            ok &= self.check(target, value, root, loc, depth + 1, record);
            if !ok && !record {
                return false;
            }
        }
        if !node.types.admits(value) {
            return self.fail(
                record,
                ViolationKind::TypeMismatch,
                root,
                loc,
                format!("expected {}", node.types.names()),
            );
        }
        ok &= self.check_scalar(node, value, root, loc, record);
        if !ok && !record {
            return false;
        }
        ok &= match value {
            Value::Array(items) => self.check_array(node, items, root, loc, depth, record),
            Value::Object(map) => self.check_object(node, map, root, loc, depth, record),
            _ => true,
        };
        if !ok && !record {
            return false;
        }
        ok & self.check_composition(node, value, root, loc, depth, record)
    }

    fn check_scalar(&mut self, node: &SchemaNode, value: &Value, root: &str, loc: &[Seg<'_>], record: bool) -> bool {
        if let Some(values) = &node.enum_values
            && !values.iter().any(|v| json_equal(v, value))
        {
            return self.fail(
                record,
                ViolationKind::Constraint,
                root,
                loc,
                "not one of the allowed values".to_owned(),
            );
        }
        if let Some(format) = node.format
            && !format.admits(value)
        {
            return self.fail(
                record,
                ViolationKind::Constraint,
                root,
                loc,
                format!("not a valid {}", format.name()),
            );
        }
        match value {
            Value::Number(n) => {
                let Some(f) = n.as_f64() else {
                    return true;
                };
                if let Some(b) = node.minimum
                    && (f < b.value || (b.exclusive && f <= b.value))
                {
                    return self.fail(
                        record,
                        ViolationKind::Constraint,
                        root,
                        loc,
                        "below the minimum".to_owned(),
                    );
                }
                if let Some(b) = node.maximum
                    && (f > b.value || (b.exclusive && f >= b.value))
                {
                    return self.fail(
                        record,
                        ViolationKind::Constraint,
                        root,
                        loc,
                        "above the maximum".to_owned(),
                    );
                }
                if let Some(m) = node.multiple_of
                    && m > 0.0
                    && ((f / m) - (f / m).round()).abs() > 1e-9
                {
                    return self.fail(
                        record,
                        ViolationKind::Constraint,
                        root,
                        loc,
                        "not a multiple".to_owned(),
                    );
                }
                true
            }
            Value::String(s) => {
                let len = u64::try_from(s.chars().count()).unwrap_or(u64::MAX);
                if node.min_length.is_some_and(|m| len < m) {
                    return self.fail(record, ViolationKind::Constraint, root, loc, "too short".to_owned());
                }
                if node.max_length.is_some_and(|m| len > m) {
                    return self.fail(record, ViolationKind::Constraint, root, loc, "too long".to_owned());
                }
                if let Some(re) = &node.pattern
                    && !re.is_match(s)
                {
                    return self.fail(
                        record,
                        ViolationKind::Constraint,
                        root,
                        loc,
                        "does not match the pattern".to_owned(),
                    );
                }
                true
            }
            _ => true,
        }
    }

    fn check_array<'v>(
        &mut self,
        node: &SchemaNode,
        items: &'v [Value],
        root: &str,
        loc: &mut Vec<Seg<'v>>,
        depth: usize,
        record: bool,
    ) -> bool {
        let len = u64::try_from(items.len()).unwrap_or(u64::MAX);
        if node.min_items.is_some_and(|m| len < m) {
            return self.fail(record, ViolationKind::Constraint, root, loc, "too few items".to_owned());
        }
        if node.max_items.is_some_and(|m| len > m) {
            return self.fail(
                record,
                ViolationKind::Constraint,
                root,
                loc,
                "too many items".to_owned(),
            );
        }
        let Some(item_schema) = node.items else {
            return true;
        };
        let mut ok = true;
        for (i, item) in items.iter().enumerate() {
            loc.push(Seg::Index(i));
            let item_ok = self.check(item_schema, item, root, loc, depth + 1, record);
            loc.pop();
            ok &= item_ok;
            if (!ok && !record) || self.exhausted || self.violations.len() >= MAX_VIOLATIONS {
                break;
            }
        }
        ok
    }

    fn check_object<'v>(
        &mut self,
        node: &SchemaNode,
        map: &'v serde_json::Map<String, Value>,
        root: &str,
        loc: &mut Vec<Seg<'v>>,
        depth: usize,
        record: bool,
    ) -> bool {
        let len = u64::try_from(map.len()).unwrap_or(u64::MAX);
        if node.min_properties.is_some_and(|m| len < m) {
            return self.fail(
                record,
                ViolationKind::Constraint,
                root,
                loc,
                "too few properties".to_owned(),
            );
        }
        if node.max_properties.is_some_and(|m| len > m) {
            return self.fail(
                record,
                ViolationKind::Constraint,
                root,
                loc,
                "too many properties".to_owned(),
            );
        }
        let mut ok = true;
        for name in &node.required {
            if !map.contains_key(name) {
                ok = self.fail(
                    record,
                    ViolationKind::MissingRequired,
                    root,
                    loc,
                    format!("required property '{}' is missing", sanitize(name, 64)),
                );
                if !record {
                    return false;
                }
            }
        }
        for (key, child) in map {
            if self.exhausted || (record && self.violations.len() >= MAX_VIOLATIONS) {
                break;
            }
            let schema = match (node.properties.get(key).copied(), node.additional) {
                (Some(id), _) | (None, Additional::Schema(id)) => id,
                (None, Additional::Any) if self.deny_unknown_fields && !node.properties.is_empty() => {
                    loc.push(Seg::Key(key));
                    ok = self.fail(
                        record,
                        ViolationKind::UnknownField,
                        root,
                        loc,
                        "property not in the schema".to_owned(),
                    );
                    loc.pop();
                    if !record {
                        return false;
                    }
                    continue;
                }
                (None, Additional::Any) => continue,
                (None, Additional::Deny) => {
                    loc.push(Seg::Key(key));
                    ok = self.fail(
                        record,
                        ViolationKind::UnknownField,
                        root,
                        loc,
                        "property not in the schema".to_owned(),
                    );
                    loc.pop();
                    if !record {
                        return false;
                    }
                    continue;
                }
            };
            loc.push(Seg::Key(key));
            let child_ok = self.check(schema, child, root, loc, depth + 1, record);
            loc.pop();
            ok &= child_ok;
            if !ok && !record {
                return false;
            }
        }
        ok
    }

    fn check_composition<'v>(
        &mut self,
        node: &SchemaNode,
        value: &'v Value,
        root: &str,
        loc: &mut Vec<Seg<'v>>,
        depth: usize,
        record: bool,
    ) -> bool {
        let mut ok = true;
        for id in &node.all_of {
            ok &= self.check(*id, value, root, loc, depth + 1, record);
            if !ok && !record {
                return false;
            }
        }
        if !node.any_of.is_empty() {
            let mut any = false;
            for id in &node.any_of {
                if self.check(*id, value, root, loc, depth + 1, false) {
                    any = true;
                    break;
                }
                if self.exhausted {
                    return false;
                }
            }
            if !any {
                ok = self.fail(
                    record,
                    ViolationKind::TypeMismatch,
                    root,
                    loc,
                    "matches none of anyOf".to_owned(),
                );
            }
        }
        if !node.one_of.is_empty() {
            let mut matched = 0_usize;
            for id in &node.one_of {
                if self.check(*id, value, root, loc, depth + 1, false) {
                    matched += 1;
                }
                if self.exhausted {
                    return false;
                }
            }
            if matched != 1 {
                ok = self.fail(
                    record,
                    ViolationKind::TypeMismatch,
                    root,
                    loc,
                    format!("matches {matched} of oneOf, not exactly one"),
                );
            }
        }
        if let Some(not_id) = node.not {
            let matched = self.check(not_id, value, root, loc, depth + 1, false);
            if self.exhausted {
                return false;
            }
            if matched {
                ok = self.fail(
                    record,
                    ViolationKind::Constraint,
                    root,
                    loc,
                    "matches forbidden `not` schema".to_owned(),
                );
            }
        }
        if let Some(disc) = &node.discriminator
            && let Some(obj) = value.as_object()
        {
            match obj.get(&disc.property_name).and_then(Value::as_str) {
                None => {
                    ok = self.fail(
                        record,
                        ViolationKind::MissingRequired,
                        root,
                        loc,
                        format!(
                            "discriminator property '{}' is missing or not a string",
                            sanitize(&disc.property_name, 64)
                        ),
                    );
                }
                Some(tag) => {
                    if let Some(&target_id) = disc.mapping.get(tag) {
                        ok &= self.check(target_id, value, root, loc, depth + 1, record);
                    } else if !disc.mapping.is_empty() {
                        ok = self.fail(
                            record,
                            ViolationKind::Constraint,
                            root,
                            loc,
                            format!(
                                "discriminator '{}' value '{}' is not mapped",
                                sanitize(&disc.property_name, 64),
                                sanitize(tag, 64)
                            ),
                        );
                    }
                }
            }
        }
        ok
    }
}

/// JSON equality with numbers compared by value (`1` equals `1.0`).
fn json_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(lhs), Value::Number(rhs)) => match (lhs.as_f64(), rhs.as_f64()) {
            (Some(l), Some(r)) => (l - r).abs() < f64::EPSILON,
            _ => lhs == rhs,
        },
        _ => a == b,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn arena_with(node: SchemaNode) -> (SchemaArena, NodeId) {
        let mut arena = SchemaArena::default();
        let id = arena.alloc();
        arena.set(id, node);
        (arena, id)
    }

    #[test]
    fn integers_are_numbers_and_whole_floats_are_integers() {
        let mut types = TypeSet::default();
        types.insert(JsonType::Integer);
        assert!(types.admits(&json!(3)));
        assert!(types.admits(&json!(3.0)));
        assert!(!types.admits(&json!(3.5)));
        assert!(!types.admits(&json!("3")));
        let mut number = TypeSet::default();
        number.insert(JsonType::Number);
        assert!(number.admits(&json!(7)));
    }

    #[test]
    fn formats_check_their_own_type_only() {
        assert!(Format::DateTime.admits(&json!("2026-12-15T10:00:00Z")));
        assert!(!Format::DateTime.admits(&json!("yesterday")));
        assert!(Format::Date.admits(&json!("2026-12-15")));
        assert!(!Format::Date.admits(&json!("2026-13-15")));
        assert!(Format::Time.admits(&json!("10:00:00+04:00")));
        assert!(Format::Email.admits(&json!("ops@example.org")));
        assert!(!Format::Email.admits(&json!("ops@localhost")));
        assert!(Format::Uuid.admits(&json!("123e4567-e89b-12d3-a456-426614174000")));
        assert!(!Format::Uuid.admits(&json!("{123e4567-e89b-12d3-a456-426614174000}")));
        assert!(Format::Ipv4.admits(&json!("192.0.2.1")));
        assert!(!Format::Ipv6.admits(&json!("192.0.2.1")));
        assert!(Format::Uri.admits(&json!("https://example.org/a")));
        assert!(!Format::Uri.admits(&json!("/relative")));
        assert!(Format::Int32.admits(&json!(2_147_483_647)));
        assert!(!Format::Int32.admits(&json!(2_147_483_648_i64)));
        assert!(Format::Byte.admits(&json!("aGVsbG8=")));
        assert!(!Format::Byte.admits(&json!("not base64!")));
        assert!(Format::Email.admits(&json!(5)), "a format leaves other types alone");
        assert_eq!(Format::parse("binary"), FormatLookup::Known(None));
        assert_eq!(Format::parse("credit-card"), FormatLookup::Unknown);
    }

    #[test]
    fn an_object_reports_missing_unknown_and_nested_type_errors() {
        let mut arena = SchemaArena::default();
        let root = arena.alloc();
        let name = arena.alloc();
        let age = arena.alloc();
        let mut string = SchemaNode::default();
        string.types.insert(JsonType::String);
        string.max_length = Some(5);
        arena.set(name, string);
        let mut int = SchemaNode::default();
        int.types.insert(JsonType::Integer);
        int.minimum = Some(Bound {
            value: 0.0,
            exclusive: false,
        });
        arena.set(age, int);
        let mut obj = SchemaNode::default();
        obj.types.insert(JsonType::Object);
        obj.properties.insert("name".into(), name);
        obj.properties.insert("age".into(), age);
        obj.required = vec!["name".into()];
        obj.additional = Additional::Deny;
        arena.set(root, obj);

        let mut v = Validator::new(&arena, 10_000, 32);
        v.validate(root, &json!({ "name": "ok" }), "body");
        assert!(v.violations.is_empty(), "{:?}", v.violations);

        let mut v = Validator::new(&arena, 10_000, 32);
        v.validate(root, &json!({ "age": "x", "extra": 1 }), "body");
        let kinds: Vec<ViolationKind> = v.violations.iter().map(|x| x.kind).collect();
        assert!(kinds.contains(&ViolationKind::MissingRequired));
        assert!(kinds.contains(&ViolationKind::UnknownField));
        assert!(kinds.contains(&ViolationKind::TypeMismatch));
        assert!(v.violations.iter().any(|x| x.location == "body.extra"));
        assert!(v.violations.iter().any(|x| x.location == "body.age"));

        let mut v = Validator::new(&arena, 10_000, 32);
        v.validate(root, &json!({ "name": "toolongname", "age": -1 }), "body");
        assert_eq!(v.violations.len(), 2);
        assert!(v.violations.iter().all(|x| x.kind == ViolationKind::Constraint));
    }

    #[test]
    fn one_of_needs_exactly_one_match_and_any_of_at_least_one() {
        let mut arena = SchemaArena::default();
        let s = arena.alloc();
        let n = arena.alloc();
        let root = arena.alloc();
        let mut string = SchemaNode::default();
        string.types.insert(JsonType::String);
        arena.set(s, string);
        let mut number = SchemaNode::default();
        number.types.insert(JsonType::Number);
        arena.set(n, number);
        arena.set(
            root,
            SchemaNode {
                one_of: vec![s, n, n],
                ..SchemaNode::default()
            },
        );
        let mut v = Validator::new(&arena, 1000, 8);
        v.validate(root, &json!("x"), "body");
        assert!(v.violations.is_empty(), "{:?}", v.violations);
        let mut v = Validator::new(&arena, 1000, 8);
        v.validate(root, &json!(1), "body");
        assert_eq!(v.violations.len(), 1, "two branches match");
        let (arena, id) = arena_with(SchemaNode {
            any_of: vec![s, n],
            ..SchemaNode::default()
        });
        // Node ids 0 and 1 do not exist in this arena: a missing node accepts.
        let mut v = Validator::new(&arena, 1000, 8);
        v.validate(id, &json!(true), "body");
        assert!(v.violations.is_empty(), "{:?}", v.violations);
    }

    #[test]
    fn depth_and_steps_are_bounded() {
        let mut arena = SchemaArena::default();
        let root = arena.alloc();
        // A recursive schema: an array of itself.
        arena.set(
            root,
            SchemaNode {
                items: Some(root),
                ..SchemaNode::default()
            },
        );
        let mut deep = json!(1);
        for _ in 0..40 {
            deep = json!([deep]);
        }
        let mut v = Validator::new(&arena, 100_000, 16);
        v.validate(root, &deep, "body");
        assert_eq!(v.violations.first().map(|x| x.kind), Some(ViolationKind::Limit));

        let wide = Value::Array(vec![json!(1); 500]);
        let mut v = Validator::new(&arena, 100, 16);
        v.validate(root, &wide, "body");
        assert!(v.exhausted);
        assert!(v.violations.iter().any(|x| x.kind == ViolationKind::Limit));
    }

    #[test]
    fn sanitize_bounds_and_escapes() {
        assert_eq!(sanitize("a\nb", 10), "a?b");
        assert_eq!(sanitize("abcdef", 3), "abc~");
    }
}
