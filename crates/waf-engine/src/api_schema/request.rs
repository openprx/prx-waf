//! A request against its site's compiled API contract (C02).
//!
//! The header phase ([`ApiSite::check_head`]) matches the route, checks the
//! path, query and header parameters and the body's media type, and decides
//! whether the body is to be validated. A body to validate is collected,
//! bounded by `[api_security] max_body_bytes`, by a [`BodyCapture`] that the
//! engine feeds every body window; [`BodyCapture::finish`] parses and
//! validates it once the body is complete.

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::Value;
use waf_common::api_security::{ApiPolicy, SchemaMode, ViolationKind};

use super::inventory::normalize_path;
use super::matcher::{MAX_SEGMENTS, percent_decode, request_segments};
use super::schema::{JsonType, MAX_VIOLATIONS, NodeId, SchemaArena, Validator, Violation, sanitize};
use super::spec::{CompiledSpec, Operation};

/// Most query parameters read; a request with more is a `limit` violation.
const MAX_QUERY_PARAMS: usize = 256;

/// Validation steps one request body may take.
const MAX_BODY_STEPS: u32 = 200_000;

/// Validation steps of the parameters of one request.
const MAX_PARAM_STEPS: u32 = 20_000;

/// One site's compiled API policy.
#[derive(Debug)]
pub struct ApiSite {
    pub host_code: String,
    /// The `api_policy_versions` row in force.
    pub version: i64,
    pub policy: ApiPolicy,
    pub spec: Option<Arc<CompiledSpec>>,
    /// The mode of each operation of `spec`.
    op_modes: Vec<SchemaMode>,
}

/// What the header phase found.
#[derive(Debug)]
pub struct HeadCheck {
    /// The route the inventory counts: a documented template or a
    /// normalised path.
    pub route: String,
    /// Whether the method and route are documented.
    pub documented: bool,
    /// The mode the violations are handled in.
    pub mode: SchemaMode,
    pub violations: Vec<Violation>,
    /// The body still to validate.
    pub capture: Option<BodyCapture>,
}

/// Validator limits from `[api_security]`.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_body_bytes: usize,
    pub max_depth: usize,
}

impl ApiSite {
    #[must_use]
    pub fn new(host_code: String, version: i64, policy: ApiPolicy, spec: Option<Arc<CompiledSpec>>) -> Self {
        let op_modes = spec.as_ref().map_or_else(Vec::new, |s| {
            s.operations
                .iter()
                .map(|op| policy.mode_of(op.method, &op.template))
                .collect()
        });
        Self {
            host_code,
            version,
            policy,
            spec,
            op_modes,
        }
    }

    /// Match and check the head of a request.
    #[must_use]
    pub fn check_head(
        self: &Arc<Self>,
        method: &str,
        path: &str,
        query: &str,
        headers: &HashMap<String, String>,
        limits: Limits,
        validate: bool,
    ) -> HeadCheck {
        let Some(spec) = &self.spec else {
            return HeadCheck {
                route: normalize_path(path),
                documented: false,
                mode: SchemaMode::Off,
                violations: Vec::new(),
                capture: None,
            };
        };
        let segments = request_segments(path);
        let refs: Vec<&str> = segments.iter().map(String::as_str).collect();
        let found = if refs.len() > MAX_SEGMENTS {
            None
        } else {
            spec.matcher.find(&refs)
        };
        let Some((found, item)) = found.and_then(|m| spec.paths.get(m.path_item).map(|item| (m, item))) else {
            return self.unknown(normalize_path(path), "no documented path matches", validate);
        };
        let op_index = item
            .operations
            .iter()
            .copied()
            .find(|i| spec.operations.get(*i).is_some_and(|op| op.method == method));
        let Some((op_index, op)) = op_index.and_then(|i| spec.operations.get(i).map(|op| (i, op))) else {
            return self.unknown(
                item.template.clone(),
                "the method is not documented for this path",
                validate,
            );
        };
        let mode = self.op_modes.get(op_index).copied().unwrap_or(self.policy.default_mode);
        let mut check = HeadCheck {
            route: op.template.clone(),
            documented: true,
            mode,
            violations: Vec::new(),
            capture: None,
        };
        if mode == SchemaMode::Off || !validate {
            return check;
        }
        let deny_unknown = matches!(
            self.policy.unknown_fields,
            Some(SchemaMode::Enforce | SchemaMode::Observe)
        );
        let mut v =
            Validator::new(&spec.arena, MAX_PARAM_STEPS, limits.max_depth).with_deny_unknown_fields(deny_unknown);
        // Path parameters, by the position of their segment.
        for (k, name) in item.param_names.iter().enumerate() {
            let (Some(name), Some(pos)) = (name, found.param_positions.get(k)) else {
                continue;
            };
            let Some(raw) = segments.get(*pos) else {
                continue;
            };
            if let Some(param) = op.path_params.iter().find(|p| &p.name == name)
                && let Some(schema) = param.schema
            {
                let value = param_value(&spec.arena, schema, &[raw.as_str()], param.explode, param.style);
                v.validate(schema, &value, &format!("path.{}", sanitize(name, 64)));
            }
        }
        check_query(&spec.arena, op, query, &mut v);
        check_headers(&spec.arena, op, headers, &mut v);
        check_cookies(&spec.arena, op, headers, &mut v);
        check.violations = v.violations;
        check.capture = self.body_capture(op_index, op, headers, mode, limits, &mut check.violations);
        check
    }

    fn unknown(&self, route: String, detail: &str, validate: bool) -> HeadCheck {
        let mode = self.policy.unknown_endpoint;
        let violations = if mode == SchemaMode::Off || !validate {
            Vec::new()
        } else {
            vec![Violation {
                kind: ViolationKind::UnknownEndpoint,
                location: "path".to_owned(),
                detail: detail.to_owned(),
            }]
        };
        HeadCheck {
            route,
            documented: false,
            mode,
            violations,
            capture: None,
        }
    }

    fn body_capture(
        self: &Arc<Self>,
        op_index: usize,
        op: &Operation,
        headers: &HashMap<String, String>,
        mode: SchemaMode,
        limits: Limits,
        violations: &mut Vec<Violation>,
    ) -> Option<BodyCapture> {
        let body = op.body.as_ref()?;
        let media = headers
            .get("content-type")
            .map(|ct| ct.split(';').next().unwrap_or_default().trim().to_ascii_lowercase());
        let check = match media.as_deref() {
            None | Some("") => BodyCheck::Presence,
            Some(media) => {
                let json = super::spec::is_json_media(media);
                let exact = body.json.iter().find(|(m, _)| m == media);
                if json && let Some((_, schema)) = exact.or_else(|| body.json.first()) {
                    BodyCheck::Json(*schema)
                } else if body.other.iter().any(|declared| media_matches(declared, media))
                    || body.json.iter().any(|(declared, _)| media_matches(declared, media))
                {
                    // Documented, not validated.
                    return None;
                } else {
                    if violations.len() < MAX_VIOLATIONS {
                        violations.push(Violation {
                            kind: ViolationKind::ContentType,
                            location: "body".to_owned(),
                            detail: format!("media type '{}' is not documented", sanitize(media, 64)),
                        });
                    }
                    return None;
                }
            }
        };
        Some(BodyCapture {
            site: Arc::clone(self),
            op: op_index,
            mode,
            typed: media.as_deref().is_some_and(|m| !m.is_empty()),
            check,
            required: body.required,
            buf: Vec::new(),
            received: 0,
            fault: None,
            limits,
        })
    }
}

/// Whether `declared` (possibly `*/*` or `type/*`) covers `media`.
fn media_matches(declared: &str, media: &str) -> bool {
    if declared == "*/*" || declared == media {
        return true;
    }
    declared
        .strip_suffix("/*")
        .is_some_and(|ty| media.split('/').next() == Some(ty))
}

fn check_query(arena: &SchemaArena, op: &Operation, query: &str, v: &mut Validator<'_>) {
    let mut values: HashMap<String, Vec<String>> = HashMap::new();
    let mut count = 0_usize;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        count += 1;
        if count > MAX_QUERY_PARAMS {
            v.violations.push(Violation {
                kind: ViolationKind::Limit,
                location: "query".to_owned(),
                detail: format!("more than {MAX_QUERY_PARAMS} query parameters"),
            });
            break;
        }
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        values
            .entry(percent_decode(name, true))
            .or_default()
            .push(percent_decode(value, true));
    }
    for param in &op.query {
        let given = values.get(&param.name);
        let deep = param.deep_object && values.keys().any(|k| is_deep_key(k, &param.name));
        match (given, param.schema) {
            (None, _) if !deep && param.required => v.violations.push(Violation {
                kind: ViolationKind::MissingRequired,
                location: format!("query.{}", sanitize(&param.name, 64)),
                detail: "required parameter is missing".to_owned(),
            }),
            (Some(raw), Some(schema)) => {
                let refs: Vec<&str> = raw.iter().map(String::as_str).collect();
                let value = param_value(arena, schema, &refs, param.explode, param.style);
                v.validate(schema, &value, &format!("query.{}", sanitize(&param.name, 64)));
            }
            (None, Some(schema)) if deep => {
                let mut obj = serde_json::Map::new();
                let prefix = format!("{}[", param.name);
                for (k, vals) in &values {
                    if let Some(inner) = k.strip_prefix(&prefix).and_then(|s| s.strip_suffix(']'))
                        && obj.len() < MAX_QUERY_PARAMS
                    {
                        let val = vals.first().map_or(Value::Null, |s| Value::String(s.clone()));
                        obj.insert(inner.to_owned(), val);
                    }
                }
                v.validate(
                    schema,
                    &Value::Object(obj),
                    &format!("query.{}", sanitize(&param.name, 64)),
                );
            }
            _ => {}
        }
    }
    let mut unknown: Vec<&String> = values
        .keys()
        .filter(|k| {
            !op.query
                .iter()
                .any(|p| p.name == **k || (p.deep_object && is_deep_key(k, &p.name)))
        })
        .collect();
    unknown.sort();
    for name in unknown {
        if v.violations.len() >= MAX_VIOLATIONS {
            break;
        }
        v.violations.push(Violation {
            kind: ViolationKind::UnknownParameter,
            location: format!("query.{}", sanitize(name, 64)),
            detail: "parameter not documented".to_owned(),
        });
    }
}

fn is_deep_key(key: &str, name: &str) -> bool {
    key.strip_prefix(name).is_some_and(|rest| rest.starts_with('['))
}

fn check_headers(arena: &SchemaArena, op: &Operation, headers: &HashMap<String, String>, v: &mut Validator<'_>) {
    for param in &op.headers {
        match (headers.get(&param.name), param.schema) {
            (None, _) if param.required => {
                if v.violations.len() < MAX_VIOLATIONS {
                    v.violations.push(Violation {
                        kind: ViolationKind::MissingRequired,
                        location: format!("header.{}", sanitize(&param.name, 64)),
                        detail: "required header is missing".to_owned(),
                    });
                }
            }
            (Some(raw), Some(schema)) => {
                let value = param_value(arena, schema, &[raw.as_str()], param.explode, param.style);
                v.validate(schema, &value, &format!("header.{}", sanitize(&param.name, 64)));
            }
            _ => {}
        }
    }
}

fn check_cookies(arena: &SchemaArena, op: &Operation, headers: &HashMap<String, String>, v: &mut Validator<'_>) {
    if op.cookies.is_empty() {
        return;
    }
    let mut cookies: HashMap<String, String> = HashMap::new();
    if let Some(raw_cookie) = headers.get("cookie") {
        for (i, part) in raw_cookie.split(';').enumerate() {
            if i >= MAX_QUERY_PARAMS {
                break;
            }
            if let Some((name, val)) = part.split_once('=') {
                let name = name.trim();
                if !name.is_empty() {
                    cookies
                        .entry(name.to_owned())
                        .or_insert_with(|| val.trim().trim_matches('"').to_owned());
                }
            }
        }
    }
    for param in &op.cookies {
        match (cookies.get(&param.name), param.schema) {
            (None, _) if param.required => {
                if v.violations.len() < MAX_VIOLATIONS {
                    v.violations.push(Violation {
                        kind: ViolationKind::MissingRequired,
                        location: format!("cookie.{}", sanitize(&param.name, 64)),
                        detail: "required cookie is missing".to_owned(),
                    });
                }
            }
            (Some(raw), Some(schema)) => {
                let value = param_value(arena, schema, &[raw.as_str()], param.explode, param.style);
                v.validate(schema, &value, &format!("cookie.{}", sanitize(&param.name, 64)));
            }
            _ => {}
        }
    }
}

/// The JSON value of a parameter's text, read as its schema's type and style.
fn param_value(
    arena: &SchemaArena,
    schema: NodeId,
    raw: &[&str],
    explode: bool,
    style: super::spec::ParamStyle,
) -> Value {
    use super::spec::ParamStyle;
    let first = raw.first().copied().unwrap_or_default();
    let stripped = match style {
        ParamStyle::Label => first.strip_prefix('.').unwrap_or(first),
        ParamStyle::Matrix => first
            .strip_prefix(';')
            .and_then(|s| s.split_once('=').map(|(_, v)| v))
            .unwrap_or(first),
        _ => first,
    };
    let types = arena.declared_types(schema);
    if types.contains(JsonType::Array) {
        let items = arena.items_of(schema);
        let parts: Vec<&str> = match style {
            ParamStyle::SpaceDelimited => stripped.split(' ').take(MAX_QUERY_PARAMS).collect(),
            ParamStyle::PipeDelimited => stripped.split('|').take(MAX_QUERY_PARAMS).collect(),
            ParamStyle::Label if explode => stripped.split('.').take(MAX_QUERY_PARAMS).collect(),
            ParamStyle::Matrix if explode => first
                .split(';')
                .filter(|s| !s.is_empty())
                .map(|s| s.split_once('=').map_or(s, |(_, v)| v))
                .take(MAX_QUERY_PARAMS)
                .collect(),
            _ if explode => raw.iter().copied().take(MAX_QUERY_PARAMS).collect(),
            _ => stripped.split(',').take(MAX_QUERY_PARAMS).collect(),
        };
        return Value::Array(parts.into_iter().map(|p| scalar(arena, items, p)).collect());
    }
    if raw.is_empty() {
        Value::Null
    } else {
        scalar(arena, Some(schema), stripped)
    }
}

fn scalar(arena: &SchemaArena, schema: Option<NodeId>, raw: &str) -> Value {
    let types = schema.map(|s| arena.declared_types(s)).unwrap_or_default();
    if types.contains(JsonType::Integer) || types.contains(JsonType::Number) {
        if let Ok(i) = raw.parse::<i64>() {
            return Value::from(i);
        }
        if let Some(n) = raw
            .parse::<f64>()
            .ok()
            .filter(|f| f.is_finite())
            .and_then(serde_json::Number::from_f64)
        {
            return Value::Number(n);
        }
    }
    if types.contains(JsonType::Boolean) {
        match raw {
            "true" => return Value::Bool(true),
            "false" => return Value::Bool(false),
            _ => {}
        }
    }
    Value::String(raw.to_owned())
}

/// The body of one request, collected for validation.
#[derive(Debug, Clone)]
pub struct BodyCapture {
    site: Arc<ApiSite>,
    op: usize,
    pub mode: SchemaMode,
    /// The request named a media type.
    typed: bool,
    check: BodyCheck,
    required: bool,
    buf: Vec<u8>,
    received: u64,
    fault: Option<Fault>,
    limits: Limits,
}

/// What is checked of a body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyCheck {
    /// Only whether there is one.
    Presence,
    /// A JSON body, against the schema (`None`: any JSON).
    Json(Option<NodeId>),
}

/// Why a collected body cannot be validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// Longer than `max_body_bytes`.
    Overflow,
    /// A window skipped bytes.
    Gap,
}

impl BodyCapture {
    /// The route template, for the event.
    #[must_use]
    pub fn route(&self) -> &str {
        self.site
            .spec
            .as_ref()
            .and_then(|s| s.operations.get(self.op))
            .map_or("", |op| op.template.as_str())
    }

    /// The site's policy version.
    #[must_use]
    pub fn version(&self) -> i64 {
        self.site.version
    }

    /// Take body window `window`, whose first byte is at body offset
    /// `offset`. Windows overlap; only the bytes not seen yet are kept.
    pub fn feed(&mut self, window: &[u8], offset: u64) {
        if offset > self.received {
            self.fault = Some(Fault::Gap);
            return;
        }
        let skip = usize::try_from(self.received - offset).unwrap_or(usize::MAX);
        let Some(new) = window.get(skip..) else {
            return;
        };
        self.received = self
            .received
            .saturating_add(u64::try_from(new.len()).unwrap_or(u64::MAX));
        if self.check == BodyCheck::Presence || self.fault.is_some() {
            return;
        }
        if self.buf.len().saturating_add(new.len()) > self.limits.max_body_bytes {
            self.fault = Some(Fault::Overflow);
            self.buf = Vec::new();
            return;
        }
        self.buf.extend_from_slice(new);
    }

    /// Validate the complete body; `total` is the body length the transport
    /// saw (more than was fed when a ceiling cut inspection short).
    #[must_use]
    pub fn finish(self, total: u64) -> Vec<Violation> {
        let fail = |kind, detail: String| {
            vec![Violation {
                kind,
                location: "body".to_owned(),
                detail,
            }]
        };
        let received = self.received.max(total);
        if received == 0 {
            if self.required {
                return fail(ViolationKind::MissingRequired, "request body is required".to_owned());
            }
            return Vec::new();
        }
        let BodyCheck::Json(schema) = self.check else {
            if self.typed {
                return Vec::new();
            }
            return fail(ViolationKind::ContentType, "body without a media type".to_owned());
        };
        if self.fault == Some(Fault::Overflow) || received > u64::try_from(self.buf.len()).unwrap_or(u64::MAX) {
            return fail(
                ViolationKind::Limit,
                format!("body longer than {} bytes", self.limits.max_body_bytes),
            );
        }
        if self.fault == Some(Fault::Gap) {
            return fail(ViolationKind::Limit, "body windows arrived out of order".to_owned());
        }
        if json_depth_exceeds(&self.buf, self.limits.max_depth) {
            return fail(
                ViolationKind::Limit,
                format!("body nested deeper than {}", self.limits.max_depth),
            );
        }
        let value: Value = match serde_json::from_slice(&self.buf) {
            Ok(value) => value,
            Err(e) => {
                return fail(
                    ViolationKind::MalformedBody,
                    format!("not valid JSON ({})", e.classify_name()),
                );
            }
        };
        let (Some(id), Some(spec)) = (schema, self.site.spec.as_ref()) else {
            return Vec::new();
        };
        let deny_unknown = matches!(
            self.site.policy.unknown_fields,
            Some(SchemaMode::Enforce | SchemaMode::Observe)
        );
        let mut v =
            Validator::new(&spec.arena, MAX_BODY_STEPS, self.limits.max_depth).with_deny_unknown_fields(deny_unknown);
        v.validate(id, &value, "body");
        v.violations
    }
}

/// A short name of a JSON parse error's category.
trait ClassifyName {
    fn classify_name(&self) -> &'static str;
}

impl ClassifyName for serde_json::Error {
    fn classify_name(&self) -> &'static str {
        match self.classify() {
            serde_json::error::Category::Io => "io",
            serde_json::error::Category::Syntax => "syntax",
            serde_json::error::Category::Data => "data",
            serde_json::error::Category::Eof => "truncated",
        }
    }
}

/// Whether the JSON text nests arrays and objects deeper than `max`,
/// counted without parsing (strings skipped).
fn json_depth_exceeds(bytes: &[u8], max: usize) -> bool {
    let mut depth = 0_usize;
    let mut in_string = false;
    let mut escaped = false;
    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'[' | b'{' => {
                depth += 1;
                if depth > max {
                    return true;
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api_schema::spec::{ImportOptions, compile_document};
    use waf_common::api_security::RouteMode;

    const DOC: &str = r#"{
      "openapi": "3.1.0",
      "info": {"title": "Shop", "version": "2"},
      "servers": [{"url": "/api"}],
      "paths": {
        "/items/{id}": {
          "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "integer", "minimum": 1}}],
          "get": {
            "parameters": [
              {"name": "fields", "in": "query", "schema": {"type": "array", "items": {"type": "string", "enum": ["a", "b"]}}},
              {"name": "x-tenant", "in": "header", "required": true, "schema": {"type": "string", "format": "uuid"}},
              {"name": "filter", "in": "query", "style": "deepObject", "schema": {"type": "object"}}
            ]
          },
          "put": {
            "requestBody": {"required": true, "content": {"application/json": {"schema": {
              "type": "object", "required": ["name"], "additionalProperties": false,
              "properties": {"name": {"type": "string"}, "price": {"type": ["number", "null"]}}
            }}}}
          }
        }
      }
    }"#;

    fn site(default: SchemaMode) -> Arc<ApiSite> {
        let (spec, _) = compile_document(DOC, None, &ImportOptions::default()).expect("compiles");
        let policy = ApiPolicy {
            spec_id: Some(1),
            default_mode: default,
            routes: vec![RouteMode {
                method: "PUT".into(),
                path: "/api/items/{id}".into(),
                mode: SchemaMode::Enforce,
            }],
            ..ApiPolicy::default()
        };
        Arc::new(ApiSite::new("shop".into(), 7, policy, Some(Arc::new(spec))))
    }

    const LIMITS: Limits = Limits {
        max_body_bytes: 1024,
        max_depth: 8,
    };

    fn headers(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect()
    }

    fn kinds(check: &HeadCheck) -> Vec<ViolationKind> {
        check.violations.iter().map(|v| v.kind).collect()
    }

    #[test]
    fn a_documented_get_with_valid_parameters_passes() {
        let site = site(SchemaMode::Observe);
        let h = headers(&[("x-tenant", "123e4567-e89b-12d3-a456-426614174000")]);
        let check = site.check_head("GET", "/api/items/5", "fields=a&fields=b&filter[x]=1", &h, LIMITS, true);
        assert!(check.documented);
        assert_eq!(check.route, "/api/items/{id}");
        assert_eq!(check.mode, SchemaMode::Observe);
        assert!(check.violations.is_empty(), "{:?}", check.violations);
        assert!(check.capture.is_none());
    }

    #[test]
    fn parameter_violations_are_named_without_values() {
        let site = site(SchemaMode::Observe);
        let check = site.check_head("GET", "/api/items/0", "fields=c&debug=1", &HashMap::new(), LIMITS, true);
        let k = kinds(&check);
        assert!(k.contains(&ViolationKind::Constraint), "{k:?}");
        assert!(k.contains(&ViolationKind::UnknownParameter));
        assert!(k.contains(&ViolationKind::MissingRequired));
        assert!(check.violations.iter().any(|v| v.location == "query.debug"));
        assert!(check.violations.iter().any(|v| v.location == "path.id"));
        let check = site.check_head("GET", "/api/items/abc", "", &HashMap::new(), LIMITS, true);
        assert!(kinds(&check).contains(&ViolationKind::TypeMismatch));
    }

    #[test]
    fn unknown_paths_and_methods_take_the_unknown_endpoint_mode() {
        let site = site(SchemaMode::Observe);
        let check = site.check_head("GET", "/api/nope/42", "", &HashMap::new(), LIMITS, true);
        assert!(!check.documented);
        assert_eq!(check.route, "/api/nope/{int}");
        assert_eq!(kinds(&check), vec![ViolationKind::UnknownEndpoint]);
        let check = site.check_head("DELETE", "/api/items/3", "", &HashMap::new(), LIMITS, true);
        assert_eq!(check.route, "/api/items/{id}");
        assert!(!check.documented);
        assert_eq!(kinds(&check), vec![ViolationKind::UnknownEndpoint]);
    }

    #[test]
    fn an_off_route_validates_nothing() {
        let site = site(SchemaMode::Off);
        let check = site.check_head("GET", "/api/items/abc", "x=1", &HashMap::new(), LIMITS, true);
        assert!(check.violations.is_empty(), "{:?}", check.violations);
        assert!(check.documented);
    }

    #[test]
    fn json_bodies_are_validated_once_complete() {
        let site = site(SchemaMode::Observe);
        let h = headers(&[("content-type", "application/json; charset=utf-8")]);
        let check = site.check_head("PUT", "/api/items/1", "", &h, LIMITS, true);
        assert_eq!(check.mode, SchemaMode::Enforce);
        let mut capture = check.capture.expect("captures");
        assert_eq!(capture.route(), "/api/items/{id}");
        let body = br#"{"name":"pen","price":null,"admin":true}"#;
        // Two overlapping windows.
        capture.feed(body.get(..20).expect("slice"), 0);
        capture.feed(body.get(10..).expect("slice"), 10);
        let violations = capture.finish(body.len() as u64);
        assert_eq!(violations.len(), 1, "{violations:?}");
        assert_eq!(violations.first().map(|v| v.kind), Some(ViolationKind::UnknownField));
        assert_eq!(violations.first().map(|v| v.location.as_str()), Some("body.admin"));
    }

    #[test]
    fn body_limits_media_types_and_presence() {
        let site = site(SchemaMode::Observe);
        let json = headers(&[("content-type", "application/json")]);
        let mut c = site
            .check_head("PUT", "/api/items/1", "", &json, LIMITS, true)
            .capture
            .expect("capture");
        c.feed(&vec![b' '; 2000], 0);
        assert_eq!(c.finish(2000).first().map(|v| v.kind), Some(ViolationKind::Limit));

        let mut c = site
            .check_head("PUT", "/api/items/1", "", &json, LIMITS, true)
            .capture
            .expect("capture");
        let deep = format!("{}{}", "[".repeat(20), "]".repeat(20));
        c.feed(deep.as_bytes(), 0);
        assert_eq!(c.finish(40).first().map(|v| v.kind), Some(ViolationKind::Limit));

        let mut c = site
            .check_head("PUT", "/api/items/1", "", &json, LIMITS, true)
            .capture
            .expect("capture");
        c.feed(b"{nope", 0);
        assert_eq!(c.finish(5).first().map(|v| v.kind), Some(ViolationKind::MalformedBody));

        let c = site
            .check_head("PUT", "/api/items/1", "", &json, LIMITS, true)
            .capture
            .expect("capture");
        assert_eq!(
            c.finish(0).first().map(|v| v.kind),
            Some(ViolationKind::MissingRequired)
        );

        let mut c = site
            .check_head("PUT", "/api/items/1", "", &json, LIMITS, true)
            .capture
            .expect("capture");
        c.feed(br#"{"name":"x"}"#, 0);
        assert_eq!(
            c.finish(100).first().map(|v| v.kind),
            Some(ViolationKind::Limit),
            "a cut body"
        );

        let xml = headers(&[("content-type", "text/xml")]);
        let check = site.check_head("PUT", "/api/items/1", "", &xml, LIMITS, true);
        assert_eq!(kinds(&check), vec![ViolationKind::ContentType]);
        assert!(check.capture.is_none());

        let mut c = site
            .check_head("PUT", "/api/items/1", "", &HashMap::new(), LIMITS, true)
            .capture
            .expect("presence capture");
        c.feed(b"abc", 0);
        assert_eq!(c.finish(3).first().map(|v| v.kind), Some(ViolationKind::ContentType));
    }

    #[test]
    fn media_wildcards_and_depth_scan() {
        assert!(media_matches("*/*", "text/plain"));
        assert!(media_matches("image/*", "image/png"));
        assert!(!media_matches("image/*", "text/png"));
        assert!(!json_depth_exceeds(br#"{"a":"[[[[[[[["}"#, 2));
        assert!(json_depth_exceeds(b"[[[", 2));
    }

    #[test]
    fn a_site_without_spec_only_names_the_route() {
        let site = Arc::new(ApiSite::new("s".into(), 1, ApiPolicy::default(), None));
        let check = site.check_head("GET", "/a/1", "", &HashMap::new(), LIMITS, true);
        assert_eq!(check.route, "/a/{int}");
        assert!(check.violations.is_empty(), "{:?}", check.violations);
    }
}
