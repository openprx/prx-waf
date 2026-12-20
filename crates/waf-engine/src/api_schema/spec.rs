//! OpenAPI 3.0 / 3.1 import: parse a document and compile the subset the
//! request validator enforces (C02).
//!
//! Compilation happens once per imported version (and once per node that
//! receives it through the cluster); the request path only reads the result.
//! Everything the document says that the validator does not enforce is
//! listed in [`CompiledSpec::unsupported`] with its JSON pointer, so an
//! operator sees at import what is checked and what is not. The supported
//! subset is spelled out in `docs/api-security.md`.

use std::collections::{BTreeSet, HashMap};

use regex::RegexBuilder;
use serde::Serialize;
use serde_json::{Map, Value};
use waf_common::api_security::METHODS;

use super::matcher::{PathMatcher, TemplateSeg, template_segments};
use super::schema::{Additional, Bound, Format, FormatLookup, JsonType, NodeId, SchemaArena, SchemaNode, TypeSet};

/// Most schema nodes one document compiles to.
const MAX_NODES: usize = 100_000;
/// Most operations one document may declare.
pub const MAX_OPERATIONS: usize = 10_000;
/// Deepest schema nesting (inline or through `$ref`) compiled.
const MAX_COMPILE_DEPTH: usize = 128;
/// Most `$ref` hops followed for one parameter, body or path item.
const MAX_REF_HOPS: usize = 32;
/// Most unsupported entries listed; the rest are counted.
const MAX_UNSUPPORTED: usize = 500;
/// Largest compiled `pattern` program, in bytes.
const PATTERN_SIZE_LIMIT: usize = 1 << 20;
/// Longest `pattern` accepted.
const MAX_PATTERN_LEN: usize = 2048;

/// Keywords a schema may carry that describe rather than constrain.
const ANNOTATIONS: [&str; 17] = [
    "title",
    "description",
    "default",
    "example",
    "examples",
    "deprecated",
    "readOnly",
    "writeOnly",
    "xml",
    "externalDocs",
    "$schema",
    "$id",
    "$comment",
    "$defs",
    "definitions",
    "contentEncoding",
    "$anchor",
];

/// The source syntax of a document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceFormat {
    Json,
    Yaml,
}

impl SourceFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Yaml => "yaml",
        }
    }

    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "json" => Some(Self::Json),
            "yaml" | "yml" => Some(Self::Yaml),
            _ => None,
        }
    }
}

/// Something the document says that is not enforced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Unsupported {
    /// JSON pointer into the document (`#/paths/~1users/get/parameters/0`).
    pub pointer: String,
    /// What it is and what happens to it.
    pub feature: String,
}

/// Parameter serialization style supported by the validator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ParamStyle {
    #[default]
    Form,
    Simple,
    SpaceDelimited,
    PipeDelimited,
    Matrix,
    Label,
    DeepObject,
}

/// One documented parameter.
#[derive(Debug, Clone)]
pub struct ParamSpec {
    /// The parameter name; lower-case for a header.
    pub name: String,
    pub required: bool,
    /// The value's schema; `None` accepts any value.
    pub schema: Option<NodeId>,
    /// Query arrays: repeated names (`true`, the default) or one
    /// delimited value.
    pub explode: bool,
    /// `style: deepObject`: keys `name[...]` belong to this parameter.
    pub deep_object: bool,
    /// Serialization style of the parameter.
    pub style: ParamStyle,
}

/// Untruncated validation coverage summary for a single operation.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct OperationCoverage {
    pub method: &'static str,
    pub path: String,
    pub operation_id: Option<String>,
    pub params_total: usize,
    pub params_validated: usize,
    pub cookies_validated: usize,
    pub body_present: bool,
    pub body_validated: bool,
    pub fully_validated: bool,
}

/// One documented request body.
#[derive(Debug, Clone, Default)]
pub struct BodySpec {
    pub required: bool,
    /// JSON media types and their schema (`None`: any JSON).
    pub json: Vec<(String, Option<NodeId>)>,
    /// Other media types: accepted, the body not validated.
    pub other: Vec<String>,
}

/// One documented operation.
#[derive(Debug, Clone)]
pub struct Operation {
    pub method: &'static str,
    /// The path template with the base path (`/v1/users/{id}`).
    pub template: String,
    pub operation_id: Option<String>,
    pub path_params: Vec<ParamSpec>,
    pub query: Vec<ParamSpec>,
    pub headers: Vec<ParamSpec>,
    pub cookies: Vec<ParamSpec>,
    pub body: Option<BodySpec>,
}

/// One path item: a template and its operations.
#[derive(Debug, Clone)]
pub struct PathItem {
    pub template: String,
    /// The parameter name of each parameter segment, in order (`None` for a
    /// segment with a parameter inside other text).
    pub param_names: Vec<Option<String>>,
    /// Indexes into [`CompiledSpec::operations`].
    pub operations: Vec<usize>,
}

/// A compiled document.
#[derive(Debug, Clone)]
pub struct CompiledSpec {
    /// The `openapi` version string.
    pub openapi: String,
    pub title: String,
    /// `info.version`.
    pub api_version: String,
    /// The base path every template starts with (`""` for the root).
    pub base_path: String,
    pub arena: SchemaArena,
    pub paths: Vec<PathItem>,
    pub operations: Vec<Operation>,
    pub matcher: PathMatcher,
    pub unsupported: Vec<Unsupported>,
    /// Unsupported entries beyond the listed ones.
    pub unsupported_dropped: usize,
}

/// What an operation documents, for the admin API.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct OperationSummary {
    pub method: &'static str,
    pub path: String,
    pub operation_id: Option<String>,
    pub path_params: Vec<String>,
    pub query: Vec<String>,
    pub headers: Vec<String>,
    /// The documented media types, `None` without a body.
    pub body: Option<Vec<String>>,
    pub body_required: bool,
}

impl CompiledSpec {
    /// Every operation, for the admin API.
    #[must_use]
    pub fn summaries(&self) -> Vec<OperationSummary> {
        let names = |params: &[ParamSpec]| params.iter().map(|p| p.name.clone()).collect::<Vec<_>>();
        self.operations
            .iter()
            .map(|op| OperationSummary {
                method: op.method,
                path: op.template.clone(),
                operation_id: op.operation_id.clone(),
                path_params: names(&op.path_params),
                query: names(&op.query),
                headers: names(&op.headers),
                body: op.body.as_ref().map(|b| {
                    b.json
                        .iter()
                        .map(|(m, _)| m.clone())
                        .chain(b.other.iter().cloned())
                        .collect()
                }),
                body_required: op.body.as_ref().is_some_and(|b| b.required),
            })
            .collect()
    }

    /// Whether `method path` (a template) is documented.
    #[must_use]
    pub fn documents(&self, method: &str, template: &str) -> bool {
        self.operations
            .iter()
            .any(|op| op.method == method && op.template == template)
    }

    /// Untruncated per-operation validation coverage matrix.
    #[must_use]
    pub fn coverage_matrix(&self) -> Vec<OperationCoverage> {
        self.operations
            .iter()
            .map(|op| {
                let all_params = op
                    .path_params
                    .iter()
                    .chain(op.query.iter())
                    .chain(op.headers.iter())
                    .chain(op.cookies.iter());
                let params_total = all_params.clone().count();
                let params_validated = all_params.filter(|p| p.schema.is_some()).count();
                let cookies_validated = op.cookies.iter().filter(|p| p.schema.is_some()).count();
                let body_present = op.body.is_some();
                let body_validated = op
                    .body
                    .as_ref()
                    .is_none_or(|b| b.other.is_empty() && b.json.iter().all(|(_, s)| s.is_some()));
                let fully_validated = params_validated == params_total && body_validated;
                OperationCoverage {
                    method: op.method,
                    path: op.template.clone(),
                    operation_id: op.operation_id.clone(),
                    params_total,
                    params_validated,
                    cookies_validated,
                    body_present,
                    body_validated,
                    fully_validated,
                }
            })
            .collect()
    }
}

/// Options of one import.
#[derive(Debug, Clone, Default)]
pub struct ImportOptions {
    /// Use this base path instead of the one in `servers`.
    pub base_path: Option<String>,
}

/// Parse `raw` as JSON or YAML (`format`, or guessed: a document whose
/// first non-blank character is `{` is JSON).
///
/// # Errors
///
/// A message when the text does not parse.
pub fn parse_document(raw: &str, format: Option<SourceFormat>) -> Result<(Value, SourceFormat), String> {
    let format = format.unwrap_or_else(|| {
        if raw.trim_start().starts_with('{') {
            SourceFormat::Json
        } else {
            SourceFormat::Yaml
        }
    });
    let value = match format {
        SourceFormat::Json => serde_json::from_str(raw).map_err(|e| format!("not valid JSON: {e}"))?,
        SourceFormat::Yaml => {
            let yaml: serde_yaml::Value = serde_yaml::from_str(raw).map_err(|e| format!("not valid YAML: {e}"))?;
            yaml_to_json(yaml, 0)?
        }
    };
    Ok((value, format))
}

/// Deepest YAML nesting converted.
const MAX_YAML_DEPTH: usize = 256;

/// A YAML value as JSON. Scalar mapping keys become strings (`200:` is the
/// key `"200"`), as OpenAPI reads them.
fn yaml_to_json(value: serde_yaml::Value, depth: usize) -> Result<Value, String> {
    if depth > MAX_YAML_DEPTH {
        return Err(format!("YAML nested deeper than {MAX_YAML_DEPTH}"));
    }
    Ok(match value {
        serde_yaml::Value::Null => Value::Null,
        serde_yaml::Value::Bool(b) => Value::Bool(b),
        serde_yaml::Value::Number(n) => n
            .as_i64()
            .map(Value::from)
            .or_else(|| n.as_u64().map(Value::from))
            .unwrap_or_else(|| {
                n.as_f64()
                    .and_then(serde_json::Number::from_f64)
                    .map_or(Value::Null, Value::Number)
            }),
        serde_yaml::Value::String(s) => Value::String(s),
        serde_yaml::Value::Sequence(items) => Value::Array(
            items
                .into_iter()
                .map(|v| yaml_to_json(v, depth + 1))
                .collect::<Result<_, _>>()?,
        ),
        serde_yaml::Value::Mapping(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                let key = match k {
                    serde_yaml::Value::String(s) => s,
                    serde_yaml::Value::Number(n) => n.to_string(),
                    serde_yaml::Value::Bool(b) => b.to_string(),
                    serde_yaml::Value::Null => "null".to_owned(),
                    _ => return Err("a mapping key is not a scalar".to_owned()),
                };
                out.insert(key, yaml_to_json(v, depth + 1)?);
            }
            Value::Object(out)
        }
        serde_yaml::Value::Tagged(tagged) => yaml_to_json(tagged.value, depth + 1)?,
    })
}

/// Parse and compile `raw`.
///
/// # Errors
///
/// A message when the text does not parse or is not an OpenAPI 3.0 / 3.1
/// document with `paths`.
pub fn compile_document(
    raw: &str,
    format: Option<SourceFormat>,
    options: &ImportOptions,
) -> Result<(CompiledSpec, SourceFormat), String> {
    let (doc, format) = parse_document(raw, format)?;
    Ok((compile(&doc, options)?, format))
}

/// Compile a parsed document.
///
/// # Errors
///
/// A message when it is not an OpenAPI 3.0 / 3.1 document with `paths`, or
/// is larger than the compiler's bounds.
pub fn compile(doc: &Value, options: &ImportOptions) -> Result<CompiledSpec, String> {
    let openapi = doc
        .get("openapi")
        .and_then(Value::as_str)
        .ok_or_else(|| "not an OpenAPI 3 document: no 'openapi' version (Swagger 2.0 is not supported)".to_owned())?;
    let v31 = if openapi.starts_with("3.0.") || openapi == "3.0" {
        false
    } else if openapi.starts_with("3.1.") || openapi == "3.1" {
        true
    } else {
        return Err(format!(
            "OpenAPI version '{openapi}' is not supported (3.0.x and 3.1.x are)"
        ));
    };
    let paths = doc
        .get("paths")
        .and_then(Value::as_object)
        .ok_or_else(|| "the document has no 'paths' object".to_owned())?;
    let info = doc.get("info");
    let text = |key: &str| {
        info.and_then(|i| i.get(key))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };

    let mut c = Compiler {
        doc,
        v31,
        arena: SchemaArena::default(),
        memo: HashMap::new(),
        unsupported: Vec::new(),
        dropped: 0,
        noted: BTreeSet::new(),
    };
    let base_path = match &options.base_path {
        Some(base) => normalize_base(base).ok_or_else(|| format!("base path '{base}' is not a path"))?,
        None => c.base_from_servers(),
    };
    c.top_level_notes();

    let mut spec = CompiledSpec {
        openapi: openapi.to_owned(),
        title: text("title"),
        api_version: text("version"),
        base_path: base_path.clone(),
        arena: SchemaArena::default(),
        paths: Vec::new(),
        operations: Vec::new(),
        matcher: PathMatcher::default(),
        unsupported: Vec::new(),
        unsupported_dropped: 0,
    };
    for (key, item) in paths {
        let at = format!("#/paths/{}", escape_pointer(key));
        if !key.starts_with('/') {
            c.note(&at, "path key does not start with '/'; ignored");
            continue;
        }
        if key.starts_with("/x-") || key.contains(char::is_control) {
            c.note(&at, "path key is not a path template; ignored");
            continue;
        }
        let Some((item, item_at)) = c.deref(item, &at) else {
            continue;
        };
        let Some(item) = item.as_object() else {
            c.note(&item_at, "path item is not an object; ignored");
            continue;
        };
        let template = format!("{base_path}{}", key.trim_end_matches('/'));
        let template = if template.is_empty() { "/".to_owned() } else { template };
        c.path_item(&mut spec, &template, item, &item_at)?;
    }
    if spec.operations.is_empty() {
        c.note("#/paths", "the document documents no operation");
    }
    spec.arena = c.arena;
    spec.unsupported = c.unsupported;
    spec.unsupported_dropped = c.dropped;
    Ok(spec)
}

/// `~` and `/` escaped for a JSON pointer.
fn escape_pointer(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

/// A base path without its trailing `/` (`""` for the root), or `None`.
fn normalize_base(base: &str) -> Option<String> {
    let base = base.trim();
    if base.is_empty() || base == "/" {
        return Some(String::new());
    }
    if !base.starts_with('/') || base.contains(['?', '#', '{', '}']) || base.contains(char::is_whitespace) {
        return None;
    }
    Some(base.trim_end_matches('/').to_owned())
}

pub(crate) fn is_json_media(media: &str) -> bool {
    media == "application/json" || (media.contains('/') && media.ends_with("+json"))
}

struct Compiler<'d> {
    doc: &'d Value,
    v31: bool,
    arena: SchemaArena,
    /// Node of each `$ref` target already compiled, by pointer.
    memo: HashMap<String, NodeId>,
    unsupported: Vec<Unsupported>,
    dropped: usize,
    /// Notes made once per document.
    noted: BTreeSet<&'static str>,
}

impl<'d> Compiler<'d> {
    fn note(&mut self, pointer: &str, feature: impl Into<String>) {
        if self.unsupported.len() >= MAX_UNSUPPORTED {
            self.dropped += 1;
            return;
        }
        self.unsupported.push(Unsupported {
            pointer: pointer.to_owned(),
            feature: feature.into(),
        });
    }

    fn note_once(&mut self, key: &'static str, pointer: &str, feature: &str) {
        if self.noted.insert(key) {
            self.note(pointer, feature);
        }
    }

    fn top_level_notes(&mut self) {
        if self.doc.get("security").is_some()
            || self
                .doc
                .pointer("/components/securitySchemes")
                .is_some_and(|v| v.as_object().is_some_and(|m| !m.is_empty()))
        {
            self.note_once(
                "security",
                "#/security",
                "security requirements and schemes are not enforced",
            );
        }
        self.note_once(
            "responses",
            "#/paths",
            "responses are not validated (request validation only)",
        );
    }

    /// The base path of the first server.
    fn base_from_servers(&mut self) -> String {
        let Some(servers) = self.doc.get("servers").and_then(Value::as_array) else {
            return String::new();
        };
        let mut bases = Vec::new();
        for (i, server) in servers.iter().enumerate() {
            let at = format!("#/servers/{i}");
            let Some(url) = server.get("url").and_then(Value::as_str) else {
                continue;
            };
            let url = if url.contains('{') {
                self.note(&at, "server variables are replaced with their defaults");
                with_variable_defaults(url, server)
            } else {
                url.to_owned()
            };
            let path = match url.split_once("://") {
                Some((_, rest)) => rest.find('/').map_or("", |i| rest.get(i..).unwrap_or_default()),
                None if url.starts_with('/') => url.as_str(),
                None => {
                    self.note(&at, "relative server URL; taken as the root");
                    ""
                }
            };
            match normalize_base(path) {
                Some(base) => bases.push(base),
                None => self.note(&at, "server URL path is not usable; taken as the root"),
            }
        }
        let first = bases.first().cloned().unwrap_or_default();
        if bases.iter().any(|b| *b != first) {
            self.note(
                "#/servers",
                format!(
                    "servers have different base paths; '{}' is used (give base_path to choose)",
                    if first.is_empty() { "/" } else { &first }
                ),
            );
        }
        first
    }

    /// Follow local `$ref`s from `value`. `None` (noted) for an external or
    /// broken reference.
    fn deref(&mut self, mut value: &'d Value, at: &str) -> Option<(&'d Value, String)> {
        let mut pointer = at.to_owned();
        for _ in 0..MAX_REF_HOPS {
            let Some(reference) = value.get("$ref").and_then(Value::as_str) else {
                return Some((value, pointer));
            };
            let Some(local) = reference.strip_prefix('#') else {
                self.note(
                    &pointer,
                    format!("external $ref '{}' is not resolved; ignored", truncate(reference)),
                );
                return None;
            };
            let Some(target) = self.doc.pointer(local) else {
                self.note(
                    &pointer,
                    format!("$ref '{}' does not resolve; ignored", truncate(reference)),
                );
                return None;
            };
            value = target;
            reference.clone_into(&mut pointer);
        }
        self.note(&pointer, "$ref chain too long; ignored");
        None
    }

    /// Resolve a local JSON pointer (`#/components/schemas/Foo` or bare schema
    /// name `Foo` under `#/components/schemas/`).
    fn resolve_pointer(&self, target: &str) -> Option<&'d Value> {
        if let Some(local) = target.strip_prefix('#') {
            return self.doc.pointer(local);
        }
        let by_name = format!("/components/schemas/{}", escape_pointer(target));
        self.doc.pointer(&by_name)
    }

    fn compile_discriminator(
        &mut self,
        value: &'d Value,
        at: &str,
        depth: usize,
    ) -> Option<super::schema::Discriminator> {
        let Some(prop) = value
            .as_object()
            .and_then(|obj| obj.get("propertyName"))
            .and_then(Value::as_str)
        else {
            self.note(at, "discriminator missing propertyName; ignored");
            return None;
        };
        let mut mapping = HashMap::new();
        if let Some(map_obj) = value.get("mapping").and_then(Value::as_object) {
            for (tag, target) in map_obj {
                let Some(ref_str) = target.as_str() else {
                    continue;
                };
                if let Some(resolved) = self.resolve_pointer(ref_str) {
                    let m_at = format!("{at}/mapping/{}", escape_pointer(tag));
                    let target_id = self.schema(resolved, &m_at, depth + 1);
                    mapping.insert(tag.clone(), target_id);
                } else {
                    self.note(
                        at,
                        format!(
                            "discriminator mapping '{}' target '{}' could not be resolved",
                            truncate(tag),
                            truncate(ref_str)
                        ),
                    );
                }
            }
        }
        Some(super::schema::Discriminator {
            property_name: prop.to_owned(),
            mapping,
        })
    }

    fn path_item(
        &mut self,
        spec: &mut CompiledSpec,
        template: &str,
        item: &'d Map<String, Value>,
        at: &str,
    ) -> Result<(), String> {
        let segments = template_segments(template);
        if segments.contains(&TemplateSeg::Wildcard) {
            self.note(
                at,
                "a path segment mixes a parameter with text; it matches any segment and its value is not validated",
            );
        }
        let index = spec.paths.len();
        if let Some(existing) = spec.matcher.insert(&segments, index) {
            let other = spec.paths.get(existing).map(|p| p.template.clone()).unwrap_or_default();
            self.note(at, format!("same shape as path '{other}'; ignored"));
            return Ok(());
        }
        let param_names = segments
            .iter()
            .filter_map(|s| match s {
                TemplateSeg::Param(name) => Some(Some(name.clone())),
                TemplateSeg::Wildcard => Some(None),
                TemplateSeg::Literal(_) => None,
            })
            .collect();
        let shared = item.get("parameters");
        let mut path_item = PathItem {
            template: template.to_owned(),
            param_names,
            operations: Vec::new(),
        };
        for (key, value) in item {
            let op_at = format!("{at}/{}", escape_pointer(key));
            let upper = key.to_ascii_uppercase();
            if let Some(method) = METHODS.iter().find(|m| **m == upper) {
                if spec.operations.len() >= MAX_OPERATIONS {
                    return Err(format!("the document has more than {MAX_OPERATIONS} operations"));
                }
                let Some(op) = value.as_object() else {
                    self.note(&op_at, "operation is not an object; ignored");
                    continue;
                };
                let operation = self.operation(method, template, shared, op, at, &op_at);
                path_item.operations.push(spec.operations.len());
                spec.operations.push(operation);
            } else if key == "servers" {
                self.note(
                    &op_at,
                    "path-level servers are not used; the document's base path applies",
                );
            } else if !matches!(key.as_str(), "parameters" | "summary" | "description" | "$ref")
                && !key.starts_with("x-")
            {
                self.note(&op_at, format!("path item field '{}' is ignored", truncate(key)));
            }
        }
        spec.paths.push(path_item);
        Ok(())
    }

    fn operation(
        &mut self,
        method: &'static str,
        template: &str,
        shared: Option<&'d Value>,
        op: &'d Map<String, Value>,
        item_at: &str,
        at: &str,
    ) -> Operation {
        // Path-level parameters, then the operation's, which override by
        // (name, in).
        let mut params: Vec<(String, ParamSpec)> = Vec::new();
        for (list, list_at) in [
            (shared, format!("{item_at}/parameters")),
            (op.get("parameters"), format!("{at}/parameters")),
        ] {
            for (location, param) in self.parameters(list, &list_at) {
                params.retain(|(l, p)| !(*l == location && p.name == param.name));
                params.push((location, param));
            }
        }
        let mut operation = Operation {
            method,
            template: template.to_owned(),
            operation_id: op.get("operationId").and_then(Value::as_str).map(str::to_owned),
            path_params: Vec::new(),
            query: Vec::new(),
            headers: Vec::new(),
            cookies: Vec::new(),
            body: None,
        };
        for (location, param) in params {
            match location.as_str() {
                "path" => operation.path_params.push(param),
                "query" => operation.query.push(param),
                "header" => operation.headers.push(param),
                "cookie" => operation.cookies.push(param),
                _ => {}
            }
        }
        if let Some(body) = op.get("requestBody") {
            operation.body = self.request_body(body, &format!("{at}/requestBody"));
        }
        for key in op.keys() {
            match key.as_str() {
                "servers" => self.note(
                    &format!("{at}/servers"),
                    "operation-level servers are not used; the document's base path applies",
                ),
                "security" => self.note_once(
                    "security",
                    &format!("{at}/security"),
                    "security requirements and schemes are not enforced",
                ),
                _ => {}
            }
        }
        operation
    }

    fn parameters(&mut self, list: Option<&'d Value>, at: &str) -> Vec<(String, ParamSpec)> {
        let Some(list) = list else {
            return Vec::new();
        };
        let Some(items) = list.as_array() else {
            self.note(at, "parameters is not an array; ignored");
            return Vec::new();
        };
        let mut out = Vec::new();
        for (i, raw) in items.iter().enumerate() {
            let p_at = format!("{at}/{i}");
            let Some((param, p_at)) = self.deref(raw, &p_at) else {
                continue;
            };
            if let Some(found) = self.parameter(param, &p_at) {
                out.push(found);
            }
        }
        out
    }

    fn parameter(&mut self, param: &'d Value, at: &str) -> Option<(String, ParamSpec)> {
        let name = param.get("name").and_then(Value::as_str);
        let location = param.get("in").and_then(Value::as_str);
        let (Some(name), Some(location)) = (name, location) else {
            self.note(at, "parameter without name or in; ignored");
            return None;
        };
        match location {
            "path" | "query" | "header" | "cookie" => {}
            other => {
                self.note(
                    at,
                    format!("parameter location '{}' is unknown; ignored", truncate(other)),
                );
                return None;
            }
        }
        if location == "header"
            && ["accept", "content-type", "authorization"].contains(&name.to_ascii_lowercase().as_str())
        {
            // OpenAPI: such a header parameter definition is ignored.
            return None;
        }
        let default_style = if location == "query" || location == "cookie" {
            "form"
        } else {
            "simple"
        };
        let style_str = param.get("style").and_then(Value::as_str).unwrap_or(default_style);
        let explode = param
            .get("explode")
            .and_then(Value::as_bool)
            .unwrap_or(style_str == "form");
        let parsed_style = match style_str {
            "form" => Some(ParamStyle::Form),
            "simple" => Some(ParamStyle::Simple),
            "spaceDelimited" => Some(ParamStyle::SpaceDelimited),
            "pipeDelimited" => Some(ParamStyle::PipeDelimited),
            "matrix" => Some(ParamStyle::Matrix),
            "label" => Some(ParamStyle::Label),
            "deepObject" => Some(ParamStyle::DeepObject),
            _ => None,
        };
        let deep_object = parsed_style == Some(ParamStyle::DeepObject);
        let schema = if parsed_style.is_none() {
            self.note(
                at,
                format!(
                    "parameter '{}' style '{}' is not validated (its presence is)",
                    truncate(name),
                    truncate(style_str)
                ),
            );
            None
        } else if let Some(schema) = param.get("schema") {
            Some(self.schema(schema, &format!("{at}/schema"), 0))
        } else {
            if param.get("content").is_some() {
                self.note(
                    at,
                    format!(
                        "parameter '{}' with content is not validated (its presence is)",
                        truncate(name)
                    ),
                );
            }
            None
        };
        let required = location == "path" || param.get("required").and_then(Value::as_bool).unwrap_or(false);
        let name = if location == "header" {
            name.to_ascii_lowercase()
        } else {
            name.to_owned()
        };
        Some((
            location.to_owned(),
            ParamSpec {
                name,
                required,
                schema,
                explode,
                deep_object,
                style: parsed_style.unwrap_or(ParamStyle::Form),
            },
        ))
    }

    fn request_body(&mut self, body: &'d Value, at: &str) -> Option<BodySpec> {
        let (body, at) = self.deref(body, at)?;
        let mut spec = BodySpec {
            required: body.get("required").and_then(Value::as_bool).unwrap_or(false),
            ..BodySpec::default()
        };
        let Some(content) = body.get("content").and_then(Value::as_object) else {
            self.note(&at, "requestBody without content; any body is accepted");
            spec.other.push("*/*".to_owned());
            return Some(spec);
        };
        for (media, entry) in content {
            let media_lc = media.split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
            let m_at = format!("{at}/content/{}", escape_pointer(media));
            if is_json_media(&media_lc) {
                let schema = entry
                    .get("schema")
                    .map(|s| self.schema(s, &format!("{m_at}/schema"), 0));
                spec.json.push((media_lc, schema));
            } else {
                self.note(
                    &m_at,
                    format!(
                        "body media type '{}' is accepted without validation",
                        truncate(&media_lc)
                    ),
                );
                spec.other.push(media_lc);
            }
        }
        Some(spec)
    }

    /// An "any value" node (also what a node becomes when the compiler's
    /// bounds are reached).
    fn any(&mut self) -> NodeId {
        self.arena.alloc()
    }

    fn schema(&mut self, value: &'d Value, at: &str, depth: usize) -> NodeId {
        if self.arena.len() >= MAX_NODES {
            self.note_once(
                "nodes",
                at,
                "the document's schemas are larger than the compiler's bound; the rest accept any value",
            );
            return self.any();
        }
        if depth > MAX_COMPILE_DEPTH {
            self.note(at, "schema nested too deeply; accepts any value here");
            return self.any();
        }
        match value {
            Value::Bool(true) => self.any(),
            Value::Bool(false) => {
                let id = self.arena.alloc();
                self.arena.set(
                    id,
                    SchemaNode {
                        never: true,
                        ..SchemaNode::default()
                    },
                );
                id
            }
            Value::Object(map) => self.schema_object(map, at, depth),
            _ => {
                self.note(at, "schema is not an object; accepts any value");
                self.any()
            }
        }
    }

    /// The node of `$ref` target `reference` (local), compiled once.
    fn reference(&mut self, reference: &str, at: &str, depth: usize) -> Option<NodeId> {
        let Some(local) = reference.strip_prefix('#') else {
            self.note(
                at,
                format!(
                    "external $ref '{}' is not resolved; accepts any value",
                    truncate(reference)
                ),
            );
            return None;
        };
        if let Some(id) = self.memo.get(local) {
            return Some(*id);
        }
        let Some(target) = self.doc.pointer(local) else {
            self.note(
                at,
                format!("$ref '{}' does not resolve; accepts any value", truncate(reference)),
            );
            return None;
        };
        let id = self.arena.alloc();
        self.memo.insert(local.to_owned(), id);
        let compiled = self.schema(target, reference, depth + 1);
        self.arena.set(
            id,
            SchemaNode {
                reference: Some(compiled),
                ..SchemaNode::default()
            },
        );
        Some(id)
    }

    fn schema_object(&mut self, map: &'d Map<String, Value>, at: &str, depth: usize) -> NodeId {
        let id = self.arena.alloc();
        let mut node = SchemaNode::default();
        if let Some(reference) = map.get("$ref") {
            match reference.as_str() {
                Some(r) => node.reference = self.reference(r, at, depth),
                None => self.note(at, "$ref is not a string; ignored"),
            }
            if !self.v31 {
                // OpenAPI 3.0: siblings of $ref are ignored.
                self.arena.set(id, node);
                return id;
            }
        }
        let mut nullable = false;
        let mut exclusive_min = false;
        let mut exclusive_max = false;
        for (key, value) in map {
            let k_at = format!("{at}/{}", escape_pointer(key));
            match key.as_str() {
                "$ref" => {}
                "type" => node.types = self.types(value, &k_at),
                "nullable" => nullable = value.as_bool().unwrap_or(false),
                "enum" => match value.as_array() {
                    Some(values) => node.enum_values = Some(values.clone()),
                    None => self.note(&k_at, "enum is not an array; ignored"),
                },
                "const" => node.enum_values = Some(vec![value.clone()]),
                "format" => {
                    if let Some(name) = value.as_str() {
                        match Format::parse(name) {
                            FormatLookup::Known(format) => node.format = format,
                            FormatLookup::Unknown => {
                                self.note(&k_at, format!("format '{}' is not checked", truncate(name)));
                            }
                        }
                    }
                }
                "minimum" | "maximum" | "exclusiveMinimum" | "exclusiveMaximum" => {
                    let lower = key == "minimum" || key == "exclusiveMinimum";
                    match (key.starts_with("exclusive"), value) {
                        (true, Value::Bool(flag)) => {
                            if lower {
                                exclusive_min = *flag;
                            } else {
                                exclusive_max = *flag;
                            }
                        }
                        (exclusive, Value::Number(n)) => {
                            let bound = n.as_f64().map(|value| Bound { value, exclusive });
                            if lower {
                                node.minimum = tighter(node.minimum, bound, true);
                            } else {
                                node.maximum = tighter(node.maximum, bound, false);
                            }
                        }
                        _ => self.note(&k_at, format!("{key} is not a number; ignored")),
                    }
                }
                "multipleOf" => node.multiple_of = value.as_f64().filter(|m| *m > 0.0),
                "minLength" => node.min_length = value.as_u64(),
                "maxLength" => node.max_length = value.as_u64(),
                "minItems" => node.min_items = value.as_u64(),
                "maxItems" => node.max_items = value.as_u64(),
                "minProperties" => node.min_properties = value.as_u64(),
                "maxProperties" => node.max_properties = value.as_u64(),
                "pattern" => node.pattern = self.pattern(value, &k_at),
                "items" => {
                    if value.is_array() {
                        self.note(&k_at, "tuple items are not validated");
                    } else {
                        node.items = Some(self.schema(value, &k_at, depth + 1));
                    }
                }
                "properties" => match value.as_object() {
                    Some(props) => {
                        for (name, schema) in props {
                            let p_at = format!("{k_at}/{}", escape_pointer(name));
                            let child = self.schema(schema, &p_at, depth + 1);
                            node.properties.insert(name.clone(), child);
                        }
                    }
                    None => self.note(&k_at, "properties is not an object; ignored"),
                },
                "required" => {
                    node.required = value
                        .as_array()
                        .map(|names| names.iter().filter_map(Value::as_str).map(str::to_owned).collect())
                        .unwrap_or_default();
                }
                "additionalProperties" => {
                    node.additional = match value {
                        Value::Bool(true) => Additional::Any,
                        Value::Bool(false) => Additional::Deny,
                        other => Additional::Schema(self.schema(other, &k_at, depth + 1)),
                    };
                }
                "allOf" | "anyOf" | "oneOf" => {
                    let ids = self.schema_list(value, &k_at, depth);
                    match key.as_str() {
                        "allOf" => node.all_of = ids,
                        "anyOf" => node.any_of = ids,
                        _ => node.one_of = ids,
                    }
                }
                "not" => {
                    node.not = Some(self.schema(value, &k_at, depth + 1));
                }
                "discriminator" => {
                    node.discriminator = self.compile_discriminator(value, &k_at, depth);
                }
                k if ANNOTATIONS.contains(&k) || k.starts_with("x-") => {}
                other => self.note(&k_at, format!("schema keyword '{}' is not validated", truncate(other))),
            }
        }
        if exclusive_min && let Some(b) = node.minimum.as_mut() {
            b.exclusive = true;
        }
        if exclusive_max && let Some(b) = node.maximum.as_mut() {
            b.exclusive = true;
        }
        if nullable {
            if self.v31 {
                self.note(at, "nullable is not an OpenAPI 3.1 keyword; use a type list with null");
            } else if !node.types.is_any() {
                node.types.insert(JsonType::Null);
            }
            if let Some(values) = node.enum_values.as_mut()
                && !values.contains(&Value::Null)
            {
                values.push(Value::Null);
            }
        }
        self.arena.set(id, node);
        id
    }

    fn schema_list(&mut self, value: &'d Value, at: &str, depth: usize) -> Vec<NodeId> {
        let Some(items) = value.as_array() else {
            self.note(at, "not an array of schemas; ignored");
            return Vec::new();
        };
        items
            .iter()
            .enumerate()
            .map(|(i, s)| self.schema(s, &format!("{at}/{i}"), depth + 1))
            .collect()
    }

    fn types(&mut self, value: &Value, at: &str) -> TypeSet {
        let mut set = TypeSet::default();
        let names: Vec<&str> = match value {
            Value::String(s) => vec![s.as_str()],
            Value::Array(items) => items.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        for name in names {
            match JsonType::parse(name) {
                Some(ty) => set.insert(ty),
                None => self.note(at, format!("type '{}' is unknown; ignored", truncate(name))),
            }
        }
        set
    }

    fn pattern(&mut self, value: &Value, at: &str) -> Option<regex::Regex> {
        let pattern = value.as_str()?;
        if pattern.len() > MAX_PATTERN_LEN {
            self.note(at, "pattern is too long; not validated");
            return None;
        }
        let compiled = RegexBuilder::new(pattern).size_limit(PATTERN_SIZE_LIMIT).build().ok();
        if compiled.is_none() {
            self.note(
                at,
                "pattern uses syntax this validator does not support (look-around, back-references); not validated",
            );
        }
        compiled
    }
}

/// `url` with every `{name}` replaced by the server variable's default.
fn with_variable_defaults(url: &str, server: &Value) -> String {
    let mut url = url.to_owned();
    let Some(vars) = server.get("variables").and_then(Value::as_object) else {
        return url;
    };
    for (name, var) in vars {
        if let Some(default) = var.get("default").and_then(Value::as_str) {
            url = url.replace(&format!("{{{name}}}"), default);
        }
    }
    url
}

/// The stricter of two bounds of the same side.
fn tighter(current: Option<Bound>, new: Option<Bound>, lower: bool) -> Option<Bound> {
    match (current, new) {
        (Some(a), Some(b)) => {
            let pick_b = if lower { b.value > a.value } else { b.value < a.value };
            if pick_b || ((a.value - b.value).abs() < f64::EPSILON && b.exclusive) {
                Some(b)
            } else {
                Some(a)
            }
        }
        (a, b) => a.or(b),
    }
}

fn truncate(text: &str) -> String {
    super::schema::sanitize(text, 80)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PETSTORE: &str = r#"
openapi: 3.0.3
info: { title: Pets, version: "1.2" }
servers:
  - url: https://api.example.org/v1
security: [ { key: [] } ]
paths:
  /pets:
    get:
      operationId: listPets
      parameters:
        - { name: limit, in: query, schema: { type: integer, minimum: 1, maximum: 100 } }
        - { name: X-Trace, in: header, required: true, schema: { type: string } }
        - { name: session, in: cookie, schema: { type: string } }
      responses: { 200: { description: ok } }
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema: { $ref: '#/components/schemas/Pet' }
          multipart/form-data: {}
      responses: { 201: { description: created } }
  /pets/{petId}:
    parameters:
      - { name: petId, in: path, required: true, schema: { type: integer, format: int64 } }
    get:
      responses: { 200: { description: ok } }
  /files/{name}.json:
    get: { responses: { 200: { description: ok } } }
components:
  schemas:
    Pet:
      type: object
      required: [name]
      additionalProperties: false
      properties:
        name: { type: string, pattern: '^(?=a)' }
        tag: { type: string, nullable: true }
        parent: { $ref: '#/components/schemas/Pet' }
        kind: { type: string, format: credit-card, not: { type: integer } }
"#;

    #[test]
    fn a_yaml_document_compiles_with_its_unsupported_parts_listed() {
        let (spec, format) = compile_document(PETSTORE, None, &ImportOptions::default()).expect("compiles");
        assert_eq!(format, SourceFormat::Yaml);
        assert_eq!(spec.openapi, "3.0.3");
        assert_eq!(spec.title, "Pets");
        assert_eq!(spec.base_path, "/v1");
        assert_eq!(spec.operations.len(), 4);
        assert!(spec.documents("GET", "/v1/pets/{petId}"));
        let get = spec
            .operations
            .iter()
            .find(|o| o.operation_id.as_deref() == Some("listPets"))
            .expect("listPets");
        assert_eq!(get.query.len(), 1);
        assert_eq!(get.headers.first().map(|h| h.name.as_str()), Some("x-trace"));
        let post = spec.operations.iter().find(|o| o.method == "POST").expect("post");
        let body = post.body.as_ref().expect("body");
        assert!(body.required);
        assert_eq!(body.json.len(), 1);
        assert_eq!(body.other, vec!["multipart/form-data".to_owned()]);
        let features: Vec<&str> = spec.unsupported.iter().map(|u| u.feature.as_str()).collect();
        let has = |needle: &str| features.iter().any(|f| f.contains(needle));
        assert!(has("security requirements"), "{features:?}");
        assert_eq!(get.cookies.len(), 1, "cookie parameter 'session' must be compiled");
        assert!(has("multipart/form-data"));
        assert!(has("look-around"));
        assert!(has("format 'credit-card'"));
        assert!(!has("schema keyword 'not'"), "`not` keyword is now enforced");
        assert!(has("mixes a parameter"));
        assert!(has("responses are not validated"));
    }

    #[test]
    fn non_openapi_3_documents_are_refused() {
        assert!(compile_document(r#"{"swagger":"2.0","paths":{}}"#, None, &ImportOptions::default()).is_err());
        assert!(compile_document(r#"{"openapi":"4.0.0","paths":{}}"#, None, &ImportOptions::default()).is_err());
        assert!(compile_document(r#"{"openapi":"3.1.0"}"#, None, &ImportOptions::default()).is_err());
        assert!(compile_document("{not json", Some(SourceFormat::Json), &ImportOptions::default()).is_err());
    }

    #[test]
    fn external_refs_and_base_path_override() {
        let doc = r#"{"openapi":"3.1.0","info":{"title":"t","version":"1"},
            "servers":[{"url":"/a"},{"url":"/b"}],
            "paths":{"/x":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"other.yaml#/X"}}}}}}}}"#;
        let (spec, _) = compile_document(doc, None, &ImportOptions::default()).expect("compiles");
        assert_eq!(spec.base_path, "/a");
        assert!(spec.unsupported.iter().any(|u| u.feature.contains("external $ref")));
        assert!(
            spec.unsupported
                .iter()
                .any(|u| u.feature.contains("different base paths"))
        );
        let options = ImportOptions {
            base_path: Some("/api/".to_owned()),
        };
        let (spec, _) = compile_document(doc, None, &options).expect("compiles");
        assert!(spec.documents("POST", "/api/x"));
        let bad = ImportOptions {
            base_path: Some("api".to_owned()),
        };
        assert!(compile_document(doc, None, &bad).is_err());
    }

    #[test]
    fn bounds_keep_the_tighter_value() {
        let a = Some(Bound {
            value: 1.0,
            exclusive: false,
        });
        let b = Some(Bound {
            value: 5.0,
            exclusive: true,
        });
        assert_eq!(tighter(a, b, true), b);
        assert_eq!(tighter(a, b, false), a);
    }

    #[test]
    fn same_shaped_paths_are_reported_and_yaml_keys_become_strings() {
        let doc = "openapi: '3.0.0'\ninfo: {title: t, version: '1'}\npaths:\n  /a/{x}:\n    get: {responses: {200: {description: ok}}}\n  /a/{y}:\n    get: {}\n";
        let (spec, _) = compile_document(doc, None, &ImportOptions::default()).expect("compiles");
        assert_eq!(spec.operations.len(), 1);
        assert!(spec.unsupported.iter().any(|u| u.feature.contains("same shape")));
    }
}
