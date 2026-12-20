//! API contract enforcement per site (C02): the `[api_security]` config
//! section, the schema modes and the per-site API policy document.
//!
//! A site's **API policy** is kept in the database (`api_policy_versions`)
//! and changed through the admin API. It names the imported OpenAPI document
//! in force (`api_specs`), whether the site's traffic feeds the endpoint
//! inventory, and the schema mode of every route: [`SchemaMode::Off`],
//! [`SchemaMode::Observe`] (violations are logged) or [`SchemaMode::Enforce`]
//! (a violating request is refused). Routes without an entry take the
//! policy's `default_mode`; a request that matches no documented operation
//! takes `unknown_endpoint`. Every change is a new version with the operator
//! and a reason, and a rollback is a new version that restores an earlier
//! one, the spec it named included.
//!
//! This module holds only the serialisable shapes and their structural
//! checks. The OpenAPI compiler and the request validator live in the engine
//! (`waf_engine::api_schema`).

use serde::{Deserialize, Serialize};

/// `[api_security]`: limits of the API schema validator and the endpoint
/// inventory. Every field has a default; the section may be absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiSecurityConfig {
    /// Record the endpoint inventory of every site, not only of the sites
    /// that have an API policy. Default `false`.
    #[serde(default)]
    pub inventory_all_sites: bool,
    /// Largest JSON request body the schema validator reads, in bytes. A
    /// longer body on a validated route is a `body_too_large` violation.
    /// Default 1 MiB; `1024..=16 MiB`.
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    /// Deepest JSON nesting the validator accepts. Default 32; `1..=128`.
    #[serde(default = "default_max_depth")]
    pub max_depth: usize,
    /// Largest OpenAPI document an import accepts, in bytes. Default 4 MiB;
    /// `1 KiB..=16 MiB`.
    #[serde(default = "default_max_spec_bytes")]
    pub max_spec_bytes: usize,
    /// Most distinct route templates the inventory keeps per site and
    /// method; further templates are counted under `(other)`. Default 1000;
    /// `10..=100000`.
    #[serde(default = "default_max_routes_per_site")]
    pub max_routes_per_site: usize,
    /// Seconds between two writes of the inventory counters to the
    /// database. Default 30; `5..=3600`.
    #[serde(default = "default_flush_interval_secs")]
    pub flush_interval_secs: u64,
}

const fn default_max_body_bytes() -> usize {
    1024 * 1024
}
const fn default_max_depth() -> usize {
    32
}
const fn default_max_spec_bytes() -> usize {
    4 * 1024 * 1024
}
const fn default_max_routes_per_site() -> usize {
    1000
}
const fn default_flush_interval_secs() -> u64 {
    30
}

impl Default for ApiSecurityConfig {
    fn default() -> Self {
        Self {
            inventory_all_sites: false,
            max_body_bytes: default_max_body_bytes(),
            max_depth: default_max_depth(),
            max_spec_bytes: default_max_spec_bytes(),
            max_routes_per_site: default_max_routes_per_site(),
            flush_interval_secs: default_flush_interval_secs(),
        }
    }
}

/// Largest value of the byte limits.
const MAX_LIMIT_BYTES: usize = 16 * 1024 * 1024;

impl ApiSecurityConfig {
    /// Range checks of every limit.
    ///
    /// # Errors
    ///
    /// A message naming the field that is out of range.
    pub fn validate(&self) -> Result<(), String> {
        if !(1024..=MAX_LIMIT_BYTES).contains(&self.max_body_bytes) {
            return Err("api_security.max_body_bytes must be 1024..=16777216".into());
        }
        if !(1..=128).contains(&self.max_depth) {
            return Err("api_security.max_depth must be 1..=128".into());
        }
        if !(1024..=MAX_LIMIT_BYTES).contains(&self.max_spec_bytes) {
            return Err("api_security.max_spec_bytes must be 1024..=16777216".into());
        }
        if !(10..=100_000).contains(&self.max_routes_per_site) {
            return Err("api_security.max_routes_per_site must be 10..=100000".into());
        }
        if !(5..=3600).contains(&self.flush_interval_secs) {
            return Err("api_security.flush_interval_secs must be 5..=3600".into());
        }
        Ok(())
    }
}

/// How a route's schema is applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SchemaMode {
    /// Not validated.
    #[default]
    Off,
    /// Validated; a violation is logged and the request goes through.
    Observe,
    /// Validated; a violating request is refused.
    Enforce,
}

impl SchemaMode {
    /// Every mode.
    pub const ALL: [Self; 3] = [Self::Off, Self::Observe, Self::Enforce];

    /// The stored name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Observe => "observe",
            Self::Enforce => "enforce",
        }
    }

    /// Parse a stored name.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.as_str() == value)
    }
}

/// The schema mode of one documented route.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteMode {
    /// Upper-case HTTP method (`GET`, `POST`, ...).
    pub method: String,
    /// The path template as the spec writes it, with the base path
    /// (`/v1/users/{id}`).
    pub path: String,
    pub mode: SchemaMode,
}

/// Most route entries in one policy.
pub const MAX_ROUTE_MODES: usize = 10_000;

/// Longest path template accepted in a route entry.
const MAX_ROUTE_LEN: usize = 1024;

/// The methods an OpenAPI path item can document.
pub const METHODS: [&str; 8] = ["GET", "PUT", "POST", "DELETE", "OPTIONS", "HEAD", "PATCH", "TRACE"];

/// One site's API policy, as one version stores it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiPolicy {
    /// The `api_specs` row in force, `None` for inventory only.
    #[serde(default)]
    pub spec_id: Option<i64>,
    /// Whether the site's traffic feeds the endpoint inventory.
    #[serde(default = "default_true")]
    pub inventory: bool,
    /// Mode of a documented route that has no entry in `routes`.
    #[serde(default)]
    pub default_mode: SchemaMode,
    /// Mode applied to a request that matches no documented operation.
    #[serde(default)]
    pub unknown_endpoint: SchemaMode,
    /// Optional separate mode for undocumented object fields when the schema
    /// does not set `additionalProperties: false`. `None` follows the schema.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown_fields: Option<SchemaMode>,
    /// Per-route modes, sorted by method and path.
    #[serde(default)]
    pub routes: Vec<RouteMode>,
}

const fn default_true() -> bool {
    true
}

impl Default for ApiPolicy {
    /// The first policy of a site: inventory on, every documented route and
    /// unknown endpoints observed, nothing enforced.
    fn default() -> Self {
        Self {
            spec_id: None,
            inventory: true,
            default_mode: SchemaMode::Observe,
            unknown_endpoint: SchemaMode::Observe,
            unknown_fields: None,
            routes: Vec::new(),
        }
    }
}

impl ApiPolicy {
    /// Structural checks: the route count, method names, path templates and
    /// no route listed twice.
    ///
    /// # Errors
    ///
    /// A message naming the entry that is wrong.
    pub fn validate(&self) -> Result<(), String> {
        if self.routes.len() > MAX_ROUTE_MODES {
            return Err(format!("at most {MAX_ROUTE_MODES} route entries"));
        }
        let mut seen = std::collections::BTreeSet::new();
        for route in &self.routes {
            if !METHODS.contains(&route.method.as_str()) {
                return Err(format!(
                    "method '{}' is not one of {}",
                    route.method,
                    METHODS.join(", ")
                ));
            }
            if !route.path.starts_with('/') || route.path.len() > MAX_ROUTE_LEN || route.path.contains(char::is_control)
            {
                return Err(format!("route '{}' is not a path template", route.path));
            }
            if !seen.insert((route.method.as_str(), route.path.as_str())) {
                return Err(format!("route {} {} is listed twice", route.method, route.path));
            }
        }
        Ok(())
    }

    /// The mode of documented route `method path`.
    #[must_use]
    pub fn mode_of(&self, method: &str, path: &str) -> SchemaMode {
        self.routes
            .iter()
            .find(|r| r.method == method && r.path == path)
            .map_or(self.default_mode, |r| r.mode)
    }

    /// Whether any route, the default or unknown endpoints are enforced.
    #[must_use]
    pub fn enforces_anything(&self) -> bool {
        self.default_mode == SchemaMode::Enforce
            || self.unknown_endpoint == SchemaMode::Enforce
            || self.routes.iter().any(|r| r.mode == SchemaMode::Enforce)
    }

    /// Apply `change`, keeping `routes` sorted and without entries equal to
    /// the default.
    #[must_use]
    pub fn with_change(&self, change: &ModeChange) -> Self {
        let mut next = self.clone();
        if let Some(mode) = change.default_mode {
            next.default_mode = mode;
        }
        if let Some(mode) = change.unknown_endpoint {
            next.unknown_endpoint = mode;
        }
        if let Some(mode) = change.unknown_fields {
            next.unknown_fields = Some(mode);
        }
        if let Some(inventory) = change.inventory {
            next.inventory = inventory;
        }
        for route in &change.routes {
            next.routes
                .retain(|r| !(r.method == route.method && r.path == route.path));
            next.routes.push(route.clone());
        }
        let default_mode = next.default_mode;
        next.routes.retain(|r| r.mode != default_mode);
        next.routes.sort();
        next
    }
}

/// A change of modes: what the admin API's mode routes and an approved
/// tuning suggestion apply.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModeChange {
    #[serde(default)]
    pub default_mode: Option<SchemaMode>,
    #[serde(default)]
    pub unknown_endpoint: Option<SchemaMode>,
    #[serde(default)]
    pub unknown_fields: Option<SchemaMode>,
    #[serde(default)]
    pub inventory: Option<bool>,
    #[serde(default)]
    pub routes: Vec<RouteMode>,
}

impl ModeChange {
    /// Whether the change sets anything to [`SchemaMode::Enforce`].
    #[must_use]
    pub fn enforces(&self) -> bool {
        self.default_mode == Some(SchemaMode::Enforce)
            || self.unknown_endpoint == Some(SchemaMode::Enforce)
            || self.unknown_fields == Some(SchemaMode::Enforce)
            || self.routes.iter().any(|r| r.mode == SchemaMode::Enforce)
    }

    /// Whether the change sets nothing.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.default_mode.is_none()
            && self.unknown_endpoint.is_none()
            && self.unknown_fields.is_none()
            && self.inventory.is_none()
            && self.routes.is_empty()
    }
}

/// What a request did against its site's API contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViolationKind {
    /// No documented operation has this method and path.
    UnknownEndpoint,
    /// A query parameter the operation does not document.
    UnknownParameter,
    /// A body property the schema does not allow (`additionalProperties:
    /// false`).
    UnknownField,
    /// A value of the wrong type.
    TypeMismatch,
    /// A required parameter, property or body is absent.
    MissingRequired,
    /// A value outside `enum`, `format`, `minimum`/`maximum`, length,
    /// `pattern` or item-count constraints.
    Constraint,
    /// A body whose media type the operation does not document.
    ContentType,
    /// A body that is not valid JSON.
    MalformedBody,
    /// A body longer than `[api_security] max_body_bytes`, nested deeper
    /// than `max_depth`, or too costly to validate.
    Limit,
}

impl ViolationKind {
    /// Every kind.
    pub const ALL: [Self; 9] = [
        Self::UnknownEndpoint,
        Self::UnknownParameter,
        Self::UnknownField,
        Self::TypeMismatch,
        Self::MissingRequired,
        Self::Constraint,
        Self::ContentType,
        Self::MalformedBody,
        Self::Limit,
    ];

    /// The stored name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownEndpoint => "unknown_endpoint",
            Self::UnknownParameter => "unknown_parameter",
            Self::UnknownField => "unknown_field",
            Self::TypeMismatch => "type_mismatch",
            Self::MissingRequired => "missing_required",
            Self::Constraint => "constraint",
            Self::ContentType => "content_type",
            Self::MalformedBody => "malformed_body",
            Self::Limit => "limit",
        }
    }

    /// The rule id an event of this kind carries (`API-SCHEMA-...`).
    #[must_use]
    pub const fn rule_id(self) -> &'static str {
        match self {
            Self::UnknownEndpoint => "API-SCHEMA-UNKNOWN-ENDPOINT",
            Self::UnknownParameter => "API-SCHEMA-UNKNOWN-PARAMETER",
            Self::UnknownField => "API-SCHEMA-UNKNOWN-FIELD",
            Self::TypeMismatch => "API-SCHEMA-TYPE",
            Self::MissingRequired => "API-SCHEMA-REQUIRED",
            Self::Constraint => "API-SCHEMA-CONSTRAINT",
            Self::ContentType => "API-SCHEMA-CONTENT-TYPE",
            Self::MalformedBody => "API-SCHEMA-MALFORMED",
            Self::Limit => "API-SCHEMA-LIMIT",
        }
    }
}

/// The prefix of every API schema rule id.
pub const RULE_ID_PREFIX: &str = "API-SCHEMA-";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_defaults_validate_and_ranges_are_checked() {
        let config = ApiSecurityConfig::default();
        assert!(config.validate().is_ok());
        let mut bad = config.clone();
        bad.max_depth = 0;
        assert!(bad.validate().is_err());
        let mut bad = config.clone();
        bad.max_body_bytes = 17 * 1024 * 1024;
        assert!(bad.validate().is_err());
        let mut bad = config;
        bad.flush_interval_secs = 1;
        assert!(bad.validate().is_err());
        let parsed: ApiSecurityConfig = toml::from_str("max_depth = 8").expect("parses");
        assert_eq!(parsed.max_depth, 8);
        assert!(toml::from_str::<ApiSecurityConfig>("max_dept = 8").is_err());
    }

    #[test]
    fn route_entries_override_the_default_and_equal_entries_are_dropped() {
        let policy = ApiPolicy::default();
        let change = ModeChange {
            routes: vec![
                RouteMode {
                    method: "POST".into(),
                    path: "/users".into(),
                    mode: SchemaMode::Enforce,
                },
                RouteMode {
                    method: "GET".into(),
                    path: "/users".into(),
                    mode: SchemaMode::Observe,
                },
            ],
            ..ModeChange::default()
        };
        assert!(change.enforces());
        let next = policy.with_change(&change);
        assert_eq!(next.routes.len(), 1, "the observe entry equals the default");
        assert_eq!(next.mode_of("POST", "/users"), SchemaMode::Enforce);
        assert_eq!(next.mode_of("GET", "/users"), SchemaMode::Observe);
        assert!(next.enforces_anything());
        assert!(next.validate().is_ok());
    }

    #[test]
    fn a_policy_refuses_unknown_methods_and_duplicates() {
        let mut policy = ApiPolicy::default();
        policy.routes.push(RouteMode {
            method: "FETCH".into(),
            path: "/x".into(),
            mode: SchemaMode::Off,
        });
        assert!(policy.validate().is_err());
        policy.routes = vec![
            RouteMode {
                method: "GET".into(),
                path: "/x".into(),
                mode: SchemaMode::Off,
            };
            2
        ];
        assert!(policy.validate().is_err());
        assert!(serde_json::from_str::<ApiPolicy>(r#"{"default_mode":"block"}"#).is_err());
    }

    #[test]
    fn modes_and_kinds_round_trip() {
        for mode in SchemaMode::ALL {
            assert_eq!(SchemaMode::parse(mode.as_str()), Some(mode));
        }
        for kind in ViolationKind::ALL {
            assert!(kind.rule_id().starts_with(RULE_ID_PREFIX));
            let json = serde_json::to_value(kind).expect("serializes");
            assert_eq!(json, serde_json::json!(kind.as_str()));
        }
    }
}
