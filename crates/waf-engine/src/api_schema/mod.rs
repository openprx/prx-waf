//! API contract enforcement and endpoint inventory (C02).
//!
//! * [`spec`] parses an OpenAPI 3.0 / 3.1 document (JSON or YAML) and
//!   compiles the supported subset, listing the rest as unsupported;
//! * [`schema`] holds the compiled schemas and their bounded validator;
//! * [`matcher`] matches a request path against the documented templates;
//! * [`request`] checks one request's head and body against its site's
//!   contract;
//! * [`inventory`] counts the routes real traffic uses.
//!
//! [`ApiRuntime`] is what the engine holds: the compiled policy of every
//! site, swapped whole by a reload or a cluster sync, and the inventory.

pub mod inventory;
pub mod matcher;
pub mod request;
pub mod schema;
pub mod spec;

use std::collections::HashMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use waf_common::api_security::{ApiPolicy, ApiSecurityConfig};

pub use inventory::{Inventory, InventoryDelta};
pub use request::{ApiSite, BodyCapture, HeadCheck, Limits};
pub use schema::Violation;
pub use spec::{CompiledSpec, ImportOptions, OperationSummary, SourceFormat, Unsupported};

/// A stored spec version as a site's policy names it: what compiling it
/// again needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecSource {
    /// The `api_specs` row.
    pub id: i64,
    /// The document as imported.
    pub raw: String,
    /// `json` or `yaml`.
    pub format: String,
    /// The base path given at import, if any.
    #[serde(default)]
    pub base_path: Option<String>,
}

impl SpecSource {
    /// Compile the document.
    ///
    /// # Errors
    ///
    /// A message when it no longer compiles.
    pub fn compile(&self) -> Result<CompiledSpec, String> {
        let format = SourceFormat::parse(&self.format);
        let options = ImportOptions {
            base_path: self.base_path.clone(),
        };
        spec::compile_document(&self.raw, format, &options).map(|(spec, _)| spec)
    }
}

/// One site's policy in force with the spec it names: what a reload reads
/// and what the cluster carries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SitePolicySource {
    pub host_code: String,
    /// The `api_policy_versions` row.
    pub version: i64,
    pub policy: ApiPolicy,
    #[serde(default)]
    pub spec: Option<SpecSource>,
}

impl SitePolicySource {
    /// The source of a stored policy in force.
    ///
    /// # Errors
    ///
    /// The stored policy does not decode.
    pub fn from_stored(row: &waf_storage::ApiPolicyInForce) -> Result<Self, serde_json::Error> {
        Ok(Self {
            host_code: row.version.host_code.clone(),
            version: row.version.id,
            policy: serde_json::from_value(row.version.policy.clone())?,
            spec: row.spec.as_ref().map(|s| SpecSource {
                id: s.summary.id,
                raw: s.raw.clone(),
                format: s.summary.source_format.clone(),
                base_path: s.summary.base_path.clone(),
            }),
        })
    }

    /// Compile the policy and its spec.
    ///
    /// # Errors
    ///
    /// A message when the policy is malformed or the spec does not compile.
    pub fn compile(&self) -> Result<ApiSite, String> {
        self.policy.validate()?;
        let spec = self.spec.as_ref().map(SpecSource::compile).transpose()?.map(Arc::new);
        Ok(ApiSite::new(
            self.host_code.clone(),
            self.version,
            self.policy.clone(),
            spec,
        ))
    }
}

/// The compiled API policies the request path reads, and the inventory.
#[derive(Debug)]
pub struct ApiRuntime {
    sites: ArcSwap<HashMap<String, Arc<ApiSite>>>,
    inventory: Inventory,
    config: ApiSecurityConfig,
}

impl Default for ApiRuntime {
    fn default() -> Self {
        Self::new(ApiSecurityConfig::default())
    }
}

impl ApiRuntime {
    #[must_use]
    pub fn new(config: ApiSecurityConfig) -> Self {
        Self {
            sites: ArcSwap::from_pointee(HashMap::new()),
            inventory: Inventory::new(config.max_routes_per_site),
            config,
        }
    }

    /// The `[api_security]` settings.
    #[must_use]
    pub const fn config(&self) -> &ApiSecurityConfig {
        &self.config
    }

    /// The validator limits.
    #[must_use]
    pub const fn limits(&self) -> Limits {
        Limits {
            max_body_bytes: self.config.max_body_bytes,
            max_depth: self.config.max_depth,
        }
    }

    /// The compiled policy of `host_code`.
    #[must_use]
    pub fn site(&self, host_code: &str) -> Option<Arc<ApiSite>> {
        self.sites.load().get(host_code).cloned()
    }

    /// The policy version in force per site.
    #[must_use]
    pub fn versions(&self) -> HashMap<String, i64> {
        self.sites.load().iter().map(|(k, s)| (k.clone(), s.version)).collect()
    }

    /// Replace every site's policy.
    pub fn replace_all(&self, sites: Vec<ApiSite>) {
        let map = sites.into_iter().map(|s| (s.host_code.clone(), Arc::new(s))).collect();
        self.sites.store(Arc::new(map));
    }

    /// Install (or replace) one site's policy.
    pub fn install(&self, site: ApiSite) {
        let site = Arc::new(site);
        self.sites.rcu(|current| {
            let mut next = HashMap::clone(current);
            next.insert(site.host_code.clone(), Arc::clone(&site));
            next
        });
    }

    /// The in-memory inventory.
    #[must_use]
    pub const fn inventory(&self) -> &Inventory {
        &self.inventory
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_policy_source_compiles_and_installs() {
        let source = SitePolicySource {
            host_code: "shop".into(),
            version: 3,
            policy: ApiPolicy::default(),
            spec: Some(SpecSource {
                id: 1,
                raw: r#"{"openapi":"3.0.3","info":{"title":"t","version":"1"},"paths":{"/a":{"get":{}}}}"#.into(),
                format: "json".into(),
                base_path: Some("/v2".into()),
            }),
        };
        let site = source.compile().expect("compiles");
        assert!(site.spec.as_ref().is_some_and(|s| s.documents("GET", "/v2/a")));
        let runtime = ApiRuntime::default();
        runtime.install(site);
        assert_eq!(runtime.site("shop").map(|s| s.version), Some(3));
        assert_eq!(runtime.versions().get("shop"), Some(&3));
        runtime.replace_all(Vec::new());
        assert!(runtime.site("shop").is_none());

        let broken = SitePolicySource {
            spec: Some(SpecSource {
                id: 2,
                raw: "{".into(),
                format: "json".into(),
                base_path: None,
            }),
            ..source
        };
        assert!(broken.compile().is_err());
    }
}
