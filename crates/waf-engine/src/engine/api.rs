//! The engine's side of API contract enforcement (C02): the header-phase
//! check, the end-of-body validation, loading the policies from the
//! database or the cluster, and writing the inventory.
//!
//! Every protocol path calls the same two entry points, so HTTP/1.1, h2 and
//! HTTP/3 enforce a contract identically: the header phase
//! ([`WafEngine::inspect_with_state`] → [`WafEngine::inspect_api_head`]) and
//! [`WafEngine::finish_body`] once the request body is complete.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;

use tracing::{debug, info, warn};
use waf_common::api_security::{METHODS, SchemaMode};
use waf_common::{DetectionResult, Phase, RequestCtx, WafAction, WafDecision};
use waf_storage::ApiInventoryRow;

use super::WafEngine;
use crate::api_schema::{ApiRuntime, ApiSite, SitePolicySource, Violation};
use crate::checks::ContentInspectionState;

/// Longest event detail written for a contract violation.
const MAX_DETAIL_CHARS: usize = 1000;

/// The method as the inventory counts it: one of the documented methods, or
/// `OTHER`, so an invented method cannot grow the inventory.
fn method_label(method: &str) -> &str {
    if METHODS.contains(&method) { method } else { "OTHER" }
}

/// One line naming the route, the policy version, the mode and every
/// violation (where and why; never the value).
fn detail(route: &str, method: &str, version: i64, mode: SchemaMode, violations: &[Violation]) -> String {
    let mut out = format!(
        "{} {} policy=v{version} mode={}:",
        method_label(method),
        crate::api_schema::schema::sanitize(route, 200),
        mode.as_str()
    );
    for (i, v) in violations.iter().enumerate() {
        if out.len() > MAX_DETAIL_CHARS {
            out.push_str(" ...");
            break;
        }
        let sep = if i == 0 { " " } else { "; " };
        let _ = write!(out, "{sep}{} {} ({})", v.location, v.kind.as_str(), v.detail);
    }
    out
}

impl WafEngine {
    /// The compiled API policies and the inventory.
    #[must_use]
    pub const fn api_runtime(&self) -> &ApiRuntime {
        &self.api
    }

    /// The header phase of the API contract: count the request in the
    /// inventory, check its route and parameters, and leave a body to
    /// validate in `state`. `exempt` (a URL whitelist hit) counts without
    /// validating. Returns the refusal of an enforced violation.
    pub(super) fn inspect_api_head(
        &self,
        ctx: &RequestCtx,
        state: &mut ContentInspectionState,
        exempt: bool,
    ) -> Option<WafDecision> {
        let host_code = ctx.host_config.code.as_str();
        let site = self.api.site(host_code);
        let inventory = site
            .as_ref()
            .map_or_else(|| self.api.config().inventory_all_sites, |s| s.policy.inventory);
        let Some(site) = site else {
            if inventory {
                let route = crate::api_schema::inventory::normalize_path(&ctx.path);
                self.api.inventory().record(
                    host_code,
                    method_label(&ctx.method),
                    &route,
                    false,
                    false,
                    chrono::Utc::now().timestamp(),
                );
            }
            return None;
        };
        let check = site.check_head(
            &ctx.method,
            &ctx.path,
            &ctx.query,
            &ctx.headers,
            self.api.limits(),
            !exempt,
        );
        if inventory {
            self.api.inventory().record(
                host_code,
                method_label(&ctx.method),
                &check.route,
                check.documented,
                !check.violations.is_empty(),
                chrono::Utc::now().timestamp(),
            );
        }
        if let Some(capture) = check.capture {
            state.set_api_capture(capture);
        }
        let decision = self.api_decision(ctx, check.mode, &check.route, site.version, &check.violations)?;
        (!decision.is_allowed()).then_some(decision)
    }

    /// Validate the complete request body against the route's schema, if the
    /// header phase asked for it. `total` is the body length the transport
    /// saw. Every protocol path calls this once, at the end of the body,
    /// before the last body bytes are released upstream.
    pub fn finish_body(&self, ctx: &RequestCtx, state: &mut ContentInspectionState, total: u64) -> WafDecision {
        let Some(capture) = state.take_api_capture() else {
            return WafDecision::allow();
        };
        if !ctx.host_config.guard_status {
            return WafDecision::allow();
        }
        let mode = capture.mode;
        let version = capture.version();
        let route = capture.route().to_owned();
        let violations = capture.finish(total);
        if violations.is_empty() {
            return WafDecision::allow();
        }
        self.api
            .inventory()
            .record_violation(&ctx.host_config.code, method_label(&ctx.method), &route);
        self.api_decision(ctx, mode, &route, version, &violations)
            .unwrap_or_else(WafDecision::allow)
    }

    /// Log the violations and, in `enforce` (and not `log_only_mode`), refuse
    /// the request. `None` when there is nothing to report.
    fn api_decision(
        &self,
        ctx: &RequestCtx,
        mode: SchemaMode,
        route: &str,
        version: i64,
        violations: &[Violation],
    ) -> Option<WafDecision> {
        let first = violations.first()?;
        if mode == SchemaMode::Off {
            return None;
        }
        // Respect explicit `unknown_fields` policy independently of the route's
        // default mode (e.g. `unknown_fields = observe` on an `enforce` route
        // logs unknown fields without blocking, while `unknown_fields = enforce`
        // on an `observe` route blocks unknown fields).
        let unknown_fields_mode = self
            .api
            .site(&ctx.host_config.code)
            .and_then(|s| s.policy.unknown_fields);
        let effective_mode = unknown_fields_mode.map_or(mode, |uf_mode| {
            let has_non_unknown = violations
                .iter()
                .any(|v| v.kind != waf_common::api_security::ViolationKind::UnknownField);
            let has_unknown = violations
                .iter()
                .any(|v| v.kind == waf_common::api_security::ViolationKind::UnknownField);
            if has_unknown && !has_non_unknown {
                uf_mode
            } else if has_unknown && uf_mode == SchemaMode::Enforce {
                SchemaMode::Enforce
            } else {
                mode
            }
        });
        if effective_mode == SchemaMode::Off {
            return None;
        }
        let result = DetectionResult {
            rule_id: Some(first.kind.rule_id().to_owned()),
            rule_name: format!("API schema: {}", first.kind.as_str()),
            phase: Phase::ApiSchema,
            detail: detail(route, &ctx.method, version, effective_mode, violations),
        };
        if effective_mode == SchemaMode::Enforce {
            // Not reported to the community feed: breaking one site's
            // contract says nothing about the client elsewhere.
            return Some(self.record_block_status(ctx, result, 403, None, false));
        }
        let decision = WafDecision {
            action: WafAction::LogOnly,
            result: Some(result),
        };
        self.log_security_event(ctx, &decision);
        Some(decision)
    }

    /// Compile and install one site's API policy.
    ///
    /// # Errors
    ///
    /// The policy is malformed or its document no longer compiles; the
    /// policy in force stays.
    pub fn install_api_policy(&self, source: &SitePolicySource) -> Result<(), String> {
        let site = source.compile()?;
        info!(
            host_code = %source.host_code,
            version = source.version,
            operations = site.spec.as_ref().map_or(0, |s| s.operations.len()),
            "API policy in force"
        );
        self.api.install(site);
        Ok(())
    }

    /// Load every site's API policy in force from the database and publish
    /// them to the request path. A site whose stored policy no longer
    /// compiles keeps the policy it has.
    ///
    /// # Errors
    ///
    /// The database.
    pub async fn reload_api_policies(&self) -> anyhow::Result<()> {
        let rows = self.db.api_policies_in_force().await?;
        let mut sites = Vec::with_capacity(rows.len());
        for row in rows {
            // A stored version never changes: one already compiled is kept.
            if let Some(current) = self.api.site(&row.version.host_code)
                && current.version == row.version.id
            {
                sites.push(clone_site(&current));
                continue;
            }
            let source = match SitePolicySource::from_stored(&row) {
                Ok(source) => source,
                Err(e) => {
                    warn!(host_code = %row.version.host_code, "API policy {} does not decode: {e}", row.version.id);
                    continue;
                }
            };
            match source.compile() {
                Ok(site) => sites.push(site),
                Err(e) => {
                    warn!(
                        host_code = %source.host_code,
                        "API policy {} is not valid: {e}; keeping the policy in force",
                        source.version
                    );
                    if let Some(current) = self.api.site(&source.host_code) {
                        sites.push(clone_site(&current));
                    }
                }
            }
        }
        debug!(sites = sites.len(), "API policies loaded");
        self.api.replace_all(sites);
        Ok(())
    }

    /// Adopt the Main's API policies (C02): a site whose payload changed is
    /// compiled and installed, a site the Main no longer sends is dropped.
    /// `None` (the Main sent none) keeps this node's own policies.
    pub(super) fn apply_synced_api_policies(&self, incoming: Option<BTreeMap<String, (String, SitePolicySource)>>) {
        let Some(incoming) = incoming else {
            return;
        };
        let applied = self.synced_api_payloads.load_full();
        if incoming.len() == applied.len()
            && incoming
                .iter()
                .all(|(host, (payload, _))| applied.get(host).is_some_and(|p| p == payload))
        {
            return;
        }
        let mut sites = Vec::with_capacity(incoming.len());
        let mut payloads = BTreeMap::new();
        for (host, (payload, source)) in incoming {
            if applied.get(&host) == Some(&payload)
                && let Some(current) = self.api.site(&host)
            {
                sites.push(clone_site(&current));
            } else {
                match source.compile() {
                    Ok(site) => {
                        info!(host_code = %host, version = source.version, "adopting the cluster-synced API policy");
                        sites.push(site);
                    }
                    Err(e) => {
                        warn!(host_code = %host, "the cluster-synced API policy {} is not valid: {e}", source.version);
                        if let Some(current) = self.api.site(&host) {
                            sites.push(clone_site(&current));
                        }
                    }
                }
            }
            // Remembered even when invalid, so it is not reported every tick.
            payloads.insert(host, payload);
        }
        self.api.replace_all(sites);
        self.synced_api_payloads.store(Arc::new(payloads));
    }

    /// Write the inventory counted since the last flush. Returns the routes
    /// written. On a database error the counts are kept for the next flush.
    ///
    /// # Errors
    ///
    /// The database.
    pub async fn flush_api_inventory(&self) -> anyhow::Result<usize> {
        let deltas = self.api.inventory().drain();
        if deltas.is_empty() {
            return Ok(0);
        }
        let at = |secs: i64| chrono::DateTime::from_timestamp(secs, 0).unwrap_or_else(chrono::Utc::now);
        let rows: Vec<ApiInventoryRow> = deltas
            .iter()
            .map(|d| ApiInventoryRow {
                host_code: d.host_code.clone(),
                method: d.method.clone(),
                route: d.route.clone(),
                documented: d.documented,
                hits: i64::try_from(d.hits).unwrap_or(i64::MAX),
                violations: i64::try_from(d.violations).unwrap_or(i64::MAX),
                first_seen: at(d.first_seen),
                last_seen: at(d.last_seen),
            })
            .collect();
        if let Err(e) = self.db.add_api_inventory(&rows).await {
            self.api.inventory().restore(deltas);
            return Err(e.into());
        }
        Ok(rows.len())
    }
}

/// A site's compiled policy, shared (the compiled spec is immutable).
fn clone_site(site: &Arc<ApiSite>) -> ApiSite {
    ApiSite::new(
        site.host_code.clone(),
        site.version,
        site.policy.clone(),
        site.spec.clone(),
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::api_schema::SpecSource;
    use crate::api_schema::schema::Violation;
    use crate::engine::{BodyWindow, WafEngineConfig};
    use bytes::Bytes;
    use std::collections::HashMap;
    use waf_common::HostConfig;
    use waf_common::api_security::{ApiPolicy, RouteMode, ViolationKind};

    const SPEC: &str = r#"{"openapi":"3.1.0","info":{"title":"users","version":"1"},
      "paths":{
        "/v1/users":{"post":{"requestBody":{"required":true,"content":{"application/json":{"schema":{
          "type":"object","required":["name"],"additionalProperties":false,
          "properties":{"name":{"type":"string","maxLength":32},"age":{"type":"integer","minimum":0}}}}}}}},
        "/v1/users/{id}":{"get":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"integer"}}]}}
      }}"#;

    fn engine() -> WafEngine {
        let db = waf_storage::Database::connect_lazy_for_tests().expect("a lazy database");
        WafEngine::new(Arc::new(db), WafEngineConfig::default())
    }

    fn install(engine: &WafEngine, policy: ApiPolicy) {
        engine
            .install_api_policy(&SitePolicySource {
                host_code: "shop".into(),
                version: 7,
                policy,
                spec: Some(SpecSource {
                    id: 1,
                    raw: SPEC.into(),
                    format: "json".into(),
                    base_path: None,
                }),
            })
            .expect("the policy compiles");
    }

    fn request(method: &str, path: &str, body: &str) -> RequestCtx {
        let mut headers = HashMap::new();
        headers.insert("user-agent".to_owned(), "shop-client/2.1".to_owned());
        headers.insert("accept".to_owned(), "application/json".to_owned());
        if !body.is_empty() {
            headers.insert("content-type".to_owned(), "application/json".to_owned());
        }
        RequestCtx {
            req_id: "api-test".into(),
            client_ip: std::net::IpAddr::from([192, 0, 2, 10]),
            client_port: 40000,
            method: method.into(),
            host: "shop.example".into(),
            port: 80,
            path: path.into(),
            query: String::new(),
            headers,
            body_preview: Bytes::new(),
            content_length: body.len() as u64,
            is_tls: false,
            host_config: Arc::new(HostConfig {
                code: "shop".into(),
                ..HostConfig::default()
            }),
            geo: None,
        }
    }

    /// The header phase, one body window and the end of the body, as the
    /// gateway runs them.
    async fn run(engine: &WafEngine, method: &str, path: &str, body: &str) -> (WafDecision, WafDecision) {
        let mut ctx = request(method, path, body);
        let mut state = engine.new_content_inspection_state();
        let head = engine.inspect_with_state(&mut ctx, &mut state).await;
        if !head.is_allowed() {
            return (head, WafDecision::allow());
        }
        if !body.is_empty() {
            ctx.body_preview = Bytes::copy_from_slice(body.as_bytes());
            let window = engine
                .inspect_body_window(&mut ctx, &mut state, BodyWindow { offset: 0 })
                .await;
            assert!(window.is_allowed(), "{window:?}");
        }
        let end = engine.finish_body(&ctx, &mut state, body.len() as u64);
        (head, end)
    }

    fn rule_id(decision: &WafDecision) -> Option<&str> {
        decision.result.as_ref().and_then(|r| r.rule_id.as_deref())
    }

    #[tokio::test]
    async fn an_enforced_route_refuses_a_body_with_an_unknown_field_and_passes_a_valid_one() {
        let engine = engine();
        install(
            &engine,
            ApiPolicy {
                routes: vec![RouteMode {
                    method: "POST".into(),
                    path: "/v1/users".into(),
                    mode: SchemaMode::Enforce,
                }],
                ..ApiPolicy::default()
            },
        );
        let (head, end) = run(&engine, "POST", "/v1/users", r#"{"name":"ann","admin":true}"#).await;
        assert!(head.is_allowed());
        assert!(!end.is_allowed(), "{end:?}");
        assert_eq!(rule_id(&end), Some("API-SCHEMA-UNKNOWN-FIELD"));
        assert!(matches!(end.action, WafAction::Block { status: 403, .. }), "{end:?}");
        let detail = end.result.as_ref().map(|r| r.detail.as_str()).unwrap_or_default();
        assert!(detail.contains("body.admin"), "{detail}");
        assert!(!detail.contains("true"), "values are never logged: {detail}");

        let (_, end) = run(&engine, "POST", "/v1/users", r#"{"name":"ann","age":3}"#).await;
        assert!(matches!(end.action, WafAction::Allow), "{end:?}");
        assert!(end.result.is_none());

        let (_, end) = run(&engine, "POST", "/v1/users", "").await;
        assert_eq!(
            rule_id(&end),
            Some("API-SCHEMA-REQUIRED"),
            "a required body that is missing"
        );
    }

    #[tokio::test]
    async fn observe_logs_without_refusing_and_the_inventory_counts_the_route() {
        let engine = engine();
        install(&engine, ApiPolicy::default());
        let (head, end) = run(&engine, "POST", "/v1/users", r#"{"name":7}"#).await;
        assert!(head.is_allowed());
        assert!(matches!(end.action, WafAction::LogOnly), "{end:?}");
        assert_eq!(rule_id(&end), Some("API-SCHEMA-TYPE"));

        // Header-phase violations in observe are logged and the request goes
        // on: the decision stays an allow, the inventory counts them.
        let (head, _) = run(&engine, "GET", "/v1/users/abc", "").await;
        assert!(matches!(head.action, WafAction::Allow), "{head:?}");
        let (head, _) = run(&engine, "GET", "/v1/orders/9", "").await;
        assert!(matches!(head.action, WafAction::Allow), "{head:?}");

        let deltas = engine.api_runtime().inventory().drain();
        let users = deltas
            .iter()
            .find(|d| d.method == "POST" && d.route == "/v1/users")
            .expect("the documented route is counted");
        assert!(users.documented);
        assert_eq!((users.hits, users.violations), (1, 1));
        let orders = deltas
            .iter()
            .find(|d| d.method == "GET" && d.route == "/v1/orders/{int}")
            .expect("an undocumented route is counted under its template");
        assert!(!orders.documented);
        assert_eq!((orders.hits, orders.violations), (1, 1), "an unknown endpoint");
        let user = deltas
            .iter()
            .find(|d| d.method == "GET" && d.route == "/v1/users/{id}")
            .expect("a documented route is counted under the document's template");
        assert_eq!(
            (user.hits, user.violations),
            (1, 1),
            "a path parameter of the wrong type"
        );
    }

    #[tokio::test]
    async fn an_enforced_unknown_endpoint_is_refused_in_the_header_phase_and_off_is_silent() {
        let engine = engine();
        install(
            &engine,
            ApiPolicy {
                unknown_endpoint: SchemaMode::Enforce,
                default_mode: SchemaMode::Off,
                ..ApiPolicy::default()
            },
        );
        let (head, _) = run(&engine, "DELETE", "/v1/users", "").await;
        assert!(!head.is_allowed(), "an undocumented method is an unknown endpoint");
        assert_eq!(rule_id(&head), Some("API-SCHEMA-UNKNOWN-ENDPOINT"));
        let (head, end) = run(&engine, "POST", "/v1/users", r#"{"name":7}"#).await;
        assert!(matches!(head.action, WafAction::Allow), "{head:?}");
        assert!(matches!(end.action, WafAction::Allow), "{end:?} off validates nothing");
    }

    #[tokio::test]
    async fn log_only_mode_downgrades_an_enforced_violation() {
        let engine = engine();
        install(
            &engine,
            ApiPolicy {
                unknown_endpoint: SchemaMode::Enforce,
                ..ApiPolicy::default()
            },
        );
        let mut ctx = request("GET", "/admin", "");
        let mut host = HostConfig::clone(&ctx.host_config);
        host.log_only_mode = true;
        ctx.host_config = Arc::new(host);
        let mut state = engine.new_content_inspection_state();
        let head = engine.inspect_with_state(&mut ctx, &mut state).await;
        assert!(head.is_allowed(), "{head:?}");
        let deltas = engine.api_runtime().inventory().drain();
        assert_eq!(deltas.len(), 1);
        assert_eq!(
            deltas.first().map(|d| d.violations),
            Some(1),
            "seen and logged, not refused"
        );
    }

    #[test]
    fn detail_names_route_mode_and_locations_without_values() {
        let v = vec![
            Violation {
                kind: ViolationKind::UnknownField,
                location: "body.admin".into(),
                detail: "property not in the schema".into(),
            },
            Violation {
                kind: ViolationKind::TypeMismatch,
                location: "query.limit".into(),
                detail: "expected integer".into(),
            },
        ];
        let text = detail("/v1/users", "POST", 4, SchemaMode::Observe, &v);
        assert_eq!(
            text,
            "POST /v1/users policy=v4 mode=observe: body.admin unknown_field (property not in the schema); \
             query.limit type_mismatch (expected integer)"
        );
        assert_eq!(method_label("BREW"), "OTHER");
        assert_eq!(method_label("GET"), "GET");
    }
}
