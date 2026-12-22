//! The permission matrix over the whole route table (C01).
//!
//! * Every route `server.rs` mounts is declared in [`ROUTES`], and every
//!   declaration is mounted.
//! * The matrix is the one `docs/access-control.md` states ([`SPEC`] below
//!   is written out independently of `Permission::min_role`).
//! * Every declared route is called through the real router as nine
//!   principals (four global roles, three team roles on one site, a member
//!   with no grant, no token) about the team's site and about another site,
//!   and is refused with 403 exactly when the spec says so.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use gateway::{HostRouter, ResponseCache, TunnelRegistry};
use tower::ServiceExt;
use waf_engine::{PluginManager, WafEngine, WafEngineConfig};
use waf_storage::Database;

use super::*;
use crate::state::Governance;

const JWT_SECRET: &str = "Xk9$mP2vLq7wZr4nTb8yEc3jHu6sAd0F-authz-tests";

/// The least-privilege matrix as documented: permission, scope, weakest
/// role. Kept apart from `Permission::{scope,min_role}` on purpose.
const SPEC: [(Permission, Scope, Option<Role>); 16] = [
    (Permission::Public, Scope::Global, None),
    (Permission::Authenticated, Scope::Global, None),
    (Permission::SiteRead, Scope::Site, Some(Role::Viewer)),
    (Permission::SiteEvents, Scope::Site, Some(Role::Viewer)),
    (Permission::SitePolicyRead, Scope::Site, Some(Role::Operator)),
    (Permission::SitePolicyWrite, Scope::Site, Some(Role::Operator)),
    (Permission::SiteExport, Scope::Site, Some(Role::Operator)),
    (Permission::SiteConfigWrite, Scope::Site, Some(Role::SiteAdmin)),
    (Permission::SiteDelete, Scope::Site, Some(Role::SiteAdmin)),
    (Permission::SiteAudit, Scope::Site, Some(Role::SiteAdmin)),
    (Permission::SiteErase, Scope::Site, Some(Role::SiteAdmin)),
    (Permission::SystemRead, Scope::Global, Some(Role::Viewer)),
    (Permission::PolicyRead, Scope::Global, Some(Role::Operator)),
    (Permission::PolicyWrite, Scope::Global, Some(Role::SiteAdmin)),
    (Permission::SiteCreate, Scope::Global, Some(Role::SiteAdmin)),
    (Permission::SystemAdmin, Scope::Global, Some(Role::Admin)),
];

fn spec(permission: Permission) -> (Scope, Option<Role>) {
    SPEC.iter()
        .find(|(p, _, _)| *p == permission)
        .map(|(_, s, r)| (*s, *r))
        .expect("every permission is in the spec")
}

#[test]
fn the_matrix_is_the_documented_one() {
    assert_eq!(SPEC.len(), Permission::ALL.len());
    for p in Permission::ALL {
        let (scope, min) = spec(p);
        assert_eq!(p.scope(), scope, "{p:?}");
        assert_eq!(p.min_role(), min, "{p:?}");
    }
}

// ─── The route table against server.rs ──────────────────────────────────────

/// `(method, path)` of every `.route(...)` call in `server.rs`.
fn mounted_routes() -> BTreeSet<(String, String)> {
    let source = include_str!("../server.rs");
    let mut found = BTreeSet::new();
    let mut rest = source;
    while let Some(at) = rest.find(".route(") {
        rest = &rest[at + ".route(".len()..];
        let open = rest.find('"').expect("a route path literal");
        let close = rest[open + 1..].find('"').expect("the end of the path") + open + 1;
        let path = rest[open + 1..close].to_owned();
        // The argument list, up to the matching parenthesis.
        let mut depth = 1usize;
        let mut end = 0;
        for (i, c) in rest.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = i;
                        break;
                    }
                }
                _ => {}
            }
        }
        let args = &rest[close..end];
        for method in ["get", "post", "put", "delete", "patch"] {
            let needle = format!("{method}(");
            let mut from = 0;
            while let Some(pos) = args[from..].find(&needle) {
                let abs = from + pos;
                let before = args[..abs].chars().last().unwrap_or(' ');
                if !(before.is_ascii_alphanumeric() || before == '_' || before == ':') {
                    found.insert((method.to_ascii_uppercase(), path.clone()));
                }
                from = abs + needle.len();
            }
        }
        rest = &rest[end..];
    }
    found
}

#[test]
fn every_mounted_route_is_declared_and_every_declaration_is_mounted() {
    let mounted = mounted_routes();
    assert!(mounted.len() > 100, "the parser found {} routes", mounted.len());
    let declared: BTreeSet<(String, String)> = ROUTES
        .iter()
        .map(|r| (r.method.to_owned(), r.path.to_owned()))
        .collect();
    let undeclared: Vec<_> = mounted.difference(&declared).collect();
    assert!(
        undeclared.is_empty(),
        "routes without a declared permission (add them to authz::ROUTES): {undeclared:?}"
    );
    let unmounted: Vec<_> = declared.difference(&mounted).collect();
    assert!(unmounted.is_empty(), "declared routes nobody mounts: {unmounted:?}");
    assert_eq!(declared.len(), ROUTES.len(), "a route is declared twice");
}

#[test]
fn approval_actions_are_exactly_the_configurable_ones() {
    let in_routes: BTreeSet<&str> = ROUTES.iter().filter_map(|r| r.approval).collect();
    let configurable: BTreeSet<&str> = waf_common::access_config::APPROVAL_ACTIONS.into_iter().collect();
    assert_eq!(in_routes, configurable);
}

#[test]
fn site_scoped_writes_name_their_site() {
    for r in ROUTES {
        if r.method != "GET" && r.permission.scope() == Scope::Site {
            assert!(
                !matches!(r.site, Site::None | Site::Query),
                "{} {} changes a site but names none",
                r.method,
                r.path
            );
        }
        if let Site::Path(name) = r.site {
            assert!(r.path.contains(&format!("{{{name}}}")), "{}", r.path);
        }
        if matches!(r.site, Site::Row(_) | Site::RowAndBody(_)) {
            assert!(r.path.contains("{id}"), "{}", r.path);
        }
    }
}

#[test]
fn only_sign_in_health_streams_and_ui_files_are_public() {
    for r in ROUTES.iter().filter(|r| r.permission == Permission::Public) {
        assert!(
            r.path.starts_with("/api/auth/")
                || r.path.starts_with("/ws/")
                || r.path.starts_with("/ui")
                || r.path == "/health"
                || r.path == "/ready"
                || r.path == "/livez"
                || r.path == "/startupz"
                || r.path == "/readyz",
            "{} {} is public",
            r.method,
            r.path
        );
        assert_ne!(r.path, "/api/auth/me");
    }
}

// ─── Grants ──────────────────────────────────────────────────────────────────

fn grants(global: Option<Role>, sites: &[(&str, Role)]) -> Grants {
    Grants {
        user_id: Uuid::new_v4(),
        username: "t".into(),
        global,
        sites: sites.iter().map(|(s, r)| ((*s).to_owned(), *r)).collect(),
    }
}

#[test]
fn a_team_role_counts_on_its_sites_only_and_never_globally() {
    let g = grants(None, &[("shop", Role::SiteAdmin)]);
    assert!(g.allows(Permission::SiteDelete, Some("shop")));
    assert!(!g.allows(Permission::SiteRead, Some("blog")));
    assert!(
        !g.allows(Permission::SiteRead, Some("*")),
        "the global bucket needs a global role"
    );
    assert!(!g.allows(Permission::SiteRead, None));
    assert!(!g.allows(Permission::PolicyRead, None));
    assert!(g.allows_somewhere(Permission::SiteAudit));
    assert!(!g.allows_somewhere(Permission::SystemRead));
    assert_eq!(
        g.site_filter(Permission::SiteRead),
        SiteFilter::Only(BTreeSet::from(["shop".to_owned()]))
    );
    assert_eq!(g.site_filter(Permission::SystemRead), SiteFilter::Only(BTreeSet::new()));
}

#[test]
fn the_strongest_of_global_and_team_role_counts() {
    let g = grants(Some(Role::Viewer), &[("shop", Role::Operator)]);
    assert_eq!(g.role_on("shop"), Some(Role::Operator));
    assert_eq!(g.role_on("blog"), Some(Role::Viewer));
    assert!(g.allows(Permission::SitePolicyWrite, Some("shop")));
    assert!(!g.allows(Permission::SitePolicyWrite, Some("blog")));
    assert_eq!(g.site_filter(Permission::SiteRead), SiteFilter::All);
}

#[test]
fn stored_rows_become_grants_and_unknown_roles_grant_nothing() {
    let stored = StoredGrants {
        role: "user".into(),
        is_active: true,
        password_hash: String::new(),
        sites: vec![
            ("shop".into(), "viewer".into()),
            ("shop".into(), "site_admin".into()),
            ("blog".into(), "admin".into()),
            ("wiki".into(), "root".into()),
        ],
    };
    let g = Grants::from_stored(Uuid::new_v4(), "u", &stored);
    assert_eq!(
        g.global, None,
        "the retired role `user` grants nothing (migrated to viewer)"
    );
    assert_eq!(g.sites.get("shop"), Some(&Role::SiteAdmin));
    assert!(!g.sites.contains_key("blog"), "admin is not a team role");
    assert!(!g.sites.contains_key("wiki"));
}

#[test]
fn path_parameters_are_read_from_the_template() {
    assert_eq!(
        path_param("/api/rate-limits/{host_code}", "/api/rate-limits/shop", "host_code").as_deref(),
        Some("shop")
    );
    assert_eq!(
        path_param("/api/teams/{id}/sites/{host_code}", "/api/teams/1/sites/x", "host_code").as_deref(),
        Some("x")
    );
    assert_eq!(path_param("/api/hosts", "/api/hosts", "id"), None);
    assert_eq!(query_host_code(Some("a=1&host_code=shop")).as_deref(), Some("shop"));
    assert_eq!(query_host_code(Some("host_code=")), None);
    assert_eq!(
        body_host_code(br#"{"host_code":"shop","x":1}"#).as_deref(),
        Some("shop")
    );
    assert_eq!(body_host_code(b"not json"), None);
}

// ─── The walk through the real router ────────────────────────────────────────

#[derive(Debug, Clone, Copy)]
enum Who {
    Global(Role),
    Team(Role),
    Member,
}

const TEAM_SITE: &str = "site-a";
const OTHER_SITE: &str = "site-b";

/// The spec's answer: may `who` call a route of `permission` about `site`
/// (`None` when the request names no site)?
fn expected(who: Who, permission: Permission, site: Option<&str>) -> bool {
    let (scope, min) = spec(permission);
    let Some(min) = min else {
        return true;
    };
    match (who, scope, site) {
        // A team list that names no site is allowed through and narrowed
        // by the handler.
        (Who::Global(role), _, _) | (Who::Team(role), Scope::Site, None) => role >= min,
        (Who::Member, _, _) | (Who::Team(_), Scope::Global, _) => false,
        (Who::Team(role), Scope::Site, Some(site)) => site == TEAM_SITE && role >= min,
    }
}

fn state(principals: &BTreeMap<Uuid, Grants>) -> Arc<AppState> {
    let db = Arc::new(Database::connect_lazy_for_tests().expect("lazy pool"));
    let engine = Arc::new(WafEngine::new(Arc::clone(&db), WafEngineConfig::default()));
    let sites = Arc::new(crate::sites::SiteRuntime::new(Arc::new(HostRouter::new())));
    let governance = Governance::default();
    governance
        .test_grants
        .write()
        .extend(principals.iter().map(|(k, v)| (*k, v.clone())));
    Arc::new(AppState {
        db,
        engine,
        router: Arc::clone(sites.router()),
        sites,
        request_counter: Arc::new(AtomicU64::new(0)),
        blocked_counter: Arc::new(AtomicU64::new(0)),
        ws_connections: Arc::new(AtomicU32::new(0)),
        jwt_secret: JWT_SECRET.to_owned(),
        notif_rate_limiter: crate::notifications::new_rate_limiter(),
        cache: ResponseCache::new(0, 60, 3600),
        plugin_manager: Arc::new(PluginManager::new()),
        tunnel_registry: TunnelRegistry::new(),
        crowdsec_cache: None,
        crowdsec_client: None,
        crowdsec_lapi_url: None,
        community_reporter: None,
        cluster_state: None,
        cors_origins: Vec::new(),
        security_config: waf_common::config::SecurityConfig::default(),
        rate_limiter: None,
        login_rate_limiter: None,
        certs: None,
        governance: Arc::new(governance),
    })
}

/// A concrete request for `rule` about `site`.
fn request(rule: &RouteRule, site: &str, token: Option<&str>) -> Request<Body> {
    let mut path = rule.path.to_owned();
    for (param, value) in [
        ("{id}", Uuid::new_v4().to_string()),
        ("{user_id}", Uuid::new_v4().to_string()),
        ("{host_code}", site.to_owned()),
        ("{digest}", "0".repeat(64)),
        ("{name}", "src".to_owned()),
        ("{kind}", "hosts".to_owned()),
        ("{host}", "example.com".to_owned()),
    ] {
        path = path.replace(param, &value);
    }
    if rule.site == Site::Query {
        path = format!("{path}?host_code={site}");
    }
    let body = if rule.method == "GET" {
        Body::empty()
    } else {
        Body::from(format!(r#"{{"host_code":"{site}"}}"#))
    };
    let mut builder = Request::builder()
        .method(rule.method)
        .uri(path)
        .header("content-type", "application/json");
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let mut req = builder.body(body).expect("request");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40_000))));
    req
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_route_answers_every_principal_as_the_matrix_says() {
    let mut principals: Vec<(Who, Grants)> = Vec::new();
    for role in Role::ALL {
        principals.push((Who::Global(role), grants(Some(role), &[])));
    }
    for role in [Role::Viewer, Role::Operator, Role::SiteAdmin] {
        principals.push((Who::Team(role), grants(None, &[(TEAM_SITE, role)])));
    }
    principals.push((Who::Member, grants(None, &[])));
    let by_id: BTreeMap<Uuid, Grants> = principals.iter().map(|(_, g)| (g.user_id, g.clone())).collect();
    let state = state(&by_id);
    let router = crate::server::build_router(Arc::clone(&state));

    let mut cases = Vec::new();
    for rule in ROUTES.iter().filter(|r| r.permission != Permission::Public) {
        for site in [TEAM_SITE, OTHER_SITE] {
            cases.push((rule, site, None));
            for (who, g) in &principals {
                let token =
                    crate::auth::generate_access_token(g.user_id, &g.username, "member", JWT_SECRET).expect("token");
                cases.push((rule, site, Some((*who, token))));
            }
        }
    }
    let runs = cases.into_iter().map(|(rule, site, principal)| {
        let router = router.clone();
        async move {
            let token = principal.as_ref().map(|(_, t)| t.as_str());
            let status = router
                .oneshot(request(rule, site, token))
                .await
                .expect("infallible")
                .status();
            (rule, site, principal.map(|(w, _)| w), status)
        }
    });
    let results = futures_util::future::join_all(runs).await;

    let mut failures = Vec::new();
    for (rule, site, who, status) in results {
        let Some(who) = who else {
            if status != StatusCode::UNAUTHORIZED {
                failures.push(format!("{} {} without a token: {status}", rule.method, rule.path));
            }
            continue;
        };
        // Which site the request names, as the authorizer reads it.
        let named = match rule.site {
            Site::Path(_) | Site::Query | Site::Body => Some(site),
            Site::None | Site::Stateless | Site::Row(_) | Site::RowAndBody(_) => None,
        };
        let allowed = expected(who, rule.permission, named);
        // A by-id route's site comes from the database, which this test
        // has not: past the coarse gate it fails to resolve (503), which
        // the database test covers. The coarse gate is still checked.
        let refused = status == StatusCode::FORBIDDEN;
        if allowed == refused {
            failures.push(format!(
                "{} {} about {site} as {who:?}: {status}, expected {}",
                rule.method,
                rule.path,
                if allowed { "not 403" } else { "403" }
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} mismatches:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
