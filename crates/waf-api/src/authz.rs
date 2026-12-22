//! Roles, permissions and site scope of the admin API (C01).
//!
//! # The model, in one place
//!
//! * A **role** is one of [`Role::Viewer`] < [`Role::Operator`] <
//!   [`Role::SiteAdmin`] < [`Role::Admin`]; each holds every right of the ones
//!   below it.
//! * An account has a **global role** (`admin_users.role`), which applies to
//!   every site and to the system as a whole, or `member`, which grants
//!   nothing by itself.
//! * A **team** has sites (host codes) and members, each member with a team
//!   role (`site_admin`, `operator` or `viewer`). A member holds that role on
//!   the team's sites only. On a site the strongest of the global role and
//!   every team role counts.
//! * A **permission** is either site-scoped (granted by a role on that site)
//!   or global (granted by the global role only). [`Permission::min_role`] is
//!   the whole least-privilege matrix.
//! * Every route of the API is declared in [`ROUTES`] with its permission,
//!   where its site comes from, and whether it needs a second person's
//!   approval. [`authorize`] enforces the entry of the matched route on every
//!   request, reads and writes alike, and refuses a route that has none.
//!
//! A list route of a site-scoped permission that names no site lets the
//! request through and the handler narrows the answer with
//! [`Access::sites`]. Full multi-tenant isolation (separate databases,
//! per-tenant configuration, the global policy split per tenant) is not part
//! of this model; see `docs/access-control.md`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::Json;
use axum::body::Body;
use axum::extract::{MatchedPath, State};
use axum::http::{Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde_json::json;
use tracing::warn;
use uuid::Uuid;
use waf_storage::{SiteRowTable, StoredGrants};

use crate::auth::Claims;
use crate::state::AppState;

// ─── Roles ───────────────────────────────────────────────────────────────────

/// A role, weakest first: the derived order is the privilege order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Reads a site's configuration and events.
    Viewer,
    /// Also changes a site's security policy (lists, custom rules, limits).
    Operator,
    /// Also changes a site's configuration (upstreams, certificates),
    /// deletes it, reads its audit trail and erases its event data.
    SiteAdmin,
    /// Full administration within one or more assigned tenants (sites, teams,
    /// policies, plugins, tunnels, exports), without global platform/cluster admin.
    TenantAdmin,
    /// Everything, including accounts, teams, tenants, and the cluster.
    Admin,
}

impl Role {
    /// Every role, weakest first.
    pub const ALL: [Self; 5] = [
        Self::Viewer,
        Self::Operator,
        Self::SiteAdmin,
        Self::TenantAdmin,
        Self::Admin,
    ];

    /// The stored name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::SiteAdmin => "site_admin",
            Self::TenantAdmin => "tenant_admin",
            Self::Admin => "admin",
        }
    }

    /// Parse a stored name.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.as_str() == value)
    }

    /// Whether a team membership may carry this role (`admin` is global
    /// only).
    #[must_use]
    pub const fn is_team_role(self) -> bool {
        !matches!(self, Self::Admin)
    }
}

/// The value of `admin_users.role` that grants nothing globally.
pub const MEMBER: &str = "member";

/// Whether `value` is a valid global role column value.
#[must_use]
pub fn is_global_role(value: &str) -> bool {
    value == MEMBER || Role::parse(value).is_some()
}

// ─── Permissions ─────────────────────────────────────────────────────────────

/// Whether a permission is held per site or for the system as a whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// Granted by a role on the site the request is about.
    Site,
    /// Granted by the global role only.
    Global,
}

/// What a route needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    /// No sign-in (login, health, the UI's files). Never on a protected route.
    Public,
    /// Any signed-in account; the handler acts on the caller's own data.
    Authenticated,
    /// A site's configuration and lists.
    SiteRead,
    /// A site's events, logs, observations and statistics.
    SiteEvents,
    /// A site's sensitive policy settings (rate-limit keys).
    SitePolicyRead,
    /// A site's security policy: IP/URL lists, custom rules, sensitive
    /// patterns, hotlink, rate limits, challenge.
    SitePolicyWrite,
    /// Export a site's events.
    SiteExport,
    /// A site's configuration: upstreams, backends, certificates.
    SiteConfigWrite,
    /// Delete a site.
    SiteDelete,
    /// A site's admin audit trail and deletion records.
    SiteAudit,
    /// Erase a site's event data on request.
    SiteErase,
    /// System status, statistics across sites, cluster and `CrowdSec` state.
    SystemRead,
    /// The global detection policy: CRS registry and overrides, bot
    /// patterns, rule packs, semantic policy.
    PolicyRead,
    /// Change the global detection policy, reload rules, flush caches.
    PolicyWrite,
    /// Create a site.
    SiteCreate,
    /// Accounts, teams, cluster, plugins, tunnels, notifications, system
    /// internals.
    SystemAdmin,
}

impl Permission {
    /// Every permission.
    pub const ALL: [Self; 16] = [
        Self::Public,
        Self::Authenticated,
        Self::SiteRead,
        Self::SiteEvents,
        Self::SitePolicyRead,
        Self::SitePolicyWrite,
        Self::SiteExport,
        Self::SiteConfigWrite,
        Self::SiteDelete,
        Self::SiteAudit,
        Self::SiteErase,
        Self::SystemRead,
        Self::PolicyRead,
        Self::PolicyWrite,
        Self::SiteCreate,
        Self::SystemAdmin,
    ];

    /// Whether the permission is held per site or globally.
    #[must_use]
    pub const fn scope(self) -> Scope {
        match self {
            Self::SiteRead
            | Self::SiteEvents
            | Self::SitePolicyRead
            | Self::SitePolicyWrite
            | Self::SiteExport
            | Self::SiteConfigWrite
            | Self::SiteDelete
            | Self::SiteAudit
            | Self::SiteErase => Scope::Site,
            Self::Public
            | Self::Authenticated
            | Self::SystemRead
            | Self::PolicyRead
            | Self::PolicyWrite
            | Self::SiteCreate
            | Self::SystemAdmin => Scope::Global,
        }
    }

    /// The least-privilege matrix: the weakest role that holds this
    /// permission. `None` for [`Self::Public`] and [`Self::Authenticated`],
    /// which need no role.
    #[must_use]
    pub const fn min_role(self) -> Option<Role> {
        match self {
            Self::Public | Self::Authenticated => None,
            Self::SiteRead | Self::SiteEvents | Self::SystemRead => Some(Role::Viewer),
            Self::SitePolicyRead | Self::SitePolicyWrite | Self::SiteExport | Self::PolicyRead => Some(Role::Operator),
            Self::SiteConfigWrite
            | Self::SiteDelete
            | Self::SiteAudit
            | Self::SiteErase
            | Self::PolicyWrite
            | Self::SiteCreate => Some(Role::SiteAdmin),
            Self::SystemAdmin => Some(Role::Admin),
        }
    }
}

// ─── Grants ──────────────────────────────────────────────────────────────────

/// What one account may do: its global role and its role per team site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Grants {
    pub user_id: Uuid,
    pub username: String,
    /// `None` for a `member` account.
    pub global: Option<Role>,
    /// The strongest team role per site.
    pub sites: BTreeMap<String, Role>,
}

/// Whether `code` names one concrete site. `*` (and an empty code) is the
/// global bucket some lists use for rules that apply to every site; touching
/// it needs the global role.
#[must_use]
pub fn is_concrete_site(code: &str) -> bool {
    !code.is_empty() && code != "*"
}

impl Grants {
    /// Build the grants of an account from its stored rows. Unknown role
    /// names grant nothing.
    #[must_use]
    pub fn from_stored(user_id: Uuid, username: &str, stored: &StoredGrants) -> Self {
        let mut sites: BTreeMap<String, Role> = BTreeMap::new();
        for (site, role) in &stored.sites {
            if let Some(role) = Role::parse(role).filter(|r| r.is_team_role()) {
                let entry = sites.entry(site.clone()).or_insert(role);
                *entry = (*entry).max(role);
            }
        }
        Self {
            user_id,
            username: username.to_owned(),
            global: Role::parse(&stored.role),
            sites,
        }
    }

    /// The account's role on `site`: the stronger of its global role and its
    /// team role there.
    #[must_use]
    pub fn role_on(&self, site: &str) -> Option<Role> {
        let team = self.sites.get(site).copied();
        match (self.global, team) {
            (Some(g), Some(t)) => Some(g.max(t)),
            (g, t) => g.or(t),
        }
    }

    /// Whether the account holds `permission` on `site` (`None`, or the
    /// global bucket, for a request about no single site).
    #[must_use]
    pub fn allows(&self, permission: Permission, site: Option<&str>) -> bool {
        let Some(min) = permission.min_role() else {
            return true;
        };
        match (permission.scope(), site) {
            (Scope::Site, Some(site)) if is_concrete_site(site) => self.role_on(site).is_some_and(|r| r >= min),
            _ => self.global.is_some_and(|r| r >= min),
        }
    }

    /// Whether the account holds `permission` on at least one site (or
    /// globally): the first, coarse gate of every route.
    #[must_use]
    pub fn allows_somewhere(&self, permission: Permission) -> bool {
        let Some(min) = permission.min_role() else {
            return true;
        };
        if self.global.is_some_and(|r| r >= min) {
            return true;
        }
        permission.scope() == Scope::Site && self.sites.values().any(|r| *r >= min)
    }

    /// The sites on which the account holds `permission`.
    #[must_use]
    pub fn site_filter(&self, permission: Permission) -> SiteFilter {
        let Some(min) = permission.min_role() else {
            return SiteFilter::All;
        };
        if self.global.is_some_and(|r| r >= min) {
            return SiteFilter::All;
        }
        if permission.scope() == Scope::Global {
            return SiteFilter::Only(BTreeSet::new());
        }
        SiteFilter::Only(
            self.sites
                .iter()
                .filter(|(_, r)| **r >= min)
                .map(|(s, _)| s.clone())
                .collect(),
        )
    }
}

/// The sites a list answer may include.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SiteFilter {
    /// Every site, the global bucket included.
    All,
    /// These concrete sites only.
    Only(BTreeSet<String>),
}

impl SiteFilter {
    /// Whether a row of `host_code` may be shown.
    #[must_use]
    pub fn allows(&self, host_code: &str) -> bool {
        match self {
            Self::All => true,
            Self::Only(sites) => sites.contains(host_code),
        }
    }

    /// The filter as a storage query takes it: `None` for every site.
    #[must_use]
    pub fn host_codes(&self) -> Option<Vec<String>> {
        match self {
            Self::All => None,
            Self::Only(sites) => Some(sites.iter().cloned().collect()),
        }
    }
}

/// What [`authorize`] hands the handler: who calls, under which permission.
#[derive(Debug, Clone)]
pub struct Access {
    pub grants: Arc<Grants>,
    pub permission: Permission,
}

impl Access {
    /// The sites the route's permission covers for this caller.
    #[must_use]
    pub fn sites(&self) -> SiteFilter {
        self.grants.site_filter(self.permission)
    }
}

// ─── The route table ─────────────────────────────────────────────────────────

/// Where the site a request is about comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Site {
    /// Not about one site: a global route, or a list the handler narrows
    /// with [`Access::sites`].
    None,
    /// A path parameter holding a host code.
    Path(&'static str),
    /// The optional `host_code` query parameter; without it the handler
    /// narrows the answer.
    Query,
    /// The `host_code` field of the JSON body.
    Body,
    /// The row the path's `{id}` names.
    Row(SiteRowTable),
    /// The row the path's `{id}` names and, when the body names one, the
    /// site it moves to.
    RowAndBody(SiteRowTable),
    /// A write that stores nothing (a dry run, a preview): the coarse gate
    /// is enough.
    Stateless,
}

/// One route of the API.
#[derive(Debug, Clone, Copy)]
pub struct RouteRule {
    pub method: &'static str,
    pub path: &'static str,
    pub permission: Permission,
    pub site: Site,
    /// The `[approvals]` action that may hold this route for a second
    /// person.
    pub approval: Option<&'static str>,
}

const fn r(method: &'static str, path: &'static str, permission: Permission, site: Site) -> RouteRule {
    RouteRule {
        method,
        path,
        permission,
        site,
        approval: None,
    }
}

const fn gated(
    method: &'static str,
    path: &'static str,
    permission: Permission,
    site: Site,
    action: &'static str,
) -> RouteRule {
    RouteRule {
        method,
        path,
        permission,
        site,
        approval: Some(action),
    }
}

use Permission as P;
use SiteRowTable as T;

/// Every route the server mounts. A test reads `server.rs` and fails when a
/// mounted route is missing here or an entry here is not mounted.
pub static ROUTES: &[RouteRule] = &[
    // ── Public ──
    r("POST", "/api/auth/login", P::Public, Site::None),
    r("POST", "/api/auth/logout", P::Public, Site::None),
    r("POST", "/api/auth/refresh", P::Public, Site::None),
    r("GET", "/api/auth/oidc", P::Public, Site::None),
    r("POST", "/api/auth/oidc/start", P::Public, Site::None),
    r("POST", "/api/auth/oidc/callback", P::Public, Site::None),
    r("GET", "/health", P::Public, Site::None),
    r("GET", "/ready", P::Public, Site::None),
    r("GET", "/livez", P::Public, Site::None),
    r("GET", "/startupz", P::Public, Site::None),
    r("GET", "/readyz", P::Public, Site::None),
    // The WebSocket routes check their token and grants themselves.
    r("GET", "/ws/events", P::Public, Site::None),
    r("GET", "/ws/logs", P::Public, Site::None),
    r("GET", "/ws/tunnel", P::Public, Site::None),
    r("GET", "/ui", P::Public, Site::None),
    r("GET", "/ui/", P::Public, Site::None),
    r("GET", "/ui/{*path}", P::Public, Site::None),
    // ── Own account ──
    r("GET", "/api/auth/me", P::Authenticated, Site::None),
    r("GET", "/api/access/matrix", P::Authenticated, Site::None),
    r("POST", "/api/account/password", P::Authenticated, Site::None),
    r("GET", "/api/account/totp", P::Authenticated, Site::None),
    r("POST", "/api/account/totp/setup", P::Authenticated, Site::None),
    r("POST", "/api/account/totp/verify", P::Authenticated, Site::None),
    r("POST", "/api/account/totp/cancel", P::Authenticated, Site::None),
    r("POST", "/api/account/totp/disable", P::Authenticated, Site::None),
    r("GET", "/api/system/features", P::Authenticated, Site::None),
    // Approvals: each handler checks the right to decide.
    r("GET", "/api/approvals", P::Authenticated, Site::None),
    r("POST", "/api/approvals/{id}/approve", P::Authenticated, Site::None),
    r("POST", "/api/approvals/{id}/reject", P::Authenticated, Site::None),
    r("POST", "/api/approvals/{id}/cancel", P::Authenticated, Site::None),
    // Teams: a non-admin sees its own teams.
    r("GET", "/api/teams", P::Authenticated, Site::None),
    // Change receipts: global roles see all, site roles see their sites only.
    r("GET", "/api/operations", P::SiteRead, Site::None),
    r("GET", "/api/operations/{id}", P::SiteRead, Site::None),
    // ── Sites ──
    r("GET", "/api/hosts", P::SiteRead, Site::None),
    r("GET", "/api/hosts/conflicts", P::SystemAdmin, Site::None),
    r("POST", "/api/hosts", P::SiteCreate, Site::None),
    r("POST", "/api/hosts/conflicts/{id}/resolve", P::SystemAdmin, Site::None),
    r("GET", "/api/hosts/{id}", P::SiteRead, Site::Row(T::Hosts)),
    r("PUT", "/api/hosts/{id}", P::SiteConfigWrite, Site::Row(T::Hosts)),
    gated(
        "DELETE",
        "/api/hosts/{id}",
        P::SiteDelete,
        Site::Row(T::Hosts),
        "site.delete",
    ),
    r("GET", "/api/rate-limits", P::SitePolicyRead, Site::None),
    r(
        "GET",
        "/api/rate-limits/{host_code}",
        P::SitePolicyRead,
        Site::Path("host_code"),
    ),
    r(
        "PUT",
        "/api/rate-limits/{host_code}",
        P::SitePolicyWrite,
        Site::Path("host_code"),
    ),
    r(
        "POST",
        "/api/rate-limits/{host_code}/preview",
        P::SitePolicyRead,
        Site::Path("host_code"),
    ),
    r(
        "GET",
        "/api/challenge/{host_code}",
        P::SiteRead,
        Site::Path("host_code"),
    ),
    r(
        "GET",
        "/api/challenge/{host_code}/stats",
        P::SiteRead,
        Site::Path("host_code"),
    ),
    r(
        "PUT",
        "/api/challenge/{host_code}",
        P::SitePolicyWrite,
        Site::Path("host_code"),
    ),
    r("GET", "/api/allow-ips", P::SiteRead, Site::Query),
    r("POST", "/api/allow-ips", P::SitePolicyWrite, Site::Body),
    r(
        "DELETE",
        "/api/allow-ips/{id}",
        P::SitePolicyWrite,
        Site::Row(T::AllowIps),
    ),
    r("GET", "/api/block-ips", P::SiteRead, Site::Query),
    r("POST", "/api/block-ips", P::SitePolicyWrite, Site::Body),
    r(
        "DELETE",
        "/api/block-ips/{id}",
        P::SitePolicyWrite,
        Site::Row(T::BlockIps),
    ),
    r("GET", "/api/allow-urls", P::SiteRead, Site::Query),
    r("POST", "/api/allow-urls", P::SitePolicyWrite, Site::Body),
    r(
        "DELETE",
        "/api/allow-urls/{id}",
        P::SitePolicyWrite,
        Site::Row(T::AllowUrls),
    ),
    r("GET", "/api/block-urls", P::SiteRead, Site::Query),
    r("POST", "/api/block-urls", P::SitePolicyWrite, Site::Body),
    r(
        "DELETE",
        "/api/block-urls/{id}",
        P::SitePolicyWrite,
        Site::Row(T::BlockUrls),
    ),
    r("GET", "/api/custom-rules", P::SiteRead, Site::Query),
    r(
        "GET",
        "/api/custom-rules/{id}/revisions",
        P::SiteRead,
        Site::Row(T::CustomRules),
    ),
    r("POST", "/api/custom-rules", P::SitePolicyWrite, Site::Body),
    r("POST", "/api/custom-rules/dry-run", P::SitePolicyWrite, Site::Stateless),
    r(
        "POST",
        "/api/custom-rules/convert-to-rhai",
        P::SitePolicyWrite,
        Site::Stateless,
    ),
    r(
        "PUT",
        "/api/custom-rules/{id}",
        P::SitePolicyWrite,
        Site::RowAndBody(T::CustomRules),
    ),
    r(
        "POST",
        "/api/custom-rules/{id}/rollback",
        P::SitePolicyWrite,
        Site::Row(T::CustomRules),
    ),
    r(
        "DELETE",
        "/api/custom-rules/{id}",
        P::SitePolicyWrite,
        Site::Row(T::CustomRules),
    ),
    r("GET", "/api/sensitive-patterns", P::SiteRead, Site::Query),
    r("POST", "/api/sensitive-patterns", P::SitePolicyWrite, Site::Body),
    r(
        "DELETE",
        "/api/sensitive-patterns/{id}",
        P::SitePolicyWrite,
        Site::Row(T::SensitivePatterns),
    ),
    r("GET", "/api/hotlink-config", P::SiteRead, Site::Query),
    r("POST", "/api/hotlink-config", P::SitePolicyWrite, Site::Body),
    r("GET", "/api/lb-backends", P::SiteRead, Site::Query),
    r("GET", "/api/lb-backends/live", P::SiteRead, Site::Query),
    r("POST", "/api/lb-backends", P::SiteConfigWrite, Site::Body),
    r(
        "PUT",
        "/api/lb-backends/{id}",
        P::SiteConfigWrite,
        Site::Row(T::LbBackends),
    ),
    r(
        "DELETE",
        "/api/lb-backends/{id}",
        P::SiteConfigWrite,
        Site::Row(T::LbBackends),
    ),
    r("GET", "/api/certificates", P::SiteRead, Site::Query),
    r("POST", "/api/certificates", P::SiteConfigWrite, Site::Body),
    r(
        "DELETE",
        "/api/certificates/{id}",
        P::SiteConfigWrite,
        Site::Row(T::Certificates),
    ),
    r(
        "POST",
        "/api/certificates/{id}/revoke",
        P::SiteConfigWrite,
        Site::Row(T::Certificates),
    ),
    r(
        "POST",
        "/api/certificates/{id}/pin",
        P::SiteConfigWrite,
        Site::Row(T::Certificates),
    ),
    // ── API contract (C02) ──
    r("GET", "/api/api-security", P::SiteRead, Site::None),
    r(
        "GET",
        "/api/api-security/{host_code}",
        P::SiteRead,
        Site::Path("host_code"),
    ),
    r(
        "GET",
        "/api/api-security/{host_code}/versions",
        P::SiteRead,
        Site::Path("host_code"),
    ),
    r(
        "GET",
        "/api/api-security/{host_code}/specs",
        P::SiteRead,
        Site::Path("host_code"),
    ),
    r(
        "GET",
        "/api/api-security/{host_code}/specs/{id}",
        P::SiteRead,
        Site::Path("host_code"),
    ),
    r(
        "POST",
        "/api/api-security/{host_code}/specs/validate",
        P::SitePolicyWrite,
        Site::Path("host_code"),
    ),
    r(
        "POST",
        "/api/api-security/{host_code}/specs",
        P::SitePolicyWrite,
        Site::Path("host_code"),
    ),
    r(
        "POST",
        "/api/api-security/{host_code}/activate",
        P::SitePolicyWrite,
        Site::Path("host_code"),
    ),
    r(
        "POST",
        "/api/api-security/{host_code}/modes",
        P::SitePolicyWrite,
        Site::Path("host_code"),
    ),
    gated(
        "POST",
        "/api/api-security/{host_code}/enforce",
        P::SitePolicyWrite,
        Site::Path("host_code"),
        "api_schema.enforce",
    ),
    r(
        "POST",
        "/api/api-security/{host_code}/rollback",
        P::SitePolicyWrite,
        Site::Path("host_code"),
    ),
    r(
        "GET",
        "/api/api-security/{host_code}/inventory",
        P::SiteEvents,
        Site::Path("host_code"),
    ),
    // ── Assisted tuning (C06) ──
    // Suggestions are made from a site's events, so reading them is
    // `site_events`; deciding is a policy change on the suggestion's site
    // (a CRS rule override also needs the global `policy_write`, checked by
    // the handler).
    r("GET", "/api/tuning/suggestions", P::SiteEvents, Site::Query),
    r("GET", "/api/tuning/effectiveness", P::PolicyRead, Site::None),
    r(
        "GET",
        "/api/tuning/suggestions/{id}",
        P::SiteEvents,
        Site::Row(T::TuningSuggestions),
    ),
    r("POST", "/api/tuning/generate", P::SitePolicyWrite, Site::Body),
    gated(
        "POST",
        "/api/tuning/suggestions/{id}/apply",
        P::SitePolicyWrite,
        Site::Row(T::TuningSuggestions),
        "tuning.apply",
    ),
    r(
        "POST",
        "/api/tuning/suggestions/{id}/dismiss",
        P::SitePolicyWrite,
        Site::Row(T::TuningSuggestions),
    ),
    r(
        "POST",
        "/api/tuning/suggestions/{id}/revert",
        P::SitePolicyWrite,
        Site::Row(T::TuningSuggestions),
    ),
    r(
        "PUT",
        "/api/security-events/{id}/label",
        P::SitePolicyWrite,
        Site::Row(T::SecurityEvents),
    ),
    r(
        "DELETE",
        "/api/security-events/{id}/label",
        P::SitePolicyWrite,
        Site::Row(T::SecurityEvents),
    ),
    // ── Events ──
    r("GET", "/api/attack-logs", P::SiteEvents, Site::Query),
    r("GET", "/api/security-events", P::SiteEvents, Site::Query),
    r("GET", "/api/observations", P::SiteEvents, Site::Query),
    r("GET", "/api/stats/timeseries", P::SiteEvents, Site::Query),
    r("GET", "/api/storage/export", P::SiteExport, Site::None),
    // Deletion by request (C04): a site-scoped caller names its site in the
    // body; without one the erasure covers every site and needs a global
    // role.
    gated("POST", "/api/storage/erase", P::SiteErase, Site::Body, "storage.erase"),
    r("GET", "/api/storage/deletions", P::SiteAudit, Site::None),
    r("GET", "/api/audit-log", P::SiteAudit, Site::None),
    // ── System state ──
    r("GET", "/api/observations/stats", P::SystemRead, Site::None),
    r("GET", "/api/status", P::SystemRead, Site::None),
    r("GET", "/api/stats/overview", P::SystemRead, Site::None),
    r("GET", "/api/stats/geo", P::SystemRead, Site::None),
    r("GET", "/api/plugins", P::SystemRead, Site::None),
    r("GET", "/api/tunnels", P::SystemRead, Site::None),
    r("GET", "/api/cache/stats", P::SystemRead, Site::None),
    r("GET", "/api/cluster/status", P::SystemRead, Site::None),
    r("GET", "/api/cluster/leader", P::SystemRead, Site::None),
    r("GET", "/api/cluster/quotas", P::SystemRead, Site::None),
    r("GET", "/api/cluster/policy", P::SystemRead, Site::None),
    r("GET", "/api/cluster/policy/outbox", P::SystemRead, Site::None),
    r(
        "GET",
        "/api/cluster/policy/{kind}/rollback-preview",
        P::SystemRead,
        Site::None,
    ),
    r("GET", "/api/cluster/nodes", P::SystemRead, Site::None),
    r("GET", "/api/cluster/nodes/{id}", P::SystemRead, Site::None),
    r("GET", "/api/crowdsec/status", P::SystemRead, Site::None),
    r("GET", "/api/crowdsec/decisions", P::SystemRead, Site::None),
    r("GET", "/api/crowdsec/config", P::SystemRead, Site::None),
    r("GET", "/api/crowdsec/stats", P::SystemRead, Site::None),
    r("GET", "/api/crowdsec/events", P::SystemRead, Site::None),
    // ── Global detection policy ──
    r("GET", "/api/semantic-policy", P::SystemRead, Site::None),
    r("GET", "/api/semantic-policy/versions", P::SystemRead, Site::None),
    r("GET", "/api/semantic-policy/hits", P::SystemRead, Site::None),
    r("GET", "/api/semantic-policy/summary", P::SystemRead, Site::None),
    r(
        "PUT",
        "/api/semantic-policy/hits/{id}/label",
        P::PolicyWrite,
        Site::None,
    ),
    r(
        "DELETE",
        "/api/semantic-policy/hits/{id}/label",
        P::PolicyWrite,
        Site::None,
    ),
    // Declarative configuration (C03): reading the whole configuration is a
    // global policy read; recording an applied document a global policy
    // write (the objects themselves are written through their own routes).
    r("GET", "/api/config/export", P::PolicyRead, Site::None),
    r("POST", "/api/config/diff", P::PolicyRead, Site::Stateless),
    r("GET", "/api/config/drift", P::PolicyRead, Site::None),
    r("GET", "/api/config/revisions", P::PolicyRead, Site::None),
    r("POST", "/api/config/revisions", P::PolicyWrite, Site::None),
    r("POST", "/api/semantic-policy/preview", P::PolicyRead, Site::Stateless),
    r("POST", "/api/semantic-policy/stage", P::PolicyWrite, Site::None),
    r("POST", "/api/semantic-policy/pause", P::PolicyWrite, Site::None),
    r("POST", "/api/semantic-policy/rollback", P::PolicyWrite, Site::None),
    r("POST", "/api/reload", P::PolicyWrite, Site::None),
    r("GET", "/api/bot-patterns", P::PolicyRead, Site::None),
    r("POST", "/api/bot-patterns", P::PolicyWrite, Site::None),
    r("GET", "/api/bot-patterns/test", P::PolicyRead, Site::None),
    r("PUT", "/api/bot-patterns/{id}", P::PolicyWrite, Site::None),
    r("DELETE", "/api/bot-patterns/{id}", P::PolicyWrite, Site::None),
    r("GET", "/api/rules/registry", P::PolicyRead, Site::None),
    r("POST", "/api/rules/reload", P::PolicyWrite, Site::None),
    r("GET", "/api/rules/overrides", P::PolicyRead, Site::None),
    r("POST", "/api/rules/overrides", P::PolicyWrite, Site::None),
    r("PUT", "/api/rules/overrides/{id}", P::PolicyWrite, Site::None),
    r("DELETE", "/api/rules/overrides/{id}", P::PolicyWrite, Site::None),
    r("DELETE", "/api/cache", P::PolicyWrite, Site::None),
    r("DELETE", "/api/cache/host/{host}", P::PolicyWrite, Site::None),
    r("DELETE", "/api/cache/tenant/{tenant_id}", P::PolicyWrite, Site::None),
    r("DELETE", "/api/cache/key", P::PolicyWrite, Site::None),
    r("GET", "/api/rule-packs", P::PolicyRead, Site::None),
    r("GET", "/api/rule-packs/{digest}", P::PolicyRead, Site::None),
    r("POST", "/api/rule-packs", P::SystemAdmin, Site::None),
    r("POST", "/api/rule-packs/fetch", P::SystemAdmin, Site::None),
    r("POST", "/api/rule-packs/reload", P::SystemAdmin, Site::None),
    r("POST", "/api/rule-packs/rollback", P::SystemAdmin, Site::None),
    r("POST", "/api/rule-packs/canary/promote", P::SystemAdmin, Site::None),
    r("POST", "/api/rule-packs/canary/abort", P::SystemAdmin, Site::None),
    r("GET", "/api/rule-packs/sources", P::PolicyRead, Site::None),
    r("POST", "/api/rule-packs/sources", P::SystemAdmin, Site::None),
    r("DELETE", "/api/rule-packs/sources/{name}", P::SystemAdmin, Site::None),
    gated(
        "POST",
        "/api/rule-packs/{digest}/approve",
        P::SystemAdmin,
        Site::None,
        "rule_pack.approve",
    ),
    r("POST", "/api/rule-packs/{digest}/canary", P::SystemAdmin, Site::None),
    // ── System administration ──
    r("GET", "/api/system/readiness", P::SystemAdmin, Site::None),
    r("GET", "/api/system/manifest", P::SystemAdmin, Site::None),
    r("GET", "/api/system/upgrade-status", P::SystemAdmin, Site::None),
    r("GET", "/api/system/storage/capacity", P::SystemAdmin, Site::None),
    r("GET", "/api/notifications", P::SystemAdmin, Site::None),
    r("POST", "/api/notifications", P::SystemAdmin, Site::None),
    r("GET", "/api/notifications/log", P::SystemAdmin, Site::None),
    r("POST", "/api/notifications/log/{id}/replay", P::SystemAdmin, Site::None),
    r("PUT", "/api/notifications/{id}", P::SystemAdmin, Site::None),
    r("DELETE", "/api/notifications/{id}", P::SystemAdmin, Site::None),
    r("POST", "/api/notifications/{id}/test", P::SystemAdmin, Site::None),
    r("POST", "/api/plugins", P::SystemAdmin, Site::None),
    r("PUT", "/api/plugins/{id}", P::SystemAdmin, Site::None),
    r("DELETE", "/api/plugins/{id}", P::SystemAdmin, Site::None),
    r("POST", "/api/plugins/{id}/enable", P::SystemAdmin, Site::None),
    r("POST", "/api/plugins/{id}/disable", P::SystemAdmin, Site::None),
    r("POST", "/api/tunnels", P::SystemAdmin, Site::None),
    r("DELETE", "/api/tunnels/{id}", P::SystemAdmin, Site::None),
    r("POST", "/api/tunnels/{id}/enable", P::SystemAdmin, Site::None),
    r("POST", "/api/tunnels/{id}/disable", P::SystemAdmin, Site::None),
    r("POST", "/api/tunnels/{id}/revoke", P::SystemAdmin, Site::None),
    r("GET", "/api/tenants", P::SystemAdmin, Site::None),
    r("POST", "/api/tenants", P::SystemAdmin, Site::None),
    r("GET", "/api/tenants/migration-check", P::SystemAdmin, Site::None),
    r("GET", "/api/tenants/{id}", P::SystemAdmin, Site::None),
    r("PUT", "/api/tenants/{id}", P::SystemAdmin, Site::None),
    r("DELETE", "/api/tenants/{id}", P::SystemAdmin, Site::None),
    r("GET", "/api/tenants/{id}/members", P::SystemAdmin, Site::None),
    r("POST", "/api/tenants/{id}/members", P::SystemAdmin, Site::None),
    r(
        "DELETE",
        "/api/tenants/{id}/members/{user_id}",
        P::SystemAdmin,
        Site::None,
    ),
    r("POST", "/api/cluster/token", P::SystemAdmin, Site::None),
    r("POST", "/api/cluster/policy/reconcile", P::SystemAdmin, Site::None),
    gated(
        "POST",
        "/api/cluster/nodes/remove",
        P::SystemAdmin,
        Site::None,
        "cluster.node_remove",
    ),
    r(
        "POST",
        "/api/cluster/policy/{kind}/rollback",
        P::SystemAdmin,
        Site::None,
    ),
    r("DELETE", "/api/crowdsec/decisions/{id}", P::SystemAdmin, Site::None),
    r("POST", "/api/crowdsec/test", P::SystemAdmin, Site::None),
    r("PUT", "/api/crowdsec/config", P::SystemAdmin, Site::None),
    r("POST", "/api/admin/users/totp-reset", P::SystemAdmin, Site::None),
    // ── Accounts and teams ──
    r("GET", "/api/users", P::SystemAdmin, Site::None),
    r("POST", "/api/users", P::SystemAdmin, Site::None),
    gated("PUT", "/api/users/{id}", P::SystemAdmin, Site::None, "user.update"),
    gated("DELETE", "/api/users/{id}", P::SystemAdmin, Site::None, "user.delete"),
    r("POST", "/api/users/{id}/password", P::SystemAdmin, Site::None),
    r("POST", "/api/teams", P::SystemAdmin, Site::None),
    r("PUT", "/api/teams/{id}", P::SystemAdmin, Site::None),
    gated("DELETE", "/api/teams/{id}", P::SystemAdmin, Site::None, "team.delete"),
    gated(
        "PUT",
        "/api/teams/{id}/members/{user_id}",
        P::SystemAdmin,
        Site::None,
        "team.members",
    ),
    gated(
        "DELETE",
        "/api/teams/{id}/members/{user_id}",
        P::SystemAdmin,
        Site::None,
        "team.members",
    ),
    gated(
        "PUT",
        "/api/teams/{id}/sites/{host_code}",
        P::SystemAdmin,
        Site::None,
        "team.sites",
    ),
    gated(
        "DELETE",
        "/api/teams/{id}/sites/{host_code}",
        P::SystemAdmin,
        Site::None,
        "team.sites",
    ),
];

/// The entry of `method` on the route template `path`.
#[must_use]
pub fn route_rule(method: &str, path: &str) -> Option<&'static RouteRule> {
    ROUTES.iter().find(|r| r.method == method && r.path == path)
}

// ─── Request-side helpers ────────────────────────────────────────────────────

/// The site an audit row of this request is about. The audit layer, which
/// runs outside [`authorize`], puts an empty slot in the request; the
/// authorizer fills it.
#[derive(Debug, Clone, Default)]
pub struct AuditSite(pub Arc<parking_lot::Mutex<Option<String>>>);

/// The largest body the authorizer reads to find a site or to hold a
/// request for approval.
pub const AUTHZ_BODY_LIMIT: usize = 1024 * 1024;

/// The header that runs an approved request (see `approvals`).
pub const APPROVAL_HEADER: &str = "x-prx-approval";

fn deny(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "success": false, "error": message }))).into_response()
}

/// The value of path parameter `name` of `template` in `path`.
#[must_use]
pub fn path_param(template: &str, path: &str, name: &str) -> Option<String> {
    let wanted = format!("{{{name}}}");
    template
        .split('/')
        .zip(path.split('/'))
        .find(|(t, _)| *t == wanted)
        .map(|(_, v)| v.to_owned())
}

/// The `host_code` query parameter, when present and not empty.
fn query_host_code(query: Option<&str>) -> Option<String> {
    url::form_urlencoded::parse(query?.as_bytes())
        .find(|(k, _)| k == "host_code")
        .map(|(_, v)| v.into_owned())
        .filter(|v| !v.is_empty())
}

/// The `host_code` field of a JSON body.
fn body_host_code(body: &[u8]) -> Option<String> {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()?
        .get("host_code")?
        .as_str()
        .map(str::to_owned)
}

/// The grants of the caller of `claims`.
async fn load_grants(state: &AppState, claims: &Claims) -> Result<Grants, Response> {
    let user_id = Uuid::parse_str(&claims.sub).map_err(|_| deny(StatusCode::UNAUTHORIZED, "Invalid token subject"))?;
    #[cfg(test)]
    if let Some(grants) = state.governance.test_grants.read().get(&user_id) {
        return Ok(grants.clone());
    }
    match state.db.load_user_grants(user_id).await {
        Ok(Some(stored)) if stored.is_active => {
            if let Some(ref token_fp) = claims.pwh
                && !stored.password_hash.is_empty()
                && *token_fp != crate::auth::password_fingerprint(&stored.password_hash)
            {
                return Err(deny(
                    StatusCode::UNAUTHORIZED,
                    "Session invalidated by credential change",
                ));
            }
            Ok(Grants::from_stored(user_id, &claims.username, &stored))
        }
        Ok(Some(_)) => Err(deny(StatusCode::UNAUTHORIZED, "Account disabled")),
        Ok(None) => Err(deny(StatusCode::UNAUTHORIZED, "Account no longer exists")),
        Err(e) => {
            warn!("could not read the caller's grants: {e}");
            Err(deny(StatusCode::SERVICE_UNAVAILABLE, "Authorization data unavailable"))
        }
    }
}

/// The grants of an authenticated caller, for handlers that check rights
/// beyond their route's entry (approvals, WebSocket streams).
pub async fn grants_of(state: &AppState, claims: &Claims) -> Result<Grants, Response> {
    load_grants(state, claims).await
}

/// The site of the row `id` (a UUID path segment) of `table`. `Ok(None)`
/// when the id is malformed or no row has it.
async fn row_site(state: &AppState, table: SiteRowTable, id: Option<String>) -> Result<Option<String>, Response> {
    let Some(id) = id.and_then(|id| Uuid::parse_str(&id).ok()) else {
        return Ok(None);
    };
    state.db.site_of_row(table, id).await.map_err(|e| {
        warn!("could not resolve the site of a request: {e}");
        deny(StatusCode::SERVICE_UNAVAILABLE, "Authorization data unavailable")
    })
}

/// Read the whole body (bounded) and put it back.
async fn buffer_body(req: Request<Body>) -> Result<(Request<Body>, axum::body::Bytes), Response> {
    let (parts, body) = req.into_parts();
    let bytes = axum::body::to_bytes(body, AUTHZ_BODY_LIMIT)
        .await
        .map_err(|_| deny(StatusCode::PAYLOAD_TOO_LARGE, "Request body too large"))?;
    Ok((Request::from_parts(parts, Body::from(bytes.clone())), bytes))
}

/// The sites a request is about. A `None` entry means "no single site" and
/// is checked against the global role.
struct Resolved {
    checks: Vec<Option<String>>,
    /// The site recorded in the audit row and the approval.
    primary: Option<String>,
}

async fn resolve(
    state: &AppState,
    rule: &RouteRule,
    template: &str,
    path: &str,
    query: Option<&str>,
    body: Option<&[u8]>,
) -> Result<Resolved, Response> {
    let one = |site: Option<String>| Resolved {
        checks: vec![site.clone()],
        primary: site,
    };
    Ok(match rule.site {
        Site::None | Site::Stateless => Resolved {
            checks: Vec::new(),
            primary: None,
        },
        Site::Path(name) => one(path_param(template, path, name)),
        Site::Query => query_host_code(query).map_or_else(
            || Resolved {
                checks: Vec::new(),
                primary: None,
            },
            |site| one(Some(site)),
        ),
        Site::Body => one(body.and_then(body_host_code)),
        Site::Row(table) => one(row_site(state, table, path_param(template, path, "id")).await?),
        Site::RowAndBody(table) => {
            let current = row_site(state, table, path_param(template, path, "id")).await?;
            let mut checks = vec![current.clone()];
            if let Some(next) = body.and_then(body_host_code)
                && Some(&next) != current.as_ref()
            {
                checks.push(Some(next));
            }
            Resolved {
                checks,
                primary: current,
            }
        }
    })
}

/// Enforce the matched route's [`RouteRule`] on every protected request.
///
/// Runs after `require_auth` (which puts the [`Claims`] in the request) and
/// inside the audit layer, so a refusal is audit-logged. On success the
/// handler finds an [`Access`] in the request extensions.
pub async fn authorize(State(state): State<Arc<AppState>>, req: Request<Body>, next: Next) -> Response {
    let Some(template) = req.extensions().get::<MatchedPath>().map(|m| m.as_str().to_owned()) else {
        return deny(StatusCode::FORBIDDEN, "Route has no declared permission");
    };
    let Some(rule) = route_rule(req.method().as_str(), &template) else {
        warn!(method = %req.method(), route = %template, "refused a route with no declared permission");
        return deny(StatusCode::FORBIDDEN, "Route has no declared permission");
    };
    if rule.permission == Permission::Public {
        // A public entry on a protected route is a declaration bug; refuse
        // rather than let the route run unchecked.
        warn!(route = %template, "a protected route is declared public");
        return deny(StatusCode::FORBIDDEN, "Route has no declared permission");
    }
    let Some(claims) = req.extensions().get::<Claims>().cloned() else {
        return deny(StatusCode::UNAUTHORIZED, "Authentication required");
    };
    let grants = match load_grants(&state, &claims).await {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    if !grants.allows_somewhere(rule.permission) {
        return deny(StatusCode::FORBIDDEN, "Insufficient privileges for this action");
    }

    let action = rule.approval.filter(|a| state.governance.approvals.requires(a));
    let needs_body = matches!(rule.site, Site::Body | Site::RowAndBody(_)) || action.is_some();
    let (req, body) = if needs_body {
        match buffer_body(req).await {
            Ok((req, body)) => (req, Some(body)),
            Err(resp) => return resp,
        }
    } else {
        (req, None)
    };

    let path = req.uri().path().to_owned();
    let query = req.uri().query().map(str::to_owned);
    let resolved = match resolve(&state, rule, &template, &path, query.as_deref(), body.as_deref()).await {
        Ok(r) => r,
        // A caller that holds the permission on every site needs no site to
        // be allowed; the row only loses its site in the audit trail.
        Err(_) if grants.allows(rule.permission, None) => Resolved {
            checks: Vec::new(),
            primary: None,
        },
        Err(resp) => return resp,
    };
    // The site goes into the audit row before the check, so an attempt on
    // another team's site is in that site's trail too.
    if let Some(slot) = req.extensions().get::<AuditSite>() {
        slot.0.lock().clone_from(&resolved.primary);
    }
    if !resolved
        .checks
        .iter()
        .all(|site| grants.allows(rule.permission, site.as_deref()))
    {
        return deny(StatusCode::FORBIDDEN, "Insufficient privileges for this site");
    }

    let grants = Arc::new(grants);
    let mut req = req;
    req.extensions_mut().insert(Access {
        grants: Arc::clone(&grants),
        permission: rule.permission,
    });

    match (action, body) {
        (Some(action), Some(body)) if !crate::approvals::changes_nothing(action, &body) => {
            crate::approvals::gate(
                &state,
                crate::approvals::Held {
                    action,
                    route: rule.path,
                    site: resolved.primary.as_deref(),
                    grants: &grants,
                    body: &body,
                },
                req,
                next,
            )
            .await
        }
        _ => next.run(req).await,
    }
}

// ─── The matrix as data ──────────────────────────────────────────────────────

/// `GET /api/access/matrix`: the roles, every permission with its scope and
/// weakest role, and every route with its permission, for the admin UI and
/// for operators reviewing the model.
pub async fn matrix() -> Json<serde_json::Value> {
    let permissions: Vec<serde_json::Value> = Permission::ALL
        .iter()
        .map(|p| json!({ "permission": p, "scope": p.scope(), "min_role": p.min_role() }))
        .collect();
    let routes: Vec<serde_json::Value> = ROUTES
        .iter()
        .map(|r| {
            json!({
                "method": r.method,
                "path": r.path,
                "permission": r.permission,
                "approval": r.approval,
            })
        })
        .collect();
    Json(json!({
        "success": true,
        "data": {
            "roles": Role::ALL,
            "permissions": permissions,
            "routes": routes,
        }
    }))
}

#[cfg(test)]
mod tests;
