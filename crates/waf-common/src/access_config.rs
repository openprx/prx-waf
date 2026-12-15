//! Configuration of admin sign-in through `OpenID` Connect and of two-person
//! approval for high-risk admin changes (C01). See `docs/access-control.md`.

use serde::{Deserialize, Serialize};

/// Roles a mapping may grant: the global roles plus `member` (no global
/// grant). Team mappings take the three team roles only.
const GLOBAL_ROLES: [&str; 5] = ["admin", "site_admin", "operator", "viewer", "member"];
const TEAM_ROLES: [&str; 3] = ["site_admin", "operator", "viewer"];

/// `[oidc]`: sign in to the admin API through an `OpenID` Connect provider
/// (authorization code flow with PKCE). Off unless `enabled = true`; local
/// accounts keep working either way.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    /// Master switch. Default `false`.
    #[serde(default)]
    pub enabled: bool,
    /// The provider's issuer URL, exactly as its ID tokens carry it in
    /// `iss`. Discovery is read from `<issuer>/.well-known/openid-configuration`.
    /// Must be `https`, except for a loopback address.
    #[serde(default)]
    pub issuer: String,
    /// The client id registered at the provider; ID tokens must name it in
    /// `aud`.
    #[serde(default)]
    pub client_id: String,
    /// Name of the environment variable holding the client secret. Empty for
    /// a public client, which PKCE alone protects. The secret itself is never
    /// written to the configuration file.
    #[serde(default)]
    pub client_secret_env: String,
    /// Where the provider sends the browser back: the admin UI's
    /// `/ui/oidc/callback` on the address operators use, e.g.
    /// `https://waf-admin.example.com/ui/oidc/callback`.
    #[serde(default)]
    pub redirect_uri: String,
    /// Scopes requested. `openid` is always sent.
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    /// The claim that names the account. Default `preferred_username`; the
    /// subject is used when the claim is missing.
    #[serde(default = "default_username_claim")]
    pub username_claim: String,
    /// The claim holding the group (or role) names the mappings below match.
    /// A string or an array of strings. Default `groups`.
    #[serde(default = "default_groups_claim")]
    pub groups_claim: String,
    /// Label of the sign-in button.
    #[serde(default = "default_display_name")]
    pub display_name: String,
    /// The global role of an account none of `role_mappings` matches.
    /// Default `member`: no right beyond what its team mappings give.
    #[serde(default = "default_role")]
    pub default_role: String,
    /// Refuse the sign-in when neither a role mapping nor a team mapping
    /// matches. Default `true`, so a provider account outside every mapped
    /// group cannot sign in with an empty account.
    #[serde(default = "default_true")]
    pub require_mapping: bool,
    /// Group value → global role. The highest matching role wins.
    #[serde(default)]
    pub role_mappings: Vec<OidcRoleMapping>,
    /// Group value → membership of an existing team with a role. Memberships
    /// from these mappings are replaced at every sign-in.
    #[serde(default)]
    pub team_mappings: Vec<OidcTeamMapping>,
    /// Accepted clock skew for `exp`, `iat` and `nbf`, in seconds. Default 60.
    #[serde(default = "default_leeway")]
    pub leeway_secs: u64,
}

/// One `[[oidc.role_mappings]]` entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OidcRoleMapping {
    /// A value of the groups claim.
    pub value: String,
    /// `admin`, `site_admin`, `operator`, `viewer` or `member`.
    pub role: String,
}

/// One `[[oidc.team_mappings]]` entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OidcTeamMapping {
    /// A value of the groups claim.
    pub value: String,
    /// Name of an existing team.
    pub team: String,
    /// `site_admin`, `operator` or `viewer`.
    pub role: String,
}

fn default_scopes() -> Vec<String> {
    vec!["openid".into(), "profile".into(), "email".into()]
}

fn default_username_claim() -> String {
    "preferred_username".into()
}

fn default_groups_claim() -> String {
    "groups".into()
}

fn default_display_name() -> String {
    "Single sign-on".into()
}

fn default_role() -> String {
    "member".into()
}

const fn default_true() -> bool {
    true
}

const fn default_leeway() -> u64 {
    60
}

impl Default for OidcConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            issuer: String::new(),
            client_id: String::new(),
            client_secret_env: String::new(),
            redirect_uri: String::new(),
            scopes: default_scopes(),
            username_claim: default_username_claim(),
            groups_claim: default_groups_claim(),
            display_name: default_display_name(),
            default_role: default_role(),
            require_mapping: true,
            role_mappings: Vec::new(),
            team_mappings: Vec::new(),
            leeway_secs: default_leeway(),
        }
    }
}

/// Whether `url` is `https`, or `http` to a loopback host.
#[must_use]
pub fn secure_or_loopback(url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(url) else {
        return false;
    };
    match parsed.scheme() {
        "https" => parsed.host().is_some(),
        "http" => match parsed.host() {
            Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        },
        _ => false,
    }
}

impl OidcConfig {
    /// Refuse a half-configured or unsafe provider at startup.
    pub fn validate(&self) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        if !secure_or_loopback(&self.issuer) {
            return Err(format!(
                "oidc.issuer must be an https URL (http only to a loopback address); got '{}'",
                self.issuer
            ));
        }
        if self.client_id.trim().is_empty() {
            return Err("oidc.client_id must be set when oidc.enabled = true".into());
        }
        if !secure_or_loopback(&self.redirect_uri) {
            return Err(format!(
                "oidc.redirect_uri must be an https URL (http only to a loopback address); got '{}'",
                self.redirect_uri
            ));
        }
        if self.username_claim.trim().is_empty() || self.groups_claim.trim().is_empty() {
            return Err("oidc.username_claim and oidc.groups_claim must not be empty".into());
        }
        if !GLOBAL_ROLES.contains(&self.default_role.as_str()) {
            return Err(format!(
                "oidc.default_role '{}' is not one of {}",
                self.default_role,
                GLOBAL_ROLES.join(", ")
            ));
        }
        for m in &self.role_mappings {
            if !GLOBAL_ROLES.contains(&m.role.as_str()) {
                return Err(format!(
                    "oidc.role_mappings: role '{}' for '{}' is not one of {}",
                    m.role,
                    m.value,
                    GLOBAL_ROLES.join(", ")
                ));
            }
        }
        for m in &self.team_mappings {
            if !TEAM_ROLES.contains(&m.role.as_str()) {
                return Err(format!(
                    "oidc.team_mappings: role '{}' for team '{}' is not one of {}",
                    m.role,
                    m.team,
                    TEAM_ROLES.join(", ")
                ));
            }
            if m.team.trim().is_empty() {
                return Err(format!(
                    "oidc.team_mappings: the mapping for '{}' names no team",
                    m.value
                ));
            }
        }
        if self.leeway_secs > 600 {
            return Err("oidc.leeway_secs must be at most 600".into());
        }
        Ok(())
    }
}

/// The admin changes two-person approval can cover. The route table in
/// `waf_api::authz` tags each high-risk route with one of these.
pub const APPROVAL_ACTIONS: [&str; 11] = [
    "site.delete",
    "rule_pack.approve",
    "user.update",
    "user.delete",
    "team.delete",
    "team.members",
    "team.sites",
    "storage.erase",
    "cluster.node_remove",
    "api_schema.enforce",
    "tuning.apply",
];

/// `[approvals]`: changes that need a second person.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalsConfig {
    /// Master switch. Default `false`: a single-administrator install would
    /// otherwise lock itself out of these changes.
    #[serde(default)]
    pub enabled: bool,
    /// The actions that need approval, from [`APPROVAL_ACTIONS`]. Default:
    /// all of them.
    #[serde(default = "default_actions")]
    pub actions: Vec<String>,
    /// Hours an approval request stays open. Default 24; `1..=720`.
    #[serde(default = "default_ttl_hours")]
    pub ttl_hours: u32,
}

fn default_actions() -> Vec<String> {
    APPROVAL_ACTIONS.iter().map(|a| (*a).to_string()).collect()
}

const fn default_ttl_hours() -> u32 {
    24
}

impl Default for ApprovalsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            actions: default_actions(),
            ttl_hours: default_ttl_hours(),
        }
    }
}

impl ApprovalsConfig {
    /// Refuse an unknown action name (a typo would silently leave a change
    /// without approval) and an out-of-range lifetime.
    pub fn validate(&self) -> Result<(), String> {
        for action in &self.actions {
            if !APPROVAL_ACTIONS.contains(&action.as_str()) {
                return Err(format!(
                    "approvals.actions: '{action}' is not one of {}",
                    APPROVAL_ACTIONS.join(", ")
                ));
            }
        }
        if !(1..=720).contains(&self.ttl_hours) {
            return Err("approvals.ttl_hours must be 1..=720".into());
        }
        Ok(())
    }

    /// Whether `action` needs a second person.
    #[must_use]
    pub fn requires(&self, action: &str) -> bool {
        self.enabled && self.actions.iter().any(|a| a == action)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enabled() -> OidcConfig {
        OidcConfig {
            enabled: true,
            issuer: "https://idp.example.com/realms/waf".into(),
            client_id: "prx-waf".into(),
            redirect_uri: "https://waf.example.com/ui/oidc/callback".into(),
            ..OidcConfig::default()
        }
    }

    #[test]
    fn a_disabled_provider_needs_nothing() {
        assert!(OidcConfig::default().validate().is_ok());
    }

    #[test]
    fn a_complete_provider_loads() {
        assert!(enabled().validate().is_ok());
    }

    #[test]
    fn plain_http_is_refused_except_to_loopback() {
        let mut c = enabled();
        c.issuer = "http://idp.example.com".into();
        assert!(c.validate().is_err());
        c.issuer = "http://127.0.0.1:8080/realm".into();
        assert!(c.validate().is_ok());
        c.redirect_uri = "http://localhost:16827/ui/oidc/callback".into();
        assert!(c.validate().is_ok());
        c.redirect_uri = "ftp://x/".into();
        assert!(c.validate().is_err());
    }

    #[test]
    fn missing_client_and_bad_roles_are_refused() {
        let mut c = enabled();
        c.client_id = " ".into();
        assert!(c.validate().is_err());
        let mut c = enabled();
        c.default_role = "root".into();
        assert!(c.validate().is_err());
        let mut c = enabled();
        c.role_mappings.push(OidcRoleMapping {
            value: "g".into(),
            role: "superuser".into(),
        });
        assert!(c.validate().is_err());
        let mut c = enabled();
        c.team_mappings.push(OidcTeamMapping {
            value: "g".into(),
            team: "shop".into(),
            role: "admin".into(),
        });
        assert!(c.validate().is_err(), "admin is a global role only");
    }

    #[test]
    fn approvals_refuse_unknown_actions_and_apply_only_when_enabled() {
        let mut a = ApprovalsConfig::default();
        assert!(a.validate().is_ok());
        assert!(!a.requires("site.delete"), "off by default");
        a.enabled = true;
        assert!(a.requires("site.delete"));
        a.actions = vec!["site.delete".into()];
        assert!(!a.requires("user.delete"));
        a.actions.push("site.delte".into());
        assert!(a.validate().is_err());
        a.actions.pop();
        a.ttl_hours = 0;
        assert!(a.validate().is_err());
    }
}
