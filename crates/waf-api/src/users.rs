//! Accounts, teams and the caller's own grants (C01).
//!
//! * `GET /api/auth/me` — who the caller is and what it may do where.
//! * `POST /api/account/password` — change one's own local password.
//! * `/api/users` — accounts (admin): list, create (with a one-time
//!   password), change role / email / active flag, delete, reset password.
//! * `/api/teams` — teams, their members (with a team role) and their sites.
//!
//! The rules (who may call what) are in `authz::ROUTES`; role changes,
//! deletions and membership or site changes can need a second person's
//! approval (`approvals`). Every mutating call is audit-logged by the audit
//! layer.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Extension;
use axum::Json;
use axum::extract::{ConnectInfo, Path, State};
use rand::Rng;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;
use waf_storage::models::CreateAdminUser;

use crate::auth::{Claims, current_user, hash_password, issue_session, verify_password};
use crate::authz::{Access, MEMBER, Permission, Role, Scope, is_concrete_site, is_global_role};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

/// Shortest password a local account may set.
pub const MIN_PASSWORD_LEN: usize = 12;
/// Length of a generated one-time password.
const GENERATED_PASSWORD_LEN: usize = 20;

fn generated_password() -> String {
    rand::thread_rng()
        .sample_iter(&rand::distributions::Alphanumeric)
        .take(GENERATED_PASSWORD_LEN)
        .map(char::from)
        .collect()
}

/// A username: 1..=64 characters of letters, digits and `._@-`.
pub fn valid_username(name: &str) -> bool {
    (1..=64).contains(&name.chars().count())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '@' | '-'))
}

/// A team name: 1..=64 characters, no control characters.
fn valid_team_name(name: &str) -> bool {
    (1..=64).contains(&name.chars().count()) && !name.chars().any(char::is_control)
}

/// A host code a team may hold: a concrete site, 1..=64 characters of
/// letters, digits and `._-`.
fn valid_site(code: &str) -> bool {
    is_concrete_site(code)
        && code.len() <= 64
        && code
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn user_json(user: &waf_storage::models::AdminUser) -> Value {
    json!({
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "role": user.role,
        "is_active": user.is_active,
        "totp_enabled": user.totp_enabled,
        "auth_source": user.auth_source,
        "oidc_issuer": user.oidc_issuer,
        "last_login": user.last_login,
        "created_at": user.created_at,
    })
}

// ─── The caller ──────────────────────────────────────────────────────────────

/// `GET /api/auth/me`: the caller's account, global role, role per team
/// site, and for every permission where it holds it (`true`/`false` for a
/// global one; `"all"` or a list of sites for a site-scoped one).
pub async fn me(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Extension(access): Extension<Access>,
) -> ApiResult<Json<Value>> {
    let user = current_user(&state, &claims).await?;
    let grants = &access.grants;
    let mut permissions = serde_json::Map::new();
    for permission in Permission::ALL {
        if permission == Permission::Public {
            continue;
        }
        let key = serde_json::to_value(permission)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        let value = match (permission.scope(), grants.site_filter(permission)) {
            (Scope::Global, crate::authz::SiteFilter::All) => Value::Bool(true),
            (Scope::Global, crate::authz::SiteFilter::Only(_)) => Value::Bool(false),
            (Scope::Site, crate::authz::SiteFilter::All) => Value::String("all".into()),
            (Scope::Site, crate::authz::SiteFilter::Only(sites)) => json!(sites),
        };
        permissions.insert(key, value);
    }
    let teams = state.db.list_teams().await?;
    let members = state.db.list_team_members().await?;
    let my_teams: Vec<Value> = members
        .iter()
        .filter(|m| m.user_id == user.id)
        .filter_map(|m| {
            teams
                .iter()
                .find(|t| t.id == m.team_id)
                .map(|t| json!({ "id": t.id, "name": t.name, "role": m.role, "source": m.source }))
        })
        .collect();
    Ok(Json(json!({
        "success": true,
        "data": {
            "user": user_json(&user),
            "global_role": grants.global,
            "sites": grants.sites,
            "teams": my_teams,
            "permissions": permissions,
            "cluster_enabled": state.cluster_state.is_some(),
        }
    })))
}

#[derive(Debug, Deserialize)]
pub struct PasswordChange {
    pub current_password: String,
    pub new_password: String,
}

/// `POST /api/account/password`: change one's own password. Local accounts
/// only. Every refresh token of the account is revoked; the answer carries a
/// fresh token pair for this session.
pub async fn change_password(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(req): Json<PasswordChange>,
) -> ApiResult<Json<Value>> {
    let mut user = current_user(&state, &claims).await?;
    if user.auth_source != "local" {
        return Err(ApiError::BadRequest(
            "This account signs in through single sign-on and has no local password".into(),
        ));
    }
    if !verify_password(&req.current_password, &user.password_hash) {
        return Err(ApiError::Unauthorized("Current password is wrong".into()));
    }
    if req.new_password.chars().count() < MIN_PASSWORD_LEN {
        return Err(ApiError::BadRequest(format!(
            "The new password must be at least {MIN_PASSWORD_LEN} characters"
        )));
    }
    let hash = hash_password(&req.new_password).map_err(ApiError::Internal)?;
    state.db.set_admin_user_password(user.id, &hash).await?;
    user.password_hash = hash;
    state.db.revoke_all_user_tokens(user.id).await?;
    let ip = crate::security::canonical_peer_ip(peer).to_string();
    if let Err(e) = state
        .db
        .create_audit_log(
            Some(&user.username),
            "account.password_change",
            Some("admin_user"),
            Some(&user.username),
            Some(json!({ "refresh_tokens_revoked": true })),
            Some(&ip),
        )
        .await
    {
        tracing::warn!("audit_log write failed: {e}");
    }
    let session = issue_session(&state, &user).await?;
    Ok(Json(json!({ "success": true, "data": session })))
}

// ─── Accounts ────────────────────────────────────────────────────────────────

/// `GET /api/users`.
pub async fn list_users(State(state): State<Arc<AppState>>) -> ApiResult<Json<Value>> {
    let users = state.db.list_admin_users().await?;
    let data: Vec<Value> = users.iter().map(user_json).collect();
    Ok(Json(json!({ "success": true, "data": data })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewUser {
    pub username: String,
    #[serde(default)]
    pub email: Option<String>,
}

/// `POST /api/users`: a local account with the `member` role (no right
/// until a role or a team is assigned, which can need approval) and a
/// generated one-time password, returned once.
pub async fn create_user(State(state): State<Arc<AppState>>, Json(req): Json<NewUser>) -> ApiResult<Json<Value>> {
    let username = req.username.trim();
    if !valid_username(username) {
        return Err(ApiError::BadRequest(
            "username must be 1-64 characters of letters, digits and . _ @ -".into(),
        ));
    }
    if state.db.get_admin_user_by_username(username).await?.is_some() {
        return Err(ApiError::Conflict(format!("User {username} already exists")));
    }
    let password = generated_password();
    let hash = hash_password(&password).map_err(ApiError::Internal)?;
    let user = state
        .db
        .create_admin_user(
            CreateAdminUser {
                username: username.to_owned(),
                email: req.email.filter(|e| !e.trim().is_empty()),
                password: String::new(),
                role: Some(MEMBER.to_owned()),
            },
            &hash,
        )
        .await?;
    Ok(Json(json!({
        "success": true,
        "data": { "user": user_json(&user), "initial_password": password }
    })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserUpdate {
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub is_active: Option<bool>,
}

/// Refuse a change that would leave no active administrator.
async fn keep_an_admin(
    state: &AppState,
    target: &waf_storage::models::AdminUser,
    removes_admin: bool,
) -> ApiResult<()> {
    if removes_admin
        && target.role == Role::Admin.as_str()
        && target.is_active
        && state.db.count_other_active_admins(target.id).await? == 0
    {
        return Err(ApiError::Conflict("This is the last active administrator".into()));
    }
    Ok(())
}

/// `PUT /api/users/{id}`: email, global role, active flag.
///
/// A role change or deactivation revokes the account's refresh tokens; its
/// access tokens stop working at once because every request reads the
/// current grants.
pub async fn update_user(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<UserUpdate>,
) -> ApiResult<Json<Value>> {
    let target = state
        .db
        .get_admin_user_by_id(id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("User {id} not found")))?;
    if let Some(role) = &req.role
        && !is_global_role(role)
    {
        return Err(ApiError::BadRequest(
            "role must be admin, site_admin, operator, viewer or member".into(),
        ));
    }
    let demotes = req.role.as_deref().is_some_and(|r| r != Role::Admin.as_str());
    let deactivates = req.is_active == Some(false);
    keep_an_admin(&state, &target, demotes || deactivates).await?;
    let user = state
        .db
        .update_admin_user(id, req.email.as_deref(), req.role.as_deref(), req.is_active)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("User {id} not found")))?;
    if req.role.as_deref().is_some_and(|r| r != target.role) || deactivates {
        state.db.revoke_all_user_tokens(id).await?;
    }
    Ok(Json(json!({ "success": true, "data": user_json(&user) })))
}

/// `DELETE /api/users/{id}`. Not one's own account, not the last admin.
pub async fn delete_user(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    if claims.sub == id.to_string() {
        return Err(ApiError::BadRequest("You cannot delete your own account".into()));
    }
    let target = state
        .db
        .get_admin_user_by_id(id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("User {id} not found")))?;
    keep_an_admin(&state, &target, true).await?;
    state.db.delete_admin_user(id).await?;
    Ok(Json(json!({ "success": true, "data": null })))
}

/// `POST /api/users/{id}/password`: replace a local account's password with
/// a generated one-time password, returned once; its sessions end.
pub async fn reset_password(State(state): State<Arc<AppState>>, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    let target = state
        .db
        .get_admin_user_by_id(id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("User {id} not found")))?;
    if target.auth_source != "local" {
        return Err(ApiError::BadRequest(
            "This account signs in through single sign-on and has no local password".into(),
        ));
    }
    let password = generated_password();
    let hash = hash_password(&password).map_err(ApiError::Internal)?;
    state.db.set_admin_user_password(id, &hash).await?;
    state.db.revoke_all_user_tokens(id).await?;
    Ok(Json(json!({ "success": true, "data": { "password": password } })))
}

// ─── Teams ───────────────────────────────────────────────────────────────────

/// `GET /api/teams`: every team for an administrator, one's own teams
/// otherwise; each with its members and sites.
pub async fn list_teams(
    State(state): State<Arc<AppState>>,
    Extension(access): Extension<Access>,
) -> ApiResult<Json<Value>> {
    let teams = state.db.list_teams().await?;
    let members = state.db.list_team_members().await?;
    let sites = state.db.list_team_sites().await?;
    let sees_all = access.grants.allows(Permission::SystemAdmin, None);
    let data: Vec<Value> = teams
        .iter()
        .filter(|t| {
            sees_all
                || members
                    .iter()
                    .any(|m| m.team_id == t.id && m.user_id == access.grants.user_id)
        })
        .map(|t| {
            json!({
                "id": t.id,
                "name": t.name,
                "description": t.description,
                "members": members.iter().filter(|m| m.team_id == t.id).collect::<Vec<_>>(),
                "sites": sites.iter().filter(|s| s.team_id == t.id).map(|s| &s.host_code).collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(Json(json!({ "success": true, "data": data })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeamBody {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

/// `POST /api/teams`.
pub async fn create_team(State(state): State<Arc<AppState>>, Json(req): Json<TeamBody>) -> ApiResult<Json<Value>> {
    let name = req.name.as_deref().map(str::trim).unwrap_or_default();
    if !valid_team_name(name) {
        return Err(ApiError::BadRequest("name must be 1-64 characters".into()));
    }
    let team = state.db.create_team(name, req.description.as_deref()).await?;
    Ok(Json(json!({ "success": true, "data": team })))
}

/// `PUT /api/teams/{id}`.
pub async fn update_team(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<TeamBody>,
) -> ApiResult<Json<Value>> {
    let name = req.name.as_deref().map(str::trim);
    if name.is_some_and(|n| !valid_team_name(n)) {
        return Err(ApiError::BadRequest("name must be 1-64 characters".into()));
    }
    let team = state
        .db
        .update_team(id, name, req.description.as_deref())
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Team {id} not found")))?;
    Ok(Json(json!({ "success": true, "data": team })))
}

/// `DELETE /api/teams/{id}`: its memberships and site grants go with it.
pub async fn delete_team(State(state): State<Arc<AppState>>, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    if !state.db.delete_team(id).await? {
        return Err(ApiError::NotFound(format!("Team {id} not found")));
    }
    Ok(Json(json!({ "success": true, "data": null })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberBody {
    pub role: String,
}

/// `PUT /api/teams/{id}/members/{user_id}`: add a member or change its
/// team role (`site_admin`, `operator` or `viewer`).
pub async fn put_member(
    State(state): State<Arc<AppState>>,
    Path((id, user_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<MemberBody>,
) -> ApiResult<Json<Value>> {
    let role = Role::parse(&req.role)
        .filter(|r| r.is_team_role())
        .ok_or_else(|| ApiError::BadRequest("role must be site_admin, operator or viewer".into()))?;
    state
        .db
        .get_team(id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Team {id} not found")))?;
    state
        .db
        .get_admin_user_by_id(user_id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("User {user_id} not found")))?;
    state.db.upsert_team_member(id, user_id, role.as_str(), "local").await?;
    Ok(Json(
        json!({ "success": true, "data": { "team_id": id, "user_id": user_id, "role": role } }),
    ))
}

/// `DELETE /api/teams/{id}/members/{user_id}`.
pub async fn delete_member(
    State(state): State<Arc<AppState>>,
    Path((id, user_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<Value>> {
    if !state.db.remove_team_member(id, user_id).await? {
        return Err(ApiError::NotFound("No such membership".into()));
    }
    Ok(Json(json!({ "success": true, "data": null })))
}

/// `PUT /api/teams/{id}/sites/{host_code}`: grant the team's members their
/// team role on the site.
pub async fn put_site(
    State(state): State<Arc<AppState>>,
    Path((id, host_code)): Path<(Uuid, String)>,
) -> ApiResult<Json<Value>> {
    if !valid_site(&host_code) {
        return Err(ApiError::BadRequest(
            "host_code must name one site: 1-64 characters of letters, digits and . _ -".into(),
        ));
    }
    state
        .db
        .get_team(id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Team {id} not found")))?;
    state.db.add_team_site(id, &host_code).await?;
    Ok(Json(
        json!({ "success": true, "data": { "team_id": id, "host_code": host_code } }),
    ))
}

/// `DELETE /api/teams/{id}/sites/{host_code}`.
pub async fn delete_site(
    State(state): State<Arc<AppState>>,
    Path((id, host_code)): Path<(Uuid, String)>,
) -> ApiResult<Json<Value>> {
    if !state.db.remove_team_site(id, &host_code).await? {
        return Err(ApiError::NotFound("The team does not hold this site".into()));
    }
    Ok(Json(json!({ "success": true, "data": null })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usernames_team_names_and_sites_are_checked() {
        assert!(valid_username("alice.smith@corp"));
        assert!(!valid_username(""));
        assert!(!valid_username("a b"));
        assert!(!valid_username(&"a".repeat(65)));
        assert!(valid_team_name("Shop team"));
        assert!(!valid_team_name("bad\nname"));
        assert!(valid_site("shop-1"));
        assert!(!valid_site("*"));
        assert!(!valid_site("a/b"));
        assert_eq!(generated_password().len(), GENERATED_PASSWORD_LEN);
    }
}
