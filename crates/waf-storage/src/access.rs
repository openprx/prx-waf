//! Accounts, teams, site grants and two-person approvals (C01).
//!
//! The rules over these rows (which role may do what, on which site) live in
//! `waf_api::authz`; this module only stores and reads them.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

use crate::db::Database;
use crate::error::StorageError;
use crate::models::AdminUser;

/// The stored grants of one account: its global role, whether it may sign
/// in, and the `(host_code, role)` pairs its team memberships give it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredGrants {
    /// `admin_users.role`.
    pub role: String,
    /// `admin_users.is_active`.
    pub is_active: bool,
    /// `admin_users.password_hash` (used to invalidate old access tokens after password changes).
    pub password_hash: String,
    /// One pair per site of every team the account belongs to.
    pub sites: Vec<(String, String)>,
}

/// A team.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Team {
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// A member of a team, with the account's name.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct TeamMember {
    pub team_id: Uuid,
    pub user_id: Uuid,
    pub username: String,
    pub role: String,
    pub source: String,
}

/// A site of a team.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct TeamSite {
    pub team_id: Uuid,
    pub host_code: String,
}

/// A request held for a second person's approval.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Approval {
    pub id: Uuid,
    pub action: String,
    pub method: String,
    pub path: String,
    pub route: String,
    pub host_code: Option<String>,
    pub body: Option<String>,
    pub body_sha256: String,
    pub requested_by: Uuid,
    pub requested_by_name: String,
    pub requested_ip: Option<String>,
    pub status: String,
    pub decided_by: Option<Uuid>,
    pub decided_by_name: Option<String>,
    pub decided_at: Option<DateTime<Utc>>,
    pub decision_note: Option<String>,
    pub result_status: Option<i32>,
    pub executed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// What a new approval request holds.
#[derive(Debug, Clone)]
pub struct NewApproval<'a> {
    pub action: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub route: &'a str,
    pub host_code: Option<&'a str>,
    pub body: Option<&'a str>,
    pub body_sha256: &'a str,
    pub requested_by: Uuid,
    pub requested_by_name: &'a str,
    pub requested_ip: Option<&'a str>,
    pub expires_at: DateTime<Utc>,
}

/// A site-owned table whose rows are addressed by a UUID `id`, for finding
/// the site a by-id route touches. A closed set: the table name is a literal
/// per variant, never caller text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiteRowTable {
    Hosts,
    AllowIps,
    BlockIps,
    AllowUrls,
    BlockUrls,
    CustomRules,
    SensitivePatterns,
    LbBackends,
    Certificates,
    /// A security event (its label, C06).
    SecurityEvents,
    /// A tuning suggestion (C06).
    TuningSuggestions,
}

impl SiteRowTable {
    const fn site_sql(self) -> &'static str {
        match self {
            Self::Hosts => "SELECT code FROM hosts WHERE id = $1",
            Self::AllowIps => "SELECT host_code FROM allow_ips WHERE id = $1",
            Self::BlockIps => "SELECT host_code FROM block_ips WHERE id = $1",
            Self::AllowUrls => "SELECT host_code FROM allow_urls WHERE id = $1",
            Self::BlockUrls => "SELECT host_code FROM block_urls WHERE id = $1",
            Self::CustomRules => "SELECT host_code FROM custom_rules WHERE id = $1",
            Self::SensitivePatterns => "SELECT host_code FROM sensitive_patterns WHERE id = $1",
            Self::LbBackends => "SELECT host_code FROM lb_backends WHERE id = $1",
            Self::Certificates => "SELECT host_code FROM certificates WHERE id = $1",
            Self::SecurityEvents => "SELECT host_code FROM security_events WHERE id = $1",
            Self::TuningSuggestions => "SELECT host_code FROM tuning_suggestions WHERE id = $1",
        }
    }
}

/// Statuses an approval leaves `pending` or `approved` through, so the
/// expiry sweep never touches a decided one.
const OPEN_STATUSES: &str = "('pending', 'approved')";

impl Database {
    // ─── Grants ──────────────────────────────────────────────────────────────

    /// The grants of `user_id`, `None` when the account does not exist.
    pub async fn load_user_grants(&self, user_id: Uuid) -> Result<Option<StoredGrants>, StorageError> {
        let user: Option<(String, bool, String)> =
            sqlx::query_as("SELECT role, is_active, password_hash FROM admin_users WHERE id = $1")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await?;
        let Some((role, is_active, password_hash)) = user else {
            return Ok(None);
        };
        let sites: Vec<(String, String)> = sqlx::query_as(
            "SELECT ts.host_code::TEXT, tm.role::TEXT FROM team_members tm \
             JOIN team_sites ts ON ts.team_id = tm.team_id WHERE tm.user_id = $1 \
             UNION ALL \
             SELECT h.code::TEXT, tnm.role::TEXT FROM tenant_members tnm \
             JOIN hosts h ON h.tenant_id = tnm.tenant_id WHERE tnm.user_id = $1",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(Some(StoredGrants {
            role,
            is_active,
            password_hash,
            sites,
        }))
    }

    /// The site a row of `table` belongs to, `None` when there is no such row.
    pub async fn site_of_row(&self, table: SiteRowTable, id: Uuid) -> Result<Option<String>, StorageError> {
        Ok(sqlx::query_scalar(table.site_sql())
            .bind(id)
            .fetch_optional(&self.pool)
            .await?)
    }

    // ─── Accounts ────────────────────────────────────────────────────────────

    /// Change an account's email, global role or active flag; `None` leaves a
    /// field as it is. Returns the account, `None` when it does not exist.
    pub async fn update_admin_user(
        &self,
        id: Uuid,
        email: Option<&str>,
        role: Option<&str>,
        is_active: Option<bool>,
    ) -> Result<Option<AdminUser>, StorageError> {
        Ok(sqlx::query_as::<_, AdminUser>(
            "UPDATE admin_users SET email = COALESCE($2, email), role = COALESCE($3, role), \
             is_active = COALESCE($4, is_active), updated_at = NOW() WHERE id = $1 RETURNING *",
        )
        .bind(id)
        .bind(email)
        .bind(role)
        .bind(is_active)
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Delete an account (its refresh tokens, memberships and open approvals
    /// go with it). Returns whether it existed.
    pub async fn delete_admin_user(&self, id: Uuid) -> Result<bool, StorageError> {
        let done = sqlx::query("DELETE FROM admin_users WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Replace an account's password hash.
    pub async fn set_admin_user_password(&self, id: Uuid, password_hash: &str) -> Result<bool, StorageError> {
        let done = sqlx::query("UPDATE admin_users SET password_hash = $2, updated_at = NOW() WHERE id = $1")
            .bind(id)
            .bind(password_hash)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Active accounts with the global `admin` role, other than `except`.
    pub async fn count_other_active_admins(&self, except: Uuid) -> Result<i64, StorageError> {
        Ok(
            sqlx::query_scalar("SELECT COUNT(*) FROM admin_users WHERE role = 'admin' AND is_active AND id <> $1")
                .bind(except)
                .fetch_one(&self.pool)
                .await?,
        )
    }

    /// The account bound to an OIDC identity.
    pub async fn get_oidc_user(&self, issuer: &str, subject: &str) -> Result<Option<AdminUser>, StorageError> {
        Ok(
            sqlx::query_as::<_, AdminUser>("SELECT * FROM admin_users WHERE oidc_issuer = $1 AND oidc_subject = $2")
                .bind(issuer)
                .bind(subject)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    /// Create an account bound to an OIDC identity. Its password hash is a
    /// value no password verifies against, so it can only sign in through
    /// the provider.
    pub async fn create_oidc_user(
        &self,
        username: &str,
        email: Option<&str>,
        issuer: &str,
        subject: &str,
        role: &str,
    ) -> Result<AdminUser, StorageError> {
        Ok(sqlx::query_as::<_, AdminUser>(
            "INSERT INTO admin_users (username, email, password_hash, role, is_active, auth_source, \
             oidc_issuer, oidc_subject) VALUES ($1, $2, '!', $3, true, 'oidc', $4, $5) RETURNING *",
        )
        .bind(username)
        .bind(email)
        .bind(role)
        .bind(issuer)
        .bind(subject)
        .fetch_one(&self.pool)
        .await?)
    }

    // ─── Teams ───────────────────────────────────────────────────────────────

    pub async fn list_teams(&self) -> Result<Vec<Team>, StorageError> {
        Ok(sqlx::query_as::<_, Team>("SELECT * FROM teams ORDER BY name")
            .fetch_all(&self.pool)
            .await?)
    }

    pub async fn get_team(&self, id: Uuid) -> Result<Option<Team>, StorageError> {
        Ok(sqlx::query_as::<_, Team>("SELECT * FROM teams WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?)
    }

    pub async fn get_team_by_name(&self, name: &str) -> Result<Option<Team>, StorageError> {
        Ok(sqlx::query_as::<_, Team>("SELECT * FROM teams WHERE name = $1")
            .bind(name)
            .fetch_optional(&self.pool)
            .await?)
    }

    pub async fn list_team_members(&self) -> Result<Vec<TeamMember>, StorageError> {
        Ok(sqlx::query_as::<_, TeamMember>(
            "SELECT tm.team_id, tm.user_id, u.username, tm.role, tm.source FROM team_members tm \
             JOIN admin_users u ON u.id = tm.user_id ORDER BY u.username",
        )
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn list_team_sites(&self) -> Result<Vec<TeamSite>, StorageError> {
        Ok(
            sqlx::query_as::<_, TeamSite>("SELECT team_id, host_code FROM team_sites ORDER BY host_code")
                .fetch_all(&self.pool)
                .await?,
        )
    }

    pub async fn create_team(&self, name: &str, description: Option<&str>) -> Result<Team, StorageError> {
        sqlx::query_as::<_, Team>("INSERT INTO teams (name, description) VALUES ($1, $2) RETURNING *")
            .bind(name)
            .bind(description)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| unique_conflict(e, "a team with this name already exists"))
    }

    pub async fn update_team(
        &self,
        id: Uuid,
        name: Option<&str>,
        description: Option<&str>,
    ) -> Result<Option<Team>, StorageError> {
        sqlx::query_as::<_, Team>(
            "UPDATE teams SET name = COALESCE($2, name), description = COALESCE($3, description), \
             updated_at = NOW() WHERE id = $1 RETURNING *",
        )
        .bind(id)
        .bind(name)
        .bind(description)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| unique_conflict(e, "a team with this name already exists"))
    }

    pub async fn delete_team(&self, id: Uuid) -> Result<bool, StorageError> {
        let done = sqlx::query("DELETE FROM teams WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Add `user_id` to a team with `role`, or change its role there. A
    /// local assignment takes over a membership the provider gave.
    pub async fn upsert_team_member(
        &self,
        team_id: Uuid,
        user_id: Uuid,
        role: &str,
        source: &str,
    ) -> Result<(), StorageError> {
        sqlx::query(
            "INSERT INTO team_members (team_id, user_id, role, source) VALUES ($1, $2, $3, $4) \
             ON CONFLICT (team_id, user_id) DO UPDATE SET role = EXCLUDED.role, source = EXCLUDED.source",
        )
        .bind(team_id)
        .bind(user_id)
        .bind(role)
        .bind(source)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn remove_team_member(&self, team_id: Uuid, user_id: Uuid) -> Result<bool, StorageError> {
        let done = sqlx::query("DELETE FROM team_members WHERE team_id = $1 AND user_id = $2")
            .bind(team_id)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    pub async fn add_team_site(&self, team_id: Uuid, host_code: &str) -> Result<(), StorageError> {
        sqlx::query("INSERT INTO team_sites (team_id, host_code) VALUES ($1, $2) ON CONFLICT DO NOTHING")
            .bind(team_id)
            .bind(host_code)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn remove_team_site(&self, team_id: Uuid, host_code: &str) -> Result<bool, StorageError> {
        let done = sqlx::query("DELETE FROM team_sites WHERE team_id = $1 AND host_code = $2")
            .bind(team_id)
            .bind(host_code)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Replace the provider-given memberships of `user_id` with `memberships`
    /// (`(team_id, role)`), in one transaction. Local memberships stay.
    pub async fn replace_oidc_memberships(
        &self,
        user_id: Uuid,
        memberships: &[(Uuid, String)],
    ) -> Result<(), StorageError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM team_members WHERE user_id = $1 AND source = 'oidc'")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        for (team_id, role) in memberships {
            sqlx::query(
                "INSERT INTO team_members (team_id, user_id, role, source) VALUES ($1, $2, $3, 'oidc') \
                 ON CONFLICT (team_id, user_id) DO NOTHING",
            )
            .bind(team_id)
            .bind(user_id)
            .bind(role)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    // ─── Approvals ───────────────────────────────────────────────────────────

    pub async fn create_approval(&self, new: &NewApproval<'_>) -> Result<Approval, StorageError> {
        Ok(sqlx::query_as::<_, Approval>(
            "INSERT INTO approvals (action, method, path, route, host_code, body, body_sha256, \
             requested_by, requested_by_name, requested_ip, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING *",
        )
        .bind(new.action)
        .bind(new.method)
        .bind(new.path)
        .bind(new.route)
        .bind(new.host_code)
        .bind(new.body)
        .bind(new.body_sha256)
        .bind(new.requested_by)
        .bind(new.requested_by_name)
        .bind(new.requested_ip)
        .bind(new.expires_at)
        .fetch_one(&self.pool)
        .await?)
    }

    /// Mark every open approval past its expiry `expired`.
    pub async fn expire_approvals(&self) -> Result<u64, StorageError> {
        let done = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE approvals SET status = 'expired' WHERE status IN {OPEN_STATUSES} AND expires_at <= NOW()"
        )))
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected())
    }

    pub async fn get_approval(&self, id: Uuid) -> Result<Option<Approval>, StorageError> {
        self.expire_approvals().await?;
        Ok(sqlx::query_as::<_, Approval>("SELECT * FROM approvals WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?)
    }

    /// The most recent approvals, newest first, optionally of one status.
    pub async fn list_approvals(&self, status: Option<&str>, limit: i64) -> Result<Vec<Approval>, StorageError> {
        self.expire_approvals().await?;
        Ok(sqlx::query_as::<_, Approval>(
            "SELECT * FROM approvals WHERE ($1::text IS NULL OR status = $1) ORDER BY created_at DESC LIMIT $2",
        )
        .bind(status)
        .bind(limit.clamp(1, 500))
        .fetch_all(&self.pool)
        .await?)
    }

    /// Approve or reject a pending approval as `decider`, who must not be its
    /// requester. `None` when it is not pending (any more), expired, or the
    /// decider requested it.
    pub async fn decide_approval(
        &self,
        id: Uuid,
        decider: Uuid,
        decider_name: &str,
        approve: bool,
        note: Option<&str>,
    ) -> Result<Option<Approval>, StorageError> {
        Ok(sqlx::query_as::<_, Approval>(
            "UPDATE approvals SET status = CASE WHEN $4 THEN 'approved' ELSE 'rejected' END, \
             decided_by = $2, decided_by_name = $3, decided_at = NOW(), decision_note = $5 \
             WHERE id = $1 AND status = 'pending' AND expires_at > NOW() AND requested_by <> $2 RETURNING *",
        )
        .bind(id)
        .bind(decider)
        .bind(decider_name)
        .bind(approve)
        .bind(note)
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Withdraw an open approval as its requester.
    pub async fn cancel_approval(&self, id: Uuid, requester: Uuid) -> Result<Option<Approval>, StorageError> {
        Ok(sqlx::query_as::<_, Approval>(sqlx::AssertSqlSafe(format!(
            "UPDATE approvals SET status = 'cancelled' WHERE id = $1 AND requested_by = $2 \
             AND status IN {OPEN_STATUSES} RETURNING *"
        )))
        .bind(id)
        .bind(requester)
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Take an approved request for execution: true when `id` is approved,
    /// unexpired, requested by `requester`, and is this exact request. It
    /// moves to `executed` at once, so an approval runs at most once.
    pub async fn consume_approval(
        &self,
        id: Uuid,
        requester: Uuid,
        method: &str,
        path: &str,
        body_sha256: &str,
    ) -> Result<bool, StorageError> {
        let done = sqlx::query(
            "UPDATE approvals SET status = 'executed', executed_at = NOW() WHERE id = $1 AND status = 'approved' \
             AND expires_at > NOW() AND requested_by = $2 AND method = $3 AND path = $4 AND body_sha256 = $5",
        )
        .bind(id)
        .bind(requester)
        .bind(method)
        .bind(path)
        .bind(body_sha256)
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Record the HTTP status the executed request answered with; a status
    /// of 400 or above marks the approval `failed`.
    pub async fn finish_approval(&self, id: Uuid, result_status: u16) -> Result<(), StorageError> {
        sqlx::query(
            "UPDATE approvals SET result_status = $2, \
             status = CASE WHEN $2 >= 400 THEN 'failed' ELSE 'executed' END WHERE id = $1",
        )
        .bind(id)
        .bind(i32::from(result_status))
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

/// A unique-constraint violation as a conflict with `message`; any other
/// error as itself.
fn unique_conflict(e: sqlx::Error, message: &str) -> StorageError {
    match &e {
        sqlx::Error::Database(db) if db.code().as_deref() == Some("23505") => StorageError::Conflict(message.into()),
        _ => StorageError::Database(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_site_row_statement_selects_one_column_by_id() {
        for table in [
            SiteRowTable::Hosts,
            SiteRowTable::AllowIps,
            SiteRowTable::BlockIps,
            SiteRowTable::AllowUrls,
            SiteRowTable::BlockUrls,
            SiteRowTable::CustomRules,
            SiteRowTable::SensitivePatterns,
            SiteRowTable::LbBackends,
            SiteRowTable::Certificates,
            SiteRowTable::SecurityEvents,
            SiteRowTable::TuningSuggestions,
        ] {
            let sql = table.site_sql();
            assert!(sql.starts_with("SELECT "), "{sql}");
            assert!(sql.ends_with(" WHERE id = $1"), "{sql}");
        }
    }
}
