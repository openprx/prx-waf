//! Independent multi-tenant storage and migration readiness checks.
//!
//! Single-organization deployments upgraded from earlier releases automatically
//! receive the seeded default tenant (`DEFAULT_TENANT_ID`). Additional tenants
//! have isolated storage namespaces, quotas (`max_sites`, `max_cache_bytes`,
//! `max_plugins`, `max_tunnels`), member roles (`tenant_admin`, `site_admin`,
//! `operator`, `viewer`), and tenant-scoped unique names for teams, plugins,
//! and tunnels.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

use crate::db::Database;
use crate::error::StorageError;

/// Well-known UUID of the default tenant seeded by migration `0031`.
pub const DEFAULT_TENANT_ID: Uuid = Uuid::from_u128(1);

/// Valid tenant status values matching `tenants_status_domain`.
pub const TENANT_STATUSES: [&str; 3] = ["active", "suspended", "deleting"];
/// Valid tenant member roles matching `tenant_members_role_domain`.
pub const TENANT_MEMBER_ROLES: [&str; 4] = ["tenant_admin", "site_admin", "operator", "viewer"];

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Tenant {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub status: String,
    pub max_sites: i32,
    pub max_cache_bytes: i64,
    pub max_plugins: i32,
    pub max_tunnels: i32,
    pub storage_namespace: String,
    pub key_ref: Option<String>,
    pub settings_json: serde_json::Value,
    pub version: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateTenant {
    pub slug: String,
    pub name: String,
    #[serde(default)]
    pub max_sites: Option<i32>,
    /// Legacy compatibility alias for `max_sites`; rejected if both are provided with conflicting values.
    #[serde(default)]
    pub max_hosts: Option<i32>,
    #[serde(default)]
    pub max_cache_bytes: Option<i64>,
    #[serde(default)]
    pub max_plugins: Option<i32>,
    #[serde(default)]
    pub max_tunnels: Option<i32>,
    #[serde(default)]
    pub storage_namespace: Option<String>,
    #[serde(default)]
    pub key_ref: Option<String>,
    #[serde(default)]
    pub settings_json: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateTenant {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub max_sites: Option<i32>,
    /// Legacy compatibility alias for `max_sites`; rejected if both are provided with conflicting values.
    #[serde(default)]
    pub max_hosts: Option<i32>,
    #[serde(default)]
    pub max_cache_bytes: Option<i64>,
    #[serde(default)]
    pub max_plugins: Option<i32>,
    #[serde(default)]
    pub max_tunnels: Option<i32>,
    #[serde(default)]
    pub key_ref: Option<String>,
    #[serde(default)]
    pub settings_json: Option<serde_json::Value>,
    #[serde(default)]
    pub expected_version: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct TenantMember {
    pub tenant_id: Uuid,
    pub user_id: Uuid,
    pub role: String,
    pub source: String,
    pub created_at: DateTime<Utc>,
}

/// Report returned by `prx-waf migrate-check-tenants` and
/// `GET /api/tenants/migration-check`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantMigrationReport {
    pub default_tenant_present: bool,
    pub tenant_count: i64,
    pub hosts_total: i64,
    pub hosts_unowned: i64,
    pub teams_total: i64,
    pub teams_unowned: i64,
    pub plugins_total: i64,
    pub plugins_unowned: i64,
    pub tunnels_total: i64,
    pub tunnels_unowned: i64,
    pub users_total: i64,
    pub users_unowned: i64,
    pub ready: bool,
}

fn validate_slug(slug: &str) -> Result<String, StorageError> {
    let trimmed = slug.trim().to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(StorageError::InvalidInput(
            "tenant slug must be 1..=64 lowercase letters, digits, '-' or '_'".to_owned(),
        ));
    }
    Ok(trimmed)
}

fn resolve_max_sites(max_sites: Option<i32>, max_hosts: Option<i32>, default_value: i32) -> Result<i32, StorageError> {
    let resolved = match (max_sites, max_hosts) {
        (Some(s), Some(h)) if s != h => {
            return Err(StorageError::InvalidInput(format!(
                "conflicting site limit fields: max_sites ({s}) != max_hosts ({h}); use canonical max_sites"
            )));
        }
        (Some(s), _) => s,
        (None, Some(h)) => h,
        (None, None) => default_value,
    };
    if !(1..=100_000).contains(&resolved) {
        return Err(StorageError::InvalidInput(format!(
            "max_sites must be between 1 and 100000, got {resolved}"
        )));
    }
    Ok(resolved)
}

fn validate_non_negative_i32(
    field: &str,
    value: Option<i32>,
    max: i32,
    default_value: i32,
) -> Result<i32, StorageError> {
    let v = value.unwrap_or(default_value);
    if !(0..=max).contains(&v) {
        return Err(StorageError::InvalidInput(format!(
            "{field} must be between 0 and {max}, got {v}"
        )));
    }
    Ok(v)
}

fn validate_non_negative_i64(
    field: &str,
    value: Option<i64>,
    max: i64,
    default_value: i64,
) -> Result<i64, StorageError> {
    let v = value.unwrap_or(default_value);
    if !(0..=max).contains(&v) {
        return Err(StorageError::InvalidInput(format!(
            "{field} must be between 0 and {max}, got {v}"
        )));
    }
    Ok(v)
}

impl Database {
    pub async fn list_tenants(&self) -> Result<Vec<Tenant>, StorageError> {
        Ok(
            sqlx::query_as::<_, Tenant>("SELECT * FROM tenants ORDER BY created_at ASC")
                .fetch_all(&self.pool)
                .await?,
        )
    }

    pub async fn get_tenant(&self, id: Uuid) -> Result<Option<Tenant>, StorageError> {
        Ok(sqlx::query_as::<_, Tenant>("SELECT * FROM tenants WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?)
    }

    pub async fn get_tenant_by_slug(&self, slug: &str) -> Result<Option<Tenant>, StorageError> {
        Ok(sqlx::query_as::<_, Tenant>("SELECT * FROM tenants WHERE slug = $1")
            .bind(slug.trim().to_ascii_lowercase())
            .fetch_optional(&self.pool)
            .await?)
    }

    pub async fn create_tenant(&self, req: &CreateTenant) -> Result<Tenant, StorageError> {
        let slug = validate_slug(&req.slug)?;
        let name = req.name.trim();
        if name.is_empty() || name.len() > 128 {
            return Err(StorageError::InvalidInput(
                "tenant name must be 1..=128 characters".to_owned(),
            ));
        }
        let ns = match req.storage_namespace.as_deref() {
            Some(s) if !s.trim().is_empty() => validate_slug(s)?,
            _ => slug.clone(),
        };
        let max_sites = resolve_max_sites(req.max_sites, req.max_hosts, 100)?;
        let max_cache_bytes = validate_non_negative_i64(
            "max_cache_bytes",
            req.max_cache_bytes,
            64 * 1024 * 1024 * 1024,
            64 * 1024 * 1024,
        )?;
        let max_plugins = validate_non_negative_i32("max_plugins", req.max_plugins, 1024, 16)?;
        let max_tunnels = validate_non_negative_i32("max_tunnels", req.max_tunnels, 1024, 16)?;
        let settings = req.settings_json.clone().unwrap_or_else(|| serde_json::json!({}));

        let row = sqlx::query_as::<_, Tenant>(
            r"INSERT INTO tenants
                (slug, name, status, max_sites, max_cache_bytes, max_plugins, max_tunnels,
                 storage_namespace, key_ref, settings_json)
              VALUES ($1, $2, 'active', $3, $4, $5, $6, $7, $8, $9)
              RETURNING *",
        )
        .bind(&slug)
        .bind(name)
        .bind(max_sites)
        .bind(max_cache_bytes)
        .bind(max_plugins)
        .bind(max_tunnels)
        .bind(&ns)
        .bind(&req.key_ref)
        .bind(&settings)
        .fetch_one(&self.pool)
        .await?;
        Ok(row)
    }

    pub async fn update_tenant(&self, id: Uuid, req: &UpdateTenant) -> Result<Option<Tenant>, StorageError> {
        let Some(existing) = self.get_tenant(id).await? else {
            return Ok(None);
        };
        if let Some(expected) = req.expected_version
            && expected != existing.version
        {
            return Err(StorageError::Conflict(format!(
                "tenant {id} is at version {}, not {expected}",
                existing.version
            )));
        }
        let status = match req.status.as_deref() {
            Some(s) => {
                if !TENANT_STATUSES.contains(&s) {
                    return Err(StorageError::InvalidInput(format!("invalid tenant status '{s}'")));
                }
                if id == DEFAULT_TENANT_ID && s != "active" {
                    return Err(StorageError::InvalidInput(
                        "the default tenant cannot be suspended or deleted".to_owned(),
                    ));
                }
                s.to_owned()
            }
            None => existing.status,
        };
        let name = req.name.as_deref().map_or(existing.name.as_str(), str::trim);
        if name.is_empty() || name.len() > 128 {
            return Err(StorageError::InvalidInput(
                "tenant name must be 1..=128 characters".to_owned(),
            ));
        }
        let max_sites = resolve_max_sites(req.max_sites, req.max_hosts, existing.max_sites)?;
        let max_cache_bytes = validate_non_negative_i64(
            "max_cache_bytes",
            req.max_cache_bytes,
            64 * 1024 * 1024 * 1024,
            existing.max_cache_bytes,
        )?;
        let max_plugins = validate_non_negative_i32("max_plugins", req.max_plugins, 1024, existing.max_plugins)?;
        let max_tunnels = validate_non_negative_i32("max_tunnels", req.max_tunnels, 1024, existing.max_tunnels)?;
        let key_ref = req.key_ref.clone().or(existing.key_ref);
        let settings = req.settings_json.clone().unwrap_or(existing.settings_json);

        let updated = sqlx::query_as::<_, Tenant>(
            r"UPDATE tenants
                 SET name = $2,
                     status = $3,
                     max_sites = $4,
                     max_cache_bytes = $5,
                     max_plugins = $6,
                     max_tunnels = $7,
                     key_ref = $8,
                     settings_json = $9,
                     version = version + 1,
                     updated_at = NOW()
               WHERE id = $1
                 AND ($10::bigint IS NULL OR version = $10)
               RETURNING *",
        )
        .bind(id)
        .bind(name)
        .bind(&status)
        .bind(max_sites)
        .bind(max_cache_bytes)
        .bind(max_plugins)
        .bind(max_tunnels)
        .bind(&key_ref)
        .bind(&settings)
        .bind(req.expected_version)
        .fetch_optional(&self.pool)
        .await?;
        if updated.is_none() && req.expected_version.is_some() {
            return Err(StorageError::Conflict(format!(
                "tenant {id} version conflict (expected {})",
                req.expected_version.unwrap_or_default()
            )));
        }
        Ok(updated)
    }

    pub async fn delete_tenant(&self, id: Uuid) -> Result<bool, StorageError> {
        if id == DEFAULT_TENANT_ID {
            return Err(StorageError::InvalidInput(
                "the default tenant cannot be deleted".to_owned(),
            ));
        }
        let host_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM hosts WHERE tenant_id = $1")
            .bind(id)
            .fetch_one(&self.pool)
            .await?;
        if host_count > 0 {
            return Err(StorageError::Conflict(format!(
                "tenant {id} still owns {host_count} site(s); remove or reassign them first"
            )));
        }
        let r = sqlx::query("DELETE FROM tenants WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(r.rows_affected() > 0)
    }

    pub async fn list_tenant_members(&self, tenant_id: Uuid) -> Result<Vec<TenantMember>, StorageError> {
        Ok(sqlx::query_as::<_, TenantMember>(
            "SELECT * FROM tenant_members WHERE tenant_id = $1 ORDER BY created_at ASC",
        )
        .bind(tenant_id)
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn upsert_tenant_member(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        role: &str,
        source: &str,
    ) -> Result<TenantMember, StorageError> {
        if !TENANT_MEMBER_ROLES.contains(&role) {
            return Err(StorageError::InvalidInput(format!("invalid tenant role '{role}'")));
        }
        let source = if source == "oidc" { "oidc" } else { "local" };
        let row = sqlx::query_as::<_, TenantMember>(
            r"INSERT INTO tenant_members (tenant_id, user_id, role, source)
              VALUES ($1, $2, $3, $4)
              ON CONFLICT (tenant_id, user_id)
              DO UPDATE SET role = EXCLUDED.role, source = EXCLUDED.source
              RETURNING *",
        )
        .bind(tenant_id)
        .bind(user_id)
        .bind(role)
        .bind(source)
        .fetch_one(&self.pool)
        .await?;
        Ok(row)
    }

    pub async fn remove_tenant_member(&self, tenant_id: Uuid, user_id: Uuid) -> Result<bool, StorageError> {
        let r = sqlx::query("DELETE FROM tenant_members WHERE tenant_id = $1 AND user_id = $2")
            .bind(tenant_id)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(r.rows_affected() > 0)
    }

    pub async fn user_tenant_memberships(&self, user_id: Uuid) -> Result<Vec<TenantMember>, StorageError> {
        Ok(
            sqlx::query_as::<_, TenantMember>("SELECT * FROM tenant_members WHERE user_id = $1")
                .bind(user_id)
                .fetch_all(&self.pool)
                .await?,
        )
    }

    /// Inspect every tenant-owned table and verify whether any rows lack valid
    /// tenant ownership (used by `prx-waf migrate-check-tenants` and preflight).
    pub async fn check_tenant_migration_readiness(&self) -> Result<TenantMigrationReport, StorageError> {
        let default_tenant_present: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM tenants WHERE id = $1)")
            .bind(DEFAULT_TENANT_ID)
            .fetch_one(&self.pool)
            .await?;
        let tenant_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tenants")
            .fetch_one(&self.pool)
            .await?;
        let hosts_total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM hosts")
            .fetch_one(&self.pool)
            .await?;
        let hosts_unowned: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM hosts h WHERE NOT EXISTS (SELECT 1 FROM tenants t WHERE t.id = h.tenant_id)",
        )
        .fetch_one(&self.pool)
        .await?;
        let teams_total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM teams")
            .fetch_one(&self.pool)
            .await?;
        let teams_unowned: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM teams tm WHERE NOT EXISTS (SELECT 1 FROM tenants t WHERE t.id = tm.tenant_id)",
        )
        .fetch_one(&self.pool)
        .await?;
        let plugins_total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM wasm_plugins")
            .fetch_one(&self.pool)
            .await?;
        let plugins_unowned: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM wasm_plugins p WHERE NOT EXISTS (SELECT 1 FROM tenants t WHERE t.id = p.tenant_id)",
        )
        .fetch_one(&self.pool)
        .await?;
        let tunnels_total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tunnels")
            .fetch_one(&self.pool)
            .await?;
        let tunnels_unowned: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM tunnels tn WHERE NOT EXISTS (SELECT 1 FROM tenants t WHERE t.id = tn.tenant_id)",
        )
        .fetch_one(&self.pool)
        .await?;
        let users_total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM admin_users")
            .fetch_one(&self.pool)
            .await?;
        let users_unowned: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM admin_users u WHERE NOT EXISTS (SELECT 1 FROM tenants t WHERE t.id = u.default_tenant_id)",
        )
        .fetch_one(&self.pool)
        .await?;

        let ready = default_tenant_present
            && hosts_unowned == 0
            && teams_unowned == 0
            && plugins_unowned == 0
            && tunnels_unowned == 0
            && users_unowned == 0;

        Ok(TenantMigrationReport {
            default_tenant_present,
            tenant_count,
            hosts_total,
            hosts_unowned,
            teams_total,
            teams_unowned,
            plugins_total,
            plugins_unowned,
            tunnels_total,
            tunnels_unowned,
            users_total,
            users_unowned,
            ready,
        })
    }
}
