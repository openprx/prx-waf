//! Storage of the API contract workflow (C02): imported OpenAPI documents,
//! the versions of each site's API policy, and the endpoint inventory.
//!
//! Every statement is parameterised.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

use crate::db::Database;
use crate::error::StorageError;

/// Longest note kept on a spec and reason kept on a policy version.
pub const MAX_REASON_CHARS: usize = 1000;

/// The actions a policy version records.
pub const POLICY_ACTIONS: [&str; 7] = [
    "create",
    "import",
    "activate",
    "modes",
    "enforce",
    "rollback",
    "suggestion",
];

/// An imported document without its text.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct ApiSpecSummary {
    pub id: i64,
    pub host_code: String,
    pub version: i32,
    pub title: String,
    pub api_version: String,
    pub openapi: String,
    pub source_format: String,
    pub base_path: Option<String>,
    pub sha256: String,
    pub operations: i32,
    pub unsupported: serde_json::Value,
    pub note: String,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

/// An imported document with its text.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct ApiSpecRow {
    #[sqlx(flatten)]
    #[serde(flatten)]
    pub summary: ApiSpecSummary,
    pub raw: String,
}

/// What an import stores.
#[derive(Debug, Clone)]
pub struct NewApiSpec<'a> {
    pub host_code: &'a str,
    pub title: &'a str,
    pub api_version: &'a str,
    pub openapi: &'a str,
    pub source_format: &'a str,
    pub base_path: Option<&'a str>,
    pub raw: &'a str,
    pub sha256: &'a str,
    pub operations: i32,
    pub unsupported: &'a serde_json::Value,
    pub note: &'a str,
    pub created_by: &'a str,
}

/// One version of a site's API policy.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct ApiPolicyVersion {
    pub id: i64,
    pub host_code: String,
    pub parent_id: i64,
    pub spec_id: Option<i64>,
    pub policy: serde_json::Value,
    pub action: String,
    pub reason: String,
    pub created_by: String,
    pub rolled_back_to: Option<i64>,
    pub created_at: DateTime<Utc>,
}

/// A new policy version.
#[derive(Debug, Clone)]
pub struct NewApiPolicyVersion<'a> {
    pub host_code: &'a str,
    pub parent_id: i64,
    pub spec_id: Option<i64>,
    pub policy: &'a serde_json::Value,
    pub action: &'a str,
    pub reason: &'a str,
    pub created_by: &'a str,
    pub rolled_back_to: Option<i64>,
}

/// A site's policy in force and the document it names.
#[derive(Debug, Clone)]
pub struct ApiPolicyInForce {
    pub version: ApiPolicyVersion,
    pub spec: Option<ApiSpecRow>,
}

/// One route of the inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, FromRow)]
pub struct ApiInventoryRow {
    pub host_code: String,
    pub method: String,
    pub route: String,
    pub documented: bool,
    pub hits: i64,
    pub violations: i64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

fn unique_violation(e: &sqlx::Error) -> bool {
    e.as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .is_some_and(|code| code == "23505")
}

fn check_reason(text: &str, what: &str) -> Result<(), StorageError> {
    if text.chars().count() > MAX_REASON_CHARS {
        return Err(StorageError::InvalidInput(format!(
            "{what} is longer than {MAX_REASON_CHARS} characters"
        )));
    }
    Ok(())
}

/// The columns of [`ApiSpecSummary`]. A macro so the statement stays one
/// compile-time literal (`concat!`).
macro_rules! spec_summary_columns {
    () => {
        "id, host_code, version, title, api_version, openapi, source_format, base_path, sha256, operations, \
         unsupported, note, created_by, created_at"
    };
}

impl Database {
    /// Store an imported document as the site's next spec version.
    ///
    /// # Errors
    ///
    /// A note that is too long, a concurrent import (`Conflict`), or the
    /// database.
    pub async fn insert_api_spec(&self, spec: &NewApiSpec<'_>) -> Result<ApiSpecRow, StorageError> {
        check_reason(spec.note, "note")?;
        let result = sqlx::query_as::<_, ApiSpecRow>(
            r"INSERT INTO api_specs
                (host_code, version, title, api_version, openapi, source_format, base_path, raw, sha256,
                 operations, unsupported, note, created_by)
              SELECT $1, COALESCE(MAX(version), 0) + 1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12
                FROM api_specs WHERE host_code = $1
              RETURNING *",
        )
        .bind(spec.host_code)
        .bind(spec.title)
        .bind(spec.api_version)
        .bind(spec.openapi)
        .bind(spec.source_format)
        .bind(spec.base_path)
        .bind(spec.raw)
        .bind(spec.sha256)
        .bind(spec.operations)
        .bind(spec.unsupported)
        .bind(spec.note)
        .bind(spec.created_by)
        .fetch_one(&self.pool)
        .await;
        match result {
            Ok(row) => Ok(row),
            Err(e) if unique_violation(&e) => Err(StorageError::Conflict(
                "another import of this site finished first; try again".to_owned(),
            )),
            Err(e) => Err(e.into()),
        }
    }

    /// The spec versions of a site, newest first, without their text.
    ///
    /// # Errors
    ///
    /// The database.
    pub async fn list_api_specs(&self, host_code: &str, limit: i64) -> Result<Vec<ApiSpecSummary>, StorageError> {
        let sql = concat!(
            "SELECT ",
            spec_summary_columns!(),
            " FROM api_specs WHERE host_code = $1 ORDER BY id DESC LIMIT $2"
        );
        Ok(sqlx::query_as::<_, ApiSpecSummary>(sql)
            .bind(host_code)
            .bind(limit.clamp(1, 500))
            .fetch_all(&self.pool)
            .await?)
    }

    /// Spec `id` of site `host_code`, with its text.
    ///
    /// # Errors
    ///
    /// The database.
    pub async fn get_api_spec(&self, host_code: &str, id: i64) -> Result<Option<ApiSpecRow>, StorageError> {
        Ok(
            sqlx::query_as::<_, ApiSpecRow>("SELECT * FROM api_specs WHERE host_code = $1 AND id = $2")
                .bind(host_code)
                .bind(id)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    /// The policy version in force of a site.
    ///
    /// # Errors
    ///
    /// The database.
    pub async fn latest_api_policy(&self, host_code: &str) -> Result<Option<ApiPolicyVersion>, StorageError> {
        Ok(sqlx::query_as::<_, ApiPolicyVersion>(
            "SELECT * FROM api_policy_versions WHERE host_code = $1 ORDER BY id DESC LIMIT 1",
        )
        .bind(host_code)
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Policy version `id` of a site.
    ///
    /// # Errors
    ///
    /// The database.
    pub async fn get_api_policy_version(
        &self,
        host_code: &str,
        id: i64,
    ) -> Result<Option<ApiPolicyVersion>, StorageError> {
        Ok(
            sqlx::query_as::<_, ApiPolicyVersion>("SELECT * FROM api_policy_versions WHERE host_code = $1 AND id = $2")
                .bind(host_code)
                .bind(id)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    /// The newest policy versions of a site.
    ///
    /// # Errors
    ///
    /// The database.
    pub async fn list_api_policy_versions(
        &self,
        host_code: &str,
        limit: i64,
    ) -> Result<Vec<ApiPolicyVersion>, StorageError> {
        Ok(sqlx::query_as::<_, ApiPolicyVersion>(
            "SELECT * FROM api_policy_versions WHERE host_code = $1 ORDER BY id DESC LIMIT $2",
        )
        .bind(host_code)
        .bind(limit.clamp(1, 500))
        .fetch_all(&self.pool)
        .await?)
    }

    /// Store a policy version made from `parent_id`.
    ///
    /// # Errors
    ///
    /// An unknown action, a reason that is too long or missing on a
    /// rollback, a change made from a stale version (`Conflict`), or the
    /// database.
    pub async fn insert_api_policy_version(
        &self,
        v: &NewApiPolicyVersion<'_>,
    ) -> Result<ApiPolicyVersion, StorageError> {
        if !POLICY_ACTIONS.contains(&v.action) {
            return Err(StorageError::InvalidInput(format!("unknown action '{}'", v.action)));
        }
        check_reason(v.reason, "reason")?;
        if v.action == "rollback" && v.reason.trim().is_empty() {
            return Err(StorageError::InvalidInput("a rollback needs a reason".to_owned()));
        }
        let result = sqlx::query_as::<_, ApiPolicyVersion>(
            r"INSERT INTO api_policy_versions
                (host_code, parent_id, spec_id, policy, action, reason, created_by, rolled_back_to)
              VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
              RETURNING *",
        )
        .bind(v.host_code)
        .bind(v.parent_id)
        .bind(v.spec_id)
        .bind(v.policy)
        .bind(v.action)
        .bind(v.reason)
        .bind(v.created_by)
        .bind(v.rolled_back_to)
        .fetch_one(&self.pool)
        .await;
        match result {
            Ok(row) => Ok(row),
            Err(e) if unique_violation(&e) => Err(StorageError::Conflict(format!(
                "the API policy of '{}' changed since version {}; reload it and try again",
                v.host_code, v.parent_id
            ))),
            Err(e) => Err(e.into()),
        }
    }

    /// The policy in force of every site, with its document: what the
    /// engine loads and the cluster publishes.
    ///
    /// # Errors
    ///
    /// The database.
    pub async fn api_policies_in_force(&self) -> Result<Vec<ApiPolicyInForce>, StorageError> {
        let versions = sqlx::query_as::<_, ApiPolicyVersion>(
            r"SELECT DISTINCT ON (host_code) *
                FROM api_policy_versions
               ORDER BY host_code, id DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(versions.len());
        for version in versions {
            let spec = match version.spec_id {
                Some(id) => self.get_api_spec(&version.host_code, id).await?,
                None => None,
            };
            out.push(ApiPolicyInForce { version, spec });
        }
        Ok(out)
    }

    /// Add one interval's inventory counters.
    ///
    /// # Errors
    ///
    /// The database; nothing is stored then.
    pub async fn add_api_inventory(&self, rows: &[ApiInventoryRow]) -> Result<(), StorageError> {
        if rows.is_empty() {
            return Ok(());
        }
        let mut tx = self.pool.begin().await?;
        for row in rows {
            sqlx::query(
                r"INSERT INTO api_endpoint_inventory
                    (host_code, method, route, documented, hits, violations, first_seen, last_seen)
                  VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                  ON CONFLICT (host_code, method, route) DO UPDATE SET
                    documented = EXCLUDED.documented,
                    hits       = api_endpoint_inventory.hits + EXCLUDED.hits,
                    violations = api_endpoint_inventory.violations + EXCLUDED.violations,
                    first_seen = LEAST(api_endpoint_inventory.first_seen, EXCLUDED.first_seen),
                    last_seen  = GREATEST(api_endpoint_inventory.last_seen, EXCLUDED.last_seen)",
            )
            .bind(&row.host_code)
            .bind(&row.method)
            .bind(&row.route)
            .bind(row.documented)
            .bind(row.hits)
            .bind(row.violations)
            .bind(row.first_seen)
            .bind(row.last_seen)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// The inventory of a site seen since `since`, busiest first.
    ///
    /// # Errors
    ///
    /// The database.
    pub async fn list_api_inventory(
        &self,
        host_code: &str,
        since: DateTime<Utc>,
        limit: i64,
    ) -> Result<Vec<ApiInventoryRow>, StorageError> {
        Ok(sqlx::query_as::<_, ApiInventoryRow>(
            r"SELECT * FROM api_endpoint_inventory
               WHERE host_code = $1 AND last_seen >= $2
               ORDER BY hits DESC, method, route
               LIMIT $3",
        )
        .bind(host_code)
        .bind(since)
        .bind(limit.clamp(1, 10_000))
        .fetch_all(&self.pool)
        .await?)
    }

    /// Delete undocumented routes not seen for `keep_days` days, so scanner
    /// noise does not stay in the inventory forever. Returns the rows deleted.
    ///
    /// # Errors
    ///
    /// The database.
    pub async fn prune_api_inventory(&self, keep_days: i32) -> Result<u64, StorageError> {
        Ok(sqlx::query(
            "DELETE FROM api_endpoint_inventory \
                 WHERE documented = FALSE AND last_seen < NOW() - make_interval(days => $1)",
        )
        .bind(keep_days.max(1))
        .execute(&self.pool)
        .await?
        .rows_affected())
    }
}
