//! Applied declarative configuration documents (C03).
//!
//! `prx-waf apply` records every document it put in force here, redacted
//! (see `waf_common::declarative::ConfigDocument::redacted`). The newest row
//! is the desired state the drift report compares the live state with.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::FromRow;

use crate::db::Database;
use crate::error::StorageError;

/// One applied document.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct ConfigRevision {
    pub id: i64,
    pub document: serde_json::Value,
    pub sha256: String,
    pub name: String,
    pub revision: String,
    pub prune: bool,
    pub summary: serde_json::Value,
    pub applied_by: String,
    pub created_at: DateTime<Utc>,
}

/// What a recorded revision stores.
#[derive(Debug, Clone)]
pub struct NewConfigRevision<'a> {
    pub document: &'a serde_json::Value,
    pub sha256: &'a str,
    pub name: &'a str,
    pub revision: &'a str,
    pub prune: bool,
    pub summary: &'a serde_json::Value,
    pub applied_by: &'a str,
}

const COLUMNS: &str = "id, document, sha256, name, revision, prune, summary, applied_by, created_at";

impl Database {
    /// Record an applied document.
    pub async fn insert_config_revision(&self, new: &NewConfigRevision<'_>) -> Result<ConfigRevision, StorageError> {
        let sql = format!(
            "INSERT INTO config_revisions (document, sha256, name, revision, prune, summary, applied_by) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING {COLUMNS}"
        );
        let row = sqlx::query_as::<_, ConfigRevision>(sqlx::AssertSqlSafe(sql))
            .bind(new.document)
            .bind(new.sha256)
            .bind(new.name)
            .bind(new.revision)
            .bind(new.prune)
            .bind(new.summary)
            .bind(new.applied_by)
            .fetch_one(&self.pool)
            .await?;
        Ok(row)
    }

    /// The newest applied document.
    pub async fn latest_config_revision(&self) -> Result<Option<ConfigRevision>, StorageError> {
        let sql = format!("SELECT {COLUMNS} FROM config_revisions ORDER BY id DESC LIMIT 1");
        let row = sqlx::query_as::<_, ConfigRevision>(sqlx::AssertSqlSafe(sql))
            .fetch_optional(&self.pool)
            .await?;
        Ok(row)
    }

    /// The newest `limit` applied documents, newest first, without their
    /// documents (`document` is `null`).
    pub async fn list_config_revisions(&self, limit: i64) -> Result<Vec<ConfigRevision>, StorageError> {
        let rows = sqlx::query_as::<_, ConfigRevision>(
            "SELECT id, 'null'::jsonb AS document, sha256, name, revision, prune, summary, applied_by, created_at \
             FROM config_revisions ORDER BY id DESC LIMIT $1",
        )
        .bind(limit.clamp(1, 500))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }
}
