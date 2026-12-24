//! Deletion of event data by request, and the deletion ledger (C04).
//!
//! An erasure names a client address, a time range, or both, optionally
//! narrowed to sites, over the request-derived event tables. Rows are
//! deleted in bounded batches (the retention sweep's
//! [`prune_in_batches`]), the rows still matching are counted afterwards,
//! and one ledger row per table records the selector, the counts and who
//! asked. The ledger keeps the address only as its SHA-256.
//!
//! `audit_log` is not erasable here: it is the record of administrative
//! actions, this erasure included, and is removed only by its retention
//! window.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::db::Database;
use crate::error::StorageError;
use crate::retention::{DEFAULT_DELETE_BATCH_SIZE, RetentionTable, prune_in_batches};

/// A table an erasure may delete from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErasableTable {
    AttackLogs,
    SecurityEvents,
    SemanticObservations,
}

/// The selector of every statement below: `$1` client address (text, `NULL`
/// for any), `$2`/`$3` the time range (`from` inclusive, `to` exclusive,
/// either `NULL` for open), `$4` the sites (`NULL` for every site). The
/// table, and the cast its address column needs, are literals per arm.
macro_rules! selector {
    ($ip:literal) => {
        concat!(
            "($1::text IS NULL OR client_ip = ",
            $ip,
            ") AND ($2::timestamptz IS NULL OR created_at >= $2) \
             AND ($3::timestamptz IS NULL OR created_at < $3) \
             AND ($4::text[] IS NULL OR host_code = ANY($4::text[]))"
        )
    };
}

macro_rules! erase_sql {
    ($table:literal, $ip:literal) => {
        concat!(
            "DELETE FROM ",
            $table,
            " WHERE ctid IN (SELECT ctid FROM ",
            $table,
            " WHERE ",
            selector!($ip),
            " LIMIT $5)"
        )
    };
}

macro_rules! count_sql {
    ($table:literal, $ip:literal) => {
        concat!("SELECT count(*) AS n FROM ", $table, " WHERE ", selector!($ip))
    };
}

impl ErasableTable {
    pub const ALL: [Self; 3] = [Self::AttackLogs, Self::SecurityEvents, Self::SemanticObservations];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AttackLogs => "attack_logs",
            Self::SecurityEvents => "security_events",
            Self::SemanticObservations => "semantic_observations",
        }
    }

    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.name() == value)
    }

    // `attack_logs.client_ip` is `INET`; the others hold the canonical text.
    const fn erase_sql(self) -> &'static str {
        match self {
            Self::AttackLogs => erase_sql!("attack_logs", "$1::inet"),
            Self::SecurityEvents => erase_sql!("security_events", "$1"),
            Self::SemanticObservations => erase_sql!("semantic_observations", "$1"),
        }
    }

    const fn count_sql(self) -> &'static str {
        match self {
            Self::AttackLogs => count_sql!("attack_logs", "$1::inet"),
            Self::SecurityEvents => count_sql!("security_events", "$1"),
            Self::SemanticObservations => count_sql!("semantic_observations", "$1"),
        }
    }
}

/// What an erasure deletes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EraseSelector {
    /// A canonical client address, or `None` for any.
    pub client_ip: Option<String>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    /// The sites, or `None` for every site.
    pub host_codes: Option<Vec<String>>,
}

/// The outcome for one table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ErasedTable {
    pub table: &'static str,
    /// Rows deleted; for a dry run, the rows that would be.
    pub deleted_rows: i64,
    /// Rows still matching after the delete; 0 is a verified erasure.
    pub remaining_rows: i64,
}

/// Who asked for an erasure, for the ledger.
#[derive(Debug, Clone, Copy)]
pub struct EraseRequester<'a> {
    pub username: &'a str,
    pub approval_id: Option<Uuid>,
}

/// One ledger row.
#[derive(Debug, Clone, Serialize)]
pub struct DataDeletion {
    pub id: i64,
    pub reason: String,
    pub table_name: String,
    pub host_codes: Option<Vec<String>>,
    pub client_ip_sha256: Option<String>,
    pub time_from: Option<DateTime<Utc>>,
    pub time_to: Option<DateTime<Utc>>,
    pub deleted_rows: i64,
    pub remaining_rows: i64,
    pub requested_by: Option<String>,
    pub approval_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
}

const INSERT_LEDGER: &str = "INSERT INTO data_deletions \
     (reason, table_name, host_codes, client_ip_sha256, time_from, time_to, \
      deleted_rows, remaining_rows, requested_by, approval_id) \
     VALUES ($1, $2, $3, CASE WHEN $4::text IS NULL THEN NULL \
             ELSE encode(sha256(convert_to($4::text, 'UTF8')), 'hex') END, \
             $5, $6, $7, $8, $9, $10)";

impl Database {
    async fn count_matching(&self, table: ErasableTable, sel: &EraseSelector) -> Result<i64, StorageError> {
        let row = sqlx::query(table.count_sql())
            .bind(sel.client_ip.as_deref())
            .bind(sel.from)
            .bind(sel.to)
            .bind(sel.host_codes.as_deref())
            .fetch_one(&self.pool)
            .await?;
        Ok(row.try_get("n")?)
    }

    /// The rows each table holds for `sel`, deleting nothing.
    pub async fn erase_preview(
        &self,
        tables: &[ErasableTable],
        sel: &EraseSelector,
    ) -> Result<Vec<ErasedTable>, StorageError> {
        let mut out = Vec::with_capacity(tables.len());
        for &table in tables {
            let n = self.count_matching(table, sel).await?;
            out.push(ErasedTable {
                table: table.name(),
                deleted_rows: n,
                remaining_rows: n,
            });
        }
        Ok(out)
    }

    /// Delete the rows of `sel` from each table, count what still matches,
    /// and write one ledger row per table.
    pub async fn erase(
        &self,
        tables: &[ErasableTable],
        sel: &EraseSelector,
        by: EraseRequester<'_>,
    ) -> Result<Vec<ErasedTable>, StorageError> {
        if sel.client_ip.is_none() && sel.from.is_none() && sel.to.is_none() {
            return Err(StorageError::InvalidInput(
                "an erasure names a client address, a time range or both".into(),
            ));
        }
        let mut out = Vec::with_capacity(tables.len());
        for &table in tables {
            let sql = table.erase_sql();
            let pool = &self.pool;
            let deleted = prune_in_batches(table.name(), DEFAULT_DELETE_BATCH_SIZE, |limit| async move {
                let result = sqlx::query(sql)
                    .bind(sel.client_ip.as_deref())
                    .bind(sel.from)
                    .bind(sel.to)
                    .bind(sel.host_codes.as_deref())
                    .bind(limit)
                    .execute(pool)
                    .await?;
                Ok(result.rows_affected())
            })
            .await?;
            let remaining = self.count_matching(table, sel).await?;
            let deleted = i64::try_from(deleted).unwrap_or(i64::MAX);
            sqlx::query(INSERT_LEDGER)
                .bind("request")
                .bind(table.name())
                .bind(sel.host_codes.as_deref())
                .bind(sel.client_ip.as_deref())
                .bind(sel.from)
                .bind(sel.to)
                .bind(deleted)
                .bind(remaining)
                .bind(by.username)
                .bind(by.approval_id)
                .execute(&self.pool)
                .await?;
            out.push(ErasedTable {
                table: table.name(),
                deleted_rows: deleted,
                remaining_rows: remaining,
            });
        }
        Ok(out)
    }

    /// Record a retention sweep of `table` up to `cutoff`.
    pub(crate) async fn record_retention_deletion(
        &self,
        table: RetentionTable,
        cutoff: DateTime<Utc>,
        deleted: u64,
    ) -> Result<(), StorageError> {
        let remaining: i64 = sqlx::query(table.remaining_sql())
            .bind(cutoff)
            .fetch_one(&self.pool)
            .await?
            .try_get("n")?;
        sqlx::query(INSERT_LEDGER)
            .bind("retention")
            .bind(table.name())
            .bind(None::<Vec<String>>)
            .bind(None::<String>)
            .bind(None::<DateTime<Utc>>)
            .bind(cutoff)
            .bind(i64::try_from(deleted).unwrap_or(i64::MAX))
            .bind(remaining)
            .bind("retention")
            .bind(None::<Uuid>)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// The newest ledger rows, at most `limit`. With `sites`, only erasures
    /// confined to those sites (a retention sweep covers every site).
    pub async fn list_data_deletions(
        &self,
        sites: Option<&[String]>,
        limit: i64,
    ) -> Result<Vec<DataDeletion>, StorageError> {
        let rows = sqlx::query(
            "SELECT id, reason, table_name, host_codes, client_ip_sha256, time_from, time_to, \
                    deleted_rows, remaining_rows, requested_by, approval_id, created_at \
             FROM data_deletions \
             WHERE $1::text[] IS NULL OR (host_codes IS NOT NULL AND host_codes <@ $1::text[]) \
             ORDER BY created_at DESC, id DESC LIMIT $2",
        )
        .bind(sites)
        .bind(limit.clamp(1, 1000))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|row| {
                Ok(DataDeletion {
                    id: row.try_get("id")?,
                    reason: row.try_get("reason")?,
                    table_name: row.try_get("table_name")?,
                    host_codes: row.try_get("host_codes")?,
                    client_ip_sha256: row
                        .try_get::<Option<String>, _>("client_ip_sha256")?
                        .map(|s| s.trim().to_owned()),
                    time_from: row.try_get("time_from")?,
                    time_to: row.try_get("time_to")?,
                    deleted_rows: row.try_get("deleted_rows")?,
                    remaining_rows: row.try_get("remaining_rows")?,
                    requested_by: row.try_get("requested_by")?,
                    approval_id: row.try_get("approval_id")?,
                    created_at: row.try_get("created_at")?,
                })
            })
            .collect()
    }
}

/// Monotonic erasure watermark summarizing `data_deletions` so backups and
/// restores can verify no previously erased records reappear from older snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErasureWatermark {
    pub latest_deletion_id: Option<i64>,
    pub latest_deleted_at: Option<DateTime<Utc>>,
    pub total_deletions: i64,
    pub ledger_sha256: String,
}

/// Exportable erasure ledger snapshot for cross-backup replay verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErasureLedgerExport {
    pub exported_at: DateTime<Utc>,
    pub watermark: ErasureWatermark,
    pub entries: Vec<ErasureLedgerEntry>,
}

/// One serializable deletion ledger row used to replay post-snapshot erasures.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErasureLedgerEntry {
    pub id: i64,
    pub reason: String,
    pub table_name: String,
    pub host_codes: Option<Vec<String>>,
    pub client_ip_sha256: Option<String>,
    pub time_from: Option<DateTime<Utc>>,
    pub time_to: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Result of replaying an external erasure ledger after restoring a snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErasureReplaySummary {
    pub entries_checked: usize,
    pub entries_replayed: usize,
    pub rows_deleted: i64,
    pub unreplayable_ip_only: usize,
}

impl Database {
    /// Export every deletion ledger row in deterministic ascending `id` order
    /// using keyset cursor pagination (`<= 1000` rows per page) so large
    /// ledgers (999, 1000, 1001, 10001+ rows) are never silently truncated.
    pub async fn list_all_data_deletions_ascending(&self) -> Result<Vec<DataDeletion>, StorageError> {
        const PAGE_SIZE: i64 = 1000;
        let mut all = Vec::new();
        let mut last_id: i64 = 0;
        loop {
            let rows = sqlx::query(
                "SELECT id, reason, table_name, host_codes, client_ip_sha256, time_from, time_to, \
                        deleted_rows, remaining_rows, requested_by, approval_id, created_at \
                 FROM data_deletions \
                 WHERE id > $1 \
                 ORDER BY id ASC LIMIT $2",
            )
            .bind(last_id)
            .bind(PAGE_SIZE)
            .fetch_all(&self.pool)
            .await?;
            let fetched = rows.len();
            for row in rows {
                let id: i64 = row.try_get("id")?;
                last_id = last_id.max(id);
                all.push(DataDeletion {
                    id,
                    reason: row.try_get("reason")?,
                    table_name: row.try_get("table_name")?,
                    host_codes: row.try_get("host_codes")?,
                    client_ip_sha256: row
                        .try_get::<Option<String>, _>("client_ip_sha256")?
                        .map(|s| s.trim().to_owned()),
                    time_from: row.try_get("time_from")?,
                    time_to: row.try_get("time_to")?,
                    deleted_rows: row.try_get("deleted_rows")?,
                    remaining_rows: row.try_get("remaining_rows")?,
                    requested_by: row.try_get("requested_by")?,
                    approval_id: row.try_get("approval_id")?,
                    created_at: row.try_get("created_at")?,
                });
            }
            if i64::try_from(fetched).unwrap_or(0) < PAGE_SIZE {
                break;
            }
        }
        Ok(all)
    }

    /// Compute the current monotonic erasure watermark over every row in
    /// `data_deletions` (keyset-paginated, never truncated at 1,000 rows).
    pub async fn erasure_watermark(&self) -> Result<ErasureWatermark, StorageError> {
        let rows = self.list_all_data_deletions_ascending().await?;
        let mut canonical = String::new();
        let mut latest_id: Option<i64> = None;
        let mut latest_at: Option<DateTime<Utc>> = None;
        for row in &rows {
            use std::fmt::Write as _;
            latest_id = Some(latest_id.map_or(row.id, |cur| cur.max(row.id)));
            latest_at = Some(latest_at.map_or(row.created_at, |cur| cur.max(row.created_at)));
            let _ = writeln!(
                canonical,
                "{}|{}|{}|{}|{}|{}",
                row.id,
                row.table_name,
                row.reason,
                row.client_ip_sha256.as_deref().unwrap_or(""),
                row.time_from.map_or(0, |t| t.timestamp_micros()),
                row.time_to.map_or(0, |t| t.timestamp_micros()),
            );
        }
        Ok(ErasureWatermark {
            latest_deletion_id: latest_id,
            latest_deleted_at: latest_at,
            total_deletions: i64::try_from(rows.len()).unwrap_or(i64::MAX),
            ledger_sha256: waf_common::rate_limit::api_key_digest(&canonical),
        })
    }

    /// Export the complete erasure ledger and its monotonic watermark using
    /// keyset cursor pagination from a single ascending pass.
    pub async fn export_erasure_ledger(&self) -> Result<ErasureLedgerExport, StorageError> {
        let rows = self.list_all_data_deletions_ascending().await?;
        let mut canonical = String::new();
        let mut latest_id: Option<i64> = None;
        let mut latest_at: Option<DateTime<Utc>> = None;
        let mut entries = Vec::with_capacity(rows.len());
        for row in rows {
            use std::fmt::Write as _;
            latest_id = Some(latest_id.map_or(row.id, |cur| cur.max(row.id)));
            latest_at = Some(latest_at.map_or(row.created_at, |cur| cur.max(row.created_at)));
            let _ = writeln!(
                canonical,
                "{}|{}|{}|{}|{}|{}",
                row.id,
                row.table_name,
                row.reason,
                row.client_ip_sha256.as_deref().unwrap_or(""),
                row.time_from.map_or(0, |t| t.timestamp_micros()),
                row.time_to.map_or(0, |t| t.timestamp_micros()),
            );
            entries.push(ErasureLedgerEntry {
                id: row.id,
                reason: row.reason,
                table_name: row.table_name,
                host_codes: row.host_codes,
                client_ip_sha256: row.client_ip_sha256,
                time_from: row.time_from,
                time_to: row.time_to,
                created_at: row.created_at,
            });
        }
        let watermark = ErasureWatermark {
            latest_deletion_id: latest_id,
            latest_deleted_at: latest_at,
            total_deletions: i64::try_from(entries.len()).unwrap_or(i64::MAX),
            ledger_sha256: waf_common::rate_limit::api_key_digest(&canonical),
        };
        Ok(ErasureLedgerExport {
            exported_at: Utc::now(),
            watermark,
            entries,
        })
    }

    /// Replay every deletion entry in `ledger` that occurred after the restored
    /// database's latest deletion watermark so erased data never resurfaces.
    pub async fn replay_erasure_ledger(
        &self,
        ledger: &ErasureLedgerExport,
    ) -> Result<ErasureReplaySummary, StorageError> {
        let current = self.erasure_watermark().await?;
        let current_max_id = current.latest_deletion_id.unwrap_or(0);
        let mut summary = ErasureReplaySummary {
            entries_checked: ledger.entries.len(),
            entries_replayed: 0,
            rows_deleted: 0,
            unreplayable_ip_only: 0,
        };
        for entry in &ledger.entries {
            if entry.id <= current_max_id {
                continue;
            }
            let Some(table) = ErasableTable::parse(&entry.table_name) else {
                continue;
            };
            // Entries keyed strictly by hashed client IP (with no time range)
            // cannot invert SHA-256 directly; when a time/host selector exists
            // or SHA-256 matches `encode(digest(client_ip::text, 'sha256'), 'hex')`,
            // delete matching rows directly via pgcrypto/sha256 match or selector.
            if let Some(ip_hash) = &entry.client_ip_sha256 {
                let sql = match table {
                    ErasableTable::AttackLogs => {
                        "DELETE FROM attack_logs \
                         WHERE encode(sha256(convert_to(host(client_ip), 'UTF8')), 'hex') = $1 \
                           AND ($2::timestamptz IS NULL OR created_at >= $2) \
                           AND ($3::timestamptz IS NULL OR created_at < $3) \
                           AND ($4::text[] IS NULL OR host_code = ANY($4::text[]))"
                    }
                    ErasableTable::SecurityEvents => {
                        "DELETE FROM security_events \
                         WHERE encode(sha256(convert_to(client_ip, 'UTF8')), 'hex') = $1 \
                           AND ($2::timestamptz IS NULL OR created_at >= $2) \
                           AND ($3::timestamptz IS NULL OR created_at < $3) \
                           AND ($4::text[] IS NULL OR host_code = ANY($4::text[]))"
                    }
                    ErasableTable::SemanticObservations => {
                        "DELETE FROM semantic_observations \
                         WHERE encode(sha256(convert_to(client_ip, 'UTF8')), 'hex') = $1 \
                           AND ($2::timestamptz IS NULL OR created_at >= $2) \
                           AND ($3::timestamptz IS NULL OR created_at < $3) \
                           AND ($4::text[] IS NULL OR host_code = ANY($4::text[]))"
                    }
                };
                let res = sqlx::query(sql)
                    .bind(ip_hash.trim())
                    .bind(entry.time_from)
                    .bind(entry.time_to)
                    .bind(entry.host_codes.as_deref())
                    .execute(&self.pool)
                    .await?;
                summary.rows_deleted += i64::try_from(res.rows_affected()).unwrap_or(i64::MAX);
                summary.entries_replayed += 1;
            } else if entry.time_from.is_some() || entry.time_to.is_some() {
                let sql = table.erase_sql();
                let pool = &self.pool;
                let from = entry.time_from;
                let to = entry.time_to;
                let hosts = entry.host_codes.as_deref();
                let deleted = prune_in_batches(table.name(), DEFAULT_DELETE_BATCH_SIZE, |limit| async move {
                    let result = sqlx::query(sql)
                        .bind(None::<&str>)
                        .bind(from)
                        .bind(to)
                        .bind(hosts)
                        .bind(limit)
                        .execute(pool)
                        .await?;
                    Ok(result.rows_affected())
                })
                .await?;
                summary.rows_deleted += i64::try_from(deleted).unwrap_or(i64::MAX);
                summary.entries_replayed += 1;
            } else {
                summary.unreplayable_ip_only += 1;
            }
        }
        Ok(summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statements_name_their_table_and_bind_the_same_selector() {
        for table in ErasableTable::ALL {
            assert_eq!(ErasableTable::parse(table.name()), Some(table));
            for sql in [table.erase_sql(), table.count_sql()] {
                assert!(sql.contains(&format!("FROM {} WHERE", table.name())), "{sql}");
                assert!(sql.contains("host_code = ANY($4::text[])"), "{sql}");
            }
            assert!(table.erase_sql().contains("LIMIT $5"));
        }
        assert!(ErasableTable::AttackLogs.erase_sql().contains("client_ip = $1::inet"));
        assert_eq!(
            ErasableTable::parse("audit_log"),
            None,
            "the audit trail is not erasable"
        );
    }
}
