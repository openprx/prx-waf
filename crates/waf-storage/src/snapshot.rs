//! Logical snapshots of the database, for `prx-waf backup` and `restore` (C05).
//!
//! A snapshot is every table of the schema the WAF runs in, read in one
//! `REPEATABLE READ` transaction, so every table is read at the same instant
//! and the copy is consistent without stopping the WAF. Rows travel as JSON
//! (`to_jsonb`) and are loaded back with `jsonb_populate_recordset`, which
//! parses every column with the column's own input function: no type is
//! special-cased, and a table added by a later migration is covered without a
//! change here.
//!
//! The tables are found from the catalogue, not from a list, and every name
//! is checked against [`valid_identifier`] before it is quoted into SQL.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::migrate::Migrator;
// Every dynamic statement below is built only from identifiers that passed
// `quoted` (a lower-case name checked character by character) and integers.
pub use sqlx::PgPool;
use sqlx::{AssertSqlSafe, Postgres, Row, Transaction};

use crate::error::StorageError;

/// The migrations this binary carries; what `Database::migrate` runs.
pub static MIGRATOR: Migrator = sqlx::migrate!("../../migrations");

/// The table sqlx records applied migrations in. Never part of a snapshot:
/// the schema of a restored database is made by the migrations themselves.
const MIGRATIONS_TABLE: &str = "_sqlx_migrations";

/// Request and event data: large, kept for a retention window, and what
/// `--include-events` adds to a backup.
const EVENT_TABLES: [&str; 10] = [
    "attack_logs",
    "security_events",
    "security_event_labels",
    "request_stats",
    "crowdsec_events",
    "crowdsec_decisions",
    "notification_log",
    "semantic_observations",
    "semantic_observation_labels",
    "api_endpoint_inventory",
];

/// Sign-in sessions. Never backed up: a restored database starts with every
/// session ended.
const SESSION_TABLES: [&str; 1] = ["refresh_tokens"];

/// One migration: its version and the SHA-384 checksum of its SQL, hex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaMigration {
    pub version: i64,
    pub checksum: String,
}

/// What a table holds, for deciding whether a backup carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TableClass {
    /// Configuration and accountability records (sites, rules, users,
    /// certificates, approvals, the audit log...): always backed up.
    Config,
    /// Request and event data: backed up on request.
    Events,
    /// Sign-in sessions: never backed up.
    Sessions,
}

/// The class of a table. A table this list does not know is configuration,
/// so a new table is backed up rather than lost.
#[must_use]
pub fn table_class(name: &str) -> TableClass {
    if EVENT_TABLES.contains(&name) {
        TableClass::Events
    } else if SESSION_TABLES.contains(&name) {
        TableClass::Sessions
    } else {
        TableClass::Config
    }
}

/// A table of the schema: its name, the columns a row is written with
/// (generated columns left out), and the tables its foreign keys point at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableInfo {
    pub name: String,
    pub columns: Vec<String>,
    pub references: BTreeSet<String>,
}

/// A lower-case SQL identifier, the only kind the schema uses. Anything else
/// is refused rather than quoted.
#[must_use]
pub fn valid_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase() || c == '_')
        && name.len() <= 63
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn quoted(name: &str) -> Result<String, StorageError> {
    if valid_identifier(name) {
        Ok(format!("\"{name}\""))
    } else {
        Err(StorageError::InvalidInput(format!(
            "'{name}' is not a table or column name this tool handles"
        )))
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// The migrations this binary carries, in order.
#[must_use]
pub fn embedded_migrations() -> Vec<SchemaMigration> {
    MIGRATOR
        .iter()
        .filter(|m| m.migration_type.is_up_migration())
        .map(|m| SchemaMigration {
            version: m.version,
            checksum: hex(&m.checksum),
        })
        .collect()
}

/// The migrations applied to the database, in order; `None` when the
/// database has never been migrated.
pub async fn applied_migrations(pool: &PgPool) -> Result<Option<Vec<SchemaMigration>>, StorageError> {
    let present: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
        .bind(MIGRATIONS_TABLE)
        .fetch_one(pool)
        .await?;
    if !present {
        return Ok(None);
    }
    let rows: Vec<(i64, Vec<u8>)> =
        sqlx::query_as("SELECT version, checksum FROM _sqlx_migrations WHERE success ORDER BY version")
            .fetch_all(pool)
            .await?;
    Ok(Some(
        rows.into_iter()
            .map(|(version, checksum)| SchemaMigration {
                version,
                checksum: hex(&checksum),
            })
            .collect(),
    ))
}

/// Run the migrations of this binary up to and including `version`.
pub async fn migrate_to(pool: &PgPool, version: i64) -> Result<(), StorageError> {
    MIGRATOR.run_to(version, pool).await?;
    Ok(())
}

/// Run every migration of this binary.
pub async fn migrate_all(pool: &PgPool) -> Result<(), StorageError> {
    MIGRATOR.run(pool).await?;
    Ok(())
}

/// Drop and recreate the `public` schema so a controlled upgrade rollback can
/// rebuild the exact pre-upgrade migration schema before loading the backup.
pub async fn reset_public_schema(pool: &PgPool) -> Result<(), StorageError> {
    let mut tx = pool.begin().await?;
    sqlx::query("DROP SCHEMA public CASCADE").execute(&mut *tx).await?;
    sqlx::query("CREATE SCHEMA public").execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

/// The tables of the current schema, parents before the tables that refer to
/// them. Partitions are read through their parent.
async fn schema_tables(tx: &mut Transaction<'static, Postgres>) -> Result<Vec<TableInfo>, StorageError> {
    let columns: Vec<(String, String)> = sqlx::query_as(
        "SELECT c.relname::text, a.attname::text
         FROM pg_class c
         JOIN pg_namespace n ON n.oid = c.relnamespace
         JOIN pg_attribute a ON a.attrelid = c.oid
         WHERE n.nspname = current_schema()
           AND c.relkind IN ('r', 'p') AND NOT c.relispartition
           AND c.relname <> $1
           AND a.attnum > 0 AND NOT a.attisdropped AND a.attgenerated = ''
         ORDER BY c.relname, a.attnum",
    )
    .bind(MIGRATIONS_TABLE)
    .fetch_all(&mut **tx)
    .await?;
    let references: Vec<(String, String)> = sqlx::query_as(
        "SELECT src.relname::text, dst.relname::text
         FROM pg_constraint k
         JOIN pg_class src ON src.oid = k.conrelid
         JOIN pg_class dst ON dst.oid = k.confrelid
         JOIN pg_namespace n ON n.oid = src.relnamespace
         WHERE k.contype = 'f' AND n.nspname = current_schema()",
    )
    .fetch_all(&mut **tx)
    .await?;

    let mut tables: BTreeMap<String, TableInfo> = BTreeMap::new();
    for (table, column) in columns {
        quoted(&table)?;
        quoted(&column)?;
        tables
            .entry(table.clone())
            .or_insert_with(|| TableInfo {
                name: table,
                columns: Vec::new(),
                references: BTreeSet::new(),
            })
            .columns
            .push(column);
    }
    for (from, to) in references {
        if from != to
            && tables.contains_key(&to)
            && let Some(table) = tables.get_mut(&from)
        {
            table.references.insert(to);
        }
    }
    dependency_order(tables.into_values().collect())
}

/// Sort tables so every table comes after the tables it refers to; ties in
/// name order. A cycle of foreign keys is refused: no insert order satisfies
/// it.
pub fn dependency_order(tables: Vec<TableInfo>) -> Result<Vec<TableInfo>, StorageError> {
    let mut pending: BTreeMap<String, TableInfo> = tables.into_iter().map(|t| (t.name.clone(), t)).collect();
    let mut ordered = Vec::with_capacity(pending.len());
    while !pending.is_empty() {
        let ready: Vec<String> = pending
            .values()
            .filter(|t| t.references.iter().all(|r| r == &t.name || !pending.contains_key(r)))
            .map(|t| t.name.clone())
            .collect();
        if ready.is_empty() {
            let names: Vec<&str> = pending.keys().map(String::as_str).collect();
            return Err(StorageError::InvalidInput(format!(
                "the foreign keys of {} form a cycle",
                names.join(", ")
            )));
        }
        for name in ready {
            if let Some(table) = pending.remove(&name) {
                ordered.push(table);
            }
        }
    }
    Ok(ordered)
}

/// When and of what a snapshot was taken.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotInfo {
    /// The database clock when the snapshot transaction started: the
    /// recovery point. Nothing written after it is in the snapshot.
    pub taken_at: DateTime<Utc>,
    /// `pg_database_size` at that moment.
    pub database_bytes: i64,
    /// `server_version` of the PostgreSQL the snapshot came from.
    pub server_version: String,
}

/// A read-only transaction every table of a snapshot is read in.
pub struct SnapshotReader {
    tx: Transaction<'static, Postgres>,
    tables: Vec<TableInfo>,
}

impl SnapshotReader {
    /// Start the snapshot: from here on every read sees the database as it
    /// was at this instant.
    pub async fn begin(pool: &PgPool) -> Result<(Self, SnapshotInfo), StorageError> {
        let mut tx = pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await?;
        let row = sqlx::query(
            "SELECT transaction_timestamp() AS taken_at, pg_database_size(current_database()) AS bytes, \
             current_setting('server_version') AS version",
        )
        .fetch_one(&mut *tx)
        .await?;
        let info = SnapshotInfo {
            taken_at: row.try_get("taken_at")?,
            database_bytes: row.try_get("bytes")?,
            server_version: row.try_get("version")?,
        };
        let tables = schema_tables(&mut tx).await?;
        Ok((Self { tx, tables }, info))
    }

    /// The tables of the schema, parents first.
    #[must_use]
    pub fn tables(&self) -> &[TableInfo] {
        &self.tables
    }

    /// Start reading the rows of `table`; [`Self::fetch`] returns them.
    pub async fn open(&mut self, table: &str) -> Result<(), StorageError> {
        let sql = format!(
            "DECLARE snapshot_rows NO SCROLL CURSOR FOR SELECT to_jsonb(t)::text FROM {} t",
            quoted(table)?
        );
        sqlx::query(AssertSqlSafe(sql)).execute(&mut *self.tx).await?;
        Ok(())
    }

    /// Up to `limit` rows of the open table, each one JSON object; empty
    /// when the table is done.
    pub async fn fetch(&mut self, limit: u32) -> Result<Vec<String>, StorageError> {
        let sql = format!("FETCH FORWARD {} FROM snapshot_rows", limit.max(1));
        Ok(sqlx::query_scalar(AssertSqlSafe(sql)).fetch_all(&mut *self.tx).await?)
    }

    /// Stop reading the open table.
    pub async fn close(&mut self) -> Result<(), StorageError> {
        sqlx::query("CLOSE snapshot_rows").execute(&mut *self.tx).await?;
        Ok(())
    }

    /// End the snapshot. It changed nothing.
    pub async fn finish(self) -> Result<(), StorageError> {
        self.tx.commit().await?;
        Ok(())
    }
}

/// The names of the tables in the current schema (the migrations table
/// excluded): empty for a database nothing has been created in.
pub async fn table_names(pool: &PgPool) -> Result<Vec<String>, StorageError> {
    Ok(sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = current_schema() AND c.relkind IN ('r', 'p') AND c.relname <> $1
         ORDER BY 1",
    )
    .bind(MIGRATIONS_TABLE)
    .fetch_all(pool)
    .await?)
}

/// One transaction a restore writes every table in: either the whole
/// snapshot is in the database afterwards, or nothing changed.
pub struct RestoreSession {
    tx: Transaction<'static, Postgres>,
    tables: Vec<TableInfo>,
}

impl RestoreSession {
    pub async fn begin(pool: &PgPool) -> Result<Self, StorageError> {
        let mut tx = pool.begin().await?;
        let tables = schema_tables(&mut tx).await?;
        Ok(Self { tx, tables })
    }

    /// The tables of the target schema, parents first.
    #[must_use]
    pub fn tables(&self) -> &[TableInfo] {
        &self.tables
    }

    /// Delete every row of `names`, children before parents. `DELETE`, not
    /// `TRUNCATE`: a table outside `names` that refers to one of them keeps
    /// its rows, with its foreign key's own `ON DELETE` action applied.
    pub async fn empty(&mut self, names: &BTreeSet<String>) -> Result<u64, StorageError> {
        let mut deleted = 0;
        let order: Vec<String> = self
            .tables
            .iter()
            .rev()
            .filter(|t| names.contains(&t.name))
            .map(|t| t.name.clone())
            .collect();
        for name in order {
            let sql = format!("DELETE FROM {}", quoted(&name)?);
            deleted += sqlx::query(AssertSqlSafe(sql))
                .execute(&mut *self.tx)
                .await?
                .rows_affected();
        }
        Ok(deleted)
    }

    /// Insert rows (a JSON array of objects, as [`SnapshotReader::fetch`]
    /// returned them) into `table`. Fields the table has no column for are
    /// ignored; a column the rows lack gets NULL.
    pub async fn insert(&mut self, table: &str, rows_json: &str) -> Result<u64, StorageError> {
        let info = self.tables.iter().find(|t| t.name == table).ok_or_else(|| {
            StorageError::InvalidInput(format!("table '{table}' does not exist in the target database"))
        })?;
        let columns = info
            .columns
            .iter()
            .map(|c| quoted(c))
            .collect::<Result<Vec<_>, _>>()?
            .join(", ");
        let name = quoted(table)?;
        let sql = format!(
            "INSERT INTO {name} ({columns}) OVERRIDING SYSTEM VALUE \
             SELECT {columns} FROM jsonb_populate_recordset(NULL::{name}, $1::jsonb)"
        );
        Ok(sqlx::query(AssertSqlSafe(sql))
            .bind(rows_json)
            .execute(&mut *self.tx)
            .await?
            .rows_affected())
    }

    /// Move every sequence a column of `names` draws from past the highest
    /// value restored, so the next insert does not collide with a restored
    /// row.
    pub async fn reset_sequences(&mut self, names: &BTreeSet<String>) -> Result<(), StorageError> {
        let serials: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT c.relname::text, a.attname::text,
                    pg_get_serial_sequence(format('%I.%I', n.nspname, c.relname), a.attname)
             FROM pg_class c
             JOIN pg_namespace n ON n.oid = c.relnamespace
             JOIN pg_attribute a ON a.attrelid = c.oid
             WHERE n.nspname = current_schema() AND c.relkind IN ('r', 'p')
               AND a.attnum > 0 AND NOT a.attisdropped
               AND pg_get_serial_sequence(format('%I.%I', n.nspname, c.relname), a.attname) IS NOT NULL",
        )
        .fetch_all(&mut *self.tx)
        .await?;
        for (table, column, sequence) in serials {
            if !names.contains(&table) {
                continue;
            }
            let (table, column) = (quoted(&table)?, quoted(&column)?);
            let sql = format!(
                "SELECT setval($1::regclass, COALESCE((SELECT MAX({column}) FROM {table}), 1), \
                 (SELECT MAX({column}) IS NOT NULL FROM {table}))"
            );
            sqlx::query(AssertSqlSafe(sql))
                .bind(sequence)
                .execute(&mut *self.tx)
                .await?;
        }
        Ok(())
    }

    pub async fn commit(self) -> Result<(), StorageError> {
        self.tx.commit().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;

    fn table(name: &str, references: &[&str]) -> TableInfo {
        TableInfo {
            name: name.to_owned(),
            columns: vec!["id".to_owned()],
            references: references.iter().map(|r| (*r).to_owned()).collect(),
        }
    }

    fn names(tables: &[TableInfo]) -> Vec<&str> {
        tables.iter().map(|t| t.name.as_str()).collect()
    }

    #[test]
    fn parents_come_before_the_tables_that_refer_to_them() {
        let ordered = dependency_order(vec![
            table("approvals", &["admin_users"]),
            table("team_members", &["teams", "admin_users"]),
            table("teams", &[]),
            table("admin_users", &[]),
            table("hosts", &[]),
            table("rule_overrides", &["hosts", "gone", "rule_overrides"]),
        ])
        .unwrap();
        assert_eq!(
            names(&ordered),
            [
                "admin_users",
                "hosts",
                "teams",
                "approvals",
                "rule_overrides",
                "team_members"
            ]
        );
    }

    #[test]
    fn a_cycle_of_foreign_keys_is_refused() {
        let err = dependency_order(vec![table("a", &["b"]), table("b", &["a"]), table("c", &[])]).unwrap_err();
        assert!(err.to_string().contains("a, b"), "{err}");
    }

    #[test]
    fn only_plain_lower_case_identifiers_are_quoted() {
        for good in ["hosts", "_sqlx_migrations", "api_policy_versions", "t1"] {
            assert!(valid_identifier(good), "{good}");
        }
        for bad in ["", "Hosts", "1t", "a-b", "a\"b", "a b", &"x".repeat(64)] {
            assert!(!valid_identifier(bad), "{bad}");
            assert!(quoted(bad).is_err());
        }
    }

    #[test]
    fn unknown_tables_are_configuration_and_sessions_are_never_kept() {
        assert_eq!(table_class("hosts"), TableClass::Config);
        assert_eq!(table_class("a_table_added_later"), TableClass::Config);
        assert_eq!(table_class("audit_log"), TableClass::Config);
        assert_eq!(table_class("attack_logs"), TableClass::Events);
        assert_eq!(table_class("refresh_tokens"), TableClass::Sessions);
    }

    #[test]
    fn the_embedded_migrations_are_ordered_and_checksummed() {
        let migrations = embedded_migrations();
        assert!(migrations.len() >= 27);
        assert!(migrations.windows(2).all(|w| w[0].version < w[1].version));
        assert!(migrations.iter().all(|m| m.checksum.len() == 96));
    }
}
