//! Event export (B09): pages of one event table over a time range, in
//! `(created_at, id)` order, as NDJSON or CSV.
//!
//! Pagination is a keyset cursor, the `created_at` and `id` of the last row a
//! page returned, so a page costs an index range scan whatever its position
//! and rows written while an export runs never shift a later page. Each page
//! is fetched in bounded chunks by separate statements; no transaction or
//! server-side cursor stays open while the client reads.

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::Value;
use sqlx::Row;

use crate::db::Database;
use crate::error::StorageError;

/// An event table that can be exported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportKind {
    /// `attack_logs`: blocked and logged requests.
    AttackLogs,
    /// `security_events`: rule detections.
    SecurityEvents,
    /// `semantic_observations`: Lane 2 observations.
    SemanticObservations,
    /// `audit_log`: mutating admin API calls.
    AuditLog,
}

/// One page statement. `$1`/`$2` the time range (`from` inclusive, `to`
/// exclusive), `$3`/`$4` the cursor (both `NULL` for the first page), `$5` the
/// row limit, `$6` the sites the caller may see (`NULL`: every site). Table
/// and id type are literals per arm; every exported table has `host_code`.
macro_rules! export_sql {
    ($table:literal, $id_type:literal) => {
        concat!(
            "SELECT t.created_at, t.id::text AS id, to_jsonb(t) AS row FROM ",
            $table,
            " t WHERE t.created_at >= $1 AND t.created_at < $2 \
             AND ($3::timestamptz IS NULL OR (t.created_at, t.id) > ($3::timestamptz, $4::text::",
            $id_type,
            ")) AND ($6::text[] IS NULL OR t.host_code = ANY($6::text[])) \
             ORDER BY t.created_at, t.id LIMIT $5"
        )
    };
}

impl ExportKind {
    /// Every exportable table.
    pub const ALL: [Self; 4] = [
        Self::AttackLogs,
        Self::SecurityEvents,
        Self::SemanticObservations,
        Self::AuditLog,
    ];

    /// The table name, which is also the `type` the API takes.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AttackLogs => "attack_logs",
            Self::SecurityEvents => "security_events",
            Self::SemanticObservations => "semantic_observations",
            Self::AuditLog => "audit_log",
        }
    }

    /// Parse the API's `type`.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.name() == value)
    }

    const fn page_sql(self) -> &'static str {
        match self {
            Self::AttackLogs => export_sql!("attack_logs", "uuid"),
            Self::SecurityEvents => export_sql!("security_events", "uuid"),
            Self::SemanticObservations => export_sql!("semantic_observations", "uuid"),
            Self::AuditLog => export_sql!("audit_log", "bigint"),
        }
    }

    /// Whether `id` is an id of this table (a UUID, or a positive integer for
    /// `audit_log`).
    fn accepts_id(self, id: &str) -> bool {
        match self {
            Self::AuditLog => id.parse::<i64>().is_ok_and(|n| n > 0),
            Self::AttackLogs | Self::SecurityEvents | Self::SemanticObservations => uuid::Uuid::parse_str(id).is_ok(),
        }
    }
}

/// Where the next page starts: after the row with this `created_at` and `id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportCursor {
    /// `created_at` of the last row returned.
    pub created_at: DateTime<Utc>,
    /// `id` of the last row returned.
    pub id: String,
}

impl ExportCursor {
    /// Parse `<created_at RFC 3339>,<id>`. A `+` that arrived as a space (an
    /// unencoded query string) is put back.
    pub fn parse(kind: ExportKind, value: &str) -> Result<Self, String> {
        let (time, id) = value
            .rsplit_once(',')
            .ok_or_else(|| "after must be '<created_at>,<id>'".to_string())?;
        let created_at = DateTime::parse_from_rfc3339(&time.trim().replace(' ', "+"))
            .map_err(|e| format!("after: created_at is not RFC 3339: {e}"))?
            .with_timezone(&Utc);
        let id = id.trim();
        if !kind.accepts_id(id) {
            return Err(format!("after: '{id}' is not an id of {}", kind.name()));
        }
        Ok(Self {
            created_at,
            id: id.to_string(),
        })
    }
}

impl std::fmt::Display for ExportCursor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{},{}",
            self.created_at.to_rfc3339_opts(SecondsFormat::Micros, true),
            self.id
        )
    }
}

/// One exported row.
#[derive(Debug, Clone)]
pub struct ExportRow {
    /// The row's `created_at`.
    pub created_at: DateTime<Utc>,
    /// The row's `id`, as text.
    pub id: String,
    /// Every column, as `to_jsonb` renders the row.
    pub row: Value,
}

impl ExportRow {
    /// The cursor of the page that starts after this row.
    #[must_use]
    pub fn cursor(&self) -> ExportCursor {
        ExportCursor {
            created_at: self.created_at,
            id: self.id.clone(),
        }
    }
}

impl Database {
    /// One chunk of an export: at most `limit` rows of `kind` with `from <=
    /// created_at < to`, after `after`, in `(created_at, id)` order; only
    /// rows of `host_codes` when given.
    pub async fn export_page(
        &self,
        kind: ExportKind,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
        after: Option<&ExportCursor>,
        limit: i64,
        host_codes: Option<&[String]>,
    ) -> Result<Vec<ExportRow>, StorageError> {
        let rows = sqlx::query(kind.page_sql())
            .bind(from)
            .bind(to)
            .bind(after.map(|c| c.created_at))
            .bind(after.map(|c| c.id.as_str()))
            .bind(limit.max(1))
            .bind(host_codes)
            .fetch_all(&self.pool)
            .await?;
        rows.into_iter()
            .map(|row| {
                Ok(ExportRow {
                    created_at: row.try_get("created_at")?,
                    id: row.try_get("id")?,
                    row: row.try_get("row")?,
                })
            })
            .collect()
    }
}

/// The body format of an export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    /// One JSON object per line.
    Ndjson,
    /// RFC 4180 CSV with a header row.
    Csv,
}

impl ExportFormat {
    /// Parse the API's `format` (`ndjson`, the default, or `csv`).
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "ndjson" | "jsonl" => Some(Self::Ndjson),
            "csv" => Some(Self::Csv),
            _ => None,
        }
    }

    /// The `Content-Type` of the body.
    #[must_use]
    pub const fn content_type(self) -> &'static str {
        match self {
            Self::Ndjson => "application/x-ndjson",
            Self::Csv => "text/csv; charset=utf-8",
        }
    }

    /// The file extension for `Content-Disposition`.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Ndjson => "ndjson",
            Self::Csv => "csv",
        }
    }
}

/// One NDJSON line.
#[must_use]
pub fn ndjson_line(row: &Value) -> String {
    let mut line = row.to_string();
    line.push('\n');
    line
}

/// The CSV columns of a row: its keys, in the order `to_jsonb` keeps them
/// (which is the same for every row of one table).
#[must_use]
pub fn csv_columns(row: &Value) -> Vec<String> {
    row.as_object()
        .map(|object| object.keys().cloned().collect())
        .unwrap_or_default()
}

/// One CSV record, `\r\n`-terminated.
#[must_use]
pub fn csv_line<S: AsRef<str>>(fields: impl IntoIterator<Item = S>) -> String {
    let mut line = String::new();
    for (i, field) in fields.into_iter().enumerate() {
        if i > 0 {
            line.push(',');
        }
        line.push_str(&csv_escape(field.as_ref()));
    }
    line.push_str("\r\n");
    line
}

/// The CSV record of `row` under `columns`.
#[must_use]
pub fn csv_row(columns: &[String], row: &Value) -> String {
    csv_line(columns.iter().map(|column| csv_cell(row.get(column))))
}

/// A column value as CSV cell text: a string as itself (with a leading
/// formula character neutralised), `null` or a missing column empty, anything
/// else as its JSON text.
fn csv_cell(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => neutralise_formula(s),
        Some(other) => other.to_string(),
    }
}

/// A spreadsheet runs a cell starting with `=`, `+`, `-`, `@`, a tab or a
/// carriage return as a formula, and these cells carry request data an
/// attacker chose. A leading `'` makes the cell text.
fn neutralise_formula(s: &str) -> String {
    if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{s}")
    } else {
        s.to_string()
    }
}

/// Quote a field when it holds a separator, a quote or a line break.
fn csv_escape(field: &str) -> String {
    if field.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn kinds_parse_by_table_name_and_statements_name_their_table() {
        for kind in ExportKind::ALL {
            assert_eq!(ExportKind::parse(kind.name()), Some(kind));
            assert!(kind.page_sql().contains(&format!("FROM {} t", kind.name())));
        }
        assert_eq!(ExportKind::parse("users"), None);
        assert_eq!(ExportKind::parse("refresh_tokens"), None);
        assert!(ExportKind::AuditLog.page_sql().contains("$4::text::bigint"));
        assert!(ExportKind::AttackLogs.page_sql().contains("$4::text::uuid"));
    }

    #[test]
    fn a_cursor_round_trips_and_checks_the_id_type() {
        let id = "0b8c6c1e-7d4e-4d59-9d0e-2a4f7a6b1c3d";
        let cursor = ExportCursor::parse(
            ExportKind::AttackLogs,
            &format!("2026-12-15T01:02:03.000123+00:00,{id}"),
        )
        .expect("cursor");
        assert_eq!(cursor.to_string(), format!("2026-12-15T01:02:03.000123Z,{id}"));
        assert_eq!(
            ExportCursor::parse(ExportKind::AttackLogs, &cursor.to_string()).expect("again"),
            cursor
        );
        // An unencoded '+' arrives as a space.
        assert!(ExportCursor::parse(ExportKind::AttackLogs, &format!("2026-12-15T01:02:03 00:00,{id}")).is_ok());
        assert!(ExportCursor::parse(ExportKind::AuditLog, "2026-12-15T01:02:03Z,42").is_ok());
        assert!(ExportCursor::parse(ExportKind::AuditLog, &format!("2026-12-15T01:02:03Z,{id}")).is_err());
        assert!(ExportCursor::parse(ExportKind::AttackLogs, "2026-12-15T01:02:03Z,42").is_err());
        assert!(ExportCursor::parse(ExportKind::AttackLogs, "yesterday").is_err());
        assert!(ExportCursor::parse(ExportKind::AuditLog, "2026-12-15T01:02:03Z,-1").is_err());
    }

    #[test]
    fn csv_quotes_separators_and_neutralises_formulas() {
        let row = json!({
            "id": 7,
            "path": "/a,b",
            "note": "say \"hi\"\nbye",
            "ua": "=HYPERLINK(\"http://x\")",
            "neg": -3,
            "dash": "-1+1",
            "none": null,
            "obj": {"k": "v"}
        });
        let columns = csv_columns(&row);
        assert_eq!(columns.len(), 8);
        let line = csv_row(&columns, &row);
        assert!(line.ends_with("\r\n"));
        assert!(line.contains("\"/a,b\""), "{line}");
        assert!(line.contains("\"say \"\"hi\"\"\nbye\""), "{line}");
        assert!(line.contains("\"'=HYPERLINK(\"\"http://x\"\")\""), "{line}");
        assert!(
            line.contains(",-3,") || line.starts_with("-3,") || line.contains(",-3\r"),
            "{line}"
        );
        assert!(line.contains("'-1+1"), "{line}");
        assert!(line.contains("\"{\"\"k\"\":\"\"v\"\"}\""), "{line}");
        assert_eq!(csv_line(["a", "b"]), "a,b\r\n");
    }

    #[test]
    fn ndjson_is_one_object_per_line() {
        let line = ndjson_line(&json!({"a": "x\ny"}));
        assert_eq!(line, "{\"a\":\"x\\ny\"}\n");
    }

    #[test]
    fn formats_parse() {
        assert_eq!(ExportFormat::parse("ndjson"), Some(ExportFormat::Ndjson));
        assert_eq!(ExportFormat::parse("csv"), Some(ExportFormat::Csv));
        assert_eq!(ExportFormat::parse("xlsx"), None);
        assert_eq!(ExportFormat::Csv.extension(), "csv");
    }
}
