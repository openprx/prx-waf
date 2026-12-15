//! Storage capacity estimate and event export (B09).
//!
//! * `GET /api/system/storage/capacity` — per table rows, bytes, average row
//!   size, events per second and the projected disk per day and at the
//!   retention window's steady state; the writer queues; the storage warnings.
//! * `GET /api/storage/export?type=&from=&to=&format=&limit=&after=` — one
//!   page of an event table as NDJSON or CSV, streamed in chunks.
//!
//! The capacity estimate needs a global role. An export is scoped (C01): a
//! team member exports the rows of its own sites only, and the `audit_log`
//! table needs the right to read the audit trail (site admin) on those sites.
//! An export carries client addresses, paths and request headers, so each one
//! is written to `audit_log` (with the table, range, format, limit and the
//! sites) before the first byte is sent, and refused when that write fails.
//! At most [`MAX_CONCURRENT_EXPORTS`] run at once.

use std::sync::{Arc, LazyLock};

use axum::Extension;
use axum::Json;
use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::warn;
use waf_storage::export::{csv_columns, csv_line, csv_row, ndjson_line};
use waf_storage::{Database, ExportCursor, ExportFormat, ExportKind};

use crate::auth::Claims;
use crate::authz::{Access, Permission};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

/// Rows of one export page when `limit` is not given.
pub const DEFAULT_EXPORT_ROWS: i64 = 10_000;
/// Most rows one export page returns.
pub const MAX_EXPORT_ROWS: i64 = 100_000;
/// Rows fetched per statement while a page streams.
const EXPORT_CHUNK_ROWS: i64 = 1_000;
/// Exports that may stream at the same time; one more is refused with `429`.
pub const MAX_CONCURRENT_EXPORTS: usize = 2;
/// The time range when `from` is not given: the last 24 hours.
const DEFAULT_EXPORT_HOURS: i64 = 24;

static EXPORT_SLOTS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(MAX_CONCURRENT_EXPORTS)));

/// GET /api/system/storage/capacity
pub async fn capacity(State(state): State<Arc<AppState>>) -> ApiResult<Json<Value>> {
    let report = state.db.capacity_report().await?;
    Ok(Json(json!({ "success": true, "data": report })))
}

/// Query of `GET /api/storage/export`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportQuery {
    /// `attack_logs`, `security_events`, `semantic_observations` or
    /// `audit_log`.
    #[serde(rename = "type")]
    pub kind: String,
    /// RFC 3339, inclusive. Default: `to` minus 24 hours.
    pub from: Option<String>,
    /// RFC 3339, exclusive. Default: now.
    pub to: Option<String>,
    /// `ndjson` (default) or `csv`.
    pub format: Option<String>,
    /// Rows in this page, `1..=100000`, default 10000.
    pub limit: Option<i64>,
    /// `<created_at>,<id>` of the last row of the previous page.
    pub after: Option<String>,
}

/// A validated export request.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ExportPlan {
    kind: ExportKind,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    format: ExportFormat,
    limit: i64,
    after: Option<ExportCursor>,
}

fn parse_time(name: &str, value: &str) -> ApiResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(&value.trim().replace(' ', "+"))
        .map(|t| t.with_timezone(&Utc))
        .map_err(|e| ApiError::BadRequest(format!("{name} is not an RFC 3339 time: {e}")))
}

impl ExportQuery {
    fn plan(&self, now: DateTime<Utc>) -> ApiResult<ExportPlan> {
        let kind = ExportKind::parse(&self.kind).ok_or_else(|| {
            let known: Vec<&str> = ExportKind::ALL.iter().map(|k| k.name()).collect();
            ApiError::BadRequest(format!("type must be one of {}", known.join(", ")))
        })?;
        let to = self
            .to
            .as_deref()
            .map(|v| parse_time("to", v))
            .transpose()?
            .unwrap_or(now);
        let from = self
            .from
            .as_deref()
            .map(|v| parse_time("from", v))
            .transpose()?
            .unwrap_or_else(|| to - Duration::hours(DEFAULT_EXPORT_HOURS));
        if from >= to {
            return Err(ApiError::BadRequest("from must be before to".into()));
        }
        let format = match self.format.as_deref() {
            None => ExportFormat::Ndjson,
            Some(f) => {
                ExportFormat::parse(f).ok_or_else(|| ApiError::BadRequest("format must be ndjson or csv".into()))?
            }
        };
        let limit = self.limit.unwrap_or(DEFAULT_EXPORT_ROWS);
        if !(1..=MAX_EXPORT_ROWS).contains(&limit) {
            return Err(ApiError::BadRequest(format!("limit must be 1..={MAX_EXPORT_ROWS}")));
        }
        let after = self
            .after
            .as_deref()
            .map(|a| ExportCursor::parse(kind, a).map_err(ApiError::BadRequest))
            .transpose()?;
        Ok(ExportPlan {
            kind,
            from,
            to,
            format,
            limit,
            after,
        })
    }
}

/// The state of one streaming export between chunks.
struct ExportStream {
    db: Arc<Database>,
    plan: ExportPlan,
    /// The sites the caller may export; `None` for every site.
    host_codes: Option<Vec<String>>,
    after: Option<ExportCursor>,
    remaining: i64,
    columns: Option<Vec<String>>,
    done: bool,
    /// Held until the stream is dropped, which is what bounds concurrency.
    _permit: OwnedSemaphorePermit,
}

impl ExportStream {
    /// The next chunk of the body, `None` once the page is complete.
    async fn next_chunk(&mut self) -> Option<Result<String, std::io::Error>> {
        if self.done || self.remaining <= 0 {
            return None;
        }
        let want = self.remaining.min(EXPORT_CHUNK_ROWS);
        let rows = match self
            .db
            .export_page(
                self.plan.kind,
                self.plan.from,
                self.plan.to,
                self.after.as_ref(),
                want,
                self.host_codes.as_deref(),
            )
            .await
        {
            Ok(rows) => rows,
            Err(e) => {
                // The status line is already sent; ending the body with an
                // error makes the client see a truncated transfer rather than
                // a page that looks complete.
                warn!(table = self.plan.kind.name(), "Export failed mid-stream: {e}");
                self.done = true;
                return Some(Err(std::io::Error::other("export query failed")));
            }
        };
        let fetched = i64::try_from(rows.len()).unwrap_or(i64::MAX);
        if fetched < want {
            self.done = true;
        }
        self.remaining = self.remaining.saturating_sub(fetched);
        let mut chunk = String::new();
        for row in &rows {
            match self.plan.format {
                ExportFormat::Ndjson => chunk.push_str(&ndjson_line(&row.row)),
                ExportFormat::Csv => {
                    let columns = self.columns.get_or_insert_with(|| {
                        let columns = csv_columns(&row.row);
                        chunk.push_str(&csv_line(&columns));
                        columns
                    });
                    chunk.push_str(&csv_row(columns, &row.row));
                }
            }
        }
        if let Some(last) = rows.last() {
            self.after = Some(last.cursor());
        }
        if chunk.is_empty() {
            self.done = true;
            return None;
        }
        Some(Ok(chunk))
    }
}

/// GET /api/storage/export
// The permit moves into the stream and lives as long as the body does, which
// is the point: it bounds concurrent exports, not the handler.
#[allow(clippy::significant_drop_tightening)]
pub async fn export(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Extension(access): Extension<Access>,
    Query(query): Query<ExportQuery>,
) -> ApiResult<Response> {
    let plan = query.plan(Utc::now())?;
    // The audit trail is exported under the right to read it.
    let permission = if plan.kind == ExportKind::AuditLog {
        Permission::SiteAudit
    } else {
        Permission::SiteExport
    };
    let host_codes = access.grants.site_filter(permission).host_codes();
    if host_codes.as_ref().is_some_and(Vec::is_empty) {
        return Err(ApiError::Forbidden(format!(
            "No site on which this account may export {}",
            plan.kind.name()
        )));
    }
    let permit = Arc::clone(&EXPORT_SLOTS)
        .try_acquire_owned()
        .map_err(|_| ApiError::TooManyRequests(format!("at most {MAX_CONCURRENT_EXPORTS} exports run at once")))?;
    let detail = json!({
        "type": plan.kind.name(),
        "from": plan.from.to_rfc3339(),
        "to": plan.to.to_rfc3339(),
        "format": plan.format.extension(),
        "limit": plan.limit,
        "after": plan.after.as_ref().map(ToString::to_string),
        "sites": host_codes.as_ref().map_or_else(|| json!("all"), |codes| json!(codes)),
    });
    state
        .db
        .create_audit_log(
            Some(&claims.username),
            "storage.export",
            Some("storage_export"),
            Some(plan.kind.name()),
            Some(detail),
            None,
        )
        .await
        .map_err(|e| {
            warn!("audit_log write failed, export refused: {e}");
            ApiError::Internal(anyhow::anyhow!("the export could not be audit-logged"))
        })?;

    let filename = format!(
        "{}-{}.{}",
        plan.kind.name(),
        plan.from.format("%Y%m%dT%H%M%SZ"),
        plan.format.extension()
    );
    let content_type = plan.format.content_type();
    let stream = ExportStream {
        db: Arc::clone(&state.db),
        after: plan.after.clone(),
        remaining: plan.limit,
        plan,
        host_codes,
        columns: None,
        done: false,
        _permit: permit,
    };
    let body = Body::from_stream(futures_util::stream::unfold(stream, |mut s| async move {
        s.next_chunk().await.map(|chunk| (chunk, s))
    }));
    let mut response = body.into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(kind: &str) -> ExportQuery {
        ExportQuery {
            kind: kind.into(),
            from: None,
            to: None,
            format: None,
            limit: None,
            after: None,
        }
    }

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-15T12:00:00Z")
            .map(|t| t.with_timezone(&Utc))
            .unwrap_or_default()
    }

    #[test]
    fn defaults_are_the_last_day_as_ndjson() {
        let plan = query("attack_logs").plan(now()).expect("plan");
        assert_eq!(plan.kind, ExportKind::AttackLogs);
        assert_eq!(plan.to, now());
        assert_eq!(plan.from, now() - Duration::hours(24));
        assert_eq!(plan.format, ExportFormat::Ndjson);
        assert_eq!(plan.limit, DEFAULT_EXPORT_ROWS);
        assert_eq!(plan.after, None);
    }

    #[test]
    fn bad_requests_are_refused() {
        assert!(query("users").plan(now()).is_err());
        let mut q = query("audit_log");
        q.limit = Some(0);
        assert!(q.plan(now()).is_err());
        q.limit = Some(MAX_EXPORT_ROWS + 1);
        assert!(q.plan(now()).is_err());
        q.limit = Some(5);
        q.format = Some("xlsx".into());
        assert!(q.plan(now()).is_err());
        q.format = Some("csv".into());
        q.from = Some("2026-12-15T13:00:00Z".into());
        assert!(q.plan(now()).is_err(), "from after to");
        q.from = Some("2026-12-15T10:00:00Z".into());
        q.after = Some("2026-12-15T10:30:00Z,not-a-number".into());
        assert!(q.plan(now()).is_err());
        q.after = Some("2026-12-15T10:30:00Z,17".into());
        let plan = q.plan(now()).expect("plan");
        assert_eq!(plan.format, ExportFormat::Csv);
        assert_eq!(plan.after.map(|c| c.id), Some("17".to_string()));
    }
}
