//! Storage capacity estimate and event export (B09).
//!
//! * `GET /api/system/storage/capacity` — per table rows, bytes, average row
//!   size, events per second and the projected disk per day and at the
//!   retention window's steady state; the writer queues; the storage warnings.
//! * `GET /api/storage/export?type=&from=&to=&format=&schema=&limit=&after=`
//!   — one page of an event table as NDJSON or CSV, streamed in chunks, as
//!   ECS events (the default) or raw rows, redacted by `[privacy]` (C04).
//! * `POST /api/storage/erase` — delete the events of a client address or a
//!   time range, verify, and record it in the deletion ledger (C04).
//! * `GET /api/storage/deletions` — the deletion ledger (C04).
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
use waf_common::privacy::Redactor;
use waf_storage::ecs::{ExportSchema, ecs_event, flatten, redact_row};
use waf_storage::export::{csv_columns, csv_line, csv_row, ndjson_line};
use waf_storage::{Database, ErasableTable, EraseRequester, EraseSelector, ExportCursor, ExportFormat, ExportKind};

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
    /// `ecs` (default) or `raw`.
    pub schema: Option<String>,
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
    schema: ExportSchema,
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
        let schema = match self.schema.as_deref() {
            None => ExportSchema::Ecs,
            Some(v) => {
                ExportSchema::parse(v).ok_or_else(|| ApiError::BadRequest("schema must be ecs or raw".into()))?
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
            schema,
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
    /// What every row loses before it is sent.
    redactor: Arc<Redactor>,
    after: Option<ExportCursor>,
    remaining: i64,
    columns: Option<Vec<String>>,
    done: bool,
    /// Held until the stream is dropped, which is what bounds concurrency.
    _permit: OwnedSemaphorePermit,
}

impl ExportStream {
    /// One stored row as it leaves: redacted, then mapped to the schema
    /// (ECS flattened to dotted columns for CSV).
    fn event(&self, mut row: Value) -> Value {
        redact_row(self.plan.kind, &self.redactor, &mut row);
        match (self.plan.schema, self.plan.format) {
            (ExportSchema::Raw, _) => row,
            (ExportSchema::Ecs, ExportFormat::Ndjson) => ecs_event(self.plan.kind, &row),
            (ExportSchema::Ecs, ExportFormat::Csv) => flatten(&ecs_event(self.plan.kind, &row)),
        }
    }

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
        if let Some(last) = rows.last() {
            self.after = Some(last.cursor());
        }
        for row in rows {
            let event = self.event(row.row);
            match self.plan.format {
                ExportFormat::Ndjson => chunk.push_str(&ndjson_line(&event)),
                ExportFormat::Csv => {
                    let columns = self.columns.get_or_insert_with(|| {
                        let columns = csv_columns(&event);
                        chunk.push_str(&csv_line(&columns));
                        columns
                    });
                    chunk.push_str(&csv_row(columns, &event));
                }
            }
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
        "schema": plan.schema.name(),
        "redacted": {
            "names": state.governance.privacy.names(),
            "client_ip_truncated": state.governance.privacy.truncates_ips(),
        },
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
        redactor: Arc::clone(&state.governance.privacy),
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

// ─── Deletion by request (C04) ───────────────────────────────────────────────

/// Body of `POST /api/storage/erase`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EraseRequest {
    /// Delete the events of this client address.
    pub client_ip: Option<String>,
    /// RFC 3339, inclusive.
    pub from: Option<String>,
    /// RFC 3339, exclusive.
    pub to: Option<String>,
    /// Only this site. Without it the erasure covers every site, which needs
    /// a global role (the authorizer checks it).
    pub host_code: Option<String>,
    /// `attack_logs`, `security_events`, `semantic_observations`; default all
    /// three. The audit trail is not erasable here.
    pub tables: Option<Vec<String>>,
    /// Count what would be deleted; delete nothing.
    #[serde(default)]
    pub dry_run: bool,
}

/// A validated erasure.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ErasePlan {
    tables: Vec<ErasableTable>,
    selector: EraseSelector,
    dry_run: bool,
}

impl EraseRequest {
    /// Whether `body` is an erasure that deletes nothing.
    ///
    /// It needs no second person even where `storage.erase` is
    /// approval-gated: a dry run, or a request the handler refuses before
    /// touching a row (it answers the refusal at once instead of after an
    /// approval).
    #[must_use]
    pub fn deletes_nothing(body: &[u8]) -> bool {
        serde_json::from_slice::<Self>(body).map_or(true, |req| req.plan().map_or(true, |plan| plan.dry_run))
    }

    fn plan(&self) -> ApiResult<ErasePlan> {
        let client_ip = self
            .client_ip
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(|v| {
                v.parse::<std::net::IpAddr>()
                    .map(|ip| waf_common::net::canonicalize_client_ip(ip).to_string())
                    .map_err(|_| ApiError::BadRequest("client_ip is not an IP address".into()))
            })
            .transpose()?;
        let from = self.from.as_deref().map(|v| parse_time("from", v)).transpose()?;
        let to = self.to.as_deref().map(|v| parse_time("to", v)).transpose()?;
        if let (Some(f), Some(t)) = (from, to)
            && f >= t
        {
            return Err(ApiError::BadRequest("from must be before to".into()));
        }
        if client_ip.is_none() && from.is_none() && to.is_none() {
            return Err(ApiError::BadRequest(
                "name a client_ip, a time range (from, to) or both".into(),
            ));
        }
        let tables = match &self.tables {
            None => ErasableTable::ALL.to_vec(),
            Some(names) if names.is_empty() => {
                return Err(ApiError::BadRequest("tables is empty".into()));
            }
            Some(names) => {
                let mut tables = Vec::with_capacity(names.len());
                for name in names {
                    let table = ErasableTable::parse(name).ok_or_else(|| {
                        ApiError::BadRequest(format!(
                            "{name} cannot be erased here; tables: attack_logs, security_events, semantic_observations"
                        ))
                    })?;
                    if !tables.contains(&table) {
                        tables.push(table);
                    }
                }
                tables
            }
        };
        let host_codes = self
            .host_code
            .as_deref()
            .map(str::trim)
            .filter(|h| !h.is_empty() && *h != "*")
            .map(|h| vec![h.to_owned()]);
        Ok(ErasePlan {
            tables,
            selector: EraseSelector {
                client_ip,
                from,
                to,
                host_codes,
            },
            dry_run: self.dry_run,
        })
    }
}

/// `POST /api/storage/erase`: delete the events of a client address or a
/// time range (or both), optionally on one site.
///
/// Afterwards the rows still matching are counted, and the deletion ledger
/// and the audit trail record it. Can need a second person's approval
/// (`storage.erase`).
pub async fn erase(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    headers: axum::http::HeaderMap,
    Json(req): Json<EraseRequest>,
) -> ApiResult<Json<Value>> {
    let plan = req.plan()?;
    let approval_id = headers
        .get(crate::authz::APPROVAL_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| uuid::Uuid::parse_str(v).ok());
    let result = if plan.dry_run {
        state.db.erase_preview(&plan.tables, &plan.selector).await?
    } else {
        state
            .db
            .erase(
                &plan.tables,
                &plan.selector,
                EraseRequester {
                    username: &claims.username,
                    approval_id,
                },
            )
            .await?
    };
    let verified = result.iter().all(|t| t.remaining_rows == 0);
    let detail = json!({
        "dry_run": plan.dry_run,
        "tables": result,
        // The address itself is not repeated in the trail; the ledger keeps
        // its SHA-256.
        "client_ip": plan.selector.client_ip.is_some(),
        "from": plan.selector.from.map(|t| t.to_rfc3339()),
        "to": plan.selector.to.map(|t| t.to_rfc3339()),
        "sites": plan.selector.host_codes.as_ref().map_or_else(|| json!("all"), |codes| json!(codes)),
        "verified": !plan.dry_run && verified,
    });
    if let Err(e) = state
        .db
        .create_site_audit_log(
            Some(&claims.username),
            if plan.dry_run {
                "storage.erase_preview"
            } else {
                "storage.erase"
            },
            Some("event_data"),
            None,
            Some(detail.clone()),
            None,
            plan.selector
                .host_codes
                .as_ref()
                .and_then(|c| c.first())
                .map(String::as_str),
        )
        .await
    {
        warn!("audit_log write failed after an erasure: {e}");
    }
    Ok(Json(json!({ "success": true, "data": detail })))
}

/// Query of `GET /api/storage/deletions`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeletionsQuery {
    /// Newest first, at most this many (1..=1000, default 100).
    pub limit: Option<i64>,
}

/// `GET /api/storage/deletions`: the deletion ledger. A site-scoped caller
/// sees the erasures confined to its sites; retention sweeps and erasures
/// over every site need a global role.
pub async fn list_deletions(
    State(state): State<Arc<AppState>>,
    Extension(access): Extension<Access>,
    Query(q): Query<DeletionsQuery>,
) -> ApiResult<Json<Value>> {
    let sites = access.sites().host_codes();
    let rows = state
        .db
        .list_data_deletions(sites.as_deref(), q.limit.unwrap_or(100))
        .await?;
    Ok(Json(json!({ "success": true, "data": rows })))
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
            schema: None,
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

    fn erase_req(body: serde_json::Value) -> ApiResult<ErasePlan> {
        serde_json::from_value::<EraseRequest>(body)
            .map_err(|e| ApiError::BadRequest(e.to_string()))?
            .plan()
    }

    #[test]
    fn an_erasure_names_what_it_deletes() {
        assert!(erase_req(json!({})).is_err(), "no selector");
        assert!(
            erase_req(json!({ "host_code": "shop" })).is_err(),
            "a site alone is no selector"
        );
        assert!(erase_req(json!({ "client_ip": "not-an-ip" })).is_err());
        assert!(erase_req(json!({ "client_ip": "192.0.2.1", "tables": ["audit_log"] })).is_err());
        assert!(erase_req(json!({ "client_ip": "192.0.2.1", "tables": [] })).is_err());
        assert!(erase_req(json!({ "from": "2026-12-15T12:00:00Z", "to": "2026-12-15T11:00:00Z" })).is_err());
        assert!(erase_req(json!({ "client_ip": "192.0.2.1", "extra": 1 })).is_err());

        let plan = erase_req(json!({ "client_ip": " ::ffff:192.0.2.1 ", "host_code": "shop" })).expect("plan");
        assert_eq!(plan.selector.client_ip.as_deref(), Some("192.0.2.1"), "canonical form");
        assert_eq!(plan.selector.host_codes, Some(vec!["shop".to_owned()]));
        assert_eq!(plan.tables, ErasableTable::ALL.to_vec());
        assert!(!plan.dry_run);

        let plan = erase_req(json!({
            "from": "2026-12-15T10:00:00Z",
            "tables": ["attack_logs", "attack_logs"],
            "host_code": "*",
            "dry_run": true,
        }))
        .expect("plan");
        assert_eq!(plan.tables, vec![ErasableTable::AttackLogs]);
        assert_eq!(plan.selector.host_codes, None, "the global bucket is every site");
        assert!(plan.dry_run);
    }

    #[test]
    fn the_export_schema_defaults_to_ecs() {
        assert_eq!(
            query("attack_logs").plan(now()).expect("plan").schema,
            ExportSchema::Ecs
        );
        let mut q = query("attack_logs");
        q.schema = Some("raw".into());
        assert_eq!(q.plan(now()).expect("plan").schema, ExportSchema::Raw);
        q.schema = Some("ocsf".into());
        assert!(q.plan(now()).is_err());
    }
}
