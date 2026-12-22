//! B09: the capacity estimate and the event export against a real Postgres.
//!
//! The estimate measures every retention-managed table and projects it with
//! the configured window; the export pages one table over a time range in
//! `(created_at, id)` order as NDJSON and CSV, continues from a cursor,
//! neutralises spreadsheet formulas, refuses a bad request, and leaves an
//! `audit_log` row per export.
//!
//! ```text
//! DATABASE_URL=postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf \
//!   cargo test -p waf-api --test db_storage_ops -- --ignored
//! ```

#![allow(clippy::indexing_slicing)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64};

use axum::Extension;
use axum::extract::{Query, State};
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use gateway::{HostRouter, ResponseCache, TunnelRegistry};
use serde_json::Value;
use waf_api::AppState;
use waf_api::auth::Claims;
use waf_api::sites::SiteRuntime;
use waf_api::storage_ops::{ExportQuery, capacity, export};
use waf_common::metrics::StorageAlertThresholds;
use waf_engine::{PluginManager, WafEngine, WafEngineConfig};
use waf_storage::models::AuditLogQuery;
use waf_storage::{Database, RetentionTable, StorageSettings, TableRetention};

type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| "postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf".to_owned())
}

async fn state() -> Fallible<Arc<AppState>> {
    let db = Arc::new(Database::connect(&database_url(), 4).await?);
    db.migrate().await?;
    let engine = Arc::new(WafEngine::new(Arc::clone(&db), WafEngineConfig::default()));
    let sites = Arc::new(SiteRuntime::new(Arc::new(HostRouter::new())));
    Ok(Arc::new(AppState {
        db,
        engine,
        router: Arc::clone(sites.router()),
        sites,
        request_counter: Arc::new(AtomicU64::new(0)),
        blocked_counter: Arc::new(AtomicU64::new(0)),
        ws_connections: Arc::new(AtomicU32::new(0)),
        jwt_secret: String::new(),
        notif_rate_limiter: waf_api::notifications::new_rate_limiter(),
        cache: ResponseCache::new(0, 60, 3600),
        plugin_manager: Arc::new(PluginManager::new()),
        tunnel_registry: TunnelRegistry::new(),
        crowdsec_cache: None,
        crowdsec_client: None,
        crowdsec_lapi_url: None,
        community_reporter: None,
        cluster_state: None,
        cors_origins: Vec::new(),
        security_config: waf_common::config::SecurityConfig::default(),
        rate_limiter: None,
        login_rate_limiter: None,
        certs: None,
        governance: Arc::default(),
    }))
}

fn admin(name: &str) -> Claims {
    Claims {
        sub: uuid::Uuid::new_v4().to_string(),
        username: name.to_owned(),
        role: "admin".to_owned(),
        exp: i64::MAX,
        pwh: None,
    }
}

/// What the authorizer hands a handler for a global administrator.
fn admin_access() -> waf_api::authz::Access {
    waf_api::authz::Access {
        grants: Arc::new(waf_api::authz::Grants {
            user_id: uuid::Uuid::new_v4(),
            username: "exporter".to_owned(),
            global: Some(waf_api::authz::Role::Admin),
            sites: std::collections::BTreeMap::new(),
        }),
        permission: waf_api::authz::Permission::SiteExport,
    }
}

async fn body(result: impl IntoResponse) -> Fallible<(StatusCode, Option<String>, String)> {
    let response = result.into_response();
    let status = response.status();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024 * 1024).await?;
    Ok((status, content_type, String::from_utf8(bytes.to_vec())?))
}

fn query(kind: &str, from: &str, to: &str, format: &str, limit: i64, after: Option<String>) -> ExportQuery {
    ExportQuery {
        kind: kind.to_owned(),
        from: Some(from.to_owned()),
        to: Some(to.to_owned()),
        format: Some(format.to_owned()),
        // The stored rows as they are: this test is about paging and CSV.
        schema: Some("raw".to_owned()),
        limit: Some(limit),
        after,
    }
}

#[tokio::test]
#[ignore = "needs Postgres: DATABASE_URL"]
async fn capacity_is_estimated_and_events_export_in_pages() -> Fallible<()> {
    let state = state().await?;
    state.db.install_storage_settings(StorageSettings {
        retention: RetentionTable::ALL
            .iter()
            .map(|t| TableRetention::new(*t, if *t == RetentionTable::AuditLog { 0 } else { 30 }))
            .collect(),
        thresholds: StorageAlertThresholds {
            queue_backlog_percent: 80,
            database_max_bytes: 0,
        },
    });

    // Three audit rows in a window of their own, one of them carrying a
    // spreadsheet formula.
    let marker = format!("b09-{}", uuid::Uuid::new_v4().simple());
    for (second, action) in [(1, marker.clone()), (2, format!("={marker}")), (3, marker.clone())] {
        sqlx::query(
            "INSERT INTO audit_log (admin_username, action, ip_addr, created_at) \
             VALUES ($1, $2, '192.0.2.1', '2098-03-04T00:00:00Z'::timestamptz + make_interval(secs => $3))",
        )
        .bind(&marker)
        .bind(&action)
        .bind(f64::from(second))
        .execute(state.db.pool())
        .await?;
    }

    // Capacity: every table, the configured windows, the queues.
    let report = capacity(State(Arc::clone(&state))).await?.0;
    let data = &report["data"];
    assert!(data["database_bytes"].as_i64().unwrap_or(0) > 0, "{data}");
    let tables = data["tables"].as_array().ok_or("tables")?;
    assert_eq!(tables.len(), RetentionTable::ALL.len());
    let audit = tables
        .iter()
        .find(|t| t["table"] == "audit_log")
        .ok_or("audit_log row")?;
    assert!(audit["total_bytes"].as_i64().unwrap_or(0) > 0, "{audit}");
    assert!(audit["estimated_rows"].as_i64().unwrap_or(0) >= 3, "{audit}");
    assert_eq!(audit["retention_days"], 0);
    assert!(audit["projected_steady_bytes"].is_null());
    let attack = tables
        .iter()
        .find(|t| t["table"] == "attack_logs")
        .ok_or("attack_logs row")?;
    assert_eq!(attack["retention_days"], 30);
    assert!(
        data["unbounded_tables"]
            .as_array()
            .is_some_and(|t| t.iter().any(|n| n == "audit_log"))
    );
    assert_eq!(data["queues"].as_array().map(Vec::len), Some(5));

    let (from, to) = ("2098-03-04T00:00:00Z", "2098-03-04T00:01:00Z");
    let exporter = admin("exporter");

    // NDJSON, two rows, then the rest from the cursor of the second.
    let (status, content_type, text) = body(
        export(
            State(Arc::clone(&state)),
            Extension(exporter.clone()),
            Extension(admin_access()),
            Query(query("audit_log", from, to, "ndjson", 2, None)),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(content_type.as_deref(), Some("application/x-ndjson"));
    let rows: Vec<Value> = text.lines().map(serde_json::from_str).collect::<Result<_, _>>()?;
    assert_eq!(rows.len(), 2, "{text}");
    assert_eq!(rows[0]["action"], marker.as_str());
    assert_eq!(rows[1]["action"], format!("={marker}"));
    let last = &rows[1];
    let cursor = format!(
        "{},{}",
        last["created_at"].as_str().ok_or("created_at")?,
        last["id"].as_i64().ok_or("id")?
    );
    let (status, _, rest) = body(
        export(
            State(Arc::clone(&state)),
            Extension(exporter.clone()),
            Extension(admin_access()),
            Query(query("audit_log", from, to, "ndjson", 10, Some(cursor))),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{rest}");
    let rest: Vec<Value> = rest.lines().map(serde_json::from_str).collect::<Result<_, _>>()?;
    assert_eq!(rest.len(), 1);
    assert_eq!(rest[0]["action"], marker.as_str());
    assert!(rest[0]["id"].as_i64() > last["id"].as_i64());

    // CSV: a header, three records, the formula neutralised.
    let (status, content_type, csv) = body(
        export(
            State(Arc::clone(&state)),
            Extension(exporter.clone()),
            Extension(admin_access()),
            Query(query("audit_log", from, to, "csv", 10, None)),
        )
        .await,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{csv}");
    assert_eq!(content_type.as_deref(), Some("text/csv; charset=utf-8"));
    let lines: Vec<&str> = csv.split("\r\n").filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 4, "{csv}");
    assert!(lines[0].split(',').any(|c| c == "action"), "{}", lines[0]);
    assert!(lines[2].contains(&format!("'={marker}")), "{}", lines[2]);

    // A bad request is refused before anything is read.
    let bad = export(
        State(Arc::clone(&state)),
        Extension(exporter.clone()),
        Extension(admin_access()),
        Query(query("users", from, to, "csv", 10, None)),
    )
    .await;
    assert_eq!(bad.into_response().status(), StatusCode::BAD_REQUEST);

    // Every export is in the audit trail, with what was exported.
    let (entries, _) = state
        .db
        .list_audit_log(&AuditLogQuery {
            admin_username: Some("exporter".to_owned()),
            action: Some("storage.export".to_owned()),
            page: Some(1),
            page_size: Some(200),
            host_codes: None,
        })
        .await?;
    assert!(
        entries
            .iter()
            .filter(|e| e
                .detail
                .as_ref()
                .is_some_and(|d| d["from"] == "2098-03-04T00:00:00+00:00"))
            .count()
            >= 3,
        "{entries:?}"
    );

    sqlx::query("DELETE FROM audit_log WHERE admin_username = $1")
        .bind(&marker)
        .execute(state.db.pool())
        .await?;
    Ok(())
}
