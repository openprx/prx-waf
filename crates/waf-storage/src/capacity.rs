//! Storage capacity estimate and the storage alert monitor (B09).
//!
//! The estimate answers "how much disk does this node need per day, and where
//! does it go": for every table the retention pruner manages, the rows and
//! bytes it holds now (`pg_class.reltuples`, `pg_total_relation_size`, which
//! counts indexes and TOAST too), the rows written in the last hour, and from
//! those the average row size, events per second and the projected bytes per
//! day. With the table's retention window the projection becomes the size the
//! table settles at once retention deletes as much as arrives each day.
//!
//! The monitor reads the database size on a clock and feeds the storage alert
//! evaluator in `waf_common::metrics`, which publishes `prxwaf_storage_alert`
//! and the warnings of `GET /api/system/readiness`.

use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use sqlx::Row;
use tracing::{info, warn};
use waf_common::metrics::{self, QueueGauge, StorageAlert, StorageAlertEvaluator, StorageAlertThresholds, WriteResult};

use crate::db::Database;
use crate::error::StorageError;
use crate::retention::{RetentionTable, TableRetention};

/// Callback invoked on storage alert transitions `(alert_label, message, raised)`.
pub type StorageAlertHook = Arc<dyn Fn(&str, &str, bool) + Send + Sync>;

/// What the binary configured, installed once on the [`Database`] so the
/// admin API can report it next to the measurements.
#[derive(Debug, Clone)]
pub struct StorageSettings {
    /// Every table's retention window (`0` = kept forever).
    pub retention: Vec<TableRetention>,
    /// The storage alert thresholds.
    pub thresholds: StorageAlertThresholds,
}

/// One table in the capacity estimate.
#[derive(Debug, Clone, Serialize)]
pub struct TableCapacity {
    /// The table.
    pub table: &'static str,
    /// Rows now: the planner estimate, or an exact count while the table has
    /// never been analysed.
    pub estimated_rows: i64,
    /// Bytes on disk, indexes and TOAST included.
    pub total_bytes: i64,
    /// `total_bytes / estimated_rows`, `0` for an empty table.
    pub avg_row_bytes: i64,
    /// Rows whose `created_at` is in the last hour.
    pub rows_last_hour: i64,
    /// `rows_last_hour / 3600`.
    pub events_per_second: f64,
    /// `rows_last_hour * 24 * avg_row_bytes`: the disk one more day at the
    /// last hour's rate takes.
    pub projected_bytes_per_day: i64,
    /// The configured retention window, `None` when rows are kept forever.
    pub retention_days: Option<i64>,
    /// `projected_bytes_per_day * retention_days`: where the table settles.
    /// `None` when it is kept forever (it grows without bound) or the window is
    /// not known.
    pub projected_steady_bytes: Option<i64>,
}

/// One background-writer queue in the capacity estimate.
#[derive(Debug, Clone, Serialize)]
pub struct QueueCapacity {
    /// The queue (`attack_log`, `security_event`, ...).
    pub queue: &'static str,
    /// Items waiting now.
    pub depth: i64,
    /// Items it holds before it drops (`0` while the queue is not built).
    pub capacity: i64,
    /// Rows written since start.
    pub rows_written: u64,
    /// Rows whose write failed since start.
    pub rows_failed: u64,
}

/// The capacity estimate of `GET /api/system/storage/capacity`.
#[derive(Debug, Clone, Serialize)]
pub struct CapacityReport {
    /// `pg_database_size` of the connected database.
    pub database_bytes: i64,
    /// Per table, in retention sweep order.
    pub tables: Vec<TableCapacity>,
    /// Sum of the tables' `events_per_second`.
    pub events_per_second: f64,
    /// Sum of the tables' `projected_bytes_per_day`.
    pub projected_bytes_per_day: i64,
    /// Sum of the tables' `projected_steady_bytes`, over the tables that have
    /// one.
    pub projected_steady_bytes: i64,
    /// Tables kept forever, which the steady-state sum leaves out.
    pub unbounded_tables: Vec<&'static str>,
    /// The writer queues of this process (empty counters with metrics off).
    pub queues: Vec<QueueCapacity>,
    /// Total rows dropped from full queues since process start (`None` when metrics are off).
    pub queue_drops_total: Option<u64>,
    /// Explicit observability provenance: `"ok"` when metrics and DB probes are
    /// live, `"metrics_unavailable"` when queue metrics are disabled so missing
    /// data is never mistaken for zero.
    pub data_status: &'static str,
    /// The storage warnings of the latest monitor run.
    pub warnings: Vec<metrics::StorageWarning>,
}

/// One table's measurement statement.
///
/// The table name is a literal per arm, like the retention statements, so no
/// configuration value reaches the SQL. `reltuples` is `-1` for a table that
/// was never analysed; an exact count stands in then, which is cheap exactly
/// when it is used (a table autovacuum has not reached yet is a small one).
macro_rules! capacity_sql {
    ($table:literal) => {
        concat!(
            "SELECT total_bytes, estimated_rows, rows_last_hour, \
             rows_last_hour::float8 / 3600.0 AS events_per_second FROM (\
             SELECT pg_total_relation_size('",
            $table,
            "'::regclass)::BIGINT AS total_bytes, \
             (CASE WHEN c.reltuples < 0 THEN (SELECT count(*) FROM ",
            $table,
            ")::float8 ELSE c.reltuples::float8 END)::BIGINT AS estimated_rows, \
             (SELECT count(*) FROM ",
            $table,
            " WHERE created_at >= now() - interval '1 hour')::BIGINT AS rows_last_hour \
             FROM pg_class c WHERE c.oid = '",
            $table,
            "'::regclass) s"
        )
    };
}

const fn capacity_sql(table: RetentionTable) -> &'static str {
    match table {
        RetentionTable::SemanticObservations => capacity_sql!("semantic_observations"),
        RetentionTable::SecurityEvents => capacity_sql!("security_events"),
        RetentionTable::AttackLogs => capacity_sql!("attack_logs"),
        RetentionTable::CrowdsecEvents => capacity_sql!("crowdsec_events"),
        RetentionTable::CrowdsecDecisions => capacity_sql!("crowdsec_decisions"),
        RetentionTable::RefreshTokens => capacity_sql!("refresh_tokens"),
        RetentionTable::NotificationLog => capacity_sql!("notification_log"),
        RetentionTable::AuditLog => capacity_sql!("audit_log"),
        RetentionTable::RequestStats => capacity_sql!("request_stats"),
    }
}

impl TableCapacity {
    /// Derive the projections from one measurement.
    fn project(
        table: RetentionTable,
        total_bytes: i64,
        estimated_rows: i64,
        rows_last_hour: i64,
        events_per_second: f64,
        retention_days: Option<i64>,
    ) -> Self {
        let avg_row_bytes = if estimated_rows > 0 {
            total_bytes / estimated_rows
        } else {
            0
        };
        let projected_bytes_per_day = rows_last_hour.saturating_mul(24).saturating_mul(avg_row_bytes);
        let projected_steady_bytes = retention_days
            .filter(|days| *days > 0)
            .map(|days| projected_bytes_per_day.saturating_mul(days));
        Self {
            table: table.name(),
            estimated_rows,
            total_bytes,
            avg_row_bytes,
            rows_last_hour,
            events_per_second,
            projected_bytes_per_day,
            retention_days,
            projected_steady_bytes,
        }
    }
}

impl CapacityReport {
    fn assemble(database_bytes: i64, tables: Vec<TableCapacity>) -> Self {
        let events_per_second = tables.iter().map(|t| t.events_per_second).sum();
        let projected_bytes_per_day = tables
            .iter()
            .map(|t| t.projected_bytes_per_day)
            .fold(0, i64::saturating_add);
        let projected_steady_bytes = tables
            .iter()
            .filter_map(|t| t.projected_steady_bytes)
            .fold(0, i64::saturating_add);
        let unbounded_tables = tables
            .iter()
            .filter(|t| t.retention_days.is_some_and(|days| days <= 0))
            .map(|t| t.table)
            .collect();
        let queues = QueueGauge::ALL
            .iter()
            .map(|queue| QueueCapacity {
                queue: queue.label(),
                depth: metrics::queue_depth(*queue).max(0),
                capacity: metrics::queue_capacity(*queue),
                rows_written: metrics::storage_write_rows(*queue, WriteResult::Ok),
                rows_failed: metrics::storage_write_rows(*queue, WriteResult::Error),
            })
            .collect();
        let metrics_on = metrics::metrics_enabled();
        Self {
            database_bytes,
            tables,
            events_per_second,
            projected_bytes_per_day,
            projected_steady_bytes,
            unbounded_tables,
            queues,
            queue_drops_total: metrics_on.then(metrics::queue_drop_total),
            data_status: if metrics_on { "ok" } else { "metrics_unavailable" },
            warnings: metrics::storage_warnings(),
        }
    }
}

impl Database {
    /// Install what the binary configured. The first call wins.
    pub fn install_storage_settings(&self, settings: StorageSettings) -> bool {
        self.storage_settings.set(settings).is_ok()
    }

    /// What the binary configured, `None` in tools and tests that never said.
    #[must_use]
    pub fn storage_settings(&self) -> Option<&StorageSettings> {
        self.storage_settings.get()
    }

    /// `pg_database_size` of the connected database.
    pub async fn database_size_bytes(&self) -> Result<i64, StorageError> {
        let bytes: i64 = sqlx::query_scalar("SELECT pg_database_size(current_database())::BIGINT")
            .fetch_one(&self.pool)
            .await?;
        Ok(bytes)
    }

    /// Measure every retention-managed table and project its growth.
    pub async fn capacity_report(&self) -> Result<CapacityReport, StorageError> {
        let windows = self.storage_settings().map(|s| s.retention.as_slice());
        let mut tables = Vec::with_capacity(RetentionTable::ALL.len());
        for table in RetentionTable::ALL {
            let row = sqlx::query(capacity_sql(table)).fetch_one(&self.pool).await?;
            let retention_days = windows.and_then(|w| w.iter().find(|p| p.table == table).map(|p| p.retention_days));
            tables.push(TableCapacity::project(
                table,
                row.try_get("total_bytes")?,
                row.try_get("estimated_rows")?,
                row.try_get("rows_last_hour")?,
                row.try_get("events_per_second")?,
                retention_days,
            ));
        }
        let database_bytes = self.database_size_bytes().await?;
        Ok(CapacityReport::assemble(database_bytes, tables))
    }

    /// Spawn the storage monitor: every `interval`, read the database size
    /// and evaluate the storage alerts.
    ///
    /// A newly raised alert logs one WARN, a cleared one an INFO, so the log
    /// carries transitions rather than a line per tick. Like the pool sampler
    /// it holds a `Weak` and stops once the last `Arc<Database>` is gone.
    pub fn spawn_storage_monitor(
        self: &Arc<Self>,
        thresholds: StorageAlertThresholds,
        interval: Duration,
    ) -> tokio::task::JoinHandle<()> {
        self.spawn_storage_monitor_with_hook(thresholds, interval, None)
    }

    /// Spawn the storage monitor with an optional transition hook invoked on
    /// every newly raised or cleared storage alert (for dispatching operator
    /// notifications on alert raise & recovery).
    pub fn spawn_storage_monitor_with_hook(
        self: &Arc<Self>,
        thresholds: StorageAlertThresholds,
        interval: Duration,
        on_transition: Option<StorageAlertHook>,
    ) -> tokio::task::JoinHandle<()> {
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut evaluator = StorageAlertEvaluator::default();
            let mut raised: Vec<StorageAlert> = Vec::new();
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                let Some(db) = weak.upgrade() else {
                    return;
                };
                let size = match db.database_size_bytes().await {
                    Ok(bytes) => u64::try_from(bytes).ok(),
                    Err(e) => {
                        warn!("Storage monitor could not read the database size: {e}");
                        None
                    }
                };
                drop(db);
                let warnings = evaluator.evaluate(thresholds, size);
                if let Some(hook) = &on_transition {
                    notify_transitions(hook.as_ref(), &raised, &warnings);
                }
                raised = log_transitions(&raised, &warnings);
            }
        })
    }
}

fn notify_transitions(
    hook: &(dyn Fn(&str, &str, bool) + Send + Sync),
    previous: &[StorageAlert],
    warnings: &[metrics::StorageWarning],
) {
    for warning in warnings {
        if !previous.contains(&warning.alert) {
            hook(warning.alert.label(), &warning.message, true);
        }
    }
    for alert in previous {
        if !warnings.iter().any(|w| w.alert == *alert) {
            hook(alert.label(), "Storage alert cleared and returned to normal", false);
        }
    }
}

/// Log the alerts that were raised or cleared since the previous run and
/// return the alerts raised now.
fn log_transitions(previous: &[StorageAlert], warnings: &[metrics::StorageWarning]) -> Vec<StorageAlert> {
    for warning in warnings {
        if !previous.contains(&warning.alert) {
            warn!(
                alert = warning.alert.label(),
                "Storage alert raised: {}", warning.message
            );
        }
    }
    for alert in previous {
        if !warnings.iter().any(|w| w.alert == *alert) {
            info!(alert = alert.label(), "Storage alert cleared");
        }
    }
    let mut now: Vec<StorageAlert> = warnings.iter().map(|w| w.alert).collect();
    now.dedup();
    now
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_table_projects_its_day_and_its_steady_size() {
        let t = TableCapacity::project(RetentionTable::AttackLogs, 1_000_000, 1_000, 360, 0.1, Some(30));
        assert_eq!(t.table, "attack_logs");
        assert_eq!(t.avg_row_bytes, 1_000);
        assert_eq!(t.projected_bytes_per_day, 360 * 24 * 1_000);
        assert_eq!(t.projected_steady_bytes, Some(360 * 24 * 1_000 * 30));
    }

    #[test]
    fn an_empty_table_projects_nothing_and_a_kept_table_has_no_steady_size() {
        let empty = TableCapacity::project(RetentionTable::AuditLog, 8_192, 0, 0, 0.0, Some(365));
        assert_eq!(empty.avg_row_bytes, 0);
        assert_eq!(empty.projected_bytes_per_day, 0);
        let kept = TableCapacity::project(RetentionTable::SecurityEvents, 10_000, 10, 5, 0.0, Some(0));
        assert_eq!(kept.projected_steady_bytes, None);
        let unknown = TableCapacity::project(RetentionTable::SecurityEvents, 10_000, 10, 5, 0.0, None);
        assert_eq!(unknown.projected_steady_bytes, None);
    }

    #[test]
    fn the_report_sums_the_tables_and_names_the_unbounded_ones() {
        let report = CapacityReport::assemble(
            42,
            vec![
                TableCapacity::project(RetentionTable::AttackLogs, 1_000, 10, 10, 0.5, Some(2)),
                TableCapacity::project(RetentionTable::AuditLog, 1_000, 10, 10, 0.25, Some(0)),
            ],
        );
        assert_eq!(report.database_bytes, 42);
        assert!((report.events_per_second - 0.75).abs() < f64::EPSILON);
        assert_eq!(report.projected_bytes_per_day, 2 * 10 * 24 * 100);
        assert_eq!(report.projected_steady_bytes, 10 * 24 * 100 * 2);
        assert_eq!(report.unbounded_tables, vec!["audit_log"]);
        assert_eq!(report.queues.len(), QueueGauge::ALL.len());
    }

    #[test]
    fn every_table_has_a_literal_statement_naming_it() {
        for table in RetentionTable::ALL {
            let sql = capacity_sql(table);
            assert!(sql.contains(&format!("'{}'::regclass", table.name())), "{sql}");
            assert!(
                sql.contains(&format!("FROM {} WHERE created_at", table.name())),
                "{sql}"
            );
        }
    }

    #[test]
    fn transitions_are_logged_once() {
        let backlog = metrics::StorageWarning {
            alert: StorageAlert::QueueBacklog,
            message: String::new(),
        };
        let now = log_transitions(&[], std::slice::from_ref(&backlog));
        assert_eq!(now, vec![StorageAlert::QueueBacklog]);
        let still = log_transitions(&now, std::slice::from_ref(&backlog));
        assert_eq!(still, vec![StorageAlert::QueueBacklog]);
        assert_eq!(log_transitions(&still, &[]), Vec::new());
    }
}
