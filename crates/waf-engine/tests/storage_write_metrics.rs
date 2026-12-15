//! B09: the background writers report their capacity, every write's latency
//! and its rows by result, with the process metrics on.
//!
//! Its own test binary because it initialises the process-wide metrics, which
//! the unit tests of the crate never do.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use waf_common::metrics::{self, MetricsConfig, QueueGauge, WriteResult};
use waf_engine::detection_sink::{DetectionLogSink, DetectionSinkWriter};
use waf_storage::StorageError;
use waf_storage::models::{AttackLog, CreateSecurityEvent};

fn attack_log() -> AttackLog {
    AttackLog {
        id: uuid::Uuid::new_v4(),
        host_code: "h".to_string(),
        host: "example.test".to_string(),
        client_ip: "127.0.0.1".to_string(),
        method: "GET".to_string(),
        path: "/".to_string(),
        query: None,
        rule_id: None,
        rule_name: "ip_blocklist".to_string(),
        action: "block".to_string(),
        phase: "ip".to_string(),
        detail: None,
        request_headers: None,
        geo_info: None,
        created_at: chrono::Utc::now(),
    }
}

fn security_event() -> CreateSecurityEvent {
    CreateSecurityEvent {
        host_code: "h".to_string(),
        client_ip: "127.0.0.1".to_string(),
        method: "GET".to_string(),
        path: "/".to_string(),
        rule_id: None,
        rule_name: "sql_injection".to_string(),
        action: "block".to_string(),
        detail: None,
        geo_info: None,
    }
}

/// Attack logs are written (and counted), security events fail.
struct HalfBroken(Arc<AtomicU64>);

impl DetectionSinkWriter for HalfBroken {
    fn write_attack_logs(&self, logs: Vec<AttackLog>) -> impl Future<Output = Result<(), StorageError>> + Send {
        self.0.fetch_add(logs.len() as u64, Ordering::Relaxed);
        std::future::ready(Ok(()))
    }

    fn write_security_events(
        &self,
        _events: Vec<CreateSecurityEvent>,
    ) -> impl Future<Output = Result<(), StorageError>> + Send {
        std::future::ready(Err(StorageError::InvalidInput("the database is gone".into())))
    }
}

#[tokio::test]
async fn writers_report_capacity_latency_and_rows_by_result() {
    assert!(metrics::init(&MetricsConfig::default()), "metrics initialise once");

    let sink = DetectionLogSink::new(8, 6);
    assert_eq!(metrics::queue_capacity(QueueGauge::AttackLog), 8);
    assert_eq!(metrics::queue_capacity(QueueGauge::SecurityEvent), 6);

    let worker = sink.take_worker().expect("worker");
    for _ in 0..3 {
        sink.try_persist_attack_log(attack_log());
    }
    for _ in 0..2 {
        sink.try_persist_security_event(security_event());
    }
    // Dropping the sink closes both channels; the worker drains and exits.
    drop(sink);
    let attack_rows = Arc::new(AtomicU64::new(0));
    worker.run(HalfBroken(Arc::clone(&attack_rows))).await;

    assert_eq!(attack_rows.load(Ordering::Relaxed), 3);
    assert_eq!(metrics::storage_write_rows(QueueGauge::AttackLog, WriteResult::Ok), 3);
    assert_eq!(
        metrics::storage_write_rows(QueueGauge::AttackLog, WriteResult::Error),
        0
    );
    assert_eq!(
        metrics::storage_write_rows(QueueGauge::SecurityEvent, WriteResult::Error),
        2
    );
    assert_eq!(metrics::queue_depth(QueueGauge::AttackLog), 0);
    assert_eq!(metrics::queue_depth(QueueGauge::SecurityEvent), 0);

    let text = metrics::encode().expect("enabled").expect("encodes");
    assert!(
        text.contains(r#"prxwaf_storage_write_rows_total{queue="security_event",result="error"} 2"#),
        "{text}"
    );
    assert!(
        text.contains(r#"prxwaf_queue_capacity{queue="attack_log"} 8"#),
        "{text}"
    );
    let batches = text
        .lines()
        .find(|l| l.starts_with(r#"prxwaf_storage_write_duration_seconds_count{queue="attack_log"}"#))
        .expect("attack_log latency series");
    assert!(!batches.ends_with(" 0"), "at least one timed write: {batches}");

    // The evaluator sees the failed rows as a write-error alert in the
    // interval they happened in (the first run is the baseline).
    let thresholds = metrics::StorageAlertThresholds {
        queue_backlog_percent: 80,
        database_max_bytes: 0,
    };
    let mut evaluator = metrics::StorageAlertEvaluator::default();
    assert_eq!(evaluator.evaluate(thresholds, None), Vec::new());
    metrics::record_storage_write(
        QueueGauge::SecurityEvent,
        4,
        std::time::Duration::from_millis(1),
        WriteResult::Error,
    );
    let raised = evaluator.evaluate(thresholds, None);
    assert_eq!(raised.len(), 1, "{raised:?}");
    assert_eq!(
        raised.first().map(|w| w.alert),
        Some(metrics::StorageAlert::WriteErrors)
    );
    assert_eq!(metrics::storage_warnings(), raised);
    let text = metrics::encode().expect("enabled").expect("encodes");
    assert!(
        text.contains(r#"prxwaf_storage_alert{alert="write_errors"} 1"#),
        "{text}"
    );
}
