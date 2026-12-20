//! Storage of assisted tuning (C06): operator labels on security events, the
//! aggregates suggestions are made from, and the suggestions themselves.
//!
//! Every statement is parameterised. The aggregates read the stored events,
//! which are already redacted when `[privacy] at_storage` is on; client
//! addresses only ever leave as distinct counts.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

use crate::db::Database;
use crate::error::StorageError;

/// Longest note on a label and reason on a decision.
pub const MAX_NOTE_CHARS: usize = 1000;

/// One label on a security event.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct SecurityEventLabel {
    pub event_id: Uuid,
    pub host_code: String,
    pub label: String,
    pub note: String,
    pub labelled_by: String,
    pub labelled_at: DateTime<Utc>,
}

/// What one rule did on one site in the window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, FromRow)]
pub struct RuleHitStats {
    pub host_code: String,
    pub rule_id: String,
    pub rule_name: String,
    pub hits: i64,
    pub blocked: i64,
    pub clients: i64,
    pub paths: i64,
    pub false_positive: i64,
    pub true_positive: i64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

/// Hits of one rule on one path (the query cut off).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, FromRow)]
pub struct RulePathCount {
    pub path: String,
    pub hits: i64,
    pub blocked: i64,
    pub false_positive: i64,
    pub true_positive: i64,
}

/// One stored suggestion.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct TuningSuggestion {
    pub id: Uuid,
    pub host_code: String,
    pub kind: String,
    pub fingerprint: String,
    pub status: String,
    pub title: String,
    pub evidence: serde_json::Value,
    pub impact: serde_json::Value,
    pub change: serde_json::Value,
    pub advisor_note: Option<String>,
    pub applied: Option<serde_json::Value>,
    pub decided_by: Option<String>,
    pub decided_at: Option<DateTime<Utc>>,
    pub reason: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// A suggestion to store or refresh.
#[derive(Debug, Clone)]
pub struct NewTuningSuggestion<'a> {
    pub host_code: &'a str,
    pub kind: &'a str,
    pub fingerprint: &'a str,
    pub title: &'a str,
    pub evidence: &'a serde_json::Value,
    pub impact: &'a serde_json::Value,
    pub change: &'a serde_json::Value,
}

/// Filters of the suggestion list.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct TuningSuggestionFilter {
    pub host_code: Option<String>,
    pub status: Option<String>,
    pub kind: Option<String>,
    pub page: Option<i64>,
    pub page_size: Option<i64>,
    /// The sites the caller may see (`None`: every site).
    #[serde(skip)]
    pub host_codes: Option<Vec<String>>,
}

fn check_note(text: &str, what: &str) -> Result<(), StorageError> {
    if text.chars().count() > MAX_NOTE_CHARS {
        return Err(StorageError::InvalidInput(format!(
            "{what} is longer than {MAX_NOTE_CHARS} characters"
        )));
    }
    Ok(())
}

impl Database {
    // ─── Labels ──────────────────────────────────────────────────────────────

    /// Label a security event; a second label replaces the first. `None`
    /// when the event does not exist.
    ///
    /// # Errors
    ///
    /// A label outside the domain, a note that is too long, or the database.
    pub async fn label_security_event(
        &self,
        event_id: Uuid,
        label: &str,
        note: &str,
        by: &str,
    ) -> Result<Option<SecurityEventLabel>, StorageError> {
        if !matches!(label, "true_positive" | "false_positive") {
            return Err(StorageError::InvalidInput(format!(
                "label must be true_positive or false_positive, not {label:?}"
            )));
        }
        check_note(note, "note")?;
        Ok(sqlx::query_as::<_, SecurityEventLabel>(
            r"INSERT INTO security_event_labels (event_id, host_code, label, note, labelled_by)
              SELECT id, host_code, $2, $3, $4 FROM security_events WHERE id = $1
              ON CONFLICT (event_id) DO UPDATE
                SET label = EXCLUDED.label, note = EXCLUDED.note,
                    labelled_by = EXCLUDED.labelled_by, labelled_at = NOW()
              RETURNING *",
        )
        .bind(event_id)
        .bind(label)
        .bind(note)
        .bind(by)
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Remove the label of a security event. Returns whether there was one.
    ///
    /// # Errors
    ///
    /// The database.
    pub async fn unlabel_security_event(&self, event_id: Uuid) -> Result<bool, StorageError> {
        let done = sqlx::query("DELETE FROM security_event_labels WHERE event_id = $1")
            .bind(event_id)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    /// The labels of some events.
    ///
    /// # Errors
    ///
    /// The database.
    pub async fn security_event_labels(&self, ids: &[Uuid]) -> Result<Vec<SecurityEventLabel>, StorageError> {
        Ok(
            sqlx::query_as::<_, SecurityEventLabel>("SELECT * FROM security_event_labels WHERE event_id = ANY($1)")
                .bind(ids)
                .fetch_all(&self.pool)
                .await?,
        )
    }

    // ─── Aggregates ──────────────────────────────────────────────────────────

    /// Every rule with at least `min_hits` hits or `min_labels` false-positive
    /// labels on a site since `since`, busiest first. `host_code` narrows to
    /// one site.
    ///
    /// # Errors
    ///
    /// The database.
    pub async fn tuning_rule_stats(
        &self,
        host_code: Option<&str>,
        since: DateTime<Utc>,
        min_hits: i64,
        min_labels: i64,
        limit: i64,
    ) -> Result<Vec<RuleHitStats>, StorageError> {
        Ok(sqlx::query_as::<_, RuleHitStats>(
            r"SELECT e.host_code, e.rule_id, MAX(e.rule_name) AS rule_name,
                     COUNT(*) AS hits,
                     COUNT(*) FILTER (WHERE e.action = 'block') AS blocked,
                     COUNT(DISTINCT e.client_ip) AS clients,
                     COUNT(DISTINCT split_part(e.path, '?', 1)) AS paths,
                     COUNT(l.event_id) FILTER (WHERE l.label = 'false_positive') AS false_positive,
                     COUNT(l.event_id) FILTER (WHERE l.label = 'true_positive') AS true_positive,
                     MIN(e.created_at) AS first_seen,
                     MAX(e.created_at) AS last_seen
                FROM security_events e
                LEFT JOIN security_event_labels l ON l.event_id = e.id
               WHERE e.created_at >= $1
                 AND e.rule_id IS NOT NULL
                 AND ($2::text IS NULL OR e.host_code = $2)
               GROUP BY e.host_code, e.rule_id
              HAVING COUNT(*) >= $3
                  OR COUNT(l.event_id) FILTER (WHERE l.label = 'false_positive') >= $4
               ORDER BY COUNT(*) DESC
               LIMIT $5",
        )
        .bind(since)
        .bind(host_code)
        .bind(min_hits.max(1))
        .bind(min_labels.max(1))
        .bind(limit.clamp(1, 10_000))
        .fetch_all(&self.pool)
        .await?)
    }

    /// The busiest paths of one rule on one site since `since`.
    ///
    /// # Errors
    ///
    /// The database.
    pub async fn tuning_rule_paths(
        &self,
        host_code: &str,
        rule_id: &str,
        since: DateTime<Utc>,
        limit: i64,
    ) -> Result<Vec<RulePathCount>, StorageError> {
        Ok(sqlx::query_as::<_, RulePathCount>(
            r"SELECT split_part(e.path, '?', 1) AS path,
                     COUNT(*) AS hits,
                     COUNT(*) FILTER (WHERE e.action = 'block') AS blocked,
                     COUNT(l.event_id) FILTER (WHERE l.label = 'false_positive') AS false_positive,
                     COUNT(l.event_id) FILTER (WHERE l.label = 'true_positive') AS true_positive
                FROM security_events e
                LEFT JOIN security_event_labels l ON l.event_id = e.id
               WHERE e.host_code = $1 AND e.rule_id = $2 AND e.created_at >= $3
               GROUP BY 1
               ORDER BY COUNT(l.event_id) FILTER (WHERE l.label = 'false_positive') DESC, COUNT(*) DESC, 1
               LIMIT $4",
        )
        .bind(host_code)
        .bind(rule_id)
        .bind(since)
        .bind(limit.clamp(1, 1000))
        .fetch_all(&self.pool)
        .await?)
    }

    /// Ids of some events of one rule on one site: labelled false positive
    /// first, then the newest.
    ///
    /// # Errors
    ///
    /// The database.
    pub async fn tuning_rule_samples(
        &self,
        host_code: &str,
        rule_id: &str,
        since: DateTime<Utc>,
        limit: i64,
    ) -> Result<Vec<Uuid>, StorageError> {
        Ok(sqlx::query_scalar(
            r"SELECT e.id
                FROM security_events e
                LEFT JOIN security_event_labels l ON l.event_id = e.id
               WHERE e.host_code = $1 AND e.rule_id = $2 AND e.created_at >= $3
               ORDER BY (l.label = 'false_positive') IS TRUE DESC, e.created_at DESC
               LIMIT $4",
        )
        .bind(host_code)
        .bind(rule_id)
        .bind(since)
        .bind(limit.clamp(1, 100))
        .fetch_all(&self.pool)
        .await?)
    }

    /// How many of the clients one rule hit on a site also set off another
    /// rule there since `since` (rules in `ignore` aside).
    ///
    /// # Errors
    ///
    /// The database.
    pub async fn tuning_clients_with_other_rules(
        &self,
        host_code: &str,
        rule_id: &str,
        since: DateTime<Utc>,
        ignore: &[String],
    ) -> Result<i64, StorageError> {
        Ok(sqlx::query_scalar(
            r"SELECT COUNT(DISTINCT e.client_ip)
                FROM security_events e
               WHERE e.host_code = $1 AND e.rule_id = $2 AND e.created_at >= $3
                 AND EXISTS (
                   SELECT 1 FROM security_events o
                    WHERE o.host_code = e.host_code AND o.client_ip = e.client_ip
                      AND o.created_at >= $3 AND o.rule_id IS NOT NULL
                      AND o.rule_id <> $2 AND NOT (o.rule_id = ANY($4)))",
        )
        .bind(host_code)
        .bind(rule_id)
        .bind(since)
        .bind(ignore)
        .fetch_one(&self.pool)
        .await?)
    }

    /// Hits of one rule on a site since `since` whose path (query cut off)
    /// is one of `paths`, and how many of them were blocks.
    ///
    /// # Errors
    ///
    /// The database.
    pub async fn tuning_rule_hits_on_paths(
        &self,
        host_code: &str,
        rule_id: &str,
        since: DateTime<Utc>,
        paths: &[String],
    ) -> Result<(i64, i64), StorageError> {
        Ok(sqlx::query_as(
            r"SELECT COUNT(*), COUNT(*) FILTER (WHERE action = 'block')
                FROM security_events
               WHERE host_code = $1 AND rule_id = $2 AND created_at >= $3
                 AND split_part(path, '?', 1) = ANY($4)",
        )
        .bind(host_code)
        .bind(rule_id)
        .bind(since)
        .bind(paths)
        .fetch_one(&self.pool)
        .await?)
    }

    /// Undocumented inventory routes with at least `min_hits` requests,
    /// first and last seen at least `min_days` apart, seen since `since`.
    ///
    /// # Errors
    ///
    /// The database.
    pub async fn tuning_endpoint_candidates(
        &self,
        host_code: Option<&str>,
        since: DateTime<Utc>,
        min_hits: i64,
        min_days: i32,
        limit: i64,
    ) -> Result<Vec<crate::ApiInventoryRow>, StorageError> {
        Ok(sqlx::query_as::<_, crate::ApiInventoryRow>(
            r"SELECT * FROM api_endpoint_inventory
               WHERE documented = FALSE AND route <> '(other)'
                 AND last_seen >= $1 AND hits >= $2
                 AND last_seen - first_seen >= make_interval(days => $3)
                 AND ($4::text IS NULL OR host_code = $4)
               ORDER BY hits DESC
               LIMIT $5",
        )
        .bind(since)
        .bind(min_hits.max(1))
        .bind(min_days.max(0))
        .bind(host_code)
        .bind(limit.clamp(1, 10_000))
        .fetch_all(&self.pool)
        .await?)
    }

    // ─── Suggestions ─────────────────────────────────────────────────────────

    /// Store a suggestion, or refresh the open one with the same site, kind
    /// and fingerprint. `None` when the same suggestion was dismissed within
    /// `dismiss_days`, or applied and not reverted: it is not made again.
    ///
    /// # Errors
    ///
    /// The database.
    pub async fn upsert_tuning_suggestion(
        &self,
        s: &NewTuningSuggestion<'_>,
        dismiss_days: i32,
    ) -> Result<Option<(TuningSuggestion, bool)>, StorageError> {
        let settled: bool = sqlx::query_scalar(
            r"SELECT EXISTS (
                SELECT 1 FROM tuning_suggestions
                 WHERE host_code = $1 AND kind = $2 AND fingerprint = $3
                   AND (status = 'applied'
                        OR (status = 'dismissed' AND decided_at >= NOW() - make_interval(days => $4))))",
        )
        .bind(s.host_code)
        .bind(s.kind)
        .bind(s.fingerprint)
        .bind(dismiss_days.max(0))
        .fetch_one(&self.pool)
        .await?;
        if settled {
            return Ok(None);
        }
        let row: Option<(TuningSuggestion, bool)> = sqlx::query_as::<_, TuningSuggestion>(
            r"INSERT INTO tuning_suggestions (host_code, kind, fingerprint, title, evidence, impact, change)
              VALUES ($1, $2, $3, $4, $5, $6, $7)
              ON CONFLICT (host_code, kind, fingerprint) WHERE status = 'open' DO UPDATE
                SET title = EXCLUDED.title, evidence = EXCLUDED.evidence, impact = EXCLUDED.impact,
                    change = EXCLUDED.change, updated_at = NOW()
              RETURNING *",
        )
        .bind(s.host_code)
        .bind(s.kind)
        .bind(s.fingerprint)
        .bind(s.title)
        .bind(s.evidence)
        .bind(s.impact)
        .bind(s.change)
        .fetch_optional(&self.pool)
        .await?
        .map(|row| {
            let new = row.created_at == row.updated_at;
            (row, new)
        });
        Ok(row)
    }

    /// Attach the advisor's note to a suggestion.
    ///
    /// # Errors
    ///
    /// The database.
    pub async fn set_tuning_advisor_note(&self, id: Uuid, note: &str) -> Result<(), StorageError> {
        sqlx::query("UPDATE tuning_suggestions SET advisor_note = $2 WHERE id = $1")
            .bind(id)
            .bind(note)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Persist advisor note alongside provider, model, and adapter version metadata.
    pub async fn set_tuning_advisor_archive(
        &self,
        id: Uuid,
        note: &str,
        provider: &str,
        model: Option<&str>,
        advisor_version: &str,
    ) -> Result<(), StorageError> {
        sqlx::query(
            "UPDATE tuning_suggestions \
             SET advisor_note = $2, \
                 advisor_provider = $3, \
                 advisor_model = $4, \
                 advisor_version = $5, \
                 advisor_archived_at = NOW(), \
                 updated_at = NOW() \
             WHERE id = $1",
        )
        .bind(id)
        .bind(note)
        .bind(provider)
        .bind(model)
        .bind(advisor_version)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Compute controlled A/B effectiveness metrics separating advisor-assisted
    /// suggestions from local-only deterministic suggestions using identical
    /// formulas, reporting `"no_data"` when operator labels are absent.
    pub async fn tuning_effectiveness_report(
        &self,
        window_hours: i64,
    ) -> Result<TuningEffectivenessReport, StorageError> {
        let hours = window_hours.clamp(1, 2160);
        let rows: Vec<CohortAggregateRow> = sqlx::query_as(
            "SELECT \
                (advisor_note IS NOT NULL AND advisor_note <> '') AS has_advisor, \
                COUNT(*)::BIGINT AS total, \
                COUNT(*) FILTER (WHERE status = 'open')::BIGINT AS open_count, \
                COUNT(*) FILTER (WHERE status = 'applied')::BIGINT AS applied_count, \
                COUNT(*) FILTER (WHERE status = 'dismissed')::BIGINT AS dismissed_count, \
                COUNT(*) FILTER (WHERE status = 'reverted')::BIGINT AS reverted_count, \
                (AVG(EXTRACT(EPOCH FROM (decided_at - created_at))) FILTER (WHERE decided_at IS NOT NULL))::DOUBLE PRECISION AS avg_decision_secs \
             FROM tuning_suggestions \
             WHERE created_at >= NOW() - make_interval(hours => $1) \
             GROUP BY 1",
        )
        .bind(i32::try_from(hours).unwrap_or(168))
        .fetch_all(&self.pool)
        .await?;

        let label_counts: (i64, i64) = sqlx::query_as(
            "SELECT \
                COUNT(*) FILTER (WHERE label = 'false_positive')::BIGINT, \
                COUNT(*) FILTER (WHERE label = 'true_positive')::BIGINT \
             FROM security_event_labels \
             WHERE labelled_at >= NOW() - make_interval(hours => $1)",
        )
        .bind(i32::try_from(hours).unwrap_or(168))
        .fetch_one(&self.pool)
        .await?;

        let mut advisor_assisted = CohortMetrics::empty();
        let mut local_only = CohortMetrics::empty();
        for row in rows {
            let m = CohortMetrics::from_row(&row);
            if row.has_advisor {
                advisor_assisted = m;
            } else {
                local_only = m;
            }
        }
        let total_labels = label_counts.0.saturating_add(label_counts.1);
        let status = if total_labels == 0 { "no_data" } else { "ok" };
        Ok(TuningEffectivenessReport {
            status,
            window_hours: hours,
            false_positive_labels: label_counts.0,
            true_positive_labels: label_counts.1,
            total_labels,
            advisor_assisted,
            local_only,
        })
    }

    /// One page of suggestions, newest first, and the total.
    ///
    /// # Errors
    ///
    /// The database.
    pub async fn list_tuning_suggestions(
        &self,
        f: &TuningSuggestionFilter,
    ) -> Result<(Vec<TuningSuggestion>, i64), StorageError> {
        let page = f.page.unwrap_or(1).max(1);
        let size = f.page_size.unwrap_or(50).clamp(1, 200);
        let total: i64 = sqlx::query_scalar(
            r"SELECT COUNT(*) FROM tuning_suggestions
               WHERE ($1::text IS NULL OR host_code = $1)
                 AND ($2::text IS NULL OR status = $2)
                 AND ($3::text IS NULL OR kind = $3)
                 AND ($4::text[] IS NULL OR host_code = ANY($4))",
        )
        .bind(&f.host_code)
        .bind(&f.status)
        .bind(&f.kind)
        .bind(&f.host_codes)
        .fetch_one(&self.pool)
        .await?;
        let rows = sqlx::query_as::<_, TuningSuggestion>(
            r"SELECT * FROM tuning_suggestions
               WHERE ($1::text IS NULL OR host_code = $1)
                 AND ($2::text IS NULL OR status = $2)
                 AND ($3::text IS NULL OR kind = $3)
                 AND ($4::text[] IS NULL OR host_code = ANY($4))
               ORDER BY updated_at DESC, id
               LIMIT $5 OFFSET $6",
        )
        .bind(&f.host_code)
        .bind(&f.status)
        .bind(&f.kind)
        .bind(&f.host_codes)
        .bind(size)
        .bind((page - 1) * size)
        .fetch_all(&self.pool)
        .await?;
        Ok((rows, total))
    }

    /// One suggestion.
    ///
    /// # Errors
    ///
    /// The database.
    pub async fn get_tuning_suggestion(&self, id: Uuid) -> Result<Option<TuningSuggestion>, StorageError> {
        Ok(
            sqlx::query_as::<_, TuningSuggestion>("SELECT * FROM tuning_suggestions WHERE id = $1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    /// Move a suggestion from `from` to `to`, recording who, why and what
    /// was applied. `None` when it is no longer in `from` (someone else
    /// decided first).
    ///
    /// # Errors
    ///
    /// A reason that is too long, or the database.
    pub async fn decide_tuning_suggestion(
        &self,
        id: Uuid,
        from: &str,
        to: &str,
        by: &str,
        reason: &str,
        applied: Option<&serde_json::Value>,
    ) -> Result<Option<TuningSuggestion>, StorageError> {
        check_note(reason, "reason")?;
        Ok(sqlx::query_as::<_, TuningSuggestion>(
            r"UPDATE tuning_suggestions
                 SET status = $3, decided_by = $4, decided_at = NOW(), reason = $5,
                     applied = COALESCE($6, applied), updated_at = NOW()
               WHERE id = $1 AND status = $2
               RETURNING *",
        )
        .bind(id)
        .bind(from)
        .bind(to)
        .bind(by)
        .bind(reason)
        .bind(applied)
        .fetch_optional(&self.pool)
        .await?)
    }
}

#[derive(Debug, FromRow)]
struct CohortAggregateRow {
    has_advisor: bool,
    total: i64,
    open_count: i64,
    applied_count: i64,
    dismissed_count: i64,
    reverted_count: i64,
    avg_decision_secs: Option<f64>,
}

/// Metrics for one tuning cohort (`advisor_assisted` or `local_only`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CohortMetrics {
    pub total: i64,
    pub open: i64,
    pub applied: i64,
    pub dismissed: i64,
    pub reverted: i64,
    pub adoption_rate: Option<f64>,
    pub revert_rate: Option<f64>,
    pub avg_decision_secs: Option<f64>,
}

impl CohortMetrics {
    const fn empty() -> Self {
        Self {
            total: 0,
            open: 0,
            applied: 0,
            dismissed: 0,
            reverted: 0,
            adoption_rate: None,
            revert_rate: None,
            avg_decision_secs: None,
        }
    }

    #[allow(clippy::cast_precision_loss)]
    fn from_row(row: &CohortAggregateRow) -> Self {
        let decided = row.applied_count + row.dismissed_count + row.reverted_count;
        let ever_applied = row.applied_count + row.reverted_count;
        let adoption_rate = (decided > 0).then(|| ever_applied as f64 / decided as f64);
        let revert_rate = (ever_applied > 0).then(|| row.reverted_count as f64 / ever_applied as f64);
        Self {
            total: row.total,
            open: row.open_count,
            applied: row.applied_count,
            dismissed: row.dismissed_count,
            reverted: row.reverted_count,
            adoption_rate,
            revert_rate,
            avg_decision_secs: row.avg_decision_secs,
        }
    }
}

/// Controlled A/B effectiveness comparison across tuning cohorts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TuningEffectivenessReport {
    pub status: &'static str,
    pub window_hours: i64,
    pub false_positive_labels: i64,
    pub true_positive_labels: i64,
    pub total_labels: i64,
    pub advisor_assisted: CohortMetrics,
    pub local_only: CohortMetrics,
}
