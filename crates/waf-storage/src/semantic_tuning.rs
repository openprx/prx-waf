//! Storage of the semantic tuning workflow (B05): the hit list of one site,
//! operator labels, the rows a policy replay reads, and the versions of the
//! staged semantic policy.
//!
//! Every statement is parameterised. A hit's family is the `primary_family`
//! column; rows written before migration 0022 have none and fall back to the
//! family of their first signal.

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::db::Database;
use crate::error::StorageError;
use crate::models::{
    SemanticHit, SemanticHitFilter, SemanticHitSummary, SemanticPolicyPreview, SemanticPolicyVersion, SemanticReplayRow,
};

/// The labels an operator can set.
pub const LABELS: [&str; 2] = ["true_positive", "false_positive"];

/// Longest label note kept (the column check allows the same).
pub const MAX_NOTE_CHARS: usize = 1000;

/// Longest reason kept on a policy version.
pub const MAX_REASON_CHARS: usize = 1000;

/// Most rows one replay reads.
pub const MAX_REPLAY_ROWS: i64 = 20_000;

/// The family of an observation row, with the legacy fallback. A macro so
/// every statement stays one compile-time literal (`concat!`).
macro_rules! family_sql {
    () => {
        "COALESCE(s.primary_family, s.observations->0->>'attack')"
    };
}

/// The hit-list predicate, binding `$1`..`$6`.
macro_rules! hit_predicate {
    () => {
        concat!(
            "s.recommendation <> 'none'
               AND s.created_at >= $1
               AND ($2::text IS NULL OR s.host_code = $2)
               AND ($3::text IS NULL OR ",
            family_sql!(),
            " = $3)
               AND ($4::text IS NULL
                    OR ($4 = 'unlabelled' AND l.label IS NULL)
                    OR l.label = $4)
               AND ($5::text IS NULL
                    OR ($5 = 'enforced' AND s.effective_action = 'block')
                    OR ($5 = 'shadow' AND COALESCE(s.effective_action, 'log') <> 'block'))
               AND ($6::text[] IS NULL OR s.host_code = ANY($6))"
        )
    };
}

fn unique_violation(e: &sqlx::Error) -> bool {
    e.as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .is_some_and(|code| code == "23505")
}

impl Database {
    /// One page of hits (observations recommending `block` or `log`) with
    /// their labels, newest first, and the total.
    ///
    /// # Errors
    ///
    /// An unknown `label` / `outcome` filter, or the database.
    pub async fn list_semantic_hits(
        &self,
        filter: &SemanticHitFilter,
    ) -> Result<(Vec<SemanticHit>, i64), StorageError> {
        let page = filter.page.unwrap_or(1).max(1);
        let page_size = filter.page_size.unwrap_or(50).clamp(1, 500);
        let offset = (page - 1).saturating_mul(page_size);
        let since = Self::window_cutoff(filter.hours.unwrap_or(24))?;
        let label = match filter.label.as_deref() {
            None | Some("") => None,
            Some(l @ ("true_positive" | "false_positive" | "unlabelled")) => Some(l),
            Some(other) => {
                return Err(StorageError::InvalidInput(format!(
                    "label '{other}' is not true_positive, false_positive or unlabelled"
                )));
            }
        };
        let outcome = match filter.outcome.as_deref() {
            None | Some("") => None,
            Some(o @ ("shadow" | "enforced")) => Some(o),
            Some(other) => {
                return Err(StorageError::InvalidInput(format!(
                    "outcome '{other}' is not shadow or enforced"
                )));
            }
        };
        let count_sql = concat!(
            "SELECT COUNT(*) FROM semantic_observations s
               LEFT JOIN semantic_observation_labels l ON l.observation_id = s.id
              WHERE ",
            hit_predicate!()
        );
        let total: i64 = sqlx::query_scalar(count_sql)
            .bind(since)
            .bind(&filter.host_code)
            .bind(&filter.family)
            .bind(label)
            .bind(outcome)
            .bind(&filter.allowed_sites)
            .fetch_one(&self.pool)
            .await?;
        let rows_sql = concat!(
            "SELECT s.id, s.host_code, s.client_ip, s.req_id, s.scope, s.request_score,
                    s.recommendation, s.degraded, s.observations, s.created_at, ",
            family_sql!(),
            " AS family, s.enforce_safe, s.effective_action,
                    l.label, l.note AS label_note, l.labelled_by, l.labelled_at
               FROM semantic_observations s
               LEFT JOIN semantic_observation_labels l ON l.observation_id = s.id
              WHERE ",
            hit_predicate!(),
            " ORDER BY s.created_at DESC
              LIMIT $7 OFFSET $8"
        );
        let rows = sqlx::query_as::<_, SemanticHit>(rows_sql)
            .bind(since)
            .bind(&filter.host_code)
            .bind(&filter.family)
            .bind(label)
            .bind(outcome)
            .bind(&filter.allowed_sites)
            .bind(page_size)
            .bind(offset)
            .fetch_all(&self.pool)
            .await?;
        Ok((rows, total))
    }

    /// Hits per site and family over the last `hours`, with label counts.
    ///
    /// # Errors
    ///
    /// The database.
    pub async fn semantic_hit_summary(
        &self,
        host_code: Option<&str>,
        hours: i64,
    ) -> Result<Vec<SemanticHitSummary>, StorageError> {
        let since = Self::window_cutoff(hours)?;
        let sql = concat!(
            "SELECT s.host_code, COALESCE(",
            family_sql!(),
            ", 'unknown') AS family,
                    COUNT(*) AS hits,
                    COUNT(*) FILTER (WHERE s.recommendation = 'block') AS recommended_block,
                    COUNT(*) FILTER (WHERE s.effective_action = 'block') AS enforced,
                    COUNT(*) FILTER (WHERE COALESCE(s.effective_action, 'log') <> 'block') AS shadow,
                    COUNT(l.label) FILTER (WHERE l.label = 'true_positive') AS true_positive,
                    COUNT(l.label) FILTER (WHERE l.label = 'false_positive') AS false_positive
               FROM semantic_observations s
               LEFT JOIN semantic_observation_labels l ON l.observation_id = s.id
              WHERE s.recommendation <> 'none'
                AND s.created_at >= $1
                AND ($2::text IS NULL OR s.host_code = $2)
              GROUP BY s.host_code, 2
              ORDER BY hits DESC, s.host_code, 2
              LIMIT 500"
        );
        let rows = sqlx::query_as::<_, SemanticHitSummary>(sql)
            .bind(since)
            .bind(host_code)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows)
    }

    /// Label observation `id`, replacing an earlier label. `Ok(false)` when
    /// no such observation exists (retention may have removed it).
    ///
    /// # Errors
    ///
    /// An unknown label, an over-long note, or the database.
    pub async fn label_semantic_observation(
        &self,
        id: Uuid,
        label: &str,
        note: &str,
        labelled_by: &str,
    ) -> Result<bool, StorageError> {
        if !LABELS.contains(&label) {
            return Err(StorageError::InvalidInput(format!(
                "label '{label}' is not true_positive or false_positive"
            )));
        }
        if note.chars().count() > MAX_NOTE_CHARS {
            return Err(StorageError::InvalidInput(format!(
                "note is longer than {MAX_NOTE_CHARS} characters"
            )));
        }
        let result = sqlx::query(
            r"INSERT INTO semantic_observation_labels (observation_id, label, note, labelled_by, labelled_at)
              SELECT id, $2, $3, $4, NOW() FROM semantic_observations WHERE id = $1
              ON CONFLICT (observation_id)
              DO UPDATE SET label = EXCLUDED.label, note = EXCLUDED.note,
                            labelled_by = EXCLUDED.labelled_by, labelled_at = EXCLUDED.labelled_at",
        )
        .bind(id)
        .bind(label)
        .bind(note)
        .bind(labelled_by)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Remove the label of observation `id`. `Ok(false)` when it had none.
    ///
    /// # Errors
    ///
    /// The database.
    pub async fn unlabel_semantic_observation(&self, id: Uuid) -> Result<bool, StorageError> {
        let result = sqlx::query("DELETE FROM semantic_observation_labels WHERE observation_id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// The newest observations that recommended acting, for a policy replay:
    /// at most `limit` rows (clamped to [`MAX_REPLAY_ROWS`]) since `since`,
    /// optionally of some sites and of one family.
    ///
    /// # Errors
    ///
    /// The database.
    pub async fn semantic_replay_rows(
        &self,
        since: DateTime<Utc>,
        sites: Option<&[String]>,
        family: Option<&str>,
        limit: i64,
    ) -> Result<Vec<SemanticReplayRow>, StorageError> {
        let limit = limit.clamp(1, MAX_REPLAY_ROWS);
        let sql = concat!(
            "SELECT s.id, s.host_code, s.client_ip, s.recommendation, ",
            family_sql!(),
            " AS family, s.enforce_safe, l.label, s.created_at
               FROM semantic_observations s
               LEFT JOIN semantic_observation_labels l ON l.observation_id = s.id
              WHERE s.recommendation <> 'none'
                AND s.created_at >= $1
                AND ($2::text[] IS NULL OR s.host_code = ANY($2))
                AND ($3::text IS NULL OR ",
            family_sql!(),
            " = $3)
              ORDER BY s.created_at DESC
              LIMIT $4"
        );
        let rows = sqlx::query_as::<_, SemanticReplayRow>(sql)
            .bind(since)
            .bind(sites)
            .bind(family)
            .bind(limit)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows)
    }

    /// The version of the semantic policy in force, if any was ever staged.
    ///
    /// # Errors
    ///
    /// The database.
    pub async fn latest_semantic_policy(&self) -> Result<Option<SemanticPolicyVersion>, StorageError> {
        Ok(sqlx::query_as::<_, SemanticPolicyVersion>(
            "SELECT * FROM semantic_policy_versions ORDER BY id DESC LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Policy version `id`.
    ///
    /// # Errors
    ///
    /// The database.
    pub async fn get_semantic_policy_version(&self, id: i64) -> Result<Option<SemanticPolicyVersion>, StorageError> {
        Ok(
            sqlx::query_as::<_, SemanticPolicyVersion>("SELECT * FROM semantic_policy_versions WHERE id = $1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    /// The newest `limit` policy versions (at most 200), newest first.
    ///
    /// # Errors
    ///
    /// The database.
    pub async fn list_semantic_policy_versions(&self, limit: i64) -> Result<Vec<SemanticPolicyVersion>, StorageError> {
        Ok(sqlx::query_as::<_, SemanticPolicyVersion>(
            "SELECT * FROM semantic_policy_versions ORDER BY id DESC LIMIT $1",
        )
        .bind(limit.clamp(1, 200))
        .fetch_all(&self.pool)
        .await?)
    }

    /// Store a new policy version made from version `parent_id` (0: none).
    ///
    /// # Errors
    ///
    /// [`StorageError::Conflict`] when another change was made from the same
    /// version first (the caller reloads and retries), an over-long reason,
    /// a rollback without a reason, or the database.
    pub async fn insert_semantic_policy_version(
        &self,
        parent_id: i64,
        entries: &serde_json::Value,
        action: &str,
        reason: &str,
        created_by: &str,
        rolled_back_to: Option<i64>,
    ) -> Result<SemanticPolicyVersion, StorageError> {
        if reason.chars().count() > MAX_REASON_CHARS {
            return Err(StorageError::InvalidInput(format!(
                "reason is longer than {MAX_REASON_CHARS} characters"
            )));
        }
        if action == "rollback" && reason.trim().is_empty() {
            return Err(StorageError::InvalidInput("a rollback needs a reason".to_owned()));
        }
        let result = sqlx::query_as::<_, SemanticPolicyVersion>(
            r"INSERT INTO semantic_policy_versions
                (parent_id, entries, action, reason, created_by, rolled_back_to)
              VALUES ($1, $2, $3, $4, $5, $6)
              RETURNING *",
        )
        .bind(parent_id)
        .bind(entries)
        .bind(action)
        .bind(reason)
        .bind(created_by)
        .bind(rolled_back_to)
        .fetch_one(&self.pool)
        .await;
        match result {
            Ok(row) => Ok(row),
            Err(e) if unique_violation(&e) => Err(StorageError::Conflict(format!(
                "the semantic policy changed since version {parent_id}; reload it and try again"
            ))),
            Err(e) => Err(e.into()),
        }
    }

    /// Persist a semantic policy preview bound to `base_version` and
    /// `candidate_digest`, expiring at `expires_at`.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_semantic_policy_preview(
        &self,
        host_code: Option<&str>,
        base_version: i64,
        candidate_digest: &str,
        replay_mode: &str,
        sample_window_secs: i64,
        result_json: &serde_json::Value,
        created_by: Option<&str>,
        expires_at: DateTime<Utc>,
    ) -> Result<SemanticPolicyPreview, StorageError> {
        let row = sqlx::query_as::<_, SemanticPolicyPreview>(
            r"INSERT INTO semantic_policy_previews
                (host_code, base_version, candidate_digest, replay_mode, sample_window_secs,
                 result_json, created_by, expires_at)
              VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
              RETURNING *",
        )
        .bind(host_code)
        .bind(base_version)
        .bind(candidate_digest)
        .bind(replay_mode)
        .bind(sample_window_secs)
        .bind(result_json)
        .bind(created_by)
        .bind(expires_at)
        .fetch_one(&self.pool)
        .await?;
        Ok(row)
    }

    /// Look up a persisted semantic policy preview by id.
    pub async fn get_semantic_policy_preview(&self, id: Uuid) -> Result<Option<SemanticPolicyPreview>, StorageError> {
        Ok(
            sqlx::query_as::<_, SemanticPolicyPreview>("SELECT * FROM semantic_policy_previews WHERE id = $1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    /// Mark a semantic policy preview as consumed when its candidate is staged.
    pub async fn consume_semantic_policy_preview(&self, id: Uuid) -> Result<(), StorageError> {
        sqlx::query("UPDATE semantic_policy_previews SET consumed_at = NOW() WHERE id = $1 AND consumed_at IS NULL")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}
