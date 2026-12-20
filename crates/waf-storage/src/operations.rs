//! Persistence for unified change operation receipts, per-node delivery proofs,
//! idempotent retry lookup, and the transactional cluster publish outbox.

use chrono::{DateTime, Utc};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;
use waf_common::operations::{ChangeReceipt, DEFAULT_TENANT_ID, NodeReceipt, NodeStage, OperationStatus};

use crate::{Database, StorageError};

/// Input for recording a new change operation.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct NewChangeOperation {
    pub operation_id: Uuid,
    pub idempotency_key: Option<String>,
    pub tenant_id: Uuid,
    pub host_code: Option<String>,
    pub resource_kind: String,
    pub resource_id: String,
    pub action: String,
    pub actor: Option<String>,
    pub source: String,
    pub parent_version: Option<i64>,
    pub expected_version: Option<i64>,
    pub target_version: Option<i64>,
    pub payload_digest: Option<String>,
    pub status: OperationStatus,
    pub saved: bool,
    pub persisted: bool,
    pub delivered: bool,
    pub applied: bool,
    pub served: bool,
    pub shadowed: bool,
    pub reason: Option<String>,
    pub recoverable_action: Option<String>,
}

impl Default for NewChangeOperation {
    fn default() -> Self {
        Self {
            operation_id: Uuid::new_v4(),
            idempotency_key: None,
            tenant_id: DEFAULT_TENANT_ID,
            host_code: None,
            resource_kind: String::new(),
            resource_id: String::new(),
            action: String::new(),
            actor: None,
            source: "api".to_owned(),
            parent_version: None,
            expected_version: None,
            target_version: None,
            payload_digest: None,
            status: OperationStatus::Saved,
            saved: true,
            persisted: true,
            delivered: false,
            applied: false,
            served: false,
            shadowed: false,
            reason: None,
            recoverable_action: None,
        }
    }
}

/// Stored idempotent replay result for a change operation.
#[derive(Debug, Clone)]
pub struct StoredOperationResponse {
    pub operation_id: Uuid,
    pub response_status: Option<i32>,
    pub response_body: Option<serde_json::Value>,
    pub receipt: ChangeReceipt,
}

/// Query filter for listing change operations.
#[derive(Debug, Clone, Default)]
pub struct OperationFilter {
    pub tenant_id: Option<Uuid>,
    pub host_code: Option<String>,
    pub resource_kind: Option<String>,
    pub resource_id: Option<String>,
    pub status: Option<String>,
    pub limit: i64,
}

/// Input for enqueuing a cluster publish outbox item inside the caller's DB transaction.
#[derive(Debug, Clone)]
pub struct NewOutboxEntry {
    pub operation_id: Option<Uuid>,
    pub policy_kind: String,
    pub tenant_id: Uuid,
    pub resource_id: Option<String>,
    pub version: i64,
    pub payload_digest: Option<String>,
}

/// Row from `cluster_publish_outbox`.
#[derive(Debug, Clone, serde::Serialize, sqlx::FromRow)]
pub struct OutboxRow {
    pub id: i64,
    pub operation_id: Option<Uuid>,
    pub policy_kind: String,
    pub tenant_id: Uuid,
    pub resource_id: Option<String>,
    pub version: i64,
    pub payload_digest: Option<String>,
    pub status: String,
    pub attempts: i32,
    pub max_attempts: i32,
    pub next_attempt_at: DateTime<Utc>,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub published_at: Option<DateTime<Utc>>,
}

#[derive(Debug, sqlx::FromRow)]
#[allow(clippy::struct_excessive_bools)]
struct ChangeOperationRow {
    operation_id: Uuid,
    idempotency_key: Option<String>,
    tenant_id: Uuid,
    host_code: Option<String>,
    resource_kind: String,
    resource_id: String,
    action: String,
    actor: Option<String>,
    source: String,
    parent_version: Option<i64>,
    expected_version: Option<i64>,
    target_version: Option<i64>,
    payload_digest: Option<String>,
    status: String,
    saved: bool,
    persisted: bool,
    delivered: bool,
    applied: bool,
    served: bool,
    shadowed: bool,
    reason: Option<String>,
    recoverable_action: Option<String>,
    response_status: Option<i32>,
    response_body: Option<serde_json::Value>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

#[derive(Debug, sqlx::FromRow)]
struct ChangeOperationNodeRow {
    node_id: String,
    term: i64,
    generation: i64,
    target_digest: Option<String>,
    effective_digest: Option<String>,
    source: String,
    stage: String,
    reason: Option<String>,
    recoverable_action: Option<String>,
    acked_at: Option<DateTime<Utc>>,
    expires_at: Option<DateTime<Utc>>,
}

impl ChangeOperationRow {
    fn into_receipt(self, nodes: Vec<NodeReceipt>) -> ChangeReceipt {
        ChangeReceipt {
            operation_id: self.operation_id,
            idempotency_key: self.idempotency_key,
            tenant_id: self.tenant_id,
            host_code: self.host_code,
            resource_kind: self.resource_kind,
            resource_id: self.resource_id,
            action: self.action,
            actor: self.actor,
            source: self.source,
            parent_version: self.parent_version,
            expected_version: self.expected_version,
            target_version: self.target_version,
            payload_digest: self.payload_digest.map(|d| d.trim().to_owned()),
            status: OperationStatus::parse(&self.status).unwrap_or(OperationStatus::Pending),
            saved: self.saved,
            persisted: self.persisted,
            delivered: self.delivered,
            applied: self.applied,
            served: self.served,
            shadowed: self.shadowed,
            reason: self.reason,
            recoverable_action: self.recoverable_action,
            nodes,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

impl From<ChangeOperationNodeRow> for NodeReceipt {
    fn from(row: ChangeOperationNodeRow) -> Self {
        Self {
            node_id: row.node_id,
            term: row.term,
            generation: row.generation,
            target_digest: row.target_digest.map(|d| d.trim().to_owned()),
            effective_digest: row.effective_digest.map(|d| d.trim().to_owned()),
            source: row.source,
            stage: NodeStage::parse(&row.stage).unwrap_or(NodeStage::Pending),
            reason: row.reason,
            recoverable_action: row.recoverable_action,
            acked_at: row.acked_at,
            expires_at: row.expires_at,
        }
    }
}

impl Database {
    /// Look up a previously recorded operation by `(tenant_id, idempotency_key)`
    /// so retries replay the original receipt without executing side effects twice.
    pub async fn find_operation_by_idempotency(
        &self,
        tenant_id: Uuid,
        idempotency_key: &str,
    ) -> Result<Option<StoredOperationResponse>, StorageError> {
        let row: Option<ChangeOperationRow> = sqlx::query_as(
            "SELECT operation_id, idempotency_key, tenant_id, host_code, resource_kind, resource_id, \
                    action, actor, source, parent_version, expected_version, target_version, \
                    payload_digest, status, saved, persisted, delivered, applied, served, shadowed, \
                    reason, recoverable_action, response_status, response_body, created_at, updated_at \
             FROM change_operations \
             WHERE tenant_id = $1 AND idempotency_key = $2",
        )
        .bind(tenant_id)
        .bind(idempotency_key)
        .fetch_optional(&self.pool)
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };
        let nodes = self.list_operation_nodes(row.operation_id).await?;
        let response_status = row.response_status;
        let response_body = row.response_body.clone();
        let operation_id = row.operation_id;
        Ok(Some(StoredOperationResponse {
            operation_id,
            response_status,
            response_body,
            receipt: row.into_receipt(nodes),
        }))
    }

    /// Insert a new change operation inside an active database transaction.
    pub async fn create_operation_tx(
        tx: &mut Transaction<'_, Postgres>,
        op: &NewChangeOperation,
    ) -> Result<ChangeReceipt, StorageError> {
        let row: ChangeOperationRow = sqlx::query_as(
            "INSERT INTO change_operations ( \
                operation_id, idempotency_key, tenant_id, host_code, resource_kind, resource_id, \
                action, actor, source, parent_version, expected_version, target_version, \
                payload_digest, status, saved, persisted, delivered, applied, served, shadowed, \
                reason, recoverable_action \
             ) VALUES ( \
                $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, \
                $13, $14, $15, $16, $17, $18, $19, $20, $21, $22 \
             ) \
             RETURNING operation_id, idempotency_key, tenant_id, host_code, resource_kind, resource_id, \
                       action, actor, source, parent_version, expected_version, target_version, \
                       payload_digest, status, saved, persisted, delivered, applied, served, shadowed, \
                       reason, recoverable_action, response_status, response_body, created_at, updated_at",
        )
        .bind(op.operation_id)
        .bind(&op.idempotency_key)
        .bind(op.tenant_id)
        .bind(&op.host_code)
        .bind(&op.resource_kind)
        .bind(&op.resource_id)
        .bind(&op.action)
        .bind(&op.actor)
        .bind(&op.source)
        .bind(op.parent_version)
        .bind(op.expected_version)
        .bind(op.target_version)
        .bind(&op.payload_digest)
        .bind(op.status.as_str())
        .bind(op.saved)
        .bind(op.persisted)
        .bind(op.delivered)
        .bind(op.applied)
        .bind(op.served)
        .bind(op.shadowed)
        .bind(&op.reason)
        .bind(&op.recoverable_action)
        .fetch_one(&mut **tx)
        .await?;

        Ok(row.into_receipt(Vec::new()))
    }

    /// Insert a new change operation directly on the pool.
    pub async fn create_operation(&self, op: &NewChangeOperation) -> Result<ChangeReceipt, StorageError> {
        let mut tx = self.pool.begin().await?;
        let receipt = Self::create_operation_tx(&mut tx, op).await?;
        tx.commit().await?;
        Ok(receipt)
    }

    /// Update an existing operation's status, progress booleans, and cached
    /// idempotent response payload.
    #[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
    pub async fn update_operation_state(
        &self,
        operation_id: Uuid,
        status: OperationStatus,
        delivered: bool,
        applied: bool,
        served: bool,
        shadowed: bool,
        reason: Option<&str>,
        recoverable_action: Option<&str>,
        response_status: Option<i32>,
        response_body: Option<&serde_json::Value>,
    ) -> Result<Option<ChangeReceipt>, StorageError> {
        let row: Option<ChangeOperationRow> = sqlx::query_as(
            "UPDATE change_operations \
             SET status = $2, delivered = $3, applied = $4, served = $5, shadowed = $6, \
                 reason = $7, recoverable_action = $8, \
                 response_status = COALESCE($9, response_status), \
                 response_body = COALESCE($10, response_body), \
                 updated_at = NOW() \
             WHERE operation_id = $1 \
             RETURNING operation_id, idempotency_key, tenant_id, host_code, resource_kind, resource_id, \
                       action, actor, source, parent_version, expected_version, target_version, \
                       payload_digest, status, saved, persisted, delivered, applied, served, shadowed, \
                       reason, recoverable_action, response_status, response_body, created_at, updated_at",
        )
        .bind(operation_id)
        .bind(status.as_str())
        .bind(delivered)
        .bind(applied)
        .bind(served)
        .bind(shadowed)
        .bind(reason)
        .bind(recoverable_action)
        .bind(response_status)
        .bind(response_body)
        .fetch_optional(&self.pool)
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };
        let nodes = self.list_operation_nodes(operation_id).await?;
        Ok(Some(row.into_receipt(nodes)))
    }

    /// Upsert one node's delivery/application/serving proof for an operation
    /// and recompute the parent operation's aggregate status.
    pub async fn upsert_operation_node(
        &self,
        operation_id: Uuid,
        node: &NodeReceipt,
    ) -> Result<Option<ChangeReceipt>, StorageError> {
        sqlx::query(
            "INSERT INTO change_operation_nodes ( \
                operation_id, node_id, term, generation, target_digest, effective_digest, \
                source, stage, reason, recoverable_action, acked_at, expires_at, updated_at \
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, NOW()) \
             ON CONFLICT (operation_id, node_id) DO UPDATE SET \
                term = EXCLUDED.term, \
                generation = EXCLUDED.generation, \
                target_digest = EXCLUDED.target_digest, \
                effective_digest = EXCLUDED.effective_digest, \
                source = EXCLUDED.source, \
                stage = EXCLUDED.stage, \
                reason = EXCLUDED.reason, \
                recoverable_action = EXCLUDED.recoverable_action, \
                acked_at = EXCLUDED.acked_at, \
                expires_at = EXCLUDED.expires_at, \
                updated_at = NOW()",
        )
        .bind(operation_id)
        .bind(&node.node_id)
        .bind(node.term)
        .bind(node.generation)
        .bind(&node.target_digest)
        .bind(&node.effective_digest)
        .bind(&node.source)
        .bind(node.stage.as_str())
        .bind(&node.reason)
        .bind(&node.recoverable_action)
        .bind(node.acked_at)
        .bind(node.expires_at)
        .execute(&self.pool)
        .await?;

        let Some(mut receipt) = self.get_operation(operation_id).await? else {
            return Ok(None);
        };
        receipt.recompute_from_nodes();
        self.update_operation_state(
            operation_id,
            receipt.status,
            receipt.delivered,
            receipt.applied,
            receipt.served,
            receipt.shadowed,
            receipt.reason.as_deref(),
            receipt.recoverable_action.as_deref(),
            None,
            None,
        )
        .await
    }

    /// Fetch a single operation receipt with all node acknowledgements.
    pub async fn get_operation(&self, operation_id: Uuid) -> Result<Option<ChangeReceipt>, StorageError> {
        let row: Option<ChangeOperationRow> = sqlx::query_as(
            "SELECT operation_id, idempotency_key, tenant_id, host_code, resource_kind, resource_id, \
                    action, actor, source, parent_version, expected_version, target_version, \
                    payload_digest, status, saved, persisted, delivered, applied, served, shadowed, \
                    reason, recoverable_action, response_status, response_body, created_at, updated_at \
             FROM change_operations \
             WHERE operation_id = $1",
        )
        .bind(operation_id)
        .fetch_optional(&self.pool)
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };
        let nodes = self.list_operation_nodes(operation_id).await?;
        Ok(Some(row.into_receipt(nodes)))
    }

    /// List recent operations matching `filter`.
    pub async fn list_operations(&self, filter: &OperationFilter) -> Result<Vec<ChangeReceipt>, StorageError> {
        let limit = filter.limit.clamp(1, 200);
        let rows: Vec<ChangeOperationRow> = sqlx::query_as(
            "SELECT operation_id, idempotency_key, tenant_id, host_code, resource_kind, resource_id, \
                    action, actor, source, parent_version, expected_version, target_version, \
                    payload_digest, status, saved, persisted, delivered, applied, served, shadowed, \
                    reason, recoverable_action, response_status, response_body, created_at, updated_at \
             FROM change_operations \
             WHERE ($1::uuid IS NULL OR tenant_id = $1) \
               AND ($2::text IS NULL OR host_code = $2) \
               AND ($3::text IS NULL OR resource_kind = $3) \
               AND ($4::text IS NULL OR resource_id = $4) \
               AND ($5::text IS NULL OR status = $5) \
             ORDER BY created_at DESC \
             LIMIT $6",
        )
        .bind(filter.tenant_id)
        .bind(filter.host_code.as_deref())
        .bind(filter.resource_kind.as_deref())
        .bind(filter.resource_id.as_deref())
        .bind(filter.status.as_deref())
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        let mut receipts = Vec::with_capacity(rows.len());
        for row in rows {
            let nodes = self.list_operation_nodes(row.operation_id).await?;
            receipts.push(row.into_receipt(nodes));
        }
        Ok(receipts)
    }

    async fn list_operation_nodes(&self, operation_id: Uuid) -> Result<Vec<NodeReceipt>, StorageError> {
        let rows: Vec<ChangeOperationNodeRow> = sqlx::query_as(
            "SELECT node_id, term, generation, target_digest, effective_digest, \
                    source, stage, reason, recoverable_action, acked_at, expires_at \
             FROM change_operation_nodes \
             WHERE operation_id = $1 \
             ORDER BY node_id ASC",
        )
        .bind(operation_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(NodeReceipt::from).collect())
    }

    /// Enqueue a cluster policy publish record in the caller's DB transaction
    /// so the database write and pending cluster publish commit atomically.
    pub async fn enqueue_outbox_tx(
        tx: &mut Transaction<'_, Postgres>,
        entry: &NewOutboxEntry,
    ) -> Result<i64, StorageError> {
        // Supersede older pending entries of the same policy kind and resource
        // so reconcilers always converge to the newest version without replaying stale ones.
        sqlx::query(
            "UPDATE cluster_publish_outbox \
             SET status = 'superseded' \
             WHERE policy_kind = $1 \
               AND tenant_id = $2 \
               AND (($3::text IS NULL AND resource_id IS NULL) OR resource_id = $3) \
               AND status IN ('pending', 'failed') \
               AND version < $4",
        )
        .bind(&entry.policy_kind)
        .bind(entry.tenant_id)
        .bind(entry.resource_id.as_deref())
        .bind(entry.version)
        .execute(&mut **tx)
        .await?;

        let id: i64 = sqlx::query_scalar(
            "INSERT INTO cluster_publish_outbox ( \
                operation_id, policy_kind, tenant_id, resource_id, version, payload_digest, status \
             ) VALUES ($1, $2, $3, $4, $5, $6, 'pending') \
             RETURNING id",
        )
        .bind(entry.operation_id)
        .bind(&entry.policy_kind)
        .bind(entry.tenant_id)
        .bind(entry.resource_id.as_deref())
        .bind(entry.version)
        .bind(entry.payload_digest.as_deref())
        .fetch_one(&mut **tx)
        .await?;

        Ok(id)
    }

    /// Enqueue a cluster publish entry directly on the pool.
    pub async fn enqueue_outbox(&self, entry: &NewOutboxEntry) -> Result<i64, StorageError> {
        let mut tx = self.pool.begin().await?;
        let id = Self::enqueue_outbox_tx(&mut tx, entry).await?;
        tx.commit().await?;
        Ok(id)
    }

    /// Fetch pending or retry-due outbox items ordered oldest-first.
    pub async fn claim_due_outbox_entries(&self, limit: i64) -> Result<Vec<OutboxRow>, StorageError> {
        let limit = limit.clamp(1, 100);
        let rows: Vec<OutboxRow> = sqlx::query_as(
            "SELECT id, operation_id, policy_kind, tenant_id, resource_id, version, \
                    payload_digest, status, attempts, max_attempts, next_attempt_at, \
                    last_error, created_at, published_at \
             FROM cluster_publish_outbox \
             WHERE status IN ('pending', 'failed') \
               AND attempts < max_attempts \
               AND next_attempt_at <= NOW() \
             ORDER BY next_attempt_at ASC, id ASC \
             LIMIT $1",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    /// Mark an outbox entry as published.
    pub async fn mark_outbox_published(&self, id: i64) -> Result<(), StorageError> {
        sqlx::query(
            "UPDATE cluster_publish_outbox \
             SET status = 'published', published_at = NOW(), last_error = NULL \
             WHERE id = $1",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Record a failed publish attempt with exponential backoff (capped at 5 minutes).
    pub async fn mark_outbox_failed(&self, id: i64, error: &str) -> Result<(), StorageError> {
        sqlx::query(
            "UPDATE cluster_publish_outbox \
             SET status = 'failed', \
                 attempts = attempts + 1, \
                 last_error = $2, \
                 next_attempt_at = NOW() + make_interval(secs => LEAST(300, POWER(2, LEAST(attempts, 8))::int)) \
             WHERE id = $1",
        )
        .bind(id)
        .bind(error)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Count stalled outbox items (failed or pending past `stale_secs`).
    pub async fn count_stalled_outbox(&self, stale_secs: i64) -> Result<i64, StorageError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM cluster_publish_outbox \
             WHERE status IN ('pending', 'failed') \
               AND created_at < NOW() - make_interval(secs => $1)",
        )
        .bind(i32::try_from(stale_secs.clamp(1, 86_400)).unwrap_or(60))
        .fetch_one(&self.pool)
        .await?;
        Ok(count)
    }

    /// List recent outbox entries (for operator visibility and manual recovery).
    pub async fn list_outbox_entries(&self, limit: i64) -> Result<Vec<OutboxRow>, StorageError> {
        let limit = limit.clamp(1, 200);
        let rows: Vec<OutboxRow> = sqlx::query_as(
            "SELECT id, operation_id, policy_kind, tenant_id, resource_id, version, \
                    payload_digest, status, attempts, max_attempts, next_attempt_at, \
                    last_error, created_at, published_at \
             FROM cluster_publish_outbox \
             ORDER BY id DESC \
             LIMIT $1",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    /// Prune published or superseded outbox rows older than `retention_days`.
    pub async fn prune_outbox(&self, retention_days: i32) -> Result<u64, StorageError> {
        let days = retention_days.clamp(1, 3650);
        let res = sqlx::query(
            "DELETE FROM cluster_publish_outbox \
             WHERE status IN ('published', 'superseded') \
               AND created_at < NOW() - make_interval(days => $1)",
        )
        .bind(days)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    /// Upsert the term-fenced cluster leader lease so clients and peers can
    /// discover the current authoritative Main admin endpoint without split-brain.
    pub async fn upsert_leader_lease(
        &self,
        leader_node_id: &str,
        leader_admin_addr: &str,
        term: i64,
        lease_secs: i32,
    ) -> Result<bool, StorageError> {
        let lease_secs = lease_secs.clamp(5, 300);
        let res = sqlx::query(
            "INSERT INTO cluster_leader_lease ( \
                cluster_key, leader_node_id, leader_admin_addr, term, lease_expires_at, updated_at \
             ) VALUES ( \
                'default', $1, $2, $3, NOW() + make_interval(secs => $4), NOW() \
             ) \
             ON CONFLICT (cluster_key) DO UPDATE SET \
                leader_node_id = EXCLUDED.leader_node_id, \
                leader_admin_addr = EXCLUDED.leader_admin_addr, \
                term = EXCLUDED.term, \
                lease_expires_at = EXCLUDED.lease_expires_at, \
                updated_at = NOW() \
             WHERE cluster_leader_lease.term < EXCLUDED.term \
                OR (cluster_leader_lease.term = EXCLUDED.term AND cluster_leader_lease.leader_node_id = EXCLUDED.leader_node_id) \
                OR cluster_leader_lease.lease_expires_at < NOW()",
        )
        .bind(leader_node_id)
        .bind(leader_admin_addr)
        .bind(term)
        .bind(lease_secs)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Return the current cluster leader lease, if any.
    pub async fn get_leader_lease(&self) -> Result<Option<ClusterLeaderLease>, StorageError> {
        let row: Option<ClusterLeaderLease> = sqlx::query_as(
            "SELECT cluster_key, leader_node_id, leader_admin_addr, term, lease_expires_at, updated_at \
             FROM cluster_leader_lease \
             WHERE cluster_key = 'default'",
        )
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }
}

/// Term-fenced leader lease stored in `cluster_leader_lease`.
#[derive(Debug, Clone, serde::Serialize, sqlx::FromRow)]
pub struct ClusterLeaderLease {
    pub cluster_key: String,
    pub leader_node_id: String,
    pub leader_admin_addr: String,
    pub term: i64,
    pub lease_expires_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}
