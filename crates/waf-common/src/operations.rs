//! Unified change receipts, optimistic concurrency conflict payloads, and
//! deterministic content digests shared across storage, API, cluster sync,
//! CLI, and UI.

use std::fmt::Write as _;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Fixed UUID of the default tenant used for single-organisation deployments
/// and upgraded legacy databases.
pub const DEFAULT_TENANT_ID: Uuid = Uuid::from_u128(1);

/// Overall lifecycle state of a configuration or policy change operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationStatus {
    /// Written to the primary database only; not yet delivered or applied.
    Saved,
    /// Queued or in progress asynchronously.
    Pending,
    /// Delivered to target nodes, awaiting effective runtime application.
    Delivered,
    /// Applied to the in-memory engine/router on all required nodes.
    Applied,
    /// Verified as actively serving live traffic with no shadow or override.
    Served,
    /// Stored, but overridden locally (for example by a config-file site).
    Shadowed,
    /// Partial delivery, stale acknowledgement, or reachable/unreachable split.
    Degraded,
    /// Rejected, failed to persist, or failed to compile/apply.
    Failed,
    /// Explicitly rolled back to an earlier revision.
    RolledBack,
}

impl OperationStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Saved => "saved",
            Self::Pending => "pending",
            Self::Delivered => "delivered",
            Self::Applied => "applied",
            Self::Served => "served",
            Self::Shadowed => "shadowed",
            Self::Degraded => "degraded",
            Self::Failed => "failed",
            Self::RolledBack => "rolled_back",
        }
    }

    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "saved" => Some(Self::Saved),
            "pending" => Some(Self::Pending),
            "delivered" => Some(Self::Delivered),
            "applied" => Some(Self::Applied),
            "served" => Some(Self::Served),
            "shadowed" => Some(Self::Shadowed),
            "degraded" => Some(Self::Degraded),
            "failed" => Some(Self::Failed),
            "rolled_back" => Some(Self::RolledBack),
            _ => None,
        }
    }
}

/// Per-node runtime application stage for an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeStage {
    Pending,
    Delivered,
    Applied,
    Served,
    Shadowed,
    Rejected,
    Stale,
    Unreachable,
    Untested,
    NotApplicable,
}

impl NodeStage {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Delivered => "delivered",
            Self::Applied => "applied",
            Self::Served => "served",
            Self::Shadowed => "shadowed",
            Self::Rejected => "rejected",
            Self::Stale => "stale",
            Self::Unreachable => "unreachable",
            Self::Untested => "untested",
            Self::NotApplicable => "not_applicable",
        }
    }

    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "pending" => Some(Self::Pending),
            "delivered" => Some(Self::Delivered),
            "applied" => Some(Self::Applied),
            "served" => Some(Self::Served),
            "shadowed" => Some(Self::Shadowed),
            "rejected" => Some(Self::Rejected),
            "stale" => Some(Self::Stale),
            "unreachable" => Some(Self::Unreachable),
            "untested" => Some(Self::Untested),
            "not_applicable" => Some(Self::NotApplicable),
            _ => None,
        }
    }
}

/// Effective application proof reported by one node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeReceipt {
    pub node_id: String,
    pub term: i64,
    pub generation: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_digest: Option<String>,
    pub source: String,
    pub stage: NodeStage,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recoverable_action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acked_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

/// Unified change receipt returned by mutating endpoints and `GET /api/operations/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct ChangeReceipt {
    pub operation_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    pub tenant_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_code: Option<String>,
    pub resource_kind: String,
    pub resource_id: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_version: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_version: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_version: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_digest: Option<String>,
    pub status: OperationStatus,
    /// True once accepted and written to the primary database.
    pub saved: bool,
    /// True once committed durably so it survives restart.
    pub persisted: bool,
    /// True once delivered to all participating nodes (or single local node).
    pub delivered: bool,
    /// True once compiled and swapped into runtime memory on all required nodes.
    pub applied: bool,
    /// True only when actually serving traffic with no shadow, rejection, or bind failure.
    pub served: bool,
    /// True when stored successfully but shadowed by a higher-precedence source (e.g. config file).
    pub shadowed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recoverable_action: Option<String>,
    #[serde(default)]
    pub nodes: Vec<NodeReceipt>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl ChangeReceipt {
    /// Recompute aggregate progress flags and `status` from `nodes`.
    ///
    /// Never reports `Served` or `Applied` when any participating node is
    /// shadowed, rejected, stale, unreachable, or has an effective digest
    /// differing from its target digest.
    pub fn recompute_from_nodes(&mut self) {
        if self.nodes.is_empty() {
            return;
        }
        let mut any_shadowed = false;
        let mut any_rejected = false;
        let mut any_degraded = false;
        let mut any_pending = false;
        let mut all_delivered = true;
        let mut all_applied = true;
        let mut all_served = true;
        let mut relevant = 0usize;

        for node in &self.nodes {
            if matches!(node.stage, NodeStage::NotApplicable) {
                continue;
            }
            relevant += 1;
            let digest_mismatch = match (&node.target_digest, &node.effective_digest) {
                (Some(t), Some(e)) => t != e,
                _ => false,
            };
            match node.stage {
                NodeStage::Served if !digest_mismatch => {}
                NodeStage::Applied if !digest_mismatch => {
                    all_served = false;
                }
                NodeStage::Delivered => {
                    all_applied = false;
                    all_served = false;
                    any_pending = true;
                }
                NodeStage::Pending | NodeStage::Untested => {
                    all_delivered = false;
                    all_applied = false;
                    all_served = false;
                    any_pending = true;
                }
                NodeStage::Shadowed => {
                    all_applied = false;
                    all_served = false;
                    any_shadowed = true;
                }
                NodeStage::Rejected => {
                    all_applied = false;
                    all_served = false;
                    any_rejected = true;
                }
                NodeStage::Stale | NodeStage::Unreachable => {
                    all_delivered = false;
                    all_applied = false;
                    all_served = false;
                    any_degraded = true;
                }
                NodeStage::Served | NodeStage::Applied => {
                    // Digest mismatch overrides claimed stage.
                    all_applied = false;
                    all_served = false;
                    any_degraded = true;
                }
                NodeStage::NotApplicable => {}
            }
        }

        if relevant == 0 {
            return;
        }

        self.delivered = all_delivered;
        self.applied = all_applied;
        self.served = all_served;
        self.shadowed = any_shadowed;

        self.status = if any_rejected {
            OperationStatus::Failed
        } else if any_shadowed {
            OperationStatus::Shadowed
        } else if any_degraded {
            OperationStatus::Degraded
        } else if all_served {
            OperationStatus::Served
        } else if all_applied {
            OperationStatus::Applied
        } else if any_pending && all_delivered {
            OperationStatus::Delivered
        } else if any_pending {
            OperationStatus::Pending
        } else if self.saved {
            OperationStatus::Saved
        } else {
            OperationStatus::Pending
        };
    }
}

/// Structured optimistic concurrency conflict returned on HTTP 409.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionConflict {
    pub resource_kind: String,
    pub resource_id: String,
    pub expected_version: i64,
    pub current_version: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_digest: Option<String>,
    pub message: String,
}

/// Encode bytes as lowercase hexadecimal.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Compute the lowercase hex SHA-256 digest of raw bytes.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_encode(&hasher.finalize())
}

/// Compute a deterministic SHA-256 hex digest of any JSON value with object
/// keys sorted recursively.
#[must_use]
pub fn canonical_json_sha256(value: &serde_json::Value) -> String {
    let mut hasher = Sha256::new();
    hash_canonical_json(value, &mut hasher);
    hex_encode(&hasher.finalize())
}

fn hash_canonical_json(value: &serde_json::Value, hasher: &mut Sha256) {
    match value {
        serde_json::Value::Null => hasher.update(b"null"),
        serde_json::Value::Bool(b) => hasher.update(if *b { &b"true"[..] } else { &b"false"[..] }),
        serde_json::Value::Number(n) => hasher.update(n.to_string().as_bytes()),
        serde_json::Value::String(s) => {
            if let Ok(encoded) = serde_json::to_string(s) {
                hasher.update(encoded.as_bytes());
            }
        }
        serde_json::Value::Array(items) => {
            hasher.update(b"[");
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    hasher.update(b",");
                }
                hash_canonical_json(item, hasher);
            }
            hasher.update(b"]");
        }
        serde_json::Value::Object(map) => {
            hasher.update(b"{");
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_unstable();
            for (idx, key) in keys.iter().enumerate() {
                if idx > 0 {
                    hasher.update(b",");
                }
                if let Ok(encoded) = serde_json::to_string(key) {
                    hasher.update(encoded.as_bytes());
                }
                hasher.update(b":");
                if let Some(val) = map.get(*key) {
                    hash_canonical_json(val, hasher);
                }
            }
            hasher.update(b"}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_receipt(nodes: Vec<NodeReceipt>) -> ChangeReceipt {
        let now = Utc::now();
        let mut r = ChangeReceipt {
            operation_id: Uuid::new_v4(),
            idempotency_key: None,
            tenant_id: DEFAULT_TENANT_ID,
            host_code: Some("site-a".to_owned()),
            resource_kind: "host".to_owned(),
            resource_id: "site-a".to_owned(),
            action: "update".to_owned(),
            actor: Some("admin".to_owned()),
            source: "api".to_owned(),
            parent_version: Some(1),
            expected_version: Some(1),
            target_version: Some(2),
            payload_digest: Some("abc".to_owned()),
            status: OperationStatus::Saved,
            saved: true,
            persisted: true,
            delivered: false,
            applied: false,
            served: false,
            shadowed: false,
            reason: None,
            recoverable_action: None,
            nodes,
            created_at: now,
            updated_at: now,
        };
        r.recompute_from_nodes();
        r
    }

    fn node(id: &str, stage: NodeStage, target: &str, effective: &str) -> NodeReceipt {
        NodeReceipt {
            node_id: id.to_owned(),
            term: 1,
            generation: 1,
            target_digest: Some(target.to_owned()),
            effective_digest: Some(effective.to_owned()),
            source: "db".to_owned(),
            stage,
            reason: None,
            recoverable_action: None,
            acked_at: Some(Utc::now()),
            expires_at: None,
        }
    }

    #[test]
    fn canonical_json_digest_is_order_independent() {
        let a = json!({"b": 1, "a": {"y": true, "x": [1, 2]}});
        let b = json!({"a": {"x": [1, 2], "y": true}, "b": 1});
        assert_eq!(canonical_json_sha256(&a), canonical_json_sha256(&b));

        let c = json!({"a": {"x": [2, 1], "y": true}, "b": 1});
        assert_ne!(canonical_json_sha256(&a), canonical_json_sha256(&c));
    }

    #[test]
    fn shadowed_node_prevents_served_status() {
        let receipt = sample_receipt(vec![
            node("main", NodeStage::Served, "d1", "d1"),
            node("worker-1", NodeStage::Shadowed, "d1", "d0"),
        ]);
        assert_eq!(receipt.status, OperationStatus::Shadowed);
        assert!(receipt.shadowed);
        assert!(!receipt.served);
        assert!(!receipt.applied);
    }

    #[test]
    fn digest_mismatch_prevents_served_even_if_node_claims_served() {
        let receipt = sample_receipt(vec![
            node("main", NodeStage::Served, "d1", "d1"),
            node("worker-1", NodeStage::Served, "d1", "stale-digest"),
        ]);
        assert_eq!(receipt.status, OperationStatus::Degraded);
        assert!(!receipt.served);
        assert!(!receipt.applied);
    }

    #[test]
    fn all_matching_served_nodes_yield_served() {
        let receipt = sample_receipt(vec![
            node("main", NodeStage::Served, "d1", "d1"),
            node("worker-1", NodeStage::Served, "d1", "d1"),
        ]);
        assert_eq!(receipt.status, OperationStatus::Served);
        assert!(receipt.delivered);
        assert!(receipt.applied);
        assert!(receipt.served);
        assert!(!receipt.shadowed);
    }
}
