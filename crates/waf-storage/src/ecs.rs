//! The standard schema of an export (C04): an Elastic Common Schema (ECS)
//! subset, and the redaction every exported row goes through.
//!
//! Each exported row becomes one ECS event with `@timestamp`, `ecs.version`,
//! `event.*` (`id`, `kind`, `category`, `type`, `dataset`, `action`,
//! `outcome`, `risk_score`), `observer.*`, `client.ip`/`source.ip`,
//! `http.request.method`/`http.request.id`, `url.domain`/`path`/`query`,
//! `rule.id`/`rule.name`, `user.name`, `message` and `labels.host_code`.
//! What ECS has no field for stays under the custom namespace `prx_waf.*`
//! (the table, the phase, the geo lookup, request headers, the semantic
//! signals, the audited resource). Every key a kind uses is always present
//! (`null` when empty), so CSV columns are the same for every row. The full
//! field list is in `docs/audit-export.md`.

use serde_json::{Map, Value, json};
use waf_common::privacy::Redactor;

use crate::export::ExportKind;

/// The ECS version the mapping follows.
pub const ECS_VERSION: &str = "8.11.0";

/// The schema of an export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportSchema {
    /// ECS subset (the default).
    Ecs,
    /// The table's own columns, as stored.
    Raw,
}

impl ExportSchema {
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "ecs" => Some(Self::Ecs),
            "raw" => Some(Self::Raw),
            _ => None,
        }
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ecs => "ecs",
            Self::Raw => "raw",
        }
    }
}

fn redact_string(row: &mut Value, key: &str, f: impl Fn(&str) -> String) {
    if let Some(Value::String(s)) = row.get_mut(key) {
        *s = f(s);
    }
}

/// Redact one stored row of `kind` (as `to_jsonb` renders it) in place: the
/// client address truncated, sensitive parameters in path, query and detail,
/// sensitive headers and keys in JSON columns.
pub fn redact_row(kind: ExportKind, r: &Redactor, row: &mut Value) {
    let ip_column = match kind {
        ExportKind::AuditLog => "ip_addr",
        ExportKind::AttackLogs | ExportKind::SecurityEvents | ExportKind::SemanticObservations => "client_ip",
    };
    if r.truncates_ips() {
        redact_string(row, ip_column, |ip| r.truncate_ip(ip));
    }
    match kind {
        ExportKind::AttackLogs | ExportKind::SecurityEvents => {
            redact_string(row, "path", |p| r.redact_path(p));
            redact_string(row, "query", |q| r.redact_query(q));
            redact_string(row, "detail", |d| r.redact_text(d));
            if let Some(headers) = row.get_mut("request_headers") {
                r.redact_json(headers);
            }
        }
        ExportKind::AuditLog => {
            if let Some(detail) = row.get_mut("detail") {
                r.redact_json(detail);
            }
        }
        ExportKind::SemanticObservations => {}
    }
}

fn field<'a>(row: &'a Value, key: &str) -> &'a Value {
    row.get(key).unwrap_or(&Value::Null)
}

/// `inet` text without a `/32` or `/128` mask.
fn bare_ip(value: &Value) -> Value {
    value.as_str().map_or(Value::Null, |s| {
        Value::String(s.split('/').next().unwrap_or_default().to_owned())
    })
}

fn outcome_of_action(action: &Value) -> &'static str {
    match action.as_str() {
        Some("block" | "deny" | "challenge" | "drop" | "redirect") => "failure",
        Some(_) => "success",
        None => "unknown",
    }
}

/// The ECS event of one (already redacted) row of `kind`.
#[must_use]
pub fn ecs_event(kind: ExportKind, row: &Value) -> Value {
    let common = json!({
        "@timestamp": field(row, "created_at"),
        "ecs": { "version": ECS_VERSION },
        "observer": { "product": "Sylvode WAF", "type": "waf" },
        "labels": { "host_code": field(row, "host_code") },
    });
    let specific = match kind {
        ExportKind::AttackLogs => json!({
            "event": {
                "id": field(row, "id"),
                "kind": "alert",
                "category": ["web", "intrusion_detection"],
                "type": ["denied"],
                "dataset": "prx_waf.attack_logs",
                "action": field(row, "action"),
                "outcome": outcome_of_action(field(row, "action")),
                "risk_score": Value::Null,
            },
            "client": { "ip": bare_ip(field(row, "client_ip")) },
            "source": { "ip": bare_ip(field(row, "client_ip")) },
            "http": { "request": { "method": field(row, "method"), "id": Value::Null } },
            "url": { "domain": field(row, "host"), "path": field(row, "path"), "query": field(row, "query") },
            "rule": { "id": field(row, "rule_id"), "name": field(row, "rule_name") },
            "user": { "name": Value::Null },
            "message": field(row, "detail"),
            "prx_waf": {
                "table": "attack_logs",
                "phase": field(row, "phase"),
                "geo": field(row, "geo_info"),
                "request_headers": field(row, "request_headers"),
            },
        }),
        ExportKind::SecurityEvents => json!({
            "event": {
                "id": field(row, "id"),
                "kind": "alert",
                "category": ["web", "intrusion_detection"],
                "type": ["info"],
                "dataset": "prx_waf.security_events",
                "action": field(row, "action"),
                "outcome": outcome_of_action(field(row, "action")),
                "risk_score": Value::Null,
            },
            "client": { "ip": bare_ip(field(row, "client_ip")) },
            "source": { "ip": bare_ip(field(row, "client_ip")) },
            "http": { "request": { "method": field(row, "method"), "id": Value::Null } },
            "url": { "domain": Value::Null, "path": field(row, "path"), "query": Value::Null },
            "rule": { "id": field(row, "rule_id"), "name": field(row, "rule_name") },
            "user": { "name": Value::Null },
            "message": field(row, "detail"),
            "prx_waf": { "table": "security_events", "geo": field(row, "geo_info") },
        }),
        ExportKind::SemanticObservations => json!({
            "event": {
                "id": field(row, "id"),
                "kind": "event",
                "category": ["intrusion_detection"],
                "type": ["info"],
                "dataset": "prx_waf.semantic_observations",
                "action": field(row, "recommendation"),
                "outcome": "unknown",
                "risk_score": field(row, "request_score"),
            },
            "client": { "ip": bare_ip(field(row, "client_ip")) },
            "source": { "ip": bare_ip(field(row, "client_ip")) },
            "http": { "request": { "method": Value::Null, "id": field(row, "req_id") } },
            "url": { "domain": Value::Null, "path": Value::Null, "query": Value::Null },
            "rule": { "id": Value::Null, "name": field(row, "primary_family") },
            "user": { "name": Value::Null },
            "message": Value::Null,
            "prx_waf": {
                "table": "semantic_observations",
                "semantic": {
                    "scope": field(row, "scope"),
                    "pipeline": field(row, "pipeline"),
                    "degraded": field(row, "degraded"),
                    "exhausted": field(row, "exhausted"),
                    "observations": field(row, "observations"),
                },
            },
        }),
        ExportKind::AuditLog => {
            let status = row.get("detail").and_then(|d| d.get("status")).and_then(Value::as_u64);
            let outcome = match status {
                Some(s) if s >= 400 => "failure",
                Some(_) => "success",
                None => "unknown",
            };
            json!({
                "event": {
                    "id": field(row, "id"),
                    "kind": "event",
                    "category": ["configuration", "iam"],
                    "type": ["change"],
                    "dataset": "prx_waf.audit_log",
                    "action": field(row, "action"),
                    "outcome": outcome,
                    "risk_score": Value::Null,
                },
                "client": { "ip": field(row, "ip_addr") },
                "source": { "ip": field(row, "ip_addr") },
                "http": { "request": { "method": Value::Null, "id": Value::Null } },
                "url": { "domain": Value::Null, "path": Value::Null, "query": Value::Null },
                "rule": { "id": Value::Null, "name": Value::Null },
                "user": { "name": field(row, "admin_username") },
                "message": Value::Null,
                "prx_waf": {
                    "table": "audit_log",
                    "resource": { "type": field(row, "resource_type"), "id": field(row, "resource_id") },
                    "detail": field(row, "detail"),
                },
            })
        }
    };
    merge(common, specific)
}

fn merge(mut base: Value, extra: Value) -> Value {
    if let (Some(base), Value::Object(extra)) = (base.as_object_mut(), extra) {
        for (k, v) in extra {
            base.insert(k, v);
        }
    }
    base
}

/// `value` with nested objects flattened to dotted keys (`event.action`),
/// for CSV. Arrays stay one cell.
#[must_use]
pub fn flatten(value: &Value) -> Value {
    fn walk(prefix: &str, value: &Value, out: &mut Map<String, Value>) {
        match value {
            // A custom JSON column (geo, headers, detail, signals) stays one
            // cell; only the ECS structure itself is flattened.
            Value::Object(map) if !prefix.starts_with("prx_waf.") => {
                for (k, v) in map {
                    let key = if prefix.is_empty() {
                        k.clone()
                    } else {
                        format!("{prefix}.{k}")
                    };
                    walk(&key, v, out);
                }
            }
            other => {
                out.insert(prefix.to_owned(), other.clone());
            }
        }
    }
    let mut out = Map::new();
    walk("", value, &mut out);
    Value::Object(out)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use waf_common::privacy::{PrivacyConfig, REDACTED};

    use super::*;

    fn attack_row() -> Value {
        json!({
            "id": "5f0c6c1e-0000-4000-8000-000000000001",
            "host_code": "shop",
            "host": "shop.example",
            "client_ip": "203.0.113.77/32",
            "method": "POST",
            "path": "/login?pwd=x",
            "query": "user=a&password=b",
            "rule_id": "942100",
            "rule_name": "SQLi",
            "action": "block",
            "phase": "body",
            "detail": "matched token=abc in ARGS",
            "request_headers": { "Cookie": "sid=1", "Accept": "*/*" },
            "geo_info": { "iso_code": "NL" },
            "created_at": "2026-12-15T10:00:00.000001+00:00",
        })
    }

    #[test]
    fn an_attack_row_is_redacted_and_mapped_to_ecs() {
        let r = Redactor::new(&PrivacyConfig {
            ipv4_prefix: 24,
            ..PrivacyConfig::default()
        });
        let mut row = attack_row();
        redact_row(ExportKind::AttackLogs, &r, &mut row);
        let e = ecs_event(ExportKind::AttackLogs, &row);
        assert_eq!(e["@timestamp"], "2026-12-15T10:00:00.000001+00:00");
        assert_eq!(e["ecs"]["version"], ECS_VERSION);
        assert_eq!(e["event"]["kind"], "alert");
        assert_eq!(e["event"]["outcome"], "failure");
        assert_eq!(e["event"]["dataset"], "prx_waf.attack_logs");
        assert_eq!(e["client"]["ip"], "203.0.113.0");
        assert_eq!(e["url"]["path"], format!("/login?pwd={REDACTED}"));
        assert_eq!(e["url"]["query"], format!("user=a&password={REDACTED}"));
        assert_eq!(e["message"], format!("matched token={REDACTED} in ARGS"));
        assert_eq!(e["prx_waf"]["request_headers"]["Cookie"], REDACTED);
        assert_eq!(e["prx_waf"]["request_headers"]["Accept"], "*/*");
        assert_eq!(e["rule"]["id"], "942100");
        assert_eq!(e["labels"]["host_code"], "shop");
        let text = e.to_string();
        for secret in ["sid=1", "abc", "=b", "=x", ".77"] {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
    }

    #[test]
    fn the_audit_trail_maps_user_and_outcome_and_loses_secret_keys() {
        let r = Redactor::default();
        let mut row = json!({
            "id": 17, "admin_username": "alice", "action": "PUT /api/users/{id}",
            "resource_type": "users", "resource_id": "x", "ip_addr": "198.51.100.4",
            "detail": { "status": 403, "body": { "password": "p" } },
            "host_code": null, "created_at": "2026-12-15T10:00:00+00:00",
        });
        redact_row(ExportKind::AuditLog, &r, &mut row);
        let e = ecs_event(ExportKind::AuditLog, &row);
        assert_eq!(e["user"]["name"], "alice");
        assert_eq!(e["event"]["outcome"], "failure");
        assert_eq!(e["source"]["ip"], "198.51.100.4", "no truncation configured");
        assert_eq!(e["prx_waf"]["detail"]["body"]["password"], REDACTED);
    }

    #[test]
    fn every_row_of_a_kind_has_the_same_flat_columns() {
        for kind in ExportKind::ALL {
            let empty = flatten(&ecs_event(kind, &json!({})));
            let full = flatten(&ecs_event(kind, &attack_row()));
            let keys = |v: &Value| v.as_object().map(|m| m.keys().cloned().collect::<Vec<_>>());
            assert_eq!(keys(&empty), keys(&full), "{kind:?}");
            assert!(empty.get("event.action").is_some());
            assert!(empty.get("@timestamp").is_some());
        }
        let flat = flatten(&ecs_event(ExportKind::AttackLogs, &attack_row()));
        assert_eq!(
            flat["prx_waf.request_headers"]["Accept"], "*/*",
            "custom JSON stays one cell"
        );
        assert_eq!(flat["prx_waf.phase"], "body");
    }

    #[test]
    fn schemas_parse() {
        assert_eq!(ExportSchema::parse("ecs"), Some(ExportSchema::Ecs));
        assert_eq!(ExportSchema::parse("raw"), Some(ExportSchema::Raw));
        assert_eq!(ExportSchema::parse("ocsf"), None);
    }
}
