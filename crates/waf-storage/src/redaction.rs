//! Redaction before events are written, when `[privacy] at_storage = true`
//! (C04). The same `waf_common::privacy::Redactor` runs at export.

use std::sync::Arc;

use waf_common::privacy::Redactor;

use crate::db::Database;
use crate::models::{AttackLog, CreateSecurityEvent, CreateSemanticObservation};

impl Database {
    /// Install the storage redaction once at startup. Returns `false` when
    /// one was already installed (the first one stays). A redactor without
    /// `at_storage` is not installed: nothing is redacted before writing.
    pub fn install_storage_redaction(&self, redactor: Redactor) -> bool {
        if !redactor.at_storage() {
            return true;
        }
        self.storage_redaction.set(Arc::new(redactor)).is_ok()
    }

    fn storage_redactor(&self) -> Option<&Redactor> {
        self.storage_redaction.get().map(AsRef::as_ref)
    }

    /// `log` as it is stored.
    pub(crate) fn stored_attack_log(&self, mut log: AttackLog) -> AttackLog {
        if let Some(r) = self.storage_redactor() {
            if r.truncates_ips() {
                log.client_ip = r.truncate_ip(&log.client_ip);
            }
            log.path = r.redact_path(&log.path);
            log.query = log.query.map(|q| r.redact_query(&q));
            log.detail = log.detail.map(|d| r.redact_text(&d));
            if let Some(headers) = log.request_headers.as_mut() {
                r.redact_json(headers);
            }
        }
        log
    }

    /// `event` as it is stored.
    pub(crate) fn stored_security_event(&self, mut event: CreateSecurityEvent) -> CreateSecurityEvent {
        if let Some(r) = self.storage_redactor() {
            if r.truncates_ips() {
                event.client_ip = r.truncate_ip(&event.client_ip);
            }
            event.path = r.redact_path(&event.path);
            event.detail = event.detail.map(|d| r.redact_text(&d));
        }
        event
    }

    /// `observation` as it is stored. Its signals are de-identified already;
    /// only the client address can be truncated.
    pub(crate) fn stored_observation(&self, mut observation: CreateSemanticObservation) -> CreateSemanticObservation {
        if let Some(r) = self.storage_redactor()
            && r.truncates_ips()
        {
            observation.client_ip = r.truncate_ip(&observation.client_ip);
        }
        observation
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use waf_common::privacy::{PrivacyConfig, REDACTED};

    use super::*;

    fn log() -> AttackLog {
        AttackLog {
            id: uuid::Uuid::new_v4(),
            host_code: "shop".into(),
            host: "shop.example".into(),
            client_ip: "203.0.113.77".into(),
            method: "POST".into(),
            path: "/login?password=p".into(),
            query: Some("user=a&token=t".into()),
            rule_id: None,
            rule_name: "r".into(),
            action: "block".into(),
            phase: "body".into(),
            detail: Some("matched password=hunter2".into()),
            request_headers: Some(serde_json::json!({ "Cookie": "sid=1", "Accept": "*/*" })),
            geo_info: None,
            created_at: chrono::Utc::now(),
        }
    }

    #[tokio::test]
    async fn nothing_is_redacted_unless_storage_redaction_is_on() {
        let db = Database::connect_lazy_for_tests().expect("lazy pool");
        assert!(db.install_storage_redaction(Redactor::default()));
        let stored = db.stored_attack_log(log());
        assert_eq!(stored.detail.as_deref(), Some("matched password=hunter2"));
        assert_eq!(stored.client_ip, "203.0.113.77");
    }

    #[tokio::test]
    async fn storage_redaction_reaches_every_sensitive_field() {
        let db = Database::connect_lazy_for_tests().expect("lazy pool");
        assert!(db.install_storage_redaction(Redactor::new(&PrivacyConfig {
            at_storage: true,
            ipv4_prefix: 24,
            ..PrivacyConfig::default()
        })));
        let stored = db.stored_attack_log(log());
        assert_eq!(stored.client_ip, "203.0.113.0");
        assert_eq!(stored.path, format!("/login?password={REDACTED}"));
        assert_eq!(
            stored.query.as_deref(),
            Some(format!("user=a&token={REDACTED}").as_str())
        );
        assert_eq!(
            stored.detail.as_deref(),
            Some(format!("matched password={REDACTED}").as_str())
        );
        let headers = stored.request_headers.expect("headers");
        assert_eq!(headers["Cookie"], REDACTED);
        assert_eq!(headers["Accept"], "*/*");
    }
}
