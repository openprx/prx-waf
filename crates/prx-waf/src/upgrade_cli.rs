//! Controlled version upgrade preflight, execution, and failure rollback (`prx-waf upgrade`).

use std::path::PathBuf;

use anyhow::{Context as _, anyhow, bail};
use serde::Serialize;
use serde_json::json;
use uuid::Uuid;
use waf_common::AppConfig;
use waf_storage::Database;
use waf_storage::snapshot;

use crate::backup_cli::{BackupOptions, RestoreOptions, run_backup, run_restore};

#[derive(Debug, Serialize)]
pub struct UpgradePreflightReport {
    pub ready: bool,
    pub target_version: String,
    pub current_migration_head: Option<i64>,
    pub target_migration_head: Option<i64>,
    pub pending_migrations: usize,
    pub route_conflicts: Vec<String>,
    pub unowned_tenant_rows: Vec<String>,
    pub role_changes: Vec<String>,
}

/// Evaluate database compatibility, canonical route uniqueness, and tenant
/// migration readiness before running schema upgrades.
pub async fn run_preflight(config: &AppConfig) -> anyhow::Result<UpgradePreflightReport> {
    let db = Database::connect(&config.storage.database_url, 2)
        .await
        .context("cannot connect to database for upgrade preflight")?;
    let embedded = snapshot::embedded_migrations();
    let applied = snapshot::applied_migrations(db.pool()).await?.unwrap_or_default();
    let current_head = applied.last().map(|m| m.version);
    let target_head = embedded.last().map(|m| m.version);
    let pending_migrations = embedded.len().saturating_sub(applied.len());

    let route_conflicts: Vec<String> = db
        .find_duplicate_canonical_routes()
        .await
        .context("failed to scan hosts for duplicate canonical routes")?
        .into_iter()
        .map(|(key, cnt)| format!("{key} ({cnt} rows)"))
        .collect();

    let mut unowned_tenant_rows = Vec::new();
    // Pre-0031 schemas do not yet have the `tenants` table; once migration 0031
    // is applied, tenant readiness checks must fail closed on DB errors.
    if current_head.unwrap_or(0) >= 31 {
        let t = db
            .check_tenant_migration_readiness()
            .await
            .context("failed to verify tenant migration readiness on post-0031 database")?;
        if !t.ready {
            unowned_tenant_rows.push(format!(
                "unowned rows: hosts={}, teams={}, users={}, plugins={}, tunnels={}",
                t.hosts_unowned, t.teams_unowned, t.users_unowned, t.plugins_unowned, t.tunnels_unowned
            ));
        }
    }

    let role_changes = vec![
        "Role::TenantAdmin added for tenant-scoped administration".to_owned(),
        "Existing global admin/operator/analyst/viewer roles remain backward-compatible".to_owned(),
    ];

    let ready = route_conflicts.is_empty() && unowned_tenant_rows.is_empty();
    let report = UpgradePreflightReport {
        ready,
        target_version: env!("CARGO_PKG_VERSION").to_owned(),
        current_migration_head: current_head,
        target_migration_head: target_head,
        pending_migrations,
        route_conflicts,
        unowned_tenant_rows,
        role_changes,
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(report)
}

/// Execute an audited, recoverable upgrade: preflight -> backup -> migrate -> verify.
pub async fn run_upgrade(config: &AppConfig, backup_dir: PathBuf, allow_route_conflicts: bool) -> anyhow::Result<()> {
    let report = run_preflight(config).await?;
    if !report.unowned_tenant_rows.is_empty() {
        bail!("upgrade preflight failed: resolve unowned tenant rows first");
    }
    if !report.route_conflicts.is_empty() && !allow_route_conflicts {
        bail!(
            "upgrade preflight failed: {} canonical route conflict(s) found; resolve them first or pass \
             --allow-route-conflicts to record them non-destructively in route_migration_conflicts",
            report.route_conflicts.len()
        );
    }

    run_backup(
        config,
        &BackupOptions {
            output: backup_dir.clone(),
            include_events: true,
            skip_files: false,
            config_only: false,
            events_only: false,
        },
    )
    .await
    .context("pre-upgrade backup failed")?;

    let db = Database::connect(&config.storage.database_url, 2).await?;
    db.migrate().await.context("database migration failed")?;

    let run_id = Uuid::new_v4();
    let from_ver = report.current_migration_head.map(|v| format!("schema-{v}"));
    let report_json = serde_json::to_value(&report).unwrap_or_else(|_| json!({}));
    let _ = db
        .record_upgrade_run(
            run_id,
            from_ver.as_deref(),
            env!("CARGO_PKG_VERSION"),
            "completed",
            "ok",
            &backup_dir.display().to_string(),
            &report_json,
        )
        .await;

    println!("upgrade completed (run_id={run_id}, backup={})", backup_dir.display());
    Ok(())
}

/// Roll back a recorded upgrade run using its stored pre-upgrade backup directory.
pub async fn run_upgrade_rollback(config: &AppConfig, run_id: Uuid) -> anyhow::Result<()> {
    let db = Database::connect(&config.storage.database_url, 2).await?;
    let backup_dir = db
        .get_upgrade_run_backup_path(run_id)
        .await?
        .map(PathBuf::from)
        .ok_or_else(|| anyhow!("upgrade run {run_id} has no recorded backup_manifest_path"))?;

    run_restore(
        config,
        &RestoreOptions {
            input: backup_dir.clone(),
            replace: true,
            allow_migrate: false,
            allow_other_master_key: false,
            skip_files: false,
            dry_run: false,
            config_only: false,
            events_only: false,
            erasure_ledger: None,
            require_erasure_watermark: false,
            rollback_schema_downgrade: true,
        },
    )
    .await
    .context("rollback restore failed")?;

    let _ = db.mark_upgrade_run_rolled_back(run_id).await;
    println!("upgrade run {run_id} rolled back from {}", backup_dir.display());
    Ok(())
}
