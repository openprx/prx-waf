//! `prx-waf backup` and `prx-waf restore` (C05).
//!
//! A backup is a directory:
//!
//! ```text
//! manifest.json        what is in it: format, version, schema migrations,
//!                      the snapshot's instant, every file with size and SHA-256
//! SHA256SUMS           the same digests for `sha256sum -c`, manifest included
//! db/<table>.jsonl     one JSON object per row, every table read in one
//!                      REPEATABLE READ transaction (a consistent snapshot)
//! files/rule-packs/... the signed rule pack store, when one is configured
//! files/cluster/...    the cluster CA and node certificates and keys
//! ```
//!
//! The database part is the application's own logical export rather than
//! `pg_dump`: the release image has no PostgreSQL client, the copy has to be
//! checked against the migrations of the binary restoring it, and a restore
//! has to work with the unprivileged role the WAF runs as. Restore verifies
//! every digest before it writes anything, refuses a backup whose schema is
//! not this binary's (an older one only with `--allow-migrate`, into an
//! empty database), and loads every table in one transaction.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::{BufRead as _, BufReader, BufWriter, Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use anyhow::{Context as _, anyhow, bail};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use waf_common::AppConfig;
use waf_storage::snapshot::{
    self, PgPool, RestoreSession, SchemaMigration, SnapshotInfo, SnapshotReader, TableClass, table_class,
};

/// Legacy v1 backup format (still readable during restores).
pub const FORMAT: &str = "prx-waf-backup/v1";
/// Current v2 backup format with pre/post schema consistency, erasure watermark,
/// external secret references, and scoped backup/restore support.
pub const FORMAT_V2: &str = "prx-waf-backup/v2";
const MANIFEST: &str = "manifest.json";
const SUMS: &str = "SHA256SUMS";
const RESTORE_PROGRESS: &str = "restore-progress.json";
/// Rows per read from the snapshot and per insert on restore.
const BATCH: u32 = 500;

/// Scope of tables included in a backup or restore operation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupScope {
    #[default]
    Full,
    ConfigOnly,
    EventsOnly,
}

/// `manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: String,
    pub created_at: DateTime<Utc>,
    pub app_version: String,
    pub git_sha: String,
    pub database: DatabaseSection,
    /// A one-way check value of `MASTER_KEY` (secrets stored encrypted need
    /// the same key after a restore); `None` when it was not set.
    pub master_key_check: Option<String>,
    /// Whether `MASTER_KEY` was set when the backup was made. Absent in a
    /// manifest written before it was recorded: there `master_key_check`
    /// alone tells "set" from "unknown".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub master_key: Option<MasterKeyState>,
    /// Backup scope (`full`, `config_only`, `events_only`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<BackupScope>,
    /// Schema migration head recorded right before opening the snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_snapshot_migration_version: Option<i64>,
    /// Schema migration head verified right after finishing the snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_snapshot_migration_version: Option<i64>,
    /// Monotonic erasure watermark over `data_deletions` at snapshot time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erasure_watermark: Option<waf_storage::erasure::ErasureWatermark>,
    /// External secret environment references (names only, never secret values).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_secret_refs: Vec<String>,
    pub files: Vec<FileEntry>,
}

/// `MASTER_KEY` at backup time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MasterKeyState {
    Set,
    Unset,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseSection {
    /// The recovery point: nothing written after it is in the backup.
    pub snapshot_at: DateTime<Utc>,
    pub database_bytes: i64,
    pub server_version: String,
    /// The migrations applied to the database the snapshot was taken of.
    pub migrations: Vec<SchemaMigration>,
    pub include_events: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    Table,
    RulePack,
    ClusterCert,
}

/// One file of the backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    /// Relative to the backup directory, `/`-separated.
    pub path: String,
    pub kind: FileKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows: Option<u64>,
    /// For a cluster file: `ca_cert`, `ca_key`, `node_cert` or `node_key`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    pub bytes: u64,
    pub sha256: String,
}

const CLUSTER_ROLES: [&str; 4] = ["ca_cert", "ca_key", "node_cert", "node_key"];

// ── Backup ──────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct BackupOptions {
    pub output: PathBuf,
    pub include_events: bool,
    pub skip_files: bool,
    pub config_only: bool,
    pub events_only: bool,
}

/// A file being written, with its digest and size kept as it goes.
struct HashingFile {
    out: BufWriter<std::fs::File>,
    hash: Sha256,
    bytes: u64,
}

impl HashingFile {
    fn create(path: &Path) -> anyhow::Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.exists()
        {
            create_private_dir(parent)?;
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let file = options
            .open(path)
            .with_context(|| format!("cannot create {}", path.display()))?;
        Ok(Self {
            out: BufWriter::new(file),
            hash: Sha256::new(),
            bytes: 0,
        })
    }

    fn write(&mut self, data: &[u8]) -> anyhow::Result<()> {
        self.out.write_all(data)?;
        self.hash.update(data);
        self.bytes += data.len() as u64;
        Ok(())
    }

    fn finish(self) -> anyhow::Result<(u64, String)> {
        let file = self
            .out
            .into_inner()
            .map_err(|e| anyhow!("cannot write the backup: {}", e.error()))?;
        file.sync_all()?;
        Ok((self.bytes, hex::encode(self.hash.finalize())))
    }
}

fn create_private_dir(dir: &Path) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// A check value of the master key: the first 16 hex digits of a SHA-256
/// over a fixed label and the derived key. It tells two keys apart and says
/// nothing usable about either.
fn master_key_check() -> Option<String> {
    waf_common::crypto::master_key().ok().map(|key| {
        let mut hash = Sha256::new();
        hash.update(b"prx-waf backup master key check v1\0");
        hash.update(key);
        hex::encode(hash.finalize()).chars().take(16).collect()
    })
}

async fn connect(config: &AppConfig) -> anyhow::Result<PgPool> {
    let db = waf_storage::Database::connect(&config.storage.database_url, 2)
        .await
        .context("cannot connect to the database")?;
    Ok(db.pool)
}

pub async fn run_backup(config: &AppConfig, options: &BackupOptions) -> anyhow::Result<()> {
    let started = Instant::now();
    let dir = &options.output;
    if dir.exists() && std::fs::read_dir(dir)?.next().is_some() {
        bail!(
            "{} exists and is not empty: a backup goes into a new directory",
            dir.display()
        );
    }
    create_private_dir(dir)?;
    let pool = connect(config).await?;
    let migrations = snapshot::applied_migrations(&pool)
        .await?
        .ok_or_else(|| anyhow!("the database has no prx-waf schema (never migrated): nothing to back up"))?;
    let pre_migration_ver = migrations.last().map(|m| m.version);
    if migrations != snapshot::embedded_migrations() {
        tracing::warn!(
            "the database schema is not this binary's (applied migrations: {}, this binary: {}); the backup \
             records the database's own",
            migrations.len(),
            snapshot::embedded_migrations().len()
        );
    }

    let scope = if options.events_only {
        BackupScope::EventsOnly
    } else if options.config_only {
        BackupScope::ConfigOnly
    } else {
        BackupScope::Full
    };
    let include_events = options.events_only || (options.include_events && !options.config_only);
    let include_config = !options.events_only;

    let (mut reader, info) = SnapshotReader::begin(&pool).await?;
    let mut files = Vec::new();
    let tables: Vec<String> = reader.tables().iter().map(|t| t.name.clone()).collect();
    let mut total_rows = 0;
    for table in tables {
        match table_class(&table) {
            TableClass::Sessions => continue,
            TableClass::Config if !include_config => continue,
            TableClass::Events if !include_events => continue,
            TableClass::Config | TableClass::Events => {}
        }
        let path = format!("db/{table}.jsonl");
        let mut out = HashingFile::create(&dir.join(&path))?;
        reader.open(&table).await?;
        let mut rows = 0u64;
        loop {
            let batch = reader.fetch(BATCH).await?;
            if batch.is_empty() {
                break;
            }
            for row in &batch {
                out.write(row.as_bytes())?;
                out.write(b"\n")?;
            }
            rows += batch.len() as u64;
        }
        reader.close().await?;
        let (bytes, sha256) = out.finish()?;
        total_rows += rows;
        files.push(FileEntry {
            path,
            kind: FileKind::Table,
            table: Some(table),
            rows: Some(rows),
            role: None,
            bytes,
            sha256,
        });
    }
    reader.finish().await?;
    let db_done = started.elapsed();

    let post_migrations = snapshot::applied_migrations(&pool).await?.unwrap_or_default();
    let post_migration_ver = post_migrations.last().map(|m| m.version);
    if pre_migration_ver != post_migration_ver {
        bail!(
            "schema migration head changed mid-backup (before: {pre_migration_ver:?}, after: {post_migration_ver:?}); retry when no migration is running"
        );
    }

    let db_handle = waf_storage::Database::connect(&config.storage.database_url, 2).await?;
    let erasure_watermark = db_handle.erasure_watermark().await.ok();
    let mut external_secret_refs = Vec::new();
    for env_name in ["MASTER_KEY", "JWT_SECRET", "PRX_WAF_TUNNEL_TOKEN"] {
        if std::env::var(env_name).is_ok_and(|v| !v.trim().is_empty()) {
            external_secret_refs.push(format!("env:{env_name}"));
        }
    }
    if let Some(advisor_env) = config.tuning.advisor.api_key_env.as_deref()
        && !advisor_env.trim().is_empty()
    {
        external_secret_refs.push(format!("env:{}", advisor_env.trim()));
    }

    if !options.skip_files && !options.events_only {
        files.extend(backup_files(config, dir)?);
    }
    let manifest = Manifest {
        format: FORMAT_V2.to_owned(),
        created_at: Utc::now(),
        app_version: env!("CARGO_PKG_VERSION").to_owned(),
        git_sha: waf_api::build_info::git_sha().unwrap_or("unknown").to_owned(),
        database: database_section(&info, migrations, include_events),
        master_key_check: master_key_check(),
        master_key: Some(if waf_common::crypto::master_key().is_ok() {
            MasterKeyState::Set
        } else {
            MasterKeyState::Unset
        }),
        scope: Some(scope),
        pre_snapshot_migration_version: pre_migration_ver,
        post_snapshot_migration_version: post_migration_ver,
        erasure_watermark,
        external_secret_refs,
        files,
    };
    write_manifest(dir, &manifest)?;

    let tables = manifest.files.iter().filter(|f| f.kind == FileKind::Table).count();
    println!("backup written to {}", dir.display());
    println!(
        "  snapshot at {} (the recovery point), schema version {}",
        manifest.database.snapshot_at.to_rfc3339(),
        manifest.database.migrations.last().map_or(0, |m| m.version)
    );
    println!("  {tables} tables, {total_rows} rows in {:.1}s", db_done.as_secs_f64());
    for kind in [FileKind::RulePack, FileKind::ClusterCert] {
        let n = manifest.files.iter().filter(|f| f.kind == kind).count();
        if n > 0 {
            println!("  {n} {} file(s)", kind_name(kind));
        }
    }
    println!(
        "  total {:.1}s; verify with: sha256sum -c SHA256SUMS",
        started.elapsed().as_secs_f64()
    );
    if manifest.master_key_check.is_none() {
        println!("  note: MASTER_KEY was not set, so a restore cannot check it is the same key");
    }
    Ok(())
}

fn database_section(info: &SnapshotInfo, migrations: Vec<SchemaMigration>, include_events: bool) -> DatabaseSection {
    DatabaseSection {
        snapshot_at: info.taken_at,
        database_bytes: info.database_bytes,
        server_version: info.server_version.clone(),
        migrations,
        include_events,
    }
}

const fn kind_name(kind: FileKind) -> &'static str {
    match kind {
        FileKind::Table => "table",
        FileKind::RulePack => "rule pack store",
        FileKind::ClusterCert => "cluster certificate",
    }
}

/// The files beside the database: the rule pack store and the cluster
/// certificates of this node.
fn backup_files(config: &AppConfig, dir: &Path) -> anyhow::Result<Vec<FileEntry>> {
    let mut files = Vec::new();
    if let Some(store) = config.rule_packs.store_dir.as_deref()
        && store.is_dir()
    {
        for relative in regular_files(store)? {
            let path = format!("files/rule-packs/{relative}");
            let (bytes, sha256) = copy_hashed(&store.join(&relative), &dir.join(&path))?;
            files.push(FileEntry {
                path,
                kind: FileKind::RulePack,
                table: None,
                rows: None,
                role: None,
                bytes,
                sha256,
            });
        }
    }
    for (role, source) in cluster_paths(config) {
        if !source.is_file() {
            continue;
        }
        let path = format!("files/cluster/{role}.pem");
        let (bytes, sha256) = copy_hashed(&source, &dir.join(&path))?;
        files.push(FileEntry {
            path,
            kind: FileKind::ClusterCert,
            table: None,
            rows: None,
            role: Some(role.to_owned()),
            bytes,
            sha256,
        });
    }
    Ok(files)
}

/// Where this configuration keeps each cluster file; empty when it is not a
/// cluster node.
fn cluster_paths(config: &AppConfig) -> Vec<(&'static str, PathBuf)> {
    let Some(cluster) = config.cluster.as_ref().filter(|c| c.enabled) else {
        return Vec::new();
    };
    let crypto = &cluster.crypto;
    CLUSTER_ROLES
        .into_iter()
        .zip([&crypto.ca_cert, &crypto.ca_key, &crypto.node_cert, &crypto.node_key])
        .filter(|(_, path)| !path.trim().is_empty())
        .map(|(role, path)| (role, PathBuf::from(path)))
        .collect()
}

/// Every regular file under `root`, relative, `/`-separated, sorted.
/// Symbolic links are skipped: a backup holds the store's own files.
fn regular_files(root: &Path) -> anyhow::Result<Vec<String>> {
    let mut out = Vec::new();
    let mut pending = vec![PathBuf::new()];
    while let Some(relative) = pending.pop() {
        for entry in std::fs::read_dir(root.join(&relative))? {
            let entry = entry?;
            let kind = entry.file_type()?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                bail!("{} has a name that is not UTF-8", entry.path().display());
            };
            let child = relative.join(name);
            if kind.is_dir() {
                pending.push(child);
            } else if kind.is_file() {
                out.push(slash_path(&child)?);
            } else {
                tracing::warn!("{} is not a regular file; not backed up", entry.path().display());
            }
        }
    }
    out.sort();
    Ok(out)
}

fn slash_path(path: &Path) -> anyhow::Result<String> {
    let parts = path
        .components()
        .map(|c| match c {
            Component::Normal(part) => part.to_str().ok_or_else(|| anyhow!("{} is not UTF-8", path.display())),
            _ => Err(anyhow!("{} is not a plain relative path", path.display())),
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    Ok(parts.join("/"))
}

fn copy_hashed(from: &Path, to: &Path) -> anyhow::Result<(u64, String)> {
    let mut input = std::fs::File::open(from).with_context(|| format!("cannot read {}", from.display()))?;
    let mut out = HashingFile::create(to)?;
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let n = input.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        out.write(buffer.get(..n).unwrap_or_default())?;
    }
    out.finish()
}

fn write_manifest(dir: &Path, manifest: &Manifest) -> anyhow::Result<()> {
    let mut file = HashingFile::create(&dir.join(MANIFEST))?;
    file.write(&serde_json::to_vec_pretty(manifest)?)?;
    file.write(b"\n")?;
    let (_, manifest_sha) = file.finish()?;
    let mut sums = String::new();
    for entry in &manifest.files {
        let _ = writeln!(sums, "{}  {}", entry.sha256, entry.path);
    }
    let _ = writeln!(sums, "{manifest_sha}  {MANIFEST}");
    let mut out = HashingFile::create(&dir.join(SUMS))?;
    out.write(sums.as_bytes())?;
    out.finish()?;
    Ok(())
}

// ── Verification ────────────────────────────────────────────────────────────

/// A relative `/`-separated path of plain names, under `db/` or `files/`.
fn safe_relative(path: &str) -> bool {
    matches!(path.split('/').next(), Some("db" | "files"))
        && path.split('/').count() >= 2
        && path.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part.chars().all(|c| c.is_ascii_alphanumeric() || "._-+=@".contains(c))
        })
}

fn sha256_file(path: &Path) -> anyhow::Result<(u64, String)> {
    let mut input = std::fs::File::open(path)?;
    let mut hash = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut bytes = 0u64;
    loop {
        let n = input.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(buffer.get(..n).unwrap_or_default());
        bytes += n as u64;
    }
    Ok((bytes, hex::encode(hash.finalize())))
}

/// Read and check a backup: the manifest against `SHA256SUMS`, then every
/// file it lists against its size and digest. Nothing is trusted before this
/// passes, and a path that could leave the backup directory is refused.
pub fn verify(dir: &Path) -> anyhow::Result<Manifest> {
    let sums_text = std::fs::read_to_string(dir.join(SUMS))
        .with_context(|| format!("{} has no {SUMS}: not a prx-waf backup", dir.display()))?;
    let mut sums = std::collections::BTreeMap::new();
    for line in sums_text.lines().filter(|l| !l.trim().is_empty()) {
        let (digest, path) = line
            .split_once("  ")
            .ok_or_else(|| anyhow!("{SUMS}: malformed line '{line}'"))?;
        if sums.insert(path.to_owned(), digest.to_owned()).is_some() {
            bail!("{SUMS}: '{path}' is listed twice");
        }
    }
    let (_, manifest_sha) = sha256_file(&dir.join(MANIFEST)).with_context(|| format!("cannot read {MANIFEST}"))?;
    if sums.remove(MANIFEST).as_deref() != Some(manifest_sha.as_str()) {
        bail!("{MANIFEST} does not match its digest in {SUMS}: the backup was changed or is incomplete");
    }
    let manifest: Manifest = serde_json::from_slice(&std::fs::read(dir.join(MANIFEST))?)
        .with_context(|| format!("{MANIFEST} is not a backup manifest this version reads"))?;
    if manifest.format != FORMAT && manifest.format != FORMAT_V2 {
        bail!("backup format '{}' is not '{FORMAT}' or '{FORMAT_V2}'", manifest.format);
    }
    if manifest.pre_snapshot_migration_version != manifest.post_snapshot_migration_version {
        bail!(
            "backup manifest has mismatched pre/post snapshot schema versions ({:?} vs {:?})",
            manifest.pre_snapshot_migration_version,
            manifest.post_snapshot_migration_version
        );
    }
    let mut seen = BTreeSet::new();
    for entry in &manifest.files {
        if !safe_relative(&entry.path) || !seen.insert(entry.path.as_str()) {
            bail!("the manifest lists an unsafe or repeated path '{}'", entry.path);
        }
        if entry.kind == FileKind::Table {
            let table = entry.table.as_deref().unwrap_or_default();
            if !snapshot::valid_identifier(table) || entry.path != format!("db/{table}.jsonl") || entry.rows.is_none() {
                bail!("the manifest's table entry '{}' is malformed", entry.path);
            }
        }
        if entry.kind == FileKind::ClusterCert && !CLUSTER_ROLES.contains(&entry.role.as_deref().unwrap_or_default()) {
            bail!("the manifest's cluster entry '{}' has no known role", entry.path);
        }
        if sums.remove(&entry.path).as_deref() != Some(entry.sha256.as_str()) {
            bail!("{} has another digest in {SUMS} than in {MANIFEST}", entry.path);
        }
        let path = dir.join(&entry.path);
        let meta = std::fs::symlink_metadata(&path).with_context(|| format!("{} is missing", entry.path))?;
        if !meta.file_type().is_file() {
            bail!("{} is not a regular file", entry.path);
        }
        let (bytes, sha256) = sha256_file(&path)?;
        if bytes != entry.bytes || sha256 != entry.sha256 {
            bail!(
                "{} does not match the manifest (size or SHA-256): the backup was changed or is damaged",
                entry.path
            );
        }
    }
    if let Some(extra) = sums.keys().next() {
        bail!("{SUMS} lists '{extra}', which the manifest does not");
    }
    Ok(manifest)
}

/// How a backup's schema relates to this binary's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaCompat {
    /// The same migrations.
    Same,
    /// The backup's migrations are the first of this binary's: restorable
    /// with `--allow-migrate` (the newer migrations run after the load).
    Older { missing: usize },
    /// Anything else: a newer backup, or migrations that differ.
    Incompatible(String),
}

#[must_use]
pub fn schema_compat(backup: &[SchemaMigration], binary: &[SchemaMigration]) -> SchemaCompat {
    if backup.is_empty() {
        return SchemaCompat::Incompatible("the backup records no schema migrations".to_owned());
    }
    for (i, migration) in backup.iter().enumerate() {
        match binary.get(i) {
            Some(own) if own == migration => {}
            Some(own) if own.version == migration.version => {
                return SchemaCompat::Incompatible(format!(
                    "migration {} differs from this binary's (another build or an edited migration)",
                    migration.version
                ));
            }
            Some(_) => {
                return SchemaCompat::Incompatible(format!(
                    "migration {} of the backup is not where this binary has it",
                    migration.version
                ));
            }
            None => {
                return SchemaCompat::Incompatible(format!(
                    "the backup has migration {}, which this binary does not know: restore it with a binary at \
                     least as new as the one that made it",
                    migration.version
                ));
            }
        }
    }
    match binary.len().saturating_sub(backup.len()) {
        0 => SchemaCompat::Same,
        missing => SchemaCompat::Older { missing },
    }
}

// ── Restore ─────────────────────────────────────────────────────────────────

/// The database a restore writes into.
#[derive(Debug, Clone, Copy)]
struct TargetState {
    /// Tables it already holds; 0 is an empty database.
    tables: usize,
    /// Whether its applied migrations are the backup's (true when empty).
    schema_matches: bool,
}

/// What the checks before a restore found.
#[derive(Debug, Default)]
struct Preflight {
    /// Printed and let through.
    notes: Vec<String>,
    /// Each one refuses the restore; a dry run lists them all.
    refusals: Vec<String>,
}

/// Every check a restore makes before it writes, collected rather than
/// stopping at the first, so a dry run shows the whole plan and everything
/// that would refuse it. `key` is this host's `MASTER_KEY` check value.
fn preflight(
    manifest: &Manifest,
    compat: &SchemaCompat,
    options: &RestoreOptions,
    key: Option<&str>,
    target: &TargetState,
    conflicts: &[&FileTarget],
) -> Preflight {
    let mut out = Preflight::default();
    match compat {
        SchemaCompat::Same => {}
        SchemaCompat::Older { missing } if options.rollback_schema_downgrade => out.notes.push(format!(
            "rolling back database schema by {missing} migration(s) to the pre-upgrade backup head"
        )),
        SchemaCompat::Older { missing } if options.allow_migrate => out.notes.push(format!(
            "the backup's schema is {missing} migration(s) behind this binary: they run after the load"
        )),
        SchemaCompat::Older { missing } => out.refusals.push(format!(
            "the backup's schema is {missing} migration(s) behind this binary (schema {} of prx-waf {}, this binary \
             {} at schema {}); restore it with the version that made it, or pass --allow-migrate to load it and \
             migrate the database afterwards",
            manifest.database.migrations.last().map_or(0, |m| m.version),
            manifest.app_version,
            env!("CARGO_PKG_VERSION"),
            snapshot::embedded_migrations().last().map_or(0, |m| m.version)
        )),
        SchemaCompat::Incompatible(why) => out
            .refusals
            .push(format!("this binary cannot restore the backup: {why}")),
    }
    match master_key_verdict(manifest, key, options.allow_other_master_key) {
        Ok(Some(note)) => out.notes.push(note),
        Ok(None) => {}
        Err(e) => out.refusals.push(e.to_string()),
    }
    if target.tables > 0 {
        if !options.replace {
            out.refusals.push(format!(
                "needs --replace: the target database already holds {} tables; --replace makes it the backup \
                 (every row of the backed-up tables and every session is replaced)",
                target.tables
            ));
        }
        if *compat != SchemaCompat::Same {
            if !options.rollback_schema_downgrade {
                out.refusals.push(
                    "an older backup is restored only into an empty database (it is migrated after the load)"
                        .to_owned(),
                );
            }
        } else if !target.schema_matches {
            out.refusals.push(
                "the target database's schema is not the backup's; restore into an empty database instead".to_owned(),
            );
        }
    }
    if !conflicts.is_empty() && !options.replace {
        out.refusals.push(format!(
            "needs --replace: {} file(s) would replace different files on this host (first: {}); --replace moves \
             them aside, it does not delete them",
            conflicts.len(),
            conflicts
                .first()
                .map_or_else(String::new, |t| t.to.display().to_string())
        ));
    }
    out
}

/// Compare the backup's `MASTER_KEY` with this host's (`ours`, its check
/// value, `None` when no key is set). A different key, or a key on one side
/// only, is refused unless `allow` (`--allow-other-master-key`): secrets
/// stored encrypted under one would not decrypt under the other. A manifest
/// that predates the recorded state and has no check value cannot be
/// compared; that is a note, as is a mismatch let through by `allow`.
fn master_key_verdict(manifest: &Manifest, ours: Option<&str>, allow: bool) -> anyhow::Result<Option<String>> {
    const SECRETS: &str = "secrets stored encrypted (CrowdSec API key, notification channel secrets) would not \
                           decrypt";
    let theirs = match (manifest.master_key, manifest.master_key_check.as_deref()) {
        (Some(MasterKeyState::Unset), _) => None,
        (_, Some(check)) => Some(check),
        (Some(MasterKeyState::Set) | None, None) => {
            return Ok(Some(
                "the backup does not record its MASTER_KEY, so it cannot be checked against this host's".to_owned(),
            ));
        }
    };
    let mismatch = match (theirs, ours) {
        (Some(theirs), Some(ours)) if theirs == ours => return Ok(None),
        (None, None) => return Ok(None),
        (Some(_), Some(_)) => "MASTER_KEY is not the key the backup was made with",
        (Some(_), None) => "the backup was made with a MASTER_KEY and none is set here",
        (None, Some(_)) => "the backup was made without a MASTER_KEY and one is set here",
    };
    if allow {
        return Ok(Some(format!(
            "{mismatch}; restoring anyway (--allow-other-master-key): re-enter the stored secrets afterwards"
        )));
    }
    bail!(
        "{mismatch}: {SECRETS}. Restore with the same MASTER_KEY (or none) as the backup, or pass \
         --allow-other-master-key and re-enter those secrets afterwards"
    )
}

#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct RestoreOptions {
    pub input: PathBuf,
    pub replace: bool,
    pub allow_migrate: bool,
    pub allow_other_master_key: bool,
    pub skip_files: bool,
    pub dry_run: bool,
    pub config_only: bool,
    pub events_only: bool,
    pub erasure_ledger: Option<PathBuf>,
    pub require_erasure_watermark: bool,
    pub rollback_schema_downgrade: bool,
}

/// Where a file of the backup goes, and whether something else is there.
#[derive(Debug)]
struct FileTarget {
    entry: FileEntry,
    to: PathBuf,
    conflict: bool,
}

pub async fn run_restore(config: &AppConfig, options: &RestoreOptions) -> anyhow::Result<()> {
    let started = Instant::now();
    let dir = &options.input;
    let manifest = verify(dir)?;
    println!(
        "backup verified: {} files, prx-waf {} ({}), snapshot at {}",
        manifest.files.len(),
        manifest.app_version,
        manifest.git_sha,
        manifest.database.snapshot_at.to_rfc3339()
    );

    let compat = schema_compat(&manifest.database.migrations, &snapshot::embedded_migrations());
    let pool = connect(config).await?;
    let target_tables = snapshot::table_names(&pool).await?;
    let target = TargetState {
        tables: target_tables.len(),
        schema_matches: target_tables.is_empty()
            || snapshot::applied_migrations(&pool).await?.as_deref() == Some(manifest.database.migrations.as_slice()),
    };
    let fresh = target.tables == 0;
    let targets = if options.skip_files {
        Vec::new()
    } else {
        file_targets(config, &manifest)
    };
    let conflicts: Vec<&FileTarget> = targets.iter().filter(|t| t.conflict).collect();
    let checks = preflight(
        &manifest,
        &compat,
        options,
        master_key_check().as_deref(),
        &target,
        &conflicts,
    );
    for note in &checks.notes {
        println!("note: {note}");
    }

    let tables: Vec<&FileEntry> = manifest
        .files
        .iter()
        .filter(|f| f.kind == FileKind::Table)
        .filter(|f| {
            let name = f.table.as_deref().unwrap_or_default();
            if options.config_only {
                table_class(name) == TableClass::Config
            } else if options.events_only {
                table_class(name) == TableClass::Events
            } else {
                true
            }
        })
        .collect();
    if options.require_erasure_watermark && manifest.erasure_watermark.is_none() {
        bail!("restore refused: --require-erasure-watermark set but backup manifest has no erasure watermark");
    }
    let rows: u64 = tables.iter().filter_map(|t| t.rows).sum();
    println!(
        "plan: {} {} tables ({rows} rows){}, {} file(s) to {}",
        if fresh { "create the schema and load" } else { "replace" },
        tables.len(),
        if manifest.database.include_events {
            " with events"
        } else {
            ", events not in the backup"
        },
        targets.len(),
        if options.skip_files { "skip" } else { "restore" }
    );
    if !checks.refusals.is_empty() {
        let list = checks.refusals.join("\n  - ");
        bail!(
            "{}a restore with these options is refused ({} finding(s)){}:\n  - {list}",
            if options.dry_run { "dry run: " } else { "" },
            checks.refusals.len(),
            if options.dry_run { ", nothing was changed" } else { "" }
        );
    }
    if options.dry_run {
        println!("dry run: nothing was changed");
        return Ok(());
    }

    let progress_path = dir.join(RESTORE_PROGRESS);
    let write_progress = |phase: &str| {
        let state = serde_json::json!({
            "phase": phase,
            "updated_at": Utc::now().to_rfc3339(),
            "format": manifest.format,
        });
        match serde_json::to_vec_pretty(&state) {
            Ok(bytes) => {
                if let Err(err) = std::fs::write(&progress_path, bytes) {
                    tracing::warn!(
                        path = %progress_path.display(),
                        phase,
                        error = %err,
                        "failed to write restore progress checkpoint"
                    );
                }
            }
            Err(err) => {
                tracing::warn!(phase, error = %err, "failed to serialize restore progress checkpoint");
            }
        }
    };
    write_progress("schema");
    let schema_started = Instant::now();
    if options.rollback_schema_downgrade && matches!(compat, SchemaCompat::Older { .. }) {
        let version = manifest.database.migrations.last().map_or(0, |m| m.version);
        snapshot::reset_public_schema(&pool).await?;
        snapshot::migrate_to(&pool, version).await?;
    } else if fresh {
        let version = manifest.database.migrations.last().map_or(0, |m| m.version);
        snapshot::migrate_to(&pool, version).await?;
    }
    let schema_time = schema_started.elapsed();
    write_progress("load_tables");
    let load_started = Instant::now();
    load_tables(&pool, dir, &tables).await?;
    let load_time = load_started.elapsed();
    if matches!(compat, SchemaCompat::Older { .. }) && !options.rollback_schema_downgrade {
        write_progress("migrate");
        snapshot::migrate_all(&pool).await?;
        println!("migrated to this binary's schema");
    }
    if let Some(ledger_path) = &options.erasure_ledger {
        write_progress("replay_erasure_ledger");
        let ledger_bytes = std::fs::read(ledger_path)
            .with_context(|| format!("cannot read erasure ledger {}", ledger_path.display()))?;
        let ledger: waf_storage::erasure::ErasureLedgerExport = serde_json::from_slice(&ledger_bytes)
            .with_context(|| format!("invalid erasure ledger JSON in {}", ledger_path.display()))?;
        let db_handle = waf_storage::Database::connect(&config.storage.database_url, 2).await?;
        let replay = db_handle.replay_erasure_ledger(&ledger).await?;
        println!(
            "  replayed erasure ledger: {}/{} entries checked/replayed, {} rows removed, {} unreplayable IP-only entries",
            replay.entries_checked, replay.entries_replayed, replay.rows_deleted, replay.unreplayable_ip_only
        );
        if replay.unreplayable_ip_only > 0 {
            tracing::warn!(
                unreplayable_ip_only = replay.unreplayable_ip_only,
                "erasure ledger contains IP-only entries without a raw IP or time range that cannot be automatically replayed"
            );
        }
    }
    write_progress("restore_files");
    let files_started = Instant::now();
    let stamp = Utc::now().timestamp();
    for target in &targets {
        restore_file(dir, target, stamp)?;
    }
    write_progress("completed");
    println!(
        "restored {rows} rows in {} tables and {} file(s)",
        tables.len(),
        targets.len()
    );
    println!(
        "  schema {:.1}s, load {:.1}s, files {:.1}s, total {:.1}s",
        schema_time.as_secs_f64(),
        load_time.as_secs_f64(),
        files_started.elapsed().as_secs_f64(),
        started.elapsed().as_secs_f64()
    );
    println!(
        "  recovery point {}: changes made after it are not in this database",
        manifest.database.snapshot_at.to_rfc3339()
    );
    Ok(())
}

/// Load every table in one transaction: the tables of the backup and the
/// session tables are emptied, then filled from the backup, parents first.
async fn load_tables(pool: &PgPool, dir: &Path, tables: &[&FileEntry]) -> anyhow::Result<()> {
    let mut session = RestoreSession::begin(pool).await?;
    let in_backup: BTreeSet<String> = tables.iter().filter_map(|t| t.table.clone()).collect();
    let known: BTreeSet<String> = session.tables().iter().map(|t| t.name.clone()).collect();
    if let Some(missing) = in_backup.difference(&known).next() {
        bail!("table '{missing}' of the backup does not exist in the target schema");
    }
    let mut emptied = in_backup.clone();
    emptied.extend(known.iter().filter(|t| table_class(t) == TableClass::Sessions).cloned());
    session.empty(&emptied).await?;
    let order: Vec<String> = session
        .tables()
        .iter()
        .filter(|t| in_backup.contains(&t.name))
        .map(|t| t.name.clone())
        .collect();
    for table in order {
        let Some(entry) = tables.iter().find(|t| t.table.as_deref() == Some(table.as_str())) else {
            continue;
        };
        let file = std::fs::File::open(dir.join(&entry.path))?;
        let mut batch = String::from("[");
        let mut in_batch = 0u32;
        let mut loaded = 0u64;
        for line in BufReader::new(file).lines() {
            let line = line?;
            if line.is_empty() {
                continue;
            }
            if in_batch > 0 {
                batch.push(',');
            }
            batch.push_str(&line);
            in_batch += 1;
            if in_batch == BATCH {
                batch.push(']');
                loaded += session.insert(&table, &batch).await?;
                batch = String::from("[");
                in_batch = 0;
            }
        }
        if in_batch > 0 {
            batch.push(']');
            loaded += session.insert(&table, &batch).await?;
        }
        if Some(loaded) != entry.rows {
            bail!(
                "table '{table}': loaded {loaded} rows, the manifest says {}",
                entry.rows.unwrap_or_default()
            );
        }
    }
    session.reset_sequences(&emptied).await?;
    session.commit().await?;
    Ok(())
}

/// Where each file of the backup goes on this host: the rule pack store of
/// this configuration, and this configuration's cluster file paths.
fn file_targets(config: &AppConfig, manifest: &Manifest) -> Vec<FileTarget> {
    let store = config.rule_packs.store_dir.clone();
    let cluster = cluster_paths(config);
    let mut targets = Vec::new();
    let mut skipped = (0, 0);
    for entry in &manifest.files {
        let to = match entry.kind {
            FileKind::Table => continue,
            FileKind::RulePack => {
                let relative = entry.path.strip_prefix("files/rule-packs/");
                let Some((store, relative)) = store.as_ref().zip(relative) else {
                    skipped.0 += 1;
                    continue;
                };
                store.join(relative)
            }
            FileKind::ClusterCert => {
                let role = entry.role.as_deref().unwrap_or_default();
                let Some((_, path)) = cluster.iter().find(|(r, _)| *r == role) else {
                    skipped.1 += 1;
                    continue;
                };
                path.clone()
            }
        };
        let conflict = match sha256_file(&to) {
            Ok((_, sha256)) => sha256 != entry.sha256,
            Err(_) => to.exists(),
        };
        targets.push(FileTarget {
            entry: entry.clone(),
            to,
            conflict,
        });
    }
    if skipped.0 > 0 {
        println!(
            "note: {} rule pack file(s) not restored: this configuration has no [rule_packs] store_dir",
            skipped.0
        );
    }
    if skipped.1 > 0 {
        println!(
            "note: {} cluster file(s) not restored: this configuration has no cluster path for them",
            skipped.1
        );
    }
    targets
}

fn restore_file(dir: &Path, target: &FileTarget, stamp: i64) -> anyhow::Result<()> {
    if target.to.exists() && !target.conflict {
        return Ok(());
    }
    // Write to a sibling staging file and fsync before atomic rename so an
    // interrupted restore never leaves a truncated certificate or rule pack.
    let mut staged = target.to.clone().into_os_string();
    staged.push(format!(".prx-staging-{}", std::process::id()));
    let staged_path = PathBuf::from(staged);
    if staged_path.exists() {
        let _ = std::fs::remove_file(&staged_path);
    }
    let (_, sha256) = copy_hashed(&dir.join(&target.entry.path), &staged_path)?;
    if sha256 != target.entry.sha256 {
        let _ = std::fs::remove_file(&staged_path);
        bail!("{} changed while it was restored", target.entry.path);
    }
    if target.to.exists() {
        let mut aside = target.to.clone().into_os_string();
        aside.push(format!(".before-restore-{stamp}"));
        std::fs::rename(&target.to, &aside).with_context(|| format!("cannot move {} aside", target.to.display()))?;
        println!("  moved {} aside", target.to.display());
    }
    std::fs::rename(&staged_path, &target.to)
        .with_context(|| format!("cannot install staged restore file {}", target.to.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;

    struct Dir(PathBuf);

    impl Dir {
        fn new(tag: &str) -> Self {
            let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-scratch");
            let dir = root.join(format!("backup-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn migration(version: i64, checksum: &str) -> SchemaMigration {
        SchemaMigration {
            version,
            checksum: checksum.to_owned(),
        }
    }

    /// A small backup written the way `run_backup` writes one.
    fn sample(dir: &Path) -> Manifest {
        let mut files = Vec::new();
        for (path, kind, body) in [
            ("db/hosts.jsonl", FileKind::Table, "{\"id\":1}\n{\"id\":2}\n"),
            (
                "files/rule-packs/current/pack.toml",
                FileKind::RulePack,
                "name = \"crs\"\n",
            ),
            (
                "files/cluster/ca_cert.pem",
                FileKind::ClusterCert,
                "-----BEGIN CERTIFICATE-----\n",
            ),
        ] {
            let mut out = HashingFile::create(&dir.join(path)).unwrap();
            out.write(body.as_bytes()).unwrap();
            let (bytes, sha256) = out.finish().unwrap();
            files.push(FileEntry {
                path: path.to_owned(),
                kind,
                table: (kind == FileKind::Table).then(|| "hosts".to_owned()),
                rows: (kind == FileKind::Table).then_some(2),
                role: (kind == FileKind::ClusterCert).then(|| "ca_cert".to_owned()),
                bytes,
                sha256,
            });
        }
        let manifest = Manifest {
            format: FORMAT.to_owned(),
            created_at: Utc::now(),
            app_version: "0.3.2".to_owned(),
            git_sha: "abc".to_owned(),
            database: DatabaseSection {
                snapshot_at: Utc::now(),
                database_bytes: 1,
                server_version: "16".to_owned(),
                migrations: vec![migration(1, "aa")],
                include_events: false,
            },
            master_key_check: None,
            master_key: Some(MasterKeyState::Unset),
            scope: Some(BackupScope::Full),
            pre_snapshot_migration_version: Some(1),
            post_snapshot_migration_version: Some(1),
            erasure_watermark: None,
            external_secret_refs: Vec::new(),
            files,
        };
        write_manifest(dir, &manifest).unwrap();
        manifest
    }

    #[test]
    fn a_master_key_on_one_side_only_or_a_different_one_is_refused() {
        let dir = Dir::new("key");
        let mut m = sample(&dir.0);
        // Made without a key.
        assert_eq!(master_key_verdict(&m, None, false).unwrap(), None);
        let err = master_key_verdict(&m, Some("aaaa"), false).unwrap_err().to_string();
        assert!(err.contains("without a MASTER_KEY and one is set here"), "{err}");
        assert!(
            master_key_verdict(&m, Some("aaaa"), true).unwrap().is_some(),
            "the flag lets it through"
        );
        // Made with a key.
        m.master_key = Some(MasterKeyState::Set);
        m.master_key_check = Some("aaaa".to_owned());
        assert_eq!(master_key_verdict(&m, Some("aaaa"), false).unwrap(), None);
        let err = master_key_verdict(&m, Some("bbbb"), false).unwrap_err().to_string();
        assert!(err.contains("not the key the backup was made with"), "{err}");
        let err = master_key_verdict(&m, None, false).unwrap_err().to_string();
        assert!(err.contains("none is set here"), "{err}");
        assert!(master_key_verdict(&m, None, true).unwrap().is_some());
        // A manifest from before the state was recorded: a check value still
        // means "set"; none means unknown, a note and no refusal.
        m.master_key = None;
        assert!(master_key_verdict(&m, Some("bbbb"), false).is_err());
        m.master_key_check = None;
        assert!(master_key_verdict(&m, Some("bbbb"), false).unwrap().is_some());
        assert!(master_key_verdict(&m, None, false).unwrap().is_some());
    }

    fn restore_options(replace: bool) -> RestoreOptions {
        RestoreOptions {
            input: PathBuf::new(),
            replace,
            allow_migrate: false,
            allow_other_master_key: false,
            skip_files: false,
            dry_run: true,
            config_only: false,
            events_only: false,
            erasure_ledger: None,
            require_erasure_watermark: false,
            rollback_schema_downgrade: false,
        }
    }

    #[test]
    fn every_reason_to_refuse_a_restore_is_listed_not_only_the_first() {
        let dir = Dir::new("preflight");
        let m = sample(&dir.0);
        let populated = TargetState {
            tables: 42,
            schema_matches: true,
        };
        // A populated database without --replace and a key on this host only:
        // both are listed, the --replace one by name.
        let found = preflight(
            &m,
            &SchemaCompat::Same,
            &restore_options(false),
            Some("aaaa"),
            &populated,
            &[],
        );
        assert_eq!(found.refusals.len(), 2, "{:?}", found.refusals);
        assert!(
            found
                .refusals
                .iter()
                .any(|r| r.starts_with("needs --replace") && r.contains("42 tables"))
        );
        assert!(found.refusals.iter().any(|r| r.contains("without a MASTER_KEY")));
        // With --replace and the same (absent) key nothing refuses.
        let found = preflight(&m, &SchemaCompat::Same, &restore_options(true), None, &populated, &[]);
        assert!(found.refusals.is_empty(), "{:?}", found.refusals);
        // An older backup into a populated database, and a foreign schema.
        let older = SchemaCompat::Older { missing: 1 };
        let found = preflight(&m, &older, &restore_options(true), None, &populated, &[]);
        assert_eq!(found.refusals.len(), 2, "{:?}", found.refusals);
        let other_schema = TargetState {
            tables: 42,
            schema_matches: false,
        };
        let found = preflight(
            &m,
            &SchemaCompat::Same,
            &restore_options(true),
            None,
            &other_schema,
            &[],
        );
        assert_eq!(found.refusals.len(), 1, "{:?}", found.refusals);
        // An empty database takes the backup as it is.
        let empty = TargetState {
            tables: 0,
            schema_matches: true,
        };
        let found = preflight(&m, &SchemaCompat::Same, &restore_options(false), None, &empty, &[]);
        assert!(found.refusals.is_empty() && found.notes.is_empty(), "{found:?}");
    }

    #[test]
    fn a_manifest_without_the_key_state_still_reads() {
        let dir = Dir::new("oldmanifest");
        let m = sample(&dir.0);
        let mut value = serde_json::to_value(&m).unwrap();
        value.as_object_mut().unwrap().remove("master_key");
        let old: Manifest = serde_json::from_value(value).unwrap();
        assert_eq!(old.master_key, None);
        let text = serde_json::to_string(&m).unwrap();
        assert!(text.contains("\"master_key\":\"unset\""), "{text}");
    }

    #[test]
    fn a_backup_verifies_and_sha256sums_lists_every_file() {
        let dir = Dir::new("ok");
        let written = sample(&dir.0);
        assert_eq!(verify(&dir.0).unwrap(), written);
        let sums = std::fs::read_to_string(dir.0.join(SUMS)).unwrap();
        assert_eq!(sums.lines().count(), 4);
        assert!(sums.lines().last().unwrap().ends_with("  manifest.json"));
    }

    #[test]
    fn a_changed_byte_a_missing_file_or_an_unlisted_one_is_refused() {
        let dir = Dir::new("tamper");
        sample(&dir.0);
        std::fs::write(dir.0.join("db/hosts.jsonl"), "{\"id\":1}\n{\"id\":3}\n").unwrap();
        assert!(
            verify(&dir.0)
                .unwrap_err()
                .to_string()
                .contains("db/hosts.jsonl does not match")
        );

        let dir = Dir::new("missing");
        sample(&dir.0);
        std::fs::remove_file(dir.0.join("files/cluster/ca_cert.pem")).unwrap();
        assert!(verify(&dir.0).unwrap_err().to_string().contains("missing"));

        let dir = Dir::new("manifest");
        sample(&dir.0);
        let text = std::fs::read_to_string(dir.0.join(MANIFEST)).unwrap();
        std::fs::write(dir.0.join(MANIFEST), text.replace("\"rows\": 2", "\"rows\": 3")).unwrap();
        assert!(
            verify(&dir.0)
                .unwrap_err()
                .to_string()
                .contains("manifest.json does not match")
        );

        let dir = Dir::new("extra");
        sample(&dir.0);
        let mut sums = std::fs::read_to_string(dir.0.join(SUMS)).unwrap();
        let _ = writeln!(sums, "{}  db/admin_users.jsonl", "0".repeat(64));
        std::fs::write(dir.0.join(SUMS), sums).unwrap();
        assert!(
            verify(&dir.0)
                .unwrap_err()
                .to_string()
                .contains("which the manifest does not")
        );
    }

    #[test]
    fn paths_that_leave_the_backup_are_refused() {
        for good in [
            "db/hosts.jsonl",
            "files/rule-packs/ab12/pack.toml",
            "files/cluster/ca_key.pem",
        ] {
            assert!(safe_relative(good), "{good}");
        }
        for bad in [
            "../etc/passwd",
            "db/../../x",
            "/etc/passwd",
            "files//x",
            "files/./x",
            "other/x",
            "db",
            "files/a b",
            "files/a\\b",
        ] {
            assert!(!safe_relative(bad), "{bad}");
        }
        let dir = Dir::new("unsafe");
        let mut manifest = sample(&dir.0);
        manifest.files[1].path = "files/../../escape".to_owned();
        std::fs::remove_file(dir.0.join(MANIFEST)).unwrap();
        std::fs::remove_file(dir.0.join(SUMS)).unwrap();
        write_manifest(&dir.0, &manifest).unwrap();
        assert!(verify(&dir.0).unwrap_err().to_string().contains("unsafe"));
    }

    #[test]
    fn the_schema_must_be_this_binarys_or_a_prefix_of_it() {
        let binary = vec![migration(1, "a"), migration(2, "b"), migration(3, "c")];
        assert_eq!(schema_compat(&binary, &binary), SchemaCompat::Same);
        assert_eq!(schema_compat(&binary[..1], &binary), SchemaCompat::Older { missing: 2 });
        let newer = [binary.clone(), vec![migration(4, "d")]].concat();
        assert!(matches!(schema_compat(&newer, &binary), SchemaCompat::Incompatible(w) if w.contains("does not know")));
        let edited = vec![migration(1, "a"), migration(2, "x")];
        assert!(matches!(schema_compat(&edited, &binary), SchemaCompat::Incompatible(w) if w.contains("differs")));
        let gap = vec![migration(1, "a"), migration(3, "c")];
        assert!(matches!(schema_compat(&gap, &binary), SchemaCompat::Incompatible(_)));
        assert!(matches!(schema_compat(&[], &binary), SchemaCompat::Incompatible(_)));
    }

    #[test]
    fn the_rule_pack_store_is_listed_recursively_without_links() {
        let dir = Dir::new("store");
        std::fs::create_dir_all(dir.0.join("a/b")).unwrap();
        std::fs::write(dir.0.join("a/b/pack.toml"), "x").unwrap();
        std::fs::write(dir.0.join("current"), "a").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.0.join("current"), dir.0.join("link")).unwrap();
        assert_eq!(regular_files(&dir.0).unwrap(), ["a/b/pack.toml", "current"]);
    }
}
