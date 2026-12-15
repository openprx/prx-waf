//! C05: `prx-waf backup` and `prx-waf restore` against a real Postgres.
//!
//! A database of the test's own is filled with configuration, certificates,
//! users, sessions and events, and backed up with the built binary together
//! with a rule pack store. The backup is restored into an empty database and
//! compared table by table (every row, as JSON); sessions are not carried,
//! sequences continue after the restored rows, a wrong master key, a changed
//! byte and a non-empty target are refused, `--replace` puts a changed
//! database back, and a backup of an older schema restores only with
//! `--allow-migrate` and ends on this binary's schema.
//!
//! All data is throwaway.
//!
//! ```text
//! DATABASE_URL=postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf \
//!   cargo test -p prx-waf --test db_backup_restore -- --ignored --nocapture
//! ```

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::print_stdout
)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Output;

use uuid::Uuid;
use waf_storage::Database;
use waf_storage::snapshot;

type Fallible<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const KEY: &str = "c05-throwaway-master-key-0123456789abcdef";
const OTHER_KEY: &str = "c05-another-master-key-0123456789abcdef00";

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| "postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf".to_owned())
}

async fn admin() -> Fallible<Database> {
    Ok(Database::connect(&database_url(), 1).await?)
}

async fn create_database(name: &str) -> Fallible<String> {
    let admin = admin().await?;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP DATABASE IF EXISTS {name}")))
        .execute(&admin.pool)
        .await?;
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&admin.pool)
        .await?;
    let base = database_url();
    let cut = base.rfind('/').ok_or("DATABASE_URL has no database name")?;
    Ok(format!("{}/{name}", &base[..cut]))
}

async fn drop_database(name: &str) -> Fallible<()> {
    let admin = admin().await?;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS {name} WITH (FORCE)"
    )))
    .execute(&admin.pool)
    .await?;
    Ok(())
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A configuration file for `url` with a rule pack store at `store`.
fn config(dir: &Path, name: &str, url: &str, store: &Path) -> PathBuf {
    let path = dir.join(format!("{name}.toml"));
    std::fs::write(
        &path,
        format!(
            "[proxy]\nlisten_addr = \"127.0.0.1:0\"\nlisten_addr_tls = \"127.0.0.1:0\"\n[api]\nlisten_addr = \
             \"127.0.0.1:0\"\n[storage]\ndatabase_url = \"{url}\"\nmax_connections = 2\n[rule_packs]\nstore_dir = \
             \"{}\"\n",
            store.display()
        ),
    )
    .unwrap();
    path
}

fn run(config: &Path, url: &str, key: &str, args: &[&str]) -> Output {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_prx-waf"))
        .arg("--config")
        .arg(config)
        .args(args)
        .env("DATABASE_URL", url)
        .env("MASTER_KEY", key)
        .env("RUST_LOG", "warn")
        .output()
        .expect("the prx-waf binary runs");
    println!(
        "$ prx-waf {}\n{}{}",
        args.join(" "),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn refused(output: &Output, why: &str) {
    assert!(!output.status.success(), "expected a refusal ({why})");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(why),
        "the refusal does not say '{why}'"
    );
}

/// Every row of every table, as sorted JSON text, per table.
async fn contents(url: &str) -> Fallible<BTreeMap<String, Vec<String>>> {
    let db = Database::connect(url, 1).await?;
    let mut out = BTreeMap::new();
    for table in snapshot::table_names(&db.pool).await? {
        let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT to_jsonb(t)::text FROM \"{table}\" t ORDER BY 1"
        )))
        .fetch_all(&db.pool)
        .await?;
        out.insert(table, rows);
    }
    Ok(out)
}

async fn seed(url: &str) -> Fallible<()> {
    let db = Database::connect(url, 1).await?;
    let user: Uuid =
        sqlx::query_scalar("INSERT INTO admin_users (username, password_hash) VALUES ('c05', 'x') RETURNING id")
            .fetch_one(&db.pool)
            .await?;
    sqlx::query(
        "INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES ($1, 'h', now() + interval '1 day')",
    )
    .bind(user)
    .execute(&db.pool)
    .await?;
    for (code, host) in [("c05a", "a.example"), ("c05b", "b.example"), ("c05c", "c.example")] {
        sqlx::query(
            "INSERT INTO hosts (code, host, remote_host, remarks) VALUES ($1, $2, '10.0.0.1', 'quote \" and \\\\ é')",
        )
        .bind(code)
        .bind(host)
        .execute(&db.pool)
        .await?;
    }
    sqlx::query(
        "INSERT INTO custom_rules (name, host_code, conditions) VALUES ('r1', 'c05a', '[{\"field\":\"path\"}]')",
    )
    .execute(&db.pool)
    .await?;
    sqlx::query("INSERT INTO certificates (host_code, domain, key_pem) VALUES ('c05a', 'a.example', 'THROWAWAY KEY')")
        .execute(&db.pool)
        .await?;
    sqlx::query("INSERT INTO lb_backends (backend_host, backend_port, host_code) VALUES ('10.0.0.2', 8080, 'c05a')")
        .execute(&db.pool)
        .await?;
    sqlx::query(
        "INSERT INTO config_revisions (document, sha256, name, revision, prune, summary, applied_by)
         VALUES ('{}', repeat('a', 64), 'n', 'r', false, '{}', 'c05')",
    )
    .execute(&db.pool)
    .await?;
    for i in 0..5 {
        sqlx::query(
            "INSERT INTO attack_logs (action, rule_name, phase, host_code, host, client_ip, method, path)
             VALUES ('block', 'sqli', 'request', 'c05a', 'a.example', '203.0.113.7'::inet, 'GET', $1)",
        )
        .bind(format!("/x?id={i}"))
        .execute(&db.pool)
        .await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs PostgreSQL (DATABASE_URL)"]
async fn a_backup_restores_into_an_empty_database_exactly() -> Fallible<()> {
    let tag = Uuid::new_v4().simple().to_string()[..10].to_owned();
    let names = [
        format!("c05_src_{tag}"),
        format!("c05_dst_{tag}"),
        format!("c05_old_{tag}"),
        format!("c05_new_{tag}"),
    ];
    let result = round_trip(&tag, &names).await;
    for name in &names {
        drop_database(name).await?;
    }
    result
}

async fn round_trip(tag: &str, names: &[String; 4]) -> Fallible<()> {
    let scratch = Scratch(Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../target/test-scratch/c05-{tag}")));
    std::fs::create_dir_all(&scratch.0)?;
    let dir = &scratch.0;
    let src_url = create_database(&names[0]).await?;
    let dst_url = create_database(&names[1]).await?;
    snapshot::migrate_all(&Database::connect(&src_url, 1).await?.pool).await?;
    seed(&src_url).await?;

    let src_store = dir.join("store-src");
    std::fs::create_dir_all(src_store.join("packs/abc"))?;
    std::fs::write(src_store.join("packs/abc/pack.toml"), "name = \"crs\"\n")?;
    std::fs::write(src_store.join("state.json"), "{\"in_force\":\"abc\"}\n")?;
    let src = config(dir, "src", &src_url, &src_store);
    let dst_store = dir.join("store-dst");
    let dst = config(dir, "dst", &dst_url, &dst_store);

    // Backup, with events.
    let backup = dir.join("backup");
    let out = run(
        &src,
        &src_url,
        KEY,
        &["backup", "-o", backup.to_str().unwrap(), "--include-events"],
    );
    assert!(out.status.success());
    let sums = std::fs::read_to_string(backup.join("SHA256SUMS"))?;
    assert!(sums.contains("db/hosts.jsonl") && sums.contains("db/attack_logs.jsonl"));
    assert!(sums.contains("files/rule-packs/packs/abc/pack.toml"));
    assert!(!sums.contains("refresh_tokens"), "sessions are never backed up");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(std::fs::metadata(&backup)?.permissions().mode() & 0o777, 0o700);
        assert_eq!(
            std::fs::metadata(backup.join("db/certificates.jsonl"))?
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    // A second backup into the same directory is refused.
    refused(
        &run(&src, &src_url, KEY, &["backup", "-o", backup.to_str().unwrap()]),
        "not empty",
    );

    // Refusals before anything is written.
    let input = backup.to_str().unwrap();
    refused(
        &run(&dst, &dst_url, OTHER_KEY, &["restore", "-i", input]),
        "MASTER_KEY is not the key",
    );
    let hosts_file = backup.join("db/hosts.jsonl");
    let original = std::fs::read(&hosts_file)?;
    let mut changed = original.clone();
    let at = changed.iter().position(|b| *b == b'a').unwrap();
    changed[at] = b'b';
    std::fs::write(&hosts_file, &changed)?;
    refused(
        &run(&dst, &dst_url, KEY, &["restore", "-i", input]),
        "db/hosts.jsonl does not match",
    );
    std::fs::write(&hosts_file, &original)?;
    let out = run(&dst, &dst_url, KEY, &["restore", "-i", input, "--dry-run"]);
    assert!(out.status.success());
    let dst_pool = Database::connect(&dst_url, 1).await?.pool;
    assert!(
        snapshot::table_names(&dst_pool).await?.is_empty(),
        "a dry run creates nothing"
    );

    // Restore into the empty database.
    let out = run(&dst, &dst_url, KEY, &["restore", "-i", input]);
    assert!(out.status.success());
    let (before, after) = (contents(&src_url).await?, contents(&dst_url).await?);
    assert_eq!(before.keys().collect::<Vec<_>>(), after.keys().collect::<Vec<_>>());
    for (table, rows) in &before {
        if table == "refresh_tokens" {
            assert_eq!(rows.len(), 1);
            assert!(after[table].is_empty(), "sessions end with a restore");
        } else {
            assert_eq!(rows, &after[table], "table {table} differs after the restore");
        }
    }
    assert_eq!(before["hosts"].len(), 3);
    assert_eq!(before["attack_logs"].len(), 5);
    assert_eq!(
        snapshot::applied_migrations(&dst_pool).await?,
        Some(snapshot::embedded_migrations())
    );
    assert_eq!(
        std::fs::read_to_string(dst_store.join("packs/abc/pack.toml"))?,
        "name = \"crs\"\n"
    );
    assert_eq!(
        std::fs::read_to_string(dst_store.join("state.json"))?,
        "{\"in_force\":\"abc\"}\n"
    );
    // Sequences continue after the restored rows.
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO config_revisions (document, sha256, name, revision, prune, summary, applied_by)
         VALUES ('{}', repeat('b', 64), 'n', 'r', false, '{}', 'c05') RETURNING id",
    )
    .fetch_one(&dst_pool)
    .await?;
    assert_eq!(id, 2);

    // A database with data is not overwritten without --replace; with it,
    // changes made since are put back and a changed rule pack file is moved
    // aside.
    refused(&run(&dst, &dst_url, KEY, &["restore", "-i", input]), "--replace");
    // A dry run against it still shows the whole plan, and lists every
    // refusal rather than stopping at the first.
    let out = run(&dst, &dst_url, OTHER_KEY, &["restore", "-i", input, "--dry-run"]);
    refused(&out, "needs --replace");
    refused(&out, "MASTER_KEY is not the key");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("plan: replace"),
        "the dry run prints the plan"
    );
    sqlx::query("UPDATE hosts SET remote_host = 'changed' WHERE code = 'c05a'")
        .execute(&dst_pool)
        .await?;
    std::fs::write(dst_store.join("state.json"), "{\"in_force\":\"other\"}\n")?;
    let out = run(&dst, &dst_url, KEY, &["restore", "-i", input, "--replace"]);
    assert!(out.status.success());
    let after = contents(&dst_url).await?;
    assert_eq!(before["hosts"], after["hosts"]);
    assert_eq!(after["config_revisions"].len(), 1);
    assert_eq!(
        std::fs::read_to_string(dst_store.join("state.json"))?,
        "{\"in_force\":\"abc\"}\n"
    );
    let aside = std::fs::read_dir(&dst_store)?
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("state.json.before-restore-")
        })
        .count();
    assert_eq!(aside, 1);

    // A backup of an older schema: refused unless --allow-migrate, then
    // migrated to this binary's schema.
    let old_url = create_database(&names[2]).await?;
    let new_url = create_database(&names[3]).await?;
    let embedded = snapshot::embedded_migrations();
    let previous = embedded[embedded.len() - 2].version;
    snapshot::migrate_to(&Database::connect(&old_url, 1).await?.pool, previous).await?;
    sqlx::query("INSERT INTO hosts (code, host, remote_host) VALUES ('c05old', 'old.example', '10.0.0.9')")
        .execute(&Database::connect(&old_url, 1).await?.pool)
        .await?;
    let old = config(dir, "old", &old_url, &dir.join("store-old"));
    let old_backup = dir.join("old-backup");
    let out = run(
        &old,
        &old_url,
        KEY,
        &["backup", "-o", old_backup.to_str().unwrap(), "--skip-files"],
    );
    assert!(out.status.success());
    let new = config(dir, "new", &new_url, &dir.join("store-new"));
    refused(
        &run(&new, &new_url, KEY, &["restore", "-i", old_backup.to_str().unwrap()]),
        "--allow-migrate",
    );
    let out = run(
        &new,
        &new_url,
        KEY,
        &["restore", "-i", old_backup.to_str().unwrap(), "--allow-migrate"],
    );
    assert!(out.status.success());
    let new_pool = Database::connect(&new_url, 1).await?.pool;
    assert_eq!(snapshot::applied_migrations(&new_pool).await?, Some(embedded));
    let hosts: Vec<String> = sqlx::query_scalar("SELECT code FROM hosts")
        .fetch_all(&new_pool)
        .await?;
    assert_eq!(hosts, ["c05old"]);
    Ok(())
}
