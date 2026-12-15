//! C03: `prx-waf apply`, `diff` and `export` against a real admin API and
//! Postgres.
//!
//! The admin API runs in this process on a fresh database of its own; the
//! CLI is the built binary, run with `PRX_WAF_ADMIN_TOKEN`. A document with a
//! site, its backends, rate limits (an API key from the environment), API
//! policy (an OpenAPI file), a custom rule, a rule override and a semantic
//! entry is applied, applied again (nothing changes), drifted through the
//! API and reported by `diff` and `GET /api/config/drift`, converged again,
//! pruned, and exported and re-applied unchanged. The recorded revision
//! never holds the API key.
//!
//! ```text
//! DATABASE_URL=postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf \
//!   cargo test -p prx-waf --test db_declarative_apply -- --ignored --nocapture
//! ```

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::print_stdout
)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64};

use gateway::{HostRouter, ResponseCache, TunnelRegistry};
use serde_json::{Value, json};
use uuid::Uuid;
use waf_api::AppState;
use waf_api::auth::generate_access_token;
use waf_api::server::build_router;
use waf_api::sites::SiteRuntime;
use waf_engine::{PluginManager, WafEngine, WafEngineConfig};
use waf_storage::Database;
use waf_storage::models::CreateAdminUser;

type Fallible<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const SECRET: &str = "a-c03-declarative-apply-test-secret-long-enough-0123456789";
const API_KEY: &str = "c03-plaintext-api-key-never-stored";
const SPEC: &str = "openapi: 3.0.3\ninfo: { title: shop, version: '1' }\nservers: [{ url: 'https://shop.example/v1' }]\npaths:\n  /users:\n    get: {}\n    post: {}\n";

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| "postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf".to_owned())
}

/// A database of this test's own, so the document can claim every site.
async fn fresh_database(name: &str) -> Fallible<String> {
    let admin = Database::connect(&database_url(), 1).await?;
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
    let admin = Database::connect(&database_url(), 1).await?;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS {name} WITH (FORCE)"
    )))
    .execute(&admin.pool)
    .await?;
    Ok(())
}

async fn state(url: &str) -> Fallible<Arc<AppState>> {
    let db = Arc::new(Database::connect(url, 4).await?);
    db.migrate().await?;
    let config = WafEngineConfig {
        owasp: waf_common::config::OwaspConfig {
            rules_dir: Some(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/owasp-crs")),
            ..waf_common::config::OwaspConfig::default()
        },
        ..WafEngineConfig::default()
    };
    let engine = Arc::new(WafEngine::new(Arc::clone(&db), config));
    let sites = Arc::new(SiteRuntime::new(Arc::new(HostRouter::new())));
    Ok(Arc::new(AppState {
        db,
        engine,
        router: Arc::clone(sites.router()),
        sites,
        request_counter: Arc::new(AtomicU64::new(0)),
        blocked_counter: Arc::new(AtomicU64::new(0)),
        ws_connections: Arc::new(AtomicU32::new(0)),
        jwt_secret: SECRET.to_owned(),
        notif_rate_limiter: waf_api::notifications::new_rate_limiter(),
        cache: ResponseCache::new(0, 60, 3600),
        plugin_manager: Arc::new(PluginManager::new()),
        tunnel_registry: TunnelRegistry::new(),
        crowdsec_cache: None,
        crowdsec_client: None,
        crowdsec_lapi_url: None,
        community_reporter: None,
        cluster_state: None,
        cors_origins: Vec::new(),
        security_config: waf_common::config::SecurityConfig::default(),
        rate_limiter: None,
        login_rate_limiter: None,
        certs: None,
        governance: Arc::default(),
    }))
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Cli {
    config: PathBuf,
    token: String,
    db_url: String,
}

impl Cli {
    fn run(&self, args: &[&str]) -> Output {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_prx-waf"))
            .arg("--config")
            .arg(&self.config)
            .args(args)
            .env("PRX_WAF_ADMIN_TOKEN", &self.token)
            .env("DATABASE_URL", &self.db_url)
            .env("C03_TEST_API_KEY", API_KEY)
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

    fn ok(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(output.status.success(), "prx-waf {args:?} failed");
        String::from_utf8_lossy(&output.stdout).into_owned()
    }
}

/// A call to the admin API, through the same router the server runs.
async fn api(state: &Arc<AppState>, token: &str, method: &str, path: &str, body: Option<Value>) -> Fallible<Value> {
    use tower::ServiceExt as _;
    let mut request = axum::http::Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .body(body.map_or_else(axum::body::Body::empty, |b| axum::body::Body::from(b.to_string())))?;
    request
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 41_000))));
    let response = build_router(Arc::clone(state)).oneshot(request).await?;
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 4 * 1024 * 1024).await?;
    let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    assert!(status.is_success(), "{method} {path}: {status} {value}");
    Ok(value)
}

fn document(host: &str, extra_rules: &str) -> String {
    format!(
        r#"apiVersion: prx-waf/v1
metadata: {{ name: c03-test, revision: "1" }}
sites:
  - host: {host}
    upstream: {{ host: 127.0.0.1, port: 9 }}
    remarks: managed by Git
    backends:
      - {{ host: 127.0.0.1, port: 9101, weight: 2 }}
      - {{ host: 127.0.0.1, port: 9102 }}
    rate_limits:
      policies:
        - {{ name: login, path: /login, requests: 5, key: identity }}
      identity:
        api_key_header: x-api-key
        api_keys:
          - {{ id: partner, key: "${{env:C03_TEST_API_KEY}}" }}
    api_policy:
      spec_file: openapi/shop.yaml
      unknown_endpoint: "off"
      routes:
        - {{ method: POST, path: /v1/users, mode: "off" }}
custom_rules:
  - site: {host}
    name: no-admin
    conditions: [ {{ field: path, operator: starts_with, value: /admin }} ]
{extra_rules}rule_overrides:
  - {{ rule_id: "942100", site: {host}, enabled: false, note: known false positive }}
semantic_policy:
  - {{ site: {host}, family: xss, mode: log_only }}
"#
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs PostgreSQL (DATABASE_URL)"]
async fn apply_is_idempotent_reports_drift_prunes_and_round_trips_an_export() -> Fallible<()> {
    let tag = Uuid::new_v4().simple().to_string()[..10].to_owned();
    let db_name = format!("c03_apply_{tag}");
    let url = fresh_database(&db_name).await?;
    let result = run(&tag, &url).await;
    drop_database(&db_name).await?;
    result
}

async fn run(tag: &str, url: &str) -> Fallible<()> {
    let state = state(url).await?;
    let user = state
        .db
        .create_admin_user(
            CreateAdminUser {
                username: format!("gitops-{tag}"),
                email: None,
                password: String::new(),
                role: Some("admin".to_owned()),
            },
            &waf_api::auth::hash_password("unused-password-123")?,
        )
        .await?;
    let token = generate_access_token(user.id, &user.username, "admin", SECRET)?;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let app = build_router(Arc::clone(&state));
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await;
    });

    let scratch = Scratch(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-scratch")
            .join(format!("c03-{tag}")),
    );
    let dir = scratch.0.join("config");
    std::fs::create_dir_all(dir.join("openapi"))?;
    std::fs::write(dir.join("openapi/shop.yaml"), SPEC)?;
    let host = format!("shop-{tag}.example");
    std::fs::write(dir.join("waf.yaml"), document(&host, ""))?;
    let config = scratch.0.join("prx-waf.toml");
    std::fs::write(
        &config,
        format!(
            "[proxy]\nlisten_addr = \"127.0.0.1:0\"\nlisten_addr_tls = \"127.0.0.1:0\"\n[api]\nlisten_addr = \"{addr}\"\n[storage]\ndatabase_url = \"{url}\"\nmax_connections = 2\n"
        ),
    )?;
    let cli = Cli {
        config,
        token: token.clone(),
        db_url: url.to_owned(),
    };
    let dir_arg = dir.to_str().ok_or("path")?;

    // A dry run changes nothing.
    let out = cli.ok(&["apply", "-f", dir_arg, "--dry-run"]);
    assert!(out.contains(&format!("+ site {host}:80")), "{out}");
    assert!(out.contains("dry run: nothing was changed"));
    assert!(state.db.list_hosts().await?.is_empty());

    // First apply creates everything and records revision 1.
    let out = cli.ok(&["apply", "-f", dir_arg]);
    assert!(out.contains("0 still pending"), "{out}");
    assert!(out.contains("recorded as configuration revision"), "{out}");
    let hosts = state.db.list_hosts().await?;
    assert_eq!(hosts.len(), 1);
    let code = hosts[0].code.clone();
    assert_eq!(state.db.list_lb_backends(Some(&code)).await?.len(), 2);
    assert_eq!(state.db.list_custom_rules(Some(&code)).await?.len(), 1);
    let stored_limits = hosts[0].rate_limit_json.clone().ok_or("rate limits stored")?;
    assert!(!stored_limits.to_string().contains(API_KEY));
    let api_site = api(&state, &token, "GET", &format!("/api/api-security/{code}"), None).await?;
    assert_eq!(api_site["data"]["policy"]["unknown_endpoint"], json!("off"));

    // Second apply: nothing to do.
    let out = cli.ok(&["apply", "-f", dir_arg]);
    assert!(out.contains("0 to create, 0 to change, 0 not declared"), "{out}");
    assert!(out.contains("applied 0 changes"), "{out}");
    assert!(out.contains("revision 1 is still in force"), "{out}");
    let out = cli.run(&["diff", "-f", dir_arg, "--exit-code"]);
    assert_eq!(out.status.code(), Some(0));

    // Drift: change the upstream port and add a rule in the API.
    let host_id = hosts[0].id;
    api(
        &state,
        &token,
        "PUT",
        &format!("/api/hosts/{host_id}"),
        Some(json!({ "remote_port": 10 })),
    )
    .await?;
    api(
        &state,
        &token,
        "POST",
        "/api/custom-rules",
        Some(json!({ "host_code": code, "name": "hand-made",
            "conditions": [ { "field": "path", "operator": "eq", "value": "/x" } ] })),
    )
    .await?;
    let drift = api(&state, &token, "GET", "/api/config/drift", None).await?;
    assert_eq!(drift["data"]["in_sync"], json!(false));
    let changes = drift["data"]["plan"]["changes"].as_array().ok_or("changes")?;
    assert!(
        changes
            .iter()
            .any(|c| c["kind"] == "site" && c["op"] == "update" && c["fields"] == json!(["upstream.port"])),
        "{changes:?}"
    );
    assert!(
        changes.iter().any(|c| c["kind"] == "custom_rule"
            && c["op"] == "delete"
            && c["key"] == json!(format!("{host}:80/hand-made"))),
        "{changes:?}"
    );
    let out = cli.run(&["diff", "-f", dir_arg, "--exit-code"]);
    assert_eq!(out.status.code(), Some(2));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains(&format!("~ site {host}:80 (upstream.port)")), "{text}");

    // Apply without --prune converges the declared objects and keeps the
    // undeclared rule; with --prune it is deleted.
    let out = cli.ok(&["apply", "-f", dir_arg]);
    assert!(out.contains("applied 1 changes"), "{out}");
    assert_eq!(state.db.list_custom_rules(Some(&code)).await?.len(), 2);
    let out = cli.ok(&["apply", "-f", dir_arg, "--prune"]);
    assert!(out.contains(&format!("- custom_rule {host}:80/hand-made")), "{out}");
    assert_eq!(state.db.list_custom_rules(Some(&code)).await?.len(), 1);
    let drift = api(&state, &token, "GET", "/api/config/drift", None).await?;
    assert_eq!(drift["data"]["in_sync"], json!(true), "{drift}");
    assert_eq!(drift["data"]["revision"]["prune"], json!(true));

    // Export, apply the export: nothing changes.
    let exported = cli.ok(&["export", "--format", "json"]);
    let export_dir = scratch.0.join("export");
    std::fs::create_dir_all(&export_dir)?;
    std::fs::write(export_dir.join("live.json"), &exported)?;
    assert!(!exported.contains(API_KEY));
    let out = cli.ok(&["apply", "-f", export_dir.to_str().ok_or("path")?]);
    assert!(out.contains("0 to create, 0 to change, 0 not declared"), "{out}");

    // No revision holds the key; every apply is audited.
    let revisions: Vec<(Value,)> = sqlx::query_as("SELECT document FROM config_revisions")
        .fetch_all(&state.db.pool)
        .await?;
    // Runs that changed nothing on an unchanged document add no revision:
    // the first apply, the converging one, the pruning one and the exported
    // document (another document) did.
    assert_eq!(revisions.len(), 4);
    assert!(revisions.iter().all(|(doc,)| !doc.to_string().contains(API_KEY)));
    let listed = api(&state, &token, "GET", "/api/config/revisions", None).await?;
    // Newest first: the exported document has no metadata, the one before
    // is the Git document.
    assert_eq!(listed["data"][0]["name"], json!(""));
    assert_eq!(listed["data"][1]["name"], json!("c03-test"));
    assert_eq!(listed["data"][1]["revision"], json!("1"));

    // A scheduled job signs in with a user and password and reaches the
    // admin API by PRX_WAF_ADMIN_URL (the configured listen address is not
    // where the API is).
    let password = "c03-job-password-123";
    state
        .db
        .create_admin_user(
            CreateAdminUser {
                username: format!("job-{tag}"),
                email: None,
                password: String::new(),
                role: Some("admin".to_owned()),
            },
            &waf_api::auth::hash_password(password)?,
        )
        .await?;
    let elsewhere = scratch.0.join("elsewhere.toml");
    std::fs::write(
        &elsewhere,
        format!(
            "[proxy]\nlisten_addr = \"127.0.0.1:0\"\nlisten_addr_tls = \"127.0.0.1:0\"\n[api]\nlisten_addr = \"127.0.0.1:9\"\n[storage]\ndatabase_url = \"{url}\"\nmax_connections = 2\n"
        ),
    )?;
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_prx-waf"))
        .arg("--config")
        .arg(&elsewhere)
        .args(["diff", "-f", dir_arg, "--exit-code"])
        .env_remove("PRX_WAF_ADMIN_TOKEN")
        .env("PRX_WAF_ADMIN_URL", format!("http://{addr}"))
        .env("PRX_WAF_ADMIN_USER", format!("job-{tag}"))
        .env("PRX_WAF_ADMIN_PASSWORD", password)
        .env("C03_TEST_API_KEY", API_KEY)
        .output()?;
    println!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    // The Git document is in force: in sync.
    assert_eq!(output.status.code(), Some(0));
    let bad = std::process::Command::new(env!("CARGO_BIN_EXE_prx-waf"))
        .arg("--config")
        .arg(&elsewhere)
        .args(["export"])
        .env_remove("PRX_WAF_ADMIN_TOKEN")
        .env("PRX_WAF_ADMIN_URL", format!("http://{addr}"))
        .env("PRX_WAF_ADMIN_USER", format!("job-{tag}"))
        .env("PRX_WAF_ADMIN_PASSWORD", "wrong-password")
        .output()?;
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("sign-in as job-"));

    server.abort();
    Ok(())
}
