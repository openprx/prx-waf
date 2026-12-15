//! C04 against a real Postgres: exports in the standard schema (ECS),
//! redacted and confined to the caller's sites, each one audit-logged;
//! erasure by client address and by time range, verified, recorded in the
//! deletion ledger without the address, and behind two-person approval when
//! configured; retention sweeps in the ledger; redaction before storage.
//!
//! ```text
//! DATABASE_URL=postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf \
//!   cargo test -p waf-api --test db_audit_export -- --ignored --test-threads=1
//! ```

#![allow(clippy::indexing_slicing)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use chrono::{Duration, Utc};
use gateway::{HostRouter, ResponseCache, TunnelRegistry};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;
use tower::ServiceExt;
use uuid::Uuid;
use waf_api::AppState;
use waf_api::auth::generate_access_token;
use waf_api::server::build_router;
use waf_api::sites::SiteRuntime;
use waf_api::state::Governance;
use waf_common::access_config::ApprovalsConfig;
use waf_common::privacy::{PrivacyConfig, REDACTED, Redactor};
use waf_engine::{PluginManager, WafEngine, WafEngineConfig};
use waf_storage::models::{AttackLog, AuditLogQuery, CreateAdminUser, CreateSecurityEvent};
use waf_storage::{Database, RetentionTable};

type Fallible<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const SECRET: &str = "a-c04-audit-export-test-secret-long-enough-0123456789";

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| "postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf".to_owned())
}

async fn database() -> Fallible<Arc<Database>> {
    let db = Arc::new(Database::connect(&database_url(), 4).await?);
    db.migrate().await?;
    Ok(db)
}

/// Export redaction truncates IPv4 to /24.
fn truncating() -> Redactor {
    Redactor::new(&PrivacyConfig {
        ipv4_prefix: 24,
        ..PrivacyConfig::default()
    })
}

async fn state(governance: Governance) -> Fallible<Arc<AppState>> {
    let db = database().await?;
    let engine = Arc::new(WafEngine::new(Arc::clone(&db), WafEngineConfig::default()));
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
        governance: Arc::new(governance),
    }))
}

fn tag() -> String {
    Uuid::new_v4().simple().to_string()[..10].to_owned()
}

async fn account(state: &AppState, name: &str, role: &str) -> Fallible<(Uuid, String)> {
    let user = state
        .db
        .create_admin_user(
            CreateAdminUser {
                username: name.to_owned(),
                email: None,
                password: String::new(),
                role: Some(role.to_owned()),
            },
            &waf_api::auth::hash_password("unused-password-123")?,
        )
        .await?;
    Ok((user.id, generate_access_token(user.id, name, role, SECRET)?))
}

/// `name` as a team member with `role` on `site`.
async fn team_member(state: &AppState, name: &str, role: &str, site: &str) -> Fallible<String> {
    let (id, token) = account(state, name, "member").await?;
    let team = state.db.create_team(&format!("t-{name}"), None).await?;
    state.db.add_team_site(team.id, site).await?;
    state.db.upsert_team_member(team.id, id, role, "local").await?;
    Ok(token)
}

async fn send(
    state: &Arc<AppState>,
    method: &str,
    uri: &str,
    token: &str,
    body: Option<Value>,
) -> Fallible<(StatusCode, String)> {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))?;
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 42_000))));
    let response = build_router(Arc::clone(state)).oneshot(req).await?;
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024 * 1024).await?;
    Ok((status, String::from_utf8(bytes.to_vec())?))
}

fn json_of(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or(Value::Null)
}

/// An explicit window around now: the database clock may differ from ours.
fn window() -> String {
    let now = Utc::now();
    format!(
        "from={}&to={}",
        (now - Duration::hours(1)).format("%Y-%m-%dT%H:%M:%SZ"),
        (now + Duration::hours(1)).format("%Y-%m-%dT%H:%M:%SZ")
    )
}

fn attack(site: &str, ip: &str) -> AttackLog {
    AttackLog {
        id: Uuid::new_v4(),
        host_code: site.to_owned(),
        host: format!("{site}.example"),
        client_ip: ip.to_owned(),
        method: "POST".into(),
        path: "/login?pwd=hunter2".into(),
        query: Some("user=alice&password=hunter2".into()),
        rule_id: Some("942100".into()),
        rule_name: "SQL injection".into(),
        action: "block".into(),
        phase: "body".into(),
        detail: Some("matched token=hunter2 in ARGS".into()),
        request_headers: Some(json!({ "Cookie": "sid=hunter2", "Accept": "*/*" })),
        geo_info: None,
        created_at: Utc::now() - Duration::minutes(5),
    }
}

fn event(site: &str, ip: &str) -> CreateSecurityEvent {
    CreateSecurityEvent {
        host_code: site.to_owned(),
        client_ip: ip.to_owned(),
        method: "GET".into(),
        path: "/search?q=1&api_key=hunter2".into(),
        rule_id: Some("941100".into()),
        rule_name: "XSS".into(),
        action: "log".into(),
        detail: Some("Authorization: Bearer hunter2".into()),
        geo_info: None,
    }
}

async fn audit_rows(state: &AppState, actor: &str) -> Fallible<Vec<waf_storage::models::AuditLogEntry>> {
    Ok(state
        .db
        .list_audit_log(&AuditLogQuery {
            admin_username: Some(actor.to_owned()),
            action: None,
            page: Some(1),
            page_size: Some(200),
            host_codes: None,
        })
        .await?
        .0)
}

#[tokio::test]
#[ignore = "needs Postgres: DATABASE_URL"]
async fn exports_are_standard_redacted_scoped_and_audited() -> Fallible<()> {
    let state = state(Governance {
        privacy: Arc::new(truncating()),
        ..Governance::default()
    })
    .await?;
    let t = tag();
    let (shop, blog) = (format!("shop{t}"), format!("blog{t}"));
    let (_, admin) = account(&state, &format!("adm{t}"), "admin").await?;
    let op_name = format!("op{t}");
    let op = team_member(&state, &op_name, "operator", &shop).await?;
    state.db.create_attack_log(attack(&shop, "192.0.2.10")).await?;
    state.db.create_attack_log(attack(&blog, "192.0.2.11")).await?;
    state.db.create_security_event(event(&shop, "192.0.2.10")).await?;

    // The administrator's export: ECS, both sites, nothing secret left.
    let uri = format!("/api/storage/export?type=attack_logs&limit=100000&{}", window());
    let (status, text) = send(&state, "GET", &uri, &admin, None).await?;
    assert_eq!(status, StatusCode::OK, "{text}");
    let mine: Vec<Value> = text
        .lines()
        .map(json_of)
        .filter(|e| [shop.as_str(), blog.as_str()].contains(&e["labels"]["host_code"].as_str().unwrap_or_default()))
        .collect();
    assert_eq!(mine.len(), 2, "{text}");
    for e in &mine {
        assert_eq!(e["ecs"]["version"], "8.11.0");
        assert_eq!(e["event"]["dataset"], "prx_waf.attack_logs");
        assert_eq!(e["event"]["outcome"], "failure");
        assert_eq!(e["url"]["query"], format!("user=alice&password={REDACTED}"));
        assert_eq!(e["prx_waf"]["request_headers"]["Cookie"], REDACTED);
        assert_eq!(e["client"]["ip"], "192.0.2.0");
        assert!(!e.to_string().contains("hunter2"), "{e}");
    }

    // The operator of the shop gets the shop only, in CSV too.
    let (status, text) = send(&state, "GET", &uri, &op, None).await?;
    assert_eq!(status, StatusCode::OK, "{text}");
    let sites: Vec<String> = text
        .lines()
        .map(|l| {
            json_of(l)["labels"]["host_code"]
                .as_str()
                .unwrap_or_default()
                .to_owned()
        })
        .collect();
    assert!(sites.contains(&shop) && sites.iter().all(|s| *s == shop), "{sites:?}");
    let csv_uri = format!("/api/storage/export?type=security_events&format=csv&{}", window());
    let (status, csv) = send(&state, "GET", &csv_uri, &op, None).await?;
    assert_eq!(status, StatusCode::OK, "{csv}");
    let header = csv.lines().next().unwrap_or_default();
    assert!(header.split(',').any(|c| c == "event.action") && header.split(',').any(|c| c == "url.path"));
    assert!(
        csv.contains(&shop) && !csv.contains(&blog) && !csv.contains("hunter2"),
        "{csv}"
    );

    // Raw rows are redacted as well.
    let raw_uri = format!(
        "/api/storage/export?type=attack_logs&schema=raw&limit=100000&{}",
        window()
    );
    let (_, raw) = send(&state, "GET", &raw_uri, &op, None).await?;
    let row = raw
        .lines()
        .map(json_of)
        .find(|r| r["host_code"] == shop.as_str())
        .unwrap_or(Value::Null);
    assert_eq!(row["query"], format!("user=alice&password={REDACTED}"), "{raw}");
    assert!(!raw.contains("hunter2"));

    // Every export is in the audit trail with its scope and redaction.
    let rows = audit_rows(&state, &op_name).await?;
    let exports: Vec<_> = rows.iter().filter(|r| r.action == "storage.export").collect();
    assert_eq!(exports.len(), 3, "{rows:?}");
    for r in exports {
        let d = r.detail.clone().unwrap_or(Value::Null);
        assert_eq!(d["sites"], json!([shop]), "{d}");
        assert_eq!(d["redacted"]["client_ip_truncated"], true);
        assert!(
            d["redacted"]["names"]
                .as_array()
                .is_some_and(|n| n.contains(&json!("password")))
        );
    }
    Ok(())
}

async fn count(db: &Database, table: &str, site: &str, ip: &str) -> Fallible<i64> {
    // The table names are literals of this test.
    let sql = match table {
        "attack_logs" => "SELECT count(*) AS n FROM attack_logs WHERE host_code = $1 AND client_ip = $2::inet",
        _ => "SELECT count(*) AS n FROM security_events WHERE host_code = $1 AND client_ip = $2",
    };
    Ok(sqlx::query(sql)
        .bind(site)
        .bind(ip)
        .fetch_one(&db.pool)
        .await?
        .try_get("n")?)
}

#[tokio::test]
#[ignore = "needs Postgres: DATABASE_URL"]
async fn erasure_is_scoped_verified_and_recorded_without_the_address() -> Fallible<()> {
    let state = state(Governance::default()).await?;
    let t = tag();
    let (shop, blog) = (format!("shop{t}"), format!("blog{t}"));
    let (a, b) = ("198.51.100.23", "198.51.100.24");
    let (_, admin) = account(&state, &format!("adm{t}"), "admin").await?;
    let sa_name = format!("sa{t}");
    let sa = team_member(&state, &sa_name, "site_admin", &shop).await?;
    let op = team_member(&state, &format!("op{t}"), "operator", &shop).await?;
    for (site, ip) in [(&shop, a), (&blog, a), (&shop, b)] {
        state.db.create_attack_log(attack(site, ip)).await?;
        state.db.create_security_event(event(site, ip)).await?;
    }

    // Who may erase what.
    let by_ip = |site: Option<&str>| {
        site.map_or_else(
            || json!({ "client_ip": a }),
            |s| json!({ "client_ip": a, "host_code": s }),
        )
    };
    let (status, _) = send(&state, "POST", "/api/storage/erase", &op, Some(by_ip(Some(&shop)))).await?;
    assert_eq!(status, StatusCode::FORBIDDEN, "an operator does not erase");
    let (status, _) = send(&state, "POST", "/api/storage/erase", &sa, Some(by_ip(None))).await?;
    assert_eq!(status, StatusCode::FORBIDDEN, "every site needs a global role");
    let (status, _) = send(&state, "POST", "/api/storage/erase", &sa, Some(by_ip(Some(&blog)))).await?;
    assert_eq!(status, StatusCode::FORBIDDEN, "another team's site");

    // A dry run counts and deletes nothing.
    let mut dry = by_ip(Some(&shop));
    dry["dry_run"] = json!(true);
    let (status, text) = send(&state, "POST", "/api/storage/erase", &sa, Some(dry)).await?;
    assert_eq!(status, StatusCode::OK, "{text}");
    let d = json_of(&text)["data"].clone();
    assert_eq!(d["tables"][0]["deleted_rows"], 1, "{d}");
    assert_eq!(count(&state.db, "attack_logs", &shop, a).await?, 1);

    // The erasure: the address on the shop is gone, the rest is not.
    let (status, text) = send(&state, "POST", "/api/storage/erase", &sa, Some(by_ip(Some(&shop)))).await?;
    assert_eq!(status, StatusCode::OK, "{text}");
    let d = json_of(&text)["data"].clone();
    assert_eq!(d["verified"], true, "{d}");
    let tables = d["tables"].as_array().cloned().unwrap_or_default();
    assert_eq!(tables.len(), 3);
    for (table, deleted) in [("attack_logs", 1), ("security_events", 1), ("semantic_observations", 0)] {
        let row = tables
            .iter()
            .find(|r| r["table"] == table)
            .cloned()
            .unwrap_or(Value::Null);
        assert_eq!(row["deleted_rows"], deleted, "{table}: {d}");
        assert_eq!(row["remaining_rows"], 0, "{table}");
    }
    assert!(!text.contains(a), "the answer does not repeat the address");
    assert_eq!(count(&state.db, "attack_logs", &shop, a).await?, 0);
    assert_eq!(count(&state.db, "security_events", &shop, a).await?, 0);
    assert_eq!(count(&state.db, "attack_logs", &blog, a).await?, 1, "another site");
    assert_eq!(count(&state.db, "attack_logs", &shop, b).await?, 1, "another address");

    // The ledger has it, with the address only as its hash.
    let (status, text) = send(&state, "GET", "/api/storage/deletions?limit=1000", &sa, None).await?;
    assert_eq!(status, StatusCode::OK, "{text}");
    let ledger = json_of(&text)["data"].as_array().cloned().unwrap_or_default();
    let hash = hex::encode(Sha256::digest(a.as_bytes()));
    let mine: Vec<&Value> = ledger.iter().filter(|r| r["host_codes"] == json!([shop])).collect();
    assert_eq!(mine.len(), 3, "{text}");
    for r in &mine {
        assert_eq!(r["reason"], "request");
        assert_eq!(r["client_ip_sha256"], hash.as_str());
        assert_eq!(r["requested_by"], sa_name.as_str());
        assert_eq!(r["remaining_rows"], 0);
    }
    assert!(
        ledger.iter().all(|r| r["host_codes"].is_array()),
        "a site admin sees its erasures only"
    );
    assert!(!text.contains(a));

    // The audit trail has the erasure, on the site, without the address.
    let rows = audit_rows(&state, &sa_name).await?;
    let erased = rows.iter().find(|r| r.action == "storage.erase").ok_or("audit row")?;
    assert_eq!(erased.host_code.as_deref(), Some(shop.as_str()));
    assert!(!erased.detail.clone().unwrap_or(Value::Null).to_string().contains(a));
    assert!(rows.iter().any(|r| r.action == "storage.erase_preview"));

    // By time range, one table, as the administrator.
    let now = Utc::now();
    let (status, text) = send(
        &state,
        "POST",
        "/api/storage/erase",
        &admin,
        Some(json!({
            "from": (now - Duration::hours(1)).to_rfc3339(),
            "to": (now + Duration::hours(1)).to_rfc3339(),
            "host_code": blog,
            "tables": ["security_events"],
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(json_of(&text)["data"]["tables"][0]["deleted_rows"], 1, "{text}");
    assert_eq!(count(&state.db, "security_events", &blog, a).await?, 0);
    assert_eq!(
        count(&state.db, "attack_logs", &blog, a).await?,
        1,
        "the other table stays"
    );
    Ok(())
}

#[tokio::test]
#[ignore = "needs Postgres: DATABASE_URL"]
async fn an_erasure_can_need_a_second_person() -> Fallible<()> {
    let state = state(Governance {
        approvals: ApprovalsConfig {
            enabled: true,
            actions: vec!["storage.erase".into()],
            ttl_hours: 1,
        },
        ..Governance::default()
    })
    .await?;
    let t = tag();
    let site = format!("site{t}");
    let ip = "203.0.113.200";
    let (_, first) = account(&state, &format!("one{t}"), "admin").await?;
    let (_, second) = account(&state, &format!("two{t}"), "admin").await?;
    state.db.create_attack_log(attack(&site, ip)).await?;

    // A dry run deletes nothing: it answers at once with the counts.
    let dry = json!({ "client_ip": ip, "host_code": site, "tables": ["attack_logs"], "dry_run": true });
    let (status, text) = send(&state, "POST", "/api/storage/erase", &first, Some(dry)).await?;
    assert_eq!(status, StatusCode::OK, "a dry run is not held: {text}");
    assert_eq!(json_of(&text)["data"]["tables"][0]["deleted_rows"], 1, "{text}");
    assert_eq!(count(&state.db, "attack_logs", &site, ip).await?, 1, "nothing deleted");
    // Neither is a request the handler refuses: the refusal comes at once.
    let bad = json!({ "client_ip": ip, "host_code": site, "tables": ["audit_log"] });
    let (status, text) = send(&state, "POST", "/api/storage/erase", &first, Some(bad)).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");

    let body = json!({ "client_ip": ip, "host_code": site, "tables": ["attack_logs"] });
    let (status, text) = send(&state, "POST", "/api/storage/erase", &first, Some(body)).await?;
    assert_eq!(status, StatusCode::ACCEPTED, "{text}");
    let id = json_of(&text)["data"]["id"].as_str().unwrap_or_default().to_owned();
    assert_eq!(count(&state.db, "attack_logs", &site, ip).await?, 1, "held, not run");

    let (status, text) = send(&state, "POST", &format!("/api/approvals/{id}/approve"), &second, None).await?;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(json_of(&text)["result_status"], 200, "{text}");
    assert_eq!(count(&state.db, "attack_logs", &site, ip).await?, 0);
    let (_, ledger) = send(&state, "GET", "/api/storage/deletions?limit=1000", &second, None).await?;
    let row = json_of(&ledger)["data"]
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["host_codes"] == json!([site])).cloned())
        .unwrap_or(Value::Null);
    assert_eq!(row["approval_id"], id.as_str(), "{ledger}");
    Ok(())
}

#[tokio::test]
#[ignore = "needs Postgres: DATABASE_URL"]
async fn retention_sweeps_are_in_the_ledger() -> Fallible<()> {
    let db = database().await?;
    let site = format!("old{}", tag());
    let mut old = attack(&site, "192.0.2.99");
    old.created_at = Utc::now() - Duration::days(400);
    db.create_attack_log(old).await?;
    let before = Utc::now() - Duration::seconds(5);
    let deleted = db.prune_retention_table(RetentionTable::AttackLogs, 365, 5000).await?;
    assert!(deleted >= 1);
    let rows = db.list_data_deletions(None, 1000).await?;
    let sweep = rows
        .iter()
        .find(|r| r.reason == "retention" && r.table_name == "attack_logs" && r.created_at >= before)
        .ok_or("a ledger row for the sweep")?;
    assert_eq!(sweep.deleted_rows, i64::try_from(deleted)?);
    assert_eq!(sweep.remaining_rows, 0, "verified");
    assert!(sweep.time_to.is_some(), "the cutoff");
    assert_eq!(sweep.requested_by.as_deref(), Some("retention"));
    // A team member's view does not include sweeps over every site.
    let scoped = db.list_data_deletions(Some(&[site]), 1000).await?;
    assert!(scoped.iter().all(|r| r.reason == "request"));
    Ok(())
}

#[tokio::test]
#[ignore = "needs Postgres: DATABASE_URL"]
async fn storage_redaction_keeps_secrets_out_of_the_database() -> Fallible<()> {
    let db = database().await?;
    assert!(db.install_storage_redaction(Redactor::new(&PrivacyConfig {
        at_storage: true,
        ipv4_prefix: 24,
        ..PrivacyConfig::default()
    })));
    let site = format!("red{}", tag());
    db.create_attack_log(attack(&site, "192.0.2.77")).await?;
    db.create_attack_logs(vec![attack(&site, "192.0.2.78")]).await?;
    db.create_security_event(event(&site, "192.0.2.79")).await?;
    let rows = sqlx::query(
        "SELECT host(client_ip) AS ip, path, query, detail, request_headers::text AS headers \
         FROM attack_logs WHERE host_code = $1",
    )
    .bind(&site)
    .fetch_all(&db.pool)
    .await?;
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert_eq!(row.try_get::<String, _>("ip")?, "192.0.2.0");
        let text = format!(
            "{} {} {} {}",
            row.try_get::<String, _>("path")?,
            row.try_get::<Option<String>, _>("query")?.unwrap_or_default(),
            row.try_get::<Option<String>, _>("detail")?.unwrap_or_default(),
            row.try_get::<Option<String>, _>("headers")?.unwrap_or_default(),
        );
        assert!(!text.contains("hunter2"), "{text}");
        assert!(text.contains(REDACTED) && text.contains("user=alice"), "{text}");
    }
    let event = sqlx::query("SELECT client_ip, path, detail FROM security_events WHERE host_code = $1")
        .bind(&site)
        .fetch_one(&db.pool)
        .await?;
    assert_eq!(event.try_get::<String, _>("client_ip")?, "192.0.2.0");
    assert_eq!(
        event.try_get::<String, _>("path")?,
        format!("/search?q=1&api_key={REDACTED}")
    );
    assert_eq!(
        event.try_get::<Option<String>, _>("detail")?.as_deref(),
        Some(format!("Authorization: {REDACTED}").as_str())
    );
    Ok(())
}
