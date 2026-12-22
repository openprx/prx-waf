//! B59: a host's `defense_config` is read and written field by field.
//!
//! - A stored `defense_json` with one field that cannot be read keeps every
//!   other field; the bad field takes its default and is reported at ERROR
//!   by name, never by value. Before, one bad field replaced the whole config
//!   with the default, switching every toggle of the host back on.
//! - The admin API refuses a host create or update that sets a field to a
//!   value the runtime could not use, with 400 naming the field, before the
//!   database is touched.
//!
//! The handler tests run the real `create_host` / `update_host` behind an
//! axum router on a database that never connects: a request that reached
//! the database would fail with 500, so a 400 also shows nothing was read or
//! written. `a_refused_update_leaves_the_stored_config_unchanged` runs the
//! same requests against a live Postgres (`--ignored`, `DATABASE_URL`).

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::{post, put};
use chrono::Utc;
use gateway::{HostRouter, ResponseCache, TunnelRegistry};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use waf_api::AppState;
use waf_api::handlers::{create_host, host_runtime_config, update_host};
use waf_common::DefenseConfig;
use waf_engine::{PluginManager, WafEngine, WafEngineConfig};
use waf_storage::Database;
use waf_storage::models::Host;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Log lines written while a test runs, for the assertions on what is and
/// is not reported.
#[derive(Clone, Default)]
struct CapturedLogs(Arc<parking_lot::Mutex<Vec<u8>>>);

impl CapturedLogs {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock()).into_owned()
    }

    fn clear(&self) {
        self.0.lock().clear();
    }
}

impl std::io::Write for CapturedLogs {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedLogs {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// `f`'s result and the ERROR lines it logged.
fn logged<R>(f: impl FnOnce() -> R) -> (R, String) {
    let logs = CapturedLogs::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(logs.clone())
        .with_max_level(tracing::Level::ERROR)
        .with_ansi(false)
        .finish();
    let result = tracing::subscriber::with_default(subscriber, f);
    (result, logs.text())
}

/// WARN and above logged on this thread until the guard drops: the
/// handlers of a `#[tokio::test]` run on its one thread.
fn capture_warnings() -> (tracing::subscriber::DefaultGuard, CapturedLogs) {
    let logs = CapturedLogs::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(logs.clone())
        .with_max_level(tracing::Level::WARN)
        .with_ansi(false)
        .finish();
    (tracing::subscriber::set_default(subscriber), logs)
}

/// A persisted host row carrying `defense_json`.
fn stored_host(defense_json: Option<Value>) -> Host {
    Host {
        id: Uuid::new_v4(),
        code: "h-defense".to_owned(),
        host: "example.com".to_owned(),
        port: 80,
        ssl: false,
        guard_status: true,
        remote_host: "127.0.0.1".to_owned(),
        remote_port: 8080,
        remote_ip: None,
        cert_file: None,
        key_file: None,
        remarks: None,
        start_status: true,
        exclude_url_log: None,
        is_enable_load_balance: false,
        load_balance_stage: 0,
        defense_json,
        log_only_mode: false,
        created_at: Utc::now(),
        updated_at: Utc::now(),
        rate_limit_json: None,
        challenge_json: None,
        version: 1,
        normalized_host: "example.com".to_owned(),
        conflict_group_id: None,
        tenant_id: waf_common::operations::DEFAULT_TENANT_ID,
    }
}

/// A stored config with `sqli` and `xss` off, paranoia 3, a CC rate and a
/// media-type list, so a reset to the default would show in every kind of
/// field.
fn stored_defense() -> Value {
    json!({
        "bot": true, "sqli": false, "xss": false, "scan": true, "rce": true,
        "sensitive": true, "dir_traversal": true, "owasp_set": true,
        "cc_rps": 7.5, "owasp_paranoia": 3,
        "allowed_request_content_types": ["application/json", "image/png"],
    })
}

/// `stored_defense` with `field` set to `value`.
fn stored_defense_with(field: &str, value: Value) -> Value {
    let mut defense = stored_defense();
    if let Value::Object(fields) = &mut defense {
        fields.insert(field.to_owned(), value);
    }
    defense
}

/// The fields `stored_defense` sets, as read.
fn assert_kept(config: &DefenseConfig, but: &str) {
    assert!(!config.sqli, "sqli kept ({but})");
    assert!(!config.xss || but == "xss", "xss kept ({but})");
    assert!(config.owasp_set, "owasp_set kept ({but})");
    assert_eq!(
        config.owasp_paranoia,
        if but == "owasp_paranoia" { 1 } else { 3 },
        "{but}"
    );
    if but == "cc_rps" {
        assert!((config.cc_rps - 100.0).abs() < f64::EPSILON, "{but}");
    } else {
        assert!((config.cc_rps - 7.5).abs() < f64::EPSILON, "cc_rps kept ({but})");
    }
    let types = config.allowed_request_content_types.as_deref();
    if but == "allowed_request_content_types" {
        assert_eq!(types, None, "{but}");
    } else {
        assert_eq!(
            types,
            Some(&["application/json".to_owned(), "image/png".to_owned()][..]),
            "types kept ({but})"
        );
    }
}

/// A stored row with one field that cannot be read keeps every other field;
/// the bad one takes its default and is named at ERROR, its value never
/// written to the log.
#[test]
fn a_stored_config_with_one_bad_field_keeps_the_others() {
    let (whole, log) = logged(|| host_runtime_config(&stored_host(Some(stored_defense())), &[]));
    assert_kept(&whole.defense_config, "-");
    assert!(log.is_empty(), "a readable row logs nothing: {log}");

    for (field, bad) in [
        ("xss", json!("SECRET-no")),
        ("owasp_paranoia", json!(-1)),
        ("owasp_paranoia", json!("SECRET-3")),
        ("cc_rps", json!({"SECRET": 1})),
        ("allowed_request_content_types", json!("SECRET/x")),
    ] {
        let row = stored_defense_with(field, bad);
        let (config, log) = logged(|| host_runtime_config(&stored_host(Some(row)), &[]));
        assert_kept(&config.defense_config, field);
        assert!(log.contains("ERROR"), "{field}: {log}");
        assert!(log.contains(field), "{field} is named: {log}");
        assert!(log.contains("h-defense"), "{field}: the host is named: {log}");
        assert!(!log.contains("SECRET"), "{field}: the value is not logged: {log}");
    }
}

/// A row missing a field reads that field as its default and keeps the
/// rest: `{"sqli": false}` is a host with `sqli` off, not a reset.
#[test]
fn a_stored_config_missing_fields_keeps_the_fields_it_has() {
    let (config, _) =
        logged(|| host_runtime_config(&stored_host(Some(json!({"sqli": false, "owasp_paranoia": 2}))), &[]));
    let config = config.defense_config;
    assert!(!config.sqli);
    assert_eq!(config.owasp_paranoia, 2);
    assert!(
        config.xss && config.rce && config.owasp_set,
        "the missing toggles are on"
    );

    let (none, log) = logged(|| host_runtime_config(&stored_host(None), &[]));
    assert!(none.defense_config.sqli && log.is_empty());
    let (null, log) = logged(|| host_runtime_config(&stored_host(Some(Value::Null)), &[]));
    assert!(null.defense_config.sqli && log.is_empty(), "{log}");
    let (array, log) = logged(|| host_runtime_config(&stored_host(Some(json!(["SECRET"]))), &[]));
    assert!(array.defense_config.sqli, "not an object: the defaults");
    assert!(log.contains("not a JSON object") && !log.contains("SECRET"), "{log}");
}

/// Application state over `db`, with nothing else configured.
fn state(db: Arc<Database>) -> Arc<AppState> {
    let engine = Arc::new(WafEngine::new(Arc::clone(&db), WafEngineConfig::default()));
    let router = Arc::new(HostRouter::new());
    Arc::new(AppState {
        db,
        engine,
        sites: Arc::new(waf_api::sites::SiteRuntime::new(Arc::clone(&router))),
        router,
        request_counter: Arc::new(AtomicU64::new(0)),
        blocked_counter: Arc::new(AtomicU64::new(0)),
        ws_connections: Arc::new(AtomicU32::new(0)),
        jwt_secret: String::new(),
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
    })
}

/// The two host write routes, unauthenticated, over `state`.
fn app(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/hosts", post(create_host))
        .route("/api/hosts/{id}", put(update_host))
        .with_state(state)
}

/// Send `body` to `uri` with `method`; the status and the response body.
async fn send(
    app: &Router,
    method: &str,
    uri: &str,
    body: &Value,
) -> Result<(StatusCode, String), Box<dyn std::error::Error>> {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(body)?))?;
    let response = app.clone().oneshot(request).await?;
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024).await?;
    Ok((status, String::from_utf8_lossy(&bytes).into_owned()))
}

/// A host create request carrying `defense`.
fn create_body(defense: &Value) -> Value {
    json!({
        "host": "b59.example.com", "port": 8080, "ssl": false, "guard_status": true,
        "remote_host": "127.0.0.1", "remote_port": 9090, "start_status": true,
        "log_only_mode": false, "defense_config": defense,
    })
}

/// Every write that sets a `defense_config` field to a value the runtime
/// could not use, with the field the refusal must name.
fn invalid_writes() -> Vec<(Value, &'static str)> {
    let with = stored_defense_with;
    vec![
        (with("sqli", json!("SECRET-no")), "defense_config.sqli"),
        (with("owasp_set", Value::Null), "defense_config.owasp_set"),
        (with("owasp_paranoia", json!(300)), "defense_config.owasp_paranoia"),
        (with("cc_burst", json!(-1)), "defense_config.cc_burst"),
        (with("cc_rps", json!("SECRET-fast")), "defense_config.cc_rps"),
        (
            with("allowed_request_content_types", json!("SECRET/x")),
            "defense_config.allowed_request_content_types",
        ),
        (
            with("allowed_request_content_types", json!(["application/json", 5])),
            "defense_config.allowed_request_content_types",
        ),
        (
            with(
                "allowed_request_content_types",
                json!(["application/json", "SECRET/PNG"]),
            ),
            "defense_config.allowed_request_content_types: entry 1 is not lowercase",
        ),
        (
            with("allowed_request_content_types", json!([])),
            "defense_config.allowed_request_content_types: must name at least one entry",
        ),
        (
            with("allowed_request_content_types", json!(["text/plain; charset=utf-8"])),
            "defense_config.allowed_request_content_types: entry 0 is not type/subtype",
        ),
        (
            with("max_data_body_bytes", json!("SECRET-lots")),
            "defense_config.max_data_body_bytes",
        ),
        (
            with("max_data_body_bytes", json!(65_535)),
            "defense_config.max_data_body_bytes: must be 0 (no limit) or at least 65536",
        ),
        (
            with("max_data_body_bytes", json!(1.5)),
            "defense_config.max_data_body_bytes: must be 0 (no limit) or at least 65536",
        ),
        (
            with("over_data_limit", json!("SECRET-block")),
            "defense_config.over_data_limit: must be refuse or allow",
        ),
        (
            with("over_data_limit", json!(["refuse"])),
            "defense_config.over_data_limit: must be refuse or allow",
        ),
        (json!("SECRET"), "defense_config must be a JSON object"),
    ]
}

/// The admin API refuses a create or an update with an invalid
/// `defense_config` field: 400, the field named, the value not echoed, and
/// nothing read from or written to the database.
#[tokio::test]
async fn an_invalid_field_is_refused_with_400_naming_it() -> TestResult {
    let app = app(state(Arc::new(Database::connect_lazy_for_tests()?)));
    let update = format!("/api/hosts/{}", Uuid::new_v4());
    for (defense, named) in invalid_writes() {
        let (status, body) = send(&app, "POST", "/api/hosts", &create_body(&defense)).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "create {named}: {body}");
        assert!(body.contains(named), "create names {named}: {body}");
        assert!(!body.contains("SECRET"), "create does not echo the value: {body}");

        let (status, body) = send(&app, "PUT", &update, &json!({ "defense_config": defense })).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "update {named}: {body}");
        assert!(body.contains(named), "update names {named}: {body}");
        assert!(!body.contains("SECRET"), "update does not echo the value: {body}");
    }
    Ok(())
}

/// A valid `defense_config`, a `null` media-type list (the global list),
/// valid body overrides (B58) and a write without `defense_config` pass the
/// check and go on to the database, which here is unreachable: 500, not 400.
#[tokio::test]
async fn a_valid_defense_config_passes_the_check() -> TestResult {
    let app = app(state(Arc::new(Database::connect_lazy_for_tests()?)));
    let update = format!("/api/hosts/{}", Uuid::new_v4());
    let global = stored_defense_with("allowed_request_content_types", Value::Null);
    let open = stored_defense_with("allowed_request_content_types", json!(["*/*"]));
    let mut body_overrides = Vec::new();
    for (field, value) in [
        ("max_data_body_bytes", json!(0)),
        ("max_data_body_bytes", json!(65_536)),
        ("max_data_body_bytes", Value::Null),
        ("over_data_limit", json!("refuse")),
        ("over_data_limit", json!("allow")),
        ("over_data_limit", Value::Null),
    ] {
        body_overrides.push(json!({ "defense_config": stored_defense_with(field, value) }));
    }
    for body in [
        json!({ "defense_config": stored_defense() }),
        json!({ "defense_config": global }),
        json!({ "defense_config": open }),
        json!({ "defense_config": every_field() }),
        json!({ "defense_config": null }),
        json!({ "remarks": "no defense_config" }),
    ]
    .into_iter()
    .chain(body_overrides)
    {
        let (status, response) = send(&app, "PUT", &update, &body).await?;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}: {response}");
    }
    let (status, response) = send(&app, "POST", "/api/hosts", &create_body(&stored_defense())).await?;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{response}");
    Ok(())
}

/// A `DefenseConfig` that sets every field, the per-host overrides
/// included. The struct literal names every field, so a new field does not
/// compile here until it is added.
fn every_field() -> DefenseConfig {
    DefenseConfig {
        bot: true,
        sqli: true,
        xss: true,
        scan: true,
        rce: true,
        sensitive: true,
        dir_traversal: true,
        owasp_set: true,
        cc: true,
        cc_rps: 100.0,
        cc_burst: 200,
        cc_ban_threshold: 10,
        cc_ban_duration_secs: 300,
        owasp_paranoia: 1,
        max_data_body_bytes: Some(2_097_152),
        over_data_limit: Some("allow".to_owned()),
        allowed_request_content_types: Some(vec!["application/json".to_owned()]),
    }
}

/// Every per-host override (a field that `DefenseConfig::default()` leaves
/// unset and that is read leniently) is checked strictly on a write: a value
/// of the wrong type is refused, not stored and read back as absent. A new
/// field must be added to [`every_field`], and, if it is an override, to the
/// API check.
#[tokio::test]
async fn every_host_override_is_checked() -> TestResult {
    let Value::Object(every) = serde_json::to_value(every_field())? else {
        return Err("not an object".into());
    };
    let Value::Object(defaults) = serde_json::to_value(DefenseConfig::default())? else {
        return Err("not an object".into());
    };
    let mut overrides: Vec<&String> = every.keys().filter(|key| !defaults.contains_key(*key)).collect();
    overrides.sort();
    assert_eq!(
        overrides,
        [
            "allowed_request_content_types",
            "max_data_body_bytes",
            "over_data_limit"
        ]
    );

    let app = app(state(Arc::new(Database::connect_lazy_for_tests()?)));
    let update = format!("/api/hosts/{}", Uuid::new_v4());
    for field in overrides {
        for wrong in [json!(true), json!({"a": 1}), json!(-1)] {
            let defense = stored_defense_with(field, wrong.clone());
            let (status, body) = send(&app, "PUT", &update, &json!({ "defense_config": defense })).await?;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{field} = {wrong}: {body}");
            assert!(body.contains(&format!("defense_config.{field}")), "{body}");
        }
    }
    Ok(())
}

/// Keys `DefenseConfig` does not know are ignored on a stored row and on an
/// admin API write, as before, and named at WARN, never with their value.
/// The WARN is throttled per source: a second one straight after is held
/// back. Every known field, the per-host overrides included, is not
/// reported. This is the only test in this file that uses an unknown key,
/// so both throttles start fresh here.
#[tokio::test]
async fn unknown_keys_are_ignored_and_named_at_warn() -> TestResult {
    const UNKNOWN: &str = "does not know";
    let (_guard, logs) = capture_warnings();

    let every = serde_json::to_value(every_field())?;
    let config = host_runtime_config(&stored_host(Some(every)), &[]);
    assert_eq!(config.defense_config.cc_rps, every_field().cc_rps);
    assert!(!logs.text().contains(UNKNOWN), "every field is known: {}", logs.text());

    let mut row = stored_defense_with("from_a_newer_node", json!("SECRET-1"));
    if let Value::Object(fields) = &mut row {
        fields.insert("x-vendor-flag".to_owned(), json!({"SECRET": 2}));
    }
    let config = host_runtime_config(&stored_host(Some(row.clone())), &[]);
    assert_kept(&config.defense_config, "-");
    let log = logs.text();
    assert!(log.contains("WARN") && log.contains(UNKNOWN), "{log}");
    assert!(log.contains("a stored host row") && log.contains("h-defense"), "{log}");
    assert!(
        log.contains("from_a_newer_node") && log.contains("x-vendor-flag"),
        "{log}"
    );
    assert!(!log.contains("SECRET"), "no value is logged: {log}");
    let config = host_runtime_config(&stored_host(Some(row.clone())), &[]);
    assert_kept(&config.defense_config, "-");
    assert_eq!(logs.text().matches(UNKNOWN).count(), 1, "held back: {}", logs.text());

    logs.clear();
    let app = app(state(Arc::new(Database::connect_lazy_for_tests()?)));
    let update = format!("/api/hosts/{}", Uuid::new_v4());
    for attempt in 1..=2 {
        let (status, body) = send(&app, "PUT", &update, &json!({ "defense_config": row })).await?;
        // Past the check, on to the database, which is unreachable here.
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "attempt {attempt}: {body}");
    }
    let log = logs.text();
    assert_eq!(log.matches(UNKNOWN).count(), 1, "the second is held back: {log}");
    assert!(log.contains("an admin API host write"), "{log}");
    assert!(
        log.contains("from_a_newer_node") && log.contains("x-vendor-flag"),
        "{log}"
    );
    assert!(!log.contains("SECRET"), "no value is logged: {log}");
    Ok(())
}

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| "postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf".to_owned())
}

/// Against a live Postgres: a host created with a `defense_config`, then
/// every invalid update of the list above refused with 400, leaves the
/// stored `defense_json` exactly as it was created.
#[tokio::test]
#[ignore = "requires live Postgres; run with DATABASE_URL and --ignored"]
async fn a_refused_update_leaves_the_stored_config_unchanged() -> TestResult {
    let db = Arc::new(Database::connect(&database_url(), 2).await?);
    db.migrate().await?;
    let app = app(state(Arc::clone(&db)));

    let (status, body) = send(&app, "POST", "/api/hosts", &create_body(&stored_defense())).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let created: Value = serde_json::from_str(&body)?;
    let id: Uuid = created
        .pointer("/data/id")
        .and_then(Value::as_str)
        .ok_or("no id")?
        .parse()?;
    let before = db.get_host(id).await?.ok_or("created host missing")?;
    assert_kept(&host_runtime_config(&before, &[]).defense_config, "-");

    let uri = format!("/api/hosts/{id}");
    for (defense, named) in invalid_writes() {
        let (status, body) = send(&app, "PUT", &uri, &json!({ "defense_config": defense })).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{named}: {body}");
    }
    let after = db.get_host(id).await?.ok_or("host missing")?;
    assert_eq!(
        after.defense_json, before.defense_json,
        "the stored config is unchanged"
    );
    assert_eq!(after.updated_at, before.updated_at, "the row was not written");

    let narrower = stored_defense_with("allowed_request_content_types", json!(["application/json"]));
    let (status, body) = send(&app, "PUT", &uri, &json!({ "defense_config": narrower })).await?;
    assert_eq!(status, StatusCode::OK, "a valid update is stored: {body}");
    let updated = db.get_host(id).await?.ok_or("host missing")?;
    assert_eq!(
        host_runtime_config(&updated, &[])
            .defense_config
            .allowed_request_content_types,
        Some(vec!["application/json".to_owned()])
    );

    db.delete_host(id).await?;
    Ok(())
}
