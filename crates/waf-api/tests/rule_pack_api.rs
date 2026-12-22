//! B03: the rule pack admin API on its handlers. Install an uploaded pack,
//! read its diff, approve it, roll it back; refusals map to the right
//! status; without `[rule_packs] store_dir` only the list and the reload of
//! the `[owasp] rules_dir` pack work.
//!
//! No database: the audit rows these handlers write fail to a never-listening
//! pool and are logged, which is what a failed audit write does in service.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64};

use axum::Extension;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path as UrlPath, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use ed25519_dalek::{Signer as _, SigningKey};
use gateway::{HostRouter, ResponseCache, TunnelRegistry};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use waf_api::AppState;
use waf_api::auth::Claims;
use waf_api::rule_packs::{
    add_rule_pack_source, approve_rule_pack, get_rule_pack, list_rule_packs, reload_rule_pack, rollback_rule_pack,
    upload_rule_pack,
};
use waf_api::sites::SiteRuntime;
use waf_common::config::OwaspConfig;
use waf_common::rule_packs::RulePacksConfig;
use waf_engine::rule_pack::RulePackManager;
use waf_engine::rule_pack::archive::{PackFiles, write_tar};
use waf_engine::{PluginManager, WafEngine, WafEngineConfig};
use waf_storage::Database;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("prx-waf-b03-{tag}-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn rule(id: &str, needle: &str) -> String {
    format!(
        "rules:\n  - id: \"{id}\"\n    name: \"{id}\"\n    category: \"test\"\n    severity: critical\n    \
         paranoia: 1\n    field: path\n    operator: contains\n    value: \"{needle}\"\n    action: block\n"
    )
}

fn manifest(name: &str, files: &[(&str, &str)]) -> String {
    let mut text = format!(
        "name = \"{name}\"\nversion = \"1.0\"\nupstream = \"test\"\ndeclared = 1\nrequest_rules = 1\nresponse_rules = 0\n"
    );
    for (path, body) in files {
        let _ = write!(
            text,
            "\n[[files]]\npath = \"{path}\"\nsha256 = \"{}\"\n",
            hex::encode(Sha256::digest(body.as_bytes()))
        );
    }
    text
}

fn archive(name: &str, files: &[(&str, &str)], key: &SigningKey) -> Vec<u8> {
    let manifest = manifest(name, files);
    let mut all = PackFiles::new();
    for (path, body) in files {
        all.insert((*path).to_owned(), body.as_bytes().to_vec());
    }
    all.insert(
        "pack.toml.sig".to_owned(),
        hex::encode(key.sign(manifest.as_bytes()).to_bytes()).into_bytes(),
    );
    all.insert("pack.toml".to_owned(), manifest.into_bytes());
    write_tar(&all).unwrap()
}

fn state(base: &Path, store: Option<(&Path, &SigningKey)>) -> Arc<AppState> {
    std::fs::write(base.join("base.yaml"), rule("BASE-1", "/blocked-by-base")).unwrap();
    std::fs::write(base.join("pack.toml"), manifest("base", &[])).unwrap();
    let db = Arc::new(Database::connect_lazy_for_tests().unwrap());
    let engine = Arc::new(WafEngine::new(
        Arc::clone(&db),
        WafEngineConfig {
            owasp: OwaspConfig {
                rules_dir: Some(base.to_path_buf()),
                ..OwaspConfig::default()
            },
            ..WafEngineConfig::default()
        },
    ));
    if let Some((dir, key)) = store {
        let config = RulePacksConfig {
            store_dir: Some(dir.to_path_buf()),
            trusted_keys: vec![hex::encode(key.verifying_key().to_bytes())],
            ..RulePacksConfig::default()
        };
        engine.set_rule_pack_manager(Arc::new(RulePackManager::open(&config).unwrap().unwrap()));
    }
    let sites = Arc::new(SiteRuntime::new(Arc::new(HostRouter::new())));
    Arc::new(AppState {
        db,
        engine,
        router: Arc::clone(sites.router()),
        sites,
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

fn admin() -> Extension<Claims> {
    Extension(Claims {
        sub: uuid::Uuid::nil().to_string(),
        username: "admin".to_owned(),
        role: "admin".to_owned(),
        exp: i64::MAX,
        pwh: None,
    })
}

async fn answer(result: impl IntoResponse) -> (StatusCode, Value) {
    let response = result.into_response();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn install_diff_approve_and_rollback_through_the_api() {
    let (base, store) = (TempDir::new("api-base"), TempDir::new("api-store"));
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let state = state(&base.0, Some((&store.0, &key)));
    let body = rule("T-1", "/blocked-by-pack");
    let pack = archive("api-pack", &[("t.yaml", &body)], &key);

    let (status, staged) = answer(upload_rule_pack(State(Arc::clone(&state)), admin(), Bytes::from(pack)).await).await;
    assert_eq!(status, StatusCode::OK, "{staged}");
    let digest = staged["data"]["pack"]["digest"].as_str().unwrap().to_owned();
    assert_eq!(staged["data"]["diff"]["added"], json!(["T-1"]));
    assert_eq!(staged["data"]["diff"]["removed"], json!(["BASE-1"]));
    let hex = digest.trim_start_matches("sha256:").to_owned();

    // Both spellings of the digest name the pack.
    let (status, got) = answer(get_rule_pack(State(Arc::clone(&state)), UrlPath(hex.clone())).await).await;
    assert_eq!(status, StatusCode::OK, "{got}");
    assert_eq!(got["data"]["pack"]["state"], "pending", "waiting for approval: {got}");

    let (status, approved) =
        answer(approve_rule_pack(State(Arc::clone(&state)), admin(), UrlPath(digest.clone())).await).await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    assert_eq!(approved["data"]["active"], json!(digest));

    let (status, list) = answer(list_rule_packs(State(Arc::clone(&state))).await).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["data"]["enabled"], true);
    assert_eq!(list["data"]["active"]["digest"], json!(digest), "{list}");
    let actors: Vec<&str> = list["data"]["history"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["actor"].as_str())
        .collect();
    assert!(!actors.is_empty() && actors.iter().all(|a| *a == "admin"), "{list}");

    let (status, back) = answer(rollback_rule_pack(State(Arc::clone(&state)), admin()).await).await;
    assert_eq!(status, StatusCode::OK, "{back}");
    assert_eq!(back["data"]["active"], Value::Null, "the rules_dir pack again");
    let (status, _) = answer(rollback_rule_pack(State(Arc::clone(&state)), admin()).await).await;
    assert!(status.is_client_error(), "nothing left to roll back to: {status}");
}

#[tokio::test]
async fn refusals_map_to_client_errors() {
    let (base, store) = (TempDir::new("api-base"), TempDir::new("api-store"));
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let state = state(&base.0, Some((&store.0, &key)));

    let (status, body) =
        answer(upload_rule_pack(State(Arc::clone(&state)), admin(), Bytes::from_static(b"not a tar")).await).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    let stranger = SigningKey::generate(&mut rand::rngs::OsRng);
    let untrusted = archive("api-pack", &[("t.yaml", &rule("T-1", "/x"))], &stranger);
    let (status, body) =
        answer(upload_rule_pack(State(Arc::clone(&state)), admin(), Bytes::from(untrusted)).await).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");

    let (status, body) =
        answer(approve_rule_pack(State(Arc::clone(&state)), admin(), UrlPath("ab".repeat(32))).await).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    let plain = json!({ "name": "feed", "url": "http://rules.example.com/pack.tar" });
    let (status, body) = answer(
        add_rule_pack_source(
            State(Arc::clone(&state)),
            admin(),
            Json(serde_json::from_value(plain).unwrap()),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "plain http to a remote host: {body}");
    let https = json!({ "name": "feed", "url": "https://rules.example.com/pack.tar" });
    let (status, body) = answer(
        add_rule_pack_source(
            State(Arc::clone(&state)),
            admin(),
            Json(serde_json::from_value(https).unwrap()),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn without_a_store_only_list_and_reload_work() {
    let base = TempDir::new("api-base");
    let state = state(&base.0, None);
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let pack = archive("api-pack", &[("t.yaml", &rule("T-1", "/x"))], &key);
    let (status, body) = answer(upload_rule_pack(State(Arc::clone(&state)), admin(), Bytes::from(pack)).await).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");

    let (status, list) = answer(list_rule_packs(State(Arc::clone(&state))).await).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["data"]["enabled"], false);
    let before = list["data"]["active"]["digest"].clone();

    // A rule added to the rules_dir pack is picked up by a reload.
    std::fs::write(base.0.join("more.yaml"), rule("BASE-2", "/blocked-by-more")).unwrap();
    let (status, reloaded) = answer(reload_rule_pack(State(Arc::clone(&state)), admin()).await).await;
    assert_eq!(status, StatusCode::OK, "{reloaded}");
    assert_eq!(reloaded["data"]["request_rules"], 2, "{reloaded}");
    assert_ne!(reloaded["data"]["digest"], before);
}
