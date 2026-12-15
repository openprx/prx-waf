//! B01: a certificate uploaded through the admin API is served by the TLS
//! listeners at once, a later upload for the same name (a renewal) takes
//! over, and a deleted one stops being served — no restart in between.
//!
//! The handlers run against a real Postgres with the same certificate index
//! the daemon builds (`AppState::certs`); what the listeners would present for
//! a name is read from that index, the object rustls asks per handshake.
//!
//! ```text
//! DATABASE_URL=postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf \
//!   cargo test -p waf-api --test db_certificate_activation -- --ignored
//! ```

#![allow(clippy::indexing_slicing)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64};

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use gateway::cert_index::{CertReloader, CertSources, CertStore};
use gateway::{HostRouter, ResponseCache, TunnelRegistry};
use serde_json::Value;
use waf_api::AppState;
use waf_api::handlers::{delete_certificate, upload_certificate};
use waf_api::sites::SiteRuntime;
use waf_engine::{PluginManager, WafEngine, WafEngineConfig};
use waf_storage::Database;
use waf_storage::models::CreateCertificate;

type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| "postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf".to_owned())
}

async fn state() -> Fallible<Arc<AppState>> {
    let db = Arc::new(Database::connect(&database_url(), 4).await?);
    db.migrate().await?;
    let engine = Arc::new(WafEngine::new(Arc::clone(&db), WafEngineConfig::default()));
    let sites = Arc::new(SiteRuntime::new(Arc::new(HostRouter::new())));
    let certs = CertReloader::new(
        CertStore::new(),
        CertSources {
            proxy_files: (None, None),
            http3_files: (None, None),
            router: Some(Arc::clone(sites.router())),
            db: Some(Arc::clone(&db)),
        },
        30,
    );
    certs.reload_now().await;
    Ok(Arc::new(AppState {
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
        certs: Some(certs),
        governance: Arc::default(),
    }))
}

async fn answer(result: impl IntoResponse) -> Fallible<(StatusCode, Value)> {
    let response = result.into_response();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024).await?;
    Ok((status, serde_json::from_slice(&bytes)?))
}

/// A self-signed certificate for `name` valid until 1 January of `until`;
/// its PEM and its key.
fn mint(name: &str, until: i32) -> Fallible<(String, String)> {
    let key = rcgen::KeyPair::generate()?;
    let mut params = rcgen::CertificateParams::new(vec![name.to_owned()])?;
    params.not_before = rcgen::date_time_ymd(2025, 1, 1);
    params.not_after = rcgen::date_time_ymd(until, 1, 1);
    let cert = params.self_signed(&key)?;
    Ok((cert.pem(), key.serialize_pem()))
}

async fn upload(state: &Arc<AppState>, name: &str, cert: &str, key: &str) -> Fallible<Value> {
    let (status, body) = answer(
        upload_certificate(
            State(Arc::clone(state)),
            Json(CreateCertificate {
                host_code: "b01-test".to_owned(),
                domain: name.to_owned(),
                cert_pem: Some(cert.to_owned()),
                key_pem: Some(key.to_owned()),
                chain_pem: None,
                auto_renew: Some(false),
            }),
        )
        .await,
    )
    .await?;
    if status != StatusCode::OK {
        return Err(format!("upload answered {status}: {body}").into());
    }
    Ok(body)
}

/// The certificate row (its id) the listeners present for `name` right now.
fn presented(state: &AppState, name: &str) -> Option<String> {
    let index = state.certs.as_ref()?.store().snapshot();
    let cert = index.select(Some(name))?;
    // A name nothing covers falls back to the default, which here is some
    // other row of the shared table, not one this test uploaded.
    cert.covers
        .iter()
        .any(|c| c == name)
        .then(|| cert.id.strip_prefix("store:").map(str::to_owned))
        .flatten()
}

fn id_of(body: &Value) -> Fallible<String> {
    Ok(body["data"]["id"].as_str().ok_or("no id in the answer")?.to_owned())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs Postgres (DATABASE_URL)"]
async fn uploads_renewals_and_deletes_are_served_without_a_restart() -> Fallible<()> {
    // The binary installs this at startup; the certificate checks need it.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let state = state().await?;
    let tag = uuid::Uuid::new_v4().simple().to_string();
    let name = format!("b01-{}.test", tag.get(..12).unwrap_or_default());

    assert_eq!(presented(&state, &name), None, "nothing serves the name yet");

    // An upload is served at once, and the answer says so.
    let (cert, key) = mint(&name, 2030)?;
    let body = upload(&state, &name, &cert, &key).await?;
    let activation = &body["data"]["activation"];
    assert_eq!(activation["served"], true, "{body}");
    assert_eq!(activation["names"][0], name.as_str(), "{body}");
    let first = id_of(&body)?;
    assert_eq!(presented(&state, &name), Some(first.clone()));

    // A renewal (same name, later expiry) takes over at once.
    let (cert, key) = mint(&name, 2031)?;
    let body = upload(&state, &name, &cert, &key).await?;
    assert_eq!(body["data"]["activation"]["served"], true, "{body}");
    let renewed = id_of(&body)?;
    assert_eq!(presented(&state, &name), Some(renewed.clone()), "the renewal is served");

    // Re-uploading the older one does not take the name back: it is stored and
    // loaded, and the answer says why it is not served.
    let (cert, key) = mint(&name, 2029)?;
    let body = upload(&state, &name, &cert, &key).await?;
    let activation = &body["data"]["activation"];
    assert_eq!(activation["served"], false, "{body}");
    assert!(
        activation["reason"]
            .as_str()
            .is_some_and(|r| r.contains("expires later")),
        "{body}"
    );
    let older = id_of(&body)?;
    assert_eq!(presented(&state, &name), Some(renewed.clone()));

    // Each delete hands the name to the next best row at once; after the
    // last, nothing serves it.
    for (id, then) in [
        (renewed, Some(first.clone())),
        (first, Some(older.clone())),
        (older, None),
    ] {
        let (status, body) = answer(delete_certificate(State(Arc::clone(&state)), Path(id.parse()?)).await).await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(presented(&state, &name), then, "after deleting {id}");
    }
    Ok(())
}
