//! C01 against a real Postgres: site scoping of a team member over reads,
//! by-id writes and the audit trail; revocation by deactivation; two-person
//! approval (request, self-approval refused, approve and run, reject,
//! single use); OIDC sign-in against an in-process provider with a key made
//! at test time (PKCE, signature, issuer, audience, nonce, state, claim
//! mapping to a team role). The provider signs with Ed25519; the RSA and
//! ECDSA key paths are the same `jsonwebtoken` code behind `from_jwk`.
//!
//! ```text
//! DATABASE_URL=postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf \
//!   cargo test -p waf-api --test db_access_control -- --ignored --test-threads=1
//! ```

#![allow(clippy::indexing_slicing)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64};

use axum::body::Body;
use axum::extract::{ConnectInfo, State as AxumState};
use axum::http::{Request, StatusCode};
use axum::routing::{get, post};
use gateway::{HostRouter, ResponseCache, TunnelRegistry};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use waf_api::AppState;
use waf_api::auth::generate_access_token;
use waf_api::oidc::{OidcClient, pkce_challenge};
use waf_api::server::build_router;
use waf_api::sites::SiteRuntime;
use waf_api::state::Governance;
use waf_common::access_config::{ApprovalsConfig, OidcConfig, OidcTeamMapping};
use waf_engine::{PluginManager, WafEngine, WafEngineConfig};
use waf_storage::Database;
use waf_storage::models::{AuditLogQuery, CreateAdminUser};

type Fallible<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const SECRET: &str = "a-c01-access-control-test-secret-long-enough-0123456789";

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| "postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf".to_owned())
}

async fn state(governance: Governance) -> Fallible<Arc<AppState>> {
    let db = Arc::new(Database::connect(&database_url(), 4).await?);
    db.migrate().await?;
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

/// A local account with `role`; its id and a token.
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
    let token = generate_access_token(user.id, name, role, SECRET)?;
    Ok((user.id, token))
}

async fn call(
    state: &Arc<AppState>,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> Fallible<(StatusCode, Value)> {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json");
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let mut req = builder.body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))?;
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 41_000))));
    let response = build_router(Arc::clone(state)).oneshot(req).await?;
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024).await?;
    Ok((status, serde_json::from_slice(&bytes).unwrap_or(Value::Null)))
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
async fn a_team_member_sees_and_changes_only_its_sites() -> Fallible<()> {
    let state = state(Governance::default()).await?;
    let t = tag();
    let (shop, blog) = (format!("shop{t}"), format!("blog{t}"));
    let (_, admin) = account(&state, &format!("admin{t}"), "admin").await?;
    let alice_name = format!("alice{t}");
    let (alice_id, alice) = account(&state, &alice_name, "member").await?;
    let team = state.db.create_team(&format!("team{t}"), None).await?;
    state.db.add_team_site(team.id, &shop).await?;
    state
        .db
        .upsert_team_member(team.id, alice_id, "operator", "local")
        .await?;

    // The administrator makes one rule on each site.
    let mut ids = Vec::new();
    for (site, cidr) in [(&shop, "192.0.2.1"), (&blog, "192.0.2.2")] {
        let (status, body) = call(
            &state,
            "POST",
            "/api/allow-ips",
            Some(&admin),
            Some(json!({ "host_code": site, "ip_cidr": cidr })),
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        ids.push(body["data"]["id"].as_str().ok_or("id")?.to_owned());
    }

    // Reads: the unfiltered list holds the shop row only; asking for the
    // blog is refused.
    let (status, body) = call(&state, "GET", "/api/allow-ips", Some(&alice), None).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows = body["data"].as_array().ok_or("rows")?;
    assert!(rows.iter().all(|r| r["host_code"] == shop.as_str()), "{body}");
    assert!(rows.iter().any(|r| r["id"] == ids[0].as_str()));
    let (status, _) = call(
        &state,
        "GET",
        &format!("/api/allow-ips?host_code={blog}"),
        Some(&alice),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Writes: by body and by id, on the other site refused; on its own
    // site allowed.
    let (status, _) = call(
        &state,
        "POST",
        "/api/allow-ips",
        Some(&alice),
        Some(json!({ "host_code": blog, "ip_cidr": "192.0.2.3" })),
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(
        &state,
        "DELETE",
        &format!("/api/allow-ips/{}", ids[1]),
        Some(&alice),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN, "the blog row stays");
    let (status, _) = call(
        &state,
        "DELETE",
        &format!("/api/allow-ips/{}", Uuid::new_v4()),
        Some(&alice),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN, "an unknown id tells a member nothing");
    let (status, body) = call(
        &state,
        "DELETE",
        &format!("/api/allow-ips/{}", ids[0]),
        Some(&alice),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    // An operator changes no site configuration and reads no audit trail.
    let (status, _) = call(&state, "GET", "/api/audit-log", Some(&alice), None).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(&state, "GET", "/api/users", Some(&alice), None).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(&state, "GET", "/api/storage/export?type=audit_log", Some(&alice), None).await?;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "the audit trail is exported under the right to read it"
    );

    // The audit rows carry the site, refusals included.
    let rows = audit_rows(&state, &alice_name).await?;
    assert!(
        rows.iter()
            .any(|r| r.host_code.as_deref() == Some(shop.as_str()) && r.action.starts_with("DELETE /api/allow-ips"))
    );
    assert!(rows.iter().any(
        |r| r.host_code.as_deref() == Some(blog.as_str()) && r.detail.as_ref().is_some_and(|d| d["status"] == 403)
    ));

    // As site admin of the team it reads the audit trail of its site only.
    state
        .db
        .upsert_team_member(team.id, alice_id, "site_admin", "local")
        .await?;
    let (status, body) = call(&state, "GET", "/api/audit-log?page_size=200", Some(&alice), None).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let entries = body["entries"].as_array().ok_or("entries")?;
    assert_ne!(entries.len(), 0);
    assert!(entries.iter().all(|e| e["host_code"] == shop.as_str()), "{body}");
    // So is its export.
    // An explicit window: the database's clock may run ahead of this one.
    let now = chrono::Utc::now();
    let window = format!(
        "from={}&to={}",
        (now - chrono::Duration::hours(1)).format("%Y-%m-%dT%H:%M:%SZ"),
        (now + chrono::Duration::hours(1)).format("%Y-%m-%dT%H:%M:%SZ")
    );
    let mut req = Request::builder()
        .uri(format!("/api/storage/export?type=audit_log&limit=1000&{window}"))
        .header("authorization", format!("Bearer {alice}"))
        .body(Body::empty())?;
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 41_000))));
    let response = build_router(Arc::clone(&state)).oneshot(req).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024 * 1024).await?;
    let lines: Vec<Value> = String::from_utf8(bytes.to_vec())?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_ne!(lines.len(), 0);
    assert!(
        lines.iter().all(|l| l["labels"]["host_code"] == shop.as_str()),
        "{lines:?}"
    );

    // What the caller may do, for the UI.
    let (status, me) = call(&state, "GET", "/api/auth/me", Some(&alice), None).await?;
    assert_eq!(status, StatusCode::OK, "{me}");
    assert_eq!(me["data"]["sites"][&shop], "site_admin");
    assert_eq!(me["data"]["permissions"]["system_admin"], false);
    assert_eq!(me["data"]["permissions"]["site_delete"], json!([shop]));

    // Deactivation ends the session at once.
    state.db.update_admin_user(alice_id, None, None, Some(false)).await?;
    let (status, _) = call(&state, "GET", "/api/allow-ips", Some(&alice), None).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    Ok(())
}

#[tokio::test]
#[ignore = "needs Postgres: DATABASE_URL"]
async fn high_risk_changes_need_a_second_person() -> Fallible<()> {
    let state = state(Governance {
        approvals: ApprovalsConfig {
            enabled: true,
            actions: vec!["user.update".into(), "team.sites".into()],
            ttl_hours: 1,
        },
        ..Governance::default()
    })
    .await?;
    let t = tag();
    let admin_name = format!("adm{t}");
    let (_, admin) = account(&state, &admin_name, "admin").await?;
    let carol_name = format!("carol{t}");
    let (_, carol) = account(&state, &carol_name, "admin").await?;
    let (bob_id, _) = account(&state, &format!("bob{t}"), "member").await?;
    let (_, viewer) = account(&state, &format!("view{t}"), "viewer").await?;

    // The request is held, not applied.
    let path = format!("/api/users/{bob_id}");
    let (status, body) = call(&state, "PUT", &path, Some(&admin), Some(json!({ "role": "viewer" }))).await?;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["approval_required"], true);
    let id = body["data"]["id"].as_str().ok_or("approval id")?.to_owned();
    assert_eq!(
        state.db.get_admin_user_by_id(bob_id).await?.ok_or("bob")?.role,
        "member"
    );

    // Not by the requester, not by an account without the right.
    let (status, _) = call(
        &state,
        "POST",
        &format!("/api/approvals/{id}/approve"),
        Some(&admin),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(
        &state,
        "POST",
        &format!("/api/approvals/{id}/approve"),
        Some(&viewer),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // The viewer does not even see it.
    let (_, list) = call(&state, "GET", "/api/approvals", Some(&viewer), None).await?;
    assert!(
        !list["data"]
            .as_array()
            .ok_or("list")?
            .iter()
            .any(|a| a["id"] == id.as_str())
    );
    let (_, list) = call(&state, "GET", "/api/approvals?status=pending", Some(&carol), None).await?;
    let mine = list["data"]
        .as_array()
        .ok_or("list")?
        .iter()
        .find(|a| a["id"] == id.as_str())
        .cloned();
    assert_eq!(mine.ok_or("listed")?["may_decide"], true);

    // A second administrator approves; it runs as the requester.
    let (status, body) = call(
        &state,
        "POST",
        &format!("/api/approvals/{id}/approve"),
        Some(&carol),
        Some(json!({ "note": "ok" })),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["status"], "executed", "{body}");
    assert_eq!(body["result_status"], 200);
    assert_eq!(
        state.db.get_admin_user_by_id(bob_id).await?.ok_or("bob")?.role,
        "viewer"
    );

    // It ran once: the same request with its approval is refused.
    let mut req = Request::builder()
        .method("PUT")
        .uri(&path)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {admin}"))
        .header("x-prx-approval", &id)
        .body(Body::from(json!({ "role": "viewer" }).to_string()))?;
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 41_000))));
    let status = build_router(Arc::clone(&state)).oneshot(req).await?.status();
    assert_eq!(status, StatusCode::CONFLICT);

    // Every step is in the audit trail.
    let admin_rows = audit_rows(&state, &admin_name).await?;
    for action in ["approval.request", "approval.execute"] {
        assert!(admin_rows.iter().any(|r| r.action == action), "{action}");
    }
    assert!(
        admin_rows
            .iter()
            .any(|r| r.action == "PUT /api/users/{id}" && r.detail.as_ref().is_some_and(|d| d["status"] == 200))
    );
    assert!(
        audit_rows(&state, &carol_name)
            .await?
            .iter()
            .any(|r| r.action == "approval.approve")
    );

    // Rejected: nothing changes. Cancelled by its requester: same.
    let team = state.db.create_team(&format!("team{t}"), None).await?;
    let site_path = format!("/api/teams/{}/sites/site{t}", team.id);
    let (status, body) = call(&state, "PUT", &site_path, Some(&admin), None).await?;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let rejected = body["data"]["id"].as_str().ok_or("id")?.to_owned();
    let (status, body) = call(
        &state,
        "POST",
        &format!("/api/approvals/{rejected}/reject"),
        Some(&carol),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["status"], "rejected");
    assert!(!state.db.list_team_sites().await?.iter().any(|s| s.team_id == team.id));
    let (_, body) = call(&state, "PUT", &site_path, Some(&admin), None).await?;
    let cancelled = body["data"]["id"].as_str().ok_or("id")?.to_owned();
    let (status, _) = call(
        &state,
        "POST",
        &format!("/api/approvals/{cancelled}/cancel"),
        Some(&carol),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::CONFLICT, "only the requester cancels");
    let (status, body) = call(
        &state,
        "POST",
        &format!("/api/approvals/{cancelled}/cancel"),
        Some(&admin),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = call(
        &state,
        "POST",
        &format!("/api/approvals/{cancelled}/approve"),
        Some(&carol),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::CONFLICT);
    Ok(())
}

// ─── OIDC ────────────────────────────────────────────────────────────────────

/// What the in-process provider signs, decided per test step.
struct Provider {
    issuer: String,
    key: EncodingKey,
    other_key: EncodingKey,
    nonce: parking_lot::Mutex<String>,
    challenge: parking_lot::Mutex<String>,
    subject: String,
    groups: parking_lot::Mutex<Vec<String>>,
}

fn b64(bytes: &[u8]) -> String {
    data_encoding::BASE64URL_NOPAD.encode(bytes)
}

async fn discovery(AxumState(p): AxumState<Arc<Provider>>) -> axum::Json<Value> {
    axum::Json(json!({
        "issuer": p.issuer,
        "authorization_endpoint": format!("{}/authorize", p.issuer),
        "token_endpoint": format!("{}/token", p.issuer),
        "jwks_uri": format!("{}/jwks", p.issuer),
    }))
}

/// The token endpoint. The code says which token to answer with: `good`,
/// `bad-nonce`, `bad-aud`, `bad-key`, `bad-iss`.
async fn token(AxumState(p): AxumState<Arc<Provider>>, body: String) -> (StatusCode, axum::Json<Value>) {
    let form: std::collections::HashMap<String, String> =
        url::form_urlencoded::parse(body.as_bytes()).into_owned().collect();
    let verifier = form.get("code_verifier").cloned().unwrap_or_default();
    if pkce_challenge(&verifier) != *p.challenge.lock()
        || form.get("grant_type").map(String::as_str) != Some("authorization_code")
    {
        return (StatusCode::BAD_REQUEST, axum::Json(json!({ "error": "invalid_grant" })));
    }
    let code = form.get("code").cloned().unwrap_or_default();
    let now = chrono::Utc::now().timestamp();
    let nonce = if code == "bad-nonce" {
        "other".to_owned()
    } else {
        p.nonce.lock().clone()
    };
    let claims = json!({
        "iss": if code == "bad-iss" { "https://evil.example" } else { p.issuer.as_str() },
        "aud": if code == "bad-aud" { "someone-else" } else { "prx-waf" },
        "sub": p.subject,
        "iat": now,
        "exp": now + 300,
        "nonce": nonce,
        "preferred_username": format!("sso-{}", p.subject),
        "email": "sso@example.com",
        "groups": *p.groups.lock(),
    });
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some(if code == "bad-key" { "k2" } else { "k1" }.to_owned());
    let key = if code == "bad-key" { &p.other_key } else { &p.key };
    match jsonwebtoken::encode(&header, &claims, key) {
        Ok(id_token) => (
            StatusCode::OK,
            axum::Json(json!({ "id_token": id_token, "token_type": "Bearer" })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            axum::Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn jwks(AxumState(jwk): AxumState<Arc<Value>>) -> axum::Json<Value> {
    axum::Json(json!({ "keys": [(*jwk).clone()] }))
}

/// A fresh Ed25519 signing key (PKCS#8, as `jsonwebtoken` takes it) and
/// its raw public key.
fn ed25519_key() -> (EncodingKey, [u8; 32]) {
    let mut seed = [0u8; 32];
    seed[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    seed[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
    // RFC 8410 PrivateKeyInfo prefix for an Ed25519 seed.
    let mut pkcs8 = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    ];
    pkcs8.extend_from_slice(&seed);
    (EncodingKey::from_ed_der(&pkcs8), signing.verifying_key().to_bytes())
}

/// Start the provider; its issuer URL and handle.
async fn provider(team: &str) -> Fallible<(Arc<Provider>, String)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let issuer = format!("http://{}", listener.local_addr()?);
    let (key, public) = ed25519_key();
    let (other, _) = ed25519_key();
    let jwk = json!({
        "kty": "OKP", "crv": "Ed25519", "kid": "k1", "use": "sig", "alg": "EdDSA",
        "x": b64(&public),
    });
    let p = Arc::new(Provider {
        issuer: issuer.clone(),
        key,
        other_key: other,
        nonce: parking_lot::Mutex::new(String::new()),
        challenge: parking_lot::Mutex::new(String::new()),
        subject: tag(),
        groups: parking_lot::Mutex::new(vec!["waf-ops".to_owned(), team.to_owned()]),
    });
    let app = axum::Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/token", post(token))
        .with_state(Arc::clone(&p))
        .merge(axum::Router::new().route("/jwks", get(jwks)).with_state(Arc::new(jwk)));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((p, issuer))
}

/// Start a sign-in; remember its nonce and challenge at the provider; the
/// state.
async fn begin(state: &Arc<AppState>, p: &Provider) -> Fallible<String> {
    let (status, body) = call(state, "POST", "/api/auth/oidc/start", None, None).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let url = url::Url::parse(body["data"]["authorization_url"].as_str().ok_or("url")?)?;
    let param = |name: &str| url.query_pairs().find(|(k, _)| k == name).map(|(_, v)| v.into_owned());
    assert_eq!(param("code_challenge_method").as_deref(), Some("S256"));
    assert_eq!(param("response_type").as_deref(), Some("code"));
    assert!(param("scope").is_some_and(|s| s.split(' ').any(|x| x == "openid")));
    *p.nonce.lock() = param("nonce").ok_or("nonce")?;
    *p.challenge.lock() = param("code_challenge").ok_or("challenge")?;
    Ok(param("state").ok_or("state")?)
}

#[tokio::test]
#[ignore = "needs Postgres: DATABASE_URL"]
async fn oidc_sign_in_checks_the_token_and_maps_groups_to_a_team() -> Fallible<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let t = tag();
    let team_name = format!("sso{t}");
    let (p, issuer) = provider("unrelated-group").await?;
    let config = OidcConfig {
        enabled: true,
        issuer,
        client_id: "prx-waf".into(),
        redirect_uri: "http://127.0.0.1:16827/ui/oidc/callback".into(),
        team_mappings: vec![OidcTeamMapping {
            value: "waf-ops".into(),
            team: team_name.clone(),
            role: "operator".into(),
        }],
        ..OidcConfig::default()
    };
    let client = OidcClient::from_config(&config)?.ok_or("enabled")?;
    let state = state(Governance {
        oidc: Some(Arc::new(client)),
        ..Governance::default()
    })
    .await?;
    let team = state.db.create_team(&team_name, None).await?;
    state.db.add_team_site(team.id, &format!("site{t}")).await?;

    let (_, info) = call(&state, "GET", "/api/auth/oidc", None, None).await?;
    assert_eq!(info["data"]["enabled"], true);

    // Every bad token is refused, and each sign-in state works once.
    for code in ["bad-nonce", "bad-aud", "bad-key", "bad-iss"] {
        let s = begin(&state, &p).await?;
        let (status, body) = call(
            &state,
            "POST",
            "/api/auth/oidc/callback",
            None,
            Some(json!({ "code": code, "state": s })),
        )
        .await?;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{code}: {body}");
    }
    let (status, _) = call(
        &state,
        "POST",
        "/api/auth/oidc/callback",
        None,
        Some(json!({ "code": "good", "state": "made-up" })),
    )
    .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // A wrong PKCE verifier: the provider refuses the code.
    let s = begin(&state, &p).await?;
    *p.challenge.lock() = "tampered".into();
    let (status, _) = call(
        &state,
        "POST",
        "/api/auth/oidc/callback",
        None,
        Some(json!({ "code": "good", "state": s })),
    )
    .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // The good one signs in, as a member of the mapped team.
    let s = begin(&state, &p).await?;
    let (status, body) = call(
        &state,
        "POST",
        "/api/auth/oidc/callback",
        None,
        Some(json!({ "code": "good", "state": &s })),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let access = body["data"]["access_token"].as_str().ok_or("token")?.to_owned();
    let (status, _) = call(
        &state,
        "POST",
        "/api/auth/oidc/callback",
        None,
        Some(json!({ "code": "good", "state": s })),
    )
    .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "a state is used once");
    let user = state
        .db
        .get_oidc_user(&config.issuer, &p.subject)
        .await?
        .ok_or("provisioned")?;
    assert_eq!(user.auth_source, "oidc");
    assert_eq!(user.role, "member");
    let (status, me) = call(&state, "GET", "/api/auth/me", Some(&access), None).await?;
    assert_eq!(status, StatusCode::OK, "{me}");
    assert_eq!(me["data"]["sites"][format!("site{t}")], "operator");
    assert_eq!(me["data"]["teams"][0]["source"], "oidc");
    // A local password never works for it.
    let (status, _) = call(
        &state,
        "POST",
        "/api/auth/login",
        None,
        Some(json!({ "username": user.username, "password": "!" })),
    )
    .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Out of the mapped group: refused, and the trail says so.
    p.groups.lock().clear();
    let s = begin(&state, &p).await?;
    let (status, _) = call(
        &state,
        "POST",
        "/api/auth/oidc/callback",
        None,
        Some(json!({ "code": "good", "state": s })),
    )
    .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let rows = audit_rows(&state, &user.username).await?;
    assert!(rows.iter().any(|r| r.action == "oidc.login"));
    assert!(rows.iter().any(|r| r.action == "oidc.login_failed"));
    Ok(())
}
