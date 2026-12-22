//! A05: login with a second factor, the wrong-code lock, enrolment, disable
//! and the admin recovery reset, against the handlers and a live database.
//!
//! ```text
//! DATABASE_URL=postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf \
//!   cargo test -p waf-api --test totp_flow -- --ignored
//! ```

#![allow(clippy::indexing_slicing)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64};

use axum::extract::{ConnectInfo, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::{Extension, Json};
use data_encoding::BASE32_NOPAD;
use gateway::{HostRouter, ResponseCache, TunnelRegistry};
use serde_json::{Value, json};
use totp_lite::{Sha1, totp_custom};
use uuid::Uuid;
use waf_api::AppState;
use waf_api::auth::{
    Claims, LoginRequest, TOTP_MAX_FAILURES, TotpCodeRequest, TotpDisableRequest, TotpResetRequest, hash_password,
    hash_token, login, totp_disable, totp_reset, totp_setup, totp_status, totp_verify,
};
use waf_api::sites::SiteRuntime;
use waf_engine::{PluginManager, WafEngine, WafEngineConfig};
use waf_storage::Database;
use waf_storage::models::{AdminUser, AuditLogQuery, CreateAdminUser};

type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

const PASSWORD: &str = "correct horse battery staple";

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| "postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf".to_owned())
}

async fn state() -> Fallible<Arc<AppState>> {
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
        jwt_secret: "a05-test-signing-key-not-a-secret".to_owned(),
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

fn peer() -> ConnectInfo<SocketAddr> {
    ConnectInfo(SocketAddr::from(([198, 51, 100, 77], 40_000)))
}

async fn answer(result: impl IntoResponse) -> Fallible<(StatusCode, Value)> {
    let response = result.into_response();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024).await?;
    Ok((status, serde_json::from_slice(&bytes)?))
}

/// A fresh account (unique name, the username column holds 64 characters).
async fn account(state: &AppState, role: &str) -> Fallible<AdminUser> {
    let unique = Uuid::new_v4().simple().to_string();
    let username = format!("a05-{}", unique.get(..16).unwrap_or(&unique));
    let hash = hash_password(PASSWORD)?;
    Ok(state
        .db
        .create_admin_user(
            CreateAdminUser {
                username,
                email: None,
                password: PASSWORD.to_owned(),
                role: Some(role.to_owned()),
            },
            &hash,
        )
        .await?)
}

async fn reload(state: &AppState, user: &AdminUser) -> Fallible<AdminUser> {
    Ok(state.db.get_admin_user_by_id(user.id).await?.ok_or("user gone")?)
}

fn claims(user: &AdminUser) -> Extension<Claims> {
    Extension(Claims {
        sub: user.id.to_string(),
        username: user.username.clone(),
        role: user.role.clone(),
        exp: i64::MAX,
        pwh: None,
    })
}

/// Stay clear of a 30-second window boundary, so a code computed here is
/// still current when the handler checks it.
async fn away_from_window_edge() {
    let now = chrono::Utc::now().timestamp();
    if now.rem_euclid(30) >= 27 {
        tokio::time::sleep(std::time::Duration::from_secs(4)).await;
    }
}

fn current_code(secret: &str) -> Fallible<String> {
    let key = BASE32_NOPAD.decode(secret.as_bytes())?;
    let now = u64::try_from(chrono::Utc::now().timestamp())?;
    Ok(totp_custom::<Sha1>(30, 6, &key, now - now % 30))
}

/// A code that is not the current one (nor its neighbours).
fn wrong_code(secret: &str) -> Fallible<String> {
    let good = current_code(secret)?;
    Ok(if good == "000000" {
        "111111".to_owned()
    } else {
        "000000".to_owned()
    })
}

/// Enable TOTP directly in storage and return the secret.
async fn with_totp(state: &AppState, user: &AdminUser) -> Fallible<String> {
    let secret = waf_api::totp::generate_secret();
    state.db.set_admin_user_totp_secret(user.id, Some(&secret)).await?;
    state.db.set_admin_user_totp_enabled(user.id, true).await?;
    Ok(secret)
}

/// Let the same current code be used again (each test step is a new request
/// in the same 30 s window; replay protection is tested on its own).
async fn forget_consumed_step(state: &AppState, user: &AdminUser) -> Fallible<()> {
    state.db.update_admin_user_totp_last_step(user.id, 0).await?;
    Ok(())
}

async fn try_login(
    state: &Arc<AppState>,
    username: &str,
    password: &str,
    code: Option<String>,
) -> Fallible<(StatusCode, Value)> {
    let req = LoginRequest {
        username: username.to_owned(),
        password: password.to_owned(),
        totp_code: code,
    };
    answer(login(State(Arc::clone(state)), peer(), Json(req)).await).await
}

async fn audit_actions(state: &AppState, actor: &str) -> Fallible<Vec<(String, Value)>> {
    let (rows, _) = state
        .db
        .list_audit_log(&AuditLogQuery {
            admin_username: Some(actor.to_owned()),
            action: None,
            page: Some(1),
            page_size: Some(100),
            host_codes: None,
        })
        .await?;
    Ok(rows
        .into_iter()
        .map(|r| (r.action, r.detail.unwrap_or(Value::Null)))
        .collect())
}

fn refresh_of(body: &Value) -> Fallible<String> {
    Ok(body["data"]["refresh_token"]
        .as_str()
        .ok_or("no refresh token")?
        .to_owned())
}

#[tokio::test]
#[ignore = "requires live Postgres; run with --ignored"]
async fn login_asks_for_the_code_only_after_the_password() -> Fallible<()> {
    let state = state().await?;
    let user = account(&state, "admin").await?;
    let secret = with_totp(&state, &user).await?;
    away_from_window_edge().await;

    let (status, body) = try_login(&state, "a05-nobody-at-all", PASSWORD, None).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        body,
        json!({ "error": "Invalid credentials" }),
        "an unknown user learns nothing"
    );

    let (status, body) = try_login(&state, &user.username, "wrong", Some(current_code(&secret)?)).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        body,
        json!({ "error": "Invalid credentials" }),
        "a wrong password does not reveal the second factor"
    );

    let (status, body) = try_login(&state, &user.username, PASSWORD, None).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["totp_required"], true, "{body}");
    assert_eq!(
        reload(&state, &user).await?.totp_failed_attempts,
        0,
        "a missing code is not a failure"
    );

    let (status, body) = try_login(&state, &user.username, PASSWORD, Some(wrong_code(&secret)?)).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["totp_required"], true, "{body}");
    assert_eq!(reload(&state, &user).await?.totp_failed_attempts, 1);

    let code = current_code(&secret)?;
    let (status, body) = try_login(&state, &user.username, PASSWORD, Some(code.clone())).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["data"]["access_token"].is_string());
    assert_eq!(
        reload(&state, &user).await?.totp_failed_attempts,
        0,
        "a correct code clears the count"
    );

    let (status, _) = try_login(&state, &user.username, PASSWORD, Some(code)).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "a code admits one login");

    let audit = audit_actions(&state, &user.username).await?;
    assert!(
        audit
            .iter()
            .any(|(action, detail)| action == "totp_failed" && detail["during"] == "login"),
        "{audit:?}"
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires live Postgres; run with --ignored"]
async fn wrong_codes_lock_the_second_factor() -> Fallible<()> {
    let state = state().await?;
    let user = account(&state, "admin").await?;
    let secret = with_totp(&state, &user).await?;
    away_from_window_edge().await;

    for attempt in 1..TOTP_MAX_FAILURES {
        let (status, _) = try_login(&state, &user.username, PASSWORD, Some(wrong_code(&secret)?)).await?;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "attempt {attempt}");
    }
    let (status, _) = try_login(&state, &user.username, PASSWORD, Some(wrong_code(&secret)?)).await?;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "the last allowed wrong code locks"
    );
    let locked = reload(&state, &user).await?;
    assert!(locked.totp_locked_until.is_some_and(|t| t > chrono::Utc::now()));

    let (status, _) = try_login(&state, &user.username, PASSWORD, Some(current_code(&secret)?)).await?;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "even the right code waits for the lock"
    );
    let audit = audit_actions(&state, &user.username).await?;
    assert!(
        audit
            .iter()
            .any(|(action, detail)| action == "totp_failed" && detail["locked"] == true),
        "{audit:?}"
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires live Postgres; run with --ignored"]
async fn enrolment_and_disable_rotate_the_sessions() -> Fallible<()> {
    let state = state().await?;
    let user = account(&state, "viewer").await?;
    away_from_window_edge().await;

    // A session from before enrolment.
    let (_, before) = try_login(&state, &user.username, PASSWORD, None).await?;
    let old_refresh = refresh_of(&before)?;

    let (status, setup) = answer(totp_setup(State(Arc::clone(&state)), peer(), claims(&user)).await).await?;
    assert_eq!(status, StatusCode::OK, "{setup}");
    let secret = setup["data"]["secret"].as_str().ok_or("no secret")?.to_owned();
    assert!(
        setup["data"]["otpauth_uri"]
            .as_str()
            .is_some_and(|u| u.contains(&secret))
    );

    let (_, status_body) = answer(totp_status(State(Arc::clone(&state)), claims(&user)).await).await?;
    assert_eq!(status_body["data"], json!({ "enabled": false, "pending": true }));
    assert!(!status_body.to_string().contains(&secret), "the secret is shown once");

    let wrong = TotpCodeRequest {
        code: wrong_code(&secret)?,
    };
    let (status, _) = answer(totp_verify(State(Arc::clone(&state)), peer(), claims(&user), Json(wrong)).await).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "a wrong code keeps the session");

    let right = TotpCodeRequest {
        code: current_code(&secret)?,
    };
    let (status, enabled) =
        answer(totp_verify(State(Arc::clone(&state)), peer(), claims(&user), Json(right)).await).await?;
    assert_eq!(status, StatusCode::OK, "{enabled}");
    assert_eq!(enabled["data"]["enabled"], true);
    let new_refresh = refresh_of(&enabled)?;
    assert!(
        state
            .db
            .get_refresh_token_by_hash(&hash_token(&old_refresh))
            .await?
            .is_none(),
        "old sessions end"
    );
    assert!(
        state
            .db
            .get_refresh_token_by_hash(&hash_token(&new_refresh))
            .await?
            .is_some()
    );

    let (status, _) = answer(totp_setup(State(Arc::clone(&state)), peer(), claims(&user)).await).await?;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "an enabled secret is never replaced or shown again"
    );

    let nothing = TotpDisableRequest {
        code: None,
        password: None,
    };
    let (status, _) =
        answer(totp_disable(State(Arc::clone(&state)), peer(), claims(&user), Json(nothing)).await).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "disable needs a proof");

    let bad_password = TotpDisableRequest {
        code: None,
        password: Some("wrong".to_owned()),
    };
    let (status, _) =
        answer(totp_disable(State(Arc::clone(&state)), peer(), claims(&user), Json(bad_password)).await).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        reload(&state, &user).await?.totp_failed_attempts,
        1,
        "a wrong password counts"
    );
    assert!(reload(&state, &user).await?.totp_enabled);

    forget_consumed_step(&state, &user).await?;
    let by_code = TotpDisableRequest {
        code: Some(current_code(&secret)?),
        password: None,
    };
    let (status, disabled) =
        answer(totp_disable(State(Arc::clone(&state)), peer(), claims(&user), Json(by_code)).await).await?;
    assert_eq!(status, StatusCode::OK, "{disabled}");
    assert_eq!(disabled["data"]["enabled"], false);
    assert!(
        state
            .db
            .get_refresh_token_by_hash(&hash_token(&new_refresh))
            .await?
            .is_none()
    );
    let after = reload(&state, &user).await?;
    assert!(!after.totp_enabled && after.totp_secret.is_none());

    // Enrol again and disable with the password this time.
    let (_, setup) = answer(totp_setup(State(Arc::clone(&state)), peer(), claims(&user)).await).await?;
    let secret = setup["data"]["secret"].as_str().ok_or("no secret")?.to_owned();
    forget_consumed_step(&state, &user).await?;
    let right = TotpCodeRequest {
        code: current_code(&secret)?,
    };
    let (status, _) = answer(totp_verify(State(Arc::clone(&state)), peer(), claims(&user), Json(right)).await).await?;
    assert_eq!(status, StatusCode::OK);
    let by_password = TotpDisableRequest {
        code: None,
        password: Some(PASSWORD.to_owned()),
    };
    let (status, _) =
        answer(totp_disable(State(Arc::clone(&state)), peer(), claims(&user), Json(by_password)).await).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!reload(&state, &user).await?.totp_enabled);

    let actions: Vec<String> = audit_actions(&state, &user.username)
        .await?
        .into_iter()
        .map(|(a, _)| a)
        .collect();
    for expected in ["totp_enrol_started", "totp_enabled", "totp_failed", "totp_disabled"] {
        assert!(
            actions.iter().any(|a| a == expected),
            "{expected} missing from {actions:?}"
        );
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires live Postgres; run with --ignored"]
async fn an_admin_resets_another_accounts_second_factor() -> Fallible<()> {
    let state = state().await?;
    let admin = account(&state, "admin").await?;
    let user = account(&state, "viewer").await?;
    let secret = with_totp(&state, &user).await?;
    away_from_window_edge().await;
    let (_, session) = try_login(&state, &user.username, PASSWORD, Some(current_code(&secret)?)).await?;
    let refresh = refresh_of(&session)?;
    for _ in 0..TOTP_MAX_FAILURES {
        try_login(&state, &user.username, PASSWORD, Some(wrong_code(&secret)?)).await?;
    }
    assert!(reload(&state, &user).await?.totp_locked_until.is_some());

    let own = TotpResetRequest {
        username: admin.username.clone(),
    };
    let (status, _) = answer(totp_reset(State(Arc::clone(&state)), peer(), claims(&admin), Json(own)).await).await?;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "an admin's own account goes through account settings"
    );

    let unknown = TotpResetRequest {
        username: "a05-nobody-at-all".to_owned(),
    };
    let (status, _) =
        answer(totp_reset(State(Arc::clone(&state)), peer(), claims(&admin), Json(unknown)).await).await?;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let reset = TotpResetRequest {
        username: user.username.clone(),
    };
    let (status, body) =
        answer(totp_reset(State(Arc::clone(&state)), peer(), claims(&admin), Json(reset)).await).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let after = reload(&state, &user).await?;
    assert!(!after.totp_enabled && after.totp_secret.is_none() && after.totp_locked_until.is_none());
    assert!(
        state
            .db
            .get_refresh_token_by_hash(&hash_token(&refresh))
            .await?
            .is_none()
    );

    let (status, _) = try_login(&state, &user.username, PASSWORD, None).await?;
    assert_eq!(status, StatusCode::OK, "the password alone signs in after the reset");
    let audit = audit_actions(&state, &admin.username).await?;
    assert!(
        audit
            .iter()
            .any(|(action, detail)| action == "totp_reset" && detail["was_enabled"] == true),
        "{audit:?}"
    );
    Ok(())
}
