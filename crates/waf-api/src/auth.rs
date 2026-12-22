/// JWT-based authentication handlers.
///
/// Endpoints:
///   POST /api/auth/login   — returns `access_token` + `refresh_token`
///   POST /api/auth/logout  — revokes the `refresh_token`
///   POST /api/auth/refresh — exchanges `refresh_token` for a new `access_token`
///
/// Two-factor (TOTP) self-service lives under `/api/account/totp`, and the
/// admin-only recovery reset under `/api/admin/users/totp-reset`. Every
/// enrolment, confirmation, disable, reset and wrong code writes an
/// `audit_log` row (actions `totp_*`); secrets are never logged.
use std::net::SocketAddr;
use std::sync::Arc;

use argon2::{
    Argon2,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
};
use axum::{Json, extract::State};
use chrono::Utc;
use jsonwebtoken::{DecodingKey, EncodingKey, Header, Validation, decode, encode};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use waf_storage::models::{AdminUser, CreateAdminUser};

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

// ─── JWT claims ───────────────────────────────────────────────────────────────

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Claims {
    /// Subject — admin user UUID as string
    pub sub: String,
    pub username: String,
    pub role: String,
    /// Expiration timestamp (Unix seconds)
    pub exp: i64,
    /// Truncated SHA-256 fingerprint of the user's password hash at issuance time.
    /// Used to invalidate existing access tokens immediately on password change or reset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pwh: Option<String>,
}

/// Short cryptographic fingerprint of a stored password hash for session invalidation.
#[must_use]
pub fn password_fingerprint(password_hash: &str) -> String {
    let digest = Sha256::digest(password_hash.as_bytes());
    hex::encode(digest.get(..8).unwrap_or(digest.as_slice()))
}

// ─── Token helpers ────────────────────────────────────────────────────────────

pub fn generate_access_token(user_id: Uuid, username: &str, role: &str, secret: &str) -> anyhow::Result<String> {
    generate_access_token_for(user_id, username, role, secret, chrono::Duration::hours(24))
}

/// An access token bound to the caller's current password hash fingerprint.
pub fn generate_access_token_with_pwh(
    user_id: Uuid,
    username: &str,
    role: &str,
    secret: &str,
    pwh: Option<String>,
) -> anyhow::Result<String> {
    generate_access_token_full(user_id, username, role, secret, chrono::Duration::hours(24), pwh)
}

/// An access token that expires after `ttl`.
pub fn generate_access_token_for(
    user_id: Uuid,
    username: &str,
    role: &str,
    secret: &str,
    ttl: chrono::Duration,
) -> anyhow::Result<String> {
    generate_access_token_full(user_id, username, role, secret, ttl, None)
}

fn generate_access_token_full(
    user_id: Uuid,
    username: &str,
    role: &str,
    secret: &str,
    ttl: chrono::Duration,
    pwh: Option<String>,
) -> anyhow::Result<String> {
    let exp = (Utc::now() + ttl).timestamp();
    let claims = Claims {
        sub: user_id.to_string(),
        username: username.to_string(),
        role: role.to_string(),
        exp,
        pwh,
    };
    let token = encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )?;
    Ok(token)
}

pub fn validate_access_token(token: &str, secret: &str) -> anyhow::Result<Claims> {
    // `Validation::default()` == `Validation::new(Algorithm::HS256)`, i.e. `algorithms` is
    // exactly `[HS256]`; `decode()` rejects any other `alg` header before a verifier is even
    // constructed. Keep it that way — this is the check that stops a caller-chosen `alg`
    // header from selecting the verifier, and `EncodingKey::from_secret` is tagged
    // `AlgorithmFamily::Hmac` on the signing side, so HS256 is the only algorithm this
    // service will ever produce or accept.
    let v = Validation {
        leeway: 0,
        ..Validation::default()
    };
    let data = decode::<Claims>(token, &DecodingKey::from_secret(secret.as_bytes()), &v)?;
    Ok(data.claims)
}

pub fn hash_token(token: &str) -> String {
    let mut h = Sha256::new();
    h.update(token.as_bytes());
    hex::encode(h.finalize())
}

pub fn hash_password(password: &str) -> anyhow::Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("password hash error: {e}"))?
        .to_string();
    Ok(hash)
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok()
}

// ─── Request / Response types ─────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
    /// Optional TOTP code — required only when the account has TOTP enabled.
    #[serde(default)]
    pub totp_code: Option<String>,
}

#[derive(Serialize)]
pub struct LoginResponse {
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: String,
    pub expires_in: i64,
}

#[derive(Deserialize)]
pub struct RefreshRequest {
    pub refresh_token: String,
}

// ─── Handlers ─────────────────────────────────────────────────────────────────

/// Encrypt a TOTP secret with `MASTER_KEY` when available (stored with `"enc:"` prefix).
fn seal_totp_secret(plain: &str) -> String {
    waf_common::crypto::master_key()
        .ok()
        .and_then(|key| waf_common::crypto::encrypt_field(&key, plain).ok())
        .map_or_else(|| plain.to_owned(), |sealed| format!("enc:{sealed}"))
}

/// Decrypt an encrypted TOTP secret (`"enc:"` prefix) or return legacy plaintext Base32.
fn unseal_totp_secret(stored: &str) -> Result<String, ApiError> {
    if let Some(ciphertext) = stored.strip_prefix("enc:") {
        let key = waf_common::crypto::master_key()
            .map_err(|_| ApiError::Unauthorized("MASTER_KEY required to decrypt two-factor secret".into()))?;
        waf_common::crypto::decrypt_field(&key, ciphertext)
            .map_err(|_| ApiError::Unauthorized("Two-factor secret could not be decrypted".into()))
    } else {
        Ok(stored.to_owned())
    }
}

pub async fn login(
    State(state): State<Arc<AppState>>,
    axum::extract::ConnectInfo(peer_addr): axum::extract::ConnectInfo<SocketAddr>,
    Json(req): Json<LoginRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    // Enforce login-specific rate limit (stricter than general API).
    //
    // The address goes through the crate's normalization boundary rather than
    // straight off the socket: on a `[::]` listener `peer_addr.ip()` yields the
    // IPv4-mapped spelling, which is a different budget from the plain one, and
    // an IPv6 client's budget is per-`/64` rather than per-address. Both are
    // handled below the call — see `security::canonical_peer_ip` and
    // `waf_common::net::RateLimitKey`.
    if let Some(ref limiter) = state.login_rate_limiter {
        let ip = crate::security::canonical_peer_ip(peer_addr);
        if !limiter.check(ip) {
            return Err(ApiError::TooManyRequests(
                "Too many login attempts, please try again later".into(),
            ));
        }
    }

    let user = state
        .db
        .get_admin_user_by_username(&req.username)
        .await?
        .ok_or_else(|| ApiError::Unauthorized("Invalid credentials".into()))?;

    if !user.is_active {
        return Err(ApiError::Unauthorized("Account disabled".into()));
    }

    if !verify_password(&req.password, &user.password_hash) {
        return Err(ApiError::Unauthorized("Invalid credentials".into()));
    }

    // Second factor: enforce TOTP when the account has it enabled. Only a
    // caller who gave the right password learns that a code is needed.
    let ip = crate::security::canonical_peer_ip(peer_addr).to_string();
    if user.totp_enabled {
        let raw_secret = user
            .totp_secret
            .as_deref()
            .ok_or_else(|| ApiError::Unauthorized("Two-factor authentication is misconfigured".into()))?;
        let secret = unseal_totp_secret(raw_secret)?;
        let code = req.totp_code.as_deref().map(str::trim).unwrap_or_default();
        if code.is_empty() {
            return Err(ApiError::SecondFactorRequired("Two-factor code required".into()));
        }
        check_second_factor(&state, &user, &secret, code, SecondFactorUse::Login, &ip, || {
            ApiError::SecondFactorRequired("Invalid two-factor code".into())
        })
        .await?;
    }

    let session = issue_session(&state, &user).await?;
    state.db.update_admin_user_last_login(user.id).await?;

    Ok(Json(serde_json::json!({ "success": true, "data": session })))
}

/// A new access token and refresh token for `user`, the refresh token stored
/// (hashed) for seven days.
pub(crate) async fn issue_session(state: &AppState, user: &AdminUser) -> ApiResult<serde_json::Value> {
    let pwh = if user.password_hash.is_empty() {
        None
    } else {
        Some(password_fingerprint(&user.password_hash))
    };
    let access_token = generate_access_token_with_pwh(user.id, &user.username, &user.role, &state.jwt_secret, pwh)
        .map_err(ApiError::Internal)?;

    // Generate a random refresh token
    let raw_refresh: String = {
        use rand::Rng;
        rand::thread_rng()
            .sample_iter(&rand::distributions::Alphanumeric)
            .take(64)
            .map(char::from)
            .collect()
    };
    let token_hash = hash_token(&raw_refresh);
    let expires_at = Utc::now() + chrono::Duration::days(7);

    state.db.create_refresh_token(user.id, &token_hash, expires_at).await?;

    Ok(serde_json::json!({
        "access_token": access_token,
        "refresh_token": raw_refresh,
        "token_type": "Bearer",
        "expires_in": 86400,
    }))
}

pub async fn logout(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RefreshRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    let token_hash = hash_token(&req.refresh_token);
    state.db.revoke_refresh_token(&token_hash).await?;
    Ok(Json(serde_json::json!({ "success": true, "data": "logged out" })))
}

pub async fn refresh_token(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RefreshRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    let token_hash = hash_token(&req.refresh_token);
    let stored = state
        .db
        .get_refresh_token_by_hash(&token_hash)
        .await?
        .ok_or_else(|| ApiError::Unauthorized("Invalid or expired refresh token".into()))?;

    let user = state
        .db
        .get_admin_user_by_id(stored.user_id)
        .await?
        .ok_or_else(|| ApiError::Unauthorized("User not found".into()))?;

    if !user.is_active {
        return Err(ApiError::Unauthorized("Account disabled".into()));
    }

    let access_token =
        generate_access_token(user.id, &user.username, &user.role, &state.jwt_secret).map_err(ApiError::Internal)?;

    Ok(Json(serde_json::json!({
        "success": true,
        "data": {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": 86400,
        }
    })))
}

/// Bootstrap: create the default admin user if no users exist.
///
/// If `ADMIN_PASSWORD` is set, uses that value. Otherwise generates a random
/// 24-character password and prints it **once** to stdout so the operator can
/// capture it from the initial startup log.
pub async fn ensure_default_admin(state: &AppState) -> anyhow::Result<()> {
    let count = state.db.admin_users_count().await?;
    if count == 0 {
        let (password, generated) = match std::env::var("ADMIN_PASSWORD") {
            Ok(p) if !p.is_empty() => (p, false),
            _ => {
                use rand::Rng;
                let pw: String = rand::thread_rng()
                    .sample_iter(&rand::distributions::Alphanumeric)
                    .take(24)
                    .map(char::from)
                    .collect();
                (pw, true)
            }
        };
        let hash = hash_password(&password)?;
        state
            .db
            .create_admin_user(
                CreateAdminUser {
                    username: "admin".into(),
                    email: None,
                    password: password.clone(),
                    role: Some("admin".into()),
                },
                &hash,
            )
            .await?;
        if generated {
            // Print to stdout (not tracing) so operators can capture the initial password.
            // This is intentionally printed only once on first startup.
            #[allow(clippy::print_stdout)]
            {
                println!("============================================================");
                println!("  ADMIN USER CREATED");
                println!("  Username: admin");
                println!("  Password: {password}");
                println!("  CHANGE THIS PASSWORD IMMEDIATELY!");
                println!("============================================================");
            }
        }
        tracing::info!("Created default admin user (username=admin)");
    }
    Ok(())
}

// ─── TOTP (two-factor) self-service ─────────────────────────────────────────────

const TOTP_ISSUER: &str = "prx-waf";

/// Wrong second-factor codes in a row that lock the second factor.
pub const TOTP_MAX_FAILURES: i32 = 5;
/// How long the second factor stays locked, in seconds.
pub const TOTP_LOCK_SECS: i64 = 15 * 60;

#[derive(Deserialize)]
pub struct TotpCodeRequest {
    pub code: String,
}

/// `POST /api/account/totp/disable` body: a current code or the password.
#[derive(Deserialize)]
pub struct TotpDisableRequest {
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
}

/// `POST /api/admin/users/totp-reset` body.
#[derive(Deserialize)]
pub struct TotpResetRequest {
    pub username: String,
}

/// Where a second-factor code was checked, for the audit trail.
#[derive(Clone, Copy)]
enum SecondFactorUse {
    Login,
    Enrol,
    Disable,
}

impl SecondFactorUse {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Enrol => "enrol",
            Self::Disable => "disable",
        }
    }
}

/// Resolve the current authenticated user id from the injected [`Claims`].
fn claims_user_id(claims: &Claims) -> ApiResult<Uuid> {
    Uuid::parse_str(&claims.sub).map_err(|_| ApiError::Unauthorized("Invalid token subject".into()))
}

pub(crate) async fn current_user(state: &AppState, claims: &Claims) -> ApiResult<AdminUser> {
    let user_id = claims_user_id(claims)?;
    state
        .db
        .get_admin_user_by_id(user_id)
        .await?
        .ok_or_else(|| ApiError::Unauthorized("User not found".into()))
}

/// Write one `totp_*` row to the audit log. A failed write is logged and
/// does not fail the request, like the audit middleware.
async fn audit_totp(state: &AppState, actor: &str, action: &str, subject: &str, detail: serde_json::Value, ip: &str) {
    if let Err(e) = state
        .db
        .create_audit_log(
            Some(actor),
            action,
            Some("admin_user"),
            Some(subject),
            Some(detail),
            Some(ip),
        )
        .await
    {
        tracing::warn!(action, "audit_log write failed: {e}");
    }
}

fn locked_error() -> ApiError {
    ApiError::TooManyRequests("Too many wrong two-factor codes; try again later".into())
}

fn is_locked(user: &AdminUser) -> bool {
    user.totp_locked_until.is_some_and(|until| until > Utc::now())
}

/// Count a wrong second-factor attempt (code, or password on disable),
/// audit it, and lock the second factor on the [`TOTP_MAX_FAILURES`]-th in a
/// row. Returns the error to answer with.
async fn second_factor_failed(
    state: &AppState,
    user: &AdminUser,
    used_for: SecondFactorUse,
    proof: &str,
    ip: &str,
    wrong: ApiError,
) -> ApiResult<ApiError> {
    #[allow(clippy::cast_precision_loss)] // 900 is exact in f64
    let lock_secs = TOTP_LOCK_SECS as f64;
    let locked = state
        .db
        .record_admin_user_totp_failure(user.id, TOTP_MAX_FAILURES, lock_secs)
        .await?;
    audit_totp(
        state,
        &user.username,
        "totp_failed",
        &user.username,
        serde_json::json!({ "during": used_for.as_str(), "proof": proof, "locked": locked.is_some() }),
        ip,
    )
    .await;
    if locked.is_some() {
        tracing::warn!(
            user = %user.username,
            "second factor locked for {TOTP_LOCK_SECS}s after {TOTP_MAX_FAILURES} wrong attempts"
        );
        return Ok(locked_error());
    }
    Ok(wrong)
}

/// Check `code` against the user's TOTP secret: refused while locked, one
/// code admits one request (replay protection, also across concurrent
/// requests), and a wrong code counts towards the lock.
async fn check_second_factor(
    state: &AppState,
    user: &AdminUser,
    secret: &str,
    code: &str,
    used_for: SecondFactorUse,
    ip: &str,
    wrong: impl FnOnce() -> ApiError,
) -> ApiResult<()> {
    if is_locked(user) {
        return Err(locked_error());
    }
    let now = u64::try_from(Utc::now().timestamp()).unwrap_or(0);
    let last_step = u64::try_from(user.totp_last_step).unwrap_or(0);
    let consumed = match crate::totp::verify_code(secret, code, now, last_step) {
        Some(step) => {
            let step = i64::try_from(step).unwrap_or(i64::MAX);
            state.db.consume_admin_user_totp_step(user.id, step).await?
        }
        None => false,
    };
    if consumed {
        return Ok(());
    }
    Err(second_factor_failed(state, user, used_for, "code", ip, wrong()).await?)
}

/// GET /api/account/totp — whether the current user's second factor is on,
/// and whether an enrolment is waiting for its confirming code. Never
/// returns the secret.
pub async fn totp_status(
    State(state): State<Arc<AppState>>,
    axum::Extension(claims): axum::Extension<Claims>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = current_user(&state, &claims).await?;
    Ok(Json(serde_json::json!({
        "success": true,
        "data": {
            "enabled": user.totp_enabled,
            "pending": !user.totp_enabled && user.totp_secret.is_some(),
        }
    })))
}

/// POST /api/account/totp/setup — generate a new secret for the current user.
///
/// Two-step enablement: this stores a fresh secret with `totp_enabled = false`
/// so the account is not locked out. Enforcement only begins after the operator
/// confirms a valid code via [`totp_verify`]. The secret is returned in this
/// answer only. Refused (`409`) while two-factor is enabled: replacing the
/// secret of an enabled account would switch its second factor off.
pub async fn totp_setup(
    State(state): State<Arc<AppState>>,
    axum::extract::ConnectInfo(peer_addr): axum::extract::ConnectInfo<SocketAddr>,
    axum::Extension(claims): axum::Extension<Claims>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = current_user(&state, &claims).await?;
    if user.totp_enabled {
        return Err(ApiError::Conflict(
            "Two-factor authentication is already enabled; disable it before enrolling again".into(),
        ));
    }
    let secret = crate::totp::generate_secret();
    let sealed = seal_totp_secret(&secret);
    state.db.set_admin_user_totp_secret(user.id, Some(&sealed)).await?;
    state.db.update_admin_user_totp_last_step(user.id, 0).await?;
    let ip = crate::security::canonical_peer_ip(peer_addr).to_string();
    audit_totp(
        &state,
        &user.username,
        "totp_enrol_started",
        &user.username,
        serde_json::json!({}),
        &ip,
    )
    .await;

    let uri = crate::totp::provisioning_uri(TOTP_ISSUER, &user.username, &secret);
    Ok(Json(serde_json::json!({
        "success": true,
        "data": {
            "secret": secret,
            "otpauth_uri": uri,
            "enabled": false,
        }
    })))
}

/// POST /api/account/totp/verify — confirm a code and enable TOTP.
///
/// On success every refresh token of the account is revoked and the answer
/// carries a fresh token pair for the caller's session. A wrong code is a
/// `400` (not `401`: the session is fine, the code is not) and counts
/// towards the lock.
pub async fn totp_verify(
    State(state): State<Arc<AppState>>,
    axum::extract::ConnectInfo(peer_addr): axum::extract::ConnectInfo<SocketAddr>,
    axum::Extension(claims): axum::Extension<Claims>,
    Json(req): Json<TotpCodeRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = current_user(&state, &claims).await?;
    if user.totp_enabled {
        return Err(ApiError::Conflict(
            "Two-factor authentication is already enabled".into(),
        ));
    }
    let raw_secret = user
        .totp_secret
        .as_deref()
        .ok_or_else(|| ApiError::BadRequest("Run TOTP setup before verifying".into()))?;
    let secret = unseal_totp_secret(raw_secret)?;
    let ip = crate::security::canonical_peer_ip(peer_addr).to_string();
    check_second_factor(&state, &user, &secret, &req.code, SecondFactorUse::Enrol, &ip, || {
        ApiError::BadRequest("Invalid two-factor code".into())
    })
    .await?;

    state.db.set_admin_user_totp_enabled(user.id, true).await?;
    state.db.revoke_all_user_tokens(user.id).await?;
    let session = issue_session(&state, &user).await?;
    audit_totp(
        &state,
        &user.username,
        "totp_enabled",
        &user.username,
        serde_json::json!({ "refresh_tokens_revoked": true }),
        &ip,
    )
    .await;
    let mut data = session;
    if let Some(object) = data.as_object_mut() {
        object.insert("enabled".to_owned(), serde_json::Value::Bool(true));
    }
    Ok(Json(serde_json::json!({ "success": true, "data": data })))
}

/// POST /api/account/totp/disable — turn off TOTP for the current user.
///
/// When TOTP is enabled, requires a current code or the account password,
/// so a hijacked session alone cannot strip the second factor; wrong ones
/// count towards the lock. On success every refresh token of the account is
/// revoked and the answer carries a fresh token pair. With TOTP not enabled
/// this only drops an unconfirmed enrolment.
pub async fn totp_disable(
    State(state): State<Arc<AppState>>,
    axum::extract::ConnectInfo(peer_addr): axum::extract::ConnectInfo<SocketAddr>,
    axum::Extension(claims): axum::Extension<Claims>,
    Json(req): Json<TotpDisableRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = current_user(&state, &claims).await?;
    let ip = crate::security::canonical_peer_ip(peer_addr).to_string();

    if !user.totp_enabled {
        if user.totp_secret.is_some() {
            state.db.clear_admin_user_totp(user.id).await?;
            audit_totp(
                &state,
                &user.username,
                "totp_enrol_cancelled",
                &user.username,
                serde_json::json!({}),
                &ip,
            )
            .await;
        }
        return Ok(Json(
            serde_json::json!({ "success": true, "data": { "enabled": false } }),
        ));
    }

    let raw_secret = user
        .totp_secret
        .as_deref()
        .ok_or_else(|| ApiError::Unauthorized("Two-factor authentication is misconfigured".into()))?;
    let secret = unseal_totp_secret(raw_secret)?;
    let code = req.code.as_deref().map(str::trim).unwrap_or_default();
    let password = req.password.as_deref().unwrap_or_default();
    let proof = if !code.is_empty() {
        check_second_factor(&state, &user, &secret, code, SecondFactorUse::Disable, &ip, || {
            ApiError::BadRequest("Invalid two-factor code".into())
        })
        .await?;
        "code"
    } else if !password.is_empty() {
        if is_locked(&user) {
            return Err(locked_error());
        }
        if !verify_password(password, &user.password_hash) {
            let wrong = ApiError::BadRequest("Invalid password".into());
            return Err(second_factor_failed(&state, &user, SecondFactorUse::Disable, "password", &ip, wrong).await?);
        }
        "password"
    } else {
        return Err(ApiError::BadRequest(
            "A current two-factor code or the account password is required".into(),
        ));
    };

    state.db.clear_admin_user_totp(user.id).await?;
    state.db.revoke_all_user_tokens(user.id).await?;
    let session = issue_session(&state, &user).await?;
    audit_totp(
        &state,
        &user.username,
        "totp_disabled",
        &user.username,
        serde_json::json!({ "proof": proof, "refresh_tokens_revoked": true }),
        &ip,
    )
    .await;
    let mut data = session;
    if let Some(object) = data.as_object_mut() {
        object.insert("enabled".to_owned(), serde_json::Value::Bool(false));
    }
    Ok(Json(serde_json::json!({ "success": true, "data": data })))
}

/// POST /api/account/totp/cancel — discard a pending unverified TOTP enrolment.
pub async fn totp_cancel(
    State(state): State<Arc<AppState>>,
    axum::extract::ConnectInfo(peer_addr): axum::extract::ConnectInfo<SocketAddr>,
    axum::Extension(claims): axum::Extension<Claims>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = current_user(&state, &claims).await?;
    if user.totp_enabled {
        return Err(ApiError::Conflict(
            "Two-factor authentication is already enabled; use disable instead".into(),
        ));
    }
    if user.totp_secret.is_some() {
        state.db.clear_admin_user_totp(user.id).await?;
        let ip = crate::security::canonical_peer_ip(peer_addr).to_string();
        audit_totp(
            &state,
            &user.username,
            "totp_enrol_cancelled",
            &user.username,
            serde_json::json!({}),
            &ip,
        )
        .await;
    }
    Ok(Json(
        serde_json::json!({ "success": true, "data": { "cancelled": true } }),
    ))
}

/// POST /api/admin/users/totp-reset — recovery of another account's second factor.
///
/// An administrator clears the account's secret, enabled flag, wrong-code
/// count and lock, and revokes its refresh tokens. Admin only (route layer);
/// an administrator's own account is refused, it goes through account
/// settings. Audited as `totp_reset`.
pub async fn totp_reset(
    State(state): State<Arc<AppState>>,
    axum::extract::ConnectInfo(peer_addr): axum::extract::ConnectInfo<SocketAddr>,
    axum::Extension(claims): axum::Extension<Claims>,
    Json(req): Json<TotpResetRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    let username = req.username.trim();
    if username == claims.username {
        return Err(ApiError::BadRequest(
            "Use account settings to change your own two-factor setup".into(),
        ));
    }
    let target = state
        .db
        .get_admin_user_by_username(username)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("User {username} not found")))?;
    state.db.clear_admin_user_totp(target.id).await?;
    state.db.revoke_all_user_tokens(target.id).await?;
    let ip = crate::security::canonical_peer_ip(peer_addr).to_string();
    audit_totp(
        &state,
        &claims.username,
        "totp_reset",
        &target.username,
        serde_json::json!({ "was_enabled": target.totp_enabled, "refresh_tokens_revoked": true }),
        &ip,
    )
    .await;
    Ok(Json(serde_json::json!({
        "success": true,
        "data": { "username": target.username, "enabled": false, "refresh_tokens_revoked": true }
    })))
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{EncodingKey, Header, encode};

    #[test]
    fn password_hash_roundtrip() {
        let hash = hash_password("test123").unwrap();
        assert!(verify_password("test123", &hash));
    }

    #[test]
    fn password_hash_wrong_password() {
        let hash = hash_password("test123").unwrap();
        assert!(!verify_password("wrong", &hash));
    }

    #[test]
    fn token_hash_deterministic() {
        assert_eq!(hash_token("abc"), hash_token("abc"));
    }

    #[test]
    fn token_hash_different_tokens() {
        assert_ne!(hash_token("abc"), hash_token("def"));
    }

    #[test]
    fn jwt_create_and_validate() {
        let user_id = uuid::Uuid::new_v4();
        let secret = "test-secret-key";
        let token = generate_access_token(user_id, "alice", "admin", secret).unwrap();
        let claims = validate_access_token(&token, secret).unwrap();
        assert_eq!(claims.sub, user_id.to_string());
        assert_eq!(claims.username, "alice");
        assert_eq!(claims.role, "admin");
    }

    #[test]
    fn jwt_expired_rejected() {
        let claims = Claims {
            sub: "some-id".into(),
            username: "u".into(),
            role: "admin".into(),
            exp: 0,
            pwh: None,
        };
        let token = encode(&Header::default(), &claims, &EncodingKey::from_secret(b"secret")).unwrap();
        let result = validate_access_token(&token, "secret");
        assert!(result.is_err());
    }

    #[test]
    fn jwt_wrong_secret_rejected() {
        let user_id = uuid::Uuid::new_v4();
        let token = generate_access_token(user_id, "bob", "user", "secret1").unwrap();
        let result = validate_access_token(&token, "secret2");
        assert!(result.is_err());
    }

    #[test]
    fn jwt_claims_roundtrip() {
        let user_id = uuid::Uuid::new_v4();
        let secret = "roundtrip-secret";
        let token = generate_access_token(user_id, "carol", "viewer", secret).unwrap();
        let claims = validate_access_token(&token, secret).unwrap();
        assert_eq!(claims.sub, user_id.to_string());
        assert_eq!(claims.username, "carol");
        assert_eq!(claims.role, "viewer");
    }

    // JWT tampering: modifying the payload (role field) must be rejected by signature check.
    #[test]
    fn jwt_tampered_payload_rejected() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let user_id = uuid::Uuid::new_v4();
        let secret = "tamper-test-secret";
        let token = generate_access_token(user_id, "alice", "admin", secret).unwrap();

        // Split into header, payload, signature
        let mut iter = token.splitn(3, '.');
        let header_part = iter.next().expect("header");
        let payload_part = iter.next().expect("payload");
        let sig_part = iter.next().expect("signature");

        // Decode the payload
        let payload_bytes = URL_SAFE_NO_PAD.decode(payload_part).expect("valid base64url payload");
        let mut payload: serde_json::Value = serde_json::from_slice(&payload_bytes).expect("valid JSON payload");

        // Tamper: change role to "superadmin"
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("role".to_owned(), serde_json::Value::String("superadmin".to_owned()));
        }

        // Re-encode the tampered payload
        let tampered_payload = URL_SAFE_NO_PAD.encode(serde_json::to_string(&payload).expect("serialize"));

        // Reassemble token with original header and signature but tampered payload
        let tampered_token = format!("{header_part}.{tampered_payload}.{sig_part}");

        // Validation must fail — signature no longer matches
        let result = validate_access_token(&tampered_token, secret);
        assert!(result.is_err(), "tampered JWT must be rejected");
    }

    // `hash_token("abc")` must produce the known SHA-256 hex digest for "abc".
    #[test]
    fn token_hash_known_answer() {
        use sha2::{Digest, Sha256};

        // Compute expected value independently
        let mut hasher = Sha256::new();
        hasher.update(b"abc");
        let expected = hex::encode(hasher.finalize());

        let got = hash_token("abc");
        assert_eq!(got.len(), 64, "SHA-256 hex digest must be 64 chars");
        assert_eq!(got, expected);
    }

    // `generate_access_token` should produce a token whose exp is ~now + 24h.
    #[test]
    fn jwt_exp_window() {
        use chrono::Utc;

        let user_id = uuid::Uuid::new_v4();
        let secret = "exp-window-secret";
        let before = Utc::now().timestamp();
        let token = generate_access_token(user_id, "dave", "admin", secret).unwrap();
        let after = Utc::now().timestamp();

        let claims = validate_access_token(&token, secret).unwrap();
        let expected_exp_low = before + 24 * 3600 - 60;
        let expected_exp_high = after + 24 * 3600 + 60;
        assert!(
            claims.exp >= expected_exp_low && claims.exp <= expected_exp_high,
            "exp={} not within 24h ±60s window [{}, {}]",
            claims.exp,
            expected_exp_low,
            expected_exp_high
        );
    }

    // `hash_password` and `verify_password` must work correctly with an empty string.
    #[test]
    fn password_hash_empty_string() {
        let hash = hash_password("").unwrap();
        assert!(
            verify_password("", &hash),
            "empty password must verify against its own hash"
        );
        assert!(
            !verify_password("nonempty", &hash),
            "non-empty password must not match empty hash"
        );
    }

    // `hash_password` must handle a very long password without error.
    #[test]
    fn password_hash_long_string() {
        let long_pw = "x".repeat(1000);
        let hash = hash_password(&long_pw).unwrap();
        assert!(
            verify_password(&long_pw, &hash),
            "long password must verify against its own hash"
        );
    }
}
