//! Admin sign-in through an `OpenID` Connect provider (C01).
//!
//! The authorization code flow with PKCE (RFC 7636, `S256`):
//!
//! 1. `POST /api/auth/oidc/start` makes a `state`, a `nonce` and a PKCE
//!    verifier, keeps them in memory for ten minutes, and answers with the
//!    provider's authorization URL. The admin UI sends the browser there.
//! 2. The provider sends the browser back to `redirect_uri` (the UI's
//!    `/ui/oidc/callback`) with `code` and `state`; the UI posts both to
//!    `POST /api/auth/oidc/callback`.
//! 3. The server takes the pending sign-in of that `state` (once), redeems
//!    the code at the token endpoint with the verifier, and checks the ID
//!    token: an asymmetric algorithm only (never `none` or HMAC), the
//!    signature against the provider's JWKS (fetched from discovery, refetched
//!    once for an unknown key id), `iss` equal to the configured issuer, `aud`
//!    naming the client id (and `azp` the client id when present), `exp`,
//!    `nbf` and `iat` within the configured leeway, and `nonce` equal to the
//!    one sent.
//! 4. The account bound to the token's issuer and subject is created or
//!    updated: its global role and provider-given team memberships follow the
//!    configured claim mappings at every sign-in. The answer is the same token
//!    pair a password sign-in returns.
//!
//! Every sign-in and every refusal writes an `audit_log` row (`oidc.login`,
//! `oidc.login_failed`). No token, code or secret is logged.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{ConnectInfo, State};
use data_encoding::BASE64URL_NOPAD;
use jsonwebtoken::jwk::{AlgorithmParameters, JwkSet, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use rand::Rng;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tracing::warn;
use waf_common::access_config::{OidcConfig, secure_or_loopback};
use waf_storage::models::AdminUser;

use crate::auth::issue_session;
use crate::authz::Role;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::users::valid_username;

/// How long a started sign-in may take.
const PENDING_TTL: Duration = Duration::from_mins(10);
/// Most sign-ins in progress at once.
const MAX_PENDING: usize = 1024;
/// How long discovery and the key set are cached.
const METADATA_TTL: Duration = Duration::from_hours(1);
/// Shortest interval between two key-set fetches caused by an unknown key id.
const JWKS_REFRESH_MIN: Duration = Duration::from_secs(30);
/// Timeout of every request to the provider.
const PROVIDER_TIMEOUT: Duration = Duration::from_secs(10);
/// Largest provider answer read.
const MAX_PROVIDER_BODY: usize = 256 * 1024;

/// Signature algorithms an ID token may use.
const ALLOWED_ALGS: [Algorithm; 9] = [
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];

/// The part of the provider's discovery document the flow uses.
#[derive(Debug, Clone, Deserialize)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
}

struct Pending {
    nonce: String,
    verifier: String,
    created: Instant,
}

/// Why a sign-in was refused. The message is safe to return.
#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    #[error("{0}")]
    Refused(String),
    #[error("the identity provider could not be reached or answered badly")]
    Provider(String),
}

impl From<OidcError> for ApiError {
    fn from(e: OidcError) -> Self {
        match e {
            OidcError::Refused(msg) => Self::Unauthorized(msg),
            OidcError::Provider(detail) => {
                warn!("OIDC provider error: {detail}");
                Self::ServiceUnavailable("the identity provider could not be reached or answered badly".into())
            }
        }
    }
}

/// The identity an ID token proved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub issuer: String,
    pub subject: String,
    pub username: String,
    pub email: Option<String>,
    pub groups: Vec<String>,
}

/// The configured provider and its cached metadata.
pub struct OidcClient {
    config: OidcConfig,
    client_secret: Option<String>,
    http: reqwest::Client,
    discovery: tokio::sync::Mutex<Option<(Instant, Discovery)>>,
    jwks: tokio::sync::Mutex<Option<(Instant, JwkSet)>>,
    pending: parking_lot::Mutex<HashMap<String, Pending>>,
}

fn random_token(len: usize) -> String {
    rand::thread_rng()
        .sample_iter(&rand::distributions::Alphanumeric)
        .take(len)
        .map(char::from)
        .collect()
}

/// The PKCE `S256` challenge of `verifier`.
#[must_use]
pub fn pkce_challenge(verifier: &str) -> String {
    BASE64URL_NOPAD.encode(&Sha256::digest(verifier.as_bytes()))
}

/// The values of `claim`: one string, or every string of an array.
fn claim_strings(claims: &Map<String, Value>, claim: &str) -> Vec<String> {
    match claims.get(claim) {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(items)) => items.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect(),
        _ => Vec::new(),
    }
}

impl OidcClient {
    /// The client of `config`, `None` when OIDC is off. The client secret
    /// is read from the environment variable the configuration names.
    pub fn from_config(config: &OidcConfig) -> anyhow::Result<Option<Self>> {
        if !config.enabled {
            return Ok(None);
        }
        config.validate().map_err(|e| anyhow::anyhow!(e))?;
        let client_secret = if config.client_secret_env.trim().is_empty() {
            None
        } else {
            let value = std::env::var(config.client_secret_env.trim()).unwrap_or_default();
            if value.is_empty() {
                anyhow::bail!(
                    "oidc.client_secret_env names {}, which is not set or empty",
                    config.client_secret_env.trim()
                );
            }
            Some(value)
        };
        let http = reqwest::Client::builder()
            .timeout(PROVIDER_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Some(Self {
            config: config.clone(),
            client_secret,
            http,
            discovery: tokio::sync::Mutex::new(None),
            jwks: tokio::sync::Mutex::new(None),
            pending: parking_lot::Mutex::new(HashMap::new()),
        }))
    }

    /// The configuration this client runs with.
    #[must_use]
    pub const fn config(&self) -> &OidcConfig {
        &self.config
    }

    async fn get_json(&self, url: &str) -> Result<Value, OidcError> {
        if !secure_or_loopback(url) {
            return Err(OidcError::Provider(format!("refused a non-https provider URL: {url}")));
        }
        let response = self
            .http
            .get(url)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| OidcError::Provider(format!("GET {url}: {e}")))?;
        read_json(response, url).await
    }

    /// The discovery document, cached for an hour.
    // The lock is held across the fetch on purpose: concurrent sign-ins wait
    // for one fetch instead of each sending their own.
    #[allow(clippy::significant_drop_tightening)]
    async fn discovery(&self) -> Result<Discovery, OidcError> {
        let mut cached = self.discovery.lock().await;
        if let Some((at, doc)) = cached.as_ref()
            && at.elapsed() < METADATA_TTL
        {
            return Ok(doc.clone());
        }
        let url = format!(
            "{}/.well-known/openid-configuration",
            self.config.issuer.trim_end_matches('/')
        );
        let doc: Discovery = serde_json::from_value(self.get_json(&url).await?)
            .map_err(|e| OidcError::Provider(format!("discovery document: {e}")))?;
        if doc.issuer != self.config.issuer {
            return Err(OidcError::Provider(format!(
                "discovery names issuer {} instead of the configured {}",
                doc.issuer, self.config.issuer
            )));
        }
        for endpoint in [&doc.authorization_endpoint, &doc.token_endpoint, &doc.jwks_uri] {
            if !secure_or_loopback(endpoint) {
                return Err(OidcError::Provider(format!(
                    "discovery endpoint is not https: {endpoint}"
                )));
            }
        }
        *cached = Some((Instant::now(), doc.clone()));
        Ok(doc)
    }

    /// The key set; refetched when older than an hour, or when `refresh` and
    /// the last fetch is older than [`JWKS_REFRESH_MIN`].
    // Held across the fetch for the same reason as `discovery`.
    #[allow(clippy::significant_drop_tightening)]
    async fn jwks(&self, jwks_uri: &str, refresh: bool) -> Result<JwkSet, OidcError> {
        let mut cached = self.jwks.lock().await;
        if let Some((at, set)) = cached.as_ref() {
            let stale = at.elapsed() >= METADATA_TTL || (refresh && at.elapsed() >= JWKS_REFRESH_MIN);
            if !stale {
                return Ok(set.clone());
            }
        }
        let set: JwkSet = serde_json::from_value(self.get_json(jwks_uri).await?)
            .map_err(|e| OidcError::Provider(format!("key set: {e}")))?;
        *cached = Some((Instant::now(), set.clone()));
        Ok(set)
    }

    /// Start a sign-in: the authorization URL to send the browser to.
    pub async fn start(&self) -> Result<String, OidcError> {
        let discovery = self.discovery().await?;
        let state = random_token(32);
        let nonce = random_token(32);
        let verifier = random_token(64);
        {
            let mut pending = self.pending.lock();
            pending.retain(|_, p| p.created.elapsed() < PENDING_TTL);
            if pending.len() >= MAX_PENDING {
                return Err(OidcError::Refused(
                    "Too many sign-ins in progress; try again later".into(),
                ));
            }
            pending.insert(
                state.clone(),
                Pending {
                    nonce: nonce.clone(),
                    verifier: verifier.clone(),
                    created: Instant::now(),
                },
            );
        }
        let mut url = url::Url::parse(&discovery.authorization_endpoint)
            .map_err(|e| OidcError::Provider(format!("authorization endpoint: {e}")))?;
        let mut scopes: Vec<&str> = vec!["openid"];
        scopes.extend(
            self.config
                .scopes
                .iter()
                .map(String::as_str)
                .filter(|s| *s != "openid" && !s.is_empty()),
        );
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.config.client_id)
            .append_pair("redirect_uri", &self.config.redirect_uri)
            .append_pair("scope", &scopes.join(" "))
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &pkce_challenge(&verifier))
            .append_pair("code_challenge_method", "S256");
        Ok(url.into())
    }

    /// Finish a sign-in: redeem `code` for the pending sign-in of `state`
    /// and return the identity its ID token proves.
    pub async fn complete(&self, code: &str, state: &str) -> Result<Identity, OidcError> {
        let pending = self
            .pending
            .lock()
            .remove(state)
            .filter(|p| p.created.elapsed() < PENDING_TTL)
            .ok_or_else(|| OidcError::Refused("Unknown or expired sign-in; start again".into()))?;
        if code.is_empty() || code.len() > 4096 {
            return Err(OidcError::Refused("Missing authorization code".into()));
        }
        let discovery = self.discovery().await?;
        let id_token = self.redeem(&discovery, code, &pending.verifier).await?;
        let claims = self.verify_id_token(&discovery, &id_token, &pending.nonce).await?;
        Ok(self.identity(&claims))
    }

    /// The form body of the code redemption.
    fn redeem_form(&self, code: &str, verifier: &str) -> String {
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        form.append_pair("grant_type", "authorization_code")
            .append_pair("code", code)
            .append_pair("redirect_uri", &self.config.redirect_uri)
            .append_pair("client_id", &self.config.client_id)
            .append_pair("code_verifier", verifier);
        if let Some(secret) = &self.client_secret {
            form.append_pair("client_secret", secret);
        }
        form.finish()
    }

    async fn redeem(&self, discovery: &Discovery, code: &str, verifier: &str) -> Result<String, OidcError> {
        let form = self.redeem_form(code, verifier);
        let response = self
            .http
            .post(&discovery.token_endpoint)
            .header(reqwest::header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(reqwest::header::ACCEPT, "application/json")
            .body(form)
            .send()
            .await
            .map_err(|e| OidcError::Provider(format!("token endpoint: {e}")))?;
        if response.status().is_client_error() {
            return Err(OidcError::Refused(
                "The identity provider refused the authorization code".into(),
            ));
        }
        let body = read_json(response, "token endpoint").await?;
        body.get("id_token")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| OidcError::Provider("the token answer has no id_token".into()))
    }

    /// Check an ID token and return its claims.
    pub async fn verify_id_token(
        &self,
        discovery: &Discovery,
        token: &str,
        nonce: &str,
    ) -> Result<Map<String, Value>, OidcError> {
        let refused = |why: &str| OidcError::Refused(format!("The ID token was refused: {why}"));
        let header = decode_header(token).map_err(|_| refused("malformed"))?;
        if !ALLOWED_ALGS.contains(&header.alg) {
            return Err(refused("signature algorithm not allowed"));
        }
        let mut set = self.jwks(&discovery.jwks_uri, false).await?;
        let mut jwk = pick_key(&set, header.kid.as_deref()).cloned();
        if jwk.is_none() {
            set = self.jwks(&discovery.jwks_uri, true).await?;
            jwk = pick_key(&set, header.kid.as_deref()).cloned();
        }
        let jwk = jwk.ok_or_else(|| refused("no signing key matches"))?;
        if matches!(jwk.algorithm, AlgorithmParameters::OctetKey(_)) {
            return Err(refused("a symmetric key cannot verify an ID token"));
        }
        let key = DecodingKey::from_jwk(&jwk).map_err(|_| refused("unusable signing key"))?;
        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[&self.config.issuer]);
        validation.set_audience(&[&self.config.client_id]);
        validation.set_required_spec_claims(&["exp", "iat", "iss", "aud", "sub"]);
        validation.validate_nbf = true;
        validation.leeway = self.config.leeway_secs;
        let data = decode::<Map<String, Value>>(token, &key, &validation).map_err(|e| {
            let why = match e.kind() {
                jsonwebtoken::errors::ErrorKind::ExpiredSignature => "expired",
                jsonwebtoken::errors::ErrorKind::ImmatureSignature => "not yet valid",
                jsonwebtoken::errors::ErrorKind::InvalidIssuer => "wrong issuer",
                jsonwebtoken::errors::ErrorKind::InvalidAudience => "wrong audience",
                jsonwebtoken::errors::ErrorKind::InvalidSignature => "bad signature",
                jsonwebtoken::errors::ErrorKind::MissingRequiredClaim(_) => "a required claim is missing",
                _ => "invalid",
            };
            refused(why)
        })?;
        let claims = data.claims;
        if claims.get("nonce").and_then(Value::as_str) != Some(nonce) {
            return Err(refused("wrong nonce"));
        }
        let audiences = claim_strings(&claims, "aud");
        match claims.get("azp").and_then(Value::as_str) {
            Some(azp) if azp != self.config.client_id => return Err(refused("wrong authorized party")),
            None if audiences.len() > 1 => return Err(refused("several audiences and no authorized party")),
            _ => {}
        }
        if claims.get("sub").and_then(Value::as_str).is_none_or(str::is_empty) {
            return Err(refused("no subject"));
        }
        Ok(claims)
    }

    /// The identity of checked claims.
    #[must_use]
    pub fn identity(&self, claims: &Map<String, Value>) -> Identity {
        let subject = claims.get("sub").and_then(Value::as_str).unwrap_or_default().to_owned();
        let username = claims
            .get(&self.config.username_claim)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|u| valid_username(u))
            .map_or_else(|| fallback_username(&self.config.issuer, &subject), str::to_owned);
        Identity {
            issuer: self.config.issuer.clone(),
            subject,
            username,
            email: claims.get("email").and_then(Value::as_str).map(str::to_owned),
            groups: claim_strings(claims, &self.config.groups_claim),
        }
    }

    /// What the configured mappings give `groups`: the global role, the
    /// `(team name, team role)` memberships, and whether any mapping
    /// matched.
    #[must_use]
    pub fn map_groups(&self, groups: &[String]) -> (String, Vec<(String, String)>, bool) {
        let has = |value: &str| groups.iter().any(|g| g == value);
        let mut matched = false;
        let mut best: Option<Role> = None;
        let mut member_only = false;
        for m in self.config.role_mappings.iter().filter(|m| has(&m.value)) {
            matched = true;
            match Role::parse(&m.role) {
                Some(role) => best = Some(best.map_or(role, |b| b.max(role))),
                None => member_only = true,
            }
        }
        let role = best.map_or_else(
            || {
                if member_only {
                    crate::authz::MEMBER.to_owned()
                } else {
                    self.config.default_role.clone()
                }
            },
            |r| r.as_str().to_owned(),
        );
        let mut teams: Vec<(String, String)> = Vec::new();
        for m in self.config.team_mappings.iter().filter(|m| has(&m.value)) {
            matched = true;
            let role = Role::parse(&m.role).filter(|r| r.is_team_role());
            match (teams.iter_mut().find(|(t, _)| *t == m.team), role) {
                (Some(existing), Some(role)) => {
                    if Role::parse(&existing.1).is_none_or(|r| r < role) {
                        role.as_str().clone_into(&mut existing.1);
                    }
                }
                (None, Some(role)) => teams.push((m.team.clone(), role.as_str().to_owned())),
                (_, None) => {}
            }
        }
        (role, teams, matched)
    }
}

/// A username for an identity whose username claim is missing or unusable.
fn fallback_username(issuer: &str, subject: &str) -> String {
    let digest = hex::encode(Sha256::digest(format!("{issuer}\n{subject}").as_bytes()));
    format!("oidc-{}", digest.get(..16).unwrap_or(&digest))
}

/// The key of `kid`, or the only signing key when the token names none.
fn pick_key<'a>(set: &'a JwkSet, kid: Option<&str>) -> Option<&'a jsonwebtoken::jwk::Jwk> {
    let signing = |k: &&jsonwebtoken::jwk::Jwk| {
        !matches!(
            k.common.public_key_use,
            Some(PublicKeyUse::Encryption | PublicKeyUse::Other(_))
        )
    };
    kid.map_or_else(
        || {
            let mut keys = set.keys.iter().filter(signing);
            let first = keys.next();
            if keys.next().is_some() { None } else { first }
        },
        |kid| {
            set.keys
                .iter()
                .filter(signing)
                .find(|k| k.common.key_id.as_deref() == Some(kid))
        },
    )
}

async fn read_json(response: reqwest::Response, what: &str) -> Result<Value, OidcError> {
    let status = response.status();
    if !status.is_success() {
        return Err(OidcError::Provider(format!("{what} answered {status}")));
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|e| OidcError::Provider(format!("{what}: {e}")))?;
    if bytes.len() > MAX_PROVIDER_BODY {
        return Err(OidcError::Provider(format!("{what}: answer too large")));
    }
    serde_json::from_slice(&bytes).map_err(|e| OidcError::Provider(format!("{what}: not JSON: {e}")))
}

// ─── Handlers ────────────────────────────────────────────────────────────────

fn client(state: &AppState) -> ApiResult<&Arc<OidcClient>> {
    state
        .governance
        .oidc
        .as_ref()
        .ok_or_else(|| ApiError::NotFound("Single sign-on is not configured".into()))
}

fn check_rate(state: &AppState, peer: SocketAddr) -> ApiResult<()> {
    if let Some(limiter) = &state.login_rate_limiter
        && !limiter.check(crate::security::canonical_peer_ip(peer))
    {
        return Err(ApiError::TooManyRequests(
            "Too many login attempts, please try again later".into(),
        ));
    }
    Ok(())
}

/// `GET /api/auth/oidc`: whether single sign-on is offered, and its label.
pub async fn info(State(state): State<Arc<AppState>>) -> Json<Value> {
    let data = state.governance.oidc.as_ref().map_or_else(
        || json!({ "enabled": false }),
        |c| json!({ "enabled": true, "display_name": c.config().display_name }),
    );
    Json(json!({ "success": true, "data": data }))
}

/// `POST /api/auth/oidc/start`.
pub async fn start(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> ApiResult<Json<Value>> {
    check_rate(&state, peer)?;
    let url = client(&state)?.start().await?;
    Ok(Json(json!({ "success": true, "data": { "authorization_url": url } })))
}

#[derive(Debug, Deserialize)]
pub struct CallbackBody {
    pub code: String,
    pub state: String,
}

async fn audit_login(state: &AppState, username: &str, action: &str, detail: Value, ip: &str) {
    if let Err(e) = state
        .db
        .create_audit_log(
            Some(username),
            action,
            Some("admin_user"),
            Some(username),
            Some(detail),
            Some(ip),
        )
        .await
    {
        warn!(action, "audit_log write failed: {e}");
    }
}

/// The account of `identity`, created or brought up to date with the
/// configured mappings.
async fn provision(state: &AppState, client: &OidcClient, identity: &Identity) -> ApiResult<AdminUser> {
    let (role, teams, matched) = client.map_groups(&identity.groups);
    if client.config().require_mapping && !matched {
        return Err(ApiError::Unauthorized(
            "Your identity provider account is not mapped to any role or team here".into(),
        ));
    }
    let existing = state.db.get_oidc_user(&identity.issuer, &identity.subject).await?;
    let user = if let Some(user) = existing {
        if !user.is_active {
            return Err(ApiError::Unauthorized("Account disabled".into()));
        }
        state
            .db
            .update_admin_user(user.id, identity.email.as_deref(), Some(&role), None)
            .await?
            .ok_or_else(|| ApiError::Unauthorized("Account no longer exists".into()))?
    } else {
        if state.db.get_admin_user_by_username(&identity.username).await?.is_some() {
            return Err(ApiError::Conflict(format!(
                "An account named {} already exists and is not bound to this identity; an administrator must \
                 rename or remove it first",
                identity.username
            )));
        }
        state
            .db
            .create_oidc_user(
                &identity.username,
                identity.email.as_deref(),
                &identity.issuer,
                &identity.subject,
                &role,
            )
            .await?
    };
    let mut memberships: Vec<(uuid::Uuid, String)> = Vec::new();
    for (team, team_role) in teams {
        if let Some(t) = state.db.get_team_by_name(&team).await? {
            memberships.push((t.id, team_role));
        } else {
            warn!(team = %team, "an OIDC team mapping names a team that does not exist; skipped");
        }
    }
    state.db.replace_oidc_memberships(user.id, &memberships).await?;
    Ok(user)
}

/// `POST /api/auth/oidc/callback`: finish the sign-in, answer with a token
/// pair.
pub async fn callback(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(body): Json<CallbackBody>,
) -> ApiResult<Json<Value>> {
    check_rate(&state, peer)?;
    let client = Arc::clone(client(&state)?);
    let ip = crate::security::canonical_peer_ip(peer).to_string();
    let identity = match client.complete(&body.code, &body.state).await {
        Ok(identity) => identity,
        Err(e) => {
            audit_login(
                &state,
                "-",
                "oidc.login_failed",
                json!({ "reason": e.to_string() }),
                &ip,
            )
            .await;
            return Err(e.into());
        }
    };
    let user = match provision(&state, &client, &identity).await {
        Ok(user) => user,
        Err(e) => {
            audit_login(
                &state,
                &identity.username,
                "oidc.login_failed",
                json!({ "reason": e.to_string(), "subject_issuer": identity.issuer }),
                &ip,
            )
            .await;
            return Err(e);
        }
    };
    let session = issue_session(&state, &user).await?;
    state.db.update_admin_user_last_login(user.id).await?;
    audit_login(
        &state,
        &user.username,
        "oidc.login",
        json!({ "issuer": identity.issuer, "role": user.role, "groups": identity.groups.len() }),
        &ip,
    )
    .await;
    Ok(Json(json!({ "success": true, "data": session })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use waf_common::access_config::{OidcRoleMapping, OidcTeamMapping};

    fn client_with(config: OidcConfig) -> OidcClient {
        // reqwest is built without a TLS provider; the binary installs one.
        let _ = rustls::crypto::ring::default_provider().install_default();
        OidcClient {
            config,
            client_secret: None,
            http: reqwest::Client::new(),
            discovery: tokio::sync::Mutex::new(None),
            jwks: tokio::sync::Mutex::new(None),
            pending: parking_lot::Mutex::new(HashMap::new()),
        }
    }

    fn config() -> OidcConfig {
        OidcConfig {
            enabled: true,
            issuer: "https://idp.example.com".into(),
            client_id: "prx-waf".into(),
            redirect_uri: "https://waf.example.com/ui/oidc/callback".into(),
            role_mappings: vec![
                OidcRoleMapping {
                    value: "waf-admins".into(),
                    role: "admin".into(),
                },
                OidcRoleMapping {
                    value: "waf-viewers".into(),
                    role: "viewer".into(),
                },
            ],
            team_mappings: vec![
                OidcTeamMapping {
                    value: "shop-ops".into(),
                    team: "shop".into(),
                    role: "operator".into(),
                },
                OidcTeamMapping {
                    value: "shop-leads".into(),
                    team: "shop".into(),
                    role: "site_admin".into(),
                },
            ],
            ..OidcConfig::default()
        }
    }

    fn groups(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| (*n).to_owned()).collect()
    }

    #[test]
    fn pkce_matches_the_rfc_7636_example() {
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn groups_map_to_the_highest_role_and_strongest_team_role() {
        let c = client_with(config());
        let (role, teams, matched) = c.map_groups(&groups(&["waf-viewers", "waf-admins"]));
        assert_eq!(role, "admin");
        assert_eq!(teams, Vec::<(String, String)>::new());
        assert!(matched);
        let (role, teams, matched) = c.map_groups(&groups(&["shop-ops", "shop-leads"]));
        assert_eq!(role, "member", "the default role");
        assert_eq!(teams, vec![("shop".to_owned(), "site_admin".to_owned())]);
        assert!(matched);
        let (_, teams, matched) = c.map_groups(&groups(&["other"]));
        assert_eq!(teams, Vec::<(String, String)>::new());
        assert!(!matched);
    }

    #[test]
    fn a_missing_username_claim_falls_back_to_a_stable_name() {
        let c = client_with(config());
        let mut claims = Map::new();
        claims.insert("sub".into(), json!("abc"));
        claims.insert("groups".into(), json!("waf-admins"));
        let id = c.identity(&claims);
        assert!(id.username.starts_with("oidc-"));
        assert_eq!(id.username, c.identity(&claims).username);
        assert_eq!(id.groups, vec!["waf-admins".to_owned()]);
        claims.insert("preferred_username".into(), json!("bad name with spaces"));
        assert!(c.identity(&claims).username.starts_with("oidc-"));
        claims.insert("preferred_username".into(), json!("alice"));
        assert_eq!(c.identity(&claims).username, "alice");
    }

    #[test]
    fn a_token_without_a_kid_needs_a_single_signing_key() {
        let set: JwkSet = serde_json::from_value(json!({ "keys": [
            { "kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo", "kid": "a" },
            { "kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo", "kid": "b", "use": "enc" }
        ]}))
        .expect("key set");
        assert!(pick_key(&set, Some("a")).is_some());
        assert!(pick_key(&set, Some("b")).is_none(), "an encryption key never verifies");
        assert!(pick_key(&set, None).is_some(), "one signing key");
        assert!(pick_key(&set, Some("c")).is_none());
    }

    #[tokio::test]
    async fn a_callback_with_an_unknown_state_is_refused_before_any_request() {
        let c = client_with(config());
        let e = c.complete("code", "never-started").await.expect_err("refused");
        assert!(matches!(e, OidcError::Refused(_)), "{e}");
    }
}
