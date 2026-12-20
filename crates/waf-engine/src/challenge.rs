//! The interactive challenge (B07): a self-hosted proof-of-work page, its
//! verification, and the signed clearance cookie it earns.
//!
//! # Flow
//!
//! 1. A custom rule with action `challenge` matches a request. A request
//!    carrying a valid clearance cookie passes the rule and the pipeline goes
//!    on. A browser navigation (GET or HEAD, `Accept` naming `text/html`, a
//!    path outside the site's API prefixes) is answered with the page; any
//!    other request gets the site's non-interactive policy.
//! 2. The page holds a signed challenge token. Its script finds a counter
//!    `n` such that `SHA-256(token ":" n)` starts with `difficulty` zero bits
//!    and posts `t`, `n` and the original path to [`CHALLENGE_PATH`].
//! 3. The WAF verifies the token (signature, site, client binding, age,
//!    difficulty) and the work, sets the clearance cookie and answers `303`
//!    to the original path, which must be a same-origin relative path.
//!
//! # What is signed
//!
//! Token and cookie are HMAC-SHA256 tags under the installation secret over
//! the site code, the client binding (the address, or its network under
//! [`IpBinding::Prefix`]), a digest of the `User-Agent` and an expiry, so a
//! cookie replayed from another network, another browser or for another site
//! does not verify. Tags are compared in constant time
//! ([`hmac::Mac::verify_slice`]); a check costs one HMAC.
//!
//! # Keys
//!
//! One current key and, during a rotation, the previous one, each named by
//! a short id carried in the token and the cookie. The previous key is
//! accepted for one clearance lifetime after the keyring was loaded, which
//! is as long as any cookie it signed can live; after that it is ignored.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use dashmap::DashMap;
use hmac::{Hmac, KeyInit, Mac};
use rand::RngCore;
use serde::Serialize;
use sha2::{Digest, Sha256};
use waf_common::RequestCtx;
use waf_common::challenge::{CHALLENGE_PATH, CLEARANCE_COOKIE, ChallengeConfig, IpBinding};
use waf_common::metrics::ClearanceCheck;

type HmacSha256 = Hmac<Sha256>;

/// Environment variable holding the installation secret.
pub const SECRET_ENV: &str = "PRXWAF_CHALLENGE_SECRET";
/// Environment variable holding the previous secret during a rotation.
pub const PREVIOUS_SECRET_ENV: &str = "PRXWAF_CHALLENGE_SECRET_PREVIOUS";
/// Shortest accepted secret, in bytes.
pub const MIN_SECRET_LEN: usize = 32;
/// How long a challenge token may be solved after its page was answered.
pub const TOKEN_TTL: Duration = Duration::from_secs(300);
/// Longest original path the verification redirects back to.
pub const MAX_RETURN_PATH_LEN: usize = 2048;
/// Longest query the verification endpoint reads.
const MAX_VERIFY_QUERY_LEN: usize = 4096;
/// Most `prxwaf_clearance` cookies of one request that are checked.
const MAX_CLEARANCE_COOKIES: usize = 4;
/// Longest cookie value that is checked.
const MAX_COOKIE_LEN: usize = 256;
/// Longest counter (decimal digits) a solution may carry.
const MAX_COUNTER_DIGITS: usize = 20;

/// One signing key.
#[derive(Clone)]
struct Key {
    /// First four bytes of SHA-256 of the secret, hex: names the key in a
    /// token or cookie without revealing anything usable.
    id: String,
    secret: Vec<u8>,
}

impl Key {
    fn new(secret: &[u8]) -> Self {
        let digest = Sha256::digest(secret);
        Self {
            id: hex::encode(digest.get(..4).unwrap_or_default()),
            secret: secret.to_vec(),
        }
    }

    fn mac(&self) -> Option<HmacSha256> {
        HmacSha256::new_from_slice(&self.secret).ok()
    }

    fn tag(&self, message: &str) -> String {
        self.mac().map_or_else(String::new, |mut mac| {
            mac.update(message.as_bytes());
            URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
        })
    }

    /// Constant-time comparison of `tag` (base64url) with this key's tag of
    /// `message`.
    fn verify(&self, message: &str, tag: &str) -> bool {
        let Ok(raw) = URL_SAFE_NO_PAD.decode(tag) else {
            return false;
        };
        self.mac().is_some_and(|mut mac| {
            mac.update(message.as_bytes());
            mac.verify_slice(&raw).is_ok()
        })
    }
}

/// The keys clearance cookies and challenge tokens are signed with.
#[derive(Clone)]
pub struct ChallengeKeyring {
    current: Key,
    previous: Option<Key>,
    /// Unix seconds this keyring was loaded: the previous key is accepted
    /// until one clearance lifetime after it.
    loaded_at: u64,
    /// Whether the current key was made up at startup rather than configured.
    ephemeral: bool,
}

impl std::fmt::Debug for ChallengeKeyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChallengeKeyring")
            .field("current", &self.current.id)
            .field("previous", &self.previous.as_ref().map(|k| k.id.as_str()))
            .field("loaded_at", &self.loaded_at)
            .field("ephemeral", &self.ephemeral)
            .finish()
    }
}

impl ChallengeKeyring {
    /// A keyring from configured secrets, loaded at `now` (Unix seconds).
    ///
    /// # Errors
    ///
    /// When a secret is shorter than [`MIN_SECRET_LEN`] bytes or both are the
    /// same.
    pub fn new(current: &[u8], previous: Option<&[u8]>, now: u64) -> Result<Self, String> {
        if current.len() < MIN_SECRET_LEN {
            return Err(format!(
                "{SECRET_ENV} must be at least {MIN_SECRET_LEN} bytes, got {}",
                current.len()
            ));
        }
        if let Some(previous) = previous {
            if previous.len() < MIN_SECRET_LEN {
                return Err(format!(
                    "{PREVIOUS_SECRET_ENV} must be at least {MIN_SECRET_LEN} bytes, got {}",
                    previous.len()
                ));
            }
            if previous == current {
                return Err(format!("{PREVIOUS_SECRET_ENV} is the same secret as {SECRET_ENV}"));
            }
        }
        Ok(Self {
            current: Key::new(current),
            previous: previous.map(Key::new),
            loaded_at: now,
            ephemeral: false,
        })
    }

    /// A keyring with a random secret: clearances do not survive a restart
    /// and are not honoured by other cluster nodes.
    #[must_use]
    pub fn random() -> Self {
        let mut secret = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut secret);
        Self {
            current: Key::new(&secret),
            previous: None,
            loaded_at: unix_secs(SystemTime::now()),
            ephemeral: true,
        }
    }

    /// The keyring the environment configures ([`SECRET_ENV`],
    /// [`PREVIOUS_SECRET_ENV`]), `None` when no secret is set.
    ///
    /// # Errors
    ///
    /// When a configured secret is refused by [`Self::new`], or the previous
    /// secret is set without a current one.
    pub fn from_env() -> Result<Option<Self>, String> {
        let read = |name: &str| std::env::var(name).ok().filter(|v| !v.trim().is_empty());
        let current = read(SECRET_ENV);
        let previous = read(PREVIOUS_SECRET_ENV);
        match (current, previous) {
            (None, None) => Ok(None),
            (None, Some(_)) => Err(format!("{PREVIOUS_SECRET_ENV} is set but {SECRET_ENV} is not")),
            (Some(current), previous) => Self::new(
                current.trim().as_bytes(),
                previous.as_deref().map(|p| p.trim().as_bytes()),
                unix_secs(SystemTime::now()),
            )
            .map(Some),
        }
    }

    /// Whether the current secret was made up at startup.
    #[must_use]
    pub const fn is_ephemeral(&self) -> bool {
        self.ephemeral
    }

    /// Id of the current key (not secret).
    #[must_use]
    pub fn current_key_id(&self) -> &str {
        &self.current.id
    }

    /// The key named `id`, at `now`, for a clearance lifetime of `ttl`
    /// seconds: the previous key only within one lifetime of the rotation.
    fn key(&self, id: &str, now: u64, ttl: u64) -> Option<&Key> {
        if self.current.id == id {
            return Some(&self.current);
        }
        self.previous
            .as_ref()
            .filter(|k| k.id == id && now < self.loaded_at.saturating_add(ttl))
    }
}

/// Maximum number of consumed challenge nonces retained in memory before
/// opportunistic expiry pruning runs.
const MAX_USED_NONCES: usize = 65_536;

/// Snapshot of per-site challenge counters returned by the admin stats API.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ChallengeStats {
    pub issued: u64,
    pub solved: u64,
    pub non_interactive: u64,
    pub failed_expired: u64,
    pub failed_bad_pow: u64,
    pub failed_replay: u64,
    pub failed_bad_token: u64,
    pub failed_too_easy: u64,
    pub failed_malformed: u64,
}

#[derive(Default)]
struct SiteCounters {
    issued: AtomicU64,
    solved: AtomicU64,
    non_interactive: AtomicU64,
    failed_expired: AtomicU64,
    failed_bad_pow: AtomicU64,
    failed_replay: AtomicU64,
    failed_bad_token: AtomicU64,
    failed_too_easy: AtomicU64,
    failed_malformed: AtomicU64,
}

impl SiteCounters {
    fn snapshot(&self) -> ChallengeStats {
        ChallengeStats {
            issued: self.issued.load(Ordering::Relaxed),
            solved: self.solved.load(Ordering::Relaxed),
            non_interactive: self.non_interactive.load(Ordering::Relaxed),
            failed_expired: self.failed_expired.load(Ordering::Relaxed),
            failed_bad_pow: self.failed_bad_pow.load(Ordering::Relaxed),
            failed_replay: self.failed_replay.load(Ordering::Relaxed),
            failed_bad_token: self.failed_bad_token.load(Ordering::Relaxed),
            failed_too_easy: self.failed_too_easy.load(Ordering::Relaxed),
            failed_malformed: self.failed_malformed.load(Ordering::Relaxed),
        }
    }
}

/// The installation's challenge keys, replay guard, and per-site stats.
pub struct ChallengeService {
    keyring: ArcSwap<ChallengeKeyring>,
    /// Consumed token nonces mapped to their expiry timestamp (Unix ms).
    used_nonces: DashMap<String, u64>,
    /// Per-host challenge event counters.
    site_stats: DashMap<String, SiteCounters>,
}

impl Default for ChallengeService {
    fn default() -> Self {
        Self::new(ChallengeKeyring::random())
    }
}

impl ChallengeService {
    #[must_use]
    pub fn new(keyring: ChallengeKeyring) -> Self {
        Self {
            keyring: ArcSwap::from_pointee(keyring),
            used_nonces: DashMap::new(),
            site_stats: DashMap::new(),
        }
    }

    /// Replace the keys (startup, or a rotation).
    pub fn set_keyring(&self, keyring: ChallengeKeyring) {
        self.keyring.store(std::sync::Arc::new(keyring));
    }

    /// The keys in force.
    #[must_use]
    pub fn keyring(&self) -> std::sync::Arc<ChallengeKeyring> {
        self.keyring.load_full()
    }

    /// Mark `nonce` as consumed until `expires_ms`. Returns `false` if this
    /// nonce was already consumed and has not yet expired (replay attempt).
    pub fn consume_nonce(&self, nonce: &str, now_ms: u64, expires_ms: u64) -> bool {
        if self.used_nonces.len() >= MAX_USED_NONCES {
            self.used_nonces.retain(|_, exp| *exp > now_ms);
            if self.used_nonces.len() >= MAX_USED_NONCES {
                self.used_nonces.clear();
            }
        }
        let mut fresh = true;
        self.used_nonces
            .entry(nonce.to_owned())
            .and_modify(|existing_exp| {
                if *existing_exp > now_ms {
                    fresh = false;
                } else {
                    *existing_exp = expires_ms;
                }
            })
            .or_insert(expires_ms);
        fresh
    }

    pub fn record_issued(&self, host_code: &str) {
        self.site_stats
            .entry(host_code.to_owned())
            .or_default()
            .issued
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_solved(&self, host_code: &str) {
        self.site_stats
            .entry(host_code.to_owned())
            .or_default()
            .solved
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_non_interactive(&self, host_code: &str) {
        self.site_stats
            .entry(host_code.to_owned())
            .or_default()
            .non_interactive
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_malformed(&self, host_code: &str) {
        self.site_stats
            .entry(host_code.to_owned())
            .or_default()
            .failed_malformed
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_solve_error(&self, host_code: &str, err: SolveError) {
        let entry = self.site_stats.entry(host_code.to_owned()).or_default();
        match err {
            SolveError::Expired => entry.failed_expired.fetch_add(1, Ordering::Relaxed),
            SolveError::InsufficientWork => entry.failed_bad_pow.fetch_add(1, Ordering::Relaxed),
            SolveError::Replay => entry.failed_replay.fetch_add(1, Ordering::Relaxed),
            SolveError::BadToken => entry.failed_bad_token.fetch_add(1, Ordering::Relaxed),
            SolveError::TooEasy => entry.failed_too_easy.fetch_add(1, Ordering::Relaxed),
        };
    }

    #[must_use]
    pub fn stats(&self, host_code: &str) -> ChallengeStats {
        self.site_stats
            .get(host_code)
            .map_or_else(ChallengeStats::default, |c| c.snapshot())
    }
}

// ─── Binding ──────────────────────────────────────────────────────────────────

/// What a clearance is bound to on the network side.
#[must_use]
pub fn ip_binding(cfg: &ChallengeConfig, ip: IpAddr) -> String {
    match (cfg.ip_binding, ip) {
        (IpBinding::Ip, ip) => ip.to_string(),
        (IpBinding::Prefix, IpAddr::V4(v4)) => {
            let bits = u32::from(cfg.ipv4_prefix.min(32));
            let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
            format!("{}/{}", std::net::Ipv4Addr::from(u32::from(v4) & mask), cfg.ipv4_prefix)
        }
        (IpBinding::Prefix, IpAddr::V6(v6)) => {
            let bits = u32::from(cfg.ipv6_prefix.min(128));
            let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
            format!(
                "{}/{}",
                std::net::Ipv6Addr::from(u128::from(v6) & mask),
                cfg.ipv6_prefix
            )
        }
    }
}

/// Digest of a `User-Agent`, as bound into a token or cookie.
fn ua_digest(user_agent: &str) -> String {
    hex::encode(Sha256::digest(user_agent.as_bytes()).get(..16).unwrap_or_default())
}

/// The request facts a token or cookie is bound to.
#[derive(Debug, Clone, Copy)]
pub struct Binding<'a> {
    pub site: &'a str,
    pub ip: IpAddr,
    pub user_agent: &'a str,
}

impl<'a> Binding<'a> {
    /// The binding of `ctx`.
    #[must_use]
    pub fn of(ctx: &'a RequestCtx) -> Self {
        Self {
            site: &ctx.host_config.code,
            ip: ctx.client_ip,
            user_agent: ctx.headers.get("user-agent").map_or("", String::as_str),
        }
    }

    fn render(&self, cfg: &ChallengeConfig) -> String {
        format!(
            "{}\n{}\n{}",
            self.site,
            ip_binding(cfg, self.ip),
            ua_digest(self.user_agent)
        )
    }
}

// ─── Clearance cookie ─────────────────────────────────────────────────────────

fn clearance_message(binding: &Binding<'_>, cfg: &ChallengeConfig, expires: u64) -> String {
    format!("prxwaf-clearance-v1\n{expires}\n{}", binding.render(cfg))
}

/// A clearance cookie value for `binding`, valid until `now + ttl`.
#[must_use]
pub fn issue_clearance(keys: &ChallengeKeyring, cfg: &ChallengeConfig, binding: &Binding<'_>, now: u64) -> String {
    let expires = now.saturating_add(cfg.clearance_ttl_secs);
    let tag = keys.current.tag(&clearance_message(binding, cfg, expires));
    format!("1.{expires}.{}.{tag}", keys.current.id)
}

/// Check one clearance cookie value.
#[must_use]
pub fn check_clearance(
    keys: &ChallengeKeyring,
    cfg: &ChallengeConfig,
    binding: &Binding<'_>,
    value: &str,
    now: u64,
) -> ClearanceCheck {
    if value.len() > MAX_COOKIE_LEN {
        return ClearanceCheck::Rejected;
    }
    let mut parts = value.split('.');
    let (Some("1"), Some(expires), Some(kid), Some(tag), None) =
        (parts.next(), parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return ClearanceCheck::Rejected;
    };
    let Ok(expires) = expires.parse::<u64>() else {
        return ClearanceCheck::Rejected;
    };
    let Some(key) = keys.key(kid, now, cfg.clearance_ttl_secs) else {
        return ClearanceCheck::Rejected;
    };
    if !key.verify(&clearance_message(binding, cfg, expires), tag) {
        return ClearanceCheck::Rejected;
    }
    // Signed by us, so `expires` is ours; a lifetime shortened since it was
    // issued still applies.
    if now >= expires || expires.saturating_sub(now) > cfg.clearance_ttl_secs {
        return ClearanceCheck::Expired;
    }
    ClearanceCheck::Valid
}

/// The best result among the clearance cookies of a `Cookie` header, `None`
/// when it carries none.
#[must_use]
pub fn check_cookie_header(
    keys: &ChallengeKeyring,
    cfg: &ChallengeConfig,
    binding: &Binding<'_>,
    cookie_header: &str,
    now: u64,
) -> Option<ClearanceCheck> {
    let mut best = None;
    let values = cookie_header
        .split(';')
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(|(name, _)| name.trim() == CLEARANCE_COOKIE)
        .map(|(_, value)| value.trim().trim_matches('"'))
        .take(MAX_CLEARANCE_COOKIES);
    for value in values {
        let result = check_clearance(keys, cfg, binding, value, now);
        match result {
            ClearanceCheck::Valid => return Some(result),
            ClearanceCheck::Expired => best = Some(result),
            ClearanceCheck::Rejected => {
                if best.is_none() {
                    best = Some(result);
                }
            }
        }
    }
    best
}

/// The `Set-Cookie` value for a clearance.
#[must_use]
pub fn set_cookie_value(value: &str, cfg: &ChallengeConfig, secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!(
        "{CLEARANCE_COOKIE}={value}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{secure}",
        cfg.clearance_ttl_secs
    )
}

// ─── Challenge token and proof of work ────────────────────────────────────────

fn token_message(binding: &Binding<'_>, cfg: &ChallengeConfig, issued_ms: u64, difficulty: u8, nonce: &str) -> String {
    format!(
        "prxwaf-challenge-v1\n{issued_ms}\n{difficulty}\n{nonce}\n{}",
        binding.render(cfg)
    )
}

/// A challenge token for `binding`, issued at `now_ms` (Unix milliseconds).
#[must_use]
pub fn issue_token(keys: &ChallengeKeyring, cfg: &ChallengeConfig, binding: &Binding<'_>, now_ms: u64) -> String {
    let mut nonce = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let nonce = hex::encode(nonce);
    let tag = keys
        .current
        .tag(&token_message(binding, cfg, now_ms, cfg.difficulty, &nonce));
    format!("1.{now_ms}.{}.{nonce}.{}.{tag}", cfg.difficulty, keys.current.id)
}

/// Leading zero bits of `SHA-256(token ":" counter)`.
#[must_use]
pub fn work_bits(token: &str, counter: &str) -> u32 {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hasher.update(b":");
    hasher.update(counter.as_bytes());
    let digest = hasher.finalize();
    let mut bits = 0;
    for byte in digest {
        if byte == 0 {
            bits += 8;
        } else {
            bits += byte.leading_zeros();
            break;
        }
    }
    bits
}

/// Why a posted solution was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SolveError {
    /// Not a token this WAF issued for this site and client.
    BadToken,
    /// Older than [`TOKEN_TTL`] or from the future.
    Expired,
    /// Issued at a difficulty below the site's current one.
    TooEasy,
    /// The counter does not reach the difficulty.
    InsufficientWork,
    /// The token's single-use nonce was already redeemed.
    Replay,
}

/// Extract the nonce component of a v1 challenge token without re-verifying.
#[must_use]
pub fn token_nonce(token: &str) -> Option<&str> {
    let mut parts = token.split('.');
    match (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) {
        (Some("1"), Some(_), Some(_), Some(nonce), Some(_), Some(_), None) if !nonce.is_empty() => Some(nonce),
        _ => None,
    }
}

/// Verify a posted solution; the time since the token was issued on success.
///
/// # Errors
///
/// [`SolveError`] says which check failed.
pub fn verify_solution(
    keys: &ChallengeKeyring,
    cfg: &ChallengeConfig,
    binding: &Binding<'_>,
    token: &str,
    counter: &str,
    now_ms: u64,
) -> Result<Duration, SolveError> {
    if token.len() > 256 {
        return Err(SolveError::BadToken);
    }
    let mut parts = token.split('.');
    let (Some("1"), Some(issued), Some(difficulty), Some(nonce), Some(kid), Some(tag), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(SolveError::BadToken);
    };
    let (Ok(issued_ms), Ok(difficulty)) = (issued.parse::<u64>(), difficulty.parse::<u8>()) else {
        return Err(SolveError::BadToken);
    };
    let ttl_ms = u64::try_from(TOKEN_TTL.as_millis()).unwrap_or(u64::MAX);
    let Some(key) = keys.key(kid, now_ms / 1000, TOKEN_TTL.as_secs().max(cfg.clearance_ttl_secs)) else {
        return Err(SolveError::BadToken);
    };
    if !key.verify(&token_message(binding, cfg, issued_ms, difficulty, nonce), tag) {
        return Err(SolveError::BadToken);
    }
    if issued_ms > now_ms.saturating_add(5_000) || now_ms.saturating_sub(issued_ms) > ttl_ms {
        return Err(SolveError::Expired);
    }
    if difficulty < cfg.difficulty {
        return Err(SolveError::TooEasy);
    }
    if counter.is_empty() || counter.len() > MAX_COUNTER_DIGITS || !counter.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SolveError::InsufficientWork);
    }
    if work_bits(token, counter) < u32::from(difficulty) {
        return Err(SolveError::InsufficientWork);
    }
    Ok(Duration::from_millis(now_ms.saturating_sub(issued_ms)))
}

// ─── Return path ──────────────────────────────────────────────────────────────

/// `path` when it is a same-origin relative path the verification may redirect to.
///
/// It starts with exactly one `/`, carries no backslash, whitespace or
/// control character (a browser strips tabs and newlines, which would turn
/// `/\t/evil` into `//evil`) and is at most [`MAX_RETURN_PATH_LEN`] bytes.
/// Anything else, `None`.
#[must_use]
pub fn validate_return_path(path: &str) -> Option<&str> {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_RETURN_PATH_LEN || bytes.first() != Some(&b'/') {
        return None;
    }
    if matches!(bytes.get(1), Some(b'/' | b'\\')) {
        return None;
    }
    if path.chars().any(|c| c == '\\' || c.is_whitespace() || c.is_control()) {
        return None;
    }
    Some(path)
}

/// Strict percent-decoding of a form/query value: `None` on a malformed escape
/// or text that is not UTF-8. Decodes `+` to space for `application/x-www-form-urlencoded`.
fn percent_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let hex = bytes.get(i + 1..i + 3)?;
            let text = std::str::from_utf8(hex).ok()?;
            out.push(u8::from_str_radix(text, 16).ok()?);
            i += 3;
        } else if b == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// The `t`, `n` and `r` parameters of a verification request.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Submission {
    pub token: String,
    pub counter: String,
    pub return_path: String,
}

/// Read a verification query; `None` when it is too long or malformed.
#[must_use]
pub fn parse_submission(query: &str) -> Option<Submission> {
    if query.len() > MAX_VERIFY_QUERY_LEN {
        return None;
    }
    let mut out = Submission::default();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let value = percent_decode(value)?;
        match name {
            "t" => out.token = value,
            "n" => out.counter = value,
            "r" => out.return_path = value,
            _ => {}
        }
    }
    Some(out)
}

// ─── Who gets the page ────────────────────────────────────────────────────────

/// Whether `ctx` is an interactive top-level browser `GET` navigation that can
/// safely be shown the proof-of-work page.
///
/// Rejects `HEAD`, side-effecting methods (`POST`/`PUT`/`DELETE`/`PATCH`),
/// `XMLHttpRequest`, non-navigate `Sec-Fetch-Mode` (`cors`, `no-cors`,
/// `same-origin`), and non-document `Sec-Fetch-Dest` so programmatic API /
/// fetch calls follow the deterministic `non_interactive` policy instead of
/// receiving HTML or triggering side-effect replays.
#[must_use]
pub fn is_browser_navigation(ctx: &RequestCtx, cfg: &ChallengeConfig) -> bool {
    if !ctx.method.eq_ignore_ascii_case("GET") {
        return false;
    }
    let accepts_html = ctx
        .headers
        .get("accept")
        .is_some_and(|a| a.to_ascii_lowercase().contains("text/html"));
    if !accepts_html {
        return false;
    }
    if ctx
        .headers
        .get("x-requested-with")
        .is_some_and(|v| v.eq_ignore_ascii_case("xmlhttprequest"))
    {
        return false;
    }
    if ctx
        .headers
        .get("sec-fetch-mode")
        .is_some_and(|v| !v.trim().eq_ignore_ascii_case("navigate"))
    {
        return false;
    }
    if ctx
        .headers
        .get("sec-fetch-dest")
        .is_some_and(|v| !v.trim().eq_ignore_ascii_case("document"))
    {
        return false;
    }
    !cfg.is_api_path(&ctx.path) && ctx.path != CHALLENGE_PATH
}

/// The original target of `ctx` (path and query), when it is a valid return
/// path; `/` otherwise.
#[must_use]
pub fn return_target(ctx: &RequestCtx) -> String {
    let target = if ctx.query.is_empty() {
        ctx.path.clone()
    } else {
        format!("{}?{}", ctx.path, ctx.query)
    };
    validate_return_path(&target).map_or_else(|| "/".to_owned(), str::to_owned)
}

// ─── Responses ────────────────────────────────────────────────────────────────

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// The headers every WAF-answered challenge response carries.
fn common_headers(content_type: Option<&str>, csp_nonce: Option<&str>) -> Vec<(String, String)> {
    let mut headers = vec![
        ("cache-control".to_owned(), "no-store".to_owned()),
        ("x-content-type-options".to_owned(), "nosniff".to_owned()),
        ("x-frame-options".to_owned(), "DENY".to_owned()),
        ("referrer-policy".to_owned(), "same-origin".to_owned()),
    ];
    if let Some(ct) = content_type {
        headers.push(("content-type".to_owned(), ct.to_owned()));
    }
    let csp = csp_nonce.map_or_else(
        || "default-src 'none'; frame-ancestors 'none'".to_owned(),
        |nonce| {
            format!(
                "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; form-action 'self'; \
                 base-uri 'none'; frame-ancestors 'none'"
            )
        },
    );
    headers.push(("content-security-policy".to_owned(), csp));
    headers
}

/// The challenge page: status, headers and body.
#[must_use]
pub fn page_response(token: &str, difficulty: u8, return_path: &str) -> (u16, Vec<(String, String)>, String) {
    let mut nonce = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let nonce = URL_SAFE_NO_PAD.encode(nonce);
    let body = PAGE_TEMPLATE
        .replace("{{NONCE}}", &nonce)
        .replace("{{TOKEN}}", &html_escape(token))
        .replace("{{DIFFICULTY}}", &difficulty.to_string())
        .replace("{{RETURN}}", &html_escape(return_path))
        .replace("{{ACTION}}", CHALLENGE_PATH)
        .replace("{{SCRIPT}}", PAGE_SCRIPT);
    (
        403,
        common_headers(Some("text/html; charset=utf-8"), Some(&nonce)),
        body,
    )
}

/// The answer to a verified solution: `303` to `return_path` with the
/// clearance cookie.
#[must_use]
pub fn solved_response(return_path: &str, set_cookie: String) -> (u16, Vec<(String, String)>, String) {
    let mut headers = common_headers(None, None);
    headers.push(("location".to_owned(), return_path.to_owned()));
    headers.push(("set-cookie".to_owned(), set_cookie));
    (303, headers, String::new())
}

/// The answer to a refused solution or a malformed verification request.
#[must_use]
pub fn failed_response(status: u16, reason: &str) -> (u16, Vec<(String, String)>, String) {
    (
        status,
        common_headers(Some("text/plain; charset=utf-8"), None),
        format!("Verification failed: {reason}. Go back and reload the page to try again.\n"),
    )
}

/// HTML retry page for browsers when a challenge submission expires or fails,
/// with a safe link back to the validated original path.
#[must_use]
pub fn failed_response_html(status: u16, reason: &str, return_path: &str) -> (u16, Vec<(String, String)>, String) {
    let safe_target = validate_return_path(return_path).unwrap_or("/");
    let escaped_reason = html_escape(reason);
    let escaped_target = html_escape(safe_target);
    let body = format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <meta name=\"robots\" content=\"noindex, nofollow\">\
         <title>Verification Failed</title></head><body>\
         <main><h1>Verification failed</h1><p>{escaped_reason}</p>\
         <p><a href=\"{escaped_target}\">Try again</a></p></main></body></html>\n"
    );
    (status, common_headers(Some("text/html; charset=utf-8"), None), body)
}

/// Seconds since the Unix epoch.
#[must_use]
pub fn unix_secs(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Milliseconds since the Unix epoch.
#[must_use]
pub fn unix_millis(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

const PAGE_TEMPLATE: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Checking your browser</title>
<style nonce="{{NONCE}}">
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:#f8fafc;color:#1e293b;margin:0;display:flex;min-height:100vh;align-items:center;justify-content:center}
main{max-width:28rem;padding:2rem;text-align:center}
h1{font-size:1.25rem;margin:0 0 .75rem}
p{margin:.5rem 0;color:#475569;font-size:.95rem}
</style>
</head>
<body>
<main id="prxwaf-challenge" data-token="{{TOKEN}}" data-difficulty="{{DIFFICULTY}}" data-return="{{RETURN}}" data-action="{{ACTION}}">
<h1>Checking your browser</h1>
<p id="prxwaf-status">This takes a moment and happens once per session.</p>
<noscript><p>JavaScript is required to continue to this site.</p></noscript>
</main>
<script nonce="{{NONCE}}">{{SCRIPT}}</script>
</body>
</html>
"#;

/// The proof of work, run by the page.
///
/// SHA-256 in plain JavaScript (Web Crypto is only available on secure
/// origins and is asynchronous), counters tried in slices so the page stays
/// responsive, then the solution posted as a form so the `303` and its cookie
/// are handled by the browser.
pub const PAGE_SCRIPT: &str = r"(function(){
var K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
var W=new Uint32Array(64);
function h0(s){
var len=s.length,words=(((len+8)>>6)+1)<<4,m=new Uint32Array(words),i,t;
for(i=0;i<len;i++){m[i>>2]|=(s.charCodeAt(i)&255)<<(24-(i&3)*8);}
m[len>>2]|=0x80<<(24-(len&3)*8);
m[words-1]=len*8;
var H=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
for(var o=0;o<words;o+=16){
for(t=0;t<16;t++){W[t]=m[o+t];}
for(t=16;t<64;t++){var x=W[t-15],y=W[t-2];
var s0=((x>>>7)|(x<<25))^((x>>>18)|(x<<14))^(x>>>3);
var s1=((y>>>17)|(y<<15))^((y>>>19)|(y<<13))^(y>>>10);
W[t]=(W[t-16]+s0+W[t-7]+s1)|0;}
var a=H[0],b=H[1],c=H[2],d=H[3],e=H[4],f=H[5],g=H[6],h=H[7];
for(t=0;t<64;t++){
var t1=(h+(((e>>>6)|(e<<26))^((e>>>11)|(e<<21))^((e>>>25)|(e<<7)))+((e&f)^(~e&g))+K[t]+W[t])|0;
var t2=((((a>>>2)|(a<<30))^((a>>>13)|(a<<19))^((a>>>22)|(a<<10)))+((a&b)^(a&c)^(b&c)))|0;
h=g;g=f;f=e;e=(d+t1)|0;d=c;c=b;b=a;a=(t1+t2)|0;}
H[0]=(H[0]+a)|0;H[1]=(H[1]+b)|0;H[2]=(H[2]+c)|0;H[3]=(H[3]+d)|0;
H[4]=(H[4]+e)|0;H[5]=(H[5]+f)|0;H[6]=(H[6]+g)|0;H[7]=(H[7]+h)|0;}
return H[0]>>>0;}
var el=document.getElementById('prxwaf-challenge');
if(!el){return;}
var tok=el.getAttribute('data-token'),bits=+el.getAttribute('data-difficulty'),ret=el.getAttribute('data-return'),act=el.getAttribute('data-action');
var n=0;
function addField(f,name,val){var i=document.createElement('input');i.type='hidden';i.name=name;i.value=val;f.appendChild(i);}
function done(){
var f=document.createElement('form');
f.method='POST';
f.action=act;
f.enctype='application/x-www-form-urlencoded';
addField(f,'t',tok);addField(f,'n',String(n));addField(f,'r',ret);
document.body.appendChild(f);f.submit();}
function step(){
for(var end=n+20000;n<end;n++){if(Math.clz32(h0(tok+':'+n))>=bits){done();return;}}
setTimeout(step,0);}
if(typeof self!=='undefined'&&self.__prxwafTest){self.__prxwafTest(h0);return;}
step();
})();";

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn keys() -> ChallengeKeyring {
        ChallengeKeyring::new(&[7u8; 32], None, NOW).unwrap()
    }

    fn binding(ip: &str, ua: &'static str) -> Binding<'static> {
        Binding {
            site: "shop",
            ip: ip.parse().unwrap(),
            user_agent: ua,
        }
    }

    fn solve(token: &str, difficulty: u8) -> String {
        (0u64..u64::from(u32::MAX))
            .map(|n| n.to_string())
            .find(|n| work_bits(token, n) >= u32::from(difficulty))
            .unwrap()
    }

    #[test]
    fn a_clearance_verifies_for_its_binding_only() {
        let cfg = ChallengeConfig::default();
        let keys = keys();
        let b = binding("203.0.113.7", "Mozilla/5.0 A");
        let cookie = issue_clearance(&keys, &cfg, &b, NOW);
        assert_eq!(
            check_clearance(&keys, &cfg, &b, &cookie, NOW + 10),
            ClearanceCheck::Valid
        );
        // Same /24 under the default prefix binding.
        let same_net = binding("203.0.113.200", "Mozilla/5.0 A");
        assert_eq!(
            check_clearance(&keys, &cfg, &same_net, &cookie, NOW),
            ClearanceCheck::Valid
        );
        for other in [
            binding("198.51.100.7", "Mozilla/5.0 A"),
            binding("203.0.113.7", "curl/8"),
            Binding { site: "blog", ..b },
        ] {
            assert_eq!(
                check_clearance(&keys, &cfg, &other, &cookie, NOW),
                ClearanceCheck::Rejected,
                "{other:?}"
            );
        }
        // Exact-address binding refuses the neighbour.
        let exact = ChallengeConfig {
            ip_binding: IpBinding::Ip,
            ..ChallengeConfig::default()
        };
        let cookie = issue_clearance(&keys, &exact, &b, NOW);
        assert_eq!(check_clearance(&keys, &exact, &b, &cookie, NOW), ClearanceCheck::Valid);
        assert_eq!(
            check_clearance(&keys, &exact, &same_net, &cookie, NOW),
            ClearanceCheck::Rejected
        );
    }

    #[test]
    fn a_clearance_expires() {
        let cfg = ChallengeConfig::default();
        let keys = keys();
        let b = binding("2001:db8::1", "UA");
        let cookie = issue_clearance(&keys, &cfg, &b, NOW);
        let end = NOW + cfg.clearance_ttl_secs;
        assert_eq!(
            check_clearance(&keys, &cfg, &b, &cookie, end - 1),
            ClearanceCheck::Valid
        );
        assert_eq!(check_clearance(&keys, &cfg, &b, &cookie, end), ClearanceCheck::Expired);
        // A lifetime shortened after issuance applies to cookies already out.
        let shorter = ChallengeConfig {
            clearance_ttl_secs: 60,
            ..cfg
        };
        assert_eq!(
            check_clearance(&keys, &shorter, &b, &cookie, NOW),
            ClearanceCheck::Expired
        );
    }

    #[test]
    fn a_tampered_clearance_is_rejected() {
        let cfg = ChallengeConfig::default();
        let keys = keys();
        let b = binding("203.0.113.7", "UA");
        let cookie = issue_clearance(&keys, &cfg, &b, NOW);
        let parts: Vec<&str> = cookie.split('.').collect();
        let later = format!("1.{}.{}.{}", NOW + 999_999, parts[2], parts[3]);
        let mut flipped = cookie.clone().into_bytes();
        let last = flipped.len() - 1;
        flipped[last] = if flipped[last] == b'A' { b'B' } else { b'A' };
        let flipped = String::from_utf8(flipped).unwrap();
        for bad in [
            later.as_str(),
            flipped.as_str(),
            "",
            "1.2.3",
            "2.1.a.b",
            "1.x.y.z",
            &"a".repeat(300),
        ] {
            assert_eq!(
                check_clearance(&keys, &cfg, &b, bad, NOW),
                ClearanceCheck::Rejected,
                "{bad}"
            );
        }
        let other_keys = ChallengeKeyring::new(&[9u8; 32], None, NOW).unwrap();
        assert_eq!(
            check_clearance(&other_keys, &cfg, &b, &cookie, NOW),
            ClearanceCheck::Rejected,
            "another installation's key"
        );
    }

    #[test]
    fn the_previous_key_is_honoured_for_one_lifetime() {
        let cfg = ChallengeConfig::default();
        let old = ChallengeKeyring::new(&[1u8; 32], None, NOW).unwrap();
        let b = binding("203.0.113.7", "UA");
        let cookie = issue_clearance(&old, &cfg, &b, NOW);
        let rotated_at = NOW + 100;
        let rotated = ChallengeKeyring::new(&[2u8; 32], Some(&[1u8; 32]), rotated_at).unwrap();
        assert_eq!(
            check_clearance(&rotated, &cfg, &b, &cookie, rotated_at + 1),
            ClearanceCheck::Valid
        );
        let fresh = issue_clearance(&rotated, &cfg, &b, rotated_at);
        assert_ne!(
            fresh.split('.').nth(2),
            cookie.split('.').nth(2),
            "new cookies use the new key"
        );
        // One lifetime after the rotation the previous key is gone.
        let unrotated = ChallengeKeyring::new(&[2u8; 32], None, rotated_at).unwrap();
        assert_eq!(
            check_clearance(&unrotated, &cfg, &b, &cookie, rotated_at + 1),
            ClearanceCheck::Rejected
        );
        let past = rotated_at + cfg.clearance_ttl_secs;
        let reissued = ChallengeKeyring::new(&[1u8; 32], None, NOW).unwrap();
        let long_cookie = issue_clearance(&reissued, &cfg, &b, past - 10);
        assert_eq!(
            check_clearance(&rotated, &cfg, &b, &long_cookie, past),
            ClearanceCheck::Rejected,
            "the previous key is not accepted past one lifetime of the rotation"
        );
    }

    #[test]
    fn keyrings_refuse_short_or_repeated_secrets() {
        assert!(ChallengeKeyring::new(&[1u8; 31], None, NOW).is_err());
        assert!(ChallengeKeyring::new(&[1u8; 32], Some(&[2u8; 8]), NOW).is_err());
        assert!(ChallengeKeyring::new(&[1u8; 32], Some(&[1u8; 32]), NOW).is_err());
        let random = ChallengeKeyring::random();
        assert!(random.is_ephemeral());
        assert!(!format!("{random:?}").contains("secret"), "Debug never prints a secret");
    }

    #[test]
    fn a_solution_verifies_once_the_work_is_done() {
        let cfg = ChallengeConfig {
            difficulty: 8,
            ..ChallengeConfig::default()
        };
        let keys = keys();
        let b = binding("203.0.113.7", "UA");
        let now_ms = NOW * 1000;
        let token = issue_token(&keys, &cfg, &b, now_ms);
        let n = solve(&token, 8);
        assert_eq!(
            verify_solution(&keys, &cfg, &b, &token, &n, now_ms + 1500),
            Ok(Duration::from_millis(1500))
        );
        let wrong = (0u64..u64::from(u32::MAX))
            .map(|n| n.to_string())
            .find(|n| work_bits(&token, n) < 8)
            .unwrap();
        assert_eq!(
            verify_solution(&keys, &cfg, &b, &token, &wrong, now_ms),
            Err(SolveError::InsufficientWork)
        );
        assert_eq!(
            verify_solution(&keys, &cfg, &b, &token, "12a", now_ms),
            Err(SolveError::InsufficientWork)
        );
        assert_eq!(
            verify_solution(&keys, &cfg, &binding("198.51.100.1", "UA"), &token, &n, now_ms),
            Err(SolveError::BadToken),
            "a token solved from another network"
        );
        let late = now_ms + u64::try_from(TOKEN_TTL.as_millis()).unwrap() + 1;
        assert_eq!(
            verify_solution(&keys, &cfg, &b, &token, &n, late),
            Err(SolveError::Expired)
        );
        let forged = token.replacen(".8.", ".4.", 1);
        assert_eq!(
            verify_solution(&keys, &cfg, &b, &forged, &n, now_ms),
            Err(SolveError::BadToken),
            "the difficulty is signed"
        );
    }

    #[test]
    fn a_raised_difficulty_refuses_easier_tokens() {
        let easy = ChallengeConfig {
            difficulty: 4,
            ..ChallengeConfig::default()
        };
        let keys = keys();
        let b = binding("203.0.113.7", "UA");
        let token = issue_token(&keys, &easy, &b, NOW * 1000);
        let n = solve(&token, 4);
        let hard = ChallengeConfig { difficulty: 8, ..easy };
        // Same binding rendering (difficulty is not part of it), so the
        // signature verifies and the difficulty check refuses.
        assert_eq!(
            verify_solution(&keys, &hard, &b, &token, &n, NOW * 1000),
            Err(SolveError::TooEasy)
        );
    }

    #[test]
    fn return_paths_stay_on_the_site() {
        for ok in ["/", "/a/b?c=1&d=%2F", "/%2F%2Fevil.example", "/ü"] {
            assert_eq!(validate_return_path(ok), Some(ok), "{ok}");
        }
        for bad in [
            "",
            "//evil.example",
            "/\\evil.example",
            "https://evil.example/",
            "evil.example",
            "/\t/evil.example",
            "/a\nb",
            "/a b",
            "/a\\b",
            "javascript:alert(1)",
            &format!("/{}", "a".repeat(MAX_RETURN_PATH_LEN)),
        ] {
            assert_eq!(validate_return_path(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn submissions_are_parsed_strictly() {
        let s = parse_submission("t=1.2.3&n=42&r=%2Fa%3Fb%3D1").unwrap();
        assert_eq!(s.token, "1.2.3");
        assert_eq!(s.counter, "42");
        assert_eq!(s.return_path, "/a?b=1");
        assert!(parse_submission("r=%2").is_none());
        assert!(parse_submission("r=%zz").is_none());
        assert!(parse_submission("r=%ff").is_none(), "not UTF-8");
        assert!(parse_submission(&"x".repeat(5000)).is_none());
    }

    #[test]
    fn cookie_headers_are_searched_for_the_clearance() {
        let cfg = ChallengeConfig::default();
        let keys = keys();
        let b = binding("203.0.113.7", "UA");
        let cookie = issue_clearance(&keys, &cfg, &b, NOW);
        let header = format!("a=1; {CLEARANCE_COOKIE}=bogus; {CLEARANCE_COOKIE}={cookie}");
        assert_eq!(
            check_cookie_header(&keys, &cfg, &b, &header, NOW),
            Some(ClearanceCheck::Valid)
        );
        assert_eq!(
            check_cookie_header(&keys, &cfg, &b, "a=1", NOW),
            None,
            "no clearance cookie, nothing checked"
        );
        assert_eq!(
            check_cookie_header(&keys, &cfg, &b, &format!("{CLEARANCE_COOKIE}=x"), NOW),
            Some(ClearanceCheck::Rejected)
        );
    }

    #[test]
    fn ip_bindings_mask_to_the_prefix() {
        let cfg = ChallengeConfig::default();
        assert_eq!(ip_binding(&cfg, "203.0.113.77".parse().unwrap()), "203.0.113.0/24");
        assert_eq!(
            ip_binding(&cfg, "2001:db8:1:2:3:4:5:6".parse().unwrap()),
            "2001:db8:1:2::/64"
        );
        let exact = ChallengeConfig {
            ip_binding: IpBinding::Ip,
            ..cfg
        };
        assert_eq!(ip_binding(&exact, "203.0.113.77".parse().unwrap()), "203.0.113.77");
    }

    #[test]
    fn the_page_escapes_its_values_and_names_its_script_nonce() {
        let (status, headers, body) = page_response("1.2.16.ab.cd.ef", 16, "/x?a=\"><script>");
        assert_eq!(status, 403);
        assert!(body.contains("data-return=\"/x?a=&quot;&gt;&lt;script&gt;\""));
        assert!(!body.contains("{{"));
        let csp = headers
            .iter()
            .find(|(k, _)| k == "content-security-policy")
            .map(|(_, v)| v.clone())
            .unwrap();
        let nonce = csp.split("'nonce-").nth(1).unwrap().split('\'').next().unwrap();
        assert!(body.contains(&format!("<script nonce=\"{nonce}\">")));
        assert!(headers.iter().any(|(k, v)| k == "cache-control" && v == "no-store"));
    }

    #[test]
    fn set_cookie_is_http_only_lax_and_secure_on_tls() {
        let cfg = ChallengeConfig::default();
        let plain = set_cookie_value("v", &cfg, false);
        assert_eq!(
            plain,
            "prxwaf_clearance=v; Path=/; Max-Age=3600; HttpOnly; SameSite=Lax"
        );
        assert!(set_cookie_value("v", &cfg, true).ends_with("; Secure"));
    }
}
