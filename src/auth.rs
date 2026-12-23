//! Authentication: scrypt passwords, HMAC session cookies, login rate limiting,
//! OIDC Bearer JWT (JWKS), API keys, and Traefik forward-auth.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use http::HeaderMap;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use rand::Rng;
use serde_json::{Value, json};
use sha2::Sha256;
use tokio::sync::RwLock as AsyncRwLock;

use crate::api_keys::ApiKeyStore;
use crate::util::{atomic_write_0600, ct_eq, ct_eq_str, now_secs, sha256_hex};

pub const COOKIE_NAME: &str = "relayarr_admin_session";
pub const SESSION_TTL: i64 = 12 * 3600;

type HmacSha256 = Hmac<Sha256>;

// ---------------- passwords & sessions ----------------

pub fn hash_password(password: &str) -> String {
    let mut salt = [0u8; 16];
    rand::rng().fill_bytes(&mut salt);
    let params = scrypt::Params::new(14, 8, 1).expect("valid scrypt params");
    let mut dk = [0u8; 32];
    scrypt::scrypt(password.as_bytes(), &salt, &params, &mut dk).expect("scrypt hash");
    format!("scrypt.16384.8.1.{}.{}", hex::encode(salt), hex::encode(dk))
}

pub fn verify_password(password: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split(['$', '.']).collect();
    if parts.len() != 6 || parts[0] != "scrypt" {
        return false;
    }
    let Ok(n) = parts[1].parse::<u32>() else {
        return false;
    };
    let Ok(r) = parts[2].parse::<u32>() else {
        return false;
    };
    let Ok(p) = parts[3].parse::<u32>() else {
        return false;
    };
    if !n.is_power_of_two() || n == 0 {
        return false;
    }
    let log_n = n.trailing_zeros() as u8;
    if log_n > 20 || !(1..=32).contains(&r) || !(1..=16).contains(&p) {
        return false;
    }
    let Ok(salt) = hex::decode(parts[4]) else {
        return false;
    };
    let Ok(expected_dk) = hex::decode(parts[5]) else {
        return false;
    };
    if expected_dk.len() != 32 {
        return false;
    }
    let Ok(params) = scrypt::Params::new(log_n, r, p) else {
        return false;
    };
    let mut dk = [0u8; 32];
    if scrypt::scrypt(password.as_bytes(), &salt, &params, &mut dk).is_err() {
        return false;
    }
    ct_eq(&dk, &expected_dk)
}

const SCRYPT_MAX_CONCURRENCY: usize = 2;

fn scrypt_semaphore() -> &'static Arc<tokio::sync::Semaphore> {
    static SEM: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(SCRYPT_MAX_CONCURRENCY)))
}

pub async fn hash_password_async(password: String) -> Result<String, String> {
    let _permit = scrypt_semaphore()
        .acquire()
        .await
        .map_err(|_| "password hasher unavailable".to_string())?;
    tokio::task::spawn_blocking(move || hash_password(&password))
        .await
        .map_err(|_| "password hashing failed".to_string())
}

pub async fn verify_password_async(password: String, stored: String) -> bool {
    let Ok(_permit) = scrypt_semaphore().acquire().await else {
        return false;
    };
    tokio::task::spawn_blocking(move || verify_password(&password, &stored))
        .await
        .unwrap_or(false)
}

fn hmac_sha256(secret: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key size");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

pub fn make_session_token(secret: &[u8], principal: &str, ttl: i64) -> String {
    let now = now_secs() as i64;
    let payload = json!({
        "sub": principal,
        "exp": now + ttl,
        "iat": now,
    });
    let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap_or_default());
    let sig = hmac_sha256(secret, body.as_bytes());
    format!("{body}.{}", URL_SAFE_NO_PAD.encode(sig))
}

fn revoked_sessions() -> &'static Mutex<HashMap<String, f64>> {
    static REVOKED: OnceLock<Mutex<HashMap<String, f64>>> = OnceLock::new();
    REVOKED.get_or_init(|| Mutex::new(HashMap::new()))
}

fn token_revocation_expiry(token: &str, now: f64) -> f64 {
    let cap = now + SESSION_TTL as f64;
    if let Some((body, _)) = token.split_once('.') {
        if let Ok(body_bytes) = URL_SAFE_NO_PAD.decode(body) {
            if let Ok(payload) = serde_json::from_slice::<Value>(&body_bytes) {
                if let Some(exp) = payload.get("exp").and_then(|v| v.as_f64()) {
                    if exp.is_finite() && exp >= now {
                        return exp.min(cap);
                    }
                }
            }
        }
    }
    cap
}

pub struct RevokedSessionStore {
    path: PathBuf,
    entries: Mutex<HashMap<String, f64>>,
}

pub const MAX_REVOKED_SESSIONS: usize = 4096;

fn insert_revoked_capped(map: &mut HashMap<String, f64>, hash: String, exp: f64, now: f64) {
    map.retain(|_, e| e.is_finite() && *e >= now);
    if !map.contains_key(&hash) && map.len() >= MAX_REVOKED_SESSIONS {
        if let Some(oldest_key) = map
            .iter()
            .min_by(|(_, a), (_, b)| a.total_cmp(b))
            .map(|(k, _)| k.clone())
        {
            map.remove(&oldest_key);
        }
    }
    map.insert(hash, exp);
}

impl RevokedSessionStore {
    pub fn open(path: PathBuf) -> Self {
        let now = now_secs();
        let mut entries: HashMap<String, f64> = fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<HashMap<String, f64>>(&raw).ok())
            .unwrap_or_default();
        entries.retain(|_, exp| exp.is_finite() && *exp >= now);
        while entries.len() > MAX_REVOKED_SESSIONS {
            if let Some(oldest_key) = entries
                .iter()
                .min_by(|(_, a), (_, b)| a.total_cmp(b))
                .map(|(k, _)| k.clone())
            {
                entries.remove(&oldest_key);
            } else {
                break;
            }
        }
        Self {
            path,
            entries: Mutex::new(entries),
        }
    }

    pub fn revoke(&self, token: &str) {
        if token.is_empty() {
            return;
        }
        let now = now_secs();
        let hash = sha256_hex(token);
        let exp = token_revocation_expiry(token, now);
        let mut map = self.entries.lock().unwrap();
        insert_revoked_capped(&mut map, hash, exp, now);
        if let Ok(text) = serde_json::to_string(&*map) {
            let _ = atomic_write_0600(&self.path, &text, false);
        }
    }

    pub fn is_revoked(&self, token: &str) -> bool {
        if token.is_empty() {
            return false;
        }
        let now = now_secs();
        let hash = sha256_hex(token);
        let mut map = self.entries.lock().unwrap();
        if let Some(&exp) = map.get(&hash) {
            if exp >= now {
                return true;
            }
            map.remove(&hash);
        }
        false
    }
}

pub fn revoke_session_token(token: &str) {
    if token.is_empty() {
        return;
    }
    let now = now_secs();
    let hash = sha256_hex(token);
    let exp = token_revocation_expiry(token, now);
    let mut map = revoked_sessions().lock().unwrap();
    insert_revoked_capped(&mut map, hash, exp, now);
}

pub fn is_session_token_revoked(token: &str) -> bool {
    let now = now_secs();
    let hash = sha256_hex(token);
    let mut map = revoked_sessions().lock().unwrap();
    if let Some(&exp) = map.get(&hash) {
        if exp >= now {
            return true;
        }
        map.remove(&hash);
    }
    false
}

pub fn trust_proxy_headers() -> bool {
    matches!(
        std::env::var("RELAYARR_TRUST_PROXY")
            .unwrap_or_default()
            .trim()
            .to_lowercase()
            .as_str(),
        "1" | "true" | "yes"
    )
}

pub fn verify_session_token(secret: &[u8], token: &str) -> Option<String> {
    if is_session_token_revoked(token) {
        return None;
    }
    let (body, sig) = token.split_once('.')?;
    let sig_bytes = URL_SAFE_NO_PAD.decode(sig).ok()?;
    let expected = hmac_sha256(secret, body.as_bytes());
    if !ct_eq(&sig_bytes, &expected) {
        return None;
    }
    let body_bytes = URL_SAFE_NO_PAD.decode(body).ok()?;
    let payload: Value = serde_json::from_slice(&body_bytes).ok()?;
    let exp = payload.get("exp").and_then(|v| v.as_f64()).unwrap_or(0.0);
    if exp < now_secs() {
        return None;
    }
    payload
        .get("sub")
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

pub fn derive_session_secret(base: &[u8], epoch: i64) -> Vec<u8> {
    if epoch <= 0 {
        return base.to_vec();
    }
    let label = format!("relayarr-session:{epoch}");
    hmac_sha256(base, label.as_bytes())
}

// ---------------- login rate limiting ----------------

pub const LOGIN_WINDOW_SECS: f64 = 600.0;
pub const LOGIN_MAX_FAILURES: usize = 8;
pub const LOGIN_MAX_BUCKETS: usize = 4096;

#[derive(Default)]
pub struct LoginRateLimiter {
    buckets: Mutex<HashMap<String, Vec<f64>>>,
}

impl LoginRateLimiter {
    pub fn client_key(peer: Option<SocketAddr>, headers: &HeaderMap) -> String {
        let peer_str = peer
            .map(|a| a.ip().to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let peer_short: String = peer_str.chars().take(80).collect();
        if trust_proxy_headers() {
            if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
                if let Some(last) = xff.split(',').map(str::trim).rfind(|s| !s.is_empty()) {
                    return last.chars().take(80).collect();
                }
            }
        }
        peer_short
    }

    fn prune_locked(map: &mut HashMap<String, Vec<f64>>, key: &str, now: f64) -> Vec<f64> {
        if map.len() > 256 {
            map.retain(|_, hits| {
                hits.retain(|&t| now - t < LOGIN_WINDOW_SECS);
                !hits.is_empty()
            });
        }
        let hits: Vec<f64> = map
            .get(key)
            .map(|v| {
                v.iter()
                    .copied()
                    .filter(|&t| now - t < LOGIN_WINDOW_SECS)
                    .collect()
            })
            .unwrap_or_default();
        if hits.is_empty() {
            map.remove(key);
        } else {
            map.insert(key.to_string(), hits.clone());
        }
        hits
    }

    pub fn is_limited(&self, peer: Option<SocketAddr>, headers: &HeaderMap) -> bool {
        let key = Self::client_key(peer, headers);
        let mut map = self.buckets.lock().unwrap();
        Self::prune_locked(&mut map, &key, now_secs()).len() >= LOGIN_MAX_FAILURES
    }

    pub fn record_failure(&self, peer: Option<SocketAddr>, headers: &HeaderMap) {
        let key = Self::client_key(peer, headers);
        self.record_failure_for_key(key, now_secs());
    }

    pub fn reset(&self, peer: Option<SocketAddr>, headers: &HeaderMap) {
        let key = Self::client_key(peer, headers);
        let mut map = self.buckets.lock().unwrap();
        map.remove(&key);
    }

    fn record_failure_for_key(&self, key: String, now: f64) {
        let mut map = self.buckets.lock().unwrap();
        let mut hits = Self::prune_locked(&mut map, &key, now);
        hits.push(now);
        if hits.len() > LOGIN_MAX_FAILURES {
            let excess = hits.len() - LOGIN_MAX_FAILURES;
            hits.drain(..excess);
        }
        if !map.contains_key(&key) && map.len() >= LOGIN_MAX_BUCKETS {
            map.retain(|_, v| {
                v.retain(|&t| now - t < LOGIN_WINDOW_SECS);
                !v.is_empty()
            });
            if map.len() >= LOGIN_MAX_BUCKETS {
                if let Some(oldest_key) = map
                    .iter()
                    .min_by(|(_, a), (_, b)| {
                        let la = a.last().copied().unwrap_or(0.0);
                        let lb = b.last().copied().unwrap_or(0.0);
                        la.total_cmp(&lb)
                    })
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest_key);
                }
            }
        }
        map.insert(key, hits);
    }
}

// ---------------- data-plane auth rate limiting ----------------

pub const DATA_AUTH_WINDOW_SECS: f64 = 60.0;
pub const DATA_AUTH_MAX_FAILURES: usize = 30;
pub const DATA_AUTH_MAX_BUCKETS: usize = 4096;

#[derive(Default)]
pub struct DataPlaneRateLimiter {
    buckets: Mutex<HashMap<String, Vec<f64>>>,
}

impl DataPlaneRateLimiter {
    fn prune_locked(map: &mut HashMap<String, Vec<f64>>, key: &str, now: f64) -> Vec<f64> {
        if map.len() > 256 {
            map.retain(|_, hits| {
                hits.retain(|&t| now - t < DATA_AUTH_WINDOW_SECS);
                !hits.is_empty()
            });
        }
        let hits: Vec<f64> = map
            .get(key)
            .map(|v| {
                v.iter()
                    .copied()
                    .filter(|&t| now - t < DATA_AUTH_WINDOW_SECS)
                    .collect()
            })
            .unwrap_or_default();
        if hits.is_empty() {
            map.remove(key);
        } else {
            map.insert(key.to_string(), hits.clone());
        }
        hits
    }

    pub fn is_limited(&self, peer: Option<SocketAddr>, headers: &HeaderMap) -> bool {
        let key = LoginRateLimiter::client_key(peer, headers);
        let mut map = self.buckets.lock().unwrap();
        Self::prune_locked(&mut map, &key, now_secs()).len() >= DATA_AUTH_MAX_FAILURES
    }

    pub fn record_failure(&self, peer: Option<SocketAddr>, headers: &HeaderMap) {
        let key = LoginRateLimiter::client_key(peer, headers);
        let now = now_secs();
        let mut map = self.buckets.lock().unwrap();
        let mut hits = Self::prune_locked(&mut map, &key, now);
        hits.push(now);
        if hits.len() > DATA_AUTH_MAX_FAILURES {
            let excess = hits.len() - DATA_AUTH_MAX_FAILURES;
            hits.drain(..excess);
        }
        if !map.contains_key(&key) && map.len() >= DATA_AUTH_MAX_BUCKETS {
            map.retain(|_, v| {
                v.retain(|&t| now - t < DATA_AUTH_WINDOW_SECS);
                !v.is_empty()
            });
            if map.len() >= DATA_AUTH_MAX_BUCKETS {
                if let Some(oldest_key) = map
                    .iter()
                    .min_by(|(_, a), (_, b)| {
                        let la = a.last().copied().unwrap_or(0.0);
                        let lb = b.last().copied().unwrap_or(0.0);
                        la.total_cmp(&lb)
                    })
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest_key);
                }
            }
        }
        map.insert(key, hits);
    }
}

// ---------------- OIDC & AdminConfig ----------------

pub const JWKS_FORCE_COOLDOWN_SECS: f64 = 30.0;

struct JwksCache {
    jwks_uri: String,
    discovery_at: f64,
    jwks: Option<JwkSet>,
    jwks_at: f64,
    last_forced_at: f64,
}

impl Default for JwksCache {
    fn default() -> Self {
        Self {
            jwks_uri: String::new(),
            discovery_at: 0.0,
            jwks: None,
            jwks_at: 0.0,
            last_forced_at: 0.0,
        }
    }
}

pub struct AdminConfig {
    pub admin_key: String,
    pub password_hash: String,
    pub password_disabled: bool,
    pub password_auth_forced_on: bool,
    pub setup_required: bool,
    pub session_secret: Vec<u8>,
    pub session_secret_base: Vec<u8>,
    pub session_epoch: i64,
    pub oidc_issuer: String,
    pub oidc_audience: String,
    pub oidc_client_id: String,
    pub oidc_provider: String,
    pub oidc_auto_redirect: bool,
    pub oidc_allowed_users: Vec<String>,
    pub oidc_allowed_groups: Vec<String>,
    pub forwardauth_secret: String,
    pub api_key_store: Option<Arc<ApiKeyStore>>,
    pub revoked_sessions: Option<Arc<RevokedSessionStore>>,
    pub setup_token_hash: Option<String>,
    jwks_cache: AsyncRwLock<JwksCache>,
}

fn validate_oidc_url(raw: &str) -> Result<String, String> {
    let clean = crate::util::validate_app_url(raw)?;
    let parsed = url::Url::parse(&clean).map_err(|_| "invalid OIDC URL".to_string())?;
    if parsed.scheme() == "https" {
        return Ok(clean);
    }
    if parsed.scheme() == "http" {
        if let Some(host) = parsed.host_str() {
            let bare = host
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(host);
            let is_loopback = bare.eq_ignore_ascii_case("localhost")
                || bare
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback());
            if is_loopback {
                return Ok(clean);
            }
        }
    }
    Err("OIDC URL must use https:// (http:// is allowed only for loopback)".to_string())
}

impl AdminConfig {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        admin_key: String,
        password_hash: String,
        setup_required: bool,
        session_secret: Vec<u8>,
        session_secret_base: Vec<u8>,
        session_epoch: i64,
        oidc_issuer: String,
        oidc_audience: String,
        oidc_client_id: String,
        oidc_provider: String,
        oidc_allowed_users: Vec<String>,
        oidc_allowed_groups: Vec<String>,
        forwardauth_secret: String,
        api_key_store: Option<Arc<ApiKeyStore>>,
    ) -> Self {
        Self {
            admin_key,
            password_hash,
            password_disabled: false,
            password_auth_forced_on: false,
            setup_required,
            session_secret,
            session_secret_base,
            session_epoch,
            oidc_issuer,
            oidc_audience,
            oidc_client_id,
            oidc_provider,
            oidc_auto_redirect: false,
            oidc_allowed_users,
            oidc_allowed_groups,
            forwardauth_secret,
            api_key_store,
            revoked_sessions: None,
            setup_token_hash: None,
            jwks_cache: AsyncRwLock::new(JwksCache::default()),
        }
    }

    pub fn with_password_disabled(mut self, disabled: bool) -> Self {
        self.password_disabled = disabled;
        self
    }

    pub fn with_password_auth_forced_on(mut self, forced_on: bool) -> Self {
        self.password_auth_forced_on = forced_on;
        self
    }

    pub fn with_oidc_auto_redirect(mut self, auto_redirect: bool) -> Self {
        self.oidc_auto_redirect = auto_redirect;
        self
    }

    pub fn with_revoked_sessions(mut self, store: Arc<RevokedSessionStore>) -> Self {
        self.revoked_sessions = Some(store);
        self
    }

    pub fn revoke_session(&self, token: &str) {
        revoke_session_token(token);
        if let Some(ref store) = self.revoked_sessions {
            store.revoke(token);
        }
    }

    pub fn is_session_revoked(&self, token: &str) -> bool {
        if is_session_token_revoked(token) {
            return true;
        }
        self.revoked_sessions
            .as_ref()
            .is_some_and(|store| store.is_revoked(token))
    }

    pub fn with_setup_token_hash(mut self, hash: Option<String>) -> Self {
        self.setup_token_hash = hash;
        self
    }

    pub fn password_enabled(&self) -> bool {
        !self.password_hash.is_empty() && !self.password_disabled
    }

    pub fn oidc_enabled(&self) -> bool {
        !self.oidc_issuer.is_empty()
            && !self.oidc_audience.is_empty()
            && !self.oidc_client_id.is_empty()
    }

    /// Effective OIDC auto-redirect flag: only active when OIDC is enabled and
    /// not overridden by the `RELAYARR_ADMIN_PASSWORD_AUTH=true` recovery hatch.
    pub fn effective_oidc_auto_redirect(&self) -> bool {
        self.oidc_enabled() && self.oidc_auto_redirect && !self.password_auth_forced_on
    }

    pub fn oidc_idp_managed_only(&self) -> bool {
        self.oidc_enabled()
            && self.oidc_allowed_users.is_empty()
            && self.oidc_allowed_groups.is_empty()
    }

    pub fn oidc_party_matches(&self, claims: &Value) -> bool {
        if self.oidc_client_id.is_empty() {
            return true;
        }
        let Some(obj) = claims.as_object() else {
            return false;
        };
        if let Some(azp) = obj
            .get("azp")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            return azp == self.oidc_client_id;
        }
        if let Some(cid) = obj
            .get("client_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            return cid == self.oidc_client_id;
        }
        // Standard OIDC ID tokens with a single audience equal to client_id may omit azp.
        match obj.get("aud") {
            Some(Value::String(s)) => s == &self.oidc_client_id,
            Some(Value::Array(arr)) if arr.len() == 1 => {
                arr[0].as_str() == Some(self.oidc_client_id.as_str())
            }
            _ => false,
        }
    }

    pub fn oidc_principal_allowed(&self, claims: &Value) -> bool {
        let allowed_users: HashSet<String> = self
            .oidc_allowed_users
            .iter()
            .map(|u| u.trim().to_lowercase())
            .filter(|u| !u.is_empty())
            .collect();
        let allowed_groups: HashSet<String> = self
            .oidc_allowed_groups
            .iter()
            .map(|g| g.trim().to_lowercase())
            .filter(|g| !g.is_empty())
            .collect();
        if allowed_users.is_empty() && allowed_groups.is_empty() {
            return true;
        }
        let Some(obj) = claims.as_object() else {
            return false;
        };
        if !allowed_users.is_empty() {
            let mut candidates = Vec::new();
            for key in ["sub", "preferred_username"] {
                if let Some(s) = obj
                    .get(key)
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    candidates.push(s.to_lowercase());
                }
            }
            if let Some(email) = obj
                .get("email")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if obj.get("email_verified").and_then(|v| v.as_bool()) == Some(true) {
                    candidates.push(email.to_lowercase());
                }
            }
            if candidates.iter().any(|c| allowed_users.contains(c)) {
                return true;
            }
        }
        if !allowed_groups.is_empty() {
            let mut raw_groups = Vec::new();
            for key in ["groups", "roles"] {
                match obj.get(key) {
                    Some(Value::String(s)) if !s.trim().is_empty() => {
                        raw_groups.push(s.trim().to_lowercase());
                    }
                    Some(Value::Array(arr)) => {
                        for x in arr {
                            if let Some(s) = x.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                                raw_groups.push(s.to_lowercase());
                            }
                        }
                    }
                    _ => {}
                }
            }
            if raw_groups.iter().any(|g| allowed_groups.contains(g)) {
                return true;
            }
        }
        false
    }

    async fn fetch_jwks(&self, force: bool) -> Result<JwkSet, String> {
        let now = now_secs();
        {
            let guard = self.jwks_cache.read().await;
            if let Some(ref jwks) = guard.jwks {
                if !force && (now - guard.discovery_at) < 3600.0 && (now - guard.jwks_at) < 300.0 {
                    return Ok(jwks.clone());
                }
                if force && (now - guard.last_forced_at) < JWKS_FORCE_COOLDOWN_SECS {
                    return Ok(jwks.clone());
                }
            }
        }
        let mut guard = self.jwks_cache.write().await;
        let now = now_secs();
        if let Some(ref jwks) = guard.jwks {
            if !force && (now - guard.discovery_at) < 3600.0 && (now - guard.jwks_at) < 300.0 {
                return Ok(jwks.clone());
            }
            if force && (now - guard.last_forced_at) < JWKS_FORCE_COOLDOWN_SECS {
                return Ok(jwks.clone());
            }
        }
        if force {
            guard.last_forced_at = now;
        }
        if force || guard.jwks_uri.is_empty() || (now - guard.discovery_at) >= 3600.0 {
            let issuer = validate_oidc_url(&self.oidc_issuer)
                .map_err(|_| "invalid OIDC issuer URL".to_string())?;
            let disc_url = format!("{issuer}/.well-known/openid-configuration");
            let disc_client = crate::util::build_outbound_http_client(&disc_url, 10.0)
                .await
                .map_err(|_| "invalid OIDC issuer URL".to_string())?;
            let r = disc_client
                .get(&disc_url)
                .send()
                .await
                .map_err(|e| e.to_string())?;
            if !r.status().is_success() {
                return Err(format!("OIDC discovery HTTP {}", r.status()));
            }
            let body: Value = r.json().await.map_err(|e| e.to_string())?;
            let uri = body
                .get("jwks_uri")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "missing jwks_uri".to_string())?;
            let clean_uri = validate_oidc_url(uri).map_err(|_| "invalid jwks_uri".to_string())?;
            guard.jwks_uri = clean_uri;
            guard.discovery_at = now;
        }
        let jwks_client = crate::util::build_outbound_http_client(&guard.jwks_uri, 10.0)
            .await
            .map_err(|_| "invalid jwks_uri".to_string())?;
        let r = jwks_client
            .get(&guard.jwks_uri)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !r.status().is_success() {
            return Err(format!("JWKS fetch HTTP {}", r.status()));
        }
        let set: JwkSet = r.json().await.map_err(|e| e.to_string())?;
        guard.jwks = Some(set.clone());
        guard.jwks_at = now;
        Ok(set)
    }

    fn decode_with_jwks(
        &self,
        token: &str,
        jwks: &JwkSet,
    ) -> Result<Option<String>, jsonwebtoken::errors::ErrorKind> {
        let header = decode_header(token).map_err(|e| e.into_kind())?;
        let allowed_algs = [
            Algorithm::RS256,
            Algorithm::PS256,
            Algorithm::ES256,
            Algorithm::ES384,
            Algorithm::EdDSA,
        ];
        if !allowed_algs.contains(&header.alg) {
            return Err(jsonwebtoken::errors::ErrorKind::InvalidAlgorithm);
        }
        let jwk = match header.kid {
            Some(ref kid) => jwks.find(kid),
            None => jwks.keys.first(),
        }
        .ok_or(jsonwebtoken::errors::ErrorKind::InvalidKeyFormat)?;
        let key = DecodingKey::from_jwk(jwk).map_err(|e| e.into_kind())?;
        let mut validation = Validation::new(header.alg);
        validation.set_audience(&[&self.oidc_audience]);
        validation.set_issuer(&[&self.oidc_issuer]);
        validation.set_required_spec_claims(&["exp", "sub"]);
        let data = decode::<Value>(token, &key, &validation).map_err(|e| e.into_kind())?;
        let claims = data.claims;
        if !self.oidc_party_matches(&claims) || !self.oidc_principal_allowed(&claims) {
            return Ok(None);
        }
        let principal = claims
            .get("preferred_username")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                claims
                    .get("email")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| claims.get("sub").and_then(|v| v.as_str()))
            .map(str::to_string);
        Ok(principal)
    }

    pub async fn verify_jwt(&self, token: &str) -> Option<String> {
        if !self.oidc_enabled() || token.matches('.').count() != 2 {
            return None;
        }
        let jwks = self.fetch_jwks(false).await.ok()?;
        match self.decode_with_jwks(token, &jwks) {
            Ok(p) => p,
            Err(
                jsonwebtoken::errors::ErrorKind::InvalidSignature
                | jsonwebtoken::errors::ErrorKind::InvalidKeyFormat,
            ) => {
                // Retry once after forced discovery/JWKS refresh for key rotation.
                let fresh = self.fetch_jwks(true).await.ok()?;
                self.decode_with_jwks(token, &fresh).ok().flatten()
            }
            Err(_) => None,
        }
    }
}

/// Parse a named cookie value from HTTP `Cookie` header(s).
pub fn get_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(http::header::COOKIE) {
        if let Ok(s) = val.to_str() {
            for part in s.split(';') {
                let trimmed = part.trim();
                if let Some((k, v)) = trimmed.split_once('=') {
                    if k.trim() == name {
                        return Some(v.trim().to_string());
                    }
                }
            }
        }
    }
    None
}

/// Verify an explicit Bearer/admin/API-key token directly (no session cookie or forward-auth fallback).
pub async fn resolve_token_principal(token: &str, cfg: &AdminConfig) -> Option<String> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(principal) = cfg.verify_jwt(trimmed).await {
        return Some(principal);
    }
    if !cfg.admin_key.is_empty() && ct_eq_str(trimmed, &cfg.admin_key) {
        return Some("admin-key".to_string());
    }
    if let Some(ref store) = cfg.api_key_store {
        if let Some(rec) = store.find_by_hash(&sha256_hex(trimmed)) {
            store.touch(&rec.id, 300.0);
            return Some(if rec.access == "read" {
                format!("apikey-read:{}", rec.name)
            } else {
                format!("apikey:{}", rec.name)
            });
        }
    }
    None
}

/// Resolve authenticated admin principal.
/// Order: session cookie -> OIDC Bearer JWT -> x-relayarr-admin-key / Bearer (admin_key or ApiKeyStore) -> forward-auth.
pub async fn resolve_principal(headers: &HeaderMap, cfg: &AdminConfig) -> Option<String> {
    if let Some(token) = get_cookie(headers, COOKIE_NAME) {
        if !cfg.is_session_revoked(&token) {
            if let Some(principal) = verify_session_token(&cfg.session_secret, &token) {
                return Some(principal);
            }
        }
    }
    let mut bearer_token = String::new();
    if let Some(auth) = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if auth.len() > 7 && auth[..7].eq_ignore_ascii_case("bearer ") {
            bearer_token = auth[7..].trim().to_string();
            if let Some(principal) = cfg.verify_jwt(&bearer_token).await {
                return Some(principal);
            }
        }
    }
    let mut candidates = Vec::new();
    if let Some(presented) = headers
        .get("x-relayarr-admin-key")
        .and_then(|v| v.to_str().ok())
    {
        if !presented.is_empty() {
            candidates.push(presented.to_string());
        }
    }
    if !bearer_token.is_empty() && !candidates.contains(&bearer_token) {
        candidates.push(bearer_token);
    }
    for candidate in &candidates {
        if !cfg.admin_key.is_empty() && ct_eq_str(candidate, &cfg.admin_key) {
            return Some("admin-key".to_string());
        }
        if let Some(ref store) = cfg.api_key_store {
            if let Some(rec) = store.find_by_hash(&sha256_hex(candidate)) {
                store.touch(&rec.id, 300.0);
                return Some(if rec.access == "read" {
                    format!("apikey-read:{}", rec.name)
                } else {
                    format!("apikey:{}", rec.name)
                });
            }
        }
    }
    if !cfg.forwardauth_secret.is_empty() {
        let shared = headers
            .get("x-relayarr-forwardauth")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let user = headers
            .get("remote-user")
            .or_else(|| headers.get("x-forwarded-user"))
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !user.is_empty() && !shared.is_empty() && ct_eq_str(shared, &cfg.forwardauth_secret) {
            return Some(user.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn oidc_party_matches_fails_closed_without_azp_or_client_id() {
        let mut cfg = AdminConfig::new(
            String::new(),
            String::new(),
            false,
            Vec::new(),
            Vec::new(),
            0,
            "https://idp.example.com".to_string(),
            "relayarr-api".to_string(),
            "relayarr".to_string(),
            String::new(),
            Vec::new(),
            Vec::new(),
            String::new(),
            None,
        );

        assert!(!cfg.oidc_party_matches(&json!({"sub": "u1", "aud": "api"})));
        assert!(!cfg.oidc_party_matches(&json!("not-an-object")));
        assert!(!cfg.oidc_party_matches(&json!({"azp": "other-client"})));
        assert!(!cfg.oidc_party_matches(&json!({"client_id": "other-client"})));
        assert!(cfg.oidc_party_matches(&json!({"azp": "relayarr"})));
        assert!(cfg.oidc_party_matches(&json!({"client_id": "relayarr"})));
        assert!(cfg.oidc_party_matches(&json!({"sub": "u1", "aud": "relayarr"})));
        assert!(cfg.oidc_party_matches(&json!({"sub": "u1", "aud": ["relayarr"]})));
        assert!(!cfg.oidc_party_matches(&json!({"sub": "u1", "aud": ["relayarr", "other"]})));
        assert!(cfg.oidc_enabled());

        cfg.oidc_client_id.clear();
        assert!(!cfg.oidc_enabled());
        assert!(cfg.oidc_party_matches(&json!({"sub": "u1"})));
    }

    #[test]
    fn oidc_email_allowlist_requires_verified_email_and_allows_idp_managed_mode() {
        let mut cfg = AdminConfig::new(
            String::new(),
            String::new(),
            false,
            Vec::new(),
            Vec::new(),
            0,
            "https://idp.example.com".to_string(),
            "relayarr".to_string(),
            "relayarr".to_string(),
            String::new(),
            Vec::new(),
            Vec::new(),
            String::new(),
            None,
        );
        // IdP-managed mode: both allowlists empty -> explicit flag true, allows authenticated token.
        assert!(cfg.oidc_idp_managed_only());
        assert!(cfg.oidc_principal_allowed(&json!({"sub": "u1"})));

        // Email allowlist must reject missing or false email_verified.
        cfg.oidc_allowed_users = vec!["alice@example.com".to_string()];
        assert!(!cfg.oidc_idp_managed_only());
        assert!(!cfg.oidc_principal_allowed(&json!({
            "sub": "u1",
            "email": "alice@example.com"
        })));
        assert!(!cfg.oidc_principal_allowed(&json!({
            "sub": "u1",
            "email": "alice@example.com",
            "email_verified": false
        })));
        assert!(cfg.oidc_principal_allowed(&json!({
            "sub": "u1",
            "email": "alice@example.com",
            "email_verified": true
        })));
    }

    #[test]
    fn session_token_revocation_rejects_logged_out_token() {
        let secret = b"test-secret-bytes-for-session-hmac";
        let tok = make_session_token(secret, "admin", 3600);
        assert_eq!(verify_session_token(secret, &tok).as_deref(), Some("admin"));
        revoke_session_token(&tok);
        assert!(verify_session_token(secret, &tok).is_none());
    }

    #[test]
    fn revoked_session_store_persists_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".revoked-sessions.json");
        let secret: [u8; 32] = rand::RngExt::random(&mut rand::rng());
        let tok = make_session_token(&secret, "admin", 3600);

        let store1 = RevokedSessionStore::open(path.clone());
        assert!(!store1.is_revoked(&tok));
        store1.revoke(&tok);
        assert!(store1.is_revoked(&tok));
        drop(store1);

        // Simulate process restart by reopening from disk.
        let store2 = RevokedSessionStore::open(path);
        assert!(store2.is_revoked(&tok));
    }

    #[test]
    fn loopback_peer_does_not_trust_xff_without_env() {
        let peer: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", "203.0.113.5".parse().unwrap());
        if !trust_proxy_headers() {
            assert_eq!(
                LoginRateLimiter::client_key(Some(peer), &headers),
                "127.0.0.1"
            );
        }
    }

    #[test]
    fn login_rate_limiter_caps_buckets_and_per_key_hits() {
        let limiter = LoginRateLimiter::default();
        let now = now_secs();
        for i in 0..(LOGIN_MAX_BUCKETS + 64) {
            limiter.record_failure_for_key(format!("198.51.100.{i}"), now + (i as f64) * 0.001);
        }
        let map = limiter.buckets.lock().unwrap();
        assert_eq!(map.len(), LOGIN_MAX_BUCKETS);
        assert!(!map.contains_key("198.51.100.0"));
        assert!(map.contains_key(&format!("198.51.100.{}", LOGIN_MAX_BUCKETS + 63)));
        drop(map);

        for i in 0..(LOGIN_MAX_FAILURES * 3) {
            limiter.record_failure_for_key("203.0.113.9".to_string(), now + (i as f64) * 0.01);
        }
        let map = limiter.buckets.lock().unwrap();
        assert_eq!(map.get("203.0.113.9").unwrap().len(), LOGIN_MAX_FAILURES);
    }

    #[tokio::test]
    async fn jwks_force_refresh_respects_cooldown() {
        let cfg = AdminConfig::new(
            String::new(),
            String::new(),
            false,
            Vec::new(),
            Vec::new(),
            0,
            format!("{}://{}", "http", "127.0.0.1:1"),
            "relayarr-api".to_string(),
            "relayarr".to_string(),
            String::new(),
            Vec::new(),
            Vec::new(),
            String::new(),
            None,
        );
        let now = now_secs();
        {
            let mut guard = cfg.jwks_cache.write().await;
            guard.jwks = Some(JwkSet { keys: Vec::new() });
            guard.jwks_at = now;
            guard.discovery_at = now;
            guard.last_forced_at = now;
        }
        // Within cooldown, a forced refresh must return cached keys without hitting the unreachable issuer.
        let cached = cfg
            .fetch_jwks(true)
            .await
            .expect("should use cached JWKS during cooldown");
        assert!(cached.keys.is_empty());
    }

    #[test]
    fn validate_oidc_url_requires_https_except_loopback() {
        assert!(validate_oidc_url("https://idp.example.com").is_ok());
        assert!(validate_oidc_url("http://127.0.0.1:8080").is_ok());
        assert!(validate_oidc_url("http://localhost:8080").is_ok());
        assert!(validate_oidc_url("http://[::1]:8080").is_ok());
        assert!(validate_oidc_url("http://idp.example.com").is_err());
        assert!(validate_oidc_url("http://192.168.1.50:8080").is_err());
        assert!(validate_oidc_url("https://169.254.169.254").is_err());
    }

    #[test]
    fn revoked_sessions_map_is_capped() {
        let mut map = HashMap::new();
        let now = now_secs();
        for i in 0..(MAX_REVOKED_SESSIONS + 32) {
            insert_revoked_capped(&mut map, format!("tok-{i}"), now + 100.0 + (i as f64), now);
        }
        assert_eq!(map.len(), MAX_REVOKED_SESSIONS);
        assert!(!map.contains_key("tok-0"));
        assert!(map.contains_key(&format!("tok-{}", MAX_REVOKED_SESSIONS + 31)));
    }

    #[tokio::test]
    async fn resolve_token_principal_ignores_cookies() {
        let cfg = AdminConfig::new(
            "a".repeat(48),
            String::new(),
            false,
            b"session-secret-bytes-for-testing".to_vec(),
            b"session-secret-bytes-for-testing".to_vec(),
            0,
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            Vec::new(),
            Vec::new(),
            String::new(),
            None,
        );
        let session_tok = make_session_token(&cfg.session_secret, "admin", 3600);
        assert!(resolve_token_principal(&session_tok, &cfg).await.is_none());
        assert_eq!(
            resolve_token_principal(&cfg.admin_key, &cfg)
                .await
                .as_deref(),
            Some("admin-key")
        );
    }

    #[test]
    fn verify_password_rejects_out_of_range_scrypt_params() {
        let mut rng = rand::rng();
        let sample_bytes: [u8; 16] = rand::RngExt::random(&mut rng);
        let sample = hex::encode(sample_bytes);
        let salt = hex::encode([1u8; 16]);
        let dk = hex::encode([2u8; 32]);
        assert!(!verify_password(
            &sample,
            &format!("scrypt.16384.0.1.{salt}.{dk}")
        ));
        assert!(!verify_password(
            &sample,
            &format!("scrypt.16384.33.1.{salt}.{dk}")
        ));
        assert!(!verify_password(
            &sample,
            &format!("scrypt.16384.8.0.{salt}.{dk}")
        ));
        assert!(!verify_password(
            &sample,
            &format!("scrypt.16384.8.17.{salt}.{dk}")
        ));
    }
}
