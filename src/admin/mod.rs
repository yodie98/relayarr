//! Admin API, 4-stage audit enrichment, Seerr auto-configure, SPA UI hosting,
//! AuditMiddleware, and top-level Axum gateway router.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path as AxumPath, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, post, put};
use axum::{Json, Router};
use rand::Rng;
use regex::Regex;
use rusqlite::{Connection, OpenFlags};
use serde_json::{Map, Value, json};
use url::Url;
use uuid::Uuid;

use crate::actions::{catalog_for, public_view_in, should_notify_denied_in};
use crate::api_keys::ApiKeyRecord;
use crate::audit::{AuditMeta, AuditQuery, MAX_AUDIT_OFFSET};
#[cfg(test)]
use crate::auth::hash_password;
use crate::auth::{
    AdminConfig, COOKIE_NAME, LOGIN_WINDOW_SECS, SESSION_TTL, derive_session_secret,
    make_session_token, resolve_principal, trust_proxy_headers,
};
use crate::mcp::{McpClient, handle_rpc};
use crate::metadata::MetadataClassifier;
use crate::policy::load_policy;
use crate::rules::{evaluate, radarr_context, sonarr_context, validate_rule, validate_rules};
use crate::runtime::{ActiveGateway, GatewayRuntime, GatewayState};
use crate::seerr_admin::{SeerrAdminClient, match_seerr_request};
use crate::util::{
    as_pos_i64, as_strict_i64, build_service_http_client, ct_eq_str, extract_single_caller_key,
    fingerprint, now_secs, parse_json_strict, sha256_hex, validate_app_url, validate_service_url,
    verify_caller_key,
};
use crate::version::{VERSION, get_revision};

mod api_keys;
mod audit_enrich;
mod audit_middleware;
mod auth;
mod library;
mod notifications;
mod rules;
mod seerr;
mod settings;
mod status;
mod ui;

#[cfg(test)]
mod tests;

use api_keys::*;
use audit_enrich::*;
use auth::*;
use library::*;
use notifications::*;
use rules::*;
use seerr::*;
use settings::*;
use status::*;
use ui::*;

use audit_middleware::audit_middleware;
#[cfg(test)]
pub(crate) use audit_middleware::forwarded_client;

// ---------------- helpers ----------------

fn json_err(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({ "error": msg }))).into_response()
}

fn request_scheme(headers: &HeaderMap, uri: &Uri) -> &'static str {
    if trust_proxy_headers() {
        if let Some(xfp) = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .map(str::trim)
        {
            if xfp.eq_ignore_ascii_case("https") {
                return "https";
            }
            if xfp.eq_ignore_ascii_case("http") {
                return "http";
            }
        }
    }
    if uri
        .scheme_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("https"))
    {
        "https"
    } else {
        "http"
    }
}

fn request_host_header<'a>(headers: &'a HeaderMap, uri: &'a Uri) -> &'a str {
    let header = if trust_proxy_headers() {
        headers
            .get("x-forwarded-host")
            .or_else(|| headers.get(http::header::HOST))
    } else {
        headers.get(http::header::HOST)
    };
    header
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| uri.authority().map(|a| a.as_str()))
        .unwrap_or("")
}

fn is_secure_request(headers: &HeaderMap, uri: &Uri) -> bool {
    request_scheme(headers, uri) == "https"
}

fn normalize_origin(raw: &str) -> Option<(String, String, u16)> {
    let parsed = Url::parse(raw.trim()).ok()?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https") {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    let port = parsed.port_or_known_default()?;
    Some((scheme, host, port))
}

fn expected_request_origin(headers: &HeaderMap, uri: &Uri) -> Option<(String, String, u16)> {
    let scheme = request_scheme(headers, uri);
    let hostport = if trust_proxy_headers() {
        headers
            .get("x-forwarded-host")
            .or_else(|| headers.get(http::header::HOST))
    } else {
        headers.get(http::header::HOST)
    }
    .and_then(|v| v.to_str().ok())
    .and_then(|s| s.split(',').next())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .or_else(|| uri.authority().map(|a| a.as_str()))?;
    normalize_origin(&format!("{scheme}://{hostport}"))
}

fn check_admin_csrf(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    uri: &Uri,
) -> Result<(), &'static str> {
    if !path.starts_with("/admin/api/")
        || matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
    {
        return Ok(());
    }
    let has_sfs = if let Some(raw) = headers.get("sec-fetch-site") {
        let val = raw.to_str().ok().map(str::trim).unwrap_or("");
        if !val.eq_ignore_ascii_case("same-origin") {
            return Err("cross-origin request blocked");
        }
        true
    } else {
        false
    };

    let has_origin = if let Some(raw) = headers.get(http::header::ORIGIN) {
        let origin_str = raw.to_str().ok().map(str::trim).unwrap_or("");
        let Some(origin) = normalize_origin(origin_str) else {
            return Err("cross-origin request blocked");
        };
        let Some(expected) = expected_request_origin(headers, uri) else {
            return Err("cross-origin request blocked");
        };
        if origin != expected {
            return Err("cross-origin request blocked");
        }
        true
    } else {
        false
    };

    let has_referer = if !has_origin {
        if let Some(raw) = headers.get(http::header::REFERER) {
            let ref_str = raw.to_str().ok().map(str::trim).unwrap_or("");
            let Some(referer) = normalize_origin(ref_str) else {
                return Err("cross-origin request blocked");
            };
            let Some(expected) = expected_request_origin(headers, uri) else {
                return Err("cross-origin request blocked");
            };
            if referer != expected {
                return Err("cross-origin request blocked");
            }
            true
        } else {
            false
        }
    } else {
        false
    };

    let has_cookie = crate::auth::get_cookie(headers, COOKIE_NAME).is_some();
    let has_token_header = headers.contains_key(http::header::AUTHORIZATION)
        || headers.contains_key("x-relayarr-admin-key");
    let has_host = headers.contains_key(http::header::HOST)
        || (trust_proxy_headers() && headers.contains_key("x-forwarded-host"));

    if has_cookie && !has_token_header && has_host && !has_sfs && !has_origin && !has_referer {
        return Err("missing Origin header for cookie-authenticated request");
    }
    Ok(())
}

async fn csrf_origin_middleware(req: Request, next: Next) -> Response {
    if let Err(msg) = check_admin_csrf(req.method(), req.uri().path(), req.headers(), req.uri()) {
        return json_err(StatusCode::FORBIDDEN, msg);
    }
    next.run(req).await
}

fn set_session_cookie(token: &str, secure: bool) -> HeaderValue {
    let mut s =
        format!("{COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={SESSION_TTL}");
    if secure {
        s.push_str("; Secure");
    }
    HeaderValue::from_str(&s).unwrap()
}

fn clear_session_cookie() -> HeaderValue {
    HeaderValue::from_static("relayarr_admin_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")
}

fn re_digits() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9]+$").unwrap())
}

fn re_movie_path() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:^|/)movie/([1-9][0-9]{0,9})(?:/|$)").unwrap())
}

fn re_series_path() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:^|/)series/([1-9][0-9]{0,9})(?:/|$)").unwrap())
}

fn re_movie_hash() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bmovie #([1-9][0-9]{0,9})\b").unwrap())
}

fn re_series_hash() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bseries #([1-9][0-9]{0,9})\b").unwrap())
}

pub fn route_template(path: &str) -> String {
    let mut parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    if let Some(&first) = parts.first() {
        if matches!(first, "radarr" | "sonarr" | "tautulli") {
            parts.remove(0);
        }
    }
    let mapped: Vec<&str> = parts
        .into_iter()
        .map(|p| if re_digits().is_match(p) { "{id}" } else { p })
        .collect();
    format!("/{}", mapped.join("/"))
}

/// Facts known when a 401 or 403 is recorded. `matched` is the caller the
/// presented key belongs to (`unknown` when it matches none). `key_src` is
/// `none`, `header`, `query`, or `both`.
#[derive(Debug, Clone)]
pub(crate) struct BlockedCall {
    pub status: u16,
    pub method: String,
    pub path: String,
    pub key_src: String,
    pub matched: String,
}

fn mount_service(path: &str) -> Option<&'static str> {
    match path.trim_matches('/').split('/').next().unwrap_or("") {
        "radarr" => Some("radarr"),
        "sonarr" => Some("sonarr"),
        "tautulli" => Some("tautulli"),
        _ => None,
    }
}

fn service_name(id: &str) -> &str {
    match id {
        "radarr" => "Radarr",
        "sonarr" => "Sonarr",
        "tautulli" => "Tautulli",
        "shared" => "shared Seerr",
        other => other,
    }
}

fn clip_chars(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Caller label, reason text, and a secret-free context object for a blocked call.
/// The caller is the mount that was hit (`/tautulli/...`), not "unknown", when the
/// prefix is present. The context keeps the original path and how the key arrived.
pub(crate) fn classify_blocked_call(call: &BlockedCall) -> (String, String, Map<String, Value>) {
    let mount = mount_service(&call.path);
    let caller = if let Some(service) = mount {
        service.to_string()
    } else if matches!(call.matched.as_str(), "radarr" | "sonarr" | "tautulli") {
        call.matched.clone()
    } else {
        "unknown".to_string()
    };

    let key = if call.key_src == "none" {
        "missing"
    } else if call.matched == "unknown" {
        "unrecognized"
    } else {
        call.matched.as_str()
    };

    let mut ctx = Map::new();
    let path = clip_chars(call.path.trim(), 180);
    if !path.is_empty() {
        ctx.insert("path".to_string(), json!(path));
    }
    if let Some(service) = mount {
        ctx.insert("service".to_string(), json!(service));
    }
    ctx.insert("key".to_string(), json!(key));
    ctx.insert("key_src".to_string(), json!(call.key_src));

    if call.status != 401 {
        let (_, target_kind, target_id) = extract_arr_target(&call.path, "");
        let reason = if let (Some(tk), Some(tid)) = (target_kind, target_id) {
            format!(
                "{} blocked on {tk} #{tid} (status {})",
                call.method, call.status
            )
        } else if call.method == "DELETE" {
            format!("{} blocked (status {})", call.method, call.status)
        } else {
            format!("status {}", call.status)
        };
        return (caller, reason, ctx);
    }

    let where_at = format!("{} {}", call.method, path);
    let reason = if call.key_src == "none" {
        format!(
            "Rejected — no API key was sent on {where_at} ({})",
            call.status
        )
    } else if call.key_src == "both" {
        format!(
            "Rejected — API key was sent more than once on {where_at} ({})",
            call.status
        )
    } else if let Some(service) = mount {
        if matches!(call.matched.as_str(), "radarr" | "sonarr" | "tautulli")
            && call.matched != service
        {
            format!(
                "Rejected — {} caller key was sent to {} on {where_at} ({})",
                service_name(&call.matched),
                service_name(service),
                call.status
            )
        } else if call.matched == "unknown" {
            format!(
                "Rejected — API key does not match a configured caller on {where_at} ({})",
                call.status
            )
        } else if call.matched == "shared" {
            format!(
                "Rejected — shared Seerr key was not accepted on {where_at} ({})",
                call.status
            )
        } else {
            format!(
                "Rejected — {} caller key was not accepted on {where_at} ({})",
                service_name(&call.matched),
                call.status
            )
        }
    } else if call.matched == "unknown" {
        format!(
            "Rejected — API key does not match a configured caller on {where_at} ({})",
            call.status
        )
    } else {
        format!(
            "Rejected — {} key was not accepted on {where_at} ({})",
            service_name(&call.matched),
            call.status
        )
    };
    (caller, clip_chars(&reason, 200), ctx)
}

pub fn extract_arr_target(
    path: &str,
    reason: &str,
) -> (Option<&'static str>, Option<&'static str>, Option<i64>) {
    for text in [path, reason] {
        if let Some(c) = re_movie_path()
            .captures(text)
            .or_else(|| re_movie_hash().captures(text))
        {
            if let Ok(id) = c[1].parse::<i64>() {
                return (Some("radarr"), Some("movie"), Some(id));
            }
        }
        if let Some(c) = re_series_path()
            .captures(text)
            .or_else(|| re_series_hash().captures(text))
        {
            if let Ok(id) = c[1].parse::<i64>() {
                return (Some("sonarr"), Some("series"), Some(id));
            }
        }
    }
    (None, None, None)
}

async fn require_auth_allow_read_post(
    rt: &GatewayRuntime,
    headers: &HeaderMap,
) -> Result<(String, Arc<tokio::sync::RwLock<AdminConfig>>), Response> {
    let Some(ref admin_lock) = rt.admin else {
        return Err(json_err(StatusCode::NOT_FOUND, "Not Found"));
    };
    let principal = {
        let cfg = admin_lock.read().await;
        resolve_principal(headers, &cfg).await
    };
    let Some(p) = principal else {
        return Err(json_err(StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    Ok((p, Arc::clone(admin_lock)))
}

async fn require_auth(
    rt: &GatewayRuntime,
    headers: &HeaderMap,
    method: &Method,
) -> Result<(String, Arc<tokio::sync::RwLock<AdminConfig>>), Response> {
    let (p, admin_lock) = require_auth_allow_read_post(rt, headers).await?;
    if p.starts_with("apikey-read:") && !matches!(*method, Method::GET | Method::HEAD) {
        return Err(json_err(StatusCode::FORBIDDEN, "read-only API key"));
    }
    Ok((p, admin_lock))
}

fn presented_key_record(headers: &HeaderMap, cfg: &AdminConfig) -> Option<ApiKeyRecord> {
    let store = cfg.api_key_store.as_ref()?;
    let mut candidates = Vec::new();
    if let Some(p) = headers
        .get("x-relayarr-admin-key")
        .and_then(|v| v.to_str().ok())
    {
        if !p.is_empty() {
            candidates.push(p.to_string());
        }
    }
    if let Some(auth) = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if auth.len() > 7 && auth[..7].eq_ignore_ascii_case("bearer ") {
            candidates.push(auth[7..].trim().to_string());
        }
    }
    for c in candidates {
        if let Some(rec) = store.find_by_hash(&sha256_hex(&c)) {
            return Some(rec);
        }
    }
    None
}

// ---------------- Service mount handlers ----------------

async fn handle_root(State(state): State<Arc<GatewayState>>) -> Response {
    if state.current().runtime.admin.is_some() {
        (StatusCode::FOUND, [(http::header::LOCATION, "/admin/ui/")]).into_response()
    } else {
        json_err(StatusCode::NOT_FOUND, "Not Found")
    }
}

pub(crate) fn sanitize_logged_path(uri: &Uri, mount_prefix: Option<&str>) -> String {
    let raw_path = uri.path();
    let path = match mount_prefix {
        Some(prefix) => match raw_path.strip_prefix(prefix) {
            Some("") => "/",
            Some(rest) if rest.starts_with('/') => rest,
            _ => raw_path,
        },
        None => raw_path,
    };
    let Some(query) = uri.query() else {
        return path.to_string();
    };
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    let mut any = false;
    for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
        let kl = k.to_ascii_lowercase();
        if matches!(
            kl.as_str(),
            "apikey"
                | "api_key"
                | "key"
                | "token"
                | "access_token"
                | "password"
                | "secret"
                | "code"
                | "state"
        ) {
            continue;
        }
        ser.append_pair(&k, &v);
        any = true;
    }
    if any {
        format!("{path}?{}", ser.finish())
    } else {
        path.to_string()
    }
}

fn short_status_reason(status: StatusCode, unconfigured: bool) -> &'static str {
    match status {
        StatusCode::BAD_REQUEST => "bad request",
        StatusCode::UNAUTHORIZED => "unauthorized",
        StatusCode::FORBIDDEN => "forbidden",
        StatusCode::NOT_FOUND => "not found",
        StatusCode::METHOD_NOT_ALLOWED => "method not allowed",
        StatusCode::CONFLICT => "conflict",
        StatusCode::PAYLOAD_TOO_LARGE => "payload too large",
        StatusCode::TOO_MANY_REQUESTS => "rate limited",
        StatusCode::BAD_GATEWAY => "upstream unreachable",
        StatusCode::SERVICE_UNAVAILABLE => {
            if unconfigured {
                "not configured"
            } else {
                "upstream unreachable"
            }
        }
        StatusCode::GATEWAY_TIMEOUT => "upstream timeout",
        _ => status.canonical_reason().unwrap_or("error"),
    }
}

fn log_proxy_call(
    service: &str,
    method: &Method,
    uri: &Uri,
    status: StatusCode,
    elapsed_ms: u128,
    unconfigured: bool,
) {
    let mount = format!("/{service}");
    let path = sanitize_logged_path(uri, Some(&mount));
    let code = status.as_u16();
    if status.is_server_error() {
        let reason = short_status_reason(status, unconfigured);
        tracing::error!("{service} {method} {path} {code} {elapsed_ms}ms {reason}");
    } else if status.is_client_error() {
        let reason = short_status_reason(status, unconfigured);
        tracing::warn!("{service} {method} {path} {code} {elapsed_ms}ms {reason}");
    } else {
        tracing::info!("{service} {method} {path} {code} {elapsed_ms}ms");
    }
}

async fn handle_radarr(
    State(state): State<Arc<GatewayState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let started = std::time::Instant::now();
    let active = state.current();
    let (resp, unconfigured) = match &active.radarr {
        Some(adapter) => (
            adapter
                .handle(method.clone(), uri.clone(), headers, body)
                .await,
            false,
        ),
        None => (
            json_err(StatusCode::SERVICE_UNAVAILABLE, "Radarr is not configured"),
            true,
        ),
    };
    log_proxy_call(
        "radarr",
        &method,
        &uri,
        resp.status(),
        started.elapsed().as_millis(),
        unconfigured,
    );
    resp
}

async fn handle_sonarr(
    State(state): State<Arc<GatewayState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let started = std::time::Instant::now();
    let active = state.current();
    let (resp, unconfigured) = match &active.sonarr {
        Some(adapter) => (
            adapter
                .handle(method.clone(), uri.clone(), headers, body)
                .await,
            false,
        ),
        None => (
            json_err(StatusCode::SERVICE_UNAVAILABLE, "Sonarr is not configured"),
            true,
        ),
    };
    log_proxy_call(
        "sonarr",
        &method,
        &uri,
        resp.status(),
        started.elapsed().as_millis(),
        unconfigured,
    );
    resp
}

async fn handle_tautulli(
    State(state): State<Arc<GatewayState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let started = std::time::Instant::now();
    let active = state.current();
    let (resp, unconfigured) = match &active.tautulli {
        Some(adapter) => (
            adapter
                .handle(method.clone(), uri.clone(), headers, body)
                .await,
            false,
        ),
        None => (
            json_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "Tautulli is not configured",
            ),
            true,
        ),
    };
    log_proxy_call(
        "tautulli",
        &method,
        &uri,
        resp.status(),
        started.elapsed().as_millis(),
        unconfigured,
    );
    resp
}

// ---------------- Router construction ----------------

const ADMIN_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https: http:; font-src 'self' data:; connect-src 'self' https: http:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'";

fn is_admin_surface_path(path: &str) -> bool {
    path == "/" || path == "/admin" || path.starts_with("/admin/") || path == "/mcp"
}

async fn admin_security_headers_middleware(req: Request, next: Next) -> Response {
    let is_admin = is_admin_surface_path(req.uri().path());
    let mut resp = next.run(req).await;
    if is_admin {
        let headers = resp.headers_mut();
        headers
            .entry(http::header::X_CONTENT_TYPE_OPTIONS)
            .or_insert_with(|| HeaderValue::from_static("nosniff"));
        headers
            .entry(http::header::X_FRAME_OPTIONS)
            .or_insert_with(|| HeaderValue::from_static("DENY"));
        headers
            .entry(http::header::REFERRER_POLICY)
            .or_insert_with(|| HeaderValue::from_static("no-referrer"));
        headers
            .entry(http::header::CONTENT_SECURITY_POLICY)
            .or_insert_with(|| HeaderValue::from_static(ADMIN_CSP));
    }
    resp
}

async fn admin_access_log_middleware(req: Request, next: Next) -> Response {
    let is_admin = is_admin_surface_path(req.uri().path());
    if !is_admin {
        return next.run(req).await;
    }
    let method = req.method().clone();
    let path = sanitize_logged_path(req.uri(), None);
    let started = std::time::Instant::now();
    let resp = next.run(req).await;
    let status = resp.status();
    let code = status.as_u16();
    let elapsed_ms = started.elapsed().as_millis();
    if status.is_server_error() {
        let reason = short_status_reason(status, false);
        tracing::error!("admin {method} {path} {code} {elapsed_ms}ms {reason}");
    } else if status.is_client_error() {
        let reason = short_status_reason(status, false);
        tracing::warn!("admin {method} {path} {code} {elapsed_ms}ms {reason}");
    } else if method != Method::GET && method != Method::HEAD && method != Method::OPTIONS {
        tracing::info!("admin {method} {path} {code} {elapsed_ms}ms");
    }
    resp
}

const DATA_PLANE_MAX_BODY_BYTES: usize = 256 * 1024;

async fn data_plane_guard_middleware(
    State(state): State<Arc<GatewayState>>,
    req: Request,
    next: Next,
) -> Response {
    let Ok(_permit) = state.data_plane_permits.clone().try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(http::header::RETRY_AFTER, "1")],
            Json(json!({ "error": "Too many concurrent requests" })),
        )
            .into_response();
    };

    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
    let service = mount_service(req.uri().path());

    if state.data_auth_limiter.is_limited(peer, req.headers()) {
        if let Some(svc) = service {
            log_proxy_call(
                svc,
                req.method(),
                req.uri(),
                StatusCode::TOO_MANY_REQUESTS,
                0,
                false,
            );
        }
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(http::header::RETRY_AFTER, "60")],
            Json(json!({ "error": "Too many authentication failures" })),
        )
            .into_response();
    }

    // Authenticate before Axum buffers any request body.
    if let Some(svc) = service {
        let active = state.current();
        let keys = match svc {
            "radarr" => active
                .radarr
                .as_ref()
                .map(|a| (a.cfg.caller_key.as_str(), a.cfg.shared_caller_key.as_str())),
            "sonarr" => active
                .sonarr
                .as_ref()
                .map(|a| (a.cfg.caller_key.as_str(), a.cfg.shared_caller_key.as_str())),
            "tautulli" => active
                .tautulli
                .as_ref()
                .map(|a| (a.cfg.caller_key.as_str(), a.cfg.shared_caller_key.as_str())),
            _ => None,
        };
        if let Some((primary, shared)) = keys {
            let pairs: Vec<(String, String)> =
                url::form_urlencoded::parse(req.uri().query().unwrap_or("").as_bytes())
                    .map(|(k, v)| (k.into_owned(), v.into_owned()))
                    .collect();
            let authed = extract_single_caller_key(req.headers(), &pairs)
                .is_ok_and(|k| verify_caller_key(&k, primary, shared));
            if !authed {
                state.data_auth_limiter.record_failure(peer, req.headers());
                log_proxy_call(
                    svc,
                    req.method(),
                    req.uri(),
                    StatusCode::UNAUTHORIZED,
                    0,
                    false,
                );
                return json_err(StatusCode::UNAUTHORIZED, "Unauthorized");
            }
        }

        // Reject non-empty Content-Length on GET/HEAD/DELETE before buffering.
        if matches!(*req.method(), Method::GET | Method::HEAD | Method::DELETE) {
            let has_body = req
                .headers()
                .get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u64>().ok())
                .is_some_and(|n| n > 0);
            if has_body {
                log_proxy_call(
                    svc,
                    req.method(),
                    req.uri(),
                    StatusCode::BAD_REQUEST,
                    0,
                    false,
                );
                return json_err(StatusCode::BAD_REQUEST, "Request rejected");
            }
        }
    }

    next.run(req).await
}

fn finish_router(router: Router<Arc<GatewayState>>, state: Arc<GatewayState>) -> Router {
    router
        .fallback(ep_not_found)
        .layer(middleware::from_fn(csrf_origin_middleware))
        .layer(middleware::from_fn(admin_security_headers_middleware))
        .layer(middleware::from_fn(admin_access_log_middleware))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            audit_middleware,
        ))
        .with_state(state)
}

fn finish_data_router(router: Router<Arc<GatewayState>>, state: Arc<GatewayState>) -> Router {
    router
        .fallback(ep_not_found)
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            audit_middleware,
        ))
        .with_state(state)
}

fn data_routes(state: Arc<GatewayState>) -> Router<Arc<GatewayState>> {
    Router::new()
        .route("/radarr", any(handle_radarr))
        .route("/radarr/{*path}", any(handle_radarr))
        .route("/sonarr", any(handle_sonarr))
        .route("/sonarr/{*path}", any(handle_sonarr))
        .route("/tautulli", any(handle_tautulli))
        .route("/tautulli/{*path}", any(handle_tautulli))
        .layer(DefaultBodyLimit::max(DATA_PLANE_MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            state,
            data_plane_guard_middleware,
        ))
}

fn presented_mcp_token(headers: &HeaderMap) -> String {
    if let Some(auth) = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if auth.len() > 7 && auth[..7].eq_ignore_ascii_case("bearer ") {
            return auth[7..].trim().to_string();
        }
    }
    headers
        .get("x-relayarr-admin-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_string()
}

fn admin_loopback(rt: &GatewayRuntime) -> String {
    let port = if rt.listeners_split {
        rt.env
            .get("RELAY_ADMIN_PORT")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("8790")
    } else {
        rt.env
            .get("RELAY_PORT")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("8791")
    };
    let host = if rt.listeners_split {
        rt.env
            .get("RELAY_ADMIN_BIND")
            .or_else(|| rt.env.get("RELAY_BIND"))
    } else {
        rt.env.get("RELAY_BIND")
    }
    .map(|s| s.trim())
    .filter(|s| !s.is_empty())
    .unwrap_or("127.0.0.1");
    let host = if host == "0.0.0.0" || host == "::" {
        "127.0.0.1"
    } else {
        host
    };
    format!("http://{host}:{port}")
}

fn mcp_unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(http::header::WWW_AUTHENTICATE, "Bearer")],
        Json(json!({ "error": "unauthorized" })),
    )
        .into_response()
}

async fn ep_mcp(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    if let Err(msg) = crate::mcp::validate_mcp_origin(&headers, &uri) {
        return json_err(StatusCode::FORBIDDEN, msg);
    }
    let active = state.current();
    let enabled = active
        .runtime
        .settings_store
        .snapshot()
        .get("mcp")
        .and_then(|m| m.get("enabled"))
        .and_then(|v| v.as_bool())
        == Some(true);
    if !enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    let token = presented_mcp_token(&headers);
    if token.is_empty() {
        return mcp_unauthorized();
    }
    let Some(ref admin_lock) = active.runtime.admin else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let allowed = {
        let cfg = admin_lock.read().await;
        crate::auth::resolve_token_principal(&token, &cfg)
            .await
            .is_some()
    };
    if !allowed {
        return mcp_unauthorized();
    }
    let client = McpClient::new(admin_loopback(&active.runtime), token.clone());
    let Ok(req) = serde_json::from_slice::<Value>(&body) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": "Parse error" }
            })),
        )
            .into_response();
    };
    match handle_rpc(&client, &req, Some(&token)).await {
        Some(resp) => Json(resp).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

fn admin_routes(router: Router<Arc<GatewayState>>) -> Router<Arc<GatewayState>> {
    router
        .route("/", get(handle_root).head(handle_root))
        .route("/mcp", post(ep_mcp))
        // Admin Auth
        .route("/admin/api/auth/session", get(ep_session))
        .route("/admin/api/auth/setup", post(ep_auth_setup))
        .route("/admin/api/auth/login", post(ep_login))
        .route("/admin/api/auth/logout", post(ep_logout))
        .route("/admin/api/auth/apikey-verify", post(ep_apikey_verify))
        // Admin API keys
        .route(
            "/admin/api/api-keys",
            get(ep_api_keys_list).post(ep_api_key_create),
        )
        .route("/admin/api/api-keys/current", get(ep_api_key_current))
        .route(
            "/admin/api/api-keys/current/rotate",
            post(ep_api_key_rotate_current),
        )
        .route(
            "/admin/api/api-keys/rotate-current",
            post(ep_api_key_rotate_current),
        )
        .route("/admin/api/api-keys/{key_id}", delete(ep_api_key_revoke))
        .route(
            "/admin/api/api-keys/{key_id}/rotate",
            post(ep_api_key_rotate),
        )
        // Status, Checks, Audit, Notifications
        .route("/admin/api/status", get(ep_status))
        .route("/admin/api/ready", get(ep_ready))
        .route("/admin/api/setup-check", get(ep_setup_check))
        .route("/admin/api/journal", get(ep_journal_list))
        .route(
            "/admin/api/journal/{service}/{key}",
            delete(ep_journal_clear),
        )
        .route("/admin/api/audit", get(ep_audit))
        .route("/admin/api/notifications/test", post(ep_notify_test))
        // Profiles, Roots, Rules
        .route("/admin/api/profiles", get(ep_profiles))
        .route("/admin/api/root-folders", get(ep_root_folders))
        .route(
            "/admin/api/rules",
            get(ep_rules_list).put(ep_rules_put).post(ep_rules_create),
        )
        .route("/admin/api/rules/preview", post(ep_rules_preview))
        .route(
            "/admin/api/rules/{rule_id}",
            put(ep_rules_update).delete(ep_rules_delete),
        )
        // Library profile adjuster
        .route("/admin/api/library/tags", get(ep_library_tags))
        .route("/admin/api/library/preview", post(ep_library_preview))
        .route("/admin/api/library/apply", post(ep_library_apply))
        // Settings, Actions, Seerr, Search, Restart
        .route(
            "/admin/api/settings",
            get(ep_settings_get).put(ep_settings_put),
        )
        .route("/admin/api/settings/test", post(ep_settings_test))
        .route("/admin/api/settings/seerr-key", post(ep_seerr_key_copy))
        .route("/admin/api/settings/password", post(ep_change_password))
        .route("/admin/api/actions", get(ep_actions_get))
        .route("/admin/api/actions/{service}", put(ep_actions_put))
        .route(
            "/admin/api/seerr/servers",
            get(ep_seerr_servers).post(ep_seerr_servers),
        )
        .route(
            "/admin/api/seerr/auto-configure",
            post(ep_seerr_auto_configure),
        )
        .route("/admin/api/seerr/roll-key", post(ep_seerr_roll_key))
        .route("/admin/api/search/{kind}", get(ep_search))
        .route("/admin/api/system/restart", post(ep_system_restart))
        // Admin UI SPA
        .route("/admin", get(ep_ui_index))
        .route("/admin/", get(ep_ui_index))
        .route("/admin/ui", get(ep_ui_index))
        .route("/admin/ui/", get(ep_ui_index))
        .route("/admin/ui/{*path}", get(ep_ui_path))
}

/// Every route on one socket. Used when `RELAY_ADMIN_PORT` is unset or equal to `RELAY_PORT`.
pub fn build_router(state: Arc<GatewayState>) -> Router {
    let combined = admin_routes(Router::new()).merge(data_routes(Arc::clone(&state)));
    finish_router(combined, state)
}

/// Seerr mounts only. `/`, `/admin`, and `/admin/api` fall through to 404.
pub fn build_data_router(state: Arc<GatewayState>) -> Router {
    finish_data_router(data_routes(Arc::clone(&state)), state)
}

/// Admin UI and admin API. Seerr mounts fall through to 404.
pub fn build_admin_router(state: Arc<GatewayState>) -> Router {
    finish_router(admin_routes(Router::new()), state)
}
