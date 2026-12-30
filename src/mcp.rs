//! Relayarr MCP server (stdio + Streamable HTTP JSON-RPC 2.0) exposing all 27 `relayarr_*` tools.
//!
//! Talks strictly to the gateway Admin HTTP API — no direct DB/state access.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use reqwest::{Client, Method};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::metadata::build_http_client;
use crate::util::{ct_eq_str, load_secret_file};
use crate::version::VERSION;

#[derive(Clone)]
pub struct McpClient {
    pub base_url: String,
    pub admin_key: String,
    http: Client,
}

impl McpClient {
    pub fn new(base_url: String, admin_key: String) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            admin_key,
            http: build_http_client(30.0),
        }
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        params: Option<&[(String, String)]>,
        key_override: Option<&str>,
    ) -> Result<Value, String> {
        let key = key_override.unwrap_or(&self.admin_key);
        let url = format!("{}{}", self.base_url, path);
        let mut req = self
            .http
            .request(method.clone(), &url)
            .header(http::header::AUTHORIZATION, format!("Bearer {key}"));
        if let Some(p) = params {
            if !p.is_empty() {
                req = req.query(p);
            }
        }
        if let Some(b) = body {
            req = req.json(b);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("Relayarr API request error: {e}"))?;
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        if status >= 400 {
            let snippet: String = text.chars().take(300).collect();
            return Err(format!(
                "Relayarr API {} {path} failed: HTTP {status}: {snippet}",
                method.as_str()
            ));
        }
        Ok(serde_json::from_str(&text).unwrap_or_else(|_| json!({ "status": status })))
    }

    pub async fn verify_bearer(&self, token: &str) -> Option<String> {
        if token.is_empty() {
            return None;
        }
        if !self.admin_key.is_empty() && ct_eq_str(token, &self.admin_key) {
            return Some(token.to_string());
        }
        let res = self
            .request(
                Method::POST,
                "/admin/api/auth/apikey-verify",
                Some(&json!({ "key": token })),
                None,
                Some(&self.admin_key),
            )
            .await
            .ok()?;
        if res.get("valid") == Some(&Value::Bool(true)) {
            Some(token.to_string())
        } else {
            None
        }
    }
}

fn tool_def(
    name: &str,
    description: &str,
    properties: Value,
    required: &[&str],
    read_only: bool,
    destructive: bool,
) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": required,
        },
        "annotations": {
            "readOnlyHint": read_only,
            "destructiveHint": destructive,
        }
    })
}

pub fn tools_list() -> Vec<Value> {
    vec![
        tool_def(
            "relayarr_status",
            "Gateway status: operation counts, 7d activity summary, rules count, notification config.",
            json!({}),
            &[],
            true,
            false,
        ),
        tool_def(
            "relayarr_setup_check",
            "Run the setup checklist: backend connectivity/auth, profiles, roots, baseline, policy, rules validity.",
            json!({}),
            &[],
            true,
            false,
        ),
        tool_def(
            "relayarr_audit",
            "Query the audit log. kind: success|denied|auth-failed|admin-*; caller: radarr|sonarr|tautulli|admin|unknown; q: text search.",
            json!({
                "kind": {"type": "string"},
                "method": {"type": "string"},
                "caller": {"type": "string"},
                "q": {"type": "string"},
                "limit": {"type": "integer", "default": 100}
            }),
            &[],
            true,
            false,
        ),
        tool_def(
            "relayarr_settings_get",
            "Get masked effective settings: service URLs/keys (fingerprints only), SMTP, runtime, roots, profiles, admin/OIDC summary.",
            json!({}),
            &[],
            true,
            false,
        ),
        tool_def(
            "relayarr_settings_save",
            "Save a settings patch (live hot-reloaded immediately). Null clears a field, omitted keeps it, and an empty string keeps secrets and notification URLs.",
            json!({
                "patch": {"type": "object"}
            }),
            &["patch"],
            false,
            false,
        ),
        tool_def(
            "relayarr_settings_test",
            "Test a service connection (radarr|sonarr|tautulli|seerr) without saving.",
            json!({
                "service": {"type": "string"},
                "url": {"type": "string"},
                "key": {"type": "string"}
            }),
            &["service"],
            true,
            false,
        ),
        tool_def(
            "relayarr_reload_gateway",
            "Hot-reload the gateway runtime in place.",
            json!({}),
            &[],
            false,
            true,
        ),
        tool_def(
            "relayarr_restart_gateway",
            "Alias for relayarr_reload_gateway (hot-reloads the gateway runtime in place).",
            json!({}),
            &[],
            false,
            true,
        ),
        tool_def(
            "relayarr_rules_list",
            "List visual upgrade rules for a service (radarr|sonarr).",
            json!({
                "service": {"type": "string"}
            }),
            &["service"],
            true,
            false,
        ),
        tool_def(
            "relayarr_rule_create",
            "Create one visual rule.",
            json!({
                "rule": {"type": "object"}
            }),
            &["rule"],
            false,
            false,
        ),
        tool_def(
            "relayarr_rule_update",
            "Update one visual rule in place by id.",
            json!({
                "rule_id": {"type": "string"},
                "rule": {"type": "object"}
            }),
            &["rule_id", "rule"],
            false,
            false,
        ),
        tool_def(
            "relayarr_rule_delete",
            "Delete a visual rule by id.",
            json!({
                "rule_id": {"type": "string"}
            }),
            &["rule_id"],
            false,
            true,
        ),
        tool_def(
            "relayarr_rules_replace",
            "Replace all rules for a service (radarr|sonarr).",
            json!({
                "service": {"type": "string"},
                "rules": {"type": "array"}
            }),
            &["service", "rules"],
            false,
            false,
        ),
        tool_def(
            "relayarr_preview",
            "Read-only decision trace: for radarr pass tmdb_id, for sonarr pass tvdb_id.",
            json!({
                "service": {"type": "string"},
                "tmdb_id": {"type": "integer"},
                "tvdb_id": {"type": "integer"}
            }),
            &["service"],
            true,
            false,
        ),
        tool_def(
            "relayarr_profiles",
            "List valid quality profiles for radarr|sonarr.",
            json!({
                "service": {"type": "string"}
            }),
            &["service"],
            true,
            false,
        ),
        tool_def(
            "relayarr_search_person",
            "Search actors and directors via Seerr TMDB search (returns TMDB person ids and names).",
            json!({
                "q": {"type": "string"}
            }),
            &["q"],
            true,
            false,
        ),
        tool_def(
            "relayarr_search_company",
            "Search production studios/companies via Seerr TMDB search (returns TMDB company ids and names).",
            json!({
                "q": {"type": "string"}
            }),
            &["q"],
            true,
            false,
        ),
        tool_def(
            "relayarr_search_series",
            "Search series by title via Sonarr lookup (returns TVDB ids).",
            json!({
                "q": {"type": "string"}
            }),
            &["q"],
            true,
            false,
        ),
        tool_def(
            "relayarr_search_movie",
            "Search movies by title via Radarr lookup (returns TMDB ids).",
            json!({
                "q": {"type": "string"}
            }),
            &["q"],
            true,
            false,
        ),
        tool_def(
            "relayarr_notify_test",
            "Send a test notification using the currently running configuration.",
            json!({}),
            &[],
            false,
            false,
        ),
        tool_def(
            "relayarr_change_password",
            "Set or change the admin password. When a local password exists, current_password must match it. When none is set, any authenticated full admin may set the first one and current_password is ignored.",
            json!({
                "current_password": {"type": "string"},
                "new_password": {"type": "string"}
            }),
            &["current_password", "new_password"],
            false,
            true,
        ),
        tool_def(
            "relayarr_api_key_list",
            "List named API keys (masked fingerprints, access level, last used).",
            json!({}),
            &[],
            true,
            false,
        ),
        tool_def(
            "relayarr_api_key_create",
            "Create a named API key (access: full|read). Plaintext key is returned once.",
            json!({
                "name": {"type": "string", "default": "MCP key"},
                "access": {"type": "string", "default": "full"}
            }),
            &[],
            false,
            false,
        ),
        tool_def(
            "relayarr_api_key_rotate",
            "Roll an API key by id.",
            json!({
                "key_id": {"type": "string"}
            }),
            &["key_id"],
            false,
            false,
        ),
        tool_def(
            "relayarr_api_key_revoke",
            "Revoke an API key by id.",
            json!({
                "key_id": {"type": "string"}
            }),
            &["key_id"],
            false,
            true,
        ),
        tool_def(
            "relayarr_api_key_current",
            "Show the masked record of the API key this MCP client authenticated with.",
            json!({}),
            &[],
            true,
            false,
        ),
        tool_def(
            "relayarr_api_key_rotate_current",
            "Roll the API key this client authenticated with.",
            json!({}),
            &[],
            false,
            false,
        ),
    ]
}

fn validate_path_segment<'a>(value: &'a str, label: &str) -> Result<&'a str, String> {
    if value.is_empty()
        || value.len() > 128
        || value == "."
        || value == ".."
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(format!("invalid {label}"));
    }
    Ok(value)
}

fn normalize_origin(raw: &str) -> Option<(String, String, u16)> {
    let parsed = url::Url::parse(raw.trim()).ok()?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https") {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    let port = parsed.port_or_known_default()?;
    Some((scheme, host, port))
}

pub(crate) fn validate_mcp_origin(headers: &HeaderMap, uri: &Uri) -> Result<(), &'static str> {
    if let Some(raw) = headers.get("sec-fetch-site") {
        let val = raw.to_str().ok().map(str::trim).unwrap_or("");
        if !val.eq_ignore_ascii_case("same-origin") && !val.eq_ignore_ascii_case("none") {
            return Err("cross-origin MCP request blocked");
        }
    }
    if let Some(raw) = headers.get(http::header::ORIGIN) {
        let origin_str = raw.to_str().ok().map(str::trim).unwrap_or("");
        let Some(origin) = normalize_origin(origin_str) else {
            return Err("cross-origin MCP request blocked");
        };
        let trust_proxy = crate::auth::trust_proxy_headers();
        let scheme = if trust_proxy {
            headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.split(',').next())
                .map(str::trim)
                .filter(|s| s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https"))
                .map(|s| s.to_ascii_lowercase())
        } else {
            None
        }
        .unwrap_or_else(|| {
            if uri
                .scheme_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("https"))
            {
                "https".to_string()
            } else {
                "http".to_string()
            }
        });
        let hostport = if trust_proxy {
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
        .or_else(|| uri.authority().map(|a| a.as_str()));
        let Some(expected) = hostport.and_then(|h| normalize_origin(&format!("{scheme}://{h}")))
        else {
            return Err("cross-origin MCP request blocked");
        };
        if origin != expected {
            return Err("cross-origin MCP request blocked");
        }
    }
    Ok(())
}

async fn call_tool(
    client: &McpClient,
    name: &str,
    args: &Map<String, Value>,
    presented_token: Option<&str>,
) -> Result<Value, String> {
    let s = |k: &str| args.get(k).and_then(|v| v.as_str()).unwrap_or("");
    let i = |k: &str| args.get(k).and_then(|v| v.as_i64()).unwrap_or(0);
    let k = presented_token;

    match name {
        "relayarr_status" => {
            client
                .request(Method::GET, "/admin/api/status", None, None, k)
                .await
        }
        "relayarr_setup_check" => {
            client
                .request(Method::GET, "/admin/api/setup-check", None, None, k)
                .await
        }
        "relayarr_audit" => {
            let mut params = Vec::new();
            let limit = args.get("limit").and_then(|v| v.as_i64()).unwrap_or(100);
            params.push(("limit".to_string(), limit.to_string()));
            for key in ["kind", "method", "caller", "q"] {
                let v = s(key);
                if !v.is_empty() {
                    params.push((key.to_string(), v.to_string()));
                }
            }
            client
                .request(Method::GET, "/admin/api/audit", None, Some(&params), k)
                .await
        }
        "relayarr_settings_get" => {
            client
                .request(Method::GET, "/admin/api/settings", None, None, k)
                .await
        }
        "relayarr_settings_save" => {
            let patch = args
                .get("patch")
                .ok_or_else(|| "patch required".to_string())?;
            client
                .request(Method::PUT, "/admin/api/settings", Some(patch), None, k)
                .await
        }
        "relayarr_settings_test" => {
            let mut body = json!({ "service": s("service") });
            if !s("url").is_empty() {
                body["url"] = Value::String(s("url").to_string());
            }
            if !s("key").is_empty() {
                body["key"] = Value::String(s("key").to_string());
            }
            client
                .request(
                    Method::POST,
                    "/admin/api/settings/test",
                    Some(&body),
                    None,
                    k,
                )
                .await
        }
        "relayarr_reload_gateway" | "relayarr_restart_gateway" => {
            client
                .request(
                    Method::POST,
                    "/admin/api/system/restart",
                    Some(&json!({})),
                    None,
                    k,
                )
                .await
        }
        "relayarr_rules_list" => {
            let params = vec![("service".to_string(), s("service").to_string())];
            client
                .request(Method::GET, "/admin/api/rules", None, Some(&params), k)
                .await
        }
        "relayarr_rule_create" => {
            let rule = args
                .get("rule")
                .ok_or_else(|| "rule required".to_string())?;
            client
                .request(Method::POST, "/admin/api/rules", Some(rule), None, k)
                .await
        }
        "relayarr_rule_update" => {
            let rid = validate_path_segment(s("rule_id"), "rule_id")?;
            let rule = args
                .get("rule")
                .ok_or_else(|| "rule required".to_string())?;
            client
                .request(
                    Method::PUT,
                    &format!("/admin/api/rules/{rid}"),
                    Some(rule),
                    None,
                    k,
                )
                .await
        }
        "relayarr_rule_delete" => {
            let rid = validate_path_segment(s("rule_id"), "rule_id")?;
            client
                .request(
                    Method::DELETE,
                    &format!("/admin/api/rules/{rid}"),
                    None,
                    None,
                    k,
                )
                .await
        }
        "relayarr_rules_replace" => {
            let params = vec![("service".to_string(), s("service").to_string())];
            let rules = args.get("rules").cloned().unwrap_or_else(|| json!([]));
            client
                .request(
                    Method::PUT,
                    "/admin/api/rules",
                    Some(&json!({ "rules": rules })),
                    Some(&params),
                    k,
                )
                .await
        }
        "relayarr_preview" => {
            let mut body = json!({ "service": s("service") });
            if i("tmdb_id") > 0 {
                body["tmdb_id"] = json!(i("tmdb_id"));
            }
            if i("tvdb_id") > 0 {
                body["tvdb_id"] = json!(i("tvdb_id"));
            }
            client
                .request(
                    Method::POST,
                    "/admin/api/rules/preview",
                    Some(&body),
                    None,
                    k,
                )
                .await
        }
        "relayarr_profiles" => {
            let params = vec![("service".to_string(), s("service").to_string())];
            client
                .request(Method::GET, "/admin/api/profiles", None, Some(&params), k)
                .await
        }
        "relayarr_search_person" => {
            let params = vec![("q".to_string(), s("q").to_string())];
            client
                .request(
                    Method::GET,
                    "/admin/api/search/person",
                    None,
                    Some(&params),
                    k,
                )
                .await
        }
        "relayarr_search_company" => {
            let params = vec![("q".to_string(), s("q").to_string())];
            client
                .request(
                    Method::GET,
                    "/admin/api/search/company",
                    None,
                    Some(&params),
                    k,
                )
                .await
        }
        "relayarr_search_series" => {
            let params = vec![("q".to_string(), s("q").to_string())];
            client
                .request(
                    Method::GET,
                    "/admin/api/search/series",
                    None,
                    Some(&params),
                    k,
                )
                .await
        }
        "relayarr_search_movie" => {
            let params = vec![("q".to_string(), s("q").to_string())];
            client
                .request(
                    Method::GET,
                    "/admin/api/search/movie",
                    None,
                    Some(&params),
                    k,
                )
                .await
        }
        "relayarr_notify_test" => {
            client
                .request(
                    Method::POST,
                    "/admin/api/notifications/test",
                    Some(&json!({})),
                    None,
                    k,
                )
                .await
        }
        "relayarr_change_password" => {
            let body = json!({
                "current_password": s("current_password"),
                "new_password": s("new_password"),
            });
            client
                .request(
                    Method::POST,
                    "/admin/api/settings/password",
                    Some(&body),
                    None,
                    k,
                )
                .await
        }
        "relayarr_api_key_list" => {
            client
                .request(Method::GET, "/admin/api/api-keys", None, None, k)
                .await
        }
        "relayarr_api_key_create" => {
            let name = if s("name").is_empty() {
                "MCP key"
            } else {
                s("name")
            };
            let access = if s("access").is_empty() {
                "full"
            } else {
                s("access")
            };
            client
                .request(
                    Method::POST,
                    "/admin/api/api-keys",
                    Some(&json!({ "name": name, "access": access })),
                    None,
                    k,
                )
                .await
        }
        "relayarr_api_key_rotate" => {
            let kid = validate_path_segment(s("key_id"), "key_id")?;
            client
                .request(
                    Method::POST,
                    &format!("/admin/api/api-keys/{kid}/rotate"),
                    Some(&json!({})),
                    None,
                    k,
                )
                .await
        }
        "relayarr_api_key_revoke" => {
            let kid = validate_path_segment(s("key_id"), "key_id")?;
            client
                .request(
                    Method::DELETE,
                    &format!("/admin/api/api-keys/{kid}"),
                    None,
                    None,
                    k,
                )
                .await
        }
        "relayarr_api_key_current" => {
            client
                .request(Method::GET, "/admin/api/api-keys/current", None, None, k)
                .await
        }
        "relayarr_api_key_rotate_current" => {
            let body = match presented_token {
                Some(tok) if !ct_eq_str(tok, &client.admin_key) => json!({ "key": tok }),
                _ => json!({}),
            };
            client
                .request(
                    Method::POST,
                    "/admin/api/api-keys/rotate-current",
                    Some(&body),
                    None,
                    k,
                )
                .await
        }
        _ => Err(format!("Unknown tool: {name}")),
    }
}

pub async fn handle_rpc(
    client: &McpClient,
    req: &Value,
    presented_token: Option<&str>,
) -> Option<Value> {
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = req.get("params").and_then(|v| v.as_object());

    // Notifications (no id) require no response
    if id.is_none() && method.starts_with("notifications/") {
        return None;
    }

    let id_val = id.unwrap_or(Value::Null);
    match method {
        "initialize" => Some(json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": {
                    "tools": { "listChanged": false }
                },
                "serverInfo": {
                    "name": "relayarr",
                    "version": VERSION
                },
                "instructions": "Operate the Relayarr gateway (Seerr -> Radarr/Sonarr/Tautulli quality relay)."
            }
        })),
        "ping" => Some(json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "result": {}
        })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "result": {
                "tools": tools_list()
            }
        })),
        "tools/call" => {
            let tool_name = params
                .and_then(|p| p.get("name"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let empty_map = Map::new();
            let args = params
                .and_then(|p| p.get("arguments"))
                .and_then(|v| v.as_object())
                .unwrap_or(&empty_map);
            match call_tool(client, tool_name, args, presented_token).await {
                Ok(val) => {
                    let text = serde_json::to_string_pretty(&val).unwrap_or_default();
                    Some(json!({
                        "jsonrpc": "2.0",
                        "id": id_val,
                        "result": {
                            "content": [{ "type": "text", "text": text }],
                            "structuredContent": val,
                            "isError": false
                        }
                    }))
                }
                Err(err) => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": {
                        "content": [{ "type": "text", "text": err }],
                        "isError": true
                    }
                })),
            }
        }
        _ => Some(json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "error": {
                "code": -32601,
                "message": format!("Method not found: {method}")
            }
        })),
    }
}

async fn http_mcp_post(
    State(client): State<Arc<McpClient>>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    if let Err(msg) = validate_mcp_origin(&headers, &uri) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": msg }))).into_response();
    }
    let auth = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let bearer = if auth.len() > 7 && auth[..7].eq_ignore_ascii_case("bearer ") {
        auth[7..].trim()
    } else {
        ""
    };
    let Some(valid_token) = client.verify_bearer(bearer).await else {
        return (
            StatusCode::UNAUTHORIZED,
            [(http::header::WWW_AUTHENTICATE, "Bearer")],
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    };
    let Ok(req) = serde_json::from_slice::<Value>(&body) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "jsonrpc": "2.0", "id": Value::Null, "error": { "code": -32700, "message": "Parse error" } })),
        )
            .into_response();
    };
    match handle_rpc(&client, &req, Some(&valid_token)).await {
        Some(resp) => Json(resp).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

async fn http_healthz() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

pub(crate) fn admin_key_from_sources(
    key: Option<&str>,
    key_file: Option<&str>,
) -> Result<String, String> {
    if let Some(k) = key.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(k.to_string());
    }
    if let Some(kf) = key_file.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(load_secret_file(kf)?.0);
    }
    Err("RELAYARR_ADMIN_KEY or RELAYARR_ADMIN_KEY_FILE is required".to_string())
}

fn admin_key_from_env() -> Result<String, String> {
    admin_key_from_sources(
        std::env::var("RELAYARR_ADMIN_KEY").ok().as_deref(),
        std::env::var("RELAYARR_ADMIN_KEY_FILE").ok().as_deref(),
    )
}

pub async fn run_mcp() -> Result<(), String> {
    let base_url = std::env::var("RELAYARR_ADMIN_BASE_URL")
        .unwrap_or_else(|_| "https://relayarr.example.com".to_string());
    let admin_key = admin_key_from_env()?;
    let client = Arc::new(McpClient::new(base_url, admin_key));
    let transport = std::env::var("MCP_TRANSPORT").unwrap_or_else(|_| "stdio".to_string());

    if transport == "streamable-http" {
        // Keep the management API private unless the operator explicitly opts in
        // to a container/network reachable listener.
        let host = std::env::var("MCP_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
        let port: u16 = std::env::var("MCP_PORT")
            .unwrap_or_else(|_| "8788".to_string())
            .parse()
            .map_err(|_| "Invalid MCP_PORT".to_string())?;
        let addr: SocketAddr = format!("{host}:{port}")
            .parse()
            .map_err(|_| "Invalid MCP_HOST:MCP_PORT".to_string())?;
        let app = Router::new()
            .route("/mcp", post(http_mcp_post))
            .route("/healthz", get(http_healthz))
            .with_state(client);
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|e| format!("MCP bind failed: {e}"))?;
        tracing::info!("Relayarr MCP Streamable HTTP listening on {addr}");
        axum::serve(listener, app)
            .await
            .map_err(|e| format!("MCP server error: {e}"))
    } else {
        let stdin = tokio::io::stdin();
        let mut stdout = tokio::io::stdout();
        let mut lines = BufReader::new(stdin).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(req) = serde_json::from_str::<Value>(trimmed) {
                if let Some(resp) = handle_rpc(&client, &req, None).await {
                    let mut out = serde_json::to_string(&resp).unwrap_or_default();
                    out.push('\n');
                    let _ = stdout.write_all(out.as_bytes()).await;
                    let _ = stdout.flush().await;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_segment_validation_rejects_traversal_and_delimiters() {
        assert!(validate_path_segment("abc123_def-4.5", "rule_id").is_ok());
        for bad in [
            "",
            ".",
            "..",
            "../settings",
            "a/b",
            "a?b=1",
            "a#frag",
            "a%2fb",
            "a b",
        ] {
            assert!(validate_path_segment(bad, "rule_id").is_err(), "{bad}");
        }
    }

    #[test]
    fn mcp_origin_validation_blocks_cross_origin_and_allows_non_browser() {
        let uri: Uri = "/mcp".parse().unwrap();
        let host = "127.0.0.1:8788";
        let same_origin = format!("{}://{}", "http", host);
        let other_origin = format!("{}://{}", "https", "other.example");

        // Non-browser client (no Origin) is allowed
        let mut h = HeaderMap::new();
        h.insert(http::header::HOST, host.parse().unwrap());
        assert!(validate_mcp_origin(&h, &uri).is_ok());

        // Matching Origin is allowed
        h.insert(http::header::ORIGIN, same_origin.parse().unwrap());
        assert!(validate_mcp_origin(&h, &uri).is_ok());

        // Cross-origin Origin is blocked
        h.insert(http::header::ORIGIN, other_origin.parse().unwrap());
        assert!(validate_mcp_origin(&h, &uri).is_err());

        // Null Origin is blocked
        h.insert(http::header::ORIGIN, "null".parse().unwrap());
        assert!(validate_mcp_origin(&h, &uri).is_err());

        // Cross-site Sec-Fetch-Site is blocked even without Origin
        let mut h2 = HeaderMap::new();
        h2.insert(http::header::HOST, host.parse().unwrap());
        h2.insert("sec-fetch-site", "cross-site".parse().unwrap());
        assert!(validate_mcp_origin(&h2, &uri).is_err());
    }

    #[tokio::test]
    async fn mcp_call_tool_rejects_traversal_before_network_call() {
        let base = format!("{}://{}", "http", "127.0.0.1:1");
        let client = McpClient::new(base, "k".repeat(32));
        let args = json!({ "rule_id": "../settings", "rule": {} });
        let err = call_tool(
            &client,
            "relayarr_rule_update",
            args.as_object().unwrap(),
            None,
        )
        .await
        .unwrap_err();
        assert!(err.contains("invalid rule_id"), "{err}");

        let args = json!({ "key_id": "../../status" });
        let err = call_tool(
            &client,
            "relayarr_api_key_revoke",
            args.as_object().unwrap(),
            None,
        )
        .await
        .unwrap_err();
        assert!(err.contains("invalid key_id"), "{err}");
    }
}
