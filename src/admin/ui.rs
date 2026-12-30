use super::*;

// ---------------- Search & System Restart ----------------

fn lookup_term(q: &str, numeric_prefix: &str) -> String {
    let trimmed = q.trim();
    if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return format!("{numeric_prefix}:{trimmed}");
    }
    if trimmed.len() >= 3
        && trimmed[..2].eq_ignore_ascii_case("tt")
        && trimmed[2..].bytes().all(|b| b.is_ascii_digit())
    {
        return format!("imdb:{}", trimmed.to_ascii_lowercase());
    }
    trimmed.to_string()
}

fn person_detail(row: &Value) -> String {
    if let Some(dept) = row
        .get("knownForDepartment")
        .or_else(|| row.get("known_for_department"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return dept.to_string();
    }
    let Some(known_for) = row
        .get("knownFor")
        .or_else(|| row.get("known_for"))
        .and_then(|v| v.as_array())
    else {
        return String::new();
    };
    let titles: Vec<&str> = known_for
        .iter()
        .filter_map(|item| {
            item.get("title")
                .or_else(|| item.get("name"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .take(2)
        .collect();
    titles.join(", ")
}

pub(super) async fn do_search(
    rt: &GatewayRuntime,
    kind: &str,
    q: &str,
) -> Result<Vec<Value>, String> {
    match kind {
        "person" => {
            let (s_url, s_key, s_conf) = seerr_cfg(rt);
            if !s_conf {
                return Ok(vec![]);
            }
            let client = SeerrAdminClient::new(&s_url, &s_key, 8.0);
            let rows = client
                .search(q)
                .await
                .map_err(|_| "HTTPError".to_string())?;
            let mut seen = HashSet::new();
            let mut out = Vec::new();
            for x in rows {
                let mt = x
                    .get("mediaType")
                    .or_else(|| x.get("media_type"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if !mt.is_empty() && mt != "person" {
                    continue;
                }
                let Some(id) = as_strict_i64(x.get("id")) else {
                    continue;
                };
                if !seen.insert(id) {
                    continue;
                }
                let Some(name) = x
                    .get("name")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let detail = person_detail(&x);
                out.push(json!({ "id": id, "name": name, "detail": detail }));
                if out.len() >= 8 {
                    break;
                }
            }
            Ok(out)
        }
        "company" => {
            let (s_url, s_key, s_conf) = seerr_cfg(rt);
            if !s_conf {
                return Ok(vec![]);
            }
            let client = SeerrAdminClient::new(&s_url, &s_key, 8.0);
            let rows = client
                .search_company(q)
                .await
                .map_err(|_| "HTTPError".to_string())?;
            let mut seen = HashSet::new();
            let mut out = Vec::new();
            for x in rows {
                let Some(id) = as_strict_i64(x.get("id")) else {
                    continue;
                };
                if !seen.insert(id) {
                    continue;
                }
                let Some(name) = x
                    .get("name")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let detail = x
                    .get("origin_country")
                    .or_else(|| x.get("originCountry"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                out.push(json!({ "id": id, "name": name, "detail": detail }));
                if out.len() >= 8 {
                    break;
                }
            }
            Ok(out)
        }
        "series" => {
            let Some(ref s) = rt.sonarr else {
                return Ok(vec![]);
            };
            let client = build_service_http_client(&s.upstream_url, 10.0)
                .map_err(|_| "HTTPError".to_string())?;
            let term = lookup_term(q, "tvdb");
            let r = client
                .get(format!("{}/series/lookup", s.upstream_url))
                .header("X-Api-Key", &s.backend_key)
                .query(&[("term", term.as_str())])
                .send()
                .await
                .map_err(|_| "HTTPError".to_string())?;
            if !r.status().is_success() {
                return Err("HTTPStatusError".to_string());
            }
            let Value::Array(rows) = r
                .json::<Value>()
                .await
                .map_err(|_| "ValueError".to_string())?
            else {
                return Ok(vec![]);
            };
            Ok(rows
                .into_iter()
                .take(8)
                .filter_map(|x| {
                    let id = as_strict_i64(x.get("tvdbId"))?;
                    let name = x.get("title")?.as_str()?;
                    let detail = x
                        .get("year")
                        .and_then(|v| v.as_i64())
                        .map(|y| y.to_string())
                        .unwrap_or_default();
                    Some(json!({ "id": id, "name": name, "detail": detail }))
                })
                .collect())
        }
        "movie" => {
            let Some(ref rcfg) = rt.radarr else {
                return Ok(vec![]);
            };
            let client = build_service_http_client(&rcfg.upstream_url, 10.0)
                .map_err(|_| "HTTPError".to_string())?;
            let term = lookup_term(q, "tmdb");
            let r = client
                .get(format!("{}/movie/lookup", rcfg.upstream_url))
                .header("X-Api-Key", &rcfg.backend_key)
                .query(&[("term", term.as_str())])
                .send()
                .await
                .map_err(|_| "HTTPError".to_string())?;
            if !r.status().is_success() {
                return Err("HTTPStatusError".to_string());
            }
            let Value::Array(rows) = r
                .json::<Value>()
                .await
                .map_err(|_| "ValueError".to_string())?
            else {
                return Ok(vec![]);
            };
            Ok(rows
                .into_iter()
                .take(8)
                .filter_map(|x| {
                    let id = as_strict_i64(x.get("tmdbId"))?;
                    let name = x.get("title")?.as_str()?;
                    let detail = x
                        .get("year")
                        .and_then(|v| v.as_i64())
                        .map(|y| y.to_string())
                        .unwrap_or_default();
                    Some(json!({ "id": id, "name": name, "detail": detail }))
                })
                .collect())
        }
        _ => Ok(vec![]),
    }
}

pub(super) async fn ep_search(
    State(state): State<Arc<GatewayState>>,
    AxumPath(kind): AxumPath<String>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    if !matches!(kind.as_str(), "person" | "company" | "series" | "movie") {
        return json_err(StatusCode::NOT_FOUND, "Not Found");
    }
    let active = state.current();
    let rt = &active.runtime;
    if let Err(r) = require_auth(rt, &headers, &method).await {
        return r;
    }
    let q = params.get("q").map(|s| s.trim()).unwrap_or("");
    if q.len() < 2 {
        return Json(json!({ "results": [] })).into_response();
    }
    match do_search(rt, &kind, q).await {
        Ok(rows) => Json(json!({ "results": rows })).into_response(),
        Err(e) => json_err(StatusCode::BAD_GATEWAY, &e),
    }
}

pub(super) async fn ep_system_restart(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    let (principal, _) = match require_auth(rt, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    match state.hot_reload() {
        Ok(_) => {
            if let Some(ref audit) = rt.audit {
                audit.record(
                    "admin-restart",
                    "/admin/api/system/restart",
                    "POST",
                    &principal,
                    "",
                    "gateway runtime reloaded",
                    200,
                    AuditMeta::default(),
                );
            }
            Json(json!({ "ok": true, "reloaded": true, "restarting": false })).into_response()
        }
        Err(e) => {
            if let Some(ref audit) = rt.audit {
                audit.record(
                    "admin-restart",
                    "/admin/api/system/restart",
                    "POST",
                    &principal,
                    "",
                    &format!("gateway runtime reload failed: {e}"),
                    500,
                    AuditMeta::default(),
                );
            }
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "reloaded": false, "error": e })),
            )
                .into_response()
        }
    }
}

// ---------------- SPA UI static file serving ----------------

pub(super) fn content_type_for(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

pub(super) fn serve_ui_file(ui_dir: &Path, rel: &str) -> Response {
    let index = ui_dir.join("index.html");
    if !index.is_file() {
        return json_err(StatusCode::NOT_FOUND, "ui not built");
    }
    let trimmed = rel.trim_matches('/');
    let mut chosen = index.clone();
    let mut is_asset = false;
    if !trimmed.is_empty() && !trimmed.contains("..") && !trimmed.contains('\\') {
        let candidate = ui_dir.join(trimmed);
        if let (Ok(canon_dir), Ok(canon_file)) =
            (fs::canonicalize(ui_dir), fs::canonicalize(&candidate))
        {
            if canon_file.starts_with(&canon_dir) && canon_file.is_file() {
                chosen = canon_file;
                is_asset = trimmed.starts_with("assets/") || trimmed.contains("/assets/");
            }
        }
    }
    let Ok(bytes) = fs::read(&chosen) else {
        return json_err(StatusCode::NOT_FOUND, "Not Found");
    };
    let ct = content_type_for(&chosen);
    let cache = if is_asset {
        "public, max-age=31536000, immutable"
    } else if chosen == index {
        "no-cache"
    } else {
        "public, max-age=3600"
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(http::header::CONTENT_TYPE, ct)
        .header(http::header::CACHE_CONTROL, cache)
        .body(axum::body::Body::from(bytes))
        .unwrap()
}

pub(super) async fn ep_ui_index(State(state): State<Arc<GatewayState>>) -> Response {
    let active = state.current();
    if active.runtime.admin.is_none() {
        return json_err(StatusCode::NOT_FOUND, "Not Found");
    }
    let Some(ref ui_dir) = active.runtime.ui_dir else {
        return json_err(StatusCode::NOT_FOUND, "ui not built");
    };
    serve_ui_file(ui_dir, "")
}

pub(super) async fn ep_ui_path(
    State(state): State<Arc<GatewayState>>,
    AxumPath(rel): AxumPath<String>,
) -> Response {
    let active = state.current();
    if active.runtime.admin.is_none() {
        return json_err(StatusCode::NOT_FOUND, "Not Found");
    }
    let Some(ref ui_dir) = active.runtime.ui_dir else {
        return json_err(StatusCode::NOT_FOUND, "ui not built");
    };
    serve_ui_file(ui_dir, &rel)
}

pub(super) async fn ep_not_found() -> Response {
    json_err(StatusCode::NOT_FOUND, "Not Found")
}
