use super::*;

// ---------------- Notifications, Profiles, Root Folders ----------------

pub(super) async fn ep_notify_test(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    if let Err(r) = require_auth(rt, &headers, &method).await {
        return r;
    }
    let Some(ref notifier) = rt.notifier else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "notifier not configured" })),
        )
            .into_response();
    };
    let channel = serde_json::from_slice::<Value>(&body).ok().and_then(|v| {
        v.get("channel")
            .and_then(|c| c.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    });
    let (ok, error) = notifier.send_test(channel.as_deref()).await;
    (
        if ok {
            StatusCode::OK
        } else {
            StatusCode::BAD_GATEWAY
        },
        Json(json!({ "ok": ok, "error": error })),
    )
        .into_response()
}

pub(super) async fn allowed_profiles(
    rt: &GatewayRuntime,
    service: &str,
) -> Result<Option<HashSet<i64>>, String> {
    let (url, key) = if service == "sonarr" {
        let Some(s) = rt.sonarr.as_ref() else {
            return Ok(None);
        };
        (&s.upstream_url, &s.backend_key)
    } else {
        let Some(r) = rt.radarr.as_ref() else {
            return Ok(None);
        };
        (&r.upstream_url, &r.backend_key)
    };
    let client = build_service_http_client(url, 8.0)?;
    let r = client
        .get(format!("{url}/qualityProfile"))
        .header("X-Api-Key", key)
        .send()
        .await
        .map_err(|e| format!("failed to fetch {service} quality profiles: {e}"))?;
    if r.status().as_u16() != 200 {
        return Err(format!(
            "failed to fetch {service} quality profiles (HTTP {})",
            r.status().as_u16()
        ));
    }
    let Value::Array(arr) = r
        .json::<Value>()
        .await
        .map_err(|_| format!("invalid {service} quality profiles response"))?
    else {
        return Err(format!("invalid {service} quality profiles response"));
    };
    Ok(Some(
        arr.iter()
            .filter_map(|p| as_strict_i64(p.get("id")))
            .collect(),
    ))
}

pub(super) fn rule_needs_profile(r: &Value) -> bool {
    r.get("action")
        .and_then(|a| a.get("type"))
        .and_then(|t| t.as_str())
        .unwrap_or("apply_profile")
        != "keep_default"
}

pub(super) async fn ep_profiles(
    State(state): State<Arc<GatewayState>>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    if let Err(r) = require_auth(rt, &headers, &method).await {
        return r;
    }
    let service = params
        .get("service")
        .map(String::as_str)
        .unwrap_or("radarr");
    let pair = if service == "sonarr" {
        rt.sonarr
            .as_ref()
            .map(|s| (&s.upstream_url, &s.backend_key))
    } else {
        rt.radarr
            .as_ref()
            .map(|r| (&r.upstream_url, &r.backend_key))
    };
    let Some((url, key)) = pair else {
        return Json(json!({ "profiles": [], "partial": true })).into_response();
    };
    let now = now_secs();
    {
        let guard = active.caches.profile_names.lock().unwrap();
        if let Some((at, map)) = guard.get(service) {
            if now - at < 300.0 && !map.is_empty() {
                let mut pairs: Vec<(i64, String)> =
                    map.iter().map(|(&id, name)| (id, name.clone())).collect();
                pairs.sort_by_key(|(id, _)| *id);
                let profiles: Vec<Value> = pairs
                    .into_iter()
                    .map(|(id, name)| json!({ "id": id, "name": name }))
                    .collect();
                return Json(json!({ "profiles": profiles })).into_response();
            }
        }
    }
    let client = match build_service_http_client(url, 8.0) {
        Ok(client) => client,
        Err(_) => return Json(json!({ "profiles": [], "partial": true })).into_response(),
    };
    if let Ok(r) = client
        .get(format!("{url}/qualityProfile"))
        .header("X-Api-Key", key)
        .send()
        .await
    {
        if r.status().as_u16() == 200 {
            if let Ok(Value::Array(arr)) = r.json::<Value>().await {
                let mut pmap = HashMap::new();
                let profiles: Vec<Value> = arr
                    .into_iter()
                    .map(|p| {
                        if let (Some(id), Some(name)) = (
                            as_strict_i64(p.get("id")),
                            p.get("name")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.is_empty()),
                        ) {
                            pmap.insert(id, name.to_string());
                        }
                        json!({ "id": p.get("id"), "name": p.get("name") })
                    })
                    .collect();
                if !pmap.is_empty() {
                    let mut guard = active.caches.profile_names.lock().unwrap();
                    guard.insert(service.to_string(), (now, pmap));
                }
                return Json(json!({ "profiles": profiles })).into_response();
            }
        }
    }
    Json(json!({ "profiles": [], "partial": true })).into_response()
}

pub(super) async fn ep_root_folders(
    State(state): State<Arc<GatewayState>>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    if let Err(r) = require_auth(rt, &headers, &method).await {
        return r;
    }
    let service = params.get("service").map(String::as_str).unwrap_or("");
    if !matches!(service, "radarr" | "sonarr") {
        return json_err(StatusCode::BAD_REQUEST, "service must be radarr or sonarr");
    }
    let pair = if service == "radarr" {
        rt.radarr
            .as_ref()
            .map(|r| (&r.upstream_url, &r.backend_key))
    } else {
        rt.sonarr
            .as_ref()
            .map(|s| (&s.upstream_url, &s.backend_key))
    };
    let Some((url, key)) = pair else {
        return Json(json!({ "folders": [], "partial": true })).into_response();
    };
    let client = match build_service_http_client(url, 8.0) {
        Ok(client) => client,
        Err(_) => return Json(json!({ "folders": [], "partial": true })).into_response(),
    };
    if let Ok(r) = client
        .get(format!("{url}/rootfolder"))
        .header("X-Api-Key", key)
        .send()
        .await
    {
        let st = r.status().as_u16();
        if st == 200 {
            if let Ok(Value::Array(arr)) = r.json::<Value>().await {
                let folders: Vec<Value> = arr
                    .iter()
                    .filter_map(|p| {
                        let path = p.get("path")?.as_str()?;
                        let accessible =
                            p.get("accessible").and_then(|v| v.as_bool()) != Some(false);
                        let free = as_strict_i64(p.get("freeSpace"));
                        Some(json!({
                            "path": path,
                            "accessible": accessible,
                            "freeSpace": free,
                        }))
                    })
                    .collect();
                return Json(json!({ "folders": folders })).into_response();
            }
        }
        return Json(json!({ "folders": [], "partial": true, "status": st })).into_response();
    }
    Json(json!({ "folders": [], "partial": true })).into_response()
}
