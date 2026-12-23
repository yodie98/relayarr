use super::*;

// ---------------- Seerr Servers & Auto-Configure ----------------

pub(super) struct SeerrTarget {
    pub(super) hostname: String,
    pub(super) port: u16,
    pub(super) use_ssl: bool,
    pub(super) url_base: String,
    pub(super) api_key: String,
}

pub(super) fn relay_data_port(rt: &GatewayRuntime) -> u16 {
    rt.env
        .get("RELAY_PORT")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse().ok())
        .filter(|p: &u16| (1..=65535).contains(p))
        .unwrap_or(8791)
}

/// Host Seerr should call. Uses the Application URL when set, otherwise the
/// host on this request. A split install keeps that hostname and swaps in the
/// data port, because the admin listener is not the Seerr listener.
pub(super) fn seerr_enrollment_base(
    rt: &GatewayRuntime,
    headers: &HeaderMap,
    uri: &Uri,
) -> Result<String, String> {
    let snap = rt.settings_store.snapshot();
    let app_url = snap["app"]
        .get("url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .trim_end_matches('/')
        .to_string();
    let raw = if !app_url.is_empty() {
        app_url
    } else {
        let proto = request_scheme(headers, uri);
        let hostport = request_host_header(headers, uri);
        if hostport.is_empty() {
            return Err("Set the Application URL so Seerr can be enrolled.".to_string());
        }
        format!("{proto}://{hostport}")
    };
    let mut u =
        Url::parse(&raw).map_err(|_| "Application URL is not a valid absolute URL".to_string())?;
    if u.host_str().unwrap_or("").is_empty() {
        return Err("Application URL is missing a host".to_string());
    }
    u.set_path("");
    u.set_query(None);
    u.set_fragment(None);
    if rt.listeners_split {
        u.set_port(Some(relay_data_port(rt)))
            .map_err(|_| "Could not use the data port for Seerr".to_string())?;
    }
    Ok(u.as_str().trim_end_matches('/').to_string())
}

pub(super) fn service_caller_key(rt: &GatewayRuntime, service: &str) -> String {
    match service {
        "radarr" => rt
            .radarr
            .as_ref()
            .map(|r| r.caller_key.clone())
            .unwrap_or_default(),
        "sonarr" => rt
            .sonarr
            .as_ref()
            .map(|s| s.caller_key.clone())
            .unwrap_or_default(),
        "tautulli" => rt
            .tautulli
            .as_ref()
            .map(|t| t.caller_key.clone())
            .unwrap_or_default(),
        _ => String::new(),
    }
}

pub(super) fn service_configured(rt: &GatewayRuntime, service: &str) -> bool {
    match service {
        "radarr" => rt.radarr.is_some(),
        "sonarr" => rt.sonarr.is_some(),
        "tautulli" => rt.tautulli.is_some(),
        _ => false,
    }
}

pub(super) fn random_caller_key(rt: &GatewayRuntime) -> String {
    let mut taken = Vec::new();
    if !rt.seerr_key.is_empty() {
        taken.push(rt.seerr_key.clone());
    }
    for svc in ["radarr", "sonarr", "tautulli"] {
        let key = service_caller_key(rt, svc);
        if !key.is_empty() {
            taken.push(key);
        }
        let backend = match svc {
            "radarr" => rt.radarr.as_ref().map(|r| r.backend_key.clone()),
            "sonarr" => rt.sonarr.as_ref().map(|s| s.backend_key.clone()),
            "tautulli" => rt.tautulli.as_ref().map(|t| t.backend_key.clone()),
            _ => None,
        };
        if let Some(b) = backend.filter(|s| !s.is_empty()) {
            taken.push(b);
        }
    }
    loop {
        let mut bytes = [0u8; 24];
        rand::rng().fill_bytes(&mut bytes);
        let key = hex::encode(bytes);
        if !taken.iter().any(|existing| existing == &key) {
            return key;
        }
    }
}

pub(super) fn seerr_target(
    rt: &GatewayRuntime,
    headers: &HeaderMap,
    uri: &Uri,
    service: &str,
) -> Result<SeerrTarget, String> {
    let base = seerr_enrollment_base(rt, headers, uri)?;
    let u =
        Url::parse(&base).map_err(|_| "Application URL is not a valid absolute URL".to_string())?;
    let scheme = u.scheme().to_string();
    let host = u.host_str().unwrap_or("").to_string();
    if host.is_empty() {
        return Err("Application URL is missing a host".to_string());
    }
    let port = u.port().unwrap_or(if scheme == "https" { 443 } else { 80 });
    let prefix = u.path().trim_end_matches('/').to_string();
    let mount = match service {
        "radarr" => "/radarr",
        "sonarr" => "/sonarr",
        "tautulli" => "/tautulli",
        _ => "",
    };
    let api_key = service_caller_key(rt, service);
    Ok(SeerrTarget {
        hostname: host,
        port,
        use_ssl: scheme == "https",
        url_base: format!("{prefix}{mount}"),
        api_key,
    })
}

pub(super) fn norm_base(v: &str) -> String {
    let s = v.trim().trim_matches('/');
    if s.is_empty() {
        String::new()
    } else {
        format!("/{s}")
    }
}

pub(super) fn seerr_enrollment_row(svc: &str, ok: bool, detail: &str) -> Value {
    json!({
        "name": format!("{svc} in seerr"),
        "ok": ok,
        "detail": detail,
        "group": "seerr",
        "section": "seerr",
    })
}

pub(super) fn describe_seerr_enrollment(
    svc: &str,
    entries: &[Value],
    target: &SeerrTarget,
) -> (bool, String) {
    let place = format!("{}:{}{}", target.hostname, target.port, target.url_base);
    let meaningful: Vec<&Value> = entries
        .iter()
        .filter(|e| {
            e.get("hostname")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.trim().is_empty())
                || e.get("apiKey")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| !s.is_empty())
        })
        .collect();
    if let Some(m) = meaningful
        .iter()
        .copied()
        .find(|e| entry_matches(e, target))
    {
        if svc == "tautulli"
            || m.get("isDefault")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        {
            let detail = if svc == "tautulli" {
                format!("Points at {place}")
            } else {
                format!("Default at {place}")
            };
            return (true, detail);
        }
        return (false, format!("Points at {place} but is not the default"));
    }
    if meaningful.iter().any(|e| entry_same_endpoint(e, target)) {
        return (
            false,
            format!("Same host and port as {place}, wrong URL base or API key"),
        );
    }
    if meaningful.is_empty() {
        return (false, "Not added in Seerr".to_string());
    }
    (false, "Seerr server does not point at Relayarr".to_string())
}

pub(super) async fn seerr_enrollment_checks(
    rt: &GatewayRuntime,
    headers: &HeaderMap,
    uri: &Uri,
    seerr_url: &str,
    seerr_key: &str,
    key_ok: bool,
    services: &[&str],
) -> Vec<Value> {
    if !key_ok {
        return services
            .iter()
            .map(|svc| seerr_enrollment_row(svc, false, "Seerr API key could not list servers"))
            .collect();
    }
    let client = Arc::new(SeerrAdminClient::new(seerr_url, seerr_key, 8.0));
    let mut set = tokio::task::JoinSet::new();
    for (idx, &svc) in services.iter().enumerate() {
        let svc_owned = svc.to_string();
        let target = match seerr_target(rt, headers, uri, svc) {
            Ok(t) => t,
            Err(msg) => {
                set.spawn(async move { (idx, seerr_enrollment_row(&svc_owned, false, &msg)) });
                continue;
            }
        };
        let client = Arc::clone(&client);
        set.spawn(async move {
            let listed = if svc_owned == "tautulli" {
                client
                    .get_tautulli()
                    .await
                    .map(|v| vec![v])
                    .map_err(|e| e.message)
            } else if svc_owned == "sonarr" {
                client
                    .list_sonarr()
                    .await
                    .map(|v| match v {
                        Value::Array(rows) => rows,
                        _ => Vec::new(),
                    })
                    .map_err(|e| e.message)
            } else {
                client
                    .list_radarr()
                    .await
                    .map(|v| match v {
                        Value::Array(rows) => rows,
                        _ => Vec::new(),
                    })
                    .map_err(|e| e.message)
            };
            let row = match listed {
                Err(msg) => seerr_enrollment_row(
                    &svc_owned,
                    false,
                    &msg.chars().take(200).collect::<String>(),
                ),
                Ok(entries) => {
                    let (ok, detail) = describe_seerr_enrollment(&svc_owned, &entries, &target);
                    seerr_enrollment_row(&svc_owned, ok, &detail)
                }
            };
            (idx, row)
        });
    }
    let mut indexed: Vec<(usize, Value)> = Vec::with_capacity(services.len());
    while let Some(res) = set.join_next().await {
        if let Ok(pair) = res {
            indexed.push(pair);
        }
    }
    indexed.sort_by_key(|(idx, _)| *idx);
    indexed.into_iter().map(|(_, row)| row).collect()
}

pub(super) fn entry_matches(entry: &Value, target: &SeerrTarget) -> bool {
    let ub = entry
        .get("urlBase")
        .or_else(|| entry.get("baseUrl"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    entry.get("hostname").and_then(|v| v.as_str()).unwrap_or("") == target.hostname
        && entry.get("port").and_then(|v| v.as_i64()).unwrap_or(0) == target.port as i64
        && entry
            .get("useSsl")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            == target.use_ssl
        && norm_base(ub) == norm_base(&target.url_base)
        && entry.get("apiKey").and_then(|v| v.as_str()).unwrap_or("") == target.api_key
}

/// Seerr's OpenAPI schema marks `id` read-only. PUT /settings/radarr/{id}
/// returns HTTP 400 `request/body/id is read-only` when the body includes it.
pub(super) fn seerr_put_body(body: &Value) -> Value {
    let mut out = body.clone();
    if let Some(obj) = out.as_object_mut() {
        obj.remove("id");
    }
    out
}

pub(super) fn entry_same_endpoint(entry: &Value, target: &SeerrTarget) -> bool {
    entry
        .get("hostname")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case(target.hostname.trim())
        && entry.get("port").and_then(|v| v.as_i64()).unwrap_or(0) == target.port as i64
}

pub(super) fn entry_points_at_relayarr(entry: &Value, target: &SeerrTarget) -> bool {
    entry_same_endpoint(entry, target)
        && entry
            .get("useSsl")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            == target.use_ssl
}

pub(super) fn entry_summary(entry: &Value, target: &SeerrTarget) -> Value {
    let api_key = entry.get("apiKey").and_then(|v| v.as_str()).unwrap_or("");
    let ub = entry
        .get("urlBase")
        .or_else(|| entry.get("baseUrl"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    json!({
        "id": entry.get("id"),
        "name": entry.get("name").and_then(|v| v.as_str()).unwrap_or(""),
        "hostname": entry.get("hostname").and_then(|v| v.as_str()).unwrap_or(""),
        "port": entry.get("port"),
        "useSsl": entry.get("useSsl").and_then(|v| v.as_bool()).unwrap_or(false),
        "urlBase": ub,
        "apiKeyFp": if api_key.is_empty() { String::new() } else { fingerprint(api_key) },
        "isDefault": entry.get("isDefault").and_then(|v| v.as_bool()).unwrap_or(false),
        "matches": entry_matches(entry, target),
        "pointsAtRelayarr": entry_points_at_relayarr(entry, target),
    })
}

pub(super) async fn ep_seerr_servers(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    uri: Uri,
    method: Method,
    body: Bytes,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    if let Err(r) = require_auth(rt, &headers, &method).await {
        return r;
    }
    let (saved_url, saved_key, _) = seerr_cfg(rt);
    let mut url = saved_url.clone();
    let mut key = saved_key;
    let mut url_changed = false;
    let mut supplied_key = String::new();
    if method == Method::POST && !body.is_empty() {
        if body.len() > 4096 {
            return json_err(StatusCode::BAD_REQUEST, "invalid json");
        }
        let Ok(val) = parse_json_strict(&body) else {
            return json_err(StatusCode::BAD_REQUEST, "invalid json");
        };
        if !val.is_object() {
            return json_err(StatusCode::BAD_REQUEST, "invalid json");
        }
        let supplied_url = val
            .get("url")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .trim_end_matches('/')
            .to_string();
        supplied_key = val
            .get("api_key")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        url_changed = !supplied_url.is_empty() && supplied_url != saved_url;
        if !supplied_url.is_empty() {
            url = supplied_url;
        }
    }
    if !url.is_empty() {
        url = match validate_app_url(&url) {
            Ok(u) => u,
            Err(e) => return json_err(StatusCode::BAD_REQUEST, &e),
        };
    }
    if !supplied_key.is_empty() {
        key = supplied_key;
    } else if url_changed {
        return json_err(
            StatusCode::BAD_REQUEST,
            "API key required when testing a different URL",
        );
    }
    let configured = !url.is_empty() && !key.is_empty();
    let t_radarr = match seerr_target(rt, &headers, &uri, "radarr") {
        Ok(t) => t,
        Err(msg) => {
            return Json(json!({
                "configured": configured,
                "target": {},
                "error": msg,
                "services": {},
            }))
            .into_response();
        }
    };
    let t_sonarr = match seerr_target(rt, &headers, &uri, "sonarr") {
        Ok(t) => t,
        Err(msg) => {
            return Json(json!({
                "configured": configured,
                "target": {},
                "error": msg,
                "services": {},
            }))
            .into_response();
        }
    };
    let t_tautulli = match seerr_target(rt, &headers, &uri, "tautulli") {
        Ok(t) => t,
        Err(msg) => {
            return Json(json!({
                "configured": configured,
                "target": {},
                "error": msg,
                "services": {},
            }))
            .into_response();
        }
    };

    let target_pub = |t: &SeerrTarget| {
        json!({
            "hostname": t.hostname,
            "port": t.port,
            "useSsl": t.use_ssl,
            "urlBase": t.url_base,
        })
    };
    let mut out = json!({
        "configured": configured,
        "target": {
            "radarr": target_pub(&t_radarr),
            "sonarr": target_pub(&t_sonarr),
            "tautulli": target_pub(&t_tautulli),
        },
        "error": Value::Null,
        "services": {},
    });
    if !configured {
        return Json(out).into_response();
    }
    let client = SeerrAdminClient::new(&url, &key, 10.0);
    let (radarr_res, sonarr_res, tautulli_res) = tokio::join!(
        client.list_radarr(),
        client.list_sonarr(),
        client.get_tautulli(),
    );
    out["services"]["radarr"] = match radarr_res {
        Ok(Value::Array(arr)) => {
            json!({ "entries": arr.iter().map(|e| entry_summary(e, &t_radarr)).collect::<Vec<_>>() })
        }
        Ok(_) => json!({ "entries": [] }),
        Err(e) => {
            json!({ "entries": [], "error": format!("SeerrApiError: {}", e.message).chars().take(200).collect::<String>() })
        }
    };
    out["services"]["sonarr"] = match sonarr_res {
        Ok(Value::Array(arr)) => {
            json!({ "entries": arr.iter().map(|e| entry_summary(e, &t_sonarr)).collect::<Vec<_>>() })
        }
        Ok(_) => json!({ "entries": [] }),
        Err(e) => {
            json!({ "entries": [], "error": format!("SeerrApiError: {}", e.message).chars().take(200).collect::<String>() })
        }
    };
    out["services"]["tautulli"] = match tautulli_res {
        Ok(entry)
            if entry
                .get("hostname")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.is_empty())
                || entry
                    .get("apiKey")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| !s.is_empty()) =>
        {
            json!({ "entry": entry_summary(&entry, &t_tautulli) })
        }
        Ok(_) => json!({ "entry": Value::Null }),
        Err(e) => {
            json!({ "entry": Value::Null, "error": format!("SeerrApiError: {}", e.message).chars().take(200).collect::<String>() })
        }
    };
    Json(out).into_response()
}

pub(super) async fn push_rolled_key(
    client: &SeerrAdminClient,
    svc: &str,
    target: &SeerrTarget,
) -> Result<&'static str, String> {
    let target_body = json!({
        "hostname": target.hostname,
        "port": target.port,
        "useSsl": target.use_ssl,
        "baseUrl": target.url_base,
        "urlBase": target.url_base,
        "apiKey": target.api_key,
    });
    if svc == "tautulli" {
        let existing = client
            .get_tautulli()
            .await
            .map_err(|e| e.message.chars().take(200).collect::<String>())?;
        let present = existing
            .get("hostname")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty())
            || existing
                .get("apiKey")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.is_empty());
        if !present {
            return Ok("not_enrolled");
        }
        if !entry_same_endpoint(&existing, target) {
            return Err(
                "Tautulli in Seerr points somewhere else. Fix it there, then roll again."
                    .to_string(),
            );
        }
        if entry_matches(&existing, target) {
            return Ok("unchanged");
        }
        client
            .update_tautulli(&target_body)
            .await
            .map_err(|e| e.message.chars().take(200).collect::<String>())?;
        return Ok("updated");
    }
    let listed = if svc == "radarr" {
        client.list_radarr().await
    } else {
        client.list_sonarr().await
    }
    .map_err(|e| e.message.chars().take(200).collect::<String>())?;
    let entries = listed.as_array().cloned().unwrap_or_default();
    let Some(found) = entries.iter().find(|e| entry_same_endpoint(e, target)) else {
        return Ok("not_enrolled");
    };
    if entry_matches(found, target) {
        return Ok("unchanged");
    }
    let mut repaired = found.clone();
    if let Some(obj) = repaired.as_object_mut() {
        obj.insert("hostname".into(), json!(target.hostname));
        obj.insert("port".into(), json!(target.port));
        obj.insert("useSsl".into(), json!(target.use_ssl));
        obj.insert("baseUrl".into(), json!(target.url_base));
        obj.insert("urlBase".into(), json!(target.url_base));
        obj.insert("apiKey".into(), json!(target.api_key));
    }
    let eid = as_strict_i64(found.get("id")).unwrap_or(0);
    let payload = seerr_put_body(&repaired);
    let upd = if svc == "radarr" {
        client.update_radarr(eid, &payload).await
    } else {
        client.update_sonarr(eid, &payload).await
    };
    upd.map_err(|e| e.message.chars().take(200).collect::<String>())?;
    Ok("updated")
}

pub(super) async fn ep_seerr_roll_key(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    uri: Uri,
    method: Method,
    body: Bytes,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    let (principal, _) = match require_auth(rt, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if principal.starts_with("apikey") {
        return json_err(StatusCode::FORBIDDEN, "API keys cannot roll caller keys");
    }
    if body.len() > 128 {
        return json_err(StatusCode::BAD_REQUEST, "invalid json");
    }
    let Ok(val) = parse_json_strict(&body) else {
        return json_err(StatusCode::BAD_REQUEST, "invalid json");
    };
    let service = val.get("service").and_then(|v| v.as_str()).unwrap_or("");
    if !matches!(service, "radarr" | "sonarr" | "tautulli") {
        return json_err(
            StatusCode::BAD_REQUEST,
            "service must be radarr, sonarr, or tautulli",
        );
    }
    if let Some(env_var) = rt
        .env_managed
        .get(&format!("services.{service}.caller_key"))
    {
        return json_err(
            StatusCode::BAD_REQUEST,
            &format!(
                "services.{service}.caller_key is managed by {env_var} and cannot be rolled via settings"
            ),
        );
    }
    if !service_configured(rt, service) {
        return json_err(
            StatusCode::CONFLICT,
            "Set that service URL and API key before rolling its caller key",
        );
    }
    let (url, key, configured) = seerr_cfg(rt);
    if !configured {
        return json_err(
            StatusCode::CONFLICT,
            "Seerr instance not configured — add its URL and API key first",
        );
    }
    let new_key = random_caller_key(rt);
    let prev = rt.settings_store.snapshot();
    let exclude: Vec<&str> = rt.env_managed.keys().map(String::as_str).collect();
    if let Err(e) = rt.settings_store.update_excluding(
        &json!({
            "services": { service: { "caller_key": new_key } }
        }),
        &exclude,
    ) {
        return json_err(
            StatusCode::BAD_REQUEST,
            &e.chars().take(300).collect::<String>(),
        );
    }
    let next = match state.hot_reload() {
        Ok(next) => next,
        Err(e) => {
            let _ = rt.settings_store.restore(prev);
            return json_err(
                StatusCode::BAD_REQUEST,
                &format!(
                    "New caller key was rejected: {}",
                    e.chars().take(250).collect::<String>()
                ),
            );
        }
    };
    let nrt = &next.runtime;
    let target = match seerr_target(nrt, &headers, &uri, service) {
        Ok(t) => t,
        Err(msg) => {
            let _ = nrt.settings_store.restore(prev);
            let _ = state.hot_reload();
            return json_err(StatusCode::CONFLICT, &msg);
        }
    };
    let client = SeerrAdminClient::new(&url, &key, 10.0);
    match push_rolled_key(&client, service, &target).await {
        Ok(seerr_action) => {
            if let Some(ref audit) = nrt.audit {
                audit.record(
                    "admin-settings",
                    "/admin/api/seerr/roll-key",
                    "POST",
                    &principal,
                    "",
                    &format!("rolled {service} caller key ({seerr_action})"),
                    200,
                    AuditMeta::default(),
                );
            }
            Json(json!({
                "ok": true,
                "service": service,
                "fp": fingerprint(&target.api_key),
                "seerr": seerr_action,
            }))
            .into_response()
        }
        Err(msg) => {
            let _ = nrt.settings_store.restore(prev);
            let _ = state.hot_reload();
            json_err(
                StatusCode::BAD_GATEWAY,
                &format!("Seerr was not updated, so the old key was kept. {msg}"),
            )
        }
    }
}

pub(super) async fn ep_seerr_auto_configure(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    uri: Uri,
    method: Method,
    body: Bytes,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    let (principal, _) = match require_auth(rt, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let (url, key, configured) = seerr_cfg(rt);
    if !configured {
        return json_err(
            StatusCode::CONFLICT,
            "Seerr instance not configured — add its URL and API key first",
        );
    }
    let val = serde_json::from_slice::<Value>(&body).unwrap_or_else(|_| json!({}));
    let wanted: Option<Vec<String>> = val.get("services").and_then(|v| v.as_array()).map(|a| {
        a.iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect()
    });
    // A missing or empty list means every service. The UI used to post [] for
    // Auto-configure all, and that filtered the loop down to nothing.
    let services: Vec<&str> = ["radarr", "sonarr", "tautulli"]
        .into_iter()
        .filter(|s| match &wanted {
            Some(w) if !w.is_empty() => w.iter().any(|x| x == s),
            _ => true,
        })
        .collect();

    let client = SeerrAdminClient::new(&url, &key, 10.0);
    let mut results = Map::new();

    for svc in &services {
        let backend_ready = match *svc {
            "radarr" => rt.radarr.is_some(),
            "sonarr" => rt.sonarr.is_some(),
            "tautulli" => rt.tautulli.is_some(),
            _ => false,
        };
        if !backend_ready {
            let label = match *svc {
                "radarr" => "Radarr",
                "sonarr" => "Sonarr",
                "tautulli" => "Tautulli",
                _ => svc,
            };
            results.insert(
                (*svc).to_string(),
                json!({
                    "action": "not_configured",
                    "detail": format!("Set the {label} URL and API key first"),
                }),
            );
            continue;
        }
        let target = match seerr_target(rt, &headers, &uri, svc) {
            Ok(t) => t,
            Err(msg) => return json_err(StatusCode::CONFLICT, &msg),
        };
        let target_body = json!({
            "hostname": target.hostname,
            "port": target.port,
            "useSsl": target.use_ssl,
            "baseUrl": target.url_base,
            "urlBase": target.url_base,
            "apiKey": target.api_key,
        });
        let res = if *svc == "tautulli" {
            match client.get_tautulli().await {
                Ok(existing)
                    if existing
                        .get("hostname")
                        .and_then(|v| v.as_str())
                        .is_some_and(|s| !s.is_empty())
                        || existing
                            .get("apiKey")
                            .and_then(|v| v.as_str())
                            .is_some_and(|s| !s.is_empty()) =>
                {
                    if entry_matches(&existing, &target) {
                        json!({"action": "exists_match", "detail": "already points at Relayarr"})
                    } else if entry_same_endpoint(&existing, &target) {
                        match client.update_tautulli(&target_body).await {
                            Ok(_) => {
                                json!({"action": "repaired", "detail": "was pointing at Relayarr with the wrong URL base/key; corrected in Seerr"})
                            }
                            Err(e) => {
                                json!({"action": "error", "detail": e.message.chars().take(200).collect::<String>()})
                            }
                        }
                    } else {
                        json!({"action": "exists_different", "detail": "existing Tautulli config points elsewhere; left untouched"})
                    }
                }
                Ok(_) => match client.update_tautulli(&target_body).await {
                    Ok(_) => json!({"action": "created", "detail": "Tautulli pointed at Relayarr"}),
                    Err(e) => {
                        json!({"action": "error", "detail": e.message.chars().take(200).collect::<String>()})
                    }
                },
                Err(e) => {
                    json!({"action": "error", "detail": e.message.chars().take(200).collect::<String>()})
                }
            }
        } else {
            let list_res = if *svc == "radarr" {
                client.list_radarr().await
            } else {
                client.list_sonarr().await
            };
            match list_res {
                Err(e) => {
                    json!({"action": "error", "detail": e.message.chars().take(200).collect::<String>()})
                }
                Ok(entries_val) => {
                    let entries = entries_val.as_array().cloned().unwrap_or_default();
                    if let Some(m) = entries.iter().find(|e| entry_matches(e, &target)) {
                        if m.get("isDefault") == Some(&Value::Bool(true)) {
                            json!({"action": "exists_match", "detail": "already points at Relayarr and is the default"})
                        } else {
                            let mut promoted = m.clone();
                            promoted["isDefault"] = Value::Bool(true);
                            let eid = as_strict_i64(m.get("id")).unwrap_or(0);
                            let payload = seerr_put_body(&promoted);
                            let upd = if *svc == "radarr" {
                                client.update_radarr(eid, &payload).await
                            } else {
                                client.update_sonarr(eid, &payload).await
                            };
                            match upd {
                                Ok(_) => {
                                    json!({"action": "promoted_default", "detail": "was pointing at Relayarr; set as default in Seerr"})
                                }
                                Err(e) => {
                                    json!({"action": "error", "detail": e.message.chars().take(200).collect::<String>()})
                                }
                            }
                        }
                    } else if let Some(m) = entries.iter().find(|e| entry_same_endpoint(e, &target))
                    {
                        let mut repaired = m.clone();
                        if let Some(obj) = repaired.as_object_mut() {
                            obj.insert("hostname".into(), json!(target.hostname));
                            obj.insert("port".into(), json!(target.port));
                            obj.insert("useSsl".into(), json!(target.use_ssl));
                            obj.insert("baseUrl".into(), json!(target.url_base));
                            obj.insert("urlBase".into(), json!(target.url_base));
                            obj.insert("apiKey".into(), json!(target.api_key));
                            obj.insert("isDefault".into(), Value::Bool(true));
                        }
                        let eid = as_strict_i64(m.get("id")).unwrap_or(0);
                        let payload = seerr_put_body(&repaired);
                        let upd = if *svc == "radarr" {
                            client.update_radarr(eid, &payload).await
                        } else {
                            client.update_sonarr(eid, &payload).await
                        };
                        match upd {
                            Ok(_) => {
                                json!({"action": "repaired", "detail": "was pointing at Relayarr with the wrong URL base/key; corrected in Seerr"})
                            }
                            Err(e) => {
                                json!({"action": "error", "detail": e.message.chars().take(200).collect::<String>()})
                            }
                        }
                    } else if !entries.is_empty() {
                        json!({"action": "exists_different", "detail": "existing server(s) point elsewhere; left untouched — fix or remove it in Seerr, then Auto-configure"})
                    } else {
                        let tested = if *svc == "radarr" {
                            client.test_radarr(&target_body).await
                        } else {
                            client.test_sonarr(&target_body).await
                        };
                        match tested {
                            Err(e) => {
                                json!({"action": "error", "detail": e.message.chars().take(200).collect::<String>()})
                            }
                            Ok(tv) => {
                                let profs = tv
                                    .get("profiles")
                                    .and_then(|v| v.as_array())
                                    .cloned()
                                    .unwrap_or_default();
                                let folders = tv
                                    .get("rootFolders")
                                    .and_then(|v| v.as_array())
                                    .cloned()
                                    .unwrap_or_default();
                                if profs.is_empty() || folders.is_empty() {
                                    json!({"action": "test_failed", "detail": "Seerr could not read profiles/root folders from Relayarr"})
                                } else {
                                    let mut create_body = target_body.clone();
                                    if let Some(cb) = create_body.as_object_mut() {
                                        cb.insert("name".into(), Value::String("Relayarr".into()));
                                        cb.insert("activeProfileId".into(), profs[0]["id"].clone());
                                        cb.insert(
                                            "activeProfileName".into(),
                                            profs[0]
                                                .get("name")
                                                .cloned()
                                                .unwrap_or_else(|| Value::String(String::new())),
                                        );
                                        cb.insert(
                                            "activeDirectory".into(),
                                            folders[0]
                                                .get("path")
                                                .cloned()
                                                .unwrap_or_else(|| Value::String(String::new())),
                                        );
                                        cb.insert("tags".into(), json!([]));
                                        cb.insert("is4k".into(), Value::Bool(false));
                                        cb.insert("isDefault".into(), Value::Bool(true));
                                        cb.insert("syncEnabled".into(), Value::Bool(false));
                                        cb.insert("preventSearch".into(), Value::Bool(false));
                                        cb.insert("tagRequests".into(), Value::Bool(false));
                                        cb.insert("overrideRule".into(), json!([]));
                                        if *svc == "radarr" {
                                            cb.insert(
                                                "minimumAvailability".into(),
                                                Value::String("released".into()),
                                            );
                                        } else {
                                            cb.insert(
                                                "seriesType".into(),
                                                Value::String("standard".into()),
                                            );
                                            cb.insert(
                                                "animeSeriesType".into(),
                                                Value::String("standard".into()),
                                            );
                                            cb.insert(
                                                "enableSeasonFolders".into(),
                                                Value::Bool(true),
                                            );
                                            cb.insert(
                                                "monitorNewItems".into(),
                                                Value::String("none".into()),
                                            );
                                        }
                                    }
                                    let cr = if *svc == "radarr" {
                                        client.create_radarr(&create_body).await
                                    } else {
                                        client.create_sonarr(&create_body).await
                                    };
                                    match cr {
                                        Ok(_) => {
                                            json!({"action": "created", "detail": "added to Seerr as the default server"})
                                        }
                                        Err(e) => {
                                            json!({"action": "error", "detail": e.message.chars().take(200).collect::<String>()})
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        };
        results.insert((*svc).to_string(), res);
    }

    if let Some(ref audit) = rt.audit {
        let keys: Vec<String> = results.keys().cloned().collect();
        audit.record(
            "admin-settings",
            "/admin/api/seerr/auto-configure",
            "POST",
            &principal,
            "",
            &format!("seerr auto-configure ({})", keys.join(", ")),
            200,
            AuditMeta::default(),
        );
    }
    Json(json!({ "results": Value::Object(results) })).into_response()
}
