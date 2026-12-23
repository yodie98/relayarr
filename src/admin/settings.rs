use super::*;

// ---------------- Settings, Actions, Password, Seerr Key ----------------

pub(super) fn effective_services(rt: &GatewayRuntime) -> Value {
    json!({
        "radarr": match &rt.radarr {
            Some(r) => json!({"url": r.upstream_url, "backend_key": r.backend_key, "caller_key": r.caller_key}),
            None => json!({"url": "", "backend_key": "", "caller_key": ""}),
        },
        "sonarr": match &rt.sonarr {
            Some(s) => json!({"url": s.upstream_url, "backend_key": s.backend_key, "caller_key": s.caller_key}),
            None => json!({"url": "", "backend_key": "", "caller_key": ""}),
        },
        "tautulli": match &rt.tautulli {
            Some(t) => json!({"url": t.upstream_url, "backend_key": t.backend_key, "caller_key": t.caller_key}),
            None => json!({"url": "", "backend_key": "", "caller_key": ""}),
        },
    })
}

pub(super) async fn build_settings_view(
    rt: &GatewayRuntime,
    headers: &HeaderMap,
    uri: &Uri,
) -> Value {
    let admin_pub = if let Some(ref lock) = rt.admin {
        let cfg = lock.read().await;
        Some(json!({
            "password_set": !cfg.password_hash.is_empty(),
            "password_disabled": cfg.password_disabled,
            "password_enabled": cfg.password_enabled(),
            "forwardauth_enabled": !cfg.forwardauth_secret.is_empty(),
            "admin_key": { "set": !cfg.admin_key.is_empty(), "fp": fingerprint(&cfg.admin_key) },
            "oidc_issuer": cfg.oidc_issuer,
            "oidc_audience": cfg.oidc_audience,
            "oidc_client_id": cfg.oidc_client_id,
            "oidc_provider": cfg.oidc_provider,
            "oidc_auto_redirect": cfg.oidc_auto_redirect,
            "oidc_allowed_users": cfg.oidc_allowed_users.join(", "),
            "oidc_allowed_groups": cfg.oidc_allowed_groups.join(", "),
        }))
    } else {
        None
    };

    let mut view = rt
        .settings_store
        .public_view(&effective_services(rt), admin_pub);
    let proto = request_scheme(headers, uri);
    let hostport = request_host_header(headers, uri);
    let detected = if hostport.is_empty() {
        String::new()
    } else {
        format!("{proto}://{hostport}")
    };
    let manual = view["app"]
        .get("url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .trim_end_matches('/')
        .to_string();
    let effective_url = if manual.is_empty() {
        detected.clone()
    } else {
        manual
    };
    if let Some(a) = view["app"].as_object_mut() {
        a.insert("detected_url".into(), Value::String(detected));
        a.insert("effective_url".into(), Value::String(effective_url));
        a.insert("listeners_split".into(), Value::Bool(rt.listeners_split));
        a.insert("data_port".into(), Value::from(relay_data_port(rt)));
    }
    view["runtime_effective"] = json!({
        "radarr_timeout": rt.radarr.as_ref().map(|r| r.request_timeout),
        "sonarr_timeout": rt.sonarr.as_ref().map(|s| s.request_timeout),
        "tautulli_timeout": rt.tautulli.as_ref().map(|t| t.request_timeout),
    });
    view["roots_effective"] = json!({
        "radarr": rt.radarr.as_ref().map(|r| r.allowed_root_folders.clone()).unwrap_or_default(),
        "sonarr": rt.sonarr.as_ref().map(|s| s.allowed_root_folders.clone()).unwrap_or_default(),
    });
    if !rt.seerr_key.is_empty() {
        if let Some(sk) = view["gateway"]["seerr_key"].as_object_mut() {
            sk.insert("set".into(), Value::Bool(true));
            sk.insert("fp".into(), Value::String(fingerprint(&rt.seerr_key)));
        }
    }
    if rt.env_managed.contains_key("smtp.password") {
        if let Some(smtp) = view["smtp"].as_object_mut() {
            smtp.insert("password_set".into(), Value::Bool(true));
        }
    }
    view["env_managed"] = json!(rt.env_managed);
    view["restart_pending"] = Value::Bool(false);
    view
}

fn patch_has_path(patch: &Value, path: &str) -> bool {
    let mut cur = patch;
    for seg in path.split('.') {
        let Some(next) = cur.as_object().and_then(|o| o.get(seg)) else {
            return false;
        };
        cur = next;
    }
    true
}

fn find_env_managed_conflict(
    patch: &Value,
    env_managed: &std::collections::BTreeMap<String, String>,
) -> Option<(String, String)> {
    for (path, env_var) in env_managed {
        if patch_has_path(patch, path) {
            return Some((path.clone(), env_var.clone()));
        }
    }
    None
}

pub(super) async fn ep_actions_get(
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
    let actions = rt.settings_store.actions_snapshot();
    if let Some(svc) = params.get("service").filter(|s| !s.is_empty()) {
        if catalog_for(svc).is_none() {
            return json_err(StatusCode::BAD_REQUEST, "unknown service");
        }
        return Json(json!({
            "service": svc,
            "actions": public_view_in(&actions, Some(svc)),
        }))
        .into_response();
    }
    Json(json!({ "actions": public_view_in(&actions, None) })).into_response()
}

pub(super) async fn ep_actions_put(
    State(state): State<Arc<GatewayState>>,
    AxumPath(svc): AxumPath<String>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    let (principal, _) = match require_auth(rt, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if catalog_for(&svc).is_none() {
        return json_err(StatusCode::BAD_REQUEST, "unknown service");
    }
    let Ok(val) = serde_json::from_slice::<Value>(&body) else {
        return json_err(StatusCode::BAD_REQUEST, "invalid json");
    };
    let patch = if val.get("reset") == Some(&Value::Bool(true)) {
        json!({ "actions": { &svc: Value::Null } })
    } else if let Some(inner) = val.get("actions").filter(|v| v.is_object()) {
        json!({ "actions": { &svc: inner } })
    } else {
        json!({ "actions": { &svc: val } })
    };
    let exclude: Vec<&str> = rt.env_managed.keys().map(String::as_str).collect();
    if let Err(e) = rt.settings_store.update_excluding(&patch, &exclude) {
        return json_err(
            StatusCode::BAD_REQUEST,
            &e.chars().take(300).collect::<String>(),
        );
    }
    if let Some(ref audit) = rt.audit {
        audit.record(
            "admin-settings",
            &format!("/admin/api/actions/{svc}"),
            "PUT",
            &principal,
            "",
            &format!("updated {svc} API action policy"),
            200,
            AuditMeta::default(),
        );
    }
    let actions = rt.settings_store.actions_snapshot();
    Json(json!({
        "ok": true,
        "restart_required": false,
        "service": svc,
        "actions": public_view_in(&actions, Some(&svc)),
    }))
    .into_response()
}

pub(super) async fn ep_settings_get(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    uri: Uri,
    method: Method,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    if let Err(r) = require_auth(rt, &headers, &method).await {
        return r;
    }
    Json(build_settings_view(rt, &headers, &uri).await).into_response()
}

pub(super) async fn ep_settings_put(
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
    let Ok(val) = serde_json::from_slice::<Value>(&body) else {
        return json_err(StatusCode::BAD_REQUEST, "invalid json");
    };
    if val
        .get("admin")
        .and_then(|a| a.as_object())
        .is_some_and(|a| a.contains_key("session_epoch"))
    {
        return json_err(
            StatusCode::BAD_REQUEST,
            "admin.session_epoch is managed internally",
        );
    }
    if val
        .get("admin")
        .and_then(|a| a.as_object())
        .is_some_and(|a| a.contains_key("password_hash"))
    {
        return json_err(
            StatusCode::BAD_REQUEST,
            "use POST /admin/api/settings/password to change the admin password",
        );
    }
    if principal.starts_with("apikey") {
        let modifies_admin = val.get("admin").is_some();
        let modifies_gateway_creds = val.get("gateway").is_some_and(|g| {
            g.is_null() || g.as_object().is_some_and(|o| o.contains_key("seerr_key"))
        });
        if modifies_admin || modifies_gateway_creds {
            return json_err(
                StatusCode::FORBIDDEN,
                "API keys cannot modify admin or gateway credentials",
            );
        }
        let saved_snap = rt.settings_store.snapshot();
        if let Some(seerr_patch) = val.get("seerr").and_then(|v| v.as_object()) {
            let new_url = seerr_patch
                .get("url")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().trim_end_matches('/'))
                .filter(|s| !s.is_empty());
            let old_url = saved_snap["seerr"]
                .get("url")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .trim_end_matches('/');
            let new_key_present = seerr_patch
                .get("api_key")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.trim().is_empty());
            let old_key_present = saved_snap["seerr"]
                .get("api_key")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.trim().is_empty());
            if new_url.is_some_and(|u| u != old_url) && old_key_present && !new_key_present {
                return json_err(
                    StatusCode::FORBIDDEN,
                    "API keys must supply a new api_key when changing seerr.url",
                );
            }
        }
        if let Some(svcs_patch) = val.get("services").and_then(|v| v.as_object()) {
            let eff_svcs = effective_services(rt);
            for (svc, s_val) in svcs_patch {
                let Some(sp) = s_val.as_object() else {
                    continue;
                };
                let new_url = sp
                    .get("url")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().trim_end_matches('/'))
                    .filter(|s| !s.is_empty());
                let old_url = eff_svcs
                    .get(svc)
                    .and_then(|e| e.get("url"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .trim_end_matches('/');
                let new_key_present = sp
                    .get("backend_key")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| !s.trim().is_empty());
                let old_key_present = eff_svcs
                    .get(svc)
                    .and_then(|e| e.get("backend_key"))
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| !s.trim().is_empty());
                if new_url.is_some_and(|u| u != old_url) && old_key_present && !new_key_present {
                    return json_err(
                        StatusCode::FORBIDDEN,
                        "API keys must supply a new backend_key when changing a service URL",
                    );
                }
            }
        }
    }
    if let Some((field, env_var)) = find_env_managed_conflict(&val, &rt.env_managed) {
        return json_err(
            StatusCode::BAD_REQUEST,
            &format!("{field} is managed by {env_var} and cannot be changed via settings"),
        );
    }
    let prev_snapshot = rt.settings_store.snapshot();
    let exclude: Vec<&str> = rt.env_managed.keys().map(String::as_str).collect();
    if let Err(e) = rt.settings_store.update_excluding(&val, &exclude) {
        return json_err(
            StatusCode::BAD_REQUEST,
            &e.chars().take(300).collect::<String>(),
        );
    }
    let next = match state.hot_reload() {
        Ok(next) => next,
        Err(e) => {
            let _ = rt.settings_store.restore(prev_snapshot);
            return json_err(
                StatusCode::BAD_REQUEST,
                &format!(
                    "Settings rejected on reload: {}",
                    e.chars().take(250).collect::<String>()
                ),
            );
        }
    };
    if let Some(ref audit) = rt.audit {
        audit.record(
            "admin-settings",
            "/admin/api/settings",
            "PUT",
            &principal,
            "",
            "settings saved",
            200,
            AuditMeta::default(),
        );
    }
    let mut view = build_settings_view(&next.runtime, &headers, &uri).await;
    view["restart_pending"] = Value::Bool(false);
    Json(json!({
        "ok": true,
        "restart_required": false,
        "reloaded": true,
        "settings": view,
    }))
    .into_response()
}

pub(super) async fn ep_change_password(
    State(state): State<Arc<GatewayState>>,
    extensions: axum::http::Extensions,
    headers: HeaderMap,
    uri: Uri,
    method: Method,
    body: Bytes,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    let (principal, admin_lock) = match require_auth(rt, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if principal.starts_with("apikey") {
        return json_err(
            StatusCode::FORBIDDEN,
            "API keys cannot change the admin password",
        );
    }
    if let Some(env_var) = rt.env_managed.get("admin.password_hash") {
        return json_err(
            StatusCode::BAD_REQUEST,
            &format!(
                "admin.password_hash is managed by {env_var} and cannot be changed via settings"
            ),
        );
    }
    let val = serde_json::from_slice::<Value>(&body).unwrap_or_else(|_| json!({}));
    let current = val.get("current_password").and_then(|v| v.as_str());
    let new_pw = val.get("new_password").and_then(|v| v.as_str());

    let peer_addr = extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    if state.login_limiter.is_limited(peer_addr, &headers) {
        let mut resp = (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": "Too many sign-in attempts. Try again later." })),
        )
            .into_response();
        resp.headers_mut().insert(
            http::header::RETRY_AFTER,
            HeaderValue::from_str(&(LOGIN_WINDOW_SECS as i64).to_string()).unwrap(),
        );
        return resp;
    }

    let mut cfg = admin_lock.write().await;
    let initial_password = cfg.password_hash.is_empty();
    if !initial_password {
        let valid_current = match current.filter(|s| !s.is_empty()) {
            Some(c) => {
                crate::auth::verify_password_async(c.to_string(), cfg.password_hash.clone()).await
            }
            None => false,
        };
        if !valid_current {
            state.login_limiter.record_failure(peer_addr, &headers);
            return json_err(StatusCode::UNAUTHORIZED, "current password incorrect");
        }
    }
    let Some(new_pw) = new_pw.filter(|s| (8..=256).contains(&s.len())) else {
        return json_err(
            StatusCode::BAD_REQUEST,
            "new password must be 8–256 characters",
        );
    };
    let Ok(new_hash) = crate::auth::hash_password_async(new_pw.to_string()).await else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "password hashing failed");
    };
    let new_epoch = cfg.session_epoch + 1;
    let exclude: Vec<&str> = rt.env_managed.keys().map(String::as_str).collect();
    if let Err(e) = rt.settings_store.update_excluding(
        &json!({
            "admin": {
                "password_hash": &new_hash,
                "session_epoch": new_epoch,
            }
        }),
        &exclude,
    ) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }
    let base = if cfg.session_secret_base.is_empty() {
        cfg.session_secret.clone()
    } else {
        cfg.session_secret_base.clone()
    };
    cfg.password_hash = new_hash;
    cfg.session_epoch = new_epoch;
    cfg.session_secret_base = base.clone();
    cfg.session_secret = derive_session_secret(&base, new_epoch);
    let token = make_session_token(&cfg.session_secret, "admin", SESSION_TTL);
    drop(cfg);

    if let Some(ref audit) = rt.audit {
        audit.record(
            "admin-settings",
            "/admin/api/settings/password",
            "POST",
            &principal,
            "",
            if initial_password {
                "initial local password set"
            } else {
                "password changed"
            },
            200,
            AuditMeta::default(),
        );
    }
    let mut resp = Json(json!({
        "ok": true,
        "restart_required": false,
        "sessions_reset": true,
    }))
    .into_response();
    resp.headers_mut().insert(
        http::header::SET_COOKIE,
        set_session_cookie(&token, is_secure_request(&headers, &uri)),
    );
    resp
}

pub(super) async fn ep_seerr_key_copy(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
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
        return json_err(StatusCode::FORBIDDEN, "API keys cannot fetch the Seerr key");
    }
    let val = serde_json::from_slice::<Value>(&body).unwrap_or_else(|_| json!({}));
    let service = val
        .get("service")
        .and_then(|v| v.as_str())
        .unwrap_or("shared");
    let key = match service {
        "shared" => {
            if rt.seerr_key.is_empty() {
                return json_err(StatusCode::CONFLICT, "no shared Seerr key configured");
            }
            rt.seerr_key.clone()
        }
        "radarr" => match &rt.radarr {
            Some(r) if !r.caller_key.is_empty() => r.caller_key.clone(),
            _ => return json_err(StatusCode::CONFLICT, "no caller key configured for radarr"),
        },
        "sonarr" => match &rt.sonarr {
            Some(s) if !s.caller_key.is_empty() => s.caller_key.clone(),
            _ => return json_err(StatusCode::CONFLICT, "no caller key configured for sonarr"),
        },
        "tautulli" => match &rt.tautulli {
            Some(t) if !t.caller_key.is_empty() => t.caller_key.clone(),
            _ => {
                return json_err(
                    StatusCode::CONFLICT,
                    "no caller key configured for tautulli",
                );
            }
        },
        _ => {
            return json_err(
                StatusCode::BAD_REQUEST,
                "service must be shared|radarr|sonarr|tautulli",
            );
        }
    };
    let fp = fingerprint(&key);
    if let Some(ref audit) = rt.audit {
        audit.record(
            "admin-settings",
            "/admin/api/settings/seerr-key",
            "POST",
            &principal,
            "",
            &format!("seerr key copied ({fp})"),
            200,
            AuditMeta::default(),
        );
    }
    let mut resp = Json(json!({
        "service": service,
        "key": key,
        "fingerprint": fp,
    }))
    .into_response();
    resp.headers_mut().insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    resp
}

pub(super) async fn ep_settings_test(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    _method: Method,
    body: Bytes,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    let principal = match require_auth_allow_read_post(rt, &headers).await {
        Ok((p, _)) => p,
        Err(r) => return r,
    };
    let read_only = principal.starts_with("apikey-read:");
    let val = serde_json::from_slice::<Value>(&body).unwrap_or_else(|_| json!({}));
    let service = val.get("service").and_then(|v| v.as_str()).unwrap_or("");

    if service == "seerr" {
        let (saved_base, saved_key, _) = seerr_cfg(rt);
        let supplied_base = val
            .get("url")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .trim_end_matches('/')
            .to_string();
        let base_raw = if supplied_base.is_empty() {
            saved_base.clone()
        } else {
            supplied_base.clone()
        };
        let url_changed = !supplied_base.is_empty() && supplied_base != saved_base;
        let supplied_key = val
            .get("key")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if read_only
            && ((!supplied_base.is_empty() && supplied_base != saved_base)
                || !supplied_key.is_empty())
        {
            return json_err(
                StatusCode::FORBIDDEN,
                "read-only API key cannot override the connection test",
            );
        }
        let key = if !supplied_key.is_empty() {
            supplied_key
        } else if !url_changed {
            saved_key
        } else {
            String::new()
        };
        if base_raw.is_empty() {
            return Json(json!({ "ok": false, "status": 0, "error": "Seerr URL required" }))
                .into_response();
        }
        let base = match validate_app_url(&base_raw) {
            Ok(u) => u,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "status": 0, "error": e })),
                )
                    .into_response();
            }
        };
        if key.is_empty() {
            let msg = if url_changed {
                "API key required when testing a different URL"
            } else {
                "Seerr instance not configured"
            };
            return (
                if url_changed {
                    StatusCode::BAD_REQUEST
                } else {
                    StatusCode::OK
                },
                Json(json!({ "ok": false, "status": 0, "error": msg })),
            )
                .into_response();
        }
        let client = match crate::util::build_outbound_http_client(&base, 8.0).await {
            Ok(c) => c,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "status": 0, "error": e })),
                )
                    .into_response();
            }
        };
        match client
            .get(format!("{base}/api/v1/settings/radarr"))
            .header("x-api-key", &key)
            .send()
            .await
        {
            Ok(r) => {
                let st = r.status().as_u16();
                let mut detail = String::new();
                if st == 200 {
                    if let Ok(Value::Array(arr)) = r.json::<Value>().await {
                        detail = format!("{} server(s)", arr.len());
                    }
                }
                return Json(json!({ "ok": st == 200, "status": st, "detail": detail }))
                    .into_response();
            }
            Err(_) => {
                return Json(json!({ "ok": false, "status": 0, "error": "HTTPError" }))
                    .into_response();
            }
        }
    }

    let eff_all = effective_services(rt);
    let Some(eff) = eff_all.get(service) else {
        return json_err(StatusCode::BAD_REQUEST, "unknown service");
    };
    let saved_url = eff
        .get("url")
        .or_else(|| eff.get("base_url"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim_end_matches('/')
        .to_string();
    let supplied_url = val
        .get("url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .trim_end_matches('/')
        .to_string();
    let url_raw = if supplied_url.is_empty() {
        saved_url.clone()
    } else {
        supplied_url.clone()
    };
    let url_changed = !supplied_url.is_empty() && supplied_url != saved_url;
    let supplied_key = val
        .get("key")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if read_only
        && ((!supplied_url.is_empty() && supplied_url != saved_url) || !supplied_key.is_empty())
    {
        return json_err(
            StatusCode::FORBIDDEN,
            "read-only API key cannot override the connection test",
        );
    }
    let key = if !supplied_key.is_empty() {
        supplied_key
    } else if !url_changed {
        eff.get("backend_key")
            .or_else(|| eff.get("api_key"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    } else {
        String::new()
    };
    if url_raw.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "status": 0, "error": format!("{service} URL required") })),
        )
            .into_response();
    }
    let url = match validate_service_url(service, &url_raw) {
        Ok(u) => u.trim_end_matches('/').to_string(),
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "status": 0, "error": e })),
            )
                .into_response();
        }
    };
    if url_changed && key.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "status": 0, "error": "API key required when testing a different URL" })),
        )
            .into_response();
    }

    let client = match build_service_http_client(&url, 8.0) {
        Ok(client) => client,
        Err(e) => {
            return Json(json!({ "ok": false, "status": 0, "error": e })).into_response();
        }
    };
    let res = match service {
        "radarr" | "sonarr" => {
            client
                .get(format!("{url}/system/status"))
                .header("X-Api-Key", &key)
                .send()
                .await
        }
        "tautulli" => {
            client
                .get(&url)
                .query(&[("cmd", "get_tautulli_info"), ("apikey", key.as_str())])
                .send()
                .await
        }
        _ => return json_err(StatusCode::BAD_REQUEST, "unknown service"),
    };

    let Ok(r) = res else {
        return Json(json!({ "ok": false, "status": 0, "error": "HTTPError" })).into_response();
    };
    let mut status = r.status().as_u16();
    let mut detail = String::new();
    if status == 200 {
        if let Ok(j) = r.json::<Value>().await {
            match service {
                "radarr" | "sonarr" => {
                    detail = j
                        .get("version")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                }
                "tautulli" => {
                    let resp = j.get("response");
                    detail = resp
                        .and_then(|x| x.get("data"))
                        .and_then(|x| x.get("tautulli_version"))
                        .and_then(|v| v.as_str())
                        .or_else(|| resp.and_then(|x| x.get("result")).and_then(|v| v.as_str()))
                        .unwrap_or("")
                        .to_string();
                    if resp.and_then(|x| x.get("result")).and_then(|v| v.as_str())
                        != Some("success")
                    {
                        status = 502;
                    }
                }
                _ => {}
            }
        }
    }
    Json(json!({ "ok": status == 200, "status": status, "detail": detail })).into_response()
}
