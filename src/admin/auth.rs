use super::*;

// ---------------- Auth endpoints ----------------

pub(super) async fn ep_session(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    let Some(ref admin_lock) = rt.admin else {
        return json_err(StatusCode::NOT_FOUND, "Not Found");
    };
    let cfg = admin_lock.read().await;
    let principal = resolve_principal(&headers, &cfg).await;
    let oidc = if cfg.oidc_enabled() {
        json!({
            "issuer": cfg.oidc_issuer,
            "client_id": cfg.oidc_client_id,
            "audience": cfg.oidc_audience,
            "provider": cfg.oidc_provider,
            "auto_redirect": cfg.effective_oidc_auto_redirect(),
        })
    } else {
        Value::Null
    };
    Json(json!({
        "authenticated": principal.is_some(),
        "setup_required": cfg.setup_required && cfg.password_hash.is_empty() && !cfg.oidc_enabled(),
        "principal": principal,
        "methods": {
            "password": cfg.password_enabled(),
            "password_disabled": cfg.password_disabled,
            "password_recovery_override": cfg.password_auth_forced_on,
            "oidc": oidc,
            "forwardauth": !cfg.forwardauth_secret.is_empty(),
            "admin_key": true,
        },
        "notifications_configured": rt.notifier.as_ref().is_some_and(|n| n.enabled()),
    }))
    .into_response()
}

pub(super) async fn ep_auth_setup(
    State(state): State<Arc<GatewayState>>,
    extensions: axum::http::Extensions,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    let Some(ref admin_lock) = rt.admin else {
        return json_err(StatusCode::NOT_FOUND, "Not Found");
    };
    let peer_addr = extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    if state.login_limiter.is_limited(peer_addr, &headers) {
        let mut resp = (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": "Too many setup attempts. Try again later." })),
        )
            .into_response();
        resp.headers_mut().insert(
            http::header::RETRY_AFTER,
            HeaderValue::from_str(&(LOGIN_WINDOW_SECS as i64).to_string()).unwrap(),
        );
        return resp;
    }
    let mut cfg = admin_lock.write().await;
    if !cfg.setup_required || cfg.password_enabled() || cfg.oidc_enabled() {
        return json_err(StatusCode::FORBIDDEN, "initial setup already completed");
    }
    let Ok(val) = serde_json::from_slice::<Value>(&body) else {
        return json_err(StatusCode::BAD_REQUEST, "invalid json");
    };
    if let Some(ref expected_hash) = cfg.setup_token_hash {
        let presented = val
            .get("setup_token")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        if presented.is_empty() || !ct_eq_str(&sha256_hex(presented), expected_hash) {
            state.login_limiter.record_failure(peer_addr, &headers);
            return json_err(StatusCode::FORBIDDEN, "invalid or missing setup token");
        }
    }
    let Some(pw) = val.get("password").and_then(|v| v.as_str()) else {
        return json_err(StatusCode::BAD_REQUEST, "password must be 8–256 characters");
    };
    if pw.len() < 8 || pw.len() > 256 {
        return json_err(StatusCode::BAD_REQUEST, "password must be 8–256 characters");
    }
    let Ok(pw_hash) = crate::auth::hash_password_async(pw.to_string()).await else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "password hashing failed");
    };
    if let Err(e) = rt
        .settings_store
        .update(&json!({ "admin": { "password_hash": &pw_hash } }))
    {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }
    cfg.password_hash = pw_hash;
    cfg.setup_required = false;
    cfg.setup_token_hash = None;
    let _ = fs::remove_file(rt.state_dir.join(".setup-token.sha256"));
    let token = make_session_token(&cfg.session_secret, "admin", SESSION_TTL);
    drop(cfg);
    state.login_limiter.reset(peer_addr, &headers);
    if let Some(ref audit) = rt.audit {
        audit.record(
            "admin-settings",
            "/admin/api/auth/setup",
            "POST",
            "admin",
            "",
            "initial admin password created",
            200,
            AuditMeta::default(),
        );
    }
    let mut resp = Json(json!({ "ok": true, "principal": "admin" })).into_response();
    resp.headers_mut().insert(
        http::header::SET_COOKIE,
        set_session_cookie(&token, is_secure_request(&headers, &uri)),
    );
    resp
}

pub(super) async fn ep_login(
    State(state): State<Arc<GatewayState>>,
    extensions: axum::http::Extensions,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    let Some(ref admin_lock) = rt.admin else {
        return json_err(StatusCode::NOT_FOUND, "Not Found");
    };
    let stored_hash = {
        let cfg = admin_lock.read().await;
        if cfg.password_disabled {
            return json_err(StatusCode::FORBIDDEN, "password login is disabled");
        }
        if !cfg.password_enabled() {
            return json_err(StatusCode::NOT_FOUND, "password login not configured");
        }
        cfg.password_hash.clone()
    };
    let password = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|v| {
            v.get("password")
                .and_then(|p| p.as_str())
                .map(str::to_string)
        })
        .unwrap_or_default();

    let peer_addr = extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    if state.login_limiter.is_limited(peer_addr, &headers) {
        if let Some(ref audit) = rt.audit {
            audit.record(
                "auth-failed",
                "/admin/api/auth/login",
                "POST",
                "",
                "",
                "password login rate limited",
                429,
                AuditMeta::default(),
            );
        }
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

    if password.is_empty() || !crate::auth::verify_password_async(password, stored_hash).await {
        state.login_limiter.record_failure(peer_addr, &headers);
        return json_err(StatusCode::UNAUTHORIZED, "invalid credentials");
    }
    state.login_limiter.reset(peer_addr, &headers);
    let token = {
        let cfg = admin_lock.read().await;
        make_session_token(&cfg.session_secret, "admin", SESSION_TTL)
    };
    if let Some(ref audit) = rt.audit {
        audit.record(
            "admin-login",
            "/admin/api/auth/login",
            "POST",
            "admin",
            "",
            "password login",
            200,
            AuditMeta::default(),
        );
    }
    let mut resp = Json(json!({ "ok": true, "principal": "admin" })).into_response();
    resp.headers_mut().insert(
        http::header::SET_COOKIE,
        set_session_cookie(&token, is_secure_request(&headers, &uri)),
    );
    resp
}

pub(super) async fn ep_logout(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
) -> Response {
    if let Some(tok) = crate::auth::get_cookie(&headers, COOKIE_NAME) {
        let active = state.current();
        if let Some(ref admin_lock) = active.runtime.admin {
            let cfg = admin_lock.read().await;
            if crate::auth::verify_session_token(&cfg.session_secret, &tok).is_some() {
                cfg.revoke_session(&tok);
            }
        }
    }
    let mut resp = Json(json!({ "ok": true })).into_response();
    resp.headers_mut()
        .insert(http::header::SET_COOKIE, clear_session_cookie());
    resp
}
