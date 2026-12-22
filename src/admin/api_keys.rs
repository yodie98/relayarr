use super::*;

// ---------------- API Keys endpoints ----------------

pub(super) async fn ep_api_keys_list(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let active = state.current();
    let (_, admin_lock) = match require_auth(&active.runtime, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let cfg = admin_lock.read().await;
    let Some(ref store) = cfg.api_key_store else {
        return json_err(StatusCode::NOT_FOUND, "api keys not available");
    };
    Json(json!({ "keys": store.masked() })).into_response()
}

pub(super) async fn ep_api_key_create(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    let active = state.current();
    let (principal, admin_lock) = match require_auth(&active.runtime, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if principal.starts_with("apikey") {
        return json_err(
            StatusCode::FORBIDDEN,
            "API keys cannot create other API keys",
        );
    }
    let cfg = admin_lock.read().await;
    let Some(ref store) = cfg.api_key_store else {
        return json_err(StatusCode::NOT_FOUND, "api keys not available");
    };
    let val = serde_json::from_slice::<Value>(&body).unwrap_or_else(|_| json!({}));
    let for_mcp = val.get("mcp").and_then(|v| v.as_bool()).unwrap_or(false)
        || val
            .get("source")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("mcp"));
    if for_mcp {
        let mcp_enabled = active
            .runtime
            .settings_store
            .snapshot()
            .get("mcp")
            .and_then(|m| m.get("enabled"))
            .and_then(|v| v.as_bool())
            == Some(true);
        if !mcp_enabled {
            return json_err(
                StatusCode::CONFLICT,
                "MCP is turned off; turn MCP on first before creating a connection",
            );
        }
    }
    let name = val
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let access = val.get("access").and_then(|v| v.as_str()).unwrap_or("full");
    if name.is_empty() || !matches!(access, "full" | "read") {
        return json_err(
            StatusCode::BAD_REQUEST,
            "name (non-empty string) and access (full|read) required",
        );
    }
    let Ok((rec, plaintext)) = store.create(name, access) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "failed to save api key");
    };
    let fp: String = rec.key_hash.chars().take(16).collect();
    if let Some(ref audit) = active.runtime.audit {
        audit.record(
            "admin-settings",
            "/admin/api/api-keys",
            "POST",
            &principal,
            "",
            &format!("api key created ({fp})"),
            201,
            AuditMeta::default(),
        );
    }
    (
        StatusCode::CREATED,
        Json(json!({
            "id": rec.id,
            "name": rec.name,
            "fingerprint": fp,
            "access": rec.access,
            "key": plaintext,
        })),
    )
        .into_response()
}

pub(super) async fn ep_api_key_revoke(
    State(state): State<Arc<GatewayState>>,
    AxumPath(key_id): AxumPath<String>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let active = state.current();
    let (principal, admin_lock) = match require_auth(&active.runtime, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if principal.starts_with("apikey") {
        return json_err(StatusCode::FORBIDDEN, "API keys cannot revoke API keys");
    }
    let cfg = admin_lock.read().await;
    let Some(ref store) = cfg.api_key_store else {
        return json_err(StatusCode::NOT_FOUND, "api keys not available");
    };
    match store.revoke(&key_id) {
        Ok(true) => {
            if let Some(ref audit) = active.runtime.audit {
                audit.record(
                    "admin-settings",
                    "/admin/api/api-keys",
                    "DELETE",
                    &principal,
                    "",
                    "api key revoked",
                    200,
                    AuditMeta::default(),
                );
            }
            Json(json!({ "ok": true })).into_response()
        }
        Ok(false) => json_err(StatusCode::NOT_FOUND, "api key not found"),
        Err(_) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to revoke api key",
        ),
    }
}

pub(super) async fn ep_api_key_rotate(
    State(state): State<Arc<GatewayState>>,
    AxumPath(key_id): AxumPath<String>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let active = state.current();
    let (principal, admin_lock) = match require_auth(&active.runtime, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let cfg = admin_lock.read().await;
    if principal.starts_with("apikey")
        && !presented_key_record(&headers, &cfg).is_some_and(|pr| pr.id == key_id)
    {
        return json_err(
            StatusCode::FORBIDDEN,
            "an API key caller may only rotate its own key",
        );
    }
    let Some(ref store) = cfg.api_key_store else {
        return json_err(StatusCode::NOT_FOUND, "api keys not available");
    };
    match store.rotate(&key_id) {
        Ok(Some((rec, plaintext))) => {
            let fp: String = rec.key_hash.chars().take(16).collect();
            if let Some(ref audit) = active.runtime.audit {
                audit.record(
                    "admin-settings",
                    "/admin/api/api-keys",
                    "POST",
                    &principal,
                    "",
                    &format!("api key rotated ({fp})"),
                    200,
                    AuditMeta::default(),
                );
            }
            Json(json!({
                "id": rec.id,
                "name": rec.name,
                "fingerprint": fp,
                "access": rec.access,
                "key": plaintext,
            }))
            .into_response()
        }
        Ok(None) => json_err(StatusCode::NOT_FOUND, "api key not found"),
        Err(_) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to rotate api key",
        ),
    }
}

pub(super) async fn ep_api_key_current(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let active = state.current();
    let (_, admin_lock) = match require_auth(&active.runtime, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let cfg = admin_lock.read().await;
    if cfg.api_key_store.is_none() {
        return json_err(StatusCode::NOT_FOUND, "api keys not available");
    }
    let Some(rec) = presented_key_record(&headers, &cfg) else {
        return json_err(
            StatusCode::FORBIDDEN,
            "current credential is not an API key",
        );
    };
    let fp: String = rec.key_hash.chars().take(16).collect();
    Json(json!({
        "id": rec.id,
        "name": rec.name,
        "fingerprint": fp,
        "access": rec.access,
        "created_at": rec.created_at,
        "last_used_at": rec.last_used_at,
        "revoked": rec.revoked,
    }))
    .into_response()
}

pub(super) async fn ep_api_key_rotate_current(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    let active = state.current();
    let (principal, admin_lock) = match require_auth(&active.runtime, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if principal.starts_with("apikey") {
        return json_err(
            StatusCode::FORBIDDEN,
            "API keys cannot create other API keys",
        );
    }
    let cfg = admin_lock.read().await;
    let Some(ref store) = cfg.api_key_store else {
        return json_err(StatusCode::NOT_FOUND, "api keys not available");
    };
    let val = serde_json::from_slice::<Value>(&body).unwrap_or_else(|_| json!({}));
    let named = val
        .get("key")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    let presented_rec = presented_key_record(&headers, &cfg);
    let mut target: Option<ApiKeyRecord> = None;
    if let Some(nk) = named {
        let named_rec = store.find_by_hash(&sha256_hex(nk));
        if let (Some(nr), Some(pr)) = (&named_rec, &presented_rec) {
            if nr.id == pr.id {
                target = Some(nr.clone());
            } else if principal.starts_with("apikey") {
                return json_err(
                    StatusCode::FORBIDDEN,
                    "an API key caller may only roll its own key",
                );
            } else {
                target = Some(nr.clone());
            }
        } else if principal.starts_with("apikey") {
            return json_err(
                StatusCode::FORBIDDEN,
                "an API key caller may only roll its own key",
            );
        } else {
            target = named_rec;
        }
    }
    if target.is_none() {
        target = presented_rec;
    }
    let Some(t) = target else {
        return json_err(
            StatusCode::FORBIDDEN,
            "current credential is not an API key",
        );
    };
    match store.rotate(&t.id) {
        Ok(Some((rec, plaintext))) => {
            let fp: String = rec.key_hash.chars().take(16).collect();
            if let Some(ref audit) = active.runtime.audit {
                audit.record(
                    "admin-settings",
                    "/admin/api/api-keys",
                    "POST",
                    &principal,
                    "",
                    &format!("api key rolled ({fp})"),
                    200,
                    AuditMeta::default(),
                );
            }
            Json(json!({
                "id": rec.id,
                "name": rec.name,
                "fingerprint": fp,
                "access": rec.access,
                "key": plaintext,
            }))
            .into_response()
        }
        Ok(None) => json_err(StatusCode::NOT_FOUND, "api key not found"),
        Err(_) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to rotate api key",
        ),
    }
}

pub(super) async fn ep_apikey_verify(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    let active = state.current();
    let (_, admin_lock) = match require_auth(&active.runtime, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let cfg = admin_lock.read().await;
    let Some(ref store) = cfg.api_key_store else {
        return json_err(StatusCode::NOT_FOUND, "api keys not available");
    };
    let val = serde_json::from_slice::<Value>(&body).unwrap_or_else(|_| json!({}));
    let Some(presented) = val
        .get("key")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    else {
        return Json(json!({ "valid": false })).into_response();
    };
    let Some(rec) = store.find_by_hash(&sha256_hex(presented)) else {
        return Json(json!({ "valid": false })).into_response();
    };
    store.touch(&rec.id, 300.0);
    let label = if rec.access == "read" {
        format!("apikey-read:{}", rec.name)
    } else {
        format!("apikey:{}", rec.name)
    };
    Json(json!({
        "valid": true,
        "principal": label,
        "access": rec.access,
        "id": rec.id,
        "name": rec.name,
    }))
    .into_response()
}
