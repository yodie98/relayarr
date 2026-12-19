use super::*;

// ---------------- AuditMiddleware ----------------

pub(super) fn header_count(headers: &HeaderMap, name: &str) -> usize {
    headers
        .get_all(name)
        .iter()
        .filter(|v| v.to_str().ok().is_some_and(|s| !s.trim().is_empty()))
        .count()
}

pub(super) fn query_key_count(query: &str, name: &str) -> usize {
    url::form_urlencoded::parse(query.as_bytes())
        .filter(|(k, v)| k == name && !v.trim().is_empty())
        .count()
}

/// Which credential slot was used, and one presented value for fingerprinting.
/// The value is never written to the audit log; only its fingerprint is.
pub(super) fn presented_key_info(headers: &HeaderMap, query: &str) -> (String, String) {
    let header_n =
        header_count(headers, "x-api-key") + header_count(headers, "x-relayarr-admin-key");
    let query_n = query_key_count(query, "apikey");
    let header_key = headers
        .get("x-api-key")
        .or_else(|| headers.get("x-relayarr-admin-key"))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let query_key = url::form_urlencoded::parse(query.as_bytes())
        .find(|(k, v)| k == "apikey" && !v.trim().is_empty())
        .map(|(_, v)| v.into_owned());
    let src = match (header_n > 0, query_n > 0, header_n + query_n > 1) {
        (_, _, true) => "both",
        (true, false, false) => "header",
        (false, true, false) => "query",
        _ => "none",
    };
    let presented = header_key.or(query_key).unwrap_or_default();
    (src.to_string(), presented)
}

pub(super) fn plain_header(headers: &HeaderMap, name: &str, max: usize) -> Option<String> {
    let raw = headers.get(name)?.to_str().ok()?.trim();
    if raw.is_empty() {
        return None;
    }
    let clean: String = raw.chars().filter(|c| !c.is_control()).take(max).collect();
    if clean.is_empty() { None } else { Some(clean) }
}

pub(super) fn request_host(headers: &HeaderMap) -> Option<String> {
    let host = plain_header(headers, "host", 120)?;
    if host.contains([' ', '@', '/', '\\']) {
        return None;
    }
    Some(host)
}

pub(super) fn safe_cmd(query: &str) -> Option<String> {
    let cmd = url::form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == "cmd")
        .map(|(_, v)| v.into_owned())?;
    if (1..=40).contains(&cmd.len()) && cmd.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        Some(cmd)
    } else {
        None
    }
}

pub(super) fn matched_caller(rt: &GatewayRuntime, presented: &str) -> String {
    if presented.is_empty() {
        return "unknown".to_string();
    }
    let fp = fingerprint(presented);
    if let Some(label) = rt.caller_fps.get(&fp) {
        return label.clone();
    }
    let shared = [
        rt.radarr.as_ref().map(|c| c.shared_caller_key.as_str()),
        rt.sonarr.as_ref().map(|c| c.shared_caller_key.as_str()),
        rt.tautulli.as_ref().map(|c| c.shared_caller_key.as_str()),
    ];
    for key in shared.into_iter().flatten() {
        if !key.is_empty() && ct_eq_str(presented, key) {
            return "shared".to_string();
        }
    }
    "unknown".to_string()
}

pub(crate) fn forwarded_client(headers: &HeaderMap) -> Option<String> {
    let raw = plain_header(headers, "x-forwarded-for", 200)
        .or_else(|| plain_header(headers, "x-real-ip", 80))?;
    let first = raw.split(',').next()?.trim();
    if first.is_empty() || first.len() > 64 {
        return None;
    }
    if !first
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '[' | ']'))
    {
        return None;
    }
    Some(first.to_string())
}

pub(super) fn audit_context_json(
    mut ctx: Map<String, Value>,
    client: Option<String>,
    forwarded: Option<String>,
    host: Option<String>,
    ua: Option<String>,
    cmd: Option<String>,
) -> Option<String> {
    if let Some(client) = client.filter(|s| !s.is_empty() && s != "unknown") {
        ctx.insert("client".to_string(), json!(clip_chars(&client, 64)));
    }
    if let Some(forwarded) = forwarded.filter(|s| !s.is_empty()) {
        ctx.insert("forwarded".to_string(), json!(clip_chars(&forwarded, 64)));
    }
    if let Some(host) = host {
        ctx.insert("host".to_string(), json!(clip_chars(&host, 80)));
    }
    if let Some(ua) = ua {
        ctx.insert("ua".to_string(), json!(clip_chars(&ua, 80)));
    }
    if let Some(cmd) = cmd {
        ctx.insert("cmd".to_string(), json!(clip_chars(&cmd, 40)));
    }
    if let Some(path) = ctx.get("path").and_then(|v| v.as_str()) {
        let short = clip_chars(path, 100);
        ctx.insert("path".to_string(), json!(short));
    }
    if ctx.is_empty() {
        return None;
    }
    // The audit column keeps 500 characters. Drop optional detail before
    // discarding the origin and path.
    for key in ["ua", "cmd", "host"] {
        let text = Value::Object(ctx.clone()).to_string();
        if text.chars().count() <= 500 {
            return Some(text);
        }
        ctx.remove(key);
    }
    let text = Value::Object(ctx).to_string();
    if text.chars().count() <= 500 {
        return Some(text);
    }
    None
}

pub(super) async fn audit_middleware(
    State(state): State<Arc<GatewayState>>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
    let headers = req.headers().clone();
    let (key_src, presented) = presented_key_info(&headers, &query);
    let host = request_host(&headers);
    let ua = plain_header(&headers, "user-agent", 160);
    let cmd = safe_cmd(&query);

    let resp = next.run(req).await;
    let status = resp.status().as_u16();
    if status != 401 && status != 403 {
        return resp;
    }

    let active = state.current();
    let rt = &active.runtime;
    let Some(ref audit) = rt.audit else {
        return resp;
    };

    let matched = matched_caller(rt, &presented);
    let (caller, reason, ctx) = classify_blocked_call(&BlockedCall {
        status,
        method: method.clone(),
        path: path.clone(),
        key_src,
        matched,
    });
    let client = peer.map(|a| a.ip().to_string()).filter(|s| !s.is_empty());
    let forwarded = if trust_proxy_headers() {
        forwarded_client(&headers)
    } else {
        None
    };
    let meta = AuditMeta {
        context: audit_context_json(ctx, client, forwarded, host, ua, cmd.clone()),
        ..AuditMeta::default()
    };

    if path.starts_with("/admin/api") {
        let caller = if caller != "unknown" {
            caller
        } else {
            "admin".to_string()
        };
        audit.record(
            "admin-denied",
            &route_template(&path),
            &method,
            &caller,
            &presented,
            &format!("status {status}"),
            status,
            meta,
        );
        return resp;
    }

    let kind = if status == 401 {
        "auth-failed"
    } else {
        "denied"
    };
    let tmpl = route_template(&path);
    audit.record(
        kind, &tmpl, &method, &caller, &presented, &reason, status, meta,
    );

    let should_notify = if kind == "denied" {
        should_notify_denied_in(
            &rt.settings_store.actions_snapshot(),
            &path,
            &method,
            cmd.as_deref().unwrap_or(""),
        )
    } else {
        true
    };

    if should_notify {
        if let Some(ref notifier) = rt.notifier {
            if notifier.event_enabled("blocked") {
                let fp = fingerprint(&presented);
                let subject = format!("Relayarr {kind}: {method} {tmpl} ({status})");
                let body = format!(
                    "Denied API call recorded.\nkind: {kind}\nroute: {tmpl}\npath: {path}\n\
                     method: {method}\nstatus: {status}\ncaller: {caller}\nreason: {reason}\n\
                     key-fingerprint: {fp}\n"
                );
                notifier.notify(kind, &subject, &body, false);
            }
        }
    }

    resp
}
