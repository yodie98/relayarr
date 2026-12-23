use super::*;

// ---------------- Status & Setup Check ----------------

pub(super) fn db_counts(rt: &GatewayRuntime) -> Value {
    let mut sonarr_ops = Map::new();
    let mut sonarr_open_ops: Option<i64> = None;
    if let Some(ref scfg) = rt.sonarr {
        if let Ok(con) =
            Connection::open_with_flags(&scfg.state_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        {
            if let Ok(mut stmt) =
                con.prepare("SELECT state, count(*) FROM operations GROUP BY state")
            {
                if let Ok(rows) =
                    stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
                {
                    for (st, cnt) in rows.flatten() {
                        if st == "started" {
                            sonarr_open_ops = Some(cnt);
                        }
                        sonarr_ops.insert(st, json!(cnt));
                    }
                    if sonarr_open_ops.is_none() {
                        sonarr_open_ops = Some(0);
                    }
                }
            }
        }
    }
    let mut radarr_ops = Map::new();
    let mut radarr_open_ops: Option<i64> = None;
    if let Some(ref rcfg) = rt.radarr {
        if let Ok(con) =
            Connection::open_with_flags(&rcfg.state_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        {
            if let Ok(mut stmt) =
                con.prepare("SELECT state, count(*) FROM operations GROUP BY state")
            {
                if let Ok(rows) =
                    stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
                {
                    for (st, cnt) in rows.flatten() {
                        if st == "started" {
                            radarr_open_ops = Some(cnt);
                        }
                        radarr_ops.insert(st, json!(cnt));
                    }
                    if radarr_open_ops.is_none() {
                        radarr_open_ops = Some(0);
                    }
                }
            }
        }
    }
    let mut out = json!({
        "sonarr_ops": Value::Object(sonarr_ops),
        "radarr_ops": Value::Object(radarr_ops),
    });
    if let Some(open) = sonarr_open_ops {
        out["sonarr_open_ops"] = json!(open);
    }
    if let Some(open) = radarr_open_ops {
        out["radarr_open_ops"] = json!(open);
    }
    out
}

pub(super) async fn ep_journal_list(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    if let Err(r) = require_auth(rt, &headers, &method).await {
        return r;
    }
    let now = now_secs();
    let collect = |path: &std::path::Path| -> Vec<Value> {
        let Ok(j) = crate::journal::Journal::open(path) else {
            return Vec::new();
        };
        j.list_started()
            .unwrap_or_default()
            .into_iter()
            .map(|op| {
                json!({
                    "key": op.key,
                    "subject": op.subject,
                    "created": op.created,
                    "age_seconds": (now - op.created).max(0.0).round(),
                })
            })
            .collect()
    };
    let radarr = rt
        .radarr
        .as_ref()
        .map(|c| collect(&c.state_path))
        .unwrap_or_default();
    let sonarr = rt
        .sonarr
        .as_ref()
        .map(|c| collect(&c.state_path))
        .unwrap_or_default();
    Json(json!({ "radarr": radarr, "sonarr": sonarr })).into_response()
}

pub(super) async fn ep_journal_clear(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    method: Method,
    AxumPath((service, key)): AxumPath<(String, String)>,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    let (principal, _) = match require_auth(rt, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let state_path = match service.as_str() {
        "radarr" => rt.radarr.as_ref().map(|c| &c.state_path),
        "sonarr" => rt.sonarr.as_ref().map(|c| &c.state_path),
        _ => return json_err(StatusCode::BAD_REQUEST, "service must be radarr or sonarr"),
    };
    let Some(path) = state_path else {
        return json_err(StatusCode::NOT_FOUND, "service not configured");
    };
    if key.is_empty() || key.len() > 128 || !key.chars().all(|c| c.is_ascii_hexdigit()) {
        return json_err(StatusCode::BAD_REQUEST, "invalid journal key");
    }
    let Ok(j) = crate::journal::Journal::open(path) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "failed to open journal");
    };
    match j.clear_started(&key) {
        Ok(Some(subject)) => {
            if let Some(ref audit) = rt.audit {
                audit.record(
                    "admin-journal",
                    "/admin/api/journal",
                    "DELETE",
                    &principal,
                    "",
                    &format!("cleared stuck {service} journal row {subject} ({key})"),
                    200,
                    AuditMeta::default(),
                );
            }
            Json(json!({ "ok": true, "cleared": true, "subject": subject })).into_response()
        }
        Ok(None) => json_err(StatusCode::NOT_FOUND, "started journal row not found"),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

pub(super) async fn ep_status(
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
    let rules_count = rt.rules_store.all().map(|r| r.len()).unwrap_or(0);
    let activity_7d =
        rt.audit.as_ref().map(|a| a.summary(7)).unwrap_or_else(
            || json!({"days": 7, "total": 0, "upgraded": 0, "kept": 0, "blocked": 0}),
        );
    let counts = db_counts(rt);
    Json(json!({
        "principal": principal,
        "version": VERSION,
        "revision": get_revision(),
        "configured_services": {
            "radarr": active.radarr.is_some(),
            "sonarr": active.sonarr.is_some(),
            "tautulli": rt.tautulli.is_some(),
        },
        "counts": counts,
        "rules_count": rules_count,
        "rules_load_error": rt.rules_store.load_error(),
        "settings_load_error": rt.settings_store.load_error,
        "notifications_configured": rt.notifier.as_ref().is_some_and(|n| n.enabled()),
        "activity_7d": activity_7d,
    }))
    .into_response()
}

pub(super) fn count_started_ops(path: &std::path::Path) -> i64 {
    let Ok(con) = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY) else {
        return 0;
    };
    con.query_row(
        "SELECT count(*) FROM operations WHERE state='started'",
        [],
        |r| r.get::<_, i64>(0),
    )
    .unwrap_or(0)
}

pub(super) fn readiness_issues(rt: &GatewayRuntime) -> Vec<String> {
    let mut issues = Vec::new();
    if let Err(e) = rt.rules_store.all() {
        issues.push(format!("rules: {e}"));
    } else if rt.rules_store.load_error() {
        issues.push("rules: primary rules.json unreadable or corrupt (serving backup)".to_string());
    }
    if rt.settings_store.load_error {
        issues.push(
            "settings: settings.json unreadable or corrupt (running on backup/defaults)"
                .to_string(),
        );
    }
    for (svc, path) in [
        ("radarr", rt.radarr.as_ref().map(|c| &c.state_path)),
        ("sonarr", rt.sonarr.as_ref().map(|c| &c.state_path)),
    ] {
        if let Some(p) = path {
            let stuck = count_started_ops(p);
            if stuck > 0 {
                issues.push(format!(
                    "{svc} journal has {stuck} stuck started operation(s)"
                ));
            }
        }
    }
    issues
}

pub(super) async fn ep_ready(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    if let Err(r) = require_auth(rt, &headers, &method).await {
        return r;
    }
    let issues = readiness_issues(rt);
    let ready = issues.is_empty();
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(json!({ "ready": ready, "issues": issues }))).into_response()
}

pub(super) fn seerr_cfg(rt: &GatewayRuntime) -> (String, String, bool) {
    let snap = rt.settings_store.snapshot();
    let url = snap["seerr"]
        .get("url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .trim_end_matches('/')
        .to_string();
    let key = snap["seerr"]
        .get("api_key")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let configured = !url.is_empty() && !key.is_empty();
    (url, key, configured)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn probe_service(
    prefix: &str,
    status_url: &str,
    key: &str,
    group: &str,
    section: &str,
    query: &[(&str, &str)],
    query_key_name: Option<&str>,
    tautulli_mode: bool,
) -> Vec<Value> {
    let client = match build_service_http_client(status_url, 8.0) {
        Ok(client) => client,
        Err(e) => {
            return vec![json!({
                "name": format!("{prefix} backend online"),
                "ok": false,
                "detail": e,
                "group": group,
                "section": section,
            })];
        }
    };
    let mut out = Vec::new();
    let mut auth_q: Vec<(String, String)> = query
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    let mut req = client.get(status_url);
    if let Some(qkn) = query_key_name {
        auth_q.push((qkn.to_string(), key.to_string()));
    } else if !key.is_empty() {
        req = req.header("X-Api-Key", key);
    }
    if !auth_q.is_empty() {
        req = req.query(&auth_q);
    }
    let online_fut = async {
        client
            .get(status_url)
            .query(query)
            .send()
            .await
            .ok()
            .map(|r| r.status().as_u16())
    };
    let auth_fut = async {
        let mut st_auth: Option<u16> = None;
        let mut ok = false;
        let mut version: Option<String> = None;
        if let Ok(r) = req.send().await {
            let code = r.status().as_u16();
            st_auth = Some(code);
            if code == 200 {
                if let Ok(j) = r.json::<Value>().await {
                    if tautulli_mode {
                        ok = j
                            .get("response")
                            .and_then(|x| x.get("result"))
                            .and_then(|v| v.as_str())
                            == Some("success");
                        if ok {
                            version = j
                                .get("response")
                                .and_then(|x| x.get("data"))
                                .and_then(|x| x.get("tautulli_version"))
                                .and_then(|v| v.as_str())
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string);
                        }
                    } else {
                        ok = true;
                        if matches!(prefix, "radarr" | "sonarr") {
                            version = j
                                .get("version")
                                .and_then(|v| v.as_str())
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string);
                        }
                    }
                }
            }
        }
        (st_auth, ok, version)
    };
    let (st_online, (st_auth, ok, version)) = tokio::join!(online_fut, auth_fut);
    out.push(json!({
        "name": format!("{prefix} backend online"),
        "ok": st_online.is_some(),
        "detail": st_online.map(|s| format!("status {s}")).unwrap_or_else(|| "No response".to_string()),
        "group": group,
        "section": section,
    }));
    let mut entry = json!({
        "name": format!("{prefix} api key"),
        "ok": ok,
        "detail": st_auth.map(|s| format!("status {s}")).unwrap_or_else(|| "status None".to_string()),
        "group": group,
        "section": section,
    });
    if let Some(v) = version {
        entry["version"] = Value::String(v);
    }
    out.push(entry);
    out
}

pub(super) async fn ep_setup_check(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    if let Err(r) = require_auth(rt, &headers, &method).await {
        return r;
    }

    let (s_url, s_key, s_conf) = seerr_cfg(rt);
    let eligible: Vec<&str> = ["radarr", "sonarr", "tautulli"]
        .into_iter()
        .filter(|svc| match *svc {
            "radarr" => rt.radarr.is_some(),
            "sonarr" => rt.sonarr.is_some(),
            "tautulli" => rt.tautulli.is_some(),
            _ => false,
        })
        .collect();

    let radarr_fut = async {
        if let Some(ref r) = rt.radarr {
            probe_service(
                "radarr",
                &format!("{}/system/status", r.upstream_url),
                &r.backend_key,
                "radarr",
                "radarr",
                &[],
                None,
                false,
            )
            .await
        } else {
            vec![json!({
                "name": "radarr configured",
                "ok": false,
                "detail": "Not configured — add URL & API key in Settings",
                "group": "radarr",
                "section": "radarr",
            })]
        }
    };

    let sonarr_fut = async {
        if let Some(ref s) = rt.sonarr {
            probe_service(
                "sonarr",
                &format!("{}/system/status", s.upstream_url),
                &s.backend_key,
                "sonarr",
                "sonarr",
                &[],
                None,
                false,
            )
            .await
        } else {
            vec![json!({
                "name": "sonarr configured",
                "ok": false,
                "detail": "Not configured — add URL & API key in Settings",
                "group": "sonarr",
                "section": "sonarr",
            })]
        }
    };

    let tautulli_fut = async {
        if let Some(ref t) = rt.tautulli {
            probe_service(
                "tautulli",
                &t.upstream_url,
                &t.backend_key,
                "tautulli",
                "tautulli",
                &[("cmd", "get_tautulli_info")],
                Some("apikey"),
                true,
            )
            .await
        } else {
            vec![json!({
                "name": "tautulli optional",
                "ok": true,
                "optional": true,
                "configured": false,
                "detail": "Not configured (optional)",
                "group": "tautulli",
                "section": "tautulli",
            })]
        }
    };

    let seerr_fut = async {
        let mut out: Vec<Value> = Vec::new();
        if s_conf {
            match crate::util::build_outbound_http_client(&s_url, 8.0).await {
                Ok(client) => {
                    let status_fut = async {
                        let r_status = client
                            .get(format!("{s_url}/api/v1/status"))
                            .send()
                            .await
                            .ok();
                        let st_online = r_status.as_ref().map(|r| r.status().as_u16());
                        let seerr_ver = if let Some(r) = r_status {
                            if r.status().as_u16() == 200 {
                                r.json::<Value>().await.ok().and_then(|j| {
                                    j.get("version")
                                        .and_then(|v| v.as_str())
                                        .map(str::trim)
                                        .filter(|s| !s.is_empty())
                                        .map(str::to_string)
                                })
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        (st_online, seerr_ver)
                    };
                    let auth_fut = async {
                        client
                            .get(format!("{s_url}/api/v1/settings/radarr"))
                            .header("x-api-key", &s_key)
                            .send()
                            .await
                            .ok()
                            .map(|r| r.status().as_u16())
                    };
                    let ((st_online, seerr_ver), st_auth) = tokio::join!(status_fut, auth_fut);
                    let mut online_entry = json!({
                        "name": "seerr backend online",
                        "ok": st_online.is_some(),
                        "detail": st_online.map(|s| format!("status {s}")).unwrap_or_else(|| "No response".to_string()),
                        "group": "seerr",
                        "section": "seerr",
                    });
                    if let Some(v) = seerr_ver {
                        online_entry["version"] = Value::String(v);
                    }
                    out.push(online_entry);
                    out.push(json!({
                        "name": "seerr api key",
                        "ok": st_auth == Some(200),
                        "detail": st_auth.map(|s| format!("status {s}")).unwrap_or_else(|| "status None".to_string()),
                        "group": "seerr",
                        "section": "seerr",
                    }));
                    out.extend(
                        seerr_enrollment_checks(
                            rt,
                            &headers,
                            &uri,
                            &s_url,
                            &s_key,
                            st_auth == Some(200),
                            &eligible,
                        )
                        .await,
                    );
                }
                Err(e) => {
                    out.push(json!({
                        "name": "seerr backend online",
                        "ok": false,
                        "detail": e,
                        "group": "seerr",
                        "section": "seerr",
                    }));
                    out.push(json!({
                        "name": "seerr api key",
                        "ok": false,
                        "detail": "Skipped (invalid or forbidden Seerr URL)",
                        "group": "seerr",
                        "section": "seerr",
                    }));
                    for svc in &eligible {
                        out.push(seerr_enrollment_row(svc, false, &e));
                    }
                }
            }
        } else {
            out.push(json!({
                "name": "seerr backend online",
                "ok": false,
                "detail": "Not set up",
                "group": "seerr",
                "section": "seerr",
            }));
            out.push(json!({
                "name": "seerr api key",
                "ok": false,
                "detail": "Not set up",
                "group": "seerr",
                "section": "seerr",
            }));
            for svc in &eligible {
                out.push(seerr_enrollment_row(
                    svc,
                    false,
                    "Set the Seerr URL and API key first",
                ));
            }
        }
        out
    };

    let (radarr_checks, sonarr_checks, tautulli_checks, seerr_checks) =
        tokio::join!(radarr_fut, sonarr_fut, tautulli_fut, seerr_fut);
    let mut checks: Vec<Value> = Vec::new();
    checks.extend(radarr_checks);
    checks.extend(sonarr_checks);
    checks.extend(tautulli_checks);
    checks.extend(seerr_checks);

    match (rt.rules_store.get("radarr"), rt.rules_store.get("sonarr")) {
        (Ok(rr), Ok(sr)) => {
            let v1 = validate_rules(&Value::Array(rr), "radarr", None);
            let v2 = validate_rules(&Value::Array(sr), "sonarr", None);
            match (v1, v2) {
                (Ok(_), Ok(_)) => {
                    let count = rt.rules_store.all().map(|a| a.len()).unwrap_or(0);
                    let rules_err = rt.rules_store.load_error();
                    checks.push(json!({
                        "name": "rules file valid",
                        "ok": !rules_err,
                        "detail": if rules_err {
                            format!("Primary rules.json failed to load; serving backup ({count} rules)")
                        } else {
                            format!("{count} rules")
                        },
                        "group": "gateway",
                        "section": Value::Null,
                    }));
                }
                (Err(e), _) | (_, Err(e)) => {
                    checks.push(json!({
                        "name": "rules file valid",
                        "ok": false,
                        "detail": e.chars().take(120).collect::<String>(),
                        "group": "gateway",
                        "section": Value::Null,
                    }));
                }
            }
        }
        (Err(e), _) | (_, Err(e)) => {
            checks.push(json!({
                "name": "rules file valid",
                "ok": false,
                "detail": e.chars().take(120).collect::<String>(),
                "group": "gateway",
                "section": Value::Null,
            }));
        }
    }

    let recovered = rt.settings_store.load_error;
    checks.push(json!({
        "name": "settings file valid",
        "ok": !recovered,
        "detail": if recovered { "Recovered from backup" } else { "Loaded" },
        "group": "gateway",
        "section": Value::Null,
        "version": VERSION,
    }));

    let mut stuck_total = 0i64;
    for path in [
        rt.radarr.as_ref().map(|c| &c.state_path),
        rt.sonarr.as_ref().map(|c| &c.state_path),
    ]
    .into_iter()
    .flatten()
    {
        stuck_total += count_started_ops(path);
    }
    checks.push(json!({
        "name": "journal clean",
        "ok": stuck_total == 0,
        "detail": if stuck_total == 0 {
            "No stuck started operations".to_string()
        } else {
            format!("{stuck_total} stuck started operation(s) blocking retries")
        },
        "group": "gateway",
        "section": Value::Null,
    }));

    if let Some(ref audit) = rt.audit {
        let total: i64 = audit.counts().values().filter_map(|v| v.as_i64()).sum();
        checks.push(json!({
            "name": "audit log readable",
            "ok": true,
            "detail": format!("{total} events recorded"),
            "group": "gateway",
            "section": Value::Null,
        }));
    }

    if let Some(ref admin_lock) = rt.admin {
        let cfg = admin_lock.read().await;
        if cfg.oidc_enabled() {
            if cfg.oidc_idp_managed_only() {
                checks.push(json!({
                    "name": "oidc access control",
                    "ok": true,
                    "warning": true,
                    "detail": "OIDC access is controlled by the IdP client only; Relayarr has no allowlist.",
                    "group": "gateway",
                    "section": "oidc",
                }));
            } else {
                checks.push(json!({
                    "name": "oidc access control",
                    "ok": true,
                    "detail": "Relayarr allowlist active",
                    "group": "gateway",
                    "section": "oidc",
                }));
            }
        }
    }

    if let Ok(policy) = load_policy(&rt.policy_path) {
        if policy.is_demo {
            checks.push(json!({
                "name": "policy snapshot",
                "ok": true,
                "warning": true,
                "detail": "Loaded policy file is the shipped demo snapshot (example-v1). Mount your own RADARR_POLICY_FILE before relying on the 'In approved snapshot' rule condition.",
                "group": "gateway",
                "section": Value::Null,
            }));
        }
    }

    if !rt.env_managed.is_empty() {
        let summary: Vec<String> = rt
            .env_managed
            .iter()
            .map(|(field, var)| format!("{field} ({var})"))
            .collect();
        checks.push(json!({
            "name": "env-managed settings",
            "ok": true,
            "detail": format!("Managed by environment/files: {}", summary.join(", ")),
            "fields": rt.env_managed,
            "group": "gateway",
            "section": Value::Null,
        }));
    }

    Json(json!({ "checks": checks, "checked_at": now_secs() })).into_response()
}
