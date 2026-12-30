use super::*;

// ---------------- Rules CRUD + Preview ----------------

pub(super) async fn ep_rules_list(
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
    let (mut rules, load_error_detail) = match rt.rules_store.all() {
        Ok(r) => (r, None),
        Err(e) => (Vec::new(), Some(e)),
    };
    if let Some(svc) = params.get("service").filter(|s| !s.is_empty()) {
        rules.retain(|r| r.get("service").and_then(|v| v.as_str()) == Some(svc.as_str()));
    }
    let stats = rt
        .audit
        .as_ref()
        .map(|a| a.rule_stats())
        .unwrap_or_else(|| json!({}));
    Json(json!({
        "rules": rules,
        "stats": stats,
        "load_error": rt.rules_store.load_error(),
        "load_error_detail": load_error_detail,
    }))
    .into_response()
}

pub(super) async fn ep_rules_put(
    State(state): State<Arc<GatewayState>>,
    Query(params): Query<HashMap<String, String>>,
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
    let service = params.get("service").map(String::as_str).unwrap_or("");
    if !matches!(service, "radarr" | "sonarr") {
        return json_err(StatusCode::BAD_REQUEST, "service must be radarr or sonarr");
    }
    let Ok(val) = serde_json::from_slice::<Value>(&body) else {
        return json_err(StatusCode::BAD_REQUEST, "invalid json");
    };
    let raw_rules = val.get("rules").unwrap_or(&Value::Null);
    let needs_profile = raw_rules
        .as_array()
        .is_some_and(|arr| arr.iter().any(rule_needs_profile));
    let allowed = match allowed_profiles(rt, service).await {
        Ok(a) => a,
        Err(e) if needs_profile => return json_err(StatusCode::SERVICE_UNAVAILABLE, &e),
        Err(_) => None,
    };
    let mut rules = match validate_rules(raw_rules, service, allowed.as_ref()) {
        Ok(r) => r,
        Err(e) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                &e.chars().take(300).collect::<String>(),
            );
        }
    };
    for r in &mut rules {
        if r.get("id")
            .and_then(|v| v.as_str())
            .is_none_or(|s| s.is_empty())
        {
            let id: String = Uuid::new_v4()
                .simple()
                .to_string()
                .chars()
                .take(12)
                .collect();
            r["id"] = Value::String(id);
        }
    }
    let all = match rt.rules_store.all() {
        Ok(a) => a,
        Err(e) => return json_err(StatusCode::SERVICE_UNAVAILABLE, &e),
    };
    let mut others: Vec<Value> = all
        .into_iter()
        .filter(|r| r.get("service").and_then(|v| v.as_str()) != Some(service))
        .collect();
    let count = rules.len();
    others.extend(rules);
    if let Err(e) = rt.rules_store.save(&others) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }
    if let Some(ref audit) = rt.audit {
        audit.record(
            "admin-rules",
            "/admin/api/rules",
            "PUT",
            &principal,
            "",
            &format!("{service} rules saved ({count})"),
            200,
            AuditMeta::default(),
        );
    }
    let updated = rt.rules_store.get(service).unwrap_or_default();
    Json(json!({ "ok": true, "rules": updated })).into_response()
}

pub(super) async fn ep_rules_create(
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
    let Ok(val) = serde_json::from_slice::<Value>(&body) else {
        return json_err(StatusCode::BAD_REQUEST, "invalid json");
    };
    let service = val.get("service").and_then(|v| v.as_str()).unwrap_or("");
    let allowed = match allowed_profiles(rt, service).await {
        Ok(a) => a,
        Err(e) if rule_needs_profile(&val) => return json_err(StatusCode::SERVICE_UNAVAILABLE, &e),
        Err(_) => None,
    };
    let mut rule = match validate_rule(&val, service, allowed.as_ref()) {
        Ok(r) => r,
        Err(e) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                &e.chars().take(300).collect::<String>(),
            );
        }
    };
    let id: String = Uuid::new_v4()
        .simple()
        .to_string()
        .chars()
        .take(12)
        .collect();
    rule["id"] = Value::String(id);
    let mut svc_rules = match rt.rules_store.get(service) {
        Ok(r) => r,
        Err(e) => return json_err(StatusCode::SERVICE_UNAVAILABLE, &e),
    };
    svc_rules.push(rule.clone());
    let validated = match validate_rules(&Value::Array(svc_rules), service, allowed.as_ref()) {
        Ok(v) => v,
        Err(e) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                &e.chars().take(300).collect::<String>(),
            );
        }
    };
    let all = match rt.rules_store.all() {
        Ok(a) => a,
        Err(e) => return json_err(StatusCode::SERVICE_UNAVAILABLE, &e),
    };
    let mut others: Vec<Value> = all
        .into_iter()
        .filter(|r| r.get("service").and_then(|v| v.as_str()) != Some(service))
        .collect();
    let count = validated.len();
    others.extend(validated);
    if let Err(e) = rt.rules_store.save(&others) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }
    if let Some(ref audit) = rt.audit {
        audit.record(
            "admin-rules",
            "/admin/api/rules",
            "PUT",
            &principal,
            "",
            &format!("{service} rules saved ({count})"),
            200,
            AuditMeta::default(),
        );
    }
    (
        StatusCode::CREATED,
        Json(json!({ "ok": true, "rule": rule })),
    )
        .into_response()
}

pub(super) async fn ep_rules_update(
    State(state): State<Arc<GatewayState>>,
    AxumPath(rule_id): AxumPath<String>,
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
    let all = match rt.rules_store.all() {
        Ok(a) => a,
        Err(e) => return json_err(StatusCode::SERVICE_UNAVAILABLE, &e),
    };
    let Some(existing) = all
        .iter()
        .find(|r| r.get("id").and_then(|v| v.as_str()) == Some(&rule_id))
    else {
        return json_err(StatusCode::NOT_FOUND, "rule not found");
    };
    let service = existing
        .get("service")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let Ok(mut val) = serde_json::from_slice::<Value>(&body) else {
        return json_err(StatusCode::BAD_REQUEST, "invalid json");
    };
    if let Some(obj) = val.as_object_mut() {
        obj.entry("service")
            .or_insert_with(|| Value::String(service.clone()));
    }
    if val.get("service").and_then(|v| v.as_str()) != Some(service.as_str()) {
        return json_err(
            StatusCode::BAD_REQUEST,
            "service cannot be changed; delete and recreate the rule",
        );
    }
    let allowed = match allowed_profiles(rt, &service).await {
        Ok(a) => a,
        Err(e) if rule_needs_profile(&val) => return json_err(StatusCode::SERVICE_UNAVAILABLE, &e),
        Err(_) => None,
    };
    let mut updated = match validate_rule(&val, &service, allowed.as_ref()) {
        Ok(r) => r,
        Err(e) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                &e.chars().take(300).collect::<String>(),
            );
        }
    };
    updated["id"] = Value::String(rule_id.clone());
    let next_svc: Vec<Value> = all
        .iter()
        .filter(|r| r.get("service").and_then(|v| v.as_str()) == Some(service.as_str()))
        .map(|r| {
            if r.get("id").and_then(|v| v.as_str()) == Some(&rule_id) {
                updated.clone()
            } else {
                r.clone()
            }
        })
        .collect();
    if let Err(e) = validate_rules(&Value::Array(next_svc), &service, None) {
        return json_err(
            StatusCode::BAD_REQUEST,
            &e.chars().take(300).collect::<String>(),
        );
    }
    let next_all: Vec<Value> = all
        .into_iter()
        .map(|r| {
            if r.get("id").and_then(|v| v.as_str()) == Some(&rule_id) {
                updated.clone()
            } else {
                r
            }
        })
        .collect();
    if let Err(e) = rt.rules_store.save(&next_all) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }
    if let Some(ref audit) = rt.audit {
        audit.record(
            "admin-rules",
            "/admin/api/rules",
            "PUT",
            &principal,
            "",
            &format!("rule {rule_id} updated"),
            200,
            AuditMeta::default(),
        );
    }
    Json(json!({ "ok": true, "rule": updated })).into_response()
}

pub(super) async fn ep_rules_delete(
    State(state): State<Arc<GatewayState>>,
    AxumPath(rule_id): AxumPath<String>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    let (principal, _) = match require_auth(rt, &headers, &method).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let all = match rt.rules_store.all() {
        Ok(a) => a,
        Err(e) => return json_err(StatusCode::SERVICE_UNAVAILABLE, &e),
    };
    let before = all.len();
    let kept: Vec<Value> = all
        .into_iter()
        .filter(|r| r.get("id").and_then(|v| v.as_str()) != Some(&rule_id))
        .collect();
    if kept.len() == before {
        return json_err(StatusCode::NOT_FOUND, "rule not found");
    }
    if let Err(e) = rt.rules_store.save(&kept) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }
    if let Some(ref audit) = rt.audit {
        audit.record(
            "admin-rules",
            "/admin/api/rules",
            "DELETE",
            &principal,
            "",
            &format!("rule {rule_id} deleted"),
            200,
            AuditMeta::default(),
        );
    }
    Json(json!({ "ok": true })).into_response()
}

pub(super) async fn ep_rules_preview(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    _method: Method,
    body: Bytes,
) -> Response {
    let active = state.current();
    let rt = &active.runtime;
    if let Err(r) = require_auth_allow_read_post(rt, &headers).await {
        return r;
    }
    let Ok(val) = serde_json::from_slice::<Value>(&body) else {
        return json_err(StatusCode::BAD_REQUEST, "json body required");
    };
    let service = val
        .get("service")
        .and_then(|v| v.as_str())
        .unwrap_or("radarr");
    let rules: Vec<Value> = if let Some(draft) = val.get("draft_rule").filter(|v| !v.is_null()) {
        let mut d = draft.clone();
        if let Some(obj) = d.as_object_mut() {
            obj.insert("enabled".into(), Value::Bool(true));
        }
        let allowed = allowed_profiles(rt, service).await.ok().flatten();
        match validate_rule(&d, service, allowed.as_ref()) {
            Ok(vr) => vec![vr],
            Err(e) => {
                return json_err(
                    StatusCode::BAD_REQUEST,
                    &e.chars().take(300).collect::<String>(),
                );
            }
        }
    } else {
        rt.rules_store.get(service).unwrap_or_default()
    };

    let final_for = |hit: &Option<Value>| -> Value {
        let Some(h) = hit else {
            return json!({
                "profile_id": Value::Null,
                "note": "No rule matched — the profile Seerr submitted (or the title's existing profile) will be kept",
            });
        };
        let act = &h["action"];
        if act.get("type").and_then(|v| v.as_str()) == Some("keep_default") {
            let name = h.get("name").and_then(|v| v.as_str()).unwrap_or("");
            return json!({
                "type": "keep_default",
                "profile_id": Value::Null,
                "root_folder": act.get("root_folder").cloned().unwrap_or(Value::Null),
                "note": format!("Matched exclusion rule “{name}” — submitted/existing profile kept (lower rules skipped)"),
            });
        }
        act.clone()
    };

    if service == "radarr" {
        let Some(tmdb_id) = as_pos_i64(val.get("tmdb_id")) else {
            return json_err(StatusCode::BAD_REQUEST, "tmdb_id (positive int) required");
        };
        let Some(ref rcfg) = rt.radarr else {
            return json_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "Radarr must be configured first",
            );
        };
        let (s_url, s_key, s_conf) = seerr_cfg(rt);
        let classifier = MetadataClassifier {
            policy_path: rt.policy_path.clone(),
            upstream_url: rcfg.upstream_url.clone(),
            backend_key: rcfg.backend_key.clone(),
            upstream_host: rcfg.upstream_host.clone(),
            timeout_secs: 8.0,
            rules_store: None,
            seerr: if s_conf { Some((s_url, s_key)) } else { None },
        };
        let metadata = match classifier.fetch_metadata_enriched(tmdb_id).await {
            Ok(m) => m,
            Err(_) => return json_err(StatusCode::BAD_GATEWAY, "metadata fetch failed: HTTPError"),
        };
        let Ok(policy) = load_policy(&rt.policy_path) else {
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, "policy load failed");
        };
        let ctx = radarr_context(&metadata, &policy);
        let (hit, trace) = evaluate(&ctx, &rules, "radarr");
        let mut ctx_subset = Map::new();
        for k in [
            "year",
            "imdb_id",
            "rating",
            "votes",
            "imdb_rating",
            "imdb_votes",
            "trakt_rating",
            "trakt_votes",
            "metacritic",
            "rotten_tomatoes",
            "runtime",
            "popularity",
            "original_language",
            "genre",
            "studio",
            "studio_id",
            "collection_id",
            "director",
            "cast",
            "in_approved_snapshot",
            "adult",
            "release_age_days",
            "is_current_year",
        ] {
            ctx_subset.insert(k.to_string(), ctx.get(k).cloned().unwrap_or(Value::Null));
        }
        return Json(json!({
            "service": service,
            "tmdb_id": tmdb_id,
            "title": metadata.get("title"),
            "context": Value::Object(ctx_subset),
            "rules_trace": trace,
            "final_profile": final_for(&hit),
            "rule_applied": hit.as_ref().and_then(|h| h.get("name")),
        }))
        .into_response();
    }

    if service == "sonarr" {
        let Some(tvdb_id) = as_pos_i64(val.get("tvdb_id")) else {
            return json_err(StatusCode::BAD_REQUEST, "tvdb_id (positive int) required");
        };
        let Some(ref scfg) = rt.sonarr else {
            return json_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "Sonarr must be configured first",
            );
        };
        let client = match build_service_http_client(&scfg.upstream_url, 10.0) {
            Ok(client) => client,
            Err(_) => return json_err(StatusCode::BAD_GATEWAY, "lookup failed: HTTPError"),
        };
        let resp = match client
            .get(format!("{}/series/lookup", scfg.upstream_url))
            .header("X-Api-Key", &scfg.backend_key)
            .query(&[("term", format!("tvdb:{tvdb_id}"))])
            .send()
            .await
        {
            Ok(r) => r,
            Err(_) => return json_err(StatusCode::BAD_GATEWAY, "lookup failed: HTTPError"),
        };
        let st = resp.status().as_u16();
        if st != 200 {
            return json_err(StatusCode::BAD_GATEWAY, &format!("lookup status {st}"));
        }
        let Ok(Value::Array(rows)) = resp.json::<Value>().await else {
            return json_err(StatusCode::BAD_GATEWAY, "lookup failed: ValueError");
        };
        let Some(lookup) = rows
            .into_iter()
            .find(|x| as_strict_i64(x.get("tvdbId")) == Some(tvdb_id))
        else {
            return json_err(StatusCode::NOT_FOUND, "series not found in lookup");
        };
        let req_pid = as_strict_i64(val.get("requested_profile_id"));
        let ctx = sonarr_context(&lookup, &[], req_pid);
        let (hit, trace) = evaluate(&ctx, &rules, "sonarr");
        let mut ctx_subset = Map::new();
        for k in [
            "year",
            "tvmaze_id",
            "tvrage_id",
            "imdb_id",
            "tmdb_id",
            "rating",
            "votes",
            "imdb_rating",
            "imdb_votes",
            "genre",
            "network",
            "seasons_count",
            "monitored_seasons_count",
            "requested_profile_id",
            "is_current_year",
        ] {
            ctx_subset.insert(k.to_string(), ctx.get(k).cloned().unwrap_or(Value::Null));
        }
        return Json(json!({
            "service": service,
            "tvdb_id": tvdb_id,
            "title": lookup.get("title"),
            "context": Value::Object(ctx_subset),
            "rules_trace": trace,
            "final_profile": final_for(&hit),
            "rule_applied": hit.as_ref().and_then(|h| h.get("name")),
            "note": "Preview context comes from Sonarr lookup; monitored seasons come from the add request at apply time.",
        }))
        .into_response();
    }

    json_err(StatusCode::BAD_REQUEST, "service must be radarr or sonarr")
}
