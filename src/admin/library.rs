use super::*;

use crate::metadata::movie_lookup_to_metadata;

const MAX_LIBRARY_CHANGES: usize = 2000;
const SEARCH_BATCH_SIZE: usize = 100;

fn service_conn<'a>(
    rt: &'a GatewayRuntime,
    service: &str,
) -> Result<(&'a str, &'a str, Option<&'a str>), Response> {
    match service {
        "radarr" => rt
            .radarr
            .as_ref()
            .map(|r| {
                (
                    r.upstream_url.as_str(),
                    r.backend_key.as_str(),
                    r.upstream_host.as_deref(),
                )
            })
            .ok_or_else(|| {
                json_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Radarr must be configured first",
                )
            }),
        "sonarr" => rt
            .sonarr
            .as_ref()
            .map(|s| (s.upstream_url.as_str(), s.backend_key.as_str(), None))
            .ok_or_else(|| {
                json_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Sonarr must be configured first",
                )
            }),
        _ => Err(json_err(
            StatusCode::BAD_REQUEST,
            "service must be radarr or sonarr",
        )),
    }
}

async fn upstream_get_json(
    client: &reqwest::Client,
    url: &str,
    path: &str,
    api_key: &str,
    upstream_host: Option<&str>,
) -> Result<Value, String> {
    let mut req = client
        .get(format!("{}{}", url.trim_end_matches('/'), path))
        .header("X-Api-Key", api_key);
    if let Some(host) = upstream_host {
        req = req.header("Host", host);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("request failed: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("upstream returned HTTP {}", status.as_u16()));
    }
    resp.json::<Value>()
        .await
        .map_err(|e| format!("invalid JSON from upstream: {e}"))
}

async fn upstream_send_json(
    client: &reqwest::Client,
    method: reqwest::Method,
    url: &str,
    path: &str,
    api_key: &str,
    upstream_host: Option<&str>,
    body: &Value,
) -> Result<Value, String> {
    let mut req = client
        .request(method, format!("{}{}", url.trim_end_matches('/'), path))
        .header("X-Api-Key", api_key)
        .json(body);
    if let Some(host) = upstream_host {
        req = req.header("Host", host);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("request failed: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("upstream returned HTTP {}", status.as_u16()));
    }
    resp.json::<Value>().await.or(Ok(Value::Null))
}

fn id_set(val: Option<&Value>) -> HashSet<i64> {
    val.and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|x| as_strict_i64(Some(x))).collect())
        .unwrap_or_default()
}

fn item_tags(item: &Value) -> Vec<i64> {
    item.get("tags")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|x| as_strict_i64(Some(x))).collect())
        .unwrap_or_default()
}

fn sonarr_monitored_seasons(series: &Value) -> Vec<i64> {
    series
        .get("seasons")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter(|s| s.get("monitored").and_then(|v| v.as_bool()) == Some(true))
                .filter_map(|s| as_strict_i64(s.get("seasonNumber")))
                .collect()
        })
        .unwrap_or_default()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AdjustMode {
    ResetAll,
    OnlyFromBaseline,
    OnlyToBaseline,
}

impl AdjustMode {
    fn parse(raw: &str) -> Result<Self, &'static str> {
        match raw {
            "" | "reset_all" => Ok(Self::ResetAll),
            "only_from_baseline" => Ok(Self::OnlyFromBaseline),
            "only_to_baseline" => Ok(Self::OnlyToBaseline),
            _ => Err("mode must be reset_all, only_from_baseline, or only_to_baseline"),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::ResetAll => "reset_all",
            Self::OnlyFromBaseline => "only_from_baseline",
            Self::OnlyToBaseline => "only_to_baseline",
        }
    }
}

pub(super) async fn ep_library_tags(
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
    let (url, key, host) = match service_conn(rt, service) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let client = match build_service_http_client(url, 8.0) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::BAD_GATEWAY, &e),
    };
    match upstream_get_json(&client, url, "/tag", key, host).await {
        Ok(Value::Array(arr)) => {
            let tags: Vec<Value> = arr
                .into_iter()
                .filter_map(|t| {
                    let id = as_strict_i64(t.get("id"))?;
                    let label = t.get("label")?.as_str()?.to_string();
                    Some(json!({ "id": id, "label": label }))
                })
                .collect();
            Json(json!({ "service": service, "tags": tags })).into_response()
        }
        Ok(_) => Json(json!({ "service": service, "tags": [] })).into_response(),
        Err(e) => json_err(StatusCode::BAD_GATEWAY, &e),
    }
}

pub(super) async fn ep_library_preview(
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
    if body.len() > 1_048_576 {
        return json_err(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
    }
    let Ok(val) = parse_json_strict(&body) else {
        return json_err(StatusCode::BAD_REQUEST, "invalid json");
    };
    let service = val
        .get("service")
        .and_then(|v| v.as_str())
        .unwrap_or("radarr");
    let (url, key, host) = match service_conn(rt, service) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let mode = match AdjustMode::parse(val.get("mode").and_then(|v| v.as_str()).unwrap_or("")) {
        Ok(m) => m,
        Err(msg) => return json_err(StatusCode::BAD_REQUEST, msg),
    };
    let Some(baseline_id) = as_pos_i64(val.get("baseline_profile_id")) else {
        return json_err(
            StatusCode::BAD_REQUEST,
            "baseline_profile_id (positive int) required",
        );
    };

    let exclusions = val.get("exclusions").and_then(|v| v.as_object());
    let skip_unmonitored = exclusions
        .and_then(|e| e.get("skip_unmonitored"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let skip_profile_ids = id_set(exclusions.and_then(|e| e.get("skip_profile_ids")));
    let skip_tag_ids = id_set(exclusions.and_then(|e| e.get("skip_tag_ids")));

    let client = match build_service_http_client(url, 30.0) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::BAD_GATEWAY, &e),
    };

    let profiles_val = match upstream_get_json(&client, url, "/qualityProfile", key, host).await {
        Ok(v) => v,
        Err(e) => return json_err(StatusCode::BAD_GATEWAY, &format!("profiles: {e}")),
    };
    let mut profile_names: HashMap<i64, String> = HashMap::new();
    let mut profile_list: Vec<Value> = Vec::new();
    let mut allowed_ids: HashSet<i64> = HashSet::new();
    if let Value::Array(arr) = profiles_val {
        for p in arr {
            if let (Some(id), Some(name)) = (
                as_strict_i64(p.get("id")),
                p.get("name").and_then(|v| v.as_str()),
            ) {
                allowed_ids.insert(id);
                profile_names.insert(id, name.to_string());
                profile_list.push(json!({ "id": id, "name": name }));
            }
        }
    }
    if !allowed_ids.contains(&baseline_id) {
        return json_err(
            StatusCode::BAD_REQUEST,
            &format!("baseline_profile_id {baseline_id} not found in {service}"),
        );
    }
    let baseline_name = profile_names
        .get(&baseline_id)
        .cloned()
        .unwrap_or_else(|| format!("Profile {baseline_id}"));

    let raw_rules = val.get("rules").cloned().unwrap_or_else(|| json!([]));
    let rules = match validate_rules(&raw_rules, service, Some(&allowed_ids)) {
        Ok(r) => r,
        Err(e) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                &e.chars().take(300).collect::<String>(),
            );
        }
    };

    let policy = match load_policy(&rt.policy_path) {
        Ok(p) => p,
        Err(e) => {
            return json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("failed to load policy: {e}"),
            );
        }
    };

    let need_radarr_credits = service == "radarr"
        && rules.iter().any(|r| {
            r.get("enabled").and_then(|v| v.as_bool()) != Some(false)
                && r.get("conditions")
                    .and_then(|v| v.as_array())
                    .is_some_and(|conds| {
                        conds.iter().any(|c| {
                            matches!(
                                c.get("field").and_then(|v| v.as_str()),
                                Some("cast" | "director")
                            )
                        })
                    })
        });

    let library_path = if service == "sonarr" {
        "/series"
    } else {
        "/movie"
    };
    let library_val = match upstream_get_json(&client, url, library_path, key, host).await {
        Ok(v) => v,
        Err(e) => return json_err(StatusCode::BAD_GATEWAY, &format!("{service} library: {e}")),
    };
    let Value::Array(raw_items) = library_val else {
        return json_err(StatusCode::BAD_GATEWAY, "unexpected library response");
    };

    let mut out_items = Vec::with_capacity(raw_items.len());
    let mut will_change: usize = 0;
    let mut unchanged: usize = 0;
    let mut kept_by_rule: usize = 0;
    let mut excluded: usize = 0;
    let mut by_target: HashMap<i64, usize> = HashMap::new();

    for item in &raw_items {
        let Some(item_id) = as_strict_i64(item.get("id")) else {
            continue;
        };
        let title = item
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or("Untitled")
            .to_string();
        let year = as_strict_i64(item.get("year"));
        let monitored = item
            .get("monitored")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let current_pid = as_strict_i64(item.get("qualityProfileId")).unwrap_or(0);
        let current_pname = profile_names
            .get(&current_pid)
            .cloned()
            .unwrap_or_else(|| format!("Profile {current_pid}"));
        let tags = item_tags(item);

        // Guardrail exclusions first
        if skip_unmonitored && !monitored {
            excluded += 1;
            out_items.push(json!({
                "id": item_id,
                "title": title,
                "year": year,
                "monitored": monitored,
                "current_profile_id": current_pid,
                "current_profile_name": current_pname,
                "target_profile_id": current_pid,
                "target_profile_name": current_pname,
                "status": "excluded",
                "reason": "Unmonitored",
                "matched_rule_name": Value::Null,
                "tag_ids": tags,
            }));
            continue;
        }
        if skip_profile_ids.contains(&current_pid) {
            excluded += 1;
            out_items.push(json!({
                "id": item_id,
                "title": title,
                "year": year,
                "monitored": monitored,
                "current_profile_id": current_pid,
                "current_profile_name": current_pname,
                "target_profile_id": current_pid,
                "target_profile_name": current_pname,
                "status": "excluded",
                "reason": format!("Excluded profile ({current_pname})"),
                "matched_rule_name": Value::Null,
                "tag_ids": tags,
            }));
            continue;
        }
        if !skip_tag_ids.is_empty() && tags.iter().any(|t| skip_tag_ids.contains(t)) {
            excluded += 1;
            out_items.push(json!({
                "id": item_id,
                "title": title,
                "year": year,
                "monitored": monitored,
                "current_profile_id": current_pid,
                "current_profile_name": current_pname,
                "target_profile_id": current_pid,
                "target_profile_name": current_pname,
                "status": "excluded",
                "reason": "Excluded tag",
                "matched_rule_name": Value::Null,
                "tag_ids": tags,
            }));
            continue;
        }

        let ctx = if service == "sonarr" {
            let mon = sonarr_monitored_seasons(item);
            sonarr_context(item, &mon, Some(current_pid))
        } else {
            let mut item_for_meta = item.clone();
            if need_radarr_credits && item_for_meta.get("credits").is_none_or(|v| v.is_null()) {
                let credit_path = format!("/credit?movieId={item_id}");
                if let Ok(creds) = upstream_get_json(&client, url, &credit_path, key, host).await {
                    if creds.is_array() {
                        if let Some(map) = item_for_meta.as_object_mut() {
                            map.insert("credits".to_string(), creds);
                        }
                    }
                }
            }
            let meta = movie_lookup_to_metadata(&item_for_meta);
            radarr_context(&meta, &policy)
        };
        let (hit, _trace) = evaluate(&ctx, &rules, service);

        let (desired_pid, matched_rule_name, is_keep_default, is_exception) = match hit {
            Some(ref r) => {
                let rname = r.get("name").and_then(|v| v.as_str()).map(str::to_string);
                let act = r.get("action");
                let act_type = act
                    .and_then(|a| a.get("type"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("apply_profile");
                if act_type == "keep_default" {
                    (current_pid, rname, true, true)
                } else {
                    let target = act
                        .and_then(|a| as_strict_i64(a.get("profile_id")))
                        .unwrap_or(baseline_id);
                    (target, rname, false, true)
                }
            }
            None => (baseline_id, None, false, false),
        };

        let (target_pid, status, reason) = match mode {
            AdjustMode::ResetAll => {
                if is_keep_default {
                    (
                        current_pid,
                        "kept_by_rule",
                        format!(
                            "Kept current profile ({})",
                            matched_rule_name.as_deref().unwrap_or("rule")
                        ),
                    )
                } else if desired_pid == current_pid {
                    if is_exception {
                        (
                            current_pid,
                            "kept_by_rule",
                            format!(
                                "Matches exception ({})",
                                matched_rule_name.as_deref().unwrap_or("rule")
                            ),
                        )
                    } else {
                        (current_pid, "unchanged", "Already on baseline".to_string())
                    }
                } else if is_exception {
                    (
                        desired_pid,
                        "change",
                        format!(
                            "Exception: {}",
                            matched_rule_name.as_deref().unwrap_or("rule")
                        ),
                    )
                } else {
                    (desired_pid, "change", "Reset to baseline".to_string())
                }
            }
            AdjustMode::OnlyFromBaseline => {
                if current_pid != baseline_id {
                    (
                        current_pid,
                        "excluded",
                        "Not on baseline profile".to_string(),
                    )
                } else if is_keep_default {
                    (
                        current_pid,
                        "kept_by_rule",
                        format!(
                            "Kept baseline ({})",
                            matched_rule_name.as_deref().unwrap_or("rule")
                        ),
                    )
                } else if is_exception && desired_pid != current_pid {
                    (
                        desired_pid,
                        "change",
                        format!(
                            "Exception: {}",
                            matched_rule_name.as_deref().unwrap_or("rule")
                        ),
                    )
                } else {
                    (current_pid, "unchanged", "Stays on baseline".to_string())
                }
            }
            AdjustMode::OnlyToBaseline => {
                if current_pid == baseline_id {
                    (current_pid, "unchanged", "Already on baseline".to_string())
                } else if is_exception {
                    (
                        current_pid,
                        "kept_by_rule",
                        format!(
                            "Protected by exception ({})",
                            matched_rule_name.as_deref().unwrap_or("rule")
                        ),
                    )
                } else {
                    (baseline_id, "change", "Reset to baseline".to_string())
                }
            }
        };

        match status {
            "change" => {
                will_change += 1;
                *by_target.entry(target_pid).or_insert(0) += 1;
            }
            "kept_by_rule" => kept_by_rule += 1,
            "excluded" => excluded += 1,
            _ => unchanged += 1,
        }

        let target_pname = profile_names
            .get(&target_pid)
            .cloned()
            .unwrap_or_else(|| format!("Profile {target_pid}"));

        out_items.push(json!({
            "id": item_id,
            "title": title,
            "year": year,
            "monitored": monitored,
            "current_profile_id": current_pid,
            "current_profile_name": current_pname,
            "target_profile_id": target_pid,
            "target_profile_name": target_pname,
            "status": status,
            "reason": reason,
            "matched_rule_name": matched_rule_name,
            "tag_ids": tags,
        }));
    }

    out_items.sort_by(|a, b| {
        let rank = |v: &Value| match v.get("status").and_then(|s| s.as_str()) {
            Some("change") => 0,
            Some("kept_by_rule") => 1,
            Some("unchanged") => 2,
            _ => 3,
        };
        rank(a).cmp(&rank(b)).then_with(|| {
            let ta = a.get("title").and_then(|s| s.as_str()).unwrap_or("");
            let tb = b.get("title").and_then(|s| s.as_str()).unwrap_or("");
            ta.to_ascii_lowercase().cmp(&tb.to_ascii_lowercase())
        })
    });

    let mut by_target_list: Vec<Value> = by_target
        .into_iter()
        .map(|(pid, count)| {
            json!({
                "profile_id": pid,
                "profile_name": profile_names.get(&pid).cloned().unwrap_or_else(|| format!("Profile {pid}")),
                "count": count,
            })
        })
        .collect();
    by_target_list.sort_by(|a, b| {
        b.get("count")
            .and_then(|v| v.as_u64())
            .cmp(&a.get("count").and_then(|v| v.as_u64()))
    });

    Json(json!({
        "service": service,
        "mode": mode.as_str(),
        "baseline_profile_id": baseline_id,
        "baseline_profile_name": baseline_name,
        "profiles": profile_list,
        "summary": {
            "total": out_items.len(),
            "will_change": will_change,
            "kept_by_rule": kept_by_rule,
            "unchanged": unchanged,
            "excluded": excluded,
            "by_target": by_target_list,
        },
        "items": out_items,
    }))
    .into_response()
}

pub(super) async fn ep_library_apply(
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
    if body.len() > 1_048_576 {
        return json_err(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
    }
    let Ok(val) = parse_json_strict(&body) else {
        return json_err(StatusCode::BAD_REQUEST, "invalid json");
    };
    let service = val
        .get("service")
        .and_then(|v| v.as_str())
        .unwrap_or("radarr");
    let (url, key, host) = match service_conn(rt, service) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let trigger_search = val
        .get("trigger_search")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let Some(changes) = val.get("changes").and_then(|v| v.as_array()) else {
        return json_err(StatusCode::BAD_REQUEST, "changes list required");
    };
    if changes.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "no changes to apply");
    }
    if changes.len() > MAX_LIBRARY_CHANGES {
        return json_err(
            StatusCode::BAD_REQUEST,
            &format!("too many changes (max {MAX_LIBRARY_CHANGES})"),
        );
    }

    let allowed = match allowed_profiles(rt, service).await {
        Ok(Some(set)) => set,
        Ok(None) => {
            return json_err(
                StatusCode::SERVICE_UNAVAILABLE,
                &format!("{service} profiles unavailable"),
            );
        }
        Err(e) => return json_err(StatusCode::BAD_GATEWAY, &e),
    };

    let mut plan: Vec<(i64, i64, i64)> = Vec::with_capacity(changes.len());
    for entry in changes {
        let Some(id) = as_pos_i64(entry.get("id")) else {
            return json_err(StatusCode::BAD_REQUEST, "each change requires positive id");
        };
        let Some(expected) = as_pos_i64(entry.get("expected_profile_id")) else {
            return json_err(
                StatusCode::BAD_REQUEST,
                "each change requires positive expected_profile_id",
            );
        };
        let Some(target) = as_pos_i64(entry.get("target_profile_id")) else {
            return json_err(
                StatusCode::BAD_REQUEST,
                "each change requires positive target_profile_id",
            );
        };
        if !allowed.contains(&target) {
            return json_err(
                StatusCode::BAD_REQUEST,
                &format!("target_profile_id {target} not found in {service}"),
            );
        }
        plan.push((id, expected, target));
    }

    let client = match build_service_http_client(url, 30.0) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::BAD_GATEWAY, &e),
    };

    let item_prefix = if service == "sonarr" {
        "/series"
    } else {
        "/movie"
    };

    let mut applied_ids: Vec<i64> = Vec::new();
    let mut skipped: usize = 0;
    let mut failed: usize = 0;
    let mut results: Vec<Value> = Vec::with_capacity(plan.len());

    for (id, expected, target) in plan {
        let path = format!("{item_prefix}/{id}");
        let mut obj = match upstream_get_json(&client, url, &path, key, host).await {
            Ok(v) => v,
            Err(e) => {
                failed += 1;
                results.push(json!({ "id": id, "status": "failed", "error": e }));
                continue;
            }
        };
        let title = obj
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let current = as_strict_i64(obj.get("qualityProfileId")).unwrap_or(0);
        if current == target {
            skipped += 1;
            results.push(json!({
                "id": id,
                "title": title,
                "status": "skipped",
                "reason": "already on target profile",
            }));
            continue;
        }
        if current != expected {
            skipped += 1;
            results.push(json!({
                "id": id,
                "title": title,
                "status": "skipped",
                "reason": format!("profile changed concurrently (expected {expected}, found {current})"),
            }));
            continue;
        }
        // Only modify qualityProfileId; never touch rootFolderPath or other fields.
        if let Some(map) = obj.as_object_mut() {
            map.insert("qualityProfileId".to_string(), Value::from(target));
        } else {
            failed += 1;
            results.push(json!({ "id": id, "title": title, "status": "failed", "error": "unexpected item payload" }));
            continue;
        }
        match upstream_send_json(&client, reqwest::Method::PUT, url, &path, key, host, &obj).await {
            Ok(_) => {
                applied_ids.push(id);
                results.push(json!({
                    "id": id,
                    "title": title,
                    "status": "applied",
                    "from_profile_id": current,
                    "to_profile_id": target,
                }));
            }
            Err(e) => {
                failed += 1;
                results.push(json!({ "id": id, "title": title, "status": "failed", "error": e }));
            }
        }
    }

    let mut searched: usize = 0;
    let mut search_errors: usize = 0;
    if trigger_search && !applied_ids.is_empty() {
        if service == "radarr" {
            for chunk in applied_ids.chunks(SEARCH_BATCH_SIZE) {
                let body = json!({ "name": "MoviesSearch", "movieIds": chunk });
                match upstream_send_json(
                    &client,
                    reqwest::Method::POST,
                    url,
                    "/command",
                    key,
                    host,
                    &body,
                )
                .await
                {
                    Ok(_) => searched += chunk.len(),
                    Err(_) => search_errors += chunk.len(),
                }
            }
        } else {
            for sid in &applied_ids {
                let body = json!({ "name": "SeriesSearch", "seriesId": sid });
                match upstream_send_json(
                    &client,
                    reqwest::Method::POST,
                    url,
                    "/command",
                    key,
                    host,
                    &body,
                )
                .await
                {
                    Ok(_) => searched += 1,
                    Err(_) => search_errors += 1,
                }
            }
        }
    }

    if let Some(ref audit) = rt.audit {
        audit.record(
            "admin-library",
            "/admin/api/library/apply",
            "POST",
            &principal,
            "",
            &format!(
                "{service} library adjustment: applied={}, skipped={}, failed={}, searched={}",
                applied_ids.len(),
                skipped,
                failed,
                searched
            ),
            200,
            AuditMeta::default(),
        );
    }

    Json(json!({
        "ok": true,
        "service": service,
        "applied": applied_ids.len(),
        "skipped": skipped,
        "failed": failed,
        "searched": searched,
        "search_errors": search_errors,
        "results": results,
    }))
    .into_response()
}
