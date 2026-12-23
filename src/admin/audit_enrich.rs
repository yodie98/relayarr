use super::*;

// ---------------- Audit & 4-stage enrichment ----------------

pub(super) async fn fetch_arr_item(
    active: &ActiveGateway,
    service: &str,
    item_id: i64,
) -> Option<Value> {
    let key = (service.to_string(), item_id);
    {
        let guard = active.caches.arr_items.lock().unwrap();
        if let Some((at, info)) = guard.get(&key) {
            if now_secs() - at < 600.0 {
                return Some(info.clone());
            }
        }
    }
    let (base_url, api_key, ep) = match service {
        "radarr" => {
            let r = active.runtime.radarr.as_ref()?;
            (r.upstream_url.as_str(), r.backend_key.as_str(), "movie")
        }
        "sonarr" => {
            let s = active.runtime.sonarr.as_ref()?;
            (s.upstream_url.as_str(), s.backend_key.as_str(), "series")
        }
        _ => return None,
    };
    let client = match build_service_http_client(base_url, 5.0) {
        Ok(client) => client,
        Err(_) => return None,
    };
    let r = client
        .get(format!("{base_url}/{ep}/{item_id}"))
        .header("X-Api-Key", api_key)
        .send()
        .await
        .ok()?;
    if r.status().as_u16() != 200 {
        return None;
    }
    let data: Value = r.json().await.ok()?;
    let obj = data.as_object()?;
    let poster = obj
        .get("images")
        .and_then(|v| v.as_array())
        .and_then(|imgs| {
            imgs.iter().find_map(|img| {
                if img.get("coverType").and_then(|v| v.as_str()) == Some("poster") {
                    let u = img.get("remoteUrl").and_then(|v| v.as_str())?;
                    if u.starts_with("http://") || u.starts_with("https://") {
                        return Some(u.to_string());
                    }
                }
                None
            })
        });
    let info = json!({
        "title": obj.get("title").and_then(|v| v.as_str()).unwrap_or(""),
        "year": as_strict_i64(obj.get("year")),
        "tmdb_id": as_strict_i64(obj.get("tmdbId")),
        "tvdb_id": as_strict_i64(obj.get("tvdbId")),
        "poster_url": poster,
        "arr_id": item_id,
    });
    let mut guard = active.caches.arr_items.lock().unwrap();
    if guard.len() >= 500 {
        if let Some(first) = guard.keys().next().cloned() {
            guard.remove(&first);
        }
    }
    guard.insert(key, (now_secs(), info.clone()));
    Some(info)
}

pub(super) fn poster_from_arr(obj: &Value) -> Option<String> {
    if let Some(u) = obj.get("remotePoster").and_then(|v| v.as_str()) {
        if u.starts_with("http://") || u.starts_with("https://") {
            return Some(u.to_string());
        }
    }
    obj.get("images")
        .and_then(|v| v.as_array())
        .and_then(|imgs| {
            imgs.iter().find_map(|img| {
                if img.get("coverType").and_then(|v| v.as_str()) != Some("poster") {
                    return None;
                }
                let u = img.get("remoteUrl").and_then(|v| v.as_str())?;
                if u.starts_with("http://") || u.starts_with("https://") {
                    Some(u.to_string())
                } else {
                    None
                }
            })
        })
}

/// Title and poster for an audit row, from Radarr or Sonarr lookup.
pub(super) async fn fetch_lookup_details(
    active: &ActiveGateway,
    media_type: &str,
    tmdb_id: i64,
) -> (Option<String>, Option<String>) {
    let key = (media_type.to_string(), tmdb_id);
    {
        let guard = active.caches.tmdb_details.lock().unwrap();
        if let Some(res) = guard.get(&key) {
            return res.clone();
        }
    }
    if tmdb_id <= 0 {
        return (None, None);
    }
    let (base, api_key, host) = if media_type == "tv" {
        match active.runtime.sonarr.as_ref() {
            Some(s) => (s.upstream_url.clone(), s.backend_key.clone(), None),
            None => return (None, None),
        }
    } else {
        match active.runtime.radarr.as_ref() {
            Some(r) => (
                r.upstream_url.clone(),
                r.backend_key.clone(),
                r.upstream_host.clone(),
            ),
            None => return (None, None),
        }
    };
    let route = if media_type == "tv" {
        "series/lookup"
    } else {
        "movie/lookup"
    };
    let Ok(client) = build_service_http_client(&base, 5.0) else {
        return (None, None);
    };
    let mut req = client
        .get(format!("{}/{route}", base.trim_end_matches('/')))
        .header("X-Api-Key", &api_key)
        .query(&[("term", format!("tmdb:{tmdb_id}"))]);
    if let Some(ref h) = host {
        req = req.header("Host", h);
    }
    let mut result = (None, None);
    let mut cacheable = false;
    if let Ok(r) = req.send().await {
        let code = r.status().as_u16();
        if code == 200 {
            if let Ok(Value::Array(rows)) = r.json::<Value>().await {
                if let Some(row) = rows
                    .iter()
                    .find(|row| as_strict_i64(row.get("tmdbId")) == Some(tmdb_id))
                {
                    let title = row
                        .get("title")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    result = (title, poster_from_arr(row));
                }
                cacheable = true;
            }
        } else if code == 404 {
            cacheable = true;
        }
    }
    if cacheable {
        let mut guard = active.caches.tmdb_details.lock().unwrap();
        if guard.len() >= 1000 {
            if let Some(first) = guard.keys().next().cloned() {
                guard.remove(&first);
            }
        }
        guard.insert(key, result.clone());
    }
    result
}

pub(super) async fn fetch_profile_names(
    active: &ActiveGateway,
    service: &str,
) -> HashMap<i64, String> {
    let now = now_secs();
    {
        let guard = active.caches.profile_names.lock().unwrap();
        if let Some((at, map)) = guard.get(service) {
            if now - at < 300.0 {
                return map.clone();
            }
        }
    }
    let (base_url, api_key) = match service {
        "radarr" => match active.runtime.radarr.as_ref() {
            Some(r) => (r.upstream_url.as_str(), r.backend_key.as_str()),
            None => return HashMap::new(),
        },
        "sonarr" => match active.runtime.sonarr.as_ref() {
            Some(s) => (s.upstream_url.as_str(), s.backend_key.as_str()),
            None => return HashMap::new(),
        },
        _ => return HashMap::new(),
    };
    let client = match build_service_http_client(base_url, 5.0) {
        Ok(client) => client,
        Err(_) => return HashMap::new(),
    };
    if let Ok(r) = client
        .get(format!("{base_url}/qualityProfile"))
        .header("X-Api-Key", api_key)
        .send()
        .await
    {
        if r.status().as_u16() == 200 {
            if let Ok(Value::Array(arr)) = r.json::<Value>().await {
                let pmap: HashMap<i64, String> = arr
                    .iter()
                    .filter_map(|p| {
                        let id = as_strict_i64(p.get("id"))?;
                        let name = p
                            .get("name")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())?;
                        Some((id, name.to_string()))
                    })
                    .collect();
                let mut guard = active.caches.profile_names.lock().unwrap();
                guard.insert(service.to_string(), (now, pmap.clone()));
                return pmap;
            }
        }
    }
    HashMap::new()
}

pub(super) async fn fetch_arr_ext_profile_id(
    active: &ActiveGateway,
    service: &str,
    ext_id: i64,
) -> Option<i64> {
    let key = (service.to_string(), ext_id);
    let now = now_secs();
    {
        let guard = active.caches.arr_ext_profiles.lock().unwrap();
        if let Some((at, pid)) = guard.get(&key) {
            if now - at < 300.0 {
                return *pid;
            }
        }
    }
    let (base_url, api_key, ep, qk) = match service {
        "radarr" => {
            let r = active.runtime.radarr.as_ref()?;
            (
                r.upstream_url.as_str(),
                r.backend_key.as_str(),
                "movie",
                "tmdbId",
            )
        }
        "sonarr" => {
            let s = active.runtime.sonarr.as_ref()?;
            (
                s.upstream_url.as_str(),
                s.backend_key.as_str(),
                "series",
                "tvdbId",
            )
        }
        _ => return None,
    };
    let client = match build_service_http_client(base_url, 5.0) {
        Ok(client) => client,
        Err(_) => return None,
    };
    let mut pid = None;
    if let Ok(r) = client
        .get(format!("{base_url}/{ep}"))
        .query(&[(qk, ext_id.to_string())])
        .header("X-Api-Key", api_key)
        .send()
        .await
    {
        if r.status().as_u16() == 200 {
            if let Ok(Value::Array(rows)) = r.json::<Value>().await {
                if let Some(first) = rows.first() {
                    pid = as_pos_i64(first.get("qualityProfileId"));
                }
            }
        }
    }
    let mut guard = active.caches.arr_ext_profiles.lock().unwrap();
    if guard.len() >= 500 {
        if let Some(first) = guard.keys().next().cloned() {
            guard.remove(&first);
        }
    }
    guard.insert(key, (now, pid));
    pid
}

pub(super) async fn enrich_audit_events(active: &ActiveGateway, events: &mut [Value]) {
    let relevant = events.iter().any(|e| {
        let caller = e.get("caller").and_then(|v| v.as_str()).unwrap_or("");
        let route = e.get("route").and_then(|v| v.as_str()).unwrap_or("");
        let reason = e.get("reason").and_then(|v| v.as_str()).unwrap_or("");
        matches!(caller, "radarr" | "sonarr") || extract_arr_target(route, reason).2.is_some()
    });
    if !relevant {
        return;
    }

    // Stage 1: Arr internal item IDs
    let mut arr_targets: Vec<(usize, String, i64)> = Vec::new();
    for (idx, e) in events.iter().enumerate() {
        if e.get("tmdb_id").and_then(|v| v.as_i64()).is_some()
            && e.get("title")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.is_empty())
        {
            continue;
        }
        let route = e.get("route").and_then(|v| v.as_str()).unwrap_or("");
        let reason = e.get("reason").and_then(|v| v.as_str()).unwrap_or("");
        let (svc_hint, _, item_id) = extract_arr_target(route, reason);
        if let Some(iid) = item_id {
            let caller = e.get("caller").and_then(|v| v.as_str()).unwrap_or("");
            let svc = if matches!(caller, "radarr" | "sonarr") {
                Some(caller)
            } else {
                svc_hint
            };
            if let Some(s) = svc {
                arr_targets.push((idx, s.to_string(), iid));
            }
        }
    }
    if !arr_targets.is_empty() {
        let unique: HashSet<(String, i64)> = arr_targets
            .iter()
            .map(|(_, s, i)| (s.clone(), *i))
            .collect();
        let mut fetched = HashMap::new();
        for (s, i) in unique {
            if let Some(info) = fetch_arr_item(active, &s, i).await {
                fetched.insert((s, i), info);
            }
        }
        for (idx, s, i) in arr_targets {
            if let Some(info) = fetched.get(&(s, i)) {
                if let Some(obj) = events[idx].as_object_mut() {
                    if let Some(t) = info
                        .get("title")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                    {
                        if obj
                            .get("title")
                            .and_then(|v| v.as_str())
                            .is_none_or(|s| s.is_empty())
                        {
                            obj.insert("title".into(), Value::String(t.to_string()));
                        }
                    }
                    if let Some(y) = info.get("year").filter(|v| !v.is_null()) {
                        if !obj.contains_key("year") {
                            obj.insert("year".into(), y.clone());
                        }
                    }
                    if let Some(tid) = info.get("tmdb_id").filter(|v| !v.is_null()) {
                        if obj.get("tmdb_id").is_none_or(|v| v.is_null()) {
                            obj.insert("tmdb_id".into(), tid.clone());
                        }
                    }
                    if let Some(tvid) = info.get("tvdb_id").filter(|v| !v.is_null()) {
                        if obj.get("tvdb_id").is_none_or(|v| v.is_null()) {
                            obj.insert("tvdb_id".into(), tvid.clone());
                        }
                    }
                    if let Some(p) = info.get("poster_url").filter(|v| !v.is_null()) {
                        if !obj.contains_key("poster_url") {
                            obj.insert("poster_url".into(), p.clone());
                        }
                    }
                    obj.insert("arr_id".into(), json!(i));
                }
            }
        }
    }

    // Stage 2: Seerr requests (60s cache)
    let mut seerr_profile_ids: HashMap<usize, i64> = HashMap::new();
    let (s_url, s_key, s_conf) = seerr_cfg(&active.runtime);
    if s_conf {
        let now = now_secs();
        let cached_rows = {
            let guard = active.caches.seerr_requests.lock().unwrap();
            if guard.1 == s_url && now - guard.0 <= 60.0 {
                Some(guard.2.clone())
            } else {
                None
            }
        };
        let rows = match cached_rows {
            Some(r) => r,
            None => {
                let client = SeerrAdminClient::new(&s_url, &s_key, 10.0);
                let fresh = client.list_requests(100).await.unwrap_or_default();
                let mut guard = active.caches.seerr_requests.lock().unwrap();
                *guard = (now, s_url.clone(), fresh.clone());
                fresh
            }
        };
        if !rows.is_empty() {
            for (idx, e) in events.iter_mut().enumerate() {
                if let Some(req) = match_seerr_request(e, &rows) {
                    if let Some(obj) = e.as_object_mut() {
                        let by = req.get("requestedBy").and_then(|v| v.as_object());
                        let disp = by
                            .and_then(|b| b.get("displayName"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        obj.insert("requested_by".into(), Value::String(disp.to_string()));
                        if let Some(rid) = req.get("id") {
                            obj.insert("seerr_request_id".into(), rid.clone());
                        }
                        obj.insert(
                            "seerr_url".into(),
                            Value::String(format!("{s_url}/requests")),
                        );
                        if let Some(uid) = by.and_then(|b| as_strict_i64(b.get("id"))) {
                            obj.insert(
                                "seerr_user_url".into(),
                                Value::String(format!("{s_url}/users/{uid}")),
                            );
                        }
                        if let Some(pid) = as_pos_i64(req.get("profileId")) {
                            seerr_profile_ids.insert(idx, pid);
                        }
                        if let Some(media) = req.get("media").and_then(|v| v.as_object()) {
                            if obj.get("tmdb_id").is_none_or(|v| v.is_null()) {
                                if let Some(tid) = as_strict_i64(media.get("tmdbId")) {
                                    obj.insert("tmdb_id".into(), json!(tid));
                                }
                            }
                            if obj.get("tvdb_id").is_none_or(|v| v.is_null()) {
                                if let Some(tvid) = as_strict_i64(media.get("tvdbId")) {
                                    obj.insert("tvdb_id".into(), json!(tvid));
                                }
                            }
                        }
                        let empty_seasons = obj
                            .get("seasons")
                            .and_then(|v| v.as_array())
                            .is_none_or(|a| a.is_empty());
                        if empty_seasons {
                            if let Some(Value::Array(req_seasons)) = req.get("seasons") {
                                let mut nums: Vec<i64> = req_seasons
                                    .iter()
                                    .filter_map(|s| as_strict_i64(s.get("seasonNumber")))
                                    .collect();
                                nums.sort_unstable();
                                nums.dedup();
                                obj.insert("seasons".into(), json!(nums));
                            }
                        }
                    }
                }
            }
        }
    }

    // Stage 3: TMDB title/poster backfill
    let mut needed: HashSet<(String, i64)> = HashSet::new();
    for e in events.iter() {
        let Some(tid) = e.get("tmdb_id").and_then(|v| v.as_i64()) else {
            continue;
        };
        let caller = e.get("caller").and_then(|v| v.as_str()).unwrap_or("");
        let route = e.get("route").and_then(|v| v.as_str()).unwrap_or("");
        let reason = e.get("reason").and_then(|v| v.as_str()).unwrap_or("");
        let svc = if matches!(caller, "radarr" | "sonarr") {
            Some(caller)
        } else {
            extract_arr_target(route, reason).0
        };
        if let Some(s) = svc {
            needed.insert((
                (if s == "sonarr" { "tv" } else { "movie" }).to_string(),
                tid,
            ));
        }
    }
    if !needed.is_empty() {
        let mut details = HashMap::new();
        for (mt, tid) in needed {
            let res = fetch_lookup_details(active, &mt, tid).await;
            details.insert((mt, tid), res);
        }
        for e in events.iter_mut() {
            let Some(tid) = e.get("tmdb_id").and_then(|v| v.as_i64()) else {
                continue;
            };
            let caller = e
                .get("caller")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let route = e
                .get("route")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let reason = e
                .get("reason")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let svc = if matches!(caller.as_str(), "radarr" | "sonarr") {
                Some(caller.as_str())
            } else {
                extract_arr_target(&route, &reason).0
            };
            if let Some(s) = svc {
                let mt = if s == "sonarr" { "tv" } else { "movie" };
                if let Some((title, poster)) = details.get(&(mt.to_string(), tid)) {
                    if let Some(obj) = e.as_object_mut() {
                        if let Some(t) = title {
                            if obj
                                .get("title")
                                .and_then(|v| v.as_str())
                                .is_none_or(|s| s.is_empty())
                            {
                                obj.insert("title".into(), Value::String(t.clone()));
                            }
                        }
                        if let Some(p) = poster {
                            obj.insert("poster_url".into(), Value::String(p.clone()));
                        }
                    }
                }
            }
        }
    }

    // Stage 4: Profile name resolution for legacy/non-upgraded rows
    let mut profile_svcs: HashSet<String> = HashSet::new();
    let mut ext_lookups: HashMap<usize, (String, i64)> = HashMap::new();
    for (idx, e) in events.iter().enumerate() {
        if e.get("kind").and_then(|v| v.as_str()) != Some("success") {
            continue;
        }
        let svc = e.get("caller").and_then(|v| v.as_str()).unwrap_or("");
        if !matches!(svc, "radarr" | "sonarr") {
            continue;
        }
        let pa = e
            .get("profile_applied")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !pa.is_empty() && !pa.starts_with('#') {
            continue;
        }
        profile_svcs.insert(svc.to_string());
        if pa.is_empty() && !seerr_profile_ids.contains_key(&idx) {
            let ext_id = if svc == "radarr" {
                as_pos_i64(e.get("tmdb_id"))
            } else {
                as_pos_i64(e.get("tvdb_id"))
            };
            if let Some(eid) = ext_id {
                ext_lookups.insert(idx, (svc.to_string(), eid));
            }
        }
    }
    if !profile_svcs.is_empty() {
        let mut pmaps: HashMap<String, HashMap<i64, String>> = HashMap::new();
        for s in profile_svcs {
            pmaps.insert(s.clone(), fetch_profile_names(active, &s).await);
        }
        let mut ext_map: HashMap<(String, i64), Option<i64>> = HashMap::new();
        let unique_ext: HashSet<(String, i64)> = ext_lookups.values().cloned().collect();
        for (s, eid) in unique_ext {
            let pid = fetch_arr_ext_profile_id(active, &s, eid).await;
            ext_map.insert((s, eid), pid);
        }
        for (idx, e) in events.iter_mut().enumerate() {
            if e.get("kind").and_then(|v| v.as_str()) != Some("success") {
                continue;
            }
            let svc = e
                .get("caller")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let Some(pmap) = pmaps.get(&svc) else {
                continue;
            };
            let pa = e
                .get("profile_applied")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let pid = if let Some(rest) = pa.strip_prefix('#') {
                rest.parse::<i64>().ok()
            } else if pa.is_empty() {
                seerr_profile_ids.get(&idx).copied().or_else(|| {
                    ext_lookups
                        .get(&idx)
                        .and_then(|k| ext_map.get(k).copied().flatten())
                })
            } else {
                None
            };
            if let Some(id) = pid {
                if let Some(name) = pmap.get(&id) {
                    if let Some(obj) = e.as_object_mut() {
                        obj.insert("profile_applied".into(), Value::String(name.clone()));
                        let ps = obj
                            .get("profile_submitted")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        if ps.is_empty() || ps.starts_with('#') {
                            obj.insert("profile_submitted".into(), Value::String(name.clone()));
                        }
                    }
                }
            }
        }
    }
}

pub(super) async fn ep_audit(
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
    let Some(ref audit) = rt.audit else {
        return Json(json!({ "events": [], "total": 0, "limit": 100, "offset": 0 }))
            .into_response();
    };
    let limit = params
        .get("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(100)
        .clamp(1, 500);
    let offset = match params.get("offset") {
        None => 0,
        Some(raw) => match raw.parse::<u64>() {
            Ok(n) if n <= MAX_AUDIT_OFFSET as u64 => n as usize,
            _ => {
                return json_err(
                    StatusCode::BAD_REQUEST,
                    "offset must be an integer from 0 to 1000000",
                );
            }
        },
    };
    let upgraded = params.get("upgraded").and_then(|s| match s.as_str() {
        "1" | "true" => Some(true),
        "0" | "false" => Some(false),
        _ => None,
    });
    let q = AuditQuery {
        kind: params.get("kind").filter(|s| !s.is_empty()).cloned(),
        limit,
        method: params.get("method").filter(|s| !s.is_empty()).cloned(),
        caller: params.get("caller").filter(|s| !s.is_empty()).cloned(),
        q: params.get("q").filter(|s| !s.is_empty()).cloned(),
        since: params.get("since").and_then(|s| s.parse().ok()),
        until: params.get("until").and_then(|s| s.parse().ok()),
        upgraded,
        offset,
    };
    let total = audit.count_filtered(&q);
    let mut events = audit.query(&q);
    enrich_audit_events(&active, &mut events).await;
    Json(json!({
        "events": events,
        "counts": Value::Object(audit.counts()),
        "total": total,
        "limit": limit,
        "offset": offset,
    }))
    .into_response()
}
