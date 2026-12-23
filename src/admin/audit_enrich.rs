use std::sync::atomic::Ordering;

use crate::audit::AuditEnrichPatch;

use super::*;

const ENRICH_MAX_CONCURRENCY: usize = 8;

// ---------------- Audit & 4-stage enrichment ----------------

pub(super) async fn fetch_arr_item(
    active: &ActiveGateway,
    service: &str,
    item_id: i64,
    shared_client: Option<&reqwest::Client>,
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
    let owned_client;
    let client = match shared_client {
        Some(c) => c,
        None => {
            owned_client = build_service_http_client(base_url, 5.0).ok()?;
            &owned_client
        }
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
    shared_client: Option<&reqwest::Client>,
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
    let owned_client;
    let client = match shared_client {
        Some(c) => c,
        None => {
            let Ok(c) = build_service_http_client(&base, 5.0) else {
                return (None, None);
            };
            owned_client = c;
            &owned_client
        }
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
    shared_client: Option<&reqwest::Client>,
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
    let owned_client;
    let client = match shared_client {
        Some(c) => c,
        None => match build_service_http_client(base_url, 5.0) {
            Ok(c) => {
                owned_client = c;
                &owned_client
            }
            Err(_) => return HashMap::new(),
        },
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
    shared_client: Option<&reqwest::Client>,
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
    let owned_client;
    let client = match shared_client {
        Some(c) => c,
        None => {
            owned_client = build_service_http_client(base_url, 5.0).ok()?;
            &owned_client
        }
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

pub(super) async fn enrich_audit_events(active: &Arc<ActiveGateway>, events: &mut [Value]) {
    let relevant = events.iter().any(|e| {
        let caller = e.get("caller").and_then(|v| v.as_str()).unwrap_or("");
        let route = e.get("route").and_then(|v| v.as_str()).unwrap_or("");
        let reason = e.get("reason").and_then(|v| v.as_str()).unwrap_or("");
        matches!(caller, "radarr" | "sonarr") || extract_arr_target(route, reason).2.is_some()
    });
    if !relevant {
        return;
    }

    let before_snap: Vec<Value> = events.to_vec();
    let radarr_client = active
        .runtime
        .radarr
        .as_ref()
        .and_then(|r| build_service_http_client(&r.upstream_url, 5.0).ok())
        .map(Arc::new);
    let sonarr_client = active
        .runtime
        .sonarr
        .as_ref()
        .and_then(|s| build_service_http_client(&s.upstream_url, 5.0).ok())
        .map(Arc::new);
    let sem = Arc::new(tokio::sync::Semaphore::new(ENRICH_MAX_CONCURRENCY));

    // Stage 1: Arr internal item IDs (parallelized)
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
        let mut set = tokio::task::JoinSet::new();
        for (s, i) in unique {
            let act = Arc::clone(active);
            let permit_sem = Arc::clone(&sem);
            let c = if s == "sonarr" {
                sonarr_client.clone()
            } else {
                radarr_client.clone()
            };
            set.spawn(async move {
                let _p = permit_sem.acquire().await.ok();
                let info = fetch_arr_item(&act, &s, i, c.as_deref()).await;
                (s, i, info)
            });
        }
        let mut fetched = HashMap::new();
        while let Some(res) = set.join_next().await {
            if let Ok((s, i, Some(info))) = res {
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

    // Stage 2: Seerr requests (60s TTL with stale-while-revalidate; skipped if all rows already have requested_by)
    let mut seerr_profile_ids: HashMap<usize, i64> = HashMap::new();
    let (s_url, s_key, s_conf) = seerr_cfg(&active.runtime);
    let needs_seerr = s_conf
        && events.iter().any(|e| {
            let caller = e.get("caller").and_then(|v| v.as_str()).unwrap_or("");
            matches!(caller, "radarr" | "sonarr")
                && e.get("requested_by")
                    .and_then(|v| v.as_str())
                    .is_none_or(|s| s.is_empty())
        });
    if needs_seerr {
        let now = now_secs();
        let (cached_rows, needs_bg_refresh) = {
            let guard = active.caches.seerr_requests.lock().unwrap();
            if guard.1 == s_url && guard.0 > 0.0 {
                let stale = now - guard.0 > 60.0;
                (Some(guard.2.clone()), stale)
            } else {
                (None, false)
            }
        };
        if needs_bg_refresh
            && active
                .caches
                .seerr_refreshing
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            let bg_caches = Arc::clone(&active.caches);
            let bg_url = s_url.clone();
            let bg_key = s_key.clone();
            tokio::spawn(async move {
                let client = SeerrAdminClient::new(&bg_url, &bg_key, 10.0);
                if let Ok(fresh) = client.list_requests(100).await {
                    let mut guard = bg_caches.seerr_requests.lock().unwrap();
                    *guard = (now_secs(), bg_url, fresh);
                }
                bg_caches.seerr_refreshing.store(false, Ordering::Release);
            });
        }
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

    // Attach seerr_url for rows that already have persisted requested_by / seerr_request_id
    if s_conf {
        for e in events.iter_mut() {
            if let Some(obj) = e.as_object_mut() {
                let has_seerr = obj.contains_key("seerr_request_id")
                    || obj
                        .get("requested_by")
                        .and_then(|v| v.as_str())
                        .is_some_and(|s| !s.is_empty());
                if has_seerr && !obj.contains_key("seerr_url") {
                    obj.insert(
                        "seerr_url".into(),
                        Value::String(format!("{s_url}/requests")),
                    );
                }
            }
        }
    }

    // Stage 3: TMDB title/poster backfill (parallelized; skips rows that already have title + poster_url)
    let mut needed: HashSet<(String, i64)> = HashSet::new();
    for e in events.iter() {
        let has_title = e
            .get("title")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty());
        let has_poster = e
            .get("poster_url")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty());
        if has_title && has_poster {
            continue;
        }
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
        let mut set = tokio::task::JoinSet::new();
        for (mt, tid) in needed {
            let act = Arc::clone(active);
            let permit_sem = Arc::clone(&sem);
            let c = if mt == "tv" {
                sonarr_client.clone()
            } else {
                radarr_client.clone()
            };
            set.spawn(async move {
                let _p = permit_sem.acquire().await.ok();
                let res = fetch_lookup_details(&act, &mt, tid, c.as_deref()).await;
                (mt, tid, res)
            });
        }
        let mut details = HashMap::new();
        while let Some(res) = set.join_next().await {
            if let Ok((mt, tid, pair)) = res {
                details.insert((mt, tid), pair);
            }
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

    // Stage 4: Profile name resolution for legacy/non-upgraded rows (parallelized)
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
        let mut pset = tokio::task::JoinSet::new();
        for s in profile_svcs {
            let act = Arc::clone(active);
            let c = if s == "sonarr" {
                sonarr_client.clone()
            } else {
                radarr_client.clone()
            };
            pset.spawn(async move {
                let map = fetch_profile_names(&act, &s, c.as_deref()).await;
                (s, map)
            });
        }
        let mut eset = tokio::task::JoinSet::new();
        let unique_ext: HashSet<(String, i64)> = ext_lookups.values().cloned().collect();
        for (s, eid) in unique_ext {
            let act = Arc::clone(active);
            let permit_sem = Arc::clone(&sem);
            let c = if s == "sonarr" {
                sonarr_client.clone()
            } else {
                radarr_client.clone()
            };
            eset.spawn(async move {
                let _p = permit_sem.acquire().await.ok();
                let pid = fetch_arr_ext_profile_id(&act, &s, eid, c.as_deref()).await;
                (s, eid, pid)
            });
        }
        let mut pmaps: HashMap<String, HashMap<i64, String>> = HashMap::new();
        while let Some(res) = pset.join_next().await {
            if let Ok((s, map)) = res {
                pmaps.insert(s, map);
            }
        }
        let mut ext_map: HashMap<(String, i64), Option<i64>> = HashMap::new();
        while let Some(res) = eset.join_next().await {
            if let Ok((s, eid, pid)) = res {
                ext_map.insert((s, eid), pid);
            }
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

    // Persist newly enriched fields back to audit.db asynchronously so future reads avoid upstream calls.
    if let Some(ref audit) = active.runtime.audit {
        for (before, after) in before_snap.iter().zip(events.iter()) {
            let Some(id) = after.get("id").and_then(|v| v.as_i64()) else {
                continue;
            };
            let changed_str = |k: &str| -> Option<String> {
                let nv = after
                    .get(k)
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())?;
                if before.get(k).and_then(|v| v.as_str()) != Some(nv) {
                    Some(nv.to_string())
                } else {
                    None
                }
            };
            let changed_i64 = |k: &str| -> Option<i64> {
                let nv = after.get(k).and_then(|v| v.as_i64())?;
                if before.get(k).and_then(|v| v.as_i64()) != Some(nv) {
                    Some(nv)
                } else {
                    None
                }
            };
            let changed_seasons = {
                let new_s: Vec<i64> = after
                    .get("seasons")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|x| x.as_i64()).collect())
                    .unwrap_or_default();
                let old_empty = before
                    .get("seasons")
                    .and_then(|v| v.as_array())
                    .is_none_or(|a| a.is_empty());
                if old_empty && !new_s.is_empty() {
                    Some(new_s)
                } else {
                    None
                }
            };
            let patch = AuditEnrichPatch {
                id,
                title: changed_str("title"),
                tmdb_id: changed_i64("tmdb_id"),
                tvdb_id: changed_i64("tvdb_id"),
                seasons: changed_seasons,
                profile_submitted: changed_str("profile_submitted"),
                profile_applied: changed_str("profile_applied"),
                poster_url: changed_str("poster_url"),
                year: changed_i64("year"),
                requested_by: changed_str("requested_by"),
                seerr_request_id: changed_i64("seerr_request_id"),
                seerr_user_url: changed_str("seerr_user_url"),
                arr_id: changed_i64("arr_id"),
            };
            if patch.title.is_some()
                || patch.tmdb_id.is_some()
                || patch.tvdb_id.is_some()
                || patch.seasons.is_some()
                || patch.profile_submitted.is_some()
                || patch.profile_applied.is_some()
                || patch.poster_url.is_some()
                || patch.year.is_some()
                || patch.requested_by.is_some()
                || patch.seerr_request_id.is_some()
                || patch.seerr_user_url.is_some()
                || patch.arr_id.is_some()
            {
                audit.update_enrichment(patch);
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
