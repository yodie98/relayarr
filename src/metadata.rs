//! Radarr movie lookup for rule evaluation, with optional best-effort
//! enrichment from Seerr (credits, production companies, collection, adult).

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use reqwest::Client;
use serde_json::{Map, Value, json};

use crate::policy::{Decision, load_policy};
use crate::rules::{RulesStore, evaluate, radarr_context};
use crate::seerr_admin::SeerrAdminClient;
use crate::util::build_service_http_client;

/// Build a hardened HTTP client (no env proxy, no redirects).
pub fn build_http_client(timeout_secs: f64) -> Client {
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs_f64(timeout_secs.max(1.0)))
        .build()
        .expect("reqwest client build")
}

fn date_prefix(row: &Value) -> String {
    for key in [
        "inCinemas",
        "digitalRelease",
        "physicalRelease",
        "releaseDate",
    ] {
        if let Some(s) = row.get(key).and_then(|v| v.as_str()) {
            let s = s.trim();
            if s.len() >= 10 && s.as_bytes()[4] == b'-' {
                return s[..10].to_string();
            }
        }
    }
    String::new()
}

fn language_name(row: &Value) -> Value {
    match row.get("originalLanguage") {
        Some(Value::String(s)) if !s.is_empty() => Value::String(s.clone()),
        Some(Value::Object(obj)) => obj
            .get("name")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| Value::String(s.to_string()))
            .unwrap_or(Value::Null),
        _ => Value::Null,
    }
}

fn genre_objects(row: &Value) -> Value {
    let Some(arr) = row.get("genres").and_then(|v| v.as_array()) else {
        return json!([]);
    };
    Value::Array(
        arr.iter()
            .filter_map(|g| {
                if let Some(s) = g.as_str().filter(|s| !s.is_empty()) {
                    Some(json!({ "name": s }))
                } else if g.get("name").and_then(|v| v.as_str()).is_some() {
                    Some(g.clone())
                } else {
                    None
                }
            })
            .collect(),
    )
}

fn companies(row: &Value) -> Value {
    if let Some(arr) = row.get("production_companies").and_then(|v| v.as_array()) {
        return Value::Array(arr.clone());
    }
    match row
        .get("studio")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        Some(name) => json!([{ "name": name }]),
        None => json!([]),
    }
}

fn collection(row: &Value) -> Value {
    let Some(c) = row.get("collection").filter(|v| v.is_object()) else {
        return Value::Null;
    };
    let id = c
        .get("tmdbId")
        .or_else(|| c.get("id"))
        .cloned()
        .unwrap_or(Value::Null);
    if id.is_null() {
        Value::Null
    } else {
        json!({ "id": id })
    }
}

fn split_credits(row: &Value) -> (Value, Value) {
    match row.get("credits") {
        Some(Value::Object(obj)) => (
            obj.get("crew").cloned().unwrap_or_else(|| json!([])),
            obj.get("cast").cloned().unwrap_or_else(|| json!([])),
        ),
        Some(Value::Array(arr)) => {
            let mut crew = Vec::new();
            let mut cast = Vec::new();
            for credit in arr {
                let name = credit
                    .get("personName")
                    .or_else(|| credit.get("name"))
                    .cloned()
                    .unwrap_or(Value::Null);
                let job = credit.get("job").cloned().unwrap_or(Value::Null);
                if credit.get("type").and_then(|v| v.as_str()) == Some("cast") {
                    cast.push(json!({ "name": name }));
                } else {
                    crew.push(json!({ "name": name, "job": job }));
                }
            }
            (Value::Array(crew), Value::Array(cast))
        }
        _ => (json!([]), json!([])),
    }
}

fn rating_field(row: &Value, source: &str, field: &str) -> Value {
    let value = row
        .get("ratings")
        .and_then(|r| r.get(source))
        .and_then(|r| r.get(field))
        .cloned()
        .unwrap_or(Value::Null);
    let n = value.as_f64().or_else(|| value.as_i64().map(|i| i as f64));
    if n.is_some_and(|n| n > 0.0) {
        value
    } else {
        Value::Null
    }
}

/// Turn a Radarr `/movie/lookup` row into the object the rule context reads.
pub fn movie_lookup_to_metadata(row: &Value) -> Value {
    let (crew, cast) = split_credits(row);
    json!({
        "id": row.get("tmdbId").cloned().unwrap_or(Value::Null),
        "imdb_id": row.get("imdbId").cloned().unwrap_or(Value::Null),
        "title": row.get("title").cloned().unwrap_or(Value::Null),
        "year": row.get("year").cloned().unwrap_or(Value::Null),
        "release_date": date_prefix(row),
        "vote_average": rating_field(row, "tmdb", "value"),
        "vote_count": rating_field(row, "tmdb", "votes"),
        "imdb_rating": rating_field(row, "imdb", "value"),
        "imdb_votes": rating_field(row, "imdb", "votes"),
        "trakt_rating": rating_field(row, "trakt", "value"),
        "trakt_votes": rating_field(row, "trakt", "votes"),
        "metacritic": rating_field(row, "metacritic", "value"),
        "rotten_tomatoes": rating_field(row, "rottenTomatoes", "value"),
        "runtime": row.get("runtime").cloned().unwrap_or(Value::Null),
        "popularity": row.get("popularity").cloned().unwrap_or(Value::Null),
        "genres": genre_objects(row),
        "original_language": language_name(row),
        "production_companies": companies(row),
        "belongs_to_collection": collection(row),
        "credits": { "crew": crew, "cast": cast },
        "adult": row.get("adult").and_then(|v| v.as_bool()) == Some(true),
    })
}

/// Merge TMDB-derived fields from Seerr's `GET /api/v1/movie/{tmdbId}` into a
/// normalized Radarr metadata object when Radarr's `/movie/lookup` omits them.
pub fn merge_seerr_movie_metadata(meta: &mut Value, seerr_movie: &Value) {
    let Some(obj) = meta.as_object_mut() else {
        return;
    };

    // Credits (cast & crew/directors)
    if let Some(scredits) = seerr_movie.get("credits").and_then(|v| v.as_object()) {
        let cur_credits = obj
            .entry("credits".to_string())
            .or_insert_with(|| json!({ "crew": [], "cast": [] }));
        if let Some(cobj) = cur_credits.as_object_mut() {
            let crew_empty = cobj
                .get("crew")
                .and_then(|v| v.as_array())
                .is_none_or(|a| a.is_empty());
            if crew_empty {
                if let Some(screw) = scredits.get("crew").and_then(|v| v.as_array()) {
                    cobj.insert("crew".to_string(), Value::Array(screw.clone()));
                }
            }
            let cast_empty = cobj
                .get("cast")
                .and_then(|v| v.as_array())
                .is_none_or(|a| a.is_empty());
            if cast_empty {
                if let Some(scast) = scredits.get("cast").and_then(|v| v.as_array()) {
                    cobj.insert("cast".to_string(), Value::Array(scast.clone()));
                }
            }
        }
    }

    // Production companies (provides both all studio names and TMDB studio_id values)
    if let Some(scompanies) = seerr_movie
        .get("productionCompanies")
        .and_then(|v| v.as_array())
        .filter(|a| !a.is_empty())
    {
        let existing = obj
            .get("production_companies")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let has_ids = existing.iter().any(|c| c.get("id").is_some());
        if !has_ids {
            let mut merged: Vec<Value> = Vec::with_capacity(scompanies.len() + existing.len());
            let mut seen_names: HashSet<String> = HashSet::new();
            for c in scompanies {
                if let Some(name) = c
                    .get("name")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    seen_names.insert(name.to_lowercase());
                }
                let mut item = Map::new();
                if let Some(id) = c.get("id").filter(|v| !v.is_null()) {
                    item.insert("id".to_string(), id.clone());
                }
                if let Some(name) = c.get("name").filter(|v| !v.is_null()) {
                    item.insert("name".to_string(), name.clone());
                }
                if !item.is_empty() {
                    merged.push(Value::Object(item));
                }
            }
            for c in existing {
                let keep = c
                    .get("name")
                    .and_then(|v| v.as_str())
                    .is_some_and(|n| !seen_names.contains(&n.to_lowercase()));
                if keep {
                    merged.push(c);
                }
            }
            obj.insert("production_companies".to_string(), Value::Array(merged));
        }
    }

    // Collection ID fallback
    if obj.get("belongs_to_collection").is_none_or(|v| v.is_null()) {
        if let Some(cid) = seerr_movie
            .get("collection")
            .and_then(|c| c.get("id"))
            .filter(|v| !v.is_null())
        {
            obj.insert("belongs_to_collection".to_string(), json!({ "id": cid }));
        }
    }

    // Adult flag fallback
    if obj.get("adult").and_then(|v| v.as_bool()) != Some(true)
        && seerr_movie.get("adult").and_then(|v| v.as_bool()) == Some(true)
    {
        obj.insert("adult".to_string(), Value::Bool(true));
    }
}

/// True when any enabled rule inspects fields that Radarr `/movie/lookup` omits
/// and Seerr's `/api/v1/movie/{tmdbId}` supplies.
pub fn rules_need_seerr_enrichment(rules: &[Value]) -> bool {
    rules.iter().any(|r| {
        if r.get("enabled").and_then(|v| v.as_bool()) == Some(false) {
            return false;
        }
        r.get("conditions")
            .and_then(|v| v.as_array())
            .is_some_and(|conds| {
                conds.iter().any(|c| {
                    matches!(
                        c.get("field").and_then(|v| v.as_str()),
                        Some(
                            "cast"
                                | "director"
                                | "studio"
                                | "studio_id"
                                | "collection_id"
                                | "adult"
                        )
                    )
                })
            })
    })
}

fn metadata_missing_seerr_fields(meta: &Value) -> bool {
    let cast_empty = meta
        .get("credits")
        .and_then(|c| c.get("cast"))
        .and_then(|v| v.as_array())
        .is_none_or(|a| a.is_empty());
    let crew_empty = meta
        .get("credits")
        .and_then(|c| c.get("crew"))
        .and_then(|v| v.as_array())
        .is_none_or(|a| a.is_empty());
    let no_company_ids = meta
        .get("production_companies")
        .and_then(|v| v.as_array())
        .is_none_or(|a| !a.iter().any(|c| c.get("id").is_some()));
    (cast_empty && crew_empty) || no_company_ids
}

#[derive(Clone)]
pub struct MetadataClassifier {
    pub policy_path: PathBuf,
    pub upstream_url: String,
    pub backend_key: String,
    pub upstream_host: Option<String>,
    pub timeout_secs: f64,
    pub rules_store: Option<Arc<RulesStore>>,
    pub seerr: Option<(String, String)>,
}

impl MetadataClassifier {
    pub async fn fetch_metadata(&self, tmdb_id: i64) -> Result<Value, String> {
        self.fetch_metadata_with_client(tmdb_id, None).await
    }

    pub async fn fetch_metadata_enriched(&self, tmdb_id: i64) -> Result<Value, String> {
        let mut metadata = self.fetch_metadata_with_client(tmdb_id, None).await?;
        self.enrich_from_seerr_best_effort(tmdb_id, &mut metadata)
            .await;
        Ok(metadata)
    }

    async fn enrich_from_seerr_best_effort(&self, tmdb_id: i64, metadata: &mut Value) {
        let Some((ref seerr_url, ref seerr_key)) = self.seerr else {
            return;
        };
        if seerr_url.is_empty() || seerr_key.is_empty() || !metadata_missing_seerr_fields(metadata)
        {
            return;
        }
        let client = SeerrAdminClient::new(seerr_url, seerr_key, self.timeout_secs.min(5.0));
        match client.get_movie(tmdb_id).await {
            Ok(seerr_movie) => merge_seerr_movie_metadata(metadata, &seerr_movie),
            Err(e) => tracing::warn!(
                "Seerr movie enrichment skipped for tmdb:{tmdb_id}: {}",
                e.message
            ),
        }
    }

    pub async fn fetch_metadata_with_client(
        &self,
        tmdb_id: i64,
        existing_client: Option<&Client>,
    ) -> Result<Value, String> {
        if tmdb_id <= 0 {
            return Err("tmdb id required".to_string());
        }
        let owned_client;
        let client = match existing_client {
            Some(c) => c,
            None => {
                owned_client = build_service_http_client(&self.upstream_url, self.timeout_secs)?;
                &owned_client
            }
        };
        let lookup_url = format!("{}/movie/lookup", self.upstream_url.trim_end_matches('/'));
        let mut lookup_req = client
            .get(&lookup_url)
            .query(&[("term", format!("tmdb:{tmdb_id}"))])
            .header("X-Api-Key", &self.backend_key);
        if let Some(ref host) = self.upstream_host {
            lookup_req = lookup_req.header("Host", host);
        }
        let lookup_resp = lookup_req.send().await.map_err(|e| e.to_string())?;
        if !lookup_resp.status().is_success() {
            return Err(format!("Radarr lookup status {}", lookup_resp.status()));
        }
        let lookup_val: Value = lookup_resp.json().await.map_err(|e| e.to_string())?;
        let rows: Vec<&Value> = lookup_val
            .as_array()
            .map(|a| {
                a.iter()
                    .filter(|m| m.get("tmdbId").and_then(|v| v.as_i64()) == Some(tmdb_id))
                    .collect()
            })
            .unwrap_or_default();
        if rows.len() != 1 {
            return Err("Radarr lookup did not return the movie".to_string());
        }
        Ok(movie_lookup_to_metadata(rows[0]))
    }

    pub async fn classify(&self, tmdb_id: i64) -> Result<Decision, String> {
        self.classify_with_client_and_lookup(tmdb_id, None, None)
            .await
    }

    pub async fn classify_with_client_and_lookup(
        &self,
        tmdb_id: i64,
        existing_client: Option<&Client>,
        lookup_row: Option<&Value>,
    ) -> Result<Decision, String> {
        let policy = load_policy(&self.policy_path)?;
        let rules = match &self.rules_store {
            Some(store) => store.get("radarr")?,
            None => Vec::new(),
        };
        if rules.is_empty() {
            return Ok(Decision {
                profile_id: None,
                reasons: vec!["no_matching_rule".to_string()],
                version: policy.version.clone(),
                profile_name: None,
                rule_id: None,
                rule_name: None,
                root_folder: None,
            });
        }
        let mut metadata = match lookup_row {
            Some(row) => movie_lookup_to_metadata(row),
            None => {
                self.fetch_metadata_with_client(tmdb_id, existing_client)
                    .await?
            }
        };
        if rules_need_seerr_enrichment(&rules) {
            self.enrich_from_seerr_best_effort(tmdb_id, &mut metadata)
                .await;
        }
        let ctx = radarr_context(&metadata, &policy);
        let (hit, _trace) = evaluate(&ctx, &rules, "radarr");
        if let Some(rule) = hit {
            let rule_id = rule.get("id").and_then(|v| v.as_str()).map(str::to_string);
            let rule_name = rule
                .get("name")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let label = rule_id
                .as_deref()
                .or(rule_name.as_deref())
                .unwrap_or("rule");
            let act = rule
                .get("action")
                .and_then(|v| v.as_object())
                .cloned()
                .unwrap_or_else(Map::new);
            let root_folder = act
                .get("root_folder")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            if act.get("type").and_then(|v| v.as_str()) == Some("keep_default") {
                return Ok(Decision {
                    profile_id: None,
                    reasons: vec![format!("rule:{label}")],
                    version: policy.version.clone(),
                    profile_name: None,
                    rule_id,
                    rule_name,
                    root_folder,
                });
            }
            let profile_id = act.get("profile_id").and_then(|v| v.as_i64());
            let profile_name = act
                .get("profile_name")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            return Ok(Decision {
                profile_id,
                reasons: vec![format!("rule:{label}")],
                version: policy.version.clone(),
                profile_name,
                rule_id,
                rule_name,
                root_folder,
            });
        }
        Ok(Decision {
            profile_id: None,
            reasons: vec!["no_matching_rule".to_string()],
            version: policy.version.clone(),
            profile_name: None,
            rule_id: None,
            rule_name: None,
            root_folder: None,
        })
    }
}
