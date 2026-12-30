//! Comprehensive unit and HTTP integration tests for Relayarr.

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

use crate::actions::{classify_request, is_allowed_in, should_notify_denied_in};
use crate::admin::{
    BlockedCall, build_admin_router, build_data_router, build_router, classify_blocked_call,
    extract_arr_target, forwarded_client, route_template,
};
use crate::api_keys::ApiKeyStore;
use crate::audit::{AuditLog, AuditMeta, AuditQuery, humanize_reason};
use crate::auth::{
    derive_session_secret, hash_password, make_session_token, verify_password, verify_session_token,
};
use crate::journal::{Journal, JournalError};
use crate::mcp::{McpClient, admin_key_from_sources, handle_rpc, tools_list};
use crate::metadata::movie_lookup_to_metadata;
use crate::policy::load_policy;
use crate::rules::{RulesStore, evaluate, radarr_context, sonarr_context, validate_rule};
use crate::runtime::{GatewayState, index_caller_keys, load_gateway_runtime};
use crate::settings_store::SettingsStore;
use crate::util::{
    fingerprint, is_local_http_host, is_valid_canonical_posix_root, parse_json_strict,
    validate_service_url,
};

fn repo_policy_path() -> PathBuf {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("config/policy.json");
    fs::canonicalize(p).expect("config/policy.json must exist")
}

fn write_secret(dir: &TempDir, name: &str, value: &str) -> String {
    let p = dir.path().join(name);
    fs::write(&p, value).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    p.to_string_lossy().to_string()
}

#[test]
fn test_scrypt_password_and_session_tokens() {
    let h = hash_password("super-secret-pass");
    assert!(h.starts_with("scrypt.16384.8.1."));
    assert!(verify_password("super-secret-pass", &h));
    assert!(!verify_password("wrong-pass", &h));

    // Also accept legacy `$` separator format
    let dollar = h.replace('.', "$");
    assert!(verify_password("super-secret-pass", &dollar));

    let base = b"0123456789abcdef0123456789abcdef";
    let s0 = derive_session_secret(base, 0);
    assert_eq!(s0, base);
    let s1 = derive_session_secret(base, 1);
    assert_ne!(s1, s0);

    let tok = make_session_token(&s0, "admin", 3600);
    assert_eq!(verify_session_token(&s0, &tok).as_deref(), Some("admin"));
    assert_eq!(verify_session_token(&s1, &tok), None);

    // Ensure jsonwebtoken 12 CryptoProvider is wired (prevents runtime panic on OIDC JWT verify)
    let claims = json!({
        "sub": "alice",
        "exp": (crate::util::now_secs() as u64) + 3600
    });
    let enc_key =
        jsonwebtoken::EncodingKey::from_secret(b"test-jwt-secret-0123456789abcdef").unwrap();
    let dec_key =
        jsonwebtoken::DecodingKey::from_secret(b"test-jwt-secret-0123456789abcdef").unwrap();
    let jwt = jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
        &claims,
        &enc_key,
    )
    .expect("jsonwebtoken encode must have a CryptoProvider");
    let decoded = jsonwebtoken::decode::<Value>(
        &jwt,
        &dec_key,
        &jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256),
    )
    .expect("jsonwebtoken decode must succeed");
    assert_eq!(decoded.claims["sub"], json!("alice"));
}

#[test]
fn test_url_ssrf_and_strict_json() {
    assert!(is_local_http_host("localhost"));
    assert!(is_local_http_host("127.0.0.1"));
    assert!(is_local_http_host("192.168.1.50"));
    assert!(is_local_http_host("10.0.0.5"));
    assert!(is_local_http_host("radarr"));
    assert!(!is_local_http_host("radarr.example.com"));
    assert!(!is_local_http_host("8.8.8.8"));

    assert!(validate_service_url("radarr", "http://127.0.0.1:7878/api/v3").is_ok());
    assert!(validate_service_url("radarr", "http://radarr:7878/api/v3").is_ok());
    assert!(validate_service_url("radarr", "https://radarr.example.com/api/v3").is_ok());
    assert!(validate_service_url("radarr", "http://radarr.example.com/api/v3").is_err());
    assert!(validate_service_url("radarr", "http://127.0.0.1:7878/api/v2").is_err());
    assert!(validate_service_url("tmdb", "https://api.themoviedb.org/3").is_ok());
    assert!(validate_service_url("tmdb", "http://api.themoviedb.org/3").is_err());

    assert!(is_valid_canonical_posix_root("/movies"));
    assert!(is_valid_canonical_posix_root("/data/media/movies"));
    assert!(!is_valid_canonical_posix_root("/"));
    assert!(!is_valid_canonical_posix_root("/movies/"));
    assert!(!is_valid_canonical_posix_root("/movies/../etc"));
    assert!(!is_valid_canonical_posix_root("movies"));

    assert!(parse_json_strict(br#"{"a":1,"b":2}"#).is_ok());
    assert!(parse_json_strict(br#"{"a":1,"a":2}"#).is_err());
    assert!(parse_json_strict(br#"{"nested":{"x":1,"x":2}}"#).is_err());
}

#[test]
fn test_real_policy_snapshot_loads() {
    let snap = load_policy(repo_policy_path()).expect("real policy.json should load cleanly");
    assert!(!snap.version.is_empty());
}

#[test]
fn test_actions_firewall_defaults_and_unlisted() {
    let empty = json!({});
    assert!(is_allowed_in(&empty, "radarr", "reads"));
    assert!(is_allowed_in(&empty, "radarr", "add_movie"));
    assert!(!is_allowed_in(&empty, "radarr", "delete_movie"));
    assert!(!is_allowed_in(&empty, "radarr", "manage_tags"));
    assert!(!is_allowed_in(&empty, "sonarr", "delete_series"));
    assert!(is_allowed_in(&empty, "tautulli", "info"));

    assert_eq!(
        classify_request("/radarr/api/v3/movie/42", "DELETE", ""),
        (Some("radarr"), Some("delete_movie"))
    );
    assert_eq!(
        classify_request("/radarr/api/v3/system/backup", "GET", ""),
        (Some("radarr"), None)
    );
    // Unlisted endpoints ALWAYS notify
    assert!(should_notify_denied_in(
        &empty,
        "/radarr/api/v3/system/backup",
        "GET",
        ""
    ));
    // RefreshMonitoredDownloads defaults notify=false
    assert!(!should_notify_denied_in(
        &empty,
        "/radarr/api/v3/command",
        "POST",
        "RefreshMonitoredDownloads"
    ));

    assert_eq!(
        route_template("/radarr/api/v3/movie/42"),
        "/api/v3/movie/{id}"
    );
    assert_eq!(
        extract_arr_target("/radarr/api/v3/movie/42", ""),
        (Some("radarr"), Some("movie"), Some(42))
    );
}

#[test]
fn test_settings_store_fail_closed_and_secrets() {
    let dir = TempDir::new().unwrap();
    let p = dir.path().join("settings.json");
    let store = SettingsStore::open(&p).unwrap();
    store
        .update(&json!({
            "services": {
                "radarr": {
                    "url": "http://127.0.0.1:7878/api/v3",
                    "backend_key": "a".repeat(32)
                }
            }
        }))
        .unwrap();
    // Blank secret keeps existing
    store
        .update(&json!({
            "services": { "radarr": { "backend_key": "" } }
        }))
        .unwrap();
    assert_eq!(
        store.snapshot()["services"]["radarr"]["backend_key"].as_str(),
        Some("a".repeat(32).as_str())
    );
    let seerr_key = "b".repeat(32);
    let ntfy = "https://ntfy.example/relayarr";
    store
        .update(&json!({
            "gateway": { "seerr_key": seerr_key },
            "notifications": { "ntfy_url": ntfy, "ntfy_topic": "library" }
        }))
        .unwrap();
    store
        .update(&json!({
            "gateway": { "seerr_key": "" },
            "notifications": { "ntfy_url": "  " }
        }))
        .unwrap();
    assert_eq!(
        store.snapshot()["gateway"]["seerr_key"].as_str(),
        Some(seerr_key.as_str())
    );
    assert_eq!(
        store.snapshot()["notifications"]["ntfy_url"].as_str(),
        Some(ntfy)
    );
    store
        .update(&json!({
            "gateway": { "seerr_key": null },
            "notifications": { "ntfy_url": null }
        }))
        .unwrap();
    assert_eq!(store.snapshot()["gateway"]["seerr_key"].as_str(), Some(""));
    assert_eq!(
        store.snapshot()["notifications"]["ntfy_url"].as_str(),
        Some("")
    );
    // Corrupt live file recovers from .bak
    fs::write(&p, "{corrupt json").unwrap();
    let recovered = SettingsStore::open(&p).unwrap();
    assert!(recovered.load_error);
    assert_eq!(
        recovered.snapshot()["services"]["radarr"]["url"].as_str(),
        Some("http://127.0.0.1:7878/api/v3")
    );
    // Corrupt both fails closed
    fs::write(p.with_extension("json.bak"), "{also corrupt").unwrap();
    assert!(SettingsStore::open(&p).is_err());
}

#[test]
fn test_rules_engine_and_contexts() {
    let policy = load_policy(repo_policy_path()).unwrap();
    let rule = validate_rule(
        &json!({
            "name": "Top IMDb 4K",
            "priority": 10,
            "enabled": true,
            "conditions": [
                { "field": "imdb_rating", "op": "gte", "value": 8.0 },
                { "field": "genre", "op": "contains_any", "value": ["Sci-Fi", "Action"] }
            ],
            "action": { "profile_id": 5, "profile_name": "Ultra-HD" }
        }),
        "radarr",
        None,
    )
    .unwrap();

    let meta = json!({
        "id": 27205,
        "title": "Inception",
        "release_date": "2010-07-16",
        "vote_average": 8.4,
        "vote_count": 35000,
        "imdb_rating": 8.8,
        "imdb_votes": 2500000,
        "runtime": 148,
        "genres": [{"id": 28, "name": "Action"}, {"id": 878, "name": "Science Fiction"}],
        "adult": false
    });
    let ctx = radarr_context(&meta, &policy);
    let (hit, trace) = evaluate(&ctx, &[rule], "radarr");
    assert!(hit.is_some());
    assert_eq!(hit.unwrap()["action"]["profile_id"], json!(5));
    assert_eq!(trace.len(), 1);
    assert_eq!(trace[0]["matched"], json!(true));

    let s_ctx = sonarr_context(
        &json!({
            "tvdbId": 81189,
            "tvMazeId": 169,
            "tvRageId": 18164,
            "imdbId": "tt0903747",
            "tmdbId": 1396,
            "title": "Breaking Bad",
            "year": 2008,
            "ratings": { "value": 9.5, "votes": 2000000 },
            "genres": ["Drama", "Crime"],
            "network": "AMC",
            "seasons": [{"seasonNumber": 1}, {"seasonNumber": 2}]
        }),
        &[1],
        Some(4),
    );
    assert_eq!(s_ctx["tvdb_id"], json!(81189));
    assert_eq!(s_ctx["tvmaze_id"], json!(169));
    assert_eq!(s_ctx["tvrage_id"], json!(18164));
    assert_eq!(s_ctx["imdb_id"], json!("tt0903747"));
    assert_eq!(s_ctx["tmdb_id"], json!(1396));
    assert_eq!(s_ctx["imdb_rating"], json!(9.5));
    assert_eq!(s_ctx["imdb_votes"], json!(2000000));
    assert!(s_ctx["rating"].is_null());
    assert_eq!(s_ctx["monitored_seasons_count"], json!(1));

    let split = sonarr_context(
        &json!({
            "tvdbId": 81189,
            "tvRageId": 0,
            "title": "Breaking Bad",
            "year": 2008,
            "ratings": {
                "imdb": { "value": 9.5, "votes": 2000000 },
                "tmdb": { "value": 8.9, "votes": 14000 }
            }
        }),
        &[],
        None,
    );
    assert_eq!(split["imdb_rating"], json!(9.5));
    assert_eq!(split["rating"], json!(8.9));
    assert_eq!(split["votes"], json!(14000));
    assert!(split["tvrage_id"].is_null());

    let dir = TempDir::new().unwrap();
    let rs = RulesStore::open(dir.path().join("rules.json"));
    assert!(rs.all().unwrap().is_empty());
}

#[test]
fn test_radarr_lookup_supplies_imdb_and_tmdb_scores() {
    let policy = load_policy(repo_policy_path()).unwrap();
    let meta = movie_lookup_to_metadata(&json!({
        "tmdbId": 550,
        "imdbId": "tt0137523",
        "title": "Fight Club",
        "year": 1999,
        "runtime": 139,
        "inCinemas": "1999-10-15T00:00:00Z",
        "genres": ["Drama", "Thriller"],
        "studio": "Fox 2000 Pictures",
        "popularity": 42.5,
        "originalLanguage": { "id": 1, "name": "English" },
        "collection": { "title": "Fight Club Collection", "tmdbId": 424 },
        "ratings": {
            "imdb": { "value": 8.8, "votes": 2691383 },
            "tmdb": { "value": 8.4, "votes": 33599 },
            "trakt": { "value": 8.68772, "votes": 45684 },
            "metacritic": { "value": 67, "votes": 0 },
            "rottenTomatoes": { "value": 81, "votes": 0 }
        },
        "credits": [
            { "personName": "David Fincher", "job": "Director", "type": "crew" },
            { "personName": "Brad Pitt", "character": "Tyler Durden", "type": "cast" }
        ]
    }));
    let ctx = radarr_context(&meta, &policy);
    assert_eq!(ctx["tmdb_id"], json!(550));
    assert_eq!(ctx["imdb_id"], json!("tt0137523"));
    assert_eq!(ctx["title"], json!("Fight Club"));
    assert_eq!(ctx["year"], json!(1999));
    assert_eq!(ctx["imdb_rating"], json!(8.8));
    assert_eq!(ctx["imdb_votes"], json!(2691383));
    assert_eq!(ctx["rating"], json!(8.4));
    assert_eq!(ctx["votes"], json!(33599));
    assert_eq!(ctx["trakt_rating"], json!(8.68772));
    assert_eq!(ctx["trakt_votes"], json!(45684));
    assert_eq!(ctx["metacritic"], json!(67));
    assert_eq!(ctx["rotten_tomatoes"], json!(81));
    assert_eq!(ctx["runtime"], json!(139));
    assert_eq!(ctx["popularity"], json!(42.5));
    assert_eq!(ctx["original_language"], json!("English"));
    assert_eq!(ctx["genre"], json!(["Drama", "Thriller"]));
    assert_eq!(ctx["studio"], json!(["Fox 2000 Pictures"]));
    assert_eq!(ctx["collection_id"], json!(424));
    assert_eq!(ctx["director"], json!(["David Fincher"]));
    assert_eq!(ctx["cast"], json!(["Brad Pitt"]));
    assert!(ctx["release_age_days"].as_i64().unwrap() > 180);

    let missing = movie_lookup_to_metadata(&json!({
        "tmdbId": 1,
        "ratings": {
            "tmdb": { "value": 0, "votes": 0 },
            "rottenTomatoes": { "value": 0, "votes": 0 }
        }
    }));
    let empty = radarr_context(&missing, &policy);
    assert!(empty["rating"].is_null());
    assert!(empty["votes"].is_null());
    assert!(empty["rotten_tomatoes"].is_null());
}

#[test]
fn test_audit_and_journal_and_api_keys() {
    let dir = TempDir::new().unwrap();

    let audit = AuditLog::open(dir.path().join("audit.db")).unwrap();
    audit.record(
        "success",
        "command",
        "POST",
        "radarr",
        "secret",
        "cmd:RefreshMonitoredDownloads",
        200,
        AuditMeta::default(),
    );
    audit.record(
        "success",
        "movie",
        "POST",
        "radarr",
        "secret",
        "tmdb:550",
        201,
        AuditMeta {
            title: Some("Fight Club".into()),
            tmdb_id: Some(550),
            rule_id: Some("r1".into()),
            rule_name: Some("Top IMDb".into()),
            profile_submitted: Some("HD-1080p".into()),
            profile_applied: Some("Ultra-HD".into()),
            upgraded: Some(true),
            ..Default::default()
        },
    );
    let counts = audit.counts();
    assert_eq!(counts.get("poll").and_then(|v| v.as_i64()), Some(1));
    assert_eq!(counts.get("success").and_then(|v| v.as_i64()), Some(1));
    let summ = audit.summary(7);
    assert_eq!(summ["total"], json!(1));
    assert_eq!(summ["upgraded"], json!(1));
    assert_eq!(summ["kept"], json!(0));
    let rows = audit.query(&AuditQuery {
        kind: Some("success".into()),
        limit: 10,
        ..Default::default()
    });
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["title"], json!("Fight Club"));
    let wrapped = audit.query(&AuditQuery {
        limit: 10,
        offset: usize::MAX,
        ..Default::default()
    });
    assert!(
        wrapped.is_empty(),
        "a huge offset must not wrap into a negative OFFSET"
    );
    assert_eq!(
        humanize_reason(
            "denied",
            "/api/v3/movie/{id}",
            "DELETE",
            "radarr",
            "DELETE blocked on movie #42 (status 403)",
            403
        ),
        "Blocked DELETE /api/v3/movie/{id} (movie #42) by gateway policy (403)"
    );
    let specific = "Rejected — no API key was sent on GET /tautulli/api/v2 (401)";
    assert_eq!(
        humanize_reason("auth-failed", "/api/v2", "GET", "tautulli", specific, 401),
        specific
    );

    audit.record(
        "auth-failed",
        "/api/v2",
        "GET",
        "tautulli",
        "",
        specific,
        401,
        AuditMeta {
            context: Some(
                r#"{"path":"/tautulli/api/v2","service":"tautulli","key":"missing","key_src":"none","client":"203.0.113.10"}"#
                    .into(),
            ),
            ..Default::default()
        },
    );
    let blocked = audit.query(&AuditQuery {
        kind: Some("auth-failed".into()),
        limit: 10,
        q: Some("203.0.113.10".into()),
        ..Default::default()
    });
    assert_eq!(blocked.len(), 1);
    assert_eq!(blocked[0]["caller"], json!("tautulli"));
    assert_eq!(blocked[0]["context"]["path"], json!("/tautulli/api/v2"));
    assert_eq!(blocked[0]["context"]["client"], json!("203.0.113.10"));
    assert_eq!(blocked[0]["context"]["key"], json!("missing"));
    assert_eq!(blocked[0]["key_fp"], json!(""));

    let journal = Journal::open(dir.path().join("radarr.db")).unwrap();
    assert!(journal.begin("k1", "tmdb:550").unwrap().is_none());
    assert!(matches!(
        journal.begin("k2", "tmdb:550"),
        Err(JournalError::OutcomeUnknown)
    ));
    journal.complete("k1", 201, &json!({"id": 1})).unwrap();
    let replayed = journal.begin("k1", "tmdb:550").unwrap();
    assert_eq!(replayed, Some((201, json!({"id": 1}))));

    let keys = ApiKeyStore::open(dir.path().join("api-keys.json"));
    let (rec, plain) = keys.create("Claude", "read").unwrap();
    assert!(plain.starts_with("rly_"));
    assert!(keys.find_by_hash(&rec.key_hash).is_some());
    assert!(keys.revoke(&rec.id).unwrap());
    assert!(keys.find_by_hash(&rec.key_hash).is_none());
}

#[test]
fn test_forwarded_client_takes_the_first_address() {
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        "x-forwarded-for",
        "203.0.113.10, 172.18.0.5".parse().unwrap(),
    );
    assert_eq!(forwarded_client(&headers).as_deref(), Some("203.0.113.10"));
    headers.insert("x-forwarded-for", "not a host".parse().unwrap());
    assert!(forwarded_client(&headers).is_none());
}

#[test]
fn test_shared_caller_key_is_not_labeled_as_tautulli() {
    let shared = "s".repeat(32);
    let radarr_only = "r".repeat(32);
    let map = index_caller_keys(
        &[
            ("radarr", shared.as_str()),
            ("sonarr", shared.as_str()),
            ("tautulli", shared.as_str()),
        ],
        &shared,
    );
    assert!(map.is_empty());
    let map = index_caller_keys(
        &[
            ("radarr", radarr_only.as_str()),
            ("sonarr", shared.as_str()),
            ("tautulli", shared.as_str()),
        ],
        &shared,
    );
    assert_eq!(
        map.get(&fingerprint(&radarr_only)).map(String::as_str),
        Some("radarr")
    );
    assert!(!map.contains_key(&fingerprint(&shared)));
}

#[test]
fn test_classify_blocked_call_keeps_mount_and_key_state() {
    let (caller, reason, ctx) = classify_blocked_call(&BlockedCall {
        status: 401,
        method: "GET".into(),
        path: "/tautulli/api/v2".into(),
        key_src: "none".into(),
        matched: "unknown".into(),
    });
    assert_eq!(caller, "tautulli");
    assert_eq!(
        reason,
        "Rejected — no API key was sent on GET /tautulli/api/v2 (401)"
    );
    assert_eq!(ctx["path"], json!("/tautulli/api/v2"));
    assert_eq!(ctx["service"], json!("tautulli"));
    assert_eq!(ctx["key"], json!("missing"));
    assert_eq!(ctx["key_src"], json!("none"));

    let (caller, reason, ctx) = classify_blocked_call(&BlockedCall {
        status: 401,
        method: "GET".into(),
        path: "/tautulli/api/v2".into(),
        key_src: "header".into(),
        matched: "radarr".into(),
    });
    assert_eq!(caller, "tautulli");
    assert_eq!(
        reason,
        "Rejected — Radarr caller key was sent to Tautulli on GET /tautulli/api/v2 (401)"
    );
    assert_eq!(ctx["key"], json!("radarr"));

    let (caller, reason, ctx) = classify_blocked_call(&BlockedCall {
        status: 401,
        method: "GET".into(),
        path: "/api/v2".into(),
        key_src: "query".into(),
        matched: "unknown".into(),
    });
    assert_eq!(caller, "unknown");
    assert!(reason.contains("does not match a configured caller"));
    assert_eq!(ctx["key"], json!("unrecognized"));
    assert!(ctx.get("service").is_none());

    let (caller, reason, ctx) = classify_blocked_call(&BlockedCall {
        status: 403,
        method: "DELETE".into(),
        path: "/radarr/api/v3/movie/42".into(),
        key_src: "header".into(),
        matched: "radarr".into(),
    });
    assert_eq!(caller, "radarr");
    assert_eq!(reason, "DELETE blocked on movie #42 (status 403)");
    assert_eq!(ctx["service"], json!("radarr"));
    assert_eq!(ctx["key"], json!("radarr"));
}

#[tokio::test]
async fn test_end_to_end_gateway_admin_adapters_and_mcp() {
    // 1. Spin up 3 separate mock servers on /api/v3 and /api/v2 (matching strict URL path validation)
    let radarr_mock = Router::new()
        .route(
            "/api/v3/system/status",
            get(|| async { Json(json!({"version": "5.14.0", "urlBase": "/radarr"})) }),
        )
        .route(
            "/api/v3/qualityprofile",
            get(|| async {
                Json(json!([
                    {"id": 4, "name": "HD-1080p"},
                    {"id": 5, "name": "Ultra-HD"}
                ]))
            }),
        )
        .route(
            "/api/v3/qualityProfile",
            get(|| async {
                Json(json!([
                    {"id": 4, "name": "HD-1080p"},
                    {"id": 5, "name": "Ultra-HD"}
                ]))
            }),
        )
        .route(
            "/api/v3/rootfolder",
            get(|| async {
                Json(json!([{"path": "/movies", "accessible": true, "freeSpace": 1000000}]))
            }),
        )
        .route(
            "/api/v3/movie",
            get(|| async { Json(json!([])) }).post(|Json(body): Json<Value>| async move {
                let mut out = body.clone();
                out["id"] = json!(99);
                (StatusCode::CREATED, Json(out))
            }),
        )
        .route(
            "/api/v3/movie/lookup",
            get(|| async {
                Json(json!([{
                    "tmdbId": 550,
                    "title": "Fight Club",
                    "year": 1999,
                    "ratings": { "imdb": { "value": 8.8, "votes": 2300000 } }
                }]))
            }),
        )
        .route(
            "/api/v3/movie/99",
            any(|| async { Json(json!({"deleted": true})) }),
        );

    let sonarr_mock = Router::new()
        .route(
            "/api/v3/system/status",
            get(|| async { Json(json!({"version": "4.0.9"})) }),
        )
        .route(
            "/api/v3/qualityProfile",
            get(|| async {
                Json(json!([
                    {"id": 4, "name": "HD-1080p"},
                    {"id": 6, "name": "Ultra-HD"}
                ]))
            }),
        )
        .route(
            "/api/v3/qualityprofile",
            get(|| async {
                Json(json!([
                    {"id": 4, "name": "HD-1080p"},
                    {"id": 6, "name": "Ultra-HD"}
                ]))
            }),
        )
        .route(
            "/api/v3/series",
            get(|| async { Json(json!([])) }).post(|Json(body): Json<Value>| async move {
                let mut out = body.clone();
                out["id"] = json!(77);
                out["path"] = json!("/tv/Breaking Bad");
                (StatusCode::CREATED, Json(out))
            }),
        )
        .route(
            "/api/v3/series/77",
            get(|| async {
                Json(json!({
                    "id": 77,
                    "tvdbId": 81189,
                    "tmdbId": 1396,
                    "title": "Breaking Bad",
                    "titleSlug": "breaking-bad",
                    "qualityProfileId": 6,
                    "path": "/tv/Breaking Bad",
                    "rootFolderPath": "/tv",
                    "monitored": true,
                    "seasons": [{"seasonNumber": 1, "monitored": true}]
                }))
            }),
        )
        .route(
            "/api/v3/series/lookup",
            get(|| async {
                Json(json!([{
                    "tvdbId": 81189,
                    "tmdbId": 1396,
                    "title": "Breaking Bad",
                    "titleSlug": "breaking-bad",
                    "year": 2008,
                    "seriesType": "standard",
                    "images": [],
                    "genres": ["Drama", "Crime"],
                    "network": "AMC",
                    "ratings": { "value": 9.5, "votes": 2000000 },
                    "seasons": [{"seasonNumber": 1, "monitored": false}]
                }]))
            }),
        )
        .route(
            "/api/v3/command",
            post(|| async { Json(json!({"id": 7, "name": "RefreshMonitoredDownloads"})) }),
        );

    let tautulli_mock = Router::new().route(
        "/api/v2",
        get(|| async {
            Json(json!({
                "response": {
                    "result": "success",
                    "data": { "tautulli_version": "2.14.5", "extra_secret": "stripped" }
                }
            }))
        }),
    );

    let r_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r_addr = r_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(r_listener, radarr_mock).await;
    });

    let s_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s_addr = s_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(s_listener, sonarr_mock).await;
    });

    let t_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let t_addr = t_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(t_listener, tautulli_mock).await;
    });

    let dir = TempDir::new().unwrap();
    let admin_key = "A".repeat(40);
    let r_caller = "R".repeat(36);
    let r_backend = "r".repeat(36);
    let s_caller = "S".repeat(36);
    let s_backend = "s".repeat(36);
    let t_caller = "T".repeat(36);
    let t_backend = "t".repeat(36);

    let mut env = HashMap::new();
    env.insert(
        "RELAYARR_STATE_DIR".into(),
        dir.path().to_string_lossy().to_string(),
    );
    env.insert("RADARR_URL".into(), format!("http://{r_addr}/api/v3"));
    env.insert("SONARR_URL".into(), format!("http://{s_addr}/api/v3"));
    env.insert("TAUTULLI_URL".into(), format!("http://{t_addr}/api/v2"));
    env.insert(
        "RADARR_CALLER_KEY_FILE".into(),
        write_secret(&dir, "r-caller", &r_caller),
    );
    env.insert(
        "RADARR_KEY_FILE".into(),
        write_secret(&dir, "r-backend", &r_backend),
    );
    env.insert(
        "SONARR_CALLER_KEY_FILE".into(),
        write_secret(&dir, "s-caller", &s_caller),
    );
    env.insert(
        "SONARR_KEY_FILE".into(),
        write_secret(&dir, "s-backend", &s_backend),
    );
    env.insert(
        "TAUTULLI_CALLER_KEY_FILE".into(),
        write_secret(&dir, "t-caller", &t_caller),
    );
    env.insert(
        "TAUTULLI_KEY_FILE".into(),
        write_secret(&dir, "t-backend", &t_backend),
    );
    env.insert(
        "RELAYARR_ADMIN_KEY_FILE".into(),
        write_secret(&dir, "admin", &admin_key),
    );
    env.insert("RADARR_ROOT_FOLDERS".into(), r#"["/movies"]"#.into());
    env.insert("SONARR_ROOT_FOLDERS".into(), r#"["/tv"]"#.into());
    env.insert(
        "RADARR_POLICY_FILE".into(),
        repo_policy_path().to_string_lossy().to_string(),
    );

    let state = Arc::new(GatewayState::new(env).expect("gateway state init"));
    let app = build_router(Arc::clone(&state));

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // Root redirects to /admin/ui/
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);

    // Radarr GET /system/status strips urlBase
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/radarr/api/v3/system/status")
                .header("X-Api-Key", &r_caller)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["version"], json!("5.14.0"));
    assert_eq!(body["urlBase"], json!(""));

    // Radarr DELETE /movie/99 blocked by default -> 403 & recorded in audit.db
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/radarr/api/v3/movie/99")
                .header("X-Api-Key", &r_caller)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Radarr unlisted endpoint (/system/backup) permanently blocked -> 403
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/radarr/api/v3/system/backup")
                .header("X-Api-Key", &r_caller)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Enable delete_movie live via Admin API -> DELETE /movie/99 now returns 200
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/admin/api/actions/radarr")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::from(r#"{"delete_movie":{"enabled":true}}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/radarr/api/v3/movie/99")
                .header("X-Api-Key", &r_caller)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Tautulli GET get_tautulli_info scrubs extra_secret; POST returns 405
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/tautulli/api/v2?cmd=get_tautulli_info")
                .header("X-Api-Key", &t_caller)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let tbody: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        tbody["response"]["data"]["tautulli_version"],
        json!("2.14.5")
    );
    assert!(tbody["response"]["data"].get("extra_secret").is_none());

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/tautulli/api/v2?cmd=get_tautulli_info")
                .header("X-Api-Key", &t_caller)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);

    // Sonarr RefreshMonitoredDownloads succeeds and records as kind=poll
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/sonarr/api/v3/command")
                .header("X-Api-Key", &s_caller)
                .body(Body::from(r#"{"name":"RefreshMonitoredDownloads"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Admin API status & rules CRUD + read-only API key enforcement
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/status")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let sbody: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(crate::version::VERSION, env!("CARGO_PKG_VERSION"));
    assert_eq!(sbody["version"], json!(crate::version::VERSION));
    assert_eq!(sbody["configured_services"]["radarr"], json!(true));

    // Auto-detected Instance URL defaults to http:// on direct LAN access, https:// when X-Forwarded-Proto: https
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin/api/settings")
                .header("Host", "192.168.1.50:8791")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let set_http: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        set_http["app"]["detected_url"],
        json!("http://192.168.1.50:8791")
    );
    assert_eq!(
        set_http["app"]["effective_url"],
        json!("http://192.168.1.50:8791")
    );

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/admin/api/settings")
                .header("Host", "relayarr.example.com")
                .header("X-Forwarded-Proto", "https, http")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let set_https: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    // Without RELAYARR_TRUST_PROXY=true, X-Forwarded-Proto must be ignored.
    assert_eq!(
        set_https["app"]["detected_url"],
        json!("http://relayarr.example.com")
    );
    assert_eq!(
        set_https["app"]["effective_url"],
        json!("http://relayarr.example.com")
    );

    // Create a read-only API key and verify GET works while POST returns 403
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/api-keys")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::from(r#"{"name":"ReadOnly","access":"read"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let kbody: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let ro_key = kbody["key"].as_str().unwrap().to_string();

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/status")
                .header("Authorization", format!("Bearer {ro_key}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/rules")
                .header("Authorization", format!("Bearer {ro_key}"))
                .body(Body::from(r#"{}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let probe_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let probe_hits_route = Arc::clone(&probe_hits);
    let probe = Router::new().route(
        "/api/v3/system/status",
        get(move || {
            let probe_hits_route = Arc::clone(&probe_hits_route);
            async move {
                probe_hits_route.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Json(json!({"version": "probe"}))
            }
        }),
    );
    let probe_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let probe_addr = probe_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(probe_listener, probe).await;
    });
    let probe_url = format!("http://{probe_addr}/api/v3");

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/settings/test")
                .header("Authorization", format!("Bearer {ro_key}"))
                .header("content-type", "application/json")
                .body(Body::from(format!(
                    r#"{{"service":"radarr","url":"{probe_url}","key":"{}"}}"#,
                    "Z".repeat(36)
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(probe_hits.load(std::sync::atomic::Ordering::SeqCst), 0);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/settings/test")
                .header("Authorization", format!("Bearer {ro_key}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"service":"radarr"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let tested: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(tested["ok"], json!(true));
    assert_eq!(tested["detail"], json!("5.14.0"));

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/settings/test")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .header("content-type", "application/json")
                .body(Body::from(format!(
                    r#"{{"service":"radarr","url":"{probe_url}","key":"{}"}}"#,
                    "Z".repeat(36)
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let tested: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(tested["ok"], json!(true));
    assert_eq!(probe_hits.load(std::sync::atomic::Ordering::SeqCst), 1);

    // Live settings hot-reload via PUT /admin/api/settings
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/admin/api/settings")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::from(r#"{"runtime":{"radarr_timeout":22}}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let set_body: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(set_body["reloaded"], json!(true));
    assert_eq!(
        set_body["settings"]["runtime_effective"]["radarr_timeout"],
        json!(22.0)
    );

    // Verify MCP tool registry has all 27 tools + live RPC call over HTTP
    assert_eq!(tools_list().len(), 27);

    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let gw_router = build_router(Arc::clone(&state));
    tokio::spawn(async move {
        let _ = axum::serve(gw_listener, gw_router).await;
    });
    let mcp_client = McpClient::new(format!("http://{gw_addr}"), admin_key.clone());
    let init_resp = handle_rpc(
        &mcp_client,
        &json!({"jsonrpc":"2.0","id":1,"method":"initialize"}),
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        init_resp["result"]["serverInfo"]["version"],
        json!(crate::version::VERSION)
    );

    let call_resp = handle_rpc(
        &mcp_client,
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"relayarr_status","arguments":{}}}),
        None,
    )
    .await
    .unwrap();
    assert_eq!(call_resp["result"]["isError"], json!(false));
    assert_eq!(
        call_resp["result"]["structuredContent"]["version"],
        json!(crate::version::VERSION)
    );

    // Create a Sonarr rule upgrading IMDb >= 9.0 to profile 6 (Ultra-HD), then POST /sonarr/api/v3/series
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/rules")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::from(
                    json!({
                        "service": "sonarr",
                        "name": "Prestige TV 4K",
                        "priority": 10,
                        "enabled": true,
                        "conditions": [
                            {"field": "imdb_rating", "op": "gte", "value": 9.0}
                        ],
                        "action": {"profile_id": 6, "profile_name": "Ultra-HD"}
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/sonarr/api/v3/series")
                .header("X-Api-Key", &s_caller)
                .body(Body::from(
                    json!({
                        "title": "Breaking Bad",
                        "qualityProfileId": 4,
                        "tvdbId": 81189,
                        "rootFolderPath": "/tv",
                        "monitored": true,
                        "seriesType": "standard",
                        "seasonFolder": true,
                        "tags": [],
                        "seasons": [{"seasonNumber": 1, "monitored": true}],
                        "addOptions": {"searchForMissingEpisodes": true}
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let added: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(added["qualityProfileId"], json!(6));

    // Verify audit recorded the upgrade accurately
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/audit?kind=success&caller=sonarr")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let abody: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let evs = abody["events"].as_array().unwrap();
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0]["title"], json!("Breaking Bad"));
    assert_eq!(evs[0]["profile_submitted"], json!("HD-1080p"));
    assert_eq!(evs[0]["profile_applied"], json!("Ultra-HD"));
    assert_eq!(evs[0]["upgraded"], json!(true));
}

#[tokio::test]
async fn test_first_run_setup_login_rate_limit_and_password_change() {
    let dir = TempDir::new().unwrap();
    let mut env = HashMap::new();
    env.insert(
        "RELAYARR_STATE_DIR".into(),
        dir.path().to_string_lossy().to_string(),
    );
    env.insert(
        "RADARR_POLICY_FILE".into(),
        repo_policy_path().to_string_lossy().to_string(),
    );

    let state = Arc::new(GatewayState::new(env).expect("setup mode init"));
    let app = build_router(Arc::clone(&state));

    // Fresh install detects setup_required=true
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/auth/session")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["setup_required"], json!(true));
    assert_eq!(body["authenticated"], json!(false));

    // Only the SHA-256 hash of the setup token is persisted on disk (mode 0600), never plaintext.
    let setup_token = state
        .current()
        .runtime
        .startup_setup_token
        .clone()
        .expect("startup setup token should be minted while setup is open");
    let hash_path = dir.path().join(".setup-token.sha256");
    let persisted = fs::read_to_string(&hash_path).expect(".setup-token.sha256 should exist");
    assert_eq!(
        fs::metadata(&hash_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(!persisted.contains(&setup_token));
    assert_eq!(persisted.trim(), crate::util::sha256_hex(&setup_token));

    // Setup without a token or with a wrong token is rejected and creates no admin/session.
    for payload in [
        json!({ "password": "initial-password-123" }),
        json!({ "password": "initial-password-123", "setup_token": "wrong-token" }),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/admin/api/auth/setup")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(resp.headers().get(http::header::SET_COOKIE).is_none());
    }

    // Complete first-run setup with the valid token
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/auth/setup")
                .body(Body::from(
                    json!({
                        "password": "initial-password-123",
                        "setup_token": setup_token
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        !hash_path.exists(),
        "setup token hash must be removed after setup"
    );
    let cookie = resp
        .headers()
        .get(http::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // Second setup attempt (even with the old token) must be 403
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/auth/setup")
                .body(Body::from(
                    json!({
                        "password": "another-password-123",
                        "setup_token": setup_token
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Session cookie authenticates
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/auth/session")
                .header("Cookie", &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["authenticated"], json!(true));

    // Password change bumps epoch and invalidates old cookie
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/settings/password")
                .header("Cookie", &cookie)
                .body(Body::from(
                    r#"{"current_password":"initial-password-123","new_password":"rotated-password-456"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/auth/session")
                .header("Cookie", &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["authenticated"], json!(false));

    // 8 failed logins trigger 429 rate limit
    for _ in 0..8 {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/admin/api/auth/login")
                    .body(Body::from(r#"{"password":"wrong"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }
    let limited = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/auth/login")
                .body(Body::from(r#"{"password":"rotated-password-456"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        limited
            .headers()
            .get(http::header::RETRY_AFTER)
            .unwrap()
            .to_str()
            .unwrap(),
        "600"
    );
}

#[test]
fn test_rules_path_is_clean_and_isolated() {
    let dir = TempDir::new().unwrap();
    let policy = repo_policy_path().to_string_lossy().to_string();
    let mut env = HashMap::new();
    env.insert(
        "RELAYARR_STATE_DIR".into(),
        dir.path().to_string_lossy().to_string(),
    );
    env.insert("RADARR_POLICY_FILE".into(), policy);
    env.insert("RELAYARR_RULES_FILE".into(), "rules.json".into());
    let err = match load_gateway_runtime(&env, None, None) {
        Err(e) => e,
        Ok(_) => panic!("relative rules path should be rejected"),
    };
    assert!(err.contains("Absolute"), "{err}");

    let settings = dir.path().join("settings.json");
    env.insert(
        "RELAYARR_RULES_FILE".into(),
        settings.to_string_lossy().to_string(),
    );
    let err = match load_gateway_runtime(&env, None, None) {
        Err(e) => e,
        Ok(_) => panic!("rules path aliasing settings should be rejected"),
    };
    assert!(err.contains("isolated"), "{err}");

    let link = dir.path().join("rules-link.json");
    std::os::unix::fs::symlink(&settings, &link).unwrap();
    env.insert(
        "RELAYARR_RULES_FILE".into(),
        link.to_string_lossy().to_string(),
    );
    let err = match load_gateway_runtime(&env, None, None) {
        Err(e) => e,
        Ok(_) => panic!("symlinked rules path should be rejected"),
    };
    assert!(err.contains("symlink") || err.contains("Absolute"), "{err}");
}

#[test]
fn test_generated_seerr_key_must_persist() {
    let dir = TempDir::new().unwrap();
    let mut env = HashMap::new();
    env.insert(
        "RELAYARR_STATE_DIR".into(),
        dir.path().to_string_lossy().to_string(),
    );
    env.insert(
        "RADARR_POLICY_FILE".into(),
        repo_policy_path().to_string_lossy().to_string(),
    );
    let rt = load_gateway_runtime(&env, None, None).unwrap();
    let saved = fs::read_to_string(dir.path().join("settings.json")).unwrap();
    assert!(saved.contains(&rt.seerr_key));
    assert!(rt.seerr_key.len() >= 32);

    // /proc rejects creating a regular file, including for root, and the
    // startup chmod of the parent cannot undo that.
    env.insert(
        "RELAYARR_SETTINGS_FILE".into(),
        "/proc/1/relayarr-settings.json".into(),
    );
    let err = match load_gateway_runtime(&env, None, None) {
        Err(e) => e,
        Ok(_) => panic!("unpersisted Seerr key should fail startup"),
    };
    assert!(err.contains("persist generated Seerr caller key"), "{err}");
    let saved = fs::read_to_string(dir.path().join("settings.json")).unwrap();
    assert!(saved.contains(&rt.seerr_key));
}

#[test]
fn test_mcp_admin_key_file_uses_secret_checks() {
    let dir = TempDir::new().unwrap();
    let key = "K".repeat(40);
    let path = write_secret(&dir, "admin-key", &key);
    assert_eq!(admin_key_from_sources(None, Some(&path)).unwrap(), key);
    assert_eq!(
        admin_key_from_sources(Some("inline-admin-key-value-32chars!!"), Some(&path)).unwrap(),
        "inline-admin-key-value-32chars!!"
    );

    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    let err = admin_key_from_sources(None, Some(&path)).unwrap_err();
    assert!(err.contains("permissions"), "{err}");
    assert!(admin_key_from_sources(None, None).is_err());
}

#[tokio::test]
async fn test_initial_password_and_audit_offset() {
    let dir = TempDir::new().unwrap();
    let admin_key = "A".repeat(40);
    let mut env = HashMap::new();
    env.insert(
        "RELAYARR_STATE_DIR".into(),
        dir.path().to_string_lossy().to_string(),
    );
    env.insert(
        "RADARR_POLICY_FILE".into(),
        repo_policy_path().to_string_lossy().to_string(),
    );
    env.insert(
        "RELAYARR_ADMIN_KEY_FILE".into(),
        write_secret(&dir, "admin", &admin_key),
    );
    let state = Arc::new(GatewayState::new(env).expect("admin-key gateway"));
    let app = build_router(Arc::clone(&state));

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/settings/password")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::from(
                    r#"{"current_password":"","new_password":"first-password-123"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/auth/login")
                .body(Body::from(r#"{"password":"first-password-123"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/settings/password")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::from(
                    r#"{"current_password":"","new_password":"second-password-456"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    for raw in ["-1", "1000001", "99999999999999999999"] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/admin/api/audit?offset={raw}"))
                    .header("X-Relayarr-Admin-Key", &admin_key)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "offset {raw}");
    }
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/audit?offset=0")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

fn admin_only_env(dir: &TempDir, admin_port: Option<&str>) -> (HashMap<String, String>, String) {
    let admin_key = "A".repeat(40);
    let mut env = HashMap::new();
    env.insert(
        "RELAYARR_STATE_DIR".into(),
        dir.path().to_string_lossy().to_string(),
    );
    env.insert(
        "RELAYARR_ADMIN_KEY_FILE".into(),
        write_secret(dir, "admin", &admin_key),
    );
    env.insert("RELAY_PORT".into(), "8791".into());
    if let Some(port) = admin_port {
        env.insert("RELAY_ADMIN_PORT".into(), port.to_string());
    }
    (env, admin_key)
}

async fn oneshot_status(app: &Router, uri: &str) -> StatusCode {
    app.clone()
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap()
        .status()
}

async fn read_json(resp: axum::http::Response<Body>) -> Value {
    serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap()
}

#[test]
fn test_parse_listeners_admin_port() {
    let mut env = HashMap::new();
    let plan = super::parse_listeners(&env).unwrap();
    assert!(plan.admin.is_none());
    assert_eq!(plan.data.port(), 8791);

    env.insert("RELAY_ADMIN_PORT".into(), "8791".into());
    assert!(super::parse_listeners(&env).unwrap().admin.is_none());

    env.insert("RELAY_ADMIN_PORT".into(), "".into());
    assert!(super::parse_listeners(&env).unwrap().admin.is_none());

    env.insert("RELAY_ADMIN_PORT".into(), "8790".into());
    let plan = super::parse_listeners(&env).unwrap();
    assert_eq!(plan.admin.unwrap().port(), 8790);
    assert_eq!(plan.admin.unwrap().ip().to_string(), "127.0.0.1");
    assert_eq!(plan.data.port(), 8791);

    env.insert("RELAY_ADMIN_BIND".into(), "0.0.0.0".into());
    let plan = super::parse_listeners(&env).unwrap();
    assert_eq!(plan.admin.unwrap().ip().to_string(), "0.0.0.0");
    assert_eq!(plan.data.ip().to_string(), "127.0.0.1");

    env.insert("RELAY_ADMIN_PORT".into(), "0".into());
    assert!(super::parse_listeners(&env).is_err());
}

#[tokio::test]
async fn test_admin_port_equal_to_data_port_stays_combined() {
    let dir = TempDir::new().unwrap();
    let (env, _) = admin_only_env(&dir, Some("8791"));
    let state = GatewayState::new(env).expect("equal ports");
    assert!(!state.current().runtime.listeners_split);
}

#[tokio::test]
async fn test_single_listener_serves_both_planes() {
    let dir = TempDir::new().unwrap();
    let (env, admin_key) = admin_only_env(&dir, None);
    let state = Arc::new(GatewayState::new(env).expect("single listener"));
    assert!(!state.current().runtime.listeners_split);
    let app = build_router(state);

    assert_eq!(
        oneshot_status(&app, "/healthz").await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        oneshot_status(&app, "/radarr/api/v3/system/status").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        oneshot_status(&app, "/sonarr/api/v3/system/status").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        oneshot_status(&app, "/tautulli/api/v2").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/status")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(resp.status(), StatusCode::NOT_FOUND);

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/admin/api/seerr/servers")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .header("host", "relayarr.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    assert!(body["error"].is_null());
    assert_eq!(
        body["target"]["radarr"]["hostname"],
        json!("relayarr.example.com")
    );
    assert_eq!(body["target"]["radarr"]["port"], json!(80));
    assert_eq!(body["target"]["radarr"]["urlBase"], json!("/radarr"));
}

#[tokio::test]
async fn test_split_listeners_isolate_planes() {
    let dir = TempDir::new().unwrap();
    let (env, admin_key) = admin_only_env(&dir, Some("8790"));
    let state = Arc::new(GatewayState::new(env).expect("split gateway"));
    assert!(state.current().runtime.listeners_split);

    let data = build_data_router(Arc::clone(&state));
    let admin = build_admin_router(state);

    for uri in ["/", "/healthz", "/admin", "/admin/ui/", "/admin/api/status"] {
        assert_eq!(
            oneshot_status(&data, uri).await,
            StatusCode::NOT_FOUND,
            "{uri} on the data plane"
        );
    }
    assert_eq!(
        oneshot_status(&data, "/radarr/api/v3/system/status").await,
        StatusCode::SERVICE_UNAVAILABLE
    );

    for uri in [
        "/healthz",
        "/radarr/api/v3/system/status",
        "/sonarr/api/v3/system/status",
        "/tautulli/api/v2",
    ] {
        assert_eq!(
            oneshot_status(&admin, uri).await,
            StatusCode::NOT_FOUND,
            "{uri} on the admin plane"
        );
    }
    assert_eq!(oneshot_status(&admin, "/").await, StatusCode::FOUND);

    let resp = admin
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/seerr/servers")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .header("host", "relayarr.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    assert!(body["error"].is_null(), "{body}");
    assert_eq!(
        body["target"]["radarr"]["hostname"],
        json!("relayarr.example.com")
    );
    assert_eq!(body["target"]["radarr"]["port"], json!(8791));
    assert_eq!(body["target"]["radarr"]["useSsl"], json!(false));
    assert_eq!(body["target"]["radarr"]["urlBase"], json!("/radarr"));
    assert_eq!(body["target"]["sonarr"]["urlBase"], json!("/sonarr"));
    assert_eq!(body["target"]["tautulli"]["urlBase"], json!("/tautulli"));

    let resp = admin
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/admin/api/settings")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"app":{"url":"https://relay.example.com"}}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "{}", read_json(resp).await);

    let resp = admin
        .oneshot(
            Request::builder()
                .uri("/admin/api/seerr/servers")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    assert!(body["error"].is_null(), "{body}");
    assert_eq!(
        body["target"]["radarr"]["hostname"],
        json!("relay.example.com")
    );
    assert_eq!(body["target"]["radarr"]["port"], json!(8791));
    assert_eq!(body["target"]["radarr"]["useSsl"], json!(true));
    assert_eq!(body["target"]["radarr"]["urlBase"], json!("/radarr"));
}

#[tokio::test]
async fn test_radarr_save_without_roots_stays_visible() {
    let dir = TempDir::new().unwrap();
    let (env, admin_key) = admin_only_env(&dir, None);
    let state = Arc::new(GatewayState::new(env).expect("admin gateway"));
    let app = build_admin_router(Arc::clone(&state));

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/admin/api/settings")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"services":{"radarr":{"url":"http://127.0.0.1:7878/api/v3","backend_key":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},"seerr":{"url":"https://seerr.example.com","api_key":"seerr-admin-key-ok"}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "{}", read_json(resp).await);
    let active = state.current();
    let radarr = active
        .runtime
        .radarr
        .as_ref()
        .expect("radarr stays configured");
    assert!(radarr.allowed_root_folders.is_empty());

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/settings")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = read_json(resp).await;
    assert_eq!(
        body["services"]["radarr"]["url"],
        json!("http://127.0.0.1:7878/api/v3")
    );
    assert_eq!(body["services"]["radarr"]["key"]["set"], json!(true));

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/api/seerr/auto-configure")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"services":["sonarr","tautulli"]}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    let body = read_json(resp).await;
    assert_eq!(body["results"]["sonarr"]["action"], json!("not_configured"));
    assert_eq!(
        body["results"]["tautulli"]["action"],
        json!("not_configured")
    );
    assert!(body["results"].get("radarr").is_none());

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/api/seerr/auto-configure")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let body = read_json(resp).await;
    assert_eq!(
        body["error"],
        json!("Set the Application URL so Seerr can be enrolled.")
    );
}

#[tokio::test]
async fn test_mcp_uses_admin_port_and_stays_off_the_data_plane() {
    let dir = TempDir::new().unwrap();
    let (env, admin_key) = admin_only_env(&dir, Some("8790"));
    let state = Arc::new(GatewayState::new(env).expect("admin gateway"));
    let admin = build_admin_router(Arc::clone(&state));
    let data = build_data_router(state);

    let off = admin
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(off.status(), StatusCode::NOT_FOUND);

    let saved = admin
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/admin/api/settings")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"mcp":{"enabled":true}}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(saved.status(), StatusCode::OK, "{}", read_json(saved).await);

    let denied = admin
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);

    let init = admin
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", format!("Bearer {admin_key}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(init.status(), StatusCode::OK);
    let body = read_json(init).await;
    assert_eq!(body["result"]["serverInfo"]["name"], json!("relayarr"));

    let leaked = data
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", format!("Bearer {admin_key}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(leaked.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_short_upstream_json_returns_error() {
    use axum::body::Bytes;
    use axum::http::HeaderMap;

    use crate::metadata::MetadataClassifier;
    use crate::radarr::{RadarrAdapter, RadarrConfig};
    use crate::sonarr::{SonarrAdapter, SonarrConfig};

    let caller = "C".repeat(36);
    let backend = "B".repeat(36);

    let radarr_mock = Router::new().route("/api/v3/movie/5", get(|| async { Json(json!({})) }));
    let r_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r_addr = r_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(r_listener, radarr_mock).await;
    });
    let dir = TempDir::new().unwrap();
    let radarr = RadarrAdapter::new(
        RadarrConfig {
            upstream_url: format!("http://{r_addr}/api/v3"),
            caller_key: caller.clone(),
            backend_key: backend.clone(),
            shared_caller_key: String::new(),
            state_path: dir.path().join("radarr.db"),
            upstream_host: None,
            request_timeout: 5.0,
            max_body_bytes: 1024 * 1024,
            allowed_root_folders: vec!["/movies".into()],
            allowed_tag_ids: vec![],
            minimum_availability: "released".into(),
        },
        MetadataClassifier {
            policy_path: repo_policy_path(),
            upstream_url: format!("http://{r_addr}/api/v3"),
            backend_key: backend.clone(),
            upstream_host: None,
            timeout_secs: 5.0,
            rules_store: None,
            seerr: None,
        },
        None,
        None,
        None,
    )
    .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert("x-api-key", caller.parse().unwrap());
    let resp = radarr
        .handle(
            Method::POST,
            "/radarr/api/v3/command".parse().unwrap(),
            headers,
            Bytes::from(r#"{"name":"MoviesSearch","movieIds":[5]}"#),
        )
        .await;
    assert!(resp.status().is_client_error() || resp.status().is_server_error());

    let sonarr_mock = Router::new().route("/api/v3/series/3", get(|| async { Json(json!({})) }));
    let s_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s_addr = s_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(s_listener, sonarr_mock).await;
    });
    let sonarr = SonarrAdapter::new(
        SonarrConfig {
            upstream_url: format!("http://{s_addr}/api/v3"),
            caller_key: caller.clone(),
            backend_key: backend,
            shared_caller_key: String::new(),
            state_path: dir.path().join("sonarr.db"),
            allowed_root_folders: vec!["/tv".into()],
            request_timeout: 5.0,
        },
        None,
        None,
        None,
        None,
    )
    .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert("x-api-key", caller.parse().unwrap());
    let resp = sonarr
        .handle(
            Method::PUT,
            "/sonarr/api/v3/series".parse().unwrap(),
            headers,
            Bytes::from(r#"{"id":3,"monitored":true,"seasons":[]}"#),
        )
        .await;
    assert!(resp.status().is_client_error() || resp.status().is_server_error());
}

#[test]
fn test_broken_caller_key_and_smtp_files_fail_startup() {
    let dir = TempDir::new().unwrap();
    let seerr = "E".repeat(40);
    fs::write(
        dir.path().join("settings.json"),
        format!(r#"{{"gateway":{{"seerr_key":"{seerr}"}}}}"#),
    )
    .unwrap();
    let caller_path = dir.path().join("radarr-caller");
    fs::write(&caller_path, "R".repeat(36)).unwrap();
    fs::set_permissions(&caller_path, fs::Permissions::from_mode(0o644)).unwrap();
    let backend = write_secret(&dir, "radarr-backend", &"r".repeat(36));
    let mut env = HashMap::new();
    env.insert(
        "RELAYARR_STATE_DIR".into(),
        dir.path().to_string_lossy().to_string(),
    );
    env.insert("RADARR_URL".into(), "http://127.0.0.1:9/api/v3".into());
    env.insert(
        "RADARR_CALLER_KEY_FILE".into(),
        caller_path.to_string_lossy().to_string(),
    );
    env.insert("RADARR_KEY_FILE".into(), backend);
    let err = match load_gateway_runtime(&env, None, None) {
        Err(e) => e,
        Ok(_) => panic!("broken caller key file must fail startup"),
    };
    assert!(
        err.contains("permissions") || err.contains("Secret file"),
        "{err}"
    );

    let dir = TempDir::new().unwrap();
    let admin = write_secret(&dir, "admin", &"A".repeat(40));
    let smtp = dir.path().join("smtp-link");
    std::os::unix::fs::symlink("/etc/hostname", &smtp).unwrap();
    let mut env = HashMap::new();
    env.insert(
        "RELAYARR_STATE_DIR".into(),
        dir.path().to_string_lossy().to_string(),
    );
    env.insert("RELAYARR_ADMIN_KEY_FILE".into(), admin);
    env.insert("RELAYARR_SMTP_HOST".into(), "smtp.example.com".into());
    env.insert(
        "RELAYARR_SMTP_PASSWORD_FILE".into(),
        smtp.to_string_lossy().to_string(),
    );
    let err = match load_gateway_runtime(&env, None, None) {
        Err(e) => e,
        Ok(_) => panic!("smtp password symlink must fail startup"),
    };
    assert!(
        err.contains("symlink") || err.contains("Unable to open") || err.contains("Secret file"),
        "{err}"
    );
}

#[tokio::test]
async fn test_seerr_servers_override_requires_key_and_valid_url() {
    use std::sync::Mutex;

    fn mock_seerr_router(seen_keys: Arc<Mutex<Vec<String>>>) -> Router {
        let k1 = Arc::clone(&seen_keys);
        let k2 = Arc::clone(&seen_keys);
        let k3 = seen_keys;
        Router::new()
            .route(
                "/api/v1/settings/radarr",
                get(move |headers: axum::http::HeaderMap| {
                    let k = Arc::clone(&k1);
                    async move {
                        let key = headers
                            .get("x-api-key")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        k.lock().unwrap().push(key);
                        Json(json!([]))
                    }
                }),
            )
            .route(
                "/api/v1/settings/sonarr",
                get(move |headers: axum::http::HeaderMap| {
                    let k = Arc::clone(&k2);
                    async move {
                        let key = headers
                            .get("x-api-key")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        k.lock().unwrap().push(key);
                        Json(json!([]))
                    }
                }),
            )
            .route(
                "/api/v1/settings/tautulli",
                get(move |headers: axum::http::HeaderMap| {
                    let k = Arc::clone(&k3);
                    async move {
                        let key = headers
                            .get("x-api-key")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        k.lock().unwrap().push(key);
                        Json(json!({}))
                    }
                }),
            )
    }

    let saved_keys = Arc::new(Mutex::new(Vec::<String>::new()));
    let saved_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let saved_addr = saved_listener.local_addr().unwrap();
    let saved_router = mock_seerr_router(Arc::clone(&saved_keys));
    tokio::spawn(async move {
        let _ = axum::serve(saved_listener, saved_router).await;
    });
    let saved_url = format!("http://{saved_addr}");

    let other_keys = Arc::new(Mutex::new(Vec::<String>::new()));
    let other_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let other_addr = other_listener.local_addr().unwrap();
    let other_router = mock_seerr_router(Arc::clone(&other_keys));
    tokio::spawn(async move {
        let _ = axum::serve(other_listener, other_router).await;
    });
    let other_url = format!("http://{other_addr}");

    let dir = TempDir::new().unwrap();
    let (env, admin_key) = admin_only_env(&dir, None);
    let state = Arc::new(GatewayState::new(env).expect("admin gateway"));
    let app = build_admin_router(state);

    let saved_key = "s".repeat(32);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/admin/api/settings")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "app": { "url": format!("http://{saved_addr}") },
                        "seerr": { "url": saved_url, "api_key": saved_key }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "{}", read_json(resp).await);

    // Different URL without api_key (or blank api_key) must never receive the saved key.
    for payload in [
        json!({ "url": other_url }),
        json!({ "url": other_url, "api_key": "   " }),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/admin/api/seerr/servers")
                    .header("X-Relayarr-Admin-Key", &admin_key)
                    .header("content-type", "application/json")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body = read_json(resp).await;
        assert_eq!(
            body["error"],
            json!("API key required when testing a different URL")
        );
    }
    assert!(other_keys.lock().unwrap().is_empty());

    // Different URL with an explicit api_key succeeds and sends only the supplied key.
    let override_key = "o".repeat(32);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/seerr/servers")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "url": other_url, "api_key": override_key }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    {
        let seen = other_keys.lock().unwrap();
        assert_eq!(seen.len(), 3);
        assert!(seen.iter().all(|k| k == &override_key));
    }

    // Same saved URL (even with trailing slash) without api_key still reuses the saved key.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/seerr/servers")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "url": format!("{saved_url}/") }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    {
        let seen = saved_keys.lock().unwrap();
        assert_eq!(seen.len(), 3);
        assert!(seen.iter().all(|k| k == &saved_key));
    }

    // Invalid URLs are rejected before making any outbound call.
    let bad_urls = [
        format!("ftp://{other_addr}"),
        format!("http://u:p@{other_addr}"),
        format!("{other_url}?x=1"),
    ];
    for bad_url in &bad_urls {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/admin/api/seerr/servers")
                    .header("X-Relayarr-Admin-Key", &admin_key)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "url": bad_url, "api_key": override_key }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "url {bad_url}");
    }

    // Malformed, non-object, duplicate-key, or oversized JSON is rejected instead of falling back.
    let oversized = format!(r#"{{"url":"{}"}}"#, "a".repeat(5000));
    let dup_keys = format!(r#"{{"url":"{saved_url}","url":"{other_url}"}}"#);
    for bad_body in ["{not-json", "[]", dup_keys.as_str(), oversized.as_str()] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/admin/api/seerr/servers")
                    .header("X-Relayarr-Admin-Key", &admin_key)
                    .header("content-type", "application/json")
                    .body(Body::from(bad_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "body {bad_body}");
        let body = read_json(resp).await;
        assert_eq!(body["error"], json!("invalid json"));
    }
}

#[test]
fn test_preseeded_password_skips_setup_token() {
    let dir = TempDir::new().unwrap();
    let mut env = HashMap::new();
    env.insert(
        "RELAYARR_STATE_DIR".into(),
        dir.path().to_string_lossy().to_string(),
    );
    env.insert(
        "RADARR_POLICY_FILE".into(),
        repo_policy_path().to_string_lossy().to_string(),
    );
    env.insert(
        "RELAYARR_ADMIN_PASSWORD".into(),
        "preseeded-password-123".into(),
    );
    let rt = load_gateway_runtime(&env, None, None).expect("preseeded init");
    assert!(rt.startup_setup_token.is_none());
    assert!(!dir.path().join(".setup-token.sha256").exists());
}

#[tokio::test]
async fn test_env_secrets_precedence_and_rotation() {
    let local_url =
        |scheme: &str, port: u16, path: &str| format!("{scheme}://127.0.0.1:{port}{path}");
    let random_pass = || {
        let mut buf = [0u8; 16];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut buf);
        buf.iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    let dir = TempDir::new().unwrap();
    let saved_pass = random_pass();
    let env_pass = random_pass();
    let new_pass = random_pass();
    let saved_pass_hash = hash_password(&saved_pass);
    let saved_seerr_key = "S".repeat(36);
    let saved_r_backend = "a".repeat(36);
    let saved_r_caller = "b".repeat(36);
    let saved_s_backend = "c".repeat(36);
    let saved_s_caller = "d".repeat(36);
    let saved_t_backend = "e".repeat(36);
    let saved_t_caller = "f".repeat(36);
    let saved_issuer = local_url("https", 9443, "");

    // Seed settings.json with saved credentials and OIDC/SMTP config.
    let store = SettingsStore::open(dir.path().join("settings.json")).unwrap();
    store
        .update(&json!({
            "admin": {
                "password_hash": saved_pass_hash,
                "oidc_issuer": saved_issuer,
                "oidc_client_id": "saved-client",
                "oidc_allowed_users": "saved-user"
            },
            "gateway": {
                "seerr_key": saved_seerr_key
            },
            "services": {
                "radarr": {
                    "url": local_url("http", 7878, "/api/v3"),
                    "backend_key": saved_r_backend,
                    "caller_key": saved_r_caller
                },
                "sonarr": {
                    "url": local_url("http", 8989, "/api/v3"),
                    "backend_key": saved_s_backend,
                    "caller_key": saved_s_caller
                },
                "tautulli": {
                    "url": local_url("http", 8181, "/api/v2"),
                    "backend_key": saved_t_backend,
                    "caller_key": saved_t_caller
                }
            },
            "smtp": {
                "host": "127.0.0.1",
                "port": 2525,
                "username": "saved-smtp",
                "password": "saved-smtp-password",
                "from": "saved@localhost",
                "to": ["dest@localhost"]
            }
        }))
        .unwrap();

    // 1. With no env/file set, saved values remain effective.
    let mut base_env = HashMap::new();
    base_env.insert(
        "RELAYARR_STATE_DIR".into(),
        dir.path().to_string_lossy().to_string(),
    );
    base_env.insert(
        "RADARR_POLICY_FILE".into(),
        repo_policy_path().to_string_lossy().to_string(),
    );
    let rt_saved = load_gateway_runtime(&base_env, None, None).unwrap();
    assert!(rt_saved.env_managed.is_empty());
    assert_eq!(rt_saved.seerr_key, saved_seerr_key);
    assert_eq!(
        rt_saved.radarr.as_ref().unwrap().backend_key,
        saved_r_backend
    );
    assert_eq!(rt_saved.radarr.as_ref().unwrap().caller_key, saved_r_caller);
    assert_eq!(
        rt_saved.sonarr.as_ref().unwrap().backend_key,
        saved_s_backend
    );
    assert_eq!(rt_saved.sonarr.as_ref().unwrap().caller_key, saved_s_caller);
    assert_eq!(
        rt_saved.tautulli.as_ref().unwrap().backend_key,
        saved_t_backend
    );
    assert_eq!(
        rt_saved.tautulli.as_ref().unwrap().caller_key,
        saved_t_caller
    );
    {
        let admin = rt_saved.admin.as_ref().unwrap().read().await;
        assert!(verify_password(&saved_pass, &admin.password_hash));
        assert_eq!(admin.oidc_issuer, saved_issuer);
        assert_eq!(admin.oidc_client_id, "saved-client");
    }

    // 2. With env/file set alongside different saved values, env/file wins across every secret type.
    let env_admin_key = "A".repeat(40);
    let env_seerr_key = "E".repeat(36);
    let env_r_backend = "1".repeat(36);
    let env_r_caller = "2".repeat(36);
    let env_s_backend = "3".repeat(36);
    let env_s_caller = "4".repeat(36);
    let env_t_backend = "5".repeat(36);
    let env_t_caller = "6".repeat(36);
    let env_issuer = local_url("https", 8443, "");

    let admin_key_path = write_secret(&dir, "env-admin-key", &env_admin_key);
    let r_caller_path = write_secret(&dir, "env-r-caller", &env_r_caller);

    let mut env = base_env.clone();
    env.insert("RELAYARR_ADMIN_KEY_FILE".into(), admin_key_path.clone());
    env.insert("RELAYARR_ADMIN_PASSWORD".into(), env_pass.clone());
    env.insert("RELAYARR_OIDC_ISSUER".into(), env_issuer.clone());
    env.insert("RELAYARR_OIDC_CLIENT_ID".into(), "env-client".into());
    env.insert(
        "RELAYARR_SEERR_KEY_FILE".into(),
        write_secret(&dir, "env-seerr-key", &env_seerr_key),
    );
    env.insert(
        "RADARR_KEY_FILE".into(),
        write_secret(&dir, "env-r-backend", &env_r_backend),
    );
    env.insert("RADARR_CALLER_KEY_FILE".into(), r_caller_path.clone());
    env.insert(
        "SONARR_KEY_FILE".into(),
        write_secret(&dir, "env-s-backend", &env_s_backend),
    );
    env.insert(
        "SONARR_CALLER_KEY_FILE".into(),
        write_secret(&dir, "env-s-caller", &env_s_caller),
    );
    env.insert(
        "TAUTULLI_KEY_FILE".into(),
        write_secret(&dir, "env-t-backend", &env_t_backend),
    );
    env.insert(
        "TAUTULLI_CALLER_KEY_FILE".into(),
        write_secret(&dir, "env-t-caller", &env_t_caller),
    );
    env.insert(
        "RELAYARR_SMTP_PASSWORD_FILE".into(),
        write_secret(&dir, "env-smtp-pass", &"p".repeat(36)),
    );

    let state = Arc::new(GatewayState::new(env).expect("env-override gateway"));
    let rt = state.current().runtime.clone();
    assert_eq!(rt.seerr_key, env_seerr_key);
    assert_eq!(rt.radarr.as_ref().unwrap().backend_key, env_r_backend);
    assert_eq!(rt.radarr.as_ref().unwrap().caller_key, env_r_caller);
    assert_eq!(rt.sonarr.as_ref().unwrap().backend_key, env_s_backend);
    assert_eq!(rt.sonarr.as_ref().unwrap().caller_key, env_s_caller);
    assert_eq!(rt.tautulli.as_ref().unwrap().backend_key, env_t_backend);
    assert_eq!(rt.tautulli.as_ref().unwrap().caller_key, env_t_caller);
    for (field, expected_var) in [
        ("admin.admin_key", "RELAYARR_ADMIN_KEY_FILE"),
        ("admin.password_hash", "RELAYARR_ADMIN_PASSWORD"),
        ("admin.oidc_issuer", "RELAYARR_OIDC_ISSUER"),
        ("admin.oidc_client_id", "RELAYARR_OIDC_CLIENT_ID"),
        ("gateway.seerr_key", "RELAYARR_SEERR_KEY_FILE"),
        ("services.radarr.backend_key", "RADARR_KEY_FILE"),
        ("services.radarr.caller_key", "RADARR_CALLER_KEY_FILE"),
        ("services.sonarr.backend_key", "SONARR_KEY_FILE"),
        ("services.sonarr.caller_key", "SONARR_CALLER_KEY_FILE"),
        ("services.tautulli.backend_key", "TAUTULLI_KEY_FILE"),
        ("services.tautulli.caller_key", "TAUTULLI_CALLER_KEY_FILE"),
        ("smtp.password", "RELAYARR_SMTP_PASSWORD_FILE"),
    ] {
        assert_eq!(
            rt.env_managed.get(field).map(String::as_str),
            Some(expected_var),
            "env_managed[{field}]"
        );
    }

    let app = build_admin_router(Arc::clone(&state));

    // Saved password is rejected; env password succeeds.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(json!({"password": saved_pass}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(json!({"password": env_pass}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 3. GET /admin/api/settings exposes env_managed; PUT/password/roll-key reject env-managed edits.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/settings")
                .header("X-Relayarr-Admin-Key", &env_admin_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let view = read_json(resp).await;
    assert_eq!(
        view["env_managed"]["services.radarr.backend_key"],
        json!("RADARR_KEY_FILE")
    );
    assert_eq!(
        view["env_managed"]["smtp.password"],
        json!("RELAYARR_SMTP_PASSWORD_FILE")
    );
    assert_eq!(view["smtp"]["password_set"], json!(true));

    for (payload, expected_var) in [
        (
            json!({"services": {"radarr": {"backend_key": "z".repeat(36)}}}),
            "RADARR_KEY_FILE",
        ),
        (
            json!({"admin": {"oidc_issuer": local_url("https", 7443, "")}}),
            "RELAYARR_OIDC_ISSUER",
        ),
        (
            json!({"smtp": {"password": "override-attempt"}}),
            "RELAYARR_SMTP_PASSWORD_FILE",
        ),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/admin/api/settings")
                    .header("X-Relayarr-Admin-Key", &env_admin_key)
                    .header("content-type", "application/json")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body = read_json(resp).await;
        assert!(
            body["error"].as_str().unwrap_or("").contains(expected_var),
            "expected {expected_var} in {body}"
        );
    }

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/settings/password")
                .header("X-Relayarr-Admin-Key", &env_admin_key)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"current_password": env_pass, "new_password": new_pass}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = read_json(resp).await;
    assert!(
        body["error"]
            .as_str()
            .unwrap_or("")
            .contains("RELAYARR_ADMIN_PASSWORD"),
        "{body}"
    );

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/seerr/roll-key")
                .header("X-Relayarr-Admin-Key", &env_admin_key)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"service":"radarr"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = read_json(resp).await;
    assert!(
        body["error"]
            .as_str()
            .unwrap_or("")
            .contains("RADARR_CALLER_KEY_FILE"),
        "{body}"
    );

    // setup-check surfaces env-managed settings
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/setup-check")
                .header("X-Relayarr-Admin-Key", &env_admin_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let setup = read_json(resp).await;
    let env_check = setup["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == json!("env-managed settings"))
        .expect("setup-check should list env-managed settings");
    assert_eq!(
        env_check["fields"]["services.radarr.backend_key"],
        json!("RADARR_KEY_FILE")
    );

    // 4. Saving an unrelated setting strips stale shadow copies of env-managed fields from settings.json.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/admin/api/settings")
                .header("X-Relayarr-Admin-Key", &env_admin_key)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"runtime":{"radarr_timeout":19}}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "{}", read_json(resp).await);
    let persisted = state.current().runtime.settings_store.snapshot();
    assert_eq!(persisted["services"]["radarr"]["backend_key"], json!(""));
    assert_eq!(persisted["services"]["radarr"]["caller_key"], json!(""));
    assert_eq!(persisted["gateway"]["seerr_key"], json!(""));
    assert!(persisted["admin"].get("password_hash").is_none());
    assert!(persisted["admin"].get("oidc_issuer").is_none());
    assert_eq!(persisted["smtp"]["password"], json!(""));

    // 5. Rotating a *_FILE secret + hot_reload immediately revokes the old secret.
    let rotated_admin_key = "Z".repeat(40);
    let rotated_r_caller = "9".repeat(36);
    fs::write(&admin_key_path, &rotated_admin_key).unwrap();
    fs::write(&r_caller_path, &rotated_r_caller).unwrap();
    state.hot_reload().expect("hot_reload after rotation");

    assert_eq!(
        state.current().runtime.radarr.as_ref().unwrap().caller_key,
        rotated_r_caller
    );

    let old_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/status")
                .header("X-Relayarr-Admin-Key", &env_admin_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(old_resp.status(), StatusCode::UNAUTHORIZED);

    let new_resp = app
        .oneshot(
            Request::builder()
                .uri("/admin/api/status")
                .header("X-Relayarr-Admin-Key", &rotated_admin_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(new_resp.status(), StatusCode::OK);
}

#[tokio::test(flavor = "current_thread")]
async fn test_startup_summary_and_proxy_admin_logging() {
    use std::io::Write;
    use std::sync::Mutex;

    #[derive(Clone, Default)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);
    impl Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedBuf {
        type Writer = SharedBuf;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    let random_key = || {
        let mut buf = [0u8; 20];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut buf);
        buf.iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    let local_url =
        |scheme: &str, addr: std::net::SocketAddr, path: &str| format!("{scheme}://{addr}{path}");

    // Mock live Radarr backend
    let radarr_mock = Router::new().route(
        "/api/v3/movie",
        get(|| async { Json(json!([{"id": 1, "title": "Dune"}])) }),
    );
    let r_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r_addr = r_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(r_listener, radarr_mock).await;
    });

    // Bind and immediately drop a TCP listener to get an unreachable port for Sonarr
    let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let dir = TempDir::new().unwrap();
    let admin_key = random_key();
    let r_caller = random_key();
    let r_backend = random_key();
    let s_caller = random_key();
    let s_backend = random_key();

    let mut env = HashMap::new();
    env.insert(
        "RELAYARR_STATE_DIR".into(),
        dir.path().to_string_lossy().to_string(),
    );
    env.insert(
        "RADARR_POLICY_FILE".into(),
        repo_policy_path().to_string_lossy().to_string(),
    );
    env.insert(
        "RELAYARR_ADMIN_KEY_FILE".into(),
        write_secret(&dir, "admin", &admin_key),
    );
    env.insert("RADARR_URL".into(), local_url("http", r_addr, "/api/v3"));
    env.insert(
        "RADARR_CALLER_KEY_FILE".into(),
        write_secret(&dir, "r-caller", &r_caller),
    );
    env.insert(
        "RADARR_KEY_FILE".into(),
        write_secret(&dir, "r-backend", &r_backend),
    );
    env.insert("SONARR_URL".into(), local_url("http", dead_addr, "/api/v3"));
    env.insert(
        "SONARR_CALLER_KEY_FILE".into(),
        write_secret(&dir, "s-caller", &s_caller),
    );
    env.insert(
        "SONARR_KEY_FILE".into(),
        write_secret(&dir, "s-backend", &s_backend),
    );
    env.insert("RELAY_PORT".into(), "8791".into());
    env.insert("RELAY_ADMIN_PORT".into(), "8790".into());
    env.insert("RELAYARR_TRUST_PROXY".into(), "true".into());

    let state = Arc::new(GatewayState::new(env.clone()).expect("gateway init"));
    let plan = super::parse_listeners(&env).unwrap();

    // 1. Startup summary lists configured backends and includes no secrets.
    let summary = super::format_startup_summary(&state.current().runtime, &plan);
    let summary_text = summary.join("\n");
    assert!(summary_text.contains("data plane on"), "{summary_text}");
    assert!(summary_text.contains("admin plane on"), "{summary_text}");
    assert!(summary_text.contains("state_dir:"), "{summary_text}");
    assert!(
        summary_text.contains(&format!(
            "radarr: configured ({})",
            local_url("http", r_addr, "/api/v3")
        )),
        "{summary_text}"
    );
    assert!(
        summary_text.contains(&format!(
            "sonarr: configured ({})",
            local_url("http", dead_addr, "/api/v3")
        )),
        "{summary_text}"
    );
    assert!(
        summary_text.contains("tautulli: not configured"),
        "{summary_text}"
    );
    assert!(
        summary_text.contains("seerr: not configured"),
        "{summary_text}"
    );
    assert!(summary_text.contains("rules: 0 enabled"), "{summary_text}");
    assert!(summary_text.contains("mcp: off"), "{summary_text}");
    assert!(
        summary_text.contains("RELAYARR_TRUST_PROXY: on"),
        "{summary_text}"
    );
    for secret in [&admin_key, &r_caller, &r_backend, &s_caller, &s_backend] {
        assert!(
            !summary_text.contains(secret.as_str()),
            "secret leaked in summary"
        );
    }

    // Install a thread-local plain-text tracing subscriber matching main.rs.
    let buf = SharedBuf::default();
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new("info"))
        .with_ansi(false)
        .without_time()
        .with_target(false)
        .with_writer(buf.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let take_logs = || {
        let mut locked = buf.0.lock().unwrap();
        let out = String::from_utf8(locked.clone()).unwrap();
        locked.clear();
        out
    };

    let app = build_router(Arc::clone(&state));

    // 2. Successful data-plane GET with apikey query param logs 1 INFO line, strips apikey, no ANSI.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/radarr/api/v3/movie?apikey={r_caller}&tmdbId=550"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let logs = take_logs();
    let lines: Vec<&str> = logs.lines().collect();
    assert_eq!(lines.len(), 1, "expected 1 log line, got: {logs:?}");
    let line = lines[0];
    assert!(line.contains("INFO"), "{line}");
    assert!(
        line.contains("radarr GET /api/v3/movie?tmdbId=550 200 "),
        "{line}"
    );
    assert!(line.ends_with("ms"), "{line}");
    assert!(!line.contains('\x1b'), "must not contain ANSI: {line}");
    assert!(!line.contains(&r_caller), "query key leaked: {line}");
    assert!(!line.contains(&r_backend), "backend key leaked: {line}");

    // 2b. Proxied call sending both apikey query param and X-Api-Key header logs 1 line, leaking neither secret.
    let query_secret = random_key();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/radarr/api/v3/movie?apikey={query_secret}&tmdbId=550"
                ))
                .header("X-Api-Key", &r_caller)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let logs = take_logs();
    let lines: Vec<&str> = logs.lines().collect();
    assert_eq!(lines.len(), 1, "expected 1 log line, got: {logs:?}");
    let line = lines[0];
    assert!(line.contains("WARN"), "{line}");
    assert!(
        line.contains("radarr GET /api/v3/movie?tmdbId=550 401 "),
        "{line}"
    );
    assert!(!line.contains(&query_secret), "query key leaked: {line}");
    assert!(!line.contains(&r_caller), "header key leaked: {line}");
    assert!(!line.contains(&r_backend), "backend key leaked: {line}");

    // 3. Failed upstream call produces a WARN or ERROR line and no secret.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sonarr/api/v3/series")
                .header("X-Api-Key", &s_caller)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(resp.status().is_server_error(), "status {}", resp.status());
    let logs = take_logs();
    let lines: Vec<&str> = logs.lines().collect();
    assert_eq!(lines.len(), 1, "expected 1 log line, got: {logs:?}");
    let line = lines[0];
    assert!(line.contains("ERROR") || line.contains("WARN"), "{line}");
    assert!(line.contains("sonarr GET /api/v3/series "), "{line}");
    assert!(!line.contains(&s_caller), "caller key leaked: {line}");
    assert!(!line.contains(&s_backend), "backend key leaked: {line}");

    // 4. Successful admin GET produces no access line.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/status")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let logs = take_logs();
    assert!(
        logs.trim().is_empty(),
        "successful admin GET should not log, got: {logs:?}"
    );

    // 5. Admin mutation logs INFO and unauthorized admin request logs WARN, without secrets.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/admin/api/settings")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"runtime":{"radarr_timeout":18}}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let logs = take_logs();
    assert!(
        logs.contains("INFO") && logs.contains("admin PUT /admin/api/settings 200 "),
        "{logs:?}"
    );
    assert!(!logs.contains(&admin_key), "admin key leaked: {logs:?}");

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/admin/api/status")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let logs = take_logs();
    assert!(
        logs.contains("WARN") && logs.contains("admin GET /admin/api/status 401 "),
        "{logs:?}"
    );
}

#[tokio::test]
async fn test_mcp_connection_key_requires_mcp_enabled_while_script_keys_still_work() {
    let dir = TempDir::new().unwrap();
    let (env, admin_key) = admin_only_env(&dir, Some("8790"));
    let state = Arc::new(GatewayState::new(env).expect("admin gateway"));
    let admin = build_admin_router(Arc::clone(&state));

    // 1. While MCP is off, creating an MCP connection key is rejected with 409 Conflict.
    let resp = admin
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/api-keys")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"name":"bootstrap-2026-12-17","access":"full","mcp":true}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let body = read_json(resp).await;
    assert!(
        body["error"]
            .as_str()
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains("turn mcp on"),
        "{body}"
    );

    // 2. While MCP is off, creating a normal script API key still succeeds, and /mcp stays 404.
    let resp = admin
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/api-keys")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"name":"script-key","access":"read"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let script_key = read_json(resp).await["key"].as_str().unwrap().to_string();

    let resp = admin
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("authorization", format!("Bearer {script_key}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // 3. Turn MCP on -> MCP connection creation succeeds and key appears in the shared API key list.
    let resp = admin
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/admin/api/settings")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"mcp":{"enabled":true}}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = admin
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/api-keys")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"name":"bootstrap-2026-12-17","access":"full","mcp":true}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let mcp_key = read_json(resp).await["key"].as_str().unwrap().to_string();

    let list_resp = admin
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/api-keys")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let keys = read_json(list_resp).await["keys"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(keys.len(), 2);
    assert!(keys.iter().all(|k| k["revoked"] == json!(false)));

    // 4. Turning MCP off closes /mcp without revoking keys; turning it back on restores access.
    let resp = admin
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/admin/api/settings")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"mcp":{"enabled":false}}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = admin
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("authorization", format!("Bearer {mcp_key}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    let resp = admin
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/admin/api/settings")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"mcp":{"enabled":true}}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = admin
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header("authorization", format!("Bearer {mcp_key}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_demo_policy_warning_in_setup_check() {
    let demo = load_policy(repo_policy_path()).expect("shipped policy.json should load");
    assert!(
        demo.is_demo,
        "shipped config/policy.json must be marked demo"
    );

    // 1. Setup check warns when loaded policy is the shipped demo snapshot.
    let dir = TempDir::new().unwrap();
    let (mut env, admin_key) = admin_only_env(&dir, None);
    env.insert(
        "RADARR_POLICY_FILE".into(),
        repo_policy_path().to_string_lossy().to_string(),
    );
    let state = Arc::new(GatewayState::new(env).expect("demo policy gateway"));
    let app = build_admin_router(state);
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/admin/api/setup-check")
                .header("X-Relayarr-Admin-Key", &admin_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    let demo_check = body["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == json!("policy snapshot"))
        .expect("setup-check must warn on shipped demo policy");
    assert_eq!(demo_check["ok"], json!(true));
    assert_eq!(demo_check["warning"], json!(true));

    // 2. Custom non-demo policy emits no demo warning.
    let custom_policy = dir.path().join("custom-policy.json");
    fs::write(
        &custom_policy,
        json!({
            "version": "prod-2026-01",
            "source_snapshot_approval": { "approved_by": "ops" },
            "approved_4k_tmdb_ids": [27205]
        })
        .to_string(),
    )
    .unwrap();
    assert!(
        !load_policy(&custom_policy).unwrap().is_demo,
        "custom policy should not be marked demo"
    );
    let (mut env2, admin_key2) = admin_only_env(&dir, None);
    env2.insert(
        "RADARR_POLICY_FILE".into(),
        custom_policy.to_string_lossy().to_string(),
    );
    let state2 = Arc::new(GatewayState::new(env2).expect("custom policy gateway"));
    let app2 = build_admin_router(state2);
    let resp2 = app2
        .oneshot(
            Request::builder()
                .uri("/admin/api/setup-check")
                .header("X-Relayarr-Admin-Key", &admin_key2)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let body2 = read_json(resp2).await;
    assert!(
        body2["checks"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["name"] != json!("policy snapshot")),
        "custom policy should not trigger demo policy warning"
    );
}

#[test]
fn test_readme_env_vars_match_source() {
    use std::collections::BTreeSet;
    use std::path::Path;

    fn is_env_var_name(s: &str) -> bool {
        if s == "RUST_LOG" {
            return true;
        }
        const PREFIXES: &[&str] = &[
            "RELAYARR_",
            "RELAY_",
            "RADARR_",
            "SONARR_",
            "TAUTULLI_",
            "MCP_",
            "DEV_",
        ];
        PREFIXES.iter().any(|p| s.starts_with(p))
            && s.len() > 4
            && s.bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    }

    fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                collect_rs_files(&path, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                if path.file_name().and_then(|n| n.to_str()) == Some("tests.rs") {
                    continue;
                }
                out.push(path);
            }
        }
    }

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut rs_files = Vec::new();
    collect_rs_files(&manifest_dir.join("src"), &mut rs_files);

    // Extract double-quoted env-var literals from non-test Rust source files.
    // Skip build-time `option_env!("RELAYARR_REVISION")` and inline `#[cfg(test)] mod tests { ... }`.
    let mut src_vars = BTreeSet::new();
    for file in rs_files {
        let raw = fs::read_to_string(&file).unwrap();
        let body = raw
            .split("#[cfg(test)]\nmod tests {")
            .next()
            .unwrap_or(&raw);
        if body.contains("try_from_default_env") {
            src_vars.insert("RUST_LOG".to_string());
        }
        let bytes = body.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'"' {
                let start = i + 1;
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' {
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                if i < bytes.len() {
                    let lit = &body[start..i];
                    if is_env_var_name(lit) && lit != "RELAYARR_REVISION" {
                        src_vars.insert(lit.to_string());
                    }
                }
            }
            i += 1;
        }
    }

    // Extract backticked env-var identifiers from the README Environment variables reference table.
    let readme = fs::read_to_string(manifest_dir.join("README.md")).unwrap();
    let start_marker = "<summary><strong>Environment variables reference</strong></summary>";
    let section_start = readme
        .find(start_marker)
        .expect("README.md must contain Environment variables reference");
    let section_tail = &readme[section_start..];
    let section_end = section_tail
        .find("</details>")
        .expect("Environment variables reference must end with </details>");
    let table = &section_tail[..section_end];

    let mut readme_vars = BTreeSet::new();
    for line in table.lines() {
        if !line.trim_start().starts_with('|') {
            continue;
        }
        let Some(first_col) = line.split('|').nth(1) else {
            continue;
        };
        let mut rest = first_col;
        while let Some(open) = rest.find('`') {
            let after = &rest[open + 1..];
            let Some(close) = after.find('`') else {
                break;
            };
            let token = &after[..close];
            if is_env_var_name(token) {
                readme_vars.insert(token.to_string());
            }
            rest = &after[close + 1..];
        }
    }

    // RELAYARR_IMAGE is explicitly documented as Compose-only (not read by the binary).
    let compose_only: BTreeSet<String> = ["RELAYARR_IMAGE".to_string()].into_iter().collect();

    let undocumented: Vec<&String> = src_vars.difference(&readme_vars).collect();
    let stale_in_readme: Vec<&String> = readme_vars
        .difference(&src_vars)
        .filter(|v| !compose_only.contains(*v))
        .collect();

    assert!(
        undocumented.is_empty(),
        "Environment variables read in src/ but missing from README.md reference: {undocumented:?}"
    );
    assert!(
        stale_in_readme.is_empty(),
        "Environment variables in README.md reference not read in src/: {stale_in_readme:?}"
    );
}

#[test]
fn test_extract_single_caller_key_rejects_malformed_and_ambiguous() {
    use axum::http::{HeaderMap, HeaderValue};

    use crate::util::{extract_single_caller_key, verify_caller_key};

    let key = "K".repeat(36);
    let shared = "S".repeat(36);

    // Single valid header (trimmed)
    let mut headers = HeaderMap::new();
    headers.insert("x-api-key", format!("  {key}  ").parse().unwrap());
    assert_eq!(extract_single_caller_key(&headers, &[]).unwrap(), key);

    // Single valid query param
    let pairs = vec![("apikey".to_string(), key.clone())];
    assert_eq!(
        extract_single_caller_key(&HeaderMap::new(), &pairs).unwrap(),
        key
    );

    // Missing credential
    assert!(extract_single_caller_key(&HeaderMap::new(), &[]).is_err());

    // Empty / whitespace-only header
    let mut empty_h = HeaderMap::new();
    empty_h.insert("x-api-key", HeaderValue::from_static("   "));
    assert!(extract_single_caller_key(&empty_h, &[]).is_err());

    // Non-UTF-8 header value fails closed
    let mut bad_utf8 = HeaderMap::new();
    bad_utf8.insert("x-api-key", HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap());
    assert!(extract_single_caller_key(&bad_utf8, &[]).is_err());
    // Even if a valid query param is also present, malformed header fails closed
    assert!(extract_single_caller_key(&bad_utf8, &pairs).is_err());

    // Duplicate header + query param (even with identical value) is rejected
    assert!(extract_single_caller_key(&headers, &pairs).is_err());

    // Multiple X-Api-Key headers are rejected
    let mut dup_h = HeaderMap::new();
    dup_h.append("x-api-key", key.parse().unwrap());
    dup_h.append("x-api-key", key.parse().unwrap());
    assert!(extract_single_caller_key(&dup_h, &[]).is_err());

    // verify_caller_key matches primary or shared, rejects empty/other
    assert!(verify_caller_key(&key, &key, &shared));
    assert!(verify_caller_key(&shared, &key, &shared));
    assert!(!verify_caller_key("wrong", &key, &shared));
    assert!(!verify_caller_key("", "", ""));
}

#[tokio::test]
async fn test_outbound_http_client_blocks_link_local_and_unspecified() {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use crate::util::build_outbound_http_client;

    let scheme = "http";
    let targets = [
        format!("{scheme}://{}/hook", Ipv4Addr::new(169, 254, 1, 1)),
        format!("{scheme}://{}/webhook", Ipv4Addr::UNSPECIFIED),
        format!("{scheme}://[{}]/webhook", Ipv6Addr::UNSPECIFIED),
    ];
    for url in &targets {
        assert!(
            build_outbound_http_client(url, 5.0).await.is_err(),
            "expected SSRF block for {url}"
        );
    }
}

#[test]
fn test_radarr_adapter_validates_upstream_url() {
    use std::net::Ipv4Addr;

    use crate::metadata::MetadataClassifier;
    use crate::radarr::{RadarrAdapter, RadarrConfig};

    let dir = TempDir::new().unwrap();
    let scheme = "http";
    let bad_urls = [
        format!("{scheme}://radarr.example.com/api/v3"),
        format!("{scheme}://{}:7878/api/v2", Ipv4Addr::LOCALHOST),
    ];
    for bad_url in &bad_urls {
        let res = RadarrAdapter::new(
            RadarrConfig {
                upstream_url: bad_url.clone(),
                caller_key: "C".repeat(36),
                backend_key: "B".repeat(36),
                shared_caller_key: String::new(),
                state_path: dir.path().join("radarr.db"),
                upstream_host: None,
                request_timeout: 5.0,
                max_body_bytes: 256 * 1024,
                allowed_root_folders: vec!["/movies".into()],
                allowed_tag_ids: vec![],
                minimum_availability: "released".into(),
            },
            MetadataClassifier {
                policy_path: repo_policy_path(),
                upstream_url: bad_url.clone(),
                backend_key: "B".repeat(36),
                upstream_host: None,
                timeout_secs: 5.0,
                rules_store: None,
                seerr: None,
            },
            None,
            None,
            None,
        );
        assert!(
            res.is_err(),
            "expected RadarrAdapter::new to reject {bad_url}"
        );
    }
}

#[tokio::test]
async fn test_data_plane_guard_auth_rate_limit_body_cap_and_concurrency() {
    use std::net::Ipv4Addr;

    use crate::auth::DATA_AUTH_MAX_FAILURES;
    use crate::runtime::DATA_PLANE_MAX_CONCURRENCY;

    let dir = TempDir::new().unwrap();
    let r_caller = "R".repeat(36);
    let r_backend = "r".repeat(36);
    let scheme = "http";
    let mut env = HashMap::new();
    env.insert(
        "RELAYARR_STATE_DIR".into(),
        dir.path().to_string_lossy().to_string(),
    );
    env.insert(
        "RADARR_POLICY_FILE".into(),
        repo_policy_path().to_string_lossy().to_string(),
    );
    env.insert(
        "RADARR_URL".into(),
        format!("{scheme}://{}:9/api/v3", Ipv4Addr::LOCALHOST),
    );
    env.insert(
        "RADARR_CALLER_KEY_FILE".into(),
        write_secret(&dir, "r-caller", &r_caller),
    );
    env.insert(
        "RADARR_KEY_FILE".into(),
        write_secret(&dir, "r-backend", &r_backend),
    );
    env.insert(
        "RELAYARR_ADMIN_KEY_FILE".into(),
        write_secret(&dir, "admin", &"A".repeat(40)),
    );
    env.insert("RADARR_ROOT_FOLDERS".into(), r#"["/movies"]"#.into());

    let state = Arc::new(GatewayState::new(env).expect("gateway state init"));
    let data = build_data_router(Arc::clone(&state));

    // 1. Unauthenticated oversized POST is rejected with 401 before body buffering / 413,
    //    and spoofed X-Forwarded-For is ignored in audit context when RELAYARR_TRUST_PROXY is off.
    let big_body = vec![b'a'; 300 * 1024];
    let resp = data
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/radarr/api/v3/movie")
                .header("x-forwarded-for", "198.51.100.77")
                .body(Body::from(big_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let audit_rows = state
        .current()
        .runtime
        .audit
        .as_ref()
        .unwrap()
        .query(&AuditQuery {
            kind: Some("auth-failed".into()),
            limit: 5,
            ..Default::default()
        });
    assert_eq!(audit_rows.len(), 1);
    assert!(
        audit_rows[0]["context"].get("forwarded").is_none(),
        "untrusted X-Forwarded-For must not be recorded in audit context: {}",
        audit_rows[0]["context"]
    );

    // 2. Authenticated POST exceeding DATA_PLANE_MAX_BODY_BYTES (256 KiB) returns 413.
    let resp = data
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/radarr/api/v3/movie")
                .header("X-Api-Key", &r_caller)
                .body(Body::from(big_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 3. Authenticated GET with Content-Length > 0 returns 400 before buffering.
    let resp = data
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/radarr/api/v3/movie")
                .header("X-Api-Key", &r_caller)
                .header("Content-Length", "16")
                .body(Body::from("0123456789abcdef"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 4. Concurrency semaphore exhaustion returns 503 + Retry-After: 1.
    let permits: Vec<_> = (0..DATA_PLANE_MAX_CONCURRENCY)
        .map(|_| {
            state
                .data_plane_permits
                .clone()
                .try_acquire_owned()
                .expect("acquire permit")
        })
        .collect();
    let resp = data
        .clone()
        .oneshot(
            Request::builder()
                .uri("/radarr/api/v3/movie")
                .header("X-Api-Key", &r_caller)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        resp.headers()
            .get(http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );
    drop(permits);

    // 5. Remaining failures up to DATA_AUTH_MAX_FAILURES return 401; next request returns 429 + Retry-After: 60.
    //    (1 failure was already recorded in step 1.)
    for _ in 1..DATA_AUTH_MAX_FAILURES {
        let resp = data
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/radarr/api/v3/movie")
                    .header("X-Api-Key", "wrong-key")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
    let limited = data
        .oneshot(
            Request::builder()
                .uri("/radarr/api/v3/movie")
                .header("X-Api-Key", &r_caller)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        limited
            .headers()
            .get(http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("60")
    );
}

#[tokio::test]
async fn test_truncated_upstream_stream_fails_closed_across_adapters() {
    use axum::body::Bytes;
    use axum::http::HeaderMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use crate::metadata::MetadataClassifier;
    use crate::radarr::{RadarrAdapter, RadarrConfig};
    use crate::sonarr::{SonarrAdapter, SonarrConfig};
    use crate::tautulli::{TautulliAdapter, TautulliConfig};
    use crate::util::{BodyReadError, read_capped_body};

    // Raw TCP server that sends 200 OK with Content-Length: 1000 and closes after 15 bytes.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut req_buf = [0u8; 2048];
                let _ = sock.read(&mut req_buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\nConnection: close\r\n\r\n{\"partial\":true",
                    )
                    .await;
                let _ = sock.shutdown().await;
            });
        }
    });

    // Direct helper check: truncated stream -> BodyReadError::Stream, oversized -> TooLarge.
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let mut resp = client
        .get(format!("http://{addr}/api/v3/movie"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        read_capped_body(&mut resp, 4096).await,
        Err(BodyReadError::Stream)
    );
    let mut resp_small_cap = client
        .get(format!("http://{addr}/api/v3/movie"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        read_capped_body(&mut resp_small_cap, 100).await,
        Err(BodyReadError::TooLarge)
    );

    let dir = TempDir::new().unwrap();
    let caller = "C".repeat(36);
    let backend = "B".repeat(36);
    let store = Arc::new(SettingsStore::open(dir.path().join("settings.json")).unwrap());
    store
        .update(&json!({
            "actions": { "radarr": { "delete_movie": { "enabled": true } } }
        }))
        .unwrap();

    let radarr = RadarrAdapter::new(
        RadarrConfig {
            upstream_url: format!("http://{addr}/api/v3"),
            caller_key: caller.clone(),
            backend_key: backend.clone(),
            shared_caller_key: String::new(),
            state_path: dir.path().join("radarr.db"),
            upstream_host: None,
            request_timeout: 5.0,
            max_body_bytes: 256 * 1024,
            allowed_root_folders: vec!["/movies".into()],
            allowed_tag_ids: vec![],
            minimum_availability: "released".into(),
        },
        MetadataClassifier {
            policy_path: repo_policy_path(),
            upstream_url: format!("http://{addr}/api/v3"),
            backend_key: backend.clone(),
            upstream_host: None,
            timeout_secs: 5.0,
            rules_store: None,
            seerr: None,
        },
        Some(Arc::clone(&store)),
        None,
        None,
    )
    .unwrap();

    let mut headers = HeaderMap::new();
    headers.insert("x-api-key", caller.parse().unwrap());
    let get_resp = radarr
        .handle(
            Method::GET,
            "/radarr/api/v3/movie".parse().unwrap(),
            headers.clone(),
            Bytes::new(),
        )
        .await;
    assert_eq!(get_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    let del_resp = radarr
        .handle(
            Method::DELETE,
            "/radarr/api/v3/movie/99".parse().unwrap(),
            headers.clone(),
            Bytes::new(),
        )
        .await;
    assert_eq!(del_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    let sonarr = SonarrAdapter::new(
        SonarrConfig {
            upstream_url: format!("http://{addr}/api/v3"),
            caller_key: caller.clone(),
            backend_key: backend.clone(),
            shared_caller_key: String::new(),
            state_path: dir.path().join("sonarr.db"),
            allowed_root_folders: vec!["/tv".into()],
            request_timeout: 5.0,
        },
        None,
        None,
        None,
        None,
    )
    .unwrap();
    let s_resp = sonarr
        .handle(
            Method::GET,
            "/sonarr/api/v3/series".parse().unwrap(),
            headers.clone(),
            Bytes::new(),
        )
        .await;
    assert_eq!(s_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    let tautulli = TautulliAdapter::new(
        TautulliConfig {
            upstream_url: format!("http://{addr}/api/v2"),
            caller_key: caller,
            backend_key: backend,
            shared_caller_key: String::new(),
            request_timeout: 5.0,
        },
        None,
    )
    .unwrap();
    let t_resp = tautulli
        .handle(
            Method::GET,
            "/tautulli/api/v2?cmd=get_tautulli_info".parse().unwrap(),
            headers,
            Bytes::new(),
        )
        .await;
    assert_eq!(t_resp.status(), StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn test_radarr_put_movie_preserves_caller_minimum_availability() {
    use std::sync::Mutex;

    use axum::body::Bytes;
    use axum::http::HeaderMap;
    use axum::routing::put;

    use crate::metadata::MetadataClassifier;
    use crate::radarr::{RadarrAdapter, RadarrConfig};

    let captured = Arc::new(Mutex::new(None::<Value>));
    let captured_put = Arc::clone(&captured);

    let existing_movie = json!({
        "id": 10,
        "tmdbId": 550,
        "title": "Fight Club",
        "titleSlug": "fight-club-550",
        "year": 1999,
        "qualityProfileId": 4,
        "path": "/movies/Fight Club (1999)",
        "rootFolderPath": "/movies",
        "monitored": false,
        "minimumAvailability": "released",
        "hasFile": false,
        "movieFileId": 0,
        "tags": []
    });
    let existing_for_get = existing_movie.clone();

    let mock = Router::new()
        .route(
            "/api/v3/movie/10",
            get(move || {
                let m = existing_for_get.clone();
                async move { Json(m) }
            }),
        )
        .route(
            "/api/v3/movie/lookup",
            get(|| async {
                Json(json!([{
                    "tmdbId": 550,
                    "title": "Fight Club",
                    "year": 1999,
                    "ratings": { "imdb": { "value": 7.0, "votes": 1000 } }
                }]))
            }),
        )
        .route(
            "/api/v3/qualityprofile",
            get(|| async { Json(json!([{"id": 4, "name": "HD-1080p"}])) }),
        )
        .route(
            "/api/v3/queue",
            get(|| async { Json(json!({"totalRecords": 0, "records": []})) }),
        )
        .route(
            "/api/v3/movie",
            put(move |Json(body): Json<Value>| {
                let cap = Arc::clone(&captured_put);
                async move {
                    *cap.lock().unwrap() = Some(body.clone());
                    Json(body)
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock).await;
    });

    let dir = TempDir::new().unwrap();
    let caller = "C".repeat(36);
    let backend = "B".repeat(36);
    let radarr = RadarrAdapter::new(
        RadarrConfig {
            upstream_url: format!("http://{addr}/api/v3"),
            caller_key: caller.clone(),
            backend_key: backend.clone(),
            shared_caller_key: String::new(),
            state_path: dir.path().join("radarr.db"),
            upstream_host: None,
            request_timeout: 5.0,
            max_body_bytes: 256 * 1024,
            allowed_root_folders: vec!["/movies".into()],
            allowed_tag_ids: vec![],
            minimum_availability: "released".into(),
        },
        MetadataClassifier {
            policy_path: repo_policy_path(),
            upstream_url: format!("http://{addr}/api/v3"),
            backend_key: backend,
            upstream_host: None,
            timeout_secs: 5.0,
            rules_store: None,
            seerr: None,
        },
        None,
        None,
        None,
    )
    .unwrap();

    let mut headers = HeaderMap::new();
    headers.insert("x-api-key", caller.parse().unwrap());
    let put_body = json!({
        "id": 10,
        "tmdbId": 550,
        "title": "Fight Club",
        "titleSlug": "fight-club-550",
        "year": 1999,
        "qualityProfileId": 4,
        "rootFolderPath": "/movies",
        "monitored": true,
        "minimumAvailability": "announced",
        "tags": [],
        "addOptions": { "searchForMovie": false }
    });
    let resp = radarr
        .handle(
            Method::PUT,
            "/radarr/api/v3/movie".parse().unwrap(),
            headers,
            Bytes::from(put_body.to_string()),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let forwarded = captured
        .lock()
        .unwrap()
        .clone()
        .expect("upstream PUT /movie must be called");
    assert_eq!(forwarded["minimumAvailability"], json!("announced"));
}

#[tokio::test]
async fn test_sonarr_direct_episode_search_consistently_rejected_and_classified() {
    use axum::body::Bytes;
    use axum::http::HeaderMap;

    use crate::sonarr::{SonarrAdapter, SonarrConfig};

    // Policy classification treats direct EpisodeSearch as an unlisted/always-blocked command
    // (always notifies even when search_episodes.notify is false).
    let actions = json!({
        "sonarr": { "search_episodes": { "enabled": true, "notify": false } }
    });
    assert_eq!(
        classify_request("/sonarr/api/v3/command", "POST", "MissingEpisodeSearch"),
        (Some("sonarr"), Some("search_episodes"))
    );
    assert_eq!(
        classify_request("/sonarr/api/v3/command", "POST", "EpisodeSearch"),
        (Some("sonarr"), None)
    );
    assert!(!should_notify_denied_in(
        &actions,
        "/sonarr/api/v3/command",
        "POST",
        "MissingEpisodeSearch"
    ));
    assert!(should_notify_denied_in(
        &actions,
        "/sonarr/api/v3/command",
        "POST",
        "EpisodeSearch"
    ));

    // Runtime rejects direct EpisodeSearch with 403 before touching upstream.
    let dir = TempDir::new().unwrap();
    let caller = "C".repeat(36);
    let backend = "B".repeat(36);
    let sonarr = SonarrAdapter::new(
        SonarrConfig {
            upstream_url: "http://127.0.0.1:9/api/v3".into(),
            caller_key: caller.clone(),
            backend_key: backend,
            shared_caller_key: String::new(),
            state_path: dir.path().join("sonarr.db"),
            allowed_root_folders: vec!["/tv".into()],
            request_timeout: 5.0,
        },
        None,
        None,
        None,
        None,
    )
    .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert("x-api-key", caller.parse().unwrap());
    let resp = sonarr
        .handle(
            Method::POST,
            "/sonarr/api/v3/command".parse().unwrap(),
            headers,
            Bytes::from(r#"{"name":"EpisodeSearch","episodeIds":[1,2]}"#),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_pr3_raw_sonarr_get_single_radarr_lookups_and_arc_actions() {
    use crate::metadata::MetadataClassifier;
    use crate::radarr::{RadarrAdapter, RadarrConfig};
    use crate::rules::RulesStore;
    use crate::settings_store::SettingsStore;
    use crate::sonarr::{SonarrAdapter, SonarrConfig};
    use axum::body::Bytes;
    use axum::http::HeaderMap;
    use axum::routing::{get, post};
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let dir = TempDir::new().unwrap();

    // 1. SettingsStore::actions_arc() shares the same Arc across reads and swaps on update/restore.
    let store = SettingsStore::open(dir.path().join("settings.json")).unwrap();
    let a1 = store.actions_arc();
    let a2 = store.actions_arc();
    assert!(Arc::ptr_eq(&a1, &a2));
    let before = store.snapshot();
    store
        .update(&json!({"actions": {"radarr": {"reads": {"enabled": false}}}}))
        .unwrap();
    let a3 = store.actions_arc();
    assert!(!Arc::ptr_eq(&a1, &a3));
    assert_eq!(a3["radarr"]["reads"]["enabled"], json!(false));
    store.restore(before).unwrap();
    let a4 = store.actions_arc();
    assert!(!Arc::ptr_eq(&a3, &a4));
    assert!(a4.get("radarr").is_none());

    // 2. Sonarr GET forwards raw upstream JSON bytes without DOM parse/re-serialization.
    let raw_series_payload = "[ {  \"id\" : 1 , \"title\" : \"Raw Pass\" } ]";
    let raw_copy = raw_series_payload.to_string();
    let sonarr_mock = axum::Router::new().route(
        "/api/v3/series",
        get(move || {
            let body = raw_copy.clone();
            async move {
                axum::response::Response::builder()
                    .status(200)
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(body))
                    .unwrap()
            }
        }),
    );
    let s_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s_addr = s_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(s_listener, sonarr_mock).await;
    });

    let caller = "C".repeat(36);
    let backend = "B".repeat(36);
    let sonarr = SonarrAdapter::new(
        SonarrConfig {
            upstream_url: format!("http://{s_addr}/api/v3"),
            caller_key: caller.clone(),
            backend_key: backend.clone(),
            shared_caller_key: String::new(),
            state_path: dir.path().join("sonarr.db"),
            allowed_root_folders: vec!["/tv".into()],
            request_timeout: 5.0,
        },
        None,
        None,
        None,
        None,
    )
    .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert("x-api-key", caller.parse().unwrap());
    let resp = sonarr
        .handle(
            Method::GET,
            "/sonarr/api/v3/series".parse().unwrap(),
            headers,
            Bytes::new(),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(bytes.as_ref(), raw_series_payload.as_bytes());

    // 3. Radarr POST /movie reuses its movie/lookup row (1 lookup, not 2),
    //    PUT /movie does a single GET /movie/{id} under lock, and RefreshMonitoredDownloads succeeds.
    let lookup_hits = Arc::new(AtomicUsize::new(0));
    let movie_get_hits = Arc::new(AtomicUsize::new(0));
    let lh = Arc::clone(&lookup_hits);
    let mh = Arc::clone(&movie_get_hits);
    let radarr_mock = axum::Router::new()
        .route(
            "/api/v3/movie",
            get(|| async { axum::Json(json!([])) })
                .post(|axum::Json(body): axum::Json<Value>| async move { axum::Json(body) })
                .put(|axum::Json(body): axum::Json<Value>| async move { axum::Json(body) }),
        )
        .route(
            "/api/v3/movie/lookup",
            get(move || {
                let lh = Arc::clone(&lh);
                async move {
                    lh.fetch_add(1, Ordering::SeqCst);
                    axum::Json(json!([{
                        "tmdbId": 550,
                        "title": "Fight Club",
                        "year": 1999,
                        "genres": ["Drama"],
                        "ratings": { "imdb": { "value": 8.8, "votes": 2000000 } },
                        "images": []
                    }]))
                }
            }),
        )
        .route(
            "/api/v3/movie/10",
            get(move || {
                let mh = Arc::clone(&mh);
                async move {
                    mh.fetch_add(1, Ordering::SeqCst);
                    axum::Json(json!({
                        "id": 10,
                        "tmdbId": 550,
                        "title": "Fight Club",
                        "year": 1999,
                        "path": "/movies/Fight Club (1999)",
                        "rootFolderPath": "/movies",
                        "qualityProfileId": 4,
                        "monitored": true,
                        "hasFile": false,
                        "movieFileId": 0,
                        "tags": [],
                        "minimumAvailability": "released"
                    }))
                }
            }),
        )
        .route(
            "/api/v3/qualityprofile",
            get(|| async {
                axum::Json(json!([
                    {"id": 4, "name": "HD-1080p"},
                    {"id": 7, "name": "Ultra-HD"}
                ]))
            }),
        )
        .route(
            "/api/v3/queue",
            get(|| async { axum::Json(json!({"totalRecords": 0, "records": []})) }),
        )
        .route(
            "/api/v3/command",
            post(|| async { axum::Json(json!({"id": 99, "name": "RefreshMonitoredDownloads"})) }),
        );

    let r_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r_addr = r_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(r_listener, radarr_mock).await;
    });

    let policy_path = dir.path().join("policy.json");
    fs::write(
        &policy_path,
        r#"{"version":"test-v1","approved_4k_tmdb_ids":[]}"#,
    )
    .unwrap();
    let rules_store = Arc::new(RulesStore::open(dir.path().join("rules.json")));
    rules_store
        .save(&[json!({
            "id": "r1",
            "service": "radarr",
            "name": "Upgrade high IMDb",
            "enabled": true,
            "priority": 1,
            "match": "all",
            "conditions": [
                {"field": "imdb_rating", "op": "gte", "value": 8.0}
            ],
            "action": {
                "type": "apply_profile",
                "profile_id": 7,
                "profile_name": "Ultra-HD"
            }
        })])
        .unwrap();

    let radarr = RadarrAdapter::new(
        RadarrConfig {
            upstream_url: format!("http://{r_addr}/api/v3"),
            caller_key: caller.clone(),
            backend_key: backend.clone(),
            shared_caller_key: String::new(),
            state_path: dir.path().join("radarr.db"),
            upstream_host: None,
            request_timeout: 5.0,
            max_body_bytes: 1024 * 1024,
            allowed_root_folders: vec!["/movies".into()],
            allowed_tag_ids: vec![],
            minimum_availability: "released".into(),
        },
        MetadataClassifier {
            policy_path,
            upstream_url: format!("http://{r_addr}/api/v3"),
            backend_key: backend,
            upstream_host: None,
            timeout_secs: 5.0,
            rules_store: Some(rules_store),
            seerr: None,
        },
        None,
        None,
        None,
    )
    .unwrap();

    // POST /movie should evaluate the rule using the already-fetched lookup row (1 hit total).
    let mut h_post = HeaderMap::new();
    h_post.insert("x-api-key", caller.parse().unwrap());
    let post_resp = radarr
        .handle(
            Method::POST,
            "/radarr/api/v3/movie".parse().unwrap(),
            h_post,
            Bytes::from(
                json!({
                    "tmdbId": 550,
                    "title": "Fight Club",
                    "year": 1999,
                    "qualityProfileId": 4,
                    "rootFolderPath": "/movies",
                    "monitored": true,
                    "addOptions": { "searchForMovie": true }
                })
                .to_string(),
            ),
        )
        .await;
    assert_eq!(post_resp.status(), StatusCode::OK);
    let post_json: Value =
        serde_json::from_slice(&post_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(post_json["qualityProfileId"], json!(7));
    assert_eq!(lookup_hits.load(Ordering::SeqCst), 1);

    // PUT /movie should only read GET /movie/10 once under lock.
    let mut h_put = HeaderMap::new();
    h_put.insert("x-api-key", caller.parse().unwrap());
    let put_resp = radarr
        .handle(
            Method::PUT,
            "/radarr/api/v3/movie".parse().unwrap(),
            h_put,
            Bytes::from(
                json!({
                    "id": 10,
                    "tmdbId": 550,
                    "title": "Fight Club",
                    "year": 1999,
                    "path": "/movies/Fight Club (1999)",
                    "rootFolderPath": "/movies",
                    "qualityProfileId": 4,
                    "monitored": true,
                    "tags": [],
                    "minimumAvailability": "announced",
                    "addOptions": { "searchForMovie": false }
                })
                .to_string(),
            ),
        )
        .await;
    assert_eq!(put_resp.status(), StatusCode::OK);
    assert_eq!(movie_get_hits.load(Ordering::SeqCst), 1);

    // RefreshMonitoredDownloads fast-path succeeds.
    let mut h_cmd = HeaderMap::new();
    h_cmd.insert("x-api-key", caller.parse().unwrap());
    let cmd_resp = radarr
        .handle(
            Method::POST,
            "/radarr/api/v3/command".parse().unwrap(),
            h_cmd,
            Bytes::from(r#"{"name":"RefreshMonitoredDownloads"}"#),
        )
        .await;
    assert_eq!(cmd_resp.status(), StatusCode::OK);
}

#[test]
fn test_rule_matching_case_insensitive_language_and_network_in_list() {
    let policy = load_policy(repo_policy_path()).unwrap();

    // Radarr returns full language name ("English"), while rules may specify "en" or "english".
    let meta = movie_lookup_to_metadata(&json!({
        "tmdbId": 27205,
        "imdbId": "tt1375666",
        "title": "Inception",
        "year": 2010,
        "originalLanguage": { "id": 1, "name": "English" }
    }));
    let ctx = radarr_context(&meta, &policy);

    let lang_iso_rule = validate_rule(
        &json!({
            "name": "English ISO",
            "priority": 10,
            "conditions": [
                { "field": "original_language", "op": "eq", "value": "en" },
                { "field": "title", "op": "eq", "value": "inception" },
                { "field": "imdb_id", "op": "eq", "value": "TT1375666" }
            ],
            "action": { "profile_id": 14, "profile_name": "4K" }
        }),
        "radarr",
        None,
    )
    .unwrap();
    let (hit, _) = evaluate(&ctx, &[lang_iso_rule], "radarr");
    assert!(hit.is_some());

    let lang_list_rule = validate_rule(
        &json!({
            "name": "English or Japanese",
            "priority": 20,
            "conditions": [
                { "field": "original_language", "op": "in_list", "value": ["ja", "english"] }
            ],
            "action": { "profile_id": 14, "profile_name": "4K" }
        }),
        "radarr",
        None,
    )
    .unwrap();
    let (hit2, _) = evaluate(&ctx, &[lang_list_rule], "radarr");
    assert!(hit2.is_some());

    // Sonarr network supports in_list with case-insensitive matching.
    let s_ctx = sonarr_context(
        &json!({
            "tvdbId": 81189,
            "title": "Breaking Bad",
            "year": 2008,
            "network": "AMC"
        }),
        &[],
        Some(9),
    );
    let net_rule = validate_rule(
        &json!({
            "name": "Prestige Networks",
            "priority": 10,
            "conditions": [
                { "field": "network", "op": "in_list", "value": ["HBO", "amc", "FX"] }
            ],
            "action": { "profile_id": 14, "profile_name": "4K" }
        }),
        "sonarr",
        None,
    )
    .unwrap();
    let (s_hit, _) = evaluate(&s_ctx, &[net_rule], "sonarr");
    assert!(s_hit.is_some());
}

#[tokio::test]
async fn test_seerr_search_and_movie_enrichment_for_cast_director_and_studios() {
    use crate::metadata::MetadataClassifier;
    use axum::extract::Query;
    use std::collections::HashMap;
    use std::sync::Arc;
    use tokio::net::TcpListener;

    // Mock Radarr: /movie/lookup omits credits and studio_id (real Radarr behavior);
    // /credit returns movie credits for library preview.
    let radarr_app = Router::new()
        .route(
            "/api/v3/movie/lookup",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                let term = q.get("term").cloned().unwrap_or_default();
                if term == "tmdb:27205" {
                    Json(json!([{
                        "tmdbId": 27205,
                        "imdbId": "tt1375666",
                        "title": "Inception",
                        "year": 2010,
                        "studio": "Warner Bros. Pictures",
                        "genres": ["Action", "Science Fiction"],
                        "originalLanguage": { "id": 1, "name": "English" },
                        "ratings": { "imdb": { "value": 8.8, "votes": 2500000 } }
                    }]))
                } else {
                    Json(json!([]))
                }
            }),
        )
        .route(
            "/api/v3/movie",
            get(|| async {
                Json(json!([{
                    "id": 42,
                    "tmdbId": 27205,
                    "title": "Inception",
                    "year": 2010,
                    "monitored": true,
                    "qualityProfileId": 9,
                    "tags": []
                }]))
            }),
        )
        .route(
            "/api/v3/credit",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                if q.get("movieId").map(String::as_str) == Some("42") {
                    Json(json!([
                        { "personName": "Leonardo DiCaprio", "type": "cast", "order": 0 },
                        { "personName": "Christopher Nolan", "type": "crew", "job": "Director" }
                    ]))
                } else {
                    Json(json!([]))
                }
            }),
        )
        .route(
            "/api/v3/qualityProfile",
            get(|| async {
                Json(json!([
                    { "id": 9, "name": "1080p" },
                    { "id": 15, "name": "4K" }
                ]))
            }),
        );
    let r_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r_addr = r_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(r_listener, radarr_app).await;
    });

    // Mock Sonarr: verifies numeric search prefix `tvdb:81189`.
    let sonarr_app = Router::new().route(
        "/api/v3/series/lookup",
        get(|Query(q): Query<HashMap<String, String>>| async move {
            let term = q.get("term").cloned().unwrap_or_default();
            if term == "tvdb:81189" {
                Json(json!([{ "tvdbId": 81189, "title": "Breaking Bad", "year": 2008 }]))
            } else {
                Json(json!([]))
            }
        }),
    );
    let s_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s_addr = s_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(s_listener, sonarr_app).await;
    });

    // Mock Seerr: /api/v1/search (person), /api/v1/search/company, /api/v1/movie/{id}.
    let seerr_app = Router::new()
        .route(
            "/api/v1/search",
            get(|| async {
                Json(json!({
                    "page": 1,
                    "results": [
                        {
                            "id": 6193,
                            "name": "Leonardo DiCaprio",
                            "mediaType": "person",
                            "knownFor": [{ "title": "Inception" }, { "title": "Titanic" }]
                        },
                        {
                            "id": 27205,
                            "title": "Inception",
                            "mediaType": "movie"
                        }
                    ]
                }))
            }),
        )
        .route(
            "/api/v1/search/company",
            get(|| async {
                Json(json!({
                    "page": 1,
                    "results": [
                        { "id": 41077, "name": "A24", "origin_country": "US" }
                    ]
                }))
            }),
        )
        .route(
            "/api/v1/movie/27205",
            get(|| async {
                Json(json!({
                    "id": 27205,
                    "adult": false,
                    "productionCompanies": [
                        { "id": 174, "name": "Warner Bros. Pictures" },
                        { "id": 9996, "name": "Syncopy" }
                    ],
                    "credits": {
                        "cast": [
                            { "id": 6193, "name": "Leonardo DiCaprio" },
                            { "id": 24045, "name": "Joseph Gordon-Levitt" }
                        ],
                        "crew": [
                            { "id": 525, "name": "Christopher Nolan", "job": "Director" }
                        ]
                    }
                }))
            }),
        );
    let seerr_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let seerr_addr = seerr_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(seerr_listener, seerr_app).await;
    });

    // 1. MetadataClassifier enriches Radarr lookup with Seerr credits & studio IDs.
    let dir = TempDir::new().unwrap();
    let rules_store = Arc::new(RulesStore::open(dir.path().join("rules.json")));
    rules_store
        .save(&[json!({
            "id": "r-cast",
            "service": "radarr",
            "name": "Favorite Cast",
            "enabled": true,
            "priority": 10,
            "conditions": [
                { "field": "cast", "op": "contains_any", "value": ["Tom Hanks", "Leonardo DiCaprio"] },
                { "field": "studio_id", "op": "contains_any", "value": [9996] }
            ],
            "action": { "profile_id": 15, "profile_name": "4K" }
        })])
        .unwrap();

    let classifier = MetadataClassifier {
        policy_path: repo_policy_path(),
        upstream_url: format!("http://{r_addr}/api/v3"),
        backend_key: "B".repeat(36),
        upstream_host: None,
        timeout_secs: 5.0,
        rules_store: Some(Arc::clone(&rules_store)),
        seerr: Some((
            format!("http://{seerr_addr}"),
            "seerr-test-key-0123456789".to_string(),
        )),
    };
    let decision = classifier.classify(27205).await.unwrap();
    assert_eq!(decision.profile_id, Some(15));
    assert_eq!(decision.rule_name.as_deref(), Some("Favorite Cast"));

    // 2. Admin search endpoints (person, company, numeric movie/series IDs), preview, and library preview.
    let admin_key = "A".repeat(40);
    let admin_key_path = write_secret(&dir, "admin.key", &admin_key);
    let radarr_caller = write_secret(&dir, "radarr.caller", &"C".repeat(40));
    let radarr_backend = write_secret(&dir, "radarr.backend", &"B".repeat(40));
    let sonarr_caller = write_secret(&dir, "sonarr.caller", &"D".repeat(40));
    let sonarr_backend = write_secret(&dir, "sonarr.backend", &"E".repeat(40));

    let settings_path = dir.path().join("settings.json");
    let ss = SettingsStore::open(&settings_path).unwrap();
    ss.update(&json!({
        "seerr": { "url": format!("http://{seerr_addr}"), "api_key": "seerr-test-key-0123456789" }
    }))
    .unwrap();

    let mut env = HashMap::new();
    env.insert(
        "RELAYARR_STATE_DIR".into(),
        dir.path().display().to_string(),
    );
    env.insert("RELAYARR_ADMIN_KEY_FILE".into(), admin_key_path);
    env.insert("RADARR_URL".into(), format!("http://{r_addr}/api/v3"));
    env.insert("RADARR_CALLER_KEY_FILE".into(), radarr_caller);
    env.insert("RADARR_KEY_FILE".into(), radarr_backend);
    env.insert("RADARR_ROOT_FOLDERS".into(), r#"["/movies"]"#.into());
    env.insert("SONARR_URL".into(), format!("http://{s_addr}/api/v3"));
    env.insert("SONARR_CALLER_KEY_FILE".into(), sonarr_caller);
    env.insert("SONARR_KEY_FILE".into(), sonarr_backend);
    env.insert("SONARR_ROOT_FOLDERS".into(), r#"["/tv"]"#.into());
    env.insert(
        "RADARR_POLICY_FILE".into(),
        repo_policy_path().display().to_string(),
    );

    let state = Arc::new(GatewayState::new(env).unwrap());
    let app = build_admin_router(state);

    // Search person via Seerr
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/search/person?q=Leo")
                .header("x-relayarr-admin-key", &admin_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["results"][0]["name"], json!("Leonardo DiCaprio"));
    assert_eq!(body["results"][0]["detail"], json!("Inception, Titanic"));

    // Search company via Seerr
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/search/company?q=A24")
                .header("x-relayarr-admin-key", &admin_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["results"][0]["id"], json!(41077));
    assert_eq!(body["results"][0]["name"], json!("A24"));
    assert_eq!(body["results"][0]["detail"], json!("US"));

    // Search movie by numeric TMDB ID prefixes `tmdb:`
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/search/movie?q=27205")
                .header("x-relayarr-admin-key", &admin_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["results"][0]["id"], json!(27205));
    assert_eq!(body["results"][0]["name"], json!("Inception"));

    // Search series by numeric TVDB ID prefixes `tvdb:`
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/search/series?q=81189")
                .header("x-relayarr-admin-key", &admin_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["results"][0]["id"], json!(81189));
    assert_eq!(body["results"][0]["name"], json!("Breaking Bad"));

    // Preview exposes Seerr-enriched cast, director, studio, studio_id
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/api/rules/preview")
                .header("x-relayarr-admin-key", &admin_key)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "service": "radarr", "tmdb_id": 27205 }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["rule_applied"], json!("Favorite Cast"));
    assert_eq!(body["context"]["director"], json!(["Christopher Nolan"]));
    assert_eq!(body["context"]["cast"][0], json!("Leonardo DiCaprio"));
    assert_eq!(body["context"]["studio_id"], json!([174, 9996]));

    // Library preview fetches Radarr /credit when cast/director rule is present
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/api/library/preview")
                .header("x-relayarr-admin-key", &admin_key)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "service": "radarr",
                        "baseline_profile_id": 9,
                        "mode": "reset_all",
                        "rules": [{
                            "name": "Leo Movies",
                            "enabled": true,
                            "priority": 10,
                            "conditions": [
                                { "field": "cast", "op": "contains_any", "value": ["Leonardo DiCaprio"] }
                            ],
                            "action": { "type": "apply_profile", "profile_id": 15, "profile_name": "4K" }
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["summary"]["will_change"], json!(1));
    assert_eq!(body["items"][0]["target_profile_id"], json!(15));
    assert_eq!(body["items"][0]["matched_rule_name"], json!("Leo Movies"));
}
