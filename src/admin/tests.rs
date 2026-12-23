use super::*;

mod seerr_enrollment_tests {
    use super::*;

    fn target() -> SeerrTarget {
        SeerrTarget {
            hostname: "relayarr.example.com".into(),
            port: 8791,
            use_ssl: true,
            url_base: "/radarr".into(),
            api_key: "caller-key".into(),
        }
    }

    #[test]
    fn seerr_enrollment_requires_a_matching_default() {
        let elsewhere = json!([{
            "hostname": "radarr",
            "port": 7878,
            "useSsl": false,
            "baseUrl": "",
            "apiKey": "other",
            "isDefault": true
        }]);
        let (ok, detail) =
            describe_seerr_enrollment("radarr", elsewhere.as_array().unwrap(), &target());
        assert!(!ok, "{detail}");
        assert!(detail.contains("does not point"));

        let not_default = json!([{
            "hostname": "relayarr.example.com",
            "port": 8791,
            "useSsl": true,
            "baseUrl": "/radarr",
            "apiKey": "caller-key",
            "isDefault": false
        }]);
        let (ok, detail) =
            describe_seerr_enrollment("radarr", not_default.as_array().unwrap(), &target());
        assert!(!ok, "{detail}");
        assert!(detail.contains("not the default"));

        let good = json!([{
            "hostname": "relayarr.example.com",
            "port": 8791,
            "useSsl": true,
            "baseUrl": "/radarr",
            "apiKey": "caller-key",
            "isDefault": true
        }]);
        let (ok, detail) = describe_seerr_enrollment("radarr", good.as_array().unwrap(), &target());
        assert!(ok, "{detail}");
        assert_eq!(detail, "Default at relayarr.example.com:8791/radarr");

        let (ok, detail) = describe_seerr_enrollment("radarr", &[], &target());
        assert!(!ok);
        assert_eq!(detail, "Not added in Seerr");
    }

    #[test]
    fn admin_csrf_blocks_cross_origin_and_missing_origin_cookie_mutations() {
        let uri: Uri = "/admin/api/settings".parse().unwrap();

        // Safe GET is never blocked
        let mut h = HeaderMap::new();
        h.insert(http::header::HOST, "relayarr.local:8791".parse().unwrap());
        h.insert(
            http::header::ORIGIN,
            "https://evil.example".parse().unwrap(),
        );
        h.insert("sec-fetch-site", "cross-site".parse().unwrap());
        assert!(check_admin_csrf(&Method::GET, uri.path(), &h, &uri).is_ok());

        // Same-origin POST with matching Origin and Sec-Fetch-Site succeeds
        let mut h = HeaderMap::new();
        h.insert(http::header::HOST, "relayarr.local:8791".parse().unwrap());
        h.insert(
            http::header::ORIGIN,
            "http://relayarr.local:8791".parse().unwrap(),
        );
        h.insert("sec-fetch-site", "same-origin".parse().unwrap());
        h.insert(
            http::header::COOKIE,
            "relayarr_admin_session=tok".parse().unwrap(),
        );
        assert!(check_admin_csrf(&Method::POST, uri.path(), &h, &uri).is_ok());

        // Cross-origin Origin is rejected
        let mut h = HeaderMap::new();
        h.insert(http::header::HOST, "relayarr.local:8791".parse().unwrap());
        h.insert(http::header::ORIGIN, "http://evil.example".parse().unwrap());
        h.insert(
            http::header::COOKIE,
            "relayarr_admin_session=tok".parse().unwrap(),
        );
        assert!(check_admin_csrf(&Method::PUT, uri.path(), &h, &uri).is_err());

        // Null Origin is rejected
        let mut h = HeaderMap::new();
        h.insert(http::header::HOST, "relayarr.local:8791".parse().unwrap());
        h.insert(http::header::ORIGIN, "null".parse().unwrap());
        assert!(check_admin_csrf(&Method::POST, uri.path(), &h, &uri).is_err());

        // Same-site sibling subdomain (Sec-Fetch-Site: same-site) is rejected
        let mut h = HeaderMap::new();
        h.insert(http::header::HOST, "relayarr.example.com".parse().unwrap());
        h.insert("sec-fetch-site", "same-site".parse().unwrap());
        h.insert(
            http::header::COOKIE,
            "relayarr_admin_session=tok".parse().unwrap(),
        );
        assert!(check_admin_csrf(&Method::DELETE, uri.path(), &h, &uri).is_err());

        // Sec-Fetch-Site: none is rejected on mutating /admin/api/ requests
        let mut h = HeaderMap::new();
        h.insert(http::header::HOST, "relayarr.local:8791".parse().unwrap());
        h.insert("sec-fetch-site", "none".parse().unwrap());
        assert!(check_admin_csrf(&Method::POST, uri.path(), &h, &uri).is_err());

        // Cookie-only mutation over HTTP with Host but no Origin/Referer/Sec-Fetch-Site is rejected
        let mut h = HeaderMap::new();
        h.insert(http::header::HOST, "relayarr.local:8791".parse().unwrap());
        h.insert(
            http::header::COOKIE,
            "relayarr_admin_session=tok".parse().unwrap(),
        );
        assert!(check_admin_csrf(&Method::POST, uri.path(), &h, &uri).is_err());

        // API key mutation without browser headers is allowed
        let mut h = HeaderMap::new();
        h.insert(http::header::HOST, "relayarr.local:8791".parse().unwrap());
        h.insert("x-relayarr-admin-key", "k".repeat(32).parse().unwrap());
        assert!(check_admin_csrf(&Method::POST, uri.path(), &h, &uri).is_ok());

        // Referer fallback matches same origin and rejects foreign origin
        let mut h = HeaderMap::new();
        h.insert(http::header::HOST, "relayarr.local:8791".parse().unwrap());
        h.insert(
            http::header::REFERER,
            "http://relayarr.local:8791/admin/ui/".parse().unwrap(),
        );
        h.insert(
            http::header::COOKIE,
            "relayarr_admin_session=tok".parse().unwrap(),
        );
        assert!(check_admin_csrf(&Method::POST, uri.path(), &h, &uri).is_ok());

        h.insert(
            http::header::REFERER,
            "http://evil.example/page".parse().unwrap(),
        );
        assert!(check_admin_csrf(&Method::POST, uri.path(), &h, &uri).is_err());
    }

    #[tokio::test]
    async fn settings_put_rejects_direct_password_hash_overwrite() {
        use axum::body::Body;
        use axum::http::Request;
        use std::os::unix::fs::PermissionsExt;
        use tempfile::TempDir;
        use tower::ServiceExt;

        let dir = TempDir::new().unwrap();
        let admin_key = "a".repeat(40);
        let key_path = dir.path().join("admin-key");
        fs::write(&key_path, &admin_key).unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

        let mut env = HashMap::new();
        env.insert(
            "RELAYARR_STATE_DIR".into(),
            dir.path().to_string_lossy().to_string(),
        );
        env.insert(
            "RELAYARR_ADMIN_KEY_FILE".into(),
            key_path.to_string_lossy().to_string(),
        );
        let state = Arc::new(GatewayState::new(env).expect("gateway init"));
        let app = build_admin_router(Arc::clone(&state));

        let fake_hash = hash_password("new-password-123");
        let resp = app
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/admin/api/settings")
                    .header("X-Relayarr-Admin-Key", &admin_key)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "admin": { "password_hash": fake_hash } }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let snap = state.current().runtime.settings_store.snapshot();
        assert_eq!(
            snap["admin"]
                .get("password_hash")
                .and_then(|v| v.as_str())
                .unwrap_or(""),
            ""
        );
    }

    #[test]
    fn request_host_header_ignores_forwarded_host_without_trust_proxy() {
        let uri: Uri = "/admin/api/settings".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::HOST,
            "relayarr.internal:8791".parse().unwrap(),
        );
        headers.insert("x-forwarded-host", "spoofed.example.com".parse().unwrap());
        if !trust_proxy_headers() {
            assert_eq!(
                request_host_header(&headers, &uri),
                "relayarr.internal:8791"
            );
        }
    }

    #[tokio::test]
    async fn admin_security_headers_applied_only_to_admin_surface() {
        use tower::ServiceExt;

        let app = Router::new()
            .route("/admin/ui/", get(|| async { "ok" }))
            .route("/admin/api/auth/session", get(|| async { "ok" }))
            .route("/radarr/api/v3/system/status", get(|| async { "ok" }))
            .layer(middleware::from_fn(admin_security_headers_middleware));

        for path in ["/admin/ui/", "/admin/api/auth/session"] {
            let req = Request::builder()
                .uri(path)
                .body(axum::body::Body::empty())
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(
                resp.headers()
                    .get(http::header::X_CONTENT_TYPE_OPTIONS)
                    .unwrap(),
                "nosniff"
            );
            assert_eq!(
                resp.headers().get(http::header::X_FRAME_OPTIONS).unwrap(),
                "DENY"
            );
            assert_eq!(
                resp.headers().get(http::header::REFERRER_POLICY).unwrap(),
                "no-referrer"
            );
            let csp = resp
                .headers()
                .get(http::header::CONTENT_SECURITY_POLICY)
                .unwrap()
                .to_str()
                .unwrap();
            assert!(csp.contains("frame-ancestors 'none'"));
            assert!(csp.contains("object-src 'none'"));
        }

        let req = Request::builder()
            .uri("/radarr/api/v3/system/status")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert!(resp.headers().get(http::header::X_FRAME_OPTIONS).is_none());
        assert!(
            resp.headers()
                .get(http::header::CONTENT_SECURITY_POLICY)
                .is_none()
        );
    }

    #[tokio::test]
    async fn dedicated_session_secret_and_min_admin_key_length() {
        use sha2::{Digest, Sha256};
        use std::os::unix::fs::PermissionsExt;
        use tempfile::TempDir;

        let dir = TempDir::new().unwrap();

        // Short env admin key (< 16 chars) is rejected at load.
        let mut bad_env = HashMap::new();
        bad_env.insert(
            "RELAYARR_STATE_DIR".into(),
            dir.path().to_string_lossy().to_string(),
        );
        bad_env.insert("RELAYARR_ADMIN_KEY".into(), "too-short".into());
        assert!(GatewayState::new(bad_env).is_err());

        // Valid admin key gets a dedicated 0600 .session-secret distinct from SHA256(admin_key).
        let admin_key = "k".repeat(32);
        let mut env = HashMap::new();
        env.insert(
            "RELAYARR_STATE_DIR".into(),
            dir.path().to_string_lossy().to_string(),
        );
        env.insert("RELAYARR_ADMIN_KEY".into(), admin_key.clone());
        let state = GatewayState::new(env).expect("gateway init");
        let active = state.current();
        let cfg = active.runtime.admin.as_ref().unwrap().read().await;
        assert_ne!(
            cfg.session_secret_base,
            Sha256::digest(admin_key.as_bytes()).to_vec()
        );
        let secret_path = dir.path().join(".session-secret");
        let meta = fs::metadata(&secret_path).expect(".session-secret should exist");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }

    #[tokio::test]
    async fn logout_revocation_persists_across_gateway_restart() {
        use axum::body::Body;
        use axum::http::Request;
        use tempfile::TempDir;
        use tower::ServiceExt;

        let dir = TempDir::new().unwrap();
        let mut env = HashMap::new();
        env.insert(
            "RELAYARR_STATE_DIR".into(),
            dir.path().to_string_lossy().to_string(),
        );
        env.insert("RELAYARR_ADMIN_KEY".into(), "k".repeat(32));

        let state1 = Arc::new(GatewayState::new(env.clone()).expect("gateway init"));
        let token = {
            let active = state1.current();
            let cfg = active.runtime.admin.as_ref().unwrap().read().await;
            make_session_token(&cfg.session_secret, "admin", SESSION_TTL)
        };
        let app1 = build_admin_router(Arc::clone(&state1));
        let resp = app1
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/admin/api/auth/logout")
                    .header(http::header::HOST, "relayarr.local:8790")
                    .header(http::header::ORIGIN, "http://relayarr.local:8790")
                    .header("sec-fetch-site", "same-origin")
                    .header(http::header::COOKIE, format!("{COOKIE_NAME}={token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        drop(state1);

        // Fresh GatewayState reading the same state_dir must still reject the logged-out token.
        let state2 = Arc::new(GatewayState::new(env).expect("gateway restart"));
        let active2 = state2.current();
        let cfg2 = active2.runtime.admin.as_ref().unwrap().read().await;
        assert!(cfg2.is_session_revoked(&token));
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::COOKIE,
            format!("{COOKIE_NAME}={token}").parse().unwrap(),
        );
        assert!(resolve_principal(&headers, &cfg2).await.is_none());
    }

    #[tokio::test]
    async fn setup_check_surfaces_oidc_idp_managed_mode_and_clears_with_allowlist() {
        use axum::body::{Body, to_bytes};
        use axum::http::Request;
        use tempfile::TempDir;
        use tower::ServiceExt;

        let dir = TempDir::new().unwrap();
        let admin_key = "k".repeat(32);
        let mut env = HashMap::new();
        env.insert(
            "RELAYARR_STATE_DIR".into(),
            dir.path().to_string_lossy().to_string(),
        );
        env.insert("RELAYARR_ADMIN_KEY".into(), admin_key.clone());
        env.insert(
            "RELAYARR_OIDC_ISSUER".into(),
            "https://idp.example.com".into(),
        );
        env.insert("RELAYARR_OIDC_CLIENT_ID".into(), "relayarr".into());
        env.insert("RELAYARR_OIDC_AUDIENCE".into(), "relayarr".into());

        let state = Arc::new(GatewayState::new(env.clone()).expect("gateway init"));
        let app = build_admin_router(Arc::clone(&state));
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
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        let checks = body["checks"].as_array().unwrap();
        let oidc_check = checks
            .iter()
            .find(|c| c["name"] == "oidc access control")
            .expect("oidc access control check should exist");
        assert_eq!(oidc_check["warning"], true);
        assert!(
            oidc_check["detail"]
                .as_str()
                .unwrap()
                .contains("IdP client only")
        );

        // Once an allowlist is set, the warning clears.
        env.insert(
            "RELAYARR_OIDC_ALLOWED_USERS".into(),
            "admin@example.com".into(),
        );
        let state2 = Arc::new(GatewayState::new(env).expect("gateway init with allowlist"));
        let app2 = build_admin_router(Arc::clone(&state2));
        let resp2 = app2
            .oneshot(
                Request::builder()
                    .uri("/admin/api/setup-check")
                    .header("X-Relayarr-Admin-Key", &admin_key)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let bytes2 = to_bytes(resp2.into_body(), 1024 * 1024).await.unwrap();
        let body2: Value = serde_json::from_slice(&bytes2).unwrap();
        let oidc_check2 = body2["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "oidc access control")
            .expect("oidc access control check should exist");
        assert!(oidc_check2.get("warning").is_none());
        assert_eq!(oidc_check2["detail"], "Relayarr allowlist active");
    }

    #[tokio::test]
    async fn api_key_cannot_modify_admin_oidc_or_redirect_saved_credentials() {
        use axum::body::Body;
        use axum::http::Request;
        use tempfile::TempDir;
        use tower::ServiceExt;

        let dir = TempDir::new().unwrap();
        let admin_key = "a".repeat(32);
        let mut env = HashMap::new();
        env.insert(
            "RELAYARR_STATE_DIR".into(),
            dir.path().to_string_lossy().to_string(),
        );
        env.insert("RELAYARR_ADMIN_KEY".into(), admin_key.clone());

        let state = Arc::new(GatewayState::new(env).expect("gateway init"));
        let api_key = {
            let active = state.current();
            let cfg = active.runtime.admin.as_ref().unwrap().read().await;
            let (_, plaintext) = cfg
                .api_key_store
                .as_ref()
                .unwrap()
                .create("automation", "full")
                .unwrap();
            plaintext
        };

        // Seed Seerr and Radarr URLs + keys via full admin key first.
        let seed_resp = build_admin_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/admin/api/settings")
                    .header("X-Relayarr-Admin-Key", &admin_key)
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "seerr": { "url": "http://127.0.0.1:5055", "api_key": "s".repeat(24) },
                            "services": {
                                "radarr": {
                                    "url": "http://127.0.0.1:7878/api/v3",
                                    "backend_key": "b".repeat(32)
                                }
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(seed_resp.status(), StatusCode::OK);

        // API key cannot change admin.oidc_* or clear admin.
        for patch in [
            json!({ "admin": { "oidc_issuer": "https://evil.example.com" } }),
            json!({ "admin": { "oidc_allowed_users": "attacker@example.com" } }),
            json!({ "admin": null }),
            json!({ "gateway": null }),
            json!({ "seerr": { "url": "http://127.0.0.1:5056" } }),
            json!({ "services": { "radarr": { "url": "http://127.0.0.1:7879/api/v3" } } }),
        ] {
            let resp = build_admin_router(Arc::clone(&state))
                .oneshot(
                    Request::builder()
                        .method(Method::PUT)
                        .uri("/admin/api/settings")
                        .header(http::header::AUTHORIZATION, format!("Bearer {api_key}"))
                        .header(http::header::CONTENT_TYPE, "application/json")
                        .body(Body::from(patch.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "expected 403 for patch {patch}"
            );
        }
    }

    #[tokio::test]
    async fn successful_login_resets_login_rate_limiter() {
        use axum::body::Body;
        use axum::http::Request;
        use tempfile::TempDir;
        use tower::ServiceExt;

        let dir = TempDir::new().unwrap();
        let mut env = HashMap::new();
        env.insert(
            "RELAYARR_STATE_DIR".into(),
            dir.path().to_string_lossy().to_string(),
        );
        env.insert("RELAYARR_ADMIN_PASSWORD".into(), "correct-horse-9".into());

        let state = Arc::new(GatewayState::new(env).expect("gateway init"));
        let peer: SocketAddr = "127.0.0.1:55555".parse().unwrap();

        for _ in 0..3 {
            state
                .login_limiter
                .record_failure(Some(peer), &HeaderMap::new());
        }

        let mut req = Request::builder()
            .method(Method::POST)
            .uri("/admin/api/auth/login")
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "password": "correct-horse-9" }).to_string(),
            ))
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(peer));

        let resp = build_admin_router(Arc::clone(&state))
            .oneshot(req)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // After reset, 7 more failures must not trigger rate limit (threshold is 8).
        for _ in 0..7 {
            state
                .login_limiter
                .record_failure(Some(peer), &HeaderMap::new());
        }
        assert!(
            !state
                .login_limiter
                .is_limited(Some(peer), &HeaderMap::new())
        );
    }

    #[tokio::test]
    async fn password_disable_lockout_guards_oidc_auto_redirect_and_recovery_override() {
        use axum::body::{Body, to_bytes};
        use axum::http::Request;
        use tempfile::TempDir;
        use tower::ServiceExt;

        let dir = TempDir::new().unwrap();
        let mut rng = rand::rng();
        let key_bytes: [u8; 24] = rand::RngExt::random(&mut rng);
        let admin_key = hex::encode(key_bytes);
        let pw_bytes: [u8; 12] = rand::RngExt::random(&mut rng);
        let sample_pw = hex::encode(pw_bytes);

        let mut env = HashMap::new();
        env.insert(
            "RELAYARR_STATE_DIR".into(),
            dir.path().to_string_lossy().to_string(),
        );
        env.insert("RELAYARR_ADMIN_KEY".into(), admin_key.clone());
        env.insert("RELAYARR_ADMIN_PASSWORD".into(), sample_pw.clone());

        let state = Arc::new(GatewayState::new(env.clone()).expect("gateway init"));

        // 1. Disabling password login without OIDC or forward-auth must be rejected.
        let bad_disable = build_admin_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/admin/api/settings")
                    .header("X-Relayarr-Admin-Key", &admin_key)
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "admin": { "password_disabled": true } }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_disable.status(), StatusCode::BAD_REQUEST);

        // 2. Enable OIDC + auto-redirect + disable password login together.
        let ok_enable = build_admin_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/admin/api/settings")
                    .header("X-Relayarr-Admin-Key", &admin_key)
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "admin": {
                                "oidc_issuer": "https://auth.example.com",
                                "oidc_client_id": "relayarr",
                                "oidc_audience": "relayarr",
                                "oidc_auto_redirect": true,
                                "password_disabled": true
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_enable.status(), StatusCode::OK);

        // Session advertises password: false and oidc.auto_redirect: true.
        let sess_resp = build_admin_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .uri("/admin/api/auth/session")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let sess: Value =
            serde_json::from_slice(&to_bytes(sess_resp.into_body(), 65536).await.unwrap()).unwrap();
        assert_eq!(sess["methods"]["password"], false);
        assert_eq!(sess["methods"]["password_disabled"], true);
        assert_eq!(sess["methods"]["oidc"]["auto_redirect"], true);

        // Password login endpoint rejects requests with 403.
        let login_resp = build_admin_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/admin/api/auth/login")
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "password": sample_pw }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_resp.status(), StatusCode::FORBIDDEN);

        // Disabling OIDC while password_disabled is true must be rejected.
        let bad_oidc_off = build_admin_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/admin/api/settings")
                    .header("X-Relayarr-Admin-Key", &admin_key)
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "admin": {
                                "oidc_issuer": null,
                                "oidc_client_id": null,
                                "oidc_audience": null
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_oidc_off.status(), StatusCode::BAD_REQUEST);

        // 3. Recovery override RELAYARR_ADMIN_PASSWORD_AUTH=true re-enables password login
        //    and suppresses OIDC auto-redirect so an admin can recover from a broken IdP.
        let mut recovery_env = env.clone();
        recovery_env.insert("RELAYARR_ADMIN_PASSWORD_AUTH".into(), "true".into());
        let state_rec = Arc::new(GatewayState::new(recovery_env).expect("recovery gateway init"));
        let sess_rec_resp = build_admin_router(Arc::clone(&state_rec))
            .oneshot(
                Request::builder()
                    .uri("/admin/api/auth/session")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let sess_rec: Value =
            serde_json::from_slice(&to_bytes(sess_rec_resp.into_body(), 65536).await.unwrap())
                .unwrap();
        assert_eq!(sess_rec["methods"]["password"], true);
        assert_eq!(sess_rec["methods"]["password_recovery_override"], true);
        assert_eq!(sess_rec["methods"]["oidc"]["auto_redirect"], false);

        let login_rec_resp = build_admin_router(Arc::clone(&state_rec))
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/admin/api/auth/login")
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "password": sample_pw }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_rec_resp.status(), StatusCode::OK);
    }
}
