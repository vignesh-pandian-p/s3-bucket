mod common;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use scrypt::{scrypt as scrypt_kdf, Params as ScryptParams};
use tower::ServiceExt;

use common::{insert_argon_user, insert_user, spawn_test_app};

fn extract_cookie(resp: &axum::response::Response) -> Option<String> {
    resp.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .find_map(|v| {
            let s = v.to_str().ok()?;
            s.split(';').next().map(|c| c.to_string())
        })
}

fn extract_csrf_meta(html: &str) -> Option<String> {
    let marker = r#"<meta name="csrf-token" content=""#;
    let start = html.find(marker)? + marker.len();
    let end = html[start..].find('"')?;
    Some(html[start..start + end].to_string())
}

#[tokio::test]
async fn unauthenticated_redirects_and_sets_security_headers() {
    let app = spawn_test_app(None, None).await;
    let resp = app
        .router
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers().get(header::LOCATION).unwrap(), "/login");
    assert_eq!(
        resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );
    assert_eq!(resp.headers().get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
    assert!(resp
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .is_some());
}

#[tokio::test]
async fn cross_origin_post_is_blocked() {
    let app = spawn_test_app(None, None).await;
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/login")
                .header(header::ORIGIN, "https://evil.example.com")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("username=admin&password=secret"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn legacy_scrypt_login_migrates_to_argon2id() {
    let app = spawn_test_app(None, None).await;
    let password = "OldPythonPortalPassword!2026";
    let salt = "saltsalt12345678";
    let params = ScryptParams::new(14, 8, 1, 64).unwrap();
    let mut dk = [0u8; 64];
    scrypt_kdf(password.as_bytes(), salt.as_bytes(), &params, &mut dk).unwrap();
    let werkzeug_hash = format!("scrypt:16384:8:1${salt}${}", hex::encode(dk));

    let user_id = insert_user(
        &app.pool,
        "legacydev",
        "legacydev@tarcin.in",
        &werkzeug_hash,
        "scrypt_legacy",
        "developer",
    )
    .await;

    let body = format!("username=legacydev&password={password}");
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/login")
                .header(header::ORIGIN, "http://localhost:8090")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let cookie = extract_cookie(&resp).expect("session cookie");
    assert!(cookie.starts_with("tarcin_session="));

    // Confirm SQLite row was upgraded transparently to Argon2id
    let (new_hash, new_algo): (String, String) =
        sqlx::query_as("SELECT password_hash, password_algo FROM users WHERE id = ?")
            .bind(&user_id)
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!(new_algo, "argon2id");
    assert!(new_hash.starts_with("$argon2id$"));

    // Confirm audit event was written
    let (audit_count,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM audit_logs WHERE action = 'auth.password_migrated_argon2id'",
    )
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(audit_count, 1);

    // Developer must NOT access admin-only /users
    let users_resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/users")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(users_resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn csrf_enforced_and_admin_token_never_exposed_in_html() {
    let secret_token = "GARAGE_ADMIN_TOP_SECRET_TOKEN_XYZ";
    let app = spawn_test_app(None, Some(secret_token)).await;
    insert_argon_user(
        &app.pool,
        "adminuser",
        "admin@tarcin.in",
        "StrongAdminPass!2026",
        "admin",
    )
    .await;

    let login_resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/login")
                .header(header::ORIGIN, "http://localhost:8090")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "username=adminuser&password=StrongAdminPass!2026",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let cookie = extract_cookie(&login_resp).unwrap();

    // Dashboard must NOT contain the Garage admin token
    let dash_resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dash_resp.status(), StatusCode::OK);
    let html_bytes = dash_resp.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8_lossy(&html_bytes);
    assert!(!html.contains(secret_token));
    let csrf = extract_csrf_meta(&html).expect("csrf meta token");

    // Mutating request WITHOUT CSRF must fail with 403
    let bad_csrf = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/projects")
                .header(header::ORIGIN, "http://localhost:8090")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("name=Bad&slug=bad-proj&quota_gib=5"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_csrf.status(), StatusCode::FORBIDDEN);

    // Mutating request WITH valid CSRF succeeds
    let ok_resp = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/projects")
                .header(header::ORIGIN, "http://localhost:8090")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "name=Core%20API&slug=core-api&quota_gib=20&max_buckets=5",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn login_rate_limiting_blocks_brute_force() {
    let app = spawn_test_app(None, None).await;
    insert_argon_user(
        &app.pool,
        "victim",
        "victim@tarcin.in",
        "VeryStrongPass!2026",
        "developer",
    )
    .await;

    let mut statuses = Vec::new();
    for _ in 0..6 {
        let resp = app
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/login")
                    .header(header::ORIGIN, "http://localhost:8090")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("username=victim&password=wrongpassword"))
                    .unwrap(),
            )
            .await
            .unwrap();
        statuses.push(resp.status());
    }
    assert!(statuses.contains(&StatusCode::TOO_MANY_REQUESTS));
}
