mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::{Duration, Utc};
use tarcin_cloud::handlers::short_links::{generate_short_code, safe_content_headers};
use tower::ServiceExt;
use uuid::Uuid;

use common::spawn_test_app;

#[test]
fn short_code_is_8_alphanumeric_chars() {
    let c1 = generate_short_code();
    let c2 = generate_short_code();
    assert_eq!(c1.len(), 8);
    assert!(c1.chars().all(|c| c.is_ascii_alphanumeric()));
    assert_ne!(c1, c2);
}

#[test]
fn safe_content_headers_blocks_inline_html_and_svg_xss() {
    let (ct_png, disp_png) = safe_content_headers("image/png", "images/logo.png");
    assert_eq!(ct_png, "image/png");
    assert!(disp_png.starts_with("inline;"));

    let (ct_txt, disp_txt) = safe_content_headers("text/plain; charset=utf-8", "notes.txt");
    assert_eq!(ct_txt, "text/plain; charset=utf-8");
    assert!(disp_txt.starts_with("inline;"));

    let (ct_svg, disp_svg) = safe_content_headers("image/svg+xml", "icon.svg");
    assert_eq!(ct_svg, "application/octet-stream");
    assert!(disp_svg.starts_with("attachment;"));

    let (ct_html, disp_html) = safe_content_headers("text/html", "evil.html");
    assert_eq!(ct_html, "application/octet-stream");
    assert!(disp_html.starts_with("attachment;"));
}

#[tokio::test]
async fn short_link_handles_missing_revoked_and_expired() {
    let app = spawn_test_app(None, None).await;
    let now = Utc::now().to_rfc3339();
    let proj_id = Uuid::new_v4().to_string();
    let bkt_id = Uuid::new_v4().to_string();

    sqlx::query(
        "INSERT INTO projects (id, name, slug, quota_bytes, max_buckets, is_active, created_at, updated_at) VALUES (?, 'P', 'p', 1000, 5, 1, ?, ?)",
    )
    .bind(&proj_id)
    .bind(&now)
    .bind(&now)
    .execute(&app.pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO buckets (id, project_id, name, region, sync_status, created_at, updated_at) VALUES (?, ?, 'bkt', 'garage', 'synced', ?, ?)",
    )
    .bind(&bkt_id)
    .bind(&proj_id)
    .bind(&now)
    .bind(&now)
    .execute(&app.pool)
    .await
    .unwrap();

    // Revoked short link
    sqlx::query(
        "INSERT INTO short_links (code, bucket_id, object_key, is_revoked, hit_count, created_at) VALUES ('REVOKED1', ?, 'a.png', 1, 0, ?)",
    )
    .bind(&bkt_id)
    .bind(&now)
    .execute(&app.pool)
    .await
    .unwrap();

    // Expired short link
    let past = (Utc::now() - Duration::hours(2)).to_rfc3339();
    sqlx::query(
        "INSERT INTO short_links (code, bucket_id, object_key, expires_at, is_revoked, hit_count, created_at) VALUES ('EXPIRED1', ?, 'b.png', ?, 0, 0, ?)",
    )
    .bind(&bkt_id)
    .bind(&past)
    .bind(&now)
    .execute(&app.pool)
    .await
    .unwrap();

    let missing = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/s/NOPE1234")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    let revoked = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/s/REVOKED1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoked.status(), StatusCode::GONE);

    let expired = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/s/EXPIRED1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(expired.status(), StatusCode::GONE);
}
