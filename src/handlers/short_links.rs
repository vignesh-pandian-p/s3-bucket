use axum::body::Body;
use axum::extract::{Form, Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;
use chrono::{DateTime, Duration, Utc};
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use serde_json::json;

use crate::audit::{self, AuditEntry};
use crate::auth::{require_auth, require_project_role, verify_csrf};
use crate::error::AppError;
use crate::handlers::objects::resolve_scoped_credentials;
use crate::models::{Bucket, ProjectRole};
use crate::s3;
use crate::templates::{render_template, ShortLinkModalTemplate};
use crate::validation::validate_object_key;
use crate::AppState;

const CODE_ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const CODE_LEN: usize = 8;

#[derive(Deserialize)]
pub struct CreateShortLinkForm {
    pub key: String,
    pub ttl_secs: Option<i64>,
    pub _csrf: Option<String>,
}

#[derive(Deserialize)]
pub struct CsrfOnlyForm {
    pub _csrf: Option<String>,
}

pub fn generate_short_code() -> String {
    let mut bytes = [0u8; CODE_LEN];
    OsRng.fill_bytes(&mut bytes);
    bytes
        .iter()
        .map(|b| CODE_ALPHABET[(*b as usize) % CODE_ALPHABET.len()] as char)
        .collect()
}

/// Safe inline vs attachment policy to prevent stored XSS via HTML/SVG short links.
pub fn safe_content_headers(content_type: &str, key: &str) -> (String, String) {
    let lower = content_type.to_ascii_lowercase();
    let lower_key = key.to_ascii_lowercase();
    let is_active_web_content = lower.contains("html")
        || lower.contains("svg")
        || lower.contains("javascript")
        || lower.contains("xml")
        || lower_key.ends_with(".html")
        || lower_key.ends_with(".htm")
        || lower_key.ends_with(".svg")
        || lower_key.ends_with(".xhtml");

    let fname = key
        .rsplit('/')
        .next()
        .unwrap_or("file")
        .replace(['"', '\r', '\n'], "");

    if is_active_web_content {
        (
            "application/octet-stream".to_string(),
            format!("attachment; filename=\"{fname}\""),
        )
    } else {
        let ct = if content_type.trim().is_empty() {
            "application/octet-stream".to_string()
        } else {
            content_type.to_string()
        };
        (ct, format!("inline; filename=\"{fname}\""))
    }
}

pub async fn create_short_link(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Path(bucket_id): Path<String>,
    Form(form): Form<CreateShortLinkForm>,
) -> Response {
    let auth = match require_auth(&state.pool, &state.config, &jar, &headers, connect_info).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Err(e) = verify_csrf(&auth, &headers, form._csrf.as_deref()) {
        return e.to_response_for_headers(&headers);
    }
    let bucket: Option<Bucket> = sqlx::query_as("SELECT * FROM buckets WHERE id = ?")
        .bind(&bucket_id)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten();
    let Some(bucket) = bucket else {
        return AppError::NotFound("Bucket not found.".to_string())
            .to_response_for_headers(&headers);
    };
    if let Err(e) =
        require_project_role(&state.pool, &auth, &bucket.project_id, ProjectRole::Viewer).await
    {
        return e.to_response_for_headers(&headers);
    }
    let key = match validate_object_key(&form.key, false) {
        Ok(k) => k,
        Err(e) => return e.to_response_for_headers(&headers),
    };

    // Ensure bucket actually has a readable scoped key before minting a short link
    if let Err(e) = resolve_scoped_credentials(&state, &bucket.id, false).await {
        return e.to_response_for_headers(&headers);
    }

    let ttl = form.ttl_secs.unwrap_or(86400);
    let (expires_at, expires_label) = if ttl <= 0 {
        (None, "Never (revocable)".to_string())
    } else {
        let clamped = ttl.clamp(60, 365 * 24 * 3600);
        let label = if clamped >= 86400 {
            format!("{} day(s)", clamped / 86400)
        } else if clamped >= 3600 {
            format!("{} hour(s)", clamped / 3600)
        } else {
            format!("{} minute(s)", clamped / 60)
        };
        (
            Some((Utc::now() + Duration::seconds(clamped)).to_rfc3339()),
            label,
        )
    };

    let now = Utc::now().to_rfc3339();
    let mut code = generate_short_code();
    let mut inserted = false;
    for _ in 0..5 {
        let res = sqlx::query(
            r#"INSERT INTO short_links (code, bucket_id, object_key, created_by, expires_at, is_revoked, hit_count, created_at)
               VALUES (?, ?, ?, ?, ?, 0, 0, ?)"#,
        )
        .bind(&code)
        .bind(&bucket.id)
        .bind(&key)
        .bind(&auth.user.id)
        .bind(&expires_at)
        .bind(&now)
        .execute(&state.pool)
        .await;
        if res.is_ok() {
            inserted = true;
            break;
        }
        code = generate_short_code();
    }
    if !inserted {
        return AppError::Internal(anyhow::anyhow!("Failed to allocate unique short link code"))
            .to_response_for_headers(&headers);
    }

    let base = state.config.server.public_base_url.trim_end_matches('/');
    let url = format!("{base}/s/{code}");

    audit::record(
        &state.pool,
        AuditEntry {
            actor_user_id: Some(&auth.user.id),
            actor_username: &auth.user.username,
            project_id: Some(&bucket.project_id),
            action: "object.short_link_created",
            target_type: "short_link",
            target_id: &code,
            target_name: &format!("{}/{key}", bucket.name),
            status: "success",
            ip_address: &auth.ip_address,
            user_agent: &auth.user_agent,
            details: json!({ "bucket": bucket.name, "expires_at": expires_at }),
        },
    )
    .await;

    let tpl = ShortLinkModalTemplate {
        code,
        url,
        object_key: key,
        bucket_name: bucket.name,
        expires_label,
    };
    render_template(&tpl).unwrap_or_else(|e| e.to_response_for_headers(&headers))
}

pub async fn resolve_short_link(
    State(state): State<AppState>,
    Path(code): Path<String>,
) -> Response {
    if code.len() < 4 || code.len() > 32 || !code.chars().all(|c| c.is_ascii_alphanumeric()) {
        return (StatusCode::NOT_FOUND, "Short link not found.").into_response();
    }

    let row: Option<(String, String, String, Option<String>, i64)> = sqlx::query_as(
        r#"SELECT s.bucket_id, b.name, s.object_key, s.expires_at, s.is_revoked
           FROM short_links s
           INNER JOIN buckets b ON b.id = s.bucket_id
           WHERE s.code = ?"#,
    )
    .bind(&code)
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten();

    let Some((bucket_id, bucket_name, object_key, expires_at, is_revoked)) = row else {
        return (StatusCode::NOT_FOUND, "Short link not found.").into_response();
    };
    if is_revoked == 1 {
        return (StatusCode::GONE, "This short link has been revoked.").into_response();
    }
    if let Some(ref exp) = expires_at {
        if let Ok(dt) = DateTime::parse_from_rfc3339(exp) {
            if dt.with_timezone(&Utc) <= Utc::now() {
                return (StatusCode::GONE, "This short link has expired.").into_response();
            }
        }
    }

    let creds = match resolve_scoped_credentials(&state, &bucket_id, false).await {
        Ok(c) => c,
        Err(_) => {
            return (
                StatusCode::BAD_GATEWAY,
                "Storage credentials unavailable for this link.",
            )
                .into_response();
        }
    };

    let (data, raw_ct) =
        match s3::get_object(&state.config.s3, &creds, &bucket_name, &object_key).await {
            Ok(res) => res,
            Err(_) => {
                return (StatusCode::NOT_FOUND, "Object not found.").into_response();
            }
        };

    let now = Utc::now().to_rfc3339();
    let _ = sqlx::query(
        "UPDATE short_links SET hit_count = hit_count + 1, last_accessed_at = ? WHERE code = ?",
    )
    .bind(&now)
    .bind(&code)
    .execute(&state.pool)
    .await;

    let (safe_ct, disposition) = safe_content_headers(&raw_ct, &object_key);
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, safe_ct),
            (header::CONTENT_DISPOSITION, disposition),
            (header::CACHE_CONTROL, "private, max-age=300".to_string()),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
        ],
        Body::from(data),
    )
        .into_response()
}

pub async fn revoke_short_link(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Path((bucket_id, code)): Path<(String, String)>,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let auth = match require_auth(&state.pool, &state.config, &jar, &headers, connect_info).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Err(e) = verify_csrf(&auth, &headers, form._csrf.as_deref()) {
        return e.to_response_for_headers(&headers);
    }
    let bucket: Option<Bucket> = sqlx::query_as("SELECT * FROM buckets WHERE id = ?")
        .bind(&bucket_id)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten();
    let Some(bucket) = bucket else {
        return AppError::NotFound("Bucket not found.".to_string())
            .to_response_for_headers(&headers);
    };
    if let Err(e) = require_project_role(
        &state.pool,
        &auth,
        &bucket.project_id,
        ProjectRole::Developer,
    )
    .await
    {
        return e.to_response_for_headers(&headers);
    }

    let _ = sqlx::query("UPDATE short_links SET is_revoked = 1 WHERE code = ? AND bucket_id = ?")
        .bind(&code)
        .bind(&bucket.id)
        .execute(&state.pool)
        .await;

    audit::record(
        &state.pool,
        AuditEntry {
            actor_user_id: Some(&auth.user.id),
            actor_username: &auth.user.username,
            project_id: Some(&bucket.project_id),
            action: "object.short_link_revoked",
            target_type: "short_link",
            target_id: &code,
            target_name: &code,
            status: "success",
            ip_address: &auth.ip_address,
            user_agent: &auth.user_agent,
            details: json!({ "bucket": bucket.name }),
        },
    )
    .await;

    Redirect::to(&format!("/buckets/{bucket_id}")).into_response()
}
