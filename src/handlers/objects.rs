use axum::body::Body;
use axum::extract::{Form, Multipart, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;
use bytes::Bytes;
use serde::Deserialize;
use serde_json::json;

use crate::audit::{self, AuditEntry};
use crate::auth::{require_auth, require_project_role, verify_csrf};
use crate::crypto::decrypt_secret;
use crate::error::AppError;
use crate::models::{format_bytes, BucketView, ProjectRole};
use crate::s3::{self, ScopedCredentials};
use crate::templates::{
    render_template, BreadcrumbItem, BrowserFolder, BrowserObject, BrowserTemplate, BucketRowView,
    NavContext, ObjectsTablePartial, PresignModalTemplate,
};
use crate::validation::{sanitize_filename, validate_object_key};
use crate::AppState;

#[derive(Deserialize)]
pub struct BrowseQuery {
    pub prefix: Option<String>,
    pub token: Option<String>,
    pub q: Option<String>,
}

#[derive(Deserialize)]
pub struct KeyQuery {
    pub key: String,
}

#[derive(Deserialize)]
pub struct FolderForm {
    pub prefix: Option<String>,
    pub folder_name: String,
    pub _csrf: Option<String>,
}

#[derive(Deserialize)]
pub struct DeleteObjectForm {
    pub key: String,
    pub prefix: Option<String>,
    pub _csrf: Option<String>,
}

#[derive(Deserialize)]
pub struct PresignForm {
    pub key: String,
    pub method: String,
    pub ttl_secs: u64,
    pub content_type: Option<String>,
    pub _csrf: Option<String>,
}

async fn load_bucket_view(state: &AppState, bucket_id: &str) -> Result<BucketView, AppError> {
    let bucket: Option<BucketView> = sqlx::query_as(
        r#"SELECT b.id, b.project_id, p.name AS project_name, p.slug AS project_slug, b.name,
                  b.garage_bucket_id, b.description, b.region, b.quota_bytes, b.max_objects,
                  b.cached_bytes, b.cached_objects, b.unfinished_multipart_bytes,
                  b.website_enabled, b.sync_status, b.sync_error, b.last_synced_at,
                  (SELECT COUNT(*) FROM bucket_key_permissions bkp
                   INNER JOIN access_keys ak ON ak.id = bkp.access_key_row_id AND ak.status = 'active'
                   WHERE bkp.bucket_id = b.id) AS key_count,
                  b.created_at
           FROM buckets b
           INNER JOIN projects p ON p.id = b.project_id
           WHERE b.id = ?"#,
    )
    .bind(bucket_id)
    .fetch_optional(&state.pool)
    .await?;
    bucket.ok_or_else(|| AppError::NotFound("Bucket not found.".to_string()))
}

/// Resolve an **active, bucket-scoped S3 credential** for object operations.
/// Never falls back to the Garage Admin API token.
pub async fn resolve_scoped_credentials(
    state: &AppState,
    bucket_id: &str,
    require_write: bool,
) -> Result<ScopedCredentials, AppError> {
    let enc_key = state
        .config
        .secrets
        .encryption_key
        .as_ref()
        .ok_or_else(|| {
            AppError::Config(
                "TARCIN_ENCRYPTION_KEY is not configured; cannot decrypt scoped S3 credentials."
                    .to_string(),
            )
        })?;

    let row: Option<(String, String, String)> = if require_write {
        sqlx::query_as(
            r#"SELECT ak.access_key_id, ak.secret_key_ciphertext, ak.secret_key_nonce
               FROM bucket_key_permissions bkp
               INNER JOIN access_keys ak ON ak.id = bkp.access_key_row_id
               WHERE bkp.bucket_id = ? AND bkp.can_write = 1
                 AND ak.status = 'active'
                 AND ak.secret_key_ciphertext IS NOT NULL
                 AND ak.secret_key_nonce IS NOT NULL
               ORDER BY ak.created_at DESC
               LIMIT 1"#,
        )
        .bind(bucket_id)
        .fetch_optional(&state.pool)
        .await?
    } else {
        sqlx::query_as(
            r#"SELECT ak.access_key_id, ak.secret_key_ciphertext, ak.secret_key_nonce
               FROM bucket_key_permissions bkp
               INNER JOIN access_keys ak ON ak.id = bkp.access_key_row_id
               WHERE bkp.bucket_id = ? AND bkp.can_read = 1
                 AND ak.status = 'active'
                 AND ak.secret_key_ciphertext IS NOT NULL
                 AND ak.secret_key_nonce IS NOT NULL
               ORDER BY bkp.can_write ASC, ak.created_at DESC
               LIMIT 1"#,
        )
        .bind(bucket_id)
        .fetch_optional(&state.pool)
        .await?
    };

    let Some((access_key_id, ct, nonce)) = row else {
        let needed = if require_write { "read/write" } else { "read" };
        return Err(AppError::Forbidden(format!(
            "No active {needed} S3 access key is attached to this bucket. Create and attach a scoped key first."
        )));
    };
    let secret_access_key = decrypt_secret(enc_key, &ct, &nonce)
        .map_err(|e| AppError::Config(format!("Could not decrypt scoped S3 credential: {e}")))?;

    Ok(ScopedCredentials {
        access_key_id,
        secret_access_key,
    })
}

fn build_breadcrumbs(prefix: &str) -> Vec<BreadcrumbItem> {
    let mut crumbs = Vec::new();
    let mut acc = String::new();
    for seg in prefix.split('/').filter(|s| !s.is_empty()) {
        acc.push_str(seg);
        acc.push('/');
        crumbs.push(BreadcrumbItem {
            label: seg.to_string(),
            prefix: acc.clone(),
        });
    }
    crumbs
}

pub async fn browse_bucket(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Path(id): Path<String>,
    Query(q): Query<BrowseQuery>,
) -> Response {
    let auth = match require_auth(&state.pool, &state.config, &jar, &headers, connect_info).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let bucket = match load_bucket_view(&state, &id).await {
        Ok(b) => b,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    let role =
        match require_project_role(&state.pool, &auth, &bucket.project_id, ProjectRole::Viewer)
            .await
        {
            Ok(r) => r,
            Err(e) => return e.to_response_for_headers(&headers),
        };
    let prefix = validate_object_key(q.prefix.as_deref().unwrap_or(""), true).unwrap_or_default();
    let search = q.q.unwrap_or_default();

    let mut folders = Vec::new();
    let mut objects = Vec::new();
    let mut next_token = String::new();
    let mut is_truncated = false;
    let mut error_msg = String::new();
    let mut has_scoped_key = false;
    let mut scoped_key_id = String::new();

    match resolve_scoped_credentials(&state, &bucket.id, false).await {
        Ok(creds) => {
            has_scoped_key = true;
            scoped_key_id = creds.access_key_id.clone();
            match s3::list_objects(
                &state.config.s3,
                &creds,
                &bucket.name,
                &prefix,
                q.token.as_deref(),
                200,
            )
            .await
            {
                Ok(res) => {
                    let needle = search.trim().to_ascii_lowercase();
                    folders = res
                        .folders
                        .into_iter()
                        .filter(|f| {
                            needle.is_empty()
                                || f.display_name.to_ascii_lowercase().contains(&needle)
                        })
                        .map(|f| BrowserFolder {
                            prefix: f.prefix,
                            name: f.display_name,
                        })
                        .collect();
                    objects = res
                        .objects
                        .into_iter()
                        .filter(|o| {
                            needle.is_empty()
                                || o.display_name.to_ascii_lowercase().contains(&needle)
                        })
                        .map(|o| BrowserObject {
                            key: o.key,
                            name: o.display_name,
                            size_str: format_bytes(o.size),
                            last_modified: crate::templates::short_ts(&o.last_modified),
                            etag_short: o.etag.chars().take(10).collect(),
                        })
                        .collect();
                    next_token = res.next_continuation_token.unwrap_or_default();
                    is_truncated = res.is_truncated;
                }
                Err(e) => error_msg = e.user_message(),
            }
        }
        Err(e) => error_msg = e.user_message(),
    }

    let nav = NavContext::from_auth(
        &auth,
        "buckets",
        &state.config.s3.public_endpoint,
        &state.config.s3.region,
    );
    let tpl = BrowserTemplate {
        nav,
        bucket: BucketRowView::from(bucket),
        breadcrumbs: build_breadcrumbs(&prefix),
        prefix,
        folders,
        objects,
        search,
        can_write: role.can_write_objects() || auth.is_admin(),
        has_scoped_key,
        scoped_key_id,
        next_token,
        is_truncated,
        error_msg,
        presign_default_ttl: state.config.s3.presign_default_ttl_secs,
        presign_max_ttl: state.config.s3.presign_max_ttl_secs,
        max_upload_mb: state.config.server.max_upload_bytes / (1024 * 1024),
    };
    render_template(&tpl).unwrap_or_else(|e| e.to_response_for_headers(&headers))
}

pub async fn objects_table(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Path(id): Path<String>,
    Query(q): Query<BrowseQuery>,
) -> Response {
    let auth = match require_auth(&state.pool, &state.config, &jar, &headers, connect_info).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let bucket = match load_bucket_view(&state, &id).await {
        Ok(b) => b,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    let role =
        match require_project_role(&state.pool, &auth, &bucket.project_id, ProjectRole::Viewer)
            .await
        {
            Ok(r) => r,
            Err(e) => return e.to_response_for_headers(&headers),
        };
    let prefix = validate_object_key(q.prefix.as_deref().unwrap_or(""), true).unwrap_or_default();
    let creds = match resolve_scoped_credentials(&state, &bucket.id, false).await {
        Ok(c) => c,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    let res = match s3::list_objects(
        &state.config.s3,
        &creds,
        &bucket.name,
        &prefix,
        q.token.as_deref(),
        200,
    )
    .await
    {
        Ok(r) => r,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    let needle = q.q.unwrap_or_default().trim().to_ascii_lowercase();
    let folders = res
        .folders
        .into_iter()
        .filter(|f| needle.is_empty() || f.display_name.to_ascii_lowercase().contains(&needle))
        .map(|f| BrowserFolder {
            prefix: f.prefix,
            name: f.display_name,
        })
        .collect();
    let objects = res
        .objects
        .into_iter()
        .filter(|o| needle.is_empty() || o.display_name.to_ascii_lowercase().contains(&needle))
        .map(|o| BrowserObject {
            key: o.key,
            name: o.display_name,
            size_str: format_bytes(o.size),
            last_modified: crate::templates::short_ts(&o.last_modified),
            etag_short: o.etag.chars().take(10).collect(),
        })
        .collect();
    let tpl = ObjectsTablePartial {
        csrf_token: auth.csrf_token.clone(),
        bucket_id: bucket.id,
        prefix,
        folders,
        objects,
        can_write: role.can_write_objects() || auth.is_admin(),
        next_token: res.next_continuation_token.unwrap_or_default(),
        is_truncated: res.is_truncated,
    };
    render_template(&tpl).unwrap_or_else(|e| e.to_response_for_headers(&headers))
}

pub async fn upload_object(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Path(id): Path<String>,
    mut multipart: Multipart,
) -> Response {
    let auth = match require_auth(&state.pool, &state.config, &jar, &headers, connect_info).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let bucket = match load_bucket_view(&state, &id).await {
        Ok(b) => b,
        Err(e) => return e.to_response_for_headers(&headers),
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

    let mut csrf_field: Option<String> = None;
    let mut prefix = String::new();
    let mut filename = String::new();
    let mut content_type: Option<String> = None;
    let mut file_bytes: Option<Bytes> = None;

    while let Ok(Some(field)) = multipart.next_field().await {
        match field.name().unwrap_or("") {
            "_csrf" => {
                csrf_field = field.text().await.ok();
            }
            "prefix" => {
                prefix = field.text().await.unwrap_or_default();
            }
            "file" => {
                filename = field.file_name().unwrap_or("").to_string();
                content_type = field.content_type().map(|s| s.to_string());
                match field.bytes().await {
                    Ok(b) => {
                        if b.len() > state.config.server.max_upload_bytes {
                            return AppError::QuotaExceeded(format!(
                                "File exceeds maximum console upload size of {} MiB.",
                                state.config.server.max_upload_bytes / (1024 * 1024)
                            ))
                            .to_response_for_headers(&headers);
                        }
                        file_bytes = Some(b);
                    }
                    Err(e) => {
                        return AppError::Validation(format!("Failed to read upload: {e}"))
                            .to_response_for_headers(&headers);
                    }
                }
            }
            _ => {}
        }
    }

    if let Err(e) = verify_csrf(&auth, &headers, csrf_field.as_deref()) {
        return e.to_response_for_headers(&headers);
    }
    let Some(data) = file_bytes else {
        return AppError::Validation("Please select a file to upload.".to_string())
            .to_response_for_headers(&headers);
    };
    let clean_name = match sanitize_filename(&filename) {
        Ok(n) => n,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    let clean_prefix = match validate_object_key(&prefix, true) {
        Ok(p) => p,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    let key = if clean_prefix.is_empty() {
        clean_name
    } else if clean_prefix.ends_with('/') {
        format!("{clean_prefix}{clean_name}")
    } else {
        format!("{clean_prefix}/{clean_name}")
    };

    // Enforce project storage quota before uploading!
    let (proj_quota, proj_used): (i64, i64) = sqlx::query_as(
        r#"SELECT p.quota_bytes,
                  COALESCE((SELECT SUM(b.cached_bytes) FROM buckets b WHERE b.project_id = p.id), 0)
           FROM projects p WHERE p.id = ?"#,
    )
    .bind(&bucket.project_id)
    .fetch_one(&state.pool)
    .await
    .unwrap_or((0, 0));

    let incoming = data.len() as i64;
    if proj_quota > 0 && proj_used + incoming > proj_quota {
        return AppError::QuotaExceeded(format!(
            "Upload would exceed project quota ({} used + {} upload > {}).",
            format_bytes(proj_used),
            format_bytes(incoming),
            format_bytes(proj_quota)
        ))
        .to_response_for_headers(&headers);
    }

    let creds = match resolve_scoped_credentials(&state, &bucket.id, true).await {
        Ok(c) => c,
        Err(e) => return e.to_response_for_headers(&headers),
    };

    if let Err(e) = s3::put_object(
        &state.config.s3,
        &creds,
        &bucket.name,
        &key,
        data,
        content_type.as_deref(),
    )
    .await
    {
        return e.to_response_for_headers(&headers);
    }

    let _ = sqlx::query(
        "UPDATE buckets SET cached_bytes = cached_bytes + ?, cached_objects = cached_objects + 1 WHERE id = ?",
    )
    .bind(incoming)
    .bind(&bucket.id)
    .execute(&state.pool)
    .await;

    audit::record(
        &state.pool,
        AuditEntry {
            actor_user_id: Some(&auth.user.id),
            actor_username: &auth.user.username,
            project_id: Some(&bucket.project_id),
            action: "object.uploaded",
            target_type: "object",
            target_id: &key,
            target_name: &format!("{}/{key}", bucket.name),
            status: "success",
            ip_address: &auth.ip_address,
            user_agent: &auth.user_agent,
            details: json!({ "bytes": incoming, "bucket": bucket.name }),
        },
    )
    .await;

    let dest = format!(
        "/buckets/{}/browse?prefix={}",
        bucket.id,
        percent_encoding::utf8_percent_encode(&clean_prefix, percent_encoding::NON_ALPHANUMERIC)
    );
    Redirect::to(&dest).into_response()
}

pub async fn create_folder(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Path(id): Path<String>,
    Form(form): Form<FolderForm>,
) -> Response {
    let auth = match require_auth(&state.pool, &state.config, &jar, &headers, connect_info).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Err(e) = verify_csrf(&auth, &headers, form._csrf.as_deref()) {
        return e.to_response_for_headers(&headers);
    }
    let bucket = match load_bucket_view(&state, &id).await {
        Ok(b) => b,
        Err(e) => return e.to_response_for_headers(&headers),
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
    let prefix =
        validate_object_key(form.prefix.as_deref().unwrap_or(""), true).unwrap_or_default();
    let folder = form.folder_name.trim().trim_matches('/');
    if folder.is_empty() || folder.contains("..") || folder.contains('\\') || folder.contains('/') {
        return AppError::Validation("Invalid folder name.".to_string())
            .to_response_for_headers(&headers);
    }
    let key = if prefix.is_empty() {
        format!("{folder}/")
    } else if prefix.ends_with('/') {
        format!("{prefix}{folder}/")
    } else {
        format!("{prefix}/{folder}/")
    };
    let creds = match resolve_scoped_credentials(&state, &bucket.id, true).await {
        Ok(c) => c,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    if let Err(e) = s3::put_object(
        &state.config.s3,
        &creds,
        &bucket.name,
        &key,
        Bytes::new(),
        Some("application/x-directory"),
    )
    .await
    {
        return e.to_response_for_headers(&headers);
    }

    audit::record(
        &state.pool,
        AuditEntry {
            actor_user_id: Some(&auth.user.id),
            actor_username: &auth.user.username,
            project_id: Some(&bucket.project_id),
            action: "object.folder_created",
            target_type: "object",
            target_id: &key,
            target_name: &format!("{}/{key}", bucket.name),
            status: "success",
            ip_address: &auth.ip_address,
            user_agent: &auth.user_agent,
            details: json!({ "bucket": bucket.name }),
        },
    )
    .await;

    let dest = format!(
        "/buckets/{}/browse?prefix={}",
        bucket.id,
        percent_encoding::utf8_percent_encode(&prefix, percent_encoding::NON_ALPHANUMERIC)
    );
    Redirect::to(&dest).into_response()
}

pub async fn download_object(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Path(id): Path<String>,
    Query(q): Query<KeyQuery>,
) -> Response {
    let auth = match require_auth(&state.pool, &state.config, &jar, &headers, connect_info).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let bucket = match load_bucket_view(&state, &id).await {
        Ok(b) => b,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    if let Err(e) =
        require_project_role(&state.pool, &auth, &bucket.project_id, ProjectRole::Viewer).await
    {
        return e.to_response_for_headers(&headers);
    }
    let key = match validate_object_key(&q.key, false) {
        Ok(k) => k,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    let creds = match resolve_scoped_credentials(&state, &bucket.id, false).await {
        Ok(c) => c,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    let (data, ct) = match s3::get_object(&state.config.s3, &creds, &bucket.name, &key).await {
        Ok(res) => res,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    let fname = key
        .rsplit('/')
        .next()
        .unwrap_or("download")
        .replace('"', "");
    let disposition = format!("attachment; filename=\"{fname}\"");

    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, ct),
            (header::CONTENT_DISPOSITION, disposition),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
        ],
        Body::from(data),
    )
        .into_response()
}

pub async fn delete_object(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Path(id): Path<String>,
    Form(form): Form<DeleteObjectForm>,
) -> Response {
    let auth = match require_auth(&state.pool, &state.config, &jar, &headers, connect_info).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Err(e) = verify_csrf(&auth, &headers, form._csrf.as_deref()) {
        return e.to_response_for_headers(&headers);
    }
    let bucket = match load_bucket_view(&state, &id).await {
        Ok(b) => b,
        Err(e) => return e.to_response_for_headers(&headers),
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
    let key = match validate_object_key(&form.key, false) {
        Ok(k) => k,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    let creds = match resolve_scoped_credentials(&state, &bucket.id, true).await {
        Ok(c) => c,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    if let Err(e) = s3::delete_object(&state.config.s3, &creds, &bucket.name, &key).await {
        return e.to_response_for_headers(&headers);
    }

    audit::record(
        &state.pool,
        AuditEntry {
            actor_user_id: Some(&auth.user.id),
            actor_username: &auth.user.username,
            project_id: Some(&bucket.project_id),
            action: "object.deleted",
            target_type: "object",
            target_id: &key,
            target_name: &format!("{}/{key}", bucket.name),
            status: "success",
            ip_address: &auth.ip_address,
            user_agent: &auth.user_agent,
            details: json!({ "bucket": bucket.name }),
        },
    )
    .await;

    let prefix = form.prefix.unwrap_or_default();
    let dest = format!(
        "/buckets/{}/browse?prefix={}",
        bucket.id,
        percent_encoding::utf8_percent_encode(&prefix, percent_encoding::NON_ALPHANUMERIC)
    );
    if headers.get("hx-request").is_some() {
        return ([("HX-Redirect", dest.as_str())], "Deleted").into_response();
    }
    Redirect::to(&dest).into_response()
}

pub async fn presign_object(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Path(id): Path<String>,
    Form(form): Form<PresignForm>,
) -> Response {
    let auth = match require_auth(&state.pool, &state.config, &jar, &headers, connect_info).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Err(e) = verify_csrf(&auth, &headers, form._csrf.as_deref()) {
        return e.to_response_for_headers(&headers);
    }
    let bucket = match load_bucket_view(&state, &id).await {
        Ok(b) => b,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    let is_put = form.method.eq_ignore_ascii_case("PUT");
    let required_role = if is_put {
        ProjectRole::Developer
    } else {
        ProjectRole::Viewer
    };
    if let Err(e) =
        require_project_role(&state.pool, &auth, &bucket.project_id, required_role).await
    {
        return e.to_response_for_headers(&headers);
    }
    let key = match validate_object_key(&form.key, false) {
        Ok(k) => k,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    let creds = match resolve_scoped_credentials(&state, &bucket.id, is_put).await {
        Ok(c) => c,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    let ttl = form
        .ttl_secs
        .clamp(60, state.config.s3.presign_max_ttl_secs);
    let signed_url = if is_put {
        s3::presign_put_url(
            &state.config.s3,
            &creds,
            &bucket.name,
            &key,
            form.content_type.as_deref(),
            ttl,
        )
        .await
    } else {
        s3::presign_get_url(&state.config.s3, &creds, &bucket.name, &key, ttl).await
    };
    let url = match signed_url {
        Ok(u) => u,
        Err(e) => return e.to_response_for_headers(&headers),
    };

    audit::record(
        &state.pool,
        AuditEntry {
            actor_user_id: Some(&auth.user.id),
            actor_username: &auth.user.username,
            project_id: Some(&bucket.project_id),
            action: if is_put {
                "object.presign_put"
            } else {
                "object.presign_get"
            },
            target_type: "object",
            target_id: &key,
            target_name: &format!("{}/{key}", bucket.name),
            status: "success",
            ip_address: &auth.ip_address,
            user_agent: &auth.user_agent,
            // Do NOT log the signed URL itself (it is a bearer capability token!)
            details: json!({ "ttl_secs": ttl, "method": if is_put { "PUT" } else { "GET" } }),
        },
    )
    .await;

    let label = if ttl >= 86400 {
        format!("{} day(s)", ttl / 86400)
    } else if ttl >= 3600 {
        format!("{} hour(s)", ttl / 3600)
    } else {
        format!("{} minute(s)", ttl / 60)
    };

    let tpl = PresignModalTemplate {
        method: if is_put {
            "PUT".to_string()
        } else {
            "GET".to_string()
        },
        object_key: key,
        expires_in_label: label,
        url,
    };
    render_template(&tpl).unwrap_or_else(|e| e.to_response_for_headers(&headers))
}
