use axum::extract::{Form, Path, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::audit::{self, AuditEntry};
use crate::auth::{require_admin, require_auth, require_project_role, verify_csrf, AuthUser};
use crate::error::{htmx_toast, AppError};
use crate::handlers::projects::fetch_accessible_projects;
use crate::models::{
    format_bytes, AccessKeyView, Bucket, BucketKeyPermView, BucketView, Project, ProjectRole,
};
use crate::templates::{
    render_template, short_ts, BucketDetailTemplate, BucketRowView, BucketsTablePartial,
    BucketsTemplate, KeyRowView, NavContext, ShortLinkView,
};
use crate::validation::{validate_bucket_name, validate_quota_gib};
use crate::AppState;

#[derive(Deserialize)]
pub struct SearchQuery {
    pub q: Option<String>,
}

#[derive(Deserialize)]
pub struct CreateBucketForm {
    pub project_id: String,
    pub name: String,
    pub description: Option<String>,
    pub quota_gib: Option<String>,
    pub max_objects: Option<String>,
    pub _csrf: Option<String>,
}

#[derive(Deserialize)]
pub struct UpdateBucketQuotaForm {
    pub quota_gib: Option<String>,
    pub max_objects: Option<String>,
    pub _csrf: Option<String>,
}

#[derive(Deserialize)]
pub struct CsrfOnlyForm {
    pub _csrf: Option<String>,
}

pub async fn fetch_accessible_buckets(
    state: &AppState,
    auth: &AuthUser,
    search: &str,
) -> Result<Vec<BucketRowView>, AppError> {
    let pattern = format!("%{}%", search.trim().to_ascii_lowercase());
    let rows: Vec<BucketView> = if auth.is_admin() {
        if search.trim().is_empty() {
            sqlx::query_as(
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
                   ORDER BY b.name ASC"#,
            )
            .fetch_all(&state.pool)
            .await?
        } else {
            sqlx::query_as(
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
                   WHERE LOWER(b.name) LIKE ? OR LOWER(p.name) LIKE ? OR LOWER(b.description) LIKE ?
                   ORDER BY b.name ASC"#,
            )
            .bind(&pattern)
            .bind(&pattern)
            .bind(&pattern)
            .fetch_all(&state.pool)
            .await?
        }
    } else if search.trim().is_empty() {
        sqlx::query_as(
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
               INNER JOIN project_members pm ON pm.project_id = p.id AND pm.user_id = ?
               ORDER BY b.name ASC"#,
        )
        .bind(&auth.user.id)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query_as(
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
               INNER JOIN project_members pm ON pm.project_id = p.id AND pm.user_id = ?
               WHERE LOWER(b.name) LIKE ? OR LOWER(p.name) LIKE ? OR LOWER(b.description) LIKE ?
               ORDER BY b.name ASC"#,
        )
        .bind(&auth.user.id)
        .bind(&pattern)
        .bind(&pattern)
        .bind(&pattern)
        .fetch_all(&state.pool)
        .await?
    };

    Ok(rows.into_iter().map(BucketRowView::from).collect())
}

pub async fn list_buckets(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Query(q): Query<SearchQuery>,
) -> Response {
    let auth = match require_auth(&state.pool, &state.config, &jar, &headers, connect_info).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let search = q.q.unwrap_or_default();
    let buckets = match fetch_accessible_buckets(&state, &auth, &search).await {
        Ok(b) => b,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    let projects = fetch_accessible_projects(&state, &auth, "")
        .await
        .unwrap_or_default();
    let can_create = auth.is_admin() || !projects.is_empty();
    let nav = NavContext::from_auth(
        &auth,
        "buckets",
        &state.config.s3.public_endpoint,
        &state.config.s3.region,
    );
    let tpl = BucketsTemplate {
        nav,
        buckets,
        projects,
        search,
        can_create,
    };
    render_template(&tpl).unwrap_or_else(|e| e.to_response_for_headers(&headers))
}

pub async fn buckets_table(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Query(q): Query<SearchQuery>,
) -> Response {
    let auth = match require_auth(&state.pool, &state.config, &jar, &headers, connect_info).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let buckets = match fetch_accessible_buckets(&state, &auth, q.q.as_deref().unwrap_or("")).await
    {
        Ok(b) => b,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    let tpl = BucketsTablePartial {
        csrf_token: auth.csrf_token.clone(),
        is_admin: auth.is_admin(),
        buckets,
    };
    render_template(&tpl).unwrap_or_else(|e| e.to_response_for_headers(&headers))
}

pub async fn create_bucket(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Form(form): Form<CreateBucketForm>,
) -> Response {
    let auth = match require_auth(&state.pool, &state.config, &jar, &headers, connect_info).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Err(e) = verify_csrf(&auth, &headers, form._csrf.as_deref()) {
        return e.to_response_for_headers(&headers);
    }
    if let Err(e) =
        require_project_role(&state.pool, &auth, &form.project_id, ProjectRole::Developer).await
    {
        return e.to_response_for_headers(&headers);
    }

    let name = match validate_bucket_name(&form.name) {
        Ok(v) => v,
        Err(e) => return e.to_response_for_headers(&headers),
    };

    let project: Option<Project> = sqlx::query_as("SELECT * FROM projects WHERE id = ?")
        .bind(&form.project_id)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten();
    let Some(project) = project else {
        return AppError::NotFound("Project not found.".to_string())
            .to_response_for_headers(&headers);
    };

    let (current_count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM buckets WHERE project_id = ?")
            .bind(&project.id)
            .fetch_one(&state.pool)
            .await
            .unwrap_or((0,));
    if current_count >= project.max_buckets {
        return AppError::QuotaExceeded(format!(
            "Project '{}' has reached its maximum bucket limit ({}).",
            project.name, project.max_buckets
        ))
        .to_response_for_headers(&headers);
    }

    let quota_bytes = match form
        .quota_gib
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(q) => match validate_quota_gib(q) {
            Ok(b) => Some(b),
            Err(e) => return e.to_response_for_headers(&headers),
        },
        None => None,
    };
    let max_objects = form
        .max_objects
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|&v| v > 0);

    // Ensure bucket quota doesn't exceed project quota
    if let Some(qb) = quota_bytes {
        if project.quota_bytes > 0 && qb > project.quota_bytes {
            return AppError::QuotaExceeded(format!(
                "Bucket quota ({}) exceeds project quota ({}).",
                format_bytes(qb),
                format_bytes(project.quota_bytes)
            ))
            .to_response_for_headers(&headers);
        }
    }

    // Safe provisioning reconciliation: provision in Garage first if configured
    let mut garage_bucket_id: Option<String> = None;
    let mut sync_status = "pending";
    let mut sync_error: Option<String> = None;
    let mut last_synced_at: Option<String> = None;

    if state.garage.is_configured() {
        match state.garage.create_bucket(&name).await {
            Ok(info) => {
                if quota_bytes.is_some() || max_objects.is_some() {
                    if let Err(e) = state
                        .garage
                        .update_bucket_quotas(&info.id, quota_bytes, max_objects)
                        .await
                    {
                        sync_error = Some(format!(
                            "Bucket created, quota sync failed: {}",
                            e.user_message()
                        ));
                        sync_status = "drift";
                    } else {
                        sync_status = "synced";
                    }
                } else {
                    sync_status = "synced";
                }
                garage_bucket_id = Some(info.id);
                last_synced_at = Some(Utc::now().to_rfc3339());
            }
            Err(e) => {
                // If Garage already has this alias, surface conflict safely without mutating it.
                return e.to_response_for_headers(&headers);
            }
        }
    }

    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let description = form
        .description
        .unwrap_or_default()
        .trim()
        .chars()
        .take(500)
        .collect::<String>();

    if let Err(e) = sqlx::query(
        r#"INSERT INTO buckets
           (id, project_id, name, garage_bucket_id, description, region, quota_bytes, max_objects, sync_status, sync_error, last_synced_at, created_by, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
    )
    .bind(&id)
    .bind(&project.id)
    .bind(&name)
    .bind(&garage_bucket_id)
    .bind(&description)
    .bind(&state.config.s3.region)
    .bind(quota_bytes)
    .bind(max_objects)
    .bind(sync_status)
    .bind(&sync_error)
    .bind(&last_synced_at)
    .bind(&auth.user.id)
    .bind(&now)
    .bind(&now)
    .execute(&state.pool)
    .await
    {
        return AppError::Conflict(format!("Bucket '{name}' already exists: {e}"))
            .to_response_for_headers(&headers);
    }

    audit::record(
        &state.pool,
        AuditEntry {
            actor_user_id: Some(&auth.user.id),
            actor_username: &auth.user.username,
            project_id: Some(&project.id),
            action: "bucket.created",
            target_type: "bucket",
            target_id: &id,
            target_name: &name,
            status: "success",
            ip_address: &auth.ip_address,
            user_agent: &auth.user_agent,
            details: json!({
                "garage_bucket_id": garage_bucket_id,
                "quota_bytes": quota_bytes,
                "max_objects": max_objects,
                "sync_status": sync_status
            }),
        },
    )
    .await;

    let buckets = fetch_accessible_buckets(&state, &auth, "")
        .await
        .unwrap_or_default();
    let tpl = BucketsTablePartial {
        csrf_token: auth.csrf_token.clone(),
        is_admin: auth.is_admin(),
        buckets,
    };
    render_template(&tpl).unwrap_or_else(|e| e.to_response_for_headers(&headers))
}

pub async fn bucket_detail(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Path(id): Path<String>,
) -> Response {
    let auth = match require_auth(&state.pool, &state.config, &jar, &headers, connect_info).await {
        Ok(a) => a,
        Err(r) => return r,
    };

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
    .bind(&id)
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten();
    let Some(bucket) = bucket else {
        return AppError::NotFound("Bucket not found.".to_string())
            .to_response_for_headers(&headers);
    };

    let role =
        match require_project_role(&state.pool, &auth, &bucket.project_id, ProjectRole::Viewer)
            .await
        {
            Ok(r) => r,
            Err(e) => return e.to_response_for_headers(&headers),
        };

    let (proj_quota, proj_used): (i64, i64) = sqlx::query_as(
        r#"SELECT p.quota_bytes,
                  COALESCE((SELECT SUM(b.cached_bytes) FROM buckets b WHERE b.project_id = p.id), 0)
           FROM projects p WHERE p.id = ?"#,
    )
    .bind(&bucket.project_id)
    .fetch_one(&state.pool)
    .await
    .unwrap_or((0, 0));

    let permissions: Vec<BucketKeyPermView> = sqlx::query_as(
        r#"SELECT bkp.id, bkp.bucket_id, b.name AS bucket_name, bkp.access_key_row_id,
                  ak.access_key_id, ak.name AS key_name, ak.status AS key_status,
                  bkp.can_read, bkp.can_write, bkp.can_owner
           FROM bucket_key_permissions bkp
           INNER JOIN buckets b ON b.id = bkp.bucket_id
           INNER JOIN access_keys ak ON ak.id = bkp.access_key_row_id
           WHERE bkp.bucket_id = ?
           ORDER BY ak.created_at DESC"#,
    )
    .bind(&id)
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let project_keys: Vec<AccessKeyView> = sqlx::query_as(
        r#"SELECT ak.id, ak.project_id, p.name AS project_name, ak.name, ak.access_key_id,
                  ak.secret_key_last4,
                  CASE WHEN ak.secret_key_ciphertext IS NOT NULL THEN 1 ELSE 0 END AS has_encrypted_secret,
                  ak.status, ak.expires_at, ak.last_used_at, ak.revoked_at,
                  (SELECT COUNT(*) FROM bucket_key_permissions bkp WHERE bkp.access_key_row_id = ak.id) AS bucket_count,
                  '' AS bucket_names, ak.created_at
           FROM access_keys ak
           INNER JOIN projects p ON p.id = ak.project_id
           WHERE ak.project_id = ? AND ak.status = 'active'
           ORDER BY ak.created_at DESC"#,
    )
    .bind(&bucket.project_id)
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let raw_links: Vec<(String, String, Option<String>, i64, i64)> = sqlx::query_as(
        r#"SELECT code, object_key, expires_at, hit_count, is_revoked
           FROM short_links
           WHERE bucket_id = ?
           ORDER BY created_at DESC
           LIMIT 50"#,
    )
    .bind(&id)
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();
    let base_url = state.config.server.public_base_url.trim_end_matches('/');
    let short_links: Vec<ShortLinkView> = raw_links
        .into_iter()
        .map(
            |(code, object_key, expires_at, hit_count, is_revoked)| ShortLinkView {
                url: format!("{base_url}/s/{code}"),
                code,
                object_key,
                expires_at: expires_at
                    .as_deref()
                    .map(short_ts)
                    .unwrap_or_else(|| "Never".to_string()),
                hit_count,
                is_revoked: is_revoked == 1,
            },
        )
        .collect();

    let nav = NavContext::from_auth(
        &auth,
        "buckets",
        &state.config.s3.public_endpoint,
        &state.config.s3.region,
    );
    let tpl = BucketDetailTemplate {
        nav,
        bucket: BucketRowView::from(bucket),
        project_quota_str: format_bytes(proj_quota),
        project_used_str: format_bytes(proj_used),
        can_manage: role.can_manage_project() || auth.is_admin(),
        can_write: role.can_write_objects() || auth.is_admin(),
        permissions,
        project_keys: project_keys.into_iter().map(KeyRowView::from).collect(),
        short_links,
    };
    render_template(&tpl).unwrap_or_else(|e| e.to_response_for_headers(&headers))
}

pub async fn update_bucket_quota(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Path(id): Path<String>,
    Form(form): Form<UpdateBucketQuotaForm>,
) -> Response {
    let auth = match require_auth(&state.pool, &state.config, &jar, &headers, connect_info).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Err(e) = verify_csrf(&auth, &headers, form._csrf.as_deref()) {
        return e.to_response_for_headers(&headers);
    }
    let bucket: Option<Bucket> = sqlx::query_as("SELECT * FROM buckets WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten();
    let Some(bucket) = bucket else {
        return AppError::NotFound("Bucket not found.".to_string())
            .to_response_for_headers(&headers);
    };
    if let Err(e) =
        require_project_role(&state.pool, &auth, &bucket.project_id, ProjectRole::Owner).await
    {
        return e.to_response_for_headers(&headers);
    }

    let quota_bytes = match form
        .quota_gib
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(q) => match validate_quota_gib(q) {
            Ok(b) => Some(b),
            Err(e) => return e.to_response_for_headers(&headers),
        },
        None => None,
    };
    let max_objects = form
        .max_objects
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|&v| v > 0);

    let mut sync_status = bucket.sync_status.clone();
    let mut sync_error: Option<String> = None;
    if state.garage.is_configured() {
        if let Some(ref gid) = bucket.garage_bucket_id {
            match state
                .garage
                .update_bucket_quotas(gid, quota_bytes, max_objects)
                .await
            {
                Ok(_) => {
                    sync_status = "synced".to_string();
                }
                Err(e) => {
                    sync_status = "drift".to_string();
                    sync_error = Some(e.user_message());
                }
            }
        }
    }

    let _ = sqlx::query(
        "UPDATE buckets SET quota_bytes = ?, max_objects = ?, sync_status = ?, sync_error = ?, updated_at = ? WHERE id = ?",
    )
    .bind(quota_bytes)
    .bind(max_objects)
    .bind(&sync_status)
    .bind(&sync_error)
    .bind(Utc::now().to_rfc3339())
    .bind(&id)
    .execute(&state.pool)
    .await;

    audit::record(
        &state.pool,
        AuditEntry {
            actor_user_id: Some(&auth.user.id),
            actor_username: &auth.user.username,
            project_id: Some(&bucket.project_id),
            action: "bucket.quota_updated",
            target_type: "bucket",
            target_id: &id,
            target_name: &bucket.name,
            status: "success",
            ip_address: &auth.ip_address,
            user_agent: &auth.user_agent,
            details: json!({ "quota_bytes": quota_bytes, "max_objects": max_objects, "sync_status": sync_status }),
        },
    )
    .await;

    if headers.get("hx-request").is_some() {
        return htmx_toast("success", "Bucket quota updated and synced.");
    }
    Redirect::to(&format!("/buckets/{id}")).into_response()
}

pub async fn sync_bucket(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Path(id): Path<String>,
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
        .bind(&id)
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

    if let Err(e) = sync_single_bucket_from_garage(&state, &bucket).await {
        return e.to_response_for_headers(&headers);
    }
    if headers.get("hx-request").is_some() {
        return htmx_toast("success", "Bucket usage synced.");
    }
    Redirect::to(&format!("/buckets/{id}")).into_response()
}

pub async fn sync_single_bucket_from_garage(
    state: &AppState,
    bucket: &Bucket,
) -> Result<(), AppError> {
    let info = match &bucket.garage_bucket_id {
        Some(gid) => state.garage.get_bucket_info_by_id(gid).await,
        None => state.garage.get_bucket_info_by_alias(&bucket.name).await,
    };
    let now = Utc::now().to_rfc3339();
    match info {
        Ok(b) => {
            sqlx::query(
                r#"UPDATE buckets
                   SET garage_bucket_id = ?, cached_bytes = ?, cached_objects = ?,
                       unfinished_multipart_bytes = ?, website_enabled = ?,
                       sync_status = 'synced', sync_error = NULL, last_synced_at = ?, updated_at = ?
                   WHERE id = ?"#,
            )
            .bind(&b.id)
            .bind(b.bytes.max(0))
            .bind(b.objects.max(0))
            .bind(b.unfinished_multipart_upload_bytes.max(0))
            .bind(if b.website_access { 1 } else { 0 })
            .bind(&now)
            .bind(&now)
            .bind(&bucket.id)
            .execute(&state.pool)
            .await?;

            let _ = sqlx::query(
                "INSERT INTO storage_snapshots (bucket_id, project_id, bytes_used, object_count, recorded_at) VALUES (?, ?, ?, ?, ?)",
            )
            .bind(&bucket.id)
            .bind(&bucket.project_id)
            .bind(b.bytes.max(0))
            .bind(b.objects.max(0))
            .bind(&now)
            .execute(&state.pool)
            .await;
            Ok(())
        }
        Err(e) => {
            let _ = sqlx::query(
                "UPDATE buckets SET sync_status = 'drift', sync_error = ?, updated_at = ? WHERE id = ?",
            )
            .bind(e.user_message())
            .bind(&now)
            .bind(&bucket.id)
            .execute(&state.pool)
            .await;
            Err(e)
        }
    }
}

/// Safe non-destructive reconciliation: refreshes all known buckets from Garage and flags drift.
/// Never auto-deletes buckets or keys!
pub async fn reconcile_all(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let auth = match require_auth(&state.pool, &state.config, &jar, &headers, connect_info).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Err(e) =
        require_admin(&auth).and_then(|_| verify_csrf(&auth, &headers, form._csrf.as_deref()))
    {
        return e.to_response_for_headers(&headers);
    }
    if !state.garage.is_configured() {
        return AppError::GarageUnavailable(
            "Storage backend credentials are not configured.".to_string(),
        )
        .to_response_for_headers(&headers);
    }
    let all_buckets: Vec<Bucket> = sqlx::query_as("SELECT * FROM buckets")
        .fetch_all(&state.pool)
        .await
        .unwrap_or_default();
    let mut synced = 0usize;
    let mut drifted = 0usize;
    for b in &all_buckets {
        match sync_single_bucket_from_garage(&state, b).await {
            Ok(_) => synced += 1,
            Err(_) => drifted += 1,
        }
    }
    let remote_buckets = state.garage.list_buckets().await.unwrap_or_default();

    audit::record(
        &state.pool,
        AuditEntry {
            actor_user_id: Some(&auth.user.id),
            actor_username: &auth.user.username,
            project_id: None,
            action: "garage.reconciled",
            target_type: "cluster",
            target_id: "garage",
            target_name: "Storage Cluster",
            status: "success",
            ip_address: &auth.ip_address,
            user_agent: &auth.user_agent,
            details: json!({
                "local_synced": synced,
                "local_drifted": drifted,
                "remote_bucket_count": remote_buckets.len()
            }),
        },
    )
    .await;

    htmx_toast(
        "success",
        &format!(
            "Reconciliation complete: {synced} synced, {drifted} drift, {} buckets in storage.",
            remote_buckets.len()
        ),
    )
}

pub async fn delete_bucket(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Path(id): Path<String>,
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
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten();
    let Some(bucket) = bucket else {
        return AppError::NotFound("Bucket not found.".to_string())
            .to_response_for_headers(&headers);
    };
    if let Err(e) =
        require_project_role(&state.pool, &auth, &bucket.project_id, ProjectRole::Owner).await
    {
        return e.to_response_for_headers(&headers);
    }

    if state.garage.is_configured() {
        if let Some(ref gid) = bucket.garage_bucket_id {
            if let Ok(info) = state.garage.get_bucket_info_by_id(gid).await {
                if info.objects > 0 {
                    return AppError::Conflict(format!(
                        "Bucket '{}' is not empty ({} objects). Empty it before deleting.",
                        bucket.name, info.objects
                    ))
                    .to_response_for_headers(&headers);
                }
            }
            if let Err(e) = state.garage.delete_bucket(gid).await {
                if !matches!(e, AppError::NotFound(_)) {
                    return e.to_response_for_headers(&headers);
                }
            }
        }
    }

    let _ = sqlx::query("DELETE FROM buckets WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await;

    audit::record(
        &state.pool,
        AuditEntry {
            actor_user_id: Some(&auth.user.id),
            actor_username: &auth.user.username,
            project_id: Some(&bucket.project_id),
            action: "bucket.deleted",
            target_type: "bucket",
            target_id: &id,
            target_name: &bucket.name,
            status: "success",
            ip_address: &auth.ip_address,
            user_agent: &auth.user_agent,
            details: json!({ "garage_bucket_id": bucket.garage_bucket_id }),
        },
    )
    .await;

    if headers.get("hx-request").is_some() {
        return ([("HX-Redirect", "/buckets")], "Deleted").into_response();
    }
    Redirect::to("/buckets").into_response()
}
