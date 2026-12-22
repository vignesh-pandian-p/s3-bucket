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
use crate::models::{
    AccessKeyView, BucketView, ProjectMemberView, ProjectRole, ProjectSummary, User,
};
use crate::templates::{
    render_template, BucketRowView, KeyRowView, NavContext, ProjectDetailTemplate, ProjectRowView,
    ProjectsTablePartial, ProjectsTemplate, UserRowView,
};
use crate::validation::{validate_display_name, validate_project_slug, validate_quota_gib};
use crate::AppState;

#[derive(Deserialize)]
pub struct SearchQuery {
    pub q: Option<String>,
}

#[derive(Deserialize)]
pub struct CreateProjectForm {
    pub name: String,
    pub slug: String,
    pub description: Option<String>,
    pub quota_gib: String,
    pub max_buckets: Option<i64>,
    pub _csrf: Option<String>,
}

#[derive(Deserialize)]
pub struct UpdateQuotaForm {
    pub quota_gib: String,
    pub max_buckets: i64,
    pub _csrf: Option<String>,
}

#[derive(Deserialize)]
pub struct AddMemberForm {
    pub user_id: String,
    pub role: String,
    pub _csrf: Option<String>,
}

#[derive(Deserialize)]
pub struct CsrfOnlyForm {
    pub _csrf: Option<String>,
}

pub async fn fetch_accessible_projects(
    state: &AppState,
    auth: &AuthUser,
    search: &str,
) -> Result<Vec<ProjectRowView>, AppError> {
    let pattern = format!("%{}%", search.trim().to_ascii_lowercase());
    let rows: Vec<ProjectSummary> = if auth.is_admin() {
        if search.trim().is_empty() {
            sqlx::query_as(
                r#"SELECT p.id, p.name, p.slug, p.description, p.quota_bytes, p.max_buckets, p.is_active,
                          (SELECT COUNT(*) FROM buckets b WHERE b.project_id = p.id) AS bucket_count,
                          (SELECT COUNT(*) FROM project_members pm WHERE pm.project_id = p.id) AS member_count,
                          (SELECT COUNT(*) FROM access_keys k WHERE k.project_id = p.id AND k.status = 'active') AS key_count,
                          COALESCE((SELECT SUM(b.cached_bytes) FROM buckets b WHERE b.project_id = p.id), 0) AS used_bytes,
                          COALESCE((SELECT SUM(b.cached_objects) FROM buckets b WHERE b.project_id = p.id), 0) AS object_count,
                          p.created_at
                   FROM projects p
                   ORDER BY p.name ASC"#,
            )
            .fetch_all(&state.pool)
            .await?
        } else {
            sqlx::query_as(
                r#"SELECT p.id, p.name, p.slug, p.description, p.quota_bytes, p.max_buckets, p.is_active,
                          (SELECT COUNT(*) FROM buckets b WHERE b.project_id = p.id) AS bucket_count,
                          (SELECT COUNT(*) FROM project_members pm WHERE pm.project_id = p.id) AS member_count,
                          (SELECT COUNT(*) FROM access_keys k WHERE k.project_id = p.id AND k.status = 'active') AS key_count,
                          COALESCE((SELECT SUM(b.cached_bytes) FROM buckets b WHERE b.project_id = p.id), 0) AS used_bytes,
                          COALESCE((SELECT SUM(b.cached_objects) FROM buckets b WHERE b.project_id = p.id), 0) AS object_count,
                          p.created_at
                   FROM projects p
                   WHERE LOWER(p.name) LIKE ? OR LOWER(p.slug) LIKE ? OR LOWER(p.description) LIKE ?
                   ORDER BY p.name ASC"#,
            )
            .bind(&pattern)
            .bind(&pattern)
            .bind(&pattern)
            .fetch_all(&state.pool)
            .await?
        }
    } else if search.trim().is_empty() {
        sqlx::query_as(
            r#"SELECT p.id, p.name, p.slug, p.description, p.quota_bytes, p.max_buckets, p.is_active,
                      (SELECT COUNT(*) FROM buckets b WHERE b.project_id = p.id) AS bucket_count,
                      (SELECT COUNT(*) FROM project_members pm2 WHERE pm2.project_id = p.id) AS member_count,
                      (SELECT COUNT(*) FROM access_keys k WHERE k.project_id = p.id AND k.status = 'active') AS key_count,
                      COALESCE((SELECT SUM(b.cached_bytes) FROM buckets b WHERE b.project_id = p.id), 0) AS used_bytes,
                      COALESCE((SELECT SUM(b.cached_objects) FROM buckets b WHERE b.project_id = p.id), 0) AS object_count,
                      p.created_at
               FROM projects p
               INNER JOIN project_members pm ON pm.project_id = p.id AND pm.user_id = ?
               ORDER BY p.name ASC"#,
        )
        .bind(&auth.user.id)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query_as(
            r#"SELECT p.id, p.name, p.slug, p.description, p.quota_bytes, p.max_buckets, p.is_active,
                      (SELECT COUNT(*) FROM buckets b WHERE b.project_id = p.id) AS bucket_count,
                      (SELECT COUNT(*) FROM project_members pm2 WHERE pm2.project_id = p.id) AS member_count,
                      (SELECT COUNT(*) FROM access_keys k WHERE k.project_id = p.id AND k.status = 'active') AS key_count,
                      COALESCE((SELECT SUM(b.cached_bytes) FROM buckets b WHERE b.project_id = p.id), 0) AS used_bytes,
                      COALESCE((SELECT SUM(b.cached_objects) FROM buckets b WHERE b.project_id = p.id), 0) AS object_count,
                      p.created_at
               FROM projects p
               INNER JOIN project_members pm ON pm.project_id = p.id AND pm.user_id = ?
               WHERE LOWER(p.name) LIKE ? OR LOWER(p.slug) LIKE ? OR LOWER(p.description) LIKE ?
               ORDER BY p.name ASC"#,
        )
        .bind(&auth.user.id)
        .bind(&pattern)
        .bind(&pattern)
        .bind(&pattern)
        .fetch_all(&state.pool)
        .await?
    };

    Ok(rows.into_iter().map(ProjectRowView::from).collect())
}

pub async fn list_projects(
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
    let projects = match fetch_accessible_projects(&state, &auth, &search).await {
        Ok(p) => p,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    let nav = NavContext::from_auth(
        &auth,
        "projects",
        &state.config.s3.public_endpoint,
        &state.config.s3.region,
    );
    let tpl = ProjectsTemplate {
        nav,
        projects,
        search,
    };
    render_template(&tpl).unwrap_or_else(|e| e.to_response_for_headers(&headers))
}

pub async fn projects_table(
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
    let projects =
        match fetch_accessible_projects(&state, &auth, q.q.as_deref().unwrap_or("")).await {
            Ok(p) => p,
            Err(e) => return e.to_response_for_headers(&headers),
        };
    let tpl = ProjectsTablePartial {
        csrf_token: auth.csrf_token.clone(),
        is_admin: auth.is_admin(),
        projects,
    };
    render_template(&tpl).unwrap_or_else(|e| e.to_response_for_headers(&headers))
}

pub async fn create_project(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Form(form): Form<CreateProjectForm>,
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

    let name = match validate_display_name(&form.name, "Project name", 80) {
        Ok(v) => v,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    let slug = match validate_project_slug(&form.slug) {
        Ok(v) => v,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    let quota_bytes = match validate_quota_gib(&form.quota_gib) {
        Ok(v) => v,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    let max_buckets = form.max_buckets.unwrap_or(10).clamp(1, 500);
    let description = form
        .description
        .unwrap_or_default()
        .trim()
        .chars()
        .take(500)
        .collect::<String>();

    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    if let Err(e) = sqlx::query(
        r#"INSERT INTO projects
           (id, name, slug, description, quota_bytes, max_buckets, is_active, created_by, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?)"#,
    )
    .bind(&id)
    .bind(&name)
    .bind(&slug)
    .bind(&description)
    .bind(quota_bytes)
    .bind(max_buckets)
    .bind(&auth.user.id)
    .bind(&now)
    .bind(&now)
    .execute(&state.pool)
    .await
    {
        return AppError::Conflict(format!("Project slug '{slug}' already exists: {e}"))
            .to_response_for_headers(&headers);
    }

    audit::record(
        &state.pool,
        AuditEntry {
            actor_user_id: Some(&auth.user.id),
            actor_username: &auth.user.username,
            project_id: Some(&id),
            action: "project.created",
            target_type: "project",
            target_id: &id,
            target_name: &name,
            status: "success",
            ip_address: &auth.ip_address,
            user_agent: &auth.user_agent,
            details: json!({ "slug": slug, "quota_bytes": quota_bytes, "max_buckets": max_buckets }),
        },
    )
    .await;

    let projects = fetch_accessible_projects(&state, &auth, "")
        .await
        .unwrap_or_default();
    let tpl = ProjectsTablePartial {
        csrf_token: auth.csrf_token.clone(),
        is_admin: auth.is_admin(),
        projects,
    };
    render_template(&tpl).unwrap_or_else(|e| e.to_response_for_headers(&headers))
}

pub async fn project_detail(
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
    let user_role = match require_project_role(&state.pool, &auth, &id, ProjectRole::Viewer).await {
        Ok(r) => r,
        Err(e) => return e.to_response_for_headers(&headers),
    };

    let summary: Option<ProjectSummary> = sqlx::query_as(
        r#"SELECT p.id, p.name, p.slug, p.description, p.quota_bytes, p.max_buckets, p.is_active,
                  (SELECT COUNT(*) FROM buckets b WHERE b.project_id = p.id) AS bucket_count,
                  (SELECT COUNT(*) FROM project_members pm WHERE pm.project_id = p.id) AS member_count,
                  (SELECT COUNT(*) FROM access_keys k WHERE k.project_id = p.id AND k.status = 'active') AS key_count,
                  COALESCE((SELECT SUM(b.cached_bytes) FROM buckets b WHERE b.project_id = p.id), 0) AS used_bytes,
                  COALESCE((SELECT SUM(b.cached_objects) FROM buckets b WHERE b.project_id = p.id), 0) AS object_count,
                  p.created_at
           FROM projects p
           WHERE p.id = ?"#,
    )
    .bind(&id)
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten();

    let Some(summary) = summary else {
        return AppError::NotFound("Project not found.".to_string())
            .to_response_for_headers(&headers);
    };

    let members: Vec<ProjectMemberView> = sqlx::query_as(
        r#"SELECT pm.id, pm.project_id, pm.user_id, u.username, u.email, u.full_name,
                  u.role AS system_role, pm.role, pm.created_at
           FROM project_members pm
           INNER JOIN users u ON u.id = pm.user_id
           WHERE pm.project_id = ?
           ORDER BY pm.role DESC, u.username ASC"#,
    )
    .bind(&id)
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let all_users: Vec<UserRowView> = if user_role.can_manage_project() || auth.is_admin() {
        sqlx::query_as::<_, User>("SELECT * FROM users WHERE is_active = 1 ORDER BY username ASC")
            .fetch_all(&state.pool)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(UserRowView::from)
            .collect()
    } else {
        Vec::new()
    };

    let buckets: Vec<BucketView> = sqlx::query_as(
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
           WHERE b.project_id = ?
           ORDER BY b.name ASC"#,
    )
    .bind(&id)
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let keys: Vec<AccessKeyView> = sqlx::query_as(
        r#"SELECT ak.id, ak.project_id, p.name AS project_name, ak.name, ak.access_key_id,
                  ak.secret_key_last4,
                  CASE WHEN ak.secret_key_ciphertext IS NOT NULL THEN 1 ELSE 0 END AS has_encrypted_secret,
                  ak.status, ak.expires_at, ak.last_used_at, ak.revoked_at,
                  (SELECT COUNT(*) FROM bucket_key_permissions bkp WHERE bkp.access_key_row_id = ak.id) AS bucket_count,
                  COALESCE((SELECT GROUP_CONCAT(b.name, ', ')
                            FROM bucket_key_permissions bkp
                            INNER JOIN buckets b ON b.id = bkp.bucket_id
                            WHERE bkp.access_key_row_id = ak.id), '') AS bucket_names,
                  ak.created_at
           FROM access_keys ak
           INNER JOIN projects p ON p.id = ak.project_id
           WHERE ak.project_id = ?
           ORDER BY ak.created_at DESC"#,
    )
    .bind(&id)
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let nav = NavContext::from_auth(
        &auth,
        "projects",
        &state.config.s3.public_endpoint,
        &state.config.s3.region,
    );
    let tpl = ProjectDetailTemplate {
        nav,
        project: ProjectRowView::from(summary),
        user_role: user_role.as_str().to_string(),
        can_manage: user_role.can_manage_project() || auth.is_admin(),
        can_write: user_role.can_write_objects() || auth.is_admin(),
        members,
        all_users,
        buckets: buckets.into_iter().map(BucketRowView::from).collect(),
        keys: keys.into_iter().map(KeyRowView::from).collect(),
    };
    render_template(&tpl).unwrap_or_else(|e| e.to_response_for_headers(&headers))
}

pub async fn update_project_quota(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Path(id): Path<String>,
    Form(form): Form<UpdateQuotaForm>,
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
    let quota_bytes = match validate_quota_gib(&form.quota_gib) {
        Ok(v) => v,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    let max_buckets = form.max_buckets.clamp(1, 500);
    let _ = sqlx::query(
        "UPDATE projects SET quota_bytes = ?, max_buckets = ?, updated_at = ? WHERE id = ?",
    )
    .bind(quota_bytes)
    .bind(max_buckets)
    .bind(Utc::now().to_rfc3339())
    .bind(&id)
    .execute(&state.pool)
    .await;

    audit::record(
        &state.pool,
        AuditEntry {
            actor_user_id: Some(&auth.user.id),
            actor_username: &auth.user.username,
            project_id: Some(&id),
            action: "project.quota_updated",
            target_type: "project",
            target_id: &id,
            target_name: &id,
            status: "success",
            ip_address: &auth.ip_address,
            user_agent: &auth.user_agent,
            details: json!({ "quota_bytes": quota_bytes, "max_buckets": max_buckets }),
        },
    )
    .await;

    if headers.get("hx-request").is_some() {
        return htmx_toast("success", "Project quota updated.");
    }
    axum::response::IntoResponse::into_response(Redirect::to(&format!("/projects/{id}")))
}

pub async fn add_project_member(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Path(id): Path<String>,
    Form(form): Form<AddMemberForm>,
) -> Response {
    let auth = match require_auth(&state.pool, &state.config, &jar, &headers, connect_info).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Err(e) = verify_csrf(&auth, &headers, form._csrf.as_deref()) {
        return e.to_response_for_headers(&headers);
    }
    if let Err(e) = require_project_role(&state.pool, &auth, &id, ProjectRole::Owner).await {
        return e.to_response_for_headers(&headers);
    }
    let role = ProjectRole::from_db(&form.role).as_str();
    let _ = sqlx::query(
        r#"INSERT INTO project_members (id, project_id, user_id, role, created_at)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(project_id, user_id) DO UPDATE SET role = excluded.role"#,
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&id)
    .bind(&form.user_id)
    .bind(role)
    .bind(Utc::now().to_rfc3339())
    .execute(&state.pool)
    .await;

    audit::record(
        &state.pool,
        AuditEntry {
            actor_user_id: Some(&auth.user.id),
            actor_username: &auth.user.username,
            project_id: Some(&id),
            action: "project.member_added",
            target_type: "user",
            target_id: &form.user_id,
            target_name: &form.user_id,
            status: "success",
            ip_address: &auth.ip_address,
            user_agent: &auth.user_agent,
            details: json!({ "role": role }),
        },
    )
    .await;

    axum::response::IntoResponse::into_response(Redirect::to(&format!("/projects/{id}")))
}

pub async fn remove_project_member(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Path((id, member_id)): Path<(String, String)>,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let auth = match require_auth(&state.pool, &state.config, &jar, &headers, connect_info).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Err(e) = verify_csrf(&auth, &headers, form._csrf.as_deref()) {
        return e.to_response_for_headers(&headers);
    }
    if let Err(e) = require_project_role(&state.pool, &auth, &id, ProjectRole::Owner).await {
        return e.to_response_for_headers(&headers);
    }
    let _ = sqlx::query("DELETE FROM project_members WHERE id = ? AND project_id = ?")
        .bind(&member_id)
        .bind(&id)
        .execute(&state.pool)
        .await;

    audit::record(
        &state.pool,
        AuditEntry {
            actor_user_id: Some(&auth.user.id),
            actor_username: &auth.user.username,
            project_id: Some(&id),
            action: "project.member_removed",
            target_type: "membership",
            target_id: &member_id,
            target_name: &member_id,
            status: "success",
            ip_address: &auth.ip_address,
            user_agent: &auth.user_agent,
            details: json!({}),
        },
    )
    .await;

    axum::response::IntoResponse::into_response(Redirect::to(&format!("/projects/{id}")))
}

pub async fn delete_project(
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
    if let Err(e) =
        require_admin(&auth).and_then(|_| verify_csrf(&auth, &headers, form._csrf.as_deref()))
    {
        return e.to_response_for_headers(&headers);
    }
    let project: Option<crate::models::Project> =
        sqlx::query_as("SELECT * FROM projects WHERE id = ?")
            .bind(&id)
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten();
    let Some(project) = project else {
        return AppError::NotFound("Project not found.".to_string())
            .to_response_for_headers(&headers);
    };

    let (bucket_count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM buckets WHERE project_id = ?")
            .bind(&id)
            .fetch_one(&state.pool)
            .await
            .unwrap_or((0,));
    if bucket_count > 0 {
        return AppError::Conflict(format!(
            "Cannot delete project '{}' while it still has {bucket_count} bucket(s). Delete all buckets first.",
            project.name
        ))
        .to_response_for_headers(&headers);
    }

    let (active_key_count,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM access_keys WHERE project_id = ? AND status = 'active'",
    )
    .bind(&id)
    .fetch_one(&state.pool)
    .await
    .unwrap_or((0,));
    if active_key_count > 0 {
        return AppError::Conflict(format!(
            "Cannot delete project '{}' while it still has {active_key_count} active credential(s). Revoke them first.",
            project.name
        ))
        .to_response_for_headers(&headers);
    }

    // Remove non-active (revoked/rotated/expired) key records before deleting the project
    let _ = sqlx::query("DELETE FROM access_keys WHERE project_id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await;

    if let Err(e) = sqlx::query("DELETE FROM projects WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
    {
        return AppError::Database(e).to_response_for_headers(&headers);
    }

    audit::record(
        &state.pool,
        AuditEntry {
            actor_user_id: Some(&auth.user.id),
            actor_username: &auth.user.username,
            project_id: None,
            action: "project.deleted",
            target_type: "project",
            target_id: &id,
            target_name: &project.name,
            status: "success",
            ip_address: &auth.ip_address,
            user_agent: &auth.user_agent,
            details: json!({ "slug": project.slug }),
        },
    )
    .await;

    if headers.get("hx-request").is_some() {
        return ([("HX-Redirect", "/projects")], "Deleted").into_response();
    }
    axum::response::IntoResponse::into_response(Redirect::to("/projects"))
}
