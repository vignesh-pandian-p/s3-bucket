use axum::extract::{Form, Path, Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum_extra::extract::cookie::CookieJar;
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::audit::{self, AuditEntry};
use crate::auth::{require_admin, require_auth, revoke_user_sessions, verify_csrf};
use crate::crypto::hash_password_argon2id;
use crate::error::AppError;
use crate::models::User;
use crate::templates::{
    render_template, NavContext, UserRowView, UsersTablePartial, UsersTemplate,
};
use crate::validation::{
    validate_display_name, validate_email, validate_password, validate_username,
};
use crate::AppState;

#[derive(Deserialize)]
pub struct SearchQuery {
    pub q: Option<String>,
}

#[derive(Deserialize)]
pub struct CreateUserForm {
    pub username: String,
    pub email: String,
    pub full_name: String,
    pub role: String,
    pub password: String,
    pub _csrf: Option<String>,
}

#[derive(Deserialize)]
pub struct RoleForm {
    pub role: String,
    pub _csrf: Option<String>,
}

#[derive(Deserialize)]
pub struct ResetPasswordForm {
    pub new_password: String,
    pub confirm_password: Option<String>,
    pub _csrf: Option<String>,
}

#[derive(Deserialize)]
pub struct CsrfOnlyForm {
    pub _csrf: Option<String>,
}

async fn fetch_users(state: &AppState, search: &str) -> Result<Vec<UserRowView>, AppError> {
    let pattern = format!("%{}%", search.trim().to_ascii_lowercase());
    let rows: Vec<User> = if search.trim().is_empty() {
        sqlx::query_as("SELECT * FROM users ORDER BY role ASC, username ASC")
            .fetch_all(&state.pool)
            .await?
    } else {
        sqlx::query_as(
            "SELECT * FROM users WHERE LOWER(username) LIKE ? OR LOWER(email) LIKE ? OR LOWER(full_name) LIKE ? ORDER BY role ASC, username ASC",
        )
        .bind(&pattern)
        .bind(&pattern)
        .bind(&pattern)
        .fetch_all(&state.pool)
        .await?
    };
    Ok(rows.into_iter().map(UserRowView::from).collect())
}

pub async fn list_users(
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
    if let Err(e) = require_admin(&auth) {
        return e.to_response_for_headers(&headers);
    }
    let search = q.q.unwrap_or_default();
    let users = match fetch_users(&state, &search).await {
        Ok(u) => u,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    let nav = NavContext::from_auth(
        &auth,
        "users",
        &state.config.s3.public_endpoint,
        &state.config.s3.region,
    );
    let tpl = UsersTemplate {
        nav,
        current_user_id: auth.user.id,
        users,
        search,
        password_min_length: state.config.security.password_min_length,
    };
    render_template(&tpl).unwrap_or_else(|e| e.to_response_for_headers(&headers))
}

pub async fn users_table(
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
    if let Err(e) = require_admin(&auth) {
        return e.to_response_for_headers(&headers);
    }
    let users = match fetch_users(&state, q.q.as_deref().unwrap_or("")).await {
        Ok(u) => u,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    let tpl = UsersTablePartial {
        csrf_token: auth.csrf_token,
        current_user_id: auth.user.id,
        users,
    };
    render_template(&tpl).unwrap_or_else(|e| e.to_response_for_headers(&headers))
}

pub async fn create_user(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Form(form): Form<CreateUserForm>,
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

    let username = match validate_username(&form.username) {
        Ok(v) => v,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    let email = match validate_email(&form.email) {
        Ok(v) => v,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    let full_name = if form.full_name.trim().is_empty() {
        username.clone()
    } else {
        match validate_display_name(&form.full_name, "Full name", 120) {
            Ok(v) => v,
            Err(e) => return e.to_response_for_headers(&headers),
        }
    };
    if let Err(e) = validate_password(&form.password, state.config.security.password_min_length) {
        return e.to_response_for_headers(&headers);
    }
    let role = if form.role.eq_ignore_ascii_case("admin") {
        "admin"
    } else {
        "developer"
    };

    let pw_hash = match hash_password_argon2id(&form.password) {
        Ok(h) => h,
        Err(e) => return AppError::Internal(e).to_response_for_headers(&headers),
    };

    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    if let Err(e) = sqlx::query(
        r#"INSERT INTO users
           (id, username, email, full_name, password_hash, password_algo, role, is_active, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, 'argon2id', ?, 1, ?, ?)"#,
    )
    .bind(&id)
    .bind(&username)
    .bind(&email)
    .bind(&full_name)
    .bind(&pw_hash)
    .bind(role)
    .bind(&now)
    .bind(&now)
    .execute(&state.pool)
    .await
    {
        return AppError::Conflict(format!("Username or email already exists: {e}"))
            .to_response_for_headers(&headers);
    }

    audit::record(
        &state.pool,
        AuditEntry {
            actor_user_id: Some(&auth.user.id),
            actor_username: &auth.user.username,
            project_id: None,
            action: "user.created",
            target_type: "user",
            target_id: &id,
            target_name: &username,
            status: "success",
            ip_address: &auth.ip_address,
            user_agent: &auth.user_agent,
            details: json!({ "email": email, "role": role }),
        },
    )
    .await;

    let users = fetch_users(&state, "").await.unwrap_or_default();
    let tpl = UsersTablePartial {
        csrf_token: auth.csrf_token,
        current_user_id: auth.user.id,
        users,
    };
    render_template(&tpl).unwrap_or_else(|e| e.to_response_for_headers(&headers))
}

pub async fn toggle_user(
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
    if id == auth.user.id {
        return AppError::Validation(
            "You cannot disable your own administrator account.".to_string(),
        )
        .to_response_for_headers(&headers);
    }
    let target: Option<User> = sqlx::query_as("SELECT * FROM users WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten();
    let Some(target) = target else {
        return AppError::NotFound("User not found.".to_string()).to_response_for_headers(&headers);
    };
    let next_active = if target.active() { 0 } else { 1 };
    let _ = sqlx::query("UPDATE users SET is_active = ?, updated_at = ? WHERE id = ?")
        .bind(next_active)
        .bind(Utc::now().to_rfc3339())
        .bind(&id)
        .execute(&state.pool)
        .await;
    if next_active == 0 {
        let _ = revoke_user_sessions(&state.pool, &id).await;
    }

    audit::record(
        &state.pool,
        AuditEntry {
            actor_user_id: Some(&auth.user.id),
            actor_username: &auth.user.username,
            project_id: None,
            action: if next_active == 1 {
                "user.enabled"
            } else {
                "user.disabled"
            },
            target_type: "user",
            target_id: &id,
            target_name: &target.username,
            status: "success",
            ip_address: &auth.ip_address,
            user_agent: &auth.user_agent,
            details: json!({ "is_active": next_active == 1 }),
        },
    )
    .await;

    let users = fetch_users(&state, "").await.unwrap_or_default();
    let tpl = UsersTablePartial {
        csrf_token: auth.csrf_token,
        current_user_id: auth.user.id,
        users,
    };
    render_template(&tpl).unwrap_or_else(|e| e.to_response_for_headers(&headers))
}

pub async fn update_user_role(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Path(id): Path<String>,
    Form(form): Form<RoleForm>,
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
    if id == auth.user.id {
        return AppError::Validation("You cannot change your own role.".to_string())
            .to_response_for_headers(&headers);
    }
    let new_role = if form.role.eq_ignore_ascii_case("admin") {
        "admin"
    } else {
        "developer"
    };
    let _ = sqlx::query("UPDATE users SET role = ?, updated_at = ? WHERE id = ?")
        .bind(new_role)
        .bind(Utc::now().to_rfc3339())
        .bind(&id)
        .execute(&state.pool)
        .await;

    audit::record(
        &state.pool,
        AuditEntry {
            actor_user_id: Some(&auth.user.id),
            actor_username: &auth.user.username,
            project_id: None,
            action: "user.role_updated",
            target_type: "user",
            target_id: &id,
            target_name: &id,
            status: "success",
            ip_address: &auth.ip_address,
            user_agent: &auth.user_agent,
            details: json!({ "new_role": new_role }),
        },
    )
    .await;

    let users = fetch_users(&state, "").await.unwrap_or_default();
    let tpl = UsersTablePartial {
        csrf_token: auth.csrf_token,
        current_user_id: auth.user.id,
        users,
    };
    render_template(&tpl).unwrap_or_else(|e| e.to_response_for_headers(&headers))
}

pub async fn reset_user_password(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Path(id): Path<String>,
    Form(form): Form<ResetPasswordForm>,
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
    if id == auth.user.id {
        return AppError::Validation(
            "Use the Profile page to change your own password.".to_string(),
        )
        .to_response_for_headers(&headers);
    }
    if let Some(ref confirm) = form.confirm_password {
        if confirm != &form.new_password {
            return AppError::Validation("New password and confirmation do not match.".to_string())
                .to_response_for_headers(&headers);
        }
    }
    if let Err(e) = validate_password(
        &form.new_password,
        state.config.security.password_min_length,
    ) {
        return e.to_response_for_headers(&headers);
    }
    let target: Option<User> = sqlx::query_as("SELECT * FROM users WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten();
    let Some(target) = target else {
        return AppError::NotFound("User not found.".to_string()).to_response_for_headers(&headers);
    };
    let pw_hash = match hash_password_argon2id(&form.new_password) {
        Ok(h) => h,
        Err(e) => return AppError::Internal(e).to_response_for_headers(&headers),
    };
    let _ = sqlx::query(
        "UPDATE users SET password_hash = ?, password_algo = 'argon2id', failed_login_count = 0, locked_until = NULL, updated_at = ? WHERE id = ?",
    )
    .bind(&pw_hash)
    .bind(Utc::now().to_rfc3339())
    .bind(&id)
    .execute(&state.pool)
    .await;
    let _ = revoke_user_sessions(&state.pool, &id).await;

    audit::record(
        &state.pool,
        AuditEntry {
            actor_user_id: Some(&auth.user.id),
            actor_username: &auth.user.username,
            project_id: None,
            action: "user.password_reset",
            target_type: "user",
            target_id: &id,
            target_name: &target.username,
            status: "success",
            ip_address: &auth.ip_address,
            user_agent: &auth.user_agent,
            details: json!({ "sessions_revoked": true, "algo": "argon2id" }),
        },
    )
    .await;

    crate::error::htmx_toast(
        "success",
        &format!(
            "Password reset for '{}' and active sessions revoked.",
            target.username
        ),
    )
}
