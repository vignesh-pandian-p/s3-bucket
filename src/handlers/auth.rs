use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::json;
use tracing::info;

use crate::audit::{self, AuditEntry};
use crate::auth::{
    check_login_rate_limit, clear_login_attempts_for_user, clear_session_cookie, create_session,
    destroy_session, extract_client_ip, extract_user_agent, load_auth_user,
    record_failed_login_attempt, require_auth, revoke_user_sessions, verify_csrf,
};
use crate::crypto::{hash_password_argon2id, verify_password, PasswordVerifyResult};
use crate::error::AppError;
use crate::models::User;
use crate::templates::{render_template, short_ts, LoginTemplate, NavContext, ProfileTemplate};
use crate::validation::{safe_redirect_path, validate_password};
use crate::AppState;

#[derive(Deserialize)]
pub struct LoginQuery {
    pub next: Option<String>,
    pub logged_out: Option<String>,
}

#[derive(Deserialize)]
pub struct LoginForm {
    pub username: String,
    pub password: String,
    pub next: Option<String>,
}

#[derive(Deserialize)]
pub struct LogoutForm {
    pub _csrf: Option<String>,
}

#[derive(Deserialize)]
pub struct PasswordChangeForm {
    pub current_password: String,
    pub new_password: String,
    pub confirm_password: String,
    pub _csrf: Option<String>,
}

pub async fn login_page(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Query(q): Query<LoginQuery>,
) -> Response {
    if load_auth_user(&state.pool, &state.config, &jar, &headers, connect_info)
        .await
        .is_some()
    {
        return Redirect::to("/").into_response();
    }
    let tpl = LoginTemplate {
        error_msg: String::new(),
        next_url: safe_redirect_path(q.next.as_deref()),
        info_msg: if q.logged_out.is_some() {
            "You have been signed out securely.".to_string()
        } else {
            String::new()
        },
    };
    render_template(&tpl).unwrap_or_else(|e| e.to_response_for_headers(&headers))
}

pub async fn login_submit(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Form(form): Form<LoginForm>,
) -> Response {
    let ip = extract_client_ip(
        &headers,
        connect_info,
        state.config.server.trust_proxy_headers,
    );
    let ua = extract_user_agent(&headers);
    let identifier = form.username.trim().to_ascii_lowercase();
    let next_url = safe_redirect_path(form.next.as_deref());

    if let Err(err) = check_login_rate_limit(&state.pool, &state.config, &ip, &identifier).await {
        audit::record(
            &state.pool,
            AuditEntry {
                actor_user_id: None,
                actor_username: &identifier,
                project_id: None,
                action: "auth.login_rate_limited",
                target_type: "user",
                target_id: "",
                target_name: &identifier,
                status: "denied",
                ip_address: &ip,
                user_agent: &ua,
                details: json!({}),
            },
        )
        .await;
        let tpl = LoginTemplate {
            error_msg: err.user_message(),
            next_url,
            info_msg: String::new(),
        };
        return (
            StatusCode::TOO_MANY_REQUESTS,
            render_template(&tpl).unwrap_or_else(|e| e.into_response()),
        )
            .into_response();
    }

    let user: Option<User> =
        sqlx::query_as("SELECT * FROM users WHERE LOWER(username) = ? OR LOWER(email) = ?")
            .bind(&identifier)
            .bind(&identifier)
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten();

    let Some(user) = user else {
        // Constant-ish work so account enumeration via timing is harder
        let _ = hash_password_argon2id("timing-equalizer-placeholder");
        record_failed_login_attempt(&state.pool, &ip, &identifier).await;
        return render_login_error("Invalid username or password.", next_url);
    };

    if !user.active() {
        record_failed_login_attempt(&state.pool, &ip, &identifier).await;
        audit::record(
            &state.pool,
            AuditEntry {
                actor_user_id: Some(&user.id),
                actor_username: &user.username,
                project_id: None,
                action: "auth.login_disabled_account",
                target_type: "user",
                target_id: &user.id,
                target_name: &user.username,
                status: "denied",
                ip_address: &ip,
                user_agent: &ua,
                details: json!({}),
            },
        )
        .await;
        return render_login_error("Invalid username or password.", next_url);
    }

    let now = Utc::now();
    if let Some(ref locked_until) = user.locked_until {
        if let Ok(dt) = DateTime::parse_from_rfc3339(locked_until) {
            if dt.with_timezone(&Utc) > now {
                record_failed_login_attempt(&state.pool, &ip, &identifier).await;
                return render_login_error(
                    "Account is temporarily locked due to repeated failed attempts.",
                    next_url,
                );
            }
        }
    }

    let verify = verify_password(&form.password, &user.password_hash);
    if verify == PasswordVerifyResult::Invalid {
        record_failed_login_attempt(&state.pool, &ip, &identifier).await;
        let new_failures = user.failed_login_count + 1;
        let lock_until = if new_failures >= state.config.security.lockout_after_failures {
            Some(
                (now + Duration::seconds(state.config.security.lockout_duration_secs)).to_rfc3339(),
            )
        } else {
            None
        };
        let _ = sqlx::query(
            "UPDATE users SET failed_login_count = ?, locked_until = ?, updated_at = ? WHERE id = ?",
        )
        .bind(new_failures)
        .bind(&lock_until)
        .bind(now.to_rfc3339())
        .bind(&user.id)
        .execute(&state.pool)
        .await;

        audit::record(
            &state.pool,
            AuditEntry {
                actor_user_id: Some(&user.id),
                actor_username: &user.username,
                project_id: None,
                action: "auth.login_failed",
                target_type: "user",
                target_id: &user.id,
                target_name: &user.username,
                status: "failure",
                ip_address: &ip,
                user_agent: &ua,
                details: json!({ "failed_count": new_failures, "locked": lock_until.is_some() }),
            },
        )
        .await;
        return render_login_error("Invalid username or password.", next_url);
    }

    // Transparent legacy scrypt -> Argon2id migration!
    if verify == PasswordVerifyResult::ValidNeedsRehash {
        if let Ok(new_hash) = hash_password_argon2id(&form.password) {
            let _ = sqlx::query(
                "UPDATE users SET password_hash = ?, password_algo = 'argon2id', updated_at = ? WHERE id = ?",
            )
            .bind(&new_hash)
            .bind(now.to_rfc3339())
            .bind(&user.id)
            .execute(&state.pool)
            .await;

            info!(user = %user.username, "Migrated legacy scrypt password hash to Argon2id");
            audit::record(
                &state.pool,
                AuditEntry {
                    actor_user_id: Some(&user.id),
                    actor_username: &user.username,
                    project_id: None,
                    action: "auth.password_migrated_argon2id",
                    target_type: "user",
                    target_id: &user.id,
                    target_name: &user.username,
                    status: "success",
                    ip_address: &ip,
                    user_agent: &ua,
                    details: json!({ "from_algo": "scrypt_legacy", "to_algo": "argon2id" }),
                },
            )
            .await;
        }
    }

    let _ = sqlx::query(
        "UPDATE users SET failed_login_count = 0, locked_until = NULL, last_login_at = ?, updated_at = ? WHERE id = ?",
    )
    .bind(now.to_rfc3339())
    .bind(now.to_rfc3339())
    .bind(&user.id)
    .execute(&state.pool)
    .await;
    clear_login_attempts_for_user(&state.pool, &user.username).await;

    let (cookie, _csrf) = match create_session(&state.pool, &state.config, &user.id, &ip, &ua).await
    {
        Ok(c) => c,
        Err(e) => return e.to_response_for_headers(&headers),
    };

    audit::record(
        &state.pool,
        AuditEntry {
            actor_user_id: Some(&user.id),
            actor_username: &user.username,
            project_id: None,
            action: "auth.login",
            target_type: "user",
            target_id: &user.id,
            target_name: &user.username,
            status: "success",
            ip_address: &ip,
            user_agent: &ua,
            details: json!({ "role": user.role }),
        },
    )
    .await;

    (jar.add(cookie), Redirect::to(&next_url)).into_response()
}

fn render_login_error(msg: &str, next_url: String) -> Response {
    let tpl = LoginTemplate {
        error_msg: msg.to_string(),
        next_url,
        info_msg: String::new(),
    };
    (
        StatusCode::UNAUTHORIZED,
        render_template(&tpl).unwrap_or_else(|e| e.into_response()),
    )
        .into_response()
}

pub async fn logout(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Form(form): Form<LogoutForm>,
) -> Response {
    if let Some(auth) =
        load_auth_user(&state.pool, &state.config, &jar, &headers, connect_info).await
    {
        if verify_csrf(&auth, &headers, form._csrf.as_deref()).is_ok() {
            let _ = destroy_session(&state.pool, &auth.session_token_hash).await;
            audit::record(
                &state.pool,
                AuditEntry {
                    actor_user_id: Some(&auth.user.id),
                    actor_username: &auth.user.username,
                    project_id: None,
                    action: "auth.logout",
                    target_type: "user",
                    target_id: &auth.user.id,
                    target_name: &auth.user.username,
                    status: "success",
                    ip_address: &auth.ip_address,
                    user_agent: &auth.user_agent,
                    details: json!({}),
                },
            )
            .await;
        }
    }
    let cleared = clear_session_cookie(&state.config);
    (jar.add(cleared), Redirect::to("/login?logged_out=1")).into_response()
}

pub async fn profile_page(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
) -> Response {
    let auth = match require_auth(&state.pool, &state.config, &jar, &headers, connect_info).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let nav = NavContext::from_auth(
        &auth,
        "profile",
        &state.config.s3.public_endpoint,
        &state.config.s3.region,
    );
    let tpl = ProfileTemplate {
        nav,
        password_algo: auth.user.password_algo.clone(),
        last_login: auth
            .user
            .last_login_at
            .as_deref()
            .map(short_ts)
            .unwrap_or_else(|| "Current session".to_string()),
        created_at: short_ts(&auth.user.created_at),
        password_min_length: state.config.security.password_min_length,
        message: String::new(),
        is_error: false,
    };
    render_template(&tpl).unwrap_or_else(|e| e.to_response_for_headers(&headers))
}

pub async fn change_password(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Form(form): Form<PasswordChangeForm>,
) -> Response {
    let auth = match require_auth(&state.pool, &state.config, &jar, &headers, connect_info).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Err(e) = verify_csrf(&auth, &headers, form._csrf.as_deref()) {
        return e.to_response_for_headers(&headers);
    }

    let (message, is_error) = if verify_password(&form.current_password, &auth.user.password_hash)
        == PasswordVerifyResult::Invalid
    {
        ("Current password is incorrect.".to_string(), true)
    } else if form.new_password != form.confirm_password {
        (
            "New password and confirmation do not match.".to_string(),
            true,
        )
    } else if let Err(AppError::Validation(m)) = validate_password(
        &form.new_password,
        state.config.security.password_min_length,
    ) {
        (m, true)
    } else {
        match hash_password_argon2id(&form.new_password) {
            Ok(new_hash) => {
                let now = Utc::now().to_rfc3339();
                if let Err(e) = sqlx::query(
                    "UPDATE users SET password_hash = ?, password_algo = 'argon2id', must_change_password = 0, updated_at = ? WHERE id = ?",
                )
                .bind(&new_hash)
                .bind(&now)
                .bind(&auth.user.id)
                .execute(&state.pool)
                .await
                {
                    return AppError::Database(e).to_response_for_headers(&headers);
                }
                // Rotate other sessions for security, keeping current valid session
                let _ = revoke_user_sessions(&state.pool, &auth.user.id).await;
                let (cookie, _csrf) = match create_session(
                    &state.pool,
                    &state.config,
                    &auth.user.id,
                    &auth.ip_address,
                    &auth.user_agent,
                )
                .await
                {
                    Ok(c) => c,
                    Err(e) => return e.to_response_for_headers(&headers),
                };
                audit::record(
                    &state.pool,
                    AuditEntry {
                        actor_user_id: Some(&auth.user.id),
                        actor_username: &auth.user.username,
                        project_id: None,
                        action: "auth.password_changed",
                        target_type: "user",
                        target_id: &auth.user.id,
                        target_name: &auth.user.username,
                        status: "success",
                        ip_address: &auth.ip_address,
                        user_agent: &auth.user_agent,
                        details: json!({ "algo": "argon2id" }),
                    },
                )
                .await;
                let nav = NavContext::from_auth(
                    &auth,
                    "profile",
                    &state.config.s3.public_endpoint,
                    &state.config.s3.region,
                );
                let tpl = ProfileTemplate {
                    nav,
                    password_algo: "argon2id".to_string(),
                    last_login: auth
                        .user
                        .last_login_at
                        .as_deref()
                        .map(short_ts)
                        .unwrap_or_else(|| "Current session".to_string()),
                    created_at: short_ts(&auth.user.created_at),
                    password_min_length: state.config.security.password_min_length,
                    message: "Password updated using Argon2id and other sessions revoked."
                        .to_string(),
                    is_error: false,
                };
                return (
                    jar.add(cookie),
                    render_template(&tpl).unwrap_or_else(|e| e.into_response()),
                )
                    .into_response();
            }
            Err(e) => {
                return AppError::Internal(e).to_response_for_headers(&headers);
            }
        }
    };

    let nav = NavContext::from_auth(
        &auth,
        "profile",
        &state.config.s3.public_endpoint,
        &state.config.s3.region,
    );
    let tpl = ProfileTemplate {
        nav,
        password_algo: auth.user.password_algo.clone(),
        last_login: auth
            .user
            .last_login_at
            .as_deref()
            .map(short_ts)
            .unwrap_or_else(|| "Current session".to_string()),
        created_at: short_ts(&auth.user.created_at),
        password_min_length: state.config.security.password_min_length,
        message,
        is_error,
    };
    render_template(&tpl).unwrap_or_else(|e| e.to_response_for_headers(&headers))
}
