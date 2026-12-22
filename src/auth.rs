use std::net::SocketAddr;

use axum::extract::{ConnectInfo, FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use chrono::{DateTime, Duration, Utc};
use sqlx::SqlitePool;
use time::Duration as TimeDuration;

use crate::config::{normalize_origin, AppConfig};
use crate::crypto::{constant_time_eq, generate_token, sha256_hex};
use crate::error::AppError;
use crate::models::{ProjectRole, User};
use crate::AppState;

/// Authenticated request context attached to handlers.
#[derive(Debug, Clone)]
pub struct AuthUser {
    pub user: User,
    pub session_token_hash: String,
    pub csrf_token: String,
    pub ip_address: String,
    pub user_agent: String,
}

impl AuthUser {
    pub fn is_admin(&self) -> bool {
        self.user.is_admin()
    }
}

/// Optional peer socket address extractor that works in both `axum::serve` and `tower::ServiceExt::oneshot`.
#[derive(Debug, Clone, Copy)]
pub struct MaybeConnectInfo(pub Option<SocketAddr>);

impl<S: Send + Sync> FromRequestParts<S> for MaybeConnectInfo {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let addr = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0);
        Ok(Self(addr))
    }
}

pub fn extract_client_ip(
    headers: &HeaderMap,
    connect_info: MaybeConnectInfo,
    trust_proxy: bool,
) -> String {
    if trust_proxy {
        if let Some(real_ip) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
            let trimmed = real_ip.trim();
            if !trimmed.is_empty() && trimmed.len() <= 64 {
                return trimmed.to_string();
            }
        }
        if let Some(fwd) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(first) = fwd.split(',').next().map(str::trim) {
                if !first.is_empty() && first.len() <= 64 {
                    return first.to_string();
                }
            }
        }
    }
    connect_info
        .0
        .map(|addr| addr.ip().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

pub fn extract_user_agent(headers: &HeaderMap) -> String {
    headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .chars()
        .take(256)
        .collect()
}

pub async fn create_session(
    pool: &SqlitePool,
    cfg: &AppConfig,
    user_id: &str,
    ip_address: &str,
    user_agent: &str,
) -> Result<(Cookie<'static>, String), AppError> {
    let raw_token = generate_token();
    let token_hash = sha256_hex(&raw_token);
    let csrf_token = generate_token();
    let now = Utc::now();
    let expires = now + Duration::hours(cfg.session.ttl_hours);

    sqlx::query(
        r#"INSERT INTO sessions
           (token_hash, user_id, csrf_token, ip_address, user_agent, created_at, last_seen_at, expires_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)"#,
    )
    .bind(&token_hash)
    .bind(user_id)
    .bind(&csrf_token)
    .bind(ip_address)
    .bind(user_agent)
    .bind(now.to_rfc3339())
    .bind(now.to_rfc3339())
    .bind(expires.to_rfc3339())
    .execute(pool)
    .await?;

    let cookie = Cookie::build((cfg.session.cookie_name.clone(), raw_token))
        .http_only(true)
        .secure(cfg.session.cookie_secure)
        .same_site(SameSite::Lax)
        .path("/")
        .max_age(TimeDuration::hours(cfg.session.ttl_hours))
        .build();

    Ok((cookie, csrf_token))
}

pub fn clear_session_cookie(cfg: &AppConfig) -> Cookie<'static> {
    Cookie::build((cfg.session.cookie_name.clone(), ""))
        .http_only(true)
        .secure(cfg.session.cookie_secure)
        .same_site(SameSite::Lax)
        .path("/")
        .max_age(TimeDuration::ZERO)
        .build()
}

pub async fn destroy_session(pool: &SqlitePool, token_hash: &str) -> Result<(), AppError> {
    sqlx::query("DELETE FROM sessions WHERE token_hash = ?")
        .bind(token_hash)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn revoke_user_sessions(pool: &SqlitePool, user_id: &str) -> Result<(), AppError> {
    sqlx::query("DELETE FROM sessions WHERE user_id = ?")
        .bind(user_id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Look up and validate the session from cookies. Updates `last_seen_at` gently.
pub async fn load_auth_user(
    pool: &SqlitePool,
    cfg: &AppConfig,
    jar: &CookieJar,
    headers: &HeaderMap,
    connect_info: MaybeConnectInfo,
) -> Option<AuthUser> {
    let cookie = jar.get(&cfg.session.cookie_name)?;
    let raw_token = cookie.value();
    if raw_token.len() < 20 {
        return None;
    }
    let token_hash = sha256_hex(raw_token);

    let session_row: Option<(String, String, String, String)> = sqlx::query_as(
        "SELECT user_id, csrf_token, last_seen_at, expires_at FROM sessions WHERE token_hash = ?",
    )
    .bind(&token_hash)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    let (user_id, csrf_token, last_seen_at, expires_at) = session_row?;
    let now = Utc::now();

    let expired = DateTime::parse_from_rfc3339(&expires_at)
        .map(|dt| dt.with_timezone(&Utc) <= now)
        .unwrap_or(true);
    let idle_expired = DateTime::parse_from_rfc3339(&last_seen_at)
        .map(|dt| {
            dt.with_timezone(&Utc) + Duration::minutes(cfg.session.idle_timeout_minutes) <= now
        })
        .unwrap_or(true);

    if expired || idle_expired {
        let _ = destroy_session(pool, &token_hash).await;
        return None;
    }

    let user: Option<User> = sqlx::query_as("SELECT * FROM users WHERE id = ?")
        .bind(&user_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
    let user = user?;
    if !user.active() {
        let _ = destroy_session(pool, &token_hash).await;
        return None;
    }

    // Update last_seen_at opportunistically (at most once per minute to keep SQLite quiet)
    if DateTime::parse_from_rfc3339(&last_seen_at)
        .map(|dt| (now - dt.with_timezone(&Utc)).num_seconds() > 60)
        .unwrap_or(true)
    {
        let _ = sqlx::query("UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?")
            .bind(now.to_rfc3339())
            .bind(&token_hash)
            .execute(pool)
            .await;
    }

    Some(AuthUser {
        user,
        session_token_hash: token_hash,
        csrf_token,
        ip_address: extract_client_ip(headers, connect_info, cfg.server.trust_proxy_headers),
        user_agent: extract_user_agent(headers),
    })
}

/// Require an authenticated user, otherwise redirect browsers to /login or return 401 for HTMX/JSON.
pub async fn require_auth(
    pool: &SqlitePool,
    cfg: &AppConfig,
    jar: &CookieJar,
    headers: &HeaderMap,
    connect_info: MaybeConnectInfo,
) -> Result<AuthUser, Response> {
    if let Some(auth) = load_auth_user(pool, cfg, jar, headers, connect_info).await {
        return Ok(auth);
    }
    let is_htmx = headers
        .get("hx-request")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == "true");
    if is_htmx {
        return Err((
            StatusCode::UNAUTHORIZED,
            [("HX-Redirect", "/login")],
            "Authentication required",
        )
            .into_response());
    }
    Err(Redirect::to("/login").into_response())
}

pub fn require_admin(auth: &AuthUser) -> Result<(), AppError> {
    if auth.is_admin() {
        Ok(())
    } else {
        Err(AppError::Forbidden(
            "Administrator privileges are required for this action.".to_string(),
        ))
    }
}

/// Constant-time CSRF validation against either `X-CSRF-Token` header or form `_csrf` field.
pub fn verify_csrf(
    auth: &AuthUser,
    headers: &HeaderMap,
    form_token: Option<&str>,
) -> Result<(), AppError> {
    let header_token = headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    let provided = form_token
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(header_token);

    match provided {
        Some(tok) if constant_time_eq(tok, &auth.csrf_token) => Ok(()),
        _ => Err(AppError::Forbidden(
            "Invalid or missing CSRF token. Please refresh the page and try again.".to_string(),
        )),
    }
}

/// Strict Origin / Referer validation middleware for state-changing requests.
pub async fn origin_validation_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method();
    let is_mutating = matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    );
    if !is_mutating {
        return next.run(req).await;
    }

    let allowed = state.config.normalized_allowed_origins();
    let headers = req.headers();

    if let Some(origin_raw) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        match normalize_origin(origin_raw) {
            Some(ref norm) if allowed.iter().any(|a| a == norm) => return next.run(req).await,
            _ => {
                return AppError::Forbidden("Request origin is not permitted.".to_string())
                    .to_response_for_headers(headers);
            }
        }
    }

    if let Some(referer_raw) = headers.get(header::REFERER).and_then(|v| v.to_str().ok()) {
        match normalize_origin(referer_raw) {
            Some(ref norm) if allowed.iter().any(|a| a == norm) => return next.run(req).await,
            _ => {
                return AppError::Forbidden("Request referer origin is not permitted.".to_string())
                    .to_response_for_headers(headers);
            }
        }
    }

    // Strict defense-in-depth: reject cross-site Fetch Metadata if present,
    // and reject state-changing browser requests lacking both Origin and Referer.
    let sec_fetch_site = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if sec_fetch_site == "cross-site" {
        return AppError::Forbidden("Cross-site state-changing request blocked.".to_string())
            .to_response_for_headers(headers);
    }

    // Allow non-browser requests only if explicitly missing Origin/Referer AND same-origin metadata isn't cross-site;
    // actually for browser forms/HTMX Origin or Referer is always sent, so log/block strictly:
    AppError::Forbidden("Missing Origin or Referer header on state-changing request.".to_string())
        .to_response_for_headers(headers)
}

/// Login rate limiter backed by SQLite so limits survive restarts and work cleanly across threads.
pub async fn check_login_rate_limit(
    pool: &SqlitePool,
    cfg: &AppConfig,
    ip: &str,
    username: &str,
) -> Result<(), AppError> {
    let cutoff = (Utc::now() - Duration::seconds(cfg.security.login_rate_window_secs)).to_rfc3339();
    // Prune stale attempts opportunistically
    let _ = sqlx::query("DELETE FROM login_attempts WHERE attempted_at < ?")
        .bind(&cutoff)
        .execute(pool)
        .await;

    let ip_key = format!("ip:{ip}");
    let user_key = format!("user:{}", username.to_ascii_lowercase());

    let (ip_count,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM login_attempts WHERE rate_key = ? AND attempted_at >= ?",
    )
    .bind(&ip_key)
    .bind(&cutoff)
    .fetch_one(pool)
    .await?;

    if ip_count >= cfg.security.login_rate_limit_per_ip {
        return Err(AppError::RateLimited(
            "Too many login attempts from your IP address. Please wait before trying again."
                .to_string(),
        ));
    }

    let (user_count,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM login_attempts WHERE rate_key = ? AND attempted_at >= ?",
    )
    .bind(&user_key)
    .bind(&cutoff)
    .fetch_one(pool)
    .await?;

    if user_count >= cfg.security.login_rate_limit_per_user {
        return Err(AppError::RateLimited(
            "Too many login attempts for this account. Please wait before trying again."
                .to_string(),
        ));
    }

    Ok(())
}

pub async fn record_failed_login_attempt(pool: &SqlitePool, ip: &str, username: &str) {
    let now = Utc::now().to_rfc3339();
    let ip_key = format!("ip:{ip}");
    let user_key = format!("user:{}", username.to_ascii_lowercase());
    let _ =
        sqlx::query("INSERT INTO login_attempts (rate_key, attempted_at) VALUES (?, ?), (?, ?)")
            .bind(&ip_key)
            .bind(&now)
            .bind(&user_key)
            .bind(&now)
            .execute(pool)
            .await;
}

pub async fn clear_login_attempts_for_user(pool: &SqlitePool, username: &str) {
    let user_key = format!("user:{}", username.to_ascii_lowercase());
    let _ = sqlx::query("DELETE FROM login_attempts WHERE rate_key = ?")
        .bind(&user_key)
        .execute(pool)
        .await;
}

/// Resolve a user's effective role on a project. Admins always have Owner permissions.
pub async fn get_project_role(
    pool: &SqlitePool,
    auth: &AuthUser,
    project_id: &str,
) -> Result<ProjectRole, AppError> {
    if auth.is_admin() {
        return Ok(ProjectRole::Owner);
    }
    let row: Option<(String,)> =
        sqlx::query_as("SELECT role FROM project_members WHERE project_id = ? AND user_id = ?")
            .bind(project_id)
            .bind(&auth.user.id)
            .fetch_optional(pool)
            .await?;

    match row {
        Some((role,)) => Ok(ProjectRole::from_db(&role)),
        None => Err(AppError::Forbidden(
            "You do not have access to this project.".to_string(),
        )),
    }
}

/// Verify project membership and minimum required role.
pub async fn require_project_role(
    pool: &SqlitePool,
    auth: &AuthUser,
    project_id: &str,
    min_role: ProjectRole,
) -> Result<ProjectRole, AppError> {
    let role = get_project_role(pool, auth, project_id).await?;
    if role < min_role {
        return Err(AppError::Forbidden(format!(
            "This operation requires project {} access.",
            min_role.as_str()
        )));
    }
    Ok(role)
}

/// Security headers middleware applied to all responses.
pub async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    headers.insert(header::X_FRAME_OPTIONS, "DENY".parse().unwrap());
    headers.insert(
        header::REFERRER_POLICY,
        "strict-origin-when-cross-origin".parse().unwrap(),
    );
    headers.insert(
        "permissions-policy",
        "geolocation=(), microphone=(), camera=(), payment=()"
            .parse()
            .unwrap(),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
            .parse()
            .unwrap(),
    );
    resp
}
