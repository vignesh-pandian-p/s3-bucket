use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;

use crate::auth::{require_auth, AuthUser};
use crate::error::AppError;
use crate::models::AuditLogRow;
use crate::templates::{render_template, AuditTablePartial, AuditTemplate, AuditView, NavContext};
use crate::AppState;

#[derive(Deserialize)]
pub struct AuditQuery {
    pub q: Option<String>,
    pub action: Option<String>,
    pub status: Option<String>,
}

async fn fetch_audit_logs(
    state: &AppState,
    auth: &AuthUser,
    q: &str,
    action: &str,
    status: &str,
) -> Result<Vec<AuditView>, AppError> {
    let mut sql = String::from(
        r#"SELECT a.id, a.actor_user_id, a.actor_username, a.project_id,
                  p.name AS project_name, a.action, a.target_type, a.target_id,
                  a.target_name, a.status, a.ip_address, a.user_agent, a.details_json, a.created_at
           FROM audit_logs a
           LEFT JOIN projects p ON p.id = a.project_id
           WHERE 1=1"#,
    );

    let mut binds: Vec<String> = Vec::new();
    if !auth.is_admin() {
        sql.push_str(
            " AND (a.actor_user_id = ? OR a.project_id IN (SELECT project_id FROM project_members WHERE user_id = ?))",
        );
        binds.push(auth.user.id.clone());
        binds.push(auth.user.id.clone());
    }
    if !q.trim().is_empty() {
        sql.push_str(
            " AND (LOWER(a.actor_username) LIKE ? OR LOWER(a.target_name) LIKE ? OR LOWER(a.action) LIKE ? OR LOWER(a.ip_address) LIKE ?)",
        );
        let pat = format!("%{}%", q.trim().to_ascii_lowercase());
        binds.push(pat.clone());
        binds.push(pat.clone());
        binds.push(pat.clone());
        binds.push(pat);
    }
    if !action.trim().is_empty() {
        sql.push_str(" AND LOWER(a.action) LIKE ?");
        binds.push(format!("%{}%", action.trim().to_ascii_lowercase()));
    }
    if matches!(status.trim(), "success" | "failure" | "denied") {
        sql.push_str(" AND a.status = ?");
        binds.push(status.trim().to_string());
    }
    sql.push_str(" ORDER BY a.created_at DESC LIMIT 200");

    let mut query = sqlx::query_as::<_, AuditLogRow>(&sql);
    for b in binds {
        query = query.bind(b);
    }
    let rows = query.fetch_all(&state.pool).await?;
    Ok(rows.into_iter().map(AuditView::from).collect())
}

pub async fn list_audit(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Query(q): Query<AuditQuery>,
) -> Response {
    let auth = match require_auth(&state.pool, &state.config, &jar, &headers, connect_info).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let search = q.q.unwrap_or_default();
    let action_filter = q.action.unwrap_or_default();
    let status_filter = q.status.unwrap_or_default();
    let logs = match fetch_audit_logs(&state, &auth, &search, &action_filter, &status_filter).await
    {
        Ok(l) => l,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    let nav = NavContext::from_auth(
        &auth,
        "audit",
        &state.config.s3.public_endpoint,
        &state.config.s3.region,
    );
    let tpl = AuditTemplate {
        nav,
        logs,
        search,
        action_filter,
        status_filter,
    };
    render_template(&tpl).unwrap_or_else(|e| e.to_response_for_headers(&headers))
}

pub async fn audit_table(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Query(q): Query<AuditQuery>,
) -> Response {
    let auth = match require_auth(&state.pool, &state.config, &jar, &headers, connect_info).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let logs = match fetch_audit_logs(
        &state,
        &auth,
        q.q.as_deref().unwrap_or(""),
        q.action.as_deref().unwrap_or(""),
        q.status.as_deref().unwrap_or(""),
    )
    .await
    {
        Ok(l) => l,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    let tpl = AuditTablePartial { logs };
    render_template(&tpl).unwrap_or_else(|e| e.to_response_for_headers(&headers))
}
