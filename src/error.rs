use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::Json;
use serde_json::json;
use thiserror::Error;
use tracing::{error, warn};

#[derive(Debug, Error)]
pub enum AppError {
    #[error("Authentication required")]
    Unauthorized,

    #[error("Forbidden: {0}")]
    Forbidden(String),

    #[error("Not found: {0}")]
    NotFound(String),

    #[error("Validation error: {0}")]
    Validation(String),

    #[error("Conflict: {0}")]
    Conflict(String),

    #[error("Too many requests: {0}")]
    RateLimited(String),

    #[error("Quota exceeded: {0}")]
    QuotaExceeded(String),

    #[error("Storage backend unavailable: {0}")]
    GarageUnavailable(String),

    #[error("S3 operation failed: {0}")]
    S3Error(String),

    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Database error")]
    Database(#[from] sqlx::Error),

    #[error("Template rendering error")]
    Template(#[from] askama::Error),

    #[error("Internal server error")]
    Internal(#[from] anyhow::Error),
}

impl AppError {
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::Validation(_) => StatusCode::BAD_REQUEST,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::RateLimited(_) => StatusCode::TOO_MANY_REQUESTS,
            Self::QuotaExceeded(_) => StatusCode::PAYLOAD_TOO_LARGE,
            Self::GarageUnavailable(_) | Self::S3Error(_) => StatusCode::BAD_GATEWAY,
            Self::Config(_) | Self::Database(_) | Self::Template(_) | Self::Internal(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }
    }

    pub fn user_message(&self) -> String {
        match self {
            Self::Unauthorized => "Please sign in to continue.".to_string(),
            Self::Forbidden(m)
            | Self::NotFound(m)
            | Self::Validation(m)
            | Self::Conflict(m)
            | Self::RateLimited(m)
            | Self::QuotaExceeded(m)
            | Self::GarageUnavailable(m)
            | Self::S3Error(m)
            | Self::Config(m) => m.clone(),
            Self::Database(_) => "A database error occurred. Please try again.".to_string(),
            Self::Template(_) => "Failed to render page template.".to_string(),
            Self::Internal(_) => "An internal error occurred.".to_string(),
        }
    }

    pub fn title(&self) -> &'static str {
        match self {
            Self::Unauthorized => "Authentication Required",
            Self::Forbidden(_) => "Access Denied",
            Self::NotFound(_) => "Not Found",
            Self::Validation(_) => "Invalid Request",
            Self::Conflict(_) => "Conflict",
            Self::RateLimited(_) => "Too Many Requests",
            Self::QuotaExceeded(_) => "Quota Exceeded",
            Self::GarageUnavailable(_) => "Storage Backend Unavailable",
            Self::S3Error(_) => "S3 Error",
            Self::Config(_) | Self::Database(_) | Self::Template(_) | Self::Internal(_) => {
                "Server Error"
            }
        }
    }

    pub fn to_response_for_headers(&self, headers: &HeaderMap) -> Response {
        let is_htmx = headers
            .get("hx-request")
            .and_then(|v| v.to_str().ok())
            .map(|v| v == "true")
            .unwrap_or(false);
        let wants_json = headers
            .get(http::header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.contains("application/json"))
            .unwrap_or(false);

        let status = self.status_code();
        let msg = self.user_message();

        if status.is_server_error() {
            error!(status = %status, error = %self, "Request failed");
        } else {
            warn!(status = %status, error = %self, "Request rejected");
        }

        if wants_json {
            return (
                status,
                Json(json!({ "error": msg, "status": status.as_u16() })),
            )
                .into_response();
        }

        if is_htmx {
            let escaped = html_escape(&msg);
            let html = format!(
                r#"<div class="toast toast-error" role="alert" data-autohide="true"><span class="toast-title">{}</span><span class="toast-body">{}</span><button type="button" class="toast-close" data-dismiss-toast aria-label="Dismiss">&times;</button></div>"#,
                html_escape(self.title()),
                escaped
            );
            return (
                status,
                [
                    ("HX-Retarget", "#toast-container"),
                    ("HX-Reswap", "beforeend"),
                ],
                Html(html),
            )
                .into_response();
        }

        let html = format!(
            r#"<!DOCTYPE html><html lang="en" data-theme="light"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{} — Tarcin Cloud</title><link rel="stylesheet" href="/static/css/app.css"></head><body class="error-page"><main class="error-card"><div class="error-code">{}</div><h1>{}</h1><p>{}</p><div class="error-actions"><a href="/" class="btn btn-primary">Return to Console</a><a href="/login" class="btn btn-secondary">Sign In</a></div></main></body></html>"#,
            html_escape(self.title()),
            status.as_u16(),
            html_escape(self.title()),
            html_escape(&msg)
        );
        (status, Html(html)).into_response()
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        self.to_response_for_headers(&HeaderMap::new())
    }
}

pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn htmx_toast(kind: &str, message: &str) -> Response {
    let escaped = html_escape(message);
    let cls = match kind {
        "success" => "toast-success",
        "warning" => "toast-warning",
        "error" => "toast-error",
        _ => "toast-info",
    };
    let html = format!(
        r#"<div class="toast {cls}" role="status" data-autohide="true"><span class="toast-body">{escaped}</span><button type="button" class="toast-close" data-dismiss-toast aria-label="Dismiss">&times;</button></div>"#
    );
    (StatusCode::OK, Html(html)).into_response()
}
