use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;
use axum_extra::extract::cookie::CookieJar;

use crate::auth::require_auth;
use crate::handlers::buckets::fetch_accessible_buckets;
use crate::templates::{render_template, DocsTemplate, NavContext};
use crate::AppState;

pub async fn docs_page(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
) -> Response {
    let auth = match require_auth(&state.pool, &state.config, &jar, &headers, connect_info).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let sample_bucket = fetch_accessible_buckets(&state, &auth, "")
        .await
        .ok()
        .and_then(|mut v| v.pop())
        .map(|b| b.name)
        .unwrap_or_else(|| "my-project-bucket".to_string());

    let nav = NavContext::from_auth(
        &auth,
        "docs",
        &state.config.s3.public_endpoint,
        &state.config.s3.region,
    );
    let tpl = DocsTemplate { nav, sample_bucket };
    render_template(&tpl).unwrap_or_else(|e| e.to_response_for_headers(&headers))
}
