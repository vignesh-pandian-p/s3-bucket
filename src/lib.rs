pub mod audit;
pub mod auth;
pub mod config;
pub mod crypto;
pub mod db;
pub mod error;
pub mod garage;
pub mod handlers;
pub mod legacy;
pub mod models;
pub mod s3;
pub mod templates;
pub mod validation;

use std::sync::Arc;

use axum::extract::DefaultBodyLimit;
use axum::middleware;
use axum::routing::{get, post};
use axum::Router;
use sqlx::SqlitePool;
use tower_http::compression::CompressionLayer;
use tower_http::request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::services::ServeDir;
use tower_http::trace::TraceLayer;

use crate::config::AppConfig;
use crate::garage::GarageClient;

#[derive(Clone)]
pub struct AppState {
    pub pool: SqlitePool,
    pub config: Arc<AppConfig>,
    pub garage: GarageClient,
}

pub fn build_router(state: AppState) -> Router {
    let max_body = state
        .config
        .server
        .max_upload_bytes
        .saturating_add(1024 * 1024);

    Router::new()
        // Health checks
        .route("/healthz", get(handlers::health::healthz))
        .route("/readyz", get(handlers::health::readyz))
        // Authentication & Profile
        .route(
            "/login",
            get(handlers::auth::login_page).post(handlers::auth::login_submit),
        )
        .route("/logout", post(handlers::auth::logout))
        .route("/profile", get(handlers::auth::profile_page))
        .route("/profile/password", post(handlers::auth::change_password))
        // Dashboards
        .route("/", get(handlers::dashboard::index))
        // Users (Admin only)
        .route(
            "/users",
            get(handlers::users::list_users).post(handlers::users::create_user),
        )
        .route("/users/table", get(handlers::users::users_table))
        .route("/users/{id}/toggle", post(handlers::users::toggle_user))
        .route("/users/{id}/role", post(handlers::users::update_user_role))
        .route(
            "/users/{id}/reset-password",
            post(handlers::users::reset_user_password),
        )
        // Projects
        .route(
            "/projects",
            get(handlers::projects::list_projects).post(handlers::projects::create_project),
        )
        .route("/projects/table", get(handlers::projects::projects_table))
        .route("/projects/{id}", get(handlers::projects::project_detail))
        .route(
            "/projects/{id}/quota",
            post(handlers::projects::update_project_quota),
        )
        .route(
            "/projects/{id}/members",
            post(handlers::projects::add_project_member),
        )
        .route(
            "/projects/{id}/members/{member_id}/remove",
            post(handlers::projects::remove_project_member),
        )
        .route(
            "/projects/{id}/delete",
            post(handlers::projects::delete_project),
        )
        // Buckets
        .route(
            "/buckets",
            get(handlers::buckets::list_buckets).post(handlers::buckets::create_bucket),
        )
        .route("/buckets/table", get(handlers::buckets::buckets_table))
        .route("/buckets/reconcile", post(handlers::buckets::reconcile_all))
        .route("/buckets/{id}", get(handlers::buckets::bucket_detail))
        .route(
            "/buckets/{id}/quota",
            post(handlers::buckets::update_bucket_quota),
        )
        .route("/buckets/{id}/sync", post(handlers::buckets::sync_bucket))
        .route(
            "/buckets/{id}/delete",
            post(handlers::buckets::delete_bucket),
        )
        // S3 Credentials
        .route(
            "/credentials",
            get(handlers::credentials::list_credentials)
                .post(handlers::credentials::create_credential),
        )
        .route(
            "/credentials/table",
            get(handlers::credentials::credentials_table),
        )
        .route(
            "/credentials/{id}/rotate",
            post(handlers::credentials::rotate_credential),
        )
        .route(
            "/credentials/{id}/revoke",
            post(handlers::credentials::revoke_credential),
        )
        .route(
            "/credentials/{id}/permissions",
            post(handlers::credentials::grant_bucket_permission),
        )
        .route(
            "/credentials/{id}/permissions/{perm_id}/revoke",
            post(handlers::credentials::revoke_bucket_permission),
        )
        // Object Browser (scoped S3 credentials only)
        .route(
            "/buckets/{id}/browse",
            get(handlers::objects::browse_bucket),
        )
        .route(
            "/buckets/{id}/objects/table",
            get(handlers::objects::objects_table),
        )
        .route(
            "/buckets/{id}/objects/upload",
            post(handlers::objects::upload_object),
        )
        .route(
            "/buckets/{id}/objects/folder",
            post(handlers::objects::create_folder),
        )
        .route(
            "/buckets/{id}/objects/download",
            get(handlers::objects::download_object),
        )
        .route(
            "/buckets/{id}/objects/delete",
            post(handlers::objects::delete_object),
        )
        .route(
            "/buckets/{id}/objects/presign",
            post(handlers::objects::presign_object),
        )
        // Short share & embed links (/s/{code})
        .route(
            "/buckets/{id}/objects/short-link",
            post(handlers::short_links::create_short_link),
        )
        .route(
            "/buckets/{id}/short-links/{code}/revoke",
            post(handlers::short_links::revoke_short_link),
        )
        .route("/s/{code}", get(handlers::short_links::resolve_short_link))
        // Audit Logs & Developer Docs
        .route("/audit", get(handlers::audit::list_audit))
        .route("/audit/table", get(handlers::audit::audit_table))
        .route("/docs", get(handlers::docs::docs_page))
        // Static assets (100% self-hosted, zero CDN dependency)
        .nest_service("/static", ServeDir::new("static"))
        .layer(DefaultBodyLimit::max(max_body))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::origin_validation_middleware,
        ))
        .layer(middleware::from_fn(auth::security_headers_middleware))
        .layer(CompressionLayer::new())
        .layer(TraceLayer::new_for_http())
        .layer(PropagateRequestIdLayer::x_request_id())
        .layer(SetRequestIdLayer::x_request_id(MakeRequestUuid))
        .with_state(state)
}
