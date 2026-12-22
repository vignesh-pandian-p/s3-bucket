use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use serde_json::json;

use crate::AppState;

pub async fn healthz() -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "service": "tarcin-cloud"
        })),
    )
}

pub async fn readyz(State(state): State<AppState>) -> impl IntoResponse {
    let db_ok = sqlx::query("SELECT 1").execute(&state.pool).await.is_ok();
    let garage_ok = if state.garage.is_configured() {
        state.garage.get_cluster_health().await.is_ok()
    } else {
        false
    };

    let status = if db_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };

    (
        status,
        Json(json!({
            "status": if db_ok { "ready" } else { "not_ready" },
            "database": db_ok,
            "storage_configured": state.garage.is_configured(),
            "storage_reachable": garage_ok,
            "encryption_key_configured": state.config.secrets.encryption_key.is_some()
        })),
    )
}
