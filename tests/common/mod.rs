use std::sync::Arc;

use chrono::Utc;
use sqlx::SqlitePool;
use tarcin_cloud::config::{AppConfig, RedactedString};
use tarcin_cloud::crypto::hash_password_argon2id;
use tarcin_cloud::db::init_pool;
use tarcin_cloud::garage::GarageClient;
use tarcin_cloud::{build_router, AppState};
use tempfile::TempDir;
use uuid::Uuid;

#[allow(dead_code)]
pub struct TestApp {
    pub _tmp: TempDir,
    pub pool: SqlitePool,
    pub router: axum::Router,
    pub config: Arc<AppConfig>,
    pub encryption_key: [u8; 32],
}

pub async fn spawn_test_app(garage_url: Option<String>, garage_token: Option<&str>) -> TestApp {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("test.db");
    let mut cfg = AppConfig::default_dev();
    cfg.database.url = format!("sqlite://{}?mode=rwc", db_path.display());
    cfg.server.allowed_origins = vec!["http://localhost:8090".to_string()];
    cfg.server.public_base_url = "http://localhost:8090".to_string();
    cfg.session.cookie_secure = false;
    cfg.security.login_rate_limit_per_ip = 5;
    cfg.security.login_rate_limit_per_user = 4;
    if let Some(url) = garage_url {
        cfg.garage.admin_endpoint = url;
    }
    let enc_key = [99u8; 32];
    cfg.secrets.encryption_key = Some(enc_key);
    let token = garage_token.map(|t| RedactedString::new(t.to_string()));
    cfg.secrets.garage_admin_token = token.clone();

    let pool = init_pool(&cfg.database).await.expect("init pool");
    let garage = GarageClient::new(&cfg.garage, token).expect("garage client");
    let config = Arc::new(cfg);
    let state = AppState {
        pool: pool.clone(),
        config: config.clone(),
        garage,
    };
    let router = build_router(state);

    TestApp {
        _tmp: tmp,
        pool,
        router,
        config,
        encryption_key: enc_key,
    }
}

#[allow(dead_code)]
pub async fn insert_user(
    pool: &SqlitePool,
    username: &str,
    email: &str,
    password_hash: &str,
    algo: &str,
    role: &str,
) -> String {
    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    sqlx::query(
        r#"INSERT INTO users
           (id, username, email, full_name, password_hash, password_algo, role, is_active, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)"#,
    )
    .bind(&id)
    .bind(username)
    .bind(email)
    .bind(username)
    .bind(password_hash)
    .bind(algo)
    .bind(role)
    .bind(&now)
    .bind(&now)
    .execute(pool)
    .await
    .expect("insert user");
    id
}

#[allow(dead_code)]
pub async fn insert_argon_user(
    pool: &SqlitePool,
    username: &str,
    email: &str,
    password: &str,
    role: &str,
) -> String {
    let hash = hash_password_argon2id(password).expect("argon2 hash");
    insert_user(pool, username, email, &hash, "argon2id", role).await
}
