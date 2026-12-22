mod common;

use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use tarcin_cloud::crypto::{decrypt_secret, verify_password, PasswordVerifyResult};
use tarcin_cloud::legacy::{inspect_legacy_db, migrate_legacy_db};
use tempfile::TempDir;

use common::spawn_test_app;

#[tokio::test]
async fn legacy_python_portal_migration_is_complete_and_idempotent() {
    let legacy_dir = TempDir::new().unwrap();
    let legacy_db_path = legacy_dir.path().join("legacy_portal.db");

    let opts = SqliteConnectOptions::new()
        .filename(&legacy_db_path)
        .create_if_missing(true);
    let src = SqlitePoolOptions::new().connect_with(opts).await.unwrap();

    // Build a realistic legacy Python/Gunicorn SQLite schema
    sqlx::query(
        r#"CREATE TABLE users (
            id INTEGER PRIMARY KEY, username TEXT, email TEXT, full_name TEXT,
            password_hash TEXT, is_admin INTEGER, is_active INTEGER, created_at TEXT
        );"#,
    )
    .execute(&src)
    .await
    .unwrap();
    sqlx::query(
        r#"CREATE TABLE projects (
            id INTEGER PRIMARY KEY, name TEXT, slug TEXT, description TEXT, quota_gb INTEGER, created_at TEXT
        );"#,
    )
    .execute(&src)
    .await
    .unwrap();
    sqlx::query(
        "CREATE TABLE project_members (project_id INTEGER, user_id INTEGER, role TEXT, created_at TEXT);",
    )
    .execute(&src)
    .await
    .unwrap();
    sqlx::query(
        r#"CREATE TABLE buckets (
            id INTEGER PRIMARY KEY, project_id INTEGER, name TEXT, garage_bucket_id TEXT, bytes_used INTEGER, object_count INTEGER, created_at TEXT
        );"#,
    )
    .execute(&src)
    .await
    .unwrap();
    sqlx::query(
        r#"CREATE TABLE access_keys (
            id INTEGER PRIMARY KEY, project_id INTEGER, name TEXT, access_key_id TEXT, secret_access_key TEXT, status TEXT, created_at TEXT
        );"#,
    )
    .execute(&src)
    .await
    .unwrap();
    sqlx::query(
        "CREATE TABLE bucket_key_permissions (bucket_id INTEGER, key_id INTEGER, can_read INTEGER, can_write INTEGER, can_owner INTEGER);",
    )
    .execute(&src)
    .await
    .unwrap();
    sqlx::query(
        r#"CREATE TABLE audit_logs (
            id INTEGER PRIMARY KEY, actor_username TEXT, project_id INTEGER, action TEXT, target_name TEXT, status TEXT, details_json TEXT, created_at TEXT
        );"#,
    )
    .execute(&src)
    .await
    .unwrap();

    // Seed legacy scrypt hash
    let params = scrypt::Params::new(14, 8, 1, 64).unwrap();
    let mut dk = [0u8; 64];
    scrypt::scrypt(b"LegacySecret123!", b"mysalt1234", &params, &mut dk).unwrap();
    let legacy_hash = format!("scrypt:16384:8:1$mysalt1234${}", hex::encode(dk));

    sqlx::query("INSERT INTO users VALUES (1, 'alice', 'alice@tarcin.in', 'Alice Admin', ?, 1, 1, '2025-11-01T10:00:00Z')")
        .bind(&legacy_hash)
        .execute(&src)
        .await
        .unwrap();
    sqlx::query("INSERT INTO projects VALUES (10, 'Media Platform', 'media', 'Assets', 25, '2025-11-02T10:00:00Z')")
        .execute(&src)
        .await
        .unwrap();
    sqlx::query("INSERT INTO project_members VALUES (10, 1, 'owner', '2025-11-02T10:05:00Z')")
        .execute(&src)
        .await
        .unwrap();
    sqlx::query("INSERT INTO buckets VALUES (100, 10, 'tarcin-media', 'garage-bkt-100', 2048, 3, '2025-11-03T10:00:00Z')")
        .execute(&src)
        .await
        .unwrap();
    sqlx::query("INSERT INTO access_keys VALUES (200, 10, 'media-rw', 'GK11223344556677889900aa', 'plain-legacy-secret-xyz9', 'active', '2025-11-03T10:10:00Z')")
        .execute(&src)
        .await
        .unwrap();
    sqlx::query("INSERT INTO bucket_key_permissions VALUES (100, 200, 1, 1, 0)")
        .execute(&src)
        .await
        .unwrap();
    sqlx::query(
        r#"INSERT INTO audit_logs VALUES (500, 'alice', 10, 'bucket.created', 'tarcin-media', 'success', '{"secret":"SHOULD_BE_REDACTED"}', '2025-11-03T10:00:00Z')"#,
    )
    .execute(&src)
    .await
    .unwrap();
    src.close().await;

    // Inspect read-only
    let tables = inspect_legacy_db(&legacy_db_path).await.unwrap();
    assert!(tables.iter().any(|(n, c, _)| n == "users" && *c == 1));

    let app = spawn_test_app(None, None).await;

    // Dry-run does not write
    let dry = migrate_legacy_db(&app.pool, &legacy_db_path, Some(&app.encryption_key), true)
        .await
        .unwrap();
    assert_eq!(dry.users_imported, 1);
    let (u_count_before,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(u_count_before, 0);

    // Real migration
    let report = migrate_legacy_db(&app.pool, &legacy_db_path, Some(&app.encryption_key), false)
        .await
        .unwrap();
    assert_eq!(report.users_imported, 1);
    assert_eq!(report.projects_imported, 1);
    assert_eq!(report.memberships_imported, 1);
    assert_eq!(report.buckets_imported, 1);
    assert_eq!(report.keys_imported, 1);
    assert_eq!(report.permissions_imported, 1);
    assert_eq!(report.audit_logs_imported, 1);

    // Verify legacy scrypt hash preserved and verifies cleanly
    let (stored_hash, algo): (String, String) =
        sqlx::query_as("SELECT password_hash, password_algo FROM users WHERE username = 'alice'")
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!(algo, "scrypt_legacy");
    assert_eq!(
        verify_password("LegacySecret123!", &stored_hash),
        PasswordVerifyResult::ValidNeedsRehash
    );

    // Verify legacy S3 secret was encrypted at rest with AES-256-GCM
    let (ct, nonce, last4): (String, String, String) = sqlx::query_as(
        "SELECT secret_key_ciphertext, secret_key_nonce, secret_key_last4 FROM access_keys WHERE access_key_id = 'GK11223344556677889900aa'",
    )
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(last4, "xyz9");
    assert_ne!(ct, "plain-legacy-secret-xyz9");
    assert_eq!(
        decrypt_secret(&app.encryption_key, &ct, &nonce).unwrap(),
        "plain-legacy-secret-xyz9"
    );

    // Verify legacy audit log secrets were redacted during import
    let (details,): (String,) =
        sqlx::query_as("SELECT details_json FROM audit_logs WHERE action = 'bucket.created'")
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert!(!details.contains("SHOULD_BE_REDACTED"));
    assert!(details.contains("[REDACTED]"));

    // Second run must be idempotent (0 new duplicates)
    let rerun = migrate_legacy_db(&app.pool, &legacy_db_path, Some(&app.encryption_key), false)
        .await
        .unwrap();
    assert_eq!(rerun.users_imported, 0);
    assert_eq!(rerun.projects_imported, 0);
    assert_eq!(rerun.buckets_imported, 0);
    assert_eq!(rerun.keys_imported, 0);
}

#[tokio::test]
async fn exact_ct115_portal_db_schema_migrates_losslessly() {
    let legacy_dir = TempDir::new().unwrap();
    let legacy_db_path = legacy_dir.path().join("portal.db");

    let opts = SqliteConnectOptions::new()
        .filename(&legacy_db_path)
        .create_if_missing(true);
    let src = SqlitePoolOptions::new().connect_with(opts).await.unwrap();

    // Exact schema extracted from CT 115 /var/lib/tarcin-portal/portal.db
    sqlx::query("CREATE TABLE users(id INTEGER PRIMARY KEY,email TEXT UNIQUE NOT NULL,password TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN ('admin','developer')),active INTEGER DEFAULT 1,must_change INTEGER DEFAULT 1);").execute(&src).await.unwrap();
    sqlx::query("CREATE TABLE projects(id INTEGER PRIMARY KEY,slug TEXT UNIQUE NOT NULL,budget INTEGER NOT NULL,bucket_limit INTEGER NOT NULL);").execute(&src).await.unwrap();
    sqlx::query("CREATE TABLE members(user_id INTEGER REFERENCES users(id),project_id INTEGER REFERENCES projects(id),PRIMARY KEY(user_id,project_id));").execute(&src).await.unwrap();
    sqlx::query("CREATE TABLE buckets(id INTEGER PRIMARY KEY,project_id INTEGER REFERENCES projects(id),name TEXT UNIQUE NOT NULL,garage_id TEXT UNIQUE,quota INTEGER NOT NULL,status TEXT NOT NULL);").execute(&src).await.unwrap();
    sqlx::query("CREATE TABLE keys(id INTEGER PRIMARY KEY,bucket_id INTEGER REFERENCES buckets(id),name TEXT UNIQUE NOT NULL,garage_id TEXT UNIQUE,access TEXT NOT NULL,status TEXT NOT NULL);").execute(&src).await.unwrap();
    sqlx::query("CREATE TABLE audit(id INTEGER PRIMARY KEY,ts INTEGER NOT NULL,actor TEXT NOT NULL,action TEXT NOT NULL,target TEXT NOT NULL);").execute(&src).await.unwrap();

    let params = scrypt::Params::new(14, 8, 1, 64).unwrap();
    let mut dk = [0u8; 64];
    scrypt::scrypt(b"AdminPass123!", b"ct115salt", &params, &mut dk).unwrap();
    let scrypt_hash = format!("scrypt:16384:8:1$ct115salt${}", hex::encode(dk));

    sqlx::query("INSERT INTO users VALUES (1, 'admin@tarcin.in', ?, 'admin', 1, 1)")
        .bind(&scrypt_hash)
        .execute(&src)
        .await
        .unwrap();
    sqlx::query("INSERT INTO users VALUES (2, 'dev@tarcin.in', ?, 'developer', 1, 0)")
        .bind(&scrypt_hash)
        .execute(&src)
        .await
        .unwrap();
    sqlx::query("INSERT INTO projects VALUES (1, 'core-apps', 53687091200, 10)")
        .execute(&src)
        .await
        .unwrap();
    sqlx::query("INSERT INTO members VALUES (2, 1)")
        .execute(&src)
        .await
        .unwrap();
    sqlx::query("INSERT INTO buckets VALUES (1, 1, 'tarcin-prod-assets', 'gbkt-12345', 10737418240, 'active')")
        .execute(&src)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO keys VALUES (1, 1, 'prod-rw-key', 'GKabcdef1234567890abcdef', 'rw', 'active')",
    )
    .execute(&src)
    .await
    .unwrap();
    sqlx::query("INSERT INTO audit VALUES (1, 1734860000, 'admin@tarcin.in', 'create_bucket', 'tarcin-prod-assets')")
        .execute(&src)
        .await
        .unwrap();
    src.close().await;

    let app = spawn_test_app(None, None).await;
    let report = migrate_legacy_db(&app.pool, &legacy_db_path, Some(&app.encryption_key), false)
        .await
        .unwrap();

    assert_eq!(report.users_imported, 2);
    assert_eq!(report.projects_imported, 1);
    assert_eq!(report.memberships_imported, 1);
    assert_eq!(report.buckets_imported, 1);
    assert_eq!(report.keys_imported, 1);
    assert_eq!(report.permissions_imported, 1);
    assert_eq!(report.audit_logs_imported, 1);

    // Check must_change preserved
    let (must_change, role): (i64, String) = sqlx::query_as(
        "SELECT must_change_password, role FROM users WHERE email = 'admin@tarcin.in'",
    )
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(must_change, 1);
    assert_eq!(role, "admin");

    // Check project budget/bucket_limit mapped
    let (quota_bytes, max_buckets): (i64, i64) =
        sqlx::query_as("SELECT quota_bytes, max_buckets FROM projects WHERE slug = 'core-apps'")
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!(quota_bytes, 53687091200);
    assert_eq!(max_buckets, 10);

    // Check embedded key -> bucket_key_permissions mapping ('rw' -> read=1, write=1, owner=0)
    let (can_read, can_write, can_owner): (i64, i64, i64) =
        sqlx::query_as("SELECT can_read, can_write, can_owner FROM bucket_key_permissions LIMIT 1")
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!((can_read, can_write, can_owner), (1, 1, 0));

    // Check Unix timestamp audit row converted to RFC3339
    let (created_at,): (String,) =
        sqlx::query_as("SELECT created_at FROM audit_logs WHERE action = 'create_bucket'")
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert!(created_at.starts_with("2024-12-22T"));
}
