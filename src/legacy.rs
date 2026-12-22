//! Idempotent legacy Python/Gunicorn SQLite inspector & migrator.
//!
//! Safely reads an existing portal SQLite database in **read-only** mode,
//! computes a SHA-256 fingerprint, maps common Python portal table/column
//! schemas into Tarcin Cloud's normalized schema, preserves legacy scrypt
//! password hashes (for transparent Argon2id upgrade on next login), and
//! records an auditable `legacy_migrations` entry.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use anyhow::{Context, Result};
use chrono::Utc;
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::{Column, Row, SqlitePool};
use uuid::Uuid;

use crate::crypto::{detect_hash_algo, encrypt_secret};

#[derive(Debug, Clone, Serialize)]
pub struct MigrationReport {
    pub source_path: String,
    pub source_sha256: String,
    pub tables_found: Vec<String>,
    pub users_imported: i64,
    pub projects_imported: i64,
    pub memberships_imported: i64,
    pub buckets_imported: i64,
    pub keys_imported: i64,
    pub permissions_imported: i64,
    pub audit_logs_imported: i64,
    pub dry_run: bool,
    pub warnings: Vec<String>,
}

/// Inspect a legacy SQLite DB read-only and print table names + row counts.
pub async fn inspect_legacy_db(source_path: &Path) -> Result<Vec<(String, i64, Vec<String>)>> {
    let pool = open_readonly(source_path).await?;
    let tables: Vec<(String,)> = sqlx::query_as(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )
    .fetch_all(&pool)
    .await?;

    let mut summary = Vec::new();
    for (name,) in tables {
        let count_sql = format!("SELECT COUNT(*) FROM \"{}\"", name.replace('"', "\"\""));
        let (count,): (i64,) = sqlx::query_as(&count_sql)
            .fetch_one(&pool)
            .await
            .unwrap_or((0,));
        let pragma_sql = format!("PRAGMA table_info(\"{}\")", name.replace('"', "\"\""));
        let cols: Vec<String> = sqlx::query(&pragma_sql)
            .fetch_all(&pool)
            .await
            .unwrap_or_default()
            .into_iter()
            .filter_map(|r| r.try_get::<String, _>("name").ok())
            .collect();
        summary.push((name, count, cols));
    }
    pool.close().await;
    Ok(summary)
}

async fn open_readonly(source_path: &Path) -> Result<SqlitePool> {
    let opts = SqliteConnectOptions::new()
        .filename(source_path)
        .read_only(true);
    SqlitePoolOptions::new()
        .max_connections(2)
        .connect_with(opts)
        .await
        .with_context(|| {
            format!(
                "Failed to open legacy SQLite DB read-only: {}",
                source_path.display()
            )
        })
}

fn sha256_file(path: &Path) -> Result<String> {
    let data = std::fs::read(path)
        .with_context(|| format!("Failed to read legacy DB for checksum: {}", path.display()))?;
    let mut h = Sha256::new();
    h.update(&data);
    Ok(hex::encode(h.finalize()))
}

fn get_opt_str(row: &sqlx::sqlite::SqliteRow, candidates: &[&str]) -> Option<String> {
    let col_names: HashSet<String> = row
        .columns()
        .iter()
        .map(|c| c.name().to_ascii_lowercase())
        .collect();
    for &c in candidates {
        if col_names.contains(&c.to_ascii_lowercase()) {
            if let Ok(Some(s)) = row.try_get::<Option<String>, _>(c) {
                if !s.trim().is_empty() {
                    return Some(s);
                }
            }
            if let Ok(v) = row.try_get::<i64, _>(c) {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn get_opt_i64(row: &sqlx::sqlite::SqliteRow, candidates: &[&str]) -> Option<i64> {
    let col_names: HashSet<String> = row
        .columns()
        .iter()
        .map(|c| c.name().to_ascii_lowercase())
        .collect();
    for &c in candidates {
        if col_names.contains(&c.to_ascii_lowercase()) {
            if let Ok(Some(v)) = row.try_get::<Option<i64>, _>(c) {
                return Some(v);
            }
            if let Ok(Some(b)) = row.try_get::<Option<bool>, _>(c) {
                return Some(if b { 1 } else { 0 });
            }
            if let Ok(Some(s)) = row.try_get::<Option<String>, _>(c) {
                if let Ok(v) = s.trim().parse::<i64>() {
                    return Some(v);
                }
            }
        }
    }
    None
}

fn find_table(tables: &[String], candidates: &[&str]) -> Option<String> {
    for c in candidates {
        if let Some(found) = tables.iter().find(|t| t.eq_ignore_ascii_case(c)) {
            return Some(found.clone());
        }
    }
    None
}

/// Migrate a legacy Python portal SQLite database into Tarcin Cloud.
/// Safe to re-run: deduplicates using `legacy_id` and natural unique keys (`username`, `slug`, `name`, `access_key_id`).
pub async fn migrate_legacy_db(
    target_pool: &SqlitePool,
    source_path: &Path,
    encryption_key: Option<&[u8; 32]>,
    dry_run: bool,
) -> Result<MigrationReport> {
    let source_sha256 = sha256_file(source_path)?;
    let src_pool = open_readonly(source_path).await?;
    let tables: Vec<String> = sqlx::query_as::<_, (String,)>(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )
    .fetch_all(&src_pool)
    .await?
    .into_iter()
    .map(|(n,)| n)
    .collect();

    let mut report = MigrationReport {
        source_path: source_path.display().to_string(),
        source_sha256: source_sha256.clone(),
        tables_found: tables.clone(),
        users_imported: 0,
        projects_imported: 0,
        memberships_imported: 0,
        buckets_imported: 0,
        keys_imported: 0,
        permissions_imported: 0,
        audit_logs_imported: 0,
        dry_run,
        warnings: Vec::new(),
    };

    let now = Utc::now().to_rfc3339();
    let mut user_id_map: HashMap<String, String> = HashMap::new();
    let mut project_id_map: HashMap<String, String> = HashMap::new();
    let mut bucket_id_map: HashMap<String, String> = HashMap::new();
    let mut bucket_project_map: HashMap<String, String> = HashMap::new();
    let mut key_id_map: HashMap<String, String> = HashMap::new();

    // 1. Users
    if let Some(tbl) = find_table(&tables, &["users", "user", "accounts"]) {
        let rows = sqlx::query(&format!("SELECT * FROM \"{tbl}\""))
            .fetch_all(&src_pool)
            .await?;
        for row in rows {
            let legacy_id =
                get_opt_str(&row, &["id", "user_id"]).unwrap_or_else(|| Uuid::new_v4().to_string());
            let username = get_opt_str(&row, &["username", "login", "name"])
                .or_else(|| {
                    get_opt_str(&row, &["email"])
                        .map(|e| e.split('@').next().unwrap_or("user").to_string())
                })
                .unwrap_or_else(|| format!("legacy_{legacy_id}"));
            let email =
                get_opt_str(&row, &["email"]).unwrap_or_else(|| format!("{username}@tarcin.local"));
            let full_name =
                get_opt_str(&row, &["full_name", "display_name", "name"]).unwrap_or_default();
            let password_hash =
                get_opt_str(&row, &["password_hash", "password", "pw_hash"]).unwrap_or_default();
            if password_hash.is_empty() {
                report.warnings.push(format!(
                    "User '{username}' had empty password hash; skipped."
                ));
                continue;
            }
            let algo = detect_hash_algo(&password_hash);
            let raw_role = get_opt_str(&row, &["role"]).unwrap_or_default();
            let is_admin_flag = get_opt_i64(&row, &["is_admin"]).unwrap_or(0) == 1;
            let role = if is_admin_flag
                || raw_role.eq_ignore_ascii_case("admin")
                || raw_role.eq_ignore_ascii_case("superuser")
            {
                "admin"
            } else {
                "developer"
            };
            let is_active = get_opt_i64(&row, &["is_active", "active"])
                .unwrap_or(1)
                .clamp(0, 1);
            let must_change = get_opt_i64(&row, &["must_change_password", "must_change"])
                .unwrap_or(0)
                .clamp(0, 1);
            let created_at =
                get_opt_str(&row, &["created_at", "created"]).unwrap_or_else(|| now.clone());

            let existing: Option<(String,)> = sqlx::query_as(
                "SELECT id FROM users WHERE legacy_id = ? OR LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?)",
            )
            .bind(&legacy_id)
            .bind(&username)
            .bind(&email)
            .fetch_optional(target_pool)
            .await?;

            if let Some((existing_id,)) = existing {
                user_id_map.insert(legacy_id, existing_id);
                continue;
            }

            let new_id = Uuid::new_v4().to_string();
            if !dry_run {
                sqlx::query(
                    r#"INSERT INTO users
                       (id, username, email, full_name, password_hash, password_algo, role, is_active, must_change_password, created_at, updated_at, legacy_id)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
                )
                .bind(&new_id)
                .bind(&username)
                .bind(&email)
                .bind(&full_name)
                .bind(&password_hash)
                .bind(algo)
                .bind(role)
                .bind(is_active)
                .bind(must_change)
                .bind(&created_at)
                .bind(&now)
                .bind(&legacy_id)
                .execute(target_pool)
                .await?;
            }
            user_id_map.insert(legacy_id, new_id);
            report.users_imported += 1;
        }
    }

    // 2. Projects
    if let Some(tbl) = find_table(&tables, &["projects", "project", "tenants", "workspaces"]) {
        let rows = sqlx::query(&format!("SELECT * FROM \"{tbl}\""))
            .fetch_all(&src_pool)
            .await?;
        for row in rows {
            let legacy_id = get_opt_str(&row, &["id", "project_id"])
                .unwrap_or_else(|| Uuid::new_v4().to_string());
            let name = get_opt_str(&row, &["name", "title", "slug"])
                .unwrap_or_else(|| format!("Project {legacy_id}"));
            let slug = get_opt_str(&row, &["slug", "code"]).unwrap_or_else(|| slugify(&name));
            let description = get_opt_str(&row, &["description", "notes"]).unwrap_or_default();
            let quota_bytes = get_opt_i64(
                &row,
                &["quota_bytes", "storage_quota_bytes", "max_bytes", "budget"],
            )
            .or_else(|| {
                get_opt_i64(&row, &["quota_gb", "quota_gib"]).map(|g| g * 1024 * 1024 * 1024)
            })
            .unwrap_or(10 * 1024 * 1024 * 1024);
            let max_buckets = get_opt_i64(&row, &["max_buckets", "bucket_limit"]).unwrap_or(10);
            let is_active = get_opt_i64(&row, &["is_active", "active"])
                .unwrap_or(1)
                .clamp(0, 1);
            let created_at =
                get_opt_str(&row, &["created_at", "created"]).unwrap_or_else(|| now.clone());

            let existing: Option<(String,)> = sqlx::query_as(
                "SELECT id FROM projects WHERE legacy_id = ? OR LOWER(slug) = LOWER(?)",
            )
            .bind(&legacy_id)
            .bind(&slug)
            .fetch_optional(target_pool)
            .await?;

            if let Some((existing_id,)) = existing {
                project_id_map.insert(legacy_id, existing_id);
                continue;
            }

            let new_id = Uuid::new_v4().to_string();
            if !dry_run {
                sqlx::query(
                    r#"INSERT INTO projects
                       (id, name, slug, description, quota_bytes, max_buckets, is_active, created_at, updated_at, legacy_id)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
                )
                .bind(&new_id)
                .bind(&name)
                .bind(&slug)
                .bind(&description)
                .bind(quota_bytes.max(0))
                .bind(max_buckets.max(0))
                .bind(is_active)
                .bind(&created_at)
                .bind(&now)
                .bind(&legacy_id)
                .execute(target_pool)
                .await?;
            }
            project_id_map.insert(legacy_id, new_id);
            report.projects_imported += 1;
        }
    }

    // 3. Project memberships
    if let Some(tbl) = find_table(
        &tables,
        &[
            "project_members",
            "members",
            "memberships",
            "project_users",
            "user_projects",
        ],
    ) {
        let rows = sqlx::query(&format!("SELECT * FROM \"{tbl}\""))
            .fetch_all(&src_pool)
            .await?;
        for row in rows {
            let Some(leg_proj) = get_opt_str(&row, &["project_id", "tenant_id", "workspace_id"])
            else {
                continue;
            };
            let Some(leg_user) = get_opt_str(&row, &["user_id", "account_id"]) else {
                continue;
            };
            let (Some(proj_id), Some(user_id)) =
                (project_id_map.get(&leg_proj), user_id_map.get(&leg_user))
            else {
                continue;
            };
            let raw_role = get_opt_str(&row, &["role", "permission"])
                .unwrap_or_else(|| "developer".to_string());
            let role = match raw_role.to_ascii_lowercase().as_str() {
                "owner" | "admin" => "owner",
                "viewer" | "read" | "readonly" => "viewer",
                _ => "developer",
            };
            let created_at =
                get_opt_str(&row, &["created_at", "created"]).unwrap_or_else(|| now.clone());

            if !dry_run {
                let res = sqlx::query(
                    r#"INSERT OR IGNORE INTO project_members (id, project_id, user_id, role, created_at)
                       VALUES (?, ?, ?, ?, ?)"#,
                )
                .bind(Uuid::new_v4().to_string())
                .bind(proj_id)
                .bind(user_id)
                .bind(role)
                .bind(&created_at)
                .execute(target_pool)
                .await?;
                if res.rows_affected() > 0 {
                    report.memberships_imported += 1;
                }
            } else {
                report.memberships_imported += 1;
            }
        }
    }

    // 4. Buckets
    if let Some(tbl) = find_table(&tables, &["buckets", "bucket", "s3_buckets"]) {
        let rows = sqlx::query(&format!("SELECT * FROM \"{tbl}\""))
            .fetch_all(&src_pool)
            .await?;
        for row in rows {
            let legacy_id = get_opt_str(&row, &["id", "bucket_id"])
                .unwrap_or_else(|| Uuid::new_v4().to_string());
            let Some(name) = get_opt_str(&row, &["name", "bucket_name", "global_alias", "alias"])
            else {
                continue;
            };
            let leg_proj = get_opt_str(&row, &["project_id", "tenant_id"]);
            let Some(proj_id) = leg_proj
                .as_deref()
                .and_then(|p| project_id_map.get(p))
                .cloned()
                .or_else(|| project_id_map.values().next().cloned())
            else {
                report
                    .warnings
                    .push(format!("Bucket '{name}' has no matching project; skipped."));
                continue;
            };

            let garage_bucket_id =
                get_opt_str(&row, &["garage_bucket_id", "garage_id", "remote_id"]);
            let description = get_opt_str(&row, &["description", "notes"]).unwrap_or_default();
            let quota_bytes = get_opt_i64(&row, &["quota_bytes", "max_bytes", "max_size", "quota"]);
            let max_objects = get_opt_i64(&row, &["max_objects"]);
            let cached_bytes =
                get_opt_i64(&row, &["bytes_used", "cached_bytes", "size_bytes"]).unwrap_or(0);
            let cached_objects =
                get_opt_i64(&row, &["object_count", "objects", "cached_objects"]).unwrap_or(0);
            let created_at =
                get_opt_str(&row, &["created_at", "created"]).unwrap_or_else(|| now.clone());

            let existing: Option<(String,)> = sqlx::query_as(
                "SELECT id FROM buckets WHERE legacy_id = ? OR LOWER(name) = LOWER(?)",
            )
            .bind(&legacy_id)
            .bind(&name)
            .fetch_optional(target_pool)
            .await?;

            if let Some((existing_id,)) = existing {
                bucket_id_map.insert(legacy_id.clone(), existing_id);
                bucket_project_map.insert(legacy_id, proj_id);
                continue;
            }

            let new_id = Uuid::new_v4().to_string();
            let sync_status = if garage_bucket_id.is_some() {
                "pending"
            } else {
                "drift"
            };
            if !dry_run {
                sqlx::query(
                    r#"INSERT INTO buckets
                       (id, project_id, name, garage_bucket_id, description, region, quota_bytes, max_objects, cached_bytes, cached_objects, sync_status, created_at, updated_at, legacy_id)
                       VALUES (?, ?, ?, ?, ?, 'garage', ?, ?, ?, ?, ?, ?, ?, ?)"#,
                )
                .bind(&new_id)
                .bind(&proj_id)
                .bind(&name)
                .bind(garage_bucket_id)
                .bind(&description)
                .bind(quota_bytes)
                .bind(max_objects)
                .bind(cached_bytes.max(0))
                .bind(cached_objects.max(0))
                .bind(sync_status)
                .bind(&created_at)
                .bind(&now)
                .bind(&legacy_id)
                .execute(target_pool)
                .await?;
            }
            bucket_id_map.insert(legacy_id.clone(), new_id);
            bucket_project_map.insert(legacy_id, proj_id);
            report.buckets_imported += 1;
        }
    }

    // 5. Access keys
    if let Some(tbl) = find_table(
        &tables,
        &["access_keys", "keys", "s3_keys", "credentials", "api_keys"],
    ) {
        let rows = sqlx::query(&format!("SELECT * FROM \"{tbl}\""))
            .fetch_all(&src_pool)
            .await?;
        for row in rows {
            let legacy_id =
                get_opt_str(&row, &["id", "key_id"]).unwrap_or_else(|| Uuid::new_v4().to_string());
            let Some(access_key_id) = get_opt_str(
                &row,
                &["access_key_id", "garage_id", "garage_key_id", "key_id"],
            ) else {
                continue;
            };
            let leg_bucket = get_opt_str(&row, &["bucket_id"]);
            let leg_proj = get_opt_str(&row, &["project_id", "tenant_id"]);
            let Some(proj_id) = leg_proj
                .as_deref()
                .and_then(|p| project_id_map.get(p))
                .or_else(|| {
                    leg_bucket
                        .as_deref()
                        .and_then(|b| bucket_project_map.get(b))
                })
                .cloned()
                .or_else(|| project_id_map.values().next().cloned())
            else {
                report.warnings.push(format!(
                    "Key '{access_key_id}' has no matching project; skipped."
                ));
                continue;
            };

            let name = get_opt_str(&row, &["name", "label", "description"])
                .unwrap_or_else(|| access_key_id.clone());
            let secret_plain = get_opt_str(&row, &["secret_access_key", "secret_key", "secret"]);
            let (ct, nonce, last4) = match (secret_plain, encryption_key) {
                (Some(ref sec), Some(enc_key)) => {
                    let (c, n) = encrypt_secret(enc_key, sec)?;
                    let l4: String = sec
                        .chars()
                        .rev()
                        .take(4)
                        .collect::<Vec<_>>()
                        .into_iter()
                        .rev()
                        .collect();
                    (Some(c), Some(n), l4)
                }
                (Some(ref sec), None) => {
                    report.warnings.push(format!(
                        "TARCIN_ENCRYPTION_KEY not set; secret for key '{access_key_id}' was not stored."
                    ));
                    let l4: String = sec
                        .chars()
                        .rev()
                        .take(4)
                        .collect::<Vec<_>>()
                        .into_iter()
                        .rev()
                        .collect();
                    (None, None, l4)
                }
                (None, _) => (None, None, String::new()),
            };
            let raw_status = get_opt_str(&row, &["status"]).unwrap_or_default();
            let is_revoked = get_opt_i64(&row, &["revoked", "is_revoked"]).unwrap_or(0) == 1;
            let status = if is_revoked || raw_status.eq_ignore_ascii_case("revoked") {
                "revoked"
            } else if raw_status.eq_ignore_ascii_case("rotated") {
                "rotated"
            } else if raw_status.eq_ignore_ascii_case("expired") {
                "expired"
            } else {
                "active"
            };
            let expires_at = get_opt_str(&row, &["expires_at", "expiration"]);
            let created_at =
                get_opt_str(&row, &["created_at", "created"]).unwrap_or_else(|| now.clone());

            let existing: Option<(String,)> = sqlx::query_as(
                "SELECT id FROM access_keys WHERE legacy_id = ? OR access_key_id = ?",
            )
            .bind(&legacy_id)
            .bind(&access_key_id)
            .fetch_optional(target_pool)
            .await?;

            if let Some((existing_id,)) = existing {
                key_id_map.insert(legacy_id, existing_id);
                continue;
            }

            let new_id = Uuid::new_v4().to_string();
            if !dry_run {
                sqlx::query(
                    r#"INSERT INTO access_keys
                       (id, project_id, name, access_key_id, secret_key_ciphertext, secret_key_nonce, secret_key_last4, status, expires_at, created_at, updated_at, legacy_id)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
                )
                .bind(&new_id)
                .bind(&proj_id)
                .bind(&name)
                .bind(&access_key_id)
                .bind(ct)
                .bind(nonce)
                .bind(&last4)
                .bind(status)
                .bind(expires_at)
                .bind(&created_at)
                .bind(&now)
                .bind(&legacy_id)
                .execute(target_pool)
                .await?;
            }
            key_id_map.insert(legacy_id, new_id.clone());
            report.keys_imported += 1;

            // Legacy schema (`keys(id, bucket_id, name, garage_id, access, status)`) embeds the bucket link directly
            if let Some(ref lb) = leg_bucket {
                if let Some(mapped_bucket_id) = bucket_id_map.get(lb) {
                    let access_raw = get_opt_str(&row, &["access", "permission", "scope"])
                        .unwrap_or_else(|| "read".to_string())
                        .to_ascii_lowercase();
                    let can_owner =
                        i64::from(access_raw.contains("owner") || access_raw.contains("admin"));
                    let can_write = i64::from(
                        can_owner == 1
                            || access_raw.contains("write")
                            || access_raw.contains("rw")
                            || access_raw.contains("readwrite")
                            || access_raw.contains("full"),
                    );
                    let can_read = i64::from(
                        can_write == 1
                            || can_owner == 1
                            || access_raw.contains("read")
                            || access_raw.contains("ro"),
                    );
                    if !dry_run {
                        let res = sqlx::query(
                            r#"INSERT OR IGNORE INTO bucket_key_permissions
                               (id, bucket_id, access_key_row_id, can_read, can_write, can_owner, created_at)
                               VALUES (?, ?, ?, ?, ?, ?, ?)"#,
                        )
                        .bind(Uuid::new_v4().to_string())
                        .bind(mapped_bucket_id)
                        .bind(&new_id)
                        .bind(can_read)
                        .bind(can_write)
                        .bind(can_owner)
                        .bind(&now)
                        .execute(target_pool)
                        .await?;
                        if res.rows_affected() > 0 {
                            report.permissions_imported += 1;
                        }
                    } else {
                        report.permissions_imported += 1;
                    }
                }
            }
        }
    }

    // 6. Bucket-Key permissions
    if let Some(tbl) = find_table(
        &tables,
        &[
            "bucket_key_permissions",
            "bucket_keys",
            "key_permissions",
            "bucket_permissions",
        ],
    ) {
        let rows = sqlx::query(&format!("SELECT * FROM \"{tbl}\""))
            .fetch_all(&src_pool)
            .await?;
        for row in rows {
            let Some(leg_bucket) = get_opt_str(&row, &["bucket_id"]) else {
                continue;
            };
            let Some(leg_key) =
                get_opt_str(&row, &["access_key_row_id", "key_id", "access_key_id"])
            else {
                continue;
            };
            let (Some(b_id), Some(k_id)) =
                (bucket_id_map.get(&leg_bucket), key_id_map.get(&leg_key))
            else {
                continue;
            };
            let can_read = get_opt_i64(&row, &["can_read", "read"])
                .unwrap_or(1)
                .clamp(0, 1);
            let can_write = get_opt_i64(&row, &["can_write", "write"])
                .unwrap_or(0)
                .clamp(0, 1);
            let can_owner = get_opt_i64(&row, &["can_owner", "owner"])
                .unwrap_or(0)
                .clamp(0, 1);
            if !dry_run {
                let res = sqlx::query(
                    r#"INSERT OR IGNORE INTO bucket_key_permissions
                       (id, bucket_id, access_key_row_id, can_read, can_write, can_owner, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?)"#,
                )
                .bind(Uuid::new_v4().to_string())
                .bind(b_id)
                .bind(k_id)
                .bind(can_read)
                .bind(can_write)
                .bind(can_owner)
                .bind(&now)
                .execute(target_pool)
                .await?;
                if res.rows_affected() > 0 {
                    report.permissions_imported += 1;
                }
            } else {
                report.permissions_imported += 1;
            }
        }
    }

    // 7. Audit logs
    if let Some(tbl) = find_table(
        &tables,
        &[
            "audit_logs",
            "audit_log",
            "audit",
            "events",
            "activity_logs",
        ],
    ) {
        let rows = sqlx::query(&format!("SELECT * FROM \"{tbl}\""))
            .fetch_all(&src_pool)
            .await?;
        for row in rows {
            let legacy_id = get_opt_str(&row, &["id", "event_id"])
                .unwrap_or_else(|| Uuid::new_v4().to_string());
            let actor_username = get_opt_str(&row, &["actor_username", "username", "actor"])
                .unwrap_or_else(|| "legacy".to_string());
            let action = get_opt_str(&row, &["action", "event", "event_type"])
                .unwrap_or_else(|| "legacy.event".to_string());
            let target_type =
                get_opt_str(&row, &["target_type", "resource_type"]).unwrap_or_default();
            let target_id = get_opt_str(&row, &["target_id", "resource_id"]).unwrap_or_default();
            let target_name =
                get_opt_str(&row, &["target_name", "resource_name", "target"]).unwrap_or_default();
            let status_raw =
                get_opt_str(&row, &["status", "result"]).unwrap_or_else(|| "success".to_string());
            let status = match status_raw.to_ascii_lowercase().as_str() {
                "failure" | "failed" | "error" => "failure",
                "denied" | "forbidden" => "denied",
                _ => "success",
            };
            let ip = get_opt_str(&row, &["ip_address", "ip"]).unwrap_or_default();
            let details_raw = get_opt_str(&row, &["details_json", "details", "metadata"])
                .unwrap_or_else(|| "{}".to_string());
            let safe_details = serde_json::from_str::<serde_json::Value>(&details_raw)
                .map(|v| crate::audit::redact_json(&v).to_string())
                .unwrap_or_else(|_| serde_json::json!({ "legacy_note": details_raw }).to_string());
            let created_at = get_opt_i64(&row, &["ts", "unix_ts"])
                .and_then(|epoch| chrono::DateTime::from_timestamp(epoch, 0))
                .map(|dt| dt.to_rfc3339())
                .or_else(|| get_opt_str(&row, &["created_at", "timestamp", "created", "ts"]))
                .unwrap_or_else(|| now.clone());
            let proj_id =
                get_opt_str(&row, &["project_id"]).and_then(|p| project_id_map.get(&p).cloned());

            if !dry_run {
                let res = sqlx::query(
                    r#"INSERT OR IGNORE INTO audit_logs
                       (id, actor_username, project_id, action, target_type, target_id, target_name, status, ip_address, details_json, created_at, legacy_id)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
                )
                .bind(Uuid::new_v4().to_string())
                .bind(&actor_username)
                .bind(proj_id)
                .bind(&action)
                .bind(&target_type)
                .bind(&target_id)
                .bind(&target_name)
                .bind(status)
                .bind(&ip)
                .bind(&safe_details)
                .bind(&created_at)
                .bind(&legacy_id)
                .execute(target_pool)
                .await?;
                if res.rows_affected() > 0 {
                    report.audit_logs_imported += 1;
                }
            } else {
                report.audit_logs_imported += 1;
            }
        }
    }

    if !dry_run {
        sqlx::query(
            r#"INSERT INTO legacy_migrations
               (id, source_path, source_sha256, users_imported, projects_imported, memberships_imported, buckets_imported, keys_imported, permissions_imported, audit_logs_imported, notes, migrated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
        )
        .bind(Uuid::new_v4().to_string())
        .bind(&report.source_path)
        .bind(&report.source_sha256)
        .bind(report.users_imported)
        .bind(report.projects_imported)
        .bind(report.memberships_imported)
        .bind(report.buckets_imported)
        .bind(report.keys_imported)
        .bind(report.permissions_imported)
        .bind(report.audit_logs_imported)
        .bind(report.warnings.join("; "))
        .bind(&now)
        .execute(target_pool)
        .await?;
    }

    src_pool.close().await;
    Ok(report)
}

fn slugify(input: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for c in input.to_ascii_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.len() < 2 {
        format!("proj-{}", &Uuid::new_v4().to_string()[..6])
    } else {
        trimmed.chars().take(48).collect()
    }
}
