use axum::extract::{Form, Path, Query, State};
use axum::http::HeaderMap;
use axum::response::{Redirect, Response};
use axum_extra::extract::cookie::CookieJar;
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::audit::{self, AuditEntry};
use crate::auth::{require_auth, require_project_role, verify_csrf, AuthUser};
use crate::crypto::{encrypt_secret, generate_token};
use crate::error::AppError;
use crate::handlers::buckets::fetch_accessible_buckets;
use crate::handlers::projects::fetch_accessible_projects;
use crate::models::{AccessKeyRow, AccessKeyView, Bucket, ProjectRole};
use crate::templates::{
    render_template, CredentialsTablePartial, CredentialsTemplate, KeyRowView,
    KeySecretModalTemplate, NavContext,
};
use crate::validation::validate_display_name;
use crate::AppState;

#[derive(Deserialize)]
pub struct SearchQuery {
    pub q: Option<String>,
}

#[derive(Deserialize)]
pub struct CreateCredentialForm {
    pub project_id: String,
    pub name: String,
    pub expires_days: Option<String>,
    pub bucket_id: Option<String>,
    pub perm_read: Option<String>,
    pub perm_write: Option<String>,
    pub _csrf: Option<String>,
}

#[derive(Deserialize)]
pub struct GrantPermForm {
    pub bucket_id: String,
    pub perm_read: Option<String>,
    pub perm_write: Option<String>,
    pub perm_owner: Option<String>,
    pub _csrf: Option<String>,
}

#[derive(Deserialize)]
pub struct CsrfOnlyForm {
    pub _csrf: Option<String>,
}

async fn fetch_accessible_keys(
    state: &AppState,
    auth: &AuthUser,
    search: &str,
) -> Result<Vec<KeyRowView>, AppError> {
    let pattern = format!("%{}%", search.trim().to_ascii_lowercase());
    let rows: Vec<AccessKeyView> = if auth.is_admin() {
        if search.trim().is_empty() {
            sqlx::query_as(
                r#"SELECT ak.id, ak.project_id, p.name AS project_name, ak.name, ak.access_key_id,
                          ak.secret_key_last4,
                          CASE WHEN ak.secret_key_ciphertext IS NOT NULL THEN 1 ELSE 0 END AS has_encrypted_secret,
                          ak.status, ak.expires_at, ak.last_used_at, ak.revoked_at,
                          (SELECT COUNT(*) FROM bucket_key_permissions bkp WHERE bkp.access_key_row_id = ak.id) AS bucket_count,
                          COALESCE((SELECT GROUP_CONCAT(b.name, ', ')
                                    FROM bucket_key_permissions bkp
                                    INNER JOIN buckets b ON b.id = bkp.bucket_id
                                    WHERE bkp.access_key_row_id = ak.id), '') AS bucket_names,
                          ak.created_at
                   FROM access_keys ak
                   INNER JOIN projects p ON p.id = ak.project_id
                   ORDER BY ak.created_at DESC"#,
            )
            .fetch_all(&state.pool)
            .await?
        } else {
            sqlx::query_as(
                r#"SELECT ak.id, ak.project_id, p.name AS project_name, ak.name, ak.access_key_id,
                          ak.secret_key_last4,
                          CASE WHEN ak.secret_key_ciphertext IS NOT NULL THEN 1 ELSE 0 END AS has_encrypted_secret,
                          ak.status, ak.expires_at, ak.last_used_at, ak.revoked_at,
                          (SELECT COUNT(*) FROM bucket_key_permissions bkp WHERE bkp.access_key_row_id = ak.id) AS bucket_count,
                          COALESCE((SELECT GROUP_CONCAT(b.name, ', ')
                                    FROM bucket_key_permissions bkp
                                    INNER JOIN buckets b ON b.id = bkp.bucket_id
                                    WHERE bkp.access_key_row_id = ak.id), '') AS bucket_names,
                          ak.created_at
                   FROM access_keys ak
                   INNER JOIN projects p ON p.id = ak.project_id
                   WHERE LOWER(ak.name) LIKE ? OR LOWER(ak.access_key_id) LIKE ? OR LOWER(p.name) LIKE ?
                   ORDER BY ak.created_at DESC"#,
            )
            .bind(&pattern)
            .bind(&pattern)
            .bind(&pattern)
            .fetch_all(&state.pool)
            .await?
        }
    } else if search.trim().is_empty() {
        sqlx::query_as(
            r#"SELECT ak.id, ak.project_id, p.name AS project_name, ak.name, ak.access_key_id,
                      ak.secret_key_last4,
                      CASE WHEN ak.secret_key_ciphertext IS NOT NULL THEN 1 ELSE 0 END AS has_encrypted_secret,
                      ak.status, ak.expires_at, ak.last_used_at, ak.revoked_at,
                      (SELECT COUNT(*) FROM bucket_key_permissions bkp WHERE bkp.access_key_row_id = ak.id) AS bucket_count,
                      COALESCE((SELECT GROUP_CONCAT(b.name, ', ')
                                FROM bucket_key_permissions bkp
                                INNER JOIN buckets b ON b.id = bkp.bucket_id
                                WHERE bkp.access_key_row_id = ak.id), '') AS bucket_names,
                      ak.created_at
               FROM access_keys ak
               INNER JOIN projects p ON p.id = ak.project_id
               INNER JOIN project_members pm ON pm.project_id = p.id AND pm.user_id = ?
               ORDER BY ak.created_at DESC"#,
        )
        .bind(&auth.user.id)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query_as(
            r#"SELECT ak.id, ak.project_id, p.name AS project_name, ak.name, ak.access_key_id,
                      ak.secret_key_last4,
                      CASE WHEN ak.secret_key_ciphertext IS NOT NULL THEN 1 ELSE 0 END AS has_encrypted_secret,
                      ak.status, ak.expires_at, ak.last_used_at, ak.revoked_at,
                      (SELECT COUNT(*) FROM bucket_key_permissions bkp WHERE bkp.access_key_row_id = ak.id) AS bucket_count,
                      COALESCE((SELECT GROUP_CONCAT(b.name, ', ')
                                FROM bucket_key_permissions bkp
                                INNER JOIN buckets b ON b.id = bkp.bucket_id
                                WHERE bkp.access_key_row_id = ak.id), '') AS bucket_names,
                      ak.created_at
               FROM access_keys ak
               INNER JOIN projects p ON p.id = ak.project_id
               INNER JOIN project_members pm ON pm.project_id = p.id AND pm.user_id = ?
               WHERE LOWER(ak.name) LIKE ? OR LOWER(ak.access_key_id) LIKE ? OR LOWER(p.name) LIKE ?
               ORDER BY ak.created_at DESC"#,
        )
        .bind(&auth.user.id)
        .bind(&pattern)
        .bind(&pattern)
        .bind(&pattern)
        .fetch_all(&state.pool)
        .await?
    };

    Ok(rows.into_iter().map(KeyRowView::from).collect())
}

pub async fn list_credentials(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Query(q): Query<SearchQuery>,
) -> Response {
    let auth = match require_auth(&state.pool, &state.config, &jar, &headers, connect_info).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let search = q.q.unwrap_or_default();
    let keys = match fetch_accessible_keys(&state, &auth, &search).await {
        Ok(k) => k,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    let projects = fetch_accessible_projects(&state, &auth, "")
        .await
        .unwrap_or_default();
    let buckets = fetch_accessible_buckets(&state, &auth, "")
        .await
        .unwrap_or_default();
    let nav = NavContext::from_auth(
        &auth,
        "credentials",
        &state.config.s3.public_endpoint,
        &state.config.s3.region,
    );
    let tpl = CredentialsTemplate {
        nav,
        keys,
        projects,
        buckets,
        search,
    };
    render_template(&tpl).unwrap_or_else(|e| e.to_response_for_headers(&headers))
}

pub async fn credentials_table(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Query(q): Query<SearchQuery>,
) -> Response {
    let auth = match require_auth(&state.pool, &state.config, &jar, &headers, connect_info).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let keys = match fetch_accessible_keys(&state, &auth, q.q.as_deref().unwrap_or("")).await {
        Ok(k) => k,
        Err(e) => return e.to_response_for_headers(&headers),
    };
    let tpl = CredentialsTablePartial {
        csrf_token: auth.csrf_token,
        keys,
    };
    render_template(&tpl).unwrap_or_else(|e| e.to_response_for_headers(&headers))
}

pub async fn create_credential(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Form(form): Form<CreateCredentialForm>,
) -> Response {
    let auth = match require_auth(&state.pool, &state.config, &jar, &headers, connect_info).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Err(e) = verify_csrf(&auth, &headers, form._csrf.as_deref()) {
        return e.to_response_for_headers(&headers);
    }
    if let Err(e) =
        require_project_role(&state.pool, &auth, &form.project_id, ProjectRole::Developer).await
    {
        return e.to_response_for_headers(&headers);
    }
    let name = match validate_display_name(&form.name, "Credential name", 80) {
        Ok(v) => v,
        Err(e) => return e.to_response_for_headers(&headers),
    };

    let expires_at = form
        .expires_days
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "0")
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|&d| (1..=3650).contains(&d))
        .map(|d| (Utc::now() + Duration::days(d)).to_rfc3339());

    // Provision key in Garage if configured; otherwise generate clearly scoped local placeholder for offline tests.
    let (access_key_id, secret_access_key) = if state.garage.is_configured() {
        match state
            .garage
            .create_key(&name, expires_at.clone(), expires_at.is_none())
            .await
        {
            Ok(resp) => {
                let sec = resp.secret_access_key.unwrap_or_default();
                if sec.is_empty() {
                    return AppError::GarageUnavailable(
                        "Storage backend did not return a secret key for the newly created credential."
                            .to_string(),
                    )
                    .to_response_for_headers(&headers);
                }
                (resp.access_key_id, sec)
            }
            Err(e) => return e.to_response_for_headers(&headers),
        }
    } else {
        let ak = format!(
            "GK{}",
            hex::encode(generate_token().as_bytes())[..24].to_ascii_lowercase()
        );
        let sk = hex::encode(generate_token().as_bytes());
        (ak, sk)
    };

    let (ct, nonce) = match &state.config.secrets.encryption_key {
        Some(enc_key) => match encrypt_secret(enc_key, &secret_access_key) {
            Ok((c, n)) => (Some(c), Some(n)),
            Err(e) => return AppError::Internal(e).to_response_for_headers(&headers),
        },
        None => (None, None),
    };
    let last4: String = secret_access_key
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();

    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    if let Err(e) = sqlx::query(
        r#"INSERT INTO access_keys
           (id, project_id, name, access_key_id, secret_key_ciphertext, secret_key_nonce, secret_key_last4, status, expires_at, created_by, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)"#,
    )
    .bind(&id)
    .bind(&form.project_id)
    .bind(&name)
    .bind(&access_key_id)
    .bind(&ct)
    .bind(&nonce)
    .bind(&last4)
    .bind(&expires_at)
    .bind(&auth.user.id)
    .bind(&now)
    .bind(&now)
    .execute(&state.pool)
    .await
    {
        return AppError::Database(e).to_response_for_headers(&headers);
    }

    // Optional initial scoped bucket permission
    if let Some(ref b_id) = form
        .bucket_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let bucket: Option<Bucket> =
            sqlx::query_as("SELECT * FROM buckets WHERE id = ? AND project_id = ?")
                .bind(b_id)
                .bind(&form.project_id)
                .fetch_optional(&state.pool)
                .await
                .ok()
                .flatten();
        if let Some(bucket) = bucket {
            let can_read = form.perm_read.is_some();
            let can_write = form.perm_write.is_some();
            if can_read || can_write {
                if state.garage.is_configured() {
                    if let Some(ref gid) = bucket.garage_bucket_id {
                        let _ = state
                            .garage
                            .allow_bucket_key(gid, &access_key_id, can_read, can_write, false)
                            .await;
                    }
                }
                let _ = sqlx::query(
                    r#"INSERT OR REPLACE INTO bucket_key_permissions
                       (id, bucket_id, access_key_row_id, can_read, can_write, can_owner, created_at)
                       VALUES (?, ?, ?, ?, ?, 0, ?)"#,
                )
                .bind(Uuid::new_v4().to_string())
                .bind(&bucket.id)
                .bind(&id)
                .bind(if can_read { 1 } else { 0 })
                .bind(if can_write { 1 } else { 0 })
                .bind(&now)
                .execute(&state.pool)
                .await;
            }
        }
    }

    audit::record(
        &state.pool,
        AuditEntry {
            actor_user_id: Some(&auth.user.id),
            actor_username: &auth.user.username,
            project_id: Some(&form.project_id),
            action: "credential.created",
            target_type: "access_key",
            target_id: &id,
            target_name: &access_key_id,
            status: "success",
            ip_address: &auth.ip_address,
            user_agent: &auth.user_agent,
            // NEVER log secret_access_key!
            details: json!({ "name": name, "expires_at": expires_at, "secret_last4": last4 }),
        },
    )
    .await;

    let tpl = KeySecretModalTemplate {
        title: "S3 Credential Created".to_string(),
        key_name: name,
        access_key_id,
        secret_access_key,
        endpoint: state.config.s3.public_endpoint.clone(),
        region: state.config.s3.region.clone(),
        note: "Copy the secret access key now. For security, it will not be shown again in the console or stored in browser storage.".to_string(),
    };
    render_template(&tpl).unwrap_or_else(|e| e.to_response_for_headers(&headers))
}

pub async fn rotate_credential(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Path(id): Path<String>,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let auth = match require_auth(&state.pool, &state.config, &jar, &headers, connect_info).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Err(e) = verify_csrf(&auth, &headers, form._csrf.as_deref()) {
        return e.to_response_for_headers(&headers);
    }
    let old: Option<AccessKeyRow> = sqlx::query_as("SELECT * FROM access_keys WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten();
    let Some(old) = old else {
        return AppError::NotFound("Access key not found.".to_string())
            .to_response_for_headers(&headers);
    };
    if let Err(e) =
        require_project_role(&state.pool, &auth, &old.project_id, ProjectRole::Developer).await
    {
        return e.to_response_for_headers(&headers);
    }

    let new_name = format!("{} (rotated)", old.name.trim_end_matches(" (rotated)"));
    let (new_ak, new_sk) = if state.garage.is_configured() {
        match state
            .garage
            .create_key(&new_name, old.expires_at.clone(), old.expires_at.is_none())
            .await
        {
            Ok(resp) => (
                resp.access_key_id,
                resp.secret_access_key.unwrap_or_default(),
            ),
            Err(e) => return e.to_response_for_headers(&headers),
        }
    } else {
        let ak = format!(
            "GK{}",
            hex::encode(generate_token().as_bytes())[..24].to_ascii_lowercase()
        );
        let sk = hex::encode(generate_token().as_bytes());
        (ak, sk)
    };

    let (ct, nonce) = match &state.config.secrets.encryption_key {
        Some(enc_key) => encrypt_secret(enc_key, &new_sk)
            .map(|(c, n)| (Some(c), Some(n)))
            .unwrap_or((None, None)),
        None => (None, None),
    };
    let last4: String = new_sk
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();

    let new_id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    if let Err(e) = sqlx::query(
        r#"INSERT INTO access_keys
           (id, project_id, name, access_key_id, secret_key_ciphertext, secret_key_nonce, secret_key_last4, status, expires_at, rotated_from_id, created_by, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?)"#,
    )
    .bind(&new_id)
    .bind(&old.project_id)
    .bind(&new_name)
    .bind(&new_ak)
    .bind(&ct)
    .bind(&nonce)
    .bind(&last4)
    .bind(&old.expires_at)
    .bind(&old.id)
    .bind(&auth.user.id)
    .bind(&now)
    .bind(&now)
    .execute(&state.pool)
    .await
    {
        return AppError::Database(e).to_response_for_headers(&headers);
    }

    // Clone all bucket permissions onto the new key so rotation is zero-downtime
    let old_perms: Vec<(String, i64, i64, i64)> = sqlx::query_as(
        "SELECT bucket_id, can_read, can_write, can_owner FROM bucket_key_permissions WHERE access_key_row_id = ?",
    )
    .bind(&old.id)
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    for (bucket_id, r, w, o) in old_perms {
        let bucket: Option<Bucket> = sqlx::query_as("SELECT * FROM buckets WHERE id = ?")
            .bind(&bucket_id)
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten();
        if let Some(bucket) = bucket {
            if state.garage.is_configured() {
                if let Some(ref gid) = bucket.garage_bucket_id {
                    let _ = state
                        .garage
                        .allow_bucket_key(gid, &new_ak, r == 1, w == 1, o == 1)
                        .await;
                }
            }
            let _ = sqlx::query(
                r#"INSERT OR REPLACE INTO bucket_key_permissions
                   (id, bucket_id, access_key_row_id, can_read, can_write, can_owner, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)"#,
            )
            .bind(Uuid::new_v4().to_string())
            .bind(&bucket_id)
            .bind(&new_id)
            .bind(r)
            .bind(w)
            .bind(o)
            .bind(&now)
            .execute(&state.pool)
            .await;
        }
    }

    let _ = sqlx::query("UPDATE access_keys SET status = 'rotated', updated_at = ? WHERE id = ?")
        .bind(&now)
        .bind(&old.id)
        .execute(&state.pool)
        .await;

    audit::record(
        &state.pool,
        AuditEntry {
            actor_user_id: Some(&auth.user.id),
            actor_username: &auth.user.username,
            project_id: Some(&old.project_id),
            action: "credential.rotated",
            target_type: "access_key",
            target_id: &new_id,
            target_name: &new_ak,
            status: "success",
            ip_address: &auth.ip_address,
            user_agent: &auth.user_agent,
            details: json!({ "rotated_from": old.access_key_id, "new_last4": last4 }),
        },
    )
    .await;

    let tpl = KeySecretModalTemplate {
        title: "Credential Rotated (Zero-Downtime)".to_string(),
        key_name: new_name,
        access_key_id: new_ak,
        secret_access_key: new_sk,
        endpoint: state.config.s3.public_endpoint.clone(),
        region: state.config.s3.region.clone(),
        note: "Bucket permissions have been copied to this new key. Update your services, then revoke the previous key.".to_string(),
    };
    render_template(&tpl).unwrap_or_else(|e| e.to_response_for_headers(&headers))
}

pub async fn revoke_credential(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Path(id): Path<String>,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let auth = match require_auth(&state.pool, &state.config, &jar, &headers, connect_info).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Err(e) = verify_csrf(&auth, &headers, form._csrf.as_deref()) {
        return e.to_response_for_headers(&headers);
    }
    let key: Option<AccessKeyRow> = sqlx::query_as("SELECT * FROM access_keys WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten();
    let Some(key) = key else {
        return AppError::NotFound("Access key not found.".to_string())
            .to_response_for_headers(&headers);
    };
    if let Err(e) =
        require_project_role(&state.pool, &auth, &key.project_id, ProjectRole::Developer).await
    {
        return e.to_response_for_headers(&headers);
    }

    if state.garage.is_configured() {
        let _ = state.garage.delete_key(&key.access_key_id).await;
    }

    let now = Utc::now().to_rfc3339();
    let _ = sqlx::query(
        r#"UPDATE access_keys
           SET status = 'revoked', secret_key_ciphertext = NULL, secret_key_nonce = NULL,
               revoked_at = ?, updated_at = ?
           WHERE id = ?"#,
    )
    .bind(&now)
    .bind(&now)
    .bind(&id)
    .execute(&state.pool)
    .await;

    audit::record(
        &state.pool,
        AuditEntry {
            actor_user_id: Some(&auth.user.id),
            actor_username: &auth.user.username,
            project_id: Some(&key.project_id),
            action: "credential.revoked",
            target_type: "access_key",
            target_id: &id,
            target_name: &key.access_key_id,
            status: "success",
            ip_address: &auth.ip_address,
            user_agent: &auth.user_agent,
            details: json!({ "encrypted_secret_wiped": true }),
        },
    )
    .await;

    let keys = fetch_accessible_keys(&state, &auth, "")
        .await
        .unwrap_or_default();
    let tpl = CredentialsTablePartial {
        csrf_token: auth.csrf_token,
        keys,
    };
    render_template(&tpl).unwrap_or_else(|e| e.to_response_for_headers(&headers))
}

pub async fn grant_bucket_permission(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Path(key_row_id): Path<String>,
    Form(form): Form<GrantPermForm>,
) -> Response {
    let auth = match require_auth(&state.pool, &state.config, &jar, &headers, connect_info).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Err(e) = verify_csrf(&auth, &headers, form._csrf.as_deref()) {
        return e.to_response_for_headers(&headers);
    }
    let key: Option<AccessKeyRow> = sqlx::query_as("SELECT * FROM access_keys WHERE id = ?")
        .bind(&key_row_id)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten();
    let Some(key) = key else {
        return AppError::NotFound("Access key not found.".to_string())
            .to_response_for_headers(&headers);
    };
    let bucket: Option<Bucket> =
        sqlx::query_as("SELECT * FROM buckets WHERE id = ? AND project_id = ?")
            .bind(&form.bucket_id)
            .bind(&key.project_id)
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten();
    let Some(bucket) = bucket else {
        return AppError::Forbidden(
            "Bucket must belong to the same project as the access key.".to_string(),
        )
        .to_response_for_headers(&headers);
    };
    if let Err(e) =
        require_project_role(&state.pool, &auth, &bucket.project_id, ProjectRole::Owner).await
    {
        return e.to_response_for_headers(&headers);
    }

    let can_read = form.perm_read.is_some();
    let can_write = form.perm_write.is_some();
    let can_owner = form.perm_owner.is_some();

    if state.garage.is_configured() {
        if let Some(ref gid) = bucket.garage_bucket_id {
            if can_read || can_write || can_owner {
                if let Err(e) = state
                    .garage
                    .allow_bucket_key(gid, &key.access_key_id, can_read, can_write, can_owner)
                    .await
                {
                    return e.to_response_for_headers(&headers);
                }
            }
            if !can_read || !can_write || !can_owner {
                let _ = state
                    .garage
                    .deny_bucket_key(gid, &key.access_key_id, !can_read, !can_write, !can_owner)
                    .await;
            }
        }
    }

    let _ = sqlx::query(
        r#"INSERT INTO bucket_key_permissions
           (id, bucket_id, access_key_row_id, can_read, can_write, can_owner, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(bucket_id, access_key_row_id)
           DO UPDATE SET can_read = excluded.can_read, can_write = excluded.can_write, can_owner = excluded.can_owner"#,
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&bucket.id)
    .bind(&key.id)
    .bind(if can_read { 1 } else { 0 })
    .bind(if can_write { 1 } else { 0 })
    .bind(if can_owner { 1 } else { 0 })
    .bind(Utc::now().to_rfc3339())
    .execute(&state.pool)
    .await;

    audit::record(
        &state.pool,
        AuditEntry {
            actor_user_id: Some(&auth.user.id),
            actor_username: &auth.user.username,
            project_id: Some(&bucket.project_id),
            action: "credential.permission_updated",
            target_type: "bucket",
            target_id: &bucket.id,
            target_name: &bucket.name,
            status: "success",
            ip_address: &auth.ip_address,
            user_agent: &auth.user_agent,
            details: json!({
                "access_key_id": key.access_key_id,
                "read": can_read,
                "write": can_write,
                "owner": can_owner
            }),
        },
    )
    .await;

    axum::response::IntoResponse::into_response(Redirect::to(&format!("/buckets/{}", bucket.id)))
}

pub async fn revoke_bucket_permission(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
    Path((key_row_id, perm_id)): Path<(String, String)>,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let auth = match require_auth(&state.pool, &state.config, &jar, &headers, connect_info).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Err(e) = verify_csrf(&auth, &headers, form._csrf.as_deref()) {
        return e.to_response_for_headers(&headers);
    }
    let row: Option<(String, String, Option<String>, String)> = sqlx::query_as(
        r#"SELECT b.id, b.project_id, b.garage_bucket_id, ak.access_key_id
           FROM bucket_key_permissions bkp
           INNER JOIN buckets b ON b.id = bkp.bucket_id
           INNER JOIN access_keys ak ON ak.id = bkp.access_key_row_id
           WHERE bkp.id = ? AND bkp.access_key_row_id = ?"#,
    )
    .bind(&perm_id)
    .bind(&key_row_id)
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten();

    let Some((bucket_id, project_id, garage_bucket_id, access_key_id)) = row else {
        return AppError::NotFound("Permission mapping not found.".to_string())
            .to_response_for_headers(&headers);
    };
    if let Err(e) = require_project_role(&state.pool, &auth, &project_id, ProjectRole::Owner).await
    {
        return e.to_response_for_headers(&headers);
    }
    if state.garage.is_configured() {
        if let Some(ref gid) = garage_bucket_id {
            let _ = state
                .garage
                .deny_bucket_key(gid, &access_key_id, true, true, true)
                .await;
        }
    }
    let _ = sqlx::query("DELETE FROM bucket_key_permissions WHERE id = ?")
        .bind(&perm_id)
        .execute(&state.pool)
        .await;

    audit::record(
        &state.pool,
        AuditEntry {
            actor_user_id: Some(&auth.user.id),
            actor_username: &auth.user.username,
            project_id: Some(&project_id),
            action: "credential.permission_revoked",
            target_type: "bucket",
            target_id: &bucket_id,
            target_name: &bucket_id,
            status: "success",
            ip_address: &auth.ip_address,
            user_agent: &auth.user_agent,
            details: json!({ "access_key_id": access_key_id }),
        },
    )
    .await;

    axum::response::IntoResponse::into_response(Redirect::to(&format!("/buckets/{bucket_id}")))
}
