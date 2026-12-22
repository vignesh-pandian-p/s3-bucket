//! S3 operations via AWS SDK for Rust configured for Garage v2.6.0.
//!
//! Security properties:
//! - Uses path-style addressing (`force_path_style = true`) and region `garage`.
//! - Uses **scoped S3 access keys** belonging to the bucket/project — NEVER the Garage admin token.
//! - Uses `internal_endpoint` for server-side browse/upload/download/delete operations.
//! - Uses `public_endpoint` (`https://s3.tarcin.in`) for SigV4 presigned URLs so the signed `Host`
//!   header matches the public endpoint clients connect to.

use std::time::Duration;

use aws_credential_types::Credentials;
use aws_sdk_s3::config::{BehaviorVersion, Region};
use aws_sdk_s3::presigning::PresigningConfig;
use aws_sdk_s3::primitives::ByteStream;
use aws_sdk_s3::Client as S3Client;
use bytes::Bytes;

use crate::config::S3Config;
use crate::error::AppError;

#[derive(Debug, Clone)]
pub struct ScopedCredentials {
    pub access_key_id: String,
    pub secret_access_key: String,
}

#[derive(Debug, Clone)]
pub struct S3FolderItem {
    pub prefix: String,
    pub display_name: String,
}

#[derive(Debug, Clone)]
pub struct S3ObjectItem {
    pub key: String,
    pub display_name: String,
    pub size: i64,
    pub last_modified: String,
    pub etag: String,
}

#[derive(Debug, Clone)]
pub struct ListObjectsResult {
    pub folders: Vec<S3FolderItem>,
    pub objects: Vec<S3ObjectItem>,
    pub next_continuation_token: Option<String>,
    pub is_truncated: bool,
}

pub fn build_s3_client(
    cfg: &S3Config,
    creds: &ScopedCredentials,
    use_public_endpoint: bool,
) -> S3Client {
    let endpoint = if use_public_endpoint {
        cfg.public_endpoint.trim_end_matches('/')
    } else {
        cfg.internal_endpoint.trim_end_matches('/')
    };
    let credentials = Credentials::new(
        &creds.access_key_id,
        &creds.secret_access_key,
        None,
        None,
        "tarcin-cloud-scoped",
    );
    let s3_cfg = aws_sdk_s3::Config::builder()
        .behavior_version(BehaviorVersion::latest())
        .region(Region::new(cfg.region.clone()))
        .endpoint_url(endpoint)
        .force_path_style(cfg.force_path_style)
        .credentials_provider(credentials)
        .build();

    S3Client::from_conf(s3_cfg)
}

pub async fn list_objects(
    cfg: &S3Config,
    creds: &ScopedCredentials,
    bucket: &str,
    prefix: &str,
    continuation_token: Option<&str>,
    max_keys: i32,
) -> Result<ListObjectsResult, AppError> {
    let client = build_s3_client(cfg, creds, false);
    let mut req = client
        .list_objects_v2()
        .bucket(bucket)
        .delimiter("/")
        .max_keys(max_keys.clamp(1, 1000));

    if !prefix.is_empty() {
        req = req.prefix(prefix);
    }
    if let Some(tok) = continuation_token.filter(|s| !s.is_empty()) {
        req = req.continuation_token(tok);
    }

    let resp = req
        .send()
        .await
        .map_err(|e| AppError::S3Error(format!("Failed to list objects in '{bucket}': {e}")))?;

    let folders = resp
        .common_prefixes()
        .iter()
        .filter_map(|cp| cp.prefix())
        .map(|p| {
            let trimmed = p.strip_prefix(prefix).unwrap_or(p);
            let name = trimmed.trim_end_matches('/').to_string();
            S3FolderItem {
                prefix: p.to_string(),
                display_name: name,
            }
        })
        .collect();

    let objects = resp
        .contents()
        .iter()
        .filter_map(|obj| {
            let key = obj.key()?;
            // Hide zero-byte folder placeholder matching exact current prefix
            if !prefix.is_empty() && key == prefix && obj.size().unwrap_or(0) == 0 {
                return None;
            }
            let display_name = key.strip_prefix(prefix).unwrap_or(key).to_string();
            let last_modified = obj
                .last_modified()
                .map(|t| t.to_string())
                .unwrap_or_else(|| "—".to_string());
            let etag = obj.e_tag().unwrap_or("").trim_matches('"').to_string();
            Some(S3ObjectItem {
                key: key.to_string(),
                display_name,
                size: obj.size().unwrap_or(0),
                last_modified,
                etag,
            })
        })
        .collect();

    Ok(ListObjectsResult {
        folders,
        objects,
        next_continuation_token: resp.next_continuation_token().map(|s| s.to_string()),
        is_truncated: resp.is_truncated().unwrap_or(false),
    })
}

pub async fn put_object(
    cfg: &S3Config,
    creds: &ScopedCredentials,
    bucket: &str,
    key: &str,
    body: Bytes,
    content_type: Option<&str>,
) -> Result<(), AppError> {
    let client = build_s3_client(cfg, creds, false);
    let guessed = content_type
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            mime_guess::from_path(key)
                .first_or_octet_stream()
                .to_string()
        });

    client
        .put_object()
        .bucket(bucket)
        .key(key)
        .content_type(guessed)
        .body(ByteStream::from(body))
        .send()
        .await
        .map_err(|e| AppError::S3Error(format!("Failed to upload object '{key}': {e}")))?;

    Ok(())
}

pub async fn get_object(
    cfg: &S3Config,
    creds: &ScopedCredentials,
    bucket: &str,
    key: &str,
) -> Result<(Bytes, String), AppError> {
    let client = build_s3_client(cfg, creds, false);
    let resp = client
        .get_object()
        .bucket(bucket)
        .key(key)
        .send()
        .await
        .map_err(|e| AppError::S3Error(format!("Failed to download object '{key}': {e}")))?;

    let content_type = resp
        .content_type()
        .unwrap_or("application/octet-stream")
        .to_string();
    let data = resp
        .body
        .collect()
        .await
        .map_err(|e| AppError::S3Error(format!("Failed to read object stream: {e}")))?
        .into_bytes();

    Ok((data, content_type))
}

pub async fn delete_object(
    cfg: &S3Config,
    creds: &ScopedCredentials,
    bucket: &str,
    key: &str,
) -> Result<(), AppError> {
    let client = build_s3_client(cfg, creds, false);
    client
        .delete_object()
        .bucket(bucket)
        .key(key)
        .send()
        .await
        .map_err(|e| AppError::S3Error(format!("Failed to delete object '{key}': {e}")))?;
    Ok(())
}

pub async fn presign_get_url(
    cfg: &S3Config,
    creds: &ScopedCredentials,
    bucket: &str,
    key: &str,
    ttl_secs: u64,
) -> Result<String, AppError> {
    let clamped = ttl_secs.clamp(60, cfg.presign_max_ttl_secs);
    let client = build_s3_client(cfg, creds, true);
    let presign_cfg = PresigningConfig::expires_in(Duration::from_secs(clamped))
        .map_err(|e| AppError::Validation(format!("Invalid presign expiration: {e}")))?;

    let req = client
        .get_object()
        .bucket(bucket)
        .key(key)
        .presigned(presign_cfg)
        .await
        .map_err(|e| AppError::S3Error(format!("Failed to sign GET URL: {e}")))?;

    Ok(req.uri().to_string())
}

pub async fn presign_put_url(
    cfg: &S3Config,
    creds: &ScopedCredentials,
    bucket: &str,
    key: &str,
    content_type: Option<&str>,
    ttl_secs: u64,
) -> Result<String, AppError> {
    let clamped = ttl_secs.clamp(60, cfg.presign_max_ttl_secs);
    let client = build_s3_client(cfg, creds, true);
    let presign_cfg = PresigningConfig::expires_in(Duration::from_secs(clamped))
        .map_err(|e| AppError::Validation(format!("Invalid presign expiration: {e}")))?;

    let mut builder = client.put_object().bucket(bucket).key(key);
    if let Some(ct) = content_type.filter(|s| !s.trim().is_empty()) {
        builder = builder.content_type(ct.trim());
    }

    let req = builder
        .presigned(presign_cfg)
        .await
        .map_err(|e| AppError::S3Error(format!("Failed to sign PUT URL: {e}")))?;

    Ok(req.uri().to_string())
}
