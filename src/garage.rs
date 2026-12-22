//! Garage Admin API v2.6.0 client.
//!
//! Strictly matches the official Garage v2.6.0 OpenAPI schema (`garage-admin-v2.json`):
//! - Auth: `Authorization: Bearer <scoped-admin-token>`
//! - `GET  /v2/GetClusterHealth`
//! - `GET  /v2/GetClusterStatus`
//! - `GET  /v2/ListBuckets?offset=...&limit=...`
//! - `GET  /v2/GetBucketInfo?id=...` | `?globalAlias=...`
//! - `POST /v2/CreateBucket`
//! - `POST /v2/UpdateBucket?id=...`
//! - `POST /v2/DeleteBucket?id=...`
//! - `POST /v2/AddBucketAlias`
//! - `POST /v2/RemoveBucketAlias`
//! - `GET  /v2/ListKeys?offset=...&limit=...`
//! - `GET  /v2/GetKeyInfo?id=...&showSecretKey=...`
//! - `POST /v2/CreateKey`
//! - `POST /v2/ImportKey`
//! - `POST /v2/UpdateKey?id=...`
//! - `POST /v2/DeleteKey?id=...`
//! - `POST /v2/AllowBucketKey`
//! - `POST /v2/DenyBucketKey`

use std::time::Duration;

use reqwest::{Client, Method, StatusCode};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use tracing::warn;

use crate::config::{GarageConfig, RedactedString};
use crate::error::AppError;

#[derive(Clone)]
pub struct GarageClient {
    http: Client,
    base_url: String,
    token: Option<RedactedString>,
}

impl std::fmt::Debug for GarageClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GarageClient")
            .field("base_url", &self.base_url)
            .field("has_token", &self.token.is_some())
            .finish()
    }
}

impl GarageClient {
    pub fn new(cfg: &GarageConfig, token: Option<RedactedString>) -> Result<Self, AppError> {
        let http = Client::builder()
            .timeout(Duration::from_secs(cfg.request_timeout_secs.max(3)))
            .user_agent("tarcin-cloud/1.0")
            .build()
            .map_err(|e| AppError::Config(format!("Failed to initialize HTTP client: {e}")))?;
        Ok(Self {
            http,
            base_url: cfg.admin_endpoint.trim_end_matches('/').to_string(),
            token,
        })
    }

    pub fn is_configured(&self) -> bool {
        self.token.as_ref().is_some_and(|t| !t.is_empty())
    }

    fn require_token(&self) -> Result<&str, AppError> {
        self.token
            .as_ref()
            .map(|t| t.expose())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                AppError::GarageUnavailable(
                    "Storage backend credentials are not configured on the server.".to_string(),
                )
            })
    }

    async fn send_json<T: DeserializeOwned, B: Serialize>(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&B>,
    ) -> Result<T, AppError> {
        let token = self.require_token()?;
        let url = format!("{}{}", self.base_url, path);
        let mut req = self
            .http
            .request(method, &url)
            .bearer_auth(token)
            .header("Accept", "application/json");
        if !query.is_empty() {
            req = req.query(query);
        }
        if let Some(b) = body {
            req = req.json(b);
        }

        let resp = req.send().await.map_err(|e| {
            warn!(endpoint = %path, error = %e, "Garage Admin API request failed");
            AppError::GarageUnavailable(format!("Could not reach storage backend: {e}"))
        })?;

        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            // Never leak bearer tokens; truncate upstream response safely.
            let snippet: String = text.chars().take(240).collect();
            return Err(map_garage_status(status, &snippet));
        }

        resp.json::<T>().await.map_err(|e| {
            warn!(endpoint = %path, error = %e, "Failed to parse Garage Admin API response");
            AppError::GarageUnavailable(format!("Unexpected storage backend response: {e}"))
        })
    }

    async fn send_empty(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<(), AppError> {
        let token = self.require_token()?;
        let url = format!("{}{}", self.base_url, path);
        let mut req = self.http.request(method, &url).bearer_auth(token);
        if !query.is_empty() {
            req = req.query(query);
        }

        let resp = req.send().await.map_err(|e| {
            warn!(endpoint = %path, error = %e, "Garage Admin API request failed");
            AppError::GarageUnavailable(format!("Could not reach storage backend: {e}"))
        })?;

        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            let snippet: String = text.chars().take(240).collect();
            return Err(map_garage_status(status, &snippet));
        }
        Ok(())
    }

    pub async fn get_cluster_health(&self) -> Result<GetClusterHealthResponse, AppError> {
        self.send_json::<_, ()>(Method::GET, "/v2/GetClusterHealth", &[], None)
            .await
    }

    pub async fn get_cluster_status(&self) -> Result<GetClusterStatusResponse, AppError> {
        self.send_json::<_, ()>(Method::GET, "/v2/GetClusterStatus", &[], None)
            .await
    }

    pub async fn list_buckets(&self) -> Result<Vec<ListBucketsResponseItem>, AppError> {
        self.send_json::<_, ()>(Method::GET, "/v2/ListBuckets", &[], None)
            .await
    }

    pub async fn get_bucket_info_by_id(&self, id: &str) -> Result<GetBucketInfoResponse, AppError> {
        self.send_json::<_, ()>(
            Method::GET,
            "/v2/GetBucketInfo",
            &[("id", id.to_string())],
            None,
        )
        .await
    }

    pub async fn get_bucket_info_by_alias(
        &self,
        global_alias: &str,
    ) -> Result<GetBucketInfoResponse, AppError> {
        self.send_json::<_, ()>(
            Method::GET,
            "/v2/GetBucketInfo",
            &[("globalAlias", global_alias.to_string())],
            None,
        )
        .await
    }

    pub async fn create_bucket(
        &self,
        global_alias: &str,
    ) -> Result<GetBucketInfoResponse, AppError> {
        let req = CreateBucketRequest {
            global_alias: Some(global_alias.to_string()),
            local_alias: None,
        };
        self.send_json(Method::POST, "/v2/CreateBucket", &[], Some(&req))
            .await
    }

    pub async fn update_bucket_quotas(
        &self,
        bucket_id: &str,
        max_size: Option<i64>,
        max_objects: Option<i64>,
    ) -> Result<GetBucketInfoResponse, AppError> {
        let req = UpdateBucketRequestBody {
            quotas: Some(ApiBucketQuotas {
                max_size,
                max_objects,
            }),
            website_access: None,
        };
        self.send_json(
            Method::POST,
            "/v2/UpdateBucket",
            &[("id", bucket_id.to_string())],
            Some(&req),
        )
        .await
    }

    pub async fn delete_bucket(&self, bucket_id: &str) -> Result<(), AppError> {
        self.send_empty(
            Method::POST,
            "/v2/DeleteBucket",
            &[("id", bucket_id.to_string())],
        )
        .await
    }

    pub async fn add_global_bucket_alias(
        &self,
        bucket_id: &str,
        global_alias: &str,
    ) -> Result<GetBucketInfoResponse, AppError> {
        let req = AddGlobalAliasRequest {
            bucket_id: bucket_id.to_string(),
            global_alias: global_alias.to_string(),
        };
        self.send_json(Method::POST, "/v2/AddBucketAlias", &[], Some(&req))
            .await
    }

    pub async fn remove_global_bucket_alias(
        &self,
        bucket_id: &str,
        global_alias: &str,
    ) -> Result<GetBucketInfoResponse, AppError> {
        let req = AddGlobalAliasRequest {
            bucket_id: bucket_id.to_string(),
            global_alias: global_alias.to_string(),
        };
        self.send_json(Method::POST, "/v2/RemoveBucketAlias", &[], Some(&req))
            .await
    }

    pub async fn list_keys(&self) -> Result<Vec<ListKeysResponseItem>, AppError> {
        self.send_json::<_, ()>(Method::GET, "/v2/ListKeys", &[], None)
            .await
    }

    pub async fn get_key_info(
        &self,
        id: &str,
        show_secret_key: bool,
    ) -> Result<GetKeyInfoResponse, AppError> {
        self.send_json::<_, ()>(
            Method::GET,
            "/v2/GetKeyInfo",
            &[
                ("id", id.to_string()),
                ("showSecretKey", show_secret_key.to_string()),
            ],
            None,
        )
        .await
    }

    pub async fn create_key(
        &self,
        name: &str,
        expiration: Option<String>,
        never_expires: bool,
    ) -> Result<GetKeyInfoResponse, AppError> {
        let req = UpdateKeyRequestBody {
            name: Some(name.to_string()),
            allow: Some(KeyPerm {
                create_bucket: false,
            }),
            deny: Some(KeyPerm {
                create_bucket: true,
            }),
            expiration,
            never_expires: Some(never_expires),
        };
        self.send_json(Method::POST, "/v2/CreateKey", &[], Some(&req))
            .await
    }

    pub async fn import_key(
        &self,
        access_key_id: &str,
        secret_access_key: &str,
        name: Option<&str>,
    ) -> Result<GetKeyInfoResponse, AppError> {
        let req = ImportKeyRequest {
            access_key_id: access_key_id.to_string(),
            secret_access_key: secret_access_key.to_string(),
            name: name.map(|s| s.to_string()),
        };
        self.send_json(Method::POST, "/v2/ImportKey", &[], Some(&req))
            .await
    }

    pub async fn update_key_name(
        &self,
        access_key_id: &str,
        name: &str,
    ) -> Result<GetKeyInfoResponse, AppError> {
        let req = UpdateKeyRequestBody {
            name: Some(name.to_string()),
            allow: None,
            deny: None,
            expiration: None,
            never_expires: None,
        };
        self.send_json(
            Method::POST,
            "/v2/UpdateKey",
            &[("id", access_key_id.to_string())],
            Some(&req),
        )
        .await
    }

    pub async fn delete_key(&self, access_key_id: &str) -> Result<(), AppError> {
        self.send_empty(
            Method::POST,
            "/v2/DeleteKey",
            &[("id", access_key_id.to_string())],
        )
        .await
    }

    pub async fn allow_bucket_key(
        &self,
        bucket_id: &str,
        access_key_id: &str,
        read: bool,
        write: bool,
        owner: bool,
    ) -> Result<GetBucketInfoResponse, AppError> {
        let req = BucketKeyPermChangeRequest {
            bucket_id: bucket_id.to_string(),
            access_key_id: access_key_id.to_string(),
            permissions: ApiBucketKeyPerm { read, write, owner },
        };
        self.send_json(Method::POST, "/v2/AllowBucketKey", &[], Some(&req))
            .await
    }

    pub async fn deny_bucket_key(
        &self,
        bucket_id: &str,
        access_key_id: &str,
        read: bool,
        write: bool,
        owner: bool,
    ) -> Result<GetBucketInfoResponse, AppError> {
        let req = BucketKeyPermChangeRequest {
            bucket_id: bucket_id.to_string(),
            access_key_id: access_key_id.to_string(),
            permissions: ApiBucketKeyPerm { read, write, owner },
        };
        self.send_json(Method::POST, "/v2/DenyBucketKey", &[], Some(&req))
            .await
    }
}

fn map_garage_status(status: StatusCode, snippet: &str) -> AppError {
    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => AppError::GarageUnavailable(
            "Storage backend rejected the configured token (check scope/expiration).".to_string(),
        ),
        StatusCode::NOT_FOUND => {
            AppError::NotFound(format!("Storage resource not found: {snippet}"))
        }
        StatusCode::CONFLICT => AppError::Conflict(format!("Storage conflict: {snippet}")),
        StatusCode::BAD_REQUEST => {
            AppError::Validation(format!("Storage backend rejected request: {snippet}"))
        }
        _ => AppError::GarageUnavailable(format!(
            "Storage backend returned HTTP {status}: {snippet}"
        )),
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GetClusterHealthResponse {
    pub status: String,
    pub known_nodes: i64,
    pub connected_nodes: i64,
    pub storage_nodes: i64,
    pub storage_nodes_up: i64,
    pub partitions: i64,
    pub partitions_quorum: i64,
    pub partitions_all_ok: i64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GetClusterStatusResponse {
    pub layout_version: i64,
    pub nodes: Vec<NodeResp>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeResp {
    pub id: String,
    pub is_up: bool,
    pub draining: bool,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub addr: Option<String>,
    #[serde(default)]
    pub garage_version: Option<String>,
    #[serde(default)]
    pub data_partition: Option<FreeSpaceResp>,
    #[serde(default)]
    pub metadata_partition: Option<FreeSpaceResp>,
    #[serde(default)]
    pub resync_queue_len: Option<i64>,
    #[serde(default)]
    pub last_seen_secs_ago: Option<i64>,
    #[serde(default)]
    pub role: Option<NodeAssignedRole>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct FreeSpaceResp {
    pub available: i64,
    pub total: i64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct NodeAssignedRole {
    pub zone: String,
    #[serde(default)]
    pub capacity: Option<i64>,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ListBucketsResponseItem {
    pub id: String,
    pub created: String,
    #[serde(default)]
    pub global_aliases: Vec<String>,
    #[serde(default)]
    pub local_aliases: Vec<BucketLocalAlias>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BucketLocalAlias {
    pub access_key_id: String,
    pub alias: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GetBucketInfoResponse {
    pub id: String,
    pub created: String,
    #[serde(default)]
    pub global_aliases: Vec<String>,
    #[serde(default)]
    pub website_access: bool,
    #[serde(default)]
    pub keys: Vec<GetBucketInfoKey>,
    #[serde(default)]
    pub objects: i64,
    #[serde(default)]
    pub bytes: i64,
    #[serde(default)]
    pub unfinished_uploads: i64,
    #[serde(default)]
    pub unfinished_multipart_uploads: i64,
    #[serde(default)]
    pub unfinished_multipart_upload_parts: i64,
    #[serde(default)]
    pub unfinished_multipart_upload_bytes: i64,
    #[serde(default)]
    pub quotas: ApiBucketQuotas,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GetBucketInfoKey {
    pub access_key_id: String,
    pub name: String,
    pub permissions: ApiBucketKeyPerm,
    #[serde(default)]
    pub bucket_local_aliases: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiBucketQuotas {
    #[serde(default)]
    pub max_size: Option<i64>,
    #[serde(default)]
    pub max_objects: Option<i64>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct ApiBucketKeyPerm {
    #[serde(default)]
    pub read: bool,
    #[serde(default)]
    pub write: bool,
    #[serde(default)]
    pub owner: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateBucketRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    global_alias: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    local_alias: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct UpdateBucketRequestBody {
    #[serde(skip_serializing_if = "Option::is_none")]
    quotas: Option<ApiBucketQuotas>,
    #[serde(skip_serializing_if = "Option::is_none")]
    website_access: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct AddGlobalAliasRequest {
    bucket_id: String,
    global_alias: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ListKeysResponseItem {
    pub id: String,
    pub name: String,
    pub expired: bool,
    #[serde(default)]
    pub created: Option<String>,
    #[serde(default)]
    pub expiration: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GetKeyInfoResponse {
    pub access_key_id: String,
    pub name: String,
    pub expired: bool,
    #[serde(default)]
    pub permissions: KeyPerm,
    #[serde(default)]
    pub buckets: Vec<KeyInfoBucketResponse>,
    #[serde(default)]
    pub created: Option<String>,
    #[serde(default)]
    pub expiration: Option<String>,
    #[serde(default)]
    pub secret_access_key: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyPerm {
    #[serde(default)]
    pub create_bucket: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyInfoBucketResponse {
    pub id: String,
    #[serde(default)]
    pub global_aliases: Vec<String>,
    #[serde(default)]
    pub local_aliases: Vec<String>,
    pub permissions: ApiBucketKeyPerm,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct UpdateKeyRequestBody {
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    allow: Option<KeyPerm>,
    #[serde(skip_serializing_if = "Option::is_none")]
    deny: Option<KeyPerm>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expiration: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    never_expires: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ImportKeyRequest {
    access_key_id: String,
    secret_access_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct BucketKeyPermChangeRequest {
    bucket_id: String,
    access_key_id: String,
    permissions: ApiBucketKeyPerm,
}
