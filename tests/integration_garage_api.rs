use serde_json::json;
use tarcin_cloud::config::{GarageConfig, RedactedString};
use tarcin_cloud::garage::GarageClient;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn client_for(server: &MockServer) -> GarageClient {
    let cfg = GarageConfig {
        admin_endpoint: server.uri(),
        admin_token_env: "TARCIN_GARAGE_ADMIN_TOKEN".to_string(),
        request_timeout_secs: 5,
        physical_storage_bytes: 100 * 1024 * 1024 * 1024,
    };
    GarageClient::new(
        &cfg,
        Some(RedactedString::new("gk-scoped-test-token".to_string())),
    )
    .unwrap()
}

#[tokio::test]
async fn garage_v2_health_and_status_match_openapi_schema() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v2/GetClusterHealth"))
        .and(header("authorization", "Bearer gk-scoped-test-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "healthy",
            "knownNodes": 1,
            "connectedNodes": 1,
            "storageNodes": 1,
            "storageNodesUp": 1,
            "partitions": 256,
            "partitionsQuorum": 256,
            "partitionsAllOk": 256
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v2/GetClusterStatus"))
        .and(header("authorization", "Bearer gk-scoped-test-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "layoutVersion": 2,
            "nodes": [{
                "id": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
                "isUp": true,
                "draining": false,
                "hostname": "ct115-tarcin",
                "garageVersion": "v2.6.0",
                "dataPartition": {
                    "available": 85899345920_i64,
                    "total": 107374182400_i64
                },
                "role": {
                    "zone": "dc1",
                    "capacity": 107374182400_i64,
                    "tags": ["ssd"]
                }
            }]
        })))
        .mount(&server)
        .await;

    let client = client_for(&server);
    let health = client.get_cluster_health().await.unwrap();
    assert_eq!(health.status, "healthy");
    assert_eq!(health.partitions_all_ok, 256);

    let status = client.get_cluster_status().await.unwrap();
    assert_eq!(status.layout_version, 2);
    assert_eq!(status.nodes[0].garage_version.as_deref(), Some("v2.6.0"));
    assert_eq!(
        status.nodes[0].data_partition.as_ref().unwrap().total,
        107374182400_i64
    );
}

#[tokio::test]
async fn garage_v2_bucket_and_key_lifecycle_endpoints() {
    let server = MockServer::start().await;

    let sample_bucket = json!({
        "id": "bkt-001",
        "created": "2026-12-22T09:00:00Z",
        "globalAliases": ["tarcin-assets"],
        "websiteAccess": false,
        "keys": [],
        "objects": 12,
        "bytes": 4096,
        "unfinishedUploads": 0,
        "unfinishedMultipartUploads": 0,
        "unfinishedMultipartUploadParts": 0,
        "unfinishedMultipartUploadBytes": 0,
        "quotas": { "maxSize": 1073741824_i64, "maxObjects": 5000 }
    });

    Mock::given(method("POST"))
        .and(path("/v2/CreateBucket"))
        .and(header("authorization", "Bearer gk-scoped-test-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(sample_bucket.clone()))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v2/UpdateBucket"))
        .and(query_param("id", "bkt-001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(sample_bucket.clone()))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v2/CreateKey"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accessKeyId": "GKdeadbeef0123456789abcd",
            "secretAccessKey": "00112233445566778899aabbccddeeff",
            "name": "app-key",
            "expired": false,
            "permissions": { "createBucket": false },
            "buckets": []
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v2/AllowBucketKey"))
        .respond_with(ResponseTemplate::new(200).set_body_json(sample_bucket.clone()))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v2/DeleteKey"))
        .and(query_param("id", "GKdeadbeef0123456789abcd"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v2/DeleteBucket"))
        .and(query_param("id", "bkt-001"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let client = client_for(&server);
    let created = client.create_bucket("tarcin-assets").await.unwrap();
    assert_eq!(created.id, "bkt-001");

    let updated = client
        .update_bucket_quotas("bkt-001", Some(1073741824), Some(5000))
        .await
        .unwrap();
    assert_eq!(updated.quotas.max_size, Some(1073741824));

    let key = client.create_key("app-key", None, true).await.unwrap();
    assert_eq!(key.access_key_id, "GKdeadbeef0123456789abcd");
    assert!(!key.permissions.create_bucket);

    client
        .allow_bucket_key("bkt-001", &key.access_key_id, true, true, false)
        .await
        .unwrap();
    client.delete_key(&key.access_key_id).await.unwrap();
    client.delete_bucket("bkt-001").await.unwrap();
}

#[tokio::test]
async fn garage_debug_never_leaks_admin_token() {
    let secret = "SUPER_SECRET_GARAGE_ADMIN_TOKEN_987654";
    let cfg = GarageConfig {
        admin_endpoint: "http://127.0.0.1:3903".to_string(),
        admin_token_env: "TARCIN_GARAGE_ADMIN_TOKEN".to_string(),
        request_timeout_secs: 5,
        physical_storage_bytes: 100,
    };
    let client = GarageClient::new(&cfg, Some(RedactedString::new(secret.to_string()))).unwrap();
    let dbg = format!("{client:?}");
    assert!(!dbg.contains(secret));
}
