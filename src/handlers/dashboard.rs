use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;
use axum_extra::extract::cookie::CookieJar;

use crate::auth::require_auth;
use crate::models::{format_bytes, AuditLogRow, BucketView, ProjectSummary};
use crate::templates::{
    render_template, AdminDashboardTemplate, AuditView, BucketRowView, DevDashboardTemplate,
    NavContext, NodeView, ProjectRowView,
};
use crate::AppState;

pub async fn index(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    connect_info: crate::auth::MaybeConnectInfo,
) -> Response {
    let auth = match require_auth(&state.pool, &state.config, &jar, &headers, connect_info).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let nav = NavContext::from_auth(
        &auth,
        "dashboard",
        &state.config.s3.public_endpoint,
        &state.config.s3.region,
    );

    if auth.is_admin() {
        let (total_users,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
            .fetch_one(&state.pool)
            .await
            .unwrap_or((0,));
        let (total_projects,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM projects")
            .fetch_one(&state.pool)
            .await
            .unwrap_or((0,));
        let (total_buckets,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM buckets")
            .fetch_one(&state.pool)
            .await
            .unwrap_or((0,));
        let (drift_buckets,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM buckets WHERE sync_status != 'synced'")
                .fetch_one(&state.pool)
                .await
                .unwrap_or((0,));
        let (active_keys,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM access_keys WHERE status = 'active'")
                .fetch_one(&state.pool)
                .await
                .unwrap_or((0,));
        let (total_used, total_objects): (i64, i64) = sqlx::query_as(
            "SELECT COALESCE(SUM(cached_bytes), 0), COALESCE(SUM(cached_objects), 0) FROM buckets",
        )
        .fetch_one(&state.pool)
        .await
        .unwrap_or((0, 0));
        let (total_quota,): (i64,) =
            sqlx::query_as("SELECT COALESCE(SUM(quota_bytes), 0) FROM projects")
                .fetch_one(&state.pool)
                .await
                .unwrap_or((0,));

        let projects: Vec<ProjectSummary> = sqlx::query_as(
            r#"SELECT p.id, p.name, p.slug, p.description, p.quota_bytes, p.max_buckets, p.is_active,
                      (SELECT COUNT(*) FROM buckets b WHERE b.project_id = p.id) AS bucket_count,
                      (SELECT COUNT(*) FROM project_members pm WHERE pm.project_id = p.id) AS member_count,
                      (SELECT COUNT(*) FROM access_keys k WHERE k.project_id = p.id AND k.status = 'active') AS key_count,
                      COALESCE((SELECT SUM(b.cached_bytes) FROM buckets b WHERE b.project_id = p.id), 0) AS used_bytes,
                      COALESCE((SELECT SUM(b.cached_objects) FROM buckets b WHERE b.project_id = p.id), 0) AS object_count,
                      p.created_at
               FROM projects p
               ORDER BY used_bytes DESC, p.name ASC
               LIMIT 8"#,
        )
        .fetch_all(&state.pool)
        .await
        .unwrap_or_default();

        let recent_audits: Vec<AuditLogRow> = sqlx::query_as(
            r#"SELECT a.id, a.actor_user_id, a.actor_username, a.project_id,
                      p.name AS project_name, a.action, a.target_type, a.target_id,
                      a.target_name, a.status, a.ip_address, a.user_agent, a.details_json, a.created_at
               FROM audit_logs a
               LEFT JOIN projects p ON p.id = a.project_id
               ORDER BY a.created_at DESC
               LIMIT 10"#,
        )
        .fetch_all(&state.pool)
        .await
        .unwrap_or_default();

        let mut cluster_health = "unconfigured".to_string();
        let mut cluster_online = false;
        let mut storage_nodes_up = 0;
        let mut storage_nodes = 0;
        let mut partitions_all_ok = 0;
        let mut partitions_total = 0;
        let mut nodes = Vec::new();
        let mut garage_error = String::new();
        let mut physical_total = state.config.garage.physical_storage_bytes;

        if state.garage.is_configured() {
            match state.garage.get_cluster_health().await {
                Ok(h) => {
                    cluster_health = h.status;
                    cluster_online = cluster_health == "healthy" || cluster_health == "degraded";
                    storage_nodes_up = h.storage_nodes_up;
                    storage_nodes = h.storage_nodes;
                    partitions_all_ok = h.partitions_all_ok;
                    partitions_total = h.partitions;
                }
                Err(e) => {
                    cluster_health = "unreachable".to_string();
                    garage_error = e.user_message();
                }
            }
            if let Ok(status) = state.garage.get_cluster_status().await {
                nodes = status.nodes.iter().map(NodeView::from_resp).collect();
                let discovered_total: i64 = status
                    .nodes
                    .iter()
                    .filter_map(|n| n.data_partition.as_ref().map(|dp| dp.total))
                    .sum();
                if discovered_total > 0 {
                    physical_total = discovered_total;
                }
            }
        } else {
            garage_error =
                "Set TARCIN_GARAGE_ADMIN_TOKEN to enable live Garage v2.6.0 cluster monitoring."
                    .to_string();
        }

        let used_pct_physical = if physical_total > 0 {
            ((total_used as f64 / physical_total as f64) * 100.0)
                .min(100.0)
                .round() as i64
        } else {
            0
        };
        let used_pct_allocated = if total_quota > 0 {
            ((total_used as f64 / total_quota as f64) * 100.0)
                .min(100.0)
                .round() as i64
        } else {
            0
        };

        let tpl = AdminDashboardTemplate {
            nav,
            total_users,
            total_projects,
            total_buckets,
            active_keys,
            total_used_str: format_bytes(total_used),
            total_quota_str: format_bytes(total_quota),
            physical_total_str: format_bytes(physical_total),
            used_pct_physical,
            used_pct_allocated,
            total_objects,
            drift_buckets,
            cluster_health,
            cluster_online,
            storage_nodes_up,
            storage_nodes,
            partitions_all_ok,
            partitions_total,
            nodes,
            projects: projects.into_iter().map(ProjectRowView::from).collect(),
            recent_audits: recent_audits.into_iter().map(AuditView::from).collect(),
            garage_error,
        };
        return render_template(&tpl).unwrap_or_else(|e| e.to_response_for_headers(&headers));
    }

    // Developer dashboard (strictly scoped to user's projects)
    let projects: Vec<ProjectSummary> = sqlx::query_as(
        r#"SELECT p.id, p.name, p.slug, p.description, p.quota_bytes, p.max_buckets, p.is_active,
                  (SELECT COUNT(*) FROM buckets b WHERE b.project_id = p.id) AS bucket_count,
                  (SELECT COUNT(*) FROM project_members pm2 WHERE pm2.project_id = p.id) AS member_count,
                  (SELECT COUNT(*) FROM access_keys k WHERE k.project_id = p.id AND k.status = 'active') AS key_count,
                  COALESCE((SELECT SUM(b.cached_bytes) FROM buckets b WHERE b.project_id = p.id), 0) AS used_bytes,
                  COALESCE((SELECT SUM(b.cached_objects) FROM buckets b WHERE b.project_id = p.id), 0) AS object_count,
                  p.created_at
           FROM projects p
           INNER JOIN project_members pm ON pm.project_id = p.id AND pm.user_id = ?
           ORDER BY p.name ASC"#,
    )
    .bind(&auth.user.id)
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let buckets: Vec<BucketView> = sqlx::query_as(
        r#"SELECT b.id, b.project_id, p.name AS project_name, p.slug AS project_slug, b.name,
                  b.garage_bucket_id, b.description, b.region, b.quota_bytes, b.max_objects,
                  b.cached_bytes, b.cached_objects, b.unfinished_multipart_bytes,
                  b.website_enabled, b.sync_status, b.sync_error, b.last_synced_at,
                  (SELECT COUNT(*) FROM bucket_key_permissions bkp
                   INNER JOIN access_keys ak ON ak.id = bkp.access_key_row_id AND ak.status = 'active'
                   WHERE bkp.bucket_id = b.id) AS key_count,
                  b.created_at
           FROM buckets b
           INNER JOIN projects p ON p.id = b.project_id
           INNER JOIN project_members pm ON pm.project_id = p.id AND pm.user_id = ?
           ORDER BY b.name ASC
           LIMIT 12"#,
    )
    .bind(&auth.user.id)
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let recent_audits: Vec<AuditLogRow> = sqlx::query_as(
        r#"SELECT a.id, a.actor_user_id, a.actor_username, a.project_id,
                  p.name AS project_name, a.action, a.target_type, a.target_id,
                  a.target_name, a.status, a.ip_address, a.user_agent, a.details_json, a.created_at
           FROM audit_logs a
           LEFT JOIN projects p ON p.id = a.project_id
           WHERE a.actor_user_id = ? OR a.project_id IN (SELECT project_id FROM project_members WHERE user_id = ?)
           ORDER BY a.created_at DESC
           LIMIT 10"#,
    )
    .bind(&auth.user.id)
    .bind(&auth.user.id)
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let project_count = projects.len() as i64;
    let bucket_count: i64 = projects.iter().map(|p| p.bucket_count).sum();
    let active_key_count: i64 = projects.iter().map(|p| p.key_count).sum();
    let total_used: i64 = projects.iter().map(|p| p.used_bytes).sum();
    let total_quota: i64 = projects.iter().map(|p| p.quota_bytes).sum();
    let total_objects: i64 = projects.iter().map(|p| p.object_count).sum();
    let usage_pct = if total_quota > 0 {
        ((total_used as f64 / total_quota as f64) * 100.0)
            .min(100.0)
            .round() as i64
    } else {
        0
    };

    let tpl = DevDashboardTemplate {
        nav,
        project_count,
        bucket_count,
        active_key_count,
        total_used_str: format_bytes(total_used),
        total_quota_str: format_bytes(total_quota),
        usage_pct,
        total_objects,
        projects: projects.into_iter().map(ProjectRowView::from).collect(),
        buckets: buckets.into_iter().map(BucketRowView::from).collect(),
        recent_audits: recent_audits.into_iter().map(AuditView::from).collect(),
    };
    render_template(&tpl).unwrap_or_else(|e| e.to_response_for_headers(&headers))
}
