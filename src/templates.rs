use askama::Template;
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};

use crate::auth::AuthUser;
use crate::error::AppError;
use crate::garage::NodeResp;
use crate::models::{
    format_bytes, AccessKeyView, AuditLogRow, BucketKeyPermView, BucketView, ProjectMemberView,
    ProjectSummary, User,
};

pub fn render_template<T: Template>(tpl: &T) -> Result<Response, AppError> {
    let body = tpl.render()?;
    Ok((StatusCode::OK, Html(body)).into_response())
}

#[derive(Debug, Clone)]
pub struct NavContext {
    pub username: String,
    pub display_name: String,
    pub email: String,
    pub role: String,
    pub is_admin: bool,
    pub csrf_token: String,
    pub active_nav: String,
    pub s3_public_endpoint: String,
    pub s3_region: String,
}

impl NavContext {
    pub fn from_auth(
        auth: &AuthUser,
        active_nav: &str,
        s3_public_endpoint: &str,
        s3_region: &str,
    ) -> Self {
        Self {
            username: auth.user.username.clone(),
            display_name: auth.user.display_name().to_string(),
            email: auth.user.email.clone(),
            role: auth.user.role.clone(),
            is_admin: auth.is_admin(),
            csrf_token: auth.csrf_token.clone(),
            active_nav: active_nav.to_string(),
            s3_public_endpoint: s3_public_endpoint.to_string(),
            s3_region: s3_region.to_string(),
        }
    }

    pub fn initials(&self) -> String {
        self.display_name
            .split_whitespace()
            .filter_map(|w| w.chars().next())
            .take(2)
            .collect::<String>()
            .to_uppercase()
    }
}

#[derive(Template)]
#[template(path = "login.html")]
pub struct LoginTemplate {
    pub error_msg: String,
    pub next_url: String,
    pub info_msg: String,
}

#[derive(Debug, Clone)]
pub struct NodeView {
    pub id_short: String,
    pub hostname: String,
    pub zone: String,
    pub garage_version: String,
    pub is_up: bool,
    pub draining: bool,
    pub data_used_str: String,
    pub data_total_str: String,
    pub data_pct: i64,
    pub resync_queue: i64,
}

impl NodeView {
    pub fn from_resp(n: &NodeResp) -> Self {
        let (data_used_str, data_total_str, data_pct) = match &n.data_partition {
            Some(dp) if dp.total > 0 => {
                let used = (dp.total - dp.available).max(0);
                let pct = ((used as f64 / dp.total as f64) * 100.0).round() as i64;
                (
                    format_bytes(used),
                    format_bytes(dp.total),
                    pct.clamp(0, 100),
                )
            }
            _ => ("—".to_string(), "—".to_string(), 0),
        };
        Self {
            id_short: n.id.chars().take(12).collect(),
            hostname: n.hostname.clone().unwrap_or_else(|| "node".to_string()),
            zone: n
                .role
                .as_ref()
                .map(|r| r.zone.clone())
                .unwrap_or_else(|| "—".to_string()),
            garage_version: n.garage_version.clone().unwrap_or_else(|| "—".to_string()),
            is_up: n.is_up,
            draining: n.draining,
            data_used_str,
            data_total_str,
            data_pct,
            resync_queue: n.resync_queue_len.unwrap_or(0),
        }
    }
}

#[derive(Template)]
#[template(path = "dashboard_admin.html")]
pub struct AdminDashboardTemplate {
    pub nav: NavContext,
    pub total_users: i64,
    pub total_projects: i64,
    pub total_buckets: i64,
    pub active_keys: i64,
    pub total_used_str: String,
    pub total_quota_str: String,
    pub physical_total_str: String,
    pub used_pct_physical: i64,
    pub used_pct_allocated: i64,
    pub total_objects: i64,
    pub drift_buckets: i64,
    pub cluster_health: String,
    pub cluster_online: bool,
    pub storage_nodes_up: i64,
    pub storage_nodes: i64,
    pub partitions_all_ok: i64,
    pub partitions_total: i64,
    pub nodes: Vec<NodeView>,
    pub projects: Vec<ProjectRowView>,
    pub recent_audits: Vec<AuditView>,
    pub garage_error: String,
}

#[derive(Template)]
#[template(path = "dashboard_dev.html")]
pub struct DevDashboardTemplate {
    pub nav: NavContext,
    pub project_count: i64,
    pub bucket_count: i64,
    pub active_key_count: i64,
    pub total_used_str: String,
    pub total_quota_str: String,
    pub usage_pct: i64,
    pub total_objects: i64,
    pub projects: Vec<ProjectRowView>,
    pub buckets: Vec<BucketRowView>,
    pub recent_audits: Vec<AuditView>,
}

#[derive(Debug, Clone)]
pub struct ProjectRowView {
    pub id: String,
    pub name: String,
    pub slug: String,
    pub description: String,
    pub quota_bytes: i64,
    pub quota_str: String,
    pub quota_gib_input: String,
    pub used_str: String,
    pub usage_pct: i64,
    pub quota_level: String,
    pub max_buckets: i64,
    pub bucket_count: i64,
    pub member_count: i64,
    pub key_count: i64,
    pub object_count: i64,
    pub is_active: bool,
    pub created_at: String,
}

impl From<ProjectSummary> for ProjectRowView {
    fn from(p: ProjectSummary) -> Self {
        Self {
            quota_level: p.quota_level().to_string(),
            usage_pct: p.usage_pct_int(),
            quota_str: format_bytes(p.quota_bytes),
            quota_gib_input: crate::models::bytes_to_gib_string(p.quota_bytes),
            used_str: format_bytes(p.used_bytes),
            is_active: p.is_active == 1,
            created_at: short_ts(&p.created_at),
            id: p.id,
            name: p.name,
            slug: p.slug,
            description: p.description,
            quota_bytes: p.quota_bytes,
            max_buckets: p.max_buckets,
            bucket_count: p.bucket_count,
            member_count: p.member_count,
            key_count: p.key_count,
            object_count: p.object_count,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BucketRowView {
    pub id: String,
    pub project_id: String,
    pub project_name: String,
    pub project_slug: String,
    pub name: String,
    pub garage_bucket_id: String,
    pub description: String,
    pub region: String,
    pub used_str: String,
    pub quota_str: String,
    pub has_quota: bool,
    pub usage_pct: i64,
    pub quota_level: String,
    pub object_count: i64,
    pub max_objects: String,
    pub sync_status: String,
    pub sync_error: String,
    pub key_count: i64,
    pub last_synced_at: String,
    pub created_at: String,
}

impl From<BucketView> for BucketRowView {
    fn from(b: BucketView) -> Self {
        Self {
            has_quota: b.has_quota(),
            usage_pct: b.usage_pct_int(),
            quota_level: b.quota_level().to_string(),
            used_str: format_bytes(b.cached_bytes),
            quota_str: b
                .quota_bytes
                .filter(|&q| q > 0)
                .map(format_bytes)
                .unwrap_or_else(|| "Project quota".to_string()),
            object_count: b.cached_objects,
            max_objects: b
                .max_objects
                .map(|m| m.to_string())
                .unwrap_or_else(|| "Unlimited".to_string()),
            garage_bucket_id: b.garage_bucket_id.unwrap_or_else(|| "unlinked".to_string()),
            sync_error: b.sync_error.unwrap_or_default(),
            last_synced_at: b
                .last_synced_at
                .as_deref()
                .map(short_ts)
                .unwrap_or_else(|| "Never".to_string()),
            created_at: short_ts(&b.created_at),
            id: b.id,
            project_id: b.project_id,
            project_name: b.project_name,
            project_slug: b.project_slug,
            name: b.name,
            description: b.description,
            region: b.region,
            sync_status: b.sync_status,
            key_count: b.key_count,
        }
    }
}

#[derive(Debug, Clone)]
pub struct UserRowView {
    pub id: String,
    pub username: String,
    pub email: String,
    pub full_name: String,
    pub role: String,
    pub password_algo: String,
    pub is_active: bool,
    pub last_login_at: String,
    pub created_at: String,
}

impl From<User> for UserRowView {
    fn from(u: User) -> Self {
        Self {
            last_login_at: u
                .last_login_at
                .as_deref()
                .map(short_ts)
                .unwrap_or_else(|| "Never".to_string()),
            created_at: short_ts(&u.created_at),
            is_active: u.is_active == 1,
            id: u.id,
            username: u.username,
            email: u.email,
            full_name: u.full_name,
            role: u.role,
            password_algo: u.password_algo,
        }
    }
}

#[derive(Debug, Clone)]
pub struct KeyRowView {
    pub id: String,
    pub project_id: String,
    pub project_name: String,
    pub name: String,
    pub access_key_id: String,
    pub secret_last4: String,
    pub has_secret: bool,
    pub status: String,
    pub expires_at: String,
    pub bucket_count: i64,
    pub bucket_names: String,
    pub created_at: String,
}

impl From<AccessKeyView> for KeyRowView {
    fn from(k: AccessKeyView) -> Self {
        Self {
            has_secret: k.has_encrypted_secret == 1,
            secret_last4: if k.secret_key_last4.is_empty() {
                "••••".to_string()
            } else {
                format!("••••{}", k.secret_key_last4)
            },
            expires_at: k
                .expires_at
                .as_deref()
                .map(short_ts)
                .unwrap_or_else(|| "Never".to_string()),
            created_at: short_ts(&k.created_at),
            bucket_names: if k.bucket_names.is_empty() {
                "None".to_string()
            } else {
                k.bucket_names
            },
            id: k.id,
            project_id: k.project_id,
            project_name: k.project_name,
            name: k.name,
            access_key_id: k.access_key_id,
            status: k.status,
            bucket_count: k.bucket_count,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuditView {
    pub id: String,
    pub actor_username: String,
    pub project_name: String,
    pub action: String,
    pub target_type: String,
    pub target_name: String,
    pub status: String,
    pub ip_address: String,
    pub details_json: String,
    pub created_at: String,
}

impl From<AuditLogRow> for AuditView {
    fn from(a: AuditLogRow) -> Self {
        Self {
            project_name: a.project_name.unwrap_or_else(|| "Global".to_string()),
            created_at: short_ts(&a.created_at),
            id: a.id,
            actor_username: a.actor_username,
            action: a.action,
            target_type: a.target_type,
            target_name: a.target_name,
            status: a.status,
            ip_address: a.ip_address,
            details_json: a.details_json,
        }
    }
}

#[derive(Template)]
#[template(path = "users.html")]
pub struct UsersTemplate {
    pub nav: NavContext,
    pub current_user_id: String,
    pub users: Vec<UserRowView>,
    pub search: String,
    pub password_min_length: usize,
}

#[derive(Template)]
#[template(path = "partials/users_table.html")]
pub struct UsersTablePartial {
    pub csrf_token: String,
    pub current_user_id: String,
    pub users: Vec<UserRowView>,
}

#[derive(Template)]
#[template(path = "projects.html")]
pub struct ProjectsTemplate {
    pub nav: NavContext,
    pub projects: Vec<ProjectRowView>,
    pub search: String,
}

#[derive(Template)]
#[template(path = "partials/projects_table.html")]
pub struct ProjectsTablePartial {
    pub csrf_token: String,
    pub is_admin: bool,
    pub projects: Vec<ProjectRowView>,
}

#[derive(Template)]
#[template(path = "project_detail.html")]
pub struct ProjectDetailTemplate {
    pub nav: NavContext,
    pub project: ProjectRowView,
    pub user_role: String,
    pub can_manage: bool,
    pub can_write: bool,
    pub members: Vec<ProjectMemberView>,
    pub all_users: Vec<UserRowView>,
    pub buckets: Vec<BucketRowView>,
    pub keys: Vec<KeyRowView>,
}

#[derive(Template)]
#[template(path = "buckets.html")]
pub struct BucketsTemplate {
    pub nav: NavContext,
    pub buckets: Vec<BucketRowView>,
    pub projects: Vec<ProjectRowView>,
    pub search: String,
    pub can_create: bool,
}

#[derive(Template)]
#[template(path = "partials/buckets_table.html")]
pub struct BucketsTablePartial {
    pub csrf_token: String,
    pub is_admin: bool,
    pub buckets: Vec<BucketRowView>,
}

#[derive(Debug, Clone)]
pub struct ShortLinkView {
    pub code: String,
    pub url: String,
    pub object_key: String,
    pub expires_at: String,
    pub hit_count: i64,
    pub is_revoked: bool,
}

#[derive(Template)]
#[template(path = "bucket_detail.html")]
pub struct BucketDetailTemplate {
    pub nav: NavContext,
    pub bucket: BucketRowView,
    pub project_quota_str: String,
    pub project_used_str: String,
    pub can_manage: bool,
    pub can_write: bool,
    pub permissions: Vec<BucketKeyPermView>,
    pub project_keys: Vec<KeyRowView>,
    pub short_links: Vec<ShortLinkView>,
}

#[derive(Template)]
#[template(path = "credentials.html")]
pub struct CredentialsTemplate {
    pub nav: NavContext,
    pub keys: Vec<KeyRowView>,
    pub projects: Vec<ProjectRowView>,
    pub buckets: Vec<BucketRowView>,
    pub search: String,
}

#[derive(Template)]
#[template(path = "partials/credentials_table.html")]
pub struct CredentialsTablePartial {
    pub csrf_token: String,
    pub keys: Vec<KeyRowView>,
}

#[derive(Template)]
#[template(path = "partials/key_secret_modal.html")]
pub struct KeySecretModalTemplate {
    pub title: String,
    pub key_name: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub endpoint: String,
    pub region: String,
    pub note: String,
}

#[derive(Debug, Clone)]
pub struct BreadcrumbItem {
    pub label: String,
    pub prefix: String,
}

#[derive(Debug, Clone)]
pub struct BrowserFolder {
    pub prefix: String,
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct BrowserObject {
    pub key: String,
    pub name: String,
    pub size_str: String,
    pub last_modified: String,
    pub etag_short: String,
}

#[derive(Template)]
#[template(path = "browser.html")]
pub struct BrowserTemplate {
    pub nav: NavContext,
    pub bucket: BucketRowView,
    pub prefix: String,
    pub breadcrumbs: Vec<BreadcrumbItem>,
    pub folders: Vec<BrowserFolder>,
    pub objects: Vec<BrowserObject>,
    pub search: String,
    pub can_write: bool,
    pub has_scoped_key: bool,
    pub scoped_key_id: String,
    pub next_token: String,
    pub is_truncated: bool,
    pub error_msg: String,
    pub presign_default_ttl: u64,
    pub presign_max_ttl: u64,
    pub max_upload_mb: usize,
}

#[derive(Template)]
#[template(path = "partials/objects_table.html")]
pub struct ObjectsTablePartial {
    pub csrf_token: String,
    pub bucket_id: String,
    pub prefix: String,
    pub folders: Vec<BrowserFolder>,
    pub objects: Vec<BrowserObject>,
    pub can_write: bool,
    pub next_token: String,
    pub is_truncated: bool,
}

#[derive(Template)]
#[template(path = "partials/presign_modal.html")]
pub struct PresignModalTemplate {
    pub method: String,
    pub object_key: String,
    pub expires_in_label: String,
    pub url: String,
}

#[derive(Template)]
#[template(path = "partials/short_link_modal.html")]
pub struct ShortLinkModalTemplate {
    pub code: String,
    pub url: String,
    pub object_key: String,
    pub bucket_name: String,
    pub expires_label: String,
}

#[derive(Template)]
#[template(path = "audit.html")]
pub struct AuditTemplate {
    pub nav: NavContext,
    pub logs: Vec<AuditView>,
    pub search: String,
    pub action_filter: String,
    pub status_filter: String,
}

#[derive(Template)]
#[template(path = "partials/audit_table.html")]
pub struct AuditTablePartial {
    pub logs: Vec<AuditView>,
}

#[derive(Template)]
#[template(path = "docs.html")]
pub struct DocsTemplate {
    pub nav: NavContext,
    pub sample_bucket: String,
}

#[derive(Template)]
#[template(path = "profile.html")]
pub struct ProfileTemplate {
    pub nav: NavContext,
    pub password_algo: String,
    pub last_login: String,
    pub created_at: String,
    pub password_min_length: usize,
    pub message: String,
    pub is_error: bool,
}

pub fn short_ts(raw: &str) -> String {
    if raw.len() >= 19 {
        raw[..19].replace('T', " ")
    } else {
        raw.to_string()
    }
}
