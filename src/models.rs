use serde::{Deserialize, Serialize};
use sqlx::FromRow;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SystemRole {
    Admin,
    Developer,
}

impl SystemRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Developer => "developer",
        }
    }

    pub fn from_db(s: &str) -> Self {
        if s.eq_ignore_ascii_case("admin") {
            Self::Admin
        } else {
            Self::Developer
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProjectRole {
    Viewer,
    Developer,
    Owner,
}

impl ProjectRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Developer => "developer",
            Self::Owner => "owner",
        }
    }

    pub fn from_db(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "owner" | "admin" => Self::Owner,
            "developer" | "editor" | "write" | "member" => Self::Developer,
            _ => Self::Viewer,
        }
    }

    pub fn can_write_objects(&self) -> bool {
        matches!(self, Self::Developer | Self::Owner)
    }

    pub fn can_manage_project(&self) -> bool {
        matches!(self, Self::Owner)
    }

    pub fn can_manage_keys(&self) -> bool {
        matches!(self, Self::Developer | Self::Owner)
    }
}

#[derive(Debug, Clone, FromRow)]
pub struct User {
    pub id: String,
    pub username: String,
    pub email: String,
    pub full_name: String,
    pub password_hash: String,
    pub password_algo: String,
    pub role: String,
    pub is_active: i64,
    pub must_change_password: i64,
    pub failed_login_count: i64,
    pub locked_until: Option<String>,
    pub last_login_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub legacy_id: Option<String>,
}

impl User {
    pub fn is_admin(&self) -> bool {
        self.role.eq_ignore_ascii_case("admin")
    }

    pub fn active(&self) -> bool {
        self.is_active == 1
    }

    pub fn display_name(&self) -> &str {
        if self.full_name.trim().is_empty() {
            &self.username
        } else {
            &self.full_name
        }
    }
}

#[derive(Debug, Clone, FromRow)]
pub struct Project {
    pub id: String,
    pub name: String,
    pub slug: String,
    pub description: String,
    pub quota_bytes: i64,
    pub max_buckets: i64,
    pub is_active: i64,
    pub created_by: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub legacy_id: Option<String>,
}

#[derive(Debug, Clone, FromRow)]
pub struct ProjectSummary {
    pub id: String,
    pub name: String,
    pub slug: String,
    pub description: String,
    pub quota_bytes: i64,
    pub max_buckets: i64,
    pub is_active: i64,
    pub bucket_count: i64,
    pub member_count: i64,
    pub key_count: i64,
    pub used_bytes: i64,
    pub object_count: i64,
    pub created_at: String,
}

impl ProjectSummary {
    pub fn usage_pct(&self) -> f64 {
        if self.quota_bytes <= 0 {
            return 0.0;
        }
        ((self.used_bytes as f64 / self.quota_bytes as f64) * 100.0).min(100.0)
    }

    pub fn usage_pct_int(&self) -> i64 {
        self.usage_pct().round() as i64
    }

    pub fn quota_level(&self) -> &'static str {
        let p = self.usage_pct();
        if p >= 90.0 {
            "danger"
        } else if p >= 75.0 {
            "warning"
        } else {
            "ok"
        }
    }
}

#[derive(Debug, Clone, FromRow)]
pub struct ProjectMemberView {
    pub id: String,
    pub project_id: String,
    pub user_id: String,
    pub username: String,
    pub email: String,
    pub full_name: String,
    pub system_role: String,
    pub role: String,
    pub created_at: String,
}

#[derive(Debug, Clone, FromRow)]
pub struct Bucket {
    pub id: String,
    pub project_id: String,
    pub name: String,
    pub garage_bucket_id: Option<String>,
    pub description: String,
    pub region: String,
    pub quota_bytes: Option<i64>,
    pub max_objects: Option<i64>,
    pub cached_bytes: i64,
    pub cached_objects: i64,
    pub unfinished_multipart_bytes: i64,
    pub website_enabled: i64,
    pub sync_status: String,
    pub sync_error: Option<String>,
    pub last_synced_at: Option<String>,
    pub created_by: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub legacy_id: Option<String>,
}

#[derive(Debug, Clone, FromRow)]
pub struct BucketView {
    pub id: String,
    pub project_id: String,
    pub project_name: String,
    pub project_slug: String,
    pub name: String,
    pub garage_bucket_id: Option<String>,
    pub description: String,
    pub region: String,
    pub quota_bytes: Option<i64>,
    pub max_objects: Option<i64>,
    pub cached_bytes: i64,
    pub cached_objects: i64,
    pub unfinished_multipart_bytes: i64,
    pub website_enabled: i64,
    pub sync_status: String,
    pub sync_error: Option<String>,
    pub last_synced_at: Option<String>,
    pub key_count: i64,
    pub created_at: String,
}

impl BucketView {
    pub fn has_quota(&self) -> bool {
        self.quota_bytes.unwrap_or(0) > 0
    }

    pub fn usage_pct_int(&self) -> i64 {
        match self.quota_bytes {
            Some(q) if q > 0 => ((self.cached_bytes as f64 / q as f64) * 100.0)
                .min(100.0)
                .round() as i64,
            _ => 0,
        }
    }

    pub fn quota_level(&self) -> &'static str {
        let p = self.usage_pct_int();
        if p >= 90 {
            "danger"
        } else if p >= 75 {
            "warning"
        } else {
            "ok"
        }
    }
}

#[derive(Debug, Clone, FromRow)]
pub struct AccessKeyRow {
    pub id: String,
    pub project_id: String,
    pub name: String,
    pub access_key_id: String,
    pub secret_key_ciphertext: Option<String>,
    pub secret_key_nonce: Option<String>,
    pub secret_key_last4: String,
    pub status: String,
    pub expires_at: Option<String>,
    pub rotated_from_id: Option<String>,
    pub created_by: Option<String>,
    pub last_used_at: Option<String>,
    pub revoked_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub legacy_id: Option<String>,
}

#[derive(Debug, Clone, FromRow)]
pub struct AccessKeyView {
    pub id: String,
    pub project_id: String,
    pub project_name: String,
    pub name: String,
    pub access_key_id: String,
    pub secret_key_last4: String,
    pub has_encrypted_secret: i64,
    pub status: String,
    pub expires_at: Option<String>,
    pub last_used_at: Option<String>,
    pub revoked_at: Option<String>,
    pub bucket_count: i64,
    pub bucket_names: String,
    pub created_at: String,
}

#[derive(Debug, Clone, FromRow)]
pub struct BucketKeyPermView {
    pub id: String,
    pub bucket_id: String,
    pub bucket_name: String,
    pub access_key_row_id: String,
    pub access_key_id: String,
    pub key_name: String,
    pub key_status: String,
    pub can_read: i64,
    pub can_write: i64,
    pub can_owner: i64,
}

#[derive(Debug, Clone, FromRow)]
pub struct AuditLogRow {
    pub id: String,
    pub actor_user_id: Option<String>,
    pub actor_username: String,
    pub project_id: Option<String>,
    pub project_name: Option<String>,
    pub action: String,
    pub target_type: String,
    pub target_id: String,
    pub target_name: String,
    pub status: String,
    pub ip_address: String,
    pub user_agent: String,
    pub details_json: String,
    pub created_at: String,
}

/// Format byte counts in human-readable binary units (KiB, MiB, GiB, TiB).
pub fn format_bytes(bytes: i64) -> String {
    let b = bytes.max(0) as f64;
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;
    if b >= TIB {
        format!("{:.2} TiB", b / TIB)
    } else if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{} B", bytes.max(0))
    }
}

/// Convert GiB (possibly fractional) to bytes safely.
pub fn gib_to_bytes(gib: f64) -> i64 {
    if !gib.is_finite() || gib < 0.0 {
        return 0;
    }
    (gib * 1024.0 * 1024.0 * 1024.0).round() as i64
}

pub fn bytes_to_gib_string(bytes: i64) -> String {
    let gib = bytes.max(0) as f64 / (1024.0 * 1024.0 * 1024.0);
    if (gib - gib.round()).abs() < 0.001 {
        format!("{:.0}", gib.round())
    } else {
        format!("{gib:.2}")
    }
}
