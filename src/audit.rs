use chrono::Utc;
use serde_json::{Map, Value};
use sqlx::SqlitePool;
use tracing::{error, info};
use uuid::Uuid;

/// Keys whose values must NEVER be persisted in audit logs.
const SENSITIVE_KEYS: &[&str] = &[
    "password",
    "password_hash",
    "secret",
    "secret_key",
    "secret_access_key",
    "secretAccessKey",
    "admin_token",
    "token",
    "authorization",
    "cookie",
    "csrf",
    "csrf_token",
    "encryption_key",
];

#[derive(Debug, Clone)]
pub struct AuditEntry<'a> {
    pub actor_user_id: Option<&'a str>,
    pub actor_username: &'a str,
    pub project_id: Option<&'a str>,
    pub action: &'a str,
    pub target_type: &'a str,
    pub target_id: &'a str,
    pub target_name: &'a str,
    pub status: &'a str,
    pub ip_address: &'a str,
    pub user_agent: &'a str,
    pub details: Value,
}

pub fn redact_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut clean = Map::new();
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if SENSITIVE_KEYS
                    .iter()
                    .any(|s| lower.contains(&s.to_ascii_lowercase()))
                {
                    clean.insert(k.clone(), Value::String("[REDACTED]".to_string()));
                } else {
                    clean.insert(k.clone(), redact_json(v));
                }
            }
            Value::Object(clean)
        }
        Value::Array(items) => Value::Array(items.iter().map(redact_json).collect()),
        other => other.clone(),
    }
}

pub async fn record(pool: &SqlitePool, entry: AuditEntry<'_>) {
    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let safe_details = redact_json(&entry.details);
    let details_json = safe_details.to_string();
    let ua_truncated: String = entry.user_agent.chars().take(256).collect();
    let ip_truncated: String = entry.ip_address.chars().take(64).collect();

    let status = match entry.status {
        "success" | "failure" | "denied" => entry.status,
        _ => "success",
    };

    let res = sqlx::query(
        r#"INSERT INTO audit_logs
           (id, actor_user_id, actor_username, project_id, action, target_type, target_id, target_name, status, ip_address, user_agent, details_json, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
    )
    .bind(&id)
    .bind(entry.actor_user_id)
    .bind(entry.actor_username)
    .bind(entry.project_id)
    .bind(entry.action)
    .bind(entry.target_type)
    .bind(entry.target_id)
    .bind(entry.target_name)
    .bind(status)
    .bind(&ip_truncated)
    .bind(&ua_truncated)
    .bind(&details_json)
    .bind(&now)
    .execute(pool)
    .await;

    match res {
        Ok(_) => {
            info!(
                audit_id = %id,
                actor = %entry.actor_username,
                action = %entry.action,
                target_type = %entry.target_type,
                target_id = %entry.target_id,
                status = %status,
                "audit"
            );
        }
        Err(err) => {
            error!(error = %err, action = %entry.action, "Failed to write audit log entry");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redacts_sensitive_fields_recursively() {
        let input = json!({
            "bucket": "app-assets",
            "password": "my-secret-password",
            "nested": {
                "secretAccessKey": "abcdef12345",
                "admin_token": "tok_live_999",
                "ok": true
            }
        });
        let clean = redact_json(&input);
        assert_eq!(clean["bucket"], "app-assets");
        assert_eq!(clean["password"], "[REDACTED]");
        assert_eq!(clean["nested"]["secretAccessKey"], "[REDACTED]");
        assert_eq!(clean["nested"]["admin_token"], "[REDACTED]");
        assert_eq!(clean["nested"]["ok"], true);
    }
}
