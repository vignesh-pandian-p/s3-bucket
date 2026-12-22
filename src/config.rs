use std::fmt;
use std::path::Path;

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Redacted wrapper so secrets never leak via Debug, Display, or tracing logs.
#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct RedactedString(String);

impl RedactedString {
    pub fn new(value: String) -> Self {
        Self(value)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for RedactedString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for RedactedString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AppConfig {
    pub server: ServerConfig,
    pub database: DatabaseConfig,
    pub session: SessionConfig,
    pub security: SecurityConfig,
    pub garage: GarageConfig,
    pub s3: S3Config,
    #[serde(default)]
    pub logging: LoggingConfig,
    #[serde(skip)]
    pub secrets: RuntimeSecrets,
}

#[derive(Debug, Clone, Default)]
pub struct RuntimeSecrets {
    pub garage_admin_token: Option<RedactedString>,
    pub encryption_key: Option<[u8; 32]>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ServerConfig {
    pub bind_addr: String,
    pub public_base_url: String,
    pub allowed_origins: Vec<String>,
    #[serde(default = "default_true")]
    pub trust_proxy_headers: bool,
    #[serde(default = "default_max_upload_bytes")]
    pub max_upload_bytes: usize,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DatabaseConfig {
    pub url: String,
    #[serde(default = "default_max_db_conns")]
    pub max_connections: u32,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SessionConfig {
    #[serde(default = "default_cookie_name")]
    pub cookie_name: String,
    #[serde(default = "default_true")]
    pub cookie_secure: bool,
    #[serde(default = "default_ttl_hours")]
    pub ttl_hours: i64,
    #[serde(default = "default_idle_minutes")]
    pub idle_timeout_minutes: i64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SecurityConfig {
    #[serde(default = "default_enc_key_env")]
    pub encryption_key_env: String,
    #[serde(default = "default_rate_ip")]
    pub login_rate_limit_per_ip: i64,
    #[serde(default = "default_rate_user")]
    pub login_rate_limit_per_user: i64,
    #[serde(default = "default_rate_window")]
    pub login_rate_window_secs: i64,
    #[serde(default = "default_lockout_failures")]
    pub lockout_after_failures: i64,
    #[serde(default = "default_lockout_duration")]
    pub lockout_duration_secs: i64,
    #[serde(default = "default_min_pw_len")]
    pub password_min_length: usize,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct GarageConfig {
    pub admin_endpoint: String,
    #[serde(default = "default_garage_token_env")]
    pub admin_token_env: String,
    #[serde(default = "default_timeout_secs")]
    pub request_timeout_secs: u64,
    #[serde(default = "default_physical_storage")]
    pub physical_storage_bytes: i64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct S3Config {
    pub internal_endpoint: String,
    pub public_endpoint: String,
    #[serde(default = "default_region")]
    pub region: String,
    #[serde(default = "default_true")]
    pub force_path_style: bool,
    #[serde(default = "default_presign_max")]
    pub presign_max_ttl_secs: u64,
    #[serde(default = "default_presign_default")]
    pub presign_default_ttl_secs: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LoggingConfig {
    #[serde(default = "default_log_level")]
    pub level: String,
    #[serde(default)]
    pub json: bool,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
            json: false,
        }
    }
}

fn default_true() -> bool {
    true
}
fn default_max_upload_bytes() -> usize {
    256 * 1024 * 1024
}
fn default_max_db_conns() -> u32 {
    8
}
fn default_cookie_name() -> String {
    "tarcin_session".to_string()
}
fn default_ttl_hours() -> i64 {
    12
}
fn default_idle_minutes() -> i64 {
    120
}
fn default_enc_key_env() -> String {
    "TARCIN_ENCRYPTION_KEY".to_string()
}
fn default_rate_ip() -> i64 {
    15
}
fn default_rate_user() -> i64 {
    8
}
fn default_rate_window() -> i64 {
    900
}
fn default_lockout_failures() -> i64 {
    6
}
fn default_lockout_duration() -> i64 {
    900
}
fn default_min_pw_len() -> usize {
    12
}
fn default_garage_token_env() -> String {
    "TARCIN_GARAGE_ADMIN_TOKEN".to_string()
}
fn default_timeout_secs() -> u64 {
    15
}
fn default_physical_storage() -> i64 {
    100 * 1024 * 1024 * 1024 // 100 GiB
}
fn default_region() -> String {
    "garage".to_string()
}
fn default_presign_max() -> u64 {
    7 * 24 * 3600
}
fn default_presign_default() -> u64 {
    3600
}
fn default_log_level() -> String {
    "info".to_string()
}

impl AppConfig {
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let mut cfg = if let Some(p) = path {
            let content = std::fs::read_to_string(p)
                .with_context(|| format!("Failed to read config file {}", p.display()))?;
            toml::from_str::<AppConfig>(&content)
                .with_context(|| format!("Invalid TOML in {}", p.display()))?
        } else {
            Self::default_dev()
        };

        // Load secrets from environment variables
        let enc_env = std::env::var(&cfg.security.encryption_key_env).ok();
        if let Some(raw) = enc_env.filter(|s| !s.trim().is_empty()) {
            cfg.secrets.encryption_key = Some(parse_encryption_key(raw.trim())?);
        }

        let token_env = std::env::var(&cfg.garage.admin_token_env).ok();
        if let Some(tok) = token_env.filter(|s| !s.trim().is_empty()) {
            cfg.secrets.garage_admin_token = Some(RedactedString::new(tok.trim().to_string()));
        }

        // Optional env overrides for deployment convenience
        if let Ok(bind) = std::env::var("TARCIN_BIND_ADDR") {
            if !bind.trim().is_empty() {
                cfg.server.bind_addr = bind.trim().to_string();
            }
        }
        if let Ok(db_url) = std::env::var("TARCIN_DATABASE_URL") {
            if !db_url.trim().is_empty() {
                cfg.database.url = db_url.trim().to_string();
            }
        }
        if let Ok(ep) = std::env::var("TARCIN_GARAGE_ADMIN_ENDPOINT") {
            if !ep.trim().is_empty() {
                cfg.garage.admin_endpoint = ep.trim().to_string();
            }
        }
        if let Ok(ep) = std::env::var("TARCIN_S3_INTERNAL_ENDPOINT") {
            if !ep.trim().is_empty() {
                cfg.s3.internal_endpoint = ep.trim().to_string();
            }
        }
        if let Ok(ep) = std::env::var("TARCIN_S3_PUBLIC_ENDPOINT") {
            if !ep.trim().is_empty() {
                cfg.s3.public_endpoint = ep.trim().to_string();
            }
        }

        cfg.validate()?;
        Ok(cfg)
    }

    pub fn default_dev() -> Self {
        Self {
            server: ServerConfig {
                bind_addr: "127.0.0.1:8090".to_string(),
                public_base_url: "http://127.0.0.1:8090".to_string(),
                allowed_origins: vec![
                    "http://127.0.0.1:8090".to_string(),
                    "http://localhost:8090".to_string(),
                ],
                trust_proxy_headers: false,
                max_upload_bytes: default_max_upload_bytes(),
            },
            database: DatabaseConfig {
                url: "sqlite://tarcin-cloud.db?mode=rwc".to_string(),
                max_connections: default_max_db_conns(),
            },
            session: SessionConfig {
                cookie_name: default_cookie_name(),
                cookie_secure: false,
                ttl_hours: default_ttl_hours(),
                idle_timeout_minutes: default_idle_minutes(),
            },
            security: SecurityConfig {
                encryption_key_env: default_enc_key_env(),
                login_rate_limit_per_ip: default_rate_ip(),
                login_rate_limit_per_user: default_rate_user(),
                login_rate_window_secs: default_rate_window(),
                lockout_after_failures: default_lockout_failures(),
                lockout_duration_secs: default_lockout_duration(),
                password_min_length: 10,
            },
            garage: GarageConfig {
                admin_endpoint: "http://127.0.0.1:3903".to_string(),
                admin_token_env: default_garage_token_env(),
                request_timeout_secs: default_timeout_secs(),
                physical_storage_bytes: default_physical_storage(),
            },
            s3: S3Config {
                internal_endpoint: "http://127.0.0.1:3900".to_string(),
                public_endpoint: "https://s3.tarcin.in".to_string(),
                region: default_region(),
                force_path_style: true,
                presign_max_ttl_secs: default_presign_max(),
                presign_default_ttl_secs: default_presign_default(),
            },
            logging: LoggingConfig::default(),
            secrets: RuntimeSecrets::default(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.server.bind_addr.trim().is_empty() {
            bail!("server.bind_addr cannot be empty");
        }
        if self.server.allowed_origins.is_empty() {
            bail!("server.allowed_origins must contain at least one origin");
        }
        url::Url::parse(&self.server.public_base_url)
            .context("server.public_base_url must be a valid URL")?;
        for origin in &self.server.allowed_origins {
            url::Url::parse(origin)
                .with_context(|| format!("Invalid allowed_origin URL: {origin}"))?;
        }
        url::Url::parse(&self.garage.admin_endpoint)
            .context("garage.admin_endpoint must be a valid URL")?;
        url::Url::parse(&self.s3.internal_endpoint)
            .context("s3.internal_endpoint must be a valid URL")?;
        url::Url::parse(&self.s3.public_endpoint)
            .context("s3.public_endpoint must be a valid URL")?;

        if self.session.ttl_hours < 1 || self.session.ttl_hours > 24 * 30 {
            bail!("session.ttl_hours must be between 1 and 720");
        }
        if self.security.password_min_length < 8 {
            bail!("security.password_min_length must be at least 8");
        }
        if self.s3.presign_max_ttl_secs == 0 || self.s3.presign_max_ttl_secs > 7 * 24 * 3600 {
            bail!("s3.presign_max_ttl_secs must be between 1 and 604800 (7 days)");
        }

        // Enforce that Garage Admin endpoint is loopback/private, never publicly routed
        let admin_url = url::Url::parse(&self.garage.admin_endpoint)?;
        if admin_url.scheme() == "https" {
            // HTTPS is fine even for non-loopback internal hosts
        } else if let Some(host) = admin_url.host_str() {
            let is_local = host == "127.0.0.1"
                || host == "localhost"
                || host == "::1"
                || host.starts_with("172.16.")
                || host.starts_with("10.")
                || host.starts_with("192.168.");
            if !is_local {
                bail!(
                    "garage.admin_endpoint over plain HTTP must be a loopback or private address"
                );
            }
        }

        Ok(())
    }

    /// Normalize an origin string (scheme://host[:port]) for strict comparison.
    pub fn normalized_allowed_origins(&self) -> Vec<String> {
        self.server
            .allowed_origins
            .iter()
            .filter_map(|o| normalize_origin(o))
            .collect()
    }
}

pub fn normalize_origin(raw: &str) -> Option<String> {
    let parsed = url::Url::parse(raw.trim()).ok()?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let host = parsed.host_str()?;
    match parsed.port() {
        Some(port) => Some(format!("{scheme}://{host}:{port}")),
        None => Some(format!("{scheme}://{host}")),
    }
}

pub fn parse_encryption_key(raw: &str) -> Result<[u8; 32]> {
    if let Ok(bytes) = B64.decode(raw) {
        if bytes.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            return Ok(key);
        }
    }
    if let Ok(bytes) = hex::decode(raw) {
        if bytes.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            return Ok(key);
        }
    }
    bail!("TARCIN_ENCRYPTION_KEY must decode to exactly 32 bytes (base64 or hex)");
}
