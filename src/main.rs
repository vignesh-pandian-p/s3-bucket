use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use chrono::Utc;
use clap::{Parser, Subcommand};
use tracing::info;
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

use tarcin_cloud::config::AppConfig;
use tarcin_cloud::crypto::hash_password_argon2id;
use tarcin_cloud::db::init_pool;
use tarcin_cloud::garage::GarageClient;
use tarcin_cloud::legacy::{inspect_legacy_db, migrate_legacy_db};
use tarcin_cloud::{build_router, AppState};

#[derive(Parser, Debug)]
#[command(
    name = "tarcin-cloud",
    about = "Tarcin Cloud — Self-hosted Garage S3 management console"
)]
struct Cli {
    /// Path to TOML configuration file
    #[arg(short, long, env = "TARCIN_CONFIG")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Start the HTTP web console server (default)
    Serve,
    /// Validate configuration and database connectivity
    CheckConfig,
    /// Create or ensure an initial administrator account
    BootstrapAdmin {
        #[arg(long, env = "TARCIN_ADMIN_USERNAME")]
        username: String,
        #[arg(long, env = "TARCIN_ADMIN_EMAIL")]
        email: String,
        #[arg(long, env = "TARCIN_ADMIN_PASSWORD")]
        password: String,
        #[arg(long, default_value = "Administrator")]
        full_name: String,
    },
    /// Inspect an existing legacy Python/SQLite portal database (read-only)
    InspectLegacy {
        #[arg(long)]
        source: PathBuf,
    },
    /// Migrate users, projects, memberships, buckets, keys, and audit logs from legacy SQLite DB
    MigrateLegacy {
        #[arg(long)]
        source: PathBuf,
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let _ = dotenvy::dotenv();
    let cli = Cli::parse();
    let cfg = AppConfig::load(cli.config.as_deref())?;

    init_tracing(&cfg);

    match cli.command.unwrap_or(Commands::Serve) {
        Commands::CheckConfig => {
            let pool = init_pool(&cfg.database).await?;
            sqlx::query("SELECT 1").execute(&pool).await?;
            println!("Configuration valid. Bind: {}", cfg.server.bind_addr);
            println!("Database OK: {}", cfg.database.url);
            println!(
                "Garage Admin configured: {}",
                cfg.secrets.garage_admin_token.is_some()
            );
            println!(
                "Encryption key configured: {}",
                cfg.secrets.encryption_key.is_some()
            );
            Ok(())
        }
        Commands::BootstrapAdmin {
            username,
            email,
            password,
            full_name,
        } => {
            let u = tarcin_cloud::validation::validate_username(&username)?;
            let e = tarcin_cloud::validation::validate_email(&email)?;
            tarcin_cloud::validation::validate_password(
                &password,
                cfg.security.password_min_length,
            )?;
            let pool = init_pool(&cfg.database).await?;
            let existing: Option<(String,)> =
                sqlx::query_as("SELECT id FROM users WHERE LOWER(username) = LOWER(?)")
                    .bind(&u)
                    .fetch_optional(&pool)
                    .await?;
            if existing.is_some() {
                println!("Admin user '{u}' already exists; no changes made.");
                return Ok(());
            }
            let pw_hash = hash_password_argon2id(&password)?;
            let now = Utc::now().to_rfc3339();
            sqlx::query(
                r#"INSERT INTO users
                   (id, username, email, full_name, password_hash, password_algo, role, is_active, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, 'argon2id', 'admin', 1, ?, ?)"#,
            )
            .bind(Uuid::new_v4().to_string())
            .bind(&u)
            .bind(&e)
            .bind(&full_name)
            .bind(&pw_hash)
            .bind(&now)
            .bind(&now)
            .execute(&pool)
            .await?;
            println!("Created administrator account '{u}'.");
            Ok(())
        }
        Commands::InspectLegacy { source } => {
            let tables = inspect_legacy_db(&source).await?;
            println!("Legacy DB: {}", source.display());
            for (name, count, cols) in tables {
                println!("  {name} ({count} rows): {}", cols.join(", "));
            }
            Ok(())
        }
        Commands::MigrateLegacy { source, dry_run } => {
            let pool = init_pool(&cfg.database).await?;
            let report =
                migrate_legacy_db(&pool, &source, cfg.secrets.encryption_key.as_ref(), dry_run)
                    .await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        Commands::Serve => {
            let pool = init_pool(&cfg.database).await?;
            let garage = GarageClient::new(&cfg.garage, cfg.secrets.garage_admin_token.clone())
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let bind_addr: SocketAddr = cfg
                .server
                .bind_addr
                .parse()
                .with_context(|| format!("Invalid bind_addr: {}", cfg.server.bind_addr))?;

            let state = AppState {
                pool,
                config: Arc::new(cfg),
                garage,
            };
            let app = build_router(state.clone());

            info!(
                bind = %bind_addr,
                garage_configured = state.garage.is_configured(),
                encryption_key_configured = state.config.secrets.encryption_key.is_some(),
                "Starting Tarcin Cloud server"
            );

            let listener = tokio::net::TcpListener::bind(bind_addr)
                .await
                .with_context(|| format!("Failed to bind {bind_addr}"))?;

            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(shutdown_signal())
            .await
            .context("Server exited unexpectedly")?;
            Ok(())
        }
    }
}

fn init_tracing(cfg: &AppConfig) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        EnvFilter::new(format!(
            "tarcin_cloud={},tower_http=info,warn",
            cfg.logging.level
        ))
    });
    if cfg.logging.json {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    info!("Shutdown signal received; draining connections");
}
