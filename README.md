# Tarcin Cloud

**Tarcin Cloud** is a self-hosted, S3-compatible object storage management console built for **Garage v2.6.0** using **Rust, Axum, Tokio, SQLx (SQLite), AWS SDK for Rust, Askama, HTMX, and minimal vanilla JavaScript** — with **zero Node.js runtime or SPA build step**.

## Architecture

- **Backend**: Rust 2021, Axum 0.8, Tokio, Tower HTTP, SQLx 0.8 (bundled SQLite with WAL mode), Serde, Reqwest (rustls), AWS SDK for Rust (`aws-sdk-s3`), Argon2id, legacy `scrypt`, AES-256-GCM, Tracing.
- **Frontend**: Server-rendered Askama HTML5 templates, custom dark navy + teal CSS design system (dark & light themes), self-hosted HTMX 2.0.4, inline SVG Lucide icons, minimal vanilla JS.
- **Garage Integration**: Strictly targets the **Garage Admin API v2.6.0** (`/v2/*` with `Authorization: Bearer <scoped-token>`) on loopback (`http://127.0.0.1:3903`).
- **S3 Object Operations**: Always uses **project-scoped S3 access keys** (`force_path_style = true`, region `garage`) via AWS SDK for Rust — never exposes or falls back to the Garage admin token.
  - Server-side object browser uses `s3.internal_endpoint` (`http://127.0.0.1:3900`).
  - Presigned GET/PUT URLs use `s3.public_endpoint` (`https://s3.tarcin.in`) so AWS SigV4 `Host` signatures validate for external clients.

## Features

1. Server-side authentication & sessions (SHA-256 hashed tokens, `HttpOnly`/`Secure`/`SameSite=Lax` cookies, idle & absolute expiry)
2. Transparent legacy Python **scrypt → Argon2id** password hash migration on login (supports Werkzeug `scrypt:N:r:p$salt$hex`, `scrypt$N$r$p$salt$digest`, and PHC `$scrypt$...`)
3. Role-based dashboards (Administrator cluster/node overview & Developer project workspace)
4. User management (create, search, role toggle, enable/disable, password reset with session revocation)
5. Project management & team RBAC (`viewer`, `developer`, `owner`)
6. Project-level and bucket-level storage quotas enforced in both portal and Garage
7. Bucket provisioning, safe non-destructive reconciliation & drift detection
8. S3 credential creation (shown once, AES-256-GCM encrypted at rest for object browser), zero-downtime rotation, and immediate revocation in Garage
9. S3 object browser (prefix navigation, search, folder creation, upload with quota check, download, delete)
10. Presigned GET and PUT URL generation (max TTL configurable, up to 7 days)
11. Storage usage monitoring & cluster node disk capacity telemetry
12. Searchable, secret-redacted security audit log
13. Integrated developer docs (AWS CLI v2, Python `boto3`, Rust `aws-sdk-s3`, `rclone`)

## Security Controls

- **CSRF protection**: Constant-time verification on every mutation (`X-CSRF-Token` header for HTMX and `_csrf` hidden field for HTML forms).
- **Strict Origin validation**: Rejects cross-origin `Origin`/`Referer` headers and `Sec-Fetch-Site: cross-site` mutations.
- **Login rate limiting & account lockout**: SQLite-backed per-IP and per-username sliding window plus consecutive failure lockout.
- **Secrets hygiene**: `RedactedString` zeroizes secrets on drop and prints `[REDACTED]`; audit log JSON recursively redacts secret/password/token fields; browser `localStorage` stores only theme and sidebar state.
- **Input validation & escaping**: DNS-safe bucket names, path-traversal-blocked object keys, safe relative redirects, parameterized SQLx queries, Askama HTML auto-escaping.
- **Least-privilege Garage admin token**: Scope the token strictly to required `/v2/*` endpoints:
  ```bash
  garage admin-token create --scope \
    GetClusterHealth,GetClusterStatus,ListBuckets,GetBucketInfo,CreateBucket,UpdateBucket,DeleteBucket,AddBucketAlias,RemoveBucketAlias,ListKeys,GetKeyInfo,CreateKey,UpdateKey,DeleteKey,AllowBucketKey,DenyBucketKey \
    tarcin-cloud-portal
  ```

## Existing Infrastructure Target (Proxmox LXC CT 115)

| Component | Value |
|-----------|-------|
| OS | Debian 13 (CT 115, `172.16.0.115`) |
| Garage | v2.6.0 (do **not** reinstall) |
| Garage S3 API | `127.0.0.1:3900` → `https://s3.tarcin.in` |
| Garage Admin API | `127.0.0.1:3903` (private loopback only) |
| Portal | `127.0.0.1:8090` → `https://console.tarcin.in` |
| Region / Style | `garage` / path-style addressing |
| Physical Storage | ~100 GiB |

## Build & Verify

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release --locked
```

## Side-by-Side Migration Procedure (CT 115)

> Do **not** stop the existing Python/Gunicorn portal or switch Nginx until validation passes.

1. **Discover the existing portal and database (read-only)**:
   ```bash
   sudo bash deploy/scripts/inspect-legacy.sh /path/to/legacy.db
   ```
2. **Generate a scoped Garage v2.6.0 admin token** (least privilege, see command above).
3. **Install Tarcin Cloud on loopback port `127.0.0.1:8090`** with backup, dry-run, and migration:
   ```bash
   sudo LEGACY_DB=/path/to/legacy.db ./install.sh
   ```
   Edit `/etc/tarcin-cloud/tarcin-cloud.env` to set `TARCIN_GARAGE_ADMIN_TOKEN`, then:
   ```bash
   sudo systemctl restart tarcin-cloud
   ```
4. **Validate side-by-side** (via SSH tunnel `ssh -L 8090:127.0.0.1:8090 root@172.16.0.115`):
   - Verify `/healthz` and `/readyz` return `200 OK`
   - Log in with an existing Python portal account (verify legacy `scrypt` → `argon2id` upgrade in audit log and `users.password_algo`)
   - Verify projects, memberships, buckets, keys, quotas, and audit logs match
   - Run **Reconcile with Garage** from the admin dashboard
   - Test object upload, download, delete, and presigned URLs against `https://s3.tarcin.in`
5. **Switch Nginx upstream** (`deploy/nginx-console.tarcin.in.conf`):
   ```bash
   sudo nginx -t && sudo systemctl reload nginx
   ```
6. **Upgrades, Backups, and Rollback**:
   - `./backup.sh` — consistent online SQLite backup (`PRAGMA integrity_check`) + config backup (mode `0600`)
   - `./upgrade.sh` — backs up, installs new binary, checks config, restarts, probes `/healthz` & `/readyz`
   - `./rollback.sh` — restores previous binary/static assets (and optionally DB with `RESTORE_DB=...`)

## CLI Commands

```bash
tarcin-cloud serve --config /etc/tarcin-cloud/tarcin-cloud.toml
tarcin-cloud check-config --config /etc/tarcin-cloud/tarcin-cloud.toml
tarcin-cloud bootstrap-admin --username admin --email admin@tarcin.in --password '...'
tarcin-cloud inspect-legacy --source /path/to/legacy.db
tarcin-cloud migrate-legacy --source /path/to/legacy.db --dry-run
tarcin-cloud migrate-legacy --source /path/to/legacy.db
```

## License

Proprietary — Tarcin Cloud.
