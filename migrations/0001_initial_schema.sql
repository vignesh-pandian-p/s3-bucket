-- Tarcin Cloud initial SQLite schema (WAL mode recommended)
-- Preserves legacy IDs for idempotent Python portal migration & reconciliation.

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY NOT NULL,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    full_name TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL,
    password_algo TEXT NOT NULL DEFAULT 'argon2id' CHECK (password_algo IN ('argon2id', 'scrypt_legacy')),
    role TEXT NOT NULL DEFAULT 'developer' CHECK (role IN ('admin', 'developer')),
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    must_change_password INTEGER NOT NULL DEFAULT 0 CHECK (must_change_password IN (0, 1)),
    failed_login_count INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    last_login_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    legacy_id TEXT UNIQUE
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL,
    ip_address TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE COLLATE NOCASE,
    description TEXT NOT NULL DEFAULT '',
    quota_bytes INTEGER NOT NULL DEFAULT 10737418240 CHECK (quota_bytes >= 0),
    max_buckets INTEGER NOT NULL DEFAULT 10 CHECK (max_buckets >= 0),
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    legacy_id TEXT UNIQUE
);

CREATE TABLE IF NOT EXISTS project_members (
    id TEXT PRIMARY KEY NOT NULL,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL DEFAULT 'developer' CHECK (role IN ('owner', 'developer', 'viewer')),
    created_at TEXT NOT NULL,
    UNIQUE(project_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_project_members_user ON project_members(user_id);
CREATE INDEX IF NOT EXISTS idx_project_members_project ON project_members(project_id);

CREATE TABLE IF NOT EXISTS buckets (
    id TEXT PRIMARY KEY NOT NULL,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE RESTRICT,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    garage_bucket_id TEXT UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    region TEXT NOT NULL DEFAULT 'garage',
    quota_bytes INTEGER CHECK (quota_bytes IS NULL OR quota_bytes >= 0),
    max_objects INTEGER CHECK (max_objects IS NULL OR max_objects >= 0),
    cached_bytes INTEGER NOT NULL DEFAULT 0 CHECK (cached_bytes >= 0),
    cached_objects INTEGER NOT NULL DEFAULT 0 CHECK (cached_objects >= 0),
    unfinished_multipart_bytes INTEGER NOT NULL DEFAULT 0 CHECK (unfinished_multipart_bytes >= 0),
    website_enabled INTEGER NOT NULL DEFAULT 0 CHECK (website_enabled IN (0, 1)),
    sync_status TEXT NOT NULL DEFAULT 'pending' CHECK (sync_status IN ('synced', 'pending', 'drift', 'error')),
    sync_error TEXT,
    last_synced_at TEXT,
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    legacy_id TEXT UNIQUE
);

CREATE INDEX IF NOT EXISTS idx_buckets_project ON buckets(project_id);
CREATE INDEX IF NOT EXISTS idx_buckets_sync_status ON buckets(sync_status);

CREATE TABLE IF NOT EXISTS access_keys (
    id TEXT PRIMARY KEY NOT NULL,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE RESTRICT,
    name TEXT NOT NULL,
    access_key_id TEXT NOT NULL UNIQUE,
    secret_key_ciphertext TEXT,
    secret_key_nonce TEXT,
    secret_key_last4 TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'rotated', 'revoked', 'expired')),
    expires_at TEXT,
    rotated_from_id TEXT REFERENCES access_keys(id) ON DELETE SET NULL,
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    last_used_at TEXT,
    revoked_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    legacy_id TEXT UNIQUE
);

CREATE INDEX IF NOT EXISTS idx_access_keys_project ON access_keys(project_id);
CREATE INDEX IF NOT EXISTS idx_access_keys_status ON access_keys(status);

CREATE TABLE IF NOT EXISTS bucket_key_permissions (
    id TEXT PRIMARY KEY NOT NULL,
    bucket_id TEXT NOT NULL REFERENCES buckets(id) ON DELETE CASCADE,
    access_key_row_id TEXT NOT NULL REFERENCES access_keys(id) ON DELETE CASCADE,
    can_read INTEGER NOT NULL DEFAULT 1 CHECK (can_read IN (0, 1)),
    can_write INTEGER NOT NULL DEFAULT 0 CHECK (can_write IN (0, 1)),
    can_owner INTEGER NOT NULL DEFAULT 0 CHECK (can_owner IN (0, 1)),
    created_at TEXT NOT NULL,
    UNIQUE(bucket_id, access_key_row_id)
);

CREATE INDEX IF NOT EXISTS idx_bkp_bucket ON bucket_key_permissions(bucket_id);
CREATE INDEX IF NOT EXISTS idx_bkp_key ON bucket_key_permissions(access_key_row_id);

CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY NOT NULL,
    actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    actor_username TEXT NOT NULL DEFAULT 'system',
    project_id TEXT REFERENCES projects(id) ON DELETE SET NULL,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL DEFAULT '',
    target_id TEXT NOT NULL DEFAULT '',
    target_name TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'success' CHECK (status IN ('success', 'failure', 'denied')),
    ip_address TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    legacy_id TEXT UNIQUE
);

CREATE INDEX IF NOT EXISTS idx_audit_created_at ON audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_project ON audit_logs(project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_logs(actor_username);

CREATE TABLE IF NOT EXISTS login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rate_key TEXT NOT NULL,
    attempted_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_login_attempts_key_time ON login_attempts(rate_key, attempted_at);

CREATE TABLE IF NOT EXISTS legacy_migrations (
    id TEXT PRIMARY KEY NOT NULL,
    source_path TEXT NOT NULL,
    source_sha256 TEXT NOT NULL,
    users_imported INTEGER NOT NULL DEFAULT 0,
    projects_imported INTEGER NOT NULL DEFAULT 0,
    memberships_imported INTEGER NOT NULL DEFAULT 0,
    buckets_imported INTEGER NOT NULL DEFAULT 0,
    keys_imported INTEGER NOT NULL DEFAULT 0,
    permissions_imported INTEGER NOT NULL DEFAULT 0,
    audit_logs_imported INTEGER NOT NULL DEFAULT 0,
    notes TEXT NOT NULL DEFAULT '',
    migrated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS storage_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    bucket_id TEXT REFERENCES buckets(id) ON DELETE CASCADE,
    project_id TEXT REFERENCES projects(id) ON DELETE CASCADE,
    bytes_used INTEGER NOT NULL DEFAULT 0,
    object_count INTEGER NOT NULL DEFAULT 0,
    recorded_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_snapshots_time ON storage_snapshots(recorded_at DESC);
