-- Short, revocable share & embed links for S3 objects (/s/{code})
-- Streams objects through Tarcin Cloud using least-privilege bucket-scoped S3 credentials.

CREATE TABLE IF NOT EXISTS short_links (
    code TEXT PRIMARY KEY NOT NULL,
    bucket_id TEXT NOT NULL REFERENCES buckets(id) ON DELETE CASCADE,
    object_key TEXT NOT NULL,
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    expires_at TEXT,
    is_revoked INTEGER NOT NULL DEFAULT 0 CHECK (is_revoked IN (0, 1)),
    hit_count INTEGER NOT NULL DEFAULT 0,
    last_accessed_at TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_short_links_bucket ON short_links(bucket_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_short_links_expires ON short_links(expires_at);
