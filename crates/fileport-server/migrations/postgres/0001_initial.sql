CREATE TABLE shares (
    id                   TEXT PRIMARY KEY,
    -- SHA-256 (hex) of the secret in the share URL. The secret itself is
    -- never stored.
    token_hash           TEXT NOT NULL UNIQUE,
    kind                 TEXT NOT NULL CHECK (kind IN ('download', 'drop')),
    mount                TEXT NOT NULL,
    path                 TEXT NOT NULL,
    is_dir               BIGINT NOT NULL,
    label                TEXT NOT NULL DEFAULT '',
    password_hash        TEXT,
    expires_at           BIGINT,
    max_downloads        BIGINT,
    download_count       BIGINT NOT NULL DEFAULT 0,
    drop_max_file_bytes  BIGINT,
    drop_max_total_bytes BIGINT,
    drop_max_files       BIGINT,
    upload_count         BIGINT NOT NULL DEFAULT 0,
    upload_bytes         BIGINT NOT NULL DEFAULT 0,
    created_by           TEXT NOT NULL,
    created_by_name      TEXT NOT NULL,
    created_at           BIGINT NOT NULL,
    revoked_at           BIGINT
);
CREATE INDEX shares_created_at ON shares (created_at);

CREATE TABLE admin_sessions (
    -- SHA-256 (hex) of the session cookie value.
    id_hash      TEXT PRIMARY KEY,
    subject      TEXT NOT NULL,
    name         TEXT NOT NULL,
    email        TEXT NOT NULL,
    created_at   BIGINT NOT NULL,
    last_seen_at BIGINT NOT NULL,
    expires_at   BIGINT NOT NULL
);

CREATE TABLE oidc_flows (
    -- SHA-256 (hex) of the OAuth "state" parameter.
    state_hash    TEXT PRIMARY KEY,
    nonce         TEXT NOT NULL,
    pkce_verifier TEXT NOT NULL,
    created_at    BIGINT NOT NULL
);

CREATE TABLE audit_log (
    id       BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    ts       BIGINT NOT NULL,
    actor    TEXT NOT NULL,
    action   TEXT NOT NULL,
    share_id TEXT,
    ip       TEXT NOT NULL,
    detail   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX audit_log_share ON audit_log (share_id, id);
CREATE INDEX audit_log_ts ON audit_log (ts);
