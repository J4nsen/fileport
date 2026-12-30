//! Persistence. Works on SQLite and PostgreSQL through sqlx's `Any` driver.
//!
//! All SQL lives in this module and sticks to a subset both databases
//! understand: `$n` placeholders, `BIGINT`/`TEXT` columns, timestamps as
//! Unix seconds. Only the schema migrations differ per backend.

use std::str::FromStr;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Serialize;
use sqlx::any::{AnyPoolOptions, AnyRow};
use sqlx::migrate::Migrator;
use sqlx::{AnyPool, AssertSqlSafe, Row};

static MIGRATIONS_SQLITE: Migrator = sqlx::migrate!("./migrations/sqlite");
static MIGRATIONS_POSTGRES: Migrator = sqlx::migrate!("./migrations/postgres");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Sqlite,
    Postgres,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ShareKind {
    /// Recipients can download the shared file or folder.
    Download,
    /// Recipients can upload into the shared folder, and nothing else.
    Drop,
}

impl ShareKind {
    pub const ALL: [ShareKind; 2] = [ShareKind::Download, ShareKind::Drop];

    pub fn as_str(self) -> &'static str {
        match self {
            ShareKind::Download => "download",
            ShareKind::Drop => "drop",
        }
    }
}

impl FromStr for ShareKind {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "download" => Ok(ShareKind::Download),
            "drop" => Ok(ShareKind::Drop),
            other => bail!("unknown share kind {other:?}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Share {
    pub id: String,
    pub kind: ShareKind,
    pub mount: String,
    pub path: String,
    pub is_dir: bool,
    pub label: String,
    pub password_hash: Option<String>,
    pub expires_at: Option<i64>,
    pub max_downloads: Option<i64>,
    pub download_count: i64,
    pub drop_max_file_bytes: Option<i64>,
    pub drop_max_total_bytes: Option<i64>,
    pub drop_max_files: Option<i64>,
    pub upload_count: i64,
    pub upload_bytes: i64,
    pub created_by: String,
    pub created_by_name: String,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
    /// The share token, encrypted (see `TokenVault`). `None` for shares
    /// created before links were kept.
    pub token_sealed: Option<String>,
    /// Kinds of the optional deliveries switched on for this share, see
    /// [`crate::delivery`].
    pub deliveries: Vec<String>,
}

/// The stored form of [`Share::deliveries`].
fn join_deliveries(kinds: &[String]) -> String {
    kinds.join(",")
}

fn split_deliveries(stored: &str) -> Vec<String> {
    stored
        .split(',')
        .filter(|kind| !kind.is_empty())
        .map(str::to_owned)
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ShareStatus {
    Active,
    Expired,
    Exhausted,
    Revoked,
}

impl ShareStatus {
    pub const ALL: [ShareStatus; 4] = [
        ShareStatus::Active,
        ShareStatus::Expired,
        ShareStatus::Exhausted,
        ShareStatus::Revoked,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ShareStatus::Active => "active",
            ShareStatus::Expired => "expired",
            ShareStatus::Exhausted => "exhausted",
            ShareStatus::Revoked => "revoked",
        }
    }
}

impl Share {
    /// [`Db::count_shares`] decides the same in SQL.
    pub fn status(&self, now: i64) -> ShareStatus {
        if self.revoked_at.is_some() {
            ShareStatus::Revoked
        } else if self.expires_at.is_some_and(|t| t <= now) {
            ShareStatus::Expired
        } else if self.downloads_exhausted() {
            ShareStatus::Exhausted
        } else {
            ShareStatus::Active
        }
    }

    pub fn downloads_exhausted(&self) -> bool {
        self.kind == ShareKind::Download
            && self
                .max_downloads
                .is_some_and(|max| self.download_count >= max)
    }

    fn from_row(row: &AnyRow) -> Result<Share> {
        Ok(Share {
            id: row.try_get("id")?,
            kind: row.try_get::<String, _>("kind")?.parse()?,
            mount: row.try_get("mount")?,
            path: row.try_get("path")?,
            is_dir: row.try_get::<i64, _>("is_dir")? != 0,
            label: row.try_get("label")?,
            password_hash: row.try_get("password_hash")?,
            expires_at: row.try_get("expires_at")?,
            max_downloads: row.try_get("max_downloads")?,
            download_count: row.try_get("download_count")?,
            drop_max_file_bytes: row.try_get("drop_max_file_bytes")?,
            drop_max_total_bytes: row.try_get("drop_max_total_bytes")?,
            drop_max_files: row.try_get("drop_max_files")?,
            upload_count: row.try_get("upload_count")?,
            upload_bytes: row.try_get("upload_bytes")?,
            created_by: row.try_get("created_by")?,
            created_by_name: row.try_get("created_by_name")?,
            created_at: row.try_get("created_at")?,
            revoked_at: row.try_get("revoked_at")?,
            token_sealed: row.try_get("token_sealed")?,
            deliveries: split_deliveries(&row.try_get::<String, _>("deliveries")?),
        })
    }
}

/// The mutable settings of a share.
#[derive(Debug, Clone)]
pub struct ShareSettings {
    pub label: String,
    pub password_hash: Option<String>,
    pub expires_at: Option<i64>,
    pub max_downloads: Option<i64>,
    pub drop_max_file_bytes: Option<i64>,
    pub drop_max_total_bytes: Option<i64>,
    pub drop_max_files: Option<i64>,
    pub deliveries: Vec<String>,
}

/// How an administrator logged in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginMethod {
    Oidc,
    /// User name and password of a user from the configuration.
    Local,
}

impl LoginMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            LoginMethod::Oidc => "oidc",
            LoginMethod::Local => "local",
        }
    }
}

impl FromStr for LoginMethod {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "oidc" => Ok(LoginMethod::Oidc),
            "local" => Ok(LoginMethod::Local),
            other => bail!("unknown login method {other:?}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Session {
    pub id_hash: String,
    pub method: LoginMethod,
    /// For a password login, what identifies the password the session was
    /// started with (see `LocalUsers`); empty otherwise.
    pub credential: String,
    pub subject: String,
    pub name: String,
    pub email: String,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone)]
pub struct OidcFlow {
    pub nonce: String,
    pub pkce_verifier: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditEntry {
    pub id: i64,
    pub ts: i64,
    pub actor: String,
    pub action: String,
    pub share_id: Option<String>,
    pub ip: String,
    pub detail: String,
}

/// Builds a `SELECT` over all share columns as a string literal, so that
/// every query stays a compile-time constant.
macro_rules! select_shares {
    ($tail:literal) => {
        concat!(
            "SELECT id, kind, mount, path, is_dir, label, password_hash, expires_at, \
             max_downloads, download_count, drop_max_file_bytes, drop_max_total_bytes, \
             drop_max_files, upload_count, upload_bytes, created_by, created_by_name, \
             created_at, revoked_at, token_sealed, deliveries FROM shares ",
            $tail
        )
    };
}

#[derive(Clone)]
pub struct Db {
    pool: AnyPool,
    backend: Backend,
}

impl Db {
    /// Connects and brings the schema up to date.
    pub async fn connect(url: &str, max_connections: u32) -> Result<Db> {
        sqlx::any::install_default_drivers();
        let (backend, url) = if url.starts_with("sqlite:") {
            // Create the database file on first start.
            let url = if url.contains('?') || url.contains(":memory:") {
                url.to_owned()
            } else {
                format!("{url}?mode=rwc")
            };
            (Backend::Sqlite, url)
        } else if url.starts_with("postgres://") || url.starts_with("postgresql://") {
            (Backend::Postgres, url.to_owned())
        } else {
            bail!("unsupported database URL scheme");
        };

        let pool = AnyPoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(Duration::from_secs(10))
            .after_connect(move |conn, _meta| {
                Box::pin(async move {
                    if backend == Backend::Sqlite {
                        for pragma in [
                            "PRAGMA journal_mode = WAL",
                            "PRAGMA synchronous = NORMAL",
                            "PRAGMA busy_timeout = 5000",
                            "PRAGMA foreign_keys = ON",
                        ] {
                            sqlx::query(pragma).execute(&mut *conn).await?;
                        }
                    }
                    Ok(())
                })
            })
            .connect(&url)
            .await
            .context("cannot connect to the database")?;

        let migrator = match backend {
            Backend::Sqlite => &MIGRATIONS_SQLITE,
            Backend::Postgres => &MIGRATIONS_POSTGRES,
        };
        migrator
            .run(&pool)
            .await
            .context("database migration failed")?;
        Ok(Db { pool, backend })
    }

    pub fn backend(&self) -> Backend {
        self.backend
    }

    pub async fn ping(&self) -> Result<()> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }

    // ---- shares -----------------------------------------------------------

    pub async fn insert_share(&self, share: &Share, token_hash: &str) -> Result<()> {
        sqlx::query(
            "INSERT INTO shares (id, token_hash, kind, mount, path, is_dir, label, password_hash, \
             expires_at, max_downloads, download_count, drop_max_file_bytes, drop_max_total_bytes, \
             drop_max_files, upload_count, upload_bytes, created_by, created_by_name, created_at, \
             revoked_at, token_sealed, deliveries) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, \
             $18, $19, $20, $21, $22)",
        )
        .bind(&share.id)
        .bind(token_hash)
        .bind(share.kind.as_str())
        .bind(&share.mount)
        .bind(&share.path)
        .bind(i64::from(share.is_dir))
        .bind(&share.label)
        .bind(&share.password_hash)
        .bind(share.expires_at)
        .bind(share.max_downloads)
        .bind(share.download_count)
        .bind(share.drop_max_file_bytes)
        .bind(share.drop_max_total_bytes)
        .bind(share.drop_max_files)
        .bind(share.upload_count)
        .bind(share.upload_bytes)
        .bind(&share.created_by)
        .bind(&share.created_by_name)
        .bind(share.created_at)
        .bind(share.revoked_at)
        .bind(&share.token_sealed)
        .bind(join_deliveries(&share.deliveries))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn share_by_id(&self, id: &str) -> Result<Option<Share>> {
        let row = sqlx::query(select_shares!("WHERE id = $1"))
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(Share::from_row).transpose()
    }

    pub async fn share_by_token_hash(&self, token_hash: &str) -> Result<Option<Share>> {
        let row = sqlx::query(select_shares!("WHERE token_hash = $1"))
            .bind(token_hash)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(Share::from_row).transpose()
    }

    /// Newest first.
    pub async fn list_shares(&self, limit: i64) -> Result<Vec<Share>> {
        let rows = sqlx::query(select_shares!("ORDER BY created_at DESC, id LIMIT $1"))
            .bind(limit)
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(Share::from_row).collect()
    }

    pub async fn update_share(&self, id: &str, s: &ShareSettings) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE shares SET label = $1, password_hash = $2, expires_at = $3, max_downloads = $4, \
             drop_max_file_bytes = $5, drop_max_total_bytes = $6, drop_max_files = $7, \
             deliveries = $8 WHERE id = $9",
        )
        .bind(&s.label)
        .bind(&s.password_hash)
        .bind(s.expires_at)
        .bind(s.max_downloads)
        .bind(s.drop_max_file_bytes)
        .bind(s.drop_max_total_bytes)
        .bind(s.drop_max_files)
        .bind(join_deliveries(&s.deliveries))
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Replaces the secret of a share; the old link stops working.
    pub async fn rotate_share_token(
        &self,
        id: &str,
        token_hash: &str,
        token_sealed: &str,
    ) -> Result<bool> {
        let result =
            sqlx::query("UPDATE shares SET token_hash = $1, token_sealed = $2 WHERE id = $3")
                .bind(token_hash)
                .bind(token_sealed)
                .bind(id)
                .execute(&self.pool)
                .await?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn revoke_share(&self, id: &str, now: i64) -> Result<bool> {
        let result =
            sqlx::query("UPDATE shares SET revoked_at = $1 WHERE id = $2 AND revoked_at IS NULL")
                .bind(now)
                .bind(id)
                .execute(&self.pool)
                .await?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn delete_share(&self, id: &str) -> Result<bool> {
        let result = sqlx::query("DELETE FROM shares WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// How many shares of each kind are in each status, for the metrics.
    /// Combinations without shares are left out.
    pub async fn count_shares(&self, now: i64) -> Result<Vec<(ShareKind, ShareStatus, u64)>> {
        // The same order of checks as in `Share::status`.
        let rows = sqlx::query(
            "SELECT kind,              CASE WHEN revoked_at IS NOT NULL THEN 'revoked'                   WHEN expires_at IS NOT NULL AND expires_at <= $1 THEN 'expired'                   WHEN kind = 'download' AND max_downloads IS NOT NULL                        AND download_count >= max_downloads THEN 'exhausted'                   ELSE 'active' END AS status,              COUNT(*) AS shares              FROM shares GROUP BY 1, 2",
        )
        .bind(now)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let status = row.try_get::<String, _>("status")?;
                let status = ShareStatus::ALL
                    .into_iter()
                    .find(|s| s.as_str() == status)
                    .with_context(|| format!("unknown share status {status:?}"))?;
                Ok((
                    row.try_get::<String, _>("kind")?.parse()?,
                    status,
                    row.try_get::<i64, _>("shares")?.max(0) as u64,
                ))
            })
            .collect()
    }

    /// Atomically counts one download. Returns false if the share has no
    /// downloads left (or vanished), in which case nothing must be served.
    pub async fn count_download(&self, id: &str) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE shares SET download_count = download_count + 1 \
             WHERE id = $1 AND revoked_at IS NULL \
             AND (max_downloads IS NULL OR download_count < max_downloads)",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Atomically reserves room for one upload of up to `bytes` bytes.
    /// Returns false if that would exceed the share's quota.
    pub async fn reserve_upload(&self, id: &str, bytes: i64) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE shares SET upload_count = upload_count + 1, upload_bytes = upload_bytes + $1 \
             WHERE id = $2 AND revoked_at IS NULL \
             AND (drop_max_files IS NULL OR upload_count < drop_max_files) \
             AND (drop_max_total_bytes IS NULL OR upload_bytes + $1 <= drop_max_total_bytes)",
        )
        .bind(bytes)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Settles a reservation made by [`Db::reserve_upload`]: with
    /// `Some(actual)` the upload succeeded and used `actual` bytes, with
    /// `None` it failed and the reservation is released.
    pub async fn settle_upload(&self, id: &str, reserved: i64, actual: Option<i64>) -> Result<()> {
        let (count_delta, bytes_delta) = match actual {
            Some(actual) => (0, actual - reserved),
            None => (-1, -reserved),
        };
        sqlx::query(
            "UPDATE shares SET upload_count = upload_count + $1, upload_bytes = upload_bytes + $2 \
             WHERE id = $3",
        )
        .bind(count_delta as i64)
        .bind(bytes_delta)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    // ---- admin sessions ---------------------------------------------------

    pub async fn insert_session(&self, s: &Session) -> Result<()> {
        sqlx::query(
            "INSERT INTO admin_sessions \
             (id_hash, method, credential, subject, name, email, created_at, last_seen_at, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(&s.id_hash)
        .bind(s.method.as_str())
        .bind(&s.credential)
        .bind(&s.subject)
        .bind(&s.name)
        .bind(&s.email)
        .bind(s.created_at)
        .bind(s.last_seen_at)
        .bind(s.expires_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn session(&self, id_hash: &str) -> Result<Option<Session>> {
        let row = sqlx::query(
            "SELECT id_hash, method, credential, subject, name, email, created_at, last_seen_at, \
             expires_at FROM admin_sessions WHERE id_hash = $1",
        )
        .bind(id_hash)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else { return Ok(None) };
        Ok(Some(Session {
            id_hash: row.try_get("id_hash")?,
            method: LoginMethod::from_str(&row.try_get::<String, _>("method")?)?,
            credential: row.try_get("credential")?,
            subject: row.try_get("subject")?,
            name: row.try_get("name")?,
            email: row.try_get("email")?,
            created_at: row.try_get("created_at")?,
            last_seen_at: row.try_get("last_seen_at")?,
            expires_at: row.try_get("expires_at")?,
        }))
    }

    pub async fn touch_session(&self, id_hash: &str, now: i64) -> Result<()> {
        sqlx::query("UPDATE admin_sessions SET last_seen_at = $1 WHERE id_hash = $2")
            .bind(now)
            .bind(id_hash)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn delete_session(&self, id_hash: &str) -> Result<()> {
        sqlx::query("DELETE FROM admin_sessions WHERE id_hash = $1")
            .bind(id_hash)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Removes sessions past their absolute expiry or idle for too long.
    pub async fn delete_stale_sessions(&self, now: i64, idle_cutoff: i64) -> Result<u64> {
        let result =
            sqlx::query("DELETE FROM admin_sessions WHERE expires_at <= $1 OR last_seen_at <= $2")
                .bind(now)
                .bind(idle_cutoff)
                .execute(&self.pool)
                .await?;
        Ok(result.rows_affected())
    }

    // ---- OIDC login flows -------------------------------------------------

    pub async fn insert_oidc_flow(&self, state_hash: &str, flow: &OidcFlow) -> Result<()> {
        sqlx::query(
            "INSERT INTO oidc_flows (state_hash, nonce, pkce_verifier, created_at) VALUES ($1, $2, $3, $4)",
        )
        .bind(state_hash)
        .bind(&flow.nonce)
        .bind(&flow.pkce_verifier)
        .bind(flow.created_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Fetches and deletes a flow, so every `state` value works only once.
    pub async fn take_oidc_flow(&self, state_hash: &str) -> Result<Option<OidcFlow>> {
        let row = sqlx::query(
            "DELETE FROM oidc_flows WHERE state_hash = $1 RETURNING nonce, pkce_verifier, created_at",
        )
        .bind(state_hash)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else { return Ok(None) };
        Ok(Some(OidcFlow {
            nonce: row.try_get("nonce")?,
            pkce_verifier: row.try_get("pkce_verifier")?,
            created_at: row.try_get("created_at")?,
        }))
    }

    pub async fn delete_oidc_flows_before(&self, cutoff: i64) -> Result<u64> {
        let result = sqlx::query("DELETE FROM oidc_flows WHERE created_at < $1")
            .bind(cutoff)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected())
    }

    // ---- audit log --------------------------------------------------------

    pub async fn insert_audit(
        &self,
        ts: i64,
        actor: &str,
        action: &str,
        share_id: Option<&str>,
        ip: &str,
        detail: &str,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO audit_log (ts, actor, action, share_id, ip, detail) VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(ts)
        .bind(actor)
        .bind(action)
        .bind(share_id)
        .bind(ip)
        .bind(detail)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Newest first; `before` is an entry id for paging.
    pub async fn list_audit(
        &self,
        share_id: Option<&str>,
        before: Option<i64>,
        limit: i64,
    ) -> Result<Vec<AuditEntry>> {
        let before = before.unwrap_or(i64::MAX);
        let rows = match share_id {
            Some(share_id) => {
                sqlx::query(
                    "SELECT id, ts, actor, action, share_id, ip, detail FROM audit_log \
                     WHERE share_id = $1 AND id < $2 ORDER BY id DESC LIMIT $3",
                )
                .bind(share_id)
                .bind(before)
                .bind(limit)
                .fetch_all(&self.pool)
                .await?
            }
            None => {
                sqlx::query(
                    "SELECT id, ts, actor, action, share_id, ip, detail FROM audit_log \
                     WHERE id < $1 ORDER BY id DESC LIMIT $2",
                )
                .bind(before)
                .bind(limit)
                .fetch_all(&self.pool)
                .await?
            }
        };
        rows.iter()
            .map(|row| {
                Ok(AuditEntry {
                    id: row.try_get("id")?,
                    ts: row.try_get("ts")?,
                    actor: row.try_get("actor")?,
                    action: row.try_get("action")?,
                    share_id: row.try_get("share_id")?,
                    ip: row.try_get("ip")?,
                    detail: row.try_get("detail")?,
                })
            })
            .collect()
    }

    pub async fn delete_audit_before(&self, cutoff: i64) -> Result<u64> {
        let result = sqlx::query("DELETE FROM audit_log WHERE ts < $1")
            .bind(cutoff)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected())
    }

    // ---- file checksums ---------------------------------------------------
    //
    // See `crate::checksums`. These statements are built at run time, as the
    // number of their placeholders varies; nothing but placeholders goes
    // into them.

    /// The stored checksums of the files with the given ids, for those that
    /// have one.
    pub async fn file_checksums(&self, ids: &[String]) -> Result<Vec<(String, u32)>> {
        let mut found = Vec::new();
        for chunk in ids.chunks(CHECKSUM_BATCH) {
            let placeholders: Vec<String> = (1..=chunk.len()).map(|n| format!("${n}")).collect();
            let sql = format!(
                "SELECT id, crc32 FROM file_checksums WHERE id IN ({})",
                placeholders.join(", ")
            );
            let mut query = sqlx::query(AssertSqlSafe(sql));
            for id in chunk {
                query = query.bind(id.as_str());
            }
            for row in query.fetch_all(&self.pool).await? {
                let crc = u32::try_from(row.try_get::<i64, _>("crc32")?)
                    .context("stored checksum out of range")?;
                found.push((row.try_get("id")?, crc));
            }
        }
        Ok(found)
    }

    /// Stores checksums, or confirms the ones already stored.
    pub async fn save_file_checksums(&self, entries: &[(String, u32)], now: i64) -> Result<()> {
        // One statement must not name a row twice, and replicas saving the
        // same files must lock their rows in the same order.
        let mut entries: Vec<&(String, u32)> = entries.iter().collect();
        entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        entries.dedup_by(|a, b| a.0 == b.0);
        for chunk in entries.chunks(CHECKSUM_BATCH) {
            let rows: Vec<String> = (0..chunk.len())
                .map(|i| format!("(${}, ${}, $1)", 2 * i + 2, 2 * i + 3))
                .collect();
            let sql = format!(
                "INSERT INTO file_checksums (id, crc32, seen_at) VALUES {} \
                 ON CONFLICT (id) DO UPDATE SET crc32 = excluded.crc32, seen_at = excluded.seen_at",
                rows.join(", ")
            );
            let mut query = sqlx::query(AssertSqlSafe(sql)).bind(now);
            for (id, crc) in chunk {
                query = query.bind(id.as_str()).bind(i64::from(*crc));
            }
            query.execute(&self.pool).await?;
        }
        Ok(())
    }

    pub async fn delete_file_checksums_before(&self, cutoff: i64) -> Result<u64> {
        let result = sqlx::query("DELETE FROM file_checksums WHERE seen_at < $1")
            .bind(cutoff)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected())
    }
}

/// Rows per statement when reading or writing file checksums.
const CHECKSUM_BATCH: usize = 500;
