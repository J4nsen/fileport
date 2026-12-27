//! Configuration: a TOML file plus a few environment variables for secrets.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;

use anyhow::{Context, Result, bail};
use fileport_core::MountSpec;
use ipnet::IpNet;
use serde::Deserialize;

/// Environment variables that override the corresponding config values, so
/// that secrets can come from a Kubernetes Secret instead of the ConfigMap.
pub const ENV_SECRET_KEY: &str = "FILEPORT_SECRET_KEY";
pub const ENV_DATABASE_URL: &str = "FILEPORT_DATABASE_URL";
pub const ENV_OIDC_CLIENT_SECRET: &str = "FILEPORT_OIDC_CLIENT_SECRET";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    pub database: DatabaseConfig,
    pub oidc: OidcConfig,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub mounts: Vec<MountConfig>,
    /// One section per delivery, for example `[delivery.webdav]`, each with
    /// `enabled` and the delivery's own options. See [`crate::delivery`].
    #[serde(default)]
    pub delivery: BTreeMap<String, toml::Table>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Listener for share links. The only one meant to face the internet.
    #[serde(default = "default_public_listen")]
    pub public_listen: SocketAddr,
    /// Listener for the admin UI and API.
    #[serde(default = "default_admin_listen")]
    pub admin_listen: SocketAddr,
    /// Listener for health checks and metrics. Never expose it.
    #[serde(default = "default_ops_listen")]
    pub ops_listen: SocketAddr,
    /// External base URL of the public listener, e.g. `https://share.example.com`.
    pub public_url: String,
    /// External base URL of the admin listener, e.g. `https://files-admin.example.com`.
    pub admin_url: String,
    /// Networks of reverse proxies whose `X-Forwarded-For` header is trusted.
    #[serde(default)]
    pub trusted_proxies: Vec<IpNet>,
    /// Secret (at least 32 bytes) from which the keys for signing cookies of
    /// the public listener and for encrypting stored share links are
    /// derived. Usually supplied through `FILEPORT_SECRET_KEY`.
    #[serde(default)]
    pub secret_key: String,
    #[serde(default)]
    pub log_format: LogFormat,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseConfig {
    /// `sqlite:///data/fileport.db` or `postgres://user:pass@host/db`.
    /// Usually supplied through `FILEPORT_DATABASE_URL` for PostgreSQL.
    #[serde(default)]
    pub url: String,
    #[serde(default = "default_db_connections")]
    pub max_connections: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    /// Usually supplied through `FILEPORT_OIDC_CLIENT_SECRET`.
    #[serde(default)]
    pub client_secret: String,
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    /// Name of the claim listing the user's groups.
    #[serde(default = "default_groups_claim")]
    pub groups_claim: String,
    /// Members of at least one of these groups may log in.
    ///
    /// `allowed_groups` and `allowed_subjects` together form one allow
    /// list: a user is admitted if they match either. If both are empty,
    /// everyone the provider authenticates is admitted.
    #[serde(default)]
    pub allowed_groups: Vec<String>,
    /// These subjects (`sub` claim) may log in. See `allowed_groups`.
    #[serde(default)]
    pub allowed_subjects: Vec<String>,
    /// A session ends after this many minutes without activity.
    #[serde(default = "default_session_idle_minutes")]
    pub session_idle_minutes: u64,
    /// A session ends after this many hours regardless of activity.
    #[serde(default = "default_session_max_hours")]
    pub session_max_hours: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// Maximum simultaneous connections per listener.
    pub max_connections: usize,
    /// Sustained requests per second allowed per client address on the
    /// public listener, and the burst on top of it.
    pub requests_per_second: u32,
    pub requests_burst: u32,
    /// Simultaneous file downloads per client address.
    pub downloads_per_client: usize,
    /// Simultaneous archive downloads, in total and per client address.
    pub archives_total: usize,
    pub archives_per_client: usize,
    /// Folders with more entries / bytes than this cannot be downloaded as
    /// an archive.
    pub archive_max_entries: usize,
    pub archive_max_bytes: u64,
    /// Simultaneous uploads, in total and per client address.
    pub uploads_total: usize,
    pub uploads_per_client: usize,
    /// Upper bound for a single uploaded file, applied to every drop share
    /// in addition to its own limits.
    pub upload_max_file_bytes: u64,
    /// Failed password attempts allowed per client address and share within
    /// `unlock_window_seconds`, and per share over all clients.
    pub unlock_attempts_per_client: u32,
    pub unlock_attempts_per_share: u32,
    pub unlock_window_seconds: u64,
    /// How long an entered password stays valid in the browser.
    pub unlock_cookie_minutes: u64,
    /// Simultaneous password hash computations (each needs ~19 MiB).
    pub password_hash_concurrency: usize,
    /// Audit log entries older than this are deleted. 0 keeps them forever.
    pub audit_retention_days: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_connections: 2048,
            requests_per_second: 20,
            requests_burst: 100,
            downloads_per_client: 8,
            archives_total: 8,
            archives_per_client: 2,
            archive_max_entries: 50_000,
            archive_max_bytes: 200 * 1024 * 1024 * 1024,
            uploads_total: 16,
            uploads_per_client: 4,
            upload_max_file_bytes: 10 * 1024 * 1024 * 1024,
            unlock_attempts_per_client: 10,
            unlock_attempts_per_share: 300,
            unlock_window_seconds: 600,
            unlock_cookie_minutes: 12 * 60,
            password_hash_concurrency: 4,
            audit_retention_days: 365,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MountConfig {
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub writable: bool,
    #[serde(default)]
    pub options: toml::Table,
}

fn default_public_listen() -> SocketAddr {
    ([0, 0, 0, 0], 8080).into()
}
fn default_admin_listen() -> SocketAddr {
    ([0, 0, 0, 0], 8081).into()
}
fn default_ops_listen() -> SocketAddr {
    ([0, 0, 0, 0], 9090).into()
}
fn default_db_connections() -> u32 {
    8
}
fn default_scopes() -> Vec<String> {
    ["openid", "profile", "email", "groups"]
        .map(String::from)
        .to_vec()
}
fn default_groups_claim() -> String {
    "groups".into()
}
fn default_session_idle_minutes() -> u64 {
    120
}
fn default_session_max_hours() -> u64 {
    12
}

impl Config {
    /// Loads the file and applies environment overrides and validation.
    pub fn load(path: &Path) -> Result<Config> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read config file {}", path.display()))?;
        Self::from_toml(&text, |name| std::env::var(name).ok())
    }

    pub fn from_toml(text: &str, env: impl Fn(&str) -> Option<String>) -> Result<Config> {
        let mut config: Config = toml::from_str(text).context("invalid configuration")?;
        let non_empty = |name: &str| env(name).filter(|v| !v.is_empty());
        if let Some(v) = non_empty(ENV_SECRET_KEY) {
            config.server.secret_key = v;
        }
        if let Some(v) = non_empty(ENV_DATABASE_URL) {
            config.database.url = v;
        }
        if let Some(v) = non_empty(ENV_OIDC_CLIENT_SECRET) {
            config.oidc.client_secret = v;
        }
        config.validate()?;
        Ok(config)
    }

    fn validate(&mut self) -> Result<()> {
        self.server.public_url =
            normalize_base_url(&self.server.public_url).context("server.public_url")?;
        self.server.admin_url =
            normalize_base_url(&self.server.admin_url).context("server.admin_url")?;
        if self.server.public_url == self.server.admin_url {
            bail!("server.public_url and server.admin_url must be different origins");
        }
        if self.server.secret_key.len() < 32 {
            bail!(
                "server.secret_key (or {ENV_SECRET_KEY}) must be at least 32 characters; \
                 generate one with `openssl rand -base64 48`"
            );
        }
        if self.database.url.is_empty() {
            bail!("database.url (or {ENV_DATABASE_URL}) is required");
        }
        if !(self.database.url.starts_with("sqlite:") || self.database.url.starts_with("postgres"))
        {
            bail!("database.url must start with sqlite: or postgres://");
        }
        if self.oidc.issuer.is_empty() || self.oidc.client_id.is_empty() {
            bail!("oidc.issuer and oidc.client_id are required");
        }
        if self.oidc.client_secret.is_empty() {
            bail!("oidc.client_secret (or {ENV_OIDC_CLIENT_SECRET}) is required");
        }
        if !self.oidc.scopes.iter().any(|s| s == "openid") {
            bail!("oidc.scopes must contain \"openid\"");
        }
        if self.oidc.session_idle_minutes == 0 || self.oidc.session_max_hours == 0 {
            bail!("oidc session lifetimes must be greater than zero");
        }
        let l = &self.limits;
        if l.max_connections == 0
            || l.requests_per_second == 0
            || l.downloads_per_client == 0
            || l.archives_total == 0
            || l.archives_per_client == 0
            || l.uploads_total == 0
            || l.uploads_per_client == 0
            || l.password_hash_concurrency == 0
            || l.unlock_window_seconds == 0
        {
            bail!("limits must be greater than zero");
        }
        Ok(())
    }

    pub fn mount_specs(&self) -> Vec<MountSpec> {
        self.mounts
            .iter()
            .map(|m| MountSpec {
                name: m.name.clone(),
                kind: m.kind.clone(),
                writable: m.writable,
                options: m.options.clone(),
            })
            .collect()
    }
}

/// Validates an external base URL and strips a trailing slash. Only the
/// origin is allowed (no path), because cookies and the CSRF check are
/// scoped to it.
fn normalize_base_url(url: &str) -> Result<String> {
    let url = url.trim().trim_end_matches('/');
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .context("must start with https:// or http://")?;
    if rest.is_empty() || rest.contains(['/', '?', '#', '@', ' ']) {
        bail!("must be a plain origin like https://host[:port] without a path");
    }
    Ok(url.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
        [server]
        public_url = "https://Share.example.com/"
        admin_url = "https://admin.example.com"
        [database]
        url = "sqlite:///data/fileport.db"
        [oidc]
        issuer = "https://auth.example.com"
        client_id = "fileport"
        [[mounts]]
        name = "media"
        kind = "local"
        options = { root = "/srv/media" }
    "#;

    fn env(name: &str) -> Option<String> {
        match name {
            ENV_SECRET_KEY => Some("0123456789abcdef0123456789abcdef".into()),
            ENV_OIDC_CLIENT_SECRET => Some("s3cret".into()),
            _ => None,
        }
    }

    #[test]
    fn loads_with_env_secrets() {
        let c = Config::from_toml(MINIMAL, env).unwrap();
        assert_eq!(c.server.public_url, "https://share.example.com");
        assert_eq!(c.oidc.client_secret, "s3cret");
        assert_eq!(c.mounts.len(), 1);
        assert!(!c.mounts[0].writable);
        assert_eq!(c.limits.archives_per_client, 2);
    }

    #[test]
    fn rejects_missing_secrets_and_bad_urls() {
        assert!(Config::from_toml(MINIMAL, |_| None).is_err());
        let same = MINIMAL.replace("admin.example.com", "share.example.com");
        assert!(Config::from_toml(&same, env).is_err());
        let path = MINIMAL.replace("https://admin.example.com", "https://x.example.com/admin");
        assert!(Config::from_toml(&path, env).is_err());
        let unknown = MINIMAL.replace("[database]", "typo = 1\n[database]");
        assert!(Config::from_toml(&unknown, env).is_err());
    }
}
