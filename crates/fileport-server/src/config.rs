//! Configuration: a TOML file plus a few environment variables for secrets.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use argon2::PasswordHash;
use fileport_core::MountSpec;
use ipnet::IpNet;
use serde::Deserialize;

/// Environment variables that override the corresponding config values, so
/// that secrets can come from a Kubernetes Secret instead of the ConfigMap.
pub const ENV_SECRET_KEY: &str = "FILEPORT_SECRET_KEY";
pub const ENV_DATABASE_URL: &str = "FILEPORT_DATABASE_URL";
pub const ENV_OIDC_CLIENT_SECRET: &str = "FILEPORT_OIDC_CLIENT_SECRET";
/// Password hashes of local users, one `username:hash` per line. Adds to
/// `auth.local.users` and replaces the hash of a user listed there.
pub const ENV_LOCAL_USERS: &str = "FILEPORT_LOCAL_USERS";

const DEFAULT_SESSION_IDLE_MINUTES: u64 = 120;
const DEFAULT_SESSION_MAX_HOURS: u64 = 12;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    pub database: DatabaseConfig,
    /// Sessions of the admin interface and the users that log in with a
    /// password.
    #[serde(default)]
    pub auth: AuthConfig,
    /// Login through an OpenID Connect provider. At least one of this and
    /// `auth.local.users` is required.
    #[serde(default)]
    pub oidc: Option<OidcConfig>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub mounts: Vec<MountConfig>,
    /// One section per delivery, for example `[delivery.webdav]`, each with
    /// `enabled` and the delivery's own options. See [`crate::delivery`].
    #[serde(default)]
    pub delivery: BTreeMap<String, toml::Table>,
    /// What the operator should hear about this configuration although it
    /// is valid. Collected here because logging starts after loading.
    #[serde(skip)]
    pub warnings: Vec<String>,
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

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AuthConfig {
    /// A session ends after this many minutes without activity (120).
    session_idle_minutes: Option<u64>,
    /// A session ends after this many hours regardless of activity (12).
    session_max_hours: Option<u64>,
    pub local: LocalAuthConfig,
}

impl AuthConfig {
    pub fn session_idle(&self) -> Duration {
        let minutes = self
            .session_idle_minutes
            .unwrap_or(DEFAULT_SESSION_IDLE_MINUTES);
        Duration::from_secs(minutes.saturating_mul(60))
    }

    pub fn session_max(&self) -> Duration {
        let hours = self.session_max_hours.unwrap_or(DEFAULT_SESSION_MAX_HOURS);
        Duration::from_secs(hours.saturating_mul(3600))
    }
}

/// Login with user name and password. Off while there are no users.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LocalAuthConfig {
    pub users: Vec<LocalUserConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalUserConfig {
    /// What the user logs in with: letters, digits and `. _ - @`, at most
    /// 64 characters. Upper and lower case are not distinguished.
    pub username: String,
    /// Shown in the interface and the audit log. Defaults to the user name.
    #[serde(default)]
    pub name: String,
    /// Argon2id hash of the password as printed by `fileport hash-password`.
    /// Usually supplied through `FILEPORT_LOCAL_USERS`.
    #[serde(default)]
    pub password_hash: String,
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
    /// Deprecated: where `auth.session_idle_minutes` and
    /// `auth.session_max_hours` used to be. Still read, with a warning.
    #[serde(default)]
    session_idle_minutes: Option<u64>,
    #[serde(default)]
    session_max_hours: Option<u64>,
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
    /// Failed logins with user name and password allowed per client address
    /// within `login_window_seconds`, and per user name over all clients.
    pub login_attempts_per_client: u32,
    pub login_attempts_per_user: u32,
    pub login_window_seconds: u64,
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
            login_attempts_per_client: 10,
            login_attempts_per_user: 100,
            login_window_seconds: 600,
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
        if let Some(v) = non_empty(ENV_OIDC_CLIENT_SECRET)
            && let Some(oidc) = &mut config.oidc
        {
            oidc.client_secret = v;
        }
        if let Some(v) = non_empty(ENV_LOCAL_USERS) {
            config.auth.local.merge(&v)?;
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
        if let Some(oidc) = &mut self.oidc {
            if oidc.issuer.is_empty() || oidc.client_id.is_empty() {
                bail!("oidc.issuer and oidc.client_id are required");
            }
            if oidc.client_secret.is_empty() {
                bail!("oidc.client_secret (or {ENV_OIDC_CLIENT_SECRET}) is required");
            }
            if !oidc.scopes.iter().any(|s| s == "openid") {
                bail!("oidc.scopes must contain \"openid\"");
            }
            for (key, old, new) in [
                (
                    "session_idle_minutes",
                    &mut oidc.session_idle_minutes,
                    &mut self.auth.session_idle_minutes,
                ),
                (
                    "session_max_hours",
                    &mut oidc.session_max_hours,
                    &mut self.auth.session_max_hours,
                ),
            ] {
                let Some(value) = old.take() else { continue };
                if new.is_some() {
                    bail!("oidc.{key} was replaced by auth.{key}; remove the former");
                }
                *new = Some(value);
                self.warnings.push(format!(
                    "oidc.{key} is deprecated and will be removed; set auth.{key} instead"
                ));
            }
        }
        if self.auth.session_idle_minutes == Some(0) || self.auth.session_max_hours == Some(0) {
            bail!("auth session lifetimes must be greater than zero");
        }
        self.auth.local.validate()?;
        if self.oidc.is_none() && self.auth.local.users.is_empty() {
            bail!(
                "no way to log in: configure [oidc] or at least one user under \
                 [[auth.local.users]] (or {ENV_LOCAL_USERS})"
            );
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
            || l.login_attempts_per_client == 0
            || l.login_attempts_per_user == 0
            || l.login_window_seconds == 0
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

impl LocalAuthConfig {
    /// Applies `FILEPORT_LOCAL_USERS`: entries of the form `username:hash`,
    /// separated by line breaks or spaces.
    fn merge(&mut self, entries: &str) -> Result<()> {
        for entry in entries.split_whitespace() {
            let Some((username, hash)) = entry.split_once(':') else {
                bail!("{ENV_LOCAL_USERS}: every entry must have the form username:hash");
            };
            match self
                .users
                .iter_mut()
                .find(|u| u.username.eq_ignore_ascii_case(username))
            {
                Some(user) => user.password_hash = hash.to_owned(),
                None => self.users.push(LocalUserConfig {
                    username: username.to_owned(),
                    name: String::new(),
                    password_hash: hash.to_owned(),
                }),
            }
        }
        Ok(())
    }

    fn validate(&mut self) -> Result<()> {
        let mut seen = Vec::new();
        for user in &mut self.users {
            user.username = normalize_username(&user.username).with_context(|| {
                format!(
                    "auth.local.users: invalid user name {:?} (letters, digits and . _ - @, \
                     at most {MAX_USERNAME_LEN} characters)",
                    user.username
                )
            })?;
            let username = &user.username;
            if seen.contains(username) {
                bail!("auth.local.users: {username:?} is listed more than once");
            }
            seen.push(username.clone());
            user.name = user.name.trim().to_owned();
            if user.name.is_empty() {
                user.name = username.clone();
            }
            if user.name.chars().count() > 100 || user.name.chars().any(char::is_control) {
                bail!("auth.local.users: invalid name for {username:?}");
            }
            if user.password_hash.is_empty() {
                bail!(
                    "auth.local.users: {username:?} has no password_hash (create one with \
                     `fileport hash-password`, it may also come from {ENV_LOCAL_USERS})"
                );
            }
            // Anything else could never match, which would only show as a
            // login that keeps failing.
            let usable = PasswordHash::new(&user.password_hash).is_ok_and(|hash| {
                hash.algorithm.as_str() == "argon2id"
                    && hash.hash.is_some()
                    && argon2::Params::try_from(&hash).is_ok()
            });
            if !usable {
                bail!(
                    "auth.local.users: the password_hash of {username:?} is not an Argon2id \
                     hash; create one with `fileport hash-password`"
                );
            }
        }
        Ok(())
    }
}

pub const MAX_USERNAME_LEN: usize = 64;

/// The form in which user names are stored and compared, or `None` for
/// what cannot be a user name.
pub fn normalize_username(input: &str) -> Option<String> {
    let name = input.trim().to_ascii_lowercase();
    let valid = !name.is_empty()
        && name.len() <= MAX_USERNAME_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'));
    valid.then_some(name)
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
        assert_eq!(c.oidc.unwrap().client_secret, "s3cret");
        assert_eq!(c.auth.session_idle(), Duration::from_secs(2 * 3600));
        assert_eq!(c.auth.session_max(), Duration::from_secs(12 * 3600));
        assert!(c.auth.local.users.is_empty());
        assert!(c.warnings.is_empty());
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

    // Of the password "correct horse battery".
    const HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$4fYRFBjy1/9B6WytdepKKA$\
        cG4kbrAfud376/wXHEe3aDDv5H5UthOL9iCoYws4C2Q";

    /// `MINIMAL` without its `[oidc]` section.
    fn without_oidc() -> String {
        let (before, rest) = MINIMAL.split_once("[oidc]").unwrap();
        let (_, after) = rest.split_once("[[mounts]]").unwrap();
        format!("{before}[[mounts]]{after}")
    }

    fn error(toml: &str, env: impl Fn(&str) -> Option<String>) -> String {
        format!("{:#}", Config::from_toml(toml, env).unwrap_err())
    }

    #[test]
    fn local_users_can_replace_oidc() {
        assert!(error(&without_oidc(), env).contains("no way to log in"));

        let toml = format!(
            "{}\n[[auth.local.users]]\nusername = \"Ada\"\npassword_hash = \"{HASH}\"\n\
             [[auth.local.users]]\nusername = \"bob\"\nname = \" Bob B. \"\n",
            without_oidc()
        );
        // A user without a hash needs one from the environment.
        assert!(error(&toml, env).contains("\"bob\" has no password_hash"));

        let with_users = |users: &'static str| {
            move |name: &str| match name {
                ENV_LOCAL_USERS => Some(users.to_owned()),
                other => env(other),
            }
        };
        let users = format!("BOB:{HASH}\n\ncarol@example.com:{HASH}  ");
        let c = Config::from_toml(&toml, with_users(users.leak())).unwrap();
        assert!(c.oidc.is_none());
        let users: Vec<_> = c
            .auth
            .local
            .users
            .iter()
            .map(|u| (u.username.as_str(), u.name.as_str()))
            .collect();
        assert_eq!(
            users,
            [
                ("ada", "ada"),
                ("bob", "Bob B."),
                ("carol@example.com", "carol@example.com")
            ]
        );
        assert!(c.auth.local.users.iter().all(|u| u.password_hash == HASH));
    }

    #[test]
    fn local_users_are_validated() {
        let user = |username: &str, hash: &str| {
            format!(
                "{MINIMAL}\n[[auth.local.users]]\nusername = \"{username}\"\n\
                 password_hash = \"{hash}\"\n"
            )
        };
        assert!(Config::from_toml(&user("ada", HASH), env).is_ok());
        for name in ["", "a b", "a:b", "ädä", &"x".repeat(65)] {
            assert!(error(&user(name, HASH), env).contains("invalid user name"));
        }
        let twice = format!(
            "{}[[auth.local.users]]\nusername = \"ADA\"\npassword_hash = \"{HASH}\"\n",
            user("ada", HASH)
        );
        assert!(error(&twice, env).contains("more than once"));
        for hash in [
            "secret",
            "$2b$12$abcdefghijklmnopqrstuuJ0zmE3yQq0nYcLB0gXq8T8ZQy0HgYQW",
            "$argon2id$v=19$m=19456,t=2,p=1$4fYRFBjy1/9B6WytdepKKA",
            &HASH.replace("argon2id", "argon2i"),
        ] {
            assert!(
                error(&user("ada", hash), env).contains("not an Argon2id hash"),
                "{hash}"
            );
        }
        let bad_env = |name: &str| match name {
            ENV_LOCAL_USERS => Some("no-separator".to_owned()),
            other => env(other),
        };
        assert!(error(MINIMAL, bad_env).contains("username:hash"));
    }

    #[test]
    fn session_lifetimes_moved_to_auth() {
        let new = MINIMAL.replace(
            "[database]",
            "[auth]\nsession_idle_minutes = 30\nsession_max_hours = 4\n[database]",
        );
        let c = Config::from_toml(&new, env).unwrap();
        assert_eq!(c.auth.session_idle(), Duration::from_secs(30 * 60));
        assert_eq!(c.auth.session_max(), Duration::from_secs(4 * 3600));
        assert!(c.warnings.is_empty());

        // The old place still works, with a warning.
        let old = MINIMAL.replace(
            "client_id = \"fileport\"",
            "client_id = \"fileport\"\nsession_idle_minutes = 45",
        );
        let c = Config::from_toml(&old, env).unwrap();
        assert_eq!(c.auth.session_idle(), Duration::from_secs(45 * 60));
        assert_eq!(c.auth.session_max(), Duration::from_secs(12 * 3600));
        assert_eq!(c.warnings.len(), 1);
        assert!(c.warnings[0].contains("oidc.session_idle_minutes is deprecated"));

        let both = old.replace(
            "[database]",
            "[auth]\nsession_idle_minutes = 30\n[database]",
        );
        assert!(error(&both, env).contains("was replaced by auth.session_idle_minutes"));
        let zero = MINIMAL.replace("[database]", "[auth]\nsession_max_hours = 0\n[database]");
        assert!(Config::from_toml(&zero, env).is_err());
    }
}
