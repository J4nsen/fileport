//! Shared application state.

use std::net::{IpAddr, SocketAddr};
use std::ops::Deref;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use fileport_core::{Mounts, Registry};
use metrics_exporter_prometheus::PrometheusHandle;

use crate::access::Sessions;
use crate::admin::local::LocalUsers;
use crate::admin::oidc::Oidc;
use crate::checksums::ChecksumCache;
use crate::config::Config;
use crate::db::Db;
use crate::delivery::{self, Delivery};
use crate::security::crypto::{PasswordHasherPool, Signer, TokenVault, sha256_hex};
use crate::security::limit::{ClientKey, Concurrency, RateLimiter, WindowCounter};

/// The TCP peer address, attached to every request by the server loop.
#[derive(Debug, Clone, Copy)]
pub struct PeerAddr(pub SocketAddr);

/// The client a request originates from, after resolving trusted proxies.
#[derive(Debug, Clone, Copy)]
pub struct Client {
    pub ip: IpAddr,
    pub key: ClientKey,
}

#[derive(Clone)]
pub struct AppState(Arc<Inner>);

pub struct Inner {
    pub config: Config,
    pub mounts: Mounts,
    pub db: Db,
    pub signer: Signer,
    pub vault: TokenVault,
    pub passwords: PasswordHasherPool,
    /// Login through the identity provider, if one is configured.
    pub oidc: Option<Oidc>,
    /// Users that log in with a password.
    pub local_users: LocalUsers,
    /// Login attempts with a password, per client and per user name.
    pub login_by_client: WindowCounter<ClientKey>,
    pub login_by_user: WindowCounter<String>,
    pub requests: RateLimiter<ClientKey>,
    pub unlock_by_client: WindowCounter<(String, ClientKey)>,
    pub unlock_by_share: WindowCounter<String>,
    pub downloads: Arc<Concurrency<ClientKey>>,
    pub archives: Arc<Concurrency<ClientKey>>,
    pub uploads: Arc<Concurrency<ClientKey>>,
    /// Checksums of files put into archives, for resumed downloads.
    pub checksums: ChecksumCache,
    /// The ways shares are delivered, see [`crate::delivery`].
    pub deliveries: Vec<Arc<dyn Delivery>>,
    /// Visitors remembered for protocols without cookies.
    pub sessions: Sessions,
    pub metrics: Option<PrometheusHandle>,
    /// Cache-busting version of the embedded static assets.
    pub asset_version: String,
}

impl Deref for AppState {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}

/// All storage providers compiled into this binary.
pub fn provider_registry() -> Registry {
    #[allow(unused_mut)]
    let mut registry = Registry::new();
    #[cfg(feature = "provider-local")]
    registry.register(fileport_provider_local::LocalFactory);
    registry
}

impl AppState {
    pub async fn new(config: Config, metrics: Option<PrometheusHandle>) -> Result<AppState> {
        let mounts = provider_registry().build_mounts(&config.mount_specs())?;
        let db = Db::connect(&config.database.url, config.database.max_connections).await?;
        let l = &config.limits;
        let window = Duration::from_secs(l.unlock_window_seconds);
        let login_window = Duration::from_secs(l.login_window_seconds);
        let asset_version = sha256_hex(&format!(
            "{}{}{}",
            crate::public::assets::CSS,
            crate::public::assets::JS,
            crate::public::assets::FAVICON
        ))[..12]
            .to_owned();
        Ok(AppState(Arc::new(Inner {
            signer: Signer::new(&config.server.secret_key),
            vault: TokenVault::new(&config.server.secret_key),
            passwords: PasswordHasherPool::new(l.password_hash_concurrency),
            oidc: config
                .oidc
                .as_ref()
                .map(|oidc| Oidc::new(oidc, &config.server.admin_url)),
            local_users: LocalUsers::new(&config.auth.local),
            login_by_client: WindowCounter::new(login_window),
            login_by_user: WindowCounter::new(login_window),
            requests: RateLimiter::new(l.requests_per_second, l.requests_burst),
            unlock_by_client: WindowCounter::new(window),
            unlock_by_share: WindowCounter::new(window),
            downloads: Concurrency::new(l.downloads_per_client, usize::MAX),
            archives: Concurrency::new(l.archives_per_client, l.archives_total),
            uploads: Concurrency::new(l.uploads_per_client, l.uploads_total),
            checksums: ChecksumCache::default(),
            deliveries: delivery::build(&config.delivery)?,
            sessions: Sessions::default(),
            metrics,
            asset_version,
            mounts,
            db,
            config,
        })))
    }

    /// Whether cookies of the public listener get the `Secure` attribute.
    pub fn public_secure(&self) -> bool {
        self.config.server.public_url.starts_with("https://")
    }

    pub fn admin_secure(&self) -> bool {
        self.config.server.admin_url.starts_with("https://")
    }

    /// Writes an audit log entry. Failures are logged but never fail the
    /// request that triggered them.
    pub async fn audit(
        &self,
        actor: &str,
        action: &str,
        share_id: Option<&str>,
        ip: IpAddr,
        detail: &str,
    ) {
        let detail: String = detail.chars().take(500).collect();
        if let Err(e) = self
            .db
            .insert_audit(
                crate::util::now(),
                actor,
                action,
                share_id,
                &ip.to_string(),
                &detail,
            )
            .await
        {
            tracing::error!(error = %e, action, "cannot write audit log");
        }
    }

    /// Periodic housekeeping; run from a background task.
    pub async fn housekeeping(&self) {
        self.requests.prune();
        self.unlock_by_client.prune();
        self.unlock_by_share.prune();
        self.login_by_client.prune();
        self.login_by_user.prune();
        self.sessions.prune();
        let now = crate::util::now();
        let idle_cutoff = now - self.config.auth.session_idle().as_secs() as i64;
        if let Err(e) = self.db.delete_stale_sessions(now, idle_cutoff).await {
            tracing::warn!(error = %e, "session cleanup failed");
        }
        if let Err(e) = self.db.delete_oidc_flows_before(now - 3600).await {
            tracing::warn!(error = %e, "login flow cleanup failed");
        }
        let days = self.config.limits.audit_retention_days;
        if days > 0
            && let Err(e) = self
                .db
                .delete_audit_before(now - (days * 86_400) as i64)
                .await
        {
            tracing::warn!(error = %e, "audit log cleanup failed");
        }
        let cutoff = now - crate::checksums::RETENTION.as_secs() as i64;
        if let Err(e) = self.db.delete_file_checksums_before(cutoff).await {
            tracing::warn!(error = %e, "file checksum cleanup failed");
        }
    }
}
