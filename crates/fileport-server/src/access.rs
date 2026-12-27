//! Access to shares, independent of the protocol they are delivered with.
//!
//! Everything that decides *whether* a visitor gets something lives here:
//! resolving a link, checking a password, counting downloads against the
//! limit, the audit log. How it gets to the visitor (web pages, WebDAV, …)
//! is the business of a [delivery](crate::delivery), which only talks to
//! this module and to the share's storage provider.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use fileport_core::{Mount, VPath};

use crate::db::{Share, ShareKind, ShareStatus};
use crate::security::crypto::{looks_like_token, sha256_hex};
use crate::security::limit::ClientKey;
use crate::state::{AppState, Client};
use crate::util;

/// How long a counted download may be continued without counting again:
/// the lifetime of the web pages' resume cookie and of a
/// [download session](session_download).
pub const RESUME_WINDOW: Duration = Duration::from_secs(12 * 3600);

/// Upper bound for the entries remembered per replica, see [`Sessions`].
const MAX_REMEMBERED: usize = 100_000;

/// Why access was refused. Deliberately coarse: a visitor learns nothing
/// about why a link does not work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessError {
    /// Unknown, revoked, expired or used up, or not part of the share.
    NotFound,
    WrongPassword,
    /// Too many wrong passwords.
    RateLimited,
    Internal,
}

impl From<anyhow::Error> for AccessError {
    fn from(e: anyhow::Error) -> Self {
        tracing::error!(error = %e, "internal error while accessing a share");
        AccessError::Internal
    }
}

/// A share link that passed all checks except the download limit.
pub struct Resolved {
    pub share: Share,
    pub mount: Mount,
    /// The shared file or folder inside the mount.
    pub root: VPath,
    token: String,
}

/// Looks up the share for the secret from a link.
///
/// Unknown, revoked and expired links, as well as links whose mount no
/// longer exists, are all reported as the same "not found".
pub async fn resolve(state: &AppState, token: &str) -> Result<Resolved, AccessError> {
    if !looks_like_token(token) {
        return Err(AccessError::NotFound);
    }
    let share = state
        .db
        .share_by_token_hash(&sha256_hex(token))
        .await?
        .ok_or(AccessError::NotFound)?;
    match share.status(util::now()) {
        ShareStatus::Revoked | ShareStatus::Expired => return Err(AccessError::NotFound),
        // Exhausted shares are handled by the callers: continuing a download
        // that was already counted must remain possible.
        ShareStatus::Active | ShareStatus::Exhausted => {}
    }
    let Some(mount) = state.mounts.get(&share.mount).cloned() else {
        tracing::warn!(share = %share.id, mount = %share.mount, "share refers to an unknown mount");
        return Err(AccessError::NotFound);
    };
    if share.kind == ShareKind::Drop && !mount.writable {
        tracing::warn!(share = %share.id, mount = %share.mount, "drop share on a read-only mount");
        return Err(AccessError::NotFound);
    }
    let root = VPath::parse(&share.path).map_err(|_| AccessError::NotFound)?;
    Ok(Resolved {
        share,
        mount,
        root,
        token: token.to_owned(),
    })
}

impl Resolved {
    /// The secret from the link.
    pub fn token(&self) -> &str {
        &self.token
    }

    /// The name shown to visitors: the label, else the file or folder name.
    pub fn title(&self) -> String {
        if !self.share.label.is_empty() {
            return self.share.label.clone();
        }
        self.root
            .file_name()
            .map(str::to_owned)
            .unwrap_or_else(|| self.share.mount.clone())
    }

    pub fn downloads_left(&self) -> Option<i64> {
        self.share
            .max_downloads
            .map(|max| (max - self.share.download_count).max(0))
    }

    /// Maps a path given relative to the share onto the mount.
    ///
    /// For a folder share that is anything below the folder. For a file
    /// share the only valid path is the file's own name.
    pub fn target(&self, rel: &VPath) -> Result<VPath, AccessError> {
        if self.share.is_dir {
            self.root.join(rel).map_err(|_| AccessError::NotFound)
        } else if !rel.is_root() && self.root.file_name() == Some(rel.as_str()) {
            Ok(self.root.clone())
        } else {
            Err(AccessError::NotFound)
        }
    }
}

/// Checks the password of a protected share.
///
/// Guessing is limited per client and, more generously, per share over all
/// clients, so that a distributed attack is bounded as well. Failures and
/// successes are written to the audit log; `via` names the delivery there
/// (empty for the web pages).
pub async fn check_password(
    state: &AppState,
    r: &Resolved,
    client: &Client,
    password: &str,
    via: &str,
) -> Result<(), AccessError> {
    let Some(hash) = &r.share.password_hash else {
        return Ok(());
    };
    let limits = &state.config.limits;
    let client_key = (r.share.id.clone(), client.key);
    if state.unlock_by_client.count(&client_key) >= limits.unlock_attempts_per_client
        || state.unlock_by_share.count(&r.share.id) >= limits.unlock_attempts_per_share
    {
        metrics::counter!("fileport_unlock_blocked_total").increment(1);
        return Err(AccessError::RateLimited);
    }
    if !state.passwords.verify(password, hash).await {
        state.unlock_by_client.hit(client_key);
        state.unlock_by_share.hit(r.share.id.clone());
        metrics::counter!("fileport_unlock_failed_total").increment(1);
        state
            .audit(
                "visitor",
                "share.unlock_failed",
                Some(&r.share.id),
                client.ip,
                via,
            )
            .await;
        return Err(AccessError::WrongPassword);
    }
    state
        .audit(
            "visitor",
            "share.unlocked",
            Some(&r.share.id),
            client.ip,
            via,
        )
        .await;
    Ok(())
}

/// Like [`check_password`], for protocols that send the password with every
/// request. A password that was found correct is remembered for as long as
/// the web pages' unlock cookie is valid, so that the (deliberately slow)
/// hash is not computed for every request.
pub async fn check_password_remembered(
    state: &AppState,
    r: &Resolved,
    client: &Client,
    password: &str,
    via: &str,
) -> Result<(), AccessError> {
    let Some(hash) = &r.share.password_hash else {
        return Ok(());
    };
    // Keyed with the server's secret and bound to the current password
    // hash: changing the password makes the entry worthless, and the memory
    // of the process never holds anything a password could be read from.
    let key = state
        .signer
        .sign("password", &[&r.share.id, hash, password], 0);
    let now = util::now();
    if state.sessions.unlocked.is_active(&key, now) {
        return Ok(());
    }
    check_password(state, r, client, password, via).await?;
    let lifetime = state.config.limits.unlock_cookie_minutes * 60;
    state
        .sessions
        .unlocked
        .insert(key, now + lifetime as i64, now);
    Ok(())
}

/// Counts one download of the share against its limit and records it.
/// Fails with [`AccessError::NotFound`] if the limit is used up.
///
/// `kind` names what was fetched for the metrics (`file`, `archive`, …),
/// `detail` describes it in the audit log.
pub async fn count_download(
    state: &AppState,
    r: &Resolved,
    client: &Client,
    kind: &'static str,
    detail: &str,
) -> Result<(), AccessError> {
    if !state.db.count_download(&r.share.id).await? {
        return Err(AccessError::NotFound);
    }
    metrics::counter!("fileport_downloads_total", "kind" => kind).increment(1);
    state
        .audit(
            "visitor",
            "share.download",
            Some(&r.share.id),
            client.ip,
            detail,
        )
        .await;
    Ok(())
}

/// Whether this client has a [download session](session_download) for the
/// share, which lets it go on after the download limit was reached.
pub fn has_session(state: &AppState, r: &Resolved, client: &Client) -> bool {
    let key = (r.share.id.clone(), client.key);
    state.sessions.downloads.is_active(&key, util::now())
}

/// Counts downloads for clients that fetch a share file by file, such as a
/// tool synchronising a folder: everything one client address fetches from
/// a share within [`RESUME_WINDOW`] is one download.
///
/// Sessions are kept in memory per replica. After a restart, or on another
/// replica, the client is counted once more.
pub async fn session_download(
    state: &AppState,
    r: &Resolved,
    client: &Client,
    kind: &'static str,
) -> Result<(), AccessError> {
    let key = (r.share.id.clone(), client.key);
    if state.sessions.downloads.is_active(&key, util::now()) {
        return Ok(());
    }
    // One at a time, so that requests arriving together are counted once.
    let _starting = state.sessions.starting.lock().await;
    let now = util::now();
    if state.sessions.downloads.is_active(&key, now) {
        return Ok(());
    }
    count_download(state, r, client, kind, kind).await?;
    state
        .sessions
        .downloads
        .insert(key, now + RESUME_WINDOW.as_secs() as i64, now);
    Ok(())
}

/// Things with an expiry time, remembered in memory.
pub struct Remembered<K> {
    entries: Mutex<HashMap<K, i64>>,
}

impl<K> Default for Remembered<K> {
    fn default() -> Self {
        Remembered {
            entries: Mutex::default(),
        }
    }
}

impl<K: std::hash::Hash + Eq> Remembered<K> {
    fn is_active(&self, key: &K, now: i64) -> bool {
        let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        entries.get(key).is_some_and(|expires_at| *expires_at > now)
    }

    fn insert(&self, key: K, expires_at: i64, now: i64) {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if entries.len() >= MAX_REMEMBERED {
            entries.retain(|_, expires_at| *expires_at > now);
        }
        // Still full: start over rather than grow without bound. Clients
        // are asked for their password again or counted once more.
        if entries.len() >= MAX_REMEMBERED {
            entries.clear();
        }
        entries.insert(key, expires_at);
    }

    pub fn prune(&self, now: i64) {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        entries.retain(|_, expires_at| *expires_at > now);
    }
}

/// What this replica remembers about visitors of protocols without cookies.
#[derive(Default)]
pub struct Sessions {
    /// Passwords found correct, see [`check_password_remembered`].
    unlocked: Remembered<String>,
    /// Counted downloads by share and client, see [`session_download`].
    downloads: Remembered<(String, ClientKey)>,
    starting: tokio::sync::Mutex<()>,
}

impl Sessions {
    pub fn prune(&self) {
        let now = util::now();
        self.unlocked.prune(now);
        self.downloads.prune(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remembered_entries_expire() {
        let remembered = Remembered::default();
        remembered.insert("a", 100, 0);
        remembered.insert("b", 200, 0);
        assert!(remembered.is_active(&"a", 99));
        assert!(!remembered.is_active(&"a", 100));
        assert!(!remembered.is_active(&"c", 0));
        remembered.prune(150);
        assert!(!remembered.is_active(&"a", 0));
        assert!(remembered.is_active(&"b", 150));
    }
}
