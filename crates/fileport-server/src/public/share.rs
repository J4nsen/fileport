//! Resolving share links, the landing pages and password unlocking.

use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::{Extension, Form};
use fileport_core::{Entry, Mount, VPath};
use serde::Deserialize;

use super::pages::{Crumb, DirPage, DropPage, FilePage, Row, Stamp, UnlockPage};
use super::texts::Lang;
use super::{PublicError, page};
use crate::db::{Share, ShareKind, ShareStatus};
use crate::security::crypto::{looks_like_token, sha256_hex};
use crate::state::{AppState, Client};
use crate::util::{self, encode_component, encode_path, format_size};

/// Folder listings show at most this many entries; the archive download
/// still contains everything.
const MAX_ROWS: usize = 2000;

/// A share link that passed all checks except the download limit.
pub struct Resolved {
    pub share: Share,
    pub mount: Mount,
    /// The shared file or folder inside the mount.
    pub root: VPath,
    token: String,
}

/// Looks up the share for a URL token.
///
/// Unknown, revoked and expired links, as well as links whose mount no
/// longer exists, are all reported as the same "not found".
pub async fn resolve(state: &AppState, token: &str) -> Result<Resolved, PublicError> {
    if !looks_like_token(token) {
        return Err(PublicError::NotFound);
    }
    let share = state
        .db
        .share_by_token_hash(&sha256_hex(token))
        .await?
        .ok_or(PublicError::NotFound)?;
    match share.status(util::now()) {
        ShareStatus::Revoked | ShareStatus::Expired => return Err(PublicError::NotFound),
        // Exhausted shares are handled by the callers: resuming a download
        // that was already counted must remain possible.
        ShareStatus::Active | ShareStatus::Exhausted => {}
    }
    let Some(mount) = state.mounts.get(&share.mount).cloned() else {
        tracing::warn!(share = %share.id, mount = %share.mount, "share refers to an unknown mount");
        return Err(PublicError::NotFound);
    };
    if share.kind == ShareKind::Drop && !mount.writable {
        tracing::warn!(share = %share.id, mount = %share.mount, "drop share on a read-only mount");
        return Err(PublicError::NotFound);
    }
    let root = VPath::parse(&share.path).map_err(|_| PublicError::NotFound)?;
    Ok(Resolved {
        share,
        mount,
        root,
        token: token.to_owned(),
    })
}

impl Resolved {
    /// URL path of the share's landing page.
    pub fn base(&self) -> String {
        format!("/s/{}", self.token)
    }

    pub fn redirect_to_landing(&self) -> Response {
        Redirect::to(&self.base()).into_response()
    }

    fn unlock_cookie_name(&self) -> String {
        format!("fpu_{}", self.share.id)
    }

    /// Whether the visitor may access the share's content: either it has no
    /// password or the visitor presents a valid unlock cookie. The cookie is
    /// bound to the share and to the current password hash, so changing the
    /// password locks everyone out again.
    pub fn is_unlocked(&self, state: &AppState, headers: &HeaderMap) -> bool {
        let Some(hash) = &self.share.password_hash else {
            return true;
        };
        util::cookie(headers, &self.unlock_cookie_name()).is_some_and(|value| {
            state
                .signer
                .verify("unlock", &[&self.share.id, hash], value, util::now())
        })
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

    fn expires(&self) -> Option<Stamp> {
        self.share.expires_at.map(Stamp::new)
    }

    fn downloads_left(&self) -> Option<i64> {
        self.share
            .max_downloads
            .map(|max| (max - self.share.download_count).max(0))
    }

    /// Maps a path given relative to the share onto the mount.
    ///
    /// For a folder share that is anything below the folder. For a file
    /// share the only valid path is the file's own name.
    pub fn target(&self, rel: &VPath) -> Result<VPath, PublicError> {
        if self.share.is_dir {
            self.root.join(rel).map_err(|_| PublicError::NotFound)
        } else if !rel.is_root() && self.root.file_name() == Some(rel.as_str()) {
            Ok(self.root.clone())
        } else {
            Err(PublicError::NotFound)
        }
    }
}

#[derive(Deserialize)]
pub struct LandingQuery {
    /// Sub-folder of a folder share.
    #[serde(default)]
    p: Option<String>,
    /// Number of files stored by the form upload that redirected here.
    #[serde(default)]
    uploaded: Option<u32>,
}

pub async fn landing(
    State(state): State<AppState>,
    Path(token): Path<String>,
    Query(query): Query<LandingQuery>,
    headers: HeaderMap,
) -> Result<Response, PublicError> {
    let r = resolve(&state, &token).await?;
    if r.share.downloads_exhausted() {
        return Err(PublicError::NotFound);
    }
    let t = Lang::from_headers(&headers).texts();
    let v = state.asset_version.as_str();

    if !r.is_unlocked(&state, &headers) {
        let tpl = UnlockPage {
            t,
            v,
            action: format!("{}/unlock", r.base()),
            wrong: false,
        };
        return Ok(page(StatusCode::UNAUTHORIZED, &tpl));
    }

    match r.share.kind {
        ShareKind::Drop => {
            let entry = r.mount.provider.stat(&r.root).await?;
            if !entry.is_dir() {
                return Err(PublicError::NotFound);
            }
            let max_file_bytes = super::upload::max_file_bytes(&state, &r.share);
            let tpl = DropPage {
                t,
                v,
                title: r.title(),
                uploaded: query.uploaded.filter(|n| *n > 0),
                form_action: format!("{}/upload", r.base()),
                put_base: format!("{}/upload", r.base()),
                max_file_bytes,
                max_file: format_size(max_file_bytes, t.decimal_point),
                remaining_files: r
                    .share
                    .drop_max_files
                    .map(|max| (max - r.share.upload_count).max(0)),
                remaining_space: r.share.drop_max_total_bytes.map(|max| {
                    format_size((max - r.share.upload_bytes).max(0) as u64, t.decimal_point)
                }),
                expires: r.expires(),
            };
            Ok(page(StatusCode::OK, &tpl))
        }
        ShareKind::Download if r.share.is_dir => {
            let rel = VPath::parse(query.p.as_deref().unwrap_or(""))
                .map_err(|_| PublicError::NotFound)?;
            let abs = r.target(&rel)?;
            let entries = r.mount.provider.list(&abs).await.map_err(|e| match e {
                fileport_core::StorageError::LimitExceeded(_) => PublicError::BadRequest,
                other => other.into(),
            })?;
            Ok(page(StatusCode::OK, &dir_page(&r, &rel, entries, t, v)))
        }
        ShareKind::Download => {
            let entry = r.mount.provider.stat(&r.root).await?;
            if !entry.is_file() {
                return Err(PublicError::NotFound);
            }
            let tpl = FilePage {
                t,
                v,
                href: format!("{}/dl/{}", r.base(), encode_component(&entry.name)),
                label: r.share.label.clone(),
                name: entry.name,
                size: format_size(entry.size, t.decimal_point),
                modified: entry.modified.and_then(util::unix_seconds).map(Stamp::new),
                expires: r.expires(),
                downloads_left: r.downloads_left(),
            };
            Ok(page(StatusCode::OK, &tpl))
        }
    }
}

fn browse_href(base: &str, rel: &VPath) -> String {
    if rel.is_root() {
        base.to_owned()
    } else {
        format!("{base}?p={}", encode_component(rel.as_str()))
    }
}

fn dir_page<'a>(
    r: &Resolved,
    rel: &VPath,
    mut entries: Vec<Entry>,
    t: &'static super::texts::Texts,
    v: &'a str,
) -> DirPage<'a> {
    let base = r.base();
    // Folders first, then by name, ignoring case.
    entries.sort_by_cached_key(|e| (e.is_file(), e.name.to_lowercase(), e.name.clone()));
    let count = entries.len();
    let total: u64 = entries.iter().map(|e| e.size).sum();
    let truncated = count > MAX_ROWS;

    let rows = entries
        .into_iter()
        .take(MAX_ROWS)
        .filter_map(|e| {
            let child = rel.join_name(&e.name).ok()?;
            Some(if e.is_dir() {
                Row {
                    href: browse_href(&base, &child),
                    zip_href: format!("{base}/zip?p={}", encode_component(child.as_str())),
                    size: String::new(),
                    modified: e.modified.and_then(util::unix_seconds).map(Stamp::new),
                    name: e.name,
                    is_dir: true,
                }
            } else {
                Row {
                    href: format!("{base}/dl/{}", encode_path(child.as_str())),
                    zip_href: String::new(),
                    size: format_size(e.size, t.decimal_point),
                    modified: e.modified.and_then(util::unix_seconds).map(Stamp::new),
                    name: e.name,
                    is_dir: false,
                }
            })
        })
        .collect();

    // Breadcrumbs: the share itself, then every folder above the current one.
    let title = r.title();
    let mut crumbs = Vec::new();
    let mut current = title.clone();
    if !rel.is_root() {
        crumbs.push(Crumb {
            label: title.clone(),
            href: base.clone(),
        });
        let mut walked = VPath::root();
        let parts: Vec<&str> = rel.components().collect();
        for (i, part) in parts.iter().enumerate() {
            if i + 1 == parts.len() {
                current = (*part).to_owned();
            } else if let Ok(next) = walked.join_name(part) {
                walked = next;
                crumbs.push(Crumb {
                    label: (*part).to_owned(),
                    href: browse_href(&base, &walked),
                });
            }
        }
    }

    DirPage {
        t,
        v,
        title,
        count,
        total_size: if total > 0 {
            format_size(total, t.decimal_point)
        } else {
            String::new()
        },
        expires: r.expires(),
        downloads_left: r.downloads_left(),
        zip_href: if rel.is_root() {
            format!("{base}/zip")
        } else {
            format!("{base}/zip?p={}", encode_component(rel.as_str()))
        },
        crumbs,
        current,
        parent_href: rel.parent().map(|parent| browse_href(&base, &parent)),
        rows,
        truncated,
    }
}

#[derive(Deserialize)]
pub struct UnlockForm {
    password: String,
}

pub async fn unlock(
    State(state): State<AppState>,
    Path(token): Path<String>,
    Extension(client): Extension<Client>,
    headers: HeaderMap,
    Form(form): Form<UnlockForm>,
) -> Result<Response, PublicError> {
    let r = resolve(&state, &token).await?;
    if r.share.downloads_exhausted() {
        return Err(PublicError::NotFound);
    }
    let Some(hash) = r.share.password_hash.clone() else {
        return Ok(r.redirect_to_landing());
    };

    // Guessing is limited per client and, more generously, per share over
    // all clients, so that a distributed attack is bounded as well.
    let limits = &state.config.limits;
    let client_key = (r.share.id.clone(), client.key);
    if state.unlock_by_client.count(&client_key) >= limits.unlock_attempts_per_client
        || state.unlock_by_share.count(&r.share.id) >= limits.unlock_attempts_per_share
    {
        metrics::counter!("fileport_unlock_blocked_total").increment(1);
        return Err(PublicError::RateLimited);
    }

    if !state.passwords.verify(&form.password, &hash).await {
        state.unlock_by_client.hit(client_key);
        state.unlock_by_share.hit(r.share.id.clone());
        metrics::counter!("fileport_unlock_failed_total").increment(1);
        state
            .audit(
                "visitor",
                "share.unlock_failed",
                Some(&r.share.id),
                client.ip,
                "",
            )
            .await;
        let tpl = UnlockPage {
            t: Lang::from_headers(&headers).texts(),
            v: &state.asset_version,
            action: format!("{}/unlock", r.base()),
            wrong: true,
        };
        return Ok(page(StatusCode::UNAUTHORIZED, &tpl));
    }

    let lifetime = Duration::from_secs(limits.unlock_cookie_minutes * 60);
    let value = state.signer.sign(
        "unlock",
        &[&r.share.id, &hash],
        util::now() + lifetime.as_secs() as i64,
    );
    let cookie = util::set_cookie(
        &r.unlock_cookie_name(),
        &value,
        &r.base(),
        state.public_secure(),
        Some(lifetime),
    );
    state
        .audit(
            "visitor",
            "share.unlocked",
            Some(&r.share.id),
            client.ip,
            "",
        )
        .await;
    let mut res = r.redirect_to_landing();
    res.headers_mut().insert(header::SET_COOKIE, cookie);
    Ok(res)
}
