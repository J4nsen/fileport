//! JSON API used by the admin interface.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use fileport_core::{EntryKind, StorageError, VPath};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::json;

use super::{AdminUser, ApiError};
use crate::db::{AuditEntry, Share, ShareKind, ShareSettings, ShareStatus};
use crate::delivery;
use crate::security::crypto::{MAX_PASSWORD_LEN, random_token, sha256_hex};
use crate::state::{AppState, Client};
use crate::util;

const MIN_PASSWORD_LEN: usize = 8;
const MAX_LABEL_LEN: usize = 200;
const MAX_SHARES_LISTED: i64 = 2000;

fn storage_error(e: StorageError) -> ApiError {
    match e {
        StorageError::NotFound | StorageError::NotADirectory | StorageError::NotAFile => {
            ApiError::not_found()
        }
        StorageError::InvalidPath(e) => ApiError::invalid(format!("invalid path: {e}")),
        StorageError::PermissionDenied => {
            ApiError::forbidden("the server is not permitted to read this path")
        }
        StorageError::LimitExceeded(what) => ApiError::invalid(what),
        other => {
            tracing::error!(error = %other, "storage error");
            ApiError::internal()
        }
    }
}

// ---- session and mounts -----------------------------------------------------

pub async fn me(
    State(state): State<AppState>,
    Extension(user): Extension<AdminUser>,
) -> Json<serde_json::Value> {
    Json(json!({
        "subject": user.subject,
        "name": user.name,
        "email": user.email,
        "public_url": state.config.server.public_url,
        "upload_max_file_bytes": state.config.limits.upload_max_file_bytes,
        // What can be switched on for a share besides its web page.
        "deliveries": delivery::offers(&state),
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

#[derive(Serialize)]
pub struct MountView {
    name: String,
    kind: String,
    writable: bool,
}

pub async fn mounts(State(state): State<AppState>) -> Json<Vec<MountView>> {
    Json(
        state
            .mounts
            .iter()
            .map(|m| MountView {
                name: m.name.clone(),
                kind: m.kind.clone(),
                writable: m.writable,
            })
            .collect(),
    )
}

#[derive(Deserialize)]
pub struct DirQuery {
    #[serde(default)]
    path: String,
}

#[derive(Serialize)]
pub struct EntryView {
    name: String,
    kind: EntryKind,
    size: u64,
    modified: Option<i64>,
}

pub async fn list_dir(
    State(state): State<AppState>,
    Path(mount): Path<String>,
    Query(query): Query<DirQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mount = state.mounts.get(&mount).ok_or_else(ApiError::not_found)?;
    let path =
        VPath::parse(&query.path).map_err(|e| ApiError::invalid(format!("invalid path: {e}")))?;
    let mut entries = mount.provider.list(&path).await.map_err(storage_error)?;
    entries.sort_by_cached_key(|e| (e.is_file(), e.name.to_lowercase(), e.name.clone()));
    let entries: Vec<EntryView> = entries
        .into_iter()
        .map(|e| EntryView {
            kind: e.kind,
            size: e.size,
            modified: e.modified.and_then(util::unix_seconds),
            name: e.name,
        })
        .collect();
    Ok(Json(json!({
        "mount": mount.name,
        "writable": mount.writable,
        "path": path.as_str(),
        "entries": entries,
    })))
}

// ---- shares -----------------------------------------------------------------

#[derive(Serialize)]
pub struct ShareView {
    id: String,
    kind: ShareKind,
    status: ShareStatus,
    mount: String,
    path: String,
    is_dir: bool,
    label: String,
    has_password: bool,
    expires_at: Option<i64>,
    max_downloads: Option<i64>,
    download_count: i64,
    drop_max_file_bytes: Option<i64>,
    drop_max_total_bytes: Option<i64>,
    drop_max_files: Option<i64>,
    upload_count: i64,
    upload_bytes: i64,
    created_by: String,
    created_by_name: String,
    created_at: i64,
    revoked_at: Option<i64>,
    /// Whether `GET /api/shares/{id}/link` can return the link.
    link_available: bool,
    /// Kinds of the deliveries switched on besides the web page.
    deliveries: Vec<String>,
}

impl ShareView {
    fn new(state: &AppState, s: Share, now: i64) -> ShareView {
        ShareView {
            link_available: stored_token(state, &s).is_some(),
            status: s.status(now),
            has_password: s.password_hash.is_some(),
            id: s.id,
            kind: s.kind,
            mount: s.mount,
            path: s.path,
            is_dir: s.is_dir,
            label: s.label,
            expires_at: s.expires_at,
            max_downloads: s.max_downloads,
            download_count: s.download_count,
            drop_max_file_bytes: s.drop_max_file_bytes,
            drop_max_total_bytes: s.drop_max_total_bytes,
            drop_max_files: s.drop_max_files,
            upload_count: s.upload_count,
            upload_bytes: s.upload_bytes,
            created_by: s.created_by,
            created_by_name: s.created_by_name,
            created_at: s.created_at,
            revoked_at: s.revoked_at,
            deliveries: s.deliveries,
        }
    }
}

/// Checks the deliveries an administrator wants for a share.
fn select_deliveries(
    state: &AppState,
    kind: ShareKind,
    requested: &[String],
) -> Result<Vec<String>, ApiError> {
    delivery::select(state, kind, requested).map_err(|name| {
        ApiError::invalid(format!(
            "delivery {name:?} is not available for this kind of share"
        ))
    })
}

/// The share's token, if it was stored and can be decrypted with the
/// current secret key.
fn stored_token(state: &AppState, share: &Share) -> Option<String> {
    state.vault.open(&share.id, share.token_sealed.as_deref()?)
}

fn share_url(state: &AppState, token: &str) -> String {
    format!("{}/s/{token}", state.config.server.public_url)
}

fn clean_label(label: &str) -> Result<String, ApiError> {
    let label = label.trim();
    if label.chars().count() > MAX_LABEL_LEN {
        return Err(ApiError::invalid(format!(
            "label must not exceed {MAX_LABEL_LEN} characters"
        )));
    }
    if label.chars().any(char::is_control) {
        return Err(ApiError::invalid("label contains control characters"));
    }
    Ok(label.to_owned())
}

fn check_password(password: &str) -> Result<(), ApiError> {
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Err(ApiError::invalid(format!(
            "password must have at least {MIN_PASSWORD_LEN} characters"
        )));
    }
    if password.len() > MAX_PASSWORD_LEN {
        return Err(ApiError::invalid("password is too long"));
    }
    Ok(())
}

/// Checks limits and drops the ones that do not apply to the share kind.
fn normalize(kind: ShareKind, mut s: ShareSettings, now: i64) -> Result<ShareSettings, ApiError> {
    if s.expires_at.is_some_and(|t| t <= now) {
        return Err(ApiError::invalid("expiry must be in the future"));
    }
    let positive = |name: &str, v: Option<i64>| match v {
        Some(v) if v < 1 => Err(ApiError::invalid(format!("{name} must be at least 1"))),
        _ => Ok(()),
    };
    positive("max_downloads", s.max_downloads)?;
    positive("drop_max_file_bytes", s.drop_max_file_bytes)?;
    positive("drop_max_total_bytes", s.drop_max_total_bytes)?;
    positive("drop_max_files", s.drop_max_files)?;
    match kind {
        ShareKind::Download => {
            s.drop_max_file_bytes = None;
            s.drop_max_total_bytes = None;
            s.drop_max_files = None;
        }
        ShareKind::Drop => s.max_downloads = None,
    }
    Ok(s)
}

pub async fn list_shares(State(state): State<AppState>) -> Result<Json<Vec<ShareView>>, ApiError> {
    let now = util::now();
    let shares = state.db.list_shares(MAX_SHARES_LISTED).await?;
    Ok(Json(
        shares
            .into_iter()
            .map(|s| ShareView::new(&state, s, now))
            .collect(),
    ))
}

pub async fn get_share(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<ShareView>, ApiError> {
    let share = state
        .db
        .share_by_id(&id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(ShareView::new(&state, share, util::now())))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateShare {
    kind: ShareKind,
    mount: String,
    path: String,
    #[serde(default)]
    label: String,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    expires_at: Option<i64>,
    #[serde(default)]
    max_downloads: Option<i64>,
    #[serde(default)]
    drop_max_file_bytes: Option<i64>,
    #[serde(default)]
    drop_max_total_bytes: Option<i64>,
    #[serde(default)]
    drop_max_files: Option<i64>,
    /// Deliveries to switch on besides the web page, e.g. `["webdav"]`.
    #[serde(default)]
    deliveries: Vec<String>,
}

pub async fn create_share(
    State(state): State<AppState>,
    Extension(user): Extension<AdminUser>,
    Extension(client): Extension<Client>,
    Json(req): Json<CreateShare>,
) -> Result<Response, ApiError> {
    let now = util::now();
    let mount = state
        .mounts
        .get(&req.mount)
        .ok_or_else(|| ApiError::invalid("unknown mount"))?;
    let path =
        VPath::parse(&req.path).map_err(|e| ApiError::invalid(format!("invalid path: {e}")))?;
    let target = mount.provider.stat(&path).await.map_err(storage_error)?;
    if req.kind == ShareKind::Drop {
        if !mount.writable {
            return Err(ApiError::invalid(
                "this mount is read-only; uploads are only possible into writable mounts",
            ));
        }
        if !target.is_dir() {
            return Err(ApiError::invalid("uploads need a folder as target"));
        }
    }

    let password = req.password.filter(|p| !p.is_empty());
    let password_hash = match &password {
        Some(password) => {
            check_password(password)?;
            Some(state.passwords.hash(password).await.map_err(|e| {
                tracing::error!(error = %e, "password hashing failed");
                ApiError::internal()
            })?)
        }
        None => None,
    };
    let settings = normalize(
        req.kind,
        ShareSettings {
            label: clean_label(&req.label)?,
            password_hash,
            expires_at: req.expires_at,
            max_downloads: req.max_downloads,
            drop_max_file_bytes: req.drop_max_file_bytes,
            drop_max_total_bytes: req.drop_max_total_bytes,
            drop_max_files: req.drop_max_files,
            deliveries: select_deliveries(&state, req.kind, &req.deliveries)?,
        },
        now,
    )?;

    let token = random_token();
    let id = uuid::Uuid::new_v4().simple().to_string();
    let share = Share {
        token_sealed: Some(state.vault.seal(&id, &token)),
        id,
        kind: req.kind,
        mount: mount.name.clone(),
        path: path.as_str().to_owned(),
        is_dir: target.is_dir(),
        label: settings.label,
        password_hash: settings.password_hash,
        expires_at: settings.expires_at,
        max_downloads: settings.max_downloads,
        download_count: 0,
        drop_max_file_bytes: settings.drop_max_file_bytes,
        drop_max_total_bytes: settings.drop_max_total_bytes,
        drop_max_files: settings.drop_max_files,
        upload_count: 0,
        upload_bytes: 0,
        created_by: user.subject.clone(),
        created_by_name: user.name.clone(),
        created_at: now,
        revoked_at: None,
        deliveries: settings.deliveries,
    };
    state.db.insert_share(&share, &sha256_hex(&token)).await?;
    metrics::counter!("fileport_shares_created_total", "kind" => share.kind.as_str()).increment(1);
    state
        .audit(
            &user.actor(),
            "share.created",
            Some(&share.id),
            client.ip,
            &format!("{} {}:/{}", share.kind.as_str(), share.mount, share.path),
        )
        .await;

    // The only time the link is ever returned: only its hash is stored.
    let url = share_url(&state, &token);
    Ok((
        StatusCode::CREATED,
        Json(json!({ "share": ShareView::new(&state, share, now), "url": url })),
    )
        .into_response())
}

/// Distinguishes an absent field (keep the value) from an explicit `null`
/// (clear the value).
fn nullable<'de, T, D>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Option::<T>::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateShare {
    #[serde(default)]
    label: Option<String>,
    /// A string sets a new password, `null` removes the protection.
    #[serde(default, deserialize_with = "nullable")]
    password: Option<Option<String>>,
    #[serde(default, deserialize_with = "nullable")]
    expires_at: Option<Option<i64>>,
    #[serde(default, deserialize_with = "nullable")]
    max_downloads: Option<Option<i64>>,
    #[serde(default, deserialize_with = "nullable")]
    drop_max_file_bytes: Option<Option<i64>>,
    #[serde(default, deserialize_with = "nullable")]
    drop_max_total_bytes: Option<Option<i64>>,
    #[serde(default, deserialize_with = "nullable")]
    drop_max_files: Option<Option<i64>>,
    /// Replaces the deliveries switched on besides the web page.
    #[serde(default)]
    deliveries: Option<Vec<String>>,
}

pub async fn update_share(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Extension(user): Extension<AdminUser>,
    Extension(client): Extension<Client>,
    Json(req): Json<UpdateShare>,
) -> Result<Json<ShareView>, ApiError> {
    let now = util::now();
    let share = state
        .db
        .share_by_id(&id)
        .await?
        .ok_or_else(ApiError::not_found)?;

    let mut changed = Vec::new();
    let password_hash = match req.password {
        None => share.password_hash.clone(),
        Some(None) => {
            changed.push("password removed");
            None
        }
        Some(Some(password)) => {
            check_password(&password)?;
            changed.push("password set");
            Some(state.passwords.hash(&password).await.map_err(|e| {
                tracing::error!(error = %e, "password hashing failed");
                ApiError::internal()
            })?)
        }
    };
    if req.label.is_some() {
        changed.push("label");
    }
    if req.expires_at.is_some() {
        changed.push("expiry");
    }
    if req.max_downloads.is_some() {
        changed.push("download limit");
    }
    if req.drop_max_file_bytes.is_some()
        || req.drop_max_total_bytes.is_some()
        || req.drop_max_files.is_some()
    {
        changed.push("upload limits");
    }

    // Unchanged deliveries are kept as they are, also if the server no
    // longer offers one of them.
    let deliveries = match req.deliveries {
        Some(requested) => {
            let selected = select_deliveries(&state, share.kind, &requested)?;
            if selected != share.deliveries {
                changed.push("deliveries");
            }
            selected
        }
        None => share.deliveries.clone(),
    };

    // An unchanged expiry in the past is fine; only new values are checked.
    let expires_changed = req.expires_at.is_some();
    let settings = ShareSettings {
        label: match req.label {
            Some(label) => clean_label(&label)?,
            None => share.label.clone(),
        },
        password_hash,
        expires_at: req.expires_at.unwrap_or(share.expires_at),
        max_downloads: req.max_downloads.unwrap_or(share.max_downloads),
        drop_max_file_bytes: req.drop_max_file_bytes.unwrap_or(share.drop_max_file_bytes),
        drop_max_total_bytes: req
            .drop_max_total_bytes
            .unwrap_or(share.drop_max_total_bytes),
        drop_max_files: req.drop_max_files.unwrap_or(share.drop_max_files),
        deliveries,
    };
    let settings = normalize(
        share.kind,
        settings,
        if expires_changed { now } else { i64::MIN },
    )?;
    if !state.db.update_share(&id, &settings).await? {
        return Err(ApiError::not_found());
    }
    state
        .audit(
            &user.actor(),
            "share.updated",
            Some(&id),
            client.ip,
            &changed.join(", "),
        )
        .await;
    let share = state
        .db
        .share_by_id(&id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(ShareView::new(&state, share, now)))
}

pub async fn revoke_share(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Extension(user): Extension<AdminUser>,
    Extension(client): Extension<Client>,
) -> Result<Json<ShareView>, ApiError> {
    let now = util::now();
    if state.db.revoke_share(&id, now).await? {
        state
            .audit(&user.actor(), "share.revoked", Some(&id), client.ip, "")
            .await;
    }
    let share = state
        .db
        .share_by_id(&id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(ShareView::new(&state, share, now)))
}

/// Returns the link of a share. Every retrieval is recorded in the audit log.
pub async fn share_link(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Extension(user): Extension<AdminUser>,
    Extension(client): Extension<Client>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let share = state
        .db
        .share_by_id(&id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let token = stored_token(&state, &share).ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "link_unavailable",
            "the link of this share is not stored; create a new link",
        )
    })?;
    state
        .audit(&user.actor(), "share.link_viewed", Some(&id), client.ip, "")
        .await;
    Ok(Json(json!({ "url": share_url(&state, &token) })))
}

/// Issues a new link for a share; the previous link stops working.
pub async fn rotate_share(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Extension(user): Extension<AdminUser>,
    Extension(client): Extension<Client>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let token = random_token();
    if !state
        .db
        .rotate_share_token(&id, &sha256_hex(&token), &state.vault.seal(&id, &token))
        .await?
    {
        return Err(ApiError::not_found());
    }
    state
        .audit(
            &user.actor(),
            "share.link_renewed",
            Some(&id),
            client.ip,
            "",
        )
        .await;
    let share = state
        .db
        .share_by_id(&id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(json!({
        "share": ShareView::new(&state, share, util::now()),
        "url": share_url(&state, &token),
    })))
}

pub async fn delete_share(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Extension(user): Extension<AdminUser>,
    Extension(client): Extension<Client>,
) -> Result<StatusCode, ApiError> {
    let share = state
        .db
        .share_by_id(&id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    state.db.delete_share(&id).await?;
    state
        .audit(
            &user.actor(),
            "share.deleted",
            Some(&id),
            client.ip,
            &format!("{} {}:/{}", share.kind.as_str(), share.mount, share.path),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

// ---- audit log --------------------------------------------------------------

#[derive(Deserialize)]
pub struct AuditQuery {
    #[serde(default)]
    share_id: Option<String>,
    /// Return entries older than this entry id.
    #[serde(default)]
    before: Option<i64>,
    #[serde(default)]
    limit: Option<i64>,
}

pub async fn audit(
    State(state): State<AppState>,
    Query(query): Query<AuditQuery>,
) -> Result<Json<Vec<AuditEntry>>, ApiError> {
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let entries = state
        .db
        .list_audit(query.share_id.as_deref(), query.before, limit)
        .await?;
    Ok(Json(entries))
}
