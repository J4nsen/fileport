//! Uploads into drop shares.
//!
//! Visitors of a drop share can add files and nothing else: they cannot
//! list, read, overwrite or delete anything.

use std::time::Duration;

use axum::Extension;
use axum::body::Body;
use axum::extract::{Multipart, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use fileport_core::{FileName, FileWriter, StorageProvider, VPath};
use futures_util::StreamExt;
use tokio::io::AsyncWriteExt;

use super::PublicError;
use super::share::{Resolved, WebShare, resolve};
use crate::db::{Share, ShareKind};
use crate::state::{AppState, Client};
use crate::util::encode_component;

/// An upload is aborted if the client sends nothing for this long.
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// The largest file this share accepts: its own limit, capped by the
/// server-wide one.
pub fn max_file_bytes(state: &AppState, share: &Share) -> u64 {
    let global = state.config.limits.upload_max_file_bytes;
    match share.drop_max_file_bytes {
        Some(limit) => (limit.max(0) as u64).min(global),
        None => global,
    }
}

/// Quota reserved for an upload in progress. If the upload does not finish
/// (including when the client disconnects and the handler is dropped), the
/// reservation is given back.
struct Reservation {
    state: AppState,
    share_id: String,
    bytes: i64,
    settled: bool,
}

impl Reservation {
    async fn acquire(
        state: &AppState,
        share: &Share,
        bytes: u64,
    ) -> Result<Reservation, PublicError> {
        let bytes = i64::try_from(bytes).map_err(|_| PublicError::TooLarge)?;
        if !state.db.reserve_upload(&share.id, bytes).await? {
            return Err(PublicError::Quota);
        }
        Ok(Reservation {
            state: state.clone(),
            share_id: share.id.clone(),
            bytes,
            settled: false,
        })
    }

    /// Replaces the reserved size by the number of bytes actually stored.
    async fn commit(mut self, actual: u64) -> Result<(), PublicError> {
        self.settled = true;
        self.state
            .db
            .settle_upload(&self.share_id, self.bytes, Some(actual as i64))
            .await?;
        Ok(())
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        let (state, share_id, bytes) = (self.state.clone(), self.share_id.clone(), self.bytes);
        tokio::spawn(async move {
            if let Err(e) = state.db.settle_upload(&share_id, bytes, None).await {
                tracing::error!(share = %share_id, error = %e, "cannot release upload reservation");
            }
        });
    }
}

/// A file being received. Dropping it without calling `finish` discards
/// everything written so far.
struct Incoming {
    writer: Box<dyn FileWriter>,
    received: u64,
    max: u64,
}

impl Incoming {
    async fn create(
        provider: &dyn StorageProvider,
        dir: &VPath,
        name: &FileName,
        max: u64,
    ) -> Result<Incoming, PublicError> {
        Ok(Incoming {
            writer: provider.create(dir, name).await?,
            received: 0,
            max,
        })
    }

    async fn push(&mut self, chunk: &[u8]) -> Result<(), PublicError> {
        self.received += chunk.len() as u64;
        if self.received > self.max {
            return Err(PublicError::TooLarge);
        }
        self.writer.write_all(chunk).await.map_err(|e| {
            tracing::error!(error = %e, "cannot write upload");
            PublicError::Internal
        })
    }

    /// Makes the file visible and returns its final name and size.
    async fn finish(self) -> Result<(String, u64), PublicError> {
        let name = self.writer.commit().await?;
        Ok((name, self.received))
    }
}

/// Checks common to both upload endpoints.
async fn drop_share(
    state: &AppState,
    token: &str,
    headers: &HeaderMap,
) -> Result<Resolved, PublicError> {
    let r = resolve(state, token).await?;
    if r.share.kind != ShareKind::Drop || !r.is_unlocked(state, headers) {
        return Err(PublicError::NotFound);
    }
    Ok(r)
}

fn content_length(headers: &HeaderMap) -> Result<u64, PublicError> {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .ok_or(PublicError::LengthRequired)
}

/// `PUT /s/{token}/upload/{name}` with the raw file as body. Used by the
/// upload script, one request per file.
pub async fn put(
    State(state): State<AppState>,
    Path((token, name)): Path<(String, String)>,
    headers: HeaderMap,
    Extension(client): Extension<Client>,
    body: Body,
) -> Result<Response, PublicError> {
    let r = drop_share(&state, &token, &headers).await?;
    counted(put_file(&state, &r, &name, &headers, &client, body).await)
}

async fn put_file(
    state: &AppState,
    r: &Resolved,
    name: &str,
    headers: &HeaderMap,
    client: &Client,
    body: Body,
) -> Result<Response, PublicError> {
    let name = FileName::parse(name).map_err(|_| PublicError::BadName)?;
    let declared = content_length(headers)?;
    if declared > max_file_bytes(state, &r.share) {
        return Err(PublicError::TooLarge);
    }
    let _slot = state
        .uploads
        .try_acquire(client.key)
        .ok_or(PublicError::Busy)?;
    let reservation = Reservation::acquire(state, &r.share, declared).await?;

    let mut incoming =
        Incoming::create(r.mount.provider.as_ref(), &r.root, &name, declared).await?;
    let mut stream = body.into_data_stream();
    loop {
        match tokio::time::timeout(IDLE_TIMEOUT, stream.next()).await {
            Ok(Some(Ok(chunk))) => incoming.push(&chunk).await?,
            Ok(None) => break,
            // Timeout or broken connection.
            Ok(Some(Err(_))) | Err(_) => return Err(PublicError::BadRequest),
        }
    }
    if incoming.received != declared {
        return Err(PublicError::BadRequest);
    }
    let (stored, size) = incoming.finish().await?;
    reservation.commit(size).await?;
    uploaded(state, r, client, &stored, size).await;

    let mut res = StatusCode::CREATED.into_response();
    if let Ok(value) = HeaderValue::from_str(&encode_component(&stored)) {
        res.headers_mut().insert("x-fileport-name", value);
    }
    Ok(res)
}

/// `POST /s/{token}/upload` as `multipart/form-data`. The fallback for
/// browsers without JavaScript.
pub async fn form(
    State(state): State<AppState>,
    Path(token): Path<String>,
    headers: HeaderMap,
    Extension(client): Extension<Client>,
    multipart: Multipart,
) -> Result<Response, PublicError> {
    let r = drop_share(&state, &token, &headers).await?;
    counted(form_files(&state, &r, &headers, &client, multipart).await)
}

async fn form_files(
    state: &AppState,
    r: &Resolved,
    headers: &HeaderMap,
    client: &Client,
    mut multipart: Multipart,
) -> Result<Response, PublicError> {
    // The size of the individual files is not known up front; the size of
    // the whole request is an upper bound for each of them.
    let request_len = content_length(headers)?;
    let max = max_file_bytes(state, &r.share);
    let _slot = state
        .uploads
        .try_acquire(client.key)
        .ok_or(PublicError::Busy)?;

    let mut count = 0u32;
    loop {
        let next = tokio::time::timeout(IDLE_TIMEOUT, multipart.next_field()).await;
        let Ok(Ok(field)) = next else {
            return Err(PublicError::BadRequest);
        };
        let Some(mut field) = field else { break };
        // An empty file input is submitted as a part with an empty name.
        let Some(filename) = field.file_name().filter(|n| !n.is_empty()) else {
            continue;
        };
        // Some browsers send a full client-side path.
        let filename = filename.rsplit(['/', '\\']).next().unwrap_or(filename);
        let name = FileName::parse(filename).map_err(|_| PublicError::BadName)?;

        let reservation = Reservation::acquire(state, &r.share, request_len.min(max)).await?;
        let mut incoming = Incoming::create(r.mount.provider.as_ref(), &r.root, &name, max).await?;
        loop {
            match tokio::time::timeout(IDLE_TIMEOUT, field.chunk()).await {
                Ok(Ok(Some(chunk))) => incoming.push(&chunk).await?,
                Ok(Ok(None)) => break,
                Ok(Err(_)) | Err(_) => return Err(PublicError::BadRequest),
            }
        }
        let (stored, size) = incoming.finish().await?;
        reservation.commit(size).await?;
        uploaded(state, r, client, &stored, size).await;
        count += 1;
    }
    Ok(Redirect::to(&format!("{}?uploaded={count}", r.base())).into_response())
}

/// Records why an upload into an existing drop share did not succeed.
fn counted(result: Result<Response, PublicError>) -> Result<Response, PublicError> {
    if let Err(e) = &result {
        metrics::counter!("fileport_uploads_rejected_total", "reason" => e.code()).increment(1);
    }
    result
}

async fn uploaded(state: &AppState, r: &Resolved, client: &Client, name: &str, size: u64) {
    metrics::counter!("fileport_uploads_total").increment(1);
    metrics::counter!("fileport_received_bytes_total").increment(size);
    state
        .audit(
            "visitor",
            "share.upload",
            Some(&r.share.id),
            client.ip,
            &format!("{name} ({size} bytes)"),
        )
        .await;
}
