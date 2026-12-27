//! File downloads (with resume). Folder archives are in [`super::archive`].

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Extension;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use fileport_core::VPath;
use futures_util::Stream;
use tokio::io::AsyncReadExt;
use tokio_util::io::ReaderStream;

use super::PublicError;
use super::share::{Resolved, resolve};
use crate::db::ShareKind;
use crate::state::{AppState, Client};
use crate::util::{self, ByteRange, attachment, parse_range};

pub(super) const STREAM_CHUNK: usize = 64 * 1024;
/// How long a counted download may be resumed without counting again.
const GRANT_LIFETIME: Duration = Duration::from_secs(12 * 3600);

/// A response body stream that keeps resources alive while it is being
/// sent, counts the bytes, and can turn a premature end into an error.
pub(super) struct Guarded<S, G> {
    pub inner: S,
    /// Dropped when the stream ends or, if the visitor goes away before
    /// that, together with the body.
    pub guard: Option<G>,
    /// If set, the number of bytes the stream still has to yield. Ending
    /// before that is an error: the producer failed and the client must not
    /// mistake the data for complete.
    pub remaining: Option<u64>,
    pub kind: &'static str,
}

impl<S, G> Stream for Guarded<S, G>
where
    S: Stream<Item = io::Result<Bytes>> + Unpin,
    G: Unpin,
{
    type Item = io::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let item = match Pin::new(&mut self.inner).poll_next(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(item) => item,
        };
        match &item {
            Some(Ok(chunk)) => {
                let len = chunk.len() as u64;
                metrics::counter!("fileport_sent_bytes_total", "kind" => self.kind).increment(len);
                if let Some(remaining) = &mut self.remaining {
                    *remaining = remaining.saturating_sub(len);
                }
            }
            Some(Err(_)) => {}
            None => {
                // Not only when the body is dropped: on a connection that is
                // kept open, that can be much later.
                self.guard = None;
                if self.remaining.take().is_some_and(|missing| missing > 0) {
                    return Poll::Ready(Some(Err(io::Error::other("stream ended early"))));
                }
            }
        }
        Poll::Ready(item)
    }
}

fn grant_cookie_name(r: &Resolved) -> String {
    format!("fpg_{}", r.share.id)
}

/// Whether this visitor already started a download that was counted, which
/// entitles them to resume it.
pub(super) fn has_grant(state: &AppState, r: &Resolved, headers: &HeaderMap) -> bool {
    util::cookie(headers, &grant_cookie_name(r)).is_some_and(|value| {
        state
            .signer
            .verify("grant", &[&r.share.id], value, util::now())
    })
}

pub(super) fn grant_cookie(state: &AppState, r: &Resolved) -> HeaderValue {
    let value = state.signer.sign(
        "grant",
        &[&r.share.id],
        util::now() + GRANT_LIFETIME.as_secs() as i64,
    );
    util::set_cookie(
        &grant_cookie_name(r),
        &value,
        &r.base(),
        state.public_secure(),
        Some(GRANT_LIFETIME),
    )
}

pub async fn file(
    State(state): State<AppState>,
    Path((token, path)): Path<(String, String)>,
    method: Method,
    headers: HeaderMap,
    Extension(client): Extension<Client>,
) -> Result<Response, PublicError> {
    let r = resolve(&state, &token).await?;
    if r.share.kind != ShareKind::Download {
        return Err(PublicError::NotFound);
    }
    if !r.is_unlocked(&state, &headers) {
        return Ok(r.redirect_to_landing());
    }
    let rel = VPath::parse(&path).map_err(|_| PublicError::NotFound)?;
    let abs = r.target(&rel)?;
    let provider = &r.mount.provider;
    let entry = provider.stat(&abs).await?;
    if !entry.is_file() {
        return Err(PublicError::NotFound);
    }
    let size = entry.size;
    let mtime = entry.modified.and_then(util::unix_seconds);
    let etag = format!("W/\"{size:x}-{:x}\"", mtime.unwrap_or(0));
    let last_modified = mtime.map(util::http_date);

    let mut range = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map_or(ByteRange::Full, |v| parse_range(v, size));
    // A range is only valid for the version of the file the client saw.
    if let Some(condition) = headers.get(header::IF_RANGE).and_then(|v| v.to_str().ok())
        && condition != etag
        && Some(condition) != last_modified.as_deref()
    {
        range = ByteRange::Full;
    }
    let (start, len, partial) = match range {
        ByteRange::Full => (0, size, false),
        ByteRange::Partial { start, end } => (start, end - start + 1, true),
        ByteRange::Unsatisfiable => (0, 0, false),
    };

    // A request counts as a new download unless it continues one that was
    // already counted for this visitor.
    let resuming = start > 0 && has_grant(&state, &r, &headers);
    if r.share.downloads_exhausted() && !resuming {
        return Err(PublicError::NotFound);
    }

    if range == ByteRange::Unsatisfiable {
        let mut res = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
        res.headers_mut().insert(
            header::CONTENT_RANGE,
            HeaderValue::from_str(&format!("bytes */{size}")).expect("ASCII"),
        );
        return Ok(res);
    }

    let mut res = Response::new(Body::empty());
    *res.status_mut() = if partial {
        StatusCode::PARTIAL_CONTENT
    } else {
        StatusCode::OK
    };
    let h = res.headers_mut();
    // Never let the browser render shared content in this origin.
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    h.insert(header::CONTENT_DISPOSITION, attachment(&entry.name));
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    h.insert(header::ETAG, HeaderValue::from_str(&etag).expect("ASCII"));
    if let Some(lm) = &last_modified {
        h.insert(
            header::LAST_MODIFIED,
            HeaderValue::from_str(lm).expect("ASCII"),
        );
    }
    if partial {
        h.insert(
            header::CONTENT_RANGE,
            HeaderValue::from_str(&format!("bytes {start}-{}/{size}", start + len - 1))
                .expect("ASCII"),
        );
    }
    if method == Method::HEAD {
        return Ok(res);
    }

    let slot = state
        .downloads
        .try_acquire(client.key)
        .ok_or(PublicError::Busy)?;
    let reader = provider.open_read(&abs, start).await?;
    if !resuming {
        if !state.db.count_download(&r.share.id).await? {
            return Err(PublicError::NotFound);
        }
        metrics::counter!("fileport_downloads_total", "kind" => "file").increment(1);
        state
            .audit(
                "visitor",
                "share.download",
                Some(&r.share.id),
                client.ip,
                rel.as_str(),
            )
            .await;
        res.headers_mut()
            .insert(header::SET_COOKIE, grant_cookie(&state, &r));
    }

    let stream = ReaderStream::with_capacity(reader.reader.take(len), STREAM_CHUNK);
    *res.body_mut() = Body::from_stream(Guarded {
        inner: stream,
        guard: Some(slot),
        remaining: None,
        kind: "file",
    });
    Ok(res)
}
