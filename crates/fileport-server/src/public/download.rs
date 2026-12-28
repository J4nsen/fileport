//! File downloads (with resume). Folder archives are in [`super::archive`].

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::Extension;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use fileport_core::{Entry, FileReader, VPath};
use futures_util::Stream;
use tokio::io::AsyncReadExt;
use tokio_util::io::ReaderStream;

use super::PublicError;
use super::share::{Resolved, WebShare, resolve};
use crate::access::{self, RESUME_WINDOW};
use crate::db::ShareKind;
use crate::ops::Active;
use crate::state::{AppState, Client};
use crate::util::{self, ByteRange, attachment, parse_range};

pub(super) const STREAM_CHUNK: usize = 64 * 1024;

/// A response body stream that keeps resources alive while it is being
/// sent, counts the bytes, and can turn a premature end into an error.
pub(crate) struct Guarded<S, G> {
    pub inner: S,
    /// Dropped when the stream ends or, if the visitor goes away before
    /// that, together with the body.
    pub guard: Option<G>,
    /// If set, the number of bytes the stream still has to yield. Ending
    /// before that is an error: the producer failed and the client must not
    /// mistake the data for complete.
    pub remaining: Option<u64>,
    pub kind: &'static str,
    /// Counts the download as being sent, as long as `guard` is kept.
    active: Option<Active>,
}

impl<S, G> Guarded<S, G> {
    pub fn new(inner: S, guard: G, remaining: Option<u64>, kind: &'static str) -> Self {
        Guarded {
            inner,
            guard: Some(guard),
            remaining,
            kind,
            active: Some(Active::new(
                metrics::gauge!("fileport_downloads_active", "kind" => kind),
            )),
        }
    }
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
                self.active = None;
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
        util::now() + RESUME_WINDOW.as_secs() as i64,
    );
    util::set_cookie(
        &grant_cookie_name(r),
        &value,
        &r.base(),
        state.public_secure(),
        Some(RESUME_WINDOW),
    )
}

/// Status and headers of the response for (a range of) a file.
pub(crate) struct FileHead {
    res: Response,
    /// The bytes `start..start + len` of the file are sent.
    pub start: u64,
    len: u64,
}

/// Identifies a version of a file by its size and modification time.
pub(crate) fn file_etag(entry: &Entry) -> String {
    let mtime = entry.modified.and_then(util::unix_seconds);
    format!("W/\"{:x}-{:x}\"", entry.size, mtime.unwrap_or(0))
}

/// Works out what to send for a request for the file `entry`, honouring
/// `Range` and `If-Range`. `Err` is the finished answer to a range that
/// lies outside the file.
pub(crate) fn file_head(entry: &Entry, headers: &HeaderMap) -> Result<FileHead, Box<Response>> {
    let size = entry.size;
    let etag = file_etag(entry);
    let last_modified = entry
        .modified
        .and_then(util::unix_seconds)
        .map(util::http_date);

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
        ByteRange::Unsatisfiable => {
            let mut res = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
            res.headers_mut().insert(
                header::CONTENT_RANGE,
                HeaderValue::from_str(&format!("bytes */{size}")).expect("ASCII"),
            );
            return Err(Box::new(res));
        }
    };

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
    Ok(FileHead { res, start, len })
}

impl FileHead {
    /// The response without a body, as for `HEAD`.
    pub fn into_head(self) -> Response {
        self.res
    }

    pub fn headers_mut(&mut self) -> &mut HeaderMap {
        self.res.headers_mut()
    }

    /// The response with the file's content. `reader` must be positioned at
    /// [`FileHead::start`]; `guard` is kept until everything was sent.
    pub fn into_response<G>(mut self, reader: FileReader, guard: G, kind: &'static str) -> Response
    where
        G: Send + Unpin + 'static,
    {
        let stream = ReaderStream::with_capacity(reader.reader.take(self.len), STREAM_CHUNK);
        *self.res.body_mut() = Body::from_stream(Guarded::new(stream, guard, None, kind));
        self.res
    }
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
    let head = file_head(&entry, &headers);

    // A request counts as a new download unless it continues one that was
    // already counted for this visitor.
    let start = head.as_ref().map_or(0, |head| head.start);
    let resuming = start > 0 && has_grant(&state, &r, &headers);
    if r.share.downloads_exhausted() && !resuming {
        return Err(PublicError::NotFound);
    }
    let mut head = match head {
        Ok(head) => head,
        Err(unsatisfiable) => return Ok(*unsatisfiable),
    };
    if method == Method::HEAD {
        return Ok(head.into_head());
    }

    let slot = state
        .downloads
        .try_acquire(client.key)
        .ok_or(PublicError::Busy)?;
    let reader = provider.open_read(&abs, start).await?;
    if !resuming {
        access::count_download(&state, &r, &client, "file", rel.as_str()).await?;
        head.headers_mut()
            .insert(header::SET_COOKIE, grant_cookie(&state, &r));
    }
    Ok(head.into_response(reader, slot, "file"))
}
