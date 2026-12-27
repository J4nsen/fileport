//! File downloads (with resume) and on-the-fly folder archives.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Extension;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use fileport_core::{StorageProvider, VPath, WalkEntry, WalkLimits, walk};
use fileport_zip::{Member, ZipWriter, archive_size};
use futures_util::Stream;
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio_util::io::ReaderStream;

use super::PublicError;
use super::share::{Resolved, resolve};
use crate::db::ShareKind;
use crate::state::{AppState, Client};
use crate::util::{self, ByteRange, attachment, parse_range};

const STREAM_CHUNK: usize = 64 * 1024;
/// Buffer between the archive writer task and the HTTP response.
const ARCHIVE_PIPE: usize = 256 * 1024;
/// How long a counted download may be resumed without counting again.
const GRANT_LIFETIME: Duration = Duration::from_secs(12 * 3600);
const MAX_ARCHIVE_DEPTH: usize = 64;

/// A response body stream that keeps resources alive while it is being
/// sent, counts the bytes, and can turn a premature end into an error.
struct Guarded<S, G> {
    inner: S,
    _guard: G,
    /// If set, the stream ending while this is still false is an error: the
    /// producer failed and the client must not mistake the data for complete.
    completed: Option<Arc<AtomicBool>>,
    kind: &'static str,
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
                metrics::counter!("fileport_sent_bytes_total", "kind" => self.kind)
                    .increment(chunk.len() as u64);
            }
            Some(Err(_)) => {}
            None => {
                if let Some(completed) = self.completed.take()
                    && !completed.load(Ordering::Acquire)
                {
                    return Poll::Ready(Some(Err(io::Error::other("archive aborted"))));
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
fn has_grant(state: &AppState, r: &Resolved, headers: &HeaderMap) -> bool {
    util::cookie(headers, &grant_cookie_name(r)).is_some_and(|value| {
        state
            .signer
            .verify("grant", &[&r.share.id], value, util::now())
    })
}

fn grant_cookie(state: &AppState, r: &Resolved) -> HeaderValue {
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
        _guard: slot,
        completed: None,
        kind: "file",
    });
    Ok(res)
}

#[derive(Deserialize)]
pub struct ArchiveQuery {
    /// Sub-folder to archive; the whole share if absent.
    #[serde(default)]
    p: Option<String>,
}

/// Makes a string usable as the top-level folder of an archive.
fn archive_root_name(candidate: &str) -> String {
    let cleaned: String = candidate
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '/' | '\\') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let cleaned = cleaned.trim().trim_matches('.').to_owned();
    if cleaned.is_empty() {
        "download".to_owned()
    } else {
        cleaned
    }
}

pub async fn archive(
    State(state): State<AppState>,
    Path(token): Path<String>,
    Query(query): Query<ArchiveQuery>,
    method: Method,
    headers: HeaderMap,
    Extension(client): Extension<Client>,
) -> Result<Response, PublicError> {
    let r = resolve(&state, &token).await?;
    if r.share.kind != ShareKind::Download || !r.share.is_dir {
        return Err(PublicError::NotFound);
    }
    if !r.is_unlocked(&state, &headers) {
        return Ok(r.redirect_to_landing());
    }
    if r.share.downloads_exhausted() {
        return Err(PublicError::NotFound);
    }
    let rel = VPath::parse(query.p.as_deref().unwrap_or("")).map_err(|_| PublicError::NotFound)?;
    let abs = r.target(&rel)?;
    let top = archive_root_name(&match rel.file_name() {
        Some(name) => name.to_owned(),
        None => r.title(),
    });

    let mut res = Response::new(Body::empty());
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/zip"),
    );
    h.insert(
        header::CONTENT_DISPOSITION,
        attachment(&format!("{top}.zip")),
    );
    if method == Method::HEAD {
        return Ok(res);
    }

    // Taken before walking the tree: the walk is the expensive part.
    let slot = state
        .archives
        .try_acquire(client.key)
        .ok_or(PublicError::Busy)?;
    let limits = &state.config.limits;
    let provider = r.mount.provider.clone();
    let entries = walk(
        provider.as_ref(),
        &abs,
        WalkLimits {
            max_entries: limits.archive_max_entries,
            max_total_bytes: limits.archive_max_bytes,
            max_depth: MAX_ARCHIVE_DEPTH,
        },
    )
    .await?;

    // Backslashes are legal in Unix file names but act as separators for
    // many ZIP readers, so they are replaced inside the archive.
    let names: Vec<String> = entries
        .iter()
        .map(|e| format!("{top}/{}", e.path.as_str().replace('\\', "_")))
        .collect();
    let total = archive_size(
        std::iter::once(Member {
            name: &top,
            is_dir: true,
            size: 0,
        })
        .chain(entries.iter().zip(&names).map(|(e, name)| Member {
            name,
            is_dir: e.entry.is_dir(),
            size: e.entry.size,
        })),
    )
    .map_err(|e| {
        tracing::warn!(error = %e, "cannot lay out archive");
        PublicError::ArchiveTooLarge
    })?;

    if !state.db.count_download(&r.share.id).await? {
        return Err(PublicError::NotFound);
    }
    metrics::counter!("fileport_downloads_total", "kind" => "archive").increment(1);
    let detail = format!("zip:{rel} ({} entries, {total} bytes)", entries.len());
    state
        .audit(
            "visitor",
            "share.download",
            Some(&r.share.id),
            client.ip,
            &detail,
        )
        .await;

    let (writer, reader) = tokio::io::duplex(ARCHIVE_PIPE);
    let completed = Arc::new(AtomicBool::new(false));
    let done = completed.clone();
    let share_id = r.share.id.clone();
    tokio::spawn(async move {
        // Holds the concurrency slot for as long as the archive is produced.
        let _slot = slot;
        match write_archive(provider, abs, top, entries, names, writer, &done).await {
            Ok(()) => {}
            // The visitor cancelled the download.
            Err(e) if is_disconnect(&e) => {}
            Err(e) => tracing::warn!(share = %share_id, error = %e, "archive aborted"),
        }
    });

    res.headers_mut()
        .insert(header::CONTENT_LENGTH, HeaderValue::from(total));
    *res.body_mut() = Body::from_stream(Guarded {
        inner: ReaderStream::with_capacity(reader, STREAM_CHUNK),
        _guard: (),
        completed: Some(completed),
        kind: "archive",
    });
    Ok(res)
}

fn is_disconnect(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .is_some_and(|io| io.kind() == io::ErrorKind::BrokenPipe)
    })
}

/// Streams the archive into `out`. On any error the pipe is simply dropped
/// without setting `done`, which makes the response fail instead of ending
/// as if it were complete.
async fn write_archive(
    provider: Arc<dyn StorageProvider>,
    base: VPath,
    top: String,
    entries: Vec<WalkEntry>,
    names: Vec<String>,
    out: DuplexStream,
    done: &AtomicBool,
) -> anyhow::Result<()> {
    let mut zip = ZipWriter::new(out);
    zip.add_dir(&top, None).await?;
    for (e, name) in entries.iter().zip(&names) {
        if e.entry.is_dir() {
            zip.add_dir(name, e.entry.modified).await?;
        } else {
            let source = provider.open_read(&base.join(&e.path)?, 0).await?;
            zip.add_file(name, e.entry.size, e.entry.modified, source.reader)
                .await?;
        }
    }
    let mut out = zip.finish().await?;
    done.store(true, Ordering::Release);
    out.shutdown().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_root_names() {
        assert_eq!(archive_root_name("Urlaub 2026"), "Urlaub 2026");
        assert_eq!(archive_root_name("a/b\\c"), "a_b_c");
        assert_eq!(archive_root_name(" .. "), "download");
        assert_eq!(archive_root_name(""), "download");
    }
}
