//! On-the-fly folder archives, with resume.
//!
//! A folder is sent as a ZIP archive without compression. Its bytes follow
//! from the names, sizes and times of the files and their contents alone,
//! so the archive is never stored: every request produces it again, and a
//! `Range` request produces just the requested part of it.
//!
//! Files before the start of a range are not read to be sent, but the
//! directory at the end of the archive needs the CRC-32 of every file. For
//! files that are skipped it is taken from the [remembered checksums], in
//! memory or in the database, or computed in the background while the rest
//! is already on its way.
//!
//! [remembered checksums]: crate::checksums

use std::io;
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use axum::Extension;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use fileport_core::{StorageError, StorageProvider, VPath, WalkEntry, WalkLimits, walk};
use fileport_zip::{Member, Resume, ZipWriter, archive_layout};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::io::ReaderStream;

use super::PublicError;
use super::download::{Guarded, STREAM_CHUNK, grant_cookie, has_grant};
use super::share::{WebShare, resolve};
use crate::access;
use crate::checksums::ChecksumKey;
use crate::db::ShareKind;
use crate::state::{AppState, Client};
use crate::util::{ByteRange, attachment, parse_range};

/// Buffer between the archive writer task and the HTTP response.
const ARCHIVE_PIPE: usize = 256 * 1024;
const MAX_ARCHIVE_DEPTH: usize = 64;
/// Read size when only a checksum is computed.
const CHECKSUM_BUFFER: usize = 1024 * 1024;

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

/// Identifies the exact archive a folder currently results in. Two requests
/// with the same tag get the same bytes, unless a file was changed without
/// its size or modification time changing.
fn archive_etag(top: &str, entries: &[WalkEntry], names: &[String]) -> String {
    let mut hasher = Sha256::new();
    let mut text = |s: &str| {
        hasher.update((s.len() as u64).to_le_bytes());
        hasher.update(s.as_bytes());
    };
    text(top);
    for name in names {
        text(name);
    }
    for e in entries {
        let modified = e
            .entry
            .modified
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(u128::MAX, |d| d.as_nanos());
        hasher.update([u8::from(e.entry.is_dir())]);
        hasher.update(e.entry.size.to_le_bytes());
        hasher.update(modified.to_le_bytes());
    }
    let digest = hasher.finalize();
    let hex: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
    format!("\"{hex}\"")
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
    // Once the download limit is reached, only a visitor whose download was
    // counted may come back, to continue it.
    let granted = has_grant(&state, &r, &headers);
    if r.share.downloads_exhausted() && !granted {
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
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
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
    .await
    .map_err(|e| match e {
        StorageError::LimitExceeded(reason) => {
            tracing::info!(share = %r.share.id, path = %rel, reason, "folder cannot be archived");
            if reason == WalkLimits::TOO_LARGE {
                PublicError::ArchiveTooLarge
            } else {
                PublicError::ArchiveTooManyFiles
            }
        }
        other => other.into(),
    })?;

    // Backslashes are legal in Unix file names but act as separators for
    // many ZIP readers, so they are replaced inside the archive.
    let names: Vec<String> = entries
        .iter()
        .map(|e| format!("{top}/{}", e.path.as_str().replace('\\', "_")))
        .collect();
    let layout = archive_layout(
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
        tracing::warn!(share = %r.share.id, error = %e, "cannot lay out archive");
        PublicError::ArchiveTooManyFiles
    })?;
    let total = layout.size;
    let etag = archive_etag(&top, &entries, &names);

    let mut range = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map_or(ByteRange::Full, |v| parse_range(v, total));
    // A range is only valid for the archive the client saw the start of.
    if let Some(condition) = headers.get(header::IF_RANGE).and_then(|v| v.to_str().ok())
        && condition != etag
    {
        range = ByteRange::Full;
    }
    let (start, len, partial) = match range {
        ByteRange::Full => (0, total, false),
        ByteRange::Partial { start, end } => (start, end - start + 1, true),
        ByteRange::Unsatisfiable => (0, 0, false),
    };

    // A request counts as a new download unless it continues one that was
    // already counted for this visitor.
    let resuming = start > 0 && granted;
    if r.share.downloads_exhausted() && !resuming {
        return Err(PublicError::NotFound);
    }
    if range == ByteRange::Unsatisfiable {
        let mut res = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
        res.headers_mut().insert(
            header::CONTENT_RANGE,
            HeaderValue::from_str(&format!("bytes */{total}")).expect("ASCII"),
        );
        return Ok(res);
    }

    if !resuming {
        let mut detail = format!("zip:{rel} ({} entries, {total} bytes)", entries.len());
        if start > 0 {
            detail.push_str(&format!(", from byte {start}"));
        }
        access::count_download(&state, &r, &client, "archive", &detail).await?;
        res.headers_mut()
            .insert(header::SET_COOKIE, grant_cookie(&state, &r));
    }

    let job = Job {
        state: state.clone(),
        provider,
        mount: r.mount.name.clone(),
        base: abs,
        top,
        entries,
        names,
        start,
        end: start + len,
        central_directory: layout.central_directory,
    };
    let (writer, reader) = tokio::io::duplex(ARCHIVE_PIPE);
    // Dropped when the response body ends or is dropped: when everything
    // was sent, or when the visitor went away. Either way there is nothing
    // left to produce.
    let (body_alive, mut body_gone) = oneshot::channel::<()>();
    let share_id = r.share.id.clone();
    tokio::spawn(async move {
        // Holds the concurrency slot for as long as the archive is produced.
        let _slot = slot;
        tokio::select! {
            result = write_archive(job, writer) => match result {
                Ok(()) => {}
                // The visitor cancelled the download.
                Err(e) if is_disconnect(&e) => {}
                Err(e) => tracing::warn!(share = %share_id, error = %e, "archive aborted"),
            },
            _ = &mut body_gone => {}
        }
    });

    *res.status_mut() = if partial {
        StatusCode::PARTIAL_CONTENT
    } else {
        StatusCode::OK
    };
    let h = res.headers_mut();
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    h.insert(header::ETAG, HeaderValue::from_str(&etag).expect("ASCII"));
    if partial {
        h.insert(
            header::CONTENT_RANGE,
            HeaderValue::from_str(&format!("bytes {start}-{}/{total}", start + len - 1))
                .expect("ASCII"),
        );
    }
    *res.body_mut() = Body::from_stream(Guarded::new(
        ReaderStream::with_capacity(reader.take(len), STREAM_CHUNK),
        body_alive,
        // If the writer fails, the response fails instead of ending as if
        // it were complete.
        Some(len),
        "archive",
    ));
    Ok(res)
}

fn is_disconnect(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .is_some_and(|io| io.kind() == io::ErrorKind::BrokenPipe)
    })
}

/// Everything the writer task needs to produce (a part of) an archive.
struct Job {
    state: AppState,
    provider: Arc<dyn StorageProvider>,
    mount: String,
    /// The archived folder inside the mount.
    base: VPath,
    top: String,
    entries: Vec<WalkEntry>,
    names: Vec<String>,
    /// The bytes `start..end` of the archive are produced.
    start: u64,
    end: u64,
    central_directory: u64,
}

/// A file before the start of the range whose checksum is not known yet.
struct Skipped {
    /// Index of the member in the archive, see [`ZipWriter::set_crc`].
    member: usize,
    path: VPath,
    size: u64,
    key: Option<ChecksumKey>,
}

/// Checksums computed in the background, in the order they are needed. The
/// task ends with the archive it works for.
struct Checksums {
    results: mpsc::UnboundedReceiver<(usize, io::Result<u32>)>,
    task: JoinHandle<()>,
}

impl Drop for Checksums {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The checksum of the first `len` bytes of a file.
async fn checksum(provider: &dyn StorageProvider, path: &VPath, len: u64) -> io::Result<u32> {
    let source = provider
        .open_read(path, 0)
        .await
        .map_err(io::Error::other)?;
    let mut reader = source.reader.take(len);
    let mut hasher = crc32fast::Hasher::new();
    let mut buf = vec![0; CHECKSUM_BUFFER.min(len.max(1) as usize)];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    if hasher.total_len() != len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("{path} ended after {} of {len} bytes", hasher.total_len()),
        ));
    }
    Ok(hasher.finalize())
}

/// Starts getting the checksums a resumed archive is missing: first that of
/// the part of a file before the resume position (`prefix`), then those of
/// the files that were skipped entirely. The latter come from the database
/// where it has them, and are computed otherwise.
fn spawn_checksums(
    state: AppState,
    provider: Arc<dyn StorageProvider>,
    prefix: Option<(VPath, u64, oneshot::Sender<io::Result<u32>>)>,
    skipped: Vec<Skipped>,
) -> Checksums {
    let (tx, results) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        if let Some((path, len, reply)) = prefix {
            let _ = reply.send(checksum(provider.as_ref(), &path, len).await);
        }
        let keys: Vec<ChecksumKey> = skipped.iter().filter_map(|file| file.key).collect();
        let saved = state.checksums.load(&state.db, &keys).await;
        for file in skipped {
            let result = match file.key.and_then(|key| saved.get(&key)) {
                Some(crc) => Ok(*crc),
                None => {
                    let result = checksum(provider.as_ref(), &file.path, file.size).await;
                    if let Ok(crc) = result {
                        state.checksums.insert(file.key, crc);
                    }
                    result
                }
            };
            if tx.send((file.member, result)).is_err() {
                break;
            }
        }
    });
    Checksums { results, task }
}

/// Streams the bytes `start..end` of the archive into `out`. On any error
/// the pipe is simply dropped, and the response fails because it is short.
async fn write_archive(job: Job, out: DuplexStream) -> anyhow::Result<()> {
    let Job {
        state,
        provider,
        mount,
        base,
        top,
        entries,
        names,
        start,
        end,
        central_directory,
    } = job;
    // Without the central directory in the range, the checksums of files
    // before it are not needed at all.
    let wants_directory = end > central_directory;

    let mut zip = ZipWriter::resume(out, start);
    zip.add_dir(&top, None).await?;
    let mut skipped = Vec::new();
    let mut checksums: Option<Checksums> = None;
    for (e, name) in entries.iter().zip(&names) {
        if zip.bytes_written() >= end {
            return Ok(());
        }
        if e.entry.is_dir() {
            zip.add_dir(name, e.entry.modified).await?;
            continue;
        }
        let (size, modified) = (e.entry.size, e.entry.modified);
        let path = base.join(&e.path)?;
        let key = ChecksumKey::new(&mount, &path, size, modified);
        match zip.plan_file(name, size)? {
            Resume::Skip => {
                let known = state.checksums.get(key);
                let member = zip.skip_file(name, size, modified, known)?;
                if known.is_none() && wants_directory {
                    skipped.push(Skipped {
                        member,
                        path,
                        size,
                        key,
                    });
                }
            }
            Resume::From(0) => {
                // All skipped files precede the first one that is sent.
                if checksums.is_none() && !skipped.is_empty() {
                    let skipped = std::mem::take(&mut skipped);
                    checksums = Some(spawn_checksums(
                        state.clone(),
                        provider.clone(),
                        None,
                        skipped,
                    ));
                }
                let source = provider.open_read(&path, 0).await?;
                let crc = zip.add_file(name, size, modified, source.reader).await?;
                state.checksums.insert(key, crc);
            }
            Resume::From(offset) => {
                let source = provider.open_read(&path, offset).await?;
                if let Some(crc) = state.checksums.recall(&state.db, key).await {
                    if !skipped.is_empty() {
                        let skipped = std::mem::take(&mut skipped);
                        checksums = Some(spawn_checksums(
                            state.clone(),
                            provider.clone(),
                            None,
                            skipped,
                        ));
                    }
                    zip.add_file_tail(name, size, modified, offset, source.reader, crc)
                        .await?;
                } else {
                    let (reply, prefix_crc) = oneshot::channel();
                    checksums = Some(spawn_checksums(
                        state.clone(),
                        provider.clone(),
                        Some((path.clone(), offset, reply)),
                        std::mem::take(&mut skipped),
                    ));
                    let crc = zip
                        .add_file_tail_hashed(name, size, modified, offset, source.reader, async {
                            prefix_crc
                                .await
                                .unwrap_or_else(|_| Err(io::Error::other("checksum task ended")))
                        })
                        .await?;
                    state.checksums.insert(key, crc);
                }
            }
        }
    }
    if !wants_directory {
        return Ok(());
    }

    if checksums.is_none() && !skipped.is_empty() {
        checksums = Some(spawn_checksums(state.clone(), provider, None, skipped));
    }
    if let Some(checksums) = &mut checksums {
        while let Some((member, crc)) = checksums.results.recv().await {
            zip.set_crc(member, crc?);
        }
    }
    let mut out = zip.finish().await?;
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
