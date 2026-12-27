//! Storage provider for a directory of the local filesystem.
//!
//! All filesystem access goes through a [`cap_std::fs::Dir`] handle opened
//! once on the configured root. Path resolution relative to that handle is
//! sandboxed (on Linux via `openat2(RESOLVE_BENEATH)`), so neither `..` nor
//! symlinks can lead outside the root, independent of the checks done in
//! [`fileport_core::VPath`].

use std::io::{self, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use cap_std::ambient_authority;
use cap_std::fs::{Dir, Metadata, OpenOptions};
use fileport_core::{
    Capabilities, Entry, EntryKind, FileName, FileReader, FileWriter, MountSpec,
    ProviderConfigError, ProviderFactory, StorageError, StorageProvider, VPath,
};
use serde::Deserialize;
use tokio::io::{AsyncWrite, AsyncWriteExt};

/// Prefix and suffix of in-progress uploads. Such files are never listed or
/// served, regardless of the `show_hidden` setting.
const TEMP_PREFIX: &str = ".fileport-";
const TEMP_SUFFIX: &str = ".part";
/// How many `name (n).ext` variants are tried before an upload is refused.
const MAX_NAME_COLLISIONS: u32 = 500;

fn default_max_list_entries() -> usize {
    100_000
}

/// Options of a `kind = "local"` mount.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalOptions {
    /// Absolute path of the directory to expose.
    pub root: PathBuf,
    /// Follow symlinks that point to something inside the root. Links
    /// pointing outside never resolve. Default: symlinks are ignored.
    #[serde(default)]
    pub follow_symlinks: bool,
    /// Expose files and directories whose name starts with a dot.
    #[serde(default)]
    pub show_hidden: bool,
    /// Directories with more entries than this cannot be listed.
    #[serde(default = "default_max_list_entries")]
    pub max_list_entries: usize,
}

/// Factory registered under the kind `local`.
pub struct LocalFactory;

impl ProviderFactory for LocalFactory {
    fn kind(&self) -> &'static str {
        "local"
    }

    fn build(&self, spec: &MountSpec) -> Result<Arc<dyn StorageProvider>, ProviderConfigError> {
        let invalid = |message: String| ProviderConfigError::Invalid {
            mount: spec.name.clone(),
            message,
        };
        let options: LocalOptions = toml::Value::Table(spec.options.clone())
            .try_into()
            .map_err(|e| invalid(e.to_string()))?;
        if !options.root.is_absolute() {
            return Err(invalid("root must be an absolute path".into()));
        }
        let provider = LocalProvider::open(options, spec.writable)
            .map_err(|e| invalid(format!("cannot open root: {e}")))?;
        Ok(Arc::new(provider))
    }
}

pub struct LocalProvider {
    inner: Arc<Inner>,
}

struct Inner {
    dir: Dir,
    writable: bool,
    follow_symlinks: bool,
    show_hidden: bool,
    max_list_entries: usize,
}

impl LocalProvider {
    pub fn open(options: LocalOptions, writable: bool) -> io::Result<Self> {
        let dir = Dir::open_ambient_dir(&options.root, ambient_authority())?;
        Ok(LocalProvider {
            inner: Arc::new(Inner {
                dir,
                writable,
                follow_symlinks: options.follow_symlinks,
                show_hidden: options.show_hidden,
                max_list_entries: options.max_list_entries,
            }),
        })
    }

    async fn blocking<T, F>(&self, f: F) -> Result<T, StorageError>
    where
        T: Send + 'static,
        F: FnOnce(&Inner) -> Result<T, StorageError> + Send + 'static,
    {
        let inner = self.inner.clone();
        tokio::task::spawn_blocking(move || f(&inner))
            .await
            .map_err(|e| StorageError::Io(io::Error::other(e)))?
    }
}

fn fs_path(path: &VPath) -> &Path {
    if path.is_root() {
        Path::new(".")
    } else {
        Path::new(path.as_str())
    }
}

fn is_temp_name(name: &str) -> bool {
    name.starts_with(TEMP_PREFIX) && name.ends_with(TEMP_SUFFIX)
}

fn modified(md: &Metadata) -> Option<SystemTime> {
    md.modified().ok().map(|t| t.into_std())
}

fn entry_from(name: &str, md: &Metadata) -> Option<Entry> {
    let kind = if md.is_dir() {
        EntryKind::Dir
    } else if md.is_file() {
        EntryKind::File
    } else {
        // Devices, sockets, FIFOs: never exposed.
        return None;
    };
    Some(Entry {
        name: name.to_owned(),
        kind,
        size: if kind == EntryKind::File { md.len() } else { 0 },
        modified: modified(md),
    })
}

impl Inner {
    /// Applies the visibility policy (hidden files, upload temp files,
    /// symlinks) to every component of `path`. Paths that are filtered out
    /// are reported as not found, so their existence is not revealed.
    fn check_visible(&self, path: &VPath) -> Result<(), StorageError> {
        if !self.show_hidden && path.has_hidden_component() {
            return Err(StorageError::NotFound);
        }
        if path.components().any(is_temp_name) {
            return Err(StorageError::NotFound);
        }
        if !self.follow_symlinks {
            let mut prefix = VPath::root();
            for c in path.components() {
                prefix = prefix.join_name(c)?;
                if self.dir.symlink_metadata(fs_path(&prefix))?.is_symlink() {
                    return Err(StorageError::NotFound);
                }
            }
        }
        Ok(())
    }

    /// Metadata of `path`, with sandbox violations (symlinks pointing out of
    /// the root) reported as not found.
    fn metadata(&self, path: &VPath) -> Result<Metadata, StorageError> {
        self.check_visible(path)?;
        self.dir.metadata(fs_path(path)).map_err(hide_escape)
    }

    fn stat(&self, path: &VPath) -> Result<Entry, StorageError> {
        let md = self.metadata(path)?;
        entry_from(path.file_name().unwrap_or(""), &md).ok_or(StorageError::NotFound)
    }

    fn list(&self, path: &VPath) -> Result<Vec<Entry>, StorageError> {
        let md = self.metadata(path)?;
        if !md.is_dir() {
            return Err(StorageError::NotADirectory);
        }
        let mut out = Vec::new();
        for dirent in self.dir.read_dir(fs_path(path)).map_err(hide_escape)? {
            let dirent = dirent?;
            let Ok(name) = dirent.file_name().into_string() else {
                continue; // not valid UTF-8, cannot be addressed
            };
            let Ok(child) = path.join_name(&name) else {
                continue; // control characters or too long
            };
            if (!self.show_hidden && name.starts_with('.')) || is_temp_name(&name) {
                continue;
            }
            // Entries can vanish while listing; skip instead of failing.
            let Ok(mut md) = dirent.metadata() else {
                continue;
            };
            if md.is_symlink() {
                if !self.follow_symlinks {
                    continue;
                }
                // Resolve the link; dangling or escaping links are skipped.
                match self.dir.metadata(fs_path(&child)) {
                    Ok(target) => md = target,
                    Err(_) => continue,
                }
            }
            let Some(entry) = entry_from(&name, &md) else {
                continue;
            };
            if out.len() >= self.max_list_entries {
                return Err(StorageError::LimitExceeded(
                    "directory has too many entries",
                ));
            }
            out.push(entry);
        }
        Ok(out)
    }

    fn open_read(
        &self,
        path: &VPath,
        offset: u64,
    ) -> Result<(std::fs::File, Metadata), StorageError> {
        // Check the type before opening so that a FIFO can never block us.
        let md = self.metadata(path)?;
        if !md.is_file() {
            return Err(StorageError::NotAFile);
        }
        let file = self.dir.open(fs_path(path)).map_err(hide_escape)?;
        // Re-check on the open handle: the path may have been swapped.
        let md = file.metadata()?;
        if !md.is_file() {
            return Err(StorageError::NotAFile);
        }
        let mut file = file.into_std();
        if offset > 0 {
            file.seek(SeekFrom::Start(offset))?;
        }
        Ok((file, md))
    }

    fn create(&self, dir: &VPath) -> Result<(Dir, String, std::fs::File), StorageError> {
        if !self.writable {
            return Err(StorageError::ReadOnly);
        }
        let md = self.metadata(dir)?;
        if !md.is_dir() {
            return Err(StorageError::NotADirectory);
        }
        // Holding the directory handle pins the target: later renames of the
        // directory cannot redirect the upload somewhere else.
        let target = self.dir.open_dir(fs_path(dir)).map_err(hide_escape)?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        for _ in 0..16 {
            let tmp = temp_name();
            match target.open_with(&tmp, &options) {
                Ok(file) => return Ok((target, tmp, file.into_std())),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Err(StorageError::Io(io::Error::other(
            "could not create a temporary file",
        )))
    }
}

/// cap-std reports attempts to leave the sandbox as permission errors. To
/// the outside such paths simply do not exist.
fn hide_escape(e: io::Error) -> StorageError {
    match e.kind() {
        io::ErrorKind::PermissionDenied => StorageError::NotFound,
        _ => e.into(),
    }
}

fn temp_name() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!(
        "{TEMP_PREFIX}{:x}-{nanos:x}-{n:x}{TEMP_SUFFIX}",
        std::process::id()
    )
}

#[async_trait]
impl StorageProvider for LocalProvider {
    fn capabilities(&self) -> Capabilities {
        Capabilities { write: true }
    }

    async fn stat(&self, path: &VPath) -> Result<Entry, StorageError> {
        let path = path.clone();
        self.blocking(move |inner| inner.stat(&path)).await
    }

    async fn list(&self, path: &VPath) -> Result<Vec<Entry>, StorageError> {
        let path = path.clone();
        self.blocking(move |inner| inner.list(&path)).await
    }

    async fn open_read(&self, path: &VPath, offset: u64) -> Result<FileReader, StorageError> {
        let path = path.clone();
        let (file, md) = self
            .blocking(move |inner| inner.open_read(&path, offset))
            .await?;
        Ok(FileReader {
            size: md.len(),
            modified: modified(&md),
            reader: Box::pin(tokio::fs::File::from_std(file)),
        })
    }

    async fn create(
        &self,
        dir: &VPath,
        name: &FileName,
    ) -> Result<Box<dyn FileWriter>, StorageError> {
        let dir = dir.clone();
        let (target, tmp, file) = self.blocking(move |inner| inner.create(&dir)).await?;
        Ok(Box::new(LocalWriter {
            file: tokio::fs::File::from_std(file),
            pending: Some(Pending {
                dir: Arc::new(target),
                tmp,
            }),
            name: name.clone(),
        }))
    }
}

struct Pending {
    dir: Arc<Dir>,
    tmp: String,
}

struct LocalWriter {
    file: tokio::fs::File,
    /// Set while the temporary file exists and has to be cleaned up.
    pending: Option<Pending>,
    name: FileName,
}

impl AsyncWrite for LocalWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.file).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.file).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.file).poll_shutdown(cx)
    }
}

/// Moves the finished temporary file to a free final name without ever
/// overwriting an existing file.
fn publish(dir: &Dir, tmp: &str, name: &FileName) -> Result<String, StorageError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    for n in 0..=MAX_NAME_COLLISIONS {
        let candidate = if n == 0 {
            name.clone()
        } else {
            name.with_counter(n)?
        };
        // Reserve the name exclusively with an empty placeholder, then
        // atomically replace our own placeholder with the upload.
        match dir.open_with(candidate.as_str(), &options) {
            Ok(_placeholder) => {
                if let Err(e) = dir.rename(tmp, dir, candidate.as_str()) {
                    let _ = dir.remove_file(candidate.as_str());
                    return Err(e.into());
                }
                return Ok(candidate.as_str().to_owned());
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(StorageError::LimitExceeded(
        "too many files with the same name",
    ))
}

#[async_trait]
impl FileWriter for LocalWriter {
    async fn commit(mut self: Box<Self>) -> Result<String, StorageError> {
        self.file.flush().await?;
        self.file.sync_all().await?;
        let Some(pending) = self.pending.take() else {
            return Err(StorageError::Io(io::Error::other("already finished")));
        };
        let name = self.name.clone();
        tokio::task::spawn_blocking(move || {
            let result = publish(&pending.dir, &pending.tmp, &name);
            if result.is_err() {
                let _ = pending.dir.remove_file(&pending.tmp);
            }
            result
        })
        .await
        .map_err(|e| StorageError::Io(io::Error::other(e)))?
    }

    async fn abort(mut self: Box<Self>) {
        if let Some(pending) = self.pending.take() {
            let _ =
                tokio::task::spawn_blocking(move || pending.dir.remove_file(&pending.tmp)).await;
        }
    }
}

impl Drop for LocalWriter {
    fn drop(&mut self) {
        // Neither committed nor aborted (e.g. the client disconnected).
        if let Some(pending) = self.pending.take() {
            let _ = pending.dir.remove_file(&pending.tmp);
        }
    }
}

#[cfg(test)]
mod tests;
