use std::io;
use std::pin::Pin;
use std::time::SystemTime;

use async_trait::async_trait;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::path::{FileName, PathError, VPath};

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("not found")]
    NotFound,
    #[error("not a directory")]
    NotADirectory,
    #[error("not a regular file")]
    NotAFile,
    #[error("permission denied")]
    PermissionDenied,
    #[error("storage is read-only")]
    ReadOnly,
    #[error("limit exceeded: {0}")]
    LimitExceeded(&'static str),
    #[error("invalid path: {0}")]
    InvalidPath(#[from] PathError),
    #[error("operation not supported by this provider")]
    Unsupported,
    #[error("i/o error: {0}")]
    Io(#[source] io::Error),
}

impl From<io::Error> for StorageError {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::NotFound => StorageError::NotFound,
            io::ErrorKind::PermissionDenied => StorageError::PermissionDenied,
            io::ErrorKind::NotADirectory => StorageError::NotADirectory,
            io::ErrorKind::ReadOnlyFilesystem => StorageError::ReadOnly,
            _ => StorageError::Io(e),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryKind {
    File,
    Dir,
}

/// A file or directory as reported by a provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub kind: EntryKind,
    /// Size in bytes; always 0 for directories.
    pub size: u64,
    pub modified: Option<SystemTime>,
}

impl Entry {
    pub fn is_dir(&self) -> bool {
        self.kind == EntryKind::Dir
    }
    pub fn is_file(&self) -> bool {
        self.kind == EntryKind::File
    }
}

/// What a provider instance is able to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capabilities {
    /// Files can be created through [`StorageProvider::create`].
    pub write: bool,
}

/// An open file, positioned at the requested offset.
pub struct FileReader {
    /// Total size of the file (not the remaining length).
    pub size: u64,
    pub modified: Option<SystemTime>,
    pub reader: Pin<Box<dyn AsyncRead + Send>>,
}

/// A file being written. The data only becomes visible under its final name
/// once [`FileWriter::commit`] succeeded; dropping the writer without
/// committing must discard the data.
#[async_trait]
pub trait FileWriter: AsyncWrite + Send + Unpin {
    /// Finishes the upload and returns the final file name, which may differ
    /// from the requested one if a file of that name already existed.
    async fn commit(self: Box<Self>) -> Result<String, StorageError>;
    /// Discards everything written so far.
    async fn abort(self: Box<Self>);
}

/// A storage backend. Implementations are compiled in and registered with the
/// [`Registry`](crate::Registry) under a `kind` name.
///
/// All paths are relative to the root the provider was configured with.
/// Providers must guarantee that no path can escape that root.
#[async_trait]
pub trait StorageProvider: Send + Sync + 'static {
    fn capabilities(&self) -> Capabilities;

    async fn stat(&self, path: &VPath) -> Result<Entry, StorageError>;

    /// Lists a directory. Order is unspecified.
    async fn list(&self, path: &VPath) -> Result<Vec<Entry>, StorageError>;

    /// Opens a regular file for reading, starting at `offset`.
    async fn open_read(&self, path: &VPath, offset: u64) -> Result<FileReader, StorageError>;

    /// Creates a new file inside the existing directory `dir`. Never
    /// overwrites existing files.
    async fn create(
        &self,
        _dir: &VPath,
        _name: &FileName,
    ) -> Result<Box<dyn FileWriter>, StorageError> {
        Err(StorageError::Unsupported)
    }
}
