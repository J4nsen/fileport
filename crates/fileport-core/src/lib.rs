//! Core types shared by all fileport crates: validated paths, the storage
//! provider abstraction and the provider registry.

mod path;
mod provider;
mod registry;
mod walk;

pub use path::{FileName, MAX_COMPONENT_LEN, MAX_PATH_LEN, PathError, VPath};
pub use provider::{
    Capabilities, Entry, EntryKind, FileReader, FileWriter, StorageError, StorageProvider,
};
pub use registry::{Mount, MountSpec, Mounts, ProviderConfigError, ProviderFactory, Registry};
pub use walk::{WalkEntry, WalkLimits, walk};
