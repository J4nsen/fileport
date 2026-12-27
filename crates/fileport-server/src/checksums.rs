//! A small in-memory cache of file checksums.
//!
//! ZIP archives need the CRC-32 of every member. When a download is resumed
//! in the middle of an archive, the files before the resume position are not
//! sent again, but their checksums are still needed for the directory at the
//! end of the archive. They are remembered here while an archive is
//! produced, so that resuming usually does not have to read those files a
//! second time.
//!
//! The cache lives in memory of one replica; a miss only costs time.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use fileport_core::VPath;
use sha2::{Digest, Sha256};

/// About 5 MiB when full.
const CAPACITY: usize = 100_000;

/// Identifies one version of a file: mount, path, size and modification
/// time. A file that changes without any of them changing is not noticed,
/// the same assumption `ETag`s make.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChecksumKey(u128);

impl ChecksumKey {
    /// `None` for files without a usable modification time: they are not
    /// cached, as a change could not be detected.
    pub fn new(
        mount: &str,
        path: &VPath,
        size: u64,
        modified: Option<SystemTime>,
    ) -> Option<ChecksumKey> {
        let modified = modified?.duration_since(UNIX_EPOCH).ok()?;
        let mut hasher = Sha256::new();
        hasher.update((mount.len() as u64).to_le_bytes());
        hasher.update(mount.as_bytes());
        hasher.update((path.as_str().len() as u64).to_le_bytes());
        hasher.update(path.as_str().as_bytes());
        hasher.update(size.to_le_bytes());
        hasher.update(modified.as_nanos().to_le_bytes());
        let digest = hasher.finalize();
        let mut key = [0u8; 16];
        key.copy_from_slice(&digest[..16]);
        Some(ChecksumKey(u128::from_le_bytes(key)))
    }
}

#[derive(Default)]
struct Entries {
    map: HashMap<ChecksumKey, u32>,
    /// Insertion order; the oldest entries are dropped first.
    order: VecDeque<ChecksumKey>,
}

pub struct ChecksumCache {
    entries: Mutex<Entries>,
    capacity: usize,
}

impl Default for ChecksumCache {
    fn default() -> Self {
        Self::with_capacity(CAPACITY)
    }
}

impl ChecksumCache {
    pub fn with_capacity(capacity: usize) -> Self {
        ChecksumCache {
            entries: Mutex::default(),
            capacity,
        }
    }

    pub fn get(&self, key: Option<ChecksumKey>) -> Option<u32> {
        let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        entries.map.get(&key?).copied()
    }

    pub fn insert(&self, key: Option<ChecksumKey>, crc: u32) {
        let Some(key) = key else { return };
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if entries.map.insert(key, crc).is_some() {
            return;
        }
        entries.order.push_back(key);
        while entries.order.len() > self.capacity {
            if let Some(oldest) = entries.order.pop_front() {
                entries.map.remove(&oldest);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn keys_identify_one_version_of_a_file() {
        let path = VPath::parse("a/b.txt").unwrap();
        let other = VPath::parse("a/c.txt").unwrap();
        let t = Some(UNIX_EPOCH + Duration::from_secs(1_798_378_662));
        let later = Some(UNIX_EPOCH + Duration::from_nanos(1_798_378_662_000_000_001));
        let key = ChecksumKey::new("files", &path, 5, t).unwrap();
        assert_eq!(ChecksumKey::new("files", &path, 5, t), Some(key));
        assert_ne!(ChecksumKey::new("other", &path, 5, t), Some(key));
        assert_ne!(ChecksumKey::new("files", &other, 5, t), Some(key));
        assert_ne!(ChecksumKey::new("files", &path, 6, t), Some(key));
        assert_ne!(ChecksumKey::new("files", &path, 5, later), Some(key));
        assert_eq!(ChecksumKey::new("files", &path, 5, None), None);
    }

    #[test]
    fn the_oldest_entries_are_dropped() {
        let path = VPath::parse("f").unwrap();
        let key = |size| ChecksumKey::new("m", &path, size, Some(UNIX_EPOCH));
        let cache = ChecksumCache::with_capacity(2);
        cache.insert(key(1), 11);
        cache.insert(key(2), 22);
        cache.insert(key(1), 11);
        assert_eq!(cache.get(key(1)), Some(11));
        cache.insert(key(3), 33);
        assert_eq!(cache.get(key(1)), None);
        assert_eq!(cache.get(key(2)), Some(22));
        assert_eq!(cache.get(key(3)), Some(33));
        // Files without a modification time are never cached.
        cache.insert(None, 44);
        assert_eq!(cache.get(None), None);
    }
}
