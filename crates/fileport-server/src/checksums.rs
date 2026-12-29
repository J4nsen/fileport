//! Checksums of files, remembered for resumed archives.
//!
//! ZIP archives need the CRC-32 of every member. When a download is resumed
//! in the middle of an archive, the files before the resume position are not
//! sent again, but their checksums are still needed for the directory at the
//! end of the archive. They are remembered while an archive is produced, so
//! that resuming usually does not have to read those files a second time.
//!
//! Every replica keeps them in memory and saves them to the database a few
//! seconds later, where the other replicas and the next start find them. In
//! the database they are confirmed about once a day for as long as the file
//! keeps going into archives, and removed [`RETENTION`] after the last time.
//!
//! All of this is an optimisation: a checksum that is not found is computed
//! from the file, which only costs time.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fileport_core::VPath;
use sha2::{Digest, Sha256};

use crate::db::Db;
use crate::util;

/// About 5 MiB when full.
const CAPACITY: usize = 100_000;

/// How long the database keeps a checksum after it was last confirmed. A
/// download is hardly resumed later than this.
pub const RETENTION: Duration = Duration::from_secs(7 * 86_400);

/// A checksum in the database is confirmed when its file goes into an
/// archive again and this much time has passed, instead of on every
/// download.
const CONFIRM_AFTER: i64 = 86_400;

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

    /// The form the database stores. It does not reveal the path.
    fn id(self) -> String {
        format!("{:032x}", self.0)
    }

    fn from_id(id: &str) -> Option<ChecksumKey> {
        u128::from_str_radix(id, 16).ok().map(ChecksumKey)
    }
}

struct Entry {
    crc: u32,
    /// When the checksum was last on its way to the database; 0 if it came
    /// from there, where it may be about to expire.
    saved_at: i64,
}

#[derive(Default)]
struct Entries {
    map: HashMap<ChecksumKey, Entry>,
    /// Insertion order; the oldest entries are dropped first.
    order: VecDeque<ChecksumKey>,
    /// Not in the database yet, see [`ChecksumCache::save`].
    unsaved: Vec<(ChecksumKey, u32)>,
}

impl Entries {
    fn remember(&mut self, key: ChecksumKey, crc: u32, saved_at: i64, capacity: usize) {
        if self.map.insert(key, Entry { crc, saved_at }).is_some() {
            return;
        }
        self.order.push_back(key);
        while self.order.len() > capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.map.remove(&oldest);
            }
        }
    }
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

    /// What this replica has in memory.
    pub fn get(&self, key: Option<ChecksumKey>) -> Option<u32> {
        let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        entries.map.get(&key?).map(|entry| entry.crc)
    }

    /// Remembers the checksum of a file that was just read.
    pub fn insert(&self, key: Option<ChecksumKey>, crc: u32) {
        let Some(key) = key else { return };
        let now = util::now();
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = entries.map.get(&key)
            && entry.crc == crc
            && now - entry.saved_at < CONFIRM_AFTER
        {
            return;
        }
        entries.remember(key, crc, now, self.capacity);
        // Without a database to save to, this many are kept and no more.
        if entries.unsaved.len() < self.capacity {
            entries.unsaved.push((key, crc));
        }
    }

    /// Like [`get`](Self::get), and asks the database for what is not in
    /// memory.
    pub async fn recall(&self, db: &Db, key: Option<ChecksumKey>) -> Option<u32> {
        let key = key?;
        if let Some(crc) = self.get(Some(key)) {
            return Some(crc);
        }
        self.load(db, &[key]).await.get(&key).copied()
    }

    /// The checksums the database has for `keys`, which are then in memory
    /// as well. If the database cannot be asked, it has none.
    pub async fn load(&self, db: &Db, keys: &[ChecksumKey]) -> HashMap<ChecksumKey, u32> {
        if keys.is_empty() {
            return HashMap::new();
        }
        let ids: Vec<String> = keys.iter().map(|key| key.id()).collect();
        let found = match db.file_checksums(&ids).await {
            Ok(found) => found,
            Err(e) => {
                tracing::warn!(error = %e, "cannot load file checksums");
                return HashMap::new();
            }
        };
        let found: HashMap<ChecksumKey, u32> = found
            .into_iter()
            .filter_map(|(id, crc)| Some((ChecksumKey::from_id(&id)?, crc)))
            .collect();
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        for (key, crc) in &found {
            if !entries.map.contains_key(key) {
                entries.remember(*key, *crc, 0, self.capacity);
            }
        }
        found
    }

    /// Writes what was remembered since the last call to the database. Run
    /// every few seconds from a background task. What cannot be written is
    /// given up.
    pub async fn save(&self, db: &Db) {
        let unsaved = {
            let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut entries.unsaved)
        };
        if unsaved.is_empty() {
            return;
        }
        let rows: Vec<(String, u32)> = unsaved.iter().map(|(key, crc)| (key.id(), *crc)).collect();
        if let Err(e) = db.save_file_checksums(&rows, util::now()).await {
            tracing::warn!(error = %e, checksums = rows.len(), "cannot save file checksums");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_identify_one_version_of_a_file() {
        let path = VPath::parse("a/b.txt").unwrap();
        let other = VPath::parse("a/c.txt").unwrap();
        let t = Some(UNIX_EPOCH + Duration::from_secs(1_798_378_662));
        let later = Some(UNIX_EPOCH + Duration::from_nanos(1_798_378_662_000_000_001));
        let key = ChecksumKey::new("files", &path, 5, t).unwrap();
        assert_eq!(key.id().len(), 32);
        assert_eq!(ChecksumKey::from_id(&key.id()), Some(key));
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
