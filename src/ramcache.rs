//! RAM entry cache: the newest N file entries held fully in memory for
//! instant select/serve, bounded by a total-bytes cap with LRU eviction.
//! Cache coherence with synced machines is event-driven: records store the
//! file's (mtime, size, inode) at caching time and a hot-path `stat`
//! validates them on read — a changed file is dropped, never served stale.
//! Docs: DESIGN.md (Storage).

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

struct CacheEntry {
    data: Vec<u8>,
    size: u64,
    mtime: SystemTime,
    inode: u64,
    path: PathBuf,
}

pub struct RamCache {
    cap_n: usize,
    cap_bytes: u64,
    used_bytes: u64,
    map: HashMap<u64, CacheEntry>,
    /// LRU order, most recently used first.
    order: VecDeque<u64>,
}

impl RamCache {
    pub fn new(keep_last_n: usize, max_total_bytes: u64) -> Self {
        Self {
            cap_n: keep_last_n.max(1),
            cap_bytes: max_total_bytes,
            used_bytes: 0,
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Look up and touch. Returns a *clone* — entries are served bytes and the
    /// cache may be invalidated concurrently; clones stay bounded by cap_bytes.
    /// A stale record (file changed underneath) is dropped and treated as a
    /// miss; the caller re-reads from disk.
    pub fn get(&mut self, ms: u64) -> Option<Vec<u8>> {
        let hit = self.map.get(&ms)?;
        match stat_of(&hit.path) {
            Some((mtime, size, inode))
                if mtime == hit.mtime && size == hit.size && inode == hit.inode =>
            {
                touch(&mut self.order, ms);
                Some(hit.data.clone())
            }
            _ => {
                // File changed or vanished since caching: evict, report miss.
                self.invalidate(ms);
                None
            }
        }
    }

    /// Insert/refresh as most-recent; LRU-evicts until the entry fits both caps.
    /// Entries larger than the byte cap are never cached.
    /// `file_path` is the entry's on-disk file; it is stat'ed now so later
    /// `get`s can detect any external modification.
    pub fn put(&mut self, ms: u64, data: Vec<u8>, file_path: &Path) {
        let Some((mtime, size, inode)) = stat_of(file_path) else {
            return; // file gone between write and cache fill
        };
        if size != data.len() as u64 || size as usize > data.len() {
            return; // on-disk content differs from what we wanted to cache
        }
        if size > self.cap_bytes {
            return; // single entry too big to ever fit
        }
        if self.map.contains_key(&ms) {
            self.invalidate(ms);
        }
        self.map.insert(
            ms,
            CacheEntry {
                size,
                data,
                mtime,
                inode,
                path: file_path.to_path_buf(),
            },
        );
        self.used_bytes += size;
        self.order.push_front(ms);
        self.evict_until_fits();
    }

    /// Evict LRU entries until count and byte caps are satisfied.
    fn evict_until_fits(&mut self) {
        while self.order.len() > self.cap_n
            || (!self.map.is_empty() && self.used_bytes > self.cap_bytes)
        {
            let Some(victim) = self.order.pop_back() else {
                break;
            };
            self.invalidate(victim);
        }
    }

    pub fn invalidate(&mut self, ms: u64) {
        if let Some(e) = self.map.remove(&ms) {
            self.used_bytes -= e.size;
        }
        if let Some(pos) = self.order.iter().position(|&m| m == ms) {
            self.order.remove(pos);
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    #[cfg(test)]
    pub fn used_bytes(&self) -> u64 {
        self.used_bytes
    }
}

fn stat_of(path: &Path) -> Option<(SystemTime, u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let md = fs::metadata(path).ok()?;
    Some((md.modified().ok()?, md.len(), md.ino()))
}

/// Move `ms` to the front of the LRU order.
fn touch(order: &mut VecDeque<u64>, ms: u64) {
    if let Some(pos) = order.iter().position(|&m| m == ms) {
        order.remove(pos);
        order.push_front(ms);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup(n: usize, bytes: u64) -> (tempfile::TempDir, RamCache) {
        let dir = tempfile::tempdir().unwrap();
        (dir, RamCache::new(n, bytes))
    }

    fn put_file(dir: &Path, ms: u64, body: &[u8]) {
        fs::write(dir.join(format!("{ms:013}.txt")), body).unwrap();
    }

    #[test]
    fn hit_and_clone() {
        let (dir, mut c) = setup(4, 1 << 20);
        put_file(dir.path(), 1000, b"alpha");
        c.put(
            1000,
            b"alpha".to_vec(),
            &dir.path().join("0000000001000.txt"),
        );
        assert_eq!(c.get(1000).as_deref(), Some(b"alpha".as_slice()));
    }

    #[test]
    fn miss_without_put() {
        let (dir, mut c) = setup(4, 1 << 20);
        put_file(dir.path(), 1000, b"alpha");
        assert!(c.get(1000).is_none());
    }

    #[test]
    fn lru_eviction_by_count() {
        let (dir, mut c) = setup(2, 1 << 20);
        for (ms, body) in [(1000u64, b"a".as_slice()), (2000, b"b"), (3000, b"c")] {
            put_file(dir.path(), ms, body);
            c.put(ms, body.to_vec(), &dir.path().join(format!("{ms:013}.txt")));
        }
        assert_eq!(c.len(), 2);
        assert!(c.get(1000).is_none(), "oldest evicted");
        assert!(c.get(3000).is_some());
    }

    #[test]
    fn lru_eviction_respects_recency() {
        let (dir, mut c) = setup(2, 1 << 20);
        for (ms, body) in [(1000u64, b"a".as_slice()), (2000, b"b"), (3000, b"c")] {
            put_file(dir.path(), ms, body);
            c.put(ms, body.to_vec(), &dir.path().join(format!("{ms:013}.txt")));
        }
        // touch 2000, then insert 4000: 1000 (LRU) goes, 2000 stays
        c.get(2000).unwrap();
        put_file(dir.path(), 4000, b"d");
        c.put(4000, b"d".to_vec(), &dir.path().join("0000000004000.txt"));
        assert!(c.get(1000).is_none());
        assert!(c.get(2000).is_some());
        assert!(c.get(4000).is_some());
    }

    #[test]
    fn byte_cap_evicts() {
        let (dir, mut c) = setup(10, 10); // tiny cap: ~2 entries of 5 bytes
        put_file(dir.path(), 1000, b"12345");
        c.put(
            1000,
            b"12345".to_vec(),
            &dir.path().join("0000000001000.txt"),
        );
        put_file(dir.path(), 2000, "67890".as_bytes());
        c.put(
            2000,
            b"67890".to_vec(),
            &dir.path().join("0000000002000.txt"),
        );
        put_file(dir.path(), 3000, b"abcde");
        c.put(
            3000,
            b"abcde".to_vec(),
            &dir.path().join("0000000003000.txt"),
        );
        assert!(c.used_bytes() <= 10);
        assert!(c.len() < 3);
    }

    #[test]
    fn oversized_entry_never_cached() {
        let (dir, mut c) = setup(4, 4);
        put_file(dir.path(), 1000, b"too big for cap");
        c.put(
            1000,
            b"too big for cap".to_vec(),
            &dir.path().join("0000000001000.txt"),
        );
        assert_eq!(c.len(), 0);
    }

    #[test]
    fn changed_file_invalidates() {
        let (dir, mut c) = setup(4, 1 << 20);
        put_file(dir.path(), 1000, b"version one");
        c.put(
            1000,
            b"version one".to_vec(),
            &dir.path().join("0000000001000.txt"),
        );
        assert!(c.get(1000).is_some());

        // Sync tool rewrites the file: new size AND new mtime/inode.
        put_file(dir.path(), 1000, b"version two, longer");
        assert!(c.get(1000).is_none(), "stale bytes must not serve");
        // Re-put reflects the new state.
        c.put(
            1000,
            b"version two, longer".to_vec(),
            &dir.path().join("0000000001000.txt"),
        );
        assert_eq!(
            c.get(1000).as_deref(),
            Some(b"version two, longer".as_slice())
        );
    }

    #[test]
    fn removed_file_invalidates() {
        let (dir, mut c) = setup(4, 1 << 20);
        put_file(dir.path(), 1000, b"bye");
        c.put(1000, b"bye".to_vec(), &dir.path().join("0000000001000.txt"));
        fs::remove_file(dir.path().join("0000000001000.txt")).unwrap();
        assert!(c.get(1000).is_none());
    }
}
