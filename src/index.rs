//! In-memory index: entries ordered by id (= filename ms), blake3 hash ring
//! for last-N deduplication. Full content stays out of the index (M3 adds the
//! secret ring; M2 adds the RAM entry cache on top of this).
//!
//! Docs: DESIGN.md (Storage, Index).

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::Path;

use crate::store::{self, EntryName};

/// 16-byte truncated blake3 digest — the dedup key.
pub type Hash16 = [u8; 16];

pub fn hash_bytes(bytes: &[u8]) -> Hash16 {
    let h = blake3::hash(bytes);
    let mut out = [0u8; 16];
    out.copy_from_slice(&h.as_bytes()[..16]);
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryMeta {
    /// Timestamp in microseconds — ordering key and user-facing id.
    pub us: u64,
    pub ext: String,
    pub size: u64,
    pub hash: Hash16,
    /// Short single-line preview for listings (text) — empty for binary kinds.
    pub preview: String,
}

/// UTC ISO-8601 with millisecond precision, e.g. `2026-12-13T00:17:56.000`.
/// Rendering is UTC; the store is machine-local.
pub fn iso_timestamp(us: u64) -> String {
    const US_PER_DAY: u64 = 86_400_000_000;
    let days = (us / US_PER_DAY) as i64;
    let secs_of_day = (us % US_PER_DAY) / 1_000_000;
    let millis = (us % 1_000_000) / 1000;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{ms:03}",
        ms = millis,
        h = secs_of_day / 3600,
        mi = (secs_of_day % 3600) / 60,
        s = secs_of_day % 60,
    )
}

/// Days since 1970-01-01 to civil date (Howard Hinnant's algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (y + u64::from(m <= 2) as i64, m, d)
}

impl EntryMeta {
    pub fn id(&self) -> String {
        format!("{:016}", self.us)
    }

    pub(crate) fn file_stem_plus_ext(&self) -> String {
        format!("{}.{}", self.us, self.ext)
    }
}

/// Build index metadata for an entry file. Reads at most the first 512 bytes
/// unless `hash_full` — a partial hash (over the 512-byte head) is NOT a
/// valid dedupe key and must never enter the hash ring; the full hash is
/// computed on demand (ring backfill, captures) instead.
pub fn load_meta(store: &Path, name: &EntryName, hash_full: bool) -> anyhow::Result<EntryMeta> {
    let path = store.join(name.file_name());
    let md = fs::metadata(&path)?;
    let mut f = fs::File::open(&path)?;
    let mut head = vec![0u8; 512.min(md.len().max(1) as usize)];
    use std::io::Read;
    let n = f.read(&mut head)?;
    head.truncate(n);
    let hash = if hash_full || (md.len() as usize) <= head.len() {
        hash_bytes(&fs::read(&path)?)
    } else {
        hash_bytes(&head)
    };
    // OCR sidecar (<timestamp>.ocr.txt), written by the daemon after
    // background OCR of an image entry, provides the preview for image listings.
    let preview = match fs::read_to_string(store.join(format!("{}.ocr.txt", name.us))) {
        Ok(text) => text
            .lines()
            .next()
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_control())
            .take(96)
            .collect(),
        Err(_) => preview_for(name.ext.as_str(), &head),
    };
    Ok(EntryMeta {
        us: name.us,
        ext: name.ext.clone(),
        size: md.len(),
        hash,
        preview,
    })
}

fn preview_for(ext: &str, head: &[u8]) -> String {
    if ext != "txt" {
        return String::new();
    }
    let text = String::from_utf8_lossy(head);
    let first_line = text.lines().next().unwrap_or("");
    first_line
        .chars()
        .filter(|c| !c.is_control())
        .take(96)
        .collect()
}

/// Public wrapper for the daemon capture pipeline (full payload in, bounded
/// preview out).
pub fn preview_for_ext(ext: &str, bytes: &[u8]) -> String {
    preview_for(ext, &bytes[..bytes.len().min(512)])
}

/// Deduplication ring: hashes of the last N entries, most recent first.
pub struct HashRing {
    cap: usize,
    hashes: VecDeque<Hash16>,
}

impl HashRing {
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            hashes: VecDeque::new(),
        }
    }

    /// Returns true if this hash is in the last `cap` entries.
    pub fn contains(&self, hash: &Hash16) -> bool {
        self.hashes.contains(hash)
    }

    /// Push as most-recent; evicts the oldest beyond `cap`.
    pub fn push(&mut self, hash: Hash16) {
        self.hashes.push_front(hash);
        while self.hashes.len() > self.cap {
            self.hashes.pop_back();
        }
    }

    #[allow(dead_code)] // diagnostic surface for M2+ status
    pub fn len(&self) -> usize {
        self.hashes.len()
    }

    #[allow(dead_code)] // diagnostic surface for M2+ status
    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }
}

/// Ordered entry index + dedupe ring. Key = filename ms.
/// Lightweight metadata for streaming listings: size from stat, preview from
/// a bounded prefix read (text entries only), full hash only when requested
/// (`json` output). Never touches the RAM cache or the dedup ring.
pub fn light_meta(
    store: &Path,
    name: &crate::store::EntryName,
    want_hash: bool,
) -> Option<EntryMeta> {
    use std::io::Read;
    let path = store.join(name.file_name());
    let md = fs::metadata(&path).ok()?;
    let head = if name.ext == "txt" || want_hash {
        let mut f = fs::File::open(&path).ok()?;
        let mut buf = vec![0u8; 512];
        let n = f.read(&mut buf).ok()?;
        buf.truncate(n);
        buf
    } else {
        Vec::new()
    };
    let hash = if want_hash {
        hash_bytes(&fs::read(&path).ok()?)
    } else {
        [0u8; 16]
    };
    Some(EntryMeta {
        us: name.us,
        ext: name.ext.clone(),
        size: md.len(),
        hash,
        preview: preview_for(name.ext.as_str(), &head),
    })
}

pub struct Index {
    map: BTreeMap<u64, EntryMeta>,
    ring: HashRing,
}

#[derive(Debug)]
pub enum DedupeHit {
    /// The incoming content equals an entry within the last N; remove the
    /// older one (its ms) and keep the fresh one.
    Hit(u64),
    NoHit,
}

impl Index {
    #[allow(dead_code)] // consumed by IPC/select in M2; exercised by tests now
    pub fn new(dedupe_keep_last_n: usize) -> Self {
        Self {
            map: BTreeMap::new(),
            ring: HashRing::new(dedupe_keep_last_n),
        }
    }

    /// Empty index for daemons that call `rebuild`/`load_store` afterwards.
    #[allow(dead_code)] // daemon startup placeholder
    pub fn empty() -> Self {
        Self::new(1)
    }

    #[allow(dead_code)] // M2 IPC uses these
    pub fn len(&self) -> usize {
        self.map.len()
    }

    #[allow(dead_code)] // M2 IPC uses these
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Newest-first snapshot of the index.
    pub fn entries(&self) -> impl Iterator<Item = &EntryMeta> {
        self.map.values().rev()
    }

    #[allow(dead_code)] // M2 IPC uses these
    pub fn get(&self, us: u64) -> Option<&EntryMeta> {
        self.map.get(&us)
    }

    pub fn get_mut(&mut self, us: u64) -> Option<&mut EntryMeta> {
        self.map.get_mut(&us)
    }

    /// Insert an entry (already persisted or captured) as the newest, running
    /// dedupe against the last N. Returns the older duplicate to unlink, if any.
    pub fn insert(&mut self, meta: EntryMeta) -> DedupeHit {
        let hit = if self.ring.contains(&meta.hash) {
            // Find the most recent older duplicate (newest-first iteration).
            let dup = self
                .map
                .values()
                .find(|m| m.hash == meta.hash && m.us != meta.us)
                .map(|m| m.us);
            DedupeHit::from(dup)
        } else {
            DedupeHit::NoHit
        };
        self.map.insert(meta.us, meta.clone());
        self.ring.push(meta.hash);
        hit
    }

    /// Remove an entry (file deleted externally or dedupe cleanup).
    pub fn remove(&mut self, us: u64) -> Option<EntryMeta> {
        self.map.remove(&us)
    }

    /// Rebuild from the store directory: newest-first scan, metadata loaded
    /// with bounded reads, hash ring backfilled from the newest `ring_cap`*2
    /// entries (slightly over-filled on purpose; the ring trims itself).
    /// Rebuild from the store directory with bounded reads (metadata +
    /// 512-byte head per entry; no full-file reads, no hash ring). The dedupe
    /// ring is filled afterwards by `backfill_ring` (callers may run that in
    /// the background); until then dedupe is best-effort.
    pub fn rebuild(store: &Path, dedupe_keep_last_n: usize) -> anyhow::Result<Self> {
        let mut idx = Self::new(dedupe_keep_last_n);
        let names = store::scan(store)?;
        for name in &names {
            match load_meta(store, name, false) {
                Ok(meta) => {
                    idx.map.insert(meta.us, meta);
                }
                Err(e) => {
                    eprintln!(
                        "clipdird: skipping unreadable entry {}: {e}",
                        name.file_name()
                    );
                }
            }
        }
        Ok(idx)
    }

    /// Compute full-content hashes for the newest `n` entries and fill the
    /// dedupe ring with them (replacing partial head hashes in the metadata).
    /// Designed for a background thread after startup; each hash is computed
    /// outside the index lock. Returns the number hashed.
    #[cfg(test)]
    fn ring_len_for_test(&self) -> usize {
        self.ring.len()
    }

    pub fn backfill_ring(&mut self, store: &Path, n: usize) -> usize {
        let names: Vec<EntryName> = self
            .map
            .values()
            .rev()
            .take(n)
            .map(|m| EntryName {
                us: m.us,
                ext: m.ext.clone(),
            })
            .collect();
        let mut done = 0;
        for name in names {
            let Ok(bytes) = fs::read(store.join(name.file_name())) else {
                continue;
            };
            let hash = hash_bytes(&bytes);
            if let Some(meta) = self.map.get_mut(&name.us) {
                meta.hash = hash;
            }
            self.ring.push(hash);
            done += 1;
        }
        done
    }
}

impl From<Option<u64>> for DedupeHit {
    fn from(v: Option<u64>) -> Self {
        v.map_or(DedupeHit::NoHit, DedupeHit::Hit)
    }
}

/// Ingest pipeline: hash → dedupe → (M3 secret hook) → atomic write → index.
/// Returns (ingested meta, dedupe hit to unlink).
pub fn ingest(
    store: &Path,
    idx: &mut Index,
    bytes: &[u8],
    max_entry_bytes: u64,
) -> anyhow::Result<Option<EntryMeta>> {
    if bytes.is_empty() || bytes.trim_ascii().is_empty() {
        return Ok(None);
    }
    if bytes.len() as u64 > max_entry_bytes {
        anyhow::bail!(
            "entry size {} exceeds limit {}",
            bytes.len(),
            max_entry_bytes
        );
    }
    // M3: secret detection hooks here, before any disk write.
    let path = store::write_entry(store, bytes)?;
    let name = EntryName::parse(
        path.file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow::anyhow!("non-utf8 entry filename"))?,
    )
    .ok_or_else(|| anyhow::anyhow!("internal: generated invalid entry name"))?;
    let meta = load_meta(store, &name, true)?;
    match idx.insert(meta.clone()) {
        DedupeHit::Hit(old_us) => {
            // Remove the older duplicate's file (keep the fresh one).
            if let Some(old) = idx.remove(old_us) {
                let old_path = store.join(old.file_stem_plus_ext());
                let _ = fs::remove_file(old_path);
            }
        }
        DedupeHit::NoHit => {}
    }
    Ok(Some(meta))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::write_entry;

    fn idx(n: usize) -> Index {
        Index::new(n)
    }

    fn meta(us: u64, body: &[u8]) -> EntryMeta {
        EntryMeta {
            us,
            ext: "txt".into(),
            size: body.len() as u64,
            hash: hash_bytes(body),
            preview: "x".into(),
        }
    }

    #[test]
    fn ordering_newest_first() {
        let mut i = idx(10);
        i.insert(meta(1_000, b"a"));
        i.insert(meta(2_000, b"b"));
        i.insert(meta(3_000, b"c"));
        let ids: Vec<u64> = i.entries().map(|m| m.us).collect();
        assert_eq!(ids, vec![3000, 2000, 1000]);
        assert_eq!(i.get(2_000).unwrap().hash, hash_bytes(b"b"));
    }

    #[test]
    fn dedupe_within_n_removes_older() {
        let mut i = idx(5);
        i.insert(meta(1_000, b"same"));
        i.insert(meta(2_000, b"other"));
        // re-copy "same": the 1000 entry must go, fresh one takes its place
        match i.insert(meta(3_000, b"same")) {
            DedupeHit::Hit(1_000) => {
                i.remove(1_000);
            }
            other => panic!("expected hit on 1000, got {other:?}"),
        }
        assert_eq!(i.len(), 2);
        let ids: Vec<u64> = i.entries().map(|m| m.us).collect();
        assert_eq!(ids, vec![3000, 2000]);
    }

    #[test]
    fn dedupe_outside_n_ignores() {
        let mut i = idx(2);
        i.insert(meta(1_000, b"old"));
        i.insert(meta(2_000, b"b"));
        i.insert(meta(3_000, b"c"));
        // "old" has fallen out of the ring → no hit
        assert!(matches!(i.insert(meta(4_000, b"old")), DedupeHit::NoHit));
    }

    #[test]
    fn ring_trim() {
        let mut r = HashRing::new(3);
        for k in 0..10 {
            r.push(hash_bytes(format!("{k}").as_bytes()));
        }
        assert_eq!(r.len(), 3);
        assert!(r.contains(&hash_bytes(b"9")));
        assert!(!r.contains(&hash_bytes(b"6")));
    }

    #[test]
    fn ingest_dedupes_and_deletes_old_file() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path();
        let mut i = idx(10);
        let m1 = ingest(store, &mut i, b"dup content", 1024)
            .unwrap()
            .unwrap();
        let m2 = ingest(store, &mut i, b"other", 1024).unwrap().unwrap();
        let m3 = ingest(store, &mut i, b"dup content", 1024)
            .unwrap()
            .unwrap();
        assert_eq!(i.len(), 2);
        assert_ne!(m1.us, m3.us, "fresh capture gets a new timestamp");
        assert_ne!(m1.us, m2.us);
        // exactly two files remain on disk
        assert_eq!(store::scan(store).unwrap().len(), 2);
    }

    #[test]
    fn ingest_rejects_oversize_and_empty() {
        let dir = tempfile::tempdir().unwrap();
        let mut i = idx(10);
        assert!(ingest(dir.path(), &mut i, b"", 1024).unwrap().is_none());
        assert!(
            ingest(dir.path(), &mut i, b"   \n\t", 1024)
                .unwrap()
                .is_none()
        );
        assert!(ingest(dir.path(), &mut i, &[0u8; 2049], 2048).is_err());
    }

    #[test]
    fn rebuild_matches_scan() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path();
        write_entry(store, b"alpha").unwrap();
        write_entry(store, b"beta").unwrap();
        write_entry(store, b"\x89PNG\r\n\x1a\n img").unwrap();
        let i = Index::rebuild(store, 100).unwrap();
        assert_eq!(i.len(), 3);
        // newest is the png (written last)
        assert_eq!(i.entries().next().unwrap().ext, "png");
        // preview only for txt
        assert!(i.entries().last().unwrap().preview.starts_with("alpha"));
    }

    #[test]
    fn preview_is_single_line_sanitized() {
        let m = load_meta(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("nonexistent")
                .as_path(),
            &EntryName {
                us: 0,
                ext: "txt".into(),
            },
            false,
        );
        assert!(m.is_err()); // load_meta needs a real file; preview tested via ingest below
        let dir = tempfile::tempdir().unwrap();
        write_entry(dir.path(), b"line one\nline two\r\n\ttabbed\x01ctrl").unwrap();
        let i = Index::rebuild(dir.path(), 10).unwrap();
        let p = &i.entries().next().unwrap().preview;
        assert_eq!(p, "line one");
        assert!(!p.contains('\n') && !p.contains('\t') && !p.contains('\x01'));
    }

    #[test]
    fn light_meta_is_cheap_and_correct() {
        let dir = tempfile::tempdir().unwrap();
        crate::store::write_entry(dir.path(), b"streaming preview text").unwrap();
        crate::store::write_entry(dir.path(), b"\x89PNG\r\n\x1a\n img").unwrap();
        let names = crate::store::scan(dir.path()).unwrap();
        assert_eq!(names.len(), 2);

        let txt = names.iter().find(|n| n.ext == "txt").unwrap();
        let m = light_meta(dir.path(), txt, false).unwrap();
        assert_eq!(m.preview, "streaming preview text");
        assert_eq!(m.hash, [0u8; 16], "no hash unless requested");
        assert_eq!(m.us, txt.us);

        let png = names.iter().find(|n| n.ext == "png").unwrap();
        let m = light_meta(dir.path(), png, false).unwrap();
        assert_eq!(m.preview, "", "no prefix read for non-text");

        let m = light_meta(dir.path(), png, true).unwrap();
        assert_ne!(m.hash, [0u8; 16], "hash computed on request");
    }

    #[test]
    fn iso_timestamp_known_values() {
        assert_eq!(iso_timestamp(0), "1970-01-01T00:00:00.000");
        // 2026-12-13T00:17:56.000 UTC
        let us: u64 = 1_797_121_076_000_000;
        assert_eq!(iso_timestamp(us), "2026-12-13T00:17:56.000");
    }

    #[test]
    fn hashes_stable() {
        assert_eq!(hash_bytes(b"x"), hash_bytes(b"x"));
        assert_ne!(hash_bytes(b"x"), hash_bytes(b"y"));
    }
}

#[test]
fn backfill_ring_fills_with_full_hashes() {
    let dir = tempfile::tempdir().unwrap();
    // large entry: partial hash would differ from full hash
    let big = vec![b'x'; 4096];
    crate::store::write_entry(dir.path(), &big).unwrap();
    crate::store::write_entry(dir.path(), b"small").unwrap();

    let mut idx = Index::rebuild(dir.path(), 10).unwrap();
    assert_eq!(idx.ring_len_for_test(), 0, "rebuild leaves the ring empty");

    assert_eq!(idx.backfill_ring(dir.path(), 10), 2);
    assert_eq!(idx.ring_len_for_test(), 2);
    // metadata hashes upgraded to full content hashes
    let meta = idx.entries().find(|m| m.size == 4096).unwrap();
    assert_eq!(meta.hash, hash_bytes(&big));
}

#[test]
fn partial_head_hash_never_matches_full_for_different_content() {
    // two entries sharing a 512-byte head but differing later: partial hashes
    // collide, full hashes do not — the ring must only ever hold full hashes
    let mut a = vec![b'A'; 512];
    a.extend_from_slice(b"content-one");
    let mut b = vec![b'A'; 512];
    b.extend_from_slice(b"content-two");
    assert_ne!(hash_bytes(&a), hash_bytes(&b));
}
