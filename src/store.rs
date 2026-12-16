//! Store: the one-file-per-entry directory backend.
//!
//! Filename = 16-digit Unix epoch microseconds + magic-derived extension
//! (`1738990467123.png`). Writes are tmp + fsync + atomic rename so sync tools
//! only ever see complete files.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// A valid entry filename: 16-digit Unix epoch **microseconds** stem
/// (`1797104206224700.png`) + non-empty extension. Finer granularity makes
/// same-timestamp sync conflicts rarer and matches clipdir's naming.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct EntryName {
    pub us: u64,
    pub ext: String,
}

impl EntryName {
    pub fn parse(file_name: &str) -> Option<EntryName> {
        let (stem, ext) = file_name.split_once('.')?;
        if stem.len() != 16 || !stem.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if ext.is_empty() || ext.contains('/') || ext.contains('.') {
            return None;
        }
        Some(EntryName {
            us: stem.parse().ok()?,
            ext: ext.to_ascii_lowercase(),
        })
    }

    pub fn new_name(us: u64, ext: &str) -> String {
        format!("{us:016}.{ext}")
    }

    pub fn file_name(&self) -> String {
        format!("{:016}.{}", self.us, self.ext)
    }

    /// OCR sidecar name: 16-digit microseconds + `.ocr.txt` (see daemon.rs).
    pub fn parse_sidecar(file_name: &str) -> Option<u64> {
        let (stem, ext) = file_name.split_once('.')?;
        if ext != "ocr.txt" || stem.len() != 16 || !stem.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        stem.parse().ok()
    }
}

/// Derive the extension from content: magic bytes first (`infer`), then valid
/// UTF-8 → txt, else bin. The offered MIME type is never trusted for naming.
pub fn extension_for(bytes: &[u8]) -> &'static str {
    if let Some(kind) = infer::get(bytes) {
        return infer_ext(kind.extension());
    }
    if std::str::from_utf8(bytes).is_ok() {
        "txt"
    } else {
        "bin"
    }
}

/// Map infer's extensions onto the small canonical set we use.
fn infer_ext(ext: &str) -> &'static str {
    match ext {
        "jpg" => "jpg",
        "jpeg" => "jpg",
        "png" => "png",
        "gif" => "gif",
        "webp" => "webp",
        "bmp" => "bmp",
        "tif" => "tif",
        "tiff" => "tif",
        "pdf" => "pdf",
        "zip" => "zip",
        "gz" => "gz",
        "xz" => "xz",
        "zst" => "zst",
        "svg" => "svg",
        "wav" => "wav",
        "mp3" => "mp3",
        "ogg" => "ogg",
        "flac" => "flac",
        "mp4" => "mp4",
        "webm" => "webm",
        "mkv" => "mkv",
        _ => "bin",
    }
}

/// Best-effort next free microsecond: if the name is taken (collision with a
/// same-us capture or a synced file), probe us+1, us+2, … until free.
fn next_free_us(store: &Path, mut us: u64) -> u64 {
    while entry_exists_for_us(store, us) {
        us += 1;
    }
    us
}

fn entry_exists_for_us(store: &Path, us: u64) -> bool {
    // Any extension with this timestamp counts as taken.
    match fs::read_dir(store) {
        Ok(rd) => rd.filter_map(Result::ok).any(|e| {
            e.file_name()
                .to_str()
                .and_then(EntryName::parse)
                .is_some_and(|n| n.us == us)
        }),
        Err(_) => false,
    }
}

/// Current Unix time in microseconds.
pub fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

/// Atomically write an entry and return its final path.
///
/// tmp file (exclusive create) → write → fsync → rename. The rename lands
/// last so neither readers nor sync watchers ever observe a partial file.
pub fn write_entry(store: &Path, bytes: &[u8]) -> anyhow::Result<PathBuf> {
    fs::create_dir_all(store)?;
    let ext = extension_for(bytes);
    let us = next_free_us(store, now_us());
    let final_path = store.join(EntryName::new_name(us, ext));

    let tmp = store.join(format!(".tmp.{}.{}.tmp", std::process::id(), us));
    {
        let mut f = fs::File::create_new(&tmp)
            .map_err(|e| anyhow::anyhow!("creating {}: {e}", tmp.display()))?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, &final_path)
        .map_err(|e| anyhow::anyhow!("renaming into {}: {e}", final_path.display()))?;
    Ok(final_path)
}

/// All valid entry names in the store, newest first (pure filename order —
/// zero-padded ms makes lexicographic order chronological).
pub fn scan(store: &Path) -> anyhow::Result<Vec<EntryName>> {
    let mut names = Vec::new();
    let rd = fs::read_dir(store).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => anyhow::anyhow!(
            "store directory {} does not exist (nothing stored yet)",
            store.display()
        ),
        _ => anyhow::anyhow!("reading store directory {}: {e}", store.display()),
    })?;
    for e in rd {
        let e = e?;
        if !e.file_type()?.is_file() {
            continue;
        }
        let name = e.file_name();
        let Some(en) = name.to_str().and_then(EntryName::parse) else {
            continue; // temp files, foreign files: ignored
        };
        names.push(en);
    }
    names.sort_unstable_by_key(|n| std::cmp::Reverse(n.us)); // newest first
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_name_roundtrip() {
        let n = EntryName::parse("1797104206224700.png").unwrap();
        assert_eq!(n.us, 1_797_104_206_224_700);
        assert_eq!(n.ext, "png");
        assert_eq!(n.file_name(), "1797104206224700.png");
    }

    #[test]
    fn entry_name_rejects() {
        for bad in [
            "17971042062247.png",    // 14 digits
            "179710420622470.png",   // 15 digits
            "17971042062247000.png", // 17 digits
            "x797104206224700.png",  // non-digit
            "1797104206224.png",     // 13 digits: legacy ms format dropped
            "1738990467123.png",
            "1797104206224700",         // no ext
            "1797104206224700.",        // empty ext
            ".tmp.123.abc.tmp",         // not a timestamp stem
            "1797104206224700.PNG.txt", // multi-dot: stem+first-ext rule keeps this out
        ] {
            assert!(EntryName::parse(bad).is_none(), "{bad} should not parse");
        }
    }

    #[test]
    fn entry_name_normalizes_ext_case() {
        let n = EntryName::parse("1797104206224700.PNG").unwrap();
        assert_eq!(n.ext, "png");
    }

    #[test]
    fn extensions() {
        assert_eq!(extension_for(b"\x89PNG\r\n\x1a\n and more bytes"), "png");
        assert_eq!(extension_for(b"\xff\xd8\xff\xe0 jpeg magic"), "jpg");
        assert_eq!(extension_for(b"\x1f\x8b\x08 gzip magic"), "gz");
        assert_eq!(extension_for(b"plain text \xf0\x9f\x8e\x89"), "txt");
        assert_eq!(extension_for(&[0x00, 0xff, 0xfe, 0x01, 0x02]), "bin");
    }

    #[test]
    fn utf8_multibyte_is_txt() {
        // Multi-byte UTF-8 must not be misclassified as bin.
        assert_eq!(extension_for("héllo wörld — ünïcode".as_bytes()), "txt");
    }

    #[test]
    fn atomic_write_and_scan() {
        let dir = tempdir();
        let a = write_entry(dir.path(), b"hello").unwrap();
        assert!(a.file_name().unwrap().to_str().unwrap().ends_with(".txt"));
        assert!(a.file_name().unwrap().to_str().unwrap().len() >= 17);
        // collision bump: write twice fast — names must differ
        let b = write_entry(dir.path(), b"hello2").unwrap();
        assert_ne!(a, b);
        // png naming
        let png = write_entry(dir.path(), b"\x89PNG\r\n\x1a\nxxxx").unwrap();
        assert!(png.file_name().unwrap().to_str().unwrap().ends_with(".png"));

        let names = scan(dir.path()).unwrap();
        assert_eq!(names.len(), 3);
        assert!(names[0].us >= names[1].us && names[1].us >= names[2].us);
    }

    #[test]
    fn scan_ignores_foreign_files() {
        let dir = tempdir();
        fs::write(dir.path().join("1797104206224700.txt"), b"x").unwrap();
        fs::write(dir.path().join(".tmp.999.1.tmp"), b"partial").unwrap();
        fs::write(dir.path().join("notes.md"), b"not an entry").unwrap();
        fs::create_dir(dir.path().join("1797104206224701.txt")).unwrap(); // dir, not file
        assert_eq!(scan(dir.path()).unwrap().len(), 1);
    }

    #[test]
    fn collision_bumps_us() {
        let dir = tempdir();
        let p1 = write_entry(dir.path(), b"one").unwrap();
        let us1 = EntryName::parse(p1.file_name().unwrap().to_str().unwrap())
            .unwrap()
            .us;
        let p2 = write_entry(dir.path(), b"two").unwrap();
        let us2 = EntryName::parse(p2.file_name().unwrap().to_str().unwrap())
            .unwrap()
            .us;
        assert!(us2 >= us1);
        assert_ne!(p1, p2);
    }

    fn tempdir() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }
}
