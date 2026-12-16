//! Whole-store maintenance: dedupe, secret scan, prune. Runs offline against
//! the store directory (no daemon needed); mutating operations notify a
//! running daemon to reload its index. Dry-run by default for all destructive
//! operations. Docs: DESIGN.md (Maintenance).

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::config::Config;
use crate::index::{Hash16, hash_bytes};
use crate::secrets;
use crate::store;
use crate::store::EntryName;

#[derive(Debug, Default)]
pub struct DedupeReport {
    pub entries: usize,
    pub duplicates: Vec<(String, String)>, // (removed name, kept name)
}

pub fn dedupe(store: &Path, apply: bool) -> anyhow::Result<DedupeReport> {
    let mut report = DedupeReport::default();
    let mut sidecars: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let (names, skipped) = scan_with_skipped_count_filter(store, &mut |file_name| {
        if let Some(us) = EntryName::parse_sidecar(file_name) {
            sidecars.insert(us);
            return true;
        }
        false
    })?;
    report.entries = names.len();
    if skipped > 0 {
        eprintln!(
            "clipdird: warning: {skipped} files with unrecognized names were skipped (clipdird entry names are 16-digit microseconds, e.g. 1797104206224700.txt; clipdir stores use the same format)"
        );
    }
    let mut seen: std::collections::HashMap<Hash16, String> = std::collections::HashMap::new();
    for name in &names {
        let file_name = name.file_name();
        let path = store.join(&file_name);
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("clipdird: skipping unreadable entry {file_name}: {e}");
                continue;
            }
        };
        let hash = hash_bytes(&bytes);
        match seen.get(&hash) {
            Some(kept) => {
                report.duplicates.push((file_name.clone(), kept.clone()));
                if apply {
                    fs::remove_file(&path)?;
                    if sidecars.contains(&name.us) {
                        let sidecar = store.join(EntryName::new_name(name.us, "ocr.txt"));
                        let _ = fs::remove_file(sidecar);
                    }
                }
            }
            None => {
                seen.insert(hash, file_name);
            }
        }
    }
    Ok(report)
}

#[derive(Debug, Default)]
pub struct HashPurgeReport {
    pub entries: usize,
    pub matches: Vec<String>, // file names
}

/// Load a hash list: one hex SHA-256 (full or prefix) per line; `#` comments
/// and `sha256:` prefixes are accepted, empty lines ignored.
pub fn load_hash_file(path: &Path) -> anyhow::Result<Vec<String>> {
    let text = fs::read_to_string(path)?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.strip_prefix("sha256:").unwrap_or(l).to_ascii_lowercase())
        .collect())
}

fn hex_sha256(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn hash_list_matches(hashes: &[String], hex: &str) -> bool {
    hashes.iter().any(|h| hex.starts_with(h.as_str()))
}

/// Purge entries whose content hashes to a listed SHA-256: the whole payload
/// or any whitespace-delimited token (plus OCR sidecar text). Catches secrets the rule
/// engine cannot know, e.g. passwords from a personal password hash list.
pub fn hash_purge(store: &Path, hashes: &[String], apply: bool) -> anyhow::Result<HashPurgeReport> {
    anyhow::ensure!(
        !hashes.is_empty(),
        "empty hash list; nothing would be purged"
    );
    let mut report = HashPurgeReport::default();
    let mut files: Vec<String> = Vec::new();
    for e in fs::read_dir(store)? {
        let e = e?;
        if e.file_type()?.is_file() {
            files.push(e.file_name().to_string_lossy().into_owned());
        }
    }
    files.sort_unstable();
    report.entries = files.len();
    for file_name in files {
        let path = store.join(&file_name);
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("clipdird: skipping unreadable file {file_name}: {e}");
                continue;
            }
        };
        let mut candidates = vec![hex_sha256(&bytes)];
        if let Ok(text) = std::str::from_utf8(&bytes) {
            candidates.extend(
                text.split_whitespace()
                    .filter(|t| !t.is_empty())
                    .map(|t| hex_sha256(t.as_bytes())),
            );
        }
        if candidates.iter().any(|h| hash_list_matches(hashes, h)) {
            report.matches.push(file_name.clone());
            if apply {
                fs::remove_file(&path)?;
                if EntryName::parse_sidecar(&file_name).is_some() {
                    // sidecar purged directly; nothing else to clean
                } else if let Some(name) = EntryName::parse(&file_name) {
                    let sidecar = store.join(EntryName::new_name(name.us, "ocr.txt"));
                    let _ = fs::remove_file(sidecar);
                }
            }
        }
    }
    Ok(report)
}

#[derive(Debug, Default)]
pub struct SecretScanReport {
    pub entries: usize,
    pub findings: Vec<(String, Vec<String>)>, // (file name, rule ids)
}

/// Scans every regular file in the directory, regardless of filename format —
/// this intentionally covers foreign stores (e.g. clipdir-style microsecond
/// names) so an old store can be audited before adoption.
/// `workers` = 0 selects available parallelism.
pub fn secret_scan(
    store: &Path,
    engine: &secrets::Engine,
    allow_hashes: &[String],
    workers: usize,
    apply: bool,
) -> anyhow::Result<SecretScanReport> {
    let mut report = SecretScanReport::default();
    let mut files: Vec<String> = Vec::new();
    for e in fs::read_dir(store)? {
        let e = e?;
        if e.file_type()?.is_file() {
            files.push(e.file_name().to_string_lossy().into_owned());
        }
    }
    files.sort_unstable();
    report.entries = files.len();

    let next = std::sync::atomic::AtomicUsize::new(0);
    let findings = std::sync::Mutex::new(Vec::new());
    let store_path = store.to_path_buf();
    std::thread::scope(|scope| {
        for _ in 0..workers.max(1) {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if i >= files.len() {
                        break;
                    }
                    let file_name = &files[i];
                    let path = store_path.join(file_name);
                    let Ok(bytes) = fs::read(&path) else { continue };
                    let hash_hex: String = hash_bytes(&bytes)
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect();
                    if allow_hashes
                        .iter()
                        .any(|h| hash_hex.starts_with(h.as_str()))
                    {
                        continue;
                    }
                    let Ok(text) = std::str::from_utf8(&bytes) else {
                        continue; // rules are text-based; binary entries carry no hint
                    };
                    let rule_ids: Vec<String> =
                        engine.scan(text).into_iter().map(|f| f.rule_id).collect();
                    if rule_ids.is_empty() {
                        continue;
                    }
                    findings.lock().unwrap().push((file_name.clone(), rule_ids));
                }
            });
        }
    });
    let mut findings = findings.into_inner().unwrap();
    findings.sort();
    // Deletion after the parallel scan: deterministic order, dry-run untouched.
    for (file_name, _) in &findings {
        if apply {
            fs::remove_file(store.join(file_name))?;
        }
    }
    report.findings = findings;
    Ok(report)
}

#[derive(Debug, Default)]
pub struct PruneReport {
    pub entries: usize,
    pub removed: Vec<String>,
}

pub fn prune(
    store: &Path,
    max_entries: usize,
    max_age_days: u64,
    apply: bool,
) -> anyhow::Result<PruneReport> {
    let mut report = PruneReport::default();
    let (names, _skipped) = scan_with_skipped_count(store)?; // newest first
    report.entries = names.len();
    let mut to_remove: Vec<EntryName> = Vec::new();
    if max_entries > 0 {
        for name in names.iter().skip(max_entries) {
            to_remove.push(name.clone());
        }
    }
    if max_age_days > 0 {
        let cutoff_us = store::now_us().saturating_sub(max_age_days * 86_400_000_000);
        for name in &names {
            if name.us < cutoff_us && !to_remove.iter().any(|n| n.us == name.us) {
                to_remove.push(name.clone());
            }
        }
    }
    for name in to_remove {
        report.removed.push(name.file_name());
        if apply {
            fs::remove_file(store.join(name.file_name()))?;
        }
    }
    Ok(report)
}

/// Run an OCR command: image bytes on stdin, UTF-8 text on stdout.
/// Shared by the daemon's capture-time OCR and the maintenance backfill.
pub fn run_ocr(cmd: &str, bytes: &[u8]) -> anyhow::Result<String> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new("sh")
        .arg("-c")
        .arg(cmd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| anyhow::anyhow!("spawning ocr command: {e}"))?;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(bytes)
        .map_err(|e| anyhow::anyhow!("writing image to ocr command: {e}"))?;
    let mut out = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .map_err(|e| anyhow::anyhow!("reading ocr output: {e}"))?;
    child.wait()?;
    let text: String = out
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(4096)
        .collect();
    if text.is_empty() {
        anyhow::bail!("ocr produced no text");
    }
    Ok(text)
}

const OCR_IMAGE_EXTS: [&str; 7] = ["png", "jpg", "gif", "webp", "bmp", "tif", "svg"];

#[derive(Debug, Default)]
pub struct OcrReport {
    pub processed: usize,
    pub written: usize,
    pub skipped_existing: usize,
}

/// Backfill OCR sidecars (`<timestamp>.ocr.txt`) for image entries that lack
/// one. Sequential; sidecars are foreign files to the entry format.
/// `workers` = 0 selects available parallelism. Sidecar writes are
/// independent per entry; results print after collection for clean output.
pub fn ocr_backfill(store: &Path, cmd: &str, workers: usize) -> anyhow::Result<OcrReport> {
    let mut report = OcrReport::default();
    let (names, _) = scan_with_skipped_count(store)?;
    let targets: Vec<&crate::store::EntryName> = names
        .iter()
        .filter(|n| OCR_IMAGE_EXTS.contains(&n.ext.as_str()))
        .collect();
    report.processed = targets.len();

    let next = std::sync::atomic::AtomicUsize::new(0);
    let written = std::sync::Mutex::new(Vec::new());
    let store_path = store.to_path_buf();
    std::thread::scope(|scope| {
        for _ in 0..workers.max(1) {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if i >= targets.len() {
                        break;
                    }
                    let name = targets[i];
                    let sidecar = store_path.join(format!("{}.ocr.txt", name.us));
                    if sidecar.exists() {
                        continue;
                    }
                    let Ok(bytes) = fs::read(store_path.join(name.file_name())) else {
                        continue;
                    };
                    match run_ocr(cmd, &bytes) {
                        Ok(text) => {
                            if fs::write(&sidecar, text).is_ok() {
                                written.lock().unwrap().push(name.file_name());
                            }
                        }
                        Err(e) => eprintln!("clipdird: ocr failed for {}: {e}", name.file_name()),
                    }
                }
            });
        }
    });
    let mut written = written.into_inner().unwrap();
    written.sort();
    for name in &written {
        println!("  {name} ocr: written");
    }
    report.written = written.len();
    report.skipped_existing = report.processed - report.written;
    Ok(report)
}

fn scan_with_skipped_count(store: &Path) -> anyhow::Result<(Vec<EntryName>, usize)> {
    let mut no_sidecars: &mut dyn FnMut(&str) -> bool = &mut |_| false;
    scan_with_skipped_count_filter(store, &mut no_sidecars)
}

fn scan_with_skipped_count_filter(
    store: &Path,
    is_sidecar: &mut dyn FnMut(&str) -> bool,
) -> anyhow::Result<(Vec<EntryName>, usize)> {
    let mut valid = Vec::new();
    let mut skipped = 0usize;
    for e in fs::read_dir(store)? {
        let e = e?;
        if !e.file_type()?.is_file() {
            continue;
        }
        let name = e.file_name();
        let name = match name.to_str() {
            Some(n) => n,
            None => {
                skipped += 1;
                continue;
            }
        };
        if is_sidecar(name) {
            continue;
        }
        match EntryName::parse(name) {
            Some(n) => valid.push(n),
            None => skipped += 1,
        }
    }
    valid.sort_unstable_by(|a, b| b.cmp(a));
    Ok((valid, skipped))
}

/// Notify a running daemon that the store changed on disk (best effort).
pub fn notify_daemon_reload() {
    let resp = crate::daemon::request(
        &crate::daemon::socket_path(),
        &crate::daemon::IpcRequest::Reload,
    );
    if let Err(e) = resp {
        tracing::debug!("daemon reload notify skipped: {e}");
    }
}

/// Build the detection engine from config (shared by secret-scan and daemon).
pub fn engine_from_config(cfg: &Config) -> anyhow::Result<secrets::Engine> {
    let (engine, skipped) = secrets::Engine::from_config(&cfg.secrets)?;
    if engine.skipped_rules != usize::MAX && skipped > 0 {
        eprintln!("clipdird: {skipped} secret rules failed to compile and were skipped");
    }
    Ok(engine)
}

/// Resolve the store dir for offline commands (create it only for writes).
pub fn ensure_store(cfg: &Config, create: bool) -> anyhow::Result<PathBuf> {
    if create {
        fs::create_dir_all(&cfg.store.path).map_err(|e| {
            anyhow::anyhow!("creating store directory {}: {e}", cfg.store.path.display())
        })?;
    }
    Ok(cfg.store.path.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::write_entry;

    fn seeded() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().to_path_buf();
        write_entry(&store, b"dup").unwrap(); // oldest dup
        write_entry(&store, b"other entry").unwrap();
        write_entry(&store, b"dup").unwrap(); // newest, kept
        (dir, store)
    }

    #[test]
    fn dedupe_ignores_ocr_sidecars() {
        let (_dir, store) = seeded();
        fs::write(store.join("1797104206224700.ocr.txt"), b"ocr text").unwrap();
        let r = dedupe(&store, false).unwrap();
        assert_eq!(r.entries, 3);
        assert!(store.join("1797104206224700.ocr.txt").exists());
    }

    #[test]
    fn dedupe_dry_run_reports_only() {
        let (_dir, store) = seeded();
        let r = dedupe(&store, false).unwrap();
        assert_eq!(r.entries, 3);
        assert_eq!(r.duplicates.len(), 1);
        assert_eq!(
            store::scan(&store).unwrap().len(),
            3,
            "dry run removes nothing"
        );
    }

    #[test]
    fn dedupe_apply_keeps_newest() {
        let (_dir, store) = seeded();
        let r = dedupe(&store, true).unwrap();
        assert_eq!(r.duplicates.len(), 1);
        let (removed, kept) = r.duplicates[0].clone();
        let names: Vec<String> = store::scan(&store)
            .unwrap()
            .iter()
            .map(|n| n.file_name())
            .collect();
        assert_eq!(names.len(), 2);
        assert!(!names.contains(&removed), "older duplicate removed");
        assert!(names.contains(&kept), "newest duplicate kept");
    }

    #[test]
    fn secret_scan_finds_and_purges() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().to_path_buf();
        write_entry(&store, b"token: AKIAJ7X3Q5W6L4R2T3Y6 end").unwrap();
        write_entry(&store, b"harmless text").unwrap();
        let cfg = Config::load(None).unwrap();
        let engine = engine_from_config(&cfg).unwrap();

        let r = secret_scan(&store, &engine, &[], 0, false).unwrap();
        assert_eq!(r.findings.len(), 1);
        assert!(r.findings[0].1.iter().any(|id| id == "aws-access-token"));
        assert_eq!(store::scan(&store).unwrap().len(), 2, "dry run keeps files");

        let r = secret_scan(&store, &engine, &[], 0, true).unwrap();
        assert_eq!(r.findings.len(), 1);
        assert_eq!(store::scan(&store).unwrap().len(), 1);
    }

    #[test]
    fn secret_scan_respects_allow_hashes() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().to_path_buf();
        write_entry(&store, b"token: AKIAJ7X3Q5W6L4R2T3Y6 end").unwrap();
        let cfg = Config::load(None).unwrap();
        let engine = engine_from_config(&cfg).unwrap();
        let hex: String = hash_bytes(b"token: AKIAJ7X3Q5W6L4R2T3Y6 end")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let r = secret_scan(&store, &engine, &[hex[..16].to_string()], 0, false).unwrap();
        assert!(r.findings.is_empty());
    }

    #[test]
    fn hash_purge_matches_payload_and_lines() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().to_path_buf();
        write_entry(&store, b"hunter2").unwrap();
        write_entry(&store, b"password: hunter2\nnormal line").unwrap();
        write_entry(&store, b"harmless").unwrap();
        fs::write(store.join("1797104206224700.ocr.txt"), b"token: hunter2").unwrap();
        let pw_hex = hex_sha256(b"hunter2");
        let hash_file = dir.path().join("hashes.txt");
        fs::write(&hash_file, format!("# personal pws\nsha256:{pw_hex}\n")).unwrap();
        let hashes = load_hash_file(&hash_file).unwrap();
        assert_eq!(hashes, vec![pw_hex]);

        let dry = hash_purge(&store, &hashes, false).unwrap();
        assert_eq!(dry.matches.len(), 3);
        assert!(store.join("1797104206224700.ocr.txt").exists());

        hash_purge(&store, &hashes, true).unwrap();
        assert!(store::scan(&store).unwrap().iter().all(|n| {
            let b = fs::read(store.join(n.file_name())).unwrap();
            b == b"harmless"
        }));
        assert!(!store.join("1797104206224700.ocr.txt").exists());
    }

    #[test]
    fn hash_purge_rejects_empty_list() {
        let dir = tempfile::tempdir().unwrap();
        assert!(hash_purge(dir.path(), &[], false).is_err());
    }

    #[test]
    fn prune_by_count_and_age() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().to_path_buf();
        // old entry: hand-crafted name far in the past
        fs::write(store.join("0000000000000000.txt"), b"ancient").unwrap();
        write_entry(&store, b"new one").unwrap();
        write_entry(&store, b"new two").unwrap();

        let r = prune(&store, 1, 0, false).unwrap();
        assert_eq!(r.removed.len(), 2, "count prune removes 2 oldest");
        assert_eq!(store::scan(&store).unwrap().len(), 3);

        let r = prune(&store, 0, 1, false).unwrap();
        assert_eq!(r.removed.len(), 1, "age prune removes only the ancient one");
        assert_eq!(r.removed[0], "0000000000000000.txt");

        let r = prune(&store, 1, 1, true).unwrap();
        assert_eq!(r.removed.len(), 2);
        assert_eq!(store::scan(&store).unwrap().len(), 1);
    }

    #[test]
    fn ocr_backfill_writes_sidecars_once() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().to_path_buf();
        crate::store::write_entry(&store, b"\x89PNG\r\n\x1a\n img").unwrap();
        crate::store::write_entry(&store, b"plain text").unwrap();
        let r = ocr_backfill(&store, "echo BACKFILLED", 0).unwrap();
        assert_eq!(r.processed, 1, "only the png is an image entry");
        assert_eq!(r.written, 1);
        assert_eq!(r.skipped_existing, 0);
        let r2 = ocr_backfill(&store, "echo BACKFILLED", 0).unwrap();
        assert_eq!(r2.processed, 1);
        assert_eq!(r2.written, 0);
        assert_eq!(r2.skipped_existing, 1);
        let sidecar = std::fs::read_to_string(
            std::fs::read_dir(&store)
                .unwrap()
                .find(|e| {
                    e.as_ref()
                        .unwrap()
                        .file_name()
                        .to_string_lossy()
                        .ends_with(".ocr.txt")
                })
                .unwrap()
                .unwrap()
                .path(),
        )
        .unwrap();
        assert_eq!(sidecar, "BACKFILLED");
    }

    #[test]
    fn secret_scan_covers_foreign_file_names() {
        let dir = tempfile::tempdir().unwrap();
        // clipdir-style microsecond names: invalid as clipdird entries, still scanned
        fs::write(
            dir.path().join("1797103455055909.txt"),
            b"AKIAJ7X3Q5W6L4R2T3Y6",
        )
        .unwrap();
        let cfg = Config::load(None).unwrap();
        let engine = engine_from_config(&cfg).unwrap();
        let r = secret_scan(dir.path(), &engine, &[], 0, false).unwrap();
        assert_eq!(r.entries, 1);
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.findings[0].0, "1797103455055909.txt");
    }

    #[test]
    fn dedupe_report_names_are_parseable() {
        let (_dir, store) = seeded();
        let r = dedupe(&store, false).unwrap();
        for (removed, kept) in &r.duplicates {
            assert!(EntryName::parse(removed).is_some());
            assert!(EntryName::parse(kept).is_some());
        }
    }
}
