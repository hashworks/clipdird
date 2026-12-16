//! Daemon: Wayland watcher pipeline, RAM cache, dedupe, IPC server, and the
//! rofi script-mode frontend. Docs: DESIGN.md.
//!
//! Thread topology (no async runtime):
//! - T1 watcher thread: wl-clipboard-rs Watcher, capture pipeline
//! - T2 serve threads: one per select, PreparedCopy::serve() until takeover
//! - T3 IPC: accept loop on $XDG_RUNTIME_DIR/clipdird.sock, thread per conn
//! - T4 store watcher: notify/inotify reconciliation (sync overlay)
//!
//! Degradation: without a compositor the daemon still serves IPC (list/status);
//! select fails with a clear error. Store dir is created at startup.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use wl_clipboard_rs::paste::Seat;
use wl_clipboard_rs::watch::{ClipboardEvent as ClipEvent, ClipboardType, Watcher};

use crate::config::Config;
use crate::index::{self, DedupeHit, EntryMeta, Hash16};
use crate::ramcache::RamCache;
use crate::secrets;
use crate::store::{self, EntryName};

/// In-memory secret ring: detected secrets live here only, never on disk.
/// Bounded by entry count and per-entry bytes; duplicate content moves to the
/// front instead of piling up.
pub struct SecretRing {
    cap: usize,
    next_id: u64,
    entries: VecDeque<SecretEntry>,
}

#[derive(Clone)]
pub struct SecretEntry {
    pub id: u64,
    /// Capture time in Unix microseconds, for display ordering only.
    pub us: u64,
    pub ext: String,
    pub bytes: Vec<u8>,
    pub reason: String,
    pub hash: Hash16,
}

impl SecretRing {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            next_id: 1,
            entries: VecDeque::new(),
        }
    }

    /// Push a secret; duplicate content moves to the front keeping its id.
    fn push(&mut self, ext: String, bytes: Vec<u8>, reason: String, hash: Hash16) -> u64 {
        if let Some(pos) = self.entries.iter().position(|e| e.hash == hash) {
            let mut e = self.entries.remove(pos).unwrap();
            e.reason = reason;
            self.entries.push_front(e);
            return self.entries.front().unwrap().id;
        }
        let id = self.next_id;
        self.next_id += 1;
        self.entries.push_front(SecretEntry {
            id,
            us: crate::store::now_us(),
            ext,
            bytes,
            reason,
            hash,
        });
        while self.entries.len() > self.cap {
            self.entries.pop_back();
        }
        id
    }

    fn get(&self, id: u64) -> Option<&SecretEntry> {
        self.entries.iter().find(|e| e.id == id)
    }

    #[allow(dead_code)] // status/debug surface for M4
    fn get_mut(&mut self, id: u64) -> Option<&mut SecretEntry> {
        self.entries.iter_mut().find(|e| e.id == id)
    }

    #[allow(dead_code)] // status/debug surface for M4
    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Outcome of the capture pipeline.
#[derive(Debug)]
pub enum Captured {
    Stored(EntryMeta),
    Secret {
        id: String,
        reason: String,
        size: usize,
    },
    Skipped,
}

/// State shared across daemon threads.
pub struct Daemon {
    pub cfg: Config,
    index: Mutex<index::Index>,
    cache: Mutex<RamCache>,
    secrets: Mutex<SecretRing>,
    engine: Option<secrets::Engine>,
    /// blake3 hash of the selection we currently serve — suppresses re-storing
    /// our own select action echoing back through the watcher.
    served: Mutex<Option<Hash16>>,
    /// blake3 hash of the payload last seen by the capture pipeline. Repeated
    /// selection re-asserts of unchanged content (common from some apps) must
    /// not pay the secret scan / store pipeline again.
    last_capture: Mutex<Option<Hash16>>,
    pub watcher_ok: AtomicBool,
    pub started_at: std::time::SystemTime,
}

impl Daemon {
    pub fn new(cfg: Config) -> Arc<Self> {
        let cache = RamCache::new(cfg.ram_cache.keep_last_n, cfg.ram_cache.max_total_bytes);
        let ring = index::Index::new(cfg.dedupe.keep_last_n);
        let secret_ring = SecretRing::new(cfg.secrets.ring_capacity);
        let engine = if cfg.secrets.enabled {
            match secrets::Engine::from_config(&cfg.secrets) {
                Ok((engine, skipped)) => {
                    if engine.skipped_rules != usize::MAX && skipped > 0 {
                        tracing::warn!("{skipped} secret rules failed to compile and were skipped");
                    }
                    Some(engine)
                }
                Err(e) => {
                    tracing::error!("secret detection disabled: {e}");
                    None
                }
            }
        } else {
            None
        };
        Arc::new(Self {
            cfg,
            index: Mutex::new(ring),
            cache: Mutex::new(cache),
            secrets: Mutex::new(secret_ring),
            engine,
            served: Mutex::new(None),
            last_capture: Mutex::new(None),
            watcher_ok: AtomicBool::new(false),
            started_at: std::time::SystemTime::now(),
        })
    }

    fn index_lock(&self) -> std::sync::MutexGuard<'_, index::Index> {
        self.index.lock().unwrap()
    }

    fn cache_lock(&self) -> std::sync::MutexGuard<'_, RamCache> {
        self.cache.lock().unwrap()
    }

    /// Build the index from disk (bounded reads; fast even for large stores).
    /// Called at startup, before IPC opens. The dedupe ring is backfilled
    /// afterwards on a background thread (`spawn_ring_backfill`).
    pub fn load_store(&self) -> anyhow::Result<()> {
        let idx = index::Index::rebuild(&self.cfg.store.path, self.cfg.dedupe.keep_last_n)?;
        *self.index_lock() = idx;
        Ok(())
    }

    /// Hash the newest `keep_last_n` entries fully and fill the dedupe ring.
    /// Runs on a background thread after startup; until it completes, dedupe
    /// is best-effort (fresh captures still dedupe against each other).
    pub fn spawn_ring_backfill(self: &Arc<Self>) {
        let daemon = Arc::clone(self);
        std::thread::spawn(move || {
            let n = daemon.cfg.dedupe.keep_last_n;
            let mut idx = daemon.index_lock();
            let done = idx.backfill_ring(&daemon.cfg.store.path, n);
            drop(idx);
            tracing::info!("dedupe ring backfilled: {done} entries hashed");
        });
    }

    /// Capture pipeline for a fresh clipboard payload.
    pub fn capture(self: &Arc<Self>, bytes: Vec<u8>, offered_hint: bool) -> Captured {
        if bytes.is_empty() || bytes.trim_ascii().is_empty() {
            return Captured::Skipped;
        }
        // Self-suppression: this event is our own select echoing back.
        let hash = index::hash_bytes(&bytes);
        if *self.served.lock().unwrap() == Some(hash) {
            tracing::debug!("suppressing self-captured selection");
            return Captured::Skipped;
        }
        if self.last_capture.lock().unwrap().as_ref() == Some(&hash) {
            tracing::debug!("skipping consecutive duplicate capture");
            return Captured::Skipped;
        }
        *self.last_capture.lock().unwrap() = Some(hash);

        // Secret detection runs here, before any disk write. On a hit the
        // entry goes to the in-memory secret ring; nothing touches the disk.
        if let Some(outcome) = self.detect_secret(&bytes, hash, offered_hint) {
            return outcome;
        }

        if bytes.len() as u64 > self.cfg.store.max_entry_bytes {
            tracing::warn!(
                bytes = bytes.len(),
                limit = self.cfg.store.max_entry_bytes,
                "entry exceeds size limit; not stored"
            );
            return Captured::Skipped;
        }

        let path = match store::write_entry(&self.cfg.store.path, &bytes) {
            Ok(p) => p,
            Err(e) => {
                tracing::error!("storing entry failed: {e}");
                return Captured::Skipped;
            }
        };
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            return Captured::Skipped;
        };
        let Some(name) = EntryName::parse(file_name) else {
            return Captured::Skipped;
        };
        let meta = EntryMeta {
            us: name.us,
            ext: name.ext.clone(),
            size: bytes.len() as u64,
            hash,
            preview: index::preview_for_ext(&name.ext, &bytes),
        };
        // Bind first: the mutex guard must drop before we re-lock in the arm.
        let hit = self.index_lock().insert(meta.clone());
        match hit {
            DedupeHit::Hit(old_ms) => {
                if let Some(old) = self.index_lock().remove(old_ms) {
                    let old_path = self.cfg.store.path.join(old.file_stem_plus_ext());
                    let _ = std::fs::remove_file(old_path);
                    self.cache_lock().invalidate(old.us);
                }
            }
            DedupeHit::NoHit => {}
        }
        self.cache_lock().put(meta.us, bytes.clone(), &path);
        if is_image_ext(&meta.ext) && !self.cfg.ui.ocr_command.is_empty() {
            self.spawn_ocr(meta.us, &path, &bytes);
        }
        Captured::Stored(meta)
    }

    /// Hint- or content-based secret detection. Returns Some(outcome) when the
    /// entry is handled as a secret (or explicitly allowed to be stored).
    fn detect_secret(&self, bytes: &[u8], hash: Hash16, offered_hint: bool) -> Option<Captured> {
        let sec = &self.cfg.secrets;
        let hex_hash: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        if sec
            .allow_hashes
            .iter()
            .any(|h| hex_hash.starts_with(h.as_str()))
        {
            return None; // explicitly allowlisted content
        }

        let mut findings: Vec<secrets::Finding> = Vec::new();
        if offered_hint {
            findings.push(secrets::Finding {
                rule_id: "app-hint".into(),
                description: "source app marked this as sensitive".into(),
                secret: String::new(),
            });
        }
        if findings.is_empty()
            && let Some(engine) = &self.engine
            && let Ok(text) = std::str::from_utf8(bytes)
        {
            findings = engine.scan(text);
        }
        let f = findings.into_iter().next()?;

        if bytes.len() > sec.ring_max_entry_bytes {
            tracing::warn!(
                rule = %f.rule_id,
                bytes = bytes.len(),
                "secret exceeds in-memory ring size limit; dropped without persisting"
            );
            self.notify_secret(&f.rule_id, bytes.len(), "dropped");
            return Some(Captured::Skipped);
        }
        let mut ring = self.secrets.lock().unwrap();
        let id = ring.push("txt".into(), bytes.to_vec(), f.rule_id.clone(), hash);
        drop(ring);
        self.notify_secret(&f.rule_id, bytes.len(), "not-stored");
        Some(Captured::Secret {
            id: format!("s{id}"),
            reason: f.rule_id,
            size: bytes.len(),
        })
    }

    /// Background OCR for a freshly captured image: run `ui.ocr_command`
    /// (image bytes on stdin, text on stdout), store the result as a
    /// `<ms>.ocr.txt` sidecar next to the image and refresh the index preview.
    /// Sidecars are foreign files to the store format (invalid entry names),
    /// so sync carries them along and maintenance ignores them.
    fn spawn_ocr(self: &Arc<Self>, us: u64, image_path: &Path, bytes: &[u8]) {
        let daemon = Arc::clone(self);
        let cmd = self.cfg.ui.ocr_command.clone();
        let image_path = image_path.to_path_buf();
        let bytes = bytes.to_vec();
        std::thread::spawn(move || {
            use std::io::Write;
            use std::process::{Command, Stdio};
            let child = Command::new("sh")
                .arg("-c")
                .arg(&cmd)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn();
            let mut child = match child {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!("ocr command failed to spawn: {e}");
                    #[cfg(test)]
                    eprintln!("OCR SPAWN ERR: {e}");
                    return;
                }
            };
            if child.stdin.take().unwrap().write_all(&bytes).is_err() {
                tracing::debug!("ocr command closed stdin early");
                return;
            }
            let mut out = String::new();
            if child
                .stdout
                .take()
                .unwrap()
                .read_to_string(&mut out)
                .is_err()
            {
                tracing::debug!("ocr command produced invalid UTF-8");
                return;
            }
            let _ = child.wait();
            let text: String = out
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect::<Vec<_>>()
                .join(" ")
                .chars()
                .take(4096)
                .collect();
            #[cfg(test)]
            eprintln!("OCR OUT len={}", text.len());
            if text.is_empty() {
                tracing::debug!("ocr produced no text");
                return;
            }
            let sidecar = image_path.with_file_name(format!("{us}.ocr.txt"));
            let tmp = image_path.with_file_name(format!(".tmp.ocr.{us}"));
            if std::fs::write(&tmp, &text)
                .and_then(|_| std::fs::rename(&tmp, &sidecar))
                .is_err()
            {
                tracing::warn!("writing ocr sidecar failed");
                return;
            }
            let ext = {
                let mut idx = daemon.index_lock();
                let ext = idx.get(us).map(|m| m.ext.clone()).unwrap_or_default();
                if let Some(meta) = idx.get_mut(us) {
                    meta.preview = text.lines().next().unwrap_or("").chars().take(96).collect();
                }
                drop(idx);
                ext
            };
            if let Some(engine) = &daemon.engine
                && let Some(f) = engine.scan(&text).into_iter().next()
            {
                let hash = crate::index::hash_bytes(&bytes);
                let hex_hash: String = hash.iter().map(|b| format!("{b:02x}")).collect();
                let allowlisted = daemon
                    .cfg
                    .secrets
                    .allow_hashes
                    .iter()
                    .any(|h| hex_hash.starts_with(h.as_str()));
                if !allowlisted {
                    let sec = &daemon.cfg.secrets;
                    let oversized = bytes.len() > sec.ring_max_entry_bytes;
                    if !oversized {
                        let mut ring = daemon.secrets.lock().unwrap();
                        ring.push(ext, bytes.clone(), f.rule_id.clone(), hash);
                    }
                    let mut idx = daemon.index_lock();
                    idx.remove(us);
                    drop(idx);
                    let _ = fs::remove_file(&image_path);
                    let _ = fs::remove_file(&sidecar);
                    if oversized {
                        tracing::warn!(
                            rule = %f.rule_id,
                            bytes = bytes.len(),
                            "ocr text contained secret; image dropped without persisting"
                        );
                        daemon.notify_secret(&f.rule_id, bytes.len(), "dropped");
                    } else {
                        tracing::info!(
                            id = format!("{us:016}"),
                            rule = %f.rule_id,
                            "ocr text contained secret; image moved to in-memory ring"
                        );
                        daemon.notify_secret(&f.rule_id, bytes.len(), "not-stored");
                    }
                    return;
                }
            }
            tracing::debug!(id = format!("{us:016}"), "ocr sidecar written");
        });
    }

    fn notify_secret(&self, reason: &str, size: usize, outcome: &str) {
        let cmd = &self.cfg.secrets.notify_command;
        if cmd.is_empty() {
            return;
        }
        let err = std::process::Command::new("sh")
            .arg("-c")
            .arg(cmd)
            .env("CLIPDIRD_SECRET_REASON", reason)
            .env("CLIPDIRD_SECRET_SIZE", size.to_string())
            .env("CLIPDIRD_SECRET_OUTCOME", outcome)
            .spawn();
        if let Err(e) = err {
            tracing::warn!("notify_command failed to spawn: {e}");
        }
    }

    /// Load full bytes for an entry: RAM cache hit (stat-validated) → file read
    /// (which then fills the cache).
    pub fn load_bytes(&self, meta: &EntryMeta) -> anyhow::Result<Vec<u8>> {
        if let Some(data) = self.cache_lock().get(meta.us) {
            return Ok(data);
        }
        let path = self.cfg.store.path.join(meta.file_stem_plus_ext());
        let data =
            std::fs::read(&path).map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?;
        self.cache_lock().put(meta.us, data.clone(), &path);
        Ok(data)
    }

    /// Spawn the serve thread for a selection. Returns after the thread is
    /// launched (serving continues in the background).
    pub fn spawn_serve(
        self: &Arc<Self>,
        ext: String,
        hash: Hash16,
        bytes: Vec<u8>,
        sensitive: bool,
    ) {
        let daemon = Arc::clone(self);
        *self.served.lock().unwrap() = Some(hash);
        std::thread::spawn(move || {
            let mut opts = wl_clipboard_rs::copy::Options::new();
            opts.foreground(true);
            if sensitive {
                opts.sensitive(true);
            }
            let source = wl_clipboard_rs::copy::Source::Bytes(bytes.into_boxed_slice());
            let mime = crate::daemon::mime_for_ext(&ext);
            let result = opts.prepare_copy(source, mime).and_then(|pc| pc.serve());
            match result {
                Ok(()) => tracing::info!("serve finished (taken over / served out)"),
                Err(e) => {
                    // Wayland gone etc.: selection was not set.
                    tracing::error!("serve failed: {e}");
                }
            }
            let mut served = daemon.served.lock().unwrap();
            if *served == Some(hash) {
                *served = None;
            }
        });
    }

    /// Reconcile the index with the store directory after sync/external events.
    /// Cheap full rescan: readdir + bounded reads, no full-file hashing except
    /// the newest ring entries (unchanged files produce identical metadata).
    pub fn reconcile(&self) {
        let names = match store::scan(&self.cfg.store.path) {
            Ok(n) => n,
            Err(e) => {
                tracing::debug!("reconcile scan failed: {e}");
                return;
            }
        };
        let mut idx = self.index_lock();
        let seen: std::collections::HashSet<u64> = names.iter().map(|n| n.us).collect();
        // Drop entries whose files vanished.
        let vanished: Vec<u64> = idx
            .entries()
            .filter(|m| !seen.contains(&m.us))
            .map(|m| m.us)
            .collect();
        for us in vanished {
            idx.remove(us);
            drop(idx); // release lock while touching the cache
            self.cache_lock().invalidate(us);
            idx = self.index_lock();
        }
        // Insert/update everything present (idempotent for unchanged files).
        for name in &names {
            if idx.get(name.us).is_some() {
                continue;
            }
            // Synced-in entries get partial (head) hashes and do NOT enter the
            // dedupe ring — partial hashes are not valid dedupe keys. Full
            // hashes arrive via captures or the next ring backfill.
            match index::load_meta(&self.cfg.store.path, name, false) {
                Ok(meta) => {
                    idx.insert(meta);
                }
                Err(e) => tracing::debug!("skipping {}: {e}", name.file_name()),
            }
        }
    }

    /// Incremental reconcile from inotify event paths: touch only the entries
    /// the events name, using the paths themselves (no directory scans). A
    /// full `reconcile` runs hourly as a backstop for missed events.
    pub fn reconcile_paths(&self, paths: &[std::path::PathBuf]) {
        for p in paths {
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with('.') {
                // write scratch (ours: .tmp.*, sync tools: .syncthing.*.tmp);
                // the final rename arrives as its own event
                continue;
            }
            if let Some(us) = store::EntryName::parse_sidecar(name) {
                self.refresh_sidecar_preview(us, p);
                continue;
            }
            let Some(name) = store::EntryName::parse(name) else {
                // foreign files are ignored by the store format
                continue;
            };
            let us = name.us;
            if p.exists() {
                // Replace any stale metadata for this us (modified in place).
                match index::load_meta(&self.cfg.store.path, &name, false) {
                    Ok(meta) => {
                        let mut idx = self.index_lock();
                        idx.remove(us);
                        idx.insert(meta);
                    }
                    Err(e) => tracing::debug!("skipping {}: {e}", name.file_name()),
                }
            } else {
                let mut idx = self.index_lock();
                if idx.remove(us).is_some() {
                    drop(idx);
                    self.cache_lock().invalidate(us);
                }
            }
        }
    }

    /// Update an entry's preview from a freshly written OCR sidecar.
    fn refresh_sidecar_preview(&self, us: u64, sidecar: &Path) {
        let text = match fs::read_to_string(sidecar) {
            Ok(t) => t,
            Err(_) => return,
        };
        let preview: String = text
            .lines()
            .next()
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_control())
            .take(96)
            .collect();
        let mut idx = self.index_lock();
        if let Some(meta) = idx.get_mut(us) {
            meta.preview = preview;
        }
    }
}

/// Map an entry extension to the MIME type we offer when serving.
pub fn mime_for_ext(ext: &str) -> wl_clipboard_rs::copy::MimeType {
    use wl_clipboard_rs::copy::MimeType as M;
    match ext {
        "txt" => M::Text,
        "png" => M::Specific("image/png".into()),
        "jpg" => M::Specific("image/jpeg".into()),
        "gif" => M::Specific("image/gif".into()),
        "webp" => M::Specific("image/webp".into()),
        "bmp" => M::Specific("image/bmp".into()),
        "tif" => M::Specific("image/tiff".into()),
        "svg" => M::Specific("image/svg+xml".into()),
        "pdf" => M::Specific("application/pdf".into()),
        "html" => M::Specific("text/html".into()),
        _ => M::Specific("application/octet-stream".into()),
    }
}

// ---------------------------------------------------------------------------
// IPC
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    List {
        #[serde(default = "default_format")]
        format: String,
        limit: Option<usize>,
    },
    Select {
        id: String,
    },
    Status,
    Ping,
    Reload,
}

fn default_format() -> String {
    "plain".into()
}

#[derive(Debug, Serialize, Deserialize)]
pub struct IpcResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Rendered lines for `list`/rofi replies.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lines: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

impl IpcResponse {
    fn ok() -> Self {
        Self {
            ok: true,
            error: None,
            lines: None,
            status: None,
            version: None,
        }
    }
    fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(msg.into()),
            lines: None,
            status: None,
            version: None,
        }
    }
}

/// Handle one request against daemon state (pure; unit-testable, no socket).
pub fn handle_request(daemon: &Arc<Daemon>, req: IpcRequest) -> IpcResponse {
    match req {
        IpcRequest::Reload => match daemon.load_store() {
            Ok(()) => IpcResponse::ok(),
            Err(e) => IpcResponse::err(e.to_string()),
        },
        IpcRequest::Ping => IpcResponse {
            version: Some(env!("CARGO_PKG_VERSION").into()),
            ..IpcResponse::ok()
        },
        IpcRequest::Status => {
            let idx = daemon.index.lock().unwrap();
            let status = serde_json::json!({
                "entries": idx.len(),
                "secrets": daemon.secrets.lock().unwrap().len(),
                "store": daemon.cfg.store.path,
                "watcher_ok": daemon.watcher_ok.load(Ordering::Relaxed),
                "uptime_secs": daemon
                    .started_at
                    .elapsed()
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
                "version": env!("CARGO_PKG_VERSION"),
            });
            IpcResponse {
                status: Some(status),
                ..IpcResponse::ok()
            }
        }
        IpcRequest::List { format, limit } => match format.as_str() {
            "plain" | "nul" | "json" => {
                enum Item {
                    File(EntryMeta),
                    Secret(SecretEntry),
                }
                let idx = daemon.index.lock().unwrap();
                let mut items: Vec<Item> = idx.entries().map(|m| Item::File(m.clone())).collect();
                items.extend(
                    daemon
                        .secrets
                        .lock()
                        .unwrap()
                        .entries
                        .iter()
                        .cloned()
                        .map(Item::Secret),
                );
                items.sort_by_key(|i| match i {
                    Item::File(m) => std::cmp::Reverse(m.us),
                    Item::Secret(e) => std::cmp::Reverse(e.us),
                });
                let lines = items
                    .into_iter()
                    .take(limit.unwrap_or(usize::MAX))
                    .map(|i| match (&i, format.as_str()) {
                        (Item::File(m), "plain") => plain_line(m),
                        (Item::File(m), "nul") => rofi_line(m),
                        (Item::File(m), _) => json_line(m),
                        (Item::Secret(e), "plain") => secret_plain_line(e, &daemon.cfg.secrets),
                        (Item::Secret(e), "nul") => secret_rofi_line(e, &daemon.cfg.secrets),
                        (Item::Secret(e), _) => secret_json_line(e),
                    })
                    .collect();
                IpcResponse {
                    lines: Some(lines),
                    ..IpcResponse::ok()
                }
            }
            other => IpcResponse::err(format!("unknown format {other}; use plain|nul|json")),
        },
        IpcRequest::Select { id } => {
            if let Some(rest) = id.strip_prefix('s') {
                let Ok(n) = rest.parse::<u64>() else {
                    return IpcResponse::err(format!("invalid id {id:?}"));
                };
                let entry = daemon.secrets.lock().unwrap().get(n).cloned();
                let Some(entry) = entry else {
                    return IpcResponse::err(format!(
                        "secret {id} not found (session-only; the daemon may have restarted)"
                    ));
                };
                tracing::info!(id = %id, rule = %entry.reason, size = entry.bytes.len(), "serving secret");
                daemon.spawn_serve(entry.ext, entry.hash, entry.bytes, true);
                return IpcResponse::ok();
            }
            let Ok(us) = id.parse::<u64>() else {
                return IpcResponse::err(format!("invalid id {id:?}"));
            };
            let meta = daemon.index_lock().get(us).cloned();
            let Some(meta) = meta else {
                return IpcResponse::err(format!(
                    "entry {id} not found (may have been synced away)"
                ));
            };
            let bytes = match daemon.load_bytes(&meta) {
                Ok(b) => b,
                Err(e) => return IpcResponse::err(e.to_string()),
            };
            tracing::info!(id = %meta.id(), ext = %meta.ext, size = meta.size, "serving entry");
            daemon.spawn_serve(meta.ext, meta.hash, bytes, false);
            IpcResponse::ok()
        }
    }
}

/// Listing display for secrets per `secrets.rofi_display`:
/// hidden (default) shows only size and detection reason; "full" shows the
/// content; "prefix" shows the first `rofi_prefix_chars` chars + "...".
pub(crate) fn secret_desc_display(e: &SecretEntry, sec: &crate::config::SecretsConfig) -> String {
    let size = humansize(e.bytes.len() as u64);
    let head = format!(
        "{}  [secret, {size}] #{} ({})",
        index::iso_timestamp(e.us),
        e.id,
        e.reason
    );
    let text = match sec.rofi_display.as_str() {
        "full" => Some(String::from_utf8_lossy(&e.bytes).into_owned()),
        "prefix" => {
            let n = sec.rofi_prefix_chars;
            let s = String::from_utf8_lossy(&e.bytes);
            Some(format!("{}...", s.chars().take(n).collect::<String>()))
        }
        _ => None,
    };
    match text {
        Some(t) => {
            let t = t
                .lines()
                .next()
                .unwrap_or("")
                .chars()
                .take(200)
                .collect::<String>();
            if t.is_empty() {
                head
            } else {
                format!("{head} {t}")
            }
        }
        None => head,
    }
}

fn secret_plain_line(e: &SecretEntry, sec: &crate::config::SecretsConfig) -> String {
    secret_desc_display(e, sec)
}

fn secret_rofi_line(e: &SecretEntry, sec: &crate::config::SecretsConfig) -> String {
    format!(
        "{}\0info\x1fs{}\x1fmeta\x1fsecret {}",
        secret_desc_display(e, sec),
        e.id,
        e.reason
    )
}

fn secret_json_line(e: &SecretEntry) -> String {
    let hex: String = e.hash.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        r#"{{"id":"s{}","ext":"{}","size":{},"hash":"{}","preview":"","secret":true,"reason":"{}"}}"#,
        e.id,
        e.ext,
        e.bytes.len(),
        &hex[..16],
        e.reason
    )
}

pub(crate) fn plain_line(m: &EntryMeta) -> String {
    format!(
        "{}  {}  {}",
        index::iso_timestamp(m.us),
        describe(m),
        if m.preview.is_empty() {
            "-".into()
        } else {
            m.preview.clone()
        }
    )
}

pub(crate) fn rofi_line(m: &EntryMeta) -> String {
    let display = format!(
        "{}  {} {}",
        index::iso_timestamp(m.us),
        describe(m),
        m.preview
    );
    format!(
        "{}\0info\x1f{}\x1fmeta\x1f{} {}",
        display,
        m.id(),
        describe(m),
        m.ext
    )
}

pub(crate) fn json_line(m: &EntryMeta) -> String {
    let hex: String = m.hash.iter().map(|b| format!("{b:02x}")).collect();
    let preview = serde_json::to_string(&m.preview).unwrap_or_default();
    let time = serde_json::to_string(&index::iso_timestamp(m.us)).unwrap_or_default();
    format!(
        r#"{{"id":"{}","ext":"{}","size":{},"hash":"{}","preview":{},"time":{}}}"#,
        m.id(),
        m.ext,
        m.size,
        &hex[..16],
        preview,
        time
    )
}

pub(crate) fn describe(m: &EntryMeta) -> String {
    let size = humansize(m.size);
    match m.ext.as_str() {
        "txt" => format!("[text, {size}]"),
        "png" | "jpg" | "gif" | "webp" | "bmp" | "tif" | "svg" => {
            format!("[{} image, {size}]", m.ext)
        }
        _ => format!("[{} file, {size}]", m.ext),
    }
}

pub(crate) fn humansize(n: u64) -> String {
    const UNITS: [&str; 7] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

pub fn socket_path() -> PathBuf {
    if let Ok(x) = std::env::var("CLIPDIRD_SOCKET")
        && !x.is_empty()
    {
        return PathBuf::from(x);
    }
    let runtime = std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| "/tmp".into());
    Path::new(&runtime).join("clipdird.sock")
}

/// Bind the IPC socket; stale sockets from a dead daemon are removed.
fn bind_socket(path: &Path) -> anyhow::Result<UnixListener> {
    // Stale socket: a connect attempt fails → unlink and rebind.
    if path.exists() {
        if UnixStream::connect(path).is_ok() {
            anyhow::bail!(
                "another clipdird daemon is already listening on {}",
                path.display()
            );
        }
        let _ = std::fs::remove_file(path);
    }
    let listener =
        UnixListener::bind(path).map_err(|e| anyhow::anyhow!("binding {}: {e}", path.display()))?;
    // User-only access (0600); $XDG_RUNTIME_DIR is 0700 anyway on systemd.
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    Ok(listener)
}

/// IPC accept loop; one thread per connection, one request per connection.
fn serve_ipc(daemon: Arc<Daemon>, listener: UnixListener) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let daemon = Arc::clone(&daemon);
        std::thread::spawn(move || {
            let _ = handle_connection(daemon, stream);
        });
    }
}

fn handle_connection(daemon: Arc<Daemon>, mut stream: UnixStream) -> anyhow::Result<()> {
    let mut line = String::new();
    BufReader::new(&stream).read_line(&mut line)?;
    let resp = match serde_json::from_str::<IpcRequest>(line.trim()) {
        Ok(req) => handle_request(&daemon, req),
        Err(e) => IpcResponse::err(format!("bad request: {e}")),
    };
    stream.write_all((serde_json::to_string(&resp)? + "\n").as_bytes())?;
    Ok(())
}

/// Send one request, read one response.
pub fn request(socket: &Path, req: &IpcRequest) -> anyhow::Result<IpcResponse> {
    let mut stream = UnixStream::connect(socket)
        .map_err(|e| anyhow::anyhow!("daemon not reachable at {}: {e}", socket.display()))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.write_all((serde_json::to_string(req)? + "\n").as_bytes())?;
    let mut line = String::new();
    BufReader::new(&stream).read_line(&mut line)?;
    serde_json::from_str(line.trim()).map_err(|e| anyhow::anyhow!("bad daemon response: {e}"))
}

// ---------------------------------------------------------------------------
// Watcher (capture) + store watcher (sync overlay)
// ---------------------------------------------------------------------------

fn watch_loop(daemon: Arc<Daemon>, primary: bool) {
    let clip_type = if primary {
        ClipboardType::Primary
    } else {
        ClipboardType::Regular
    };
    loop {
        match Watcher::new(clip_type, Seat::Unspecified) {
            Ok(mut watcher) => {
                daemon.watcher_ok.store(true, Ordering::Relaxed);
                tracing::info!("watching {clip_type:?} clipboard");
                loop {
                    match watcher.next_event() {
                        Ok(Some(event)) => {
                            if let Err(e) = handle_clip_event(&daemon, event) {
                                tracing::warn!("capture error: {e}");
                            }
                        }
                        Ok(None) => break, // cancelled
                        Err(e) => {
                            tracing::warn!("watcher error: {e}");
                            break;
                        }
                    }
                }
            }
            Err(e) => tracing::debug!("clipboard watcher unavailable: {e}"),
        }
        daemon.watcher_ok.store(false, Ordering::Relaxed);
        tracing::warn!("clipboard watch lost; retrying in 1s");
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn handle_clip_event(daemon: &Arc<Daemon>, event: ClipEvent<'_>) -> anyhow::Result<()> {
    use wl_clipboard_rs::watch::ClipboardEvent as E;
    match event {
        E::Cleared { .. } => Ok(()), // nothing to store
        E::Changed {
            mime_types,
            mut offer,
            ..
        } => {
            // Read the best offered artifact (MIME preference order).
            let pick = pick_mime(&mime_types);
            let Some(pick) = pick else { return Ok(()) };
            let hint = mime_types.iter().any(|m| m == HINT_MIME);
            let mut pipe = offer.receive(&pick)?;
            let mut bytes = Vec::new();
            pipe.read_to_end(&mut bytes)?;
            match daemon.capture(bytes, hint) {
                Captured::Stored(m) => {
                    tracing::info!(id = %m.id(), ext = %m.ext, size = m.size, "stored clipboard entry")
                }
                Captured::Secret { id, reason, size } => {
                    tracing::info!(id = %id, rule = %reason, size = size, "secret captured; held in memory only")
                }
                Captured::Skipped => {}
            }
            Ok(())
        }
    }
}

const HINT_MIME: &str = "x-kde-passwordManagerHint";

fn is_image_ext(ext: &str) -> bool {
    matches!(ext, "png" | "jpg" | "gif" | "webp" | "bmp" | "tif" | "svg")
}

fn pick_mime(mime_types: &[String]) -> Option<String> {
    const PRIORITY: [&str; 5] = [
        "text/plain;charset=utf-8",
        "text/plain",
        "UTF8_STRING",
        "image/png",
        "application/octet-stream",
    ];
    for p in PRIORITY {
        if let Some(m) = mime_types.iter().find(|m| m.as_str() == p) {
            return Some(m.clone());
        }
    }
    // Any text/*, else the first non-hint type, else the first at all.
    mime_types
        .iter()
        .find(|m| m.starts_with("text/"))
        .or_else(|| mime_types.iter().find(|m| m.as_str() != HINT_MIME))
        .or_else(|| mime_types.first())
        .cloned()
}

/// Store-directory watcher (inotify via `notify`): reconciles the index and
/// RAM cache when Syncthing/rsync add, change, or remove files.
fn store_watch_loop(daemon: Arc<Daemon>) -> anyhow::Result<()> {
    use notify::Watcher as _;
    let (tx, rx) = std::sync::mpsc::channel();
    let mut watcher = notify::recommended_watcher(tx)?;
    watcher.watch(&daemon.cfg.store.path, notify::RecursiveMode::NonRecursive)?;
    // Coalesce bursts (sync tools drop many files at once): handle at most
    // once per 250 ms, and always once after quiet. Event paths drive an
    // incremental reconcile; a full rescan runs hourly as a backstop.
    let mut pending: Vec<std::path::PathBuf> = Vec::new();
    let mut last_full = std::time::Instant::now();
    loop {
        let timeout = if pending.is_empty() {
            Duration::from_secs(3600).saturating_sub(last_full.elapsed())
        } else {
            Duration::from_millis(250)
        };
        match rx.recv_timeout(timeout) {
            Ok(Ok(event)) => {
                // Reads (IN_ACCESS) never change content; reacting to them
                // loops: reconcile reads the file, which emits the next event.
                if !matches!(event.kind, notify::EventKind::Access(_)) {
                    pending.extend(event.paths);
                }
            }
            Ok(Err(_)) => {} // transient watcher error; the periodic full rescan covers us
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if pending.is_empty() {
                    daemon.reconcile();
                    last_full = std::time::Instant::now();
                } else {
                    daemon.reconcile_paths(&pending);
                    pending.clear();
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
        }
    }
}

/// Run the daemon (blocks forever). Store dir is created up front.
pub fn run(cfg: Config) -> anyhow::Result<()> {
    std::fs::create_dir_all(&cfg.store.path).map_err(|e| {
        anyhow::anyhow!("creating store directory {}: {e}", cfg.store.path.display())
    })?;
    let daemon = Daemon::new(cfg);
    daemon.load_store()?;
    daemon.spawn_ring_backfill();

    let socket = socket_path();
    let listener = bind_socket(&socket)?;
    tracing::info!(store = %daemon.cfg.store.path.display(), socket = %socket.display(), "clipdird daemon started");

    {
        let d = Arc::clone(&daemon);
        std::thread::spawn(move || watch_loop(d, false));
    }
    if daemon.cfg.daemon.primary_selection {
        let d = Arc::clone(&daemon);
        std::thread::spawn(move || watch_loop(d, true));
    }
    {
        let d = Arc::clone(&daemon);
        std::thread::spawn(move || {
            if let Err(e) = store_watch_loop(d) {
                tracing::warn!("store watcher stopped: {e}");
            }
        });
    }

    serve_ipc(daemon, listener);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn test_daemon() -> (tempfile::TempDir, Arc<Daemon>) {
        test_daemon_with(|_| {})
    }

    fn test_daemon_with(
        f: impl FnOnce(&mut crate::config::Config),
    ) -> (tempfile::TempDir, Arc<Daemon>) {
        let mut cfg = crate::config::Config::load(None).unwrap();
        let dir = tempfile::tempdir().unwrap();
        cfg.store.path = dir.path().to_path_buf();
        f(&mut cfg);
        (dir, Daemon::new(cfg))
    }

    fn stored(c: Captured) -> EntryMeta {
        match c {
            Captured::Stored(m) => m,
            other => panic!("expected Stored, got {other:?}"),
        }
    }

    #[allow(dead_code)] // used by upcoming secret-capture tests in this module
    fn secret(c: Captured) -> (String, String) {
        match c {
            Captured::Secret { id, reason, .. } => (id, reason),
            other => panic!("expected Secret, got {other:?}"),
        }
    }

    #[test]
    fn consecutive_duplicate_captures_skipped_cheaply() {
        let (_dir, d) = test_daemon();
        let payload = "x".repeat(600_000).into_bytes();
        assert!(matches!(
            d.capture(payload.clone(), false),
            Captured::Stored(_)
        ));
        // Same content re-asserted: must skip before the scan/write pipeline.
        assert!(matches!(
            d.capture(payload.clone(), false),
            Captured::Skipped
        ));
        assert!(matches!(
            d.capture(payload.clone(), false),
            Captured::Skipped
        ));
        // A different payload breaks the streak and is stored.
        assert!(matches!(
            d.capture(b"other".to_vec(), false),
            Captured::Stored(_)
        ));
        // Re-copying the earlier big payload again is a fresh capture.
        assert!(matches!(d.capture(payload, false), Captured::Stored(_)));
        assert_eq!(store::scan(&d.cfg.store.path).unwrap().len(), 2);
    }

    #[test]
    fn capture_and_list_roundtrip() {
        let (_dir, d) = test_daemon();
        let m = stored(d.capture(b"hello world\n".to_vec(), false));
        assert_eq!(m.ext, "txt");
        let resp = handle_request(
            &d,
            IpcRequest::List {
                format: "plain".into(),
                limit: None,
            },
        );
        let lines = resp.lines.unwrap();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("[text, 12 B]  hello world"));
    }

    #[test]
    fn capture_dedupes() {
        let (_dir, d) = test_daemon();
        stored(d.capture(b"same".to_vec(), false));
        stored(d.capture(b"other".to_vec(), false));
        stored(d.capture(b"same".to_vec(), false));
        let resp = handle_request(
            &d,
            IpcRequest::List {
                format: "json".into(),
                limit: None,
            },
        );
        assert_eq!(resp.lines.unwrap().len(), 2);
        assert_eq!(store::scan(&d.cfg.store.path).unwrap().len(), 2);
    }

    #[test]
    fn suppression_skips_own_select() {
        let (_dir, d) = test_daemon();
        let m = stored(d.capture(b"payload".to_vec(), false));
        let bytes = d.load_bytes(&m).unwrap();
        d.spawn_serve(m.ext, m.hash, bytes, false);
        // The watcher will see this echo — capture must skip it.
        assert!(matches!(
            d.capture(b"payload".to_vec(), false),
            Captured::Skipped
        ));
        assert_eq!(store::scan(&d.cfg.store.path).unwrap().len(), 1);
    }

    #[test]
    fn select_unknown_id() {
        let (_dir, d) = test_daemon();
        let resp = handle_request(&d, IpcRequest::Select { id: "123".into() });
        assert!(!resp.ok);
        assert!(resp.error.unwrap().contains("not found"));
    }

    #[test]
    fn select_serves_from_cache() {
        let (_dir, d) = test_daemon();
        let m = stored(d.capture(b"select me".to_vec(), false));
        // cache holds it now
        assert!(d.cache_lock().get(m.us).is_some());
        let resp = handle_request(&d, IpcRequest::Select { id: m.id() });
        assert!(resp.ok, "{:?}", resp.error);
    }

    #[test]
    fn reconcile_picks_up_synced_and_removed_files() {
        let (dir, d) = test_daird_reconcile_dir();
        // externally add a file (as a sync tool would)
        std::fs::write(dir.path().join("1700000000000000.txt"), b"synced in").unwrap();
        d.reconcile();
        let resp = handle_request(
            &d,
            IpcRequest::List {
                format: "plain".into(),
                limit: None,
            },
        );
        let lines = resp.lines.unwrap();
        assert!(lines.iter().any(|l| l.contains("synced in")), "{lines:?}");
        // externally remove it
        std::fs::remove_file(dir.path().join("1700000000000000.txt")).unwrap();
        d.reconcile();
        let resp = handle_request(
            &d,
            IpcRequest::List {
                format: "plain".into(),
                limit: None,
            },
        );
        assert!(resp.lines.unwrap().is_empty());
    }

    #[test]
    fn reconcile_paths_incremental() {
        let (dir, d) = test_daemon();
        let path = dir.path().join("1700000000000000.txt");
        std::fs::write(&path, b"synced in").unwrap();
        d.reconcile_paths(&[path.clone()]);
        let resp = handle_request(
            &d,
            IpcRequest::List {
                format: "plain".into(),
                limit: None,
            },
        );
        assert!(resp.lines.unwrap().iter().any(|l| l.contains("synced in")));
        // ambiguous events fall back to a full rescan
        d.reconcile_paths(&[dir.path().join("unrecognized-name")]);
        // external removal is picked up incrementally
        std::fs::remove_file(&path).unwrap();
        d.reconcile_paths(&[path]);
        let resp = handle_request(
            &d,
            IpcRequest::List {
                format: "plain".into(),
                limit: None,
            },
        );
        assert!(resp.lines.unwrap().is_empty());
    }

    fn test_daird_reconcile_dir() -> (tempfile::TempDir, Arc<Daemon>) {
        test_daemon()
    }

    #[test]
    fn secrets_interleave_with_entries_by_timestamp() {
        let (_dir, d) = test_daemon();
        let old = stored(d.capture(b"old-entry".to_vec(), false));
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let (sid, _) = secret(d.capture(b"the-secret".to_vec(), true));
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let new = stored(d.capture(b"new-entry".to_vec(), false));
        let resp = handle_request(
            &d,
            IpcRequest::List {
                format: "plain".into(),
                limit: None,
            },
        );
        let lines = resp.lines.unwrap();
        assert_eq!(lines.len(), 3);
        let pos = |needle: &str| lines.iter().position(|l| l.contains(needle)).unwrap();
        assert!(pos("new-entry") < pos("app-hint"), "{lines:?}");
        assert!(pos("app-hint") < pos("old-entry"), "{lines:?}");
        assert!(sid.starts_with('s'));
        let _ = (old, new);
    }

    #[test]
    fn hint_marked_secret_never_touches_disk() {
        let (_dir, d) = test_daemon();
        let (id, reason) = secret(d.capture(b"super-secret-value".to_vec(), true));
        assert_eq!(id, "s1");
        assert_eq!(reason, "app-hint");
        assert_eq!(store::scan(&d.cfg.store.path).unwrap().len(), 0);
        let resp = handle_request(
            &d,
            IpcRequest::List {
                format: "plain".into(),
                limit: None,
            },
        );
        let lines = resp.lines.unwrap();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("[secret"), "{lines:?}");
        assert!(!lines[0].contains("s1"), "plain list omits ring id");
        assert!(
            index::iso_timestamp(store::now_us()).starts_with(&lines[0][..10]),
            "timestamp prefix"
        );
    }

    #[test]
    fn content_detected_secret_stays_in_memory() {
        let (_dir, d) = test_daemon();
        let text = b"token: AKIAJ7X3Q5W6L4R2T3Y6 end".to_vec();
        let (id, reason) = secret(d.capture(text.clone(), false));
        assert_eq!(reason, "aws-access-token");
        assert_eq!(store::scan(&d.cfg.store.path).unwrap().len(), 0);
        // selectable
        let resp = handle_request(&d, IpcRequest::Select { id });
        assert!(resp.ok, "{:?}", resp.error);
    }

    #[test]
    fn secret_dedupe_moves_to_front() {
        let (_dir, d) = test_daemon();
        let (id1, _) = secret(d.capture(b"dup-secret".to_vec(), true));
        stored(d.capture(b"other".to_vec(), false));
        let (id2, _) = secret(d.capture(b"dup-secret".to_vec(), true));
        assert_eq!(id1, id2, "duplicate keeps its id and moves to front");
        let ring = d.secrets.lock().unwrap();
        assert_eq!(ring.len(), 1, "no duplicate entry added");
        assert_eq!(ring.entries.front().unwrap().id, 1, "recency refresh");
    }

    #[test]
    fn allow_hashes_permits_persisting() {
        let (_dir, d) = test_daemon_with(|c| {
            c.secrets.allow_hashes = vec![
                index::hash_bytes(b"known-secret")
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()[..16]
                    .to_string(),
            ];
        });
        let m = stored(d.capture(b"known-secret".to_vec(), true));
        assert_eq!(m.ext, "txt");
        assert_eq!(store::scan(&d.cfg.store.path).unwrap().len(), 1);
    }

    #[test]
    fn oversized_secret_dropped_not_stored() {
        let (_dir, d) = test_daemon_with(|c| c.secrets.ring_max_entry_bytes = 8);
        let c = d.capture(b"hinted-but-too-big-for-ring".to_vec(), true);
        assert!(matches!(c, Captured::Skipped));
        assert_eq!(store::scan(&d.cfg.store.path).unwrap().len(), 0);
    }

    #[test]
    fn secret_ring_capacity_evicts_oldest() {
        let (_dir, d) = test_daemon_with(|c| c.secrets.ring_capacity = 2);
        for i in 0..3 {
            secret(d.capture(format!("secret-{i}").into_bytes(), true));
        }
        let ring = d.secrets.lock().unwrap();
        assert_eq!(ring.len(), 2);
        assert!(ring.get(1).is_none(), "oldest evicted");
    }

    #[test]
    fn ocr_secret_moves_image_to_ring() {
        let (_dir, d) = test_daemon_with(|c| {
            c.ui.ocr_command = "echo AKIAIOSFODNN7EXAMPLE".into();
        });
        let png = b"\x89PNG\r\n\x1a\n fake image data".to_vec();
        let m = stored(d.capture(png, false));
        let image = d.cfg.store.path.join(format!("{}.png", m.us));
        let sidecar = d.cfg.store.path.join(format!("{}.ocr.txt", m.us));
        for _ in 0..100 {
            if !image.exists() && !sidecar.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(!image.exists(), "image removed from disk");
        assert!(!sidecar.exists(), "sidecar removed");
        let ring = d.secrets.lock().unwrap();
        assert_eq!(ring.len(), 1);
        assert_eq!(ring.entries.front().unwrap().ext, "png");
        assert_eq!(ring.entries.front().unwrap().reason, "aws-access-token");
    }

    #[test]
    fn ocr_sidecar_written_and_listed() {
        let (_dir, d) = test_daemon_with(|c| {
            c.ui.ocr_command = "echo OCR-FAKE-TEXT".into();
        });
        let png = b"\x89PNG\r\n\x1a\n fake image data".to_vec();
        let m = stored(d.capture(png, false));
        assert_eq!(m.ext, "png");
        let sidecar = d.cfg.store.path.join(format!("{}.ocr.txt", m.us));
        // OCR runs in background; wait for the sidecar
        for _ in 0..100 {
            if sidecar.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let text = std::fs::read_to_string(&sidecar).unwrap();
        assert_eq!(text, "OCR-FAKE-TEXT", "{text:?}");
        // index preview refreshed from OCR (fresh index build reads sidecar)
        let idx = index::Index::rebuild(&d.cfg.store.path, 100).unwrap();
        let preview = &idx.get(m.us).unwrap().preview;
        assert_eq!(preview, "OCR-FAKE-TEXT");
    }

    #[test]
    fn ocr_disabled_by_default() {
        let (_dir, d) = test_daemon();
        let m = stored(d.capture(b"\x89PNG\r\n\x1a\n x".to_vec(), false));
        let sidecar = d.cfg.store.path.join(format!("{}.ocr.txt", m.us));
        std::thread::sleep(std::time::Duration::from_millis(80));
        assert!(!sidecar.exists());
    }

    #[test]
    fn rofi_display_modes() {
        let (_dir, d) = test_daemon_with(|c| {
            c.secrets.rofi_display = "prefix".into();
            c.secrets.rofi_prefix_chars = 5;
        });
        let _ = secret(d.capture(b"very-secret-content".to_vec(), true));
        let resp = handle_request(
            &d,
            IpcRequest::List {
                format: "plain".into(),
                limit: None,
            },
        );
        let line = &resp.lines.unwrap()[0];
        assert!(line.contains("very-..."), "{line:?}");
        assert!(!line.contains("very-secret-content"), "only prefix shown");
    }

    #[test]
    fn rofi_display_full_shows_content() {
        let (_dir, d) = test_daemon_with(|c| {
            c.secrets.rofi_display = "full".into();
        });
        let _ = secret(d.capture(b"the-whole-secret".to_vec(), true));
        let resp = handle_request(
            &d,
            IpcRequest::List {
                format: "plain".into(),
                limit: None,
            },
        );
        assert!(resp.lines.unwrap()[0].contains("the-whole-secret"));
    }

    #[test]
    fn mime_mapping() {
        assert!(matches!(
            mime_for_ext("txt"),
            wl_clipboard_rs::copy::MimeType::Text
        ));
        assert_eq!(
            mime_for_ext("png"),
            wl_clipboard_rs::copy::MimeType::Specific("image/png".into())
        );
        assert_eq!(
            mime_for_ext("weird"),
            wl_clipboard_rs::copy::MimeType::Specific("application/octet-stream".into())
        );
    }

    #[test]
    fn pick_mime_prefers_utf8_text() {
        let mimes = vec![
            "image/png".to_string(),
            "text/plain".to_string(),
            "text/plain;charset=utf-8".to_string(),
        ];
        assert_eq!(
            pick_mime(&mimes).as_deref(),
            Some("text/plain;charset=utf-8")
        );
        let mimes = vec!["image/png".to_string(), HINT_MIME.to_string()];
        assert_eq!(pick_mime(&mimes).as_deref(), Some("image/png"));
        assert_eq!(pick_mime(&[]), None);
    }
}

#[cfg(test)]
mod socket_tests {
    use super::*;

    /// Run the IPC accept loop on a fresh socket, send one request, return the
    /// response. The accept-loop thread is detached; the test process cleans up.
    fn roundtrip(daemon: Arc<Daemon>, request: &IpcRequest) -> IpcResponse {
        use std::io::Write;
        use std::os::unix::net::UnixStream;

        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("test.sock");
        let listener = bind_socket(&sock).unwrap();
        std::thread::spawn(move || serve_ipc(daemon, listener));

        let mut stream = UnixStream::connect(&sock).unwrap();
        stream
            .write_all((serde_json::to_string(request).unwrap() + "\n").as_bytes())
            .unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        serde_json::from_str(line.trim()).unwrap()
    }

    #[test]
    fn secrets_visible_over_real_socket() {
        let (_dir, daemon) = super::tests::test_daemon();
        daemon.capture(b"foobar blubb bar".to_vec(), true);

        let resp = roundtrip(
            Arc::clone(&daemon),
            &IpcRequest::List {
                format: "nul".into(),
                limit: None,
            },
        );

        let lines = resp.lines.expect("list response carries lines");
        assert!(
            lines
                .iter()
                .any(|l| l.contains("[secret") && l.contains("info\x1fs1")),
            "secret row missing: {lines:?}"
        );
    }
}
