//! clipdird — Wayland clipboard manager daemon.
//!
//! Architecture: DESIGN.md.

mod config;
mod daemon;
mod index;
mod maintenance;
mod ramcache;
mod secrets;
mod store;

use std::io::Read;
use std::process::ExitCode;
use std::time::Instant;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use wl_clipboard_rs::copy::{MimeType, Options, Source};
use wl_clipboard_rs::paste::Seat;
use wl_clipboard_rs::watch::{ClipboardEvent, ClipboardType, Watcher};

use crate::config::Config;
use crate::daemon::{IpcRequest, IpcResponse};

#[derive(Parser)]
#[command(name = "clipdird", about = "Wayland clipboard manager")]
struct Cli {
    /// Config file override (default: $XDG_CONFIG_HOME/clipdird/config.toml)
    #[arg(long, global = true)]
    config: Option<std::path::PathBuf>,
    /// Store directory override (default: $XDG_DATA_HOME/clipdird)
    #[arg(long, global = true)]
    store_path: Option<std::path::PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the daemon (systemd user unit: `ExecStart=%h/.cargo/bin/clipdird run`)
    Run,
    /// List entries newest first (uses the daemon; falls back to offline scan)
    List {
        /// plain: human lines · nul: rofi-script rows (id in `info`) · json
        #[arg(long, default_value = "plain")]
        format: String,
        /// Only the newest N entries
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Set the clipboard from an entry (requires the running daemon)
    Select { id: String },
    /// rofi script-mode frontend: `rofi -modi "clipboard:clipdird rofi" -show clipboard`
    Rofi {
        /// Selected display text passed by rofi (id preferred from $ROFI_INFO)
        selected: Option<String>,
    },
    /// Daemon status (index size, watcher state, config summary)
    Status,
    /// Watch clipboard changes and print events (M0 spike; no storage)
    Watch {
        /// Also watch the primary selection (needs ext-data-control or wlr-data-control v2)
        #[arg(long)]
        primary: bool,
        /// Read and print the first N bytes of every text selection
        #[arg(long, default_value_t = 64)]
        peek: usize,
    },
    /// Copy the given text (or stdin with `--stdin`) and serve it until the
    /// clipboard is taken over — the in-process replacement for `wl-copy`
    Serve {
        text: Option<String>,
        /// Read the payload from stdin instead
        #[arg(long)]
        stdin: bool,
        /// Offer x-kde-passwordManagerHint (sensitive content hint)
        #[arg(long)]
        sensitive: bool,
    },
    /// Ingest one entry from stdin through the store pipeline (dev/CLI testing)
    StoreStdin,
    /// Write a default config.toml (refuses to overwrite without --force)
    Config {
        /// Overwrite an existing config file
        #[arg(long)]
        force: bool,
    },
    /// Whole-store maintenance (offline; dry-run unless --apply)
    Maintenance {
        #[command(subcommand)]
        cmd: MaintenanceCmd,
    },
}

#[derive(Subcommand)]
enum MaintenanceCmd {
    /// Remove older duplicates of identical content
    Dedupe {
        #[arg(long)]
        apply: bool,
    },
    /// Purge entries matching a SHA-256 hash list (one hex hash or prefix
    /// per line, `#` comments); matches whole payloads and text lines
    HashPurge {
        /// File with SHA-256 hex hashes of content to purge
        #[arg(value_name = "FILE")]
        hash_file: std::path::PathBuf,
        #[arg(long)]
        apply: bool,
    },
    /// Scan the whole store for secrets; --apply purges flagged files
    SecretScan {
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        json: bool,
        /// Parallel workers (0 = available parallelism)
        #[arg(long, short, default_value_t = 0)]
        jobs: usize,
    },
    /// Enforce store.max_entries / store.max_age_days
    Prune {
        #[arg(long)]
        apply: bool,
    },
    /// Backfill OCR sidecars for image entries missing them (uses ui.ocr_command)
    Ocr {
        /// Parallel workers (0 = available parallelism)
        #[arg(long, short, default_value_t = 0)]
        jobs: usize,
    },
}

fn main() -> ExitCode {
    // Rust ignores SIGPIPE by default (writes then panic with EPIPE); restore
    // the default disposition so piping into `head` exits silently like any
    // other Unix CLI. Applies to the whole process, daemon included.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();
    let mut cfg = match Config::load(cli.config.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("clipdird: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(p) = cli.store_path {
        cfg.store.path = p;
    }

    let result = match cli.command {
        Command::Run => daemon::run(cfg),
        Command::List { format, limit } => list_cmd(&cfg, &format, limit),
        Command::Select { id } => select_cmd(&id),
        Command::Rofi { selected } => rofi_cmd(selected),
        Command::Status => status_cmd(),
        Command::Watch { primary, peek } => watch(primary, peek),
        Command::Serve {
            text,
            stdin,
            sensitive,
        } => serve(text, stdin, sensitive),
        Command::StoreStdin => store_stdin(&cfg),
        Command::Config { force } => config_cmd(&cli.config, force),
        Command::Maintenance { cmd } => maintenance_cmd(&cfg, cmd),
    };
    if let Err(e) = result {
        eprintln!("Error: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

// ---------------------------------------------------------------------------
// IPC-backed CLI commands (M2)
// ---------------------------------------------------------------------------

/// Try the daemon; if unreachable, list directly from the store (read-only).
/// Rofi rows (`nul`) require the live daemon (it holds session secrets),
/// so offline fallback only covers plain/json.
fn list_cmd(cfg: &Config, format: &str, limit: Option<usize>) -> anyhow::Result<()> {
    let req = IpcRequest::List {
        format: format.to_string(),
        limit,
    };
    match daemon::request(&daemon::socket_path(), &req) {
        Ok(IpcResponse {
            lines: Some(lines),
            ok: true,
            ..
        }) => {
            for l in lines {
                println!("{l}");
            }
            Ok(())
        }
        Ok(resp) => bail!(resp.error.unwrap_or_else(|| "daemon error".into())),
        Err(e) if format != "nul" => {
            eprintln!(
                "clipdird: daemon unreachable ({e}); listing store offline — in-memory secrets are NOT shown"
            );
            offline_list(cfg, format, limit)
        }
        Err(e) => bail!("daemon not running (start it with `clipdird run`): {e}"),
    }
}

/// Streaming offline listing: entries print as soon as they are read
/// (line-buffered), no full index build, no full-file reads except in `json`
/// mode (which needs content hashes). Per entry: one stat plus, for text
/// entries, a 512-byte prefix read for the preview.
fn offline_list(cfg: &Config, format: &str, limit: Option<usize>) -> anyhow::Result<()> {
    let names = store::scan(&cfg.store.path)?;
    use std::io::Write;
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    for name in names.iter().take(limit.unwrap_or(usize::MAX)) {
        let want_hash = format == "json";
        let Some(m) = index::light_meta(&cfg.store.path, name, want_hash) else {
            continue;
        };
        let line = match format {
            "plain" => daemon::plain_line(&m),
            "json" => daemon::json_line(&m),
            other => bail!("unknown format {other}; use plain|nul|json"),
        };
        writeln!(out, "{line}")?;
        out.flush()?; // stream: visible to `head` and friends immediately
    }
    out.flush()?;
    Ok(())
}

fn select_cmd(id: &str) -> anyhow::Result<()> {
    let resp = daemon::request(
        &daemon::socket_path(),
        &IpcRequest::Select { id: id.into() },
    )?;
    match resp {
        IpcResponse { ok: true, .. } => {
            println!("pasted ✓");
            Ok(())
        }
        IpcResponse { error: Some(e), .. } => bail!("{e}"),
        _ => bail!("unexpected daemon response"),
    }
}

fn status_cmd() -> anyhow::Result<()> {
    let resp = daemon::request(&daemon::socket_path(), &IpcRequest::Status)?;
    match resp.status {
        Some(s) => println!("{s:#}"),
        None => bail!("unexpected daemon response"),
    }
    Ok(())
}

/// rofi script-mode frontend (rofi-script(5)):
/// - called without arguments: print entries (id in `info`, filter text in `meta`)
/// - called with the selection: $ROFI_INFO (preferred) or $1 carries the id;
///   select and exit. Printing nothing after a selection is what makes rofi
///   close immediately (script.c: no new list => MODE_EXIT); any output,
///   including a message, would keep the dialog open.
fn rofi_cmd(selected: Option<String>) -> anyhow::Result<()> {
    let socket = daemon::socket_path();
    // rofi passes the selected *display text* as $1 and the `info` field via
    // $ROFI_INFO; only the info field is the entry id.
    let info = std::env::var("ROFI_INFO").ok().filter(|s| !s.is_empty());
    match info.or(selected) {
        None => {
            let resp = daemon::request(
                &socket,
                &IpcRequest::List {
                    format: "nul".into(),
                    limit: None,
                },
            )?;
            let Some(lines) = resp.lines else {
                bail!("unexpected daemon response");
            };
            println!("\0prompt\x1fClipboard");
            for l in lines {
                println!("{l}");
            }
            Ok(())
        }
        Some(id) => {
            let id = id.split('\0').next().unwrap_or(&id).to_string();
            let resp = daemon::request(&socket, &IpcRequest::Select { id })?;
            match resp {
                IpcResponse { ok: true, .. } => Ok(()),
                IpcResponse { error: Some(e), .. } => {
                    // Select failed: surface it in the still-open dialog.
                    println!("\0message\x1f{e}");
                    Ok(())
                }
                _ => bail!("unexpected daemon response"),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// M1 store CLI (offline by design)
// ---------------------------------------------------------------------------

fn store_stdin(cfg: &Config) -> anyhow::Result<()> {
    let mut bytes = Vec::new();
    std::io::stdin().read_to_end(&mut bytes)?;
    // Ingest creates the store directory up front (the daemon does the same
    // at startup); scan() below must not run against a missing dir.
    std::fs::create_dir_all(&cfg.store.path).map_err(|e| {
        anyhow::anyhow!("creating store directory {}: {e}", cfg.store.path.display())
    })?;
    let mut idx = index::Index::rebuild(&cfg.store.path, cfg.dedupe.keep_last_n)?;
    match index::ingest(&cfg.store.path, &mut idx, &bytes, cfg.store.max_entry_bytes)? {
        Some(m) => println!("stored {} {} {} bytes", m.id(), m.ext, m.size),
        None => println!("empty input; nothing stored"),
    }
    Ok(())
}

fn workers(jobs: usize) -> usize {
    if jobs == 0 {
        available_parallelism()
    } else {
        jobs
    }
}

fn available_parallelism() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

/// OCR spawns heavy subprocesses (tesseract): cap parallelism at cpus/4.
fn ocr_workers(jobs: usize) -> usize {
    let cap = (available_parallelism() / 4).max(1);
    workers(jobs).min(cap)
}

fn config_cmd(override_path: &Option<std::path::PathBuf>, force: bool) -> anyhow::Result<()> {
    let path = override_path
        .clone()
        .unwrap_or_else(config::default_config_path);
    config::write_default(&path, force)?;
    println!("written {}", path.display());
    Ok(())
}

fn maintenance_cmd(cfg: &Config, cmd: MaintenanceCmd) -> anyhow::Result<()> {
    use maintenance::*;
    match cmd {
        MaintenanceCmd::HashPurge { hash_file, apply } => {
            let store = ensure_store(cfg, apply)?;
            let hashes = maintenance::load_hash_file(&hash_file)?;
            let r = hash_purge(&store, &hashes, apply)?;
            println!(
                "{} files scanned, {} matches{}",
                r.entries,
                r.matches.len(),
                if apply {
                    " purged"
                } else {
                    " (dry run, use --apply)"
                }
            );
            for f in &r.matches {
                println!("  {f}");
            }
            if apply {
                notify_daemon_reload();
            }
            Ok(())
        }
        MaintenanceCmd::Dedupe { apply } => {
            let store = ensure_store(cfg, apply)?;
            let r = dedupe(&store, apply)?;
            println!(
                "{} entries, {} duplicates{}",
                r.entries,
                r.duplicates.len(),
                if apply {
                    " removed"
                } else {
                    " found (dry run, use --apply)"
                }
            );
            for (removed, kept) in &r.duplicates {
                println!("  {removed} (duplicate of {kept})");
            }
            if apply {
                notify_daemon_reload();
            }
            Ok(())
        }
        MaintenanceCmd::SecretScan { apply, json, jobs } => {
            let store = ensure_store(cfg, false)?;
            let engine = maintenance::engine_from_config(cfg)?;
            let r = secret_scan(
                &store,
                &engine,
                &cfg.secrets.allow_hashes,
                workers(jobs),
                apply,
            )?;
            if json {
                let findings: Vec<_> = r
                    .findings
                    .iter()
                    .map(|(f, rules)| serde_json::json!({"file": f, "rules": rules}))
                    .collect();
                println!(
                    "{}",
                    serde_json::json!({"entries": r.entries, "findings": findings})
                );
            } else {
                println!(
                    "{} entries scanned, {} with secret findings{}",
                    r.entries,
                    r.findings.len(),
                    if apply {
                        " (purged)"
                    } else {
                        " (dry run, use --apply)"
                    }
                );
                for (f, rules) in &r.findings {
                    println!("  {f}: {}", rules.join(", "));
                }
            }
            if apply {
                notify_daemon_reload();
            }
            Ok(())
        }
        MaintenanceCmd::Ocr { jobs } => {
            if cfg.ui.ocr_command.is_empty() {
                bail!("ui.ocr_command is not configured");
            }
            let store = ensure_store(cfg, false)?;
            let r = maintenance::ocr_backfill(&store, &cfg.ui.ocr_command, ocr_workers(jobs))?;
            println!(
                "{} image entries, {} ocr sidecars written, {} already present",
                r.processed, r.written, r.skipped_existing
            );
            notify_daemon_reload();
            Ok(())
        }
        MaintenanceCmd::Prune { apply } => {
            let store = ensure_store(cfg, apply)?;
            let r = prune(&store, cfg.store.max_entries, cfg.store.max_age_days, apply)?;
            println!(
                "{} entries, {} removed{}",
                r.entries,
                r.removed.len(),
                if apply { "" } else { " (dry run, use --apply)" }
            );
            for f in &r.removed {
                println!("  {f}");
            }
            if apply {
                notify_daemon_reload();
            }
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// M0 spike commands (kept until the daemon replaces watch/serve in practice)
// ---------------------------------------------------------------------------

fn watch(primary: bool, peek: usize) -> anyhow::Result<()> {
    let mut watcher =
        Watcher::new(ClipboardType::Regular, Seat::Unspecified).context("creating watcher")?;
    tracing::info!("watching regular clipboard");

    // Primary selection runs in its own thread with its own Wayland connection
    // (each Watcher owns one); behind the `daemon.primary_selection` config
    // knob (disabled by default).
    let primary_thread = primary.then(|| {
        std::thread::spawn(move || {
            let mut pw = match Watcher::new(ClipboardType::Primary, Seat::Unspecified) {
                Ok(w) => w,
                Err(e) => {
                    tracing::error!(
                        "primary watcher: {e} (needs ext-data-control or wlr-data-control v2)"
                    );
                    return;
                }
            };
            tracing::info!("watching primary selection");
            loop {
                match pw.next_event() {
                    Ok(Some(event)) => {
                        if let Err(e) = report(event, peek) {
                            tracing::warn!("primary: {e}");
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        tracing::warn!("primary watcher error: {e}");
                        std::thread::sleep(std::time::Duration::from_millis(500));
                    }
                }
            }
        })
    });

    loop {
        match watcher.next_event() {
            Ok(Some(event)) => report(event, peek)?,
            Ok(None) => break,
            Err(e) => {
                tracing::error!("watcher error: {e}");
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
        }
    }
    if let Some(t) = primary_thread {
        let _ = t.join();
    }
    Ok(())
}

fn report(event: ClipboardEvent<'_>, peek: usize) -> anyhow::Result<()> {
    let t0 = Instant::now();
    match event {
        ClipboardEvent::Changed {
            clipboard,
            mime_types,
            mut offer,
        } => {
            let pick = mime_types
                .iter()
                .find(|m| m.starts_with("text/") || m.as_str() == "UTF8_STRING")
                .cloned()
                .unwrap_or_else(|| mime_types.first().cloned().unwrap_or_default());
            let mut buf = Vec::new();
            let mut n = 0usize;
            if !pick.is_empty() {
                let mut pipe = offer.receive(&pick)?;
                pipe.read_to_end(&mut buf)?;
                n = buf.len();
            }
            tracing::info!(
                clipboard = ?clipboard,
                mimes = ?mime_types,
                read_via = %pick,
                bytes = n,
                latency_us = t0.elapsed().as_micros() as u64,
                "selection changed"
            );
            // Never log binary payloads: peek only when the picked MIME is
            // text AND the bytes are valid UTF-8 (no binary data in logs).
            let is_text_mime = pick.starts_with("text/") || pick == "UTF8_STRING";
            if peek > 0 && is_text_mime {
                if let Ok(head) = std::str::from_utf8(&buf[..buf.len().min(peek)]) {
                    let head = head.replace('\n', "⏎").replace('\r', "␍");
                    tracing::info!(peek = %head, "content head");
                } else {
                    tracing::info!(bytes = n, "content is not valid UTF-8; not logged");
                }
            }
        }
        ClipboardEvent::Cleared { clipboard } => {
            tracing::info!(clipboard = ?clipboard, "selection cleared");
        }
    }
    Ok(())
}

fn serve(text: Option<String>, stdin: bool, sensitive: bool) -> anyhow::Result<()> {
    let bytes: Box<[u8]> = if stdin {
        let mut v = Vec::new();
        std::io::stdin().read_to_end(&mut v)?;
        v.into_boxed_slice()
    } else {
        text.unwrap_or_else(|| "clipdird M0 serve test".to_string())
            .into_bytes()
            .into_boxed_slice()
    };

    let mut opts = Options::new();
    // Required for prepare_copy()/serve(): serve in-process (no threads/fork).
    opts.foreground(true);
    if sensitive {
        opts.sensitive(true);
    }
    let prepared = opts
        .prepare_copy(Source::Bytes(bytes), MimeType::Text)
        .context("preparing copy")?;
    tracing::info!("serving selection; blocks until another client takes over…");
    prepared.serve()?;
    tracing::info!("selection taken over / served out — exiting");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ocr_workers_capped_at_quarter_cpus() {
        let cpus = available_parallelism();
        let cap = (cpus / 4).max(1);
        assert_eq!(ocr_workers(0), cap, "default: cpus/4 (min 1)");
        assert_eq!(ocr_workers(1000), cap, "explicit jobs clamped to cap");
        assert!(ocr_workers(1) <= cap);
    }
}
