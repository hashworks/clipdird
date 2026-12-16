# clipdird — Design

Architecture and design decisions of the finished application. For usage see
README.md.

## Overview

A single long-running user daemon owns the Wayland clipboard: it watches for
selection changes and stores entries, and it serves paste requests for
anything it has selected. A thin CLI in the same binary talks to the daemon
over a Unix socket; the whole crate is synchronous (threads only, no async
runtime). The store is a plain directory of files, which makes it directly
syncable with file-sync tools.

## Wayland layer

Built on `wl-clipboard-rs`, the library behind the standard `wl-clipboard`
tools, which negotiates `ext-data-control-v1` with a `wlr-data-control` fallback.
The primary selection is additionally captured when `daemon.primary_selection`
is enabled (disabled by default; requires ext-data-control or wlr-data-control
v2).

Thread topology:

```
T1 watcher thread   — blocking Watcher loop, capture pipeline
T2 serve thread     — one per select; PreparedCopy::serve() until takeover
T3 IPC              — Unix socket accept loop, one thread per connection
T4 store watcher    — inotify (notify crate), debounced reconcile (250 ms)
```

Wayland has no compositor-side clipboard storage: an offering client must stay
alive and serve reads. Selecting an entry therefore spawns a serve thread that
keeps the selection alive until another client takes over the clipboard — the
same model `wl-copy` uses, minus the fork. Without a compositor the daemon
degrades gracefully: IPC (list/status) still works, the watcher retries with
backoff.

## Capture pipeline

On a selection change (T1):

1. Read the best offered artifact, MIME preference: `text/plain;charset=utf-8`
   → `text/plain` → `UTF8_STRING` → `image/png` → any `text/*` → first
   non-hint offer → `application/octet-stream`. The presence of
   `x-kde-passwordManagerHint` is recorded as a sensitive-content hint.
2. blake3 hash of the bytes.
3. Self-suppression: a hash equal to what the daemon is currently serving is
   skipped — the event is the daemon's own select echoing back.
4. Secret detection (see below) runs before any disk write. Detected secrets
   go to the in-memory ring; the pipeline ends there.
5. Size guard against `store.max_entry_bytes` (default 5 MiB): oversized
   entries are not stored.
6. Atomic write: exclusive tmp create → write → fsync → rename to the final
   name. Sync tools only ever see complete files.
7. Index insert + deduplication against the hash ring (below); on a hit the
   older duplicate's file is removed.
8. RAM cache fill (the bytes are in memory anyway).
9. Images with `ui.ocr_command` configured: OCR runs on a background thread
   and writes a `<timestamp>.ocr.txt` sidecar; the index preview is refreshed.

## Storage

One file per entry in `store.path` (default `$XDG_DATA_HOME/clipdird`):

```
1797104206224700.txt
1797104206883912.png
```

- Filename: 16-digit Unix epoch **microseconds** + extension. Finer than
  seconds-by-human granularity, so same-timestamp sync conflicts are rare and
  match clipdir's naming for interop. Lexicographic order == chronological
  order (exact through year 2286); no stat/mtime is ever used.
- Extension comes from magic bytes (`infer` crate), never from the offered
  MIME: sniffed type → else valid UTF-8 → `txt`, else `bin`. The extension is
  a hint; the type is re-sniffed at index time.
- Collision policy: if the target name is taken with different content, the
  timestamp bumps by 1 µs until free. Identical content is a dedupe case.
- No sidecar state in the store format: the directory is the database. Any
  external tool may add/remove files; the store watcher reconciles the index.
  Sidecars (`*.ocr.txt`) and temp files are foreign files the entry parser
  rejects; sync carries the former along.
- Sync overlay: inotify events (created/removed/changed files) coalesce for
  250 ms, then the index and RAM cache reconcile. Cache records validate
  against the file's `(mtime, size, inode)` before any cached byte is served,
  so rewrites by `rsync --inplace` or similar can never serve stale content.
- Retention is explicit: `maintenance prune --apply` enforces
  `store.max_entries` (newest kept) and `store.max_age_days`. The daemon never
  deletes on its own.

## Index and RAM cache

In-memory `BTreeMap` keyed by microsecond timestamp, newest-first iteration,
O(log n) lookup by id. Each record holds size, extension, hash, and a short
text preview — never full content.

Two independent memory structures:

- **Dedup hash ring**: truncated blake3 hashes of the last `dedupe.keep_last_n`
  (default 1000) entries. O(1) comparison per capture; no file re-reads.
- **RAM entry cache** (`ram_cache.keep_last_n`, default 64; capped at
  `max_total_bytes`, 128 MiB, LRU): the newest entries held fully for instant
  serve. The capture pipeline already holds the bytes for the secret scan, so
  a fresh entry lands in the cache for free; cache misses fall back to a
  single file read, which refills the cache.

Startup builds the whole index from a directory scan with bounded per-file
reads (metadata + first 512 bytes) — no full-file reads, so it stays fast on
gigabyte stores. Entries loaded this way carry a partial hash (over the head)
in their metadata; partial hashes are never valid dedupe keys, so the dedupe
ring is filled afterwards on a background thread (`backfill_ring`), which
fully hashes the newest `keep_last_n` entries. Until that completes, dedupe is
best-effort for pre-existing entries; fresh captures always carry full hashes.
Synced-in files likewise get head hashes only and enter no ring.

## Secrets

Detected secrets never touch the disk — the syncing crowd never carries
credentials. Two signals:

1. **App hint**: the offer includes `x-kde-passwordManagerHint` (what
   `wl-copy --sensitive` sets; Klipper and friends consume it). The de-facto
   standard; no freedesktop protocol exists.
2. **Content scan**: an in-process engine fed by gitleaks' rule set.

Engine details (parity with gitleaks v8.30.1 verified from its source):

- Rules ship as TOML, fetched at **build time** from a version + sha256 pinned
  in `Cargo.toml` (`package.metadata.gitleaks`); `CLIPDIRD_GITLEAKS_TOML`
  overrides for offline builds, a vendored file is the fallback. Build fails
  on hash mismatch.
- Keyword prefilter: one case-insensitive Aho-Corasick automaton over all rule
  keywords; only keyword-hit rules (plus keyword-less rules) run their regex.
- Regexes run over the whole text with `(?m)` prefixing, emulating gitleaks'
  per-line scan for line-anchored rules. Patterns that trip the Rust regex
  crate's strictness about non-quantifier braces (Go RE2 treats them as
  literals) are retried with those braces escaped. Regex size limit is raised
  to 50 MiB for the large generated patterns.
- Secret extraction: capture group `secretGroup`, or the first non-empty
  capture group when unset. Shannon entropy gate: a finding requires
  `entropy > threshold` (gitleaks skips on `<=`).
- Global allowlist regexes and stopwords filter false positives; user config
  adds `allow_hashes` (content hashes) for intentional exceptions.
- Generic entropy heuristic as a fallback: tokens of 20+ chars with entropy
  ≥ 4.5 near context words (pass/key/token/…), or ≥ 5.5 entropy at ≥ 24 chars
  anywhere.

Detected secrets live in a bounded in-memory ring (`secrets.ring_capacity`,
default 128; per-entry cap 256 KiB). Duplicate content moves to the front
keeping its `s<n>` id. They are listed after file entries — masked by default
(`secrets.rofi_display = "hidden"` shows size and detection reason only;
`full`/`prefix` opt in to content display) — and selecting one serves the
clipboard with the sensitive hint re-offered. Oversized secrets are dropped,
not stored. Restarting the daemon discards them by design.

Detection (hint or scan) is visible: `secrets.notify_command` runs via `sh -c`
with `CLIPDIRD_SECRET_REASON`, `CLIPDIRD_SECRET_SIZE` and
`CLIPDIRD_SECRET_OUTCOME` in the environment — never the secret content.

## OCR

`ui.ocr_command` (e.g. `tesseract stdin stdout`) receives image bytes on
stdin; its stdout is normalized (trimmed, joined, capped at 4 KiB) and stored
as `<timestamp>.ocr.txt` next to the image. The index picks sidecars up as
image previews. `maintenance ocr` backfills sidecars for existing images.

## Maintenance

Whole-store commands, offline (no daemon required), dry-run by default with
`--apply` to act. Mutating runs notify the daemon over IPC to reload its
index.

- `maintenance dedupe`: full-content hash pass, keeps the newest of each
  identical entry.
- `maintenance secret-scan [--json]`: scans every regular file in the
  directory regardless of filename format (so foreign stores, e.g. clipdir's,
  can be audited), with the same engine and allowlists. Parallel workers via
  `--jobs`.
- `maintenance hash-purge <hashfile> [--apply]`: purges entries whose whole
  payload or any whitespace-delimited token (plus OCR sidecar text) hashes to
  a listed SHA-256. Hash file: one hex hash (full or prefix) per line, `#`
  comments. Catches secrets the rule engine cannot know (e.g. passwords from
  a personal password hash list).
- `maintenance prune`: retention enforcement.
- `maintenance ocr`: OCR sidecar backfill, parallel via `--jobs`.

## IPC and CLI

The daemon listens on `$XDG_RUNTIME_DIR/clipdird.sock` (mode 0600; stale
sockets from dead daemons are detected and reclaimed). One JSON-lines request
per connection: `list`, `select`, `status`, `ping`, `reload`.

CLI commands: `run`, `list [--format plain|nul|json]`, `select <id>`, `rofi`,
`status`, `maintenance …`, `config`. `list --format plain|json` falls back to
an offline directory scan when no daemon is running; `nul` (rofi rows) and
`select` require the daemon. `watch`, `serve` and `store-stdin` are
development helpers.

Listings show timestamps as UTC ISO-8601 with millisecond precision
(`2026-12-13T00:17:56.000`); ids remain machine-facing (json, `info` field).
The offline fallback is streaming: entries print as soon as they are read
(line-buffered, safe under `head`), with one stat plus a 512-byte prefix read
per text entry; full content hashes are only computed in `json` mode.

## rofi integration

rofi script mode: `rofi -modi "clipboard:clipdird rofi" -show clipboard`. The
initial invocation prints rows with the entry id in the `info` field and
filter text in `meta`; the selection arrives as `$ROFI_INFO`. After a
successful select the script prints nothing, which is what makes rofi close
immediately (a failed select prints an error message into the still-open
dialog).

## Configuration

`$XDG_CONFIG_HOME/clipdird/config.toml`, precedence defaults < file < env
(`CLIPDIRD_*`) < CLI flags. `clipdird config` writes the documented default
template. Keys:

```toml
[store]
path = "~/.local/share/clipdird"
max_entry_bytes = 5242880
max_entries = 0                # maintenance prune target; 0 = unlimited
max_age_days = 0               # 0 = keep forever

[ram_cache]
keep_last_n = 64
max_total_bytes = 134217728

[dedupe]
keep_last_n = 1000

[secrets]
enabled = true
rules_path = ""                # custom gitleaks TOML; embedded snapshot otherwise
scan_max_bytes = 1048576       # regex window cap; keyword search covers all bytes
entropy_heuristic = true
min_text_len = 16
ring_capacity = 128
ring_max_entry_bytes = 262144
rofi_display = "hidden"        # hidden | full | prefix
rofi_prefix_chars = 8
allow_hashes = []              # content hashes excluded from detection
notify_command = ""

[ui]
preview_len = 100
ocr_command = ""               # e.g. "tesseract stdin stdout"

[daemon]
primary_selection = false
```

## Performance characteristics

- Watch latency measured at 60–92 µs from selection event to fully read text
  entry (~1.5 ms for a 11 KiB PNG) — no subprocesses anywhere.
- Select is a constant-time index lookup, a RAM-cache hit or one bounded file
  read, plus a Wayland round trip: low tens of milliseconds including rofi.
- Engine startup compiles the 222-rule gitleaks set once at daemon start; the
  capture path cost per entry is one Aho-Corasick pass plus a handful of
  regexes.
- Secret scanning and OCR backfill over large stores are parallel
  (`--jobs`, default: available parallelism; OCR is capped at cpus/4 —
  minimum 1 — since each worker spawns a heavy subprocess).

## License

MIT. Secret detection rules derive from gitleaks v8.30.1 (MIT, Copyright (c)
2019 Zachary Rice); its license text ships in `LICENSES/gitleaks-MIT.txt`, the
rule snapshot is fetched at build time pinned to the version and sha256.
