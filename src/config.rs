//! Configuration: defaults < config.toml ($XDG_CONFIG_HOME/clipdird/config.toml) < CLI flags.
//!
//! Defaults and documentation: DESIGN.md (Configuration), README.md.
//! invalid values fail loudly at load time.

use std::path::{Path, PathBuf};

use serde::Deserialize;

#[derive(Debug, Clone)]
pub struct Config {
    pub store: StoreConfig,
    pub ram_cache: RamCacheConfig,
    pub dedupe: DedupeConfig,
    pub ui: UiConfig,
    /// Placeholder for M3; parsed but unused yet.
    pub secrets: SecretsConfig,
    pub daemon: DaemonConfig,
}

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    /// Also capture/serve the primary selection (requires ext-data-control or
    /// wlr-data-control v2). Disabled by default.
    pub primary_selection: bool,
}

#[derive(Debug, Clone)]
pub struct StoreConfig {
    pub path: PathBuf,
    pub max_entry_bytes: u64,
    /// Maintenance prune target (M4); 0 = unlimited.
    pub max_entries: usize,
    pub max_age_days: u64,
}

#[derive(Debug, Clone)]
pub struct RamCacheConfig {
    /// Newest N entries held fully in RAM for instant select/serve.
    pub keep_last_n: usize,
    /// Hard cap on cached bytes; LRU eviction beyond this.
    pub max_total_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct DedupeConfig {
    /// Compare new entries against the hashes of the last N entries.
    pub keep_last_n: usize,
}

#[derive(Debug, Clone)]
pub struct UiConfig {
    /// Text preview length (bytes/chars) used in listings.
    pub preview_len: usize,
    /// OCR command for image entries; image bytes on stdin, text on stdout
    /// (e.g. "tesseract stdin stdout"). Empty = disabled.
    pub ocr_command: String,
}

#[derive(Debug, Clone)]
pub struct SecretsConfig {
    pub enabled: bool,
    /// Custom gitleaks TOML; embedded build-time-fetched snapshot otherwise.
    pub rules_path: String,
    pub scan_max_bytes: usize,
    pub entropy_heuristic: bool,
    pub min_text_len: usize,
    /// In-memory secret ring bounds (secrets never hit the disk).
    pub ring_capacity: usize,
    pub ring_max_entry_bytes: usize,
    /// How secrets appear in rofi/list output: "hidden" (default) |
    /// "full" | "prefix" (first rofi_prefix_chars chars + "…").
    pub rofi_display: String,
    pub rofi_prefix_chars: usize,
    /// Content hashes (hex prefixes) excluded from detection.
    pub allow_hashes: Vec<String>,
    pub notify_command: String,
}

#[derive(Debug, Default, Deserialize)]
struct FileConfig {
    store: Option<FileStore>,
    ram_cache: Option<FileRamCache>,
    dedupe: Option<FileDedupe>,
    ui: Option<FileUi>,
    secrets: Option<FileSecrets>,
    daemon: Option<FileDaemon>,
}

#[derive(Debug, Deserialize)]
struct FileDaemon {
    primary_selection: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct FileStore {
    path: Option<PathBuf>,
    max_entry_bytes: Option<u64>,
    max_entries: Option<usize>,
    max_age_days: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct FileRamCache {
    keep_last_n: Option<usize>,
    max_total_bytes: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct FileDedupe {
    keep_last_n: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct FileUi {
    preview_len: Option<usize>,
    ocr_command: Option<String>,
}

#[derive(Debug, Deserialize)]
struct FileSecrets {
    enabled: Option<bool>,
    rules_path: Option<String>,
    scan_max_bytes: Option<usize>,
    entropy_heuristic: Option<bool>,
    min_text_len: Option<usize>,
    ring_capacity: Option<usize>,
    ring_max_entry_bytes: Option<usize>,
    rofi_display: Option<String>,
    rofi_prefix_chars: Option<usize>,
    allow_hashes: Option<Vec<String>>,
    notify_command: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            store: StoreConfig {
                path: data_dir().join("clipdird"),
                max_entry_bytes: 5 * 1024 * 1024,
                max_entries: 0,
                max_age_days: 0,
            },
            ram_cache: RamCacheConfig {
                keep_last_n: 64,
                max_total_bytes: 128 * 1024 * 1024,
            },
            dedupe: DedupeConfig { keep_last_n: 1000 },
            ui: UiConfig {
                preview_len: 100,
                ocr_command: String::new(),
            },
            secrets: SecretsConfig {
                enabled: true,
                rules_path: String::new(),
                scan_max_bytes: 1024 * 1024,
                entropy_heuristic: true,
                min_text_len: 16,
                ring_capacity: 128,
                ring_max_entry_bytes: 256 * 1024,
                rofi_display: "hidden".into(),
                rofi_prefix_chars: 8,
                allow_hashes: Vec::new(),
                notify_command: String::new(),
            },
            daemon: DaemonConfig {
                primary_selection: false,
            },
        }
    }
}

/// $XDG_DATA_HOME or ~/.local/share
fn data_dir() -> PathBuf {
    if let Ok(x) = std::env::var("XDG_DATA_HOME")
        && !x.is_empty()
    {
        return PathBuf::from(x);
    }
    home_dir().join(".local/share")
}

fn home_dir() -> PathBuf {
    PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/".to_string()))
}

fn config_path() -> Option<PathBuf> {
    let base = match std::env::var("XDG_CONFIG_HOME") {
        Ok(x) if !x.is_empty() => PathBuf::from(x),
        _ => home_dir().join(".config"),
    };
    let p = base.join("clipdird/config.toml");
    p.exists().then_some(p)
}

impl Config {
    /// Load defaults + optional config file. Errors only on malformed files.
    pub fn load(config_override: Option<&Path>) -> anyhow::Result<Self> {
        let path = match config_override {
            Some(p) => Some(p.to_path_buf()),
            None => config_path(),
        };
        let mut cfg = Config::default();
        let Some(path) = path else {
            return Ok(cfg);
        };
        let raw = std::fs::read_to_string(&path)
            .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?;
        let fc: FileConfig =
            toml::from_str(&raw).map_err(|e| anyhow::anyhow!("parsing {}: {e}", path.display()))?;
        if let Some(s) = fc.store {
            if let Some(p) = s.path {
                cfg.store.path = expand_home(p);
            }
            set(&mut cfg.store.max_entry_bytes, s.max_entry_bytes);
            set(&mut cfg.store.max_entries, s.max_entries);
            set(&mut cfg.store.max_age_days, s.max_age_days);
        }
        if let Some(rc) = fc.ram_cache {
            set(&mut cfg.ram_cache.keep_last_n, rc.keep_last_n);
            set(&mut cfg.ram_cache.max_total_bytes, rc.max_total_bytes);
        }
        if let Some(d) = fc.dedupe {
            set(&mut cfg.dedupe.keep_last_n, d.keep_last_n);
        }
        if let Some(u) = fc.ui {
            set(&mut cfg.ui.preview_len, u.preview_len);
            set(&mut cfg.ui.ocr_command, u.ocr_command);
        }
        if !matches!(
            cfg.secrets.rofi_display.as_str(),
            "hidden" | "full" | "prefix"
        ) {
            anyhow::bail!(
                "secrets.rofi_display must be one of hidden|full|prefix, got {:?}",
                cfg.secrets.rofi_display
            );
        }
        if let Some(sec) = fc.secrets {
            set(&mut cfg.secrets.enabled, sec.enabled);
            set(&mut cfg.secrets.rules_path, sec.rules_path);
            set(&mut cfg.secrets.scan_max_bytes, sec.scan_max_bytes);
            set(&mut cfg.secrets.entropy_heuristic, sec.entropy_heuristic);
            set(&mut cfg.secrets.min_text_len, sec.min_text_len);
            set(&mut cfg.secrets.ring_capacity, sec.ring_capacity);
            set(
                &mut cfg.secrets.ring_max_entry_bytes,
                sec.ring_max_entry_bytes,
            );
            set(&mut cfg.secrets.rofi_display, sec.rofi_display);
            set(&mut cfg.secrets.rofi_prefix_chars, sec.rofi_prefix_chars);
            set(&mut cfg.secrets.allow_hashes, sec.allow_hashes);
            set(&mut cfg.secrets.notify_command, sec.notify_command);
        }
        if let Some(d) = fc.daemon {
            set(&mut cfg.daemon.primary_selection, d.primary_selection);
        }
        if cfg.dedupe.keep_last_n == 0 {
            anyhow::bail!("dedupe.keep_last_n must be > 0");
        }
        Ok(cfg)
    }
}

/// Default config.toml template: comments intact, values == `Config::default()`.
pub const CONFIG_TEMPLATE: &str = r#"# clipdird configuration
# All keys are optional; this file shows the defaults.

[store]
path = "~/.local/share/clipdird"   # the syncable folder; default $XDG_DATA_HOME/clipdird
                                   # entry names: 16-digit microsecond timestamps
max_entry_bytes = 5242880          # per-entry size limit (5 MiB)
max_entries = 0                    # maintenance prune target; 0 = unlimited
max_age_days = 0                   # 0 = keep forever

[ram_cache]
keep_last_n = 64                   # newest entries held fully in RAM for instant select
max_total_bytes = 134217728        # 128 MiB cap, LRU eviction

[dedupe]
keep_last_n = 1000                 # compare new entries against the last N hashes

[secrets]
enabled = true
rules_path = ""                    # custom gitleaks.toml; embedded snapshot otherwise
scan_max_bytes = 1048576           # regex window cap; keyword search always covers all
entropy_heuristic = true           # generic high-entropy token detector
min_text_len = 16
ring_capacity = 128                # in-memory secret ring bounds (secrets never hit disk)
ring_max_entry_bytes = 262144
rofi_display = "hidden"            # hidden | full | prefix (+ rofi_prefix_chars)
rofi_prefix_chars = 8
allow_hashes = []                  # content hashes excluded from detection
notify_command = ""                # e.g. "notify-send clipdird 'Secret detected.'"

[ui]
preview_len = 100
ocr_command = ""                   # e.g. "tesseract stdin stdout"; background OCR at
                                   # capture; stored as <timestamp>.ocr.txt sidecar;
                                   # `maintenance ocr` backfills for existing images

[daemon]
primary_selection = false          # also capture/serve PRIMARY (needs ext-data-control
                                   # or wlr-data-control v2); disabled by default
"#;

/// Write the default config template to `path` (parent dirs created).
/// `force` overwrites an existing file.
pub fn write_default(path: &Path, force: bool) -> anyhow::Result<()> {
    if path.exists() && !force {
        anyhow::bail!(
            "{} already exists (use --force to overwrite)",
            path.display()
        );
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| anyhow::anyhow!("creating {}: {e}", parent.display()))?;
    }
    std::fs::write(path, CONFIG_TEMPLATE)
        .map_err(|e| anyhow::anyhow!("writing {}: {e}", path.display()))
}

pub fn default_config_path() -> PathBuf {
    let base = match std::env::var("XDG_CONFIG_HOME") {
        Ok(x) if !x.is_empty() => PathBuf::from(x),
        _ => home_dir().join(".config"),
    };
    base.join("clipdird/config.toml")
}

fn set<T>(dst: &mut T, src: Option<T>) {
    if let Some(v) = src {
        *dst = v;
    }
}

fn expand_home(p: PathBuf) -> PathBuf {
    if let Some(rest) = p.to_str().and_then(|s| s.strip_prefix("~/")) {
        return home_dir().join(rest);
    }
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults() {
        let c = Config::default();
        assert_eq!(c.dedupe.keep_last_n, 1000);
        assert_eq!(c.ram_cache.keep_last_n, 64);
        assert_eq!(c.store.max_entry_bytes, 5 * 1024 * 1024);
        assert!(c.store.path.ends_with("clipdird"));
    }

    #[test]
    fn parse_minimal() {
        let c = Config::from_str_for_test("dedupe.keep_last_n = 5\n").unwrap();
        assert_eq!(c.dedupe.keep_last_n, 5);
        // untouched defaults stay
        assert_eq!(c.ram_cache.keep_last_n, 64);
    }

    #[test]
    fn rejects_bad() {
        assert!(Config::from_str_for_test("dedupe.keep_last_n = 0\n").is_err());
        assert!(Config::from_str_for_test("store = 3\n").is_err());
    }

    #[test]
    fn template_matches_defaults() {
        let fc: FileConfig = toml::from_str(CONFIG_TEMPLATE).unwrap();
        let s = fc.store.unwrap();
        assert_eq!(
            s.path.as_deref(),
            Some(std::path::Path::new("~/.local/share/clipdird"))
        );
        assert_eq!(s.max_entry_bytes, Some(5 * 1024 * 1024));
        let rc = fc.ram_cache.unwrap();
        assert_eq!(rc.keep_last_n, Some(64));
        assert_eq!(rc.max_total_bytes, Some(128 * 1024 * 1024));
        assert_eq!(fc.dedupe.unwrap().keep_last_n, Some(1000));
        let sec = fc.secrets.unwrap();
        assert_eq!(sec.enabled, Some(true));
        assert_eq!(sec.rofi_display.as_deref(), Some("hidden"));
        assert_eq!(sec.rofi_prefix_chars, Some(8));
        assert_eq!(sec.ring_capacity, Some(128));
        assert_eq!(fc.ui.unwrap().preview_len, Some(100));
        assert_eq!(fc.daemon.unwrap().primary_selection, Some(false));
    }

    #[test]
    fn write_default_refuses_existing() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("config.toml");
        write_default(&p, false).unwrap();
        assert!(p.exists());
        assert!(write_default(&p, false).is_err());
        assert!(write_default(&p, true).is_ok());
    }

    #[test]
    fn expands_home() {
        let c = Config::from_str_for_test("[store]\npath = \"~/clip\"\n").unwrap();
        assert!(c.store.path.starts_with(home_dir()));
        assert!(c.store.path.ends_with("clip"));
    }

    impl Config {
        fn from_str_for_test(toml_str: &str) -> anyhow::Result<Self> {
            let fc: FileConfig = toml::from_str(toml_str)?;
            let mut cfg = Config::default();
            if let Some(d) = fc.dedupe {
                set(&mut cfg.dedupe.keep_last_n, d.keep_last_n);
            }
            if let Some(s) = fc.store
                && let Some(p) = s.path
            {
                cfg.store.path = expand_home(p);
            }
            if cfg.dedupe.keep_last_n == 0 {
                anyhow::bail!("dedupe.keep_last_n must be > 0");
            }
            Ok(cfg)
        }
    }
}
