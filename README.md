# clipdird

A clipboard history manager for Wayland with secret detection. It watches the
clipboard natively via the data-control protocols, stores each entry as its
own file in a directory you can sync with Syncthing or rsync, and gives you
that history through rofi.

![rofi output](https://github.com/hashworks/clipdird/blob/master/.images/rofi.png?raw=true)

```sh
$ ls ~/.local/share/clipdird | tail -5
1797182452609694.png
1797182456145667.txt
1797182457193792.txt
1797182457981673.txt
1797182459373422.png
1797182479902219.ocr.txt
```

## Features

- Native Wayland clipboard watching and serving.
- One file per entry: `1797104206224700.png`, sync-friendly.
- Content hash deduplication against the last N entries.
- Newest entries held fully in RAM (byte-capped, LRU).
- rofi script-mode frontend: previews for text, size and type for binaries.
- Secret detection: gitleaks rules (pinned at build time), Shannon entropy
  heuristics, and the `x-kde-passwordManagerHint` app hint. Detected secrets
  stay in a bounded in-memory ring, selectable for the current session,
  masked in the UI, and re-offered as sensitive.
- Optional background OCR for images stored as a sidecar and shown in listings.
- Maintenance CLI: full dedupe, secret scan, pruning, OCR backfill.
- Single TOML config with sensible defaults.

## Installation

From a checkout:

```sh
git clone https://github.com/hashworks/clipdird
cd clipdird
cargo install --path .
```

With cargo directly:

```sh
cargo install clipdird
```

## Usage

Start the daemon as a systemd user unit — `~/.config/systemd/user/clipdird.service`:

```ini
[Unit]
Description=clipdird
BindsTo=graphical-session.target

[Service]
Restart=on-failure
Type=simple
ExecStart=%h/.cargo/bin/clipdird run

[Install]
WantedBy=graphical-session.target
```

```sh
systemctl --user enable --now clipdird
```

Pick from history with rofi (Hyprland example):

```lua
hl.bind("SUPER + C", hl.dsp.exec_cmd("rofi -modi 'clipboard:clipdird rofi' -show clipboard"))
```

From the shell:

```sh
clipdird list                     # newest first, human-readable
clipdird select <id>              # set the clipboard from an entry
clipdird status                   # index size, secrets, watcher state

clipdird maintenance dedupe       # whole-store dedupe (dry run; --apply to act)
clipdird maintenance secret-scan  # scan the whole store for secrets
clipdird maintenance prune        # enforce max_entries / max_age_days
clipdird maintenance ocr          # backfill OCR sidecars for images

clipdird config                   # write a default config.toml
```

Configuration lives in `$XDG_CONFIG_HOME/clipdird/config.toml`; all keys are
optional. The default store directory is `$XDG_DATA_HOME/clipdird`.

## Credits

Secret detection rules are generated from
[gitleaks](https://github.com/gitleaks/gitleaks) v8.30.1 (MIT, Copyright (c)
2019 Zachary Rice); the license text ships in `LICENSES/gitleaks-MIT.txt`, and
the rule snapshot is fetched at build time, pinned by version and sha256.
