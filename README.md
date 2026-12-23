<img src="https://raw.githubusercontent.com/openpak/.github/main/profile/brand/openpak-icon-512.png" width="72" height="72" alt="">

# OpenPak SD Tool

Standalone cross-platform PC utility for analyzing, preparing, and recovering console SD cards for OpenPak. Built in pure native Rust (`sd-core`, `sd-cli`, and `sd-gui` using `iced`) with zero WebView or Node runtime dependencies.

| | |
| --- | --- |
| Consoles | Nintendo Switch and Wii U (full parity), plus 3DS, Wii, and DS manifest profiles |
| Platforms | Windows (`x86_64` / `arm64`), macOS (`arm64` / `x86_64`), Linux (`x86_64` / `arm64`) |
| Downloads | [GitHub Releases](https://github.com/openpak/sd-tool/releases) (`vX.Y.Z` tags, with `SHA256SUMS.txt`) |
| Binaries | `openpak-sd-gui` (native desktop app) and `openpak-sd` (headless CLI) |
| Licence | AGPL-3.0-only, see [LICENSE](LICENSE) |

## What it does

- **Analyze SD (read-only):** Detects removable SD cards (or local backup folders), checks FAT32 vs. exFAT and macOS AppleDouble (`._*`) / FAT archive flags, and runs full parity checks for:
  - **Nintendo Switch** (parity with [OpenPak Switch Patcher's SD Inspector](https://github.com/openpak/switch-patcher/tree/main/inspector)): `atmosphere/package3`, `package3-openpak`, `hekate_ipl.ini` reconciliation against `boot.original`/`boot.managed`, `emuMMC/emummc.ini`, certificate overlays, Loader KIP overrides, `atmosphere/hosts/` rules and competing profiles, `exosphere.ini` PRODINFO blanking + fallback cert, and retired `openpak.nro`.
  - **Wii U** (parity with [OpenPak Wii U Patcher](https://github.com/openpak/wiiu-patcher)): EnvironmentLoader (`/wiiu/payload.rpx`), Aroma environment & core modules (`root.rpx`, `00_mocha.rpx`, `10_wums_loader.rpx`, `PluginBackend.wms`, `AromaBaseModule.wms`), default environment (`/wiiu/environments/default.cfg`), `OpenPak-Wii-U-Patcher.wuhb` digest, `Inkay-openpak.wms` / `Inkay-openpak.wps` ownership and `/wiiu/openpak/system/` backups, competing Inkay/Pretendo plugin detection, `inkay.json` `connect_to_network` flag, and cached `/wiiu/openpak/redirects.json`.
  - **3DS, Wii, and DS** manifest profiles.
- **Prepare / Update SD (file-level, transactional):** Downloads verified OpenPak release files (and optionally official upstream open-source Atmosphère + Hekate for Switch, or EnvironmentLoader + Aroma for Wii U, directly from upstream GitHub releases) checked by exact byte length and SHA-256 against [`manifests/sd-manifest.json`](manifests/sd-manifest.json). Shows a dry-run diff before writing, rejects zip-slip/symlinks/prefix escapes, backs up overwritten files to `/openpak-sd-backups/<timestamp>/` with a `receipt.json`, stages and verifies read-back hashes, and rolls back automatically on failure.
- **Offline PC Recovery:** Works 100% offline to roll back interrupted transactions, restore Switch `boot.original`/`boot.managed`, park conflicting Switch Loader KIPs or competing Wii U Inkay plugins without deleting them, enable Wii U `connect_to_network`, switch a Wii U SD card back to Nintendo offline (restoring `/wiiu/openpak/system` originals and `config.flag-was-off`), clean macOS `._*` files and archive bits, or revert a previous `openpak-sd` receipt while preserving any files edited afterwards.
- **Redacted Support Reports:** Copies or saves a clean diagnostic report (`.txt` or `.json`) stripped of local paths, host usernames, serial numbers, game lists, and saves.

## Safety boundaries

- Operates strictly at the mounted filesystem level: it **never** formats disks, modifies partition tables, or creates emuMMC partitions.
- Never bundles proprietary console firmware, keys, tickets, sigpatches, or third-party AIO packs.
- Never modifies files during read-only analysis and never overwrites `/switch/openpak/system/*.original` snapshots.

## Workspace layout

| Crate | Purpose |
| --- | --- |
| `crates/sd-core` | Pure Rust library: drive discovery, media/attribute health, Ed25519 manifest verification, console analyzers, transactional stager/journal, offline recovery, and redacted reports |
| `crates/sd-cli` | Headless `openpak-sd` CLI (`drives`, `scan`, `report`, `prepare`, `recover`, `fix-attributes`) |
| `crates/sd-gui` | Native Rust desktop GUI (`openpak-sd-gui`) built with `iced` and OpenPak's light/dark jade palette |
| `manifests/sd-manifest.json` | Canonical release asset and package hash manifest embedded for offline use |

## CLI usage

```sh
# List removable drives
openpak-sd drives

# Read-only SD card inspection
openpak-sd scan /path/to/sdcard

# Print or save a redacted support report
openpak-sd report /path/to/sdcard --out openpak-sd-report.txt

# Preview (dry-run) or apply OpenPak Switch or Wii U files
openpak-sd prepare /path/to/sdcard --console switch --dry-run
openpak-sd prepare /path/to/sdcard --console wiiu --include-upstream --dry-run

# List or apply offline PC recovery actions
openpak-sd recover /path/to/sdcard
openpak-sd recover /path/to/sdcard --apply 0

# Clean macOS ._* files and FAT archive bits
openpak-sd fix-attributes /path/to/sdcard
```

## Build and test

Requires Rust stable (`rustc` / `cargo`):

```sh
cargo test --workspace
cargo build --workspace --release
```

Binaries are written to `target/release/openpak-sd` and `target/release/openpak-sd-gui`.

## Docs

- Public setup & troubleshooting guides: [docs.openpak.org/players/setup/](https://docs.openpak.org/players/setup/)
- Repository inventory: [docs.openpak.org/contributors/repositories/](https://docs.openpak.org/contributors/repositories/)
- PRD: `openpak/prds` (`sd-card-tool-prd.md`, private)
