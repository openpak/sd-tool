<img src="https://raw.githubusercontent.com/openpak/.github/main/profile/brand/openpak-icon-512.png" width="72" height="72" alt="">

# OpenPak SD Tool

Standalone cross-platform PC utility for analyzing, preparing, and recovering console SD cards for OpenPak. Built in pure native Rust (`sd-core`, `sd-cli`, and `sd-gui` using `iced`) with zero WebView or Node runtime dependencies.

| | |
| --- | --- |
| Consoles | Nintendo Switch and Wii U, plus 3DS, Wii, and DS preview profiles |
| Platforms | Windows (`x86_64` / `arm64`), macOS (`arm64` / `x86_64`), Linux (`x86_64` / `arm64`) |
| Downloads | [GitHub Releases](https://github.com/openpak/sd-tool/releases) (`vX.Y.Z` tags, with `SHA256SUMS.txt`) |
| Binaries | `openpak-sd-gui` (native desktop app) and `openpak-sd` (headless CLI) |
| Licence | AGPL-3.0-only, see [LICENSE](LICENSE) |

## What it does

- **Analyze SD (read-only):** Detects removable SD cards (or local backup folders), checks FAT32 vs. exFAT and macOS AppleDouble (`._*`) / FAT archive flags, and runs full parity checks for:
  - **Nintendo Switch** (parity with [OpenPak Switch Patcher's SD Inspector](https://github.com/openpak/switch-patcher/tree/main/inspector)): `atmosphere/package3`, `package3-openpak`, `bootloader/hekate_ipl.ini` and `bootloader/ini/openpak.ini` (non-blocking — custom Launch menus and More configs-only setups are valid), `emuMMC/emummc.ini`, certificate overlays, Loader KIP overrides, `atmosphere/hosts/` rules and competing profiles, `exosphere.ini` PRODINFO blanking + fallback cert, and retired `openpak.nro`.
  - **Wii U** (parity with [OpenPak Wii U Patcher](https://github.com/openpak/wiiu-patcher)): EnvironmentLoader (`/wiiu/payload.rpx`), Aroma environment & core modules (`root.rpx`, `00_mocha.rpx`, `10_wums_loader.rpx`, `PluginBackend.wms`, `AromaBaseModule.wms`), default environment (`/wiiu/environments/default.cfg`), `OpenPak-Wii-U-Patcher.wuhb` digest, `Inkay-openpak.wms` / `Inkay-openpak.wps` ownership and `/wiiu/openpak/system/` backups, competing Inkay/Pretendo plugin detection, `inkay.json` `connect_to_network` flag, and cached `/wiiu/openpak/redirects.json`.
  - **Nintendo 3DS (preview)** checks Luma3DS boot and settings, verifies CIA and 3DSX files under the staged or original Nimbus names, and compares active patches with managed and previous copies in `/3ds/openpak/system/`. Prepare includes the CIA by default. Add `--component openpak-3ds-3dsx` for Homebrew Launcher.
  - **Wii (preview)** verifies the program, metadata and icon for both Homebrew Channel apps. It checks the sizes of network backups without reading network credentials.
  - **Nintendo DS (preview)** verifies the patcher, recognizes common flashcart menus and TWiLight Menu++, and checks game backup sets directly in the root, `/roms/nds`, `/nds` and `/games` without reading games or reporting their names. Select `--console ds` explicitly on shared 3DS cards.

  For these three profiles, use the console patcher to undo console changes. PC recovery reverts SD Tool receipts. Hardware testing is pending.
- **Prepare / Update SD (file-level, transactional):** Automatically fetches and verifies the latest Ed25519-signed release catalog from OpenPak's rolling `manifest` release (with anti-rollback protection and local verified caching, falling back to the embedded catalog offline), then downloads verified OpenPak release files (and optionally official upstream open-source Atmosphère + Hekate for Switch, or EnvironmentLoader + Aroma for Wii U, directly from upstream GitHub releases) checked by exact byte length and SHA-256. Preserves custom `/hbmenu.nro` launchers (such as Sphaira) untouched when staging official Atmosphère, shows a dry-run diff before writing, rejects zip-slip/symlinks/prefix escapes, backs up overwritten files to `/openpak-sd-backups/<timestamp>/` with a `receipt.json`, stages and verifies read-back hashes, and retains an interrupted journal for offline recovery if rollback cannot complete.
- **Offline PC Recovery:** Works 100% offline to roll back interrupted transactions, cleanly remove OpenPak's appended block from `hekate_ipl.ini` (restoring any saved Auto Boot setting without touching other entries), restore legacy Switch `boot.original`/`boot.managed`, park conflicting Switch Loader KIPs or competing Wii U Inkay plugins without deleting them, enable Wii U `connect_to_network`, switch a Wii U SD card back to Nintendo offline (restoring `/wiiu/openpak/system` originals and `config.flag-was-off`), clean macOS `._*` files and archive bits, or revert a previous `openpak-sd` receipt while preserving any files edited afterwards.
- **Redacted Support Reports:** Copies or saves a clean diagnostic report (`.txt` or `.json`) stripped of local paths, host usernames, serial numbers, game lists, and saves.

## Version 1.2

Download the [latest stable release](https://github.com/openpak/sd-tool/releases/latest) and follow the [player guide](https://docs.openpak.org/players/setup/sd-tool/). The desktop binaries are unsigned. File preparation and migration have been tested using simulated card folders. Physical console verification remains pending. Keep a separate copy of the original card.

## Desktop interface

<p><img src="docs/sd-light.png" alt="OpenPak SD Tool light theme" width="38%"> <img src="docs/sd-dark.png" alt="OpenPak SD Tool dark theme" width="38%"></p>

OpenPak's wordmarks and rounded M PLUS fonts are embedded locally. See [OFL.txt](crates/sd-gui/assets/OFL.txt) for the font license. Windows embeds the launcher icon in the GUI executable. The macOS application bundle includes an ICNS icon. On Linux, place the executable on your PATH, the included desktop entry in `~/.local/share/applications/` and the matching PNG in `~/.local/share/icons/hicolor/512x512/apps/`.

## Guided setup and migration

The native GUI follows the system theme at startup, refreshes removable drives every four seconds and accepts dropped folders. Select the card before choosing a console. Scan and Recover stay 100% offline using the embedded or locally cached Ed25519-verified catalog. Clicking **Check for Latest** or **Preview Changes (Dry Run)** fetches and verifies the latest signed catalog online (falling back to the local catalog when offline), while keeping upstream CFW packages pinned to tested compatible builds. A missing or unrecognized layout requires explicit console selection.

The Backups screen copies mounted files and empty directories to a new private folder with a SHA-256 index. Restore checks the entire index before writing to an empty destination. An interruption can leave partial files. Use a fresh empty destination to retry. Keep the original until the replacement boots. This is a file copy only. Hidden partitions, permissions, timestamps and archive flags are outside the snapshot format. Links are rejected. Only restore trusted personal backups. The index detects corruption and does not authenticate its author.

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
| `manifests/sd-manifest.json` | Canonical release asset and package hash manifest embedded for offline use (also published signed to the rolling `manifest` release by `.github/workflows/update-manifest.yml`) |
| `scripts/update-manifest.py` | Refreshes OpenPak patcher release hashes and signs `sd-manifest.json` with Ed25519 |

## CLI usage

```sh
# List removable drives
openpak-sd drives

# Read-only SD card inspection
openpak-sd scan /path/to/sdcard

# Print or save a redacted support report
openpak-sd report /path/to/sdcard --out openpak-sd-report.txt

# Preview (dry-run) or apply OpenPak Switch or Wii U files (auto-refreshes signed catalog online)
openpak-sd prepare /path/to/sdcard --console switch --dry-run
openpak-sd prepare /path/to/sdcard --console wiiu --include-upstream --dry-run
openpak-sd --refresh-manifest scan /path/to/sdcard
openpak-sd --no-refresh prepare /path/to/sdcard --console switch --dry-run

# Choose optional components individually, or use pre-downloaded artifact IDs as filenames
openpak-sd prepare /path/to/sdcard --console 3ds --component openpak-3ds-3dsx --dry-run
openpak-sd prepare /path/to/sdcard --console wiiu --offline-dir /path/to/downloads --dry-run

# Copy to a separate existing computer folder, then restore to an empty card
openpak-sd backup /path/to/sdcard /path/to/backups
openpak-sd restore /path/to/backups/OpenPak-SD-EXAMPLE /path/to/empty-card

# Custom manifests require a detached Ed25519 signature and an independently trusted
# raw 32-byte public key. Signatures can be raw 64-byte files or hex.
openpak-sd --manifest catalog.json --signature catalog.sig --trusted-key issuer.pub scan /path/to/sdcard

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
