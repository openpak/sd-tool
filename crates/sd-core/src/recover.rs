use std::fs;
use std::path::Path;

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::analyze::{
    find_foreign_wiiu_inkay, find_loader_override_kip, read_wiiu_inkay_connect_flag,
};
use crate::drives::{clean_attributes, scan_attributes};
use crate::error::{Result, SdError};
use crate::stage::{
    BACKUP_ROOT_DIR, JOURNAL_FILE, JournalState, StageReceipt, checked_path, restore_entries,
    rollback_journal, write_bytes_durable,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum RecoveryAction {
    RollbackInterruptedJournal,
    RemoveOpenPakHekateEntry,
    RestoreHekateOriginal,
    RestoreHekateManaged,
    ParkConflictingLoaderKip { filename: String },
    ParkForeignWiiUInkay { rel_path: String },
    EnableWiiUInkayFlag,
    RestoreWiiUNintendo,
    FixMacOsAttributes,
    RevertReceipt { receipt_id: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryOption {
    pub action: RecoveryAction,
    pub title: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryResult {
    pub summary: String,
    pub backup_path: Option<String>,
}

/// Inspect the SD card offline and list safe recovery actions available right now.
pub fn list_recovery_options(root: &Path) -> Vec<RecoveryOption> {
    let mut options = Vec::new();

    if root.join(JOURNAL_FILE).is_file() {
        options.push(RecoveryOption {
            action: RecoveryAction::RollbackInterruptedJournal,
            title: "Roll back interrupted SD write".into(),
            description:
                "Restore files from the interrupted OpenPak SD Tool journal and clean temp files."
                    .into(),
        });
        return options;
    }

    if has_openpak_hekate_block(root)
        || root
            .join("switch/openpak/system/autoboot.original")
            .is_file()
    {
        options.push(RecoveryOption {
            action: RecoveryAction::RemoveOpenPakHekateEntry,
            title: "Remove OpenPak entry from hekate_ipl.ini".into(),
            description: "Back up hekate_ipl.ini, remove only OpenPak's appended block, and restore any saved Auto Boot setting without touching your other entries.".into(),
        });
    }

    if root.join("switch/openpak/system/boot.original").is_file() {
        options.push(RecoveryOption {
            action: RecoveryAction::RestoreHekateOriginal,
            title: "Restore original hekate_ipl.ini".into(),
            description: "Back up the current hekate_ipl.ini and restore /switch/openpak/system/boot.original."
                .into(),
        });
    }

    if root.join("switch/openpak/system/boot.managed").is_file() {
        options.push(RecoveryOption {
            action: RecoveryAction::RestoreHekateManaged,
            title: "Restore OpenPak managed hekate_ipl.ini".into(),
            description: "Back up the current hekate_ipl.ini and restore /switch/openpak/system/boot.managed."
                .into(),
        });
    }

    if let Some((filename, _)) = find_loader_override_kip(&root.join("atmosphere/kips")) {
        options.push(RecoveryOption {
            action: RecoveryAction::ParkConflictingLoaderKip {
                filename: filename.clone(),
            },
            title: format!("Park conflicting Loader KIP ({filename})"),
            description: format!(
                "Move /atmosphere/kips/{filename} safely into /openpak-sd-backups/ without deleting it."
            ),
        });
    }

    // Wii U offline recovery actions
    for rel_path in find_foreign_wiiu_inkay(root) {
        let name = rel_path.rsplit('/').next().unwrap_or(&rel_path).to_string();
        options.push(RecoveryOption {
            action: RecoveryAction::ParkForeignWiiUInkay {
                rel_path: rel_path.clone(),
            },
            title: format!("Park competing Wii U Inkay file ({name})"),
            description: format!(
                "Move /{rel_path} safely into /openpak-sd-backups/ so it does not conflict with OpenPak."
            ),
        });
    }

    let wiiu_mod = root.join("wiiu/environments/aroma/modules/Inkay-openpak.wms");
    let wiiu_plug = root.join("wiiu/environments/aroma/plugins/Inkay-openpak.wps");
    if (wiiu_mod.is_file() || wiiu_plug.is_file())
        && read_wiiu_inkay_connect_flag(root) == Some(false)
    {
        options.push(RecoveryOption {
            action: RecoveryAction::EnableWiiUInkayFlag,
            title: "Enable Wii U Inkay connect_to_network".into(),
            description: "Back up inkay.json and set connect_to_network to true so OpenPak activates at boot."
                .into(),
        });
    }

    if wiiu_mod.is_file()
        || wiiu_plug.is_file()
        || root.join("wiiu/openpak/system/module.original").is_file()
        || root.join("wiiu/openpak/system/plugin.original").is_file()
    {
        options.push(RecoveryOption {
            action: RecoveryAction::RestoreWiiUNintendo,
            title: "Switch Wii U back to Nintendo (offline)".into(),
            description: "Restore /wiiu/openpak/system originals or park OpenPak Aroma files into /openpak-sd-backups/."
                .into(),
        });
    }

    let attrs = scan_attributes(root);
    if !attrs.apple_double_files.is_empty() || !attrs.archive_bit_paths.is_empty() {
        options.push(RecoveryOption {
            action: RecoveryAction::FixMacOsAttributes,
            title: "Clean macOS ._ files & archive bits".into(),
            description: format!(
                "Remove {} AppleDouble file(s) and clear {} archive bit(s).",
                attrs.apple_double_files.len(),
                attrs.archive_bit_paths.len()
            ),
        });
    }

    for receipt in list_committed_receipts(root) {
        options.push(RecoveryOption {
            action: RecoveryAction::RevertReceipt {
                receipt_id: receipt.receipt_id.clone(),
            },
            title: format!("Revert OpenPak SD Tool backup ({})", receipt.receipt_id),
            description: format!(
                "Restore {} file(s) from {} staging receipt (skips files modified afterwards).",
                receipt.entries.len(),
                receipt.console.display_name()
            ),
        });
    }

    options
}

pub fn list_committed_receipts(root: &Path) -> Vec<StageReceipt> {
    let backups = root.join(BACKUP_ROOT_DIR);
    let Ok(entries) = fs::read_dir(&backups) else {
        return Vec::new();
    };
    let mut receipts = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path().join("receipt.json");
        if let Ok(bytes) = fs::read(&path)
            && let Ok(r) = serde_json::from_slice::<StageReceipt>(&bytes)
            && r.state == JournalState::Committed
        {
            receipts.push(r);
        }
    }
    receipts.sort_by_key(|a| std::cmp::Reverse(a.created_at));
    receipts
}

/// Execute a single offline recovery action safely (backing up overwritten files first).
pub fn run_recovery(root: &Path, action: &RecoveryAction) -> Result<RecoveryResult> {
    match action {
        RecoveryAction::RollbackInterruptedJournal => {
            let journal_path = checked_path(root, JOURNAL_FILE)?;
            let bytes = fs::read(&journal_path)
                .map_err(|e| SdError::io(journal_path.display().to_string(), e))?;
            let mut receipt: StageReceipt = serde_json::from_slice(&bytes)
                .map_err(|e| SdError::Recovery(format!("corrupt journal: {e}")))?;
            rollback_journal(root, &mut receipt)?;
            Ok(RecoveryResult {
                summary: format!(
                    "Rolled back interrupted transaction {} safely.",
                    receipt.receipt_id
                ),
                backup_path: None,
            })
        }

        RecoveryAction::RemoveOpenPakHekateEntry => remove_openpak_hekate_entry(root),

        RecoveryAction::RestoreHekateOriginal => {
            restore_hekate_snapshot(root, "switch/openpak/system/boot.original", "boot.original")
        }

        RecoveryAction::RestoreHekateManaged => {
            restore_hekate_snapshot(root, "switch/openpak/system/boot.managed", "boot.managed")
        }

        RecoveryAction::ParkConflictingLoaderKip { filename } => {
            if filename.contains('/') || filename.contains('\\') || filename.contains("..") {
                return Err(SdError::UnsafePath(filename.clone()));
            }
            let src = root.join("atmosphere/kips").join(filename);
            if !src.is_file() {
                return Err(SdError::Recovery(format!(
                    "/atmosphere/kips/{filename} does not exist"
                )));
            }
            let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
            let backup_rel = format!("{BACKUP_ROOT_DIR}/recovery-{ts}/parked-kips/{filename}");
            let dest = root.join(&backup_rel);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| SdError::io(parent.display().to_string(), e))?;
            }
            fs::rename(&src, &dest).map_err(|e| SdError::io(dest.display().to_string(), e))?;
            Ok(RecoveryResult {
                summary: format!("Parked /atmosphere/kips/{filename} safely."),
                backup_path: Some(format!("/{backup_rel}")),
            })
        }

        RecoveryAction::ParkForeignWiiUInkay { rel_path } => {
            park_foreign_wiiu_inkay(root, rel_path)
        }

        RecoveryAction::EnableWiiUInkayFlag => enable_wiiu_inkay_flag(root),

        RecoveryAction::RestoreWiiUNintendo => restore_wiiu_nintendo(root),

        RecoveryAction::FixMacOsAttributes => {
            let (removed, cleared) = clean_attributes(root)?;
            Ok(RecoveryResult {
                summary: format!(
                    "Removed {removed} AppleDouble/Finder file(s) and cleared {cleared} archive bit(s)."
                ),
                backup_path: None,
            })
        }

        RecoveryAction::RevertReceipt { receipt_id } => revert_committed_receipt(root, receipt_id),
    }
}

fn has_openpak_hekate_block(root: &Path) -> bool {
    let Ok(bytes) = fs::read(root.join("bootloader/hekate_ipl.ini")) else {
        return false;
    };
    let text = String::from_utf8_lossy(&bytes);
    text.lines()
        .any(|l| l.trim_end_matches('\r') == "# OpenPak start")
}

fn remove_openpak_hekate_entry(root: &Path) -> Result<RecoveryResult> {
    let live = root.join("bootloader/hekate_ipl.ini");
    let ab_path = root.join("switch/openpak/system/autoboot.original");
    let mut backup_rel_out = None;

    if live.is_file() {
        let current = fs::read(&live).map_err(|e| SdError::io(live.display().to_string(), e))?;
        let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
        let backup_rel =
            format!("{BACKUP_ROOT_DIR}/recovery-{ts}/hekate_ipl.ini.before-openpak-remove");
        write_bytes_durable(&root.join(&backup_rel), &current)?;
        backup_rel_out = Some(format!("/{backup_rel}"));

        let text = String::from_utf8_lossy(&current);
        let eol = if text.contains("\r\n") { "\r\n" } else { "\n" };
        let mut kept: Vec<String> = Vec::new();
        let mut in_block = false;
        for raw in text.split_inclusive('\n') {
            let trimmed = raw.trim_end_matches(['\r', '\n']);
            if !in_block && trimmed == "# OpenPak start" {
                in_block = true;
                if kept
                    .last()
                    .is_some_and(|prev| prev.trim_end_matches(['\r', '\n']).is_empty())
                {
                    kept.pop();
                }
                continue;
            }
            if in_block {
                if trimmed == "# OpenPak end" {
                    in_block = false;
                }
                continue;
            }
            kept.push(raw.to_string());
        }

        let mut out = kept.concat();
        if ab_path.is_file() {
            if let Ok(ab_txt) = fs::read_to_string(&ab_path) {
                let mut parts = ab_txt.split_whitespace();
                let orig_ab: i32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
                let orig_abl: i32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
                let mut rebuilt = String::with_capacity(out.len() + 64);
                let mut in_cfg = false;
                for raw in out.split_inclusive('\n') {
                    let trimmed = raw.trim_end_matches(['\r', '\n']);
                    let line_eol = if raw.ends_with('\n') { eol } else { "" };
                    if trimmed.starts_with('[') {
                        in_cfg = trimmed.eq_ignore_ascii_case("[config]");
                        rebuilt.push_str(raw);
                        continue;
                    }
                    if in_cfg && let Some((k, _)) = trimmed.split_once('=') {
                        let kt = k.trim();
                        if kt.eq_ignore_ascii_case("autoboot") {
                            rebuilt.push_str(&format!("autoboot={orig_ab}{line_eol}"));
                            continue;
                        }
                        if kt.eq_ignore_ascii_case("autoboot_list") {
                            rebuilt.push_str(&format!("autoboot_list={orig_abl}{line_eol}"));
                            continue;
                        }
                    }
                    rebuilt.push_str(raw);
                }
                out = rebuilt;
            }
            let _ = fs::remove_file(&ab_path);
        }
        write_bytes_durable(&live, out.as_bytes())?;
    }

    Ok(RecoveryResult {
        summary:
            "Removed OpenPak's block from /bootloader/hekate_ipl.ini and restored saved Auto Boot."
                .into(),
        backup_path: backup_rel_out,
    })
}

fn restore_hekate_snapshot(root: &Path, src_rel: &str, label: &str) -> Result<RecoveryResult> {
    let src = root.join(src_rel);
    let data = fs::read(&src).map_err(|e| SdError::io(src.display().to_string(), e))?;
    let live = root.join("bootloader/hekate_ipl.ini");

    let mut backup_rel_out = None;
    if live.is_file() {
        let current = fs::read(&live).map_err(|e| SdError::io(live.display().to_string(), e))?;
        let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
        let backup_rel = format!("{BACKUP_ROOT_DIR}/recovery-{ts}/hekate_ipl.ini.before-restore");
        write_bytes_durable(&root.join(&backup_rel), &current)?;
        backup_rel_out = Some(format!("/{backup_rel}"));
    }

    write_bytes_durable(&live, &data)?;
    Ok(RecoveryResult {
        summary: format!("Restored /bootloader/hekate_ipl.ini from {label}."),
        backup_path: backup_rel_out,
    })
}

fn revert_committed_receipt(root: &Path, receipt_id: &str) -> Result<RecoveryResult> {
    if receipt_id.contains('/') || receipt_id.contains('\\') || receipt_id.contains("..") {
        return Err(SdError::UnsafePath(receipt_id.into()));
    }
    let receipt_path = root
        .join(BACKUP_ROOT_DIR)
        .join(receipt_id)
        .join("receipt.json");
    let bytes =
        fs::read(&receipt_path).map_err(|e| SdError::io(receipt_path.display().to_string(), e))?;
    let receipt: StageReceipt = serde_json::from_slice(&bytes)
        .map_err(|e| SdError::Recovery(format!("invalid receipt: {e}")))?;

    if receipt.receipt_id != receipt_id || receipt.state != JournalState::Committed {
        return Err(SdError::Recovery("Receipt ID or state mismatch".into()));
    }
    let (restored, skipped_modified) = restore_entries(root, &receipt, false)?;

    Ok(RecoveryResult {
        summary: format!(
            "Reverted {restored} file(s) from receipt {receipt_id} ({skipped_modified} user-modified file(s) kept untouched)."
        ),
        backup_path: Some(format!("/{BACKUP_ROOT_DIR}/{receipt_id}")),
    })
}

fn park_foreign_wiiu_inkay(root: &Path, rel_path: &str) -> Result<RecoveryResult> {
    let norm = rel_path.trim_start_matches('/').replace('\\', "/");
    if norm.contains("..")
        || (!norm.starts_with("wiiu/environments/aroma/modules/")
            && !norm.starts_with("wiiu/environments/aroma/plugins/"))
    {
        return Err(SdError::UnsafePath(rel_path.into()));
    }
    let src = root.join(&norm);
    if !src.is_file() {
        return Err(SdError::Recovery(format!("/{norm} does not exist")));
    }
    let name = norm.rsplit('/').next().unwrap_or("inkay");
    let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
    let backup_rel = format!("{BACKUP_ROOT_DIR}/recovery-{ts}/parked-wiiu/{name}");
    let dest = root.join(&backup_rel);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| SdError::io(parent.display().to_string(), e))?;
    }
    fs::rename(&src, &dest).map_err(|e| SdError::io(dest.display().to_string(), e))?;
    Ok(RecoveryResult {
        summary: format!("Parked competing Wii U file /{norm} safely."),
        backup_path: Some(format!("/{backup_rel}")),
    })
}

fn set_wiiu_inkay_flag(root: &Path, value: bool) -> Result<Option<String>> {
    let cfg_path = root.join("wiiu/environments/aroma/plugins/config/inkay.json");
    if !cfg_path.is_file() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&cfg_path)
        .map_err(|e| SdError::io(cfg_path.display().to_string(), e))?;
    let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
    let backup_rel = format!("{BACKUP_ROOT_DIR}/recovery-{ts}/inkay.json.bak");
    write_bytes_durable(&root.join(&backup_rel), raw.as_bytes())?;

    let updated = if let Ok(mut json) = serde_json::from_str::<serde_json::Value>(&raw) {
        let mut changed = false;
        if let Some(obj) = json.as_object_mut()
            && obj.contains_key("connect_to_network")
        {
            obj.insert("connect_to_network".into(), serde_json::Value::Bool(value));
            changed = true;
        }
        if let Some(storage) = json.get_mut("storageitems").and_then(|s| s.as_object_mut())
            && storage.contains_key("connect_to_network")
        {
            storage.insert("connect_to_network".into(), serde_json::Value::Bool(value));
            changed = true;
        }
        if changed {
            serde_json::to_string_pretty(&json)
                .map_err(|e| SdError::Recovery(format!("failed to format inkay.json: {e}")))?
        } else {
            raw
        }
    } else {
        raw
    };

    write_bytes_durable(&cfg_path, updated.as_bytes())?;
    Ok(Some(format!("/{backup_rel}")))
}

fn enable_wiiu_inkay_flag(root: &Path) -> Result<RecoveryResult> {
    let backup = set_wiiu_inkay_flag(root, true)?;
    Ok(RecoveryResult {
        summary:
            "Enabled connect_to_network in /wiiu/environments/aroma/plugins/config/inkay.json."
                .into(),
        backup_path: backup,
    })
}

fn restore_wiiu_nintendo(root: &Path) -> Result<RecoveryResult> {
    let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
    let backup_dir_rel = format!("{BACKUP_ROOT_DIR}/recovery-{ts}/wiiu-nintendo");
    let items = [
        (
            "module",
            "wiiu/environments/aroma/modules/Inkay-openpak.wms",
        ),
        (
            "plugin",
            "wiiu/environments/aroma/plugins/Inkay-openpak.wps",
        ),
    ];

    let mut restored = 0usize;
    let mut parked = 0usize;

    for (key, rel_path) in items {
        let live = root.join(rel_path);
        let state_dir = root.join("wiiu/openpak/system");
        let original = state_dir.join(format!("{key}.original"));
        let absent = state_dir.join(format!("{key}.absent"));
        let previous = state_dir.join(format!("{key}.previous"));

        // Always keep a copy of the active file before modifying/removing it.
        if live.is_file() {
            let bytes = fs::read(&live).map_err(|e| SdError::io(live.display().to_string(), e))?;
            let fname = rel_path.rsplit('/').next().unwrap_or(key);
            write_bytes_durable(&root.join(&backup_dir_rel).join(fname), &bytes)?;
        }

        if original.is_file() {
            let orig_bytes =
                fs::read(&original).map_err(|e| SdError::io(original.display().to_string(), e))?;
            write_bytes_durable(&live, &orig_bytes)?;
            let _ = fs::remove_file(&original);
            let _ = fs::remove_file(&absent);
            let _ = fs::remove_file(&previous);
            restored += 1;
        } else if absent.exists() || live.is_file() {
            if live.is_file() {
                fs::remove_file(&live).map_err(|e| SdError::io(live.display().to_string(), e))?;
                parked += 1;
            }
            let _ = fs::remove_file(&absent);
            let _ = fs::remove_file(&previous);
        }
    }

    // Restore connect_to_network = false if wiiu-patcher recorded config.flag-was-off.
    let flag_marker = root.join("wiiu/openpak/system/config.flag-was-off");
    if flag_marker.is_file() {
        let _ = set_wiiu_inkay_flag(root, false)?;
        let _ = fs::remove_file(&flag_marker);
    }

    Ok(RecoveryResult {
        summary: format!(
            "Restored Wii U SD card to Nintendo ({restored} original(s) restored, {parked} OpenPak file(s) backed up and removed)."
        ),
        backup_path: Some(format!("/{backup_dir_rel}")),
    })
}
