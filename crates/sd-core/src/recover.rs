use std::fs;
use std::path::Path;

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::analyze::{find_loader_override_kip, sha256_hex};
use crate::drives::{clean_attributes, scan_attributes};
use crate::error::{Result, SdError};
use crate::stage::{
    BACKUP_ROOT_DIR, JOURNAL_FILE, JournalState, StageReceipt, rollback_journal,
    write_bytes_durable,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum RecoveryAction {
    RollbackInterruptedJournal,
    RestoreHekateOriginal,
    RestoreHekateManaged,
    ParkConflictingLoaderKip { filename: String },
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
            let journal_path = root.join(JOURNAL_FILE);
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

    let mut restored = 0usize;
    let mut skipped_modified = 0usize;

    for entry in receipt.entries.iter().rev() {
        let live = root.join(entry.sd_path.trim_start_matches('/'));
        // Respect user edits made after staging: only revert files still matching post_sha256.
        if live.is_file() {
            let current =
                fs::read(&live).map_err(|e| SdError::io(live.display().to_string(), e))?;
            if sha256_hex(&current) != entry.post_sha256 {
                skipped_modified += 1;
                continue;
            }
        }
        if entry.existed_before {
            if let Some(backup_rel) = &entry.backup_rel_path {
                let backup_src = root.join(backup_rel);
                let orig = fs::read(&backup_src)
                    .map_err(|e| SdError::io(backup_src.display().to_string(), e))?;
                write_bytes_durable(&live, &orig)?;
                restored += 1;
            }
        } else if live.is_file() {
            fs::remove_file(&live).map_err(|e| SdError::io(live.display().to_string(), e))?;
            restored += 1;
        }
    }

    Ok(RecoveryResult {
        summary: format!(
            "Reverted {restored} file(s) from receipt {receipt_id} ({skipped_modified} user-modified file(s) kept untouched)."
        ),
        backup_path: Some(format!("/{BACKUP_ROOT_DIR}/{receipt_id}")),
    })
}
