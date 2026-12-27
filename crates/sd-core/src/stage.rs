use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use zip::ZipArchive;

use crate::analyze::{ConsoleKind, sha256_hex};
use crate::drives::{clear_archive_bit_if_needed, inspect_media, verify_writable_for_stage};
use crate::error::{Result, SdError};
use crate::manifest::{Artifact, ArtifactKind, Manifest};

pub const BACKUP_ROOT_DIR: &str = "openpak-sd-backups";
pub const JOURNAL_FILE: &str = "openpak-sd-backups/in-progress-journal.json";
const SPACE_MARGIN_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrepareOptions {
    pub console: ConsoleKind,
    pub include_upstream: bool,
    pub enforce_manifest_expiry: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileChangeKind {
    Add,
    Update,
    Unchanged,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileChange {
    pub artifact_id: String,
    pub sd_path: String,
    pub kind: FileChangeKind,
    pub size: u64,
    pub new_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_sha256: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PlannedPayload {
    pub sd_path: String,
    pub artifact_id: String,
    pub bytes: Vec<u8>,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct StagePlan {
    pub console: ConsoleKind,
    pub manifest_id: String,
    pub changes: Vec<FileChange>,
    pub payloads: Vec<PlannedPayload>,
    pub total_write_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum JournalState {
    Preflight,
    BackedUp,
    Staged,
    Verified,
    Committed,
    RollbackPending,
    Restored,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptEntry {
    pub sd_path: String,
    pub existed_before: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_rel_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pre_sha256: Option<String>,
    pub post_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StageReceipt {
    pub receipt_id: String,
    pub created_at: DateTime<Utc>,
    pub manifest_id: String,
    pub console: ConsoleKind,
    pub state: JournalState,
    pub entries: Vec<ReceiptEntry>,
}

/// Optional fault-injection hook for deterministic rollback testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailPoint {
    AfterBackup,
    AfterStage,
    DuringCommit(usize),
}

/// Download an artifact over HTTPS and verify exact byte length and SHA-256 digest.
pub fn fetch_artifact_bytes(artifact: &Artifact) -> Result<Vec<u8>> {
    let resp = ureq::get(&artifact.url)
        .set(
            "User-Agent",
            concat!("openpak-sd/", env!("CARGO_PKG_VERSION")),
        )
        .call()
        .map_err(|e| SdError::Download {
            id: artifact.id.clone(),
            reason: e.to_string(),
        })?;

    let mut bytes = Vec::with_capacity(artifact.size as usize);
    resp.into_reader()
        .take(artifact.size.saturating_add(1024 * 1024))
        .read_to_end(&mut bytes)
        .map_err(|e| SdError::Download {
            id: artifact.id.clone(),
            reason: e.to_string(),
        })?;

    verify_artifact_bytes(artifact, &bytes)?;
    Ok(bytes)
}

pub fn verify_artifact_bytes(artifact: &Artifact, bytes: &[u8]) -> Result<()> {
    if bytes.len() as u64 != artifact.size {
        return Err(SdError::SizeMismatch {
            id: artifact.id.clone(),
            expected: artifact.size,
            actual: bytes.len() as u64,
        });
    }
    let actual = sha256_hex(bytes);
    if !actual.eq_ignore_ascii_case(&artifact.sha256) {
        return Err(SdError::DigestMismatch {
            id: artifact.id.clone(),
            expected: artifact.sha256.clone(),
            actual,
        });
    }
    Ok(())
}

/// Safely validate a zip archive against zip-slip (`..`), absolute paths, symlinks,
/// and the artifact's `allowed_prefixes`, returning normalized SD-relative file payloads.
pub fn verify_archive_entries(
    artifact: &Artifact,
    zip_bytes: &[u8],
) -> Result<Vec<(String, Vec<u8>)>> {
    let mut archive = ZipArchive::new(Cursor::new(zip_bytes))
        .map_err(|e| SdError::Archive(format!("{}: {e}", artifact.id)))?;
    let base_prefix = artifact.target.trim_matches('/');
    let mut extracted = Vec::new();

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| SdError::Archive(format!("{}: entry {i}: {e}", artifact.id)))?;

        let entry_name = entry
            .name()
            .map_err(|e| SdError::Archive(format!("{}: entry {i}: {e}", artifact.id)))?
            .into_owned();

        if entry.is_symlink() {
            return Err(SdError::UnsafePath(format!(
                "symlink rejected in {}: {}",
                artifact.id, entry_name
            )));
        }

        let raw_name = entry_name.replace('\\', "/");
        if raw_name.starts_with('/') || raw_name.contains('\0') {
            return Err(SdError::UnsafePath(format!(
                "absolute or invalid path in {}: {}",
                artifact.id, raw_name
            )));
        }

        let rel = normalize_safe_rel_path(&raw_name)?;
        if entry.is_dir() || rel.is_empty() {
            continue;
        }
        // Skip macOS archive junk if ever present in an upstream zip.
        if rel.starts_with("__MACOSX/")
            || rel
                .rsplit('/')
                .next()
                .map(|n| n.starts_with("._") || n == ".DS_Store")
                .unwrap_or(false)
        {
            continue;
        }

        let full_rel = if base_prefix.is_empty() {
            rel
        } else {
            format!("{base_prefix}/{rel}")
        };

        if !matches_allowed_prefix(&full_rel, &artifact.allowed_prefixes) {
            return Err(SdError::UnsafePath(format!(
                "path '{full_rel}' outside allowed_prefixes for {}",
                artifact.id
            )));
        }

        let mut data = Vec::with_capacity(entry.size() as usize);
        entry
            .read_to_end(&mut data)
            .map_err(|e| SdError::Archive(format!("{}: reading {full_rel}: {e}", artifact.id)))?;
        extracted.push((format!("/{full_rel}"), data));
    }

    Ok(extracted)
}

/// Build a dry-run staging plan from already-fetched/verified artifact blobs.
pub fn build_stage_plan(
    root: &Path,
    manifest: &Manifest,
    options: &PrepareOptions,
    artifact_blobs: &BTreeMap<String, Vec<u8>>,
) -> Result<StagePlan> {
    if options.enforce_manifest_expiry && manifest.is_expired(Utc::now()) {
        return Err(SdError::Expired(manifest.expires_at.to_rfc3339()));
    }
    let console_manifest = manifest
        .console(options.console)
        .ok_or_else(|| SdError::UnsupportedConsole(options.console.display_name().into()))?;

    let mut payloads: Vec<PlannedPayload> = Vec::new();
    let mut changes: Vec<FileChange> = Vec::new();
    let mut total_write_bytes = 0u64;

    for artifact in &console_manifest.artifacts {
        if !artifact.required && !(options.include_upstream && artifact.upstream) {
            continue;
        }
        let bytes = artifact_blobs
            .get(&artifact.id)
            .ok_or_else(|| SdError::Download {
                id: artifact.id.clone(),
                reason: "artifact bytes not provided".into(),
            })?;
        verify_artifact_bytes(artifact, bytes)?;

        let items: Vec<(String, Vec<u8>)> = match artifact.kind {
            ArtifactKind::Zip => verify_archive_entries(artifact, bytes)?,
            ArtifactKind::File => {
                let rel = normalize_safe_rel_path(artifact.target.trim_start_matches('/'))?;
                if !matches_allowed_prefix(&rel, &artifact.allowed_prefixes) {
                    return Err(SdError::UnsafePath(format!(
                        "target '{rel}' outside allowed_prefixes for {}",
                        artifact.id
                    )));
                }
                vec![(format!("/{rel}"), bytes.clone())]
            }
        };

        for (sd_path, data) in items {
            let new_sha = sha256_hex(&data);
            let dest = root.join(sd_path.trim_start_matches('/'));
            let (kind, prev_sha) = if dest.is_file() {
                let old =
                    fs::read(&dest).map_err(|e| SdError::io(dest.display().to_string(), e))?;
                let old_sha = sha256_hex(&old);
                if old_sha == new_sha {
                    (FileChangeKind::Unchanged, Some(old_sha))
                } else {
                    (FileChangeKind::Update, Some(old_sha))
                }
            } else {
                (FileChangeKind::Add, None)
            };

            if kind != FileChangeKind::Unchanged {
                total_write_bytes = total_write_bytes.saturating_add(data.len() as u64);
                payloads.push(PlannedPayload {
                    sd_path: sd_path.clone(),
                    artifact_id: artifact.id.clone(),
                    bytes: data.clone(),
                    sha256: new_sha.clone(),
                });
            }

            changes.push(FileChange {
                artifact_id: artifact.id.clone(),
                sd_path,
                kind,
                size: data.len() as u64,
                new_sha256: new_sha,
                previous_sha256: prev_sha,
            });
        }
    }

    Ok(StagePlan {
        console: options.console,
        manifest_id: manifest.manifest_id.clone(),
        changes,
        payloads,
        total_write_bytes,
    })
}

/// Apply a staging plan transactionally with backup, verification, journal, and rollback on failure.
pub fn apply_stage_plan(root: &Path, plan: &StagePlan) -> Result<StageReceipt> {
    apply_stage_plan_with_fault(root, plan, None)
}

pub fn apply_stage_plan_with_fault(
    root: &Path,
    plan: &StagePlan,
    fail_point: Option<FailPoint>,
) -> Result<StageReceipt> {
    if root.join(JOURNAL_FILE).exists() {
        return Err(SdError::Transaction(
            "an interrupted journal already exists; run recovery first".into(),
        ));
    }

    verify_writable_for_stage(root)?;

    // Check free space: 2x write size (backup + staged copy) + margin.
    let media = inspect_media(root);
    if let Some(avail) = media.available_bytes {
        let needed = plan
            .total_write_bytes
            .saturating_mul(2)
            .saturating_add(SPACE_MARGIN_BYTES);
        if avail < needed {
            return Err(SdError::InsufficientSpace {
                needed_bytes: needed,
                available_bytes: avail,
            });
        }
    }

    let now = Utc::now();
    let receipt_id = format!("{}", now.format("%Y%m%dT%H%M%SZ"));
    let backup_dir = root.join(BACKUP_ROOT_DIR).join(&receipt_id);
    let stage_dir = backup_dir.join(".staging");
    fs::create_dir_all(&stage_dir).map_err(|e| SdError::io(stage_dir.display().to_string(), e))?;

    let mut receipt = StageReceipt {
        receipt_id: receipt_id.clone(),
        created_at: now,
        manifest_id: plan.manifest_id.clone(),
        console: plan.console,
        state: JournalState::Preflight,
        entries: Vec::new(),
    };

    let journal_path = root.join(JOURNAL_FILE);
    write_json_atomic(&journal_path, &receipt)?;

    // Step 1: Back up any existing files that will be overwritten.
    for payload in &plan.payloads {
        let rel = payload.sd_path.trim_start_matches('/');
        let live_path = root.join(rel);
        if live_path.is_file() {
            let existing = fs::read(&live_path)
                .map_err(|e| SdError::io(live_path.display().to_string(), e))?;
            let pre_sha = sha256_hex(&existing);
            let backup_rel = format!("{BACKUP_ROOT_DIR}/{receipt_id}/files/{rel}");
            let backup_dest = root.join(&backup_rel);
            write_bytes_durable(&backup_dest, &existing)?;
            receipt.entries.push(ReceiptEntry {
                sd_path: payload.sd_path.clone(),
                existed_before: true,
                backup_rel_path: Some(backup_rel),
                pre_sha256: Some(pre_sha),
                post_sha256: payload.sha256.clone(),
            });
        } else {
            receipt.entries.push(ReceiptEntry {
                sd_path: payload.sd_path.clone(),
                existed_before: false,
                backup_rel_path: None,
                pre_sha256: None,
                post_sha256: payload.sha256.clone(),
            });
        }
    }
    receipt.state = JournalState::BackedUp;
    write_json_atomic(&journal_path, &receipt)?;

    if fail_point == Some(FailPoint::AfterBackup) {
        rollback_journal(root, &mut receipt)?;
        return Err(SdError::Transaction(
            "injected failure after backup; rolled back cleanly".into(),
        ));
    }

    // Step 2: Stage all payloads to temporary directory on the SD card and verify SHA-256 read-back.
    for payload in &plan.payloads {
        let rel = payload.sd_path.trim_start_matches('/');
        let staged = stage_dir.join(rel);
        write_bytes_durable(&staged, &payload.bytes)?;
    }
    receipt.state = JournalState::Staged;
    write_json_atomic(&journal_path, &receipt)?;

    for payload in &plan.payloads {
        let rel = payload.sd_path.trim_start_matches('/');
        let staged = stage_dir.join(rel);
        let readback =
            fs::read(&staged).map_err(|e| SdError::io(staged.display().to_string(), e))?;
        let got = sha256_hex(&readback);
        if got != payload.sha256 {
            rollback_journal(root, &mut receipt)?;
            return Err(SdError::DigestMismatch {
                id: payload.sd_path.clone(),
                expected: payload.sha256.clone(),
                actual: got,
            });
        }
    }
    receipt.state = JournalState::Verified;
    write_json_atomic(&journal_path, &receipt)?;

    if fail_point == Some(FailPoint::AfterStage) {
        rollback_journal(root, &mut receipt)?;
        return Err(SdError::Transaction(
            "injected failure after stage; rolled back cleanly".into(),
        ));
    }

    // Step 3: Commit staged files into place.
    for (idx, payload) in plan.payloads.iter().enumerate() {
        if fail_point == Some(FailPoint::DuringCommit(idx)) {
            rollback_journal(root, &mut receipt)?;
            return Err(SdError::Transaction(format!(
                "injected failure during commit at item {idx}; rolled back cleanly"
            )));
        }
        let rel = payload.sd_path.trim_start_matches('/');
        let staged = stage_dir.join(rel);
        let live_path = root.join(rel);
        if let Some(parent) = live_path.parent() {
            fs::create_dir_all(parent).map_err(|e| SdError::io(parent.display().to_string(), e))?;
        }
        if let Err(e) = fs::rename(&staged, &live_path) {
            let _ = rollback_journal(root, &mut receipt);
            return Err(SdError::io(live_path.display().to_string(), e));
        }
        clear_archive_bit_if_needed(&live_path);
    }

    // Step 4: Finalize receipt and remove temporary staging & in-progress journal.
    receipt.state = JournalState::Committed;
    let receipt_path = backup_dir.join("receipt.json");
    write_json_atomic(&receipt_path, &receipt)?;
    let _ = fs::remove_dir_all(&stage_dir);
    let _ = fs::remove_file(&journal_path);

    Ok(receipt)
}

/// Deterministically roll back an in-progress journal to its pre-transaction state.
pub fn rollback_journal(root: &Path, receipt: &mut StageReceipt) -> Result<()> {
    let journal_path = root.join(JOURNAL_FILE);
    receipt.state = JournalState::RollbackPending;
    let _ = write_json_atomic(&journal_path, receipt);

    for entry in receipt.entries.iter().rev() {
        let live_path = root.join(entry.sd_path.trim_start_matches('/'));
        if entry.existed_before {
            if let Some(backup_rel) = &entry.backup_rel_path {
                let backup_src = root.join(backup_rel);
                if backup_src.is_file() {
                    let bytes = fs::read(&backup_src)
                        .map_err(|e| SdError::io(backup_src.display().to_string(), e))?;
                    write_bytes_durable(&live_path, &bytes)?;
                }
            }
        } else if live_path.is_file() {
            let _ = fs::remove_file(&live_path);
        }
    }

    let stage_dir = root
        .join(BACKUP_ROOT_DIR)
        .join(&receipt.receipt_id)
        .join(".staging");
    let _ = fs::remove_dir_all(&stage_dir);
    receipt.state = JournalState::Restored;
    let _ = fs::remove_file(&journal_path);
    Ok(())
}

pub fn normalize_safe_rel_path(raw: &str) -> Result<String> {
    let mut parts: Vec<String> = Vec::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.is_empty() || s.contains('\0') {
                    return Err(SdError::UnsafePath(raw.to_string()));
                }
                parts.push(s.into_owned());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SdError::UnsafePath(raw.to_string()));
            }
        }
    }
    Ok(parts.join("/"))
}

fn matches_allowed_prefix(rel: &str, allowed: &[String]) -> bool {
    let lower = rel.to_ascii_lowercase();
    allowed.iter().any(|prefix| {
        let p = prefix.trim_start_matches('/').to_ascii_lowercase();
        if p.ends_with('/') {
            lower.starts_with(&p)
        } else {
            lower == p || lower.starts_with(&format!("{p}/"))
        }
    })
}

pub(crate) fn write_bytes_durable(dest: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| SdError::io(parent.display().to_string(), e))?;
    }
    let tmp = temp_sibling(dest);
    {
        let mut f = File::create(&tmp).map_err(|e| SdError::io(tmp.display().to_string(), e))?;
        f.write_all(bytes)
            .map_err(|e| SdError::io(tmp.display().to_string(), e))?;
        f.sync_all()
            .map_err(|e| SdError::io(tmp.display().to_string(), e))?;
    }
    fs::rename(&tmp, dest).map_err(|e| SdError::io(dest.display().to_string(), e))?;
    Ok(())
}

pub(crate) fn write_json_atomic<T: Serialize>(dest: &Path, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| SdError::Transaction(format!("failed to serialize receipt: {e}")))?;
    write_bytes_durable(dest, &bytes)
}

fn temp_sibling(dest: &Path) -> PathBuf {
    let name = dest
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "tmp".into());
    dest.with_file_name(format!(".{name}.openpak-tmp"))
}
