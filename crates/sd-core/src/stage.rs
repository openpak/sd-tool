use std::collections::BTreeMap;
use std::fs;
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
    Preserved,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PlannedPayload {
    pub sd_path: String,
    pub artifact_id: String,
    pub bytes: Vec<u8>,
    pub sha256: String,
}

#[derive(Debug, Clone)]
struct Target {
    path: PathBuf,
    #[cfg(unix)]
    identity: (u64, u64),
}
impl Target {
    fn read(root: &Path) -> Result<Self> {
        let path = root
            .canonicalize()
            .map_err(|e| SdError::io(root.display().to_string(), e))?;
        #[cfg(unix)]
        let identity = {
            use std::os::unix::fs::MetadataExt;
            let m = path
                .metadata()
                .map_err(|e| SdError::io(path.display().to_string(), e))?;
            (m.dev(), m.ino())
        };
        Ok(Self {
            path,
            #[cfg(unix)]
            identity,
        })
    }
}

#[derive(Debug, Clone)]
pub struct StagePlan {
    target: Target,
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
            let lower = sd_path.to_ascii_lowercase();
            if lower.starts_with("/openpak-sd-backups/")
                || lower.starts_with("/3ds/openpak/system/")
                || lower.starts_with("/apps/openpak-wii-patcher/backup/")
                || lower.ends_with(".nds.original")
                || lower.ends_with(".nds.openpak")
                || lower.ends_with(".nds.openpak-tmp")
                || (lower.contains("/openpak/system/") && lower.ends_with(".original"))
            {
                return Err(SdError::UnsafePath(sd_path));
            }
            let new_sha = sha256_hex(&data);
            let dest = checked_path(root, sd_path.trim_start_matches('/'))?;
            if changes
                .iter()
                .any(|c| c.sd_path.eq_ignore_ascii_case(&sd_path))
            {
                return Err(SdError::Transaction(format!(
                    "Duplicate file in preview: {sd_path}"
                )));
            }
            let (kind, prev_sha, note) = if dest.is_file() {
                let old =
                    fs::read(&dest).map_err(|e| SdError::io(dest.display().to_string(), e))?;
                let old_sha = sha256_hex(&old);
                if old_sha == new_sha {
                    (FileChangeKind::Unchanged, Some(old_sha), None)
                } else if artifact.upstream && lower == "/hbmenu.nro" && !is_stock_hbmenu_nro(&old)
                {
                    (
                        FileChangeKind::Preserved,
                        Some(old_sha),
                        Some("Preserved existing custom /hbmenu.nro (such as Sphaira)".into()),
                    )
                } else {
                    (FileChangeKind::Update, Some(old_sha), None)
                }
            } else {
                (FileChangeKind::Add, None, None)
            };

            if matches!(kind, FileChangeKind::Add | FileChangeKind::Update) {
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
                note,
            });
        }
    }

    Ok(StagePlan {
        target: Target::read(root)?,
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
    let current = Target::read(root)?;
    #[cfg(unix)]
    let replaced = current.identity != plan.target.identity;
    #[cfg(not(unix))]
    let replaced = false;
    if replaced || current.path != plan.target.path {
        return Err(SdError::Transaction("Card changed. Preview again.".into()));
    }
    let mut backup_size = 0u64;
    for change in &plan.changes {
        let path = checked_path(root, change.sd_path.trim_start_matches('/'))?;
        if change.kind == FileChangeKind::Update {
            backup_size = backup_size.saturating_add(
                path.metadata()
                    .map_err(|e| SdError::io(&change.sd_path, e))?
                    .len(),
            );
        }
        if digest_if_present(&path)? != change.previous_sha256 {
            return Err(SdError::Transaction(format!(
                "{} changed. Preview again.",
                change.sd_path
            )));
        }
    }
    if checked_path(root, JOURNAL_FILE)?.exists() {
        return Err(SdError::Transaction(
            "an interrupted journal already exists; run recovery first".into(),
        ));
    }

    verify_writable_for_stage(root)?;

    // Check free space: original files + staged copy + margin.
    let media = inspect_media(root);
    if let Some(avail) = media.available_bytes {
        let needed = plan
            .total_write_bytes
            .saturating_add(backup_size)
            .saturating_add(SPACE_MARGIN_BYTES);
        if avail < needed {
            return Err(SdError::InsufficientSpace {
                needed_bytes: needed,
                available_bytes: avail,
            });
        }
    }

    let now = Utc::now();
    let receipt_id = format!("{}", now.format("%Y%m%dT%H%M%S%fZ"));
    let backup_dir = root.join(BACKUP_ROOT_DIR).join(&receipt_id);
    let stage_dir = backup_dir.join(".staging");
    fs::create_dir_all(root.join(BACKUP_ROOT_DIR)).map_err(|e| SdError::io(BACKUP_ROOT_DIR, e))?;
    fs::create_dir(&backup_dir).map_err(|e| SdError::io(backup_dir.display().to_string(), e))?;
    fs::create_dir(&stage_dir).map_err(|e| SdError::io(stage_dir.display().to_string(), e))?;

    let mut receipt = StageReceipt {
        receipt_id: receipt_id.clone(),
        created_at: now,
        manifest_id: plan.manifest_id.clone(),
        console: plan.console,
        state: JournalState::Preflight,
        entries: Vec::new(),
    };

    let journal_path = root.join(JOURNAL_FILE);
    let mut initial =
        tempfile::NamedTempFile::new_in(&backup_dir).map_err(|e| SdError::io(JOURNAL_FILE, e))?;
    serde_json::to_writer(&mut initial, &receipt)
        .map_err(|e| SdError::Transaction(e.to_string()))?;
    initial
        .as_file()
        .sync_all()
        .map_err(|e| SdError::io(JOURNAL_FILE, e))?;
    initial
        .persist_noclobber(&journal_path)
        .map_err(|e| SdError::io(JOURNAL_FILE, e.error))?;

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
            if digest_if_present(&backup_dest)?.as_ref() != Some(&pre_sha) {
                return Err(SdError::Transaction(format!(
                    "Backup verification failed for {rel}"
                )));
            }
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
        let live_path = checked_path(root, rel)?;
        if digest_if_present(&live_path)? != receipt.entries[idx].pre_sha256 {
            return Err(SdError::Transaction(format!(
                "{rel} changed during staging. Review the interrupted write."
            )));
        }
        if let Some(parent) = live_path.parent() {
            fs::create_dir_all(parent).map_err(|e| SdError::io(parent.display().to_string(), e))?;
        }
        if let Err(e) = fs::rename(&staged, &live_path) {
            rollback_journal(root, &mut receipt)?;
            return Err(SdError::io(live_path.display().to_string(), e));
        }
        clear_archive_bit_if_needed(&live_path);
    }

    // Step 4: Finalize receipt and remove temporary staging & in-progress journal.
    receipt.state = JournalState::Committed;
    let receipt_path = backup_dir.join("receipt.json");
    write_json_atomic(&receipt_path, &receipt)?;
    let _ = fs::remove_dir_all(&stage_dir);
    fs::remove_file(&journal_path).map_err(|e| SdError::io(JOURNAL_FILE, e))?;

    Ok(receipt)
}

/// Deterministically roll back an in-progress journal to its pre-transaction state.
pub fn rollback_journal(root: &Path, receipt: &mut StageReceipt) -> Result<()> {
    let journal_path = checked_path(root, JOURNAL_FILE)?;
    let stage = checked_path(
        root,
        &format!("{BACKUP_ROOT_DIR}/{}/.staging", receipt.receipt_id),
    )?;
    restore_entries(root, receipt, true)?;
    if stage.is_dir() {
        fs::remove_dir_all(&stage).map_err(|e| SdError::io(stage.display().to_string(), e))?;
    }
    fs::remove_file(journal_path).map_err(|e| SdError::io(JOURNAL_FILE, e))?;
    receipt.state = JournalState::Restored;
    Ok(())
}

pub(crate) fn checked_path(root: &Path, rel: &str) -> Result<PathBuf> {
    if rel.is_empty() || rel.contains(['\\', ':']) || normalize_safe_rel_path(rel)? != rel {
        return Err(SdError::UnsafePath(rel.into()));
    }
    let mut path = root.to_owned();
    for part in rel.split('/') {
        if part.ends_with([' ', '.']) {
            return Err(SdError::UnsafePath(rel.into()));
        }
        path.push(part);
        match path.symlink_metadata() {
            Ok(m) if m.is_symlink() => return Err(SdError::UnsafePath(rel.into())),
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(SdError::io(rel, e)),
            _ => {}
        }
    }
    Ok(path)
}

fn digest_if_present(path: &Path) -> Result<Option<String>> {
    match fs::read(path) {
        Ok(b) => Ok(Some(sha256_hex(&b))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(SdError::io(path.display().to_string(), e)),
    }
}

// Validate every original before changing the first live file.
pub(crate) fn restore_entries(
    root: &Path,
    receipt: &StageReceipt,
    interrupted: bool,
) -> Result<(usize, usize)> {
    let id = &receipt.receipt_id;
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(SdError::UnsafePath(id.clone()));
    }
    let mut operations = Vec::new();
    let mut skipped = 0;
    for entry in receipt.entries.iter().rev() {
        let rel = entry
            .sd_path
            .strip_prefix('/')
            .ok_or_else(|| SdError::UnsafePath(entry.sd_path.clone()))?;
        let live = checked_path(root, rel)?;
        let backup = if entry.existed_before {
            let expected = format!("{BACKUP_ROOT_DIR}/{id}/files/{rel}");
            if entry.backup_rel_path.as_ref() != Some(&expected) {
                return Err(SdError::UnsafePath(expected));
            }
            let src = checked_path(root, &expected)?;
            if entry.pre_sha256.is_none() || digest_if_present(&src)? != entry.pre_sha256 {
                return Err(SdError::Recovery(format!(
                    "Missing or damaged backup for {rel}"
                )));
            }
            Some(src)
        } else {
            None
        };
        let current = digest_if_present(&live)?;
        if current == entry.pre_sha256 {
            continue;
        }
        if current.as_ref() != Some(&entry.post_sha256) {
            if interrupted {
                return Err(SdError::Recovery(format!(
                    "{rel} changed since setup. Keep the journal and review this file."
                )));
            }
            skipped += 1;
            continue;
        }
        operations.push((live, backup, entry));
    }
    for (live, backup, entry) in &operations {
        if let Some(src) = backup {
            let data = fs::read(src).map_err(|e| SdError::io(src.display().to_string(), e))?;
            if Some(sha256_hex(&data)) != entry.pre_sha256 {
                return Err(SdError::Recovery("Backup changed during recovery".into()));
            }
            write_bytes_durable(live, &data)?;
        } else {
            fs::remove_file(live).map_err(|e| SdError::io(live.display().to_string(), e))?;
        }
        if digest_if_present(live)? != entry.pre_sha256 {
            return Err(SdError::Recovery(format!(
                "Could not verify {}",
                entry.sd_path
            )));
        }
    }
    Ok((operations.len(), skipped))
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
    let io = |e| SdError::io(dest.display().to_string(), e);
    let mut tmp =
        tempfile::NamedTempFile::new_in(dest.parent().unwrap_or(Path::new("."))).map_err(io)?;
    tmp.write_all(bytes).map_err(io)?;
    tmp.as_file().sync_all().map_err(io)?;
    tmp.persist(dest).map_err(|e| io(e.error))?;
    Ok(())
}

/// Return true only when `bytes` is a Switch NRO whose ASET/NACP metadata identifies
/// official stock `nx-hbmenu` by `switchbrew`. Any other file (such as Sphaira or a
/// custom Homebrew Menu replacement) returns false so upstream Atmosphère zips leave it alone.
pub(crate) fn is_stock_hbmenu_nro(bytes: &[u8]) -> bool {
    if bytes.len() < 0x20 || &bytes[0x10..0x14] != b"NRO0" {
        return false;
    }
    let nro_size = u32::from_le_bytes(bytes[0x18..0x1c].try_into().unwrap()) as usize;
    let Some(aset_end) = nro_size.checked_add(40) else {
        return false;
    };
    if aset_end > bytes.len() || &bytes[nro_size..nro_size + 4] != b"ASET" {
        return false;
    }
    let nacp_rel = u64::from_le_bytes(bytes[nro_size + 24..nro_size + 32].try_into().unwrap());
    let nacp_size = u64::from_le_bytes(bytes[nro_size + 32..nro_size + 40].try_into().unwrap());
    let (Ok(nacp_rel), Ok(nacp_size)) = (usize::try_from(nacp_rel), usize::try_from(nacp_size))
    else {
        return false;
    };
    if nacp_size < 0x300 {
        return false;
    }
    let Some(nacp_start) = nro_size.checked_add(nacp_rel) else {
        return false;
    };
    let Some(nacp_end) = nacp_start.checked_add(0x300) else {
        return false;
    };
    if nacp_end > bytes.len() {
        return false;
    }
    fn cstr(slice: &[u8]) -> &str {
        let len = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        std::str::from_utf8(&slice[..len]).unwrap_or("")
    }
    let title = cstr(&bytes[nacp_start..nacp_start + 0x200]);
    let author = cstr(&bytes[nacp_start + 0x200..nacp_start + 0x300]);
    title.eq_ignore_ascii_case("nx-hbmenu") && author.eq_ignore_ascii_case("switchbrew")
}

pub(crate) fn write_json_atomic<T: Serialize>(dest: &Path, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| SdError::Transaction(format!("failed to serialize receipt: {e}")))?;
    write_bytes_durable(dest, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_nro(title: &str, author: &str) -> Vec<u8> {
        let nro_size: usize = 0x100;
        let nacp_rel: usize = 0x40;
        let nacp_size: usize = 0x4000;
        let mut buf = vec![0u8; nro_size + nacp_rel + nacp_size];
        buf[0x10..0x14].copy_from_slice(b"NRO0");
        buf[0x18..0x1c].copy_from_slice(&(nro_size as u32).to_le_bytes());
        buf[nro_size..nro_size + 4].copy_from_slice(b"ASET");
        buf[nro_size + 24..nro_size + 32].copy_from_slice(&(nacp_rel as u64).to_le_bytes());
        buf[nro_size + 32..nro_size + 40].copy_from_slice(&(nacp_size as u64).to_le_bytes());
        let nacp = nro_size + nacp_rel;
        buf[nacp..nacp + title.len()].copy_from_slice(title.as_bytes());
        buf[nacp + 0x200..nacp + 0x200 + author.len()].copy_from_slice(author.as_bytes());
        buf
    }

    #[test]
    fn detects_stock_hbmenu_vs_sphaira() {
        assert!(is_stock_hbmenu_nro(&fake_nro("nx-hbmenu", "switchbrew")));
        assert!(!is_stock_hbmenu_nro(&fake_nro("sphaira", "TotalJustice")));
        assert!(!is_stock_hbmenu_nro(b"not an nro"));
    }
}
