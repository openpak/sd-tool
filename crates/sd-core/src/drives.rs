use std::fs::OpenOptions;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sysinfo::Disks;
use walkdir::WalkDir;

use crate::error::{Result, SdError};

/// Directories inspected for macOS AppleDouble files and FAT archive bits.
const ATTRIBUTE_SCAN_DIRS: &[&str] = &["atmosphere", "bootloader", "switch", "wiiu", "3ds", "luma"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveInfo {
    pub name: String,
    pub mount_point: PathBuf,
    pub filesystem: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub removable: bool,
    pub read_only: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AttributeSummary {
    pub apple_double_files: Vec<String>,
    pub archive_bit_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaHealth {
    pub filesystem: String,
    pub is_fat32: bool,
    pub is_exfat: bool,
    pub total_bytes: Option<u64>,
    pub available_bytes: Option<u64>,
    pub removable: Option<bool>,
    pub read_only: bool,
    pub attributes: AttributeSummary,
}

/// Enumerate removable volumes only, skipping OS root/system mounts.
pub fn list_removable_drives() -> Vec<DriveInfo> {
    let disks = Disks::new_with_refreshed_list();
    let mut out = Vec::new();
    for disk in disks.list() {
        if !disk.is_removable() {
            continue;
        }
        let mount = disk.mount_point().to_path_buf();
        if is_system_mount(&mount) {
            continue;
        }
        let fs = normalize_fs_name(&disk.file_system().to_string_lossy());
        let name = disk.name().to_string_lossy().trim().to_string();
        let display_name = if name.is_empty() {
            mount
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| mount.display().to_string())
        } else {
            name
        };
        out.push(DriveInfo {
            name: display_name,
            mount_point: mount,
            filesystem: fs,
            total_bytes: disk.total_space(),
            available_bytes: disk.available_space(),
            removable: disk.is_removable(),
            read_only: disk.is_read_only(),
        });
    }
    out.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));
    out
}

pub fn normalize_fs_name(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "vfat" | "fat32" | "msdos" | "msdosfs" | "fat" => "fat32".to_string(),
        "exfat" | "fuseblk-exfat" => "exfat".to_string(),
        "" => "unknown".to_string(),
        _ => lower,
    }
}

fn is_system_mount(path: &Path) -> bool {
    let s = path.to_string_lossy();
    let unix_sys =
        s == "/" || s == "/boot" || s == "/boot/efi" || s == "/home" || s.starts_with("/System");
    #[cfg(windows)]
    {
        if unix_sys {
            return true;
        }
        if let Ok(sysdrive) = std::env::var("SystemDrive") {
            let norm = format!("{}\\", sysdrive.trim_end_matches('\\'));
            if s.eq_ignore_ascii_case(&norm) {
                return true;
            }
        }
        false
    }
    #[cfg(not(windows))]
    {
        unix_sys
    }
}

/// Inspect media health for a mounted SD card or local directory fixture.
pub fn inspect_media(root: &Path) -> MediaHealth {
    let canonical = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let disks = Disks::new_with_refreshed_list();

    // Find the deepest matching mount point.
    let best_disk = disks
        .list()
        .iter()
        .filter(|d| canonical.starts_with(d.mount_point()))
        .max_by_key(|d| d.mount_point().as_os_str().len());

    let (filesystem, total_bytes, available_bytes, removable, mount_ro) = match best_disk {
        Some(d) => (
            normalize_fs_name(&d.file_system().to_string_lossy()),
            Some(d.total_space()),
            Some(d.available_space()),
            Some(d.is_removable()),
            d.is_read_only(),
        ),
        None => ("unknown".to_string(), None, None, None, false),
    };

    let read_only = mount_ro || !probe_writable_non_destructive(root);
    let attributes = scan_attributes(root);

    MediaHealth {
        is_fat32: filesystem == "fat32",
        is_exfat: filesystem == "exfat",
        filesystem,
        total_bytes,
        available_bytes,
        removable,
        read_only,
        attributes,
    }
}

/// Check writability without mutating the SD card (read-only metadata check).
fn probe_writable_non_destructive(root: &Path) -> bool {
    match std::fs::metadata(root) {
        Ok(meta) => !meta.permissions().readonly(),
        Err(_) => false,
    }
}

/// Scan managed console directories for macOS AppleDouble (`._*`) files and FAT archive bits.
pub fn scan_attributes(root: &Path) -> AttributeSummary {
    let mut summary = AttributeSummary::default();

    for dir_name in ATTRIBUTE_SCAN_DIRS {
        let dir = root.join(dir_name);
        if !dir.is_dir() {
            continue;
        }
        for entry in WalkDir::new(&dir).max_depth(6).into_iter().flatten() {
            let path = entry.path();
            let rel = match path.strip_prefix(root) {
                Ok(r) => format!("/{}", r.to_string_lossy().replace('\\', "/")),
                Err(_) => continue,
            };
            if let Some(fname) = path.file_name().and_then(|s| s.to_str())
                && (fname.starts_with("._") || fname == ".DS_Store")
            {
                summary.apple_double_files.push(rel.clone());
            }
            if has_unwanted_archive_bit(path) {
                summary.archive_bit_paths.push(rel);
            }
        }
    }

    summary.apple_double_files.sort();
    summary.archive_bit_paths.sort();
    summary
}

/// Clean macOS AppleDouble (`._*` / `.DS_Store`) cruft and clear FAT archive bits under managed directories.
pub fn clean_attributes(root: &Path) -> Result<(usize, usize)> {
    let summary = scan_attributes(root);
    let mut removed_files = 0usize;
    let mut cleared_bits = 0usize;

    for rel in &summary.apple_double_files {
        let target = root.join(rel.trim_start_matches('/'));
        if target.is_file() {
            std::fs::remove_file(&target)
                .map_err(|e| SdError::io(target.display().to_string(), e))?;
            removed_files += 1;
        }
    }

    for rel in &summary.archive_bit_paths {
        let target = root.join(rel.trim_start_matches('/'));
        if target.exists() && clear_archive_bit(&target)? {
            cleared_bits += 1;
        }
    }

    Ok((removed_files, cleared_bits))
}

/// Clear archive bits on a single staged path (best-effort on platforms where applicable).
pub fn clear_archive_bit_if_needed(path: &Path) {
    let _ = clear_archive_bit(path);
}

#[cfg(target_os = "macos")]
fn has_unwanted_archive_bit(path: &Path) -> bool {
    use std::os::macos::fs::MetadataExt;
    const UF_ARCHIVE: u32 = 0x0001_0000;
    // Switch firmware treats the archive bit on directories (and certain files) as split-file markers.
    std::fs::metadata(path)
        .map(|m| m.is_dir() && (m.st_flags() & UF_ARCHIVE) != 0)
        .unwrap_or(false)
}

#[cfg(target_os = "windows")]
fn has_unwanted_archive_bit(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x20;
    std::fs::metadata(path)
        .map(|m| m.is_dir() && (m.file_attributes() & FILE_ATTRIBUTE_ARCHIVE) != 0)
        .unwrap_or(false)
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn has_unwanted_archive_bit(_path: &Path) -> bool {
    false
}

#[cfg(target_os = "macos")]
fn clear_archive_bit(path: &Path) -> Result<bool> {
    let status = std::process::Command::new("chflags")
        .arg("noarchive")
        .arg(path)
        .status()
        .map_err(|e| SdError::io(path.display().to_string(), e))?;
    Ok(status.success())
}

#[cfg(target_os = "windows")]
fn clear_archive_bit(path: &Path) -> Result<bool> {
    let status = std::process::Command::new("attrib")
        .arg("-A")
        .arg(path)
        .status()
        .map_err(|e| SdError::io(path.display().to_string(), e))?;
    Ok(status.success())
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn clear_archive_bit(_path: &Path) -> Result<bool> {
    Ok(false)
}

/// Verify we can actually create and remove a tiny probe file before starting a write transaction.
pub fn verify_writable_for_stage(root: &Path) -> Result<()> {
    let probe = root.join(".openpak-sd-write-check");
    OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&probe)
        .map_err(|e| SdError::io(probe.display().to_string(), e))?;
    let _ = std::fs::remove_file(&probe);
    Ok(())
}
