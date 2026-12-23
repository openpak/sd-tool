use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::drives::{MediaHealth, inspect_media};
use crate::error::Result;
use crate::manifest::{Manifest, SwitchRules};

pub const OPENPAK_HOSTS_BEGIN: &str = "# >>> openpak >>>";
pub const OPENPAK_HOSTS_END: &str = "# <<< openpak <<<";
const SWITCH_STATE_DIR: &str = "switch/openpak/system";
const SWITCH_PACKAGE: &str = "atmosphere/package3";
const SWITCH_OPENPAK_PACKAGE: &str = "atmosphere/package3-openpak";
const SWITCH_BOOT: &str = "bootloader/hekate_ipl.ini";
const SWITCH_CERT_STORE: &str = "atmosphere/contents/0100000000000800/romfs/ssl_TrustedCerts.bdf";
const SWITCH_LOADER_ID: [u8; 8] = [0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01];
const MAX_BOOT_SIZE: usize = 65536;
const MAX_HOSTS_SIZE: usize = 0x8000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConsoleKind {
    Switch,
    WiiU,
    #[serde(rename = "3ds")]
    ThreeDs,
    Wii,
    Ds,
}

impl ConsoleKind {
    pub const ALL: [ConsoleKind; 5] = [
        ConsoleKind::Switch,
        ConsoleKind::WiiU,
        ConsoleKind::ThreeDs,
        ConsoleKind::Wii,
        ConsoleKind::Ds,
    ];

    pub fn manifest_key(self) -> &'static str {
        match self {
            ConsoleKind::Switch => "switch",
            ConsoleKind::WiiU => "wiiu",
            ConsoleKind::ThreeDs => "3ds",
            ConsoleKind::Wii => "wii",
            ConsoleKind::Ds => "ds",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            ConsoleKind::Switch => "Nintendo Switch",
            ConsoleKind::WiiU => "Wii U",
            ConsoleKind::ThreeDs => "Nintendo 3DS",
            ConsoleKind::Wii => "Wii",
            ConsoleKind::Ds => "Nintendo DS",
        }
    }

    pub fn parse(input: &str) -> Option<Self> {
        match input.trim().to_ascii_lowercase().as_str() {
            "switch" | "nx" => Some(ConsoleKind::Switch),
            "wiiu" | "wii-u" | "wii_u" => Some(ConsoleKind::WiiU),
            "3ds" | "threeds" | "n3ds" => Some(ConsoleKind::ThreeDs),
            "wii" => Some(ConsoleKind::Wii),
            "ds" | "nds" | "dsi" => Some(ConsoleKind::Ds),
            _ => None,
        }
    }
}

impl std::fmt::Display for ConsoleKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.display_name())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CheckLevel {
    Ok = 0,
    Info = 1,
    Review = 2,
    Fix = 3,
}

impl CheckLevel {
    pub fn label(self) -> &'static str {
        match self {
            CheckLevel::Ok => "OK",
            CheckLevel::Info => "INFO",
            CheckLevel::Review => "REVIEW",
            CheckLevel::Fix => "FIX",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SdCheck {
    pub id: String,
    pub level: CheckLevel,
    pub label: String,
    pub path: String,
    pub detail: String,
    pub advice: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisResult {
    pub console: ConsoleKind,
    pub auto_detected: bool,
    pub manifest_id: String,
    pub media: MediaHealth,
    pub checks: Vec<SdCheck>,
}

impl AnalysisResult {
    pub fn fix_count(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.level == CheckLevel::Fix)
            .count()
    }

    pub fn review_count(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.level == CheckLevel::Review)
            .count()
    }

    pub fn ok_count(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.level == CheckLevel::Ok)
            .count()
    }
}

/// Auto-detect which console layout is present on the SD card root.
pub fn detect_console(root: &Path) -> Option<ConsoleKind> {
    if root.join("atmosphere").is_dir()
        || root.join("bootloader").is_dir()
        || root.join("switch").is_dir()
        || root.join("emuMMC").is_dir()
    {
        return Some(ConsoleKind::Switch);
    }
    if root.join("wiiu").is_dir() {
        return Some(ConsoleKind::WiiU);
    }
    if root.join("luma").is_dir()
        || root.join("boot.firm").is_file()
        || root.join("Nintendo 3DS").is_dir()
        || root.join("3ds").is_dir()
    {
        return Some(ConsoleKind::ThreeDs);
    }
    if root.join("apps").is_dir() || root.join("boot.elf").is_file() {
        return Some(ConsoleKind::Wii);
    }
    if root.join("_nds").is_dir() || root.join("OpenPak-DS-Patcher.nds").is_file() {
        return Some(ConsoleKind::Ds);
    }
    None
}

/// Analyze an SD card (strictly read-only; never modifies any file on `root`).
pub fn analyze_card(
    root: &Path,
    explicit_console: Option<ConsoleKind>,
    manifest: &Manifest,
) -> Result<AnalysisResult> {
    let media = inspect_media(root);
    let (console, auto_detected) = match explicit_console {
        Some(c) => (c, false),
        None => match detect_console(root) {
            Some(c) => (c, true),
            None => (ConsoleKind::Switch, false),
        },
    };

    let mut checks = Vec::new();
    checks.push(check_media_filesystem(console, &media));
    checks.push(check_media_attributes(&media));

    match console {
        ConsoleKind::Switch => {
            let rules = manifest.switch_rules()?;
            checks.extend(analyze_switch(root, rules));
        }
        ConsoleKind::WiiU => checks.extend(analyze_wiiu(root)),
        ConsoleKind::ThreeDs => checks.extend(analyze_3ds(root)),
        ConsoleKind::Wii => checks.extend(analyze_wii(root)),
        ConsoleKind::Ds => checks.extend(analyze_ds(root)),
    }

    if let Some(journal_check) = check_incomplete_journal(root) {
        checks.push(journal_check);
    }

    Ok(AnalysisResult {
        console,
        auto_detected,
        manifest_id: manifest.manifest_id.clone(),
        media,
        checks,
    })
}

fn check_media_filesystem(console: ConsoleKind, media: &MediaHealth) -> SdCheck {
    let fs = media.filesystem.as_str();
    if media.is_exfat && console == ConsoleKind::Switch {
        return SdCheck {
            id: "media.filesystem".into(),
            level: CheckLevel::Fix,
            label: "SD card format".into(),
            path: "/".into(),
            detail: "SD card is formatted as exFAT, which frequently corrupts Switch homebrew files."
                .into(),
            advice: "Back up your SD card to a PC and reformat it as FAT32 (32 KiB clusters) before setup."
                .into(),
            observed_sha256: None,
        };
    }
    if media.is_fat32 {
        return SdCheck {
            id: "media.filesystem".into(),
            level: CheckLevel::Ok,
            label: "SD card format".into(),
            path: "/".into(),
            detail: "FAT32 filesystem detected.".into(),
            advice: "Recommended format for console SD cards.".into(),
            observed_sha256: None,
        };
    }
    // Local folders on ext4/apfs/ntfs (non-removable fixtures) show as INFO instead of FIX.
    if media.removable == Some(false) || fs == "unknown" {
        return SdCheck {
            id: "media.filesystem".into(),
            level: CheckLevel::Info,
            label: "SD card format".into(),
            path: "/".into(),
            detail: format!("Inspecting local folder on {fs} filesystem (not a removable SD card)."),
            advice: "When copying files onto a real console SD card, make sure the card is formatted as FAT32."
                .into(),
            observed_sha256: None,
        };
    }
    SdCheck {
        id: "media.filesystem".into(),
        level: CheckLevel::Fix,
        label: "SD card format".into(),
        path: "/".into(),
        detail: format!("Removable drive uses {fs} instead of FAT32."),
        advice:
            "Back up your data and reformat the SD card as FAT32 before using it in your console."
                .into(),
        observed_sha256: None,
    }
}

fn check_media_attributes(media: &MediaHealth) -> SdCheck {
    let ad = media.attributes.apple_double_files.len();
    let ab = media.attributes.archive_bit_paths.len();
    if ad == 0 && ab == 0 {
        SdCheck {
            id: "media.attributes".into(),
            level: CheckLevel::Ok,
            label: "macOS & archive flags".into(),
            path: "/".into(),
            detail: "No macOS AppleDouble files or unwanted archive bits found.".into(),
            advice: "No cleanup needed.".into(),
            observed_sha256: None,
        }
    } else {
        SdCheck {
            id: "media.attributes".into(),
            level: CheckLevel::Review,
            label: "macOS & archive flags".into(),
            path: "/".into(),
            detail: format!(
                "Found {ad} AppleDouble/Finder file(s) and {ab} path(s) with archive bits set."
            ),
            advice: "Use Recover SD -> Fix macOS attributes (or `openpak-sd fix-attributes`) to clean them safely."
                .into(),
            observed_sha256: None,
        }
    }
}

fn check_incomplete_journal(root: &Path) -> Option<SdCheck> {
    let journal = root.join("openpak-sd-backups/in-progress-journal.json");
    if journal.is_file() {
        Some(SdCheck {
            id: "recovery.journal".into(),
            level: CheckLevel::Fix,
            label: "Interrupted SD operation".into(),
            path: "/openpak-sd-backups/in-progress-journal.json".into(),
            detail: "A previous OpenPak SD Tool write was interrupted before completion.".into(),
            advice: "Run Recover SD to roll back the incomplete transaction safely.".into(),
            observed_sha256: None,
        })
    } else {
        None
    }
}

fn analyze_switch(root: &Path, rules: &SwitchRules) -> Vec<SdCheck> {
    let mut checks = vec![
        inspect_switch_stock(root, rules),
        inspect_switch_openpak_package(root, rules),
        inspect_switch_boot(root),
        inspect_switch_emummc(root),
        inspect_switch_overlay(root),
        inspect_switch_loader_override(root, rules),
        inspect_switch_hosts(root, "Default hosts", "/atmosphere/hosts/default.txt"),
        inspect_switch_hosts(root, "emuMMC hosts", "/atmosphere/hosts/emummc.txt"),
        inspect_switch_other_hosts(root),
        inspect_switch_exosphere(root),
    ];

    if root.join("switch/openpak.nro").is_file() {
        checks.push(SdCheck {
            id: "switch.legacy_nro".into(),
            level: CheckLevel::Review,
            label: "Retired setup file".into(),
            path: "/switch/openpak.nro".into(),
            detail: "Retired /switch/openpak.nro is still on the SD card.".into(),
            advice: "Use the HOME menu OpenPak Switch Patcher app instead and remove /switch/openpak.nro."
                .into(),
            observed_sha256: None,
        });
    }

    checks
}

fn inspect_switch_stock(root: &Path, rules: &SwitchRules) -> SdCheck {
    let full = root.join(SWITCH_PACKAGE);
    let mut check = SdCheck {
        id: "switch.atmosphere".into(),
        level: CheckLevel::Fix,
        label: "Atmosphere".into(),
        path: format!("/{SWITCH_PACKAGE}"),
        detail: "Missing or unreadable stock package.".into(),
        advice: format!("Restore {}.", rules.stock_package_label),
        observed_sha256: None,
    };
    let Ok(bytes) = fs::read(&full) else {
        return check;
    };
    let digest = sha256_hex(&bytes);
    check.observed_sha256 = Some(digest.clone());
    if bytes.len() as u64 != rules.package_size {
        check.detail = "The file is the wrong size.".into();
    } else if digest.eq_ignore_ascii_case(&rules.stock_package_sha256) {
        check.level = CheckLevel::Ok;
        check.detail = format!("Verified {}.", rules.stock_package_label);
        check.advice = "Leave this file in place.".into();
    } else if let Some(old) = rules
        .older_stock_packages
        .iter()
        .find(|o| o.sha256.eq_ignore_ascii_case(&digest))
    {
        check.detail = format!("{} is still on the SD card.", old.label);
    } else if digest.eq_ignore_ascii_case(&rules.openpak_package_sha256) {
        check.detail = "package3-openpak was copied over the stock package3 file.".into();
        check.advice = format!(
            "Never rename package3-openpak over package3. Restore {}.",
            rules.stock_package_label
        );
    } else {
        check.detail = "The SD file does not match the supported release.".into();
    }
    check
}

fn inspect_switch_openpak_package(root: &Path, rules: &SwitchRules) -> SdCheck {
    let full = root.join(SWITCH_OPENPAK_PACKAGE);
    let mut check = SdCheck {
        id: "switch.openpak_package".into(),
        level: CheckLevel::Info,
        label: "OpenPak package".into(),
        path: format!("/{SWITCH_OPENPAK_PACKAGE}"),
        detail: "No OpenPak boot package found.".into(),
        advice: "Use Prepare SD (or the Switch Boot zip) for first setup.".into(),
        observed_sha256: None,
    };
    if !full.exists() {
        return check;
    }
    let Ok(bytes) = fs::read(&full) else {
        check.level = CheckLevel::Review;
        check.detail = "Unknown build or unreadable package.".into();
        check.advice = "Back it up, reapply OpenPak, and keep the stock file.".into();
        return check;
    };
    let digest = sha256_hex(&bytes);
    check.observed_sha256 = Some(digest.clone());
    if digest.eq_ignore_ascii_case(&rules.openpak_package_sha256) {
        check.level = CheckLevel::Ok;
        check.detail = "Matches the current OpenPak boot package.".into();
        check.advice = "No change needed.".into();
    } else if rules
        .outdated_openpak_packages
        .iter()
        .any(|h| h.eq_ignore_ascii_case(&digest))
    {
        check.level = CheckLevel::Review;
        check.detail = "An older OpenPak package is installed.".into();
        check.advice = "Back it up and update via Prepare SD or OpenPak Switch Patcher.".into();
    } else {
        check.level = CheckLevel::Review;
        check.detail = "Unknown build or unreadable package.".into();
        check.advice = "Back it up. Reapply OpenPak in Switch Patcher. Keep the stock file.".into();
    }
    check
}

fn inspect_switch_boot(root: &Path) -> SdCheck {
    let full = root.join(SWITCH_BOOT);
    let mut check = SdCheck {
        id: "switch.hekate".into(),
        level: CheckLevel::Fix,
        label: "Hekate".into(),
        path: format!("/{SWITCH_BOOT}"),
        detail: "Missing hekate_ipl.ini.".into(),
        advice: "Use a standard Hekate entry with pkg3=atmosphere/package3 or fss0.".into(),
        observed_sha256: None,
    };
    if !full.exists() {
        return check;
    }
    if let Ok(live) = fs::read(&full) {
        check.observed_sha256 = Some(sha256_hex(&live));
    }
    match switch_boot_baseline(root) {
        None => {
            check.detail = "Cannot reconcile boot entries with the saved configuration.".into();
            check.advice =
                "Back up this file and compare /switch/openpak/system/boot.original (or use Recover SD)."
                    .into();
        }
        Some(baseline) => {
            if switch_boot_build(&baseline).is_none() {
                check.detail = "No usable standard entry, invalid file or file over 64 KiB.".into();
            } else {
                check.level = CheckLevel::Ok;
                check.detail = "The patcher recognizes the saved launch configuration.".into();
                check.advice =
                    "Keep your original backup. Boot only your intended CFW entry.".into();
            }
        }
    }
    check
}

fn inspect_switch_emummc(root: &Path) -> SdCheck {
    let path = root.join("emuMMC/emummc.ini");
    let Ok(text) = fs::read_to_string(&path) else {
        return SdCheck {
            id: "switch.emummc".into(),
            level: CheckLevel::Info,
            label: "emuMMC configuration".into(),
            path: "/emuMMC/emummc.ini".into(),
            detail: "No emuMMC configuration found (sysMMC or not yet created).".into(),
            advice: "An emuMMC is recommended if you ever plan to reconnect sysMMC to Nintendo."
                .into(),
            observed_sha256: None,
        };
    };
    let mut in_section = false;
    let mut enabled = false;
    for raw_line in text.lines() {
        let line = raw_line.split([';', '#']).next().unwrap_or("").trim();
        if line.starts_with('[') {
            in_section = line.eq_ignore_ascii_case("[emummc]");
            continue;
        }
        if in_section
            && let Some((k, v)) = line.split_once('=')
            && k.trim().eq_ignore_ascii_case("enabled")
            && v.trim() == "1"
        {
            enabled = true;
        }
    }
    if enabled {
        SdCheck {
            id: "switch.emummc".into(),
            level: CheckLevel::Ok,
            label: "emuMMC configuration".into(),
            path: "/emuMMC/emummc.ini".into(),
            detail: "emuMMC is enabled on this SD card.".into(),
            advice: "Boot your emuMMC entry in Hekate for OpenPak.".into(),
            observed_sha256: None,
        }
    } else {
        SdCheck {
            id: "switch.emummc".into(),
            level: CheckLevel::Info,
            label: "emuMMC configuration".into(),
            path: "/emuMMC/emummc.ini".into(),
            detail: "emuMMC config file exists, but enabled=1 is not set.".into(),
            advice: "Verify whether you intend to run emuMMC or sysMMC.".into(),
            observed_sha256: None,
        }
    }
}

fn inspect_switch_overlay(root: &Path) -> SdCheck {
    let live = root.join(SWITCH_CERT_STORE);
    let managed = root.join(format!("{SWITCH_STATE_DIR}/certificate.managed"));
    let original = root.join(format!("{SWITCH_STATE_DIR}/certificate.original"));
    let absent = root.join(format!("{SWITCH_STATE_DIR}/certificate.absent"));

    let mut check = SdCheck {
        id: "switch.certificates".into(),
        level: CheckLevel::Ok,
        label: "Certificates".into(),
        path: format!("/{SWITCH_CERT_STORE}"),
        detail: "No conflicting certificate overlay detected.".into(),
        advice: "Keep all originals in /switch/openpak/system.".into(),
        observed_sha256: None,
    };

    if let Ok(b) = fs::read(&live) {
        check.observed_sha256 = Some(sha256_hex(&b));
    }

    if !managed_or_original(&live, &managed, &original, &absent) {
        check.level = CheckLevel::Fix;
        check.detail = "Certificate overlay changed or unreadable.".into();
        check.advice = "Back it up. Undo changes with the tool that made them, then retry.".into();
    } else if live.exists() && !managed.exists() {
        check.level = CheckLevel::Review;
        check.detail = "Another certificate overlay is present.".into();
        check.advice = "Verify its owner and keep a backup before switching networks.".into();
    }
    check
}

fn inspect_switch_loader_override(root: &Path, rules: &SwitchRules) -> SdCheck {
    let kips_dir = root.join("atmosphere/kips");
    let hoc_active = root
        .join(format!("{SWITCH_STATE_DIR}/hoc/active"))
        .is_file();

    if let Some((filename, sha256)) = find_loader_override_kip(&kips_dir) {
        let path_str = format!("/atmosphere/kips/{filename}");
        if hoc_active
            && filename.eq_ignore_ascii_case("hoc.kip")
            && sha256.eq_ignore_ascii_case(&rules.managed_hoc_loader_sha256)
        {
            return SdCheck {
                id: "switch.loader_override".into(),
                level: CheckLevel::Ok,
                label: "Loader override".into(),
                path: path_str,
                detail: "Managed OpenPak + HOC Loader KIP is active.".into(),
                advice:
                    "Switch back to standard OpenPak or Nintendo in Switch Patcher to remove HOC."
                        .into(),
                observed_sha256: Some(sha256),
            };
        }
        return SdCheck {
            id: "switch.loader_override".into(),
            level: CheckLevel::Review,
            label: "Loader override".into(),
            path: path_str,
            detail: "A Loader override can stop OpenPak titles launching.".into(),
            advice: "Back up or park the named KIP with Recover SD, and check what depends on it."
                .into(),
            observed_sha256: Some(sha256),
        };
    }

    SdCheck {
        id: "switch.loader_override".into(),
        level: CheckLevel::Info,
        label: "Loader override".into(),
        path: "/atmosphere/kips".into(),
        detail: "No matching Loader override detected.".into(),
        advice: "Other modules are outside this check.".into(),
        observed_sha256: None,
    }
}

/// Find the first `.kip` or `.kip1` in `/atmosphere/kips` matching fusee's Loader KIP check:
/// magic `"KIP1"`, program ID `0x0100000000000001` at offset 0x10, and exact header size match.
pub fn find_loader_override_kip(kips_dir: &Path) -> Option<(String, String)> {
    let entries = fs::read_dir(kips_dir).ok()?;
    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();

    for name in names {
        if !(name.ends_with(".kip") || name.ends_with(".kip1")) {
            continue;
        }
        let full = kips_dir.join(&name);
        let Ok(meta) = fs::metadata(&full) else {
            continue;
        };
        if !meta.is_file() || meta.len() < 0x100 {
            continue;
        }
        let Ok(bytes) = fs::read(&full) else {
            continue;
        };
        if bytes.len() < 0x100 {
            continue;
        }
        if &bytes[0..4] != b"KIP1" || bytes[0x10..0x18] != SWITCH_LOADER_ID {
            continue;
        }
        if bytes.len() as u64 == kip_header_size(&bytes) {
            return Some((name, sha256_hex(&bytes)));
        }
    }
    None
}

fn kip_header_size(header: &[u8]) -> u64 {
    let a = u32::from_le_bytes(header[0x28..0x2c].try_into().unwrap()) as u64;
    let b = u32::from_le_bytes(header[0x38..0x3c].try_into().unwrap()) as u64;
    let c = u32::from_le_bytes(header[0x48..0x4c].try_into().unwrap()) as u64;
    0x100 + a + b + c
}

fn inspect_switch_hosts(root: &Path, label: &str, rel_path: &str) -> SdCheck {
    let id = if rel_path.contains("emummc") {
        "switch.hosts_emummc"
    } else {
        "switch.hosts_default"
    };
    let full = root.join(rel_path.trim_start_matches('/'));
    let mut check = SdCheck {
        id: id.into(),
        level: CheckLevel::Info,
        label: label.into(),
        path: rel_path.into(),
        detail: "No OpenPak rules found here.".into(),
        advice: "This can be normal before setup or while Nintendo is selected.".into(),
        observed_sha256: None,
    };
    if !full.exists() {
        return check;
    }
    let Ok(bytes) = fs::read(&full) else {
        check.level = CheckLevel::Review;
        check.detail = "Unreadable file, size issue or incomplete OpenPak block.".into();
        check.advice = "Back up hosts. Reapply OpenPak with Switch Patcher, then reboot.".into();
        return check;
    };

    let mut inside = false;
    let mut seen = false;
    let mut extra = false;
    let mut rules = false;
    let mut bad = bytes.len() > MAX_HOSTS_SIZE;

    if !bad {
        match std::str::from_utf8(&bytes) {
            Err(_) => bad = true,
            Ok(text) => {
                for raw in text.split('\n') {
                    if raw.len() >= 1023 {
                        bad = true;
                        break;
                    }
                    let trimmed = raw.trim_end_matches('\r').trim_start_matches([' ', '\t']);
                    if trimmed == OPENPAK_HOSTS_BEGIN {
                        if seen {
                            bad = true;
                        }
                        inside = true;
                        seen = true;
                    } else if trimmed == OPENPAK_HOSTS_END {
                        if !inside {
                            bad = true;
                        }
                        inside = false;
                    } else if !trimmed.is_empty()
                        && !trimmed.starts_with('#')
                        && !trimmed.starts_with(';')
                    {
                        if inside {
                            rules = true;
                        } else {
                            extra = true;
                        }
                    }
                }
            }
        }
    }

    if bad || inside || (seen && !rules) || extra {
        check.level = CheckLevel::Review;
        check.detail = if extra {
            "Other host rules may compete with OpenPak.".into()
        } else {
            "Unreadable file, size issue or incomplete OpenPak block.".into()
        };
        check.advice = "Back up hosts. Reapply OpenPak with Switch Patcher, then reboot.".into();
    } else if seen {
        check.level = CheckLevel::Ok;
        check.detail = "One complete OpenPak block, no extra active lines.".into();
        check.advice =
            "This checks the file structure only. Test your connection separately.".into();
    }
    check
}

fn inspect_switch_other_hosts(root: &Path) -> SdCheck {
    let dir = root.join("atmosphere/hosts");
    let mut check = SdCheck {
        id: "switch.hosts_other".into(),
        level: CheckLevel::Ok,
        label: "Other hosts".into(),
        path: "/atmosphere/hosts/".into(),
        detail: "No competing profile filenames found.".into(),
        advice: "Keep any .bak files.".into(),
        observed_sha256: None,
    };
    if !dir.exists() {
        return check;
    }
    let Ok(entries) = fs::read_dir(&dir) else {
        check.level = CheckLevel::Review;
        check.detail = "Cannot read hosts directory.".into();
        check.advice = "Check the SD card on a PC.".into();
        return check;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let lower = name.to_ascii_lowercase();
        if lower == "sysmmc.txt"
            || (lower.len() > 11 && lower.starts_with("emummc_") && lower.ends_with(".txt"))
        {
            check.level = CheckLevel::Review;
            check.detail = "sysmmc.txt or an emummc_*.txt profile exists.".into();
            check.advice = "Keep a backup. Reapply OpenPak to park competing profiles.".into();
            break;
        }
    }
    check
}

fn inspect_switch_exosphere(root: &Path) -> SdCheck {
    let full = root.join("exosphere.ini");
    let mut check = SdCheck {
        id: "switch.exosphere".into(),
        level: CheckLevel::Info,
        label: "PRODINFO sign-in".into(),
        path: "/exosphere.ini".into(),
        detail: "No active PRODINFO blanking setting detected.".into(),
        advice: "This check reads configuration only. It cannot verify authentication.".into(),
        observed_sha256: None,
    };
    if !full.exists() {
        return check;
    }
    let Ok(text) = fs::read_to_string(&full) else {
        check.level = CheckLevel::Review;
        check.detail = "Cannot read the full configuration.".into();
        check.advice = "Check the file on a PC.".into();
        return check;
    };

    let mut in_exosphere = false;
    let mut blanked = false;
    let mut failed = false;
    for (idx, raw) in text.lines().enumerate() {
        if idx >= 1024 || raw.len() >= 511 {
            failed = true;
            break;
        }
        let stripped = raw.split([';', '#']).next().unwrap_or("").trim();
        if stripped.starts_with('[') {
            in_exosphere = stripped.starts_with("[exosphere]");
            continue;
        }
        if in_exosphere && let Some((k, v)) = stripped.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if (key == "blank_prodinfo_emummc" || key == "blank_prodinfo_sysmmc") && val == "1" {
                blanked = true;
            }
        }
    }

    if failed {
        check.level = CheckLevel::Review;
        check.detail = "Cannot read the full configuration.".into();
        check.advice = "Check the file on a PC.".into();
    } else if blanked {
        let cert = root.join("atmosphere/config/openpak/ssl_client.pem");
        let key = root.join("atmosphere/config/openpak/ssl_client_key.pem");
        if cert.is_file() && key.is_file() {
            check.level = CheckLevel::Ok;
            check.detail =
                "PRODINFO blanking is enabled; OpenPak fallback client certificate is installed."
                    .into();
            check.advice =
                "Leave PRODINFO blanking enabled. OpenPak handles sign-in automatically.".into();
        } else {
            check.level = CheckLevel::Review;
            check.detail =
                "PRODINFO blanking is on without an OpenPak fallback client certificate.".into();
            check.advice =
                "Reapply OpenPak with Switch Patcher v0.4.0+ to install the fallback certificate."
                    .into();
        }
    }
    check
}

// --- Wii U, 3DS, Wii, DS analyzers (v2 profiles) ---

fn analyze_wiiu(root: &Path) -> Vec<SdCheck> {
    let mut checks = Vec::new();
    let aroma_dir = root.join("wiiu/environments/aroma");
    checks.push(if aroma_dir.is_dir() {
        SdCheck {
            id: "wiiu.aroma".into(),
            level: CheckLevel::Ok,
            label: "Aroma environment".into(),
            path: "/wiiu/environments/aroma".into(),
            detail: "Aroma environment folder found.".into(),
            advice: "Keep Aroma configured for coldboot.".into(),
            observed_sha256: None,
        }
    } else {
        SdCheck {
            id: "wiiu.aroma".into(),
            level: CheckLevel::Fix,
            label: "Aroma environment".into(),
            path: "/wiiu/environments/aroma".into(),
            detail: "Aroma environment directory is missing.".into(),
            advice: "Install Aroma on your Wii U SD card before running OpenPak Wii U Patcher."
                .into(),
            observed_sha256: None,
        }
    });

    let patcher = root.join("wiiu/apps/OpenPak-Wii-U-Patcher.wuhb");
    checks.push(if patcher.is_file() {
        let sha = fs::read(&patcher).ok().map(|b| sha256_hex(&b));
        SdCheck {
            id: "wiiu.patcher".into(),
            level: CheckLevel::Ok,
            label: "OpenPak Wii U Patcher".into(),
            path: "/wiiu/apps/OpenPak-Wii-U-Patcher.wuhb".into(),
            detail: "OpenPak Wii U Patcher is present on the SD card.".into(),
            advice: "Launch it from the Wii U Menu to switch between OpenPak and Nintendo.".into(),
            observed_sha256: sha,
        }
    } else {
        SdCheck {
            id: "wiiu.patcher".into(),
            level: CheckLevel::Info,
            label: "OpenPak Wii U Patcher".into(),
            path: "/wiiu/apps/OpenPak-Wii-U-Patcher.wuhb".into(),
            detail: "OpenPak Wii U Patcher is not staged yet.".into(),
            advice: "Use Prepare SD to copy OpenPak-Wii-U-Patcher.wuhb cleanly.".into(),
            observed_sha256: None,
        }
    });

    let competing_inkay = root.join("wiiu/environments/aroma/plugins/Inkay.wps");
    if competing_inkay.is_file() {
        checks.push(SdCheck {
            id: "wiiu.competing_inkay".into(),
            level: CheckLevel::Review,
            label: "Other network plugin".into(),
            path: "/wiiu/environments/aroma/plugins/Inkay.wps".into(),
            detail: "Another Inkay plugin is installed alongside Aroma.".into(),
            advice: "Back it up before switching networks so plugins do not conflict.".into(),
            observed_sha256: None,
        });
    }

    checks
}

fn analyze_3ds(root: &Path) -> Vec<SdCheck> {
    let mut checks = Vec::new();
    let boot_firm = root.join("boot.firm");
    checks.push(if boot_firm.is_file() {
        SdCheck {
            id: "3ds.luma".into(),
            level: CheckLevel::Ok,
            label: "Luma3DS bootloader".into(),
            path: "/boot.firm".into(),
            detail: "boot.firm found on SD root.".into(),
            advice: "Ensure you are running Luma3DS 13 or newer.".into(),
            observed_sha256: None,
        }
    } else {
        SdCheck {
            id: "3ds.luma".into(),
            level: CheckLevel::Fix,
            label: "Luma3DS bootloader".into(),
            path: "/boot.firm".into(),
            detail: "boot.firm is missing from the SD card root.".into(),
            advice: "Set up Luma3DS 13+ before installing OpenPak 3DS Patcher.".into(),
            observed_sha256: None,
        }
    });

    let luma_cfg = root.join("luma/config.ini");
    if let Ok(text) = fs::read_to_string(&luma_cfg) {
        let ext_firms = text.lines().any(|l| {
            l.trim()
                .eq_ignore_ascii_case("enable_external_firm_and_modules = 1")
        });
        let game_patch = text
            .lines()
            .any(|l| l.trim().eq_ignore_ascii_case("enable_game_patching = 1"));
        if ext_firms && game_patch {
            checks.push(SdCheck {
                id: "3ds.luma_config".into(),
                level: CheckLevel::Ok,
                label: "Luma3DS options".into(),
                path: "/luma/config.ini".into(),
                detail: "External FIRMs/modules and game patching are enabled.".into(),
                advice: "Required Luma3DS options are active.".into(),
                observed_sha256: None,
            });
        } else {
            checks.push(SdCheck {
                id: "3ds.luma_config".into(),
                level: CheckLevel::Review,
                label: "Luma3DS options".into(),
                path: "/luma/config.ini".into(),
                detail:
                    "External FIRMs/modules or game patching is not enabled in luma/config.ini."
                        .into(),
                advice: "Hold SELECT on 3DS boot and enable both options in Luma3DS configuration."
                    .into(),
                observed_sha256: None,
            });
        }
    }

    let cia = root.join("cias/OpenPak-3DS-Patcher.cia");
    let dsx = root.join("3ds/OpenPak-3DS-Patcher.3dsx");
    checks.push(if cia.is_file() || dsx.is_file() {
        SdCheck {
            id: "3ds.patcher".into(),
            level: CheckLevel::Ok,
            label: "OpenPak 3DS Patcher".into(),
            path: if cia.is_file() {
                "/cias/OpenPak-3DS-Patcher.cia".into()
            } else {
                "/3ds/OpenPak-3DS-Patcher.3dsx".into()
            },
            detail: "OpenPak 3DS Patcher file is staged on the SD card.".into(),
            advice: "Install the CIA with FBI or launch the 3DSX from Homebrew Launcher.".into(),
            observed_sha256: None,
        }
    } else {
        SdCheck {
            id: "3ds.patcher".into(),
            level: CheckLevel::Info,
            label: "OpenPak 3DS Patcher".into(),
            path: "/cias/OpenPak-3DS-Patcher.cia".into(),
            detail: "OpenPak 3DS Patcher is not staged yet.".into(),
            advice: "Use Prepare SD to stage the patcher onto your SD card.".into(),
            observed_sha256: None,
        }
    });

    checks
}

fn analyze_wii(root: &Path) -> Vec<SdCheck> {
    let apps = root.join("apps");
    let mut checks = vec![if apps.is_dir() {
        SdCheck {
            id: "wii.apps".into(),
            level: CheckLevel::Ok,
            label: "Homebrew Channel folder".into(),
            path: "/apps".into(),
            detail: "/apps directory found.".into(),
            advice: "Ready for Wii homebrew apps.".into(),
            observed_sha256: None,
        }
    } else {
        SdCheck {
            id: "wii.apps".into(),
            level: CheckLevel::Info,
            label: "Homebrew Channel folder".into(),
            path: "/apps".into(),
            detail: "/apps directory does not exist yet.".into(),
            advice: "Prepare SD will create /apps and extract OpenPak Wii Patcher.".into(),
            observed_sha256: None,
        }
    }];

    let has_patcher = apps.is_dir()
        && fs::read_dir(&apps)
            .ok()
            .map(|rd| {
                rd.flatten().any(|e| {
                    e.file_name()
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains("openpak")
                })
            })
            .unwrap_or(false);

    checks.push(if has_patcher {
        SdCheck {
            id: "wii.patcher".into(),
            level: CheckLevel::Ok,
            label: "OpenPak Wii Patcher".into(),
            path: "/apps".into(),
            detail: "OpenPak Wii Patcher folder found under /apps.".into(),
            advice: "Launch it from the Homebrew Channel on your Wii.".into(),
            observed_sha256: None,
        }
    } else {
        SdCheck {
            id: "wii.patcher".into(),
            level: CheckLevel::Info,
            label: "OpenPak Wii Patcher".into(),
            path: "/apps".into(),
            detail: "OpenPak Wii Patcher is not installed in /apps yet.".into(),
            advice: "Use Prepare SD to stage OpenPak Wii Patcher.".into(),
            observed_sha256: None,
        }
    });

    checks
}

fn analyze_ds(root: &Path) -> Vec<SdCheck> {
    let nds = root.join("OpenPak-DS-Patcher.nds");
    vec![if nds.is_file() {
        let sha = fs::read(&nds).ok().map(|b| sha256_hex(&b));
        SdCheck {
            id: "ds.patcher".into(),
            level: CheckLevel::Ok,
            label: "OpenPak DS Patcher".into(),
            path: "/OpenPak-DS-Patcher.nds".into(),
            detail: "OpenPak-DS-Patcher.nds found on the SD root.".into(),
            advice: "Launch it from TWiLight Menu++ or your flashcart.".into(),
            observed_sha256: sha,
        }
    } else {
        SdCheck {
            id: "ds.patcher".into(),
            level: CheckLevel::Info,
            label: "OpenPak DS Patcher".into(),
            path: "/OpenPak-DS-Patcher.nds".into(),
            detail: "OpenPak-DS-Patcher.nds is not staged yet.".into(),
            advice: "Use Prepare SD to copy OpenPak-DS-Patcher.nds to the SD root.".into(),
            observed_sha256: None,
        }
    }]
}

// --- Switch boot_baseline & openpak_boot_build exact parity helpers ---

fn boot_package_path(val: &[u8], managed: bool) -> bool {
    let trimmed = if val.first() == Some(&b'/') {
        &val[1..]
    } else {
        val
    };
    let expected = if managed {
        b"atmosphere/package3-openpak".as_slice()
    } else {
        b"atmosphere/package3".as_slice()
    };
    trimmed.eq_ignore_ascii_case(expected)
}

pub fn switch_boot_build(source: &[u8]) -> Option<Vec<u8>> {
    if source.is_empty() || source.len() > MAX_BOOT_SIZE || source.contains(&0) {
        return None;
    }
    let mut out = Vec::with_capacity(source.len() + 64);
    let mut changed = 0usize;
    let mut begin = 0usize;
    while begin < source.len() {
        let mut end = begin;
        while end < source.len() && source[end] != b'\n' {
            end += 1;
        }
        let next = if end < source.len() { end + 1 } else { end };

        let mut key = begin;
        while key < end && matches!(source[key], b' ' | b'\t') {
            key += 1;
        }
        let mut equals = key;
        while equals < end && source[equals] != b'=' {
            equals += 1;
        }
        let mut key_end = equals;
        while key_end > key && matches!(source[key_end - 1], b' ' | b'\t') {
            key_end -= 1;
        }
        let mut value = if equals < end { equals + 1 } else { end };
        while value < end && matches!(source[value], b' ' | b'\t') {
            value += 1;
        }
        let mut value_end = end;
        while value_end > value && matches!(source[value_end - 1], b' ' | b'\t' | b'\r') {
            value_end -= 1;
        }

        let key_slice = &source[key..key_end];
        let matched = (key_slice == b"pkg3" || key_slice == b"fss0")
            && boot_package_path(&source[value..value_end], false);
        if matched {
            out.extend_from_slice(&source[begin..value_end]);
            out.extend_from_slice(b"-openpak");
            out.extend_from_slice(&source[value_end..next]);
            changed += 1;
        } else {
            out.extend_from_slice(&source[begin..next]);
        }
        begin = next;
    }
    if changed == 0 || out.len() > MAX_BOOT_SIZE {
        None
    } else {
        Some(out)
    }
}

fn menu_end(s: &[u8]) -> Option<usize> {
    if s.len() < 9 || s.len() > MAX_BOOT_SIZE || s.contains(&0) || !s.starts_with(b"[config]") {
        return None;
    }
    let mut i = 8;
    if s.get(i) == Some(&b'\r') {
        i += 1;
    }
    if s.get(i) != Some(&b'\n') {
        return None;
    }
    i += 1;
    while i < s.len() {
        if s[i] == b'[' {
            return Some(i);
        }
        let start = i;
        while i < s.len() && s[i] != b'\n' {
            i += 1;
        }
        let mut k = start;
        while k < i && matches!(s[k], b' ' | b'\t') {
            k += 1;
        }
        if k < i && !matches!(s[k], b'#' | b';' | b'\r') {
            let key_start = k;
            while k < i && (s[k].is_ascii_lowercase() || s[k].is_ascii_digit() || s[k] == b'_') {
                k += 1;
            }
            if k == key_start || k == i || s[k] != b'=' {
                return None;
            }
        }
        if i < s.len() {
            i += 1;
        }
    }
    None
}

fn same_entries(a: &[u8], b: &[u8]) -> bool {
    match (menu_end(a), menu_end(b)) {
        (Some(x), Some(y)) => a[x..] == b[y..],
        _ => false,
    }
}

pub fn switch_boot_baseline(root: &Path) -> Option<Vec<u8>> {
    let live = fs::read(root.join(SWITCH_BOOT)).ok()?;
    let orig_path = root.join(format!("{SWITCH_STATE_DIR}/boot.original"));
    let managed_path = root.join(format!("{SWITCH_STATE_DIR}/boot.managed"));
    let absent_path = root.join(format!("{SWITCH_STATE_DIR}/boot.absent"));

    if !orig_path.exists() {
        if managed_path.exists() || absent_path.exists() {
            return None;
        }
        return Some(live);
    }
    let orig = fs::read(&orig_path).ok()?;
    if orig.is_empty() || orig.len() > MAX_BOOT_SIZE || orig.contains(&0) {
        return None;
    }
    if live == orig || same_entries(&live, &orig) {
        return Some(live);
    }
    let managed = fs::read(&managed_path).ok()?;
    if same_entries(&live, &managed) {
        let x = menu_end(&live)?;
        let y = menu_end(&orig)?;
        if x + (orig.len() - y) <= MAX_BOOT_SIZE {
            let mut combined = Vec::with_capacity(x + (orig.len() - y));
            combined.extend_from_slice(&live[..x]);
            combined.extend_from_slice(&orig[y..]);
            return Some(combined);
        }
        return None;
    }
    if live == managed {
        return Some(orig);
    }
    None
}

fn managed_or_original(live: &Path, managed: &Path, original: &Path, absent: &Path) -> bool {
    let live_bytes = fs::read(live).ok();
    if let Ok(m) = fs::read(managed)
        && live_bytes.as_deref() == Some(m.as_slice())
    {
        return true;
    }
    if let Ok(o) = fs::read(original)
        && live_bytes.as_deref() == Some(o.as_slice())
    {
        return true;
    }
    if absent.exists() {
        return !live.exists();
    }
    // No state markers at all: untouched before setup.
    !managed.exists() && !original.exists()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}
