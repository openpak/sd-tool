use super::{CheckLevel, SdCheck};
use crate::stage::checked_path;
use std::{fs, path::Path};

const FLASHCART: &[&str] = &[
    "_DS_MENU.DAT",
    "TTMENU.DAT",
    "YSMenu.nds",
    "akmenu4.nds",
    "R4.dat",
];

fn flashcart(root: &Path) -> bool {
    FLASHCART.iter().any(|name| root.join(name).is_file())
}

pub(super) fn ds_layout(root: &Path) -> bool {
    flashcart(root)
        || root.join("_nds").is_dir()
        || root.join("BOOT.NDS").is_file()
        || root.join("OpenPak-DS-Patcher.nds").is_file()
}

fn note(id: &str, label: &str, path: &str, detail: &str) -> SdCheck {
    SdCheck {
        id: id.into(),
        label: label.into(),
        path: path.into(),
        level: CheckLevel::Info,
        detail: detail.into(),
        advice: String::new(),
        observed_sha256: None,
    }
}

fn file(root: &Path, id: &str, label: &str, path: &str) -> SdCheck {
    let mut check = note(id, label, path, "File missing.");
    if checked_path(root, path.trim_start_matches('/')).is_ok_and(|p| p.is_file()) {
        check.level = CheckLevel::Ok;
        check.detail = "File found. No version check available.".into();
    } else {
        check.level = CheckLevel::Fix;
        check.advice = "Use Prepare SD to add the missing file.".into();
    }
    check
}

fn luma_option(text: &str, key: &str) -> bool {
    text.lines()
        .filter_map(|line| {
            let (name, value) = line.split([';', '#']).next()?.split_once('=')?;
            name.trim()
                .eq_ignore_ascii_case(key)
                .then(|| value.trim() == "1")
        })
        .next_back()
        .unwrap_or(false)
}

fn small_file(root: &Path, rel: &str) -> Option<Vec<u8>> {
    let path = checked_path(root, rel).ok()?;
    let meta = path.metadata().ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > 16 * 1024 * 1024 {
        return None;
    }
    fs::read(path).ok()
}

fn system_backup(root: &Path) -> SdCheck {
    let dir = root.join("3ds/openpak/system");
    let mut check = note(
        "3ds.backup",
        "System patch backups",
        "/3ds/openpak/system",
        "No active restore records found. The patcher creates them on the console.",
    );
    // Managed files are cached even after switching back to Nintendo.
    let mut records = 0;
    for (key, target) in [
        ("act", "luma/sysmodules/0004013000003802.ips"),
        ("http", "luma/sysmodules/0004013000002902.ips"),
        ("socket", "luma/sysmodules/0004013000002E02.ips"),
        ("ssl", "luma/sysmodules/0004013000002F02.ips"),
        ("miiverse1", "luma/titles/000400300000BC02/code.ips"),
        ("miiverse2", "luma/titles/000400300000BD02/code.ips"),
        ("miiverse3", "luma/titles/000400300000BE02/code.ips"),
        ("plugin", "luma/plugins/nimbus.3gx"),
        ("juxt", "3ds/juxt-prod.pem"),
        ("friends", "luma/sysmodules/0004013000003202.ips"),
    ] {
        let path = |ext: &str| dir.join(format!("{key}.{ext}"));
        let original = path("original").is_file();
        let absent = path("absent").is_file();
        if !original && !absent {
            continue;
        }
        records += 1;
        let saved = |ext: &str| small_file(root, &format!("3ds/openpak/system/{key}.{ext}"));
        let managed = saved("managed");
        let matches = small_file(root, target).is_some_and(|live| {
            managed.as_ref() == Some(&live) || saved("previous").as_ref() == Some(&live)
        });
        if original == absent
            || managed.is_none()
            || !matches
            || key == "friends"
            || (absent && path("absent").metadata().map_or(true, |m| m.len() != 0))
        {
            check.level = CheckLevel::Review;
            check.detail = format!(
                "The {key} restore record is incomplete, outdated or differs from the active patch."
            );
            check.advice="Keep the system folder intact. Back up the card and review the setup in OpenPak 3DS Patcher before switching networks.".into();
            return check;
        }
    }
    if records > 0 {
        check.level = CheckLevel::Ok;
        check.detail = format!("{records} restore records match the active patches.");
        check.advice = "To restore originals, choose Nintendo in OpenPak 3DS Patcher.".into();
    }
    check
}

pub(super) fn analyze_3ds(root: &Path) -> Vec<SdCheck> {
    let mut boot = file(root, "3ds.luma", "Luma3DS bootloader", "/boot.firm");
    boot.advice = "Check that Luma3DS 13 or newer is installed on the console.".into();
    if boot.level == CheckLevel::Ok {
        boot.detail = "boot.firm found. Its version was not checked.".into();
    }
    let mut options = note(
        "3ds.luma_config",
        "Luma3DS options",
        "/luma/config.ini",
        "Luma3DS settings are missing or unreadable.",
    );
    options.level = CheckLevel::Review;
    if let Some(text) = small_file(root, "luma/config.ini").and_then(|b| String::from_utf8(b).ok())
    {
        let external = luma_option(&text, "enable_external_firm_and_modules");
        let patches = luma_option(&text, "enable_game_patching");
        if external && patches {
            options.level = CheckLevel::Ok;
        }
        let status = |on| if on { "enabled" } else { "missing or disabled" };
        options.detail = format!(
            "External FIRMs and modules are {}. Game patching is {}.",
            status(external),
            status(patches)
        );
    }
    if options.level == CheckLevel::Review {
        options.advice="Hold SELECT at startup, enable loading external FIRMs and modules and enable game patching, then save.".into();
    }
    let mut checks = vec![boot, options, system_backup(root)];
    for (id, label, target, aliases) in [
        (
            "3ds.patcher",
            "OpenPak 3DS Patcher (CIA)",
            "/cias/OpenPak-3DS-Patcher.cia",
            ["/cias/nimbus.cia", "/nimbus.cia"],
        ),
        (
            "3ds.homebrew",
            "OpenPak 3DS Patcher (Homebrew Launcher)",
            "/3ds/OpenPak-3DS-Patcher.3dsx",
            ["/3ds/nimbus.3dsx", "/3ds/nimbus/nimbus.3dsx"],
        ),
    ] {
        let path = std::iter::once(target)
            .chain(aliases)
            .find(|p| root.join(&p[1..]).is_file())
            .unwrap_or(target);
        let mut item = file(root, id, label, path);
        if item.level == CheckLevel::Fix {
            item.level = CheckLevel::Info;
            item.detail = "This installer or launcher is absent. Either format works.".into();
            item.advice="Use Prepare SD if you still need the app. An installed CIA can be removed from the card.".into();
        }
        checks.push(item);
    }
    if root.join("luma/payloads/GodMode9.firm").is_file() {
        checks.push(note(
            "3ds.godmode9",
            "GodMode9",
            "/luma/payloads/GodMode9.firm",
            "Optional payload found.",
        ));
    }
    checks
}

pub(super) fn analyze_wii(root: &Path) -> Vec<SdCheck> {
    let mut layout = note(
        "wii.apps",
        "Homebrew Channel folder",
        "/apps",
        "Homebrew app folder found.",
    );
    layout.level = CheckLevel::Ok;
    if !root.join("apps").is_dir() {
        layout.level = CheckLevel::Fix;
        layout.detail = "Homebrew app folder missing.".into();
        layout.advice = "Prepare SD creates /apps and installs both apps.".into();
    }
    let mut checks = vec![layout];
    for (id, name, folder) in [
        ("wii.patcher", "OpenPak Wii Patcher", "openpak-wii-patcher"),
        (
            "wii.launcher",
            "OpenPak Wii Launcher",
            "openpak-wfc-launcher",
        ),
    ] {
        for (suffix, label, filename) in [
            ("", "", "boot.dol"),
            (".meta", " details", "meta.xml"),
            (".icon", " icon", "icon.png"),
        ] {
            checks.push(file(
                root,
                &format!("{id}{suffix}"),
                &format!("{name}{label}"),
                &format!("/apps/{folder}/{filename}"),
            ));
        }
    }
    let path = "/apps/openpak-wii-patcher/backup";
    let dir = root.join(&path[1..]);
    let mut backup = note(
        "wii.backup",
        "Network settings backup",
        path,
        "No backup found. The patcher creates one when you change settings on Wii.",
    );
    let names = ["config.dat.original", "config.dat.managed", "state.txt"];
    if names.iter().any(|n| dir.join(n).exists()) {
        if names[..2].iter().all(|n| {
            dir.join(n)
                .metadata()
                .is_ok_and(|m| m.is_file() && m.len() == 7004)
        }) && dir
            .join("state.txt")
            .metadata()
            .is_ok_and(|m| m.is_file() && m.len() > 0)
        {
            backup.level = CheckLevel::Ok;
            backup.detail =
                "Both settings files have the expected size and the setup record is present."
                    .into();
            backup.advice = "Use OpenPak Wii Patcher on the same Wii to restore settings.".into();
        } else {
            backup.level = CheckLevel::Review;
            backup.detail = "Network backup files are missing or have unexpected sizes.".into();
            backup.advice="Keep this folder private and recover a complete backup from the same Wii before changing settings.".into();
        }
    }
    checks.push(backup);
    checks
}

fn ds_backups(root: &Path) -> SdCheck {
    let mut check = note(
        "ds.backup",
        "Game backups",
        "/",
        "No patch records found in the card root, /roms/nds, /nds or /games.",
    );
    let mut count = 0;
    let mut incomplete = false;
    for folder in ["", "roms/nds", "nds", "games"] {
        let dir = if folder.is_empty() {
            root.to_owned()
        } else if let Ok(path) = checked_path(root, folder) {
            path
        } else {
            incomplete = true;
            continue;
        };
        if !dir.is_dir() || dir.is_symlink() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            incomplete = true;
            continue;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                incomplete = true;
                continue;
            };
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with("._") {
                continue;
            }
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".nds.openpak-tmp") {
                incomplete = true;
                continue;
            }
            if !lower.ends_with(".nds.original") && !lower.ends_with(".nds.openpak") {
                continue;
            }
            let Some((base, _)) = name.rsplit_once('.') else {
                continue;
            };
            if !["", ".original", ".openpak"].iter().all(|ext| {
                dir.join(format!("{base}{ext}"))
                    .symlink_metadata()
                    .is_ok_and(|m| m.is_file() && m.len() > 0)
            }) {
                incomplete = true;
            } else if lower.ends_with(".nds.original") {
                count += 1;
            }
        }
    }
    if incomplete {
        check.level = CheckLevel::Review;
        check.detail = "A game backup may be incomplete or a patch was interrupted.".into();
        check.advice="Keep the game, .original, .openpak and temporary files together. Make a separate backup before using the DS patcher.".into();
    } else if count > 0 {
        check.level = CheckLevel::Ok;
        check.detail =
            format!("{count} game backup sets found in common folders. Contents were not checked.");
        check.advice = "Choose Nintendo in OpenPak DS Patcher to restore a game.".into();
    }
    check
}

pub(super) fn analyze_ds(root: &Path) -> Vec<SdCheck> {
    let mut menu = note(
        "ds.menu",
        "DS launch options",
        "/",
        "No known menu found. Check that your flashcart or DSi menu can launch .nds files.",
    );
    let twilight = root.join("_nds/TWiLightMenu").is_dir();
    if flashcart(root) {
        menu.detail = "Flashcart menu detected. Check that it can launch .nds homebrew.".into();
    } else if twilight && root.join("BOOT.NDS").is_file() {
        menu.detail = "TWiLight Menu++ folder and BOOT.NDS found. Version was not checked.".into();
    } else {
        menu.level = CheckLevel::Review;
        if twilight {
            menu.detail =
                "TWiLight Menu++ folder found without BOOT.NDS. Check your launch method.".into();
        }
        menu.advice =
            "Set up TWiLight Menu++ or a compatible flashcart menu before launching the patcher."
                .into();
    }
    vec![
        file(
            root,
            "ds.patcher",
            "OpenPak DS Patcher",
            "/OpenPak-DS-Patcher.nds",
        ),
        menu,
        ds_backups(root),
    ]
}
