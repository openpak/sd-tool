use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Write};
use std::path::Path;

use chrono::Utc;
use sd_core::analyze::{CheckLevel, ConsoleKind, analyze_card, detect_console, sha256_hex};
use sd_core::manifest::{Artifact, ArtifactKind, ConsoleManifest, Manifest};
use sd_core::recover::{RecoveryAction, list_recovery_options, run_recovery};
use sd_core::report::{RedactedReport, format_text_report};
use sd_core::stage::{
    FailPoint, FileChangeKind, PrepareOptions, apply_stage_plan, apply_stage_plan_with_fault,
    build_stage_plan, verify_archive_entries,
};
use tempfile::TempDir;
use walkdir::WalkDir;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

fn put(root: &Path, rel: &str, data: &[u8]) {
    let full = root.join(rel);
    if let Some(p) = full.parent() {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(full, data).unwrap();
}

fn snapshot_tree(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut rows = Vec::new();
    for entry in WalkDir::new(root).into_iter().flatten() {
        if entry.path().is_file() {
            let rel = entry
                .path()
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            rows.push((rel, fs::read(entry.path()).unwrap()));
        }
    }
    rows.sort();
    rows
}

fn level_of(root: &Path, label: &str) -> CheckLevel {
    let manifest = Manifest::embedded().unwrap();
    let before = snapshot_tree(root);
    let res = analyze_card(root, Some(ConsoleKind::Switch), &manifest).unwrap();
    assert_eq!(
        before,
        snapshot_tree(root),
        "analyzer must never modify the SD card"
    );
    res.checks
        .into_iter()
        .find(|c| c.label == label)
        .unwrap_or_else(|| panic!("missing check {label}"))
        .level
}

fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut buf);
        let opts = SimpleFileOptions::default();
        for (name, data) in entries {
            zw.start_file(*name, opts).unwrap();
            zw.write_all(data).unwrap();
        }
        zw.finish().unwrap();
    }
    buf.into_inner()
}

/// Mirrors `platforms/switch/clients/switch-patcher/inspector/test.py` scenarios end-to-end.
#[test]
fn switch_analyzer_matches_inspector_parity() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    assert_eq!(level_of(root, "Atmosphere"), CheckLevel::Fix);
    assert_eq!(level_of(root, "Hekate"), CheckLevel::Info);
    assert_eq!(level_of(root, "Default hosts"), CheckLevel::Info);
    assert_eq!(level_of(root, "OpenPak package"), CheckLevel::Info);

    let state = "switch/openpak/system/";
    let boot = "bootloader/hekate_ipl.ini";
    put(
        root,
        "bootloader/ini/openpak.ini",
        b"[OpenPak (emuMMC)]\npkg3=atmosphere/package3-openpak\nemummcforce=1\n",
    );
    assert_eq!(level_of(root, "Hekate"), CheckLevel::Ok);

    let original = b"[config]\nautoboot=1\n[CFW]\npkg3=/Atmosphere/Package3\n";
    put(root, boot, original);
    put(root, "atmosphere/package3", b"bad");
    put(root, "atmosphere/package3-openpak", b"foreign");
    put(
        root,
        "atmosphere/hosts/default.txt",
        b"# >>> openpak >>>\n1.2.3.4 example.com\n# <<< openpak <<<\n",
    );
    put(
        root,
        "atmosphere/hosts/emummc.txt",
        b"127.0.0.1 *nintendo.*\n",
    );
    put(root, "atmosphere/hosts/emummc_123.txt.bak", b"saved");
    put(
        root,
        "exosphere.ini",
        b"[exosphere]\n;blank_prodinfo_sysmmc=1\n;blank_prodinfo_emummc=1\n",
    );

    assert_eq!(level_of(root, "Hekate"), CheckLevel::Ok);
    assert_eq!(level_of(root, "Default hosts"), CheckLevel::Ok);
    assert_eq!(level_of(root, "Other hosts"), CheckLevel::Ok);
    assert_eq!(level_of(root, "emuMMC hosts"), CheckLevel::Review);
    assert_eq!(level_of(root, "OpenPak package"), CheckLevel::Review);
    assert_eq!(level_of(root, "Atmosphere"), CheckLevel::Fix);
    assert_eq!(level_of(root, "PRODINFO sign-in"), CheckLevel::Info);

    // sysMMC blanking without fallback cert -> Review
    put(
        root,
        "exosphere.ini",
        b"[exosphere]\nblank_prodinfo_sysmmc=1\n;blank_prodinfo_emummc=1\n",
    );
    assert_eq!(level_of(root, "PRODINFO sign-in"), CheckLevel::Review);

    // Custom entries in hekate_ipl.ini stay OK; only corrupt/NUL hekate_ipl.ini is Fix.
    let mut custom_boot = original.to_vec();
    custom_boot.extend_from_slice(b"payload=custom.bin\n");
    put(root, boot, &custom_boot);
    assert_eq!(level_of(root, "Hekate"), CheckLevel::Ok);

    let mut corrupt_boot = original.to_vec();
    corrupt_boot.extend_from_slice(b"\0corrupt");
    put(root, boot, &corrupt_boot);
    put(
        root,
        "exosphere.ini",
        b"[exosphere]\r\nblank_prodinfo_emummc = 1 ; comment\r\n",
    );
    put(root, "atmosphere/hosts/default.txt", b"# >>> openpak >>>\n");
    put(root, "atmosphere/hosts/emummc_123.txt", b"");
    put(root, &format!("{state}certificate.managed"), b"old");
    put(
        root,
        "atmosphere/contents/0100000000000800/romfs/ssl_TrustedCerts.bdf",
        b"changed",
    );
    let mut kip = vec![0u8; 256];
    kip[0..4].copy_from_slice(b"KIP1");
    kip[0x10] = 1;
    kip[0x17] = 1;
    put(root, "atmosphere/kips/override.kip", &kip);

    assert_eq!(level_of(root, "Hekate"), CheckLevel::Fix);
    assert_eq!(level_of(root, "Certificates"), CheckLevel::Fix);
    assert_eq!(level_of(root, "Default hosts"), CheckLevel::Review);
    assert_eq!(level_of(root, "Other hosts"), CheckLevel::Review);
    assert_eq!(level_of(root, "PRODINFO sign-in"), CheckLevel::Review);
    assert_eq!(level_of(root, "Loader override"), CheckLevel::Review);

    // Adding OpenPak fallback client cert resolves PRODINFO blanking warning
    put(
        root,
        "atmosphere/config/openpak/ssl_client.pem",
        b"-----BEGIN CERTIFICATE-----\n",
    );
    put(
        root,
        "atmosphere/config/openpak/ssl_client_key.pem",
        b"-----BEGIN RSA PRIVATE KEY-----\n",
    );
    assert_eq!(level_of(root, "PRODINFO sign-in"), CheckLevel::Ok);

    // Oversize KIP does not match fusee header length -> Info
    let mut oversize_kip = kip.clone();
    oversize_kip.extend_from_slice(b"extra");
    put(root, "atmosphere/kips/override.kip", &oversize_kip);
    assert_eq!(level_of(root, "Loader override"), CheckLevel::Info);
}

#[test]
fn archive_validation_blocks_zip_slip_and_prefix_escape() {
    let zip_slip = make_zip(&[("../outside.txt", b"evil")]);
    let artifact = Artifact {
        id: "test-zip".into(),
        label: "Test".into(),
        kind: ArtifactKind::Zip,
        required: true,
        upstream: false,
        url: "https://example.invalid/test.zip".into(),
        sha256: sha256_hex(&zip_slip),
        size: zip_slip.len() as u64,
        target: "/".into(),
        allowed_prefixes: vec!["atmosphere/".into()],
    };
    assert!(verify_archive_entries(&artifact, &zip_slip).is_err());

    let outside_prefix = make_zip(&[("switch/other.nro", b"nope")]);
    assert!(verify_archive_entries(&artifact, &outside_prefix).is_err());

    let valid = make_zip(&[
        ("atmosphere/package3-openpak", b"pkg-bytes"),
        ("__MACOSX/._package3-openpak", b"junk"),
    ]);
    let items = verify_archive_entries(&artifact, &valid).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].0, "/atmosphere/package3-openpak");
}

#[test]
fn transactional_staging_rollback_and_offline_recovery() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    // Seed pre-existing files on SD.
    put(root, "atmosphere/package3-openpak", b"old-pkg");
    put(
        root,
        "switch/openpak/system/boot.original",
        b"[config]\n[CFW]\npkg3=atmosphere/package3\n",
    );
    put(root, "bootloader/hekate_ipl.ini", b"BROKEN INI");
    put(root, "atmosphere/._package3", b"appledouble");

    let zip_bytes = make_zip(&[
        ("atmosphere/package3-openpak", b"new-pkg-v2"),
        (
            "bootloader/ini/openpak.ini",
            b"[OpenPak (emuMMC)]\npkg3=atmosphere/package3-openpak\n",
        ),
    ]);
    let nsp_bytes = b"fake-nsp-content".to_vec();

    let mut consoles = BTreeMap::new();
    consoles.insert(
        "switch".to_string(),
        ConsoleManifest {
            installed_sha256: BTreeMap::new(),
            display_name: "Nintendo Switch".into(),
            required_filesystems: vec!["fat32".into()],
            supported_firmware: vec!["23.6.0".into()],
            switch_rules: Manifest::embedded().unwrap().switch_rules().ok().cloned(),
            wiiu_rules: None,
            artifacts: vec![
                Artifact {
                    id: "boot-zip".into(),
                    label: "Boot Zip".into(),
                    kind: ArtifactKind::Zip,
                    required: true,
                    upstream: false,
                    url: "https://example.invalid/boot.zip".into(),
                    sha256: sha256_hex(&zip_bytes),
                    size: zip_bytes.len() as u64,
                    target: "/".into(),
                    allowed_prefixes: vec!["atmosphere/".into(), "bootloader/".into()],
                },
                Artifact {
                    id: "patcher-nsp".into(),
                    label: "Patcher NSP".into(),
                    kind: ArtifactKind::File,
                    required: true,
                    upstream: false,
                    url: "https://example.invalid/patcher.nsp".into(),
                    sha256: sha256_hex(&nsp_bytes),
                    size: nsp_bytes.len() as u64,
                    target: "/switch/openpak/patcher.nsp".into(),
                    allowed_prefixes: vec!["switch/openpak/".into()],
                },
            ],
        },
    );

    let manifest = Manifest {
        schema_version: 1,
        manifest_id: "test-manifest".into(),
        generated_at: Utc::now(),
        expires_at: Utc::now() + chrono::Duration::days(30),
        consoles,
    };

    let mut blobs = BTreeMap::new();
    blobs.insert("boot-zip".into(), zip_bytes);
    blobs.insert("patcher-nsp".into(), nsp_bytes.clone());

    let opts = PrepareOptions {
        console: ConsoleKind::Switch,
        include_upstream: false,
        enforce_manifest_expiry: true,
    };
    let plan = build_stage_plan(root, &manifest, &opts, &blobs).unwrap();
    assert_eq!(plan.changes.len(), 3);
    assert_eq!(plan.changes[0].kind, FileChangeKind::Update);
    assert_eq!(plan.changes[1].kind, FileChangeKind::Add);
    assert_eq!(plan.changes[2].kind, FileChangeKind::Add);

    // Fault injection at every phase must leave the SD card untouched.
    for fp in [
        FailPoint::AfterBackup,
        FailPoint::AfterStage,
        FailPoint::DuringCommit(1),
    ] {
        assert!(apply_stage_plan_with_fault(root, &plan, Some(fp)).is_err());
        assert_eq!(
            fs::read(root.join("atmosphere/package3-openpak")).unwrap(),
            b"old-pkg"
        );
        assert!(!root.join("bootloader/ini/openpak.ini").exists());
        assert!(!root.join("switch/openpak/patcher.nsp").exists());
    }

    // A changed target invalidates the plan before any backup or write.
    let other = TempDir::new().unwrap();
    assert!(apply_stage_plan(other.path(), &plan).is_err());
    put(root, "atmosphere/package3-openpak", b"edited");
    assert!(apply_stage_plan(root, &plan).is_err());
    assert_eq!(
        fs::read(root.join("atmosphere/package3-openpak")).unwrap(),
        b"edited"
    );
    put(root, "atmosphere/package3-openpak", b"old-pkg");

    // Real commit succeeds and writes receipt.
    let receipt = apply_stage_plan(root, &plan).unwrap();
    assert_eq!(
        fs::read(root.join("atmosphere/package3-openpak")).unwrap(),
        b"new-pkg-v2"
    );
    assert_eq!(
        fs::read(root.join("switch/openpak/patcher.nsp")).unwrap(),
        nsp_bytes
    );

    // A missing or corrupt original must fail before removing any new file.
    let backup = root.join(receipt.entries[0].backup_rel_path.as_ref().unwrap());
    let action = RecoveryAction::RevertReceipt {
        receipt_id: receipt.receipt_id.clone(),
    };
    fs::remove_file(&backup).unwrap();
    assert!(run_recovery(root, &action).is_err());
    fs::write(&backup, b"broken").unwrap();
    assert!(run_recovery(root, &action).is_err());
    assert!(root.join("switch/openpak/patcher.nsp").exists());
    let journal = root.join(sd_core::stage::JOURNAL_FILE);
    let mut interrupted = receipt.clone();
    interrupted.state = sd_core::JournalState::Verified;
    fs::write(&journal, serde_json::to_vec(&interrupted).unwrap()).unwrap();
    assert!(run_recovery(root, &RecoveryAction::RollbackInterruptedJournal).is_err());
    assert!(journal.exists());
    fs::remove_file(journal).unwrap();
    fs::write(&backup, b"old-pkg").unwrap();

    // User manually edits openpak.ini afterwards -> revert must keep that user edit!
    put(root, "bootloader/ini/openpak.ini", b"user-custom-edit");
    let res = run_recovery(
        root,
        &RecoveryAction::RevertReceipt {
            receipt_id: receipt.receipt_id.clone(),
        },
    )
    .unwrap();
    assert!(
        res.summary
            .contains("1 user-modified file(s) kept untouched")
    );
    assert_eq!(
        fs::read(root.join("atmosphere/package3-openpak")).unwrap(),
        b"old-pkg"
    );
    assert_eq!(
        fs::read(root.join("bootloader/ini/openpak.ini")).unwrap(),
        b"user-custom-edit"
    );
    assert!(!root.join("switch/openpak/patcher.nsp").exists());

    // Offline recovery: restore boot.original & clean ._ AppleDouble file.
    let options = list_recovery_options(root);
    assert!(
        options
            .iter()
            .any(|o| o.action == RecoveryAction::RestoreHekateOriginal)
    );
    assert!(
        options
            .iter()
            .any(|o| o.action == RecoveryAction::FixMacOsAttributes)
    );
    run_recovery(root, &RecoveryAction::RestoreHekateOriginal).unwrap();
    assert_eq!(
        fs::read(root.join("bootloader/hekate_ipl.ini")).unwrap(),
        b"[config]\n[CFW]\npkg3=atmosphere/package3\n"
    );
    run_recovery(root, &RecoveryAction::FixMacOsAttributes).unwrap();
    assert!(!root.join("atmosphere/._package3").exists());
}

#[test]
fn redacted_report_never_leaks_local_paths() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    put(root, "wiiu/environments/aroma/dummy", b"1");
    assert_eq!(detect_console(root), Some(ConsoleKind::WiiU));

    let manifest = Manifest::embedded().unwrap();
    let analysis = analyze_card(root, None, &manifest).unwrap();
    let text = format_text_report(&analysis);
    let json = serde_json::to_string(&RedactedReport::from_analysis(&analysis)).unwrap();

    let local_path_str = root.display().to_string();
    assert!(!text.contains(&local_path_str));
    assert!(!json.contains(&local_path_str));
    assert!(text.contains("Wii U"));
}

#[test]
fn wiiu_analyzer_staging_and_offline_recovery() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let manifest = Manifest::embedded().unwrap();

    // Missing EnvironmentLoader & Aroma -> Fix
    let initial = analyze_card(root, Some(ConsoleKind::WiiU), &manifest).unwrap();
    let find_level = |res: &sd_core::AnalysisResult, id: &str| {
        res.checks
            .iter()
            .find(|c| c.id == id)
            .unwrap_or_else(|| panic!("missing check {id}"))
            .level
    };
    assert_eq!(find_level(&initial, "wiiu.env_loader"), CheckLevel::Fix);
    assert_eq!(find_level(&initial, "wiiu.aroma"), CheckLevel::Fix);
    assert_eq!(find_level(&initial, "wiiu.patcher"), CheckLevel::Info);

    // Stage upstream EnvironmentLoader + Aroma + OpenPak Wii U Patcher via transactional stager.
    let env_zip = make_zip(&[("wiiu/payload.rpx", b"env-loader")]);
    let aroma_zip = make_zip(&[
        ("wiiu/environments/aroma/root.rpx", b"root"),
        (
            "wiiu/environments/aroma/modules/setup/00_mocha.rpx",
            b"mocha",
        ),
        (
            "wiiu/environments/aroma/modules/setup/10_wums_loader.rpx",
            b"wums",
        ),
        (
            "wiiu/environments/aroma/modules/PluginBackend.wms",
            b"backend",
        ),
        (
            "wiiu/environments/aroma/modules/AromaBaseModule.wms",
            b"base",
        ),
    ]);
    let wuhb_bytes = b"openpak-wiiu-patcher-wuhb".to_vec();
    let mod_bytes = b"openpak-module-wms".to_vec();
    let plug_bytes = b"openpak-plugin-wps".to_vec();

    let mut consoles = BTreeMap::new();
    consoles.insert(
        "wiiu".to_string(),
        ConsoleManifest {
            installed_sha256: BTreeMap::new(),
            display_name: "Wii U".into(),
            required_filesystems: vec!["fat32".into()],
            supported_firmware: vec!["5.5.5".into(), "5.5.6".into()],
            switch_rules: None,
            wiiu_rules: Some(sd_core::WiiURules {
                patcher_label: "OpenPak Wii U Patcher (test)".into(),
                patcher_wuhb_sha256: sha256_hex(&wuhb_bytes),
                module_wms_sha256: sha256_hex(&mod_bytes),
                plugin_wps_sha256: sha256_hex(&plug_bytes),
            }),
            artifacts: vec![
                Artifact {
                    id: "openpak-wiiu-patcher".into(),
                    label: "Patcher".into(),
                    kind: ArtifactKind::File,
                    required: true,
                    upstream: false,
                    url: "https://example.invalid/patcher.wuhb".into(),
                    sha256: sha256_hex(&wuhb_bytes),
                    size: wuhb_bytes.len() as u64,
                    target: "/wiiu/apps/OpenPak-Wii-U-Patcher.wuhb".into(),
                    allowed_prefixes: vec!["wiiu/apps/".into()],
                },
                Artifact {
                    id: "upstream-env".into(),
                    label: "EnvLoader".into(),
                    kind: ArtifactKind::Zip,
                    required: false,
                    upstream: true,
                    url: "https://example.invalid/env.zip".into(),
                    sha256: sha256_hex(&env_zip),
                    size: env_zip.len() as u64,
                    target: "/".into(),
                    allowed_prefixes: vec!["wiiu/".into()],
                },
                Artifact {
                    id: "upstream-aroma".into(),
                    label: "Aroma".into(),
                    kind: ArtifactKind::Zip,
                    required: false,
                    upstream: true,
                    url: "https://example.invalid/aroma.zip".into(),
                    sha256: sha256_hex(&aroma_zip),
                    size: aroma_zip.len() as u64,
                    target: "/".into(),
                    allowed_prefixes: vec!["wiiu/".into()],
                },
            ],
        },
    );
    let test_manifest = Manifest {
        schema_version: 1,
        manifest_id: "wiiu-test".into(),
        generated_at: Utc::now(),
        expires_at: Utc::now() + chrono::Duration::days(30),
        consoles,
    };

    let mut blobs = BTreeMap::new();
    blobs.insert("openpak-wiiu-patcher".into(), wuhb_bytes);
    blobs.insert("upstream-env".into(), env_zip);
    blobs.insert("upstream-aroma".into(), aroma_zip);

    let plan = build_stage_plan(
        root,
        &test_manifest,
        &PrepareOptions {
            console: ConsoleKind::WiiU,
            include_upstream: true,
            enforce_manifest_expiry: true,
        },
        &blobs,
    )
    .unwrap();
    apply_stage_plan(root, &plan).unwrap();

    // Activate OpenPak Aroma module/plugin + backups + autoboot + cached redirects + competing Pretendo plugin + disabled flag.
    put(root, "wiiu/environments/default.cfg", b"aroma\n");
    put(
        root,
        "wiiu/environments/aroma/modules/Inkay-openpak.wms",
        &mod_bytes,
    );
    put(
        root,
        "wiiu/environments/aroma/plugins/Inkay-openpak.wps",
        &plug_bytes,
    );
    put(root, "wiiu/openpak/system/module.managed", &mod_bytes);
    put(root, "wiiu/openpak/system/module.absent", b"");
    put(root, "wiiu/openpak/system/plugin.managed", &plug_bytes);
    put(root, "wiiu/openpak/system/plugin.original", b"USER_ORIG");
    put(root, "wiiu/openpak/system/config.flag-was-off", b"");
    put(
        root,
        "wiiu/environments/aroma/plugins/Inkay.wps",
        b"pretendo-inkay",
    );
    put(
        root,
        "wiiu/environments/aroma/plugins/config/inkay.json",
        br#"{"storageitems":{"connect_to_network":false}}"#,
    );
    put(
        root,
        "wiiu/openpak/redirects.json",
        br#"{"version":18,"payload":{"all":["openpak.org"]}}"#,
    );

    assert_eq!(detect_console(root), Some(ConsoleKind::WiiU));
    let scanned = analyze_card(root, None, &test_manifest).unwrap();
    assert_eq!(find_level(&scanned, "wiiu.env_loader"), CheckLevel::Ok);
    assert_eq!(find_level(&scanned, "wiiu.aroma"), CheckLevel::Ok);
    assert_eq!(find_level(&scanned, "wiiu.autoboot"), CheckLevel::Ok);
    assert_eq!(find_level(&scanned, "wiiu.patcher"), CheckLevel::Ok);
    assert_eq!(find_level(&scanned, "wiiu.module"), CheckLevel::Ok);
    assert_eq!(find_level(&scanned, "wiiu.plugin"), CheckLevel::Ok);
    assert_eq!(find_level(&scanned, "wiiu.foreign_inkay"), CheckLevel::Fix);
    assert_eq!(
        find_level(&scanned, "wiiu.inkay_config"),
        CheckLevel::Review
    );
    assert_eq!(find_level(&scanned, "wiiu.redirects"), CheckLevel::Ok);

    // Offline recovery: park competing Pretendo Inkay & enable connect_to_network.
    let opts = list_recovery_options(root);
    assert!(
        opts.iter()
            .any(|o| matches!(o.action, RecoveryAction::ParkForeignWiiUInkay { .. }))
    );
    assert!(
        opts.iter()
            .any(|o| o.action == RecoveryAction::EnableWiiUInkayFlag)
    );
    assert!(
        opts.iter()
            .any(|o| o.action == RecoveryAction::RestoreWiiUNintendo)
    );

    run_recovery(
        root,
        &RecoveryAction::ParkForeignWiiUInkay {
            rel_path: "wiiu/environments/aroma/plugins/Inkay.wps".into(),
        },
    )
    .unwrap();
    run_recovery(root, &RecoveryAction::EnableWiiUInkayFlag).unwrap();

    let clean = analyze_card(root, None, &test_manifest).unwrap();
    assert_eq!(find_level(&clean, "wiiu.foreign_inkay"), CheckLevel::Ok);
    assert_eq!(find_level(&clean, "wiiu.inkay_config"), CheckLevel::Ok);

    // Externally tampered module triggers Fix (Backup.cpp parity).
    put(
        root,
        "wiiu/environments/aroma/modules/Inkay-openpak.wms",
        b"TAMPERED",
    );
    let tampered = analyze_card(root, None, &test_manifest).unwrap();
    assert_eq!(find_level(&tampered, "wiiu.module"), CheckLevel::Fix);

    // Offline switch back to Nintendo restores plugin.original, removes module (.absent),
    // and flips connect_to_network back to false because config.flag-was-off existed.
    run_recovery(root, &RecoveryAction::RestoreWiiUNintendo).unwrap();
    assert!(
        !root
            .join("wiiu/environments/aroma/modules/Inkay-openpak.wms")
            .exists()
    );
    assert_eq!(
        fs::read(root.join("wiiu/environments/aroma/plugins/Inkay-openpak.wps")).unwrap(),
        b"USER_ORIG"
    );
    assert_eq!(
        sd_core::analyze::read_wiiu_inkay_connect_flag(root),
        Some(false)
    );
}

#[test]
fn blank_cards_and_probe_collisions() {
    let card = TempDir::new().unwrap();
    let root = card.path();
    put(root, ".openpak-sd-write-check", b"mine");
    sd_core::drives::verify_writable_for_stage(root).unwrap();
    assert_eq!(
        fs::read(root.join(".openpak-sd-write-check")).unwrap(),
        b"mine"
    );
    assert!(analyze_card(root, None, &Manifest::embedded().unwrap()).is_err());
}

#[test]
fn snapshot_roundtrip_and_preflight() {
    use sd_core::snapshot::{backup, restore};
    let card = TempDir::new().unwrap();
    let pc = TempDir::new().unwrap();
    let dest = TempDir::new().unwrap();
    put(card.path(), "switch/test", b"data");
    fs::create_dir(card.path().join("empty")).unwrap();
    assert!(backup(card.path(), card.path()).is_err());
    let snapshot = backup(card.path(), pc.path()).unwrap();
    assert_eq!(restore(&snapshot, dest.path()).unwrap(), 1);
    assert!(dest.path().join("empty").is_dir());
    assert_eq!(snapshot_tree(card.path()), snapshot_tree(dest.path()));
    assert!(restore(&snapshot, dest.path()).is_err());
    put(&snapshot, "files/switch/test", b"changed");
    let empty = TempDir::new().unwrap();
    assert!(restore(&snapshot, empty.path()).is_err());
    assert_eq!(fs::read_dir(empty.path()).unwrap().count(), 0);
}

#[cfg(unix)]
#[test]
fn snapshot_rejects_links() {
    let card = TempDir::new().unwrap();
    let pc = TempDir::new().unwrap();
    std::os::unix::fs::symlink(pc.path(), card.path().join("link")).unwrap();
    assert!(sd_core::snapshot::backup(card.path(), pc.path()).is_err());
}

#[test]
fn preview_profiles_distinguish_unknown_binaries_from_verified_files() {
    let manifest = Manifest::embedded().unwrap();
    for (console, path, id) in [
        (
            ConsoleKind::Wii,
            "apps/openpak-wii-patcher/boot.dol",
            "wii.patcher",
        ),
        (
            ConsoleKind::Wii,
            "apps/openpak-wfc-launcher/boot.dol",
            "wii.launcher",
        ),
        (
            ConsoleKind::ThreeDs,
            "3ds/OpenPak-3DS-Patcher.3dsx",
            "3ds.homebrew",
        ),
        (ConsoleKind::Ds, "OpenPak-DS-Patcher.nds", "ds.patcher"),
    ] {
        let card = TempDir::new().unwrap();
        put(card.path(), path, b"different release");
        let analysis = analyze_card(card.path(), Some(console), &manifest).unwrap();
        assert_eq!(
            analysis.checks.iter().find(|c| c.id == id).unwrap().level,
            CheckLevel::Review
        );
    }
}

fn profile_level(root: &Path, id: &str) -> CheckLevel {
    analyze_card(root, None, &Manifest::embedded().unwrap())
        .unwrap()
        .checks
        .into_iter()
        .find(|c| c.id == id)
        .unwrap()
        .level
}

#[test]
fn three_ds_manual_install_and_restore_records() {
    let card = TempDir::new().unwrap();
    let root = card.path();
    put(root, "cias/nimbus.cia", b"manual");
    assert_eq!(detect_console(root), Some(ConsoleKind::ThreeDs));
    let mut m = Manifest::embedded().unwrap();
    m.consoles.get_mut("3ds").unwrap().artifacts[0].sha256 = sha256_hex(b"manual");
    let scan = analyze_card(root, None, &m).unwrap();
    assert!(
        scan.checks
            .iter()
            .any(|c| c.id == "3ds.patcher" && c.level == CheckLevel::Ok)
    );
    assert_eq!(profile_level(root, "3ds.luma_config"), CheckLevel::Review);
    put(
        root,
        "luma/config.ini",
        b"[boot]\r\nenable_external_firm_and_modules=1\r\nenable_game_patching = 1 ; enabled\r\n",
    );
    assert_eq!(profile_level(root, "3ds.luma_config"), CheckLevel::Ok);
    put(
        root,
        "luma/config.ini",
        b"enable_external_firm_and_modules=1\nenable_game_patching=1\nenable_game_patching=0",
    );
    assert_eq!(profile_level(root, "3ds.luma_config"), CheckLevel::Review);
    put(root, "3ds/openpak/system/plugin.managed", b"new");
    assert_eq!(profile_level(root, "3ds.backup"), CheckLevel::Info);
    put(root, "3ds/openpak/system/plugin.absent", b"");
    assert_eq!(profile_level(root, "3ds.backup"), CheckLevel::Review);
    put(root, "3ds/openpak/system/plugin.previous", b"previous");
    put(root, "luma/plugins/nimbus.3gx", b"previous");
    assert_eq!(profile_level(root, "3ds.backup"), CheckLevel::Ok);
    put(root, "3ds/openpak/system/plugin.original", b"original");
    assert_eq!(profile_level(root, "3ds.backup"), CheckLevel::Review);
}

#[test]
fn wii_apps_and_private_backup() {
    let card = TempDir::new().unwrap();
    let root = card.path();
    let dir = "apps/openpak-wii-patcher/backup";
    put(root, &format!("{dir}/config.dat.original"), &[1; 7004]);
    assert_eq!(profile_level(root, "wii.backup"), CheckLevel::Review);
    put(root, &format!("{dir}/config.dat.managed"), &[2; 7004]);
    put(root, &format!("{dir}/state.txt"), b"private");
    assert_eq!(profile_level(root, "wii.backup"), CheckLevel::Ok);
    assert_eq!(profile_level(root, "wii.launcher.icon"), CheckLevel::Fix);
    put(root, "apps/openpak-wfc-launcher/icon.png", b"changed");
    assert_eq!(profile_level(root, "wii.launcher.icon"), CheckLevel::Review);
    let scan = analyze_card(root, None, &Manifest::embedded().unwrap()).unwrap();
    assert!(!format_text_report(&scan).contains("private"));
}

#[test]
fn ds_menu_and_private_game_records() {
    let card = TempDir::new().unwrap();
    let root = card.path();
    put(root, "_DS_MENU.DAT", b"menu");
    assert_eq!(detect_console(root), Some(ConsoleKind::Ds));
    assert_eq!(profile_level(root, "ds.menu"), CheckLevel::Info);
    fs::remove_file(root.join("_DS_MENU.DAT")).unwrap();
    fs::create_dir_all(root.join("_nds/TWiLightMenu")).unwrap();
    assert_eq!(profile_level(root, "ds.menu"), CheckLevel::Review);
    put(root, "BOOT.NDS", b"menu");
    assert_eq!(profile_level(root, "ds.menu"), CheckLevel::Info);
    put(root, "roms/nds/secret.nds.original", b"saved");
    assert_eq!(profile_level(root, "ds.backup"), CheckLevel::Review);
    put(root, "roms/nds/secret.nds", b"game");
    put(root, "roms/nds/secret.nds.openpak", b"state");
    assert_eq!(profile_level(root, "ds.backup"), CheckLevel::Ok);
    put(root, "roms/nds/secret.nds.openpak-tmp", b"temp");
    assert_eq!(profile_level(root, "ds.backup"), CheckLevel::Review);
    let scan = analyze_card(root, None, &Manifest::embedded().unwrap()).unwrap();
    assert!(!format_text_report(&scan).contains("secret"));
    assert_eq!(
        fs::read(root.join("roms/nds/secret.nds.original")).unwrap(),
        b"saved"
    );
}

#[test]
fn upstream_atmosphere_preserves_custom_hbmenu_such_as_sphaira() {
    fn make_nro(title: &str, author: &str, extra: &[u8]) -> Vec<u8> {
        let nro_size: usize = 0x100;
        let nacp_rel: usize = 0x40;
        let nacp_size: usize = 0x4000;
        let mut buf = vec![0u8; nro_size + nacp_rel + nacp_size + extra.len()];
        buf[0x10..0x14].copy_from_slice(b"NRO0");
        buf[0x18..0x1c].copy_from_slice(&(nro_size as u32).to_le_bytes());
        buf[nro_size..nro_size + 4].copy_from_slice(b"ASET");
        buf[nro_size + 24..nro_size + 32].copy_from_slice(&(nacp_rel as u64).to_le_bytes());
        buf[nro_size + 32..nro_size + 40].copy_from_slice(&(nacp_size as u64).to_le_bytes());
        let nacp = nro_size + nacp_rel;
        buf[nacp..nacp + title.len()].copy_from_slice(title.as_bytes());
        buf[nacp + 0x200..nacp + 0x200 + author.len()].copy_from_slice(author.as_bytes());
        buf[nro_size + nacp_rel + nacp_size..].copy_from_slice(extra);
        buf
    }

    let stock_new = make_nro("nx-hbmenu", "switchbrew", b"v3.6.1");
    let stock_old = make_nro("nx-hbmenu", "switchbrew", b"v3.5.1");
    let sphaira = make_nro("sphaira", "TotalJustice", b"sphaira-custom");

    let zip_bytes = make_zip(&[
        ("atmosphere/package3", b"stock-pkg3"),
        ("hbmenu.nro", &stock_new),
    ]);

    let mut consoles = BTreeMap::new();
    consoles.insert(
        "switch".into(),
        ConsoleManifest {
            installed_sha256: BTreeMap::new(),
            display_name: "Nintendo Switch".into(),
            required_filesystems: vec!["fat32".into()],
            supported_firmware: vec!["23.6.0".into()],
            switch_rules: None,
            wiiu_rules: None,
            artifacts: vec![Artifact {
                id: "upstream-atmosphere".into(),
                label: "Official Atmosphère".into(),
                kind: ArtifactKind::Zip,
                required: false,
                upstream: true,
                url: "https://example.invalid/ams.zip".into(),
                sha256: sha256_hex(&zip_bytes),
                size: zip_bytes.len() as u64,
                target: "/".into(),
                allowed_prefixes: vec!["atmosphere/".into(), "hbmenu.nro".into()],
            }],
        },
    );
    let manifest = Manifest {
        schema_version: 1,
        manifest_id: "hbmenu-test".into(),
        generated_at: Utc::now(),
        expires_at: Utc::now() + chrono::Duration::days(30),
        consoles,
    };
    let mut blobs = BTreeMap::new();
    blobs.insert("upstream-atmosphere".into(), zip_bytes);
    let opts = PrepareOptions {
        console: ConsoleKind::Switch,
        include_upstream: true,
        enforce_manifest_expiry: true,
    };

    // Case 1: Existing Sphaira at /hbmenu.nro must be preserved untouched.
    let card_sphaira = TempDir::new().unwrap();
    put(card_sphaira.path(), "hbmenu.nro", &sphaira);
    let plan = build_stage_plan(card_sphaira.path(), &manifest, &opts, &blobs).unwrap();
    let hb_change = plan
        .changes
        .iter()
        .find(|c| c.sd_path == "/hbmenu.nro")
        .unwrap();
    assert_eq!(hb_change.kind, FileChangeKind::Preserved);
    assert!(hb_change.note.as_deref().unwrap().contains("Sphaira"));
    apply_stage_plan(card_sphaira.path(), &plan).unwrap();
    assert_eq!(
        fs::read(card_sphaira.path().join("hbmenu.nro")).unwrap(),
        sphaira
    );
    assert_eq!(
        fs::read(card_sphaira.path().join("atmosphere/package3")).unwrap(),
        b"stock-pkg3"
    );

    // Case 2: Older stock nx-hbmenu updates normally.
    let card_stock = TempDir::new().unwrap();
    put(card_stock.path(), "hbmenu.nro", &stock_old);
    let plan = build_stage_plan(card_stock.path(), &manifest, &opts, &blobs).unwrap();
    let hb_change = plan
        .changes
        .iter()
        .find(|c| c.sd_path == "/hbmenu.nro")
        .unwrap();
    assert_eq!(hb_change.kind, FileChangeKind::Update);
    apply_stage_plan(card_stock.path(), &plan).unwrap();
    assert_eq!(
        fs::read(card_stock.path().join("hbmenu.nro")).unwrap(),
        stock_new
    );

    // Case 3: Fresh card with no /hbmenu.nro installs stock hbmenu normally.
    let card_fresh = TempDir::new().unwrap();
    let plan = build_stage_plan(card_fresh.path(), &manifest, &opts, &blobs).unwrap();
    let hb_change = plan
        .changes
        .iter()
        .find(|c| c.sd_path == "/hbmenu.nro")
        .unwrap();
    assert_eq!(hb_change.kind, FileChangeKind::Add);
    apply_stage_plan(card_fresh.path(), &plan).unwrap();
    assert_eq!(
        fs::read(card_fresh.path().join("hbmenu.nro")).unwrap(),
        stock_new
    );
}

#[test]
fn remove_openpak_hekate_block_preserves_user_entries_and_restores_autoboot() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let original = b"[config]\nautoboot=1\nautoboot_list=0\n\n[CFW]\npkg3=atmosphere/package3\n\n[Vista]\npkg3=atmosphere/package3-xenosphere\n";
    let with_openpak = b"[config]\nautoboot=3\nautoboot_list=0\n\n[CFW]\npkg3=atmosphere/package3\n\n[Vista]\npkg3=atmosphere/package3-xenosphere\n\n# OpenPak start\n[OpenPak (emuMMC)]\npkg3=atmosphere/package3-openpak\nemummcforce=1\n# OpenPak end\n";

    put(root, "bootloader/hekate_ipl.ini", with_openpak);
    put(root, "switch/openpak/system/autoboot.original", b"1 0\n");

    let opts = list_recovery_options(root);
    assert!(
        opts.iter()
            .any(|o| o.action == RecoveryAction::RemoveOpenPakHekateEntry)
    );
    assert_eq!(level_of(root, "Hekate"), CheckLevel::Ok);

    let res = run_recovery(root, &RecoveryAction::RemoveOpenPakHekateEntry).unwrap();
    assert!(res.backup_path.is_some());
    assert_eq!(
        fs::read(root.join("bootloader/hekate_ipl.ini")).unwrap(),
        original
    );
    assert!(
        !root
            .join("switch/openpak/system/autoboot.original")
            .exists()
    );
}
