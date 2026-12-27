use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use sd_core::analyze::{CheckLevel, ConsoleKind, analyze_card};
use sd_core::drives::{clean_attributes, list_removable_drives};
use sd_core::manifest::Manifest;
use sd_core::recover::{RecoveryAction, list_recovery_options, run_recovery};
use sd_core::report::{RedactedReport, format_text_report};
use sd_core::stage::{
    FileChangeKind, PrepareOptions, apply_stage_plan, build_stage_plan, fetch_artifact_bytes,
};

#[derive(Parser)]
#[command(
    name = "openpak-sd",
    version,
    about = "OpenPak SD Card Tool — analyze, prepare, and recover console SD cards"
)]
struct Cli {
    /// Optional path to a custom sd-manifest.json (defaults to the embedded manifest)
    #[arg(long, global = true)]
    manifest: Option<PathBuf>,
    /// Detached signature over the exact custom manifest bytes
    #[arg(long, global = true, requires = "manifest")]
    signature: Option<PathBuf>,
    /// Independently trusted 32-byte Ed25519 public key file
    #[arg(long, global = true, requires = "manifest")]
    trusted_key: Option<PathBuf>,
    /// Fetch and verify the latest signed official catalog before running
    #[arg(long, global = true, conflicts_with = "manifest")]
    refresh_manifest: bool,
    /// Skip automatic remote catalog refresh during online Prepare
    #[arg(long, global = true)]
    no_refresh: bool,

    /// Output JSON where supported
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Copy a card to a new verified snapshot under an existing folder
    Backup { path: PathBuf, parent: PathBuf },
    /// Verify a snapshot and restore to an empty card or folder
    Restore {
        snapshot: PathBuf,
        destination: PathBuf,
    },
    /// List removable drives detected on this computer
    Drives,

    /// Scan an SD card or folder (strictly read-only)
    Scan {
        /// Path to the mounted SD card root or local folder
        path: PathBuf,
        /// Console type (switch, wiiu, 3ds, wii, ds); auto-detected if omitted
        #[arg(long)]
        console: Option<String>,
    },

    /// Generate a strictly redacted support report
    Report {
        path: PathBuf,
        #[arg(long)]
        console: Option<String>,
        /// Optional output file path (prints to stdout if omitted)
        #[arg(short, long)]
        out: Option<PathBuf>,
    },

    /// Prepare or update OpenPak files on an SD card (file-level, backed up)
    Prepare {
        path: PathBuf,
        /// Console type (switch, wiiu, 3ds, wii, ds)
        #[arg(long)]
        console: String,
        /// Also download and stage official upstream open-source CFW files
        #[arg(long)]
        include_upstream: bool,
        /// Preview all planned changes without writing to the SD card
        #[arg(long)]
        dry_run: bool,
        /// Read verified downloads from a folder using artifact IDs as filenames
        #[arg(long)]
        offline_dir: Option<PathBuf>,
        /// Also install a specific optional component by manifest ID (repeatable)
        #[arg(long)]
        component: Vec<String>,
    },

    /// List or execute offline PC recovery actions
    Recover {
        path: PathBuf,
        /// Run a specific recovery action by index from `recover <path>`
        #[arg(long)]
        apply: Option<usize>,
    },

    /// Remove macOS ._* / .DS_Store files and clear FAT archive bits under managed directories
    FixAttributes { path: PathBuf },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn load_manifest(cli: &Cli, auto_refresh: bool) -> sd_core::Result<Manifest> {
    if let Some(path) = &cli.manifest {
        let (Some(sig), Some(key)) = (&cli.signature, &cli.trusted_key) else {
            return Err(sd_core::SdError::Signature(
                "Custom manifests require --signature and --trusted-key".into(),
            ));
        };
        let read = |p: &PathBuf| {
            std::fs::read(p).map_err(|e| sd_core::SdError::io(p.display().to_string(), e))
        };
        let public_key: [u8; 32] = read(key)?.try_into().map_err(|_| {
            sd_core::SdError::Signature("Expected a raw 32-byte trusted public key".into())
        })?;
        return Manifest::verify_and_parse(
            &read(path)?,
            &read(sig)?,
            &public_key,
            chrono::Utc::now(),
            true,
        );
    }
    if cli.refresh_manifest {
        let refreshed = Manifest::refresh_latest()?;
        if !cli.json {
            eprintln!("Using signed catalog {}.", refreshed.manifest.manifest_id);
        }
        return Ok(refreshed.manifest);
    }
    if auto_refresh && !cli.no_refresh {
        let (manifest, _source, warn) = Manifest::refresh_or_fallback();
        if let Some(reason) = warn
            && !cli.json
        {
            eprintln!(
                "Note: could not refresh remote catalog ({reason}); using local catalog {}.",
                manifest.manifest_id
            );
        }
        return Ok(manifest);
    }
    Manifest::load_default()
}

fn parse_console_arg(raw: &str) -> sd_core::Result<ConsoleKind> {
    ConsoleKind::parse(raw).ok_or_else(|| sd_core::SdError::UnsupportedConsole(raw.into()))
}

fn run(cli: Cli) -> sd_core::Result<ExitCode> {
    let auto_refresh = matches!(
        &cli.command,
        Commands::Prepare {
            offline_dir: None,
            ..
        }
    );
    let catalog = load_manifest(&cli, auto_refresh)?;
    match cli.command {
        Commands::Backup { path, parent } => {
            println!("{}", sd_core::snapshot::backup(&path, &parent)?.display());
            Ok(ExitCode::SUCCESS)
        }
        Commands::Restore {
            snapshot,
            destination,
        } => {
            println!(
                "Verified and restored {} files",
                sd_core::snapshot::restore(&snapshot, &destination)?
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::Drives => {
            let drives = list_removable_drives();
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&drives).unwrap());
            } else if drives.is_empty() {
                println!("No removable drives detected.");
            } else {
                for d in drives {
                    let avail_gb = d.available_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
                    let total_gb = d.total_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
                    println!(
                        "{}  [{}]  {:.2}/{:.2} GiB free  ({}{})",
                        d.mount_point.display(),
                        d.filesystem,
                        avail_gb,
                        total_gb,
                        d.name,
                        if d.read_only { ", read-only" } else { "" }
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Scan { path, console } => {
            let manifest = catalog;
            let explicit = match console.as_deref() {
                Some(c) => Some(parse_console_arg(c)?),
                None => None,
            };
            let analysis = analyze_card(&path, explicit, &manifest)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&analysis).unwrap());
            } else {
                println!(
                    "OpenPak SD Tool — {} ({})",
                    analysis.console.display_name(),
                    if analysis.auto_detected {
                        "auto-detected"
                    } else {
                        "selected"
                    }
                );
                println!(
                    "Summary: {} OK, {} Review, {} Fix\n",
                    analysis.ok_count(),
                    analysis.review_count(),
                    analysis.fix_count()
                );
                for c in &analysis.checks {
                    println!("[{:6}] {} ({})", c.level.label(), c.label, c.path);
                    println!("         {}", c.detail);
                    if c.level >= CheckLevel::Review {
                        println!("         Advice: {}", c.advice);
                    }
                }
            }
            if analysis.fix_count() > 0 {
                Ok(ExitCode::from(2))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }

        Commands::Report { path, console, out } => {
            let manifest = catalog;
            let explicit = match console.as_deref() {
                Some(c) => Some(parse_console_arg(c)?),
                None => None,
            };
            let analysis = analyze_card(&path, explicit, &manifest)?;
            let rendered = if cli.json {
                serde_json::to_string_pretty(&RedactedReport::from_analysis(&analysis)).unwrap()
            } else {
                format_text_report(&analysis)
            };
            if let Some(dest) = out {
                std::fs::write(&dest, &rendered)
                    .map_err(|e| sd_core::SdError::io(dest.display().to_string(), e))?;
                println!("Saved redacted report to {}", dest.display());
            } else {
                print!("{rendered}");
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Prepare {
            path,
            console,
            include_upstream,
            dry_run,
            offline_dir,
            component,
        } => {
            let mut manifest = catalog;
            let kind = parse_console_arg(&console)?;
            manifest.select_components(kind, &component)?;
            let cm = manifest
                .console(kind)
                .ok_or_else(|| sd_core::SdError::UnsupportedConsole(console.clone()))?;

            let mut blobs = BTreeMap::new();
            for artifact in &cm.artifacts {
                if !artifact.required && !(include_upstream && artifact.upstream) {
                    continue;
                }
                eprintln!("Fetching and verifying {}...", artifact.label);
                let bytes = if let Some(dir) = &offline_dir {
                    if artifact.id.contains(['/', '\\', ':']) || artifact.id.starts_with('.') {
                        return Err(sd_core::SdError::UnsafePath(artifact.id.clone()));
                    }
                    std::fs::read(dir.join(&artifact.id))
                        .map_err(|e| sd_core::SdError::io(&artifact.id, e))?
                } else {
                    fetch_artifact_bytes(artifact)?
                };
                blobs.insert(artifact.id.clone(), bytes);
            }

            let opts = PrepareOptions {
                console: kind,
                include_upstream,
                enforce_manifest_expiry: true,
            };
            let plan = build_stage_plan(&path, &manifest, &opts, &blobs)?;

            if cli.json {
                println!("{}", serde_json::to_string_pretty(&plan.changes).unwrap());
            } else {
                println!(
                    "Planned changes for {} ({} byte(s) to write):",
                    kind.display_name(),
                    plan.total_write_bytes
                );
                for ch in &plan.changes {
                    let tag = match ch.kind {
                        FileChangeKind::Add => "ADD   ",
                        FileChangeKind::Update => "UPDATE",
                        FileChangeKind::Unchanged => "SAME  ",
                        FileChangeKind::Preserved => "KEEP  ",
                    };
                    if let Some(note) = &ch.note {
                        println!("  [{tag}] {} ({note})", ch.sd_path);
                    } else {
                        println!("  [{tag}] {} ({} bytes)", ch.sd_path, ch.size);
                    }
                }
            }

            if dry_run || plan.payloads.is_empty() {
                println!("\nDry run complete. No files were written.");
                return Ok(ExitCode::SUCCESS);
            }

            let receipt = apply_stage_plan(&path, &plan)?;
            println!(
                "\nCommitted {} file(s). Backup receipt: /openpak-sd-backups/{}/receipt.json",
                receipt.entries.len(),
                receipt.receipt_id
            );
            println!("Safe to eject once your operating system finishes unmounting the SD card.");
            Ok(ExitCode::SUCCESS)
        }

        Commands::Recover { path, apply } => {
            let options = list_recovery_options(&path);
            if let Some(index) = apply {
                let opt = options.get(index).ok_or_else(|| {
                    sd_core::SdError::Recovery(format!("invalid recovery action index {index}"))
                })?;
                let result = run_recovery(&path, &opt.action)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&result).unwrap());
                } else {
                    println!("{}", result.summary);
                    if let Some(bp) = result.backup_path {
                        println!("Backup saved at: {bp}");
                    }
                }
                return Ok(ExitCode::SUCCESS);
            }

            if cli.json {
                println!("{}", serde_json::to_string_pretty(&options).unwrap());
            } else if options.is_empty() {
                println!("No offline recovery actions detected on this SD card.");
            } else {
                println!("Available offline recovery actions:");
                for (i, opt) in options.iter().enumerate() {
                    println!("  [{i}] {}", opt.title);
                    println!("      {}", opt.description);
                }
                println!("\nRun `openpak-sd recover <path> --apply <index>` to execute an action.");
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::FixAttributes { path } => {
            let (removed, cleared) = clean_attributes(&path)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "removed_apple_double_files": removed,
                        "cleared_archive_bits": cleared,
                        "action": RecoveryAction::FixMacOsAttributes
                    })
                );
            } else {
                println!(
                    "Removed {removed} macOS AppleDouble/Finder file(s) and cleared {cleared} archive bit(s)."
                );
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}
