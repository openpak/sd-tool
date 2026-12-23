#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]

mod theme;

use std::collections::BTreeMap;
use std::path::PathBuf;

use iced::widget::{
    Column, Row, button, checkbox, column, container, horizontal_space, pick_list, row, scrollable,
    text,
};
use iced::{Alignment, Element, Length, Task, Theme, clipboard};
use sd_core::analyze::{AnalysisResult, CheckLevel, ConsoleKind, analyze_card};
use sd_core::drives::{DriveInfo, list_removable_drives};
use sd_core::manifest::Manifest;
use sd_core::recover::{RecoveryAction, RecoveryOption, list_recovery_options, run_recovery};
use sd_core::report::format_text_report;
use sd_core::stage::{
    FileChangeKind, PrepareOptions, StagePlan, StageReceipt, apply_stage_plan, build_stage_plan,
    fetch_artifact_bytes,
};

pub fn main() -> iced::Result {
    iced::application("OpenPak SD Tool", App::update, App::view)
        .theme(App::theme)
        .window_size((980.0, 700.0))
        .run_with(App::new)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Analyze,
    Prepare,
    Recover,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConsoleChoice {
    Auto,
    Switch,
    WiiU,
    ThreeDs,
    Wii,
    Ds,
}

impl ConsoleChoice {
    const ALL: [ConsoleChoice; 6] = [
        ConsoleChoice::Auto,
        ConsoleChoice::Switch,
        ConsoleChoice::WiiU,
        ConsoleChoice::ThreeDs,
        ConsoleChoice::Wii,
        ConsoleChoice::Ds,
    ];

    fn to_explicit(self) -> Option<ConsoleKind> {
        match self {
            ConsoleChoice::Auto => None,
            ConsoleChoice::Switch => Some(ConsoleKind::Switch),
            ConsoleChoice::WiiU => Some(ConsoleKind::WiiU),
            ConsoleChoice::ThreeDs => Some(ConsoleKind::ThreeDs),
            ConsoleChoice::Wii => Some(ConsoleKind::Wii),
            ConsoleChoice::Ds => Some(ConsoleKind::Ds),
        }
    }
}

impl std::fmt::Display for ConsoleChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConsoleChoice::Auto => f.write_str("Auto-detect"),
            ConsoleChoice::Switch => f.write_str("Nintendo Switch"),
            ConsoleChoice::WiiU => f.write_str("Wii U"),
            ConsoleChoice::ThreeDs => f.write_str("Nintendo 3DS"),
            ConsoleChoice::Wii => f.write_str("Wii"),
            ConsoleChoice::Ds => f.write_str("Nintendo DS"),
        }
    }
}

struct App {
    dark_mode: bool,
    tab: Tab,
    manifest: Manifest,
    drives: Vec<DriveInfo>,
    selected_path: Option<PathBuf>,
    console_choice: ConsoleChoice,
    analysis: Option<AnalysisResult>,
    recovery_options: Vec<RecoveryOption>,
    show_technical: bool,
    include_upstream: bool,
    busy: bool,
    status_banner: Option<(bool, String)>,
    safe_to_eject: bool,
    staged_plan: Option<StagePlan>,
}

#[derive(Debug, Clone)]
enum Message {
    ToggleTheme,
    SelectTab(Tab),
    RefreshDrives,
    SelectDrive(PathBuf),
    PickFolder,
    FolderPicked(Option<PathBuf>),
    SelectConsole(ConsoleChoice),
    RunScan,
    ToggleTechnical(bool),
    CopyReport,
    SaveReport,
    ToggleUpstream(bool),
    BuildPlan,
    PlanBuilt(Result<StagePlan, String>),
    ApplyPlan,
    PlanApplied(Result<StageReceipt, String>),
    RunRecovery(RecoveryAction),
    RecoveryDone(Result<String, String>),
}

impl App {
    fn new() -> (Self, Task<Message>) {
        let manifest = Manifest::embedded().expect("embedded manifest must be valid");
        let drives = list_removable_drives();
        let app = Self {
            dark_mode: true,
            tab: Tab::Analyze,
            manifest,
            drives,
            selected_path: None,
            console_choice: ConsoleChoice::Auto,
            analysis: None,
            recovery_options: Vec::new(),
            show_technical: false,
            include_upstream: false,
            busy: false,
            status_banner: None,
            safe_to_eject: false,
            staged_plan: None,
        };
        (app, Task::none())
    }

    fn theme(&self) -> Theme {
        theme::iced_theme(self.dark_mode)
    }

    fn run_local_scan(&mut self) {
        self.staged_plan = None;
        let Some(path) = self.selected_path.clone() else {
            self.analysis = None;
            self.recovery_options.clear();
            return;
        };
        match analyze_card(&path, self.console_choice.to_explicit(), &self.manifest) {
            Ok(res) => {
                self.recovery_options = list_recovery_options(&path);
                self.analysis = Some(res);
            }
            Err(e) => {
                self.status_banner = Some((true, format!("Scan failed: {e}")));
            }
        }
    }

    fn target_console_for_prepare(&self) -> ConsoleKind {
        self.console_choice
            .to_explicit()
            .or_else(|| self.analysis.as_ref().map(|a| a.console))
            .unwrap_or(ConsoleKind::Switch)
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::ToggleTheme => {
                self.dark_mode = !self.dark_mode;
                Task::none()
            }
            Message::SelectTab(tab) => {
                self.tab = tab;
                Task::none()
            }
            Message::RefreshDrives => {
                self.drives = list_removable_drives();
                self.status_banner = Some((
                    false,
                    format!("Found {} removable drive(s).", self.drives.len()),
                ));
                Task::none()
            }
            Message::SelectDrive(path) => {
                self.selected_path = Some(path);
                self.safe_to_eject = false;
                self.status_banner = None;
                self.run_local_scan();
                Task::none()
            }
            Message::PickFolder => Task::perform(
                async {
                    rfd::FileDialog::new()
                        .set_title("Select SD card or folder")
                        .pick_folder()
                },
                Message::FolderPicked,
            ),
            Message::FolderPicked(Some(path)) => {
                self.selected_path = Some(path);
                self.safe_to_eject = false;
                self.status_banner = None;
                self.run_local_scan();
                Task::none()
            }
            Message::FolderPicked(None) => Task::none(),
            Message::SelectConsole(choice) => {
                self.console_choice = choice;
                self.run_local_scan();
                Task::none()
            }
            Message::RunScan => {
                self.safe_to_eject = false;
                self.status_banner = None;
                self.run_local_scan();
                Task::none()
            }
            Message::ToggleTechnical(v) => {
                self.show_technical = v;
                Task::none()
            }
            Message::CopyReport => {
                if let Some(a) = &self.analysis {
                    let report = format_text_report(a);
                    self.status_banner =
                        Some((false, "Copied redacted support report to clipboard.".into()));
                    return clipboard::write(report);
                }
                Task::none()
            }
            Message::SaveReport => {
                if let Some(a) = &self.analysis {
                    let report = format_text_report(a);
                    if let Some(dest) = rfd::FileDialog::new()
                        .set_title("Save Redacted Support Report")
                        .set_file_name("openpak-sd-report.txt")
                        .save_file()
                    {
                        match std::fs::write(&dest, report) {
                            Ok(_) => {
                                self.status_banner =
                                    Some((false, format!("Saved report to {}.", dest.display())));
                            }
                            Err(e) => {
                                self.status_banner =
                                    Some((true, format!("Could not save report: {e}")));
                            }
                        }
                    }
                }
                Task::none()
            }
            Message::ToggleUpstream(v) => {
                self.include_upstream = v;
                self.staged_plan = None;
                Task::none()
            }
            Message::BuildPlan => {
                let Some(root) = self.selected_path.clone() else {
                    self.status_banner = Some((true, "Select an SD card or folder first.".into()));
                    return Task::none();
                };
                let console = self.target_console_for_prepare();
                let manifest = self.manifest.clone();
                let include_upstream = self.include_upstream;
                self.busy = true;
                self.safe_to_eject = false;
                self.status_banner = Some((
                    false,
                    "Downloading and verifying official release files...".into(),
                ));

                Task::perform(
                    async move {
                        let cm = manifest
                            .console(console)
                            .ok_or_else(|| format!("Unsupported console {console}"))?;
                        let mut blobs = BTreeMap::new();
                        for artifact in &cm.artifacts {
                            if !artifact.required && !(include_upstream && artifact.upstream) {
                                continue;
                            }
                            let bytes = fetch_artifact_bytes(artifact)
                                .map_err(|e| format!("{}: {e}", artifact.label))?;
                            blobs.insert(artifact.id.clone(), bytes);
                        }
                        let opts = PrepareOptions {
                            console,
                            include_upstream,
                            enforce_manifest_expiry: true,
                        };
                        build_stage_plan(&root, &manifest, &opts, &blobs).map_err(|e| e.to_string())
                    },
                    Message::PlanBuilt,
                )
            }
            Message::PlanBuilt(result) => {
                self.busy = false;
                match result {
                    Ok(plan) => {
                        let count = plan.payloads.len();
                        self.staged_plan = Some(plan);
                        self.status_banner = Some((
                            false,
                            format!(
                                "Dry-run preview ready: {count} file(s) will be added or updated. Review and click Apply Setup."
                            ),
                        ));
                    }
                    Err(err) => {
                        self.staged_plan = None;
                        self.status_banner = Some((true, format!("Prepare preview failed: {err}")));
                    }
                }
                Task::none()
            }
            Message::ApplyPlan => {
                let (Some(root), Some(plan)) =
                    (self.selected_path.clone(), self.staged_plan.clone())
                else {
                    return Task::none();
                };
                self.busy = true;
                self.status_banner = Some((
                    false,
                    "Backing up replaced files, staging, verifying hashes, and committing..."
                        .into(),
                ));
                Task::perform(
                    async move { apply_stage_plan(&root, &plan).map_err(|e| e.to_string()) },
                    Message::PlanApplied,
                )
            }
            Message::PlanApplied(result) => {
                self.busy = false;
                self.staged_plan = None;
                match result {
                    Ok(receipt) => {
                        self.safe_to_eject = true;
                        self.status_banner = Some((
                            false,
                            format!(
                                "Done! Staged {} file(s). Backup receipt saved in /openpak-sd-backups/{}/receipt.json. Safe to eject after unmounting.",
                                receipt.entries.len(),
                                receipt.receipt_id
                            ),
                        ));
                        self.run_local_scan();
                    }
                    Err(err) => {
                        self.status_banner =
                            Some((true, format!("Setup stopped and rolled back safely: {err}")));
                        self.run_local_scan();
                    }
                }
                Task::none()
            }
            Message::RunRecovery(action) => {
                let Some(root) = self.selected_path.clone() else {
                    return Task::none();
                };
                self.busy = true;
                Task::perform(
                    async move {
                        run_recovery(&root, &action)
                            .map(|r| match r.backup_path {
                                Some(bp) => format!("{} (backup: {bp})", r.summary),
                                None => r.summary,
                            })
                            .map_err(|e| e.to_string())
                    },
                    Message::RecoveryDone,
                )
            }
            Message::RecoveryDone(res) => {
                self.busy = false;
                match res {
                    Ok(msg) => {
                        self.safe_to_eject = true;
                        self.status_banner = Some((false, msg));
                    }
                    Err(err) => {
                        self.status_banner = Some((true, format!("Recovery failed: {err}")));
                    }
                }
                self.run_local_scan();
                Task::none()
            }
        }
    }

    fn view(&self) -> Element<'_, Message> {
        let c = theme::colors(self.dark_mode);

        // Header bar
        let header = row![
            column![
                text("OpenPak SD Tool").size(22).color(c.ink),
                text(
                    "Analyze, prepare, and recover console SD cards safely — no raw disk formatting"
                )
                .size(13)
                .color(c.muted),
            ]
            .spacing(2),
            horizontal_space(),
            button(
                text(if self.dark_mode {
                    "Light theme"
                } else {
                    "Dark theme"
                })
                .size(13)
            )
            .style(theme::secondary_button(c, false))
            .padding([8, 12])
            .on_press(Message::ToggleTheme),
        ]
        .align_y(Alignment::Center)
        .spacing(12);

        // Drive selector strip
        let mut drive_buttons: Row<'_, Message> = row![].spacing(8).align_y(Alignment::Center);
        if self.drives.is_empty() {
            drive_buttons = drive_buttons.push(
                text("No removable SD card detected — insert one or pick a folder.")
                    .size(13)
                    .color(c.muted),
            );
        } else {
            for d in &self.drives {
                let active = self.selected_path.as_ref() == Some(&d.mount_point);
                let label = format!("{} [{}]", d.name, d.filesystem.to_uppercase());
                drive_buttons = drive_buttons.push(
                    button(text(label).size(13))
                        .style(theme::secondary_button(c, active))
                        .padding([7, 12])
                        .on_press(Message::SelectDrive(d.mount_point.clone())),
                );
            }
        }

        let target_line = match &self.selected_path {
            Some(p) => format!("Target: {}", p.display()),
            None => "Target: none selected".into(),
        };

        let target_bar = container(
            column![
                row![
                    drive_buttons,
                    horizontal_space(),
                    button(text("Refresh").size(13))
                        .style(theme::secondary_button(c, false))
                        .padding([7, 12])
                        .on_press(Message::RefreshDrives),
                    button(text("Choose Folder...").size(13))
                        .style(theme::secondary_button(c, false))
                        .padding([7, 12])
                        .on_press(Message::PickFolder),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                row![
                    text(target_line).size(12).color(c.muted),
                    horizontal_space(),
                    text("Console:").size(12).color(c.muted),
                    pick_list(
                        &ConsoleChoice::ALL[..],
                        Some(self.console_choice),
                        Message::SelectConsole
                    )
                    .text_size(12),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            ]
            .spacing(10),
        )
        .padding(14)
        .width(Length::Fill)
        .style(theme::card_style(c));

        // Navigation tabs
        let nav = row![
            button(text("Analyze SD").size(14))
                .style(theme::secondary_button(c, self.tab == Tab::Analyze))
                .padding([9, 16])
                .on_press(Message::SelectTab(Tab::Analyze)),
            button(text("Prepare / Update SD").size(14))
                .style(theme::secondary_button(c, self.tab == Tab::Prepare))
                .padding([9, 16])
                .on_press(Message::SelectTab(Tab::Prepare)),
            button(text("Recover SD").size(14))
                .style(theme::secondary_button(c, self.tab == Tab::Recover))
                .padding([9, 16])
                .on_press(Message::SelectTab(Tab::Recover)),
            horizontal_space(),
            button(text("Rescan").size(13))
                .style(theme::primary_button(c))
                .padding([8, 14])
                .on_press_maybe(
                    (!self.busy && self.selected_path.is_some()).then_some(Message::RunScan)
                ),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        let mut body = column![header, target_bar, nav].spacing(14);

        if let Some((is_err, msg)) = &self.status_banner {
            let level = if *is_err {
                CheckLevel::Fix
            } else if self.safe_to_eject {
                CheckLevel::Ok
            } else {
                CheckLevel::Info
            };
            body = body.push(
                container(text(msg).size(13))
                    .padding([10, 14])
                    .width(Length::Fill)
                    .style(theme::pill_style(c, level)),
            );
        }

        let content: Element<'_, Message> = match self.tab {
            Tab::Analyze => self.view_analyze(c),
            Tab::Prepare => self.view_prepare(c),
            Tab::Recover => self.view_recover(c),
        };

        body = body.push(content);

        container(body)
            .padding(20)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    fn view_analyze(&self, c: theme::OpenPakColors) -> Element<'_, Message> {
        let Some(analysis) = &self.analysis else {
            return container(
                text("Select a removable SD card or folder above to run a read-only check.")
                    .size(14)
                    .color(c.muted),
            )
            .padding(24)
            .width(Length::Fill)
            .style(theme::card_style(c))
            .into();
        };

        let summary_bar = row![
            container(text(format!("{} OK", analysis.ok_count())).size(13))
                .padding([5, 12])
                .style(theme::pill_style(c, CheckLevel::Ok)),
            container(text(format!("{} Review", analysis.review_count())).size(13))
                .padding([5, 12])
                .style(theme::pill_style(c, CheckLevel::Review)),
            container(text(format!("{} Fix", analysis.fix_count())).size(13))
                .padding([5, 12])
                .style(theme::pill_style(c, CheckLevel::Fix)),
            horizontal_space(),
            checkbox("Technical details", self.show_technical)
                .size(15)
                .text_size(13)
                .on_toggle(Message::ToggleTechnical),
            button(text("Copy Report").size(13))
                .style(theme::secondary_button(c, false))
                .padding([6, 12])
                .on_press(Message::CopyReport),
            button(text("Save Report...").size(13))
                .style(theme::secondary_button(c, false))
                .padding([6, 12])
                .on_press(Message::SaveReport),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        let mut list: Column<'_, Message> = column![].spacing(8);
        for check in &analysis.checks {
            let mut card_col = column![
                row![
                    container(text(check.level.label()).size(11))
                        .padding([3, 9])
                        .style(theme::pill_style(c, check.level)),
                    text(&check.label).size(15).color(c.ink),
                    horizontal_space(),
                    text(if self.show_technical {
                        check.path.as_str()
                    } else {
                        ""
                    })
                    .size(12)
                    .color(c.muted),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
                text(&check.detail).size(13).color(c.ink_2),
                text(&check.advice).size(12).color(c.muted),
            ]
            .spacing(4);

            if self.show_technical
                && let Some(sha) = &check.observed_sha256
            {
                card_col = card_col.push(text(format!("SHA-256: {sha}")).size(11).color(c.muted));
            }

            list = list.push(
                container(card_col)
                    .padding(12)
                    .width(Length::Fill)
                    .style(theme::card_style(c)),
            );
        }

        column![summary_bar, scrollable(list).height(Length::Fill)]
            .spacing(12)
            .height(Length::Fill)
            .into()
    }

    fn view_prepare(&self, c: theme::OpenPakColors) -> Element<'_, Message> {
        let console = self.target_console_for_prepare();
        let Some(cm) = self.manifest.console(console) else {
            return text("Selected console has no manifest profile.").into();
        };

        let has_upstream = cm.artifacts.iter().any(|a| a.upstream);
        let mut artifact_rows: Column<'_, Message> = column![].spacing(6);
        for art in &cm.artifacts {
            let included = art.required || (self.include_upstream && art.upstream);
            let tag = if art.required {
                "Included"
            } else if included {
                "Optional (selected)"
            } else {
                "Optional"
            };
            artifact_rows = artifact_rows.push(
                container(
                    row![
                        column![
                            text(&art.label).size(14).color(c.ink),
                            text(format!(
                                "Target: {} · {:.2} MiB",
                                art.target,
                                art.size as f64 / (1024.0 * 1024.0)
                            ))
                            .size(12)
                            .color(c.muted),
                        ]
                        .spacing(2),
                        horizontal_space(),
                        text(tag)
                            .size(12)
                            .color(if included { c.ok } else { c.muted }),
                    ]
                    .align_y(Alignment::Center),
                )
                .padding(10)
                .width(Length::Fill)
                .style(theme::inset_style(c)),
            );
        }

        let mut controls = row![
            button(text("Preview Changes (Dry Run)").size(14))
                .style(theme::secondary_button(c, false))
                .padding([9, 14])
                .on_press_maybe(
                    (!self.busy && self.selected_path.is_some()).then_some(Message::BuildPlan)
                ),
            button(text("Apply Setup").size(14))
                .style(theme::primary_button(c))
                .padding([9, 16])
                .on_press_maybe(
                    (!self.busy && self.staged_plan.is_some()).then_some(Message::ApplyPlan)
                ),
        ]
        .spacing(10)
        .align_y(Alignment::Center);

        if has_upstream {
            controls = controls.push(
                checkbox(
                    "Also download official upstream CFW files (for a fresh SD card)",
                    self.include_upstream,
                )
                .size(16)
                .text_size(13)
                .on_toggle(Message::ToggleUpstream),
            );
        }

        let mut col = column![
            container(
                column![
                    text(format!("Prepare OpenPak for {}", console.display_name()))
                        .size(16)
                        .color(c.ink),
                    text("Every file is verified by SHA-256 before staging. Replaced files are automatically backed up to /openpak-sd-backups/ with a rollback receipt.")
                        .size(12)
                        .color(c.muted),
                    artifact_rows,
                    controls,
                ]
                .spacing(12),
            )
            .padding(14)
            .width(Length::Fill)
            .style(theme::card_style(c)),
        ]
        .spacing(12);

        if let Some(plan) = &self.staged_plan {
            let mut diff_list: Column<'_, Message> = column![].spacing(4);
            for ch in &plan.changes {
                let (badge, level) = match ch.kind {
                    FileChangeKind::Add => ("ADD", CheckLevel::Ok),
                    FileChangeKind::Update => ("UPDATE", CheckLevel::Review),
                    FileChangeKind::Unchanged => ("SAME", CheckLevel::Info),
                };
                diff_list = diff_list.push(
                    row![
                        container(text(badge).size(11))
                            .padding([2, 8])
                            .style(theme::pill_style(c, level)),
                        text(&ch.sd_path).size(12).color(c.ink),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                );
            }
            col = col.push(
                container(
                    column![
                        text(format!(
                            "Dry-run plan ({} file(s) inspected, {:.2} MiB to write)",
                            plan.changes.len(),
                            plan.total_write_bytes as f64 / (1024.0 * 1024.0)
                        ))
                        .size(14)
                        .color(c.ink),
                        scrollable(diff_list).height(Length::Fill),
                    ]
                    .spacing(8),
                )
                .padding(14)
                .width(Length::Fill)
                .height(Length::Fill)
                .style(theme::card_style(c)),
            );
        }

        col.height(Length::Fill).into()
    }

    fn view_recover(&self, c: theme::OpenPakColors) -> Element<'_, Message> {
        if self.selected_path.is_none() {
            return container(
                text(
                    "Select an SD card or folder above to see available offline recovery actions.",
                )
                .size(14)
                .color(c.muted),
            )
            .padding(24)
            .width(Length::Fill)
            .style(theme::card_style(c))
            .into();
        }

        if self.recovery_options.is_empty() {
            return container(
                text("No recovery actions needed or no backups found on this SD card.")
                    .size(14)
                    .color(c.muted),
            )
            .padding(24)
            .width(Length::Fill)
            .style(theme::card_style(c))
            .into();
        }

        let mut list: Column<'_, Message> = column![].spacing(10);
        for opt in &self.recovery_options {
            let action = opt.action.clone();
            list = list.push(
                container(
                    row![
                        column![
                            text(&opt.title).size(15).color(c.ink),
                            text(&opt.description).size(12).color(c.muted),
                        ]
                        .spacing(4),
                        horizontal_space(),
                        button(text("Run Recovery").size(13))
                            .style(theme::primary_button(c))
                            .padding([8, 14])
                            .on_press_maybe((!self.busy).then_some(Message::RunRecovery(action))),
                    ]
                    .spacing(12)
                    .align_y(Alignment::Center),
                )
                .padding(14)
                .width(Length::Fill)
                .style(theme::card_style(c)),
            );
        }

        scrollable(list).height(Length::Fill).into()
    }
}
