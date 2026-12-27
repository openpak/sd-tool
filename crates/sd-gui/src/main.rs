#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]

mod icons;
mod theme;
use icons::Icon;

use std::collections::BTreeMap;
use std::path::PathBuf;

use iced::widget::{
    Column, button, checkbox, column, container, horizontal_space, pick_list, row, scrollable, text,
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
        .font(&include_bytes!("../assets/mplus-rounded-500.ttf")[..])
        .font(&include_bytes!("../assets/mplus-rounded-700.ttf")[..])
        .font(&include_bytes!("../assets/mplus-rounded-800.ttf")[..])
        .default_font(iced::Font {
            weight: iced::font::Weight::Medium,
            ..iced::Font::with_name("Rounded Mplus 1c Medium")
        })
        .subscription(|_| {
            iced::Subscription::batch([
                iced::event::listen_with(|event, _, _| {
                    matches!(
                        event,
                        iced::Event::Window(iced::window::Event::FileDropped(_))
                    )
                    .then_some(Message::Dropped(event))
                }),
                iced::time::every(std::time::Duration::from_secs(4)).map(|_| Message::PollDrives),
            ])
        })
        .theme(App::theme)
        .window(iced::window::Settings {
            icon: Some(icons::window_icon()),
            size: iced::Size::new(980., 700.),
            min_size: Some(iced::Size::new(600., 560.)),
            ..Default::default()
        })
        .run_with(App::new)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Home,
    Backup,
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
            ConsoleChoice::ThreeDs => f.write_str("Nintendo 3DS (preview)"),
            ConsoleChoice::Wii => f.write_str("Wii (preview)"),
            ConsoleChoice::Ds => f.write_str("Nintendo DS (preview)"),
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
    components: Vec<String>,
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
    PollDrives,
    SelectDrive(PathBuf),
    PickFolder,
    FolderPicked(Option<PathBuf>),
    SelectConsole(ConsoleChoice),
    RunScan,
    ToggleTechnical(bool),
    CopyReport,
    SaveReport,
    Component(String, bool),
    Snapshot(bool),
    SnapshotDone(Result<String, String>),
    ScanDone(Result<AnalysisResult, String>, Vec<RecoveryOption>),
    Dropped(iced::Event),
    RefreshCatalog,
    CatalogRefreshed(Result<(Manifest, bool), String>),
    BuildPlan,
    PlanBuilt(Result<(Manifest, StagePlan, Option<String>), String>),
    ApplyPlan,
    PlanApplied(Result<StageReceipt, String>),
    RunRecovery(RecoveryAction),
    RecoveryDone(Result<String, String>),
}

impl App {
    fn new() -> (Self, Task<Message>) {
        let manifest = Manifest::load_default().expect("embedded manifest must be valid");
        let drives = list_removable_drives();
        let app = Self {
            dark_mode: Theme::default() == Theme::Dark,
            tab: Tab::Home,
            manifest,
            drives,
            selected_path: None,
            console_choice: ConsoleChoice::Auto,
            analysis: None,
            recovery_options: Vec::new(),
            show_technical: false,
            components: vec![],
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

    fn run_local_scan(&mut self) -> Task<Message> {
        self.staged_plan = None;
        self.analysis = None;
        self.recovery_options.clear();
        let Some(path) = self.selected_path.clone() else {
            return Task::none();
        };
        self.busy = true;
        let manifest = self.manifest.clone();
        let console = self.console_choice.to_explicit();
        Task::perform(
            async move {
                (
                    analyze_card(&path, console, &manifest).map_err(|e| e.to_string()),
                    list_recovery_options(&path),
                )
            },
            |(result, options)| Message::ScanDone(result, options),
        )
    }
    fn target_console_for_prepare(&self) -> Option<ConsoleKind> {
        self.console_choice
            .to_explicit()
            .or_else(|| self.analysis.as_ref().map(|a| a.console))
    }
    fn update(&mut self, message: Message) -> Task<Message> {
        if self.busy
            && !matches!(
                message,
                Message::ScanDone(..)
                    | Message::CatalogRefreshed(_)
                    | Message::PlanBuilt(_)
                    | Message::PlanApplied(_)
                    | Message::RecoveryDone(_)
                    | Message::SnapshotDone(_)
                    | Message::ToggleTheme
            )
        {
            return Task::none();
        }
        match message {
            Message::Dropped(iced::Event::Window(iced::window::Event::FileDropped(path)))
                if path.is_dir() =>
            {
                self.update(Message::SelectDrive(path))
            }
            Message::Dropped(_) => Task::none(),
            Message::ScanDone(result, opts) => {
                self.busy = false;
                self.recovery_options = opts;
                match result {
                    Ok(analysis) => self.analysis = Some(analysis),
                    Err(err) if self.status_banner.is_none() => {
                        self.status_banner = Some((true, err))
                    }
                    _ => {}
                }
                Task::none()
            }
            Message::Snapshot(restore) => {
                let Some(root) = self.selected_path.clone() else {
                    return Task::none();
                };
                let Some(folder) = rfd::FileDialog::new()
                    .set_title(if restore {
                        "Choose a verified OpenPak backup"
                    } else {
                        "Choose a backup location on your computer"
                    })
                    .pick_folder()
                else {
                    return Task::none();
                };
                if restore
                    && !confirm(
                        "Restore to the selected empty folder?",
                        &root.display().to_string(),
                    )
                {
                    return Task::none();
                }
                self.busy = true;
                self.safe_to_eject = false;
                self.status_banner = Some((
                    false,
                    "Checking and copying files. Keep the card connected.".into(),
                ));
                Task::perform(
                    async move {
                        if restore {
                            sd_core::snapshot::restore(&folder, &root)
                                .map(|n| format!("Restored and verified {n} files."))
                        } else {
                            sd_core::snapshot::backup(&root, &folder)
                                .map(|p| format!("Verified backup saved in {}", p.display()))
                        }
                        .map_err(|e| e.to_string())
                    },
                    Message::SnapshotDone,
                )
            }
            Message::SnapshotDone(result) => {
                self.busy = false;
                self.status_banner = Some(match result {
                    Ok(msg) => (false, msg),
                    Err(e) => (true, e),
                });
                self.run_local_scan()
            }
            Message::ToggleTheme => {
                self.dark_mode = !self.dark_mode;
                Task::none()
            }
            Message::SelectTab(tab) => {
                self.tab = tab;
                Task::none()
            }
            Message::PollDrives | Message::RefreshDrives => {
                let previous = self
                    .selected_path
                    .as_ref()
                    .and_then(|path| self.drives.iter().find(|d| &d.mount_point == path));
                let next = list_removable_drives();
                if let Some(old) = previous
                    && !next.iter().any(|d| {
                        d.mount_point == old.mount_point
                            && d.name == old.name
                            && d.total_bytes == old.total_bytes
                    })
                {
                    self.selected_path = None;
                    self.analysis = None;
                    self.staged_plan = None;
                    self.recovery_options.clear();
                    self.components.clear();
                    self.status_banner =
                        Some((true, "Card disconnected. Select a card to continue.".into()));
                }
                self.drives = next;
                if matches!(message, Message::PollDrives) || self.selected_path.is_none() {
                    return Task::none();
                }
                self.status_banner = Some((
                    false,
                    format!("Found {} removable drive(s).", self.drives.len()),
                ));
                Task::none()
            }
            Message::SelectDrive(path) => {
                self.components.clear();
                self.console_choice = ConsoleChoice::Auto;
                self.selected_path = Some(path);
                self.safe_to_eject = false;
                self.status_banner = None;
                self.run_local_scan()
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
                self.components.clear();
                self.console_choice = ConsoleChoice::Auto;
                self.selected_path = Some(path);
                self.safe_to_eject = false;
                self.status_banner = None;
                self.run_local_scan()
            }
            Message::FolderPicked(None) => Task::none(),
            Message::SelectConsole(choice) => {
                self.components.clear();
                self.status_banner = None;
                self.console_choice = choice;
                self.run_local_scan()
            }
            Message::RunScan => {
                self.safe_to_eject = false;
                self.status_banner = None;
                self.run_local_scan()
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
            Message::Component(id, v) => {
                self.components.retain(|i| i != &id);
                if v {
                    self.components.push(id);
                }
                self.staged_plan = None;
                Task::none()
            }
            Message::RefreshCatalog => {
                self.busy = true;
                self.staged_plan = None;
                self.status_banner = Some((
                    false,
                    "Checking for the latest signed OpenPak release catalog...".into(),
                ));
                Task::perform(
                    async {
                        Manifest::refresh_latest()
                            .map(|r| (r.manifest, r.updated))
                            .map_err(|e| e.to_string())
                    },
                    Message::CatalogRefreshed,
                )
            }
            Message::CatalogRefreshed(result) => {
                self.busy = false;
                match result {
                    Ok((manifest, updated)) => {
                        let id = manifest.manifest_id.clone();
                        self.manifest = manifest;
                        self.status_banner = Some((
                            false,
                            if updated {
                                format!("Updated to latest signed catalog ({id}).")
                            } else {
                                format!("Catalog is already up to date ({id}).")
                            },
                        ));
                        return self.run_local_scan();
                    }
                    Err(err) => {
                        self.status_banner = Some((
                            true,
                            format!(
                                "Could not refresh remote catalog (using local {}): {err}",
                                self.manifest.manifest_id
                            ),
                        ));
                    }
                }
                Task::none()
            }
            Message::BuildPlan => {
                let Some(root) = self.selected_path.clone() else {
                    self.status_banner = Some((true, "Select an SD card or folder first.".into()));
                    return Task::none();
                };
                let Some(console) = self.target_console_for_prepare() else {
                    return Task::none();
                };
                let selected_components = self.components.clone();
                let include_upstream = false;
                self.busy = true;
                self.safe_to_eject = false;
                self.status_banner = Some((
                    false,
                    "Checking latest signed catalog and downloading verified release files..."
                        .into(),
                ));

                Task::perform(
                    async move {
                        let (base_manifest, _source, refresh_warn) =
                            Manifest::refresh_or_fallback();
                        let mut manifest = base_manifest.clone();
                        manifest
                            .select_components(console, &selected_components)
                            .map_err(|e| e.to_string())?;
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
                        let plan = build_stage_plan(&root, &manifest, &opts, &blobs)
                            .map_err(|e| e.to_string())?;
                        Ok((base_manifest, plan, refresh_warn))
                    },
                    Message::PlanBuilt,
                )
            }
            Message::PlanBuilt(result) => {
                self.busy = false;
                match result {
                    Ok((manifest, plan, refresh_warn)) => {
                        self.manifest = manifest;
                        let count = plan.payloads.len();
                        let preserved = plan
                            .changes
                            .iter()
                            .filter(|ch| ch.kind == FileChangeKind::Preserved)
                            .count();
                        self.staged_plan = Some(plan);
                        if count == 0 {
                            let msg = if preserved > 0 {
                                format!(
                                    "All selected files are up to date ({preserved} custom file(s) preserved)."
                                )
                            } else {
                                "All selected files are up to date.".into()
                            };
                            self.status_banner = Some((false, msg));
                            return Task::none();
                        }
                        let mut msg = format!(
                            "Dry-run preview ready: {count} file(s) will be added or updated."
                        );
                        if preserved > 0 {
                            msg.push_str(&format!(
                                " {preserved} custom file(s) preserved untouched."
                            ));
                        }
                        if let Some(warn) = refresh_warn {
                            msg.push_str(&format!(" (Offline catalog fallback: {warn})"));
                        } else {
                            msg.push_str(" Review and click Apply Setup.");
                        }
                        self.status_banner = Some((false, msg));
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
                    (self.selected_path.clone(), self.staged_plan.take())
                else {
                    return Task::none();
                };
                if !confirm(
                    "Apply these changes?",
                    &format!(
                        "{}\n{} files will be added or replaced for {}.",
                        root.display(),
                        plan.payloads.len(),
                        plan.console.display_name()
                    ),
                ) {
                    self.staged_plan = Some(plan);
                    return Task::none();
                }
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
                    }
                    Err(err) => {
                        self.status_banner = Some((
                            true,
                            format!("Setup stopped. Check Recover SD before retrying. {err}"),
                        ));
                    }
                }
                self.run_local_scan()
            }
            Message::RunRecovery(action) => {
                let Some(root) = self.selected_path.clone() else {
                    return Task::none();
                };
                let Some(opt) = self.recovery_options.iter().find(|o| o.action == action) else {
                    return Task::none();
                };
                if !confirm(
                    &opt.title,
                    &format!("{}\n{}", root.display(), opt.description),
                ) {
                    return Task::none();
                }
                self.safe_to_eject = false;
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
                self.run_local_scan()
            }
        }
    }

    fn view(&self) -> Element<'_, Message> {
        let c = theme::colors(self.dark_mode);

        let label = |icon: Icon, name: &'static str| {
            row![icon.draw(c.jade, 16), text(name).size(13).font(theme::BOLD)]
                .spacing(6)
                .align_y(Alignment::Center)
        };
        let header = row![
            icons::wordmark(self.dark_mode),
            text("SD Tool").font(theme::TITLE).size(21).color(c.jade),
            horizontal_space(),
            button(if self.dark_mode {
                label(Icon::Sun, "Light")
            } else {
                label(Icon::Moon, "Dark")
            })
            .style(theme::secondary_button(c, false))
            .padding([8, 12])
            .on_press(Message::ToggleTheme)
        ]
        .spacing(10)
        .align_y(Alignment::Center);

        // Drive selector strip
        let labels = self
            .drives
            .iter()
            .map(|d| {
                format!(
                    "{} · {} · {:.1}/{:.1} GiB free",
                    d.mount_point.display(),
                    d.filesystem.to_uppercase(),
                    d.available_bytes as f64 / 1073741824.,
                    d.total_bytes as f64 / 1073741824.
                )
            })
            .collect::<Vec<_>>();
        let current = self
            .drives
            .iter()
            .position(|d| self.selected_path.as_ref() == Some(&d.mount_point))
            .map(|i| labels[i].clone());
        let paths = labels
            .iter()
            .cloned()
            .zip(self.drives.iter().map(|d| d.mount_point.clone()))
            .collect::<BTreeMap<_, _>>();
        let drive_buttons = pick_list(labels, current, move |label| {
            Message::SelectDrive(paths[&label].clone())
        })
        .placeholder("Select a removable drive")
        .padding(8)
        .style(theme::picker(c))
        .width(Length::Fill)
        .text_size(13);
        let target_line = match &self.selected_path {
            Some(p) => format!("Target: {}", p.display()),
            None => "Choose a drive or drop a folder here".into(),
        };

        let target_bar = container(
            column![
                row![
                    drive_buttons,
                    button(label(Icon::Update, "Refresh"))
                        .style(theme::secondary_button(c, false))
                        .padding([7, 12])
                        .on_press(Message::RefreshDrives),
                    button(label(Icon::Folder, "Choose folder"))
                        .style(theme::secondary_button(c, false))
                        .padding([7, 12])
                        .on_press(Message::PickFolder),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                row![
                    text(target_line)
                        .width(Length::Fill)
                        .size(12)
                        .color(c.muted),
                    text("Console").size(12).color(c.muted),
                    pick_list(
                        &ConsoleChoice::ALL[..],
                        Some(self.console_choice),
                        Message::SelectConsole
                    )
                    .text_size(12)
                    .style(theme::picker(c)),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            ]
            .spacing(10),
        )
        .padding(14)
        .width(Length::Fill)
        .style(theme::card_style(c));

        let mut nav = iced::widget::Row::new()
            .spacing(6)
            .align_y(Alignment::Center);
        for (tab, name, icon) in [
            (Tab::Home, "Home", Icon::Home),
            (Tab::Analyze, "Check", Icon::Check),
            (Tab::Prepare, "Prepare", Icon::Card),
            (Tab::Recover, "Recover SD", Icon::Repair),
            (Tab::Backup, "Backups", Icon::Backup),
        ] {
            let active = self.tab == tab;
            nav = nav.push(
                button(
                    row![
                        icon.draw(if active { c.on_jade } else { c.jade }, 16),
                        text(name).font(theme::BOLD).size(13)
                    ]
                    .spacing(5)
                    .align_y(Alignment::Center),
                )
                .style(theme::secondary_button(c, active))
                .padding([9, 10])
                .on_press(Message::SelectTab(tab)),
            );
        }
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

        if self.busy {
            body = body.push(text("Working… Keep the card connected.").size(13));
        }
        let content: Element<'_, Message> = match self.tab {
            Tab::Home=>{
                let mut choices=column![text("What would you like to do?").size(21).font(theme::TITLE)].spacing(10);
                for (title,detail,tab,icon) in [
                    ("Prepare a new card","Choose your console and preview the files to add.",Tab::Prepare,Icon::Card),
                    ("Check my card","Find missing files and see how to fix them.",Tab::Analyze,Icon::Check),
                    ("Update components","Compare available releases with the files on your card.",Tab::Prepare,Icon::Update),
                    ("Repair my card","Recover a previous setup or resolve conflicts offline.",Tab::Recover,Icon::Repair),
                    ("Back up or migrate","Save a verified copy or restore it to an empty card.",Tab::Backup,Icon::Backup)]{
                    let badge=container(icon.draw(c.jade,24)).padding(11).style(move |_|container::Style{background:Some(c.tint.into()),border:iced::Border::default().rounded(14),..Default::default()});
                    let content=row![badge,column![text(title).font(theme::BOLD).size(16),text(detail).color(c.muted).size(13)].spacing(3).width(Length::Fill),Icon::Next.draw(c.jade,18)].spacing(14).align_y(Alignment::Center);
                    choices=choices.push(button(content).width(Length::Fill).padding(14).style(theme::secondary_button(c,false)).on_press(Message::SelectTab(tab)));
                }
                scrollable(choices).into()
            }
            Tab::Backup=>scrollable(column![text("Backup and migration").font(theme::TITLE).size(21),
            text("Choose the card above. A backup copies all visible files, including private data. Keep it on your computer. Hidden partitions are not copied."),
            button(label(Icon::Backup,"Back up to computer…")).padding(12).style(theme::secondary_button(c,false)).on_press_maybe(self.selected_path.is_some().then_some(Message::Snapshot(false))),
            text("To migrate, select an empty card above, then choose your saved backup. An interrupted restore may leave partial files."),
            button(label(Icon::Restore,"Restore to empty card…")).padding(12).style(theme::secondary_button(c,false)).on_press_maybe(self.selected_path.is_some().then_some(Message::Snapshot(true)))].spacing(16)).into(),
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
        ]
        .spacing(8)
        .align_y(Alignment::Center);
        let report_bar = row![
            checkbox("Technical details", self.show_technical)
                .size(15)
                .text_size(13)
                .on_toggle(Message::ToggleTechnical),
            button(row![Icon::Update.draw(c.jade, 15), text("Rescan").size(13)].spacing(5))
                .padding([6, 10])
                .style(theme::secondary_button(c, false))
                .on_press_maybe((!self.busy).then_some(Message::RunScan)),
            button(row![Icon::Copy.draw(c.jade, 15), text("Copy report").size(13)].spacing(5))
                .style(theme::secondary_button(c, false))
                .padding([6, 12])
                .on_press(Message::CopyReport),
            button(row![Icon::Save.draw(c.jade, 15), text("Save report").size(13)].spacing(5))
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
                    text(&check.label).font(theme::BOLD).size(15).color(c.ink),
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

        column![
            summary_bar,
            report_bar,
            scrollable(list).height(Length::Fill)
        ]
        .spacing(12)
        .height(Length::Fill)
        .into()
    }

    fn view_prepare(&self, c: theme::OpenPakColors) -> Element<'_, Message> {
        let Some(console) = self.target_console_for_prepare() else {
            return text("Select a card or folder and choose a console above.").into();
        };
        let Some(cm) = self.manifest.console(console) else {
            return text("Selected console has no manifest profile.").into();
        };

        let mut artifact_rows: Column<'_, Message> = column![].spacing(6);
        for art in &cm.artifacts {
            let id = art.id.clone();
            let tag: Element<'_, Message> = if art.required {
                text("Required").size(12).color(c.ok).into()
            } else {
                checkbox("Include", self.components.contains(&id))
                    .on_toggle(move |v| Message::Component(id.clone(), v))
                    .into()
            };
            let status = self
                .staged_plan
                .as_ref()
                .map(|plan| {
                    let mut files = plan
                        .changes
                        .iter()
                        .filter(|ch| ch.artifact_id == art.id)
                        .peekable();
                    if files.peek().is_none() {
                        "Not selected"
                    } else if files
                        .any(|ch| matches!(ch.kind, FileChangeKind::Add | FileChangeKind::Update))
                    {
                        "Changes available"
                    } else {
                        "Up to date"
                    }
                })
                .unwrap_or("Preview to compare");
            artifact_rows = artifact_rows.push(
                container(
                    row![
                        column![
                            text(&art.label).font(theme::BOLD).size(14).color(c.ink),
                            text(format!(
                                "{status} · {} · {:.2} MiB",
                                art.target,
                                art.size as f64 / (1024.0 * 1024.0)
                            ))
                            .size(12)
                            .color(c.muted),
                        ]
                        .spacing(2)
                        .width(Length::Fill),
                        tag,
                    ]
                    .align_y(Alignment::Center),
                )
                .padding(10)
                .width(Length::Fill)
                .style(theme::inset_style(c)),
            );
        }

        let controls = row![
            button(
                row![
                    Icon::Update.draw(c.jade, 15),
                    text("Check for Latest").size(13)
                ]
                .spacing(5)
            )
            .style(theme::secondary_button(c, false))
            .padding([9, 12])
            .on_press_maybe((!self.busy).then_some(Message::RefreshCatalog)),
            button(text("Preview Changes (Dry Run)").size(14))
                .style(theme::secondary_button(c, false))
                .padding([9, 14])
                .on_press_maybe(
                    (!self.busy && self.selected_path.is_some()).then_some(Message::BuildPlan)
                ),
            button(text("Apply Setup").size(14))
                .style(theme::primary_button(c))
                .padding([8, 10])
                .on_press_maybe(
                    (!self.busy
                        && self
                            .staged_plan
                            .as_ref()
                            .is_some_and(|p| !p.payloads.is_empty()))
                    .then_some(Message::ApplyPlan)
                ),
        ]
        .spacing(10)
        .align_y(Alignment::Center);

        let mut col = column![
            container(
                column![
                    text(format!("Prepare OpenPak for {}", console.display_name()))
                        .size(16)
                        .color(c.ink),
                    text("Every file is verified by SHA-256 before staging. Replaced files are automatically backed up to /openpak-sd-backups/ with a rollback receipt.")
                        .size(12)
                        .color(c.muted),
                    text(match console {
                        ConsoleKind::ThreeDs => "Install the CIA with FBI or select the Homebrew Launcher app below. Check Luma3DS settings before launch.",
                        ConsoleKind::Wii => "Open the Homebrew Channel to run the patcher or start a disc with the launcher. Keep network backups on the same Wii.",
                        ConsoleKind::Ds => "Launch the patcher from your flashcart or TWiLight Menu++. On shared 3DS cards, select Nintendo DS for this setup.",
                        _ => "Safely eject the card before returning it to your console.",
                    }).size(13).color(c.ink),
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
                    FileChangeKind::Preserved => ("KEEP", CheckLevel::Info),
                };
                let label = match &ch.note {
                    Some(note) => format!("{} — {note}", ch.sd_path),
                    None => ch.sd_path.clone(),
                };
                diff_list = diff_list.push(
                    row![
                        container(text(badge).size(11))
                            .padding([2, 8])
                            .style(theme::pill_style(c, level)),
                        text(label).size(12).color(c.ink),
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
                        diff_list,
                    ]
                    .spacing(8),
                )
                .padding(14)
                .width(Length::Fill)
                .style(theme::card_style(c)),
            );
        }

        scrollable(col).into()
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
                            text(&opt.title).font(theme::BOLD).size(15).color(c.ink),
                            text(&opt.description).size(12).color(c.muted),
                        ]
                        .spacing(4)
                        .width(Length::Fill),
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

fn confirm(title: &str, detail: &str) -> bool {
    rfd::MessageDialog::new()
        .set_title(title)
        .set_description(detail)
        .set_buttons(rfd::MessageButtons::YesNo)
        .show()
        == rfd::MessageDialogResult::Yes
}
