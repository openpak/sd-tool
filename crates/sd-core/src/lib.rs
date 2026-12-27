pub mod analyze;
pub mod drives;
pub mod error;
pub mod manifest;
pub mod recover;
pub mod report;
pub mod stage;

pub use analyze::{AnalysisResult, CheckLevel, ConsoleKind, SdCheck, analyze_card, detect_console};
pub use drives::{AttributeSummary, DriveInfo, MediaHealth, inspect_media, list_removable_drives};
pub use error::{Result, SdError};
pub use manifest::{
    Artifact, ArtifactKind, ConsoleManifest, DEFAULT_MANIFEST_SIG_URL, DEFAULT_MANIFEST_URL,
    Manifest, ManifestRefresh, ManifestSource, OFFICIAL_MANIFEST_PUBLIC_KEY, SwitchRules,
    WiiURules,
};
pub use recover::{
    RecoveryAction, RecoveryOption, RecoveryResult, list_recovery_options, run_recovery,
};
pub use report::{RedactedReport, format_text_report};
pub use stage::{
    FileChange, FileChangeKind, JournalState, PrepareOptions, StagePlan, StageReceipt,
    apply_stage_plan, build_stage_plan, fetch_artifact_bytes, verify_archive_entries,
};
pub mod snapshot;
