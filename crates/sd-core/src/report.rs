use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::analyze::{AnalysisResult, CheckLevel, ConsoleKind};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactedCheck {
    pub id: String,
    pub level: CheckLevel,
    pub label: String,
    pub path: String,
    pub detail: String,
    pub advice: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// Strictly redacted diagnostic report safe to paste into Discord or OpenPak Support Tickets.
/// Never includes host usernames, local paths, serial numbers, game lists, saves, or private keys.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactedReport {
    pub tool_version: String,
    pub generated_at: DateTime<Utc>,
    pub host_os: String,
    pub host_arch: String,
    pub manifest_id: String,
    pub console: ConsoleKind,
    pub auto_detected: bool,
    pub filesystem: String,
    pub free_space_bucket: String,
    pub read_only: bool,
    pub apple_double_count: usize,
    pub archive_bit_count: usize,
    pub checks: Vec<RedactedCheck>,
}

impl RedactedReport {
    pub fn from_analysis(analysis: &AnalysisResult) -> Self {
        Self {
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            generated_at: Utc::now(),
            host_os: std::env::consts::OS.to_string(),
            host_arch: std::env::consts::ARCH.to_string(),
            manifest_id: analysis.manifest_id.clone(),
            console: analysis.console,
            auto_detected: analysis.auto_detected,
            filesystem: analysis.media.filesystem.clone(),
            free_space_bucket: bucket_bytes(analysis.media.available_bytes),
            read_only: analysis.media.read_only,
            apple_double_count: analysis.media.attributes.apple_double_files.len(),
            archive_bit_count: analysis.media.attributes.archive_bit_paths.len(),
            checks: analysis
                .checks
                .iter()
                .map(|c| RedactedCheck {
                    id: c.id.clone(),
                    level: c.level,
                    label: c.label.clone(),
                    path: sanitize_sd_path(&c.path),
                    detail: c.detail.clone(),
                    advice: c.advice.clone(),
                    sha256: c.observed_sha256.clone(),
                })
                .collect(),
        }
    }
}

pub fn format_text_report(analysis: &AnalysisResult) -> String {
    let report = RedactedReport::from_analysis(analysis);
    let mut out = String::new();
    out.push_str("=== OpenPak SD Tool Diagnostic Report (Redacted) ===\n");
    out.push_str(&format!(
        "Tool: openpak-sd v{} ({}/{})\n",
        report.tool_version, report.host_os, report.host_arch
    ));
    out.push_str(&format!("Manifest: {}\n", report.manifest_id));
    out.push_str(&format!(
        "Console: {} ({})\n",
        report.console.display_name(),
        if report.auto_detected {
            "auto-detected"
        } else {
            "selected"
        }
    ));
    out.push_str(&format!(
        "Media: fs={} free={} read_only={} apple_double={} archive_bits={}\n",
        report.filesystem,
        report.free_space_bucket,
        report.read_only,
        report.apple_double_count,
        report.archive_bit_count
    ));
    out.push_str("\nChecks:\n");
    for c in &report.checks {
        out.push_str(&format!(
            "  [{:6}] {} ({}): {}\n",
            c.level.label(),
            c.label,
            c.path,
            c.detail
        ));
        if let Some(sha) = &c.sha256 {
            out.push_str(&format!("           sha256={sha}\n"));
        }
        if c.level >= CheckLevel::Review {
            out.push_str(&format!("           advice: {}\n", c.advice));
        }
    }
    out
}

fn bucket_bytes(bytes: Option<u64>) -> String {
    let Some(b) = bytes else {
        return "unknown".into();
    };
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;
    if b < 128 * MIB {
        "<128 MiB".into()
    } else if b < 512 * MIB {
        "128-512 MiB".into()
    } else if b < 2 * GIB {
        "512 MiB - 2 GiB".into()
    } else if b < 16 * GIB {
        "2-16 GiB".into()
    } else {
        ">16 GiB".into()
    }
}

fn sanitize_sd_path(p: &str) -> String {
    // Only ever emit SD-relative forward-slash paths.
    let norm = p.replace('\\', "/");
    if norm.starts_with('/') {
        norm
    } else {
        format!("/{norm}")
    }
}
