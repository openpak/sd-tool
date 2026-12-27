use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::analyze::ConsoleKind;
use crate::error::{Result, SdError};
use crate::stage::write_bytes_durable;

/// Embedded canonical manifest bundled at compile time for offline inspection and recovery.
pub const EMBEDDED_MANIFEST_JSON: &str = include_str!("../../../manifests/sd-manifest.json");

/// Rolling GitHub Release URLs hosting the latest Ed25519-signed catalog.
pub const DEFAULT_MANIFEST_URL: &str =
    "https://github.com/openpak/sd-tool/releases/download/manifest/sd-manifest.json";
pub const DEFAULT_MANIFEST_SIG_URL: &str =
    "https://github.com/openpak/sd-tool/releases/download/manifest/sd-manifest.json.sig";

/// Official Ed25519 verifying key for signed remote OpenPak SD Tool catalogs.
/// Public key hex: f6d9fffb8caa8b74d152ee975ec6f269e0700f196e0427a457dbd8c0917ff2a2
pub const OFFICIAL_MANIFEST_PUBLIC_KEY: [u8; 32] = [
    0xf6, 0xd9, 0xff, 0xfb, 0x8c, 0xaa, 0x8b, 0x74, 0xd1, 0x52, 0xee, 0x97, 0x5e, 0xc6, 0xf2, 0x69,
    0xe0, 0x70, 0x0f, 0x19, 0x6e, 0x04, 0x27, 0xa4, 0x57, 0xdb, 0xd8, 0xc0, 0x91, 0x7f, 0xf2, 0xa2,
];

const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_SIG_BYTES: u64 = 512;
const MANIFEST_FETCH_TIMEOUT_SECS: u64 = 15;
const CACHED_MANIFEST_FILE: &str = "sd-manifest.json";
const CACHED_SIG_FILE: &str = "sd-manifest.json.sig";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestSource {
    Embedded,
    Cached,
    Remote,
}

#[derive(Debug, Clone)]
pub struct ManifestRefresh {
    pub manifest: Manifest,
    pub source: ManifestSource,
    pub updated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub schema_version: u32,
    pub manifest_id: String,
    pub generated_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub consoles: BTreeMap<String, ConsoleManifest>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsoleManifest {
    #[serde(default)]
    pub installed_sha256: BTreeMap<String, String>,
    pub display_name: String,
    pub required_filesystems: Vec<String>,
    pub supported_firmware: Vec<String>,
    #[serde(default)]
    pub switch_rules: Option<SwitchRules>,
    #[serde(default)]
    pub wiiu_rules: Option<WiiURules>,
    pub artifacts: Vec<Artifact>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WiiURules {
    pub patcher_label: String,
    pub patcher_wuhb_sha256: String,
    pub module_wms_sha256: String,
    pub plugin_wps_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwitchRules {
    pub package_size: u64,
    pub stock_package_label: String,
    pub stock_package_sha256: String,
    #[serde(default)]
    pub older_stock_packages: Vec<LabeledHash>,
    pub openpak_package_sha256: String,
    #[serde(default)]
    pub accepted_openpak_packages: Vec<String>,
    #[serde(default)]
    pub outdated_openpak_packages: Vec<String>,
    pub managed_hoc_loader_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LabeledHash {
    pub label: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArtifactKind {
    Zip,
    File,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Artifact {
    pub id: String,
    pub label: String,
    pub kind: ArtifactKind,
    pub required: bool,
    pub upstream: bool,
    pub url: String,
    pub sha256: String,
    pub size: u64,
    pub target: String,
    pub allowed_prefixes: Vec<String>,
}

impl Manifest {
    pub fn select_components(&mut self, console: ConsoleKind, ids: &[String]) -> Result<()> {
        let cm = self
            .consoles
            .get_mut(console.manifest_key())
            .ok_or_else(|| SdError::UnsupportedConsole(console.to_string()))?;
        for id in ids {
            let item = cm
                .artifacts
                .iter_mut()
                .find(|a| &a.id == id)
                .ok_or_else(|| SdError::Manifest(format!("Unknown component {id}")))?;
            item.required = true;
        }
        Ok(())
    }

    /// Load the bundled manifest embedded at build time.
    pub fn embedded() -> Result<Self> {
        Self::from_json_bytes(EMBEDDED_MANIFEST_JSON.as_bytes())
    }

    /// Load the best locally verified manifest without touching the network:
    /// prefers a valid, non-older Ed25519-verified cached manifest over the embedded one.
    pub fn load_default() -> Result<Self> {
        let embedded = Self::embedded()?;
        let Some(dir) = Self::default_cache_dir() else {
            return Ok(embedded);
        };
        Ok(
            Self::load_cached_from(&dir, &OFFICIAL_MANIFEST_PUBLIC_KEY, &embedded, Utc::now())
                .unwrap_or(embedded),
        )
    }

    /// Platform-appropriate local cache directory for verified remote manifests.
    pub fn default_cache_dir() -> Option<PathBuf> {
        #[cfg(target_os = "windows")]
        {
            std::env::var_os("LOCALAPPDATA").map(|p| PathBuf::from(p).join("openpak-sd-tool"))
        }
        #[cfg(target_os = "macos")]
        {
            std::env::var_os("HOME")
                .map(|p| PathBuf::from(p).join("Library/Caches/openpak-sd-tool"))
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|s| !s.is_empty()) {
                return Some(PathBuf::from(xdg).join("openpak-sd-tool"));
            }
            std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".cache/openpak-sd-tool"))
        }
    }

    /// Load and re-verify a cached manifest+signature pair from `dir`.
    /// Rejects tampered files or manifests older than `embedded` (anti-rollback).
    pub fn load_cached_from(
        dir: &Path,
        public_key: &[u8; 32],
        embedded: &Self,
        now: DateTime<Utc>,
    ) -> Option<Self> {
        let manifest_bytes = std::fs::read(dir.join(CACHED_MANIFEST_FILE)).ok()?;
        let sig_bytes = std::fs::read(dir.join(CACHED_SIG_FILE)).ok()?;
        let cached =
            Self::verify_and_parse(&manifest_bytes, &sig_bytes, public_key, now, false).ok()?;
        if cached.generated_at < embedded.generated_at {
            return None;
        }
        if cached.is_expired(now) && !embedded.is_expired(now) {
            return None;
        }
        Some(cached)
    }

    /// Persist a verified manifest+signature pair atomically into `dir`.
    pub fn save_cached_to(dir: &Path, manifest_bytes: &[u8], sig_bytes: &[u8]) -> Result<()> {
        std::fs::create_dir_all(dir).map_err(|e| SdError::io(dir.display().to_string(), e))?;
        write_bytes_durable(&dir.join(CACHED_SIG_FILE), sig_bytes)?;
        write_bytes_durable(&dir.join(CACHED_MANIFEST_FILE), manifest_bytes)?;
        Ok(())
    }

    /// Fetch and Ed25519-verify a remote manifest and detached signature over HTTPS.
    pub fn fetch_latest_from(
        manifest_url: &str,
        sig_url: &str,
        public_key: &[u8; 32],
        now: DateTime<Utc>,
    ) -> Result<(Self, Vec<u8>, Vec<u8>)> {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(MANIFEST_FETCH_TIMEOUT_SECS))
            .build();
        let ua = concat!("openpak-sd/", env!("CARGO_PKG_VERSION"));

        let fetch = |url: &str, id: &str, max_bytes: u64| -> Result<Vec<u8>> {
            let resp =
                agent
                    .get(url)
                    .set("User-Agent", ua)
                    .call()
                    .map_err(|e| SdError::Download {
                        id: id.into(),
                        reason: e.to_string(),
                    })?;
            let mut buf = Vec::new();
            resp.into_reader()
                .take(max_bytes + 1)
                .read_to_end(&mut buf)
                .map_err(|e| SdError::Download {
                    id: id.into(),
                    reason: e.to_string(),
                })?;
            if buf.len() as u64 > max_bytes {
                return Err(SdError::Manifest(format!(
                    "remote {id} exceeds {max_bytes} byte limit"
                )));
            }
            Ok(buf)
        };

        let manifest_bytes = fetch(manifest_url, "sd-manifest.json", MAX_MANIFEST_BYTES)?;
        let sig_bytes = fetch(sig_url, "sd-manifest.json.sig", MAX_SIG_BYTES)?;
        let parsed = Self::verify_and_parse(&manifest_bytes, &sig_bytes, public_key, now, true)?;
        Ok((parsed, manifest_bytes, sig_bytes))
    }

    /// Fetch the latest official signed catalog, enforce anti-rollback against the embedded
    /// and cached manifests, and persist it to the local verified cache.
    pub fn refresh_latest() -> Result<ManifestRefresh> {
        let embedded = Self::embedded()?;
        let baseline = Self::load_default()?;
        let (remote, manifest_bytes, sig_bytes) = Self::fetch_latest_from(
            DEFAULT_MANIFEST_URL,
            DEFAULT_MANIFEST_SIG_URL,
            &OFFICIAL_MANIFEST_PUBLIC_KEY,
            Utc::now(),
        )?;
        if remote.generated_at < embedded.generated_at
            || remote.generated_at < baseline.generated_at
        {
            let source = if baseline.manifest_id == embedded.manifest_id {
                ManifestSource::Embedded
            } else {
                ManifestSource::Cached
            };
            return Ok(ManifestRefresh {
                manifest: baseline,
                source,
                updated: false,
            });
        }
        if let Some(dir) = Self::default_cache_dir() {
            let _ = Self::save_cached_to(&dir, &manifest_bytes, &sig_bytes);
        }
        let updated = remote.manifest_id != baseline.manifest_id
            || remote.generated_at > baseline.generated_at;
        Ok(ManifestRefresh {
            manifest: remote,
            source: ManifestSource::Remote,
            updated,
        })
    }

    /// Refresh the signed remote catalog when online, falling back cleanly to the best
    /// local manifest (verified cache or embedded) if offline or unreachable.
    pub fn refresh_or_fallback() -> (Self, ManifestSource, Option<String>) {
        match Self::refresh_latest() {
            Ok(r) => (r.manifest, r.source, None),
            Err(err) => {
                let embedded = Self::embedded().expect("embedded manifest must be valid");
                let fallback = Self::load_default().unwrap_or_else(|_| embedded.clone());
                let source = if fallback.manifest_id == embedded.manifest_id {
                    ManifestSource::Embedded
                } else {
                    ManifestSource::Cached
                };
                (fallback, source, Some(err.to_string()))
            }
        }
    }

    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self> {
        let m: Self = serde_json::from_slice(bytes)
            .map_err(|e| SdError::Manifest(format!("invalid manifest JSON: {e}")))?;
        if m.schema_version != 1 {
            return Err(SdError::Manifest(format!(
                "unsupported manifest schema_version {}",
                m.schema_version
            )));
        }
        Ok(m)
    }

    pub fn from_file(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path).map_err(|e| SdError::io(path.display().to_string(), e))?;
        Self::from_json_bytes(&bytes)
    }

    /// Verify an Ed25519 signature (64 raw bytes or 128-char hex) over raw manifest bytes,
    /// then parse and optionally enforce expiry.
    pub fn verify_and_parse(
        manifest_bytes: &[u8],
        sig_bytes: &[u8],
        public_key_bytes: &[u8; 32],
        now: DateTime<Utc>,
        enforce_expiry: bool,
    ) -> Result<Self> {
        let raw_sig: [u8; 64] = if sig_bytes.len() == 64 {
            sig_bytes
                .try_into()
                .map_err(|_| SdError::Signature("invalid signature length".into()))?
        } else {
            let trimmed = std::str::from_utf8(sig_bytes)
                .map_err(|_| {
                    SdError::Signature("signature is neither 64 bytes nor UTF-8 hex".into())
                })?
                .trim();
            let decoded = hex::decode(trimmed)
                .map_err(|e| SdError::Signature(format!("invalid hex signature: {e}")))?;
            decoded
                .try_into()
                .map_err(|_| SdError::Signature("decoded hex signature must be 64 bytes".into()))?
        };

        let key = VerifyingKey::from_bytes(public_key_bytes)
            .map_err(|e| SdError::Signature(format!("invalid Ed25519 public key: {e}")))?;
        let signature = Signature::from_bytes(&raw_sig);
        key.verify(manifest_bytes, &signature)
            .map_err(|_| SdError::Signature("Ed25519 signature does not match manifest".into()))?;

        let parsed = Self::from_json_bytes(manifest_bytes)?;
        if enforce_expiry && parsed.is_expired(now) {
            return Err(SdError::Expired(parsed.expires_at.to_rfc3339()));
        }
        Ok(parsed)
    }

    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        now > self.expires_at
    }

    pub fn console(&self, kind: ConsoleKind) -> Option<&ConsoleManifest> {
        self.consoles.get(kind.manifest_key())
    }

    pub fn switch_rules(&self) -> Result<&SwitchRules> {
        self.console(ConsoleKind::Switch)
            .and_then(|c| c.switch_rules.as_ref())
            .ok_or_else(|| SdError::Manifest("missing switch_rules in manifest".into()))
    }

    pub fn wiiu_rules(&self) -> Result<&WiiURules> {
        self.console(ConsoleKind::WiiU)
            .and_then(|c| c.wiiu_rules.as_ref())
            .ok_or_else(|| SdError::Manifest("missing wiiu_rules in manifest".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn embedded_manifest_parses_all_consoles() {
        let m = Manifest::embedded().expect("embedded manifest should parse");
        assert_eq!(m.schema_version, 1);
        for kind in [
            ConsoleKind::Switch,
            ConsoleKind::WiiU,
            ConsoleKind::ThreeDs,
            ConsoleKind::Wii,
            ConsoleKind::Ds,
        ] {
            assert!(
                m.console(kind).is_some(),
                "missing console {} in embedded manifest",
                kind.manifest_key()
            );
        }
        let sw = m.switch_rules().expect("switch rules");
        assert_eq!(sw.package_size, 0x80_0000);
        assert!(sw.outdated_openpak_packages.len() >= 13);
        let wiiu = m.wiiu_rules().expect("wiiu rules");
        assert!(!wiiu.patcher_wuhb_sha256.is_empty());
        assert!(!wiiu.module_wms_sha256.is_empty());
        assert!(!wiiu.plugin_wps_sha256.is_empty());
        // Official embedded Ed25519 verifying key must be a valid compressed curve point.
        VerifyingKey::from_bytes(&OFFICIAL_MANIFEST_PUBLIC_KEY).expect("valid official key");
    }

    #[test]
    fn verified_cache_roundtrip_tamper_and_anti_rollback() {
        let dir = tempfile::TempDir::new().unwrap();
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let pub_bytes = signing_key.verifying_key().to_bytes();

        let embedded = Manifest::embedded().unwrap();
        let mut newer = embedded.clone();
        newer.manifest_id = "openpak-sd-newer".into();
        newer.generated_at = embedded.generated_at + chrono::Duration::days(1);
        newer.expires_at = newer.generated_at + chrono::Duration::days(180);
        let newer_bytes = serde_json::to_vec(&newer).unwrap();
        let newer_sig = hex::encode(signing_key.sign(&newer_bytes).to_bytes());
        let now = newer.generated_at + chrono::Duration::hours(1);

        Manifest::save_cached_to(dir.path(), &newer_bytes, newer_sig.as_bytes()).unwrap();
        let loaded = Manifest::load_cached_from(dir.path(), &pub_bytes, &embedded, now)
            .expect("valid newer cache loads");
        assert_eq!(loaded.manifest_id, "openpak-sd-newer");

        // Anti-rollback: if embedded is newer than cached, cached is rejected.
        let mut even_newer_embedded = newer.clone();
        even_newer_embedded.generated_at = newer.generated_at + chrono::Duration::days(2);
        assert!(
            Manifest::load_cached_from(dir.path(), &pub_bytes, &even_newer_embedded, now).is_none()
        );

        // Tampered cache is rejected.
        let mut tampered = newer_bytes.clone();
        tampered[0] = b' ';
        Manifest::save_cached_to(dir.path(), &tampered, newer_sig.as_bytes()).unwrap();
        assert!(Manifest::load_cached_from(dir.path(), &pub_bytes, &embedded, now).is_none());
    }

    #[test]
    fn ed25519_verification_rejects_tampering_and_expiry() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let pub_bytes = signing_key.verifying_key().to_bytes();
        let raw = EMBEDDED_MANIFEST_JSON.as_bytes();
        let sig = signing_key.sign(raw);

        let now = DateTime::parse_from_rfc3339("2026-12-24T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let parsed =
            Manifest::verify_and_parse(raw, &sig.to_bytes(), &pub_bytes, now, true).unwrap();
        assert_eq!(
            parsed.manifest_id,
            Manifest::embedded().unwrap().manifest_id
        );

        // Hex-encoded signature also works.
        let sig_hex = format!("{}\n", hex::encode(sig.to_bytes()));
        Manifest::verify_and_parse(raw, sig_hex.as_bytes(), &pub_bytes, now, true).unwrap();

        // Tampered payload fails.
        let mut tampered = raw.to_vec();
        tampered[0] = b' ';
        assert!(matches!(
            Manifest::verify_and_parse(&tampered, &sig.to_bytes(), &pub_bytes, now, true),
            Err(SdError::Signature(_))
        ));

        // Expired timestamp fails when enforce_expiry=true, succeeds when false (offline recovery).
        let future = DateTime::parse_from_rfc3339("2028-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert!(matches!(
            Manifest::verify_and_parse(raw, &sig.to_bytes(), &pub_bytes, future, true),
            Err(SdError::Expired(_))
        ));
        Manifest::verify_and_parse(raw, &sig.to_bytes(), &pub_bytes, future, false).unwrap();
    }
}
