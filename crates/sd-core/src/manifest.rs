use std::collections::BTreeMap;
use std::path::Path;

use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::analyze::ConsoleKind;
use crate::error::{Result, SdError};

/// Embedded canonical manifest bundled at compile time for offline inspection and recovery.
pub const EMBEDDED_MANIFEST_JSON: &str = include_str!("../../../manifests/sd-manifest.json");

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
        assert_eq!(sw.outdated_openpak_packages.len(), 13);
        let wiiu = m.wiiu_rules().expect("wiiu rules");
        assert!(!wiiu.patcher_wuhb_sha256.is_empty());
        assert!(!wiiu.module_wms_sha256.is_empty());
        assert!(!wiiu.plugin_wps_sha256.is_empty());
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
