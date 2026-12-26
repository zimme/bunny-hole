//! Strictly typed declarative host manifest (`carrothole.json`) and invariant validator.

use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fmt, path::Path};

use crate::names::is_fqdn;

pub const DEFAULT_IMAGE_NAMESPACE: &str = "zimme";
pub const DEFAULT_IMAGE_NAME: &str = "carrothole-host";
pub const DEFAULT_CONFIG_PATH: &str = "carrothole.json";
const RESERVED_WORKER_LABELS: [&str; 4] = ["carrothole", "quic", "www", "mail"];

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReleaseChannel {
    #[default]
    Stable,
    Rc,
}

impl ReleaseChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Rc => "rc",
        }
    }
}

impl fmt::Display for ReleaseChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProvisioningMode {
    #[default]
    Reviewed,
    Integrated,
    Worker,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvisioningConfig {
    #[serde(default)]
    pub mode: ProvisioningMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_dns_zone_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provision_public_key: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitOpsConfig {
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag_prefix: Option<String>,
}

fn default_true() -> bool {
    true
}

fn default_volume_size() -> u32 {
    1
}

fn default_image_namespace() -> String {
    DEFAULT_IMAGE_NAMESPACE.to_owned()
}

fn default_image_name() -> String {
    DEFAULT_IMAGE_NAME.to_owned()
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostManifest {
    pub domain: String,
    pub region: String,
    pub version: String,
    pub image_digest: String,
    pub owner_public_key: String,
    #[serde(default)]
    pub channel: ReleaseChannel,
    #[serde(default)]
    pub application_hostnames: Vec<String>,
    #[serde(default = "default_true")]
    pub manage_dns: bool,
    #[serde(default = "default_volume_size")]
    pub volume_size_gb: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_name: Option<String>,
    #[serde(default = "default_image_namespace")]
    pub image_namespace: String,
    #[serde(default = "default_image_name")]
    pub image_name: String,
    #[serde(default)]
    pub provisioning: ProvisioningConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gitops: Option<GitOpsConfig>,
}

impl HostManifest {
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
        Self::parse_and_validate(&text)
    }

    pub fn parse_and_validate(text: &str) -> Result<Self, String> {
        let manifest: Self = serde_json::from_str(text)
            .map_err(|err| format!("invalid carrothole.json schema: {err}"))?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn management_hostname(&self) -> String {
        format!("carrothole.{}", self.domain)
    }

    pub fn effective_application_name(&self) -> String {
        self.application_name
            .clone()
            .unwrap_or_else(|| format!("carrothole-{}", self.domain.replace('.', "-")))
    }

    pub fn effective_tag_prefix(&self) -> Option<&str> {
        self.gitops.as_ref().and_then(|g| g.tag_prefix.as_deref())
    }

    pub fn validate(&self) -> Result<(), String> {
        if !is_fqdn(&self.domain) || self.domain.starts_with("carrothole.") {
            return Err(
                "domain must be a lowercase DNS FQDN with at least two labels and must not start with carrothole."
                    .to_owned(),
            );
        }
        if !is_valid_region(&self.region) {
            return Err(
                "region must be a single uppercase Bunny region code (2 to 4 ASCII letters)"
                    .to_owned(),
            );
        }
        if !is_valid_version_for_channel(&self.version, self.channel) {
            let expected = match self.channel {
                ReleaseChannel::Stable => "MAJOR.MINOR.0 (channel \"stable\")",
                ReleaseChannel::Rc => "MAJOR.MINOR.0-rc.N (channel \"rc\")",
            };
            return Err(format!("version '{}' must match {expected}", self.version));
        }
        if !is_valid_digest(&self.image_digest) {
            return Err("image_digest must match sha256:<64 lowercase hex characters>".to_owned());
        }
        if !is_hex_64(&self.owner_public_key) {
            return Err("owner_public_key must be exactly 64 lowercase hex characters".to_owned());
        }
        if !(1..=100).contains(&self.volume_size_gb) {
            return Err("volume_size_gb must be between 1 and 100".to_owned());
        }
        if !is_valid_app_name(&self.effective_application_name()) {
            return Err(
                "application_name must be 3 to 63 lowercase letters, digits, or internal hyphens"
                    .to_owned(),
            );
        }
        if !is_valid_image_segment(&self.image_namespace)
            || !is_valid_image_segment(&self.image_name)
        {
            return Err(
                "image_namespace and image_name must contain only lowercase letters, digits, '.', '_', or '-'"
                    .to_owned(),
            );
        }

        let mgmt = self.management_hostname();
        let mut seen = BTreeSet::new();
        seen.insert(mgmt.clone());
        for host in &self.application_hostnames {
            if !is_fqdn(host) {
                return Err(format!(
                    "application_hostnames entry '{host}' must be an exact lowercase DNS FQDN (no wildcards)"
                ));
            }
            if !seen.insert(host.clone()) {
                return Err(format!(
                    "application_hostnames must be distinct and must not equal '{mgmt}'"
                ));
            }
            if self.manage_dns
                && host != &self.domain
                && !host.ends_with(&format!(".{}", self.domain))
            {
                return Err(format!(
                    "application hostname '{host}' must be within '{}' when manage_dns is true",
                    self.domain
                ));
            }
        }

        match self.provisioning.mode {
            ProvisioningMode::Reviewed => {
                if self.provisioning.worker_dns_zone_domain.is_some()
                    || self.provisioning.provision_public_key.is_some()
                {
                    return Err(
                        "provisioning mode 'reviewed' must not set worker_dns_zone_domain or provision_public_key"
                            .to_owned(),
                    );
                }
            }
            ProvisioningMode::Integrated => {
                if !self.manage_dns {
                    return Err(
                        "provisioning mode 'integrated' requires manage_dns to be true".to_owned(),
                    );
                }
                if self.provisioning.worker_dns_zone_domain.is_some()
                    || self.provisioning.provision_public_key.is_some()
                {
                    return Err(
                        "provisioning mode 'integrated' must not set worker_dns_zone_domain or provision_public_key"
                            .to_owned(),
                    );
                }
            }
            ProvisioningMode::Worker => {
                let Some(zone) = self.provisioning.worker_dns_zone_domain.as_deref() else {
                    return Err(
                        "provisioning mode 'worker' requires worker_dns_zone_domain".to_owned()
                    );
                };
                let Some(key) = self.provisioning.provision_public_key.as_deref() else {
                    return Err(
                        "provisioning mode 'worker' requires provision_public_key".to_owned()
                    );
                };
                if !is_hex_64(key) {
                    return Err(
                        "provision_public_key must be exactly 64 lowercase hex characters"
                            .to_owned(),
                    );
                }
                let expected_suffix = format!(".{}", self.domain);
                let Some(prefix) = zone.strip_suffix(&expected_suffix) else {
                    return Err(format!(
                        "worker_dns_zone_domain '{zone}' must be a direct child of '{}'",
                        self.domain
                    ));
                };
                if !is_fqdn(zone)
                    || prefix.contains('.')
                    || RESERVED_WORKER_LABELS.contains(&prefix)
                {
                    return Err(format!(
                        "worker_dns_zone_domain '{zone}' must be a non-reserved direct child of '{}'",
                        self.domain
                    ));
                }
            }
        }

        if let Some(gitops) = &self.gitops {
            if !is_valid_repo(&gitops.repo) {
                return Err("gitops.repo must be in owner/repo format".to_owned());
            }
            if let Some(prefix) = &gitops.tag_prefix
                && !is_valid_tag_prefix(prefix)
            {
                return Err(
                    "gitops.tag_prefix must be 1 to 32 ASCII letters, digits, '.', '_', '-', or '/'"
                        .to_owned(),
                );
            }
        }

        Ok(())
    }

    pub fn to_pretty_json(&self) -> Result<String, String> {
        serde_json::to_string_pretty(self)
            .map(|mut s| {
                s.push('\n');
                s
            })
            .map_err(|err| format!("failed to serialize carrothole.json: {err}"))
    }
}

pub fn is_valid_region(region: &str) -> bool {
    (2..=4).contains(&region.len()) && region.bytes().all(|b| b.is_ascii_uppercase())
}

pub fn is_valid_digest(digest: &str) -> bool {
    digest.strip_prefix("sha256:").is_some_and(is_hex_64)
}

pub fn is_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_decimal_no_leading_zero(part: &str, allow_zero: bool) -> bool {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if part == "0" {
        return allow_zero;
    }
    !part.starts_with('0')
}

pub fn is_valid_version_for_channel(version: &str, channel: ReleaseChannel) -> bool {
    match channel {
        ReleaseChannel::Stable => {
            let mut parts = version.split('.');
            matches!(
                (parts.next(), parts.next(), parts.next(), parts.next()),
                (Some(maj), Some(min), Some("0"), None)
                    if is_decimal_no_leading_zero(maj, true)
                        && is_decimal_no_leading_zero(min, true)
            )
        }
        ReleaseChannel::Rc => {
            let Some((core, rc_num)) = version.split_once("-rc.") else {
                return false;
            };
            is_valid_version_for_channel(core, ReleaseChannel::Stable)
                && is_decimal_no_leading_zero(rc_num, false)
        }
    }
}

fn is_valid_app_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (3..=63).contains(&bytes.len())
        && bytes[0] != b'-'
        && bytes[bytes.len() - 1] != b'-'
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn is_valid_image_segment(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

pub fn is_valid_repo(repo: &str) -> bool {
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    if name.contains('/') || owner.is_empty() || name.is_empty() {
        return false;
    }
    let ok = |s: &str| {
        s.len() <= 100
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    };
    ok(owner) && ok(name)
}

fn is_valid_tag_prefix(prefix: &str) -> bool {
    (1..=32).contains(&prefix.len())
        && !prefix.starts_with('/')
        && prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b))
}

/// Download and SLSA-verify `carrothole-deployment.tar.gz` from `zimme/carrothole` to
/// obtain the release's exact `host_digest` (requires `gh` and `tar`).
pub fn resolve_release_digest(version: &str) -> Result<String, String> {
    if !is_valid_version_for_channel(version, ReleaseChannel::Stable)
        && !is_valid_version_for_channel(version, ReleaseChannel::Rc)
    {
        return Err(format!("invalid release version '{version}'"));
    }
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).map_err(|_| "entropy unavailable".to_owned())?;
    let dir = std::env::temp_dir().join(format!("carrothole-rel-{}", crate::identity::hex(&nonce)));
    crate::fs_private::ensure_private_dir(&dir, true)
        .map_err(|err| format!("failed to create temp dir: {err}"))?;
    let result = (|| {
        let archive = dir.join("carrothole-deployment.tar.gz");
        let archive_str = archive
            .to_str()
            .ok_or_else(|| "non-UTF-8 temp path".to_owned())?;
        let dl = std::process::Command::new("gh")
            .args([
                "release",
                "download",
                version,
                "--repo",
                "zimme/carrothole",
                "--pattern",
                "carrothole-deployment.tar.gz",
                "--dir",
            ])
            .arg(&dir)
            .output()
            .map_err(|err| format!("failed to run gh release download: {err}"))?;
        if !dl.status.success() {
            return Err(format!(
                "gh release download {version} failed (exit {:?})",
                dl.status.code()
            ));
        }
        let verify = std::process::Command::new("gh")
            .args([
                "attestation",
                "verify",
                archive_str,
                "--repo",
                "zimme/carrothole",
            ])
            .output()
            .map_err(|err| format!("failed to run gh attestation verify: {err}"))?;
        if !verify.status.success() {
            return Err(format!(
                "SLSA attestation verification failed for {version}"
            ));
        }
        let extracted = std::process::Command::new("tar")
            .args(["-xzOf", archive_str, "carrothole-deployment/release.json"])
            .output()
            .map_err(|err| format!("failed to extract release.json: {err}"))?;
        if !extracted.status.success() {
            return Err("failed to read release.json from deployment archive".to_owned());
        }
        #[derive(Deserialize)]
        struct ReleaseMeta {
            version: String,
            host_digest: String,
        }
        let meta: ReleaseMeta = serde_json::from_slice(&extracted.stdout)
            .map_err(|err| format!("invalid release.json: {err}"))?;
        if meta.version != version || !is_valid_digest(&meta.host_digest) {
            return Err("release.json version or host_digest mismatch".to_owned());
        }
        Ok(meta.host_digest)
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn sample() -> HostManifest {
        HostManifest {
            domain: "example.com".to_owned(),
            region: "SE".to_owned(),
            version: "1.0.0".to_owned(),
            image_digest: format!("sha256:{}", "a".repeat(64)),
            owner_public_key: "b".repeat(64),
            channel: ReleaseChannel::Stable,
            application_hostnames: vec!["api.example.com".to_owned()],
            manage_dns: true,
            volume_size_gb: 1,
            application_name: None,
            image_namespace: DEFAULT_IMAGE_NAMESPACE.to_owned(),
            image_name: DEFAULT_IMAGE_NAME.to_owned(),
            provisioning: ProvisioningConfig::default(),
            gitops: None,
        }
    }

    #[test]
    fn validates_valid_stable_and_rc_manifests() {
        let stable = sample();
        assert!(stable.validate().is_ok());
        assert_eq!(stable.management_hostname(), "carrothole.example.com");
        assert_eq!(
            stable.effective_application_name(),
            "carrothole-example-com"
        );

        let mut rc = sample();
        rc.channel = ReleaseChannel::Rc;
        rc.version = "1.0.0-rc.33".to_owned();
        rc.gitops = Some(GitOpsConfig {
            repo: "zimme/example-deploy".to_owned(),
            tag_prefix: None,
        });
        assert!(rc.validate().is_ok());
        let encoded = rc.to_pretty_json().unwrap();
        assert!(!encoded.contains("tag_prefix"));
        assert!(HostManifest::parse_and_validate(&encoded).is_ok());
    }

    #[test]
    fn rejects_channel_mismatch_and_unsafe_fields() {
        let mut m = sample();
        m.version = "1.0.0-rc.1".to_owned();
        assert!(m.validate().is_err());

        let mut m = sample();
        m.application_hostnames = vec!["carrothole.example.com".to_owned()];
        assert!(m.validate().is_err());

        let mut m = sample();
        m.application_hostnames = vec!["*.example.com".to_owned()];
        assert!(m.validate().is_err());

        let mut m = sample();
        m.application_hostnames = vec!["api.other.com".to_owned()];
        assert!(m.validate().is_err());
        m.manage_dns = false;
        assert!(m.validate().is_ok());

        let mut m = sample();
        m.provisioning = ProvisioningConfig {
            mode: ProvisioningMode::Worker,
            worker_dns_zone_domain: Some("carrothole.example.com".to_owned()),
            provision_public_key: Some("c".repeat(64)),
        };
        assert!(m.validate().is_err());
        m.provisioning.worker_dns_zone_domain = Some("apps.example.com".to_owned());
        assert!(m.validate().is_ok());

        let extra = format!(
            "{{\"domain\":\"example.com\",\"region\":\"SE\",\"version\":\"1.0.0\",\"image_digest\":\"sha256:{}\",\"owner_public_key\":\"{}\",\"unknown\":1}}",
            "a".repeat(64),
            "b".repeat(64)
        );
        assert!(HostManifest::parse_and_validate(&extra).is_err());
    }
}
