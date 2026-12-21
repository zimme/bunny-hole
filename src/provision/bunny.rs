//! Bunny API adapter for the separate provisioning worker. The worker's Bunny CLI
//! profile supplies authentication. No request accepts an API URL or credential.

use super::{Intent, Observation, Provider, ProviderError, ResourceKind, WorkerConfig};
use base64::Engine;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const CNAME: u8 = 2;
const DNS_TTL: u32 = 60;

pub struct BunnyProvider<R = ProcessRunner> {
    zone_id: u64,
    profile: String,
    runner: R,
    hostname_receipt: Option<HostnameReceipt>,
}

/// The exact hostname ID acknowledged by the ledger on this reconciliation pass.
struct HostnameReceipt {
    route_id: [u8; 32],
    zone_id: u64,
    hostname: String,
    id: u64,
}

/// Process boundary used for deterministic tests without credentials or network calls.
pub trait Runner {
    fn run(&mut self, executable: &str, args: &[&str]) -> Result<ProcessOutput, ProviderError>;
}

pub struct ProcessOutput {
    pub status: i32,
    pub stdout: Vec<u8>,
}

pub struct ProcessRunner;

impl BunnyProvider<ProcessRunner> {
    pub fn new(zone_id: u64, profile: &str) -> Result<Self, ProviderError> {
        Self::with_runner(zone_id, profile, ProcessRunner)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DnsZone {
    id: u64,
    domain: String,
    records: Vec<DnsRecord>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DnsRecord {
    id: u64,
    name: String,
    #[serde(rename = "Type")]
    kind: u8,
    value: Option<String>,
    comment: Option<String>,
    disabled: bool,
    accelerated: bool,
}

#[derive(Deserialize)]
struct CreatedRecord {
    #[serde(rename = "Id")]
    id: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct PullZone {
    id: u64,
    hostnames: Vec<PullHostname>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct PullHostname {
    id: u64,
    value: String,
    is_system_hostname: bool,
    is_managed_hostname: bool,
    has_certificate: bool,
    #[serde(rename = "ForceSSL", default)]
    force_ssl: bool,
    certificate: Option<String>,
}

impl PullHostname {
    fn custom(&self) -> bool {
        self.id > 0 && !self.is_system_hostname && !self.is_managed_hostname
    }

    fn tls_id(&self) -> Option<String> {
        if !self.has_certificate {
            return None;
        }
        let raw = self.certificate.as_deref()?.trim();
        let pem = if raw.starts_with("-----BEGIN CERTIFICATE-----") {
            raw.as_bytes().to_vec()
        } else {
            // Live Bunny GET /pullzone/{id}?includeCertificate=true returns base64-encoded PEM.
            let decoded = base64::engine::general_purpose::STANDARD.decode(raw).ok()?;
            let text = std::str::from_utf8(&decoded).ok()?.trim();
            if !text.starts_with("-----BEGIN CERTIFICATE-----") {
                return None;
            }
            text.as_bytes().to_vec()
        };
        Some(format!(
            "{}-{}",
            self.id,
            crate::identity::hex(&Sha256::digest(&pem))
        ))
    }
}

impl<R: Runner> BunnyProvider<R> {
    pub fn with_runner(zone_id: u64, profile: &str, runner: R) -> Result<Self, ProviderError> {
        if zone_id == 0
            || zone_id > i64::MAX as u64
            || !(1..=64).contains(&profile.len())
            || !profile.as_bytes()[0].is_ascii_alphanumeric()
            || !profile
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(ProviderError::Denied);
        }
        Ok(Self {
            zone_id,
            profile: profile.to_owned(),
            runner,
            hostname_receipt: None,
        })
    }

    fn api(
        &mut self,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> Result<Vec<u8>, ProviderError> {
        let body = body.map(|body| body.to_string());
        let mut args = vec![
            "api",
            method,
            path,
            "--profile",
            &self.profile,
            "--output",
            "json",
        ];
        if let Some(body) = &body {
            args.extend(["--body", body]);
        }
        let output = self.runner.run("bunny", &args)?;
        if output.status != 0 {
            // bunny api does not document machine-readable HTTP failure statuses.
            return Err(ProviderError::Transient);
        }
        Ok(output.stdout)
    }

    fn dns_zone(&mut self, config: &WorkerConfig) -> Result<DnsZone, ProviderError> {
        let zone: DnsZone =
            decode(&self.api("GET", &format!("/dnszone/{}", self.zone_id), None)?)?;
        if zone.id != self.zone_id || !same_dns_name(&zone.domain, &config.zone_domain) {
            return Err(ProviderError::InvalidResponse);
        }
        Ok(zone)
    }

    fn observe_dns(
        &mut self,
        config: &WorkerConfig,
        intent: &Intent,
        id: Option<&str>,
    ) -> Result<Observation, ProviderError> {
        let zone = self.dns_zone(config)?;
        let relative = relative_name(config, &intent.hostname)?;
        let marker = dns_marker(intent);
        let mut candidates = zone.records.iter().filter(|record| {
            same_dns_name(&record.name, relative)
                || same_dns_name(&record.name, &intent.hostname)
                || record.comment.as_deref() == Some(&marker)
                || id.is_some_and(|id| id == record.id.to_string())
        });
        let Some(record) = candidates.next() else {
            return Ok(Observation::Absent);
        };
        if candidates.next().is_some() {
            return Ok(Observation::Ambiguous);
        }
        let owned_id = record.id.to_string();
        let owned = record.id != 0
            && (record.name.eq_ignore_ascii_case(relative)
                || (record.name.ends_with('.') && same_dns_name(&record.name, &intent.hostname)))
            && record.kind == CNAME
            && record
                .value
                .as_deref()
                .is_some_and(|value| same_dns_name(value, &config.dns_target))
            && record.comment.as_deref() == Some(&marker)
            && !record.disabled
            && !record.accelerated
            && id.is_none_or(|id| id == owned_id);
        Ok(if owned {
            Observation::Owned(owned_id)
        } else {
            Observation::Foreign
        })
    }

    /// Reuse an operator-created binding read-only. Never import foreign IDs
    /// into the ledger or repair a partially configured external hostname.
    pub fn preconfigured(
        &mut self,
        config: &WorkerConfig,
        intent: &Intent,
    ) -> Result<Option<bool>, ProviderError> {
        let zone_id = validate(config, &intent.hostname)?;
        if !config.integrated || intent.operation != super::Operation::Ensure {
            return Err(ProviderError::Denied);
        }
        let zone = self.dns_zone(config)?;
        let relative = relative_name(config, &intent.hostname)?;
        let mut matches = zone.records.iter().filter(|row| {
            same_dns_name(&row.name, relative) || same_dns_name(&row.name, &intent.hostname)
        });
        let Some(row) = matches.next() else {
            return Ok(None);
        };
        if row.comment.as_deref() == Some(&dns_marker(intent)) {
            return Ok(None);
        }
        if matches.next().is_some()
            || row.kind != CNAME
            || row.disabled
            || row.accelerated
            || row.comment.as_deref().is_some_and(|s| !s.is_empty())
            || !row
                .value
                .as_deref()
                .is_some_and(|value| same_dns_name(value, &config.dns_target))
        {
            return Err(ProviderError::Denied);
        }
        let Ok(host) = self.pull_hostname(zone_id, config, &intent.hostname)? else {
            return Err(ProviderError::Denied);
        };
        if !host.has_certificate {
            return Err(ProviderError::Denied);
        }
        self.verify_public(config, &intent.hostname, true).map(Some)
    }

    fn pull_zone(&mut self, zone_id: u64, target: &str) -> Result<PullZone, ProviderError> {
        let zone: PullZone = decode(&self.api(
            "GET",
            &format!("/pullzone/{zone_id}?includeCertificate=true"),
            None,
        )?)?;
        let mut targets = zone
            .hostnames
            .iter()
            .filter(|host| same_dns_name(&host.value, target));
        if zone.id != zone_id
            || !targets
                .next()
                .is_some_and(|host| host.is_system_hostname || host.is_managed_hostname)
            || targets.next().is_some()
        {
            return Err(ProviderError::InvalidResponse);
        }
        Ok(zone)
    }

    fn pull_hostname(
        &mut self,
        zone_id: u64,
        config: &WorkerConfig,
        hostname: &str,
    ) -> Result<Result<PullHostname, Observation>, ProviderError> {
        let zone = self.pull_zone(zone_id, &config.dns_target)?;
        let mut matches = zone
            .hostnames
            .into_iter()
            .filter(|host| same_dns_name(&host.value, hostname));
        let Some(host) = matches.next() else {
            return Ok(Err(Observation::Absent));
        };
        if matches.next().is_some() {
            return Ok(Err(Observation::Ambiguous));
        }
        if !host.custom() {
            return Ok(Err(Observation::Foreign));
        }
        Ok(Ok(host))
    }
}

impl<R: Runner> Provider for BunnyProvider<R> {
    fn observe_marker(
        &mut self,
        kind: ResourceKind,
        config: &WorkerConfig,
        intent: &Intent,
    ) -> Result<Observation, ProviderError> {
        let zone = validate(config, &intent.hostname)?;
        if kind == ResourceKind::Dns {
            self.hostname_receipt = None;
            return self.observe_dns(config, intent, None);
        }
        let host = match self.pull_hostname(zone, config, &intent.hostname)? {
            Ok(host) => host,
            Err(observation) => return Ok(observation),
        };
        Ok(match kind {
            ResourceKind::Tls if !host.has_certificate => Observation::Absent,
            // Issuance can complete after the HTTP request timed out. Only an
            // independently verified hostname receipt permits a read-only probe.
            // This handle is never evidence of certificate ownership for removal.
            ResourceKind::Tls
                if config.integrated
                    && intent.operation == super::Operation::Ensure
                    && self.hostname_receipt.as_ref().is_some_and(|receipt| {
                        receipt.route_id == intent.route_id
                            && receipt.zone_id == zone
                            && receipt.hostname == intent.hostname
                            && receipt.id == host.id
                    }) =>
            {
                Observation::Owned(format!("{}-observed", host.id))
            }
            _ => Observation::Ambiguous,
        })
    }

    fn observe_id(
        &mut self,
        kind: ResourceKind,
        config: &WorkerConfig,
        intent: &Intent,
        id: &str,
    ) -> Result<Observation, ProviderError> {
        let zone = validate(config, &intent.hostname)?;
        if kind == ResourceKind::Dns {
            self.hostname_receipt = None;
            return self.observe_dns(config, intent, Some(id));
        }
        let host = match self.pull_hostname(zone, config, &intent.hostname)? {
            Ok(host) => host,
            Err(observation) => return Ok(observation),
        };
        match kind {
            ResourceKind::Hostname if host.id.to_string() == id => {
                self.hostname_receipt = Some(HostnameReceipt {
                    route_id: intent.route_id,
                    zone_id: zone,
                    hostname: intent.hostname.clone(),
                    id: host.id,
                });
                Ok(Observation::Owned(id.to_owned()))
            }
            ResourceKind::Tls if id == format!("{}-observed", host.id) => {
                if config.integrated && intent.operation == super::Operation::Ensure {
                    Ok(Observation::Owned(id.to_owned()))
                } else {
                    Ok(Observation::Ambiguous)
                }
            }
            ResourceKind::Tls if id == format!("{}-issued", host.id) => {
                // The receipt records an acknowledged issuance call. It does not
                // identify a certificate for deletion, even after issuance completes.
                Ok(match intent.operation {
                    super::Operation::Ensure => Observation::Owned(id.to_owned()),
                    super::Operation::Release => Observation::Ambiguous,
                })
            }
            ResourceKind::Tls
                if !host.has_certificate && id.starts_with(&format!("{}-", host.id)) =>
            {
                Ok(Observation::Absent)
            }
            ResourceKind::Tls if host.tls_id().as_deref() == Some(id) => {
                Ok(Observation::Owned(id.to_owned()))
            }
            // Bunny can finalize or renew a free certificate on an owned hostname
            // verified in this pass. Update the recorded digest during Ensure, while
            // Release continues to require an exact digest match.
            ResourceKind::Tls
                if intent.operation == super::Operation::Ensure
                    && id.starts_with(&format!("{}-", host.id))
                    && self.hostname_receipt.as_ref().is_some_and(|receipt| {
                        receipt.route_id == intent.route_id
                            && receipt.zone_id == zone
                            && receipt.hostname == intent.hostname
                            && receipt.id == host.id
                    }) =>
            {
                Ok(host
                    .tls_id()
                    .map_or(Observation::Foreign, Observation::Owned))
            }
            _ => Ok(Observation::Foreign),
        }
    }

    fn ensure(
        &mut self,
        kind: ResourceKind,
        config: &WorkerConfig,
        intent: &Intent,
    ) -> Result<String, ProviderError> {
        let zone = validate(config, &intent.hostname)?;
        let hostname = intent.hostname.as_str();
        match kind {
            ResourceKind::Dns => {
                // The worker has just checked the configured zone and name. The
                // exact marker makes a timeout recoverable on provider read-back.
                let relative = relative_name(config, hostname)?;
                let marker = dns_marker(intent);
                let existing = self.observe_dns(config, intent, None)?;
                match existing {
                    Observation::Absent => {}
                    Observation::Owned(id) => return Ok(id),
                    _ => return Err(ProviderError::InvalidResponse),
                }
                let pull = self.pull_zone(zone, &config.dns_target)?;
                if config.integrated
                    && pull
                        .hostnames
                        .iter()
                        .any(|entry| same_dns_name(&entry.value, hostname))
                {
                    return Err(ProviderError::Denied);
                }
                let record: CreatedRecord = decode(&self.api(
                    "PUT",
                    &format!("/dnszone/{}/records", self.zone_id),
                    Some(json!({
                        "Name": relative, "Type": CNAME, "Value": config.dns_target,
                        "Ttl": DNS_TTL, "Comment": marker, "Accelerated": false,
                        "Disabled": false, "AutoSslIssuance": false
                    })),
                )?)?;
                let id = record.id.to_string();
                if self.observe_dns(config, intent, Some(&id))? != Observation::Owned(id.clone()) {
                    return Err(ProviderError::InvalidResponse);
                }
                Ok(id)
            }
            ResourceKind::Hostname => {
                if !matches!(
                    self.pull_hostname(zone, config, hostname)?,
                    Err(Observation::Absent)
                ) {
                    return Err(ProviderError::InvalidResponse);
                }
                self.api(
                    "POST",
                    &format!("/pullzone/{zone}/addHostname"),
                    Some(json!({ "Hostname": hostname })),
                )?;
                let Ok(host) = self.pull_hostname(zone, config, hostname)? else {
                    return Err(ProviderError::InvalidResponse);
                };
                if host.has_certificate {
                    return Err(ProviderError::InvalidResponse);
                }
                self.hostname_receipt = Some(HostnameReceipt {
                    route_id: intent.route_id,
                    zone_id: zone,
                    hostname: hostname.to_owned(),
                    id: host.id,
                });
                Ok(host.id.to_string())
            }
            ResourceKind::Tls => {
                let Ok(host) = self.pull_hostname(zone, config, hostname)? else {
                    return Err(ProviderError::InvalidResponse);
                };
                let receipt_matches = self.hostname_receipt.as_ref().is_some_and(|receipt| {
                    receipt.route_id == intent.route_id
                        && receipt.zone_id == zone
                        && receipt.hostname == hostname
                        && receipt.id == host.id
                });
                if !receipt_matches || host.has_certificate {
                    return Err(ProviderError::InvalidResponse);
                }
                self.api(
                    "GET",
                    &format!("/pullzone/loadFreeCertificate?hostname={hostname}"),
                    None,
                )?;
                // Some API responses omit the certificate or show issuance still
                // pending. Preserve the acknowledgement before polling readiness.
                let receipt = format!("{}-issued", host.id);
                match self.pull_hostname(zone, config, hostname) {
                    Ok(Ok(current)) if current.id == host.id => {
                        if current.has_certificate && !current.force_ssl {
                            let _ = self.api(
                                "POST",
                                &format!("/pullzone/{zone}/setForceSSL"),
                                Some(json!({ "Hostname": hostname, "ForceSSL": true })),
                            );
                        }
                        Ok(current.tls_id().unwrap_or(receipt))
                    }
                    Ok(Ok(_)) | Ok(Err(Observation::Foreign | Observation::Ambiguous)) => {
                        Err(ProviderError::InvalidResponse)
                    }
                    _ => Ok(receipt),
                }
            }
        }
    }

    fn delete(
        &mut self,
        kind: ResourceKind,
        config: &WorkerConfig,
        intent: &Intent,
        id: &str,
    ) -> Result<(), ProviderError> {
        let zone = validate(config, &intent.hostname)?;
        let hostname = intent.hostname.as_str();
        if kind == ResourceKind::Dns {
            match self.observe_dns(config, intent, Some(id))? {
                Observation::Absent => return Ok(()),
                Observation::Owned(owned) if owned == id => {}
                _ => return Err(ProviderError::InvalidResponse),
            }
            self.api(
                "DELETE",
                &format!("/dnszone/{}/records/{id}", self.zone_id),
                None,
            )?;
            return Ok(());
        }
        let host = match self.pull_hostname(zone, config, hostname)? {
            Ok(host) => host,
            Err(Observation::Absent) => return Ok(()),
            Err(_) => return Err(ProviderError::InvalidResponse),
        };
        let operation = match kind {
            ResourceKind::Hostname if host.id.to_string() == id && !host.has_certificate => {
                "removeHostname"
            }
            ResourceKind::Tls if host.tls_id().as_deref() == Some(id) => "removeCertificate",
            _ => return Err(ProviderError::InvalidResponse),
        };
        self.api(
            "DELETE",
            &format!("/pullzone/{zone}/{operation}"),
            Some(json!({ "Hostname": hostname })),
        )?;
        Ok(())
    }

    fn verify_public(
        &mut self,
        config: &WorkerConfig,
        hostname: &str,
        should_exist: bool,
    ) -> Result<bool, ProviderError> {
        let zone = validate(config, hostname)?;
        if should_exist {
            let Ok(host) = self.pull_hostname(zone, config, hostname)? else {
                return Ok(false);
            };
            if !host.has_certificate
                || self.hostname_receipt.as_ref().is_some_and(|receipt| {
                    receipt.zone_id != zone || receipt.hostname != hostname || receipt.id != host.id
                })
            {
                return Ok(false);
            }
            if !host.force_ssl
                && self.hostname_receipt.as_ref().is_some_and(|receipt| {
                    receipt.zone_id == zone && receipt.hostname == hostname && receipt.id == host.id
                })
            {
                self.api(
                    "POST",
                    &format!("/pullzone/{zone}/setForceSSL"),
                    Some(json!({ "Hostname": hostname, "ForceSSL": true })),
                )?;
            }
        }
        let fqdn = format!("{hostname}.");
        let output = self.runner.run(
            "dig",
            &[
                "-r",
                "+time=2",
                "+tries=1",
                "+noall",
                "+comments",
                "+answer",
                &fqdn,
                "CNAME",
            ],
        )?;
        if output.status != 0 {
            return Ok(false);
        }
        let answer =
            std::str::from_utf8(&output.stdout).map_err(|_| ProviderError::InvalidResponse)?;
        if !should_exist {
            // A timeout, SERVFAIL, or an empty CNAME answer does not establish absence.
            return Ok(dns_status(answer, "NXDOMAIN") && answers(answer).next().is_none());
        }
        if !dns_status(answer, "NOERROR") {
            return Ok(false);
        }
        let mut records = answers(answer);
        if !records.next().is_some_and(|line| {
            let fields: Vec<_> = line.split_ascii_whitespace().collect();
            matches!(fields.as_slice(), [name, _, "IN", "CNAME", value]
                if same_dns_name(name, hostname) && same_dns_name(value, &config.dns_target))
        }) || records.next().is_some()
        {
            return Ok(false);
        }
        let url = format!("https://{hostname}/");
        let output = self.runner.run(
            "curl",
            &[
                "-q",
                "--silent",
                "--noproxy",
                "*",
                "--proto",
                "=https",
                "--connect-timeout",
                "4",
                "--max-time",
                "7",
                "--head",
                "--output",
                "/dev/null",
                "--write-out",
                "%{http_code}",
                &url,
            ],
        )?;
        let status = std::str::from_utf8(&output.stdout)
            .ok()
            .and_then(|code| code.parse::<u16>().ok());
        // Pre-activation application traffic can legitimately return 404. This probe
        // verifies edge publication and TLS, while dispatch has its own readiness gate.
        Ok(output.status == 0
            && status.is_some_and(|code| (200..500).contains(&code) && code != 421))
    }
}

fn decode<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, ProviderError> {
    serde_json::from_slice(body).map_err(|_| ProviderError::InvalidResponse)
}

fn validate(config: &WorkerConfig, hostname: &str) -> Result<u64, ProviderError> {
    config
        .validate_hostname(hostname)
        .map_err(|_| ProviderError::Denied)?;
    if config.dns_target == config.management_hostname
        || config.dns_target == config.zone_domain
        || config
            .dns_target
            .ends_with(&format!(".{}", config.zone_domain))
    {
        return Err(ProviderError::Denied);
    }
    let id = config
        .application_pull_zone_id
        .parse::<i64>()
        .map_err(|_| ProviderError::Denied)?;
    if id <= 0 || id.to_string() != config.application_pull_zone_id {
        return Err(ProviderError::Denied);
    }
    Ok(id as u64)
}

fn relative_name<'a>(config: &WorkerConfig, hostname: &'a str) -> Result<&'a str, ProviderError> {
    hostname
        .strip_suffix(&config.zone_domain)
        .and_then(|prefix| prefix.strip_suffix('.'))
        .ok_or(ProviderError::Denied)
}

fn dns_marker(intent: &Intent) -> String {
    let mut digest = Sha256::new();
    digest.update(b"carrothole/provision-dns/v1");
    digest.update(intent.route_id);
    digest.update(intent.grant_id);
    digest.update(intent.hostname.as_bytes());
    format!("carrothole:v1:{}", crate::identity::hex(&digest.finalize()))
}

fn same_dns_name(left: &str, right: &str) -> bool {
    left.strip_suffix('.')
        .unwrap_or(left)
        .eq_ignore_ascii_case(right.strip_suffix('.').unwrap_or(right))
}

fn dns_status(answer: &str, status: &str) -> bool {
    answer.lines().any(|line| {
        line.starts_with(";; ->>HEADER<<-")
            && line
                .split_once("status: ")
                .and_then(|(_, tail)| tail.split_once(','))
                .is_some_and(|(code, _)| code == status)
    })
}

fn answers(answer: &str) -> impl Iterator<Item = &str> {
    answer
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with(';'))
}

#[cfg(unix)]
impl Runner for ProcessRunner {
    fn run(&mut self, executable: &str, args: &[&str]) -> Result<ProcessOutput, ProviderError> {
        use std::{
            env,
            io::{ErrorKind, Read},
            os::{fd::OwnedFd, unix::net::UnixStream},
            process::{Command, Stdio},
            thread,
            time::{Duration, Instant},
        };

        const MAX_OUTPUT: usize = 2 * 1024 * 1024;
        let deadline = Instant::now() + Duration::from_secs(12);
        let (mut pipe, child_pipe) = UnixStream::pair().map_err(|_| ProviderError::Transient)?;
        pipe.set_nonblocking(true)
            .map_err(|_| ProviderError::Transient)?;
        let mut command = Command::new(executable);
        command
            .args(args)
            .env_clear()
            .env("NO_COLOR", "1")
            .env("CI", "true")
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::from(OwnedFd::from(child_pipe)))
            .stderr(Stdio::null());
        if let Some(path) = env::var_os("PATH") {
            command.env("PATH", path);
        }
        if executable == "bunny" {
            for variable in ["HOME", "XDG_CONFIG_HOME"] {
                if let Some(value) = env::var_os(variable) {
                    command.env(variable, value);
                }
            }
        }
        let mut child = command.spawn().map_err(|_| ProviderError::Denied)?;
        drop(command);
        let result = (|| {
            let mut stdout = Vec::new();
            let mut buffer = [0; 8192];
            let mut done = false;
            while Instant::now() < deadline {
                if !done {
                    match pipe.read(&mut buffer) {
                        Ok(0) => done = true,
                        Ok(size) => {
                            if stdout.len() + size > MAX_OUTPUT {
                                return Err(ProviderError::InvalidResponse);
                            }
                            stdout.extend_from_slice(&buffer[..size]);
                            continue;
                        }
                        Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                        Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                        Err(_) => return Err(ProviderError::Transient),
                    }
                }
                // Wait for process exit and EOF independently, since either can occur first.
                if done
                    && let Some(status) = child.try_wait().map_err(|_| ProviderError::Transient)?
                {
                    return Ok(ProcessOutput {
                        status: status.code().unwrap_or(-1),
                        stdout,
                    });
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(ProviderError::Transient)
        })();
        if result.is_err() {
            let _ = child.kill();
            let _ = child.wait();
        }
        result
    }
}

#[cfg(not(unix))]
impl Runner for ProcessRunner {
    fn run(&mut self, _: &str, _: &[&str]) -> Result<ProcessOutput, ProviderError> {
        Err(ProviderError::Denied)
    }
}
