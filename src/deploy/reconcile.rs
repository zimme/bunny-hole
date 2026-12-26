//! Single-pass idempotent Carrothole host reconciler (`plan` and `apply`).
//!
//! All security invariants are compiled into this reconciler:
//! - One region, one replica, one persistent volume mounted at `/data`
//! - Two CDN endpoints: `application` (8081) and `management` (8080)
//! - Caching and origin retries disabled on both Pull Zones, `AddHostHeader: true`
//! - Legacy TLS 1.0/1.1 disabled; WebSockets enabled only on management

use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{thread, time::Duration};

use super::{
    bunny_client::BunnyTransport,
    manifest::{HostManifest, ProvisioningMode},
};

const DNS_TYPE_CNAME: u64 = 2;
const DNS_TTL: u64 = 60;
const PULLZONE_POLL_ATTEMPTS: usize = 20;
const PULLZONE_POLL_DELAY: Duration = Duration::from_secs(2);

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanAction {
    pub resource: String,
    pub action: String,
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Plan {
    pub app_name: String,
    pub domain: String,
    pub management_hostname: String,
    pub region: String,
    pub version: String,
    pub image_digest: String,
    pub actions: Vec<PlanAction>,
    pub plan_hash: String,
    pub app_id: Option<String>,
    pub management_pullzone_id: Option<u64>,
    pub application_pullzone_id: Option<u64>,
    pub dns_zone_id: Option<u64>,
    pub nameservers: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DeployOutcome {
    pub app_name: String,
    pub app_id: String,
    pub domain: String,
    pub management_hostname: String,
    pub management_url: String,
    pub management_pullzone_id: u64,
    pub management_cdn_hostname: String,
    pub application_pullzone_id: u64,
    pub application_cdn_hostname: String,
    pub dns_zone_id: Option<u64>,
    pub nameservers: Vec<String>,
    pub pending_tls: Vec<String>,
    pub plan_hash: String,
}

#[derive(Clone, Debug)]
struct ExistingApp {
    id: String,
    raw: Value,
    management_pz_id: Option<u64>,
    application_pz_id: Option<u64>,
}

#[derive(Clone, Debug)]
struct ExistingDnsZone {
    id: u64,
    domain: String,
    nameservers: Vec<String>,
    records: Vec<Value>,
}

fn items(value: &Value) -> Vec<&Value> {
    if let Some(arr) = value.as_array() {
        return arr.iter().collect();
    }
    if let Some(arr) = value
        .get("items")
        .or_else(|| value.get("Items"))
        .and_then(Value::as_array)
    {
        return arr.iter().collect();
    }
    Vec::new()
}

fn find_ghcr_registry_id(transport: &mut dyn BunnyTransport) -> Result<u64, String> {
    let raw = transport.request("GET", "/mc/registries", None)?;
    for item in items(&raw) {
        let display = item
            .get("displayName")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if display == "GitHub Public"
            && let Some(id) = item.get("id").and_then(Value::as_u64)
        {
            return Ok(id);
        }
    }
    Err("could not locate the anonymous 'GitHub Public' container registry in Bunny".to_owned())
}

fn find_dns_zone(
    transport: &mut dyn BunnyTransport,
    domain: &str,
) -> Result<Option<ExistingDnsZone>, String> {
    let raw = transport.request("GET", "/dnszone", None)?;
    for item in items(&raw) {
        let z_domain = item
            .get("Domain")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if z_domain.eq_ignore_ascii_case(domain)
            && let Some(id) = item.get("Id").and_then(Value::as_u64)
        {
            let full = transport.request("GET", &format!("/dnszone/{id}"), None)?;
            return Ok(Some(parse_dns_zone(&full, id, domain)));
        }
    }
    Ok(None)
}

fn parse_dns_zone(full: &Value, fallback_id: u64, fallback_domain: &str) -> ExistingDnsZone {
    let id = full
        .get("Id")
        .and_then(Value::as_u64)
        .unwrap_or(fallback_id);
    let domain = full
        .get("Domain")
        .and_then(Value::as_str)
        .unwrap_or(fallback_domain)
        .to_owned();
    let mut nameservers = Vec::new();
    for key in ["Nameserver1", "Nameserver2"] {
        if let Some(ns) = full.get(key).and_then(Value::as_str)
            && !ns.is_empty()
        {
            nameservers.push(ns.to_owned());
        }
    }
    let records = full
        .get("Records")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    ExistingDnsZone {
        id,
        domain,
        nameservers,
        records,
    }
}

fn parse_u64_field(value: Option<&Value>) -> Option<u64> {
    let v = value?;
    v.as_u64()
        .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
        .filter(|id| *id > 0)
}

fn extract_endpoint_pz_ids(app: &Value) -> (Option<u64>, Option<u64>) {
    let mut mgmt = None;
    let mut app_pz = None;
    let Some(containers) = app.get("containerTemplates").and_then(Value::as_array) else {
        return (None, None);
    };
    for c in containers {
        let Some(endpoints) = c.get("endpoints").and_then(Value::as_array) else {
            continue;
        };
        for ep in endpoints {
            let name = ep
                .get("displayName")
                .or_else(|| ep.get("name"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            let pz_id = parse_u64_field(ep.get("pullZoneId"))
                .or_else(|| parse_u64_field(ep.get("cdn").and_then(|cdn| cdn.get("pullZoneId"))));
            match name {
                "management" => mgmt = pz_id,
                "application" => app_pz = pz_id,
                _ => {}
            }
        }
    }
    (mgmt, app_pz)
}

fn find_mc_app(
    transport: &mut dyn BunnyTransport,
    app_name: &str,
) -> Result<Option<ExistingApp>, String> {
    let raw = transport.request("GET", "/mc/apps", None)?;
    for item in items(&raw) {
        let name = item.get("name").and_then(Value::as_str).unwrap_or_default();
        if name == app_name
            && let Some(id) = item.get("id").and_then(Value::as_str)
        {
            let full = transport.request("GET", &format!("/mc/apps/{id}"), None)?;
            let (management_pz_id, application_pz_id) = extract_endpoint_pz_ids(&full);
            return Ok(Some(ExistingApp {
                id: id.to_owned(),
                raw: full,
                management_pz_id,
                application_pz_id,
            }));
        }
    }
    Ok(None)
}

fn desired_env(
    manifest: &HostManifest,
    application_pz_id: Option<u64>,
    dns_zone_id: Option<u64>,
    app_cdn_domain: Option<&str>,
) -> Vec<Value> {
    let mut entries = vec![
        (
            "CARROTHOLE_APPLICATION_LISTEN".to_owned(),
            "0.0.0.0:8081".to_owned(),
        ),
        ("CARROTHOLE_DOMAIN".to_owned(), manifest.domain.clone()),
        (
            "CARROTHOLE_MANAGEMENT_LISTEN".to_owned(),
            "0.0.0.0:8080".to_owned(),
        ),
        (
            "CARROTHOLE_OWNER_PUBLIC_KEY".to_owned(),
            manifest.owner_public_key.clone(),
        ),
        ("CARROTHOLE_PUBLIC_HTTP".to_owned(), "true".to_owned()),
        (
            "CARROTHOLE_QUIC_AUTHORITY".to_owned(),
            format!("{}:7443", manifest.management_hostname()),
        ),
        ("CARROTHOLE_QUIC_EPHEMERAL".to_owned(), "true".to_owned()),
        (
            "CARROTHOLE_QUIC_LISTEN".to_owned(),
            "127.0.0.1:7443".to_owned(),
        ),
        ("CARROTHOLE_STATE_DIR".to_owned(), "/data/state".to_owned()),
    ];
    match manifest.provisioning.mode {
        ProvisioningMode::Reviewed => {}
        ProvisioningMode::Integrated => {
            entries.push((
                "CARROTHOLE_PROVISION_API_KEY_FILE".to_owned(),
                "/data/provision-api-key".to_owned(),
            ));
            if let Some(target) = app_cdn_domain {
                entries.push((
                    "CARROTHOLE_PROVISION_DNS_TARGET".to_owned(),
                    target.to_owned(),
                ));
            }
            if let Some(zid) = dns_zone_id {
                entries.push((
                    "CARROTHOLE_PROVISION_DNS_ZONE_ID".to_owned(),
                    zid.to_string(),
                ));
            }
            if let Some(pid) = application_pz_id {
                entries.push((
                    "CARROTHOLE_PROVISION_PULL_ZONE_ID".to_owned(),
                    pid.to_string(),
                ));
            }
            entries.push((
                "CARROTHOLE_TRUSTED_HTTP_ZONE".to_owned(),
                manifest.domain.clone(),
            ));
        }
        ProvisioningMode::Worker => {
            if let Some(key) = &manifest.provisioning.provision_public_key {
                entries.push(("CARROTHOLE_PROVISION_PUBLIC_KEY".to_owned(), key.clone()));
            }
            if let Some(zone) = &manifest.provisioning.worker_dns_zone_domain {
                entries.push(("CARROTHOLE_TRUSTED_HTTP_ZONE".to_owned(), zone.clone()));
            }
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    entries
        .into_iter()
        .map(|(name, value)| json!({ "name": name, "value": value }))
        .collect()
}

const DEFAULT_MC_PACKAGE_ID: &str = "d2c1b95e-65e7-42a3-adb3-d27d9d1a4f72";

fn desired_mc_payload(
    manifest: &HostManifest,
    registry_id: u64,
    application_pz_id: Option<u64>,
    dns_zone_id: Option<u64>,
    app_cdn_domain: Option<&str>,
    existing_app: Option<&Value>,
) -> Value {
    let app_name = manifest.effective_application_name();
    let probe = json!({
        "initialDelaySeconds": 10,
        "periodSeconds": 10,
        "timeoutSeconds": 3,
        "failureThreshold": 3,
        "successThreshold": 1,
        "httpGet": {
            "request": { "path": "/healthz", "portNumber": 8080 },
            "response": { "expectedStatusCode": "OK" }
        }
    });
    let fast_probe = json!({
        "initialDelaySeconds": 2,
        "periodSeconds": 5,
        "timeoutSeconds": 3,
        "failureThreshold": 3,
        "successThreshold": 1,
        "httpGet": {
            "request": { "path": "/healthz", "portNumber": 8080 },
            "response": { "expectedStatusCode": "OK" }
        }
    });
    let startup_probe = json!({
        "initialDelaySeconds": 2,
        "periodSeconds": 5,
        "timeoutSeconds": 3,
        "failureThreshold": 30,
        "successThreshold": 1,
        "httpGet": {
            "request": { "path": "/healthz", "portNumber": 8080 },
            "response": { "expectedStatusCode": "OK" }
        }
    });

    let mut container = json!({
        "name": "host",
        "packageId": DEFAULT_MC_PACKAGE_ID,
        "imageNamespace": manifest.image_namespace,
        "imageName": manifest.image_name,
        "imageTag": manifest.version,
        "imageDigest": manifest.image_digest,
        "imageRegistryId": registry_id.to_string(),
        "imagePullPolicy": "Always",
        "entryPoint": {
            "command": "",
            "arguments": "",
            "workingDirectory": ""
        },
        "environmentVariables": desired_env(manifest, application_pz_id, dns_zone_id, app_cdn_domain),
        "endpoints": [
            {
                "displayName": "application",
                "cdn": {
                    "isSslEnabled": false,
                    "stickySessions": null,
                    "portMappings": [
                        { "containerPort": 8081 }
                    ]
                }
            },
            {
                "displayName": "management",
                "cdn": {
                    "isSslEnabled": false,
                    "stickySessions": null,
                    "portMappings": [
                        { "containerPort": 8080 }
                    ]
                }
            }
        ],
        "probes": {
            "liveness": probe,
            "readiness": fast_probe,
            "startup": startup_probe
        },
        "volumeMounts": [
            { "name": "state", "mountPath": "/data" }
        ]
    });

    let mut payload = json!({
        "name": app_name,
        "runtimeType": "Shared",
        "autoScaling": { "min": 1, "max": 1 },
        "regionSettings": {
            "allowedRegionIds": [manifest.region],
            "requiredRegionIds": [manifest.region],
            "maxAllowedRegions": 1
        },
        "volumes": [
            { "name": "state", "size": manifest.volume_size_gb }
        ]
    });

    if let Some(existing) = existing_app {
        if let Some(id) = existing.get("id").and_then(Value::as_str) {
            payload["id"] = json!(id);
        }
        if let Some(cid) = existing
            .pointer("/containerTemplates/0/id")
            .and_then(Value::as_str)
        {
            container["id"] = json!(cid);
        }
    }
    payload["containerTemplates"] = json!([container]);
    payload
}

fn app_needs_update(existing: &Value, desired: &Value) -> bool {
    let cur_min = existing.pointer("/autoScaling/min").and_then(Value::as_u64);
    let cur_max = existing.pointer("/autoScaling/max").and_then(Value::as_u64);
    if cur_min != Some(1) || cur_max != Some(1) {
        return true;
    }
    let cur_allowed = existing.pointer("/regionSettings/allowedRegionIds");
    let des_allowed = desired.pointer("/regionSettings/allowedRegionIds");
    let cur_required = existing.pointer("/regionSettings/requiredRegionIds");
    let des_required = desired.pointer("/regionSettings/requiredRegionIds");
    if cur_allowed != des_allowed || cur_required != des_required {
        return true;
    }
    let cur_c = existing.pointer("/containerTemplates/0");
    let des_c = desired.pointer("/containerTemplates/0");
    let (Some(cur_c), Some(des_c)) = (cur_c, des_c) else {
        return true;
    };
    for field in ["imageTag", "imageDigest", "imageName", "imageNamespace"] {
        if cur_c.get(field) != des_c.get(field) {
            return true;
        }
    }
    let env_map = |c: &Value| -> Vec<(String, String)> {
        let mut pairs: Vec<_> = c
            .get("environmentVariables")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|e| {
                        Some((
                            e.get("name")?.as_str()?.to_owned(),
                            e.get("value")?.as_str()?.to_owned(),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        pairs.sort();
        pairs
    };
    env_map(cur_c) != env_map(des_c)
}

fn pullzone_needs_policy_update(pz: &Value, websockets: bool) -> bool {
    pz.get("EnableWebSockets").and_then(Value::as_bool) != Some(websockets)
        || pz.get("AddHostHeader").and_then(Value::as_bool) != Some(true)
        || pz.get("EnableTLS1").and_then(Value::as_bool) != Some(false)
        || pz.get("EnableTLS1_1").and_then(Value::as_bool) != Some(false)
        || pz.get("OriginRetries").and_then(Value::as_u64) != Some(0)
        || pz
            .get("OriginRetryConnectionTimeout")
            .and_then(Value::as_bool)
            != Some(false)
        || pz.get("OriginRetry5XXResponses").and_then(Value::as_bool) != Some(false)
        || pz
            .get("OriginRetryResponseTimeout")
            .and_then(Value::as_bool)
            != Some(false)
        || pz.get("CacheControlMaxAgeOverride").and_then(Value::as_i64) != Some(0)
        || pz
            .get("CacheControlPublicMaxAgeOverride")
            .and_then(Value::as_i64)
            != Some(0)
        || pz.get("EnableSmartCache").and_then(Value::as_bool) != Some(false)
        || pz.get("CacheErrorResponses").and_then(Value::as_bool) != Some(false)
        || pz.get("EnableCacheSlice").and_then(Value::as_bool) != Some(false)
        || pz.get("IgnoreQueryStrings").and_then(Value::as_bool) != Some(false)
}

fn pullzone_policy_payload(websockets: bool) -> Value {
    json!({
        "EnableWebSockets": websockets,
        "AddHostHeader": true,
        "EnableTLS1": false,
        "EnableTLS1_1": false,
        "OriginRetries": 0,
        "OriginRetryConnectionTimeout": false,
        "OriginRetry5XXResponses": false,
        "OriginRetryResponseTimeout": false,
        "CacheControlMaxAgeOverride": 0,
        "CacheControlPublicMaxAgeOverride": 0,
        "EnableSmartCache": false,
        "CacheErrorResponses": false,
        "EnableCacheSlice": false,
        "IgnoreQueryStrings": false
    })
}

fn system_cdn_hostname(pz: &Value) -> Option<String> {
    let hosts = pz.get("Hostnames").and_then(Value::as_array)?;
    for h in hosts {
        let is_sys = h
            .get("IsSystemHostname")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || h.get("IsManagedHostname")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        if is_sys
            && let Some(val) = h.get("Value").and_then(Value::as_str)
            && !val.is_empty()
        {
            return Some(val.to_owned());
        }
    }
    None
}

fn has_hostname(pz: &Value, hostname: &str) -> bool {
    pz.get("Hostnames")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|h| {
                h.get("Value")
                    .and_then(Value::as_str)
                    .is_some_and(|v| v.eq_ignore_ascii_case(hostname))
            })
        })
}

fn hostname_cert_status(pz: &Value, hostname: &str) -> (bool, bool) {
    let Some(arr) = pz.get("Hostnames").and_then(Value::as_array) else {
        return (false, false);
    };
    for h in arr {
        if h.get("Value")
            .and_then(Value::as_str)
            .is_some_and(|v| v.eq_ignore_ascii_case(hostname))
        {
            return (
                h.get("HasCertificate")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                h.get("ForceSSL").and_then(Value::as_bool).unwrap_or(false),
            );
        }
    }
    (false, false)
}

fn relative_dns_name(domain: &str, hostname: &str) -> String {
    if hostname.eq_ignore_ascii_case(domain) {
        String::new()
    } else if let Some(prefix) = hostname.strip_suffix(&format!(".{domain}")) {
        prefix.to_owned()
    } else {
        hostname.to_owned()
    }
}

fn find_dns_record(zone: &ExistingDnsZone, relative: &str) -> Option<(u64, u64, String)> {
    for r in &zone.records {
        let name = r.get("Name").and_then(Value::as_str).unwrap_or_default();
        if name.eq_ignore_ascii_case(relative)
            && let Some(id) = r.get("Id").and_then(Value::as_u64)
        {
            let kind = r.get("Type").and_then(Value::as_u64).unwrap_or(0);
            let value = r
                .get("Value")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            return Some((id, kind, value));
        }
    }
    None
}

fn compute_plan_hash(manifest: &HostManifest, actions: &[PlanAction]) -> Result<String, String> {
    let canonical = json!({
        "manifest": manifest,
        "actions": actions,
    });
    let bytes = serde_json::to_vec(&canonical)
        .map_err(|err| format!("failed to serialize plan for hashing: {err}"))?;
    Ok(format!(
        "sha256:{}",
        crate::identity::hex(&Sha256::digest(&bytes))
    ))
}

/// Read-only inspection of live Bunny state producing a deterministic `Plan`.
pub fn plan(manifest: &HostManifest, transport: &mut dyn BunnyTransport) -> Result<Plan, String> {
    manifest.validate()?;
    let app_name = manifest.effective_application_name();
    let mgmt_host = manifest.management_hostname();
    let mut actions = Vec::new();

    let registry_id = find_ghcr_registry_id(transport)?;
    let dns_zone = if manifest.manage_dns {
        find_dns_zone(transport, &manifest.domain)?
    } else {
        None
    };
    let app = find_mc_app(transport, &app_name)?;

    if manifest.manage_dns && dns_zone.is_none() {
        actions.push(PlanAction {
            resource: format!("dns_zone:{}", manifest.domain),
            action: "create".to_owned(),
            detail: format!("create Bunny DNS zone {}", manifest.domain),
        });
    }

    let (mgmt_pz_id, app_pz_id) = app
        .as_ref()
        .map(|a| (a.management_pz_id, a.application_pz_id))
        .unwrap_or((None, None));
    let dns_zone_id = dns_zone.as_ref().map(|z| z.id);
    let nameservers = dns_zone
        .as_ref()
        .map(|z| z.nameservers.clone())
        .unwrap_or_default();

    let app_pz_data = match app_pz_id {
        Some(id) => Some(transport.request("GET", &format!("/pullzone/{id}"), None)?),
        None => None,
    };
    let mgmt_pz_data = match mgmt_pz_id {
        Some(id) => Some(transport.request("GET", &format!("/pullzone/{id}"), None)?),
        None => None,
    };
    let app_cdn = app_pz_data.as_ref().and_then(system_cdn_hostname);
    let mgmt_cdn = mgmt_pz_data.as_ref().and_then(system_cdn_hostname);

    let desired_app = desired_mc_payload(
        manifest,
        registry_id,
        app_pz_id,
        dns_zone_id,
        app_cdn.as_deref(),
        app.as_ref().map(|a| &a.raw),
    );
    match &app {
        None => actions.push(PlanAction {
            resource: format!("mc_app:{app_name}"),
            action: "create".to_owned(),
            detail: format!(
                "create Magic Containers app in {} ({}:{}@{})",
                manifest.region,
                manifest.image_name,
                manifest.version,
                &manifest.image_digest[..19]
            ),
        }),
        Some(existing) if app_needs_update(&existing.raw, &desired_app) => {
            actions.push(PlanAction {
                resource: format!("mc_app:{app_name}"),
                action: "update".to_owned(),
                detail: format!(
                    "update Magic Containers app {} to {}@{}",
                    existing.id,
                    manifest.version,
                    &manifest.image_digest[..19]
                ),
            });
        }
        Some(_) => {}
    }

    for (label, pz_id, pz_data, websockets, hosts) in [
        (
            "management",
            mgmt_pz_id,
            mgmt_pz_data.as_ref(),
            true,
            vec![mgmt_host.clone()],
        ),
        (
            "application",
            app_pz_id,
            app_pz_data.as_ref(),
            false,
            manifest.application_hostnames.clone(),
        ),
    ] {
        match (pz_id, pz_data) {
            (Some(id), Some(pz)) => {
                if pullzone_needs_policy_update(pz, websockets) {
                    actions.push(PlanAction {
                        resource: format!("pullzone:{label}:{id}"),
                        action: "update_policy".to_owned(),
                        detail: format!(
                            "disable cache/retries/legacy TLS, forward Host, websockets={websockets}"
                        ),
                    });
                }
                for host in &hosts {
                    if !has_hostname(pz, host) {
                        actions.push(PlanAction {
                            resource: format!("hostname:{host}"),
                            action: "add".to_owned(),
                            detail: format!("attach {host} to {label} Pull Zone {id}"),
                        });
                    }
                    let (has_cert, force_ssl) = hostname_cert_status(pz, host);
                    if !has_cert || !force_ssl {
                        actions.push(PlanAction {
                            resource: format!("tls:{host}"),
                            action: "ensure".to_owned(),
                            detail: format!("request free TLS and enable ForceSSL for {host}"),
                        });
                    }
                }
            }
            _ => {
                actions.push(PlanAction {
                    resource: format!("pullzone:{label}"),
                    action: "configure_after_app".to_owned(),
                    detail: format!(
                        "harden generated {label} Pull Zone (websockets={websockets}) and attach {} hostname(s)",
                        hosts.len()
                    ),
                });
            }
        }
    }

    if manifest.manage_dns {
        for (host, target_cdn) in std::iter::once((mgmt_host.as_str(), mgmt_cdn.as_deref())).chain(
            manifest
                .application_hostnames
                .iter()
                .map(|h| (h.as_str(), app_cdn.as_deref())),
        ) {
            let rel = relative_dns_name(&manifest.domain, host);
            match (&dns_zone, target_cdn) {
                (Some(zone), Some(target)) => match find_dns_record(zone, &rel) {
                    Some((_, DNS_TYPE_CNAME, val)) if val.eq_ignore_ascii_case(target) => {}
                    Some((id, _, _)) => actions.push(PlanAction {
                        resource: format!("dns_record:{host}"),
                        action: "update".to_owned(),
                        detail: format!("point record {id} to {target}"),
                    }),
                    None => actions.push(PlanAction {
                        resource: format!("dns_record:{host}"),
                        action: "create".to_owned(),
                        detail: format!("create CNAME {host} -> {target}"),
                    }),
                },
                _ => actions.push(PlanAction {
                    resource: format!("dns_record:{host}"),
                    action: "ensure".to_owned(),
                    detail: format!("point {host} to generated Pull Zone CDN hostname"),
                }),
            }
        }
    }

    let plan_hash = compute_plan_hash(manifest, &actions)?;
    Ok(Plan {
        app_name,
        domain: manifest.domain.clone(),
        management_hostname: mgmt_host,
        region: manifest.region.clone(),
        version: manifest.version.clone(),
        image_digest: manifest.image_digest.clone(),
        actions,
        plan_hash,
        app_id: app.map(|a| a.id),
        management_pullzone_id: mgmt_pz_id,
        application_pullzone_id: app_pz_id,
        dns_zone_id,
        nameservers,
    })
}

fn ensure_dns_record(
    transport: &mut dyn BunnyTransport,
    zone: &ExistingDnsZone,
    hostname: &str,
    target: &str,
) -> Result<bool, String> {
    let rel = relative_dns_name(&zone.domain, hostname);
    let body = json!({
        "Name": rel,
        "Type": DNS_TYPE_CNAME,
        "Value": target,
        "Ttl": DNS_TTL,
        "Accelerated": false,
        "Disabled": false,
        "AutoSslIssuance": false,
        "Comment": "carrothole-managed"
    });
    match find_dns_record(zone, &rel) {
        Some((_, DNS_TYPE_CNAME, val)) if val.eq_ignore_ascii_case(target) => Ok(false),
        Some((id, _, _)) => {
            transport.request(
                "POST",
                &format!("/dnszone/{}/records/{id}", zone.id),
                Some(&body),
            )?;
            Ok(true)
        }
        None => {
            transport.request("PUT", &format!("/dnszone/{}/records", zone.id), Some(&body))?;
            Ok(true)
        }
    }
}

const NEW_DNS_TLS_RETRY_DELAYS: &[Duration] = &[
    Duration::from_secs(3),
    Duration::from_secs(5),
    Duration::from_secs(7),
];
const STEADY_TLS_RETRY_DELAYS: &[Duration] = &[Duration::from_secs(3)];
const POST_GITOPS_TLS_RETRY_DELAYS: &[Duration] = &[Duration::from_secs(3), Duration::from_secs(5)];

fn set_force_ssl(
    transport: &mut dyn BunnyTransport,
    pz_id: u64,
    host: &str,
    retry_delay: Option<Duration>,
) -> bool {
    let path = format!("/pullzone/{pz_id}/setForceSSL");
    let body = json!({ "Hostname": host, "ForceSSL": true });
    if transport.request("POST", &path, Some(&body)).is_ok() {
        return true;
    }
    if let Some(delay) = retry_delay {
        if !delay.is_zero() {
            thread::sleep(delay);
        }
        return transport.request("POST", &path, Some(&body)).is_ok();
    }
    false
}

fn ensure_hostname_tls(
    transport: &mut dyn BunnyTransport,
    pz_id: u64,
    host: &str,
    retry_delays: &[Duration],
) -> bool {
    let force_ssl_retry = retry_delays
        .first()
        .copied()
        .map(|d| d.min(Duration::from_secs(2)));
    let cert_path = format!("/pullzone/loadFreeCertificate?hostname={host}");
    for attempt in 0..=retry_delays.len() {
        if attempt > 0 {
            let delay = retry_delays[attempt - 1];
            if !delay.is_zero() {
                thread::sleep(delay);
            }
        }
        if transport.request("GET", &cert_path, None).is_ok() {
            return set_force_ssl(transport, pz_id, host, force_ssl_retry);
        }
    }
    false
}

fn wait_for_pullzones(
    transport: &mut dyn BunnyTransport,
    app_id: &str,
) -> Result<(u64, u64), String> {
    for attempt in 0..PULLZONE_POLL_ATTEMPTS {
        let app = transport.request("GET", &format!("/mc/apps/{app_id}"), None)?;
        if let (Some(mgmt), Some(app_pz)) = extract_endpoint_pz_ids(&app) {
            return Ok((mgmt, app_pz));
        }
        if attempt + 1 < PULLZONE_POLL_ATTEMPTS {
            thread::sleep(PULLZONE_POLL_DELAY);
        }
    }
    Err(format!(
        "timed out waiting for Magic Containers app {app_id} to generate its Pull Zones"
    ))
}

/// Converge live Bunny infrastructure to match `manifest` in a single idempotent pass.
/// Never destroys existing MC apps, Pull Zones, or DNS zones.
pub fn apply(
    manifest: &HostManifest,
    transport: &mut dyn BunnyTransport,
    expected_plan_hash: Option<&str>,
) -> Result<DeployOutcome, String> {
    apply_with_tls_delays(
        manifest,
        transport,
        expected_plan_hash,
        NEW_DNS_TLS_RETRY_DELAYS,
        STEADY_TLS_RETRY_DELAYS,
    )
}

fn apply_with_tls_delays(
    manifest: &HostManifest,
    transport: &mut dyn BunnyTransport,
    expected_plan_hash: Option<&str>,
    new_dns_delays: &[Duration],
    steady_delays: &[Duration],
) -> Result<DeployOutcome, String> {
    let current_plan = plan(manifest, transport)?;
    if let Some(expected) = expected_plan_hash
        && current_plan.plan_hash != expected
    {
        return Err(format!(
            "plan drift detected: expected {expected}, live plan is {}",
            current_plan.plan_hash
        ));
    }

    let registry_id = find_ghcr_registry_id(transport)?;
    let dns_zone = if manifest.manage_dns {
        match find_dns_zone(transport, &manifest.domain)? {
            Some(zone) => Some(zone),
            None => {
                let created = transport.request(
                    "POST",
                    "/dnszone",
                    Some(&json!({ "Domain": manifest.domain })),
                )?;
                let id = created
                    .get("Id")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| "Bunny POST /dnszone did not return an Id".to_owned())?;
                Some(parse_dns_zone(&created, id, &manifest.domain))
            }
        }
    } else {
        None
    };

    let app_name = manifest.effective_application_name();
    let app_id = match find_mc_app(transport, &app_name)? {
        Some(existing) => {
            let app_cdn = match existing.application_pz_id {
                Some(id) => {
                    let pz = transport.request("GET", &format!("/pullzone/{id}"), None)?;
                    system_cdn_hostname(&pz)
                }
                None => None,
            };
            let desired = desired_mc_payload(
                manifest,
                registry_id,
                existing.application_pz_id,
                dns_zone.as_ref().map(|z| z.id),
                app_cdn.as_deref(),
                Some(&existing.raw),
            );
            if app_needs_update(&existing.raw, &desired) {
                transport.request("PUT", &format!("/mc/apps/{}", existing.id), Some(&desired))?;
            }
            existing.id
        }
        None => {
            let payload = desired_mc_payload(
                manifest,
                registry_id,
                None,
                dns_zone.as_ref().map(|z| z.id),
                None,
                None,
            );
            let created = transport.request("POST", "/mc/apps", Some(&payload))?;
            created
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| "Bunny POST /mc/apps did not return an id".to_owned())?
                .to_owned()
        }
    };

    let (mgmt_pz_id, app_pz_id) = wait_for_pullzones(transport, &app_id)?;
    let mgmt_host = manifest.management_hostname();
    let mut pending_tls = Vec::new();
    let mut mgmt_cdn = String::new();
    let mut app_cdn = String::new();

    for (label, pz_id, websockets, hosts) in [
        ("management", mgmt_pz_id, true, vec![mgmt_host.clone()]),
        (
            "application",
            app_pz_id,
            false,
            manifest.application_hostnames.clone(),
        ),
    ] {
        let pz = transport.request("GET", &format!("/pullzone/{pz_id}"), None)?;
        if pullzone_needs_policy_update(&pz, websockets) {
            transport.request(
                "POST",
                &format!("/pullzone/{pz_id}"),
                Some(&pullzone_policy_payload(websockets)),
            )?;
        }
        let cdn = system_cdn_hostname(&pz).ok_or_else(|| {
            format!("Pull Zone {pz_id} ({label}) did not report a system CDN hostname")
        })?;
        if label == "management" {
            mgmt_cdn = cdn.clone();
        } else {
            app_cdn = cdn.clone();
        }
        for host in &hosts {
            let hostname_added = !has_hostname(&pz, host);
            if hostname_added {
                transport.request(
                    "POST",
                    &format!("/pullzone/{pz_id}/addHostname"),
                    Some(&json!({ "Hostname": host })),
                )?;
            }
            let dns_changed = match &dns_zone {
                Some(zone) => ensure_dns_record(transport, zone, host, &cdn)?,
                None => false,
            };
            let delays = if hostname_added || dns_changed {
                new_dns_delays
            } else {
                steady_delays
            };
            let (has_cert, force_ssl) = hostname_cert_status(&pz, host);
            if !has_cert {
                if !ensure_hostname_tls(transport, pz_id, host, delays) {
                    pending_tls.push(host.clone());
                }
            } else if !force_ssl {
                let retry_delay = delays
                    .first()
                    .copied()
                    .map(|d| d.min(Duration::from_secs(2)));
                if !set_force_ssl(transport, pz_id, host, retry_delay) {
                    pending_tls.push(host.clone());
                }
            }
        }
    }

    // In integrated provisioning mode, ensure the host container receives the exact
    // generated Pull Zone ID and CDN target once known.
    if manifest.provisioning.mode == ProvisioningMode::Integrated {
        let app_now = transport.request("GET", &format!("/mc/apps/{app_id}"), None)?;
        let desired = desired_mc_payload(
            manifest,
            registry_id,
            Some(app_pz_id),
            dns_zone.as_ref().map(|z| z.id),
            Some(&app_cdn),
            Some(&app_now),
        );
        if app_needs_update(&app_now, &desired) {
            transport.request("PUT", &format!("/mc/apps/{app_id}"), Some(&desired))?;
        }
    }

    Ok(DeployOutcome {
        app_name,
        app_id,
        domain: manifest.domain.clone(),
        management_url: format!("https://{mgmt_host}"),
        management_hostname: mgmt_host,
        management_pullzone_id: mgmt_pz_id,
        management_cdn_hostname: mgmt_cdn,
        application_pullzone_id: app_pz_id,
        application_cdn_hostname: app_cdn,
        dns_zone_id: dns_zone.as_ref().map(|z| z.id),
        nameservers: dns_zone.map(|z| z.nameservers).unwrap_or_default(),
        pending_tls,
        plan_hash: current_plan.plan_hash,
    })
}

/// Retry free TLS issuance and `ForceSSL` for any hostnames still marked pending
/// (for example after GitOps setup gave Bunny DNS time to propagate).
pub fn retry_pending_tls(
    manifest: &HostManifest,
    transport: &mut dyn BunnyTransport,
    outcome: &mut DeployOutcome,
) {
    retry_pending_tls_with_delays(manifest, transport, outcome, POST_GITOPS_TLS_RETRY_DELAYS);
}

fn retry_pending_tls_with_delays(
    manifest: &HostManifest,
    transport: &mut dyn BunnyTransport,
    outcome: &mut DeployOutcome,
    retry_delays: &[Duration],
) {
    if outcome.pending_tls.is_empty() {
        return;
    }
    let mgmt_host = manifest.management_hostname();
    let force_ssl_retry = retry_delays
        .first()
        .copied()
        .map(|d| d.min(Duration::from_secs(2)));
    let mut still_pending = Vec::new();
    for host in outcome.pending_tls.drain(..) {
        let pz_id = if host.eq_ignore_ascii_case(&mgmt_host) {
            outcome.management_pullzone_id
        } else {
            outcome.application_pullzone_id
        };
        let (has_cert, force_ssl) =
            match transport.request("GET", &format!("/pullzone/{pz_id}"), None) {
                Ok(pz) => hostname_cert_status(&pz, &host),
                Err(_) => {
                    still_pending.push(host);
                    continue;
                }
            };
        let ok = if has_cert && force_ssl {
            true
        } else if has_cert {
            set_force_ssl(transport, pz_id, &host, force_ssl_retry)
        } else {
            ensure_hostname_tls(transport, pz_id, &host, retry_delays)
        };
        if !ok {
            still_pending.push(host);
        }
    }
    outcome.pending_tls = still_pending;
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::deploy::manifest::ReleaseChannel;

    struct MockBunny {
        apps: Vec<Value>,
        pullzones: Vec<Value>,
        zones: Vec<Value>,
        calls: Vec<(String, String)>,
        fail_tls_attempts: usize,
        tls_attempts: usize,
    }

    impl MockBunny {
        fn new() -> Self {
            Self {
                apps: Vec::new(),
                pullzones: Vec::new(),
                zones: Vec::new(),
                calls: Vec::new(),
                fail_tls_attempts: 0,
                tls_attempts: 0,
            }
        }

        fn set_hostname_flag(&mut self, host: &str, field: &str, value: bool) {
            for pz in &mut self.pullzones {
                if let Some(arr) = pz.get_mut("Hostnames").and_then(Value::as_array_mut) {
                    for entry in arr {
                        if entry
                            .get("Value")
                            .and_then(Value::as_str)
                            .is_some_and(|v| v.eq_ignore_ascii_case(host))
                        {
                            entry[field] = json!(value);
                        }
                    }
                }
            }
        }
    }

    impl BunnyTransport for MockBunny {
        fn request(
            &mut self,
            method: &str,
            path: &str,
            body: Option<&Value>,
        ) -> Result<Value, String> {
            self.calls.push((method.to_owned(), path.to_owned()));
            match (method, path) {
                ("GET", "/mc/registries") => {
                    Ok(json!({ "items": [{ "id": 1156, "displayName": "GitHub Public" }] }))
                }
                ("GET", "/dnszone") => Ok(Value::Array(self.zones.clone())),
                ("POST", "/dnszone") => {
                    let dom = body
                        .and_then(|b| b.get("Domain"))
                        .and_then(Value::as_str)
                        .unwrap();
                    let zone = json!({
                        "Id": 100,
                        "Domain": dom,
                        "Nameserver1": "kiki.bunny.net",
                        "Nameserver2": "coco.bunny.net",
                        "Records": []
                    });
                    self.zones.push(zone.clone());
                    Ok(zone)
                }
                ("GET", "/dnszone/100") => Ok(self.zones[0].clone()),
                ("PUT", "/dnszone/100/records") => {
                    let mut rec = body.unwrap().clone();
                    rec["Id"] = json!(self.zones[0]["Records"].as_array().unwrap().len() + 1);
                    self.zones[0]["Records"]
                        .as_array_mut()
                        .unwrap()
                        .push(rec.clone());
                    Ok(rec)
                }
                ("GET", "/mc/apps") => Ok(json!({ "items": self.apps })),
                ("POST", "/mc/apps") => {
                    let mut app = body.unwrap().clone();
                    app["id"] = json!("app-123");
                    app["containerTemplates"][0]["id"] = json!("app-123-host");
                    app["containerTemplates"][0]["endpoints"][0]["pullZoneId"] = json!("201");
                    app["containerTemplates"][0]["endpoints"][1]["pullZoneId"] = json!("202");
                    self.apps.push(app.clone());
                    self.pullzones.push(json!({
                        "Id": 201,
                        "Hostnames": [{ "Value": "app-201.b-cdn.net", "IsSystemHostname": true, "IsManagedHostname": false }]
                    }));
                    self.pullzones.push(json!({
                        "Id": 202,
                        "Hostnames": [{ "Value": "mgmt-202.b-cdn.net", "IsSystemHostname": true, "IsManagedHostname": false }]
                    }));
                    Ok(app)
                }
                ("GET", "/mc/apps/app-123") => Ok(self.apps[0].clone()),
                ("GET", "/pullzone/201") => Ok(self.pullzones[0].clone()),
                ("GET", "/pullzone/202") => Ok(self.pullzones[1].clone()),
                ("POST", "/pullzone/201") | ("POST", "/pullzone/202") => {
                    let idx = if path.ends_with("201") { 0 } else { 1 };
                    if let Some(obj) = body.and_then(Value::as_object) {
                        for (k, v) in obj {
                            self.pullzones[idx][k] = v.clone();
                        }
                    }
                    Ok(self.pullzones[idx].clone())
                }
                ("POST", "/pullzone/201/addHostname") | ("POST", "/pullzone/202/addHostname") => {
                    let idx = if path.contains("/201/") { 0 } else { 1 };
                    let h = body.unwrap()["Hostname"].clone();
                    self.pullzones[idx]["Hostnames"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!({
                            "Value": h,
                            "IsSystemHostname": false,
                            "IsManagedHostname": false,
                            "HasCertificate": false,
                            "ForceSSL": false
                        }));
                    Ok(Value::Null)
                }
                ("GET", p) if p.starts_with("/pullzone/loadFreeCertificate?hostname=") => {
                    self.tls_attempts += 1;
                    if self.tls_attempts <= self.fail_tls_attempts {
                        return Err("DNS not yet propagated".to_owned());
                    }
                    let host = p
                        .strip_prefix("/pullzone/loadFreeCertificate?hostname=")
                        .unwrap()
                        .to_owned();
                    self.set_hostname_flag(&host, "HasCertificate", true);
                    Ok(Value::Null)
                }
                ("POST", p) if p.ends_with("/setForceSSL") => {
                    let host = body.unwrap()["Hostname"].as_str().unwrap().to_owned();
                    let force = body.unwrap()["ForceSSL"].as_bool().unwrap();
                    self.set_hostname_flag(&host, "ForceSSL", force);
                    Ok(Value::Null)
                }
                _ => Err(format!("unexpected mock call: {method} {path}")),
            }
        }
    }

    fn test_manifest() -> HostManifest {
        HostManifest {
            domain: "example.com".to_owned(),
            region: "SE".to_owned(),
            version: "1.0.0-rc.33".to_owned(),
            image_digest: format!("sha256:{}", "a".repeat(64)),
            owner_public_key: "b".repeat(64),
            channel: ReleaseChannel::Rc,
            application_hostnames: vec!["api.example.com".to_owned()],
            manage_dns: true,
            volume_size_gb: 1,
            application_name: None,
            image_namespace: "zimme".to_owned(),
            image_name: "carrothole-host".to_owned(),
            provisioning: Default::default(),
            gitops: None,
        }
    }

    #[test]
    fn apply_converges_and_subsequent_plan_is_empty() {
        let manifest = test_manifest();
        let mut mock = MockBunny::new();
        let first_plan = plan(&manifest, &mut mock).unwrap();
        assert!(!first_plan.actions.is_empty());

        let outcome = apply_with_tls_delays(
            &manifest,
            &mut mock,
            Some(&first_plan.plan_hash),
            &[Duration::ZERO, Duration::ZERO],
            &[Duration::ZERO],
        )
        .unwrap();
        assert_eq!(outcome.app_id, "app-123");
        assert_eq!(outcome.management_pullzone_id, 202);
        assert_eq!(outcome.application_pullzone_id, 201);
        assert!(outcome.pending_tls.is_empty());

        let second_plan = plan(&manifest, &mut mock).unwrap();
        assert!(
            second_plan.actions.is_empty(),
            "expected converged plan: {:?}",
            second_plan.actions
        );
    }

    #[test]
    fn apply_retries_transient_tls_failure_after_dns_change() {
        let manifest = test_manifest();
        let mut mock = MockBunny::new();
        mock.fail_tls_attempts = 2;
        let first_plan = plan(&manifest, &mut mock).unwrap();

        let outcome = apply_with_tls_delays(
            &manifest,
            &mut mock,
            Some(&first_plan.plan_hash),
            &[Duration::ZERO, Duration::ZERO, Duration::ZERO],
            &[Duration::ZERO],
        )
        .unwrap();
        assert!(outcome.pending_tls.is_empty());
        assert_eq!(mock.tls_attempts, 4);

        let second_plan = plan(&manifest, &mut mock).unwrap();
        assert!(
            second_plan.actions.is_empty(),
            "expected converged plan: {:?}",
            second_plan.actions
        );
    }

    #[test]
    fn retry_pending_tls_clears_hosts_once_dns_propagates() {
        let manifest = test_manifest();
        let mut mock = MockBunny::new();
        mock.fail_tls_attempts = 10;

        let mut outcome =
            apply_with_tls_delays(&manifest, &mut mock, None, &[Duration::ZERO], &[]).unwrap();
        assert_eq!(
            outcome.pending_tls,
            vec![
                "carrothole.example.com".to_owned(),
                "api.example.com".to_owned()
            ]
        );

        // DNS propagates now.
        mock.fail_tls_attempts = 0;
        retry_pending_tls_with_delays(&manifest, &mut mock, &mut outcome, &[Duration::ZERO]);
        assert!(outcome.pending_tls.is_empty());

        let second_plan = plan(&manifest, &mut mock).unwrap();
        assert!(
            second_plan.actions.is_empty(),
            "expected converged plan: {:?}",
            second_plan.actions
        );
    }
}
