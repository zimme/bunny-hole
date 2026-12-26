//! Declarative `carrothole.json` host management and hidden operator setup commands.
//!
//! Everyday tunneling usage stays clean in `carrothole --help`. Operators and AI
//! setup agents invoke these hidden flags:
//! - `carrothole --initial-setup`
//! - `carrothole --validate`
//! - `carrothole --deploy`

pub mod bunny_client;
pub mod gitops;
pub mod manifest;
pub mod reconcile;
pub mod scaffold;

use serde_json::json;
use std::path::{Path, PathBuf};

use crate::client::bootstrap;
use manifest::{
    DEFAULT_CONFIG_PATH, DEFAULT_IMAGE_NAME, DEFAULT_IMAGE_NAMESPACE, GitOpsConfig, HostManifest,
    ProvisioningConfig, ReleaseChannel, resolve_release_digest,
};

const INITIAL_SETUP_HELP: &str = "Carrothole initial host setup (operator command)

Usage:
  carrothole --initial-setup [options]

Options:
  --domain <domain>         Site domain (e.g. example.com)
  --region <REGION>         Single uppercase Bunny Magic Containers region (e.g. SE)
  --version <ver>           Release version (defaults to current CLI version)
  --digest <sha256:...>     Verified host OCI image digest (auto-fetched via gh if omitted)
  --channel <stable|rc>     Release channel (default: inferred from version)
  --bunny-profile <name>    Pre-authenticated Bunny CLI profile (no API keys exposed)
  --repo <owner/repo>       GitHub deployment repo for pull-based GitOps Edge Script
  --tag-prefix <prefix>     Optional tag prefix (default: any SemVer or CalVer tag)
  --config <path>           Manifest path (default: carrothole.json)
  --owner-state-dir <path>  Private directory for offline owner identity
  --scaffold-only           Write repo files only (do not touch Bunny or GitHub)
  --no-gitops               Converge Bunny host without setting up Edge Script GitOps
  --public-repo             Skip GitHub read token (for public deployment repos)
  --skip-github-token       Configure Edge Script without GITHUB_READ_TOKEN yet
  --skip-webhook            Skip automatic GitHub webhook registration via gh
  --set-github-token        Only set or rotate GITHUB_READ_TOKEN on existing Edge Script
  --no-browser              Use hidden terminal prompt instead of local browser handoff
  --force                   Overwrite existing carrothole.json when scaffolding
  --json                    Emit machine-readable JSON output
  --help, -h                Show this help text";

const DEPLOY_HELP: &str = "Carrothole declarative host deploy (operator command)

Usage:
  carrothole --deploy [carrothole.json] [options]

Options:
  --plan                    Read-only plan against live Bunny state (prints plan hash)
  --plan-hash <sha256:...>  Abort apply if live plan hash differs
  --bunny-profile <name>    Bunny CLI profile (otherwise uses BUNNYNET_API_KEY)
  --json                    Emit machine-readable JSON output
  --help, -h                Show this help text";

const VALIDATE_HELP: &str = "Carrothole manifest validation (operator command)

Usage:
  carrothole --validate [carrothole.json] [--json]";

fn next_value<'a>(args: &[&'a str], i: &mut usize, flag: &str) -> Result<&'a str, String> {
    *i += 1;
    args.get(*i)
        .copied()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn default_owner_dir() -> Result<PathBuf, String> {
    if let Ok(dir) = std::env::var("CARROTHOLE_OWNER_STATE_DIR")
        && !dir.is_empty()
    {
        return Ok(PathBuf::from(dir));
    }
    crate::config::ConnectorConfig::from_lookup_or_default(|k| std::env::var(k).ok())
        .map(|c| c.state_dir)
        .map_err(|_| {
            "could not determine default owner state dir; pass --owner-state-dir".to_owned()
        })
}

fn print_err(json_mode: bool, err: &str) {
    let clean = bunny_client::redact(err);
    if json_mode {
        eprintln!("{}", json!({ "ok": false, "error": clean }));
    } else {
        eprintln!("carrothole: {clean}");
    }
}

pub fn run_validate(args: &[&str]) -> bool {
    let mut json_mode = false;
    let mut config_path = PathBuf::from(DEFAULT_CONFIG_PATH);
    let mut saw_path = false;
    for &arg in args {
        match arg {
            "--help" | "-h" => {
                println!("{VALIDATE_HELP}");
                return true;
            }
            "--json" => json_mode = true,
            other if other.starts_with('-') => {
                print_err(json_mode, &format!("unknown option '{other}'"));
                return false;
            }
            other if !saw_path => {
                config_path = PathBuf::from(other);
                saw_path = true;
            }
            other => {
                print_err(json_mode, &format!("unexpected argument '{other}'"));
                return false;
            }
        }
    }
    match HostManifest::load(&config_path) {
        Ok(manifest) => {
            if json_mode {
                println!(
                    "{}",
                    json!({
                        "ok": true,
                        "config": config_path.display().to_string(),
                        "domain": manifest.domain,
                        "managementHostname": manifest.management_hostname(),
                        "version": manifest.version,
                        "channel": manifest.channel.as_str(),
                    })
                );
            } else {
                println!(
                    "Valid carrothole.json: {} ({}, {})",
                    manifest.management_hostname(),
                    manifest.version,
                    manifest.channel
                );
            }
            true
        }
        Err(err) => {
            print_err(json_mode, &err);
            false
        }
    }
}

pub fn run_deploy(args: &[&str]) -> bool {
    let mut json_mode = false;
    let mut plan_only = false;
    let mut plan_hash: Option<String> = None;
    let mut profile: Option<String> = None;
    let mut config_path = PathBuf::from(DEFAULT_CONFIG_PATH);
    let mut saw_path = false;
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--help" | "-h" => {
                println!("{DEPLOY_HELP}");
                return true;
            }
            "--json" => json_mode = true,
            "--plan" => plan_only = true,
            "--plan-hash" => match next_value(args, &mut i, "--plan-hash") {
                Ok(v) => plan_hash = Some(v.to_owned()),
                Err(e) => {
                    print_err(json_mode, &e);
                    return false;
                }
            },
            "--bunny-profile" => match next_value(args, &mut i, "--bunny-profile") {
                Ok(v) => profile = Some(v.to_owned()),
                Err(e) => {
                    print_err(json_mode, &e);
                    return false;
                }
            },
            other if other.starts_with('-') => {
                print_err(json_mode, &format!("unknown option '{other}'"));
                return false;
            }
            other if !saw_path => {
                config_path = PathBuf::from(other);
                saw_path = true;
            }
            other => {
                print_err(json_mode, &format!("unexpected argument '{other}'"));
                return false;
            }
        }
        i += 1;
    }

    let manifest = match HostManifest::load(&config_path) {
        Ok(m) => m,
        Err(err) => {
            print_err(json_mode, &err);
            return false;
        }
    };
    let mut transport = match bunny_client::open_transport(profile.as_deref()) {
        Ok(t) => t,
        Err(err) => {
            print_err(json_mode, &err);
            return false;
        }
    };

    if plan_only {
        match reconcile::plan(&manifest, transport.as_mut()) {
            Ok(plan) => {
                if json_mode {
                    println!(
                        "{}",
                        serde_json::to_string(&json!({ "ok": true, "plan": plan }))
                            .unwrap_or_default()
                    );
                } else {
                    println!(
                        "Plan for {} ({}): {}",
                        plan.management_hostname, plan.version, plan.plan_hash
                    );
                    if plan.actions.is_empty() {
                        println!("No changes needed.");
                    } else {
                        for action in &plan.actions {
                            println!(
                                "  [{}] {}: {}",
                                action.action, action.resource, action.detail
                            );
                        }
                    }
                }
                true
            }
            Err(err) => {
                print_err(json_mode, &err);
                false
            }
        }
    } else {
        match reconcile::apply(&manifest, transport.as_mut(), plan_hash.as_deref()) {
            Ok(outcome) => {
                if json_mode {
                    println!(
                        "{}",
                        serde_json::to_string(&json!({ "ok": true, "deploy": outcome }))
                            .unwrap_or_default()
                    );
                } else {
                    println!("Deployed {} ({})", outcome.management_url, outcome.app_id);
                    println!(
                        "  Management Pull Zone: {} ({})",
                        outcome.management_pullzone_id, outcome.management_cdn_hostname
                    );
                    println!(
                        "  Application Pull Zone: {} ({})",
                        outcome.application_pullzone_id, outcome.application_cdn_hostname
                    );
                    if !outcome.nameservers.is_empty() {
                        println!("  Bunny nameservers: {}", outcome.nameservers.join(", "));
                    }
                    if !outcome.pending_tls.is_empty() {
                        println!(
                            "  Pending TLS (delegate DNS first): {}",
                            outcome.pending_tls.join(", ")
                        );
                    }
                }
                true
            }
            Err(err) => {
                print_err(json_mode, &err);
                false
            }
        }
    }
}

pub fn run_initial_setup(args: &[&str]) -> bool {
    let mut json_mode = false;
    let mut domain: Option<String> = None;
    let mut region: Option<String> = None;
    let mut version: Option<String> = None;
    let mut digest: Option<String> = None;
    let mut channel: Option<ReleaseChannel> = None;
    let mut profile: Option<String> = None;
    let mut repo: Option<String> = None;
    let mut tag_prefix: Option<String> = None;
    let mut config_path = PathBuf::from(DEFAULT_CONFIG_PATH);
    let mut owner_state_dir: Option<PathBuf> = None;
    let mut scaffold_only = false;
    let mut no_gitops = false;
    let mut public_repo = false;
    let mut skip_github_token = false;
    let mut skip_webhook = false;
    let mut set_github_token = false;
    let mut no_browser = false;
    let mut force = false;

    let mut i = 0;
    while i < args.len() {
        let parse_res = (|| -> Result<(), String> {
            match args[i] {
                "--help" | "-h" => {
                    println!("{INITIAL_SETUP_HELP}");
                    return Err("__HELP__".to_owned());
                }
                "--json" => json_mode = true,
                "--scaffold-only" => scaffold_only = true,
                "--no-gitops" => no_gitops = true,
                "--public-repo" => public_repo = true,
                "--skip-github-token" => skip_github_token = true,
                "--skip-webhook" => skip_webhook = true,
                "--set-github-token" => set_github_token = true,
                "--no-browser" => no_browser = true,
                "--force" => force = true,
                "--domain" => domain = Some(next_value(args, &mut i, "--domain")?.to_owned()),
                "--region" => region = Some(next_value(args, &mut i, "--region")?.to_owned()),
                "--version" => version = Some(next_value(args, &mut i, "--version")?.to_owned()),
                "--digest" => digest = Some(next_value(args, &mut i, "--digest")?.to_owned()),
                "--channel" => {
                    channel = Some(match next_value(args, &mut i, "--channel")? {
                        "stable" => ReleaseChannel::Stable,
                        "rc" => ReleaseChannel::Rc,
                        other => {
                            return Err(format!(
                                "invalid --channel '{other}' (expected stable or rc)"
                            ));
                        }
                    });
                }
                "--bunny-profile" => {
                    profile = Some(next_value(args, &mut i, "--bunny-profile")?.to_owned())
                }
                "--repo" => repo = Some(next_value(args, &mut i, "--repo")?.to_owned()),
                "--tag-prefix" => {
                    tag_prefix = Some(next_value(args, &mut i, "--tag-prefix")?.to_owned())
                }
                "--config" => config_path = PathBuf::from(next_value(args, &mut i, "--config")?),
                "--owner-state-dir" => {
                    owner_state_dir = Some(PathBuf::from(next_value(
                        args,
                        &mut i,
                        "--owner-state-dir",
                    )?))
                }
                other => return Err(format!("unknown option '{other}'")),
            }
            Ok(())
        })();
        if let Err(err) = parse_res {
            if err == "__HELP__" {
                return true;
            }
            print_err(json_mode, &err);
            return false;
        }
        i += 1;
    }

    if set_github_token {
        let res = (|| {
            let manifest = HostManifest::load(&config_path)?;
            let prof = profile
                .as_deref()
                .ok_or_else(|| "--set-github-token requires --bunny-profile".to_owned())?;
            let r = repo
                .as_deref()
                .or_else(|| manifest.gitops.as_ref().map(|g| g.repo.as_str()))
                .ok_or_else(|| {
                    "--set-github-token requires --repo or gitops.repo in carrothole.json"
                        .to_owned()
                })?;
            gitops::rotate_github_token(&manifest, prof, r, no_browser)
        })();
        return match res {
            Ok(outcome) => {
                if json_mode {
                    println!(
                        "{}",
                        serde_json::to_string(&json!({ "ok": true, "gitops": outcome }))
                            .unwrap_or_default()
                    );
                } else {
                    println!(
                        "Updated GITHUB_READ_TOKEN on Edge Script {} ({}).",
                        outcome.script_name, outcome.script_id
                    );
                }
                true
            }
            Err(err) => {
                print_err(json_mode, &err);
                false
            }
        };
    }

    let result = (|| -> Result<serde_json::Value, String> {
        let manifest = if config_path.exists() && !force {
            HostManifest::load(&config_path)?
        } else {
            let domain = domain
                .ok_or_else(|| "--domain is required when creating carrothole.json".to_owned())?;
            let region = region
                .ok_or_else(|| "--region is required when creating carrothole.json".to_owned())?;
            let version = version.unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned());
            let channel = channel.unwrap_or(if version.contains("-rc.") {
                ReleaseChannel::Rc
            } else {
                ReleaseChannel::Stable
            });
            let image_digest = match digest {
                Some(d) => d,
                None => resolve_release_digest(&version)?,
            };
            let owner_dir = match owner_state_dir {
                Some(d) => d,
                None => default_owner_dir()?,
            };
            let owner_public_key = bootstrap::initialize(&owner_dir).map_err(str::to_owned)?;
            let gitops = repo.as_ref().map(|r| GitOpsConfig {
                repo: r.clone(),
                tag_prefix: tag_prefix.clone(),
            });
            let m = HostManifest {
                domain,
                region,
                version,
                image_digest,
                owner_public_key,
                channel,
                application_hostnames: Vec::new(),
                manage_dns: true,
                volume_size_gb: 1,
                application_name: None,
                image_namespace: DEFAULT_IMAGE_NAMESPACE.to_owned(),
                image_name: DEFAULT_IMAGE_NAME.to_owned(),
                provisioning: ProvisioningConfig::default(),
                gitops,
            };
            m.validate()?;
            m
        };

        let base_dir = config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let written = scaffold::scaffold_repo(base_dir, &config_path, &manifest, force)?;

        if scaffold_only {
            return Ok(json!({
                "ok": true,
                "mode": "scaffold",
                "config": config_path.display().to_string(),
                "managementHostname": manifest.management_hostname(),
                "ownerPublicKey": manifest.owner_public_key,
                "written": written,
            }));
        }

        let prof = profile.as_deref().ok_or_else(|| {
            "--bunny-profile is required unless --scaffold-only is passed".to_owned()
        })?;
        let mut transport = bunny_client::BunnyCliTransport::new(prof)?;
        let mut deploy = reconcile::apply(&manifest, &mut transport, None)?;

        let gitops_outcome = if !no_gitops {
            let r = repo.or_else(|| manifest.gitops.as_ref().map(|g| g.repo.clone()));
            if let Some(repo_name) = r {
                Some(gitops::setup_gitops(
                    &manifest,
                    &deploy,
                    prof,
                    &mut transport,
                    &gitops::GitOpsOptions {
                        repo: repo_name,
                        tag_prefix: manifest.effective_tag_prefix().map(str::to_owned),
                        public_repo,
                        skip_github_token,
                        skip_webhook,
                        no_browser,
                        set_github_token_only: false,
                    },
                )?)
            } else {
                None
            }
        } else {
            None
        };

        if !deploy.pending_tls.is_empty() {
            reconcile::retry_pending_tls(&manifest, &mut transport, &mut deploy);
        }

        Ok(json!({
            "ok": true,
            "mode": "full",
            "config": config_path.display().to_string(),
            "written": written,
            "deploy": deploy,
            "gitops": gitops_outcome,
        }))
    })();

    match result {
        Ok(value) => {
            if json_mode {
                println!("{}", serde_json::to_string(&value).unwrap_or_default());
            } else if value.get("mode").and_then(serde_json::Value::as_str) == Some("scaffold") {
                println!(
                    "Scaffolded {} for {}",
                    value["config"].as_str().unwrap_or_default(),
                    value["managementHostname"].as_str().unwrap_or_default()
                );
            } else {
                let d = &value["deploy"];
                println!(
                    "Carrothole ready: {} (app {})",
                    d["management_url"].as_str().unwrap_or_default(),
                    d["app_id"].as_str().unwrap_or_default()
                );
                if let Some(ns) = d["nameservers"].as_array()
                    && !ns.is_empty()
                {
                    let list: Vec<_> = ns.iter().filter_map(|v| v.as_str()).collect();
                    println!("  Bunny nameservers: {}", list.join(", "));
                }
                if !value["gitops"].is_null() {
                    let g = &value["gitops"];
                    println!(
                        "  GitOps Edge Script: {} ({})",
                        g["script_name"].as_str().unwrap_or_default(),
                        g["webhook_url"].as_str().unwrap_or_default()
                    );
                }
                let mgmt_url = d["management_url"].as_str().unwrap_or_default();
                println!(
                    "  Next: open {mgmt_url}, expand \"Register the first owner passkey\", and run `carrothole owner-passkey` in a private terminal."
                );
                println!("  Back up ~/.config/carrothole/offline-owner offline.");
            }
            true
        }
        Err(err) => {
            print_err(json_mode, &err);
            false
        }
    }
}
