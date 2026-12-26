//! Leak-free setup for the pull-based Bunny Edge Script GitOps reconciler.
//!
//! Mints a resource-pinned scoped Bunny API key, generates a random webhook secret,
//! deploys `deployer.js` to Bunny Edge Scripting, pushes write-only secrets through
//! a `0600` temp file wiped on Drop, optionally captures a private-repo read-only
//! GitHub PAT via a one-shot `127.0.0.1` browser form or echo-off TTY prompt, and
//! registers the GitHub webhook over `gh api --input -` stdin.

use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    io::{self, BufRead, Write},
    process::{Command, Stdio},
    sync::Arc,
};
use tokio::{
    net::TcpListener,
    sync::{Mutex, oneshot},
};
use zeroize::Zeroizing;

use super::{
    bunny_client::{
        BunnyTransport, TempSecretFile, push_script_secrets, redact, remove_script_var,
        run_bunny_cli, set_script_var,
    },
    manifest::{HostManifest, is_valid_repo},
    reconcile::DeployOutcome,
};

const DEPLOYER_JS: &str = include_str!("deployer.js");

#[derive(Clone, Debug)]
pub struct GitOpsOptions {
    pub repo: String,
    pub tag_prefix: Option<String>,
    pub public_repo: bool,
    pub skip_github_token: bool,
    pub skip_webhook: bool,
    pub no_browser: bool,
    pub set_github_token_only: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct GitOpsOutcome {
    pub script_id: u64,
    pub script_name: String,
    pub webhook_url: String,
    pub scoped_key_id: Option<String>,
    pub github_token_configured: bool,
    pub webhook_registered: bool,
    pub pat_url: String,
}

pub fn build_pat_url(repo: &str, slug: &str) -> String {
    let owner = repo.split('/').next().unwrap_or_default();
    let name = format!("carrothole-{slug}");
    let truncated_name: String = name.chars().take(40).collect();
    format!(
        "https://github.com/settings/personal-access-tokens/new?name={truncated_name}&description=Read-only+Carrothole+GitOps+config&target_name={owner}&expires_in=365&contents=read"
    )
}

fn script_name_for(domain: &str) -> String {
    let raw = format!("carrothole-deployer-{}", domain.replace('.', "-"));
    raw.chars().take(60).collect()
}

fn random_hex_32() -> Result<Zeroizing<String>, String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| "entropy unavailable".to_owned())?;
    Ok(Zeroizing::new(crate::identity::hex(&bytes)))
}

fn mint_scoped_key(
    transport: &mut dyn BunnyTransport,
    name: &str,
    outcome: &DeployOutcome,
) -> Result<(Option<String>, Zeroizing<String>), String> {
    let mut permissions = vec![
        "MagicContainers.Read",
        "MagicContainers.Update",
        "PullZone.Read",
        "PullZone.Update",
    ];
    let mut resources = json!({
        "MagicContainers": [outcome.app_id],
        "PullZone": [
            outcome.management_pullzone_id.to_string(),
            outcome.application_pullzone_id.to_string()
        ]
    });
    if let Some(zone_id) = outcome.dns_zone_id {
        permissions.push("DnsZone.Read");
        permissions.push("DnsZone.Update");
        resources["DnsZone"] = json!([zone_id.to_string()]);
    }
    let body = json!({
        "Name": name,
        "Description": "Least-privilege Carrothole GitOps reconciler key",
        "Permissions": permissions,
        "Resources": resources
    });
    let resp = transport.request("POST", "/apikey/scoped", Some(&body))?;
    let key_id = resp.get("Id").or_else(|| resp.get("id")).and_then(|v| {
        v.as_str()
            .map(str::to_owned)
            .or_else(|| v.as_u64().map(|n| n.to_string()))
    });
    let token = resp
        .get("Key")
        .or_else(|| resp.get("key"))
        .or_else(|| resp.get("ApiKey"))
        .or_else(|| resp.get("apiKey"))
        .or_else(|| resp.get("Token"))
        .or_else(|| resp.get("token"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Bunny POST /apikey/scoped did not return a scoped key value".to_owned())?;
    Ok((key_id, Zeroizing::new(token.to_owned())))
}

fn find_script(profile: &str, name: &str) -> Result<Option<(u64, Option<String>)>, String> {
    let list = run_bunny_cli(&["scripts", "list"], profile)?;
    let arr = list
        .as_array()
        .or_else(|| list.get("Items").and_then(Value::as_array))
        .or_else(|| list.get("items").and_then(Value::as_array));
    let Some(items) = arr else {
        return Ok(None);
    };
    for item in items {
        let item_name = item
            .get("Name")
            .or_else(|| item.get("name"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        if item_name == name
            && let Some(id) = item
                .get("Id")
                .or_else(|| item.get("id"))
                .and_then(Value::as_u64)
        {
            let url = extract_script_url(item);
            return Ok(Some((id, url)));
        }
    }
    Ok(None)
}

fn extract_script_url(item: &Value) -> Option<String> {
    if let Some(host) = item
        .get("DefaultHostname")
        .or_else(|| item.get("SystemHostname"))
        .or_else(|| item.get("Hostname"))
        .or_else(|| item.get("hostname"))
        .and_then(Value::as_str)
        && !host.is_empty()
    {
        return Some(if host.starts_with("https://") {
            host.to_owned()
        } else {
            format!("https://{host}")
        });
    }
    if let Some(pzs) = item
        .get("LinkedPullZones")
        .or_else(|| item.get("linkedPullZones"))
        .and_then(Value::as_array)
        && let Some(pz) = pzs.first()
        && let Some(host) = pz
            .get("DefaultHostname")
            .or_else(|| pz.get("PullZoneName"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    {
        return Some(if host.contains('.') {
            format!("https://{host}")
        } else {
            format!("https://{host}.b-cdn.net")
        });
    }
    None
}

fn ensure_edge_script(profile: &str, name: &str) -> Result<(u64, String), String> {
    let script_id = match find_script(profile, name)? {
        Some((id, _)) => id,
        None => {
            let created = run_bunny_cli(
                &[
                    "scripts",
                    "create",
                    name,
                    "--type",
                    "standalone",
                    "--no-link",
                ],
                profile,
            )?;
            created
                .get("Id")
                .or_else(|| created.get("id"))
                .and_then(Value::as_u64)
                .or_else(|| find_script(profile, name).ok().flatten().map(|(id, _)| id))
                .ok_or_else(|| "bunny scripts create did not return a script Id".to_owned())?
        }
    };

    let temp_js = TempSecretFile::create("deployer.js", DEPLOYER_JS.as_bytes())?;
    let id_str = script_id.to_string();
    let path_str = temp_js
        .path()
        .to_str()
        .ok_or_else(|| "non-UTF-8 temp path".to_owned())?;
    let deploy_out = Command::new("bunny")
        .args(["scripts", "deploy", path_str, &id_str, "-p", profile])
        .output()
        .map_err(|err| format!("failed to run bunny scripts deploy: {err}"))?;
    if !deploy_out.status.success() {
        let stderr = redact(String::from_utf8_lossy(&deploy_out.stderr).trim());
        return Err(format!("bunny scripts deploy failed: {stderr}"));
    }

    let show = run_bunny_cli(&["scripts", "show", &id_str], profile)?;
    let base_url = extract_script_url(&show)
        .or_else(|| {
            find_script(profile, name)
                .ok()
                .flatten()
                .and_then(|(_, u)| u)
        })
        .ok_or_else(|| {
            format!("Edge Script {script_id} deployed, but could not determine its public URL")
        })?;
    Ok((
        script_id,
        format!("{}/webhook", base_url.trim_end_matches('/')),
    ))
}

fn is_valid_github_token(token: &str) -> bool {
    let t = token.trim();
    t.len() >= 20
        && t.len() <= 255
        && !t.contains(char::is_whitespace)
        && (t.starts_with("github_pat_") || t.starts_with("ghp_"))
}

struct EchoGuard;

impl EchoGuard {
    fn disable() -> Self {
        let _ = Command::new("stty")
            .arg("-echo")
            .stdin(Stdio::inherit())
            .status();
        Self
    }
}

impl Drop for EchoGuard {
    fn drop(&mut self) {
        let _ = Command::new("stty")
            .arg("echo")
            .stdin(Stdio::inherit())
            .status();
    }
}

fn read_token_tty(pat_url: &str) -> Result<Zeroizing<String>, String> {
    eprintln!("Create a fine-grained read-only GitHub token (contents:read on this repo only):");
    eprintln!("  {pat_url}");
    eprint!("Paste token (hidden): ");
    let _ = io::stderr().flush();
    let _guard = EchoGuard::disable();
    let mut buf = Zeroizing::new(String::new());
    io::stdin()
        .lock()
        .read_line(&mut buf)
        .map_err(|err| format!("failed to read token from terminal: {err}"))?;
    eprintln!();
    let trimmed = Zeroizing::new(buf.trim().to_owned());
    if !is_valid_github_token(&trimmed) {
        return Err("expected a GitHub token starting with github_pat_ or ghp_".to_owned());
    }
    Ok(trimmed)
}

fn try_open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(url).spawn();
    #[cfg(target_os = "linux")]
    let _ = Command::new("xdg-open").arg(url).spawn();
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let _ = url;
}

/// One-shot loopback browser handoff so a private-repo GitHub PAT never touches
/// AI chat, shell history, argv, or stdout.
async fn read_token_browser(
    pat_url: &str,
    open_browser: bool,
    ready_tx: Option<oneshot::Sender<String>>,
) -> Result<Zeroizing<String>, String> {
    let nonce = random_hex_32()?;
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|err| format!("failed to bind loopback token handoff: {err}"))?;
    let port = listener
        .local_addr()
        .map_err(|err| format!("failed to read loopback port: {err}"))?
        .port();
    let setup_url = format!("http://127.0.0.1:{port}/setup?nonce={}", nonce.as_str());
    eprintln!("Open this local one-shot page to enter your read-only GitHub token:");
    eprintln!("  {setup_url}");
    if open_browser {
        try_open_browser(&setup_url);
    }
    if let Some(tx) = ready_tx {
        let _ = tx.send(setup_url);
    }

    let (tx, rx) = oneshot::channel::<Zeroizing<String>>();
    let tx = Arc::new(Mutex::new(Some(tx)));
    let expected_nonce = Arc::new(nonce);
    let pat_link = Arc::new(pat_url.to_owned());

    let accept_loop = async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let tx = Arc::clone(&tx);
            let expected_nonce = Arc::clone(&expected_nonce);
            let pat_link = Arc::clone(&pat_link);
            let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                let tx = Arc::clone(&tx);
                let expected_nonce = Arc::clone(&expected_nonce);
                let pat_link = Arc::clone(&pat_link);
                async move {
                    let query = req.uri().query().unwrap_or_default();
                    let matches_nonce = query
                        .split('&')
                        .find_map(|pair| pair.strip_prefix("nonce="))
                        .is_some_and(|n| n == expected_nonce.as_str());
                    if !matches_nonce {
                        return Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::FORBIDDEN)
                                .body(Full::new(Bytes::from_static(b"invalid nonce")))
                                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                        );
                    }
                    if req.method() == Method::GET && req.uri().path() == "/setup" {
                        let html = format!(
                            "<!doctype html><html><body style=\"font-family:system-ui;max-width:520px;margin:48px auto\"><h2>Carrothole GitOps Token</h2><p>1. <a href=\"{}\" target=\"_blank\" rel=\"noreferrer\">Open pre-filled GitHub token page</a>, select only your deployment repo, and generate the token.</p><p>2. Paste it below. It goes directly into Bunny encrypted secrets and never touches AI chat or logs.</p><form method=\"POST\" action=\"/submit?nonce={}\"><input type=\"password\" name=\"token\" required placeholder=\"github_pat_...\" style=\"width:100%;padding:8px\"/><button type=\"submit\" style=\"margin-top:12px;padding:8px 16px\">Save to Bunny</button></form></body></html>",
                            pat_link,
                            expected_nonce.as_str()
                        );
                        return Ok(Response::builder()
                            .status(StatusCode::OK)
                            .header(
                                header::CONTENT_TYPE,
                                HeaderValue::from_static("text/html; charset=utf-8"),
                            )
                            .body(Full::new(Bytes::from(html)))
                            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))));
                    }
                    if req.method() == Method::POST && req.uri().path() == "/submit" {
                        let body = match Limited::new(req.into_body(), 2048).collect().await {
                            Ok(collected) => collected.to_bytes(),
                            Err(_) => {
                                return Ok(Response::builder()
                                    .status(StatusCode::BAD_REQUEST)
                                    .body(Full::new(Bytes::from_static(b"body too large")))
                                    .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))));
                            }
                        };
                        let text = String::from_utf8_lossy(&body);
                        let raw_tok = text
                            .split('&')
                            .find_map(|p| p.strip_prefix("token="))
                            .unwrap_or_default();
                        let decoded = url_decode(raw_tok);
                        if !is_valid_github_token(&decoded) {
                            return Ok(Response::builder()
                                .status(StatusCode::BAD_REQUEST)
                                .body(Full::new(Bytes::from_static(
                                    b"invalid GitHub token format",
                                )))
                                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))));
                        }
                        if let Some(sender) = tx.lock().await.take() {
                            let _ = sender.send(decoded);
                        }
                        return Ok(Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"))
                            .body(Full::new(Bytes::from_static(
                                b"<!doctype html><html><body style=\"font-family:system-ui;max-width:520px;margin:48px auto\"><h2>Saved</h2><p>The token was sent directly to Bunny encrypted Edge Script secrets. You can close this tab.</p></body></html>",
                            )))
                            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))));
                    }
                    Ok(Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Full::new(Bytes::from_static(b"not found")))
                        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))))
                }
            });
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    };

    tokio::select! {
        _ = accept_loop => Err("token handoff closed".to_owned()),
        res = tokio::time::timeout(std::time::Duration::from_secs(300), rx) => {
            res.map_err(|_| "timed out waiting for GitHub token handoff".to_owned())?
                .map_err(|_| "token handoff cancelled".to_owned())
        }
    }
}

fn url_decode(input: &str) -> Zeroizing<String> {
    let bytes = input.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Zeroizing::new(String::from_utf8_lossy(&out).into_owned())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Run the loopback browser handoff on a dedicated OS thread with its own Tokio runtime
/// so calling it from inside `#[tokio::main]` never panics with nested `block_on`.
fn run_browser_handoff_blocking(
    pat_url: &str,
    open_browser: bool,
    ready_tx: Option<oneshot::Sender<String>>,
) -> Result<Zeroizing<String>, String> {
    let pat_url = pat_url.to_owned();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|err| format!("failed to start loopback server: {err}"))?;
        rt.block_on(read_token_browser(&pat_url, open_browser, ready_tx))
    })
    .join()
    .map_err(|_| "loopback token handoff thread terminated unexpectedly".to_owned())?
}

fn capture_github_token(pat_url: &str, no_browser: bool) -> Result<Zeroizing<String>, String> {
    if !no_browser {
        return run_browser_handoff_blocking(pat_url, true, None);
    }
    read_token_tty(pat_url)
}

fn find_existing_webhook_id(repo: &str, webhook_url: &str) -> Option<u64> {
    let output = Command::new("gh")
        .args(["api", &format!("repos/{repo}/hooks")])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let hooks: Value = serde_json::from_slice(&output.stdout).ok()?;
    hooks.as_array()?.iter().find_map(|hook| {
        let url = hook.pointer("/config/url").and_then(Value::as_str)?;
        if url == webhook_url {
            hook.get("id").and_then(Value::as_u64)
        } else {
            None
        }
    })
}

fn register_github_webhook(repo: &str, webhook_url: &str, secret: &str) -> Result<bool, String> {
    let existing_id = find_existing_webhook_id(repo, webhook_url);
    let (method, endpoint, body_json) = match existing_id {
        Some(id) => (
            "PATCH",
            format!("repos/{repo}/hooks/{id}"),
            json!({
                "active": true,
                "events": ["push", "release"],
                "config": {
                    "url": webhook_url,
                    "content_type": "json",
                    "secret": secret,
                    "insecure_ssl": "0"
                }
            }),
        ),
        None => (
            "POST",
            format!("repos/{repo}/hooks"),
            json!({
                "name": "web",
                "active": true,
                "events": ["push", "release"],
                "config": {
                    "url": webhook_url,
                    "content_type": "json",
                    "secret": secret,
                    "insecure_ssl": "0"
                }
            }),
        ),
    };
    let payload = Zeroizing::new(body_json.to_string());
    let mut child = match Command::new("gh")
        .args(["api", &endpoint, "--method", method, "--input", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(_) => return Ok(false),
    };
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(payload.as_bytes())
            .map_err(|err| format!("failed to write webhook payload to gh stdin: {err}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|err| format!("failed to wait for gh api: {err}"))?;
    if !output.status.success() {
        let stderr = redact(String::from_utf8_lossy(&output.stderr).trim());
        return Err(format!(
            "failed to register GitHub webhook on {repo}: {stderr}"
        ));
    }
    Ok(true)
}

fn cleanup_old_scoped_keys(transport: &mut dyn BunnyTransport, slug: &str, keep_id: Option<&str>) {
    let prefix = format!("carrothole-gitops-{slug}-");
    let Ok(resp) = transport.request("GET", "/apikey/scoped", None) else {
        return;
    };
    let Some(items) = resp
        .get("Items")
        .or_else(|| resp.get("items"))
        .and_then(Value::as_array)
    else {
        return;
    };
    for item in items {
        let name = item
            .get("Name")
            .or_else(|| item.get("name"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        let id = item
            .get("Id")
            .or_else(|| item.get("id"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !id.is_empty() && name.starts_with(&prefix) && keep_id != Some(id) {
            let _ = transport.request("DELETE", &format!("/apikey/scoped/{id}"), None);
        }
    }
}

/// Set or rotate only `GITHUB_READ_TOKEN` on the existing Bunny Edge Script.
pub fn rotate_github_token(
    manifest: &HostManifest,
    profile: &str,
    repo: &str,
    no_browser: bool,
) -> Result<GitOpsOutcome, String> {
    if !is_valid_repo(repo) {
        return Err("repo must be in owner/repo format".to_owned());
    }
    let script_name = script_name_for(&manifest.domain);
    let (script_id, url) = find_script(profile, &script_name)?
        .ok_or_else(|| format!("Edge Script '{script_name}' not found"))?;
    let slug = manifest.domain.replace('.', "-");
    let pat_url = build_pat_url(repo, &slug);
    let token = capture_github_token(&pat_url, no_browser)?;
    push_script_secrets(profile, script_id, &[("GITHUB_READ_TOKEN", token.as_str())])?;
    Ok(GitOpsOutcome {
        script_id,
        script_name,
        webhook_url: url.unwrap_or_default(),
        scoped_key_id: None,
        github_token_configured: true,
        webhook_registered: false,
        pat_url,
    })
}

/// Full leak-free setup of the Bunny Edge Script GitOps loop.
pub fn setup_gitops(
    manifest: &HostManifest,
    deploy: &DeployOutcome,
    profile: &str,
    transport: &mut dyn BunnyTransport,
    opts: &GitOpsOptions,
) -> Result<GitOpsOutcome, String> {
    if !is_valid_repo(&opts.repo) {
        return Err("gitops repo must be in owner/repo format".to_owned());
    }
    let script_name = script_name_for(&manifest.domain);
    let slug = manifest.domain.replace('.', "-");
    let pat_url = build_pat_url(&opts.repo, &slug);

    let (script_id, webhook_url) = ensure_edge_script(profile, &script_name)?;
    let webhook_secret = random_hex_32()?;

    set_script_var(profile, script_id, "CARROTHOLE_REPO", &opts.repo)?;
    if let Some(prefix) = &opts.tag_prefix {
        set_script_var(profile, script_id, "CARROTHOLE_TAG_PREFIX", prefix)?;
    } else {
        remove_script_var(profile, script_id, "CARROTHOLE_TAG_PREFIX");
    }
    set_script_var(profile, script_id, "CARROTHOLE_APP_ID", &deploy.app_id)?;
    set_script_var(
        profile,
        script_id,
        "CARROTHOLE_MGMT_PZ_ID",
        &deploy.management_pullzone_id.to_string(),
    )?;
    set_script_var(
        profile,
        script_id,
        "CARROTHOLE_APP_PZ_ID",
        &deploy.application_pullzone_id.to_string(),
    )?;
    if let Some(zone_id) = deploy.dns_zone_id {
        set_script_var(
            profile,
            script_id,
            "CARROTHOLE_DNS_ZONE_ID",
            &zone_id.to_string(),
        )?;
    }

    // Capture the private-repo GitHub PAT before minting a scoped Bunny key so an
    // aborted or timed-out prompt never leaves an orphaned API key behind.
    let mut github_token = None;
    if !opts.public_repo && !opts.skip_github_token {
        github_token = Some(capture_github_token(&pat_url, opts.no_browser)?);
    }

    let key_name = format!(
        "carrothole-gitops-{}-{}",
        slug,
        &random_hex_32()?.as_str()[..8]
    );
    let (scoped_key_id, scoped_key) = mint_scoped_key(transport, &key_name, deploy)?;

    let mut secrets = vec![
        ("BUNNY_API_KEY", scoped_key.as_str()),
        ("GITHUB_WEBHOOK_SECRET", webhook_secret.as_str()),
    ];
    if let Some(tok) = github_token.as_deref() {
        secrets.push(("GITHUB_READ_TOKEN", tok));
    }
    push_script_secrets(profile, script_id, &secrets)?;
    cleanup_old_scoped_keys(transport, &slug, scoped_key_id.as_deref());

    let webhook_registered = if opts.skip_webhook {
        false
    } else {
        register_github_webhook(&opts.repo, &webhook_url, webhook_secret.as_str())?
    };

    Ok(GitOpsOutcome {
        script_id,
        script_name,
        webhook_url,
        scoped_key_id,
        github_token_configured: github_token.is_some(),
        webhook_registered,
        pat_url,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn pat_url_and_token_validation_work() {
        let url = build_pat_url("zimme/fridlund-dev-carrothole", "fridlund-dev");
        assert!(url.starts_with("https://github.com/settings/personal-access-tokens/new?"));
        assert!(url.contains("target_name=zimme"));
        assert!(url.contains("contents=read"));
        assert!(is_valid_github_token(&format!(
            "{}_{}",
            "github_pat",
            "A".repeat(30)
        )));
        assert!(!is_valid_github_token("short"));
        assert!(!is_valid_github_token(
            "invalid_prefix_12345678901234567890"
        ));
        assert_eq!(url_decode("a%2Fb+c"), Zeroizing::new("a/b c".to_owned()));
    }

    #[tokio::test]
    async fn browser_handoff_runs_cleanly_inside_tokio_runtime() {
        let (ready_tx, ready_rx) = oneshot::channel();
        let pat_url = "https://github.com/settings/personal-access-tokens/new";
        let server_task = tokio::task::spawn_blocking(move || {
            run_browser_handoff_blocking(pat_url, false, Some(ready_tx))
        });

        let setup_url = ready_rx.await.unwrap();
        let (origin, nonce) = setup_url.split_once("/setup?nonce=").unwrap();
        let addr = origin.strip_prefix("http://").unwrap();
        let synthetic = format!("{}_{}", "github_pat", "Z".repeat(24));

        // Verify GET /setup serves the HTML form.
        let mut get_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let get_req = format!(
            "GET /setup?nonce={nonce} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        );
        tokio::io::AsyncWriteExt::write_all(&mut get_stream, get_req.as_bytes())
            .await
            .unwrap();
        let mut get_resp = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut get_stream, &mut get_resp)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&get_resp).contains("200 OK"));

        // Verify POST /submit returns the token cleanly without nested runtime panic.
        let body = format!("token={synthetic}");
        let mut post_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let post_req = format!(
            "POST /submit?nonce={nonce} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        tokio::io::AsyncWriteExt::write_all(&mut post_stream, post_req.as_bytes())
            .await
            .unwrap();
        let mut post_resp = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut post_stream, &mut post_resp)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&post_resp).contains("200 OK"));

        let captured = server_task.await.unwrap().unwrap();
        assert_eq!(captured.as_str(), synthetic);
    }
}
