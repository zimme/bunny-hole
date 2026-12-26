//! Leak-free Bunny API transports (`bunny api` CLI profile or direct HTTPS `AccessKey`).
//! Raw responses and credentials are never emitted in errors or logs.

use bytes::Bytes;
use http::{HeaderValue, Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use serde_json::Value;
use std::{
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    time::Duration,
};
use tokio::{net::TcpStream, time::timeout};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

const API_HOST: &str = "api.bunny.net";
const MAX_RESPONSE: usize = 8 * 1024 * 1024;
const HTTP_TIMEOUT: Duration = Duration::from_secs(35);

/// Redact credential-shaped tokens from error strings before returning them.
pub fn redact(input: &str) -> String {
    let mut out = input.to_owned();
    for marker in [
        "bnyscpd_",
        "github_pat_",
        "ghp_",
        "gho_",
        "ghs_",
        "ghu_",
        "ghr_",
    ] {
        while let Some(pos) = out.find(marker) {
            let end = out[pos..]
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                .map_or(out.len(), |offset| pos + offset);
            out.replace_range(pos..end, "[REDACTED]");
        }
    }
    if out.len() > 240 {
        out.truncate(240);
        out.push_str("...");
    }
    out
}

/// Abstract Bunny REST API transport used by the reconciler and GitOps setup.
pub trait BunnyTransport {
    fn request(&mut self, method: &str, path: &str, body: Option<&Value>) -> Result<Value, String>;
}

/// Invokes the local `bunny api` CLI using a pre-authenticated browser profile.
pub struct BunnyCliTransport {
    profile: String,
}

impl BunnyCliTransport {
    pub fn new(profile: &str) -> Result<Self, String> {
        validate_profile(profile)?;
        Ok(Self {
            profile: profile.to_owned(),
        })
    }

    pub fn profile(&self) -> &str {
        &self.profile
    }
}

pub fn validate_profile(profile: &str) -> Result<(), String> {
    if profile.is_empty()
        || profile.len() > 64
        || profile.starts_with('-')
        || !profile
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err("invalid Bunny CLI profile name".to_owned());
    }
    Ok(())
}

impl BunnyTransport for BunnyCliTransport {
    fn request(&mut self, method: &str, path: &str, body: Option<&Value>) -> Result<Value, String> {
        let mut cmd = Command::new("bunny");
        cmd.args(["api", method, path, "-p", &self.profile, "-o", "json"]);
        if let Some(payload) = body {
            let encoded = serde_json::to_string(payload)
                .map_err(|err| format!("failed to encode request body: {err}"))?;
            cmd.args(["--body", &encoded]);
        }
        let output = cmd
            .output()
            .map_err(|err| format!("failed to run bunny CLI: {err}"))?;
        if !output.status.success() {
            let stderr = redact(String::from_utf8_lossy(&output.stderr).trim());
            let stdout = redact(String::from_utf8_lossy(&output.stdout).trim());
            let detail = if !stderr.is_empty() {
                stderr
            } else if !stdout.is_empty() {
                stdout
            } else {
                format!("exit {:?}", output.status.code())
            };
            return Err(format!("bunny api {method} {path} failed: {detail}"));
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(trimmed)
            .map_err(|_| format!("bunny api {method} {path} returned non-JSON output"))
    }
}

/// Direct HTTPS transport to `https://api.bunny.net` using `BUNNYNET_API_KEY`.
#[derive(Clone)]
pub struct BunnyHttpTransport {
    api_key: Zeroizing<String>,
    tls: TlsConnector,
}

impl BunnyHttpTransport {
    pub fn new(api_key: Zeroizing<String>) -> Result<Self, String> {
        let trimmed = api_key.trim();
        if trimmed.is_empty() || trimmed.len() > 512 || trimmed.contains(['\r', '\n']) {
            return Err("invalid Bunny API key".to_owned());
        }
        let tls = crate::tls_config::https_client_config(crate::tls_config::webpki_roots())
            .map_err(|err| err.to_owned())?;
        Ok(Self {
            api_key: Zeroizing::new(trimmed.to_owned()),
            tls: TlsConnector::from(Arc::new(tls)),
        })
    }

    async fn send(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value, String> {
        if !path.starts_with('/') {
            return Err("Bunny API path must start with '/'".to_owned());
        }
        let http_method = Method::from_bytes(method.as_bytes())
            .map_err(|_| format!("invalid HTTP method '{method}'"))?;
        let uri = format!("https://{API_HOST}{path}");
        let mut builder = Request::builder()
            .method(http_method)
            .uri(&uri)
            .header(header::HOST, API_HOST)
            .header(header::ACCEPT, "application/json")
            .header(
                "AccessKey",
                HeaderValue::from_str(self.api_key.as_str())
                    .map_err(|_| "invalid Bunny API key header".to_owned())?,
            );
        let payload = if let Some(value) = body {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Bytes::from(
                serde_json::to_vec(value)
                    .map_err(|err| format!("failed to encode request body: {err}"))?,
            )
        } else {
            Bytes::new()
        };
        let req = builder
            .body(Full::new(payload))
            .map_err(|_| "failed to build Bunny API request".to_owned())?;

        let stream = TcpStream::connect((API_HOST, 443))
            .await
            .map_err(|err| format!("failed to connect to {API_HOST}: {err}"))?;
        let server_name =
            ServerName::try_from(API_HOST.to_owned()).map_err(|_| "invalid API host".to_owned())?;
        let tls_stream = self
            .tls
            .connect(server_name, stream)
            .await
            .map_err(|_| "TLS handshake with Bunny API failed".to_owned())?;
        let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
            .handshake(TokioIo::new(tls_stream))
            .await
            .map_err(|_| "HTTP handshake with Bunny API failed".to_owned())?;
        let receive = async move {
            let res = sender
                .send_request(req)
                .await
                .map_err(|_| format!("Bunny API {method} {path} request failed"))?;
            let status = res.status();
            let raw = Limited::new(res.into_body(), MAX_RESPONSE)
                .collect()
                .await
                .map_err(|_| format!("Bunny API {method} {path} response body failed"))?
                .to_bytes();
            if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
                return Err(format!(
                    "Bunny API {method} {path} denied (HTTP {})",
                    status.as_u16()
                ));
            }
            if !status.is_success() {
                return Err(format!(
                    "Bunny API {method} {path} failed (HTTP {})",
                    status.as_u16()
                ));
            }
            if raw.is_empty() {
                return Ok(Value::Null);
            }
            serde_json::from_slice(&raw)
                .map_err(|_| format!("Bunny API {method} {path} returned non-JSON body"))
        };
        tokio::pin!(receive);
        tokio::select! {
            res = &mut receive => res,
            conn_res = conn => {
                conn_res.map_err(|_| "Bunny API connection error".to_owned())?;
                receive.await
            }
        }
    }
}

impl BunnyTransport for BunnyHttpTransport {
    fn request(&mut self, method: &str, path: &str, body: Option<&Value>) -> Result<Value, String> {
        // Run on a dedicated OS thread with its own Tokio runtime so callers inside
        // `#[tokio::main]` never panic with nested `block_on`.
        let client = self.clone();
        let method = method.to_owned();
        let path = path.to_owned();
        let body = body.cloned();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|err| format!("failed to initialize HTTPS runtime: {err}"))?;
            runtime
                .block_on(async {
                    timeout(HTTP_TIMEOUT, client.send(&method, &path, body.as_ref())).await
                })
                .map_err(|_| format!("Bunny API {method} {path} timed out"))?
        })
        .join()
        .map_err(|_| "Bunny HTTPS request thread terminated unexpectedly".to_owned())?
    }
}

/// Select CLI profile transport when `--bunny-profile` is provided, otherwise direct
/// HTTPS using `BUNNYNET_API_KEY`.
pub fn open_transport(profile: Option<&str>) -> Result<Box<dyn BunnyTransport>, String> {
    if let Some(name) = profile {
        return Ok(Box::new(BunnyCliTransport::new(name)?));
    }
    if let Ok(key) = std::env::var("BUNNYNET_API_KEY")
        && !key.trim().is_empty()
    {
        return Ok(Box::new(BunnyHttpTransport::new(Zeroizing::new(key))?));
    }
    Err(
        "Bunny authentication required: pass --bunny-profile <name> or set BUNNYNET_API_KEY"
            .to_owned(),
    )
}

/// Private temporary file created with mode `0600` (on Unix) and removed on Drop.
pub struct TempSecretFile {
    path: PathBuf,
}

impl TempSecretFile {
    pub fn create(prefix: &str, contents: &[u8]) -> Result<Self, String> {
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).map_err(|_| "entropy unavailable".to_owned())?;
        let dir =
            std::env::temp_dir().join(format!("carrothole-s-{}", crate::identity::hex(&nonce)));
        crate::fs_private::ensure_private_dir(&dir, true)
            .map_err(|err| format!("failed to create private temp dir: {err}"))?;
        let path = dir.join(prefix);
        let write_res = (|| -> std::io::Result<()> {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
            }
            let mut file = opts.open(&path)?;
            file.write_all(contents)?;
            file.sync_all()
        })();
        if let Err(err) = write_res {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(format!("failed to write private temp file: {err}"));
        }
        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempSecretFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }
}

/// Run a `bunny scripts` CLI command and return parsed JSON (stdout/stderr sanitized on error).
pub fn run_bunny_cli(args: &[&str], profile: &str) -> Result<Value, String> {
    validate_profile(profile)?;
    let output = Command::new("bunny")
        .args(args)
        .args(["-p", profile, "-o", "json"])
        .output()
        .map_err(|err| format!("failed to run bunny CLI: {err}"))?;
    if !output.status.success() {
        let stderr = redact(String::from_utf8_lossy(&output.stderr).trim());
        let label = args.iter().take(3).copied().collect::<Vec<_>>().join(" ");
        return Err(format!("bunny {label} failed: {stderr}"));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_str(trimmed)
        .unwrap_or_else(|_| Value::String(redact(trimmed)))
        .pipe(Ok)
}

trait Pipe: Sized {
    fn pipe<T>(self, f: impl FnOnce(Self) -> T) -> T {
        f(self)
    }
}
impl<T> Pipe for T {}

/// Push one or more secret key/value pairs to a Bunny Edge Script via a `0600` temp file
/// wiped immediately on Drop using `bunny scripts env push --all --secrets`.
pub fn push_script_secrets(
    profile: &str,
    script_id: u64,
    entries: &[(&str, &str)],
) -> Result<(), String> {
    validate_profile(profile)?;
    if entries.is_empty() {
        return Ok(());
    }
    let mut env_body = Zeroizing::new(String::new());
    let mut secret_names = Vec::with_capacity(entries.len());
    for (name, value) in entries {
        if value.contains(['\r', '\n']) {
            return Err(format!(
                "secret '{name}' contains invalid newline characters"
            ));
        }
        secret_names.push(*name);
        env_body.push_str(name);
        env_body.push('=');
        env_body.push_str(value);
        env_body.push('\n');
    }
    let names_csv = secret_names.join(",");
    let temp = TempSecretFile::create("secrets.env", env_body.as_bytes())?;
    let id_str = script_id.to_string();
    let path_str = temp
        .path()
        .to_str()
        .ok_or_else(|| "non-UTF-8 temp path".to_owned())?;
    let output = Command::new("bunny")
        .args([
            "scripts",
            "env",
            "push",
            path_str,
            "--id",
            &id_str,
            "--no-link",
            "--all",
            "--secrets",
            &names_csv,
            "-p",
            profile,
        ])
        .output()
        .map_err(|err| format!("failed to run bunny scripts env push: {err}"))?;
    if !output.status.success() {
        let stderr = redact(String::from_utf8_lossy(&output.stderr).trim());
        let stdout = redact(String::from_utf8_lossy(&output.stdout).trim());
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        return Err(format!(
            "failed to upload encrypted Edge Script secrets: {detail}"
        ));
    }
    Ok(())
}

/// Set one non-secret plain environment variable on a Bunny Edge Script.
pub fn set_script_var(
    profile: &str,
    script_id: u64,
    name: &str,
    value: &str,
) -> Result<(), String> {
    validate_profile(profile)?;
    let id_str = script_id.to_string();
    let output = Command::new("bunny")
        .args([
            "scripts",
            "env",
            "set",
            name,
            value,
            "--id",
            &id_str,
            "--no-link",
            "-p",
            profile,
        ])
        .output()
        .map_err(|err| format!("failed to run bunny scripts env set: {err}"))?;
    if !output.status.success() {
        let stderr = redact(String::from_utf8_lossy(&output.stderr).trim());
        return Err(format!("failed to set Edge Script var {name}: {stderr}"));
    }
    Ok(())
}

/// Remove a plain environment variable from a Bunny Edge Script (best-effort when absent).
pub fn remove_script_var(profile: &str, script_id: u64, name: &str) {
    if validate_profile(profile).is_err() {
        return;
    }
    let id_str = script_id.to_string();
    let _ = Command::new("bunny")
        .args([
            "scripts",
            "env",
            "remove",
            name,
            "--id",
            &id_str,
            "--no-link",
            "--force",
            "-p",
            profile,
        ])
        .output();
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn redacts_tokens_from_errors() {
        let secret = format!("error token {}_{} trailing", "bnyscpd", "a".repeat(24));
        let clean = redact(&secret);
        assert!(clean.contains("[REDACTED]"));
        assert!(!clean.contains("aaaaaaaa"));

        let gh = format!("bad {}_{}", "github_pat", "B".repeat(24));
        assert!(redact(&gh).contains("[REDACTED]"));
        assert!(!redact(&gh).contains("BBBBBBBB"));
    }

    #[test]
    fn temp_secret_file_is_deleted_on_drop() {
        let path = {
            let temp = TempSecretFile::create("test.env", b"KEY=val\n").unwrap();
            let p = temp.path().to_path_buf();
            assert!(p.exists());
            p
        };
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn http_transport_runs_cleanly_inside_tokio_runtime() {
        let mut transport =
            BunnyHttpTransport::new(Zeroizing::new(format!("{}_{}", "bnyscpd", "x".repeat(24))))
                .unwrap();
        let err =
            tokio::task::spawn_blocking(move || transport.request("GET", "missing-slash", None))
                .await
                .unwrap()
                .unwrap_err();
        assert!(err.contains("must start with '/'"));
    }
}
