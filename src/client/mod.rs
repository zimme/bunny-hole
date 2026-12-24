//! Interactive first pairing with one pinned management origin per state directory.
use crate::discovery::Discovery;
#[cfg(unix)]
use crate::identity::effective_uid;
use crate::identity::{
    EnrollmentId, OsEntropy,
    descriptor::{CONTENT_TYPE, Descriptor, MAX_DESCRIPTOR_BYTES},
    enrollment_request_message, hex, host_fingerprint, load_or_create, verification_phrase,
};
use bytes::Bytes;
use http::{Request, Uri, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
#[cfg(unix)]
use std::fs::OpenOptions;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::{
    fs,
    io::{ErrorKind, Read, Write},
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{net::TcpStream, time::timeout};
use tokio_rustls::{
    TlsConnector,
    rustls::{RootCertStore, pki_types::ServerName},
};

const NETWORK: &str = "management HTTPS request failed";
const STATE: &str = "private pairing state unavailable";
const PIN: &str = "host identity or origin mismatch";
const RESPONSE: &str = "invalid enrollment response";

async fn exchange(
    url: &str,
    body: Option<Bytes>,
    roots: RootCertStore,
    address: Option<std::net::SocketAddr>,
) -> Result<Bytes, &'static str> {
    let mime = if body.is_some() {
        "application/json"
    } else {
        CONTENT_TYPE
    };
    exchange_bounded(url, body, roots, address, mime, MAX_DESCRIPTOR_BYTES).await
}

enum ExchangeError {
    Busy,
    Failed,
}

pub(super) async fn exchange_bounded(
    url: &str,
    body: Option<Bytes>,
    roots: RootCertStore,
    address: Option<std::net::SocketAddr>,
    expected_mime: &'static str,
    max_bytes: usize,
) -> Result<Bytes, &'static str> {
    const RETRY_DELAYS_MS: [u64; 2] = [50, 100];
    let mut attempt = 0;
    loop {
        match exchange_once(
            url,
            body.clone(),
            roots.clone(),
            address,
            expected_mime,
            max_bytes,
        )
        .await
        {
            Ok(bytes) => return Ok(bytes),
            Err(ExchangeError::Busy) if attempt < RETRY_DELAYS_MS.len() => {
                tokio::time::sleep(Duration::from_millis(RETRY_DELAYS_MS[attempt])).await;
                attempt += 1;
            }
            Err(_) => return Err(NETWORK),
        }
    }
}

async fn exchange_once(
    url: &str,
    body: Option<Bytes>,
    roots: RootCertStore,
    address: Option<std::net::SocketAddr>,
    expected_mime: &'static str,
    max_bytes: usize,
) -> Result<Bytes, ExchangeError> {
    let uri: Uri = url.parse().map_err(|_| ExchangeError::Failed)?;
    let host = uri.host().ok_or(ExchangeError::Failed)?;
    let server = ServerName::try_from(host.to_owned()).map_err(|_| ExchangeError::Failed)?;
    let tls = crate::tls_config::https_client_config(roots).map_err(|_| ExchangeError::Failed)?;
    let stream = match address {
        Some(addr) => TcpStream::connect(addr).await,
        None => TcpStream::connect((host, uri.port_u16().unwrap_or(443))).await,
    }
    .map_err(|_| ExchangeError::Failed)?;
    let socket = TlsConnector::from(Arc::new(tls))
        .connect(server, stream)
        .await
        .map_err(|_| ExchangeError::Failed)?;
    let (mut client, conn) = hyper::client::conn::http1::Builder::new()
        .max_headers(64)
        .max_buf_size(16384)
        .handshake(TokioIo::new(socket))
        .await
        .map_err(|_| ExchangeError::Failed)?;
    let enrollment = body.is_some();
    let mut request = Request::builder()
        .uri(uri.path())
        .header(
            header::HOST,
            uri.authority().ok_or(ExchangeError::Failed)?.as_str(),
        )
        .header(header::CONNECTION, "close");
    if enrollment {
        request = request
            .method("POST")
            .header(header::CONTENT_TYPE, "application/json");
    }
    let request = request
        .body(Full::new(body.unwrap_or_default()))
        .map_err(|_| ExchangeError::Failed)?;
    let receive = async move {
        let reply = client
            .send_request(request)
            .await
            .map_err(|_| ExchangeError::Failed)?;
        if reply.status() == http::StatusCode::SERVICE_UNAVAILABLE {
            return Err(ExchangeError::Busy);
        }
        if !(reply.status() == 200 || (enrollment && reply.status() == 201))
            || reply
                .headers()
                .get(header::CONTENT_TYPE)
                .map(|h| h.as_bytes())
                != Some(expected_mime.as_bytes())
            || reply.headers().get_all(header::CONTENT_TYPE).iter().count() != 1
            || reply.headers().contains_key(header::CONTENT_ENCODING)
        {
            return Err(ExchangeError::Failed);
        }
        Limited::new(reply.into_body(), max_bytes)
            .collect()
            .await
            .map(|b| b.to_bytes())
            .map_err(|_| ExchangeError::Failed)
    };
    tokio::pin!(receive);
    tokio::select! {
        biased;
        result = &mut receive => result,
        done = conn => match receive.await {
            Ok(body) => Ok(body),
            Err(ExchangeError::Busy) => Err(ExchangeError::Busy),
            Err(ExchangeError::Failed) => {
                done.map_err(|_| ExchangeError::Failed)?;
                Err(ExchangeError::Failed)
            }
        }
    }
}

fn read_pin(dir: &Path, origin: &str) -> Result<Option<Descriptor>, &'static str> {
    #[cfg(unix)]
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join("pin"))
    {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(STATE),
    };
    #[cfg(not(unix))]
    let file = match crate::fs_private::open_private_file(&dir.join("pin"), false, false, false) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(STATE),
    };
    let meta = file.metadata().map_err(|_| STATE)?;
    #[cfg(unix)]
    if !meta.is_file() || meta.mode() & 0o077 != 0 || Some(meta.uid()) != effective_uid() {
        return Err(STATE);
    }
    #[cfg(not(unix))]
    if !meta.is_file() {
        return Err(STATE);
    }
    let mut data = Vec::new();
    file.take((MAX_DESCRIPTOR_BYTES + 1) as u64)
        .read_to_end(&mut data)
        .map_err(|_| STATE)?;
    Descriptor::verify(&data, origin, None)
        .map(Some)
        .map_err(|_| PIN)
}

// A crash can strand a private temporary file, but cannot publish a partial pin.
// Hard-linking a pin also prevents concurrent first logins from overwriting trust.
fn persist(dir: &Path, name: &str, data: &[u8], replace: bool) -> Result<(), &'static str> {
    if replace {
        return crate::fs_private::write_private_atomic(dir, name, data).map_err(|_| STATE);
    }
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|_| STATE)?;
    let temp = dir.join(format!(".pairing-{}", hex(&random)));
    #[cfg(unix)]
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)
        .map_err(|_| STATE)?;
    #[cfg(not(unix))]
    let mut file =
        crate::fs_private::open_private_file(&temp, true, true, false).map_err(|_| STATE)?;
    let result = (|| -> std::io::Result<()> {
        file.write_all(data)?;
        file.sync_all()?;
        fs::hard_link(&temp, dir.join(name))?;
        fs::remove_file(&temp)?;
        fs::File::open(dir)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result.map_err(|_| STATE)
}

fn sanitize_label(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let cleaned: String = trimmed
        .bytes()
        .filter(|b| (0x20..0x7f).contains(b))
        .take(crate::identity::MAX_LABEL)
        .map(char::from)
        .collect();
    let cleaned = cleaned.trim();
    crate::identity::valid_label(cleaned).then(|| cleaned.to_owned())
}

pub fn default_device_label() -> String {
    for var in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(value) = std::env::var(var)
            && let Some(label) = sanitize_label(&value)
        {
            return label;
        }
    }
    #[cfg(unix)]
    if let Ok(contents) = fs::read_to_string("/etc/hostname")
        && let Some(label) = sanitize_label(&contents)
    {
        return label;
    }
    if let Ok(output) = std::process::Command::new("hostname").output()
        && output.status.success()
        && let Ok(text) = String::from_utf8(output.stdout)
        && let Some(label) = sanitize_label(&text)
    {
        return label;
    }
    "cli".to_owned()
}

pub async fn login(
    discovery: &Discovery,
    state: &Path,
    label: Option<&str>,
    confirm: impl FnOnce(&str, &str) -> bool,
) -> Result<(EnrollmentId, String, String), &'static str> {
    let resolved_label = match label {
        Some(value) if crate::identity::valid_label(value) => value.to_owned(),
        Some(_) => return Err("invalid device label"),
        None => default_device_label(),
    };
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let (id, phrase) = pair(discovery, state, &resolved_label, confirm, roots, None).await?;
    Ok((id, phrase, resolved_label))
}

async fn pair(
    discovery: &Discovery,
    state: &Path,
    label: &str,
    confirm: impl FnOnce(&str, &str) -> bool,
    roots: RootCertStore,
    address: Option<std::net::SocketAddr>,
) -> Result<(EnrollmentId, String), &'static str> {
    if !crate::identity::valid_label(label) {
        return Err("invalid device label");
    }
    let url = discovery.primary_url();
    let origin = url.strip_suffix("/.well-known/carrothole").ok_or(PIN)?;
    crate::fs_private::ensure_private_dir(state, true).map_err(|_| STATE)?;
    let dir = state.join("pairing");
    crate::fs_private::ensure_private_dir(&dir, true).map_err(|_| STATE)?;
    let pin = read_pin(&dir, origin)?;
    if pin.is_none()
        && (dir
            .join(crate::identity::KEY_FILE)
            .try_exists()
            .map_err(|_| STATE)?
            || dir.join("registered").try_exists().map_err(|_| STATE)?)
    {
        return Err(PIN);
    }
    let data = timeout(
        Duration::from_secs(10),
        exchange(url, None, roots.clone(), address),
    )
    .await
    .map_err(|_| NETWORK)??;
    let descriptor =
        Descriptor::verify(&data, origin, pin.as_ref().map(|d| &d.host_key)).map_err(|_| PIN)?;
    let host = &descriptor.host_key;
    if pin.is_none() {
        if !confirm(origin, &host_fingerprint(host)) {
            return Err("pairing declined");
        }
        persist(&dir, "pin", &data, false)?;
    }
    let device = load_or_create(
        &dir,
        &mut OsEntropy,
        !dir.join("registered").try_exists().map_err(|_| STATE)?,
    )
    .map_err(|_| STATE)?;
    let key = device.public_key();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| STATE)?
        .as_secs();
    let signature = device.sign(&enrollment_request_message(host, &key, label, now));
    let body = serde_json::json!({"devicePublicKey":hex(key.as_bytes()),"label":label,"signature":hex(signature.as_bytes()),"issuedAt":now});
    let reply = timeout(
        Duration::from_secs(10),
        exchange(
            &format!("{origin}/api/v1/enrollments"),
            Some(body.to_string().into()),
            roots,
            address,
        ),
    )
    .await
    .map_err(|_| NETWORK)??;
    let view: serde_json::Value = serde_json::from_slice(&reply).map_err(|_| RESPONSE)?;
    let phrase = verification_phrase(host, &key);
    if view["devicePublicKey"] != hex(key.as_bytes())
        || view["verificationPhrase"] != phrase.as_str()
        || view["label"] != label
        || view["status"] != "pending"
    {
        return Err(RESPONSE);
    }
    let id = view["id"]
        .as_str()
        .and_then(EnrollmentId::parse)
        .ok_or(RESPONSE)?;
    status::save_registration(&dir, origin, &id, &key, label)?;
    Ok((id, phrase.as_str().to_owned()))
}

#[cfg(test)]
mod tests;

pub mod bootstrap;

mod status;
pub use status::status;

pub mod connector;

pub mod commands;
mod ipc;
pub use commands::{
    CommandOutcome, TunnelSummary, list_tunnels, submit, submit_and_wait, submit_structured,
};

mod relay;
mod udp_relay;
