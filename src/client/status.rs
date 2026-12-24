//! An enrollment state is a management observation, never a forwarding capability.
use super::*;

fn default_legacy_label() -> String {
    "cli".to_owned()
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    origin: String,
    enrollment: String,
    device: String,
    #[serde(default = "default_legacy_label")]
    label: String,
}

pub(super) fn save_registration(
    dir: &Path,
    origin: &str,
    id: &EnrollmentId,
    device: &crate::identity::PublicKey,
    label: &str,
) -> Result<(), &'static str> {
    if !crate::identity::valid_label(label) {
        return Err(STATE);
    }
    let record = Registration {
        origin: origin.to_owned(),
        enrollment: id.to_string(),
        device: hex(device.as_bytes()),
        label: label.to_owned(),
    };
    persist(
        dir,
        "registered",
        &serde_json::to_vec(&record).map_err(|_| STATE)?,
        true,
    )
}

pub(super) fn registration(
    state: &Path,
) -> Result<(Descriptor, EnrollmentId, crate::identity::HostIdentity), &'static str> {
    let (pinned, id, key, _) = registration_with_label(state)?;
    Ok((pinned, id, key))
}

pub(super) fn registration_with_label(
    state: &Path,
) -> Result<
    (
        Descriptor,
        EnrollmentId,
        crate::identity::HostIdentity,
        String,
    ),
    &'static str,
> {
    let dir = state.join("pairing");
    crate::fs_private::ensure_private_dir(&dir, false).map_err(|_| STATE)?;
    #[cfg(unix)]
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join("registered"))
        .map_err(|_| STATE)?;
    #[cfg(not(unix))]
    let file = crate::fs_private::open_private_file(&dir.join("registered"), false, false, false)
        .map_err(|_| STATE)?;
    let meta = file.metadata().map_err(|_| STATE)?;
    #[cfg(unix)]
    if !meta.is_file()
        || meta.mode() & 0o077 != 0
        || Some(meta.uid()) != effective_uid()
        || meta.len() > 8192
    {
        return Err(STATE);
    }
    #[cfg(not(unix))]
    if !meta.is_file() || meta.len() > 8192 {
        return Err(STATE);
    }
    let mut data = Vec::new();
    file.take(8193).read_to_end(&mut data).map_err(|_| STATE)?;
    if data.len() > 8192 {
        return Err(STATE);
    }
    let record: Registration = serde_json::from_slice(&data).map_err(|_| STATE)?;
    if !crate::identity::valid_label(&record.label) {
        return Err(STATE);
    }
    let id = EnrollmentId::parse(&record.enrollment).ok_or(STATE)?;
    let pinned = read_pin(&dir, &record.origin)?.ok_or(PIN)?;
    let key = load_or_create(&dir, &mut OsEntropy, false).map_err(|_| STATE)?;
    if record.device != hex(key.public_key().as_bytes()) {
        return Err(STATE);
    }
    Ok((pinned, id, key, record.label))
}

pub async fn status(state: &Path) -> Result<(EnrollmentId, &'static str), &'static str> {
    query(
        state,
        RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
        None,
    )
    .await
}

pub(super) async fn query(
    state: &Path,
    roots: RootCertStore,
    address: Option<std::net::SocketAddr>,
) -> Result<(EnrollmentId, &'static str), &'static str> {
    let (pin, id, key, expected_label) = registration_with_label(state)?;
    let origin = &pin.management_origin;
    let data = timeout(
        Duration::from_secs(10),
        exchange(
            &format!("{origin}/.well-known/carrothole"),
            None,
            roots.clone(),
            address,
        ),
    )
    .await
    .map_err(|_| NETWORK)??;
    Descriptor::verify(&data, origin, Some(&pin.host_key)).map_err(|_| PIN)?;
    let device = key.public_key();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| STATE)?
        .as_secs();
    let signature = key.sign(&crate::identity::status_request_message(
        &pin.host_key,
        &device,
        &id,
        now,
    ));
    let body = serde_json::json!({"devicePublicKey":hex(device.as_bytes()),"signature":hex(signature.as_bytes()),"issuedAt":now});
    let reply = timeout(
        Duration::from_secs(10),
        exchange(
            &format!("{origin}/api/v1/enrollments/{id}/status"),
            Some(body.to_string().into()),
            roots,
            address,
        ),
    )
    .await
    .map_err(|_| NETWORK)??;
    let view: serde_json::Value = serde_json::from_slice(&reply).map_err(|_| RESPONSE)?;
    if view["id"] != id.to_string()
        || view["devicePublicKey"] != hex(device.as_bytes())
        || view["verificationPhrase"] != verification_phrase(&pin.host_key, &device).as_str()
        || view["label"] != expected_label
    {
        return Err(RESPONSE);
    }
    let status = match view["status"].as_str() {
        Some("pending") => "pending",
        Some("active") => "active",
        Some("expired") => "expired",
        Some("revoked") => "revoked",
        _ => return Err(RESPONSE),
    };
    Ok((id, status))
}
