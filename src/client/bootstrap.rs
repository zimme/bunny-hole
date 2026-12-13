//! Offline owner operations. Only the public key and a short-lived first-passkey
//! signature ever leave the operator's private directory.
use crate::identity::{
    OsEntropy, PublicKey, decode_hex, effective_uid, hex, host_fingerprint, load_or_create,
};
use crate::owner::{
    CHALLENGE_LIFETIME, CeremonyId, ObjectDigest, OwnerAction, ProofScope, Purpose,
    owner_proof_message,
};
use serde::Deserialize;
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
const STATE: &str = "private offline owner identity unavailable";
const INVALID: &str = "invalid or expired first passkey challenge";

fn key(state: &Path, create: bool) -> Result<crate::identity::HostIdentity, &'static str> {
    let dir = state.join("offline-owner");
    if create {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .map_err(|_| STATE)?;
    }
    let meta = fs::symlink_metadata(&dir).map_err(|_| STATE)?;
    if !meta.is_dir() || meta.mode() & 0o077 != 0 || Some(meta.uid()) != effective_uid() {
        return Err(STATE);
    }
    load_or_create(&dir, &mut OsEntropy, create).map_err(|_| STATE)
}

pub fn initialize(state: &Path) -> Result<String, &'static str> {
    Ok(hex(key(state, true)?.public_key().as_bytes()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Challenge {
    ceremony: String,
    host_key: String,
    subject: String,
    expected_revision: u64,
    nonce: String,
    expires_at: u64,
}

pub fn authorize(
    state: &Path,
    line: &str,
    confirm: impl FnOnce(&str) -> bool,
) -> Result<String, &'static str> {
    if line.len() > 2048 {
        return Err(INVALID);
    }
    let input: Challenge = serde_json::from_str(line).map_err(|_| INVALID)?;
    CeremonyId::parse(&input.ceremony).ok_or(INVALID)?;
    let host = PublicKey::from_slice(&decode_hex::<32>(&input.host_key).ok_or(INVALID)?)
        .map_err(|_| INVALID)?;
    let nonce = decode_hex::<32>(&input.nonce).ok_or(INVALID)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| INVALID)?
        .as_secs();
    let subject = ObjectDigest::of("owner-credentials", &0u64.to_be_bytes());
    if input.subject != hex(subject.as_bytes())
        || input.expected_revision != 0
        || input.expires_at <= now
        || input.expires_at > now.saturating_add(CHALLENGE_LIFETIME)
    {
        return Err(INVALID);
    }
    let signer = key(state, false)?;
    if host == signer.public_key() || !confirm(&host_fingerprint(&host)) {
        return Err("first passkey authorization declined");
    }
    let scope = ProofScope {
        purpose: Purpose::Command,
        action: Some(OwnerAction::RegisterPasskey),
        subject: Some(subject),
        revision: 0,
    };
    Ok(hex(&signer.sign(&owner_proof_message(
        &host,
        &scope,
        &nonce,
        input.expires_at,
    ))))
}
