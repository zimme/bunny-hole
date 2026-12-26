//! Offline owner operations. Only the public key and a short-lived first-passkey
//! signature ever leave the operator's private directory.
use crate::identity::{
    OfflineOwnerProof, OsEntropy, OwnerKeyCommitment, decode_hex, hex, host_fingerprint_digest,
    load_or_create,
};
use crate::owner::{
    CHALLENGE_LIFETIME, CeremonyId, ObjectDigest, OwnerAction, ProofScope, Purpose,
    owner_proof_message_for_host_digest,
};
use serde::Deserialize;
use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
const STATE: &str = "private offline owner identity unavailable";
const INVALID: &str = "invalid or expired first passkey challenge";

fn key(state: &Path, create: bool) -> Result<crate::identity::HostIdentity, &'static str> {
    if create {
        crate::fs_private::ensure_private_dir(state, true).map_err(|_| STATE)?;
    }
    let dir = state.join("offline-owner");
    crate::fs_private::ensure_private_dir(&dir, create).map_err(|_| STATE)?;
    load_or_create(&dir, &mut OsEntropy, create).map_err(|_| STATE)
}

pub fn initialize(state: &Path) -> Result<String, &'static str> {
    let public = key(state, true)?.public_key();
    Ok(OwnerKeyCommitment::from_public_key(&public).to_string())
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
    let line = line.trim();
    if line.len() > 2048 {
        return Err(INVALID);
    }
    let input: Challenge = serde_json::from_str(line).map_err(|_| INVALID)?;
    CeremonyId::parse(&input.ceremony).ok_or(INVALID)?;
    let host_digest = decode_hex::<32>(&input.host_key).ok_or(INVALID)?;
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
    let fingerprint = format!("sha256:{}", hex(&host_digest));
    if host_digest == host_fingerprint_digest(&signer.public_key()) || !confirm(&fingerprint) {
        return Err("first passkey authorization declined");
    }
    let scope = ProofScope {
        purpose: Purpose::Command,
        action: Some(OwnerAction::RegisterPasskey),
        subject: Some(subject),
        revision: 0,
    };
    let signature = signer.sign(&owner_proof_message_for_host_digest(
        &host_digest,
        &scope,
        &nonce,
        input.expires_at,
    ));
    Ok(OfflineOwnerProof {
        public_key: signer.public_key(),
        signature,
    }
    .encode())
}
