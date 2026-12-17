//! A read-only signed pull. The worker asks again before each provider effect.
use super::{Error, Intent, Operation, SignedIntent};
use crate::identity::{HostIdentity, PublicKey, decode_hex, hex};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

const POLL: &[u8] = b"bunny-hole/provision-poll/v1";
const SNAPSHOT: &[u8] = b"bunny-hole/provision-snapshot/v1";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Poll {
    nonce: String,
    issued: u64,
    signature: String,
}

fn request_bytes(host: &[u8; 32], nonce: &[u8; 32], now: u64) -> Vec<u8> {
    [POLL, host, nonce, &now.to_be_bytes()].concat()
}

pub fn snapshot_request(
    key: &SigningKey,
    host: &VerifyingKey,
    nonce: [u8; 32],
    now: u64,
) -> Vec<u8> {
    let signature = key.sign(&request_bytes(host.as_bytes(), &nonce, now));
    serde_json::to_vec(&Poll {
        nonce: hex(&nonce),
        issued: now,
        signature: hex(&signature.to_bytes()),
    })
    .expect("fixed poll fields")
}

pub(crate) fn authenticate_poll(
    body: &[u8],
    worker: PublicKey,
    host: PublicKey,
    now: u64,
) -> Option<([u8; 32], u64)> {
    let poll: Poll = serde_json::from_slice(body).ok()?;
    let nonce = decode_hex(&poll.nonce)?;
    let signature = decode_hex(&poll.signature)?;
    if now.abs_diff(poll.issued) > 30
        || !worker.verify(
            &request_bytes(host.as_bytes(), &nonce, poll.issued),
            &signature,
        )
    {
        return None;
    }
    Some((nonce, poll.issued.saturating_add(30)))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    intent: Intent,
    signature: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    records: Vec<Record>,
    signature: String,
}

fn response_bytes(nonce: &[u8; 32], records: &[Record]) -> Vec<u8> {
    let mut bytes = [SNAPSHOT, nonce].concat();
    for record in records {
        super::put_bytes(&mut bytes, &record.intent.signing_bytes());
    }
    bytes
}

pub(crate) fn signed_snapshot(
    host: &HostIdentity,
    nonce: [u8; 32],
    intents: Vec<Intent>,
) -> serde_json::Value {
    let records: Vec<_> = intents
        .into_iter()
        .map(|intent| Record {
            signature: hex(&host.sign(&intent.signing_bytes())),
            intent,
        })
        .collect();
    let signature = hex(&host.sign(&response_bytes(&nonce, &records)));
    serde_json::json!(Snapshot { records, signature })
}

pub fn verify_snapshot(
    body: &[u8],
    host: &VerifyingKey,
    nonce: [u8; 32],
) -> Result<Vec<SignedIntent>, Error> {
    if body.len() > 256 * 1024 || host.is_weak() {
        return Err(Error::Unauthenticated);
    }
    let packet: Snapshot = serde_json::from_slice(body).map_err(|_| Error::Unauthenticated)?;
    if packet.records.len() > 128 {
        return Err(Error::Unauthenticated);
    }
    let sig = Signature::from_bytes(&decode_hex(&packet.signature).ok_or(Error::Unauthenticated)?);
    host.verify_strict(&response_bytes(&nonce, &packet.records), &sig)
        .map_err(|_| Error::Unauthenticated)?;
    packet
        .records
        .into_iter()
        .map(|record| {
            let signed = SignedIntent {
                intent: record.intent,
                signature: decode_hex(&record.signature).ok_or(Error::Unauthenticated)?,
            };
            if signed.intent.operation != Operation::Ensure {
                return Err(Error::Unauthenticated);
            }
            signed.verify(host)?;
            Ok(signed)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn poll_requires_fresh_worker_signature_and_pinned_host() {
        let seed = zeroize::Zeroizing::new([11; 32]);
        let host = HostIdentity::from_seed(&seed).unwrap();
        let public = SigningKey::from_bytes(&seed).verifying_key();
        let key = SigningKey::from_bytes(&[12; 32]);
        let worker = PublicKey::from_slice(key.verifying_key().as_bytes()).unwrap();
        let body = snapshot_request(&key, &public, [4; 32], 100);
        assert_eq!(
            authenticate_poll(&body, worker, host.public_key(), 100),
            Some(([4; 32], 130))
        );
        assert!(authenticate_poll(&body, worker, host.public_key(), 131).is_none());
        assert!(authenticate_poll(&body, worker, worker, 100).is_none());
        assert!(authenticate_poll(&body, host.public_key(), host.public_key(), 100).is_none());
        let intent = Intent {
            id: [1; 32],
            route_id: [2; 32],
            operation: Operation::Ensure,
            hostname: "api.apps.example.test".into(),
            grant_id: [3; 16],
            grant_revision: 1,
            route_revision: 2,
            session_generation: 3,
        };
        let mut reply = signed_snapshot(&host, [4; 32], vec![intent.clone()]);
        let bytes = serde_json::to_vec(&reply).unwrap();
        assert_eq!(
            verify_snapshot(&bytes, &public, [4; 32]).unwrap()[0].intent,
            intent
        );
        assert!(verify_snapshot(&bytes, &public, [5; 32]).is_err());
        reply["records"][0]["intent"]["hostname"] = serde_json::json!("other.apps.example.test");
        assert!(verify_snapshot(&serde_json::to_vec(&reply).unwrap(), &public, [4; 32]).is_err());
    }
}
