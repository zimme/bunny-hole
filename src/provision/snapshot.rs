//! A read-only signed pull. The worker asks again before each provider effect.
use super::{Error, Intent, Operation, SignedIntent};
use crate::identity::{
    HostIdentity, OwnerKeyCommitment, PUBLIC_KEY_LEN, PublicKey, SIGNATURE_LEN, Signature,
    decode_hex, hex,
};
use serde::{Deserialize, Serialize};

const POLL: &[u8] = b"carrothole/provision-poll/v2";
const SNAPSHOT: &[u8] = b"carrothole/provision-snapshot/v2";
pub const MAX_SNAPSHOT_BYTES: usize = 2 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Poll {
    public_key: String,
    nonce: String,
    issued: u64,
    signature: String,
}

fn request_bytes(host: &PublicKey, nonce: &[u8; 32], now: u64) -> Vec<u8> {
    [POLL, host.as_bytes(), nonce, &now.to_be_bytes()].concat()
}

pub fn snapshot_request(
    key: &HostIdentity,
    host: &PublicKey,
    nonce: [u8; 32],
    now: u64,
) -> Vec<u8> {
    let signature = key.sign(&request_bytes(host, &nonce, now));
    #[expect(
        clippy::expect_used,
        reason = "Poll contains only infallible hex strings and u64"
    )]
    serde_json::to_vec(&Poll {
        public_key: hex(key.public_key().as_bytes()),
        nonce: hex(&nonce),
        issued: now,
        signature: hex(signature.as_bytes()),
    })
    .expect("fixed poll fields")
}

pub(crate) fn authenticate_poll(
    body: &[u8],
    worker: OwnerKeyCommitment,
    host: &PublicKey,
    now: u64,
) -> Option<([u8; 32], u64)> {
    let poll: Poll = serde_json::from_slice(body).ok()?;
    let worker_bytes = decode_hex::<PUBLIC_KEY_LEN>(&poll.public_key)?;
    let worker_key = PublicKey::from_slice(&worker_bytes).ok()?;
    if !worker.matches(&worker_key) || worker_key == *host {
        return None;
    }
    let nonce = decode_hex(&poll.nonce)?;
    let signature = Signature::from_bytes(decode_hex::<SIGNATURE_LEN>(&poll.signature)?);
    if now.abs_diff(poll.issued) > 30
        || !worker_key.verify(&request_bytes(host, &nonce, poll.issued), &signature)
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
            signature: hex(host.sign(&intent.signing_bytes()).as_bytes()),
            intent,
        })
        .collect();
    let signature = hex(host.sign(&response_bytes(&nonce, &records)).as_bytes());
    serde_json::json!(Snapshot { records, signature })
}

pub fn verify_snapshot(
    body: &[u8],
    host: &PublicKey,
    nonce: [u8; 32],
) -> Result<Vec<SignedIntent>, Error> {
    if body.len() > MAX_SNAPSHOT_BYTES {
        return Err(Error::Unauthenticated);
    }
    let packet: Snapshot = serde_json::from_slice(body).map_err(|_| Error::Unauthenticated)?;
    if packet.records.len() > 128 {
        return Err(Error::Unauthenticated);
    }
    let sig = Signature::from_bytes(
        decode_hex::<SIGNATURE_LEN>(&packet.signature).ok_or(Error::Unauthenticated)?,
    );
    if !host.verify(&response_bytes(&nonce, &packet.records), &sig) {
        return Err(Error::Unauthenticated);
    }
    packet
        .records
        .into_iter()
        .map(|record| {
            let signed = SignedIntent {
                intent: record.intent,
                signature: Signature::from_bytes(
                    decode_hex::<SIGNATURE_LEN>(&record.signature).ok_or(Error::Unauthenticated)?,
                ),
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
    use crate::identity::SEED_LEN;
    #[test]
    fn poll_requires_fresh_worker_signature_and_pinned_host() {
        let host = HostIdentity::from_seed(&zeroize::Zeroizing::new([11; SEED_LEN])).unwrap();
        let key = HostIdentity::from_seed(&zeroize::Zeroizing::new([12; SEED_LEN])).unwrap();
        let other = HostIdentity::from_seed(&zeroize::Zeroizing::new([13; SEED_LEN])).unwrap();
        let worker = OwnerKeyCommitment::from_public_key(&key.public_key());
        let body = snapshot_request(&key, &host.public_key(), [4; 32], 100);
        assert_eq!(
            authenticate_poll(&body, worker, &host.public_key(), 100),
            Some(([4; 32], 130))
        );
        assert!(authenticate_poll(&body, worker, &host.public_key(), 131).is_none());
        assert!(authenticate_poll(&body, worker, &key.public_key(), 100).is_none());
        assert!(authenticate_poll(&body, worker, &other.public_key(), 100).is_none());
        assert!(
            authenticate_poll(
                &body,
                OwnerKeyCommitment::from_public_key(&host.public_key()),
                &host.public_key(),
                100
            )
            .is_none()
        );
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
            verify_snapshot(&bytes, &host.public_key(), [4; 32]).unwrap()[0].intent,
            intent
        );
        assert!(verify_snapshot(&bytes, &host.public_key(), [5; 32]).is_err());
        reply["records"][0]["intent"]["hostname"] = serde_json::json!("other.apps.example.test");
        assert!(
            verify_snapshot(
                &serde_json::to_vec(&reply).unwrap(),
                &host.public_key(),
                [4; 32]
            )
            .is_err()
        );
    }
}
