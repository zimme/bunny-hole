//! Host signing identity, device public keys, verification phrases and signed
//! enrollment messages.
//!
//! Every signed message starts with a distinct purpose tag and is length delimited,
//! so a signature for one purpose can never verify as another. Secret material is
//! never printed: `Debug` of a signing identity redacts its seed.

pub mod descriptor;
mod keyfile;
pub(crate) mod quic_discovery;
#[cfg(unix)]
pub(crate) use crate::fs_private::effective_uid;

pub use keyfile::{IdentityError, KEY_FILE, load_or_create};

use std::fmt;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{
    Signature as Ed25519Signature, Signer as _, SigningKey as Ed25519SigningKey,
    VerifyingKey as Ed25519VerifyingKey,
};
use ml_dsa::{
    EncodedSignature as MlDsaEncodedSignature, EncodedVerifyingKey as MlDsaEncodedVerifyingKey,
    MlDsa65, Signature as MlDsaSignature, SigningKey as MlDsaSigningKey,
    VerifyingKey as MlDsaVerifyingKey,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Ed25519 component lengths in bytes.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
pub const ED25519_SIGNATURE_LEN: usize = 64;
/// ML-DSA-65 (FIPS 204) component lengths in bytes.
pub const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;
pub const MLDSA65_SIGNATURE_LEN: usize = 3309;
/// Hybrid Ed25519 + ML-DSA-65 encoded lengths in bytes.
pub const PUBLIC_KEY_LEN: usize = ED25519_PUBLIC_KEY_LEN + MLDSA65_PUBLIC_KEY_LEN;
pub const SIGNATURE_LEN: usize = ED25519_SIGNATURE_LEN + MLDSA65_SIGNATURE_LEN;
/// Hybrid signing seed: 32-byte Ed25519 seed followed by 32-byte ML-DSA-65 seed.
pub const SEED_LEN: usize = 64;

/// Wall-clock source in Unix seconds. Tests inject a fake.
pub trait Clock {
    fn now(&self) -> u64;
}

/// Source of random bytes for identifiers and keys. Tests inject a deterministic one.
pub trait Entropy {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), EntropyUnavailable>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EntropyUnavailable;

/// Operating system randomness.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsEntropy;

impl Entropy for OsEntropy {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), EntropyUnavailable> {
        getrandom::fill(buf).map_err(|_| EntropyUnavailable)
    }
}

/// System wall clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

/// A validated Ed25519 public key used strictly for browser WebAuthn passkeys.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
pub struct Ed25519PublicKey([u8; ED25519_PUBLIC_KEY_LEN]);

impl Ed25519PublicKey {
    pub fn from_slice(bytes: &[u8]) -> Result<Self, KeyError> {
        let bytes: [u8; ED25519_PUBLIC_KEY_LEN] = bytes.try_into().map_err(|_| KeyError::Length)?;
        let key = Ed25519VerifyingKey::from_bytes(&bytes).map_err(|_| KeyError::Invalid)?;
        if key.to_bytes() != bytes {
            return Err(KeyError::Invalid);
        }
        if key.is_weak() {
            return Err(KeyError::Weak);
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; ED25519_PUBLIC_KEY_LEN] {
        &self.0
    }

    pub fn verify(&self, message: &[u8], signature: &[u8; ED25519_SIGNATURE_LEN]) -> bool {
        let Ok(key) = Ed25519VerifyingKey::from_bytes(&self.0) else {
            return false;
        };
        key.verify_strict(message, &Ed25519Signature::from_bytes(signature))
            .is_ok()
    }
}

impl fmt::Debug for Ed25519PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ed25519PublicKey({})", hex(&self.0))
    }
}

/// A hybrid Ed25519 + ML-DSA-65 signature (`ed25519[64] || mldsa65[3309]`).
#[derive(Clone, Eq, PartialEq, Hash)]
pub struct Signature(Box<[u8; SIGNATURE_LEN]>);

impl Signature {
    pub fn from_bytes(bytes: [u8; SIGNATURE_LEN]) -> Self {
        Self(Box::new(bytes))
    }

    pub fn from_boxed(bytes: Box<[u8; SIGNATURE_LEN]>) -> Self {
        Self(bytes)
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self, KeyError> {
        let mut out = Box::new([0u8; SIGNATURE_LEN]);
        if bytes.len() != SIGNATURE_LEN {
            return Err(KeyError::Length);
        }
        out.copy_from_slice(bytes);
        Ok(Self(out))
    }

    pub fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
        &self.0
    }

    pub fn into_bytes(self) -> Box<[u8; SIGNATURE_LEN]> {
        self.0
    }

    pub fn to_vec(&self) -> Vec<u8> {
        self.0.to_vec()
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let digest = Sha256::digest(self.0.as_slice());
        write!(f, "Signature(sha256:{})", hex(&digest[..8]))
    }
}

/// A validated hybrid Ed25519 + ML-DSA-65 public key (`ed25519[32] || mldsa65[1952]`).
/// Both components are checked for canonical encoding; Ed25519 must not be weak.
#[derive(Clone, Eq, PartialEq, Hash)]
pub struct PublicKey(Arc<[u8; PUBLIC_KEY_LEN]>);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyError {
    Length,
    Invalid,
    Weak,
}

impl PublicKey {
    pub fn from_slice(bytes: &[u8]) -> Result<Self, KeyError> {
        if bytes.len() != PUBLIC_KEY_LEN {
            return Err(KeyError::Length);
        }
        let ed_bytes: &[u8; ED25519_PUBLIC_KEY_LEN] = bytes[..ED25519_PUBLIC_KEY_LEN]
            .try_into()
            .map_err(|_| KeyError::Length)?;
        let ed_key = Ed25519VerifyingKey::from_bytes(ed_bytes).map_err(|_| KeyError::Invalid)?;
        // Reject non-canonical point encodings: they decode but re-encode differently.
        if ed_key.to_bytes() != *ed_bytes {
            return Err(KeyError::Invalid);
        }
        if ed_key.is_weak() {
            return Err(KeyError::Weak);
        }
        let mldsa_bytes = &bytes[ED25519_PUBLIC_KEY_LEN..];
        let mldsa_enc = MlDsaEncodedVerifyingKey::<MlDsa65>::try_from(mldsa_bytes)
            .map_err(|_| KeyError::Length)?;
        let mldsa_key = MlDsaVerifyingKey::<MlDsa65>::decode(&mldsa_enc);
        if mldsa_key.encode().as_slice() != mldsa_bytes {
            return Err(KeyError::Invalid);
        }
        let mut owned = Box::new([0u8; PUBLIC_KEY_LEN]);
        owned.copy_from_slice(bytes);
        Ok(Self(Arc::from(owned)))
    }

    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.0
    }

    /// Hybrid verification of `message`: BOTH strict Ed25519 and ML-DSA-65
    /// (empty context, FIPS 204) must accept their respective signature slices.
    pub fn verify(&self, message: &[u8], signature: &Signature) -> bool {
        let sig = signature.as_bytes();
        let (Ok(ed_bytes), Ok(ed_sig_bytes)) = (
            <&[u8; ED25519_PUBLIC_KEY_LEN]>::try_from(&self.0[..ED25519_PUBLIC_KEY_LEN]),
            <&[u8; ED25519_SIGNATURE_LEN]>::try_from(&sig[..ED25519_SIGNATURE_LEN]),
        ) else {
            return false;
        };
        let ed_ok = Ed25519VerifyingKey::from_bytes(ed_bytes)
            .map(|key| {
                key.verify_strict(message, &Ed25519Signature::from_bytes(ed_sig_bytes))
                    .is_ok()
            })
            .unwrap_or(false);

        let mldsa_ok = (|| {
            let pk_enc =
                MlDsaEncodedVerifyingKey::<MlDsa65>::try_from(&self.0[ED25519_PUBLIC_KEY_LEN..])
                    .ok()?;
            let mldsa_key = MlDsaVerifyingKey::<MlDsa65>::decode(&pk_enc);
            let sig_enc =
                MlDsaEncodedSignature::<MlDsa65>::try_from(&sig[ED25519_SIGNATURE_LEN..]).ok()?;
            let mldsa_sig = MlDsaSignature::<MlDsa65>::decode(&sig_enc)?;
            Some(mldsa_key.verify_with_context(message, b"", &mldsa_sig))
        })()
        .unwrap_or(false);

        ed_ok && mldsa_ok
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", host_fingerprint(self))
    }
}

const OWNER_KEY_TAG: &[u8] = b"carrothole/owner-key/v2";

/// 32-byte SHA-256 commitment to a hybrid offline owner public key so env vars,
/// Terraform configuration, and SQLite remain compact 64-hex values.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
pub struct OwnerKeyCommitment([u8; 32]);

impl OwnerKeyCommitment {
    pub fn from_public_key(key: &PublicKey) -> Self {
        let mut msg = Vec::with_capacity(OWNER_KEY_TAG.len() + 2 + PUBLIC_KEY_LEN);
        push_bytes(&mut msg, OWNER_KEY_TAG);
        msg.extend_from_slice(key.as_bytes());
        Self(Sha256::digest(&msg).into())
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self, KeyError> {
        let bytes: [u8; 32] = bytes.try_into().map_err(|_| KeyError::Length)?;
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Constant-time check that `key` hashes to this commitment.
    pub fn matches(&self, key: &PublicKey) -> bool {
        let expected = Self::from_public_key(key);
        let mut diff = 0u8;
        for (a, b) in self.0.iter().zip(expected.0.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

impl fmt::Display for OwnerKeyCommitment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex(&self.0))
    }
}

impl fmt::Debug for OwnerKeyCommitment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OwnerKeyCommitment({})", hex(&self.0))
    }
}

/// Offline owner key + hybrid signature carried as unpadded base64url in CLI
/// bootstrap/enrollment responses (`public_key[1984] || signature[3373]`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OfflineOwnerProof {
    pub public_key: PublicKey,
    pub signature: Signature,
}

impl OfflineOwnerProof {
    pub const BYTE_LEN: usize = PUBLIC_KEY_LEN + SIGNATURE_LEN;
    /// Unpadded base64url length of `BYTE_LEN` (5357 bytes → 7143 chars).
    pub const ENCODED_LEN: usize = (Self::BYTE_LEN * 4).div_ceil(3);

    pub fn encode(&self) -> String {
        let mut raw = Vec::with_capacity(Self::BYTE_LEN);
        raw.extend_from_slice(self.public_key.as_bytes());
        raw.extend_from_slice(self.signature.as_bytes());
        URL_SAFE_NO_PAD.encode(raw)
    }

    pub fn decode(text: &str) -> Option<Self> {
        if text.len() != Self::ENCODED_LEN {
            return None;
        }
        let raw = URL_SAFE_NO_PAD.decode(text).ok()?;
        if raw.len() != Self::BYTE_LEN || URL_SAFE_NO_PAD.encode(&raw) != text {
            return None;
        }
        let public_key = PublicKey::from_slice(&raw[..PUBLIC_KEY_LEN]).ok()?;
        let signature = Signature::from_slice(&raw[PUBLIC_KEY_LEN..]).ok()?;
        Some(Self {
            public_key,
            signature,
        })
    }
}

/// A long-lived hybrid Ed25519 + ML-DSA-65 signing identity. Constructed only from
/// a key file or a fresh random seed; seeds are zeroized on drop and never printed.
pub struct HostIdentity {
    ed25519: Ed25519SigningKey,
    mldsa: MlDsaSigningKey<MlDsa65>,
    public: PublicKey,
}

impl HostIdentity {
    #[expect(
        clippy::expect_used,
        reason = "SEED_LEN is 64 bytes (32 Ed25519 + 32 ML-DSA-65)"
    )]
    pub fn from_seed(seed: &Zeroizing<[u8; SEED_LEN]>) -> Result<Self, KeyError> {
        let ed_seed: &[u8; 32] = seed[..32].try_into().expect("32 bytes");
        let mldsa_seed_bytes: &[u8; 32] = seed[32..].try_into().expect("32 bytes");
        let ed25519 = Ed25519SigningKey::from_bytes(ed_seed);
        let mldsa_seed = Zeroizing::new(ml_dsa::Seed::from(*mldsa_seed_bytes));
        let mldsa = MlDsaSigningKey::<MlDsa65>::from_seed(&mldsa_seed);
        let mut public_bytes = Vec::with_capacity(PUBLIC_KEY_LEN);
        public_bytes.extend_from_slice(ed25519.verifying_key().as_bytes());
        public_bytes.extend_from_slice(mldsa.expanded_key().verifying_key().encode().as_slice());
        let public = PublicKey::from_slice(&public_bytes)?;
        Ok(Self {
            ed25519,
            mldsa,
            public,
        })
    }

    pub fn generate(entropy: &mut dyn Entropy) -> Result<Self, EntropyUnavailable> {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        entropy.fill(seed.as_mut())?;
        Self::from_seed(&seed).map_err(|_| EntropyUnavailable)
    }

    pub fn public_key(&self) -> PublicKey {
        self.public.clone()
    }

    pub fn sign(&self, message: &[u8]) -> Signature {
        let mut out = Box::new([0u8; SIGNATURE_LEN]);
        let ed_sig = self.ed25519.sign(message);
        out[..ED25519_SIGNATURE_LEN].copy_from_slice(&ed_sig.to_bytes());
        #[expect(
            clippy::expect_used,
            reason = "empty context is guaranteed valid for ML-DSA-65 (FIPS 204)"
        )]
        let mldsa_sig = self
            .mldsa
            .expanded_key()
            .sign_deterministic(message, b"")
            .expect("empty context is valid for ML-DSA-65");
        out[ED25519_SIGNATURE_LEN..].copy_from_slice(mldsa_sig.encode().as_slice());
        Signature::from_boxed(out)
    }
}

impl fmt::Debug for HostIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostIdentity")
            .field("public_key", &self.public)
            .field("seed", &"<redacted>")
            .finish()
    }
}

const FINGERPRINT_TAG: &[u8] = b"carrothole/host-fingerprint/v2";

/// Raw 32-byte SHA-256 digest underlying [`host_fingerprint`].
pub fn host_fingerprint_digest(host: &PublicKey) -> [u8; 32] {
    let mut message = Vec::with_capacity(FINGERPRINT_TAG.len() + 2 + PUBLIC_KEY_LEN);
    push_bytes(&mut message, FINGERPRINT_TAG);
    message.extend_from_slice(host.as_bytes());
    Sha256::digest(&message).into()
}

/// Full-length host key fingerprint for first-use trust confirmation (C02 shows it
/// with the management origin): `sha256:` followed by 64 lowercase hex digits of
/// SHA-256 over a purpose tag and the hybrid key.
pub fn host_fingerprint(host: &PublicKey) -> String {
    format!("sha256:{}", hex(&host_fingerprint_digest(host)))
}

/// A 64-bit verification phrase, `xxxx-xxxx-xxxx-xxxx` in lowercase hex.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerificationPhrase(String);

impl VerificationPhrase {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for VerificationPhrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

const PHRASE_TAG: &[u8] = b"carrothole/verification-phrase/v2";

/// Derive the phrase a human compares between the requesting terminal and the
/// approval screen. Connector and host call this same pure function with the host
/// key from the pinned descriptor and the device key, so it binds both.
pub fn verification_phrase(host: &PublicKey, device: &PublicKey) -> VerificationPhrase {
    let mut message = Vec::with_capacity(PHRASE_TAG.len() + 2 + 2 * PUBLIC_KEY_LEN);
    push_bytes(&mut message, PHRASE_TAG);
    message.extend_from_slice(host.as_bytes());
    message.extend_from_slice(device.as_bytes());
    let digest = Sha256::digest(&message);
    let words: Vec<String> = digest[..8]
        .chunks(2)
        .map(|pair| format!("{:02x}{:02x}", pair[0], pair[1]))
        .collect();
    VerificationPhrase(words.join("-"))
}

/// Maximum device label length in bytes.
pub const MAX_LABEL: usize = 64;
/// A signed request is accepted from `issued_at - MAX_SKEW` until
/// `issued_at + REQUEST_LIFETIME` (exclusive).
pub const MAX_SKEW: u64 = 60;
pub const REQUEST_LIFETIME: u64 = 300;

const ENROLL_TAG: &[u8] = b"carrothole/enrollment-request/v2";
const STATUS_TAG: &[u8] = b"carrothole/enrollment-status/v2";

/// Device label: 1–64 bytes of printable ASCII without leading or trailing space.
pub fn valid_label(label: &str) -> bool {
    (1..=MAX_LABEL).contains(&label.len())
        && label.bytes().all(|b| (0x20..0x7f).contains(&b))
        && label.trim() == label
}

/// Exact bytes a device signs to request enrollment on one host.
pub fn enrollment_request_message(
    host: &PublicKey,
    device: &PublicKey,
    label: &str,
    issued_at: u64,
) -> Vec<u8> {
    let mut m = Vec::new();
    push_bytes(&mut m, ENROLL_TAG);
    m.extend_from_slice(host.as_bytes());
    m.extend_from_slice(device.as_bytes());
    push_bytes(&mut m, label.as_bytes());
    m.extend_from_slice(&issued_at.to_be_bytes());
    m
}

/// Exact bytes a device signs to read the status of its own enrollment.
pub fn status_request_message(
    host: &PublicKey,
    device: &PublicKey,
    enrollment: &EnrollmentId,
    issued_at: u64,
) -> Vec<u8> {
    let mut m = Vec::new();
    push_bytes(&mut m, STATUS_TAG);
    m.extend_from_slice(host.as_bytes());
    m.extend_from_slice(device.as_bytes());
    m.extend_from_slice(&enrollment.0);
    m.extend_from_slice(&issued_at.to_be_bytes());
    m
}

/// Random opaque 128-bit enrollment identifier, rendered `enr_` + 32 hex digits.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
pub struct EnrollmentId(pub(crate) [u8; 16]);

impl EnrollmentId {
    pub fn random(entropy: &mut dyn Entropy) -> Result<Self, EntropyUnavailable> {
        let mut id = [0; 16];
        entropy.fill(&mut id)?;
        Ok(Self(id))
    }

    pub fn parse(text: &str) -> Option<Self> {
        let digits = text.strip_prefix("enr_")?;
        decode_hex::<16>(digits).map(Self)
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Display for EnrollmentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "enr_{}", hex(&self.0))
    }
}

impl fmt::Debug for EnrollmentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestError {
    MalformedKey(KeyError),
    InvalidLabel,
    BadSignature,
    /// Outside the accepted issue window: replayed or from a skewed clock.
    Stale,
}

/// An enrollment request whose signature, label and freshness were checked.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedEnrollmentRequest {
    pub(crate) host: PublicKey,
    pub(crate) device: PublicKey,
    pub(crate) label: String,
}

impl VerifiedEnrollmentRequest {
    pub fn verify(
        host: &PublicKey,
        device_key: &[u8],
        label: &str,
        issued_at: u64,
        signature: &Signature,
        now: u64,
    ) -> Result<Self, RequestError> {
        let device = PublicKey::from_slice(device_key).map_err(RequestError::MalformedKey)?;
        if !valid_label(label) {
            return Err(RequestError::InvalidLabel);
        }
        fresh(issued_at, now)?;
        let message = enrollment_request_message(host, &device, label, issued_at);
        if !device.verify(&message, signature) {
            return Err(RequestError::BadSignature);
        }
        Ok(Self {
            host: host.clone(),
            device,
            label: label.to_owned(),
        })
    }

    pub fn device(&self) -> &PublicKey {
        &self.device
    }
}

/// A status query proven to come from the holder of `device`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedStatusQuery {
    pub(crate) host: PublicKey,
    pub(crate) device: PublicKey,
    pub(crate) enrollment: EnrollmentId,
}

impl VerifiedStatusQuery {
    pub fn verify(
        host: &PublicKey,
        device_key: &[u8],
        enrollment: EnrollmentId,
        issued_at: u64,
        signature: &Signature,
        now: u64,
    ) -> Result<Self, RequestError> {
        let device = PublicKey::from_slice(device_key).map_err(RequestError::MalformedKey)?;
        fresh(issued_at, now)?;
        let message = status_request_message(host, &device, &enrollment, issued_at);
        if !device.verify(&message, signature) {
            return Err(RequestError::BadSignature);
        }
        Ok(Self {
            host: host.clone(),
            device,
            enrollment,
        })
    }
}

fn fresh(issued_at: u64, now: u64) -> Result<(), RequestError> {
    if issued_at > now.saturating_add(MAX_SKEW) || now >= issued_at.saturating_add(REQUEST_LIFETIME)
    {
        return Err(RequestError::Stale);
    }
    Ok(())
}

#[expect(
    clippy::expect_used,
    reason = "protocol transcript fields are bounded well below u16::MAX"
)]
pub(crate) fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u16::try_from(bytes.len()).expect("bounded field");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(TABLE[(b >> 4) as usize] as char);
        out.push(TABLE[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn decode_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N * 2
        || !text
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return None;
    }
    let mut bytes = [0; N];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_identity(byte: u8) -> HostIdentity {
        HostIdentity::from_seed(&Zeroizing::new([byte; SEED_LEN])).unwrap()
    }

    #[test]
    fn hybrid_signature_requires_both_ed25519_and_mldsa65() {
        let id = test_identity(7);
        let pk = id.public_key();
        let message = b"carrothole hybrid signature test";
        let sig = id.sign(message);
        assert!(pk.verify(message, &sig));
        assert!(!pk.verify(b"different message", &sig));

        // Flip a byte in the Ed25519 slice; ML-DSA-65 remains valid.
        let mut bad_ed = *sig.as_bytes();
        bad_ed[0] ^= 0x01;
        assert!(!pk.verify(message, &Signature::from_bytes(bad_ed)));

        // Flip a byte in the ML-DSA-65 slice; Ed25519 remains valid.
        let mut bad_mldsa = *sig.as_bytes();
        bad_mldsa[ED25519_SIGNATURE_LEN] ^= 0x01;
        assert!(!pk.verify(message, &Signature::from_bytes(bad_mldsa)));
    }

    #[test]
    fn owner_key_commitment_and_offline_proof_roundtrip_and_reject_noncanonical() {
        let owner = test_identity(11);
        let other = test_identity(12);
        let commitment = OwnerKeyCommitment::from_public_key(&owner.public_key());
        assert!(commitment.matches(&owner.public_key()));
        assert!(!commitment.matches(&other.public_key()));
        assert_eq!(commitment.to_string().len(), 64);

        let proof = OfflineOwnerProof {
            public_key: owner.public_key(),
            signature: owner.sign(b"offline proof"),
        };
        let encoded = proof.encode();
        assert_eq!(encoded.len(), OfflineOwnerProof::ENCODED_LEN);
        assert_eq!(OfflineOwnerProof::decode(&encoded), Some(proof.clone()));

        // Mutate the last character's unused trailing bits to produce non-canonical base64url.
        let mut chars: Vec<char> = encoded.chars().collect();
        let last = chars.pop().unwrap();
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let idx = alphabet.iter().position(|&c| c as char == last).unwrap();
        chars.push(alphabet[idx ^ 1] as char);
        let non_canonical: String = chars.into_iter().collect();
        assert_ne!(non_canonical, encoded);
        assert!(OfflineOwnerProof::decode(&non_canonical).is_none());
    }
}
