//! Host signing identity, device public keys, verification phrases and signed
//! enrollment messages.
//!
//! Every signed message starts with a distinct purpose tag and is length delimited,
//! so a signature for one purpose can never verify as another. Secret material is
//! never printed: `Debug` of a signing identity redacts its seed.

pub mod descriptor;
mod keyfile;
pub(crate) mod quic_discovery;
pub(crate) use keyfile::effective_uid;

pub use keyfile::{IdentityError, KEY_FILE, load_or_create};

use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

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

/// A validated Ed25519 public key: canonical encoding, not of small order.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
pub struct PublicKey([u8; 32]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyError {
    Length,
    Invalid,
    Weak,
}

impl PublicKey {
    pub fn from_slice(bytes: &[u8]) -> Result<Self, KeyError> {
        let bytes: [u8; 32] = bytes.try_into().map_err(|_| KeyError::Length)?;
        let key = VerifyingKey::from_bytes(&bytes).map_err(|_| KeyError::Invalid)?;
        // Reject non-canonical point encodings: they decode but re-encode differently.
        if key.to_bytes() != bytes {
            return Err(KeyError::Invalid);
        }
        if key.is_weak() {
            return Err(KeyError::Weak);
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Strict Ed25519 verification of `message` under this key.
    pub fn verify(&self, message: &[u8], signature: &[u8; 64]) -> bool {
        let Ok(key) = VerifyingKey::from_bytes(&self.0) else {
            return false;
        };
        key.verify_strict(message, &Signature::from_bytes(signature))
            .is_ok()
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", hex(&self.0))
    }
}

/// The host's long-lived signing identity. Constructed only from a key file or a
/// fresh random seed; the seed is zeroized on drop and never printed.
pub struct HostIdentity {
    key: SigningKey,
    public: PublicKey,
}

impl HostIdentity {
    pub(crate) fn from_seed(seed: &Zeroizing<[u8; 32]>) -> Result<Self, KeyError> {
        let key = SigningKey::from_bytes(seed);
        let public = PublicKey::from_slice(key.verifying_key().as_bytes())?;
        Ok(Self { key, public })
    }

    pub fn public_key(&self) -> PublicKey {
        self.public
    }

    pub(crate) fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.key.sign(message).to_bytes()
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

const FINGERPRINT_TAG: &[u8] = b"bunny-hole/host-fingerprint/v1";

/// Full-length host key fingerprint for first-use trust confirmation (C02 shows it
/// with the management origin): `sha256:` followed by 64 lowercase hex digits of
/// SHA-256 over a purpose tag and the key.
pub fn host_fingerprint(host: &PublicKey) -> String {
    let mut message = Vec::with_capacity(FINGERPRINT_TAG.len() + 34);
    push_bytes(&mut message, FINGERPRINT_TAG);
    message.extend_from_slice(host.as_bytes());
    format!("sha256:{}", hex(&Sha256::digest(&message)))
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

const PHRASE_TAG: &[u8] = b"bunny-hole/verification-phrase/v1";

/// Derive the phrase a human compares between the requesting terminal and the
/// approval screen. Connector and host call this same pure function with the host
/// key from the pinned descriptor and the device key, so it binds both.
pub fn verification_phrase(host: &PublicKey, device: &PublicKey) -> VerificationPhrase {
    let mut message = Vec::with_capacity(PHRASE_TAG.len() + 66);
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

const ENROLL_TAG: &[u8] = b"bunny-hole/enrollment-request/v1";
const STATUS_TAG: &[u8] = b"bunny-hole/enrollment-status/v1";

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
        if digits.len() != 32 {
            return None;
        }
        let mut id = [0; 16];
        for (i, out) in id.iter_mut().enumerate() {
            let pair = digits.get(2 * i..2 * i + 2)?;
            if !pair
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return None;
            }
            *out = u8::from_str_radix(pair, 16).ok()?;
        }
        Some(Self(id))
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
        signature: &[u8; 64],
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
            host: *host,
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
        signature: &[u8; 64],
        now: u64,
    ) -> Result<Self, RequestError> {
        let device = PublicKey::from_slice(device_key).map_err(RequestError::MalformedKey)?;
        fresh(issued_at, now)?;
        let message = status_request_message(host, &device, &enrollment, issued_at);
        if !device.verify(&message, signature) {
            return Err(RequestError::BadSignature);
        }
        Ok(Self {
            host: *host,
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

pub(crate) fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u16::try_from(bytes.len()).expect("bounded field");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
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
