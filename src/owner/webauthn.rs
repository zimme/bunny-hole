//! WebAuthn relying-party verification for owner passkeys.
//!
//! Scope is deliberately narrow: ES256 and EdDSA credentials, required user
//! verification, attestation conveyance `none` (the attestation statement is not
//! trusted; a credential is trusted because an earlier owner proof authorized its
//! ceremony), and the WebAuthn Level 3 limited verification of `clientDataJSON`:
//! the serialized prefix must name the exact type, challenge and origin, with no
//! cross-origin or top-origin context.

use std::fmt;

use p256::ecdsa::signature::Verifier;
use sha2::{Digest, Sha256};

use super::OwnerError;
use super::cbor::{self, Value};
use super::proof::CeremonyId;
use crate::identity::PublicKey;

pub const COSE_ES256: i64 = -7;
pub const COSE_EDDSA: i64 = -8;

pub(crate) const MAX_CREDENTIAL_ID: usize = 1023;
pub(crate) const MIN_CREDENTIAL_ID: usize = 16;
const MAX_CLIENT_DATA: usize = 4096;
const MAX_AUTHENTICATOR_DATA: usize = 4096;
const MAX_ATTESTATION_OBJECT: usize = 16 * 1024;
const MAX_SIGNATURE: usize = 128;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;
const FLAG_ED: u8 = 0x80;

/// The management origin and RP ID. Both are exact: no subdomain, scheme or port
/// variation is accepted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelyingParty {
    id: String,
    origin: String,
}

impl RelyingParty {
    /// `id` is the management host (`bunny-hole.example.com`); `origin` is
    /// `https://` + `id`, optionally with an explicit nonzero port.
    pub fn new(id: &str, origin: &str) -> Result<Self, OwnerError> {
        let valid_id = (3..=253).contains(&id.len())
            && id.contains('.')
            && id.split('.').all(|l| {
                (1..=63).contains(&l.len())
                    && !l.starts_with('-')
                    && !l.ends_with('-')
                    && l.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            });
        let port_ok = match origin
            .strip_prefix("https://")
            .and_then(|rest| rest.strip_prefix(id))
        {
            Some("") => true,
            Some(port) => port.strip_prefix(':').is_some_and(|p| {
                !p.is_empty()
                    && !p.starts_with('0')
                    && p.bytes().all(|b| b.is_ascii_digit())
                    && p.parse::<u16>().is_ok()
            }),
            None => false,
        };
        if !valid_id || !port_ok {
            return Err(OwnerError::InvalidRelyingParty);
        }
        Ok(Self {
            id: id.to_owned(),
            origin: origin.to_owned(),
        })
    }

    pub fn for_management_host(host: &str) -> Result<Self, OwnerError> {
        Self::new(host, &format!("https://{host}"))
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }
}

/// A `navigator.credentials.get` result, already decoded from base64url by A07.
#[derive(Clone, Eq, PartialEq)]
pub struct Assertion {
    pub credential_id: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub user_handle: Option<Vec<u8>>,
}

impl fmt::Debug for Assertion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Assertion")
            .field("credential_id_len", &self.credential_id.len())
            .field("client_data_len", &self.client_data_json.len())
            .field("authenticator_data_len", &self.authenticator_data.len())
            .field("signature", &"<redacted>")
            .finish()
    }
}

/// A `navigator.credentials.create` result, already decoded from base64url by A07.
#[derive(Clone, Eq, PartialEq)]
pub struct Attestation {
    pub credential_id: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub attestation_object: Vec<u8>,
}

impl fmt::Debug for Attestation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Attestation")
            .field("credential_id_len", &self.credential_id.len())
            .field("client_data_len", &self.client_data_json.len())
            .field("attestation_object_len", &self.attestation_object.len())
            .finish()
    }
}

/// `PublicKeyCredentialCreationOptions` content for A07 to serialize. User
/// verification and resident keys are required; attestation is `none`.
#[derive(Clone, Eq, PartialEq)]
pub struct CreationOptions {
    pub ceremony: CeremonyId,
    pub challenge: [u8; 32],
    pub rp_id: String,
    pub rp_name: &'static str,
    pub user_id: [u8; 16],
    pub user_name: &'static str,
    /// COSE algorithms in preference order.
    pub algorithms: [i64; 2],
    pub exclude_credentials: Vec<Vec<u8>>,
    pub timeout_ms: u64,
    pub expires_at: u64,
}

impl fmt::Debug for CreationOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreationOptions")
            .field("ceremony", &self.ceremony)
            .field("challenge", &"<redacted>")
            .field("rp_id", &self.rp_id)
            .field("exclude", &self.exclude_credentials.len())
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// `PublicKeyCredentialRequestOptions` content for A07 to serialize. User
/// verification is required.
#[derive(Clone, Eq, PartialEq)]
pub struct RequestOptions {
    pub ceremony: CeremonyId,
    pub challenge: [u8; 32],
    pub rp_id: String,
    pub allow_credentials: Vec<Vec<u8>>,
    pub timeout_ms: u64,
    pub expires_at: u64,
}

impl fmt::Debug for RequestOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestOptions")
            .field("ceremony", &self.ceremony)
            .field("challenge", &"<redacted>")
            .field("rp_id", &self.rp_id)
            .field("allow", &self.allow_credentials.len())
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// A validated credential public key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CredentialKey {
    pub(crate) algorithm: i64,
    /// SEC1 uncompressed point (65 bytes) for ES256, raw key (32 bytes) for EdDSA.
    pub(crate) key: Vec<u8>,
}

impl CredentialKey {
    pub(crate) fn from_stored(algorithm: i64, key: Vec<u8>) -> Result<Self, OwnerError> {
        let valid = match algorithm {
            COSE_ES256 => {
                p256::ecdsa::VerifyingKey::from_sec1_bytes(&key).is_ok() && key.len() == 65
            }
            COSE_EDDSA => PublicKey::from_slice(&key).is_ok(),
            _ => false,
        };
        if !valid {
            return Err(OwnerError::UnsupportedAlgorithm);
        }
        Ok(Self { algorithm, key })
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        match self.algorithm {
            COSE_ES256 => {
                let Ok(key) = p256::ecdsa::VerifyingKey::from_sec1_bytes(&self.key) else {
                    return false;
                };
                let Ok(signature) = p256::ecdsa::Signature::from_der(signature) else {
                    return false;
                };
                key.verify(message, &signature).is_ok()
            }
            COSE_EDDSA => {
                let (Ok(key), Ok(signature)) = (
                    PublicKey::from_slice(&self.key),
                    <&[u8; 64]>::try_from(signature),
                ) else {
                    return false;
                };
                key.verify(message, signature)
            }
            _ => false,
        }
    }
}

/// A newly registered credential.
#[derive(Debug)]
pub(crate) struct NewCredential {
    pub(crate) id: Vec<u8>,
    pub(crate) key: CredentialKey,
    pub(crate) sign_count: u32,
}

struct AuthenticatorData {
    sign_count: u32,
    attested: Option<(Vec<u8>, CredentialKey)>,
}

pub(crate) fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, b)| acc | u32::from(*b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(ALPHABET[(n >> (18 - 6 * i) & 0x3f) as usize] as char);
        }
    }
    out
}

/// Limited verification of the serialized client data (WebAuthn Level 3 §5.8.1.2).
pub(crate) fn check_client_data(
    json: &[u8],
    kind: &str,
    challenge: &[u8; 32],
    rp: &RelyingParty,
) -> Result<(), OwnerError> {
    if json.len() > MAX_CLIENT_DATA {
        return Err(OwnerError::Malformed);
    }
    let json = std::str::from_utf8(json).map_err(|_| OwnerError::Malformed)?;
    let prefix = format!(
        r#"{{"type":"{kind}","challenge":"{}","origin":""#,
        base64url(challenge)
    );
    let rest = json
        .strip_prefix(prefix.as_str())
        .ok_or(OwnerError::WrongChallenge)?;
    let end = rest.find('"').ok_or(OwnerError::Malformed)?;
    let origin = &rest[..end];
    if origin != rp.origin {
        return Err(OwnerError::WrongOrigin);
    }
    let rest = &rest[end + 1..];
    let rest = rest.strip_prefix(r#","crossOrigin":false"#).unwrap_or(rest);
    if rest.starts_with(r#","crossOrigin""#) {
        return Err(OwnerError::CrossOrigin);
    }
    if rest.contains(r#""topOrigin""#) {
        return Err(OwnerError::CrossOrigin);
    }
    if !(rest == "}" || (rest.starts_with(',') && rest.ends_with('}'))) {
        return Err(OwnerError::Malformed);
    }
    Ok(())
}

fn parse_authenticator_data(
    data: &[u8],
    rp: &RelyingParty,
    registration: bool,
) -> Result<AuthenticatorData, OwnerError> {
    if data.len() < 37 || data.len() > MAX_AUTHENTICATOR_DATA {
        return Err(OwnerError::Malformed);
    }
    if data[..32] != Sha256::digest(rp.id.as_bytes())[..] {
        return Err(OwnerError::WrongRpId);
    }
    let flags = data[32];
    if flags & FLAG_UP == 0 {
        return Err(OwnerError::UserPresence);
    }
    if flags & FLAG_UV == 0 {
        return Err(OwnerError::UserVerification);
    }
    let sign_count = u32::from_be_bytes([data[33], data[34], data[35], data[36]]);
    let mut rest = &data[37..];
    let attested = match (flags & FLAG_AT != 0, registration) {
        (true, true) => {
            // AAGUID (16) then a two-byte credential ID length.
            let header = rest.get(..18).ok_or(OwnerError::Malformed)?;
            let len = usize::from(u16::from_be_bytes([header[16], header[17]]));
            if !(MIN_CREDENTIAL_ID..=MAX_CREDENTIAL_ID).contains(&len) {
                return Err(OwnerError::Malformed);
            }
            let id = rest
                .get(18..18 + len)
                .ok_or(OwnerError::Malformed)?
                .to_vec();
            rest = &rest[18 + len..];
            let (cose, used) = cbor::decode(rest).map_err(|_| OwnerError::Malformed)?;
            let key = cose_key(&cose)?;
            rest = &rest[used..];
            Some((id, key))
        }
        (false, false) => None,
        _ => return Err(OwnerError::Malformed),
    };
    if flags & FLAG_ED != 0 {
        let (extensions, used) = cbor::decode(rest).map_err(|_| OwnerError::Malformed)?;
        if !matches!(extensions, Value::Map(_)) {
            return Err(OwnerError::Malformed);
        }
        rest = &rest[used..];
    }
    if !rest.is_empty() {
        return Err(OwnerError::Malformed);
    }
    Ok(AuthenticatorData {
        sign_count,
        attested,
    })
}

fn cose_key(value: &Value<'_>) -> Result<CredentialKey, OwnerError> {
    let int = |k| value.int_key(k).and_then(Value::as_int);
    let bytes32 = |k| match value.int_key(k) {
        Some(Value::Bytes(b)) if b.len() == 32 => Ok(*b),
        _ => Err(OwnerError::Malformed),
    };
    match (int(1), int(3), int(-1)) {
        // EC2, ES256, P-256
        (Some(2), Some(COSE_ES256), Some(1)) => {
            let mut sec1 = Vec::with_capacity(65);
            sec1.push(0x04);
            sec1.extend_from_slice(bytes32(-2)?);
            sec1.extend_from_slice(bytes32(-3)?);
            CredentialKey::from_stored(COSE_ES256, sec1)
        }
        // OKP, EdDSA, Ed25519
        (Some(1), Some(COSE_EDDSA), Some(6)) => {
            CredentialKey::from_stored(COSE_EDDSA, bytes32(-2)?.to_vec())
        }
        _ => Err(OwnerError::UnsupportedAlgorithm),
    }
}

/// Verify a registration response for `challenge`. Returns the credential found in
/// the authenticator data, which must equal the reported raw credential ID.
pub(crate) fn verify_registration(
    attestation: &Attestation,
    challenge: &[u8; 32],
    rp: &RelyingParty,
) -> Result<NewCredential, OwnerError> {
    if attestation.attestation_object.len() > MAX_ATTESTATION_OBJECT
        || attestation.credential_id.len() > MAX_CREDENTIAL_ID
    {
        return Err(OwnerError::Malformed);
    }
    check_client_data(
        &attestation.client_data_json,
        "webauthn.create",
        challenge,
        rp,
    )?;
    let (object, used) =
        cbor::decode(&attestation.attestation_object).map_err(|_| OwnerError::Malformed)?;
    let Value::Map(entries) = &object else {
        return Err(OwnerError::Malformed);
    };
    if used != attestation.attestation_object.len() || entries.len() != 3 {
        return Err(OwnerError::Malformed);
    }
    let fmt_ok =
        matches!(object.text_key("fmt"), Some(Value::Text(f)) if (1..=32).contains(&f.len()));
    let statement_ok = matches!(object.text_key("attStmt"), Some(Value::Map(_)));
    let Some(Value::Bytes(auth_data)) = object.text_key("authData") else {
        return Err(OwnerError::Malformed);
    };
    if !fmt_ok || !statement_ok {
        return Err(OwnerError::Malformed);
    }
    let parsed = parse_authenticator_data(auth_data, rp, true)?;
    let (id, key) = parsed.attested.ok_or(OwnerError::Malformed)?;
    if id != attestation.credential_id {
        return Err(OwnerError::Malformed);
    }
    Ok(NewCredential {
        id,
        key,
        sign_count: parsed.sign_count,
    })
}

/// Verify an assertion for `challenge` under `key`; returns its signature counter.
pub(crate) fn verify_assertion(
    assertion: &Assertion,
    challenge: &[u8; 32],
    rp: &RelyingParty,
    key: &CredentialKey,
) -> Result<u32, OwnerError> {
    if assertion.signature.len() > MAX_SIGNATURE {
        return Err(OwnerError::Malformed);
    }
    check_client_data(&assertion.client_data_json, "webauthn.get", challenge, rp)?;
    let parsed = parse_authenticator_data(&assertion.authenticator_data, rp, false)?;
    let mut signed = assertion.authenticator_data.clone();
    signed.extend_from_slice(&Sha256::digest(&assertion.client_data_json));
    if !key.verify(&signed, &assertion.signature) {
        return Err(OwnerError::BadSignature);
    }
    Ok(parsed.sign_count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_matches_rfc4648_vectors_without_padding() {
        for (input, output) in [
            ("", ""),
            ("f", "Zg"),
            ("fo", "Zm8"),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg"),
            ("fooba", "Zm9vYmE"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64url(input.as_bytes()), output);
        }
        assert_eq!(base64url(&[0xfb, 0xff]), "-_8");
    }

    #[test]
    fn relying_party_requires_exact_https_origin_for_the_id() {
        let host = "bunny-hole.example.com";
        assert!(RelyingParty::for_management_host(host).is_ok());
        assert!(RelyingParty::new(host, "https://bunny-hole.example.com:8443").is_ok());
        for origin in [
            "http://bunny-hole.example.com",
            "https://bunny-hole.example.com/",
            "https://bunny-hole.example.com:0",
            "https://bunny-hole.example.com:08443",
            "https://bunny-hole.example.com:65536",
            "https://evil.bunny-hole.example.com",
            "https://bunny-hole.example.com.evil.test",
        ] {
            assert_eq!(
                RelyingParty::new(host, origin),
                Err(OwnerError::InvalidRelyingParty),
                "{origin}"
            );
        }
        assert!(RelyingParty::for_management_host("Bunny-Hole.example.com").is_err());
    }
}
