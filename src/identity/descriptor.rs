//! Signed public discovery descriptor served at `/.well-known/carrothole`.
//!
//! The host serves exactly the bytes returned by [`Descriptor::sign`] with content
//! type [`CONTENT_TYPE`]. Socket and TLS serving belong to A07; this module only
//! produces and checks the bounded signed body. Fetching, first-use trust and key
//! pinning belong to the client (C02).
//!
//! Canonical encoding (all integers big-endian, `str` is a `u16` length followed by
//! that many ASCII bytes):
//!
//! ```text
//! descriptor = payload signature[3373]
//! payload    = str("carrothole/descriptor/v2") u16(protocol_version)
//!              str(management_origin) host_key[1984]
//!              u8(endpoint_count) endpoint*
//! endpoint   = u8(transport: 1 = QUIC, 2 = WSS) str(authority)
//! signature  = Ed25519+ML-DSA-65(host_key, payload)
//! ```
//!
//! Origins and authorities must already be in the lowercase, default-port-free form
//! produced by [`crate::discovery`]. The decoder rejects trailing bytes, unknown
//! versions or transports, duplicate endpoints and non-canonical text, so each value
//! has exactly one encoding.
//!
//! Freshness: a descriptor carries no issue time, serial or expiry. A captured
//! descriptor stays valid for its host key indefinitely, so an attacker who can
//! serve the origin may replay an older endpoint list. C02 pins the key and origin
//! at first use; before endpoints change in production, A07 and C02 must add an
//! issued-at time or monotonic serial and decide how clients reject rollback.

use crate::discovery::Discovery;

use super::{HostIdentity, PUBLIC_KEY_LEN, PublicKey, SIGNATURE_LEN, Signature, push_bytes};

pub const PROTOCOL_VERSION: u16 = 2;
pub const MAX_DESCRIPTOR_BYTES: usize = 8192;
pub const MAX_ENDPOINTS: usize = 8;
pub const CONTENT_TYPE: &str = "application/vnd.carrothole.descriptor";
const TAG: &str = "carrothole/descriptor/v2";
const WELL_KNOWN: &str = "/.well-known/carrothole";

/// The shared [`crate::transport::Transport`]; its [`Transport::code`] is the
/// endpoint byte.
pub use crate::transport::Transport;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConnectorEndpoint {
    pub transport: Transport,
    /// `host` or `host:port`, lowercase, no scheme or path.
    pub authority: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Descriptor {
    pub protocol_version: u16,
    pub management_origin: String,
    pub host_key: PublicKey,
    pub endpoints: Vec<ConnectorEndpoint>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DescriptorError {
    TooLarge,
    Malformed,
    UnsupportedVersion,
    InvalidOrigin,
    InvalidEndpoint,
    BadSignature,
    /// Signed for a different management origin than the one fetched.
    OriginMismatch,
    /// Signed by a different host key than the pinned one.
    KeyMismatch,
    /// The signing identity does not own the descriptor's host key.
    WrongSigner,
}

impl Descriptor {
    pub fn new(
        management_origin: &str,
        host_key: PublicKey,
        endpoints: Vec<ConnectorEndpoint>,
    ) -> Result<Self, DescriptorError> {
        if !is_canonical_origin(management_origin) {
            return Err(DescriptorError::InvalidOrigin);
        }
        if endpoints.is_empty() || endpoints.len() > MAX_ENDPOINTS {
            return Err(DescriptorError::InvalidEndpoint);
        }
        for (i, endpoint) in endpoints.iter().enumerate() {
            if !is_canonical_origin(&format!("https://{}", endpoint.authority))
                || endpoints[..i].contains(endpoint)
            {
                return Err(DescriptorError::InvalidEndpoint);
            }
        }
        Ok(Self {
            protocol_version: PROTOCOL_VERSION,
            management_origin: management_origin.to_owned(),
            host_key,
            endpoints,
        })
    }

    fn payload(&self) -> Vec<u8> {
        let mut out = Vec::new();
        push_bytes(&mut out, TAG.as_bytes());
        out.extend_from_slice(&self.protocol_version.to_be_bytes());
        push_bytes(&mut out, self.management_origin.as_bytes());
        out.extend_from_slice(self.host_key.as_bytes());
        out.push(self.endpoints.len() as u8);
        for endpoint in &self.endpoints {
            out.push(endpoint.transport.code());
            push_bytes(&mut out, endpoint.authority.as_bytes());
        }
        out
    }

    /// Produce the exact bounded body the host serves.
    pub fn sign(&self, identity: &HostIdentity) -> Result<Vec<u8>, DescriptorError> {
        if identity.public_key() != self.host_key {
            return Err(DescriptorError::WrongSigner);
        }
        let mut out = self.payload();
        let signature = identity.sign(&out);
        out.extend_from_slice(signature.as_bytes());
        if out.len() > MAX_DESCRIPTOR_BYTES {
            return Err(DescriptorError::TooLarge);
        }
        Ok(out)
    }

    /// Decode and verify a fetched body. `fetched_origin` is the canonical origin the
    /// client actually requested; `pinned` is the host key from an earlier pairing.
    pub fn verify(
        bytes: &[u8],
        fetched_origin: &str,
        pinned: Option<&PublicKey>,
    ) -> Result<Self, DescriptorError> {
        if bytes.len() > MAX_DESCRIPTOR_BYTES {
            return Err(DescriptorError::TooLarge);
        }
        if bytes.len() < SIGNATURE_LEN {
            return Err(DescriptorError::Malformed);
        }
        let (payload, signature) = bytes.split_at(bytes.len() - SIGNATURE_LEN);
        let descriptor = decode(payload)?;
        let signature = Signature::from_slice(signature).map_err(|_| DescriptorError::Malformed)?;
        if !descriptor.host_key.verify(payload, &signature) {
            return Err(DescriptorError::BadSignature);
        }
        if descriptor.management_origin != fetched_origin {
            return Err(DescriptorError::OriginMismatch);
        }
        if pinned.is_some_and(|key| *key != descriptor.host_key) {
            return Err(DescriptorError::KeyMismatch);
        }
        Ok(descriptor)
    }
}

fn decode(payload: &[u8]) -> Result<Descriptor, DescriptorError> {
    let mut r = Reader(payload);
    if r.text()? != TAG {
        return Err(DescriptorError::Malformed);
    }
    let version = u16::from_be_bytes(r.take_array::<2>()?);
    if version != PROTOCOL_VERSION {
        return Err(DescriptorError::UnsupportedVersion);
    }
    let origin = r.text()?;
    let host_key =
        PublicKey::from_slice(r.take(PUBLIC_KEY_LEN)?).map_err(|_| DescriptorError::Malformed)?;
    let count = r.take(1)?[0] as usize;
    let mut endpoints = Vec::with_capacity(count.min(MAX_ENDPOINTS));
    for _ in 0..count {
        let transport =
            Transport::from_code(r.take(1)?[0]).ok_or(DescriptorError::InvalidEndpoint)?;
        endpoints.push(ConnectorEndpoint {
            transport,
            authority: r.text()?.to_owned(),
        });
    }
    if !r.0.is_empty() {
        return Err(DescriptorError::Malformed);
    }
    Descriptor::new(origin, host_key, endpoints)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], DescriptorError> {
        if self.0.len() < n {
            return Err(DescriptorError::Malformed);
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    fn take_array<const N: usize>(&mut self) -> Result<[u8; N], DescriptorError> {
        let slice = self.take(N)?;
        slice.try_into().map_err(|_| DescriptorError::Malformed)
    }

    fn text(&mut self) -> Result<&'a str, DescriptorError> {
        let len = u16::from_be_bytes(self.take_array::<2>()?);
        let bytes = self.take(len as usize)?;
        if !bytes.is_ascii() {
            return Err(DescriptorError::Malformed);
        }
        std::str::from_utf8(bytes).map_err(|_| DescriptorError::Malformed)
    }
}

/// True when `origin` is an HTTPS origin already in the normalized discovery form.
pub fn is_canonical_origin(origin: &str) -> bool {
    Discovery::pinned(origin).is_ok_and(|d| {
        d.primary_url()
            .strip_suffix(WELL_KNOWN)
            .is_some_and(|normalized| normalized == origin)
    })
}
