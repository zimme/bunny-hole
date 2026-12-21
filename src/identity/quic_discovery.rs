//! A bounded host-signed bundle pairing QUIC endpoint discovery with its TLS certificate.
//!
//! Wire format (all lengths big-endian):
//! `descriptor_len:u16 cert_len:u16 descriptor cert signature[3373]`.
//! The outer signature covers a domain-separated, length-delimited representation of
//! both byte strings. The descriptor has its own signature and is verified separately.

use super::descriptor::{Descriptor, Transport};
use super::{HostIdentity, PublicKey, SIGNATURE_LEN, Signature};

pub(crate) const PATH: &str = "/.well-known/carrothole/quic";
pub(crate) const CONTENT_TYPE: &str = "application/vnd.carrothole.quic";
const TAG: &[u8] = b"carrothole/quic-discovery-bundle/v2";
pub(crate) const MAX_BUNDLE_BYTES: usize = 12288;

/// Sign a descriptor and its matching public TLS certificate as one discovery object.
pub(crate) fn sign(
    identity: &HostIdentity,
    descriptor: &[u8],
    cert: &[u8],
    origin: &str,
) -> Option<Vec<u8>> {
    if cert.is_empty() || cert.len() > u16::MAX as usize {
        return None;
    }
    let verified = Descriptor::verify(descriptor, origin, Some(&identity.public_key())).ok()?;
    if verified
        .endpoints
        .iter()
        .filter(|e| e.transport == Transport::Quic)
        .count()
        != 1
    {
        return None;
    }
    let total = 4usize
        .checked_add(descriptor.len())?
        .checked_add(cert.len())?
        .checked_add(SIGNATURE_LEN)?;
    if total > MAX_BUNDLE_BYTES || descriptor.len() > u16::MAX as usize {
        return None;
    }

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(descriptor.len() as u16).to_be_bytes());
    out.extend_from_slice(&(cert.len() as u16).to_be_bytes());
    out.extend_from_slice(descriptor);
    out.extend_from_slice(cert);
    let signed = signing_message(descriptor, cert);
    out.extend_from_slice(identity.sign(&signed).as_bytes());
    Some(out)
}

/// Verify the bundle's signature, host pin, origin, and enclosed signed descriptor.
pub(crate) fn verify(data: &[u8], origin: &str, pin: &PublicKey) -> Option<(Descriptor, Vec<u8>)> {
    if data.len() > MAX_BUNDLE_BYTES || data.len() < 4 + SIGNATURE_LEN {
        return None;
    }
    let descriptor_len = u16::from_be_bytes(data.get(..2)?.try_into().ok()?) as usize;
    let cert_len = u16::from_be_bytes(data.get(2..4)?.try_into().ok()?) as usize;
    if descriptor_len == 0 || cert_len == 0 {
        return None;
    }
    let payload_len = 4usize.checked_add(descriptor_len)?.checked_add(cert_len)?;
    let expected_len = payload_len.checked_add(SIGNATURE_LEN)?;
    if expected_len != data.len() {
        return None;
    }
    let descriptor = data.get(4..4 + descriptor_len)?;
    let cert = data.get(4 + descriptor_len..payload_len)?;
    let signature = Signature::from_slice(data.get(payload_len..)?).ok()?;
    let message = signing_message(descriptor, cert);
    if !pin.verify(&message, &signature) {
        return None;
    }
    let verified = Descriptor::verify(descriptor, origin, Some(pin)).ok()?;
    if verified
        .endpoints
        .iter()
        .filter(|e| e.transport == Transport::Quic)
        .count()
        != 1
    {
        return None;
    }
    Some((verified, cert.to_vec()))
}

fn signing_message(descriptor: &[u8], cert: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(TAG.len() + 8 + descriptor.len() + cert.len());
    message.extend_from_slice(&(TAG.len() as u16).to_be_bytes());
    message.extend_from_slice(TAG);
    message.extend_from_slice(&(descriptor.len() as u32).to_be_bytes());
    message.extend_from_slice(&(cert.len() as u32).to_be_bytes());
    message.extend_from_slice(descriptor);
    message.extend_from_slice(cert);
    message
}

#[cfg(test)]
mod tests {
    use super::super::descriptor::ConnectorEndpoint;
    use super::*;
    use zeroize::Zeroizing;

    const ORIGIN: &str = "https://example.com";
    const AUTHORITY: &str = "quic.example.com";

    fn make_identity(seed: u8) -> HostIdentity {
        HostIdentity::from_seed(&Zeroizing::new([seed; super::super::SEED_LEN])).unwrap()
    }

    fn make_descriptor(identity: &HostIdentity, with_quic: bool) -> Vec<u8> {
        let mut endpoints = Vec::new();
        if with_quic {
            endpoints.push(ConnectorEndpoint {
                transport: Transport::Quic,
                authority: AUTHORITY.into(),
            });
        }
        endpoints.push(ConnectorEndpoint {
            transport: Transport::Wss,
            authority: "connector.example.com".into(),
        });
        Descriptor::new(ORIGIN, identity.public_key(), endpoints)
            .unwrap()
            .sign(identity)
            .unwrap()
    }

    fn bundle() -> (HostIdentity, Vec<u8>, Vec<u8>) {
        let identity = make_identity(7);
        let descriptor = make_descriptor(&identity, true);
        let cert = vec![0x30, 0x03, 0x01, 0x02, 0x03];
        (identity, descriptor, cert)
    }

    #[test]
    fn signs_and_verifies_descriptor_and_certificate_together() {
        let (identity, descriptor, cert) = bundle();
        let bytes = sign(&identity, &descriptor, &cert, ORIGIN).unwrap();
        let (verified, actual_cert) = verify(&bytes, ORIGIN, &identity.public_key()).unwrap();
        assert_eq!(verified.host_key, identity.public_key());
        assert_eq!(actual_cert, cert);
    }

    #[test]
    fn forged_bundle_signature_is_rejected() {
        let (identity, descriptor, cert) = bundle();
        let mut bytes = sign(&identity, &descriptor, &cert, ORIGIN).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        assert!(verify(&bytes, ORIGIN, &identity.public_key()).is_none());
    }

    #[test]
    fn swapping_certificate_or_descriptor_is_rejected() {
        let (identity, descriptor, cert) = bundle();
        let bytes = sign(&identity, &descriptor, &cert, ORIGIN).unwrap();
        let mut swapped_cert = bytes.clone();
        let cert_start = 4 + descriptor.len();
        swapped_cert[cert_start] ^= 1;
        assert!(verify(&swapped_cert, ORIGIN, &identity.public_key()).is_none());

        let other = make_identity(8);
        let other_descriptor = make_descriptor(&other, true);
        let other_cert = vec![0x30, 0x03, 0x04, 0x01, 0x00];
        let mut swapped = sign(&identity, &descriptor, &cert, ORIGIN).unwrap();
        assert_eq!(other_descriptor.len(), descriptor.len());
        let desc_start = 4;
        swapped[desc_start..desc_start + descriptor.len()].copy_from_slice(&other_descriptor);
        assert!(verify(&swapped, ORIGIN, &identity.public_key()).is_none());
        let cert_start = 4 + descriptor.len();
        swapped[cert_start..cert_start + cert.len()].copy_from_slice(&other_cert);
        assert!(verify(&swapped, ORIGIN, &identity.public_key()).is_none());
    }

    #[test]
    fn rejects_oversize_bundle() {
        let (identity, descriptor, _) = bundle();
        let limit = MAX_BUNDLE_BYTES - 4 - SIGNATURE_LEN - descriptor.len();
        let full = sign(&identity, &descriptor, &vec![1; limit], ORIGIN).unwrap();
        assert_eq!(full.len(), MAX_BUNDLE_BYTES);
        assert!(verify(&full, ORIGIN, &identity.public_key()).is_some());
        assert!(sign(&identity, &descriptor, &[], ORIGIN).is_none());
        assert!(sign(&identity, &descriptor, &vec![0; MAX_BUNDLE_BYTES], ORIGIN).is_none());
        assert!(
            verify(
                &vec![0; MAX_BUNDLE_BYTES + 1],
                ORIGIN,
                &identity.public_key()
            )
            .is_none()
        );
    }

    #[test]
    fn rejects_wrong_pin_origin_missing_quic_and_trailing_data() {
        let (identity, descriptor, cert) = bundle();
        let bytes = sign(&identity, &descriptor, &cert, ORIGIN).unwrap();
        assert!(verify(&bytes, ORIGIN, &make_identity(8).public_key()).is_none());
        assert!(verify(&bytes, "https://elsewhere.example", &identity.public_key()).is_none());
        let no_quic = make_descriptor(&identity, false);
        assert!(sign(&identity, &no_quic, &cert, ORIGIN).is_none());
        for n in 0..bytes.len() {
            assert!(verify(&bytes[..n], ORIGIN, &identity.public_key()).is_none());
        }
        let mut trailing = bytes;
        trailing.push(0);
        assert!(verify(&trailing, ORIGIN, &identity.public_key()).is_none());
    }
}
