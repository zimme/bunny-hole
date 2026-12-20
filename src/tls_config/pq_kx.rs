//! Hybrid post-quantum TLS 1.3 key exchange: `X25519MLKEM768` (IETF
//! draft-ietf-tls-ecdhe-mlkem, FIPS 203 ML-KEM-768 + classical X25519).
//!
//! Layout matches the RFC/draft specification and `rustls::crypto::aws_lc_rs`:
//! - Client share:  `ML-KEM-768 ek (1184 B) || X25519 pub (32 B)` = 1216 B
//! - Server share:  `ML-KEM-768 ct (1088 B) || X25519 pub (32 B)` = 1120 B
//! - Shared secret: `ML-KEM-768 ss (32 B)   || X25519 ss (32 B)`  =   64 B

use ml_kem::{
    Decapsulate, DecapsulationKey, EncapsulationKey, MlKem768,
    array::Array,
    kem::{Ciphertext, Key, KeyExport},
};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use zeroize::Zeroizing;

const MLKEM768_EK_LEN: usize = 1184;
const MLKEM768_CT_LEN: usize = 1088;
const X25519_SHARE_LEN: usize = 32;
const MLKEM768_SEED_LEN: usize = 64;
const MLKEM768_ENCAP_RAND_LEN: usize = 32;

const CLIENT_SHARE_LEN: usize = MLKEM768_EK_LEN + X25519_SHARE_LEN;
const SERVER_SHARE_LEN: usize = MLKEM768_CT_LEN + X25519_SHARE_LEN;

fn invalid_key_share() -> Error {
    Error::from(PeerMisbehaved::InvalidKeyShare)
}

fn entropy_error() -> Error {
    Error::General("CSPRNG failure during post-quantum key exchange".into())
}

/// Pure-Rust FIPS 203 ML-KEM-768 key exchange component.
#[derive(Debug)]
struct MlKem768Kx;

struct ActiveMlKem768 {
    dk: DecapsulationKey<MlKem768>,
    pub_key: Vec<u8>,
}

impl SupportedKxGroup for MlKem768Kx {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut seed = Zeroizing::new([0u8; MLKEM768_SEED_LEN]);
        getrandom::fill(seed.as_mut()).map_err(|_| entropy_error())?;
        let dk = DecapsulationKey::<MlKem768>::from_seed(Array::from(*seed));
        let pub_key = dk.encapsulation_key().to_bytes().to_vec();
        debug_assert_eq!(pub_key.len(), MLKEM768_EK_LEN);
        Ok(Box::new(ActiveMlKem768 { dk, pub_key }))
    }

    fn start_and_complete(&self, peer_pub_key: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if peer_pub_key.len() != MLKEM768_EK_LEN {
            return Err(invalid_key_share());
        }
        let ek_bytes: &Key<EncapsulationKey<MlKem768>> =
            peer_pub_key.try_into().map_err(|_| invalid_key_share())?;
        let ek = EncapsulationKey::<MlKem768>::new(ek_bytes).map_err(|_| invalid_key_share())?;
        let mut randomness = Zeroizing::new([0u8; MLKEM768_ENCAP_RAND_LEN]);
        getrandom::fill(randomness.as_mut()).map_err(|_| entropy_error())?;
        let (ct, ss) = ek.encapsulate_deterministic(&Array::from(*randomness));
        debug_assert_eq!(ct.len(), MLKEM768_CT_LEN);
        Ok(CompletedKeyExchange {
            group: NamedGroup::MLKEM768,
            pub_key: ct.to_vec(),
            secret: SharedSecret::from(ss.as_slice()),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

impl ActiveKeyExchange for ActiveMlKem768 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        if peer_pub_key.len() != MLKEM768_CT_LEN {
            return Err(invalid_key_share());
        }
        let ct: &Ciphertext<MlKem768> = peer_pub_key.try_into().map_err(|_| invalid_key_share())?;
        let ss = self.dk.decapsulate(ct);
        Ok(SharedSecret::from(ss.as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::MLKEM768
    }
}

/// Hybrid `X25519MLKEM768` (`0x11ec`) combining ML-KEM-768 and X25519.
///
/// Offers the classical X25519 share via `hybrid_component` so TLS 1.3 peers
/// without PQ support negotiate X25519 seamlessly without an extra round trip.
#[derive(Debug)]
pub(super) struct X25519MlKem768Kx;

pub(super) static X25519_MLKEM768: X25519MlKem768Kx = X25519MlKem768Kx;

#[allow(deprecated)]
fn x25519() -> &'static dyn SupportedKxGroup {
    rustls::crypto::ring::kx_group::X25519
}

struct ActiveX25519MlKem768 {
    classical: Box<dyn ActiveKeyExchange>,
    post_quantum: Box<dyn ActiveKeyExchange>,
    combined_pub_key: Vec<u8>,
}

impl SupportedKxGroup for X25519MlKem768Kx {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = x25519().start()?;
        let post_quantum = MlKem768Kx.start()?;
        let mut combined_pub_key = Vec::with_capacity(CLIENT_SHARE_LEN);
        combined_pub_key.extend_from_slice(post_quantum.pub_key());
        combined_pub_key.extend_from_slice(classical.pub_key());
        Ok(Box::new(ActiveX25519MlKem768 {
            classical,
            post_quantum,
            combined_pub_key,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != CLIENT_SHARE_LEN {
            return Err(invalid_key_share());
        }
        let (pq_share, classical_share) = client_share.split_at(MLKEM768_EK_LEN);
        let classical = x25519().start_and_complete(classical_share)?;
        let pq = MlKem768Kx.start_and_complete(pq_share)?;
        let mut pub_key = Vec::with_capacity(SERVER_SHARE_LEN);
        pub_key.extend_from_slice(&pq.pub_key);
        pub_key.extend_from_slice(&classical.pub_key);
        let mut secret = Zeroizing::new(Vec::with_capacity(
            pq.secret.secret_bytes().len() + classical.secret.secret_bytes().len(),
        ));
        secret.extend_from_slice(pq.secret.secret_bytes());
        secret.extend_from_slice(classical.secret.secret_bytes());
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key,
            secret: SharedSecret::from(secret.as_slice()),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        if peer_pub_key.len() != SERVER_SHARE_LEN {
            return Err(invalid_key_share());
        }
        let (pq_share, classical_share) = peer_pub_key.split_at(MLKEM768_CT_LEN);
        let classical = self.classical.complete(classical_share)?;
        let pq = self.post_quantum.complete(pq_share)?;
        let mut secret = Zeroizing::new(Vec::with_capacity(
            pq.secret_bytes().len() + classical.secret_bytes().len(),
        ));
        secret.extend_from_slice(pq.secret_bytes());
        secret.extend_from_slice(classical.secret_bytes());
        Ok(SharedSecret::from(secret.as_slice()))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        self.classical.complete(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.combined_pub_key
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::ServerName;
    use rustls::{ClientConnection, ServerConnection};
    use std::sync::Arc;

    fn test_cert() -> (rustls::pki_types::CertificateDer<'static>, Vec<u8>) {
        let cert = rcgen::generate_simple_self_signed(vec!["pq.example.test".into()]).unwrap();
        (cert.cert.der().clone(), cert.signing_key.serialize_der())
    }

    fn handshake(client: &mut ClientConnection, server: &mut ServerConnection) {
        let mut buf = Vec::new();
        for _ in 0..16 {
            if !client.is_handshaking() && !server.is_handshaking() {
                return;
            }
            if client.wants_write() {
                buf.clear();
                client.write_tls(&mut buf).unwrap();
                server.read_tls(&mut buf.as_slice()).unwrap();
                server.process_new_packets().unwrap();
            }
            if server.wants_write() {
                buf.clear();
                server.write_tls(&mut buf).unwrap();
                client.read_tls(&mut buf.as_slice()).unwrap();
                client.process_new_packets().unwrap();
            }
        }
        panic!("TLS 1.3 handshake did not complete");
    }

    #[test]
    fn tls13_negotiates_hybrid_x25519_mlkem768_by_default() {
        let (der, key) = test_cert();
        let server_cfg =
            crate::tls_config::server(std::slice::from_ref(&der), &key, b"bh-pq").unwrap();
        let client_cfg = crate::tls_config::client(&der, b"bh-pq").unwrap();
        let name = ServerName::try_from("pq.example.test").unwrap();
        let mut client = ClientConnection::new(Arc::new(client_cfg), name).unwrap();
        let mut server = ServerConnection::new(Arc::new(server_cfg)).unwrap();
        handshake(&mut client, &mut server);
        assert_eq!(
            client.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::X25519MLKEM768
        );
        assert_eq!(
            server.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::X25519MLKEM768
        );
    }

    #[test]
    #[allow(deprecated)]
    fn hybrid_client_falls_back_cleanly_to_classical_x25519_server() {
        let (der, key) = test_cert();
        let mut classical_provider = rustls::crypto::ring::default_provider();
        classical_provider.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
        let server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(classical_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![der.clone()],
                rustls::pki_types::PrivateKeyDer::from(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(key),
                ),
            )
            .unwrap();
        let client_cfg = crate::tls_config::client(&der, b"bh-pq").unwrap();
        let name = ServerName::try_from("pq.example.test").unwrap();
        let mut client = ClientConnection::new(Arc::new(client_cfg), name).unwrap();
        let mut server = ServerConnection::new(Arc::new(server_cfg)).unwrap();
        handshake(&mut client, &mut server);
        assert_eq!(
            client.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::X25519
        );
    }

    #[test]
    fn rejects_malformed_shares_and_ciphertexts() {
        assert!(X25519_MLKEM768.start_and_complete(&[]).is_err());
        assert!(
            X25519_MLKEM768
                .start_and_complete(&vec![0u8; CLIENT_SHARE_LEN - 1])
                .is_err()
        );
        assert!(
            X25519_MLKEM768
                .start_and_complete(&vec![0u8; CLIENT_SHARE_LEN + 1])
                .is_err()
        );
        // All-0xFF violates ML-KEM-768 coefficient modulus check (q = 3329).
        assert!(
            X25519_MLKEM768
                .start_and_complete(&vec![0xffu8; CLIENT_SHARE_LEN])
                .is_err()
        );
        let kx = X25519_MLKEM768.start().unwrap();
        assert_eq!(kx.pub_key().len(), CLIENT_SHARE_LEN);
        assert!(kx.complete(&vec![0u8; SERVER_SHARE_LEN - 1]).is_err());
        let kx = X25519_MLKEM768.start().unwrap();
        assert!(kx.complete(&vec![0u8; SERVER_SHARE_LEN + 1]).is_err());
        let kx = X25519_MLKEM768.start().unwrap();
        // Server X25519 all-zero share is rejected as low-order point.
        assert!(kx.complete(&vec![0u8; SERVER_SHARE_LEN]).is_err());
    }
}
