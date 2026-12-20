//! Shared rustls TLS 1.3 configuration with hybrid post-quantum key exchange
//! (`X25519MLKEM768` preferred, classical `X25519` / `secp256r1` fallback).

mod pq_kx;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::sync::Arc;

pub(crate) fn client(
    trust_root: &CertificateDer<'static>,
    alpn: &[u8],
) -> Result<rustls::ClientConfig, &'static str> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(trust_root.clone())
        .map_err(|_| "trust root is not a valid certificate")?;
    let mut config = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| "TLS 1.3 unavailable")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    Ok(config)
}

/// Shared TLS 1.3 HTTPS/1.1 client configuration (no session resumption or 0-RTT).
pub(crate) fn https_client_config(
    roots: rustls::RootCertStore,
) -> Result<rustls::ClientConfig, &'static str> {
    let mut config = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| "TLS 1.3 unavailable")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    Ok(config)
}

pub(crate) fn server(
    chain: &[CertificateDer<'static>],
    pkcs8_key: &[u8],
    alpn: &[u8],
) -> Result<rustls::ServerConfig, &'static str> {
    if chain.is_empty() {
        return Err("empty certificate chain");
    }
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(pkcs8_key.to_vec()));
    let mut config = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| "TLS 1.3 unavailable")?
        .with_no_client_auth()
        .with_single_cert(chain.to_vec(), key)
        .map_err(|_| "certificate and key do not form a valid identity")?;
    config.alpn_protocols = vec![alpn.to_vec()];
    config.send_tls13_tickets = 0;
    config.max_early_data_size = 0;
    Ok(config)
}

/// `ring` provides AEAD/signatures/classical KX while `pq_kx::X25519_MLKEM768`
/// supplies pure-Rust FIPS 203 hybrid post-quantum key exchange.
#[allow(deprecated)]
pub(crate) fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![
        &pq_kx::X25519_MLKEM768,
        rustls::crypto::ring::kx_group::X25519,
        rustls::crypto::ring::kx_group::SECP256R1,
    ];
    Arc::new(provider)
}
