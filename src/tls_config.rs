//! Shared rustls configuration for the QUIC and WSS transports.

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

/// ring has no post-quantum key exchange, so rustls marks its provider deprecated.
/// Classical X25519/secp256r1 groups are used deliberately (see the dependency review).
#[allow(deprecated)]
pub(crate) fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}
