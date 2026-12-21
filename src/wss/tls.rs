//! TLS material for WSS: separately configured outer CDN trust and the pinned inner host
//! identity. The inner TLS 1.3 session uses the QUIC trust root and a dedicated ALPN;
//! the outer TLS 1.3 session uses HTTP/1.1 for the WebSocket upgrade.
//!
//! Configuration construction is shared with QUIC; its ALPN and framing remain separate.

use super::WssError;
use rustls::pki_types::CertificateDer;
use std::fmt;
use std::sync::Arc;
use zeroize::Zeroizing;

pub(super) const ALPN_HTTP1: &[u8] = b"http/1.1";
pub(super) const ALPN_INNER: &[u8] = b"carrothole-inner.v1";

/// The one certificate (or issuing CA) a client accepts. There are no other roots.
#[derive(Clone)]
pub struct TrustRoot(CertificateDer<'static>);

impl TrustRoot {
    pub fn from_der(certificate: Vec<u8>) -> Result<Self, WssError> {
        let der = CertificateDer::from(certificate);
        let mut store = rustls::RootCertStore::empty();
        store
            .add(der.clone())
            .map_err(|_| WssError::Config("trust root is not a valid certificate"))?;
        Ok(Self(der))
    }

    pub(super) fn client_config(&self) -> Result<Arc<rustls::ClientConfig>, WssError> {
        self.client_config_for(ALPN_HTTP1)
    }

    fn client_config_for(&self, alpn: &[u8]) -> Result<Arc<rustls::ClientConfig>, WssError> {
        crate::tls_config::client(&self.0, alpn)
            .map(Arc::new)
            .map_err(WssError::Config)
    }
}

pub(super) fn client_config_for_certificate(
    certificate: &CertificateDer<'static>,
    alpn: &[u8],
) -> Result<Arc<rustls::ClientConfig>, WssError> {
    crate::tls_config::client(certificate, alpn)
        .map(Arc::new)
        .map_err(WssError::Config)
}

pub(super) fn client_config_for_roots(
    roots: rustls::RootCertStore,
    alpn: &[u8],
) -> Result<Arc<rustls::ClientConfig>, WssError> {
    let mut config = rustls::ClientConfig::builder_with_provider(crate::tls_config::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| WssError::Config("TLS 1.3 unavailable"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    Ok(Arc::new(config))
}

impl fmt::Debug for TrustRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TrustRoot(..)")
    }
}

/// Server certificate chain and private key. The key is wiped when dropped and never
/// printed.
pub struct ServerTls {
    chain: Vec<CertificateDer<'static>>,
    key: Zeroizing<Vec<u8>>,
}

impl ServerTls {
    pub fn from_der(chain: Vec<Vec<u8>>, pkcs8_key: Vec<u8>) -> Result<Self, WssError> {
        let key = Zeroizing::new(pkcs8_key);
        if chain.is_empty() {
            return Err(WssError::Config("empty certificate chain"));
        }
        Ok(Self {
            chain: chain.into_iter().map(CertificateDer::from).collect(),
            key,
        })
    }

    pub(super) fn server_config(&self) -> Result<Arc<rustls::ServerConfig>, WssError> {
        self.server_config_for(ALPN_HTTP1)
    }

    pub(super) fn inner_server_config(&self) -> Result<Arc<rustls::ServerConfig>, WssError> {
        self.server_config_for(ALPN_INNER)
    }

    fn server_config_for(&self, alpn: &[u8]) -> Result<Arc<rustls::ServerConfig>, WssError> {
        crate::tls_config::server(&self.chain, &self.key, alpn)
            .map(Arc::new)
            .map_err(WssError::Config)
    }
}

impl fmt::Debug for ServerTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerTls")
            .field("certificates", &self.chain.len())
            .finish_non_exhaustive()
    }
}
