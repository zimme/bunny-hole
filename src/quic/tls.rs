//! TLS material for QUIC: an explicit trust root on the client and a certificate chain
//! with a PKCS#8 key on the server. TLS 1.3 only, ring crypto provider, no client
//! certificates (the device is authenticated by A05), no tickets, no early data.

use super::QuicError;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::pki_types::CertificateDer;
use std::fmt;
use std::sync::Arc;
use zeroize::Zeroizing;

/// The one certificate (or issuing CA) a client accepts. There are no other roots.
#[derive(Clone)]
pub struct TrustRoot(CertificateDer<'static>);

impl TrustRoot {
    pub fn from_der(certificate: Vec<u8>) -> Result<Self, QuicError> {
        let der = CertificateDer::from(certificate);
        let mut store = rustls::RootCertStore::empty();
        store
            .add(der.clone())
            .map_err(|_| QuicError::Config("trust root is not a valid certificate"))?;
        Ok(Self(der))
    }

    pub(super) fn client_config(&self) -> Result<quinn::ClientConfig, QuicError> {
        let config = crate::tls_config::client(&self.0, super::ALPN).map_err(QuicError::Config)?;
        let quic = QuicClientConfig::try_from(config)
            .map_err(|_| QuicError::Config("TLS configuration is unusable for QUIC"))?;
        Ok(quinn::ClientConfig::new(Arc::new(quic)))
    }

    pub(crate) fn certificate(&self) -> &CertificateDer<'static> {
        &self.0
    }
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
    pub fn from_der(chain: Vec<Vec<u8>>, pkcs8_key: Vec<u8>) -> Result<Self, QuicError> {
        let key = Zeroizing::new(pkcs8_key);
        if chain.is_empty() {
            return Err(QuicError::Config("empty certificate chain"));
        }
        Ok(Self {
            chain: chain.into_iter().map(CertificateDer::from).collect(),
            key,
        })
    }

    pub(super) fn server_config(&self) -> Result<quinn::ServerConfig, QuicError> {
        let config = crate::tls_config::server(&self.chain, &self.key, super::ALPN)
            .map_err(QuicError::Config)?;
        let quic = QuicServerConfig::try_from(config)
            .map_err(|_| QuicError::Config("TLS configuration is unusable for QUIC"))?;
        Ok(quinn::ServerConfig::with_crypto(Arc::new(quic)))
    }
}

impl fmt::Debug for ServerTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerTls")
            .field("certificates", &self.chain.len())
            .finish_non_exhaustive()
    }
}
