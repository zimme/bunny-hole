//! The loopback listener and the client connector.

use super::conn::{PendingConnection, Role, transport_config};
use super::{
    AbortOnDrop, QuicError, QuicOptions, ServerTls, StreamBudget, TrustRoot, reason_from_code,
};
use crate::session::PeerLimiter;
use crate::transport::{CloseReason, Limits};
use quinn::ConnectionError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::sync::{Mutex, Semaphore, mpsc};
use tokio::time::{Instant, timeout};

/// Connections after handshake waiting for the caller; further ones are closed, not queued.
const ACCEPT_BACKLOG: usize = 32;

pub(super) fn map_connection_error(error: &ConnectionError) -> QuicError {
    match error {
        ConnectionError::TimedOut => QuicError::HandshakeTimeout,
        // The peer closed on purpose: keep its reason, so a policy refusal is never
        // mistaken for an unavailable transport.
        ConnectionError::ApplicationClosed(close) => {
            QuicError::PeerClosed(reason_from_code(close.error_code.into_inner()))
        }
        // A reset or a local close says nothing about the peer's decision.
        ConnectionError::Reset | ConnectionError::LocallyClosed => QuicError::Closed,
        // QUIC reports TLS alerts (an untrusted or mismatched certificate) as crypto
        // transport errors, codes 0x100..=0x1ff.
        ConnectionError::TransportError(e) if (0x100..=0x1ff).contains(&u64::from(e.code)) => {
            QuicError::Tls
        }
        // Transport-level close, version mismatch and the rest are protocol failures.
        _ => QuicError::Handshake,
    }
}

/// Server side. Binds only the IPv4 loopback address: there is no public bind
/// configuration, which belongs to a separately reviewed deployment change.
pub struct QuicListener {
    endpoint: quinn::Endpoint,
    accepted: Mutex<mpsc::Receiver<PendingConnection>>,
    limits: Limits,
    _acceptor: AbortOnDrop,
}

impl QuicListener {
    /// Bind `127.0.0.1:port` (zero picks a free port). `budget` is the host-wide stream
    /// cap shared by every session this listener accepts.
    pub fn bind_loopback(
        port: u16,
        tls: &ServerTls,
        limits: Limits,
        budget: Arc<StreamBudget>,
        options: QuicOptions,
    ) -> Result<Self, QuicError> {
        Self::bind_addr(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            tls,
            limits,
            budget,
            options,
        )
    }

    /// Bind an explicitly configured socket address. The caller owns exposure policy;
    /// handshake and per-peer limits are identical to the loopback adapter.
    pub fn bind_addr(
        addr: SocketAddr,
        tls: &ServerTls,
        limits: Limits,
        budget: Arc<StreamBudget>,
        options: QuicOptions,
    ) -> Result<Self, QuicError> {
        let mut server = tls.server_config()?;
        server.transport_config(transport_config(&limits, &options));
        let endpoint = quinn::Endpoint::server(server, addr).map_err(|_| QuicError::Bind)?;
        let (tx, rx) = mpsc::channel(ACCEPT_BACKLOG);
        if options.max_pending_per_peer == 0 {
            return Err(QuicError::Config("max_pending_per_peer must be non-zero"));
        }
        let slots = Arc::new(Semaphore::new(options.max_pending_handshakes as usize));
        let peers = PeerLimiter::new(options.max_pending_per_peer);
        let acceptor = tokio::spawn(accept_loop(
            endpoint.clone(),
            tx,
            slots,
            peers,
            limits,
            options,
            budget,
        ));
        Ok(Self {
            endpoint,
            accepted: Mutex::new(rx),
            limits,
            _acceptor: AbortOnDrop(acceptor),
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, QuicError> {
        self.endpoint.local_addr().map_err(|_| QuicError::Closed)
    }

    /// The next connection to complete TLS and QUIC within the handshake deadline.
    pub async fn accept(&self) -> Result<PendingConnection, QuicError> {
        self.accepted
            .lock()
            .await
            .recv()
            .await
            .ok_or(QuicError::Closed)
    }

    /// Stop accepting, close every connection with `reason` and wait, bounded by the
    /// operation deadline, for the socket to drain.
    pub async fn close(&self, reason: CloseReason) -> Result<(), QuicError> {
        self.endpoint
            .close(quinn::VarInt::from_u32(super::reason_code(reason)), b"");
        timeout(self.limits.operation_timeout(), self.endpoint.wait_idle())
            .await
            .map_err(|_| QuicError::HandshakeTimeout)
    }
}

impl std::fmt::Debug for QuicListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("QuicListener(..)")
    }
}

async fn accept_loop(
    endpoint: quinn::Endpoint,
    tx: mpsc::Sender<PendingConnection>,
    slots: Arc<Semaphore>,
    peers: Arc<PeerLimiter>,
    limits: Limits,
    options: QuicOptions,
    budget: Arc<StreamBudget>,
) {
    while let Some(incoming) = endpoint.accept().await {
        // A stateless Retry proves the source address before any connection state, peer
        // count or global slot is spent, so spoofed packets cannot charge another peer.
        if !incoming.remote_address_validated() {
            if incoming.may_retry() {
                let _ = incoming.retry();
            } else {
                incoming.refuse();
            }
            continue;
        }
        // Per peer first, so one address (or IPv6 /64) cannot take every global slot.
        // Both are held until the connection is bound or dropped.
        let Some(peer) = peers.try_acquire(incoming.remote_address().ip()) else {
            incoming.refuse();
            continue;
        };
        let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let tx = tx.clone();
        let budget = Arc::clone(&budget);
        tokio::spawn(async move {
            let started = Instant::now();
            let Ok(connecting) = incoming.accept() else {
                return;
            };
            let Ok(Ok(conn)) = timeout(limits.handshake_timeout(), connecting).await else {
                return;
            };
            // The slot moves into the pending connection and is held until it is bound
            // or dropped, so unauthenticated connections stay capped after TLS.
            let pending = PendingConnection::new(
                conn,
                None,
                Role::Server,
                limits,
                options,
                budget,
                started,
                Some(slot),
                Some(peer),
            );
            // A full backlog or a closed listener drops it, which closes the connection.
            let _ = tx.try_send(pending);
        });
    }
}

/// Client side: connects to an address supplied by the caller, trusting only the
/// configured root.
pub struct QuicConnector {
    config: quinn::ClientConfig,
    limits: Limits,
    options: QuicOptions,
    budget: Arc<StreamBudget>,
}

impl QuicConnector {
    pub fn new(
        trust: &TrustRoot,
        limits: Limits,
        budget: Arc<StreamBudget>,
        options: QuicOptions,
    ) -> Result<Self, QuicError> {
        let mut config = trust.client_config()?;
        config.transport_config(transport_config(&limits, &options));
        Ok(Self {
            config,
            limits,
            options,
            budget,
        })
    }

    /// Complete TLS and QUIC within the handshake deadline. `server_name` is verified
    /// against the certificate.
    pub async fn connect(
        &self,
        addr: SocketAddr,
        server_name: &str,
    ) -> Result<PendingConnection, QuicError> {
        let local = if addr.is_ipv4() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        };
        let mut endpoint = quinn::Endpoint::client(local).map_err(|_| QuicError::Bind)?;
        endpoint.set_default_client_config(self.config.clone());
        let started = Instant::now();
        let connecting = endpoint
            .connect(addr, server_name)
            .map_err(|_| QuicError::Config("invalid server name or address"))?;
        let conn = timeout(self.limits.handshake_timeout(), connecting)
            .await
            .map_err(|_| QuicError::HandshakeTimeout)?
            .map_err(|e| map_connection_error(&e))?;
        Ok(PendingConnection::new(
            conn,
            Some(endpoint),
            Role::Client,
            self.limits,
            self.options,
            Arc::clone(&self.budget),
            started,
            None,
            None,
        ))
    }
}

impl std::fmt::Debug for QuicConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("QuicConnector(..)")
    }
}
