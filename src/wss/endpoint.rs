//! The loopback listener and the client connector: TCP, TLS 1.3, then one WebSocket
//! upgrade, all inside the handshake deadline.

use super::conn::{
    EXPORTER_LABEL, PendingConnection, PendingParts, Registry, Role, close_all, new_registry,
    registry_closed,
};
use super::io::{Bounded, Ctl, FuturesToTokio, InnerTlsIo, TlsIo, WsIo};
use super::tls::{ALPN_HTTP1, ALPN_INNER, client_config_for_certificate, client_config_for_roots};
use super::{
    MAX_HANDSHAKE_BYTES, MAX_MESSAGE_BYTES, ManagementAuthority, PATH, Plan, SUBPROTOCOL,
    ServerTls, TrustRoot, WssError, WssOptions,
};
use crate::quic::{AbortOnDrop, StreamBudget};
use crate::transport::{CloseReason, Limits};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex as AsyncMutex, Semaphore, mpsc};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::{Instant, timeout};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_tungstenite::tungstenite::Error as WsError;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::{HeaderValue, StatusCode, header};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{accept_hdr_async_with_config, client_async_with_config};

/// Connections after handshake waiting for the caller; further ones are closed, not queued.
const ACCEPT_BACKLOG: usize = 32;

/// Message and buffer sizes are enforced by the WebSocket library, not by this crate.
pub(super) fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(MAX_MESSAGE_BYTES)
        .write_buffer_size(MAX_MESSAGE_BYTES)
        .max_write_buffer_size(4 * MAX_MESSAGE_BYTES)
        .max_message_size(Some(MAX_MESSAGE_BYTES))
        .max_frame_size(Some(MAX_MESSAGE_BYTES))
        .accept_unmasked_frames(false)
}

/// Both ends derive the same 32 bytes from the TLS 1.3 exporter of this connection.
pub(super) fn export(tls: &InnerTlsIo) -> Result<[u8; 32], WssError> {
    let mut out = [0u8; 32];
    let result = tls.export(&mut out, EXPORTER_LABEL);
    result.map_err(|_| WssError::Handshake)?;
    Ok(out)
}

fn refuse(status: StatusCode) -> ErrorResponse {
    let mut response = ErrorResponse::new(None);
    *response.status_mut() = status;
    response
}

/// Accept only the exact management upgrade. No peer-supplied text is echoed.
fn check_upgrade(
    request: &Request,
    authority: &ManagementAuthority,
    mut response: Response,
) -> Result<Response, ErrorResponse> {
    let uri = request.uri();
    // Origin-form only: an absolute-form target names its own scheme and authority,
    // which the Host check below would not see.
    if uri.scheme().is_some() || uri.authority().is_some() {
        return Err(refuse(StatusCode::BAD_REQUEST));
    }
    if uri.path() != PATH || uri.query().is_some() {
        return Err(refuse(StatusCode::NOT_FOUND));
    }
    let mut hosts = request.headers().get_all(header::HOST).iter();
    match (hosts.next(), hosts.next()) {
        (Some(host), None) if authority.matches_header(host.as_bytes()) => {}
        _ => return Err(refuse(StatusCode::MISDIRECTED_REQUEST)),
    }
    // Browsers always send Origin; this channel is never opened from a page.
    if request.headers().contains_key(header::ORIGIN) {
        return Err(refuse(StatusCode::FORBIDDEN));
    }
    let offered = request
        .headers()
        .get_all(header::SEC_WEBSOCKET_PROTOCOL)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|token| token.trim() == SUBPROTOCOL);
    if !offered {
        return Err(refuse(StatusCode::BAD_REQUEST));
    }
    response.headers_mut().insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_static(SUBPROTOCOL),
    );
    Ok(response)
}

struct ServerCtx {
    acceptor: TlsAcceptor,
    inner_acceptor: TlsAcceptor,
    authority: ManagementAuthority,
    limits: Limits,
    plan: Plan,
    budget: Arc<StreamBudget>,
    registry: Registry,
}

/// Server side. Binds only the IPv4 loopback address: there is no public bind
/// configuration, which belongs to a separately reviewed deployment change.
pub struct WssListener {
    addr: SocketAddr,
    accepted: AsyncMutex<mpsc::Receiver<PendingConnection>>,
    limits: Limits,
    registry: Registry,
    abort: AbortHandle,
    _acceptor: AbortOnDrop,
}

impl WssListener {
    /// Bind `127.0.0.1:port` (zero picks a free port). `authority` is the exact `Host`
    /// every upgrade must carry; `budget` is the host-wide stream cap shared by every
    /// session this listener accepts.
    pub fn bind_loopback(
        port: u16,
        tls: &ServerTls,
        authority: ManagementAuthority,
        limits: Limits,
        budget: Arc<StreamBudget>,
        options: WssOptions,
    ) -> Result<Self, WssError> {
        Self::bind_loopback_with_inner_tls(port, tls, tls, authority, limits, budget, options)
    }

    /// Bind with separately managed outer CDN TLS and inner host TLS identities.
    pub fn bind_loopback_with_inner_tls(
        port: u16,
        outer_tls: &ServerTls,
        inner_tls: &ServerTls,
        authority: ManagementAuthority,
        limits: Limits,
        budget: Arc<StreamBudget>,
        options: WssOptions,
    ) -> Result<Self, WssError> {
        let plan = Plan::new(&limits)?;
        let acceptor = TlsAcceptor::from(outer_tls.server_config()?);
        let inner_acceptor = TlsAcceptor::from(inner_tls.inner_server_config()?);
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let std_listener = std::net::TcpListener::bind(addr).map_err(|_| WssError::Bind)?;
        std_listener
            .set_nonblocking(true)
            .map_err(|_| WssError::Bind)?;
        let listener = TcpListener::from_std(std_listener).map_err(|_| WssError::Bind)?;
        let addr = listener.local_addr().map_err(|_| WssError::Bind)?;
        let registry = new_registry();
        let ctx = Arc::new(ServerCtx {
            acceptor,
            inner_acceptor,
            authority,
            limits,
            plan,
            budget,
            registry: Arc::clone(&registry),
        });
        let (tx, rx) = mpsc::channel(ACCEPT_BACKLOG);
        let slots = Arc::new(Semaphore::new(options.max_pending_handshakes as usize));
        let handle = tokio::spawn(accept_loop(listener, tx, slots, ctx));
        let abort = handle.abort_handle();
        Ok(Self {
            addr,
            accepted: AsyncMutex::new(rx),
            limits,
            registry,
            abort,
            _acceptor: AbortOnDrop(handle),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// The next connection to complete TLS and the upgrade within the handshake deadline.
    pub async fn accept(&self) -> Result<PendingConnection, WssError> {
        let pending = self
            .accepted
            .lock()
            .await
            .recv()
            .await
            .ok_or(WssError::Closed)?;
        // A connection that finished its handshake while the listener was closing must
        // not be delivered after `close`.
        if registry_closed(&self.registry) {
            return Err(WssError::Closed);
        }
        Ok(pending)
    }

    /// Stop accepting, close every connection with `reason` and wait, bounded by the
    /// operation deadline, for them to finish.
    pub async fn close(&self, reason: CloseReason) -> Result<(), WssError> {
        // Stopping the accept task drops its handshake set, which aborts every
        // in-flight handshake; `close_all` then marks the registry closed, so none that
        // already finished can register or be delivered.
        self.abort.abort();
        close_all(&self.registry, reason, self.limits.operation_timeout()).await;
        // Refuse further deliveries and drop queued ones (their links are already
        // closed). A concurrent `accept` holds the lock; it sees the flag instead.
        if let Ok(mut rx) = self.accepted.try_lock() {
            rx.close();
            while rx.try_recv().is_ok() {}
        }
        Ok(())
    }
}

impl std::fmt::Debug for WssListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WssListener(..)")
    }
}

async fn accept_loop(
    listener: TcpListener,
    tx: mpsc::Sender<PendingConnection>,
    slots: Arc<Semaphore>,
    ctx: Arc<ServerCtx>,
) {
    // Dropped with this task: closing the listener aborts every in-flight handshake.
    let mut handshakes: JoinSet<()> = JoinSet::new();
    loop {
        while handshakes.try_join_next().is_some() {}
        let Ok((tcp, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
            drop(tcp);
            continue;
        };
        let tx = tx.clone();
        let ctx = Arc::clone(&ctx);
        handshakes.spawn(async move {
            let started = Instant::now();
            let _ = tcp.set_nodelay(true);
            let Ok(Ok((io, ctl, exporter))) =
                timeout(ctx.limits.handshake_timeout(), server_handshake(tcp, &ctx)).await
            else {
                return;
            };
            if registry_closed(&ctx.registry) {
                return;
            }
            // The slot moves into the pending connection and is held until it is bound
            // or dropped, so unauthenticated connections stay capped after the upgrade.
            let pending = PendingConnection::new(PendingParts {
                io,
                ctl,
                exporter,
                role: Role::Server,
                limits: ctx.limits,
                plan: ctx.plan,
                host_budget: Arc::clone(&ctx.budget),
                started,
                slot: Some(slot),
                registry: Some(Arc::clone(&ctx.registry)),
            });
            // A full backlog or a closed listener drops it, which closes the connection.
            if !registry_closed(&ctx.registry) {
                let _ = tx.try_send(pending);
            }
        });
    }
}

async fn server_handshake(
    tcp: TcpStream,
    ctx: &ServerCtx,
) -> Result<(InnerTlsIo, Arc<Ctl>, [u8; 32]), WssError> {
    let tls = ctx.acceptor.accept(tcp).await.map_err(|_| WssError::Tls)?;
    if tls.get_ref().1.alpn_protocol() != Some(ALPN_HTTP1) {
        return Err(WssError::Tls);
    }
    let (io, disarm) = Bounded::new(TlsIo::from(tls), MAX_HANDSHAKE_BYTES);
    let authority = ctx.authority.clone();
    let ws = accept_hdr_async_with_config(
        io,
        move |request: &Request, response: Response| check_upgrade(request, &authority, response),
        Some(ws_config()),
    )
    .await
    .map_err(|_| WssError::Upgrade)?;
    disarm.begin_inner_tls();
    let ctl = Ctl::new();
    let tls = ctx
        .inner_acceptor
        .accept(FuturesToTokio(WsIo::new(ws, Arc::clone(&ctl))))
        .await
        .map_err(|_| WssError::Tls)?;
    let tls = InnerTlsIo::Server(tls);
    if tls.alpn_protocol() != Some(ALPN_INNER) {
        return Err(WssError::Tls);
    }
    let exporter = export(&tls)?;
    disarm.disarm();
    Ok((tls, ctl, exporter))
}

/// Client side: connects to an address supplied by the caller, trusting only the
/// configured root.
pub struct WssConnector {
    tls: TlsConnector,
    inner_tls: TlsConnector,
    limits: Limits,
    plan: Plan,
    budget: Arc<StreamBudget>,
}

impl WssConnector {
    /// Configure outer TLS trust from a root store, independently from the pinned host
    /// identity used for the inner TLS session.
    pub fn new_with_outer_roots(
        outer: rustls::RootCertStore,
        inner_trust: &crate::quic::TrustRoot,
        limits: Limits,
        budget: Arc<StreamBudget>,
    ) -> Result<Self, WssError> {
        Ok(Self {
            tls: TlsConnector::from(client_config_for_roots(outer, ALPN_HTTP1)?),
            inner_tls: TlsConnector::from(client_config_for_certificate(
                inner_trust.certificate(),
                ALPN_INNER,
            )?),
            plan: Plan::new(&limits)?,
            limits,
            budget,
        })
    }

    /// Configure outer TLS trust independently from the host identity used by QUIC.
    pub fn new_with_inner_trust_root(
        outer_trust: &TrustRoot,
        inner_trust: &crate::quic::TrustRoot,
        limits: Limits,
        budget: Arc<StreamBudget>,
    ) -> Result<Self, WssError> {
        Ok(Self {
            tls: TlsConnector::from(outer_trust.client_config()?),
            inner_tls: TlsConnector::from(client_config_for_certificate(
                inner_trust.certificate(),
                ALPN_INNER,
            )?),
            plan: Plan::new(&limits)?,
            limits,
            budget,
        })
    }

    /// Complete TCP, TLS and the upgrade within the handshake deadline. `server_name` is
    /// verified against the certificate; `authority` is sent as `Host` and must equal
    /// the server's management authority exactly.
    pub async fn connect(
        &self,
        addr: SocketAddr,
        server_name: &str,
        authority: &ManagementAuthority,
    ) -> Result<PendingConnection, WssError> {
        let name = rustls::pki_types::ServerName::try_from(server_name.to_owned())
            .map_err(|_| WssError::Config("invalid server name"))?;
        let started = Instant::now();
        let (ws, ctl, exporter) = timeout(
            self.limits.handshake_timeout(),
            self.client_handshake(addr, name, authority),
        )
        .await
        .map_err(|_| WssError::HandshakeTimeout)??;
        Ok(PendingConnection::new(PendingParts {
            io: ws,
            ctl,
            exporter,
            role: Role::Client,
            limits: self.limits,
            plan: self.plan,
            host_budget: Arc::clone(&self.budget),
            started,
            slot: None,
            registry: None,
        }))
    }

    async fn client_handshake(
        &self,
        addr: SocketAddr,
        name: rustls::pki_types::ServerName<'static>,
        authority: &ManagementAuthority,
    ) -> Result<(InnerTlsIo, Arc<Ctl>, [u8; 32]), WssError> {
        let tcp = TcpStream::connect(addr)
            .await
            .map_err(|_| WssError::Unavailable)?;
        let _ = tcp.set_nodelay(true);
        let tls = self.tls.connect(name.clone(), tcp).await.map_err(|e| {
            // A rustls error is a certificate, protocol or alert failure; a bare I/O
            // error (the peer hung up, for instance) is not.
            if e.get_ref().is_some_and(|inner| inner.is::<rustls::Error>()) {
                WssError::Tls
            } else {
                WssError::Handshake
            }
        })?;
        if tls.get_ref().1.alpn_protocol() != Some(ALPN_HTTP1) {
            return Err(WssError::Tls);
        }
        let mut request = format!("wss://{}{}", authority.as_str(), PATH)
            .into_client_request()
            .map_err(|_| WssError::Upgrade)?;
        request.headers_mut().insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            HeaderValue::from_static(SUBPROTOCOL),
        );
        let (io, disarm) = Bounded::new(TlsIo::from(tls), MAX_HANDSHAKE_BYTES);
        let (ws, response) = client_async_with_config(request, io, Some(ws_config()))
            .await
            .map_err(|e| match e {
                WsError::Io(_) => WssError::Handshake,
                _ => WssError::Upgrade,
            })?;
        // The server must select exactly our subprotocol and negotiate no extension.
        let mut selected = response
            .headers()
            .get_all(header::SEC_WEBSOCKET_PROTOCOL)
            .iter();
        let protocol_ok = matches!(
            (selected.next(), selected.next()),
            (Some(value), None) if value.as_bytes() == SUBPROTOCOL.as_bytes()
        );
        if !protocol_ok
            || response
                .headers()
                .contains_key(header::SEC_WEBSOCKET_EXTENSIONS)
        {
            return Err(WssError::Upgrade);
        }
        disarm.begin_inner_tls();
        let ctl = Ctl::new();
        let tls = self
            .inner_tls
            .connect(name, FuturesToTokio(WsIo::new(ws, Arc::clone(&ctl))))
            .await
            .map_err(|e| {
                if e.get_ref().is_some_and(|inner| inner.is::<rustls::Error>()) {
                    WssError::Tls
                } else {
                    WssError::Handshake
                }
            })?;
        let tls = InnerTlsIo::Client(tls);
        if tls.alpn_protocol() != Some(ALPN_INNER) {
            return Err(WssError::Tls);
        }
        let exporter = export(&tls)?;
        disarm.disarm();
        Ok((tls, ctl, exporter))
    }
}

impl std::fmt::Debug for WssConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WssConnector(..)")
    }
}
