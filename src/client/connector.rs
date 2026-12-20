//! An explicitly started foreground connector. No viewer route is inferred from pairing.
use super::*;
use crate::{
    identity::{HostIdentity, descriptor::Transport},
    quic::{QuicConnector, QuicOptions, StreamBudget, TrustRoot},
    session::{ConnectorAuthenticator, DeviceSigner, HandshakeConfig, connect_quic, heartbeat},
    stream::ReliableSession,
    transport::Limits,
};

struct Device(HostIdentity);
impl DeviceSigner for Device {
    fn device_key(&self) -> crate::identity::PublicKey {
        self.0.public_key()
    }
    fn sign_proof(&self, message: &[u8]) -> crate::identity::Signature {
        self.0.sign(message)
    }
}

const TRUST: &str = "a trusted absolute QUIC certificate path is required";
const UNAVAILABLE: &str = "QUIC connector unavailable";
const CLOSED: &str = "connector session closed";

fn trust(path: &Path) -> Result<TrustRoot, &'static str> {
    if !path.is_absolute() {
        return Err(TRUST);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| TRUST)?;
    if !file.metadata().map_err(|_| TRUST)?.is_file() {
        return Err(TRUST);
    }
    let mut der = Vec::new();
    file.take(65537).read_to_end(&mut der).map_err(|_| TRUST)?;
    if der.len() > 65536 {
        return Err(TRUST);
    }
    TrustRoot::from_der(der).map_err(|_| TRUST)
}

pub async fn run(
    config: &crate::config::ConnectorConfig,
    certificate: &Path,
    ready: impl FnOnce(),
) -> Result<(), &'static str> {
    run_at(config, TrustSource::File(certificate), None, ready).await
}

pub async fn run_discovered(
    config: &crate::config::ConnectorConfig,
    ready: impl FnOnce(),
) -> Result<(), &'static str> {
    run_at_transport(
        config,
        TrustSource::Discovery(
            RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
            None,
        ),
        None,
        Transport::Quic,
        ready,
    )
    .await
}

pub async fn run_discovered_wss(
    config: &crate::config::ConnectorConfig,
    ready: impl FnOnce(),
) -> Result<(), &'static str> {
    run_at_transport(
        config,
        TrustSource::Discovery(
            RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
            None,
        ),
        None,
        Transport::Wss,
        ready,
    )
    .await
}

pub(super) enum TrustSource<'a> {
    File(&'a Path),
    Discovery(RootCertStore, Option<std::net::SocketAddr>),
}

pub(super) async fn run_at(
    config: &crate::config::ConnectorConfig,
    source: TrustSource<'_>,
    override_address: Option<std::net::SocketAddr>,
    ready: impl FnOnce(),
) -> Result<(), &'static str> {
    run_at_transport(config, source, override_address, Transport::Quic, ready).await
}

pub(super) async fn run_at_transport(
    config: &crate::config::ConnectorConfig,
    source: TrustSource<'_>,
    override_address: Option<std::net::SocketAddr>,
    transport: Transport,
    ready: impl FnOnce(),
) -> Result<(), &'static str> {
    let (pin, enrollment, key) = status::registration(&config.state_dir)?;
    let owner = format!(
        "{} {} {} {}",
        pin.management_origin,
        super::hex(pin.host_key.as_bytes()),
        enrollment,
        super::hex(key.public_key().as_bytes())
    );
    let limits = Limits::default();
    let auth = ConnectorAuthenticator::new(
        pin.host_key.clone(),
        enrollment,
        Device(key),
        limits,
        HandshakeConfig::default(),
        transport == Transport::Quic,
    );
    let mut lifecycle = Lifecycle {
        signals: crate::shutdown::Signals::new().map_err(|_| UNAVAILABLE)?,
        ipc: super::ipc::bind(config).map_err(|_| "private connector socket unavailable")?,
        management: &pin.management_origin,
        routes: super::commands::LocalRoutes::open(
            &config.state_dir,
            &pin.management_origin,
            owner,
        )?,
        ready: Some(ready),
    };
    let retry = crate::session::ReconnectPolicy::default();
    let mut attempt = 0u32;
    loop {
        let connection = tokio::select! {
            _ = lifecycle.signals.wait() => return Ok(()),
            result = connect_transport(&source, &pin, &auth, override_address, transport) => result,
        };
        let reason = match connection {
            Ok(Connected::Quic(session, control, cancel)) => {
                lifecycle
                    .connected(session, control, cancel, &mut attempt)
                    .await?
            }
            Ok(Connected::Wss(session, control, cancel)) => {
                lifecycle
                    .connected(session, control, cancel, &mut attempt)
                    .await?
            }
            Err(ConnectError::Fatal(message)) => return Err(message),
            Err(ConnectError::Retry) => Some(crate::transport::CloseReason::Unavailable),
        };
        let Some(reason) = reason else { return Ok(()) };
        let error = crate::session::HandshakeError::Refused(reason);
        let Some(delay) = retry.after(&error, attempt, &mut OsEntropy) else {
            return Err(CLOSED);
        };
        tokio::select! {
            _ = lifecycle.signals.wait() => return Ok(()),
            _ = tokio::time::sleep(delay) => {},
        }
        attempt = attempt.saturating_add(1);
    }
}

enum Connected {
    Quic(
        crate::quic::QuicSession,
        crate::quic::QuicStream,
        crate::quic::CancelTrigger,
    ),
    Wss(
        crate::wss::WssSession,
        crate::wss::WssStream,
        crate::quic::CancelTrigger,
    ),
}

enum ConnectError {
    Retry,
    Fatal(&'static str),
}

impl From<crate::session::HandshakeError> for ConnectError {
    fn from(error: crate::session::HandshakeError) -> Self {
        if error.permits_retry() {
            Self::Retry
        } else {
            Self::Fatal("connector admission failed")
        }
    }
}

async fn connect_transport(
    source: &TrustSource<'_>,
    pinned: &crate::identity::descriptor::Descriptor,
    auth: &ConnectorAuthenticator<Device>,
    override_address: Option<std::net::SocketAddr>,
    transport: Transport,
) -> Result<Connected, ConnectError> {
    let limits = Limits::default();
    let mut pin = pinned.clone();
    let (trust, outer_roots) = match source {
        TrustSource::File(path) => (
            trust(path).map_err(ConnectError::Fatal)?,
            RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
        ),
        TrustSource::Discovery(roots, management_address) => {
            let bundle_url = format!(
                "{}{}",
                pin.management_origin,
                crate::identity::quic_discovery::PATH
            );
            let data = timeout(
                Duration::from_secs(10),
                super::exchange_bounded(
                    &bundle_url,
                    None,
                    roots.clone(),
                    *management_address,
                    crate::identity::quic_discovery::CONTENT_TYPE,
                    crate::identity::quic_discovery::MAX_BUNDLE_BYTES,
                ),
            )
            .await
            .map_err(|_| ConnectError::Retry)?
            .map_err(|error| {
                if error == NETWORK {
                    ConnectError::Retry
                } else {
                    ConnectError::Fatal(error)
                }
            })?;
            let (descriptor, certificate_der) = crate::identity::quic_discovery::verify(
                &data,
                &pin.management_origin,
                &pin.host_key,
            )
            .ok_or(ConnectError::Fatal(PIN))?;
            pin = descriptor;
            (
                TrustRoot::from_der(certificate_der).map_err(|_| ConnectError::Fatal(TRUST))?,
                roots.clone(),
            )
        }
    };
    let endpoint = pin
        .endpoints
        .iter()
        .find(|ep| ep.transport == transport)
        .ok_or(ConnectError::Fatal(match transport {
            Transport::Quic => "paired host does not advertise QUIC",
            Transport::Wss => "paired host does not advertise WSS",
        }))?;
    let authority: http::uri::Authority = endpoint
        .authority
        .parse()
        .map_err(|_| ConnectError::Fatal(PIN))?;
    let host = authority.host();
    let address = match override_address {
        Some(addr) => addr,
        None => timeout(
            Duration::from_secs(5),
            tokio::net::lookup_host((host, authority.port_u16().unwrap_or(443))),
        )
        .await
        .map_err(|_| ConnectError::Retry)?
        .map_err(|_| ConnectError::Retry)?
        .next()
        .ok_or(ConnectError::Retry)?,
    };
    let budget = StreamBudget::host(&limits);
    match transport {
        Transport::Quic => {
            use crate::quic::QuicError;
            let connector = QuicConnector::new(
                &trust,
                limits,
                budget,
                QuicOptions {
                    datagrams: true,
                    ..Default::default()
                },
            )
            .map_err(|_| ConnectError::Fatal(TRUST))?;
            let pending = connector
                .connect(address, host)
                .await
                .map_err(|error| match error {
                    QuicError::HandshakeTimeout | QuicError::Closed => ConnectError::Retry,
                    QuicError::PeerClosed(reason) => {
                        crate::session::HandshakeError::Refused(reason).into()
                    }
                    QuicError::Tls => ConnectError::Fatal("QUIC TLS validation failed"),
                    _ => ConnectError::Fatal(UNAVAILABLE),
                })?;
            let (session, control, cancel) = connect_quic(auth, pending).await?;
            Ok(Connected::Quic(session, control, cancel))
        }
        Transport::Wss => {
            use crate::wss::WssError;
            let connector =
                crate::wss::WssConnector::new_with_outer_roots(outer_roots, &trust, limits, budget)
                    .map_err(|_| ConnectError::Fatal(TRUST))?;
            let authority = crate::wss::ManagementAuthority::parse(&endpoint.authority)
                .map_err(|_| ConnectError::Fatal(PIN))?;
            let management: http::Uri = pin
                .management_origin
                .parse()
                .map_err(|_| ConnectError::Fatal(PIN))?;
            let management_host = management.host().ok_or(ConnectError::Fatal(PIN))?;
            let pending = connector
                .connect(address, management_host, &authority)
                .await
                .map_err(|e| match e {
                    WssError::Unavailable | WssError::HandshakeTimeout | WssError::Closed => {
                        ConnectError::Retry
                    }
                    WssError::Upgrade => ConnectError::Fatal("WSS upgrade rejected"),
                    WssError::Tls => ConnectError::Fatal("WSS TLS validation failed"),
                    _ => ConnectError::Fatal("WSS handshake failed"),
                })?;
            let (session, control, cancel) = crate::session::connect_wss(auth, pending).await?;
            Ok(Connected::Wss(session, control, cancel))
        }
    }
}

struct Lifecycle<'a, Ready> {
    signals: crate::shutdown::Signals,
    ipc: super::ipc::Server,
    management: &'a str,
    routes: super::commands::LocalRoutes,
    ready: Option<Ready>,
}

impl<Ready: FnOnce()> Lifecycle<'_, Ready> {
    async fn connected<S, C>(
        &mut self,
        session: S,
        mut control: C,
        _admission: crate::quic::CancelTrigger,
        attempt: &mut u32,
    ) -> Result<Option<crate::transport::CloseReason>, &'static str>
    where
        S: ReliableSession,
        C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
    {
        use crate::transport::CloseReason;
        let mut bytes = [0; 8];
        getrandom::fill(&mut bytes).map_err(|_| UNAVAILABLE)?;
        let nonce = u64::from_be_bytes(bytes);
        let registry = super::relay::Registry::default();
        let (_stop, cancel) = crate::quic::cancel_pair();
        let (reason, stopping) = tokio::select! {
            biased;
            _ = self.signals.wait() => (CloseReason::Normal, true),
            reason = session.closed() => (reason, false),
            reason = async {
                if let Err(reason) = heartbeat::probe(&mut control, nonce).await { return reason }
                *attempt = 0;
                if let Some(ready) = self.ready.take() {
                    ready();
                }
                let (tx, rx) = tokio::sync::mpsc::channel(16);
                tokio::select! {
                    reason = heartbeat::monitor(&mut control, nonce) => reason,
                    _ = self.ipc.serve(tx) => CloseReason::Internal,
                    _ = super::relay::serve(&session, registry.clone(), cancel) => CloseReason::Unavailable,
                    _ = super::udp_relay::serve(&session, registry.clone()) => CloseReason::Unavailable,
                    _ = super::commands::relay(&session, rx, registry.clone(), self.management, &mut self.routes) => CloseReason::Internal,
                }
            } => (reason, false),
        };
        registry.cancel_all(reason);
        drop(control);
        session.close(reason).await.map_err(|_| CLOSED)?;
        Ok((!stopping).then_some(reason))
    }
}
