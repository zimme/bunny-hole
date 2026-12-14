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
    fn device_key(&self) -> [u8; 32] {
        *self.0.public_key().as_bytes()
    }
    fn sign_proof(&self, message: &[u8]) -> [u8; 64] {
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
    run_at(
        config,
        TrustSource::Discovery(
            RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
            None,
        ),
        None,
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
    let mut signals = crate::shutdown::Signals::new().map_err(|_| UNAVAILABLE)?;
    let (mut pin, enrollment, key) = status::registration(&config.state_dir)?;
    let trust = match source {
        TrustSource::File(path) => trust(path)?,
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
                    roots,
                    management_address,
                    crate::identity::quic_discovery::CONTENT_TYPE,
                    crate::identity::quic_discovery::MAX_BUNDLE_BYTES,
                ),
            )
            .await
            .map_err(|_| UNAVAILABLE)??;
            let (descriptor, certificate_der) = crate::identity::quic_discovery::verify(
                &data,
                &pin.management_origin,
                &pin.host_key,
            )
            .ok_or(PIN)?;
            pin = descriptor;
            TrustRoot::from_der(certificate_der).map_err(|_| TRUST)?
        }
    };
    let ipc = super::ipc::bind(config).map_err(|_| "private connector socket unavailable")?;
    let endpoint = pin
        .endpoints
        .iter()
        .find(|ep| ep.transport == Transport::Quic)
        .ok_or("paired host does not advertise QUIC")?;
    let authority: http::uri::Authority = endpoint.authority.parse().map_err(|_| PIN)?;
    let host = authority.host();
    let address = match override_address {
        Some(addr) => addr,
        None => timeout(
            Duration::from_secs(5),
            tokio::net::lookup_host((host, authority.port_u16().unwrap_or(443))),
        )
        .await
        .map_err(|_| UNAVAILABLE)?
        .map_err(|_| UNAVAILABLE)?
        .next()
        .ok_or(UNAVAILABLE)?,
    };
    let limits = Limits::default();
    let connector = QuicConnector::new(
        &trust,
        limits,
        StreamBudget::host(&limits),
        QuicOptions::default(),
    )
    .map_err(|_| TRUST)?;
    let auth = ConnectorAuthenticator::new(
        pin.host_key,
        enrollment,
        Device(key),
        limits,
        HandshakeConfig::default(),
        false,
    );
    let pending = connector
        .connect(address, host)
        .await
        .map_err(|_| UNAVAILABLE)?;
    let (session, mut control, _cancel) = connect_quic(&auth, pending)
        .await
        .map_err(|_| "connector admission failed")?;
    let mut bytes = [0; 8];
    getrandom::fill(&mut bytes).map_err(|_| UNAVAILABLE)?;
    let nonce = u64::from_be_bytes(bytes);
    let mut stopping = false;
    let reason = tokio::select! {
        _=signals.wait()=>{stopping=true;crate::transport::CloseReason::Normal},
        reason=session.closed()=>reason,
        reason=async{
            if let Err(reason)=heartbeat::probe(&mut control,nonce).await{return reason}
            ready();
            let (tx,rx)=tokio::sync::mpsc::channel(16);
            let registry=super::relay::Registry::default();
            let (_stop,cancel)=crate::quic::cancel_pair();
            tokio::select!{
             reason=heartbeat::monitor(&mut control,nonce)=>reason,
             _=ipc.serve(tx)=>crate::transport::CloseReason::Internal,
             _=super::relay::serve(&session,registry.clone(),cancel)=>crate::transport::CloseReason::Unavailable,
             _=super::commands::relay(&session,rx,registry.clone(),&pin.management_origin)=>crate::transport::CloseReason::Internal,
            }
        }=>reason,
    };
    drop(control);
    drop(ipc);
    session.close(reason).await.map_err(|_| CLOSED)?;
    if stopping { Ok(()) } else { Err(CLOSED) }
}
