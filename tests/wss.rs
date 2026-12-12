//! R03 behavior tests: real loopback TLS 1.3 + WebSocket + Yamux with generated
//! ephemeral certificates. No network, DNS, Compose or Bunny credentials. A05 is replaced
//! by synthetic admissions.

use bunny_hole::Endpoint;
use bunny_hole::quic::{
    AdmittedSession, CancelTrigger, CurrentGeneration, QuicConnector, QuicError, QuicOptions,
    StreamBudget, TrustRoot as QuicTrustRoot, cancel_pair,
};
use bunny_hole::stream::{ReliableSession, ReliableStream, StreamError};
use bunny_hole::transport::{
    AdmitError, Capabilities, CapabilityError, CloseReason, Generation, Limits, LimitsConfig,
    RouteId, RouteLease, SessionId, Transport,
};
use bunny_hole::wss::{
    self, FailureClass, Identity, ManagementAuthority, PendingConnection, Selection, ServerTls,
    TrustRoot, WssConnector, WssError, WssListener, WssOptions, WssSession, WssStream,
    classify_quic, classify_wss, effective_stream_cap, select_after_quic,
};
use futures_util::{SinkExt, StreamExt};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::{WebSocketStream, accept_hdr_async, client_async};

const SECOND: Duration = Duration::from_secs(1);
const AUTHORITY: &str = "manage.test:7000";

/// Roomy defaults: 16 MiB of queue allows 62 streams, so only the cap under test binds.
fn limits(f: impl FnOnce(&mut LimitsConfig)) -> Limits {
    let mut config = LimitsConfig {
        max_queued_bytes: 16 << 20,
        max_streams_per_session: 32,
        max_concurrent_streams: 256,
        ..LimitsConfig::default()
    };
    f(&mut config);
    Limits::new(config).expect("valid limits")
}

fn authority() -> ManagementAuthority {
    ManagementAuthority::parse(AUTHORITY).unwrap()
}

struct Pki {
    cert: Vec<u8>,
    key: Vec<u8>,
}

fn pki() -> Pki {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    Pki {
        cert: ck.cert.der().to_vec(),
        key: ck.signing_key.serialize_der(),
    }
}

fn tls(p: &Pki) -> ServerTls {
    ServerTls::from_der(vec![p.cert.clone()], p.key.clone()).unwrap()
}

#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn raw_client_config(trusted: &Pki) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(trusted.cert.clone()))
        .unwrap();
    let mut config = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

type RawTls = tokio_rustls::client::TlsStream<TcpStream>;

async fn raw_tls(addr: SocketAddr, trusted: &Pki) -> RawTls {
    let tcp = TcpStream::connect(addr).await.unwrap();
    TlsConnector::from(raw_client_config(trusted))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap()
}

/// A hand-rolled upgrade, to send what the connector never would.
async fn raw_ws(
    addr: SocketAddr,
    trusted: &Pki,
    uri: &str,
    headers: &[(&'static str, &'static str)],
    subprotocol: Option<&'static str>,
) -> Result<WebSocketStream<RawTls>, WsError> {
    let io = raw_tls(addr, trusted).await;
    let mut request = uri.into_client_request().unwrap();
    for (name, value) in headers {
        request
            .headers_mut()
            .insert(*name, HeaderValue::from_static(value));
    }
    if let Some(p) = subprotocol {
        request
            .headers_mut()
            .insert("Sec-WebSocket-Protocol", HeaderValue::from_static(p));
    }
    client_async(request, io).await.map(|(ws, _)| ws)
}

fn good_uri() -> String {
    format!("wss://{AUTHORITY}{}", wss::PATH)
}

struct Env {
    listener: WssListener,
    connector: WssConnector,
    addr: SocketAddr,
    pki: Pki,
    server_limits: Limits,
    client_limits: Limits,
}

impl Env {
    fn new(server_limits: Limits, client_limits: Limits) -> Self {
        let p = pki();
        Self::build(p, None, server_limits, client_limits, WssOptions::default())
    }

    fn with_options(limits: Limits, options: WssOptions) -> Self {
        Self::build(pki(), None, limits, limits, options)
    }

    /// `server` identity served; `trusted` (when given) is the only root the client uses.
    fn build(
        server: Pki,
        trusted: Option<&Pki>,
        server_limits: Limits,
        client_limits: Limits,
        options: WssOptions,
    ) -> Self {
        let listener = WssListener::bind_loopback(
            0,
            &tls(&server),
            authority(),
            server_limits,
            StreamBudget::host(&server_limits),
            options,
        )
        .unwrap();
        let root = trusted.unwrap_or(&server);
        let connector = WssConnector::new(
            &TrustRoot::from_der(root.cert.clone()).unwrap(),
            client_limits,
            StreamBudget::host(&client_limits),
        )
        .unwrap();
        let addr = listener.local_addr();
        Self {
            listener,
            connector,
            addr,
            pki: server,
            server_limits,
            client_limits,
        }
    }

    async fn pending(&self) -> (PendingConnection, PendingConnection) {
        self.pending_via(self.addr).await
    }

    async fn pending_via(&self, addr: SocketAddr) -> (PendingConnection, PendingConnection) {
        let authority = authority();
        let (client, server) = tokio::join!(
            self.connector.connect(addr, "localhost", &authority),
            self.listener.accept()
        );
        (client.unwrap(), server.unwrap())
    }
}

fn session_id() -> SessionId {
    SessionId::new([7; 16]).unwrap()
}

fn generation(n: u64) -> Generation {
    Generation::new(n).unwrap()
}

/// A synthetic A05 admission for `pending` at generation 1.
fn admission(
    pending: &PendingConnection,
    limits: &Limits,
    max_streams: u32,
    current: &CurrentGeneration,
) -> (AdmittedSession, CancelTrigger) {
    let caps = wss::capabilities();
    let negotiated = caps
        .negotiate(&caps)
        .unwrap()
        .with_ack(limits, max_streams, 0)
        .unwrap();
    let (trigger, token) = cancel_pair();
    (
        AdmittedSession {
            session: session_id(),
            generation: generation(1),
            current_generation: current.clone(),
            negotiated,
            leases: vec![],
            channel_binding: pending.channel_binding(session_id()).unwrap(),
            expires_at: Instant::now() + Duration::from_secs(60),
            cancel: token,
        },
        trigger,
    )
}

struct Pair {
    client: Arc<WssSession>,
    server: Arc<WssSession>,
    client_cancel: CancelTrigger,
    server_cancel: CancelTrigger,
    current: CurrentGeneration,
}

async fn establish(env: &Env) -> Pair {
    establish_with(
        env,
        env.client_limits.max_streams_per_session(),
        env.server_limits.max_streams_per_session(),
    )
    .await
}

async fn establish_with(env: &Env, client_streams: u32, server_streams: u32) -> Pair {
    let (cp, sp) = env.pending().await;
    bind_pair(env, cp, sp, client_streams, server_streams)
}

fn bind_pair(
    env: &Env,
    cp: PendingConnection,
    sp: PendingConnection,
    client_streams: u32,
    server_streams: u32,
) -> Pair {
    let current = CurrentGeneration::new(generation(1));
    let (ca, client_cancel) = admission(&cp, &env.client_limits, client_streams, &current);
    let (sa, server_cancel) = admission(&sp, &env.server_limits, server_streams, &current);
    Pair {
        client: Arc::new(cp.bind(ca).unwrap()),
        server: Arc::new(sp.bind(sa).unwrap()),
        client_cancel,
        server_cancel,
        current,
    }
}

/// Echo every accepted stream until its sender half-closes, then half-close back.
fn spawn_echo(server: Arc<WssSession>) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Ok(mut stream) = server.accept().await {
            tokio::spawn(async move {
                let mut data = Vec::new();
                if stream.read_to_end(&mut data).await.is_ok() {
                    let _ = stream.write_all(&data).await;
                    let _ = stream.shutdown().await;
                }
            });
        }
    })
}

fn stream_error(e: &std::io::Error) -> StreamError {
    StreamError::from_io(e).unwrap_or_else(|| panic!("not a stream error: {e:?}"))
}

/// A loopback TCP relay that can silently drop everything: abrupt connection loss.
struct Relay {
    addr: SocketAddr,
    blackhole: Arc<AtomicBool>,
    _task: JoinHandle<()>,
}

async fn pump(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    blackhole: Arc<AtomicBool>,
) {
    let mut buf = [0u8; 4096];
    loop {
        match from.read(&mut buf).await {
            Ok(0) | Err(_) => {
                // A silent network does not report the far side hanging up.
                if blackhole.load(Ordering::Acquire) {
                    std::future::pending::<()>().await;
                }
                return;
            }
            Ok(n) => {
                if !blackhole.load(Ordering::Acquire) && to.write_all(&buf[..n]).await.is_err() {
                    return;
                }
            }
        }
    }
}

async fn relay(server: SocketAddr) -> Relay {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let blackhole = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&blackhole);
    let task = tokio::spawn(async move {
        loop {
            let Ok((client, _)) = listener.accept().await else {
                return;
            };
            let Ok(backend) = TcpStream::connect(server).await else {
                continue;
            };
            let (cr, cw) = client.into_split();
            let (br, bw) = backend.into_split();
            tokio::spawn(pump(cr, bw, Arc::clone(&flag)));
            tokio::spawn(pump(br, cw, Arc::clone(&flag)));
        }
    });
    Relay {
        addr,
        blackhole,
        _task: task,
    }
}

// ---------------------------------------------------------------------------------
// Handshake and binding

#[tokio::test]
async fn wss_stream_round_trip_binds_and_carries_data() {
    let env = Env::new(limits(|_| {}), limits(|_| {}));
    assert!(env.addr.ip().is_loopback());
    let pair = establish(&env).await;
    assert_eq!(pair.client.generation(), generation(1));
    assert_eq!(pair.server.context().generation(), generation(1));
    let echo = spawn_echo(Arc::clone(&pair.server));

    let mut stream = pair.client.open().await.unwrap();
    stream.write_all(b"hello tunnel").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut back = Vec::new();
    stream.read_to_end(&mut back).await.unwrap();
    assert_eq!(back, b"hello tunnel");
    echo.abort();
}

#[tokio::test]
async fn untrusted_or_mismatched_certificate_is_rejected() {
    let (served, other) = (pki(), pki());
    let env = Env::build(
        served,
        Some(&other),
        limits(|_| {}),
        limits(|_| {}),
        WssOptions::default(),
    );
    let err = env
        .connector
        .connect(env.addr, "localhost", &authority())
        .await
        .unwrap_err();
    assert_eq!(err, WssError::Tls);
    assert_eq!(classify_wss(&err), FailureClass::Certificate);

    // The right root but the wrong name is rejected too.
    let env = Env::new(limits(|_| {}), limits(|_| {}));
    let err = env
        .connector
        .connect(env.addr, "wrong.example", &authority())
        .await
        .unwrap_err();
    assert_eq!(err, WssError::Tls);

    assert!(matches!(
        TrustRoot::from_der(vec![1, 2, 3]),
        Err(WssError::Config(_))
    ));
}

#[tokio::test]
async fn wrong_authority_origin_path_and_subprotocol_are_refused() {
    let env = Env::new(limits(|_| {}), limits(|_| {}));
    let status = |result: Result<WebSocketStream<RawTls>, WsError>| match result {
        Err(WsError::Http(response)) => response.status().as_u16(),
        other => panic!("expected an HTTP refusal, got {:?}", other.map(|_| ())),
    };

    // Host must equal the configured management authority exactly.
    let wrong_host = format!("wss://other.test:7000{}", wss::PATH);
    assert_eq!(
        status(raw_ws(env.addr, &env.pki, &wrong_host, &[], Some(wss::SUBPROTOCOL)).await),
        421
    );
    let wrong_port = format!("wss://manage.test:7001{}", wss::PATH);
    assert_eq!(
        status(raw_ws(env.addr, &env.pki, &wrong_port, &[], Some(wss::SUBPROTOCOL)).await),
        421
    );
    // A browser origin is never acceptable.
    assert_eq!(
        status(
            raw_ws(
                env.addr,
                &env.pki,
                &good_uri(),
                &[("Origin", "https://evil.test")],
                Some(wss::SUBPROTOCOL)
            )
            .await
        ),
        403
    );
    // Only the exact request target.
    let wrong_path = format!("wss://{AUTHORITY}/other");
    assert_eq!(
        status(raw_ws(env.addr, &env.pki, &wrong_path, &[], Some(wss::SUBPROTOCOL)).await),
        404
    );
    // The versioned subprotocol is required.
    assert_eq!(
        status(raw_ws(env.addr, &env.pki, &good_uri(), &[], None).await),
        400
    );
    assert_eq!(
        status(raw_ws(env.addr, &env.pki, &good_uri(), &[], Some("bunny-hole.v0")).await),
        400
    );

    // The connector, given a different authority, is refused the same way.
    let other = ManagementAuthority::parse("other.test:7000").unwrap();
    let (client, _server) = tokio::join!(
        env.connector.connect(env.addr, "localhost", &other),
        timeout(SECOND, env.listener.accept())
    );
    let err = client.unwrap_err();
    assert_eq!(err, WssError::Upgrade);
    assert_eq!(classify_wss(&err), FailureClass::Policy);

    // None of the refusals produced a pending connection: the right request still works.
    let (_c, _s) = env.pending().await;
}

#[tokio::test]
async fn bad_upgrades_and_oversized_heads_are_refused() {
    let env = Env::new(limits(|_| {}), limits(|_| {}));

    // A request that is HTTP but not an upgrade.
    let mut io = raw_tls(env.addr, &env.pki).await;
    io.write_all(format!("GET {} HTTP/1.1\r\nHost: {AUTHORITY}\r\n\r\n", wss::PATH).as_bytes())
        .await
        .unwrap();
    let mut answer = Vec::new();
    let _ = timeout(5 * SECOND, io.read_to_end(&mut answer))
        .await
        .unwrap();
    assert!(
        answer.is_empty() || answer.starts_with(b"HTTP/1.1 4"),
        "{answer:?}"
    );

    // Garbage that is not HTTP at all.
    let mut io = raw_tls(env.addr, &env.pki).await;
    io.write_all(&[0xFFu8; 64]).await.unwrap();
    io.write_all(b"\r\n\r\n").await.unwrap();
    let mut sink = Vec::new();
    let _ = timeout(5 * SECOND, io.read_to_end(&mut sink))
        .await
        .unwrap();

    // An HTTP head larger than its bound is cut off, not buffered.
    let mut io = raw_tls(env.addr, &env.pki).await;
    let head = format!(
        "GET {} HTTP/1.1\r\nHost: {AUTHORITY}\r\nX-Pad: {}\r\n\r\n",
        wss::PATH,
        "a".repeat(64 * 1024)
    );
    let _ = io.write_all(head.as_bytes()).await;
    let mut sink = Vec::new();
    let _ = timeout(5 * SECOND, io.read_to_end(&mut sink))
        .await
        .unwrap();

    // Plain TCP bytes without TLS.
    let mut tcp = TcpStream::connect(env.addr).await.unwrap();
    tcp.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    let mut sink = Vec::new();
    let _ = timeout(5 * SECOND, tcp.read_to_end(&mut sink))
        .await
        .unwrap();

    // No pending connection came out of any of it.
    assert!(
        timeout(Duration::from_millis(300), env.listener.accept())
            .await
            .is_err()
    );
    let (_c, _s) = env.pending().await;
}

/// A server that completes the upgrade but answers wrongly, to test the client's checks.
async fn rogue_server(p: &Pki, reply: fn(&mut Response)) -> SocketAddr {
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(p.key.clone()));
    let mut config = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(p.cert.clone())], key)
        .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(io) = acceptor.accept(tcp).await else {
                    return;
                };
                let ws = accept_hdr_async(io, |_: &Request, mut response: Response| {
                    reply(&mut response);
                    Ok(response)
                })
                .await;
                if let Ok(_ws) = ws {
                    tokio::time::sleep(5 * SECOND).await;
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn the_client_requires_the_negotiated_subprotocol_and_no_extensions() {
    let env = Env::new(limits(|_| {}), limits(|_| {}));
    let replies: [fn(&mut Response); 4] = [
        // No subprotocol selected.
        |_| {},
        // A different subprotocol.
        |r| {
            r.headers_mut().insert(
                "Sec-WebSocket-Protocol",
                HeaderValue::from_static("other.v1"),
            );
        },
        // The right one, plus an extension nobody asked for.
        |r| {
            r.headers_mut().insert(
                "Sec-WebSocket-Protocol",
                HeaderValue::from_static(wss::SUBPROTOCOL),
            );
            r.headers_mut().insert(
                "Sec-WebSocket-Extensions",
                HeaderValue::from_static("permessage-deflate"),
            );
        },
        // Two selected subprotocols.
        |r| {
            r.headers_mut().append(
                "Sec-WebSocket-Protocol",
                HeaderValue::from_static(wss::SUBPROTOCOL),
            );
            r.headers_mut().append(
                "Sec-WebSocket-Protocol",
                HeaderValue::from_static("other.v1"),
            );
        },
    ];
    for reply in replies {
        let addr = rogue_server(&env.pki, reply).await;
        let err = env
            .connector
            .connect(addr, "localhost", &authority())
            .await
            .unwrap_err();
        assert_eq!(err, WssError::Upgrade);
    }
}

#[tokio::test]
async fn admission_from_another_connection_or_session_is_rejected() {
    let env = Env::new(limits(|_| {}), limits(|_| {}));
    let (c1, s1) = env.pending().await;
    let (c2, s2) = env.pending().await;
    let current = CurrentGeneration::new(generation(1));

    // Binding earned on connection 2 offered on connection 1.
    let (mut adm, _t) = admission(&c1, &env.client_limits, 8, &current);
    adm.channel_binding = c2.channel_binding(session_id()).unwrap();
    assert_eq!(c1.bind(adm).unwrap_err(), WssError::BindingMismatch);

    // Same connection, but the admission names a different session.
    let (mut adm, _t) = admission(&s2, &env.server_limits, 8, &current);
    adm.session = SessionId::new([9; 16]).unwrap();
    assert_eq!(s2.bind(adm).unwrap_err(), WssError::BindingMismatch);

    // The rejected client connection is closed, so the peer's pending side ends too.
    let (adm, _t) = admission(&s1, &env.server_limits, 8, &current);
    let session = s1.bind(adm).unwrap();
    assert_eq!(
        timeout(5 * SECOND, session.closed()).await.unwrap(),
        CloseReason::ProtocolError
    );
    drop(c2);
}

#[tokio::test]
async fn stale_generation_is_rejected_at_bind_and_while_running() {
    let env = Env::new(limits(|_| {}), limits(|_| {}));
    let (cp, sp) = env.pending().await;
    let current = CurrentGeneration::new(generation(1));
    current.advance(generation(2));
    let (adm, _t) = admission(&cp, &env.client_limits, 8, &current);
    assert_eq!(cp.bind(adm).unwrap_err(), WssError::StaleGeneration);
    let (adm, _t) = admission(&sp, &env.server_limits, 8, &current);
    assert_eq!(sp.bind(adm).unwrap_err(), WssError::StaleGeneration);

    // Replaced after binding: new work is refused and the session closes as superseded.
    let pair = establish(&env).await;
    let mut held = pair.client.open().await.unwrap();
    held.write_all(b"x").await.unwrap();
    let mut accepted = pair.server.accept().await.unwrap();
    pair.current.advance(generation(2));
    assert_eq!(
        pair.client.open().await.unwrap_err(),
        StreamError::SessionClosed(CloseReason::Superseded)
    );
    assert_eq!(
        timeout(5 * SECOND, pair.server.closed()).await.unwrap(),
        CloseReason::Superseded
    );
    let mut byte = [0u8; 1];
    let _ = accepted.read(&mut byte).await;
    assert_eq!(
        pair.server.accept().await.err(),
        Some(StreamError::SessionClosed(CloseReason::Superseded))
    );
}

#[tokio::test]
async fn expired_admission_is_rejected() {
    let env = Env::new(limits(|_| {}), limits(|_| {}));
    let (cp, _sp) = env.pending().await;
    let current = CurrentGeneration::new(generation(1));
    let (mut adm, _t) = admission(&cp, &env.client_limits, 8, &current);
    adm.expires_at = Instant::now();
    assert_eq!(cp.bind(adm).unwrap_err(), WssError::Expired);
}

#[tokio::test]
async fn negotiation_must_be_wss_bound_and_consistent() {
    let env = Env::new(limits(|_| {}), limits(|_| {}));
    let current = CurrentGeneration::new(generation(1));
    let l = env.client_limits;

    let (cp, _sp) = env.pending().await;
    let (mut adm, _t) = admission(&cp, &l, 8, &current);
    let quic = Capabilities::new(Transport::Quic, false).unwrap();
    adm.negotiated = quic.negotiate(&quic).unwrap().with_ack(&l, 8, 0).unwrap();
    assert_eq!(cp.bind(adm).unwrap_err(), WssError::TransportMismatch);

    let (cp, _sp) = env.pending().await;
    let (mut adm, _t) = admission(&cp, &l, 8, &current);
    let wss_caps = wss::capabilities();
    adm.negotiated = wss_caps.negotiate(&wss_caps).unwrap();
    assert_eq!(cp.bind(adm).unwrap_err(), WssError::Unbound);

    let (cp, _sp) = env.pending().await;
    let (mut adm, _t) = admission(&cp, &l, 8, &current);
    let lease = |route| RouteLease {
        route: RouteId::new(route).unwrap(),
        public: Endpoint::Http("a.example.test".into()),
        revision: 1,
    };
    adm.leases = vec![lease(1), lease(2)];
    assert_eq!(
        cp.bind(adm).unwrap_err(),
        WssError::Leases(AdmitError::DuplicateRoute)
    );
}

#[tokio::test]
async fn udp_is_excluded_from_wss_capabilities() {
    let caps = wss::capabilities();
    assert_eq!(caps.transport(), Transport::Wss);
    assert!(!caps.datagrams());
    assert_eq!(
        Capabilities::new(Transport::Wss, true).unwrap_err(),
        CapabilityError::DatagramsNeedQuic
    );
    let negotiated = caps.negotiate(&caps).unwrap();
    assert!(negotiated.streams_available());
    assert!(!negotiated.udp_available());
    // A datagram acknowledgement cannot be bound to a WSS negotiation.
    assert_eq!(
        negotiated
            .with_ack(&Limits::default(), 8, 1200)
            .unwrap_err(),
        CapabilityError::InvalidAck
    );
}

#[tokio::test]
async fn unbound_connection_is_closed_at_the_handshake_deadline() {
    let short = limits(|c| c.handshake_timeout = Duration::from_millis(400));
    let env = Env::new(short, short);
    let (cp, sp) = env.pending().await;
    let current = CurrentGeneration::new(generation(1));
    let (adm, _t) = admission(&cp, &env.client_limits, 8, &current);
    let client = cp.bind(adm).unwrap();
    // The server side never binds within its deadline.
    assert_eq!(
        timeout(5 * SECOND, client.closed()).await.unwrap(),
        CloseReason::Timeout
    );
    let (adm, _t) = admission(&sp, &env.server_limits, 8, &current);
    assert_eq!(sp.bind(adm).unwrap_err(), WssError::HandshakeTimeout);
}

#[tokio::test]
async fn a_stalled_handshake_times_out_and_frees_its_slot() {
    let short = limits(|c| c.handshake_timeout = Duration::from_millis(400));
    let env = Env::with_options(
        short,
        WssOptions {
            max_pending_handshakes: 1,
        },
    );
    // A TCP peer that never starts TLS holds the only slot...
    let _stalled = TcpStream::connect(env.addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        env.connector
            .connect(env.addr, "localhost", &authority())
            .await
            .is_err()
    );
    // ...until the server's own deadline passes.
    tokio::time::sleep(Duration::from_millis(600)).await;
    let _ = env.pending().await;

    // A stalled client against a server that never answers times out.
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let started = Instant::now();
    let err = env
        .connector
        .connect(silent.local_addr().unwrap(), "localhost", &authority())
        .await
        .unwrap_err();
    assert_eq!(err, WssError::HandshakeTimeout);
    assert!(started.elapsed() < 5 * SECOND);
}

#[tokio::test]
async fn pending_connections_hold_a_slot_until_bound_or_dropped() {
    let env = Env::with_options(
        limits(|_| {}),
        WssOptions {
            max_pending_handshakes: 2,
        },
    );
    let (c1, s1) = env.pending().await;
    let (_c2, s2) = env.pending().await;

    // Two unbound connections fill the cap, even though their upgrade is complete.
    assert!(
        env.connector
            .connect(env.addr, "localhost", &authority())
            .await
            .is_err()
    );

    // Binding frees a slot.
    let _pair = bind_pair(&env, c1, s1, 8, 8);
    let (_c3, s3) = env.pending().await;
    assert!(
        env.connector
            .connect(env.addr, "localhost", &authority())
            .await
            .is_err()
    );

    // So does dropping an unbound connection.
    drop(s2);
    let (_c4, _s4) = env.pending().await;
    drop(s3);
}

// ---------------------------------------------------------------------------------
// Fallback selection

#[test]
fn fallback_is_selected_only_for_transport_unavailability_with_a_valid_identity() {
    use FailureClass::*;
    assert_eq!(select_after_quic(Ok(()), Identity::Valid), Selection::Quic);
    assert_eq!(
        select_after_quic(Ok(()), Identity::Invalid),
        Selection::Quic
    );
    assert_eq!(
        select_after_quic(Err(TransportUnavailable), Identity::Valid),
        Selection::Wss
    );
    // Without a valid identity there is nothing to fall back with.
    assert_eq!(
        select_after_quic(Err(TransportUnavailable), Identity::Invalid),
        Selection::Stop(Authentication)
    );
    for class in [Authentication, Certificate, Policy, Protocol] {
        for identity in [Identity::Valid, Identity::Invalid] {
            assert_eq!(
                select_after_quic(Err(class), identity),
                Selection::Stop(class),
                "{class:?} must never fall back"
            );
        }
    }
}

#[test]
fn every_quic_and_wss_failure_is_classified_and_only_unavailability_falls_back() {
    use FailureClass::*;
    let quic = [
        (QuicError::Bind, TransportUnavailable),
        (QuicError::HandshakeTimeout, TransportUnavailable),
        (QuicError::Handshake, TransportUnavailable),
        (QuicError::Closed, TransportUnavailable),
        (QuicError::Tls, Certificate),
        (QuicError::Expired, Authentication),
        (QuicError::BindingMismatch, Authentication),
        (QuicError::StaleGeneration, Policy),
        (QuicError::Leases(AdmitError::DuplicateRoute), Policy),
        (QuicError::Config("x"), Protocol),
        (QuicError::TransportMismatch, Protocol),
        (QuicError::Unbound, Protocol),
        (QuicError::DatagramsUnsupported, Protocol),
    ];
    for (error, class) in quic {
        assert_eq!(classify_quic(&error), class, "{error:?}");
        let expected = if class == TransportUnavailable {
            Selection::Wss
        } else {
            Selection::Stop(class)
        };
        assert_eq!(
            select_after_quic(Err(classify_quic(&error)), Identity::Valid),
            expected,
            "{error:?}"
        );
    }
    let wss_errors = [
        (WssError::Bind, TransportUnavailable),
        (WssError::Unavailable, TransportUnavailable),
        (WssError::HandshakeTimeout, TransportUnavailable),
        (WssError::Handshake, TransportUnavailable),
        (WssError::Closed, TransportUnavailable),
        (WssError::Tls, Certificate),
        (WssError::Upgrade, Policy),
        (WssError::Expired, Authentication),
        (WssError::BindingMismatch, Authentication),
        (WssError::StaleGeneration, Policy),
        (WssError::Config("x"), Protocol),
        (WssError::ControlTaken, Protocol),
        (WssError::TransportMismatch, Protocol),
        (WssError::Unbound, Protocol),
    ];
    for (error, class) in wss_errors {
        assert_eq!(classify_wss(&error), class, "{error:?}");
    }
}

#[tokio::test]
async fn real_quic_failures_drive_the_selection() {
    let limits = Limits::default();
    let p = pki();
    let connector = |trusted: &Pki| {
        QuicConnector::new(
            &QuicTrustRoot::from_der(trusted.cert.clone()).unwrap(),
            Limits::new(LimitsConfig {
                handshake_timeout: Duration::from_millis(300),
                ..LimitsConfig::default()
            })
            .unwrap(),
            StreamBudget::host(&limits),
            QuicOptions::default(),
        )
        .unwrap()
    };

    // UDP is blocked: nothing answers. This, and only this, selects WSS.
    let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let error = connector(&p)
        .connect(blackhole.local_addr().unwrap(), "localhost")
        .await
        .unwrap_err();
    assert_eq!(
        select_after_quic(Err(classify_quic(&error)), Identity::Valid),
        Selection::Wss
    );
    assert_eq!(
        select_after_quic(Err(classify_quic(&error)), Identity::Invalid),
        Selection::Stop(FailureClass::Authentication)
    );

    // A rejected certificate never falls back, even though WSS is reachable.
    let server = bunny_hole::quic::QuicListener::bind_loopback(
        0,
        &bunny_hole::quic::ServerTls::from_der(vec![p.cert.clone()], p.key.clone()).unwrap(),
        limits,
        StreamBudget::host(&limits),
        QuicOptions::default(),
    )
    .unwrap();
    let other = pki();
    let error = connector(&other)
        .connect(server.local_addr().unwrap(), "localhost")
        .await
        .unwrap_err();
    assert_eq!(error, QuicError::Tls);
    assert_eq!(
        select_after_quic(Err(classify_quic(&error)), Identity::Valid),
        Selection::Stop(FailureClass::Certificate)
    );
}

#[tokio::test]
async fn reconnect_does_not_replay_uncertain_stream_opens() {
    let env = Env::new(limits(|_| {}), limits(|_| {}));
    let first = establish(&env).await;

    // An open whose delivery is uncertain: written, then the transport is lost.
    let mut uncertain = first.client.open().await.unwrap();
    uncertain.write_all(b"maybe delivered").await.unwrap();
    let _delivered = first.server.accept().await.unwrap();
    first.client_cancel.cancel(CloseReason::Unavailable);
    let mut buf = [0u8; 8];
    let read = timeout(5 * SECOND, uncertain.read(&mut buf)).await.unwrap();
    assert_eq!(
        stream_error(&read.unwrap_err()),
        StreamError::SessionClosed(CloseReason::Unavailable)
    );
    // The old session does not retry or reconnect on its own.
    assert_eq!(
        first.client.open().await.unwrap_err(),
        StreamError::SessionClosed(CloseReason::Unavailable)
    );

    // A fresh session starts empty: nothing from the old one is replayed into it.
    let second = establish(&env).await;
    assert_eq!(second.client.open_streams(), 0);
    assert_eq!(second.server.open_streams(), 0);
    assert!(
        timeout(Duration::from_millis(400), second.server.accept())
            .await
            .is_err()
    );
    assert_eq!(second.server.rejected_streams(), 0);

    // Only a deliberate new open reaches the new session, exactly once.
    let echo = spawn_echo(Arc::clone(&second.server));
    let mut s = second.client.open().await.unwrap();
    s.write_all(b"again").await.unwrap();
    s.shutdown().await.unwrap();
    let mut back = Vec::new();
    s.read_to_end(&mut back).await.unwrap();
    assert_eq!(back, b"again");
    echo.abort();
}

// ---------------------------------------------------------------------------------
// Streams

#[tokio::test]
async fn simultaneous_streams_are_independent_and_exact() {
    let env = Env::new(limits(|_| {}), limits(|_| {}));
    let pair = establish(&env).await;
    let echo = spawn_echo(Arc::clone(&pair.server));

    let mut tasks = Vec::new();
    for i in 0..24u32 {
        let client = Arc::clone(&pair.client);
        tasks.push(tokio::spawn(async move {
            let payload: Vec<u8> = (0..(1000 + i * 9000)).map(|b| (b % 251) as u8).collect();
            let mut s = client.open().await.unwrap();
            s.write_all(&payload).await.unwrap();
            s.shutdown().await.unwrap();
            let mut back = Vec::new();
            s.read_to_end(&mut back).await.unwrap();
            assert_eq!(back, payload);
        }));
    }
    for t in tasks {
        timeout(30 * SECOND, t).await.unwrap().unwrap();
    }
    // Every stream's permits were released.
    timeout(5 * SECOND, async {
        while pair.client.open_streams() != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    echo.abort();
}

#[tokio::test]
async fn one_blocked_stream_does_not_stall_unrelated_streams() {
    let env = Env::new(limits(|_| {}), limits(|_| {}));
    let pair = establish(&env).await;

    // The server never reads the first stream; every later one is echoed.
    let server = Arc::clone(&pair.server);
    let blocked_rx = tokio::spawn(async move {
        let blocked = server.accept().await.unwrap();
        let echo = spawn_echo(Arc::clone(&server));
        (blocked, echo)
    });
    let mut blocked = pair.client.open().await.unwrap();
    blocked.write_all(b"!").await.unwrap();
    let (_held, echo) = blocked_rx.await.unwrap();

    // Flood the blocked stream until its writer stalls on flow control.
    let chunk = vec![1u8; 8192];
    loop {
        if timeout(Duration::from_millis(300), blocked.write(&chunk))
            .await
            .is_err()
        {
            break;
        }
    }

    // Unrelated streams complete promptly while it stays stalled.
    let started = Instant::now();
    let mut tasks = Vec::new();
    for i in 0..6u8 {
        let client = Arc::clone(&pair.client);
        tasks.push(tokio::spawn(async move {
            let payload = vec![i; 200_000];
            let mut s = client.open().await.unwrap();
            s.write_all(&payload).await.unwrap();
            s.shutdown().await.unwrap();
            let mut back = Vec::new();
            s.read_to_end(&mut back).await.unwrap();
            assert_eq!(back, payload);
        }));
    }
    for t in tasks {
        timeout(10 * SECOND, t).await.unwrap().unwrap();
    }
    assert!(started.elapsed() < 10 * SECOND);
    assert!(
        timeout(Duration::from_millis(200), blocked.write(&chunk))
            .await
            .is_err(),
        "the blocked stream must still be blocked"
    );
    echo.abort();
}

#[tokio::test]
async fn half_close_leaves_the_other_direction_open() {
    let env = Env::new(limits(|_| {}), limits(|_| {}));
    let pair = establish(&env).await;
    let mut a = pair.client.open().await.unwrap();
    a.write_all(b"ping").await.unwrap();
    a.shutdown().await.unwrap();
    let mut b = pair.server.accept().await.unwrap();
    let mut got = Vec::new();
    b.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"ping");
    // The client finished sending; the server can still answer.
    b.write_all(b"pong").await.unwrap();
    b.shutdown().await.unwrap();
    let mut reply = Vec::new();
    a.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"pong");
}

#[tokio::test]
async fn peer_reset_surfaces_its_reason_and_drop_is_a_reset() {
    let env = Env::new(limits(|_| {}), limits(|_| {}));
    let pair = establish(&env).await;
    let mut a = pair.client.open().await.unwrap();
    a.write_all(b"x").await.unwrap();
    let mut b = pair.server.accept().await.unwrap();
    // Data sent before the reset is still ordered before it.
    let mut one = [0u8; 1];
    b.read_exact(&mut one).await.unwrap();
    b.reset(CloseReason::RouteGone);
    let mut buf = [0u8; 8];
    let read = timeout(5 * SECOND, a.read(&mut buf)).await.unwrap();
    assert_eq!(
        stream_error(&read.unwrap_err()),
        StreamError::Reset(CloseReason::RouteGone)
    );
    // The reset also stops the sending direction.
    let write = timeout(5 * SECOND, async {
        loop {
            if let Err(e) = a.write_all(&[0u8; 1024]).await {
                return e;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        stream_error(&write),
        StreamError::Reset(CloseReason::RouteGone)
    );
    // The local side of a reset fails too, with the reason it was reset for.
    assert_eq!(
        stream_error(&b.read(&mut buf).await.unwrap_err()),
        StreamError::Reset(CloseReason::RouteGone)
    );

    // Dropping an unfinished stream is a reset, never a clean end of stream.
    let mut c = pair.client.open().await.unwrap();
    c.write_all(b"partial").await.unwrap();
    let mut d = pair.server.accept().await.unwrap();
    drop(c);
    let mut all = Vec::new();
    let read = timeout(5 * SECOND, d.read_to_end(&mut all)).await.unwrap();
    assert_eq!(
        stream_error(&read.unwrap_err()),
        StreamError::Reset(CloseReason::Cancelled)
    );
    assert_eq!(all, b"partial");
}

#[tokio::test]
async fn per_session_stream_cap_refuses_excess_opens() {
    let l = limits(|c| {
        c.max_streams_per_session = 4;
        c.operation_timeout = SECOND;
    });
    let env = Env::new(l, l);
    let pair = establish(&env).await;
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(pair.client.open().await.unwrap());
    }
    assert_eq!(pair.client.open_streams(), 4);
    assert_eq!(
        pair.client.open().await.unwrap_err(),
        StreamError::LimitExceeded
    );
    drop(held.pop());
    assert_eq!(pair.client.open_streams(), 3);
    held.push(pair.client.open().await.unwrap());
}

#[tokio::test]
async fn host_wide_stream_cap_spans_sessions() {
    let l = limits(|c| {
        c.max_streams_per_session = 2;
        c.max_concurrent_streams = 3;
        c.operation_timeout = SECOND;
    });
    let env = Env::new(l, l);
    let first = establish(&env).await;
    let second = establish(&env).await;
    // Sessions on the same connector share the budget of 3, though each allows 2.
    let a = first.client.open().await.unwrap();
    let b = first.client.open().await.unwrap();
    let c = second.client.open().await.unwrap();
    assert_eq!(
        second.client.open().await.unwrap_err(),
        StreamError::LimitExceeded
    );
    drop(a);
    let _d = second.client.open().await.unwrap();
    drop((b, c));
}

#[tokio::test]
async fn excess_peer_streams_are_reset_and_counted() {
    let l = limits(|c| c.max_streams_per_session = 8);
    let env = Env::new(l, l);
    // The server's negotiated cap (2) is below what the transport would carry (8).
    let pair = establish_with(&env, 8, 2).await;
    let server = Arc::clone(&pair.server);
    let accepted = tokio::spawn(async move {
        let a = server.accept().await.unwrap();
        let b = server.accept().await.unwrap();
        // Keeps accepting (and refusing) until the session ends.
        let _ = server.accept().await;
        (a, b)
    });

    let mut open = Vec::new();
    for _ in 0..3 {
        let mut s = pair.client.open().await.unwrap();
        s.write_all(b"x").await.unwrap();
        open.push(s);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let mut buf = [0u8; 4];
    let read = timeout(5 * SECOND, open[2].read(&mut buf)).await.unwrap();
    assert_eq!(
        stream_error(&read.unwrap_err()),
        StreamError::Reset(CloseReason::LimitExceeded)
    );
    assert_eq!(pair.server.rejected_streams(), 1);
    assert_eq!(pair.server.open_streams(), 2);
    pair.client_cancel.cancel(CloseReason::Normal);
    let _ = timeout(5 * SECOND, accepted).await;
}

// ---------------------------------------------------------------------------------
// Limits and backpressure

#[test]
fn the_queue_cap_bounds_the_stream_count() {
    // Yamux fixes every stream's initial window at 256 KiB, so the queue cap, not just
    // `max_streams_per_session`, decides how many streams fit. One stream is the control
    // stream and one is headroom.
    assert_eq!(effective_stream_cap(&Limits::default()), Ok(14));
    for (queued, per_session, expected) in [
        (768 << 10, 128, 1),
        (1 << 20, 128, 2),
        (1 << 20, 1, 1),
        (16 << 20, 32, 32),
        (16 << 20, 128, 62),
        (1 << 30, 65_536, 4094),
    ] {
        let l = Limits::new(LimitsConfig {
            max_queued_bytes: queued,
            max_streams_per_session: per_session,
            max_concurrent_streams: 65_536,
            ..LimitsConfig::default()
        })
        .unwrap();
        assert_eq!(
            effective_stream_cap(&l),
            Ok(expected),
            "{queued} {per_session}"
        );
    }
    let too_small = Limits::new(LimitsConfig {
        max_queued_bytes: 512 << 10,
        max_stream_frame_bytes: 16 << 10,
        ..LimitsConfig::default()
    })
    .unwrap();
    assert!(matches!(
        effective_stream_cap(&too_small),
        Err(WssError::Config(_))
    ));
    assert!(matches!(
        WssConnector::new(
            &TrustRoot::from_der(pki().cert).unwrap(),
            too_small,
            StreamBudget::host(&too_small)
        ),
        Err(WssError::Config(_))
    ));
}

#[tokio::test]
async fn the_ceiling_limits_still_establish_a_session() {
    // The largest stream count the library can be configured for must not trip its
    // window-versus-stream assertions.
    let l = limits(|c| {
        c.max_queued_bytes = 1 << 30;
        c.max_streams_per_session = 65_536;
        c.max_concurrent_streams = 65_536;
    });
    let env = Env::new(l, l);
    let pair = establish_with(&env, 4094, 4094).await;
    let echo = spawn_echo(Arc::clone(&pair.server));
    let mut s = pair.client.open().await.unwrap();
    s.write_all(b"ok").await.unwrap();
    s.shutdown().await.unwrap();
    let mut back = Vec::new();
    s.read_to_end(&mut back).await.unwrap();
    assert_eq!(back, b"ok");
    echo.abort();
}

#[tokio::test]
async fn queue_cap_bounds_unread_bytes_and_stream_count() {
    let l = limits(|c| {
        c.max_queued_bytes = 1 << 20;
        c.max_streams_per_session = 64;
        c.operation_timeout = SECOND;
    });
    let cap = effective_stream_cap(&l).unwrap();
    assert_eq!(cap, 2);
    let env = Env::new(l, l);
    let pair = establish_with(&env, cap, cap).await;

    // Fill every stream's receive window: nothing is read on the other side.
    let chunk = vec![5u8; 4096];
    let mut total = 0usize;
    let mut streams = Vec::new();
    for _ in 0..cap {
        let mut tx = pair.client.open().await.unwrap();
        tx.write_all(b"!").await.unwrap();
        total += 1;
        loop {
            match timeout(Duration::from_millis(300), tx.write(&chunk)).await {
                Ok(Ok(n)) => total += n,
                Ok(Err(e)) => panic!("unexpected write error: {e:?}"),
                Err(_) => break,
            }
            assert!(
                total <= l.max_queued_bytes() as usize,
                "queue cap exceeded: {total} bytes accepted"
            );
        }
        streams.push(tx);
    }
    assert!(total > cap as usize);
    // Streams beyond the cap are refused locally instead of queueing.
    assert_eq!(
        pair.client.open().await.unwrap_err(),
        StreamError::LimitExceeded
    );
    drop(streams);
}

#[tokio::test]
async fn queued_bytes_are_bounded_and_writers_resume_when_read() {
    let l = limits(|c| {
        c.max_queued_bytes = 1 << 20;
        c.max_stream_frame_bytes = 16 * 1024;
    });
    let env = Env::new(l, l);
    let pair = establish(&env).await;
    let mut tx = pair.client.open().await.unwrap();
    tx.write_all(b"!").await.unwrap();
    let mut rx = pair.server.accept().await.unwrap();

    // The reader does not read: the writer must stall within the queue bound.
    let chunk = vec![7u8; 4096];
    let mut written = 1usize;
    loop {
        match timeout(Duration::from_millis(300), tx.write(&chunk)).await {
            Ok(Ok(n)) => written += n,
            Ok(Err(e)) => panic!("unexpected write error: {e:?}"),
            Err(_) => break,
        }
        assert!(
            written <= l.max_queued_bytes() as usize,
            "unbounded queue: {written} bytes accepted"
        );
    }
    assert!(written > 1);

    // Draining the reader lets the writer continue; every byte arrives in order.
    let reader = tokio::spawn(async move {
        let mut got = Vec::new();
        rx.read_to_end(&mut got).await.unwrap();
        got
    });
    let tail = vec![9u8; 1_000_000];
    tx.write_all(&tail).await.unwrap();
    tx.shutdown().await.unwrap();
    let got = timeout(20 * SECOND, reader).await.unwrap().unwrap();
    assert_eq!(got.len(), written + tail.len());
    assert!(got[..written - 1].iter().skip(1).all(|b| *b == 7));
    assert!(got[written..].iter().all(|b| *b == 9));
}

#[tokio::test]
async fn a_write_that_never_progresses_times_out() {
    let l = limits(|c| {
        c.max_queued_bytes = 1 << 20;
        c.max_stream_frame_bytes = 8 * 1024;
        c.operation_timeout = Duration::from_millis(400);
    });
    let env = Env::new(l, l);
    let pair = establish(&env).await;
    let mut tx = pair.client.open().await.unwrap();
    tx.write_all(b"!").await.unwrap();
    let _rx = pair.server.accept().await.unwrap();
    let started = Instant::now();
    let err = timeout(10 * SECOND, tx.write_all(&vec![1u8; 4 << 20]))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(stream_error(&err), StreamError::Timeout);
    assert!(started.elapsed() < 5 * SECOND);
}

// ---------------------------------------------------------------------------------
// Frames the peer must not send

async fn serve_one_session(env: &Env) -> (WebSocketStream<RawTls>, WssSession) {
    let (ws, pending) = tokio::join!(
        async {
            raw_ws(env.addr, &env.pki, &good_uri(), &[], Some(wss::SUBPROTOCOL))
                .await
                .unwrap()
        },
        env.listener.accept()
    );
    let pending = pending.unwrap();
    let current = CurrentGeneration::new(generation(1));
    let (adm, trigger) = admission(&pending, &env.server_limits, 8, &current);
    std::mem::forget(trigger); // keep the session alive: a dropped trigger cancels it
    (ws, pending.bind(adm).unwrap())
}

/// A valid Yamux ping header: version 0, type 2, flags SYN, stream 0, opaque 0.
const YAMUX_PING: [u8; 12] = [0, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];

#[tokio::test]
async fn text_frames_are_rejected_and_binary_frames_are_not() {
    let env = Env::new(limits(|_| {}), limits(|_| {}));

    // Positive control: the same bytes as a binary message keep the session alive.
    let (mut ws, session) = serve_one_session(&env).await;
    ws.send(Message::Binary(YAMUX_PING.to_vec().into()))
        .await
        .unwrap();
    assert!(
        timeout(Duration::from_millis(500), session.closed())
            .await
            .is_err()
    );

    // As a text message they are a protocol violation.
    let (mut ws, session) = serve_one_session(&env).await;
    let text = std::str::from_utf8(&YAMUX_PING).unwrap().to_owned();
    ws.send(Message::Text(text.into())).await.unwrap();
    assert_eq!(
        timeout(5 * SECOND, session.closed()).await.unwrap(),
        CloseReason::ProtocolError
    );
    // The peer was told: a close frame (or the end of the connection) follows.
    let ended = timeout(5 * SECOND, async {
        loop {
            match ws.next().await {
                // Yamux's own pings and window updates may precede the close.
                Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Binary(_))) => continue,
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return true,
                Some(Ok(_)) => return false,
            }
        }
    })
    .await
    .unwrap();
    assert!(ended);
}

#[tokio::test]
async fn oversized_and_malformed_messages_are_rejected() {
    let env = Env::new(limits(|_| {}), limits(|_| {}));

    // Larger than the message bound: refused by the WebSocket library's limit.
    let (mut ws, session) = serve_one_session(&env).await;
    let _ = ws.send(Message::Binary(vec![0u8; 1 << 20].into())).await;
    assert_eq!(
        timeout(5 * SECOND, session.closed()).await.unwrap(),
        CloseReason::ProtocolError
    );

    // Within the bound but not Yamux: a protocol violation too.
    let (mut ws, session) = serve_one_session(&env).await;
    ws.send(Message::Binary(vec![0xFFu8; 64].into()))
        .await
        .unwrap();
    assert_eq!(
        timeout(5 * SECOND, session.closed()).await.unwrap(),
        CloseReason::ProtocolError
    );
}

#[tokio::test]
async fn pre_bind_peers_get_one_control_stream_and_nothing_else() {
    let env = Env::new(limits(|_| {}), limits(|_| {}));
    let (cp, sp) = env.pending().await;
    let mut control = cp.control().await.unwrap();
    control.write_all(b"hello").await.unwrap();
    let mut server_control = sp.control().await.unwrap();
    let mut hello = [0u8; 5];
    server_control.read_exact(&mut hello).await.unwrap();
    // The control stream is single use.
    assert_eq!(cp.control().await.unwrap_err(), WssError::ControlTaken);
    assert_eq!(sp.control().await.unwrap_err(), WssError::ControlTaken);

    // The client binds first and opens data streams while the server is still pending
    // (it is not yet admitted): every one is refused and none surfaces.
    let current = CurrentGeneration::new(generation(1));
    let (ca, _ct) = admission(&cp, &env.client_limits, 8, &current);
    let client = cp.bind(ca).unwrap();
    let mut extra = Vec::new();
    for _ in 0..2 {
        let mut s = client.open().await.unwrap();
        s.write_all(b"early").await.unwrap();
        extra.push(s);
    }
    let mut buf = [0u8; 4];
    for s in &mut extra {
        let read = timeout(5 * SECOND, s.read(&mut buf)).await.unwrap();
        assert_eq!(
            stream_error(&read.unwrap_err()),
            StreamError::Reset(CloseReason::ProtocolError)
        );
    }

    let (sa, _st) = admission(&sp, &env.server_limits, 8, &current);
    let server = sp.bind(sa).unwrap();
    assert_eq!(server.rejected_streams(), 2);
    assert!(
        timeout(Duration::from_millis(300), server.accept())
            .await
            .is_err()
    );
    assert_eq!(server.open_streams(), 0);

    // After admission data streams work in both directions.
    let server = Arc::new(server);
    let echo = spawn_echo(Arc::clone(&server));
    let mut s = client.open().await.unwrap();
    s.write_all(b"data").await.unwrap();
    s.shutdown().await.unwrap();
    let mut back = Vec::new();
    s.read_to_end(&mut back).await.unwrap();
    assert_eq!(back, b"data");
    echo.abort();
    drop(control);
}

// ---------------------------------------------------------------------------------
// Loss, deadlines, close and cancellation

#[tokio::test]
async fn graceful_close_reports_its_reason_to_the_peer() {
    let env = Env::new(limits(|_| {}), limits(|_| {}));
    let pair = establish(&env).await;
    assert_eq!(
        timeout(5 * SECOND, pair.server.close(CloseReason::Superseded))
            .await
            .unwrap(),
        Ok(())
    );
    assert_eq!(
        timeout(5 * SECOND, pair.client.closed()).await.unwrap(),
        CloseReason::Superseded
    );
    assert_eq!(
        pair.client.open().await.unwrap_err(),
        StreamError::SessionClosed(CloseReason::Superseded)
    );
    assert_eq!(
        pair.server.open().await.unwrap_err(),
        StreamError::SessionClosed(CloseReason::Superseded)
    );
}

#[tokio::test]
async fn a_dead_peer_times_out_and_a_quiet_live_peer_does_not() {
    let l = limits(|c| {
        c.max_streams_per_session = 4;
        c.idle_timeout = Duration::from_millis(900);
    });
    let env = Env::new(l, l);

    // Quiet for more than two idle periods, but pings keep it alive.
    let pair = establish(&env).await;
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let echo = spawn_echo(Arc::clone(&pair.server));
    let mut s = pair.client.open().await.unwrap();
    s.write_all(b"alive").await.unwrap();
    s.shutdown().await.unwrap();
    let mut back = Vec::new();
    s.read_to_end(&mut back).await.unwrap();
    assert_eq!(back, b"alive");
    echo.abort();

    // Behind a relay that goes silent, both sides notice within the idle deadline.
    let relay = relay(env.addr).await;
    let (cp, sp) = env.pending_via(relay.addr).await;
    let pair = bind_pair(&env, cp, sp, 4, 4);
    let mut writer = pair.client.open().await.unwrap();
    writer.write_all(b"x").await.unwrap();
    let _accepted = pair.server.accept().await.unwrap();
    relay.blackhole.store(true, Ordering::Release);
    let started = Instant::now();
    assert_eq!(
        timeout(10 * SECOND, pair.client.closed()).await.unwrap(),
        CloseReason::Timeout
    );
    assert_eq!(
        timeout(10 * SECOND, pair.server.closed()).await.unwrap(),
        CloseReason::Timeout
    );
    assert!(started.elapsed() < 5 * SECOND);
    // A write blocked by flow control fails when the connection is lost.
    let err = timeout(10 * SECOND, writer.write_all(&vec![1u8; 4 << 20]))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(
        stream_error(&err),
        StreamError::SessionClosed(CloseReason::Timeout)
    );
}

#[tokio::test]
async fn cancellation_closes_streams_and_cleanup_completes_within_the_deadline() {
    let l = limits(|c| c.operation_timeout = Duration::from_millis(500));
    let env = Env::new(l, l);
    let pair = establish(&env).await;
    let mut a = pair.client.open().await.unwrap();
    a.write_all(b"x").await.unwrap();
    let mut b = pair.server.accept().await.unwrap();

    let started = Instant::now();
    pair.server_cancel.cancel(CloseReason::Revoked);
    let mut rest = Vec::new();
    let read = timeout(5 * SECOND, b.read_to_end(&mut rest)).await.unwrap();
    assert_eq!(
        stream_error(&read.unwrap_err()),
        StreamError::SessionClosed(CloseReason::Revoked)
    );
    assert_eq!(
        timeout(5 * SECOND, pair.client.closed()).await.unwrap(),
        CloseReason::Revoked
    );
    assert!(started.elapsed() < 3 * SECOND);
    // A later cancellation cannot change the first reason.
    pair.server_cancel.cancel(CloseReason::Normal);

    // An owner still holding a stream blocks cleanup only until the deadline.
    let started = Instant::now();
    assert_eq!(
        pair.server.close(CloseReason::Revoked).await,
        Err(StreamError::Timeout)
    );
    assert!(started.elapsed() < 3 * SECOND);
    drop(b);
    assert_eq!(pair.server.close(CloseReason::Revoked).await, Ok(()));
    assert_eq!(pair.server.open_streams(), 0);
}

#[tokio::test]
async fn dropping_the_cancel_trigger_cancels_the_session() {
    let env = Env::new(limits(|_| {}), limits(|_| {}));
    let pair = establish(&env).await;
    drop(pair.client_cancel);
    assert_eq!(
        timeout(5 * SECOND, pair.client.closed()).await.unwrap(),
        CloseReason::Cancelled
    );
    assert_eq!(
        timeout(5 * SECOND, pair.server.closed()).await.unwrap(),
        CloseReason::Cancelled
    );
}

#[tokio::test]
async fn listener_close_stops_accepting_and_drains() {
    let env = Env::new(limits(|_| {}), limits(|_| {}));
    let pair = establish(&env).await;
    env.listener.close(CloseReason::Unavailable).await.unwrap();
    assert_eq!(
        timeout(5 * SECOND, pair.client.closed()).await.unwrap(),
        CloseReason::Unavailable
    );
    assert!(
        env.connector
            .connect(env.addr, "localhost", &authority())
            .await
            .is_err()
    );
    drop(pair.server);
}

#[tokio::test]
async fn management_authority_accepts_only_plain_host_and_port() {
    for good in [
        "manage.test",
        "manage.test:7000",
        "A.Example.COM:443",
        "a-b.c",
    ] {
        assert!(ManagementAuthority::parse(good).is_ok(), "{good}");
    }
    for bad in [
        "",
        ":80",
        "host:",
        "host:0",
        "host:65536",
        "host:80:81",
        "user@host",
        "host/path",
        "host?x",
        "ho st",
        "*.example.test",
        "-a.test",
        "a..test",
        "[::1]:80",
        "host\r\nX: y",
    ] {
        assert!(
            matches!(ManagementAuthority::parse(bad), Err(WssError::Config(_))),
            "{bad:?}"
        );
    }
    // Host matching is case-insensitive and exact otherwise.
    let env = Env::new(limits(|_| {}), limits(|_| {}));
    let upper = ManagementAuthority::parse("MANAGE.test:7000").unwrap();
    let (c, s) = tokio::join!(
        env.connector.connect(env.addr, "localhost", &upper),
        env.listener.accept()
    );
    let _ = (c.unwrap(), s.unwrap());
}

// ---------------------------------------------------------------------------------
// Exposure

#[tokio::test]
async fn credentials_and_peer_details_are_absent_from_debug_and_errors() {
    let env = Env::new(limits(|_| {}), limits(|_| {}));
    let server_tls = tls(&env.pki);
    let root = TrustRoot::from_der(env.pki.cert.clone()).unwrap();
    let (cp, _sp) = env.pending().await;
    let binding = cp.channel_binding(session_id()).unwrap();
    let current = CurrentGeneration::new(generation(1));
    let (adm, _t) = admission(&cp, &env.client_limits, 8, &current);

    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let mut shown = vec![
        format!("{server_tls:?}"),
        format!("{root:?}"),
        format!("{binding:?}"),
        format!("{adm:?}"),
        format!("{cp:?}"),
        format!("{:?}", env.listener),
        format!("{:?}", env.connector),
        format!("{:?}", authority()),
        format!("{:?}", WssOptions::default()),
    ];
    let session = cp.bind(adm).unwrap();
    shown.push(format!("{session:?}"));
    let stream: WssStream = session.open().await.unwrap();
    shown.push(format!("{stream:?}"));
    for e in [
        WssError::Tls,
        WssError::Upgrade,
        WssError::Unavailable,
        WssError::BindingMismatch,
        WssError::Config("x"),
    ] {
        shown.push(format!("{e} {e:?}"));
    }
    for text in shown {
        for secret in [&env.pki.key[..], &env.pki.cert[..], &binding.as_bytes()[..]] {
            assert!(
                !text.contains(&hex(&secret[..16])),
                "leaked bytes in {text}"
            );
            assert!(
                !text.contains(&format!("{:?}", &secret[..16])),
                "leaked bytes in {text}"
            );
        }
        assert!(!text.contains("localhost"), "leaked a host in {text}");
        assert!(
            !text.contains("manage.test"),
            "leaked an authority in {text}"
        );
        assert!(!text.contains("127.0.0.1"), "leaked an address in {text}");
    }
}

// ---------------------------------------------------------------------------------
// Supersession

#[tokio::test]
async fn a_superseded_session_closes_promptly_and_delivers_nothing_more() {
    let env = Env::new(limits(|_| {}), limits(|_| {}));

    // Idle session.
    let idle = establish(&env).await;
    idle.current.advance(generation(2));
    for session in [&idle.client, &idle.server] {
        assert_eq!(
            timeout(2 * SECOND, session.closed()).await.unwrap(),
            CloseReason::Superseded
        );
    }

    // Session with an active stream.
    let busy = establish(&env).await;
    let mut tx = busy.client.open().await.unwrap();
    tx.write_all(b"a").await.unwrap();
    let mut rx = busy.server.accept().await.unwrap();
    let mut one = [0u8; 1];
    rx.read_exact(&mut one).await.unwrap();
    busy.current.advance(generation(2));
    assert_eq!(
        timeout(2 * SECOND, busy.server.closed()).await.unwrap(),
        CloseReason::Superseded
    );
    let _ = tx.write_all(b"late").await;
    // Whatever the writer observed, the reader gets no more bytes.
    let mut got = [0u8; 8];
    let read = rx.read(&mut got).await;
    assert_eq!(
        stream_error(&read.unwrap_err()),
        StreamError::SessionClosed(CloseReason::Superseded)
    );
}

#[tokio::test]
async fn accept_refuses_peer_streams_once_the_generation_is_stale() {
    let env = Env::new(limits(|_| {}), limits(|_| {}));
    let pair = establish(&env).await;
    let mut tx = pair.client.open().await.unwrap();
    tx.write_all(b"x").await.unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    // Only the peer opened a stream; no local open() runs. The watcher has not had a
    // chance to run yet, so accept itself must refuse.
    pair.current.advance(generation(2));
    assert_eq!(
        pair.server.accept().await.err(),
        Some(StreamError::SessionClosed(CloseReason::Superseded))
    );
}
