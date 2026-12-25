//! R02 behavior tests: real loopback QUIC with generated ephemeral certificates. No
//! network, DNS, Compose or Bunny credentials. A05 is replaced by synthetic admissions.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use carrothole::Endpoint;
use carrothole::quic::{
    AdmittedSession, CancelTrigger, CurrentGeneration, PendingConnection, QuicConnector, QuicError,
    QuicListener, QuicOptions, QuicSession, ServerTls, StreamBudget, TrustRoot, cancel_pair,
};
use carrothole::stream::{ReliableSession, ReliableStream, StreamError};
use carrothole::transport::{
    AdmitError, Capabilities, CloseReason, Generation, Limits, LimitsConfig, RouteId, RouteLease,
    SessionId, Transport,
};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tokio::time::timeout;

const SECOND: Duration = Duration::from_secs(1);

fn limits(f: impl FnOnce(&mut LimitsConfig)) -> Limits {
    let mut config = LimitsConfig::default();
    f(&mut config);
    Limits::new(config).expect("valid limits")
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

struct Env {
    listener: QuicListener,
    connector: QuicConnector,
    addr: SocketAddr,
    server_limits: Limits,
    client_limits: Limits,
}

impl Env {
    fn new(server_limits: Limits, client_limits: Limits) -> Self {
        let p = pki();
        Self::build(&p, &p, server_limits, client_limits, QuicOptions::default())
    }

    fn with_options(limits: Limits, options: QuicOptions) -> Self {
        let p = pki();
        Self::build(&p, &p, limits, limits, options)
    }

    /// `server` identity served; `trusted` is the only root the client accepts.
    fn with(server: &Pki, trusted: &Pki, server_limits: Limits, client_limits: Limits) -> Self {
        Self::build(
            server,
            trusted,
            server_limits,
            client_limits,
            QuicOptions::default(),
        )
    }

    fn build(
        server: &Pki,
        trusted: &Pki,
        server_limits: Limits,
        client_limits: Limits,
        options: QuicOptions,
    ) -> Self {
        let listener = QuicListener::bind_loopback(
            0,
            &tls(server),
            server_limits,
            StreamBudget::host(&server_limits),
            options,
        )
        .unwrap();
        let connector = QuicConnector::new(
            &TrustRoot::from_der(trusted.cert.clone()).unwrap(),
            client_limits,
            StreamBudget::host(&client_limits),
            options,
        )
        .unwrap();
        let addr = listener.local_addr().unwrap();
        Self {
            listener,
            connector,
            addr,
            server_limits,
            client_limits,
        }
    }

    async fn pending(&self) -> (PendingConnection, PendingConnection) {
        self.pending_via(self.addr).await
    }

    async fn pending_via(&self, addr: SocketAddr) -> (PendingConnection, PendingConnection) {
        let (client, server) = tokio::join!(
            self.connector.connect(addr, "localhost"),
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
    let caps = Capabilities::new(Transport::Quic, false).unwrap();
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
    client: Arc<QuicSession>,
    server: Arc<QuicSession>,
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
fn spawn_echo(server: Arc<QuicSession>) -> JoinHandle<()> {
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

/// A loopback UDP relay that can silently drop everything: abrupt connection loss.
struct Relay {
    addr: SocketAddr,
    blackhole: Arc<AtomicBool>,
    _task: JoinHandle<()>,
}

async fn relay(server: SocketAddr) -> Relay {
    relay_limited(server, usize::MAX).await
}

/// Forwards only the first `max_forward` client packets, then silently drops the rest.
async fn relay_limited(server: SocketAddr, max_forward: usize) -> Relay {
    let front = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let back = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    back.connect(server).await.unwrap();
    let addr = front.local_addr().unwrap();
    let blackhole = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&blackhole);
    let task = tokio::spawn(async move {
        let mut client = None;
        let mut sent = 0usize;
        let (mut a, mut b) = ([0u8; 2048], [0u8; 2048]);
        loop {
            tokio::select! {
                r = front.recv_from(&mut a) => if let Ok((n, from)) = r {
                    client = Some(from);
                    if !flag.load(Ordering::Acquire) && sent < max_forward {
                        sent += 1;
                        let _ = back.send(&a[..n]).await;
                    }
                },
                r = back.recv(&mut b) => if let Ok(n) = r
                    && let (false, Some(c)) = (flag.load(Ordering::Acquire), client)
                {
                    let _ = front.send_to(&b[..n], c).await;
                },
            }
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
async fn generated_cert_handshake_binds_and_carries_data() {
    let env = Env::new(Limits::default(), Limits::default());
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
    let env = Env::with(&served, &other, Limits::default(), Limits::default());
    let err = env
        .connector
        .connect(env.addr, "localhost")
        .await
        .unwrap_err();
    assert_eq!(err, QuicError::Tls);

    // The right root but the wrong name is rejected too.
    let env = Env::with(&served, &served, Limits::default(), Limits::default());
    let err = env
        .connector
        .connect(env.addr, "wrong.example")
        .await
        .unwrap_err();
    assert_eq!(err, QuicError::Tls);

    assert!(matches!(
        TrustRoot::from_der(vec![1, 2, 3]),
        Err(QuicError::Config(_))
    ));
}

#[tokio::test]
async fn admission_from_another_connection_or_session_is_rejected() {
    let env = Env::new(Limits::default(), Limits::default());
    let (c1, s1) = env.pending().await;
    let (c2, s2) = env.pending().await;
    let current = CurrentGeneration::new(generation(1));

    // Binding earned on connection 2 offered on connection 1.
    let (mut adm, _t) = admission(&c1, &env.client_limits, 8, &current);
    adm.channel_binding = c2.channel_binding(session_id()).unwrap();
    assert_eq!(c1.bind(adm).unwrap_err(), QuicError::BindingMismatch);

    // Same connection, but the admission names a different session.
    let (mut adm, _t) = admission(&s2, &env.server_limits, 8, &current);
    adm.session = SessionId::new([9; 16]).unwrap();
    assert_eq!(s2.bind(adm).unwrap_err(), QuicError::BindingMismatch);

    // The rejected client connection is closed, so the peer's pending side cannot bind.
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
    let env = Env::new(Limits::default(), Limits::default());
    let (cp, sp) = env.pending().await;
    let current = CurrentGeneration::new(generation(1));
    current.advance(generation(2));
    let (adm, _t) = admission(&cp, &env.client_limits, 8, &current);
    assert_eq!(cp.bind(adm).unwrap_err(), QuicError::StaleGeneration);
    let (adm, _t) = admission(&sp, &env.server_limits, 8, &current);
    assert_eq!(sp.bind(adm).unwrap_err(), QuicError::StaleGeneration);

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
    let env = Env::new(Limits::default(), Limits::default());
    let (cp, _sp) = env.pending().await;
    let current = CurrentGeneration::new(generation(1));
    let (mut adm, _t) = admission(&cp, &env.client_limits, 8, &current);
    adm.expires_at = Instant::now();
    assert_eq!(cp.bind(adm).unwrap_err(), QuicError::Expired);
}

#[tokio::test]
async fn negotiation_must_be_quic_bound_and_consistent() {
    let env = Env::new(Limits::default(), Limits::default());
    let current = CurrentGeneration::new(generation(1));
    let l = env.client_limits;

    let (cp, _sp) = env.pending().await;
    let (mut adm, _t) = admission(&cp, &l, 8, &current);
    let wss = Capabilities::new(Transport::Wss, false).unwrap();
    adm.negotiated = wss.negotiate(&wss).unwrap().with_ack(&l, 8, 0).unwrap();
    assert_eq!(cp.bind(adm).unwrap_err(), QuicError::TransportMismatch);

    let (cp, _sp) = env.pending().await;
    let (mut adm, _t) = admission(&cp, &l, 8, &current);
    let quic = Capabilities::new(Transport::Quic, false).unwrap();
    adm.negotiated = quic.negotiate(&quic).unwrap();
    assert_eq!(cp.bind(adm).unwrap_err(), QuicError::Unbound);

    let (cp, _sp) = env.pending().await;
    let (mut adm, _t) = admission(&cp, &l, 8, &current);
    let dgram = Capabilities::new(Transport::Quic, true).unwrap();
    adm.negotiated = dgram
        .negotiate(&dgram)
        .unwrap()
        .with_ack(&l, 8, 1200)
        .unwrap();
    assert_eq!(cp.bind(adm).unwrap_err(), QuicError::DatagramsUnsupported);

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
        QuicError::Leases(AdmitError::DuplicateRoute)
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
    assert_eq!(sp.bind(adm).unwrap_err(), QuicError::HandshakeTimeout);
}

#[tokio::test]
async fn stalled_handshake_times_out() {
    let short = limits(|c| c.handshake_timeout = Duration::from_millis(300));
    let env = Env::new(short, short);
    let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let started = Instant::now();
    let err = env
        .connector
        .connect(blackhole.local_addr().unwrap(), "localhost")
        .await
        .unwrap_err();
    assert_eq!(err, QuicError::HandshakeTimeout);
    assert!(started.elapsed() < 5 * SECOND);
}

// ---------------------------------------------------------------------------------
// Streams

#[tokio::test]
async fn simultaneous_streams_are_independent_and_exact() {
    let env = Env::new(Limits::default(), Limits::default());
    let pair = establish(&env).await;
    let echo = spawn_echo(Arc::clone(&pair.server));

    let mut tasks = Vec::new();
    for i in 0..32u32 {
        let client = Arc::clone(&pair.client);
        tasks.push(tokio::spawn(async move {
            let payload: Vec<u8> = (0..(1000 + i * 700)).map(|b| (b % 251) as u8).collect();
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
async fn half_close_leaves_the_other_direction_open() {
    let env = Env::new(Limits::default(), Limits::default());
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
    let env = Env::new(Limits::default(), Limits::default());
    let pair = establish(&env).await;
    let mut a = pair.client.open().await.unwrap();
    a.write_all(b"x").await.unwrap();
    let mut b = pair.server.accept().await.unwrap();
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
}

#[tokio::test]
async fn per_session_stream_cap_refuses_excess_opens() {
    let l = limits(|c| {
        c.max_streams_per_session = 4;
        c.max_concurrent_streams = 64;
        c.operation_timeout = SECOND;
    });
    let env = Env::new(l, l);
    let pair = establish(&env).await;
    // The peer must keep accepting so its stream credit is replenished.
    let server = Arc::clone(&pair.server);
    let drain = tokio::spawn(async move { while server.accept().await.is_ok() {} });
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
    drain.abort();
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
    // The server's negotiated cap (2) is below what the wire would allow (8).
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
// Backpressure

#[tokio::test]
async fn queued_bytes_are_bounded_and_writers_resume_when_read() {
    let l = limits(|c| {
        c.max_queued_bytes = 64 * 1024;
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
            written <= l.max_queued_bytes() as usize + 4096,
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
    let tail = vec![9u8; 100_000];
    tx.write_all(&tail).await.unwrap();
    tx.shutdown().await.unwrap();
    let got = timeout(10 * SECOND, reader).await.unwrap().unwrap();
    assert_eq!(got.len(), written + tail.len());
    assert!(got[written..].iter().all(|b| *b == 9));
}

#[tokio::test]
async fn a_write_that_never_progresses_times_out() {
    let l = limits(|c| {
        c.max_queued_bytes = 32 * 1024;
        c.max_stream_frame_bytes = 8 * 1024;
        c.operation_timeout = Duration::from_millis(400);
    });
    let env = Env::new(l, l);
    let pair = establish(&env).await;
    let mut tx = pair.client.open().await.unwrap();
    tx.write_all(b"!").await.unwrap();
    let _rx = pair.server.accept().await.unwrap();
    let started = Instant::now();
    let err = timeout(10 * SECOND, tx.write_all(&vec![1u8; 1 << 20]))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(stream_error(&err), StreamError::Timeout);
    assert!(started.elapsed() < 5 * SECOND);
}

// ---------------------------------------------------------------------------------
// Loss, close and cancellation

#[tokio::test]
async fn graceful_close_reports_its_reason_to_the_peer() {
    let env = Env::new(Limits::default(), Limits::default());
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
async fn connection_loss_during_write_is_reported() {
    let l = limits(|c| {
        c.max_streams_per_session = 2;
        c.idle_timeout = Duration::from_millis(600);
    });
    let env = Env::new(l, l);
    let relay = relay(env.addr).await;
    let (cp, sp) = env.pending_via(relay.addr).await;
    let pair = bind_pair(&env, cp, sp, 2, 2);

    let mut writer = pair.client.open().await.unwrap();
    writer.write_all(b"x").await.unwrap();
    let _accepted = pair.server.accept().await.unwrap();

    relay.blackhole.store(true, Ordering::Release);

    // A write blocked by flow control fails when the connection is lost.
    let err = timeout(10 * SECOND, writer.write_all(&vec![1u8; 4 << 20]))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(
        stream_error(&err),
        StreamError::SessionClosed(CloseReason::Timeout)
    );
    assert_eq!(
        timeout(10 * SECOND, pair.server.closed()).await.unwrap(),
        CloseReason::Timeout
    );
}

#[tokio::test]
async fn open_waiting_for_peer_credit_fails_when_the_connection_is_lost() {
    // Server grants 2 streams on the wire; the client's own cap is 8.
    let server_limits = limits(|c| {
        c.max_streams_per_session = 2;
        c.idle_timeout = Duration::from_millis(600);
    });
    let client_limits = limits(|c| {
        c.max_streams_per_session = 8;
        c.idle_timeout = Duration::from_millis(600);
    });
    let env = Env::new(server_limits, client_limits);
    let relay = relay(env.addr).await;
    let (cp, sp) = env.pending_via(relay.addr).await;
    let pair = bind_pair(&env, cp, sp, 8, 2);

    let mut a = pair.client.open().await.unwrap();
    a.write_all(b"x").await.unwrap();
    let mut b = pair.client.open().await.unwrap();
    b.write_all(b"x").await.unwrap();
    // The wire grants the server's cap plus the control stream (3); a third stream is
    // queued at the server, unaccepted, so no credit comes back.
    let mut c = pair.client.open().await.unwrap();
    c.write_all(b"x").await.unwrap();
    let _sa = pair.server.accept().await.unwrap();
    let _sb = pair.server.accept().await.unwrap();

    relay.blackhole.store(true, Ordering::Release);
    let started = Instant::now();
    let err = timeout(10 * SECOND, pair.client.open())
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(err, StreamError::SessionClosed(CloseReason::Timeout));
    assert!(started.elapsed() < 5 * SECOND);
}

#[tokio::test]
async fn cancellation_closes_streams_and_cleanup_completes_within_the_deadline() {
    let l = limits(|c| c.operation_timeout = Duration::from_millis(500));
    let env = Env::new(l, l);
    let pair = establish(&env).await;
    let mut a = pair.client.open().await.unwrap();
    a.write_all(b"x").await.unwrap();
    let mut b = pair.server.accept().await.unwrap();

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
    let env = Env::new(Limits::default(), Limits::default());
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
    let env = Env::new(Limits::default(), Limits::default());
    let pair = establish(&env).await;
    env.listener.close(CloseReason::Unavailable).await.unwrap();
    assert_eq!(
        timeout(5 * SECOND, pair.client.closed()).await.unwrap(),
        CloseReason::Unavailable
    );
    drop(pair.server);
}

// ---------------------------------------------------------------------------------
// Exposure

#[tokio::test]
async fn credentials_and_peer_details_are_absent_from_debug_and_errors() {
    let p = pki();
    let server_tls = tls(&p);
    let root = TrustRoot::from_der(p.cert.clone()).unwrap();
    let env = Env::new(Limits::default(), Limits::default());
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
    ];
    let session = cp.bind(adm).unwrap();
    shown.push(format!("{session:?}"));
    shown.push(format!("{:?}", session.open().await.unwrap()));
    for e in [
        QuicError::Tls,
        QuicError::Handshake,
        QuicError::BindingMismatch,
        QuicError::Config("x"),
    ] {
        shown.push(format!("{e} {e:?}"));
    }
    for text in shown {
        for secret in [&p.key[..], &p.cert[..], &binding.as_bytes()[..]] {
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
        assert!(!text.contains("127.0.0.1"), "leaked an address in {text}");
    }
}

// ---------------------------------------------------------------------------------
// Pre-admission exposure, supersession and pending caps

#[tokio::test]
async fn pre_admission_peer_may_open_only_the_control_stream() {
    let env = Env::new(Limits::default(), Limits::default());
    let (cp, sp) = env.pending().await;
    let mut control = cp.control().await.unwrap();
    control.write_all(b"hello").await.unwrap();
    let mut server_control = sp.control().await.unwrap();
    let mut hello = [0u8; 5];
    server_control.read_exact(&mut hello).await.unwrap();

    // A second pre-admission stream cannot even be opened: the wire grants one.
    assert!(
        timeout(Duration::from_millis(300), cp.control())
            .await
            .is_err()
    );

    let pair = bind_pair(&env, cp, sp, 8, 8);
    // Nothing from before admission surfaces as a data stream.
    assert!(
        timeout(Duration::from_millis(300), pair.server.accept())
            .await
            .is_err()
    );
    // After admission the windows open: data streams work in both directions.
    let echo = spawn_echo(Arc::clone(&pair.server));
    let mut s = pair.client.open().await.unwrap();
    s.write_all(b"data").await.unwrap();
    s.shutdown().await.unwrap();
    let mut back = Vec::new();
    s.read_to_end(&mut back).await.unwrap();
    assert_eq!(back, b"data");
    echo.abort();
}

#[tokio::test]
async fn a_superseded_session_closes_promptly_and_delivers_nothing_more() {
    let env = Env::new(Limits::default(), Limits::default());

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
    let env = Env::new(Limits::default(), Limits::default());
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

#[tokio::test]
async fn pending_connections_hold_a_slot_until_bound_or_dropped() {
    let options = QuicOptions {
        datagrams: false,
        max_pending_handshakes: 2,
        ..QuicOptions::default()
    };
    let env = Env::with_options(Limits::default(), options);
    let (c1, s1) = env.pending().await;
    let (_c2, s2) = env.pending().await;

    // Two unbound connections fill the cap, even though their TLS is complete.
    assert!(env.connector.connect(env.addr, "localhost").await.is_err());

    // Binding frees a slot.
    let _pair = bind_pair(&env, c1, s1, 8, 8);
    let (_c3, s3) = env.pending().await;
    assert!(env.connector.connect(env.addr, "localhost").await.is_err());

    // So does dropping an unbound connection.
    drop(s2);
    let (_c4, _s4) = env.pending().await;
    drop(s3);
}

#[tokio::test]
async fn a_stalled_server_side_handshake_times_out_and_frees_its_slot() {
    let short = limits(|c| c.handshake_timeout = Duration::from_millis(400));
    let options = QuicOptions {
        datagrams: false,
        max_pending_handshakes: 1,
        ..QuicOptions::default()
    };
    let env = Env::with_options(short, options);
    // With hybrid X25519MLKEM768 ClientHello (~1216B key share), each QUIC Initial
    // flight spans 2 datagrams: allow both the initial flight and its Retry-validated
    // resend to reach the server so it holds the pending slot and stalls.
    let relay = relay_limited(env.addr, 4).await;
    let stalled = env.connector.connect(relay.addr, "localhost");
    let probe = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        // The stalled handshake holds the only slot, so a direct attempt is refused.
        assert!(env.connector.connect(env.addr, "localhost").await.is_err());
    };
    // The client finishes its side of the handshake; only the server stalls.
    let (_client_side, ()) = tokio::join!(stalled, probe);
    // After the server's own deadline the slot is free again.
    tokio::time::sleep(Duration::from_millis(600)).await;
    let _ = env.pending().await;
}
