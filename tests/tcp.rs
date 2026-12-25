//! R04 behavior: one admitted TCP stream forwards to only the destination in its
//! authorization, with bounded buffers, half-close, deadlines and route cancellation.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use carrothole::Consent;
use carrothole::identity::{
    Entropy, EntropyUnavailable, VerifiedEnrollmentRequest, enrollment_request_message,
};
use carrothole::identity::{HostIdentity, OfflineOwnerProof, OwnerKeyCommitment, SEED_LEN};
use carrothole::owner::{ObjectDigest, OwnerAction, OwnerAuthority, RelyingParty};
use carrothole::policy::{
    Authorization, Destination, GrantScope, GrantSpec, Hostname, OperationId, PortRange,
    PublicRequest, RouteSpec,
};
use carrothole::quic::{
    AdmittedSession, CurrentGeneration, QuicConnector, QuicListener, QuicOptions, ServerTls,
    StreamBudget, TrustRoot, cancel_pair,
};
use carrothole::store::open_host_state;
use carrothole::stream::{ReliableSession, ReliableStream};
use carrothole::tcp::{TcpError, TcpTarget, forward_tcp};
use carrothole::transport::{Capabilities, CloseReason, Generation, Limits, SessionId, Transport};
use rcgen::generate_simple_self_signed;
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpListener;
use tokio::time::timeout;

const NOW: u64 = 1_800_000_000;
const OP: Duration = Duration::from_secs(2);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "carrothole-r04-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct EntropyCounter(u8);

impl Entropy for EntropyCounter {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), EntropyUnavailable> {
        buf.fill(self.0);
        self.0 = self.0.wrapping_add(1);
        Ok(())
    }
}

/// Build a real A04 authorization so tests cannot create forwarding targets directly.
fn authorization(address: SocketAddr) -> Authorization {
    let dir = TempDir::new();
    let state_dir = dir.0.join("state");
    let mut state = open_host_state(
        &state_dir,
        &mut EntropyCounter(1),
        Duration::from_millis(100),
    )
    .unwrap();
    let owner_key = HostIdentity::from_seed(&zeroize::Zeroizing::new([9; SEED_LEN])).unwrap();
    let owner_public = OwnerKeyCommitment::from_public_key(&owner_key.public_key());
    let rp = RelyingParty::for_management_host("carrothole.example.com").unwrap();
    let (mut owner, _) =
        OwnerAuthority::bootstrap(&mut state.store, owner_public, rp, NOW).unwrap();
    let host_public = state.identity.public_key();
    let device_key = HostIdentity::from_seed(&zeroize::Zeroizing::new([3; SEED_LEN])).unwrap();
    let device_public = device_key.public_key();
    let enrollment_proof = enrollment_request_message(&host_public, &device_public, "test", NOW);
    let enrollment_request = VerifiedEnrollmentRequest::verify(
        &host_public,
        device_public.as_bytes(),
        "test",
        NOW,
        &device_key.sign(&enrollment_proof),
        NOW,
    )
    .unwrap();
    let enrollment = state
        .store
        .request_enrollment(&enrollment_request, NOW, &mut EntropyCounter(20))
        .unwrap();

    let command = |owner: &mut OwnerAuthority,
                   store: &mut carrothole::store::Store,
                   action,
                   subject,
                   revision| {
        let ceremony = owner
            .begin_key_command(
                store,
                action,
                subject,
                revision,
                NOW,
                &mut EntropyCounter(40),
            )
            .unwrap();
        let proof = OfflineOwnerProof {
            public_key: owner_key.public_key(),
            signature: owner_key.sign(&ceremony.message(&host_public)),
        };
        owner
            .finish_key_command(store, &ceremony.ceremony, &proof, NOW)
            .unwrap()
    };
    let approval = command(
        &mut owner,
        &mut state.store,
        OwnerAction::ApproveEnrollment,
        ObjectDigest::enrollment(&enrollment),
        0,
    );
    state
        .store
        .approve_device(approval, &enrollment.id, NOW)
        .unwrap();
    let grant_spec = GrantSpec {
        scope: GrantScope::Tcp(PortRange::new(22022, 22022).unwrap()),
        consent: Consent::Automatic,
        private_network: false,
        persistent: false,
        max_lifetime: 3600,
        quota: 4,
        expires_at: NOW + 86_400,
    };
    let revision = 1;
    let grant_command = command(
        &mut owner,
        &mut state.store,
        OwnerAction::ChangeGrant,
        grant_spec.creation_digest(&enrollment.id),
        revision,
    );
    state
        .store
        .create_grant(
            grant_command,
            &enrollment.id,
            &grant_spec,
            &carrothole::policy::Reserved::new(
                Hostname::parse("example.com").unwrap(),
                Hostname::parse("carrothole.example.com").unwrap(),
                vec![1_u16.try_into().unwrap()],
                vec![443_u16.try_into().unwrap()],
            ),
            NOW,
            &mut EntropyCounter(80),
        )
        .unwrap();
    let route = RouteSpec {
        public: PublicRequest::Tcp(Some(22022_u16.try_into().unwrap())),
        destination: Destination::Tcp(address),
        private_network: false,
        persistent: false,
        lifetime: 600,
    };
    let operation = OperationId::from_bytes([6; 16]);
    let route_view = state
        .store
        .request_route(
            &device_public,
            &enrollment.id,
            &operation,
            route,
            &carrothole::policy::Reserved::new(
                Hostname::parse("example.com").unwrap(),
                Hostname::parse("carrothole.example.com").unwrap(),
                vec![1_u16.try_into().unwrap()],
                vec![443_u16.try_into().unwrap()],
            ),
            NOW,
            &mut EntropyCounter(120),
        )
        .unwrap();
    state.store.authorization(&route_view.id, NOW).unwrap()
}

fn authorized_target(address: SocketAddr) -> TcpTarget {
    let authorization = authorization(address);
    TcpTarget::from_authorization(&authorization, NOW).unwrap()
}

#[test]
fn target_requires_a_live_exact_tcp_authorization() {
    let authorization = authorization("127.0.0.1:12345".parse().unwrap());
    assert_eq!(
        TcpTarget::from_authorization(&authorization, authorization.expires_at()),
        Err(TcpError::LeaseExpired)
    );
    let target = TcpTarget::from_authorization(&authorization, NOW).unwrap();
    assert_eq!(format!("{target:?}"), "TcpTarget([redacted])");
}

struct TestStream(tokio::io::DuplexStream);

impl AsyncRead for TestStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for TestStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.0).poll_write(cx, bytes)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl ReliableStream for TestStream {
    fn reset(&mut self, _reason: CloseReason) {
        // Dropping the duplex stream makes both halves fail closed.
        let (replacement, _peer) = tokio::io::duplex(1);
        self.0 = replacement;
    }
}

fn stream_pair() -> (TestStream, tokio::io::DuplexStream) {
    let (left, right) = tokio::io::duplex(64 * 1024);
    (TestStream(left), right)
}

async fn echo_listener() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

async fn quic_pair() -> (
    Arc<carrothole::quic::QuicSession>,
    Arc<carrothole::quic::QuicSession>,
    carrothole::quic::CancelTrigger,
    carrothole::quic::CancelTrigger,
    QuicListener,
    QuicConnector,
) {
    let cert = generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let tls = ServerTls::from_der(
        vec![cert.cert.der().to_vec()],
        cert.signing_key.serialize_der(),
    )
    .unwrap();
    let trust = TrustRoot::from_der(cert.cert.der().to_vec()).unwrap();
    let limits = Limits::default();
    let listener = QuicListener::bind_loopback(
        0,
        &tls,
        limits,
        StreamBudget::host(&limits),
        QuicOptions::default(),
    )
    .unwrap();
    let connector = QuicConnector::new(
        &trust,
        limits,
        StreamBudget::host(&limits),
        QuicOptions::default(),
    )
    .unwrap();
    let session_id = SessionId::new([17; 16]).unwrap();
    let generation = Generation::new(1).unwrap();
    let current = CurrentGeneration::new(generation);
    let (client_pending, server_pending) = tokio::join!(
        connector.connect(listener.local_addr().unwrap(), "localhost"),
        listener.accept()
    );
    let client_pending = client_pending.unwrap();
    let server_pending = server_pending.unwrap();
    let capabilities = Capabilities::new(Transport::Quic, false).unwrap();
    let negotiated = capabilities
        .negotiate(&capabilities)
        .unwrap()
        .with_ack(&limits, limits.max_streams_per_session(), 0)
        .unwrap();
    let make_admission = |pending: &carrothole::quic::PendingConnection| {
        let (trigger, cancel) = cancel_pair();
        (
            AdmittedSession {
                session: session_id,
                generation,
                current_generation: current.clone(),
                negotiated,
                leases: Vec::new(),
                channel_binding: pending.channel_binding(session_id).unwrap(),
                expires_at: Instant::now() + OP * 30,
                cancel,
            },
            trigger,
        )
    };
    let (client_admission, client_cancel) = make_admission(&client_pending);
    let (server_admission, server_cancel) = make_admission(&server_pending);
    let client = Arc::new(client_pending.bind(client_admission).unwrap());
    let server = Arc::new(server_pending.bind(server_admission).unwrap());
    (
        client,
        server,
        client_cancel,
        server_cancel,
        listener,
        connector,
    )
}

#[tokio::test]
async fn exact_bytes_round_trip_empty_small_and_multiple_buffers() {
    for payload in [&[][..], b"small payload", &vec![0x5a; 512 * 1024][..]] {
        let (listener, address) = echo_listener().await;
        let echo = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut payload = Vec::new();
            socket.read_to_end(&mut payload).await.unwrap();
            socket.write_all(&payload).await.unwrap();
            socket.shutdown().await.unwrap();
        });
        let target = authorized_target(address);
        let (stream, mut peer) = stream_pair();
        let (trigger, token) = cancel_pair();
        let forward = tokio::spawn(forward_tcp(stream, target, OP, token));
        peer.write_all(payload).await.unwrap();
        peer.shutdown().await.unwrap();
        let mut received = Vec::new();
        timeout(OP * 4, peer.read_to_end(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, payload);
        assert_eq!(timeout(OP * 4, forward).await.unwrap().unwrap(), Ok(()));
        trigger.cancel(CloseReason::Normal);
        echo.abort();
    }
}

#[tokio::test]
async fn admitted_quic_stream_forwards_to_the_authorized_tcp_target() {
    let (listener, address) = echo_listener().await;
    let echo = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        socket.read_to_end(&mut bytes).await.unwrap();
        socket.write_all(&bytes).await.unwrap();
        socket.shutdown().await.unwrap();
    });
    let target = authorized_target(address);
    let (
        client_session,
        connector_session,
        _client_cancel,
        _connector_cancel,
        _listener,
        _connector,
    ) = quic_pair().await;
    let mut client = client_session.open().await.unwrap();
    let payload = vec![0x31; 256 * 1024];
    client.write_all(&payload[..1]).await.unwrap();
    let accepted = timeout(OP, connector_session.accept())
        .await
        .unwrap()
        .unwrap();
    let (trigger, token) = cancel_pair();
    let forwarding = tokio::spawn(forward_tcp(accepted, target, OP, token));
    client.write_all(&payload[1..]).await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    timeout(OP * 10, client.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply, payload);
    assert_eq!(timeout(OP * 10, forwarding).await.unwrap().unwrap(), Ok(()));
    trigger.cancel(CloseReason::Normal);
    echo.await.unwrap();
}

#[tokio::test]
async fn target_refusal_resets_only_that_stream() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let target = authorized_target(address);
    let (stream, _peer) = stream_pair();
    let (_trigger, token) = cancel_pair();
    assert_eq!(
        forward_tcp(stream, target, OP, token).await,
        Err(TcpError::TargetUnavailable)
    );
}

#[tokio::test]
async fn concurrent_streams_remain_isolated_when_one_target_refuses() {
    let (listener, live_address) = echo_listener().await;
    let echo = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut payload = Vec::new();
        socket.read_to_end(&mut payload).await.unwrap();
        socket.write_all(&payload).await.unwrap();
        socket.shutdown().await.unwrap();
    });
    let refused = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let refused_address = refused.local_addr().unwrap();
    drop(refused);

    let live_target = authorized_target(live_address);
    let refused_target = authorized_target(refused_address);
    let (live_stream, mut live_peer) = stream_pair();
    let (failed_stream, _failed_peer) = stream_pair();
    let (_live_cancel, live_token) = cancel_pair();
    let (_failed_cancel, failed_token) = cancel_pair();
    let live_forward = tokio::spawn(forward_tcp(live_stream, live_target, OP, live_token));
    assert_eq!(
        forward_tcp(failed_stream, refused_target, OP, failed_token).await,
        Err(TcpError::TargetUnavailable)
    );

    live_peer.write_all(b"sibling survives").await.unwrap();
    live_peer.shutdown().await.unwrap();
    let mut reply = Vec::new();
    timeout(OP * 4, live_peer.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply, b"sibling survives");
    assert_eq!(
        timeout(OP * 4, live_forward).await.unwrap().unwrap(),
        Ok(())
    );
    echo.await.unwrap();
}

#[tokio::test]
async fn half_close_propagates_and_target_can_reply_after_client_fin() {
    let (listener, address) = echo_listener().await;
    let target_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut input = Vec::new();
        socket.read_to_end(&mut input).await.unwrap();
        assert_eq!(input, b"request");
        socket.write_all(b"reply after eof").await.unwrap();
        socket.shutdown().await.unwrap();
    });
    let target = authorized_target(address);
    let (stream, mut peer) = stream_pair();
    let (_trigger, token) = cancel_pair();
    let forward = tokio::spawn(forward_tcp(stream, target, OP, token));
    peer.write_all(b"request").await.unwrap();
    peer.shutdown().await.unwrap();
    let mut received = Vec::new();
    timeout(OP * 4, peer.read_to_end(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, b"reply after eof");
    assert_eq!(timeout(OP * 4, forward).await.unwrap().unwrap(), Ok(()));
    target_task.await.unwrap();
}

#[tokio::test]
async fn slow_reader_applies_backpressure_without_losing_payload() {
    let (listener, address) = echo_listener().await;
    let target_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut buf = vec![0; 256 * 1024];
        socket.read_exact(&mut buf).await.unwrap();
        socket.write_all(b"done").await.unwrap();
    });
    let target = authorized_target(address);
    let (stream, mut peer) = stream_pair();
    let (_trigger, token) = cancel_pair();
    let forward = tokio::spawn(forward_tcp(stream, target, OP, token));
    let payload = vec![0x44; 256 * 1024];
    peer.write_all(&payload).await.unwrap();
    peer.shutdown().await.unwrap();
    let mut reply = [0; 4];
    timeout(OP * 4, peer.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"done");
    let mut eof = Vec::new();
    timeout(OP * 4, peer.read_to_end(&mut eof))
        .await
        .unwrap()
        .unwrap();
    assert!(eof.is_empty());
    target_task.await.unwrap();
    assert_eq!(timeout(OP * 4, forward).await.unwrap().unwrap(), Ok(()));
}

#[tokio::test]
async fn route_cancellation_and_idle_timeout_are_bounded() {
    let (listener, address) = echo_listener().await;
    let _accepted = tokio::spawn(async move {
        let (_socket, _) = listener.accept().await.unwrap();
        std::future::pending::<()>().await;
    });
    let target = authorized_target(address);
    let (stream, _peer) = stream_pair();
    let (trigger, token) = cancel_pair();
    let forwarding = tokio::spawn(forward_tcp(stream, target, OP, token));
    trigger.cancel(CloseReason::Revoked);
    assert_eq!(
        timeout(OP, forwarding).await.unwrap().unwrap(),
        Err(TcpError::Cancelled(CloseReason::Revoked))
    );

    let (listener, address) = echo_listener().await;
    let _accepted = tokio::spawn(async move {
        let (_socket, _) = listener.accept().await.unwrap();
        std::future::pending::<()>().await;
    });
    let target = authorized_target(address);
    let (stream, _peer) = stream_pair();
    let (_trigger, token) = cancel_pair();
    assert_eq!(
        timeout(
            OP,
            forward_tcp(stream, target, Duration::from_millis(80), token)
        )
        .await
        .unwrap(),
        Err(TcpError::OperationTimeout)
    );
}
