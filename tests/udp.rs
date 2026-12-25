//! R06 behavior: admitted UDP associations use bounded, session-owned QUIC datagrams.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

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
use carrothole::transport::{
    AssociationId, Capabilities, CloseReason, Dispatch, Generation, Limits, RouteId, SessionId,
    Transport,
};
use carrothole::udp::{DatagramSender, UdpBridge, UdpError, UdpTarget};
use rcgen::generate_simple_self_signed;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc};
use tokio::time::timeout;

const NOW: u64 = 1_800_000_000;

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "carrothole-r06-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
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

fn authorization(address: SocketAddr) -> Authorization {
    let dir = TempDir::new();
    let mut state = open_host_state(
        &dir.0.join("state"),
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
    let proof = enrollment_request_message(&host_public, &device_public, "test", NOW);
    let request = VerifiedEnrollmentRequest::verify(
        &host_public,
        device_public.as_bytes(),
        "test",
        NOW,
        &device_key.sign(&proof),
        NOW,
    )
    .unwrap();
    let enrollment = state
        .store
        .request_enrollment(&request, NOW, &mut EntropyCounter(20))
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
    let grant = GrantSpec {
        scope: GrantScope::Udp(PortRange::new(30000, 30000).unwrap()),
        consent: Consent::Automatic,
        private_network: false,
        persistent: false,
        max_lifetime: 3600,
        quota: 4,
        expires_at: NOW + 86_400,
    };
    let grant_command = command(
        &mut owner,
        &mut state.store,
        OwnerAction::ChangeGrant,
        grant.creation_digest(&enrollment.id),
        1,
    );
    state
        .store
        .create_grant(
            grant_command,
            &enrollment.id,
            &grant,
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
        public: PublicRequest::Udp(Some(30000_u16.try_into().unwrap())),
        destination: Destination::Udp(address),
        private_network: false,
        persistent: false,
        lifetime: 600,
    };
    let route = state
        .store
        .request_route(
            &device_public,
            &enrollment.id,
            &OperationId::from_bytes([6; 16]),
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
    state.store.authorization(&route.id, NOW).unwrap()
}

#[derive(Clone)]
struct TestSender(Arc<Mutex<mpsc::Sender<Vec<u8>>>>);
impl DatagramSender for TestSender {
    fn send<'a>(
        &'a self,
        datagram: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<(), UdpError>> + Send + 'a>> {
        Box::pin(async move {
            self.0
                .lock()
                .await
                .send(datagram)
                .await
                .map_err(|_| UdpError::Transport)
        })
    }
}

fn bridge(
    max_associations: u32,
) -> (
    UdpBridge,
    mpsc::Receiver<Vec<u8>>,
    carrothole::quic::CancelTrigger,
) {
    let (tx, rx) = mpsc::channel(16);
    let (session_trigger, session_cancel) = carrothole::quic::cancel_pair();
    let sender = Arc::new(TestSender(Arc::new(Mutex::new(tx))));
    let bridge = UdpBridge::new(
        SessionId::new([1; 16]).unwrap(),
        Generation::new(1).unwrap(),
        true,
        1200,
        100,
        max_associations,
        Duration::from_secs(2),
        session_cancel,
        sender,
    )
    .unwrap();
    (bridge, rx, session_trigger)
}

fn envelope(id: u64, body: &[u8]) -> Vec<u8> {
    [id.to_be_bytes().as_slice(), body].concat()
}

async fn quic_datagram_pair() -> (
    Arc<carrothole::quic::QuicSession>,
    Arc<carrothole::quic::QuicSession>,
    carrothole::quic::CancelTrigger,
    carrothole::quic::CancelTrigger,
    carrothole::quic::CancelToken,
) {
    let cert = generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let tls = ServerTls::from_der(
        vec![cert.cert.der().to_vec()],
        cert.signing_key.serialize_der(),
    )
    .unwrap();
    let trust = TrustRoot::from_der(cert.cert.der().to_vec()).unwrap();
    let limits = Limits::default();
    let options = QuicOptions {
        datagrams: true,
        ..QuicOptions::default()
    };
    let listener =
        QuicListener::bind_loopback(0, &tls, limits, StreamBudget::host(&limits), options).unwrap();
    let connector =
        QuicConnector::new(&trust, limits, StreamBudget::host(&limits), options).unwrap();
    let session_id = SessionId::new([41; 16]).unwrap();
    let generation = Generation::new(1).unwrap();
    let current = CurrentGeneration::new(generation);
    let (client_pending, server_pending) = tokio::join!(
        connector.connect(listener.local_addr().unwrap(), "localhost"),
        listener.accept()
    );
    let client_pending = client_pending.unwrap();
    let server_pending = server_pending.unwrap();
    let capabilities = Capabilities::new(Transport::Quic, true).unwrap();
    let negotiated = capabilities
        .negotiate(&capabilities)
        .unwrap()
        .with_ack(
            &limits,
            limits.max_streams_per_session(),
            limits.max_datagram_bytes(),
        )
        .unwrap();
    let make_admission = |pending: &carrothole::quic::PendingConnection| {
        let (trigger, cancel) = cancel_pair();
        let worker_cancel = cancel.clone();
        (
            AdmittedSession {
                session: session_id,
                generation,
                current_generation: current.clone(),
                negotiated,
                leases: Vec::new(),
                channel_binding: pending.channel_binding(session_id).unwrap(),
                expires_at: Instant::now() + Duration::from_secs(30),
                cancel,
            },
            trigger,
            worker_cancel,
        )
    };
    let (client_admission, client_cancel, _) = make_admission(&client_pending);
    let (server_admission, server_cancel, bridge_cancel) = make_admission(&server_pending);
    let client = Arc::new(client_pending.bind(client_admission).unwrap());
    let server = Arc::new(server_pending.bind(server_admission).unwrap());
    (client, server, client_cancel, server_cancel, bridge_cancel)
}

#[tokio::test]
async fn admitted_quic_datagrams_drive_a_loopback_udp_association() {
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_address = target.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let mut bytes = [0; 128];
        let (size, peer) = target.recv_from(&mut bytes).await.unwrap();
        target.send_to(&bytes[..size], peer).await.unwrap();
    });
    let authorization = authorization(target_address);
    let (viewer, connector, viewer_cancel, connector_cancel, bridge_cancel) =
        quic_datagram_pair().await;
    let limits = Limits::default();
    let bridge = Arc::new(
        UdpBridge::new(
            SessionId::new([41; 16]).unwrap(),
            Generation::new(1).unwrap(),
            true,
            limits.max_datagram_bytes(),
            limits.max_datagrams_per_second(),
            limits.max_streams_per_session(),
            Duration::from_secs(2),
            bridge_cancel,
            connector.clone(),
        )
        .unwrap(),
    );
    let id = AssociationId::new(1).unwrap();
    let (_route_trigger, route_cancel) = cancel_pair();
    bridge
        .open(
            id,
            Dispatch {
                generation: Generation::new(1).unwrap(),
                route: RouteId::new(1).unwrap(),
                revision: 1,
            },
            UdpTarget::from_authorization(&authorization, NOW).unwrap(),
            route_cancel,
        )
        .await
        .unwrap();
    let bridge_for_receive = Arc::clone(&bridge);
    let connector_for_receive = Arc::clone(&connector);
    let receive = tokio::spawn(async move {
        let packet = connector_for_receive.recv_datagram().await.unwrap();
        bridge_for_receive.receive(&packet).await.unwrap();
    });
    viewer
        .send_datagram(envelope(id.get(), b"loopback"))
        .unwrap();
    receive.await.unwrap();
    let response = timeout(Duration::from_secs(2), viewer.recv_datagram())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response, envelope(id.get(), b"loopback"));
    bridge.shutdown().await;
    viewer_cancel.cancel(CloseReason::Normal);
    connector_cancel.cancel(CloseReason::Normal);
    echo.await.unwrap();
}

#[tokio::test]
async fn connected_association_forwards_reply_with_its_own_id() {
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = target.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let mut buf = [0; 128];
        let (n, peer) = target.recv_from(&mut buf).await.unwrap();
        target.send_to(&buf[..n], peer).await.unwrap();
    });
    let auth = authorization(address);
    let target = UdpTarget::from_authorization(&auth, NOW).unwrap();
    let (bridge, mut replies, _session) = bridge(4);
    let (route, route_cancel) = carrothole::quic::cancel_pair();
    let id = AssociationId::new(1).unwrap();
    bridge
        .open(
            id,
            Dispatch {
                generation: Generation::new(1).unwrap(),
                route: carrothole::transport::RouteId::new(1).unwrap(),
                revision: 1,
            },
            target,
            route_cancel,
        )
        .await
        .unwrap();
    bridge.receive(&envelope(1, b"ping")).await.unwrap();
    let reply = timeout(Duration::from_secs(1), replies.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply, envelope(1, b"ping"));
    echo.await.unwrap();
    bridge.close(id).await.unwrap();
    assert!(bridge.is_empty().await);
    route.cancel(CloseReason::RouteGone);
}

#[tokio::test]
async fn malformed_unknown_oversized_and_stale_packets_are_rejected() {
    let (bridge, _replies, _session) = bridge(1);
    assert_eq!(
        bridge.receive(&[1, 2]).await,
        Err(UdpError::MalformedDatagram)
    );
    assert_eq!(
        bridge.receive(&vec![0; 1201]).await,
        Err(UdpError::DatagramTooLarge)
    );
    assert_eq!(
        bridge.receive(&envelope(99, b"x")).await,
        Err(UdpError::UnknownAssociation)
    );
    let wrong = Dispatch {
        generation: Generation::new(2).unwrap(),
        route: carrothole::transport::RouteId::new(1).unwrap(),
        revision: 1,
    };
    let target =
        UdpTarget::from_authorization(&authorization("127.0.0.1:9".parse().unwrap()), NOW).unwrap();
    assert_eq!(
        bridge
            .open(
                AssociationId::new(1).unwrap(),
                wrong,
                target,
                carrothole::quic::cancel_pair().1
            )
            .await,
        Err(UdpError::StaleGeneration)
    );
}

#[tokio::test]
async fn association_cap_and_cancellation_remove_owned_socket() {
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let auth = authorization(target.local_addr().unwrap());
    let (bridge, _replies, _session) = bridge(1);
    let dispatch = Dispatch {
        generation: Generation::new(1).unwrap(),
        route: carrothole::transport::RouteId::new(1).unwrap(),
        revision: 1,
    };
    let (trigger, token) = carrothole::quic::cancel_pair();
    bridge
        .open(
            AssociationId::new(1).unwrap(),
            dispatch,
            UdpTarget::from_authorization(&auth, NOW).unwrap(),
            token,
        )
        .await
        .unwrap();
    assert_eq!(
        bridge
            .open(
                AssociationId::new(2).unwrap(),
                dispatch,
                UdpTarget::from_authorization(&auth, NOW).unwrap(),
                carrothole::quic::cancel_pair().1
            )
            .await,
        Err(UdpError::AssociationLimit)
    );
    trigger.cancel(CloseReason::Revoked);
    timeout(Duration::from_secs(1), async {
        while !bridge.is_empty().await {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let (_new_trigger, new_route_cancel) = carrothole::quic::cancel_pair();
    bridge
        .open(
            AssociationId::new(3).unwrap(),
            dispatch,
            UdpTarget::from_authorization(&auth, NOW).unwrap(),
            new_route_cancel,
        )
        .await
        .unwrap();
    assert_eq!(bridge.len().await, 1);
}

#[test]
fn target_requires_live_exact_udp_authorization_and_hides_address() {
    let authorization = authorization("127.0.0.1:30001".parse().unwrap());
    assert!(matches!(
        UdpTarget::from_authorization(&authorization, authorization.expires_at()),
        Err(UdpError::LeaseExpired)
    ));
    assert_eq!(
        format!(
            "{:?}",
            UdpTarget::from_authorization(&authorization, NOW).unwrap()
        ),
        "UdpTarget([redacted])"
    );
}

#[test]
fn udp_requires_negotiated_datagrams() {
    let (_trigger, token) = carrothole::quic::cancel_pair();
    let sender = Arc::new(TestSender(Arc::new(Mutex::new(mpsc::channel(1).0))));
    assert!(matches!(
        UdpBridge::new(
            SessionId::new([1; 16]).unwrap(),
            Generation::new(1).unwrap(),
            false,
            1200,
            100,
            4,
            Duration::from_secs(2),
            token,
            sender
        ),
        Err(UdpError::Unavailable)
    ));
}
