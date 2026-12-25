//! A05 behavior: authenticated connector sessions over real loopback QUIC (R02) with
//! generated certificates, a temporary SQLite store, synthetic owner and device keys
//! and a fake policy clock. No network, DNS, Compose or credentials.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use carrothole::identity::{
    Clock, EnrollmentId, Entropy, EntropyUnavailable, HostIdentity, OsEntropy, PublicKey,
    VerifiedEnrollmentRequest, enrollment_request_message,
};
use carrothole::identity::{
    OfflineOwnerProof, OwnerKeyCommitment, PUBLIC_KEY_LEN, SEED_LEN, SIGNATURE_LEN, Signature,
};
use carrothole::owner::{ObjectDigest, OwnerAction, OwnerAuthority, RelyingParty};
use carrothole::policy::{
    Authorization, Destination, GrantScope, GrantSpec, Hostname, OperationId, PolicyError,
    PortRange, PublicRequest, Reserved, RouteSpec, WorkKind,
};
use carrothole::quic::{
    ChannelBinding, QuicConnector, QuicError, QuicListener, QuicOptions, QuicSession, QuicStream,
    ServerTls, StreamBudget, TrustRoot,
};
use carrothole::routes::{LEASE_SECONDS, ReservationState};
use carrothole::session::machine::{ConnectorPhase, HostPhase, Kind, Step};
use carrothole::session::{
    AdmissionTerms, ConnectorAuthenticator, DeviceSigner, HandshakeConfig, HandshakeError,
    HostAuthenticator, PeerLimiter, ReconnectPolicy, SessionHandle, SessionOwner, Transcript,
    accept_quic, admission_message, bind_quic, connect_quic, device_proof_message,
    serve_until_closed,
};
use carrothole::store::{EnrollmentView, PENDING_LIFETIME, Store, open_host_state};
use carrothole::stream::{ReliableSession, StreamError};
use carrothole::transport::{
    Capabilities, CloseReason, Generation, HEADER_LEN, Limits, LimitsConfig, Message, Opaque,
    OpaqueBox, SessionId, Transport, decode_frame, encode_frame,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use zeroize::Zeroizing;

const NOW: u64 = 1_800_000_000;
const BUSY: Duration = Duration::from_millis(100);
const RP_ID: &str = "carrothole.example.com";
const SECOND: Duration = Duration::from_secs(1);

// ---------------------------------------------------------------------------------
// Fixtures

struct Seeded(u32);

impl Entropy for Seeded {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), EntropyUnavailable> {
        buf.fill(0x5a);
        let n = self.0.to_be_bytes();
        let len = buf.len().min(4);
        buf[..len].copy_from_slice(&n[..len]);
        self.0 += 1;
        Ok(())
    }
}

fn lease_authorization(
    world: &mut World,
    device: &Device,
    operation: u8,
    port: u16,
) -> Authorization {
    let grant = GrantSpec {
        scope: GrantScope::Tcp(PortRange::new(port, port + 2).unwrap()),
        consent: carrothole::Consent::Automatic,
        private_network: false,
        persistent: false,
        max_lifetime: 600,
        quota: 4,
        expires_at: NOW + 86_400,
    };
    let command = world.command(
        OwnerAction::ChangeGrant,
        grant.creation_digest(&device.enrollment),
        1,
    );
    let store = Arc::clone(&world.store);
    let reserved = Reserved::new(
        Hostname::parse("example.com").unwrap(),
        Hostname::parse("carrothole.example.com").unwrap(),
        vec![443_u16.try_into().unwrap()],
        vec![443_u16.try_into().unwrap()],
    );
    let mut ids = Seeded(0x7000 + u32::from(operation));
    let mut store = store.lock().unwrap();
    store
        .create_grant(
            command,
            &device.enrollment,
            &grant,
            &reserved,
            NOW,
            &mut ids,
        )
        .unwrap();
    let route = RouteSpec {
        public: PublicRequest::Tcp(Some(port.try_into().unwrap())),
        destination: Destination::Tcp(format!("127.0.0.1:{}", port + 20).parse().unwrap()),
        private_network: false,
        persistent: false,
        lifetime: 600,
    };
    let request = store
        .request_route(
            &device.public(),
            &device.enrollment,
            &OperationId::from_bytes([operation; 16]),
            route,
            &reserved,
            NOW,
            &mut ids,
        )
        .unwrap();
    store.authorization(&request.id, NOW).unwrap()
}

fn additional_lease_authorization(
    world: &World,
    device: &Device,
    operation: u8,
    port: u16,
) -> Authorization {
    let reserved = Reserved::new(
        Hostname::parse("example.com").unwrap(),
        Hostname::parse("carrothole.example.com").unwrap(),
        vec![443_u16.try_into().unwrap()],
        vec![443_u16.try_into().unwrap()],
    );
    let route = RouteSpec {
        public: PublicRequest::Tcp(Some(port.try_into().unwrap())),
        destination: Destination::Tcp(format!("127.0.0.1:{}", port + 20).parse().unwrap()),
        private_network: false,
        persistent: false,
        lifetime: 600,
    };
    let mut ids = Seeded(0x8000 + u32::from(operation));
    let mut store = world.store.lock().unwrap();
    let request = store
        .request_route(
            &device.public(),
            &device.enrollment,
            &OperationId::from_bytes([operation; 16]),
            route,
            &reserved,
            NOW,
            &mut ids,
        )
        .unwrap();
    store.authorization(&request.id, NOW).unwrap()
}

/// Broken randomness: every fill is identical.
struct Constant(u8);

impl Entropy for Constant {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), EntropyUnavailable> {
        buf.fill(self.0);
        Ok(())
    }
}

/// The policy clock the owner reads, in Unix seconds; tests move it.
#[derive(Clone)]
struct FakeClock(Arc<AtomicU64>);

impl Clock for FakeClock {
    fn now(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "carrothole-a05-{}-{}-{name}",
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

#[derive(Clone)]
struct TestKey(Arc<HostIdentity>);

impl TestKey {
    fn new(seed: u8) -> Self {
        Self(Arc::new(
            HostIdentity::from_seed(&Zeroizing::new([seed; SEED_LEN])).unwrap(),
        ))
    }

    fn public_key(&self) -> PublicKey {
        self.0.public_key()
    }

    fn sign(&self, message: &[u8]) -> Signature {
        self.0.sign(message)
    }
}

impl DeviceSigner for TestKey {
    fn device_key(&self) -> PublicKey {
        self.0.public_key()
    }

    fn sign_proof(&self, message: &[u8]) -> Signature {
        self.0.sign(message)
    }
}

fn boxed_pk(pk: &PublicKey) -> OpaqueBox<PUBLIC_KEY_LEN> {
    let mut b = vec![0u8; PUBLIC_KEY_LEN];
    b.copy_from_slice(pk.as_bytes());
    OpaqueBox(b.into_boxed_slice().try_into().unwrap())
}

fn boxed_sig(sig: &Signature) -> OpaqueBox<SIGNATURE_LEN> {
    OpaqueBox(sig.clone().into_bytes())
}

fn owner_key() -> TestKey {
    TestKey::new(9)
}

fn owner_commitment() -> OwnerKeyCommitment {
    OwnerKeyCommitment::from_public_key(&owner_key().public_key())
}

fn owner_proof(message: &[u8]) -> OfflineOwnerProof {
    let key = owner_key();
    OfflineOwnerProof {
        public_key: key.public_key(),
        signature: key.sign(message),
    }
}

fn public(key: &TestKey) -> PublicKey {
    key.public_key()
}

fn limits(f: impl FnOnce(&mut LimitsConfig)) -> Limits {
    let mut config = LimitsConfig::default();
    f(&mut config);
    Limits::new(config).unwrap()
}

fn config(phase_ms: u64, challenge_ms: u64, admission_ms: u64) -> HandshakeConfig {
    HandshakeConfig::new(
        Duration::from_millis(phase_ms),
        Duration::from_millis(challenge_ms),
        Duration::from_millis(admission_ms),
    )
    .unwrap()
}

#[derive(Clone)]
struct Device {
    key: TestKey,
    enrollment: EnrollmentId,
    view: EnrollmentView,
}

impl Device {
    fn public(&self) -> PublicKey {
        public(&self.key)
    }
}

struct Setup {
    limits: Limits,
    config: HandshakeConfig,
    cleanup: Duration,
    options: QuicOptions,
    entropy: Box<dyn Entropy + Send>,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            limits: Limits::default(),
            config: config(2_000, 30_000, 30_000),
            cleanup: Duration::from_millis(300),
            options: QuicOptions::default(),
            entropy: Box::new(OsEntropy),
        }
    }
}

struct World {
    dir: TempDir,
    state_dir: PathBuf,
    store: Arc<Mutex<Store>>,
    identity: Arc<HostIdentity>,
    owner: OwnerAuthority,
    ids: Seeded,
    sessions: Arc<SessionOwner>,
    host: HostAuthenticator,
    listener: QuicListener,
    connector: QuicConnector,
    addr: SocketAddr,
    limits: Limits,
    config: HandshakeConfig,
    clock: FakeClock,
}

impl World {
    fn new(name: &str) -> Self {
        Self::with(name, Setup::default())
    }

    fn with(name: &str, setup: Setup) -> Self {
        let dir = TempDir::new(name);
        let state_dir = dir.0.join("state");
        let mut state = open_host_state(&state_dir, &mut Constant(7), BUSY).unwrap();
        let rp = RelyingParty::for_management_host(RP_ID).unwrap();
        let (owner, _) =
            OwnerAuthority::bootstrap(&mut state.store, owner_commitment(), rp, NOW).unwrap();
        let store = Arc::new(Mutex::new(state.store));
        let identity = Arc::new(state.identity);
        let clock = FakeClock(Arc::new(AtomicU64::new(NOW)));
        let sessions = Arc::new(SessionOwner::new(
            Arc::clone(&store),
            setup.cleanup,
            Box::new(clock.clone()),
        ));
        let host = HostAuthenticator::new(
            Arc::clone(&identity),
            Arc::clone(&sessions),
            setup.limits,
            setup.config,
            false,
            setup.entropy,
        );
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert = ck.cert.der().to_vec();
        let tls = ServerTls::from_der(vec![cert.clone()], ck.signing_key.serialize_der()).unwrap();
        let listener = QuicListener::bind_loopback(
            0,
            &tls,
            setup.limits,
            StreamBudget::host(&setup.limits),
            setup.options,
        )
        .unwrap();
        let connector = QuicConnector::new(
            &TrustRoot::from_der(cert).unwrap(),
            setup.limits,
            StreamBudget::host(&setup.limits),
            setup.options,
        )
        .unwrap();
        let addr = listener.local_addr().unwrap();
        Self {
            dir,
            state_dir,
            store,
            identity,
            owner,
            ids: Seeded(1),
            sessions,
            host,
            listener,
            connector,
            addr,
            limits: setup.limits,
            config: setup.config,
            clock,
        }
    }

    fn host_key(&self) -> PublicKey {
        self.identity.public_key()
    }

    fn command(
        &mut self,
        action: OwnerAction,
        subject: ObjectDigest,
        revision: u64,
    ) -> carrothole::owner::VerifiedOwnerCommand {
        let host = self.host_key();
        let mut store = self.store.lock().unwrap();
        let request = self
            .owner
            .begin_key_command(&mut store, action, subject, revision, NOW, &mut self.ids)
            .unwrap();
        let proof = owner_proof(&request.message(&host));
        self.owner
            .finish_key_command(&mut store, &request.ceremony, &proof, NOW)
            .unwrap()
    }

    fn enroll(&mut self, seed: u8) -> Device {
        let key = TestKey::new(seed);
        let device = public(&key);
        let host = self.host_key();
        let message = enrollment_request_message(&host, &device, "laptop", NOW);
        let request = VerifiedEnrollmentRequest::verify(
            &host,
            device.as_bytes(),
            "laptop",
            NOW,
            &key.sign(&message),
            NOW,
        )
        .unwrap();
        let mut ids = Seeded(u32::from(seed) << 16);
        let view = self
            .store
            .lock()
            .unwrap()
            .request_enrollment(&request, NOW, &mut ids)
            .unwrap();
        Device {
            key,
            enrollment: view.id,
            view,
        }
    }

    fn active_device(&mut self, seed: u8) -> Device {
        let device = self.enroll(seed);
        let command = self.command(
            OwnerAction::ApproveEnrollment,
            ObjectDigest::enrollment(&device.view),
            0,
        );
        assert_eq!(
            self.store
                .lock()
                .unwrap()
                .approve_device(command, &device.enrollment, NOW),
            Ok(1)
        );
        device
    }

    fn revoke(&mut self, device: &Device) {
        let command = self.command(
            OwnerAction::RevokeEnrollment,
            ObjectDigest::enrollment(&device.view),
            1,
        );
        self.store
            .lock()
            .unwrap()
            .revoke_device(command, &device.enrollment, NOW)
            .unwrap();
    }

    fn disconnect_work(&self) -> usize {
        let store = self.store.lock().unwrap();
        store
            .policy_work()
            .unwrap()
            .iter()
            .filter(|w| w.kind == WorkKind::Disconnect)
            .count()
    }

    fn auth(&self, device: &Device) -> ConnectorAuthenticator<TestKey> {
        self.auth_with(device.enrollment, device.key.clone())
    }

    fn auth_with<K: DeviceSigner>(
        &self,
        enrollment: EnrollmentId,
        signer: K,
    ) -> ConnectorAuthenticator<K> {
        ConnectorAuthenticator::new(
            self.host_key(),
            enrollment,
            signer,
            self.limits,
            self.config,
            false,
        )
    }

    /// One full handshake through both QUIC helpers.
    async fn handshake<K: DeviceSigner>(&self, auth: &ConnectorAuthenticator<K>) -> (Host, Client) {
        let host = async {
            let pending = self.listener.accept().await.unwrap();
            accept_quic(&self.host, pending).await
        };
        let client = async {
            let pending = self
                .connector
                .connect(self.addr, "localhost")
                .await
                .unwrap();
            connect_quic(auth, pending).await
        };
        tokio::join!(host, client)
    }

    /// A handshake whose host side is served until the session ends.
    async fn live(&self, device: &Device) -> Live {
        let (host, client) = self.handshake(&self.auth(device)).await;
        let (session, control, handle) = host.unwrap();
        let generation = handle.generation();
        let (client, client_control, cancel) = client.unwrap();
        Live {
            generation,
            served: serve(session, control, handle),
            client: Arc::new(client),
            _client_control: client_control,
            _cancel: cancel,
        }
    }
}

type Host = Result<(QuicSession, QuicStream, SessionHandle), HandshakeError>;
type Client = Result<(QuicSession, QuicStream, carrothole::quic::CancelTrigger), HandshakeError>;

struct Live {
    generation: Generation,
    served: JoinHandle<CloseReason>,
    client: Arc<QuicSession>,
    _client_control: QuicStream,
    _cancel: carrothole::quic::CancelTrigger,
}

fn serve(
    session: QuicSession,
    control: QuicStream,
    handle: SessionHandle,
) -> JoinHandle<CloseReason> {
    tokio::spawn(async move {
        let _control = control;
        serve_until_closed(&session, handle).await
    })
}

/// Host-opened stream echoed by the client, proving the session carries data.
async fn carries_data(host: &QuicSession, client: &QuicSession) -> bool {
    let echo = async {
        let mut s = client.accept().await.ok()?;
        let mut buf = [0u8; 5];
        s.read_exact(&mut buf).await.ok()?;
        s.write_all(&buf).await.ok()?;
        s.shutdown().await.ok()?;
        Some(())
    };
    let probe = async {
        let mut s = host.open().await.ok()?;
        s.write_all(b"hello").await.ok()?;
        let mut buf = [0u8; 5];
        s.read_exact(&mut buf).await.ok()?;
        Some(buf == *b"hello")
    };
    let (e, p) = tokio::join!(echo, probe);
    e.is_some() && p == Some(true)
}

// Raw control-stream frames, for hand-built peers.

async fn write_msg(s: &mut QuicStream, m: &Message, limits: &Limits) {
    s.write_all(&encode_frame(m, limits).unwrap())
        .await
        .unwrap();
}

async fn read_msg(s: &mut QuicStream, limits: &Limits) -> Option<Message> {
    let mut head = [0u8; HEADER_LEN];
    s.read_exact(&mut head).await.ok()?;
    let len = u32::from_be_bytes([head[2], head[3], head[4], head[5]]) as usize;
    let mut frame = head.to_vec();
    frame.resize(HEADER_LEN + len, 0);
    s.read_exact(&mut frame[HEADER_LEN..]).await.ok()?;
    decode_frame(&frame, limits).ok().map(|(m, _)| m)
}

/// The reason a client connection was closed with, observed through its control stream.
async fn closed_reason(s: &mut QuicStream, limits: &Limits) -> Option<CloseReason> {
    closed_reason_confirming(s, limits, false).await
}

/// Like [`closed_reason`], but answers a received `Admission` with the connector's
/// confirming `Ping` when `confirm` is set.
async fn closed_reason_confirming(
    s: &mut QuicStream,
    limits: &Limits,
    confirm: bool,
) -> Option<CloseReason> {
    loop {
        let mut head = [0u8; HEADER_LEN];
        match timeout(2 * SECOND, s.read_exact(&mut head)).await.ok()? {
            Ok(_) => {
                let len = u32::from_be_bytes([head[2], head[3], head[4], head[5]]) as usize;
                let mut frame = head.to_vec();
                frame.resize(HEADER_LEN + len, 0);
                s.read_exact(&mut frame[HEADER_LEN..]).await.ok()?;
                match decode_frame(&frame, limits) {
                    Ok((Message::Close { reason }, _)) => return Some(reason),
                    Ok((Message::Admission { generation, .. }, _)) if confirm => {
                        let ping = Message::Ping {
                            nonce: generation.get(),
                        };
                        s.write_all(&encode_frame(&ping, limits).unwrap())
                            .await
                            .ok()?;
                    }
                    _ => {}
                }
            }
            Err(e) => {
                return match StreamError::from_io(&e)? {
                    StreamError::SessionClosed(r) | StreamError::Reset(r) => Some(r),
                    _ => None,
                };
            }
        }
    }
}

/// A signer that claims one public key and signs with another.
struct Lying {
    claimed: PublicKey,
    key: TestKey,
}

impl DeviceSigner for Lying {
    fn device_key(&self) -> PublicKey {
        self.claimed.clone()
    }
    fn sign_proof(&self, message: &[u8]) -> Signature {
        self.key.sign(message)
    }
}

// ---------------------------------------------------------------------------------
// Success

#[tokio::test]
async fn authenticated_device_is_admitted_over_quic_and_carries_data() {
    let mut w = World::new("admitted");
    let device = w.active_device(1);
    let (host, client) = w.handshake(&w.auth(&device)).await;
    let (host, _hc, handle) = host.unwrap();
    let (client, _cc, _cancel) = client.unwrap();
    // Both sides bound the same session and generation.
    assert_eq!(handle.generation(), client.generation());
    assert_eq!(host.generation(), client.generation());
    assert_eq!(host.context().session(), client.context().session());
    assert_eq!(handle.session(), host.context().session());
    assert_eq!(handle.device(), &device.public());
    assert_eq!(handle.enrollment(), &device.enrollment);
    assert!(handle.is_current());
    assert_eq!(
        w.sessions.active_generation(&device.enrollment),
        Some(handle.generation())
    );
    assert!(carries_data(&host, &client).await);
}

// ---------------------------------------------------------------------------------
// Identity and policy outcomes

async fn refused<K: DeviceSigner>(
    w: &World,
    auth: &ConnectorAuthenticator<K>,
) -> (HandshakeError, HandshakeError) {
    let (host, client) = w.handshake(auth).await;
    (host.err().unwrap(), client.err().unwrap())
}

#[tokio::test]
async fn unknown_foreign_pending_and_revoked_enrollments_are_refused_with_typed_reasons() {
    let mut w = World::new("refusals");
    let active = w.active_device(1);
    let other = w.active_device(2);
    let pending = w.enroll(3);
    let revoked = w.active_device(4);
    w.revoke(&revoked);

    // Unknown enrollment and an enrollment held by another key look identical.
    let unknown = w.auth_with(
        EnrollmentId::parse("enr_00000000000000000000000000000001").unwrap(),
        active.key.clone(),
    );
    let foreign = w.auth_with(other.enrollment, active.key.clone());
    for auth in [&unknown, &foreign] {
        let (h, c) = refused(&w, auth).await;
        assert_eq!(h, HandshakeError::NotEnrolled);
        assert_eq!(c, HandshakeError::Refused(CloseReason::NotEnrolled));
        assert!(!c.permits_retry() && !c.permits_fallback());
    }

    let (h, c) = refused(&w, &w.auth(&pending)).await;
    assert_eq!(h, HandshakeError::PendingApproval);
    assert_eq!(c, HandshakeError::Refused(CloseReason::PendingApproval));
    assert!(c.permits_retry() && !c.permits_fallback());

    // Once the approval window has passed the outcome is terminal, not "pending".
    w.clock
        .0
        .store(NOW + PENDING_LIFETIME - 1, Ordering::Release);
    let (h, _) = refused(&w, &w.auth(&pending)).await;
    assert_eq!(h, HandshakeError::PendingApproval);
    w.clock.0.store(NOW + PENDING_LIFETIME, Ordering::Release);
    let (h, c) = refused(&w, &w.auth(&pending)).await;
    assert_eq!(h, HandshakeError::ApprovalExpired);
    assert_eq!(c, HandshakeError::Refused(CloseReason::ApprovalExpired));
    assert!(!h.permits_retry() && !c.permits_retry() && !c.permits_fallback());
    w.clock.0.store(NOW, Ordering::Release);

    let (h, c) = refused(&w, &w.auth(&revoked)).await;
    assert_eq!(h, HandshakeError::Revoked);
    assert_eq!(c, HandshakeError::Refused(CloseReason::Revoked));
    assert!(!c.permits_retry() && !c.permits_fallback());

    // Nothing was installed for any refusal; the other device is unaffected.
    assert_eq!(w.sessions.active_sessions(), 0);
    let live = w.live(&other).await;
    assert_eq!(
        w.sessions.active_generation(&other.enrollment),
        Some(live.generation)
    );
}

#[tokio::test]
async fn bad_proofs_are_refused_before_any_enrollment_status_is_revealed() {
    let mut w = World::new("bad-proofs");
    let device = w.active_device(1);
    let revoked = w.active_device(2);
    w.revoke(&revoked);
    let attacker = TestKey::new(66);

    // Claims the device's key, signs with another: for an active and a revoked
    // enrollment the outcome is the same, so status leaks only to the key holder.
    for target in [&device, &revoked] {
        let lying = Lying {
            claimed: target.public(),
            key: attacker.clone(),
        };
        let (h, c) = refused(&w, &w.auth_with(target.enrollment, lying)).await;
        assert_eq!(h, HandshakeError::AuthenticationFailed);
        assert_eq!(
            c,
            HandshakeError::Refused(CloseReason::AuthenticationFailed)
        );
        assert!(!c.permits_retry());
    }

    // A malformed (small-order) key sent on the wire is refused the same way.
    let mut bad_bytes = attacker.public_key().as_bytes().to_vec();
    bad_bytes[..32].fill(0);
    bad_bytes[0] = 1;
    let bad_box: Box<[u8; PUBLIC_KEY_LEN]> = bad_bytes.into_boxed_slice().try_into().unwrap();
    let enrollment = device.enrollment;
    let (_, reason, admitted) = manual_client(
        &w,
        move |_| Message::Authenticate {
            enrollment: Opaque(*enrollment.as_bytes()),
            device_key: OpaqueBox(bad_box.clone()),
            max_streams: 1,
            max_datagram_bytes: 0,
            signature: OpaqueBox(Box::new([0; SIGNATURE_LEN])),
        },
        Duration::ZERO,
    )
    .await;
    assert!(!admitted);
    assert_eq!(reason, Some(CloseReason::AuthenticationFailed));
    assert_eq!(w.sessions.active_sessions(), 0);
}

#[tokio::test]
async fn proof_is_bound_to_every_transcript_field() {
    let device = TestKey::new(1);
    let host = public(&TestKey::new(2));
    let base = Transcript {
        host: host.clone(),
        device: device.public_key(),
        enrollment: EnrollmentId::parse("enr_0102030405060708090a0b0c0d0e0f10").unwrap(),
        session: SessionId::new([3; 16]).unwrap(),
        nonce: [4; 32],
        binding: ChannelBinding::from_bytes([5; 32]),
        transport: Transport::Quic,
        offer_datagrams: false,
        connector_max_streams: 128,
        connector_max_datagram_bytes: 0,
        challenge_ms: 30_000,
    };
    let signature = device.sign(&device_proof_message(&base));
    let key = public(&device);
    assert!(key.verify(&device_proof_message(&base), &signature));
    let other_host = public(&TestKey::new(9));
    let other_device = public(&TestKey::new(8));
    type Mutation = Box<dyn Fn(&mut Transcript)>;
    let mutations: Vec<Mutation> = vec![
        Box::new(move |t| t.host = other_host.clone()),
        Box::new(move |t| t.device = other_device.clone()),
        Box::new(|t| {
            t.enrollment = EnrollmentId::parse("enr_ffffffffffffffffffffffffffffffff").unwrap()
        }),
        Box::new(|t| t.session = SessionId::new([6; 16]).unwrap()),
        Box::new(|t| t.nonce[31] ^= 1),
        Box::new(|t| t.binding = ChannelBinding::from_bytes([7; 32])),
        Box::new(|t| t.transport = Transport::Wss),
        Box::new(|t| t.offer_datagrams = true),
        Box::new(|t| t.connector_max_streams = 127),
        Box::new(|t| t.connector_max_datagram_bytes = 1),
        Box::new(|t| t.challenge_ms = 60_000),
    ];
    for mutate in &mutations {
        let mut t = base.clone();
        mutate(&mut t);
        assert!(!key.verify(&device_proof_message(&t), &signature));
    }
    // Purpose separation: a device proof never verifies as an admission, nor an
    // A02 enrollment request as a device proof.
    let terms = AdmissionTerms {
        generation: Generation::new(1).unwrap(),
        datagrams: false,
        max_streams: 128,
        max_datagram_bytes: 0,
        admission_ms: 30_000,
    };
    assert!(!key.verify(&admission_message(&base, &terms), &signature));
    let enrollment = device.sign(&enrollment_request_message(&host, &key, "laptop", NOW));
    assert!(!key.verify(&device_proof_message(&base), &enrollment));
    // The admission binds the generation and negotiated terms too.
    let admitting = TestKey::new(2);
    let admission = admitting.sign(&admission_message(&base, &terms));
    assert!(host.verify(&admission_message(&base, &terms), &admission));
    for t in [
        AdmissionTerms {
            generation: Generation::new(2).unwrap(),
            ..terms
        },
        AdmissionTerms {
            datagrams: true,
            ..terms
        },
        AdmissionTerms {
            max_streams: 1,
            ..terms
        },
        AdmissionTerms {
            max_datagram_bytes: 9,
            ..terms
        },
        AdmissionTerms {
            admission_ms: 1,
            ..terms
        },
    ] {
        assert!(!host.verify(&admission_message(&base, &t), &admission));
    }
}

/// Hand-built connector: Hello, then the given Authenticate (or one built from the
/// challenge by `answer`). Returns the challenge and the reason the host ended with.
async fn manual_client(
    w: &World,
    answer: impl FnOnce(&QuicStreamContext) -> Message,
    delay: Duration,
) -> (Message, Option<CloseReason>, bool) {
    manual_client_with(w, answer, delay, true).await
}

/// `confirm`: answer an admission with the confirming `Ping`, as a real connector does.
async fn manual_client_with(
    w: &World,
    answer: impl FnOnce(&QuicStreamContext) -> Message,
    delay: Duration,
    confirm: bool,
) -> (Message, Option<CloseReason>, bool) {
    let accept = async {
        let pending = w.listener.accept().await.unwrap();
        accept_quic(&w.host, pending).await
    };
    let client = async {
        let pending = w.connector.connect(w.addr, "localhost").await.unwrap();
        let mut control = pending.control().await.unwrap();
        let offer = Capabilities::new(Transport::Quic, false).unwrap();
        write_msg(
            &mut control,
            &Message::Hello {
                capabilities: offer,
            },
            &w.limits,
        )
        .await;
        let challenge = read_msg(&mut control, &w.limits).await.unwrap();
        let Message::Challenge {
            session,
            nonce,
            expires_in_ms,
        } = challenge.clone()
        else {
            panic!("expected a challenge");
        };
        let ctx = QuicStreamContext {
            binding: pending.channel_binding(session).unwrap(),
            session,
            nonce: nonce.0,
            challenge_ms: expires_in_ms,
        };
        tokio::time::sleep(delay).await;
        // The host may already have closed (an expired challenge).
        let _ = control
            .write_all(&encode_frame(&answer(&ctx), &w.limits).unwrap())
            .await;
        let reason = closed_reason_confirming(&mut control, &w.limits, confirm).await;
        (challenge, reason, pending)
    };
    let (host, (challenge, reason, _pending)) = tokio::join!(accept, client);
    if let (true, Err(e)) = (confirm, &host) {
        assert_eq!(Some(e.close_reason()), reason);
    }
    (challenge, reason, host.is_ok())
}

struct QuicStreamContext {
    binding: ChannelBinding,
    session: SessionId,
    nonce: [u8; 32],
    challenge_ms: u32,
}

#[tokio::test]
async fn a_proof_replayed_on_another_connection_fails_even_with_repeated_nonces() {
    // Broken randomness repeats the session ID and nonce on every connection; the
    // TLS channel binding still differs, so a captured proof cannot be replayed.
    let setup = Setup {
        entropy: Box::new(Constant(0x42)),
        ..Setup::default()
    };
    let mut w = World::with("replay", setup);
    let device = w.active_device(1);
    let captured = Arc::new(Mutex::new(None));
    let keep = Arc::clone(&captured);
    let dev = device.clone();
    let host_key = w.host_key();
    let (first, _, admitted) = manual_client(
        &w,
        move |ctx| {
            let m = authenticate_for(host_key.clone(), &dev, ctx);
            *keep.lock().unwrap() = Some(m.clone());
            m
        },
        Duration::ZERO,
    )
    .await;
    assert!(admitted, "the genuine proof is admitted");
    let replay = captured.lock().unwrap().clone().unwrap();
    let (second, reason, admitted) = manual_client(&w, move |_| replay, Duration::ZERO).await;
    assert_eq!(first, second, "broken entropy repeats the challenge");
    assert!(!admitted);
    assert_eq!(reason, Some(CloseReason::AuthenticationFailed));
}

fn authenticate_for(host: PublicKey, device: &Device, ctx: &QuicStreamContext) -> Message {
    let t = Transcript {
        host,
        device: device.public(),
        enrollment: device.enrollment,
        session: ctx.session,
        nonce: ctx.nonce,
        binding: ctx.binding,
        transport: Transport::Quic,
        offer_datagrams: false,
        connector_max_streams: 128,
        connector_max_datagram_bytes: 0,
        challenge_ms: ctx.challenge_ms,
    };
    Message::Authenticate {
        enrollment: Opaque(*device.enrollment.as_bytes()),
        device_key: boxed_pk(&t.device),
        max_streams: 128,
        max_datagram_bytes: 0,
        signature: boxed_sig(&device.key.sign(&device_proof_message(&t))),
    }
}

#[tokio::test]
async fn fresh_challenges_differ_per_connection() {
    let mut w = World::new("fresh");
    let device = w.active_device(1);
    let dev = device.clone();
    let key = w.host_key();
    let key_a = key.clone();
    let (a, _, ok_a) = manual_client(
        &w,
        move |ctx| authenticate_for(key_a, &dev, ctx),
        Duration::ZERO,
    )
    .await;
    let dev = device.clone();
    let (b, _, ok_b) = manual_client(
        &w,
        move |ctx| authenticate_for(key, &dev, ctx),
        Duration::ZERO,
    )
    .await;
    assert!(ok_a && ok_b);
    let (
        Message::Challenge {
            session: s1,
            nonce: n1,
            expires_in_ms,
        },
        Message::Challenge {
            session: s2,
            nonce: n2,
            ..
        },
    ) = (a, b)
    else {
        panic!("challenges");
    };
    assert_ne!(s1, s2);
    assert_ne!(n1, n2);
    assert!(expires_in_ms <= 60_000);
}

#[tokio::test]
async fn a_proof_after_the_challenge_expired_is_refused() {
    let setup = Setup {
        config: config(5_000, 600, 30_000),
        ..Setup::default()
    };
    let mut w = World::with("expired-challenge", setup);
    let device = w.active_device(1);
    let key = w.host_key();
    let dev = device.clone();
    let started = Instant::now();
    let key_a = key.clone();
    let (_, reason, admitted) = manual_client(
        &w,
        move |ctx| authenticate_for(key_a, &dev, ctx),
        Duration::from_millis(800),
    )
    .await;
    assert!(!admitted);
    assert_eq!(reason, Some(CloseReason::Timeout));
    assert!(started.elapsed() < 3 * SECOND);
    assert_eq!(w.sessions.active_sessions(), 0);
    // Just inside the window it succeeds.
    let dev = device.clone();
    let (_, _, admitted) = manual_client(
        &w,
        move |ctx| authenticate_for(key, &dev, ctx),
        Duration::from_millis(20),
    )
    .await;
    assert!(admitted);
}

#[tokio::test]
async fn transport_substitution_and_out_of_order_frames_are_protocol_errors() {
    let mut w = World::new("order");
    let device = w.active_device(1);
    let limits = w.limits;
    for first in [
        // A Hello claiming WSS on a QUIC connection.
        Message::Hello {
            capabilities: Capabilities::new(Transport::Wss, false).unwrap(),
        },
        // Authenticate before any challenge.
        Message::Authenticate {
            enrollment: Opaque(*device.enrollment.as_bytes()),
            device_key: boxed_pk(&device.public()),
            max_streams: 1,
            max_datagram_bytes: 0,
            signature: OpaqueBox(Box::new([0; SIGNATURE_LEN])),
        },
        Message::Ping { nonce: 1 },
    ] {
        let accept = async {
            let pending = w.listener.accept().await.unwrap();
            accept_quic(&w.host, pending).await.err()
        };
        let client = async {
            let pending = w.connector.connect(w.addr, "localhost").await.unwrap();
            let mut control = pending.control().await.unwrap();
            write_msg(&mut control, &first, &limits).await;
            (closed_reason(&mut control, &limits).await, pending)
        };
        let (host, (reason, _p)) = tokio::join!(accept, client);
        assert_eq!(host, Some(HandshakeError::Protocol));
        assert_eq!(reason, Some(CloseReason::ProtocolError));
    }
    // A second Hello instead of Authenticate.
    let (_, reason, _) = manual_client(
        &w,
        |_| Message::Hello {
            capabilities: Capabilities::new(Transport::Quic, false).unwrap(),
        },
        Duration::ZERO,
    )
    .await;
    assert_eq!(reason, Some(CloseReason::ProtocolError));
    assert_eq!(w.sessions.active_sessions(), 0);
}

// ---------------------------------------------------------------------------------
// Connector-side verification

#[tokio::test]
async fn connector_refuses_an_admission_signed_by_another_host() {
    let mut w = World::new("impostor");
    let device = w.active_device(1);
    // A host serving the same store but signing with a different identity: the
    // connector verifies against the key it pinned at pairing.
    let other = TempDir::new("impostor-identity");
    let impostor = open_host_state(&other.0.join("state"), &mut Constant(8), BUSY).unwrap();
    assert_ne!(impostor.identity.public_key(), w.host_key());
    let host = HostAuthenticator::new(
        Arc::new(impostor.identity),
        Arc::clone(&w.sessions),
        w.limits,
        w.config,
        false,
        Box::new(OsEntropy),
    );
    let auth = w.auth(&device);
    let accept = async {
        let pending = w.listener.accept().await.unwrap();
        accept_quic(&host, pending).await
    };
    let client = async {
        let pending = w.connector.connect(w.addr, "localhost").await.unwrap();
        connect_quic(&auth, pending).await
    };
    let (h, c) = tokio::join!(accept, client);
    // The impostor's proof check already fails: the device signed for the pinned key.
    assert_eq!(h.err(), Some(HandshakeError::AuthenticationFailed));
    assert!(c.is_err());
}

/// A fake host that answers Hello with whatever frames `script` produces.
async fn fake_host(
    w: &World,
    device: &Device,
    script: impl FnOnce(SessionId, [u8; 32], ChannelBinding) -> Vec<Message>,
) -> HandshakeError {
    let limits = w.limits;
    let accept = async {
        let pending = w.listener.accept().await.unwrap();
        let mut control = pending.control().await.unwrap();
        let _hello = read_msg(&mut control, &limits).await.unwrap();
        let session = SessionId::new([0x11; 16]).unwrap();
        let nonce = [0x22; 32];
        let binding = pending.channel_binding(session).unwrap();
        for m in script(session, nonce, binding) {
            write_msg(&mut control, &m, &limits).await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        drop(control);
        pending
    };
    let auth = w.auth(device);
    let client = async {
        let pending = w.connector.connect(w.addr, "localhost").await.unwrap();
        connect_quic(&auth, pending).await
    };
    let (_pending, c) = tokio::join!(accept, client);
    c.err().unwrap()
}

#[tokio::test]
async fn connector_verifies_order_session_and_admission_signature() {
    let mut w = World::new("connector-checks");
    let device = w.active_device(1);
    let challenge = |session, nonce| Message::Challenge {
        session,
        nonce: Opaque(nonce),
        expires_in_ms: 30_000,
    };
    let ack = Message::HelloAck {
        capabilities: Capabilities::new(Transport::Quic, false).unwrap(),
        max_streams: 8,
        max_datagram_bytes: 0,
    };
    // HelloAck before Challenge.
    let e = fake_host(&w, &device, |_, _, _| vec![ack.clone()]).await;
    assert_eq!(e, HandshakeError::Protocol);
    assert!(!e.permits_fallback());
    // Admission with a forged signature.
    let a = ack.clone();
    let e = fake_host(&w, &device, move |s, n, _| {
        vec![
            challenge(s, n),
            a,
            Message::Admission {
                session: s,
                generation: Generation::new(1).unwrap(),
                expires_in_ms: 30_000,
                signature: OpaqueBox(Box::new([7; SIGNATURE_LEN])),
            },
        ]
    })
    .await;
    assert_eq!(e, HandshakeError::AuthenticationFailed);
    assert!(!e.permits_retry() && !e.permits_fallback());
    // Admission for another session.
    let a = ack.clone();
    let e = fake_host(&w, &device, move |s, n, _| {
        vec![
            challenge(s, n),
            a,
            Message::Admission {
                session: SessionId::new([0x33; 16]).unwrap(),
                generation: Generation::new(1).unwrap(),
                expires_in_ms: 30_000,
                signature: OpaqueBox(Box::new([7; SIGNATURE_LEN])),
            },
        ]
    })
    .await;
    assert_eq!(e, HandshakeError::Protocol);
    // A HelloAck granting datagrams that were not offered.
    let e = fake_host(&w, &device, move |s, n, _| {
        vec![
            challenge(s, n),
            Message::HelloAck {
                capabilities: Capabilities::new(Transport::Quic, true).unwrap(),
                max_streams: 8,
                max_datagram_bytes: 1200,
            },
        ]
    })
    .await;
    assert_eq!(e, HandshakeError::Protocol);
    // Silence after Hello: the connector's own phase deadline ends it.
    let started = Instant::now();
    let e = fake_host(&w, &device, |_, _, _| vec![]).await;
    assert!(
        matches!(e, HandshakeError::Timeout | HandshakeError::Unreachable),
        "{e:?}"
    );
    assert!(started.elapsed() < 4 * SECOND);
}

#[tokio::test]
async fn an_expired_admission_cannot_be_bound() {
    let setup = Setup {
        config: config(2_000, 30_000, 50),
        ..Setup::default()
    };
    let mut w = World::with("expired-admission", setup);
    let device = w.active_device(1);
    let auth = w.auth(&device);
    let accept = async {
        let pending = w.listener.accept().await.unwrap();
        let mut control = pending.control().await.unwrap();
        let admission = w.host.accept(&pending, &mut control).await.unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        (pending.bind(admission.admitted).err(), admission.handle)
    };
    let client = async {
        let pending = w.connector.connect(w.addr, "localhost").await.unwrap();
        let mut control = pending.control().await.unwrap();
        let admission = auth.connect(&pending, &mut control).await.unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        pending.bind(admission.admitted).err()
    };
    let ((host, _handle), client) = tokio::join!(accept, client);
    assert_eq!(host, Some(QuicError::Expired));
    assert_eq!(client, Some(QuicError::Expired));
}

// ---------------------------------------------------------------------------------
// Ownership, supersession and revocation

#[tokio::test]
async fn a_newer_session_supersedes_the_older_one_promptly() {
    let mut w = World::new("supersede");
    let device = w.active_device(1);
    let old = w.live(&device).await;
    let new = w.live(&device).await;
    assert!(new.generation > old.generation);
    // The old session is closed with Superseded promptly and its owner released it.
    let reason = timeout(SECOND, old.client.closed()).await.unwrap();
    assert_eq!(reason, CloseReason::Superseded);
    assert_eq!(
        timeout(SECOND, old.served).await.unwrap().unwrap(),
        CloseReason::Superseded
    );
    assert!(old.client.open().await.is_err());
    // The new one is installed and live; the old release did not remove it.
    assert_eq!(
        w.sessions.active_generation(&device.enrollment),
        Some(new.generation)
    );
    assert!(
        timeout(Duration::from_millis(200), new.client.closed())
            .await
            .is_err()
    );
    assert_eq!(w.sessions.blocked_cleanups(), 0);
}

#[tokio::test]
async fn concurrent_replacements_leave_exactly_the_newest_session() {
    let mut w = World::new("concurrent");
    let device = w.active_device(1);
    let w = Arc::new(w);
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let w = Arc::clone(&w);
        let device = device.clone();
        tasks.push(tokio::spawn(async move {
            let (host, client) = w.handshake(&w.auth(&device)).await;
            let served = host.ok().map(|(s, c, h)| (h.generation(), serve(s, c, h)));
            (served, client.ok())
        }));
    }
    let mut results = Vec::new();
    for t in tasks {
        results.push(t.await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let current = w.sessions.active_generation(&device.enrollment).unwrap();
    let mut live = 0;
    for (served, client) in &results {
        let Some((client, _control, _cancel)) = client else {
            continue;
        };
        let open = timeout(Duration::from_millis(100), client.closed())
            .await
            .is_err();
        if open {
            live += 1;
            assert_eq!(client.generation(), current);
        } else {
            assert_eq!(client.closed().await, CloseReason::Superseded);
        }
        let _ = served;
    }
    assert_eq!(live, 1);
    assert_eq!(w.sessions.active_sessions(), 1);
}

#[tokio::test]
async fn out_of_order_completion_and_late_release_never_displace_the_newer_session() {
    let mut w = World::new("late-release");
    let device = w.active_device(1);
    let auth = w.auth(&device);
    // Two handshakes complete authentication, older first, but neither has bound yet.
    async fn admit(
        w: &World,
        auth: &ConnectorAuthenticator<TestKey>,
    ) -> (
        carrothole::quic::PendingConnection,
        carrothole::session::HostAdmission,
        carrothole::quic::PendingConnection,
        carrothole::session::ConnectorAdmission,
        QuicStream,
        QuicStream,
    ) {
        let accept = async {
            let pending = w.listener.accept().await.unwrap();
            let mut control = pending.control().await.unwrap();
            let a = w.host.accept(&pending, &mut control).await.unwrap();
            (pending, a, control)
        };
        let client = async {
            let pending = w.connector.connect(w.addr, "localhost").await.unwrap();
            let mut control = pending.control().await.unwrap();
            let a = auth.connect(&pending, &mut control).await.unwrap();
            (pending, a, control)
        };
        let ((hp, ha, hc), (cp, ca, cc)) = tokio::join!(accept, client);
        (hp, ha, cp, ca, hc, cc)
    }
    let (old_pending, old, old_client_pending, old_client, _a, _b) = admit(&w, &auth).await;
    let (new_pending, new, new_client_pending, new_client, _c, _d) = admit(&w, &auth).await;
    // Issuance only registers pending sessions: nothing is live or displaced yet.
    assert!(new.handle.generation() > old.handle.generation());
    assert_eq!(w.sessions.pending_sessions(), 2);
    assert_eq!(w.sessions.active_sessions(), 0);
    assert!(!old.handle.is_current() && !new.handle.is_current());
    let (old_handle_generation, new_generation) =
        (old.handle.generation(), new.handle.generation());
    // The newer binds first and goes live; the older, finishing later, cannot.
    let (new_session, new_handle) = bind_quic(new_pending, new).await.unwrap();
    let new_client = new_client_pending.bind(new_client.admitted).unwrap();
    assert_eq!(w.sessions.pending_sessions(), 0);
    let old_client = old_client_pending.bind(old_client.admitted).ok();
    assert_eq!(
        bind_quic(old_pending, old).await.err(),
        Some(HandshakeError::Superseded)
    );
    drop(old_client);
    assert!(old_handle_generation < new_generation);
    assert_eq!(
        w.sessions.active_generation(&device.enrollment),
        Some(new_generation)
    );
    assert!(new_handle.is_current());
    assert_eq!(w.sessions.blocked_cleanups(), 0);
    assert!(carries_data(&new_session, &new_client).await);
    assert!(
        timeout(Duration::from_millis(200), new_session.closed())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn a_newer_handshake_that_never_binds_leaves_the_live_session_in_place() {
    let mut w = World::new("pending-supersede");
    let device = w.active_device(1);
    let auth = w.auth(&device);
    let live = w.live(&device).await;
    async fn authenticated(
        w: &World,
        auth: &ConnectorAuthenticator<TestKey>,
    ) -> (
        carrothole::quic::PendingConnection,
        carrothole::session::HostAdmission,
        carrothole::quic::PendingConnection,
        QuicStream,
        QuicStream,
    ) {
        let accept = async {
            let pending = w.listener.accept().await.unwrap();
            let mut control = pending.control().await.unwrap();
            let a = w.host.accept(&pending, &mut control).await.unwrap();
            (pending, a, control)
        };
        let client = async {
            let pending = w.connector.connect(w.addr, "localhost").await.unwrap();
            let mut control = pending.control().await.unwrap();
            auth.connect(&pending, &mut control).await.unwrap();
            (pending, control)
        };
        let ((hp, ha, hc), (cp, cc)) = tokio::join!(accept, client);
        (hp, ha, cp, hc, cc)
    }
    async fn still_live(w: &World, device: &Device, live: &Live, case: u8) {
        let closed = timeout(Duration::from_millis(200), live.client.closed()).await;
        assert!(closed.is_err(), "case {case}: {closed:?}");
        assert!(!live.served.is_finished());
        assert_eq!(
            w.sessions.active_generation(&device.enrollment),
            Some(live.generation)
        );
    }

    // 1. Authenticated and issued, then abandoned before the host binds: the pending
    //    handle drops unbound and the live session is untouched.
    let (pending, admission, _client, _hc, _cc) = authenticated(&w, &auth).await;
    assert!(admission.handle.generation() > live.generation);
    assert_eq!(w.sessions.pending_sessions(), 1);
    drop((pending, admission));
    assert_eq!(w.sessions.pending_sessions(), 0);
    still_live(&w, &device, &live, 1).await;

    // 2. The connector goes away after authenticating; the host bind fails and the
    //    live session is untouched.
    let (pending, admission, client, mut hc, _cc) = authenticated(&w, &auth).await;
    client.refuse(CloseReason::Normal);
    // Wait until the host has seen the close.
    let mut buf = [0u8; 1];
    let _ = timeout(SECOND, hc.read(&mut buf)).await.unwrap();
    assert_eq!(
        bind_quic(pending, admission).await.err(),
        Some(HandshakeError::Lost)
    );
    still_live(&w, &device, &live, 2).await;
    assert_eq!(w.sessions.pending_sessions(), 0);

    // 3. The reviewer probe: a client that authenticates and aborts never displaces it.
    let dev = device.clone();
    let host_key = w.host_key();
    let (_, _, admitted) = manual_client_with(
        &w,
        move |ctx| authenticate_for(host_key, &dev, ctx),
        Duration::ZERO,
        false,
    )
    .await;
    assert!(!admitted, "an unconfirmed admission is not installed");
    still_live(&w, &device, &live, 3).await;

    // 4. Only a newer session that binds replaces it, promptly and with `Superseded`.
    let (pending, admission, client, _hc, _cc) = authenticated(&w, &auth).await;
    let (_session, handle) = bind_quic(pending, admission).await.unwrap();
    drop(client);
    assert_eq!(
        timeout(SECOND, live.client.closed()).await.unwrap(),
        CloseReason::Superseded
    );
    assert_eq!(
        w.sessions.active_generation(&device.enrollment),
        Some(handle.generation())
    );
    assert!(handle.is_current());
}

#[tokio::test]
async fn revocation_closes_the_live_session_and_acknowledges_its_work() {
    let mut w = World::new("revoke-live");
    let device = w.active_device(1);
    let other = w.active_device(2);
    let live = w.live(&device).await;
    let bystander = w.live(&other).await;
    w.revoke(&device);
    assert_eq!(w.disconnect_work(), 1);
    assert_eq!(w.sessions.process_disconnects().await, Ok(1));
    assert_eq!(
        timeout(SECOND, live.client.closed()).await.unwrap(),
        CloseReason::Revoked
    );
    assert_eq!(
        timeout(SECOND, live.served).await.unwrap().unwrap(),
        CloseReason::Revoked
    );
    assert_eq!(w.disconnect_work(), 0);
    assert_eq!(w.sessions.active_generation(&device.enrollment), None);
    // Other devices keep their sessions; the revoked one cannot come back.
    assert_eq!(
        w.sessions.active_generation(&other.enrollment),
        Some(bystander.generation)
    );
    assert!(
        timeout(Duration::from_millis(100), bystander.client.closed())
            .await
            .is_err()
    );
    let (h, c) = w.handshake(&w.auth(&device)).await;
    assert_eq!(h.err(), Some(HandshakeError::Revoked));
    assert_eq!(c.err(), Some(HandshakeError::Refused(CloseReason::Revoked)));
}

#[tokio::test]
async fn disconnect_store_work_does_not_block_the_async_runtime() {
    let mut w = World::new("revoke-store-worker");
    let device = w.active_device(1);
    let live = w.live(&device).await;
    w.revoke(&device);

    // Hold the single Store mutex from a blocking thread so the disconnect worker
    // stalls on realistic store contention. The current-thread runtime must still
    // advance timers while that worker is waiting.
    let store = Arc::clone(&w.store);
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let holder = tokio::task::spawn_blocking(move || {
        let _store = store.lock().unwrap();
        locked_tx.send(()).unwrap();
        release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    });
    locked_rx.recv().unwrap();

    let sessions = Arc::clone(&w.sessions);
    let processing = tokio::spawn(async move { sessions.process_disconnects().await });
    let auth = w.auth(&device);
    let handshake = w.handshake(&auth);
    tokio::pin!(handshake);
    let (host, client) = tokio::select! {
        _result = &mut handshake => panic!("handshake completed while the store was locked"),
        _ = tokio::time::sleep(Duration::from_millis(20)) => {
            timeout(
                Duration::from_millis(100),
                tokio::time::sleep(Duration::from_millis(10)),
            )
                .await
                .expect("runtime timer stalled behind SQLite");
            release_tx.send(()).unwrap();
            handshake.await
        }
    };
    holder.await.unwrap();
    assert_eq!(processing.await.unwrap(), Ok(1));
    assert_eq!(host.err(), Some(HandshakeError::Revoked));
    assert_eq!(
        client.err(),
        Some(HandshakeError::Refused(CloseReason::Revoked))
    );
    assert_eq!(w.disconnect_work(), 0);
    assert_eq!(w.sessions.active_generation(&device.enrollment), None);
    assert_eq!(
        timeout(SECOND, live.client.closed()).await.unwrap(),
        CloseReason::Revoked
    );
}

#[tokio::test]
async fn cancelling_disconnect_query_does_not_remove_session_ownership() {
    let mut w = World::new("cancel-revoke-query");
    let device = w.active_device(1);
    let live = w.live(&device).await;
    w.revoke(&device);

    let store = Arc::clone(&w.store);
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let holder = tokio::task::spawn_blocking(move || {
        let _store = store.lock().unwrap();
        locked_tx.send(()).unwrap();
        release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    });
    locked_rx.recv().unwrap();

    let sessions = Arc::clone(&w.sessions);
    let processing = tokio::spawn(async move { sessions.process_disconnects().await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    processing.abort();
    assert!(processing.await.unwrap_err().is_cancelled());

    release_tx.send(()).unwrap();
    holder.await.unwrap();
    assert_eq!(
        w.sessions.active_generation(&device.enrollment),
        Some(live.generation)
    );
    assert_eq!(w.sessions.process_disconnects().await, Ok(1));
    assert_eq!(w.disconnect_work(), 0);
    assert_eq!(w.sessions.active_generation(&device.enrollment), None);
    assert_eq!(
        timeout(SECOND, live.client.closed()).await.unwrap(),
        CloseReason::Revoked
    );
}

#[tokio::test]
async fn overlapping_disconnect_drains_wait_for_the_first_acknowledgement() {
    let mut w = World::with(
        "overlapping-disconnects",
        Setup {
            cleanup: Duration::from_secs(2),
            ..Setup::default()
        },
    );
    let device = w.active_device(1);
    let auth = w.auth(&device);
    let (host, client) = w.handshake(&auth).await;
    let (session, control, held) = host.unwrap();
    drop(session);
    drop(control);
    drop(client);
    w.revoke(&device);

    let sessions = Arc::clone(&w.sessions);
    let first = tokio::spawn(async move { sessions.process_disconnects().await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        !first.is_finished(),
        "the revoked handle should still be held"
    );

    let sessions = Arc::clone(&w.sessions);
    let second = tokio::spawn(async move { sessions.process_disconnects().await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        !second.is_finished(),
        "a duplicate drain must wait for cleanup"
    );
    assert_eq!(w.disconnect_work(), 1);

    drop(held);
    assert_eq!(first.await.unwrap(), Ok(1));
    assert_eq!(second.await.unwrap(), Ok(0));
    assert_eq!(w.disconnect_work(), 0);
    assert_eq!(w.sessions.active_generation(&device.enrollment), None);
}

#[tokio::test]
async fn revocation_during_the_handshake_wins() {
    let mut w = World::new("revoke-handshake");
    let device = w.active_device(1);
    let auth = w.auth(&device);
    // Revoked after authentication and issuance but before bind.
    let accept = async {
        let pending = w.listener.accept().await.unwrap();
        let mut control = pending.control().await.unwrap();
        let admission = w.host.accept(&pending, &mut control).await.unwrap();
        (pending, admission, control)
    };
    let client = async {
        let pending = w.connector.connect(w.addr, "localhost").await.unwrap();
        let mut control = pending.control().await.unwrap();
        let admission = auth.connect(&pending, &mut control).await.unwrap();
        (pending, admission, control)
    };
    let ((pending, admission, _hc), (client_pending, client_admission, _cc)) =
        tokio::join!(accept, client);
    w.revoke(&device);
    let sessions = Arc::clone(&w.sessions);
    let processing = tokio::spawn(async move { sessions.process_disconnects().await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        pending.bind(admission.admitted).err(),
        Some(QuicError::Cancelled(CloseReason::Revoked))
    );
    drop(admission.handle);
    // Bind before yielding to the asynchronous database acknowledgement.
    // Once QUIC delivers the close, a pending client correctly refuses to bind.
    let client = client_pending.bind(client_admission.admitted).unwrap();
    assert_eq!(processing.await.unwrap(), Ok(1));
    assert_eq!(
        timeout(SECOND, client.closed()).await.unwrap(),
        CloseReason::Revoked
    );

    // Revoked between Challenge and Authenticate: the issuance transaction refuses.
    let mut w = World::new("revoke-before-proof");
    let device = w.active_device(1);
    let gate = Arc::new(tokio::sync::Notify::new());
    let revoked = Arc::new(AtomicBool::new(false));
    let accept = async {
        let pending = w.listener.accept().await.unwrap();
        accept_quic(&w.host, pending).await.err()
    };
    let key = w.host_key();
    let dev = device.clone();
    let limits = w.limits;
    let g = Arc::clone(&gate);
    let r = Arc::clone(&revoked);
    let client = async {
        let pending = w.connector.connect(w.addr, "localhost").await.unwrap();
        let mut control = pending.control().await.unwrap();
        write_msg(
            &mut control,
            &Message::Hello {
                capabilities: Capabilities::new(Transport::Quic, false).unwrap(),
            },
            &limits,
        )
        .await;
        let Some(Message::Challenge {
            session,
            nonce,
            expires_in_ms,
        }) = read_msg(&mut control, &limits).await
        else {
            panic!()
        };
        g.notify_one();
        while !r.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let ctx = QuicStreamContext {
            binding: pending.channel_binding(session).unwrap(),
            session,
            nonce: nonce.0,
            challenge_ms: expires_in_ms,
        };
        write_msg(&mut control, &authenticate_for(key, &dev, &ctx), &limits).await;
        (closed_reason(&mut control, &limits).await, pending)
    };
    let revoke = async {
        gate.notified().await;
        {
            let host = w.host_key();
            let mut store = w.store.lock().unwrap();
            let request = w
                .owner
                .begin_key_command(
                    &mut store,
                    OwnerAction::RevokeEnrollment,
                    ObjectDigest::enrollment(&device.view),
                    1,
                    NOW,
                    &mut Seeded(900),
                )
                .unwrap();
            let proof = owner_proof(&request.message(&host));
            let command = w
                .owner
                .finish_key_command(&mut store, &request.ceremony, &proof, NOW)
                .unwrap();
            store
                .revoke_device(command, &device.enrollment, NOW)
                .unwrap();
        }
        revoked.store(true, Ordering::Release);
    };
    let (host, (reason, _p), ()) = tokio::join!(accept, client, revoke);
    assert_eq!(host, Some(HandshakeError::Revoked));
    assert_eq!(reason, Some(CloseReason::Revoked));
    assert_eq!(w.sessions.active_sessions(), 0);
}

#[tokio::test]
async fn issuance_rechecks_the_enrollment_inside_its_transaction() {
    let mut w = World::new("issuance");
    let active = w.active_device(1);
    let pending = w.enroll(2);
    let revoked = w.active_device(3);
    w.revoke(&revoked);
    let mut store = w.store.lock().unwrap();
    let first = store
        .issue_session(&active.enrollment, &active.public(), NOW)
        .unwrap();
    let second = store
        .issue_session(&active.enrollment, &active.public(), NOW)
        .unwrap();
    assert!(second.generation > first.generation);
    assert_eq!(first.revision, 1);
    assert_eq!(
        store.issue_session(&active.enrollment, &pending.public(), NOW),
        Err(PolicyError::NotFound)
    );
    assert_eq!(
        store.issue_session(&pending.enrollment, &pending.public(), NOW),
        Err(PolicyError::NotActive)
    );
    assert_eq!(
        store.issue_session(
            &pending.enrollment,
            &pending.public(),
            NOW + PENDING_LIFETIME
        ),
        Err(PolicyError::Expired)
    );
    assert_eq!(
        store.issue_session(&revoked.enrollment, &revoked.public(), NOW),
        Err(PolicyError::Revoked)
    );
    // A refused issuance takes no generation.
    let third = store
        .issue_session(&active.enrollment, &active.public(), NOW)
        .unwrap();
    assert_eq!(third.generation.get(), second.generation.get() + 1);
}

#[tokio::test]
async fn generations_survive_restart_and_restart_starts_offline() {
    let mut w = World::new("restart");
    let device = w.active_device(1);
    let live = w.live(&device).await;
    let before = live.generation;
    // Restart: drop the host process state and reopen the same directory.
    let state_dir = w.state_dir.clone();
    let World {
        dir,
        store,
        sessions,
        host,
        listener,
        ..
    } = w;
    drop((host, sessions, listener, live));
    drop(store);
    let mut reopened = open_host_state(&state_dir, &mut Constant(7), BUSY).unwrap();
    let after = reopened
        .store
        .issue_session(&device.enrollment, &device.public(), NOW)
        .unwrap();
    assert!(after.generation > before);
    let owner = SessionOwner::new(
        Arc::new(Mutex::new(reopened.store)),
        SECOND,
        Box::new(FakeClock(Arc::new(AtomicU64::new(NOW)))),
    );
    assert_eq!(owner.active_sessions(), 0);
    assert_eq!(owner.active_generation(&device.enrollment), None);
    drop(dir);
}

#[tokio::test]
async fn unacknowledged_disconnect_work_is_drained_after_restart() {
    let mut w = World::new("drain");
    let device = w.active_device(1);
    w.revoke(&device);
    assert_eq!(w.disconnect_work(), 1);
    // No session exists (a fresh owner after restart): the work is still acknowledged.
    assert_eq!(w.sessions.process_disconnects().await, Ok(1));
    assert_eq!(w.disconnect_work(), 0);
    assert_eq!(w.sessions.process_disconnects().await, Ok(0));
}

#[tokio::test]
async fn heartbeat_loss_ends_the_session_and_releases_ownership() {
    let short = limits(|c| c.idle_timeout = Duration::from_millis(600));
    let setup = Setup {
        limits: short,
        ..Setup::default()
    };
    let mut w = World::with("heartbeat", setup);
    let device = w.active_device(1);
    let relay = relay(w.addr).await;
    let auth = w.auth(&device);
    let accept = async {
        let pending = w.listener.accept().await.unwrap();
        accept_quic(&w.host, pending).await
    };
    let client = async {
        let pending = w.connector.connect(relay.addr, "localhost").await.unwrap();
        connect_quic(&auth, pending).await
    };
    let (host, client) = tokio::join!(accept, client);
    let (session, control, handle) = host.unwrap();
    let _client = client.unwrap();
    let served = serve(session, control, handle);
    assert_eq!(w.sessions.active_sessions(), 1);
    relay.blackhole.store(true, Ordering::Release);
    let reason = timeout(3 * SECOND, served).await.unwrap().unwrap();
    assert_eq!(reason, CloseReason::Timeout);
    assert_eq!(w.sessions.active_sessions(), 0);
}

#[tokio::test]
async fn shutdown_cancels_every_session_and_bounds_a_blocked_one() {
    let mut w = World::new("shutdown");
    let a = w.active_device(1);
    let b = w.active_device(2);
    let live = w.live(&a).await;
    // b's runtime never releases its handle.
    let (host, client) = w.handshake(&w.auth(&b)).await;
    let (_session, _control, held) = host.unwrap();
    let (blocked_client, _cc, _cancel) = client.unwrap();
    let started = Instant::now();
    // Each call counts only its own timeouts: a concurrent second call that finds
    // nothing left reports zero while the first waits out the blocked session.
    let (first, second) = tokio::join!(
        w.sessions.shutdown(CloseReason::Normal),
        w.sessions.shutdown(CloseReason::Normal)
    );
    assert_eq!((first, second), (1, 0));
    assert_eq!(w.sessions.blocked_cleanups(), 1);
    assert!(started.elapsed() < 2 * SECOND);
    assert_eq!(
        timeout(SECOND, live.client.closed()).await.unwrap(),
        CloseReason::Normal
    );
    assert_eq!(
        timeout(SECOND, blocked_client.closed()).await.unwrap(),
        CloseReason::Normal
    );
    assert!(!held.is_current());
    assert_eq!(w.sessions.active_sessions(), 0);
}

#[tokio::test]
async fn shutdown_fences_issuance_and_activation() {
    let mut w = World::new("shutdown-fence");
    let a = w.active_device(1);
    let auth = w.auth(&a);
    // Issued before shutdown, bound after it: refused, nothing installed.
    let accept = async {
        let pending = w.listener.accept().await.unwrap();
        let mut control = pending.control().await.unwrap();
        let admission = w.host.accept(&pending, &mut control).await.unwrap();
        (pending, admission, control)
    };
    let client = async {
        let pending = w.connector.connect(w.addr, "localhost").await.unwrap();
        let mut control = pending.control().await.unwrap();
        auth.connect(&pending, &mut control).await.unwrap();
        (pending, control)
    };
    let ((pending, admission, _hc), _client) = tokio::join!(accept, client);
    assert_eq!(w.sessions.pending_sessions(), 1);
    // The pending handle is still held here, so its release times out.
    assert_eq!(w.sessions.shutdown(CloseReason::Normal).await, 1);
    assert_eq!(
        bind_quic(pending, admission).await.err(),
        Some(HandshakeError::Refused(CloseReason::Normal))
    );
    assert_eq!(w.sessions.active_sessions(), 0);

    // A handshake after shutdown is refused with a typed, retryable reason.
    let (h, c) = refused(&w, &auth).await;
    assert_eq!(h, HandshakeError::ShuttingDown);
    assert_eq!(h.close_reason(), CloseReason::Unavailable);
    // The connector sees the Close frame or, if the connection close wins, a loss:
    // either way it may retry later and never falls back.
    assert!(
        matches!(
            c,
            HandshakeError::Refused(CloseReason::Unavailable) | HandshakeError::Lost
        ),
        "{c:?}"
    );
    assert!(h.permits_retry() && c.permits_retry() && !c.permits_fallback());
    assert_eq!(
        w.sessions.active_sessions() + w.sessions.pending_sessions(),
        0
    );
}

#[tokio::test]
async fn shutdown_racing_in_flight_handshakes_leaves_nothing_installed() {
    let mut w = World::new("shutdown-race");
    let devices: Vec<Device> = (1..=6).map(|seed| w.active_device(seed)).collect();
    let auths: Vec<_> = devices.iter().map(|d| w.auth(d)).collect();
    let w = &w;
    let handshakes = futures_join_all(auths.iter().map(|auth| async move {
        let (host, client) = w.handshake(auth).await;
        (host.ok(), client.ok())
    }));
    let shutdown = async {
        tokio::time::sleep(Duration::from_millis(5)).await;
        w.sessions.shutdown(CloseReason::Normal).await
    };
    let (results, _) = tokio::join!(handshakes, shutdown);
    // Whatever was admitted before the fence was cancelled; nothing got in after it.
    for (host, _client) in &results {
        if let Some((session, _, handle)) = host {
            assert!(!handle.is_current());
            assert_eq!(
                timeout(SECOND, session.closed()).await.unwrap(),
                CloseReason::Normal
            );
        }
    }
    assert_eq!(w.sessions.active_sessions(), 0);
    assert_eq!(w.sessions.pending_sessions(), 0);
    drop(results);
}

/// Run futures concurrently on one task (no extra dependency).
async fn futures_join_all<F: std::future::Future>(
    futures: impl Iterator<Item = F>,
) -> Vec<F::Output> {
    let mut handles: Vec<std::pin::Pin<Box<F>>> = futures.map(Box::pin).collect();
    let mut out: Vec<Option<F::Output>> = (0..handles.len()).map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut done = true;
        for (i, f) in handles.iter_mut().enumerate() {
            if out[i].is_none() {
                match f.as_mut().poll(cx) {
                    std::task::Poll::Ready(v) => out[i] = Some(v),
                    std::task::Poll::Pending => done = false,
                }
            }
        }
        if done {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
    out.into_iter().map(Option::unwrap).collect()
}

// ---------------------------------------------------------------------------------
// Limits, phases, retry and exposure

#[tokio::test]
async fn per_peer_pending_cap_refuses_excess_and_frees_on_bind_or_drop() {
    let setup = Setup {
        options: QuicOptions {
            max_pending_per_peer: 2,
            ..QuicOptions::default()
        },
        ..Setup::default()
    };
    let mut w = World::with("per-peer", setup);
    let device = w.active_device(1);
    let connect = || w.connector.connect(w.addr, "localhost");
    let (c1, s1) = tokio::join!(connect(), w.listener.accept());
    let (_c2, s2) = tokio::join!(connect(), w.listener.accept());
    let (s1, s2) = (s1.unwrap(), s2.unwrap());
    // A third pending connection from the same peer is refused at its first
    // validated packet, never queued.
    assert!(connect().await.is_err());
    assert!(
        timeout(Duration::from_millis(300), w.listener.accept())
            .await
            .is_err()
    );
    // Dropping a pending connection frees its slot.
    drop(s2);
    let (_c4, s4) = tokio::join!(connect(), w.listener.accept());
    let _s4 = s4.unwrap();
    // So does binding one through the full handshake.
    let auth = w.auth(&device);
    let (host, client) = tokio::join!(accept_quic(&w.host, s1), connect_quic(&auth, c1.unwrap()));
    let _bound = (host.unwrap(), client.unwrap());
    // Bounded, so a leaked permit fails here instead of hanging.
    let (_c5, s5) = timeout(2 * SECOND, async {
        tokio::join!(connect(), w.listener.accept())
    })
    .await
    .expect("a freed per-peer slot admits a new connection");
    assert!(s5.is_ok());

    // The limiter groups IPv6 /64s and IPv4-mapped addresses with their IPv4 address.
    let limiter = PeerLimiter::new(1);
    let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let held = limiter.try_acquire(v4).unwrap();
    assert!(
        limiter
            .try_acquire(IpAddr::V6(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped()))
            .is_none()
    );
    assert!(
        limiter
            .try_acquire(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)))
            .is_some()
    );
    let a: Ipv6Addr = "2001:db8:1:2::1".parse().unwrap();
    let b: Ipv6Addr = "2001:db8:1:2:ffff::9".parse().unwrap();
    let c: Ipv6Addr = "2001:db8:1:3::1".parse().unwrap();
    let _a = limiter.try_acquire(IpAddr::V6(a)).unwrap();
    assert!(limiter.try_acquire(IpAddr::V6(b)).is_none());
    assert!(limiter.try_acquire(IpAddr::V6(c)).is_some());
    drop(held);
    assert_eq!(limiter.pending(v4), 0);
    assert!(limiter.try_acquire(v4).is_some());
    assert!(
        !format!(
            "{limiter:?} {held_dbg:?}",
            held_dbg = limiter.try_acquire(v4)
        )
        .contains("192.0.2")
    );
}

#[tokio::test]
async fn one_peer_cannot_exhaust_the_global_pending_slots() {
    let setup = Setup {
        options: QuicOptions {
            max_pending_handshakes: 3,
            max_pending_per_peer: 2,
            ..QuicOptions::default()
        },
        ..Setup::default()
    };
    let w = World::with("global-slots", setup);
    let connect = |addr| w.connector.connect(addr, "localhost");
    // Peer 127.0.0.1 holds its two slots; its further attempts are refused before they
    // can take the third, global one.
    let (_a1, s1) = tokio::join!(connect(w.addr), w.listener.accept());
    let (_a2, s2) = tokio::join!(connect(w.addr), w.listener.accept());
    let (_s1, _s2) = (s1.unwrap(), s2.unwrap());
    for _ in 0..4 {
        assert!(connect(w.addr).await.is_err());
    }
    // Another peer still gets the remaining global slot.
    let other = relay_from(w.addr, Ipv4Addr::new(127, 0, 0, 2)).await;
    let (b1, s3) = timeout(2 * SECOND, async {
        tokio::join!(connect(other.addr), w.listener.accept())
    })
    .await
    .expect("another peer is not starved");
    let (_b1, _s3) = (b1.unwrap(), s3.unwrap());
    // Now the global cap is full for everyone.
    let (b2, s4) = tokio::join!(
        connect(other.addr),
        timeout(Duration::from_millis(300), w.listener.accept())
    );
    assert!(b2.is_err() && s4.is_err());
}

#[test]
fn phase_machines_accept_only_the_transcript_order() {
    use ConnectorPhase as C;
    use HostPhase as H;
    for phase in H::ALL {
        for kind in Kind::ALL {
            let expected = match (phase, kind) {
                (H::AwaitHello, Kind::Hello) => Step::Next(H::AwaitAuthenticate),
                (H::AwaitAuthenticate, Kind::Authenticate) => Step::Next(H::AwaitConfirm),
                (H::AwaitConfirm, Kind::Ping) => Step::Next(H::Admitted),
                (H::AwaitHello | H::AwaitAuthenticate | H::AwaitConfirm, Kind::Close) => {
                    Step::PeerClosed
                }
                _ => Step::Reject,
            };
            assert_eq!(phase.step(kind), expected, "{phase:?} {kind:?}");
        }
    }
    for phase in C::ALL {
        for kind in Kind::ALL {
            let expected = match (phase, kind) {
                (C::AwaitChallenge, Kind::Challenge) => Step::Next(C::AwaitAck),
                (C::AwaitAck, Kind::HelloAck) => Step::Next(C::AwaitAdmission),
                (C::AwaitAdmission, Kind::Admission) => Step::Next(C::Admitted),
                (C::AwaitChallenge | C::AwaitAck | C::AwaitAdmission, Kind::Close) => {
                    Step::PeerClosed
                }
                _ => Step::Reject,
            };
            assert_eq!(phase.step(kind), expected, "{phase:?} {kind:?}");
        }
    }
}

#[tokio::test]
async fn a_stalled_peer_times_out_in_each_host_phase() {
    let setup = Setup {
        limits: limits(|c| c.handshake_timeout = Duration::from_secs(5)),
        config: config(300, 30_000, 30_000),
        ..Setup::default()
    };
    let w = World::with("stalled", setup);
    let limits = w.limits;
    // Silent after Hello, and silent after the challenge.
    for stop_after_challenge in [false, true] {
        let started = Instant::now();
        let accept = async {
            let pending = w.listener.accept().await.unwrap();
            accept_quic(&w.host, pending).await.err()
        };
        let client = async {
            let pending = w.connector.connect(w.addr, "localhost").await.unwrap();
            let mut control = pending.control().await.unwrap();
            if stop_after_challenge {
                write_msg(
                    &mut control,
                    &Message::Hello {
                        capabilities: Capabilities::new(Transport::Quic, false).unwrap(),
                    },
                    &limits,
                )
                .await;
                read_msg(&mut control, &limits).await.unwrap();
            } else {
                // Half a frame header, then nothing.
                control.write_all(&[1, 1]).await.unwrap();
            }
            (closed_reason(&mut control, &limits).await, pending)
        };
        let (host, (reason, _p)) = tokio::join!(accept, client);
        assert_eq!(host, Some(HandshakeError::Timeout));
        assert_eq!(reason, Some(CloseReason::Timeout));
        assert!(started.elapsed() < 2 * SECOND, "{:?}", started.elapsed());
    }
}

#[test]
fn retry_and_fallback_follow_the_failure_kind_and_backoff_is_bounded() {
    use HandshakeError as E;
    for (e, retry) in [
        (E::Timeout, true),
        (E::Unreachable, true),
        (E::Lost, true),
        (E::Internal, true),
        (E::PendingApproval, true),
        (E::Refused(CloseReason::PendingApproval), true),
        (E::ApprovalExpired, false),
        (E::Refused(CloseReason::ApprovalExpired), false),
        (E::Protocol, false),
        (E::AuthenticationFailed, false),
        (E::NotEnrolled, false),
        (E::Revoked, false),
        (E::Superseded, false),
        (E::Refused(CloseReason::Revoked), false),
        (E::Refused(CloseReason::AuthenticationFailed), false),
        (E::Refused(CloseReason::Superseded), false),
        (E::Refused(CloseReason::Unavailable), true),
    ] {
        assert_eq!(e.permits_retry(), retry, "{e:?}");
        assert_eq!(e.permits_fallback(), e == E::Unreachable, "{e:?}");
    }
    let policy = ReconnectPolicy::new(Duration::from_millis(100), Duration::from_secs(2)).unwrap();
    let mut entropy = Seeded(1);
    let mut seen = std::collections::BTreeSet::new();
    for attempt in 0..40 {
        let ceiling = policy.ceiling(attempt);
        assert!(ceiling <= Duration::from_secs(2));
        let d = policy.delay(attempt, &mut entropy);
        assert!(d >= ceiling / 2 && d <= ceiling, "{attempt} {d:?}");
        seen.insert(d);
    }
    assert!(seen.len() > 10, "jittered");
    assert_eq!(policy.after(&E::Revoked, 0, &mut entropy), None);
    assert!(policy.after(&E::Lost, 3, &mut entropy).is_some());
    assert!(ReconnectPolicy::new(Duration::ZERO, SECOND).is_none());
    assert!(ReconnectPolicy::new(SECOND, Duration::from_millis(10)).is_none());
    assert!(HandshakeConfig::new(SECOND, Duration::from_secs(61), SECOND).is_none());
    assert!(HandshakeConfig::new(SECOND, SECOND, Duration::ZERO).is_none());
    // The phase deadline is bounded by the proof window too.
    assert!(HandshakeConfig::new(Duration::from_secs(60), SECOND, SECOND).is_some());
    assert!(
        HandshakeConfig::new(
            Duration::from_secs(60) + Duration::from_millis(1),
            SECOND,
            SECOND
        )
        .is_none()
    );
    assert!(HandshakeConfig::new(Duration::ZERO, SECOND, SECOND).is_none());
}

#[tokio::test]
async fn the_durable_generation_never_moves_back_or_disappears() {
    let dir = TempDir::new("generation-trigger");
    let state_dir = dir.0.join("state");
    // Create the schema, then release the store's exclusive lock.
    drop(open_host_state(&state_dir, &mut Constant(7), BUSY).unwrap());
    let db = rusqlite::Connection::open(state_dir.join(carrothole::store::DATABASE_FILE)).unwrap();
    let high_water = |db: &rusqlite::Connection| -> i64 {
        db.query_row("SELECT high_water FROM session_generation", [], |r| {
            r.get(0)
        })
        .unwrap()
    };
    db.execute(
        "INSERT INTO session_generation (singleton, high_water) VALUES (1, 5)",
        [],
    )
    .unwrap();
    for refused in [
        "UPDATE session_generation SET high_water = high_water - 1",
        "UPDATE session_generation SET high_water = high_water",
        "DELETE FROM session_generation",
        "INSERT INTO session_generation (singleton, high_water) VALUES (2, 9)",
    ] {
        assert!(db.execute(refused, []).is_err(), "{refused}");
    }
    assert_eq!(high_water(&db), 5);
    db.execute(
        "UPDATE session_generation SET high_water = high_water + 1",
        [],
    )
    .unwrap();
    assert_eq!(high_water(&db), 6);
}

#[tokio::test]
async fn the_host_limit_wins_when_the_connector_offers_more_streams() {
    let setup = Setup {
        limits: limits(|c| c.max_streams_per_session = 4),
        ..Setup::default()
    };
    let mut w = World::with("stream-min", setup);
    let device = w.active_device(1);
    // The connector offers its own, larger default.
    let auth = ConnectorAuthenticator::new(
        w.host_key(),
        device.enrollment,
        device.key.clone(),
        Limits::default(),
        w.config,
        false,
    );
    assert_eq!(auth.limits().max_streams_per_session(), 128);
    let accept = async {
        let pending = w.listener.accept().await.unwrap();
        let mut control = pending.control().await.unwrap();
        let admission = w.host.accept(&pending, &mut control).await.unwrap();
        (admission, pending, control)
    };
    let client = async {
        let pending = w.connector.connect(w.addr, "localhost").await.unwrap();
        let mut control = pending.control().await.unwrap();
        let admission = auth.connect(&pending, &mut control).await.unwrap();
        (admission, pending, control)
    };
    let ((host, _hp, _hc), (client, _cp, _cc)) = tokio::join!(accept, client);
    assert_eq!(host.admitted.negotiated.max_streams(), Some(4));
    assert_eq!(client.admitted.negotiated.max_streams(), Some(4));
}

#[tokio::test]
async fn host_bind_after_revocation_reports_revoked_not_internal() {
    let mut w = World::new("revoke-bind");
    let device = w.active_device(1);
    let auth = w.auth(&device);
    let accept = async {
        let pending = w.listener.accept().await.unwrap();
        let mut control = pending.control().await.unwrap();
        let admission = w.host.accept(&pending, &mut control).await.unwrap();
        (pending, admission, control)
    };
    let client = async {
        let pending = w.connector.connect(w.addr, "localhost").await.unwrap();
        let mut control = pending.control().await.unwrap();
        let admission = auth.connect(&pending, &mut control).await.unwrap();
        (pending, admission, control)
    };
    let ((pending, admission, _hc), (client_pending, client_admission, _cc)) =
        tokio::join!(accept, client);
    w.revoke(&device);
    let sessions = Arc::clone(&w.sessions);
    let processing = tokio::spawn(async move { sessions.process_disconnects().await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let error = bind_quic(pending, admission).await.err().unwrap();
    assert_eq!(error, HandshakeError::Revoked);
    assert_eq!(error.close_reason(), CloseReason::Revoked);
    // Bind before yielding to the asynchronous database acknowledgement.
    // Once QUIC delivers the close, a pending client correctly refuses to bind.
    let client = client_pending.bind(client_admission.admitted).unwrap();
    assert_eq!(processing.await.unwrap(), Ok(1));
    assert_eq!(
        w.sessions.active_sessions() + w.sessions.pending_sessions(),
        0
    );
    assert_eq!(
        timeout(SECOND, client.closed()).await.unwrap(),
        CloseReason::Revoked
    );
}

#[tokio::test]
async fn hello_and_authenticate_must_agree_on_datagrams() {
    let mut w = World::new("datagram-mismatch");
    let device = w.active_device(1);
    let host_key = w.host_key();
    // Hello offered no datagrams, but Authenticate asks for a datagram size; the proof
    // itself is valid for those values, so only the consistency check refuses it.
    let (_, reason, admitted) = manual_client(
        &w,
        move |ctx| {
            let t = Transcript {
                host: host_key,
                device: device.public(),
                enrollment: device.enrollment,
                session: ctx.session,
                nonce: ctx.nonce,
                binding: ctx.binding,
                transport: Transport::Quic,
                offer_datagrams: false,
                connector_max_streams: 128,
                connector_max_datagram_bytes: 1200,
                challenge_ms: ctx.challenge_ms,
            };
            Message::Authenticate {
                enrollment: Opaque(*device.enrollment.as_bytes()),
                device_key: boxed_pk(&device.public()),
                max_streams: 128,
                max_datagram_bytes: 1200,
                signature: boxed_sig(&device.key.sign(&device_proof_message(&t))),
            }
        },
        Duration::ZERO,
    )
    .await;
    assert!(!admitted);
    assert_eq!(reason, Some(CloseReason::ProtocolError));
    assert_eq!(
        w.sessions.active_sessions() + w.sessions.pending_sessions(),
        0
    );
}

#[tokio::test]
async fn shutdown_counts_only_its_own_blocked_cleanups() {
    let mut w = World::new("shutdown-count");
    let revoked = w.active_device(1);
    let other = w.active_device(2);
    // Both runtimes hold their handles, so every cleanup wait times out.
    let (host, client) = w.handshake(&w.auth(&revoked)).await;
    let (_s1, _c1, _held_revoked) = host.unwrap();
    let _client_revoked = client.unwrap();
    let (host, client) = w.handshake(&w.auth(&other)).await;
    let (_s2, _c2, _held_other) = host.unwrap();
    let _client_other = client.unwrap();
    w.revoke(&revoked);
    let sessions = Arc::clone(&w.sessions);
    // The revocation's wait times out while shutdown is still waiting for its own.
    let processing = tokio::spawn(async move { sessions.process_disconnects().await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(w.sessions.shutdown(CloseReason::Normal).await, 1);
    assert_eq!(processing.await.unwrap(), Ok(1));
    assert_eq!(w.sessions.blocked_cleanups(), 2);
}

#[tokio::test]
async fn no_handshake_secret_or_transcript_value_reaches_debug_output() {
    let mut w = World::new("redaction");
    let device = w.active_device(1);
    let marker_nonce = [0xab; 32];
    let marker_sig = [0xcd; SIGNATURE_LEN];
    let messages = [
        Message::Challenge {
            session: SessionId::new([0xef; 16]).unwrap(),
            nonce: Opaque(marker_nonce),
            expires_in_ms: 1,
        },
        Message::Authenticate {
            enrollment: Opaque(*device.enrollment.as_bytes()),
            device_key: boxed_pk(&device.public()),
            max_streams: 1,
            max_datagram_bytes: 0,
            signature: OpaqueBox(Box::new(marker_sig)),
        },
        Message::Admission {
            session: SessionId::new([0xef; 16]).unwrap(),
            generation: Generation::new(1).unwrap(),
            expires_in_ms: 1,
            signature: OpaqueBox(Box::new(marker_sig)),
        },
    ];
    let mut out = format!("{messages:?}");
    let (host, client) = w.handshake(&w.auth(&device)).await;
    let (session, control, handle) = host.unwrap();
    out.push_str(&format!(
        "{session:?} {control:?} {handle:?} {:?} {:?}",
        w.sessions, w.host
    ));
    out.push_str(&format!("{:?}", client.as_ref().map(|c| &c.0)));
    out.push_str(&format!("{:?}", w.auth(&device)));
    for e in [
        HandshakeError::Refused(CloseReason::NotEnrolled),
        HandshakeError::AuthenticationFailed,
    ] {
        out.push_str(&format!("{e:?} {e}"));
    }
    let device_hex: String = device
        .public()
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    for needle in [
        "ab".repeat(4).as_str(),
        "cd".repeat(4).as_str(),
        &device_hex[..16],
        "seed",
    ] {
        assert!(!out.contains(needle), "{needle} in {out}");
    }
    assert!(out.contains("<redacted>"));
}

// ---------------------------------------------------------------------------------
// Relay (heartbeat loss)

struct Relay {
    addr: SocketAddr,
    blackhole: Arc<AtomicBool>,
    _task: JoinHandle<()>,
}

async fn relay(server: SocketAddr) -> Relay {
    relay_from(server, Ipv4Addr::LOCALHOST).await
}

/// A relay whose upstream socket uses `source`, so the listener sees another peer.
/// Needs the whole 127.0.0.0/8 on loopback (Linux, as in the CI container).
async fn relay_from(server: SocketAddr, source: Ipv4Addr) -> Relay {
    let front = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let back = UdpSocket::bind(SocketAddr::new(IpAddr::V4(source), 0))
        .await
        .expect("bind a second loopback address (127.0.0.0/8 must be routable)");
    back.connect(server).await.unwrap();
    let addr = front.local_addr().unwrap();
    let blackhole = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&blackhole);
    let task = tokio::spawn(async move {
        let mut client = None;
        let (mut a, mut b) = ([0u8; 2048], [0u8; 2048]);
        loop {
            tokio::select! {
                r = front.recv_from(&mut a) => if let Ok((n, from)) = r {
                    client = Some(from);
                    if !flag.load(Ordering::Acquire) {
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

#[tokio::test]
async fn shutdown_fences_an_issuance_blocked_in_the_store() {
    struct Gate(tokio::sync::Notify, Mutex<std::sync::mpsc::Receiver<()>>);
    impl Clock for Gate {
        fn now(&self) -> u64 {
            self.0.notify_one();
            self.1
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(3))
                .unwrap();
            NOW
        }
    }
    struct Shared(Arc<Gate>);
    impl Clock for Shared {
        fn now(&self) -> u64 {
            self.0.now()
        }
    }

    let mut w = World::new("blocked-issuance");
    let device = w.active_device(1);
    let (release, rx) = std::sync::mpsc::channel();
    let gate = Arc::new(Gate(tokio::sync::Notify::new(), Mutex::new(rx)));
    w.sessions = Arc::new(SessionOwner::new(
        w.store.clone(),
        Duration::from_secs(1),
        Box::new(Shared(gate.clone())),
    ));
    w.host = HostAuthenticator::new(
        w.identity.clone(),
        w.sessions.clone(),
        w.limits,
        w.config,
        false,
        Box::new(OsEntropy),
    );
    let auth = w.auth(&device);
    let shutdown = async {
        tokio::time::timeout(Duration::from_secs(5), gate.0.notified())
            .await
            .unwrap();
        assert_eq!(w.sessions.shutdown(CloseReason::Normal).await, 0);
        release.send(()).unwrap();
    };
    let ((host, _), ()) = tokio::join!(w.handshake(&auth), shutdown);
    assert!(matches!(host, Err(HandshakeError::ShuttingDown)));
    assert_eq!(w.sessions.pending_sessions(), 0);
}

#[tokio::test]
async fn authenticated_wss_with_distinct_certificates_replaces_quic_only_after_binding() {
    use carrothole::session::{accept_wss, connect_wss};
    use carrothole::wss::{self, ManagementAuthority, WssConnector, WssListener, WssOptions};

    let limits = Limits::new(LimitsConfig {
        max_queued_bytes: 16 << 20,
        max_streams_per_session: 32,
        max_concurrent_streams: 256,
        ..LimitsConfig::default()
    })
    .unwrap();
    let mut w = World::with(
        "wss-switch",
        Setup {
            limits,
            ..Setup::default()
        },
    );
    let device = w.active_device(1);
    let auth = w.auth(&device);
    let live = w.live(&device).await;
    let certificate = || {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let der = ck.cert.der().to_vec();
        let server =
            wss::ServerTls::from_der(vec![der.clone()], ck.signing_key.serialize_der()).unwrap();
        (der, server)
    };
    let (outer, edge) = certificate();
    let (inner, origin) = certificate();
    let authority = ManagementAuthority::parse("manage.test:7000").unwrap();
    let listener = WssListener::bind_loopback_with_inner_tls(
        0,
        &edge,
        &origin,
        authority.clone(),
        limits,
        StreamBudget::host(&limits),
        WssOptions::default(),
    )
    .unwrap();
    let connector = WssConnector::new_with_inner_trust_root(
        &wss::TrustRoot::from_der(outer).unwrap(),
        &TrustRoot::from_der(inner).unwrap(),
        limits,
        StreamBudget::host(&limits),
    )
    .unwrap();
    timeout(Duration::from_secs(10), async {
        let (client, host) = tokio::join!(
            connector.connect(listener.local_addr(), "localhost", &authority),
            listener.accept()
        );
        assert!(!live.served.is_finished());
        let (host, client) = tokio::join!(
            accept_wss(&w.host, host.unwrap()),
            connect_wss(&auth, client.unwrap())
        );
        let (_server, mut control, handle) = host.unwrap();
        let (_client, mut peer, _cancel) = client.unwrap();
        assert!(handle.is_current());
        assert!(handle.generation() > live.generation);
        assert_eq!(live.served.await.unwrap(), CloseReason::Superseded);
        assert_eq!(w.sessions.active_sessions(), 1);
        peer.write_all(b"bound").await.unwrap();
        peer.flush().await.unwrap();
        let mut got = [0; 5];
        control.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"bound");
    })
    .await
    .expect("WSS admission and control exchange must finish");
}

#[tokio::test]
async fn route_lease_requires_current_enrollment_session_and_verified_readiness() {
    let mut world = World::new("route-leases");
    let first = world.active_device(51);
    let second = world.active_device(52);
    let first_authorization = lease_authorization(&mut world, &first, 71, 2251);
    let stale_authorization = additional_lease_authorization(&world, &first, 73, 2253);
    let second_authorization = lease_authorization(&mut world, &second, 72, 2260);

    let first_auth = world.auth(&first);
    let (first_host, first_client) = world.handshake(&first_auth).await;
    let (first_session, _first_control, first_handle) = first_host.unwrap();
    let (first_peer, _first_peer_control, _first_cancel) = first_client.unwrap();
    assert!(first_handle.is_current());

    let second_auth = world.auth(&second);
    let (second_host, second_client) = world.handshake(&second_auth).await;
    let (second_session, _second_control, second_handle) = second_host.unwrap();
    let (second_peer, _second_peer_control, _second_cancel) = second_client.unwrap();
    assert!(second_handle.is_current());

    {
        let mut store = world.store.lock().unwrap();
        assert_eq!(
            store.reserve_route(&first_authorization, &second_handle, NOW),
            Err(PolicyError::NotActive)
        );
        store
            .reserve_route(&first_authorization, &first_handle, NOW)
            .unwrap();
        store
            .reserve_route(&second_authorization, &second_handle, NOW)
            .unwrap();
        assert_eq!(
            store.activate_route(&first_authorization, &first_handle, false, true, NOW),
            Err(PolicyError::NotActive)
        );
        store
            .activate_route(&first_authorization, &first_handle, true, true, NOW)
            .unwrap();
        store
            .activate_route(&second_authorization, &second_handle, true, true, NOW)
            .unwrap();
        assert!(
            store
                .dispatch_authorization(&first_authorization, &first_handle, NOW)
                .is_ok()
        );
        assert!(
            store
                .dispatch_authorization(&first_authorization, &second_handle, NOW)
                .is_err()
        );
        let renewed = store
            .renew_route(&first_authorization, &first_handle, NOW + 20)
            .unwrap();
        assert_eq!(renewed.lease_expires_at, Some(NOW + 20 + LEASE_SECONDS));
        let second_renewed = store
            .renew_route(&second_authorization, &second_handle, NOW + 40)
            .unwrap();
        assert_eq!(
            second_renewed.lease_expires_at,
            Some(NOW + 40 + LEASE_SECONDS)
        );
    }
    // Replacement cancels the old handle. Its renewal cannot extend the old lease.
    let replacement_auth = world.auth(&first);
    let (replacement_host, replacement_client) = world.handshake(&replacement_auth).await;
    let (_replacement_session, _replacement_control, replacement_handle) =
        replacement_host.unwrap();
    let (_replacement_peer, _replacement_peer_control, _replacement_cancel) =
        replacement_client.unwrap();
    assert!(!first_handle.is_current());
    {
        let mut store = world.store.lock().unwrap();
        assert_eq!(
            store.renew_route(&first_authorization, &first_handle, NOW + 41),
            Err(PolicyError::NotActive)
        );
        assert!(
            store
                .renew_route(&first_authorization, &replacement_handle, NOW + 41)
                .is_err()
        );
        assert_eq!(
            store.reserve_route(&stale_authorization, &first_handle, NOW + 41),
            Err(PolicyError::NotActive)
        );

        // Session replacement scopes offline fencing to that enrollment; the second
        // device's independent ready route remains live.
        assert_eq!(
            store
                .take_routes_offline(&first.enrollment, Some(first_handle.generation().get()))
                .unwrap(),
            1
        );
        assert_eq!(
            store
                .route_reservations()
                .unwrap()
                .iter()
                .find(|r| r.request == *first_authorization.request())
                .unwrap()
                .state,
            ReservationState::Offline
        );
        assert_eq!(
            store
                .route_reservations()
                .unwrap()
                .iter()
                .find(|r| r.request == *second_authorization.request())
                .unwrap()
                .state,
            ReservationState::Ready
        );
        store
            .activate_route(
                &first_authorization,
                &replacement_handle,
                true,
                true,
                NOW + 41,
            )
            .unwrap();
        assert!(
            store
                .dispatch_authorization(&first_authorization, &replacement_handle, NOW + 41)
                .is_ok()
        );

        store
            .renew_route(&second_authorization, &second_handle, NOW + 60)
            .unwrap();

        // A disconnected temporary route keeps its original lease deadline. It expires
        // without renewal while another enrollment's later lease remains ready.
        assert_eq!(
            store
                .take_routes_offline(
                    &first.enrollment,
                    Some(replacement_handle.generation().get())
                )
                .unwrap(),
            1
        );
        store.sweep_policy(NOW + 41 + LEASE_SECONDS).unwrap();
        assert_eq!(
            store
                .device_route_request(
                    &first.public(),
                    &first.enrollment,
                    first_authorization.request(),
                    NOW + 41 + LEASE_SECONDS
                )
                .unwrap()
                .status,
            carrothole::policy::RequestStatus::Released
        );
        assert_eq!(
            store
                .route_reservations()
                .unwrap()
                .iter()
                .find(|r| r.request == *second_authorization.request())
                .unwrap()
                .state,
            ReservationState::Ready
        );
    }
    drop(first_peer);
    drop(first_session);
    drop(second_peer);
    drop(second_session);
}

#[tokio::test]
async fn atomic_http_route_replacement_swaps_reservation_and_preserves_old_route_on_refusal() {
    let mut world = World::new("atomic-http-replace");
    let first = world.active_device(61);
    let second = world.active_device(62);
    let reserved = Reserved::new(
        Hostname::parse("example.com").unwrap(),
        Hostname::parse("carrothole.example.com").unwrap(),
        vec![443_u16.try_into().unwrap()],
        vec![443_u16.try_into().unwrap()],
    );
    let mut ids = Seeded(0x8100);
    let host_auto = Hostname::parse("app.example.com").unwrap();
    let host_confirm = Hostname::parse("confirm.example.com").unwrap();
    let grant_auto = GrantSpec {
        scope: GrantScope::Http(host_auto.clone()),
        consent: carrothole::Consent::Automatic,
        private_network: false,
        persistent: true,
        max_lifetime: 3600,
        quota: 1,
        expires_at: NOW + 86_400,
    };
    let grant_confirm = GrantSpec {
        scope: GrantScope::Http(host_confirm.clone()),
        consent: carrothole::Consent::Confirm,
        private_network: false,
        persistent: true,
        max_lifetime: 3600,
        quota: 1,
        expires_at: NOW + 86_400,
    };
    let auto_cmd = world.command(
        OwnerAction::ChangeGrant,
        grant_auto.creation_digest(&first.enrollment),
        1,
    );
    let confirm_cmd = world.command(
        OwnerAction::ChangeGrant,
        grant_confirm.creation_digest(&first.enrollment),
        2,
    );
    let (auto_req, confirm_req) = {
        let mut store = world.store.lock().unwrap();
        store
            .create_grant(
                auto_cmd,
                &first.enrollment,
                &grant_auto,
                &reserved,
                NOW,
                &mut ids,
            )
            .unwrap();
        store
            .create_grant(
                confirm_cmd,
                &first.enrollment,
                &grant_confirm,
                &reserved,
                NOW,
                &mut ids,
            )
            .unwrap();
        let auto_req = store
            .request_route(
                &first.public(),
                &first.enrollment,
                &OperationId::from_bytes([1; 16]),
                RouteSpec {
                    public: PublicRequest::Http(Some(host_auto.clone())),
                    destination: Destination::Http("127.0.0.1:3000".parse().unwrap()),
                    private_network: false,
                    persistent: true,
                    lifetime: 3600,
                },
                &reserved,
                NOW,
                &mut ids,
            )
            .unwrap();
        let confirm_req = store
            .request_route(
                &first.public(),
                &first.enrollment,
                &OperationId::from_bytes([2; 16]),
                RouteSpec {
                    public: PublicRequest::Http(Some(host_confirm.clone())),
                    destination: Destination::Http("127.0.0.1:3010".parse().unwrap()),
                    private_network: false,
                    persistent: true,
                    lifetime: 3600,
                },
                &reserved,
                NOW,
                &mut ids,
            )
            .unwrap();
        (auto_req, confirm_req)
    };
    let approve_confirm = world.command(OwnerAction::ConfirmRequest, confirm_req.digest, 3);
    let (auto_auth, confirm_auth) = {
        let mut store = world.store.lock().unwrap();
        store
            .confirm_route(approve_confirm, &confirm_req.id, NOW)
            .unwrap();
        (
            store.authorization(&auto_req.id, NOW).unwrap(),
            store.authorization(&confirm_req.id, NOW).unwrap(),
        )
    };

    let first_auth = world.auth(&first);
    let (first_host, first_client) = world.handshake(&first_auth).await;
    let (first_session, _c1, first_handle) = first_host.unwrap();
    let (first_peer, _p1, _k1) = first_client.unwrap();
    let second_auth = world.auth(&second);
    let (second_host, second_client) = world.handshake(&second_auth).await;
    let (second_session, _c2, second_handle) = second_host.unwrap();
    let (second_peer, _p2, _k2) = second_client.unwrap();

    {
        let mut store = world.store.lock().unwrap();
        for auth in [&auto_auth, &confirm_auth] {
            store.reserve_route(auth, &first_handle, NOW).unwrap();
            store
                .activate_route(auth, &first_handle, true, true, NOW)
                .unwrap();
        }
        let candidate = |port: u16, private: bool, persistent: bool, host: Hostname| RouteSpec {
            public: PublicRequest::Http(Some(host)),
            destination: Destination::Http(
                if private {
                    format!("10.0.0.5:{port}")
                } else {
                    format!("127.0.0.1:{port}")
                }
                .parse()
                .unwrap(),
            ),
            private_network: private,
            persistent,
            lifetime: 3600,
        };
        // Refusal cases: every failure rolls back cleanly and keeps predecessor active.
        assert_eq!(
            store.replace_http_route(
                &first.public(),
                &first_handle,
                &confirm_req.id,
                &OperationId::from_bytes([10; 16]),
                candidate(3011, false, true, host_confirm.clone()),
                &reserved,
                NOW + 1,
                &mut ids,
            ),
            Err(PolicyError::NotActive)
        );
        assert_eq!(
            store.replace_http_route(
                &first.public(),
                &first_handle,
                &auto_req.id,
                &OperationId::from_bytes([11; 16]),
                candidate(3001, true, true, host_auto.clone()),
                &reserved,
                NOW + 1,
                &mut ids,
            ),
            Err(PolicyError::PrivateNetworkNotGranted)
        );
        assert_eq!(
            store.replace_http_route(
                &first.public(),
                &first_handle,
                &auto_req.id,
                &OperationId::from_bytes([12; 16]),
                candidate(3001, false, false, host_auto.clone()),
                &reserved,
                NOW + 1,
                &mut ids,
            ),
            Err(PolicyError::PersistentNotGranted)
        );
        assert_eq!(
            store.replace_http_route(
                &first.public(),
                &first_handle,
                &auto_req.id,
                &OperationId::from_bytes([13; 16]),
                candidate(
                    3001,
                    false,
                    true,
                    Hostname::parse("other.example.com").unwrap()
                ),
                &reserved,
                NOW + 1,
                &mut ids,
            ),
            Err(PolicyError::ProtocolMismatch)
        );
        assert_eq!(
            store.replace_http_route(
                &second.public(),
                &second_handle,
                &auto_req.id,
                &OperationId::from_bytes([14; 16]),
                candidate(3001, false, true, host_auto.clone()),
                &reserved,
                NOW + 1,
                &mut ids,
            ),
            Err(PolicyError::NotFound)
        );
        assert!(
            store
                .dispatch_authorization(&auto_auth, &first_handle, NOW + 1)
                .is_ok()
        );
        assert!(
            store
                .dispatch_authorization(&confirm_auth, &first_handle, NOW + 1)
                .is_ok()
        );

        // Eligible persistent HTTP replacement succeeds atomically in one transaction.
        let (next_auth, next_res) = store
            .replace_http_route(
                &first.public(),
                &first_handle,
                &auto_req.id,
                &OperationId::from_bytes([15; 16]),
                candidate(3002, false, true, host_auto.clone()),
                &reserved,
                NOW + 2,
                &mut ids,
            )
            .unwrap();
        assert_ne!(next_auth.request(), auto_auth.request());
        assert_eq!(
            next_auth.destination(),
            &Destination::Http("127.0.0.1:3002".parse().unwrap())
        );
        assert_eq!(next_res.request, *next_auth.request());
        assert_eq!(next_res.state, ReservationState::Ready);
        assert_eq!(
            next_res.session_generation,
            Some(first_handle.generation().get())
        );
        assert_eq!(next_res.quarantine_until, None);
        assert!(
            store
                .dispatch_authorization(&auto_auth, &first_handle, NOW + 2)
                .is_err()
        );
        assert!(
            store
                .dispatch_authorization(&next_auth, &first_handle, NOW + 2)
                .is_ok()
        );
        assert_eq!(
            store
                .device_route_request(&first.public(), &first.enrollment, &auto_req.id, NOW + 2)
                .unwrap()
                .status,
            carrothole::policy::RequestStatus::Released
        );
        assert!(
            !store
                .policy_work()
                .unwrap()
                .iter()
                .any(|w| w.request == Some(auto_req.id))
        );
        // Reusing the same operation ID with different intent is a Conflict; same is AlreadyDecided.
        assert_eq!(
            store.replace_http_route(
                &first.public(),
                &first_handle,
                next_auth.request(),
                &OperationId::from_bytes([15; 16]),
                candidate(3003, false, true, host_auto.clone()),
                &reserved,
                NOW + 3,
                &mut ids,
            ),
            Err(PolicyError::Conflict)
        );
    }
    drop(first_peer);
    drop(first_session);
    drop(second_peer);
    drop(second_session);
}
